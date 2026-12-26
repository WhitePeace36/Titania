/* Regression test for Hunt-17 loader hook-chain SEH (H17E-3, H17E-7) and
 * artificial-limit removals (SIB-ALIM-9/10/11/13/15):
 *   1. H17E-3a: tl_in_ntdll_qip must not stick on SEH unwind out of hooked NtQueryInformationProcess.
 *   2. H17E-3b: Push 128 loader hook-chaining SEH unwind leaks (a2w_guest) & post-hook raw *out writes
 *      in module_handle_ex_chained (LdrGetDllHandleEx + RtlPcToFileHeader).
 *   3. H17E-7:  EnumResource{Types,Names,Languages}A must pass guest-heap ANSI pointers (not host malloc)
 *      and must not double-free or leak on SEH unwind.
 *   4. SIB-ALIM-10: loader long paths (> 1040 chars in GetModuleFileNameA/W & m->win_path) and
 *      forwarder DLL names > 260 chars.
 *   5. SIB-ALIM-9:  rtl_env > 4M WCHAR env block & spawn.cpp > 1M WCHAR parent PEB env block.
 *   6. SIB-ALIM-15: file_reparse > 64 MiB sparse truncate/write/read on symlink reparse handle.
 *   7. SIB-ALIM-13: msvcrt_printf > 64 MiB _scprintf/_scwprintf, winsqlite3 > 256 MiB malloc64 +
 *      > 1M/8M mprintf + > 32 auto_extension + > 256 bind destructors, opcservices > 256 MiB SetSize. */
#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#include <windows.h>
#include <winioctl.h>
#include <objbase.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef LONG NTSTATUS;

static int g_pass, g_fail;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); } \
} while (0)

/* ---- Dual-arch SEH helper (real RtlUnwindEx / RtlUnwind so UnwindUndo runs) ---- */
struct seh_node {
    volatile DWORD code;
};

#ifdef __x86_64__
int alim_seh_call(void (*fn)(void *), void *arg, struct seh_node *n);
extern char alim_seh_land[];
__asm__(
    ".text\n"
    ".globl alim_seh_call\n"
    ".def alim_seh_call; .scl 2; .type 32; .endef\n"
    ".seh_proc alim_seh_call\n"
    "alim_seh_call:\n"
    "\tsubq $56, %rsp\n"
    "\t.seh_stackalloc 56\n"
    "\t.seh_endprologue\n"
    "\t.seh_handler alim_seh_handler, @except, @unwind\n"
    "\tmovq %r8, 32(%rsp)\n"
    "\tmovq %rcx, %rax\n"
    "\tmovq %rdx, %rcx\n"
    "\tcall *%rax\n"
    "\txorl %eax, %eax\n"
    ".globl alim_seh_land\n"
    "alim_seh_land:\n"
    "\taddq $56, %rsp\n"
    "\tretq\n"
    ".seh_endproc\n");

__attribute__((used))
EXCEPTION_DISPOSITION alim_seh_handler(EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    struct seh_node *n = *(struct seh_node **)((char *)frame + 32);
    if (r->ExceptionFlags & 0x66) return ExceptionContinueSearch;
    n->code = r->ExceptionCode;
    RtlUnwindEx(frame, alim_seh_land, r, (void *)1, c, d->HistoryTable);
    return ExceptionContinueSearch;
}
#else
struct seh_frame32 {
    struct seh_frame32 *prev;
    void *handler;
    struct seh_node *n;
    jmp_buf jb;
};

static EXCEPTION_DISPOSITION __cdecl alim_seh_handler(EXCEPTION_RECORD *r, struct seh_frame32 *f, CONTEXT *c, void *d)
{
    (void)c; (void)d;
    if (r->ExceptionFlags & 6) return ExceptionContinueSearch;
    f->n->code = r->ExceptionCode;
    RtlUnwind(f, NULL, r, 0);
    longjmp(f->jb, 1);
}

static __attribute__((noinline)) int alim_seh_call(void (*fn)(void *), void *arg, struct seh_node *n)
{
    volatile int caught = 0;
    volatile struct seh_frame32 f;
    f.prev = (struct seh_frame32 *)(uintptr_t)__readfsdword(0);
    f.handler = (void *)alim_seh_handler;
    f.n = n;
    __writefsdword(0, (DWORD)(uintptr_t)&f);
    if (!setjmp(*(jmp_buf *)&f.jb)) fn(arg);
    else caught = 1;
    __writefsdword(0, (DWORD)(uintptr_t)f.prev);
    return caught;
}
#endif

/* ---- Inline hook helper ---- */
typedef struct {
    BYTE *addr;
    BYTE orig[16];
    size_t len;
} hook_t;

static int hook_install(FARPROC target, void *detour, hook_t *h)
{
    DWORD old = 0;
    h->addr = (BYTE *)target;
    if (!target) return 0;
#ifdef _WIN64
    h->len = 14;
    BYTE jmp[14] = { 0xFF, 0x25, 0x00, 0x00, 0x00, 0x00 };
    uint64_t dst = (uint64_t)(uintptr_t)detour;
    memcpy(jmp + 6, &dst, 8);
#else
    h->len = 5;
    BYTE jmp[5] = { 0xE9 };
    int32_t rel = (int32_t)((uintptr_t)detour - ((uintptr_t)h->addr + 5));
    memcpy(jmp + 1, &rel, 4);
#endif
    if (!VirtualProtect(h->addr, h->len, PAGE_EXECUTE_READWRITE, &old)) return 0;
    memcpy(h->orig, h->addr, h->len);
    memcpy(h->addr, jmp, h->len);
    FlushInstructionCache(GetCurrentProcess(), h->addr, h->len);
    VirtualProtect(h->addr, h->len, old, &old);
    return 1;
}

static void hook_remove(hook_t *h)
{
    DWORD old = 0;
    if (!h->addr) return;
    if (VirtualProtect(h->addr, h->len, PAGE_EXECUTE_READWRITE, &old)) {
        memcpy(h->addr, h->orig, h->len);
        FlushInstructionCache(GetCurrentProcess(), h->addr, h->len);
        VirtualProtect(h->addr, h->len, old, &old);
    }
    h->addr = NULL;
}

/* ================================================================== 1. H17E-3a: tl_in_ntdll_qip */
#define QIP_EXC_CODE 0xE0017E03u
static volatile int g_qip_hits;
static volatile int g_qip_raise;
typedef BOOL (WINAPI *is_proc_crit_t)(HANDLE, PBOOL);

static NTSTATUS WINAPI hooked_qip(HANDLE h, ULONG cls, PVOID buf, ULONG len, PULONG ret)
{
    (void)h; (void)ret;
    if (cls == 29 /* ProcessBreakOnTermination */) {
        g_qip_hits++;
        if (g_qip_raise) RaiseException(QIP_EXC_CODE, 0, 0, NULL);
        if (buf && len >= sizeof(ULONG)) *(ULONG *)buf = 0;
        return 0;
    }
    return (NTSTATUS)0xC0000002u; /* STATUS_NOT_IMPLEMENTED */
}

static void call_is_proc_crit(void *arg)
{
    is_proc_crit_t fn = (is_proc_crit_t)arg;
    BOOL crit = FALSE;
    fn(GetCurrentProcess(), &crit);
}

static jmp_buf g_qip_jb;
static volatile DWORD g_qip_exc;
static LONG CALLBACK qip_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode == QIP_EXC_CODE) {
        g_qip_exc = ep->ExceptionRecord->ExceptionCode;
        longjmp(g_qip_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void test_h17e3_qip(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    FARPROC p_qip = GetProcAddress(nt, "NtQueryInformationProcess");
    is_proc_crit_t p_ipc = (is_proc_crit_t)GetProcAddress(k32, "IsProcessCritical");
    CHECK(p_qip && p_ipc, "H17E-3a: resolve NtQueryInformationProcess & IsProcessCritical");
    if (!p_qip || !p_ipc) return;

    hook_t hk = {0};
    if (!hook_install(p_qip, (void *)hooked_qip, &hk)) {
        CHECK(0, "H17E-3a: hook_install NtQueryInformationProcess");
        return;
    }
    g_qip_hits = 0;
    g_qip_raise = 1;
    g_qip_exc = 0;
#ifdef __x86_64__
    PVOID vh = AddVectoredExceptionHandler(1, qip_veh);
    int caught = 0;
    if (!setjmp(g_qip_jb)) {
        call_is_proc_crit((void *)p_ipc);
    } else {
        caught = 1;
    }
    if (vh) RemoveVectoredExceptionHandler(vh);
    CHECK(caught && g_qip_exc == QIP_EXC_CODE && g_qip_hits == 1,
          "H17E-3a: first call raised caught=%d code=0x%08lx hits=%d", caught, (unsigned long)g_qip_exc, g_qip_hits);
#else
    struct seh_node sn = {0};
    int caught = alim_seh_call(call_is_proc_crit, (void *)p_ipc, &sn);
    CHECK(caught && sn.code == QIP_EXC_CODE && g_qip_hits == 1,
          "H17E-3a: first call raised caught=%d code=0x%08lx hits=%d", caught, (unsigned long)sn.code, g_qip_hits);
#endif

    g_qip_raise = 0;
    BOOL crit = TRUE;
    BOOL ok = p_ipc(GetCurrentProcess(), &crit);
    CHECK(ok && g_qip_hits == 2,
          "H17E-3a: second call must still reach hooked NtQueryInformationProcess (ok=%d hits=%d)", ok, g_qip_hits);
    hook_remove(&hk);
}

/* ================================================================== 2. H17E-3b: hook-chain *out + SEH unwind */
static HMODULE *g_ro_out;
static volatile int g_ldhe_hits, g_pcfh_hits, g_kb_raise_hits;
static void *g_seen_wptr;

static NTSTATUS WINAPI hooked_ldhe(ULONG flags, PCWSTR path, PULONG ch, const void *us, HMODULE *out)
{
    (void)flags; (void)path; (void)ch; (void)us;
    g_ldhe_hits++;
    if (out && out == g_ro_out) {
        DWORD old = 0;
        VirtualProtect(out, 4096, PAGE_READONLY, &old);
    }
    return (NTSTATUS)0xC0000135u; /* STATUS_DLL_NOT_FOUND */
}

static PVOID WINAPI hooked_pcfh(PVOID pc, PVOID *base)
{
    (void)pc;
    g_pcfh_hits++;
    HMODULE self = GetModuleHandleW(NULL);
    if (base) *base = self;
    if (g_ro_out) {
        DWORD old = 0;
        VirtualProtect(g_ro_out, 4096, PAGE_READONLY, &old);
    }
    return self;
}

static HMODULE WINAPI hooked_llew_raise(LPCWSTR name, HANDLE f, DWORD flags)
{
    (void)f; (void)flags;
    g_kb_raise_hits++;
    g_seen_wptr = (void *)name;
    RaiseException(QIP_EXC_CODE, 0, 0, NULL);
    return NULL;
}

static void call_load_lib_a(void *arg) { (void)LoadLibraryA((const char *)arg); }

static void test_h17e3_loader_hooks(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    HMODULE kb = GetModuleHandleA("kernelbase.dll");
    FARPROC p_ldhe = GetProcAddress(nt, "LdrGetDllHandleEx");
    FARPROC p_pcfh = GetProcAddress(nt, "RtlPcToFileHeader");
    FARPROC p_llew = GetProcAddress(kb, "LoadLibraryExW");
    CHECK(p_ldhe && p_pcfh && p_llew, "H17E-3b: resolve loader hook targets");
    if (!p_ldhe || !p_pcfh || !p_llew) return;

    /* 2a: post-hook *out = NULL after LdrGetDllHandleEx write-protects out */
    HMODULE *pg = (HMODULE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(pg != NULL, "H17E-3b: VirtualAlloc out page");
    if (pg) {
        g_ro_out = pg;
        g_ldhe_hits = 0;
        hook_t hk = {0};
        if (hook_install(p_ldhe, (void *)hooked_ldhe, &hk)) {
            SetLastError(0);
            BOOL r = GetModuleHandleExA(0, "nonexistent_h17e3_1440.dll", pg);
            DWORD le = GetLastError();
            CHECK(!r && g_ldhe_hits == 1 && le == ERROR_NOACCESS,
                  "H17E-3b: LdrGetDllHandleEx RO out -> r=%d hits=%d le=%lu", r, g_ldhe_hits, (unsigned long)le);
            hook_remove(&hk);
        }
        DWORD old = 0;
        VirtualProtect(pg, 4096, PAGE_READWRITE, &old);

        /* 2b: post-hook *out = h after RtlPcToFileHeader write-protects out */
        g_pcfh_hits = 0;
        if (hook_install(p_pcfh, (void *)hooked_pcfh, &hk)) {
            SetLastError(0);
            BOOL r = GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                                        GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                                        (LPCWSTR)(void *)&test_h17e3_loader_hooks, pg);
            DWORD le = GetLastError();
            CHECK(!r && g_pcfh_hits == 1 && le == ERROR_NOACCESS,
                  "H17E-3b: RtlPcToFileHeader RO out -> r=%d hits=%d le=%lu", r, g_pcfh_hits, (unsigned long)le);
            hook_remove(&hk);
        }
        g_ro_out = NULL;
        VirtualFree(pg, 0, MEM_RELEASE);
    }

    /* 2c: LoadLibraryA -> hooked kernelbase!LoadLibraryExW raises SEH: a2w_guest must not leak */
    hook_t hk_kb = {0};
    if (hook_install(p_llew, (void *)hooked_llew_raise, &hk_kb)) {
        g_kb_raise_hits = 0;
        /* Measure whether a2w_guest allocation gets reused across unwinds (no leak) */
        void *first_ptr = NULL;
        int reused = 0;
        for (int i = 0; i < 64; i++) {
            struct seh_node sn = {0};
            g_seen_wptr = NULL;
            int caught = alim_seh_call(call_load_lib_a, (void *)"h17e3_seh_unwind_probe_1440.dll", &sn);
            if (!caught || sn.code != QIP_EXC_CODE) { CHECK(0, "H17E-3b: LoadLibraryA unwind iter %d", i); break; }
            if (i == 0) first_ptr = g_seen_wptr;
            else if (g_seen_wptr == first_ptr) reused = 1;
        }
        hook_remove(&hk_kb);
        CHECK(g_kb_raise_hits == 64 && first_ptr != NULL && reused,
              "H17E-3b: a2w_guest freed on SEH unwind (hits=%d reused=%d)", g_kb_raise_hits, reused);
    }
}

/* ================================================================== 3. H17E-7: EnumResource*A guest heap */
/* Build a minimal PE image with .rsrc containing Type="MYTYPE", Name="MYNAME", Lang=0x0409 */
static int write_rsrc_pe(const char *path)
{
    BYTE pe[0x1000];
    memset(pe, 0, sizeof pe);
    /* DOS header */
    pe[0] = 'M'; pe[1] = 'Z';
    *(uint32_t *)(pe + 0x3C) = 0x80;
    /* PE signature + COFF header */
    BYTE *nt = pe + 0x80;
    nt[0] = 'P'; nt[1] = 'E';
#ifdef _WIN64
    *(uint16_t *)(nt + 4) = 0x8664;
    *(uint16_t *)(nt + 6) = 1; /* NumberOfSections */
    *(uint16_t *)(nt + 20) = 0xF0; /* SizeOfOptionalHeader */
    *(uint16_t *)(nt + 22) = 0x2022; /* DLL | EXECUTABLE */
    BYTE *opt = nt + 24;
    *(uint16_t *)(opt + 0) = 0x20B; /* PE32+ */
    *(uint32_t *)(opt + 32) = 0x1000; /* SectionAlignment */
    *(uint32_t *)(opt + 36) = 0x200;  /* FileAlignment */
    *(uint16_t *)(opt + 40) = 6;      /* MajorOSVersion */
    *(uint16_t *)(opt + 48) = 6;      /* MajorSubsysVersion */
    *(uint32_t *)(opt + 56) = 0x2000; /* SizeOfImage */
    *(uint32_t *)(opt + 60) = 0x200;  /* SizeOfHeaders */
    *(uint16_t *)(opt + 68) = 3;      /* CUI */
    *(uint32_t *)(opt + 108) = 16;    /* NumberOfRvaAndSizes */
    *(uint32_t *)(opt + 112 + 2 * 8) = 0x1000; /* DIR_RESOURCE RVA */
    *(uint32_t *)(opt + 112 + 2 * 8 + 4) = 0x200; /* Size */
    BYTE *sec = opt + 0xF0;
#else
    *(uint16_t *)(nt + 4) = 0x014C;
    *(uint16_t *)(nt + 6) = 1;
    *(uint16_t *)(nt + 20) = 0xE0;
    *(uint16_t *)(nt + 22) = 0x2102;
    BYTE *opt = nt + 24;
    *(uint16_t *)(opt + 0) = 0x10B; /* PE32 */
    *(uint32_t *)(opt + 32) = 0x1000;
    *(uint32_t *)(opt + 36) = 0x200;
    *(uint16_t *)(opt + 40) = 6;
    *(uint16_t *)(opt + 48) = 6;
    *(uint32_t *)(opt + 56) = 0x2000;
    *(uint32_t *)(opt + 60) = 0x200;
    *(uint16_t *)(opt + 68) = 3;
    *(uint32_t *)(opt + 92) = 16;
    *(uint32_t *)(opt + 96 + 2 * 8) = 0x1000;
    *(uint32_t *)(opt + 96 + 2 * 8 + 4) = 0x200;
    BYTE *sec = opt + 0xE0;
#endif
    memcpy(sec, ".rsrc\0\0\0", 8);
    *(uint32_t *)(sec + 8)  = 0x200;  /* VirtualSize */
    *(uint32_t *)(sec + 12) = 0x1000; /* VirtualAddress */
    *(uint32_t *)(sec + 16) = 0x200;  /* SizeOfRawData */
    *(uint32_t *)(sec + 20) = 0x200;  /* PointerToRawData */
    *(uint32_t *)(sec + 36) = 0x40000040; /* INITIALIZED_DATA | READ */

    /* .rsrc at file offset 0x200 (RVA 0x1000) */
    BYTE *rs = pe + 0x200;
    /* Level 0 (Types) at +0x00: 1 named entry -> subdir at +0x20 */
    *(uint16_t *)(rs + 0x00 + 12) = 1; /* NumberOfNamedEntries */
    *(uint32_t *)(rs + 0x10 + 0) = 0x80000080u; /* Name offset 0x80 */
    *(uint32_t *)(rs + 0x10 + 4) = 0x80000020u; /* Subdir offset 0x20 */
    /* Level 1 (Names) at +0x20: 1 named entry -> subdir at +0x40 */
    *(uint16_t *)(rs + 0x20 + 12) = 1;
    *(uint32_t *)(rs + 0x30 + 0) = 0x800000A0u; /* Name offset 0xA0 */
    *(uint32_t *)(rs + 0x30 + 4) = 0x80000040u; /* Subdir offset 0x40 */
    /* Level 2 (Langs) at +0x40: 1 ID entry (0x0409) -> data entry at +0x60 */
    *(uint16_t *)(rs + 0x40 + 14) = 1; /* NumberOfIdEntries */
    *(uint32_t *)(rs + 0x50 + 0) = 0x0409u;
    *(uint32_t *)(rs + 0x50 + 4) = 0x00000060u;
    /* Data entry at +0x60 */
    *(uint32_t *)(rs + 0x60 + 0) = 0x10C0u; /* RVA of payload */
    *(uint32_t *)(rs + 0x60 + 4) = 4u;      /* Size */
    /* String "MYTYPE" at +0x80 */
    *(uint16_t *)(rs + 0x80) = 6;
    const WCHAR wt[] = L"MYTYPE";
    memcpy(rs + 0x82, wt, 6 * 2);
    /* String "MYNAME" at +0xA0 */
    *(uint16_t *)(rs + 0xA0) = 6;
    const WCHAR wn[] = L"MYNAME";
    memcpy(rs + 0xA2, wn, 6 * 2);
    /* Payload at +0xC0 */
    memcpy(rs + 0xC0, "DATA", 4);

    FILE *fp = fopen(path, "wb");
    if (!fp) return 0;
    size_t wr = fwrite(pe, 1, 0x400, fp);
    fclose(fp);
    return wr == 0x400;
}

static int ptr_is_guest_heap(const void *p)
{
    MEMORY_BASIC_INFORMATION mbi;
    memset(&mbi, 0, sizeof mbi);
    if (!VirtualQuery(p, &mbi, sizeof mbi)) return 0;
    if (mbi.State != MEM_COMMIT) return 0;
    SIZE_T hsz = HeapSize(GetProcessHeap(), 0, p);
    return hsz != (SIZE_T)-1 && hsz > 0;
}

static int g_enum_t_ok, g_enum_n_ok, g_enum_l_ok;
static int g_enum_raise;

static BOOL CALLBACK cb_types_a(HMODULE h, LPSTR type, LONG_PTR p)
{
    (void)h; (void)p;
    if (g_enum_raise) RaiseException(QIP_EXC_CODE, 0, 0, NULL);
    if (((uintptr_t)type >> 16) && strcmp(type, "MYTYPE") == 0 && ptr_is_guest_heap(type))
        g_enum_t_ok = 1;
    return TRUE;
}

static BOOL CALLBACK cb_names_a(HMODULE h, LPCSTR type, LPSTR name, LONG_PTR p)
{
    (void)h; (void)p;
    if (g_enum_raise) RaiseException(QIP_EXC_CODE, 0, 0, NULL);
    if (((uintptr_t)type >> 16) && ((uintptr_t)name >> 16) &&
        strcmp(type, "MYTYPE") == 0 && strcmp(name, "MYNAME") == 0 &&
        ptr_is_guest_heap(type) && ptr_is_guest_heap(name))
        g_enum_n_ok = 1;
    return TRUE;
}

static BOOL CALLBACK cb_langs_a(HMODULE h, LPCSTR type, LPCSTR name, WORD lang, LONG_PTR p)
{
    (void)h; (void)p;
    if (g_enum_raise) RaiseException(QIP_EXC_CODE, 0, 0, NULL);
    if (((uintptr_t)type >> 16) && ((uintptr_t)name >> 16) && lang == 0x0409 &&
        strcmp(type, "MYTYPE") == 0 && strcmp(name, "MYNAME") == 0 &&
        ptr_is_guest_heap(type) && ptr_is_guest_heap(name))
        g_enum_l_ok = 1;
    return TRUE;
}

static void call_enum_langs_a(void *arg)
{
    EnumResourceLanguagesA((HMODULE)arg, "MYTYPE", "MYNAME", cb_langs_a, 0);
}

static void test_h17e7_enum_res_a(const char *tmp_dir)
{
    char path[MAX_PATH];
    snprintf(path, sizeof path, "%s\\h17e7_rsrc.dll", tmp_dir);
    if (!write_rsrc_pe(path)) { CHECK(0, "H17E-7: write_rsrc_pe"); return; }

    HMODULE h = LoadLibraryExA(path, NULL, LOAD_LIBRARY_AS_DATAFILE);
    CHECK(h != NULL, "H17E-7: LoadLibraryExA datafile");
    if (!h) { DeleteFileA(path); return; }

    g_enum_t_ok = g_enum_n_ok = g_enum_l_ok = 0;
    g_enum_raise = 0;
    CHECK(EnumResourceTypesA(h, cb_types_a, 0) && g_enum_t_ok, "H17E-7: EnumResourceTypesA passes guest heap ptr");
    CHECK(EnumResourceNamesA(h, "MYTYPE", cb_names_a, 0) && g_enum_n_ok, "H17E-7: EnumResourceNamesA passes guest heap ptr");
    CHECK(EnumResourceLanguagesA(h, "MYTYPE", "MYNAME", cb_langs_a, 0) && g_enum_l_ok, "H17E-7: EnumResourceLanguagesA passes guest heap ptr");

    /* SEH unwind inside callbacks must not double-free or crash */
    g_enum_raise = 1;
    BOOL rt = EnumResourceTypesA(h, cb_types_a, 0);
    BOOL rn = EnumResourceNamesA(h, "MYTYPE", cb_names_a, 0);
    struct seh_node sn = {0};
    int caught = alim_seh_call(call_enum_langs_a, (void *)h, &sn);
    CHECK(!rt && !rn && caught && sn.code == QIP_EXC_CODE,
          "H17E-7: SEH unwind in EnumResource*A clean (rt=%d rn=%d caught=%d)", rt, rn, caught);

    FreeLibrary(h);
    DeleteFileA(path);
}

/* ================================================================== 4. SIB-ALIM-10: loader long path */
/* Minimal loadable DLL (no imports, no entry point) for long-path LoadLibraryW + GetModuleFileNameA/W */
static int write_min_dll(const WCHAR *path)
{
    BYTE pe[0x400];
    memset(pe, 0, sizeof pe);
    pe[0] = 'M'; pe[1] = 'Z';
    *(uint32_t *)(pe + 0x3C) = 0x80;
    BYTE *nt = pe + 0x80;
    nt[0] = 'P'; nt[1] = 'E';
#ifdef _WIN64
    *(uint16_t *)(nt + 4) = 0x8664;
    *(uint16_t *)(nt + 6) = 1;
    *(uint16_t *)(nt + 20) = 0xF0;
    *(uint16_t *)(nt + 22) = 0x2022;
    BYTE *opt = nt + 24;
    *(uint16_t *)(opt + 0) = 0x20B;
    *(uint64_t *)(opt + 24) = 0x180000000ull;
    *(uint32_t *)(opt + 32) = 0x1000;
    *(uint32_t *)(opt + 36) = 0x200;
    *(uint16_t *)(opt + 40) = 6;
    *(uint16_t *)(opt + 48) = 6;
    *(uint32_t *)(opt + 56) = 0x2000;
    *(uint32_t *)(opt + 60) = 0x200;
    *(uint16_t *)(opt + 68) = 3;
    *(uint16_t *)(opt + 70) = 0x0160; /* DYNAMIC_BASE | NX_COMPAT | HIGH_ENTROPY_VA */
    *(uint32_t *)(opt + 108) = 16;
    BYTE *sec = opt + 0xF0;
#else
    *(uint16_t *)(nt + 4) = 0x014C;
    *(uint16_t *)(nt + 6) = 1;
    *(uint16_t *)(nt + 20) = 0xE0;
    *(uint16_t *)(nt + 22) = 0x2102;
    BYTE *opt = nt + 24;
    *(uint16_t *)(opt + 0) = 0x10B;
    *(uint32_t *)(opt + 28) = 0x10000000u;
    *(uint32_t *)(opt + 32) = 0x1000;
    *(uint32_t *)(opt + 36) = 0x200;
    *(uint16_t *)(opt + 40) = 6;
    *(uint16_t *)(opt + 48) = 6;
    *(uint32_t *)(opt + 56) = 0x2000;
    *(uint32_t *)(opt + 60) = 0x200;
    *(uint16_t *)(opt + 68) = 3;
    *(uint16_t *)(opt + 70) = 0x0140;
    *(uint32_t *)(opt + 92) = 16;
    BYTE *sec = opt + 0xE0;
#endif
    memcpy(sec, ".rdata\0\0", 8);
    *(uint32_t *)(sec + 8) = 0x200;
    *(uint32_t *)(sec + 12) = 0x1000;
    *(uint32_t *)(sec + 16) = 0x200;
    *(uint32_t *)(sec + 20) = 0x200;
    *(uint32_t *)(sec + 36) = 0x40000040;

    HANDLE hf = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE) return 0;
    DWORD wr = 0;
    BOOL ok = WriteFile(hf, pe, sizeof pe, &wr, NULL);
    CloseHandle(hf);
    return ok && wr == sizeof pe;
}

static void test_alim10_long_path_loader(const WCHAR *tmp_w)
{
    WCHAR dir[2048];
    WCHAR levels[16][2048];
    int nlev = 0;
    wcscpy(dir, tmp_w);
    /* Build a nested directory path > 1100 WCHARs (past 1024 and MAX_PATH*4=1040) */
    for (int i = 0; i < 14; i++) {
        WCHAR seg[128];
        swprintf(seg, 128, L"\\long_dir_segment_%02d_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", i);
        wcscat(dir, seg);
        if (!CreateDirectoryW(dir, NULL) && GetLastError() != ERROR_ALREADY_EXISTS) break;
        wcscpy(levels[nlev++], dir);
    }
    WCHAR dll_path[2048];
    swprintf(dll_path, 2048, L"%ls\\longmod_1440.dll", dir);
    size_t want_len = wcslen(dll_path);
    CHECK(want_len > 1100, "SIB-ALIM-10: constructed path len=%u > 1100", (unsigned)want_len);
    if (!write_min_dll(dll_path)) { CHECK(0, "SIB-ALIM-10: write_min_dll failed le=%lu", (unsigned long)GetLastError()); goto cleanup; }

    HMODULE h = LoadLibraryExW(dll_path, NULL, DONT_RESOLVE_DLL_REFERENCES);
    CHECK(h != NULL, "SIB-ALIM-10: LoadLibraryExW >1100-char path le=%lu", (unsigned long)GetLastError());
    if (h) {
        WCHAR got_w[2048];
        char got_a[2048];
        DWORD nw = GetModuleFileNameW(h, got_w, 2048);
        DWORD na = GetModuleFileNameA(h, got_a, 2048);
        CHECK(nw == (DWORD)want_len, "SIB-ALIM-10: GetModuleFileNameW len=%lu want=%u", (unsigned long)nw, (unsigned)want_len);
        CHECK(na == (DWORD)want_len, "SIB-ALIM-10: GetModuleFileNameA len=%lu want=%u (1040-char cap!)", (unsigned long)na, (unsigned)want_len);
        FreeLibrary(h);
    }
    DeleteFileW(dll_path);
cleanup:
    for (int i = nlev - 1; i >= 0; i--) RemoveDirectoryW(levels[i]);
}

/* ================================================================== 5. SIB-ALIM-9: rtl_env & spawn >1M/4M env */
typedef struct { USHORT Length; USHORT MaximumLength; WCHAR *Buffer; } USTR;
typedef NTSTATUS (WINAPI *rtl_qev_t)(const WCHAR *, const WCHAR *, SIZE_T, WCHAR *, SIZE_T, SIZE_T *);
typedef NTSTATUS (WINAPI *rtl_sce_t)(WCHAR *, WCHAR **);

static void test_alim9_env_spawn(const WCHAR *self_exe)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    rtl_qev_t p_qev = (rtl_qev_t)GetProcAddress(nt, "RtlQueryEnvironmentVariable");
    rtl_sce_t p_sce = (rtl_sce_t)GetProcAddress(nt, "RtlSetCurrentEnvironment");
    CHECK(p_qev && p_sce, "SIB-ALIM-9: resolve RtlQueryEnvironmentVariable & RtlSetCurrentEnvironment");
    if (!p_qev || !p_sce) return;

    /* 5a: >4M WCHAR custom environment block (~4.2M WCHARs = ~8.4 MiB) */
    const size_t pad_chars = 4200000u;
    WCHAR *big_env = (WCHAR *)VirtualAlloc(NULL, (pad_chars + 128u) * sizeof(WCHAR), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(big_env != NULL, "SIB-ALIM-9: alloc 4.2M WCHAR env block");
    if (big_env) {
        size_t pos = 0;
        /* ~420 entries of ~10000 chars each: "P000=AAAA...\0" */
        for (int i = 0; i < 420; i++) {
            int hdr = swprintf(big_env + pos, 32, L"P%03d=", i);
            pos += (size_t)hdr;
            for (int k = 0; k < 9990; k++) big_env[pos++] = L'A';
            big_env[pos++] = 0;
        }
        const WCHAR tail[] = L"ALIM_TAIL_4M=PASS_4M";
        memcpy(big_env + pos, tail, sizeof tail);
        pos += (sizeof(tail) / sizeof(WCHAR));
        big_env[pos++] = 0;

        WCHAR val[64] = {0};
        SIZE_T ret = 0;
        NTSTATUS st = p_qev(big_env, L"ALIM_TAIL_4M", 12, val, 64, &ret);
        CHECK(st == 0 && wcscmp(val, L"PASS_4M") == 0,
              "SIB-ALIM-9: RtlQueryEnvironmentVariable >4M WCHARs st=0x%08lx val=%ls", (unsigned long)st, val);
        VirtualFree(big_env, 0, MEM_RELEASE);
    }

    /* 5b: >1M WCHAR parent PEB env block inherited by CreateProcessW(lpEnvironment=NULL) */
    const size_t sp_chars = 1100000u;
    WCHAR *peb_env = (WCHAR *)HeapAlloc(GetProcessHeap(), 0, (sp_chars + 256u) * sizeof(WCHAR));
    CHECK(peb_env != NULL, "SIB-ALIM-9: HeapAlloc 1.1M WCHAR PEB env block");
    if (peb_env) {
        size_t pos = 0;
        /* Preserve SystemRoot/PATH briefly + pad > 1M WCHARs */
        for (int i = 0; i < 110; i++) {
            int hdr = swprintf(peb_env + pos, 32, L"S%03d=", i);
            pos += (size_t)hdr;
            for (int k = 0; k < 9990; k++) peb_env[pos++] = L'B';
            peb_env[pos++] = 0;
        }
        const WCHAR tail[] = L"ALIM_SPAWN_1M=OK_1M";
        memcpy(peb_env + pos, tail, sizeof tail);
        pos += (sizeof(tail) / sizeof(WCHAR));
        peb_env[pos++] = 0;

        WCHAR *old_env = NULL;
        NTSTATUS st = p_sce(peb_env, &old_env);
        CHECK(st == 0, "SIB-ALIM-9: RtlSetCurrentEnvironment >1M WCHARs st=0x%08lx", (unsigned long)st);
        if (st == 0) {
            WCHAR cmd[1024];
            swprintf(cmd, 1024, L"\"%ls\" --child-env", self_exe);
            STARTUPINFOW si;
            PROCESS_INFORMATION pi;
            memset(&si, 0, sizeof si);
            memset(&pi, 0, sizeof pi);
            si.cb = sizeof si;
            BOOL ok = CreateProcessW(self_exe, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
            CHECK(ok, "SIB-ALIM-9: CreateProcessW with >1M parent env le=%lu", (unsigned long)GetLastError());
            if (ok) {
                DWORD wr = WaitForSingleObject(pi.hProcess, 5000);
                DWORD ec = 99;
                GetExitCodeProcess(pi.hProcess, &ec);
                CHECK(wr == WAIT_OBJECT_0 && ec == 0,
                      "SIB-ALIM-9: child inherited ALIM_SPAWN_1M past 1M WCHARs (wr=%lu ec=%lu)", (unsigned long)wr, (unsigned long)ec);
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
            }
            /* Restore original env block */
            if (old_env) {
                WCHAR *discard = NULL;
                p_sce(old_env, &discard);
                if (discard) HeapFree(GetProcessHeap(), 0, discard);
            }
        } else {
            HeapFree(GetProcessHeap(), 0, peb_env);
        }
    }
}

/* ================================================================== 6. SIB-ALIM-15: file_reparse >64 MiB */
static void test_alim15_reparse_65m(const WCHAR *tmp_w)
{
    WCHAR target[MAX_PATH], link[MAX_PATH];
    swprintf(target, MAX_PATH, L"%ls\\rep_target_1440.txt", tmp_w);
    swprintf(link, MAX_PATH, L"%ls\\rep_link_1440.txt", tmp_w);
    HANDLE ht = CreateFileW(target, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (ht != INVALID_HANDLE_VALUE) CloseHandle(ht);
    DeleteFileW(link);

    typedef BOOLEAN (WINAPI *csl_t)(LPCWSTR, LPCWSTR, DWORD);
    csl_t p_csl = (csl_t)GetProcAddress(GetModuleHandleA("kernel32.dll"), "CreateSymbolicLinkW");
    if (!p_csl || !p_csl(link, target, 0)) {
        CHECK(0, "SIB-ALIM-15: CreateSymbolicLinkW le=%lu", (unsigned long)GetLastError());
        DeleteFileW(target);
        return;
    }

    HANDLE hl = CreateFileW(link, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                            OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    CHECK(hl != INVALID_HANDLE_VALUE, "SIB-ALIM-15: open symlink reparse handle le=%lu", (unsigned long)GetLastError());
    if (hl != INVALID_HANDLE_VALUE) {
        LARGE_INTEGER off, np;
        off.QuadPart = 65LL * 1024LL * 1024LL;
        BOOL s1 = SetFilePointerEx(hl, off, &np, FILE_BEGIN);
        BOOL eof_ok = SetEndOfFile(hl);
        CHECK(s1 && eof_ok, "SIB-ALIM-15: SetEndOfFile at 65 MiB (s1=%d eof=%d le=%lu)", s1, eof_ok, (unsigned long)GetLastError());

        const char msg[8] = "ALIM65M";
        DWORD wr = 0, rd = 0;
        BOOL w_ok = WriteFile(hl, msg, 7, &wr, NULL);
        CHECK(w_ok && wr == 7, "SIB-ALIM-15: WriteFile at 65 MiB (w_ok=%d wr=%lu le=%lu)", w_ok, (unsigned long)wr, (unsigned long)GetLastError());

        LARGE_INTEGER fsz;
        fsz.QuadPart = 0;
        CHECK(GetFileSizeEx(hl, &fsz) && fsz.QuadPart == 65LL * 1024LL * 1024LL + 7LL,
              "SIB-ALIM-15: GetFileSizeEx=%lld", (long long)fsz.QuadPart);

        char got[8] = {0};
        SetFilePointerEx(hl, off, NULL, FILE_BEGIN);
        BOOL r_ok = ReadFile(hl, got, 7, &rd, NULL);
        CHECK(r_ok && rd == 7 && memcmp(got, msg, 7) == 0,
              "SIB-ALIM-15: ReadFile at 65 MiB (r_ok=%d rd=%lu got=%.7s)", r_ok, (unsigned long)rd, got);

        /* Review F1: shrink past written data then re-grow must expose zeros (no stale fsz shadow) */
        LARGE_INTEGER sh_off;
        sh_off.QuadPart = 4096;
        CHECK(SetFilePointerEx(hl, sh_off, NULL, FILE_BEGIN) && SetEndOfFile(hl), "SIB-ALIM-15(F1): shrink to 4K");
        CHECK(GetFileSizeEx(hl, &fsz) && fsz.QuadPart == 4096, "SIB-ALIM-15(F1): size after shrink=%lld", (long long)fsz.QuadPart);
        LARGE_INTEGER regrow;
        regrow.QuadPart = 65LL * 1024LL * 1024LL + 7LL;
        CHECK(SetFilePointerEx(hl, regrow, NULL, FILE_BEGIN) && SetEndOfFile(hl), "SIB-ALIM-15(F1): regrow to 65M+7");
        memset(got, 0xCC, sizeof got);
        SetFilePointerEx(hl, off, NULL, FILE_BEGIN);
        CHECK(ReadFile(hl, got, 7, &rd, NULL) && rd == 7 && memcmp(got, "\0\0\0\0\0\0\0", 7) == 0,
              "SIB-ALIM-15(F1): regrown bytes must be zero-filled");

        /* Review F2: FSCTL_DELETE_REPARSE_POINT on 1 GiB sparse symlink completes fast via SEEK_DATA/SEEK_HOLE */
        LARGE_INTEGER off1g;
        off1g.QuadPart = 1024LL * 1024LL * 1024LL;
        const char tag1g[8] = "SPARSE1G";
        CHECK(SetFilePointerEx(hl, off1g, NULL, FILE_BEGIN) && WriteFile(hl, tag1g, 8, &wr, NULL) && wr == 8,
              "SIB-ALIM-15(F2): sparse write at 1 GiB");
        struct { DWORD tag; WORD len; WORD res; } del_rp = { IO_REPARSE_TAG_SYMLINK, 0, 0 };
        DWORD br = 0;
        DWORD t0 = GetTickCount();
        BOOL del_ok = DeviceIoControl(hl, FSCTL_DELETE_REPARSE_POINT, &del_rp, sizeof del_rp, NULL, 0, &br, NULL);
        DWORD dt = GetTickCount() - t0;
        CHECK(del_ok && dt < 2000, "SIB-ALIM-15(F2): delete_reparse on 1 GiB sparse (ok=%d ms=%lu)", del_ok, (unsigned long)dt);
        if (del_ok) {
            CHECK(GetFileSizeEx(hl, &fsz) && fsz.QuadPart == off1g.QuadPart + 8LL,
                  "SIB-ALIM-15(F2): restored 1 GiB size=%lld", (long long)fsz.QuadPart);
            char got1g[8] = {0};
            SetFilePointerEx(hl, off1g, NULL, FILE_BEGIN);
            CHECK(ReadFile(hl, got1g, 8, &rd, NULL) && rd == 8 && memcmp(got1g, tag1g, 8) == 0,
                  "SIB-ALIM-15(F2): restored 1 GiB tail data intact");
        }
        CloseHandle(hl);
    }
    DeleteFileW(link);

    /* Review F7: failed inline WriteFile (unreadable buffer) must not spuriously extend file size */
    if (p_csl(link, target, 0)) {
        HANDLE h2 = CreateFileW(link, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                                OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, NULL);
        if (h2 != INVALID_HANDLE_VALUE) {
            void *na = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
            DWORD wr2 = 0;
            LARGE_INTEGER fsz2; fsz2.QuadPart = -1;
            BOOL w_bad = na ? WriteFile(h2, na, 128, &wr2, NULL) : TRUE;
            CHECK(!w_bad && GetFileSizeEx(h2, &fsz2) && fsz2.QuadPart == 0,
                  "SIB-ALIM-15(F7): failed inline write must leave size=0 (w_bad=%d sz=%lld)", w_bad, (long long)fsz2.QuadPart);
            if (na) VirtualFree(na, 0, MEM_RELEASE);
            CloseHandle(h2);
        }
        DeleteFileW(link);
    }
    DeleteFileW(target);
}

/* ================================================================== 7. SIB-ALIM-13: printf, winsqlite3, opcservices */
static void test_alim13_printf(void)
{
    HMODULE crt = LoadLibraryA("msvcrt.dll");
    typedef int (__cdecl *scprintf_t)(const char *, ...);
    typedef int (__cdecl *scwprintf_t)(const WCHAR *, ...);
    scprintf_t p_sc = (scprintf_t)GetProcAddress(crt, "_scprintf");
    scwprintf_t p_scw = (scwprintf_t)GetProcAddress(crt, "_scwprintf");
    CHECK(p_sc && p_scw, "SIB-ALIM-13(printf): resolve _scprintf/_scwprintf");
    if (p_sc && p_scw) {
        int n1 = p_sc("%70000000s", "x");
        int n2 = p_scw(L"%70000000ls", L"x");
        CHECK(n1 == 70000000, "SIB-ALIM-13(printf): _scprintf 70M -> %d", n1);
        CHECK(n2 == 70000000, "SIB-ALIM-13(printf): _scwprintf 70M -> %d", n2);
    }
}

/* Generate 40 distinct auto_extension callbacks and 260 distinct destructor callbacks */
static volatile int g_ae_calls;
#define DEF_AE_1(n) static int WINAPI ae_cb_##n(void *db, char **err, const void *api) { (void)db; (void)err; (void)api; g_ae_calls++; return 0; }
#define DEF_AE_8(b) DEF_AE_1(b##0) DEF_AE_1(b##1) DEF_AE_1(b##2) DEF_AE_1(b##3) DEF_AE_1(b##4) DEF_AE_1(b##5) DEF_AE_1(b##6) DEF_AE_1(b##7)
DEF_AE_8(0) DEF_AE_8(1) DEF_AE_8(2) DEF_AE_8(3) DEF_AE_8(4)

#define REF_AE_1(n) (void *)ae_cb_##n,
#define REF_AE_8(b) REF_AE_1(b##0) REF_AE_1(b##1) REF_AE_1(b##2) REF_AE_1(b##3) REF_AE_1(b##4) REF_AE_1(b##5) REF_AE_1(b##6) REF_AE_1(b##7)
static void *const g_ae_cbs[40] = { REF_AE_8(0) REF_AE_8(1) REF_AE_8(2) REF_AE_8(3) REF_AE_8(4) };

static volatile int g_dtor_calls;
#define DEF_DT_1(n) static void WINAPI dt_cb_##n(void *p) { (void)p; g_dtor_calls++; }
#define DEF_DT_10(b) DEF_DT_1(b##0) DEF_DT_1(b##1) DEF_DT_1(b##2) DEF_DT_1(b##3) DEF_DT_1(b##4) \
                     DEF_DT_1(b##5) DEF_DT_1(b##6) DEF_DT_1(b##7) DEF_DT_1(b##8) DEF_DT_1(b##9)
#define DEF_DT_100(h) DEF_DT_10(h##0) DEF_DT_10(h##1) DEF_DT_10(h##2) DEF_DT_10(h##3) DEF_DT_10(h##4) \
                      DEF_DT_10(h##5) DEF_DT_10(h##6) DEF_DT_10(h##7) DEF_DT_10(h##8) DEF_DT_10(h##9)
DEF_DT_100(0) DEF_DT_100(1) DEF_DT_10(20) DEF_DT_10(21) DEF_DT_10(22) DEF_DT_10(23) DEF_DT_10(24) DEF_DT_10(25)
#define REF_DT_1(n) (void *)dt_cb_##n,
#define REF_DT_10(b) REF_DT_1(b##0) REF_DT_1(b##1) REF_DT_1(b##2) REF_DT_1(b##3) REF_DT_1(b##4) \
                     REF_DT_1(b##5) REF_DT_1(b##6) REF_DT_1(b##7) REF_DT_1(b##8) REF_DT_1(b##9)
#define REF_DT_100(h) REF_DT_10(h##0) REF_DT_10(h##1) REF_DT_10(h##2) REF_DT_10(h##3) REF_DT_10(h##4) \
                      REF_DT_10(h##5) REF_DT_10(h##6) REF_DT_10(h##7) REF_DT_10(h##8) REF_DT_10(h##9)
static void *const g_dt_cbs[260] = {
    REF_DT_100(0) REF_DT_100(1) REF_DT_10(20) REF_DT_10(21) REF_DT_10(22) REF_DT_10(23) REF_DT_10(24) REF_DT_10(25)
};

static void test_alim13_winsqlite3(void)
{
    HMODULE sq = LoadLibraryA("winsqlite3.dll");
    CHECK(sq != NULL, "SIB-ALIM-13(winsqlite3): LoadLibraryA winsqlite3.dll");
    if (!sq) return;

    typedef void *(WINAPI *sq_m64_t)(uint64_t);
    typedef void (WINAPI *sq_free_t)(void *);
    typedef char *(__cdecl *sq_mprintf_t)(const char *, ...);
    typedef int (WINAPI *sq_ae_t)(void *);
    typedef void (WINAPI *sq_rae_t)(void);
    typedef int (WINAPI *sq_open_t)(const char *, void **);
    typedef int (WINAPI *sq_close_t)(void *);
    typedef int (WINAPI *sq_prep_t)(void *, const char *, int, void **, const char **);
    typedef int (WINAPI *sq_bind_t)(void *, int, const char *, int, void *);
    typedef int (WINAPI *sq_fin_t)(void *);

    sq_m64_t p_m64 = (sq_m64_t)GetProcAddress(sq, "sqlite3_malloc64");
    sq_free_t p_free = (sq_free_t)GetProcAddress(sq, "sqlite3_free");
    sq_mprintf_t p_mp = (sq_mprintf_t)GetProcAddress(sq, "sqlite3_mprintf");
    sq_ae_t p_ae = (sq_ae_t)GetProcAddress(sq, "sqlite3_auto_extension");
    sq_rae_t p_rae = (sq_rae_t)GetProcAddress(sq, "sqlite3_reset_auto_extension");
    sq_open_t p_open = (sq_open_t)GetProcAddress(sq, "sqlite3_open");
    sq_close_t p_close = (sq_close_t)GetProcAddress(sq, "sqlite3_close");
    sq_prep_t p_prep = (sq_prep_t)GetProcAddress(sq, "sqlite3_prepare_v2");
    sq_bind_t p_bind = (sq_bind_t)GetProcAddress(sq, "sqlite3_bind_text");
    sq_fin_t p_fin = (sq_fin_t)GetProcAddress(sq, "sqlite3_finalize");
    CHECK(p_m64 && p_free && p_mp && p_ae && p_rae && p_open && p_close && p_prep && p_bind && p_fin,
          "SIB-ALIM-13(winsqlite3): resolve exports");
    if (!p_m64 || !p_free || !p_mp || !p_ae || !p_rae || !p_open || !p_close || !p_prep || !p_bind || !p_fin) return;

    /* 7a: sqlite3_malloc64 > 256 MiB */
    const uint64_t sz257 = 257ull * 1024ull * 1024ull;
    BYTE *p = (BYTE *)p_m64(sz257);
    CHECK(p != NULL, "SIB-ALIM-13(winsqlite3): sqlite3_malloc64(257 MiB)");
    if (p) {
        p[0] = 0x5A;
        p[sz257 - 1] = 0xA5;
        CHECK(p[0] == 0x5A && p[sz257 - 1] == 0xA5, "SIB-ALIM-13(winsqlite3): 257 MiB readback");
        p_free(p);
    }

    /* 7b: sqlite3_mprintf > 1 MiB field & > 8 MiB total */
    size_t flen = 1500000u;
    char *s = (char *)malloc(flen + 1);
    if (s) {
        memset(s, 'Z', flen);
        s[flen] = 0;
        char *res = p_mp("%s%s%s%s%s%s", s, s, s, s, s, s); /* 9,000,000 bytes > 8 MiB */
        CHECK(res != NULL && strlen(res) == 6u * flen,
              "SIB-ALIM-13(winsqlite3): mprintf 9M len=%lu", res ? (unsigned long)strlen(res) : 0ul);
        if (res) p_free(res);
        /* Review F4: %Q formatting > 1 MiB via TryBuf (with embedded quotes doubled) */
        s[0] = '\''; s[flen - 1] = '\'';
        char *qres = p_mp("%Q", s);
        CHECK(qres != NULL && strlen(qres) == flen + 4u && qres[0] == '\'' && qres[1] == '\'' && qres[2] == '\'',
              "SIB-ALIM-13(F4): mprintf %%Q >1M len=%lu", qres ? (unsigned long)strlen(qres) : 0ul);
        if (qres) p_free(qres);
        free(s);
    }

    /* 7c: > 32 auto_extensions AND invoke all 40 3-arg W^X trampolines via sqlite3_open (Review F6) */
    g_ae_calls = 0;
    int ae_ok = 1;
    for (int i = 0; i < 40; i++) {
        if (p_ae(g_ae_cbs[i]) != 0) { ae_ok = 0; break; }
    }
    void *ae_db = NULL;
    int ae_open = p_open(":memory:", &ae_db);
    if (ae_db) p_close(ae_db);
    p_rae();
    CHECK(ae_ok && ae_open == 0 && g_ae_calls == 40,
          "SIB-ALIM-13(winsqlite3/F6): 40 distinct auto_extensions invoked (ok=%d open=%d calls=%d)",
          ae_ok, ae_open, g_ae_calls);

    /* 7d: > 256 distinct bind destructors */
    void *db = NULL, *stmt = NULL;
    if (p_open(":memory:", &db) == 0 && p_prep(db, "SELECT ?", -1, &stmt, NULL) == 0) {
        g_dtor_calls = 0;
        int dt_ok = 1;
        for (int i = 0; i < 260; i++) {
            if (p_bind(stmt, 1, "x", 1, g_dt_cbs[i]) != 0) { dt_ok = 0; break; }
        }
        p_fin(stmt);
        p_close(db);
        CHECK(dt_ok && g_dtor_calls == 260,
              "SIB-ALIM-13(winsqlite3): 260 distinct bind destructors (ok=%d calls=%d)", dt_ok, g_dtor_calls);
    } else {
        CHECK(0, "SIB-ALIM-13(winsqlite3): open/prepare :memory:");
    }
}

/* OPC minimal COM vtables */
static const GUID CLSID_OpcFactory_t = { 0x6B2D6BA0, 0x9F3E, 0x4F27, { 0x92,0x0B,0x31,0x3C,0xC4,0x26,0xA3,0x9E } };
static const GUID IID_IOpcFactory_t  = { 0x6D0B4446, 0xCD73, 0x4AB3, { 0x94,0xF4,0x8C,0xCD,0xF6,0x11,0x61,0x54 } };

typedef struct IOpcPartUri_t IOpcPartUri_t;
typedef struct IOpcPart_t IOpcPart_t;
typedef struct IOpcPartSet_t IOpcPartSet_t;
typedef struct IOpcPackage_t IOpcPackage_t;
typedef struct IOpcFactory_t IOpcFactory_t;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(IOpcFactory_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IOpcFactory_t *);
    ULONG   (WINAPI *Release)(IOpcFactory_t *);
    HRESULT (WINAPI *CreatePackageRootUri)(IOpcFactory_t *, void **);
    HRESULT (WINAPI *CreatePartUri)(IOpcFactory_t *, LPCWSTR, IOpcPartUri_t **);
    HRESULT (WINAPI *CreateStreamOnFile)(IOpcFactory_t *, LPCWSTR, DWORD, SECURITY_ATTRIBUTES *, DWORD, IStream **);
    HRESULT (WINAPI *CreatePackage)(IOpcFactory_t *, IOpcPackage_t **);
} IOpcFactoryVtbl_t;
struct IOpcFactory_t { const IOpcFactoryVtbl_t *lpVtbl; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(IOpcPackage_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IOpcPackage_t *);
    ULONG   (WINAPI *Release)(IOpcPackage_t *);
    HRESULT (WINAPI *GetPartSet)(IOpcPackage_t *, IOpcPartSet_t **);
} IOpcPackageVtbl_t;
struct IOpcPackage_t { const IOpcPackageVtbl_t *lpVtbl; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(IOpcPartSet_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IOpcPartSet_t *);
    ULONG   (WINAPI *Release)(IOpcPartSet_t *);
    HRESULT (WINAPI *GetPart)(IOpcPartSet_t *, IOpcPartUri_t *, IOpcPart_t **);
    HRESULT (WINAPI *CreatePart)(IOpcPartSet_t *, IOpcPartUri_t *, LPCWSTR, int, IOpcPart_t **);
} IOpcPartSetVtbl_t;
struct IOpcPartSet_t { const IOpcPartSetVtbl_t *lpVtbl; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(IOpcPart_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IOpcPart_t *);
    ULONG   (WINAPI *Release)(IOpcPart_t *);
    HRESULT (WINAPI *GetRelationshipSet)(IOpcPart_t *, void **);
    HRESULT (WINAPI *GetContentStream)(IOpcPart_t *, IStream **);
} IOpcPartVtbl_t;
struct IOpcPart_t { const IOpcPartVtbl_t *lpVtbl; };

static void test_alim13_opcservices(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "SIB-ALIM-13(opc): CoInitializeEx hr=0x%08lx", (unsigned long)hr);
    IOpcFactory_t *fac = NULL;
    hr = CoCreateInstance(&CLSID_OpcFactory_t, NULL, CLSCTX_INPROC_SERVER, &IID_IOpcFactory_t, (void **)&fac);
    CHECK(SUCCEEDED(hr) && fac, "SIB-ALIM-13(opc): CoCreateInstance hr=0x%08lx", (unsigned long)hr);
    if (!fac) { CoUninitialize(); return; }

    IOpcPackage_t *pkg = NULL;
    IOpcPartSet_t *ps = NULL;
    IOpcPartUri_t *uri = NULL;
    IOpcPart_t *part = NULL;
    IStream *st = NULL;

    if (SUCCEEDED(fac->lpVtbl->CreatePackage(fac, &pkg)) &&
        SUCCEEDED(pkg->lpVtbl->GetPartSet(pkg, &ps)) &&
        SUCCEEDED(fac->lpVtbl->CreatePartUri(fac, L"/big.bin", &uri)) &&
        SUCCEEDED(ps->lpVtbl->CreatePart(ps, uri, L"application/octet-stream", 0, &part)) &&
        SUCCEEDED(part->lpVtbl->GetContentStream(part, &st))) {
        ULARGE_INTEGER sz;
        sz.QuadPart = 257ull * 1024ull * 1024ull;
        hr = IStream_SetSize(st, sz);
        CHECK(SUCCEEDED(hr), "SIB-ALIM-13(opc): PartContentStream::SetSize(257 MiB) hr=0x%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr)) {
            LARGE_INTEGER off;
            off.QuadPart = (LONGLONG)(sz.QuadPart - 8);
            IStream_Seek(st, off, STREAM_SEEK_SET, NULL);
            ULONG wr = 0, rd = 0;
            const char tag[8] = "OPC257M";
            char got[8] = {0};
            HRESULT hw = IStream_Write(st, tag, 7, &wr);
            IStream_Seek(st, off, STREAM_SEEK_SET, NULL);
            HRESULT hr2 = IStream_Read(st, got, 7, &rd);
            CHECK(SUCCEEDED(hw) && wr == 7 && SUCCEEDED(hr2) && rd == 7 && memcmp(got, tag, 7) == 0,
                  "SIB-ALIM-13(opc): 257 MiB tail write/read (hw=0x%lx hr2=0x%lx)", (unsigned long)hw, (unsigned long)hr2);
            sz.QuadPart = 0;
            IStream_SetSize(st, sz);
        }
    } else {
        CHECK(0, "SIB-ALIM-13(opc): setup package/part/stream");
    }

    if (st) IStream_Release(st);
    if (part) part->lpVtbl->Release(part);
    if (uri) ((IUnknown *)uri)->lpVtbl->Release((IUnknown *)uri);
    if (ps) ps->lpVtbl->Release(ps);
    if (pkg) pkg->lpVtbl->Release(pkg);
    fac->lpVtbl->Release(fac);
    CoUninitialize();
}

int main(int argc, char **argv)
{
    if (argc >= 2 && strcmp(argv[1], "--child-env") == 0) {
        /* Read live PEB->ProcessParameters->Environment via RtlQueryEnvironmentVariable
         * (isolates spawn.cpp + rtl_env.cpp from process_env.cpp's separate 1M cap). */
#ifdef _WIN64
        const uint8_t *peb = (const uint8_t *)__readgsqword(0x60);
        const uint8_t *pp = *(const uint8_t *const *)(peb + 0x20);
        const WCHAR *envp = pp ? *(const WCHAR *const *)(pp + 0x80) : NULL;
#else
        const uint8_t *peb = (const uint8_t *)(uintptr_t)__readfsdword(0x30);
        const uint8_t *pp = *(const uint8_t *const *)(peb + 0x10);
        const WCHAR *envp = pp ? *(const WCHAR *const *)(pp + 0x48) : NULL;
#endif
        rtl_qev_t p_qev = (rtl_qev_t)GetProcAddress(GetModuleHandleA("ntdll.dll"), "RtlQueryEnvironmentVariable");
        WCHAR buf[64] = {0};
        SIZE_T ret = 0;
        if (!envp || !p_qev) return 2;
        NTSTATUS st = p_qev(envp, L"ALIM_SPAWN_1M", 13, buf, 64, &ret);
        return (st == 0 && wcscmp(buf, L"OK_1M") == 0) ? 0 : 1;
    }

    char tmp_a[MAX_PATH];
    WCHAR tmp_w[MAX_PATH], self_w[MAX_PATH];
    GetTempPathA(MAX_PATH, tmp_a);
    GetTempPathW(MAX_PATH, tmp_w);
    GetModuleFileNameW(NULL, self_w, MAX_PATH);
    size_t la = strlen(tmp_a);
    if (la && (tmp_a[la - 1] == '\\' || tmp_a[la - 1] == '/')) tmp_a[la - 1] = 0;
    size_t lw = wcslen(tmp_w);
    if (lw && (tmp_w[lw - 1] == L'\\' || tmp_w[lw - 1] == L'/')) tmp_w[lw - 1] = 0;

    test_h17e3_qip();
    test_h17e3_loader_hooks();
    test_h17e7_enum_res_a(tmp_a);
    test_alim10_long_path_loader(tmp_w);
    test_alim9_env_spawn(self_w);
    test_alim15_reparse_65m(tmp_w);
    test_alim13_printf();
    test_alim13_winsqlite3();
    test_alim13_opcservices();

    printf("test_alim_envldr_1440: pass=%d fail=%d\n", g_pass, g_fail);
    if (g_fail == 0) {
        printf("TEST_ALIM_ENVLDR_1440 OK\n");
        return 0;
    }
    return 1;
}
