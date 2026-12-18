/*
 * sweep110_oracle.c - Wave #25 Sweep Pack 110:
 *                     Win11 26100 _HEAP / PEB / TEB / LDR / Loader-Lifecycle /
 *                     Nt* Out-Pointer Preservation / Builtin PE & Affinity Parity
 *                     (5 domains x 200 steps = 1,000 stateful Win11 26100 probes)
 *
 * Five stateful domains (200 x 5 = 1,000 steps), headless, offline, deterministic:
 *   1. fuzz.s110_heap_peb       (200 steps): PEB->ProcessHeap & HeapCreate _HEAP raw offsets,
 *                                            LFH sync, PEB->ProcessHeaps growth past 16 heaps,
 *                                            HeapWalk/HeapValidate, RtlQueryProcessHeapInformation.
 *   2. fuzz.s110_peb_teb_ldr    (200 steps): PEB->Ldr, LDR_DATA_TABLE_ENTRY fields & DdagNode,
 *                                            VirtualQuery(MEM_COMMIT/MEM_IMAGE) on Ldr/LoaderLock/
 *                                            FastPebLock, TEB TlsExpansionSlots/ReservedForOle/
 *                                            CurrentLocale, KUSER.TimeZoneId, pGdiSharedHandleTable.
 *   3. fuzz.s110_ldr_lifecycle  (200 steps): Dynamic DLL DllMain lpvReserved==NULL, PEB->
 *                                            PostProcessInitRoutine slot, SKIP_THREAD_ATTACH
 *                                            static .tls access, LdrShutdownThread FLS ordering,
 *                                            LdrRegisterDllNotification, GetModuleInformation,
 *                                            ImageRvaToSection(kernel32, DIR_IMPORT).
 *   4. fuzz.s110_nt_outptr      (200 steps): All 14 Nt* out-pointer-preservation syscalls
 *                                            (sentinel preservation on failure + STATUS_ACCESS_VIOLATION
 *                                            on PAGE_NOACCESS out-ptr + NULL out-ptr + valid calls).
 *   5. fuzz.s110_pe_affinity    (200 steps): Builtin PE integrity (ntdll/kernelbase/kernel32/user32/
 *                                            mscoree/taskschd), x64 RtlLookupFunctionEntry on
 *                                            PEB->KernelCallbackTable[0], GetProcessAffinityMask,
 *                                            NtQueryInformationProcess(ProcessBasicInformation).
 *
 * Static imports: ONLY kernel32.dll + CRT (all other DLLs via LoadLibraryA/GetProcAddress).
 * Compiles cleanly with MSVC (/O2 /std:c11) and MinGW-w64 (x64 & x86, -O2 -Wall -Wextra -Werror).
 */

#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <setjmp.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#if defined(_MSC_VER) && defined(_M_IX86)
#pragma optimize("y", off)
#endif

#ifdef _MSC_VER
#define SW_NOINLINE __declspec(noinline)
#else
#define SW_NOINLINE __attribute__((noinline))
#endif

static uint64_t g_rng = 1;

static uint64_t rng_next(void)
{
    uint64_t x = g_rng;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    g_rng = x;
    return x * 0x2545F4914F6CDD1DULL;
}

static uint32_t rng_u32(uint32_t bound)
{
    return (uint32_t)(rng_next() % (uint64_t)bound);
}

static void step_seed(uint64_t dom, int step)
{
    g_rng = dom ^ ((uint64_t)(step + 1) * 0x9E3779B97F4A7C15ULL);
    if (!g_rng) g_rng = 1;
    (void)rng_next();
    (void)rng_next();
}

static void emit(const char *key, const char *val, const char *err, const char *extra)
{
    printf("%s\t%s\t%s\t%s\n", key, val, err, extra);
}

static int step_catch(DWORD c)
{
    if (c == EXCEPTION_STACK_OVERFLOW || c == EXCEPTION_BREAKPOINT ||
        c == EXCEPTION_SINGLE_STEP || c == EXCEPTION_GUARD_PAGE)
        return 0;
    if ((c & 0xE0000000u) == 0xC0000000u) return 1;
    if ((c & 0xF0000000u) == 0x80000000u) return 1;
    if (c >= 1u && c <= 0xFFFFu) return 1;
    return 0;
}

static void step_exc(const char *key, DWORD code)
{
    char v[24];
    snprintf(v, sizeof(v), "exc:%08lX", (unsigned long)code);
    emit(key, v, "0", "-");
}

#ifdef _MSC_VER
#define STEP_TRY __try { for (int once_ = 1; once_; once_ = 0) {
#define STEP_END(k) } } __except (step_catch(GetExceptionCode()) ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) \
    { step_exc(k, GetExceptionCode()); }
#define GUARD_TRY __try { for (int gonce_ = 1; gonce_; gonce_ = 0) {
#define GUARD_END } } __except (step_catch(GetExceptionCode()) ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) {}
#else
static volatile LONG g_step_armed;
static volatile DWORD g_step_code;
static DWORD g_main_tid;
static jmp_buf g_step_jb;

static LONG CALLBACK step_veh(EXCEPTION_POINTERS *ep)
{
    DWORD c = ep->ExceptionRecord->ExceptionCode;
    if (!g_step_armed || !step_catch(c) || GetCurrentThreadId() != g_main_tid) return EXCEPTION_CONTINUE_SEARCH;
    g_step_armed = 0;
    g_step_code = c;
    longjmp(g_step_jb, 1);
}
#define STEP_TRY if (setjmp(g_step_jb) == 0) { g_step_armed = 1; for (int once_ = 1; once_; once_ = 0) {
#define STEP_END(k) } g_step_armed = 0; } else step_exc(k, g_step_code);
#define GUARD_TRY if (setjmp(g_step_jb) == 0) { g_step_armed = 1; for (int gonce_ = 1; gonce_; gonce_ = 0) {
#define GUARD_END } g_step_armed = 0; }
#endif

#define LOAD(mod, fn) do { FARPROC fp_ = (mod) ? GetProcAddress((mod), #fn) : NULL; \
                           memcpy(&p_##fn, &fp_, sizeof(fp_)); } while (0)
#define H(x) ((unsigned long)(x))

static HMODULE g_ntdll;
static HMODULE g_kernel32;
static HMODULE g_ole32;
static HMODULE g_gdi32;
static HMODULE g_psapi;
static HMODULE g_dbghelp;
static HRESULT (WINAPI *p_CoInitializeEx)(LPVOID, DWORD);
static void    (WINAPI *p_CoUninitialize)(void);

static WCHAR g_scratch_w[MAX_PATH];
static WCHAR g_dyn_dll_w[MAX_PATH];

static inline BYTE *get_teb(void) { return (BYTE *)NtCurrentTeb(); }
static inline BYTE *get_peb(void)
{
#ifdef _WIN64
    return *(BYTE **)(get_teb() + 0x60u);
#else
    return *(BYTE **)(get_teb() + 0x30u);
#endif
}

static inline uint32_t rd32(const void *base, unsigned off) { return *(const volatile uint32_t *)((const BYTE *)base + off); }
static inline uint16_t rd16(const void *base, unsigned off) { return *(const volatile uint16_t *)((const BYTE *)base + off); }
static inline uint8_t  rd8(const void *base, unsigned off)  { return *(const volatile uint8_t  *)((const BYTE *)base + off); }
static inline void    *rdptr(const void *base, unsigned off){ return *(void *const volatile *)((const BYTE *)base + off); }

#ifdef _WIN64
#define PEB_LDR_OFF           0x018u
#define PEB_PROC_HEAP_OFF     0x030u
#define PEB_FAST_LOCK_OFF     0x038u
#define PEB_KCB_TABLE_OFF     0x058u
#define PEB_NUM_HEAPS_OFF     0x0E8u
#define PEB_MAX_HEAPS_OFF     0x0ECu
#define PEB_PROC_HEAPS_OFF    0x0F0u
#define PEB_GDI_TABLE_OFF     0x0F8u
#define PEB_LOADER_LOCK_OFF   0x110u
#define PEB_POST_INIT_OFF     0x230u

#define TEB_TLS_PTR_OFF       0x058u
#define TEB_CUR_LOCALE_OFF    0x108u
#define TEB_RES_OLE_OFF       0x1758u
#define TEB_TLS_EXP_OFF       0x1780u
#define TEB_FLS_SLOTS_OFF     0x17C8u
#define TEB_SAME_FLAGS_OFF    0x17EEu

#define HEAP_SEG_SIG_OFF      0x010u
#define HEAP_SEG_ENTRY_OFF    0x018u
#define HEAP_HEAP_OFF         0x028u
#define HEAP_BASE_OFF         0x030u
#define HEAP_FLAGS_OFF        0x070u
#define HEAP_FORCEFLAGS_OFF   0x074u
#define HEAP_ENCODE_MASK_OFF  0x07Cu
#define HEAP_ENCODING_OFF     0x080u
#define HEAP_VM_THRESH_OFF    0x094u
#define HEAP_SIG_OFF          0x098u
#define HEAP_LIST_IDX_OFF     0x0D0u
#define HEAP_VALLOC_LIST_OFF  0x110u
#define HEAP_SEG_LIST_OFF     0x120u
#define HEAP_FREE_LIST_OFF    0x150u
#define HEAP_FE_TYPE_OFF      0x1A2u
#else
#define PEB_LDR_OFF           0x00Cu
#define PEB_PROC_HEAP_OFF     0x018u
#define PEB_FAST_LOCK_OFF     0x01Cu
#define PEB_KCB_TABLE_OFF     0x02Cu
#define PEB_NUM_HEAPS_OFF     0x088u
#define PEB_MAX_HEAPS_OFF     0x08Cu
#define PEB_PROC_HEAPS_OFF    0x090u
#define PEB_GDI_TABLE_OFF     0x094u
#define PEB_LOADER_LOCK_OFF   0x0A0u
#define PEB_POST_INIT_OFF     0x14Cu

#define TEB_TLS_PTR_OFF       0x02Cu
#define TEB_CUR_LOCALE_OFF    0x0C4u
#define TEB_RES_OLE_OFF       0xF80u
#define TEB_TLS_EXP_OFF       0xF94u
#define TEB_FLS_SLOTS_OFF     0xFB4u
#define TEB_SAME_FLAGS_OFF    0xFCAu

#define HEAP_SEG_SIG_OFF      0x008u
#define HEAP_SEG_ENTRY_OFF    0x010u
#define HEAP_HEAP_OFF         0x018u
#define HEAP_BASE_OFF         0x01Cu
#define HEAP_FLAGS_OFF        0x040u
#define HEAP_FORCEFLAGS_OFF   0x044u
#define HEAP_ENCODE_MASK_OFF  0x04Cu
#define HEAP_ENCODING_OFF     0x050u
#define HEAP_VM_THRESH_OFF    0x05Cu
#define HEAP_SIG_OFF          0x060u
#define HEAP_LIST_IDX_OFF     0x07Cu
#define HEAP_VALLOC_LIST_OFF  0x09Cu
#define HEAP_SEG_LIST_OFF     0x0A4u
#define HEAP_FREE_LIST_OFF    0x0C0u
#define HEAP_FE_TYPE_OFF      0x0EAu
#endif

typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } S110_USTR;
typedef struct {
    LIST_ENTRY Modules;
    PVOID ServiceTagList;
    LONG LoadCount;
    ULONG LoadWhileUnloadingCount;
    ULONG LowestLink;
#ifdef _WIN64
    ULONG pad0;
#endif
    PVOID DependenciesTail;
    PVOID IncomingDependenciesTail;
    LONG State;
} S110_DDAG;

typedef struct {
    LIST_ENTRY InLoadOrderLinks, InMemoryOrderLinks, InInitializationOrderLinks;
    PVOID DllBase, EntryPoint;
    ULONG SizeOfImage;
#ifdef _WIN64
    ULONG pad0;
#endif
    S110_USTR FullDllName, BaseDllName;
    ULONG Flags;
    USHORT LoadCount, TlsIndex;
    LIST_ENTRY HashLinks;
    ULONG TimeDateStamp;
#ifdef _WIN64
    ULONG pad1;
#endif
    PVOID EntryPointActivationContext;
    PVOID Lock;
    S110_DDAG *DdagNode;
    LIST_ENTRY NodeModuleLink;
    PVOID LoadContext, ParentDllBase, SwitchBackContext;
    PVOID BaseAddrNode[3];
    PVOID MapInfoNode[3];
    ULONG_PTR OriginalBase;
    LONGLONG LoadTime;
    ULONG BaseNameHashValue;
    ULONG LoadReason;
} S110_LDR_ENT;

typedef struct {
    ULONG Length;
    BOOLEAN Initialized;
    BYTE pad0[3];
    PVOID SsHandle;
    LIST_ENTRY InLoadOrderModuleList, InMemoryOrderModuleList, InInitializationOrderModuleList;
    PVOID EntryInProgress;
    BOOLEAN ShutdownInProgress;
    BYTE pad1[3];
#ifdef _WIN64
    ULONG pad2;
#endif
    HANDLE ShutdownThreadId;
} S110_PEB_LDR;

static S110_LDR_ENT *find_ldr_entry(PVOID base)
{
    S110_PEB_LDR *ldr = (S110_PEB_LDR *)rdptr(get_peb(), PEB_LDR_OFF);
    LIST_ENTRY *head, *e;
    if (!ldr) return NULL;
    head = &ldr->InLoadOrderModuleList;
    for (e = head->Flink; e && e != head; e = e->Flink) {
        S110_LDR_ENT *le = (S110_LDR_ENT *)((BYTE *)e - offsetof(S110_LDR_ENT, InLoadOrderLinks));
        if (le->DllBase == base) return le;
    }
    return NULL;
}

static void delete_dir_files(const WCHAR *dir)
{
    WCHAR pat[MAX_PATH], path[MAX_PATH];
    WIN32_FIND_DATAW fd;
    HANDLE h;
    if (!dir || !dir[0]) return;
    _snwprintf(pat, MAX_PATH, L"%s\\*", dir);
    pat[MAX_PATH - 1] = 0;
    h = FindFirstFileW(pat, &fd);
    if (h != INVALID_HANDLE_VALUE) {
        do {
            if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
            _snwprintf(path, MAX_PATH, L"%s\\%s", dir, fd.cFileName);
            path[MAX_PATH - 1] = 0;
            DeleteFileW(path);
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }
    RemoveDirectoryW(dir);
}

static void common_init(void)
{
    WCHAR tmp[MAX_PATH];
    tmp[0] = 0;
    GetTempPathW(MAX_PATH, tmp);
    _snwprintf(g_scratch_w, MAX_PATH, L"%ssw110_%lu", tmp, (unsigned long)GetCurrentProcessId());
    g_scratch_w[MAX_PATH - 1] = 0;
    CreateDirectoryW(g_scratch_w, NULL);

    g_ntdll    = GetModuleHandleA("ntdll.dll");
    g_kernel32 = GetModuleHandleA("kernel32.dll");
    g_ole32    = LoadLibraryA("ole32.dll");
    g_gdi32    = LoadLibraryA("gdi32.dll");
    g_psapi    = LoadLibraryA("psapi.dll");
    g_dbghelp  = LoadLibraryA("dbghelp.dll");
    LOAD(g_ole32, CoInitializeEx);
    LOAD(g_ole32, CoUninitialize);
    if (p_CoInitializeEx) p_CoInitializeEx(NULL, 0u /* COINIT_MULTITHREADED */);
}

static void common_cleanup(void)
{
    if (p_CoUninitialize) p_CoUninitialize();
    delete_dir_files(g_scratch_w);
}

typedef void (*SW_STEPFN)(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *out, size_t cap);

static void run_domain(const char *dom, uint64_t seed, uint32_t nops, int ok, const char *stage, SW_STEPFN fn)
{
    volatile int step;
    for (step = 0; step < 200; step++) {
        char k[64], v[360];
        snprintf(k, sizeof(k), "fuzz.%s.%03d", dom, step);
        step_seed(seed, step);
        {
            volatile uint32_t op = rng_u32(nops), a = rng_u32(65536), b = rng_u32(65536), c = rng_u32(65536), d = rng_u32(65536);
            STEP_TRY
            if (!ok) { emit(k, stage, "0", "-"); continue; }
            v[0] = 0;
            fn(op, a, b, c, d, v, sizeof(v));
            emit(k, v, "0", "-");
            STEP_END(k)
        }
    }
}

/* ============================================================================
 * DOMAIN 1: fuzz.s110_heap_peb (200 steps)
 *           _HEAP raw header prefix, LFH, PEB->ProcessHeaps (>16 heaps), HeapWalk
 * ============================================================================ */

typedef struct {
    HANDLE sec_client; void *view_client, *view_target; ULONG_PTR delta;
    HANDLE ep_client, ep_target, target_pid, target_thread;
    ULONG flags; SIZE_T offset_free, commit_sz, view_sz;
    void *modules, *backtraces, *heaps, *locks;
    void *specific_heap; HANDLE target_proc; void *verifier, *proc_heap;
    HANDLE cs_handle, cs_owner; void *reserved[4];
} S110_RTL_DBGBUF;

typedef struct {
    void *base; ULONG flags; USHORT overhead, bt_idx;
    SIZE_T allocated, committed;
    ULONG ntags, nentries, npseudo, pseudo_gran;
    ULONG reserved[5]; void *tags, *blocks;
} S110_RTL_HEAPINFO;

typedef struct { ULONG count; S110_RTL_HEAPINFO heaps[1]; } S110_RTL_PROCHEAPS;

static S110_RTL_DBGBUF *(WINAPI *p_RtlCreateQueryDebugBuffer)(ULONG, BOOLEAN);
static LONG             (WINAPI *p_RtlDestroyQueryDebugBuffer)(S110_RTL_DBGBUF *);
static LONG             (WINAPI *p_RtlQueryProcessHeapInformation)(S110_RTL_DBGBUF *);

static int list_ring_valid(const void *p)
{
    const LIST_ENTRY *h = (const LIST_ENTRY *)p;
    return (h && h->Flink && h->Blink && h->Flink->Blink == h && h->Blink->Flink == h) ? 1 : 0;
}

static unsigned heap_hdr_mask(HANDLE h)
{
    unsigned m = 0;
    const LIST_ENTRY *sl = (const LIST_ENTRY *)((const BYTE *)h + HEAP_SEG_LIST_OFF);
    const LIST_ENTRY *se = (const LIST_ENTRY *)((const BYTE *)h + HEAP_SEG_ENTRY_OFF);
    if (rd32(h, HEAP_SEG_SIG_OFF) == 0xFFEEFFEEu) m |= 1u << 0;
    if (rd32(h, HEAP_SIG_OFF) == 0xEEFFEEFFu)     m |= 1u << 1;
    if (rdptr(h, HEAP_HEAP_OFF) == h)             m |= 1u << 2;
    if (rdptr(h, HEAP_BASE_OFF) == h)             m |= 1u << 3;
    if (rd32(h, HEAP_ENCODE_MASK_OFF) == 0x00100000u) m |= 1u << 4;
    if (rdptr(h, HEAP_ENCODING_OFF) != NULL)      m |= 1u << 5;
    if (rd32(h, HEAP_VM_THRESH_OFF) == 0xFE00u)   m |= 1u << 6;
    if (list_ring_valid(sl))                      m |= 1u << 7;
    if (sl->Flink == se && se->Blink == sl)       m |= 1u << 8;
    if (list_ring_valid((const BYTE *)h + HEAP_VALLOC_LIST_OFF)) m |= 1u << 9;
    if (list_ring_valid((const BYTE *)h + HEAP_FREE_LIST_OFF))   m |= 1u << 10;
    return m;
}

static void d1_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *out, size_t cap)
{
    (void)b; (void)c; (void)d;
    BYTE *peb = get_peb();
    HANDLE ph = GetProcessHeap();
    switch (op) {
    case 0: { /* PEB->ProcessHeap raw _HEAP header invariants */
        int peb_eq = (ph != NULL && ph == rdptr(peb, PEB_PROC_HEAP_OFF)) ? 1 : 0;
        unsigned m = ph ? heap_hdr_mask(ph) : 0u;
        uint32_t fl = ph ? rd32(ph, HEAP_FLAGS_OFF) : 0u;
        uint32_t ffl = ph ? rd32(ph, HEAP_FORCEFLAGS_OFF) : 0u;
        uint16_t idx = ph ? rd16(ph, HEAP_LIST_IDX_OFF) : 0u;
        uint8_t fe = ph ? rd8(ph, HEAP_FE_TYPE_OFF) : 0u;
        snprintf(out, cap, "ph:%d:%03X:fl=%X:ffl=%X:idx=%u:fe=%u",
                 peb_eq, m, (unsigned)(fl & 0xFFFFu), (unsigned)ffl, (unsigned)idx, (unsigned)fe);
        return;
    }
    case 1: { /* Private growable heap _HEAP header + explicit LFH activation */
        HANDLE hp = HeapCreate(0, 0, 0);
        if (!hp) { snprintf(out, cap, "priv:fail"); return; }
        unsigned m = heap_hdr_mask(hp);
        uint32_t fl = rd32(hp, HEAP_FLAGS_OFF);
        uint32_t ffl = rd32(hp, HEAP_FORCEFLAGS_OFF);
        uint8_t fe0 = rd8(hp, HEAP_FE_TYPE_OFF);
        ULONG two = 2;
        BOOL lfh_ok = HeapSetInformation(hp, HeapCompatibilityInformation, &two, sizeof(two));
        uint8_t fe1 = rd8(hp, HEAP_FE_TYPE_OFF);
        BOOL des = HeapDestroy(hp);
        snprintf(out, cap, "priv:%03X:fl=%X:ffl=%X:fe=%u->%u:si=%d:d=%d",
                 m, (unsigned)(fl & 0xFFFFu), (unsigned)ffl, (unsigned)fe0, (unsigned)fe1, lfh_ok ? 1 : 0, des ? 1 : 0);
        return;
    }
    case 2: { /* Private fixed heap (no HEAP_GROWABLE) & HEAP_NO_SERIALIZE */
        DWORD fl_in = (a & 1) ? HEAP_NO_SERIALIZE : 0u;
        HANDLE hf = HeapCreate(fl_in, 4096, 32768);
        if (!hf) { snprintf(out, cap, "fix:fail"); return; }
        unsigned m = heap_hdr_mask(hf);
        uint32_t fl = rd32(hf, HEAP_FLAGS_OFF);
        uint8_t fe = rd8(hf, HEAP_FE_TYPE_OFF);
        void *p = HeapAlloc(hf, HEAP_ZERO_MEMORY, 256);
        BOOL val = p ? HeapValidate(hf, fl_in, p) : FALSE;
        BOOL fr = p ? HeapFree(hf, fl_in, p) : FALSE;
        BOOL des = HeapDestroy(hf);
        snprintf(out, cap, "fix:%lu:%03X:grow=%u:noser=%u:fe=%u:v=%d:f=%d:d=%d",
                 H(fl_in), m, (unsigned)((fl >> 1) & 1u), (unsigned)(fl & 1u), (unsigned)fe,
                 val ? 1 : 0, fr ? 1 : 0, des ? 1 : 0);
        return;
    }
    case 3: { /* Auto-LFH trigger after 20 identical 64-byte allocations */
        HANDLE ha = HeapCreate(0, 0, 0);
        if (!ha) { snprintf(out, cap, "alfh:fail"); return; }
        uint8_t fe0 = rd8(ha, HEAP_FE_TYPE_OFF);
        void *ptrs[24];
        int i;
        for (i = 0; i < 24; i++) ptrs[i] = HeapAlloc(ha, 0, 64);
        uint8_t fe1 = rd8(ha, HEAP_FE_TYPE_OFF);
        for (i = 0; i < 24; i++) if (ptrs[i]) HeapFree(ha, 0, ptrs[i]);
        HeapDestroy(ha);
        snprintf(out, cap, "alfh:%u->%u", (unsigned)fe0, (unsigned)fe1);
        return;
    }
    case 4: { /* PEB->NumberOfHeaps / MaximumNumberOfHeaps / ProcessHeaps growth past 16 heaps */
        DWORD n0 = GetProcessHeaps(0, NULL);
        int eq0 = (rd32(peb, PEB_NUM_HEAPS_OFF) == n0) ? 1 : 0;
        HANDLE extra[20];
        int i, created = 0;
        for (i = 0; i < 20; i++) {
            extra[i] = HeapCreate(0, 0, 0);
            if (extra[i]) created++;
        }
        DWORD n1 = GetProcessHeaps(0, NULL);
        uint32_t peb_n1 = rd32(peb, PEB_NUM_HEAPS_OFF);
        uint32_t peb_max1 = rd32(peb, PEB_MAX_HEAPS_OFF);
        HANDLE *peb_arr = (HANDLE *)rdptr(peb, PEB_PROC_HEAPS_OFF);
        HANDLE api_arr[64];
        DWORD got = GetProcessHeaps(64, api_arr);
        int arr_eq = (got == n1 && peb_n1 == n1 && peb_arr != NULL) ? 1 : 0;
        int idx_ok = arr_eq;
        if (arr_eq) {
            DWORD k;
            for (k = 0; k < n1; k++) {
                if (peb_arr[k] != api_arr[k]) arr_eq = 0;
                if (rd16(peb_arr[k], HEAP_LIST_IDX_OFF) != (uint16_t)(k + 1)) idx_ok = 0;
            }
        }
        /* Scattered destroy + verify compaction & renumbering */
        int del_idx[4] = { 0, 5, 11, 19 };
        for (i = 0; i < 4; i++) {
            if (extra[del_idx[i]]) { HeapDestroy(extra[del_idx[i]]); extra[del_idx[i]] = NULL; }
        }
        DWORD n2 = GetProcessHeaps(64, api_arr);
        uint32_t peb_n2 = rd32(peb, PEB_NUM_HEAPS_OFF);
        peb_arr = (HANDLE *)rdptr(peb, PEB_PROC_HEAPS_OFF);
        int post_ok = (n2 == n0 + 16 && peb_n2 == n2 && peb_arr != NULL) ? 1 : 0;
        if (post_ok) {
            DWORD k;
            for (k = 0; k < n2; k++) {
                if (peb_arr[k] != api_arr[k] || rd16(peb_arr[k], HEAP_LIST_IDX_OFF) != (uint16_t)(k + 1))
                    post_ok = 0;
            }
        }
        for (i = 0; i < 20; i++) if (extra[i]) HeapDestroy(extra[i]);
        int rest_ok = (rd32(peb, PEB_NUM_HEAPS_OFF) == n0 && GetProcessHeaps(0, NULL) == n0) ? 1 : 0;
        snprintf(out, cap, "heaps:eq0=%d:cr=%d:d=%d:max=%d:aeq=%d:idx=%d:post=%d:rest=%d",
                 eq0, created, (int)(n1 - n0), peb_max1 >= 32, arr_eq, idx_ok, post_ok, rest_ok);
        return;
    }
    case 5: { /* HeapWalk + HeapValidate across multi-segment private heap & ProcessHeap */
        HANDLE hp = HeapCreate(0, 0, 0);
        if (!hp) { snprintf(out, cap, "walk:fail"); return; }
        void *p1 = HeapAlloc(hp, HEAP_ZERO_MEMORY, 4096);
        void *p2 = HeapAlloc(hp, HEAP_ZERO_MEMORY, 128 * 1024);
        BOOL v0 = HeapValidate(hp, 0, NULL);
        BOOL v1 = p1 ? HeapValidate(hp, 0, p1) : FALSE;
        PROCESS_HEAP_ENTRY ent;
        memset(&ent, 0, sizeof(ent));
        int regs = 0, busy = 0, base_ok = 0;
        while (HeapWalk(hp, &ent)) {
            if (ent.wFlags & PROCESS_HEAP_REGION) {
                if (regs == 0 && ent.lpData == hp) base_ok = 1;
                regs++;
            } else if (ent.wFlags & PROCESS_HEAP_ENTRY_BUSY) {
                busy++;
            }
        }
        DWORD end_gle = GetLastError();
        if (p1) HeapFree(hp, 0, p1);
        if (p2) HeapFree(hp, 0, p2);
        HeapDestroy(hp);
        PROCESS_HEAP_ENTRY pe;
        memset(&pe, 0, sizeof(pe));
        BOOL ph_walk = HeapWalk(ph, &pe) && (pe.wFlags & PROCESS_HEAP_REGION) && pe.lpData == ph;
        snprintf(out, cap, "walk:v=%d:%d:base=%d:rg=%d:bs=%d:gle=%lu:ph=%d",
                 v0 ? 1 : 0, v1 ? 1 : 0, base_ok, regs >= 1, busy >= 2, H(end_gle), ph_walk ? 1 : 0);
        return;
    }
    case 6: { /* RtlQueryProcessHeapInformation reports ProcessHeap with HEAP_GROWABLE */
        if (!p_RtlCreateQueryDebugBuffer || !p_RtlDestroyQueryDebugBuffer || !p_RtlQueryProcessHeapInformation) {
            snprintf(out, cap, "rqhi:missing"); return;
        }
        S110_RTL_DBGBUF *db = p_RtlCreateQueryDebugBuffer(0, FALSE);
        if (!db) { snprintf(out, cap, "rqhi:db_null"); return; }
        LONG st = p_RtlQueryProcessHeapInformation(db);
        int base_ok = 0, grow_ok = 0, cnt_ok = 0;
        if (st == 0 && db->heaps) {
            S110_RTL_PROCHEAPS *rph = (S110_RTL_PROCHEAPS *)db->heaps;
            cnt_ok = (rph->count >= 1) ? 1 : 0;
            if (rph->count >= 1) {
                base_ok = (rph->heaps[0].base == ph) ? 1 : 0;
                grow_ok = ((rph->heaps[0].flags & 0x2u) != 0) ? 1 : 0;
            }
        }
        p_RtlDestroyQueryDebugBuffer(db);
        snprintf(out, cap, "rqhi:%08lX:cnt=%d:base=%d:grow=%d", H(st), cnt_ok, base_ok, grow_ok);
        return;
    }
    }
}

static void fuzz_s110_heap_peb(void)
{
    GUARD_TRY
    LOAD(g_ntdll, RtlCreateQueryDebugBuffer);
    LOAD(g_ntdll, RtlDestroyQueryDebugBuffer);
    LOAD(g_ntdll, RtlQueryProcessHeapInformation);
    GUARD_END

    run_domain("s110_heap_peb", 0x1100101ULL, 7, 1, "MISSING_DLL", d1_step);
}

/* ============================================================================
 * DOMAIN 2: fuzz.s110_peb_teb_ldr (200 steps)
 *           PEB->Ldr, LDR_DATA_TABLE_ENTRY, VirtualQuery(MEM_COMMIT/MEM_IMAGE),
 *           TEB TlsExpansionSlots/ReservedForOle/CurrentLocale, KUSER.TimeZoneId,
 *           gdi32!pGdiSharedHandleTable, RtlGetUnloadEventTrace(Ex)
 * ============================================================================ */

static void *(WINAPI *p_RtlGetUnloadEventTrace)(void);
static void  (WINAPI *p_RtlGetUnloadEventTraceEx)(ULONG **, ULONG **, void **);

static int vq_flags(const void *ptr, HMODULE expect_img)
{
    MEMORY_BASIC_INFORMATION mbi;
    int r = 0;
    if (!ptr) return 0;
    memset(&mbi, 0, sizeof(mbi));
    if (VirtualQuery(ptr, &mbi, sizeof(mbi)) != sizeof(mbi)) return 0;
    if (mbi.State == MEM_COMMIT) r |= 1;
    if ((mbi.Protect & 0xFFu) == PAGE_READWRITE) r |= 2;
    if (mbi.Type == MEM_IMAGE) r |= 4;
    if (expect_img && mbi.AllocationBase == (PVOID)expect_img) r |= 8;
    return r;
}

static DWORD WINAPI s110_locale_worker(LPVOID arg)
{
    *(DWORD *)arg = rd32(get_teb(), TEB_CUR_LOCALE_OFF);
    return 0;
}

static void d2_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *out, size_t cap)
{
    (void)b; (void)c; (void)d;
    BYTE *peb = get_peb();
    BYTE *teb = get_teb();
    switch (op) {
    case 0: { /* PEB->Ldr, LoaderLock, FastPebLock VirtualQuery(MEM_COMMIT + RW + MEM_IMAGE inside ntdll) */
        void *ldr = rdptr(peb, PEB_LDR_OFF);
        void *flk = rdptr(peb, PEB_FAST_LOCK_OFF);
        void *llk = rdptr(peb, PEB_LOADER_LOCK_OFF);
        S110_PEB_LDR *pl = (S110_PEB_LDR *)ldr;
        int init = pl ? (pl->Initialized ? 1 : 0) : -1;
        int r1 = pl ? list_ring_valid(&pl->InLoadOrderModuleList) : 0;
        int r2 = pl ? list_ring_valid(&pl->InMemoryOrderModuleList) : 0;
        int r3 = pl ? list_ring_valid(&pl->InInitializationOrderModuleList) : 0;
        snprintf(out, cap, "ldrmem:l=%X:f=%X:ll=%X:init=%d:rings=%d%d%d",
                 vq_flags(ldr, g_ntdll), vq_flags(flk, g_ntdll), vq_flags(llk, g_ntdll),
                 init, r1, r2, r3);
        return;
    }
    case 1: { /* LDR_DATA_TABLE_ENTRY fields for kernel32, ntdll, and main EXE */
        HMODULE tgt = (a % 3u == 0) ? g_kernel32 : ((a % 3u == 1) ? g_ntdll : GetModuleHandleA(NULL));
        S110_LDR_ENT *le = find_ldr_entry((PVOID)tgt);
        if (!le) { snprintf(out, cap, "ldrent:missing"); return; }
        const BYTE *mb = (const BYTE *)tgt;
        const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)mb;
        const IMAGE_NT_HEADERS *nt = (const IMAGE_NT_HEADERS *)(mb + dos->e_lfanew);
        void *pe_ep = nt->OptionalHeader.AddressOfEntryPoint ? (void *)(mb + nt->OptionalHeader.AddressOfEntryPoint) : NULL;
        int ep_eq = (le->EntryPoint == pe_ep) ? 1 : 0;
        int ddag_st = le->DdagNode ? (int)le->DdagNode->State : -99;
        int fn_ok = (le->FullDllName.Length > 0 && le->FullDllName.Buffer != NULL && (vq_flags(le->FullDllName.Buffer, NULL) & 1)) ? 1 : 0;
        int ent_rw = (vq_flags(le, NULL) & 3) == 3;
        int ddag_rw = (vq_flags(le->DdagNode, NULL) & 3) == 3;
        ULONG fmask = le->Flags & 0x000840ECu; /* ImageDll|Notif|StaticImp|Legacy|Indexes|EntryProc|ProcAttach */
        snprintf(out, cap, "ldrent:%u:ep=%d:st=%d:lr=%lu:fn=%d:rw=%d%d:fl=%06lX",
                 (unsigned)(a % 3u), ep_eq, ddag_st, H(le->LoadReason), fn_ok, ent_rw, ddag_rw, H(fmask));
        return;
    }
    case 2: { /* TEB->TlsExpansionSlots (>64 TLS slots) & TEB->ReservedForOle VirtualQuery */
        DWORD slots[70];
        int n = 0, i;
        DWORD exp_slot = TLS_OUT_OF_INDEXES;
        for (i = 0; i < 70; i++) {
            DWORD s = TlsAlloc();
            if (s == TLS_OUT_OF_INDEXES) break;
            slots[n++] = s;
            if (s >= 64 && exp_slot == TLS_OUT_OF_INDEXES) exp_slot = s;
        }
        int set_ok = 0, get_ok = 0;
        if (exp_slot != TLS_OUT_OF_INDEXES) {
            set_ok = TlsSetValue(exp_slot, (void *)(uintptr_t)0x1102ABCDu) ? 1 : 0;
            get_ok = (TlsGetValue(exp_slot) == (void *)(uintptr_t)0x1102ABCDu) ? 1 : 0;
        }
        void *tls_exp = rdptr(teb, TEB_TLS_EXP_OFF);
        void *res_ole = rdptr(teb, TEB_RES_OLE_OFF);
        int exp_vq = vq_flags(tls_exp, NULL) & 3;
        int ole_vq = vq_flags(res_ole, NULL) & 3;
        for (i = 0; i < n; i++) TlsFree(slots[i]);
        snprintf(out, cap, "tebmem:exp=%d:sg=%d%d:evq=%X:ovq=%X",
                 exp_slot != TLS_OUT_OF_INDEXES, set_ok, get_ok, exp_vq, ole_vq);
        return;
    }
    case 3: { /* TEB->CurrentLocale main thread, worker thread, SetThreadLocale live update */
        DWORD cur0 = rd32(teb, TEB_CUR_LOCALE_OFF);
        DWORD api0 = GetThreadLocale();
        DWORD w_lcid = 0;
        HANDLE th = CreateThread(NULL, 0, s110_locale_worker, &w_lcid, 0, NULL);
        if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
        int w_eq = (w_lcid != 0 && w_lcid == GetUserDefaultLCID()) ? 1 : 0;
        DWORD target = (a & 1) ? 0x0407u : 0x040Cu;
        int set_ok = SetThreadLocale(target) ? 1 : 0;
        DWORD cur1 = rd32(teb, TEB_CUR_LOCALE_OFF);
        SetThreadLocale(api0);
        DWORD cur2 = rd32(teb, TEB_CUR_LOCALE_OFF);
        snprintf(out, cap, "loc:eq0=%d:weq=%d:set=%d:upd=%d:rest=%d",
                 (cur0 != 0 && cur0 == api0), w_eq, set_ok, (cur1 == target), (cur2 == api0));
        return;
    }
    case 4: { /* KUSER_SHARED_DATA.TimeZoneId (0x7FFE0240) vs GetTimeZoneInformation */
        uint32_t tzid = *(const volatile uint32_t *)(uintptr_t)0x7FFE0240u;
        TIME_ZONE_INFORMATION tzi;
        memset(&tzi, 0, sizeof(tzi));
        DWORD api_tz = GetTimeZoneInformation(&tzi);
        snprintf(out, cap, "tz:valid=%d:eq_api=%d", (tzid <= 2u), (tzid == api_tz));
        return;
    }
    case 5: { /* gdi32!pGdiSharedHandleTable == PEB->GdiSharedHandleTable */
        void *peb_gdi = rdptr(peb, PEB_GDI_TABLE_OFF);
        void **pp = g_gdi32 ? (void **)(void *)GetProcAddress(g_gdi32, "pGdiSharedHandleTable") : NULL;
        void *exp_val = pp ? *pp : NULL;
        snprintf(out, cap, "gdi:peb=%d:sym=%d:val=%d:eq=%d",
                 peb_gdi != NULL, pp != NULL, exp_val != NULL, (peb_gdi != NULL && exp_val == peb_gdi));
        return;
    }
    case 6: { /* RtlGetUnloadEventTrace & RtlGetUnloadEventTraceEx committed RW memory */
        void *t0 = p_RtlGetUnloadEventTrace ? p_RtlGetUnloadEventTrace() : NULL;
        ULONG *psz = NULL, *pcnt = NULL;
        void *ptrace = NULL;
        if (p_RtlGetUnloadEventTraceEx) p_RtlGetUnloadEventTraceEx(&psz, &pcnt, &ptrace);
        int meta_ok = (psz && pcnt && *psz >= 0x5Cu && *pcnt >= 16u) ? 1 : 0;
        snprintf(out, cap, "uet:t0=%X:sz=%X:cn=%X:tr=%X:meta=%d",
                 vq_flags(t0, NULL) & 3, vq_flags(psz, NULL) & 3,
                 vq_flags(pcnt, NULL) & 3, vq_flags(ptrace, NULL) & 3, meta_ok);
        return;
    }
    }
}

static void fuzz_s110_peb_teb_ldr(void)
{
    GUARD_TRY
    LOAD(g_ntdll, RtlGetUnloadEventTrace);
    LOAD(g_ntdll, RtlGetUnloadEventTraceEx);
    GUARD_END

    run_domain("s110_peb_teb_ldr", 0x1100202ULL, 7, 1, "MISSING_DLL", d2_step);
}

/* ============================================================================
 * DOMAIN 3: fuzz.s110_ldr_lifecycle (200 steps)
 *           Dynamic DLL DllMain lpvReserved==NULL, PEB->PostProcessInitRoutine,
 *           SKIP_THREAD_ATTACH static .tls, LdrShutdownThread FLS ordering,
 *           LdrRegisterDllNotification, GetModuleInformation, ImageRvaToSection
 * ============================================================================ */

typedef struct {
    LPVOID lpBaseOfDll;
    DWORD  SizeOfImage;
    LPVOID EntryPoint;
} S110_MODINFO;

typedef struct {
    ULONG Flags;
    const S110_USTR *FullDllName;
    const S110_USTR *BaseDllName;
    PVOID DllBase;
    ULONG SizeOfImage;
} S110_LDR_NOTIF_DATA;

typedef void (CALLBACK *PFN_LDR_DLL_NOTIF)(ULONG Reason, const S110_LDR_NOTIF_DATA *Data, PVOID Context);

static LONG (WINAPI *p_NtCreateThreadEx)(PHANDLE, ACCESS_MASK, PVOID, HANDLE, PVOID, PVOID, ULONG, SIZE_T, SIZE_T, SIZE_T, PVOID);
static LONG (WINAPI *p_NtTerminateThread)(HANDLE, LONG);
static void (WINAPI *p_LdrShutdownThread)(void);
static LONG (WINAPI *p_LdrRegisterDllNotification)(ULONG, PFN_LDR_DLL_NOTIF, PVOID, PVOID *);
static LONG (WINAPI *p_LdrUnregisterDllNotification)(PVOID);
static BOOL (WINAPI *p_GetModuleInformation)(HANDLE, HMODULE, S110_MODINFO *, DWORD);
static PIMAGE_SECTION_HEADER (WINAPI *p_ImageRvaToSection)(const IMAGE_NT_HEADERS *, PVOID, ULONG);

#ifdef _MSC_VER
static __declspec(thread) volatile uint32_t tl_s110_magic = 0x1105ABCDu;
#else
static __thread volatile uint32_t tl_s110_magic = 0x1105ABCDu;
#endif

static int g_dyn_dll_ready;

/* Write a minimal W^X-clean 2-section (.text RX + .data RW) PE DLL with position-independent DllMain. */
static int write_minimal_dll(const WCHAR *path)
{
    BYTE img[0x600];
    IMAGE_DOS_HEADER *dos;
    IMAGE_NT_HEADERS *nt;
    IMAGE_SECTION_HEADER *sec;
    HANDLE hf;
    DWORD wr = 0;

#ifdef _WIN64
    static const BYTE code[] = {
        0x83, 0xFA, 0x01,                         /* cmp edx, 1 */
        0x75, 0x1A,                               /* jne +0x1A (-> 0x1F) */
        0xFF, 0x81, 0x00, 0x20, 0x00, 0x00,       /* inc dword ptr [rcx+0x2000] */
        0x31, 0xC0,                               /* xor eax, eax */
        0x4D, 0x85, 0xC0,                         /* test r8, r8 */
        0x0F, 0x95, 0xC0,                         /* setnz al */
        0x89, 0x81, 0x04, 0x20, 0x00, 0x00,       /* mov [rcx+0x2004], eax */
        0xB8, 0x01, 0x00, 0x00, 0x00,             /* mov eax, 1 */
        0xC3,                                     /* ret */
        0x83, 0xFA, 0x02,                         /* cmp edx, 2 */
        0x75, 0x09,                               /* jne +0x09 (-> 0x2D) */
        0xF0, 0xFF, 0x81, 0x08, 0x20, 0x00, 0x00, /* lock inc dword ptr [rcx+0x2008] */
        0xEB, 0xEC,                               /* jmp 0x19 */
        0x83, 0xFA, 0x03,                         /* cmp edx, 3 */
        0x75, 0x07,                               /* jne +0x07 (-> 0x39) */
        0xF0, 0xFF, 0x81, 0x0C, 0x20, 0x00, 0x00, /* lock inc dword ptr [rcx+0x200C] */
        0xB8, 0x01, 0x00, 0x00, 0x00,             /* mov eax, 1 */
        0xC3                                      /* ret */
    };
#else
    static const BYTE code[] = {
        0x8B, 0x4C, 0x24, 0x04,                   /* mov ecx, [esp+4] */
        0x8B, 0x54, 0x24, 0x08,                   /* mov edx, [esp+8] */
        0x83, 0xFA, 0x01,                         /* cmp edx, 1 */
        0x75, 0x1F,                               /* jne +0x1F (-> 0x2C) */
        0xFF, 0x81, 0x00, 0x20, 0x00, 0x00,       /* inc dword ptr [ecx+0x2000] */
        0x31, 0xC0,                               /* xor eax, eax */
        0x83, 0x7C, 0x24, 0x0C, 0x00,             /* cmp dword ptr [esp+12], 0 */
        0x0F, 0x95, 0xC0,                         /* setnz al */
        0x89, 0x81, 0x04, 0x20, 0x00, 0x00,       /* mov [ecx+0x2004], eax */
        0xB8, 0x01, 0x00, 0x00, 0x00,             /* mov eax, 1 */
        0xC2, 0x0C, 0x00,                         /* ret 12 */
        0x90,                                     /* nop */
        0x83, 0xFA, 0x02,                         /* cmp edx, 2 */
        0x75, 0x09,                               /* jne +0x09 (-> 0x3A) */
        0xF0, 0xFF, 0x81, 0x08, 0x20, 0x00, 0x00, /* lock inc dword ptr [ecx+0x2008] */
        0xEB, 0xE9,                               /* jmp 0x23 */
        0x83, 0xFA, 0x03,                         /* cmp edx, 3 */
        0x75, 0x07,                               /* jne +0x07 (-> 0x46) */
        0xF0, 0xFF, 0x81, 0x0C, 0x20, 0x00, 0x00, /* lock inc dword ptr [ecx+0x200C] */
        0xB8, 0x01, 0x00, 0x00, 0x00,             /* mov eax, 1 */
        0xC2, 0x0C, 0x00                          /* ret 12 */
    };
#endif

    memset(img, 0, sizeof(img));
    dos = (IMAGE_DOS_HEADER *)img;
    dos->e_magic = IMAGE_DOS_SIGNATURE;
    dos->e_lfanew = 0x80;

    nt = (IMAGE_NT_HEADERS *)(img + 0x80);
    nt->Signature = IMAGE_NT_SIGNATURE;
#ifdef _WIN64
    nt->FileHeader.Machine = IMAGE_FILE_MACHINE_AMD64;
    nt->FileHeader.SizeOfOptionalHeader = sizeof(IMAGE_OPTIONAL_HEADER64);
    nt->FileHeader.Characteristics = IMAGE_FILE_EXECUTABLE_IMAGE | IMAGE_FILE_LARGE_ADDRESS_AWARE | IMAGE_FILE_DLL;
    nt->OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR64_MAGIC;
    nt->OptionalHeader.ImageBase = 0x180000000ULL;
#else
    nt->FileHeader.Machine = IMAGE_FILE_MACHINE_I386;
    nt->FileHeader.SizeOfOptionalHeader = sizeof(IMAGE_OPTIONAL_HEADER32);
    nt->FileHeader.Characteristics = IMAGE_FILE_EXECUTABLE_IMAGE | IMAGE_FILE_32BIT_MACHINE | IMAGE_FILE_DLL;
    nt->OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR32_MAGIC;
    nt->OptionalHeader.ImageBase = 0x10000000u;
    nt->OptionalHeader.BaseOfData = 0x2000;
#endif
    nt->FileHeader.NumberOfSections = 2;
    nt->FileHeader.TimeDateStamp = 0x65000000u;
    nt->OptionalHeader.MajorLinkerVersion = 14;
    nt->OptionalHeader.SizeOfCode = 0x200;
    nt->OptionalHeader.SizeOfInitializedData = 0x200;
    nt->OptionalHeader.AddressOfEntryPoint = 0x1000;
    nt->OptionalHeader.BaseOfCode = 0x1000;
    nt->OptionalHeader.SectionAlignment = 0x1000;
    nt->OptionalHeader.FileAlignment = 0x200;
    nt->OptionalHeader.MajorOperatingSystemVersion = 6;
    nt->OptionalHeader.MajorSubsystemVersion = 6;
    nt->OptionalHeader.SizeOfImage = 0x3000;
    nt->OptionalHeader.SizeOfHeaders = 0x200;
    nt->OptionalHeader.Subsystem = IMAGE_SUBSYSTEM_WINDOWS_CUI;
    nt->OptionalHeader.DllCharacteristics = IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE | IMAGE_DLLCHARACTERISTICS_NX_COMPAT;
    nt->OptionalHeader.SizeOfStackReserve = 0x100000;
    nt->OptionalHeader.SizeOfStackCommit = 0x1000;
    nt->OptionalHeader.SizeOfHeapReserve = 0x100000;
    nt->OptionalHeader.SizeOfHeapCommit = 0x1000;
    nt->OptionalHeader.NumberOfRvaAndSizes = IMAGE_NUMBEROF_DIRECTORY_ENTRIES;

    sec = IMAGE_FIRST_SECTION(nt);
    memcpy(sec[0].Name, ".text", 5);
    sec[0].Misc.VirtualSize = 0x200;
    sec[0].VirtualAddress = 0x1000;
    sec[0].SizeOfRawData = 0x200;
    sec[0].PointerToRawData = 0x200;
    sec[0].Characteristics = IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ;

    memcpy(sec[1].Name, ".data", 5);
    sec[1].Misc.VirtualSize = 0x200;
    sec[1].VirtualAddress = 0x2000;
    sec[1].SizeOfRawData = 0x200;
    sec[1].PointerToRawData = 0x400;
    sec[1].Characteristics = IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE;

    memcpy(img + 0x200, code, sizeof(code));

    hf = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE) return 0;
    BOOL ok = WriteFile(hf, img, (DWORD)sizeof(img), &wr, NULL) && wr == sizeof(img);
    CloseHandle(hf);
    return ok ? 1 : 0;
}

typedef struct {
    int tls_nn;
    DWORD exc;
    uint32_t init_v;
    uint32_t wr_v;
    USHORT stf;
} S110_SKIP_RES;

static DWORD WINAPI s110_skip_worker(LPVOID arg)
{
    S110_SKIP_RES *r = (S110_SKIP_RES *)arg;
    r->tls_nn = (rdptr(get_teb(), TEB_TLS_PTR_OFF) != NULL) ? 1 : 0;
    r->stf = rd16(get_teb(), TEB_SAME_FLAGS_OFF);
#ifdef _MSC_VER
    __try {
        r->init_v = tl_s110_magic;
        tl_s110_magic = 0x55AA1105u;
        r->wr_v = tl_s110_magic;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        r->exc = GetExceptionCode();
    }
#else
    if (r->tls_nn) {
        r->init_v = tl_s110_magic;
        tl_s110_magic = 0x55AA1105u;
        r->wr_v = tl_s110_magic;
    } else {
        r->exc = EXCEPTION_ACCESS_VIOLATION;
    }
#endif
    return 0;
}

static volatile LONG g_fls_cb_hits;
static void WINAPI s110_fls_cb(PVOID val)
{
    if ((uintptr_t)val == 0x1103F151u) InterlockedIncrement(&g_fls_cb_hits);
}

typedef struct {
    DWORD slot;
    int explicit_sd;
    int cb_after_sd;
} S110_FLS_ARG;

static DWORD WINAPI s110_fls_worker(LPVOID arg)
{
    S110_FLS_ARG *fa = (S110_FLS_ARG *)arg;
    FlsSetValue(fa->slot, (PVOID)(uintptr_t)0x1103F151u);
    if (fa->explicit_sd && p_LdrShutdownThread) {
        p_LdrShutdownThread();
        fa->cb_after_sd = (int)g_fls_cb_hits;
        if (p_NtTerminateThread) p_NtTerminateThread(GetCurrentThread(), 0);
    }
    return 0;
}

typedef struct {
    HMODULE expect_base;
    int loaded_hits;
    int unloaded_hits;
    int loaded_match;
    int unloaded_match;
} S110_NOTIF_CTX;

static void CALLBACK s110_dll_notif(ULONG reason, const S110_LDR_NOTIF_DATA *data, PVOID ctx)
{
    S110_NOTIF_CTX *c = (S110_NOTIF_CTX *)ctx;
    if (!c || !data) return;
    if (reason == 1 /* LOADED */) {
        if (data->BaseDllName && data->BaseDllName->Buffer && data->BaseDllName->Length > 0) {
            WCHAR bn[64];
            size_t nc = data->BaseDllName->Length / sizeof(WCHAR);
            if (nc >= 64) nc = 63;
            memcpy(bn, data->BaseDllName->Buffer, nc * sizeof(WCHAR));
            bn[nc] = 0;
            if (wcsstr(bn, L"s110_dyn") != NULL) {
                c->loaded_hits++;
                if (data->DllBase != NULL && data->SizeOfImage == 0x3000u &&
                    data->FullDllName && data->FullDllName->Length > 0)
                    c->loaded_match = 1;
                c->expect_base = (HMODULE)data->DllBase;
            }
        }
    } else if (reason == 2 /* UNLOADED */) {
        if (c->expect_base && data->DllBase == (PVOID)c->expect_base) {
            c->unloaded_hits++;
            c->unloaded_match = 1;
        }
    }
}

static DWORD WINAPI s110_noop_thr(LPVOID arg) { (void)arg; return 0; }

static void d3_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *out, size_t cap)
{
    (void)b; (void)c; (void)d;
    switch (op) {
    case 0: { /* Dynamic DLL DllMain lpvReserved==NULL, DdagNode->State==9, LoadReason==4 & DONT_RESOLVE==5 */
        if (!g_dyn_dll_ready) { snprintf(out, cap, "dyn:no_dll"); return; }
        HMODULE h = LoadLibraryW(g_dyn_dll_w);
        if (!h) { snprintf(out, cap, "dyn:load_fail=%lu", H(GetLastError())); return; }
        uint32_t att = rd32(h, 0x2000u), rsv = rd32(h, 0x2004u);
        S110_LDR_ENT *le = find_ldr_entry((PVOID)h);
        int st = (le && le->DdagNode) ? (int)le->DdagNode->State : -99;
        ULONG lr = le ? le->LoadReason : 99u;
        int is_stat = le ? ((le->Flags & 0x20u) != 0) : -1;
        /* Normal worker triggers DLL_THREAD_ATTACH & DLL_THREAD_DETACH */
        HANDLE ht = CreateThread(NULL, 0, s110_noop_thr, NULL, 0, NULL);
        if (ht) { WaitForSingleObject(ht, 5000); CloseHandle(ht); }
        uint32_t ta = rd32(h, 0x2008u), td = rd32(h, 0x200Cu);
        FreeLibrary(h);
        /* DONT_RESOLVE_DLL_REFERENCES -> LoadReason == 5, DllMain NOT called */
        HMODULE hnr = LoadLibraryExW(g_dyn_dll_w, NULL, DONT_RESOLVE_DLL_REFERENCES);
        ULONG lr_nr = 99u;
        uint32_t att_nr = 99u;
        if (hnr) {
            S110_LDR_ENT *lnr = find_ldr_entry((PVOID)hnr);
            if (lnr) lr_nr = lnr->LoadReason;
            att_nr = rd32(hnr, 0x2000u);
            FreeLibrary(hnr);
        }
        snprintf(out, cap, "dyn:att=%lu:rsv=%lu:st=%d:lr=%lu:stat=%d:ta=%d:td=%d:nr=%lu:%lu",
                 H(att), H(rsv), st, H(lr), is_stat, ta >= 1, td >= 1, H(lr_nr), H(att_nr));
        return;
    }
    case 1: { /* PEB->PostProcessInitRoutine slot readability/writability */
        void *volatile *slot = (void *volatile *)(get_peb() + PEB_POST_INIT_OFF);
        void *orig = *slot;
        void *marker = (void *)(uintptr_t)(0x11030000u + (a & 0xFFu));
        *slot = marker;
        int wr_ok = (*slot == marker) ? 1 : 0;
        *slot = orig;
        snprintf(out, cap, "postinit:orig0=%d:rw=%d:rest=%d", orig == NULL, wr_ok, *slot == orig);
        return;
    }
    case 2: { /* NtCreateThreadEx(SKIP_THREAD_ATTACH) static .tls access & SameTebFlags bit 3 */
        if (!p_NtCreateThreadEx) { snprintf(out, cap, "skip:missing"); return; }
        S110_SKIP_RES res;
        memset(&res, 0, sizeof(res));
        HANDLE ht = NULL;
        LONG st = p_NtCreateThreadEx(&ht, THREAD_ALL_ACCESS, NULL, GetCurrentProcess(),
                                     (PVOID)s110_skip_worker, &res, 0x02u /* SKIP_THREAD_ATTACH */, 0, 0, 0, NULL);
        if (st == 0 && ht) { WaitForSingleObject(ht, 5000); CloseHandle(ht); }
        snprintf(out, cap, "skip:%08lX:tls=%d:exc=%08lX:init=%d:wr=%d:main=%d:bit3=%u",
                 H(st), res.tls_nn, H(res.exc), res.init_v == 0x1105ABCDu, res.wr_v == 0x55AA1105u,
                 tl_s110_magic == 0x1105ABCDu, (unsigned)((res.stf >> 3) & 1u));
        return;
    }
    case 3: { /* LdrShutdownThread & normal thread exit FLS callback ordering */
        DWORD slot = FlsAlloc(s110_fls_cb);
        if (slot == FLS_OUT_OF_INDEXES) { snprintf(out, cap, "fls:alloc_fail"); return; }
        g_fls_cb_hits = 0;
        S110_FLS_ARG fa;
        fa.slot = slot;
        fa.explicit_sd = (a & 1) ? 1 : 0;
        fa.cb_after_sd = -1;
        HANDLE ht = CreateThread(NULL, 0, s110_fls_worker, &fa, 0, NULL);
        if (ht) { WaitForSingleObject(ht, 5000); CloseHandle(ht); }
        LONG hits = g_fls_cb_hits;
        FlsFree(slot);
        snprintf(out, cap, "fls:ex=%d:hits=%ld:after=%d", fa.explicit_sd, (long)hits, fa.cb_after_sd);
        return;
    }
    case 4: { /* LdrRegisterDllNotification / LdrUnregisterDllNotification */
        if (!p_LdrRegisterDllNotification || !p_LdrUnregisterDllNotification || !g_dyn_dll_ready) {
            snprintf(out, cap, "notif:missing"); return;
        }
        S110_NOTIF_CTX nctx;
        memset(&nctx, 0, sizeof(nctx));
        PVOID cookie = NULL;
        LONG s_bad = p_LdrRegisterDllNotification(1u, s110_dll_notif, &nctx, &cookie);
        LONG s_reg = p_LdrRegisterDllNotification(0u, s110_dll_notif, &nctx, &cookie);
        if (s_reg == 0 && cookie) {
            HMODULE h = LoadLibraryW(g_dyn_dll_w);
            if (h) FreeLibrary(h);
        }
        LONG s_unr = (s_reg == 0 && cookie) ? p_LdrUnregisterDllNotification(cookie) : -1;
        snprintf(out, cap, "notif:bad=%08lX:reg=%08lX:unr=%08lX:ld=%d:%d:ul=%d:%d",
                 H(s_bad), H(s_reg), H(s_unr), nctx.loaded_hits, nctx.loaded_match,
                 nctx.unloaded_hits, nctx.unloaded_match);
        return;
    }
    case 5: { /* GetModuleInformation(kernel32).EntryPoint == kernel32 + AddressOfEntryPoint & LDR */
        if (!p_GetModuleInformation) { snprintf(out, cap, "gmi:missing"); return; }
        const BYTE *kb = (const BYTE *)g_kernel32;
        const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)kb;
        const IMAGE_NT_HEADERS *nt = (const IMAGE_NT_HEADERS *)(kb + dos->e_lfanew);
        void *pe_ep = (void *)(kb + nt->OptionalHeader.AddressOfEntryPoint);
        S110_MODINFO mi;
        memset(&mi, 0, sizeof(mi));
        BOOL ok = p_GetModuleInformation(GetCurrentProcess(), g_kernel32, &mi, sizeof(mi));
        S110_LDR_ENT *le = find_ldr_entry((PVOID)g_kernel32);
        snprintf(out, cap, "gmi:%d:base=%d:sz=%d:ep_nn=%d:ep_pe=%d:ep_ldr=%d",
                 ok ? 1 : 0, mi.lpBaseOfDll == (LPVOID)g_kernel32,
                 mi.SizeOfImage == nt->OptionalHeader.SizeOfImage,
                 mi.EntryPoint != NULL, mi.EntryPoint == pe_ep,
                 (le && le->EntryPoint == mi.EntryPoint));
        return;
    }
    case 6: { /* ImageRvaToSection(kernel32, DIR_IMPORT) != NULL (.rdata) */
        if (!p_ImageRvaToSection) { snprintf(out, cap, "irts:missing"); return; }
        const BYTE *kb = (const BYTE *)g_kernel32;
        const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)kb;
        const IMAGE_NT_HEADERS *nt = (const IMAGE_NT_HEADERS *)(kb + dos->e_lfanew);
        DWORD rva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
        DWORD sz  = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].Size;
        PIMAGE_SECTION_HEADER sec = rva ? p_ImageRvaToSection(nt, (PVOID)g_kernel32, rva) : NULL;
        int is_rdata = (sec && memcmp(sec->Name, ".rdata", 6) == 0) ? 1 : 0;
        PIMAGE_SECTION_HEADER sec_bad = p_ImageRvaToSection(nt, (PVOID)g_kernel32, 0x7FFFFFFFu);
        snprintf(out, cap, "irts:rva=%d:sz=%d:sec=%d:rdata=%d:bad=%d",
                 rva >= 0x1000u, sz >= 20u, sec != NULL, is_rdata, sec_bad == NULL);
        return;
    }
    }
}

static void fuzz_s110_ldr_lifecycle(void)
{
    GUARD_TRY
    LOAD(g_ntdll, NtCreateThreadEx);
    LOAD(g_ntdll, NtTerminateThread);
    LOAD(g_ntdll, LdrShutdownThread);
    LOAD(g_ntdll, LdrRegisterDllNotification);
    LOAD(g_ntdll, LdrUnregisterDllNotification);
    LOAD(g_psapi, GetModuleInformation);
    if (!p_GetModuleInformation) {
        FARPROC fp = GetProcAddress(g_kernel32, "K32GetModuleInformation");
        memcpy(&p_GetModuleInformation, &fp, sizeof(fp));
    }
    LOAD(g_dbghelp, ImageRvaToSection);
    _snwprintf(g_dyn_dll_w, MAX_PATH, L"%s\\s110_dyn.dll", g_scratch_w);
    g_dyn_dll_w[MAX_PATH - 1] = 0;
    g_dyn_dll_ready = write_minimal_dll(g_dyn_dll_w);
    GUARD_END

    run_domain("s110_ldr_lifecycle", 0x1100303ULL, 7, 1, "MISSING_DLL", d3_step);
}

/* ============================================================================
 * DOMAIN 4: fuzz.s110_nt_outptr (200 steps)
 *           All 14 Nt* out-pointer-preservation syscalls
 * ============================================================================ */

typedef struct {
    ULONG Length;
    HANDLE RootDirectory;
    S110_USTR *ObjectName;
    ULONG Attributes;
    void *SecurityDescriptor;
    void *SecurityQualityOfService;
} S110_OA;

typedef struct { HANDLE UniqueProcess; HANDLE UniqueThread; } S110_CID;

static LONG (WINAPI *p_NtOpenSection)(HANDLE *, DWORD, const S110_OA *);
static LONG (WINAPI *p_NtCreateJobObject)(HANDLE *, DWORD, const S110_OA *);
static LONG (WINAPI *p_NtCreateDirectoryObjectEx)(HANDLE *, DWORD, const S110_OA *, HANDLE, ULONG);
static LONG (WINAPI *p_NtOpenDirectoryObject)(HANDLE *, DWORD, const S110_OA *);
static LONG (WINAPI *p_NtOpenSymbolicLinkObject)(HANDLE *, DWORD, const S110_OA *);
static LONG (WINAPI *p_NtCreateTimer2)(HANDLE *, void *, const S110_OA *, ULONG, DWORD);
static LONG (WINAPI *p_NtCreateKeyedEvent)(HANDLE *, DWORD, const S110_OA *, ULONG);
static LONG (WINAPI *p_NtOpenKeyedEvent)(HANDLE *, DWORD, const S110_OA *);
static LONG (WINAPI *p_NtOpenSession)(HANDLE *, DWORD, const S110_OA *);
static LONG (WINAPI *p_NtOpenThread)(HANDLE *, DWORD, const S110_OA *, const S110_CID *);
static LONG (WINAPI *p_NtGetNextThread)(HANDLE, HANDLE, DWORD, ULONG, ULONG, HANDLE *);
static LONG (WINAPI *p_NtGetNextProcess)(HANDLE, DWORD, ULONG, ULONG, HANDLE *);
static LONG (WINAPI *p_NtDuplicateObject)(HANDLE, HANDLE, HANDLE, HANDLE *, DWORD, ULONG, ULONG);
static LONG (WINAPI *p_NtLoadKeyEx)(S110_OA *, S110_OA *, ULONG, HANDLE, HANDLE, DWORD, HANDLE *, void *);

static void *g_noaccess;

static void init_ustr(S110_USTR *u, const WCHAR *s)
{
    size_t n = wcslen(s);
    u->Length = (USHORT)(n * sizeof(WCHAR));
    u->MaximumLength = (USHORT)((n + 1) * sizeof(WCHAR));
    u->Buffer = (WCHAR *)s;
}

static void d4_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *out, size_t cap)
{
    (void)b; (void)c; (void)d;
    const HANDLE SENT = (HANDLE)(uintptr_t)0xDEAD1104u;
    S110_USTR miss_us;
    init_ustr(&miss_us, L"\\BaseNamedObjects\\s110_no_such_object_xyz");
    S110_OA miss_oa = { sizeof(S110_OA), NULL, &miss_us, 0x40u, NULL, NULL };
    S110_OA bad_oa  = { 0, NULL, NULL, 0, NULL, NULL };
    HANDLE h = SENT;
    LONG s_fail = 0x7FFFFFFF, s_av = 0x7FFFFFFF, s_null = 0x7FFFFFFF;

    switch (op) {
    case 0:
        if (!p_NtOpenSection) { snprintf(out, cap, "n0:missing"); return; }
        s_fail = p_NtOpenSection(&h, SECTION_MAP_READ, &miss_oa);
        s_av   = p_NtOpenSection((HANDLE *)g_noaccess, SECTION_MAP_READ, &miss_oa);
        s_null = p_NtOpenSection(NULL, SECTION_MAP_READ, &miss_oa);
        break;
    case 1:
        if (!p_NtCreateJobObject) { snprintf(out, cap, "n1:missing"); return; }
        s_fail = p_NtCreateJobObject(&h, MAXIMUM_ALLOWED, &bad_oa);
        s_av   = p_NtCreateJobObject((HANDLE *)g_noaccess, MAXIMUM_ALLOWED, &bad_oa);
        s_null = p_NtCreateJobObject(NULL, MAXIMUM_ALLOWED, &bad_oa);
        break;
    case 2:
        if (!p_NtCreateDirectoryObjectEx) { snprintf(out, cap, "n2:missing"); return; }
        s_fail = p_NtCreateDirectoryObjectEx(&h, 0xF000Fu, NULL, NULL, 0x10u);
        s_av   = p_NtCreateDirectoryObjectEx((HANDLE *)g_noaccess, 0xF000Fu, NULL, NULL, 0x10u);
        s_null = p_NtCreateDirectoryObjectEx(NULL, 0xF000Fu, NULL, NULL, 0x10u);
        break;
    case 3:
        if (!p_NtOpenDirectoryObject) { snprintf(out, cap, "n3:missing"); return; }
        s_fail = p_NtOpenDirectoryObject(&h, 0x0001u, &miss_oa);
        s_av   = p_NtOpenDirectoryObject((HANDLE *)g_noaccess, 0x0001u, &miss_oa);
        s_null = p_NtOpenDirectoryObject(NULL, 0x0001u, &miss_oa);
        break;
    case 4:
        if (!p_NtOpenSymbolicLinkObject) { snprintf(out, cap, "n4:missing"); return; }
        s_fail = p_NtOpenSymbolicLinkObject(&h, 0x0001u, &miss_oa);
        s_av   = p_NtOpenSymbolicLinkObject((HANDLE *)g_noaccess, 0x0001u, &miss_oa);
        s_null = p_NtOpenSymbolicLinkObject(NULL, 0x0001u, &miss_oa);
        break;
    case 5:
        if (!p_NtCreateTimer2) { snprintf(out, cap, "n5:missing"); return; }
        s_fail = p_NtCreateTimer2(&h, (void *)(uintptr_t)1u, NULL, 0, TIMER_ALL_ACCESS);
        s_av   = p_NtCreateTimer2((HANDLE *)g_noaccess, (void *)(uintptr_t)1u, NULL, 0, TIMER_ALL_ACCESS);
        s_null = p_NtCreateTimer2(NULL, (void *)(uintptr_t)1u, NULL, 0, TIMER_ALL_ACCESS);
        break;
    case 6:
        if (!p_NtCreateKeyedEvent) { snprintf(out, cap, "n6:missing"); return; }
        s_fail = p_NtCreateKeyedEvent(&h, 0x001F0003u, NULL, 1u);
        s_av   = p_NtCreateKeyedEvent((HANDLE *)g_noaccess, 0x001F0003u, NULL, 1u);
        s_null = p_NtCreateKeyedEvent(NULL, 0x001F0003u, NULL, 1u);
        break;
    case 7:
        if (!p_NtOpenKeyedEvent) { snprintf(out, cap, "n7:missing"); return; }
        s_fail = p_NtOpenKeyedEvent(&h, 0x001F0003u, &miss_oa);
        s_av   = p_NtOpenKeyedEvent((HANDLE *)g_noaccess, 0x001F0003u, &miss_oa);
        s_null = p_NtOpenKeyedEvent(NULL, 0x001F0003u, &miss_oa);
        break;
    case 8:
        if (!p_NtOpenSession) { snprintf(out, cap, "n8:missing"); return; }
        s_fail = p_NtOpenSession(&h, 0x0001u, NULL);
        s_av   = p_NtOpenSession((HANDLE *)g_noaccess, 0x0001u, NULL);
        s_null = p_NtOpenSession(NULL, 0x0001u, NULL);
        break;
    case 9:
        if (!p_NtOpenThread) { snprintf(out, cap, "n9:missing"); return; }
        s_fail = p_NtOpenThread(&h, THREAD_QUERY_LIMITED_INFORMATION, NULL, NULL);
        s_av   = p_NtOpenThread((HANDLE *)g_noaccess, THREAD_QUERY_LIMITED_INFORMATION, NULL, NULL);
        s_null = p_NtOpenThread(NULL, THREAD_QUERY_LIMITED_INFORMATION, NULL, NULL);
        break;
    case 10:
        if (!p_NtGetNextThread) { snprintf(out, cap, "n10:missing"); return; }
        s_fail = p_NtGetNextThread(GetCurrentProcess(), NULL, THREAD_QUERY_LIMITED_INFORMATION, 0, 0x10u, &h);
        s_av   = p_NtGetNextThread(GetCurrentProcess(), NULL, THREAD_QUERY_LIMITED_INFORMATION, 0, 0x10u, (HANDLE *)g_noaccess);
        s_null = p_NtGetNextThread(GetCurrentProcess(), NULL, THREAD_QUERY_LIMITED_INFORMATION, 0, 0x10u, NULL);
        break;
    case 11:
        if (!p_NtGetNextProcess) { snprintf(out, cap, "n11:missing"); return; }
        s_fail = p_NtGetNextProcess(NULL, PROCESS_QUERY_LIMITED_INFORMATION, 0, 0x10u, &h);
        s_av   = p_NtGetNextProcess(NULL, PROCESS_QUERY_LIMITED_INFORMATION, 0, 0x10u, (HANDLE *)g_noaccess);
        s_null = p_NtGetNextProcess(NULL, PROCESS_QUERY_LIMITED_INFORMATION, 0, 0x10u, NULL);
        break;
    case 12:
        if (!p_NtDuplicateObject) { snprintf(out, cap, "n12:missing"); return; }
        s_fail = p_NtDuplicateObject(GetCurrentProcess(), (HANDLE)(uintptr_t)0x77770u, GetCurrentProcess(), &h, 0, 0, 0);
        s_av   = p_NtDuplicateObject(GetCurrentProcess(), (HANDLE)(uintptr_t)0x77770u, GetCurrentProcess(), (HANDLE *)g_noaccess, 0, 0, 0);
        s_null = p_NtDuplicateObject(GetCurrentProcess(), (HANDLE)(uintptr_t)0x77770u, GetCurrentProcess(), NULL, 0, 0, 0);
        break;
    case 13:
        if (!p_NtLoadKeyEx) { snprintf(out, cap, "n13:missing"); return; }
        s_fail = p_NtLoadKeyEx(&bad_oa, &bad_oa, 0, NULL, NULL, 0, &h, NULL);
        s_av   = p_NtLoadKeyEx(&bad_oa, &bad_oa, 0, NULL, NULL, 0, (HANDLE *)g_noaccess, NULL);
        s_null = p_NtLoadKeyEx(&bad_oa, &bad_oa, 0, NULL, NULL, 0, NULL, NULL);
        break;
    case 14: { /* Valid success round-trips for JobObject / KeyedEvent / Timer2 */
        HANDLE hok = NULL;
        LONG st = 0x7FFFFFFF;
        if (a % 3u == 0 && p_NtCreateJobObject)
            st = p_NtCreateJobObject(&hok, MAXIMUM_ALLOWED, NULL);
        else if (a % 3u == 1 && p_NtCreateKeyedEvent)
            st = p_NtCreateKeyedEvent(&hok, 0x001F0003u, NULL, 0);
        else if (p_NtCreateTimer2)
            st = p_NtCreateTimer2(&hok, NULL, NULL, 0, TIMER_ALL_ACCESS);
        int ok_h = (st == 0 && hok != NULL) ? 1 : 0;
        if (hok) CloseHandle(hok);
        snprintf(out, cap, "ntok:%u:%08lX:%d", (unsigned)(a % 3u), H(st), ok_h);
        return;
    }
    }
    if (s_fail == 0 && h && h != SENT) CloseHandle(h);
    snprintf(out, cap, "n%u:f=%08lX:sent=%d:av=%08lX:nu=%08lX",
             (unsigned)op, H(s_fail), (h == SENT), H(s_av), H(s_null));
}

static void fuzz_s110_nt_outptr(void)
{
    GUARD_TRY
    g_noaccess = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    LOAD(g_ntdll, NtOpenSection);
    LOAD(g_ntdll, NtCreateJobObject);
    LOAD(g_ntdll, NtCreateDirectoryObjectEx);
    LOAD(g_ntdll, NtOpenDirectoryObject);
    LOAD(g_ntdll, NtOpenSymbolicLinkObject);
    LOAD(g_ntdll, NtCreateTimer2);
    LOAD(g_ntdll, NtCreateKeyedEvent);
    LOAD(g_ntdll, NtOpenKeyedEvent);
    LOAD(g_ntdll, NtOpenSession);
    LOAD(g_ntdll, NtOpenThread);
    LOAD(g_ntdll, NtGetNextThread);
    LOAD(g_ntdll, NtGetNextProcess);
    LOAD(g_ntdll, NtDuplicateObject);
    LOAD(g_ntdll, NtLoadKeyEx);
    GUARD_END

    run_domain("s110_nt_outptr", 0x1100404ULL, 15, g_noaccess != NULL, "NOACCESS_FAIL", d4_step);
    if (g_noaccess) VirtualFree(g_noaccess, 0, MEM_RELEASE);
}

/* ============================================================================
 * DOMAIN 5: fuzz.s110_pe_affinity (200 steps)
 *           Builtin PE integrity, x64 KernelCallbackTable RtlLookupFunctionEntry,
 *           GetProcessAffinityMask, NtQueryInformationProcess(ProcessBasicInformation)
 * ============================================================================ */

typedef struct {
    LONG ExitStatus;
    PVOID PebBaseAddress;
    ULONG_PTR AffinityMask;
    LONG BasePriority;
    ULONG_PTR UniqueProcessId;
    ULONG_PTR InheritedFromUniqueProcessId;
} S110_PBI;

static LONG (WINAPI *p_NtQueryInformationProcess)(HANDLE, ULONG, PVOID, ULONG, PULONG);
static HMODULE g_user32;
static HMODULE g_kernelbase;
static HMODULE g_mscoree;
static HMODULE g_taskschd;

static DWORD read_disk_pe_checksum(const WCHAR *path)
{
    HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    BYTE buf[0x1000];
    DWORD got = 0, lfa = 0;
    BOOL ok;
    if (h == INVALID_HANDLE_VALUE) return 0;
    ok = ReadFile(h, buf, sizeof(buf), &got, NULL);
    CloseHandle(h);
    if (!ok || got < 0x200 || buf[0] != 'M' || buf[1] != 'Z') return 0;
    memcpy(&lfa, buf + 0x3C, 4);
    if (lfa + sizeof(IMAGE_NT_HEADERS) > got) return 0;
    IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(buf + lfa);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return 0;
    return nt->OptionalHeader.CheckSum;
}

static void d5_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *out, size_t cap)
{
    (void)b; (void)c; (void)d;
    switch (op) {
    case 0: { /* Builtin PE OptionalHeader & DIR_IMPORT section check across 6 core DLLs */
        HMODULE mods[6] = { g_ntdll, g_kernelbase, g_kernel32, g_user32, g_mscoree, g_taskschd };
        unsigned idx = a % 6u;
        HMODULE m = mods[idx];
        if (!m) { snprintf(out, cap, "pe:%u:MISSING", idx); return; }
        const BYTE *mb = (const BYTE *)m;
        const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)mb;
        const IMAGE_NT_HEADERS *nt = (const IMAGE_NT_HEADERS *)(mb + dos->e_lfanew);
#ifdef _WIN64
        int mag_ok = (nt->OptionalHeader.Magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC) ? 1 : 0;
#else
        int mag_ok = (nt->OptionalHeader.Magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC) ? 1 : 0;
#endif
        DWORD imp_rva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
        PIMAGE_SECTION_HEADER sec = (imp_rva && p_ImageRvaToSection) ? p_ImageRvaToSection(nt, (PVOID)m, imp_rva) : NULL;
        int cs_nz = (nt->OptionalHeader.CheckSum != 0) ? 1 : 0;
        snprintf(out, cap, "pe:%u:mz=%d:pe=%d:mag=%d:sec=%d:ep=%d:cs=%d:imp=%d:%d",
                 idx, dos->e_magic == IMAGE_DOS_SIGNATURE, nt->Signature == IMAGE_NT_SIGNATURE,
                 mag_ok, nt->FileHeader.NumberOfSections > 0,
                 nt->OptionalHeader.AddressOfEntryPoint != 0, cs_nz,
                 imp_rva != 0, (imp_rva == 0) ? 1 : (sec != NULL));
        return;
    }
    case 1: { /* Disk vs memory CheckSum parity for taskschd.dll & mscoree.dll + taskschd TYPELIB */
        WCHAR sysdir[MAX_PATH], path[MAX_PATH];
        GetSystemDirectoryW(sysdir, MAX_PATH);
        HMODULE m = (a & 1) ? g_taskschd : g_mscoree;
        const WCHAR *name = (a & 1) ? L"taskschd.dll" : L"mscoree.dll";
        if (!m) { snprintf(out, cap, "cs:%u:MISSING", (unsigned)(a & 1)); return; }
        const BYTE *mb = (const BYTE *)m;
        const IMAGE_NT_HEADERS *nt = (const IMAGE_NT_HEADERS *)(mb + ((const IMAGE_DOS_HEADER *)mb)->e_lfanew);
        DWORD mem_cs = nt->OptionalHeader.CheckSum;
        _snwprintf(path, MAX_PATH, L"%s\\%s", sysdir, name);
        path[MAX_PATH - 1] = 0;
        DWORD disk_cs = read_disk_pe_checksum(path);
        int tl_ok = 1;
        if (a & 1) {
            HRSRC hr = FindResourceW(m, MAKEINTRESOURCEW(1), L"TYPELIB");
            tl_ok = (hr != NULL && SizeofResource(m, hr) > 0) ? 1 : 0;
        }
        snprintf(out, cap, "cs:%u:nz=%d:eq=%d:tl=%d",
                 (unsigned)(a & 1), (disk_cs != 0 && mem_cs != 0), (disk_cs != 0 && disk_cs == mem_cs), tl_ok);
        return;
    }
    case 2: { /* x64: RtlLookupFunctionEntry(PEB->KernelCallbackTable[0]); x86: BaseOfData + .data RW */
#ifdef _WIN64
        void *const *kcb = (void *const *)rdptr(get_peb(), PEB_KCB_TABLE_OFF);
        int kcb_nn = (kcb != NULL && kcb[0] != NULL) ? 1 : 0;
        int rf_ok = 0, base_eq = 0;
        if (kcb_nn) {
            DWORD64 img_base = 0;
            PRUNTIME_FUNCTION rf = RtlLookupFunctionEntry((DWORD64)(uintptr_t)kcb[0], &img_base, NULL);
            rf_ok = (rf != NULL) ? 1 : 0;
            base_eq = (img_base == (DWORD64)(uintptr_t)g_user32) ? 1 : 0;
        }
        snprintf(out, cap, "kcb64:nn=%d:rf=%d:u32=%d", kcb_nn, rf_ok, base_eq);
#else
        const BYTE *kb = (const BYTE *)g_kernel32;
        const IMAGE_NT_HEADERS *nt = (const IMAGE_NT_HEADERS *)(kb + ((const IMAGE_DOS_HEADER *)kb)->e_lfanew);
        const IMAGE_SECTION_HEADER *secs = IMAGE_FIRST_SECTION(nt);
        int bod_ok = (nt->OptionalHeader.BaseOfData != 0) ? 1 : 0;
        int data_rw = 0;
        WORD i;
        for (i = 0; i < nt->FileHeader.NumberOfSections; i++) {
            if (memcmp(secs[i].Name, ".data", 5) == 0) {
                data_rw = (vq_flags(kb + secs[i].VirtualAddress, NULL) & 3) == 3;
                break;
            }
        }
        snprintf(out, cap, "pe32:bod=%d:datarw=%d", bod_ok, data_rw);
#endif
        return;
    }
    case 3: { /* GetProcessAffinityMask valid + NtQueryInformationProcess(ProcessBasicInformation).AffinityMask */
        DWORD_PTR pm = 0, sm = 0;
        BOOL ok = GetProcessAffinityMask(GetCurrentProcess(), &pm, &sm);
        S110_PBI pbi;
        memset(&pbi, 0, sizeof(pbi));
        ULONG ret_len = 0;
        LONG st = p_NtQueryInformationProcess ? p_NtQueryInformationProcess(GetCurrentProcess(), 0, &pbi, sizeof(pbi), &ret_len) : 0x7FFFFFFF;
        snprintf(out, cap, "aff:ok=%d:nz=%d%d:sub=%d:st=%08lX:rl=%d:eq=%d:peb=%d:pid=%d:ex=%lX",
                 ok ? 1 : 0, pm != 0, sm != 0, (pm & ~sm) == 0, H(st), ret_len == sizeof(pbi),
                 pbi.AffinityMask == (ULONG_PTR)pm, pbi.PebBaseAddress == (PVOID)get_peb(),
                 pbi.UniqueProcessId == (ULONG_PTR)GetCurrentProcessId(), H(pbi.ExitStatus));
        return;
    }
    case 4: { /* GetProcessAffinityMask invalid-handle / NULL-out-ptr error codes */
        DWORD_PTR pm = 0, sm = 0;
        SetLastError(0);
        BOOL r1 = GetProcessAffinityMask(NULL, &pm, &sm);
        DWORD e1 = r1 ? 0u : GetLastError();
        SetLastError(0);
        BOOL r2 = GetProcessAffinityMask((HANDLE)(uintptr_t)0xDEADBEEFu, &pm, &sm);
        DWORD e2 = r2 ? 0u : GetLastError();
        SetLastError(0);
        BOOL r3 = GetProcessAffinityMask(GetCurrentProcess(), NULL, &sm);
        DWORD e3 = r3 ? 0u : GetLastError();
        SetLastError(0);
        BOOL r4 = GetProcessAffinityMask(GetCurrentProcess(), &pm, NULL);
        DWORD e4 = r4 ? 0u : GetLastError();
        snprintf(out, cap, "afferr:%d:%lu:%d:%lu:%d:%lu:%d:%lu",
                 r1 ? 1 : 0, H(e1), r2 ? 1 : 0, H(e2), r3 ? 1 : 0, H(e3), r4 ? 1 : 0, H(e4));
        return;
    }
    case 5: { /* NtQueryInformationProcess(PBI) invalid size / NULL buffer / invalid handle */
        if (!p_NtQueryInformationProcess) { snprintf(out, cap, "pbierr:missing"); return; }
        S110_PBI pbi;
        ULONG rl = 0;
        LONG s1 = p_NtQueryInformationProcess(GetCurrentProcess(), 0, &pbi, 4, &rl);
        LONG s2 = p_NtQueryInformationProcess(GetCurrentProcess(), 0, NULL, sizeof(pbi), &rl);
        LONG s3 = p_NtQueryInformationProcess((HANDLE)(uintptr_t)0xDEADBEEFu, 0, &pbi, sizeof(pbi), &rl);
        snprintf(out, cap, "pbierr:%08lX:%08lX:%08lX", H(s1), H(s2), H(s3));
        return;
    }
    }
}

static void fuzz_s110_pe_affinity(void)
{
    GUARD_TRY
    LOAD(g_ntdll, NtQueryInformationProcess);
    g_kernelbase = GetModuleHandleA("kernelbase.dll");
    g_user32     = LoadLibraryA("user32.dll");
    g_mscoree    = LoadLibraryA("mscoree.dll");
    g_taskschd   = LoadLibraryA("taskschd.dll");
    GUARD_END

    run_domain("s110_pe_affinity", 0x1100505ULL, 6, 1, "MISSING_DLL", d5_step);
}

int main(void)
{
    typedef HRESULT (WINAPI *PFN_WerSetFlags)(DWORD);
    PFN_WerSetFlags pWer = NULL;
    FARPROC fp = GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "WerSetFlags");
    setvbuf(stdout, NULL, _IONBF, 0);
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
    memcpy(&pWer, &fp, sizeof(fp));
    if (pWer) pWer(0x20 /* WER_FAULT_REPORTING_NO_UI */);
#ifndef _MSC_VER
    g_main_tid = GetCurrentThreadId();
    AddVectoredExceptionHandler(1, step_veh);
#endif
    common_init();
    printf("# sweep110_oracle: 5 stateful Wave #25 HEAP/PEB/TEB/LDR/Nt* domains x 200 steps = 1000 transitions\n");
    fuzz_s110_heap_peb();
    fuzz_s110_peb_teb_ldr();
    fuzz_s110_ldr_lifecycle();
    fuzz_s110_nt_outptr();
    fuzz_s110_pe_affinity();
    common_cleanup();
    fflush(stdout);
    return 0;
}
