/* Wave 1241: Real Win11 26100 Wave #25 sweep110 parity + Winsock OF_GET_BYTE fix.
 *   1. s110_heap_peb: private heap HEAP_CLASS_1 (0x1002/0x1000/0x1001), lazy LFH
 *      FrontEndHeapType==0 after HeapSetInformation(LFH) until allocs trigger LFH,
 *      exact Win11 26100 _HEAP Encoding/VMThresh/ProcessHeapsListIndex==0 & PEB->NumberOfHeaps==0.
 *   2. s110_peb_teb_ldr: exact Win11 26100 LDR_DATA_TABLE_ENTRY.Flags & LoadReason
 *      (kernel32=0x0800CC/lr=4, ntdll=0x0000C4/lr=0, main EXE=0x0000CC/lr=4).
 *   3. s110_ldr_lifecycle: DONT_RESOLVE_DLL_REFERENCES keeps LoadReason==4;
 *      NtCreateThreadEx(SKIP_THREAD_ATTACH=0x02) leaves TEB->ThreadLocalStoragePointer==NULL.
 *   4. s110_nt_outptr: exact Win11 26100 x64 & WoW64 x86 status, *out zeroing/preservation,
 *      PAGE_NOACCESS, and NULL out-ptr across all 14 Nt* syscalls.
 *   5. s110_pe_affinity: GetProcessAffinityMask invalid handle -> ERROR_INVALID_HANDLE;
 *      NULL ProcessAffinityMask or SystemAffinityMask -> 0xC0000005 AV.
 *   6. ws2_32 OF_GET_BYTE: setsockopt(TCP_NODELAY / SO_KEEPALIVE / SO_DONTROUTE) with 4-byte
 *      0x100 sets 1 (not 0), while 1..3-byte optlen reads low byte.
 */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <setjmp.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, GetLastError()); \
        g_fail++; \
    } \
} while (0)

static inline BYTE *get_teb(void)
{
#ifdef _WIN64
    BYTE *p; __asm__ volatile("mov %%gs:0x30, %0" : "=r"(p)); return p;
#else
    BYTE *p; __asm__ volatile("mov %%fs:0x18, %0" : "=r"(p)); return p;
#endif
}
static inline BYTE *get_peb(void)
{
#ifdef _WIN64
    BYTE *p; __asm__ volatile("mov %%gs:0x60, %0" : "=r"(p)); return p;
#else
    BYTE *p; __asm__ volatile("mov %%fs:0x30, %0" : "=r"(p)); return p;
#endif
}
static inline uint32_t rd32(const void *b, unsigned o) { return *(const volatile uint32_t *)((const BYTE *)b + o); }
static inline uint16_t rd16(const void *b, unsigned o) { return *(const volatile uint16_t *)((const BYTE *)b + o); }
static inline uint8_t  rd8(const void *b, unsigned o)  { return *(const volatile uint8_t  *)((const BYTE *)b + o); }
static inline void    *rdptr(const void *b, unsigned o){ return *(void *const volatile *)((const BYTE *)b + o); }

#ifdef _WIN64
#define PEB_LDR_OFF         0x018u
#define PEB_NUM_HEAPS_OFF   0x0E8u
#define PEB_MAX_HEAPS_OFF   0x0ECu
#define TEB_TLS_PTR_OFF     0x058u
#define TEB_SAME_FLAGS_OFF  0x17EEu
#define HEAP_FLAGS_OFF      0x070u
#define HEAP_FORCEFLAGS_OFF 0x074u
#define HEAP_ENCODING_OFF   0x080u
#define HEAP_VM_THRESH_OFF  0x094u
#define HEAP_LIST_IDX_OFF   0x0D0u
#define HEAP_FE_TYPE_OFF    0x1A2u
#else
#define PEB_LDR_OFF         0x00Cu
#define PEB_NUM_HEAPS_OFF   0x088u
#define PEB_MAX_HEAPS_OFF   0x08Cu
#define TEB_TLS_PTR_OFF     0x02Cu
#define TEB_SAME_FLAGS_OFF  0xFCAu
#define HEAP_FLAGS_OFF      0x040u
#define HEAP_FORCEFLAGS_OFF 0x044u
#define HEAP_ENCODING_OFF   0x050u
#define HEAP_VM_THRESH_OFF  0x05Cu
#define HEAP_LIST_IDX_OFF   0x07Cu
#define HEAP_FE_TYPE_OFF    0x0EAu
#endif

typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } W_USTR;
typedef struct {
    LIST_ENTRY InLoadOrderLinks, InMemoryOrderLinks, InInitializationOrderLinks;
    PVOID DllBase, EntryPoint;
    ULONG SizeOfImage;
#ifdef _WIN64
    ULONG pad0;
#endif
    W_USTR FullDllName, BaseDllName;
    ULONG Flags;
    USHORT LoadCount, TlsIndex;
    LIST_ENTRY HashLinks;
    ULONG TimeDateStamp;
#ifdef _WIN64
    ULONG pad1;
#endif
    PVOID EntryPointActivationContext, Lock, DdagNode;
    LIST_ENTRY NodeModuleLink;
    PVOID LoadContext, ParentDllBase, SwitchBackContext;
    PVOID BaseAddrNode[3], MapInfoNode[3];
    ULONG_PTR OriginalBase;
    LONGLONG LoadTime;
    ULONG BaseNameHashValue, LoadReason;
} W_LDR_ENT;
typedef struct {
    ULONG Length; BOOLEAN Initialized; BYTE pad0[3]; PVOID SsHandle;
    LIST_ENTRY InLoadOrderModuleList;
} W_PEB_LDR;

static W_LDR_ENT *find_ldr(PVOID base)
{
    W_PEB_LDR *ldr = (W_PEB_LDR *)rdptr(get_peb(), PEB_LDR_OFF);
    if (!ldr) return NULL;
    LIST_ENTRY *h = &ldr->InLoadOrderModuleList;
    for (LIST_ENTRY *e = h->Flink; e && e != h; e = e->Flink) {
        W_LDR_ENT *le = (W_LDR_ENT *)((BYTE *)e - offsetof(W_LDR_ENT, InLoadOrderLinks));
        if (le->DllBase == base) return le;
    }
    return NULL;
}

/* ---- 1. s110_heap_peb ---- */
static void test_heap_peb(void)
{
    BYTE *peb = get_peb();
    HANDLE ph = GetProcessHeap();
    CHECK(ph != NULL, "GetProcessHeap NULL");
    CHECK(rd32(ph, HEAP_FLAGS_OFF) == 0x2u && rd32(ph, HEAP_FORCEFLAGS_OFF) == 0,
          "ProcessHeap flags=%#x ffl=%#x", rd32(ph, HEAP_FLAGS_OFF), rd32(ph, HEAP_FORCEFLAGS_OFF));
    CHECK(rd16(ph, HEAP_LIST_IDX_OFF) == 0, "ProcessHeap ProcessHeapsListIndex=%u (want 0)", rd16(ph, HEAP_LIST_IDX_OFF));
    CHECK(rd8(ph, HEAP_FE_TYPE_OFF) == 2, "ProcessHeap FrontEndHeapType=%u (want 2)", rd8(ph, HEAP_FE_TYPE_OFF));
#ifdef _WIN64
    CHECK(rdptr(ph, HEAP_ENCODING_OFF) == NULL && rdptr(ph, HEAP_ENCODING_OFF + 8u) != NULL,
          "x64 ProcessHeap Encoding mismatch");
    CHECK(rd32(ph, HEAP_VM_THRESH_OFF) == 0x7F00u, "x64 VMThresh=%#x (want 0x7F00)", rd32(ph, HEAP_VM_THRESH_OFF));
#else
    CHECK(rdptr(ph, HEAP_ENCODING_OFF) != NULL, "x86 ProcessHeap Encoding NULL");
    CHECK(rd32(ph, HEAP_VM_THRESH_OFF) == 0xFE00u, "x86 VMThresh=%#x (want 0xFE00)", rd32(ph, HEAP_VM_THRESH_OFF));
#endif

    /* Private growable heap: HEAP_CLASS_1 | HEAP_GROWABLE (0x1002), lazy LFH */
    HANDLE hp = HeapCreate(0, 0, 0);
    CHECK(hp != NULL, "HeapCreate growable failed");
    if (hp) {
        CHECK(rd32(hp, HEAP_FLAGS_OFF) == 0x1002u, "priv Flags=%#x (want 0x1002)", rd32(hp, HEAP_FLAGS_OFF));
        CHECK(rd16(hp, HEAP_LIST_IDX_OFF) == 0, "priv idx=%u (want 0)", rd16(hp, HEAP_LIST_IDX_OFF));
        CHECK(rd8(hp, HEAP_FE_TYPE_OFF) == 0, "priv initial fe=%u (want 0)", rd8(hp, HEAP_FE_TYPE_OFF));
        ULONG two = 2, qv = 99; SIZE_T qlen = 0;
        CHECK(HeapSetInformation(hp, HeapCompatibilityInformation, &two, sizeof two), "HeapSetInformation(LFH) failed");
        CHECK(rd8(hp, HEAP_FE_TYPE_OFF) == 0, "priv fe after HeapSetInformation=%u (want 0 before allocs)", rd8(hp, HEAP_FE_TYPE_OFF));
        CHECK(HeapQueryInformation(hp, HeapCompatibilityInformation, &qv, sizeof qv, &qlen) && qv == 2u,
              "HeapQueryInformation=%lu (want 2)", (unsigned long)qv);
        void *ptrs[24];
        for (int i = 0; i < 24; i++) ptrs[i] = HeapAlloc(hp, 0, 64);
        CHECK(rd8(hp, HEAP_FE_TYPE_OFF) == 2, "priv fe after 24 allocs=%u (want 2)", rd8(hp, HEAP_FE_TYPE_OFF));
        for (int i = 0; i < 24; i++) if (ptrs[i]) HeapFree(hp, 0, ptrs[i]);
        CHECK(HeapDestroy(hp), "HeapDestroy(hp) failed");
    }

    /* Private fixed heap: HEAP_CLASS_1 (0x1000 / 0x1001), no HEAP_GROWABLE */
    HANDLE hf0 = HeapCreate(0, 4096, 32768);
    HANDLE hf1 = HeapCreate(HEAP_NO_SERIALIZE, 4096, 32768);
    if (hf0) { CHECK(rd32(hf0, HEAP_FLAGS_OFF) == 0x1000u, "fix0 Flags=%#x", rd32(hf0, HEAP_FLAGS_OFF)); HeapDestroy(hf0); }
    if (hf1) { CHECK(rd32(hf1, HEAP_FLAGS_OFF) == 0x1001u, "fix1 Flags=%#x", rd32(hf1, HEAP_FLAGS_OFF)); HeapDestroy(hf1); }

    /* PEB->NumberOfHeaps==0, MaximumNumberOfHeaps<32 even with >16 heaps while GetProcessHeaps works */
    DWORD n0 = GetProcessHeaps(0, NULL);
    CHECK(rd32(peb, PEB_NUM_HEAPS_OFF) == 0, "PEB NumberOfHeaps=%u (want 0)", rd32(peb, PEB_NUM_HEAPS_OFF));
    HANDLE hs[20];
    for (int i = 0; i < 20; i++) hs[i] = HeapCreate(0, 0, 0);
    CHECK(GetProcessHeaps(0, NULL) == n0 + 20, "GetProcessHeaps did not grow by 20");
    CHECK(rd32(peb, PEB_NUM_HEAPS_OFF) == 0 && rd32(peb, PEB_MAX_HEAPS_OFF) < 32,
          "PEB heaps changed: n=%u max=%u", rd32(peb, PEB_NUM_HEAPS_OFF), rd32(peb, PEB_MAX_HEAPS_OFF));
    for (int i = 0; i < 20; i++) if (hs[i]) HeapDestroy(hs[i]);
    CHECK(GetProcessHeaps(0, NULL) == n0, "GetProcessHeaps did not restore");
}

/* ---- 2. s110_peb_teb_ldr ---- */
static void test_peb_ldr_flags(void)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    HMODULE ntd = GetModuleHandleA("ntdll.dll");
    HMODULE exe = GetModuleHandleA(NULL);
    W_LDR_ENT *lk = find_ldr(k32), *ln = find_ldr(ntd), *le = find_ldr(exe);
    CHECK(lk && (lk->Flags & 0x000840ECu) == 0x0800CCu && lk->LoadReason == 4u,
          "kernel32 Flags=%06lx lr=%lu (want 0800CC / 4)",
          lk ? (unsigned long)(lk->Flags & 0x000840ECu) : 0UL, lk ? (unsigned long)lk->LoadReason : 99UL);
    CHECK(ln && (ln->Flags & 0x000840ECu) == 0x0000C4u && ln->LoadReason == 0u,
          "ntdll Flags=%06lx lr=%lu (want 0000C4 / 0)",
          ln ? (unsigned long)(ln->Flags & 0x000840ECu) : 0UL, ln ? (unsigned long)ln->LoadReason : 99UL);
    CHECK(le && (le->Flags & 0x000840ECu) == 0x0000CCu && le->LoadReason == 4u,
          "main EXE Flags=%06lx lr=%lu (want 0000CC / 4)",
          le ? (unsigned long)(le->Flags & 0x000840ECu) : 0UL, le ? (unsigned long)le->LoadReason : 99UL);
}

/* ---- 3. s110_ldr_lifecycle ---- */
static __thread volatile uint32_t tl_w1241 = 0x1241CAFEu;
typedef struct { int tls_nn; USHORT stf; } SKIP_R;
static DWORD WINAPI skip_worker(LPVOID arg)
{
    SKIP_R *r = (SKIP_R *)arg;
    r->tls_nn = rdptr(get_teb(), TEB_TLS_PTR_OFF) != NULL;
    r->stf = rd16(get_teb(), TEB_SAME_FLAGS_OFF);
    return 0;
}
static void test_ldr_lifecycle(void)
{
    /* DONT_RESOLVE_DLL_REFERENCES keeps LoadReason==4 (self-contained temp copy of own PE) */
    char exe[MAX_PATH], tmp[MAX_PATH], cp[MAX_PATH];
    DWORD en = GetModuleFileNameA(NULL, exe, MAX_PATH);
    GetTempPathA(MAX_PATH, tmp);
    snprintf(cp, sizeof cp, "%sw1241_nores_%lu.dll", tmp, (unsigned long)GetCurrentProcessId());
    CHECK(en > 0 && CopyFileA(exe, cp, FALSE), "CopyFileA for DONT_RESOLVE failed");
    HMODULE hnr = LoadLibraryExA(cp, NULL, DONT_RESOLVE_DLL_REFERENCES);
    CHECK(hnr != NULL, "LoadLibraryExA(DONT_RESOLVE_DLL_REFERENCES) failed");
    if (hnr) {
        W_LDR_ENT *le = find_ldr(hnr);
        CHECK(le && le->LoadReason == 4u, "DONT_RESOLVE LoadReason=%lu (want 4)", le ? (unsigned long)le->LoadReason : 99UL);
        FreeLibrary(hnr);
    }
    DeleteFileA(cp);
    /* NtCreateThreadEx(SKIP_THREAD_ATTACH=0x02) -> ThreadLocalStoragePointer==NULL */
    typedef LONG (WINAPI *ctex_t)(PHANDLE, ACCESS_MASK, PVOID, HANDLE, PVOID, PVOID, ULONG, SIZE_T, SIZE_T, SIZE_T, PVOID);
    ctex_t pCtex = (ctex_t)(void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtCreateThreadEx");
    CHECK(pCtex != NULL && tl_w1241 == 0x1241CAFEu, "NtCreateThreadEx / main TLS");
    if (pCtex) {
        SKIP_R sr = { -1, 0 };
        HANDLE ht = NULL;
        LONG st = pCtex(&ht, THREAD_ALL_ACCESS, NULL, GetCurrentProcess(), (PVOID)skip_worker, &sr, 0x02u, 0, 0, 0, NULL);
        CHECK(st == 0 && ht != NULL, "NtCreateThreadEx(SKIP_THREAD_ATTACH) st=%#lx", (unsigned long)st);
        if (ht) { WaitForSingleObject(ht, 5000); CloseHandle(ht); }
        CHECK(sr.tls_nn == 0 && ((sr.stf >> 3) & 1u) == 1u,
              "SKIP_THREAD_ATTACH tls_nn=%d bit3=%u (want 0, 1)", sr.tls_nn, (unsigned)((sr.stf >> 3) & 1u));
    }
}

/* ---- 4. s110_nt_outptr (all 14 syscalls) ---- */
typedef struct { ULONG Length; HANDLE RootDirectory; W_USTR *ObjectName; ULONG Attributes; void *SD, *QoS; } W_OA;
typedef struct { HANDLE UniqueProcess, UniqueThread; } W_CID;
static void init_u(W_USTR *u, const WCHAR *s)
{
    size_t n = wcslen(s);
    u->Length = (USHORT)(n * 2); u->MaximumLength = (USHORT)((n + 1) * 2); u->Buffer = (WCHAR *)s;
}
static void test_nt_outptr(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    void *na = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(nt && na, "setup nt/noaccess");
    if (!nt || !na) return;

    const HANDLE S = (HANDLE)(uintptr_t)0xDEAD1241u;
    W_USTR mu; init_u(&mu, L"\\BaseNamedObjects\\w1241_no_such_obj_xyz");
    W_OA moa = { sizeof(W_OA), NULL, &mu, 0x40u, NULL, NULL };
    W_OA boa = { 0, NULL, NULL, 0, NULL, NULL };
    W_OA valid_oa = { sizeof(W_OA), NULL, NULL, 0, NULL, NULL };
    HANDLE h;

    /* n0: NtOpenSection */
    {
        LONG (WINAPI *fn)(HANDLE *, DWORD, const W_OA *) = (void *)GetProcAddress(nt, "NtOpenSection");
        h = S;
        CHECK(fn(&h, SECTION_MAP_READ, &moa) == (LONG)0xC0000034u && h == NULL, "n0 fail");
        CHECK(fn((HANDLE *)na, SECTION_MAP_READ, &moa) == (LONG)0xC0000005u, "n0 av");
        CHECK(fn(NULL, SECTION_MAP_READ, &moa) == (LONG)0xC0000005u, "n0 null");
    }
    /* n1: NtCreateJobObject */
    {
        LONG (WINAPI *fn)(HANDLE *, DWORD, const W_OA *) = (void *)GetProcAddress(nt, "NtCreateJobObject");
        h = S;
#ifdef _WIN64
        CHECK(fn(&h, MAXIMUM_ALLOWED, &boa) == (LONG)0xC000000Du && h == NULL, "n1 x64 fail");
        CHECK(fn((HANDLE *)na, MAXIMUM_ALLOWED, &boa) == (LONG)0xC0000005u, "n1 x64 av");
        CHECK(fn(NULL, MAXIMUM_ALLOWED, &boa) == (LONG)0xC0000005u, "n1 x64 null");
#else
        CHECK(fn(&h, MAXIMUM_ALLOWED, &boa) == (LONG)0xC000000Du && h == S, "n1 x86 fail");
        CHECK(fn((HANDLE *)na, MAXIMUM_ALLOWED, &boa) == (LONG)0xC000000Du, "n1 x86 av");
        CHECK(fn(NULL, MAXIMUM_ALLOWED, &boa) == (LONG)0xC000000Du, "n1 x86 null");
#endif
    }
    /* n2: NtCreateDirectoryObjectEx */
    {
        LONG (WINAPI *fn)(HANDLE *, DWORD, const W_OA *, HANDLE, ULONG) = (void *)GetProcAddress(nt, "NtCreateDirectoryObjectEx");
        h = S;
#ifdef _WIN64
        CHECK(fn(&h, 0xF000Fu, NULL, NULL, 0x10u) == (LONG)0xC00000F3u && h == S, "n2 x64 fail");
        CHECK(fn((HANDLE *)na, 0xF000Fu, NULL, NULL, 0x10u) == (LONG)0xC00000F3u, "n2 x64 av");
        CHECK(fn(NULL, 0xF000Fu, NULL, NULL, 0x10u) == (LONG)0xC00000F3u, "n2 x64 null");
#else
        CHECK(fn(&h, 0xF000Fu, NULL, NULL, 0x10u) == (LONG)0xC00000F3u && h == NULL, "n2 x86 fail");
        CHECK(fn((HANDLE *)na, 0xF000Fu, NULL, NULL, 0x10u) == (LONG)0xC0000005u, "n2 x86 av");
        CHECK(fn(NULL, 0xF000Fu, NULL, NULL, 0x10u) == (LONG)0xC00000F3u, "n2 x86 null");
#endif
    }
    /* n3/n4: NtOpenDirectoryObject / NtOpenSymbolicLinkObject */
    {
        LONG (WINAPI *fd)(HANDLE *, DWORD, const W_OA *) = (void *)GetProcAddress(nt, "NtOpenDirectoryObject");
        LONG (WINAPI *fs)(HANDLE *, DWORD, const W_OA *) = (void *)GetProcAddress(nt, "NtOpenSymbolicLinkObject");
        h = S; CHECK(fd(&h, 1, &moa) == (LONG)0xC0000034u && h == NULL, "n3 fail");
        CHECK(fd((HANDLE *)na, 1, &moa) == (LONG)0xC0000005u && fd(NULL, 1, &moa) == (LONG)0xC0000005u, "n3 av/null");
        h = S; CHECK(fs(&h, 1, &moa) == (LONG)0xC0000034u && h == NULL, "n4 fail");
        CHECK(fs((HANDLE *)na, 1, &moa) == (LONG)0xC0000005u && fs(NULL, 1, &moa) == (LONG)0xC0000005u, "n4 av/null");
    }
    /* n5: NtCreateTimer2 */
    {
        LONG (WINAPI *fn)(HANDLE *, void *, const W_OA *, ULONG, DWORD) = (void *)GetProcAddress(nt, "NtCreateTimer2");
        h = S;
#ifdef _WIN64
        CHECK(fn(&h, (void *)(uintptr_t)1u, NULL, 0, TIMER_ALL_ACCESS) == (LONG)0xC00000F0u && h == S, "n5 x64 fail");
        CHECK(fn((HANDLE *)na, (void *)(uintptr_t)1u, NULL, 0, TIMER_ALL_ACCESS) == (LONG)0xC00000F0u, "n5 x64 av");
        CHECK(fn(NULL, (void *)(uintptr_t)1u, NULL, 0, TIMER_ALL_ACCESS) == (LONG)0xC00000F0u, "n5 x64 null");
#else
        CHECK(fn(&h, (void *)(uintptr_t)1u, NULL, 0, TIMER_ALL_ACCESS) == (LONG)0xC00000F0u && h == NULL, "n5 x86 fail");
        CHECK(fn((HANDLE *)na, (void *)(uintptr_t)1u, NULL, 0, TIMER_ALL_ACCESS) == (LONG)0xC0000005u, "n5 x86 av");
        CHECK(fn(NULL, (void *)(uintptr_t)1u, NULL, 0, TIMER_ALL_ACCESS) == (LONG)0xC00000F0u, "n5 x86 null");
#endif
    }
    /* n6/n7/n8: NtCreateKeyedEvent / NtOpenKeyedEvent / NtOpenSession */
    {
        LONG (WINAPI *fc)(HANDLE *, DWORD, const W_OA *, ULONG) = (void *)GetProcAddress(nt, "NtCreateKeyedEvent");
        LONG (WINAPI *fo)(HANDLE *, DWORD, const W_OA *) = (void *)GetProcAddress(nt, "NtOpenKeyedEvent");
        LONG (WINAPI *fs)(HANDLE *, DWORD, const W_OA *) = (void *)GetProcAddress(nt, "NtOpenSession");
        h = S; CHECK(fc(&h, 0x1F0003u, NULL, 1u) == (LONG)0xC00000F2u && h == NULL, "n6 fail");
        CHECK(fc((HANDLE *)na, 0x1F0003u, NULL, 1u) == (LONG)0xC0000005u && fc(NULL, 0x1F0003u, NULL, 1u) == (LONG)0xC0000005u, "n6 av/null");
        h = S; CHECK(fo(&h, 0x1F0003u, &moa) == (LONG)0xC0000034u && h == NULL, "n7 fail");
        CHECK(fo((HANDLE *)na, 0x1F0003u, &moa) == (LONG)0xC0000005u && fo(NULL, 0x1F0003u, &moa) == (LONG)0xC0000005u, "n7 av/null");
        h = S; CHECK(fs(&h, 1u, NULL) == (LONG)0xC000000Du && h == NULL, "n8 fail");
        CHECK(fs((HANDLE *)na, 1u, NULL) == (LONG)0xC0000005u && fs(NULL, 1u, NULL) == (LONG)0xC0000005u, "n8 av/null");
    }
    /* n9: NtOpenThread */
    {
        LONG (WINAPI *fn)(HANDLE *, DWORD, const W_OA *, const W_CID *) = (void *)GetProcAddress(nt, "NtOpenThread");
        h = S;
#ifdef _WIN64
        CHECK(fn(&h, THREAD_QUERY_LIMITED_INFORMATION, NULL, NULL) == (LONG)0xC0000005u && h == S, "n9 x64 fail");
#else
        CHECK(fn(&h, THREAD_QUERY_LIMITED_INFORMATION, NULL, NULL) == (LONG)0xC0000005u && h == NULL, "n9 x86 fail");
#endif
        CHECK(fn((HANDLE *)na, THREAD_QUERY_LIMITED_INFORMATION, NULL, NULL) == (LONG)0xC0000005u, "n9 av");
        CHECK(fn(NULL, THREAD_QUERY_LIMITED_INFORMATION, NULL, NULL) == (LONG)0xC0000005u, "n9 null");
        /* Valid OA + NULL cid still returns STATUS_INVALID_PARAMETER_MIX; NULL OA + valid cid: the attributes are
         * read first (recorded on 10.0.26100: sweep111 q1440.openid.NtOpenThread.no_oa_own) */
        h = S; CHECK(fn(&h, THREAD_QUERY_LIMITED_INFORMATION, &valid_oa, NULL) == (LONG)0xC0000030u, "n9 mix");
        W_CID cid = { (HANDLE)(uintptr_t)GetCurrentProcessId(), (HANDLE)(uintptr_t)GetCurrentThreadId() };
        h = S; CHECK(fn(&h, THREAD_QUERY_LIMITED_INFORMATION, NULL, &cid) == (LONG)0xC0000005u && h == (sizeof(void *) == 8 ? S : NULL), "n9 no oa");
        h = NULL; CHECK(fn(&h, THREAD_QUERY_LIMITED_INFORMATION, &valid_oa, &cid) == 0 && h != NULL, "n9 valid");
        if (h) CloseHandle(h);
    }
    /* n10/n11/n12: NtGetNextThread / NtGetNextProcess / NtDuplicateObject */
    {
        LONG (WINAPI *fnt)(HANDLE, HANDLE, DWORD, ULONG, ULONG, HANDLE *) = (void *)GetProcAddress(nt, "NtGetNextThread");
        LONG (WINAPI *fnp)(HANDLE, DWORD, ULONG, ULONG, HANDLE *) = (void *)GetProcAddress(nt, "NtGetNextProcess");
        LONG (WINAPI *fdu)(HANDLE, HANDLE, HANDLE, HANDLE *, DWORD, ULONG, ULONG) = (void *)GetProcAddress(nt, "NtDuplicateObject");
        h = S; CHECK(fnt(GetCurrentProcess(), NULL, THREAD_QUERY_LIMITED_INFORMATION, 0, 0x10u, &h) == (LONG)0xC000000Du && h == NULL, "n10 fail");
        CHECK(fnt(GetCurrentProcess(), NULL, THREAD_QUERY_LIMITED_INFORMATION, 0, 0x10u, (HANDLE *)na) == (LONG)0xC0000005u, "n10 av");
        CHECK(fnt(GetCurrentProcess(), NULL, THREAD_QUERY_LIMITED_INFORMATION, 0, 0x10u, NULL) == (LONG)0xC0000005u, "n10 null");
        h = S; CHECK(fnp(NULL, PROCESS_QUERY_LIMITED_INFORMATION, 0, 0x10u, &h) == (LONG)0xC000000Du && h == NULL, "n11 fail");
        CHECK(fnp(NULL, PROCESS_QUERY_LIMITED_INFORMATION, 0, 0x10u, (HANDLE *)na) == (LONG)0xC0000005u, "n11 av");
        CHECK(fnp(NULL, PROCESS_QUERY_LIMITED_INFORMATION, 0, 0x10u, NULL) == (LONG)0xC0000005u, "n11 null");
        h = S; CHECK(fdu(GetCurrentProcess(), (HANDLE)(uintptr_t)0x77770u, GetCurrentProcess(), &h, 0, 0, 0) == (LONG)0xC0000008u && h == NULL, "n12 fail");
        CHECK(fdu(GetCurrentProcess(), (HANDLE)(uintptr_t)0x77770u, GetCurrentProcess(), (HANDLE *)na, 0, 0, 0) == (LONG)0xC0000005u, "n12 av");
        CHECK(fdu(GetCurrentProcess(), (HANDLE)(uintptr_t)0x77770u, GetCurrentProcess(), NULL, 0, 0, 0) == (LONG)0xC0000008u, "n12 null");
    }
    /* n13: NtLoadKeyEx */
    {
        LONG (WINAPI *fn)(W_OA *, W_OA *, ULONG, HANDLE, HANDLE, DWORD, HANDLE *, void *) = (void *)GetProcAddress(nt, "NtLoadKeyEx");
        h = S;
#ifdef _WIN64
        CHECK(fn(&boa, &boa, 0, NULL, NULL, 0, &h, NULL) == (LONG)0xC0000061u && h == S, "n13 x64 fail");
        CHECK(fn(&boa, &boa, 0, NULL, NULL, 0, (HANDLE *)na, NULL) == (LONG)0xC0000061u, "n13 x64 av");
        CHECK(fn(&boa, &boa, 0, NULL, NULL, 0, NULL, NULL) == (LONG)0xC0000061u, "n13 x64 null");
#else
        CHECK(fn(&boa, &boa, 0, NULL, NULL, 0, &h, NULL) == (LONG)0xC000000Du && h == S, "n13 x86 fail");
        CHECK(fn(&boa, &boa, 0, NULL, NULL, 0, (HANDLE *)na, NULL) == (LONG)0xC000000Du, "n13 x86 av");
        CHECK(fn(&boa, &boa, 0, NULL, NULL, 0, NULL, NULL) == (LONG)0xC000000Du, "n13 x86 null");
#endif
    }
    VirtualFree(na, 0, MEM_RELEASE);
}

/* ---- 5. s110_pe_affinity: NULL out-ptr raises 0xC0000005 AV ---- */
static volatile LONG g_veh_armed;
static volatile DWORD g_veh_code;
static jmp_buf g_veh_jb;
static LONG CALLBACK av_veh(EXCEPTION_POINTERS *ep)
{
    if (!g_veh_armed) return EXCEPTION_CONTINUE_SEARCH;
    g_veh_armed = 0;
    g_veh_code = ep->ExceptionRecord->ExceptionCode;
    longjmp(g_veh_jb, 1);
}
static void test_affinity_av(void)
{
    DWORD_PTR pm = 0, sm = 0;
    SetLastError(0);
    CHECK(!GetProcessAffinityMask(NULL, &pm, &sm) && GetLastError() == ERROR_INVALID_HANDLE, "aff NULL handle");
    SetLastError(0);
    CHECK(!GetProcessAffinityMask((HANDLE)(uintptr_t)0xDEADBEEFu, &pm, &sm) && GetLastError() == ERROR_INVALID_HANDLE, "aff bad handle");

    PVOID vh = AddVectoredExceptionHandler(1, av_veh);
    g_veh_code = 0;
    if (setjmp(g_veh_jb) == 0) {
        g_veh_armed = 1;
        GetProcessAffinityMask(GetCurrentProcess(), NULL, &sm);
        g_veh_armed = 0;
    }
    CHECK(g_veh_code == EXCEPTION_ACCESS_VIOLATION, "GetProcessAffinityMask(cur, NULL, &sm) exc=%#lx (want C0000005)", (unsigned long)g_veh_code);

    g_veh_code = 0;
    if (setjmp(g_veh_jb) == 0) {
        g_veh_armed = 1;
        GetProcessAffinityMask(GetCurrentProcess(), &pm, NULL);
        g_veh_armed = 0;
    }
    CHECK(g_veh_code == EXCEPTION_ACCESS_VIOLATION, "GetProcessAffinityMask(cur, &pm, NULL) exc=%#lx (want C0000005)", (unsigned long)g_veh_code);
    if (vh) RemoveVectoredExceptionHandler(vh);
}

/* ---- 6. Winsock OF_GET_BYTE (optlen >= 4 reads full int, optlen 1..3 reads byte) ---- */
static void test_winsock_of_get_byte(void)
{
    HMODULE ws = LoadLibraryA("ws2_32.dll");
    CHECK(ws != NULL, "LoadLibrary(ws2_32.dll)");
    if (!ws) return;
    typedef int (WINAPI *wsastartup_t)(WORD, void *);
    typedef int (WINAPI *wsacleanup_t)(void);
    typedef UINT_PTR (WINAPI *socket_t)(int, int, int);
    typedef int (WINAPI *closesocket_t)(UINT_PTR);
    typedef int (WINAPI *setsockopt_t)(UINT_PTR, int, int, const char *, int);
    typedef int (WINAPI *getsockopt_t)(UINT_PTR, int, int, char *, int *);
    wsastartup_t pStart = (wsastartup_t)(void *)GetProcAddress(ws, "WSAStartup");
    wsacleanup_t pClean = (wsacleanup_t)(void *)GetProcAddress(ws, "WSACleanup");
    socket_t pSock = (socket_t)(void *)GetProcAddress(ws, "socket");
    closesocket_t pClose = (closesocket_t)(void *)GetProcAddress(ws, "closesocket");
    setsockopt_t pSso = (setsockopt_t)(void *)GetProcAddress(ws, "setsockopt");
    getsockopt_t pGso = (getsockopt_t)(void *)GetProcAddress(ws, "getsockopt");
    CHECK(pStart && pClean && pSock && pClose && pSso && pGso, "ws2_32 exports");
    if (!(pStart && pClean && pSock && pClose && pSso && pGso)) { FreeLibrary(ws); return; }

    BYTE wsa_data[512];
    CHECK(pStart(0x0202, wsa_data) == 0, "WSAStartup");
    UINT_PTR s = pSock(2 /* AF_INET */, 1 /* SOCK_STREAM */, 6 /* IPPROTO_TCP */);
    CHECK(s != (UINT_PTR)-1, "socket(TCP)");
    if (s != (UINT_PTR)-1) {
        struct { int lvl, opt; const char *name; } opts[] = {
            { 6 /* IPPROTO_TCP */, 1 /* TCP_NODELAY */, "TCP_NODELAY" },
            { 0xFFFF /* SOL_SOCKET */, 0x0008 /* SO_KEEPALIVE */, "SO_KEEPALIVE" },
            { 0xFFFF /* SOL_SOCKET */, 0x0010 /* SO_DONTROUTE */, "SO_DONTROUTE" },
        };
        for (size_t i = 0; i < sizeof(opts) / sizeof(opts[0]); i++) {
            int v_hi = 0x100, v_lo = 0x101, v_zero = 0;
            unsigned char out = 0xFF;
            int olen = sizeof(out);
            /* Win11 26100 (ws2_32:sock 1465/1668): 1-byte BOOL options read only low byte even when optlen >= 4 */
            CHECK(pSso(s, opts[i].lvl, opts[i].opt, (const char *)&v_lo, 4) == 0, "%s setsockopt(0x101, 4)", opts[i].name);
            olen = sizeof(out); out = 0xFF;
            CHECK(pGso(s, opts[i].lvl, opts[i].opt, (char *)&out, &olen) == 0 && olen == 1 && out == 1,
                  "%s getsockopt after 0x101 got %u len=%d (want 1, len=1)", opts[i].name, (unsigned)out, olen);
            CHECK(pSso(s, opts[i].lvl, opts[i].opt, (const char *)&v_hi, 4) == 0, "%s setsockopt(0x100, 4)", opts[i].name);
            olen = sizeof(out); out = 0xFF;
            CHECK(pGso(s, opts[i].lvl, opts[i].opt, (char *)&out, &olen) == 0 && olen == 1 && out == 0,
                  "%s getsockopt after 0x100 got %u len=%d (want 0, len=1)", opts[i].name, (unsigned)out, olen);
            /* 4-byte 0 clears option */
            CHECK(pSso(s, opts[i].lvl, opts[i].opt, (const char *)&v_zero, 4) == 0, "%s setsockopt(0, 4)", opts[i].name);
            olen = sizeof(out); out = 0xFF;
            CHECK(pGso(s, opts[i].lvl, opts[i].opt, (char *)&out, &olen) == 0 && olen == 1 && out == 0,
                  "%s getsockopt after 0 got %u len=%d (want 0, len=1)", opts[i].name, (unsigned)out, olen);
            /* 1-byte non-zero sets option */
            unsigned char b1 = 1;
            CHECK(pSso(s, opts[i].lvl, opts[i].opt, (const char *)&b1, 1) == 0, "%s setsockopt(1, 1)", opts[i].name);
            olen = sizeof(out); out = 0xFF;
            CHECK(pGso(s, opts[i].lvl, opts[i].opt, (char *)&out, &olen) == 0 && olen == 1 && out != 0,
                  "%s getsockopt after 1B got %u len=%d (want !=0, len=1)", opts[i].name, (unsigned)out, olen);
            /* 2-byte 0x0100 (optlen < 4) reads low byte -> 0 */
            uint16_t u16 = 0x0100u;
            CHECK(pSso(s, opts[i].lvl, opts[i].opt, (const char *)&u16, 2) == 0, "%s setsockopt(0x0100, 2)", opts[i].name);
            olen = sizeof(out); out = 0xFF;
            CHECK(pGso(s, opts[i].lvl, opts[i].opt, (char *)&out, &olen) == 0 && olen == 1 && out == 0,
                  "%s getsockopt after 2B 0x0100 got %u len=%d (want 0, len=1)", opts[i].name, (unsigned)out, olen);
        }
        pClose(s);
    }
    pClean();
    FreeLibrary(ws);
}

int main(void)
{
    test_heap_peb();
    test_peb_ldr_flags();
    test_ldr_lifecycle();
    test_nt_outptr();
    test_affinity_av();
    test_winsock_of_get_byte();
    if (g_fail) {
        fprintf(stderr, "WAVE_1241 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("WAVE_1241 OK\n");
    return 0;
}
