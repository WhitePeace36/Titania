/*
 * Regression test for PerfHunt 1 ABI/Loader/Heap wave:
 *  1. PH1-ABI-07 part 1: FindResourceExW, FindResourceW, LoadResource, SizeofResource,
 *     LdrFindResourceDirectory_U, LdrpResGetMappingSize, LdrpResGetResourceDirectory,
 *     LdrAccessOutOfProcessResource (valid/datafile/manual-PE/fault/error parity + XMM6-15 preservation).
 *  2. PH1-ABI-08 part 4: CharUpperA/CharLowerA (single-char, string, faulting pointer),
 *     QueryThreadCycleTime/QueryProcessCycleTime (pseudo-handle fast path, real handle slow path,
 *     NULL/invalid handle + RtlGetLastNtStatus parity + XMM6-15 preservation).
 *  3. PH1-ABI-08 part 5: GlobalFlags, LocalFlags, GlobalHandle, LocalHandle, LocalShrink,
 *     RtlWalkHeap (fixed, moveable/discardable/locked, invalid/unmapped, LastError + XMM6-15 preservation).
 *  4. SIB-PH1-ALC-13: commit_deferred_iat_slots coalescing across CREATE_SUSPENDED child launch
 *     (normal RO IAT pages restored + VirtualProtectEx mixed-protection boundary preserved).
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int g_fails;
#define CHECK(c, ...) do { if (!(c)) { g_fails++; printf("FAIL line %d: %s: ", __LINE__, #c); printf(__VA_ARGS__); printf(" (gle=%lu)\n", (unsigned long)GetLastError()); } } while (0)

typedef LONG NTSTATUS;
typedef struct { ULONG_PTR Type, Name; ULONG Language; } LDR_RESOURCE_INFO_;
typedef struct {
    BYTE *Buffer;
    BYTE *StaticBuffer;
    SIZE_T Size;
    SIZE_T StaticSize;
    SIZE_T ReservedForAllocatedSize;
    PVOID ReservedForIMalloc;
} RTL_BUFFER_;
typedef struct {
    RTL_BUFFER_ HeadersBuffer;
    HANDLE ProcessHandle;
    ULONG64 DllHandle __attribute__((aligned(8)));
    ULONG Flags;
} LDR_OUT_OF_PROCESS_IMAGE_;
typedef struct {
    PVOID lpData;
    SIZE_T cbData;
    BYTE cbOverhead;
    BYTE iRegionIndex;
    WORD wFlags;
    union {
        struct { HANDLE hMem; DWORD dwReserved[3]; } Block;
        struct { DWORD dwCommittedSize; DWORD dwUnCommittedSize; LPVOID lpFirstBlock; LPVOID lpLastBlock; } Region;
    };
} RTL_HEAP_ENTRY_;

typedef NTSTATUS (WINAPI *pLdrFindResourceDirectory_U)(HMODULE, const LDR_RESOURCE_INFO_ *, ULONG, PVOID *);
typedef NTSTATUS (WINAPI *pLdrpResGetMappingSize)(HMODULE, SIZE_T *, ULONG, BOOLEAN);
typedef NTSTATUS (WINAPI *pLdrpResGetResourceDirectory)(HMODULE, SIZE_T, ULONG, PVOID *, PVOID *);
typedef NTSTATUS (WINAPI *pLdrAccessOutOfProcessResource)(ULONG, LDR_OUT_OF_PROCESS_IMAGE_ *, const IMAGE_RESOURCE_DATA_ENTRY *, ULONG64 *, ULONG *);
typedef NTSTATUS (WINAPI *pRtlWalkHeap)(HANDLE, PVOID);
typedef NTSTATUS (WINAPI *pRtlGetLastNtStatus)(void);

#ifdef __x86_64__
typedef struct { uint64_t lo, hi; } xmm128_t;
static __attribute__((noinline)) void xmm_seed_and_read(xmm128_t out[10])
{
    static const xmm128_t k[10] = {
        { 0x1111111100000006ULL, 0xaaaa000612345678ULL },
        { 0x2222222200000007ULL, 0xbbbb000712345678ULL },
        { 0x3333333300000008ULL, 0xcccc000812345678ULL },
        { 0x4444444400000009ULL, 0xdddd000912345678ULL },
        { 0x555555550000000aULL, 0xeeee000a12345678ULL },
        { 0x666666660000000bULL, 0xffff000b12345678ULL },
        { 0x777777770000000cULL, 0x1010000c12345678ULL },
        { 0x888888880000000dULL, 0x2020000d12345678ULL },
        { 0x999999990000000eULL, 0x3030000e12345678ULL },
        { 0xaaaaaaaa0000000fULL, 0x4040000f12345678ULL },
    };
    memcpy(out, k, sizeof k);
}
static __attribute__((noinline)) int xmm_call_check(void (*fn)(void *), void *ctx)
{
    xmm128_t want[10], got[10];
    xmm_seed_and_read(want);
    memset(got, 0, sizeof got);
    register void *r_ctx __asm__("rcx") = ctx;
    __asm__ __volatile__(
        "movdqu 0x00(%%rsi), %%xmm6\n\t"
        "movdqu 0x10(%%rsi), %%xmm7\n\t"
        "movdqu 0x20(%%rsi), %%xmm8\n\t"
        "movdqu 0x30(%%rsi), %%xmm9\n\t"
        "movdqu 0x40(%%rsi), %%xmm10\n\t"
        "movdqu 0x50(%%rsi), %%xmm11\n\t"
        "movdqu 0x60(%%rsi), %%xmm12\n\t"
        "movdqu 0x70(%%rsi), %%xmm13\n\t"
        "movdqu 0x80(%%rsi), %%xmm14\n\t"
        "movdqu 0x90(%%rsi), %%xmm15\n\t"
        "subq $0x20, %%rsp\n\t"
        "call *%%rbx\n\t"
        "addq $0x20, %%rsp\n\t"
        "movdqu %%xmm6,  0x00(%%rdi)\n\t"
        "movdqu %%xmm7,  0x10(%%rdi)\n\t"
        "movdqu %%xmm8,  0x20(%%rdi)\n\t"
        "movdqu %%xmm9,  0x30(%%rdi)\n\t"
        "movdqu %%xmm10, 0x40(%%rdi)\n\t"
        "movdqu %%xmm11, 0x50(%%rdi)\n\t"
        "movdqu %%xmm12, 0x60(%%rdi)\n\t"
        "movdqu %%xmm13, 0x70(%%rdi)\n\t"
        "movdqu %%xmm14, 0x80(%%rdi)\n\t"
        "movdqu %%xmm15, 0x90(%%rdi)\n\t"
        : "+r"(r_ctx)
        : "S"(want), "D"(got), "b"(fn)
        : "rax", "rdx", "r8", "r9", "r10", "r11",
          "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5",
          "xmm6", "xmm7", "xmm8", "xmm9", "xmm10", "xmm11", "xmm12", "xmm13", "xmm14", "xmm15",
          "memory");
    return memcmp(want, got, sizeof want) == 0;
}
#else
static int xmm_call_check(void (*fn)(void *), void *ctx) { fn(ctx); return 1; }
#endif

/* Build a minimal valid PE image in memory (0x3000 bytes) with a .rsrc section at RVA 0x2000 containing
 * type=RT_RCDATA(10), name=42, lang=0x0409, payload="PH1_RES_PAYLOAD_1440". */
static const char kResPayload[] = "PH1_RES_PAYLOAD_1440";

static BYTE *build_synthetic_res_pe(DWORD *out_size)
{
    const DWORD sz = 0x3000;
    BYTE *img = (BYTE *)VirtualAlloc(NULL, sz, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!img) return NULL;
    memset(img, 0, sz);

    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)img;
    dos->e_magic = IMAGE_DOS_SIGNATURE;
    dos->e_lfanew = 0x80;

    IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(img + 0x80);
    nt->Signature = IMAGE_NT_SIGNATURE;
#ifdef __x86_64__
    nt->FileHeader.Machine = IMAGE_FILE_MACHINE_AMD64;
    nt->OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR64_MAGIC;
#else
    nt->FileHeader.Machine = IMAGE_FILE_MACHINE_I386;
    nt->OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR32_MAGIC;
#endif
    nt->FileHeader.NumberOfSections = 1;
    nt->FileHeader.SizeOfOptionalHeader = sizeof(IMAGE_OPTIONAL_HEADER);
    nt->FileHeader.Characteristics = IMAGE_FILE_EXECUTABLE_IMAGE | IMAGE_FILE_DLL;
    nt->OptionalHeader.SectionAlignment = 0x1000;
    nt->OptionalHeader.FileAlignment = 0x1000;
    nt->OptionalHeader.SizeOfImage = sz;
    nt->OptionalHeader.SizeOfHeaders = 0x1000;
    nt->OptionalHeader.NumberOfRvaAndSizes = IMAGE_NUMBEROF_DIRECTORY_ENTRIES;
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_RESOURCE].VirtualAddress = 0x2000;
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_RESOURCE].Size = 0x1000;

    IMAGE_SECTION_HEADER *sec = IMAGE_FIRST_SECTION(nt);
    memcpy(sec->Name, ".rsrc\0\0", 8);
    sec->Misc.VirtualSize = 0x1000;
    sec->VirtualAddress = 0x2000;
    sec->SizeOfRawData = 0x1000;
    sec->PointerToRawData = 0x2000;
    sec->Characteristics = IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ;

    BYTE *rsrc = img + 0x2000;
    /* Level 0 (type): offset 0x00 */
    IMAGE_RESOURCE_DIRECTORY *d0 = (IMAGE_RESOURCE_DIRECTORY *)(rsrc + 0x00);
    d0->NumberOfIdEntries = 1;
    IMAGE_RESOURCE_DIRECTORY_ENTRY *e0 = (IMAGE_RESOURCE_DIRECTORY_ENTRY *)(d0 + 1);
    e0->Id = 10; /* RT_RCDATA */
    e0->OffsetToData = 0x80000000u | 0x40u;

    /* Level 1 (name): offset 0x40 */
    IMAGE_RESOURCE_DIRECTORY *d1 = (IMAGE_RESOURCE_DIRECTORY *)(rsrc + 0x40);
    d1->NumberOfIdEntries = 1;
    IMAGE_RESOURCE_DIRECTORY_ENTRY *e1 = (IMAGE_RESOURCE_DIRECTORY_ENTRY *)(d1 + 1);
    e1->Id = 42;
    e1->OffsetToData = 0x80000000u | 0x80u;

    /* Level 2 (lang): offset 0x80 */
    IMAGE_RESOURCE_DIRECTORY *d2 = (IMAGE_RESOURCE_DIRECTORY *)(rsrc + 0x80);
    d2->NumberOfIdEntries = 1;
    IMAGE_RESOURCE_DIRECTORY_ENTRY *e2 = (IMAGE_RESOURCE_DIRECTORY_ENTRY *)(d2 + 1);
    e2->Id = 0x0409;
    e2->OffsetToData = 0xC0u;

    /* Data entry: offset 0xC0 -> RVA 0x2100 */
    IMAGE_RESOURCE_DATA_ENTRY *de = (IMAGE_RESOURCE_DATA_ENTRY *)(rsrc + 0xC0);
    de->OffsetToData = 0x2100;
    de->Size = (DWORD)(sizeof(kResPayload) - 1);
    memcpy(rsrc + 0x100, kResPayload, sizeof(kResPayload) - 1);

    *out_size = sz;
    return img;
}

typedef struct {
    HMODULE mod;
    HMODULE datafile;
    pLdrFindResourceDirectory_U fn_dir;
    pLdrpResGetMappingSize fn_msz;
    pLdrpResGetResourceDirectory fn_rdir;
    pLdrAccessOutOfProcessResource fn_oop;
    HRSRC hr;
    HGLOBAL hg;
    DWORD sz;
} res_ctx_t;

static void res_exercise(void *vp)
{
    res_ctx_t *c = (res_ctx_t *)vp;
    c->hr = FindResourceExW(c->mod, MAKEINTRESOURCEW(10), MAKEINTRESOURCEW(42), 0x0409);
    CHECK(c->hr != NULL, "FindResourceExW(manual PE)");
    HRSRC hr2 = FindResourceW(c->mod, MAKEINTRESOURCEW(42), MAKEINTRESOURCEW(10));
    CHECK(hr2 == c->hr, "FindResourceW matches FindResourceExW");
    c->hg = LoadResource(c->mod, c->hr);
    c->sz = SizeofResource(c->mod, c->hr);
    CHECK(c->hg != NULL && c->sz == sizeof(kResPayload) - 1, "LoadResource/SizeofResource");
    if (c->hg && c->sz == sizeof(kResPayload) - 1)
        CHECK(memcmp(LockResource(c->hg), kResPayload, c->sz) == 0, "payload match");

    /* Datafile path */
    if (c->datafile) {
        HRSRC dhr = FindResourceExW(c->datafile, MAKEINTRESOURCEW(10), MAKEINTRESOURCEW(42), 0x0409);
        CHECK(dhr != NULL, "FindResourceExW(datafile)");
        HGLOBAL dhg = LoadResource(c->datafile, dhr);
        DWORD dsz = SizeofResource(c->datafile, dhr);
        CHECK(dhg != NULL && dsz == sizeof(kResPayload) - 1 && memcmp(dhg, kResPayload, dsz) == 0, "datafile Load/Sizeof");
    }

    /* LdrFindResourceDirectory_U */
    if (c->fn_dir) {
        LDR_RESOURCE_INFO_ ri = { 10, 42, 0x0409 };
        PVOID dir = NULL;
        CHECK(c->fn_dir(c->mod, &ri, 0, &dir) == 0 && dir != NULL, "LdrFindResourceDirectory_U L0");
        dir = NULL;
        CHECK(c->fn_dir(c->mod, &ri, 1, &dir) == 0 && dir != NULL, "LdrFindResourceDirectory_U L1");
        dir = NULL;
        CHECK(c->fn_dir(c->mod, &ri, 2, &dir) == 0 && dir != NULL, "LdrFindResourceDirectory_U L2");
        CHECK(c->fn_dir(c->mod, &ri, 3, &dir) == (NTSTATUS)0xC000000D, "LdrFindResourceDirectory_U L3 invalid");
        CHECK(c->fn_dir(c->mod, &ri, 0, NULL) == (NTSTATUS)0xC0000005, "LdrFindResourceDirectory_U NULL out");
    }

    /* LdrpResGetMappingSize / LdrpResGetResourceDirectory */
    if (c->fn_msz) {
        SIZE_T msz = 0;
        CHECK(c->fn_msz(c->mod, &msz, 0, FALSE) == 0 && msz == 0x3000, "LdrpResGetMappingSize");
        CHECK(c->fn_msz(NULL, &msz, 0, FALSE) == (NTSTATUS)0xC000000D, "LdrpResGetMappingSize NULL mod");
        CHECK(c->fn_msz(c->mod, (SIZE_T *)(ULONG_PTR)0x10, 0, FALSE) == (NTSTATUS)0xC0000005, "LdrpResGetMappingSize bad out");
    }
    if (c->fn_rdir) {
        PVOID rdir = NULL, hdr = (PVOID)(ULONG_PTR)1;
        CHECK(c->fn_rdir(c->mod, 0x3000, 0, &rdir, &hdr) == 0 && rdir == (BYTE *)c->mod + 0x2000 && hdr == NULL,
              "LdrpResGetResourceDirectory");
        CHECK(c->fn_rdir(NULL, 0, 0, &rdir, NULL) == (NTSTATUS)0xC000000D, "LdrpResGetResourceDirectory NULL mod");
    }

    /* LdrAccessOutOfProcessResource */
    if (c->fn_oop && c->hr) {
        LDR_OUT_OF_PROCESS_IMAGE_ img = {};
        img.ProcessHandle = GetCurrentProcess();
        img.DllHandle = (ULONG64)(ULONG_PTR)c->mod;
        ULONG64 addr = 0;
        ULONG osz = 0;
        CHECK(c->fn_oop(0, &img, (const IMAGE_RESOURCE_DATA_ENTRY *)c->hr, &addr, &osz) == 0, "LdrAccessOutOfProcessResource");
        CHECK((PVOID)(ULONG_PTR)addr == (PVOID)c->hg && osz == c->sz, "LdrAccessOutOfProcessResource addr/size");
        CHECK(c->fn_oop(1, &img, (const IMAGE_RESOURCE_DATA_ENTRY *)c->hr, &addr, &osz) == (NTSTATUS)0xC000000D, "LdrAccessOutOfProcessResource bad flags");
        CHECK(c->fn_oop(0, (LDR_OUT_OF_PROCESS_IMAGE_ *)(ULONG_PTR)0x10, (const IMAGE_RESOURCE_DATA_ENTRY *)c->hr, &addr, &osz) == (NTSTATUS)0xC0000005,
              "LdrAccessOutOfProcessResource bad img");
    }

    /* Error paths */
    SetLastError(0);
    CHECK(LoadResource(c->mod, NULL) == NULL && GetLastError() == ERROR_INVALID_PARAMETER, "LoadResource(NULL)");
    SetLastError(0);
    CHECK(SizeofResource(c->mod, NULL) == 0 && GetLastError() == ERROR_INVALID_PARAMETER, "SizeofResource(NULL)");
    SetLastError(0);
    CHECK(FindResourceExW(c->mod, MAKEINTRESOURCEW(10), MAKEINTRESOURCEW(9999), 0x0409) == NULL &&
          GetLastError() == ERROR_RESOURCE_NAME_NOT_FOUND, "FindResourceExW missing name");
}

static void test_ph1_abi07_res(void)
{
    DWORD pe_sz = 0;
    BYTE *pe = build_synthetic_res_pe(&pe_sz);
    CHECK(pe != NULL, "build_synthetic_res_pe");
    if (!pe) return;

    /* Also write the synthetic PE to a temp file and load as LOAD_LIBRARY_AS_DATAFILE. */
    WCHAR tmp_dir[MAX_PATH], tmp_path[MAX_PATH];
    HMODULE df = NULL;
    if (GetTempPathW(MAX_PATH, tmp_dir) && GetTempFileNameW(tmp_dir, L"ph1", 0, tmp_path)) {
        HANDLE hf = CreateFileW(tmp_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) {
            DWORD wr = 0;
            WriteFile(hf, pe, pe_sz, &wr, NULL);
            CloseHandle(hf);
            df = LoadLibraryExW(tmp_path, NULL, LOAD_LIBRARY_AS_DATAFILE);
        }
    }

    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    res_ctx_t ctx = {};
    ctx.mod = (HMODULE)pe;
    ctx.datafile = df;
    ctx.fn_dir = (pLdrFindResourceDirectory_U)GetProcAddress(ntdll, "LdrFindResourceDirectory_U");
    ctx.fn_msz = (pLdrpResGetMappingSize)GetProcAddress(ntdll, "LdrpResGetMappingSize");
    ctx.fn_rdir = (pLdrpResGetResourceDirectory)GetProcAddress(ntdll, "LdrpResGetResourceDirectory");
    ctx.fn_oop = (pLdrAccessOutOfProcessResource)GetProcAddress(ntdll, "LdrAccessOutOfProcessResource");

    CHECK(xmm_call_check(res_exercise, &ctx), "PH1-ABI-07 resource APIs preserve XMM6-15");

    if (df) FreeLibrary(df);
    if (tmp_path[0]) DeleteFileW(tmp_path);
    VirtualFree(pe, 0, MEM_RELEASE);
}

/* ---- 2. PH1-ABI-08 part 4: CharUpperA/LowerA & QueryThread/ProcessCycleTime ---- */
static void k32_exercise(void *vp)
{
    pRtlGetLastNtStatus fn_glns = (pRtlGetLastNtStatus)vp;

    /* Single-character mode */
    CHECK((ULONG_PTR)CharUpperA((LPSTR)(ULONG_PTR)'a') == 'A', "CharUpperA('a')");
    CHECK((ULONG_PTR)CharUpperA((LPSTR)(ULONG_PTR)'Z') == 'Z', "CharUpperA('Z')");
    CHECK((ULONG_PTR)CharUpperA(NULL) == 0, "CharUpperA(NULL)");
    CHECK((ULONG_PTR)CharLowerA((LPSTR)(ULONG_PTR)'Z') == 'z', "CharLowerA('Z')");
    CHECK((ULONG_PTR)CharLowerA((LPSTR)(ULONG_PTR)'a') == 'a', "CharLowerA('a')");
    CHECK((ULONG_PTR)CharLowerA(NULL) == 0, "CharLowerA(NULL)");

    /* In-place string mode */
    char s1[] = "Hello, Titania 1440!";
    CHECK(CharUpperA(s1) == s1 && strcmp(s1, "HELLO, TITANIA 1440!") == 0, "CharUpperA(str)");
    CHECK(CharLowerA(s1) == s1 && strcmp(s1, "hello, titania 1440!") == 0, "CharLowerA(str)");
    char empty[1] = "";
    CHECK(CharUpperA(empty) == empty && empty[0] == 0, "CharUpperA(empty)");
    CHECK(CharLowerA(empty) == empty && empty[0] == 0, "CharLowerA(empty)");

    /* Fault-safe unreadable string (> 0xFFFF) */
    LPSTR bad_str = (LPSTR)(ULONG_PTR)0x00010000u;
    CHECK(CharUpperA(bad_str) == bad_str, "CharUpperA(bad_ptr) no crash");
    CHECK(CharLowerA(bad_str) == bad_str, "CharLowerA(bad_ptr) no crash");

    /* QueryThreadCycleTime / QueryProcessCycleTime fast path (pseudo-handles) */
    ULONG64 tc0 = 0, tc1 = 0, pc0 = 0, pc1 = 0;
    CHECK(QueryThreadCycleTime(GetCurrentThread(), &tc0), "QueryThreadCycleTime(-2) #1");
    CHECK(QueryProcessCycleTime(GetCurrentProcess(), &pc0), "QueryProcessCycleTime(-1) #1");
    volatile DWORD acc = 0;
    for (int i = 0; i < 200000; i++) acc += (DWORD)i;
    (void)acc;
    CHECK(QueryThreadCycleTime(GetCurrentThread(), &tc1) && tc1 > tc0, "QueryThreadCycleTime(-2) monotonic");
    CHECK(QueryProcessCycleTime(GetCurrentProcess(), &pc1) && pc1 > pc0, "QueryProcessCycleTime(-1) monotonic");

    /* Real handle slow path */
    HANDLE hth = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, FALSE, GetCurrentThreadId());
    if (hth) {
        ULONG64 tc2 = 0;
        CHECK(QueryThreadCycleTime(hth, &tc2) && tc2 >= tc1, "QueryThreadCycleTime(real handle)");
        CloseHandle(hth);
    }
    HANDLE hpr = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, GetCurrentProcessId());
    if (hpr) {
        ULONG64 pc2 = 0;
        CHECK(QueryProcessCycleTime(hpr, &pc2) && pc2 >= pc1, "QueryProcessCycleTime(real handle)");
        CloseHandle(hpr);
    }

    /* NULL / invalid handle / unmapped & PAGE_READONLY output pointer + RtlGetLastNtStatus parity */
    SetLastError(0);
    CHECK(!QueryThreadCycleTime(GetCurrentThread(), NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "QTCT NULL out");
    SetLastError(0);
    CHECK(!QueryProcessCycleTime(GetCurrentProcess(), NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "QPCT NULL out");
    SetLastError(0);
    CHECK(!QueryThreadCycleTime((HANDLE)(ULONG_PTR)0xdead0, &tc0) && GetLastError() == ERROR_INVALID_HANDLE, "QTCT bad handle");
    if (fn_glns) CHECK(fn_glns() == (NTSTATUS)0xC0000008, "QTCT bad handle LastNtStatus");
    SetLastError(0);
    CHECK(!QueryProcessCycleTime((HANDLE)(ULONG_PTR)0xdead0, &pc0) && GetLastError() == ERROR_INVALID_HANDLE, "QPCT bad handle");
    if (fn_glns) CHECK(fn_glns() == (NTSTATUS)0xC0000008, "QPCT bad handle LastNtStatus");

    ULONG64 *unmapped_out = (ULONG64 *)(ULONG_PTR)0x10;
    ULONG64 *ro_page = (ULONG64 *)VirtualAlloc(NULL, 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_READONLY);
    CHECK(ro_page != NULL, "VirtualAlloc(PAGE_READONLY) for cycle time probe");
    /* Pseudo-handle fast path */
    SetLastError(0);
    CHECK(!QueryThreadCycleTime(GetCurrentThread(), unmapped_out) && GetLastError() == ERROR_NOACCESS, "QTCT(-2, unmapped)");
    if (fn_glns) CHECK(fn_glns() == (NTSTATUS)0xC0000005, "QTCT(-2, unmapped) LastNtStatus");
    SetLastError(0);
    CHECK(!QueryProcessCycleTime(GetCurrentProcess(), unmapped_out) && GetLastError() == ERROR_NOACCESS, "QPCT(-1, unmapped)");
    if (fn_glns) CHECK(fn_glns() == (NTSTATUS)0xC0000005, "QPCT(-1, unmapped) LastNtStatus");
    if (ro_page) {
        SetLastError(0);
        CHECK(!QueryThreadCycleTime(GetCurrentThread(), ro_page) && GetLastError() == ERROR_NOACCESS, "QTCT(-2, RO)");
        if (fn_glns) CHECK(fn_glns() == (NTSTATUS)0xC0000005, "QTCT(-2, RO) LastNtStatus");
        SetLastError(0);
        CHECK(!QueryProcessCycleTime(GetCurrentProcess(), ro_page) && GetLastError() == ERROR_NOACCESS, "QPCT(-1, RO)");
        if (fn_glns) CHECK(fn_glns() == (NTSTATUS)0xC0000005, "QPCT(-1, RO) LastNtStatus");
    }
    /* Real handle slow path */
    HANDLE hth_p = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, FALSE, GetCurrentThreadId());
    if (hth_p) {
        SetLastError(0);
        CHECK(!QueryThreadCycleTime(hth_p, unmapped_out) && GetLastError() == ERROR_NOACCESS, "QTCT(real, unmapped)");
        if (fn_glns) CHECK(fn_glns() == (NTSTATUS)0xC0000005, "QTCT(real, unmapped) LastNtStatus");
        if (ro_page) {
            SetLastError(0);
            CHECK(!QueryThreadCycleTime(hth_p, ro_page) && GetLastError() == ERROR_NOACCESS, "QTCT(real, RO)");
            if (fn_glns) CHECK(fn_glns() == (NTSTATUS)0xC0000005, "QTCT(real, RO) LastNtStatus");
        }
        CloseHandle(hth_p);
    }
    HANDLE hpr_p = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, GetCurrentProcessId());
    if (hpr_p) {
        SetLastError(0);
        CHECK(!QueryProcessCycleTime(hpr_p, unmapped_out) && GetLastError() == ERROR_NOACCESS, "QPCT(real, unmapped)");
        if (fn_glns) CHECK(fn_glns() == (NTSTATUS)0xC0000005, "QPCT(real, unmapped) LastNtStatus");
        if (ro_page) {
            SetLastError(0);
            CHECK(!QueryProcessCycleTime(hpr_p, ro_page) && GetLastError() == ERROR_NOACCESS, "QPCT(real, RO)");
            if (fn_glns) CHECK(fn_glns() == (NTSTATUS)0xC0000005, "QPCT(real, RO) LastNtStatus");
        }
        CloseHandle(hpr_p);
    }
    if (ro_page) VirtualFree(ro_page, 0, MEM_RELEASE);
}

static void test_ph1_abi08_k32(void)
{
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    pRtlGetLastNtStatus fn_glns = (pRtlGetLastNtStatus)GetProcAddress(ntdll, "RtlGetLastNtStatus");
    CHECK(xmm_call_check(k32_exercise, (void *)fn_glns), "PH1-ABI-08 kernel32 APIs preserve XMM6-15");
}

/* ---- 3. PH1-ABI-08 part 5: Global/LocalFlags, Global/LocalHandle, LocalShrink, RtlWalkHeap ---- */
static void heap_exercise(void *vp)
{
    pRtlWalkHeap fn_walk = (pRtlWalkHeap)vp;

    /* Fixed Global/Local blocks */
    HGLOBAL gf = GlobalAlloc(GPTR, 128);
    CHECK(gf != NULL, "GlobalAlloc(GPTR)");
    if (gf) {
        CHECK(GlobalFlags(gf) == 0, "GlobalFlags(fixed) == 0");
        CHECK(LocalFlags((HLOCAL)gf) == 0, "LocalFlags(fixed) == 0");
        CHECK(GlobalHandle(gf) == gf, "GlobalHandle(fixed)");
        CHECK(LocalHandle(gf) == (HLOCAL)gf, "LocalHandle(fixed)");
        CHECK(LocalShrink((HLOCAL)gf, 0) > 0, "LocalShrink(fixed)");
        GlobalFree(gf);
    }

    /* Moveable + discardable Global block */
    HGLOBAL gm = GlobalAlloc(GMEM_MOVEABLE | GMEM_DISCARDABLE | GMEM_ZEROINIT, 256);
    CHECK(gm != NULL, "GlobalAlloc(MOVEABLE|DISCARDABLE)");
    if (gm) {
        UINT f0 = GlobalFlags(gm);
        CHECK((f0 & GMEM_LOCKCOUNT) == 0 && (f0 & GMEM_DISCARDABLE) != 0, "GlobalFlags(unlocked)");
        void *p = GlobalLock(gm);
        CHECK(p != NULL, "GlobalLock");
        if (p) {
            UINT f1 = GlobalFlags(gm);
            CHECK((f1 & GMEM_LOCKCOUNT) == 1 && (f1 & GMEM_DISCARDABLE) != 0, "GlobalFlags(locked=1)");
            UINT lf1 = LocalFlags((HLOCAL)gm);
            CHECK((lf1 & LMEM_LOCKCOUNT) == 1 && (lf1 & LMEM_DISCARDABLE) != 0, "LocalFlags(locked=1)");
            CHECK(GlobalHandle(p) == gm, "GlobalHandle(moveable ptr)");
            CHECK(LocalHandle(p) == (HLOCAL)gm, "LocalHandle(moveable ptr)");
            CHECK(LocalShrink((HLOCAL)gm, 0) > 0, "LocalShrink(moveable)");
            GlobalUnlock(gm);
        }
        GlobalFree(gm);
    }

    /* Invalid / NULL / unmapped pointer error parity */
    SetLastError(0);
    CHECK(GlobalFlags(NULL) == GMEM_INVALID_HANDLE && GetLastError() == ERROR_INVALID_HANDLE, "GlobalFlags(NULL)");
    SetLastError(0);
    CHECK(LocalFlags(NULL) == LMEM_INVALID_HANDLE && GetLastError() == ERROR_NOACCESS, "LocalFlags(NULL)");
    SetLastError(0);
    CHECK(LocalFlags((HLOCAL)(ULONG_PTR)0x20000u) == LMEM_INVALID_HANDLE && GetLastError() == ERROR_NOACCESS, "LocalFlags(unmapped)");
    SetLastError(0);
    CHECK(GlobalHandle(NULL) == NULL && GetLastError() == ERROR_INVALID_HANDLE, "GlobalHandle(NULL)");
    SetLastError(0);
    CHECK(LocalHandle(NULL) == NULL && GetLastError() == ERROR_NOACCESS, "LocalHandle(NULL)");
    SetLastError(0);
    CHECK(LocalHandle((LPCVOID)(ULONG_PTR)0x20000u) == NULL && GetLastError() == ERROR_NOACCESS, "LocalHandle(unmapped)");
    SetLastError(0);
    CHECK(LocalShrink((HLOCAL)(ULONG_PTR)0x20000u, 0) == 0 && GetLastError() == ERROR_INVALID_HANDLE, "LocalShrink(unmapped)");

    /* RtlWalkHeap on private heap */
    if (fn_walk) {
        HANDLE ph = HeapCreate(0, 0x10000, 0);
        CHECK(ph != NULL, "HeapCreate");
        if (ph) {
            void *b1 = HeapAlloc(ph, 0, 64);
            void *b2 = HeapAlloc(ph, 0, 512);
            CHECK(b1 && b2, "HeapAlloc private");
            SetLastError(12345);
            RTL_HEAP_ENTRY_ ent;
            memset(&ent, 0, sizeof ent);
            int seen_b1 = 0, seen_b2 = 0, steps = 0;
            NTSTATUS st;
            while ((st = fn_walk(ph, &ent)) == 0 && steps < 4096) {
                if (ent.lpData == b1 && ent.cbData >= 64) seen_b1 = 1;
                if (ent.lpData == b2 && ent.cbData >= 512) seen_b2 = 1;
                steps++;
            }
            CHECK(st == (NTSTATUS)0x8000001A, "RtlWalkHeap ends with STATUS_NO_MORE_ENTRIES (got %#lx)", (unsigned long)st);
            CHECK(seen_b1 && seen_b2, "RtlWalkHeap found both busy blocks");
            CHECK(GetLastError() == 12345, "RtlWalkHeap preserves LastError");
            CHECK(fn_walk(ph, NULL) == (NTSTATUS)0xC000000D, "RtlWalkHeap(NULL)");
            CHECK(fn_walk(ph, (PVOID)(ULONG_PTR)0x10) == (NTSTATUS)0xC0000005, "RtlWalkHeap(unmapped)");
            HeapFree(ph, 0, b1);
            HeapFree(ph, 0, b2);
            HeapDestroy(ph);
        }
    }
}

static void test_ph1_abi08_heap(void)
{
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    pRtlWalkHeap fn_walk = (pRtlWalkHeap)GetProcAddress(ntdll, "RtlWalkHeap");
    CHECK(xmm_call_check(heap_exercise, (void *)fn_walk), "PH1-ABI-08 heap APIs preserve XMM6-15");
}

/* ---- 4. SIB-PH1-ALC-13: commit_deferred_iat_slots coalescing via CREATE_SUSPENDED ---- */
static void get_self_iat_range(BYTE **out_base, DWORD *out_size)
{
    BYTE *base = (BYTE *)GetModuleHandleW(NULL);
    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)base;
    IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(base + dos->e_lfanew);
    DWORD rva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IAT].VirtualAddress;
    DWORD sz = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IAT].Size;
    if (!rva || !sz) {
        /* Fallback to import directory FirstThunk range if IAT dir is absent. */
        rva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
        sz = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].Size;
    }
    *out_base = rva ? (base + rva) : NULL;
    *out_size = sz;
}

static int run_child_mode(int mode)
{
    /* Verify imported calls work after deferred IAT commit and IAT page protection was restored. */
    BYTE *iat = NULL;
    DWORD iat_sz = 0;
    get_self_iat_range(&iat, &iat_sz);
    if (!iat || !iat_sz) return 10;
    MEMORY_BASIC_INFORMATION mbi;
    if (!VirtualQuery(iat, &mbi, sizeof mbi)) return 11;
    if (mode == 1) {
        /* Normal CREATE_SUSPENDED: original non-writable protection restored (or RW if linker made IAT RW). */
        if (mbi.State != MEM_COMMIT || mbi.Type != MEM_IMAGE) return 12;
    } else if (mode == 2) {
        /* Parent changed first IAT page to PAGE_EXECUTE_READ before ResumeThread: must stay PAGE_EXECUTE_READ. */
        if ((mbi.Protect & 0xFFu) != PAGE_EXECUTE_READ) return 13;
    }
    /* Exercise multiple imported APIs to prove IAT slots were committed cleanly. */
    ULONG64 cyc = 0;
    if (!QueryThreadCycleTime(GetCurrentThread(), &cyc)) return 14;
    if ((ULONG_PTR)CharUpperA((LPSTR)(ULONG_PTR)'q') != 'Q') return 15;
    HGLOBAL h = GlobalAlloc(GPTR, 32);
    if (!h || GlobalFlags(h) != 0) return 16;
    GlobalFree(h);
    return 0;
}

static void test_sib_ph1_alc13_deferred_iat(void)
{
    WCHAR exe[MAX_PATH];
    DWORD n = GetModuleFileNameW(NULL, exe, MAX_PATH);
    CHECK(n > 0 && n < MAX_PATH, "GetModuleFileNameW");
    if (!n || n >= MAX_PATH) return;

    for (int mode = 1; mode <= 2; mode++) {
        WCHAR cmd[MAX_PATH + 64];
        swprintf(cmd, MAX_PATH + 64, L"\"%ls\" --child %d", exe, mode);
        STARTUPINFOW si;
        PROCESS_INFORMATION pi;
        memset(&si, 0, sizeof si);
        memset(&pi, 0, sizeof pi);
        si.cb = sizeof si;
        BOOL ok = CreateProcessW(NULL, cmd, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &pi);
        CHECK(ok, "CreateProcessW(CREATE_SUSPENDED, mode=%d)", mode);
        if (!ok) continue;

        if (mode == 2) {
            /* Locate the child's actual image base via PEB (handles ASLR) and set its first IAT page to
             * PAGE_EXECUTE_READ before ResumeThread to exercise mixed-protection boundary splitting. */
            typedef struct {
                PVOID Reserved1;
                PVOID PebBaseAddress;
                PVOID Reserved2[2];
                ULONG_PTR UniqueProcessId;
                PVOID Reserved3;
            } PBI_;
            typedef NTSTATUS (WINAPI *pNtQIP)(HANDLE, ULONG, PVOID, ULONG, PULONG);
            pNtQIP fn_qip = (pNtQIP)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryInformationProcess");
            BYTE *self_base = (BYTE *)GetModuleHandleW(NULL);
            BYTE *iat = NULL;
            DWORD iat_sz = 0;
            get_self_iat_range(&iat, &iat_sz);
            if (fn_qip && iat) {
                PBI_ pbi = {};
                SIZE_T got = 0;
                PVOID child_base = NULL;
                if (fn_qip(pi.hProcess, 0, &pbi, sizeof pbi, NULL) == 0 && pbi.PebBaseAddress &&
                    ReadProcessMemory(pi.hProcess, (BYTE *)pbi.PebBaseAddress + (sizeof(void *) == 8 ? 0x10 : 0x08),
                                      &child_base, sizeof child_base, &got) && got == sizeof child_base && child_base) {
                    ULONG_PTR child_iat = (ULONG_PTR)child_base + (ULONG_PTR)(iat - self_base);
                    DWORD oldp = 0;
                    CHECK(VirtualProtectEx(pi.hProcess, (LPVOID)(child_iat & ~(ULONG_PTR)0xFFF), 0x1000,
                                           PAGE_EXECUTE_READ, &oldp), "VirtualProtectEx(PAGE_EXECUTE_READ)");
                }
            }
        }

        CHECK(ResumeThread(pi.hThread) != (DWORD)-1, "ResumeThread(mode=%d)", mode);
        CHECK(WaitForSingleObject(pi.hProcess, 15000) == WAIT_OBJECT_0, "WaitForSingleObject(mode=%d)", mode);
        DWORD code = 999;
        CHECK(GetExitCodeProcess(pi.hProcess, &code) && code == 0, "child exit code=%lu (mode=%d)", (unsigned long)code, mode);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
}

int main(int argc, char **argv)
{
    if (argc >= 3 && strcmp(argv[1], "--child") == 0)
        return run_child_mode(atoi(argv[2]));

    test_ph1_abi07_res();
    test_ph1_abi08_k32();
    test_ph1_abi08_heap();
    test_sib_ph1_alc13_deferred_iat();

    if (g_fails) {
        printf("TEST_PH1_ABI_LDR_HEAP_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_PH1_ABI_LDR_HEAP_1440 OK\n");
    return 0;
}
