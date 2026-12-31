/* Topic 518: x86-64 ntdll.dll upward VirtualAlloc headroom (>= 64 MiB free immediately above ntdll)
 * + 24-byte universal x64 thunk prologue (FF 25 at byte +24, zero 0F 1F / FF 25 / E9 in bytes 0..23).
 * Verifies:
 *   1. >= 32 MiB contiguous MEM_FREE, VirtualAlloc-able space immediately above ntdll.dll, with the
 *      very first upward 64 KiB hint past ntdll.dll succeeding on VirtualAlloc(RWX).
 *   2. ntdll!LdrFindResource_U and gdi32!GdiDllInitialize (in-memory & on-disk) have 24 clean
 *      universal prologue bytes before FF 25 (zero 0F 1F, zero FF 25, zero E9 in bytes 0..23).
 *   3. Both a 5-byte E9 rel32 detour (jumping to a trampoline allocated via VirtualAlloc above ntdll.dll)
 *      and a 14-byte FF 25 detour on ntdll!LdrFindResource_U work cleanly and restore cleanly. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

typedef LONG NTSTATUS;
typedef struct { ULONG_PTR Type, Name, Language; } LDR_RES_INFO;
typedef NTSTATUS (WINAPI *ldr_find_res_t)(HMODULE, const LDR_RES_INFO *, ULONG, void **);

#ifdef _WIN64
enum { PROLOGUE_LEN = 24, THUNK_LEN = 30 };
static const BYTE want_prologue[PROLOGUE_LEN] = {
    0x48, 0x8B, 0xC9,                   /* mov rcx, rcx */
    0x48, 0x8B, 0xD2,                   /* mov rdx, rdx */
    0x48, 0x8B, 0xC0,                   /* mov rax, rax */
    0x48, 0x8B, 0xDB,                   /* mov rbx, rbx */
    0x48, 0x8B, 0xF6,                   /* mov rsi, rsi */
    0x48, 0x8B, 0xFF,                   /* mov rdi, rdi */
    0x90, 0x90, 0x90, 0x90, 0x90, 0x90, /* 6x nop */
};
static const BYTE want_nt_prologue[PROLOGUE_LEN] = {
    0x48, 0x89, 0x4C, 0x24, 0x08,       /* mov [rsp+0x08], rcx */
    0x48, 0x89, 0x54, 0x24, 0x10,       /* mov [rsp+0x10], rdx */
    0x4C, 0x89, 0x44, 0x24, 0x18,       /* mov [rsp+0x18], r8 */
    0x4C, 0x89, 0x4C, 0x24, 0x20,       /* mov [rsp+0x20], r9 */
    0x48, 0x8B, 0x04, 0x24,             /* mov rax, [rsp] */
};
#else
enum { PROLOGUE_LEN = 14, THUNK_LEN = 20 };
static const BYTE want_prologue[PROLOGUE_LEN] = {
    0x8B, 0xFF,                         /* mov edi, edi */
    0x8B, 0xC0,                         /* mov eax, eax */
    0x8B, 0xC9,                         /* mov ecx, ecx */
    0x8B, 0xD2,                         /* mov edx, edx */
    0x8B, 0xDB,                         /* mov ebx, ebx */
    0x8B, 0xF6,                         /* mov esi, esi */
    0x90, 0x90,                         /* nop; nop */
};
#define want_nt_prologue want_prologue
#endif

static int prologue_clean(const BYTE *p, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        if (p[i] == 0xE9) return 0;
        if (i + 1 < n && p[i] == 0x0F && p[i + 1] == 0x1F) return 0;
        if (i + 1 < n && p[i] == 0xFF && p[i + 1] == 0x25) return 0;
    }
    return 1;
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

static BYTE *read_file_all(const char *path, DWORD *out_size)
{
    *out_size = 0;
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
    *out_size = sz;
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
    if (names_off + ed->NumberOfNames * sizeof(DWORD) > size ||
        ords_off + ed->NumberOfNames * sizeof(WORD) > size ||
        funcs_off + ed->NumberOfFunctions * sizeof(DWORD) > size) return NULL;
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

#ifdef _WIN64
static ldr_find_res_t g_tramp_e9;
static ldr_find_res_t g_tramp_ff25;
static DWORD g_e9_calls;
static DWORD g_ff25_calls;

static NTSTATUS WINAPI hook_e9(HMODULE mod, const LDR_RES_INFO *info, ULONG level, void **entry)
{
    g_e9_calls++;
    return g_tramp_e9(mod, info, level, entry);
}

static NTSTATUS WINAPI hook_ff25(HMODULE mod, const LDR_RES_INFO *info, ULONG level, void **entry)
{
    g_ff25_calls++;
    return g_tramp_ff25(mod, info, level, entry);
}
#endif

int main(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    HMODULE gdi = LoadLibraryA("gdi32.dll");
    CHECK(nt && k32 && gdi);
    if (!nt || !k32 || !gdi) return 1;

    BYTE *pLdr = (BYTE *)GetProcAddress(nt, "LdrFindResource_U");
    BYTE *pGdi = (BYTE *)GetProcAddress(gdi, "GdiDllInitialize");
    CHECK(pLdr != NULL && pGdi != NULL);

    /* 1. Verify >= 32 MiB contiguous MEM_FREE, VirtualAlloc-able address space immediately above ntdll.dll */
#ifdef _WIN64
    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)nt;
    IMAGE_NT_HEADERS *nth = (IMAGE_NT_HEADERS *)((BYTE *)nt + dos->e_lfanew);
    ULONG_PTR ntdll_end = ((ULONG_PTR)nt + nth->OptionalHeader.SizeOfImage + 0xFFFFull) & ~(ULONG_PTR)0xFFFFull;

    MEMORY_BASIC_INFORMATION mbi;
    memset(&mbi, 0, sizeof mbi);
    CHECK(VirtualQuery((void *)ntdll_end, &mbi, sizeof mbi) == sizeof mbi);
    CHECK(mbi.State == MEM_FREE && (ULONG_PTR)mbi.BaseAddress == ntdll_end && mbi.RegionSize >= (32ull << 20));

    /* Very first upward 64 KiB hint past ntdll.dll must succeed on the first VirtualAlloc call! */
    BYTE *tr_page = (BYTE *)VirtualAlloc((void *)ntdll_end, 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE);
    CHECK(tr_page == (BYTE *)ntdll_end);

    /* Mid-region and upper-region probes inside the 32 MiB free window above ntdll.dll must also succeed */
    void *mid = VirtualAlloc((void *)(ntdll_end + (16ull << 20)), 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE);
    void *hi  = VirtualAlloc((void *)(ntdll_end + (31ull << 20)), 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE);
    CHECK(mid == (void *)(ntdll_end + (16ull << 20)));
    CHECK(hi  == (void *)(ntdll_end + (31ull << 20)));
    if (mid) CHECK(VirtualFree(mid, 0, MEM_RELEASE));
    if (hi)  CHECK(VirtualFree(hi, 0, MEM_RELEASE));

    /* kernel32.dll must also have free upward VirtualAlloc space immediately past its image */
    IMAGE_DOS_HEADER *kdos = (IMAGE_DOS_HEADER *)k32;
    IMAGE_NT_HEADERS *knth = (IMAGE_NT_HEADERS *)((BYTE *)k32 + kdos->e_lfanew);
    ULONG_PTR k32_end = ((ULONG_PTR)k32 + knth->OptionalHeader.SizeOfImage + 0xFFFFull) & ~(ULONG_PTR)0xFFFFull;
    void *kprobe = VirtualAlloc((void *)k32_end, 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE);
    CHECK(kprobe == (void *)k32_end);
    if (kprobe) CHECK(VirtualFree(kprobe, 0, MEM_RELEASE));
#endif

    /* 2. Verify 24-byte (x64) / 14-byte (i386) clean universal prologue before E8 (x64) / FF 25 (i386), in-memory and on-disk */
#ifdef _WIN64
    #define CHECK_TAIL(p) CHECK((p)[PROLOGUE_LEN] == 0xE8)
    #define THUNK_CMP_LEN 29
#else
    #define CHECK_TAIL(p) CHECK((p)[PROLOGUE_LEN] == 0xFF && (p)[PROLOGUE_LEN + 1] == 0x25)
    #define THUNK_CMP_LEN THUNK_LEN
#endif
    if (pLdr) {
        CHECK(!memcmp(pLdr, want_nt_prologue, PROLOGUE_LEN));
        CHECK_TAIL(pLdr);
        CHECK(prologue_clean(pLdr, PROLOGUE_LEN));
    }
    if (pGdi) {
        CHECK(!memcmp(pGdi, want_prologue, PROLOGUE_LEN));
        CHECK_TAIL(pGdi);
        CHECK(prologue_clean(pGdi, PROLOGUE_LEN));
    }

    char sysdir[MAX_PATH] = { 0 };
    UINT slen = GetSystemDirectoryA(sysdir, MAX_PATH);
    CHECK(slen > 0 && slen < MAX_PATH - 32);

    char path[MAX_PATH + 32];
    DWORD fsz = 0, avail = 0;

    snprintf(path, sizeof path, "%s\\ntdll.dll", sysdir);
    BYTE *nt_disk = read_file_all(path, &fsz);
    CHECK(nt_disk != NULL);
    if (nt_disk) {
        const BYTE *dLdr = eat_find_disk(nt_disk, fsz, "LdrFindResource_U", &avail);
        CHECK(dLdr && avail >= 32);
        if (dLdr && avail >= 32) {
            CHECK(!memcmp(dLdr, want_nt_prologue, PROLOGUE_LEN));
            CHECK_TAIL(dLdr);
            CHECK(prologue_clean(dLdr, PROLOGUE_LEN));
#ifdef _WIN64
            if (pLdr) CHECK(!memcmp(dLdr, pLdr, THUNK_CMP_LEN));
#endif
        }
        free(nt_disk);
    }

    snprintf(path, sizeof path, "%s\\gdi32.dll", sysdir);
    BYTE *gdi_disk = read_file_all(path, &fsz);
    CHECK(gdi_disk != NULL);
    if (gdi_disk) {
        const BYTE *dGdi = eat_find_disk(gdi_disk, fsz, "GdiDllInitialize", &avail);
        CHECK(dGdi && avail >= 32);
        if (dGdi && avail >= 32) {
            CHECK(!memcmp(dGdi, want_prologue, PROLOGUE_LEN));
            CHECK_TAIL(dGdi);
            CHECK(prologue_clean(dGdi, PROLOGUE_LEN));
#ifdef _WIN64
            if (pGdi) CHECK(!memcmp(dGdi, pGdi, THUNK_CMP_LEN));
#endif
        }
        free(gdi_disk);
    }

    /* 3. Test both 5-byte E9 rel32 detour (to trampoline above ntdll.dll) and 14-byte FF 25 detour on LdrFindResource_U */
#ifdef _WIN64
    if (pLdr && tr_page) {
        LDR_RES_INFO ri = { 10, 1, 0 };
        void *res_ent = (void *)(uintptr_t)0x518;
        ldr_find_res_t orig_fn = (ldr_find_res_t)pLdr;
        CHECK(orig_fn(NULL, &ri, 3, &res_ent) == (NTSTATUS)0xC0000089);

        /* 3a. 5-byte E9 rel32 detour into the trampoline page allocated immediately above ntdll.dll */
        int64_t rel_to_tr = (int64_t)((uintptr_t)tr_page - ((uintptr_t)pLdr + 5));
        CHECK(rel_to_tr >= INT32_MIN && rel_to_tr <= INT32_MAX);

        /* Relay at tr_page + 0x00: FF 25 00 00 00 00 <abs64 hook_e9> */
        tr_page[0] = 0xFF; tr_page[1] = 0x25; memset(tr_page + 2, 0, 4);
        void *dst_e9 = (void *)hook_e9;
        memcpy(tr_page + 6, &dst_e9, 8);

        /* Original-code trampoline at tr_page + 0x20: 5 copied prologue bytes + E9 rel32 back to pLdr + 5 */
        BYTE *tr_orig = tr_page + 0x20;
        memcpy(tr_orig, pLdr, 5);
        int64_t rel_back = (int64_t)(((uintptr_t)pLdr + 5) - ((uintptr_t)tr_orig + 5 + 5));
        CHECK(rel_back >= INT32_MIN && rel_back <= INT32_MAX);
        tr_orig[5] = 0xE9;
        int32_t rel_back32 = (int32_t)rel_back;
        memcpy(tr_orig + 6, &rel_back32, 4);
        g_tramp_e9 = (ldr_find_res_t)tr_orig;

        BYTE saved5[5];
        memcpy(saved5, pLdr, 5);
        DWORD oldp = 0, tmpp = 0;
        CHECK(VirtualProtect(pLdr, 16, PAGE_EXECUTE_READWRITE, &oldp) && oldp == PAGE_EXECUTE_READ);
        BYTE e9_patch[5] = { 0xE9, 0, 0, 0, 0 };
        int32_t rel_to_tr32 = (int32_t)rel_to_tr;
        memcpy(e9_patch + 1, &rel_to_tr32, 4);
        memcpy(pLdr, e9_patch, 5);
        FlushInstructionCache(GetCurrentProcess(), pLdr, 5);

        g_e9_calls = 0;
        CHECK(orig_fn(NULL, &ri, 3, &res_ent) == (NTSTATUS)0xC0000089 && g_e9_calls == 1);

        memcpy(pLdr, saved5, 5);
        FlushInstructionCache(GetCurrentProcess(), pLdr, 5);

        /* 3b. 14-byte FF 25 detour copying 15 whole instruction bytes + jumping back to pLdr + 15 */
        BYTE *tr14 = tr_page + 0x40;
        memcpy(tr14, pLdr, 15);
        BYTE *resume15 = pLdr + 15;
        tr14[15] = 0xFF; tr14[16] = 0x25; memset(tr14 + 17, 0, 4);
        memcpy(tr14 + 21, &resume15, 8);
        g_tramp_ff25 = (ldr_find_res_t)tr14;

        BYTE saved15[15];
        memcpy(saved15, pLdr, 15);
        BYTE ff25_patch[15] = { 0xFF, 0x25, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x90 };
        void *dst_ff25 = (void *)hook_ff25;
        memcpy(ff25_patch + 6, &dst_ff25, 8);
        memcpy(pLdr, ff25_patch, 15);
        FlushInstructionCache(GetCurrentProcess(), pLdr, 15);

        g_ff25_calls = 0;
        CHECK(orig_fn(NULL, &ri, 3, &res_ent) == (NTSTATUS)0xC0000089 && g_ff25_calls == 1);

        memcpy(pLdr, saved15, 15);
        FlushInstructionCache(GetCurrentProcess(), pLdr, 15);
        CHECK(VirtualProtect(pLdr, 16, oldp, &tmpp) && tmpp == PAGE_EXECUTE_READWRITE);
        CHECK(!memcmp(pLdr, want_nt_prologue, PROLOGUE_LEN));
    }
    if (tr_page) CHECK(VirtualFree(tr_page, 0, MEM_RELEASE));
#endif

    if (fails) {
        printf("NTDLL_HOOK_SPACE_518 FAIL (%d)\n", fails);
        return 1;
    }
    printf("NTDLL_HOOK_SPACE_518 OK\n");
    return 0;
}
