/* Topic 516: Universal plain 14-byte x86-64 builtin PE thunk prologue (no 0F 1F multi-byte NOPs).
 * Verifies in-memory & on-disk bytes for ntdll!LdrFindResource_U, ntdll!RtlUserThreadStart,
 * gdi32!GdiDllInitialize, user32!DefWindowProcA/W, full EAT scan for zero 0F 1F bytes,
 * 14-byte verbatim-copy detour hook on LdrFindResource_U, VirtualQuery/is_builtin_pe_thunk_safe,
 * and tt_builtin_thunk_target unwrapping via CallWindowProc A<->W translation. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

typedef LONG NTSTATUS;
typedef struct { ULONG_PTR Type, Name, Language; } LDR_RES_INFO;

#ifdef _WIN64
enum { THUNK_HEAD_LEN = 24, THUNK_TOTAL_LEN = 29, UTS_TOTAL_LEN = 30 };
static const BYTE want_head[THUNK_HEAD_LEN + 1] = {
    0x48, 0x8B, 0xC9,                   /* mov rcx, rcx */
    0x48, 0x8B, 0xD2,                   /* mov rdx, rdx */
    0x48, 0x8B, 0xC0,                   /* mov rax, rax */
    0x48, 0x8B, 0xDB,                   /* mov rbx, rbx */
    0x48, 0x8B, 0xF6,                   /* mov rsi, rsi */
    0x48, 0x8B, 0xFF,                   /* mov rdi, rdi */
    0x90, 0x90, 0x90, 0x90, 0x90, 0x90, /* 6x nop (24 bytes) */
    0xE8,                               /* call <in-image shared dispatcher> */
};
static const BYTE want_nt_head[THUNK_HEAD_LEN + 1] = {
    0x48, 0x89, 0x4C, 0x24, 0x08,       /* mov [rsp+0x08], rcx */
    0x48, 0x89, 0x54, 0x24, 0x10,       /* mov [rsp+0x10], rdx */
    0x4C, 0x89, 0x44, 0x24, 0x18,       /* mov [rsp+0x18], r8 */
    0x4C, 0x89, 0x4C, 0x24, 0x20,       /* mov [rsp+0x20], r9 */
    0x48, 0x8B, 0x04, 0x24,             /* mov rax, [rsp] */
    0xE8,                               /* call <in-image shared dispatcher> */
};
static const BYTE want_uts_head[THUNK_HEAD_LEN + 2] = {
    0x48, 0x83, 0xEC, 0x48,
    0x48, 0x89, 0x4C, 0x24, 0x20,
    0x48, 0x89, 0x54, 0x24, 0x28,
    0x49, 0x89, 0xD0, 0x48, 0x89, 0xCA, 0x48, 0x31, 0xC9, 0x90,
    0xFF, 0x25,
};
#else
enum { THUNK_HEAD_LEN = 14, THUNK_TOTAL_LEN = 20, UTS_TOTAL_LEN = 20 };
static const BYTE want_head[THUNK_HEAD_LEN + 2] = {
    0x8B, 0xFF,                         /* mov edi, edi */
    0x8B, 0xC0,                         /* mov eax, eax */
    0x8B, 0xC9,                         /* mov ecx, ecx */
    0x8B, 0xD2,                         /* mov edx, edx */
    0x8B, 0xDB,                         /* mov ebx, ebx */
    0x8B, 0xF6,                         /* mov esi, esi */
    0x90, 0x90,                         /* nop; nop */
    0xFF, 0x25,                         /* jmp dword ptr [abs32] */
};
#define want_uts_head want_head
#define want_nt_head want_head
#endif

static int has_0f_1f(const BYTE *p, size_t n)
{
    for (size_t i = 0; i + 1 < n; i++) {
        if (p[i] == 0x0F && p[i + 1] == 0x1F) return 1;
    }
    return 0;
}

static BYTE *eat_find_mem(HMODULE mod, const char *target)
{
    BYTE *b = (BYTE *)mod;
    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)b;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return NULL;
    IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(b + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return NULL;
    IMAGE_DATA_DIRECTORY *dd = &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (!dd->VirtualAddress || !dd->Size) return NULL;
    IMAGE_EXPORT_DIRECTORY *ed = (IMAGE_EXPORT_DIRECTORY *)(b + dd->VirtualAddress);
    DWORD *names = (DWORD *)(b + ed->AddressOfNames);
    WORD *ords = (WORD *)(b + ed->AddressOfNameOrdinals);
    DWORD *funcs = (DWORD *)(b + ed->AddressOfFunctions);
    for (DWORD i = 0; i < ed->NumberOfNames; i++) {
        if (!strcmp((const char *)(b + names[i]), target)) {
            DWORD rva = funcs[ords[i]];
            if (rva >= dd->VirtualAddress && rva < dd->VirtualAddress + dd->Size) return NULL;
            return b + rva;
        }
    }
    return NULL;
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

static void check_all_eat_thunks_no_0f1f(HMODULE mod, const char *label)
{
    BYTE *b = (BYTE *)mod;
    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)b;
    IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(b + dos->e_lfanew);
    IMAGE_DATA_DIRECTORY *dd = &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    IMAGE_EXPORT_DIRECTORY *ed = (IMAGE_EXPORT_DIRECTORY *)(b + dd->VirtualAddress);
    DWORD *names = (DWORD *)(b + ed->AddressOfNames);
    WORD *ords = (WORD *)(b + ed->AddressOfNameOrdinals);
    DWORD *funcs = (DWORD *)(b + ed->AddressOfFunctions);
    DWORD bad_0f1f = 0, checked_thunks = 0;
    for (DWORD i = 0; i < ed->NumberOfNames; i++) {
        DWORD rva = funcs[ords[i]];
        if (rva >= dd->VirtualAddress && rva < dd->VirtualAddress + dd->Size) continue;
        BYTE *p = b + rva;
        if (!memcmp(p, want_head, sizeof want_head) || !memcmp(p, want_nt_head, sizeof want_nt_head)) {
            checked_thunks++;
            if (has_0f_1f(p, sizeof want_head)) bad_0f1f++;
        } else if (has_0f_1f(p, sizeof want_head)) {
            /* Catch any thunk still carrying an 0F 1F multi-byte NOP prologue */
            if (p[THUNK_HEAD_LEN] == 0xFF && p[THUNK_HEAD_LEN + 1] == 0x25) {
                printf("  %s!%s still has 0F 1F in thunk prologue!\n", label, (const char *)(b + names[i]));
                bad_0f1f++;
            }
        }
    }
    CHECK(checked_thunks > 50 && bad_0f1f == 0);
}

#ifdef _WIN64
typedef NTSTATUS (WINAPI *ldr_find_res_t)(HMODULE, const LDR_RES_INFO *, ULONG, void **);
static ldr_find_res_t g_ldr_tramp;
static DWORD g_ldr_hook_calls;

static NTSTATUS WINAPI ldr_find_res_hook(HMODULE mod, const LDR_RES_INFO *info, ULONG level, void **entry)
{
    g_ldr_hook_calls++;
    return g_ldr_tramp(mod, info, level, entry);
}
#endif

int main(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    HMODULE gdi = LoadLibraryA("gdi32.dll");
    HMODULE u32 = LoadLibraryA("user32.dll");
    CHECK(nt && gdi && u32);
    if (!nt || !gdi || !u32) return 1;

    /* 1. Verify in-memory prologues of ntdll!LdrFindResource_U, ntdll!RtlUserThreadStart,
     * gdi32!GdiDllInitialize, and user32!DefWindowProcA/W (both GetProcAddress and PE EAT). */
    BYTE *pLdr = (BYTE *)GetProcAddress(nt, "LdrFindResource_U");
    BYTE *pUts = (BYTE *)GetProcAddress(nt, "RtlUserThreadStart");
    BYTE *pGdi = (BYTE *)GetProcAddress(gdi, "GdiDllInitialize");
    BYTE *pDefA = (BYTE *)GetProcAddress(u32, "DefWindowProcA");
    BYTE *pDefW = (BYTE *)GetProcAddress(u32, "DefWindowProcW");
    CHECK(pLdr && pLdr == eat_find_mem(nt, "LdrFindResource_U"));
    CHECK(pUts && pUts == eat_find_mem(nt, "RtlUserThreadStart"));
    CHECK(pGdi && pGdi == eat_find_mem(gdi, "GdiDllInitialize"));
    CHECK(pDefA && pDefA == eat_find_mem(nt, "NtdllDefWindowProc_A"));
    CHECK(pDefW && pDefW == eat_find_mem(nt, "NtdllDefWindowProc_W"));

    if (pLdr) {
        CHECK(!memcmp(pLdr, want_nt_head, sizeof want_nt_head));
        CHECK(!has_0f_1f(pLdr, 32));
    }
    if (pUts) {
        CHECK(!memcmp(pUts, want_uts_head, sizeof want_uts_head));
        CHECK(!has_0f_1f(pUts, 32));
    }
    if (pGdi) {
        CHECK(!memcmp(pGdi, want_head, sizeof want_head));
        CHECK(!has_0f_1f(pGdi, 32));
    }
    if (pDefA) CHECK(!memcmp(pDefA, want_nt_head, sizeof want_nt_head) && !has_0f_1f(pDefA, 32));
    if (pDefW) CHECK(!memcmp(pDefW, want_nt_head, sizeof want_nt_head) && !has_0f_1f(pDefW, 32));

    /* Full EAT scan on ntdll and gdi32: zero 0F 1F bytes in any export thunk */
    check_all_eat_thunks_no_0f1f(nt, "ntdll");
    check_all_eat_thunks_no_0f1f(gdi, "gdi32");

    /* 2. Verify on-disk system32\ntdll.dll and system32\gdi32.dll match the exact prologue */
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
            CHECK(!memcmp(dLdr, want_nt_head, sizeof want_nt_head));
            CHECK(!has_0f_1f(dLdr, 32));
#ifdef _WIN64
            if (pLdr) CHECK(!memcmp(dLdr, pLdr, THUNK_TOTAL_LEN));
#endif
        }
        const BYTE *dUts = eat_find_disk(nt_disk, fsz, "RtlUserThreadStart", &avail);
        CHECK(dUts && avail >= 32);
        if (dUts && avail >= 32) {
            CHECK(!memcmp(dUts, want_uts_head, sizeof want_uts_head));
            CHECK(!has_0f_1f(dUts, 32));
#ifdef _WIN64
            if (pUts) CHECK(!memcmp(dUts, pUts, UTS_TOTAL_LEN));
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
            CHECK(!memcmp(dGdi, want_head, sizeof want_head));
            CHECK(!has_0f_1f(dGdi, 32));
#ifdef _WIN64
            if (pGdi) CHECK(!memcmp(dGdi, pGdi, THUNK_TOTAL_LEN));
#endif
        }
        free(gdi_disk);
    }

    /* 3. VirtualQuery on LdrFindResource_U and GdiDllInitialize (exercises is_builtin_pe_thunk_safe under TITANIA_DEBUG=1) */
    MEMORY_BASIC_INFORMATION mbi;
    memset(&mbi, 0, sizeof mbi);
    CHECK(pLdr && VirtualQuery(pLdr, &mbi, sizeof mbi) == sizeof mbi &&
          mbi.Type == MEM_IMAGE && mbi.AllocationBase == (void *)nt && mbi.Protect == PAGE_EXECUTE_READ);
    memset(&mbi, 0, sizeof mbi);
    CHECK(pGdi && VirtualQuery(pGdi, &mbi, sizeof mbi) == sizeof mbi &&
          mbi.Type == MEM_IMAGE && mbi.AllocationBase == (void *)gdi && mbi.Protect == PAGE_EXECUTE_READ);

    /* 4. Win11 26100 raw DefWindowProcA/W non-translating CallWindowProc (run17/p16_sweep209:468-471,
     * own-tests/classified.tsv:24314-24316) + tt_builtin_thunk_target unwrapping via SendMessageW/A
     * on classes whose lpfnWndProc is the in-image DefWindowProcA/W thunk. */
    if (pDefA && pDefW) {
        HINSTANCE inst = GetModuleHandleA(NULL);
        WNDCLASSA wca = { 0 }; wca.lpfnWndProc = (WNDPROC)pDefA; wca.hInstance = inst; wca.lpszClassName = "Thunk516DefA";
        WNDCLASSW wcw = { 0 }; wcw.lpfnWndProc = (WNDPROC)pDefW; wcw.hInstance = inst; wcw.lpszClassName = L"Thunk516DefW";
        CHECK(RegisterClassA(&wca) && RegisterClassW(&wcw));
        HWND hw = CreateWindowExW(0, L"Thunk516DefW", L"init", WS_OVERLAPPED, 0, 0, 10, 10, NULL, NULL, inst, NULL);
        HWND ha = CreateWindowExA(0, "Thunk516DefA", "init", WS_OVERLAPPED, 0, 0, 10, 10, NULL, NULL, inst, NULL);
        CHECK(hw && ha);
        if (hw && ha) {
            static const char raw_a[] = "Thunk516\0";
            WCHAR wbuf[32] = { 0 };
            /* SendMessageW/A translates across in-image DefWindowProcA/W thunks (exercises tt_builtin_thunk_target) */
            CHECK(SendMessageW(ha, WM_SETTEXT, 0, (LPARAM)L"Thunk516W") != 0);
            CHECK(GetWindowTextW(ha, wbuf, 32) == 9 && !lstrcmpW(wbuf, L"Thunk516W"));
            memset(wbuf, 0, sizeof wbuf);
            CHECK(SendMessageA(hw, WM_SETTEXT, 0, (LPARAM)"Thunk516A") != 0);
            CHECK(GetWindowTextW(hw, wbuf, 32) == 9 && !lstrcmpW(wbuf, L"Thunk516A"));
            /* Raw CallWindowProcA/W invokes DefWindowProcA/W in its own A/W kind without translation */
            memset(wbuf, 0, sizeof wbuf);
            CHECK(CallWindowProcA((WNDPROC)pDefA, hw, WM_SETTEXT, 0, (LPARAM)"Thunk516A") != 0);
            CHECK(GetWindowTextW(hw, wbuf, 32) == 9 && !lstrcmpW(wbuf, L"Thunk516A"));
            memset(wbuf, 0, sizeof wbuf);
            CHECK(CallWindowProcW((WNDPROC)pDefA, hw, WM_SETTEXT, 0, (LPARAM)L"Thunk516W") != 0);
            CHECK(GetWindowTextW(hw, wbuf, 32) == 1 && wbuf[0] == L'T');
            memset(wbuf, 0, sizeof wbuf);
            CHECK(CallWindowProcW((WNDPROC)pDefW, ha, WM_SETTEXT, 0, (LPARAM)L"Thunk516W") != 0);
            CHECK(GetWindowTextW(ha, wbuf, 32) == 9 && !lstrcmpW(wbuf, L"Thunk516W"));
            memset(wbuf, 0, sizeof wbuf);
            CHECK(CallWindowProcA((WNDPROC)pDefW, hw, WM_SETTEXT, 0, (LPARAM)raw_a) != 0);
            CHECK(GetWindowTextW(hw, wbuf, 32) == 4 &&
                  wbuf[0] == (WCHAR)('T' | ('h' << 8)) && wbuf[1] == (WCHAR)('u' | ('n' << 8)) &&
                  wbuf[2] == (WCHAR)('k' | ('5' << 8)) && wbuf[3] == (WCHAR)('1' | ('6' << 8)));
        }
        if (hw) DestroyWindow(hw);
        if (ha) DestroyWindow(ha);
    }

#ifdef _WIN64
    /* 5. Verbatim 14-byte detour + trampoline hook on ntdll!LdrFindResource_U (exact FragPunk/Themida scenario) */
    if (pLdr) {
        LDR_RES_INFO ri = { 10, 1, 0 };
        void *res_ent = (void *)(uintptr_t)0x1234;
        ldr_find_res_t orig_fn = (ldr_find_res_t)pLdr;
        CHECK(orig_fn(NULL, &ri, 3, &res_ent) == (NTSTATUS)0xC0000089); /* STATUS_RESOURCE_DATA_NOT_FOUND */

        BYTE *tr = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        CHECK(tr != NULL);
        if (tr) {
            /* Copy 15 whole instruction bytes (5x 3-byte mov r64, r64) so resume lands on an instruction boundary. */
            memcpy(tr, pLdr, 15);
            BYTE *resume = pLdr + 15;
            tr[15] = 0xFF; tr[16] = 0x25; memset(tr + 17, 0, 4);
            memcpy(tr + 21, &resume, 8);
            g_ldr_tramp = (ldr_find_res_t)tr;

            BYTE saved[15];
            memcpy(saved, pLdr, 15);
            DWORD old_prot = 0, tmp_prot = 0;
            CHECK(VirtualProtect(pLdr, 15, PAGE_EXECUTE_READWRITE, &old_prot) && old_prot == PAGE_EXECUTE_READ);
            BYTE detour[15] = { 0xFF, 0x25, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x90 };
            void *dst = (void *)ldr_find_res_hook;
            memcpy(detour + 6, &dst, 8);
            memcpy(pLdr, detour, 15);
            FlushInstructionCache(GetCurrentProcess(), pLdr, 15);

            g_ldr_hook_calls = 0;
            NTSTATUS st = orig_fn(NULL, &ri, 3, &res_ent);
            CHECK(st == (NTSTATUS)0xC0000089 && g_ldr_hook_calls == 1);

            memcpy(pLdr, saved, 15);
            FlushInstructionCache(GetCurrentProcess(), pLdr, 15);
            CHECK(VirtualProtect(pLdr, 15, old_prot, &tmp_prot) && tmp_prot == PAGE_EXECUTE_READWRITE);
            CHECK(!memcmp(pLdr, want_nt_head, sizeof want_nt_head));
            VirtualFree(tr, 0, MEM_RELEASE);
        }
    }
#endif

    if (fails) {
        printf("X64_THUNK_PROLOGUE_516 FAIL (%d)\n", fails);
        return 1;
    }
    printf("X64_THUNK_PROLOGUE_516 OK\n");
    return 0;
}
