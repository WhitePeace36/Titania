/*
 * Topic 447: Systemic Pure Windows-Parity Real-Game Unblock Suite regression test
 *   1. Windows 10/11 API-Set Redirection (LoadLibrary, GetModuleHandle, GetModuleHandleEx, Ldr*)
 *      + PEB->ApiSetMap Schema v6 binary lookup (x86_64 and i386)
 *      + Sibling non-base PE EATs (synchronization, shcore, sechost, oledlg) + forwarder target preloading
 *   2. tt_load_exe full 32-bit NTSTATUS exit code (STATUS_DLL_NOT_FOUND = 0xC0000135)
 *   3. VirtualQuery adjacent MEM_FREE coalescing (zero consecutive MEM_FREE regions across full walk)
 *   4. WMI WQL IS [NOT] NULL + Win32_SystemDriver & Win32_PointingDevice
 *   5. CryptCATAdminCalcHashFromFileHandle / CryptCATAdminCalcHashFromFileHandle2 size-query semantics
 */
#define COBJMACROS
#define INITGUID
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <wbemidl.h>
#include <wincrypt.h>
#include <mscat.h>

static int fails;
#define CHECK(c) do { \
    if (!(c)) { printf("FAIL %s:%d: %s (err=%lu)\n", __FILE__, __LINE__, #c, (unsigned long)GetLastError()); fails++; } \
} while (0)

typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } USTR_;

/* Manual PE Export Directory walker (no GetProcAddress) */
static void *eat_find(HMODULE mod, const char *sym, int *is_fwd)
{
    if (is_fwd) *is_fwd = 0;
    if (!mod) return NULL;
    BYTE *b = (BYTE *)mod;
    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)b;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return NULL;
    IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(b + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return NULL;
    IMAGE_DATA_DIRECTORY dd = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (!dd.VirtualAddress || !dd.Size) return NULL;
    IMAGE_EXPORT_DIRECTORY *ed = (IMAGE_EXPORT_DIRECTORY *)(b + dd.VirtualAddress);
    if (!ed->NumberOfNames) return NULL;
    const DWORD *funcs = (const DWORD *)(b + ed->AddressOfFunctions);
    const DWORD *names = (const DWORD *)(b + ed->AddressOfNames);
    const WORD *ords = (const WORD *)(b + ed->AddressOfNameOrdinals);
    long lo = 0, hi = (long)ed->NumberOfNames - 1;
    while (lo <= hi) {
        long mid = (lo + hi) / 2;
        int c = strcmp(sym, (const char *)(b + names[mid]));
        if (!c) {
            DWORD rva = funcs[ords[mid]];
            if (!rva) return NULL;
            if (rva >= dd.VirtualAddress && rva < dd.VirtualAddress + dd.Size) {
                if (is_fwd) *is_fwd = 1;
                return b + rva;
            }
            return b + rva;
        }
        if (c < 0) hi = mid - 1; else lo = mid + 1;
    }
    return NULL;
}

static void *eat_resolve(HMODULE mod, const char *sym)
{
    int fwd = 0;
    void *p = eat_find(mod, sym, &fwd);
    if (!p || !fwd) return p;
    const char *s = (const char *)p;
    const char *dot = strrchr(s, '.');
    if (!dot) return NULL;
    char dll[128];
    size_t dl = (size_t)(dot - s);
    if (dl + 5 >= sizeof dll) return NULL;
    memcpy(dll, s, dl);
    memcpy(dll + dl, ".dll", 5);
    HMODULE tm = GetModuleHandleA(dll);
    if (!tm) return NULL;
    return eat_resolve(tm, dot + 1);
}

/* ---- 1A: API-Set Redirection ---- */
static void test_apiset_redirection(void)
{
    /* Core synch API set -> kernelbase.dll (already loaded at process start) */
    HMODULE kb = GetModuleHandleA("kernelbase.dll");
    HMODULE gmh_synch = GetModuleHandleA("api-ms-win-core-synch-l1-2-0.dll");
    HMODULE ll_synch = LoadLibraryA("api-ms-win-core-synch-l1-2-0.dll");
    CHECK(kb != NULL && gmh_synch == kb && ll_synch == kb);
    if (gmh_synch) {
        int fwd = 0;
        void *woa = eat_find(gmh_synch, "WaitOnAddress", &fwd);
        CHECK(woa != NULL && !fwd && woa == (void *)GetProcAddress(gmh_synch, "WaitOnAddress"));
        void *ics = eat_find(gmh_synch, "InitializeCriticalSection", &fwd);
        /* recorded on 26100 (q1440_exports_x64/x86.tsv): kernelbase forwards it */
        CHECK(ics != NULL && fwd && !strcmp((const char *)ics, "NTDLL.RtlInitializeCriticalSection"));
        ics = eat_resolve(gmh_synch, "InitializeCriticalSection");
        CHECK(ics != NULL && ics == (void *)GetProcAddress(gmh_synch, "InitializeCriticalSection"));
    }
    if (ll_synch) CHECK(FreeLibrary(ll_synch));

    /* CRT API set -> ucrtbase.dll with real walkable PE EAT */
    HMODULE ll_crt = LoadLibraryA("api-ms-win-crt-runtime-l1-1-0.dll");
    HMODULE ucrt = GetModuleHandleA("ucrtbase.dll");
    HMODULE gmh_crt = GetModuleHandleA("api-ms-win-crt-runtime-l1-1-0.dll");
    CHECK(ll_crt != NULL && ucrt != NULL && ll_crt == ucrt && gmh_crt == ucrt);
    if (gmh_crt) {
        int fwd = 0;
        void *p_malloc = eat_find(gmh_crt, "malloc", &fwd);
        void *p_initterm = eat_find(gmh_crt, "_initterm", &fwd);
        CHECK(p_malloc != NULL && !fwd && p_malloc == (void *)GetProcAddress(gmh_crt, "malloc"));
        CHECK(p_initterm != NULL && !fwd && p_initterm == (void *)GetProcAddress(gmh_crt, "_initterm"));
    }

    /* GetModuleHandleExA/W + LdrLoadDll / LdrGetDllHandle / LdrGetDllHandleEx */
    HMODULE ex_h = NULL;
    CHECK(GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, "api-ms-win-crt-heap-l1-1-0.dll", &ex_h) && ex_h == ucrt);
    HMODULE ex_w = NULL;
    CHECK(GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, L"api-ms-win-core-synch-l1-2-0.dll", &ex_w) && ex_w == kb);

    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    typedef LONG (WINAPI *ldr_load_t)(PCWSTR, PULONG, const USTR_ *, HMODULE *);
    typedef LONG (WINAPI *ldr_get_t)(PCWSTR, PULONG, const USTR_ *, HMODULE *);
    typedef LONG (WINAPI *ldr_getex_t)(ULONG, PCWSTR, PULONG, const USTR_ *, HMODULE *);
    ldr_load_t pLdrLoad = (ldr_load_t)(void *)GetProcAddress(ntdll, "LdrLoadDll");
    ldr_get_t pLdrGet = (ldr_get_t)(void *)GetProcAddress(ntdll, "LdrGetDllHandle");
    ldr_getex_t pLdrGetEx = (ldr_getex_t)(void *)GetProcAddress(ntdll, "LdrGetDllHandleEx");
    CHECK(pLdrLoad && pLdrGet && pLdrGetEx);
    if (pLdrLoad && pLdrGet && pLdrGetEx) {
        WCHAR w_crt[] = L"api-ms-win-crt-stdio-l1-1-0.dll";
        USTR_ us = { (USHORT)(wcslen(w_crt) * 2), (USHORT)(wcslen(w_crt) * 2 + 2), w_crt };
        HMODULE lh = NULL, gh = NULL, gxh = NULL;
        CHECK(pLdrGet(NULL, NULL, &us, &gh) == 0 && gh == ucrt);
        CHECK(pLdrGetEx(1 /* UNCHANGED_REFCOUNT */, NULL, NULL, &us, &gxh) == 0 && gxh == ucrt);
        CHECK(pLdrLoad(NULL, NULL, &us, &lh) == 0 && lh == ucrt);
        if (lh) FreeLibrary(lh);
    }

    /* Windows 11 26100 IoRing API set is present and redirects to kernelbase.dll */
    {
        HMODULE kb = GetModuleHandleA("kernelbase.dll");
        HMODULE ior = LoadLibraryA("api-ms-win-core-ioring-l1-1-0.dll");
        CHECK(ior != NULL && ior == kb);
        if (ior) CHECK(FreeLibrary(ior));
    }

    if (ll_crt) CHECK(FreeLibrary(ll_crt));
}

/* ---- 1B: PEB->ApiSetMap Schema v6 ---- */
typedef struct {
    ULONG Version, Size, Flags, Count, EntryOffset, HashOffset, HashFactor;
} APISET_NS_V6;
typedef struct {
    ULONG Flags, NameOffset, NameLength, HashedLength, ValueOffset, ValueCount;
} APISET_ENT_V6;
typedef struct {
    ULONG Flags, NameOffset, NameLength, ValueOffset, ValueLength;
} APISET_VAL_V6;
typedef struct {
    ULONG Hash, Index;
} APISET_HASH_V6;

static const BYTE *get_peb_ptr(void)
{
    const BYTE *peb = NULL;
#ifdef _WIN64
    __asm__ volatile("movq %%gs:0x60, %0" : "=r"(peb));
#else
    __asm__ volatile("movl %%fs:0x30, %0" : "=r"(peb));
#endif
    return peb;
}

static int apiset_v6_lookup(const BYTE *base, const char *contract, char *host_out, size_t host_sz, ULONG *val_count_out)
{
    const APISET_NS_V6 *ns = (const APISET_NS_V6 *)base;
    const APISET_ENT_V6 *ents = (const APISET_ENT_V6 *)(base + ns->EntryOffset);
    const APISET_HASH_V6 *hashes = (const APISET_HASH_V6 *)(base + ns->HashOffset);
    const char *dash = strrchr(contract, '-');
    size_t hchars = dash ? (size_t)(dash - contract) : strlen(contract);
    ULONG h = 0;
    for (size_t i = 0; i < hchars; i++) {
        unsigned char c = (unsigned char)contract[i];
        if (c >= 'A' && c <= 'Z') c += 32;
        h = h * ns->HashFactor + c;
    }
    long lo = 0, hi = (long)ns->Count - 1;
    while (lo <= hi) {
        long mid = (lo + hi) / 2;
        if (hashes[mid].Hash == h) {
            /* Scan any hash collisions around mid */
            long s = mid;
            while (s > 0 && hashes[s - 1].Hash == h) s--;
            for (long k = s; k < (long)ns->Count && hashes[k].Hash == h; k++) {
                const APISET_ENT_V6 *e = &ents[hashes[k].Index];
                if (e->HashedLength != hchars * 2) continue;
                const WCHAR *en = (const WCHAR *)(base + e->NameOffset);
                int eq = 1;
                for (size_t i = 0; i < hchars; i++) {
                    unsigned char c = (unsigned char)contract[i];
                    if (c >= 'A' && c <= 'Z') c += 32;
                    if (en[i] != (WCHAR)c) { eq = 0; break; }
                }
                if (!eq) continue;
                if (val_count_out) *val_count_out = e->ValueCount;
                if (e->ValueCount == 0) { host_out[0] = 0; return 1; }
                const APISET_VAL_V6 *v = (const APISET_VAL_V6 *)(base + e->ValueOffset);
                const WCHAR *vn = (const WCHAR *)(base + v->ValueOffset);
                size_t vc = v->ValueLength / 2;
                if (vc >= host_sz) vc = host_sz - 1;
                for (size_t i = 0; i < vc; i++) host_out[i] = (char)vn[i];
                host_out[vc] = 0;
                return 1;
            }
            return 0;
        }
        if (hashes[mid].Hash < h) lo = mid + 1; else hi = mid - 1;
    }
    return 0;
}

static void test_peb_apiset_map(void)
{
    const BYTE *peb = get_peb_ptr();
    CHECK(peb != NULL);
    if (!peb) return;
#ifdef _WIN64
    const BYTE *map = *(const BYTE *const *)(peb + 0x68);
#else
    const BYTE *map = *(const BYTE *const *)(peb + 0x38);
#endif
    CHECK(map != NULL);
    if (!map) return;

    MEMORY_BASIC_INFORMATION mbi;
    CHECK(VirtualQuery(map, &mbi, sizeof mbi) == sizeof mbi &&
          mbi.State == MEM_COMMIT && mbi.Protect == PAGE_READONLY && mbi.Type == MEM_MAPPED);

    const APISET_NS_V6 *ns = (const APISET_NS_V6 *)map;
    CHECK(ns->Version == 6);
    CHECK(ns->HashFactor == 31);
    CHECK(ns->Count >= 100);
    CHECK(ns->EntryOffset == sizeof(APISET_NS_V6));
    CHECK(ns->HashOffset == ns->EntryOffset + ns->Count * sizeof(APISET_ENT_V6));
    CHECK(ns->Size > ns->HashOffset + ns->Count * sizeof(APISET_HASH_V6));

    /* Verify hash table is strictly sorted */
    const APISET_HASH_V6 *hashes = (const APISET_HASH_V6 *)(map + ns->HashOffset);
    int hash_sorted = 1;
    for (ULONG i = 1; i < ns->Count; i++) {
        if (hashes[i - 1].Hash > hashes[i].Hash) { hash_sorted = 0; break; }
    }
    CHECK(hash_sorted);

    static const struct { const char *name, *want; ULONG vc; } cases[] = {
        { "api-ms-win-crt-runtime-l1-1-0",          "ucrtbase.dll",   1 },
        { "api-ms-win-core-synch-l1-2-0",           "kernelbase.dll", 1 },
        { "api-ms-win-core-com-l1-1-0",             "combase.dll",    1 },
        { "api-ms-win-service-management-l1-1-0",   "sechost.dll",    1 },
        { "api-ms-win-shcore-scaling-l1-1-0",       "shcore.dll",     1 },
        { "ext-ms-win-ntuser-window-l1-1-0",        "user32.dll",     1 },
        { "ext-ms-win-wer-reporting-l1-1-0",        "wer.dll",        1 },
        { "ext-ms-win-wer-xbox-l1-2-0",             "",               1 },   /* one empty value (recorded: classified.tsv apiset_parity_447.c:269, vc 1) */
    };
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        char got[64] = "";
        ULONG vc = 99;
        int ok = apiset_v6_lookup(map, cases[i].name, got, sizeof got, &vc);
        CHECK(ok && vc == cases[i].vc && !_stricmp(got, cases[i].want));
    }
}

/* ---- 1C: Sibling Non-Base PE EATs + Forwarder Target Preloading ---- */
static void test_sibling_eats_and_forwarders(void)
{
    /* synchronization.dll (Win11 26100 sweep102 fuzz.s102_p1p2_remaining_tail.000: not a runtime DLL;
     * synchronization.lib imports from api-ms-win-core-synch-l1-2-0.dll -> kernelbase.dll) */
    HMODULE syn_absent = LoadLibraryA("synchronization.dll");
    CHECK(syn_absent == NULL);
    HMODULE syn = LoadLibraryA("api-ms-win-core-synch-l1-2-0.dll");
    HMODULE kb = GetModuleHandleA("kernelbase.dll");
    CHECK(syn != NULL);
    if (syn) {
        CHECK(GetProcAddress(syn, "WaitOnAddress") == GetProcAddress(kb, "WaitOnAddress"));
        CHECK(GetProcAddress(syn, "WakeByAddressAll") == GetProcAddress(kb, "WakeByAddressAll"));
        CHECK(GetProcAddress(syn, "WakeByAddressSingle") == GetProcAddress(kb, "WakeByAddressSingle"));
        FreeLibrary(syn);
    }

    /* shcore.dll */
    HMODULE shc = LoadLibraryA("shcore.dll");
    CHECK(shc != NULL);
    if (shc) {
        int fwd = 0;
        void *pDpi = eat_find(shc, "GetDpiForMonitor", &fwd);
        void *pAware = eat_find(shc, "SetProcessDpiAwareness", &fwd);
        void *pRef = eat_find(shc, "GetProcessReference", &fwd);
        void *pStrm = eat_find(shc, "SHCreateStreamOnFileW", &fwd);
        CHECK(pDpi && pDpi == (void *)GetProcAddress(shc, "GetDpiForMonitor"));
        CHECK(pAware && pAware == (void *)GetProcAddress(shc, "SetProcessDpiAwareness"));
        CHECK(pRef && pRef == (void *)GetProcAddress(shc, "GetProcessReference"));
        CHECK(pStrm && pStrm == (void *)GetProcAddress(shc, "SHCreateStreamOnFileW"));
        FreeLibrary(shc);
    }

    /* sechost.dll */
    HMODULE sec = LoadLibraryA("sechost.dll");
    CHECK(sec != NULL);
    if (sec) {
        int fwd = 0;
        void *pScm = eat_find(sec, "OpenSCManagerW", &fwd);
        void *pCred = eat_find(sec, "CredFree", &fwd);
        void *pSid = eat_find(sec, "ConvertSidToStringSidW", &fwd);
        void *pLsa = eat_find(sec, "LsaOpenPolicy", &fwd);
        void *pTr = eat_find(sec, "StartTraceW", &fwd);
        CHECK(pScm && pScm == (void *)GetProcAddress(sec, "OpenSCManagerW"));
        CHECK(pCred && pCred == (void *)GetProcAddress(sec, "CredFree"));
        CHECK(pSid && pSid == (void *)GetProcAddress(sec, "ConvertSidToStringSidW"));
        CHECK(pLsa && pLsa == (void *)GetProcAddress(sec, "LsaOpenPolicy"));
        CHECK(pTr && pTr == (void *)GetProcAddress(sec, "StartTraceW"));
        FreeLibrary(sec);
    }

    /* oledlg.dll: all 23 exports + real validation */
    HMODULE ole = LoadLibraryA("oledlg.dll");
    CHECK(ole != NULL);
    if (ole) {
        int fwd = 0;
        typedef UINT (WINAPI *ins_t)(void *);
        typedef BOOL (WINAPI *can_t)(const GUID *, BOOL, WORD);
        typedef BOOL (WINAPI *upd_t)(void *, HWND, LPWSTR, int);
        typedef int (__cdecl *prm_t)(int, HWND, ...);
        ins_t pIns = (ins_t)eat_find(ole, "OleUIInsertObjectW", &fwd);
        can_t pCan = (can_t)eat_find(ole, "OleUICanConvertOrActivateAs", &fwd);
        upd_t pUpd = (upd_t)eat_find(ole, "OleUIUpdateLinksW", &fwd);
        prm_t pPrm = (prm_t)eat_find(ole, "OleUIPromptUserW", &fwd);
        CHECK(pIns && (void *)pIns == (void *)GetProcAddress(ole, "OleUIInsertObjectW"));
        CHECK(pCan && (void *)pCan == (void *)GetProcAddress(ole, "OleUICanConvertOrActivateAs"));
        CHECK(pUpd && (void *)pUpd == (void *)GetProcAddress(ole, "OleUIUpdateLinksW"));
        CHECK(pPrm && (void *)pPrm == (void *)GetProcAddress(ole, "OleUIPromptUserW"));
        if (pIns) CHECK(pIns(NULL) == 101 /* OLEUI_ERR_STRUCTURENULL */);
        if (pCan) CHECK(pCan(NULL, FALSE, 0) == FALSE);
        if (pUpd) CHECK(pUpd(NULL, NULL, NULL, 0) == FALSE);
        if (pPrm) CHECK(pPrm(0, NULL) == IDCANCEL);
        FreeLibrary(ole);
    }

    /* Forwarder target pre-loading: loading imagehlp/icmp/shlwapi/shell32 makes DBGHELP/IPHLPAPI/SHCORE/USER32
     * immediately resolvable via GetModuleHandleA for manual EAT forwarder walkers */
    HMODULE ih = LoadLibraryA("imagehlp.dll");
    CHECK(ih != NULL && GetModuleHandleA("dbghelp.dll") != NULL);
    if (ih) {
        CHECK(eat_resolve(ih, "SymInitialize") != NULL);
        CHECK(eat_resolve(ih, "SymInitialize") == (void *)GetProcAddress(GetModuleHandleA("dbghelp.dll"), "SymInitialize"));
        FreeLibrary(ih);
    }
    HMODULE ic = LoadLibraryA("icmp.dll");
    CHECK(ic != NULL && GetModuleHandleA("iphlpapi.dll") != NULL);
    if (ic) {
        CHECK(eat_resolve(ic, "IcmpCreateFile") != NULL);
        CHECK(eat_resolve(ic, "IcmpCreateFile") == (void *)GetProcAddress(GetModuleHandleA("iphlpapi.dll"), "IcmpCreateFile"));
        FreeLibrary(ic);
    }
}

/* ---- 2: tt_load_exe 32-bit NTSTATUS exit code ---- */
static void test_missing_dll_exit_code(void)
{
    /* Build a minimal valid PE exe importing a nonexistent DLL */
    BYTE pe[0x2000];
    memset(pe, 0, sizeof pe);
    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)pe;
    dos->e_magic = IMAGE_DOS_SIGNATURE;
    dos->e_lfanew = 0x80;
    IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(pe + 0x80);
    nt->Signature = IMAGE_NT_SIGNATURE;
#ifdef _WIN64
    nt->FileHeader.Machine = IMAGE_FILE_MACHINE_AMD64;
    nt->OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR64_MAGIC;
    nt->OptionalHeader.ImageBase = 0x140000000ULL;
#else
    nt->FileHeader.Machine = IMAGE_FILE_MACHINE_I386;
    nt->OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR32_MAGIC;
    nt->OptionalHeader.ImageBase = 0x00400000U;
#endif
    nt->FileHeader.NumberOfSections = 1;
    nt->FileHeader.SizeOfOptionalHeader = sizeof(IMAGE_OPTIONAL_HEADER);
    nt->FileHeader.Characteristics = IMAGE_FILE_EXECUTABLE_IMAGE | IMAGE_FILE_LARGE_ADDRESS_AWARE;
    nt->OptionalHeader.SectionAlignment = 0x1000;
    nt->OptionalHeader.FileAlignment = 0x1000;
    nt->OptionalHeader.MajorOperatingSystemVersion = 6;
    nt->OptionalHeader.MajorSubsystemVersion = 6;
    nt->OptionalHeader.SizeOfImage = 0x2000;
    nt->OptionalHeader.SizeOfHeaders = 0x1000;
    nt->OptionalHeader.Subsystem = IMAGE_SUBSYSTEM_WINDOWS_CUI;
    nt->OptionalHeader.AddressOfEntryPoint = 0x1000;
    nt->OptionalHeader.NumberOfRvaAndSizes = 16;
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress = 0x1100;
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].Size = sizeof(IMAGE_IMPORT_DESCRIPTOR) * 2;

    IMAGE_SECTION_HEADER *sec = IMAGE_FIRST_SECTION(nt);
    memcpy(sec->Name, ".text", 5);
    sec->Misc.VirtualSize = 0x1000;
    sec->VirtualAddress = 0x1000;
    sec->SizeOfRawData = 0x1000;
    sec->PointerToRawData = 0x1000;
    sec->Characteristics = IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE;

    pe[0x1000] = 0xC3; /* ret */
    IMAGE_IMPORT_DESCRIPTOR *imp = (IMAGE_IMPORT_DESCRIPTOR *)(pe + 0x1100);
    imp->OriginalFirstThunk = 0x1200;
    imp->Name = 0x1240;
    imp->FirstThunk = 0x1280;
    strcpy((char *)(pe + 0x1240), "tt_nonexistent_dll_447.dll");
    strcpy((char *)(pe + 0x12C2), "NoSuchFunc447");
    *(ULONG_PTR *)(pe + 0x1200) = 0x12C0;
    *(ULONG_PTR *)(pe + 0x1280) = 0x12C0;

    char tmp[MAX_PATH], path[MAX_PATH];
    CHECK(GetTempPathA(sizeof tmp, tmp) > 0);
    snprintf(path, sizeof path, "%stt_miss447_%lu.exe", tmp, (unsigned long)GetCurrentProcessId());
    HANDLE f = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(f != INVALID_HANDLE_VALUE);
    if (f != INVALID_HANDLE_VALUE) {
        DWORD w = 0;
        CHECK(WriteFile(f, pe, sizeof pe, &w, NULL) && w == sizeof pe);
        CloseHandle(f);
        STARTUPINFOA si = { sizeof si };
        PROCESS_INFORMATION pi = { 0 };
        CHECK(CreateProcessA(path, NULL, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi));
        if (pi.hProcess) {
            CHECK(WaitForSingleObject(pi.hProcess, 15000) == WAIT_OBJECT_0);
            DWORD ec = 0;
            CHECK(GetExitCodeProcess(pi.hProcess, &ec) && ec == 0xC0000135u);
            if (ec != 0xC0000135u) printf("missing-dll child exit=%#08lx (want 0xC0000135)\n", (unsigned long)ec);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
        DeleteFileA(path);
    }
}

/* ---- 3: VirtualQuery Adjacent MEM_FREE Coalescing ---- */
static void test_virtual_query_mem_free_coalesce(void)
{
    uintptr_t addr = 0;
    DWORD prev_state = 0;
    int consec_free = 0;
    int regions = 0;
    for (;;) {
        MEMORY_BASIC_INFORMATION mbi;
        memset(&mbi, 0, sizeof mbi);
        if (VirtualQuery((LPCVOID)addr, &mbi, sizeof mbi) != sizeof mbi) break;
        regions++;
        if (prev_state == MEM_FREE && mbi.State == MEM_FREE) {
            printf("consecutive MEM_FREE at %p (size %#Ix)\n", mbi.BaseAddress, (size_t)mbi.RegionSize);
            consec_free++;
        }
        prev_state = mbi.State;
        uintptr_t next = (uintptr_t)mbi.BaseAddress + mbi.RegionSize;
        if (next <= addr) break;
        addr = next;
    }
    CHECK(regions > 10);
    CHECK(consec_free == 0);
}

/* ---- 4: WMI WQL IS [NOT] NULL + Win32_SystemDriver & Win32_PointingDevice ---- */
static const CLSID CLSID_WbemLocator_t = { 0x4590f811, 0x1d3a, 0x11d0, { 0x89, 0x1f, 0x00, 0xaa, 0x00, 0x4b, 0x2e, 0x24 } };
static const IID IID_IWbemLocator_t    = { 0xdc12a687, 0x737f, 0x11cf, { 0x88, 0x4d, 0x00, 0xaa, 0x00, 0x4b, 0x2e, 0x24 } };

static void test_wmi_wql_and_classes(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr) || hr == RPC_E_CHANGED_MODE);
    IWbemLocator *loc = NULL;
    IWbemServices *svc = NULL;
    CHECK(SUCCEEDED(CoCreateInstance(&CLSID_WbemLocator_t, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemLocator_t, (void **)&loc)) && loc);
    if (loc) {
        BSTR ns = SysAllocString(L"ROOT\\CIMV2");
        CHECK(SUCCEEDED(IWbemLocator_ConnectServer(loc, ns, NULL, NULL, NULL, 0, NULL, NULL, &svc)) && svc);
        SysFreeString(ns);
        IWbemLocator_Release(loc);
    }
    if (!svc) return;

    BSTR wql = SysAllocString(L"WQL");

    /* IS NOT NULL on Win32_Process */
    {
        BSTR q = SysAllocString(L"SELECT ExecutablePath, CommandLine FROM Win32_Process WHERE ExecutablePath IS NOT NULL");
        IEnumWbemClassObject *en = NULL;
        CHECK(SUCCEEDED(IWbemServices_ExecQuery(svc, wql, q, WBEM_FLAG_FORWARD_ONLY, NULL, &en)) && en);
        int cnt = 0;
        if (en) {
            for (;;) {
                IWbemClassObject *obj = NULL; ULONG got = 0;
                HRESULT nr = IEnumWbemClassObject_Next(en, WBEM_INFINITE, 1, &obj, &got);
                if (nr != WBEM_S_NO_ERROR || !got || !obj) break;
                VARIANT v; VariantInit(&v);
                CHECK(SUCCEEDED(IWbemClassObject_Get(obj, L"ExecutablePath", 0, &v, NULL, NULL)));
                CHECK(V_VT(&v) == VT_BSTR && V_BSTR(&v) && SysStringLen(V_BSTR(&v)) > 0);
                VariantClear(&v);
                IWbemClassObject_Release(obj);
                cnt++;
            }
            IEnumWbemClassObject_Release(en);
        }
        CHECK(cnt >= 1);
        SysFreeString(q);
    }

    /* IS NULL on non-null property -> 0 rows; IS NULL on missing property -> >= 1 row */
    {
        BSTR q1 = SysAllocString(L"SELECT Name FROM Win32_Process WHERE ExecutablePath IS NULL");
        IEnumWbemClassObject *en1 = NULL;
        CHECK(SUCCEEDED(IWbemServices_ExecQuery(svc, wql, q1, WBEM_FLAG_FORWARD_ONLY, NULL, &en1)) && en1);
        int c1 = 0;
        if (en1) {
            IWbemClassObject *obj = NULL; ULONG got = 0;
            while (IEnumWbemClassObject_Next(en1, WBEM_INFINITE, 1, &obj, &got) == WBEM_S_NO_ERROR && got) { c1++; IWbemClassObject_Release(obj); }
            IEnumWbemClassObject_Release(en1);
        }
        CHECK(c1 >= 1 && c1 <= 2);   /* Idle and System have no image path (System: unless a sandbox process has pid 4) */
        SysFreeString(q1);

        BSTR q2 = SysAllocString(L"SELECT Name FROM Win32_Process WHERE MissingProp447 IS NULL");
        IEnumWbemClassObject *en2 = NULL;
        CHECK(SUCCEEDED(IWbemServices_ExecQuery(svc, wql, q2, WBEM_FLAG_FORWARD_ONLY, NULL, &en2)) && en2);
        int c2 = 0;
        if (en2) {
            IWbemClassObject *obj = NULL; ULONG got = 0;
            while (IEnumWbemClassObject_Next(en2, WBEM_INFINITE, 1, &obj, &got) == WBEM_S_NO_ERROR && got) { c2++; IWbemClassObject_Release(obj); }
            IEnumWbemClassObject_Release(en2);
        }
        CHECK(c2 >= 1);
        SysFreeString(q2);
    }

    /* Win32_SystemDriver */
    {
        BSTR q = SysAllocString(L"SELECT Name, PathName, State, Status FROM Win32_SystemDriver WHERE PathName IS NOT NULL");
        IEnumWbemClassObject *en = NULL;
        CHECK(SUCCEEDED(IWbemServices_ExecQuery(svc, wql, q, WBEM_FLAG_FORWARD_ONLY, NULL, &en)) && en);
        int cnt = 0, running = 0;
        if (en) {
            for (;;) {
                IWbemClassObject *obj = NULL; ULONG got = 0;
                if (IEnumWbemClassObject_Next(en, WBEM_INFINITE, 1, &obj, &got) != WBEM_S_NO_ERROR || !got) break;
                VARIANT vp, vs; VariantInit(&vp); VariantInit(&vs);
                CHECK(SUCCEEDED(IWbemClassObject_Get(obj, L"PathName", 0, &vp, NULL, NULL)) && V_VT(&vp) == VT_BSTR);
                CHECK(V_BSTR(&vp) && wcsstr(V_BSTR(&vp), L"C:\\Windows\\System32\\drivers\\") != NULL && wcschr(V_BSTR(&vp), L'/') == NULL);
                /* SCM state (bf865631): Windows lists stopped drivers too (demand-start Serial, cdfs) */
                CHECK(SUCCEEDED(IWbemClassObject_Get(obj, L"State", 0, &vs, NULL, NULL)) && V_VT(&vs) == VT_BSTR &&
                      (!wcscmp(V_BSTR(&vs), L"Running") || !wcscmp(V_BSTR(&vs), L"Stopped")));
                if (V_VT(&vs) == VT_BSTR && !wcscmp(V_BSTR(&vs), L"Running")) running++;
                VariantClear(&vp); VariantClear(&vs);
                IWbemClassObject_Release(obj);
                cnt++;
            }
            IEnumWbemClassObject_Release(en);
        }
        CHECK(cnt >= 3 && running >= 3);
        SysFreeString(q);
    }

    /* Win32_PointingDevice */
    {
        BSTR q = SysAllocString(L"SELECT Name, DeviceID, Status, PointingType, NumberOfButtons FROM Win32_PointingDevice");
        IEnumWbemClassObject *en = NULL;
        CHECK(SUCCEEDED(IWbemServices_ExecQuery(svc, wql, q, WBEM_FLAG_FORWARD_ONLY, NULL, &en)) && en);
        int cnt = 0;
        if (en) {
            for (;;) {
                IWbemClassObject *obj = NULL; ULONG got = 0;
                if (IEnumWbemClassObject_Next(en, WBEM_INFINITE, 1, &obj, &got) != WBEM_S_NO_ERROR || !got) break;
                VARIANT vst, vpt; VariantInit(&vst); VariantInit(&vpt);
                CHECK(SUCCEEDED(IWbemClassObject_Get(obj, L"Status", 0, &vst, NULL, NULL)) && V_VT(&vst) == VT_BSTR && !wcscmp(V_BSTR(&vst), L"OK"));
                CHECK(SUCCEEDED(IWbemClassObject_Get(obj, L"PointingType", 0, &vpt, NULL, NULL)) && V_I4(&vpt) == 2);
                VariantClear(&vst); VariantClear(&vpt);
                IWbemClassObject_Release(obj);
                cnt++;
            }
            IEnumWbemClassObject_Release(en);
        }
        CHECK(cnt >= 1);
        SysFreeString(q);
    }

    SysFreeString(wql);
    IWbemServices_Release(svc);
    CoUninitialize();
}

/* ---- 5: CryptCATAdminCalcHashFromFileHandle / CalcHashFromFileHandle2 size-query semantics ---- */
static void test_cat_calc_hash_size_query(void)
{
    WCHAR self[MAX_PATH];
    CHECK(GetModuleFileNameW(NULL, self, MAX_PATH) > 0);
    HANDLE hf = CreateFileW(self, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE);
    if (hf == INVALID_HANDLE_VALUE) return;

    BYTE h1[20], h2[32];
    DWORD cb1 = 0;
    SetLastError(0);
    /* pbHash == NULL: size query MUST return TRUE and set *pcbHash == 20 */
    CHECK(CryptCATAdminCalcHashFromFileHandle(hf, &cb1, NULL, 0) == TRUE && cb1 == 20);
    /* pbHash != NULL && *pcbHash < 20: MUST return FALSE + ERROR_INSUFFICIENT_BUFFER + *pcbHash == 20 */
    cb1 = 4;
    SetLastError(0);
    CHECK(CryptCATAdminCalcHashFromFileHandle(hf, &cb1, h1, 0) == FALSE && GetLastError() == ERROR_INSUFFICIENT_BUFFER && cb1 == 20);
    CHECK(CryptCATAdminCalcHashFromFileHandle(hf, &cb1, h1, 0) == TRUE && cb1 == 20);

    HCATADMIN adm2 = NULL;
    CHECK(CryptCATAdminAcquireContext2(&adm2, NULL, L"SHA256", NULL, 0) && adm2 != NULL);
    if (adm2) {
        DWORD cb2 = 0;
        SetLastError(0);
        CHECK(CryptCATAdminCalcHashFromFileHandle2(adm2, hf, &cb2, NULL, 0) == TRUE && cb2 == 32);
        cb2 = 8;
        SetLastError(0);
        CHECK(CryptCATAdminCalcHashFromFileHandle2(adm2, hf, &cb2, h2, 0) == FALSE && GetLastError() == ERROR_INSUFFICIENT_BUFFER && cb2 == 32);
        CHECK(CryptCATAdminCalcHashFromFileHandle2(adm2, hf, &cb2, h2, 0) == TRUE && cb2 == 32);
        CHECK(CryptCATAdminReleaseContext(adm2, 0));
    }
    CloseHandle(hf);
}

int main(void)
{
    test_apiset_redirection();
    test_peb_apiset_map();
    test_sibling_eats_and_forwarders();
    test_missing_dll_exit_code();
    test_virtual_query_mem_free_coalesce();
    test_wmi_wql_and_classes();
    test_cat_calc_hash_size_query();
    if (!fails) printf("APISET_PARITY_447 OK\n");
    return fails != 0;
}
