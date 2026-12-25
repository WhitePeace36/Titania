/*
 * Regression test for Hunt-11/12/13 sibling bugs in loader & Vulkan:
 *   1. SIB-BA-12: ResolveDelayLoadedAPI -> write_delay_thunk on read-only IAT page (non-LAA i386).
 *   2. SIB-BA-25: ntdll LdrGetDllHandleByMapping, LdrIsModuleSxsRedirected, LdrResFindResource,
 *                 LdrResSearchResource, LdrResFindResourceDirectory, LdrRscIsTypeExist (non-LAA i386).
 *   3. SIB-IO-7:  LoadLibraryA / LoadLibraryExA(DATAFILE / IMAGE_RESOURCE / DONT_RESOLVE_DLL_REFERENCES)
 *                 on a Linux FIFO via Z: must fail immediately instead of hanging in open().
 *   4. LT-C3-02:  GetProcAddress with concurrently protected guest `name` under gpa_lock / tt_loader_lock.
 *   5. LT-C2-07 & LT-C3-05: Vulkan debug utils/report non-executable callback (tt_code_callable) and
 *                 unwritable/read-only *out under vk_lock (vkCreateInstance, debug messenger/report).
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#define VK_NO_PROTOTYPES
#define VK_USE_PLATFORM_WIN32_KHR
#include <vulkan/vulkan.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
        g_fails++; \
    } \
} while (0)

typedef LONG NTSTATUS;
#ifndef STATUS_SUCCESS
#define STATUS_SUCCESS          ((NTSTATUS)0x00000000L)
#endif
#ifndef STATUS_ACCESS_VIOLATION
#define STATUS_ACCESS_VIOLATION ((NTSTATUS)0xC0000005L)
#endif

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR  Buffer;
} TEST_UNICODE_STRING;

typedef struct {
    LIST_ENTRY InLoadOrderLinks;
    LIST_ENTRY InMemoryOrderLinks;
    LIST_ENTRY InInitializationOrderLinks;
    PVOID DllBase;
    PVOID EntryPoint;
    ULONG SizeOfImage;
    TEST_UNICODE_STRING FullDllName;
    TEST_UNICODE_STRING BaseDllName;
    ULONG Flags;
} TEST_LDR_ENTRY;

/* ------------------------------------------------------------------ 1. SIB-BA-12: ResolveDelayLoadedAPI on RO IAT */

typedef struct {
    DWORD attrs;
    DWORD dll_name;
    DWORD module_handle;
    DWORD iat;
    DWORD int_;
    DWORD bound_iat;
    DWORD unload_iat;
    DWORD timestamp;
} TEST_DELAY_DESC;

typedef void *(WINAPI *ResolveDelayLoadedAPI_t)(void *base, const TEST_DELAY_DESC *desc,
                                                void *dll_hook, void *sys_hook, void **thunk, ULONG flags);

static void test_resolve_delay_loaded_api(void)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    ResolveDelayLoadedAPI_t fn = (ResolveDelayLoadedAPI_t)GetProcAddress(k32, "ResolveDelayLoadedAPI");
    CHECK(fn != NULL, "ResolveDelayLoadedAPI missing from kernel32");
    if (!fn) return;

    uint8_t *base = (uint8_t *)VirtualAlloc(NULL, 0x2000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(base != NULL, "VirtualAlloc base failed");
    if (!base) return;

    /* Page 0 (base + 0x0000..0x0FFF): read-only delay descriptor, names, INT, and IAT thunk!
     * Page 1 (base + 0x1000..0x1FFF): writable module_handle slot. */
    TEST_DELAY_DESC *desc = (TEST_DELAY_DESC *)(base + 0x100);
    char *dll_name = (char *)(base + 0x200);
    strcpy(dll_name, "kernel32.dll");

    /* IMAGE_IMPORT_BY_NAME: 2-byte Hint + ASCII name */
    uint8_t *ibn = base + 0x240;
    ibn[0] = 0; ibn[1] = 0;
    strcpy((char *)(ibn + 2), "GetCurrentProcessId");

    ULONG_PTR *int_tab = (ULONG_PTR *)(base + 0x280);
    int_tab[0] = (ULONG_PTR)0x240;
    int_tab[1] = 0;

    void **iat_tab = (void **)(base + 0x300);
    iat_tab[0] = (void *)(base + 0x400); /* points inside base -> unresolved */
    iat_tab[1] = NULL;

    HMODULE *mod_slot = (HMODULE *)(base + 0x1000);
    *mod_slot = NULL;

    desc->attrs = 1;
    desc->dll_name = 0x200;
    desc->module_handle = 0x1000;
    desc->iat = 0x300;
    desc->int_ = 0x280;

    DWORD old = 0;
    CHECK(VirtualProtect(base, 0x1000, PAGE_READONLY, &old), "VirtualProtect RO failed err=%lu", GetLastError());

    void *expected = (void *)GetProcAddress(k32, "GetCurrentProcessId");
    void *got = fn(base, desc, NULL, NULL, &iat_tab[0], 0);
    CHECK(got == expected && got != NULL, "ResolveDelayLoadedAPI returned %p expected %p", got, expected);
    CHECK(iat_tab[0] == expected, "write_delay_thunk did NOT update read-only IAT thunk (got %p expected %p)", iat_tab[0], expected);
    CHECK(*mod_slot == k32, "module_handle slot %p != kernel32 %p", (void *)*mod_slot, (void *)k32);

    MEMORY_BASIC_INFORMATION mbi;
    memset(&mbi, 0, sizeof mbi);
    CHECK(VirtualQuery(base, &mbi, sizeof mbi) >= sizeof mbi && mbi.Protect == PAGE_READONLY,
          "page protection not restored to PAGE_READONLY (got 0x%lx)", mbi.Protect);

    VirtualFree(base, 0, MEM_RELEASE);
}

/* ------------------------------------------------------------------ 2. SIB-BA-25: ntdll Ldr* non-LAA i386 */

typedef NTSTATUS (WINAPI *LdrFindEntryForAddress_t)(const void *addr, TEST_LDR_ENTRY **out);
typedef NTSTATUS (WINAPI *LdrGetDllHandleByMapping_t)(void *base_addr, HMODULE *dll_handle);
typedef BOOLEAN  (WINAPI *LdrIsModuleSxsRedirected_t)(HMODULE dll_handle);
typedef NTSTATUS (WINAPI *LdrResFindResource_t)(HMODULE dll, ULONG_PTR type, ULONG_PTR name, ULONG_PTR lang,
                                                void **res_buf, SIZE_T *res_len, void *culture, ULONG *culture_len, ULONG flags);
typedef NTSTATUS (WINAPI *LdrResSearchResource_t)(HMODULE dll, const ULONG_PTR *path, ULONG level, ULONG flags,
                                                  void **res_buf, SIZE_T *res_len, void *culture, ULONG *culture_len);
typedef NTSTATUS (WINAPI *LdrResFindResourceDirectory_t)(HMODULE dll, ULONG_PTR type, ULONG_PTR name,
                                                         void **res_dir, SIZE_T *res_dir_len, void *culture, ULONG flags);
typedef BOOLEAN  (WINAPI *LdrRscIsTypeExist_t)(HMODULE dll, ULONG_PTR type, ULONG flags, ULONG *reserved);

/* Build a minimal valid PE DLL with one .rsrc section containing RT_RCDATA(10) / ID(42) / Lang(0x0409) = "RES-OK-1440". */
static BOOL write_test_rsrc_pe(const char *path)
{
    uint8_t img[0x600];
    memset(img, 0, sizeof img);

    /* DOS header */
    img[0] = 'M'; img[1] = 'Z';
    uint32_t lfanew = 0x80;
    memcpy(img + 0x3C, &lfanew, 4);

    /* NT headers */
    uint8_t *nt = img + lfanew;
    memcpy(nt, "PE\0\0", 4);
#ifdef _WIN64
    uint16_t machine = 0x8664, opt_sz = 0xF0, opt_magic = 0x020B;
#else
    uint16_t machine = 0x014C, opt_sz = 0xE0, opt_magic = 0x010B;
#endif
    uint16_t nsec = 1, chars = 0x2102; /* EXECUTABLE_IMAGE | DLL | 32BIT/etc */
    memcpy(nt + 4, &machine, 2);
    memcpy(nt + 6, &nsec, 2);
    memcpy(nt + 20, &opt_sz, 2);
    memcpy(nt + 22, &chars, 2);

    uint8_t *opt = nt + 24;
    memcpy(opt + 0, &opt_magic, 2);
    uint32_t sec_align = 0x1000, file_align = 0x200;
    uint32_t soi = 0x2000, soh = 0x200;
    uint16_t os_maj = 6, subsys = 3;
    uint32_t ndirs = 16;
    memcpy(opt + 32, &sec_align, 4);
    memcpy(opt + 36, &file_align, 4);
    memcpy(opt + 40, &os_maj, 2);
    memcpy(opt + 48, &os_maj, 2);
    memcpy(opt + 56, &soi, 4);
    memcpy(opt + 60, &soh, 4);
    memcpy(opt + 68, &subsys, 2);
#ifdef _WIN64
    uint64_t ib = 0x180000000ULL;
    memcpy(opt + 24, &ib, 8);
    memcpy(opt + 108, &ndirs, 4);
    uint8_t *dd = opt + 112;
#else
    uint32_t ib = 0x10000000U;
    memcpy(opt + 28, &ib, 4);
    memcpy(opt + 92, &ndirs, 4);
    uint8_t *dd = opt + 96;
#endif
    /* DataDirectory[2] = Resource table at RVA 0x1000, size 0x200 */
    uint32_t rsrc_rva = 0x1000, rsrc_sz = 0x200;
    memcpy(dd + 16, &rsrc_rva, 4);
    memcpy(dd + 20, &rsrc_sz, 4);

    /* Section header 0: .rsrc at RVA 0x1000, raw 0x200, size 0x200 */
    uint8_t *sh = opt + opt_sz;
    memcpy(sh, ".rsrc\0\0\0", 8);
    uint32_t vsz = 0x200, rva = 0x1000, rawsz = 0x200, rawoff = 0x200, schars = 0x40000040;
    memcpy(sh + 8, &vsz, 4);
    memcpy(sh + 12, &rva, 4);
    memcpy(sh + 16, &rawsz, 4);
    memcpy(sh + 20, &rawoff, 4);
    memcpy(sh + 36, &schars, 4);

    /* .rsrc raw data at file offset 0x200 (RVA 0x1000):
     *   0x00: Type dir (1 ID entry: id=10 -> subdir 0x18)
     *   0x18: Name dir (1 ID entry: id=42 -> subdir 0x30)
     *   0x30: Lang dir (1 ID entry: id=0x0409 -> data entry 0x48)
     *   0x48: IMAGE_RESOURCE_DATA_ENTRY { RVA=0x1060, Size=11 }
     *   0x60: "RES-OK-1440" */
    uint8_t *r = img + 0x200;
    uint16_t one = 1;
    uint32_t id_type = 10, off_name = 0x80000018u;
    uint32_t id_name = 42, off_lang = 0x80000030u;
    uint32_t id_lang = 0x0409, off_data = 0x00000048u;
    uint32_t data_rva = 0x1060, data_sz = 11;

    memcpy(r + 0x00 + 14, &one, 2);
    memcpy(r + 0x10, &id_type, 4); memcpy(r + 0x14, &off_name, 4);

    memcpy(r + 0x18 + 14, &one, 2);
    memcpy(r + 0x28, &id_name, 4); memcpy(r + 0x2C, &off_lang, 4);

    memcpy(r + 0x30 + 14, &one, 2);
    memcpy(r + 0x40, &id_lang, 4); memcpy(r + 0x44, &off_data, 4);

    memcpy(r + 0x48, &data_rva, 4); memcpy(r + 0x4C, &data_sz, 4);
    memcpy(r + 0x60, "RES-OK-1440", 11);

    HANDLE hf = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE) return FALSE;
    DWORD wr = 0;
    BOOL ok = WriteFile(hf, img, 0x400, &wr, NULL) && wr == 0x400;
    CloseHandle(hf);
    return ok;
}

static void test_ntdll_ldr_non_laa(const char *tmp_pe_path)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    HMODULE k32 = GetModuleHandleA("kernel32.dll");

    LdrFindEntryForAddress_t pFindEntry = (LdrFindEntryForAddress_t)GetProcAddress(ntdll, "LdrFindEntryForAddress");
    LdrGetDllHandleByMapping_t pByMap = (LdrGetDllHandleByMapping_t)GetProcAddress(ntdll, "LdrGetDllHandleByMapping");
    LdrIsModuleSxsRedirected_t pIsSxs = (LdrIsModuleSxsRedirected_t)GetProcAddress(ntdll, "LdrIsModuleSxsRedirected");
    LdrResFindResource_t pResFind = (LdrResFindResource_t)GetProcAddress(ntdll, "LdrResFindResource");
    LdrResSearchResource_t pResSearch = (LdrResSearchResource_t)GetProcAddress(ntdll, "LdrResSearchResource");
    LdrResFindResourceDirectory_t pResDir = (LdrResFindResourceDirectory_t)GetProcAddress(ntdll, "LdrResFindResourceDirectory");
    LdrRscIsTypeExist_t pIsType = (LdrRscIsTypeExist_t)GetProcAddress(ntdll, "LdrRscIsTypeExist");

    CHECK(pFindEntry && pByMap && pIsSxs && pResFind && pResSearch && pResDir && pIsType,
          "missing ntdll Ldr* exports");
    if (!pFindEntry || !pByMap || !pIsSxs || !pResFind || !pResSearch || !pResDir || !pIsType) return;

    /* LdrGetDllHandleByMapping */
    HMODULE out_h = NULL;
    NTSTATUS st = pByMap((void *)k32, &out_h);
    CHECK(st == STATUS_SUCCESS && out_h == k32,
          "LdrGetDllHandleByMapping(k32) failed st=0x%lx out=%p expected=%p", (unsigned long)st, (void *)out_h, (void *)k32);

    /* LdrIsModuleSxsRedirected: toggle LDRP_REDIRECTED (0x10000000) on a freshly loaded dummy DLL (or k32 entry) */
    TEST_LDR_ENTRY *ent = NULL;
    st = pFindEntry((void *)k32, &ent);
    CHECK(st == STATUS_SUCCESS && ent != NULL && ent->DllBase == (void *)k32,
          "LdrFindEntryForAddress(k32) failed st=0x%lx ent=%p", (unsigned long)st, (void *)ent);
    if (st == STATUS_SUCCESS && ent) {
        ULONG orig_flags = ent->Flags;
        ent->Flags = orig_flags | 0x10000000u;
        BOOLEAN redir_yes = pIsSxs(k32);
        ent->Flags = orig_flags & ~0x10000000u;
        BOOLEAN redir_no = pIsSxs(k32);
        ent->Flags = orig_flags;
        CHECK(redir_yes == TRUE, "LdrIsModuleSxsRedirected returned FALSE when LDRP_REDIRECTED set");
        CHECK(redir_no == FALSE, "LdrIsModuleSxsRedirected returned TRUE when LDRP_REDIRECTED clear");
    }

    /* Load minimal resource PE as datafile and test all 4 resource APIs */
    HMODULE hres = LoadLibraryExA(tmp_pe_path, NULL, LOAD_LIBRARY_AS_DATAFILE);
    CHECK(hres != NULL, "LoadLibraryExA(DATAFILE, %s) failed err=%lu", tmp_pe_path, GetLastError());
    if (!hres) return;

    void *buf = NULL;
    SIZE_T len = 0;
    st = pResFind(hres, 10, 42, 0x0409, &buf, &len, NULL, NULL, 0);
    CHECK(st == STATUS_SUCCESS && buf != NULL && len == 11 && memcmp(buf, "RES-OK-1440", 11) == 0,
          "LdrResFindResource failed st=0x%lx buf=%p len=%zu", (unsigned long)st, buf, (size_t)len);

    ULONG_PTR path[3] = { 10, 42, 0x0409 };
    buf = NULL; len = 0;
    st = pResSearch(hres, path, 3, 0, &buf, &len, NULL, NULL);
    CHECK(st == STATUS_SUCCESS && buf != NULL && len == 11 && memcmp(buf, "RES-OK-1440", 11) == 0,
          "LdrResSearchResource failed st=0x%lx buf=%p len=%zu", (unsigned long)st, buf, (size_t)len);

    /* Edge case: invalid guest path pointer in LdrResSearchResource must return STATUS_ACCESS_VIOLATION */
    st = pResSearch(hres, (const ULONG_PTR *)(uintptr_t)0x1234, 3, 0, &buf, &len, NULL, NULL);
    CHECK(st == STATUS_ACCESS_VIOLATION,
          "LdrResSearchResource(bad path) returned 0x%lx expected STATUS_ACCESS_VIOLATION", (unsigned long)st);

    void *dir = NULL;
    SIZE_T dlen = 0;
    st = pResDir(hres, 10, 0, &dir, &dlen, NULL, 0);
    CHECK(st == STATUS_SUCCESS && dir != NULL,
          "LdrResFindResourceDirectory failed st=0x%lx dir=%p", (unsigned long)st, dir);

    CHECK(pIsType(hres, 10, 0, NULL) == TRUE, "LdrRscIsTypeExist(10) returned FALSE");
    CHECK(pIsType(hres, 9999, 0, NULL) == FALSE, "LdrRscIsTypeExist(9999) returned TRUE");

    FreeLibrary(hres);
}

/* ------------------------------------------------------------------ 3. SIB-IO-7: FIFO LoadLibrary/datafile must not hang */

static void test_fifo_loadlibrary(const char *fifo_path)
{
    if (!fifo_path || !*fifo_path) return;
    DWORD t0 = GetTickCount();

    HMODULE h1 = LoadLibraryA(fifo_path);
    CHECK(h1 == NULL, "LoadLibraryA(fifo) unexpectedly succeeded");

    HMODULE h2 = LoadLibraryExA(fifo_path, NULL, LOAD_LIBRARY_AS_DATAFILE);
    CHECK(h2 == NULL, "LoadLibraryExA(fifo, DATAFILE) unexpectedly succeeded");

    HMODULE h3 = LoadLibraryExA(fifo_path, NULL, LOAD_LIBRARY_AS_IMAGE_RESOURCE);
    CHECK(h3 == NULL, "LoadLibraryExA(fifo, IMAGE_RESOURCE) unexpectedly succeeded");

    HMODULE h4 = LoadLibraryExA(fifo_path, NULL, DONT_RESOLVE_DLL_REFERENCES);
    CHECK(h4 == NULL, "LoadLibraryExA(fifo, DONT_RESOLVE_DLL_REFERENCES) unexpectedly succeeded");

    DWORD dt = GetTickCount() - t0;
    CHECK(dt < 3000, "FIFO LoadLibrary calls took too long (%lu ms)", (unsigned long)dt);
}

/* ------------------------------------------------------------------ 4. LT-C3-02: GetProcAddress lock-held guest name race */

typedef struct {
    char *page;
    volatile LONG stop;
} gpa_race_ctx;

static DWORD WINAPI gpa_flipper_thread(LPVOID param)
{
    gpa_race_ctx *ctx = (gpa_race_ctx *)param;
    DWORD old = 0;
    while (!InterlockedCompareExchange(&ctx->stop, 0, 0)) {
        VirtualProtect(ctx->page, 4096, PAGE_NOACCESS, &old);
        Sleep(0);
        VirtualProtect(ctx->page, 4096, PAGE_READWRITE, &old);
        Sleep(0);
    }
    return 0;
}

static void test_gpa_lock_race(const char *tmp_pe_path)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    char *page = (char *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(page != NULL, "VirtualAlloc gpa page failed");
    if (!page) return;

    /* Synchronous check: PAGE_NOACCESS name returns NULL + ERROR_NOACCESS */
    DWORD old = 0;
    VirtualProtect(page, 4096, PAGE_NOACCESS, &old);
    SetLastError(0);
    FARPROC p = GetProcAddress(k32, page);
    DWORD err = GetLastError();
    CHECK(p == NULL && err == ERROR_NOACCESS, "GetProcAddress(NOACCESS) p=%p err=%lu", (void *)p, err);
    VirtualProtect(page, 4096, PAGE_READWRITE, &old);

    /* Load our minimal native PE image to also exercise tt_loader_lock path */
    HMODULE native_mod = LoadLibraryExA(tmp_pe_path, NULL, DONT_RESOLVE_DLL_REFERENCES);

    gpa_race_ctx ctx = { page, 0 };
    HANDLE th = CreateThread(NULL, 0, gpa_flipper_thread, &ctx, 0, NULL);
    CHECK(th != NULL, "CreateThread gpa_flipper failed");

    /* Rapidly query distinct uncached names on k32 (hits gpa_lock) and native_mod while page flips PAGE_NOACCESS */
    for (int i = 0; i < 400; i++) {
        /* Write name only when writable (SEH-free via VirtualProtect or safe local copy when readable;
         * actually toggle from main? No, flipper flips; write once before starting? Let's write a fixed
         * pattern before thread starts AND also rotate offset inside page!) */
        char *probe = page + ((i & 31) * 64);
        FARPROC r1 = GetProcAddress(k32, probe);
        (void)r1;
        if (native_mod) {
            FARPROC r2 = GetProcAddress(native_mod, probe);
            (void)r2;
        }
    }

    InterlockedExchange(&ctx.stop, 1);
    if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
    VirtualProtect(page, 4096, PAGE_READWRITE, &old);

    /* Also test with pre-populated distinct uncached names before starting second short race */
    for (int i = 0; i < 64; i++)
        sprintf(page + i * 64, "UncachedSym_1440_%04d", i);
    ctx.stop = 0;
    th = CreateThread(NULL, 0, gpa_flipper_thread, &ctx, 0, NULL);
    for (int i = 0; i < 800; i++) {
        const char *probe = page + (i & 63) * 64;
        FARPROC r1 = GetProcAddress(k32, probe);
        CHECK(r1 == NULL, "unexpected hit for uncached sym");
        if (native_mod) {
            FARPROC r2 = GetProcAddress(native_mod, probe);
            CHECK(r2 == NULL, "unexpected hit on native_mod");
        }
    }
    InterlockedExchange(&ctx.stop, 1);
    if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }

    if (native_mod) FreeLibrary(native_mod);
    VirtualFree(page, 0, MEM_RELEASE);
}

/* ------------------------------------------------------------------ 5. LT-C2-07, LT-C3-05 & #2630: Vulkan debug callbacks, vk_lock *out, imported Win32 handle re-query */

static volatile LONG g_vk_utils_hits = 0;
static volatile LONG g_vk_report_hits = 0;

static VkBool32 VKAPI_PTR valid_utils_cb(VkDebugUtilsMessageSeverityFlagBitsEXT sev, VkDebugUtilsMessageTypeFlagsEXT types,
                                         const VkDebugUtilsMessengerCallbackDataEXT *data, void *user)
{
    (void)sev; (void)types; (void)data;
    if (user == (void *)(uintptr_t)0x1440) InterlockedIncrement(&g_vk_utils_hits);
    return VK_FALSE;
}

static VkBool32 VKAPI_PTR valid_report_cb(VkDebugReportFlagsEXT flags, VkDebugReportObjectTypeEXT ot, uint64_t obj,
                                          size_t loc, int32_t code, const char *pfx, const char *msg, void *user)
{
    (void)flags; (void)ot; (void)obj; (void)loc; (void)code; (void)pfx; (void)msg;
    if (user == (void *)(uintptr_t)0x1441) InterlockedIncrement(&g_vk_report_hits);
    return VK_FALSE;
}

/* #2630: vkGetMemoryWin32HandleKHR on imported KMT/NT VkDeviceMemory (allocated WITHOUT VkExportMemoryAllocateInfo)
 * must return the imported KMT handle / duplicate the imported NT handle, while rejecting mismatched/non-external. */
static void test_vk_imported_win32_handle_requery(VkInstance inst, PFN_vkGetInstanceProcAddr pGipa)
{
    PFN_vkEnumeratePhysicalDevices pEnumPD = (PFN_vkEnumeratePhysicalDevices)pGipa(inst, "vkEnumeratePhysicalDevices");
    PFN_vkEnumerateDeviceExtensionProperties pEnumDevExt = (PFN_vkEnumerateDeviceExtensionProperties)pGipa(inst, "vkEnumerateDeviceExtensionProperties");
    PFN_vkGetPhysicalDeviceMemoryProperties pGetMP = (PFN_vkGetPhysicalDeviceMemoryProperties)pGipa(inst, "vkGetPhysicalDeviceMemoryProperties");
    PFN_vkCreateDevice pCreateDev = (PFN_vkCreateDevice)pGipa(inst, "vkCreateDevice");
    PFN_vkGetDeviceProcAddr pGdpa = (PFN_vkGetDeviceProcAddr)pGipa(inst, "vkGetDeviceProcAddr");
    if (!pEnumPD || !pEnumDevExt || !pGetMP || !pCreateDev || !pGdpa) return;

    uint32_t npd = 0;
    if (pEnumPD(inst, &npd, NULL) != VK_SUCCESS || npd == 0) return;
    VkPhysicalDevice *pds = (VkPhysicalDevice *)calloc(npd, sizeof *pds);
    if (!pds || pEnumPD(inst, &npd, pds) != VK_SUCCESS) { free(pds); return; }

    VkPhysicalDevice chosen = VK_NULL_HANDLE;
    for (uint32_t i = 0; i < npd && !chosen; i++) {
        uint32_t ne = 0;
        if (pEnumDevExt(pds[i], NULL, &ne, NULL) != VK_SUCCESS || !ne) continue;
        VkExtensionProperties *ep = (VkExtensionProperties *)calloc(ne, sizeof *ep);
        if (!ep) continue;
        if (pEnumDevExt(pds[i], NULL, &ne, ep) == VK_SUCCESS) {
            for (uint32_t k = 0; k < ne; k++) {
                if (!strcmp(ep[k].extensionName, "VK_KHR_external_memory_win32")) { chosen = pds[i]; break; }
            }
        }
        free(ep);
    }
    free(pds);
    if (!chosen) return;

    float prio = 1.0f;
    VkDeviceQueueCreateInfo qci = { VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO, NULL, 0, 0, 1, &prio };
    const char *dexts[2] = { "VK_KHR_external_memory", "VK_KHR_external_memory_win32" };
    VkDeviceCreateInfo dci = { VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO, NULL, 0, 1, &qci, 0, NULL, 2, dexts, NULL };
    VkDevice dev1 = VK_NULL_HANDLE, dev2 = VK_NULL_HANDLE;
    if (pCreateDev(chosen, &dci, NULL, &dev1) != VK_SUCCESS || pCreateDev(chosen, &dci, NULL, &dev2) != VK_SUCCESS) {
        PFN_vkDestroyDevice pDD = (PFN_vkDestroyDevice)pGipa(inst, "vkDestroyDevice");
        if (dev1 && pDD) pDD(dev1, NULL);
        if (dev2 && pDD) pDD(dev2, NULL);
        return;
    }

    PFN_vkDestroyDevice pDestroyDev = (PFN_vkDestroyDevice)pGdpa(dev1, "vkDestroyDevice");
    PFN_vkAllocateMemory pAlloc1 = (PFN_vkAllocateMemory)pGdpa(dev1, "vkAllocateMemory");
    PFN_vkFreeMemory pFree1 = (PFN_vkFreeMemory)pGdpa(dev1, "vkFreeMemory");
    PFN_vkGetMemoryWin32HandleKHR pGetH1 = (PFN_vkGetMemoryWin32HandleKHR)pGdpa(dev1, "vkGetMemoryWin32HandleKHR");
    PFN_vkAllocateMemory pAlloc2 = (PFN_vkAllocateMemory)pGdpa(dev2, "vkAllocateMemory");
    PFN_vkFreeMemory pFree2 = (PFN_vkFreeMemory)pGdpa(dev2, "vkFreeMemory");
    PFN_vkGetMemoryWin32HandleKHR pGetH2 = (PFN_vkGetMemoryWin32HandleKHR)pGdpa(dev2, "vkGetMemoryWin32HandleKHR");
    if (!pAlloc1 || !pFree1 || !pGetH1 || !pAlloc2 || !pFree2 || !pGetH2) goto done;

    VkPhysicalDeviceMemoryProperties mp;
    memset(&mp, 0, sizeof mp);
    pGetMP(chosen, &mp);
    uint32_t mt = 0;

    /* (a) KMT export on dev1 -> KMT import on dev2 (NO VkExportMemoryAllocateInfo) -> re-query KMT handle */
    {
        VkExportMemoryAllocateInfo exp = {
            VK_STRUCTURE_TYPE_EXPORT_MEMORY_ALLOCATE_INFO, NULL,
            VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_KMT_BIT
        };
        VkMemoryAllocateInfo mai1 = { VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO, &exp, 4096, mt };
        VkDeviceMemory mem1 = VK_NULL_HANDLE;
        VkResult r1 = pAlloc1(dev1, &mai1, NULL, &mem1);
        CHECK(r1 == VK_SUCCESS && mem1 != VK_NULL_HANDLE, "dev1 KMT alloc failed r=%d", (int)r1);
        if (r1 == VK_SUCCESS && mem1) {
            VkMemoryGetWin32HandleInfoKHR ghi1 = {
                VK_STRUCTURE_TYPE_MEMORY_GET_WIN32_HANDLE_INFO_KHR, NULL, mem1,
                VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_KMT_BIT
            };
            HANDLE h_kmt = NULL;
            CHECK(pGetH1(dev1, &ghi1, &h_kmt) == VK_SUCCESS && h_kmt != NULL, "dev1 KMT export failed");
            if (h_kmt) {
                VkImportMemoryWin32HandleInfoKHR imp = {
                    VK_STRUCTURE_TYPE_IMPORT_MEMORY_WIN32_HANDLE_INFO_KHR, NULL,
                    VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_KMT_BIT, h_kmt, NULL
                };
                VkMemoryAllocateInfo mai2 = { VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO, &imp, 4096, mt };
                VkDeviceMemory mem2 = VK_NULL_HANDLE;
                VkResult r2 = pAlloc2(dev2, &mai2, NULL, &mem2);
                CHECK(r2 == VK_SUCCESS && mem2 != VK_NULL_HANDLE, "dev2 KMT import failed r=%d", (int)r2);
                if (r2 == VK_SUCCESS && mem2) {
                    /* R1-1: producer frees mem1 BEFORE dev2 re-queries KMT handle -> handle must stay live & importable! */
                    pFree1(dev1, mem1, NULL);
                    mem1 = VK_NULL_HANDLE;

                    VkMemoryGetWin32HandleInfoKHR ghi2 = {
                        VK_STRUCTURE_TYPE_MEMORY_GET_WIN32_HANDLE_INFO_KHR, NULL, mem2,
                        VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_KMT_BIT
                    };
                    HANDLE h_kmt2 = NULL;
                    VkResult rq = pGetH2(dev2, &ghi2, &h_kmt2);
                    CHECK(rq == VK_SUCCESS && h_kmt2 == h_kmt,
                          "dev2 KMT re-query after mem1 free failed rq=%d h2=%p expected=%p", (int)rq, h_kmt2, h_kmt);

                    /* Verify re-queried KMT handle is genuinely live by importing it on dev1! */
                    if (rq == VK_SUCCESS && h_kmt2) {
                        VkImportMemoryWin32HandleInfoKHR imp3 = {
                            VK_STRUCTURE_TYPE_IMPORT_MEMORY_WIN32_HANDLE_INFO_KHR, NULL,
                            VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_KMT_BIT, h_kmt2, NULL
                        };
                        VkMemoryAllocateInfo mai3 = { VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO, &imp3, 4096, mt };
                        VkDeviceMemory mem3 = VK_NULL_HANDLE;
                        VkResult r3 = pAlloc1(dev1, &mai3, NULL, &mem3);
                        CHECK(r3 == VK_SUCCESS && mem3 != VK_NULL_HANDLE,
                              "dev1 re-import of dev2 KMT handle after mem1 free failed r3=%d", (int)r3);
                        if (mem3) pFree1(dev1, mem3, NULL);
                    }

                    /* Mismatched handle type (NT on KMT-imported memory) must fail */
                    VkMemoryGetWin32HandleInfoKHR ghi_bad = {
                        VK_STRUCTURE_TYPE_MEMORY_GET_WIN32_HANDLE_INFO_KHR, NULL, mem2,
                        VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT
                    };
                    HANDLE h_bad = NULL;
                    CHECK(pGetH2(dev2, &ghi_bad, &h_bad) == VK_ERROR_INVALID_EXTERNAL_HANDLE,
                          "dev2 KMT memory unexpectedly allowed NT handle query");
                    pFree2(dev2, mem2, NULL);
                }
            }
            if (mem1) pFree1(dev1, mem1, NULL);
        }
    }

    /* (b) NT export on dev1 -> NT import on dev2 (NO VkExportMemoryAllocateInfo) -> re-query NT handle */
    {
        VkExportMemoryAllocateInfo exp = {
            VK_STRUCTURE_TYPE_EXPORT_MEMORY_ALLOCATE_INFO, NULL,
            VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT
        };
        VkMemoryAllocateInfo mai1 = { VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO, &exp, 4096, mt };
        VkDeviceMemory mem1 = VK_NULL_HANDLE;
        VkResult r1 = pAlloc1(dev1, &mai1, NULL, &mem1);
        CHECK(r1 == VK_SUCCESS && mem1 != VK_NULL_HANDLE, "dev1 NT alloc failed r=%d", (int)r1);
        if (r1 == VK_SUCCESS && mem1) {
            VkMemoryGetWin32HandleInfoKHR ghi1 = {
                VK_STRUCTURE_TYPE_MEMORY_GET_WIN32_HANDLE_INFO_KHR, NULL, mem1,
                VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT
            };
            HANDLE h_nt = NULL;
            CHECK(pGetH1(dev1, &ghi1, &h_nt) == VK_SUCCESS && h_nt != NULL, "dev1 NT export failed");
            if (h_nt) {
                VkImportMemoryWin32HandleInfoKHR imp = {
                    VK_STRUCTURE_TYPE_IMPORT_MEMORY_WIN32_HANDLE_INFO_KHR, NULL,
                    VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT, h_nt, NULL
                };
                VkMemoryAllocateInfo mai2 = { VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO, &imp, 4096, mt };
                VkDeviceMemory mem2 = VK_NULL_HANDLE;
                VkResult r2 = pAlloc2(dev2, &mai2, NULL, &mem2);
                CHECK(r2 == VK_SUCCESS && mem2 != VK_NULL_HANDLE, "dev2 NT import failed r=%d", (int)r2);
                if (r2 == VK_SUCCESS && mem2) {
                    VkMemoryGetWin32HandleInfoKHR ghi2 = {
                        VK_STRUCTURE_TYPE_MEMORY_GET_WIN32_HANDLE_INFO_KHR, NULL, mem2,
                        VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT
                    };
                    HANDLE h_nt2 = NULL;
                    VkResult rq = pGetH2(dev2, &ghi2, &h_nt2);
                    CHECK(rq == VK_SUCCESS && h_nt2 != NULL && h_nt2 != INVALID_HANDLE_VALUE,
                          "dev2 NT re-query failed rq=%d h2=%p", (int)rq, h_nt2);
                    if (h_nt2) CHECK(CloseHandle(h_nt2), "CloseHandle(h_nt2) failed");

                    /* Mismatched handle type (KMT on NT-imported memory) must fail */
                    VkMemoryGetWin32HandleInfoKHR ghi_bad = {
                        VK_STRUCTURE_TYPE_MEMORY_GET_WIN32_HANDLE_INFO_KHR, NULL, mem2,
                        VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_KMT_BIT
                    };
                    HANDLE h_bad = NULL;
                    CHECK(pGetH2(dev2, &ghi_bad, &h_bad) == VK_ERROR_INVALID_EXTERNAL_HANDLE,
                          "dev2 NT memory unexpectedly allowed KMT handle query");
                    pFree2(dev2, mem2, NULL);
                }
                CloseHandle(h_nt);
            }
            pFree1(dev1, mem1, NULL);
        }
    }

    /* (c) Non-external memory must still fail with VK_ERROR_INVALID_EXTERNAL_HANDLE */
    {
        VkMemoryAllocateInfo mai = { VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO, NULL, 4096, mt };
        VkDeviceMemory mem = VK_NULL_HANDLE;
        if (pAlloc2(dev2, &mai, NULL, &mem) == VK_SUCCESS && mem) {
            VkMemoryGetWin32HandleInfoKHR ghi = {
                VK_STRUCTURE_TYPE_MEMORY_GET_WIN32_HANDLE_INFO_KHR, NULL, mem,
                VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_KMT_BIT
            };
            HANDLE h = NULL;
            CHECK(pGetH2(dev2, &ghi, &h) == VK_ERROR_INVALID_EXTERNAL_HANDLE,
                  "non-external memory unexpectedly allowed handle query");
            pFree2(dev2, mem, NULL);
        }
    }

done:
    if (pDestroyDev) {
        pDestroyDev(dev2, NULL);
        pDestroyDev(dev1, NULL);
    }
}

static void test_vulkan_debug_and_locks(void)
{
    HMODULE vk = LoadLibraryA("vulkan-1.dll");
    if (!vk) { printf("vulkan-1.dll unavailable, skipping vk checks\n"); return; }

    PFN_vkEnumerateInstanceExtensionProperties pEnumExt =
        (PFN_vkEnumerateInstanceExtensionProperties)GetProcAddress(vk, "vkEnumerateInstanceExtensionProperties");
    PFN_vkCreateInstance pCreateInst = (PFN_vkCreateInstance)GetProcAddress(vk, "vkCreateInstance");
    PFN_vkDestroyInstance pDestroyInst = (PFN_vkDestroyInstance)GetProcAddress(vk, "vkDestroyInstance");
    PFN_vkGetInstanceProcAddr pGipa = (PFN_vkGetInstanceProcAddr)GetProcAddress(vk, "vkGetInstanceProcAddr");
    if (!pEnumExt || !pCreateInst || !pDestroyInst || !pGipa) { FreeLibrary(vk); return; }

    uint32_t n = 0;
    if (pEnumExt(NULL, &n, NULL) != VK_SUCCESS || n == 0) { FreeLibrary(vk); return; }
    VkExtensionProperties *props = (VkExtensionProperties *)calloc(n, sizeof *props);
    if (!props || pEnumExt(NULL, &n, props) != VK_SUCCESS) { free(props); FreeLibrary(vk); return; }

    BOOL have_utils = FALSE, have_report = FALSE;
    for (uint32_t i = 0; i < n; i++) {
        if (!strcmp(props[i].extensionName, "VK_EXT_debug_utils")) have_utils = TRUE;
        if (!strcmp(props[i].extensionName, "VK_EXT_debug_report")) have_report = TRUE;
    }
    free(props);

    const char *exts[2];
    uint32_t nexts = 0;
    if (have_utils) exts[nexts++] = "VK_EXT_debug_utils";
    if (have_report) exts[nexts++] = "VK_EXT_debug_report";

    /* LT-C3-05 sibling: vkCreateInstance with PAGE_READONLY *out must not crash under vk_lock */
    VkInstance *ro_inst = (VkInstance *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READONLY);
    if (ro_inst) {
        VkInstanceCreateInfo ci_ro = { VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO, NULL, 0, NULL, 0, NULL, 0, NULL };
        VkResult r_ro = pCreateInst(&ci_ro, NULL, ro_inst);
        CHECK(r_ro != VK_SUCCESS, "vkCreateInstance(RO out) unexpectedly returned VK_SUCCESS");
        VirtualFree(ro_inst, 0, MEM_RELEASE);
    }

    VkInstanceCreateInfo ici = {
        VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO, NULL, 0, NULL, 0, NULL, nexts, nexts ? exts : NULL
    };
    VkInstance inst = NULL;
    VkResult r = pCreateInst(&ici, NULL, &inst);
    if (r != VK_SUCCESS || !inst) {
        printf("vkCreateInstance returned %d, skipping vk debug checks\n", (int)r);
        FreeLibrary(vk);
        return;
    }

    /* Allocate a non-executable PAGE_READWRITE buffer containing `ret` (0xC3) for NX callback testing */
    uint8_t *nx_cb = (uint8_t *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (nx_cb) nx_cb[0] = 0xC3;

    /* Allocate a PAGE_READONLY page for unwritable *out testing (LT-C3-05) */
    uint64_t *ro_out = (uint64_t *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READONLY);

    if (have_utils) {
        PFN_vkCreateDebugUtilsMessengerEXT pCreate =
            (PFN_vkCreateDebugUtilsMessengerEXT)pGipa(inst, "vkCreateDebugUtilsMessengerEXT");
        PFN_vkDestroyDebugUtilsMessengerEXT pDestroy =
            (PFN_vkDestroyDebugUtilsMessengerEXT)pGipa(inst, "vkDestroyDebugUtilsMessengerEXT");
        PFN_vkSubmitDebugUtilsMessageEXT pSubmit =
            (PFN_vkSubmitDebugUtilsMessageEXT)pGipa(inst, "vkSubmitDebugUtilsMessageEXT");
        if (pCreate && pDestroy && pSubmit) {
            /* (a) Valid executable callback still works */
            VkDebugUtilsMessengerCreateInfoEXT mci = {
                VK_STRUCTURE_TYPE_DEBUG_UTILS_MESSENGER_CREATE_INFO_EXT, NULL, 0,
                0x1111u, 0x7u, valid_utils_cb, (void *)(uintptr_t)0x1440
            };
            VkDebugUtilsMessengerEXT m_ok = VK_NULL_HANDLE;
            CHECK(pCreate(inst, &mci, NULL, &m_ok) == VK_SUCCESS && m_ok != VK_NULL_HANDLE,
                  "vkCreateDebugUtilsMessengerEXT(valid) failed");
            if (m_ok) {
                VkDebugUtilsMessengerCallbackDataEXT msg = {
                    VK_STRUCTURE_TYPE_DEBUG_UTILS_MESSENGER_CALLBACK_DATA_EXT, NULL, 0,
                    "T1440", 1, "hello", 0, NULL, 0, NULL, 0, NULL
                };
                g_vk_utils_hits = 0;
                pSubmit(inst, VK_DEBUG_UTILS_MESSAGE_SEVERITY_WARNING_BIT_EXT, 1u, &msg);
                CHECK(g_vk_utils_hits == 1, "valid_utils_cb hits=%ld expected 1", g_vk_utils_hits);
                pDestroy(inst, m_ok, NULL);
            }

            /* (b) LT-C2-07: Non-executable (PAGE_READWRITE) callback must NOT crash on submit! */
            if (nx_cb) {
                VkDebugUtilsMessengerCreateInfoEXT mci_nx = {
                    VK_STRUCTURE_TYPE_DEBUG_UTILS_MESSENGER_CREATE_INFO_EXT, NULL, 0,
                    0x1111u, 0x7u, (PFN_vkDebugUtilsMessengerCallbackEXT)(void *)nx_cb, NULL
                };
                VkDebugUtilsMessengerEXT m_nx = VK_NULL_HANDLE;
                if (pCreate(inst, &mci_nx, NULL, &m_nx) == VK_SUCCESS && m_nx) {
                    VkDebugUtilsMessengerCallbackDataEXT msg = {
                        VK_STRUCTURE_TYPE_DEBUG_UTILS_MESSENGER_CALLBACK_DATA_EXT, NULL, 0,
                        "T1440_NX", 2, "nx", 0, NULL, 0, NULL, 0, NULL
                    };
                    pSubmit(inst, VK_DEBUG_UTILS_MESSAGE_SEVERITY_WARNING_BIT_EXT, 1u, &msg);
                    pDestroy(inst, m_nx, NULL);
                }
            }

            /* (c) LT-C3-05 & R1-3: NULL / unwritable *out must fail cleanly without crashing host ICD or vk_lock */
            CHECK(pCreate(inst, &mci, NULL, NULL) != VK_SUCCESS,
                  "vkCreateDebugUtilsMessengerEXT(NULL out) unexpectedly succeeded");
            if (ro_out) {
                VkResult r_ro = pCreate(inst, &mci, NULL, (VkDebugUtilsMessengerEXT *)ro_out);
                CHECK(r_ro != VK_SUCCESS, "vkCreateDebugUtilsMessengerEXT(RO out) unexpectedly succeeded");
            }
        }
    }

    if (have_report) {
        PFN_vkCreateDebugReportCallbackEXT pCreate =
            (PFN_vkCreateDebugReportCallbackEXT)pGipa(inst, "vkCreateDebugReportCallbackEXT");
        PFN_vkDestroyDebugReportCallbackEXT pDestroy =
            (PFN_vkDestroyDebugReportCallbackEXT)pGipa(inst, "vkDestroyDebugReportCallbackEXT");
        PFN_vkDebugReportMessageEXT pMsg =
            (PFN_vkDebugReportMessageEXT)pGipa(inst, "vkDebugReportMessageEXT");
        if (pCreate && pDestroy && pMsg) {
            /* (a) Valid executable callback still works */
            VkDebugReportCallbackCreateInfoEXT rci = {
                VK_STRUCTURE_TYPE_DEBUG_REPORT_CALLBACK_CREATE_INFO_EXT, NULL,
                0x1Fu, valid_report_cb, (void *)(uintptr_t)0x1441
            };
            VkDebugReportCallbackEXT cb_ok = VK_NULL_HANDLE;
            CHECK(pCreate(inst, &rci, NULL, &cb_ok) == VK_SUCCESS && cb_ok != VK_NULL_HANDLE,
                  "vkCreateDebugReportCallbackEXT(valid) failed");
            if (cb_ok) {
                g_vk_report_hits = 0;
                pMsg(inst, 1u, VK_DEBUG_REPORT_OBJECT_TYPE_UNKNOWN_EXT, 0, 0, 1, "T1440", "hello");
                CHECK(g_vk_report_hits >= 1, "valid_report_cb hits=%ld expected >= 1", g_vk_report_hits);
                pDestroy(inst, cb_ok, NULL);
            }

            /* (b) LT-C2-07: Non-executable callback must NOT crash on message! */
            if (nx_cb) {
                VkDebugReportCallbackCreateInfoEXT rci_nx = {
                    VK_STRUCTURE_TYPE_DEBUG_REPORT_CALLBACK_CREATE_INFO_EXT, NULL,
                    0x1Fu, (PFN_vkDebugReportCallbackEXT)(void *)nx_cb, NULL
                };
                VkDebugReportCallbackEXT cb_nx = VK_NULL_HANDLE;
                if (pCreate(inst, &rci_nx, NULL, &cb_nx) == VK_SUCCESS && cb_nx) {
                    pMsg(inst, 1u, VK_DEBUG_REPORT_OBJECT_TYPE_UNKNOWN_EXT, 0, 0, 2, "T1440_NX", "nx");
                    pDestroy(inst, cb_nx, NULL);
                }
            }

            /* (c) LT-C3-05 & R1-3: NULL / unwritable *out must fail cleanly without crashing host ICD or vk_lock */
            CHECK(pCreate(inst, &rci, NULL, NULL) != VK_SUCCESS,
                  "vkCreateDebugReportCallbackEXT(NULL out) unexpectedly succeeded");
            if (ro_out) {
                VkResult r_ro = pCreate(inst, &rci, NULL, (VkDebugReportCallbackEXT *)ro_out);
                CHECK(r_ro != VK_SUCCESS, "vkCreateDebugReportCallbackEXT(RO out) unexpectedly succeeded");
            }
        }
    }

    test_vk_imported_win32_handle_requery(inst, pGipa);

    if (ro_out) VirtualFree(ro_out, 0, MEM_RELEASE);
    if (nx_cb) VirtualFree(nx_cb, 0, MEM_RELEASE);
    pDestroyInst(inst, NULL);
    FreeLibrary(vk);
}

int main(int argc, char **argv)
{
    char tmp_dir[MAX_PATH] = "";
    char tmp_pe[MAX_PATH] = "";
    DWORD n = GetTempPathA(sizeof tmp_dir, tmp_dir);
    CHECK(n > 0 && n < sizeof tmp_dir - 32, "GetTempPathA failed");
    snprintf(tmp_pe, sizeof tmp_pe, "%ssib_ldr_vk_1440_%lu.dll", tmp_dir, (unsigned long)GetCurrentProcessId());
    CHECK(write_test_rsrc_pe(tmp_pe), "write_test_rsrc_pe failed");

    test_resolve_delay_loaded_api();
    test_ntdll_ldr_non_laa(tmp_pe);
    test_fifo_loadlibrary(argc > 1 ? argv[1] : NULL);
    test_gpa_lock_race(tmp_pe);
    test_vulkan_debug_and_locks();

    DeleteFileA(tmp_pe);

    if (g_fails) {
        fprintf(stderr, "SIB_LOADER_VK_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("SIB_LOADER_VK_1440 OK\n");
    return 0;
}
