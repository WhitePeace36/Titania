/* Wave 961: Deep Codebase Audit #4 Loader / Sync / RTL P0/P1 regression tests:
 *  1. Re-entrant FreeLibrary / LdrUnloadDll / GetModuleHandleEx inside LdrRegisterDllNotification(UNLOADED)
 *     (no double-free, crash, or UAF resurrection of a dying module).
 *  2. Multi-thread over-subscribed EnterSynchronizationBarrier (> total threads across many phases, no deadlock).
 *  3. Sub-page SectionAlignment (0x200) PE image: protect_sections page-aligns & ORs protections cleanly
 *     without mprotect(EINVAL) or VM metadata overrun past SizeOfImage.
 *  4. Unprobed bad guest pointers in LdrGetDllHandle / LdrGetDllHandleEx / LdrLoadDll /
 *     LdrLockLoaderLock / LdrQueryImageFileExecutionOptions -> STATUS_ACCESS_VIOLATION.
 *  5. RtlUpcaseUnicodeString & RtlDowncaseUnicodeString Length == 0xFFFE wrap rejection.
 *  6. RtlIntegerToUnicodeString & RtlInt64ToUnicodeString odd MaximumLength == Length + 1 (guard page),
 *     NULL Buffer, read-only Buffer, and invalid UNICODE_STRING pointer.
 * Prints WAVE_961 OK. */
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <windows.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

typedef LONG NTSTATUS_;
#define ST_SUCCESS          ((NTSTATUS_)0x00000000L)
#define ST_BUFFER_OVERFLOW  ((NTSTATUS_)0x80000005L)
#define ST_ACCESS_VIOLATION ((NTSTATUS_)0xC0000005L)
#define ST_INVALID_PARAM    ((NTSTATUS_)0xC000000DL)
#define ST_DLL_NOT_FOUND    ((NTSTATUS_)0xC0000135L)

typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } USTR;
typedef struct {
    ULONG Flags;
    const USTR *FullDllName;
    const USTR *BaseDllName;
    void *DllBase;
    ULONG SizeOfImage;
} LDR_DLL_NOTIF_DATA;

typedef NTSTATUS_ (WINAPI *pLdrRegisterDllNotification_t)(ULONG, void *, void *, void **);
typedef NTSTATUS_ (WINAPI *pLdrUnregisterDllNotification_t)(void *);
typedef NTSTATUS_ (WINAPI *pLdrUnloadDll_t)(HMODULE);
typedef NTSTATUS_ (WINAPI *pLdrGetDllHandle_t)(const WCHAR *, ULONG *, const USTR *, HMODULE *);
typedef NTSTATUS_ (WINAPI *pLdrGetDllHandleEx_t)(ULONG, const WCHAR *, ULONG *, const USTR *, HMODULE *);
typedef NTSTATUS_ (WINAPI *pLdrLoadDll_t)(const WCHAR *, ULONG *, const USTR *, HMODULE *);
typedef NTSTATUS_ (WINAPI *pLdrLockLoaderLock_t)(ULONG, ULONG *, ULONG_PTR *);
typedef NTSTATUS_ (WINAPI *pLdrUnlockLoaderLock_t)(ULONG, ULONG_PTR);
typedef NTSTATUS_ (WINAPI *pLdrQueryIFEO_t)(const USTR *, const WCHAR *, ULONG, void *, ULONG, ULONG *);
typedef NTSTATUS_ (WINAPI *pRtlUpcaseUnicodeString_t)(USTR *, const USTR *, BOOLEAN);
typedef NTSTATUS_ (WINAPI *pRtlDowncaseUnicodeString_t)(USTR *, const USTR *, BOOLEAN);
typedef NTSTATUS_ (WINAPI *pRtlIntegerToUnicodeString_t)(ULONG, ULONG, USTR *);
typedef NTSTATUS_ (WINAPI *pRtlInt64ToUnicodeString_t)(ULONGLONG, ULONG, USTR *);

static pLdrUnloadDll_t g_LdrUnloadDll;

/* Synthesize a tiny valid native-arch DLL with DllMain returning TRUE.
 * When subpage != 0, uses SectionAlignment = 0x200 with .text (RX at 0x200) + .data (RW at 0x400)
 * sharing page 0 with headers so protect_sections must page-align and OR protections cleanly. */
static BOOL write_tiny_dll(const char *path, BOOL subpage)
{
    BYTE img[0x2000];
    memset(img, 0, sizeof img);
    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)img;
    dos->e_magic = IMAGE_DOS_SIGNATURE;
    dos->e_lfanew = 0x80;
    IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(img + 0x80);
    nt->Signature = IMAGE_NT_SIGNATURE;
#ifdef _WIN64
    nt->FileHeader.Machine = IMAGE_FILE_MACHINE_AMD64;
    nt->FileHeader.Characteristics = IMAGE_FILE_EXECUTABLE_IMAGE | IMAGE_FILE_LARGE_ADDRESS_AWARE | IMAGE_FILE_DLL;
    nt->OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR64_MAGIC;
    nt->OptionalHeader.ImageBase = 0x180000000ULL;
    static const BYTE code[] = { 0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3 }; /* mov eax, 1; ret */
#else
    nt->FileHeader.Machine = IMAGE_FILE_MACHINE_I386;
    nt->FileHeader.Characteristics = IMAGE_FILE_EXECUTABLE_IMAGE | IMAGE_FILE_32BIT_MACHINE | IMAGE_FILE_DLL;
    nt->OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR32_MAGIC;
    nt->OptionalHeader.ImageBase = 0x10000000UL;
    static const BYTE code[] = { 0xB8, 0x01, 0x00, 0x00, 0x00, 0xC2, 0x0C, 0x00 }; /* mov eax, 1; ret 12 */
#endif
    nt->FileHeader.SizeOfOptionalHeader = sizeof(IMAGE_OPTIONAL_HEADER);
    nt->OptionalHeader.FileAlignment = 0x200;
    nt->OptionalHeader.MajorSubsystemVersion = 6;
    nt->OptionalHeader.Subsystem = IMAGE_SUBSYSTEM_WINDOWS_CUI;
    nt->OptionalHeader.SizeOfHeaders = 0x200;
    nt->OptionalHeader.NumberOfRvaAndSizes = 16;

    IMAGE_SECTION_HEADER *sec = IMAGE_FIRST_SECTION(nt);
    DWORD file_len;
    if (subpage) {
        nt->FileHeader.NumberOfSections = 2;
        nt->OptionalHeader.SectionAlignment = 0x200;
        nt->OptionalHeader.SizeOfImage = 0x1000;
        nt->OptionalHeader.AddressOfEntryPoint = 0x200;
        memcpy(sec[0].Name, ".text", 5);
        sec[0].Misc.VirtualSize = 0x100;
        sec[0].VirtualAddress = 0x200;
        sec[0].SizeOfRawData = 0x200;
        sec[0].PointerToRawData = 0x200;
        sec[0].Characteristics = IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ;
        memcpy(sec[1].Name, ".data", 5);
        sec[1].Misc.VirtualSize = 0x200;
        sec[1].VirtualAddress = 0x400;
        sec[1].SizeOfRawData = 0x200;
        sec[1].PointerToRawData = 0x400;
        sec[1].Characteristics = IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE;
        memcpy(img + 0x200, code, sizeof code);
        *(DWORD *)(img + 0x400) = 0x11223344u;
        file_len = 0x600;
    } else {
        nt->FileHeader.NumberOfSections = 1;
        nt->OptionalHeader.SectionAlignment = 0x1000;
        nt->OptionalHeader.SizeOfImage = 0x2000;
        nt->OptionalHeader.AddressOfEntryPoint = 0x1000;
        memcpy(sec[0].Name, ".text", 5);
        sec[0].Misc.VirtualSize = 0x100;
        sec[0].VirtualAddress = 0x1000;
        sec[0].SizeOfRawData = 0x200;
        sec[0].PointerToRawData = 0x200;
        sec[0].Characteristics = IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ;
        memcpy(img + 0x200, code, sizeof code);
        file_len = 0x400;
    }

    HANDLE f = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f == INVALID_HANDLE_VALUE) return FALSE;
    DWORD wr = 0;
    BOOL ok = WriteFile(f, img, file_len, &wr, NULL) && wr == file_len;
    CloseHandle(f);
    return ok;
}

/* ---- Test 1: Re-entrant FreeLibrary / GetModuleHandleEx during UNLOADED notification ---- */
static int g_unload_cb_count;
static HMODULE g_target_mod;
static BOOL g_gmh_ref_ok, g_gmh_pin_ok, g_gmh_addr_ok;
static DWORD g_gmh_ref_err, g_gmh_pin_err, g_gmh_addr_err;

static void WINAPI reentrant_unload_cb(ULONG reason, const LDR_DLL_NOTIF_DATA *data, void *ctx)
{
    (void)ctx;
    if (reason != 2 /* LDR_DLL_NOTIFICATION_REASON_UNLOADED */) return;
    if (!data || data->DllBase != (void *)g_target_mod) return;
    g_unload_cb_count++;
    /* Re-entrant FreeLibrary & LdrUnloadDll must be harmless no-ops (no double-free, no recursion). */
    FreeLibrary(g_target_mod);
    if (g_LdrUnloadDll) g_LdrUnloadDll(g_target_mod);
    /* GetModuleHandleEx taking a reference or PIN must reject the dying module (no UAF resurrection). */
    HMODULE h = (HMODULE)(ULONG_PTR)0xDEAD;
    SetLastError(0);
    g_gmh_ref_ok = GetModuleHandleExA(0, "w961_unld.dll", &h);
    g_gmh_ref_err = GetLastError();
    CHECK(!g_gmh_ref_ok && h == NULL && g_gmh_ref_err == ERROR_MOD_NOT_FOUND);

    h = (HMODULE)(ULONG_PTR)0xDEAD;
    SetLastError(0);
    g_gmh_pin_ok = GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_PIN, "w961_unld.dll", &h);
    g_gmh_pin_err = GetLastError();
    CHECK(!g_gmh_pin_ok && h == NULL && g_gmh_pin_err == ERROR_MOD_NOT_FOUND);

    h = (HMODULE)(ULONG_PTR)0xDEAD;
    SetLastError(0);
    g_gmh_addr_ok = GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, (LPCSTR)g_target_mod, &h);
    g_gmh_addr_err = GetLastError();
    CHECK(!g_gmh_addr_ok && h == NULL && g_gmh_addr_err == ERROR_MOD_NOT_FOUND);
}

static void test_reentrant_unload_and_subpage(HMODULE ntdll)
{
    pLdrRegisterDllNotification_t pReg = (pLdrRegisterDllNotification_t)(void *)GetProcAddress(ntdll, "LdrRegisterDllNotification");
    pLdrUnregisterDllNotification_t pUnreg = (pLdrUnregisterDllNotification_t)(void *)GetProcAddress(ntdll, "LdrUnregisterDllNotification");
    g_LdrUnloadDll = (pLdrUnloadDll_t)(void *)GetProcAddress(ntdll, "LdrUnloadDll");
    CHECK(pReg && pUnreg && g_LdrUnloadDll);
    if (!pReg || !pUnreg) return;

    char dir[MAX_PATH], p_unld[MAX_PATH], p_subp[MAX_PATH];
    GetModuleFileNameA(NULL, dir, sizeof dir);
    char *sl = strrchr(dir, '\\');
    if (sl) sl[1] = 0;
    snprintf(p_unld, sizeof p_unld, "%sw961_unld.dll", dir);
    snprintf(p_subp, sizeof p_subp, "%sw961_subp.dll", dir);
    CHECK(write_tiny_dll(p_unld, FALSE));
    CHECK(write_tiny_dll(p_subp, TRUE));

    void *cookie = NULL;
    CHECK(pReg(0, (void *)reentrant_unload_cb, NULL, &cookie) == ST_SUCCESS && cookie != NULL);
    HMODULE hm = LoadLibraryA(p_unld);
    CHECK(hm != NULL);
    if (hm) {
        g_target_mod = hm;
        g_unload_cb_count = 0;
        CHECK(FreeLibrary(hm));
        CHECK(g_unload_cb_count == 1);
        CHECK(GetModuleHandleA("w961_unld.dll") == NULL);
        MEMORY_BASIC_INFORMATION mbi;
        CHECK(VirtualQuery(hm, &mbi, sizeof mbi) && mbi.State == MEM_FREE);
    }
    CHECK(pUnreg(cookie) == ST_SUCCESS);

    /* Test 3: Sub-page SectionAlignment (0x200) PE image */
    HMODULE hs = LoadLibraryA(p_subp);
    CHECK(hs != NULL);
    if (hs) {
        MEMORY_BASIC_INFORMATION mbi, mbi_next;
        CHECK(VirtualQuery(hs, &mbi, sizeof mbi));
        CHECK(mbi.Protect == PAGE_EXECUTE_WRITECOPY && mbi.RegionSize == 0x1000);   /* (Win11 26100) */
        CHECK(*(DWORD *)((BYTE *)hs + 0x400) == 0x11223344u);
        /* Verify VM metadata did not overrun past SizeOfImage (0x1000) */
        CHECK(VirtualQuery((BYTE *)hs + 0x1000, &mbi_next, sizeof mbi_next));
        CHECK(mbi_next.AllocationBase != hs);
        CHECK(FreeLibrary(hs));
    }

    DeleteFileA(p_unld);
    DeleteFileA(p_subp);
}

/* ---- Test 2: Over-subscribed EnterSynchronizationBarrier (> total threads, multiple phases) ---- */
typedef struct {
    SYNCHRONIZATION_BARRIER *bar;
    SYNCHRONIZATION_BARRIER *round_bar;
    int rounds;
    DWORD flags;
    volatile LONG *true_count;
} bar_ctx;

static DWORD WINAPI bar_worker(void *arg)
{
    bar_ctx *c = (bar_ctx *)arg;
    for (int i = 0; i < c->rounds; i++) {
        /* All nthreads (> total, multiple of total) hit c->bar simultaneously each round;
         * c->round_bar (size nthreads) prevents a subset of threads from finishing early and
         * stranding a lone thread on a later round. */
        EnterSynchronizationBarrier(c->round_bar, 0);
        if (EnterSynchronizationBarrier(c->bar, c->flags))
            InterlockedIncrement(c->true_count);
    }
    return 0;
}

static void run_oversub_barrier(LONG total, int nthreads, int rounds, LONG spin, DWORD flags)
{
    SYNCHRONIZATION_BARRIER bar, round_bar;
    CHECK(InitializeSynchronizationBarrier(&bar, total, spin));
    CHECK(InitializeSynchronizationBarrier(&round_bar, nthreads, -1));
    volatile LONG true_count = 0;
    bar_ctx ctx = { &bar, &round_bar, rounds, flags, &true_count };
    HANDLE th[16];
    for (int i = 0; i < nthreads; i++) {
        th[i] = CreateThread(NULL, 0, bar_worker, &ctx, 0, NULL);
        CHECK(th[i] != NULL);
    }
    for (int i = 0; i < nthreads; i++) {
        if (th[i]) {
            DWORD w = WaitForSingleObject(th[i], 10000);
            CHECK(w == WAIT_OBJECT_0);
            CloseHandle(th[i]);
        }
    }
    CHECK(true_count == (LONG)((nthreads * rounds) / total));
    CHECK(DeleteSynchronizationBarrier(&bar));
    CHECK(DeleteSynchronizationBarrier(&round_bar));
}

static void test_oversubscribed_barrier(void)
{
    /* total=2 with 6 threads x 40 iters = 120 phases (BLOCK_ONLY -> heavy futex contention) */
    run_oversub_barrier(2, 6, 40, 0, SYNCHRONIZATION_BARRIER_FLAGS_BLOCK_ONLY);
    /* total=3 with 9 threads x 30 iters = 90 phases (default spin + futex) */
    run_oversub_barrier(3, 9, 30, -1, 0);
    /* total=2 with 4 threads x 50 iters = 100 phases (SPIN_ONLY) */
    run_oversub_barrier(2, 4, 50, 0, SYNCHRONIZATION_BARRIER_FLAGS_SPIN_ONLY);
}

/* ---- Test 4, 5, 6: Ldr* bad pointer probes, RtlUpcase wrap, RtlIntegerToUnicodeString ---- */
static void test_ldr_and_rtl_hardening(HMODULE ntdll)
{
    pLdrGetDllHandle_t pGetDll = (pLdrGetDllHandle_t)(void *)GetProcAddress(ntdll, "LdrGetDllHandle");
    pLdrGetDllHandleEx_t pGetDllEx = (pLdrGetDllHandleEx_t)(void *)GetProcAddress(ntdll, "LdrGetDllHandleEx");
    pLdrLoadDll_t pLoadDll = (pLdrLoadDll_t)(void *)GetProcAddress(ntdll, "LdrLoadDll");
    pLdrLockLoaderLock_t pLock = (pLdrLockLoaderLock_t)(void *)GetProcAddress(ntdll, "LdrLockLoaderLock");
    pLdrUnlockLoaderLock_t pUnlock = (pLdrUnlockLoaderLock_t)(void *)GetProcAddress(ntdll, "LdrUnlockLoaderLock");
    pLdrQueryIFEO_t pIFEO = (pLdrQueryIFEO_t)(void *)GetProcAddress(ntdll, "LdrQueryImageFileExecutionOptions");
    pRtlUpcaseUnicodeString_t pUp = (pRtlUpcaseUnicodeString_t)(void *)GetProcAddress(ntdll, "RtlUpcaseUnicodeString");
    pRtlDowncaseUnicodeString_t pDown = (pRtlDowncaseUnicodeString_t)(void *)GetProcAddress(ntdll, "RtlDowncaseUnicodeString");
    pRtlIntegerToUnicodeString_t pI2U = (pRtlIntegerToUnicodeString_t)(void *)GetProcAddress(ntdll, "RtlIntegerToUnicodeString");
    pRtlInt64ToUnicodeString_t pI642U = (pRtlInt64ToUnicodeString_t)(void *)GetProcAddress(ntdll, "RtlInt64ToUnicodeString");
    CHECK(pGetDll && pGetDllEx && pLoadDll && pLock && pUnlock && pIFEO && pUp && pDown && pI2U && pI642U);
    if (!pGetDll || !pGetDllEx || !pLoadDll || !pLock || !pUnlock || !pIFEO || !pUp || !pDown || !pI2U || !pI642U) return;

    BYTE *two_pages = (BYTE *)VirtualAlloc(NULL, 0x2000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(two_pages != NULL);
    DWORD oldp = 0;
    CHECK(VirtualProtect(two_pages + 0x1000, 0x1000, PAGE_NOACCESS, &oldp));
    BYTE *ro_page = (BYTE *)VirtualAlloc(NULL, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(ro_page != NULL);

    void *bad = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    CHECK(bad != NULL);
    if (!bad) { VirtualFree(ro_page, 0, MEM_RELEASE); VirtualFree(two_pages, 0, MEM_RELEASE); return; }
    WCHAR k32w[] = L"kernel32.dll";
    USTR good_name = { (USHORT)(sizeof(k32w) - 2), (USHORT)sizeof(k32w), k32w };
    USTR bad_buf_name = { 8, 8, (WCHAR *)bad };
    HMODULE h = NULL;

    /* LdrGetDllHandle bad pointers */
    CHECK(pGetDll(NULL, NULL, (const USTR *)bad, &h) == ST_ACCESS_VIOLATION);
    CHECK(pGetDll(NULL, NULL, &bad_buf_name, &h) == ST_ACCESS_VIOLATION);
    CHECK(pGetDll(NULL, NULL, &good_name, (HMODULE *)bad) == ST_ACCESS_VIOLATION);
    CHECK(pGetDll(NULL, NULL, &good_name, (HMODULE *)ro_page) == ST_ACCESS_VIOLATION);
    CHECK(pGetDll(NULL, NULL, &good_name, &h) == ST_SUCCESS && h == GetModuleHandleW(L"kernel32.dll"));

    /* LdrGetDllHandleEx bad pointers */
    CHECK(pGetDllEx(1, NULL, NULL, (const USTR *)bad, &h) == ST_ACCESS_VIOLATION);
    CHECK(pGetDllEx(1, NULL, NULL, &bad_buf_name, &h) == ST_ACCESS_VIOLATION);
    CHECK(pGetDllEx(1, NULL, NULL, &good_name, (HMODULE *)bad) == ST_ACCESS_VIOLATION);
    CHECK(pGetDllEx(1, NULL, NULL, &good_name, (HMODULE *)ro_page) == ST_ACCESS_VIOLATION);

    /* LdrLoadDll bad pointers */
    CHECK(pLoadDll(NULL, (ULONG *)bad, &good_name, &h) == ST_ACCESS_VIOLATION);
    CHECK(pLoadDll(NULL, NULL, (const USTR *)bad, &h) == ST_ACCESS_VIOLATION);
    CHECK(pLoadDll(NULL, NULL, &bad_buf_name, &h) == ST_ACCESS_VIOLATION);
    CHECK(pLoadDll(NULL, NULL, &good_name, (HMODULE *)bad) == ST_ACCESS_VIOLATION);
    CHECK(pLoadDll(NULL, NULL, &good_name, (HMODULE *)ro_page) == ST_ACCESS_VIOLATION);

    /* LdrLockLoaderLock bad pointers (must not crash or leave loader lock held) */
    ULONG disp = 0;
    ULONG_PTR cookie = 0;
    CHECK(pLock(0, (ULONG *)bad, &cookie) == ST_ACCESS_VIOLATION);
    CHECK(pLock(0, (ULONG *)ro_page, &cookie) == ST_ACCESS_VIOLATION);
    CHECK(pLock(0, &disp, (ULONG_PTR *)bad) == ST_ACCESS_VIOLATION);
    CHECK(pLock(0, &disp, (ULONG_PTR *)ro_page) == ST_ACCESS_VIOLATION);
    CHECK(pLock(2, &disp, &cookie) == ST_SUCCESS && disp == 1 && cookie != 0);
    CHECK(pUnlock(0, cookie) == ST_SUCCESS);

    /* LdrQueryImageFileExecutionOptions bad data pointers (REG_DWORD & REG_SZ) */
    HKEY hk = NULL;
    const WCHAR *sub = L"Software\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\wave961_ifeo.exe";
    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, sub, 0, NULL, 0, KEY_SET_VALUE, NULL, &hk, NULL) == ERROR_SUCCESS) {
        DWORD dv = 0x42;
        WCHAR sv[] = L"dbg.exe";
        CHECK(RegSetValueExW(hk, L"GlobalFlag", 0, REG_DWORD, (const BYTE *)&dv, sizeof dv) == ERROR_SUCCESS);
        CHECK(RegSetValueExW(hk, L"Debugger", 0, REG_SZ, (const BYTE *)sv, sizeof sv) == ERROR_SUCCESS);
        RegCloseKey(hk);

        WCHAR imgw[] = L"C:\\wave961_ifeo.exe";
        USTR imgu = { (USHORT)(sizeof(imgw) - 2), (USHORT)sizeof(imgw), imgw };
        ULONG got = 0;
        CHECK(pIFEO(&imgu, L"GlobalFlag", REG_DWORD, bad, sizeof(DWORD), &got) == ST_ACCESS_VIOLATION);
        CHECK(pIFEO(&imgu, L"GlobalFlag", REG_DWORD, ro_page, sizeof(DWORD), &got) == ST_ACCESS_VIOLATION);
        CHECK(pIFEO(&imgu, L"GlobalFlag", REG_DWORD, NULL, sizeof(DWORD), &got) == ST_ACCESS_VIOLATION);
        CHECK(pIFEO(&imgu, L"Debugger", REG_SZ, bad, 64, &got) == ST_ACCESS_VIOLATION);
        CHECK(pIFEO(&imgu, L"Debugger", REG_SZ, ro_page, 64, &got) == ST_ACCESS_VIOLATION);
        CHECK(pIFEO(&imgu, L"Debugger", REG_SZ, NULL, 64, &got) == ST_ACCESS_VIOLATION);
        DWORD out_dw = 0;
        CHECK(pIFEO(&imgu, L"GlobalFlag", REG_DWORD, &out_dw, sizeof out_dw, &got) == ST_SUCCESS && out_dw == 0x42 && got == 4);
        RegDeleteKeyW(HKEY_LOCAL_MACHINE, sub);
    } else {
        CHECK(0);
    }

    /* RtlUpcaseUnicodeString / RtlDowncaseUnicodeString Length == 0xFFFE / 0xFFFF wrap rejection */
    {
        WCHAR dummy[4] = L"abc";
        USTR src = { 0xFFFE, 0xFFFE, dummy };
        USTR dst = { 0x1234, 0x5678, (WCHAR *)(ULONG_PTR)0x1 };
        CHECK(pUp(&dst, &src, TRUE) == ST_BUFFER_OVERFLOW);
        CHECK(dst.MaximumLength == 0x5678);
        src.Length = 0xFFFF;
        CHECK(pUp(&dst, &src, TRUE) == ST_BUFFER_OVERFLOW);
        src.Length = 0xFFFE;
        CHECK(pDown(&dst, &src, TRUE) == ST_BUFFER_OVERFLOW);
        /* src->Buffer == NULL with alloc == TRUE must fail before allocating or clobbering dst */
        USTR null_src = { 8, 8, NULL };
        dst.Buffer = (WCHAR *)(ULONG_PTR)0x2; dst.Length = 0x1111; dst.MaximumLength = 0x2222;
        CHECK(pUp(&dst, &null_src, TRUE) == ST_ACCESS_VIOLATION);
        CHECK(dst.Buffer == (WCHAR *)(ULONG_PTR)0x2 && dst.MaximumLength == 0x2222);
        CHECK(pDown(&dst, &null_src, TRUE) == ST_ACCESS_VIOLATION);
        CHECK(dst.Buffer == (WCHAR *)(ULONG_PTR)0x2 && dst.MaximumLength == 0x2222);
    }

    /* RtlIntegerToUnicodeString / RtlInt64ToUnicodeString: odd MaximumLength == Length + 1 against guard page, NULL Buffer, bad s */
    {
        /* "1234" -> Length = 8 bytes, needs 10 bytes with NUL. Put 9 writable bytes right before PAGE_NOACCESS! */
        WCHAR *edge9 = (WCHAR *)(two_pages + 0x1000 - 9);
        USTR u = { 0, 9, edge9 };
        CHECK(pI2U(1234, 10, &u) == ST_BUFFER_OVERFLOW && u.Length == 0);   /* Length unchanged (Win11 26100) */
        CHECK(pI642U(1234ULL, 10, &u) == ST_BUFFER_OVERFLOW && u.Length == 0);

        /* Exact 10 bytes right before PAGE_NOACCESS succeeds! */
        WCHAR *edge10 = (WCHAR *)(two_pages + 0x1000 - 10);
        u.Buffer = edge10; u.MaximumLength = 10; u.Length = 0;
        CHECK(pI2U(1234, 10, &u) == ST_SUCCESS && u.Length == 8 && !wcscmp(edge10, L"1234"));

        /* NULL buffer & read-only buffer & bad UNICODE_STRING pointer */
        USTR unull = { 0, 32, NULL };
        CHECK(pI2U(1234, 10, &unull) == ST_ACCESS_VIOLATION);
        CHECK(pI642U(1234ULL, 10, &unull) == ST_ACCESS_VIOLATION);
        USTR uro = { 0, 32, (WCHAR *)ro_page };
        CHECK(pI2U(1234, 10, &uro) == ST_ACCESS_VIOLATION);
        CHECK(pI2U(1234, 10, (USTR *)bad) == ST_ACCESS_VIOLATION);
        CHECK(pI2U(1234, 10, (USTR *)ro_page) == ST_ACCESS_VIOLATION);
    }

    VirtualFree(bad, 0, MEM_RELEASE);
    VirtualFree(ro_page, 0, MEM_RELEASE);
    VirtualFree(two_pages, 0, MEM_RELEASE);
}

int main(void)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    CHECK(ntdll != NULL);
    if (ntdll) {
        test_reentrant_unload_and_subpage(ntdll);
        test_oversubscribed_barrier();
        test_ldr_and_rtl_hardening(ntdll);
    }
    if (!fails) printf("WAVE_961 OK\n");
    return fails != 0;
}
