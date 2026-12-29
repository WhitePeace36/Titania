/* Regression test for H39-PAR-12, H39-I386-10, H38-CRT-09, H38-SEC-12 (dual-arch). */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <wchar.h>
#include <errno.h>
#include <locale.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } } while (0)

typedef LONG NTSTATUS_;
#define ST_OK                ((NTSTATUS_)0x00000000)
#define ST_INVALID_PARAMETER ((NTSTATUS_)0xC000000D)

/* ==================================================================
 * 1. H39-PAR-12: RtlIsThreadWithinLoaderCallout
 * ================================================================== */
typedef BYTE (WINAPI *pfn_RtlIsThreadWithinLoaderCallout)(void);
typedef NTSTATUS_ (WINAPI *pfn_LdrLockLoaderLock)(ULONG, ULONG *, ULONG_PTR *);
typedef NTSTATUS_ (WINAPI *pfn_LdrUnlockLoaderLock)(ULONG, ULONG_PTR);
typedef void (WINAPI *pfn_LdrDllNotifCb)(ULONG, const void *, void *);
typedef NTSTATUS_ (WINAPI *pfn_LdrRegisterDllNotification)(ULONG, pfn_LdrDllNotifCb, void *, void **);
typedef NTSTATUS_ (WINAPI *pfn_LdrUnregisterDllNotification)(void *);

static pfn_RtlIsThreadWithinLoaderCallout g_pIsWithinCallout;
static volatile LONG g_tls_pa_seen, g_tls_pa_val = -1;
static volatile LONG g_tls_ta_seen, g_tls_ta_val = -1;
static volatile LONG g_tls_td_seen, g_tls_td_val = -1;
static volatile LONG g_tls_throw_next;

static void WINAPI test_tls_callback(PVOID dll, DWORD reason, PVOID reserved)
{
    (void)dll; (void)reserved;
    if (!g_pIsWithinCallout) {
        HMODULE nt = GetModuleHandleA("ntdll.dll");
        if (nt) g_pIsWithinCallout = (pfn_RtlIsThreadWithinLoaderCallout)(void *)GetProcAddress(nt, "RtlIsThreadWithinLoaderCallout");
    }
    int v = g_pIsWithinCallout ? (int)g_pIsWithinCallout() : -1;
    if (reason == DLL_PROCESS_ATTACH) {
        g_tls_pa_val = v;
        InterlockedIncrement(&g_tls_pa_seen);
    } else if (reason == DLL_THREAD_ATTACH) {
        g_tls_ta_val = v;
        InterlockedIncrement(&g_tls_ta_seen);
        if (InterlockedExchange(&g_tls_throw_next, 0) == 1)
            RaiseException(0xE0001440u, 0, 0, NULL);
    } else if (reason == DLL_THREAD_DETACH) {
        g_tls_td_val = v;
        InterlockedIncrement(&g_tls_td_seen);
    }
}

#ifdef __GNUC__
__attribute__((section(".CRT$XLB"), used))
static PIMAGE_TLS_CALLBACK p_test_tls_cb = test_tls_callback;
#endif

static volatile LONG g_notif_hits, g_notif_val = -1;
static volatile LONG g_notif_unload_hits, g_notif_unload_val = -1;
static void WINAPI test_dll_notif(ULONG reason, const void *data, void *ctx)
{
    (void)data; (void)ctx;
    if (!g_pIsWithinCallout) return;
    if (reason == 1) {
        g_notif_val = (int)g_pIsWithinCallout();
        InterlockedIncrement(&g_notif_hits);
    } else if (reason == 2) {
        g_notif_unload_val = (int)g_pIsWithinCallout();
        InterlockedIncrement(&g_notif_unload_hits);
    }
}

static volatile LONG g_dm_pa_seen, g_dm_pa_val = -1;
static volatile LONG g_dm_pd_seen, g_dm_pd_val = -1;
static volatile LONG g_dm_throw_on_attach;
static BOOL WINAPI test_dllmain_hook(HMODULE h, DWORD reason, LPVOID res)
{
    (void)h; (void)res;
    int v = g_pIsWithinCallout ? (int)g_pIsWithinCallout() : -1;
    if (reason == DLL_PROCESS_ATTACH) {
        g_dm_pa_val = v;
        InterlockedIncrement(&g_dm_pa_seen);
        if (g_dm_throw_on_attach)
            RaiseException(0xE0001441u, 0, 0, NULL);
    } else if (reason == DLL_PROCESS_DETACH) {
        g_dm_pd_val = v;
        InterlockedIncrement(&g_dm_pd_seen);
    }
    return TRUE;
}

static int write_tiny_dll(const char *path)
{
    unsigned char img[0x400];
    memset(img, 0, sizeof img);
    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)img;
    dos->e_magic = IMAGE_DOS_SIGNATURE;
    dos->e_lfanew = 0x40;
    IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(img + 0x40);
    nt->Signature = IMAGE_NT_SIGNATURE;
#if defined(__x86_64__)
    nt->FileHeader.Machine = IMAGE_FILE_MACHINE_AMD64;
    nt->FileHeader.Characteristics = IMAGE_FILE_EXECUTABLE_IMAGE | IMAGE_FILE_DLL | IMAGE_FILE_LARGE_ADDRESS_AWARE;
    nt->OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR64_MAGIC;
    nt->OptionalHeader.ImageBase = 0x180000000ULL;
#else
    nt->FileHeader.Machine = IMAGE_FILE_MACHINE_I386;
    nt->FileHeader.Characteristics = IMAGE_FILE_EXECUTABLE_IMAGE | IMAGE_FILE_DLL | IMAGE_FILE_32BIT_MACHINE;
    nt->OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR32_MAGIC;
    nt->OptionalHeader.ImageBase = 0x10000000u;
#endif
    nt->FileHeader.NumberOfSections = 1;
    nt->FileHeader.SizeOfOptionalHeader = sizeof(IMAGE_OPTIONAL_HEADER);
    nt->OptionalHeader.AddressOfEntryPoint = 0x1000;
    nt->OptionalHeader.SectionAlignment = 0x1000;
    nt->OptionalHeader.FileAlignment = 0x200;
    nt->OptionalHeader.MajorOperatingSystemVersion = 6;
    nt->OptionalHeader.MajorSubsystemVersion = 6;
    nt->OptionalHeader.SizeOfImage = 0x2000;
    nt->OptionalHeader.SizeOfHeaders = 0x200;
    nt->OptionalHeader.Subsystem = IMAGE_SUBSYSTEM_WINDOWS_CUI;
    nt->OptionalHeader.DllCharacteristics = IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE | IMAGE_DLLCHARACTERISTICS_NX_COMPAT;
    nt->OptionalHeader.NumberOfRvaAndSizes = IMAGE_NUMBEROF_DIRECTORY_ENTRIES;

    IMAGE_SECTION_HEADER *sec = IMAGE_FIRST_SECTION(nt);
    memcpy(sec->Name, ".text\0\0", 8);
    sec->Misc.VirtualSize = 0x100;
    sec->VirtualAddress = 0x1000;
    sec->SizeOfRawData = 0x200;
    sec->PointerToRawData = 0x200;
    sec->Characteristics = IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ;

    unsigned char *code = img + 0x200;
    uintptr_t target = (uintptr_t)(void *)test_dllmain_hook;
#if defined(__x86_64__)
    code[0] = 0x48; code[1] = 0xB8;
    memcpy(code + 2, &target, 8);
    code[10] = 0xFF; code[11] = 0xE0;
#else
    code[0] = 0xB8;
    memcpy(code + 1, &target, 4);
    code[5] = 0xFF; code[6] = 0xE0;
#endif

    HANDLE f = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f == INVALID_HANDLE_VALUE) return 0;
    DWORD written = 0;
    BOOL ok = WriteFile(f, img, sizeof img, &written, NULL) && written == sizeof img;
    CloseHandle(f);
    return ok ? 1 : 0;
}

static DWORD WINAPI worker_callout_check(void *arg)
{
    int *out_val = (int *)arg;
    *out_val = g_pIsWithinCallout ? (int)g_pIsWithinCallout() : -1;
    return 0;
}

static void test_h39_par_12(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    g_pIsWithinCallout = (pfn_RtlIsThreadWithinLoaderCallout)(void *)GetProcAddress(nt, "RtlIsThreadWithinLoaderCallout");
    pfn_LdrLockLoaderLock pLock = (pfn_LdrLockLoaderLock)(void *)GetProcAddress(nt, "LdrLockLoaderLock");
    pfn_LdrUnlockLoaderLock pUnlock = (pfn_LdrUnlockLoaderLock)(void *)GetProcAddress(nt, "LdrUnlockLoaderLock");
    pfn_LdrRegisterDllNotification pRegNotif = (pfn_LdrRegisterDllNotification)(void *)GetProcAddress(nt, "LdrRegisterDllNotification");
    pfn_LdrUnregisterDllNotification pUnregNotif = (pfn_LdrUnregisterDllNotification)(void *)GetProcAddress(nt, "LdrUnregisterDllNotification");
    CHECK(g_pIsWithinCallout && pLock && pUnlock && pRegNotif && pUnregNotif, "H39-PAR-12 exports");
    if (!g_pIsWithinCallout || !pLock || !pUnlock) return;

    /* Outside any loader callout: must return exact 0 */
    CHECK(g_pIsWithinCallout() == 0, "outside callout must be 0, got %u", (unsigned)g_pIsWithinCallout());

    /* Holding LdrLockLoaderLock directly outside a callout MUST still return 0 (core bug!) */
    ULONG disp = 0;
    ULONG_PTR cookie = 0;
    CHECK(pLock(0, &disp, &cookie) == 0 && disp == 1, "LdrLockLoaderLock failed");
    BYTE during_lock = g_pIsWithinCallout();
    CHECK(during_lock == 0, "H39-PAR-12: holding LdrLockLoaderLock outside callout returned %u (expected 0)", (unsigned)during_lock);
    CHECK(pUnlock(0, cookie) == 0, "LdrUnlockLoaderLock failed");
    CHECK(g_pIsWithinCallout() == 0, "after LdrUnlockLoaderLock must be 0");

    /* TLS callback during DLL_PROCESS_ATTACH must have seen 1 */
    CHECK(g_tls_pa_seen == 1 && g_tls_pa_val == 1, "TLS PROCESS_ATTACH callout: seen=%ld val=%ld", g_tls_pa_seen, g_tls_pa_val);

    /* Worker thread: TLS THREAD_ATTACH raises an exception; after SEH unwind into worker body, must be 0! */
    g_tls_ta_seen = 0; g_tls_ta_val = -1;
    g_tls_td_seen = 0; g_tls_td_val = -1;
    g_tls_throw_next = 1;
    int worker_val = -1;
    HANDLE th = CreateThread(NULL, 0, worker_callout_check, &worker_val, 0, NULL);
    CHECK(th != NULL, "CreateThread failed");
    if (th) {
        CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "worker join");
        CloseHandle(th);
    }
    CHECK(g_tls_ta_seen == 1 && g_tls_ta_val == 1, "TLS THREAD_ATTACH callout: seen=%ld val=%ld", g_tls_ta_seen, g_tls_ta_val);
    CHECK(worker_val == 0, "after TLS THREAD_ATTACH exception unwind, worker body must see 0, got %d", worker_val);
    CHECK(g_tls_td_seen == 1 && g_tls_td_val == 1, "TLS THREAD_DETACH callout: seen=%ld val=%ld", g_tls_td_seen, g_tls_td_val);

    /* LdrRegisterDllNotification + real DllMain (normal attach/detach + throwing attach) */
    void *ncookie = NULL;
    if (pRegNotif && pUnregNotif) {
        CHECK(pRegNotif(0, test_dll_notif, NULL, &ncookie) == 0, "LdrRegisterDllNotification");
    }
    char tmpdir[MAX_PATH], dll1[MAX_PATH + 64], dll2[MAX_PATH + 64];
    DWORD tlen = GetTempPathA(sizeof tmpdir, tmpdir);
    CHECK(tlen > 0 && tlen < sizeof tmpdir, "GetTempPathA");
    snprintf(dll1, sizeof dll1, "%sh39_par12_ok_%lu.dll", tmpdir, (unsigned long)GetCurrentProcessId());
    snprintf(dll2, sizeof dll2, "%sh39_par12_exc_%lu.dll", tmpdir, (unsigned long)GetCurrentProcessId());
    CHECK(write_tiny_dll(dll1), "write_tiny_dll ok");
    CHECK(write_tiny_dll(dll2), "write_tiny_dll exc");

    g_notif_hits = 0; g_notif_val = -1;
    g_notif_unload_hits = 0; g_notif_unload_val = -1;
    g_dm_pa_seen = 0; g_dm_pa_val = -1;
    g_dm_pd_seen = 0; g_dm_pd_val = -1;
    g_dm_throw_on_attach = 0;
    HMODULE h1 = LoadLibraryA(dll1);
    CHECK(h1 != NULL, "LoadLibraryA(dll1) failed err=%lu", GetLastError());
    CHECK(g_notif_hits >= 1 && g_notif_val == 1, "DLL notification LOADED callout: hits=%ld val=%ld", g_notif_hits, g_notif_val);
    CHECK(g_dm_pa_seen == 1 && g_dm_pa_val == 1, "DllMain PROCESS_ATTACH callout: seen=%ld val=%ld", g_dm_pa_seen, g_dm_pa_val);
    CHECK(g_pIsWithinCallout() == 0, "after LoadLibraryA must be 0");
    if (h1) {
        CHECK(FreeLibrary(h1), "FreeLibrary(dll1)");
        CHECK(g_dm_pd_seen == 1 && g_dm_pd_val == 1, "DllMain PROCESS_DETACH callout: seen=%ld val=%ld", g_dm_pd_seen, g_dm_pd_val);
        CHECK(g_notif_unload_hits >= 1 && g_notif_unload_val == 1, "DLL notification UNLOADED callout: hits=%ld val=%ld", g_notif_unload_hits, g_notif_unload_val);
        CHECK(g_pIsWithinCallout() == 0, "after FreeLibrary must be 0");
    }

    /* DllMain raising exception on PROCESS_ATTACH must unwind cleanly back to 0 */
    g_dm_pa_seen = 0; g_dm_pa_val = -1;
    g_dm_throw_on_attach = 1;
    HMODULE h2 = LoadLibraryA(dll2);
    CHECK(h2 == NULL, "throwing DllMain LoadLibraryA should fail");
    CHECK(g_dm_pa_seen == 1 && g_dm_pa_val == 1, "throwing DllMain saw callout=1: seen=%ld val=%ld", g_dm_pa_seen, g_dm_pa_val);
    CHECK(g_pIsWithinCallout() == 0, "after throwing DllMain unwind must be 0, got %u", (unsigned)g_pIsWithinCallout());

    if (ncookie && pUnregNotif) pUnregNotif(ncookie);
    DeleteFileA(dll1);
    DeleteFileA(dll2);
}

/* ==================================================================
 * 2. H39-I386-10: i386 _setjmp3 TryLevel & UnwindData[0..5]
 * ================================================================== */
#if defined(__i386__)
struct jb32 {
    DWORD Ebp, Ebx, Edi, Esi, Esp, Eip, Registration, TryLevel, Cookie, UnwindFunc, UnwindData[6];
};
struct seh3_scope_entry { int prev; void *filter; void *handler; };
struct seh3_frame { void *next; void *handler; const struct seh3_scope_entry *scopetable; int trylevel; DWORD ebp; };

static volatile int g_seh3_outer_fin, g_seh3_inner_fin;
static void __cdecl seh3_outer_finally(void) { g_seh3_outer_fin++; }
static void __cdecl seh3_inner_finally(void) { g_seh3_inner_fin++; }

static inline void *get_fs0(void) { void *p; __asm__ volatile("movl %%fs:0, %0" : "=r"(p)); return p; }
static inline void set_fs0(void *p) { __asm__ volatile("movl %0, %%fs:0" : : "r"(p) : "memory"); }

static void test_h39_i386_10(void)
{
    HMODULE ms = LoadLibraryA("msvcrt.dll");
    CHECK(ms != NULL, "LoadLibrary msvcrt");
    if (!ms) return;
    typedef int (__cdecl *pfn_setjmp3)(void *, int, ...);
    typedef void (__cdecl *pfn_longjmp)(void *, int);
    pfn_setjmp3 pSetjmp3 = (pfn_setjmp3)(void *)GetProcAddress(ms, "_setjmp3");
    pfn_longjmp pLongjmp = (pfn_longjmp)(void *)GetProcAddress(ms, "longjmp");
    void *pEh3 = (void *)GetProcAddress(ms, "_except_handler3");
    void *pSehUw = (void *)GetProcAddress(ms, "_seh_longjmp_unwind");
    CHECK(pSetjmp3 && pLongjmp && pEh3 && pSehUw, "H39-I386-10 exports");
    if (!pSetjmp3 || !pLongjmp || !pEh3 || !pSehUw) return;

    struct { struct jb32 jb; DWORD guard; } box;
    struct seh3_scope_entry tbl[2] = {
        { -1, NULL, (void *)seh3_outer_finally },
        {  0, NULL, (void *)seh3_inner_finally },
    };
    void *old_fs0 = get_fs0();
    struct seh3_frame f = { old_fs0, pEh3, tbl, 42, 0 };
    set_fs0(&f);

    /* count == 0: TryLevel read from f.trylevel (42), UnwindFunc=0, UnwindData[0..5]=0 */
    memset(&box, 0xCC, sizeof box); box.guard = 0xDEADBEEFu;
    CHECK(pSetjmp3(&box.jb, 0) == 0, "setjmp3(0) ret");
    CHECK(box.jb.Cookie == 0x56433230u && box.jb.Registration == (DWORD)(uintptr_t)&f, "setjmp3(0) reg/cookie");
    CHECK(box.jb.TryLevel == 42u && box.jb.UnwindFunc == 0u, "setjmp3(0) TryLevel=%u UnwindFunc=%#x", box.jb.TryLevel, box.jb.UnwindFunc);
    for (int i = 0; i < 6; i++) CHECK(box.jb.UnwindData[i] == 0u, "setjmp3(0) UnwindData[%d]=%#x", i, box.jb.UnwindData[i]);
    CHECK(box.guard == 0xDEADBEEFu, "setjmp3(0) guard");

    /* count == 1 (SEH3 _setjmp3(buf, 1, _seh_longjmp_unwind)): TryLevel MUST come from f.trylevel (42), NOT -1! */
    memset(&box, 0xCC, sizeof box); box.guard = 0xDEADBEEFu;
    CHECK(pSetjmp3(&box.jb, 1, (DWORD)0x11223344u) == 0, "setjmp3(1) ret");
    CHECK(box.jb.TryLevel == 42u && box.jb.UnwindFunc == 0x11223344u, "setjmp3(1) TryLevel=%u UnwindFunc=%#x", box.jb.TryLevel, box.jb.UnwindFunc);
    for (int i = 0; i < 6; i++) CHECK(box.jb.UnwindData[i] == 0u, "setjmp3(1) UnwindData[%d]=%#x", i, box.jb.UnwindData[i]);

    /* count == 2: explicit TryLevel */
    memset(&box, 0xCC, sizeof box); box.guard = 0xDEADBEEFu;
    CHECK(pSetjmp3(&box.jb, 2, (DWORD)0x11223344u, (DWORD)7u) == 0, "setjmp3(2) ret");
    CHECK(box.jb.UnwindFunc == 0x11223344u && box.jb.TryLevel == 7u, "setjmp3(2) TryLevel=%u", box.jb.TryLevel);
    for (int i = 0; i < 6; i++) CHECK(box.jb.UnwindData[i] == 0u, "setjmp3(2) UnwindData[%d]=%#x", i, box.jb.UnwindData[i]);

    /* count == 3: UnwindData[0] copied, [1..5] zeroed */
    memset(&box, 0xCC, sizeof box); box.guard = 0xDEADBEEFu;
    CHECK(pSetjmp3(&box.jb, 3, (DWORD)0x11223344u, (DWORD)7u, (DWORD)0xA0u) == 0, "setjmp3(3) ret");
    CHECK(box.jb.UnwindData[0] == 0xA0u, "setjmp3(3) UnwindData[0]=%#x", box.jb.UnwindData[0]);
    for (int i = 1; i < 6; i++) CHECK(box.jb.UnwindData[i] == 0u, "setjmp3(3) UnwindData[%d]=%#x", i, box.jb.UnwindData[i]);

    /* count == 8: all 6 UnwindData[0..5] copied */
    memset(&box, 0xCC, sizeof box); box.guard = 0xDEADBEEFu;
    CHECK(pSetjmp3(&box.jb, 8, (DWORD)0x11223344u, (DWORD)9u,
                   (DWORD)0xD0u, (DWORD)0xD1u, (DWORD)0xD2u, (DWORD)0xD3u, (DWORD)0xD4u, (DWORD)0xD5u) == 0, "setjmp3(8) ret");
    CHECK(box.jb.UnwindFunc == 0x11223344u && box.jb.TryLevel == 9u, "setjmp3(8) hdr");
    for (int i = 0; i < 6; i++) CHECK(box.jb.UnwindData[i] == (DWORD)(0xD0u + i), "setjmp3(8) UnwindData[%d]=%#x", i, box.jb.UnwindData[i]);
    CHECK(box.guard == 0xDEADBEEFu, "setjmp3(8) guard");

    /* count == 12 (clamped to 6 UnwindData DWORDs, no overrun into guard) */
    memset(&box, 0xCC, sizeof box); box.guard = 0xDEADBEEFu;
    CHECK(pSetjmp3(&box.jb, 12, (DWORD)0x55667788u, (DWORD)3u,
                   (DWORD)1u, (DWORD)2u, (DWORD)3u, (DWORD)4u, (DWORD)5u, (DWORD)6u, (DWORD)7u, (DWORD)8u) == 0, "setjmp3(12) ret");
    for (int i = 0; i < 6; i++) CHECK(box.jb.UnwindData[i] == (DWORD)(i + 1), "setjmp3(12) UnwindData[%d]=%#x", i, box.jb.UnwindData[i]);
    CHECK(box.guard == 0xDEADBEEFu, "setjmp3(12) guard clobbered=%#x", box.guard);

    /* count < 0: safe, TryLevel from f.trylevel */
    memset(&box, 0xCC, sizeof box); box.guard = 0xDEADBEEFu;
    CHECK(pSetjmp3(&box.jb, -5) == 0, "setjmp3(-5) ret");
    CHECK(box.jb.TryLevel == 42u && box.jb.UnwindFunc == 0u, "setjmp3(-5) TryLevel=%u", box.jb.TryLevel);

    /* %fs:0 == -1: TryLevel = -1, UnwindFunc = 0, no fault */
    set_fs0((void *)(uintptr_t)0xFFFFFFFFu);
    memset(&box, 0xCC, sizeof box); box.guard = 0xDEADBEEFu;
    CHECK(pSetjmp3(&box.jb, 1, (DWORD)0x11223344u) == 0, "setjmp3(fs0=-1) ret");
    set_fs0(&f);
    CHECK(box.jb.Registration == 0xFFFFFFFFu && box.jb.TryLevel == 0xFFFFFFFFu && box.jb.UnwindFunc == 0u,
          "setjmp3(fs0=-1) reg=%#x try=%#x uw=%#x", box.jb.Registration, box.jb.TryLevel, box.jb.UnwindFunc);
    for (int i = 0; i < 6; i++) CHECK(box.jb.UnwindData[i] == 0u, "setjmp3(fs0=-1) UnwindData[%d]=%#x", i, box.jb.UnwindData[i]);

    /* End-to-end SEH3 longjmp: setjmp3(buf, 1, _seh_longjmp_unwind) at trylevel 0, longjmp from trylevel 1.
     * Inner __finally (level 1) MUST run; outer __finally (level 0) MUST NOT run! */
    g_seh3_outer_fin = 0; g_seh3_inner_fin = 0;
    f.trylevel = 0;
    int r = pSetjmp3(&box.jb, 1, pSehUw);
    if (r == 0) {
        CHECK(box.jb.TryLevel == 0u, "SEH3 captured TryLevel=%u", box.jb.TryLevel);
        f.trylevel = 1;
        pLongjmp(&box.jb, 55);
    }
    set_fs0(old_fs0);
    CHECK(r == 55, "SEH3 longjmp ret=%d", r);
    CHECK(g_seh3_inner_fin == 1 && g_seh3_outer_fin == 0,
          "SEH3 longjmp unwinds inner only: inner=%d outer=%d", g_seh3_inner_fin, g_seh3_outer_fin);
}
#endif

/* ==================================================================
 * 3. H38-CRT-09: _wsetlocale UCRT invalid-param policy + no race
 * ================================================================== */
static volatile LONG g_ucrt_iph_hits;
static void __cdecl test_ucrt_iph(const wchar_t *expr, const wchar_t *func, const wchar_t *file, unsigned line, uintptr_t res)
{
    (void)expr; (void)func; (void)file; (void)line; (void)res;
    InterlockedIncrement(&g_ucrt_iph_hits);
}

typedef char *(__cdecl *pfn_setlocale)(int, const char *);
typedef wchar_t *(__cdecl *pfn_wsetlocale)(int, const wchar_t *);
typedef int *(__cdecl *pfn_errno)(void);
typedef void (__cdecl *iph_t)(const wchar_t *, const wchar_t *, const wchar_t *, unsigned, uintptr_t);
typedef iph_t (__cdecl *pfn_set_tl_iph)(iph_t);

static pfn_setlocale g_uc_setlocale;
static volatile LONG g_race_stop;
static DWORD WINAPI locale_racer_thread(void *arg)
{
    (void)arg;
    while (!InterlockedCompareExchange(&g_race_stop, 0, 0)) {
        g_uc_setlocale(LC_ALL, "C");
    }
    return 0;
}

static void test_h38_crt_09(void)
{
    HMODULE ms = LoadLibraryA("msvcrt.dll");
    HMODULE uc = LoadLibraryA("ucrtbase.dll");
    CHECK(ms && uc, "LoadLibrary msvcrt/ucrtbase");
    if (!ms || !uc) return;

    pfn_wsetlocale ms_wset = (pfn_wsetlocale)(void *)GetProcAddress(ms, "_wsetlocale");
    pfn_errno ms_err = (pfn_errno)(void *)GetProcAddress(ms, "_errno");
    pfn_wsetlocale uc_wset = (pfn_wsetlocale)(void *)GetProcAddress(uc, "_wsetlocale");
    g_uc_setlocale = (pfn_setlocale)(void *)GetProcAddress(uc, "setlocale");
    pfn_errno uc_err = (pfn_errno)(void *)GetProcAddress(uc, "_errno");
    pfn_set_tl_iph uc_set_iph = (pfn_set_tl_iph)(void *)GetProcAddress(uc, "_set_thread_local_invalid_parameter_handler");
    CHECK(ms_wset && ms_err && uc_wset && g_uc_setlocale && uc_err && uc_set_iph, "H38-CRT-09 exports");
    if (!ms_wset || !ms_err || !uc_wset || !g_uc_setlocale || !uc_err || !uc_set_iph) return;

    /* msvcrt _wsetlocale invalid category: sets EINVAL, returns NULL, does NOT invoke UCRT handler */
    g_ucrt_iph_hits = 0;
    iph_t old_iph = uc_set_iph(test_ucrt_iph);
    *ms_err() = 0;
    CHECK(ms_wset(99, L"C") == NULL, "msvcrt _wsetlocale(99) non-NULL");
    CHECK(*ms_err() == EINVAL, "msvcrt _wsetlocale(99) errno=%d", *ms_err());
    CHECK(g_ucrt_iph_hits == 0, "msvcrt _wsetlocale(99) hit ucrt iph=%ld", g_ucrt_iph_hits);

    /* ucrtbase _wsetlocale invalid category: MUST invoke UCRT invalid-parameter handler (crt_refuse<CRT_UCRT>)! */
    *uc_err() = 0;
    CHECK(uc_wset(99, L"C") == NULL, "ucrt _wsetlocale(99) non-NULL");
    CHECK(*uc_err() == EINVAL, "ucrt _wsetlocale(99) errno=%d", *uc_err());
    CHECK(g_ucrt_iph_hits == 1, "H38-CRT-09: ucrt _wsetlocale(99) iph hits=%ld (expected 1)", g_ucrt_iph_hits);

    *uc_err() = 0;
    CHECK(uc_wset(-1, NULL) == NULL, "ucrt _wsetlocale(-1, NULL) non-NULL");
    CHECK(*uc_err() == EINVAL && g_ucrt_iph_hits == 2, "ucrt _wsetlocale(-1) errno=%d iph=%ld", *uc_err(), g_ucrt_iph_hits);
    uc_set_iph(old_iph);

    /* Concurrent race check: _wsetlocale(LC_ALL, L"en-US") must return the exact installed locale, never raced L"C" */
    g_race_stop = 0;
    HANDLE th = CreateThread(NULL, 0, locale_racer_thread, NULL, 0, NULL);
    CHECK(th != NULL, "locale racer CreateThread");
    int bad_race = 0;
    for (int i = 0; i < 400; i++) {
        wchar_t *r = uc_wset(LC_ALL, L"en-US");
        if (!r || wcsstr(r, L"en-US") == NULL) {
            bad_race++;
            break;
        }
    }
    InterlockedExchange(&g_race_stop, 1);
    if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
    CHECK(bad_race == 0, "H38-CRT-09: _wsetlocale returned raced locale string");
    CHECK(uc_wset(LC_ALL, L"C") != NULL && wcscmp(uc_wset(LC_ALL, NULL), L"C") == 0, "reset to C locale");
}

/* ==================================================================
 * 4. H38-SEC-12: BCryptSetProperty dwFlags + set_ffc_params overflow
 * ================================================================== */
typedef NTSTATUS_ (WINAPI *pfn_BCryptOpenAlgorithmProvider)(void **, const WCHAR *, const WCHAR *, ULONG);
typedef NTSTATUS_ (WINAPI *pfn_BCryptCloseAlgorithmProvider)(void *, ULONG);
typedef NTSTATUS_ (WINAPI *pfn_BCryptSetProperty)(void *, const WCHAR *, BYTE *, ULONG, ULONG);
typedef NTSTATUS_ (WINAPI *pfn_BCryptGetProperty)(void *, const WCHAR *, BYTE *, ULONG, ULONG *, ULONG);
typedef NTSTATUS_ (WINAPI *pfn_BCryptGenerateSymmetricKey)(void *, void **, BYTE *, ULONG, BYTE *, ULONG, ULONG);
typedef NTSTATUS_ (WINAPI *pfn_BCryptGenerateKeyPair)(void *, void **, ULONG, ULONG);
typedef NTSTATUS_ (WINAPI *pfn_BCryptDestroyKey)(void *);

static void test_h38_sec_12(void)
{
    HMODULE bc = LoadLibraryA("bcrypt.dll");
    CHECK(bc != NULL, "LoadLibrary bcrypt");
    if (!bc) return;
    pfn_BCryptOpenAlgorithmProvider pOpen = (pfn_BCryptOpenAlgorithmProvider)(void *)GetProcAddress(bc, "BCryptOpenAlgorithmProvider");
    pfn_BCryptCloseAlgorithmProvider pClose = (pfn_BCryptCloseAlgorithmProvider)(void *)GetProcAddress(bc, "BCryptCloseAlgorithmProvider");
    pfn_BCryptSetProperty pSet = (pfn_BCryptSetProperty)(void *)GetProcAddress(bc, "BCryptSetProperty");
    pfn_BCryptGetProperty pGet = (pfn_BCryptGetProperty)(void *)GetProcAddress(bc, "BCryptGetProperty");
    pfn_BCryptGenerateSymmetricKey pGenSym = (pfn_BCryptGenerateSymmetricKey)(void *)GetProcAddress(bc, "BCryptGenerateSymmetricKey");
    pfn_BCryptGenerateKeyPair pGenKP = (pfn_BCryptGenerateKeyPair)(void *)GetProcAddress(bc, "BCryptGenerateKeyPair");
    pfn_BCryptDestroyKey pDestKey = (pfn_BCryptDestroyKey)(void *)GetProcAddress(bc, "BCryptDestroyKey");
    CHECK(pOpen && pClose && pSet && pGet && pGenSym && pGenKP && pDestKey, "H38-SEC-12 exports");
    if (!pOpen || !pClose || !pSet || !pGet || !pGenSym || !pGenKP || !pDestKey) return;

    /* 4a. Non-zero dwFlags rejected on AES algorithm & symmetric key handles */
    void *hAes = NULL, *hKey = NULL;
    CHECK(pOpen(&hAes, L"AES", NULL, 0) == ST_OK, "Open AES");
    if (hAes) {
        WCHAR ecb[] = L"ChainingModeECB";
        WCHAR cbc[] = L"ChainingModeCBC";
        CHECK(pSet(hAes, L"ChainingMode", (BYTE *)ecb, sizeof ecb, 1) == ST_INVALID_PARAMETER,
              "BCryptSetProperty(alg, flags=1) must fail with STATUS_INVALID_PARAMETER");
        CHECK(pSet(hAes, L"ChainingMode", (BYTE *)ecb, sizeof ecb, 0x80000000u) == ST_INVALID_PARAMETER,
              "BCryptSetProperty(alg, flags=0x80000000) must fail");
        /* Confirm chaining mode was not modified to ECB (default is CBC) */
        WCHAR cur[32] = { 0 }; ULONG got = 0;
        CHECK(pGet(hAes, L"ChainingMode", (BYTE *)cur, sizeof cur, &got, 0) == ST_OK && wcscmp(cur, cbc) == 0,
              "AES chaining mode stayed CBC after rejected flags!=0");
        /* flags == 0 still works */
        CHECK(pSet(hAes, L"ChainingMode", (BYTE *)ecb, sizeof ecb, 0) == ST_OK, "BCryptSetProperty(alg, flags=0) ok");

        BYTE raw_key[16] = { 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16 };
        CHECK(pGenSym(hAes, &hKey, NULL, 0, raw_key, sizeof raw_key, 0) == ST_OK, "GenSym AES");
        if (hKey) {
            CHECK(pSet(hKey, L"ChainingMode", (BYTE *)cbc, sizeof cbc, 1) == ST_INVALID_PARAMETER,
                  "BCryptSetProperty(key, ChainingMode, flags=1) must fail");
            CHECK(pSet(hKey, L"ChainingMode", (BYTE *)cbc, sizeof cbc, 0) == ST_OK, "key CBC ok");
            BYTE iv[16] = { 0 };
            CHECK(pSet(hKey, L"IV", iv, sizeof iv, 2) == ST_INVALID_PARAMETER,
                  "BCryptSetProperty(key, IV, flags=2) must fail");
            CHECK(pSet(hKey, L"IV", iv, sizeof iv, 0) == ST_OK, "key IV flags=0 ok");
            pDestKey(hKey);
        }
        pClose(hAes, 0);
    }

    /* 4b. Non-zero dwFlags rejected on HKDF key */
    void *hHkdfAlg = NULL, *hHkdfKey = NULL;
    if (pOpen(&hHkdfAlg, L"HKDF", NULL, 0) == ST_OK && hHkdfAlg) {
        BYTE secret[16] = { 7 };
        if (pGenSym(hHkdfAlg, &hHkdfKey, NULL, 0, secret, sizeof secret, 0) == ST_OK && hHkdfKey) {
            WCHAR sha[] = L"SHA256";
            CHECK(pSet(hHkdfKey, L"HkdfHashAlgorithm", (BYTE *)sha, sizeof sha, 1) == ST_INVALID_PARAMETER,
                  "HKDF HkdfHashAlgorithm flags=1 must fail");
            CHECK(pSet(hHkdfKey, L"HkdfHashAlgorithm", (BYTE *)sha, sizeof sha, 0) == ST_OK,
                  "HKDF HkdfHashAlgorithm flags=0 ok");
            pDestKey(hHkdfKey);
        }
        pClose(hHkdfAlg, 0);
    }

    /* 4c. set_ffc_params: 32-bit ck*8 wrap/overflow (0x20000000, 0x20000080, 0x10000000, 0) + non-zero flags */
    void *hDhAlg = NULL, *hDhKey = NULL;
    if (pOpen(&hDhAlg, L"DH", NULL, 0) == ST_OK && hDhAlg) {
        if (pGenKP(hDhAlg, &hDhKey, 1024, 0) == ST_OK && hDhKey) {
            ULONG bad_cks[] = { 0u, 0x10000000u, 0x20000000u, 0x20000080u, 0xFFFFFFFFu };
            for (size_t i = 0; i < sizeof(bad_cks) / sizeof(bad_cks[0]); i++) {
                ULONG hdr[3] = { 12u, 0x4D504844u /* BCRYPT_DH_PARAMETERS_MAGIC */, bad_cks[i] };
                CHECK(pSet(hDhKey, L"DHParameters", (BYTE *)hdr, sizeof hdr, 0) == ST_INVALID_PARAMETER,
                      "DHParameters ck=%#lx must return STATUS_INVALID_PARAMETER", (unsigned long)bad_cks[i]);
            }
            ULONG hdr_ok_size[3] = { 12u, 0x4D504844u, 128u };
            CHECK(pSet(hDhKey, L"DHParameters", (BYTE *)hdr_ok_size, sizeof hdr_ok_size, 1) == ST_INVALID_PARAMETER,
                  "DHParameters flags=1 must return STATUS_INVALID_PARAMETER");
            pDestKey(hDhKey);
        }
        pClose(hDhAlg, 0);
    }

    void *hDsaAlg = NULL, *hDsaKey = NULL;
    if (pOpen(&hDsaAlg, L"DSA", NULL, 0) == ST_OK && hDsaAlg) {
        if (pGenKP(hDsaAlg, &hDsaKey, 1024, 0) == ST_OK && hDsaKey) {
            ULONG bad_cks[] = { 0u, 0x10000000u, 0x20000000u, 0x20000080u };
            for (size_t i = 0; i < sizeof(bad_cks) / sizeof(bad_cks[0]); i++) {
                ULONG hdr[3] = { 12u, 0x4D505344u /* BCRYPT_DSA_PARAMETERS_MAGIC */, bad_cks[i] };
                CHECK(pSet(hDsaKey, L"DSAParameters", (BYTE *)hdr, sizeof hdr, 0) == ST_INVALID_PARAMETER,
                      "DSAParameters ck=%#lx must return STATUS_INVALID_PARAMETER", (unsigned long)bad_cks[i]);
            }
            pDestKey(hDsaKey);
        }
        pClose(hDsaAlg, 0);
    }
}

int main(void)
{
    test_h39_par_12();
#if defined(__i386__)
    test_h39_i386_10();
#endif
    test_h38_crt_09();
    test_h38_sec_12();
    if (fails) {
        printf("TEST_H39_P2_LDR_SEH_CRT_1440 FAILED (%d)\n", fails);
        return 1;
    }
    printf("TEST_H39_P2_LDR_SEH_CRT_1440 OK\n");
    return 0;
}
