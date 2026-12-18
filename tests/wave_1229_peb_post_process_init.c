/* Wave 1229: PEB->PostProcessInitRoutine (x64 PEB+0x230, x86 PEB+0x14C) invocation in
 * tt_process_attach_all(): runs after EXE TLS callbacks and before main(), outside the loader
 * lock, while PEB.CrossProcessFlags.ProcessInitializing (0x2) is still set, without clearing
 * the PEB pointer, and clears ProcessInitializing even if the callback raises an exception. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, GetLastError()); \
        g_fail++; \
    } \
} while (0)

#ifdef _WIN64
#define PEB_CPF_OFF       0x050u
#define PEB_LDRLOCK_OFF   0x110u
#define PEB_POST_INIT_OFF 0x230u
static inline BYTE *get_peb(void) { BYTE *p; __asm__ volatile("mov %%gs:0x60, %0" : "=r"(p)); return p; }
#else
#define PEB_CPF_OFF       0x028u
#define PEB_LDRLOCK_OFF   0x0A0u
#define PEB_POST_INIT_OFF 0x14Cu
static inline BYTE *get_peb(void) { BYTE *p; __asm__ volatile("mov %%fs:0x30, %0" : "=r"(p)); return p; }
#endif

#define CPF_INITIALIZING  0x2u

typedef void (WINAPI *post_init_fn)(void);
typedef LONG (NTAPI *ldr_lock_fn)(ULONG flags, ULONG *disp, ULONG_PTR *cookie);
typedef LONG (NTAPI *ldr_unlock_fn)(ULONG flags, ULONG_PTR cookie);

static inline uint32_t peb_cpf(void) { return *(const volatile uint32_t *)(get_peb() + PEB_CPF_OFF); }
static inline RTL_CRITICAL_SECTION *peb_loader_lock(void) { return *(RTL_CRITICAL_SECTION *const volatile *)(get_peb() + PEB_LDRLOCK_OFF); }
static inline void *volatile *peb_post_init_slot(void) { return (void *volatile *)(get_peb() + PEB_POST_INIT_OFF); }

enum { EV_TLS1 = 1, EV_TLS2 = 2, EV_POST2 = 3, EV_POST1 = 4, EV_MAIN = 5 };
static volatile int g_events[16];
static volatile int g_nev = 0;
static inline void record_ev(int ev) { int i = g_nev; if (i < 16) g_events[i] = ev; g_nev = i + 1; }

static volatile int      g_tls1_ran = 0;
static volatile uint32_t g_tls1_cpf = 0;
static HANDLE volatile   g_tls1_ll_owner = NULL;
static volatile int      g_tls2_ran = 0;

static post_init_fn volatile g_prev_post_1 = NULL;
static post_init_fn volatile g_prev_post_2 = NULL;

static volatile int      g_post1_ran = 0;
static volatile uint32_t g_post1_cpf = 0;

static volatile int      g_post2_ran = 0;
static volatile uint32_t g_post2_cpf = 0;
static void *volatile    g_post2_slot = NULL;
static HANDLE volatile   g_post2_ll_owner = (HANDLE)(ULONG_PTR)0xDEAD;
static LONG volatile     g_post2_ll_lockcount = 0;
static volatile LONG     g_post2_try_st = -1;
static volatile ULONG    g_post2_try_disp = 0;
static volatile LONG     g_post2_unlock_st = -1;
static HMODULE volatile  g_post2_k32 = NULL;
static HMODULE volatile  g_post2_ver = NULL;
static volatile BOOL     g_post2_ver_free = FALSE;

static volatile int      g_exc_ran = 0;
static volatile uint32_t g_exc_cpf = 0;

static void WINAPI post_init_1(void)
{
    g_post1_ran++;
    g_post1_cpf = peb_cpf();
    record_ev(EV_POST1);
    if (g_prev_post_1) g_prev_post_1();
}

static void WINAPI post_init_2(void)
{
    g_post2_ran++;
    g_post2_cpf = peb_cpf();
    g_post2_slot = *peb_post_init_slot();
    RTL_CRITICAL_SECTION *ll = peb_loader_lock();
    if (ll) {
        g_post2_ll_owner = ll->OwningThread;
        g_post2_ll_lockcount = ll->LockCount;
    }
    record_ev(EV_POST2);

    HMODULE nt = GetModuleHandleA("ntdll.dll");
    ldr_lock_fn pLock = nt ? (ldr_lock_fn)(void *)GetProcAddress(nt, "LdrLockLoaderLock") : NULL;
    ldr_unlock_fn pUnlock = nt ? (ldr_unlock_fn)(void *)GetProcAddress(nt, "LdrUnlockLoaderLock") : NULL;
    if (pLock && pUnlock) {
        ULONG disp = 0;
        ULONG_PTR cookie = 0;
        g_post2_try_st = pLock(2 /* LDR_LOCK_LOADER_LOCK_FLAG_TRY_ONLY */, &disp, &cookie);
        g_post2_try_disp = disp;
        if (g_post2_try_st == 0 && disp == 1)
            g_post2_unlock_st = pUnlock(0, cookie);
    }

    g_post2_k32 = LoadLibraryA("kernel32.dll");
    g_post2_ver = LoadLibraryA("version.dll");
    if (g_post2_ver) g_post2_ver_free = FreeLibrary(g_post2_ver);
    if (g_post2_k32) FreeLibrary(g_post2_k32);

    if (g_prev_post_2) g_prev_post_2();
}

static void WINAPI post_init_exc(void)
{
    g_exc_ran++;
    g_exc_cpf = peb_cpf();
    RaiseException(0xE0122901u, 0, 0, NULL);
}

static int is_child_exc(void)
{
    const char *cmd = GetCommandLineA();
    return cmd && strstr(cmd, "--child-exc") != NULL;
}

static void NTAPI tls_cb_1(PVOID h, DWORD reason, PVOID res)
{
    (void)h; (void)res;
    if (reason == DLL_PROCESS_ATTACH && !g_tls1_ran) {
        g_tls1_ran = 1;
        g_tls1_cpf = peb_cpf();
        RTL_CRITICAL_SECTION *ll = peb_loader_lock();
        g_tls1_ll_owner = ll ? ll->OwningThread : NULL;
        record_ev(EV_TLS1);
        g_prev_post_1 = (post_init_fn)*peb_post_init_slot();
        *peb_post_init_slot() = is_child_exc() ? (void *)post_init_exc : (void *)post_init_1;
    }
}

static void NTAPI tls_cb_2(PVOID h, DWORD reason, PVOID res)
{
    (void)h; (void)res;
    if (reason == DLL_PROCESS_ATTACH && !g_tls2_ran) {
        g_tls2_ran = 1;
        record_ev(EV_TLS2);
        if (!is_child_exc()) {
            g_prev_post_2 = (post_init_fn)*peb_post_init_slot();
            *peb_post_init_slot() = (void *)post_init_2;
        }
    }
}

extern const IMAGE_TLS_DIRECTORY _tls_used;
__attribute__((section(".CRT$XLB"), used)) const PIMAGE_TLS_CALLBACK w1229_tls_ptr_1 = tls_cb_1;
__attribute__((section(".CRT$XLC"), used)) const PIMAGE_TLS_CALLBACK w1229_tls_ptr_2 = tls_cb_2;

static void run_child_exc(void)
{
    char exe[MAX_PATH], cmd[MAX_PATH + 32];
    if (!GetModuleFileNameA(NULL, exe, sizeof exe)) { CHECK(0, "GetModuleFileNameA failed"); return; }
    snprintf(cmd, sizeof cmd, "\"%s\" --child-exc", exe);
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    memset(&pi, 0, sizeof pi);
    BOOL ok = CreateProcessA(exe, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(ok, "CreateProcessA(--child-exc) failed");
    if (!ok) return;
    DWORD wr = WaitForSingleObject(pi.hProcess, 15000);
    DWORD ec = 999;
    GetExitCodeProcess(pi.hProcess, &ec);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    CHECK(wr == WAIT_OBJECT_0 && ec == 0, "child-exc wr=%lu ec=0x%lx", wr, ec);
}

int main(int argc, char **argv)
{
    (void)&_tls_used;

    if (argc >= 2 && strcmp(argv[1], "--child-exc") == 0) {
        int bad = 0;
        if (g_exc_ran != 1) bad |= 1;
        if ((g_exc_cpf & CPF_INITIALIZING) == 0) bad |= 2;
        if ((peb_cpf() & CPF_INITIALIZING) != 0) bad |= 4;
        if (*peb_post_init_slot() != (void *)post_init_exc) bad |= 8;
        return bad;
    }

    record_ev(EV_MAIN);

    /* Ordering: TLS1 -> TLS2 -> PostProcessInitRoutine (post_init_2 -> chained post_init_1) -> main */
    CHECK(g_tls1_ran == 1 && g_tls2_ran == 1, "EXE TLS callbacks did not run (%d, %d)", g_tls1_ran, g_tls2_ran);
    CHECK(g_post2_ran == 1 && g_post1_ran == 1, "PostProcessInitRoutine did not run (%d, %d)", g_post2_ran, g_post1_ran);
    CHECK(g_nev == 5 &&
          g_events[0] == EV_TLS1 && g_events[1] == EV_TLS2 &&
          g_events[2] == EV_POST2 && g_events[3] == EV_POST1 &&
          g_events[4] == EV_MAIN,
          "wrong init order (nev=%d: %d,%d,%d,%d,%d)", g_nev,
          g_events[0], g_events[1], g_events[2], g_events[3], g_events[4]);

    /* PEB.CrossProcessFlags.ProcessInitializing: 1 in TLS & PostProcessInitRoutine, 0 in main() */
    CHECK((g_tls1_cpf & CPF_INITIALIZING) != 0, "TLS1: ProcessInitializing not set (cpf=0x%x)", g_tls1_cpf);
    CHECK((g_post2_cpf & CPF_INITIALIZING) != 0, "post_init_2: ProcessInitializing not set (cpf=0x%x)", g_post2_cpf);
    CHECK((g_post1_cpf & CPF_INITIALIZING) != 0, "post_init_1: ProcessInitializing not set (cpf=0x%x)", g_post1_cpf);
    CHECK((peb_cpf() & CPF_INITIALIZING) == 0, "main(): ProcessInitializing still set (cpf=0x%x)", peb_cpf());

    /* Loader lock: held during TLS callback, NOT held during PostProcessInitRoutine */
    HANDLE self_tid = (HANDLE)(ULONG_PTR)GetCurrentThreadId();
    CHECK(g_tls1_ll_owner == self_tid, "TLS1: LoaderLock->OwningThread=%p != self=%p", g_tls1_ll_owner, self_tid);
    CHECK(g_post2_ll_owner == NULL, "post_init_2: LoaderLock->OwningThread=%p != NULL", g_post2_ll_owner);
    CHECK(g_post2_ll_lockcount == -1, "post_init_2: LoaderLock->LockCount=%ld != -1", (long)g_post2_ll_lockcount);
    CHECK(g_post2_try_st == 0 && g_post2_try_disp == 1 && g_post2_unlock_st == 0,
          "post_init_2: LdrLockLoaderLock(TRY_ONLY) st=0x%lx disp=%lu unlock=0x%lx",
          (long)g_post2_try_st, (unsigned long)g_post2_try_disp, (long)g_post2_unlock_st);

    /* LoadLibraryA works inside PostProcessInitRoutine without deadlocking */
    CHECK(g_post2_k32 != NULL, "post_init_2: LoadLibraryA(kernel32.dll) failed");
    CHECK(g_post2_ver != NULL && g_post2_ver_free, "post_init_2: LoadLibraryA/FreeLibrary(version.dll) failed");

    /* Loader does NOT clear PEB->PostProcessInitRoutine */
    CHECK(g_post2_slot == (void *)post_init_2, "post_init_2: PEB->PostProcessInitRoutine changed (%p != %p)",
          g_post2_slot, (void *)post_init_2);
    CHECK(*peb_post_init_slot() == (void *)post_init_2, "main(): PEB->PostProcessInitRoutine cleared/changed (%p != %p)",
          *peb_post_init_slot(), (void *)post_init_2);

    /* Unhandled exception in PostProcessInitRoutine is caught and ProcessInitializing is still cleared */
    run_child_exc();

    if (g_fail) {
        printf("WAVE_1229 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("WAVE_1229 OK\n");
    return 0;
}
