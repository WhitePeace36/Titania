/*
 * Regression tests for Bug Hunt 80 Domain 1 (w1440-h80-p1-dlk):
 *   - H80-DLK-01: shobj.cpp & file_map.cpp un-flocked /proc/self/fd/<fd> mmap so vma->vm_file
 *                 never pins namespace flock(LOCK_SH) past waitid(WEXITED) for inherited/named
 *                 mutexes and pagefile-backed named sections (clean ExitProcess + TerminateProcess).
 *   - H80-DLK-02: registry.cpp RegDropGuard never constructs tt::UnwindUndo while holding reg.lock
 *                 (stale __builtin_longjmp entries drained safely before reg.lock, zero self-deadlock).
 *   - H80-DLK-03: msi_package.cpp install_package_run / open_package non-stack UnwindUndo obj
 *                 (stale __builtin_longjmp out of external UI callback causes zero stack corruption).
 *   - H80-DLK-04: Outer destroy() unwind safety for ADsSecurityDescriptorObj, AxHostWindow,
 *                 TmpFileImpl, WsdUdpMsgParamsImpl, WsdHttpMsgParamsImpl, and DeviceManager.
 *   - H80-DLK-05: redist.cpp FgClaims at_end=true UnwindUndo + non-blocking behavior.
 *   - H80-AV-04:  registry.cpp StrA/Str probed growth (>600B ASCII/non-ASCII + bad ptr) &
 *                 snmp_net_ext.cpp WSD message parameters.
 */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

static volatile LONG g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        InterlockedIncrement(&g_fails); \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
    } \
} while (0)

static void *g_jb[5];
static volatile int g_jump_armed = 0;

static __attribute__((noinline)) int run_with_bare_jump(void (*fn)(void *), void *arg)
{
    if (!__builtin_setjmp(g_jb)) {
        fn(arg);
        return 0;
    }
    return 1;
}

/* =========================================================================
 * 1. H80-DLK-01: Inherited/named mutex + mapped pagefile section exit cleanup
 * ========================================================================= */
static volatile LONG g_proc_hammer_stop = 0;
static volatile DWORD g_proc_hammer_pid = 0;

static DWORD WINAPI proc_hammer_thread(LPVOID arg)
{
    (void)arg;
    while (!InterlockedCompareExchange(&g_proc_hammer_stop, 0, 0)) {
        DWORD pid = (DWORD)InterlockedCompareExchange((volatile LONG *)&g_proc_hammer_pid, 0, 0);
        if (pid) {
            HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
            if (h) {
                FILETIME c, e, k, u;
                GetProcessTimes(h, &c, &e, &k, &u);
                CloseHandle(h);
            }
        } else {
            Sleep(0);
        }
    }
    return 0;
}

static int run_heir_child(const char *mode, const char *ready_ev_a, const char *quit_ev_a,
                          const char *mtx_a, const char *sec_a, const char *ph_sec_a)
{
    WCHAR ready_w[128], quit_w[128], mtx_w[128], sec_w[128], ph_sec_w[128];
    MultiByteToWideChar(CP_UTF8, 0, ready_ev_a, -1, ready_w, 128);
    MultiByteToWideChar(CP_UTF8, 0, quit_ev_a, -1, quit_w, 128);
    MultiByteToWideChar(CP_UTF8, 0, mtx_a, -1, mtx_w, 128);
    MultiByteToWideChar(CP_UTF8, 0, sec_a, -1, sec_w, 128);
    MultiByteToWideChar(CP_UTF8, 0, ph_sec_a, -1, ph_sec_w, 128);

    HANDLE ready = OpenEventW(EVENT_MODIFY_STATE, FALSE, ready_w);
    HANDLE quit = OpenEventW(SYNCHRONIZE, FALSE, quit_w);
    if (!ready || !quit) return 10;

    /* Open and MAP a view of the pagefile-backed named section and intentionally keep it mapped
     * across process exit/termination so vma->vm_file is live during do_exit()! */
    HANDLE s = OpenFileMappingW(FILE_MAP_ALL_ACCESS, FALSE, sec_w);
    void *view = s ? MapViewOfFile(s, FILE_MAP_ALL_ACCESS, 0, 0, 4096) : NULL;
    if (view) ((volatile DWORD *)view)[0] = 0x48383031u;

    /* Also map a second pagefile-backed named section over a placeholder via VirtualAlloc2 +
     * MapViewOfFile3(MEM_REPLACE_PLACEHOLDER) (kernel32_vm.cpp tt_vm_map_placeholder_view)! */
    typedef PVOID (WINAPI *PFN_VA2)(HANDLE, PVOID, SIZE_T, ULONG, ULONG, void *, ULONG);
    typedef PVOID (WINAPI *PFN_MVF3)(HANDLE, HANDLE, PVOID, ULONG64, SIZE_T, ULONG, ULONG, void *, ULONG);
    HMODULE hkb = GetModuleHandleW(L"kernelbase.dll");
    PFN_VA2 pVA2 = hkb ? (PFN_VA2)(void *)GetProcAddress(hkb, "VirtualAlloc2") : NULL;
    PFN_MVF3 pMVF3 = hkb ? (PFN_MVF3)(void *)GetProcAddress(hkb, "MapViewOfFile3") : NULL;
    HANDLE ph_s = OpenFileMappingW(FILE_MAP_ALL_ACCESS, FALSE, ph_sec_w);
    void *ph_view = NULL;
    if (ph_s && pVA2 && pMVF3) {
        void *ph = pVA2(NULL, NULL, 65536, MEM_RESERVE | 0x00040000u /* MEM_RESERVE_PLACEHOLDER */, PAGE_NOACCESS, NULL, 0);
        if (ph) {
            ph_view = pMVF3(ph_s, NULL, ph, 0, 65536, 0x00004000u /* MEM_REPLACE_PLACEHOLDER */, PAGE_READWRITE, NULL, 0);
            if (ph_view) ((volatile DWORD *)ph_view)[0] = 0x50483830u;
        }
    }

    /* Also open the named mutex (creating a second shobj mapping in the child if needed). */
    HANDLE m = OpenMutexW(SYNCHRONIZE, FALSE, mtx_w);
    if (!m || !s || !view || !ph_s || !ph_view) return 11;

    SetEvent(ready);
    if (!strcmp(mode, "clean")) {
        WaitForSingleObject(quit, 10000);
        /* Do NOT unmap views or close handles before ExitProcess: kernel tears down fds + VMAs. */
        ExitProcess(0);
    } else {
        /* Wait until parent calls TerminateProcess on us. */
        WaitForSingleObject(quit, 15000);
        ExitProcess(12);
    }
    return 0;
}

static void test_h80_dlk_01_inherited_exit(void)
{
    WCHAR exe[MAX_PATH];
    DWORD elen = GetModuleFileNameW(NULL, exe, MAX_PATH);
    CHECK(elen > 0 && elen < MAX_PATH, "GetModuleFileNameW failed");
    if (!elen) return;

    g_proc_hammer_stop = 0;
    g_proc_hammer_pid = 0;
    HANDLE ht = CreateThread(NULL, 0, proc_hammer_thread, NULL, 0, NULL);

    DWORD pid = GetCurrentProcessId();
    SECURITY_ATTRIBUTES inh = { sizeof(inh), NULL, TRUE };

    for (int iter = 0; iter < 16; iter++) {
        int kill_mode = (iter & 1);
        WCHAR ready_w[128], quit_w[128], mtx_w[128], sec_w[128], ph_sec_w[128];
        swprintf(ready_w,  128, L"TitaniaH80Ready_%lu_%d", (unsigned long)pid, iter);
        swprintf(quit_w,   128, L"TitaniaH80Quit_%lu_%d",  (unsigned long)pid, iter);
        swprintf(mtx_w,    128, L"TitaniaH80Mtx_%lu_%d",   (unsigned long)pid, iter);
        swprintf(sec_w,    128, L"TitaniaH80Sec_%lu_%d",   (unsigned long)pid, iter);
        swprintf(ph_sec_w, 128, L"TitaniaH80PhSec_%lu_%d", (unsigned long)pid, iter);

        HANDLE ready  = CreateEventW(NULL, TRUE, FALSE, ready_w);
        HANDLE quit   = CreateEventW(NULL, TRUE, FALSE, quit_w);
        HANDLE mtx    = CreateMutexW(&inh, FALSE, mtx_w);
        HANDLE sec    = CreateFileMappingW(INVALID_HANDLE_VALUE, &inh, PAGE_READWRITE, 0, 4096, sec_w);
        HANDLE ph_sec = CreateFileMappingW(INVALID_HANDLE_VALUE, &inh, PAGE_READWRITE, 0, 65536, ph_sec_w);
        CHECK(ready && quit && mtx && sec && ph_sec, "H80-DLK-01 iter=%d create failed", iter);
        if (!ready || !quit || !mtx || !sec || !ph_sec) {
            if (ready) CloseHandle(ready);
            if (quit) CloseHandle(quit);
            if (mtx) CloseHandle(mtx);
            if (sec) CloseHandle(sec);
            if (ph_sec) CloseHandle(ph_sec);
            break;
        }

        WCHAR cmd[1024];
        swprintf(cmd, 1024, L"\"%ls\" --child-heir %ls %ls %ls %ls %ls %ls",
                 exe, kill_mode ? L"kill" : L"clean", ready_w, quit_w, mtx_w, sec_w, ph_sec_w);
        STARTUPINFOW si = { sizeof(si) };
        PROCESS_INFORMATION pi = { 0 };
        BOOL ok = CreateProcessW(exe, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);
        CHECK(ok, "H80-DLK-01 iter=%d CreateProcessW err=%lu", iter, (unsigned long)GetLastError());
        if (ok) {
            InterlockedExchange((volatile LONG *)&g_proc_hammer_pid, (LONG)pi.dwProcessId);
            DWORD wr = WaitForSingleObject(ready, 10000);
            CHECK(wr == WAIT_OBJECT_0, "H80-DLK-01 iter=%d child ready timeout=%lu", iter, (unsigned long)wr);

            /* Parent drops its own handles BEFORE child exits so ONLY child holds the names! */
            CloseHandle(mtx); mtx = NULL;
            CloseHandle(sec); sec = NULL;
            CloseHandle(ph_sec); ph_sec = NULL;

            if (kill_mode) {
                TerminateProcess(pi.hProcess, 0);
            } else {
                SetEvent(quit);
            }
            DWORD we = WaitForSingleObject(pi.hProcess, 10000);
            CHECK(we == WAIT_OBJECT_0, "H80-DLK-01 iter=%d wait child=%lu", iter, (unsigned long)we);
            InterlockedExchange((volatile LONG *)&g_proc_hammer_pid, 0);

            /* Immediately after WaitForSingleObject returns, ALL THREE names MUST be gone (0ms delay)! */
            SetLastError(0);
            HANDLE om = OpenMutexW(SYNCHRONIZE, FALSE, mtx_w);
            DWORD em = GetLastError();
            CHECK(om == NULL && em == ERROR_FILE_NOT_FOUND,
                  "H80-DLK-01 iter=%d(%s): OpenMutexW=%p err=%lu (want NULL/2)",
                  iter, kill_mode ? "kill" : "clean", (void *)om, (unsigned long)em);
            if (om) CloseHandle(om);

            SetLastError(0);
            HANDLE os = OpenFileMappingW(FILE_MAP_READ, FALSE, sec_w);
            DWORD es = GetLastError();
            CHECK(os == NULL && es == ERROR_FILE_NOT_FOUND,
                  "H80-DLK-01 iter=%d(%s): OpenFileMappingW(sec)=%p err=%lu (want NULL/2)",
                  iter, kill_mode ? "kill" : "clean", (void *)os, (unsigned long)es);
            if (os) CloseHandle(os);

            SetLastError(0);
            HANDLE oph = OpenFileMappingW(FILE_MAP_READ, FALSE, ph_sec_w);
            DWORD eph = GetLastError();
            CHECK(oph == NULL && eph == ERROR_FILE_NOT_FOUND,
                  "H80-DLK-01 iter=%d(%s): OpenFileMappingW(placeholder)=%p err=%lu (want NULL/2)",
                  iter, kill_mode ? "kill" : "clean", (void *)oph, (unsigned long)eph);
            if (oph) CloseHandle(oph);

            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
        if (mtx) CloseHandle(mtx);
        if (sec) CloseHandle(sec);
        if (ph_sec) CloseHandle(ph_sec);
        CloseHandle(ready);
        CloseHandle(quit);
    }

    InterlockedExchange(&g_proc_hammer_stop, 1);
    if (ht) { WaitForSingleObject(ht, 5000); CloseHandle(ht); }
}

/* =========================================================================
 * 2. H80-DLK-02 & H80-AV-04: Registry RegDropGuard unwind & StrA growth
 * ========================================================================= */
static volatile LONG g_reg_churn_stop = 0;

static BOOL CALLBACK enum_jump_cb(HWND hwnd, LPARAM lp)
{
    (void)hwnd; (void)lp;
    if (g_jump_armed) {
        g_jump_armed = 0;
        __builtin_longjmp(g_jb, 1);
    }
    return FALSE;
}

static void call_enum_windows(void *arg)
{
    (void)arg;
    EnumWindows(enum_jump_cb, 0);
}

static DWORD WINAPI reg_churn_thread(LPVOID arg)
{
    const WCHAR *sub = (const WCHAR *)arg;
    for (int i = 0; i < 60 && !InterlockedCompareExchange(&g_reg_churn_stop, 0, 0); i++) {
        HKEY hk = NULL;
        DWORD disp = 0;
        if (RegCreateKeyExW(HKEY_CURRENT_USER, sub, 0, NULL, REG_OPTION_VOLATILE,
                            KEY_ALL_ACCESS, NULL, &hk, &disp) == ERROR_SUCCESS) {
            DWORD v = (DWORD)i;
            RegSetValueExW(hk, L"Counter", 0, REG_DWORD, (const BYTE *)&v, sizeof(v));
            DWORD out = 0, sz = sizeof(out), ty = 0;
            RegQueryValueExW(hk, L"Counter", NULL, &ty, (BYTE *)&out, &sz);
            RegFlushKey(hk);
            RegCloseKey(hk);
        }
    }
    return 0;
}

static void test_h80_dlk_02_and_av04_registry(void)
{
    /* Leave a stale UnwindUndo on tt_undos via __builtin_longjmp out of EnumWindows, then
     * exercise registry write/upgrade/flush (which construct RegDropGuard). */
    WCHAR sub[128];
    swprintf(sub, 128, L"Software\\TitaniaH80RegTest_%lu", (unsigned long)GetCurrentProcessId());

    for (int round = 0; round < 4; round++) {
        g_jump_armed = 1;
        (void)run_with_bare_jump(call_enum_windows, NULL);

        HKEY hk = NULL;
        DWORD disp = 0;
        LONG r = RegCreateKeyExW(HKEY_CURRENT_USER, sub, 0, NULL, REG_OPTION_VOLATILE,
                                 KEY_ALL_ACCESS, NULL, &hk, &disp);
        CHECK(r == ERROR_SUCCESS && hk != NULL, "H80-DLK-02 round=%d RegCreateKeyExW=%ld", round, r);
        if (hk) {
            DWORD val = (DWORD)(0x100 + round);
            CHECK(RegSetValueExW(hk, L"Val", 0, REG_DWORD, (const BYTE *)&val, sizeof(val)) == ERROR_SUCCESS,
                  "H80-DLK-02 RegSetValueExW");
            CHECK(RegFlushKey(hk) == ERROR_SUCCESS, "H80-DLK-02 RegFlushKey");
            RegCloseKey(hk);
        }
    }

    /* Concurrent multi-threaded registry churn + SuspendThread/ResumeThread on RegDropGuard paths. */
    g_reg_churn_stop = 0;
    HANDLE th[2];
    th[0] = CreateThread(NULL, 0, reg_churn_thread, (LPVOID)sub, 0, NULL);
    th[1] = CreateThread(NULL, 0, reg_churn_thread, (LPVOID)sub, 0, NULL);
    for (int i = 0; i < 20; i++) {
        if (th[0]) {
            if (SuspendThread(th[0]) != (DWORD)-1) {
                Sleep(1);
                ResumeThread(th[0]);
            }
        }
        Sleep(1);
    }
    InterlockedExchange(&g_reg_churn_stop, 1);
    for (int i = 0; i < 2; i++) {
        if (th[i]) {
            DWORD w = WaitForSingleObject(th[i], 10000);
            CHECK(w == WAIT_OBJECT_0, "H80-DLK-02 churn thread %d hung (%lu)", i, (unsigned long)w);
            CloseHandle(th[i]);
        }
    }

    /* H80-AV-04: StrA long (>600 byte) ASCII & non-ASCII strings + bad pointer checks. */
    HKEY hk = NULL;
    LONG r = RegOpenKeyExW(HKEY_CURRENT_USER, sub, 0, KEY_ALL_ACCESS, &hk);
    CHECK(r == ERROR_SUCCESS && hk != NULL, "H80-AV-04 open key=%ld", r);
    if (hk) {
        char long_ascii[700];
        memset(long_ascii, 'A', 650);
        long_ascii[650] = '\0';
        DWORD v = 42, out = 0, sz = sizeof(out), ty = 0;
        CHECK(RegSetValueExA(hk, long_ascii, 0, REG_DWORD, (const BYTE *)&v, sizeof(v)) == ERROR_SUCCESS,
              "H80-AV-04 RegSetValueExA long ASCII");
        CHECK(RegQueryValueExA(hk, long_ascii, NULL, &ty, (BYTE *)&out, &sz) == ERROR_SUCCESS && out == 42,
              "H80-AV-04 RegQueryValueExA long ASCII out=%lu", (unsigned long)out);

        char long_nonascii[700];
        memset(long_nonascii, 'b', 650);
        long_nonascii[10] = (char)0xE9;
        long_nonascii[600] = (char)0xFC;
        long_nonascii[650] = '\0';
        DWORD v2 = 99;
        out = 0; sz = sizeof(out);
        CHECK(RegSetValueExA(hk, long_nonascii, 0, REG_DWORD, (const BYTE *)&v2, sizeof(v2)) == ERROR_SUCCESS,
              "H80-AV-04 RegSetValueExA long non-ASCII");
        CHECK(RegQueryValueExA(hk, long_nonascii, NULL, &ty, (BYTE *)&out, &sz) == ERROR_SUCCESS && out == 99,
              "H80-AV-04 RegQueryValueExA long non-ASCII out=%lu", (unsigned long)out);

        /* Bad guest pointer returns ERROR_NOACCESS cleanly without crashing. */
        LONG bad_r = RegQueryValueExA(hk, (LPCSTR)(uintptr_t)0x1000, NULL, &ty, (BYTE *)&out, &sz);
        CHECK(bad_r == ERROR_NOACCESS, "H80-AV-04 bad ptr=%ld (want ERROR_NOACCESS)", bad_r);

        RegCloseKey(hk);
    }
    RegDeleteKeyW(HKEY_CURRENT_USER, sub);
}

/* =========================================================================
 * 3. H80-DLK-03: MSI install_package_run / open_package non-stack UnwindUndo
 * ========================================================================= */
typedef INT (WINAPI *PFN_MSI_UI_HANDLER_W)(LPVOID ctx, UINT msg_type, LPCWSTR msg);
typedef PFN_MSI_UI_HANDLER_W (WINAPI *PFN_MsiSetExternalUIW)(PFN_MSI_UI_HANDLER_W, DWORD, LPVOID);
typedef UINT (WINAPI *PFN_MsiOpenPackageW)(LPCWSTR, DWORD *);
typedef UINT (WINAPI *PFN_MsiInstallProductW)(LPCWSTR, LPCWSTR);
typedef UINT (WINAPI *PFN_MsiCloseHandle)(DWORD);

static volatile LONG g_msi_term_count = 0;
static volatile int g_msi_jump_next = 0;

static INT WINAPI msi_jump_ui_handler(LPVOID ctx, UINT msg_type, LPCWSTR msg)
{
    (void)ctx; (void)msg;
    UINT kind = msg_type & 0xFF000000u;
    if (kind == 0x0D000000u /* INSTALLMESSAGE_TERMINATE */) {
        InterlockedIncrement(&g_msi_term_count);
        return 1;
    }
    if (kind == 0x0C000000u /* INSTALLMESSAGE_INITIALIZE */ && g_msi_jump_next) {
        g_msi_jump_next = 0;
        __builtin_longjmp(g_jb, 1);
    }
    return 0;
}

typedef struct {
    PFN_MsiOpenPackageW open_fn;
    PFN_MsiInstallProductW inst_fn;
    int do_install;
} MsiCallArg;

static __attribute__((noinline)) void msi_do_call(void *p)
{
    MsiCallArg *a = (MsiCallArg *)p;
    DWORD h = 0;
    if (a->do_install) {
        a->inst_fn(L"C:\\__titania_h80_nonexistent__.msi", L"");
    } else {
        a->open_fn(L"C:\\__titania_h80_nonexistent__.msi", &h);
        if (h) {
            /* unreachable on jump/nonexistent */
        }
    }
}

static __attribute__((noinline)) int msi_stack_canary_probe(PFN_MsiOpenPackageW open_fn)
{
    /* Fill a large local array with known bytes on the stack where the old open_package /
     * install_package_run frame used to live, then trigger UnwindUndo drain via another MSI call. */
    volatile unsigned char canary[2048];
    for (size_t i = 0; i < sizeof(canary); i++) canary[i] = 0x5Au;

    DWORD h = 0;
    open_fn(L"C:\\__titania_h80_nonexistent_2__.msi", &h);

    for (size_t i = 0; i < sizeof(canary); i++) {
        if (canary[i] != 0x5Au) return 0;
    }
    return 1;
}

static void test_h80_dlk_03_msi_ui_unwind(void)
{
    HMODULE hmsi = LoadLibraryW(L"msi.dll");
    CHECK(hmsi != NULL, "LoadLibrary(msi.dll) failed");
    if (!hmsi) return;

    PFN_MsiSetExternalUIW pSetUI = (PFN_MsiSetExternalUIW)(void *)GetProcAddress(hmsi, "MsiSetExternalUIW");
    PFN_MsiOpenPackageW pOpen = (PFN_MsiOpenPackageW)(void *)GetProcAddress(hmsi, "MsiOpenPackageW");
    PFN_MsiInstallProductW pInst = (PFN_MsiInstallProductW)(void *)GetProcAddress(hmsi, "MsiInstallProductW");
    CHECK(pSetUI && pOpen && pInst, "MSI exports missing");
    if (!pSetUI || !pOpen || !pInst) return;

    PFN_MSI_UI_HANDLER_W prev = pSetUI(msi_jump_ui_handler, 0xFFFFFFFFu, NULL);

    /* 1. Test MsiOpenPackageW with bare __builtin_longjmp out of INITIALIZE */
    g_msi_term_count = 0;
    g_msi_jump_next = 1;
    MsiCallArg a = { pOpen, pInst, 0 };
    int jumped = run_with_bare_jump(msi_do_call, &a);
    CHECK(jumped == 1, "H80-DLK-03 open_package did not jump");
    CHECK(msi_stack_canary_probe(pOpen) == 1, "H80-DLK-03 stack canary corrupted after open_package jump!");

    /* 2. Test MsiInstallProductW with bare __builtin_longjmp out of INITIALIZE */
    g_msi_jump_next = 1;
    a.do_install = 1;
    jumped = run_with_bare_jump(msi_do_call, &a);
    CHECK(jumped == 1, "H80-DLK-03 install_package_run did not jump");
    CHECK(msi_stack_canary_probe(pOpen) == 1, "H80-DLK-03 stack canary corrupted after install_package_run jump!");

    pSetUI(prev, 0, NULL);
}

/* =========================================================================
 * 4. H80-DLK-04 & H80-AV-04: Outer destroy() COM unwind across all 6 classes
 * ========================================================================= */
typedef struct FakeComObj FakeComObj;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(FakeComObj *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(FakeComObj *);
    ULONG   (WINAPI *Release)(FakeComObj *);
    /* Extra stub slots for IDispatch / IAVIStream / IWSD* / ID3D11Device */
    HRESULT (WINAPI *Extra[12])(FakeComObj *);
} FakeComVtbl;

struct FakeComObj {
    const FakeComVtbl *lpVtbl;
    volatile LONG refs;
    volatile LONG release_calls;
    int jump_on_release;
};

static HRESULT WINAPI fake_qi(FakeComObj *self, REFIID riid, void **out)
{
    (void)riid;
    if (!out) return E_POINTER;
    InterlockedIncrement(&self->refs);
    *out = self;
    return S_OK;
}
static ULONG WINAPI fake_addref(FakeComObj *self)
{
    return (ULONG)InterlockedIncrement(&self->refs);
}
static ULONG WINAPI fake_release(FakeComObj *self)
{
    InterlockedIncrement(&self->release_calls);
    LONG r = InterlockedDecrement(&self->refs);
    if (self->jump_on_release && g_jump_armed) {
        g_jump_armed = 0;
        __builtin_longjmp(g_jb, 1);
    }
    return (ULONG)(r > 0 ? r : 0);
}
static HRESULT WINAPI fake_extra(FakeComObj *self)
{
    (void)self;
    return E_NOTIMPL;
}

static const FakeComVtbl g_fake_vtbl = {
    fake_qi, fake_addref, fake_release,
    { fake_extra, fake_extra, fake_extra, fake_extra, fake_extra, fake_extra,
      fake_extra, fake_extra, fake_extra, fake_extra, fake_extra, fake_extra }
};

static void fake_init(FakeComObj *o, int jump)
{
    o->lpVtbl = &g_fake_vtbl;
    o->refs = 1;
    o->release_calls = 0;
    o->jump_on_release = jump;
}

static void release_unk_call(void *p)
{
    IUnknown *u = (IUnknown *)p;
    u->lpVtbl->Release(u);
}

/* Trigger tt_undo_left() / tt_undo_grow() drain cleanly from guest code */
static void drain_pending_undos(void)
{
    g_jump_armed = 0;
    EnumWindows(enum_jump_cb, 0);
}

/* 4a. ADsSecurityDescriptorObj (activeds.dll) */
typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetTypeInfoCount)(void *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(void *, UINT, DWORD, void **);
    HRESULT (WINAPI *GetIDsOfNames)(void *, REFIID, WCHAR **, UINT, DWORD, LONG *);
    HRESULT (WINAPI *Invoke)(void *, LONG, REFIID, DWORD, WORD, void *, void *, void *, UINT *);
    HRESULT (WINAPI *get_Revision)(void *, LONG *);
    HRESULT (WINAPI *put_Revision)(void *, LONG);
    HRESULT (WINAPI *get_Control)(void *, LONG *);
    HRESULT (WINAPI *put_Control)(void *, LONG);
    HRESULT (WINAPI *get_Owner)(void *, WCHAR **);
    HRESULT (WINAPI *put_Owner)(void *, WCHAR *);
    HRESULT (WINAPI *get_OwnerDefaulted)(void *, SHORT *);
    HRESULT (WINAPI *put_OwnerDefaulted)(void *, SHORT);
    HRESULT (WINAPI *get_Group)(void *, WCHAR **);
    HRESULT (WINAPI *put_Group)(void *, WCHAR *);
    HRESULT (WINAPI *get_GroupDefaulted)(void *, SHORT *);
    HRESULT (WINAPI *put_GroupDefaulted)(void *, SHORT);
    HRESULT (WINAPI *get_DiscretionaryAcl)(void *, void **);
    HRESULT (WINAPI *put_DiscretionaryAcl)(void *, void *);
    HRESULT (WINAPI *get_DaclDefaulted)(void *, SHORT *);
    HRESULT (WINAPI *put_DaclDefaulted)(void *, SHORT);
    HRESULT (WINAPI *get_SystemAcl)(void *, void **);
    HRESULT (WINAPI *put_SystemAcl)(void *, void *);
} IADsSD_Vtbl;
typedef struct { const IADsSD_Vtbl *lpVtbl; } IADsSD_Obj;

static void test_h80_dlk_04_activeds(void)
{
    HMODULE h = LoadLibraryW(L"activeds.dll");
    if (!h) { CHECK(0, "LoadLibrary(activeds.dll) failed"); return; }
    typedef HRESULT (WINAPI *PFN_Conv)(LPCWSTR, void *, DWORD, const BYTE *, DWORD, VARIANT *);
    PFN_Conv pConv = (PFN_Conv)(void *)GetProcAddress(h, "ConvertSecDescriptorToVariant");
    if (!pConv) { CHECK(0, "ConvertSecDescriptorToVariant missing"); return; }

    /* Minimal valid self-relative SECURITY_DESCRIPTOR (20 bytes) */
    BYTE sd[20];
    memset(sd, 0, sizeof(sd));
    sd[0] = 1; /* Revision */
    sd[2] = 0x00; sd[3] = 0x80; /* SE_SELF_RELATIVE */
    VARIANT var;
    memset(&var, 0, sizeof(var));
    HRESULT hr = pConv(NULL, NULL, 0, sd, sizeof(sd), &var);
    CHECK(hr == S_OK && var.vt == VT_DISPATCH && var.pdispVal != NULL,
          "H80-DLK-04 activeds ConvertSecDescriptorToVariant hr=0x%lx", (unsigned long)hr);
    if (hr != S_OK || !var.pdispVal) return;

    IADsSD_Obj *obj = (IADsSD_Obj *)var.pdispVal;
    FakeComObj dacl, sacl;
    fake_init(&dacl, 1);
    fake_init(&sacl, 0);
    CHECK(obj->lpVtbl->put_DiscretionaryAcl(obj, &dacl) == S_OK, "H80-DLK-04 put_DiscretionaryAcl");
    CHECK(obj->lpVtbl->put_SystemAcl(obj, &sacl) == S_OK, "H80-DLK-04 put_SystemAcl");

    g_jump_armed = 1;
    int jumped = run_with_bare_jump(release_unk_call, obj);
    CHECK(jumped == 1, "H80-DLK-04 ADsSecurityDescriptorObj did not jump");
    drain_pending_undos();
    CHECK(dacl.release_calls == 1 && sacl.release_calls == 1,
          "H80-DLK-04 ADsSecurityDescriptorObj dacl_rel=%ld sacl_rel=%ld (want 1,1)",
          (long)dacl.release_calls, (long)sacl.release_calls);
}

/* 4b. WsdUdpMsgParamsImpl & WsdHttpMsgParamsImpl (wsdapi.dll) */
typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetLocalAddress)(void *, void **);
    HRESULT (WINAPI *SetLocalAddress)(void *, void *);
    HRESULT (WINAPI *GetRemoteAddress)(void *, void **);
    HRESULT (WINAPI *SetRemoteAddress)(void *, void *);
    HRESULT (WINAPI *GetLowerParameters)(void *, void **);
    HRESULT (WINAPI *SetInboundHttpHeaders)(void *, const WCHAR *);
    HRESULT (WINAPI *GetInboundHttpHeaders)(void *, const WCHAR **);
    HRESULT (WINAPI *SetOutboundHttpHeaders)(void *, const WCHAR *);
    HRESULT (WINAPI *GetOutboundHttpHeaders)(void *, const WCHAR **);
    HRESULT (WINAPI *SetID)(void *, const WCHAR *);
    HRESULT (WINAPI *GetID)(void *, const WCHAR **);
    HRESULT (WINAPI *SetContext)(void *, void *);
    HRESULT (WINAPI *GetContext)(void *, void **);
} IWSDParams_Vtbl;
typedef struct { const IWSDParams_Vtbl *lpVtbl; } IWSDParams_Obj;

static void test_h80_dlk_04_wsd(void)
{
    HMODULE h = LoadLibraryW(L"wsdapi.dll");
    if (!h) { CHECK(0, "LoadLibrary(wsdapi.dll) failed"); return; }
    typedef HRESULT (WINAPI *PFN_CreateParams)(void **);
    PFN_CreateParams pUdp = (PFN_CreateParams)(void *)GetProcAddress(h, "WSDCreateUdpMessageParameters");
    PFN_CreateParams pHttp = (PFN_CreateParams)(void *)GetProcAddress(h, "WSDCreateHttpMessageParameters");
    CHECK(pUdp && pHttp, "H80-DLK-04 wsdapi exports missing");

    if (pUdp) {
        IWSDParams_Obj *up = NULL;
        CHECK(pUdp((void **)&up) == S_OK && up != NULL, "H80-DLK-04 WSDCreateUdpMessageParameters");
        if (up) {
            FakeComObj loc, rem;
            fake_init(&loc, 1);
            fake_init(&rem, 0);
            CHECK(up->lpVtbl->SetLocalAddress(up, &loc) == S_OK, "H80-DLK-04 udp SetLocalAddress");
            CHECK(up->lpVtbl->SetRemoteAddress(up, &rem) == S_OK, "H80-DLK-04 udp SetRemoteAddress");
            g_jump_armed = 1;
            int jumped = run_with_bare_jump(release_unk_call, up);
            CHECK(jumped == 1, "H80-DLK-04 WsdUdpMsgParamsImpl did not jump");
            drain_pending_undos();
            CHECK(loc.release_calls == 1 && rem.release_calls == 1,
                  "H80-DLK-04 WsdUdpMsgParamsImpl loc_rel=%ld rem_rel=%ld (want 1,1)",
                  (long)loc.release_calls, (long)rem.release_calls);
        }
    }

    if (pHttp) {
        IWSDParams_Obj *hp = NULL;
        CHECK(pHttp((void **)&hp) == S_OK && hp != NULL, "H80-DLK-04 WSDCreateHttpMessageParameters");
        if (hp) {
            FakeComObj loc, rem, ctx;
            fake_init(&loc, 1);
            fake_init(&rem, 0);
            fake_init(&ctx, 0);
            CHECK(hp->lpVtbl->SetLocalAddress(hp, &loc) == S_OK, "H80-DLK-04 http SetLocalAddress");
            CHECK(hp->lpVtbl->SetRemoteAddress(hp, &rem) == S_OK, "H80-DLK-04 http SetRemoteAddress");
            CHECK(hp->lpVtbl->SetContext(hp, &ctx) == S_OK, "H80-DLK-04 http SetContext");
            g_jump_armed = 1;
            int jumped = run_with_bare_jump(release_unk_call, hp);
            CHECK(jumped == 1, "H80-DLK-04 WsdHttpMsgParamsImpl did not jump");
            drain_pending_undos();
            CHECK(loc.release_calls == 1 && rem.release_calls == 1 && ctx.release_calls == 1,
                  "H80-DLK-04 WsdHttpMsgParamsImpl loc=%ld rem=%ld ctx=%ld (want 1,1,1)",
                  (long)loc.release_calls, (long)rem.release_calls, (long)ctx.release_calls);
        }
    }
}

/* 4c. TmpFileImpl (avifil32.dll) */
static void test_h80_dlk_04_avifil32(void)
{
    HMODULE h = LoadLibraryW(L"avifil32.dll");
    if (!h) { CHECK(0, "LoadLibrary(avifil32.dll) failed"); return; }
    typedef HRESULT (WINAPI *PFN_Make)(void **, int, void **);
    PFN_Make pMake = (PFN_Make)(void *)GetProcAddress(h, "AVIMakeFileFromStreams");
    if (!pMake) { CHECK(0, "AVIMakeFileFromStreams missing"); return; }

    FakeComObj s0, s1;
    /* TmpFileImpl pops from back() first, so s1 is released first! */
    fake_init(&s0, 0);
    fake_init(&s1, 1);
    void *pair[2] = { &s0, &s1 };
    IUnknown *tf = NULL;
    HRESULT hr = pMake((void **)&tf, 2, pair);
    CHECK(hr == S_OK && tf != NULL, "H80-DLK-04 AVIMakeFileFromStreams hr=0x%lx", (unsigned long)hr);
    if (!tf) return;

    g_jump_armed = 1;
    int jumped = run_with_bare_jump(release_unk_call, tf);
    CHECK(jumped == 1, "H80-DLK-04 TmpFileImpl did not jump");
    drain_pending_undos();
    CHECK(s1.release_calls == 1 && s0.release_calls == 1,
          "H80-DLK-04 TmpFileImpl s0_rel=%ld s1_rel=%ld (want 1,1)",
          (long)s0.release_calls, (long)s1.release_calls);
}

/* 4d. DeviceManager (mfplat.dll) */
typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *CloseDeviceHandle)(void *, HANDLE);
    HRESULT (WINAPI *GetVideoService)(void *, HANDLE, REFIID, void **);
    HRESULT (WINAPI *LockDevice)(void *, HANDLE, REFIID, void **, BOOL);
    HRESULT (WINAPI *OpenDeviceHandle)(void *, HANDLE *);
    HRESULT (WINAPI *ResetDevice)(void *, IUnknown *, UINT);
} IMFDXGIDevMgr_Vtbl;
typedef struct { const IMFDXGIDevMgr_Vtbl *lpVtbl; } IMFDXGIDevMgr_Obj;

static void test_h80_dlk_04_mfdxgi(void)
{
    HMODULE h = LoadLibraryW(L"mfplat.dll");
    if (!h) { CHECK(0, "LoadLibrary(mfplat.dll) failed"); return; }
    typedef HRESULT (WINAPI *PFN_Create)(UINT *, void **);
    PFN_Create pCreate = (PFN_Create)(void *)GetProcAddress(h, "MFCreateDXGIDeviceManager");
    if (!pCreate) { CHECK(0, "MFCreateDXGIDeviceManager missing"); return; }

    UINT tok = 0;
    IMFDXGIDevMgr_Obj *dm = NULL;
    HRESULT hr = pCreate(&tok, (void **)&dm);
    CHECK(hr == S_OK && dm != NULL, "H80-DLK-04 MFCreateDXGIDeviceManager hr=0x%lx", (unsigned long)hr);
    if (!dm) return;

    FakeComObj dev;
    fake_init(&dev, 1);
    hr = dm->lpVtbl->ResetDevice(dm, (IUnknown *)&dev, tok);
    CHECK(hr == S_OK, "H80-DLK-04 ResetDevice hr=0x%lx", (unsigned long)hr);

    g_jump_armed = 1;
    int jumped = run_with_bare_jump(release_unk_call, dm);
    CHECK(jumped == 1, "H80-DLK-04 DeviceManager did not jump");
    drain_pending_undos();
    CHECK(dev.release_calls == 1, "H80-DLK-04 DeviceManager dev_rel=%ld (want 1)", (long)dev.release_calls);
}

/* 4e. AxHostWindow (atl.dll) */
static void test_h80_dlk_04_atl(void)
{
    HMODULE h = LoadLibraryW(L"atl.dll");
    if (!h) { CHECK(0, "LoadLibrary(atl.dll) failed"); return; }
    typedef BOOL (WINAPI *PFN_Init)(void);
    typedef HRESULT (WINAPI *PFN_Attach)(IUnknown *, HWND, IUnknown **);
    PFN_Init pInit = (PFN_Init)(void *)GetProcAddress(h, "AtlAxWinInit");
    PFN_Attach pAttach = (PFN_Attach)(void *)GetProcAddress(h, "AtlAxAttachControl");
    if (!pInit || !pAttach) { CHECK(0, "ATL exports missing"); return; }

    pInit();
    HWND hw = CreateWindowExW(0, L"STATIC", L"", WS_POPUP, 0, 0, 16, 16, NULL, NULL, NULL, NULL);
    CHECK(hw != NULL, "H80-DLK-04 CreateWindowExW failed");
    if (!hw) return;

    FakeComObj ctrl;
    fake_init(&ctrl, 1);
    IUnknown *host = NULL;
    HRESULT hr = pAttach((IUnknown *)&ctrl, hw, &host);
    CHECK(hr == S_OK && host != NULL, "H80-DLK-04 AtlAxAttachControl hr=0x%lx", (unsigned long)hr);
    /* DestroyWindow detaches the host from g_ax_hosts so our `host` ref is the last ref! */
    DestroyWindow(hw);
    if (host) {
        g_jump_armed = 1;
        int jumped = run_with_bare_jump(release_unk_call, host);
        CHECK(jumped == 1, "H80-DLK-04 AxHostWindow did not jump");
        drain_pending_undos();
        CHECK(ctrl.release_calls >= 1, "H80-DLK-04 AxHostWindow ctrl_rel=%ld (want >=1)", (long)ctrl.release_calls);
    }
}

/* =========================================================================
 * 5. H80-DLK-05: redist.cpp multi-threaded missing trigger DLL fast path
 * ========================================================================= */
static DWORD WINAPI redist_load_thread(LPVOID arg)
{
    (void)arg;
    for (int i = 0; i < 4; i++) {
        HMODULE m = LoadLibraryW(L"__titania_h80_no_such_redist_dll__.dll");
        if (m) FreeLibrary(m);
    }
    return 0;
}

static void test_h80_dlk_05_redist(void)
{
    HANDLE th[2];
    th[0] = CreateThread(NULL, 0, redist_load_thread, NULL, 0, NULL);
    th[1] = CreateThread(NULL, 0, redist_load_thread, NULL, 0, NULL);
    for (int i = 0; i < 2; i++) {
        if (th[i]) {
            CHECK(WaitForSingleObject(th[i], 10000) == WAIT_OBJECT_0, "H80-DLK-05 thread %d hung", i);
            CloseHandle(th[i]);
        }
    }

    /* Review regression check: tt_redist_start called while holding the Windows loader lock
     * must NOT construct FgClaims' UnwindUndo (which would drain stale guest unwind callbacks
     * under the loader lock!). */
    HMODULE hnt = GetModuleHandleW(L"ntdll.dll");
    HMODULE hwsd = LoadLibraryW(L"wsdapi.dll");
    typedef LONG (WINAPI *PFN_LdrLock)(ULONG, ULONG *, ULONG_PTR *);
    typedef LONG (WINAPI *PFN_LdrUnlock)(ULONG, ULONG_PTR);
    typedef HRESULT (WINAPI *PFN_CreateParams)(void **);
    PFN_LdrLock pLock = hnt ? (PFN_LdrLock)(void *)GetProcAddress(hnt, "LdrLockLoaderLock") : NULL;
    PFN_LdrUnlock pUnlock = hnt ? (PFN_LdrUnlock)(void *)GetProcAddress(hnt, "LdrUnlockLoaderLock") : NULL;
    PFN_CreateParams pUdp = hwsd ? (PFN_CreateParams)(void *)GetProcAddress(hwsd, "WSDCreateUdpMessageParameters") : NULL;
    if (pLock && pUnlock && pUdp) {
        IWSDParams_Obj *up = NULL;
        if (pUdp((void **)&up) == S_OK && up) {
            FakeComObj loc, rem;
            fake_init(&loc, 1);
            fake_init(&rem, 0);
            up->lpVtbl->SetLocalAddress(up, &loc);
            up->lpVtbl->SetRemoteAddress(up, &rem);
            g_jump_armed = 1;
            int jumped = run_with_bare_jump(release_unk_call, up);
            CHECK(jumped == 1, "H80-DLK-05 loader-lock setup did not jump");
            ULONG_PTR cookie = 0;
            LONG st = pLock(0, NULL, &cookie);
            CHECK(st == 0, "H80-DLK-05 LdrLockLoaderLock st=0x%lx", (unsigned long)st);
            if (st == 0) {
                HMODULE m = LoadLibraryW(L"d3dx9_43.dll");
                if (m) FreeLibrary(m);
                pUnlock(0, cookie);
            }
            drain_pending_undos();
            CHECK(rem.release_calls == 1,
                  "H80-DLK-05 stale guest UnwindUndo did not drain cleanly: rem_rel=%ld",
                  (long)rem.release_calls);
        }
    }
}

int main(int argc, char **argv)
{
    if (argc >= 8 && !strcmp(argv[1], "--child-heir")) {
        return run_heir_child(argv[2], argv[3], argv[4], argv[5], argv[6], argv[7]);
    }

    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    test_h80_dlk_01_inherited_exit();
    test_h80_dlk_02_and_av04_registry();
    test_h80_dlk_03_msi_ui_unwind();
    test_h80_dlk_04_activeds();
    test_h80_dlk_04_wsd();
    test_h80_dlk_04_avifil32();
    test_h80_dlk_04_mfdxgi();
    test_h80_dlk_04_atl();
    test_h80_dlk_05_redist();

    CoUninitialize();

    if (g_fails == 0) {
        printf("TEST_H80_P1_DLK_1440 OK\n");
        return 0;
    }
    fprintf(stderr, "TEST_H80_P1_DLK_1440 FAILED (%ld errors)\n", (long)g_fails);
    return 1;
}
