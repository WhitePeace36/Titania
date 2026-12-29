/*
 * tests/wave_880a.c: Wave 880A regression tests
 *   1. NtProtectVirtualMemory / VirtualProtect / WriteProcessMemory on x64 and i386 (non-LAA):
 *      host-stack &old in internal tt_virtual_protect_nt vs user-pointer probing in guest APIs.
 *   2. cfgmgr32_ext, kernelbase_state_ext, shcore_ext: pthread_mutex_t + CLOCK_MONOTONIC condvar
 *      and Class B lock-free guest pointer handling (no mutex wedge on bad/read-only guest pointers).
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: ", __FILE__, __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, " (gle=%lu)\n", (unsigned long)GetLastError()); \
        g_fail++; \
    } \
} while (0)

typedef LONG NTSTATUS;
typedef NTSTATUS (NTAPI *pNtProtectVirtualMemory)(HANDLE, PVOID *, PSIZE_T, ULONG, PULONG);

static void test_vm_protect(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pNtProtectVirtualMemory fnNtProt = (pNtProtectVirtualMemory)GetProcAddress(nt, "NtProtectVirtualMemory");
    CHECK(fnNtProt != NULL, "GetProcAddress(NtProtectVirtualMemory)");
    if (!fnNtProt) return;

    BYTE *pg = (BYTE *)VirtualAlloc(NULL, 0x2000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(pg != NULL, "VirtualAlloc 2 pages");
    if (!pg) return;
    pg[0] = 0x5A;
    pg[0x1000] = 0xA5;

    /* Make second page read-only to use as a read-only output pointer */
    DWORD ro_old = 0;
    CHECK(VirtualProtect(pg + 0x1000, 0x1000, PAGE_READONLY, &ro_old) && ro_old == PAGE_READWRITE,
          "VirtualProtect setup RO page");

    /* 1. NtProtectVirtualMemory with valid guest pointers (exercises internal host-stack &o on i386 non-LAA) */
    PVOID base = pg;
    SIZE_T sz = 0x1000;
    ULONG old_nt = 0;
    NTSTATUS st = fnNtProt(GetCurrentProcess(), &base, &sz, PAGE_READONLY, &old_nt);
    CHECK(st == 0 && old_nt == PAGE_READWRITE && base == pg && sz == 0x1000,
          "NtProtectVirtualMemory RW->RO st=0x%lx old=0x%lx", (unsigned long)st, (unsigned long)old_nt);

    MEMORY_BASIC_INFORMATION mbi;
    memset(&mbi, 0, sizeof mbi);
    CHECK(VirtualQuery(pg, &mbi, sizeof mbi) == sizeof mbi && mbi.Protect == PAGE_READONLY,
          "VirtualQuery confirms PAGE_READONLY (got 0x%lx)", (unsigned long)mbi.Protect);

    /* 2. NtProtectVirtualMemory with NULL old -> STATUS_ACCESS_VIOLATION, protection unchanged */
    base = pg; sz = 0x1000;
    st = fnNtProt(GetCurrentProcess(), &base, &sz, PAGE_READWRITE, NULL);
    CHECK(st == (NTSTATUS)0xC0000005, "NtProtectVirtualMemory NULL old -> 0xC0000005 (got 0x%lx)", (unsigned long)st);

    /* 3. NtProtectVirtualMemory with read-only old -> STATUS_ACCESS_VIOLATION, protection unchanged */
    base = pg; sz = 0x1000;
    st = fnNtProt(GetCurrentProcess(), &base, &sz, PAGE_READWRITE, (ULONG *)(pg + 0x1000));
    CHECK(st == (NTSTATUS)0xC0000005, "NtProtectVirtualMemory RO old -> 0xC0000005 (got 0x%lx)", (unsigned long)st);
    CHECK(VirtualQuery(pg, &mbi, sizeof mbi) == sizeof mbi && mbi.Protect == PAGE_READONLY,
          "protection still PAGE_READONLY after failed NtProtectVirtualMemory");

    /* 4. WriteProcessMemory onto PAGE_EXECUTE_READ page (exercises internal tt_virtual_protect host-stack &old) */
    base = pg; sz = 0x1000; old_nt = 0;
    st = fnNtProt(GetCurrentProcess(), &base, &sz, PAGE_EXECUTE_READ, &old_nt);
    CHECK(st == 0 && old_nt == PAGE_READONLY, "NtProtectVirtualMemory RO->RX st=0x%lx old=0x%lx",
          (unsigned long)st, (unsigned long)old_nt);
    BYTE payload = 0x3C;
    SIZE_T written = 0;
    CHECK(WriteProcessMemory(GetCurrentProcess(), pg, &payload, 1, &written) && written == 1 && pg[0] == 0x3C,
          "WriteProcessMemory onto RX page succeeded");

    /* 5. Restore RW via NtProtectVirtualMemory */
    base = pg; sz = 0x1000; old_nt = 0;
    st = fnNtProt(GetCurrentProcess(), &base, &sz, PAGE_READWRITE, &old_nt);
    CHECK(st == 0 && old_nt == PAGE_EXECUTE_READ, "NtProtectVirtualMemory RX->RW st=0x%lx old=0x%lx",
          (unsigned long)st, (unsigned long)old_nt);

    /* 6. VirtualProtect with NULL old and read-only old -> FALSE / ERROR_NOACCESS, page unchanged */
    SetLastError(0);
    CHECK(!VirtualProtect(pg, 0x1000, PAGE_READONLY, NULL) && GetLastError() == ERROR_NOACCESS,
          "VirtualProtect NULL old -> ERROR_NOACCESS");
    SetLastError(0);
    CHECK(!VirtualProtect(pg, 0x1000, PAGE_READONLY, (DWORD *)(pg + 0x1000)) && GetLastError() == ERROR_NOACCESS,
          "VirtualProtect RO old -> ERROR_NOACCESS");
    CHECK(VirtualQuery(pg, &mbi, sizeof mbi) == sizeof mbi && mbi.Protect == PAGE_READWRITE,
          "protection still PAGE_READWRITE after failed VirtualProtect");

    /* 7. VirtualProtect with old inside the page being turned RO -> succeeds cleanly */
    CHECK(VirtualProtect(pg, 0x1000, PAGE_READONLY, (DWORD *)pg),
          "VirtualProtect self-page RO succeeds");
    CHECK(VirtualQuery(pg, &mbi, sizeof mbi) == sizeof mbi && mbi.Protect == PAGE_READONLY,
          "self-page now PAGE_READONLY");

    VirtualFree(pg, 0, MEM_RELEASE);
}

typedef DWORD (WINAPI *pCM_Locate_DevNodeW)(DWORD *, const WCHAR *, ULONG);
typedef DWORD (WINAPI *pCM_Add_Empty_Log_Conf)(DWORD_PTR *, DWORD, ULONG, ULONG);
typedef DWORD (WINAPI *pCM_Add_Res_Des)(DWORD_PTR *, DWORD_PTR, ULONG, const void *, ULONG, ULONG);
typedef DWORD (WINAPI *pCM_Get_Res_Des_Data)(DWORD_PTR, void *, ULONG, ULONG);
typedef DWORD (WINAPI *pCM_Free_Res_Des_Handle)(DWORD_PTR);
typedef DWORD (WINAPI *pCM_Free_Log_Conf)(DWORD_PTR, ULONG);
typedef DWORD (WINAPI *pCM_Free_Log_Conf_Handle)(DWORD_PTR);

struct cm_thread_arg {
    pCM_Get_Res_Des_Data fn_get;
    DWORD_PTR rd;
    DWORD cr;
    BYTE out[16];
};

static DWORD WINAPI cm_worker_thread(LPVOID p)
{
    struct cm_thread_arg *a = (struct cm_thread_arg *)p;
    a->cr = a->fn_get(a->rd, a->out, sizeof a->out, 0);
    return 0;
}

static void test_cfgmgr32_fault_safety(void)
{
    HMODULE cm = LoadLibraryA("cfgmgr32.dll");
    CHECK(cm != NULL, "LoadLibrary(cfgmgr32.dll)");
    if (!cm) return;

    pCM_Locate_DevNodeW fnLocate = (pCM_Locate_DevNodeW)GetProcAddress(cm, "CM_Locate_DevNodeW");
    pCM_Add_Empty_Log_Conf fnAddLc = (pCM_Add_Empty_Log_Conf)GetProcAddress(cm, "CM_Add_Empty_Log_Conf");
    pCM_Add_Res_Des fnAddRd = (pCM_Add_Res_Des)GetProcAddress(cm, "CM_Add_Res_Des");
    pCM_Get_Res_Des_Data fnGetData = (pCM_Get_Res_Des_Data)GetProcAddress(cm, "CM_Get_Res_Des_Data");
    pCM_Free_Res_Des_Handle fnFreeRdH = (pCM_Free_Res_Des_Handle)GetProcAddress(cm, "CM_Free_Res_Des_Handle");
    pCM_Free_Log_Conf fnFreeLc = (pCM_Free_Log_Conf)GetProcAddress(cm, "CM_Free_Log_Conf");
    pCM_Free_Log_Conf_Handle fnFreeLcH = (pCM_Free_Log_Conf_Handle)GetProcAddress(cm, "CM_Free_Log_Conf_Handle");
    CHECK(fnLocate && fnAddLc && fnAddRd && fnGetData && fnFreeRdH && fnFreeLc && fnFreeLcH,
          "cfgmgr32 exports present");
    if (!fnLocate || !fnAddLc || !fnAddRd || !fnGetData) return;

    DWORD dn = 0;
    CHECK(fnLocate(&dn, NULL, 0) == 0 && dn != 0, "CM_Locate_DevNodeW root");
    DWORD_PTR lc = 0, rd = 0;
    CHECK(fnAddLc(&lc, dn, 1000, 1 /* ALLOC_LOG_CONF */) == 0 && lc != 0, "CM_Add_Empty_Log_Conf");

    BYTE ro_dummy[16];
    for (int i = 0; i < 16; i++) ro_dummy[i] = (BYTE)(0x20 + i);
    CHECK(fnAddRd(&rd, lc, 1 /* ResType_Mem */, ro_dummy, 16, 0) == 0 && rd != 0, "CM_Add_Res_Des");

    /* Allocate a PAGE_READONLY page for fault-safety probes */
    void *ro = VirtualAlloc(NULL, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(ro != NULL, "VirtualAlloc RO page");
    if (ro) {
        /* Bad/RO buffers must return CR_INVALID_POINTER (0x03) without wedging g_lc_lock */
        CHECK(fnGetData(rd, ro, 16, 0) == 3 /* CR_INVALID_POINTER */, "CM_Get_Res_Des_Data RO buf -> CR_INVALID_POINTER");
        CHECK(fnGetData(rd, (void *)(uintptr_t)0x1000, 16, 0) == 3 /* CR_INVALID_POINTER */, "CM_Get_Res_Des_Data unmapped -> CR_INVALID_POINTER");
        CHECK(fnAddRd((DWORD_PTR *)ro, lc, 1, ro_dummy, 16, 0) == 3, "CM_Add_Res_Des RO out -> CR_INVALID_POINTER");
        CHECK(fnAddRd(NULL, lc, 1, (const void *)(uintptr_t)0x1000, 16, 0) == 3, "CM_Add_Res_Des unmapped src -> CR_INVALID_POINTER");
        VirtualFree(ro, 0, MEM_RELEASE);
    }

    /* Concurrent worker thread must acquire g_lc_lock cleanly (not wedged) */
    struct cm_thread_arg arg;
    memset(&arg, 0, sizeof arg);
    arg.fn_get = fnGetData;
    arg.rd = rd;
    HANDLE th = CreateThread(NULL, 0, cm_worker_thread, &arg, 0, NULL);
    CHECK(th != NULL, "CreateThread cm_worker_thread");
    if (th) {
        CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "cm_worker_thread did not deadlock");
        CloseHandle(th);
        CHECK(arg.cr == 0 && memcmp(arg.out, ro_dummy, 16) == 0, "CM_Get_Res_Des_Data worker round-trip");
    }

    fnFreeRdH(rd);
    fnFreeLc(lc, 0);
    fnFreeLcH(lc);
    FreeLibrary(cm);
}

typedef HANDLE (WINAPI *pTestCreate)(DWORD, DWORD, DWORD, DWORD, const void *, void *);
typedef HANDLE (WINAPI *pTestOpen)(DWORD, DWORD, DWORD, DWORD *, void *);
typedef void   (WINAPI *pTestClose)(HANDLE);
typedef HANDLE (WINAPI *pOpenStateExplicit)(HANDLE, const WCHAR *);
typedef BOOL   (WINAPI *pCloseState)(HANDLE);
typedef HANDLE (WINAPI *pCreateStateLock)(HANDLE);
typedef BOOL   (WINAPI *pAcquireStateLock)(HANDLE, DWORD, DWORD);
typedef BOOL   (WINAPI *pReleaseStateLock)(HANDLE);
typedef BOOL   (WINAPI *pCloseStateLock)(HANDLE);

struct state_lock_arg {
    pAcquireStateLock fn_acq;
    HANDLE hlock;
    BOOL ok;
    DWORD err;
};

static DWORD WINAPI state_lock_contender(LPVOID p)
{
    struct state_lock_arg *a = (struct state_lock_arg *)p;
    SetLastError(0);
    a->ok = a->fn_acq(a->hlock, 40, 0);
    a->err = GetLastError();
    return 0;
}

static void test_kernelbase_state(void)
{
    HMODULE kb = GetModuleHandleA("kernelbase.dll");
    CHECK(kb != NULL, "GetModuleHandleA(kernelbase.dll)");
    if (!kb) return;

    pTestCreate fnTestCreate = (pTestCreate)GetProcAddress(kb, "TestCreate");
    pTestOpen   fnTestOpen   = (pTestOpen)GetProcAddress(kb, "TestOpen");
    pTestClose  fnTestClose  = (pTestClose)GetProcAddress(kb, "TestClose");
    CHECK(fnTestCreate && fnTestOpen && fnTestClose, "kernelbase Test* exports present");
    if (fnTestCreate && fnTestOpen && fnTestClose) {
        BYTE g1[16] = {0}, g2[16] = {0};
        HANDLE ht = fnTestCreate(0x880A01u, 0, 0, 0, NULL, g1);
        CHECK(ht != NULL, "TestCreate");
        void *ro = VirtualAlloc(NULL, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
        if (ro) {
            /* Must not fault or wedge g_test_lock */
            HANDLE hro = fnTestOpen(0x880A01u, 0, 0, NULL, ro);
            CHECK(hro == ht, "TestOpen with RO guidOut safe");
            HANDLE hbad = fnTestOpen(0x880A01u, 0, 0, NULL, (void *)(uintptr_t)0x1000);
            CHECK(hbad == ht, "TestOpen with unmapped guidOut safe");
            VirtualFree(ro, 0, MEM_RELEASE);
        }
        HANDLE hok = fnTestOpen(0x880A01u, 0, 0, NULL, g2);
        CHECK(hok == ht && memcmp(g1, g2, 16) == 0, "TestOpen valid guidOut after RO probe");
        fnTestClose(ht);
    }

    /* CLOCK_MONOTONIC pthread_cond_timedwait in AcquireStateLock */
    pOpenStateExplicit fnOpenSt = (pOpenStateExplicit)GetProcAddress(kb, "OpenStateExplicit");
    pCloseState        fnCloseSt = (pCloseState)GetProcAddress(kb, "CloseState");
    pCreateStateLock   fnCreateLk = (pCreateStateLock)GetProcAddress(kb, "CreateStateLock");
    pAcquireStateLock  fnAcqLk = (pAcquireStateLock)GetProcAddress(kb, "AcquireStateLock");
    pReleaseStateLock  fnRelLk = (pReleaseStateLock)GetProcAddress(kb, "ReleaseStateLock");
    pCloseStateLock    fnCloseLk = (pCloseStateLock)GetProcAddress(kb, "CloseStateLock");
    CHECK(fnOpenSt && fnCloseSt && fnCreateLk && fnAcqLk && fnRelLk && fnCloseLk, "StateLock exports present");
    if (fnOpenSt && fnCloseSt && fnCreateLk && fnAcqLk && fnRelLk && fnCloseLk) {
        HANDLE hst = fnOpenSt(NULL, L"Titania.Wave880A_1234567890abc");
        CHECK(hst != NULL, "OpenStateExplicit");
        if (hst) {
            HANDLE hlk = fnCreateLk(hst);
            CHECK(hlk != NULL, "CreateStateLock");
            if (hlk) {
                CHECK(fnAcqLk(hlk, 1000, 0), "AcquireStateLock owner");
                struct state_lock_arg arg = { fnAcqLk, hlk, TRUE, 0 };
                HANDLE th = CreateThread(NULL, 0, state_lock_contender, &arg, 0, NULL);
                CHECK(th != NULL, "CreateThread state_lock_contender");
                if (th) {
                    CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "contender finished");
                    CloseHandle(th);
                    CHECK(!arg.ok && arg.err == ERROR_TIMEOUT,
                          "AcquireStateLock timedwait -> ERROR_TIMEOUT (ok=%d err=%lu)", arg.ok, (unsigned long)arg.err);
                }
                CHECK(fnRelLk(hlk), "ReleaseStateLock");
                CHECK(fnCloseLk(hlk), "CloseStateLock");
            }
            CHECK(fnCloseSt(hst), "CloseState");
        }
    }
}

typedef HRESULT (WINAPI *pRegScaleEv)(HANDLE, DWORD_PTR *);
typedef HRESULT (WINAPI *pUnregScaleEv)(DWORD_PTR);
typedef UINT32  (WINAPI *pGetFeat)(UINT32, UINT32);
typedef void    (WINAPI *pRecFeat)(UINT32, UINT32, UINT32, const char *);

static void test_shcore_fault_safety(void)
{
    HMODULE sc = LoadLibraryA("shcore.dll");
    CHECK(sc != NULL, "LoadLibrary(shcore.dll)");
    if (!sc) return;

    pRegScaleEv   fnReg = (pRegScaleEv)GetProcAddress(sc, "RegisterScaleChangeEvent");
    pUnregScaleEv fnUnreg = (pUnregScaleEv)GetProcAddress(sc, "UnregisterScaleChangeEvent");
    pGetFeat      fnGetF = (pGetFeat)GetProcAddress(sc, "GetFeatureEnabledState");
    pRecFeat      fnRecF = (pRecFeat)GetProcAddress(sc, "RecordFeatureUsage");
    CHECK(fnReg && fnUnreg && fnGetF && fnRecF, "shcore exports present");
    if (fnReg && fnUnreg) {
        HANDLE ev = CreateEventA(NULL, FALSE, FALSE, NULL);
        void *ro = VirtualAlloc(NULL, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
        if (ev && ro) {
            CHECK(fnReg(ev, (DWORD_PTR *)ro) == E_POINTER, "RegisterScaleChangeEvent RO cookie -> E_POINTER");
            DWORD_PTR cookie = 0;
            CHECK(fnReg(ev, &cookie) == S_OK && cookie != 0, "RegisterScaleChangeEvent valid after RO");
            CHECK(fnUnreg(cookie) == S_OK, "UnregisterScaleChangeEvent");
        }
        if (ro) VirtualFree(ro, 0, MEM_RELEASE);
        if (ev) CloseHandle(ev);
    }
    if (fnGetF && fnRecF) {
        fnRecF(0x880A, 1, 1, (const char *)(uintptr_t)0x1000);
        CHECK(fnGetF(0x880A, 0) == 0, "GetFeatureEnabledState after bad origin_name");
    }
    FreeLibrary(sc);
}

int main(void)
{
    test_vm_protect();
    test_cfgmgr32_fault_safety();
    test_kernelbase_state();
    test_shcore_fault_safety();
    if (g_fail) {
        fprintf(stderr, "WAVE_880A FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("WAVE_880A OK\n");
    return 0;
}
