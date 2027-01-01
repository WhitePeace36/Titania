/* Regression test for Bug Hunt 69 P3 misc fixes + msvcrt signal_console_register_cold:
 *  1. util/secureboot.h + ntdll_sysadmin_syscalls: atomic tt_efi_is_uefi/tt_efi_has_efivars (0 __cxa_guard_acquire)
 *  2. Contended futex-wake helpers (RegRwLock, vm_busy_wake_ms, iocp ms_futex_wake, FastRwLock rd/wr unlock slow)
 *  3. d2d1.cpp: inline sincos/tan + TT_NOSP + redundant tt_mem_writable removal (D2D1MakeRotateMatrix/Skew/Invert/SinCos/Tan)
 *  4. kernel32_vm.cpp: NoStop around open("/proc/self/maps") -> g_high_seal.fd + VM TerminateThread resilience
 *  5. msvcrt.cpp: signal_console_register_cold cached SetConsoleCtrlHandler + MT first-registration safety
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

typedef struct { float x, y; } MY_D2D_PT;
typedef struct { float _11, _12, _21, _22, _31, _32; } MY_D2D_MAT;

typedef LONG (WINAPI *PFN_NtEnumBoot)(void *, ULONG *);
typedef LONG (WINAPI *PFN_NtQueryBootOpt)(void *, ULONG *);
typedef LONG (WINAPI *PFN_NtQueryBootOrd)(ULONG *, ULONG *);
typedef LONG (WINAPI *PFN_NtSetBootOrd)(const ULONG *, ULONG);
typedef LONG (WINAPI *PFN_NtEnumDrv)(void *, ULONG *);
typedef BOOL (WINAPI *PFN_GetFirmwareType)(ULONG *);

static volatile LONG g_efi_ready = 0;
static volatile LONG g_efi_bad = 0;
static ULONG g_efi_fw_expected = 0;

static DWORD WINAPI efi_worker(LPVOID arg)
{
    HMODULE nt = (HMODULE)arg;
    PFN_NtEnumBoot pEnumBoot = (PFN_NtEnumBoot)(void *)GetProcAddress(nt, "NtEnumerateBootEntries");
    PFN_NtQueryBootOpt pQueryOpt = (PFN_NtQueryBootOpt)(void *)GetProcAddress(nt, "NtQueryBootOptions");
    PFN_NtQueryBootOrd pQueryOrd = (PFN_NtQueryBootOrd)(void *)GetProcAddress(nt, "NtQueryBootEntryOrder");
    PFN_NtSetBootOrd pSetOrd = (PFN_NtSetBootOrd)(void *)GetProcAddress(nt, "NtSetBootEntryOrder");
    PFN_NtEnumDrv pEnumDrv = (PFN_NtEnumDrv)(void *)GetProcAddress(nt, "NtEnumerateDriverEntries");
    PFN_GetFirmwareType pFw = (PFN_GetFirmwareType)(void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "GetFirmwareType");

    while (!InterlockedCompareExchange(&g_efi_ready, 0, 0)) Sleep(0);
    for (int i = 0; i < 64; i++) {
        ULONG fw = 0;
        if (pFw && (!pFw(&fw) || fw != g_efi_fw_expected))
            InterlockedIncrement(&g_efi_bad);
        ULONG len = 0;
        if (pEnumBoot) {
            LONG st = pEnumBoot(NULL, &len);
            if (st != (LONG)0xC0000061 && st != (LONG)0xC0000002 && st != 0 && st != (LONG)0xC0000023)
                InterlockedIncrement(&g_efi_bad);
        }
        if (pQueryOpt) {
            len = 0;
            LONG st = pQueryOpt(NULL, &len);
            if (st != (LONG)0xC0000061 && st != (LONG)0xC0000002 && st != 0 && st != (LONG)0xC0000023)
                InterlockedIncrement(&g_efi_bad);
        }
        if (pQueryOrd) {
            len = 0;
            LONG st = pQueryOrd(NULL, &len);
            if (st != (LONG)0xC0000061 && st != (LONG)0xC0000002 && st != 0 && st != (LONG)0xC0000023)
                InterlockedIncrement(&g_efi_bad);
        }
        if (pSetOrd) {
            ULONG id = 0;
            LONG st = pSetOrd(&id, 1);
            if (st != (LONG)0xC0000061 && st != (LONG)0xC0000002 && st != (LONG)0xC0000022)
                InterlockedIncrement(&g_efi_bad);
        }
        if (pEnumDrv) {
            len = 0;
            LONG st = pEnumDrv(NULL, &len);
            if (st != (LONG)0xC0000061 && st != (LONG)0xC0000002 && st != 0 && st != (LONG)0xC0000023)
                InterlockedIncrement(&g_efi_bad);
        }
    }
    return 0;
}

static void test_efi_atomic_cache(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    PFN_GetFirmwareType pFw = (PFN_GetFirmwareType)(void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "GetFirmwareType");
    CHECK(nt != NULL && pFw != NULL, "ntdll / GetFirmwareType");
    if (!nt || !pFw) return;
    CHECK(pFw(&g_efi_fw_expected) && (g_efi_fw_expected == 1 || g_efi_fw_expected == 2),
          "GetFirmwareType valid (%lu)", g_efi_fw_expected);
    HANDLE th[4];
    for (int i = 0; i < 4; i++)
        th[i] = CreateThread(NULL, 0, efi_worker, nt, 0, NULL);
    InterlockedExchange(&g_efi_ready, 1);
    WaitForMultipleObjects(4, th, TRUE, 10000);
    for (int i = 0; i < 4; i++) CloseHandle(th[i]);
    CHECK(g_efi_bad == 0, "EFI concurrent cache checks had %ld failures", g_efi_bad);
}

/* 2. Contended futex-wake helpers: RegRwLock, vm_busy_wake_ms, iocp ms_futex_wake, FastRwLock */
static volatile LONG g_stop = 0;
static HKEY g_reg_key = NULL;
static volatile LONG g_reg_bad = 0;

static DWORD WINAPI reg_writer(LPVOID arg)
{
    (void)arg;
    for (DWORD i = 0; i < 200; i++) {
        DWORD v = i;
        if (RegSetValueExW(g_reg_key, L"Val", 0, REG_DWORD, (const BYTE *)&v, sizeof v) != ERROR_SUCCESS)
            InterlockedIncrement(&g_reg_bad);
    }
    InterlockedExchange(&g_stop, 1);
    return 0;
}
static DWORD WINAPI reg_reader(LPVOID arg)
{
    (void)arg;
    while (!InterlockedCompareExchange(&g_stop, 0, 0)) {
        DWORD v = 0, sz = sizeof v, ty = 0;
        LONG r = RegQueryValueExW(g_reg_key, L"Val", NULL, &ty, (BYTE *)&v, &sz);
        if (r != ERROR_SUCCESS && r != ERROR_FILE_NOT_FOUND)
            InterlockedIncrement(&g_reg_bad);
    }
    return 0;
}

static void *g_vm_buf = NULL;
static const SIZE_T g_vm_sz = 256 * 1024; /* > 64 KiB to exercise vm_should_offlock_locked / vm_busy_wake_ms */

static DWORD WINAPI vm_prot_worker(LPVOID arg)
{
    (void)arg;
    for (int i = 0; i < 120; i++) {
        DWORD oldp = 0;
        VirtualProtect(g_vm_buf, g_vm_sz, (i & 1) ? PAGE_READWRITE : PAGE_READONLY, &oldp);
    }
    return 0;
}

static DWORD WINAPI vm_query_worker(LPVOID arg)
{
    (void)arg;
    MEMORY_BASIC_INFORMATION mbi;
    for (int i = 0; i < 400; i++) {
        VirtualQuery(g_vm_buf, &mbi, sizeof mbi);
        volatile unsigned char b = *(const volatile unsigned char *)g_vm_buf;
        (void)b;
    }
    return 0;
}

static HANDLE g_iocp = NULL;
static volatile LONG g_iocp_got = 0;
static const int IOCP_ITEMS = 600;

static DWORD WINAPI iocp_prod(LPVOID arg)
{
    int base = (int)(intptr_t)arg;
    for (int i = 0; i < IOCP_ITEMS / 2; i++)
        PostQueuedCompletionStatus(g_iocp, (DWORD)(base + i), (ULONG_PTR)(base + i), NULL);
    return 0;
}
static DWORD WINAPI iocp_cons(LPVOID arg)
{
    (void)arg;
    for (;;) {
        DWORD bytes = 0;
        ULONG_PTR key = 0;
        LPOVERLAPPED ov = NULL;
        if (!GetQueuedCompletionStatus(g_iocp, &bytes, &key, &ov, 5000)) break;
        if (key == (ULONG_PTR)-1) break;
        InterlockedIncrement(&g_iocp_got);
    }
    return 0;
}

static volatile LONG g_atom_stop = 0;
static volatile LONG g_atom_bad = 0;

static DWORD WINAPI atom_writer(LPVOID arg)
{
    int id = (int)(intptr_t)arg;
    WCHAR name[64];
    for (int i = 0; i < 300; i++) {
        swprintf(name, 64, L"h69_p3_atom_%d_%d", id, i & 31);
        ATOM a = AddAtomW(name);
        if (!a) InterlockedIncrement(&g_atom_bad);
        else DeleteAtom(a);
    }
    return 0;
}
static DWORD WINAPI atom_reader(LPVOID arg)
{
    (void)arg;
    while (!InterlockedCompareExchange(&g_atom_stop, 0, 0)) {
        FindAtomW(L"h69_p3_atom_0_0");
        FindAtomW(L"h69_p3_atom_1_7");
    }
    return 0;
}

static void test_contended_futex_wakes(void)
{
    /* RegRwLock::futex_wake_all */
    g_stop = 0;
    g_reg_bad = 0;
    LONG r = RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaTest_H69P3", 0, NULL,
                             REG_OPTION_VOLATILE, KEY_ALL_ACCESS, NULL, &g_reg_key, NULL);
    CHECK(r == ERROR_SUCCESS && g_reg_key != NULL, "RegCreateKeyExW (%ld)", r);
    if (g_reg_key) {
        HANDLE th[4];
        th[0] = CreateThread(NULL, 0, reg_writer, NULL, 0, NULL);
        for (int i = 1; i < 4; i++) th[i] = CreateThread(NULL, 0, reg_reader, NULL, 0, NULL);
        CHECK(WaitForMultipleObjects(4, th, TRUE, 10000) == WAIT_OBJECT_0, "RegRwLock wake wait");
        for (int i = 0; i < 4; i++) CloseHandle(th[i]);
        RegCloseKey(g_reg_key);
        RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\TitaniaTest_H69P3");
        CHECK(g_reg_bad == 0, "RegRwLock concurrent bad=%ld", g_reg_bad);
    }

    /* vm_busy_wake_ms */
    g_vm_buf = VirtualAlloc(NULL, g_vm_sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(g_vm_buf != NULL, "VirtualAlloc 256 KiB");
    if (g_vm_buf) {
        memset(g_vm_buf, 0x5A, g_vm_sz);
        HANDLE th[4];
        th[0] = CreateThread(NULL, 0, vm_prot_worker, NULL, 0, NULL);
        th[1] = CreateThread(NULL, 0, vm_prot_worker, NULL, 0, NULL);
        th[2] = CreateThread(NULL, 0, vm_query_worker, NULL, 0, NULL);
        th[3] = CreateThread(NULL, 0, vm_query_worker, NULL, 0, NULL);
        CHECK(WaitForMultipleObjects(4, th, TRUE, 10000) == WAIT_OBJECT_0, "vm_busy_wake_ms wait");
        for (int i = 0; i < 4; i++) CloseHandle(th[i]);
        VirtualFree(g_vm_buf, 0, MEM_RELEASE);
    }

    /* iocp ms_futex_wake */
    g_iocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0);
    CHECK(g_iocp != NULL, "CreateIoCompletionPort");
    if (g_iocp) {
        g_iocp_got = 0;
        HANDLE p[2], c[2];
        c[0] = CreateThread(NULL, 0, iocp_cons, NULL, 0, NULL);
        c[1] = CreateThread(NULL, 0, iocp_cons, NULL, 0, NULL);
        p[0] = CreateThread(NULL, 0, iocp_prod, (LPVOID)0, 0, NULL);
        p[1] = CreateThread(NULL, 0, iocp_prod, (LPVOID)1000, 0, NULL);
        CHECK(WaitForMultipleObjects(2, p, TRUE, 10000) == WAIT_OBJECT_0, "IOCP prod wait");
        PostQueuedCompletionStatus(g_iocp, 0, (ULONG_PTR)-1, NULL);
        PostQueuedCompletionStatus(g_iocp, 0, (ULONG_PTR)-1, NULL);
        CHECK(WaitForMultipleObjects(2, c, TRUE, 10000) == WAIT_OBJECT_0, "IOCP cons wait");
        CloseHandle(p[0]); CloseHandle(p[1]); CloseHandle(c[0]); CloseHandle(c[1]);
        CloseHandle(g_iocp);
        CHECK(g_iocp_got == IOCP_ITEMS, "IOCP items %ld != %d", g_iocp_got, IOCP_ITEMS);
    }

    /* FastRwLock rd/wr unlock slow via atom table */
    g_atom_stop = 0;
    g_atom_bad = 0;
    HANDLE aw[2], ar[2];
    aw[0] = CreateThread(NULL, 0, atom_writer, (LPVOID)0, 0, NULL);
    aw[1] = CreateThread(NULL, 0, atom_writer, (LPVOID)1, 0, NULL);
    ar[0] = CreateThread(NULL, 0, atom_reader, NULL, 0, NULL);
    ar[1] = CreateThread(NULL, 0, atom_reader, NULL, 0, NULL);
    CHECK(WaitForMultipleObjects(2, aw, TRUE, 10000) == WAIT_OBJECT_0, "FastRwLock atom writers");
    InterlockedExchange(&g_atom_stop, 1);
    CHECK(WaitForMultipleObjects(2, ar, TRUE, 10000) == WAIT_OBJECT_0, "FastRwLock atom readers");
    CloseHandle(aw[0]); CloseHandle(aw[1]); CloseHandle(ar[0]); CloseHandle(ar[1]);
    CHECK(g_atom_bad == 0, "FastRwLock atom bad=%ld", g_atom_bad);
}

/* 3. d2d1 math helpers: accuracy, fault/straddle safety, fallback paths */
static void test_d2d1_math(void)
{
    typedef void  (WINAPI *rot_t)(FLOAT, MY_D2D_PT, MY_D2D_MAT *);
    typedef void  (WINAPI *skew_t)(FLOAT, FLOAT, MY_D2D_PT, MY_D2D_MAT *);
    typedef BOOL  (WINAPI *inv_t)(MY_D2D_MAT *);
    typedef void  (WINAPI *sc_t)(FLOAT, FLOAT *, FLOAT *);
    typedef FLOAT (WINAPI *tan_t)(FLOAT);

    HMODULE hm = LoadLibraryA("d2d1.dll");
    CHECK(hm != NULL, "LoadLibraryA(d2d1.dll)");
    if (!hm) return;
    rot_t  pRot  = (rot_t)(void *)GetProcAddress(hm, "D2D1MakeRotateMatrix");
    skew_t pSkew = (skew_t)(void *)GetProcAddress(hm, "D2D1MakeSkewMatrix");
    inv_t  pInv  = (inv_t)(void *)GetProcAddress(hm, "D2D1InvertMatrix");
    sc_t   pSC   = (sc_t)(void *)GetProcAddress(hm, "D2D1SinCos");
    tan_t  pTan  = (tan_t)(void *)GetProcAddress(hm, "D2D1Tan");
    CHECK(pRot && pSkew && pInv && pSC && pTan, "d2d1 math exports");
    if (!pRot || !pSkew || !pInv || !pSC || !pTan) { FreeLibrary(hm); return; }

    /* Accuracy across quadrants + cold large-angle + near-pole tan */
    const float angles[] = { 0.0f, -0.0f, 30.0f, 45.0f, 90.0f, 135.0f, 180.0f, 270.0f, -45.0f, 720.0f, 1e10f };
    for (size_t i = 0; i < sizeof(angles) / sizeof(angles[0]); i++) {
        float deg = angles[i];
        float rad = deg * 3.14159265358979f / 180.0f;
        MY_D2D_MAT m;
        memset(&m, 0xCC, sizeof m);
        pRot(deg, (MY_D2D_PT){ 10.0f, -4.0f }, &m);
        float es = sinf(rad), ec = cosf(rad);
        CHECK(fabsf(m._11 - ec) < 1e-5f && fabsf(m._12 - es) < 1e-5f &&
              fabsf(m._21 + es) < 1e-5f && fabsf(m._22 - ec) < 1e-5f,
              "D2D1MakeRotateMatrix(%g) mismatch", deg);

        float sv = 99.0f, cv = 99.0f;
        pSC(rad, &sv, &cv);
        CHECK(fabsf(sv - es) < 1e-5f && fabsf(cv - ec) < 1e-5f,
              "D2D1SinCos(%g) mismatch: %g vs %g, %g vs %g", rad, sv, es, cv, ec);
    }
    /* Skew + Tan including near-pole pi/2 and large arg fallback */
    MY_D2D_MAT sk;
    pSkew(30.0f, -45.0f, (MY_D2D_PT){ 2.0f, 5.0f }, &sk);
    float tx = tanf(30.0f * 3.14159265358979f / 180.0f);
    float ty = tanf(-45.0f * 3.14159265358979f / 180.0f);
    CHECK(fabsf(sk._11 - 1.0f) < 1e-6f && fabsf(sk._22 - 1.0f) < 1e-6f &&
          fabsf(sk._21 - tx) < 1e-5f && fabsf(sk._12 - ty) < 1e-5f &&
          fabsf(sk._31 + 5.0f * tx) < 1e-5f && fabsf(sk._32 + 2.0f * ty) < 1e-5f,
          "D2D1MakeSkewMatrix accuracy");
    CHECK(fabsf(pTan(0.75f) - tanf(0.75f)) < 1e-5f, "D2D1Tan(0.75)");
    CHECK(fabsf(pTan(-0.75f) - tanf(-0.75f)) < 1e-5f, "D2D1Tan(-0.75)");
    float pole_t = pTan(1.57079637f);
    CHECK(fabsf(pole_t - tanf(1.57079637f)) / fabsf(tanf(1.57079637f)) < 1e-4f, "D2D1Tan(pi/2)");
    CHECK(isnan(pTan(NAN)), "D2D1Tan(NAN)");

    /* Large-angle Cody-Waite range reduction ULP checks (review #6179) */
    const float cw_rads[] = { 252.89821f, 52516.43359375f, 5419351.0f, 1077460608.0f };
    for (size_t i = 0; i < sizeof(cw_rads) / sizeof(cw_rads[0]); i++) {
        float x = cw_rads[i];
        float sv = 0.0f, cv = 0.0f;
        pSC(x, &sv, &cv);
        float es = sinf(x), ec = cosf(x), et = tanf(x);
        float tv = pTan(x);
        int32_t us, ues, uc, uec, ut, uet;
        memcpy(&us, &sv, 4); memcpy(&ues, &es, 4);
        memcpy(&uc, &cv, 4); memcpy(&uec, &ec, 4);
        memcpy(&ut, &tv, 4); memcpy(&uet, &et, 4);
        int32_t ds = us > ues ? us - ues : ues - us;
        int32_t dc = uc > uec ? uc - uec : uec - uc;
        int32_t dt = ut > uet ? ut - uet : uet - ut;
        CHECK(ds <= 2 && dc <= 2 && dt <= 2,
              "D2D1SinCos/Tan(%g) ULP drift: ds=%d dc=%d dt=%d (got s=%.9g c=%.9g t=%.9g vs %.9g %.9g %.9g)",
              x, ds, dc, dt, sv, cv, tv, es, ec, et);
    }

    /* InvertMatrix valid + singular */
    MY_D2D_MAT iv = { 2.0f, 0.0f, 0.0f, 4.0f, 6.0f, 8.0f };
    CHECK(pInv(&iv) == TRUE && fabsf(iv._11 - 0.5f) < 1e-6f && fabsf(iv._22 - 0.25f) < 1e-6f &&
          fabsf(iv._31 + 3.0f) < 1e-5f && fabsf(iv._32 + 2.0f) < 1e-5f, "D2D1InvertMatrix valid");
    MY_D2D_MAT sing = { 1.0f, 2.0f, 2.0f, 4.0f, 0.0f, 0.0f };
    CHECK(pInv(&sing) == FALSE, "D2D1InvertMatrix singular");

    /* Fault & page-straddle safety (RW | RO): leading RW bytes must stay untouched! */
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    SIZE_T ps = si.dwPageSize;
    BYTE *two = (BYTE *)VirtualAlloc(NULL, ps * 2, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(two != NULL, "VirtualAlloc 2 pages");
    if (two) {
        DWORD oldp = 0;
        memset(two, 0xA5, ps * 2);
        /* Place invertible matrix on RO page for D2D1InvertMatrix(RO) test */
        MY_D2D_MAT ro_mat = { 2.0f, 0.0f, 0.0f, 4.0f, 0.0f, 0.0f };
        memcpy(two + ps, &ro_mat, sizeof ro_mat);
        VirtualProtect(two + ps, ps, PAGE_READONLY, &oldp);

        BYTE *straddle = two + ps - (sizeof(MY_D2D_MAT) / 2);
        memset(straddle, 0xA5, sizeof(MY_D2D_MAT) / 2);
        pRot(45.0f, (MY_D2D_PT){ 0, 0 }, (MY_D2D_MAT *)straddle);
        int intact = 1;
        for (size_t i = 0; i < sizeof(MY_D2D_MAT) / 2; i++)
            if (straddle[i] != 0xA5) intact = 0;
        CHECK(intact, "D2D1MakeRotateMatrix straddle RW|RO untouched");

        pSkew(20.0f, 15.0f, (MY_D2D_PT){ 0, 0 }, (MY_D2D_MAT *)straddle);
        intact = 1;
        for (size_t i = 0; i < sizeof(MY_D2D_MAT) / 2; i++)
            if (straddle[i] != 0xA5) intact = 0;
        CHECK(intact, "D2D1MakeSkewMatrix straddle RW|RO untouched");

        CHECK(pInv((MY_D2D_MAT *)(two + ps)) == FALSE, "D2D1InvertMatrix(RO) == FALSE");
        CHECK(pInv(NULL) == FALSE, "D2D1InvertMatrix(NULL) == FALSE");

        /* Unaligned 4-byte float straddling RW|RO in D2D1SinCos */
        BYTE *fstrad = two + ps - 2;
        fstrad[0] = 0x5A; fstrad[1] = 0x5A;
        pSC(1.0f, (float *)fstrad, (float *)(two + ps));
        CHECK(fstrad[0] == 0x5A && fstrad[1] == 0x5A, "D2D1SinCos straddle RW|RO untouched");
        pRot(30.0f, (MY_D2D_PT){ 0, 0 }, NULL);
        pSkew(30.0f, 30.0f, (MY_D2D_PT){ 0, 0 }, NULL);
        pSC(1.0f, NULL, NULL);

        VirtualFree(two, 0, MEM_RELEASE);
    }
    FreeLibrary(hm);
}

/* 4. kernel32_vm: TerminateThread during VM alloc churn (exercises high_seal NoStop on i386 too) */
static DWORD WINAPI vm_churn_worker(LPVOID arg)
{
    (void)arg;
    for (;;) {
        void *p = VirtualAlloc(NULL, 64 * 1024, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (p) VirtualFree(p, 0, MEM_RELEASE);
    }
    return 0;
}

static void test_vm_terminate_resilience(void)
{
    for (int i = 0; i < 8; i++) {
        HANDLE h = CreateThread(NULL, 0, vm_churn_worker, NULL, 0, NULL);
        CHECK(h != NULL, "CreateThread vm_churn %d", i);
        if (h) {
            Sleep(2);
            CHECK(TerminateThread(h, 0) != FALSE, "TerminateThread vm_churn %d", i);
            CHECK(WaitForSingleObject(h, 5000) == WAIT_OBJECT_0, "Wait vm_churn %d", i);
            CloseHandle(h);
        }
    }
    void *p = VirtualAlloc(NULL, 64 * 1024, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(p != NULL, "VirtualAlloc after TerminateThread churn");
    if (p) VirtualFree(p, 0, MEM_RELEASE);
}

/* 5. msvcrt/ucrtbase: signal(SIGINT/SIGBREAK) concurrent first-registration + raise */
typedef void (__cdecl *sig_fn_t)(int);
typedef sig_fn_t (__cdecl *signal_t)(int, sig_fn_t);
typedef int (__cdecl *raise_t)(int);

static volatile LONG g_sig_ready = 0;
static volatile LONG g_sig_hits = 0;
static void __cdecl my_sig_handler(int sig)
{
    (void)sig;
    InterlockedIncrement(&g_sig_hits);
}

static DWORD WINAPI sig_reg_worker(LPVOID arg)
{
    signal_t pSig = (signal_t)arg;
    while (!InterlockedCompareExchange(&g_sig_ready, 0, 0)) Sleep(0);
    for (int i = 0; i < 32; i++) {
        pSig(2 /* SIGINT */, (sig_fn_t)(intptr_t)1 /* SIG_IGN */);
        pSig(21 /* SIGBREAK */, (sig_fn_t)(intptr_t)1 /* SIG_IGN */);
    }
    return 0;
}

static void test_crt_signal_console_reg(void)
{
    HMODULE msvcrt = LoadLibraryA("msvcrt.dll");
    CHECK(msvcrt != NULL, "LoadLibraryA(msvcrt.dll)");
    if (!msvcrt) return;
    signal_t pSig = (signal_t)(void *)GetProcAddress(msvcrt, "signal");
    raise_t pRaise = (raise_t)(void *)GetProcAddress(msvcrt, "raise");
    CHECK(pSig && pRaise, "msvcrt signal/raise");
    if (!pSig || !pRaise) { FreeLibrary(msvcrt); return; }

    g_sig_ready = 0;
    HANDLE th[4];
    for (int i = 0; i < 4; i++)
        th[i] = CreateThread(NULL, 0, sig_reg_worker, (LPVOID)(void *)pSig, 0, NULL);
    InterlockedExchange(&g_sig_ready, 1);
    CHECK(WaitForMultipleObjects(4, th, TRUE, 10000) == WAIT_OBJECT_0, "signal MT reg wait");
    for (int i = 0; i < 4; i++) CloseHandle(th[i]);

    g_sig_hits = 0;
    pSig(2 /* SIGINT */, my_sig_handler);
    CHECK(pRaise(2) == 0 && g_sig_hits == 1, "raise(SIGINT) custom handler hit=%ld", g_sig_hits);
    pSig(21 /* SIGBREAK */, my_sig_handler);
    CHECK(pRaise(21) == 0 && g_sig_hits == 2, "raise(SIGBREAK) custom handler hit=%ld", g_sig_hits);
    pSig(2, (sig_fn_t)(intptr_t)1 /* SIG_IGN */);
    CHECK(pRaise(2) == 0 && g_sig_hits == 2, "raise(SIGINT) SIG_IGN");
    pSig(2, NULL);
    pSig(21, NULL);
    FreeLibrary(msvcrt);
}

int main(void)
{
    test_efi_atomic_cache();
    test_contended_futex_wakes();
    test_d2d1_math();
    test_vm_terminate_resilience();
    test_crt_signal_console_reg();
    if (g_fail) {
        fprintf(stderr, "TEST_H69_P3_MISC_1440 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_H69_P3_MISC_1440 OK\n");
    return 0;
}
