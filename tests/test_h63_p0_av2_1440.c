/*
 * Focused dual-arch regression tests for Hunt 63 (w1440-h63-p0-av2):
 *   - H63-AV-02 (P0): Core NT/RTL/Sync/Process post-probe TOCTOU, locked CryptoAPI guest derefs,
 *     and zero-probe core Win32/MF/OLE/Shell exports (iocp, ntdll_ldr, ntdll_proc_rtl,
 *     ntdll_nls_ext, ntdll_vm, ntdll_propset, sync, process_env, crypto, shlwapi_com,
 *     mfformat, shlwapi_path, oleaut32)
 *   - H63-AV-03 (P1) + ws2_32 P3s: msvfw32 single-snapshot BITMAPINFOHEADER, d3dkmt, security,
 *     ws2_32_ext (ConnectEx tt_peek_copy + WSAEnumNetworkEvents), ws2_32_dns, ws2_32_ws1
 *     (including >64-entry lpiProtocols scan in GetAddressByNameA)
 *   - H63-LIM-01 (P2): WdsSeqAlloc >64 MiB, urlmon FindMimeFromData >128-WCHAR Content Type,
 *     setupapi DoesUserHavePrivilege
 */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#include <winsock2.h>
#include <ws2tcpip.h>
#include <mswsock.h>
#include <windows.h>
#include <wincrypt.h>
#include <objbase.h>
#include <oleauto.h>
#include <oaidl.h>
#include <setjmp.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

static void *g_ro_page = NULL;
static void *g_na_page = NULL;

static void init_bad_pages(void)
{
    g_ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    g_na_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(g_ro_page != NULL && g_na_page != NULL, "VirtualAlloc bad pages");
}

typedef struct {
    void *page;
    DWORD alt_prot;
    volatile LONG stop;
} FlipArg;

static DWORD WINAPI flip_prot_thread(void *arg)
{
    FlipArg *fa = (FlipArg *)arg;
    DWORD oldp = 0;
    while (!InterlockedCompareExchange(&fa->stop, 0, 0)) {
        VirtualProtect(fa->page, 4096, fa->alt_prot, &oldp);
        VirtualProtect(fa->page, 4096, PAGE_READWRITE, &oldp);
    }
    VirtualProtect(fa->page, 4096, PAGE_READWRITE, &oldp);
    return 0;
}

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    WCHAR *Buffer;
} TT_UNICODE_STRING;

typedef struct {
    ULONG Length;
    HANDLE RootDirectory;
    TT_UNICODE_STRING *ObjectName;
    ULONG Attributes;
    void *SecurityDescriptor;
    void *SecurityQualityOfService;
} TT_OBJECT_ATTRIBUTES;

/* ======================== H63-AV-02: NT / RTL / Sync / Process ======================== */

static void test_av02_ntdll_core(void)
{
    HMODULE hNt = GetModuleHandleA("ntdll.dll");
    CHECK(hNt != NULL, "ntdll handle");
    if (!hNt) return;

    /* 1. NtCreateWaitCompletionPacket (src/iocp.cpp) */
    typedef LONG (WINAPI *nt_create_wcp_t)(HANDLE *, DWORD, const void *);
    nt_create_wcp_t pCreateWcp = (nt_create_wcp_t)GetProcAddress(hNt, "NtCreateWaitCompletionPacket");
    CHECK(pCreateWcp != NULL, "NtCreateWaitCompletionPacket export");
    if (pCreateWcp) {
        HANDLE h = NULL;
        CHECK(pCreateWcp((HANDLE *)g_ro_page, 0x1F0001, NULL) == (LONG)0xC0000005, "WCP RO out");
        CHECK(pCreateWcp(&h, 0x1F0001, g_na_page) == (LONG)0xC0000005, "WCP NA oa");

        void *pg = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        TT_OBJECT_ATTRIBUTES *oa = (TT_OBJECT_ATTRIBUTES *)pg;
        TT_UNICODE_STRING *us = (TT_UNICODE_STRING *)((BYTE *)pg + 128);
        WCHAR *nbuf = (WCHAR *)((BYTE *)pg + 256);
        wcscpy(nbuf, L"H63WcpRace");
        us->Length = (USHORT)(wcslen(nbuf) * sizeof(WCHAR));
        us->MaximumLength = us->Length + 2;
        us->Buffer = nbuf;
        memset(oa, 0, sizeof(*oa));
        oa->Length = sizeof(*oa);
        oa->ObjectName = us;
        oa->Attributes = 0x80; /* OBJ_OPENIF */

        FlipArg fa = { pg, PAGE_NOACCESS, 0 };
        HANDLE th = CreateThread(NULL, 0, flip_prot_thread, &fa, 0, NULL);
        for (int i = 0; i < 200; i++) {
            HANDLE wh = NULL;
            LONG st = pCreateWcp(&wh, 0x1F0001, oa);
            if (st >= 0 && wh) CloseHandle(wh);
        }
        InterlockedExchange(&fa.stop, 1);
        WaitForSingleObject(th, INFINITE);
        CloseHandle(th);
        VirtualFree(pg, 0, MEM_RELEASE);
    }

    /* 2. LdrFindResourceEx_U / LdrEnumResources / LdrDestroyOutOfProcessImage (src/ntdll_ldr.cpp) */
    typedef LONG (WINAPI *ldr_find_res_t)(ULONG, HMODULE, const ULONG_PTR *, ULONG, void **);
    typedef LONG (WINAPI *ldr_enum_res_t)(HMODULE, const ULONG_PTR *, ULONG, ULONG *, void *);
    typedef void (WINAPI *ldr_destroy_oop_t)(void *);
    ldr_find_res_t pLdrFindRes = (ldr_find_res_t)GetProcAddress(hNt, "LdrFindResourceEx_U");
    ldr_enum_res_t pLdrEnumRes = (ldr_enum_res_t)GetProcAddress(hNt, "LdrEnumResources");
    ldr_destroy_oop_t pLdrDestroyOop = (ldr_destroy_oop_t)GetProcAddress(hNt, "LdrDestroyOutOfProcessImage");
    if (pLdrFindRes) {
        void *e = NULL;
        ULONG_PTR p[3] = { 1, 1, 0 };
        CHECK(pLdrFindRes(0, GetModuleHandleA(NULL), p, 3, (void **)g_ro_page) == (LONG)0xC0000005, "LdrFindResourceEx_U RO entry");
        CHECK(pLdrFindRes(0, GetModuleHandleA(NULL), (const ULONG_PTR *)g_na_page, 3, &e) == (LONG)0xC0000005, "LdrFindResourceEx_U NA path");
    }
    if (pLdrEnumRes) {
        ULONG cnt = 4;
        CHECK(pLdrEnumRes(GetModuleHandleA(NULL), NULL, 0, (ULONG *)g_ro_page, NULL) == (LONG)0xC0000005, "LdrEnumResources RO count");
        CHECK(pLdrEnumRes(GetModuleHandleA(NULL), (const ULONG_PTR *)g_na_page, 1, &cnt, NULL) == (LONG)0xC0000005, "LdrEnumResources NA path");
    }
    if (pLdrDestroyOop) {
        pLdrDestroyOop(g_ro_page);
        pLdrDestroyOop(g_na_page);
    }

    /* 3. ntdll_proc_rtl.cpp exports */
    typedef LONG (WINAPI *rtl_check_pp_t)(void *, const WCHAR *, ULONG *, ULONG);
    typedef LONG (WINAPI *rtl_init_ctx_t)(HANDLE, CONTEXT *, void *, void *, void *);
    typedef void (WINAPI *rtl_upd_srw_t)(void *, ULONG);
    typedef void (WINAPI *rtl_upd_cs_t)(void *);
    typedef LONG (WINAPI *rtl_qfc_t)(ULONG, ULONG, ULONG64 *, void *);
    typedef LONG (WINAPI *rtl_qafc_t)(ULONG, ULONG64 *, void *, SIZE_T *);
    typedef LONG (WINAPI *rtl_gsgd_t)(ULONG, void *, ULONG);
    typedef LONG (WINAPI *rtl_gpsl_t)(const WCHAR *, const WCHAR *, const WCHAR *, ULONG, WCHAR *, ULONG, ULONG *);

    rtl_check_pp_t pCheckPP = (rtl_check_pp_t)GetProcAddress(hNt, "RtlCheckProcessParameters");
    if (pCheckPP) {
        ULONG fl = 0, hdr[4] = { 64, 64, 0x1234, 0 };
        CHECK(pCheckPP(g_na_page, NULL, &fl, 0) == (LONG)0xC0000005, "RtlCheckProcessParameters NA params");
        CHECK(pCheckPP(hdr, NULL, (ULONG *)g_ro_page, 0) == (LONG)0xC0000005, "RtlCheckProcessParameters RO out");
        CHECK(pCheckPP(hdr, NULL, &fl, 0) == 0 && fl == 0x1234, "RtlCheckProcessParameters valid");
    }
    rtl_init_ctx_t pInitCtx = (rtl_init_ctx_t)GetProcAddress(hNt, "RtlInitializeContext");
    if (pInitCtx) {
        CONTEXT ctx;
        CHECK(pInitCtx(GetCurrentProcess(), (CONTEXT *)g_ro_page, NULL, (void *)0x1000, NULL) == (LONG)0xC0000005, "RtlInitializeContext RO");
        CHECK(pInitCtx(GetCurrentProcess(), &ctx, (void *)0x42, (void *)0x1000, NULL) == 0, "RtlInitializeContext valid");
    }
    rtl_upd_srw_t pUpdSrw = (rtl_upd_srw_t)GetProcAddress(hNt, "RtlUpdateClonedSRWLock");
    if (pUpdSrw) {
        pUpdSrw(g_ro_page, 0);
        pUpdSrw(g_na_page, 1);
        void *srw = NULL;
        pUpdSrw(&srw, 0);
        CHECK((uintptr_t)srw == 1u, "RtlUpdateClonedSRWLock excl");
    }
    rtl_upd_cs_t pUpdCs = (rtl_upd_cs_t)GetProcAddress(hNt, "RtlUpdateClonedCriticalSection");
    if (pUpdCs) {
        pUpdCs(g_ro_page);
        pUpdCs(g_na_page);
    }
    rtl_qfc_t pQfc = (rtl_qfc_t)GetProcAddress(hNt, "RtlQueryFeatureConfiguration");
    if (pQfc) {
        ULONG64 st = 0; ULONG cfg[3] = { 0 };
        CHECK(pQfc(1, 0, (ULONG64 *)g_ro_page, cfg) == (LONG)0xC0000005, "RtlQueryFeatureConfiguration RO stamp");
        CHECK(pQfc(1, 0, &st, g_ro_page) == (LONG)0xC0000005, "RtlQueryFeatureConfiguration RO cfg");
    }
    rtl_qafc_t pQafc = (rtl_qafc_t)GetProcAddress(hNt, "RtlQueryAllFeatureConfigurations");
    if (pQafc) {
        ULONG64 st = 0; SIZE_T cnt = 99;
        CHECK(pQafc(0, (ULONG64 *)g_ro_page, NULL, &cnt) == (LONG)0xC0000005, "RtlQueryAllFeatureConfigurations RO stamp");
        CHECK(pQafc(0, &st, NULL, &cnt) == 0 && cnt == 0, "RtlQueryAllFeatureConfigurations valid");
    }
    rtl_gsgd_t pGsgd = (rtl_gsgd_t)GetProcAddress(hNt, "RtlGetSystemGlobalData");
    if (pGsgd) {
        ULONG ver = 0;
        CHECK(pGsgd(7, g_ro_page, 4) == (LONG)0xC0000005, "RtlGetSystemGlobalData RO");
        CHECK(pGsgd(7, &ver, 4) == 0 && ver >= 10, "RtlGetSystemGlobalData valid NtMajorVersion");
    }
    rtl_gpsl_t pGpsl = (rtl_gpsl_t)GetProcAddress(hNt, "RtlGetPersistedStateLocation");
    if (pGpsl) {
        ULONG req = 0;
        WCHAR buf[64] = { 0 };
        CHECK(pGpsl(L"src", NULL, (const WCHAR *)g_na_page, 0, buf, sizeof(buf), &req) == (LONG)0xC0000005, "RtlGetPersistedStateLocation NA def");
        CHECK(pGpsl(L"src", NULL, L"C:\\Def", 0, buf, sizeof(buf), (ULONG *)g_ro_page) == (LONG)0xC0000005, "RtlGetPersistedStateLocation RO req");
        CHECK(pGpsl(L"src", NULL, L"C:\\Def", 0, buf, sizeof(buf), &req) == 0 && wcscmp(buf, L"C:\\Def") == 0, "RtlGetPersistedStateLocation valid");
    }

    /* 4. RtlInitCodePageTable (src/ntdll_nls_ext.cpp) */
    typedef void (WINAPI *rtl_init_cp_t)(USHORT *, void *);
    rtl_init_cp_t pInitCp = (rtl_init_cp_t)GetProcAddress(hNt, "RtlInitCodePageTable");
    if (pInitCp) {
        USHORT tbl[16] = { 13, 65001, 4 };
        BYTE cpinfo[128] = { 0 };
        pInitCp((USHORT *)g_na_page, cpinfo);
        pInitCp(tbl, g_ro_page);
        pInitCp(tbl, cpinfo);
        CHECK(*(USHORT *)cpinfo == 65001, "RtlInitCodePageTable UTF-8");
    }

    /* 5. RtlGuidToPropertySetName / RtlPropertySetNameToGuid / RtlConvertPropertyToVariant (src/ntdll_propset.cpp) */
    typedef ULONG (WINAPI *g2n_t)(const GUID *, WCHAR *);
    typedef LONG (WINAPI *n2g_t)(ULONG, const WCHAR *, GUID *);
    typedef BOOLEAN (WINAPI *p2v_t)(const void *, USHORT, void *, void *);
    g2n_t pG2n = (g2n_t)GetProcAddress(hNt, "RtlGuidToPropertySetName");
    n2g_t pN2g = (n2g_t)GetProcAddress(hNt, "RtlPropertySetNameToGuid");
    p2v_t pP2v = (p2v_t)GetProcAddress(hNt, "RtlConvertPropertyToVariant");
    if (pG2n && pN2g) {
        GUID g = { 0x11223344, 0x5566, 0x7788, { 1,2,3,4,5,6,7,8 } };
        GUID g2 = { 0 };
        WCHAR nm[32] = { 0 };
        CHECK(pG2n(&g, (WCHAR *)g_ro_page) == 0, "RtlGuidToPropertySetName RO");
        CHECK(pG2n(&g, nm) == 27, "RtlGuidToPropertySetName valid");
        CHECK(pN2g(27, nm, (GUID *)g_ro_page) == (LONG)0xC0000005, "RtlPropertySetNameToGuid RO");
        CHECK(pN2g(27, (const WCHAR *)g_na_page, &g2) == (LONG)0xC0000005, "RtlPropertySetNameToGuid NA");
        CHECK(pN2g(27, nm, &g2) == 0 && memcmp(&g, &g2, sizeof(g)) == 0, "RtlPropertySetNameToGuid round-trip");
    }
    if (pP2v) {
        DWORD prop[2] = { 3 /* VT_I4 */, 0xCAFEBABEu };
        BYTE pv[32] = { 0 };
        CHECK(pP2v(prop, 1252, g_ro_page, NULL) == FALSE, "RtlConvertPropertyToVariant RO pvar");
        CHECK(pP2v(g_na_page, 1252, pv, NULL) == FALSE, "RtlConvertPropertyToVariant NA prop");
        CHECK(pP2v(prop, 1252, pv, NULL) == TRUE && *(USHORT *)pv == 3 && *(DWORD *)(pv + 8) == 0xCAFEBABEu,
              "RtlConvertPropertyToVariant valid VT_I4");

        /* VT_LPSTR with pma == NULL raced against RO pvar (verifies fallback tt_heap_free rollback) */
        BYTE sprop[32];
        memset(sprop, 0, sizeof(sprop));
        *(DWORD *)(sprop + 0) = 30; /* VT_LPSTR */
        *(DWORD *)(sprop + 4) = 6;
        memcpy(sprop + 8, "hello", 6);
        void *pg = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        FlipArg fa = { pg, PAGE_READONLY, 0 };
        HANDLE th = CreateThread(NULL, 0, flip_prot_thread, &fa, 0, NULL);
        for (int i = 0; i < 150; i++) {
            if (pP2v(sprop, 1252, pg, NULL)) {
                DWORD oldp = 0;
                VirtualProtect(pg, 4096, PAGE_READWRITE, &oldp);
                char *out_s = *(char **)((BYTE *)pg + 8);
                if (out_s) HeapFree(GetProcessHeap(), 0, out_s);
            }
        }
        InterlockedExchange(&fa.stop, 1);
        WaitForSingleObject(th, INFINITE);
        CloseHandle(th);
        VirtualFree(pg, 0, MEM_RELEASE);
    }

    /* 6. NtAllocateVirtualMemoryEx ext_params race (src/ntdll_vm.cpp) */
    typedef LONG (WINAPI *nt_avm_ex_t)(HANDLE, void **, SIZE_T *, ULONG, ULONG, void *, ULONG);
    nt_avm_ex_t pAvmEx = (nt_avm_ex_t)GetProcAddress(hNt, "NtAllocateVirtualMemoryEx");
    if (pAvmEx) {
        void *pg = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        uint64_t *ep = (uint64_t *)pg;
        ep[0] = 2; /* MemExtendedParameterNumaNode */
        ep[1] = 0;
        FlipArg fa = { pg, PAGE_NOACCESS, 0 };
        HANDLE th = CreateThread(NULL, 0, flip_prot_thread, &fa, 0, NULL);
        for (int i = 0; i < 100; i++) {
            void *base = NULL;
            SIZE_T sz = 4096;
            LONG st = pAvmEx(GetCurrentProcess(), &base, &sz, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE, ep, 1);
            if (st == 0 && base) VirtualFree(base, 0, MEM_RELEASE);
        }
        InterlockedExchange(&fa.stop, 1);
        WaitForSingleObject(th, INFINITE);
        CloseHandle(th);
        VirtualFree(pg, 0, MEM_RELEASE);
    }
}

static jmp_buf g_crypto_race_jb;
static DWORD g_crypto_race_tid = 0;
static void *volatile g_crypto_race_pg = NULL;
static volatile LONG g_crypto_race_active = 0;

static LONG CALLBACK crypto_race_veh(EXCEPTION_POINTERS *e)
{
    if (!g_crypto_race_active || e->ExceptionRecord->ExceptionCode != EXCEPTION_ACCESS_VIOLATION ||
        GetCurrentThreadId() != g_crypto_race_tid)
        return EXCEPTION_CONTINUE_SEARCH;
    ULONG_PTR at = e->ExceptionRecord->ExceptionInformation[1];
    ULONG_PTR pg = (ULONG_PTR)g_crypto_race_pg;
    if (at < pg || at >= pg + 4096) return EXCEPTION_CONTINUE_SEARCH;
    g_crypto_race_active = 0;
    longjmp(g_crypto_race_jb, 1);
}

static void test_av02_sync_proc_crypto(void)
{
    /* 1. SetWaitableTimerEx (src/sync.cpp) */
    typedef BOOL (WINAPI *set_wt_ex_t)(HANDLE, const LARGE_INTEGER *, LONG, void *, void *, void *, ULONG);
    set_wt_ex_t pSetWtEx = (set_wt_ex_t)GetProcAddress(GetModuleHandleA("kernel32.dll"), "SetWaitableTimerEx");
    HANDLE tm = CreateWaitableTimerW(NULL, TRUE, NULL);
    CHECK(tm != NULL && pSetWtEx != NULL, "CreateWaitableTimerW + SetWaitableTimerEx");
    if (tm && pSetWtEx) {
        LARGE_INTEGER due; due.QuadPart = -10000000LL;
        SetLastError(0);
        CHECK(!pSetWtEx(tm, &due, 0, NULL, NULL, g_na_page, 0), "SetWaitableTimerEx NA reason");
        DWORD wc[2] = { 0, 1 }; /* VERSION=0, SIMPLE_STRING=1 */
        CHECK(pSetWtEx(tm, &due, 0, NULL, NULL, wc, 0), "SetWaitableTimerEx valid");
        CancelWaitableTimer(tm);

        void *pg = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        ((DWORD *)pg)[0] = 0; ((DWORD *)pg)[1] = 1;
        FlipArg fa = { pg, PAGE_NOACCESS, 0 };
        HANDLE th = CreateThread(NULL, 0, flip_prot_thread, &fa, 0, NULL);
        for (int i = 0; i < 150; i++) pSetWtEx(tm, &due, 0, NULL, NULL, pg, 0);
        InterlockedExchange(&fa.stop, 1);
        WaitForSingleObject(th, INFINITE);
        CloseHandle(th);
        CancelWaitableTimer(tm);
        VirtualFree(pg, 0, MEM_RELEASE);
        CloseHandle(tm);
    }

    /* 2. GetStartupInfoW/A (src/process_env.cpp) */
    GetStartupInfoW((STARTUPINFOW *)g_ro_page);
    GetStartupInfoW((STARTUPINFOW *)g_na_page);
    GetStartupInfoA((STARTUPINFOA *)g_ro_page);
    STARTUPINFOW siw;
    memset(&siw, 0, sizeof(siw));
    siw.hStdInput = (HANDLE)(uintptr_t)0x1234;
    GetStartupInfoW(&siw);
    CHECK(siw.cb == sizeof(siw), "GetStartupInfoW valid cb");

    /* 3. CryptEncrypt / CryptDecrypt (src/crypto.cpp) */
    HCRYPTPROV prov = 0;
    HCRYPTKEY key = 0;
    CHECK(CryptAcquireContextA(&prov, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT), "CryptAcquireContextA AES");
    if (prov) {
        CHECK(CryptGenKey(prov, CALG_AES_128, CRYPT_EXPORTABLE, &key), "CryptGenKey AES-128");
        if (key) {
            BYTE buf[64];
            memcpy(buf, "Hunt63CryptoTest", 16);
            DWORD len = 16;
            CHECK(!CryptEncrypt(key, 0, TRUE, 0, buf, (DWORD *)g_ro_page, sizeof(buf)), "CryptEncrypt RO len");
            CHECK(!CryptEncrypt(key, 0, TRUE, 0, (BYTE *)g_ro_page, &len, sizeof(buf)), "CryptEncrypt RO data");
            len = 16;
            CHECK(CryptEncrypt(key, 0, TRUE, 0, buf, &len, sizeof(buf)) && len == 32, "CryptEncrypt valid AES");
            CHECK(!CryptDecrypt(key, 0, TRUE, 0, (BYTE *)g_ro_page, &len), "CryptDecrypt RO data");
            CHECK(!CryptDecrypt(key, 0, TRUE, 0, buf, (DWORD *)g_ro_page), "CryptDecrypt RO len");
            CHECK(CryptDecrypt(key, 0, TRUE, 0, buf, &len) && len == 16 && memcmp(buf, "Hunt63CryptoTest", 16) == 0,
                  "CryptDecrypt valid AES round-trip");

            /* Race CryptEncrypt/CryptDecrypt against concurrent PAGE_NOACCESS on pbData.
             * Win11 rsaenh operates in-place on pbData, so a mid-call PAGE_NOACCESS transition
             * may raise EXCEPTION_ACCESS_VIOLATION; verify clean unwind and usable key after. */
            void *pg = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            g_crypto_race_tid = GetCurrentThreadId();
            g_crypto_race_pg = pg;
            void *veh = AddVectoredExceptionHandler(1, crypto_race_veh);
            FlipArg fa = { pg, PAGE_NOACCESS, 0 };
            HANDLE th = CreateThread(NULL, 0, flip_prot_thread, &fa, 0, NULL);
            for (volatile int i = 0; i < 150; i++) {
                DWORD dl = 16;
                if (!setjmp(g_crypto_race_jb)) {
                    g_crypto_race_active = 1;
                    CryptEncrypt(key, 0, TRUE, 0, (BYTE *)pg, &dl, 64);
                    g_crypto_race_active = 0;
                }
                dl = 32;
                if (!setjmp(g_crypto_race_jb)) {
                    g_crypto_race_active = 1;
                    CryptDecrypt(key, 0, TRUE, 0, (BYTE *)pg, &dl);
                    g_crypto_race_active = 0;
                }
            }
            g_crypto_race_active = 0;
            InterlockedExchange(&fa.stop, 1);
            WaitForSingleObject(th, INFINITE);
            CloseHandle(th);
            RemoveVectoredExceptionHandler(veh);
            VirtualFree(pg, 0, MEM_RELEASE);

            /* Key must remain unlocked and usable after concurrent AV unwinds */
            BYTE iv0[16] = { 0 };
            CHECK(CryptSetKeyParam(key, KP_IV, iv0, 0), "CryptSetKeyParam KP_IV post-race");
            memcpy(buf, "Hunt63PostRaceOK", 16);
            len = 16;
            CHECK(CryptEncrypt(key, 0, TRUE, 0, buf, &len, sizeof(buf)) && len == 32, "CryptEncrypt post-race");
            CHECK(CryptDecrypt(key, 0, TRUE, 0, buf, &len) && len == 16 && memcmp(buf, "Hunt63PostRaceOK", 16) == 0,
                  "CryptDecrypt post-race round-trip");
            CryptDestroyKey(key);
        }
        CryptReleaseContext(prov, 0);
    }
}

/* Custom IPropertyBag that flips out_page to PAGE_READONLY during Read() to test SHPropertyBag_ReadBSTR rollback */
typedef struct {
    const void *vtbl;
    void *flip_page;
} FakeBag;

static HRESULT WINAPI fake_bag_qi(FakeBag *self, const IID *riid, void **ppv)
{
    (void)riid;
    *ppv = self;
    return S_OK;
}
static ULONG WINAPI fake_bag_addref(FakeBag *self) { (void)self; return 1; }
static ULONG WINAPI fake_bag_release(FakeBag *self) { (void)self; return 1; }
static HRESULT WINAPI fake_bag_read(FakeBag *self, LPCOLESTR name, VARIANT *v, void *err)
{
    (void)name; (void)err;
    v->vt = VT_BSTR;
    v->bstrVal = SysAllocString(L"RollbackMe");
    if (self->flip_page) {
        DWORD oldp = 0;
        VirtualProtect(self->flip_page, 4096, PAGE_READONLY, &oldp);
    }
    return S_OK;
}
static HRESULT WINAPI fake_bag_write(FakeBag *self, LPCOLESTR name, VARIANT *v) { (void)self; (void)name; (void)v; return S_OK; }

static const void *g_fake_bag_vtbl[] = {
    (const void *)fake_bag_qi,
    (const void *)fake_bag_addref,
    (const void *)fake_bag_release,
    (const void *)fake_bag_read,
    (const void *)fake_bag_write,
};

static void test_av02_shlwapi_mf_oleaut(void)
{
    /* 1. SHPropertyBag_ReadBSTR (src/shlwapi_com.cpp) */
    HMODULE hShl = LoadLibraryA("shlwapi.dll");
    CHECK(hShl != NULL, "shlwapi load");
    if (hShl) {
        typedef HRESULT (WINAPI *read_bstr_t)(void *, const WCHAR *, BSTR *);
        typedef BOOL (WINAPI *pfea_w_t)(const WCHAR *, DWORD *);
        typedef BOOL (WINAPI *pfea_a_t)(const char *, DWORD *);
        read_bstr_t pReadBstr = (read_bstr_t)GetProcAddress(hShl, "SHPropertyBag_ReadBSTR");
        pfea_w_t pPfeaW = (pfea_w_t)GetProcAddress(hShl, "PathFileExistsAndAttributesW");
        pfea_a_t pPfeaA = (pfea_a_t)GetProcAddress(hShl, "PathFileExistsAndAttributesA");
        if (pReadBstr) {
            void *pg = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            FakeBag bag = { g_fake_bag_vtbl, NULL };
            BSTR out = NULL;
            CHECK(pReadBstr(&bag, L"k", (BSTR *)g_ro_page) == E_INVALIDARG, "SHPropertyBag_ReadBSTR RO");
            CHECK(pReadBstr(&bag, L"k", &out) == S_OK && out && wcscmp(out, L"RollbackMe") == 0, "SHPropertyBag_ReadBSTR valid");
            SysFreeString(out);

            bag.flip_page = pg;
            CHECK(pReadBstr(&bag, L"k", (BSTR *)pg) == E_FAIL, "SHPropertyBag_ReadBSTR post-Read RO rollback");
            VirtualFree(pg, 0, MEM_RELEASE);
        }
        /* 2. PathFileExistsAndAttributesW/A (src/shlwapi_path.cpp) */
        if (pPfeaW && pPfeaA) {
            CHECK(pPfeaW(L"C:\\", (DWORD *)g_ro_page) == FALSE, "PathFileExistsAndAttributesW RO attr");
            CHECK(pPfeaW(L"C:\\", (DWORD *)g_na_page) == FALSE, "PathFileExistsAndAttributesW NA attr");
            DWORD na_attr = 0;
            CHECK(pPfeaW((const WCHAR *)g_na_page, &na_attr) == FALSE && na_attr == INVALID_FILE_ATTRIBUTES,
                  "PathFileExistsAndAttributesW NA path");
            CHECK(pPfeaA("C:\\", (DWORD *)g_ro_page) == FALSE, "PathFileExistsAndAttributesA RO attr");
            na_attr = 0;
            CHECK(pPfeaA((const char *)g_na_page, &na_attr) == FALSE && na_attr == INVALID_FILE_ATTRIBUTES,
                  "PathFileExistsAndAttributesA NA path");
            DWORD attr = 0;
            CHECK(pPfeaW(L"C:\\", &attr) == TRUE && (attr & FILE_ATTRIBUTE_DIRECTORY) != 0, "PathFileExistsAndAttributesW C:\\");
            attr = 0;
            CHECK(pPfeaA("C:\\", &attr) == TRUE && (attr & FILE_ATTRIBUTE_DIRECTORY) != 0, "PathFileExistsAndAttributesA C:\\");
        }
    }

    /* 3. MF math/FP16 exports (src/mfformat.cpp) */
    HMODULE hMf = LoadLibraryA("mfplat.dll");
    CHECK(hMf != NULL, "mfplat load");
    if (hMf) {
        typedef HRESULT (WINAPI *fr2at_t)(UINT, UINT, ULONGLONG *);
        typedef HRESULT (WINAPI *at2fr_t)(ULONGLONG, UINT *, UINT *);
        typedef HRESULT (WINAPI *calc_bmp_t)(const BITMAPINFOHEADER *, UINT, UINT *, BOOL *);
        typedef HRESULT (WINAPI *from_fp16_t)(float *, const WORD *, DWORD);
        typedef HRESULT (WINAPI *to_fp16_t)(WORD *, const float *, DWORD);

        fr2at_t pFr2At = (fr2at_t)GetProcAddress(hMf, "MFFrameRateToAverageTimePerFrame");
        at2fr_t pAt2Fr = (at2fr_t)GetProcAddress(hMf, "MFAverageTimePerFrameToFrameRate");
        calc_bmp_t pCalcBmp = (calc_bmp_t)GetProcAddress(hMf, "MFCalculateBitmapImageSize");
        from_fp16_t pFromFp16 = (from_fp16_t)GetProcAddress(hMf, "MFConvertFromFP16Array");
        to_fp16_t pToFp16 = (to_fp16_t)GetProcAddress(hMf, "MFConvertToFP16Array");

        if (pFr2At) {
            ULONGLONG avg = 0;
            CHECK(pFr2At(30, 1, (ULONGLONG *)g_ro_page) == E_POINTER, "MFFrameRateToAverageTimePerFrame RO");
            CHECK(pFr2At(30, 1, &avg) == S_OK && avg == 333333, "MFFrameRateToAverageTimePerFrame valid");
        }
        if (pAt2Fr) {
            UINT n = 0, d = 0;
            CHECK(pAt2Fr(333333, (UINT *)g_ro_page, &d) == E_POINTER, "MFAverageTimePerFrameToFrameRate RO num");
            CHECK(pAt2Fr(333333, &n, (UINT *)g_na_page) == E_POINTER, "MFAverageTimePerFrameToFrameRate NA den");
            CHECK(pAt2Fr(333333, &n, &d) == S_OK && n == 30 && d == 1, "MFAverageTimePerFrameToFrameRate valid");
        }
        if (pCalcBmp) {
            BITMAPINFOHEADER bih;
            memset(&bih, 0, sizeof(bih));
            bih.biSize = sizeof(bih); bih.biWidth = 16; bih.biHeight = 16; bih.biPlanes = 1; bih.biBitCount = 32;
            UINT img = 0; BOOL known = FALSE;
            CHECK(pCalcBmp((const BITMAPINFOHEADER *)g_na_page, sizeof(bih), &img, &known) == E_POINTER, "MFCalculateBitmapImageSize NA bih");
            CHECK(pCalcBmp(&bih, sizeof(bih), (UINT *)g_ro_page, &known) == E_POINTER, "MFCalculateBitmapImageSize RO img");
            CHECK(pCalcBmp(&bih, sizeof(bih), &img, (BOOL *)g_ro_page) == E_POINTER, "MFCalculateBitmapImageSize RO known");
            CHECK(pCalcBmp(&bih, sizeof(bih), &img, &known) == S_OK && img == 1024 && known == TRUE, "MFCalculateBitmapImageSize valid");
        }
        if (pFromFp16 && pToFp16) {
            float f_in[4] = { 0.0f, 1.0f, -2.0f, 0.5f }, f_out[4] = { 0 };
            WORD h_buf[4] = { 0 };
            CHECK(pToFp16((WORD *)g_ro_page, f_in, 4) == E_POINTER, "MFConvertToFP16Array RO dest");
            CHECK(pToFp16(h_buf, (const float *)g_na_page, 4) == E_POINTER, "MFConvertToFP16Array NA src");
            CHECK(pFromFp16((float *)g_ro_page, h_buf, 4) == E_POINTER, "MFConvertFromFP16Array RO dest");
            CHECK(pFromFp16(f_out, (const WORD *)g_na_page, 4) == E_POINTER, "MFConvertFromFP16Array NA src");
            CHECK(pToFp16(h_buf, f_in, 4) == S_OK && pFromFp16(f_out, h_buf, 4) == S_OK &&
                  f_out[1] == 1.0f && f_out[2] == -2.0f && f_out[3] == 0.5f, "MF FP16 round-trip");
        }
    }

    /* 4. oleaut32.cpp (SysReAllocString*, *VariantTime*) */
    {
        BSTR b = SysAllocString(L"hello");
        CHECK(b != NULL, "SysAllocString");
        CHECK(SysReAllocStringLen((BSTR *)g_ro_page, L"x", 1) == FALSE, "SysReAllocStringLen RO old");
        CHECK(SysReAllocStringLen(&b, (const WCHAR *)g_na_page, 4) == FALSE && b != NULL && wcscmp(b, L"hello") == 0,
              "SysReAllocStringLen NA src preserves *old");
        CHECK(SysReAllocString((BSTR *)g_ro_page, L"x") == FALSE, "SysReAllocString RO old");
        CHECK(SysReAllocString(&b, (const WCHAR *)g_na_page) == FALSE && b != NULL && wcscmp(b, L"hello") == 0,
              "SysReAllocString NA src preserves *old");
        CHECK(SysReAllocStringLen(&b, b + 1, 3) == TRUE && wcscmp(b, L"ell") == 0, "SysReAllocStringLen self-slice");
        CHECK(SysReAllocString(&b, NULL) == TRUE && b == NULL, "SysReAllocString NULL frees");

        /* In-place SysReAllocStringLen(&big, NULL, smaller) on RO dedicated-page BSTR must return FALSE without SIGSEGV */
        BSTR big = SysAllocStringLen(NULL, 131072);
        CHECK(big != NULL, "SysAllocStringLen 256 KiB");
        if (big) {
            DWORD oldp = 0;
            if (VirtualProtect((BYTE *)big - sizeof(void *), 4096, PAGE_READONLY, &oldp)) {
                CHECK(SysReAllocStringLen(&big, NULL, 100) == FALSE, "SysReAllocStringLen in-place RO returns FALSE");
                VirtualProtect((BYTE *)big - sizeof(void *), 4096, oldp, &oldp);
                CHECK(SysStringLen(big) == 131072, "SysReAllocStringLen in-place RO preserves len");
            }
            SysFreeString(big);
        }

        SYSTEMTIME st = { 2025, 6, 0, 15, 12, 30, 0, 0 }, st2;
        double dt = 0.0;
        CHECK(SystemTimeToVariantTime((LPSYSTEMTIME)g_na_page, &dt) == FALSE, "SystemTimeToVariantTime NA st");
        CHECK(SystemTimeToVariantTime(&st, (double *)g_ro_page) == FALSE, "SystemTimeToVariantTime RO out");
        CHECK(SystemTimeToVariantTime(&st, &dt) == TRUE, "SystemTimeToVariantTime valid");
        CHECK(VariantTimeToSystemTime(dt, (SYSTEMTIME *)g_ro_page) == FALSE, "VariantTimeToSystemTime RO st");
        CHECK(VariantTimeToSystemTime(dt, &st2) == TRUE && st2.wYear == 2025 && st2.wMonth == 6 && st2.wDay == 15,
              "VariantTimeToSystemTime valid");
        USHORT dd = 0, dtm = 0;
        CHECK(VariantTimeToDosDateTime(dt, (USHORT *)g_ro_page, &dtm) == FALSE, "VariantTimeToDosDateTime RO dd");
        CHECK(VariantTimeToDosDateTime(dt, &dd, &dtm) == TRUE, "VariantTimeToDosDateTime valid");
        CHECK(DosDateTimeToVariantTime(dd, dtm, (double *)g_ro_page) == FALSE, "DosDateTimeToVariantTime RO out");
        double dt2 = 0.0;
        CHECK(DosDateTimeToVariantTime(dd, dtm, &dt2) == TRUE, "DosDateTimeToVariantTime valid");
    }
}

/* ======================== H63-AV-03 + ws2_32 P3s ======================== */

static void test_av03_d3dkmt_sec_ws2(void)
{
    /* 1. D3DKMT* (src/d3dkmt.cpp) */
    HMODULE hGdi = LoadLibraryA("gdi32.dll");
    if (hGdi) {
        typedef LONG (WINAPI *kmt_fn_t)(void *);
        kmt_fn_t pSetPrio = (kmt_fn_t)GetProcAddress(hGdi, "D3DKMTSetContextSchedulingPriority");
        kmt_fn_t pGetMem = (kmt_fn_t)GetProcAddress(hGdi, "D3DKMTGetMemoryBudgetTarget");
        kmt_fn_t pCreateCtx = (kmt_fn_t)GetProcAddress(hGdi, "D3DKMTCreateContext");
        kmt_fn_t pDestroyCtx = (kmt_fn_t)GetProcAddress(hGdi, "D3DKMTDestroyContext");
        if (pSetPrio) CHECK(pSetPrio(g_na_page) != 0, "D3DKMTSetContextSchedulingPriority NA");
        if (pGetMem) CHECK(pGetMem(g_ro_page) != 0, "D3DKMTGetMemoryBudgetTarget RO");
        if (pCreateCtx && pDestroyCtx) {
            CHECK(pCreateCtx(g_ro_page) != 0, "D3DKMTCreateContext RO");
            struct { uint32_t hDev, node, aff, fl; void *priv; uint32_t psz, hint, hCtx; } cc;
            memset(&cc, 0, sizeof(cc));
            CHECK(pCreateCtx(&cc) == 0 && cc.hCtx != 0, "D3DKMTCreateContext valid");
            if (cc.hCtx) CHECK(pDestroyCtx(&cc.hCtx) == 0, "D3DKMTDestroyContext valid");
        }
    }

    /* 2. SetTokenInformation TokenOwner (src/security.cpp:1943) */
    {
        HANDLE tok = NULL;
        if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_ADJUST_DEFAULT, &tok)) {
            void *pg = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            BYTE *sid = (BYTE *)pg;
            sid[0] = 1; sid[1] = 2; sid[7] = 5; /* S-1-5-32-544 */
            *(DWORD *)(sid + 8) = 32;
            *(DWORD *)(sid + 12) = 544;
            void *owner_info = sid;
            FlipArg fa = { pg, PAGE_NOACCESS, 0 };
            HANDLE th = CreateThread(NULL, 0, flip_prot_thread, &fa, 0, NULL);
            for (int i = 0; i < 150; i++)
                SetTokenInformation(tok, TokenOwner, &owner_info, sizeof(owner_info));
            InterlockedExchange(&fa.stop, 1);
            WaitForSingleObject(th, INFINITE);
            CloseHandle(th);
            VirtualFree(pg, 0, MEM_RELEASE);
            CloseHandle(tok);
        }
    }

    /* 3. ws2_32: WSAEnumNetworkEvents, WSAAddressToString/WSAStringToAddress, GetNameInfoW,
     *    WSAEnumProtocolsA, WSADuplicateSocketA, ConnectEx, GetAddressByNameA (>64 protos!) */
    WSADATA wsa;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wsa) == 0, "WSAStartup");
    {
        SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        CHECK(s != INVALID_SOCKET, "socket");
        if (s != INVALID_SOCKET) {
            CHECK(WSAEnumNetworkEvents(s, NULL, (LPWSANETWORKEVENTS)g_ro_page) == SOCKET_ERROR &&
                  WSAGetLastError() == WSAEFAULT, "WSAEnumNetworkEvents RO");
            WSANETWORKEVENTS ne;
            memset(&ne, 0, sizeof(ne));
            CHECK(WSAEnumNetworkEvents(s, NULL, &ne) == 0, "WSAEnumNetworkEvents valid");

            /* ConnectEx with bad sendbuf (exercises tt_peek_copy fix at ws2_32_ext.cpp:119) */
            GUID gConnectEx = WSAID_CONNECTEX;
            LPFN_CONNECTEX pConnectEx = NULL;
            DWORD cb = 0;
            if (WSAIoctl(s, SIO_GET_EXTENSION_FUNCTION_POINTER, &gConnectEx, sizeof(gConnectEx),
                         &pConnectEx, sizeof(pConnectEx), &cb, NULL, NULL) == 0 && pConnectEx) {
                struct sockaddr_in bind_sa;
                memset(&bind_sa, 0, sizeof(bind_sa));
                bind_sa.sin_family = AF_INET;
                bind_sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
                if (bind(s, (struct sockaddr *)&bind_sa, sizeof(bind_sa)) == 0) {
                    struct sockaddr_in dst_sa = bind_sa;
                    dst_sa.sin_port = htons(1);
                    OVERLAPPED ov;
                    memset(&ov, 0, sizeof(ov));
                    DWORD sent = 0;
                    CHECK(!pConnectEx(s, (struct sockaddr *)&dst_sa, sizeof(dst_sa), g_na_page, 16, &sent, &ov) &&
                          WSAGetLastError() == WSAEFAULT, "ConnectEx NA sendbuf");
                }
            }

            /* WSADuplicateSocketA RO */
            CHECK(WSADuplicateSocketA(s, GetCurrentProcessId(), (LPWSAPROTOCOL_INFOA)g_ro_page) == SOCKET_ERROR &&
                  WSAGetLastError() == WSAEFAULT, "WSADuplicateSocketA RO");
            closesocket(s);
        }

        /* WSAAddressToStringW/A & WSAStringToAddressA */
        struct sockaddr_in sa;
        memset(&sa, 0, sizeof(sa));
        sa.sin_family = AF_INET;
        sa.sin_addr.s_addr = htonl(0x7F000001u);
        sa.sin_port = htons(80);
        DWORD olen = 64;
        WCHAR wbuf[64] = { 0 };
        char abuf[64] = { 0 };
        CHECK(WSAAddressToStringW((LPSOCKADDR)&sa, sizeof(sa), NULL, (LPWSTR)g_ro_page, &olen) == SOCKET_ERROR &&
              WSAGetLastError() == WSAEFAULT, "WSAAddressToStringW RO");
        olen = 64;
        CHECK(WSAAddressToStringW((LPSOCKADDR)&sa, sizeof(sa), NULL, wbuf, &olen) == 0 &&
              wcscmp(wbuf, L"127.0.0.1:80") == 0, "WSAAddressToStringW valid");
        olen = 64;
        CHECK(WSAAddressToStringA((LPSOCKADDR)&sa, sizeof(sa), NULL, abuf, &olen) == 0 &&
              strcmp(abuf, "127.0.0.1:80") == 0, "WSAAddressToStringA valid");

        int sal = sizeof(sa);
        struct sockaddr_in sa2;
        CHECK(WSAStringToAddressA("127.0.0.1:80", AF_INET, NULL, (LPSOCKADDR)g_ro_page, &sal) == SOCKET_ERROR &&
              WSAGetLastError() == WSAEFAULT, "WSAStringToAddressA RO");
        sal = sizeof(sa2);
        CHECK(WSAStringToAddressA("127.0.0.1:80", AF_INET, NULL, (LPSOCKADDR)&sa2, &sal) == 0 &&
              sa2.sin_family == AF_INET && sa2.sin_port == htons(80), "WSAStringToAddressA valid");

        /* GetNameInfoW RO */
        WCHAR host[64], serv[32];
        CHECK(GetNameInfoW((const SOCKADDR *)&sa, sizeof(sa), (PWCHAR)g_ro_page, 64, serv, 32, NI_NUMERICHOST | NI_NUMERICSERV) == WSAEFAULT,
              "GetNameInfoW RO host");
        CHECK(GetNameInfoW((const SOCKADDR *)&sa, sizeof(sa), host, 64, serv, 32, NI_NUMERICHOST | NI_NUMERICSERV) == 0 &&
              wcscmp(host, L"127.0.0.1") == 0 && wcscmp(serv, L"80") == 0, "GetNameInfoW valid");

        /* WSAEnumProtocolsA */
        DWORD plen = 0;
        WSAEnumProtocolsA(NULL, NULL, &plen);
        CHECK(plen > 0, "WSAEnumProtocolsA size query");
        CHECK(WSAEnumProtocolsA(NULL, (LPWSAPROTOCOL_INFOA)g_ro_page, &plen) == SOCKET_ERROR &&
              WSAGetLastError() == WSAEFAULT, "WSAEnumProtocolsA RO");

        /* GetAddressByNameA: >64-entry lpiProtocols scan (P3 fix at ws2_32_ws1.cpp:533) */
        HMODULE hWs = GetModuleHandleA("ws2_32.dll");
        typedef int (WINAPI *gabn_a_t)(DWORD, GUID *, char *, int *, DWORD, void *, void *, DWORD *, char *, DWORD *);
        gabn_a_t pGabnA = (gabn_a_t)GetProcAddress(hWs, "GetAddressByNameA");
        if (pGabnA) {
            /* SVCID_TCP(80): {00090050-0000-0000-C000-000000000046} */
            GUID gTcp80 = { 0x00090050, 0x0000, 0x0000, { 0xC0,0,0,0,0,0,0,0x46 } };
            int protos[72];
            for (int i = 0; i < 70; i++) protos[i] = 250; /* non-TCP/UDP dummy entries before index 70 */
            protos[70] = IPPROTO_TCP;
            protos[71] = 0;
            BYTE out_buf[1024];
            DWORD out_len = sizeof(out_buf);
            int cnt = pGabnA(0 /* NS_DEFAULT */, &gTcp80, "localhost", protos, 4 /* RES_SERVICE */, NULL, out_buf, &out_len, NULL, NULL);
            CHECK(cnt >= 1, "GetAddressByNameA >64 lpiProtocols finds IPPROTO_TCP at index 70 (cnt=%d, err=%d)", cnt, WSAGetLastError());

            out_len = sizeof(out_buf);
            CHECK(pGabnA(0, &gTcp80, "localhost", (int *)g_na_page, 4, NULL, out_buf, &out_len, NULL, NULL) == SOCKET_ERROR &&
                  WSAGetLastError() == WSAEFAULT, "GetAddressByNameA NA protos");
        }
    }
    WSACleanup();
}

/* ======================== H63-LIM-01: Artificial Limits Lifted ======================== */

static void test_lim01(void)
{
    /* 1. WdsSeqAlloc > 64 MiB (src/p3_nobuiltin_a.cpp:693) */
    HMODULE hWds = LoadLibraryA("wdscore.dll");
    CHECK(hWds != NULL, "wdscore load");
    if (hWds) {
        typedef void *(WINAPI *wds_alloc_t)(SIZE_T, DWORD);
        typedef BOOL (WINAPI *wds_free_t)(void *);
        wds_alloc_t pAlloc = (wds_alloc_t)GetProcAddress(hWds, "WdsSeqAlloc");
        wds_free_t pFree = (wds_free_t)GetProcAddress(hWds, "WdsSeqFree");
        CHECK(pAlloc && pFree, "WdsSeqAlloc/Free exports");
        if (pAlloc && pFree) {
            CHECK(pAlloc(0, 1) == NULL && GetLastError() == ERROR_INVALID_PARAMETER, "WdsSeqAlloc cb==0");
            SIZE_T big = (SIZE_T)(65u << 20); /* 65 MiB > old 64 MiB cap */
            BYTE *p = (BYTE *)pAlloc(big, 1);
            CHECK(p != NULL, "WdsSeqAlloc 65 MiB succeeds (err=%lu)", (unsigned long)GetLastError());
            if (p) {
                p[0] = 0xAA;
                p[big - 1] = 0x55;
                CHECK(p[0] == 0xAA && p[big - 1] == 0x55, "WdsSeqAlloc 65 MiB writable");
                CHECK(pFree(p) == TRUE, "WdsSeqFree 65 MiB");
            }
        }
    }

    /* 2. FindMimeFromData > 128-WCHAR registry Content Type (src/urlmon.cpp:1182,11235) */
    HMODULE hUrl = LoadLibraryA("urlmon.dll");
    CHECK(hUrl != NULL, "urlmon load");
    if (hUrl) {
        typedef HRESULT (WINAPI *fmd_t)(void *, LPCWSTR, void *, DWORD, LPCWSTR, DWORD, LPWSTR *, DWORD);
        fmd_t pFmd = (fmd_t)GetProcAddress(hUrl, "FindMimeFromData");
        CHECK(pFmd != NULL, "FindMimeFromData export");
        if (pFmd) {
            HKEY hk = NULL;
            const WCHAR *subkey = L".tth63longmime";
            if (RegCreateKeyExW(HKEY_CLASSES_ROOT, subkey, 0, NULL, 0, KEY_WRITE, NULL, &hk, NULL) == ERROR_SUCCESS) {
                WCHAR long_mime[220];
                const WCHAR *pfx = L"application/vnd.titania.h63.";
                wcscpy(long_mime, pfx);
                size_t pos = wcslen(long_mime);
                while (pos < 180) long_mime[pos++] = L'x';
                long_mime[pos] = 0;
                RegSetValueExW(hk, L"Content Type", 0, REG_SZ, (const BYTE *)long_mime, (DWORD)((pos + 1) * sizeof(WCHAR)));
                RegCloseKey(hk);

                LPWSTR out_mime = NULL;
                HRESULT hr = pFmd(NULL, L"http://example.invalid/sample.tth63longmime", NULL, 0, NULL, 0, &out_mime, 0);
                CHECK(hr == S_OK && out_mime != NULL && wcscmp(out_mime, long_mime) == 0,
                      "FindMimeFromData >128-WCHAR Content Type (hr=0x%08lx len=%u)",
                      (unsigned long)hr, out_mime ? (unsigned)wcslen(out_mime) : 0u);
                if (out_mime) CoTaskMemFree(out_mime);
                RegDeleteKeyW(HKEY_CLASSES_ROOT, subkey);
            } else {
                CHECK(0, "RegCreateKeyExW HKCR\\.tth63longmime failed");
            }
        }
    }

    /* 3. DoesUserHavePrivilege (src/setupapi_inf.cpp:7704) */
    HMODULE hSetup = LoadLibraryA("setupapi.dll");
    if (hSetup) {
        typedef BOOL (WINAPI *duhp_t)(const WCHAR *);
        duhp_t pDuhp = (duhp_t)GetProcAddress(hSetup, "DoesUserHavePrivilege");
        if (pDuhp) {
            CHECK(pDuhp(NULL) == FALSE, "DoesUserHavePrivilege NULL");
            (void)pDuhp(L"SeChangeNotifyPrivilege");
        }
    }
}

int main(void)
{
    init_bad_pages();
    test_av02_ntdll_core();
    test_av02_sync_proc_crypto();
    test_av02_shlwapi_mf_oleaut();
    test_av03_d3dkmt_sec_ws2();
    test_lim01();
    if (g_fails) {
        fprintf(stderr, "TEST_H63_P0_AV2_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H63_P0_AV2_1440 OK\n");
    return 0;
}
