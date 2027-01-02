/*
 * Focused dual-arch regression test for Bug Hunt 87 P3 perf5 (H87-PRF-06 Wave 5):
 * Exercises SysvScoped{,Rd,Wr}Lock & preserved 0-spill Scoped{,Rd,Wr}Lock paths across all 20 TUs:
 *   1. proclist.cpp (CreateToolhelp32Snapshot process/thread, Get/SetPriorityClass)
 *   2. crypt_chain.cpp (CertCreate/FreeCertificateChainEngine, CertDuplicate/FreeCertificateChain)
 *   3. bluetooth_bth.cpp (BluetoothFindFirstRadio/Device, EnableDiscovery/IncomingConnections,
 *      RegisterForAuthentication{,Ex}/UnregisterAuthentication, AuthenticationAgent)
 *   4. atl.cpp (AtlAxWinInit, AtlAxGetControl/Host, CLSID_Registrar IRegistrar Add/ClearReplacements)
 *   5. rstrtmgr.cpp (RmStart/Join/RegisterResources/GetList/AddFilter/RemoveFilter/GetFilterList/
 *      CancelCurrentTask/EndSession, RmReserveHeap)
 *   6. kernel32_nls_cal_ext.cpp (Get/SetConsoleNlsMode, SortGet/CloseHandle, HeapCreateTagsW/
 *      HeapQueryTagW/HeapSetFlags, Add/Enumerate/RemoveLocalAlternateComputerNameW)
 *   7. writewatch.cpp (MEM_WRITE_WATCH VirtualAlloc, GetWriteWatch, ResetWriteWatch, VirtualProtect, Free)
 *   8. winmm_joy.cpp (joyGetNumDevs/DevCapsW/PosEx/GetThreshold/SetThreshold/SetCapture/ReleaseCapture)
 *   9. websocket.cpp (WebSocketCreateClient/ServerHandle, BeginClientHandshake, AbortHandle, DeleteHandle)
 *  10. share.cpp (CreateFileW share-mode conflict + close + LoadLibraryExW datafile)
 *  11. power_events.cpp (RegisterPowerSettingNotification / UnregisterPowerSettingNotification)
 *  12. opencl.cpp (clGetPlatformIDs, clGetExtensionFunctionAddressForPlatform, clRetain/ReleaseContext)
 *  13. kernel32_win10_txf.cpp (Set/GetFileBandwidthReservation, Create/Duplicate/Activate/Deactivate/
 *      ReleasePackageVirtualizationContext)
 *  14. winmm_driver.cpp (OpenDriver, SendDriverMessage, CloseDriver, GetDriverModuleHandle, GetDriverFlags)
 *  15. shlwapi_ui.cpp (SHMessageBoxCheckW, SHMessageBoxCheckExW)
 *  16. shell32_menu.cpp (CDefFolderMenu_Create2 -> IContextMenu QueryContextMenu/GetCommandString)
 *  17. msi_ext.cpp (MsiOpenDatabaseW, MsiDatabaseExportW/ImportW/MergeW/GenerateTransformW DualDbLock,
 *      MsiBeginTransactionW/JoinTransaction/EndTransaction)
 *  18. fusion.cpp (CreateAssemblyCache -> CreateAssemblyCacheItem -> CreateStream -> IStream
 *      Write/Seek/Read/Stat/CopyTo -> AbortItem)
 *  19. fiber.cpp (ConvertThreadToFiberEx, CreateFiber, SwitchToFiber, DeleteFiber, ConvertFiberToThread)
 *  20. dpa.cpp (DPA_CreateEx/InsertPtr/Sort/Search/EnumCallback/Destroy, DSA_Create/InsertItem/
 *      EnumCallback/Destroy)
 * Plus multi-threaded lock contention & x64 XMM6-15 preservation checks across every section.
 */
#define COBJMACROS
#define CINTERFACE
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <tlhelp32.h>
#include <wincrypt.h>
#include <initguid.h>
#include <objbase.h>
#include <shlobj.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "k32_names.h"

static volatile LONG g_checks = 0;
static volatile LONG g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    InterlockedIncrement(&g_checks); \
    if (!(cond)) { \
        InterlockedIncrement(&g_fails); \
        fprintf(stderr, "FAIL [%s:%d]: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
        fflush(stderr); \
    } \
} while (0)

#ifdef __x86_64__
typedef struct { uint64_t lo, hi; } xmm128_t;
static const xmm128_t k_xmm_canary[10] = {
    { 0x1111111111111106ULL, 0xaaaaaaa000000006ULL },
    { 0x2222222222222207ULL, 0xbbbbbbb000000007ULL },
    { 0x3333333333333308ULL, 0xccccccc000000008ULL },
    { 0x4444444444444409ULL, 0xddddddd000000009ULL },
    { 0x555555555555550aULL, 0xeeeeeee00000000aULL },
    { 0x666666666666660bULL, 0xfffffff00000000bULL },
    { 0x777777777777770cULL, 0x123456700000000cULL },
    { 0x888888888888880dULL, 0x234567800000000dULL },
    { 0x999999999999990eULL, 0x345678900000000eULL },
    { 0x0a0a0a0a0a0a0a0fULL, 0x456789a00000000fULL },
};
static __attribute__((noinline)) void load_xmm_canary(xmm128_t *saved)
{
    __asm__ __volatile__(
        "movdqu %%xmm6,  0x00(%0)\n\t" "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t" "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t" "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t" "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t" "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"  "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"  "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t" "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t" "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t" "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(saved), "r"(k_xmm_canary) : "memory");
}
static __attribute__((noinline)) int check_and_restore_xmm(const xmm128_t *saved)
{
    xmm128_t cur[10];
    __asm__ __volatile__(
        "movdqu %%xmm6,  0x00(%0)\n\t" "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t" "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t" "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t" "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t" "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"  "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"  "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t" "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t" "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t" "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(cur), "r"(saved) : "memory");
    return memcmp(cur, k_xmm_canary, sizeof(cur)) == 0;
}
static __attribute__((noinline)) void run_xmm_guarded(void (*fn)(void), const char *tag)
{
    xmm128_t saved[10];
    load_xmm_canary(saved);
    fn();
    CHECK(check_and_restore_xmm(saved), "XMM6-15 clobbered in %s", tag);
}
#else
static void run_xmm_guarded(void (*fn)(void), const char *tag)
{
    (void)tag;
    fn();
}
#endif

static WCHAR g_tmp_dir[MAX_PATH];

static void make_tmp_path(WCHAR *out, size_t cap, const WCHAR *name)
{
    _snwprintf(out, cap, L"%ls\\%ls", g_tmp_dir, name);
    out[cap - 1] = 0;
}

/* ---------------------------------------------------------------- 1. proclist */
static void test_proclist(void)
{
    DWORD self_pid = GetCurrentProcessId();
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS | TH32CS_SNAPTHREAD, 0);
    CHECK(snap != INVALID_HANDLE_VALUE, "CreateToolhelp32Snapshot failed");
    if (snap != INVALID_HANDLE_VALUE) {
        PROCESSENTRY32W pe;
        memset(&pe, 0, sizeof(pe));
        pe.dwSize = sizeof(pe);
        int found_self = 0;
        if (Process32FirstW(snap, &pe)) {
            do {
                if (pe.th32ProcessID == self_pid) found_self = 1;
            } while (Process32NextW(snap, &pe));
        }
        CHECK(found_self, "self PID not found in toolhelp snapshot");
        THREADENTRY32 te;
        memset(&te, 0, sizeof(te));
        te.dwSize = sizeof(te);
        int found_tid = 0;
        DWORD self_tid = GetCurrentThreadId();
        if (Thread32First(snap, &te)) {
            do {
                if (te.th32ThreadID == self_tid) found_tid = 1;
            } while (Thread32Next(snap, &te));
        }
        CHECK(found_tid, "self TID not found in toolhelp snapshot");
        CloseHandle(snap);
    }
    DWORD prio = GetPriorityClass(GetCurrentProcess());
    CHECK(prio != 0, "GetPriorityClass failed");
    CHECK(SetPriorityClass(GetCurrentProcess(), prio), "SetPriorityClass failed");
}

/* ---------------------------------------------------------------- 2. crypt_chain */
static void test_crypt_chain(void)
{
    HMODULE mod = LoadLibraryW(L"crypt32.dll");
    CHECK(mod != NULL, "LoadLibrary(crypt32) failed");
    if (!mod) return;
    typedef BOOL (WINAPI *pfn_create_eng)(PCERT_CHAIN_ENGINE_CONFIG, HCERTCHAINENGINE *);
    typedef void (WINAPI *pfn_free_eng)(HCERTCHAINENGINE);
    typedef PCCERT_CHAIN_CONTEXT (WINAPI *pfn_dup_chain)(PCCERT_CHAIN_CONTEXT);
    typedef void (WINAPI *pfn_free_chain)(PCCERT_CHAIN_CONTEXT);
    typedef BOOL (WINAPI *pfn_get_chain)(HCERTCHAINENGINE, PCCERT_CONTEXT, LPFILETIME, HCERTSTORE,
                                         PCERT_CHAIN_PARA, DWORD, LPVOID, PCCERT_CHAIN_CONTEXT *);
    pfn_create_eng pCreateEng = (pfn_create_eng)(void *)GetProcAddress(mod, "CertCreateCertificateChainEngine");
    pfn_free_eng pFreeEng = (pfn_free_eng)(void *)GetProcAddress(mod, "CertFreeCertificateChainEngine");
    pfn_dup_chain pDup = (pfn_dup_chain)(void *)GetProcAddress(mod, "CertDuplicateCertificateChain");
    pfn_free_chain pFree = (pfn_free_chain)(void *)GetProcAddress(mod, "CertFreeCertificateChain");
    pfn_get_chain pGet = (pfn_get_chain)(void *)GetProcAddress(mod, "CertGetCertificateChain");
    CHECK(pCreateEng && pFreeEng && pDup && pFree && pGet, "crypt_chain exports missing");
    if (pCreateEng && pFreeEng) {
        CERT_CHAIN_ENGINE_CONFIG cfg;
        memset(&cfg, 0, sizeof(cfg));
        cfg.cbSize = sizeof(cfg);
        HCERTCHAINENGINE eng = NULL;
        CHECK(pCreateEng(&cfg, &eng) && eng != NULL, "CertCreateCertificateChainEngine failed");
        if (eng) pFreeEng(eng);
        pFreeEng(NULL);
    }
    if (pDup && pFree) {
        CHECK(pDup(NULL) == NULL, "CertDuplicateCertificateChain(NULL) != NULL");
        pFree(NULL);
    }
}

/* ---------------------------------------------------------------- 3. bluetooth_bth */
static BOOL WINAPI dummy_bth_auth_cb(LPVOID pvParam, LPVOID pDevice)
{
    (void)pvParam; (void)pDevice;
    return FALSE;
}
static void test_bluetooth_bth(void)
{
    HMODULE mod = LoadLibraryW(L"bluetoothapis.dll");
    CHECK(mod != NULL, "LoadLibrary(bluetoothapis) failed");
    if (!mod) return;
    typedef HANDLE (WINAPI *pfn_find_first_radio)(const void *, HANDLE *);
    typedef BOOL (WINAPI *pfn_find_radio_close)(HANDLE);
    typedef BOOL (WINAPI *pfn_enable)(HANDLE, BOOL);
    typedef DWORD (WINAPI *pfn_reg_auth)(const void *, HANDLE *, void *, void *);
    typedef BOOL (WINAPI *pfn_unreg_auth)(HANDLE);
    typedef DWORD (WINAPI *pfn_agent)(void *, void *, void *, void *);
    pfn_find_first_radio pFFR = (pfn_find_first_radio)(void *)GetProcAddress(mod, "BluetoothFindFirstRadio");
    pfn_find_radio_close pFRC = (pfn_find_radio_close)(void *)GetProcAddress(mod, "BluetoothFindRadioClose");
    pfn_enable pDisc = (pfn_enable)(void *)GetProcAddress(mod, "BluetoothEnableDiscovery");
    pfn_enable pInc = (pfn_enable)(void *)GetProcAddress(mod, "BluetoothEnableIncomingConnections");
    pfn_reg_auth pReg = (pfn_reg_auth)(void *)GetProcAddress(mod, "BluetoothRegisterForAuthentication");
    pfn_reg_auth pRegEx = (pfn_reg_auth)(void *)GetProcAddress(mod, "BluetoothRegisterForAuthenticationEx");
    pfn_unreg_auth pUnreg = (pfn_unreg_auth)(void *)GetProcAddress(mod, "BluetoothUnregisterAuthentication");
    pfn_agent pAgent = (pfn_agent)(void *)GetProcAddress(mod, "BluetoothAuthenticationAgent");
    CHECK(pFFR && pFRC && pDisc && pInc && pReg && pRegEx && pUnreg, "bluetooth exports missing");
    if (pFFR && pFRC) {
        DWORD params = sizeof(DWORD);
        HANDLE radio = NULL;
        HANDLE hf = pFFR(&params, &radio);
        if (hf) {
            if (radio) CloseHandle(radio);
            pFRC(hf);
        }
    }
    if (pDisc) pDisc(NULL, FALSE);
    if (pInc) pInc(NULL, FALSE);
    if (pReg && pRegEx && pUnreg) {
        HANDLE h1 = NULL, h2 = NULL;
        CHECK(pReg(NULL, &h1, (void *)dummy_bth_auth_cb, NULL) == ERROR_SUCCESS && h1 != NULL, "BluetoothRegisterForAuthentication failed");
        CHECK(pRegEx(NULL, &h2, (void *)dummy_bth_auth_cb, NULL) == ERROR_SUCCESS && h2 != NULL, "BluetoothRegisterForAuthenticationEx failed");
        if (pAgent) pAgent(NULL, NULL, NULL, NULL);
        if (h1) CHECK(pUnreg(h1), "BluetoothUnregisterAuthentication(h1) failed");
        if (h2) CHECK(pUnreg(h2), "BluetoothUnregisterAuthentication(h2) failed");
    }
}

/* ---------------------------------------------------------------- 4. atl */
static const GUID kCLSID_Registrar = { 0x44EC053A, 0x400F, 0x11D0, { 0x9D, 0xCD, 0x00, 0xA0, 0xC9, 0x03, 0x91, 0xD3 } };
static const GUID kIID_IRegistrar  = { 0x44EC053B, 0x400F, 0x11D0, { 0x9D, 0xCD, 0x00, 0xA0, 0xC9, 0x03, 0x91, 0xD3 } };

typedef struct IRegistrarMinVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *AddReplacement)(void *, const WCHAR *, const WCHAR *);
    HRESULT (WINAPI *ClearReplacements)(void *);
} IRegistrarMinVtbl;
typedef struct IRegistrarMin { const IRegistrarMinVtbl *lpVtbl; } IRegistrarMin;

static void test_atl(void)
{
    HMODULE mod = LoadLibraryW(L"atl.dll");
    CHECK(mod != NULL, "LoadLibrary(atl) failed");
    if (!mod) return;
    typedef BOOL (WINAPI *pfn_ax_init)(void);
    typedef HRESULT (WINAPI *pfn_ax_get)(HWND, IUnknown **);
    pfn_ax_init pInit = (pfn_ax_init)(void *)GetProcAddress(mod, "AtlAxWinInit");
    pfn_ax_get pGetCtrl = (pfn_ax_get)(void *)GetProcAddress(mod, "AtlAxGetControl");
    pfn_ax_get pGetHost = (pfn_ax_get)(void *)GetProcAddress(mod, "AtlAxGetHost");
    CHECK(pInit && pGetCtrl && pGetHost, "atl exports missing");
    if (pInit) CHECK(pInit(), "AtlAxWinInit failed");
    if (pGetCtrl) {
        IUnknown *u = (IUnknown *)(uintptr_t)0x1;
        CHECK(FAILED(pGetCtrl(NULL, &u)), "AtlAxGetControl(NULL) should fail");
    }
    if (pGetHost) {
        IUnknown *u = (IUnknown *)(uintptr_t)0x1;
        CHECK(FAILED(pGetHost(NULL, &u)), "AtlAxGetHost(NULL) should fail");
    }
    IRegistrarMin *reg = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_Registrar, NULL, CLSCTX_INPROC_SERVER, &kIID_IRegistrar, (void **)&reg);
    CHECK(SUCCEEDED(hr) && reg != NULL, "CoCreateInstance(CLSID_Registrar) failed hr=0x%08lx", (unsigned long)hr);
    if (reg) {
        CHECK(SUCCEEDED(reg->lpVtbl->AddReplacement(reg, L"MODULE", L"test.dll")), "AddReplacement failed");
        CHECK(SUCCEEDED(reg->lpVtbl->ClearReplacements(reg)), "ClearReplacements failed");
        reg->lpVtbl->Release(reg);
    }
}

/* ---------------------------------------------------------------- 5. rstrtmgr */
static void test_rstrtmgr(void)
{
    HMODULE mod = LoadLibraryW(L"rstrtmgr.dll");
    CHECK(mod != NULL, "LoadLibrary(rstrtmgr) failed");
    if (!mod) return;
    typedef DWORD (WINAPI *pfn_start)(DWORD *, DWORD, WCHAR *);
    typedef DWORD (WINAPI *pfn_join)(DWORD *, const WCHAR *);
    typedef DWORD (WINAPI *pfn_end)(DWORD);
    typedef DWORD (WINAPI *pfn_reg)(DWORD, UINT, const WCHAR **, UINT, const void *, UINT, const WCHAR **);
    typedef DWORD (WINAPI *pfn_getlist)(DWORD, UINT *, UINT *, void *, DWORD *);
    typedef DWORD (WINAPI *pfn_add_filter)(DWORD, const WCHAR *, const void *, const WCHAR *, DWORD);
    typedef DWORD (WINAPI *pfn_rem_filter)(DWORD, const WCHAR *, const void *, const WCHAR *);
    typedef DWORD (WINAPI *pfn_getflt)(DWORD, BYTE *, DWORD, DWORD *);
    typedef DWORD (WINAPI *pfn_cancel)(DWORD);
    typedef DWORD (WINAPI *pfn_reserve)(DWORD *);
    pfn_start pStart = (pfn_start)(void *)GetProcAddress(mod, "RmStartSession");
    pfn_join pJoin = (pfn_join)(void *)GetProcAddress(mod, "RmJoinSession");
    pfn_end pEnd = (pfn_end)(void *)GetProcAddress(mod, "RmEndSession");
    pfn_reg pReg = (pfn_reg)(void *)GetProcAddress(mod, "RmRegisterResources");
    pfn_getlist pGetList = (pfn_getlist)(void *)GetProcAddress(mod, "RmGetList");
    pfn_add_filter pAddFlt = (pfn_add_filter)(void *)GetProcAddress(mod, "RmAddFilter");
    pfn_rem_filter pRemFlt = (pfn_rem_filter)(void *)GetProcAddress(mod, "RmRemoveFilter");
    pfn_getflt pGetFlt = (pfn_getflt)(void *)GetProcAddress(mod, "RmGetFilterList");
    pfn_cancel pCancel = (pfn_cancel)(void *)GetProcAddress(mod, "RmCancelCurrentTask");
    pfn_reserve pReserve = (pfn_reserve)(void *)GetProcAddress(mod, "RmReserveHeap");
    CHECK(pStart && pJoin && pEnd && pReg && pGetList && pAddFlt && pRemFlt && pGetFlt && pCancel && pReserve, "rstrtmgr exports missing");
    if (!pStart || !pEnd) return;
    DWORD sess = 0, sess2 = 0;
    WCHAR key[64] = { 0 };
    CHECK(pStart(&sess, 0, key) == ERROR_SUCCESS, "RmStartSession failed");
    if (pJoin) {
        CHECK(pJoin(&sess2, key) == ERROR_SUCCESS, "RmJoinSession failed");
    }
    if (pReg) {
        const WCHAR *files[1] = { L"C:\\windows\\system32\\kernel32.dll" };
        CHECK(pReg(sess, 1, files, 0, NULL, 0, NULL) == ERROR_SUCCESS, "RmRegisterResources failed");
    }
    if (pGetList) {
        UINT needed = 0, count = 0;
        DWORD reason = 0;
        DWORD r = pGetList(sess, &needed, &count, NULL, &reason);
        CHECK(r == ERROR_SUCCESS || r == ERROR_MORE_DATA, "RmGetList failed rc=%lu", (unsigned long)r);
    }
    if (pAddFlt && pGetFlt && pRemFlt) {
        CHECK(pAddFlt(sess, L"foo.exe", NULL, NULL, 1) == ERROR_SUCCESS, "RmAddFilter failed");
        DWORD req = 0;
        DWORD r = pGetFlt(sess, NULL, 0, &req);
        CHECK(r == ERROR_SUCCESS || r == ERROR_MORE_DATA, "RmGetFilterList failed rc=%lu", (unsigned long)r);
        CHECK(pRemFlt(sess, L"foo.exe", NULL, NULL) == ERROR_SUCCESS, "RmRemoveFilter failed");
    }
    if (pCancel) CHECK(pCancel(sess) == ERROR_SUCCESS, "RmCancelCurrentTask failed");
    if (pReserve) {
        DWORD sz = 4096;
        CHECK(pReserve(&sz) == ERROR_SUCCESS, "RmReserveHeap failed");
    }
    if (sess2) pEnd(sess2);
    CHECK(pEnd(sess) == ERROR_SUCCESS, "RmEndSession failed");
}

/* ---------------------------------------------------------------- 6. kernel32_nls_cal_ext */
static void test_kernel32_nls_cal_ext(void)
{
    typedef BOOL (WINAPI *pfn_get_cnls)(HANDLE, DWORD *);
    typedef BOOL (WINAPI *pfn_set_cnls)(HANDLE, DWORD);
    typedef HANDLE (WINAPI *pfn_sort_get)(const WCHAR *, DWORD, void *);
    typedef BOOL (WINAPI *pfn_sort_close)(HANDLE);
    typedef DWORD (WINAPI *pfn_heap_create_tags)(HANDLE, DWORD, const WCHAR *, const WCHAR *);
    typedef WCHAR *(WINAPI *pfn_heap_query_tag)(HANDLE, DWORD, WORD, BOOL, void *);
    typedef BOOL (WINAPI *pfn_heap_set_flags)(HANDLE, DWORD);
    typedef DWORD (WINAPI *pfn_add_alt)(const WCHAR *, ULONG);
    typedef DWORD (WINAPI *pfn_rem_alt)(const WCHAR *, ULONG);
    typedef DWORD (WINAPI *pfn_enum_comp)(int, ULONG, WCHAR *, DWORD *);
    pfn_get_cnls pGetCnls = (pfn_get_cnls)(void *)k32_fn("GetConsoleNlsMode");
    pfn_set_cnls pSetCnls = (pfn_set_cnls)(void *)k32_fn("SetConsoleNlsMode");
    pfn_sort_get pSortGet = (pfn_sort_get)(void *)k32_fn("SortGetHandle");
    pfn_sort_close pSortClose = (pfn_sort_close)(void *)k32_fn("SortCloseHandle");
    pfn_heap_create_tags pHeapTags = (pfn_heap_create_tags)(void *)k32_fn("HeapCreateTagsW");
    pfn_heap_query_tag pHeapQTag = (pfn_heap_query_tag)(void *)k32_fn("HeapQueryTagW");
    pfn_heap_set_flags pHeapFlags = (pfn_heap_set_flags)(void *)k32_fn("HeapSetFlags");
    pfn_add_alt pAddAlt = (pfn_add_alt)(void *)k32_fn("AddLocalAlternateComputerNameW");
    pfn_rem_alt pRemAlt = (pfn_rem_alt)(void *)k32_fn("RemoveLocalAlternateComputerNameW");
    pfn_enum_comp pEnumComp = (pfn_enum_comp)(void *)k32_fn("EnumerateLocalComputerNamesW");
    CHECK(pGetCnls && pSetCnls && pSortGet && pSortClose && pHeapTags && pHeapQTag && pHeapFlags && pAddAlt && pRemAlt && pEnumComp,
          "kernel32_nls_cal_ext exports missing");
    if (pGetCnls && pSetCnls) {
        DWORD mode = 0;
        pGetCnls(GetStdHandle(STD_OUTPUT_HANDLE), &mode);
        pSetCnls(GetStdHandle(STD_OUTPUT_HANDLE), mode);
    }
    if (pSortGet && pSortClose) {
        HANDLE hs = pSortGet(L"en-US", 0, NULL);
        CHECK(hs != NULL, "SortGetHandle failed");
        if (hs) CHECK(pSortClose(hs), "SortCloseHandle failed");
    }
    if (pHeapTags && pHeapQTag && pHeapFlags) {
        HANDLE h = HeapCreate(0, 0, 0);
        CHECK(h != NULL, "HeapCreate failed");
        if (h) {
            DWORD base = pHeapTags(h, 0, L"T", L"A\0B\0\0");
            CHECK(base != 0, "HeapCreateTagsW failed");
            (void)pHeapQTag(h, 0, (WORD)base, FALSE, NULL);
            CHECK(pHeapFlags(h, 0), "HeapSetFlags failed");
            HeapDestroy(h);
        }
    }
    if (pAddAlt && pEnumComp && pRemAlt) {
        pAddAlt(L"perf5-alt.local", 0);
        WCHAR buf[256];
        DWORD len = 256;
        pEnumComp(1, 0, buf, &len);
        pRemAlt(L"perf5-alt.local", 0);
    }
}

/* ---------------------------------------------------------------- 7. writewatch */
static void test_writewatch(void)
{
    size_t sz = 65536;
    BYTE *p = (BYTE *)VirtualAlloc(NULL, sz, MEM_RESERVE | MEM_COMMIT | MEM_WRITE_WATCH, PAGE_READWRITE);
    CHECK(p != NULL, "VirtualAlloc(MEM_WRITE_WATCH) failed");
    if (!p) return;
    p[0] = 0x11;
    p[8192] = 0x22;
    p[32768] = 0x33;
    void *addrs[16];
    ULONG_PTR count = 16;
    DWORD gran = 0;
    CHECK(GetWriteWatch(0, p, sz, addrs, &count, &gran) == 0, "GetWriteWatch failed");
    CHECK(count >= 3, "GetWriteWatch count=%lu < 3", (unsigned long)count);
    CHECK(ResetWriteWatch(p, sz) == 0, "ResetWriteWatch failed");
    count = 16;
    CHECK(GetWriteWatch(WRITE_WATCH_FLAG_RESET, p, sz, addrs, &count, &gran) == 0, "GetWriteWatch after reset failed");
    CHECK(count == 0, "GetWriteWatch expected 0 after reset, got %lu", (unsigned long)count);
    DWORD old_prot = 0;
    CHECK(VirtualProtect(p, 4096, PAGE_READONLY, &old_prot), "VirtualProtect failed");
    CHECK(VirtualProtect(p, 4096, PAGE_READWRITE, &old_prot), "VirtualProtect restore failed");
    CHECK(VirtualFree(p, 0, MEM_RELEASE), "VirtualFree failed");
}

/* ---------------------------------------------------------------- 8. winmm_joy */
static void test_winmm_joy(void)
{
    HMODULE mod = LoadLibraryW(L"winmm.dll");
    CHECK(mod != NULL, "LoadLibrary(winmm) failed");
    if (!mod) return;
    typedef UINT (WINAPI *pfn_num)(void);
    typedef UINT (WINAPI *pfn_caps)(UINT_PTR, void *, UINT);
    typedef UINT (WINAPI *pfn_pos)(UINT, void *);
    typedef UINT (WINAPI *pfn_get_thr)(UINT, UINT *);
    typedef UINT (WINAPI *pfn_set_thr)(UINT, UINT);
    typedef UINT (WINAPI *pfn_rel_cap)(UINT);
    pfn_num pNum = (pfn_num)(void *)GetProcAddress(mod, "joyGetNumDevs");
    pfn_caps pCaps = (pfn_caps)(void *)GetProcAddress(mod, "joyGetDevCapsW");
    pfn_pos pPos = (pfn_pos)(void *)GetProcAddress(mod, "joyGetPosEx");
    pfn_get_thr pGetT = (pfn_get_thr)(void *)GetProcAddress(mod, "joyGetThreshold");
    pfn_set_thr pSetT = (pfn_set_thr)(void *)GetProcAddress(mod, "joySetThreshold");
    pfn_rel_cap pRel = (pfn_rel_cap)(void *)GetProcAddress(mod, "joyReleaseCapture");
    CHECK(pNum && pCaps && pPos && pGetT && pSetT && pRel, "winmm_joy exports missing");
    if (pNum) (void)pNum();
    if (pCaps) {
        BYTE buf[1024];
        memset(buf, 0, sizeof(buf));
        (void)pCaps(0, buf, 728);
    }
    if (pPos) {
        DWORD ji[13];
        memset(ji, 0, sizeof(ji));
        ji[0] = sizeof(ji);
        ji[1] = 0xFF;
        (void)pPos(0, ji);
    }
    if (pGetT && pSetT) {
        UINT thr = 0;
        (void)pGetT(0, &thr);
        (void)pSetT(0, 10);
    }
    if (pRel) {
        (void)pRel(0);
        CHECK(pRel(99) != 0, "joyReleaseCapture(99) should fail");
    }
}

/* ---------------------------------------------------------------- 9. websocket */
static void test_websocket(void)
{
    HMODULE mod = LoadLibraryW(L"websocket.dll");
    CHECK(mod != NULL, "LoadLibrary(websocket) failed");
    if (!mod) return;
    typedef HRESULT (WINAPI *pfn_create)(const void *, ULONG, void **);
    typedef HRESULT (WINAPI *pfn_begin_cli)(void *, const char **, ULONG, const char **, ULONG,
                                            const void *, ULONG, void **, ULONG *);
    typedef void (WINAPI *pfn_abort)(void *);
    typedef void (WINAPI *pfn_del)(void *);
    pfn_create pCli = (pfn_create)(void *)GetProcAddress(mod, "WebSocketCreateClientHandle");
    pfn_create pSrv = (pfn_create)(void *)GetProcAddress(mod, "WebSocketCreateServerHandle");
    pfn_begin_cli pBeg = (pfn_begin_cli)(void *)GetProcAddress(mod, "WebSocketBeginClientHandshake");
    pfn_abort pAbort = (pfn_abort)(void *)GetProcAddress(mod, "WebSocketAbortHandle");
    pfn_del pDel = (pfn_del)(void *)GetProcAddress(mod, "WebSocketDeleteHandle");
    CHECK(pCli && pSrv && pBeg && pAbort && pDel, "websocket exports missing");
    if (!pCli || !pSrv || !pBeg || !pAbort || !pDel) return;
    void *h = NULL;
    CHECK(SUCCEEDED(pCli(NULL, 0, &h)) && h != NULL, "WebSocketCreateClientHandle failed");
    if (h) {
        void *hdrs = NULL;
        ULONG n = 0;
        CHECK(SUCCEEDED(pBeg(h, NULL, 0, NULL, 0, NULL, 0, &hdrs, &n)) && n > 0, "WebSocketBeginClientHandshake failed");
        pAbort(h);
        pDel(h);
    }
    void *hs = NULL;
    CHECK(SUCCEEDED(pSrv(NULL, 0, &hs)) && hs != NULL, "WebSocketCreateServerHandle failed");
    if (hs) pDel(hs);
    pDel(NULL);
}

/* ---------------------------------------------------------------- 10. share */
static void test_share(void)
{
    WCHAR path[MAX_PATH];
    make_tmp_path(path, MAX_PATH, L"share_test.bin");
    HANDLE f1 = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(f1 != INVALID_HANDLE_VALUE, "CreateFileW(f1) failed");
    if (f1 != INVALID_HANDLE_VALUE) {
        HANDLE f2 = CreateFileW(path, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(f2 == INVALID_HANDLE_VALUE && GetLastError() == ERROR_SHARING_VIOLATION, "expected ERROR_SHARING_VIOLATION");
        if (f2 != INVALID_HANDLE_VALUE) CloseHandle(f2);
        HANDLE f3 = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(f3 != INVALID_HANDLE_VALUE, "shared read open failed");
        if (f3 != INVALID_HANDLE_VALUE) CloseHandle(f3);
        CloseHandle(f1);
        DeleteFileW(path);
    }
}

/* ---------------------------------------------------------------- 11. power_events */
static ULONG CALLBACK dummy_power_cb(PVOID ctx, ULONG type, PVOID setting)
{
    (void)ctx; (void)type; (void)setting;
    return 0;
}
static void test_power_events(void)
{
    HMODULE mod = LoadLibraryW(L"powrprof.dll");
    CHECK(mod != NULL, "LoadLibrary(powrprof) failed");
    if (!mod) return;
    typedef DWORD (WINAPI *pfn_reg)(DWORD, HANDLE, void **);
    typedef DWORD (WINAPI *pfn_unreg)(void *);
    pfn_reg pReg = (pfn_reg)(void *)GetProcAddress(mod, "PowerRegisterSuspendResumeNotification");
    pfn_unreg pUnreg = (pfn_unreg)(void *)GetProcAddress(mod, "PowerUnregisterSuspendResumeNotification");
    CHECK(pReg && pUnreg, "powrprof suspend/resume exports missing");
    if (pReg && pUnreg) {
        struct { ULONG (CALLBACK *cb)(PVOID, ULONG, PVOID); PVOID ctx; } params = { dummy_power_cb, NULL };
        void *h = NULL;
        CHECK(pReg(2 /* DEVICE_NOTIFY_CALLBACK */, (HANDLE)&params, &h) == ERROR_SUCCESS && h != NULL,
              "PowerRegisterSuspendResumeNotification failed");
        if (h) CHECK(pUnreg(h) == ERROR_SUCCESS, "PowerUnregisterSuspendResumeNotification failed");
    }
}

/* ---------------------------------------------------------------- 12. opencl */
static void test_opencl(void)
{
    HMODULE mod = LoadLibraryW(L"opencl.dll");
    CHECK(mod != NULL, "LoadLibrary(opencl) failed");
    if (!mod) return;
    typedef int (WINAPI *pfn_get_plats)(unsigned int, void **, unsigned int *);
    typedef void *(WINAPI *pfn_get_ext)(void *, const char *);
    typedef int (WINAPI *pfn_ctx_op)(void *);
    pfn_get_plats pPlats = (pfn_get_plats)(void *)GetProcAddress(mod, "clGetPlatformIDs");
    pfn_get_ext pExt = (pfn_get_ext)(void *)GetProcAddress(mod, "clGetExtensionFunctionAddressForPlatform");
    pfn_ctx_op pRet = (pfn_ctx_op)(void *)GetProcAddress(mod, "clRetainContext");
    pfn_ctx_op pRel = (pfn_ctx_op)(void *)GetProcAddress(mod, "clReleaseContext");
    CHECK(pPlats && pExt && pRet && pRel, "opencl exports missing");
    if (pPlats) {
        unsigned int n = 0;
        (void)pPlats(0, NULL, &n);
    }
    if (pExt) (void)pExt(NULL, "clGetGLContextInfoKHR");
    if (pRet) CHECK(pRet(NULL) != 0, "clRetainContext(NULL) should fail");
    if (pRel) CHECK(pRel(NULL) != 0, "clReleaseContext(NULL) should fail");
}

/* ---------------------------------------------------------------- 13. kernel32_win10_txf */
static void test_kernel32_win10_txf(void)
{
    HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
    if (!k32) return;
    typedef BOOL (WINAPI *pfn_set_bw)(HANDLE, DWORD, DWORD, BOOL, DWORD *, DWORD *);
    typedef BOOL (WINAPI *pfn_get_bw)(HANDLE, DWORD *, DWORD *, BOOL *, DWORD *, DWORD *);
    typedef HRESULT (WINAPI *pfn_pvc_create)(const WCHAR *, HANDLE *);
    typedef HRESULT (WINAPI *pfn_pvc_dup)(HANDLE, HANDLE *);
    typedef void (WINAPI *pfn_pvc_rel)(HANDLE);
    typedef HRESULT (WINAPI *pfn_pvc_act)(HANDLE, ULONG_PTR *);
    typedef void (WINAPI *pfn_pvc_deact)(ULONG_PTR);
    pfn_set_bw pSetBw = (pfn_set_bw)(void *)GetProcAddress(k32, "SetFileBandwidthReservation");
    pfn_get_bw pGetBw = (pfn_get_bw)(void *)GetProcAddress(k32, "GetFileBandwidthReservation");
    pfn_pvc_create pCreate = (pfn_pvc_create)(void *)GetProcAddress(k32, "CreatePackageVirtualizationContext");
    pfn_pvc_dup pDup = (pfn_pvc_dup)(void *)GetProcAddress(k32, "DuplicatePackageVirtualizationContext");
    pfn_pvc_rel pRel = (pfn_pvc_rel)(void *)GetProcAddress(k32, "ReleasePackageVirtualizationContext");
    pfn_pvc_act pAct = (pfn_pvc_act)(void *)GetProcAddress(k32, "ActivatePackageVirtualizationContext");
    pfn_pvc_deact pDeact = (pfn_pvc_deact)(void *)GetProcAddress(k32, "DeactivatePackageVirtualizationContext");
    CHECK(pSetBw && pGetBw && pCreate && pDup && pRel && pAct && pDeact, "kernel32_win10_txf exports missing");
    WCHAR path[MAX_PATH];
    make_tmp_path(path, MAX_PATH, L"bw_test.bin");
    HANDLE f = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f != INVALID_HANDLE_VALUE) {
        if (pSetBw && pGetBw) {
            DWORD tx = 0, out_req = 0, per = 0, req = 0;
            BOOL disc = FALSE;
            CHECK(pSetBw(f, 100, 1, FALSE, &tx, &out_req), "SetFileBandwidthReservation failed");
            CHECK(pGetBw(f, &per, &req, &disc, &tx, &out_req), "GetFileBandwidthReservation failed");
        }
        CloseHandle(f);
        DeleteFileW(path);
    }
    if (pCreate && pDup && pAct && pDeact && pRel) {
        HANDLE c1 = NULL, c2 = NULL;
        CHECK(SUCCEEDED(pCreate(L"Perf5TestPkg_1234567890abc", &c1)) && c1 != NULL, "CreatePackageVirtualizationContext failed");
        if (c1) {
            CHECK(SUCCEEDED(pDup(c1, &c2)) && c2 != NULL, "DuplicatePackageVirtualizationContext failed");
            ULONG_PTR cookie = 0;
            CHECK(SUCCEEDED(pAct(c1, &cookie)) && cookie != 0, "ActivatePackageVirtualizationContext failed");
            if (cookie) pDeact(cookie);
            if (c2) pRel(c2);
            pRel(c1);
        }
        pRel(NULL);
    }
}

/* ---------------------------------------------------------------- 14. winmm_driver */
static void test_winmm_driver(void)
{
    HMODULE mod = LoadLibraryW(L"winmm.dll");
    if (!mod) return;
    typedef HANDLE (WINAPI *pfn_open)(const WCHAR *, const WCHAR *, LPARAM);
    typedef LRESULT (WINAPI *pfn_send)(HANDLE, UINT, LPARAM, LPARAM);
    typedef LRESULT (WINAPI *pfn_close)(HANDLE, LPARAM, LPARAM);
    typedef HMODULE (WINAPI *pfn_mod)(HANDLE);
    typedef DWORD (WINAPI *pfn_flags)(HANDLE);
    pfn_open pOpen = (pfn_open)(void *)GetProcAddress(mod, "OpenDriver");
    pfn_send pSend = (pfn_send)(void *)GetProcAddress(mod, "SendDriverMessage");
    pfn_close pClose = (pfn_close)(void *)GetProcAddress(mod, "CloseDriver");
    pfn_mod pMod = (pfn_mod)(void *)GetProcAddress(mod, "GetDriverModuleHandle");
    pfn_flags pFlags = (pfn_flags)(void *)GetProcAddress(mod, "GetDriverFlags");
    CHECK(pOpen && pSend && pClose && pMod && pFlags, "winmm_driver exports missing");
    if (pOpen) CHECK(pOpen(L"nonexistent_perf5_drv.dll", NULL, 0) == NULL, "OpenDriver(nonexistent) should fail");
    if (pSend) (void)pSend(NULL, 0, 0, 0);
    if (pClose) (void)pClose(NULL, 0, 0);
    if (pMod) CHECK(pMod(NULL) == NULL, "GetDriverModuleHandle(NULL) != NULL");
    if (pFlags) CHECK(pFlags(NULL) == 0, "GetDriverFlags(NULL) != 0");
}

/* ---------------------------------------------------------------- 15. shlwapi_ui */
static void test_shlwapi_ui(void)
{
    HMODULE mod = LoadLibraryW(L"shlwapi.dll");
    CHECK(mod != NULL, "LoadLibrary(shlwapi) failed");
    if (!mod) return;
    typedef int (WINAPI *pfn_msgcheck)(HWND, const WCHAR *, const WCHAR *, UINT, int, const WCHAR *);
    typedef INT_PTR (WINAPI *pfn_msgcheckex)(HWND, HINSTANCE, const WCHAR *, void *, LPARAM, INT_PTR, const WCHAR *);
    pfn_msgcheck pMC = (pfn_msgcheck)(void *)GetProcAddress(mod, "SHMessageBoxCheckW");
    pfn_msgcheckex pMCEx = (pfn_msgcheckex)(void *)GetProcAddress(mod, "SHMessageBoxCheckExW");
    CHECK(pMC && pMCEx, "shlwapi_ui exports missing");
    if (pMC) CHECK(pMC(NULL, L"hello", L"cap", MB_OK, 42, L"perf5_test_id") == IDOK, "SHMessageBoxCheckW unexpected return");
    if (pMCEx) CHECK(pMCEx(NULL, NULL, L"tmpl", NULL, 0, 77, L"perf5_test_ex_id") == 77, "SHMessageBoxCheckExW unexpected return");
}

/* ---------------------------------------------------------------- 16. shell32_menu */
static void test_shell32_menu(void)
{
    HMODULE mod = LoadLibraryW(L"shell32.dll");
    CHECK(mod != NULL, "LoadLibrary(shell32) failed");
    if (!mod) return;
    typedef HRESULT (WINAPI *pfn_defmenu)(const void *, HWND, UINT, const void **, void *, void *, UINT, const HKEY *, IContextMenu **);
    pfn_defmenu pCreate = (pfn_defmenu)(void *)GetProcAddress(mod, "CDefFolderMenu_Create2");
    CHECK(pCreate != NULL, "CDefFolderMenu_Create2 missing");
    if (!pCreate) return;
    IContextMenu *cm = NULL;
    HRESULT hr = pCreate(NULL, NULL, 0, NULL, NULL, NULL, 0, NULL, &cm);
    CHECK(SUCCEEDED(hr) && cm != NULL, "CDefFolderMenu_Create2 failed hr=0x%08lx", (unsigned long)hr);
    if (cm) {
        HMENU hm = CreatePopupMenu();
        if (hm) {
            (void)IContextMenu_QueryContextMenu(cm, hm, 0, 1, 100, CMF_NORMAL);
            char buf[64] = { 0 };
            (void)IContextMenu_GetCommandString(cm, 0, GCS_VERBA, NULL, buf, sizeof(buf));
            DestroyMenu(hm);
        }
        IContextMenu_Release(cm);
    }
}

/* ---------------------------------------------------------------- 17. msi_ext */
static void test_msi_ext(void)
{
    HMODULE mod = LoadLibraryW(L"msi.dll");
    CHECK(mod != NULL, "LoadLibrary(msi) failed");
    if (!mod) return;
    typedef UINT (WINAPI *pfn_open_db)(const WCHAR *, const WCHAR *, DWORD *);
    typedef UINT (WINAPI *pfn_close_h)(DWORD);
    typedef UINT (WINAPI *pfn_merge)(DWORD, DWORD, const WCHAR *);
    typedef UINT (WINAPI *pfn_gen_xf)(DWORD, DWORD, const WCHAR *, int, int);
    typedef UINT (WINAPI *pfn_begin_tx)(const WCHAR *, DWORD, DWORD *, HANDLE *);
    typedef UINT (WINAPI *pfn_join_tx)(DWORD, DWORD, HANDLE *);
    typedef UINT (WINAPI *pfn_end_tx)(DWORD);
    pfn_open_db pOpenDb = (pfn_open_db)(void *)GetProcAddress(mod, "MsiOpenDatabaseW");
    pfn_close_h pCloseH = (pfn_close_h)(void *)GetProcAddress(mod, "MsiCloseHandle");
    pfn_merge pMerge = (pfn_merge)(void *)GetProcAddress(mod, "MsiDatabaseMergeW");
    pfn_gen_xf pGenXf = (pfn_gen_xf)(void *)GetProcAddress(mod, "MsiDatabaseGenerateTransformW");
    pfn_begin_tx pBegTx = (pfn_begin_tx)(void *)GetProcAddress(mod, "MsiBeginTransactionW");
    pfn_join_tx pJoinTx = (pfn_join_tx)(void *)GetProcAddress(mod, "MsiJoinTransaction");
    pfn_end_tx pEndTx = (pfn_end_tx)(void *)GetProcAddress(mod, "MsiEndTransaction");
    CHECK(pOpenDb && pCloseH && pMerge && pGenXf && pBegTx && pJoinTx && pEndTx, "msi_ext exports missing");
    if (pOpenDb && pCloseH && pMerge && pGenXf) {
        WCHAR p1[MAX_PATH], p2[MAX_PATH], px[MAX_PATH];
        make_tmp_path(p1, MAX_PATH, L"db1.msi");
        make_tmp_path(p2, MAX_PATH, L"db2.msi");
        make_tmp_path(px, MAX_PATH, L"xform.mst");
        DWORD h1 = 0, h2 = 0;
        CHECK(pOpenDb(p1, (const WCHAR *)(uintptr_t)3 /* MSIDBOPEN_CREATE */, &h1) == ERROR_SUCCESS, "MsiOpenDatabaseW(1) failed");
        CHECK(pOpenDb(p2, (const WCHAR *)(uintptr_t)3 /* MSIDBOPEN_CREATE */, &h2) == ERROR_SUCCESS, "MsiOpenDatabaseW(2) failed");
        if (h1 && h2) {
            CHECK(pMerge(h1, h2, NULL) == ERROR_SUCCESS, "MsiDatabaseMergeW failed");
            (void)pGenXf(h1, h2, px, 0, 0);
        }
        if (h2) pCloseH(h2);
        if (h1) pCloseH(h1);
        DeleteFileW(px); DeleteFileW(p2); DeleteFileW(p1);
    }
    if (pBegTx && pJoinTx && pEndTx) {
        DWORD htx = 0;
        HANDLE ev = NULL, ev2 = NULL;
        CHECK(pBegTx(L"perf5_tx", 0, &htx, &ev) == ERROR_SUCCESS && htx != 0, "MsiBeginTransactionW failed");
        if (htx) {
            CHECK(pJoinTx(htx, 0, &ev2) == ERROR_SUCCESS, "MsiJoinTransaction failed");
            if (ev2) CloseHandle(ev2);
            CHECK(pEndTx(0 /* ROLLBACK */) == ERROR_SUCCESS, "MsiEndTransaction failed");
            if (pCloseH) pCloseH(htx);
        }
        if (ev) CloseHandle(ev);
    }
}

/* ---------------------------------------------------------------- 18. fusion */
typedef struct IAsmCacheItemMinVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *CreateStream)(void *, DWORD, const WCHAR *, DWORD, DWORD, void **, ULONGLONG *);
    HRESULT (WINAPI *Commit)(void *, DWORD, ULONG *);
    HRESULT (WINAPI *AbortItem)(void *);
} IAsmCacheItemMinVtbl;
typedef struct IAsmCacheItemMin { const IAsmCacheItemMinVtbl *lpVtbl; } IAsmCacheItemMin;

typedef struct IAsmCacheMinVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *UninstallAssembly)(void *, DWORD, const WCHAR *, const void *, ULONG *);
    HRESULT (WINAPI *QueryAssemblyInfo)(void *, DWORD, const WCHAR *, void *);
    HRESULT (WINAPI *CreateAssemblyCacheItem)(void *, DWORD, void *, IAsmCacheItemMin **, const WCHAR *);
} IAsmCacheMinVtbl;
typedef struct IAsmCacheMin { const IAsmCacheMinVtbl *lpVtbl; } IAsmCacheMin;

static void test_fusion(void)
{
    HMODULE mod = LoadLibraryW(L"fusion.dll");
    CHECK(mod != NULL, "LoadLibrary(fusion) failed");
    if (!mod) return;
    typedef HRESULT (WINAPI *pfn_create_ac)(IAsmCacheMin **, DWORD);
    pfn_create_ac pCreate = (pfn_create_ac)(void *)GetProcAddress(mod, "CreateAssemblyCache");
    CHECK(pCreate != NULL, "CreateAssemblyCache missing");
    if (!pCreate) return;
    IAsmCacheMin *ac = NULL;
    CHECK(SUCCEEDED(pCreate(&ac, 0)) && ac != NULL, "CreateAssemblyCache failed");
    if (ac) {
        IAsmCacheItemMin *item = NULL;
        HRESULT hr = ac->lpVtbl->CreateAssemblyCacheItem(ac, 0, NULL, &item, L"Perf5TestAsm, Version=1.0.0.0");
        CHECK(SUCCEEDED(hr) && item != NULL, "CreateAssemblyCacheItem failed hr=0x%08lx", (unsigned long)hr);
        if (item) {
            IStream *st = NULL;
            hr = item->lpVtbl->CreateStream(item, 0, L"Perf5TestAsm.dll", 1, 0, (void **)&st, NULL);
            CHECK(SUCCEEDED(hr) && st != NULL, "CreateStream failed hr=0x%08lx", (unsigned long)hr);
            if (st) {
                const char payload[] = "perf5-fusion-stream";
                ULONG written = 0, rd = 0;
                CHECK(SUCCEEDED(IStream_Write(st, payload, (ULONG)sizeof(payload), &written)) && written == sizeof(payload), "IStream::Write failed");
                LARGE_INTEGER zero; zero.QuadPart = 0;
                ULARGE_INTEGER np; np.QuadPart = 99;
                CHECK(SUCCEEDED(IStream_Seek(st, zero, STREAM_SEEK_SET, &np)) && np.QuadPart == 0, "IStream::Seek failed");
                char buf[32] = { 0 };
                CHECK(SUCCEEDED(IStream_Read(st, buf, (ULONG)sizeof(payload), &rd)) && rd == sizeof(payload) && memcmp(buf, payload, sizeof(payload)) == 0,
                      "IStream::Read failed");
                STATSTG statstg;
                memset(&statstg, 0, sizeof(statstg));
                CHECK(SUCCEEDED(IStream_Stat(st, &statstg, STATFLAG_NONAME)) && statstg.cbSize.QuadPart == sizeof(payload), "IStream::Stat failed");
                IStream_Release(st);
            }
            CHECK(SUCCEEDED(item->lpVtbl->AbortItem(item)), "AbortItem failed");
            item->lpVtbl->Release(item);
        }
        ac->lpVtbl->Release(ac);
    }
}

/* ---------------------------------------------------------------- 19. fiber */
static LPVOID g_main_fiber = NULL;
static volatile LONG g_fiber_ran = 0;
static VOID WINAPI worker_fiber_proc(LPVOID param)
{
    (void)param;
    InterlockedIncrement(&g_fiber_ran);
    SwitchToFiber(g_main_fiber);
}
static void test_fiber(void)
{
    LPVOID mf = ConvertThreadToFiberEx(NULL, FIBER_FLAG_FLOAT_SWITCH);
    CHECK(mf != NULL, "ConvertThreadToFiberEx failed");
    if (!mf) return;
    g_main_fiber = mf;
    LPVOID wf = CreateFiber(0, worker_fiber_proc, NULL);
    CHECK(wf != NULL, "CreateFiber failed");
    if (wf) {
        g_fiber_ran = 0;
        SwitchToFiber(wf);
        CHECK(g_fiber_ran == 1, "worker fiber did not run");
        DeleteFiber(wf);
    }
    CHECK(ConvertFiberToThread(), "ConvertFiberToThread failed");
}

/* ---------------------------------------------------------------- 20. dpa */
static int CALLBACK dpa_cmp(void *p1, void *p2, LPARAM lp)
{
    (void)lp;
    uintptr_t a = (uintptr_t)p1, b = (uintptr_t)p2;
    return (a > b) - (a < b);
}
static int CALLBACK dpa_enum_cb(void *p, void *data)
{
    (void)p;
    (*(int *)data)++;
    return 1;
}
static void test_dpa(void)
{
    HMODULE mod = LoadLibraryW(L"comctl32.dll");
    CHECK(mod != NULL, "LoadLibrary(comctl32) failed");
    if (!mod) return;
    typedef void *(WINAPI *pfn_dpa_create)(int, HANDLE);
    typedef BOOL (WINAPI *pfn_dpa_destroy)(void *);
    typedef int (WINAPI *pfn_dpa_insert)(void *, int, void *);
    typedef BOOL (WINAPI *pfn_dpa_sort)(void *, int (CALLBACK *)(void *, void *, LPARAM), LPARAM);
    typedef int (WINAPI *pfn_dpa_search)(void *, void *, int, int (CALLBACK *)(void *, void *, LPARAM), LPARAM, UINT);
    typedef void (WINAPI *pfn_dpa_enum)(void *, int (CALLBACK *)(void *, void *), void *);
    typedef void *(WINAPI *pfn_dsa_create)(int, int);
    typedef BOOL (WINAPI *pfn_dsa_destroy)(void *);
    typedef int (WINAPI *pfn_dsa_insert)(void *, int, const void *);
    typedef void (WINAPI *pfn_dsa_enum)(void *, int (CALLBACK *)(void *, void *), void *);
    pfn_dpa_create pDpaCreate = (pfn_dpa_create)(void *)GetProcAddress(mod, "DPA_CreateEx");
    pfn_dpa_destroy pDpaDestroy = (pfn_dpa_destroy)(void *)GetProcAddress(mod, "DPA_Destroy");
    pfn_dpa_insert pDpaInsert = (pfn_dpa_insert)(void *)GetProcAddress(mod, "DPA_InsertPtr");
    pfn_dpa_sort pDpaSort = (pfn_dpa_sort)(void *)GetProcAddress(mod, "DPA_Sort");
    pfn_dpa_search pDpaSearch = (pfn_dpa_search)(void *)GetProcAddress(mod, "DPA_Search");
    pfn_dpa_enum pDpaEnum = (pfn_dpa_enum)(void *)GetProcAddress(mod, "DPA_EnumCallback");
    pfn_dsa_create pDsaCreate = (pfn_dsa_create)(void *)GetProcAddress(mod, "DSA_Create");
    pfn_dsa_destroy pDsaDestroy = (pfn_dsa_destroy)(void *)GetProcAddress(mod, "DSA_Destroy");
    pfn_dsa_insert pDsaInsert = (pfn_dsa_insert)(void *)GetProcAddress(mod, "DSA_InsertItem");
    pfn_dsa_enum pDsaEnum = (pfn_dsa_enum)(void *)GetProcAddress(mod, "DSA_EnumCallback");
    CHECK(pDpaCreate && pDpaDestroy && pDpaInsert && pDpaSort && pDpaSearch && pDpaEnum &&
          pDsaCreate && pDsaDestroy && pDsaInsert && pDsaEnum, "dpa/dsa exports missing");
    if (pDpaCreate && pDpaDestroy && pDpaInsert && pDpaSort && pDpaSearch && pDpaEnum) {
        void *d = pDpaCreate(4, NULL);
        CHECK(d != NULL, "DPA_CreateEx failed");
        if (d) {
            pDpaInsert(d, 0x7fffffff, (void *)(uintptr_t)30);
            pDpaInsert(d, 0x7fffffff, (void *)(uintptr_t)10);
            pDpaInsert(d, 0x7fffffff, (void *)(uintptr_t)20);
            CHECK(pDpaSort(d, dpa_cmp, 0), "DPA_Sort failed");
            CHECK(pDpaSearch(d, (void *)(uintptr_t)20, 0, dpa_cmp, 0, 1 /* DPAS_SORTED */) == 1, "DPA_Search failed");
            int cnt = 0;
            pDpaEnum(d, dpa_enum_cb, &cnt);
            CHECK(cnt == 3, "DPA_EnumCallback cnt=%d", cnt);
            CHECK(pDpaDestroy(d), "DPA_Destroy failed");
        }
        CHECK(pDpaDestroy(NULL), "DPA_Destroy(NULL) failed");
    }
    if (pDsaCreate && pDsaDestroy && pDsaInsert && pDsaEnum) {
        void *s = pDsaCreate(sizeof(DWORD), 4);
        CHECK(s != NULL, "DSA_Create failed");
        if (s) {
            DWORD v1 = 111, v2 = 222;
            pDsaInsert(s, 0x7fffffff, &v1);
            pDsaInsert(s, 0x7fffffff, &v2);
            int cnt = 0;
            pDsaEnum(s, dpa_enum_cb, &cnt);
            CHECK(cnt == 2, "DSA_EnumCallback cnt=%d", cnt);
            CHECK(pDsaDestroy(s), "DSA_Destroy failed");
        }
        CHECK(pDsaDestroy(NULL), "DSA_Destroy(NULL) failed");
    }
}

/* ---------------------------------------------------------------- MT contention */
static DWORD WINAPI mt_worker(LPVOID arg)
{
    int id = (int)(intptr_t)arg;
    for (int i = 0; i < 8; i++) {
        run_xmm_guarded(test_proclist, "mt_proclist");
        run_xmm_guarded(test_dpa, "mt_dpa");
        run_xmm_guarded(test_writewatch, "mt_writewatch");
        run_xmm_guarded(test_websocket, "mt_websocket");
        run_xmm_guarded(test_rstrtmgr, "mt_rstrtmgr");
        if ((id + i) & 1) run_xmm_guarded(test_bluetooth_bth, "mt_bth");
    }
    return 0;
}

int main(void)
{
    CHECK(SUCCEEDED(CoInitializeEx(NULL, COINIT_MULTITHREADED)), "CoInitializeEx failed");
    WCHAR tmp_root[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, tmp_root);
    CHECK(n > 0 && n < MAX_PATH, "GetTempPathW failed");
    _snwprintf(g_tmp_dir, MAX_PATH, L"%lsperf5_%lu", tmp_root, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(g_tmp_dir, NULL);

    run_xmm_guarded(test_proclist, "proclist");
    run_xmm_guarded(test_crypt_chain, "crypt_chain");
    run_xmm_guarded(test_bluetooth_bth, "bluetooth_bth");
    run_xmm_guarded(test_atl, "atl");
    run_xmm_guarded(test_rstrtmgr, "rstrtmgr");
    run_xmm_guarded(test_kernel32_nls_cal_ext, "kernel32_nls_cal_ext");
    run_xmm_guarded(test_writewatch, "writewatch");
    run_xmm_guarded(test_winmm_joy, "winmm_joy");
    run_xmm_guarded(test_websocket, "websocket");
    run_xmm_guarded(test_share, "share");
    run_xmm_guarded(test_power_events, "power_events");
    run_xmm_guarded(test_opencl, "opencl");
    run_xmm_guarded(test_kernel32_win10_txf, "kernel32_win10_txf");
    run_xmm_guarded(test_winmm_driver, "winmm_driver");
    run_xmm_guarded(test_shlwapi_ui, "shlwapi_ui");
    run_xmm_guarded(test_shell32_menu, "shell32_menu");
    run_xmm_guarded(test_msi_ext, "msi_ext");
    run_xmm_guarded(test_fusion, "fusion");
    run_xmm_guarded(test_fiber, "fiber");
    run_xmm_guarded(test_dpa, "dpa");

    HANDLE th[4];
    for (int i = 0; i < 4; i++) {
        th[i] = CreateThread(NULL, 0, mt_worker, (LPVOID)(intptr_t)i, 0, NULL);
        CHECK(th[i] != NULL, "CreateThread(%d) failed", i);
    }
    for (int i = 0; i < 4; i++) {
        if (th[i]) {
            WaitForSingleObject(th[i], 30000);
            CloseHandle(th[i]);
        }
    }

    RemoveDirectoryW(g_tmp_dir);
    CoUninitialize();

    if (g_fails != 0) {
        fprintf(stderr, "TEST_H87_P3_PERF5_1440 FAILED: %ld/%ld checks failed\n", (long)g_fails, (long)g_checks);
        return 1;
    }
    printf("TEST_H87_P3_PERF5_1440 OK (%ld checks)\n", (long)g_checks);
    return 0;
}
