/*
 * Focused dual-arch regression tests for Hunt 64 P1/P2 findings:
 *   - H64-AV-03 (P1): Post-probe raw memcpy/memset TOCTOU across ktm, spawn, ntdll,
 *     loader (comctl32 DllGetVersion), file, atom, kernel32, kernel32_console_vdm_ext,
 *     kernelbase_nls_ext, kernelbase_appmodel_ext.
 *   - H64-LIM-01 (P2): Artificial PE-header & string-length caps removed across
 *     file_map (>16 MiB PE header), dbghelp (>4096 sym_path/match), mapi32 (>64 KiB
 *     subject & >1 MiB note), mpr (>2048/4096 WNet strings), msvfw32 (>4096 ICInstall).
 *   - H64-PAR-01 (P1, i386): mapi32 IStream::Seek 64-bit off_t truncation fix (>4 GiB file).
 */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <oleidl.h>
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
    volatile LONG stop;
    DWORD prot_a;
} FlipArg;

static DWORD WINAPI flip_prot_thread(void *arg)
{
    FlipArg *fa = (FlipArg *)arg;
    DWORD oldp = 0;
    while (!InterlockedCompareExchange(&fa->stop, 0, 0)) {
        VirtualProtect(fa->page, 4096, fa->prot_a, &oldp);
        VirtualProtect(fa->page, 4096, PAGE_READWRITE, &oldp);
    }
    VirtualProtect(fa->page, 4096, PAGE_READWRITE, &oldp);
    return 0;
}

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR  Buffer;
} USTR_;

/* ======================== H64-AV-03 Tests ======================== */

static void test_av03_ktm(void)
{
    HMODULE hKtm = LoadLibraryA("ktmw32.dll");
    CHECK(hKtm != NULL, "LoadLibraryA(ktmw32.dll)");
    if (!hKtm) return;

    typedef HANDLE (WINAPI *create_tx_t)(LPSECURITY_ATTRIBUTES, LPGUID, DWORD, DWORD, DWORD, DWORD, LPWSTR);
    typedef HANDLE (WINAPI *open_tx_t)(DWORD, LPGUID);
    typedef BOOL   (WINAPI *get_tx_id_t)(HANDLE, LPGUID);
    typedef BOOL   (WINAPI *get_tx_info_t)(HANDLE, DWORD *, DWORD *, DWORD *, DWORD *, DWORD, LPWSTR);
    typedef HANDLE (WINAPI *create_tm_t)(LPSECURITY_ATTRIBUTES, LPWSTR, ULONG, ULONG);
    typedef HANDLE (WINAPI *open_tm_id_t)(LPGUID, DWORD, ULONG);
    typedef BOOL   (WINAPI *get_tm_id_t)(HANDLE, LPGUID);
    typedef BOOL   (WINAPI *get_tm_clk_t)(HANDLE, PLARGE_INTEGER);
    typedef BOOL   (WINAPI *rollfwd_tm_t)(HANDLE, PLARGE_INTEGER);
    typedef BOOL   (WINAPI *rename_tm_t)(LPWSTR, LPGUID);
    typedef HANDLE (WINAPI *create_rm_t)(LPSECURITY_ATTRIBUTES, LPGUID, DWORD, HANDLE, LPWSTR);
    typedef HANDLE (WINAPI *open_rm_t)(DWORD, HANDLE, LPGUID);
    typedef HANDLE (WINAPI *create_en_t)(LPSECURITY_ATTRIBUTES, HANDLE, HANDLE, DWORD, DWORD, PVOID);
    typedef HANDLE (WINAPI *open_en_t)(DWORD, HANDLE, LPGUID);
    typedef BOOL   (WINAPI *get_en_id_t)(HANDLE, LPGUID);

    create_tx_t pCreateTx = (create_tx_t)GetProcAddress(hKtm, "CreateTransaction");
    open_tx_t pOpenTx = (open_tx_t)GetProcAddress(hKtm, "OpenTransaction");
    get_tx_id_t pGetTxId = (get_tx_id_t)GetProcAddress(hKtm, "GetTransactionId");
    get_tx_info_t pGetTxInfo = (get_tx_info_t)GetProcAddress(hKtm, "GetTransactionInformation");
    create_tm_t pCreateTm = (create_tm_t)GetProcAddress(hKtm, "CreateTransactionManager");
    open_tm_id_t pOpenTmById = (open_tm_id_t)GetProcAddress(hKtm, "OpenTransactionManagerById");
    get_tm_id_t pGetTmId = (get_tm_id_t)GetProcAddress(hKtm, "GetTransactionManagerId");
    get_tm_clk_t pGetTmClk = (get_tm_clk_t)GetProcAddress(hKtm, "GetCurrentClockTransactionManager");
    rollfwd_tm_t pRollfwd = (rollfwd_tm_t)GetProcAddress(hKtm, "RollforwardTransactionManager");
    rename_tm_t pRenameTm = (rename_tm_t)GetProcAddress(hKtm, "RenameTransactionManager");
    create_rm_t pCreateRm = (create_rm_t)GetProcAddress(hKtm, "CreateResourceManager");
    open_rm_t pOpenRm = (open_rm_t)GetProcAddress(hKtm, "OpenResourceManager");
    create_en_t pCreateEn = (create_en_t)GetProcAddress(hKtm, "CreateEnlistment");
    open_en_t pOpenEn = (open_en_t)GetProcAddress(hKtm, "OpenEnlistment");
    get_en_id_t pGetEnId = (get_en_id_t)GetProcAddress(hKtm, "GetEnlistmentId");
    CHECK(pCreateTx && pOpenTx && pGetTxId && pGetTxInfo && pCreateTm && pOpenTmById &&
          pGetTmId && pGetTmClk && pRollfwd && pRenameTm && pCreateRm && pOpenRm &&
          pCreateEn && pOpenEn && pGetEnId, "ktmw32 exports present");
    if (!pCreateTx || !pOpenTx || !pGetTxId || !pGetTxInfo || !pCreateTm || !pOpenTmById ||
        !pGetTmId || !pGetTmClk || !pRollfwd || !pRenameTm || !pCreateRm || !pOpenRm ||
        !pCreateEn || !pOpenEn || !pGetEnId) return;

    SetLastError(0);
    CHECK(pCreateTx(NULL, (LPGUID)g_na_page, 0, 0, 0, 0, NULL) == INVALID_HANDLE_VALUE &&
          GetLastError() == ERROR_INVALID_PARAMETER, "CreateTransaction NA uow");
    SetLastError(0);
    CHECK(pOpenTx(0x00120001u, (LPGUID)g_na_page) == INVALID_HANDLE_VALUE &&
          GetLastError() == ERROR_INVALID_PARAMETER, "OpenTransaction NA guid");

    HANDLE hTx = pCreateTx(NULL, NULL, 0, 0, 0, 1000, (LPWSTR)L"h64_tx");
    CHECK(hTx != INVALID_HANDLE_VALUE, "CreateTransaction valid");
    if (hTx != INVALID_HANDLE_VALUE) {
        GUID g = {0};
        CHECK(pGetTxId(hTx, &g), "GetTransactionId valid");
        SetLastError(0);
        CHECK(!pGetTxId(hTx, (LPGUID)g_ro_page) && GetLastError() == ERROR_INVALID_PARAMETER, "GetTransactionId RO");
        SetLastError(0);
        CHECK(!pGetTxInfo(hTx, (DWORD *)g_ro_page, NULL, NULL, NULL, 0, NULL) &&
              GetLastError() == ERROR_NOACCESS, "GetTransactionInformation RO outcome");

        void *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        FlipArg fa = { page, 0, PAGE_NOACCESS };
        HANDLE th = CreateThread(NULL, 0, flip_prot_thread, &fa, 0, NULL);
        for (int i = 0; i < 150; i++) {
            pGetTxId(hTx, (LPGUID)page);
            pGetTxInfo(hTx, (DWORD *)page, (DWORD *)((char *)page + 16), NULL, NULL, 32, (LPWSTR)((char *)page + 64));
        }
        InterlockedExchange(&fa.stop, 1);
        WaitForSingleObject(th, INFINITE);
        CloseHandle(th);
        VirtualFree(page, 0, MEM_RELEASE);
    }

    HANDLE hTm = pCreateTm(NULL, NULL, 1 /* TRANSACTION_MANAGER_VOLATILE */, 0);
    CHECK(hTm != INVALID_HANDLE_VALUE, "CreateTransactionManager valid");
    if (hTm != INVALID_HANDLE_VALUE) {
        GUID tm_id = {0};
        CHECK(pGetTmId(hTm, &tm_id), "GetTransactionManagerId valid");
        CHECK(!pGetTmId(hTm, (LPGUID)g_ro_page) && GetLastError() == ERROR_INVALID_PARAMETER, "GetTransactionManagerId RO");
        CHECK(!pOpenTmById((LPGUID)g_na_page, 0x00120001u, 0) || GetLastError() == ERROR_INVALID_PARAMETER, "OpenTmById NA");
        CHECK(!pGetTmClk(hTm, (PLARGE_INTEGER)g_ro_page) && GetLastError() == ERROR_INVALID_PARAMETER, "GetTmClk RO");
        CHECK(!pRollfwd(hTm, (PLARGE_INTEGER)g_na_page) && GetLastError() == ERROR_NOACCESS, "RollfwdTm NA");
        CHECK(!pRenameTm((LPWSTR)L"newlog", (LPGUID)g_na_page) && GetLastError() == ERROR_INVALID_PARAMETER, "RenameTm NA");

        CHECK(pCreateRm(NULL, (LPGUID)g_na_page, 1, hTm, NULL) == INVALID_HANDLE_VALUE &&
              GetLastError() == ERROR_NOACCESS, "CreateRm NA guid");
        CHECK(pOpenRm(0x00120001u, hTm, (LPGUID)g_na_page) == INVALID_HANDLE_VALUE &&
              GetLastError() == ERROR_INVALID_PARAMETER, "OpenRm NA guid");

        GUID rm_id = { 0x11223344, 0x5566, 0x7788, { 1,2,3,4,5,6,7,8 } };
        HANDLE hRm = pCreateRm(NULL, &rm_id, 1 /* RESOURCE_MANAGER_VOLATILE */, hTm, (LPWSTR)L"h64_rm");
        CHECK(hRm != INVALID_HANDLE_VALUE, "CreateResourceManager valid");
        if (hRm != INVALID_HANDLE_VALUE) {
            CHECK(pOpenEn(0x00120001u, hRm, (LPGUID)g_na_page) == INVALID_HANDLE_VALUE &&
                  GetLastError() == ERROR_INVALID_PARAMETER, "OpenEn NA guid");
            if (hTx != INVALID_HANDLE_VALUE) {
                HANDLE hEn = pCreateEn(NULL, hRm, hTx, 0x00000001u, 0, NULL);
                CHECK(hEn != INVALID_HANDLE_VALUE, "CreateEnlistment valid");
                if (hEn != INVALID_HANDLE_VALUE) {
                    CHECK(!pGetEnId(hEn, (LPGUID)g_ro_page) && GetLastError() == ERROR_INVALID_PARAMETER, "GetEnId RO");
                    CloseHandle(hEn);
                }
            }
            CloseHandle(hRm);
        }
        CloseHandle(hTm);
    }
    if (hTx != INVALID_HANDLE_VALUE) CloseHandle(hTx);
}

static void test_av03_core_kernel_ntdll_loader(void)
{
    /* spawn.cpp: CreateProcessW / CreateProcessA bad pi / sa / si */
    STARTUPINFOW siw = {0};
    siw.cb = sizeof(siw);
    PROCESS_INFORMATION pi = {0};
    SetLastError(0);
    CHECK(!CreateProcessW(L"C:\\nonexistent_h64.exe", NULL, NULL, NULL, FALSE, 0, NULL, NULL, &siw,
                          (PROCESS_INFORMATION *)g_ro_page) && GetLastError() == ERROR_NOACCESS,
          "CreateProcessW RO pi");
    SetLastError(0);
    CHECK(!CreateProcessW(L"C:\\nonexistent_h64.exe", NULL, (LPSECURITY_ATTRIBUTES)g_na_page, NULL, FALSE, 0,
                          NULL, NULL, &siw, &pi) && GetLastError() == ERROR_NOACCESS,
          "CreateProcessW NA pattr");

    /* concurrent flip on CreateProcessA si */
    {
        void *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        STARTUPINFOA *sia = (STARTUPINFOA *)page;
        sia->cb = sizeof(*sia);
        FlipArg fa = { page, 0, PAGE_NOACCESS };
        HANDLE th = CreateThread(NULL, 0, flip_prot_thread, &fa, 0, NULL);
        for (int i = 0; i < 80; i++)
            CreateProcessA("C:\\nonexistent_h64_a.exe", NULL, NULL, NULL, FALSE, 0, NULL, NULL, sia, &pi);
        InterlockedExchange(&fa.stop, 1);
        WaitForSingleObject(th, INFINITE);
        CloseHandle(th);
        VirtualFree(page, 0, MEM_RELEASE);
    }

    /* ntdll.cpp: RtlCreateProcessParametersEx */
    {
        HMODULE hNt = GetModuleHandleA("ntdll.dll");
        typedef LONG (WINAPI *rcppe_t)(void **, const USTR_ *, const USTR_ *, const USTR_ *, const USTR_ *,
                                       void *, const USTR_ *, const USTR_ *, const USTR_ *, const USTR_ *, ULONG);
        rcppe_t pRcppe = (rcppe_t)GetProcAddress(hNt, "RtlCreateProcessParametersEx");
        CHECK(pRcppe != NULL, "RtlCreateProcessParametersEx present");
        if (pRcppe) {
            WCHAR img[] = L"C:\\test.exe";
            USTR_ u = { (USHORT)(wcslen(img) * 2), (USHORT)(sizeof(img)), img };
            CHECK(pRcppe((void **)g_ro_page, &u, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, 1) == (LONG)0xC0000005u,
                  "RtlCreateProcessParametersEx RO result");
        }
    }

    /* loader.cpp: comctl32 DllGetVersion */
    {
        HMODULE hCc = LoadLibraryA("comctl32.dll");
        typedef HRESULT (WINAPI *dgv_t)(void *);
        dgv_t pDgv = hCc ? (dgv_t)GetProcAddress(hCc, "DllGetVersion") : NULL;
        CHECK(pDgv != NULL, "comctl32 DllGetVersion present");
        if (pDgv) {
            CHECK(pDgv(g_na_page) == E_INVALIDARG, "DllGetVersion NA");
            void *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            *(DWORD *)page = 20;
            FlipArg fa = { page, 0, PAGE_READONLY };
            HANDLE th = CreateThread(NULL, 0, flip_prot_thread, &fa, 0, NULL);
            for (int i = 0; i < 200; i++) {
                HRESULT hr = pDgv(page);
                CHECK(hr == S_OK || hr == E_INVALIDARG, "DllGetVersion flip hr=0x%lx", (unsigned long)hr);
            }
            InterlockedExchange(&fa.stop, 1);
            WaitForSingleObject(th, INFINITE);
            CloseHandle(th);
            VirtualFree(page, 0, MEM_RELEASE);
        }
    }

    /* file.cpp: GetVolumeInformationByHandleW */
    {
        WCHAR tmp[MAX_PATH], fn[MAX_PATH];
        GetTempPathW(MAX_PATH, tmp);
        GetTempFileNameW(tmp, L"h64", 0, fn);
        HANDLE hf = CreateFileW(fn, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(hf != INVALID_HANDLE_VALUE, "open temp file for GetVolumeInformationByHandleW");
        if (hf != INVALID_HANDLE_VALUE) {
            SetLastError(0);
            CHECK(!GetVolumeInformationByHandleW(hf, (LPWSTR)g_ro_page, 64, NULL, NULL, NULL, NULL, 0) &&
                  GetLastError() == ERROR_NOACCESS, "GetVolumeInformationByHandleW RO name");
            void *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            FlipArg fa = { page, 0, PAGE_READONLY };
            HANDLE th = CreateThread(NULL, 0, flip_prot_thread, &fa, 0, NULL);
            for (int i = 0; i < 150; i++) {
                GetVolumeInformationByHandleW(hf, (LPWSTR)page, 64, (DWORD *)((char *)page + 256),
                                              (DWORD *)((char *)page + 260), (DWORD *)((char *)page + 264),
                                              (LPWSTR)((char *)page + 512), 64);
            }
            InterlockedExchange(&fa.stop, 1);
            WaitForSingleObject(th, INFINITE);
            CloseHandle(th);
            VirtualFree(page, 0, MEM_RELEASE);
            CloseHandle(hf);
        }
        DeleteFileW(fn);
    }

    /* atom.cpp: GlobalGetAtomNameA + GetAtomNameA (non-ASCII slow path) */
    {
        WCHAR nonascii[] = { L'h', L'6', L'4', 0x00E9, 0 };
        ATOM ga = GlobalAddAtomW(nonascii);
        ATOM la = AddAtomW(nonascii);
        CHECK(ga != 0 && la != 0, "AddAtomW non-ASCII");
        if (ga && la) {
            SetLastError(0);
            CHECK(GlobalGetAtomNameA(ga, (char *)g_ro_page, 32) == 0 && GetLastError() == ERROR_NOACCESS,
                  "GlobalGetAtomNameA RO");
            SetLastError(0);
            CHECK(GetAtomNameA(la, (char *)g_ro_page, 32) == 0 && GetLastError() == ERROR_NOACCESS,
                  "GetAtomNameA slow RO");
            void *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            FlipArg fa = { page, 0, PAGE_READONLY };
            HANDLE th = CreateThread(NULL, 0, flip_prot_thread, &fa, 0, NULL);
            for (int i = 0; i < 150; i++) {
                GlobalGetAtomNameA(ga, (char *)page, 32);
                GetAtomNameA(la, (char *)page, 32);
            }
            InterlockedExchange(&fa.stop, 1);
            WaitForSingleObject(th, INFINITE);
            CloseHandle(th);
            VirtualFree(page, 0, MEM_RELEASE);
            GlobalDeleteAtom(ga);
            DeleteAtom(la);
        }
    }

    /* kernel32.cpp: CheckRemoteDebuggerPresent */
    {
        SetLastError(0);
        CHECK(!CheckRemoteDebuggerPresent(GetCurrentProcess(), (PBOOL)g_ro_page) &&
              GetLastError() == ERROR_NOACCESS, "CheckRemoteDebuggerPresent RO");
        void *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        FlipArg fa = { page, 0, PAGE_READONLY };
        HANDLE th = CreateThread(NULL, 0, flip_prot_thread, &fa, 0, NULL);
        for (int i = 0; i < 200; i++)
            CheckRemoteDebuggerPresent(GetCurrentProcess(), (PBOOL)page);
        InterlockedExchange(&fa.stop, 1);
        WaitForSingleObject(th, INFINITE);
        CloseHandle(th);
        VirtualFree(page, 0, MEM_RELEASE);
    }

    /* kernel32_console_vdm_ext.cpp: BaseIsDosApplication */
    {
        HMODULE hK32 = GetModuleHandleA("kernel32.dll");
        typedef ULONG (WINAPI *bida_t)(const USTR_ *, LONG);
        bida_t pBida = (bida_t)GetProcAddress(hK32, "BaseIsDosApplication");
        CHECK(pBida != NULL, "BaseIsDosApplication present");
        if (pBida) {
            USTR_ bad = { 16, 16, (PWSTR)g_na_page };
            CHECK(pBida(&bad, 0) == 0, "BaseIsDosApplication NA buf");
            void *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            memcpy(page, L"test.exe", 18);
            USTR_ ok = { 16, 18, (PWSTR)page };
            CHECK(pBida(&ok, 0) == 1, "BaseIsDosApplication .exe");
            FlipArg fa = { page, 0, PAGE_NOACCESS };
            HANDLE th = CreateThread(NULL, 0, flip_prot_thread, &fa, 0, NULL);
            for (int i = 0; i < 200; i++) {
                ULONG r = pBida(&ok, 0);
                CHECK(r == 0 || r == 1, "BaseIsDosApplication flip r=%lu", (unsigned long)r);
            }
            InterlockedExchange(&fa.stop, 1);
            WaitForSingleObject(th, INFINITE);
            CloseHandle(th);
            VirtualFree(page, 0, MEM_RELEASE);
        }
    }
}

static void test_av03_nls_and_appmodel(void)
{
    HMODULE hKb = GetModuleHandleA("kernelbase.dll");
    CHECK(hKb != NULL, "GetModuleHandleA(kernelbase.dll)");
    if (!hKb) return;

    /* kernelbase_nls_ext.cpp */
    typedef int  (WINAPI *gss_t)(DWORD, LPCWSTR, int, LPWSTR, int);
    typedef BOOL (WINAPI *gcpfn_t)(UINT, LPWSTR, ULONG);
    typedef BOOL (WINAPI *gera_t)(DWORD, DWORD, LPWSTR, DWORD);
    gss_t pGss = (gss_t)GetProcAddress(hKb, "GetStringScripts");
    gcpfn_t pGcpfn = (gcpfn_t)GetProcAddress(hKb, "GetCPFileNameFromRegistry");
    gera_t pGera = (gera_t)GetProcAddress(hKb, "GetEraNameCountedString");
    CHECK(pGss && pGcpfn && pGera, "kernelbase_nls_ext exports present");
    if (pGss && pGcpfn && pGera) {
        SetLastError(0);
        CHECK(pGss(0, L"Hello", -1, (LPWSTR)g_ro_page, 32) == 0 && GetLastError() == ERROR_NOACCESS, "GetStringScripts RO");
        SetLastError(0);
        CHECK(!pGcpfn(1252, (LPWSTR)g_ro_page, 32) && GetLastError() == ERROR_NOACCESS, "GetCPFileNameFromRegistry RO");
        SetLastError(0);
        CHECK(!pGera(1, 1, (LPWSTR)g_ro_page, 16) && GetLastError() == ERROR_NOACCESS, "GetEraNameCountedString RO");

        void *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        FlipArg fa = { page, 0, PAGE_READONLY };
        HANDLE th = CreateThread(NULL, 0, flip_prot_thread, &fa, 0, NULL);
        for (int i = 0; i < 150; i++) {
            pGss(0, L"Hello", -1, (LPWSTR)page, 32);
            pGcpfn(1252, (LPWSTR)page, 32);
            pGera(1, 1, (LPWSTR)page, 16);
        }
        InterlockedExchange(&fa.stop, 1);
        WaitForSingleObject(th, INFINITE);
        CloseHandle(th);
        VirtualFree(page, 0, MEM_RELEASE);
    }

    /* kernelbase_appmodel_ext.cpp */
    typedef LONG (WINAPI *pnpf_t)(LPCWSTR, UINT32 *, LPWSTR, UINT32 *, LPWSTR);
    typedef LONG (WINAPI *paumida_t)(LPCSTR, UINT32 *, LPSTR, UINT32 *, LPSTR);
    typedef LONG (WINAPI *pidfna_t)(LPCSTR, UINT32, UINT32 *, BYTE *);
    typedef LONG (WINAPI *psmdyn_t)(LPCWSTR, void *);
    pnpf_t pPnpf = (pnpf_t)GetProcAddress(hKb, "PackageNameAndPublisherIdFromFamilyName");
    paumida_t pPaumidA = (paumida_t)GetProcAddress(hKb, "ParseApplicationUserModelIdA");
    pidfna_t pPidFnA = (pidfna_t)GetProcAddress(hKb, "PackageIdFromFullNameA");
    psmdyn_t pPsmDyn = (psmdyn_t)GetProcAddress(hKb, "PsmGetDynamicIdFromKey");
    CHECK(pPnpf && pPaumidA && pPidFnA && pPsmDyn, "kernelbase_appmodel_ext exports present");
    if (pPnpf && pPaumidA && pPidFnA && pPsmDyn) {
        UINT32 nlen = 64, plen = 64;
        CHECK(pPnpf(L"Contoso.App_8wekyb3d8bbwe", &nlen, (LPWSTR)g_ro_page, &plen, (LPWSTR)g_ro_page) == ERROR_NOACCESS,
              "PackageNameAndPublisherIdFromFamilyName RO");
        nlen = 64; plen = 64;
        CHECK(pPaumidA("Contoso.App_8wekyb3d8bbwe!App", &nlen, (LPSTR)g_ro_page, &plen, (LPSTR)g_ro_page) == ERROR_NOACCESS,
              "ParseApplicationUserModelIdA RO");
        UINT32 blen = 256;
        CHECK(pPidFnA("Contoso.App_1.0.0.0_x64__8wekyb3d8bbwe", 0, &blen, (BYTE *)g_ro_page) == ERROR_NOACCESS,
              "PackageIdFromFullNameA RO");
        CHECK(pPsmDyn(L"k", g_ro_page) == (LONG)0xC000000Du, "PsmGetDynamicIdFromKey RO");

        void *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        FlipArg fa = { page, 0, PAGE_READONLY };
        HANDLE th = CreateThread(NULL, 0, flip_prot_thread, &fa, 0, NULL);
        for (int i = 0; i < 150; i++) {
            UINT32 l1 = 64, l2 = 64, bl = 512;
            pPnpf(L"Contoso.App_8wekyb3d8bbwe", &l1, (LPWSTR)page, &l2, (LPWSTR)((char *)page + 256));
            pPidFnA("Contoso.App_1.0.0.0_x64__8wekyb3d8bbwe", 0, &bl, (BYTE *)((char *)page + 512));
            pPsmDyn(L"k", (char *)page + 1024);
        }
        InterlockedExchange(&fa.stop, 1);
        WaitForSingleObject(th, INFINITE);
        CloseHandle(th);
        VirtualFree(page, 0, MEM_RELEASE);
    }
}

/* ======================== H64-LIM-01 & H64-PAR-01 Tests ======================== */

static void test_lim01_file_map_large_pe_header(void)
{
    /* Sparse PE file with e_lfanew = 17 MiB (> old 16 MiB cap in file_map.cpp:75) */
    WCHAR tmp[MAX_PATH], fn[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    GetTempFileNameW(tmp, L"pe17", 0, fn);

    HANDLE hf = CreateFileW(fn, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ, NULL, CREATE_ALWAYS,
                            FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW sparse PE");
    if (hf == INVALID_HANDLE_VALUE) { DeleteFileW(fn); return; }

    const DWORD pe_off = 17u * 1024u * 1024u; /* 17 MiB */
    const DWORD hdr_sz = pe_off + 0x1000u;
    const DWORD img_sz = pe_off + 0x2000u;

    BYTE dos[0x40] = {0};
    dos[0] = 'M'; dos[1] = 'Z';
    memcpy(dos + 0x3C, &pe_off, 4);
    DWORD wr = 0;
    CHECK(WriteFile(hf, dos, sizeof(dos), &wr, NULL) && wr == sizeof(dos), "write DOS header");

    LARGE_INTEGER pos;
    pos.QuadPart = (LONGLONG)pe_off;
    CHECK(SetFilePointerEx(hf, pos, NULL, FILE_BEGIN), "seek to 17 MiB");

    BYTE pe[0x200] = {0};
    memcpy(pe, "PE\0\0", 4);
    IMAGE_FILE_HEADER *fh = (IMAGE_FILE_HEADER *)(pe + 4);
    fh->Machine = IMAGE_FILE_MACHINE_AMD64;
    fh->NumberOfSections = 1;
    fh->SizeOfOptionalHeader = sizeof(IMAGE_OPTIONAL_HEADER64);
    fh->Characteristics = IMAGE_FILE_EXECUTABLE_IMAGE | IMAGE_FILE_LARGE_ADDRESS_AWARE;

    IMAGE_OPTIONAL_HEADER64 *oh = (IMAGE_OPTIONAL_HEADER64 *)(pe + 4 + sizeof(IMAGE_FILE_HEADER));
    oh->Magic = IMAGE_NT_OPTIONAL_HDR64_MAGIC;
    oh->SectionAlignment = 0x1000;
    oh->FileAlignment = 0x200;
    oh->ImageBase = 0x140000000ULL;
    oh->SizeOfImage = img_sz;
    oh->SizeOfHeaders = hdr_sz;
    oh->Subsystem = IMAGE_SUBSYSTEM_WINDOWS_CUI;
    oh->NumberOfRvaAndSizes = 16;

    IMAGE_SECTION_HEADER *sh = (IMAGE_SECTION_HEADER *)((BYTE *)oh + sizeof(IMAGE_OPTIONAL_HEADER64));
    memcpy(sh->Name, ".text\0\0\0", 8);
    sh->Misc.VirtualSize = 0x1000;
    sh->VirtualAddress = hdr_sz;
    sh->SizeOfRawData = 0x200;
    sh->PointerToRawData = hdr_sz;
    sh->Characteristics = IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ;

    CHECK(WriteFile(hf, pe, sizeof(pe), &wr, NULL) && wr == sizeof(pe), "write PE header at 17 MiB");
    pos.QuadPart = (LONGLONG)(hdr_sz + 0x200u);
    CHECK(SetFilePointerEx(hf, pos, NULL, FILE_BEGIN) && SetEndOfFile(hf), "set sparse PE file size");

    HANDLE hMap = CreateFileMappingW(hf, NULL, PAGE_READONLY | SEC_IMAGE, 0, 0, NULL);
    CHECK(hMap != NULL, "CreateFileMappingW(SEC_IMAGE) with 17 MiB PE header err=%lu", (unsigned long)GetLastError());
    if (hMap) CloseHandle(hMap);

    CloseHandle(hf);
    DeleteFileW(fn);
}

static void test_lim01_dbghelp_long_strings(void)
{
    HMODULE hDbg = LoadLibraryA("dbghelp.dll");
    CHECK(hDbg != NULL, "LoadLibraryA(dbghelp.dll)");
    if (!hDbg) return;

    typedef BOOL   (WINAPI *match_w_t)(const WCHAR *, const WCHAR *, BOOL);
    typedef HANDLE (WINAPI *find_exe_w_t)(const WCHAR *, const WCHAR *, WCHAR *, void *, void *);
    match_w_t pMatchW = (match_w_t)GetProcAddress(hDbg, "SymMatchStringW");
    find_exe_w_t pFindExeW = (find_exe_w_t)GetProcAddress(hDbg, "FindExecutableImageExW");
    CHECK(pMatchW && pFindExeW, "dbghelp exports present");
    if (!pMatchW || !pFindExeW) return;

    const size_t N = 5000;
    WCHAR *big = (WCHAR *)calloc(N + 1, sizeof(WCHAR));
    CHECK(big != NULL, "alloc big dbghelp WCHAR");
    if (!big) return;
    for (size_t i = 0; i < N; i++) big[i] = L'a';
    big[N] = 0;

    CHECK(pMatchW(big, big, TRUE), "SymMatchStringW >4096 chars exact match");

    WCHAR out[MAX_PATH] = {0};
    SetLastError(0);
    HANDLE h = pFindExeW(L"no_such_h64_file_xyz.exe", big, out, NULL, NULL);
    DWORD err = GetLastError();
    CHECK(h == NULL && err != ERROR_INVALID_PARAMETER,
          "FindExecutableImageExW >4096 sym_path accepted (err=%lu)", (unsigned long)err);
    free(big);
}

static void test_lim01_and_par01_mapi32(void)
{
    HMODULE hMapi = LoadLibraryA("mapi32.dll");
    CHECK(hMapi != NULL, "LoadLibraryA(mapi32.dll)");
    if (!hMapi) return;

    /* 1. H64-LIM-01: MAPISaveMail / MAPIReadMail / MAPIDeleteMail with >64 KiB subject & >1 MiB note */
    typedef struct {
        ULONG ulReserved;
        LPSTR lpszSubject;
        LPSTR lpszNoteText;
        LPSTR lpszMessageType;
        LPSTR lpszDateReceived;
        LPSTR lpszConversationID;
        ULONG flFlags;
        void *lpOriginator;
        ULONG nRecipCount;
        void *lpRecips;
        ULONG nFileCount;
        void *lpFiles;
    } MapiMsgA_;

    typedef ULONG (WINAPI *save_mail_t)(ULONG_PTR, ULONG_PTR, MapiMsgA_ *, ULONG, ULONG, LPSTR);
    typedef ULONG (WINAPI *read_mail_t)(ULONG_PTR, ULONG_PTR, LPSTR, ULONG, ULONG, MapiMsgA_ **);
    typedef ULONG (WINAPI *del_mail_t)(ULONG_PTR, ULONG_PTR, LPSTR, ULONG, ULONG);
    typedef ULONG (WINAPI *free_buf_t)(LPVOID);
    save_mail_t pSave = (save_mail_t)GetProcAddress(hMapi, "MAPISaveMail");
    read_mail_t pRead = (read_mail_t)GetProcAddress(hMapi, "MAPIReadMail");
    del_mail_t  pDel  = (del_mail_t)GetProcAddress(hMapi, "MAPIDeleteMail");
    free_buf_t  pFree = (free_buf_t)GetProcAddress(hMapi, "MAPIFreeBuffer");
    CHECK(pSave && pRead && pDel && pFree, "mapi32 Simple MAPI exports present");
    if (pSave && pRead && pDel && pFree) {
        const size_t subj_len = 70000;
        const size_t note_len = 1100000;
        char *subj = (char *)malloc(subj_len + 1);
        char *note = (char *)malloc(note_len + 1);
        CHECK(subj && note, "alloc large MAPI subject/note");
        if (subj && note) {
            memset(subj, 'S', subj_len); subj[subj_len] = 0;
            memset(note, 'N', note_len); note[note_len] = 0;
            MapiMsgA_ msg = {0};
            msg.lpszSubject = subj;
            msg.lpszNoteText = note;
            char id[64] = {0};
            ULONG r = pSave(0, 0, &msg, 0, 0, id);
            CHECK(r == 0 && id[0] != 0, "MAPISaveMail >64KiB subj & >1MiB note rc=%lu", (unsigned long)r);
            if (r == 0) {
                MapiMsgA_ *out = NULL;
                ULONG rr = pRead(0, 0, id, 0, 0, &out);
                CHECK(rr == 0 && out != NULL, "MAPIReadMail round-trip rc=%lu", (unsigned long)rr);
                if (rr == 0 && out) {
                    CHECK(out->lpszSubject && strlen(out->lpszSubject) == subj_len, "MAPI subject len");
                    CHECK(out->lpszNoteText && strlen(out->lpszNoteText) == note_len, "MAPI note len");
                    pFree(out);
                }
                CHECK(pDel(0, 0, id, 0, 0) == 0, "MAPIDeleteMail cleanup");
            }
        }
        free(subj);
        free(note);
    }

    /* 2. H64-PAR-01: OpenStreamOnFile + IStream::Seek on >4 GiB sparse file */
    typedef HRESULT (WINAPI *open_stm_t)(void *, void *, ULONG, LPCTSTR, LPCTSTR, IStream **);
    open_stm_t pOpenStm = (open_stm_t)GetProcAddress(hMapi, "OpenStreamOnFile");
    CHECK(pOpenStm != NULL, "OpenStreamOnFile present");
    if (pOpenStm) {
        char tmp[MAX_PATH], fn[MAX_PATH];
        GetTempPathA(MAX_PATH, tmp);
        GetTempFileNameA(tmp, "m4g", 0, fn);
        HANDLE hf = CreateFileA(fn, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ, NULL, CREATE_ALWAYS,
                                FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileA >4GiB sparse file");
        if (hf != INVALID_HANDLE_VALUE) {
            LARGE_INTEGER sz;
            sz.QuadPart = (1LL << 32) + 64LL; /* 4 GiB + 64 */
            BOOL sized = SetFilePointerEx(hf, sz, NULL, FILE_BEGIN) && SetEndOfFile(hf);
            CloseHandle(hf);
            if (sized) {
                IStream *stm = NULL;
                HRESULT hr = pOpenStm(NULL, NULL, 0 /* read-only */, fn, NULL, &stm);
                CHECK(SUCCEEDED(hr) && stm != NULL, "OpenStreamOnFile >4GiB hr=0x%lx", (unsigned long)hr);
                if (SUCCEEDED(hr) && stm) {
                    LARGE_INTEGER zero = {0};
                    ULARGE_INTEGER np = {0};
                    HRESULT shr = IStream_Seek(stm, zero, STREAM_SEEK_END, &np);
#if defined(_WIN64)
                    CHECK(shr == S_OK && np.QuadPart == ((1ULL << 32) + 64ULL),
                          "x64 Seek(0, END) >4GiB hr=0x%lx pos=%llu",
                          (unsigned long)shr, (unsigned long long)np.QuadPart);
#else
                    CHECK(shr == (HRESULT)0x80030019u /* STG_E_SEEKERROR */,
                          "i386 Seek(0, END) >4GiB must fail STG_E_SEEKERROR (not wrap to 64), got hr=0x%lx pos=%llu",
                          (unsigned long)shr, (unsigned long long)np.QuadPart);
                    LARGE_INTEGER back;
                    back.QuadPart = -(1LL << 32);
                    np.QuadPart = 0;
                    HRESULT shr2 = IStream_Seek(stm, back, STREAM_SEEK_END, &np);
                    CHECK(shr2 == S_OK && np.QuadPart == 64ULL,
                          "i386 Seek(-4GiB, END) -> 64 hr=0x%lx pos=%llu",
                          (unsigned long)shr2, (unsigned long long)np.QuadPart);
#endif
                    IStream_Release(stm);
                }
            }
        }
        DeleteFileA(fn);
    }
}

static void test_lim01_mpr_and_msvfw32(void)
{
    /* mpr.cpp: WNetSetLastErrorW / WNetGetLastErrorW (>4096) & WNetFormatNetworkNameW (>2048) */
    HMODULE hMpr = LoadLibraryA("mpr.dll");
    CHECK(hMpr != NULL, "LoadLibraryA(mpr.dll)");
    if (hMpr) {
        typedef void  (WINAPI *set_err_w_t)(DWORD, LPWSTR, LPWSTR);
        typedef DWORD (WINAPI *get_err_w_t)(DWORD *, LPWSTR, DWORD, LPWSTR, DWORD);
        typedef DWORD (WINAPI *fmt_w_t)(LPCWSTR, LPCWSTR, LPWSTR, DWORD *, DWORD, DWORD);
        set_err_w_t pSetErrW = (set_err_w_t)GetProcAddress(hMpr, "WNetSetLastErrorW");
        get_err_w_t pGetErrW = (get_err_w_t)GetProcAddress(hMpr, "WNetGetLastErrorW");
        fmt_w_t pFmtW = (fmt_w_t)GetProcAddress(hMpr, "WNetFormatNetworkNameW");
        CHECK(pSetErrW && pGetErrW && pFmtW, "mpr exports present");
        if (pSetErrW && pGetErrW && pFmtW) {
            const size_t N = 5000;
            WCHAR *big = (WCHAR *)calloc(N + 1, sizeof(WCHAR));
            WCHAR *out = (WCHAR *)calloc(N + 16, sizeof(WCHAR));
            WCHAR *prov = (WCHAR *)calloc(N + 16, sizeof(WCHAR));
            if (big && out && prov) {
                for (size_t i = 0; i < N; i++) big[i] = L'X';
                big[N] = 0;
                pSetErrW(1234, big, big);
                DWORD code = 0;
                DWORD r = pGetErrW(&code, out, (DWORD)(N + 16), prov, (DWORD)(N + 16));
                CHECK(r == 0 && code == 1234 && wcslen(out) == N && wcslen(prov) == N,
                      "WNetSetLastErrorW/GetLastErrorW >4096 r=%lu len=%zu/%zu",
                      (unsigned long)r, wcslen(out), wcslen(prov));

                DWORD flen = (DWORD)(N + 16);
                DWORD fr = pFmtW(L"Microsoft Windows Network", big, out, &flen, 0, 0);
                CHECK(fr == 0 && wcslen(out) == N,
                      "WNetFormatNetworkNameW >2048 fr=%lu len=%zu", (unsigned long)fr, wcslen(out));
            }
            free(big); free(out); free(prov);
        }
    }

    /* msvfw32.cpp: ICInstall (>4096 driver path & desc, W + A) + ICRemove */
    HMODULE hVfw = LoadLibraryA("msvfw32.dll");
    CHECK(hVfw != NULL, "LoadLibraryA(msvfw32.dll)");
    if (hVfw) {
        typedef BOOL (WINAPI *ic_inst_t)(DWORD, DWORD, LPARAM, LPSTR, UINT);
        typedef BOOL (WINAPI *ic_rem_t)(DWORD, DWORD, UINT);
        ic_inst_t pInst = (ic_inst_t)GetProcAddress(hVfw, "ICInstall");
        ic_rem_t pRem = (ic_rem_t)GetProcAddress(hVfw, "ICRemove");
        CHECK(pInst && pRem, "msvfw32 ICInstall/ICRemove present");
        if (pInst && pRem) {
            const DWORD fccType = 0x63646976u; /* 'vidc' */
            const DWORD fccW = 0x31343668u;    /* 'h641' */
            const DWORD fccA = 0x32343668u;    /* 'h642' */
            const size_t N = 5000;
            WCHAR *wpath = (WCHAR *)calloc(N + 1, sizeof(WCHAR));
            char  *apath = (char *)calloc(N + 1, 1);
            if (wpath && apath) {
                for (size_t i = 0; i < N; i++) { wpath[i] = L'd'; apath[i] = 'd'; }
                wpath[N] = 0; apath[N] = 0;
                /* ICINSTALL_DRIVER = 2, ICINSTALL_UNICODE = 0x8000 */
                CHECK(pInst(fccType, fccW, (LPARAM)wpath, (LPSTR)wpath, 0x8002u), "ICInstall W >4096");
                CHECK(pInst(fccType, fccA, (LPARAM)apath, apath, 0x0002u), "ICInstall A >4096");
                CHECK(!pInst(fccType, fccW, (LPARAM)g_na_page, NULL, 0x8002u), "ICInstall W NA path");
                pRem(fccType, fccW, 0);
                pRem(fccType, fccA, 0);
            }
            free(wpath); free(apath);
        }
    }
}

int main(void)
{
    init_bad_pages();
    test_av03_ktm();
    test_av03_core_kernel_ntdll_loader();
    test_av03_nls_and_appmodel();
    test_lim01_file_map_large_pe_header();
    test_lim01_dbghelp_long_strings();
    test_lim01_and_par01_mapi32();
    test_lim01_mpr_and_msvfw32();
    if (g_fails) {
        fprintf(stderr, "TEST_H64_P1_AV3_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H64_P1_AV3_1440 OK\n");
    return 0;
}
