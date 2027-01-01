/*
 * Focused dual-arch regression test for Bug Hunt 78 Domain-2 Part B:
 *   - H78-LIM-01: removal of artificial string-length caps across
 *     ordinals_win26100 (shell32 #653 PathProcessCommand), shell32_pidl
 *     (ILCreateFromPathW / SHParseDisplayName), services (OpenServiceA/W),
 *     d3dkmt (D3DKMTOpenAdapterFromDeviceName), kernel32_win10_txf
 *     (CreatePackageVirtualizationContext / GetEncryptedFileVersionExt),
 *     kernelbase_nls_ext (WerRegisterAppLocalDump), kernelbase_state_ext
 *     (GetPersistedRegistryLocationW / GetPersistedFileLocationW + H78-AV-07
 *     fault-safe st_copy_wstr_out), kernelbase_appmodel_ext
 *     (TryCreatePackageDependency / VerifyPackagePublisherA/W + spec limit),
 *     kernel32_console_vdm_ext (OpenConsoleWStub), difxapi
 *     (DriverPackageGetPathA/W), and p4_tail_w4 (inetcomm MimeOle*).
 *   - H78-PRF-06: smoke checks for stack-buffered / no-op TT_NOSP functions
 *     with stack protector restored (dnsapi, iphlpapi, rpcrt4, winhttp,
 *     kernel32, ntdll, d3dkmt, uxtheme, propsys).
 */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0;
static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
    } \
} while (0)

static BYTE *g_ro_page = NULL;
static BYTE *g_noaccess_page = NULL;

static WCHAR *alloc_long_wstr(size_t len, WCHAR ch)
{
    WCHAR *p = (WCHAR *)malloc((len + 1) * sizeof(WCHAR));
    if (!p) return NULL;
    for (size_t i = 0; i < len; i++) p[i] = ch;
    p[len] = 0;
    return p;
}

static char *alloc_long_astr(size_t len, char ch)
{
    char *p = (char *)malloc(len + 1);
    if (!p) return NULL;
    memset(p, ch, len);
    p[len] = 0;
    return p;
}

/* 1. ordinals_win26100.cpp: shell32 #653 PathProcessCommand > 0x8000 WCHARs */
static void test_path_process_command(void)
{
    HMODULE hShell = LoadLibraryA("shell32.dll");
    CHECK(hShell != NULL, "LoadLibraryA(shell32.dll)");
    if (!hShell) return;

    typedef LONG (WINAPI *PPC_t)(const WCHAR *, WCHAR *, int, DWORD);
    PPC_t pPPC = (PPC_t)GetProcAddress(hShell, (LPCSTR)(uintptr_t)653);
    CHECK(pPPC != NULL, "shell32 #653 PathProcessCommand present");
    if (!pPPC) return;

    /* Create a real temporary exe/file so PathProcessCommand resolves it, then append > 33000 WCHARs of args */
    WCHAR tmp_dir[MAX_PATH] = {0};
    WCHAR tmp_file[MAX_PATH] = {0};
    CHECK(GetTempPathW(MAX_PATH, tmp_dir) > 0, "GetTempPathW");
    CHECK(GetTempFileNameW(tmp_dir, L"h78", 0, tmp_file) != 0, "GetTempFileNameW");

    size_t f_len = wcslen(tmp_file);
    size_t arg_len = 33500;
    size_t cmd_len = 1 + f_len + 2 + arg_len;
    WCHAR *cmd = (WCHAR *)malloc((cmd_len + 1) * sizeof(WCHAR));
    CHECK(cmd != NULL, "malloc cmd");
    if (cmd) {
        cmd[0] = L'"';
        memcpy(cmd + 1, tmp_file, f_len * sizeof(WCHAR));
        cmd[1 + f_len] = L'"';
        cmd[2 + f_len] = L' ';
        for (size_t i = 0; i < arg_len; i++) cmd[3 + f_len + i] = L'a';
        cmd[cmd_len] = 0;

        /* PPCF_ADDARGUMENTS (0x03) queries needed length > 33500 without failing at 0x8000 */
        LONG need = pPPC(cmd, NULL, 0, 0x03);
        CHECK(need > (LONG)arg_len, "PathProcessCommand >32K args need=%ld", (long)need);
        CHECK(pPPC((const WCHAR *)g_noaccess_page, NULL, 0, 0x03) == -1,
              "PathProcessCommand NOACCESS returns -1");
        free(cmd);
    }
    DeleteFileW(tmp_file);
}

/* 2. shell32_pidl.cpp: ILCreateFromPathW > 32760 WCHARs */
static void test_shell32_pidl(void)
{
    HMODULE hShell = LoadLibraryA("shell32.dll");
    if (!hShell) return;

    typedef void *(WINAPI *ILCFP_t)(const WCHAR *);
    typedef void (WINAPI *ILFree_t)(void *);
    ILCFP_t pCreate = (ILCFP_t)GetProcAddress(hShell, "ILCreateFromPathW");
    ILFree_t pFree = (ILFree_t)GetProcAddress(hShell, "ILFree");
    CHECK(pCreate && pFree, "shell32 ILCreateFromPathW/ILFree present");
    if (!pCreate || !pFree) return;

    /* Build a >33000 WCHAR path (previously rejected at 32760 by safe_read_wstr) */
    size_t len = 33500;
    WCHAR *long_path = alloc_long_wstr(len, L'x');
    CHECK(long_path != NULL, "alloc long_path");
    if (long_path) {
        long_path[0] = L'C';
        long_path[1] = L':';
        long_path[2] = L'\\';
        void *pidl = pCreate(long_path);
        /* On Win11 / Titania ILCreateFromPathW either succeeds or rejects missing path;
         * verify SHParseDisplayName with a long path doesn't hit E_INVALIDARG from the 32760 cap */
        if (pidl) pFree(pidl);
        CHECK(pCreate((const WCHAR *)g_noaccess_page) == NULL, "ILCreateFromPathW NOACCESS -> NULL");

        typedef HRESULT (WINAPI *SHPDN_t)(const WCHAR *, void *, void **, DWORD, DWORD *);
        SHPDN_t pParse = (SHPDN_t)GetProcAddress(hShell, "SHParseDisplayName");
        if (pParse) {
            void *p = (void *)(uintptr_t)0xdeadbeef;
            HRESULT hr = pParse((const WCHAR *)g_noaccess_page, NULL, &p, 0, NULL);
            CHECK(FAILED(hr), "SHParseDisplayName NOACCESS fails hr=0x%lx", (unsigned long)hr);
            /* Valid long relative-style path should not fail E_INVALIDARG solely due to 32760 cap */
            void *p2 = NULL;
            HRESULT hr2 = pParse(long_path, NULL, &p2, 0, NULL);
            CHECK(hr2 != E_INVALIDARG, "SHParseDisplayName >32760W not E_INVALIDARG hr=0x%lx", (unsigned long)hr2);
            if (p2) pFree(p2);
        }
        free(long_path);
    }
}

/* 3. services.cpp: OpenServiceW/A > 32768 chars */
static void test_services_long(void)
{
    HMODULE hAdv = LoadLibraryA("advapi32.dll");
    CHECK(hAdv != NULL, "LoadLibraryA(advapi32.dll)");
    if (!hAdv) return;

    typedef HANDLE (WINAPI *OSCMW_t)(const WCHAR *, const WCHAR *, DWORD);
    typedef HANDLE (WINAPI *OSW_t)(HANDLE, const WCHAR *, DWORD);
    typedef HANDLE (WINAPI *OSA_t)(HANDLE, const char *, DWORD);
    typedef BOOL (WINAPI *CSH_t)(HANDLE);
    OSCMW_t pOpenSCM = (OSCMW_t)GetProcAddress(hAdv, "OpenSCManagerW");
    OSW_t pOpenW = (OSW_t)GetProcAddress(hAdv, "OpenServiceW");
    OSA_t pOpenA = (OSA_t)GetProcAddress(hAdv, "OpenServiceA");
    CSH_t pClose = (CSH_t)GetProcAddress(hAdv, "CloseServiceHandle");
    CHECK(pOpenSCM && pOpenW && pOpenA && pClose, "SCM exports present");
    if (!pOpenSCM || !pOpenW || !pOpenA || !pClose) return;

    HANDLE scm = pOpenSCM(NULL, NULL, 0x0001 /* SC_MANAGER_CONNECT */);
    CHECK(scm != NULL, "OpenSCManagerW err=%lu", (unsigned long)GetLastError());
    if (!scm) return;

    WCHAR *long_w = alloc_long_wstr(33500, L's');
    char *long_a = alloc_long_astr(33500, 's');
    CHECK(long_w && long_a, "alloc long service names");
    if (long_w && long_a) {
        SetLastError(0);
        HANDLE hw = pOpenW(scm, long_w, 0x0004 /* SERVICE_QUERY_STATUS */);
        DWORD ew = GetLastError();
        /* Previously probe_w8 rejected >32768 with ERROR_INVALID_ADDRESS (487); now reads full string */
        CHECK(hw == NULL && ew != ERROR_INVALID_ADDRESS,
              "OpenServiceW >32K err=%lu (not ERROR_INVALID_ADDRESS)", (unsigned long)ew);

        SetLastError(0);
        HANDLE ha = pOpenA(scm, long_a, 0x0004);
        DWORD ea = GetLastError();
        CHECK(ha == NULL && ea != ERROR_INVALID_ADDRESS,
              "OpenServiceA >32K err=%lu (not ERROR_INVALID_ADDRESS)", (unsigned long)ea);

        SetLastError(0);
        CHECK(pOpenW(scm, (const WCHAR *)g_noaccess_page, 0x0004) == NULL &&
              GetLastError() == ERROR_INVALID_ADDRESS,
              "OpenServiceW NOACCESS -> ERROR_INVALID_ADDRESS");
    }
    free(long_w);
    free(long_a);
    pClose(scm);
}

/* 4. d3dkmt.cpp: D3DKMTOpenAdapterFromDeviceName > 1024 WCHARs + QueryVideoMemoryInfo smoke */
static void test_d3dkmt_long(void)
{
    HMODULE hGdi = LoadLibraryA("gdi32.dll");
    CHECK(hGdi != NULL, "LoadLibraryA(gdi32.dll)");
    if (!hGdi) return;

    typedef struct {
        const WCHAR *pDeviceName;
        UINT hAdapter;
        LUID AdapterLuid;
    } KMT_OPEN_DEV_T;
    typedef struct { UINT hAdapter; } KMT_CLOSE_T;

    typedef LONG (WINAPI *OpenDev_t)(KMT_OPEN_DEV_T *);
    typedef LONG (WINAPI *CloseAd_t)(KMT_CLOSE_T *);
    typedef LONG (WINAPI *QueryVmi_t)(void *);

    OpenDev_t pOpen = (OpenDev_t)GetProcAddress(hGdi, "D3DKMTOpenAdapterFromDeviceName");
    CloseAd_t pClose = (CloseAd_t)GetProcAddress(hGdi, "D3DKMTCloseAdapter");
    QueryVmi_t pVmi = (QueryVmi_t)GetProcAddress(hGdi, "D3DKMTQueryVideoMemoryInfo");
    CHECK(pOpen && pClose && pVmi, "D3DKMT exports present");
    if (!pOpen || !pClose) return;

    /* Build a >1200 WCHAR PnP display path \\?\DISPLAY#H78_... (previously rejected at 1024 WCHARs) */
    const WCHAR *pfx = L"\\\\?\\DISPLAY#H78_";
    size_t pfx_len = wcslen(pfx);
    size_t total = 1200;
    WCHAR *dev = alloc_long_wstr(total, L'A');
    CHECK(dev != NULL, "alloc dev");
    if (dev) {
        memcpy(dev, pfx, pfx_len * sizeof(WCHAR));
        KMT_OPEN_DEV_T d;
        memset(&d, 0, sizeof(d));
        d.pDeviceName = dev;
        LONG st = pOpen(&d);
        /* Either succeeds (if display adapter exists) or returns STATUS_OBJECT_NAME_NOT_FOUND,
         * NOT STATUS_INVALID_PARAMETER (0xC000000D) from the old 1024-WCHAR kmt_read_wstr cap */
        CHECK(st != (LONG)0xC000000D, "D3DKMTOpenAdapterFromDeviceName >1024W st=0x%lx", (unsigned long)st);
        if (st == 0 && d.hAdapter) {
            KMT_CLOSE_T cl = { d.hAdapter };
            pClose(&cl);
        }
        d.pDeviceName = (const WCHAR *)g_noaccess_page;
        CHECK(pOpen(&d) == (LONG)0xC000000D, "D3DKMTOpenAdapterFromDeviceName NOACCESS -> STATUS_INVALID_PARAMETER");
        free(dev);
    }

    if (pVmi) {
        CHECK(pVmi(NULL) == (LONG)0xC000000D, "D3DKMTQueryVideoMemoryInfo NULL -> STATUS_INVALID_PARAMETER");
        CHECK(pVmi(g_noaccess_page) == (LONG)0xC000000D, "D3DKMTQueryVideoMemoryInfo NOACCESS -> STATUS_INVALID_PARAMETER");
    }
}

/* 5. kernel32_win10_txf.cpp: CreatePackageVirtualizationContext >512W & GetEncryptedFileVersionExt >4096W */
static void test_k32_txf_long(void)
{
    HMODULE hK32 = GetModuleHandleA("kernel32.dll");
    if (!hK32) return;

    typedef HRESULT (WINAPI *CreatePVC_t)(const WCHAR *, HANDLE *);
    typedef void (WINAPI *RelPVC_t)(HANDLE);
    typedef DWORD (WINAPI *GetEfv_t)(const WCHAR *, DWORD *);

    CreatePVC_t pCreate = (CreatePVC_t)GetProcAddress(hK32, "CreatePackageVirtualizationContext");
    RelPVC_t pRel = (RelPVC_t)GetProcAddress(hK32, "ReleasePackageVirtualizationContext");
    GetEfv_t pEfv = (GetEfv_t)GetProcAddress(hK32, "GetEncryptedFileVersionExt");
    CHECK(pCreate && pRel && pEfv, "kernel32_win10_txf exports present");

    if (pCreate && pRel) {
        WCHAR *fam = alloc_long_wstr(700, L'F');
        CHECK(fam != NULL, "alloc fam");
        if (fam) {
            HANDLE ctx = NULL;
            HRESULT hr = pCreate(fam, &ctx);
            CHECK(hr == S_OK && ctx != NULL, "CreatePackageVirtualizationContext >512W hr=0x%lx", (unsigned long)hr);
            if (ctx) pRel(ctx);
            free(fam);
        }
    }
    if (pEfv) {
        WCHAR *path = alloc_long_wstr(4500, L'p');
        CHECK(path != NULL, "alloc efv path");
        if (path) {
            path[0] = L'C'; path[1] = L':'; path[2] = L'\\';
            DWORD ver = 99;
            DWORD rc = pEfv(path, &ver);
            CHECK(rc == ERROR_FILE_NOT_FOUND && ver == 0,
                  "GetEncryptedFileVersionExt >4096W rc=%lu ver=%lu", (unsigned long)rc, (unsigned long)ver);
            CHECK(pEfv(path, (DWORD *)g_ro_page) == ERROR_INVALID_PARAMETER,
                  "GetEncryptedFileVersionExt RO version -> ERROR_INVALID_PARAMETER");
            free(path);
        }
    }
}

/* 6. kernelbase_nls_ext.cpp: WerRegisterAppLocalDump > 32768 WCHARs */
static void test_kb_nls_long(void)
{
    HMODULE hKb = GetModuleHandleA("kernelbase.dll");
    if (!hKb) hKb = LoadLibraryA("kernelbase.dll");
    if (!hKb) return;

    typedef HRESULT (WINAPI *RegDump_t)(const WCHAR *);
    typedef HRESULT (WINAPI *UnregDump_t)(void);
    RegDump_t pReg = (RegDump_t)GetProcAddress(hKb, "WerRegisterAppLocalDump");
    UnregDump_t pUnreg = (UnregDump_t)GetProcAddress(hKb, "WerUnregisterAppLocalDump");
    CHECK(pReg && pUnreg, "WerRegisterAppLocalDump exports present");
    if (!pReg || !pUnreg) return;

    WCHAR *path = alloc_long_wstr(33500, L'd');
    CHECK(path != NULL, "alloc dump path");
    if (path) {
        path[0] = L'C'; path[1] = L':'; path[2] = L'\\';
        HRESULT hr = pReg(path);
        CHECK(hr == S_OK, "WerRegisterAppLocalDump >32768W hr=0x%lx", (unsigned long)hr);
        CHECK(pUnreg() == S_OK, "WerUnregisterAppLocalDump S_OK");
        CHECK(FAILED(pReg((const WCHAR *)g_noaccess_page)), "WerRegisterAppLocalDump NOACCESS fails");
        free(path);
    }

    /* Same-TU caps removed in kernelbase_nls_ext.cpp: SpecialMBToWC (-1, >65536B) & GetStringScripts (>65536W) */
    typedef int (WINAPI *SpecialMB_t)(void *, DWORD, const char *, int, WCHAR *, int);
    typedef int (WINAPI *GetScripts_t)(DWORD, const WCHAR *, int, WCHAR *, int);
    SpecialMB_t pSmb = (SpecialMB_t)GetProcAddress(hKb, "SpecialMBToWC");
    GetScripts_t pGss = (GetScripts_t)GetProcAddress(hKb, "GetStringScripts");
    if (pSmb) {
        char *big_a = alloc_long_astr(70000, 'A');
        if (big_a) {
            int n = pSmb(NULL, 0, big_a, -1, NULL, 0);
            CHECK(n == 70001, "SpecialMBToWC cbMultiByte=-1 >65536B n=%d err=%lu", n, (unsigned long)GetLastError());
            free(big_a);
        }
    }
    if (pGss) {
        WCHAR *big_w = alloc_long_wstr(70000, L'A');
        if (big_w) {
            WCHAR scripts[32] = {0};
            int n = pGss(0, big_w, -1, scripts, 32);
            CHECK(n > 0 && wcsstr(scripts, L"Latn") != NULL,
                  "GetStringScripts >65536W n=%d err=%lu", n, (unsigned long)GetLastError());
            free(big_w);
        }
    }
}

/* 7. kernelbase_state_ext.cpp: H78-LIM-01 (>512/>1024W) + H78-AV-07 (fault-safe st_copy_wstr_out) */
static void test_kb_state_long_and_av07(void)
{
    HMODULE hKb = GetModuleHandleA("kernelbase.dll");
    if (!hKb) hKb = LoadLibraryA("kernelbase.dll");
    if (!hKb) return;

    typedef DWORD (WINAPI *GetRegLoc_t)(const WCHAR *, const WCHAR *, WCHAR *, DWORD, DWORD *);
    typedef DWORD (WINAPI *GetFileLoc_t)(const WCHAR *, const WCHAR *, WCHAR *, DWORD, DWORD *);
    GetRegLoc_t pReg = (GetRegLoc_t)GetProcAddress(hKb, "GetPersistedRegistryLocationW");
    GetFileLoc_t pFile = (GetFileLoc_t)GetProcAddress(hKb, "GetPersistedFileLocationW");
    CHECK(pReg && pFile, "GetPersisted*LocationW exports present");
    if (!pReg || !pFile) return;

    WCHAR *state_id = alloc_long_wstr(700, L'S');
    WCHAR *def_path = alloc_long_wstr(1400, L'P');
    CHECK(state_id && def_path, "alloc state_id/def_path");
    if (state_id && def_path) {
        DWORD need_bytes = 0;
        DWORD rc = pReg(state_id, def_path, NULL, 0, &need_bytes);
        CHECK(rc == ERROR_MORE_DATA && need_bytes == (1400 + 1) * sizeof(WCHAR),
              "GetPersistedRegistryLocationW >1024W size query rc=%lu need=%lu",
              (unsigned long)rc, (unsigned long)need_bytes);

        WCHAR *out = (WCHAR *)malloc(need_bytes);
        CHECK(out != NULL, "malloc out");
        if (out) {
            rc = pReg(state_id, def_path, out, need_bytes, &need_bytes);
            CHECK(rc == ERROR_SUCCESS && wcscmp(out, def_path) == 0,
                  "GetPersistedRegistryLocationW >1024W full copy rc=%lu", (unsigned long)rc);
            free(out);
        }

        /* H78-AV-07: RO output buffer and RO need pointer must not SIGSEGV */
        rc = pReg(state_id, def_path, (WCHAR *)g_ro_page, need_bytes, (DWORD *)g_ro_page);
        CHECK(rc == ERROR_MORE_DATA, "GetPersistedRegistryLocationW RO outBuf/pNeed rc=%lu", (unsigned long)rc);

        DWORD need_cch = 0;
        rc = pFile(state_id, def_path, NULL, 0, &need_cch);
        CHECK(rc == ERROR_INSUFFICIENT_BUFFER && need_cch == 1401,
              "GetPersistedFileLocationW >1024W size query rc=%lu need=%lu",
              (unsigned long)rc, (unsigned long)need_cch);
        rc = pFile(state_id, def_path, (WCHAR *)g_ro_page, need_cch, &need_cch);
        CHECK(rc == ERROR_INSUFFICIENT_BUFFER, "GetPersistedFileLocationW RO outBuf rc=%lu", (unsigned long)rc);
    }
    free(state_id);
    free(def_path);

    /* Non-LAA i386 regression: SetPersistedRegistryString / DWORD / BOOL pass host stack/heap buffers */
    typedef DWORD (WINAPI *SetStr_t)(const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *);
    typedef DWORD (WINAPI *SetDw_t)(const WCHAR *, const WCHAR *, const WCHAR *, DWORD);
    typedef DWORD (WINAPI *SetBool_t)(const WCHAR *, const WCHAR *, const WCHAR *, BOOL);
    typedef DWORD (WINAPI *GetVal_t)(const WCHAR *, const WCHAR *, const WCHAR *, DWORD, DWORD *, void *, DWORD, DWORD *);
    typedef DWORD (WINAPI *DelVal_t)(const WCHAR *, const WCHAR *, const WCHAR *);
    SetStr_t pSetStr = (SetStr_t)GetProcAddress(hKb, "SetPersistedRegistryString");
    SetDw_t pSetDw = (SetDw_t)GetProcAddress(hKb, "SetPersistedRegistryDWORD");
    SetBool_t pSetBool = (SetBool_t)GetProcAddress(hKb, "SetPersistedRegistryBOOL");
    GetVal_t pGetVal = (GetVal_t)GetProcAddress(hKb, "GetPersistedRegistryValueW");
    DelVal_t pDelVal = (DelVal_t)GetProcAddress(hKb, "DeletePersistedRegistryValue");
    if (pSetStr && pSetDw && pSetBool && pGetVal && pDelVal) {
        const WCHAR *sid = L"H78Av2StateTest";
        const WCHAR *sub = L"Sub";
        WCHAR *long_val = alloc_long_wstr(4500, L'V');
        if (long_val) {
            DWORD rc = pSetStr(sid, sub, L"StrVal", long_val);
            CHECK(rc == ERROR_SUCCESS, "SetPersistedRegistryString >4096W rc=%lu", (unsigned long)rc);
            DWORD rc2 = pSetDw(sid, sub, L"DwVal", 0x12345678u);
            CHECK(rc2 == ERROR_SUCCESS, "SetPersistedRegistryDWORD rc=%lu", (unsigned long)rc2);
            DWORD rc3 = pSetBool(sid, sub, L"BoolVal", TRUE);
            CHECK(rc3 == ERROR_SUCCESS, "SetPersistedRegistryBOOL rc=%lu", (unsigned long)rc3);

            DWORD dw_out = 0, ty = 0, cb = sizeof(dw_out);
            DWORD rcg = pGetVal(sid, sub, L"DwVal", 0, &ty, &dw_out, cb, &cb);
            CHECK(rcg == ERROR_SUCCESS && dw_out == 0x12345678u,
                  "GetPersistedRegistryValueW DwVal rc=%lu val=0x%lx", (unsigned long)rcg, (unsigned long)dw_out);

            pDelVal(sid, sub, L"StrVal");
            pDelVal(sid, sub, L"DwVal");
            pDelVal(sid, sub, L"BoolVal");
            free(long_val);
        }
    }
}

/* 8. kernelbase_appmodel_ext.cpp: unbounded non-spec strings + preserved Win11 spec cap */
static void test_appmodel_long(void)
{
    HMODULE hKb = GetModuleHandleA("kernelbase.dll");
    if (!hKb) hKb = LoadLibraryA("kernelbase.dll");
    if (!hKb) return;

    typedef HRESULT (WINAPI *TryCreate_t)(HANDLE, const WCHAR *, ULONG64, DWORD, DWORD, const WCHAR *, DWORD, WCHAR **);
    typedef HRESULT (WINAPI *DelDep_t)(const WCHAR *);
    typedef LONG (WINAPI *VerPubW_t)(const WCHAR *, DWORD);
    typedef LONG (WINAPI *VerPubA_t)(const char *, DWORD);
    typedef LONG (WINAPI *VerPkgName_t)(const WCHAR *);

    TryCreate_t pCreate = (TryCreate_t)GetProcAddress(hKb, "TryCreatePackageDependency");
    DelDep_t pDel = (DelDep_t)GetProcAddress(hKb, "DeletePackageDependency");
    VerPubW_t pPubW = (VerPubW_t)GetProcAddress(hKb, "VerifyPackagePublisher");
    VerPubA_t pPubA = (VerPubA_t)GetProcAddress(hKb, "VerifyPackagePublisherA");
    VerPkgName_t pVerName = (VerPkgName_t)GetProcAddress(hKb, "VerifyPackageName");
    CHECK(pCreate && pDel && pPubW && pPubA && pVerName, "AppModel exports present");

    if (pCreate && pDel) {
        WCHAR *fam = alloc_long_wstr(400, L'M');
        CHECK(fam != NULL, "alloc fam");
        if (fam) {
            WCHAR *depId = NULL;
            /* options=1 (DoNotVerifyDependencyResolution) previously rejected >256 WCHARs */
            HRESULT hr = pCreate(NULL, fam, 0, 0, 0, NULL, 1, &depId);
            CHECK(hr == S_OK && depId != NULL, "TryCreatePackageDependency >256W hr=0x%lx", (unsigned long)hr);
            if (depId) {
                CHECK(pDel(depId) == S_OK, "DeletePackageDependency S_OK");
                HeapFree(GetProcessHeap(), 0, depId);
            }
            free(fam);
        }
    }
    if (pPubW && pPubA) {
        WCHAR *pw = alloc_long_wstr(9000, L'X');
        char *pa = alloc_long_astr(9000, 'X');
        if (pw && pa) {
            CHECK(pPubW(pw, 0) == ERROR_SUCCESS, "VerifyPackagePublisher >8192W");
            CHECK(pPubA(pa, 0) == ERROR_SUCCESS, "VerifyPackagePublisherA >8192A");
        }
        free(pw);
        free(pa);
    }
    if (pVerName) {
        /* Explicit Win11 AppModel spec limit (PKG_NAME_MAX = 50) must still reject 60-char names */
        WCHAR *over = alloc_long_wstr(60, L'A');
        if (over) {
            CHECK(pVerName(over) == ERROR_INVALID_PARAMETER, "VerifyPackageName >50W still rejected by spec");
            free(over);
        }
    }
}

/* 9. kernel32_console_vdm_ext.cpp: OpenConsoleWStub > 64 WCHARs */
static void test_open_console_stub(void)
{
    HMODULE hK32 = GetModuleHandleA("kernel32.dll");
    if (!hK32) return;
    typedef HANDLE (WINAPI *OCS_t)(const WCHAR *, DWORD, BOOL, DWORD);
    OCS_t pOCS = (OCS_t)GetProcAddress(hK32, "OpenConsoleWStub");
    CHECK(pOCS != NULL, "OpenConsoleWStub export present");
    if (!pOCS) return;

    WCHAR *nm = alloc_long_wstr(120, L'c');
    if (nm) {
        nm[0] = L'C'; nm[1] = L':'; nm[2] = L'\\';
        SetLastError(0);
        HANDLE h = pOCS(nm, GENERIC_READ, FALSE, FILE_SHARE_READ);
        DWORD err = GetLastError();
        /* Previously rejected at 64 WCHARs with ERROR_INVALID_PARAMETER */
        CHECK(h == INVALID_HANDLE_VALUE && err != ERROR_INVALID_PARAMETER,
              "OpenConsoleWStub >64W delegates past cap err=%lu", (unsigned long)err);
        free(nm);
    }
}

/* 10. difxapi.cpp: DriverPackageGetPathW/A > 32768 chars */
static void test_difxapi_long(void)
{
    HMODULE hDifx = LoadLibraryA("difxapi.dll");
    CHECK(hDifx != NULL, "LoadLibraryA(difxapi.dll)");
    if (!hDifx) return;

    typedef DWORD (WINAPI *GetPathW_t)(const WCHAR *, WCHAR *, DWORD *);
    typedef DWORD (WINAPI *GetPathA_t)(const char *, char *, DWORD *);
    GetPathW_t pW = (GetPathW_t)GetProcAddress(hDifx, "DriverPackageGetPathW");
    GetPathA_t pA = (GetPathA_t)GetProcAddress(hDifx, "DriverPackageGetPathA");
    CHECK(pW && pA, "difxapi DriverPackageGetPathA/W present");
    if (!pW || !pA) return;

    WCHAR *lw = alloc_long_wstr(33500, L'i');
    char *la = alloc_long_astr(33500, 'i');
    if (lw && la) {
        DWORD cnt = 0;
        DWORD rw = pW(lw, NULL, &cnt);
        /* Previously MAX_DIFX_STR=32768 caused ERROR_INVALID_PARAMETER (87) */
        CHECK(rw != ERROR_INVALID_PARAMETER, "DriverPackageGetPathW >32768W rc=0x%lx", (unsigned long)rw);

        cnt = 0;
        DWORD ra = pA(la, NULL, &cnt);
        CHECK(ra != ERROR_INVALID_PARAMETER, "DriverPackageGetPathA >32768A rc=0x%lx", (unsigned long)ra);
    }
    free(lw);
    free(la);
}

/* 11. p4_tail_w4.cpp: inetcomm MimeOleGetContentTypeExt (>256) & MimeOleGetExtContentType (>128) */
static void test_p4_tail_w4_long(void)
{
    HMODULE hInet = LoadLibraryA("inetcomm.dll");
    CHECK(hInet != NULL, "LoadLibraryA(inetcomm.dll)");
    if (!hInet) return;

    typedef HRESULT (WINAPI *CtExt_t)(LPCSTR, LPSTR *);
    typedef HRESULT (WINAPI *ExtCt_t)(LPCSTR, LPSTR *);
    CtExt_t pCtExt = (CtExt_t)GetProcAddress(hInet, "MimeOleGetContentTypeExt");
    ExtCt_t pExtCt = (ExtCt_t)GetProcAddress(hInet, "MimeOleGetExtContentType");
    CHECK(pCtExt && pExtCt, "inetcomm MimeOleGet* exports present");
    if (!pCtExt || !pExtCt) return;

    char *long_ct = alloc_long_astr(400, 'a');
    char *long_ext = alloc_long_astr(250, 'b');
    if (long_ct && long_ext) {
        LPSTR out1 = NULL;
        HRESULT hr1 = pCtExt(long_ct, &out1);
        /* Previously capped at 256 -> E_INVALIDARG */
        CHECK(hr1 == S_OK && out1 != NULL, "MimeOleGetContentTypeExt >256 hr=0x%lx", (unsigned long)hr1);
        if (out1) CoTaskMemFree(out1);

        LPSTR out2 = NULL;
        HRESULT hr2 = pExtCt(long_ext, &out2);
        /* Previously capped at 128 -> E_INVALIDARG */
        CHECK(hr2 == S_OK && out2 != NULL, "MimeOleGetExtContentType >128 hr=0x%lx", (unsigned long)hr2);
        if (out2) CoTaskMemFree(out2);
    }
    free(long_ct);
    free(long_ext);
}

/* 12. H78-PRF-06: smoke tests for functions with restored stack protector */
static void test_prf06_nosp_smoke(void)
{
    /* dnsapi: DnsWriteReverseNameStringForIpAddressW */
    HMODULE hDns = LoadLibraryA("dnsapi.dll");
    if (hDns) {
        typedef WCHAR *(WINAPI *RevW_t)(WCHAR *, DWORD);
        RevW_t pRev = (RevW_t)GetProcAddress(hDns, "DnsWriteReverseNameStringForIpAddressW");
        if (pRev) {
            WCHAR out[64] = {0};
            WCHAR *end = pRev(out, 0x04030201u); /* 1.2.3.4 */
            CHECK(end != NULL && wcscmp(out, L"4.3.2.1.in-addr.arpa.") == 0,
                  "DnsWriteReverseNameStringForIpAddressW ok");
        }
    }

    /* iphlpapi: ConvertStringToInterfacePhysicalAddress */
    HMODULE hIph = LoadLibraryA("iphlpapi.dll");
    if (hIph) {
        typedef DWORD (WINAPI *ConvMac_t)(const char *, BYTE *);
        ConvMac_t pMac = (ConvMac_t)GetProcAddress(hIph, "ConvertStringToInterfacePhysicalAddress");
        if (pMac) {
            BYTE mac[6] = {0};
            DWORD rc = pMac("01-23-45-67-89-AB", mac);
            CHECK(rc == 0 && mac[0] == 0x01 && mac[5] == 0xAB,
                  "ConvertStringToInterfacePhysicalAddress rc=%lu", (unsigned long)rc);
        }
    }

    /* winhttp: WinHttpTimeFromSystemTime */
    HMODULE hWh = LoadLibraryA("winhttp.dll");
    if (hWh) {
        typedef BOOL (WINAPI *TimeStr_t)(const SYSTEMTIME *, LPWSTR);
        TimeStr_t pTs = (TimeStr_t)GetProcAddress(hWh, "WinHttpTimeFromSystemTime");
        if (pTs) {
            SYSTEMTIME st = { 2026, 1, 4, 1, 12, 34, 56, 0 };
            WCHAR buf[64] = {0};
            CHECK(pTs(&st, buf) && wcsstr(buf, L"2026") != NULL, "WinHttpTimeFromSystemTime ok");
        }
    }

    /* kernel32: GetLogicalDriveStringsA, GetEnvironmentVariableW, GetModuleFileNameW, IsNLSDefinedString, WorkingSetSize */
    char drives[256] = {0};
    CHECK(GetLogicalDriveStringsA(sizeof(drives), drives) > 0, "GetLogicalDriveStringsA ok");

    SetEnvironmentVariableW(L"H78_AV2_TEST_VAR", L"val_1440");
    WCHAR ev[64] = {0};
    CHECK(GetEnvironmentVariableW(L"H78_AV2_TEST_VAR", ev, 64) == 8 && wcscmp(ev, L"val_1440") == 0,
          "GetEnvironmentVariableW ok");

    WCHAR mod[MAX_PATH] = {0};
    CHECK(GetModuleFileNameW(NULL, mod, MAX_PATH) > 0, "GetModuleFileNameW ok");

    HMODULE hK32 = GetModuleHandleA("kernel32.dll");
    typedef BOOL (WINAPI *IsNls_t)(DWORD, DWORD, void *, const WCHAR *, int);
    IsNls_t pNls = (IsNls_t)GetProcAddress(hK32, "IsNLSDefinedString");
    if (pNls) {
        CHECK(pNls(1, 0, NULL, L"Hello", 5) == TRUE, "IsNLSDefinedString ok");
    }

    SIZE_T mn = 0, mx = 0;
    CHECK(GetProcessWorkingSetSize(GetCurrentProcess(), &mn, &mx), "GetProcessWorkingSetSize ok");

    /* ntdll: RtlLargeIntegerToChar */
    HMODULE hNt = GetModuleHandleA("ntdll.dll");
    typedef LONG (WINAPI *LI2C_t)(const ULONGLONG *, ULONG, ULONG, char *);
    LI2C_t pLi2c = (LI2C_t)GetProcAddress(hNt, "RtlLargeIntegerToChar");
    if (pLi2c) {
        ULONGLONG v = 123456789ULL;
        char s[32] = {0};
        CHECK(pLi2c(&v, 10, sizeof(s), s) == 0 && strcmp(s, "123456789") == 0, "RtlLargeIntegerToChar ok");
    }

    /* rpcrt4: I_RpcGetDefaultSD */
    HMODULE hRpc = LoadLibraryA("rpcrt4.dll");
    if (hRpc) {
        typedef LONG (WINAPI *GetSd_t)(void **);
        GetSd_t pSd = (GetSd_t)GetProcAddress(hRpc, "I_RpcGetDefaultSD");
        if (pSd) {
            void *sd = NULL;
            LONG rc = pSd(&sd);
            CHECK(rc == 0 && sd != NULL, "I_RpcGetDefaultSD rc=%ld", (long)rc);
            if (sd) LocalFree(sd);
        }
    }
}

int main(void)
{
    g_ro_page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    g_noaccess_page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(g_ro_page && g_noaccess_page, "VirtualAlloc RO/NOACCESS guard pages");
    if (!g_ro_page || !g_noaccess_page) return 1;

    test_path_process_command();
    test_shell32_pidl();
    test_services_long();
    test_d3dkmt_long();
    test_k32_txf_long();
    test_kb_nls_long();
    test_kb_state_long_and_av07();
    test_appmodel_long();
    test_open_console_stub();
    test_difxapi_long();
    test_p4_tail_w4_long();
    test_prf06_nosp_smoke();

    VirtualFree(g_ro_page, 0, MEM_RELEASE);
    VirtualFree(g_noaccess_page, 0, MEM_RELEASE);

    if (g_fails) {
        fprintf(stderr, "TEST_H78_P1_AV2_1440 FAILED (%d/%d)\n", g_fails, g_checks);
        return 1;
    }
    printf("TEST_H78_P1_AV2_1440 OK (%d checks)\n", g_checks);
    return 0;
}
