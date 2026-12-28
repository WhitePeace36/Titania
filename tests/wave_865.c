/* Wave 865: Matrix High-Multiplier OK->OK Error-Code & GLE Parity Part 3
 * Covers: odbc32.dll, avifil32.dll, mfplat.dll, netapi32.dll, advapi32.dll. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, ...) do { \
    if (cond) { g_pass++; } \
    else { \
        g_fail++; \
        fprintf(stderr, "FAIL line %d: " #cond " -- ", __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
    } \
} while (0)

static void *gpa(const char *dll, const char *fn)
{
    HMODULE m = GetModuleHandleA(dll);
    if (!m) m = LoadLibraryA(dll);
    return m ? (void *)GetProcAddress(m, fn) : NULL;
}

/* 1. odbc32.dll */
static void test_odbc32(void)
{
    typedef DWORD (WINAPI *alloc_handle_raw_t)(short, void *, void **);
    typedef DWORD (WINAPI *alloc_conn_raw_t)(void *, void **);
    typedef DWORD (WINAPI *alloc_env_raw_t)(void **);
    typedef DWORD (WINAPI *get_diag_rec_raw_t)(short, void *, short, void *, LONG *, void *, short, short *);

    alloc_handle_raw_t pAllocH = (alloc_handle_raw_t)gpa("odbc32.dll", "SQLAllocHandle");
    alloc_conn_raw_t   pAllocC = (alloc_conn_raw_t)gpa("odbc32.dll", "SQLAllocConnect");
    alloc_conn_raw_t   pAllocS = (alloc_conn_raw_t)gpa("odbc32.dll", "SQLAllocStmt");
    alloc_env_raw_t    pAllocE = (alloc_env_raw_t)gpa("odbc32.dll", "SQLAllocEnv");
    get_diag_rec_raw_t pDiagW  = (get_diag_rec_raw_t)gpa("odbc32.dll", "SQLGetDiagRecW");
    get_diag_rec_raw_t pDiagA  = (get_diag_rec_raw_t)gpa("odbc32.dll", "SQLGetDiagRec");
    CHECK(pAllocH && pAllocC && pAllocS && pAllocE && pDiagW && pDiagA, "odbc32 exports");
    if (!pAllocH || !pAllocC || !pAllocS || !pAllocE || !pDiagW || !pDiagA) return;

    DWORD r = pAllocH(0, NULL, NULL);
    CHECK((short)r == -2 && (r & 0xFFFFu) == 0xFFFEu, "SQLAllocHandle(0,0,0)=0x%lx", (unsigned long)r);
    r = pAllocC(NULL, NULL);
    CHECK((short)r == -2, "SQLAllocConnect(NULL,NULL)=0x%lx", (unsigned long)r);
    r = pAllocS(NULL, NULL);
    CHECK((short)r == -2, "SQLAllocStmt(NULL,NULL)=0x%lx", (unsigned long)r);
    r = pAllocE(NULL);
    CHECK((short)r == -1, "SQLAllocEnv(NULL)=0x%lx", (unsigned long)r);
    r = pDiagW(0, NULL, 0, NULL, NULL, NULL, 0, NULL);
    CHECK((short)r == -2, "SQLGetDiagRecW(0,NULL,0)=0x%lx", (unsigned long)r);
    r = pDiagA(0, NULL, 0, NULL, NULL, NULL, 0, NULL);
    CHECK((short)r == -2, "SQLGetDiagRec(0,NULL,0)=0x%lx", (unsigned long)r);

    typedef DWORD (WINAPI *complete_async_t)(short, void *, short *);
    complete_async_t pCompAsync = (complete_async_t)gpa("odbc32.dll", "SQLCompleteAsync");
    CHECK(pCompAsync != NULL, "SQLCompleteAsync export");
    if (pCompAsync) {
        struct { short rc; unsigned short sentinel; } guard = { -99, 0xBEEFu };
        r = pCompAsync(0, NULL, &guard.rc);
        CHECK((short)r == -2 && guard.rc == 0 && guard.sentinel == 0xBEEFu,
              "SQLCompleteAsync writes only 2 bytes (rc=%d sentinel=0x%x)", guard.rc, guard.sentinel);
    }
}

/* 2. avifil32.dll */
static void test_avifil32(void)
{
    typedef HRESULT (WINAPI *clear_clip_t)(void);
    typedef HRESULT (WINAPI *put_clip_t)(void *);
    typedef HRESULT (WINAPI *get_clip_t)(void **);
    typedef HRESULT (WINAPI *mk_clip_t)(UINT, HANDLE, void **);
    typedef HRESULT (WINAPI *file_info_a_t)(void *, void *, LONG);
    typedef HRESULT (WINAPI *edit_set_a_t)(void *, void *, LONG);
    typedef HRESULT (WINAPI *build_flt_a_t)(char *, LONG, BOOL);
    typedef HRESULT (WINAPI *file_open_w_t)(void **, const WCHAR *, UINT, GUID *);
    typedef HRESULT (WINAPI *mk_comp_t)(void **, void *, void *, GUID *);
    typedef HRESULT (WINAPI *stm_create_t)(void **, LONG, LONG, GUID *);
    typedef HRESULT (WINAPI *save_vw_t)(const WCHAR *, GUID *, void *, int, void **, void **);
    typedef INT_PTR (WINAPI *save_opts_t)(HWND, UINT, int, void **, void **);

    clear_clip_t  pClear = (clear_clip_t)gpa("avifil32.dll", "AVIClearClipboard");
    put_clip_t    pPut   = (put_clip_t)gpa("avifil32.dll", "AVIPutFileOnClipboard");
    get_clip_t    pGet   = (get_clip_t)gpa("avifil32.dll", "AVIGetFromClipboard");
    mk_clip_t     pMkClp = (mk_clip_t)gpa("avifil32.dll", "AVIMakeStreamFromClipboard");
    file_info_a_t pInfoA = (file_info_a_t)gpa("avifil32.dll", "AVIFileInfoA");
    edit_set_a_t  pEditA = (edit_set_a_t)gpa("avifil32.dll", "EditStreamSetInfoA");
    build_flt_a_t pBldA  = (build_flt_a_t)gpa("avifil32.dll", "AVIBuildFilterA");
    file_open_w_t pOpenW = (file_open_w_t)gpa("avifil32.dll", "AVIFileOpenW");
    mk_comp_t     pComp  = (mk_comp_t)gpa("avifil32.dll", "AVIMakeCompressedStream");
    stm_create_t  pStmCr = (stm_create_t)gpa("avifil32.dll", "AVIStreamCreate");
    save_vw_t     pSaveW = (save_vw_t)gpa("avifil32.dll", "AVISaveVW");
    save_opts_t   pOpts  = (save_opts_t)gpa("avifil32.dll", "AVISaveOptions");
    CHECK(pClear && pPut && pGet && pMkClp && pInfoA && pEditA && pBldA && pOpenW && pComp && pStmCr && pSaveW && pOpts, "avifil32 exports");
    if (!pClear || !pPut || !pGet || !pMkClp || !pInfoA || !pEditA || !pBldA || !pOpenW || !pComp || !pStmCr || !pSaveW || !pOpts) return;

    CHECK(pClear() == (HRESULT)0x80004005u, "AVIClearClipboard before init -> E_FAIL");
    CHECK(pPut(NULL) == 0, "AVIPutFileOnClipboard(NULL) -> S_OK");
    CHECK(pGet(NULL) == (HRESULT)0x80004003u, "AVIGetFromClipboard(NULL) -> E_POINTER");
    CHECK(pMkClp(0, NULL, NULL) == (HRESULT)0x80044065u, "AVIMakeStreamFromClipboard(0) -> AVIERR_UNSUPPORTED");
    CHECK(pInfoA(NULL, NULL, 0) == (HRESULT)0x8004406Bu, "AVIFileInfoA small size -> AVIERR_BADSIZE");
    CHECK(pEditA(NULL, NULL, 0) == (HRESULT)0x8004406Bu, "EditStreamSetInfoA small size -> AVIERR_BADSIZE");

    char fbuf[8];
    CHECK(pBldA(fbuf, 0, FALSE) == 0, "AVIBuildFilterA(cb=0) -> S_OK");
    CHECK(pBldA(fbuf, 1, FALSE) == (HRESULT)0x80044074u, "AVIBuildFilterA(cb=1) -> AVIERR_BUFFERTOOSMALL");

    GUID bogus = { 0x11223344, 0x5566, 0x7788, { 1, 2, 3, 4, 5, 6, 7, 8 } };
    void *outp = NULL;
    CHECK(pOpenW(&outp, L"", 0, &bogus) == (HRESULT)0x80040154u, "AVIFileOpenW bogus CLSID -> REGDB_E_CLASSNOTREG");
    CHECK(pComp(&outp, NULL, NULL, &bogus) == (HRESULT)0x80040154u, "AVIMakeCompressedStream bogus CLSID -> REGDB_E_CLASSNOTREG");
    CHECK(pStmCr(&outp, 0, 0, &bogus) == (HRESULT)0x80040154u, "AVIStreamCreate bogus CLSID -> REGDB_E_CLASSNOTREG");
    CHECK(pSaveW(L"", &bogus, NULL, 1, NULL, NULL) == (HRESULT)0x80040154u, "AVISaveVW bogus CLSID -> REGDB_E_CLASSNOTREG");
    CHECK(pSaveW(L"", &bogus, NULL, 0x7F55AA55, NULL, NULL) == (HRESULT)0x80044068u, "AVISaveVW huge nStreams -> AVIERR_INTERNAL");

    SetLastError(0);
    CHECK(pOpts((HWND)(ULONG_PTR)0xFFF4u, 0, 0, NULL, NULL) == FALSE && GetLastError() == ERROR_INVALID_WINDOW_HANDLE,
          "AVISaveOptions bad hwnd gle=%lu", (unsigned long)GetLastError());
}

/* 3. mfplat.dll */
static void test_mfplat(void)
{
    typedef HRESULT (WINAPI *alloc_wq_t)(DWORD *);
    typedef HRESULT (WINAPI *timer_per_t)(DWORD *);
    typedef HRESULT (WINAPI *unreg_mmcss_t)(void);
    typedef HRESULT (WINAPI *deser_t)(void *, DWORD, void *);
    typedef HRESULT (WINAPI *copy_img_t)(BYTE *, LONG, const BYTE *, LONG, DWORD, DWORD);
    typedef HRESULT (WINAPI *mk_async_t)(void *, void *, void *, void **);
    typedef HRESULT (WINAPI *mk_buf_mt_t)(void *, LONGLONG, DWORD, DWORD, void **);
    typedef HRESULT (WINAPI *mk_tracked_t)(void **);
    typedef HRESULT (WINAPI *mk_d3d12_t)(void *, const GUID *, void **);
    typedef HRESULT (WINAPI *mk_sd_t)(DWORD, DWORD, void **, void **);
    typedef HRESULT (WINAPI *mk_pd_t)(DWORD, void **, void **);
    typedef HRESULT (WINAPI *init_wfx_t)(void *, const void *, UINT);
    typedef HRESULT (WINAPI *init_vf_t)(void *, const void *, UINT);
    typedef HRESULT (WINAPI *mk_alloc_ex_t)(const GUID *, void **);
    typedef HRESULT (WINAPI *reg_local_t)(const GUID *, const GUID *, const WCHAR *, UINT32, UINT32, const void *, UINT32, const void *);

    alloc_wq_t   pAllocWq   = (alloc_wq_t)gpa("mfplat.dll", "MFAllocateWorkQueue");
    timer_per_t  pTimerPer  = (timer_per_t)gpa("mfplat.dll", "MFGetTimerPeriodicity");
    unreg_mmcss_t pUnregM   = (unreg_mmcss_t)gpa("mfplat.dll", "MFUnregisterPlatformFromMMCSS");
    deser_t      pDeser     = (deser_t)gpa("mfplat.dll", "MFDeserializeAttributesFromStream");
    copy_img_t   pCopyImg   = (copy_img_t)gpa("mfplat.dll", "MFCopyImage");
    mk_async_t   pAsync     = (mk_async_t)gpa("mfplat.dll", "MFCreateAsyncResult");
    mk_buf_mt_t  pBufMt     = (mk_buf_mt_t)gpa("mfplat.dll", "MFCreateMediaBufferFromMediaType");
    mk_tracked_t pTracked   = (mk_tracked_t)gpa("mfplat.dll", "MFCreateTrackedSample");
    mk_d3d12_t   pD3d12     = (mk_d3d12_t)gpa("mfplat.dll", "MFCreateD3D12SynchronizationObject");
    mk_sd_t      pSd        = (mk_sd_t)gpa("mfplat.dll", "MFCreateStreamDescriptor");
    mk_pd_t      pPd        = (mk_pd_t)gpa("mfplat.dll", "MFCreatePresentationDescriptor");
    init_wfx_t   pInitWfx   = (init_wfx_t)gpa("mfplat.dll", "MFInitMediaTypeFromWaveFormatEx");
    init_vf_t    pInitVf    = (init_vf_t)gpa("mfplat.dll", "MFInitMediaTypeFromMFVideoFormat");
    mk_alloc_ex_t pAllocEx  = (mk_alloc_ex_t)gpa("mfplat.dll", "MFCreateVideoSampleAllocatorEx");
    reg_local_t  pRegLoc    = (reg_local_t)gpa("mfplat.dll", "MFTRegisterLocalByCLSID");

    CHECK(pAllocWq && pTimerPer && pUnregM && pDeser && pCopyImg && pAsync && pBufMt && pTracked &&
          pD3d12 && pSd && pPd && pInitWfx && pInitVf && pAllocEx && pRegLoc, "mfplat exports");
    if (!pAllocWq || !pTimerPer || !pUnregM || !pDeser || !pCopyImg || !pAsync || !pBufMt || !pTracked ||
        !pD3d12 || !pSd || !pPd || !pInitWfx || !pInitVf || !pAllocEx || !pRegLoc) return;

    DWORD tmp = 0;
    CHECK(pAllocWq(NULL) == (HRESULT)0xC00D3E85u, "MFAllocateWorkQueue before MFStartup -> MF_E_SHUTDOWN");
    CHECK(pTimerPer(&tmp) == (HRESULT)0xC00D3E85u, "MFGetTimerPeriodicity before MFStartup -> MF_E_SHUTDOWN");
    CHECK(pUnregM() == (HRESULT)0xC00D36B6u, "MFUnregisterPlatformFromMMCSS unreg -> MF_E_NOT_INITIALIZED");
    CHECK(pDeser(NULL, 0, NULL) == (HRESULT)0xC00D36B6u, "MFDeserializeAttributesFromStream before startup -> MF_E_NOT_INITIALIZED");
    CHECK(pCopyImg(NULL, 0, NULL, 0, 0, 0) == E_POINTER, "MFCopyImage(NULL) -> E_POINTER");
    CHECK(pAsync(NULL, NULL, NULL, NULL) == E_POINTER, "MFCreateAsyncResult(NULL) -> E_POINTER");
    CHECK(pBufMt(NULL, 0, 0, 0, NULL) == E_POINTER, "MFCreateMediaBufferFromMediaType(NULL) -> E_POINTER");
    CHECK(pTracked(NULL) == E_POINTER, "MFCreateTrackedSample(NULL) -> E_POINTER");
    CHECK(pD3d12(NULL, NULL, NULL) == E_INVALIDARG, "MFCreateD3D12SynchronizationObject(NULL) -> E_INVALIDARG");
    CHECK(pSd(0, 0, NULL, NULL) == E_INVALIDARG, "MFCreateStreamDescriptor(0,0,0,0) -> E_INVALIDARG");
    CHECK(pPd(0, NULL, NULL) == E_INVALIDARG, "MFCreatePresentationDescriptor(0,0,0) -> E_INVALIDARG");
    CHECK(pInitWfx(NULL, NULL, 0) == E_POINTER, "MFInitMediaTypeFromWaveFormatEx(NULL) -> E_POINTER");
    CHECK(pInitVf(NULL, NULL, 0) == E_INVALIDARG, "MFInitMediaTypeFromMFVideoFormat(NULL) -> E_INVALIDARG");

    GUID bogus = { 0xAABBCCDD, 1, 2, { 3, 4, 5, 6, 7, 8, 9, 10 } };
    void *outp = NULL;
    CHECK(pAllocEx(&bogus, &outp) == E_INVALIDARG, "MFCreateVideoSampleAllocatorEx bogus IID -> E_INVALIDARG");
    CHECK(pRegLoc(NULL, NULL, NULL, 0, 0, NULL, 0, NULL) == E_POINTER, "MFTRegisterLocalByCLSID(NULL) -> E_POINTER");

    typedef HRESULT (WINAPI *mf_startup_t)(ULONG, DWORD);
    typedef HRESULT (WINAPI *mf_shutdown_t)(void);
    typedef HRESULT (WINAPI *mf_reg_mmcss_t)(const WCHAR *, DWORD *, LONG);
    mf_startup_t pStartup = (mf_startup_t)gpa("mfplat.dll", "MFStartup");
    mf_shutdown_t pShutdown = (mf_shutdown_t)gpa("mfplat.dll", "MFShutdown");
    mf_reg_mmcss_t pRegM = (mf_reg_mmcss_t)gpa("mfplat.dll", "MFRegisterPlatformWithMMCSS");
    CHECK(pStartup && pShutdown && pRegM, "MFStartup/MFShutdown/MFRegisterPlatformWithMMCSS exports");
    if (pStartup && pShutdown && pRegM) {
        DWORD tid = 0;
        CHECK(pStartup(0x00020070u, 0) == S_OK, "MFStartup");
        CHECK(pRegM(L"Audio", &tid, 0) == S_OK, "MFRegisterPlatformWithMMCSS #1");
        CHECK(pRegM(L"Audio", &tid, 0) == S_OK, "MFRegisterPlatformWithMMCSS #2 (nested)");
        CHECK(pUnregM() == S_OK, "MFUnregisterPlatformFromMMCSS #1 (ref 2->1)");
        CHECK(pUnregM() == S_OK, "MFUnregisterPlatformFromMMCSS #2 (ref 1->0)");
        CHECK(pUnregM() == (HRESULT)0xC00D36B6u, "MFUnregisterPlatformFromMMCSS #3 -> MF_E_NOT_INITIALIZED");
        CHECK(pRegM(L"Audio", &tid, 0) == S_OK, "MFRegisterPlatformWithMMCSS before shutdown");
        CHECK(pShutdown() == S_OK, "MFShutdown resets MMCSS refcount");
        CHECK(pUnregM() == (HRESULT)0xC00D36B6u, "MFUnregisterPlatformFromMMCSS after MFShutdown -> MF_E_NOT_INITIALIZED");
    }
}

/* 4. netapi32.dll */
static void test_netapi32(void)
{
    typedef DWORD (WINAPI *srv_enum_t)(LPCWSTR, DWORD, LPBYTE *, DWORD, LPDWORD, LPDWORD, DWORD, LPCWSTR, LPDWORD);
    typedef DWORD (WINAPI *file_enum_t)(LPCWSTR, LPCWSTR, LPCWSTR, DWORD, LPBYTE *, DWORD, LPDWORD, LPDWORD, DWORD_PTR *);
    typedef DWORD (WINAPI *shr_info_t)(LPCWSTR, LPCWSTR, DWORD, LPBYTE *);
    typedef DWORD (WINAPI *stat_get_t)(LPCWSTR, LPCWSTR, DWORD, DWORD, LPBYTE *);
    typedef DWORD (WINAPI *val_pw_t)(LPCWSTR, LPVOID, DWORD, LPVOID, LPVOID *);
    typedef DWORD (WINAPI *val_pw_free_t)(LPVOID *);
    typedef DWORD (WINAPI *grp_enum_t)(LPCWSTR, DWORD, LPBYTE *, DWORD, LPDWORD, LPDWORD, DWORD_PTR *);
    typedef DWORD (WINAPI *grp_info_t)(LPCWSTR, LPCWSTR, DWORD, LPBYTE *);
    typedef DWORD (WINAPI *usr_lg_t)(LPCWSTR, LPCWSTR, DWORD, DWORD, LPBYTE *, DWORD, LPDWORD, LPDWORD);
    typedef DWORD (WINAPI *ds_open_t)(LPCWSTR, ULONG, LPCWSTR, void *, LPCWSTR, ULONG, HANDLE *);
    typedef DWORD (WINAPI *ds_trusts_t)(LPWSTR, ULONG, void **, PULONG);
    typedef DWORD (WINAPI *nb_map_t)(DWORD);
    typedef DWORD (WINAPI *wksta_info_t)(LPCWSTR, DWORD, LPBYTE *);

    srv_enum_t    pSrvEnum = (srv_enum_t)gpa("netapi32.dll", "NetServerEnum");
    file_enum_t   pFilEnum = (file_enum_t)gpa("netapi32.dll", "NetFileEnum");
    shr_info_t    pShrInfo = (shr_info_t)gpa("netapi32.dll", "NetShareGetInfo");
    stat_get_t    pStatGet = (stat_get_t)gpa("netapi32.dll", "NetStatisticsGet");
    val_pw_t      pValPw   = (val_pw_t)gpa("netapi32.dll", "NetValidatePasswordPolicy");
    val_pw_free_t pValFree = (val_pw_free_t)gpa("netapi32.dll", "NetValidatePasswordPolicyFree");
    grp_enum_t    pGrpEnum = (grp_enum_t)gpa("netapi32.dll", "NetGroupEnum");
    grp_info_t    pGrpInfo = (grp_info_t)gpa("netapi32.dll", "NetGroupGetInfo");
    usr_lg_t      pUsrLg   = (usr_lg_t)gpa("netapi32.dll", "NetUserGetLocalGroups");
    ds_open_t     pDsOpen  = (ds_open_t)gpa("netapi32.dll", "DsGetDcOpenW");
    ds_trusts_t   pDsTrust = (ds_trusts_t)gpa("netapi32.dll", "DsEnumerateDomainTrustsW");
    nb_map_t      pNbMap   = (nb_map_t)gpa("netapi32.dll", "NetpNetBiosStatusToApiStatus");
    wksta_info_t  pWksta   = (wksta_info_t)gpa("netapi32.dll", "NetWkstaGetInfo");

    CHECK(pSrvEnum && pFilEnum && pShrInfo && pStatGet && pValPw && pValFree &&
          pGrpEnum && pGrpInfo && pUsrLg && pDsOpen && pDsTrust && pNbMap && pWksta, "netapi32 exports");
    if (!pSrvEnum || !pFilEnum || !pShrInfo || !pStatGet || !pValPw || !pValFree ||
        !pGrpEnum || !pGrpInfo || !pUsrLg || !pDsOpen || !pDsTrust || !pNbMap || !pWksta) return;

    LPBYTE buf = NULL; DWORD er = 0, tot = 0;
    CHECK(pSrvEnum(L"", 100, &buf, (DWORD)-1, &er, &tot, 0, NULL, NULL) == ERROR_INVALID_PARAMETER, "NetServerEnum non-NULL server");
    CHECK(pSrvEnum(NULL, 0, NULL, 0, NULL, NULL, 0, NULL, NULL) == ERROR_INVALID_LEVEL, "NetServerEnum(0) -> ERROR_INVALID_LEVEL");
    CHECK(pFilEnum(NULL, NULL, NULL, 0, NULL, 0, NULL, NULL, NULL) == 1780u, "NetFileEnum NULL totalentries -> RPC_X_NULL_REF_POINTER");
    CHECK(pShrInfo(NULL, L"", 0, &buf) == ERROR_INVALID_PARAMETER, "NetShareGetInfo empty name");
    CHECK(pStatGet(NULL, L"NoSuchSvc", 3, 0, &buf) == ERROR_NOT_SUPPORTED, "NetStatisticsGet bad svc -> ERROR_NOT_SUPPORTED");
    LPVOID vout = NULL;
    CHECK(pValPw(NULL, &er, 1, &er, &vout) == ERROR_INVALID_PARAMETER, "NetValidatePasswordPolicy non-NULL qualifier");
    CHECK(pValFree(NULL) == 0, "NetValidatePasswordPolicyFree(NULL) -> 0");
    CHECK(pGrpEnum(NULL, 3, &buf, 3, &er, &tot, NULL) == ERROR_INVALID_LEVEL, "NetGroupEnum level 3 -> ERROR_INVALID_LEVEL");
    CHECK(pGrpInfo(NULL, NULL, 0, &buf) == 2202u, "NetGroupGetInfo NULL group -> NERR_BadUsername");
    CHECK(pUsrLg(NULL, L"u", 0, 3, &buf, 100, &er, &tot) == ERROR_INVALID_PARAMETER, "NetUserGetLocalGroups bad flags");

    HANDLE dctx = NULL;
    CHECK(pDsOpen(L"", 0, NULL, NULL, NULL, 0, &dctx) == ERROR_INVALID_PARAMETER, "DsGetDcOpenW empty dns");
    CHECK(pDsOpen(L"example.invalid", 0, NULL, NULL, NULL, 0, &dctx) == 0 && dctx != NULL, "DsGetDcOpenW valid");
    void *doms = NULL; ULONG cnt = 0;
    CHECK(pDsTrust(NULL, 0x7F55AA55u, &doms, &cnt) == ERROR_INVALID_FLAGS, "DsEnumerateDomainTrustsW bad flags");
    CHECK(pNbMap(3) == 2136u && pNbMap(1) == 2136u, "NetpNetBiosStatusToApiStatus -> NERR_NetworkError");
    CHECK(pWksta(L"Z:\\__tt_no_such_path__", 100, &buf) == 53u /* ERROR_BAD_NETPATH */, "NetWkstaGetInfo remote -> ERROR_BAD_NETPATH");
}

/* 5. advapi32.dll */
static void test_advapi32(void)
{
    /* EventLog */
    SetLastError(0);
    CHECK(OpenEventLogW(NULL, L"") == NULL && GetLastError() == ERROR_INVALID_PARAMETER, "OpenEventLogW empty");
    SetLastError(0);
    CHECK(RegisterEventSourceW(NULL, L"") == NULL && GetLastError() == ERROR_INVALID_PARAMETER, "RegisterEventSourceW empty");
    SetLastError(0);
    CHECK(OpenBackupEventLogW(NULL, L"") == NULL && GetLastError() == ERROR_INVALID_NAME, "OpenBackupEventLogW empty");
    SetLastError(0);
    CHECK(!BackupEventLogW(NULL, NULL) && GetLastError() == ERROR_INVALID_HANDLE, "BackupEventLogW(NULL,NULL)");

    /* Services */
    SetLastError(0);
    CHECK(OpenSCManagerW(NULL, L"", SC_MANAGER_CONNECT) == NULL && GetLastError() == ERROR_INVALID_NAME, "OpenSCManagerW empty db");
    DWORD need = 0;
    SetLastError(0);
    CHECK(!QueryServiceConfig2W(NULL, 0, NULL, 0, &need) && GetLastError() == ERROR_INVALID_LEVEL, "QueryServiceConfig2W bad level");
    typedef DWORD (WINAPI *nssc_t)(SC_HANDLE, DWORD, void *);
    nssc_t pNssc = (nssc_t)gpa("advapi32.dll", "NotifyServiceStatusChangeW");
    if (pNssc) CHECK(pNssc(NULL, 0, NULL) == ERROR_INVALID_PARAMETER, "NotifyServiceStatusChangeW(0)");

    /* CredMan */
    typedef BOOL (WINAPI *cred_st_t)(DWORD, DWORD *);
    cred_st_t pCredSt = (cred_st_t)gpa("advapi32.dll", "CredGetSessionTypes");
    if (pCredSt) {
        SetLastError(0);
        CHECK(!pCredSt(0, NULL) && GetLastError() == 1780u, "CredGetSessionTypes(0,NULL) -> 1780");
    }

    /* Registry */
    DWORD res_dummy = 0;
    CHECK(RegQueryValueExW(NULL, L"v", &res_dummy, NULL, NULL, NULL) == ERROR_INVALID_PARAMETER, "RegQueryValueExW non-NULL reserved");
    CHECK(RegEnumKeyExW(NULL, 0, NULL, NULL, &res_dummy, NULL, NULL, NULL) == ERROR_INVALID_PARAMETER, "RegEnumKeyExW non-NULL reserved");
    CHECK(RegEnumValueW(NULL, 0, NULL, NULL, &res_dummy, NULL, NULL, NULL) == ERROR_INVALID_PARAMETER, "RegEnumValueW non-NULL reserved");
    CHECK(RegQueryInfoKeyW(NULL, NULL, NULL, &res_dummy, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL) == ERROR_INVALID_PARAMETER, "RegQueryInfoKeyW non-NULL reserved");
    CHECK(RegDisableReflectionKey(NULL) == ERROR_SUCCESS, "RegDisableReflectionKey(NULL) -> 0");
    CHECK(RegEnableReflectionKey(NULL) == ERROR_SUCCESS, "RegEnableReflectionKey(NULL) -> 0");
    CHECK(RegGetValueW(NULL, NULL, NULL, 0, NULL, NULL, NULL) == ERROR_INVALID_PARAMETER, "RegGetValueW flags=0");
    CHECK(RegNotifyChangeKeyValue(NULL, FALSE, 0, NULL, FALSE) == ERROR_INVALID_HANDLE, "RegNotifyChangeKeyValue(NULL)");
    CHECK(RegConnectRegistryW(NULL, NULL, NULL) == ERROR_INVALID_HANDLE, "RegConnectRegistryW(NULL)");
    HKEY outk = NULL;
    CHECK(RegOpenUserClassesRoot((HANDLE)(ULONG_PTR)0xFFF4u, 0, KEY_READ, &outk) == ERROR_INVALID_HANDLE, "RegOpenUserClassesRoot bad token");
    CHECK(RegQueryMultipleValuesW(NULL, NULL, 0, NULL, NULL) == ERROR_INVALID_HANDLE, "RegQueryMultipleValuesW(NULL)");

    /* Security / SD / ACL / Token / Safer / LSA */
    BYTE zero_buf[64];
    memset(zero_buf, 0, sizeof zero_buf);
    SetLastError(0);
    CHECK(!AddAccessAllowedAce((PACL)zero_buf, ACL_REVISION, GENERIC_READ, zero_buf) && GetLastError() == ERROR_INVALID_SID,
          "AddAccessAllowedAce bad SID -> ERROR_INVALID_SID");
    SetLastError(0);
    WORD ctrl = 0; DWORD rev = 0;
    CHECK(!GetSecurityDescriptorControl((PSECURITY_DESCRIPTOR)zero_buf, &ctrl, &rev) && GetLastError() == ERROR_UNKNOWN_REVISION,
          "GetSecurityDescriptorControl rev=0 -> ERROR_UNKNOWN_REVISION");
    SetLastError(0);
    CHECK(!SetSecurityDescriptorDacl((PSECURITY_DESCRIPTOR)zero_buf, TRUE, NULL, FALSE) && GetLastError() == ERROR_UNKNOWN_REVISION,
          "SetSecurityDescriptorDacl rev=0 -> ERROR_UNKNOWN_REVISION");
    SetLastError(0);
    CHECK(!InitializeAcl(NULL, 0, 0) && GetLastError() == ERROR_INSUFFICIENT_BUFFER, "InitializeAcl(0,0,0)");
    SetLastError(0);
    CHECK(!IsValidAcl(NULL) && GetLastError() == ERROR_INVALID_ACL, "IsValidAcl(NULL)");
    SetLastError(0);
    CHECK(!SetTokenInformation(NULL, 0, NULL, 0) && GetLastError() == ERROR_INVALID_PARAMETER, "SetTokenInformation(0)");
    DWORD retl = 0;
    SetLastError(0);
    CHECK(!GetTokenInformation(NULL, 0, NULL, 0, &retl) && GetLastError() == ERROR_INVALID_PARAMETER, "GetTokenInformation cls=0");
    HANDLE outt = NULL;
    SetLastError(0);
    CHECK(!DuplicateToken(NULL, 99, &outt) && GetLastError() == ERROR_BAD_IMPERSONATION_LEVEL, "DuplicateToken bad level");
    SetLastError(0);
    CHECK(!InitializeSid(NULL, NULL, 0) && GetLastError() == ERROR_INVALID_PARAMETER, "InitializeSid(NULL)");
    SetLastError(0);
    CHECK(!GetFileSecurityW(L"", OWNER_SECURITY_INFORMATION, NULL, 0, &retl) && GetLastError() == ERROR_INVALID_NAME, "GetFileSecurityW empty");

    typedef BOOL (WINAPI *ocaa_t)(LPCWSTR, LPVOID, BOOL);
    ocaa_t pOcaa = (ocaa_t)gpa("advapi32.dll", "ObjectCloseAuditAlarmW");
    if (pOcaa) {
        CHECK(pOcaa(NULL, NULL, FALSE) == TRUE, "ObjectCloseAuditAlarmW gen=FALSE -> TRUE");
        SetLastError(0);
        CHECK(pOcaa(L"Sub", NULL, TRUE) == FALSE && GetLastError() == ERROR_PRIVILEGE_NOT_HELD, "ObjectCloseAuditAlarmW gen=TRUE -> 1314");
    }

    typedef BOOL (WINAPI *safer_ct_t)(void *, HANDLE, HANDLE *, DWORD, void *);
    safer_ct_t pSct = (safer_ct_t)gpa("advapi32.dll", "SaferComputeTokenFromLevel");
    if (pSct) {
        SetLastError(0);
        CHECK(!pSct(NULL, NULL, NULL, 0, NULL) && GetLastError() == ERROR_INVALID_HANDLE, "SaferComputeTokenFromLevel(NULL)");
    }

    typedef LONG (WINAPI *lsa_qip_t)(HANDLE, int, void **);
    lsa_qip_t pLsaQip = (lsa_qip_t)gpa("advapi32.dll", "LsaQueryInformationPolicy");
    if (pLsaQip) {
        CHECK(pLsaQip(NULL, 0, NULL) == (LONG)0xC0000008u, "LsaQueryInformationPolicy(NULL) -> STATUS_INVALID_HANDLE");
    }

    /* Unmapped guest SID probing in CreateWellKnownSid & DisableAllPrivileges in AdjustTokenPrivileges */
    BYTE sid_out[64];
    DWORD sid_sz = sizeof sid_out;
    SetLastError(0);
    CHECK(!CreateWellKnownSid((WELL_KNOWN_SID_TYPE)0xFFF4, (PSID)(ULONG_PTR)0xFFF4, sid_out, &sid_sz) &&
          GetLastError() == ERROR_INVALID_PARAMETER, "CreateWellKnownSid unmapped domain -> 87 without crash");
    SetLastError(0);
    CHECK(!AdjustTokenPrivileges(NULL, TRUE, (PTOKEN_PRIVILEGES)(ULONG_PTR)0x1, 0, NULL, NULL) &&
          GetLastError() != ERROR_NOACCESS, "AdjustTokenPrivileges DisableAll=TRUE ignores NewState");

    /* AddMandatoryAce: non-NULL unmapped ACL + unmapped SID -> ERROR_INVALID_SID (1337) */
    typedef BOOL (WINAPI *add_mand_t)(PACL, DWORD, DWORD, DWORD, PSID);
    add_mand_t pAddMand = (add_mand_t)gpa("advapi32.dll", "AddMandatoryAce");
    if (pAddMand) {
        SetLastError(0);
        CHECK(!pAddMand((PACL)(ULONG_PTR)0x1, ACL_REVISION, 0, 0, (PSID)(ULONG_PTR)0x1) &&
              GetLastError() == ERROR_INVALID_SID, "AddMandatoryAce(0x1, ..., 0x1) -> 1337");
    }

    /* SetSecurityInfoExW with owner name (exercises internal host-stack SID into SetSecurityInfo on i386!) */
    typedef DWORD (WINAPI *ssie_w_t)(HANDLE, int, DWORD, LPCWSTR, void *, void *, LPCWSTR, LPCWSTR, void *);
    ssie_w_t pSsieW = (ssie_w_t)gpa("advapi32.dll", "SetSecurityInfoExW");
    if (pSsieW) {
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, L"Local\\tt_wave865_ssie_ev");
        CHECK(ev != NULL, "CreateEventW for SetSecurityInfoExW");
        if (ev) {
            CHECK(pSsieW(ev, 6 /* SE_KERNEL_OBJECT */, OWNER_SECURITY_INFORMATION, NULL, NULL, NULL,
                         L"CURRENT_USER", NULL, NULL) == ERROR_SUCCESS,
                  "SetSecurityInfoExW owner succeeds on both arches");
            CloseHandle(ev);
        }
    }
    typedef DWORD (WINAPI *snsie_w_t)(LPCWSTR, int, DWORD, LPCWSTR, void *, void *, LPCWSTR, LPCWSTR, void *);
    snsie_w_t pSnsieW = (snsie_w_t)gpa("advapi32.dll", "SetNamedSecurityInfoExW");
    if (pSnsieW) {
        CHECK(pSnsieW(L"Wave865TestSvc", 2 /* SE_SERVICE */, OWNER_SECURITY_INFORMATION, NULL, NULL, NULL,
                      L"CURRENT_USER", NULL, NULL) == ERROR_SUCCESS,
              "SetNamedSecurityInfoExW owner succeeds on both arches");
    }
}

int main(void)
{
    test_odbc32();
    test_avifil32();
    test_mfplat();
    test_netapi32();
    test_advapi32();
    printf("wave_865: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) printf("WAVE_865 OK\n");
    return g_fail ? 1 : 0;
}
