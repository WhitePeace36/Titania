/* Wave 875 regression test: Win11 26100 Matrix OK->OK & crash-safety parity for
 * ole32, kernel32, and kernelbase, plus Part B native-test ground-truth fixes. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_fail = 0;

#define CHK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

static DWORD read_lsv(void)
{
#if defined(__x86_64__)
    DWORD v;
    __asm__ volatile ("movl %%gs:0x1250, %0" : "=r"(v));
    return v;
#elif defined(__i386__)
    DWORD v;
    __asm__ volatile ("movl %%fs:0xBF4, %0" : "=r"(v));
    return v;
#else
    return 0;
#endif
}

static void *alloc_unmapped(void)
{
    void *p = VirtualAlloc(NULL, 65536, MEM_RESERVE, PAGE_NOACCESS);
    return p ? p : (void *)(uintptr_t)0x12340000;
}

static void test_ole32(void *unmapped)
{
    HMODULE ole = LoadLibraryA("ole32.dll");
    CHK(ole != NULL, "LoadLibraryA(ole32) failed");
    if (!ole) return;

    typedef DWORD (WINAPI *fn_CoBuildVersion)(void);
    typedef HRESULT (WINAPI *fn_CoCopyProxy)(void *, void **);
    typedef HRESULT (WINAPI *fn_CoGetCallerTID)(DWORD *);
    typedef HRESULT (WINAPI *fn_CoGetCallState)(int, PULONG);
    typedef HRESULT (WINAPI *fn_CoRegisterActivationFilter)(void *);
    typedef HRESULT (WINAPI *fn_CoRegisterSurrogateEx)(const GUID *, void *);
    typedef HRESULT (WINAPI *fn_CoSetState)(void *);
    typedef BOOL (WINAPI *fn_DllDebugObjectRPCHook)(BOOL, void *);
    typedef HMODULE (WINAPI *fn_CoLoadLibrary)(LPCWSTR, BOOL);
    typedef HRESULT (WINAPI *fn_CoGetMarshalSizeMax)(ULONG *, const IID *, void *, DWORD, void *, DWORD);
    typedef HRESULT (WINAPI *fn_CoMarshalInterface)(void *, const IID *, void *, DWORD, void *, DWORD);
    typedef HRESULT (WINAPI *fn_CoGetStandardMarshal)(const IID *, void *, DWORD, void *, DWORD, void **);
    typedef HRESULT (WINAPI *fn_CoDisconnectObject)(void *, DWORD);
    typedef ULONG (WINAPI *fn_CoReleaseServerProcess)(void);
    typedef ULONG (WINAPI *fn_CoAddRefServerProcess)(void);
    typedef HRESULT (WINAPI *fn_CreateClassMoniker)(const CLSID *, void **);
    typedef HRESULT (WINAPI *fn_CreatePointerMoniker)(void *, void **);
    typedef HRESULT (WINAPI *fn_CreateDataCache)(void *, const CLSID *, const IID *, void **);
    typedef HRESULT (WINAPI *fn_FreePropVariantArray)(ULONG, void *);
    typedef HRESULT (WINAPI *fn_GetHGlobalFromILockBytes)(void *, HGLOBAL *);
    typedef ULONG (WINAPI *fn_UserSize)(ULONG *, ULONG, void *);

    fn_CoBuildVersion pBuild = (fn_CoBuildVersion)GetProcAddress(ole, "CoBuildVersion");
    CHK(pBuild && pBuild() == 0x00170338u, "CoBuildVersion=0x%lx", pBuild ? (unsigned long)pBuild() : 0ul);

    fn_CoCopyProxy pCopyProxy = (fn_CoCopyProxy)GetProcAddress(ole, "CoCopyProxy");
    CHK(pCopyProxy && pCopyProxy(NULL, NULL) == (HRESULT)0x80070057, "CoCopyProxy(NULL,NULL)");

    fn_CoGetCallerTID pCallerTid = (fn_CoGetCallerTID)GetProcAddress(ole, "CoGetCallerTID");
    CHK(pCallerTid && pCallerTid(NULL) == (HRESULT)0x80070057, "CoGetCallerTID(NULL)");

    fn_CoGetCallState pCallState = (fn_CoGetCallState)GetProcAddress(ole, "CoGetCallState");
    CHK(pCallState && pCallState(0, NULL) == (HRESULT)0x80070057, "CoGetCallState(0,NULL)");

    fn_CoRegisterActivationFilter pRegAct = (fn_CoRegisterActivationFilter)GetProcAddress(ole, "CoRegisterActivationFilter");
    CHK(pRegAct && pRegAct(NULL) == (HRESULT)0x80070057, "CoRegisterActivationFilter(NULL)");

    fn_CoRegisterSurrogateEx pRegSurr = (fn_CoRegisterSurrogateEx)GetProcAddress(ole, "CoRegisterSurrogateEx");
    if (pRegSurr) {
        /* Must not deadlock/poison mutex or crash on unmapped GUID/arg pointers. */
        HRESULT hr1 = pRegSurr((const GUID *)unmapped, NULL);
        HRESULT hr2 = pRegSurr(NULL, unmapped);
        CHK(FAILED(hr1) && FAILED(hr2), "CoRegisterSurrogateEx bad ptrs: 0x%lx 0x%lx", (unsigned long)hr1, (unsigned long)hr2);
    }

    fn_CoSetState pSetState = (fn_CoSetState)GetProcAddress(ole, "CoSetState");
    CHK(pSetState && pSetState(unmapped) == S_OK, "CoSetState(unmapped)");

    fn_DllDebugObjectRPCHook pDbgHook = (fn_DllDebugObjectRPCHook)GetProcAddress(ole, "DllDebugObjectRPCHook");
    CHK(pDbgHook && pDbgHook(FALSE, NULL) == TRUE, "DllDebugObjectRPCHook");

    fn_CoLoadLibrary pCoLoad = (fn_CoLoadLibrary)GetProcAddress(ole, "CoLoadLibrary");
    if (pCoLoad) {
        SetLastError(0);
        HMODULE h = pCoLoad(NULL, FALSE);
        CHK(h == NULL && GetLastError() == ERROR_INVALID_PARAMETER, "CoLoadLibrary(NULL) gle=%lu", (unsigned long)GetLastError());
    }

    fn_CoGetMarshalSizeMax pSizeMax = (fn_CoGetMarshalSizeMax)GetProcAddress(ole, "CoGetMarshalSizeMax");
    CHK(pSizeMax && pSizeMax(NULL, NULL, NULL, 0, NULL, 0) == (HRESULT)0x80070057, "CoGetMarshalSizeMax(NULL)");

    fn_CoMarshalInterface pMarshal = (fn_CoMarshalInterface)GetProcAddress(ole, "CoMarshalInterface");
    CHK(pMarshal && pMarshal(NULL, NULL, NULL, 0, NULL, 0) == (HRESULT)0x80070057, "CoMarshalInterface(NULL)");

    fn_CoGetStandardMarshal pStdMarshal = (fn_CoGetStandardMarshal)GetProcAddress(ole, "CoGetStandardMarshal");
    CHK(pStdMarshal && pStdMarshal(NULL, NULL, 0, NULL, 0, NULL) == (HRESULT)0x80070057, "CoGetStandardMarshal(NULL)");

    fn_CoDisconnectObject pDisc = (fn_CoDisconnectObject)GetProcAddress(ole, "CoDisconnectObject");
    CHK(pDisc && pDisc(NULL, 0) == (HRESULT)0x80070057, "CoDisconnectObject(NULL)");

    fn_CoReleaseServerProcess pRel = (fn_CoReleaseServerProcess)GetProcAddress(ole, "CoReleaseServerProcess");
    fn_CoAddRefServerProcess pAdd = (fn_CoAddRefServerProcess)GetProcAddress(ole, "CoAddRefServerProcess");
    if (pRel && pAdd) {
        /* no apartment yet: a release counts nothing, an addref does (Windows 11, wave_875:119/121) */
        ULONG r = pRel();
        CHK(r == 0u, "CoReleaseServerProcess without COM = 0x%lx", (unsigned long)r);
        ULONG a = pAdd();
        CHK(a == 1u, "CoAddRefServerProcess without COM = 0x%lx", (unsigned long)a);
    }

    fn_CreateClassMoniker pClsMon = (fn_CreateClassMoniker)GetProcAddress(ole, "CreateClassMoniker");
    CHK(pClsMon && pClsMon(NULL, NULL) == (HRESULT)0x80070057, "CreateClassMoniker(NULL,NULL)");

    fn_CreatePointerMoniker pPtrMon = (fn_CreatePointerMoniker)GetProcAddress(ole, "CreatePointerMoniker");
    CHK(pPtrMon && pPtrMon(NULL, NULL) == (HRESULT)0x80070057, "CreatePointerMoniker(NULL,NULL)");

    fn_CreateDataCache pCache = (fn_CreateDataCache)GetProcAddress(ole, "CreateDataCache");
    CHK(pCache && pCache(NULL, NULL, NULL, NULL) == (HRESULT)0x80070057, "CreateDataCache(NULL)");

    fn_FreePropVariantArray pFreePv = (fn_FreePropVariantArray)GetProcAddress(ole, "FreePropVariantArray");
    CHK(pFreePv && pFreePv(0, NULL) == S_OK && pFreePv(1, NULL) == (HRESULT)0x80070057, "FreePropVariantArray");

    fn_GetHGlobalFromILockBytes pGetHg = (fn_GetHGlobalFromILockBytes)GetProcAddress(ole, "GetHGlobalFromILockBytes");
    CHK(pGetHg && pGetHg(NULL, NULL) == (HRESULT)0x80070057, "GetHGlobalFromILockBytes(NULL)");

    fn_UserSize pCfSize = (fn_UserSize)GetProcAddress(ole, "CLIPFORMAT_UserSize");
    fn_UserSize pHgSize = (fn_UserSize)GetProcAddress(ole, "HGLOBAL_UserSize");
    CHK(pCfSize && pCfSize(NULL, 0, NULL) == 0u, "CLIPFORMAT_UserSize(NULL,0,NULL)");
    CHK(pHgSize && pHgSize(NULL, 0, NULL) == 0u, "HGLOBAL_UserSize(NULL,0,NULL)");

    /* R2: CoCreateInstanceFromApp CLSCTX_PS_DLL, invalid ctx, and count overflow */
    typedef struct { const GUID *pIID; void *pItf; HRESULT hr; } MQI_T;
    typedef HRESULT (WINAPI *fn_CoCreateFromApp)(const GUID *, void *, DWORD, void *, DWORD, MQI_T *);
    fn_CoCreateFromApp pCCFA = (fn_CoCreateFromApp)GetProcAddress(ole, "CoCreateInstanceFromApp");
    if (pCCFA) {
        static const GUID clsid_dummy = { 1, 2, 3, { 4, 5, 6, 7, 8, 9, 10, 11 } };
        static const GUID iid_unk = { 0, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
        MQI_T mqi = { &iid_unk, NULL, 0 };
        CHK(pCCFA(&clsid_dummy, NULL, 0x80000000u /* CLSCTX_PS_DLL */, NULL, 1, &mqi) == (HRESULT)0x800401F0,
            "CoCreateInstanceFromApp CLSCTX_PS_DLL");
        CHK(pCCFA(&clsid_dummy, NULL, 0x7F55AA55u, NULL, 1, &mqi) == (HRESULT)0x800401F0,   /* Windows 11, wave_875:154/156 */
            "CoCreateInstanceFromApp bad ctx");
        CHK(pCCFA(&clsid_dummy, NULL, 1, NULL, 0x40000001u, &mqi) == (HRESULT)0x800401F0,
            "CoCreateInstanceFromApp count overflow");
    }

    /* R2: CoSetState uninitialized & initialized with incomplete vtable (slot 1 == NULL) */
    if (pSetState) {
        typedef HRESULT (WINAPI *fn_CoInitEx)(void *, DWORD);
        typedef void (WINAPI *fn_CoUninit)(void);
        fn_CoInitEx pCoInit = (fn_CoInitEx)GetProcAddress(ole, "CoInitializeEx");
        fn_CoUninit pCoUninit = (fn_CoUninit)GetProcAddress(ole, "CoUninitialize");
        void *bad_vtbl[3] = { (void *)(uintptr_t)test_ole32, NULL, NULL };
        void *fake_obj = (void *)bad_vtbl;
        CHK(pSetState(&fake_obj) == S_OK, "CoSetState uninit");
        if (pCoInit && SUCCEEDED(pCoInit(NULL, 0))) {
            CHK(pSetState(&fake_obj) == S_OK, "CoSetState bad vtable init");
            if (pCoUninit) pCoUninit();
        }
    }
}

static void test_kernel32_kernelbase(void *unmapped)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    HMODULE kb = GetModuleHandleA("kernelbase.dll");
    CHK(k32 && kb, "kernel32/kernelbase missing");
    if (!k32 || !kb) return;

    /* CreateFileW/A/2 disposition precedence + LastStatusValue */
    SetLastError(0);
    HANDLE hf = CreateFileW(NULL, 0, 0, NULL, 0, 0, NULL);
    CHK(hf == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_PARAMETER && read_lsv() == 0xC000000Du,
        "CreateFileW bad disp: gle=%lu lsv=0x%lx", (unsigned long)GetLastError(), (unsigned long)read_lsv());

    SetLastError(0);
    hf = CreateFileW(NULL, 0, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHK(hf == INVALID_HANDLE_VALUE && GetLastError() == ERROR_PATH_NOT_FOUND,
        "CreateFileW NULL valid disp: gle=%lu", (unsigned long)GetLastError());

    typedef struct { DWORD dwSize, dwFileAttributes, dwFileFlags, dwSecurityQosFlags; void *lpSA; HANDLE hTpl; } CF2_EXT;
    typedef HANDLE (WINAPI *fn_CreateFile2)(LPCWSTR, DWORD, DWORD, DWORD, CF2_EXT *);
    fn_CreateFile2 pCF2 = (fn_CreateFile2)GetProcAddress(k32, "CreateFile2");
    if (pCF2) {
        CF2_EXT bad = { 0xDEADBEEFu, 0, 0, 0, NULL, NULL };
        SetLastError(0);
        hf = pCF2(NULL, 0, 0, OPEN_EXISTING, &bad);
        CHK(hf == INVALID_HANDLE_VALUE && GetLastError() == ERROR_PATH_NOT_FOUND,
            "CreateFile2 NULL + bad_cbsize: gle=%lu", (unsigned long)GetLastError());
    }

    /* CreateFileTransactedW: NULL tx -> 6700, non-NULL lpExtendedParameter -> 87 */
    typedef HANDLE (WINAPI *fn_CreateFileTxW)(LPCWSTR, DWORD, DWORD, void *, DWORD, DWORD, HANDLE, HANDLE, USHORT *, void *);
    fn_CreateFileTxW pCFTx = (fn_CreateFileTxW)GetProcAddress(k32, "CreateFileTransactedW");
    if (pCFTx) {
        SetLastError(0);
        hf = pCFTx(NULL, 0, 0, NULL, 0, 0, NULL, NULL, NULL, NULL);
        CHK(hf == INVALID_HANDLE_VALUE && GetLastError() == 6700u, "CreateFileTransactedW zero_all gle=%lu", (unsigned long)GetLastError());
        SetLastError(0);
        hf = pCFTx(NULL, 0, 0, NULL, 0, 0, NULL, NULL, NULL, (void *)(uintptr_t)1);
        CHK(hf == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_PARAMETER, "CreateFileTransactedW ext!=NULL gle=%lu", (unsigned long)GetLastError());
    }

    /* FindFirstStreamW: precedence + unmapped path safety */
    typedef HANDLE (WINAPI *fn_FindFirstStreamW)(LPCWSTR, int, void *, DWORD);
    fn_FindFirstStreamW pFFS = (fn_FindFirstStreamW)GetProcAddress(k32, "FindFirstStreamW");
    if (pFFS) {
        char sbuf[640];
        SetLastError(0);
        CHK(pFFS(NULL, 0, NULL, 0) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_PATH_NOT_FOUND, "FindFirstStreamW zero_all");
        SetLastError(0);
        CHK(pFFS(NULL, 1, NULL, 0) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_PARAMETER, "FindFirstStreamW bad level");
        SetLastError(0);
        CHK(pFFS((LPCWSTR)unmapped, 0, sbuf, 0) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_PARAMETER, "FindFirstStreamW unmapped");
    }

    /* GetCurrentDirectoryA & GetFileSizeEx unmapped_ptr safety */
    SetLastError(0);
    DWORD cwd_r = GetCurrentDirectoryA(260, (LPSTR)unmapped);
    CHK(cwd_r == 0 && GetLastError() == ERROR_NOACCESS, "GetCurrentDirectoryA unmapped r=%lu gle=%lu", (unsigned long)cwd_r, (unsigned long)GetLastError());

    SetLastError(0);
    BOOL gfs_r = GetFileSizeEx(INVALID_HANDLE_VALUE, (PLARGE_INTEGER)unmapped);
    CHK(!gfs_r && GetLastError() == ERROR_INVALID_HANDLE, "GetFileSizeEx bad handle gle=%lu", (unsigned long)GetLastError());

    /* CheckNameLegalDOS8Dot3W: oem_size==0 or too small -> 0x7a, huge oem_size -> 0x57 */
    typedef BOOL (WINAPI *fn_Check83W)(LPCWSTR, LPSTR, DWORD, PBOOL, PBOOL);
    fn_Check83W p83 = (fn_Check83W)GetProcAddress(k32, "CheckNameLegalDOS8Dot3W");
    if (p83) {
        char obuf[16];
        BOOL legal = TRUE;
        SetLastError(0);
        CHK(!p83(L"bad name.txt", obuf, 0, NULL, &legal) && GetLastError() == ERROR_INSUFFICIENT_BUFFER, "Check83 oem_size=0");
        SetLastError(0);
        CHK(!p83(L"bad name.txt", obuf, 1, NULL, &legal) && GetLastError() == ERROR_INSUFFICIENT_BUFFER, "Check83 illegal oem_size=1");   /* own-tests, x64 and x86 */
        SetLastError(0);
        CHK(!p83(L"a.txt", obuf, 0x10000u, NULL, &legal) && GetLastError() == ERROR_INVALID_PARAMETER, "Check83 oem_size>0x7fff");
    }

    /* EnumSystemLocalesW NULL proc before flags */
    SetLastError(0);
    CHK(!EnumSystemLocalesW(NULL, 0) && GetLastError() == ERROR_INVALID_PARAMETER, "EnumSystemLocalesW(NULL,0) gle=%lu", (unsigned long)GetLastError());

    /* Internal_EnumDateFormats flag validation */
    typedef BOOL (WINAPI *fn_IntEnumDate)(void *, const void *, DWORD, BOOL, BOOL, BOOL, LPARAM);
    fn_IntEnumDate pIED = (fn_IntEnumDate)GetProcAddress(kb, "Internal_EnumDateFormats");
    if (pIED) {
        SetLastError(0);
        CHK(!pIED(NULL, NULL, 0, TRUE, FALSE, FALSE, 0) && GetLastError() == ERROR_INVALID_PARAMETER, "Internal_EnumDateFormats zero_all");
        SetLastError(0);
        CHK(!pIED(NULL, NULL, 0x10u, TRUE, FALSE, FALSE, 0) && GetLastError() == ERROR_INVALID_FLAGS, "Internal_EnumDateFormats bad flags");
    }

    /* LoadPackagedLibrary empty name & OpenFileMappingFromApp unmapped name */
    typedef HMODULE (WINAPI *fn_LoadPkg)(LPCWSTR, DWORD);
    fn_LoadPkg pLPL = (fn_LoadPkg)GetProcAddress(kb, "LoadPackagedLibrary");
    if (pLPL) {
        SetLastError(0);
        CHK(pLPL(L"", 0) == NULL && GetLastError() == ERROR_INVALID_PARAMETER, "LoadPackagedLibrary empty");
    }
    typedef HANDLE (WINAPI *fn_OpenFmApp)(ULONG, BOOL, LPCWSTR);
    fn_OpenFmApp pOFMA = (fn_OpenFmApp)GetProcAddress(kb, "OpenFileMappingFromApp");
    if (pOFMA) {
        SetLastError(0);
        CHK(pOFMA(FILE_MAP_READ, FALSE, (LPCWSTR)unmapped) == NULL && GetLastError() == ERROR_INVALID_PARAMETER,
            "OpenFileMappingFromApp unmapped gle=%lu", (unsigned long)GetLastError());
    }

    /* SetProcessGroupAffinity handle vs NULL new_aff */
    typedef BOOL (WINAPI *fn_SetPGA)(HANDLE, const GROUP_AFFINITY *, PGROUP_AFFINITY);
    fn_SetPGA pSPGA = (fn_SetPGA)GetProcAddress(kb, "SetProcessGroupAffinity");
    if (pSPGA) {
        GROUP_AFFINITY ga;
        memset(&ga, 0, sizeof(ga));
        ga.Mask = 1;
        SetLastError(0);
        CHK(!pSPGA(NULL, NULL, NULL) && GetLastError() == ERROR_NOACCESS, "SetProcessGroupAffinity NULL new_aff");
        SetLastError(0);
        CHK(!pSPGA((HANDLE)(uintptr_t)0xDEADBEEF, &ga, NULL) && GetLastError() == ERROR_INVALID_HANDLE, "SetProcessGroupAffinity bad handle");
    }

    /* QueryVirtualMemoryInformation, QueryIoRingCapabilities, EndUpdateResourceW, CreateFiber(NULL), ContinueDebugEvent */
    typedef BOOL (WINAPI *fn_QVMI)(HANDLE, const void *, DWORD, void *, SIZE_T, SIZE_T *);
    fn_QVMI pQVMI = (fn_QVMI)GetProcAddress(kb, "QueryVirtualMemoryInformation");
    if (pQVMI) {
        SetLastError(0);
        CHK(!pQVMI(NULL, NULL, 99, NULL, 0, NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "QueryVirtualMemoryInformation bad class");
    }
    typedef HRESULT (WINAPI *fn_QIoRing)(void *);
    fn_QIoRing pQIR = (fn_QIoRing)GetProcAddress(kb, "QueryIoRingCapabilities");
    CHK(!pQIR || pQIR(NULL) == (HRESULT)0x80070057, "QueryIoRingCapabilities(NULL)");

    SetLastError(0);
    CHK(!EndUpdateResourceW(NULL, FALSE) && GetLastError() == ERROR_INVALID_PARAMETER, "EndUpdateResourceW(NULL)");

    void *fib = CreateFiber(0, NULL, NULL);
    CHK(fib != NULL, "CreateFiber(0,NULL,NULL) should succeed");
    if (fib) DeleteFiber(fib);

    SetLastError(0);
    CHK(!ContinueDebugEvent(0, 0, 0) && GetLastError() == ERROR_INVALID_PARAMETER, "ContinueDebugEvent(0,0,0)");

    /* AppPolicyGetClrCompat & GetPackageFullName bogus handle */
    typedef LONG (WINAPI *fn_AppPolicy)(HANDLE, DWORD *);
    fn_AppPolicy pAP = (fn_AppPolicy)GetProcAddress(k32, "AppPolicyGetClrCompat");
    if (pAP) {
        DWORD v = 0;
        CHK(pAP((HANDLE)(uintptr_t)0xDEADBEEF, &v) == (LONG)0xD0000008, "AppPolicyGetClrCompat bogus handle");
    }
    typedef LONG (WINAPI *fn_GetPkgFull)(HANDLE, UINT32 *, WCHAR *);
    fn_GetPkgFull pGPF = (fn_GetPkgFull)GetProcAddress(kb, "GetPackageFullName");
    if (pGPF) {
        UINT32 len = 16;
        WCHAR wbuf[16];
        CHK(pGPF((HANDLE)(uintptr_t)0xDEADBEEF, &len, wbuf) == (LONG)ERROR_INVALID_HANDLE, "GetPackageFullName bogus handle");
    }

    /* R2: CallbackMayRunLong bogus pool pointer */
    typedef BOOL (WINAPI *fn_CbLong)(void *);
    fn_CbLong pCML = (fn_CbLong)GetProcAddress(k32, "CallbackMayRunLong");
    if (pCML) {
        uintptr_t fake_inst[16];
        memset(fake_inst, 0, sizeof fake_inst);
        fake_inst[0] = (uintptr_t)0x12345678u;
        SetLastError(0);
        CHK(!pCML(fake_inst) && GetLastError() == ERROR_INVALID_PARAMETER, "CallbackMayRunLong bogus pool");
    }

    /* R2: LOCALE_USE_CP_ACP (0x40000000) accepted in Date/Time format & Internal_Enum* */
    {
        WCHAR dbuf[64];
        char abuf[64];
        CHK(GetDateFormatW(LOCALE_INVARIANT, 0x40000000u | DATE_SHORTDATE, NULL, NULL, dbuf, 64) > 0, "GetDateFormatW LOCALE_USE_CP_ACP");
        CHK(GetDateFormatA(LOCALE_INVARIANT, 0x40000000u | DATE_SHORTDATE, NULL, NULL, abuf, 64) > 0, "GetDateFormatA LOCALE_USE_CP_ACP");
        if (pIED) {
            SetLastError(0);
            CHK(!pIED(NULL, NULL, 0x40000001u, TRUE, FALSE, FALSE, 0) && GetLastError() == ERROR_INVALID_PARAMETER,
                "Internal_EnumDateFormats LOCALE_USE_CP_ACP");
        }
        typedef BOOL (WINAPI *fn_IntEnumTime)(void *, const void *, DWORD, BOOL, BOOL, LPARAM);
        fn_IntEnumTime pIET = (fn_IntEnumTime)GetProcAddress(kb, "Internal_EnumTimeFormats");
        if (pIET) {
            SetLastError(0);
            CHK(!pIET(NULL, NULL, 0x40000002u, TRUE, FALSE, 0) && GetLastError() == ERROR_INVALID_PARAMETER,
                "Internal_EnumTimeFormats LOCALE_USE_CP_ACP");
        }
    }

    /* R2: FindFirstVolumeMountPointW(NULL) -> ERROR_INVALID_PARAMETER; A(NULL) -> ERROR_INVALID_NAME */
    {
        WCHAR vbuf[64];
        char vabuf[64];
        SetLastError(0);
        CHK(FindFirstVolumeMountPointW(NULL, vbuf, 64) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_PARAMETER,
            "FindFirstVolumeMountPointW(NULL) gle=%lu", (unsigned long)GetLastError());
        SetLastError(0);
        CHK(FindFirstVolumeMountPointA(NULL, vabuf, 64) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_NAME,
            "FindFirstVolumeMountPointA(NULL) gle=%lu", (unsigned long)GetLastError());
    }

    /* R2: CompareStringW & CompareStringEx accept any negative length (< -1) as NUL-terminated */
    CHK(CompareStringW(LOCALE_INVARIANT, 0, L"abc", -2, L"abc", -5) == CSTR_EQUAL, "CompareStringW neg lengths");
    {
        typedef int (WINAPI *fn_CmpStrEx)(LPCWSTR, DWORD, LPCWSTR, int, LPCWSTR, int, void *, void *, LPARAM);
        fn_CmpStrEx pCSEx = (fn_CmpStrEx)GetProcAddress(k32, "CompareStringEx");
        CHK(!pCSEx || pCSEx(L"", 0, L"abc", -3, L"abc", -7, NULL, NULL, 0) == CSTR_EQUAL, "CompareStringEx neg lengths");
    }

    /* R2: EnumResourceTypesExW with NULL callback on a resource-bearing module -> ERROR_NOACCESS (Win11 26100) */
    {
        typedef BOOL (WINAPI *fn_ERTExW)(HMODULE, void *, LONG_PTR, DWORD, WORD);
        fn_ERTExW pERT = (fn_ERTExW)GetProcAddress(kb, "EnumResourceTypesExW");
        HMODULE sh = LoadLibraryA("shell32.dll");
        if (pERT && sh) {
            SetLastError(0);
            BOOL ok = pERT(sh, NULL, 0, 1u, 0);
            DWORD gle = GetLastError();
            CHK(!ok && gle == ERROR_NOACCESS,
                "EnumResourceTypesExW(shell32,NULL) gle=%lu", (unsigned long)gle);
        }
    }

    /* R2: SetHandleContext consistent with GetHandleContext (ERROR_CALL_NOT_IMPLEMENTED) */
    {
        typedef BOOL (WINAPI *fn_SetHC)(HANDLE, DWORD);
        fn_SetHC pSHC = (fn_SetHC)GetProcAddress(k32, "SetHandleContext");
        if (pSHC) {
            SetLastError(0);
            CHK(!pSHC(GetCurrentProcess(), 1) && GetLastError() == ERROR_CALL_NOT_IMPLEMENTED, "SetHandleContext");
        }
    }
}

static void test_part_b(void)
{
    HMODULE wts = LoadLibraryA("wtsapi32.dll");
    if (wts) {
        typedef BOOL (WINAPI *fn_WtsClose)(HANDLE);
        fn_WtsClose pClose = (fn_WtsClose)GetProcAddress(wts, "WTSVirtualChannelClose");
        SetLastError(0);
        CHK(pClose && !pClose(NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "WTSVirtualChannelClose(NULL)");
    }

    HMODULE adv = LoadLibraryA("advapi32.dll");
    if (adv) {
        typedef BOOL (WINAPI *fn_BackupEvtA)(HANDLE, LPCSTR);
        fn_BackupEvtA pBak = (fn_BackupEvtA)GetProcAddress(adv, "BackupEventLogA");
        SetLastError(0);
        CHK(pBak && !pBak(NULL, "x") && GetLastError() == ERROR_INVALID_HANDLE, "BackupEventLogA(NULL)");
    }

    HMODULE cfg = LoadLibraryA("cfgmgr32.dll");
    if (cfg) {
        typedef DWORD (WINAPI *fn_CmReg)(void *, void *, void *, void *);
        fn_CmReg pCm = (fn_CmReg)GetProcAddress(cfg, "CM_Register_Notification");
        HANDLE nh = NULL;
        CHK(pCm && pCm(NULL, NULL, NULL, &nh) == 0x1Fu /* CR_INVALID_DATA */, "CM_Register_Notification(NULL)");
    }
}

int main(void)
{
    void *unmapped = alloc_unmapped();
    test_ole32(unmapped);
    test_kernel32_kernelbase(unmapped);
    test_part_b();
    if (g_fail) {
        printf("WAVE_875 FAIL (%d)\n", g_fail);
        return 1;
    }
    printf("WAVE_875 OK\n");
    return 0;
}
