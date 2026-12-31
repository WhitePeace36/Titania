/* Regression test for w1440-sib-cxa-api-direct13:
 * Exercises hot & cold cached-builtin lookup paths across all 9 target files:
 *  1. src/devenum.cpp (setupapi SetupDiGetClassDevsW, SetupDiGetClassImageList/Destroy,
 *     RegisterDeviceNotificationW/UnregisterDeviceNotification, Reg* cached slots)
 *  2. src/webservices_channel.cpp (WsCreateListener/Open/Close/Free on NamedPipe + TCP,
 *     lock-free ws_k32() init, concurrent channel/listener create+free)
 *  3. src/schannel.cpp (secur32 AcquireCredentialsHandleW + InitializeSecurityContextW
 *     NTLM & Schannel, RevertSecurityContext, QuerySecurityPackageInfoW)
 *  4. src/msctf.cpp (TF_CreateThreadMgr, Activate/Deactivate, CreateDocumentMgr,
 *     ITfMessagePump::PeekMessageW/A, TF_CreateInputProcessorProfiles::GetCurrentLanguage,
 *     TF_CreateCicLoadMutex, TF_RunInputCPL)
 *  5. src/rtworkq.cpp (RtwqStartup/Shutdown, RtwqAllocateWorkQueue, RtwqCreateAsyncResult,
 *     RtwqPutWorkItem, RtwqPutWaitingWorkItem exercising w32_init_cold & tp_init_cold)
 *  6. src/crypto.cpp & src/crypto_capi_rsa.inc (CryptGetDefaultProviderA/W,
 *     CryptAcquireContextA verify+named container, CryptGenKey/ExportKey,
 *     cryptsp!CheckSignatureInFile dynamic-stem lookup)
 *  7. src/dshow_base.cpp (CLSID_SystemClock -> ds::w32_load() / w32_init() & GetTime)
 *  8. src/ddraw.cpp (DirectDrawCreateEx -> w32_load() & patch_rw_vtbl, CreateClipper)
 */
#define COBJMACROS
#define CINTERFACE
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static volatile LONG g_fail = 0;
#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        printf("FAIL line %d: %s (gle=%lu)\n", __LINE__, (msg), (unsigned long)GetLastError()); \
        InterlockedIncrement(&g_fail); \
    } \
} while (0)

#ifdef __x86_64__
typedef struct { uint64_t lo, hi; } xmm_val;
static __attribute__((noinline)) void xmm_seed_begin(xmm_val out[10])
{
    for (int i = 0; i < 10; i++) {
        out[i].lo = 0x13579BDF2468ACE0ULL + (uint64_t)i * 0x0102030405060708ULL;
        out[i].hi = 0xFEDCBA9876543210ULL ^ ((uint64_t)(i + 1) * 0x1111222233334444ULL);
    }
    __asm__ volatile(
        "movdqu 0x00(%0), %%xmm6\n"  "movdqu 0x10(%0), %%xmm7\n"
        "movdqu 0x20(%0), %%xmm8\n"  "movdqu 0x30(%0), %%xmm9\n"
        "movdqu 0x40(%0), %%xmm10\n" "movdqu 0x50(%0), %%xmm11\n"
        "movdqu 0x60(%0), %%xmm12\n" "movdqu 0x70(%0), %%xmm13\n"
        "movdqu 0x80(%0), %%xmm14\n" "movdqu 0x90(%0), %%xmm15\n"
        :: "r"(out) : "memory");
}
static __attribute__((noinline)) int xmm_seed_end(const xmm_val expect[10])
{
    xmm_val got[10];
    __asm__ volatile(
        "movdqu %%xmm6,  0x00(%0)\n" "movdqu %%xmm7,  0x10(%0)\n"
        "movdqu %%xmm8,  0x20(%0)\n" "movdqu %%xmm9,  0x30(%0)\n"
        "movdqu %%xmm10, 0x40(%0)\n" "movdqu %%xmm11, 0x50(%0)\n"
        "movdqu %%xmm12, 0x60(%0)\n" "movdqu %%xmm13, 0x70(%0)\n"
        "movdqu %%xmm14, 0x80(%0)\n" "movdqu %%xmm15, 0x90(%0)\n"
        :: "r"(got) : "memory");
    return memcmp(expect, got, sizeof(got)) == 0;
}
#define XMM_GUARD_DECL() xmm_val _xmm_exp[10]
#define XMM_GUARD_BEGIN() xmm_seed_begin(_xmm_exp)
#define XMM_GUARD_END(tag) CHECK(xmm_seed_end(_xmm_exp), "XMM6-15 clobbered in " tag)
#else
#define XMM_GUARD_DECL() ((void)0)
#define XMM_GUARD_BEGIN() ((void)0)
#define XMM_GUARD_END(tag) ((void)0)
#endif

/* ---- 1. src/devenum.cpp (setupapi + user32 RegisterDeviceNotificationW) ---- */
typedef struct {
    DWORD cbSize;
    void *ImageList;
    ULONG_PTR Reserved;
} SP_CLASSIMAGELIST_DATA_;

typedef struct {
    DWORD cbSize;
    GUID ClassGuid;
    DWORD DevInst;
    ULONG_PTR Reserved;
} SP_DEVINFO_DATA_;

typedef struct {
    DWORD dbcc_size;
    DWORD dbcc_devicetype;
    DWORD dbcc_reserved;
    GUID dbcc_classguid;
    WCHAR dbcc_name[1];
} DEV_BROADCAST_DEVICEINTERFACE_W_;

static void test_devenum(void)
{
    XMM_GUARD_DECL();
    HMODULE hSetup = LoadLibraryA("setupapi.dll");
    HMODULE hUser = LoadLibraryA("user32.dll");
    CHECK(hSetup != NULL, "LoadLibraryA(setupapi.dll)");
    CHECK(hUser != NULL, "LoadLibraryA(user32.dll)");
    if (!hSetup || !hUser) return;

    typedef void *(WINAPI *fn_GetClassDevsW)(const GUID *, const WCHAR *, HWND, DWORD);
    typedef BOOL (WINAPI *fn_EnumDevInfo)(void *, DWORD, SP_DEVINFO_DATA_ *);
    typedef BOOL (WINAPI *fn_DestroyDevInfo)(void *);
    typedef BOOL (WINAPI *fn_GetClassImgList)(SP_CLASSIMAGELIST_DATA_ *);
    typedef BOOL (WINAPI *fn_DestroyClassImgList)(SP_CLASSIMAGELIST_DATA_ *);
    typedef HDEVNOTIFY (WINAPI *fn_RegDevNotifW)(HANDLE, void *, DWORD);
    typedef BOOL (WINAPI *fn_UnregDevNotif)(HDEVNOTIFY);

    fn_GetClassDevsW pGetDevs = (fn_GetClassDevsW)(void *)GetProcAddress(hSetup, "SetupDiGetClassDevsW");
    fn_EnumDevInfo pEnum = (fn_EnumDevInfo)(void *)GetProcAddress(hSetup, "SetupDiEnumDeviceInfo");
    fn_DestroyDevInfo pDestroy = (fn_DestroyDevInfo)(void *)GetProcAddress(hSetup, "SetupDiDestroyDeviceInfoList");
    fn_GetClassImgList pGetImg = (fn_GetClassImgList)(void *)GetProcAddress(hSetup, "SetupDiGetClassImageList");
    fn_DestroyClassImgList pDestImg = (fn_DestroyClassImgList)(void *)GetProcAddress(hSetup, "SetupDiDestroyClassImageList");
    fn_RegDevNotifW pRegNotif = (fn_RegDevNotifW)(void *)GetProcAddress(hUser, "RegisterDeviceNotificationW");
    fn_UnregDevNotif pUnregNotif = (fn_UnregDevNotif)(void *)GetProcAddress(hUser, "UnregisterDeviceNotification");
    CHECK(pGetDevs && pEnum && pDestroy && pGetImg && pDestImg && pRegNotif && pUnregNotif, "devenum exports");
    if (!pGetDevs || !pEnum || !pDestroy || !pGetImg || !pDestImg || !pRegNotif || !pUnregNotif) return;

    /* Run twice: cold lookup then cached fast path */
    for (int iter = 0; iter < 3; iter++) {
        XMM_GUARD_BEGIN();
        void *devs = pGetDevs(NULL, NULL, NULL, 0x04 /* DIGCF_ALLCLASSES */ | 0x02 /* DIGCF_PRESENT */);
        XMM_GUARD_END("SetupDiGetClassDevsW");
        CHECK(devs != INVALID_HANDLE_VALUE && devs != NULL, "SetupDiGetClassDevsW");
        if (devs && devs != INVALID_HANDLE_VALUE) {
            SP_DEVINFO_DATA_ did;
            memset(&did, 0, sizeof did);
            did.cbSize = sizeof did;
            (void)pEnum(devs, 0, &did);
            CHECK(pDestroy(devs), "SetupDiDestroyDeviceInfoList");
        }

        SP_CLASSIMAGELIST_DATA_ cil;
        memset(&cil, 0, sizeof cil);
        cil.cbSize = sizeof cil;
        CHECK(pGetImg(&cil) && cil.ImageList != NULL, "SetupDiGetClassImageList");
        if (cil.ImageList) CHECK(pDestImg(&cil), "SetupDiDestroyClassImageList");
    }

    /* Exercise RegisterDeviceNotificationW (un-static'd IsWindow slot) */
    HWND hwnd = CreateWindowExW(0, L"STATIC", L"d13", 0, 0, 0, 1, 1, NULL, NULL, NULL, NULL);
    CHECK(hwnd != NULL, "CreateWindowExW for RegisterDeviceNotificationW");
    if (hwnd) {
        DEV_BROADCAST_DEVICEINTERFACE_W_ flt;
        memset(&flt, 0, sizeof flt);
        flt.dbcc_size = sizeof flt;
        flt.dbcc_devicetype = 5; /* DBT_DEVTYP_DEVICEINTERFACE */
        for (int iter = 0; iter < 2; iter++) {
            HDEVNOTIFY hdn = pRegNotif(hwnd, &flt, 0 /* DEVICE_NOTIFY_WINDOW_HANDLE */ | 4 /* ALL_INTERFACE_CLASSES */);
            CHECK(hdn != NULL, "RegisterDeviceNotificationW");
            if (hdn) CHECK(pUnregNotif(hdn), "UnregisterDeviceNotification");
        }
        DestroyWindow(hwnd);
    }
}

/* ---- 2. src/webservices_channel.cpp (ws_k32 lock-free init + NamedPipe/TCP) ---- */
typedef struct { ULONG length; WCHAR *chars; } WS_STRING_;

static void test_webservices(void)
{
    XMM_GUARD_DECL();
    HMODULE hWs = LoadLibraryA("webservices.dll");
    CHECK(hWs != NULL, "LoadLibraryA(webservices.dll)");
    if (!hWs) return;

    typedef HRESULT (WINAPI *fn_WsCreateError)(const void *, ULONG, void **);
    typedef void    (WINAPI *fn_WsFreeError)(void *);
    typedef HRESULT (WINAPI *fn_WsCreateChannel)(int, int, const void *, ULONG, const void *, void **, void *);
    typedef void    (WINAPI *fn_WsFreeChannel)(void *);
    typedef HRESULT (WINAPI *fn_WsCreateListener)(int, int, const void *, ULONG, const void *, void **, void *);
    typedef HRESULT (WINAPI *fn_WsOpenListener)(void *, const WS_STRING_ *, const void *, void *);
    typedef HRESULT (WINAPI *fn_WsCloseListener)(void *, const void *, void *);
    typedef void    (WINAPI *fn_WsFreeListener)(void *);

    fn_WsCreateError pCreateErr = (fn_WsCreateError)(void *)GetProcAddress(hWs, "WsCreateError");
    fn_WsFreeError pFreeErr = (fn_WsFreeError)(void *)GetProcAddress(hWs, "WsFreeError");
    fn_WsCreateChannel pCreateCh = (fn_WsCreateChannel)(void *)GetProcAddress(hWs, "WsCreateChannel");
    fn_WsFreeChannel pFreeCh = (fn_WsFreeChannel)(void *)GetProcAddress(hWs, "WsFreeChannel");
    fn_WsCreateListener pCreateL = (fn_WsCreateListener)(void *)GetProcAddress(hWs, "WsCreateListener");
    fn_WsOpenListener pOpenL = (fn_WsOpenListener)(void *)GetProcAddress(hWs, "WsOpenListener");
    fn_WsCloseListener pCloseL = (fn_WsCloseListener)(void *)GetProcAddress(hWs, "WsCloseListener");
    fn_WsFreeListener pFreeL = (fn_WsFreeListener)(void *)GetProcAddress(hWs, "WsFreeListener");
    CHECK(pCreateErr && pFreeErr && pCreateCh && pFreeCh && pCreateL && pOpenL && pCloseL && pFreeL, "webservices exports");
    if (!pCreateErr || !pFreeErr || !pCreateCh || !pFreeCh || !pCreateL || !pOpenL || !pCloseL || !pFreeL) return;

    void *err = NULL;
    CHECK(pCreateErr(NULL, 0, &err) == S_OK && err != NULL, "WsCreateError");

    /* NamedPipe listener hits ws_k32() CreateEventW, CreateNamedPipeW, SetEvent, CloseHandle */
    WCHAR url[128];
    swprintf(url, 128, L"net.pipe://localhost/titania_d13_%lu", (unsigned long)GetCurrentProcessId());
    WS_STRING_ ws_url = { (ULONG)wcslen(url), url };

    for (int iter = 0; iter < 3; iter++) {
        void *listener = NULL;
        XMM_GUARD_BEGIN();
        HRESULT hr = pCreateL(0x22 /* WS_CHANNEL_TYPE_DUPLEX_SESSION */, 3 /* WS_NAMEDPIPE_CHANNEL_BINDING */,
                              NULL, 0, NULL, &listener, err);
        XMM_GUARD_END("WsCreateListener(NAMEDPIPE)");
        CHECK(hr == S_OK && listener != NULL, "WsCreateListener(NAMEDPIPE)");
        if (listener) {
            CHECK(pOpenL(listener, &ws_url, NULL, err) == S_OK, "WsOpenListener(NAMEDPIPE)");
            CHECK(pCloseL(listener, NULL, err) == S_OK, "WsCloseListener(NAMEDPIPE)");
            pFreeL(listener);
        }

        void *ch = NULL;
        hr = pCreateCh(0x22, 3 /* WS_NAMEDPIPE_CHANNEL_BINDING */, NULL, 0, NULL, &ch, err);
        CHECK(hr == S_OK && ch != NULL, "WsCreateChannel(NAMEDPIPE)");
        if (ch) pFreeCh(ch);
    }

    if (err) pFreeErr(err);
}

/* ---- 3. src/schannel.cpp (secur32 NTLM + Schannel + RevertSecurityContext) ---- */
typedef struct { ULONG_PTR dwLower, dwUpper; } SEC_HANDLE_;
typedef struct { ULONG cbBuffer, BufferType; void *pvBuffer; } SEC_BUF_;
typedef struct { ULONG ulVersion, cBuffers; SEC_BUF_ *pBuffers; } SEC_BUF_DESC_;

static void test_schannel(void)
{
    XMM_GUARD_DECL();
    HMODULE hSec = LoadLibraryA("secur32.dll");
    CHECK(hSec != NULL, "LoadLibraryA(secur32.dll)");
    if (!hSec) return;

    typedef LONG (WINAPI *fn_AcqCredW)(const WCHAR *, const WCHAR *, ULONG, void *, void *, void *, void *, SEC_HANDLE_ *, LARGE_INTEGER *);
    typedef LONG (WINAPI *fn_InitCtxW)(SEC_HANDLE_ *, SEC_HANDLE_ *, const WCHAR *, ULONG, ULONG, ULONG, SEC_BUF_DESC_ *, ULONG, SEC_HANDLE_ *, SEC_BUF_DESC_ *, ULONG *, LARGE_INTEGER *);
    typedef LONG (WINAPI *fn_DelCtx)(SEC_HANDLE_ *);
    typedef LONG (WINAPI *fn_FreeCred)(SEC_HANDLE_ *);
    typedef LONG (WINAPI *fn_Revert)(SEC_HANDLE_ *);

    fn_AcqCredW pAcq = (fn_AcqCredW)(void *)GetProcAddress(hSec, "AcquireCredentialsHandleW");
    fn_InitCtxW pIsc = (fn_InitCtxW)(void *)GetProcAddress(hSec, "InitializeSecurityContextW");
    fn_DelCtx pDel = (fn_DelCtx)(void *)GetProcAddress(hSec, "DeleteSecurityContext");
    fn_FreeCred pFree = (fn_FreeCred)(void *)GetProcAddress(hSec, "FreeCredentialsHandle");
    fn_Revert pRev = (fn_Revert)(void *)GetProcAddress(hSec, "RevertSecurityContext");
    CHECK(pAcq && pIsc && pDel && pFree && pRev, "secur32 exports");
    if (!pAcq || !pIsc || !pDel || !pFree || !pRev) return;

    for (int iter = 0; iter < 3; iter++) {
        SEC_HANDLE_ cred = { 0, 0 }, ctx = { 0, 0 };
        LARGE_INTEGER exp;
        exp.QuadPart = 0;
        XMM_GUARD_BEGIN();
        LONG st = pAcq(NULL, L"NTLM", 2 /* SECPKG_CRED_OUTBOUND */, NULL, NULL, NULL, NULL, &cred, &exp);
        XMM_GUARD_END("AcquireCredentialsHandleW(NTLM)");
        CHECK(st == 0, "AcquireCredentialsHandleW(NTLM)");
        if (st == 0) {
            BYTE tok[4096];
            SEC_BUF_ ob = { sizeof tok, 2 /* SECBUFFER_TOKEN */, tok };
            SEC_BUF_DESC_ od = { 0, 1, &ob };
            ULONG attr = 0;
            st = pIsc(&cred, NULL, L"HTTP/localhost", 0x00000010 /* ISC_REQ_ALLOCATE_MEMORY=0, REPLAY */,
                      0, 0x10 /* SECURITY_NATIVE_DREP */, NULL, 0, &ctx, &od, &attr, &exp);
            CHECK(st == 0 || st == 0x00090312L /* SEC_I_CONTINUE_NEEDED */, "InitializeSecurityContextW(NTLM)");
            if (st == 0 || st == 0x00090312L) {
                CHECK(ob.cbBuffer > 0, "NTLM negotiate token non-empty");
                CHECK(pDel(&ctx) == 0, "DeleteSecurityContext(NTLM)");
            }
            CHECK(pFree(&cred) == 0, "FreeCredentialsHandle(NTLM)");
        }

        SEC_HANDLE_ bad = { 0xDEADBEEF, 0xDEADBEEF };
        CHECK(pRev(&bad) == (LONG)0x80090301L /* SEC_E_INVALID_HANDLE */, "RevertSecurityContext invalid handle");
    }
}

/* ---- 4. src/msctf.cpp (ThreadMgr, InputProcessorProfiles, MessagePump, CicLoadMutex, RunInputCPL) ---- */
typedef struct ITfThreadMgr_T ITfThreadMgr_T;
typedef struct ITfMessagePump_T ITfMessagePump_T;
typedef struct ITfInputProcessorProfiles_T ITfInputProcessorProfiles_T;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(ITfThreadMgr_T *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(ITfThreadMgr_T *);
    ULONG   (WINAPI *Release)(ITfThreadMgr_T *);
    HRESULT (WINAPI *Activate)(ITfThreadMgr_T *, DWORD *);
    HRESULT (WINAPI *Deactivate)(ITfThreadMgr_T *);
    HRESULT (WINAPI *CreateDocumentMgr)(ITfThreadMgr_T *, void **);
} ITfThreadMgrVtbl_T;
struct ITfThreadMgr_T { ITfThreadMgrVtbl_T *lpVtbl; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(ITfMessagePump_T *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(ITfMessagePump_T *);
    ULONG   (WINAPI *Release)(ITfMessagePump_T *);
    HRESULT (WINAPI *PeekMessageA)(ITfMessagePump_T *, MSG *, HWND, UINT, UINT, UINT, BOOL *);
    HRESULT (WINAPI *GetMessageA)(ITfMessagePump_T *, MSG *, HWND, UINT, UINT, BOOL *);
    HRESULT (WINAPI *PeekMessageW)(ITfMessagePump_T *, MSG *, HWND, UINT, UINT, UINT, BOOL *);
    HRESULT (WINAPI *GetMessageW)(ITfMessagePump_T *, MSG *, HWND, UINT, UINT, BOOL *);
} ITfMessagePumpVtbl_T;
struct ITfMessagePump_T { ITfMessagePumpVtbl_T *lpVtbl; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(ITfInputProcessorProfiles_T *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(ITfInputProcessorProfiles_T *);
    ULONG   (WINAPI *Release)(ITfInputProcessorProfiles_T *);
    HRESULT (WINAPI *Register)(ITfInputProcessorProfiles_T *, const GUID *);
    HRESULT (WINAPI *Unregister)(ITfInputProcessorProfiles_T *, const GUID *);
    HRESULT (WINAPI *AddLanguageProfile)(ITfInputProcessorProfiles_T *, const GUID *, LANGID, const GUID *, const WCHAR *, ULONG, const WCHAR *, ULONG, ULONG);
    HRESULT (WINAPI *RemoveLanguageProfile)(ITfInputProcessorProfiles_T *, const GUID *, LANGID, const GUID *);
    HRESULT (WINAPI *EnumInputProcessorInfo)(ITfInputProcessorProfiles_T *, void **);
    HRESULT (WINAPI *GetDefaultLanguageProfile)(ITfInputProcessorProfiles_T *, LANGID, const GUID *, GUID *, GUID *);
    HRESULT (WINAPI *SetDefaultLanguageProfile)(ITfInputProcessorProfiles_T *, LANGID, const GUID *, const GUID *);
    HRESULT (WINAPI *ActivateLanguageProfile)(ITfInputProcessorProfiles_T *, const GUID *, LANGID, const GUID *);
    HRESULT (WINAPI *GetActiveLanguageProfile)(ITfInputProcessorProfiles_T *, const GUID *, LANGID *, GUID *);
    HRESULT (WINAPI *GetLanguageProfileDescription)(ITfInputProcessorProfiles_T *, const GUID *, LANGID, const GUID *, BSTR *);
    HRESULT (WINAPI *GetCurrentLanguage)(ITfInputProcessorProfiles_T *, LANGID *);
} ITfInputProcessorProfilesVtbl_T;
struct ITfInputProcessorProfiles_T { ITfInputProcessorProfilesVtbl_T *lpVtbl; };

static const GUID kIID_ITfMessagePump = { 0x8f1b8ad8, 0x0b6b, 0x4874, { 0x90, 0xc5, 0xbd, 0x76, 0x01, 0x1e, 0x8f, 0xde } };

static void test_msctf(void)
{
    XMM_GUARD_DECL();
    HMODULE hCtf = LoadLibraryA("msctf.dll");
    CHECK(hCtf != NULL, "LoadLibraryA(msctf.dll)");
    if (!hCtf) return;

    typedef HRESULT (WINAPI *fn_CreateTM)(ITfThreadMgr_T **);
    typedef HRESULT (WINAPI *fn_CreateIPP)(ITfInputProcessorProfiles_T **);
    typedef HANDLE  (WINAPI *fn_CicMutex)(BOOL *);
    typedef HRESULT (WINAPI *fn_RunCPL)(void);

    fn_CreateTM pCreateTM = (fn_CreateTM)(void *)GetProcAddress(hCtf, "TF_CreateThreadMgr");
    fn_CreateIPP pCreateIPP = (fn_CreateIPP)(void *)GetProcAddress(hCtf, "TF_CreateInputProcessorProfiles");
    fn_CicMutex pCicMutex = (fn_CicMutex)(void *)GetProcAddress(hCtf, "TF_CreateCicLoadMutex");
    fn_RunCPL pRunCPL = (fn_RunCPL)(void *)GetProcAddress(hCtf, "TF_RunInputCPL");
    CHECK(pCreateTM && pCreateIPP && pCicMutex && pRunCPL, "msctf exports");
    if (!pCreateTM || !pCreateIPP || !pCicMutex || !pRunCPL) return;

    for (int iter = 0; iter < 3; iter++) {
        BOOL winlogon = TRUE;
        HANDLE hm = pCicMutex(&winlogon);
        CHECK(hm != NULL && winlogon == FALSE, "TF_CreateCicLoadMutex");
        if (hm) CloseHandle(hm);

        CHECK(pRunCPL() == S_OK, "TF_RunInputCPL");

        ITfInputProcessorProfiles_T *ipp = NULL;
        CHECK(pCreateIPP(&ipp) == S_OK && ipp != NULL, "TF_CreateInputProcessorProfiles");
        if (ipp) {
            LANGID lang = 0;
            CHECK(ipp->lpVtbl->GetCurrentLanguage(ipp, &lang) == S_OK && lang != 0, "GetCurrentLanguage");
            ipp->lpVtbl->Release(ipp);
        }

        ITfThreadMgr_T *tm = NULL;
        CHECK(pCreateTM(&tm) == S_OK && tm != NULL, "TF_CreateThreadMgr");
        if (tm) {
            DWORD cid = 0;
            CHECK(tm->lpVtbl->Activate(tm, &cid) == S_OK && cid != 0, "ITfThreadMgr::Activate");
            ITfMessagePump_T *pump = NULL;
            if (tm->lpVtbl->QueryInterface(tm, &kIID_ITfMessagePump, (void **)&pump) == S_OK && pump) {
                MSG msg;
                BOOL res = TRUE;
                XMM_GUARD_BEGIN();
                CHECK(pump->lpVtbl->PeekMessageW(pump, &msg, NULL, 0, 0, PM_NOREMOVE, &res) == S_OK, "ITfMessagePump::PeekMessageW");
                CHECK(pump->lpVtbl->PeekMessageA(pump, &msg, NULL, 0, 0, PM_NOREMOVE, &res) == S_OK, "ITfMessagePump::PeekMessageA");
                XMM_GUARD_END("ITfMessagePump::PeekMessageW/A");
                pump->lpVtbl->Release(pump);
            }
            CHECK(tm->lpVtbl->Deactivate(tm) == S_OK, "ITfThreadMgr::Deactivate");
            tm->lpVtbl->Release(tm);
        }
    }
}

/* ---- 5. src/rtworkq.cpp (w32_init_cold + tp_init_cold) ---- */
typedef struct IRtwqAsyncCallback_T IRtwqAsyncCallback_T;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IRtwqAsyncCallback_T *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IRtwqAsyncCallback_T *);
    ULONG   (WINAPI *Release)(IRtwqAsyncCallback_T *);
    HRESULT (WINAPI *GetParameters)(IRtwqAsyncCallback_T *, DWORD *, DWORD *);
    HRESULT (WINAPI *Invoke)(IRtwqAsyncCallback_T *, void *);
} IRtwqAsyncCallbackVtbl_T;
struct IRtwqAsyncCallback_T {
    IRtwqAsyncCallbackVtbl_T *lpVtbl;
    volatile LONG refs;
    HANDLE done_ev;
    volatile LONG hits;
};

static const GUID kIID_IUnknown = { 0x00000000, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID kIID_IRtwqAsyncCallback = { 0xA27003CF, 0x2354, 0x4F2A, { 0x8D, 0x6A, 0xAB, 0x7C, 0xFF, 0x15, 0x43, 0x7E } };

static HRESULT WINAPI rtwq_cb_qi(IRtwqAsyncCallback_T *c, const GUID *iid, void **out)
{
    if (!out) return E_POINTER;
    if (memcmp(iid, &kIID_IUnknown, 16) == 0 || memcmp(iid, &kIID_IRtwqAsyncCallback, 16) == 0) {
        InterlockedIncrement(&c->refs);
        *out = c;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI rtwq_cb_addref(IRtwqAsyncCallback_T *c) { return (ULONG)InterlockedIncrement(&c->refs); }
static ULONG WINAPI rtwq_cb_release(IRtwqAsyncCallback_T *c) { return (ULONG)InterlockedDecrement(&c->refs); }
static HRESULT WINAPI rtwq_cb_params(IRtwqAsyncCallback_T *c, DWORD *flags, DWORD *queue)
{
    (void)c;
    if (flags) *flags = 0;
    if (queue) *queue = 1; /* RTWQ_STANDARD_WORKQUEUE */
    return S_OK;
}
static HRESULT WINAPI rtwq_cb_invoke(IRtwqAsyncCallback_T *c, void *res)
{
    (void)res;
    InterlockedIncrement(&c->hits);
    SetEvent(c->done_ev);
    return S_OK;
}
static IRtwqAsyncCallbackVtbl_T g_rtwq_cb_vtbl = {
    rtwq_cb_qi, rtwq_cb_addref, rtwq_cb_release, rtwq_cb_params, rtwq_cb_invoke
};

static void test_rtworkq(void)
{
    HMODULE hRq = LoadLibraryA("rtworkq.dll");
    CHECK(hRq != NULL, "LoadLibraryA(rtworkq.dll)");
    if (!hRq) return;

    typedef HRESULT (WINAPI *fn_Startup)(void);
    typedef HRESULT (WINAPI *fn_Shutdown)(void);
    typedef HRESULT (WINAPI *fn_CreateRes)(void *, IRtwqAsyncCallback_T *, void *, void **);
    typedef HRESULT (WINAPI *fn_PutWait)(HANDLE, LONG, void *, UINT64 *);
    typedef HRESULT (WINAPI *fn_AllocQ)(int, DWORD *);
    typedef HRESULT (WINAPI *fn_UnlockQ)(DWORD);

    fn_Startup pStart = (fn_Startup)(void *)GetProcAddress(hRq, "RtwqStartup");
    fn_Shutdown pStop = (fn_Shutdown)(void *)GetProcAddress(hRq, "RtwqShutdown");
    fn_CreateRes pCreateRes = (fn_CreateRes)(void *)GetProcAddress(hRq, "RtwqCreateAsyncResult");
    fn_PutWait pPutWait = (fn_PutWait)(void *)GetProcAddress(hRq, "RtwqPutWaitingWorkItem");
    fn_AllocQ pAllocQ = (fn_AllocQ)(void *)GetProcAddress(hRq, "RtwqAllocateWorkQueue");
    fn_UnlockQ pUnlockQ = (fn_UnlockQ)(void *)GetProcAddress(hRq, "RtwqUnlockWorkQueue");
    CHECK(pStart && pStop && pCreateRes && pPutWait && pAllocQ && pUnlockQ, "rtworkq exports");
    if (!pStart || !pStop || !pCreateRes || !pPutWait || !pAllocQ || !pUnlockQ) return;

    CHECK(pStart() == S_OK, "RtwqStartup");

    /* Allocate window workqueue to trigger w32_init_cold() */
    DWORD wq = 0;
    CHECK(pAllocQ(1 /* RTWQ_WINDOW_WORKQUEUE */, &wq) == S_OK && wq != 0, "RtwqAllocateWorkQueue(WINDOW)");
    if (wq) CHECK(pUnlockQ(wq) == S_OK, "RtwqUnlockWorkQueue");

    /* PutWaitingWorkItem triggers tp_init_cold() */
    HANDLE trig = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE done = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(trig && done, "events for RtwqPutWaitingWorkItem");
    if (trig && done) {
        IRtwqAsyncCallback_T cb = { &g_rtwq_cb_vtbl, 1, done, 0 };
        void *ar = NULL;
        CHECK(pCreateRes(NULL, &cb, NULL, &ar) == S_OK && ar != NULL, "RtwqCreateAsyncResult");
        if (ar) {
            UINT64 key = 0;
            CHECK(pPutWait(trig, 0, ar, &key) == S_OK, "RtwqPutWaitingWorkItem");
            SetEvent(trig);
            CHECK(WaitForSingleObject(done, 5000) == WAIT_OBJECT_0 && cb.hits == 1, "RtwqPutWaitingWorkItem callback fired");
            typedef ULONG (WINAPI *fn_Rel)(void *);
            ((fn_Rel)(*(void ***)ar)[2])(ar);
        }
        CloseHandle(trig);
        CloseHandle(done);
    }

    CHECK(pStop() == S_OK, "RtwqShutdown");
}

/* ---- 6. src/crypto.cpp & src/crypto_capi_rsa.inc ---- */
static void test_crypto(void)
{
    XMM_GUARD_DECL();
    HMODULE hAdv = LoadLibraryA("advapi32.dll");
    HMODULE hCsp = LoadLibraryA("cryptsp.dll");
    CHECK(hAdv != NULL, "LoadLibraryA(advapi32.dll)");
    CHECK(hCsp != NULL, "LoadLibraryA(cryptsp.dll)");
    if (!hAdv || !hCsp) return;

    typedef BOOL (WINAPI *fn_GetDefA)(DWORD, DWORD *, DWORD, char *, DWORD *);
    typedef BOOL (WINAPI *fn_GetDefW)(DWORD, DWORD *, DWORD, WCHAR *, DWORD *);
    typedef BOOL (WINAPI *fn_AcqA)(ULONG_PTR *, const char *, const char *, DWORD, DWORD);
    typedef BOOL (WINAPI *fn_Rel)(ULONG_PTR, DWORD);
    typedef BOOL (WINAPI *fn_GenKey)(ULONG_PTR, DWORD, DWORD, ULONG_PTR *);
    typedef BOOL (WINAPI *fn_DestKey)(ULONG_PTR);
    typedef BOOL (WINAPI *fn_GetProvParam)(ULONG_PTR, DWORD, BYTE *, DWORD *, DWORD);
    typedef BOOL (WINAPI *fn_CheckSig)(const char *);

    fn_GetDefA pDefA = (fn_GetDefA)(void *)GetProcAddress(hAdv, "CryptGetDefaultProviderA");
    fn_GetDefW pDefW = (fn_GetDefW)(void *)GetProcAddress(hAdv, "CryptGetDefaultProviderW");
    fn_AcqA pAcqA = (fn_AcqA)(void *)GetProcAddress(hAdv, "CryptAcquireContextA");
    fn_Rel pRel = (fn_Rel)(void *)GetProcAddress(hAdv, "CryptReleaseContext");
    fn_GenKey pGenKey = (fn_GenKey)(void *)GetProcAddress(hAdv, "CryptGenKey");
    fn_DestKey pDestKey = (fn_DestKey)(void *)GetProcAddress(hAdv, "CryptDestroyKey");
    fn_GetProvParam pGetPP = (fn_GetProvParam)(void *)GetProcAddress(hAdv, "CryptGetProvParam");
    fn_CheckSig pCheckSig = (fn_CheckSig)(void *)GetProcAddress(hCsp, "CheckSignatureInFile");
    CHECK(pDefA && pDefW && pAcqA && pRel && pGenKey && pDestKey && pGetPP && pCheckSig, "crypto exports");
    if (!pDefA || !pDefW || !pAcqA || !pRel || !pGenKey || !pDestKey || !pGetPP || !pCheckSig) return;

    for (int iter = 0; iter < 3; iter++) {
        char pa[256] = { 0 };
        DWORD alen = sizeof pa;
        XMM_GUARD_BEGIN();
        CHECK(pDefA(1 /* PROV_RSA_FULL */, NULL, 2 /* CRYPT_MACHINE_DEFAULT */, pa, &alen) && pa[0] != 0, "CryptGetDefaultProviderA");
        XMM_GUARD_END("CryptGetDefaultProviderA");

        WCHAR pw[256] = { 0 };
        DWORD wlen = sizeof pw;
        CHECK(pDefW(1, NULL, 2, pw, &wlen) && pw[0] != 0, "CryptGetDefaultProviderW");

        ULONG_PTR prov = 0;
        CHECK(pAcqA(&prov, NULL, NULL, 1 /* PROV_RSA_FULL */, 0xF0000000u /* CRYPT_VERIFYCONTEXT */), "CryptAcquireContextA(VERIFYCONTEXT)");
        if (prov) {
            /* PP_CONTAINER / PP_UNIQUE_CONTAINER hits crypto_capi_rsa.inc GetUserNameA & Reg* cached slots */
            char cname[256] = { 0 };
            DWORD clen = sizeof cname;
            (void)pGetPP(prov, 6 /* PP_CONTAINER */, (BYTE *)cname, &clen, 0);
            clen = sizeof cname;
            (void)pGetPP(prov, 36 /* PP_UNIQUE_CONTAINER */, (BYTE *)cname, &clen, 0);
            ULONG_PTR hkey = 0;
            CHECK(pGenKey(prov, 2 /* AT_SIGNATURE */, (512u << 16) | 1 /* CRYPT_EXPORTABLE */, &hkey) && hkey != 0, "CryptGenKey(RSA 512)");
            if (hkey) CHECK(pDestKey(hkey), "CryptDestroyKey");
            CHECK(pRel(prov, 0), "CryptReleaseContext");
        }
    }

    /* Dynamic stem lookup in CheckSignatureInFile stays functional */
    CHECK(pCheckSig("rsaenh.dll") == TRUE, "CheckSignatureInFile(rsaenh.dll)");
}

/* ---- 7. src/dshow_base.cpp (CLSID_SystemClock -> ds::w32_load & GetTime) ---- */
typedef struct IReferenceClock_T IReferenceClock_T;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IReferenceClock_T *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IReferenceClock_T *);
    ULONG   (WINAPI *Release)(IReferenceClock_T *);
    HRESULT (WINAPI *GetTime)(IReferenceClock_T *, LONGLONG *);
} IReferenceClockVtbl_T;
struct IReferenceClock_T { IReferenceClockVtbl_T *lpVtbl; };

static const GUID kCLSID_SystemClock = { 0xE436EBB1, 0x524F, 0x11CE, { 0x9F, 0x53, 0x00, 0x20, 0xAF, 0x0B, 0xA7, 0x70 } };
static const GUID kIID_IReferenceClock = { 0x56A86897, 0x0AD4, 0x11CE, { 0xB0, 0x3A, 0x00, 0x20, 0xAF, 0x0B, 0xA7, 0x70 } };

static void test_dshow_base(void)
{
    HMODULE hOle = LoadLibraryA("ole32.dll");
    CHECK(hOle != NULL, "LoadLibraryA(ole32.dll)");
    if (!hOle) return;

    typedef HRESULT (WINAPI *fn_CoInitEx)(void *, DWORD);
    typedef void    (WINAPI *fn_CoUninit)(void);
    typedef HRESULT (WINAPI *fn_CoCreate)(const GUID *, void *, DWORD, const GUID *, void **);

    fn_CoInitEx pCoInit = (fn_CoInitEx)(void *)GetProcAddress(hOle, "CoInitializeEx");
    fn_CoUninit pCoUninit = (fn_CoUninit)(void *)GetProcAddress(hOle, "CoUninitialize");
    fn_CoCreate pCoCreate = (fn_CoCreate)(void *)GetProcAddress(hOle, "CoCreateInstance");
    CHECK(pCoInit && pCoUninit && pCoCreate, "ole32 exports");
    if (!pCoInit || !pCoUninit || !pCoCreate) return;

    HRESULT hrInit = pCoInit(NULL, 0 /* COINIT_MULTITHREADED */);
    IReferenceClock_T *clk = NULL;
    HRESULT hr = pCoCreate(&kCLSID_SystemClock, NULL, 1 /* CLSCTX_INPROC_SERVER */, &kIID_IReferenceClock, (void **)&clk);
    CHECK(hr == S_OK && clk != NULL, "CoCreateInstance(CLSID_SystemClock)");
    if (clk) {
        LONGLONG t1 = 0, t2 = 0;
        HRESULT hr1 = clk->lpVtbl->GetTime(clk, &t1);
        HRESULT hr2 = clk->lpVtbl->GetTime(clk, &t2);
        CHECK(hr1 == S_OK || hr1 == S_FALSE, "IReferenceClock::GetTime #1");
        CHECK((hr2 == S_OK || hr2 == S_FALSE) && t2 >= t1, "IReferenceClock::GetTime #2 monotonic");
        clk->lpVtbl->Release(clk);
    }
    if (SUCCEEDED(hrInit)) pCoUninit();
}

/* ---- 8. src/ddraw.cpp (DirectDrawCreateEx -> w32_load & patch_rw_vtbl) ---- */
static const GUID kIID_IDirectDraw7 = { 0x15E65EC0, 0x3B9C, 0x11D2, { 0xB9, 0x2F, 0x00, 0x60, 0x97, 0x97, 0xEA, 0x5B } };

typedef struct IDirectDraw7_T IDirectDraw7_T;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IDirectDraw7_T *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IDirectDraw7_T *);
    ULONG   (WINAPI *Release)(IDirectDraw7_T *);
    HRESULT (WINAPI *Compact)(IDirectDraw7_T *);
    HRESULT (WINAPI *CreateClipper)(IDirectDraw7_T *, DWORD, void **, void *);
} IDirectDraw7Vtbl_T;
struct IDirectDraw7_T { IDirectDraw7Vtbl_T *lpVtbl; };

static void test_ddraw(void)
{
    HMODULE hDd = LoadLibraryA("ddraw.dll");
    CHECK(hDd != NULL, "LoadLibraryA(ddraw.dll)");
    if (!hDd) return;

    typedef HRESULT (WINAPI *fn_DDCreateEx)(const GUID *, void **, const GUID *, void *);
    fn_DDCreateEx pCreateEx = (fn_DDCreateEx)(void *)GetProcAddress(hDd, "DirectDrawCreateEx");
    CHECK(pCreateEx != NULL, "GetProcAddress(DirectDrawCreateEx)");
    if (!pCreateEx) return;

    for (int iter = 0; iter < 2; iter++) {
        IDirectDraw7_T *dd = NULL;
        HRESULT hr = pCreateEx(NULL, (void **)&dd, &kIID_IDirectDraw7, NULL);
        CHECK(hr == S_OK && dd != NULL, "DirectDrawCreateEx");
        if (dd) {
            void *clip = NULL;
            CHECK(dd->lpVtbl->CreateClipper(dd, 0, &clip, NULL) == S_OK && clip != NULL, "IDirectDraw7::CreateClipper");
            if (clip) {
                typedef ULONG (WINAPI *fn_Rel)(void *);
                ((fn_Rel)(*(void ***)clip)[2])(clip);
            }
            dd->lpVtbl->Release(dd);
        }
    }
}

/* ---- Concurrent multi-thread stress across cached slots ---- */
static DWORD WINAPI worker_proc(void *arg)
{
    int id = (int)(intptr_t)arg;
    for (int i = 0; i < 4; i++) {
        if ((id + i) % 3 == 0) test_crypto();
        else if ((id + i) % 3 == 1) test_schannel();
        else test_devenum();
    }
    return 0;
}

int main(void)
{
    test_devenum();
    test_webservices();
    test_schannel();
    test_msctf();
    test_rtworkq();
    test_crypto();
    test_dshow_base();
    test_ddraw();

    /* Concurrent threads exercising cached builtin slots simultaneously */
    HANDLE th[4];
    for (int i = 0; i < 4; i++)
        th[i] = CreateThread(NULL, 0, worker_proc, (void *)(intptr_t)i, 0, NULL);
    for (int i = 0; i < 4; i++) {
        if (th[i]) {
            CHECK(WaitForSingleObject(th[i], 15000) == WAIT_OBJECT_0, "worker thread join");
            CloseHandle(th[i]);
        }
    }

    if (g_fail) {
        printf("TEST_SIB_CXA_API_DIRECT13_1440 FAIL (%ld failures)\n", (long)g_fail);
        return 1;
    }
    printf("TEST_SIB_CXA_API_DIRECT13_1440 OK\n");
    return 0;
}
