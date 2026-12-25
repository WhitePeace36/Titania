/*
 * Regression tests for Wave 617: System / Network / Misc Wine conformance crashes
 * Covers:
 *   1. imm32   - INPUTCONTEXT 5 IMCC handles initialized with header dwSize & destroyed cleanly
 *   2. setupapi - unregistered custom device nodes retired on DeleteDeviceInfo / DestroyDeviceInfoList
 *   3. version - VerQueryValueA/W leaves *out untouched, zeroes *len, sets ERROR_RESOURCE_TYPE_NOT_FOUND
 *   4. pdh     - PdhGetCounterInfoA/W sizeof(info) fast path with explain=FALSE (no stack smash)
 *   5. wtsapi32 - WTSQuerySessionInformationW/A WTSSessionInfo (24) struct layout & fields
 *   6. shcore  - PEB->ProcessParameters->WindowTitle initialized for AppUserModelID
 *   7. propsys - PropVariantGetElementCount / PropVariantGetStringElem / Vector* on VT_ARRAY|VT_BSTR
 *   8. winhttp - WINHTTP_OPTION_SERVER_CBT (108) handle-type/state validation
 *   9. netprofm - Manager/CPC/CostManager/ConnectionPoint shared refcount & identity + Enum::Next NULL at EOF
 *  10. hlink   - IHlink::Navigate async binding wrapper (MK_S_ASYNCHRONOUS, E_UNEXPECTED, OnObjectAvailable, OnStopBinding)
 *  11. atl     - CLSID_WebBrowser + Shell.Explorer ProgID, AtlAxWin WM_CREATE/WM_ATLGETHOST/WM_ATLGETCONTROL, AtlAxAttachControl(NULL hwnd)
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winternl.h>
#include <imm.h>
#include <setupapi.h>
#include <devpkey.h>
#include <pdh.h>
#include <pdhmsg.h>
#include <wtsapi32.h>
#include <winhttp.h>
#include <ole2.h>
#include <objbase.h>
#include <propvarutil.h>
#include <ocidl.h>
#include <hlink.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL [%s:%d]: " fmt "\n", __func__, __LINE__, ##__VA_ARGS__); } \
} while (0)

/* ---- 1. imm32 ---- */
typedef struct {
    HWND hWnd;
    BOOL fOpen;
    POINT ptStatusWndPos;
    POINT ptSoftKbdPos;
    DWORD fdwConversion;
    DWORD fdwSentence;
    union { LOGFONTA A; LOGFONTW W; } lfFont;
    COMPOSITIONFORM cfCompForm;
    CANDIDATEFORM cfCandForm[4];
    HIMCC hCompStr;
    HIMCC hCandInfo;
    HIMCC hGuideLine;
    HIMCC hPrivate;
    DWORD dwNumMsgBuf;
    HIMCC hMsgBuf;
    DWORD fdwInit;
    DWORD dwReserve[3];
} MY_INPUTCONTEXT;

typedef MY_INPUTCONTEXT *(WINAPI *fn_ImmLockIMC)(HIMC);
typedef BOOL (WINAPI *fn_ImmUnlockIMC)(HIMC);
typedef HIMCC (WINAPI *fn_ImmReSizeIMCC)(HIMCC, DWORD);
typedef LPVOID (WINAPI *fn_ImmLockIMCC)(HIMCC);
typedef BOOL (WINAPI *fn_ImmUnlockIMCC)(HIMCC);

static void test_imm32_imcc(void)
{
    HMODULE himm = LoadLibraryA("imm32.dll");
    CHECK(himm != NULL, "LoadLibrary imm32");
    if (!himm) return;
    fn_ImmLockIMC pLockIMC = (fn_ImmLockIMC)(void *)GetProcAddress(himm, "ImmLockIMC");
    fn_ImmUnlockIMC pUnlockIMC = (fn_ImmUnlockIMC)(void *)GetProcAddress(himm, "ImmUnlockIMC");
    fn_ImmReSizeIMCC pReSizeIMCC = (fn_ImmReSizeIMCC)(void *)GetProcAddress(himm, "ImmReSizeIMCC");
    fn_ImmLockIMCC pLockIMCC = (fn_ImmLockIMCC)(void *)GetProcAddress(himm, "ImmLockIMCC");
    fn_ImmUnlockIMCC pUnlockIMCC = (fn_ImmUnlockIMCC)(void *)GetProcAddress(himm, "ImmUnlockIMCC");
    CHECK(pLockIMC && pUnlockIMC && pReSizeIMCC && pLockIMCC && pUnlockIMCC, "imm32 procs");
    if (!pLockIMC || !pUnlockIMC || !pReSizeIMCC || !pLockIMCC || !pUnlockIMCC) return;

    /* Win11: ImmLockIMC on a non-default HIMC requires a thread IME window (created with a window). */
    HWND tmp = CreateWindowExW(0, L"STATIC", L"", 0, 0, 0, 0, 0, NULL, NULL, NULL, NULL);
    HIMC himc = ImmCreateContext();
    CHECK(himc != NULL, "ImmCreateContext");
    MY_INPUTCONTEXT *ctx = pLockIMC(himc);
    CHECK(ctx != NULL, "ImmLockIMC");
    if (ctx) {
        CHECK(ctx->hCompStr != NULL && ctx->hCandInfo != NULL && ctx->hGuideLine != NULL &&
              ctx->hPrivate != NULL && ctx->hMsgBuf != NULL,
              "all 5 IMCC handles initialized");
        DWORD *comp = (DWORD *)pLockIMCC(ctx->hCompStr);
        CHECK(comp != NULL && comp[0] == 100, "hCompStr dwSize=%lu", comp ? comp[0] : 0);
        if (comp) CHECK(!pUnlockIMCC(ctx->hCompStr), "unlock hCompStr");

        DWORD *cand = (DWORD *)pLockIMCC(ctx->hCandInfo);
        CHECK(cand != NULL && cand[0] == 144, "hCandInfo dwSize=%lu", cand ? cand[0] : 0);
        if (cand) CHECK(!pUnlockIMCC(ctx->hCandInfo), "unlock hCandInfo");

        DWORD *gl = (DWORD *)pLockIMCC(ctx->hGuideLine);
        CHECK(gl != NULL && gl[0] == 28, "hGuideLine dwSize=%lu", gl ? gl[0] : 0);
        if (gl) CHECK(!pUnlockIMCC(ctx->hGuideLine), "unlock hGuideLine");

        ctx->hCandInfo = pReSizeIMCC(ctx->hCandInfo, 512);
        CHECK(ctx->hCandInfo != NULL, "ImmReSizeIMCC hCandInfo");
        cand = (DWORD *)pLockIMCC(ctx->hCandInfo);
        CHECK(cand != NULL, "ImmLockIMCC after resize");
        if (cand) {
            cand[1] = 1;
            CHECK(!pUnlockIMCC(ctx->hCandInfo), "ImmUnlockIMCC after resize");
        }
        CHECK(pUnlockIMC(himc), "ImmUnlockIMC");
    }
    CHECK(pReSizeIMCC(NULL, 64) == NULL, "ImmReSizeIMCC(NULL) fails");
    CHECK(pLockIMCC(NULL) == NULL, "ImmLockIMCC(NULL) fails");
    CHECK(ImmDestroyContext(himc), "ImmDestroyContext");
    if (tmp) DestroyWindow(tmp);
}

/* ---- 2. setupapi ---- */
typedef HDEVINFO (WINAPI *fn_SetupDiCreateDeviceInfoList)(const GUID *, HWND);
typedef BOOL (WINAPI *fn_SetupDiDestroyDeviceInfoList)(HDEVINFO);
typedef BOOL (WINAPI *fn_SetupDiCreateDeviceInfoW)(HDEVINFO, PCWSTR, const GUID *, PCWSTR, HWND, DWORD, PSP_DEVINFO_DATA);
typedef BOOL (WINAPI *fn_SetupDiDeleteDeviceInfo)(HDEVINFO, PSP_DEVINFO_DATA);
typedef BOOL (WINAPI *fn_SetupDiGetDevicePropertyKeys)(HDEVINFO, PSP_DEVINFO_DATA, DEVPROPKEY *, DWORD, PDWORD, DWORD);

static void test_setupapi_custom_devinfo(void)
{
    static const GUID cls = { 0x6a55b5a4, 0x3f65, 0x11db, { 0xb7,0x04,0x00,0x11,0x95,0x5c,0x2b,0xdc } };
    static const WCHAR id[] = L"Root\\LEGACY_BOGUS_617\\0000";
    HMODULE hs = LoadLibraryA("setupapi.dll");
    CHECK(hs != NULL, "LoadLibrary setupapi");
    if (!hs) return;
    fn_SetupDiCreateDeviceInfoList pCreateList = (fn_SetupDiCreateDeviceInfoList)(void *)GetProcAddress(hs, "SetupDiCreateDeviceInfoList");
    fn_SetupDiDestroyDeviceInfoList pDestroyList = (fn_SetupDiDestroyDeviceInfoList)(void *)GetProcAddress(hs, "SetupDiDestroyDeviceInfoList");
    fn_SetupDiCreateDeviceInfoW pCreateDev = (fn_SetupDiCreateDeviceInfoW)(void *)GetProcAddress(hs, "SetupDiCreateDeviceInfoW");
    fn_SetupDiDeleteDeviceInfo pDeleteDev = (fn_SetupDiDeleteDeviceInfo)(void *)GetProcAddress(hs, "SetupDiDeleteDeviceInfo");
    fn_SetupDiGetDevicePropertyKeys pGetKeys = (fn_SetupDiGetDevicePropertyKeys)(void *)GetProcAddress(hs, "SetupDiGetDevicePropertyKeys");
    CHECK(pCreateList && pDestroyList && pCreateDev && pDeleteDev && pGetKeys, "setupapi procs");
    if (!pCreateList || !pDestroyList || !pCreateDev || !pDeleteDev || !pGetKeys) return;

    HDEVINFO set1 = pCreateList(&cls, NULL);
    CHECK(set1 != INVALID_HANDLE_VALUE, "set1");
    SP_DEVINFO_DATA d1 = { sizeof(d1) };
    CHECK(pCreateDev(set1, id, &cls, NULL, NULL, 0, &d1), "create in set1");
    /* Duplicate in same set still fails with ERROR_DEVINST_ALREADY_EXISTS (0xe0000207) */
    SetLastError(0);
    CHECK(!pCreateDev(set1, id, &cls, NULL, NULL, 0, NULL) && GetLastError() == 0xe0000207u,
          "dup error=%#lx", GetLastError());
    CHECK(pDeleteDev(set1, &d1), "delete from set1");
    CHECK(pDestroyList(set1), "destroy set1");

    /* Recreate after DeleteDeviceInfo + DestroyDeviceInfoList */
    HDEVINFO set2 = pCreateList(&cls, NULL);
    SP_DEVINFO_DATA d2 = { sizeof(d2) };
    CHECK(pCreateDev(set2, id, &cls, NULL, NULL, 0, &d2), "recreate in set2");

    /* Destroy set2 WITHOUT DeleteDeviceInfo; unregistered node must still retire */
    CHECK(pDestroyList(set2), "destroy set2");

    HDEVINFO set3 = pCreateList(&cls, NULL);
    SP_DEVINFO_DATA d3 = { sizeof(d3) };
    CHECK(pCreateDev(set3, id, &cls, NULL, NULL, 0, &d3), "recreate in set3");

    DWORD req = 0xdeadbeef;
    SetLastError(0xdeadbeef);
    CHECK(!pGetKeys(set3, &d3, NULL, 10, NULL, 0) && GetLastError() == ERROR_INVALID_USER_BUFFER,
          "NULL buf nonzero count err=%#lx", GetLastError());
    SetLastError(0xdeadbeef);
    CHECK(!pGetKeys(set3, &d3, NULL, 0, &req, 1) && GetLastError() == ERROR_INVALID_FLAGS,
          "bad flags err=%#lx", GetLastError());
    SetLastError(0xdeadbeef);
    CHECK(!pGetKeys(set3, &d3, NULL, 0, &req, 0) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && req >= 2,
          "size query err=%#lx req=%lu", GetLastError(), req);
    DEVPROPKEY *keys = (DEVPROPKEY *)calloc(req, sizeof(DEVPROPKEY));
    DWORD got = 0xdeadbeef;
    SetLastError(0xdeadbeef);
    CHECK(keys && pGetKeys(set3, &d3, keys, req, &got, 0) && GetLastError() == ERROR_SUCCESS && got == req,
          "get keys err=%#lx got=%lu req=%lu", GetLastError(), got, req);
    free(keys);
    CHECK(pDestroyList(set3), "destroy set3");
}

/* ---- 3. version ---- */
static void test_version_query_semantics(void)
{
    DWORD vh = 0;
    DWORD vs = GetFileVersionInfoSizeW(L"kernel32.dll", &vh);
    CHECK(vs > 0, "GetFileVersionInfoSizeW kernel32");
    void *vb = malloc(vs);
    CHECK(vb && GetFileVersionInfoW(L"kernel32.dll", 0, vs, vb), "GetFileVersionInfoW kernel32");
    if (vb) {
        void *out = (void *)(uintptr_t)0xdeadbeef;
        UINT len = 99;
        SetLastError(0xdeadbeef);
        BOOL ok = VerQueryValueW(vb, L"\\StringFileInfo\\040904b0\\NoSuchValue617", &out, &len);
        CHECK(!ok && GetLastError() == ERROR_RESOURCE_TYPE_NOT_FOUND && out == (void *)(uintptr_t)0xdeadbeef && len == 0,
              "VerQueryValueW miss: ok=%d err=%lu out=%p len=%u", ok, GetLastError(), out, len);

        out = (void *)(uintptr_t)0xdeadbeef;
        len = 99;
        SetLastError(0xdeadbeef);
        ok = VerQueryValueA(vb, "\\StringFileInfo\\040904b0\\NoSuchValue617", &out, &len);
        CHECK(!ok && GetLastError() == ERROR_RESOURCE_TYPE_NOT_FOUND && out == (void *)(uintptr_t)0xdeadbeef && len == 0,
              "VerQueryValueA miss: ok=%d err=%lu out=%p len=%u", ok, GetLastError(), out, len);

        /* Truncated 2-byte block right before PAGE_NOACCESS */
        BYTE *pg = (BYTE *)VirtualAlloc(NULL, 0x2000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        DWORD oldp = 0;
        if (pg && VirtualProtect(pg + 0x1000, 0x1000, PAGE_NOACCESS, &oldp)) {
            BYTE *tb = pg + 0x1000 - 2;
            *(WORD *)tb = 2;
            out = (void *)(uintptr_t)0xdeadbeef;
            len = 99;
            SetLastError(0xdeadbeef);
            ok = VerQueryValueW(tb, L"\\StringFileInfo\\040904b0\\ProductName", &out, &len);
            CHECK(!ok && GetLastError() == ERROR_INVALID_DATA && out == (void *)(uintptr_t)0xdeadbeef && len == 0,
                  "VerQueryValueW 2-byte block: ok=%d err=%lu out=%p len=%u", ok, GetLastError(), out, len);
            VirtualFree(pg, 0, MEM_RELEASE);
        }
        free(vb);
    }
}

/* ---- 4. pdh ---- */
static void test_pdh_counter_info(void)
{
    PDH_HQUERY q = NULL;
    PDH_HCOUNTER c = NULL;
    CHECK(PdhOpenQueryA(NULL, 0, &q) == ERROR_SUCCESS, "PdhOpenQueryA");
    CHECK(PdhAddCounterA(q, "\\System\\System Up Time", 0, &c) == ERROR_SUCCESS, "PdhAddCounterA");
    CHECK(PdhGetCounterInfoA(c, FALSE, NULL, NULL) == (PDH_STATUS)PDH_INVALID_ARGUMENT, "NULL sz -> PDH_INVALID_ARGUMENT");

    DWORD sz = sizeof(PDH_COUNTER_INFO_A) - 1;
    CHECK(PdhGetCounterInfoA(c, FALSE, &sz, NULL) == (PDH_STATUS)PDH_MORE_DATA && sz > sizeof(PDH_COUNTER_INFO_A),
          "NULL buf size query sz=%lu", sz);

    struct {
        PDH_COUNTER_INFO_A info;
        BYTE canary[64];
    } boxA;
    memset(boxA.canary, 0xA5, sizeof(boxA.canary));
    sz = sizeof(boxA.info);
    PDH_STATUS st = PdhGetCounterInfoA(c, FALSE, &sz, &boxA.info);
    CHECK(st == ERROR_SUCCESS && sz == sizeof(boxA.info), "exact sizeof(info) A st=%#lx sz=%lu", st, sz);
    CHECK(PdhSetCounterScaleFactor(c, -5) == ERROR_SUCCESS, "PdhSetCounterScaleFactor(-5)");
    st = PdhGetCounterInfoA(c, FALSE, &sz, &boxA.info);
    CHECK(st == ERROR_SUCCESS && sz == sizeof(boxA.info) && boxA.info.lScale == -5,
          "second call A st=%#lx sz=%lu scale=%ld", st, sz, boxA.info.lScale);
    int intact = 1;
    for (int i = 0; i < 64; i++) if (boxA.canary[i] != 0xA5) intact = 0;
    CHECK(intact, "PdhGetCounterInfoA canary intact");

    /* explain=TRUE with only sizeof(info) must return PDH_MORE_DATA */
    sz = sizeof(boxA.info);
    CHECK(PdhGetCounterInfoA(c, TRUE, &sz, &boxA.info) == (PDH_STATUS)PDH_MORE_DATA && sz > sizeof(boxA.info),
          "explain=TRUE exact sizeof -> PDH_MORE_DATA");

    struct {
        PDH_COUNTER_INFO_W info;
        BYTE canary[64];
    } boxW;
    memset(boxW.canary, 0x5A, sizeof(boxW.canary));
    sz = sizeof(boxW.info);
    st = PdhGetCounterInfoW(c, FALSE, &sz, &boxW.info);
    CHECK(st == ERROR_SUCCESS && sz == sizeof(boxW.info) && boxW.info.lScale == -5,
          "exact sizeof(info) W st=%#lx sz=%lu scale=%ld", st, sz, boxW.info.lScale);
    intact = 1;
    for (int i = 0; i < 64; i++) if (boxW.canary[i] != 0x5A) intact = 0;
    CHECK(intact, "PdhGetCounterInfoW canary intact");

    CHECK(PdhCloseQuery(q) == ERROR_SUCCESS, "PdhCloseQuery");
}

/* ---- 5. wtsapi32 ---- */
typedef BOOL (WINAPI *fn_WTSQuerySessionInformationW)(HANDLE, DWORD, WTS_INFO_CLASS, LPWSTR *, DWORD *);
typedef BOOL (WINAPI *fn_WTSQuerySessionInformationA)(HANDLE, DWORD, WTS_INFO_CLASS, LPSTR *, DWORD *);
typedef void (WINAPI *fn_WTSFreeMemory)(PVOID);

static void test_wts_session_info(void)
{
    CHECK(sizeof(WTSINFOW) == 216, "sizeof(WTSINFOW)=%u", (unsigned)sizeof(WTSINFOW));
    CHECK(sizeof(WTSINFOA) == 144, "sizeof(WTSINFOA)=%u", (unsigned)sizeof(WTSINFOA));
    HMODULE hw = LoadLibraryA("wtsapi32.dll");
    CHECK(hw != NULL, "LoadLibrary wtsapi32");
    if (!hw) return;
    fn_WTSQuerySessionInformationW pQSIW = (fn_WTSQuerySessionInformationW)(void *)GetProcAddress(hw, "WTSQuerySessionInformationW");
    fn_WTSQuerySessionInformationA pQSIA = (fn_WTSQuerySessionInformationA)(void *)GetProcAddress(hw, "WTSQuerySessionInformationA");
    fn_WTSFreeMemory pFree = (fn_WTSFreeMemory)(void *)GetProcAddress(hw, "WTSFreeMemory");
    CHECK(pQSIW && pQSIA && pFree, "wtsapi32 procs");
    if (!pQSIW || !pQSIA || !pFree) return;

    DWORD sess_id = 0;
    ProcessIdToSessionId(GetCurrentProcessId(), &sess_id);

    FILETIME ft1, ft2;
    ULARGE_INTEGER u1, u2;
    GetSystemTimeAsFileTime(&ft1);
    WTSINFOW *infoW = NULL;
    DWORD cb = 0;
    BOOL ok = pQSIW(WTS_CURRENT_SERVER_HANDLE, WTS_CURRENT_SESSION, WTSSessionInfo, (LPWSTR *)&infoW, &cb);
    GetSystemTimeAsFileTime(&ft2);
    u1.LowPart = ft1.dwLowDateTime; u1.HighPart = ft1.dwHighDateTime;
    u2.LowPart = ft2.dwLowDateTime; u2.HighPart = ft2.dwHighDateTime;
    CHECK(ok && infoW != NULL && cb == sizeof(*infoW), "QSIW ok=%d cb=%lu err=%lu", ok, cb, GetLastError());
    if (infoW) {
        CHECK(infoW->State == WTSActive && infoW->SessionId == sess_id, "W state=%d sid=%lu", infoW->State, infoW->SessionId);
        CHECK(!wcscmp(infoW->WinStationName, L"Console"), "W WinStationName");
        CHECK((ULONGLONG)infoW->CurrentTime.QuadPart + 1000000ULL >= u1.QuadPart &&
              (ULONGLONG)infoW->CurrentTime.QuadPart <= u2.QuadPart + 1000000ULL, "W CurrentTime bounds");
        pFree(infoW);
    }

    GetSystemTimeAsFileTime(&ft1);
    WTSINFOA *infoA = NULL;
    cb = 0;
    ok = pQSIA(WTS_CURRENT_SERVER_HANDLE, WTS_CURRENT_SESSION, WTSSessionInfo, (LPSTR *)&infoA, &cb);
    GetSystemTimeAsFileTime(&ft2);
    u1.LowPart = ft1.dwLowDateTime; u1.HighPart = ft1.dwHighDateTime;
    u2.LowPart = ft2.dwLowDateTime; u2.HighPart = ft2.dwHighDateTime;
    CHECK(ok && infoA != NULL && cb == sizeof(*infoA), "QSIA ok=%d cb=%lu err=%lu", ok, cb, GetLastError());
    if (infoA) {
        CHECK(infoA->State == WTSActive && infoA->SessionId == sess_id, "A state=%d sid=%lu", infoA->State, infoA->SessionId);
        CHECK(!strcmp(infoA->WinStationName, "Console"), "A WinStationName");
        CHECK((ULONGLONG)infoA->CurrentTime.QuadPart + 1000000ULL >= u1.QuadPart &&
              (ULONGLONG)infoA->CurrentTime.QuadPart <= u2.QuadPart + 1000000ULL, "A CurrentTime bounds");
        pFree(infoA);
    }

    SetLastError(0);
    CHECK(!pQSIW((HANDLE)(uintptr_t)0x1234, WTS_CURRENT_SESSION, WTSSessionInfo, (LPWSTR *)&infoW, &cb) &&
          GetLastError() == ERROR_INVALID_HANDLE, "bad server err=%lu", GetLastError());
    SetLastError(0);
    CHECK(!pQSIW(WTS_CURRENT_SERVER_HANDLE, 99999, WTSSessionInfo, (LPWSTR *)&infoW, &cb) &&
          GetLastError() == 7022 /* ERROR_CTX_WINSTATION_NOT_FOUND */, "bad session err=%lu", GetLastError());
    SetLastError(0);
    CHECK(!pQSIA(WTS_CURRENT_SERVER_HANDLE, WTS_CURRENT_SESSION, WTSSessionInfo, NULL, &cb) &&
          GetLastError() == ERROR_INVALID_USER_BUFFER, "NULL out err=%lu", GetLastError());
}

/* ---- 6. shcore / PEB WindowTitle ---- */
typedef HRESULT (WINAPI *fn_GetAppId)(PWSTR *);
typedef HRESULT (WINAPI *fn_SetAppId)(PCWSTR);

static void test_shcore_windowtitle_appid(void)
{
    HMODULE hsc = LoadLibraryA("shcore.dll");
    CHECK(hsc != NULL, "LoadLibrary shcore");
    if (!hsc) return;
    fn_GetAppId pGet = (fn_GetAppId)(void *)GetProcAddress(hsc, "GetCurrentProcessExplicitAppUserModelID");
    fn_SetAppId pSet = (fn_SetAppId)(void *)GetProcAddress(hsc, "SetCurrentProcessExplicitAppUserModelID");
    CHECK(pGet && pSet, "AppUserModelID procs");
    if (!pGet || !pSet) return;

    PEB *peb = NtCurrentTeb()->ProcessEnvironmentBlock;
    BYTE *params = peb ? (BYTE *)peb->ProcessParameters : NULL;
    /* Official Windows RTL_USER_PROCESS_PARAMETERS offsets (x64: WindowFlags@0xA4, WindowTitle@0xB0; i386: 0x68, 0x70) */
    const size_t off_flags = (sizeof(void *) == 8) ? 0xA4 : 0x68;
    const size_t off_title = (sizeof(void *) == 8) ? 0xB0 : 0x70;
    ULONG *pWindowFlags = params ? (ULONG *)(params + off_flags) : NULL;
    UNICODE_STRING *pWindowTitle = params ? (UNICODE_STRING *)(params + off_title) : NULL;
    CHECK(params != NULL && pWindowTitle->Buffer != NULL && pWindowTitle->Length > 0,
          "PEB->ProcessParameters->WindowTitle initialized");
    if (!params) return;

    PWSTR appid = NULL;
    CHECK(pGet(&appid) == E_FAIL && appid == NULL, "initial AppId -> E_FAIL");

    ULONG saved_flags = *pWindowFlags;
    *pWindowFlags |= 0x1000u /* STARTF_TITLEISAPPID */;
    HRESULT hr = pGet(&appid);
    CHECK(hr == S_OK && appid != NULL && !wcscmp(appid, pWindowTitle->Buffer),
          "STARTF_TITLEISAPPID hr=%#lx", hr);
    if (appid) CoTaskMemFree(appid);

    CHECK(pSet(L"Titania.Test.617") == S_OK, "SetAppId");
    appid = NULL;
    CHECK(pGet(&appid) == S_OK && appid && !wcscmp(appid, L"Titania.Test.617"), "GetAppId after Set");
    if (appid) CoTaskMemFree(appid);

    WCHAR too_long[130];
    for (int i = 0; i < 128; i++) too_long[i] = L'A';
    too_long[128] = 0;
    CHECK(pSet(too_long) == E_INVALIDARG, "128-char AppId -> E_INVALIDARG");
    CHECK(pGet(NULL) == E_INVALIDARG, "GetAppId(NULL) -> E_INVALIDARG");
    *pWindowFlags = saved_flags;
}

/* ---- 7. propsys ---- */
typedef ULONG (WINAPI *fn_PVGetCount)(REFPROPVARIANT);
typedef HRESULT (WINAPI *fn_PVGetStrElem)(REFPROPVARIANT, ULONG, PWSTR *);
typedef HRESULT (WINAPI *fn_PVToStrVecAlloc)(REFPROPVARIANT, PWSTR **, ULONG *);

static void test_propsys_safearray_strings(void)
{
    HMODULE hp = LoadLibraryA("propsys.dll");
    CHECK(hp != NULL, "LoadLibrary propsys");
    if (!hp) return;
    fn_PVGetCount pCount = (fn_PVGetCount)(void *)GetProcAddress(hp, "PropVariantGetElementCount");
    fn_PVGetStrElem pGetStr = (fn_PVGetStrElem)(void *)GetProcAddress(hp, "PropVariantGetStringElem");
    fn_PVToStrVecAlloc pToVec = (fn_PVToStrVecAlloc)(void *)GetProcAddress(hp, "PropVariantToStringVectorAlloc");
    CHECK(pCount && pGetStr && pToVec, "propsys procs");
    if (!pCount || !pGetStr || !pToVec) return;

    PROPVARIANT pv;
    PropVariantInit(&pv);
    pv.vt = VT_I4;
    pv.lVal = 42;
    PWSTR wstr = (PWSTR)(uintptr_t)0xdeadbeef;
    CHECK(pGetStr(&pv, 0, &wstr) == E_INVALIDARG && wstr == NULL, "VT_I4 -> E_INVALIDARG");

    PropVariantInit(&pv);
    pv.vt = VT_ARRAY | VT_BSTR;
    pv.parray = SafeArrayCreateVector(VT_BSTR, 1, 2);
    CHECK(pv.parray != NULL, "SafeArrayCreateVector");
    if (pv.parray) {
        LONG idx = 1;
        BSTR b1 = SysAllocString(L"test");
        BSTR b2 = SysAllocString(L"abc");
        CHECK(SafeArrayPutElement(pv.parray, &idx, b1) == S_OK, "put 1");
        idx = 2;
        CHECK(SafeArrayPutElement(pv.parray, &idx, b2) == S_OK, "put 2");
        SysFreeString(b1);
        SysFreeString(b2);

        CHECK(pCount(&pv) == 2, "PropVariantGetElementCount VT_ARRAY=%lu", pCount(&pv));

        wstr = (PWSTR)(uintptr_t)0xdeadbeef;
        CHECK(pGetStr(&pv, 0, &wstr) == DISP_E_BADINDEX && wstr == NULL, "lbound=1 idx=0 -> DISP_E_BADINDEX");
        CHECK(pGetStr(&pv, 1, &wstr) == S_OK && wstr && !wcscmp(wstr, L"test"), "lbound=1 idx=1 -> test");
        if (wstr) CoTaskMemFree(wstr);
        wstr = (PWSTR)(uintptr_t)0xdeadbeef;
        CHECK(pGetStr(&pv, 2, &wstr) == E_INVALIDARG && wstr == NULL, "lbound=1 idx=2 -> E_INVALIDARG");

        PWSTR *vec = NULL;
        ULONG nvec = 0;
        /* it reads from index 0 (Windows 11, sys_net_misc_617:437) */
        CHECK(pToVec(&pv, &vec, &nvec) == DISP_E_BADINDEX && nvec == 0 && !vec, "PropVariantToStringVectorAlloc lbound=1");
        pv.parray->rgsabound[0].lLbound = 0;
        CHECK(pToVec(&pv, &vec, &nvec) == S_OK && nvec == 2 && vec &&
              !wcscmp(vec[0], L"test") && !wcscmp(vec[1], L"abc"),
              "PropVariantToStringVectorAlloc VT_ARRAY");
        if (vec) {
            for (ULONG i = 0; i < nvec; i++) CoTaskMemFree(vec[i]);
            CoTaskMemFree(vec);
        }
        PropVariantClear(&pv);
    }
}

/* ---- 8. winhttp ---- */
static void test_winhttp_cbt_errors(void)
{
    HINTERNET ses = WinHttpOpen(L"Titania617/1.0", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, 0);
    CHECK(ses != NULL, "WinHttpOpen");
    if (!ses) return;

    DWORD sz = 0;
    SetLastError(0);
    CHECK(!WinHttpQueryOption(ses, WINHTTP_OPTION_SERVER_CBT, NULL, &sz) &&
          GetLastError() == ERROR_WINHTTP_INCORRECT_HANDLE_TYPE,
          "SERVER_CBT on session err=%lu", GetLastError());

    HINTERNET con = WinHttpConnect(ses, L"127.0.0.1", 443, 0);
    HINTERNET req = con ? WinHttpOpenRequest(con, L"GET", L"/", NULL, NULL, NULL, WINHTTP_FLAG_SECURE) : NULL;
    CHECK(req != NULL, "WinHttpOpenRequest");
    if (req) {
        sz = 0;
        SetLastError(0);
        CHECK(!WinHttpQueryOption(req, WINHTTP_OPTION_SERVER_CBT, NULL, &sz) &&
              GetLastError() == ERROR_NOT_FOUND,   /* Win11 26100 (sys_net_misc_617:467) */
              "SERVER_CBT before send err=%lu", GetLastError());
        WinHttpCloseHandle(req);
    }
    if (con) WinHttpCloseHandle(con);
    WinHttpCloseHandle(ses);
}

/* ---- 9. netprofm ---- */
static const CLSID CLSID_NLM_617 = { 0xdcb00c01, 0x570f, 0x4a9b, { 0x8d,0x69,0x19,0x9f,0xdb,0xa5,0x72,0x3b } };
static const IID IID_INLM_617    = { 0xdcb00000, 0x570f, 0x4a9b, { 0x8d,0x69,0x19,0x9f,0xdb,0xa5,0x72,0x3b } };
static const IID IID_INLMEv_617  = { 0xdcb00001, 0x570f, 0x4a9b, { 0x8d,0x69,0x19,0x9f,0xdb,0xa5,0x72,0x3b } };
static const IID IID_INetEv_617  = { 0xdcb00004, 0x570f, 0x4a9b, { 0x8d,0x69,0x19,0x9f,0xdb,0xa5,0x72,0x3b } };

typedef struct IEnumNet_617 IEnumNet_617;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IEnumNet_617 *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IEnumNet_617 *);
    ULONG   (WINAPI *Release)(IEnumNet_617 *);
    HRESULT (WINAPI *GetTypeInfoCount)(IEnumNet_617 *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IEnumNet_617 *, UINT, LCID, void **);
    HRESULT (WINAPI *GetIDsOfNames)(IEnumNet_617 *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IEnumNet_617 *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get__NewEnum)(IEnumNet_617 *, IUnknown **);
    HRESULT (WINAPI *Next)(IEnumNet_617 *, ULONG, IUnknown **, ULONG *);
} IEnumNetVtbl_617;
struct IEnumNet_617 { const IEnumNetVtbl_617 *lpVtbl; };

typedef struct INLM_617 INLM_617;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(INLM_617 *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(INLM_617 *);
    ULONG   (WINAPI *Release)(INLM_617 *);
    HRESULT (WINAPI *GetTypeInfoCount)(INLM_617 *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(INLM_617 *, UINT, LCID, void **);
    HRESULT (WINAPI *GetIDsOfNames)(INLM_617 *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(INLM_617 *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *GetNetworks)(INLM_617 *, int, IEnumNet_617 **);
    HRESULT (WINAPI *GetNetwork)(INLM_617 *, GUID, IUnknown **);
    HRESULT (WINAPI *GetNetworkConnections)(INLM_617 *, IEnumNet_617 **);
} INLMVtbl_617;
struct INLM_617 { const INLMVtbl_617 *lpVtbl; };

static void test_netprofm_shared_refs(void)
{
    INLM_617 *mgr = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_NLM_617, NULL, CLSCTX_ALL, &IID_INLM_617, (void **)&mgr);
    CHECK(hr == S_OK && mgr != NULL, "CoCreateInstance NLM hr=%#lx", hr);
    if (!mgr) return;

    IConnectionPointContainer *cpc = NULL, *cpc2 = NULL;
    IConnectionPoint *pt1 = NULL, *pt2 = NULL, *pt_net = NULL;
    CHECK(mgr->lpVtbl->QueryInterface(mgr, &IID_IConnectionPointContainer, (void **)&cpc) == S_OK && cpc, "QI CPC");
    if (cpc) {
        ULONG r1 = IConnectionPointContainer_AddRef(cpc);
        CHECK(IConnectionPointContainer_FindConnectionPoint(cpc, &IID_INLMEv_617, &pt1) == S_OK && pt1, "FindCP");
        ULONG r2 = IConnectionPointContainer_AddRef(cpc);
        CHECK(r2 == r1 + 2, "shared refcount r1=%lu r2=%lu", r1, r2);
        IConnectionPointContainer_Release(cpc);
        IConnectionPointContainer_Release(cpc);

        CHECK(IConnectionPoint_GetConnectionPointContainer(pt1, &cpc2) == S_OK && cpc2 == cpc, "cpc2 == cpc");
        if (cpc2) IConnectionPointContainer_Release(cpc2);

        CHECK(IConnectionPointContainer_FindConnectionPoint(cpc, &IID_INLMEv_617, &pt2) == S_OK && pt2 == pt1, "pt2 == pt1");
        if (pt2) IConnectionPoint_Release(pt2);

        /* Release pt_net, then AddRef it while mgr is alive — must not UAF */
        CHECK(IConnectionPointContainer_FindConnectionPoint(cpc, &IID_INetEv_617, &pt_net) == S_OK && pt_net, "FindCP NetEv");
        if (pt_net) {
            IConnectionPoint_Release(pt_net);
            IConnectionPoint_AddRef(pt_net);
            ULONG ra = IConnectionPoint_Release(pt_net);
            CHECK(ra >= 1, "shared refcount still alive=%lu", ra);
        }
        IConnectionPoint_Release(pt1);
        IConnectionPointContainer_Release(cpc);
    }

    /* Enum::Next must zero *out on S_FALSE */
    IEnumNet_617 *en = NULL;
    CHECK(mgr->lpVtbl->GetNetworks(mgr, 2 /* DISCONNECTED */, &en) == S_OK && en, "GetNetworks");
    if (en) {
        IUnknown *item = (IUnknown *)(uintptr_t)0xdeadbeef;
        hr = en->lpVtbl->Next(en, 1, &item, NULL);
        CHECK(hr == S_FALSE && item == NULL, "Enum::Next EOF hr=%#lx item=%p", hr, item);
        en->lpVtbl->Release(en);
    }
    mgr->lpVtbl->Release(mgr);
}

/* ---- 10. hlink async navigation ---- */
static IBindCtx *g_hl_caller_bc = NULL;
static IBindStatusCallback *g_hl_async_bsc = NULL;
static int g_hl_target_nav_calls = 0;
static int g_hl_bsc_stop_calls = 0;
static LONG g_hl_bc_refs = 1;
static LONG g_hl_bsc_refs = 1;
static int g_hl_mk_mode = 0;        /* 0: async bind, 1: synchronous bind that calls back, 2: BindToObject fails */
static int g_hl_onnav_calls = 0;
static int g_hl_bsc_start_calls = 0;
static IHlink *g_hl_link = NULL;
static HRESULT g_hl_reentrant_hr = S_OK;

static HRESULT WINAPI hl_tgt_QI(IHlinkTarget *iface, REFIID riid, void **ppv)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IHlinkTarget)) { *ppv = iface; return S_OK; }
    *ppv = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI hl_tgt_AddRef(IHlinkTarget *iface) { (void)iface; return 2; }
static ULONG WINAPI hl_tgt_Release(IHlinkTarget *iface) { (void)iface; return 1; }
static HRESULT WINAPI hl_tgt_SetBC(IHlinkTarget *iface, IHlinkBrowseContext *bc) { (void)iface; (void)bc; return S_OK; }
static HRESULT WINAPI hl_tgt_GetBC(IHlinkTarget *iface, IHlinkBrowseContext **bc) { (void)iface; *bc = NULL; return S_OK; }
static HRESULT WINAPI hl_tgt_Nav(IHlinkTarget *iface, DWORD grf, LPCWSTR loc) { (void)iface; (void)grf; (void)loc; g_hl_target_nav_calls++; return S_OK; }
static HRESULT WINAPI hl_tgt_GetMk(IHlinkTarget *iface, LPCWSTR loc, DWORD dwAssign, IMoniker **mk) { (void)iface; (void)loc; (void)dwAssign; *mk = NULL; return E_NOTIMPL; }
static HRESULT WINAPI hl_tgt_GetFN(IHlinkTarget *iface, LPCWSTR loc, LPWSTR *fn) { (void)iface; (void)loc; *fn = NULL; return E_NOTIMPL; }
static const IHlinkTargetVtbl g_hl_tgt_vtbl = {
    hl_tgt_QI, hl_tgt_AddRef, hl_tgt_Release, hl_tgt_SetBC, hl_tgt_GetBC, hl_tgt_Nav, hl_tgt_GetMk, hl_tgt_GetFN
};
static IHlinkTarget g_hl_tgt = { (IHlinkTargetVtbl *)&g_hl_tgt_vtbl };

static HRESULT WINAPI hl_bc_QI(IHlinkBrowseContext *iface, REFIID riid, void **ppv)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IHlinkBrowseContext)) { *ppv = iface; InterlockedIncrement(&g_hl_bc_refs); return S_OK; }
    *ppv = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI hl_bc_AddRef(IHlinkBrowseContext *iface) { (void)iface; return (ULONG)InterlockedIncrement(&g_hl_bc_refs); }
static ULONG WINAPI hl_bc_Release(IHlinkBrowseContext *iface) { (void)iface; return (ULONG)InterlockedDecrement(&g_hl_bc_refs); }
static HRESULT WINAPI hl_bc_Reg(IHlinkBrowseContext *i, DWORD a, IUnknown *b, IMoniker *c, DWORD *d) { (void)i;(void)a;(void)b;(void)c;(void)d; return S_OK; }
static HRESULT WINAPI hl_bc_GetObj(IHlinkBrowseContext *i, IMoniker *a, BOOL b, IUnknown **c) { (void)i;(void)a;(void)b; *c = NULL; return S_FALSE; }
static HRESULT WINAPI hl_bc_Rev(IHlinkBrowseContext *i, DWORD a) { (void)i;(void)a; return S_OK; }
static HRESULT WINAPI hl_bc_SetWI(IHlinkBrowseContext *i, HLBWINFO *a) { (void)i;(void)a; return S_OK; }
static HRESULT WINAPI hl_bc_GetWI(IHlinkBrowseContext *i, HLBWINFO *a) { (void)i;(void)a; return S_OK; }
static HRESULT WINAPI hl_bc_SetInit(IHlinkBrowseContext *i, IMoniker *a, LPCWSTR b, LPCWSTR c) { (void)i;(void)a;(void)b;(void)c; return S_OK; }
static HRESULT WINAPI hl_bc_OnNav(IHlinkBrowseContext *i, DWORD a, IMoniker *b, LPCWSTR c, LPCWSTR d, ULONG *e) { (void)i;(void)a;(void)b;(void)c;(void)d;(void)e; g_hl_onnav_calls++; return S_OK; }
static HRESULT WINAPI hl_bc_Upd(IHlinkBrowseContext *i, ULONG a, IMoniker *b, LPCWSTR c, LPCWSTR d) { (void)i;(void)a;(void)b;(void)c;(void)d; return S_OK; }
static HRESULT WINAPI hl_bc_Enum(IHlinkBrowseContext *i, DWORD a, DWORD b, IEnumHLITEM **c) { (void)i;(void)a;(void)b;(void)c; return E_NOTIMPL; }
static HRESULT WINAPI hl_bc_Query(IHlinkBrowseContext *i, DWORD a, ULONG b) { (void)i;(void)a;(void)b; return E_NOTIMPL; }
static HRESULT WINAPI hl_bc_GetHl(IHlinkBrowseContext *i, ULONG a, IHlink **b) { (void)i;(void)a;(void)b; return E_NOTIMPL; }
static HRESULT WINAPI hl_bc_SetCH(IHlinkBrowseContext *i, ULONG a) { (void)i;(void)a; return S_OK; }
static HRESULT WINAPI hl_bc_Clone(IHlinkBrowseContext *i, IUnknown *a, REFIID b, IUnknown **c) { (void)i;(void)a;(void)b;(void)c; return E_NOTIMPL; }
static HRESULT WINAPI hl_bc_Close(IHlinkBrowseContext *i, DWORD a) { (void)i;(void)a; return S_OK; }
static const IHlinkBrowseContextVtbl g_hl_bc_vtbl = {
    hl_bc_QI, hl_bc_AddRef, hl_bc_Release, hl_bc_Reg, hl_bc_GetObj, hl_bc_Rev,
    hl_bc_SetWI, hl_bc_GetWI, hl_bc_SetInit, hl_bc_OnNav, hl_bc_Upd,
    hl_bc_Enum, hl_bc_Query, hl_bc_GetHl, hl_bc_SetCH, hl_bc_Clone, hl_bc_Close
};
static IHlinkBrowseContext g_hl_bc = { (IHlinkBrowseContextVtbl *)&g_hl_bc_vtbl };

static HRESULT WINAPI hl_bsc_QI(IBindStatusCallback *iface, REFIID riid, void **ppv)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IBindStatusCallback)) { *ppv = iface; InterlockedIncrement(&g_hl_bsc_refs); return S_OK; }
    *ppv = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI hl_bsc_AddRef(IBindStatusCallback *i) { (void)i; return (ULONG)InterlockedIncrement(&g_hl_bsc_refs); }
static ULONG WINAPI hl_bsc_Release(IBindStatusCallback *i) { (void)i; return (ULONG)InterlockedDecrement(&g_hl_bsc_refs); }
static HRESULT WINAPI hl_bsc_Start(IBindStatusCallback *i, DWORD a, IBinding *b) { (void)i;(void)a;(void)b; g_hl_bsc_start_calls++; return S_OK; }
static HRESULT WINAPI hl_bsc_Prio(IBindStatusCallback *i, LONG *a) { (void)i;(void)a; return E_NOTIMPL; }
static HRESULT WINAPI hl_bsc_Low(IBindStatusCallback *i, DWORD a) { (void)i;(void)a; return S_OK; }
static HRESULT WINAPI hl_bsc_Prog(IBindStatusCallback *i, ULONG a, ULONG b, ULONG c, LPCWSTR d) { (void)i;(void)a;(void)b;(void)c;(void)d; return S_OK; }
static HRESULT WINAPI hl_bsc_Stop(IBindStatusCallback *i, HRESULT a, LPCWSTR b) { (void)i;(void)a;(void)b; g_hl_bsc_stop_calls++; return S_OK; }
static HRESULT WINAPI hl_bsc_Info(IBindStatusCallback *i, DWORD *a, BINDINFO *b) { (void)i;(void)a;(void)b; return E_NOTIMPL; }
static HRESULT WINAPI hl_bsc_Data(IBindStatusCallback *i, DWORD a, DWORD b, FORMATETC *c, STGMEDIUM *d) { (void)i;(void)a;(void)b;(void)c;(void)d; return S_OK; }
static HRESULT WINAPI hl_bsc_Obj(IBindStatusCallback *i, REFIID a, IUnknown *b) { (void)i;(void)a;(void)b; return S_OK; }
static const IBindStatusCallbackVtbl g_hl_bsc_vtbl = {
    hl_bsc_QI, hl_bsc_AddRef, hl_bsc_Release, hl_bsc_Start, hl_bsc_Prio, hl_bsc_Low,
    hl_bsc_Prog, hl_bsc_Stop, hl_bsc_Info, hl_bsc_Data, hl_bsc_Obj
};
static IBindStatusCallback g_hl_bsc = { (IBindStatusCallbackVtbl *)&g_hl_bsc_vtbl };

static HRESULT WINAPI hl_mk_QI(IMoniker *iface, REFIID riid, void **ppv)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IMoniker)) { *ppv = iface; return S_OK; }
    *ppv = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI hl_mk_AddRef(IMoniker *i) { (void)i; return 2; }
static ULONG WINAPI hl_mk_Release(IMoniker *i) { (void)i; return 1; }
static HRESULT WINAPI hl_mk_GetCLSID(IMoniker *i, CLSID *c) { (void)i; memset(c, 0, sizeof(*c)); return S_OK; }
static HRESULT WINAPI hl_mk_IsDirty(IMoniker *i) { (void)i; return S_FALSE; }
static HRESULT WINAPI hl_mk_Load(IMoniker *i, IStream *s) { (void)i;(void)s; return E_NOTIMPL; }
static HRESULT WINAPI hl_mk_Save(IMoniker *i, IStream *s, BOOL f) { (void)i;(void)s;(void)f; return E_NOTIMPL; }
static HRESULT WINAPI hl_mk_Max(IMoniker *i, ULARGE_INTEGER *u) { (void)i;(void)u; return E_NOTIMPL; }
static HRESULT WINAPI hl_mk_BindToObj(IMoniker *i, IBindCtx *pbc, IMoniker *left, REFIID riid, void **ppv)
{
    (void)i; (void)left; (void)riid; (void)ppv;
    CHECK(pbc != NULL && pbc != g_hl_caller_bc, "BindToObject gets fresh IBindCtx");
    IUnknown *holder = NULL;
    static WCHAR key[] = L"_BSCB_Holder_";
    HRESULT hr = IBindCtx_GetObjectParam(pbc, key, &holder);
    CHECK(hr == S_OK && holder != NULL, "GetObjectParam(_BSCB_Holder_) hr=%#lx", hr);
    if (holder) {
        hr = IUnknown_QueryInterface(holder, &IID_IBindStatusCallback, (void **)&g_hl_async_bsc);
        CHECK(hr == S_OK && g_hl_async_bsc != NULL, "QI IBindStatusCallback hr=%#lx", hr);
        IUnknown_Release(holder);
    }
    if (g_hl_mk_mode == 1) {
        /* a moniker that binds synchronously and reports through the registered callback */
        g_hl_reentrant_hr = IHlink_Navigate(g_hl_link, 0, g_hl_caller_bc, NULL, &g_hl_bc);
        if (g_hl_async_bsc) {
            IBindStatusCallback_OnObjectAvailable(g_hl_async_bsc, &IID_IUnknown, (IUnknown *)&g_hl_tgt);
            IBindStatusCallback_OnStopBinding(g_hl_async_bsc, S_OK, NULL);
        }
        *ppv = &g_hl_tgt;
        return S_OK;
    }
    if (g_hl_mk_mode == 2) return E_FAIL;
    return MK_S_ASYNCHRONOUS;
}
static HRESULT WINAPI hl_mk_BindToStg(IMoniker *i, IBindCtx *a, IMoniker *b, REFIID c, void **d)
{
    (void)i; (void)b; (void)c;
    if (g_hl_mk_mode != 2) return E_UNEXPECTED;
    /* the storage bind reaches the caller's callback through the registered wrapper */
    IUnknown *holder = NULL;
    IBindStatusCallback *bsc = NULL;
    static WCHAR key[] = L"_BSCB_Holder_";
    if (IBindCtx_GetObjectParam(a, key, &holder) == S_OK && holder) {
        if (IUnknown_QueryInterface(holder, &IID_IBindStatusCallback, (void **)&bsc) == S_OK && bsc) {
            IBindStatusCallback_OnStartBinding(bsc, 0, NULL);
            IBindStatusCallback_Release(bsc);
        }
        IUnknown_Release(holder);
    }
    *d = NULL;
    return S_OK;
}
static HRESULT WINAPI hl_mk_Reduce(IMoniker *i, IBindCtx *a, DWORD b, IMoniker **c, IMoniker **d) { (void)i;(void)a;(void)b;(void)c;(void)d; return MK_S_REDUCED_TO_SELF; }
static HRESULT WINAPI hl_mk_Compose(IMoniker *i, IMoniker *a, BOOL b, IMoniker **c) { (void)i;(void)a;(void)b;(void)c; return E_NOTIMPL; }
static HRESULT WINAPI hl_mk_Enum(IMoniker *i, BOOL a, IEnumMoniker **b) { (void)i;(void)a;(void)b; return E_NOTIMPL; }
static HRESULT WINAPI hl_mk_IsEq(IMoniker *i, IMoniker *a) { (void)i;(void)a; return S_FALSE; }
static HRESULT WINAPI hl_mk_Hash(IMoniker *i, DWORD *a) { (void)i; *a = 1; return S_OK; }
static HRESULT WINAPI hl_mk_IsRun(IMoniker *i, IBindCtx *a, IMoniker *b, IMoniker *c) { (void)i;(void)a;(void)b;(void)c; return S_FALSE; }
static HRESULT WINAPI hl_mk_Time(IMoniker *i, IBindCtx *a, IMoniker *b, FILETIME *c) { (void)i;(void)a;(void)b;(void)c; return E_NOTIMPL; }
static HRESULT WINAPI hl_mk_Inv(IMoniker *i, IMoniker **a) { (void)i;(void)a; return E_NOTIMPL; }
static HRESULT WINAPI hl_mk_Comm(IMoniker *i, IMoniker *a, IMoniker **b) { (void)i;(void)a;(void)b; return E_NOTIMPL; }
static HRESULT WINAPI hl_mk_Rel(IMoniker *i, IMoniker *a, IMoniker **b) { (void)i;(void)a;(void)b; return E_NOTIMPL; }
static HRESULT WINAPI hl_mk_Disp(IMoniker *i, IBindCtx *a, IMoniker *b, LPOLESTR *out)
{
    (void)i; (void)a; (void)b;
    *out = (LPOLESTR)CoTaskMemAlloc(sizeof(L"http://example.invalid/"));
    if (*out) memcpy(*out, L"http://example.invalid/", sizeof(L"http://example.invalid/"));
    return *out ? S_OK : E_OUTOFMEMORY;
}
static HRESULT WINAPI hl_mk_Parse(IMoniker *i, IBindCtx *a, IMoniker *b, LPOLESTR c, ULONG *d, IMoniker **e) { (void)i;(void)a;(void)b;(void)c;(void)d;(void)e; return E_NOTIMPL; }
static HRESULT WINAPI hl_mk_IsSys(IMoniker *i, DWORD *a) { (void)i; *a = MKSYS_URLMONIKER; return S_OK; }
static const IMonikerVtbl g_hl_mk_vtbl = {
    hl_mk_QI, hl_mk_AddRef, hl_mk_Release, hl_mk_GetCLSID, hl_mk_IsDirty, hl_mk_Load, hl_mk_Save, hl_mk_Max,
    hl_mk_BindToObj, hl_mk_BindToStg, hl_mk_Reduce, hl_mk_Compose, hl_mk_Enum, hl_mk_IsEq, hl_mk_Hash,
    hl_mk_IsRun, hl_mk_Time, hl_mk_Inv, hl_mk_Comm, hl_mk_Rel, hl_mk_Disp, hl_mk_Parse, hl_mk_IsSys
};
static IMoniker g_hl_mk = { (IMonikerVtbl *)&g_hl_mk_vtbl };

typedef HRESULT (WINAPI *fn_HlinkCreateFromMoniker)(IMoniker *, LPCWSTR, LPCWSTR, IHlinkSite *, DWORD, IUnknown *, REFIID, void **);

static void test_hlink_async_navigate(void)
{
    HMODULE hhl = LoadLibraryA("hlink.dll");
    CHECK(hhl != NULL, "LoadLibrary hlink");
    if (!hhl) return;
    fn_HlinkCreateFromMoniker pCreate = (fn_HlinkCreateFromMoniker)(void *)GetProcAddress(hhl, "HlinkCreateFromMoniker");
    CHECK(pCreate != NULL, "HlinkCreateFromMoniker");
    if (!pCreate) return;

    IHlink *hlink = NULL;
    CHECK(pCreate(&g_hl_mk, NULL, L"test", NULL, 0, NULL, &IID_IHlink, (void **)&hlink) == S_OK && hlink, "create hlink");
    CHECK(CreateBindCtx(0, &g_hl_caller_bc) == S_OK && g_hl_caller_bc, "CreateBindCtx");
    if (!hlink || !g_hl_caller_bc) return;

    g_hl_async_bsc = NULL;
    g_hl_target_nav_calls = 0;
    g_hl_bsc_stop_calls = 0;
    HRESULT hr = IHlink_Navigate(hlink, 0, g_hl_caller_bc, &g_hl_bsc, &g_hl_bc);
    CHECK(hr == MK_S_ASYNCHRONOUS, "Navigate async hr=%#lx", hr);
    CHECK(g_hl_bc_refs > 1 && g_hl_bsc_refs > 1, "refs held during async bc=%ld bsc=%ld", g_hl_bc_refs, g_hl_bsc_refs);
    CHECK(IHlink_Navigate(hlink, 0, g_hl_caller_bc, NULL, &g_hl_bc) == E_UNEXPECTED, "reentrant Navigate -> E_UNEXPECTED");
    CHECK(g_hl_async_bsc != NULL, "captured wrapper IBindStatusCallback");
    if (g_hl_async_bsc) {
        DWORD bf = 0; BINDINFO bi; memset(&bi, 0, sizeof(bi)); bi.cbSize = sizeof(bi);
        CHECK(IBindStatusCallback_GetBindInfo(g_hl_async_bsc, &bf, &bi) == E_NOTIMPL, "forwarded GetBindInfo");
        CHECK(IBindStatusCallback_OnStartBinding(g_hl_async_bsc, 0, NULL) == S_OK, "OnStartBinding");
        CHECK(IBindStatusCallback_OnObjectAvailable(g_hl_async_bsc, &IID_IUnknown, (IUnknown *)&g_hl_tgt) == S_OK, "OnObjectAvailable");
        CHECK(g_hl_target_nav_calls == 1, "IHlinkTarget::Navigate called");
        CHECK(IHlink_Navigate(hlink, 0, g_hl_caller_bc, NULL, &g_hl_bc) == E_UNEXPECTED, "still E_UNEXPECTED before OnStopBinding");
        CHECK(IBindStatusCallback_OnStopBinding(g_hl_async_bsc, S_OK, NULL) == S_OK, "OnStopBinding");
        CHECK(g_hl_bsc_stop_calls == 1, "inner OnStopBinding called");
        CHECK(g_hl_bc_refs == 1 && g_hl_bsc_refs == 1, "refs released after OnStopBinding bc=%ld bsc=%ld", g_hl_bc_refs, g_hl_bsc_refs);
        IBindStatusCallback_Release(g_hl_async_bsc);
        g_hl_async_bsc = NULL;
    }

    IHlink_Release(hlink);
    IBindCtx_Release(g_hl_caller_bc);
    g_hl_caller_bc = NULL;
}

/* ---- 11. atl + shdocvw CLSID_WebBrowser ---- */
static const CLSID CLSID_WebBrowser_617 = { 0x8856f961, 0x340a, 0x11d0, { 0xa9,0x6b,0x00,0xc0,0x4f,0xd7,0x05,0xa2 } };

typedef BOOL (WINAPI *fn_AtlAxWinInit)(void);
typedef HRESULT (WINAPI *fn_AtlAxAttachControl)(IUnknown *, HWND, IUnknown **);
typedef HRESULT (WINAPI *fn_AtlAxGetHost)(HWND, IUnknown **);
typedef HRESULT (WINAPI *fn_AtlAxGetControl)(HWND, IUnknown **);

static void test_atl_ax_webbrowser(void)
{
    CLSID clsid = {0};
    CHECK(CLSIDFromProgID(L"Shell.Explorer", &clsid) == S_OK && IsEqualCLSID(&clsid, &CLSID_WebBrowser_617),
          "CLSIDFromProgID(Shell.Explorer)");

    IUnknown *wb = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_WebBrowser_617, NULL, CLSCTX_INPROC_SERVER | CLSCTX_INPROC_HANDLER,
                                  &IID_IOleObject, (void **)&wb);
    CHECK(hr == S_OK && wb != NULL, "CoCreateInstance CLSID_WebBrowser hr=%#lx", hr);

    HMODULE hatl = LoadLibraryA("atl.dll");
    CHECK(hatl != NULL, "LoadLibrary atl");
    if (!hatl) { if (wb) IUnknown_Release(wb); return; }

    fn_AtlAxWinInit pInit = (fn_AtlAxWinInit)(void *)GetProcAddress(hatl, "AtlAxWinInit");
    fn_AtlAxAttachControl pAttach = (fn_AtlAxAttachControl)(void *)GetProcAddress(hatl, "AtlAxAttachControl");
    fn_AtlAxGetHost pGetHost = (fn_AtlAxGetHost)(void *)GetProcAddress(hatl, "AtlAxGetHost");
    fn_AtlAxGetControl pGetCtrl = (fn_AtlAxGetControl)(void *)GetProcAddress(hatl, "AtlAxGetControl");
    CHECK(pInit && pAttach && pGetHost && pGetCtrl, "atl procs");
    if (!pInit || !pAttach || !pGetHost || !pGetCtrl) { if (wb) IUnknown_Release(wb); return; }

    IUnknown *cont = (IUnknown *)(uintptr_t)0xdeadbeef;
    CHECK(pAttach(NULL, NULL, &cont) == E_INVALIDARG && cont == (IUnknown *)(uintptr_t)0xdeadbeef,
          "AtlAxAttachControl(NULL) -> E_INVALIDARG untouched");
    if (wb) {
        cont = NULL;
        CHECK(pAttach(wb, NULL, &cont) == S_FALSE && cont != NULL, "AtlAxAttachControl(wb, NULL) -> S_FALSE");
        if (cont) IUnknown_Release(cont);
        IUnknown_Release(wb);
    }

    CHECK(pInit(), "AtlAxWinInit");
    WNDCLASSEXW wcex;
    memset(&wcex, 0, sizeof(wcex));
    wcex.cbSize = sizeof(wcex);
    CHECK(GetClassInfoExW(GetModuleHandleW(NULL), L"AtlAxWin", &wcex) && wcex.style == CS_GLOBALCLASS,
          "AtlAxWin style=%#x", wcex.style);

    UINT wmHost = RegisterWindowMessageW(L"WM_ATLGETHOST");
    UINT wmCtrl = RegisterWindowMessageW(L"WM_ATLGETCONTROL");
    HWND hwnd = CreateWindowExW(0, L"AtlAxWin", L"Shell.Explorer", 0, 0, 0, 100, 100, NULL, NULL, NULL, NULL);
    CHECK(hwnd != NULL, "CreateWindowExW AtlAxWin");
    if (hwnd) {
        IUnknown *h1 = NULL, *h2 = NULL, *c1 = NULL, *c2 = NULL;
        CHECK(pGetHost(hwnd, &h1) == S_OK && h1 != NULL, "AtlAxGetHost");
        CHECK(pGetCtrl(hwnd, &c1) == S_OK && c1 != NULL, "AtlAxGetControl");
        h2 = (IUnknown *)(uintptr_t)SendMessageW(hwnd, wmHost, 0, 0);
        c2 = (IUnknown *)(uintptr_t)SendMessageW(hwnd, wmCtrl, 0, 0);
        CHECK(h2 != NULL && h1 == h2, "WM_ATLGETHOST matches AtlAxGetHost");
        CHECK(c2 != NULL && c1 == c2, "WM_ATLGETCONTROL matches AtlAxGetControl");
        if (h1) IUnknown_Release(h1);
        if (c1) IUnknown_Release(c1);
        if (h2) IUnknown_Release(h2);
        if (c2) IUnknown_Release(c2);
        DestroyWindow(hwnd);
    }
}

/* ---- rev-617 regression checks: H1, H2, M1, M2 ---- */
typedef struct { void **v; LONG refs; IUnknown *site; } TestOle;
static HRESULT STDMETHODCALLTYPE tole_qi(TestOle *t, REFIID iid, void **out) { (void)iid; InterlockedIncrement(&t->refs); *out = t; return S_OK; }
static ULONG STDMETHODCALLTYPE tole_addref(TestOle *t) { return (ULONG)InterlockedIncrement(&t->refs); }
static ULONG STDMETHODCALLTYPE tole_release(TestOle *t) { return (ULONG)InterlockedDecrement(&t->refs); }
static HRESULT STDMETHODCALLTYPE tole_setsite(TestOle *t, IUnknown *site)
{
    if (site) IUnknown_AddRef(site);
    if (t->site) IUnknown_Release(t->site);
    t->site = site;
    return S_OK;
}
static void *tole_vtbl[4] = { (void *)tole_qi, (void *)tole_addref, (void *)tole_release, (void *)tole_setsite };

typedef HRESULT (WINAPI *fn_PVToStrVec)(const PROPVARIANT *, PWSTR *, ULONG, ULONG *);

static void test_rev617_fixes(void)
{
    /* H1 + M2: hlink synchronous bind */
    HMODULE hhl = GetModuleHandleA("hlink.dll");
    fn_HlinkCreateFromMoniker pCreate = hhl ? (fn_HlinkCreateFromMoniker)(void *)GetProcAddress(hhl, "HlinkCreateFromMoniker") : NULL;
    if (pCreate && pCreate(&g_hl_mk, NULL, L"test", NULL, 0, NULL, &IID_IHlink, (void **)&g_hl_link) == S_OK && g_hl_link &&
        CreateBindCtx(0, &g_hl_caller_bc) == S_OK) {
        g_hl_mk_mode = 1; g_hl_async_bsc = NULL; g_hl_target_nav_calls = 0; g_hl_onnav_calls = 0;
        HRESULT hr = IHlink_Navigate(g_hl_link, 0, g_hl_caller_bc, &g_hl_bsc, &g_hl_bc);
        CHECK(hr == S_OK, "H1 sync Navigate hr=%#lx", hr);
        CHECK(g_hl_target_nav_calls == 1, "H1 IHlinkTarget::Navigate once, not again after the bind (%d)", g_hl_target_nav_calls);
        CHECK(g_hl_onnav_calls == 0, "Win11: StdHlink::Navigate does not call OnNavigateHlink directly (%d)", g_hl_onnav_calls);
        CHECK(g_hl_reentrant_hr == E_UNEXPECTED, "M2 Navigate reentered during the bind -> E_UNEXPECTED (%#lx)", g_hl_reentrant_hr);
        if (g_hl_async_bsc) { IBindStatusCallback_Release(g_hl_async_bsc); g_hl_async_bsc = NULL; }
        CHECK(g_hl_bc_refs == 1 && g_hl_bsc_refs == 1, "H1 refs released bc=%ld bsc=%ld", g_hl_bc_refs, g_hl_bsc_refs);

        g_hl_mk_mode = 2; g_hl_bsc_start_calls = 0; g_hl_onnav_calls = 0;
        hr = IHlink_Navigate(g_hl_link, 0, g_hl_caller_bc, &g_hl_bsc, &g_hl_bc);
        CHECK(hr == S_OK, "H1 BindToStorage fallback Navigate hr=%#lx (claim released after the sync bind)", hr);
        CHECK(g_hl_bsc_start_calls == 1, "H1 BindToStorage fallback reaches the caller's IBindStatusCallback (%d)", g_hl_bsc_start_calls);
        CHECK(g_hl_onnav_calls == 0, "Win11: BindToStorage fallback does not call OnNavigateHlink directly (%d)", g_hl_onnav_calls);
        if (g_hl_async_bsc) { IBindStatusCallback_Release(g_hl_async_bsc); g_hl_async_bsc = NULL; }
        CHECK(g_hl_bc_refs == 1 && g_hl_bsc_refs == 1, "H1 fallback refs released bc=%ld bsc=%ld", g_hl_bc_refs, g_hl_bsc_refs);
        g_hl_mk_mode = 0;
    }
    if (g_hl_link) { IHlink_Release(g_hl_link); g_hl_link = NULL; }
    if (g_hl_caller_bc) { IBindCtx_Release(g_hl_caller_bc); g_hl_caller_bc = NULL; }

    /* H2: no control <-> client site cycle without a window; a replaced control lets go of its site */
    HMODULE hatl = GetModuleHandleA("atl.dll");
    fn_AtlAxAttachControl pAttach = hatl ? (fn_AtlAxAttachControl)(void *)GetProcAddress(hatl, "AtlAxAttachControl") : NULL;
    if (pAttach) {
        TestOle a = { tole_vtbl, 1, NULL }, b = { tole_vtbl, 1, NULL };
        IUnknown *cont = NULL;
        CHECK(pAttach((IUnknown *)&a, NULL, &cont) == S_FALSE && cont, "H2 AtlAxAttachControl(ctrl, NULL) -> S_FALSE");
        CHECK(a.site == NULL, "H2 no client site set without a window");
        if (cont) IUnknown_Release(cont);
        CHECK(a.refs == 1, "H2 control released with its windowless host (refs=%ld)", a.refs);

        HWND hwnd = CreateWindowExW(0, L"AtlAxWin", L"", 0, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
        CHECK(hwnd != NULL, "H2 empty AtlAxWin window");
        if (hwnd) {
            cont = NULL;
            CHECK(pAttach((IUnknown *)&a, hwnd, &cont) == S_OK && a.site != NULL, "H2 attach A: client site set");
            if (cont) IUnknown_Release(cont);
            cont = NULL;
            CHECK(pAttach((IUnknown *)&b, hwnd, &cont) == S_OK && b.site != NULL, "H2 attach B on the same window");
            if (cont) IUnknown_Release(cont);
            CHECK(a.site == NULL && a.refs == 1, "H2 replaced control A let go of its site and was released (refs=%ld)", a.refs);
            DestroyWindow(hwnd);
            CHECK(b.site == NULL && b.refs == 1, "H2 WM_NCDESTROY releases B (refs=%ld)", b.refs);
        }
    }

    /* M1: a VT_ARRAY|VT_BSTR whose SAFEARRAY has no data is rejected without leaving it locked */
    HMODULE hp = GetModuleHandleA("propsys.dll");
    fn_PVToStrVec pToVec = hp ? (fn_PVToStrVec)(void *)GetProcAddress(hp, "PropVariantToStringVector") : NULL;
    if (pToVec) {
        SAFEARRAY *psa = NULL;
        CHECK(SafeArrayAllocDescriptor(1, &psa) == S_OK && psa, "M1 SafeArrayAllocDescriptor");
        if (psa) {
            psa->cbElements = sizeof(BSTR);
            psa->fFeatures = FADF_BSTR;
            psa->rgsabound[0].cElements = 2;
            PROPVARIANT pv;
            PWSTR out[2] = { NULL, NULL };
            ULONG n = 99;
            memset(&pv, 0, sizeof(pv));
            pv.vt = VT_ARRAY | VT_BSTR;
            pv.parray = psa;
            CHECK(pToVec(&pv, out, 2, &n) == E_INVALIDARG && psa->cLocks == 0, "M1 no-data SAFEARRAY -> E_INVALIDARG, unlocked (cLocks=%lu)", psa->cLocks);
            CHECK(SafeArrayDestroyDescriptor(psa) == S_OK, "M1 SafeArrayDestroyDescriptor after the failure");
        }
        SAFEARRAY *real = SafeArrayCreateVector(VT_BSTR, 0, 1);
        if (real) {
            PROPVARIANT pv;
            ULONG n = 99;
            memset(&pv, 0, sizeof(pv));
            pv.vt = VT_ARRAY | VT_BSTR;
            pv.parray = real;
            CHECK(pToVec(&pv, NULL, 0, &n) == S_OK && n == 0 && real->cLocks == 0, "M1 PropVariantToStringVector(crgsz=0) -> S_OK");
            SafeArrayDestroy(real);
        }
    }
}

int main(void)
{
    CoInitialize(NULL);
    test_imm32_imcc();
    test_setupapi_custom_devinfo();
    test_version_query_semantics();
    test_pdh_counter_info();
    test_wts_session_info();
    test_shcore_windowtitle_appid();
    test_propsys_safearray_strings();
    test_winhttp_cbt_errors();
    test_netprofm_shared_refs();
    test_hlink_async_navigate();
    test_atl_ax_webbrowser();
    test_rev617_fixes();
    CoUninitialize();

    printf("sys_net_misc_617: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) printf("SYS_NET_MISC_617 OK\n");
    return g_fail ? 1 : 0;
}
