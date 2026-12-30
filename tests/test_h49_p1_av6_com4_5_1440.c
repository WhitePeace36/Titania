/*
 * Dual-arch regression test for Bug Hunt 49 Wave 6:
 *   - H49-AV-06: locked STL OOM guards across 16 zero-open-OOM files
 *     (credman, shelllink, shfileinfo, shlwapi_misc, ktm, resutils,
 *      thread_profiling, user32_mag_desk_ime_ext, winusb, mscoree,
 *      mfdxgi, video_device_handles, crypto_capi_rsa, crypto_ssl,
 *      mssign32, mm_drivers)
 *   - H49-COM-05: chained-SEH-rearming D3D12Staging::destroy & DxgiBuffer::~DxgiBuffer
 */
#define CINTERFACE
#define COBJMACROS
#define INITGUID
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#include <windows.h>
#include <initguid.h>
#include <objbase.h>
#include <shlobj.h>
#include <shlwapi.h>
#include <wincrypt.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { \
        g_fail++; \
        fprintf(stderr, "FAIL [%s:%d]: " fmt " (gle=%lu)\n", __func__, __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
        fflush(stderr); \
    } \
} while (0)

/* ---- Chained-SEH VEH + setjmp/longjmp harness (x86_64 + i386) ---- */
#define EXC_H49_1 0xE0490001u
#define EXC_H49_2 0xE0490002u

static jmp_buf g_seh_jb;
static volatile LONG g_seh_armed = 0;
static volatile LONG g_seh_hits = 0;
static DWORD g_seh_tid = 0;

static LONG CALLBACK h49_veh(EXCEPTION_POINTERS *ep)
{
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (code != EXC_H49_1 && code != EXC_H49_2) return EXCEPTION_CONTINUE_SEARCH;
    if (GetCurrentThreadId() != g_seh_tid) return EXCEPTION_CONTINUE_SEARCH;
    if (!InterlockedCompareExchange(&g_seh_armed, 0, 0)) return EXCEPTION_CONTINUE_SEARCH;
    InterlockedIncrement(&g_seh_hits);
    longjmp(g_seh_jb, 1);
}

#define RUN_CATCH(caught_var, stmt) do { \
    caught_var = 0; \
    InterlockedExchange(&g_seh_hits, 0); \
    g_seh_tid = GetCurrentThreadId(); \
    if (!setjmp(g_seh_jb)) { \
        InterlockedExchange(&g_seh_armed, 1); \
        stmt; \
    } else { \
        caught_var = 1; \
    } \
    InterlockedExchange(&g_seh_armed, 0); \
} while (0)

/* ---- 1. credman (advapi32) ---- */
typedef struct {
    LPWSTR Keyword;
    DWORD Flags;
    DWORD ValueSize;
    LPBYTE Value;
} CRED_ATTR_W;

typedef struct {
    DWORD Flags;
    DWORD Type;
    LPWSTR TargetName;
    LPWSTR Comment;
    FILETIME LastWritten;
    DWORD CredentialBlobSize;
    LPBYTE CredentialBlob;
    DWORD Persist;
    DWORD AttributeCount;
    CRED_ATTR_W *Attributes;
    LPWSTR TargetAlias;
    LPWSTR UserName;
} CRED_W;

static void test_credman(void)
{
    HMODULE adv = LoadLibraryA("advapi32.dll");
    CHECK(adv != NULL, "load advapi32");
    if (!adv) return;

    typedef BOOL (WINAPI *pCredWriteW)(CRED_W *, DWORD);
    typedef BOOL (WINAPI *pCredReadW)(LPCWSTR, DWORD, DWORD, CRED_W **);
    typedef BOOL (WINAPI *pCredEnumW)(LPCWSTR, DWORD, DWORD *, CRED_W ***);
    typedef BOOL (WINAPI *pCredDeleteW)(LPCWSTR, DWORD, DWORD);
    typedef void (WINAPI *pCredFree)(PVOID);

    pCredWriteW fnWrite = (pCredWriteW)GetProcAddress(adv, "CredWriteW");
    pCredReadW fnRead = (pCredReadW)GetProcAddress(adv, "CredReadW");
    pCredEnumW fnEnum = (pCredEnumW)GetProcAddress(adv, "CredEnumerateW");
    pCredDeleteW fnDelete = (pCredDeleteW)GetProcAddress(adv, "CredDeleteW");
    pCredFree fnFree = (pCredFree)GetProcAddress(adv, "CredFree");
    CHECK(fnWrite && fnRead && fnEnum && fnDelete && fnFree, "credman exports");
    if (!fnWrite || !fnRead || !fnEnum || !fnDelete || !fnFree) return;

    WCHAR target[64];
    swprintf(target, 64, L"TitaniaH49Test_%lu", (unsigned long)GetCurrentProcessId());
    BYTE secret[] = { 'h', '4', '9', '_', 's', 'e', 'c', 'r', 'e', 't' };
    BYTE attr_val[] = { 1, 2, 3, 4 };
    CRED_ATTR_W attr = { L"H49Attr", 0, sizeof(attr_val), attr_val };

    CRED_W c;
    memset(&c, 0, sizeof(c));
    c.Type = 1; /* CRED_TYPE_GENERIC */
    c.TargetName = target;
    c.Comment = L"H49 comment";
    c.UserName = L"h49user";
    c.CredentialBlobSize = sizeof(secret);
    c.CredentialBlob = secret;
    c.Persist = 1; /* CRED_PERSIST_SESSION */
    c.AttributeCount = 1;
    c.Attributes = &attr;

    CHECK(fnWrite(&c, 0), "CredWriteW session");

    CRED_W *out = NULL;
    CHECK(fnRead(target, 1, 0, &out) && out != NULL, "CredReadW");
    if (out) {
        CHECK(out->CredentialBlobSize == sizeof(secret) && memcmp(out->CredentialBlob, secret, sizeof(secret)) == 0,
              "CredReadW blob matches");
        CHECK(out->AttributeCount == 1, "CredReadW attr count");
        fnFree(out);
    }

    DWORD count = 0;
    CRED_W **list = NULL;
    CHECK(fnEnum(target, 0, &count, &list) && count >= 1 && list != NULL, "CredEnumerateW");
    if (list) fnFree(list);

    CHECK(fnDelete(target, 1, 0), "CredDeleteW");
}

/* ---- 2. shelllink ---- */
static void test_shelllink(void)
{
    IShellLinkW *sl = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_ShellLink, NULL, CLSCTX_INPROC_SERVER, &IID_IShellLinkW, (void **)&sl);
    CHECK(SUCCEEDED(hr) && sl != NULL, "CoCreateInstance ShellLink hr=%08lx", (unsigned long)hr);
    if (!sl) return;

    CHECK(SUCCEEDED(IShellLinkW_SetPath(sl, L"C:\\Windows\\notepad.exe")), "SetPath");
    CHECK(SUCCEEDED(IShellLinkW_SetDescription(sl, L"H49 Link Desc")), "SetDescription");
    CHECK(SUCCEEDED(IShellLinkW_SetArguments(sl, L"--h49")), "SetArguments");
    CHECK(SUCCEEDED(IShellLinkW_SetIconLocation(sl, L"C:\\Windows\\notepad.exe", 0)), "SetIconLocation");

    WCHAR buf[260] = { 0 };
    CHECK(SUCCEEDED(IShellLinkW_GetDescription(sl, buf, 260)) && wcscmp(buf, L"H49 Link Desc") == 0, "GetDescription");

    IShellLinkDataList *dl = NULL;
    hr = IShellLinkW_QueryInterface(sl, &IID_IShellLinkDataList, (void **)&dl);
    CHECK(SUCCEEDED(hr) && dl != NULL, "QI IShellLinkDataList");
    if (dl) {
        struct { DWORD cbSize; DWORD dwSignature; DWORD payload; } blk = { 12, 0xA0000099u, 0x12345678u };
        CHECK(SUCCEEDED(IShellLinkDataList_AddDataBlock(dl, &blk)), "AddDataBlock");
        void *copied = NULL;
        CHECK(SUCCEEDED(IShellLinkDataList_CopyDataBlock(dl, 0xA0000099u, &copied)) && copied != NULL, "CopyDataBlock");
        if (copied) LocalFree(copied);
        IShellLinkDataList_Release(dl);
    }

    IPersistStream *ps = NULL;
    hr = IShellLinkW_QueryInterface(sl, &IID_IPersistStream, (void **)&ps);
    CHECK(SUCCEEDED(hr) && ps != NULL, "QI IPersistStream");
    if (ps) {
        IStream *stm = NULL;
        hr = CreateStreamOnHGlobal(NULL, TRUE, &stm);
        CHECK(SUCCEEDED(hr) && stm != NULL, "CreateStreamOnHGlobal");
        if (stm) {
            CHECK(SUCCEEDED(IPersistStream_Save(ps, stm, TRUE)), "IPersistStream::Save");
            LARGE_INTEGER zero = { { 0, 0 } };
            IStream_Seek(stm, zero, STREAM_SEEK_SET, NULL);
            CHECK(SUCCEEDED(IPersistStream_Load(ps, stm)), "IPersistStream::Load");
            IStream_Release(stm);
        }
        IPersistStream_Release(ps);
    }

    IShellLinkW_Release(sl);
}

/* ---- 3. shfileinfo ---- */
static void test_shfileinfo(void)
{
    SHFILEINFOW sfi;
    memset(&sfi, 0, sizeof(sfi));
    DWORD_PTR r1 = SHGetFileInfoW(L"sample.txt", FILE_ATTRIBUTE_NORMAL, &sfi, sizeof(sfi),
                                  SHGFI_USEFILEATTRIBUTES | SHGFI_SYSICONINDEX | SHGFI_TYPENAME | SHGFI_DISPLAYNAME);
    CHECK(r1 != 0 && sfi.szTypeName[0] != 0 && sfi.szDisplayName[0] != 0, "SHGetFileInfoW .txt");

    memset(&sfi, 0, sizeof(sfi));
    DWORD_PTR r2 = SHGetFileInfoW(L"app.exe", FILE_ATTRIBUTE_NORMAL, &sfi, sizeof(sfi),
                                  SHGFI_USEFILEATTRIBUTES | SHGFI_SYSICONINDEX | SHGFI_TYPENAME);
    CHECK(r2 != 0 && sfi.szTypeName[0] != 0, "SHGetFileInfoW .exe");
}

/* ---- 4. shlwapi_misc ---- */
static void test_shlwapi_misc(void)
{
    HMODULE sh = LoadLibraryA("shlwapi.dll");
    CHECK(sh != NULL, "load shlwapi");
    if (!sh) return;

    typedef HANDLE (WINAPI *pSHAllocShared)(const void *, DWORD, DWORD);
    typedef void *(WINAPI *pSHLockShared)(HANDLE, DWORD);
    typedef BOOL (WINAPI *pSHUnlockShared)(void *);
    typedef BOOL (WINAPI *pSHFreeShared)(HANDLE, DWORD);

    pSHAllocShared fnAlloc = (pSHAllocShared)GetProcAddress(sh, "SHAllocShared");
    pSHLockShared fnLock = (pSHLockShared)GetProcAddress(sh, "SHLockShared");
    pSHUnlockShared fnUnlock = (pSHUnlockShared)GetProcAddress(sh, "SHUnlockShared");
    pSHFreeShared fnFree = (pSHFreeShared)GetProcAddress(sh, "SHFreeShared");
    CHECK(fnAlloc && fnLock && fnUnlock && fnFree, "shlwapi shared exports");
    if (!fnAlloc || !fnLock || !fnUnlock || !fnFree) return;

    DWORD pid = GetCurrentProcessId();
    const char payload[] = "H49_SHARED_DATA";
    HANDLE h = fnAlloc(payload, (DWORD)sizeof(payload), pid);
    CHECK(h != NULL, "SHAllocShared");
    if (h) {
        void *p = fnLock(h, pid);
        CHECK(p != NULL && memcmp(p, payload, sizeof(payload)) == 0, "SHLockShared");
        if (p) CHECK(fnUnlock(p), "SHUnlockShared");
        CHECK(fnFree(h, pid), "SHFreeShared");
    }
}

/* ---- 5. ktm (ktmw32) ---- */
static void test_ktm(void)
{
    HMODULE ktm = LoadLibraryA("ktmw32.dll");
    CHECK(ktm != NULL, "load ktmw32");
    if (!ktm) return;

    typedef HANDLE (WINAPI *pCreateTM)(void *, LPWSTR, ULONG, ULONG);
    typedef HANDLE (WINAPI *pCreateRM)(void *, GUID *, DWORD, HANDLE, LPWSTR);
    typedef HANDLE (WINAPI *pCreateTx)(void *, GUID *, DWORD, DWORD, DWORD, DWORD, LPWSTR);
    typedef HANDLE (WINAPI *pCreateEn)(void *, HANDLE, HANDLE, DWORD, DWORD, void *);
    typedef BOOL (WINAPI *pGetTxInfo)(HANDLE, DWORD *, DWORD *, DWORD *, DWORD *, DWORD, LPWSTR);
    typedef BOOL (WINAPI *pCommitTx)(HANDLE);
    typedef BOOL (WINAPI *pGetNotifRM)(HANDLE, void *, ULONG, DWORD, ULONG *);

    pCreateTM fnCreateTM = (pCreateTM)GetProcAddress(ktm, "CreateTransactionManager");
    pCreateRM fnCreateRM = (pCreateRM)GetProcAddress(ktm, "CreateResourceManager");
    pCreateTx fnCreateTx = (pCreateTx)GetProcAddress(ktm, "CreateTransaction");
    pCreateEn fnCreateEn = (pCreateEn)GetProcAddress(ktm, "CreateEnlistment");
    pGetTxInfo fnGetTxInfo = (pGetTxInfo)GetProcAddress(ktm, "GetTransactionInformation");
    pCommitTx fnCommitTx = (pCommitTx)GetProcAddress(ktm, "CommitTransaction");
    pGetNotifRM fnGetNotif = (pGetNotifRM)GetProcAddress(ktm, "GetNotificationResourceManager");
    CHECK(fnCreateTM && fnCreateRM && fnCreateTx && fnCreateEn && fnGetTxInfo && fnCommitTx && fnGetNotif, "ktm exports");
    if (!fnCreateTM || !fnCreateRM || !fnCreateTx || !fnCreateEn || !fnGetTxInfo || !fnCommitTx || !fnGetNotif) return;

    HANDLE hTM = fnCreateTM(NULL, NULL, 1 /* TRANSACTION_MANAGER_VOLATILE */, 0);
    CHECK(hTM != INVALID_HANDLE_VALUE && hTM != NULL, "CreateTransactionManager");
    HANDLE hRM = hTM != INVALID_HANDLE_VALUE ? fnCreateRM(NULL, NULL, 1 /* RESOURCE_MANAGER_VOLATILE */, hTM, L"H49RM") : INVALID_HANDLE_VALUE;
    CHECK(hRM != INVALID_HANDLE_VALUE && hRM != NULL, "CreateResourceManager");
    HANDLE hTx = fnCreateTx(NULL, NULL, 0, 0, 0, 0, L"H49TxDesc");
    CHECK(hTx != INVALID_HANDLE_VALUE && hTx != NULL, "CreateTransaction");

    if (hTx != INVALID_HANDLE_VALUE) {
        DWORD outcome = 0;
        WCHAR desc[64] = { 0 };
        CHECK(fnGetTxInfo(hTx, &outcome, NULL, NULL, NULL, 64, desc) && wcscmp(desc, L"H49TxDesc") == 0,
              "GetTransactionInformation desc");
    }

    HANDLE hEn = INVALID_HANDLE_VALUE;
    if (hRM != INVALID_HANDLE_VALUE && hTx != INVALID_HANDLE_VALUE) {
        hEn = fnCreateEn(NULL, hRM, hTx, 0x00000004u /* NOTIFY_COMMIT */, 0, (void *)(uintptr_t)0x4949u);
        CHECK(hEn != INVALID_HANDLE_VALUE && hEn != NULL, "CreateEnlistment");
    }

    if (hTx != INVALID_HANDLE_VALUE) {
        CHECK(fnCommitTx(hTx), "CommitTransaction");
    }
    if (hRM != INVALID_HANDLE_VALUE && hEn != INVALID_HANDLE_VALUE) {
        BYTE nbuf[64] = { 0 };
        ULONG ret_len = 0;
        CHECK(fnGetNotif(hRM, nbuf, sizeof(nbuf), 500, &ret_len) && ret_len > 0, "GetNotificationResourceManager commit");
    }

    if (hEn != INVALID_HANDLE_VALUE) CloseHandle(hEn);
    if (hTx != INVALID_HANDLE_VALUE) CloseHandle(hTx);
    if (hRM != INVALID_HANDLE_VALUE) CloseHandle(hRM);
    if (hTM != INVALID_HANDLE_VALUE) CloseHandle(hTM);
}

/* ---- 6. resutils ---- */
typedef struct {
    HANDLE hThread;
    BOOL Terminate;
} CLUS_WORKER_T;

static volatile LONG g_clus_ran = 0;
static DWORD WINAPI clus_worker_fn(CLUS_WORKER_T *w, void *param)
{
    (void)w;
    InterlockedExchange(&g_clus_ran, (LONG)(intptr_t)param);
    return 0;
}

static void test_resutils(void)
{
    HMODULE ru = LoadLibraryA("resutils.dll");
    CHECK(ru != NULL, "load resutils");
    if (!ru) return;

    typedef DWORD (WINAPI *pCreate)(CLUS_WORKER_T *, DWORD (WINAPI *)(CLUS_WORKER_T *, void *), void *);
    typedef BOOL (WINAPI *pCheck)(CLUS_WORKER_T *);
    typedef void (WINAPI *pTerm)(CLUS_WORKER_T *);

    pCreate fnCreate = (pCreate)GetProcAddress(ru, "ClusWorkerCreate");
    pCheck fnCheck = (pCheck)GetProcAddress(ru, "ClusWorkerCheckTerminate");
    pTerm fnTerm = (pTerm)GetProcAddress(ru, "ClusWorkerTerminate");
    CHECK(fnCreate && fnCheck && fnTerm, "resutils exports");
    if (!fnCreate || !fnCheck || !fnTerm) return;

    CLUS_WORKER_T w = { NULL, FALSE };
    InterlockedExchange(&g_clus_ran, 0);
    DWORD rc = fnCreate(&w, clus_worker_fn, (void *)(intptr_t)49);
    CHECK(rc == ERROR_SUCCESS && w.hThread != NULL, "ClusWorkerCreate rc=%lu", (unsigned long)rc);
    if (rc == ERROR_SUCCESS) {
        (void)fnCheck(&w);
        fnTerm(&w);
        CHECK(InterlockedCompareExchange(&g_clus_ran, 0, 0) == 49, "ClusWorker ran");
    }
}

/* ---- 7. thread_profiling ---- */
typedef struct {
    WORD Size;
    BYTE Version, HwCountersCount;
    DWORD ContextSwitchCount;
    uint64_t WaitReasonBitMap;
    uint64_t CycleTime;
    DWORD RetryCount, Reserved;
    struct { DWORD Type, Reserved; uint64_t Value; } HwCounters[16];
} PERF_DATA_T;

static void test_thread_profiling(void)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    typedef DWORD (WINAPI *pEnable)(HANDLE, DWORD, DWORD64, HANDLE *);
    typedef DWORD (WINAPI *pDisable)(HANDLE);
    typedef DWORD (WINAPI *pQuery)(HANDLE, BOOLEAN *);
    typedef DWORD (WINAPI *pRead)(HANDLE, DWORD, PERF_DATA_T *);

    pEnable fnEn = (pEnable)GetProcAddress(k32, "EnableThreadProfiling");
    pDisable fnDis = (pDisable)GetProcAddress(k32, "DisableThreadProfiling");
    pQuery fnQ = (pQuery)GetProcAddress(k32, "QueryThreadProfiling");
    pRead fnRd = (pRead)GetProcAddress(k32, "ReadThreadProfilingData");
    CHECK(fnEn && fnDis && fnQ && fnRd, "thread_profiling exports");
    if (!fnEn || !fnDis || !fnQ || !fnRd) return;

    HANDLE hProf = NULL;
    DWORD rc = fnEn(GetCurrentThread(), 1 /* THREAD_PROFILING_FLAG_DISPATCH */, 0, &hProf);
    CHECK(rc == ERROR_SUCCESS && hProf != NULL, "EnableThreadProfiling rc=%lu", (unsigned long)rc);
    if (rc == ERROR_SUCCESS) {
        BOOLEAN enabled = FALSE;
        CHECK(fnQ(GetCurrentThread(), &enabled) == ERROR_SUCCESS && enabled == TRUE, "QueryThreadProfiling enabled");
        PERF_DATA_T pd;
        memset(&pd, 0, sizeof(pd));
        pd.Size = sizeof(pd);
        pd.Version = 1;
        CHECK(fnRd(hProf, 1, &pd) == ERROR_SUCCESS, "ReadThreadProfilingData");
        CHECK(fnDis(hProf) == ERROR_SUCCESS, "DisableThreadProfiling");
        enabled = TRUE;
        CHECK(fnQ(GetCurrentThread(), &enabled) == ERROR_SUCCESS && enabled == FALSE, "QueryThreadProfiling disabled");
    }
}

/* ---- 8. user32_mag_desk_ime_ext ---- */
typedef struct {
    void *rgReasons;
    int cReasons;
    int cReasonCapacity;
    int cMaxReasons;
} REASONDATA_T;

typedef struct {
    HWND hWnd;
    WORD year, month, day, hour, min, sec;
    UINT wVersion;
    WCHAR szDescription[50];
    WCHAR szName[80];
    WCHAR szOptions[30];
} IMEPROW_T;

static void test_user32_mag_desk_ime_ext(void)
{
    HMODULE u32 = GetModuleHandleA("user32.dll");
    typedef BOOL (WINAPI *pMakeTSF)(DWORD);
    typedef BOOL (WINAPI *pRemTSF)(DWORD);
    typedef BOOL (WINAPI *pIsTSF)(DWORD);
    typedef BOOL (WINAPI *pBuildReasons)(REASONDATA_T *, BOOL, BOOL);
    typedef void (WINAPI *pDestroyReasons)(REASONDATA_T *);
    typedef BOOL (WINAPI *pSetMirror)(HWND, BOOL);
    typedef BOOL (WINAPI *pSetLens)(HWND, DWORD, const void *, SIZE_T);
    typedef BOOL (WINAPI *pGetLens)(HWND, DWORD, void *, SIZE_T);
    typedef BOOL (WINAPI *pSetIMEW)(HWND, const IMEPROW_T *);
    typedef BOOL (WINAPI *pGetIMEW)(HWND, IMEPROW_T *);
    typedef BOOL (WINAPI *pLockWS)(HWINSTA);
    typedef BOOL (WINAPI *pUnlockWS)(HWINSTA);

    pMakeTSF fnMakeTSF = (pMakeTSF)GetProcAddress(u32, "MakeThreadTSFEventAware");
    pRemTSF fnRemTSF = (pRemTSF)GetProcAddress(u32, "RemoveThreadTSFEventAwareness");
    pIsTSF fnIsTSF = (pIsTSF)GetProcAddress(u32, "IsThreadTSFEventAware");
    pBuildReasons fnBuild = (pBuildReasons)GetProcAddress(u32, "BuildReasonArray");
    pDestroyReasons fnDestroy = (pDestroyReasons)GetProcAddress(u32, "DestroyReasons");
    pSetMirror fnMirror = (pSetMirror)GetProcAddress(u32, "SetMirrorRendering");
    pSetLens fnSetLens = (pSetLens)GetProcAddress(u32, "SetMagnificationLensCtxInformation");
    pGetLens fnGetLens = (pGetLens)GetProcAddress(u32, "GetMagnificationLensCtxInformation");
    pSetIMEW fnSetIME = (pSetIMEW)GetProcAddress(u32, "IMPSetIMEW");
    pGetIMEW fnGetIME = (pGetIMEW)GetProcAddress(u32, "IMPGetIMEW");
    pLockWS fnLockWS = (pLockWS)GetProcAddress(u32, "LockWindowStation");
    pUnlockWS fnUnlockWS = (pUnlockWS)GetProcAddress(u32, "UnlockWindowStation");

    CHECK(fnMakeTSF && fnRemTSF && fnIsTSF && fnBuild && fnDestroy && fnMirror && fnSetLens && fnGetLens && fnSetIME && fnGetIME,
          "user32_mag_desk_ime_ext exports");

    DWORD tid = GetCurrentThreadId();
    if (fnMakeTSF && fnIsTSF && fnRemTSF) {
        CHECK(fnMakeTSF(tid), "MakeThreadTSFEventAware");
        CHECK(fnIsTSF(tid) == TRUE, "IsThreadTSFEventAware TRUE");
        CHECK(fnRemTSF(tid), "RemoveThreadTSFEventAwareness");
        CHECK(fnIsTSF(tid) == FALSE, "IsThreadTSFEventAware FALSE");
    }

    if (fnBuild && fnDestroy) {
        REASONDATA_T rd;
        memset(&rd, 0, sizeof(rd));
        CHECK(fnBuild(&rd, TRUE, FALSE) && rd.cReasons > 0 && rd.rgReasons != NULL, "BuildReasonArray");
        fnDestroy(&rd);
        CHECK(rd.rgReasons == NULL && rd.cReasons == 0, "DestroyReasons");
    }

    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H49U32Cls";
    RegisterClassW(&wc);
    HWND hwnd = CreateWindowExW(0, L"H49U32Cls", L"H49", WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, NULL, NULL, wc.hInstance, NULL);
    CHECK(hwnd != NULL, "CreateWindowExW");
    if (hwnd) {
        if (fnMirror) {
            CHECK(fnMirror(hwnd, TRUE), "SetMirrorRendering TRUE");
            CHECK(fnMirror(hwnd, FALSE), "SetMirrorRendering FALSE");
        }
        if (fnSetLens && fnGetLens) {
            DWORD smooth_in = 1, smooth_out = 0;
            CHECK(fnSetLens(hwnd, 5 /* MAG_CTX_SMOOTHING */, &smooth_in, sizeof(DWORD)), "SetMagnificationLensCtxInformation");
            CHECK(fnGetLens(hwnd, 5, &smooth_out, sizeof(DWORD)) && smooth_out == 1, "GetMagnificationLensCtxInformation");
        }
        if (fnSetIME && fnGetIME) {
            IMEPROW_T in_ime, out_ime;
            memset(&in_ime, 0, sizeof(in_ime));
            memset(&out_ime, 0, sizeof(out_ime));
            wcscpy(in_ime.szName, L"H49IME");
            CHECK(fnSetIME(hwnd, &in_ime), "IMPSetIMEW");
            CHECK(fnGetIME(hwnd, &out_ime) && wcscmp(out_ime.szName, L"H49IME") == 0, "IMPGetIMEW");
        }
        DestroyWindow(hwnd);
    }
    UnregisterClassW(L"H49U32Cls", wc.hInstance);

    if (fnLockWS && fnUnlockWS) {
        HWINSTA ws = GetProcessWindowStation();
        if (ws) {
            CHECK(fnLockWS(ws), "LockWindowStation");
            CHECK(fnUnlockWS(ws), "UnlockWindowStation");
        }
    }
}

/* ---- 9. winusb ---- */
static void test_winusb(void)
{
    HMODULE wu = LoadLibraryA("winusb.dll");
    CHECK(wu != NULL, "load winusb");
    if (!wu) return;

    typedef BOOL (WINAPI *pFree)(void *);
    typedef BOOL (WINAPI *pInit)(HANDLE, void **);
    typedef void *(WINAPI *pParse)(void *, ULONG, void *, LONG);

    pFree fnFree = (pFree)GetProcAddress(wu, "WinUsb_Free");
    pInit fnInit = (pInit)GetProcAddress(wu, "WinUsb_Initialize");
    pParse fnParse = (pParse)GetProcAddress(wu, "WinUsb_ParseDescriptors");
    CHECK(fnFree && fnInit && fnParse, "winusb exports");
    if (!fnFree || !fnInit || !fnParse) return;

    CHECK(fnFree(NULL) == TRUE, "WinUsb_Free(NULL)");
    void *iface = (void *)(uintptr_t)0x1234u;
    CHECK(fnInit(INVALID_HANDLE_VALUE, &iface) == FALSE && iface == NULL, "WinUsb_Initialize invalid handle");

    BYTE desc[18] = {
        9, 2, 18, 0, 1, 1, 0, 0x80, 50,
        9, 4, 0, 0, 0, 0xFF, 0, 0, 0
    };
    void *hit = fnParse(desc, sizeof(desc), desc, 4 /* INTERFACE */);
    CHECK(hit == desc + 9, "WinUsb_ParseDescriptors");
}

/* ---- 10. mscoree ---- */
static void test_mscoree(void)
{
    HMODULE mc = LoadLibraryA("mscoree.dll");
    if (!mc) {
        /* mscoree builtin is only active when .NET 4 is installed in the prefix; skip cleanly if absent */
        return;
    }
    typedef LONG (WINAPI *pVal)(void **, const WCHAR *);
    typedef void (WINAPI *pUnl)(void *);
    pVal fnVal = (pVal)GetProcAddress(mc, "_CorValidateImage");
    pUnl fnUnl = (pUnl)GetProcAddress(mc, "_CorImageUnloading");
    if (fnVal && fnUnl) {
        BYTE fake_pe[64];
        memset(fake_pe, 0, sizeof(fake_pe));
        fake_pe[0] = 'M'; fake_pe[1] = 'Z';
        void *base = fake_pe;
        CHECK(fnVal(&base, L"h49.dll") == 0, "_CorValidateImage");
        fnUnl(base);
    }
}

/* ---- 11. crypto_capi_rsa + crypto_ssl + mssign32 + mm_drivers ---- */
static void test_crypto_and_mm(void)
{
    /* CAPI 512-bit DSS keygen -> exercises dsa_small_cache under dss_param_lock */
    HCRYPTPROV prov = 0;
    if (CryptAcquireContextW(&prov, NULL, NULL, 3 /* PROV_DSS */, CRYPT_VERIFYCONTEXT)) {
        HCRYPTKEY hKey = 0;
        CHECK(CryptGenKey(prov, AT_SIGNATURE, (512u << 16) | CRYPT_EXPORTABLE, &hKey) && hKey != 0,
              "CryptGenKey 512-bit DSS");
        if (hKey) CryptDestroyKey(hKey);
        CryptReleaseContext(prov, 0);
    }

    /* ncrypt SslOpenProvider + SslCreateHandshakeHash -> exercises ssl_register */
    HMODULE nc = LoadLibraryA("ncrypt.dll");
    if (nc) {
        typedef LONG (WINAPI *pSslOpen)(ULONG_PTR *, const WCHAR *, DWORD);
        typedef LONG (WINAPI *pSslHash)(ULONG_PTR, ULONG_PTR *, DWORD, DWORD, DWORD);
        typedef LONG (WINAPI *pSslFree)(ULONG_PTR, DWORD);
        pSslOpen fnOpen = (pSslOpen)GetProcAddress(nc, "SslOpenProvider");
        pSslHash fnHash = (pSslHash)GetProcAddress(nc, "SslCreateHandshakeHash");
        pSslFree fnFree = (pSslFree)GetProcAddress(nc, "SslFreeObject");
        if (fnOpen && fnHash && fnFree) {
            ULONG_PTR hProv = 0, hHash = 0;
            CHECK(fnOpen(&hProv, NULL, 0) == 0 && hProv != 0, "SslOpenProvider");
            if (hProv) {
                CHECK(fnHash(hProv, &hHash, 0x0303, 0xC02F, 0) == 0 && hHash != 0, "SslCreateHandshakeHash");
                if (hHash) CHECK(fnFree(hHash, 0) == 0, "SslFreeObject hash");
                CHECK(fnFree(hProv, 0) == 0, "SslFreeObject prov");
            }
        }
    }

    /* mssign32 SignerFreeSignerContext(NULL) */
    HMODULE ms = LoadLibraryA("mssign32.dll");
    if (ms) {
        typedef HRESULT (WINAPI *pFreeCtx)(void *);
        pFreeCtx fnFreeCtx = (pFreeCtx)GetProcAddress(ms, "SignerFreeSignerContext");
        CHECK(fnFreeCtx && fnFreeCtx(NULL) == S_OK, "SignerFreeSignerContext(NULL)");
    }

    /* mm_drivers: mcicda DriverProc DRV_OPEN / DRV_CLOSE (exercises g_mci_audio_insts map) */
    HMODULE mci = LoadLibraryA("mcicda.dll");
    if (mci) {
        typedef LRESULT (WINAPI *pDrvProc)(DWORD_PTR, HANDLE, UINT, LPARAM, LPARAM);
        pDrvProc fnProc = (pDrvProc)GetProcAddress(mci, "DriverProc");
        if (fnProc) {
            LRESULT id = fnProc(0, NULL, 0x0003 /* DRV_OPEN */, 0, 0);
            CHECK(id != 0, "mcicda DRV_OPEN");
            if (id) CHECK(fnProc((DWORD_PTR)id, NULL, 0x0004 /* DRV_CLOSE */, 0, 0) == 1, "mcicda DRV_CLOSE");
        }
    }
}

/* ---- 12. mfdxgi + video_device_handles + H49-COM-05 chained-SEH ~D3D12Staging ---- */
static const GUID IID_ID3D12Device_T      = { 0x189819f1, 0x1db6, 0x4b57, { 0xbe, 0x54, 0x18, 0x21, 0x33, 0x9b, 0x85, 0xf7 } };
static const GUID IID_ID3D12Resource_T    = { 0x696442be, 0xa72e, 0x4059, { 0xbc, 0x79, 0x5b, 0x5c, 0x98, 0x04, 0x0f, 0xad } };
static const GUID IID_IMF2DBuffer_T       = { 0x7dc9d5f9, 0x9ed9, 0x44ec, { 0x9b, 0xbf, 0x06, 0x00, 0xbb, 0x58, 0x9f, 0xbb } };

typedef struct { UINT Type, CPUPageProperty, MemoryPoolPreference, CreationNodeMask, VisibleNodeMask; } D12_HEAP_PROPS;
typedef struct {
    UINT Dimension;
    uint64_t Alignment;
    uint64_t Width;
    UINT Height;
    uint16_t DepthOrArraySize, MipLevels;
    UINT Format, SampleCount, SampleQuality, Layout, Flags;
} D12_RES_DESC;
typedef struct { UINT Format, Width, Height, Depth, RowPitch; } D12_SUBRES_FP;
typedef struct { uint64_t Offset; D12_SUBRES_FP Footprint; } D12_PLACED_FP;

typedef struct MockD12Obj {
    const void *const *vtbl;
    volatile LONG refs;
    volatile LONG rel_calls;
    DWORD raise_code;
    uint64_t fence_val;
    BYTE buf_mem[1024];
} MockD12Obj;

static MockD12Obj g_mdev, g_mres, g_mq, g_malloc, g_mlist, g_mfence, g_mrb, g_mup;

static HRESULT WINAPI m_qi(MockD12Obj *self, REFIID riid, void **out)
{
    (void)riid;
    *out = self;
    InterlockedIncrement(&self->refs);
    return S_OK;
}
static ULONG WINAPI m_addref(MockD12Obj *self)
{
    return (ULONG)InterlockedIncrement(&self->refs);
}
static ULONG WINAPI m_release(MockD12Obj *self)
{
    InterlockedIncrement(&self->rel_calls);
    LONG r = InterlockedDecrement(&self->refs);
    DWORD code = self->raise_code;
    if (code) {
        self->raise_code = 0; /* fire once */
        RaiseException(code, 0, 0, NULL);
    }
    return (ULONG)r;
}
static HRESULT WINAPI m_stub_hr(MockD12Obj *self) { (void)self; return S_OK; }

/* ID3D12Resource methods */
static HRESULT WINAPI mres_GetDevice(MockD12Obj *self, REFIID riid, void **out)
{
    (void)self; (void)riid;
    *out = &g_mdev;
    InterlockedIncrement(&g_mdev.refs);
    return S_OK;
}
static HRESULT WINAPI mres_Map(MockD12Obj *self, UINT sub, const void *rng, void **pp)
{
    (void)sub; (void)rng;
    *pp = self->buf_mem;
    return S_OK;
}
static void WINAPI mres_Unmap(MockD12Obj *self, UINT sub, const void *rng)
{
    (void)self; (void)sub; (void)rng;
}
static D12_RES_DESC *WINAPI mres_GetDesc(MockD12Obj *self, D12_RES_DESC *out)
{
    (void)self;
    memset(out, 0, sizeof(*out));
    out->Dimension = 3; /* TEXTURE2D */
    out->Width = 4;
    out->Height = 4;
    out->DepthOrArraySize = 1;
    out->MipLevels = 1;
    out->Format = 87; /* DXGI_FORMAT_B8G8R8A8_UNORM */
    out->SampleCount = 1;
    return out;
}
static HRESULT WINAPI mres_GetHeapProps(MockD12Obj *self, D12_HEAP_PROPS *hp, UINT *flags)
{
    (void)self;
    memset(hp, 0, sizeof(*hp));
    hp->Type = 1; /* DEFAULT -> forces D3D12Staging creation */
    if (flags) *flags = 0;
    return S_OK;
}

/* ID3D12Device methods */
static HRESULT WINAPI mdev_CreateQueue(MockD12Obj *s, const void *d, REFIID r, void **out)
{ (void)s; (void)d; (void)r; *out = &g_mq; InterlockedIncrement(&g_mq.refs); return S_OK; }
static HRESULT WINAPI mdev_CreateAlloc(MockD12Obj *s, UINT t, REFIID r, void **out)
{ (void)s; (void)t; (void)r; *out = &g_malloc; InterlockedIncrement(&g_malloc.refs); return S_OK; }
static HRESULT WINAPI mdev_CreateList(MockD12Obj *s, UINT nm, UINT t, void *al, void *pso, REFIID r, void **out)
{ (void)s; (void)nm; (void)t; (void)al; (void)pso; (void)r; *out = &g_mlist; InterlockedIncrement(&g_mlist.refs); return S_OK; }
static HRESULT WINAPI mdev_CreateCommitted(MockD12Obj *s, const D12_HEAP_PROPS *hp, UINT hf, const D12_RES_DESC *rd, UINT st, const void *cv, REFIID r, void **out)
{
    (void)s; (void)hf; (void)rd; (void)st; (void)cv; (void)r;
    MockD12Obj *obj = (hp && hp->Type == 3) ? &g_mrb : &g_mup;
    *out = obj;
    InterlockedIncrement(&obj->refs);
    return S_OK;
}
static HRESULT WINAPI mdev_CreateFence(MockD12Obj *s, uint64_t initv, UINT fl, REFIID r, void **out)
{ (void)s; (void)initv; (void)fl; (void)r; *out = &g_mfence; InterlockedIncrement(&g_mfence.refs); return S_OK; }
static void WINAPI mdev_GetCopyableFootprints(MockD12Obj *s, const D12_RES_DESC *rd, UINT first, UINT num, uint64_t base,
                                              D12_PLACED_FP *fp, UINT *nrows, uint64_t *rowsz, uint64_t *total)
{
    (void)s; (void)rd; (void)first; (void)num; (void)base;
    if (fp) {
        memset(fp, 0, sizeof(*fp));
        fp->Footprint.Format = 87;
        fp->Footprint.Width = 4;
        fp->Footprint.Height = 4;
        fp->Footprint.Depth = 1;
        fp->Footprint.RowPitch = 256;
    }
    if (nrows) *nrows = 4;
    if (rowsz) *rowsz = 16;
    if (total) *total = 1024;
}

/* Queue / Alloc / List / Fence methods */
static void WINAPI mq_Exec(MockD12Obj *s, UINT n, void *const *lists) { (void)s; (void)n; (void)lists; }
static HRESULT WINAPI mq_Signal(MockD12Obj *s, MockD12Obj *fence, uint64_t val) { (void)s; if (fence) fence->fence_val = val; return S_OK; }
static HRESULT WINAPI mal_Reset(MockD12Obj *s) { (void)s; return S_OK; }
static HRESULT WINAPI mlist_Close(MockD12Obj *s) { (void)s; return S_OK; }
static HRESULT WINAPI mlist_Reset(MockD12Obj *s, void *a, void *p) { (void)s; (void)a; (void)p; return S_OK; }
static void WINAPI mlist_CopyTex(MockD12Obj *s, const void *dst, UINT x, UINT y, UINT z, const void *src, const void *box)
{ (void)s; (void)dst; (void)x; (void)y; (void)z; (void)src; (void)box; }
static uint64_t WINAPI mf_GetCompleted(MockD12Obj *s) { return s->fence_val; }
static HRESULT WINAPI mf_SetEvent(MockD12Obj *s, uint64_t v, HANDLE ev) { (void)s; (void)v; if (ev) SetEvent(ev); return S_OK; }

static const void *const g_v_res[16] = {
    (void *)m_qi, (void *)m_addref, (void *)m_release, (void *)m_stub_hr, (void *)m_stub_hr, (void *)m_stub_hr, (void *)m_stub_hr,
    (void *)mres_GetDevice, (void *)mres_Map, (void *)mres_Unmap, (void *)mres_GetDesc,
    (void *)m_stub_hr, (void *)m_stub_hr, (void *)m_stub_hr, (void *)mres_GetHeapProps, (void *)m_stub_hr
};
static const void *const g_v_dev[40] = {
    (void *)m_qi, (void *)m_addref, (void *)m_release, (void *)m_stub_hr, (void *)m_stub_hr, (void *)m_stub_hr, (void *)m_stub_hr, (void *)m_stub_hr,
    (void *)mdev_CreateQueue, (void *)mdev_CreateAlloc, (void *)m_stub_hr, (void *)m_stub_hr, (void *)mdev_CreateList,
    (void *)m_stub_hr, (void *)m_stub_hr, (void *)m_stub_hr, (void *)m_stub_hr, (void *)m_stub_hr, (void *)m_stub_hr, (void *)m_stub_hr,
    (void *)m_stub_hr, (void *)m_stub_hr, (void *)m_stub_hr, (void *)m_stub_hr, (void *)m_stub_hr, (void *)m_stub_hr, (void *)m_stub_hr,
    (void *)mdev_CreateCommitted,
    (void *)m_stub_hr, (void *)m_stub_hr, (void *)m_stub_hr, (void *)m_stub_hr, (void *)m_stub_hr, (void *)m_stub_hr, (void *)m_stub_hr, (void *)m_stub_hr,
    (void *)mdev_CreateFence, (void *)m_stub_hr, (void *)mdev_GetCopyableFootprints, (void *)m_stub_hr
};
static const void *const g_v_q[16] = {
    (void *)m_qi, (void *)m_addref, (void *)m_release, (void *)m_stub_hr, (void *)m_stub_hr, (void *)m_stub_hr, (void *)m_stub_hr, (void *)m_stub_hr,
    (void *)m_stub_hr, (void *)m_stub_hr, (void *)mq_Exec, (void *)m_stub_hr, (void *)m_stub_hr, (void *)m_stub_hr, (void *)mq_Signal, (void *)m_stub_hr
};
static const void *const g_v_al[10] = {
    (void *)m_qi, (void *)m_addref, (void *)m_release, (void *)m_stub_hr, (void *)m_stub_hr, (void *)m_stub_hr, (void *)m_stub_hr, (void *)m_stub_hr,
    (void *)mal_Reset, (void *)m_stub_hr
};
static const void *const g_v_list[18] = {
    (void *)m_qi, (void *)m_addref, (void *)m_release, (void *)m_stub_hr, (void *)m_stub_hr, (void *)m_stub_hr, (void *)m_stub_hr, (void *)m_stub_hr,
    (void *)m_stub_hr, (void *)mlist_Close, (void *)mlist_Reset, (void *)m_stub_hr, (void *)m_stub_hr, (void *)m_stub_hr, (void *)m_stub_hr, (void *)m_stub_hr,
    (void *)mlist_CopyTex, (void *)m_stub_hr
};
static const void *const g_v_fence[12] = {
    (void *)m_qi, (void *)m_addref, (void *)m_release, (void *)m_stub_hr, (void *)m_stub_hr, (void *)m_stub_hr, (void *)m_stub_hr, (void *)m_stub_hr,
    (void *)mf_GetCompleted, (void *)mf_SetEvent, (void *)m_stub_hr, (void *)m_stub_hr
};

typedef struct IMF2DBuffer_T IMF2DBuffer_T;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMF2DBuffer_T *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMF2DBuffer_T *);
    ULONG   (WINAPI *Release)(IMF2DBuffer_T *);
    HRESULT (WINAPI *Lock2D)(IMF2DBuffer_T *, BYTE **, LONG *);
    HRESULT (WINAPI *Unlock2D)(IMF2DBuffer_T *);
} IMF2DBufferVtbl_T;
struct IMF2DBuffer_T { const IMF2DBufferVtbl_T *lpVtbl; };

typedef struct IMFDXGIDeviceManager_T IMFDXGIDeviceManager_T;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMFDXGIDeviceManager_T *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMFDXGIDeviceManager_T *);
    ULONG   (WINAPI *Release)(IMFDXGIDeviceManager_T *);
    HRESULT (WINAPI *CloseDeviceHandle)(IMFDXGIDeviceManager_T *, HANDLE);
    HRESULT (WINAPI *GetVideoService)(IMFDXGIDeviceManager_T *, HANDLE, REFIID, void **);
    HRESULT (WINAPI *LockDevice)(IMFDXGIDeviceManager_T *, HANDLE, REFIID, void **, BOOL);
    HRESULT (WINAPI *OpenDeviceHandle)(IMFDXGIDeviceManager_T *, HANDLE *);
    HRESULT (WINAPI *ResetDevice)(IMFDXGIDeviceManager_T *, IUnknown *, UINT);
    HRESULT (WINAPI *TestDevice)(IMFDXGIDeviceManager_T *, HANDLE);
    HRESULT (WINAPI *UnlockDevice)(IMFDXGIDeviceManager_T *, HANDLE, BOOL);
} IMFDXGIDeviceManagerVtbl_T;
struct IMFDXGIDeviceManager_T { const IMFDXGIDeviceManagerVtbl_T *lpVtbl; };

static void test_mfdxgi_and_seh_d3d12staging(void)
{
    HMODULE mf = LoadLibraryA("mfplat.dll");
    CHECK(mf != NULL, "load mfplat");
    if (!mf) return;

    typedef HRESULT (WINAPI *pCreateMgr)(UINT *, IMFDXGIDeviceManager_T **);
    typedef HRESULT (WINAPI *pLockMgr)(UINT *, IMFDXGIDeviceManager_T **);
    typedef HRESULT (WINAPI *pUnlockMgr)(void);
    typedef HRESULT (WINAPI *pCreateSurf)(const GUID *, IUnknown *, UINT, BOOL, IUnknown **);

    pCreateMgr fnCreateMgr = (pCreateMgr)GetProcAddress(mf, "MFCreateDXGIDeviceManager");
    pLockMgr fnLockMgr = (pLockMgr)GetProcAddress(mf, "MFLockDXGIDeviceManager");
    pUnlockMgr fnUnlockMgr = (pUnlockMgr)GetProcAddress(mf, "MFUnlockDXGIDeviceManager");
    pCreateSurf fnCreateSurf = (pCreateSurf)GetProcAddress(mf, "MFCreateDXGISurfaceBuffer");
    CHECK(fnCreateMgr && fnLockMgr && fnUnlockMgr && fnCreateSurf, "mfplat dxgi exports");
    if (!fnCreateMgr || !fnLockMgr || !fnUnlockMgr || !fnCreateSurf) return;

    /* 1. Exercise VideoDeviceHandles::open/reset/close via DeviceManager */
    memset(&g_mdev, 0, sizeof(g_mdev)); g_mdev.vtbl = g_v_dev; g_mdev.refs = 1;
    UINT tok = 0;
    IMFDXGIDeviceManager_T *mgr = NULL;
    CHECK(SUCCEEDED(fnCreateMgr(&tok, &mgr)) && mgr != NULL, "MFCreateDXGIDeviceManager");
    if (mgr) {
        CHECK(SUCCEEDED(mgr->lpVtbl->ResetDevice(mgr, (IUnknown *)&g_mdev, tok)), "ResetDevice");
        HANDLE hd[4] = { NULL, NULL, NULL, NULL };
        for (int i = 0; i < 4; i++)
            CHECK(SUCCEEDED(mgr->lpVtbl->OpenDeviceHandle(mgr, &hd[i])) && hd[i] != NULL, "OpenDeviceHandle %d", i);
        for (int i = 0; i < 4; i++)
            if (hd[i]) CHECK(SUCCEEDED(mgr->lpVtbl->CloseDeviceHandle(mgr, hd[i])), "CloseDeviceHandle %d", i);
        mgr->lpVtbl->Release(mgr);
    }

    IMFDXGIDeviceManager_T *lmgr = NULL;
    UINT ltok = 0;
    CHECK(SUCCEEDED(fnLockMgr(&ltok, &lmgr)) && lmgr != NULL, "MFLockDXGIDeviceManager");
    if (lmgr) lmgr->lpVtbl->Release(lmgr);
    CHECK(SUCCEEDED(fnUnlockMgr()), "MFUnlockDXGIDeviceManager");

    /* 2. H49-COM-05: Chained-SEH teardown of D3D12Staging + DxgiBuffer */
    memset(&g_mdev, 0, sizeof(g_mdev));     g_mdev.vtbl = g_v_dev;     g_mdev.refs = 1;
    memset(&g_mres, 0, sizeof(g_mres));     g_mres.vtbl = g_v_res;     g_mres.refs = 1;
    memset(&g_mq, 0, sizeof(g_mq));         g_mq.vtbl = g_v_q;         g_mq.refs = 1;
    memset(&g_malloc, 0, sizeof(g_malloc)); g_malloc.vtbl = g_v_al;    g_malloc.refs = 1;
    memset(&g_mlist, 0, sizeof(g_mlist));   g_mlist.vtbl = g_v_list;   g_mlist.refs = 1;
    memset(&g_mfence, 0, sizeof(g_mfence)); g_mfence.vtbl = g_v_fence; g_mfence.refs = 1;
    memset(&g_mrb, 0, sizeof(g_mrb));       g_mrb.vtbl = g_v_res;      g_mrb.refs = 1;
    memset(&g_mup, 0, sizeof(g_mup));       g_mup.vtbl = g_v_res;      g_mup.refs = 1;

    IUnknown *buf = NULL;
    HRESULT hr = fnCreateSurf(&IID_ID3D12Resource_T, (IUnknown *)&g_mres, 0, FALSE, &buf);
    CHECK(SUCCEEDED(hr) && buf != NULL, "MFCreateDXGISurfaceBuffer D3D12 hr=%08lx", (unsigned long)hr);
    if (!buf) return;

    IMF2DBuffer_T *b2d = NULL;
    hr = IUnknown_QueryInterface(buf, &IID_IMF2DBuffer_T, (void **)&b2d);
    CHECK(SUCCEEDED(hr) && b2d != NULL, "QI IMF2DBuffer");
    if (b2d) {
        BYTE *scan0 = NULL;
        LONG pitch = 0;
        hr = b2d->lpVtbl->Lock2D(b2d, &scan0, &pitch);
        CHECK(SUCCEEDED(hr) && scan0 != NULL && pitch >= 16, "Lock2D triggers D3D12Staging hr=%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr)) {
            CHECK(SUCCEEDED(b2d->lpVtbl->Unlock2D(b2d)), "Unlock2D");
        }
        b2d->lpVtbl->Release(b2d);
    }

    /* Arm chained SEH on readback->Release() AND list->Release(): every single one of the
     * 6 staging objects AND the underlying resource MUST still be released once each! */
    g_mrb.raise_code = EXC_H49_1;
    g_mlist.raise_code = EXC_H49_2;
    g_mrb.rel_calls = g_mup.rel_calls = g_mlist.rel_calls = g_malloc.rel_calls = g_mfence.rel_calls = g_mq.rel_calls = 0;
    g_mres.rel_calls = 0;

    int caught = 0;
    RUN_CATCH(caught, IUnknown_Release(buf));
    CHECK(caught == 1, "DxgiBuffer::Release raised chained SEH");
    CHECK(g_mrb.rel_calls == 1 && g_mrb.refs == 1, "D3D12Staging readback released once (calls=%ld refs=%ld)", (long)g_mrb.rel_calls, (long)g_mrb.refs);
    CHECK(g_mup.rel_calls == 1 && g_mup.refs == 1, "D3D12Staging upload released once (calls=%ld refs=%ld)", (long)g_mup.rel_calls, (long)g_mup.refs);
    CHECK(g_mlist.rel_calls == 1 && g_mlist.refs == 1, "D3D12Staging list released once (calls=%ld refs=%ld)", (long)g_mlist.rel_calls, (long)g_mlist.refs);
    CHECK(g_malloc.rel_calls == 1 && g_malloc.refs == 1, "D3D12Staging alloc released once (calls=%ld refs=%ld)", (long)g_malloc.rel_calls, (long)g_malloc.refs);
    CHECK(g_mfence.rel_calls == 1 && g_mfence.refs == 1, "D3D12Staging fence released once (calls=%ld refs=%ld)", (long)g_mfence.rel_calls, (long)g_mfence.refs);
    CHECK(g_mq.rel_calls == 1 && g_mq.refs == 1, "D3D12Staging queue released once (calls=%ld refs=%ld)", (long)g_mq.rel_calls, (long)g_mq.refs);
    CHECK(g_mres.rel_calls == 1 && g_mres.refs == 1, "DxgiBuffer tex_ released once after staging SEH (calls=%ld refs=%ld)", (long)g_mres.rel_calls, (long)g_mres.refs);
}

int main(void)
{
    void *veh = AddVectoredExceptionHandler(1, h49_veh);
    CHECK(veh != NULL, "AddVectoredExceptionHandler");
    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    test_credman();
    test_shelllink();
    test_shfileinfo();
    test_shlwapi_misc();
    test_ktm();
    test_resutils();
    test_thread_profiling();
    test_user32_mag_desk_ime_ext();
    test_winusb();
    test_mscoree();
    test_crypto_and_mm();
    test_mfdxgi_and_seh_d3d12staging();

    CoUninitialize();
    if (veh) RemoveVectoredExceptionHandler(veh);

    if (g_fail) {
        fprintf(stderr, "TEST_H49_P1_AV6_COM4_5_1440 FAILED (%d failed, %d passed)\n", g_fail, g_pass);
        return 1;
    }
    printf("TEST_H49_P1_AV6_COM4_5_1440 OK (%d checks)\n", g_pass);
    return 0;
}
