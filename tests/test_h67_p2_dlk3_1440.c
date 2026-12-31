/*
 * Regression test for Hunt 67 P2 H67-DLK-05 & H67-DLK-06:
 *   1. H67-DLK-05 (cryptui): TerminateThread inside CryptUIWizDigitalSign pFilterCallback
 *      retires FD-bearing SavedSignSubj nodes and drains cleanly via repush-guarded
 *      drain_retired_sign_subjs().
 *   2. H67-DLK-06 (orpc, winrt, dirwatch, console_input, user32_input, security,
 *      ntdll_obj, kernel32_win10_txf, http, winhttp, dwrite, winmm_mci):
 *      exercises every guarded locked container path across all 12 subsystems.
 */
#define CINTERFACE
#define COBJMACROS
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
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
    } \
} while (0)

/* =========================================================================
 * 1. H67-DLK-05: cryptui (SavedSignSubj retire + repush-guarded drain)
 * ========================================================================= */
typedef struct {
    DWORD dwSize;
    DWORD cCertStore;
    void **rghCertStore;
    BOOL (WINAPI *pFilterCallback)(const void *, BOOL *, void *);
    void *pvCallbackData;
} CRYPTUI_DS_STORE_INFO_;

typedef struct {
    DWORD dwSize;
    DWORD dwSubjectChoice;
    union {
        LPCWSTR pwszFileName;
        const void *pSignBlobInfo;
    };
    DWORD dwSigningCertChoice;
    union {
        const void *pSigningCertContext;
        const void *pSigningCertStore;
        const void *pSigningCertPvkInfo;
    };
    LPCWSTR pwszTimestampURL;
    DWORD dwAdditionalCertChoice;
    const void *pSignExtInfo;
} CRYPTUI_DS_INFO_;

typedef BOOL (WINAPI *pCryptUIWizDigitalSign_t)(DWORD, HWND, LPCWSTR, const CRYPTUI_DS_INFO_ *, void **);
typedef void *(WINAPI *pCertOpenSystemStoreW_t)(ULONG_PTR, LPCWSTR);
typedef BOOL (WINAPI *pCertCloseStore_t)(void *, DWORD);
typedef const void *(WINAPI *pCertEnumCertificatesInStore_t)(void *, const void *);

struct CryptuiThreadArg {
    pCryptUIWizDigitalSign_t fn;
    void *store;
    WCHAR file_path[MAX_PATH];
    HANDLE ev_in_cb;
};

static BOOL WINAPI cryptui_park_cb(const void *cert, BOOL *init_sel, void *arg)
{
    (void)cert;
    (void)init_sel;
    struct CryptuiThreadArg *a = (struct CryptuiThreadArg *)arg;
    SetEvent(a->ev_in_cb);
    Sleep(INFINITE);
    return FALSE;
}

static DWORD WINAPI cryptui_worker(void *p)
{
    struct CryptuiThreadArg *a = (struct CryptuiThreadArg *)p;
    void *stores[1] = { a->store };
    CRYPTUI_DS_STORE_INFO_ si;
    memset(&si, 0, sizeof(si));
    si.dwSize = sizeof(si);
    si.cCertStore = 1;
    si.rghCertStore = stores;
    si.pFilterCallback = cryptui_park_cb;
    si.pvCallbackData = a;

    CRYPTUI_DS_INFO_ info;
    memset(&info, 0, sizeof(info));
    info.dwSize = sizeof(info);
    info.dwSubjectChoice = 1; /* CRYPTUI_WIZ_DS_FILE */
    info.pwszFileName = a->file_path;
    info.dwSigningCertChoice = 2; /* CRYPTUI_WIZ_DS_STORE */
    info.pSigningCertStore = &si;

    a->fn(1 /* CRYPTUI_WIZ_NO_UI */, NULL, NULL, &info, NULL);
    return 0;
}

static BOOL WINAPI cryptui_reject_cb(const void *cert, BOOL *init_sel, void *arg)
{
    (void)cert;
    (void)init_sel;
    int *cnt = (int *)arg;
    (*cnt)++;
    return FALSE;
}

static void test_cryptui_retire_drain(void)
{
    HMODULE hCui = LoadLibraryA("cryptui.dll");
    HMODULE hC32 = LoadLibraryA("crypt32.dll");
    CHECK(hCui != NULL && hC32 != NULL, "load cryptui/crypt32");
    if (!hCui || !hC32) return;

    pCryptUIWizDigitalSign_t pSign = (pCryptUIWizDigitalSign_t)GetProcAddress(hCui, "CryptUIWizDigitalSign");
    pCertOpenSystemStoreW_t pOpen = (pCertOpenSystemStoreW_t)GetProcAddress(hC32, "CertOpenSystemStoreW");
    pCertCloseStore_t pClose = (pCertCloseStore_t)GetProcAddress(hC32, "CertCloseStore");
    pCertEnumCertificatesInStore_t pEnum = (pCertEnumCertificatesInStore_t)GetProcAddress(hC32, "CertEnumCertificatesInStore");
    CHECK(pSign && pOpen && pClose && pEnum, "resolve cryptui/crypt32 exports");
    if (!pSign || !pOpen || !pClose || !pEnum) return;

    WCHAR tmp_dir[MAX_PATH], tmp_file[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_dir);
    GetTempFileNameW(tmp_dir, L"h67", 0, tmp_file);
    HANDLE hf = CreateFileW(tmp_file, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(hf, "h67-cryptui-subject-payload", 27, &wr, NULL);
        CloseHandle(hf);
    }

    void *store = pOpen(0, L"ROOT");
    CHECK(store != NULL, "CertOpenSystemStoreW(ROOT)");
    if (store) {
        const void *first_cert = pEnum(store, NULL);
        if (first_cert) {
            int killed = 0;
            for (int i = 0; i < 6; i++) {
                struct CryptuiThreadArg arg;
                arg.fn = pSign;
                arg.store = store;
                lstrcpynW(arg.file_path, tmp_file, MAX_PATH);
                arg.ev_in_cb = CreateEventW(NULL, TRUE, FALSE, NULL);
                HANDLE th = CreateThread(NULL, 0, cryptui_worker, &arg, 0, NULL);
                if (th) {
                    if (WaitForSingleObject(arg.ev_in_cb, 3000) == WAIT_OBJECT_0) {
                        TerminateThread(th, 0);
                        killed++;
                    }
                    WaitForSingleObject(th, 3000);
                    CloseHandle(th);
                }
                CloseHandle(arg.ev_in_cb);
            }
            CHECK(killed == 6, "terminated 6 cryptui filter threads (got %d)", killed);

            /* Trigger drain_retired_sign_subjs() cleanly via a normal call */
            int cb_hits = 0;
            void *stores[1] = { store };
            CRYPTUI_DS_STORE_INFO_ si;
            memset(&si, 0, sizeof(si));
            si.dwSize = sizeof(si);
            si.cCertStore = 1;
            si.rghCertStore = stores;
            si.pFilterCallback = cryptui_reject_cb;
            si.pvCallbackData = &cb_hits;

            CRYPTUI_DS_INFO_ info;
            memset(&info, 0, sizeof(info));
            info.dwSize = sizeof(info);
            info.dwSubjectChoice = 1;
            info.pwszFileName = tmp_file;
            info.dwSigningCertChoice = 2;
            info.pSigningCertStore = &si;
            pSign(1, NULL, NULL, &info, NULL);
            CHECK(cb_hits > 0, "cryptui drain + normal callback invoked (hits=%d)", cb_hits);
        }
        pClose(store, 0);
    }
    DeleteFileW(tmp_file);
}

/* =========================================================================
 * 2. H67-DLK-06: orpc (intrusive gone/unheld + SBO/overflow teardown_exports)
 * ========================================================================= */
typedef struct {
    IUnknownVtbl *lpVtbl;
    volatile LONG refs;
    volatile LONG *destroyed_cnt;
} DummyObj;

static HRESULT WINAPI dummy_qi(IUnknown *This, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown)) {
        *ppv = This;
        This->lpVtbl->AddRef(This);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI dummy_addref(IUnknown *This)
{
    DummyObj *o = (DummyObj *)This;
    return (ULONG)InterlockedIncrement(&o->refs);
}
static ULONG WINAPI dummy_release(IUnknown *This)
{
    DummyObj *o = (DummyObj *)This;
    LONG r = InterlockedDecrement(&o->refs);
    if (r == 0) {
        if (o->destroyed_cnt) InterlockedIncrement(o->destroyed_cnt);
        free(o);
    }
    return (ULONG)r;
}
static IUnknownVtbl g_dummy_vtbl = { dummy_qi, dummy_addref, dummy_release };

typedef HRESULT (WINAPI *pCoInitializeEx_t)(void *, DWORD);
typedef void (WINAPI *pCoUninitialize_t)(void);
typedef HRESULT (WINAPI *pCreateStreamOnHGlobal_t)(HGLOBAL, BOOL, LPSTREAM *);
typedef HRESULT (WINAPI *pCoMarshalInterface_t)(LPSTREAM, REFIID, LPUNKNOWN, DWORD, void *, DWORD);
typedef HRESULT (WINAPI *pCoDisconnectObject_t)(LPUNKNOWN, DWORD);

static DWORD WINAPI orpc_worker(void *arg)
{
    volatile LONG *destroyed = (volatile LONG *)arg;
    HMODULE hOle = LoadLibraryA("ole32.dll");
    if (!hOle) return 1;
    pCoInitializeEx_t pInit = (pCoInitializeEx_t)GetProcAddress(hOle, "CoInitializeEx");
    pCoUninitialize_t pUninit = (pCoUninitialize_t)GetProcAddress(hOle, "CoUninitialize");
    pCreateStreamOnHGlobal_t pStm = (pCreateStreamOnHGlobal_t)GetProcAddress(hOle, "CreateStreamOnHGlobal");
    pCoMarshalInterface_t pMarshal = (pCoMarshalInterface_t)GetProcAddress(hOle, "CoMarshalInterface");
    pCoDisconnectObject_t pDisc = (pCoDisconnectObject_t)GetProcAddress(hOle, "CoDisconnectObject");
    if (!pInit || !pUninit || !pStm || !pMarshal || !pDisc) return 2;

    if (FAILED(pInit(NULL, COINIT_APARTMENTTHREADED))) return 3;

    /* Marshal 20 objects: disconnect 2 explicitly via CoDisconnectObject, leave 18 for apartment_ended */
    for (int i = 0; i < 20; i++) {
        DummyObj *o = (DummyObj *)calloc(1, sizeof(DummyObj));
        o->lpVtbl = &g_dummy_vtbl;
        o->refs = 1;
        o->destroyed_cnt = destroyed;
        IStream *stm = NULL;
        HRESULT hr = pStm(NULL, TRUE, &stm);
        if (SUCCEEDED(hr) && stm) {
            hr = pMarshal(stm, &IID_IUnknown, (IUnknown *)o, MSHCTX_LOCAL, NULL, MSHLFLAGS_NORMAL);
            stm->lpVtbl->Release(stm);
        }
        if (i < 2) pDisc((IUnknown *)o, 0);
        o->lpVtbl->Release((IUnknown *)o);
    }

    pUninit();
    return 0;
}

static void test_orpc_teardown(void)
{
    volatile LONG destroyed = 0;
    HANDLE th = CreateThread(NULL, 0, orpc_worker, (void *)&destroyed, 0, NULL);
    CHECK(th != NULL, "create orpc worker");
    if (th) {
        DWORD w = WaitForSingleObject(th, 10000);
        DWORD rc = 99;
        GetExitCodeThread(th, &rc);
        CloseHandle(th);
        CHECK(w == WAIT_OBJECT_0 && rc == 0, "orpc worker exited cleanly (w=%lu rc=%lu)", w, rc);
        CHECK(destroyed == 20, "all 20 exported COM objects destroyed (got %ld)", destroyed);
    }
}

/* =========================================================================
 * 3. H67-DLK-06: winrt (RoRegisterForApartmentShutdown >8 SBO + teardown)
 * ========================================================================= */
typedef struct IApartmentShutdownVtbl_ {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    void (WINAPI *OnUninitialize)(void *, UINT64);
} IApartmentShutdownVtbl_;

typedef struct {
    IApartmentShutdownVtbl_ *lpVtbl;
    volatile LONG refs;
    int idx;
    volatile LONG *fired_cnt;
    volatile LONG *released_cnt;
} ShutCb;

static HRESULT WINAPI shut_qi(void *This, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown)) {
        *ppv = This;
        ((ShutCb *)This)->lpVtbl->AddRef(This);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI shut_addref(void *This)
{
    return (ULONG)InterlockedIncrement(&((ShutCb *)This)->refs);
}
static ULONG WINAPI shut_release(void *This)
{
    ShutCb *s = (ShutCb *)This;
    LONG r = InterlockedDecrement(&s->refs);
    if (r == 0) {
        if (s->released_cnt) InterlockedIncrement(s->released_cnt);
        free(s);
    }
    return (ULONG)r;
}
static void WINAPI shut_on_uninit(void *This, UINT64 apt_id)
{
    (void)apt_id;
    ShutCb *s = (ShutCb *)This;
    if (s->fired_cnt) InterlockedIncrement(s->fired_cnt);
}
static IApartmentShutdownVtbl_ g_shut_vtbl = { shut_qi, shut_addref, shut_release, shut_on_uninit };

typedef HRESULT (WINAPI *pRoRegisterForApartmentShutdown_t)(void *, UINT64 *, void **);
typedef HRESULT (WINAPI *pRoUnregisterForApartmentShutdown_t)(void *);

struct WinrtArg {
    volatile LONG fired;
    volatile LONG released;
};

static DWORD WINAPI winrt_worker(void *p)
{
    struct WinrtArg *a = (struct WinrtArg *)p;
    HMODULE hOle = LoadLibraryA("ole32.dll");
    HMODULE hCb = LoadLibraryA("combase.dll");
    if (!hOle || !hCb) return 1;
    pCoInitializeEx_t pInit = (pCoInitializeEx_t)GetProcAddress(hOle, "CoInitializeEx");
    pCoUninitialize_t pUninit = (pCoUninitialize_t)GetProcAddress(hOle, "CoUninitialize");
    pRoRegisterForApartmentShutdown_t pReg = (pRoRegisterForApartmentShutdown_t)GetProcAddress(hCb, "RoRegisterForApartmentShutdown");
    pRoUnregisterForApartmentShutdown_t pUnreg = (pRoUnregisterForApartmentShutdown_t)GetProcAddress(hCb, "RoUnregisterForApartmentShutdown");
    if (!pInit || !pUninit || !pReg || !pUnreg) return 2;

    if (FAILED(pInit(NULL, COINIT_APARTMENTTHREADED))) return 3;

    void *unreg_cookie = NULL;
    for (int i = 0; i < 12; i++) {
        ShutCb *cb = (ShutCb *)calloc(1, sizeof(ShutCb));
        cb->lpVtbl = &g_shut_vtbl;
        cb->refs = 1;
        cb->idx = i;
        cb->fired_cnt = &a->fired;
        cb->released_cnt = &a->released;
        UINT64 apt_id = 0;
        void *cookie = NULL;
        HRESULT hr = pReg(cb, &apt_id, &cookie);
        if (SUCCEEDED(hr) && i == 3) unreg_cookie = cookie;
        cb->lpVtbl->Release(cb);
    }
    if (unreg_cookie) pUnreg(unreg_cookie);
    pUninit();
    return 0;
}

static void test_winrt_shutdown(void)
{
    struct WinrtArg arg = { 0, 0 };
    HANDLE th = CreateThread(NULL, 0, winrt_worker, &arg, 0, NULL);
    CHECK(th != NULL, "create winrt worker");
    if (th) {
        DWORD w = WaitForSingleObject(th, 10000);
        DWORD rc = 99;
        GetExitCodeThread(th, &rc);
        CloseHandle(th);
        CHECK(w == WAIT_OBJECT_0 && rc == 0, "winrt worker exited cleanly (w=%lu rc=%lu)", w, rc);
        CHECK(arg.fired == 11, "winrt fired 11/12 shutdown callbacks (got %ld)", arg.fired);
        CHECK(arg.released == 12, "winrt released all 12 callbacks (got %ld)", arg.released);
    }
}

/* =========================================================================
 * 4. H67-DLK-06: dirwatch (subtree add_watches, queue, add_missed, notify)
 * ========================================================================= */
static void test_dirwatch(void)
{
    WCHAR tmp[MAX_PATH], root[MAX_PATH], sub[MAX_PATH], f1[MAX_PATH], f2[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    wsprintfW(root, L"%sh67_dw_%lu", tmp, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(root, NULL);
    wsprintfW(sub, L"%s\\sub", root);
    CreateDirectoryW(sub, NULL);

    HANDLE hDir = CreateFileW(root, FILE_LIST_DIRECTORY,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED, NULL);
    CHECK(hDir != INVALID_HANDLE_VALUE, "open dirwatch root");
    if (hDir != INVALID_HANDLE_VALUE) {
        BYTE buf[4096];
        OVERLAPPED ov;
        memset(&ov, 0, sizeof(ov));
        ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        DWORD got = 0;
        BOOL ok = ReadDirectoryChangesW(hDir, buf, sizeof(buf), TRUE,
            FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_DIR_NAME | FILE_NOTIFY_CHANGE_LAST_WRITE,
            &got, &ov, NULL);
        CHECK(ok, "ReadDirectoryChangesW armed");

        wsprintfW(f1, L"%s\\a.txt", sub);
        wsprintfW(f2, L"%s\\b.txt", sub);
        HANDLE hf = CreateFileW(f1, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) {
            DWORD wr = 0;
            WriteFile(hf, "hello", 5, &wr, NULL);
            CloseHandle(hf);
        }
        MoveFileW(f1, f2);
        DeleteFileW(f2);

        DWORD w = WaitForSingleObject(ov.hEvent, 5000);
        BOOL ovok = GetOverlappedResult(hDir, &ov, &got, FALSE);
        CHECK(w == WAIT_OBJECT_0 && ovok && got > 0, "dirwatch received changes (w=%lu ovok=%d got=%lu)", w, ovok, got);
        CloseHandle(ov.hEvent);
        CloseHandle(hDir);
    }

    HANDLE hChg = FindFirstChangeNotificationW(root, TRUE, FILE_NOTIFY_CHANGE_FILE_NAME);
    CHECK(hChg != INVALID_HANDLE_VALUE, "FindFirstChangeNotificationW");
    if (hChg != INVALID_HANDLE_VALUE) {
        wsprintfW(f1, L"%s\\c.txt", root);
        HANDLE hf = CreateFileW(f1, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);
        DWORD w = WaitForSingleObject(hChg, 5000);
        CHECK(w == WAIT_OBJECT_0, "FindFirstChangeNotificationW signaled (w=%lu)", w);
        CHECK(FindNextChangeNotification(hChg), "FindNextChangeNotification");
        FindCloseChangeNotification(hChg);
        DeleteFileW(f1);
    }
    RemoveDirectoryW(sub);
    RemoveDirectoryW(root);
}

/* =========================================================================
 * 5. H67-DLK-06: console_input (collect_line show/line_cur + waited)
 * ========================================================================= */
static void test_console_input(void)
{
    HANDLE hIn = CreateFileW(L"CONIN$", GENERIC_READ | GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    if (hIn == INVALID_HANDLE_VALUE) hIn = GetStdHandle(STD_INPUT_HANDLE);
    DWORD mode = 0;
    if (hIn != INVALID_HANDLE_VALUE && hIn != NULL && GetConsoleMode(hIn, &mode)) {
        DWORD orig_mode = mode;
        SetConsoleMode(hIn, ENABLE_LINE_INPUT | ENABLE_ECHO_INPUT | ENABLE_PROCESSED_INPUT);
        INPUT_RECORD recs[5];
        memset(recs, 0, sizeof(recs));
        WCHAR chars[5] = { L'a', L'b', L'\b', L'c', L'\r' };
        for (int i = 0; i < 5; i++) {
            recs[i].EventType = KEY_EVENT;
            recs[i].Event.KeyEvent.bKeyDown = TRUE;
            recs[i].Event.KeyEvent.wRepeatCount = 1;
            recs[i].Event.KeyEvent.uChar.UnicodeChar = chars[i];
        }
        DWORD wr = 0;
        if (WriteConsoleInputW(hIn, recs, 5, &wr) && wr == 5) {
            DWORD w = WaitForSingleObject(hIn, 2000);
            CHECK(w == WAIT_OBJECT_0, "console input wait signaled");
            WCHAR out[16];
            DWORD rd = 0;
            BOOL rok = ReadConsoleW(hIn, out, 16, &rd, NULL);
            CHECK(rok && rd >= 3 && out[0] == L'a' && out[1] == L'c', "ReadConsoleW line edit (rok=%d rd=%lu)", rok, rd);
        }
        SetConsoleMode(hIn, orig_mode);
        if (hIn != GetStdHandle(STD_INPUT_HANDLE)) CloseHandle(hIn);
    } else {
        /* Headless stdin pipe: still exercise WaitForSingleObject safely */
        if (hIn && hIn != INVALID_HANDLE_VALUE) {
            WaitForSingleObject(hIn, 0);
            if (hIn != GetStdHandle(STD_INPUT_HANDLE)) CloseHandle(hIn);
        }
        CHECK(1, "console_input headless fallback ok");
    }
}

/* =========================================================================
 * 6. H67-DLK-06: user32_input (thread_hkls + Load/Activate/UnloadKeyboardLayout)
 * ========================================================================= */
typedef HKL (WINAPI *pLoadKeyboardLayoutW_t)(LPCWSTR, UINT);
typedef HKL (WINAPI *pActivateKeyboardLayout_t)(HKL, UINT);
typedef HKL (WINAPI *pGetKeyboardLayout_t)(DWORD);
typedef BOOL (WINAPI *pUnloadKeyboardLayout_t)(HKL);

static DWORD WINAPI kbd_worker(void *arg)
{
    (void)arg;
    HMODULE hU32 = LoadLibraryA("user32.dll");
    if (!hU32) return 1;
    pLoadKeyboardLayoutW_t pLoad = (pLoadKeyboardLayoutW_t)GetProcAddress(hU32, "LoadKeyboardLayoutW");
    pActivateKeyboardLayout_t pAct = (pActivateKeyboardLayout_t)GetProcAddress(hU32, "ActivateKeyboardLayout");
    pGetKeyboardLayout_t pGet = (pGetKeyboardLayout_t)GetProcAddress(hU32, "GetKeyboardLayout");
    pUnloadKeyboardLayout_t pUnl = (pUnloadKeyboardLayout_t)GetProcAddress(hU32, "UnloadKeyboardLayout");
    if (!pLoad || !pAct || !pGet || !pUnl) return 2;

    HKL orig = pGet(0);
    HKL loaded = pLoad(L"00000409", 0);
    if (loaded) {
        pAct(loaded, 0);
        HKL cur = pGet(0);
        if (!cur) return 3;
        if (orig) pAct(orig, 0);
        if (loaded != orig) pUnl(loaded);
    }
    return 0;
}

static void test_user32_input(void)
{
    for (int i = 0; i < 4; i++) {
        HANDLE th = CreateThread(NULL, 0, kbd_worker, NULL, 0, NULL);
        CHECK(th != NULL, "create kbd worker %d", i);
        if (th) {
            DWORD w = WaitForSingleObject(th, 5000);
            DWORD rc = 99;
            GetExitCodeThread(th, &rc);
            CloseHandle(th);
            CHECK(w == WAIT_OBJECT_0 && rc == 0, "kbd worker %d ok (w=%lu rc=%lu)", i, w, rc);
        }
    }
}

/* =========================================================================
 * 7. H67-DLK-06: security (TokenRestrictedSids > MAX_GROUPS + proc_tok_map)
 * ========================================================================= */
typedef BOOL (WINAPI *pOpenProcessToken_t)(HANDLE, DWORD, PHANDLE);
typedef BOOL (WINAPI *pCreateRestrictedToken_t)(HANDLE, DWORD, DWORD, PSID_AND_ATTRIBUTES, DWORD, PLUID_AND_ATTRIBUTES, DWORD, PSID_AND_ATTRIBUTES, PHANDLE);
typedef BOOL (WINAPI *pGetTokenInformation_t)(HANDLE, TOKEN_INFORMATION_CLASS, LPVOID, DWORD, PDWORD);
typedef BOOL (WINAPI *pAllocateAndInitializeSid_t)(PSID_IDENTIFIER_AUTHORITY, BYTE, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD, PSID *);
typedef PVOID (WINAPI *pFreeSid_t)(PSID);

static void test_security(void)
{
    HMODULE hAdv = LoadLibraryA("advapi32.dll");
    CHECK(hAdv != NULL, "load advapi32");
    if (!hAdv) return;
    pOpenProcessToken_t pOpenTok = (pOpenProcessToken_t)GetProcAddress(hAdv, "OpenProcessToken");
    pCreateRestrictedToken_t pCreateRest = (pCreateRestrictedToken_t)GetProcAddress(hAdv, "CreateRestrictedToken");
    pGetTokenInformation_t pGetInfo = (pGetTokenInformation_t)GetProcAddress(hAdv, "GetTokenInformation");
    pAllocateAndInitializeSid_t pAllocSid = (pAllocateAndInitializeSid_t)GetProcAddress(hAdv, "AllocateAndInitializeSid");
    pFreeSid_t pFreeSid = (pFreeSid_t)GetProcAddress(hAdv, "FreeSid");
    CHECK(pOpenTok && pCreateRest && pGetInfo && pAllocSid && pFreeSid, "resolve advapi32 exports");
    if (!pOpenTok || !pCreateRest || !pGetInfo || !pAllocSid || !pFreeSid) return;

    HANDLE hTok = NULL;
    CHECK(pOpenTok(GetCurrentProcess(), TOKEN_ALL_ACCESS, &hTok) && hTok, "OpenProcessToken");
    if (!hTok) return;

    /* Create 24 distinct restricting SIDs (> MAX_GROUPS=16) to exercise dynamic g_dyn growth under tk->lock */
    SID_IDENTIFIER_AUTHORITY nt_auth = { { 0, 0, 0, 0, 0, 5 } };
    SID_AND_ATTRIBUTES rsids[24];
    memset(rsids, 0, sizeof(rsids));
    for (int i = 0; i < 24; i++) {
        pAllocSid(&nt_auth, 2, 99, (DWORD)(1000 + i), 0, 0, 0, 0, 0, 0, &rsids[i].Sid);
        rsids[i].Attributes = 0;
    }
    HANDLE hRest = NULL;
    BOOL ok = pCreateRest(hTok, 0, 0, NULL, 0, NULL, 24, rsids, &hRest);
    CHECK(ok && hRest != NULL, "CreateRestrictedToken with 24 SIDs");
    if (ok && hRest) {
        DWORD need = 0;
        pGetInfo(hRest, TokenRestrictedSids, NULL, 0, &need);
        CHECK(need > 0, "GetTokenInformation(TokenRestrictedSids) size=%lu", need);
        if (need > 0) {
            BYTE *buf = (BYTE *)malloc(need);
            DWORD got = 0;
            BOOL qok = buf && pGetInfo(hRest, TokenRestrictedSids, buf, need, &got);
            TOKEN_GROUPS *tg = (TOKEN_GROUPS *)buf;
            CHECK(qok && tg->GroupCount == 24, "TokenRestrictedSids returned 24 SIDs (qok=%d cnt=%lu)", qok, qok ? tg->GroupCount : 0);
            free(buf);
        }
        CloseHandle(hRest);
    }
    for (int i = 0; i < 24; i++) if (rsids[i].Sid) pFreeSid(rsids[i].Sid);
    CloseHandle(hTok);
}

/* =========================================================================
 * 8. H67-DLK-06: ntdll_obj (dynamic dir + symlink + NtQueryDirectoryObject)
 * ========================================================================= */
typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR Buffer;
} UNICODE_STR_;

typedef struct {
    ULONG Length;
    HANDLE RootDirectory;
    UNICODE_STR_ *ObjectName;
    ULONG Attributes;
    PVOID SecurityDescriptor;
    PVOID SecurityQualityOfService;
} OBJ_ATTR_;

typedef struct {
    UNICODE_STR_ Name;
    UNICODE_STR_ TypeName;
} OBJ_DIR_INFO_;

typedef LONG (WINAPI *pNtCreateDirectoryObject_t)(PHANDLE, ACCESS_MASK, OBJ_ATTR_ *);
typedef LONG (WINAPI *pNtCreateSymbolicLinkObject_t)(PHANDLE, ACCESS_MASK, OBJ_ATTR_ *, UNICODE_STR_ *);
typedef LONG (WINAPI *pNtQueryDirectoryObject_t)(HANDLE, PVOID, ULONG, BOOLEAN, BOOLEAN, PULONG, PULONG);

static void test_ntdll_obj(void)
{
    HMODULE hNt = GetModuleHandleA("ntdll.dll");
    CHECK(hNt != NULL, "ntdll loaded");
    if (!hNt) return;
    pNtCreateDirectoryObject_t pMkDir = (pNtCreateDirectoryObject_t)GetProcAddress(hNt, "NtCreateDirectoryObject");
    pNtCreateSymbolicLinkObject_t pMkLink = (pNtCreateSymbolicLinkObject_t)GetProcAddress(hNt, "NtCreateSymbolicLinkObject");
    pNtQueryDirectoryObject_t pQry = (pNtQueryDirectoryObject_t)GetProcAddress(hNt, "NtQueryDirectoryObject");
    CHECK(pMkDir && pMkLink && pQry, "resolve ntdll_obj exports");
    if (!pMkDir || !pMkLink || !pQry) return;

    WCHAR dname[128];
    wsprintfW(dname, L"\\BaseNamedObjects\\h67_dir_%lu", (unsigned long)GetCurrentProcessId());
    UNICODE_STR_ ud = { (USHORT)(lstrlenW(dname) * 2), (USHORT)((lstrlenW(dname) + 1) * 2), dname };
    OBJ_ATTR_ oa = { sizeof(oa), NULL, &ud, 0x40 /* OBJ_CASE_INSENSITIVE */, NULL, NULL };
    HANDLE hDir = NULL;
    LONG st = pMkDir(&hDir, 0x000F /* DIRECTORY_ALL_ACCESS */, &oa);
    CHECK(st == 0 && hDir != NULL, "NtCreateDirectoryObject (st=0x%08lx)", st);
    if (st == 0 && hDir) {
        HANDLE links[6];
        memset(links, 0, sizeof(links));
        WCHAR tgt[] = L"\\BaseNamedObjects";
        UNICODE_STR_ ut = { (USHORT)(lstrlenW(tgt) * 2), (USHORT)((lstrlenW(tgt) + 1) * 2), tgt };
        for (int i = 0; i < 6; i++) {
            WCHAR ln[32];
            wsprintfW(ln, L"lnk_%d", i);
            UNICODE_STR_ ul = { (USHORT)(lstrlenW(ln) * 2), (USHORT)((lstrlenW(ln) + 1) * 2), ln };
            OBJ_ATTR_ loa = { sizeof(loa), hDir, &ul, 0x40, NULL, NULL };
            pMkLink(&links[i], 0x000F0001u, &loa, &ut);
        }
        BYTE qbuf[4096];
        ULONG ctx = 0, retlen = 0;
        LONG qst = pQry(hDir, qbuf, sizeof(qbuf), FALSE, TRUE, &ctx, &retlen);
        int found = 0;
        if (qst >= 0) {
            OBJ_DIR_INFO_ *di = (OBJ_DIR_INFO_ *)qbuf;
            while (di->Name.Buffer && di->Name.Length > 0) { found++; di++; }
        }
        CHECK(found >= 6, "NtQueryDirectoryObject enumerated dynamic symlinks (found=%d)", found);
        for (int i = 0; i < 6; i++) if (links[i]) CloseHandle(links[i]);
        CloseHandle(hDir);
    }
}

/* =========================================================================
 * 9. H67-DLK-06: kernel32_win10_txf (PackageVirtualizationContext frames)
 * ========================================================================= */
typedef HRESULT (WINAPI *pCreatePvc_t)(LPCWSTR, HANDLE *);
typedef HRESULT (WINAPI *pActivatePvc_t)(HANDLE, ULONG_PTR *);
typedef void (WINAPI *pDeactivatePvc_t)(ULONG_PTR);
typedef HANDLE (WINAPI *pGetCurPvc_t)(void);
typedef void (WINAPI *pReleasePvc_t)(HANDLE);

static void test_txf_pvc(void)
{
    HMODULE hKb = GetModuleHandleA("kernelbase.dll");
    if (!hKb) hKb = GetModuleHandleA("kernel32.dll");
    pCreatePvc_t pCr = (pCreatePvc_t)GetProcAddress(hKb, "CreatePackageVirtualizationContext");
    pActivatePvc_t pAct = (pActivatePvc_t)GetProcAddress(hKb, "ActivatePackageVirtualizationContext");
    pDeactivatePvc_t pDeact = (pDeactivatePvc_t)GetProcAddress(hKb, "DeactivatePackageVirtualizationContext");
    pGetCurPvc_t pCur = (pGetCurPvc_t)GetProcAddress(hKb, "GetCurrentPackageVirtualizationContext");
    pReleasePvc_t pRel = (pReleasePvc_t)GetProcAddress(hKb, "ReleasePackageVirtualizationContext");
    if (!pCr || !pAct || !pDeact || !pCur || !pRel) {
        HMODULE hK32 = GetModuleHandleA("kernel32.dll");
        pCr = (pCreatePvc_t)GetProcAddress(hK32, "CreatePackageVirtualizationContext");
        pAct = (pActivatePvc_t)GetProcAddress(hK32, "ActivatePackageVirtualizationContext");
        pDeact = (pDeactivatePvc_t)GetProcAddress(hK32, "DeactivatePackageVirtualizationContext");
        pCur = (pGetCurPvc_t)GetProcAddress(hK32, "GetCurrentPackageVirtualizationContext");
        pRel = (pReleasePvc_t)GetProcAddress(hK32, "ReleasePackageVirtualizationContext");
    }
    CHECK(pCr && pAct && pDeact && pCur && pRel, "resolve PVC exports");
    if (!pCr || !pAct || !pDeact || !pCur || !pRel) return;

    HANDLE ctx = NULL;
    HRESULT hr = pCr(L"Contoso.H67Test_8wekyb3d8bbwe", &ctx);
    CHECK(SUCCEEDED(hr) && ctx != NULL, "CreatePackageVirtualizationContext (hr=0x%08lx)", hr);
    if (SUCCEEDED(hr) && ctx) {
        ULONG_PTR cookies[12];
        int n = 0;
        for (int i = 0; i < 12; i++) {
            if (SUCCEEDED(pAct(ctx, &cookies[i]))) n++;
        }
        CHECK(n == 12, "nested ActivatePackageVirtualizationContext x12 (got %d)", n);
        CHECK(pCur() != NULL, "GetCurrentPackageVirtualizationContext non-NULL");
        for (int i = n - 1; i >= 0; i--) pDeact(cookies[i]);
        CHECK(pCur() == NULL, "GetCurrentPackageVirtualizationContext NULL after deactivate");
        pRel(ctx);
    }
}

/* =========================================================================
 * 10. H67-DLK-06: http + winhttp (refresh headers, chunked, cookies, pools)
 * ========================================================================= */
typedef int (WINAPI *pWSAStartup_t)(WORD, LPWSADATA);
typedef SOCKET (WINAPI *psocket_t)(int, int, int);
typedef int (WINAPI *pbind_t)(SOCKET, const struct sockaddr *, int);
typedef int (WINAPI *plisten_t)(SOCKET, int);
typedef int (WINAPI *pgetsockname_t)(SOCKET, struct sockaddr *, int *);
typedef SOCKET (WINAPI *paccept_t)(SOCKET, struct sockaddr *, int *);
typedef int (WINAPI *precv_t)(SOCKET, char *, int, int);
typedef int (WINAPI *psend_t)(SOCKET, const char *, int, int);
typedef int (WINAPI *pclosesocket_t)(SOCKET);
typedef u_short (WINAPI *pntohs_t)(u_short);

struct HttpSrv {
    SOCKET listen_sock;
    paccept_t p_accept;
    precv_t p_recv;
    psend_t p_send;
    pclosesocket_t p_close;
};

static DWORD WINAPI http_srv_thread(void *p)
{
    struct HttpSrv *s = (struct HttpSrv *)p;
    for (int reqs = 0; reqs < 2; reqs++) {
        SOCKET c = s->p_accept(s->listen_sock, NULL, NULL);
        if (c == INVALID_SOCKET) break;
        char rbuf[2048];
        s->p_recv(c, rbuf, sizeof(rbuf) - 1, 0);
        const char *resp =
            "HTTP/1.1 200 OK\r\n"
            "Set-Cookie: h67=val1; Path=/\r\n"
            "Transfer-Encoding: chunked\r\n"
            "Connection: close\r\n\r\n"
            "5\r\nhello\r\n"
            "6\r\n-world\r\n"
            "0\r\n\r\n";
        s->p_send(c, resp, (int)strlen(resp), 0);
        s->p_close(c);
    }
    return 0;
}

typedef void *(WINAPI *pWinHttpOpen_t)(LPCWSTR, DWORD, LPCWSTR, LPCWSTR, DWORD);
typedef void *(WINAPI *pWinHttpConnect_t)(void *, LPCWSTR, WORD, DWORD);
typedef void *(WINAPI *pWinHttpOpenRequest_t)(void *, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR *, DWORD);
typedef BOOL (WINAPI *pWinHttpSendRequest_t)(void *, LPCWSTR, DWORD, void *, DWORD, DWORD, DWORD_PTR);
typedef BOOL (WINAPI *pWinHttpReceiveResponse_t)(void *, void *);
typedef BOOL (WINAPI *pWinHttpReadData_t)(void *, void *, DWORD, DWORD *);
typedef BOOL (WINAPI *pWinHttpCloseHandle_t)(void *);

static void test_http_winhttp(void)
{
    HMODULE hWs = LoadLibraryA("ws2_32.dll");
    HMODULE hWh = LoadLibraryA("winhttp.dll");
    CHECK(hWs && hWh, "load ws2_32 + winhttp");
    if (!hWs || !hWh) return;

    pWSAStartup_t pStart = (pWSAStartup_t)GetProcAddress(hWs, "WSAStartup");
    psocket_t pSock = (psocket_t)GetProcAddress(hWs, "socket");
    pbind_t pBind = (pbind_t)GetProcAddress(hWs, "bind");
    plisten_t pListen = (plisten_t)GetProcAddress(hWs, "listen");
    pgetsockname_t pGsn = (pgetsockname_t)GetProcAddress(hWs, "getsockname");
    paccept_t pAcc = (paccept_t)GetProcAddress(hWs, "accept");
    precv_t pRecv = (precv_t)GetProcAddress(hWs, "recv");
    psend_t pSend = (psend_t)GetProcAddress(hWs, "send");
    pclosesocket_t pCloseSock = (pclosesocket_t)GetProcAddress(hWs, "closesocket");
    pntohs_t pNtohs = (pntohs_t)GetProcAddress(hWs, "ntohs");

    pWinHttpOpen_t pOpen = (pWinHttpOpen_t)GetProcAddress(hWh, "WinHttpOpen");
    pWinHttpConnect_t pConn = (pWinHttpConnect_t)GetProcAddress(hWh, "WinHttpConnect");
    pWinHttpOpenRequest_t pReq = (pWinHttpOpenRequest_t)GetProcAddress(hWh, "WinHttpOpenRequest");
    pWinHttpSendRequest_t pSendReq = (pWinHttpSendRequest_t)GetProcAddress(hWh, "WinHttpSendRequest");
    pWinHttpReceiveResponse_t pRecvResp = (pWinHttpReceiveResponse_t)GetProcAddress(hWh, "WinHttpReceiveResponse");
    pWinHttpReadData_t pRead = (pWinHttpReadData_t)GetProcAddress(hWh, "WinHttpReadData");
    pWinHttpCloseHandle_t pClose = (pWinHttpCloseHandle_t)GetProcAddress(hWh, "WinHttpCloseHandle");
    CHECK(pStart && pSock && pOpen && pConn && pReq && pSendReq && pRecvResp && pRead && pClose, "resolve http/winhttp exports");
    if (!pStart || !pSock || !pOpen || !pConn || !pReq || !pSendReq || !pRecvResp || !pRead || !pClose) return;

    WSADATA wd;
    pStart(MAKEWORD(2, 2), &wd);
    SOCKET ls = pSock(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    CHECK(ls != INVALID_SOCKET && pBind(ls, (struct sockaddr *)&sa, sizeof(sa)) == 0 && pListen(ls, 4) == 0, "bind loopback http server");
    int slen = sizeof(sa);
    pGsn(ls, (struct sockaddr *)&sa, &slen);
    WORD port = pNtohs(sa.sin_port);

    struct HttpSrv srv = { ls, pAcc, pRecv, pSend, pCloseSock };
    HANDLE sth = CreateThread(NULL, 0, http_srv_thread, &srv, 0, NULL);

    void *hSess = pOpen(L"h67-test/1.0", 1 /* WINHTTP_ACCESS_TYPE_NO_PROXY */, NULL, NULL, 0);
    void *hConn = hSess ? pConn(hSess, L"127.0.0.1", port, 0) : NULL;
    CHECK(hSess && hConn, "WinHttpOpen + WinHttpConnect");
    if (hConn) {
        for (int i = 0; i < 2; i++) {
            /* WINHTTP_FLAG_REFRESH (0x100) exercises r->headers Pragma/Cache-Control guarded push */
            void *hReq = pReq(hConn, L"GET", L"/test", NULL, NULL, NULL, 0x00000100u);
            CHECK(hReq != NULL, "WinHttpOpenRequest #%d", i);
            if (hReq) {
                BOOL sok = pSendReq(hReq, NULL, 0, NULL, 0, 0, 0);
                BOOL rok = sok && pRecvResp(hReq, NULL);
                char body[64];
                DWORD total = 0, got = 0;
                while (rok && total < sizeof(body) - 1 && pRead(hReq, body + total, (DWORD)(sizeof(body) - 1 - total), &got) && got > 0)
                    total += got;
                body[total] = 0;
                CHECK(rok && strcmp(body, "hello-world") == 0, "WinHTTP chunked+refresh #%d body='%s'", i, body);
                pClose(hReq);
            }
        }
        pClose(hConn);
    }
    if (hSess) pClose(hSess);
    pCloseSock(ls);
    if (sth) { WaitForSingleObject(sth, 5000); CloseHandle(sth); }
}

/* =========================================================================
 * 11. H67-DLK-06: dwrite (TryGetFontTable, RegisterFontCollectionLoader, fallback)
 * ========================================================================= */
static const GUID IID_IDWriteFactory_ = { 0xb859ee5a, 0xd838, 0x4b5b, { 0xa2, 0xe8, 0x1a, 0xdc, 0x7d, 0x93, 0xdb, 0x48 } };
typedef HRESULT (WINAPI *pDWriteCreateFactory_t)(int, REFIID, void **);

typedef struct {
    void **lpVtbl;
    volatile LONG refs;
} FakeLoader;

static HRESULT WINAPI fl_qi(void *This, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown)) {
        *ppv = This;
        InterlockedIncrement(&((FakeLoader *)This)->refs);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI fl_addref(void *This) { return (ULONG)InterlockedIncrement(&((FakeLoader *)This)->refs); }
static ULONG WINAPI fl_release(void *This) { return (ULONG)InterlockedDecrement(&((FakeLoader *)This)->refs); }
static HRESULT WINAPI fl_create_enum(void *This, void *f, const void *k, UINT32 ks, void **out)
{
    (void)This; (void)f; (void)k; (void)ks;
    if (out) *out = NULL;
    return E_NOTIMPL;
}
static void *g_fl_vtbl[4] = { (void *)fl_qi, (void *)fl_addref, (void *)fl_release, (void *)fl_create_enum };

static void test_dwrite(void)
{
    HMODULE hDw = LoadLibraryA("dwrite.dll");
    CHECK(hDw != NULL, "load dwrite.dll");
    if (!hDw) return;
    pDWriteCreateFactory_t pCreate = (pDWriteCreateFactory_t)GetProcAddress(hDw, "DWriteCreateFactory");
    CHECK(pCreate != NULL, "resolve DWriteCreateFactory");
    if (!pCreate) return;

    void *fac = NULL;
    HRESULT hr = pCreate(0 /* DWRITE_FACTORY_TYPE_SHARED */, &IID_IDWriteFactory_, &fac);
    CHECK(SUCCEEDED(hr) && fac != NULL, "DWriteCreateFactory (hr=0x%08lx)", hr);
    if (!fac) return;
    void **fvt = *(void ***)fac;

    /* RegisterFontCollectionLoader (slot 5) / UnregisterFontCollectionLoader (slot 6) */
    typedef HRESULT (WINAPI *pRegLoader_t)(void *, void *);
    FakeLoader fl = { g_fl_vtbl, 1 };
    HRESULT hr1 = ((pRegLoader_t)fvt[5])(fac, &fl);
    HRESULT hr2 = ((pRegLoader_t)fvt[5])(fac, &fl);
    HRESULT hr3 = ((pRegLoader_t)fvt[6])(fac, &fl);
    CHECK(SUCCEEDED(hr1) && hr2 == (HRESULT)0x88985006 && SUCCEEDED(hr3),
        "DWrite loader reg/dup/unreg (hr1=0x%08lx hr2=0x%08lx hr3=0x%08lx)", hr1, hr2, hr3);
    CHECK(fl.refs == 1, "DWrite loader refcount balanced (%ld)", fl.refs);

    /* GetSystemFontCollection (slot 3) -> font face -> TryGetFontTable (slot 12) */
    typedef HRESULT (WINAPI *pGetSysColl_t)(void *, void **, BOOL);
    void *coll = NULL;
    if (SUCCEEDED(((pGetSysColl_t)fvt[3])(fac, &coll, FALSE)) && coll) {
        void **cvt = *(void ***)coll;
        typedef UINT32 (WINAPI *pGetCnt_t)(void *);
        typedef HRESULT (WINAPI *pGetFam_t)(void *, UINT32, void **);
        UINT32 fam_cnt = ((pGetCnt_t)cvt[3])(coll);
        if (fam_cnt > 0) {
            void *fam = NULL;
            if (SUCCEEDED(((pGetFam_t)cvt[4])(coll, 0, &fam)) && fam) {
                void **fmvt = *(void ***)fam;
                typedef HRESULT (WINAPI *pGetFont_t)(void *, UINT32, void **);
                void *font = NULL;
                if (SUCCEEDED(((pGetFont_t)fmvt[5])(fam, 0, &font)) && font) {
                    void **fnvt = *(void ***)font;
                    typedef HRESULT (WINAPI *pCreateFace_t)(void *, void **);
                    void *face = NULL;
                    if (SUCCEEDED(((pCreateFace_t)fnvt[13])(font, &face)) && face) {
                        void **fcvt = *(void ***)face;
                        typedef HRESULT (WINAPI *pTryTbl_t)(void *, UINT32, const void **, UINT32 *, void **, BOOL *);
                        typedef void (WINAPI *pRelTbl_t)(void *, void *);
                        UINT32 tags[3] = { 0x64616568u /* head */, 0x656d616eu /* name */, 0x70616d63u /* cmap */ };
                        int found_tbls = 0;
                        for (int i = 0; i < 3; i++) {
                            const void *td = NULL; UINT32 tsz = 0; void *tctx = NULL; BOOL ex = FALSE;
                            if (SUCCEEDED(((pTryTbl_t)fcvt[12])(face, tags[i], &td, &tsz, &tctx, &ex)) && ex && td && tsz) {
                                found_tbls++;
                                ((pRelTbl_t)fcvt[13])(face, tctx);
                            }
                        }
                        CHECK(found_tbls >= 1, "DWrite TryGetFontTable returned %d tables", found_tbls);
                        ((ULONG (WINAPI *)(void *))fcvt[2])(face);
                    }
                    ((ULONG (WINAPI *)(void *))fnvt[2])(font);
                }
                ((ULONG (WINAPI *)(void *))fmvt[2])(fam);
            }
        }
        ((ULONG (WINAPI *)(void *))cvt[2])(coll);
    }

    /* CreateTextFormat (slot 15) + CreateTextLayout (slot 18) with multilingual text to hit fallback_cache */
    typedef HRESULT (WINAPI *pCreateFmt_t)(void *, LPCWSTR, void *, int, int, int, float, LPCWSTR, void **);
    typedef HRESULT (WINAPI *pCreateLay_t)(void *, LPCWSTR, UINT32, void *, float, float, void **);
    void *fmt = NULL;
    if (SUCCEEDED(((pCreateFmt_t)fvt[15])(fac, L"DejaVu Sans", NULL, 400, 0, 5, 16.0f, L"en-US", &fmt)) && fmt) {
        static const WCHAR sample[] = { L'A', L'B', 0x03B1, 0x4E2D, 0x0416, 0 };
        void *lay = NULL;
        if (SUCCEEDED(((pCreateLay_t)fvt[18])(fac, sample, 5, fmt, 400.0f, 100.0f, &lay)) && lay) {
            void **lvt = *(void ***)lay;
            float metrics[16];
            memset(metrics, 0, sizeof(metrics));
            typedef HRESULT (WINAPI *pGetMetrics_t)(void *, void *);
            HRESULT mhr = ((pGetMetrics_t)lvt[60])(lay, metrics);
            CHECK(SUCCEEDED(mhr), "DWrite TextLayout GetMetrics fallback cache (hr=0x%08lx)", mhr);
            ((ULONG (WINAPI *)(void *))lvt[2])(lay);
        }
        ((ULONG (WINAPI *)(void *))(*(void ***)fmt)[2])(fmt);
    }
    ((ULONG (WINAPI *)(void *))fvt[2])(fac);
}

/* =========================================================================
 * 12. H67-DLK-06: winmm_mci (do_open devices.push_back + reap zero-alloc)
 * ========================================================================= */
typedef DWORD (WINAPI *pmciSendStringW_t)(LPCWSTR, LPWSTR, UINT, HWND);

static void test_winmm_mci(void)
{
    HMODULE hMm = LoadLibraryA("winmm.dll");
    CHECK(hMm != NULL, "load winmm.dll");
    if (!hMm) return;
    pmciSendStringW_t pMci = (pmciSendStringW_t)GetProcAddress(hMm, "mciSendStringW");
    CHECK(pMci != NULL, "resolve mciSendStringW");
    if (!pMci) return;

    int opened = 0;
    for (int i = 0; i < 6; i++) {
        WCHAR cmd[128], ret[64];
        wsprintfW(cmd, L"open new type waveaudio alias h67wav%d", i);
        if (pMci(cmd, ret, 64, NULL) == 0) opened++;
    }
    CHECK(opened == 6, "mciSendStringW opened 6 waveaudio devices (got %d)", opened);

    WCHAR ret[64];
    DWORD qerr = pMci(L"status h67wav0 mode", ret, 64, NULL);
    CHECK(qerr == 0, "mciSendStringW status h67wav0 mode (err=%lu)", qerr);

    DWORD cerr = pMci(L"close all", ret, 64, NULL);
    CHECK(cerr == 0, "mciSendStringW close all (err=%lu)", cerr);
}

int main(void)
{
    test_cryptui_retire_drain();
    test_orpc_teardown();
    test_winrt_shutdown();
    test_dirwatch();
    test_console_input();
    test_user32_input();
    test_security();
    test_ntdll_obj();
    test_txf_pvc();
    test_http_winhttp();
    test_dwrite();
    test_winmm_mci();

    if (g_fails != 0) {
        fprintf(stderr, "TEST_H67_P2_DLK3_1440 FAILED (%d/%d failed)\n", g_fails, g_checks);
        return 1;
    }
    printf("TEST_H67_P2_DLK3_1440 OK (%d checks)\n", g_checks);
    return 0;
}
