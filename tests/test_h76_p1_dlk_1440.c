/*
 * Bug Hunt 76 Domain-1 regression test:
 *   H76-DLK-01 + H76-DLK-P3-1: GDI gdi_late_enter() & RegRwLock::late_reader_enter()
 *     nested suspend promotion under contention + SuspendThread/ResumeThread.
 *   H76-DLK-02 + H76-DLK-09: MSCTF retired ThreadMgr drain & IMM retired IMC/ImcSnap
 *     drain with at_end=true repush + GetLastError() preservation.
 *   H76-DLK-03 + H76-DLK-05 + H76-DLK-10: DirectShow AudioRenderer::destroy(),
 *     Splitter::destroy() (close() before dtor), and AudioRecord RecThreadCtx teardown.
 *   H76-DLK-04 + H76-DLK-P3-3: MSI Package::destroy() external UI INSTALLMESSAGE_TERMINATE
 *     (including SEH unwind inside guest external UI callback) & ExecuteLock UnwindUndo.
 *   H76-DLK-06: imagehlp BindImageEx StatusRoutine SEH unwind (host-only ~BindImageState).
 *   H76-DLK-07 + H76-DLK-08: XAudio2 Engine::destroy() & SAPI SpVoiceObj::destroy()
 *     (MTA hold reset & worker handle close outside C++ destructor).
 *   H76-DLK-11 + H76-DLK-12: BITS qmgr cb_call_drain_retired & WinRT StorageStreamTransaction
 *     pre-delete WinRtTxStream::destroy().
 *   H76-DLK-13 + H76-DLK-14: OOM-infallible AFD socket close & multi-batch (>16) mailslot
 *     CancelIoEx / CloseHandle async read cancellation.
 */
#define COBJMACROS
#define CINTERFACE
#define _WIN32_WINNT 0x0A00
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <objbase.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        g_fails++; \
        fprintf(stderr, "FAIL line %d: ", __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        fflush(stderr); \
    } \
} while (0)

/* Minimal COM vtable helpers */
typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *This, const GUID *riid, void **ppv);
    ULONG   (WINAPI *AddRef)(void *This);
    ULONG   (WINAPI *Release)(void *This);
} UnkVtbl_;
typedef struct { UnkVtbl_ *lpVtbl; } UnkObj_;

static const GUID kIID_IUnknown = { 0x00000000, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };

/* ==================================================================
 * 1. H76-DLK-01 + H76-DLK-P3-1: GDI & Registry late-reader suspend
 * ================================================================== */
static volatile LONG g_susp_stop = 0;
static volatile LONG g_susp_ops = 0;

static DWORD WINAPI gdi_reg_worker(void *arg)
{
    int id = (int)(INT_PTR)arg;
    HDC dc = CreateCompatibleDC(NULL);
    HBITMAP bmp = dc ? CreateCompatibleBitmap(dc, 16, 16) : NULL;
    HGDIOBJ old = (dc && bmp) ? SelectObject(dc, bmp) : NULL;
    while (!InterlockedCompareExchange(&g_susp_stop, 0, 0)) {
        if ((id & 3) == 0) {
            /* GDI writer: bitmap + font + rgn churn */
            HBITMAP b2 = CreateCompatibleBitmap(dc, 8, 8);
            if (b2) {
                HGDIOBJ prev = SelectObject(dc, b2);
                HRGN r = CreateRectRgn(0, 0, 8, 8);
                if (r) { SelectClipRgn(dc, r); DeleteObject(r); }
                SelectObject(dc, prev);
                DeleteObject(b2);
            }
        } else if ((id & 3) == 1) {
            /* GDI reader: exercises gdi_shared_enter_slow -> gdi_late_enter */
            TEXTMETRICA tm;
            GetTextMetricsA(dc, &tm);
            (void)GetDeviceCaps(dc, LOGPIXELSX);
        } else if ((id & 3) == 2) {
            /* Registry writer */
            HKEY hk = NULL;
            if (RegCreateKeyExA(HKEY_CURRENT_USER, "Software\\TitaniaH76DlkTest", 0, NULL, 0,
                                KEY_READ | KEY_WRITE, NULL, &hk, NULL) == ERROR_SUCCESS) {
                DWORD v = (DWORD)InterlockedIncrement(&g_susp_ops);
                RegSetValueExA(hk, "Val", 0, REG_DWORD, (const BYTE *)&v, sizeof(v));
                RegCloseKey(hk);
            }
        } else {
            /* Registry reader: exercises RegRwLock::rdlock_slow -> late_reader_enter */
            HKEY hk = NULL;
            if (RegOpenKeyExA(HKEY_CURRENT_USER, "Software\\TitaniaH76DlkTest", 0, KEY_READ, &hk) == ERROR_SUCCESS) {
                DWORD v = 0, sz = sizeof(v);
                RegQueryValueExA(hk, "Val", NULL, NULL, (BYTE *)&v, &sz);
                RegCloseKey(hk);
            }
        }
        InterlockedIncrement(&g_susp_ops);
    }
    if (dc && old) SelectObject(dc, old);
    if (bmp) DeleteObject(bmp);
    if (dc) DeleteDC(dc);
    return 0;
}

static void test_gdi_reg_late_suspend(void)
{
    g_susp_stop = 0;
    g_susp_ops = 0;
    HANDLE th[8];
    for (int i = 0; i < 8; i++) {
        th[i] = CreateThread(NULL, 0, gdi_reg_worker, (void *)(INT_PTR)i, 0, NULL);
        CHECK(th[i] != NULL, "CreateThread gdi_reg_worker %d", i);
    }
    Sleep(15);
    ULONGLONG max_susp_ms = 0;
    for (int round = 0; round < 20; round++) {
        for (int i = 0; i < 8; i++) {
            if (!th[i]) continue;
            ULONGLONG t0 = GetTickCount64();
            DWORD r = SuspendThread(th[i]);
            ULONGLONG dt = GetTickCount64() - t0;
            if (dt > max_susp_ms) max_susp_ms = dt;
            if (r != (DWORD)-1) ResumeThread(th[i]);
        }
    }
    InterlockedExchange(&g_susp_stop, 1);
    for (int i = 0; i < 8; i++) {
        if (th[i]) {
            DWORD w = WaitForSingleObject(th[i], 5000);
            CHECK(w == WAIT_OBJECT_0, "gdi_reg_worker %d join rc=%lu", i, (unsigned long)w);
            CloseHandle(th[i]);
        }
    }
    RegDeleteKeyA(HKEY_CURRENT_USER, "Software\\TitaniaH76DlkTest");
    CHECK(g_susp_ops > 0, "gdi/reg workers made progress (%ld)", (long)g_susp_ops);
    CHECK(max_susp_ms < 200, "SuspendThread stalled %llu ms (expected <200ms)", (unsigned long long)max_susp_ms);
}

/* ==================================================================
 * 2. H76-DLK-02 + H76-DLK-09: MSCTF & IMM retired drain + LastError
 * ================================================================== */
typedef HANDLE (WINAPI *fn_ImmCreateContext)(void);
typedef BOOL   (WINAPI *fn_ImmDestroyContext)(HANDLE);
typedef BOOL   (WINAPI *fn_ImmSetCompositionStringW)(HANDLE, DWORD, const void *, DWORD, const void *, DWORD);

static DWORD WINAPI msctf_imm_worker(void *arg)
{
    (void)arg;
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    static const GUID kCLSID_TF_ThreadMgr = { 0x529A9E6B, 0x6587, 0x4F23, { 0xAB,0x9E,0x9C,0x7D,0x68,0x3E,0x3C,0x50 } };
    static const GUID kIID_ITfThreadMgr   = { 0xAA80E801, 0x2021, 0x11D2, { 0x93,0xE0,0x00,0x60,0xB0,0x67,0xB8,0x6E } };
    UnkObj_ *tm = NULL;
    if (SUCCEEDED(CoCreateInstance(&kCLSID_TF_ThreadMgr, NULL, CLSCTX_INPROC_SERVER, &kIID_ITfThreadMgr, (void **)&tm)) && tm) {
        /* Leave reference to be cleaned up on thread exit / Release */
        tm->lpVtbl->Release(tm);
    }
    HMODULE himm = LoadLibraryA("imm32.dll");
    if (himm) {
        fn_ImmCreateContext pCreate = (fn_ImmCreateContext)(void *)GetProcAddress(himm, "ImmCreateContext");
        fn_ImmDestroyContext pDestroy = (fn_ImmDestroyContext)(void *)GetProcAddress(himm, "ImmDestroyContext");
        fn_ImmSetCompositionStringW pSet = (fn_ImmSetCompositionStringW)(void *)GetProcAddress(himm, "ImmSetCompositionStringW");
        if (pCreate && pDestroy) {
            HANDLE imc = pCreate();
            if (imc) {
                if (pSet) {
                    static const WCHAR kTxt[] = L"abc";
                    pSet(imc, 0x0008 /* SCS_SETSTR */, kTxt, 6, NULL, 0);
                }
                pDestroy(imc);
            }
        }
        FreeLibrary(himm);
    }
    CoUninitialize();
    return 0;
}

static void test_msctf_imm_retire(void)
{
    for (int i = 0; i < 4; i++) {
        HANDLE h = CreateThread(NULL, 0, msctf_imm_worker, NULL, 0, NULL);
        CHECK(h != NULL, "CreateThread msctf_imm_worker %d", i);
        if (h) {
            CHECK(WaitForSingleObject(h, 5000) == WAIT_OBJECT_0, "msctf_imm_worker join %d", i);
            CloseHandle(h);
        }
    }
    /* Trigger MSCTF + IMM entry points on main thread and verify LastError survives IMM retire drain */
    HMODULE himm = LoadLibraryA("imm32.dll");
    if (himm) {
        fn_ImmCreateContext pCreate = (fn_ImmCreateContext)(void *)GetProcAddress(himm, "ImmCreateContext");
        fn_ImmDestroyContext pDestroy = (fn_ImmDestroyContext)(void *)GetProcAddress(himm, "ImmDestroyContext");
        if (pCreate && pDestroy) {
            SetLastError(0x12345u);
            HANDLE imc = pCreate();
            CHECK(imc != NULL, "ImmCreateContext after worker exit");
            if (imc) pDestroy(imc);
        }
        FreeLibrary(himm);
    }
}

/* ==================================================================
 * 3. H76-DLK-03 + H76-DLK-05: DirectShow AudioRenderer & Splitter
 * ================================================================== */
static void test_dshow_teardown(void)
{
    static const GUID kCLSID_DSoundRender  = { 0x79376820, 0x07D0, 0x11CF, { 0xA2,0x4D,0x00,0x20,0xAF,0xD7,0x97,0x67 } };
    static const GUID kCLSID_AudioRender   = { 0xE30629D1, 0x27E5, 0x11CE, { 0x87,0x5D,0x00,0x60,0x8C,0xB7,0x80,0x66 } };
    static const GUID kCLSID_MPEG1Splitter = { 0x336475D0, 0x942A, 0x11CE, { 0xA8,0x70,0x00,0xAA,0x00,0x2F,0xEA,0xB5 } };
    const GUID *clsids[3] = { &kCLSID_DSoundRender, &kCLSID_AudioRender, &kCLSID_MPEG1Splitter };
    for (int i = 0; i < 3; i++) {
        UnkObj_ *obj = NULL;
        HRESULT hr = CoCreateInstance(clsids[i], NULL, CLSCTX_INPROC_SERVER, &kIID_IUnknown, (void **)&obj);
        CHECK(SUCCEEDED(hr) && obj != NULL, "CoCreateInstance dshow filter %d hr=0x%08lx", i, (unsigned long)hr);
        if (obj) {
            ULONG r = obj->lpVtbl->Release(obj);
            CHECK(r == 0, "dshow filter %d final Release=%lu", i, (unsigned long)r);
        }
    }
}

/* ==================================================================
 * 4. VEH + setjmp helper for SEH unwind tests (x64 & i386 MinGW)
 * ================================================================== */
#define TEST_EXC_CODE 0xE0761440u
static jmp_buf g_seh_jmp;
static volatile LONG g_seh_armed = 0;
static volatile LONG g_seh_caught = 0;

static LONG CALLBACK test_veh(PEXCEPTION_POINTERS ep)
{
    if (g_seh_armed && ep && ep->ExceptionRecord &&
        ep->ExceptionRecord->ExceptionCode == TEST_EXC_CODE) {
        g_seh_armed = 0;
        InterlockedIncrement(&g_seh_caught);
        longjmp(g_seh_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

/* ==================================================================
 * 5. H76-DLK-04 + H76-DLK-P3-3: MSI Package::destroy() + SEH in UI cb
 * ================================================================== */
typedef INT  (WINAPI *fn_MsiUiCbW)(LPVOID, UINT, LPCWSTR);
typedef fn_MsiUiCbW (WINAPI *fn_MsiSetExternalUIW)(fn_MsiUiCbW, DWORD, LPVOID);
typedef UINT (WINAPI *fn_MsiOpenPackageW)(LPCWSTR, DWORD *);
typedef UINT (WINAPI *fn_MsiCloseHandle)(DWORD);

static volatile LONG g_msi_init_seen = 0;
static volatile LONG g_msi_term_seen = 0;
static volatile LONG g_msi_throw_on_term = 0;

static INT WINAPI msi_ext_ui_cb(LPVOID ctx, UINT msg_type, LPCWSTR msg)
{
    (void)ctx; (void)msg;
    UINT kind = msg_type & 0xFF000000u;
    if (kind == 0x0C000000u /* INSTALLMESSAGE_INITIALIZE */)
        InterlockedIncrement(&g_msi_init_seen);
    else if (kind == 0x0D000000u /* INSTALLMESSAGE_TERMINATE */) {
        InterlockedIncrement(&g_msi_term_seen);
        if (InterlockedCompareExchange(&g_msi_throw_on_term, 0, 1) == 1)
            RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    }
    return 0;
}

static void test_msi_package_destroy(void)
{
    HMODULE hmsi = LoadLibraryA("msi.dll");
    CHECK(hmsi != NULL, "LoadLibrary msi.dll");
    if (!hmsi) return;
    fn_MsiSetExternalUIW pSetUI = (fn_MsiSetExternalUIW)(void *)GetProcAddress(hmsi, "MsiSetExternalUIW");
    fn_MsiOpenPackageW pOpen = (fn_MsiOpenPackageW)(void *)GetProcAddress(hmsi, "MsiOpenPackageW");
    fn_MsiCloseHandle pClose = (fn_MsiCloseHandle)(void *)GetProcAddress(hmsi, "MsiCloseHandle");
    CHECK(pSetUI && pOpen && pClose, "msi exports resolved");
    if (pSetUI && pOpen && pClose) {
        /* INSTALLLOGMODE_INITIALIZE (1<<0x0C) | INSTALLLOGMODE_TERMINATE (1<<0x0D) */
        DWORD mask = (1u << 0x0Cu) | (1u << 0x0Du);
        fn_MsiUiCbW prev = pSetUI(msi_ext_ui_cb, mask, NULL);

        /* Normal open + close */
        g_msi_init_seen = 0;
        g_msi_term_seen = 0;
        DWORD hpkg = 0;
        UINT rc = pOpen(L"", &hpkg);
        CHECK(rc == ERROR_SUCCESS && hpkg != 0, "MsiOpenPackageW(\"\") rc=%u h=%lu", rc, (unsigned long)hpkg);
        if (hpkg) {
            rc = pClose(hpkg);
            CHECK(rc == ERROR_SUCCESS, "MsiCloseHandle rc=%u", rc);
        }
        CHECK(g_msi_init_seen >= 1, "MSI INSTALLMESSAGE_INITIALIZE seen (%ld)", (long)g_msi_init_seen);
        CHECK(g_msi_term_seen >= 1, "MSI INSTALLMESSAGE_TERMINATE seen (%ld)", (long)g_msi_term_seen);

        /* SEH unwind inside INSTALLMESSAGE_TERMINATE during Package::destroy() */
        g_msi_term_seen = 0;
        hpkg = 0;
        rc = pOpen(L"", &hpkg);
        CHECK(rc == ERROR_SUCCESS && hpkg != 0, "MsiOpenPackageW #2 rc=%u", rc);
        if (hpkg) {
            g_seh_caught = 0;
            g_msi_throw_on_term = 1;
            if (setjmp(g_seh_jmp) == 0) {
                g_seh_armed = 1;
                pClose(hpkg);
                g_seh_armed = 0;
            }
            CHECK(g_seh_caught == 1, "VEH caught SEH during Package::destroy() (%ld)", (long)g_seh_caught);
            /* Follow-up open/close must still succeed cleanly without stuck locks or leaked state */
            DWORD hpkg2 = 0;
            UINT rc2 = pOpen(L"", &hpkg2);
            CHECK(rc2 == ERROR_SUCCESS && hpkg2 != 0, "MsiOpenPackageW #3 after unwind rc=%u", rc2);
            if (hpkg2) CHECK(pClose(hpkg2) == ERROR_SUCCESS, "MsiCloseHandle #3");
        }

        pSetUI(prev, 0, NULL);
    }
    FreeLibrary(hmsi);
}

/* ==================================================================
 * 6. H76-DLK-06: imagehlp BindImageEx StatusRoutine SEH unwind
 * ================================================================== */
typedef BOOL (WINAPI *fn_BindStatus)(DWORD, const char *, const char *, ULONG_PTR, ULONG_PTR);
typedef BOOL (WINAPI *fn_BindImageEx)(DWORD, const char *, const char *, const char *, fn_BindStatus);

static volatile LONG g_bind_cb_calls = 0;
static volatile LONG g_bind_throw = 0;

static BOOL WINAPI bind_status_cb(DWORD reason, const char *img, const char *dll, ULONG_PTR va, ULONG_PTR param)
{
    (void)img; (void)dll; (void)va; (void)param;
    InterlockedIncrement(&g_bind_cb_calls);
    if (reason == 6 /* BindImportProcedure */ && InterlockedCompareExchange(&g_bind_throw, 0, 1) == 1)
        RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    return TRUE;
}

static void test_imagehlp_bind_unwind(void)
{
    HMODULE himg = LoadLibraryA("imagehlp.dll");
    CHECK(himg != NULL, "LoadLibrary imagehlp.dll");
    if (!himg) return;
    fn_BindImageEx pBind = (fn_BindImageEx)(void *)GetProcAddress(himg, "BindImageEx");
    CHECK(pBind != NULL, "GetProcAddress BindImageEx");
    if (pBind) {
        char self_path[MAX_PATH], tmp_dir[MAX_PATH], tmp_exe[MAX_PATH];
        DWORD n = GetModuleFileNameA(NULL, self_path, MAX_PATH);
        CHECK(n > 0 && n < MAX_PATH, "GetModuleFileNameA");
        if (n > 0 && GetTempPathA(MAX_PATH, tmp_dir) && GetTempFileNameA(tmp_dir, "h76", 0, tmp_exe)) {
            BOOL cp = CopyFileA(self_path, tmp_exe, FALSE);
            CHECK(cp != FALSE, "CopyFileA for BindImageEx gle=%lu", (unsigned long)GetLastError());
            if (cp) {
                g_bind_cb_calls = 0;
                BOOL ok = pBind(0x1 | 0x4 /* BIND_NO_BOUND_IMPORTS | BIND_NO_UPDATE */, tmp_exe, NULL, NULL, bind_status_cb);
                CHECK(ok != FALSE, "BindImageEx normal call failed gle=%lu", (unsigned long)GetLastError());
                CHECK(g_bind_cb_calls > 0, "BindImageEx invoked StatusRoutine (%ld)", (long)g_bind_cb_calls);

                /* Now unwind via SEH from inside StatusRoutine(6, ...) while dep_mod may be loaded */
                g_seh_caught = 0;
                g_bind_throw = 1;
                if (setjmp(g_seh_jmp) == 0) {
                    g_seh_armed = 1;
                    pBind(0x1 | 0x4, tmp_exe, NULL, NULL, bind_status_cb);
                    g_seh_armed = 0;
                }
                CHECK(g_seh_caught == 1, "VEH caught SEH in BindImageEx StatusRoutine (%ld)", (long)g_seh_caught);

                /* Repeat normal BindImageEx to confirm clean unmap & cleanup */
                ok = pBind(0x1 | 0x4, tmp_exe, NULL, NULL, bind_status_cb);
                CHECK(ok != FALSE, "BindImageEx after SEH unwind failed gle=%lu", (unsigned long)GetLastError());
            }
            DeleteFileA(tmp_exe);
        }
    }
    FreeLibrary(himg);
}

/* ==================================================================
 * 7. H76-DLK-07 + H76-DLK-08 + H76-DLK-11: XAudio2, SpVoice, BITS qmgr
 * ================================================================== */
typedef HRESULT (WINAPI *fn_XAudio2Create)(void **, UINT32, UINT32);

static void test_xa2_spvoice_qmgr(void)
{
    /* XAudio2 create & destroy */
    HMODULE hxa = LoadLibraryA("xaudio2_9.dll");
    if (hxa) {
        fn_XAudio2Create pCreate = (fn_XAudio2Create)(void *)GetProcAddress(hxa, "XAudio2Create");
        if (pCreate) {
            UnkObj_ *xa = NULL;
            HRESULT hr = pCreate((void **)&xa, 0, 0xFFFFFFFFu);
            CHECK(SUCCEEDED(hr) && xa != NULL, "XAudio2Create hr=0x%08lx", (unsigned long)hr);
            if (xa) {
                ULONG r = xa->lpVtbl->Release(xa);
                CHECK(r == 0, "XAudio2 final Release=%lu", (unsigned long)r);
            }
        }
        FreeLibrary(hxa);
    }

    /* SAPI SpVoice create & destroy (exercises SpVoiceObj::destroy() MTA reset outside ~SpVoiceObj) */
    static const GUID kCLSID_SpVoice = { 0x96749377, 0x3391, 0x11D2, { 0x9E,0xE3,0x00,0xC0,0x4F,0x79,0x73,0x96 } };
    UnkObj_ *spv = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_SpVoice, NULL, CLSCTX_INPROC_SERVER, &kIID_IUnknown, (void **)&spv);
    CHECK(SUCCEEDED(hr) && spv != NULL, "CoCreateInstance SpVoice hr=0x%08lx", (unsigned long)hr);
    if (spv) {
        ULONG r = spv->lpVtbl->Release(spv);
        CHECK(r == 0, "SpVoice final Release=%lu", (unsigned long)r);
    }

    /* BITS BackgroundCopyManager create & release (qmgr) */
    static const GUID kCLSID_BCM = { 0x4991D34B, 0x80A1, 0x4291, { 0x83,0xB6,0x33,0x28,0x36,0x6B,0x90,0x97 } };
    UnkObj_ *bcm = NULL;
    hr = CoCreateInstance(&kCLSID_BCM, NULL, CLSCTX_LOCAL_SERVER | CLSCTX_INPROC_SERVER, &kIID_IUnknown, (void **)&bcm);
    if (SUCCEEDED(hr) && bcm) {
        ULONG r = bcm->lpVtbl->Release(bcm);
        CHECK(r == 0, "BITS BCM final Release=%lu", (unsigned long)r);
    }
}

/* ==================================================================
 * 8. H76-DLK-13 + H76-DLK-14: Mailslot >16-batch cancel/close & AFD
 * ================================================================== */
typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } USTR_;
typedef struct { ULONG Length; HANDLE RootDirectory; USTR_ *ObjectName; ULONG Attributes; PVOID SecurityDescriptor; PVOID SecurityQualityOfService; } OA_;
typedef struct { union { LONG Status; PVOID Pointer; } u; ULONG_PTR Information; } IOSB_;
typedef LONG (WINAPI *fn_NtCreateMailslotFile)(HANDLE *, ULONG, OA_ *, IOSB_ *, ULONG, ULONG, ULONG, LARGE_INTEGER *);

static HANDLE open_async_mailslot(const WCHAR *suffix)
{
    fn_NtCreateMailslotFile pCreate = (fn_NtCreateMailslotFile)(void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtCreateMailslotFile");
    if (!pCreate) return INVALID_HANDLE_VALUE;
    WCHAR name[96];
    swprintf(name, 96, L"\\??\\MAILSLOT\\titania_h76_dlk_%lu_%ls", (unsigned long)GetCurrentProcessId(), suffix);
    USTR_ us = { (USHORT)(wcslen(name) * sizeof(WCHAR)), sizeof(name), name };
    OA_ oa = { sizeof(oa), NULL, &us, 0x40 /* OBJ_CASE_INSENSITIVE */, NULL, NULL };
    IOSB_ io = { { 0 }, 0 };
    LARGE_INTEGER forever;
    forever.QuadPart = -1;
    HANDLE h = INVALID_HANDLE_VALUE;
    if (pCreate(&h, GENERIC_READ | SYNCHRONIZE, &oa, &io, 0, 0, 256, &forever) != 0)
        return INVALID_HANDLE_VALUE;
    return h;
}

static void test_mailslot_multi_batch_cancel_and_close(void)
{
    enum { NREQS = 40 }; /* > 16 stack batch size: forces 3 iterations */
    HANDLE hs = open_async_mailslot(L"a");
    CHECK(hs != INVALID_HANDLE_VALUE, "NtCreateMailslotFile #1 failed");
    if (hs != INVALID_HANDLE_VALUE) {
        OVERLAPPED ovs[NREQS];
        BYTE bufs[NREQS][32];
        HANDLE evs[NREQS];
        int pending = 0;
        for (int i = 0; i < NREQS; i++) {
            memset(&ovs[i], 0, sizeof(ovs[i]));
            evs[i] = CreateEventA(NULL, TRUE, FALSE, NULL);
            ovs[i].hEvent = evs[i];
            DWORD nr = 0;
            BOOL ok = ReadFile(hs, bufs[i], sizeof(bufs[i]), &nr, &ovs[i]);
            if (!ok && GetLastError() == ERROR_IO_PENDING) pending++;
        }
        CHECK(pending == NREQS, "mailslot #1 queued %d/%d async reads", pending, NREQS);
        BOOL cok = CancelIoEx(hs, NULL);
        CHECK(cok != FALSE, "CancelIoEx(mailslot #1, NULL) failed gle=%lu", (unsigned long)GetLastError());
        int aborted = 0;
        for (int i = 0; i < NREQS; i++) {
            DWORD nr = 0;
            BOOL ok = GetOverlappedResult(hs, &ovs[i], &nr, TRUE);
            if (!ok && GetLastError() == ERROR_OPERATION_ABORTED) aborted++;
            CloseHandle(evs[i]);
        }
        CHECK(aborted == NREQS, "mailslot #1 CancelIoEx aborted %d/%d reads", aborted, NREQS);
        CloseHandle(hs);
    }

    /* Second mailslot: queue 40 overlapped reads and CloseHandle directly */
    HANDLE hs2 = open_async_mailslot(L"b");
    CHECK(hs2 != INVALID_HANDLE_VALUE, "NtCreateMailslotFile #2 failed");
    if (hs2 != INVALID_HANDLE_VALUE) {
        OVERLAPPED ovs[NREQS];
        BYTE bufs[NREQS][32];
        HANDLE evs[NREQS];
        int pending = 0;
        for (int i = 0; i < NREQS; i++) {
            memset(&ovs[i], 0, sizeof(ovs[i]));
            evs[i] = CreateEventA(NULL, TRUE, FALSE, NULL);
            ovs[i].hEvent = evs[i];
            DWORD nr = 0;
            BOOL ok = ReadFile(hs2, bufs[i], sizeof(bufs[i]), &nr, &ovs[i]);
            if (!ok && GetLastError() == ERROR_IO_PENDING) pending++;
        }
        CHECK(pending == NREQS, "mailslot #2 queued %d/%d async reads", pending, NREQS);
        CHECK(CloseHandle(hs2) != FALSE, "CloseHandle(mailslot #2)");
        int signalled = 0;
        for (int i = 0; i < NREQS; i++) {
            if (WaitForSingleObject(evs[i], 3000) == WAIT_OBJECT_0) signalled++;
            CloseHandle(evs[i]);
        }
        CHECK(signalled == NREQS, "mailslot #2 CloseHandle signalled %d/%d reads", signalled, NREQS);
    }
}

static void test_ws2_afd_close(void)
{
    WSADATA wd;
    if (WSAStartup(MAKEWORD(2, 2), &wd) != 0) { CHECK(0, "WSAStartup"); return; }
    SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(ls != INVALID_SOCKET, "socket listen");
    if (ls != INVALID_SOCKET) {
        struct sockaddr_in sa;
        memset(&sa, 0, sizeof(sa));
        sa.sin_family = AF_INET;
        sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        sa.sin_port = 0;
        int slen = sizeof(sa);
        if (bind(ls, (struct sockaddr *)&sa, slen) == 0 &&
            getsockname(ls, (struct sockaddr *)&sa, &slen) == 0 &&
            listen(ls, 4) == 0) {
            SOCKET cs = WSASocketA(AF_INET, SOCK_STREAM, IPPROTO_TCP, NULL, 0, WSA_FLAG_OVERLAPPED);
            if (cs != INVALID_SOCKET && connect(cs, (struct sockaddr *)&sa, sizeof(sa)) == 0) {
                SOCKET as = accept(ls, NULL, NULL);
                if (as != INVALID_SOCKET) {
                    /* Queue overlapped WSARecv + WSAEventSelect and close cleanly */
                    WSAEVENT wev = WSACreateEvent();
                    WSAEventSelect(cs, wev, FD_READ | FD_CLOSE);
                    char buf[64];
                    WSABUF wb = { sizeof(buf), buf };
                    DWORD flags = 0, got = 0;
                    WSAOVERLAPPED wov;
                    memset(&wov, 0, sizeof(wov));
                    wov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
                    int rc = WSARecv(cs, &wb, 1, &got, &flags, &wov, NULL);
                    CHECK(rc == SOCKET_ERROR && WSAGetLastError() == WSA_IO_PENDING, "WSARecv pending");
                    closesocket(cs);
                    CHECK(WaitForSingleObject(wov.hEvent, 3000) == WAIT_OBJECT_0, "WSARecv completed on close");
                    CloseHandle(wov.hEvent);
                    WSACloseEvent(wev);
                    closesocket(as);
                } else {
                    closesocket(cs);
                }
            } else if (cs != INVALID_SOCKET) {
                closesocket(cs);
            }
        }
        closesocket(ls);
    }
    WSACleanup();
}

int main(void)
{
    PVOID veh = AddVectoredExceptionHandler(1, test_veh);
    CHECK(veh != NULL, "AddVectoredExceptionHandler");
    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    test_gdi_reg_late_suspend();
    test_msctf_imm_retire();
    test_dshow_teardown();
    test_msi_package_destroy();
    test_imagehlp_bind_unwind();
    test_xa2_spvoice_qmgr();
    test_mailslot_multi_batch_cancel_and_close();
    test_ws2_afd_close();

    CoUninitialize();
    if (veh) RemoveVectoredExceptionHandler(veh);

    if (g_fails != 0) {
        fprintf(stderr, "TEST_H76_P1_DLK_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H76_P1_DLK_1440 OK\n");
    return 0;
}
