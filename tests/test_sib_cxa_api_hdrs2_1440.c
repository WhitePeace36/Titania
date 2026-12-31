/*
 * Regression test for w1440-sib-cxa-api-hdrs2:
 * Exercises per-call-site compile-time-literal-enforced tt_cached_builtin slots
 * across the 9 internal headers + 5 .cpp files (cold + warm + concurrent +
 * Win64 XMM6-15 callee-saved preservation).
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winsock2.h>
#include <wincrypt.h>
#include <shellapi.h>
#include <objbase.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: %s (gle=%lu)\n", __LINE__, (msg), (unsigned long)GetLastError()); \
        g_fails++; \
    } \
} while (0)

#ifdef __x86_64__
static void xmm_fill(uint64_t seed)
{
    uint64_t v[20];
    for (int i = 0; i < 20; i++) v[i] = seed ^ (0x9E3779B97F4A7C15ULL * (uint64_t)(i + 1));
    __asm__ volatile(
        "movdqu 0x00(%0), %%xmm6\n\t"
        "movdqu 0x10(%0), %%xmm7\n\t"
        "movdqu 0x20(%0), %%xmm8\n\t"
        "movdqu 0x30(%0), %%xmm9\n\t"
        "movdqu 0x40(%0), %%xmm10\n\t"
        "movdqu 0x50(%0), %%xmm11\n\t"
        "movdqu 0x60(%0), %%xmm12\n\t"
        "movdqu 0x70(%0), %%xmm13\n\t"
        "movdqu 0x80(%0), %%xmm14\n\t"
        "movdqu 0x90(%0), %%xmm15\n\t"
        : : "r"(v) : "memory");
}
static int xmm_verify(uint64_t seed)
{
    uint64_t got[20], exp[20];
    for (int i = 0; i < 20; i++) exp[i] = seed ^ (0x9E3779B97F4A7C15ULL * (uint64_t)(i + 1));
    __asm__ volatile(
        "movdqu %%xmm6,  0x00(%0)\n\t"
        "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t"
        "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t"
        "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t"
        "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t"
        "movdqu %%xmm15, 0x90(%0)\n\t"
        : : "r"(got) : "memory");
    return memcmp(got, exp, sizeof(got)) == 0;
}
#else
static void xmm_fill(uint64_t seed) { (void)seed; }
static int xmm_verify(uint64_t seed) { (void)seed; return 1; }
#endif

/* 1. src/util/svc_main.h (qwave.dll!ServiceMain) */
static void test_svc_main(void)
{
    HMODULE m = LoadLibraryA("qwave.dll");
    CHECK(m != NULL, "LoadLibraryA(qwave.dll)");
    if (!m) return;
    typedef void (WINAPI *svc_main_t)(DWORD, LPWSTR *);
    svc_main_t fn = (svc_main_t)GetProcAddress(m, "ServiceMain");
    CHECK(fn != NULL, "qwave!ServiceMain");
    if (fn) {
        WCHAR name[] = L"QWave";
        LPWSTR argv[1] = { name };
        xmm_fill(0x11110001ULL);
        fn(1, argv); /* cold */
        CHECK(xmm_verify(0x11110001ULL), "ServiceMain cold XMM6-15");
        xmm_fill(0x11110002ULL);
        fn(1, argv); /* warm */
        CHECK(xmm_verify(0x11110002ULL), "ServiceMain warm XMM6-15");
        /* Edge case: empty argv[0] safely returns */
        WCHAR empty[] = L"";
        LPWSTR eargv[1] = { empty };
        fn(1, eargv);
    }
    FreeLibrary(m);
}

/* 2. src/shlwapi.cpp (SHAutoComplete -> IsWindow, SetPropW) + src/trayicon.cpp (Shell_NotifyIconW) + src/user32_xlate.cpp (DefFrameProcA/W) */
static LRESULT CALLBACK test_wndproc_a(HWND h, UINT m, WPARAM w, LPARAM l)
{
    return DefWindowProcA(h, m, w, l);
}

static void test_ui_shlwapi_tray_xlate(void)
{
    HMODULE shl = LoadLibraryA("shlwapi.dll");
    CHECK(shl != NULL, "LoadLibraryA(shlwapi.dll)");
    typedef HRESULT (WINAPI *shac_t)(HWND, DWORD);
    shac_t pSHAutoComplete = shl ? (shac_t)GetProcAddress(shl, "SHAutoComplete") : NULL;
    CHECK(pSHAutoComplete != NULL, "shlwapi!SHAutoComplete");

    WNDCLASSA wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = test_wndproc_a;
    wc.hInstance = GetModuleHandleA(NULL);
    wc.lpszClassName = "TtHdrs2TestClsA";
    CHECK(RegisterClassA(&wc) != 0, "RegisterClassA");

    HWND hwnd = CreateWindowExA(0, "TtHdrs2TestClsA", "init", WS_OVERLAPPEDWINDOW,
                                0, 0, 64, 64, NULL, NULL, wc.hInstance, NULL);
    CHECK(hwnd != NULL, "CreateWindowExA");
    if (hwnd) {
        if (pSHAutoComplete) {
            CHECK(pSHAutoComplete(NULL, 0) == E_INVALIDARG, "SHAutoComplete(NULL)");
            CHECK(pSHAutoComplete(hwnd, 0x30000000u) == E_INVALIDARG, "SHAutoComplete conflicting flags");
            xmm_fill(0x22220001ULL);
            CHECK(pSHAutoComplete(hwnd, 0x00000001u) == S_OK, "SHAutoComplete cold");
            CHECK(xmm_verify(0x22220001ULL), "SHAutoComplete cold XMM6-15");
            CHECK(GetPropW(hwnd, L"TitaniaAutoCompleteFlags") == (HANDLE)(uintptr_t)0x00000001u, "SHAutoComplete prop cold");
            xmm_fill(0x22220002ULL);
            CHECK(pSHAutoComplete(hwnd, 0x00000002u) == S_OK, "SHAutoComplete warm");
            CHECK(xmm_verify(0x22220002ULL), "SHAutoComplete warm XMM6-15");
            CHECK(GetPropW(hwnd, L"TitaniaAutoCompleteFlags") == (HANDLE)(uintptr_t)0x00000002u, "SHAutoComplete prop warm");
        }

        /* src/user32_xlate.cpp: DefFrameProcA/W target table init + A/W xlate */
        LRESULT lr1 = DefFrameProcA(hwnd, NULL, WM_NULL, 0, 0);
        LRESULT lr2 = DefFrameProcW(hwnd, NULL, WM_NULL, 0, 0);
        CHECK(lr1 == 0 && lr2 == 0, "DefFrameProcA/W WM_NULL");
        CHECK(SendMessageW(hwnd, WM_SETTEXT, 0, (LPARAM)L"HelloHdrs2") == TRUE, "SendMessageW WM_SETTEXT on ANSI window");
        char abuf[64] = {0};
        CHECK(SendMessageA(hwnd, WM_GETTEXT, sizeof(abuf), (LPARAM)abuf) == 10, "SendMessageA WM_GETTEXT");
        CHECK(strcmp(abuf, "HelloHdrs2") == 0, "A/W text translation match");

        /* src/trayicon.cpp: init_names() cached GetModuleFileNameW + RegisterWindowMessageW */
        NOTIFYICONDATAW nid;
        memset(&nid, 0, sizeof(nid));
        nid.cbSize = sizeof(nid);
        nid.hWnd = hwnd;
        nid.uID = 42;
        nid.uFlags = NIF_TIP;
        lstrcpyW(nid.szTip, L"Hdrs2Tray");
        /* Cold + warm calls (returns FALSE cleanly when no desktop tray watcher in sandbox) */
        Shell_NotifyIconW(NIM_DELETE, &nid);
        Shell_NotifyIconW(NIM_DELETE, &nid);
        CHECK(RegisterWindowMessageW(L"TaskbarCreated") != 0, "TaskbarCreated message registered");

        DestroyWindow(hwnd);
    }
    UnregisterClassA("TtHdrs2TestClsA", wc.hInstance);
    if (shl) FreeLibrary(shl);
}

/* 3. src/eat_grouped_sat.cpp (xolehlp.dll!DtcGetTransactionManagerC / Ex) */
static void test_xolehlp(void)
{
    HMODULE m = LoadLibraryA("xolehlp.dll");
    CHECK(m != NULL, "LoadLibraryA(xolehlp.dll)");
    if (!m) return;
    typedef HRESULT (__cdecl *dtcc_t)(const char *, const char *, const GUID *, DWORD, WORD, void *, void **);
    typedef HRESULT (__cdecl *dtcex_t)(const char *, const char *, const GUID *, DWORD, void *, void **);
    dtcc_t pC = (dtcc_t)GetProcAddress(m, "DtcGetTransactionManagerC");
    dtcex_t pEx = (dtcex_t)GetProcAddress(m, "DtcGetTransactionManagerEx");
    CHECK(pC != NULL && pEx != NULL, "xolehlp exports");
    if (pC && pEx) {
        void *out = (void *)(uintptr_t)0x1;
        CHECK(pC(NULL, NULL, &IID_IUnknown, 0, 0, NULL, NULL) == E_POINTER, "DtcC NULL ppv");
        HRESULT hr1 = pC(NULL, NULL, &IID_IUnknown, 0, 0, NULL, &out);
        HRESULT hr2 = pC(NULL, NULL, &IID_IUnknown, 0, 0, NULL, &out);
        CHECK(hr1 == hr2, "DtcC cold/warm parity");
        CHECK(pEx(NULL, NULL, &IID_IUnknown, 0, NULL, NULL) == E_POINTER, "DtcEx NULL ppv");
        HRESULT hr3 = pEx(NULL, NULL, &IID_IUnknown, 0, NULL, &out);
        HRESULT hr4 = pEx(NULL, NULL, &IID_IUnknown, 0, NULL, &out);
        CHECK(hr3 == hr4, "DtcEx cold/warm parity");
    }
    FreeLibrary(m);
}

/* 4. src/ws2_32_internal.h (k32<> cached slots via WSACreateEvent/Set/Reset/Wait) */
static DWORD WINAPI ws2_worker(void *arg)
{
    (void)arg;
    for (int i = 0; i < 16; i++) {
        WSAEVENT ev = WSACreateEvent();
        if (ev == WSA_INVALID_EVENT) return 1;
        if (!WSASetEvent(ev)) { WSACloseEvent(ev); return 2; }
        DWORD w = WSAWaitForMultipleEvents(1, &ev, FALSE, 0, FALSE);
        if (w != WSA_WAIT_EVENT_0) { WSACloseEvent(ev); return 3; }
        if (!WSAResetEvent(ev)) { WSACloseEvent(ev); return 4; }
        if (WSAWaitForMultipleEvents(1, &ev, FALSE, 0, FALSE) != WSA_WAIT_TIMEOUT) { WSACloseEvent(ev); return 5; }
        WSACloseEvent(ev);
    }
    return 0;
}

static void test_ws2_cached(void)
{
    WSADATA wd;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wd) == 0, "WSAStartup");
    HANDLE ths[4];
    for (int i = 0; i < 4; i++) {
        ths[i] = CreateThread(NULL, 0, ws2_worker, NULL, 0, NULL);
        CHECK(ths[i] != NULL, "CreateThread ws2_worker");
    }
    for (int i = 0; i < 4; i++) {
        if (ths[i]) {
            CHECK(WaitForSingleObject(ths[i], 5000) == WAIT_OBJECT_0, "join ws2_worker");
            DWORD ec = 99;
            GetExitCodeThread(ths[i], &ec);
            CHECK(ec == 0, "ws2_worker exit code 0");
            CloseHandle(ths[i]);
        }
    }
    WSACleanup();
}

/* 5. src/crypt_cmsg_internal.h (api<> cached slots in crypt_cmsg*.cpp) */
static void test_crypt_cmsg(void)
{
    for (int iter = 0; iter < 2; iter++) {
        CMSG_HASHED_ENCODE_INFO hi;
        memset(&hi, 0, sizeof(hi));
        hi.cbSize = sizeof(hi);
        hi.HashAlgorithm.pszObjId = (LPSTR)szOID_NIST_sha256;
        HCRYPTMSG enc = CryptMsgOpenToEncode(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                                             0, CMSG_HASHED, &hi, NULL, NULL);
        CHECK(enc != NULL, "CryptMsgOpenToEncode");
        if (!enc) continue;
        const BYTE payload[] = "hdrs2-cmsg-payload";
        CHECK(CryptMsgUpdate(enc, payload, (DWORD)(sizeof(payload) - 1), TRUE), "CryptMsgUpdate encode");
        DWORD cb = 0;
        CHECK(CryptMsgGetParam(enc, CMSG_CONTENT_PARAM, 0, NULL, &cb) && cb > 0, "CryptMsgGetParam size");
        BYTE buf[512];
        CHECK(cb <= sizeof(buf), "encoded msg fits");
        if (cb <= sizeof(buf)) {
            CHECK(CryptMsgGetParam(enc, CMSG_CONTENT_PARAM, 0, buf, &cb), "CryptMsgGetParam data");
            HCRYPTMSG dec = CryptMsgOpenToDecode(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                                                 0, 0, 0, NULL, NULL);
            CHECK(dec != NULL, "CryptMsgOpenToDecode");
            if (dec) {
                CHECK(CryptMsgUpdate(dec, buf, cb, TRUE), "CryptMsgUpdate decode");
                DWORD mtype = 0, msz = sizeof(mtype);
                CHECK(CryptMsgGetParam(dec, CMSG_TYPE_PARAM, 0, &mtype, &msz) && mtype == CMSG_HASHED,
                      "decoded CMSG_HASHED");
                BYTE hash[64];
                DWORD hsz = sizeof(hash);
                CHECK(CryptMsgGetParam(dec, CMSG_COMPUTED_HASH_PARAM, 0, hash, &hsz) && hsz == 32,
                      "CMSG_COMPUTED_HASH_PARAM sha256");
                CHECK(CryptMsgClose(dec), "CryptMsgClose dec");
            }
        }
        CHECK(CryptMsgClose(enc), "CryptMsgClose enc");

        /* CMSG_SIGNED (0 signers) -> exercises CertOpenStore(CERT_STORE_PROV_MSG) & CryptDecodeObjectEx */
        CMSG_SIGNED_ENCODE_INFO si;
        memset(&si, 0, sizeof(si));
        si.cbSize = sizeof(si);
        HCRYPTMSG senc = CryptMsgOpenToEncode(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                                              0, CMSG_SIGNED, &si, NULL, NULL);
        CHECK(senc != NULL, "CryptMsgOpenToEncode(CMSG_SIGNED)");
        if (senc) {
            CHECK(CryptMsgUpdate(senc, payload, (DWORD)(sizeof(payload) - 1), TRUE), "CryptMsgUpdate signed");
            DWORD scb = sizeof(buf);
            if (CryptMsgGetParam(senc, CMSG_CONTENT_PARAM, 0, buf, &scb)) {
                HCRYPTMSG sdec = CryptMsgOpenToDecode(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0, 0, 0, NULL, NULL);
                CHECK(sdec != NULL, "CryptMsgOpenToDecode(CMSG_SIGNED)");
                if (sdec) {
                    CHECK(CryptMsgUpdate(sdec, buf, scb, TRUE), "CryptMsgUpdate signed dec");
                    HCERTSTORE st = CertOpenStore(CERT_STORE_PROV_MSG, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0, 0, sdec);
                    CHECK(st != NULL, "CertOpenStore(CERT_STORE_PROV_MSG)");
                    if (st) CertCloseStore(st, 0);
                    CHECK(CryptMsgClose(sdec), "CryptMsgClose sdec");
                }
            }
            CHECK(CryptMsgClose(senc), "CryptMsgClose senc");
        }
    }
}

/* 6. src/mf_ext.h (tt_mfx_fn cached literal slots via mfplat.dll / mf.dll) */
static void test_mf_ext(void)
{
    HMODULE mfplat = LoadLibraryA("mfplat.dll");
    HMODULE mf = LoadLibraryA("mf.dll");
    CHECK(mfplat != NULL && mf != NULL, "LoadLibrary mfplat/mf");
    if (!mfplat || !mf) {
        if (mf) FreeLibrary(mf);
        if (mfplat) FreeLibrary(mfplat);
        return;
    }
    typedef HRESULT (WINAPI *mf_startup_t)(ULONG, DWORD);
    typedef HRESULT (WINAPI *mf_shutdown_t)(void);
    typedef HRESULT (WINAPI *mf_create_attr_t)(IUnknown **, UINT32);
    typedef HRESULT (WINAPI *mf_create_tp_t)(IUnknown **);
    mf_startup_t pStartup = (mf_startup_t)GetProcAddress(mfplat, "MFStartup");
    mf_shutdown_t pShutdown = (mf_shutdown_t)GetProcAddress(mfplat, "MFShutdown");
    mf_create_attr_t pCreateAttr = (mf_create_attr_t)GetProcAddress(mfplat, "MFCreateAttributes");
    mf_create_tp_t pCreateTP = (mf_create_tp_t)GetProcAddress(mf, "MFCreateTranscodeProfile");
    CHECK(pStartup && pShutdown && pCreateAttr && pCreateTP, "mfplat/mf exports");
    if (pStartup && pShutdown && pCreateAttr && pCreateTP) {
        CHECK(pStartup(0x00020070u, 1 /* MFSTARTUP_LITE */) == S_OK, "MFStartup");
        for (int i = 0; i < 2; i++) {
            IUnknown *a = NULL, *tp = NULL;
            CHECK(pCreateAttr(&a, 4) == S_OK && a != NULL, "MFCreateAttributes");
            if (a) a->lpVtbl->Release(a);
            CHECK(pCreateTP(&tp) == S_OK && tp != NULL, "MFCreateTranscodeProfile");
            if (tp) tp->lpVtbl->Release(tp);
        }
        CHECK(pShutdown() == S_OK, "MFShutdown");
    }
    FreeLibrary(mf);
    FreeLibrary(mfplat);
}

/* 7. src/xaudio2_internal.h + src/dsound_internal.h */
static void test_audio_headers(void)
{
    HMODULE xa = LoadLibraryA("xaudio2_9.dll");
    if (xa) {
        typedef HRESULT (WINAPI *xa2_create_t)(IUnknown **, UINT32, UINT32);
        xa2_create_t pCreate = (xa2_create_t)GetProcAddress(xa, "XAudio2Create");
        CHECK(pCreate != NULL, "xaudio2_9!XAudio2Create");
        if (pCreate) {
            for (int i = 0; i < 2; i++) {
                IUnknown *eng = NULL;
                HRESULT hr = pCreate(&eng, 0, 1);
                CHECK(hr == S_OK && eng != NULL, "XAudio2Create cold/warm");
                if (eng) eng->lpVtbl->Release(eng);
            }
        }
        FreeLibrary(xa);
    }

    HMODULE ds = LoadLibraryA("dsound.dll");
    if (ds) {
        typedef HRESULT (WINAPI *ds8_create_t)(const GUID *, IUnknown **, IUnknown *);
        ds8_create_t pDS8 = (ds8_create_t)GetProcAddress(ds, "DirectSoundCreate8");
        CHECK(pDS8 != NULL, "dsound!DirectSoundCreate8");
        if (pDS8) {
            for (int i = 0; i < 2; i++) {
                IUnknown *obj = NULL;
                HRESULT hr = pDS8(NULL, &obj, NULL);
                /* Headless sandbox may return S_OK (dummy/null) or DSERR_NODRIVER (0x88780078) */
                CHECK(hr == S_OK || hr == (HRESULT)0x88780078u, "DirectSoundCreate8 ok or NODRIVER");
                if (obj) obj->lpVtbl->Release(obj);
            }
        }
        FreeLibrary(ds);
    }
}

/* 8. src/util/sent_messages.h (rtworkq.dll RtwqStartup/Shutdown) + src/util/ssdp_upnp.h (upnp.dll CoCreateInstance) */
static void test_sent_messages_and_ssdp(void)
{
    HMODULE rtwq = LoadLibraryA("rtworkq.dll");
    if (rtwq) {
        typedef HRESULT (WINAPI *st_t)(void);
        st_t pUp = (st_t)GetProcAddress(rtwq, "RtwqStartup");
        st_t pDown = (st_t)GetProcAddress(rtwq, "RtwqShutdown");
        if (pUp && pDown) {
            CHECK(pUp() == S_OK, "RtwqStartup");
            CHECK(pDown() == S_OK, "RtwqShutdown");
        }
        FreeLibrary(rtwq);
    }

    /* src/util/ssdp_upnp.h: exercise tt_upnp_test_ssdp_port() with TITANIA_TEST_HOOKS=1 */
    CHECK(CoInitializeEx(NULL, COINIT_MULTITHREADED) >= 0, "CoInitializeEx");
    static const GUID CLSID_UPnPDeviceFinder_ = { 0xE2085F28, 0xFEB7, 0x404A, { 0xB8, 0xE7, 0xE6, 0x59, 0xBD, 0xEA, 0xAA, 0x02 } };
    IUnknown *finder = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_UPnPDeviceFinder_, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&finder);
    CHECK(hr == S_OK && finder != NULL, "CoCreateInstance(UPnPDeviceFinder)");
    if (finder) finder->lpVtbl->Release(finder);
    CoUninitialize();
}

int main(void)
{
    test_svc_main();
    test_ui_shlwapi_tray_xlate();
    test_xolehlp();
    test_ws2_cached();
    test_crypt_cmsg();
    test_mf_ext();
    test_audio_headers();
    test_sent_messages_and_ssdp();

    if (g_fails != 0) {
        fprintf(stderr, "TEST_SIB_CXA_API_HDRS2_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_SIB_CXA_API_HDRS2_1440 OK\n");
    return 0;
}
