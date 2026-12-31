/*
 * Focused dual-arch regression tests for Hunt 63 H63-AV-01:
 *   Post-registration kernel-handle / GDI-DC / CryptoAPI / global-table leaks
 *   & unguarded -fno-exceptions locked insertions across 38 source files.
 */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <wincrypt.h>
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
} FlipArg;

static DWORD WINAPI flip_prot_thread(void *arg)
{
    FlipArg *fa = (FlipArg *)arg;
    DWORD oldp = 0;
    while (!InterlockedCompareExchange(&fa->stop, 0, 0)) {
        VirtualProtect(fa->page, 4096, PAGE_READONLY, &oldp);
        VirtualProtect(fa->page, 4096, PAGE_READWRITE, &oldp);
    }
    VirtualProtect(fa->page, 4096, PAGE_READWRITE, &oldp);
    return 0;
}

/* ---- 1. user32 RIMRegisterForInput / RIMAddInputObserver ---- */
static void test_user32_rim(void)
{
    HMODULE hU32 = LoadLibraryA("user32.dll");
    CHECK(hU32 != NULL, "LoadLibrary user32");
    if (!hU32) return;
    typedef LONG (WINAPI *rim_reg_t)(DWORD, const void *, DWORD, DWORD, HANDLE, void *, void *, DWORD, HANDLE *);
    typedef LONG (WINAPI *rim_unreg_t)(HANDLE);
    typedef LONG (WINAPI *rim_add_obs_t)(void *, DWORD, HANDLE, DWORD, DWORD, DWORD, DWORD, HANDLE *);
    typedef LONG (WINAPI *rim_rem_obs_t)(HANDLE);
    rim_reg_t pReg = (rim_reg_t)GetProcAddress(hU32, "RIMRegisterForInput");
    rim_unreg_t pUnreg = (rim_unreg_t)GetProcAddress(hU32, "RIMUnregisterForInput");
    rim_add_obs_t pAddObs = (rim_add_obs_t)GetProcAddress(hU32, "RIMAddInputObserver");
    rim_rem_obs_t pRemObs = (rim_rem_obs_t)GetProcAddress(hU32, "RIMRemoveInputObserver");
    CHECK(pReg && pUnreg && pAddObs && pRemObs, "user32 RIM exports");
    if (!pReg || !pUnreg || !pAddObs || !pRemObs) return;

    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(ev != NULL, "CreateEvent for RIM");

    CHECK(pReg(1, NULL, 0, 0, ev, NULL, NULL, 0, (HANDLE *)g_ro_page) == (LONG)0xC0000005, "RIMRegisterForInput RO");
    CHECK(pReg(1, NULL, 0, 0, ev, NULL, NULL, 0, (HANDLE *)g_na_page) == (LONG)0xC0000005, "RIMRegisterForInput NA");
    CHECK(pAddObs(NULL, 0, ev, 1, 0, 0, 0, (HANDLE *)g_ro_page) == (LONG)0xC0000005, "RIMAddInputObserver RO");
    CHECK(pAddObs(NULL, 0, ev, 1, 0, 0, 0, (HANDLE *)g_na_page) == (LONG)0xC0000005, "RIMAddInputObserver NA");

    HANDLE hRim = NULL, hObs = NULL;
    CHECK(pReg(1, NULL, 0, 0, ev, NULL, NULL, 0, &hRim) == 0 && hRim != NULL, "RIMRegisterForInput valid");
    if (hRim) CHECK(pUnreg(hRim) == 0, "RIMUnregisterForInput valid");
    CHECK(pAddObs(NULL, 0, ev, 1, 0, 0, 0, &hObs) == 0 && hObs != NULL, "RIMAddInputObserver valid");
    if (hObs) CHECK(pRemObs(hObs) == 0, "RIMRemoveInputObserver valid");

    void *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    FlipArg fa = { page, 0 };
    HANDLE th = CreateThread(NULL, 0, flip_prot_thread, &fa, 0, NULL);
    for (int i = 0; i < 200; i++) {
        LONG st = pReg(1, NULL, 0, 0, ev, NULL, NULL, 0, (HANDLE *)page);
        if (st == 0) {
            DWORD oldp = 0;
            VirtualProtect(page, 4096, PAGE_READWRITE, &oldp);
            HANDLE rh = *(HANDLE *)page;
            if (rh) pUnreg(rh);
        }
        st = pAddObs(NULL, 0, ev, 1, 0, 0, 0, (HANDLE *)page);
        if (st == 0) {
            DWORD oldp = 0;
            VirtualProtect(page, 4096, PAGE_READWRITE, &oldp);
            HANDLE oh = *(HANDLE *)page;
            if (oh) pRemObs(oh);
        }
    }
    InterlockedExchange(&fa.stop, 1);
    WaitForSingleObject(th, INFINITE);
    CloseHandle(th);
    VirtualFree(page, 0, MEM_RELEASE);
    if (ev) CloseHandle(ev);
}

/* ---- 2. advapi32 CryptoAPI (Acquire, CreateHash, DuplicateHash, GenKey, DeriveKey, ImportKey) ---- */
static void test_crypto_capi(void)
{
    HCRYPTPROV hProv = 0;
    CHECK(CryptAcquireContextW(&hProv, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT), "CryptAcquireContextW valid");
    CHECK(!CryptAcquireContextW((HCRYPTPROV *)g_ro_page, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT), "CryptAcquireContextW RO");
    CHECK(!CryptAcquireContextW((HCRYPTPROV *)g_na_page, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT), "CryptAcquireContextW NA");
    if (!hProv) return;

    HCRYPTHASH hHash = 0;
    CHECK(CryptCreateHash(hProv, CALG_SHA_256, 0, 0, &hHash) && hHash != 0, "CryptCreateHash valid");
    CHECK(!CryptCreateHash(hProv, CALG_SHA_256, 0, 0, (HCRYPTHASH *)g_ro_page), "CryptCreateHash RO");
    CHECK(!CryptCreateHash(hProv, CALG_SHA_256, 0, 0, (HCRYPTHASH *)g_na_page), "CryptCreateHash NA");
    CHECK(!CryptDuplicateHash(hHash, NULL, 0, (HCRYPTHASH *)g_ro_page), "CryptDuplicateHash RO");
    CHECK(!CryptGenKey(hProv, CALG_AES_128, 0, (HCRYPTKEY *)g_ro_page), "CryptGenKey RO");
    CHECK(!CryptDeriveKey(hProv, CALG_AES_128, hHash, 0, (HCRYPTKEY *)g_ro_page), "CryptDeriveKey RO");

    BYTE hmac_blob[12 + 16];
    memset(hmac_blob, 0, sizeof(hmac_blob));
    hmac_blob[0] = 8; /* PLAINTEXTKEYBLOB */
    hmac_blob[1] = 2; /* CUR_BLOB_VERSION */
    DWORD alg = CALG_RC2, kl = 16;
    memcpy(hmac_blob + 4, &alg, 4);
    memcpy(hmac_blob + 8, &kl, 4);
    CHECK(!CryptImportKey(hProv, hmac_blob, sizeof(hmac_blob), 0, CRYPT_IPSEC_HMAC_KEY, (HCRYPTKEY *)g_ro_page), "CryptImportKey HMAC RO");

    void *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    FlipArg fa = { page, 0 };
    HANDLE th = CreateThread(NULL, 0, flip_prot_thread, &fa, 0, NULL);
    for (int i = 0; i < 150; i++) {
        if (CryptCreateHash(hProv, CALG_SHA_256, 0, 0, (HCRYPTHASH *)page)) {
            DWORD oldp = 0;
            VirtualProtect(page, 4096, PAGE_READWRITE, &oldp);
            HCRYPTHASH hh = *(HCRYPTHASH *)page;
            if (hh) CryptDestroyHash(hh);
        }
        if (CryptDuplicateHash(hHash, NULL, 0, (HCRYPTHASH *)page)) {
            DWORD oldp = 0;
            VirtualProtect(page, 4096, PAGE_READWRITE, &oldp);
            HCRYPTHASH hh = *(HCRYPTHASH *)page;
            if (hh) CryptDestroyHash(hh);
        }
        if (CryptGenKey(hProv, CALG_AES_128, 0, (HCRYPTKEY *)page)) {
            DWORD oldp = 0;
            VirtualProtect(page, 4096, PAGE_READWRITE, &oldp);
            HCRYPTKEY hk = *(HCRYPTKEY *)page;
            if (hk) CryptDestroyKey(hk);
        }
        if (CryptImportKey(hProv, hmac_blob, sizeof(hmac_blob), 0, CRYPT_IPSEC_HMAC_KEY, (HCRYPTKEY *)page)) {
            DWORD oldp = 0;
            VirtualProtect(page, 4096, PAGE_READWRITE, &oldp);
            HCRYPTKEY hk = *(HCRYPTKEY *)page;
            if (hk) CryptDestroyKey(hk);
        }
        if (CryptAcquireContextW((HCRYPTPROV *)page, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT)) {
            DWORD oldp = 0;
            VirtualProtect(page, 4096, PAGE_READWRITE, &oldp);
            HCRYPTPROV hp = *(HCRYPTPROV *)page;
            if (hp) CryptReleaseContext(hp, 0);
        }
    }
    InterlockedExchange(&fa.stop, 1);
    WaitForSingleObject(th, INFINITE);
    CloseHandle(th);
    VirtualFree(page, 0, MEM_RELEASE);

    CryptDestroyHash(hHash);
    CryptReleaseContext(hProv, 0);
}

/* ---- 3. uxtheme BeginBufferedPaint ---- */
static void test_uxtheme_buffered_paint(void)
{
    HMODULE hUx = LoadLibraryA("uxtheme.dll");
    CHECK(hUx != NULL, "LoadLibrary uxtheme");
    if (!hUx) return;
    typedef HANDLE (WINAPI *begin_t)(HDC, const RECT *, int, const void *, HDC *);
    typedef HRESULT (WINAPI *end_t)(HANDLE, BOOL);
    begin_t pBegin = (begin_t)GetProcAddress(hUx, "BeginBufferedPaint");
    end_t pEnd = (end_t)GetProcAddress(hUx, "EndBufferedPaint");
    CHECK(pBegin && pEnd, "uxtheme buffered paint exports");
    if (!pBegin || !pEnd) return;

    HDC hdc = CreateCompatibleDC(NULL);
    HBITMAP bmp = CreateCompatibleBitmap(hdc, 16, 16);
    HGDIOBJ old = SelectObject(hdc, bmp);
    RECT rc = { 0, 0, 16, 16 };

    CHECK(pBegin(hdc, &rc, 0, NULL, (HDC *)g_ro_page) == NULL, "BeginBufferedPaint RO");
    CHECK(pBegin(hdc, &rc, 0, NULL, (HDC *)g_na_page) == NULL, "BeginBufferedPaint NA");

    HDC mem = NULL;
    HANDLE bp = pBegin(hdc, &rc, 0, NULL, &mem);
    CHECK(bp != NULL && mem != NULL, "BeginBufferedPaint valid");
    if (bp) CHECK(pEnd(bp, FALSE) == S_OK, "EndBufferedPaint valid");

    void *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    FlipArg fa = { page, 0 };
    HANDLE th = CreateThread(NULL, 0, flip_prot_thread, &fa, 0, NULL);
    for (int i = 0; i < 150; i++) {
        HANDLE h = pBegin(hdc, &rc, 0, NULL, (HDC *)page);
        if (h) pEnd(h, FALSE);
    }
    InterlockedExchange(&fa.stop, 1);
    WaitForSingleObject(th, INFINITE);
    CloseHandle(th);
    VirtualFree(page, 0, MEM_RELEASE);

    SelectObject(hdc, old);
    DeleteObject(bmp);
    DeleteDC(hdc);
}

/* ---- 4. kernelbase SubscribeEdpEnabledStateChange ---- */
static void test_edp_sub(void)
{
    HMODULE hKb = GetModuleHandleA("kernelbase.dll");
    if (!hKb) hKb = LoadLibraryA("kernelbase.dll");
    if (!hKb) return;
    typedef LONG (WINAPI *sub_t)(void *, void *, void **);
    typedef LONG (WINAPI *unsub_t)(void *);
    sub_t pSub = (sub_t)GetProcAddress(hKb, "SubscribeEdpEnabledStateChange");
    unsub_t pUnsub = (unsub_t)GetProcAddress(hKb, "UnsubscribeEdpEnabledStateChange");
    CHECK(pSub && pUnsub, "kernelbase EDP exports");
    if (!pSub || !pUnsub) return;

    CHECK(pSub((void *)&test_edp_sub, NULL, (void **)g_ro_page) == ERROR_NOACCESS, "SubscribeEdp RO");
    CHECK(pSub((void *)&test_edp_sub, NULL, (void **)g_na_page) == ERROR_NOACCESS, "SubscribeEdp NA");
    void *sub = NULL;
    CHECK(pSub((void *)&test_edp_sub, NULL, &sub) == ERROR_SUCCESS && sub != NULL, "SubscribeEdp valid");
    if (sub) CHECK(pUnsub(sub) == ERROR_SUCCESS, "UnsubscribeEdp valid");

    void *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    FlipArg fa = { page, 0 };
    HANDLE th = CreateThread(NULL, 0, flip_prot_thread, &fa, 0, NULL);
    for (int i = 0; i < 200; i++) {
        if (pSub((void *)&test_edp_sub, NULL, (void **)page) == ERROR_SUCCESS) {
            DWORD oldp = 0;
            VirtualProtect(page, 4096, PAGE_READWRITE, &oldp);
            void *s = *(void **)page;
            if (s) pUnsub(s);
        }
    }
    InterlockedExchange(&fa.stop, 1);
    WaitForSingleObject(th, INFINITE);
    CloseHandle(th);
    VirtualFree(page, 0, MEM_RELEASE);
}

/* ---- 5. credui SspiUnmarshalCredUIContext ---- */
static void test_credui_unmarshal(void)
{
    HMODULE hC = LoadLibraryA("credui.dll");
    if (!hC) return;
    typedef ULONG (WINAPI *unmarshal_t)(const BYTE *, ULONG, void **);
    unmarshal_t pUnm = (unmarshal_t)GetProcAddress(hC, "SspiUnmarshalCredUIContext");
    CHECK(pUnm != NULL, "SspiUnmarshalCredUIContext export");
    if (!pUnm) return;

    BYTE dummy[64];
    memset(dummy, 0, sizeof(dummy));
    CHECK(pUnm(dummy, sizeof(dummy), (void **)g_ro_page) == 0x80090308u /* SEC_E_INVALID_TOKEN */, "SspiUnmarshal RO");
    CHECK(pUnm(dummy, sizeof(dummy), (void **)g_na_page) == 0x80090308u, "SspiUnmarshal NA");
}

/* ---- 6. coremessaging DispatcherQueue::CreateTimer ---- */
static void test_coremessaging_timer(void)
{
    HMODULE hCm = LoadLibraryA("coremessaging.dll");
    if (!hCm) return;
    struct DqOpts { DWORD dwSize; int threadType; int apartmentType; };
    typedef HRESULT (WINAPI *create_dqc_t)(struct DqOpts, IUnknown **);
    create_dqc_t pCreate = (create_dqc_t)GetProcAddress(hCm, "CreateDispatcherQueueController");
    if (!pCreate) return;

    struct DqOpts opts = { sizeof(opts), 2 /* CURRENT */, 0 };
    IUnknown *ctrl = NULL;
    if (SUCCEEDED(pCreate(opts, &ctrl)) && ctrl) {
        /* IDispatcherQueueController::get_DispatcherQueue is slot 6 (after IInspectable 0..5) */
        typedef HRESULT (WINAPI *get_dq_t)(IUnknown *, IUnknown **);
        void **vt = *(void ***)ctrl;
        IUnknown *dq = NULL;
        if (SUCCEEDED(((get_dq_t)vt[6])(ctrl, &dq)) && dq) {
            /* IDispatcherQueue::CreateTimer is slot 6 */
            typedef HRESULT (WINAPI *create_timer_t)(IUnknown *, IUnknown **);
            void **dvt = *(void ***)dq;
            create_timer_t pTimer = (create_timer_t)dvt[6];
            CHECK(pTimer(dq, (IUnknown **)g_ro_page) == E_POINTER, "DQ::CreateTimer RO");
            CHECK(pTimer(dq, (IUnknown **)g_na_page) == E_POINTER, "DQ::CreateTimer NA");
            IUnknown *t = NULL;
            CHECK(SUCCEEDED(pTimer(dq, &t)) && t != NULL, "DQ::CreateTimer valid");
            if (t) IUnknown_Release(t);

            void *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            FlipArg fa = { page, 0 };
            HANDLE th = CreateThread(NULL, 0, flip_prot_thread, &fa, 0, NULL);
            for (int i = 0; i < 150; i++) {
                if (SUCCEEDED(pTimer(dq, (IUnknown **)page))) {
                    DWORD oldp = 0;
                    VirtualProtect(page, 4096, PAGE_READWRITE, &oldp);
                    IUnknown *rt = *(IUnknown **)page;
                    if (rt) IUnknown_Release(rt);
                }
            }
            InterlockedExchange(&fa.stop, 1);
            WaitForSingleObject(th, INFINITE);
            CloseHandle(th);
            VirtualFree(page, 0, MEM_RELEASE);
            IUnknown_Release(dq);
        }
        IUnknown_Release(ctrl);
    }
}

/* ---- 7. slbcsp (p3_nobuiltin_b) CPAcquireContext / CPGenKey ---- */
static void test_slbcsp(void)
{
    HMODULE hSc = LoadLibraryA("slbcsp.dll");
    if (!hSc) return;
    typedef BOOL (WINAPI *acq_t)(ULONG_PTR *, const char *, DWORD, const void *);
    typedef BOOL (WINAPI *rel_t)(ULONG_PTR, DWORD);
    typedef BOOL (WINAPI *gen_t)(ULONG_PTR, DWORD, DWORD, ULONG_PTR *);
    typedef BOOL (WINAPI *des_t)(ULONG_PTR, ULONG_PTR);
    acq_t pAcq = (acq_t)GetProcAddress(hSc, "CPAcquireContext");
    rel_t pRel = (rel_t)GetProcAddress(hSc, "CPReleaseContext");
    gen_t pGen = (gen_t)GetProcAddress(hSc, "CPGenKey");
    des_t pDes = (des_t)GetProcAddress(hSc, "CPDestroyKey");
    CHECK(pAcq && pRel && pGen && pDes, "slbcsp exports");
    if (!pAcq || !pRel || !pGen || !pDes) return;

    CHECK(!pAcq((ULONG_PTR *)g_ro_page, NULL, CRYPT_VERIFYCONTEXT, NULL), "slbcsp CPAcquireContext RO");
    CHECK(!pAcq((ULONG_PTR *)g_na_page, NULL, CRYPT_VERIFYCONTEXT, NULL), "slbcsp CPAcquireContext NA");

    ULONG_PTR prov = 0;
    CHECK(pAcq(&prov, NULL, CRYPT_VERIFYCONTEXT, NULL) && prov != 0, "slbcsp CPAcquireContext valid");
    if (prov) {
        CHECK(!pGen(prov, CALG_RC4, 0, (ULONG_PTR *)g_ro_page), "slbcsp CPGenKey RO");
        ULONG_PTR key = 0;
        CHECK(pGen(prov, CALG_RC4, 0, &key) && key != 0, "slbcsp CPGenKey valid");
        if (key) CHECK(pDes(prov, key), "slbcsp CPDestroyKey valid");

        void *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        FlipArg fa = { page, 0 };
        HANDLE th = CreateThread(NULL, 0, flip_prot_thread, &fa, 0, NULL);
        for (int i = 0; i < 150; i++) {
            if (pAcq((ULONG_PTR *)page, NULL, CRYPT_VERIFYCONTEXT, NULL)) {
                DWORD oldp = 0;
                VirtualProtect(page, 4096, PAGE_READWRITE, &oldp);
                ULONG_PTR hp = *(ULONG_PTR *)page;
                if (hp) pRel(hp, 0);
            }
            if (pGen(prov, CALG_RC4, 0, (ULONG_PTR *)page)) {
                DWORD oldp = 0;
                VirtualProtect(page, 4096, PAGE_READWRITE, &oldp);
                ULONG_PTR hk = *(ULONG_PTR *)page;
                if (hk) pDes(prov, hk);
            }
        }
        InterlockedExchange(&fa.stop, 1);
        WaitForSingleObject(th, INFINITE);
        CloseHandle(th);
        VirtualFree(page, 0, MEM_RELEASE);
        pRel(prov, 0);
    }
}

/* ---- 8. webservices WsCreateHeap / WsCreateError ---- */
static void test_webservices(void)
{
    HMODULE hWs = LoadLibraryA("webservices.dll");
    if (!hWs) return;
    typedef HRESULT (WINAPI *ch_t)(SIZE_T, SIZE_T, const void *, ULONG, void **, void *);
    typedef void (WINAPI *fh_t)(void *);
    typedef HRESULT (WINAPI *ce_t)(const void *, ULONG, void **);
    typedef void (WINAPI *fe_t)(void *);
    ch_t pCH = (ch_t)GetProcAddress(hWs, "WsCreateHeap");
    fh_t pFH = (fh_t)GetProcAddress(hWs, "WsFreeHeap");
    ce_t pCE = (ce_t)GetProcAddress(hWs, "WsCreateError");
    fe_t pFE = (fe_t)GetProcAddress(hWs, "WsFreeError");
    CHECK(pCH && pFH && pCE && pFE, "webservices exports");
    if (!pCH || !pFH || !pCE || !pFE) return;

    CHECK(pCH(4096, 0, NULL, 0, (void **)g_ro_page, NULL) == E_INVALIDARG, "WsCreateHeap RO");
    CHECK(pCE(NULL, 0, (void **)g_ro_page) == E_INVALIDARG, "WsCreateError RO");
    void *h = NULL, *e = NULL;
    CHECK(pCH(4096, 0, NULL, 0, &h, NULL) == S_OK && h != NULL, "WsCreateHeap valid");
    CHECK(pCE(NULL, 0, &e) == S_OK && e != NULL, "WsCreateError valid");
    if (h) pFH(h);
    if (e) pFE(e);

    void *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    FlipArg fa = { page, 0 };
    HANDLE th = CreateThread(NULL, 0, flip_prot_thread, &fa, 0, NULL);
    for (int i = 0; i < 150; i++) {
        if (pCH(4096, 0, NULL, 0, (void **)page, NULL) == S_OK) {
            DWORD oldp = 0;
            VirtualProtect(page, 4096, PAGE_READWRITE, &oldp);
            void *rh = *(void **)page;
            if (rh) pFH(rh);
        }
        if (pCE(NULL, 0, (void **)page) == S_OK) {
            DWORD oldp = 0;
            VirtualProtect(page, 4096, PAGE_READWRITE, &oldp);
            void *re = *(void **)page;
            if (re) pFE(re);
        }
    }
    InterlockedExchange(&fa.stop, 1);
    WaitForSingleObject(th, INFINITE);
    CloseHandle(th);
    VirtualFree(page, 0, MEM_RELEASE);
}

/* ---- 9. D2D1 GdiInteropRenderTarget::GetDC rollback + LookupTable3D ---- */
static void test_d2d1_gdi_dc(void)
{
    HMODULE hD2d = LoadLibraryA("d2d1.dll");
    if (!hD2d) return;
    static const GUID IID_ID2D1Factory_ = { 0x06152247, 0x6f50, 0x465a, { 0x92, 0x45, 0x11, 0x8b, 0xfd, 0x3b, 0x60, 0x07 } };
    static const GUID IID_ID2D1GdiInteropRT_ = { 0xe0db51c3, 0x6f77, 0x4bae, { 0xb3, 0xd5, 0xe4, 0x75, 0x09, 0xb3, 0x58, 0x38 } };
    typedef HRESULT (WINAPI *cf_t)(UINT32, const GUID *, const void *, void **);
    cf_t pCF = (cf_t)GetProcAddress(hD2d, "D2D1CreateFactory");
    if (!pCF) return;

    IUnknown *fac = NULL;
    if (FAILED(pCF(0, &IID_ID2D1Factory_, NULL, (void **)&fac)) || !fac) return;

    /* CreateDCRenderTarget (slot 16 on ID2D1Factory) */
    struct { UINT32 type; struct { UINT32 fmt; UINT32 alpha; } pf; float dpix, dpiy; UINT32 usage; UINT32 minlvl; } props;
    memset(&props, 0, sizeof(props));
    props.pf.fmt = 87; /* DXGI_FORMAT_B8G8R8A8_UNORM */
    props.pf.alpha = 1; /* PREMULTIPLIED */
    props.usage = 2; /* GDI_COMPATIBLE */
    typedef HRESULT (WINAPI *create_dcrt_t)(IUnknown *, const void *, IUnknown **);
    void **fvt = *(void ***)fac;
    IUnknown *rt = NULL;
    if (SUCCEEDED(((create_dcrt_t)fvt[16])(fac, &props, &rt)) && rt) {
        /* BindDC (slot 57 on ID2D1DCRenderTarget) */
        HDC hdc = CreateCompatibleDC(NULL);
        HBITMAP bmp = CreateCompatibleBitmap(hdc, 32, 32);
        HGDIOBJ old = SelectObject(hdc, bmp);
        RECT rc = { 0, 0, 32, 32 };
        typedef HRESULT (WINAPI *bind_t)(IUnknown *, HDC, const RECT *);
        typedef void (WINAPI *begin_draw_t)(IUnknown *);
        typedef HRESULT (WINAPI *end_draw_t)(IUnknown *, UINT64 *, UINT64 *);
        void **rvt = *(void ***)rt;
        if (SUCCEEDED(((bind_t)rvt[57])(rt, hdc, &rc))) {
            IUnknown *gdi = NULL;
            if (SUCCEEDED(IUnknown_QueryInterface(rt, &IID_ID2D1GdiInteropRT_, (void **)&gdi)) && gdi) {
                typedef HRESULT (WINAPI *get_dc_t)(IUnknown *, UINT32, HDC *);
                typedef HRESULT (WINAPI *rel_dc_t)(IUnknown *, const RECT *);
                void **gvt = *(void ***)gdi;
                get_dc_t pGetDC = (get_dc_t)gvt[3];
                rel_dc_t pRelDC = (rel_dc_t)gvt[4];

                ((begin_draw_t)rvt[48])(rt);
                CHECK(pGetDC(gdi, 0, (HDC *)g_ro_page) == E_POINTER, "GdiInterop::GetDC RO");
                CHECK(pGetDC(gdi, 0, (HDC *)g_na_page) == E_POINTER, "GdiInterop::GetDC NA");

                /* Race VirtualProtect on out HDC*; afterwards RT must NOT be wedged in DC-held state. */
                void *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
                FlipArg fa = { page, 0 };
                HANDLE th = CreateThread(NULL, 0, flip_prot_thread, &fa, 0, NULL);
                for (int i = 0; i < 120; i++) {
                    if (SUCCEEDED(pGetDC(gdi, 0, (HDC *)page))) {
                        CHECK(SUCCEEDED(pRelDC(gdi, NULL)), "GdiInterop::ReleaseDC after race");
                    }
                }
                InterlockedExchange(&fa.stop, 1);
                WaitForSingleObject(th, INFINITE);
                CloseHandle(th);
                VirtualFree(page, 0, MEM_RELEASE);

                /* Verify we can still acquire & release DC cleanly (not wedged!) */
                HDC gdc = NULL;
                CHECK(SUCCEEDED(pGetDC(gdi, 0, &gdc)) && gdc != NULL, "GdiInterop::GetDC clean after race");
                if (gdc) CHECK(SUCCEEDED(pRelDC(gdi, NULL)), "GdiInterop::ReleaseDC clean");
                CHECK(SUCCEEDED(((end_draw_t)rvt[49])(rt, NULL, NULL)), "RT EndDraw after GetDC rollback");
                IUnknown_Release(gdi);
            }
        }
        SelectObject(hdc, old);
        DeleteObject(bmp);
        DeleteDC(hdc);
        IUnknown_Release(rt);
    }
    IUnknown_Release(fac);
}

/* ---- 10. Locked container sanity (win32u, dbghelp, wintab32, wdscore, ntprint, gdi32, k32) ---- */
static void test_locked_table_subsystems(void)
{
    /* win32u NtGdiMakeFontDir + NtUserSetJobUILimits */
    HMODULE hW32u = LoadLibraryA("win32u.dll");
    if (hW32u) {
        typedef ULONG (WINAPI *mkfont_t)(DWORD, BYTE *, UINT, const WCHAR *, UINT);
        typedef BOOL (WINAPI *setjob_t)(HANDLE, DWORD);
        mkfont_t pMk = (mkfont_t)GetProcAddress(hW32u, "NtGdiMakeFontDir");
        setjob_t pJob = (setjob_t)GetProcAddress(hW32u, "NtUserSetJobUILimits");
        if (pMk) {
            const WCHAR badpath[] = L"C:\\nonexistent_font_h63.ttf";
            CHECK(pMk(0, (BYTE *)g_ro_page, 256, badpath, sizeof(badpath)) == 0, "NtGdiMakeFontDir RO");
            CHECK(pMk(0, (BYTE *)g_na_page, 256, badpath, sizeof(badpath)) == 0, "NtGdiMakeFontDir NA");
        }
        if (pJob) {
            HANDLE hj = CreateJobObjectW(NULL, NULL);
            if (hj) {
                CHECK(pJob(hj, 1u), "NtUserSetJobUILimits valid");
                CloseHandle(hj);
            }
        }
    }

    /* dbghelp RangeMapCreate / Write / Free */
    HMODULE hDbg = LoadLibraryA("dbghelp.dll");
    if (hDbg) {
        typedef void *(WINAPI *rm_c_t)(void);
        typedef BOOL (WINAPI *rm_w_t)(void *, ULONG64, void *, DWORD, DWORD, DWORD *);
        typedef void (WINAPI *rm_f_t)(void *);
        rm_c_t pC = (rm_c_t)GetProcAddress(hDbg, "RangeMapCreate");
        rm_w_t pW = (rm_w_t)GetProcAddress(hDbg, "RangeMapWrite");
        rm_f_t pF = (rm_f_t)GetProcAddress(hDbg, "RangeMapFree");
        if (pC && pW && pF) {
            void *rm = pC();
            CHECK(rm != NULL, "RangeMapCreate valid");
            if (rm) {
                BYTE b[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
                DWORD wr = 0;
                CHECK(pW(rm, 0x1000, b, sizeof(b), 0, &wr) && wr == sizeof(b), "RangeMapWrite valid");
                pF(rm);
            }
        }
    }

    /* wintab32 WTMgrOpen / WTMgrClose */
    HMODULE hWt = LoadLibraryA("wintab32.dll");
    if (hWt) {
        typedef HANDLE (WINAPI *open_t)(HWND, UINT);
        typedef BOOL (WINAPI *close_t)(HANDLE);
        open_t pO = (open_t)GetProcAddress(hWt, "WTMgrOpen");
        close_t pCl = (close_t)GetProcAddress(hWt, "WTMgrClose");
        if (pO && pCl) {
            HANDLE hm = pO(NULL, 0x7FF0);
            CHECK(hm != NULL, "WTMgrOpen valid");
            if (hm) CHECK(pCl(hm), "WTMgrClose valid");
        }
    }

    /* wdscore WdsSeqAlloc / WdsSeqFree */
    HMODULE hWds = LoadLibraryA("wdscore.dll");
    if (hWds) {
        typedef void *(WINAPI *alloc_t)(SIZE_T, DWORD);
        typedef BOOL (WINAPI *free_t)(void *);
        alloc_t pA = (alloc_t)GetProcAddress(hWds, "WdsSeqAlloc");
        free_t pF = (free_t)GetProcAddress(hWds, "WdsSeqFree");
        if (pA && pF) {
            void *p = pA(64, 1);
            CHECK(p != NULL, "WdsSeqAlloc valid");
            if (p) CHECK(pF(p), "WdsSeqFree valid");
        }
    }

    /* ntprint PSetupCreatePrinterDeviceInfoList / Destroy */
    HMODULE hNtp = LoadLibraryA("ntprint.dll");
    if (hNtp) {
        typedef HANDLE (WINAPI *cr_t)(HWND);
        typedef BOOL (WINAPI *ds_t)(HANDLE);
        cr_t pC = (cr_t)GetProcAddress(hNtp, "PSetupCreatePrinterDeviceInfoList");
        ds_t pD = (ds_t)GetProcAddress(hNtp, "PSetupDestroyPrinterDeviceInfoList");
        if (pC && pD) {
            HANDLE h = pC(NULL);
            CHECK(h != NULL, "PSetupCreatePrinterDeviceInfoList valid");
            if (h) CHECK(pD(h), "PSetupDestroyPrinterDeviceInfoList valid");
        }
    }

    /* kernel32 HeapAlloc user flags + HeapSetInformation LFH */
    HANDLE hh = HeapCreate(0, 0, 0);
    if (hh) {
        ULONG lfh = 2;
        CHECK(HeapSetInformation(hh, HeapCompatibilityInformation, &lfh, sizeof(lfh)), "HeapSetInformation LFH");
        void *blk = HeapAlloc(hh, 0x200u, 32);
        CHECK(blk != NULL, "HeapAlloc user flags");
        if (blk) HeapFree(hh, 0, blk);
        HeapDestroy(hh);
    }

    /* rasapi32 RasScriptInit RO/NA */
    HMODULE hRas = LoadLibraryA("rasapi32.dll");
    if (hRas) {
        typedef DWORD (WINAPI *rsi_t)(void *, void *, void *, void *, void *, void *);
        rsi_t pRsi = (rsi_t)GetProcAddress(hRas, "RasScriptInit");
        if (pRsi) {
            CHECK(pRsi((void *)(uintptr_t)1, NULL, NULL, NULL, NULL, g_ro_page) == ERROR_INVALID_PARAMETER, "RasScriptInit RO");
            CHECK(pRsi((void *)(uintptr_t)1, NULL, NULL, NULL, NULL, g_na_page) == ERROR_INVALID_PARAMETER, "RasScriptInit NA");
        }
    }
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    init_bad_pages();
    test_user32_rim();
    test_crypto_capi();
    test_uxtheme_buffered_paint();
    test_edp_sub();
    test_credui_unmarshal();
    test_coremessaging_timer();
    test_slbcsp();
    test_webservices();
    test_d2d1_gdi_dc();
    test_locked_table_subsystems();
    CoUninitialize();

    if (g_fails != 0) {
        fprintf(stderr, "TEST_H63_P0_AV1_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H63_P0_AV1_1440 OK\n");
    return 0;
}
