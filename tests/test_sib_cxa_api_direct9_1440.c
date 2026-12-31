/*
 * Regression test for w1440-sib-cxa-api-direct9:
 * Exercises hot paths across the 18 files converted from uncached tt_builtin_lookup
 * (and guarded statics) to per-call-site compile-time-literal-enforced tt_cached_builtin
 * slots (cold fill + warm cached repeated calls on both x64 and i386):
 *   oleaut32, mlang, p3_com_sat (olecli32/coml2/olepro32/iprop), msvcrt_time,
 *   gdi_region, gdi_misc, mfformat, msacm, fiber, seh32 (i386), p4_doc_satellites,
 *   cryptdlg, ntdll_thread.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int g_fails;
#define CHECK(c, ...) do { if (!(c)) { g_fails++; printf("FAIL line %d: %s: ", __LINE__, #c); printf(__VA_ARGS__); printf(" (gle=%lu)\n", (unsigned long)GetLastError()); } } while (0)

typedef LONG NTSTATUS;

/* ---- 1. oleaut32: VarBstrCmp -> cached kernel32!CompareStringW ---- */
static void test_oleaut32(void)
{
    HMODULE h = LoadLibraryA("oleaut32.dll");
    CHECK(h != NULL, "LoadLibraryA(oleaut32)");
    if (!h) return;
    typedef WCHAR *(WINAPI *alloc_t)(const WCHAR *);
    typedef void (WINAPI *free_t)(WCHAR *);
    typedef HRESULT (WINAPI *cmp_t)(WCHAR *, WCHAR *, LCID, ULONG);
    alloc_t pAlloc = (alloc_t)GetProcAddress(h, "SysAllocString");
    free_t pFree = (free_t)GetProcAddress(h, "SysFreeString");
    cmp_t pCmp = (cmp_t)GetProcAddress(h, "VarBstrCmp");
    CHECK(pAlloc && pFree && pCmp, "oleaut32 exports");
    if (!pAlloc || !pFree || !pCmp) return;
    WCHAR *a = pAlloc(L"alpha");
    WCHAR *b = pAlloc(L"ALPHA");
    WCHAR *c = pAlloc(L"beta");
    for (int i = 0; i < 4; i++) {
        CHECK(pCmp(a, a, 0x0409, 0) == 1 /* VARCMP_EQ */, "eq iter %d", i);
        CHECK(pCmp(a, b, 0x0409, 1 /* NORM_IGNORECASE */) == 1, "nocase eq iter %d", i);
        CHECK(pCmp(a, c, 0x0409, 0) == 0 /* VARCMP_LT */, "lt iter %d", i);
        CHECK(pCmp(c, a, 0x0409, 0) == 2 /* VARCMP_GT */, "gt iter %d", i);
    }
    pFree(a); pFree(b); pFree(c);
}

/* ---- 2. mlang: ConvertINet* -> cached kernel32!WideCharToMultiByte/MultiByteToWideChar/GetACP/IsValidCodePage ---- */
static void test_mlang(void)
{
    HMODULE h = LoadLibraryA("mlang.dll");
    CHECK(h != NULL, "LoadLibraryA(mlang)");
    if (!h) return;
    typedef HRESULT (WINAPI *avail_t)(DWORD, DWORD);
    typedef HRESULT (WINAPI *mb2u_t)(DWORD *, DWORD, const char *, int *, WCHAR *, int *);
    typedef HRESULT (WINAPI *u2mb_t)(DWORD *, DWORD, const WCHAR *, int *, char *, int *);
    avail_t pAvail = (avail_t)GetProcAddress(h, "IsConvertINetStringAvailable");
    mb2u_t pMb2u = (mb2u_t)GetProcAddress(h, "ConvertINetMultiByteToUnicode");
    u2mb_t pU2mb = (u2mb_t)GetProcAddress(h, "ConvertINetUnicodeToMultiByte");
    CHECK(pAvail && pMb2u && pU2mb, "mlang exports");
    if (!pAvail || !pMb2u || !pU2mb) return;
    for (int i = 0; i < 4; i++) {
        CHECK(pAvail(1252, 65001) == S_OK, "IsConvertINetStringAvailable iter %d", i);
        DWORD mode = 0;
        const char src[] = "Titania";
        int slen = 7, dlen = 32;
        WCHAR wbuf[32] = {0};
        HRESULT hr = pMb2u(&mode, 65001, src, &slen, wbuf, &dlen);
        CHECK(hr == S_OK && dlen == 7 && memcmp(wbuf, L"Titania", 14) == 0, "mb2u hr=%#lx dlen=%d", (unsigned long)hr, dlen);
        mode = 0;
        int wlen = 7, clen = 32;
        char cbuf[32] = {0};
        hr = pU2mb(&mode, 0 /* CP_ACP -> GetACP */, wbuf, &wlen, cbuf, &clen);
        CHECK(hr == S_OK && clen == 7 && memcmp(cbuf, "Titania", 7) == 0, "u2mb hr=%#lx clen=%d", (unsigned long)hr, clen);
    }
}

/* ---- 3. p3_com_sat: olecli32, coml2, olepro32, iprop ---- */
static void test_p3_com_sat(void)
{
    HMODULE hCli = LoadLibraryA("olecli32.dll");
    HMODULE hComl2 = LoadLibraryA("coml2.dll");
    HMODULE hIprop = LoadLibraryA("iprop.dll");
    CHECK(hCli && hComl2 && hIprop, "p3_com_sat DLL loads cli=%p coml2=%p iprop=%p", (void *)hCli, (void *)hComl2, (void *)hIprop);
#ifdef __i386__
    HMODULE hPro = LoadLibraryA("olepro32.dll");
    CHECK(hPro != NULL, "LoadLibraryA(olepro32) on i386");
#else
    HMODULE hPro = NULL;
#endif
    if (hCli) {
        typedef BOOL (WINAPI *is_meta_t)(HDC);
        typedef LONG (WINAPI *qclip_t)(const char *, LONG, ULONG);
        is_meta_t pIsMeta = (is_meta_t)GetProcAddress(hCli, "OleIsDcMeta");
        qclip_t pQClip = (qclip_t)GetProcAddress(hCli, "OleQueryCreateFromClip");
        HDC dc = CreateCompatibleDC(NULL);
        CHECK(pIsMeta && pQClip && dc != NULL, "olecli32 setup");
        if (pIsMeta && pQClip && dc) {
            for (int i = 0; i < 3; i++) {
                CHECK(pIsMeta(dc) == FALSE, "OleIsDcMeta iter %d", i);
                LONG r0 = pQClip("StdFileEditing", 0, 0);
                LONG r1 = pQClip("StdFileEditing", 0, CF_TEXT);
                CHECK(r0 == 0 || r0 == 28 /* OLE_ERROR_FORMAT */, "OleQueryCreateFromClip(0) r0=%ld", (long)r0);
                CHECK(r1 == 0 || r1 == 28, "OleQueryCreateFromClip(CF_TEXT) r1=%ld", (long)r1);
            }
        }
        if (dc) DeleteDC(dc);
    }
    if (hComl2) {
        typedef HRESULT (WINAPI *cilb_t)(HGLOBAL, BOOL, void **);
        typedef HRESULT (WINAPI *ghg_t)(void *, HGLOBAL *);
        typedef HRESULT (WINAPI *f2n_t)(const GUID *, WCHAR *);
        typedef HRESULT (WINAPI *n2f_t)(const WCHAR *, GUID *);
        cilb_t pCilb = (cilb_t)GetProcAddress(hComl2, "CreateILockBytesOnHGlobal");
        ghg_t pGhg = (ghg_t)GetProcAddress(hComl2, "GetHGlobalFromILockBytes");
        f2n_t pF2n = (f2n_t)GetProcAddress(hComl2, "FmtIdToPropStgName");
        n2f_t pN2f = (n2f_t)GetProcAddress(hComl2, "PropStgNameToFmtId");
        CHECK(pCilb && pGhg && pF2n && pN2f, "coml2 exports");
        if (pCilb && pGhg && pF2n && pN2f) {
            static const GUID kFmt = { 0xF29F85E0, 0x4FF9, 0x1068, { 0xAB, 0x91, 0x08, 0x00, 0x2B, 0x27, 0xB3, 0xD9 } };
            for (int i = 0; i < 3; i++) {
                void *lb = NULL;
                HGLOBAL hg = NULL;
                CHECK(pCilb(NULL, TRUE, &lb) == S_OK && lb != NULL, "CreateILockBytesOnHGlobal iter %d", i);
                if (lb) {
                    CHECK(pGhg(lb, &hg) == S_OK && hg != NULL, "GetHGlobalFromILockBytes iter %d", i);
                    typedef ULONG (WINAPI *rel_t)(void *);
                    rel_t rel = ((rel_t *)(*(void ***)lb))[2];
                    rel(lb);
                }
                WCHAR nm[64] = {0};
                GUID rt = {0};
                CHECK(pF2n(&kFmt, nm) == S_OK, "FmtIdToPropStgName iter %d", i);
                CHECK(pN2f(nm, &rt) == S_OK && memcmp(&rt, &kFmt, sizeof kFmt) == 0, "PropStgNameToFmtId iter %d", i);
            }
        }
    }
    if (hPro) {
        typedef HRESULT (WINAPI *otc_t)(DWORD, HPALETTE, COLORREF *);
        otc_t pOtc = (otc_t)GetProcAddress(hPro, "OleTranslateColor");
        CHECK(pOtc != NULL, "OleTranslateColor export");
        if (pOtc) {
            for (int i = 0; i < 3; i++) {
                COLORREF cr = 0;
                CHECK(pOtc(0x00123456u, NULL, &cr) == S_OK && cr == 0x00123456u, "OleTranslateColor iter %d", i);
            }
        }
    }
    if (hIprop) {
        typedef HRESULT (WINAPI *fpva_t)(ULONG, void *);
        fpva_t pFpva = (fpva_t)GetProcAddress(hIprop, "FreePropVariantArray");
        CHECK(pFpva != NULL, "FreePropVariantArray export");
        if (pFpva) {
            for (int i = 0; i < 3; i++)
                CHECK(pFpva(0, NULL) == S_OK, "FreePropVariantArray iter %d", i);
        }
    }
}

/* ---- 4. msvcrt_time: _tzset + _ftime64 -> cached kernel32!GetTimeZoneInformation ---- */
typedef struct {
    int64_t time;
    unsigned short millitm;
    short timezone;
    short dstflag;
} crt_timeb64_t;

static void test_msvcrt_time(void)
{
    HMODULE h = LoadLibraryA("msvcrt.dll");
    CHECK(h != NULL, "LoadLibraryA(msvcrt)");
    if (!h) return;
    typedef void (__cdecl *tzset_t)(void);
    typedef void (__cdecl *ftime64_t)(crt_timeb64_t *);
    tzset_t pTzset = (tzset_t)GetProcAddress(h, "_tzset");
    ftime64_t pFtime = (ftime64_t)GetProcAddress(h, "_ftime64");
    CHECK(pTzset && pFtime, "msvcrt time exports");
    if (!pTzset || !pFtime) return;
    for (int i = 0; i < 3; i++) {
        pTzset();
        crt_timeb64_t tb;
        memset(&tb, 0, sizeof tb);
        pFtime(&tb);
        CHECK(tb.time > 1000000000LL, "_ftime64 time=%lld", (long long)tb.time);
        CHECK(tb.millitm < 1000, "_ftime64 millitm=%u", (unsigned)tb.millitm);
    }
}

/* ---- 5. gdi_region & gdi_misc: WindowFromDC, BeginPaint, DrawEdge, DrawFrameControl ---- */
static void test_gdi(void)
{
    HDC sdc = GetDC(NULL);
    CHECK(sdc != NULL, "GetDC(NULL)");
    if (sdc) {
        HWND desk = GetDesktopWindow();
        for (int i = 0; i < 3; i++) {
            HWND w = WindowFromDC(sdc);
            CHECK(w == desk && w != NULL, "WindowFromDC(screen) iter %d", i);
        }
        ReleaseDC(NULL, sdc);
    }

    HDC mdc = CreateCompatibleDC(NULL);
    HBITMAP bmp = CreateCompatibleBitmap(mdc, 32, 32);
    HGDIOBJ old = SelectObject(mdc, bmp);
    CHECK(mdc && bmp, "mem DC setup");
    if (mdc && bmp) {
        for (int i = 0; i < 3; i++) {
            RECT rc = { 0, 0, 24, 24 };
            CHECK(DrawEdge(mdc, &rc, EDGE_RAISED, BF_RECT) != FALSE, "DrawEdge iter %d", i);
            CHECK(DrawFrameControl(mdc, &rc, DFC_BUTTON, DFCS_BUTTONPUSH) != FALSE, "DrawFrameControl iter %d", i);
        }
    }
    if (old) SelectObject(mdc, old);
    if (bmp) DeleteObject(bmp);
    if (mdc) DeleteDC(mdc);

    WNDCLASSW wc = {0};
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"SibDirect9PaintCls";
    RegisterClassW(&wc);
    HWND hw = CreateWindowExW(0, wc.lpszClassName, L"t", WS_OVERLAPPEDWINDOW, 0, 0, 64, 64, NULL, NULL, wc.hInstance, NULL);
    CHECK(hw != NULL, "CreateWindowExW");
    if (hw) {
        for (int i = 0; i < 3; i++) {
            PAINTSTRUCT ps;
            HDC pdc = BeginPaint(hw, &ps);
            CHECK(pdc != NULL, "BeginPaint iter %d", i);
            if (pdc) EndPaint(hw, &ps);
        }
        DestroyWindow(hw);
    }
}

/* ---- 6. mfformat: MFInitMediaTypeFromAMMediaType & MFInitAMMediaTypeFromMFMediaType ---- */
typedef struct {
    GUID majortype;
    GUID subtype;
    BOOL bFixedSizeSamples;
    BOOL bTemporalCompression;
    ULONG lSampleSize;
    GUID formattype;
    void *pUnk;
    ULONG cbFormat;
    BYTE *pbFormat;
} AM_MEDIA_TYPE_;

typedef struct __attribute__((packed)) {
    WORD wFormatTag;
    WORD nChannels;
    DWORD nSamplesPerSec;
    DWORD nAvgBytesPerSec;
    WORD nBlockAlign;
    WORD wBitsPerSample;
    WORD cbSize;
} WFX_;

static void test_mfformat(void)
{
    HMODULE hMf = LoadLibraryA("mfplat.dll");
    HMODULE hOle = LoadLibraryA("ole32.dll");
    CHECK(hMf && hOle, "mfplat/ole32 load");
    if (!hMf || !hOle) return;
    typedef HRESULT (WINAPI *startup_t)(ULONG, DWORD);
    typedef HRESULT (WINAPI *shutdown_t)(void);
    typedef HRESULT (WINAPI *create_mt_t)(void **);
    typedef HRESULT (WINAPI *from_am_t)(void *, const AM_MEDIA_TYPE_ *);
    typedef HRESULT (WINAPI *to_am_t)(void *, GUID, AM_MEDIA_TYPE_ *);
    typedef void (WINAPI *cotaskfree_t)(void *);
    startup_t pStart = (startup_t)GetProcAddress(hMf, "MFStartup");
    shutdown_t pStop = (shutdown_t)GetProcAddress(hMf, "MFShutdown");
    create_mt_t pCreate = (create_mt_t)GetProcAddress(hMf, "MFCreateMediaType");
    from_am_t pFromAm = (from_am_t)GetProcAddress(hMf, "MFInitMediaTypeFromAMMediaType");
    to_am_t pToAm = (to_am_t)GetProcAddress(hMf, "MFInitAMMediaTypeFromMFMediaType");
    cotaskfree_t pFree = (cotaskfree_t)GetProcAddress(hOle, "CoTaskMemFree");
    CHECK(pStart && pStop && pCreate && pFromAm && pToAm && pFree, "mfplat exports");
    if (!pStart || !pStop || !pCreate || !pFromAm || !pToAm || !pFree) return;
    CHECK(pStart(0x00020070u, 0) == S_OK, "MFStartup");
    static const GUID kAudio = { 0x73647561, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71 } };
    static const GUID kPcm   = { 0x00000001, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71 } };
    static const GUID kWfx   = { 0x05589F81, 0xC356, 0x11CE, { 0xBF, 0x01, 0x00, 0xAA, 0x00, 0x55, 0x59, 0x5A } };
    WFX_ wfx = { 1, 2, 48000, 192000, 4, 16, 0 };
    AM_MEDIA_TYPE_ src = { kAudio, kPcm, TRUE, FALSE, 4, kWfx, NULL, sizeof wfx, (BYTE *)&wfx };
    for (int i = 0; i < 3; i++) {
        void *mt = NULL;
        CHECK(pCreate(&mt) == S_OK && mt != NULL, "MFCreateMediaType iter %d", i);
        if (mt) {
            CHECK(pFromAm(mt, &src) == S_OK, "MFInitMediaTypeFromAMMediaType iter %d", i);
            AM_MEDIA_TYPE_ dst;
            memset(&dst, 0, sizeof dst);
            HRESULT hr2 = pToAm(mt, kWfx, &dst);
            CHECK(hr2 == S_OK && dst.pbFormat != NULL && dst.cbFormat >= sizeof(WFX_), "MFInitAMMediaTypeFromMFMediaType iter %d hr=%#lx pb=%p cb=%lu", i, (unsigned long)hr2, (void *)dst.pbFormat, (unsigned long)dst.cbFormat);
            if (dst.pbFormat) pFree(dst.pbFormat);
            typedef ULONG (WINAPI *rel_t)(void *);
            ((rel_t *)(*(void ***)mt))[2](mt);
        }
    }
    pStop();
}

/* ---- 7. msacm: acmDriverAddW(NOTIFYHWND) + DriverProc -> cached user32!IsWindow & winmm!DefDriverProc ---- */
static void test_msacm(void)
{
    HMODULE h = LoadLibraryA("msacm32.dll");
    CHECK(h != NULL, "LoadLibraryA(msacm32)");
    if (!h) return;
    typedef UINT (WINAPI *add_t)(HANDLE *, HINSTANCE, LPARAM, DWORD, DWORD);
    typedef LRESULT (WINAPI *dproc_t)(DWORD_PTR, HANDLE, UINT, LPARAM, LPARAM);
    add_t pAdd = (add_t)GetProcAddress(h, "acmDriverAddW");
    dproc_t pProc = (dproc_t)GetProcAddress(h, "DriverProc");
    CHECK(pAdd != NULL, "acmDriverAddW export");
    if (pAdd) {
        for (int i = 0; i < 3; i++) {
            HANDLE hadid = NULL;
            UINT r = pAdd(&hadid, NULL, (LPARAM)(ULONG_PTR)0x12345u, 0, 4 /* ACM_DRIVERADDF_NOTIFYHWND */);
            CHECK(r == 11 /* MMSYSERR_INVALPARAM */, "acmDriverAddW bad hwnd iter %d r=%u", i, r);
        }
    }
    if (pProc) {
        for (int i = 0; i < 3; i++)
            (void)pProc(0, NULL, 0x0007 /* DRV_ENABLE -> default -> DefDriverProc */, 0, 0);
    }
}

/* ---- 8. fiber: self-delete fiber exits thread with code 1 via cached kernel32!ExitThread ---- */
static void WINAPI self_delete_fiber_proc(void *param)
{
    (void)param;
    DeleteFiber(GetCurrentFiber());
}

static DWORD WINAPI fiber_exit_thread(void *param)
{
    (void)param;
    LPVOID main_f = ConvertThreadToFiber(NULL);
    if (!main_f) return 99;
    LPVOID sub_f = CreateFiber(0, self_delete_fiber_proc, NULL);
    if (!sub_f) return 98;
    SwitchToFiber(sub_f);
    return 97;
}

static void test_fiber(void)
{
    for (int i = 0; i < 2; i++) {
        HANDLE th = CreateThread(NULL, 0, fiber_exit_thread, NULL, 0, NULL);
        CHECK(th != NULL, "CreateThread fiber iter %d", i);
        if (th) {
            CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "Wait fiber thread iter %d", i);
            DWORD ec = 0;
            CHECK(GetExitCodeThread(th, &ec) && ec == 1, "fiber self-delete exit code=%lu iter %d", (unsigned long)ec, i);
            CloseHandle(th);
        }
    }
}

/* ---- 9. seh32 (i386): RtlExitUserThread -> cached kernel32!ExitThread ---- */
#ifdef __i386__
static DWORD WINAPI rtl_exit_thread_proc(void *param)
{
    typedef void (WINAPI *ret_t)(DWORD);
    ret_t pRet = (ret_t)param;
    pRet(42);
    return 0;
}

static void test_seh32_i386(void)
{
    HMODULE hNt = GetModuleHandleA("ntdll.dll");
    void *pRet = hNt ? (void *)GetProcAddress(hNt, "RtlExitUserThread") : NULL;
    CHECK(pRet != NULL, "ntdll!RtlExitUserThread");
    if (!pRet) return;
    for (int i = 0; i < 2; i++) {
        HANDLE th = CreateThread(NULL, 0, rtl_exit_thread_proc, pRet, 0, NULL);
        CHECK(th != NULL, "CreateThread seh32 iter %d", i);
        if (th) {
            CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "Wait seh32 thread iter %d", i);
            DWORD ec = 0;
            CHECK(GetExitCodeThread(th, &ec) && ec == 42, "RtlExitUserThread exit code=%lu iter %d", (unsigned long)ec, i);
            CloseHandle(th);
        }
    }
}
#endif

/* ---- 10. p4_doc_satellites: DoMsCtfMonitor -> cached kernel32!WaitForSingleObject ---- */
static void test_p4_doc_satellites(void)
{
    HMODULE h = LoadLibraryA("msctfmonitor.dll");
    CHECK(h != NULL, "LoadLibraryA(msctfmonitor)");
    if (!h) return;
    typedef BOOL (WINAPI *domon_t)(DWORD, HANDLE);
    domon_t pDo = (domon_t)GetProcAddress(h, "DoMsCtfMonitor");
    CHECK(pDo != NULL, "DoMsCtfMonitor export");
    if (!pDo) return;
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(ev != NULL, "CreateEventW");
    if (ev) {
        for (int i = 0; i < 3; i++) {
            CHECK(pDo(0, ev) == TRUE, "DoMsCtfMonitor(valid) iter %d", i);
            CHECK(pDo(0, (HANDLE)(ULONG_PTR)0xDEADu) == FALSE, "DoMsCtfMonitor(bad) iter %d", i);
        }
        CloseHandle(ev);
    }
}

/* ---- 11. cryptdlg: GetFriendlyNameOfCertW/A -> cached crypt32!CertGetNameStringW/A ---- */
static void test_cryptdlg(void)
{
    HMODULE hDlg = LoadLibraryA("cryptdlg.dll");
    HMODULE hC32 = LoadLibraryA("crypt32.dll");
    CHECK(hDlg && hC32, "cryptdlg/crypt32 load");
    if (!hDlg || !hC32) return;
    typedef DWORD (WINAPI *gfnw_t)(const void *, WCHAR *, DWORD);
    typedef DWORD (WINAPI *gfna_t)(const void *, char *, DWORD);
    typedef BOOL (WINAPI *s2n_t)(DWORD, const WCHAR *, DWORD, void *, BYTE *, DWORD *, const WCHAR **);
    typedef void *(WINAPI *selfsign_t)(ULONG_PTR, void *, DWORD, void *, void *, void *, void *, void *);
    typedef BOOL (WINAPI *freecert_t)(const void *);
    gfnw_t pW = (gfnw_t)GetProcAddress(hDlg, "GetFriendlyNameOfCertW");
    gfna_t pA = (gfna_t)GetProcAddress(hDlg, "GetFriendlyNameOfCertA");
    s2n_t pS2n = (s2n_t)GetProcAddress(hC32, "CertStrToNameW");
    selfsign_t pSign = (selfsign_t)GetProcAddress(hC32, "CertCreateSelfSignCertificate");
    freecert_t pFree = (freecert_t)GetProcAddress(hC32, "CertFreeCertificateContext");
    CHECK(pW && pA, "cryptdlg exports");
    if (!pW || !pA) return;
    WCHAR wb[64] = { 0x5555 };
    char ab[64] = { 'x' };
    CHECK(pW(NULL, wb, 64) == 1 && wb[0] == 0, "GetFriendlyNameOfCertW(NULL)");
    CHECK(pA(NULL, ab, 64) == 1 && ab[0] == 0, "GetFriendlyNameOfCertA(NULL)");
    if (pS2n && pSign && pFree) {
        BYTE der[256];
        DWORD cb = sizeof der;
        if (pS2n(1 /* X509_ASN_ENCODING */, L"CN=TitaniaDirect9", 3 /* CERT_X500_NAME_STR */, NULL, der, &cb, NULL)) {
            struct { DWORD cbData; BYTE *pbData; } blob = { cb, der };
            void *cert = pSign(0, &blob, 0, NULL, NULL, NULL, NULL, NULL);
            CHECK(cert != NULL, "CertCreateSelfSignCertificate");
            if (cert) {
                for (int i = 0; i < 3; i++) {
                    wb[0] = 0; ab[0] = 0;
                    DWORD nw = pW(cert, wb, 64);
                    DWORD na = pA(cert, ab, 64);
                    CHECK(nw > 1 && wcsstr(wb, L"TitaniaDirect9") != NULL, "GetFriendlyNameOfCertW iter %d nw=%lu", i, (unsigned long)nw);
                    CHECK(na > 1 && strstr(ab, "TitaniaDirect9") != NULL, "GetFriendlyNameOfCertA iter %d na=%lu", i, (unsigned long)na);
                }
                pFree(cert);
            }
        }
    }
}

/* ---- 12. ntdll_thread: NtQueueApcThreadEx2 CALLBACK_DATA_CONTEXT -> apc3_thunk cached RtlCaptureContext ---- */
typedef struct {
    ULONG_PTR Parameter;
    CONTEXT *ContextRecord;
    ULONG_PTR Reserved0;
    ULONG_PTR Reserved1;
} APC_CBD_;

static volatile LONG g_apc_hits;
static void WINAPI test_apc_cb(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3)
{
    APC_CBD_ *cbd = (APC_CBD_ *)a2;
    if (a1 == 0x1440u && cbd && cbd->Parameter == 0x2880u && cbd->ContextRecord && a3 == 0x3CC0u)
        InterlockedIncrement(&g_apc_hits);
}

static void test_ntdll_thread(void)
{
    HMODULE hNt = GetModuleHandleA("ntdll.dll");
    typedef NTSTATUS (WINAPI *q2_t)(HANDLE, HANDLE, ULONG, void *, void *, void *, void *);
    q2_t pQ2 = hNt ? (q2_t)GetProcAddress(hNt, "NtQueueApcThreadEx2") : NULL;
    CHECK(pQ2 != NULL, "NtQueueApcThreadEx2 export");
    if (!pQ2) return;
    for (int i = 0; i < 3; i++) {
        NTSTATUS st = pQ2(GetCurrentThread(), NULL, 0x00010000u /* QUEUE_USER_APC_CALLBACK_DATA_CONTEXT */,
                          (void *)test_apc_cb, (void *)(ULONG_PTR)0x1440u, (void *)(ULONG_PTR)0x2880u, (void *)(ULONG_PTR)0x3CC0u);
        CHECK(st == 0, "NtQueueApcThreadEx2 iter %d st=%#lx", i, (unsigned long)st);
        SleepEx(0, TRUE);
    }
    CHECK(g_apc_hits == 3, "g_apc_hits=%ld", (long)g_apc_hits);
}

int main(void)
{
    test_oleaut32();
    test_mlang();
    test_p3_com_sat();
    test_msvcrt_time();
    test_gdi();
    test_mfformat();
    test_msacm();
    test_fiber();
#ifdef __i386__
    test_seh32_i386();
#endif
    test_p4_doc_satellites();
    test_cryptdlg();
    test_ntdll_thread();
    if (g_fails) {
        printf("TEST_SIB_CXA_API_DIRECT9_1440 FAIL (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_SIB_CXA_API_DIRECT9_1440 OK\n");
    return 0;
}
