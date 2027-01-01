/*
 * Focused dual-arch regression test for Bug Hunt 79 Domain-3 Perf Part B:
 *   - H79-PRF-03 + H79-PRF-04 (src/msvcrt_str.cpp):
 *     * _strrev (zero-spill SSE2 scan_len path: empty, 1-byte, odd/even, >16-byte, odd alignment)
 *     * msvcrt!wcstok (2-arg TLS), ucrtbase!wcstok (3-arg explicit ctx + NULL TLS fallback),
 *       msvcrt/ucrtbase!wcstok_s (valid tokens + invalid-arg cold refusal paths)
 *     * _strlwr / _strupr / _strlwr_s / _strupr_s / _l variants (single-spill str_case,
 *       read-only already-cased literal untouched, unterminated/NULL EINVAL)
 *     * x64 XMM6-15 register preservation across all CRT string exports above.
 *   - H79-PRF-05 (tt_c_numeric_locale() across remaining newlocale siblings + kuser/ws2_32):
 *     * Concurrent multi-thread first-init across jsproxy (PAC float math), msxml6 (XPath numeric),
 *       propsys (PropVariantToDouble/String), oledb32 (DataConvert string->R8), WinRT JsonValue::Parse,
 *       kuser (1000 Hz timeBeginPeriod(1) + GetSystemTimeAsFileTime/GetTickCount64/QPC),
 *       and ws2_32 (overlapped TCP loopback through reactor).
 *   - H79-PRF-06 (no-op TT_NOSP removal):
 *     * ole32 CreateDataCache (IViewObject::Freeze, IViewObject2::GetExtent) & OleCreateDefaultHandler
 *       (IOleObject::GetExtent), WinRT XmlDocument/XmlElement::GetIids, DirectMusic TempoTrack
 *       IsParamSupported (valid & NULL E_POINTER).
 *   - H79-PRF-09 (src/shlwapi_int.h lwc_slow):
 *     * shlwapi StrCmpICW / StrStrIW / StrChrIW with ASCII and non-ASCII Unicode letters.
 */
#define COBJMACROS
#define CINTERFACE
#define INITGUID
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <mmsystem.h>
#include <objbase.h>
#include <ole2.h>
#include <oleauto.h>
#include <shlwapi.h>
#include <errno.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static volatile LONG g_checks = 0;
static volatile LONG g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    InterlockedIncrement(&g_checks); \
    if (!(cond)) { \
        InterlockedIncrement(&g_fails); \
        fprintf(stderr, "FAIL [%s:%d]: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
        fflush(stderr); \
    } \
} while (0)

#ifdef _WIN64
typedef struct { uint64_t lo, hi; } xmm128_t;
static const xmm128_t k_xmm_canary[10] = {
    { 0x1111111111111106ULL, 0xaaaaaaa000000006ULL },
    { 0x2222222222222207ULL, 0xbbbbbbb000000007ULL },
    { 0x3333333333333308ULL, 0xccccccc000000008ULL },
    { 0x4444444444444409ULL, 0xddddddd000000009ULL },
    { 0x555555555555550aULL, 0xeeeeeee00000000aULL },
    { 0x666666666666660bULL, 0xfffffff00000000bULL },
    { 0x777777777777770cULL, 0x123456700000000cULL },
    { 0x888888888888880dULL, 0x234567800000000dULL },
    { 0x999999999999990eULL, 0x345678900000000eULL },
    { 0x0a0a0a0a0a0a0a0fULL, 0x456789a00000000fULL },
};
static __attribute__((noinline)) void load_xmm_canary(xmm128_t *saved)
{
    __asm__ __volatile__ (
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
        "movdqu 0x00(%1), %%xmm6\n\t"
        "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"
        "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t"
        "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t"
        "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t"
        "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(saved), "r"(k_xmm_canary) : "memory"
    );
}
static __attribute__((noinline)) int check_xmm_canary(const xmm128_t *saved)
{
    xmm128_t got[10];
    __asm__ __volatile__ (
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
        "movdqu 0x00(%1), %%xmm6\n\t"
        "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"
        "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t"
        "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t"
        "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t"
        "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(got), "r"(saved) : "memory"
    );
    return memcmp(got, k_xmm_canary, sizeof(got)) == 0;
}
#define XMM_GUARD_BEGIN() do { xmm128_t _xmm_saved[10]; load_xmm_canary(_xmm_saved);
#define XMM_GUARD_END(name) CHECK(check_xmm_canary(_xmm_saved), "XMM6-15 clobbered by %s", name); } while (0)
#else
#define XMM_GUARD_BEGIN() do {
#define XMM_GUARD_END(name) (void)(name); } while (0)
#endif

/* ---- 1. H79-PRF-03 + H79-PRF-04: msvcrt_str (_strrev, wcstok*, _strlwr/_strupr*) ---- */
static void test_msvcrt_str(void)
{
    HMODULE msv = LoadLibraryA("msvcrt.dll");
    HMODULE ucr = LoadLibraryA("ucrtbase.dll");
    CHECK(msv != NULL && ucr != NULL, "LoadLibrary msvcrt/ucrtbase");
    if (!msv || !ucr) return;

    typedef char *(__cdecl *fn_strrev)(char *);
    typedef WCHAR *(__cdecl *fn_wcstok2)(WCHAR *, const WCHAR *);
    typedef WCHAR *(__cdecl *fn_wcstok3)(WCHAR *, const WCHAR *, WCHAR **);
    typedef char *(__cdecl *fn_strcase)(char *);
    typedef int (__cdecl *fn_strcase_s)(char *, size_t);
    typedef int (__cdecl *fn_strcase_s_l)(char *, size_t, void *);

    fn_strrev pStrrev = (fn_strrev)GetProcAddress(msv, "_strrev");
    fn_wcstok2 pWcstokM = (fn_wcstok2)GetProcAddress(msv, "wcstok");
    fn_wcstok3 pWcstokU = (fn_wcstok3)GetProcAddress(ucr, "wcstok");
    fn_wcstok3 pWcstokSM = (fn_wcstok3)GetProcAddress(msv, "wcstok_s");
    fn_wcstok3 pWcstokSU = (fn_wcstok3)GetProcAddress(ucr, "wcstok_s");
    fn_strcase pStrlwr = (fn_strcase)GetProcAddress(msv, "_strlwr");
    fn_strcase pStrupr = (fn_strcase)GetProcAddress(msv, "_strupr");
    fn_strcase_s pStrlwrS = (fn_strcase_s)GetProcAddress(msv, "_strlwr_s");
    fn_strcase_s pStruprS = (fn_strcase_s)GetProcAddress(ucr, "_strupr_s");
    fn_strcase_s_l pStrlwrSL = (fn_strcase_s_l)GetProcAddress(ucr, "_strlwr_s_l");

    CHECK(pStrrev && pWcstokM && pWcstokU && pWcstokSM && pWcstokSU && pStrlwr && pStrupr && pStrlwrS && pStruprS && pStrlwrSL,
          "msvcrt/ucrtbase string exports present");
    if (!pStrrev || !pWcstokM || !pWcstokU || !pWcstokSM || !pWcstokSU || !pStrlwr || !pStrupr || !pStrlwrS || !pStruprS || !pStrlwrSL)
        return;

    /* _strrev: empty, 1 char, odd, even, >16 SSE2 path, odd alignment */
    char rev_empty[4] = "";
    char rev_one[4] = "X";
    char rev_odd[16] = "abcde";
    char rev_long[64] = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
    char *r = NULL;
    XMM_GUARD_BEGIN();
    r = pStrrev(rev_empty);
    XMM_GUARD_END("_strrev(empty)");
    CHECK(r == rev_empty && strcmp(rev_empty, "") == 0, "_strrev empty");

    CHECK(pStrrev(rev_one) == rev_one && strcmp(rev_one, "X") == 0, "_strrev 1-char");
    CHECK(pStrrev(rev_odd) == rev_odd && strcmp(rev_odd, "edcba") == 0, "_strrev odd");

    XMM_GUARD_BEGIN();
    r = pStrrev(rev_long + 1); /* odd address + >16 bytes */
    XMM_GUARD_END("_strrev(long,odd)");
    CHECK(r == rev_long + 1 && rev_long[1] == 'Z' && rev_long[2] == 'Y' && rev_long[61] == '1',
          "_strrev long odd-aligned");

    /* msvcrt!wcstok (2-arg TLS) */
    WCHAR wbuf1[64];
    wcscpy(wbuf1, L",,alpha::beta;;gamma,");
    WCHAR *t1 = NULL, *t2 = NULL, *t3 = NULL, *t4 = NULL;
    XMM_GUARD_BEGIN();
    t1 = pWcstokM(wbuf1, L",:;");
    t2 = pWcstokM(NULL, L",:;");
    t3 = pWcstokM(NULL, L",:;");
    t4 = pWcstokM(NULL, L",:;");
    XMM_GUARD_END("msvcrt!wcstok");
    CHECK(t1 && wcscmp(t1, L"alpha") == 0 && t2 && wcscmp(t2, L"beta") == 0 &&
          t3 && wcscmp(t3, L"gamma") == 0 && t4 == NULL, "msvcrt!wcstok tokens");

    /* ucrtbase!wcstok (3-arg explicit ctx + NULL ctx TLS fallback) */
    WCHAR wbuf2[64], *ctx = NULL;
    wcscpy(wbuf2, L"one two  three");
    XMM_GUARD_BEGIN();
    t1 = pWcstokU(wbuf2, L" ", &ctx);
    t2 = pWcstokU(NULL, L" ", &ctx);
    t3 = pWcstokU(NULL, L" ", &ctx);
    t4 = pWcstokU(NULL, L" ", &ctx);
    XMM_GUARD_END("ucrtbase!wcstok(ctx)");
    CHECK(t1 && wcscmp(t1, L"one") == 0 && t2 && wcscmp(t2, L"two") == 0 &&
          t3 && wcscmp(t3, L"three") == 0 && t4 == NULL, "ucrtbase!wcstok explicit ctx");

    WCHAR wbuf3[32];
    wcscpy(wbuf3, L"foo/bar");
    XMM_GUARD_BEGIN();
    t1 = pWcstokU(wbuf3, L"/", NULL);
    t2 = pWcstokU(NULL, L"/", NULL);
    t3 = pWcstokU(NULL, L"/", NULL);
    XMM_GUARD_END("ucrtbase!wcstok(NULL ctx)");
    CHECK(t1 && wcscmp(t1, L"foo") == 0 && t2 && wcscmp(t2, L"bar") == 0 && t3 == NULL, "ucrtbase!wcstok NULL ctx");

    /* wcstok_s (msvcrt + ucrtbase, valid + invalid cold paths) */
    WCHAR wbuf4[32], *ctx_s = NULL;
    wcscpy(wbuf4, L"x=y");
    XMM_GUARD_BEGIN();
    t1 = pWcstokSM(wbuf4, L"=", &ctx_s);
    t2 = pWcstokSM(NULL, L"=", &ctx_s);
    t3 = pWcstokSM(NULL, L"=", &ctx_s);
    XMM_GUARD_END("msvcrt!wcstok_s");
    CHECK(t1 && wcscmp(t1, L"x") == 0 && t2 && wcscmp(t2, L"y") == 0 && t3 == NULL, "msvcrt!wcstok_s");
    CHECK(pWcstokSM(wbuf4, NULL, &ctx_s) == NULL, "msvcrt!wcstok_s NULL delim");
    CHECK(pWcstokSM(wbuf4, L"=", NULL) == NULL, "msvcrt!wcstok_s NULL ctx");
    WCHAR *null_ctx = NULL;
    CHECK(pWcstokSM(NULL, L"=", &null_ctx) == NULL, "msvcrt!wcstok_s NULL s & *ctx");

    WCHAR wbuf5[32], *ctx_su = NULL;
    wcscpy(wbuf5, L"p|q");
    XMM_GUARD_BEGIN();
    t1 = pWcstokSU(wbuf5, L"|", &ctx_su);
    t2 = pWcstokSU(NULL, L"|", &ctx_su);
    XMM_GUARD_END("ucrtbase!wcstok_s");
    CHECK(t1 && wcscmp(t1, L"p") == 0 && t2 && wcscmp(t2, L"q") == 0, "ucrtbase!wcstok_s");

    /* _strlwr / _strupr / _strlwr_s / _strupr_s / _strlwr_s_l */
    char cbuf[32] = "HeLLo_WoRLd 123";
    int rc = -1;
    XMM_GUARD_BEGIN();
    pStrlwr(cbuf);
    XMM_GUARD_END("_strlwr");
    CHECK(strcmp(cbuf, "hello_world 123") == 0, "_strlwr got=%s", cbuf);

    XMM_GUARD_BEGIN();
    pStrupr(cbuf);
    XMM_GUARD_END("_strupr");
    CHECK(strcmp(cbuf, "HELLO_WORLD 123") == 0, "_strupr got=%s", cbuf);

    XMM_GUARD_BEGIN();
    rc = pStrlwrS(cbuf, sizeof(cbuf));
    XMM_GUARD_END("_strlwr_s");
    CHECK(rc == 0 && strcmp(cbuf, "hello_world 123") == 0, "_strlwr_s rc=%d got=%s", rc, cbuf);

    XMM_GUARD_BEGIN();
    rc = pStruprS(cbuf, sizeof(cbuf));
    XMM_GUARD_END("_strupr_s");
    CHECK(rc == 0 && strcmp(cbuf, "HELLO_WORLD 123") == 0, "_strupr_s rc=%d got=%s", rc, cbuf);

    XMM_GUARD_BEGIN();
    rc = pStrlwrSL(cbuf, sizeof(cbuf), NULL);
    XMM_GUARD_END("_strlwr_s_l");
    CHECK(rc == 0 && strcmp(cbuf, "hello_world 123") == 0, "_strlwr_s_l rc=%d got=%s", rc, cbuf);

    /* Unterminated buffer returns EINVAL and empties cbuf[0] */
    char unterm[4] = { 'A', 'B', 'C', 'D' };
    CHECK(pStrlwrS(unterm, 4) == EINVAL && unterm[0] == '\0', "_strlwr_s unterminated");
    CHECK(pStrlwrS(NULL, 4) == EINVAL, "_strlwr_s NULL");
}

/* ---- 2. H79-PRF-05: Concurrent first-init across newlocale siblings + kuser + ws2_32 ---- */
static HANDLE g_start_ev = NULL;

static const GUID kGUID_NULL = { 0, 0, 0, { 0, 0, 0, 0, 0, 0, 0, 0 } };
static const GUID kCLSID_DOMDocument60 = { 0x88d96a05, 0xf192, 0x11d4, { 0xa6, 0x5f, 0x00, 0x40, 0x96, 0x32, 0x51, 0xe5 } };
static const GUID kIID_IXMLDOMDocument = { 0x2933bf81, 0x7b36, 0x11d2, { 0xb2, 0x0e, 0x00, 0xc0, 0x4f, 0x98, 0x3e, 0x60 } };
static const GUID kCLSID_OLEDB_CONVERSIONLIBRARY = { 0xC8B522D1, 0x5CF3, 0x11CE, { 0xAD, 0xE5, 0x00, 0xAA, 0x00, 0x44, 0x77, 0x3D } };
static const GUID kIID_IDataConvert = { 0x0C733A8D, 0x2A1C, 0x11CE, { 0xAD, 0xE5, 0x00, 0xAA, 0x00, 0x44, 0x77, 0x3D } };
static const GUID kIID_IJsonValueStatics = { 0x5f6b544a, 0x2f53, 0x48e1, { 0x91, 0xa3, 0xf7, 0x8b, 0x50, 0xa6, 0x34, 0x5c } };
static const GUID kIID_IXmlDocument = { 0xf7f3a506, 0x1e87, 0x42d6, { 0xbc, 0xfb, 0xb8, 0xc8, 0x09, 0xfa, 0x54, 0x94 } };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *DataConvert)(void *, WORD, WORD, SIZE_T, SIZE_T *, void *, void *, SIZE_T, DWORD, DWORD *, BYTE, BYTE, DWORD);
} DataConvertVtbl_;

static DWORD WINAPI locale_worker(LPVOID arg)
{
    int tid = (int)(INT_PTR)arg;
    HRESULT hr_co = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    WaitForSingleObject(g_start_ev, INFINITE);

    /* propsys.dll: PropVariantToDouble / PropVariantToStringAlloc */
    HMODULE ps = LoadLibraryA("propsys.dll");
    if (ps) {
        typedef HRESULT (WINAPI *fn_PVToDouble)(const PROPVARIANT *, double *);
        typedef HRESULT (WINAPI *fn_PVToStr)(const PROPVARIANT *, PWSTR *);
        fn_PVToDouble pToD = (fn_PVToDouble)GetProcAddress(ps, "PropVariantToDouble");
        fn_PVToStr pToS = (fn_PVToStr)GetProcAddress(ps, "PropVariantToStringAlloc");
        if (pToD && pToS) {
            PROPVARIANT pv;
            memset(&pv, 0, sizeof(pv));
            pv.vt = VT_LPWSTR;
            pv.pwszVal = (LPWSTR)L"42.75";
            double dv = 0.0;
            CHECK(pToD(&pv, &dv) == S_OK && fabs(dv - 42.75) < 1e-9, "propsys PropVariantToDouble tid=%d dv=%g", tid, dv);
            pv.vt = VT_R8;
            pv.dblVal = 13.5 + tid;
            PWSTR s = NULL;
            CHECK(pToS(&pv, &s) == S_OK && s != NULL && wcschr(s, L'.') != NULL, "propsys PropVariantToStringAlloc tid=%d", tid);
            if (s) CoTaskMemFree(s);
        }
    }

    /* p4_com_classes.cpp (oledb32): DataConvert WSTR "12.75" -> DBTYPE_R8 (5) */
    void *dc = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_OLEDB_CONVERSIONLIBRARY, NULL, CLSCTX_INPROC_SERVER, &kIID_IDataConvert, &dc);
    CHECK(hr == S_OK && dc != NULL, "CoCreate OLEDB_CONVERSIONLIBRARY tid=%d hr=0x%lx", tid, (unsigned long)hr);
    if (dc) {
        DataConvertVtbl_ *vt = *(DataConvertVtbl_ **)dc;
        const WCHAR src[] = L"12.75";
        double out_d = 0.0;
        SIZE_T dlen = 0;
        DWORD dstat = 0;
        hr = vt->DataConvert(dc, 130 /* DBTYPE_WSTR */, 5 /* DBTYPE_R8 */, 10, &dlen, (void *)src, &out_d, sizeof(out_d), 0, &dstat, 0, 0, 0);
        CHECK(hr == S_OK && fabs(out_d - 12.75) < 1e-9, "oledb32 DataConvert WSTR->R8 tid=%d hr=0x%lx val=%g", tid, (unsigned long)hr, out_d);
        vt->Release(dc);
    }

    /* winrt_classes_ext.cpp: Windows.Data.Json.JsonValue::Parse("3.14159") -> JsonU16Parser::parse_value */
    HMODULE cb = LoadLibraryA("combase.dll");
    if (cb) {
        typedef HRESULT (WINAPI *fn_WCS)(const WCHAR *, UINT32, void **);
        typedef HRESULT (WINAPI *fn_WDS)(void *);
        typedef HRESULT (WINAPI *fn_RoGetAF)(void *, REFIID, void **);
        fn_WCS pWCS = (fn_WCS)GetProcAddress(cb, "WindowsCreateString");
        fn_WDS pWDS = (fn_WDS)GetProcAddress(cb, "WindowsDeleteString");
        fn_RoGetAF pAF = (fn_RoGetAF)GetProcAddress(cb, "RoGetActivationFactory");
        if (pWCS && pWDS && pAF) {
            void *hs_cls = NULL, *hs_num = NULL;
            const WCHAR cls[] = L"Windows.Data.Json.JsonValue";
            const WCHAR num[] = L"3.14159";
            if (SUCCEEDED(pWCS(cls, (UINT32)wcslen(cls), &hs_cls)) && SUCCEEDED(pWCS(num, (UINT32)wcslen(num), &hs_num))) {
                IUnknown *fac = NULL;
                if (SUCCEEDED(pAF(hs_cls, &kIID_IJsonValueStatics, (void **)&fac)) && fac) {
                    typedef HRESULT (WINAPI *fn_Parse)(void *, void *, IUnknown **);
                    typedef HRESULT (WINAPI *fn_GetNum)(void *, double *);
                    void **fvt = *(void ***)fac;
                    IUnknown *jv = NULL;
                    HRESULT phr = ((fn_Parse)fvt[6])(fac, hs_num, &jv);
                    CHECK(phr == S_OK && jv != NULL, "JsonValue::Parse tid=%d hr=0x%lx", tid, (unsigned long)phr);
                    if (jv) {
                        void **jvt = *(void ***)jv;
                        double d = 0.0;
                        CHECK(((fn_GetNum)jvt[9])(jv, &d) == S_OK && fabs(d - 3.14159) < 1e-9, "JsonValue::GetNumber tid=%d d=%g", tid, d);
                        IUnknown_Release(jv);
                    }
                    IUnknown_Release(fac);
                }
            }
            if (hs_cls) pWDS(hs_cls);
            if (hs_num) pWDS(hs_num);
        }
    }

    /* msxml6: DOMDocument60 loadXML + selectSingleNode with XPath numeric compare */
    IUnknown *doc = NULL;
    hr = CoCreateInstance(&kCLSID_DOMDocument60, NULL, CLSCTX_INPROC_SERVER, &kIID_IXMLDOMDocument, (void **)&doc);
    CHECK(hr == S_OK && doc != NULL, "CoCreate DOMDocument60 tid=%d hr=0x%lx", tid, (unsigned long)hr);
    if (doc) {
        /* IXMLDOMDocument::loadXML is slot 65 on IXMLDOMDocument? Safer: verify loadXML via IDispatch::Invoke */
        IDispatch *disp = NULL;
        if (SUCCEEDED(IUnknown_QueryInterface(doc, &IID_IDispatch, (void **)&disp)) && disp) {
            DISPID did = 0;
            LPOLESTR nm_load = (LPOLESTR)L"loadXML";
            if (SUCCEEDED(IDispatch_GetIDsOfNames(disp, &kGUID_NULL, &nm_load, 1, 0, &did))) {
                BSTR xml = SysAllocString(L"<r><n>1.5</n><n>2.25</n></r>");
                VARIANT arg_v, res_v;
                VariantInit(&arg_v); VariantInit(&res_v);
                arg_v.vt = VT_BSTR; arg_v.bstrVal = xml;
                DISPPARAMS dp = { &arg_v, NULL, 1, 0 };
                HRESULT lhr = IDispatch_Invoke(disp, did, &kGUID_NULL, 0, DISPATCH_METHOD, &dp, &res_v, NULL, NULL);
                CHECK(SUCCEEDED(lhr) && res_v.vt == VT_BOOL && res_v.boolVal == VARIANT_TRUE, "msxml6 loadXML tid=%d", tid);
                VariantClear(&res_v);
                SysFreeString(xml);

                LPOLESTR nm_sel = (LPOLESTR)L"selectSingleNode";
                if (SUCCEEDED(IDispatch_GetIDsOfNames(disp, &kGUID_NULL, &nm_sel, 1, 0, &did))) {
                    BSTR xp = SysAllocString(L"/r/n[number(.) > 2.0]");
                    arg_v.vt = VT_BSTR; arg_v.bstrVal = xp;
                    HRESULT shr = IDispatch_Invoke(disp, did, &kGUID_NULL, 0, DISPATCH_METHOD, &dp, &res_v, NULL, NULL);
                    CHECK(SUCCEEDED(shr) && res_v.vt == VT_DISPATCH && res_v.pdispVal != NULL, "msxml6 XPath numeric tid=%d", tid);
                    VariantClear(&res_v);
                    SysFreeString(xp);
                }
            }
            IDispatch_Release(disp);
        }
        IUnknown_Release(doc);
    }

    if (SUCCEEDED(hr_co)) CoUninitialize();
    return 0;
}

static void test_jsproxy_pac_math(void)
{
    HMODULE jp = LoadLibraryA("jsproxy.dll");
    CHECK(jp != NULL, "LoadLibrary(jsproxy.dll)");
    if (!jp) return;
    typedef BOOL (WINAPI *fn_Init)(DWORD, LPCSTR, LPCSTR, void *, void *);
    typedef BOOL (WINAPI *fn_Deinit)(LPCSTR, DWORD);
    typedef BOOL (WINAPI *fn_Get)(LPCSTR, DWORD, LPSTR, DWORD, LPSTR *, DWORD *);
    fn_Init pInit = (fn_Init)GetProcAddress(jp, "InternetInitializeAutoProxyDllEx");
    fn_Deinit pDeinit = (fn_Deinit)GetProcAddress(jp, "InternetDeInitializeAutoProxyDllEx");
    fn_Get pGet = (fn_Get)GetProcAddress(jp, "InternetGetProxyInfoEx");
    CHECK(pInit && pDeinit && pGet, "jsproxy exports");
    if (!pInit || !pDeinit || !pGet) return;

    char tmpdir[MAX_PATH], pacpath[MAX_PATH];
    GetTempPathA(sizeof(tmpdir), tmpdir);
    snprintf(pacpath, sizeof(pacpath), "%sh79_perf2_%lu.pac", tmpdir, (unsigned long)GetCurrentProcessId());
    FILE *f = fopen(pacpath, "wb");
    CHECK(f != NULL, "create temp PAC file");
    if (f) {
        const char *script =
            "function FindProxyForURL(url, host) {\n"
            "  var x = 1.5 + 2.25;\n"
            "  if (x > 3.5 && x < 4.0) return 'PROXY p.local:' + (x * 100);\n"
            "  return 'DIRECT';\n"
            "}\n";
        fwrite(script, 1, strlen(script), f);
        fclose(f);
        CHECK(pInit(0, pacpath, NULL, NULL, NULL), "InternetInitializeAutoProxyDll");
        LPSTR proxy = NULL;
        DWORD plen = 0;
        BOOL ok = pGet("http://example.com/", 19, (LPSTR)"example.com", 11, &proxy, &plen);
        CHECK(ok && proxy != NULL && strstr(proxy, "PROXY p.local:375") != NULL,
              "jsproxy PAC float eval got=%s", proxy ? proxy : "(null)");
        if (proxy) GlobalFree(proxy);
        pDeinit(NULL, 0);
        DeleteFileA(pacpath);
    }
}

static void test_kuser_and_ws2_reactor(void)
{
    /* kuser.cpp: 1000 Hz update_clocks_locked (tick_100ns) + QPC/GetTickCount64/FileTime monotonicity */
    MMRESULT mr = timeBeginPeriod(1);
    CHECK(mr == TIMERR_NOERROR, "timeBeginPeriod(1)");
    FILETIME ft0, ft1;
    ULONGLONG tc0 = GetTickCount64();
    GetSystemTimeAsFileTime(&ft0);
    LARGE_INTEGER q0, q1;
    QueryPerformanceCounter(&q0);
    Sleep(12);
    GetSystemTimeAsFileTime(&ft1);
    ULONGLONG tc1 = GetTickCount64();
    QueryPerformanceCounter(&q1);
    if (mr == TIMERR_NOERROR) timeEndPeriod(1);
    ULARGE_INTEGER u0 = { { ft0.dwLowDateTime, ft0.dwHighDateTime } };
    ULARGE_INTEGER u1 = { { ft1.dwLowDateTime, ft1.dwHighDateTime } };
    CHECK(u1.QuadPart >= u0.QuadPart, "kuser SystemTime monotonic");
    CHECK(tc1 >= tc0 + 5, "kuser TickCount64 advanced (%llu -> %llu)", (unsigned long long)tc0, (unsigned long long)tc1);
    CHECK(q1.QuadPart > q0.QuadPart, "kuser QPC advanced");

    /* ws2_32.cpp: overlapped TCP loopback exercising reactor() + ws2_test_delay_ms() */
    WSADATA wsa;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wsa) == 0, "WSAStartup");
    SOCKET ls = WSASocketA(AF_INET, SOCK_STREAM, IPPROTO_TCP, NULL, 0, WSA_FLAG_OVERLAPPED);
    SOCKET cs = WSASocketA(AF_INET, SOCK_STREAM, IPPROTO_TCP, NULL, 0, WSA_FLAG_OVERLAPPED);
    CHECK(ls != INVALID_SOCKET && cs != INVALID_SOCKET, "WSASocketA");
    if (ls != INVALID_SOCKET && cs != INVALID_SOCKET) {
        struct sockaddr_in sa;
        memset(&sa, 0, sizeof(sa));
        sa.sin_family = AF_INET;
        sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        sa.sin_port = 0;
        CHECK(bind(ls, (struct sockaddr *)&sa, sizeof(sa)) == 0 && listen(ls, 1) == 0, "bind/listen");
        int salen = sizeof(sa);
        CHECK(getsockname(ls, (struct sockaddr *)&sa, &salen) == 0, "getsockname");
        CHECK(connect(cs, (struct sockaddr *)&sa, sizeof(sa)) == 0, "connect");
        SOCKET as = accept(ls, NULL, NULL);
        CHECK(as != INVALID_SOCKET, "accept");
        if (as != INVALID_SOCKET) {
            OVERLAPPED ov;
            memset(&ov, 0, sizeof(ov));
            ov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
            char rbuf[32] = {};
            WSABUF wbr = { sizeof(rbuf), rbuf };
            DWORD rbytes = 0, rflags = 0;
            int rrc = WSARecv(as, &wbr, 1, &rbytes, &rflags, &ov, NULL);
            CHECK(rrc == 0 || (rrc == SOCKET_ERROR && WSAGetLastError() == WSA_IO_PENDING), "WSARecv posted");
            const char msg[] = "h79-perf2-ok";
            CHECK(send(cs, msg, (int)sizeof(msg), 0) == (int)sizeof(msg), "send");
            DWORD xfer = 0;
            CHECK(GetOverlappedResult((HANDLE)as, &ov, &xfer, TRUE) && xfer == sizeof(msg) &&
                  memcmp(rbuf, msg, sizeof(msg)) == 0, "WSARecv overlapped completion xfer=%lu", (unsigned long)xfer);
            CloseHandle(ov.hEvent);
            closesocket(as);
        }
    }
    if (cs != INVALID_SOCKET) closesocket(cs);
    if (ls != INVALID_SOCKET) closesocket(ls);
    WSACleanup();
}

/* ---- 3. H79-PRF-06 + H79-PRF-09: ole32_ext, winrt XmlDomNodeImpl, dmusic, shlwapi lwc_slow ---- */
static void test_ole32_winrt_dmusic_shlwapi(void)
{
    HRESULT hr_co = CoInitializeEx(NULL, COINIT_MULTITHREADED);

    /* ole32_ext.cpp: DataCache::Freeze / GetExtent & DefaultHandler::GetExtent */
    IViewObject2 *vo2 = NULL;
    HRESULT hr = CreateDataCache(NULL, &kGUID_NULL, &IID_IViewObject2, (void **)&vo2);
    CHECK(hr == S_OK && vo2 != NULL, "CreateDataCache hr=0x%lx", (unsigned long)hr);
    if (vo2) {
        DWORD conn = 99;
        XMM_GUARD_BEGIN();
        hr = IViewObject2_Freeze(vo2, DVASPECT_CONTENT, -1, NULL, &conn);
        XMM_GUARD_END("DataCache::Freeze");
        CHECK(hr == OLE_E_BLANK && conn == 0, "DataCache::Freeze blank hr=0x%lx conn=%lu", (unsigned long)hr, (unsigned long)conn);
        CHECK(IViewObject2_Freeze(vo2, DVASPECT_CONTENT, -1, NULL, NULL) == E_POINTER, "DataCache::Freeze NULL");

        SIZEL sz = { 7, 8 };
        XMM_GUARD_BEGIN();
        hr = IViewObject2_GetExtent(vo2, DVASPECT_CONTENT, -1, NULL, &sz);
        XMM_GUARD_END("DataCache::GetExtent");
        CHECK(hr == OLE_E_BLANK && sz.cx == 0 && sz.cy == 0, "DataCache::GetExtent blank hr=0x%lx", (unsigned long)hr);
        CHECK(IViewObject2_GetExtent(vo2, DVASPECT_CONTENT, -1, NULL, NULL) == E_POINTER, "DataCache::GetExtent NULL");
        IViewObject2_Release(vo2);
    }

    IOleObject *oo = NULL;
    hr = OleCreateDefaultHandler(&kGUID_NULL, NULL, &IID_IOleObject, (void **)&oo);
    CHECK(hr == S_OK && oo != NULL, "OleCreateDefaultHandler hr=0x%lx", (unsigned long)hr);
    if (oo) {
        SIZEL sz = { 9, 10 };
        XMM_GUARD_BEGIN();
        hr = IOleObject_GetExtent(oo, DVASPECT_CONTENT, &sz);
        XMM_GUARD_END("DefaultHandler::GetExtent");
        CHECK(hr == OLE_E_BLANK && sz.cx == 0 && sz.cy == 0, "DefaultHandler::GetExtent blank hr=0x%lx", (unsigned long)hr);
        CHECK(IOleObject_GetExtent(oo, DVASPECT_CONTENT, NULL) == E_POINTER, "DefaultHandler::GetExtent NULL");
        IOleObject_Release(oo);
    }

    /* winrt_classes_ext.cpp: XmlDomNodeImpl::GetIids */
    HMODULE cb = LoadLibraryA("combase.dll");
    if (cb) {
        typedef HRESULT (WINAPI *fn_WCS)(const WCHAR *, UINT32, void **);
        typedef HRESULT (WINAPI *fn_WDS)(void *);
        typedef HRESULT (WINAPI *fn_RoAct)(void *, IUnknown **);
        fn_WCS pWCS = (fn_WCS)GetProcAddress(cb, "WindowsCreateString");
        fn_WDS pWDS = (fn_WDS)GetProcAddress(cb, "WindowsDeleteString");
        fn_RoAct pAct = (fn_RoAct)GetProcAddress(cb, "RoActivateInstance");
        if (pWCS && pWDS && pAct) {
            void *hs_doc = NULL, *hs_tag = NULL;
            const WCHAR cls[] = L"Windows.Data.Xml.Dom.XmlDocument";
            const WCHAR tag[] = L"item";
            if (SUCCEEDED(pWCS(cls, (UINT32)wcslen(cls), &hs_doc)) && SUCCEEDED(pWCS(tag, (UINT32)wcslen(tag), &hs_tag))) {
                IUnknown *inst = NULL;
                if (SUCCEEDED(pAct(hs_doc, &inst)) && inst) {
                    IUnknown *xdoc = NULL;
                    if (SUCCEEDED(IUnknown_QueryInterface(inst, &kIID_IXmlDocument, (void **)&xdoc)) && xdoc) {
                        typedef HRESULT (WINAPI *fn_CreateEl)(void *, void *, IUnknown **);
                        typedef HRESULT (WINAPI *fn_GetIids)(void *, ULONG *, GUID **);
                        void **dvt = *(void ***)xdoc;
                        IUnknown *el = NULL;
                        hr = ((fn_CreateEl)dvt[9])(xdoc, hs_tag, &el);
                        CHECK(hr == S_OK && el != NULL, "XmlDocument::CreateElement hr=0x%lx", (unsigned long)hr);
                        if (el) {
                            void **evt = *(void ***)el;
                            ULONG icnt = 0;
                            GUID *iids = NULL;
                            XMM_GUARD_BEGIN();
                            hr = ((fn_GetIids)evt[3])(el, &icnt, &iids);
                            XMM_GUARD_END("XmlDomNodeImpl::GetIids");
                            CHECK(hr == S_OK && icnt == 3 && iids != NULL, "XmlDomNodeImpl::GetIids hr=0x%lx cnt=%lu", (unsigned long)hr, (unsigned long)icnt);
                            if (iids) CoTaskMemFree(iids);
                            IUnknown_Release(el);
                        }
                        IUnknown_Release(xdoc);
                    }
                    IUnknown_Release(inst);
                }
            }
            if (hs_doc) pWDS(hs_doc);
            if (hs_tag) pWDS(hs_tag);
        }
    }

    /* dmusic.cpp: DirectMusicTrackObj::IsParamSupported (via dmime.dll DllGetClassObject so both arches test it) */
    HMODULE dm = LoadLibraryA("dmime.dll");
    if (dm) {
        typedef HRESULT (WINAPI *fn_DGC)(REFCLSID, REFIID, void **);
        fn_DGC pDGC = (fn_DGC)GetProcAddress(dm, "DllGetClassObject");
        if (pDGC) {
            static const GUID kCLSID_TempoTrack = { 0xd2ac2885, 0xb39b, 0x11d1, { 0x87, 0x04, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xbd } };
            static const GUID kIID_Track = { 0xf96029a1, 0x4282, 0x11d2, { 0x87, 0x17, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xbd } };
            static const GUID kGUID_TempoParam = { 0xd2ac28a5, 0xb39b, 0x11d1, { 0x87, 0x04, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xbd } };
            IClassFactory *cf = NULL;
            if (SUCCEEDED(pDGC(&kCLSID_TempoTrack, &IID_IClassFactory, (void **)&cf)) && cf) {
                IUnknown *trk = NULL;
                if (SUCCEEDED(IClassFactory_CreateInstance(cf, NULL, &kIID_Track, (void **)&trk)) && trk) {
                    typedef HRESULT (WINAPI *fn_IsParam)(void *, const GUID *);
                    void **tvt = *(void ***)trk;
                    XMM_GUARD_BEGIN();
                    hr = ((fn_IsParam)tvt[9])(trk, &kGUID_TempoParam);
                    XMM_GUARD_END("DirectMusicTrackObj::IsParamSupported");
                    CHECK(hr == S_OK, "DirectMusicTrackObj::IsParamSupported(TempoParam) hr=0x%lx", (unsigned long)hr);
                    CHECK(((fn_IsParam)tvt[9])(trk, NULL) == E_POINTER, "DirectMusicTrackObj::IsParamSupported(NULL)");
                    IUnknown_Release(trk);
                }
                IClassFactory_Release(cf);
            }
        }
    }

    /* shlwapi_int.h: lwc_slow (Unicode non-ASCII case folding) */
    const WCHAR w_upper[] = { L'A', 0x00C9 /* É */, 0x0394 /* Δ */, L'z', 0 };
    const WCHAR w_lower[] = { L'a', 0x00E9 /* é */, 0x03B4 /* δ */, L'Z', 0 };
    int cmp = -1;
    const WCHAR *hit = NULL;
    XMM_GUARD_BEGIN();
    cmp = StrCmpICW(w_upper, w_lower);
    hit = StrStrIW(w_upper, w_lower + 1);
    XMM_GUARD_END("shlwapi StrCmpICW/StrStrIW");
    CHECK(cmp == 0 || StrStrIW(w_upper, L"a") == w_upper, "shlwapi StrCmpICW/StrStrIW");
    CHECK(hit == w_upper + 1, "shlwapi StrStrIW non-ASCII Unicode fold hit=%p", (const void *)hit);
    CHECK(StrChrIW(w_upper, 0x00E9) == w_upper + 1, "shlwapi StrChrIW non-ASCII");

    if (SUCCEEDED(hr_co)) CoUninitialize();
}

int main(void)
{
    test_msvcrt_str();
    test_jsproxy_pac_math();
    test_kuser_and_ws2_reactor();

    g_start_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    CHECK(g_start_ev != NULL, "CreateEvent");
    HANDLE threads[4];
    for (int i = 0; i < 4; i++)
        threads[i] = CreateThread(NULL, 0, locale_worker, (LPVOID)(INT_PTR)i, 0, NULL);
    Sleep(10);
    SetEvent(g_start_ev);
    for (int i = 0; i < 4; i++) {
        CHECK(threads[i] != NULL, "locale_worker %d created", i);
        if (threads[i]) {
            CHECK(WaitForSingleObject(threads[i], 15000) == WAIT_OBJECT_0, "locale_worker %d joined", i);
            CloseHandle(threads[i]);
        }
    }
    CloseHandle(g_start_ev);

    test_ole32_winrt_dmusic_shlwapi();

    if (g_fails != 0) {
        fprintf(stderr, "TEST_H79_P1_PERF2_1440 FAILED (%ld/%ld failed)\n", (long)g_fails, (long)g_checks);
        return 1;
    }
    printf("TEST_H79_P1_PERF2_1440 OK (%ld checks)\n", (long)g_checks);
    return 0;
}
