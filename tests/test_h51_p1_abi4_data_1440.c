/*
 * Regression test for Hunt 51 P1/P2 fixes:
 *  - H51-ABI-04: Non-LAA i386 < 2 GiB backing for non-code TT_EXPORTS data exports
 *    across winscard, ntdll_nls_ext, richedit (riched20/msftedit), oleacc, avifil32,
 *    gdi32, crt_legacy (msvcrt/msvcrtd/crtdll), crt_locale, msvcrt_io, and
 *    msvcirt (msvcirt/msvcrt40/msvcrt20), unified with accessor functions.
 *  - H51-PRF-10: mshtml DomNode::DispExSub::GetDispID(fdexNameEnsure) O(1) lookup,
 *    delete/re-ensure DISPID reuse, and GetNextDispID skipping deleted entries.
 *  - H51-UNI-05: wimgapi compressed WIM decompression via streaming offset table
 *    (no artificial chunk_sz/nchunks caps).
 *  - ws2_32 LazyDeque::push_back via try_deque_push_ok(*p).
 */
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <dispex.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_failures = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_failures++; \
    } \
} while (0)

static void *check_data_sym(HMODULE hm, const char *dll, const char *sym)
{
    void *p = (void *)GetProcAddress(hm, sym);
    CHECK(p != NULL, "%s!%s returned NULL", dll, sym);
#ifndef __x86_64__
    if (p) {
        CHECK((uintptr_t)p < 0x80000000u, "%s!%s = %p >= 2 GiB on i386", dll, sym, p);
    }
#endif
    return p;
}

static void check_low_ptr(void *p, const char *label)
{
    CHECK(p != NULL, "%s returned NULL", label);
#ifndef __x86_64__
    if (p) {
        CHECK((uintptr_t)p < 0x80000000u, "%s = %p >= 2 GiB on i386", label, p);
    }
#endif
}

/* 1. H51-ABI-04: verify all 10 data-export modules on i386 (< 2 GiB) & x64 */
static void test_abi4_data_exports(void)
{
    /* winscard */
    HMODULE hsc = LoadLibraryA("winscard.dll");
    CHECK(hsc != NULL, "LoadLibrary(winscard.dll)");
    if (hsc) {
        struct { DWORD dwProtocol; DWORD cbPciLength; } *t0, *t1, *raw, *gt0, *gt1, *graw;
        t0   = check_data_sym(hsc, "winscard", "SCardPciT0");
        t1   = check_data_sym(hsc, "winscard", "SCardPciT1");
        raw  = check_data_sym(hsc, "winscard", "SCardPciRaw");
        gt0  = check_data_sym(hsc, "winscard", "g_rgSCardT0Pci");
        gt1  = check_data_sym(hsc, "winscard", "g_rgSCardT1Pci");
        graw = check_data_sym(hsc, "winscard", "g_rgSCardRawPci");
        if (t0 && gt0) { CHECK(t0 == gt0 && t0->dwProtocol == 1 && t0->cbPciLength == 8, "SCardPciT0 mismatch"); }
        if (t1 && gt1) { CHECK(t1 == gt1 && t1->dwProtocol == 2 && t1->cbPciLength == 8, "SCardPciT1 mismatch"); }
        if (raw && graw) { CHECK(raw == graw && raw->dwProtocol == 0x10000u && raw->cbPciLength == 8, "SCardPciRaw mismatch"); }
        FreeLibrary(hsc);
    }

    /* ntdll NLS globals */
    HMODULE hnt = GetModuleHandleA("ntdll.dll");
    CHECK(hnt != NULL, "GetModuleHandle(ntdll.dll)");
    if (hnt) {
        USHORT *acp = (USHORT *)check_data_sym(hnt, "ntdll", "NlsAnsiCodePage");
        BOOLEAN *mb = (BOOLEAN *)check_data_sym(hnt, "ntdll", "NlsMbCodePageTag");
        BOOLEAN *oem = (BOOLEAN *)check_data_sym(hnt, "ntdll", "NlsMbOemCodePageTag");
        int64_t *ftb = (int64_t *)check_data_sym(hnt, "ntdll", "RtlpFreezeTimeBias");
        if (acp) CHECK(*acp != 0, "NlsAnsiCodePage == 0");
        if (mb) CHECK(*mb == 0 || *mb == 1, "NlsMbCodePageTag invalid");
        if (oem) CHECK(*oem == 0 || *oem == 1, "NlsMbOemCodePageTag invalid");
        if (ftb) {
            int64_t orig = *ftb;
            *ftb = 0x12345678LL;
            CHECK(*ftb == 0x12345678LL, "RtlpFreezeTimeBias write/read");
            *ftb = orig;
        }
    }

    /* riched20 & msftedit IIDs */
    HMODULE hre = LoadLibraryA("riched20.dll");
    CHECK(hre != NULL, "LoadLibrary(riched20.dll)");
    HMODULE hme = LoadLibraryA("msftedit.dll");
    CHECK(hme != NULL, "LoadLibrary(msftedit.dll)");
    if (hre && hme) {
        static const char *const re_iids[] = {
            "IID_IRichEditOle", "IID_IRichEditOleCallback", "IID_ITextServices",
            "IID_ITextHost", "IID_ITextHost2"
        };
        static const char *const me_iids[] = {
            "IID_IRichEditOle", "IID_IRichEditOleCallback", "IID_ITextServices",
            "IID_ITextServices2", "IID_ITextDocument2", "IID_ITextHost", "IID_ITextHost2",
            "IID_IRicheditUiaOverrides", "IID_IRicheditUiaNotificationOverrides",
            "IID_IRicheditWindowlessAccessibility"
        };
        for (size_t i = 0; i < sizeof(re_iids) / sizeof(re_iids[0]); i++) {
            GUID *g1 = (GUID *)check_data_sym(hre, "riched20", re_iids[i]);
            GUID *g2 = (GUID *)check_data_sym(hme, "msftedit", re_iids[i]);
            if (g1 && g2) CHECK(memcmp(g1, g2, sizeof(GUID)) == 0, "riched20/msftedit %s mismatch", re_iids[i]);
        }
        for (size_t i = 0; i < sizeof(me_iids) / sizeof(me_iids[0]); i++)
            check_data_sym(hme, "msftedit", me_iids[i]);
        GUID *ts = (GUID *)GetProcAddress(hre, "IID_ITextServices");
        if (ts) CHECK(ts->Data1 == 0x8D33F740u, "IID_ITextServices Data1=0x%08lx", (unsigned long)ts->Data1);
    }
    if (hre) FreeLibrary(hre);
    if (hme) FreeLibrary(hme);

    /* oleacc IIDs */
    HMODULE hoa = LoadLibraryA("oleacc.dll");
    CHECK(hoa != NULL, "LoadLibrary(oleacc.dll)");
    if (hoa) {
        GUID *acc = (GUID *)check_data_sym(hoa, "oleacc", "IID_IAccessible");
        check_data_sym(hoa, "oleacc", "IID_IAccessibleHandler");
        check_data_sym(hoa, "oleacc", "LIBID_Accessibility");
        if (acc) CHECK(acc->Data1 == 0x618736e0u, "IID_IAccessible Data1=0x%08lx", (unsigned long)acc->Data1);
        FreeLibrary(hoa);
    }

    /* avifil32 GUIDs (CLSID_AVISimpleUnMarshal is non-EAT host-only) */
    HMODULE havi = LoadLibraryA("avifil32.dll");
    CHECK(havi != NULL, "LoadLibrary(avifil32.dll)");
    if (havi) {
        check_data_sym(havi, "avifil32", "IID_IAVIEditStream");
        GUID *gf = (GUID *)check_data_sym(havi, "avifil32", "IID_IAVIFile");
        check_data_sym(havi, "avifil32", "IID_IAVIStream");
        check_data_sym(havi, "avifil32", "IID_IGetFrame");
        if (gf) CHECK(gf->Data1 == 0x00020020u, "IID_IAVIFile Data1=0x%08lx", (unsigned long)gf->Data1);
        FreeLibrary(havi);
    }

    /* gdi32 data globals (pfnRealizePalette/pfnSelectPalette are non-EAT host-only) */
    HMODULE hgdi = LoadLibraryA("gdi32.dll");
    CHECK(hgdi != NULL, "LoadLibrary(gdi32.dll)");
    if (hgdi) {
        check_data_sym(hgdi, "gdi32", "fpClosePrinter");
        DWORD *cookie = (DWORD *)check_data_sym(hgdi, "gdi32", "gCookie");
        DWORD *maxh = (DWORD *)check_data_sym(hgdi, "gdi32", "gMaxGdiHandleCount");
        check_data_sym(hgdi, "gdi32", "gW32PID");
        check_data_sym(hgdi, "gdi32", "g_systemCallFilterId");
        check_data_sym(hgdi, "gdi32", "ghICM");
        check_data_sym(hgdi, "gdi32", "pGdiDevCaps");
        void **pShared = (void **)check_data_sym(hgdi, "gdi32", "pGdiSharedHandleTable");
        check_data_sym(hgdi, "gdi32", "pGdiSharedMemory");
        if (cookie) CHECK(*cookie == 0x54495441u, "gCookie=0x%08lx", (unsigned long)*cookie);
        if (maxh) CHECK(*maxh == 10000u, "gMaxGdiHandleCount=%lu", (unsigned long)*maxh);
        if (pShared) CHECK(*pShared != NULL, "pGdiSharedHandleTable deref NULL");
    }

    /* msvcrt, msvcrtd, crtdll, ucrtbase */
    HMODULE hmsv = LoadLibraryA("msvcrt.dll");
    HMODULE hdbg = LoadLibraryA("msvcrtd.dll");
    HMODULE hcrd = LoadLibraryA("crtdll.dll");
    HMODULE hucr = LoadLibraryA("ucrtbase.dll");
    CHECK(hmsv && hdbg && hcrd && hucr, "LoadLibrary CRT DLLs");
    if (hmsv && hdbg && hcrd && hucr) {
        typedef int *(__cdecl *p_int_fn)(void);
        typedef unsigned int *(__cdecl *p_uint_fn)(void);
        typedef LONG *(__cdecl *p_long_fn)(void);
        typedef int (__cdecl *get_int_fn)(int *);
        typedef int (__cdecl *set_int_fn)(int);
        typedef void *(__cdecl *iob_fn)(void);
        typedef void *(__cdecl *acrt_iob_fn)(unsigned);

        /* _fileinfo + __p__fileinfo + crtdll!_fileinfo_dll + __p__amblksiz */
        int *fi = (int *)check_data_sym(hmsv, "msvcrt", "_fileinfo");
        int *fi_dll = (int *)check_data_sym(hcrd, "crtdll", "_fileinfo_dll");
        p_int_fn p_fi = (p_int_fn)GetProcAddress(hmsv, "__p__fileinfo");
        get_int_fn get_fi = (get_int_fn)GetProcAddress(hmsv, "_get_fileinfo");
        set_int_fn set_fi = (set_int_fn)GetProcAddress(hmsv, "_set_fileinfo");
        p_uint_fn p_amblksiz = (p_uint_fn)GetProcAddress(hmsv, "__p__amblksiz");
        if (p_fi) {
            int *fi_acc = p_fi();
            check_low_ptr(fi_acc, "msvcrt!__p__fileinfo()");
            CHECK(fi == fi_acc && fi == fi_dll, "_fileinfo unify: data=%p acc=%p crtdll=%p", fi, fi_acc, fi_dll);
        }
        if (fi && get_fi && set_fi) {
            int got = -1;
            CHECK(set_fi(0x1357) == 0 && *fi == 0x1357 && get_fi(&got) == 0 && got == 0x1357, "_fileinfo mutation sync");
            set_fi(0);
        }
        if (p_amblksiz) {
            unsigned int *amb = p_amblksiz();
            check_low_ptr(amb, "msvcrt!__p__amblksiz()");
            if (amb) CHECK(*amb == 16u, "__p__amblksiz() = %u", *amb);
        }

        /* _crtAssertBusy / _crtBreakAlloc / _crtDbgFlag unity */
        int *ab = (int *)check_data_sym(hmsv, "msvcrt", "_crtAssertBusy");
        LONG *ba = (LONG *)check_data_sym(hmsv, "msvcrt", "_crtBreakAlloc");
        int *df = (int *)check_data_sym(hmsv, "msvcrt", "_crtDbgFlag");
        p_int_fn p_ab = (p_int_fn)GetProcAddress(hdbg, "__p__crtAssertBusy");
        p_long_fn p_ba = (p_long_fn)GetProcAddress(hdbg, "__p__crtBreakAlloc");
        p_int_fn p_df = (p_int_fn)GetProcAddress(hdbg, "__p__crtDbgFlag");
        if (p_ab) CHECK(ab == p_ab(), "_crtAssertBusy unity");
        if (p_ba) CHECK(ba == p_ba(), "_crtBreakAlloc unity");
        if (p_df) CHECK(df == p_df(), "_crtDbgFlag unity");

        /* All 28 crtdll *_dll data exports (must all be < 2 GiB on i386, no write clobbering) */
        static const char *const crtdll_syms[] = {
            "_HUGE_dll", "__argc_dll", "__argv_dll", "__mb_cur_max_dll",
            "_acmdln_dll", "_aexit_rtn_dll", "_basemajor_dll", "_baseminor_dll",
            "_baseversion_dll", "_commode_dll", "_cpumode_dll", "_daylight_dll",
            "_environ_dll", "_fileinfo_dll", "_fmode_dll", "_osmajor_dll",
            "_osminor_dll", "_osmode_dll", "_osver_dll", "_osversion_dll",
            "_pctype_dll", "_pgmptr_dll", "_pwctype_dll", "_sys_nerr_dll",
            "_timezone_dll", "_winmajor_dll", "_winminor_dll", "_winver_dll"
        };
        for (size_t i = 0; i < sizeof(crtdll_syms) / sizeof(crtdll_syms[0]); i++)
            check_data_sym(hcrd, "crtdll", crtdll_syms[i]);
        unsigned int *bmaj = (unsigned int *)GetProcAddress(hcrd, "_basemajor_dll");
        if (bmaj) {
            unsigned int orig = *bmaj;
            *bmaj = orig ^ 0x5Au;
            unsigned int *bmaj2 = (unsigned int *)GetProcAddress(hcrd, "_basemajor_dll");
            CHECK(bmaj2 == bmaj && *bmaj2 == (orig ^ 0x5Au), "_basemajor_dll write clobbered across GetProcAddress");
            *bmaj = orig;
        }

        /* crt_locale data exports & accessor unity */
        check_data_sym(hmsv, "msvcrt", "__lc_codepage");
        check_data_sym(hmsv, "msvcrt", "__lc_collate_cp");
        check_data_sym(hmsv, "msvcrt", "__lc_handle");
        check_data_sym(hmsv, "msvcrt", "__setlc_active");
        unsigned int *urlc = (unsigned int *)check_data_sym(hmsv, "msvcrt", "__unguarded_readlc_active");
        p_uint_fn p_urlc_m = (p_uint_fn)GetProcAddress(hmsv, "___unguarded_readlc_active_add_func");
        p_uint_fn p_urlc_u = (p_uint_fn)GetProcAddress(hucr, "___unguarded_readlc_active_add_func");
        if (p_urlc_m) CHECK(urlc == p_urlc_m(), "__unguarded_readlc_active unity");
        if (p_urlc_u) check_low_ptr(p_urlc_u(), "ucrtbase!___unguarded_readlc_active_add_func()");

        /* msvcrt_io data exports & accessor unity */
        void **pio = (void **)check_data_sym(hmsv, "msvcrt", "__pioinfo");
        void *badio = check_data_sym(hmsv, "msvcrt", "__badioinfo");
        void *iob_d = check_data_sym(hmsv, "msvcrt", "_iob");
        int *fmode_d = (int *)check_data_sym(hmsv, "msvcrt", "_fmode");
        int *commode_d = (int *)check_data_sym(hmsv, "msvcrt", "_commode");
        (void)badio;
        if (pio) CHECK(pio[0] != NULL, "__pioinfo[0] NULL");
        iob_fn f_iob = (iob_fn)GetProcAddress(hmsv, "__iob_func");
        iob_fn f_piob = (iob_fn)GetProcAddress(hmsv, "__p__iob");
        acrt_iob_fn f_acrt = (acrt_iob_fn)GetProcAddress(hmsv, "__acrt_iob_func");
        if (f_iob) CHECK(iob_d == f_iob(), "_iob == __iob_func()");
        if (f_piob) CHECK(iob_d == f_piob(), "_iob == __p__iob()");
        if (f_acrt) CHECK(iob_d == f_acrt(0), "_iob == __acrt_iob_func(0)");
        p_int_fn p_fm = (p_int_fn)GetProcAddress(hmsv, "__p__fmode");
        p_int_fn p_cm = (p_int_fn)GetProcAddress(hmsv, "__p__commode");
        p_int_fn p_ufm = (p_int_fn)GetProcAddress(hucr, "__p__fmode");
        if (p_fm) CHECK(fmode_d == p_fm(), "_fmode == __p__fmode()");
        if (p_cm) CHECK(commode_d == p_cm(), "_commode == __p__commode()");
        if (p_ufm) check_low_ptr(p_ufm(), "ucrtbase!__p__fmode()");
        CHECK(GetProcAddress(hcrd, "_fmode_dll") == (FARPROC)fmode_d, "crtdll!_fmode_dll == msvcrt!_fmode");
        CHECK(GetProcAddress(hcrd, "_commode_dll") == (FARPROC)commode_d, "crtdll!_commode_dll == msvcrt!_commode");
        set_int_fn set_fm = (set_int_fn)GetProcAddress(hmsv, "_set_fmode");
        get_int_fn get_fm = (get_int_fn)GetProcAddress(hmsv, "_get_fmode");
        if (fmode_d && set_fm && get_fm) {
            int orig_fm = *fmode_d, got_fm = 0;
            CHECK(set_fm(0x8000) == 0 && *fmode_d == 0x8000 && get_fm(&got_fm) == 0 && got_fm == 0x8000, "_fmode sync");
            set_fm(orig_fm ? orig_fm : 0x4000);
        }
    }

    /* msvcirt (+ msvcrt40, msvcrt20 on i386) */
    HMODULE hirt = LoadLibraryA("msvcirt.dll");
    CHECK(hirt != NULL, "LoadLibrary(msvcirt.dll)");
    if (hirt) {
        static const char *const irt_syms[] = {
            "??_7exception@@6B@", "??_7filebuf@@6B@", "??_7ios@@6B@", "??_7streambuf@@6B@",
            "??_7ostream_withassign@@6B@", "??_7istream_withassign@@6B@",
            "??_8ostream@@7B@", "??_8istream@@7B@", "??_8iostream@@7Bistream@@@",
            "?adjustfield@ios@@2JB", "?basefield@ios@@2JB", "?floatfield@ios@@2JB",
            "?binary@filebuf@@2HB", "?text@filebuf@@2HB", "?openprot@filebuf@@2HB",
            "?sh_none@filebuf@@2HB", "?sh_read@filebuf@@2HB", "?sh_write@filebuf@@2HB",
            "?cin@@3Vistream_withassign@@A", "?cout@@3Vostream_withassign@@A",
            "?cerr@@3Vostream_withassign@@A", "?clog@@3Vostream_withassign@@A",
            "?fLockcInit@ios@@0HA", "?sunk_with_stdio@ios@@0HA",
            "?x_curindex@ios@@0HA", "?x_lockc@ios@@0U_CRT_CRITICAL_SECTION@@A",
            "?x_maxbit@ios@@0JA",
#ifdef __x86_64__
            "?x_statebuf@ios@@0PAJA"
#else
            "?x_statebuf@ios@@0PAJA"
#endif
        };
        for (size_t i = 0; i < sizeof(irt_syms) / sizeof(irt_syms[0]); i++)
            check_data_sym(hirt, "msvcirt", irt_syms[i]);
        /* Verify ios::xalloc() mutates the exact same ?x_curindex@ios@@0HA cell */
        int *p_cur = (int *)GetProcAddress(hirt, "?x_curindex@ios@@0HA");
        typedef int (__cdecl *xalloc_fn)(void);
        xalloc_fn fn_xalloc = (xalloc_fn)GetProcAddress(hirt, "?xalloc@ios@@SAHXZ");
        if (p_cur && fn_xalloc) {
            int before = *p_cur;
            int got = fn_xalloc();
            CHECK(got == before + 1 && *p_cur == got, "msvcirt xalloc/x_curindex unity: before=%d got=%d cell=%d", before, got, *p_cur);
        }
        FreeLibrary(hirt);
    }
#ifndef __x86_64__
    HMODULE h40 = LoadLibraryA("msvcrt40.dll");
    HMODULE h20 = LoadLibraryA("msvcrt20.dll");
    if (h40) {
        check_data_sym(h40, "msvcrt40", "??_7ios@@6B@");
        check_data_sym(h40, "msvcrt40", "??_8ostream@@7B@");
        check_data_sym(h40, "msvcrt40", "?cout@@3Vostream_withassign@@A");
        check_data_sym(h40, "msvcrt40", "?x_statebuf@ios@@0PAJA");
        check_data_sym(h40, "msvcrt40", "?x_lockc@ios@@0U_CRT_CRITICAL_SECTION@@A");
        FreeLibrary(h40);
    }
    if (h20) {
        check_data_sym(h20, "msvcrt20", "??_7ios@@6B@");
        check_data_sym(h20, "msvcrt20", "??_8ostream@@7B@");
        check_data_sym(h20, "msvcrt20", "?cout@@3Vostream_withassign@@A");
        check_data_sym(h20, "msvcrt20", "?x_statebuf@ios@@0QAJA");
        FreeLibrary(h20);
    }
#endif
}

/* 2. H51-PRF-10: MSHTML DomNode::DispExSub::GetDispID(fdexNameEnsure) O(1) lookup */
static void test_mshtml_expando_o1(void)
{
    static const CLSID clsid_HTMLDocument = { 0x25336920, 0x03F9, 0x11CF, { 0x8F, 0xD0, 0x00, 0xAA, 0x00, 0x68, 0x6F, 0x13 } };
    static const IID iid_IDispatchEx_l = { 0xA6EF9860, 0xC720, 0x11D0, { 0x93, 0x37, 0x00, 0xA0, 0xC9, 0x0D, 0xCA, 0xA9 } };
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr) || hr == S_FALSE || hr == RPC_E_CHANGED_MODE, "CoInitializeEx hr=0x%08lx", (unsigned long)hr);

    IDispatch *doc = NULL;
    hr = CoCreateInstance(&clsid_HTMLDocument, NULL, CLSCTX_INPROC_SERVER, &IID_IDispatch, (void **)&doc);
    CHECK(SUCCEEDED(hr) && doc != NULL, "CoCreateInstance(HTMLDocument) hr=0x%08lx", (unsigned long)hr);
    if (!doc) return;

    /* Create a <div> element via doc.createElement("div") */
    LPOLESTR ce_nm = L"createElement";
    DISPID ce_id = -1;
    hr = doc->lpVtbl->GetIDsOfNames(doc, &IID_NULL, &ce_nm, 1, LOCALE_USER_DEFAULT, &ce_id);
    CHECK(SUCCEEDED(hr), "GetIDsOfNames(createElement) hr=0x%08lx", (unsigned long)hr);
    VARIANT arg, res;
    VariantInit(&arg);
    VariantInit(&res);
    arg.vt = VT_BSTR;
    arg.bstrVal = SysAllocString(L"div");
    DISPPARAMS dp = { &arg, NULL, 1, 0 };
    hr = doc->lpVtbl->Invoke(doc, ce_id, &IID_NULL, LOCALE_USER_DEFAULT, DISPATCH_METHOD, &dp, &res, NULL, NULL);
    SysFreeString(arg.bstrVal);
    CHECK(SUCCEEDED(hr) && res.vt == VT_DISPATCH && res.pdispVal != NULL, "createElement(div) hr=0x%08lx vt=%u", (unsigned long)hr, res.vt);
    if (res.vt == VT_DISPATCH && res.pdispVal) {
        IDispatchEx *dex = NULL;
        hr = res.pdispVal->lpVtbl->QueryInterface(res.pdispVal, &iid_IDispatchEx_l, (void **)&dex);
        CHECK(SUCCEEDED(hr) && dex != NULL, "QI(IDispatchEx) hr=0x%08lx", (unsigned long)hr);
        if (dex) {
            enum { N = 400 };
            DISPID ids[N];
            for (int i = 0; i < N; i++) {
                WCHAR wname[32];
                swprintf(wname, 32, L"expandoProp_%d", i);
                BSTR b = SysAllocString(wname);
                ids[i] = -1;
                hr = dex->lpVtbl->GetDispID(dex, b, fdexNameEnsure, &ids[i]);
                CHECK(SUCCEEDED(hr) && ids[i] != -1, "GetDispID(%d) hr=0x%08lx", i, (unsigned long)hr);
                SysFreeString(b);
            }
            /* Re-query every expando and confirm identical DISPIDs */
            for (int i = 0; i < N; i++) {
                WCHAR wname[32];
                swprintf(wname, 32, L"expandoProp_%d", i);
                BSTR b = SysAllocString(wname);
                DISPID id2 = -1;
                hr = dex->lpVtbl->GetDispID(dex, b, fdexNameEnsure, &id2);
                CHECK(SUCCEEDED(hr) && id2 == ids[i], "re-GetDispID(%d) mismatch %ld vs %ld", i, (long)id2, (long)ids[i]);
                SysFreeString(b);
            }
            /* Put value on expandoProp_42, read back, delete, verify gone, re-ensure reuses DISPID */
            DISPID put_named = DISPID_PROPERTYPUT;
            VARIANT pv, gv;
            VariantInit(&pv); VariantInit(&gv);
            pv.vt = VT_I4; pv.lVal = 4242;
            DISPPARAMS pdp = { &pv, &put_named, 1, 1 };
            hr = dex->lpVtbl->InvokeEx(dex, ids[42], LOCALE_USER_DEFAULT, DISPATCH_PROPERTYPUT, &pdp, NULL, NULL, NULL);
            CHECK(SUCCEEDED(hr), "InvokeEx PUT expando 42 hr=0x%08lx", (unsigned long)hr);
            DISPPARAMS gdp = { NULL, NULL, 0, 0 };
            hr = dex->lpVtbl->InvokeEx(dex, ids[42], LOCALE_USER_DEFAULT, DISPATCH_PROPERTYGET, &gdp, &gv, NULL, NULL);
            CHECK(SUCCEEDED(hr) && gv.vt == VT_I4 && gv.lVal == 4242, "InvokeEx GET expando 42 vt=%u val=%ld", gv.vt, (long)gv.lVal);
            VariantClear(&gv);

            BSTR b42 = SysAllocString(L"expandoProp_42");
            hr = dex->lpVtbl->DeleteMemberByName(dex, b42, fdexNameCaseSensitive);
            CHECK(SUCCEEDED(hr), "DeleteMemberByName(42) hr=0x%08lx", (unsigned long)hr);
            DISPID after_del = -1;
            hr = dex->lpVtbl->GetDispID(dex, b42, 0, &after_del);
            CHECK(FAILED(hr), "GetDispID after delete should fail, hr=0x%08lx", (unsigned long)hr);
            /* GetNextDispID must skip deleted ids[42] */
            DISPID nxt = -1;
            hr = dex->lpVtbl->GetNextDispID(dex, 0, ids[41], &nxt);
            CHECK(hr == S_OK && nxt == ids[43], "GetNextDispID skipped 42: got %ld want %ld", (long)nxt, (long)ids[43]);
            /* Re-ensuring reuses the exact same DISPID */
            DISPID re_id = -1;
            hr = dex->lpVtbl->GetDispID(dex, b42, fdexNameEnsure, &re_id);
            CHECK(SUCCEEDED(hr) && re_id == ids[42], "re-ensure 42 reused DISPID: got %ld want %ld", (long)re_id, (long)ids[42]);
            SysFreeString(b42);
            dex->lpVtbl->Release(dex);
        }
        res.pdispVal->lpVtbl->Release(res.pdispVal);
    }
    doc->lpVtbl->Release(doc);
    CoUninitialize();
}

/* 3. H51-UNI-05: wimgapi compressed WIM capture + apply roundtrip (exercises streaming offset table) */
static void test_wim_streaming_decompress(void)
{
    HMODULE hw = LoadLibraryA("wimgapi.dll");
    CHECK(hw != NULL, "LoadLibrary(wimgapi.dll)");
    if (!hw) return;

    typedef HANDLE (WINAPI *pWIMCreateFile)(LPCWSTR, DWORD, DWORD, DWORD, DWORD, LPDWORD);
    typedef BOOL   (WINAPI *pWIMSetTemporaryPath)(HANDLE, LPCWSTR);
    typedef HANDLE (WINAPI *pWIMCaptureImage)(HANDLE, LPCWSTR, DWORD);
    typedef HANDLE (WINAPI *pWIMLoadImage)(HANDLE, DWORD);
    typedef BOOL   (WINAPI *pWIMApplyImage)(HANDLE, LPCWSTR, DWORD);
    typedef BOOL   (WINAPI *pWIMCloseHandle)(HANDLE);

    pWIMCreateFile fnCreate = (pWIMCreateFile)GetProcAddress(hw, "WIMCreateFile");
    pWIMSetTemporaryPath fnTmp = (pWIMSetTemporaryPath)GetProcAddress(hw, "WIMSetTemporaryPath");
    pWIMCaptureImage fnCap = (pWIMCaptureImage)GetProcAddress(hw, "WIMCaptureImage");
    pWIMLoadImage fnLoad = (pWIMLoadImage)GetProcAddress(hw, "WIMLoadImage");
    pWIMApplyImage fnApply = (pWIMApplyImage)GetProcAddress(hw, "WIMApplyImage");
    pWIMCloseHandle fnClose = (pWIMCloseHandle)GetProcAddress(hw, "WIMCloseHandle");
    CHECK(fnCreate && fnTmp && fnCap && fnLoad && fnApply && fnClose, "wimgapi procs");
    if (!fnCreate || !fnCap || !fnLoad || !fnApply || !fnClose) { FreeLibrary(hw); return; }

    WCHAR tmp[MAX_PATH], src_dir[MAX_PATH], dst_dir[MAX_PATH], wim_path[MAX_PATH], src_file[MAX_PATH], dst_file[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    DWORD pid = GetCurrentProcessId();
    swprintf(src_dir, MAX_PATH, L"%ls\\wim_h51_src_%lu", tmp, (unsigned long)pid);
    swprintf(dst_dir, MAX_PATH, L"%ls\\wim_h51_dst_%lu", tmp, (unsigned long)pid);
    swprintf(wim_path, MAX_PATH, L"%ls\\wim_h51_%lu.wim", tmp, (unsigned long)pid);
    swprintf(src_file, MAX_PATH, L"%ls\\payload.bin", src_dir);
    swprintf(dst_file, MAX_PATH, L"%ls\\payload.bin", dst_dir);
    CreateDirectoryW(src_dir, NULL);
    CreateDirectoryW(dst_dir, NULL);

    /* Multi-chunk (> 3x 32 KiB) compressible file so WIM writes chunk offset table + XPRESS chunks */
    enum { PAYLOAD_SZ = 110000 };
    unsigned char *buf = (unsigned char *)HeapAlloc(GetProcessHeap(), 0, PAYLOAD_SZ);
    CHECK(buf != NULL, "HeapAlloc payload");
    if (buf) {
        for (int i = 0; i < PAYLOAD_SZ; i++) buf[i] = (unsigned char)((i / 17) ^ (i & 7));
        HANDLE hf = CreateFileW(src_file, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        DWORD wr = 0;
        if (hf != INVALID_HANDLE_VALUE) {
            WriteFile(hf, buf, PAYLOAD_SZ, &wr, NULL);
            CloseHandle(hf);
        }
        CHECK(wr == PAYLOAD_SZ, "write payload.bin wr=%lu", (unsigned long)wr);

        /* WIM_GENERIC_WRITE=0x40000000, WIM_CREATE_ALWAYS=2, WIM_COMPRESS_XPRESS=1 */
        DWORD cr = 0;
        HANDLE hwim = fnCreate(wim_path, 0xC0000000u, 2, 0, 1, &cr);
        CHECK(hwim != NULL, "WIMCreateFile(create) gle=%lu", (unsigned long)GetLastError());
        if (hwim) {
            fnTmp(hwim, tmp);
            HANDLE himg = fnCap(hwim, src_dir, 0);
            CHECK(himg != NULL, "WIMCaptureImage gle=%lu", (unsigned long)GetLastError());
            if (himg) fnClose(himg);
            fnClose(hwim);
        }

        /* Reopen read-only and apply (WIM_GENERIC_READ=0x80000000, WIM_OPEN_EXISTING=3) */
        HANDLE hwim2 = fnCreate(wim_path, 0x80000000u, 3, 0, 0, &cr);
        CHECK(hwim2 != NULL, "WIMCreateFile(open) gle=%lu", (unsigned long)GetLastError());
        if (hwim2) {
            fnTmp(hwim2, tmp);
            HANDLE himg2 = fnLoad(hwim2, 1);
            CHECK(himg2 != NULL, "WIMLoadImage gle=%lu", (unsigned long)GetLastError());
            if (himg2) {
                CHECK(fnApply(himg2, dst_dir, 0), "WIMApplyImage gle=%lu", (unsigned long)GetLastError());
                fnClose(himg2);
            }
            fnClose(hwim2);
        }

        unsigned char *got = (unsigned char *)HeapAlloc(GetProcessHeap(), 0, PAYLOAD_SZ);
        HANDLE hd = CreateFileW(dst_file, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        DWORD rd = 0;
        if (hd != INVALID_HANDLE_VALUE && got) {
            ReadFile(hd, got, PAYLOAD_SZ, &rd, NULL);
            CloseHandle(hd);
        }
        CHECK(rd == PAYLOAD_SZ && got && memcmp(buf, got, PAYLOAD_SZ) == 0, "WIM roundtrip payload match rd=%lu", (unsigned long)rd);
        if (got) HeapFree(GetProcessHeap(), 0, got);
        HeapFree(GetProcessHeap(), 0, buf);
    }

    DeleteFileW(src_file);
    DeleteFileW(dst_file);
    DeleteFileW(wim_path);
    RemoveDirectoryW(src_dir);
    RemoveDirectoryW(dst_dir);
    FreeLibrary(hw);
}

/* 4. ws2_32 LazyDeque::push_back (multiple queued overlapped recvs) */
static void test_ws2_lazy_deque(void)
{
    WSADATA wd;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wd) == 0, "WSAStartup");
    SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    SOCKET cs = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(ls != INVALID_SOCKET && cs != INVALID_SOCKET, "sockets");
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    CHECK(bind(ls, (struct sockaddr *)&sa, sizeof(sa)) == 0, "bind");
    int slen = sizeof(sa);
    CHECK(getsockname(ls, (struct sockaddr *)&sa, &slen) == 0, "getsockname");
    CHECK(listen(ls, 2) == 0, "listen");
    CHECK(connect(cs, (struct sockaddr *)&sa, sizeof(sa)) == 0, "connect");
    SOCKET as = accept(ls, NULL, NULL);
    CHECK(as != INVALID_SOCKET, "accept");

    enum { NOPS = 8 };
    WSAOVERLAPPED ovs[NOPS];
    char rbufs[NOPS][16];
    WSABUF wbs[NOPS];
    DWORD flags[NOPS];
    memset(ovs, 0, sizeof(ovs));
    for (int i = 0; i < NOPS; i++) {
        ovs[i].hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
        wbs[i].buf = rbufs[i];
        wbs[i].len = 4;
        flags[i] = 0;
        DWORD recvd = 0;
        int rc = WSARecv(as, &wbs[i], 1, &recvd, &flags[i], &ovs[i], NULL);
        CHECK(rc == SOCKET_ERROR && WSAGetLastError() == WSA_IO_PENDING, "WSARecv[%d] rc=%d err=%d", i, rc, WSAGetLastError());
    }
    char msg[NOPS * 4];
    for (int i = 0; i < NOPS * 4; i++) msg[i] = (char)('A' + (i % 26));
    CHECK(send(cs, msg, sizeof(msg), 0) == (int)sizeof(msg), "send");
    for (int i = 0; i < NOPS; i++) {
        DWORD br = 0, fl = 0;
        CHECK(WSAGetOverlappedResult(as, &ovs[i], &br, TRUE, &fl) && br == 4, "ov[%d] br=%lu", i, (unsigned long)br);
        CloseHandle(ovs[i].hEvent);
    }
    closesocket(as);
    closesocket(cs);
    closesocket(ls);
    WSACleanup();
}

int main(void)
{
    test_abi4_data_exports();
    test_mshtml_expando_o1();
    test_wim_streaming_decompress();
    test_ws2_lazy_deque();
    if (g_failures == 0) {
        printf("TEST_H51_P1_ABI4_DATA_1440 OK\n");
        return 0;
    }
    printf("TEST_H51_P1_ABI4_DATA_1440 FAILED (%d failures)\n", g_failures);
    return 1;
}
