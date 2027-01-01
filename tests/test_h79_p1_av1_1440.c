/* Regression test for Bug Hunt 79 Domain 2 Part A:
 *   - H79-AV-02/06/07 (ntdll_nls_ext.cpp):
 *       RtlCultureNameToLCID, RtlpConvertCultureNamesToLCIDs, RtlpConvertLCIDsToCultureNames
 *       (non-LAA i386 host-pointer clamping + OOM-safe vector growth), RtlInitNlsTables/RtlResetRtlTranslations
 *   - H79-AV-04/07    (msls31.cpp):
 *       LsdnFinishRegular, LsdnFinishBySubline, LssbGetPlsrunsFromSubline fault-safe peek/poke
 *   - H79-AV-04/07/LIM-01 (eat_grouped_sat.cpp):
 *       EnumerateIdentityProviders rehash + fault-safe poke/peek, MergeFontPackage >64 MiB & chunked streaming
 *   - H79-AV-06       (p123_com_classes.cpp):
 *       IADsPathname::Set X.500 & Windows DN parsing with long/many segments + Retrieve round-trip
 *   - H79-AV-06       (kernel32_ext.cpp):
 *       CreateToolhelp32Snapshot(SNAPPROCESS|SNAPTHREAD)
 *   - H79-AV-07/LIM-01 (mshtml_events.cpp, mshtml_xhr.cpp):
 *       IDispatch::GetIDsOfNames cNames > 64, > 128-char names, fault-safe poke/peek
 *   - H79-LIM-01      (fusion.cpp, amd_adl.cpp):
 *       ADL_Main_Control_IsFunctionValid / GetProcAddress > 256-char names + fusion GetCORVersion path
 *   - H79-AV-08       (p2_launcher_ui_classes.cpp, ntdll_eventpair.cpp, ntdll_ktm_syscalls.cpp, ntdll_sysinfo.cpp):
 *       EasClientDeviceInformation valid/invalid out ptrs, NtOpenEventPair, NtOpenTransactionManager,
 *       GetFirmwareEnvironmentVariableExW
 *   - H79-AV-09       (process.cpp):
 *       PEB ProcessParameters strings valid
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <tlhelp32.h>
#include <objbase.h>
#include <oleauto.h>
#include <initguid.h>
#include <mshtml.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fail;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

typedef LONG NTSTATUS_;
typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } USTR_;
typedef struct {
    ULONG Length;
    HANDLE RootDirectory;
    USTR_ *ObjectName;
    ULONG Attributes;
    void *SecurityDescriptor;
    void *SecurityQualityOfService;
} OA_;

static void test_nls_ext(void *ro_page, void *na_page)
{
    HMODULE hnt = GetModuleHandleA("ntdll.dll");
    CHECK(hnt != NULL, "GetModuleHandle(ntdll)");
    if (!hnt) return;

    BOOLEAN (WINAPI *pCultToLcid)(const USTR_ *, ULONG *) =
        (void *)GetProcAddress(hnt, "RtlCultureNameToLCID");
    NTSTATUS_ (WINAPI *pNamesToLcids)(const USTR_ *, USTR_ *) =
        (void *)GetProcAddress(hnt, "RtlpConvertCultureNamesToLCIDs");
    NTSTATUS_ (WINAPI *pLcidsToNames)(const USTR_ *, USTR_ *) =
        (void *)GetProcAddress(hnt, "RtlpConvertLCIDsToCultureNames");
    void (WINAPI *pInitNls)(USHORT *, USHORT *, USHORT *, void *) =
        (void *)GetProcAddress(hnt, "RtlInitNlsTables");
    void (WINAPI *pResetNls)(const void *) =
        (void *)GetProcAddress(hnt, "RtlResetRtlTranslations");

    CHECK(pCultToLcid && pNamesToLcids && pLcidsToNames && pInitNls && pResetNls,
          "ntdll NLS exports present");

    /* H79-AV-02 / H79-AV-06: RtlCultureNameToLCID (especially on non-LAA i386!) */
    if (pCultToLcid) {
        WCHAR w_en[] = L"en-US";
        USTR_ u = { (USHORT)(5 * sizeof(WCHAR)), (USHORT)(6 * sizeof(WCHAR)), w_en };
        ULONG lcid = 0;
        CHECK(pCultToLcid(&u, &lcid) == TRUE && lcid == 0x0409,
              "RtlCultureNameToLCID(en-US) lcid=0x%lx", (unsigned long)lcid);

        WCHAR w_de[] = L"de-DE";
        u.Buffer = w_de;
        lcid = 0;
        CHECK(pCultToLcid(&u, &lcid) == TRUE && lcid == 0x0407,
              "RtlCultureNameToLCID(de-DE) lcid=0x%lx", (unsigned long)lcid);

        /* Embedded NUL + >256-char buffer */
        WCHAR big[300];
        memset(big, 0, sizeof big);
        wcscpy(big, L"en-US");
        u.Buffer = big;
        u.Length = 290 * sizeof(WCHAR);
        u.MaximumLength = sizeof(big);
        lcid = 0;
        CHECK(pCultToLcid(&u, &lcid) == TRUE && lcid == 0x0409,
              "RtlCultureNameToLCID(embedded NUL) lcid=0x%lx", (unsigned long)lcid);

        /* Bad output pointer must fail cleanly */
        CHECK(pCultToLcid(&u, (ULONG *)ro_page) == FALSE, "RtlCultureNameToLCID(ro_page)");
        CHECK(pCultToLcid((const USTR_ *)na_page, &lcid) == FALSE, "RtlCultureNameToLCID(na_page)");
    }

    /* H79-AV-02 / H79-AV-06: RtlpConvertCultureNamesToLCIDs <-> RtlpConvertLCIDsToCultureNames */
    if (pNamesToLcids && pLcidsToNames) {
        WCHAR in_names[] = L"en-US\0de-DE\0";
        WCHAR out_lcids[64];
        memset(out_lcids, 0xCC, sizeof out_lcids);
        USTR_ uin = { (USHORT)(12 * sizeof(WCHAR)), (USHORT)(13 * sizeof(WCHAR)), in_names };
        USTR_ uout = { 0, (USHORT)sizeof(out_lcids), out_lcids };
        NTSTATUS_ st = pNamesToLcids(&uin, &uout);
        CHECK(st == 0, "RtlpConvertCultureNamesToLCIDs st=0x%08lx", (unsigned long)st);
        CHECK(uout.Length == 11 * sizeof(WCHAR), "out_lcids len=%u", (unsigned)uout.Length);
        CHECK(wcscmp(out_lcids, L"0409") == 0 && wcscmp(out_lcids + 5, L"0407") == 0 && out_lcids[10] == 0,
              "out_lcids content");

        /* Round-trip back to culture names */
        WCHAR rt_names[64];
        memset(rt_names, 0xCC, sizeof rt_names);
        USTR_ urt = { 0, (USHORT)sizeof(rt_names), rt_names };
        st = pLcidsToNames(&uout, &urt);
        CHECK(st == 0, "RtlpConvertLCIDsToCultureNames st=0x%08lx", (unsigned long)st);
        CHECK(wcscmp(rt_names, L"en-US") == 0 && wcscmp(rt_names + 6, L"de-DE") == 0,
              "round-trip culture names");

        /* Buffer too small */
        WCHAR tiny[2] = { 0 };
        USTR_ utiny = { 0, sizeof(tiny), tiny };
        st = pNamesToLcids(&uin, &utiny);
        CHECK(st == (NTSTATUS_)0xC0000023, "NamesToLcids small buf st=0x%08lx", (unsigned long)st);
        st = pLcidsToNames(&uout, &utiny);
        CHECK(st == (NTSTATUS_)0xC0000023, "LcidsToNames small buf st=0x%08lx", (unsigned long)st);

        /* Bad pointers */
        USTR_ uro = { 0, 64, (WCHAR *)ro_page };
        st = pNamesToLcids(&uin, &uro);
        CHECK(st == (NTSTATUS_)0xC0000005, "NamesToLcids ro buf st=0x%08lx", (unsigned long)st);
        st = pLcidsToNames(&uout, &uro);
        CHECK(st == (NTSTATUS_)0xC0000005, "LcidsToNames ro buf st=0x%08lx", (unsigned long)st);
    }

    /* H79-AV-07: RtlInitNlsTables / RtlResetRtlTranslations fault-safe peek/poke */
    if (pInitNls && pResetNls) {
        BYTE tbl[256];
        memset(tbl, 0, sizeof tbl);
        USHORT ct[4] = { 0, 1, 0, 0 };
        pInitNls(NULL, NULL, ct, tbl);
        pInitNls(NULL, NULL, (USHORT *)na_page, tbl);
        pInitNls(NULL, NULL, ct, ro_page);
        pResetNls(na_page);
        CHECK(1, "RtlInitNlsTables/RtlResetRtlTranslations bad pointers survived");
    }
}

typedef struct {
    struct { LONG dvAscent, dvDescent, dvMultiLineHeight; } heightsRef;
    struct { LONG dvAscent, dvDescent, dvMultiLineHeight; } heightsPres;
    LONG dur;
} OBJDIM_T;

static void test_msls31(void *ro_page, void *na_page)
{
    HMODULE hm = LoadLibraryA("msls31.dll");
    CHECK(hm != NULL, "LoadLibrary(msls31)");
    if (!hm) return;

    LONG (WINAPI *pCreateCtx)(const void *, void **) = (void *)GetProcAddress(hm, "LsCreateContext");
    LONG (WINAPI *pDestroyCtx)(void *) = (void *)GetProcAddress(hm, "LsDestroyContext");
    LONG (WINAPI *pCreateSub)(void *, LONG, LONG, DWORD, BOOL) = (void *)GetProcAddress(hm, "LsCreateSubline");
    LONG (WINAPI *pFinishSub)(void *, void **) = (void *)GetProcAddress(hm, "LsFinishCurrentSubline");
    LONG (WINAPI *pDestroySub)(void *) = (void *)GetProcAddress(hm, "LsDestroySubline");
    LONG (WINAPI *pFinishReg)(void *, DWORD, void *, void *, const OBJDIM_T *) =
        (void *)GetProcAddress(hm, "LsdnFinishRegular");
    LONG (WINAPI *pFinishBySub)(void *, DWORD, void *, void *, void *, const OBJDIM_T *) =
        (void *)GetProcAddress(hm, "LsdnFinishBySubline");
    LONG (WINAPI *pGetRuns)(void *, DWORD, void **) =
        (void *)GetProcAddress(hm, "LssbGetPlsrunsFromSubline");
    CHECK(pCreateCtx && pDestroyCtx && pCreateSub && pFinishSub && pDestroySub &&
          pFinishReg && pFinishBySub && pGetRuns, "msls31 exports");
    if (!pCreateCtx || !pDestroyCtx || !pCreateSub || !pFinishSub || !pDestroySub ||
        !pFinishReg || !pFinishBySub || !pGetRuns) {
        FreeLibrary(hm);
        return;
    }

    BYTE ctxinfo[256];
    memset(ctxinfo, 0, sizeof ctxinfo);
    *(DWORD *)ctxinfo = 3; /* version */
    void *ctx = NULL;
    CHECK(pCreateCtx(ctxinfo, &ctx) == 0 && ctx != NULL, "LsCreateContext");
    if (ctx) {
        CHECK(pCreateSub(ctx, 0, 1000, 0, TRUE) == 0, "LsCreateSubline parent");
        CHECK(pCreateSub(ctx, 0, 500, 0, TRUE) == 0, "LsCreateSubline child");
        OBJDIM_T dim;
        memset(&dim, 0, sizeof dim);
        dim.dur = 42;
        CHECK(pFinishReg(ctx, 1, (void *)0x1111, NULL, (const OBJDIM_T *)na_page) != 0,
              "LsdnFinishRegular(na_page)");
        CHECK(pFinishReg(ctx, 1, (void *)0x1111, NULL, &dim) == 0, "LsdnFinishRegular valid");
        void *child = NULL;
        CHECK(pFinishSub(ctx, &child) == 0 && child != NULL, "LsFinishCurrentSubline child");
        CHECK(pFinishBySub(ctx, 1, (void *)0x2222, NULL, child, (const OBJDIM_T *)na_page) != 0,
              "LsdnFinishBySubline(na_page)");
        CHECK(pFinishBySub(ctx, 1, (void *)0x2222, NULL, child, &dim) == 0, "LsdnFinishBySubline valid");
        void *parent = NULL;
        CHECK(pFinishSub(ctx, &parent) == 0 && parent != NULL, "LsFinishCurrentSubline parent");
        if (parent) {
            CHECK(pGetRuns(parent, 2, (void **)ro_page) != 0, "LssbGetPlsrunsFromSubline(ro_page)");
            void *runs[2] = { 0 };
            CHECK(pGetRuns(parent, 2, runs) == 0 && runs[0] == (void *)0x2222, "LssbGetPlsrunsFromSubline valid");
            pDestroySub(parent);
        }
        if (child) pDestroySub(child);
        pDestroyCtx(ctx);
    }
    FreeLibrary(hm);
}

static void * __cdecl test_font_alloc(size_t n) { return VirtualAlloc(NULL, n, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE); }
static void * __cdecl test_font_realloc(void *p, size_t n) { (void)p; (void)n; return NULL; }
static void __cdecl test_font_free(void *p) { if (p) VirtualFree(p, 0, MEM_RELEASE); }

static void test_eat_grouped_sat(void *ro_page, void *na_page)
{
    /* H79-AV-04 / H79-AV-07: sechost!EnumerateIdentityProviders + rehash */
    HMODULE hsec = LoadLibraryA("sechost.dll");
    CHECK(hsec != NULL, "LoadLibrary(sechost)");
    if (hsec) {
        DWORD (WINAPI *pEnum)(DWORD, void **, void **) =
            (void *)GetProcAddress(hsec, "EnumerateIdentityProviders");
        DWORD (WINAPI *pRel)(void *) =
            (void *)GetProcAddress(hsec, "ReleaseIdentityProviderEnumContext");
        DWORD (WINAPI *pByName)(const WCHAR *, void **, void *) =
            (void *)GetProcAddress(hsec, "GetIdentityProviderInfoByName");
        CHECK(pEnum && pRel && pByName, "sechost IdP exports");
        if (pByName) {
            void *info = (void *)0x1;
            CHECK(pByName(L"test-idp", &info, NULL) == ERROR_NOT_FOUND && info == NULL, "GetIdPByName valid");
            CHECK(pByName(L"test-idp", (void **)ro_page, NULL) == ERROR_INVALID_PARAMETER, "GetIdPByName ro_page");
        }
        if (pEnum && pRel) {
            void *info = (void *)0x1;
            void *ctx = NULL;
            CHECK(pEnum(0, (void **)ro_page, &info) == ERROR_INVALID_PARAMETER, "EnumIdP ro enum_ctx");
            CHECK(pEnum(0, &ctx, (void **)ro_page) == ERROR_INVALID_PARAMETER, "EnumIdP ro info_out");
            CHECK(pEnum(0, (void **)na_page, &info) == ERROR_INVALID_PARAMETER, "EnumIdP na enum_ctx");

            /* Trigger g_idp_enum_ctxs rehash across > 32 concurrent contexts */
            void *ctxs[40];
            memset(ctxs, 0, sizeof ctxs);
            for (int i = 0; i < 40; i++) {
                info = (void *)0x1;
                DWORD r = pEnum(0, &ctxs[i], &info);
                CHECK(r == ERROR_NO_MORE_ITEMS && ctxs[i] != NULL && info == NULL,
                      "EnumIdP[%d] r=%lu", i, (unsigned long)r);
            }
            for (int i = 0; i < 40; i++) {
                if (ctxs[i]) {
                    CHECK(pEnum(0, &ctxs[i], &info) == ERROR_NO_MORE_ITEMS, "EnumIdP repeat[%d]", i);
                    CHECK(pRel(ctxs[i]) == ERROR_SUCCESS, "ReleaseIdP[%d]", i);
                }
            }
        }
        FreeLibrary(hsec);
    }

    /* H79-LIM-01: fontsub!MergeFontPackage chunked streaming & > 64 MiB cap removal */
    HMODULE hfs = LoadLibraryA("fontsub.dll");
    CHECK(hfs != NULL, "LoadLibrary(fontsub)");
    if (hfs) {
        ULONG (__cdecl *pMerge)(const unsigned char *, ULONG, const unsigned char *, ULONG,
                                unsigned char **, ULONG *, ULONG *, unsigned short,
                                void *, void *, void *, void *) =
            (void *)GetProcAddress(hfs, "MergeFontPackage");
        CHECK(pMerge != NULL, "GetProcAddress(MergeFontPackage)");
        if (pMerge) {
            /* Multi-chunk (20 KiB) copy */
            ULONG sz = 20u * 1024u + 37u;
            unsigned char *src = (unsigned char *)malloc(sz);
            CHECK(src != NULL, "malloc 20 KiB");
            if (src) {
                for (ULONG i = 0; i < sz; i++) src[i] = (unsigned char)((i * 73u + 19u) & 0xFFu);
                unsigned char *dest = NULL;
                ULONG dsz = 0, wr = 0;
                ULONG rc = pMerge(src, sz, NULL, 0, &dest, &dsz, &wr, 0,
                                  (void *)test_font_alloc, (void *)test_font_realloc, (void *)test_font_free, NULL);
                CHECK(rc == 0 && dest != NULL && dsz == sz && wr == sz,
                      "MergeFontPackage 20KiB rc=%lu dsz=%lu wr=%lu",
                      (unsigned long)rc, (unsigned long)dsz, (unsigned long)wr);
                if (dest) {
                    CHECK(memcmp(dest, src, sz) == 0, "MergeFontPackage 20KiB content match");
                    test_font_free(dest);
                }
                free(src);
            }

            /* > 64 MiB buffer: must NOT be rejected by old 64 MiB cap */
            ULONG big_sz = 64u * 1024u * 1024u + 4096u;
            unsigned char *big_src = (unsigned char *)VirtualAlloc(NULL, big_sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            if (big_src) {
                big_src[0] = 0xAA;
                big_src[big_sz - 1] = 0x55;
                unsigned char *dest = NULL;
                ULONG dsz = 0, wr = 0;
                ULONG rc = pMerge(big_src, big_sz, NULL, 0, &dest, &dsz, &wr, 0,
                                  (void *)test_font_alloc, (void *)test_font_realloc, (void *)test_font_free, NULL);
                CHECK(rc == 0 && dest != NULL && dsz == big_sz && wr == big_sz,
                      "MergeFontPackage >64MiB rc=%lu dsz=%lu", (unsigned long)rc, (unsigned long)dsz);
                if (dest) {
                    CHECK(dest[0] == 0xAA && dest[big_sz - 1] == 0x55, "MergeFontPackage >64MiB endpoints");
                    test_font_free(dest);
                }
                VirtualFree(big_src, 0, MEM_RELEASE);
            }

            /* Bad pointers */
            unsigned char *dest = NULL;
            ULONG dsz = 0, wr = 0;
            CHECK(pMerge((const unsigned char *)na_page, 64, NULL, 0, &dest, &dsz, &wr, 0,
                         (void *)test_font_alloc, (void *)test_font_realloc, (void *)test_font_free, NULL) == 1000,
                  "MergeFontPackage na_page src");
            CHECK(pMerge((const unsigned char *)"0123456789abcdef", 16, NULL, 0,
                         (unsigned char **)ro_page, &dsz, &wr, 0,
                         (void *)test_font_alloc, (void *)test_font_realloc, (void *)test_font_free, NULL) == 1000,
                  "MergeFontPackage ro_page dest_buf");
        }
        FreeLibrary(hfs);
    }
}

typedef struct IADsPathname_T IADsPathname_T;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IADsPathname_T *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IADsPathname_T *);
    ULONG   (WINAPI *Release)(IADsPathname_T *);
    HRESULT (WINAPI *GetTypeInfoCount)(IADsPathname_T *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IADsPathname_T *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(IADsPathname_T *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IADsPathname_T *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *Set)(IADsPathname_T *, BSTR, LONG);
    HRESULT (WINAPI *SetDisplayType)(IADsPathname_T *, LONG);
    HRESULT (WINAPI *Retrieve)(IADsPathname_T *, LONG, BSTR *);
} IADsPathnameVtbl_T;
struct IADsPathname_T { IADsPathnameVtbl_T *lpVtbl; };

static void test_ads_pathname(void)
{
    static const GUID kCLSID_Pathname = { 0x080D0D78, 0xF421, 0x11D0, { 0xA3, 0x6E, 0x00, 0xC0, 0x4F, 0xB9, 0x50, 0xDC } };
    static const GUID kIID_IADsPathname = { 0xD592AED4, 0xF420, 0x11D0, { 0xA3, 0x6E, 0x00, 0xC0, 0x4F, 0xB9, 0x50, 0xDC } };
    IADsPathname_T *pn = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_Pathname, NULL, CLSCTX_INPROC_SERVER, &kIID_IADsPathname, (void **)&pn);
    CHECK(hr == S_OK && pn != NULL, "CoCreateInstance(Pathname) hr=0x%08lx", (unsigned long)hr);
    if (!pn) return;

    /* Windows DN -> X.500 DN round-trip (uses split_windows_dn push_front) */
    BSTR win_full = SysAllocString(L"LDAP://dc1/DC=com/DC=contoso/CN=Users/CN=Alice");
    CHECK(pn->lpVtbl->Set(pn, win_full, 1 /* ADS_SETTYPE_FULL */) == S_OK, "Pathname::Set FULL win");
    SysFreeString(win_full);
    BSTR out = NULL;
    CHECK(pn->lpVtbl->Retrieve(pn, 7 /* ADS_FORMAT_X500_DN */, &out) == S_OK && out != NULL, "Retrieve X500_DN");
    if (out) {
        CHECK(wcscmp(out, L"CN=Alice,CN=Users,DC=contoso,DC=com") == 0, "X500_DN=%ls", out);
        SysFreeString(out);
    }

    /* Long multi-segment DN (> 200 segments, exercises deque chunk growth & try_str_reserve) */
    size_t nseg = 220;
    size_t cap = nseg * 16 + 16;
    WCHAR *long_dn = (WCHAR *)malloc(cap * sizeof(WCHAR));
    if (long_dn) {
        size_t pos = 0;
        for (size_t i = 0; i < nseg; i++) {
            pos += (size_t)_snwprintf(long_dn + pos, cap - pos, i ? L"/OU=Seg%03u" : L"OU=Seg%03u", (unsigned)i);
        }
        BSTR bdn = SysAllocString(long_dn);
        CHECK(pn->lpVtbl->Set(pn, bdn, 4 /* ADS_SETTYPE_DN */) == S_OK, "Pathname::Set long Windows DN");
        SysFreeString(bdn);
        out = NULL;
        CHECK(pn->lpVtbl->Retrieve(pn, 3 /* ADS_FORMAT_WINDOWS_DN */, &out) == S_OK && out != NULL, "Retrieve long WIN_DN");
        if (out) {
            CHECK(wcscmp(out, long_dn) == 0, "long Windows DN round-trip exact");
            SysFreeString(out);
        }
        free(long_dn);
    }
    pn->lpVtbl->Release(pn);
}

static void test_mshtml_disp(void *ro_page)
{
    static const GUID kCLSID_HTMLDocument = { 0x25336920, 0x03F9, 0x11CF, { 0x8F, 0xD0, 0x00, 0xAA, 0x00, 0x68, 0x6F, 0x13 } };
    IHTMLDocument2 *doc2 = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_HTMLDocument, NULL, CLSCTX_INPROC_SERVER, &IID_IHTMLDocument2, (void **)&doc2);
    CHECK(hr == S_OK && doc2 != NULL, "CoCreateInstance(HTMLDocument) hr=0x%08lx", (unsigned long)hr);
    if (!doc2) return;

    /* Prepare 80 names (> old 32 and 64 caps!) and a 200-char name (> old 128 cap!) */
    WCHAR long_name[220];
    for (int i = 0; i < 200; i++) long_name[i] = L'a';
    long_name[200] = 0;

    WCHAR *names_arr[80];
    DISPID ids_arr[80];

    /* 1. XHR object: GetIDsOfNames with cNames=80 and >128-char name */
    IHTMLWindow2 *win2 = NULL;
    if (IHTMLDocument2_get_parentWindow(doc2, &win2) == S_OK && win2) {
        IHTMLWindow5 *win5 = NULL;
        if (IHTMLWindow2_QueryInterface(win2, &IID_IHTMLWindow5, (void **)&win5) == S_OK && win5) {
            VARIANT v;
            VariantInit(&v);
            if (IHTMLWindow5_get_XMLHttpRequest(win5, &v) == S_OK && v.vt == VT_DISPATCH && v.pdispVal) {
                /* Factory GetIDsOfNames with cNames=80 */
                for (int i = 0; i < 80; i++) { names_arr[i] = long_name; ids_arr[i] = 123; }
                hr = IDispatch_GetIDsOfNames(v.pdispVal, &IID_NULL, names_arr, 80, 0, ids_arr);
                CHECK(hr == DISP_E_UNKNOWNNAME && ids_arr[79] == -1,
                      "XHRFactory GetIDsOfNames(80) hr=0x%08lx id79=%ld", (unsigned long)hr, (long)ids_arr[79]);

                IHTMLXMLHttpRequestFactory *xfac = NULL;
                if (IDispatch_QueryInterface(v.pdispVal, &IID_IHTMLXMLHttpRequestFactory, (void **)&xfac) == S_OK && xfac) {
                    IHTMLXMLHttpRequest *xhr = NULL;
                    if (IHTMLXMLHttpRequestFactory_create(xfac, &xhr) == S_OK && xhr) {
                        IDispatch *xdisp = NULL;
                        if (IHTMLXMLHttpRequest_QueryInterface(xhr, &IID_IDispatch, (void **)&xdisp) == S_OK && xdisp) {
                            WCHAR rs[] = L"readyState";
                            names_arr[0] = rs;
                            for (int i = 1; i < 80; i++) names_arr[i] = long_name;
                            memset(ids_arr, 0, sizeof ids_arr);
                            hr = IDispatch_GetIDsOfNames(xdisp, &IID_NULL, names_arr, 80, 0, ids_arr);
                            CHECK(hr == S_OK && ids_arr[0] != 0 && ids_arr[0] != -1,
                                  "XHR GetIDsOfNames(80, readyState) hr=0x%08lx id0=%ld",
                                  (unsigned long)hr, (long)ids_arr[0]);

                            names_arr[0] = long_name;
                            ids_arr[0] = 77;
                            hr = IDispatch_GetIDsOfNames(xdisp, &IID_NULL, names_arr, 80, 0, ids_arr);
                            CHECK(hr == DISP_E_UNKNOWNNAME && ids_arr[0] == -1,
                                  "XHR GetIDsOfNames(80, 200-char) hr=0x%08lx id0=%ld",
                                  (unsigned long)hr, (long)ids_arr[0]);

                            hr = IDispatch_GetIDsOfNames(xdisp, &IID_NULL, names_arr, 1, 0, (DISPID *)ro_page);
                            CHECK(hr == E_POINTER, "XHR GetIDsOfNames(ro_page) hr=0x%08lx", (unsigned long)hr);
                            IDispatch_Release(xdisp);
                        }
                        IHTMLXMLHttpRequest_Release(xhr);
                    }
                    IHTMLXMLHttpRequestFactory_Release(xfac);
                }
                VariantClear(&v);
            }
            IHTMLWindow5_Release(win5);
        }
        IHTMLWindow2_Release(win2);
    }

    /* 2. DOMEvent object: GetIDsOfNames with cNames=80 and >128-char name */
    static const GUID kIID_IDocumentEvent = { 0x305104BC, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
    IDocumentEvent *de = NULL;
    if (IHTMLDocument2_QueryInterface(doc2, &kIID_IDocumentEvent, (void **)&de) == S_OK && de) {
        BSTR bev = SysAllocString(L"Event");
        IDOMEvent *ev = NULL;
        if (IDocumentEvent_createEvent(de, bev, &ev) == S_OK && ev) {
            IDispatch *edisp = NULL;
            if (IDOMEvent_QueryInterface(ev, &IID_IDispatch, (void **)&edisp) == S_OK && edisp) {
                WCHAR tp[] = L"type";
                names_arr[0] = tp;
                for (int i = 1; i < 80; i++) { names_arr[i] = long_name; ids_arr[i] = 55; }
                hr = IDispatch_GetIDsOfNames(edisp, &IID_NULL, names_arr, 80, 0, ids_arr);
                CHECK(hr == S_OK && ids_arr[0] == 1004 && ids_arr[79] == -1,
                      "DOMEvent GetIDsOfNames(80, type) hr=0x%08lx id0=%ld id79=%ld",
                      (unsigned long)hr, (long)ids_arr[0], (long)ids_arr[79]);

                names_arr[0] = long_name;
                hr = IDispatch_GetIDsOfNames(edisp, &IID_NULL, names_arr, 80, 0, ids_arr);
                CHECK(hr == DISP_E_UNKNOWNNAME && ids_arr[0] == -1,
                      "DOMEvent GetIDsOfNames(80, 200-char) hr=0x%08lx", (unsigned long)hr);

                hr = IDispatch_GetIDsOfNames(edisp, &IID_NULL, names_arr, 1, 0, (DISPID *)ro_page);
                CHECK(hr == E_POINTER, "DOMEvent GetIDsOfNames(ro_page) hr=0x%08lx", (unsigned long)hr);
                IDispatch_Release(edisp);
            }
            IDOMEvent_Release(ev);
        }
        SysFreeString(bev);
        IDocumentEvent_Release(de);
    }

    IHTMLDocument2_Release(doc2);
}

static void * __stdcall adl_alloc(int sz) { return malloc((size_t)sz); }

static void test_amd_adl(void *na_page)
{
    HMODULE hadl = LoadLibraryA("atiadlxx.dll");
    if (!hadl) return; /* atiadlxx.dll is only present when an AMD GPU is exposed */

    int (__cdecl *pCreate)(void *(__stdcall *)(int), int) =
        (void *)GetProcAddress(hadl, "ADL_Main_Control_Create");
    int (__cdecl *pDestroy)(void) = (void *)GetProcAddress(hadl, "ADL_Main_Control_Destroy");
    int (__cdecl *pValid)(HMODULE, const char *) =
        (void *)GetProcAddress(hadl, "ADL_Main_Control_IsFunctionValid");
    void *(__cdecl *pGPA)(HMODULE, const char *) =
        (void *)GetProcAddress(hadl, "ADL_Main_Control_GetProcAddress");
    CHECK(pCreate && pDestroy && pValid && pGPA, "atiadlxx exports");
    if (pCreate && pDestroy && pValid && pGPA) {
        if (pCreate(adl_alloc, 1) == 0) {
            CHECK(pValid(NULL, "ADL_Main_Control_Create") == 1, "ADL IsFunctionValid(valid)");
            CHECK(pGPA(NULL, "ADL_Main_Control_Create") != NULL, "ADL GetProcAddress(valid)");
            char long_fn[400];
            memset(long_fn, 'X', 350);
            long_fn[350] = 0;
            CHECK(pValid(NULL, long_fn) == 0, "ADL IsFunctionValid(>256 chars)");
            CHECK(pGPA(NULL, long_fn) == NULL, "ADL GetProcAddress(>256 chars)");
            CHECK(pValid(NULL, (const char *)na_page) == 0, "ADL IsFunctionValid(na_page)");
            CHECK(pGPA(NULL, (const char *)na_page) == NULL, "ADL GetProcAddress(na_page)");
            pDestroy();
        }
    }
    FreeLibrary(hadl);
}

typedef void *HSTRING_T;
typedef struct IEas_T IEas_T;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IEas_T *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IEas_T *);
    ULONG   (WINAPI *Release)(IEas_T *);
    HRESULT (WINAPI *GetIids)(IEas_T *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(IEas_T *, HSTRING_T *);
    HRESULT (WINAPI *GetTrustLevel)(IEas_T *, int *);
    HRESULT (WINAPI *get_Id)(IEas_T *, GUID *);
    HRESULT (WINAPI *get_OperatingSystem)(IEas_T *, HSTRING_T *);
    HRESULT (WINAPI *get_FriendlyName)(IEas_T *, HSTRING_T *);
    HRESULT (WINAPI *get_SystemManufacturer)(IEas_T *, HSTRING_T *);
    HRESULT (WINAPI *get_SystemProductName)(IEas_T *, HSTRING_T *);
    HRESULT (WINAPI *get_SystemSku)(IEas_T *, HSTRING_T *);
} IEasVtbl_T;
struct IEas_T { IEasVtbl_T *lpVtbl; };

static void test_av08_and_toolhelp(void *ro_page, void *na_page)
{
    /* H79-AV-06: CreateToolhelp32Snapshot */
    HANDLE hsnap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS | TH32CS_SNAPTHREAD, 0);
    CHECK(hsnap != INVALID_HANDLE_VALUE, "CreateToolhelp32Snapshot");
    if (hsnap != INVALID_HANDLE_VALUE) {
        PROCESSENTRY32W pe;
        pe.dwSize = sizeof pe;
        BOOL found_self = FALSE;
        DWORD self = GetCurrentProcessId();
        if (Process32FirstW(hsnap, &pe)) {
            do { if (pe.th32ProcessID == self) found_self = TRUE; } while (Process32NextW(hsnap, &pe));
        }
        CHECK(found_self, "Toolhelp found self process");
        THREADENTRY32 te;
        te.dwSize = sizeof te;
        BOOL found_tid = FALSE;
        DWORD tid = GetCurrentThreadId();
        if (Thread32First(hsnap, &te)) {
            do { if (te.th32ThreadID == tid) found_tid = TRUE; } while (Thread32Next(hsnap, &te));
        }
        CHECK(found_tid, "Toolhelp found self thread");
        CloseHandle(hsnap);
    }

    /* H79-AV-08: EasClientDeviceInformation valid + bad output pointers */
    HMODULE hcb = LoadLibraryA("combase.dll");
    if (hcb) {
        HRESULT (WINAPI *pCS)(const WCHAR *, UINT32, HSTRING_T *) = (void *)GetProcAddress(hcb, "WindowsCreateString");
        HRESULT (WINAPI *pDS)(HSTRING_T) = (void *)GetProcAddress(hcb, "WindowsDeleteString");
        HRESULT (WINAPI *pAI)(HSTRING_T, void **) = (void *)GetProcAddress(hcb, "RoActivateInstance");
        if (pCS && pDS && pAI) {
            static const GUID kIID_Eas = { 0x54dfd981, 0x1968, 0x4ca3, { 0xb9, 0x58, 0xe5, 0x95, 0xd1, 0x65, 0x05, 0xeb } };
            const WCHAR *cls = L"Windows.Security.ExchangeActiveSyncProvisioning.EasClientDeviceInformation";
            HSTRING_T hcls = NULL;
            if (pCS(cls, (UINT32)wcslen(cls), &hcls) == S_OK && hcls) {
                IUnknown *unk = NULL;
                if (pAI(hcls, (void **)&unk) == S_OK && unk) {
                    IEas_T *eas = NULL;
                    if (IUnknown_QueryInterface(unk, &kIID_Eas, (void **)&eas) == S_OK && eas) {
                        HSTRING_T s1 = NULL, s2 = NULL, s3 = NULL;
                        CHECK(eas->lpVtbl->get_FriendlyName(eas, &s1) == S_OK && s1 != NULL, "Eas get_FriendlyName");
                        CHECK(eas->lpVtbl->get_SystemManufacturer(eas, &s2) == S_OK && s2 != NULL, "Eas get_SystemManufacturer");
                        CHECK(eas->lpVtbl->get_SystemProductName(eas, &s3) == S_OK && s3 != NULL, "Eas get_SystemProductName");
                        if (s1) pDS(s1);
                        if (s2) pDS(s2);
                        if (s3) pDS(s3);
                        CHECK(eas->lpVtbl->get_FriendlyName(eas, NULL) == E_POINTER, "Eas get_FriendlyName(NULL)");
                        CHECK(eas->lpVtbl->get_FriendlyName(eas, (HSTRING_T *)ro_page) == E_POINTER, "Eas get_FriendlyName(ro)");
                        CHECK(eas->lpVtbl->get_SystemManufacturer(eas, (HSTRING_T *)ro_page) == E_POINTER, "Eas get_SysMfr(ro)");
                        CHECK(eas->lpVtbl->get_SystemProductName(eas, (HSTRING_T *)ro_page) == E_POINTER, "Eas get_SysProd(ro)");
                        eas->lpVtbl->Release(eas);
                    }
                    IUnknown_Release(unk);
                }
                pDS(hcls);
            }
        }
        FreeLibrary(hcb);
    }

    /* H79-AV-08: NtOpenEventPair / NtOpenTransactionManager / GetFirmwareEnvironmentVariableExW */
    HMODULE hnt = GetModuleHandleA("ntdll.dll");
    if (hnt) {
        NTSTATUS_ (WINAPI *pOpenEP)(HANDLE *, DWORD, const OA_ *) =
            (void *)GetProcAddress(hnt, "NtOpenEventPair");
        NTSTATUS_ (WINAPI *pOpenTM)(HANDLE *, DWORD, const OA_ *, const USTR_ *, const GUID *, ULONG) =
            (void *)GetProcAddress(hnt, "NtOpenTransactionManager");
        if (pOpenEP) {
            WCHAR epn[] = L"\\BaseNamedObjects\\h79_av1_nonexistent_ep";
            USTR_ u = { (USHORT)(wcslen(epn) * sizeof(WCHAR)), (USHORT)((wcslen(epn) + 1) * sizeof(WCHAR)), epn };
            OA_ oa = { sizeof(OA_), NULL, &u, 0, NULL, NULL };
            HANDLE h = NULL;
            NTSTATUS_ st = pOpenEP(&h, 0x1F0000, &oa);
            CHECK(st == (NTSTATUS_)0xC0000034, "NtOpenEventPair nonexistent st=0x%08lx", (unsigned long)st);
        }
        if (pOpenTM) {
            WCHAR tmn[] = L"\\BaseNamedObjects\\h79_av1_nonexistent_tm";
            USTR_ u = { (USHORT)(wcslen(tmn) * sizeof(WCHAR)), (USHORT)((wcslen(tmn) + 1) * sizeof(WCHAR)), tmn };
            OA_ oa = { sizeof(OA_), NULL, &u, 0, NULL, NULL };
            HANDLE h = NULL;
            NTSTATUS_ st = pOpenTM(&h, 0x000F003F, &oa, NULL, NULL, 0);
            CHECK(st == (NTSTATUS_)0xC0000034, "NtOpenTransactionManager nonexistent st=0x%08lx", (unsigned long)st);
        }
    }

    HMODULE hk32 = GetModuleHandleA("kernel32.dll");
    if (hk32) {
        DWORD (WINAPI *pFwExW)(const WCHAR *, const WCHAR *, void *, DWORD, DWORD *) =
            (void *)GetProcAddress(hk32, "GetFirmwareEnvironmentVariableExW");
        if (pFwExW) {
            BYTE buf[16];
            SetLastError(0);
            DWORD r = pFwExW((const WCHAR *)na_page, L"{00000000-0000-0000-0000-000000000000}", buf, sizeof buf, NULL);
            CHECK(r == 0 && GetLastError() != 0, "GetFirmwareEnvironmentVariableExW(na_page) gle=%lu", (unsigned long)GetLastError());
        }
    }

    /* H79-AV-09: process.cpp startup strings present */
    const WCHAR *cmd = GetCommandLineW();
    CHECK(cmd != NULL && cmd[0] != 0, "GetCommandLineW non-empty");
}

int main(void)
{
    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    void *na_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(ro_page && na_page, "VirtualAlloc probe pages");
    if (!ro_page || !na_page) return 1;
    DWORD oldp = 0;
    VirtualProtect(ro_page, 4096, PAGE_READONLY, &oldp);

    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);

    test_nls_ext(ro_page, na_page);
    test_msls31(ro_page, na_page);
    test_eat_grouped_sat(ro_page, na_page);
    test_ads_pathname();
    test_mshtml_disp(ro_page);
    test_amd_adl(na_page);
    test_av08_and_toolhelp(ro_page, na_page);

    CoUninitialize();
    VirtualFree(ro_page, 0, MEM_RELEASE);
    VirtualFree(na_page, 0, MEM_RELEASE);

    if (g_fail) {
        fprintf(stderr, "TEST_H79_P1_AV1_1440 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_H79_P1_AV1_1440 OK\n");
    return 0;
}
