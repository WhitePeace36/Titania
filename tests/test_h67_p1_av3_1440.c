/*
 * Regression test for Hunt 67 H67-AV-03 (rtl.cpp), H67-LIM-01 (all 12 files),
 * and H67-AV-01 (p4_satellites.cpp CDRegister* & p2_security_ext.cpp AuthzInstallSecurityEventSource).
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

static void *alloc_noaccess_page(void)
{
    return VirtualAlloc(NULL, 65536, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
}

static void *alloc_ro_page(void)
{
    void *p = VirtualAlloc(NULL, 65536, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    DWORD old = 0;
    if (p) VirtualProtect(p, 65536, PAGE_READONLY, &old);
    return p;
}

/* ---- 1. rtl.cpp: GetNumberFormatA/W & GetCurrencyFormatA/W ---- */
static void test_rtl_formats(void *bad_ptr, void *ro_ptr)
{
    /* 70,000-char value string (>65536 cap) + 5,000-char separators (>4096 cap) */
    const size_t val_len = 70000;
    const size_t sep_len = 5000;
    char *long_val_a = (char *)malloc(val_len + 16);
    char *long_dec_a = (char *)malloc(sep_len + 1);
    char *long_thou_a = (char *)malloc(sep_len + 1);
    char *long_sym_a = (char *)malloc(sep_len + 1);
    WCHAR *long_val_w = (WCHAR *)malloc((val_len + 16) * sizeof(WCHAR));
    WCHAR *long_dec_w = (WCHAR *)malloc((sep_len + 1) * sizeof(WCHAR));
    WCHAR *long_thou_w = (WCHAR *)malloc((sep_len + 1) * sizeof(WCHAR));
    WCHAR *long_sym_w = (WCHAR *)malloc((sep_len + 1) * sizeof(WCHAR));
    CHECK(long_val_a && long_dec_a && long_thou_a && long_sym_a &&
          long_val_w && long_dec_w && long_thou_w && long_sym_w, "rtl alloc");
    if (!long_val_a || !long_val_w) return;

    memset(long_val_a, '0', val_len);
    memcpy(long_val_a + val_len, "1234.56", 8);
    memset(long_dec_a, 'D', sep_len); long_dec_a[sep_len] = 0;
    memset(long_thou_a, 'T', sep_len); long_thou_a[sep_len] = 0;
    memset(long_sym_a, '$', sep_len); long_sym_a[sep_len] = 0;
    for (size_t i = 0; i < val_len + 8; i++) long_val_w[i] = (WCHAR)(unsigned char)long_val_a[i];
    for (size_t i = 0; i <= sep_len; i++) {
        long_dec_w[i] = (WCHAR)(unsigned char)long_dec_a[i];
        long_thou_w[i] = (WCHAR)(unsigned char)long_thou_a[i];
        long_sym_w[i] = (WCHAR)(unsigned char)long_sym_a[i];
    }

    NUMBERFMTA nf_a = { 2, 1, 3, long_dec_a, long_thou_a, 1 };
    /* "1" + 5000*'T' + "234" + 5000*'D' + "56" + NUL = 1 + 5000 + 3 + 5000 + 2 + 1 = 10007 */
    int need = GetNumberFormatA(0x0409, 0, long_val_a, &nf_a, NULL, 0);
    CHECK(need == 10007, "GetNumberFormatA long need=%d err=%lu", need, (unsigned long)GetLastError());
    if (need > 0) {
        char *out = (char *)malloc((size_t)need);
        int got = GetNumberFormatA(0x0409, 0, long_val_a, &nf_a, out, need);
        CHECK(got == 10007 && out[0] == '1' && out[1] == 'T' && out[5001] == '2' &&
              out[5004] == 'D' && out[10004] == '5' && out[10005] == '6' && out[10006] == 0,
              "GetNumberFormatA long content got=%d", got);
        free(out);
    }

    CURRENCYFMTA cf_a = { 2, 1, 3, long_dec_a, long_thou_a, 0, 0, long_sym_a };
    /* 5000*'$' + 10007 = 15007 */
    need = GetCurrencyFormatA(0x0409, 0, long_val_a, &cf_a, NULL, 0);
    CHECK(need == 15007, "GetCurrencyFormatA long need=%d err=%lu", need, (unsigned long)GetLastError());
    if (need > 0) {
        char *out = (char *)malloc((size_t)need);
        int got = GetCurrencyFormatA(0x0409, 0, long_val_a, &cf_a, out, need);
        CHECK(got == 15007 && out[0] == '$' && out[4999] == '$' && out[5000] == '1' &&
              out[15005] == '6' && out[15006] == 0,
              "GetCurrencyFormatA long content got=%d", got);
        free(out);
    }

    NUMBERFMTW nf_w = { 2, 1, 3, long_dec_w, long_thou_w, 1 };
    need = GetNumberFormatW(0x0409, 0, long_val_w, &nf_w, NULL, 0);
    CHECK(need == 10007, "GetNumberFormatW long need=%d err=%lu", need, (unsigned long)GetLastError());

    CURRENCYFMTW cf_w = { 2, 1, 3, long_dec_w, long_thou_w, 0, 0, long_sym_w };
    need = GetCurrencyFormatW(0x0409, 0, long_val_w, &cf_w, NULL, 0);
    CHECK(need == 15007, "GetCurrencyFormatW long need=%d err=%lu", need, (unsigned long)GetLastError());

    /* Quadratic expansion overflow guard: 200,001 digits + 100,000-char thousand sep with Grouping=1 (>INT_MAX) */
    {
        const size_t qval_len = 200001;
        const size_t qsep_len = 100000;
        WCHAR *qval = (WCHAR *)malloc((qval_len + 1) * sizeof(WCHAR));
        WCHAR *qsep = (WCHAR *)malloc((qsep_len + 1) * sizeof(WCHAR));
        CHECK(qval && qsep, "rtl quad alloc");
        if (qval && qsep) {
            qval[0] = L'1';
            for (size_t i = 1; i < qval_len; i++) qval[i] = L'0';
            qval[qval_len] = 0;
            for (size_t i = 0; i < qsep_len; i++) qsep[i] = L',';
            qsep[qsep_len] = 0;
            NUMBERFMTW qnf = { 0, 1, 1, L".", qsep, 1 };
            SetLastError(0);
            int qn = GetNumberFormatW(0x0409, 0, qval, &qnf, NULL, 0);
            CHECK(qn == 0 && GetLastError() == ERROR_NOT_ENOUGH_MEMORY,
                  "GetNumberFormatW quad overflow qn=%d err=%lu", qn, (unsigned long)GetLastError());
            free(qval);
            free(qsep);
        }
    }

    /* Fault-safe probes on bad pointers & read-only output */
    SetLastError(0);
    CHECK(GetNumberFormatA(0x0409, 0, (const char *)bad_ptr, NULL, NULL, 0) == 0 &&
          GetLastError() == ERROR_INVALID_PARAMETER, "GetNumberFormatA bad v err=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(GetNumberFormatA(0x0409, 0, "12.34", (const NUMBERFMTA *)bad_ptr, NULL, 0) == 0 &&
          GetLastError() == ERROR_INVALID_PARAMETER, "GetNumberFormatA bad fmt");
    NUMBERFMTA nf_bad = { 2, 1, 3, (char *)bad_ptr, ",", 1 };
    SetLastError(0);
    CHECK(GetNumberFormatA(0x0409, 0, "12.34", &nf_bad, NULL, 0) == 0 &&
          GetLastError() == ERROR_INVALID_PARAMETER, "GetNumberFormatA bad lpDecimalSep");
    SetLastError(0);
    CHECK(GetNumberFormatA(0x0409, 0, "12.34", NULL, (char *)ro_ptr, 32) == 0 &&
          GetLastError() == ERROR_INVALID_PARAMETER, "GetNumberFormatA ro out");

    SetLastError(0);
    CHECK(GetCurrencyFormatA(0x0409, 0, (const char *)bad_ptr, NULL, NULL, 0) == 0 &&
          GetLastError() == ERROR_INVALID_PARAMETER, "GetCurrencyFormatA bad v");
    CURRENCYFMTA cf_bad = { 2, 1, 3, ".", ",", 0, 0, (char *)bad_ptr };
    SetLastError(0);
    CHECK(GetCurrencyFormatA(0x0409, 0, "12.34", &cf_bad, NULL, 0) == 0 &&
          GetLastError() == ERROR_INVALID_PARAMETER, "GetCurrencyFormatA bad lpCurrencySymbol");
    SetLastError(0);
    CHECK(GetCurrencyFormatA(0x0409, 0, "12.34", NULL, (char *)ro_ptr, 32) == 0 &&
          GetLastError() == ERROR_INVALID_PARAMETER, "GetCurrencyFormatA ro out");

    free(long_val_a); free(long_dec_a); free(long_thou_a); free(long_sym_a);
    free(long_val_w); free(long_dec_w); free(long_thou_w); free(long_sym_w);
}

/* ---- 2. dnsapi.cpp: ValidateName, NameCompare, FlushResolverCacheEntry, ServiceConstructInstance ---- */
typedef struct {
    LPWSTR pszInstanceName;
    LPWSTR pszHostName;
    DWORD *ip4Address;
    BYTE *ip6Address;
    WORD wPort;
    WORD wPriority;
    WORD wWeight;
    DWORD dwPropertyCount;
    LPWSTR *keys;
    LPWSTR *values;
    DWORD dwInterfaceIndex;
} T_DNS_SERVICE_INSTANCE;

static void test_dnsapi(void *bad_ptr)
{
    HMODULE h = LoadLibraryA("dnsapi.dll");
    CHECK(h != NULL, "load dnsapi.dll");
    if (!h) return;

    LONG (WINAPI *pValW)(LPCWSTR, int) = (void *)GetProcAddress(h, "DnsValidateName_W");
    LONG (WINAPI *pValA)(LPCSTR, int) = (void *)GetProcAddress(h, "DnsValidateName_A");
    LONG (WINAPI *pValU)(LPCSTR, int) = (void *)GetProcAddress(h, "DnsValidateName_UTF8");
    BOOL (WINAPI *pCmpW)(LPCWSTR, LPCWSTR) = (void *)GetProcAddress(h, "DnsNameCompare_W");
    BOOL (WINAPI *pCmpA)(LPCSTR, LPCSTR) = (void *)GetProcAddress(h, "DnsNameCompare_A");
    BOOL (WINAPI *pFlushW)(LPCWSTR) = (void *)GetProcAddress(h, "DnsFlushResolverCacheEntry_W");
    BOOL (WINAPI *pFlushA)(LPCSTR) = (void *)GetProcAddress(h, "DnsFlushResolverCacheEntry_A");
    BOOL (WINAPI *pFlushU)(LPCSTR) = (void *)GetProcAddress(h, "DnsFlushResolverCacheEntry_UTF8");
    T_DNS_SERVICE_INSTANCE *(WINAPI *pConstruct)(LPCWSTR, LPCWSTR, const DWORD *, const void *,
        WORD, WORD, WORD, DWORD, LPCWSTR *, LPCWSTR *) = (void *)GetProcAddress(h, "DnsServiceConstructInstance");
    void (WINAPI *pFreeInst)(T_DNS_SERVICE_INSTANCE *) = (void *)GetProcAddress(h, "DnsServiceFreeInstance");
    CHECK(pValW && pValA && pValU && pCmpW && pCmpA && pFlushW && pFlushA && pFlushU && pConstruct && pFreeInst,
          "dnsapi exports");
    if (!pValW || !pCmpW || !pFlushW || !pConstruct || !pFreeInst) return;

    const size_t n = 1500;
    WCHAR *wa = (WCHAR *)malloc((n + 4) * sizeof(WCHAR));
    WCHAR *wb = (WCHAR *)malloc((n + 4) * sizeof(WCHAR));
    char *aa = (char *)malloc(n + 4);
    char *ab = (char *)malloc(n + 4);
    for (size_t i = 0; i < n; i++) {
        char ch = (i % 20 == 19) ? '.' : 'a';
        aa[i] = ch;
        ab[i] = (ch == 'a') ? 'A' : ch;
        wa[i] = (WCHAR)aa[i];
        wb[i] = (WCHAR)ab[i];
    }
    aa[n] = 0; ab[n] = '.'; ab[n + 1] = 0;
    wa[n] = 0; wb[n] = L'.'; wb[n + 1] = 0;

    /* DnsNameCompare_W/A > 1024 chars (case-insensitive + trailing dot) */
    CHECK(pCmpW(wa, wb) == TRUE, "DnsNameCompare_W >1024 equal");
    CHECK(pCmpA(aa, ab) == TRUE, "DnsNameCompare_A >1024 equal");
    wb[1200] = L'b'; ab[1200] = 'b';
    CHECK(pCmpW(wa, wb) == FALSE, "DnsNameCompare_W >1024 diff");
    CHECK(pCmpA(aa, ab) == FALSE, "DnsNameCompare_A >1024 diff");
    CHECK(pCmpW((LPCWSTR)bad_ptr, wa) == FALSE, "DnsNameCompare_W bad ptr");
    CHECK(pCmpA((LPCSTR)bad_ptr, aa) == FALSE, "DnsNameCompare_A bad ptr");

    /* DnsValidateName_W/A/UTF8 */
    CHECK(pValW(L"example.com", 0) == 0, "DnsValidateName_W ok");
    CHECK(pValW(wa, 0) == ERROR_INVALID_NAME, "DnsValidateName_W >512 RFC invalid");
    CHECK(pValA(aa, 0) == ERROR_INVALID_NAME, "DnsValidateName_A >512 RFC invalid");
    CHECK(pValU(aa, 0) == ERROR_INVALID_NAME, "DnsValidateName_UTF8 >512 RFC invalid");
    CHECK(pValW((LPCWSTR)bad_ptr, 0) == ERROR_INVALID_NAME, "DnsValidateName_W bad ptr");

    /* DnsFlushResolverCacheEntry > 512 chars must return TRUE (previously FALSE) */
    CHECK(pFlushW(wa) == TRUE, "DnsFlushResolverCacheEntry_W >512");
    CHECK(pFlushA(aa) == TRUE, "DnsFlushResolverCacheEntry_A >512");
    CHECK(pFlushU(aa) == TRUE, "DnsFlushResolverCacheEntry_UTF8 >512");
    CHECK(pFlushW((LPCWSTR)bad_ptr) == FALSE, "DnsFlushResolverCacheEntry_W bad ptr");
    CHECK(pFlushA((LPCSTR)bad_ptr) == FALSE, "DnsFlushResolverCacheEntry_A bad ptr");

    /* DnsServiceConstructInstance with >1024-char name and host */
    DWORD ip4 = 0x0100007Fu;
    BYTE ip6[16] = { 0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,1 };
    T_DNS_SERVICE_INSTANCE *inst = pConstruct(wa, wb, &ip4, ip6, 8080, 10, 20, 0, NULL, NULL);
    CHECK(inst != NULL, "DnsServiceConstructInstance >1024");
    if (inst) {
        CHECK(inst->pszInstanceName && wcslen(inst->pszInstanceName) == n &&
              memcmp(inst->pszInstanceName, wa, n * sizeof(WCHAR)) == 0, "inst name >1024");
        CHECK(inst->pszHostName && wcslen(inst->pszHostName) == n + 1 &&
              memcmp(inst->pszHostName, wb, (n + 1) * sizeof(WCHAR)) == 0, "inst host >1024");
        CHECK(inst->ip4Address && *inst->ip4Address == ip4, "inst ip4");
        CHECK(inst->ip6Address && inst->ip6Address[15] == 1, "inst ip6");
        pFreeInst(inst);
    }
    CHECK(pConstruct((LPCWSTR)bad_ptr, wb, NULL, NULL, 0, 0, 0, 0, NULL, NULL) == NULL, "Construct bad name");
    CHECK(pConstruct(wa, (LPCWSTR)bad_ptr, NULL, NULL, 0, 0, 0, 0, NULL, NULL) == NULL, "Construct bad host");

    free(wa); free(wb); free(aa); free(ab);
}

/* ---- 3. dshow_classes.cpp: WmpMediaCollectionImpl::getByName / getByAttribute ---- */
static const GUID T_CLSID_WMP = { 0x6bf52a52, 0x394a, 0x11d3, { 0xb1, 0x53, 0x00, 0xc0, 0x4f, 0x79, 0xfa, 0xa6 } };
static const GUID T_IID_IWMP4 = { 0x6c497d62, 0x8919, 0x413c, { 0x82, 0xdb, 0xe9, 0x35, 0xfb, 0x3e, 0xc5, 0x84 } };
static const GUID T_IID_IWMPMC = { 0x8363bc22, 0xb4b4, 0x4b19, { 0x98, 0x9d, 0x1c, 0xd7, 0x65, 0x74, 0x9d, 0xd1 } };

typedef struct T_IWMP4 T_IWMP4;
typedef struct {
    HRESULT (WINAPI *QI)(T_IWMP4 *, REFIID, void **);
    ULONG (WINAPI *AR)(T_IWMP4 *);
    ULONG (WINAPI *Rel)(T_IWMP4 *);
    void *disp[4];
    HRESULT (WINAPI *close)(T_IWMP4 *);
    HRESULT (WINAPI *get_URL)(T_IWMP4 *, BSTR *);
    HRESULT (WINAPI *put_URL)(T_IWMP4 *, BSTR);
    void *pad1[6];
    HRESULT (WINAPI *get_mediaCollection)(T_IWMP4 *, IDispatch **);
} T_IWMP4Vtbl;
struct T_IWMP4 { const T_IWMP4Vtbl *lpVtbl; };

typedef struct T_IWMPMC T_IWMPMC;
typedef struct {
    HRESULT (WINAPI *QI)(T_IWMPMC *, REFIID, void **);
    ULONG (WINAPI *AR)(T_IWMPMC *);
    ULONG (WINAPI *Rel)(T_IWMPMC *);
    void *disp[4];
    HRESULT (WINAPI *add)(T_IWMPMC *, BSTR, void **);
    HRESULT (WINAPI *getAll)(T_IWMPMC *, void **);
    HRESULT (WINAPI *getByName)(T_IWMPMC *, BSTR, void **);
    HRESULT (WINAPI *getByGenre)(T_IWMPMC *, BSTR, void **);
    HRESULT (WINAPI *getByAuthor)(T_IWMPMC *, BSTR, void **);
    HRESULT (WINAPI *getByAlbum)(T_IWMPMC *, BSTR, void **);
    HRESULT (WINAPI *getByAttribute)(T_IWMPMC *, BSTR, BSTR, void **);
} T_IWMPMCVtbl;
struct T_IWMPMC { const T_IWMPMCVtbl *lpVtbl; };

typedef struct T_IWMPPL T_IWMPPL;
typedef struct {
    HRESULT (WINAPI *QI)(T_IWMPPL *, REFIID, void **);
    ULONG (WINAPI *AR)(T_IWMPPL *);
    ULONG (WINAPI *Rel)(T_IWMPPL *);
    void *disp[4];
    HRESULT (WINAPI *get_count)(T_IWMPPL *, LONG *);
    HRESULT (WINAPI *get_name)(T_IWMPPL *, BSTR *);
} T_IWMPPLVtbl;
struct T_IWMPPL { const T_IWMPPLVtbl *lpVtbl; };

static void test_wmp_collection(void *bad_ptr, void *ro_ptr)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr) || hr == RPC_E_CHANGED_MODE, "CoInit hr=0x%lx", (unsigned long)hr);

    T_IWMP4 *wmp = NULL;
    hr = CoCreateInstance(&T_CLSID_WMP, NULL, CLSCTX_INPROC_SERVER, &T_IID_IWMP4, (void **)&wmp);
    CHECK(hr == S_OK && wmp != NULL, "CoCreateInstance WMP hr=0x%lx", (unsigned long)hr);
    if (!wmp) { CoUninitialize(); return; }

    IDispatch *disp = NULL;
    hr = wmp->lpVtbl->get_mediaCollection(wmp, &disp);
    CHECK(hr == S_OK && disp != NULL, "get_mediaCollection hr=0x%lx", (unsigned long)hr);
    T_IWMPMC *mc = NULL;
    if (disp) {
        hr = IDispatch_QueryInterface(disp, &T_IID_IWMPMC, (void **)&mc);
        CHECK(hr == S_OK && mc != NULL, "QI IWMPMediaCollection hr=0x%lx", (unsigned long)hr);
        IDispatch_Release(disp);
    }
    if (mc) {
        const size_t long_val_len = 5000;
        const size_t long_attr_len = 2000;
        WCHAR *wval = (WCHAR *)malloc((long_val_len + 1) * sizeof(WCHAR));
        WCHAR *wattr = (WCHAR *)malloc((long_attr_len + 1) * sizeof(WCHAR));
        for (size_t i = 0; i < long_val_len; i++) wval[i] = L'V';
        wval[long_val_len] = 0;
        for (size_t i = 0; i < long_attr_len; i++) wattr[i] = L'A';
        wattr[long_attr_len] = 0;
        BSTR bval = SysAllocString(wval);
        BSTR battr = SysAllocString(wattr);

        T_IWMPPL *pl = NULL;
        hr = mc->lpVtbl->getByName(mc, bval, (void **)&pl);
        CHECK(hr == S_OK && pl != NULL, "WMP getByName >4096 hr=0x%lx", (unsigned long)hr);
        if (pl) {
            BSTR got_name = NULL;
            CHECK(pl->lpVtbl->get_name(pl, &got_name) == S_OK && got_name &&
                  SysStringLen(got_name) == long_val_len && got_name[long_val_len - 1] == L'V',
                  "WMP getByName playlist name len=%u", got_name ? (unsigned)SysStringLen(got_name) : 0u);
            if (got_name) SysFreeString(got_name);
            pl->lpVtbl->Rel(pl);
        }

        pl = NULL;
        hr = mc->lpVtbl->getByAttribute(mc, battr, bval, (void **)&pl);
        CHECK(hr == S_OK && pl != NULL, "WMP getByAttribute >1024/>4096 hr=0x%lx", (unsigned long)hr);
        if (pl) {
            BSTR got_name = NULL;
            CHECK(pl->lpVtbl->get_name(pl, &got_name) == S_OK && got_name &&
                  SysStringLen(got_name) == long_val_len,
                  "WMP getByAttribute playlist name len=%u", got_name ? (unsigned)SysStringLen(got_name) : 0u);
            if (got_name) SysFreeString(got_name);
            pl->lpVtbl->Rel(pl);
        }

        /* Read-only & unmapped *pp -> E_POINTER, bad BSTR -> E_POINTER */
        CHECK(mc->lpVtbl->getByName(mc, bval, (void **)ro_ptr) == E_POINTER, "getByName ro pp");
        CHECK(mc->lpVtbl->getByName(mc, bval, (void **)bad_ptr) == E_POINTER, "getByName bad pp");
        CHECK(mc->lpVtbl->getByName(mc, (BSTR)bad_ptr, (void **)&pl) == E_POINTER, "getByName bad name");
        CHECK(mc->lpVtbl->getByAttribute(mc, battr, bval, (void **)ro_ptr) == E_POINTER, "getByAttribute ro pp");
        CHECK(mc->lpVtbl->getByAttribute(mc, battr, bval, (void **)bad_ptr) == E_POINTER, "getByAttribute bad pp");
        CHECK(mc->lpVtbl->getByAttribute(mc, (BSTR)bad_ptr, bval, (void **)&pl) == E_POINTER, "getByAttribute bad attr");

        SysFreeString(bval);
        SysFreeString(battr);
        free(wval);
        free(wattr);
        mc->lpVtbl->Rel(mc);
    }

    wmp->lpVtbl->Rel(wmp);
    CoUninitialize();
}

/* ---- 4. p2_security_ext.cpp: AuthzInstallSecurityEventSource ---- */
typedef struct {
    DWORD dwFlags;
    LPWSTR szEventSourceName;
    LPWSTR szEventMessageFile;
    LPWSTR szEventSourceXmlSchemaFile;
    LPWSTR szEventAccessStringsFile;
    LPWSTR szExecutableImagePath;
    void *pProviderGuid;
    DWORD dwObjectTypeNameCount;
    DWORD ObjectTypeNameType;
    LPWSTR ObjectTypeNameString;
} T_AUTHZ_REG;

static void test_authz(void *bad_ptr)
{
    HMODULE h = LoadLibraryA("authz.dll");
    CHECK(h != NULL, "load authz.dll");
    if (!h) return;
    BOOL (WINAPI *pInstall)(DWORD, T_AUTHZ_REG *) = (void *)GetProcAddress(h, "AuthzInstallSecurityEventSource");
    CHECK(pInstall != NULL, "AuthzInstallSecurityEventSource export");
    if (!pInstall) return;

    const size_t len = 1200;
    WCHAR *name = (WCHAR *)malloc((len + 1) * sizeof(WCHAR));
    for (size_t i = 0; i < len; i++) name[i] = L'E';
    name[len] = 0;

    T_AUTHZ_REG reg;
    memset(&reg, 0, sizeof(reg));
    reg.szEventSourceName = name;
    CHECK(pInstall(0, &reg) == TRUE, "AuthzInstallSecurityEventSource >512 err=%lu", (unsigned long)GetLastError());
    /* Update existing key path */
    CHECK(pInstall(0, &reg) == TRUE, "AuthzInstallSecurityEventSource update");

    SetLastError(0);
    CHECK(pInstall(0, (T_AUTHZ_REG *)bad_ptr) == FALSE && GetLastError() == ERROR_INVALID_PARAMETER,
          "AuthzInstall bad reg");
    reg.szEventSourceName = (LPWSTR)bad_ptr;
    SetLastError(0);
    CHECK(pInstall(0, &reg) == FALSE && GetLastError() == ERROR_INVALID_PARAMETER,
          "AuthzInstall bad name");
    free(name);
}

/* ---- 5. nsi.cpp: NsiConnectToServer ---- */
static void test_nsi(void *bad_ptr)
{
    HMODULE h = LoadLibraryA("winnsi.dll");
    CHECK(h != NULL, "load winnsi.dll");
    if (!h) return;
    HANDLE (WINAPI *pConn)(LPCWSTR) = (void *)GetProcAddress(h, "NsiConnectToServer");
    DWORD (WINAPI *pDisc)(HANDLE) = (void *)GetProcAddress(h, "NsiDisconnectFromServer");
    CHECK(pConn && pDisc, "winnsi exports");
    if (!pConn || !pDisc) return;

    HANDLE nh = pConn(NULL);
    CHECK(nh != NULL, "NsiConnectToServer(NULL)");
    if (nh) CHECK(pDisc(nh) == 0, "NsiDisconnectFromServer");

    WCHAR long_srv[400];
    for (int i = 0; i < 399; i++) long_srv[i] = L's';
    long_srv[399] = 0;
    SetLastError(0);
    /* Previously hit 260 cap and returned ERROR_INVALID_PARAMETER instead of ERROR_ACCESS_DENIED */
    CHECK(pConn(long_srv) == NULL && GetLastError() == ERROR_ACCESS_DENIED,
          "NsiConnectToServer >260 err=%lu", (unsigned long)GetLastError());

    SetLastError(0);
    CHECK(pConn((LPCWSTR)bad_ptr) == NULL && GetLastError() == ERROR_INVALID_PARAMETER,
          "NsiConnectToServer bad ptr err=%lu", (unsigned long)GetLastError());
}

/* ---- 6. p4_satellites.cpp: CDRegister*, PSetupCreateMonitorInfo, wiaservc!ServiceMain ---- */
typedef struct {
    ULONG EncryptionType, BlockSize, ExportableEncryptionType, KeySize, HeaderSize, PreferredCheckSum, Attributes;
    LPCWSTR Name;
    void *fns[10];
} T_CRYPTO_SYSTEM;

typedef struct {
    ULONG CheckSumType, CheckSumSize, Attributes;
    void *fns[6];
} T_CHECKSUM_FUNCTION;

typedef struct {
    ULONG Type, Attributes;
    void *GenerateRandomBits;
} T_RNG;

static void test_satellites(void *bad_ptr)
{
    HMODULE hcd = LoadLibraryA("cryptdll.dll");
    CHECK(hcd != NULL, "load cryptdll.dll");
    if (hcd) {
        LONG (WINAPI *pRegC)(const T_CRYPTO_SYSTEM *) = (void *)GetProcAddress(hcd, "CDRegisterCSystem");
        LONG (WINAPI *pLocC)(ULONG, T_CRYPTO_SYSTEM **) = (void *)GetProcAddress(hcd, "CDLocateCSystem");
        LONG (WINAPI *pRegS)(const T_CHECKSUM_FUNCTION *) = (void *)GetProcAddress(hcd, "CDRegisterCheckSum");
        LONG (WINAPI *pLocS)(ULONG, T_CHECKSUM_FUNCTION **) = (void *)GetProcAddress(hcd, "CDLocateCheckSum");
        LONG (WINAPI *pRegR)(const T_RNG *) = (void *)GetProcAddress(hcd, "CDRegisterRng");
        LONG (WINAPI *pLocR)(ULONG, T_RNG **) = (void *)GetProcAddress(hcd, "CDLocateRng");
        CHECK(pRegC && pLocC && pRegS && pLocS && pRegR && pLocR, "cryptdll exports");
        if (pRegC && pLocC && pRegS && pLocS && pRegR && pLocR) {
            T_CRYPTO_SYSTEM cs; memset(&cs, 0, sizeof(cs)); cs.EncryptionType = 0x7101; cs.KeySize = 32;
            T_CRYPTO_SYSTEM *out_cs = NULL;
            CHECK(pRegC(&cs) == 0, "CDRegisterCSystem ok");
            CHECK(pLocC(0x7101, &out_cs) == 0 && out_cs && out_cs->KeySize == 32, "CDLocateCSystem custom");
            CHECK(pRegC((const T_CRYPTO_SYSTEM *)bad_ptr) == (LONG)0xC000000D, "CDRegisterCSystem bad ptr");

            T_CHECKSUM_FUNCTION cf; memset(&cf, 0, sizeof(cf)); cf.CheckSumType = 0x7102; cf.CheckSumSize = 16;
            T_CHECKSUM_FUNCTION *out_cf = NULL;
            CHECK(pRegS(&cf) == 0, "CDRegisterCheckSum ok");
            CHECK(pLocS(0x7102, &out_cf) == 0 && out_cf && out_cf->CheckSumSize == 16, "CDLocateCheckSum custom");
            CHECK(pRegS((const T_CHECKSUM_FUNCTION *)bad_ptr) == (LONG)0xC000000D, "CDRegisterCheckSum bad ptr");

            T_RNG rn; memset(&rn, 0, sizeof(rn)); rn.Type = 0x7103; rn.Attributes = 7;
            T_RNG *out_rn = NULL;
            CHECK(pRegR(&rn) == 0, "CDRegisterRng ok");
            CHECK(pLocR(0x7103, &out_rn) == 0 && out_rn && out_rn->Attributes == 7, "CDLocateRng custom");
            CHECK(pRegR((const T_RNG *)bad_ptr) == (LONG)0xC000000D, "CDRegisterRng bad ptr");
        }
    }

    HMODULE hnp = LoadLibraryA("ntprint.dll");
    CHECK(hnp != NULL, "load ntprint.dll");
    if (hnp) {
        HANDLE (WINAPI *pCreate)(DWORD, LPCWSTR) = (void *)GetProcAddress(hnp, "PSetupCreateMonitorInfo");
        void (WINAPI *pDestroy)(HANDLE) = (void *)GetProcAddress(hnp, "PSetupDestroyMonitorInfo");
        CHECK(pCreate && pDestroy, "ntprint exports");
        if (pCreate && pDestroy) {
            HANDLE mh = pCreate(0, NULL);
            CHECK(mh != NULL, "PSetupCreateMonitorInfo(NULL)");
            if (mh) pDestroy(mh);

            WCHAR bad_srv[400];
            for (int i = 0; i < 399; i++) bad_srv[i] = L'x';
            bad_srv[399] = 0;
            SetLastError(0);
            /* Previously hit 260 cap -> ERROR_INVALID_PARAMETER; now reaches name validation -> ERROR_INVALID_NAME */
            CHECK(pCreate(0, bad_srv) == NULL && GetLastError() == ERROR_INVALID_NAME,
                  "PSetupCreateMonitorInfo >260 err=%lu", (unsigned long)GetLastError());
            SetLastError(0);
            CHECK(pCreate(0, (LPCWSTR)bad_ptr) == NULL && GetLastError() == ERROR_INVALID_PARAMETER,
                  "PSetupCreateMonitorInfo bad ptr");
        }
    }

    HMODULE hwia = LoadLibraryA("wiaservc.dll");
#ifdef _WIN64
    CHECK(hwia != NULL, "load wiaservc.dll");
#else
    CHECK(hwia == NULL, "wiaservc.dll absent on i386 (Win11 x64-only)");
#endif
    if (hwia) {
        void (WINAPI *pSvc)(DWORD, LPWSTR *) = (void *)GetProcAddress(hwia, "ServiceMain");
        CHECK(pSvc != NULL, "wiaservc ServiceMain export");
        if (pSvc) {
            WCHAR long_svc[500];
            for (int i = 0; i < 499; i++) long_svc[i] = L'w';
            long_svc[499] = 0;
            LPWSTR argv[1] = { long_svc };
            pSvc(1, argv);
            pSvc(1, (LPWSTR *)bad_ptr);
        }
    }
}

/* ---- 7. perflib.cpp & p4_tail_w4.cpp (ATMGetGlyphListA/W) ---- */
static void test_perflib_and_atm(void *bad_ptr)
{
    HMODULE hadv = LoadLibraryA("advapi32.dll");
    if (hadv) {
        ULONG (WINAPI *pOpenQ)(LPCWSTR, HANDLE *) = (void *)GetProcAddress(hadv, "PerfOpenQueryHandle");
        CHECK(pOpenQ != NULL, "PerfOpenQueryHandle export");
        if (pOpenQ) {
            WCHAR long_host[1500];
            for (int i = 0; i < 1499; i++) long_host[i] = L'h';
            long_host[1499] = 0;
            HANDLE q = NULL;
            /* Previously hit 1024 cap -> ERROR_NOACCESS; now reaches host check -> RPC_S_SERVER_UNAVAILABLE (1722) */
            ULONG rc = pOpenQ(long_host, &q);
            CHECK(rc == 1722u, "PerfOpenQueryHandle >1024 rc=%lu", (unsigned long)rc);
            rc = pOpenQ((LPCWSTR)bad_ptr, &q);
            CHECK(rc == ERROR_NOACCESS, "PerfOpenQueryHandle bad ptr rc=%lu", (unsigned long)rc);
        }
    }

    HMODULE hatm = LoadLibraryA("atmlib.dll");
    CHECK(hatm != NULL, "load atmlib.dll");
    if (hatm) {
        int (WINAPI *pGlyphA)(HDC, LPCSTR, int, LPSTR, int) = (void *)GetProcAddress(hatm, "ATMGetGlyphListA");
        int (WINAPI *pGlyphW)(HDC, LPCWSTR, int, LPWSTR, int) = (void *)GetProcAddress(hatm, "ATMGetGlyphListW");
        CHECK(pGlyphA && pGlyphW, "atmlib exports");
        if (pGlyphA && pGlyphW) {
            char ma[1024]; memset(ma, 'M', sizeof(ma) - 1); ma[sizeof(ma) - 1] = 0;
            WCHAR mw[1024]; for (int i = 0; i < 1023; i++) mw[i] = L'M'; mw[1023] = 0;
            char out_a[64] = {0};
            WCHAR out_w[64] = {0};
            CHECK(pGlyphA(NULL, ma, 0, out_a, sizeof(out_a)) > 0, "ATMGetGlyphListA >512");
            CHECK(pGlyphW(NULL, mw, 0, out_w, 64) > 0, "ATMGetGlyphListW >512");
            CHECK(pGlyphA(NULL, (LPCSTR)bad_ptr, 0, out_a, sizeof(out_a)) < 0, "ATMGetGlyphListA bad ptr");
            CHECK(pGlyphW(NULL, (LPCWSTR)bad_ptr, 0, out_w, 64) < 0, "ATMGetGlyphListW bad ptr");
        }
    }
}

/* ---- 8. crypt32_ext.cpp (CertVerifyCTLUsage) & crypt_sip.cpp ---- */
typedef struct { DWORD cUsageIdentifier; LPSTR *rgpszUsageIdentifier; } T_CTL_USAGE;
typedef struct { DWORD cbData; BYTE *pbData; } T_CRYPTO_BLOB;
typedef struct { LPSTR pszObjId; T_CRYPTO_BLOB Parameters; } T_ALGID;
typedef struct {
    DWORD cbSize;
    GUID *pgSubjectType;
    HANDLE hFile;
    LPCWSTR pwsFileName;
    LPCWSTR pwsDisplayName;
    DWORD dwReserved1;
    DWORD dwIntVersion;
    ULONG_PTR hProv;
    T_ALGID DigestAlgorithm;
    DWORD dwFlags;
    DWORD dwEncodingType;
    DWORD dwReserved2;
    DWORD fdwCAPISettings;
    DWORD fdwSecuritySettings;
    DWORD dwIndex;
    DWORD dwUnionChoice;
    void *psFlat;
    void *pClientData;
} T_SIP_SUBJECTINFO;

typedef struct {
    struct { LPSTR pszObjId; T_CRYPTO_BLOB Value; } Data;
    T_ALGID DigestAlgorithm;
    T_CRYPTO_BLOB Digest;
} T_SIP_INDIRECT_DATA;

typedef struct {
    DWORD cbSize;
    DWORD dwError;
    DWORD dwFlags;
    void *ppCtl;
    DWORD dwCtlEntryIndex;
    void *ppSigner;
    DWORD dwSignerIndex;
} T_CTL_VERIFY_STATUS;

static void test_crypt_oid_limits(void *bad_ptr)
{
    HMODULE hc = LoadLibraryA("crypt32.dll");
    CHECK(hc != NULL, "load crypt32.dll");
    if (!hc) return;

    BOOL (WINAPI *pVerifyCTL)(DWORD, DWORD, void *, const T_CTL_USAGE *, DWORD, const void *, T_CTL_VERIFY_STATUS *) =
        (void *)GetProcAddress(hc, "CertVerifyCTLUsage");
    BOOL (WINAPI *pSipCreate)(T_SIP_SUBJECTINFO *, DWORD *, T_SIP_INDIRECT_DATA *) =
        (void *)GetProcAddress(hc, "CryptSIPCreateIndirectData");
    BOOL (WINAPI *pSipVerify)(T_SIP_SUBJECTINFO *, T_SIP_INDIRECT_DATA *) =
        (void *)GetProcAddress(hc, "CryptSIPVerifyIndirectData");
    BOOL (WINAPI *pSipSealed)(T_SIP_SUBJECTINFO *, const BYTE *, DWORD, BYTE *, DWORD *) =
        (void *)GetProcAddress(hc, "CryptSIPGetSealedDigest");
    CHECK(pVerifyCTL && pSipCreate && pSipVerify && pSipSealed, "crypt32/sip exports");

    char long_oid[700];
    memcpy(long_oid, "1.2.", 4);
    for (int i = 4; i < 699; i++) long_oid[i] = (i % 4 == 0) ? '.' : '9';
    long_oid[699] = 0;

    if (pVerifyCTL) {
        LPSTR oids[1] = { long_oid };
        T_CTL_USAGE usage = { 1, oids };
        T_CTL_VERIFY_STATUS st;
        memset(&st, 0, sizeof(st));
        st.cbSize = sizeof(st);
        DWORD dummy_subj = 0;
        SetLastError(0);
        BOOL ok = pVerifyCTL(1 /* X509_ASN_ENCODING */, 9999 /* invalid subj type */, &dummy_subj, &usage, 0, NULL, &st);
        DWORD err = GetLastError();
        /* Must get past OID reading (>512 chars!) instead of failing with E_INVALIDARG at OID read */
        CHECK(!ok && err != (DWORD)E_INVALIDARG, "CertVerifyCTLUsage >512 oid err=0x%lx", (unsigned long)err);

        oids[0] = (LPSTR)bad_ptr;
        SetLastError(0);
        ok = pVerifyCTL(1, 9999, &dummy_subj, &usage, 0, NULL, &st);
        CHECK(!ok && GetLastError() == (DWORD)E_INVALIDARG, "CertVerifyCTLUsage bad oid err=0x%lx", (unsigned long)GetLastError());
    }

    static GUID GUID_SIP_PE = { 0xc689aab8, 0x8e78, 0x11d0, { 0x8c, 0x47, 0x00, 0xc0, 0x4f, 0xc2, 0x95, 0xee } };
    if (pSipCreate && pSipVerify && pSipSealed) {
        T_SIP_SUBJECTINFO si;
        memset(&si, 0, sizeof(si));
        si.cbSize = sizeof(si);
        si.pgSubjectType = &GUID_SIP_PE;
        si.DigestAlgorithm.pszObjId = long_oid;
        DWORD cb = 0;
        SetLastError(0);
        /* Previously hit 256 cap -> ERROR_INVALID_PARAMETER; now reaches md_of_oid -> NTE_BAD_ALGID (0x80090008) */
        CHECK(!pSipCreate(&si, &cb, NULL) && GetLastError() == 0x80090008u,
              "CryptSIPCreateIndirectData >256 oid err=0x%lx", (unsigned long)GetLastError());

        BYTE dig[20] = { 1 };
        T_SIP_INDIRECT_DATA id;
        memset(&id, 0, sizeof(id));
        id.DigestAlgorithm.pszObjId = long_oid;
        id.Digest.cbData = sizeof(dig);
        id.Digest.pbData = dig;
        SetLastError(0);
        CHECK(!pSipVerify(&si, &id) && GetLastError() == 0x80090008u,
              "CryptSIPVerifyIndirectData >256 oid err=0x%lx", (unsigned long)GetLastError());

        DWORD pcb = 0;
        SetLastError(0);
        CHECK(!pSipSealed(&si, NULL, 0, NULL, &pcb) && GetLastError() == 0x80090008u,
              "CryptSIPGetSealedDigest >256 oid err=0x%lx", (unsigned long)GetLastError());

        si.DigestAlgorithm.pszObjId = (LPSTR)bad_ptr;
        SetLastError(0);
        CHECK(!pSipCreate(&si, &cb, NULL) && GetLastError() == ERROR_INVALID_PARAMETER,
              "CryptSIPCreateIndirectData bad oid err=%lu", (unsigned long)GetLastError());
        id.DigestAlgorithm.pszObjId = (LPSTR)bad_ptr;
        SetLastError(0);
        CHECK(!pSipVerify(&si, &id) && GetLastError() == ERROR_INVALID_PARAMETER,
              "CryptSIPVerifyIndirectData bad oid err=%lu", (unsigned long)GetLastError());
        SetLastError(0);
        CHECK(!pSipSealed(&si, NULL, 0, NULL, &pcb) && GetLastError() == ERROR_INVALID_PARAMETER,
              "CryptSIPGetSealedDigest bad oid err=%lu", (unsigned long)GetLastError());
    }
}

/* ---- 9. shlwapi_ext.cpp & p2_inst_ext.cpp: dynamic GetWindowsDirectoryW paths ---- */
static void test_win_dir_paths(void)
{
    WCHAR win_dir[512] = {0};
    UINT wn = GetWindowsDirectoryW(win_dir, 512);
    CHECK(wn > 0 && wn < 512, "GetWindowsDirectoryW wn=%u", wn);

    HMODULE hsh = LoadLibraryA("shlwapi.dll");
    CHECK(hsh != NULL, "load shlwapi.dll");
    if (hsh) {
        HRESULT (WINAPI *pWebW)(LPCWSTR, LPWSTR, DWORD) = (void *)GetProcAddress(hsh, "SHGetWebFolderFilePathW");
        HRESULT (WINAPI *pWebA)(LPCSTR, LPSTR, DWORD) = (void *)GetProcAddress(hsh, "SHGetWebFolderFilePathA");
        CHECK(pWebW && pWebA, "SHGetWebFolderFilePath exports");
        if (pWebW && pWebA) {
            WCHAR out_w[512] = {0};
            char out_a[512] = {0};
            CHECK(pWebW(L"test.htm", out_w, 512) == S_OK && wcsncmp(out_w, win_dir, wn) == 0 &&
                  wcsstr(out_w, L"\\Web\\test.htm") != NULL, "SHGetWebFolderFilePathW");
            CHECK(pWebA("test.htm", out_a, 512) == S_OK && strstr(out_a, "\\Web\\test.htm") != NULL,
                  "SHGetWebFolderFilePathA");
        }
    }

    /* Exercise mstask_tasks_dir via mstask.dll ITaskScheduler */
    static const GUID CLSID_TaskSched = { 0x148bd52a, 0xa2ab, 0x11ce, { 0xb1, 0x1f, 0x00, 0xaa, 0x00, 0x53, 0x05, 0x03 } };
    static const GUID IID_ITaskSched = { 0x148bd527, 0xa2ab, 0x11ce, { 0xb1, 0x1f, 0x00, 0xaa, 0x00, 0x53, 0x05, 0x03 } };
    typedef struct T_ITS T_ITS;
    typedef struct {
        HRESULT (WINAPI *QI)(T_ITS *, REFIID, void **);
        ULONG (WINAPI *AR)(T_ITS *);
        ULONG (WINAPI *Rel)(T_ITS *);
        HRESULT (WINAPI *SetTargetComputer)(T_ITS *, LPCWSTR);
        HRESULT (WINAPI *GetTargetComputer)(T_ITS *, LPWSTR *);
        HRESULT (WINAPI *Enum)(T_ITS *, void **);
    } T_ITSVtbl;
    struct T_ITS { const T_ITSVtbl *lpVtbl; };

    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    T_ITS *ts = NULL;
    if (CoCreateInstance(&CLSID_TaskSched, NULL, CLSCTX_INPROC_SERVER, &IID_ITaskSched, (void **)&ts) == S_OK && ts) {
        IUnknown *en = NULL;
        CHECK(ts->lpVtbl->Enum(ts, (void **)&en) == S_OK && en != NULL, "ITaskScheduler::Enum");
        if (en) IUnknown_Release(en);
        ts->lpVtbl->Rel(ts);
    }
    if (SUCCEEDED(hr)) CoUninitialize();
}

int main(void)
{
    void *bad_ptr = alloc_noaccess_page();
    void *ro_ptr = alloc_ro_page();
    CHECK(bad_ptr && ro_ptr, "alloc test pages");
    if (!bad_ptr || !ro_ptr) return 1;

    test_rtl_formats(bad_ptr, ro_ptr);
    test_dnsapi(bad_ptr);
    test_wmp_collection(bad_ptr, ro_ptr);
    test_authz(bad_ptr);
    test_nsi(bad_ptr);
    test_satellites(bad_ptr);
    test_perflib_and_atm(bad_ptr);
    test_crypt_oid_limits(bad_ptr);
    test_win_dir_paths();

    VirtualFree(bad_ptr, 0, MEM_RELEASE);
    VirtualFree(ro_ptr, 0, MEM_RELEASE);

    if (g_fail) {
        fprintf(stderr, "TEST_H67_P1_AV3_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H67_P1_AV3_1440 OK\n");
    return 0;
}
