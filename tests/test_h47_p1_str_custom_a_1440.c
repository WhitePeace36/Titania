/*
 * Regression tests for H47-SIB-02 (P1-B & P1-C custom two-pass guest string readers):
 *   - Single-pass fault safety (PAGE_NOACCESS / guard page)
 *   - Zero embedded-NUL corruption under racing guest writer thread
 *   - Normal, empty, and >64 KiB (uncapped) string handling across fixed DLLs:
 *     menu (user32), dnsapi, wer, shlwapi (SHPropertyBag_ReadStr/WriteStr/sub_name),
 *     shreg (SHRegOpenUSKeyA), odbccp32/odbc32, dwrite (locale_tag_at/peek_locale_tags),
 *     webauthn (probe_wstr), setupapi/devenum (safe_probe_wstr/astr).
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <oleauto.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

/* ---- Racing writer helper ---- */
typedef struct {
    volatile WCHAR *wslot;
    volatile char  *aslot;
    volatile LONG   stop;
} RaceCtx;

static DWORD WINAPI race_writer_w(LPVOID arg)
{
    RaceCtx *ctx = (RaceCtx *)arg;
    WCHAR vals[2] = { L'x', 0 };
    unsigned i = 0;
    while (!InterlockedCompareExchange(&ctx->stop, 0, 0)) {
        *ctx->wslot = vals[i & 1u];
        i++;
    }
    return 0;
}

static DWORD WINAPI race_writer_a(LPVOID arg)
{
    RaceCtx *ctx = (RaceCtx *)arg;
    char vals[2] = { 'x', 0 };
    unsigned i = 0;
    while (!InterlockedCompareExchange(&ctx->stop, 0, 0)) {
        *ctx->aslot = vals[i & 1u];
        i++;
    }
    return 0;
}

/* ---- 1. src/menu.cpp: copy_flags_text (AppendMenuW) ---- */
static void test_menu_copy_flags_text(void *noaccess_page)
{
    HMENU h = CreatePopupMenu();
    CHECK(h != NULL, "CreatePopupMenu");
    if (!h) return;

    /* Fault safety: unreadable LPCWSTR -> FALSE + ERROR_NOACCESS */
    SetLastError(0);
    BOOL ok = AppendMenuW(h, MF_STRING, 1, (LPCWSTR)noaccess_page);
    CHECK(!ok && GetLastError() == ERROR_NOACCESS,
          "AppendMenuW(NOACCESS) ok=%d le=%lu", ok, (unsigned long)GetLastError());

    /* Normal & empty strings */
    CHECK(AppendMenuW(h, MF_STRING, 2, L""), "AppendMenuW(empty)");
    CHECK(AppendMenuW(h, MF_STRING, 3, L"NormalItem"), "AppendMenuW(normal)");
    WCHAR got[64];
    memset(got, 0xCC, sizeof(got));
    int glen = GetMenuStringW(h, 3, got, 64, MF_BYCOMMAND);
    CHECK(glen == 10 && wcscmp(got, L"NormalItem") == 0,
          "GetMenuStringW normal len=%d", glen);

    /* Unbounded length > 65536 (previous artificial 65536 cap lifted) */
    const size_t kLong = 70000u;
    WCHAR *long_str = (WCHAR *)malloc((kLong + 1u) * sizeof(WCHAR));
    WCHAR *long_out = (WCHAR *)malloc((kLong + 2u) * sizeof(WCHAR));
    CHECK(long_str && long_out, "malloc 70000 WCHARs");
    if (long_str && long_out) {
        for (size_t i = 0; i < kLong; i++) long_str[i] = L'M';
        long_str[kLong] = 0;
        CHECK(AppendMenuW(h, MF_STRING, 4, long_str), "AppendMenuW(70000 chars)");
        int lgot = GetMenuStringW(h, 4, long_out, (int)(kLong + 2u), MF_BYCOMMAND);
        CHECK((size_t)lgot == kLong && long_out[0] == L'M' && long_out[kLong - 1] == L'M' && long_out[kLong] == 0,
              "GetMenuStringW(70000) got=%d", lgot);
    }
    free(long_str);
    free(long_out);

    /* Racing embedded-NUL test */
    WCHAR race_buf[48];
    for (int i = 0; i < 40; i++) race_buf[i] = L'x';
    race_buf[40] = 0;
    RaceCtx rctx = { &race_buf[10], NULL, 0 };
    HANDLE th = CreateThread(NULL, 0, race_writer_w, &rctx, 0, NULL);
    CHECK(th != NULL, "CreateThread menu race");
    int bad_nul = 0;
    for (int iter = 0; iter < 500; iter++) {
        CHECK(ModifyMenuW(h, 3, MF_BYCOMMAND | MF_STRING, 3, race_buf), "ModifyMenuW race");
        WCHAR rbuf[64];
        memset(rbuf, 0xAA, sizeof(rbuf));
        int rlen = GetMenuStringW(h, 3, rbuf, 64, MF_BYCOMMAND);
        if ((rlen != 10 && rlen != 40) || (int)wcslen(rbuf) != rlen) {
            bad_nul++;
            break;
        }
    }
    InterlockedExchange(&rctx.stop, 1);
    if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
    CHECK(bad_nul == 0, "menu ModifyMenuW racing writer embedded-NUL count=%d", bad_nul);

    DestroyMenu(h);
}

/* ---- 2. src/dnsapi.cpp: DnsWriteQuestionToBuffer_{W,UTF8}, read_dns_input_str ---- */
typedef BOOL  (WINAPI *pDnsWriteQuestionToBuffer_W)(void *, DWORD *, LPCWSTR, WORD, WORD, BOOL);
typedef BOOL  (WINAPI *pDnsWriteQuestionToBuffer_UTF8)(void *, DWORD *, LPCSTR, WORD, WORD, BOOL);
typedef DWORD (WINAPI *pDnsCopyStringEx)(void *, const void *, DWORD, int, int);

static void test_dnsapi_readers(void *noaccess_page)
{
    HMODULE dns = LoadLibraryA("dnsapi.dll");
    CHECK(dns != NULL, "LoadLibraryA(dnsapi.dll)");
    if (!dns) return;

    pDnsWriteQuestionToBuffer_W fQ_W =
        (pDnsWriteQuestionToBuffer_W)(void *)GetProcAddress(dns, "DnsWriteQuestionToBuffer_W");
    pDnsWriteQuestionToBuffer_UTF8 fQ_8 =
        (pDnsWriteQuestionToBuffer_UTF8)(void *)GetProcAddress(dns, "DnsWriteQuestionToBuffer_UTF8");
    pDnsCopyStringEx fCopyEx =
        (pDnsCopyStringEx)(void *)GetProcAddress(dns, "DnsCopyStringEx");
    CHECK(fQ_W && fQ_8 && fCopyEx, "dnsapi exports");
    if (!fQ_W || !fQ_8 || !fCopyEx) return;

    /* Fault safety */
    BYTE qbuf[1536];
    DWORD qsz = sizeof(qbuf);
    SetLastError(0);
    CHECK(!fQ_W(qbuf, &qsz, (LPCWSTR)noaccess_page, 1, 1, TRUE) && GetLastError() == ERROR_INVALID_PARAMETER,
          "DnsWriteQuestionToBuffer_W(NOACCESS) le=%lu", (unsigned long)GetLastError());

    qsz = sizeof(qbuf);
    SetLastError(0);
    CHECK(!fQ_8(qbuf, &qsz, (LPCSTR)noaccess_page, 1, 1, TRUE) && GetLastError() == ERROR_INVALID_PARAMETER,
          "DnsWriteQuestionToBuffer_UTF8(NOACCESS) le=%lu", (unsigned long)GetLastError());

    /* Too long (>= 1024) -> ERROR_INVALID_NAME (123) */
    WCHAR long_w[1100];
    char  long_a[1100];
    for (int i = 0; i < 1099; i++) { long_w[i] = L'a'; long_a[i] = 'a'; }
    long_w[1099] = 0;
    long_a[1099] = 0;
    qsz = sizeof(qbuf);
    SetLastError(0);
    CHECK(!fQ_W(qbuf, &qsz, long_w, 1, 1, TRUE) && GetLastError() == ERROR_INVALID_NAME,
          "DnsWriteQuestionToBuffer_W(long) le=%lu", (unsigned long)GetLastError());
    qsz = sizeof(qbuf);
    SetLastError(0);
    CHECK(!fQ_8(qbuf, &qsz, long_a, 1, 1, TRUE) && GetLastError() == ERROR_INVALID_NAME,
          "DnsWriteQuestionToBuffer_UTF8(long) le=%lu", (unsigned long)GetLastError());

    /* Normal & empty */
    qsz = sizeof(qbuf);
    CHECK(fQ_W(qbuf, &qsz, L"example.com", 1, 0x1234, TRUE) && qsz > 12, "DnsWriteQuestionToBuffer_W normal");
    qsz = sizeof(qbuf);
    CHECK(fQ_8(qbuf, &qsz, "example.com", 1, 0x1234, TRUE) && qsz > 12, "DnsWriteQuestionToBuffer_UTF8 normal");
    qsz = sizeof(qbuf);
    SetLastError(0);
    CHECK(fQ_W(qbuf, &qsz, L"", 1, 0x1234, TRUE) && GetLastError() == ERROR_INVALID_PARAMETER,
          "DnsWriteQuestionToBuffer_W empty le=%lu", (unsigned long)GetLastError());

    /* DnsCopyStringEx: read_dns_input_str (CS_UNICODE=1, CS_UTF8=2) */
    BYTE *two = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(two != NULL, "VirtualAlloc 2 pages for dnsapi");
    if (two) {
        DWORD oldp = 0;
        CHECK(VirtualProtect(two + 4096, 4096, PAGE_NOACCESS, &oldp), "protect second page NOACCESS");
        /* Place "abc\0" at the end of page 0 right before unmapped page 1; cch=500 must stop at NUL without faulting */
        WCHAR *tail_w = (WCHAR *)(two + 4096 - 4 * sizeof(WCHAR));
        tail_w[0] = L'a'; tail_w[1] = L'b'; tail_w[2] = L'c'; tail_w[3] = 0;
        WCHAR out_w[64];
        memset(out_w, 0xCC, sizeof(out_w));
        DWORD nb = fCopyEx(out_w, tail_w, 500, 1 /* CS_UNICODE */, 1 /* CS_UNICODE */);
        CHECK(nb == 6 && wcscmp(out_w, L"abc") == 0, "DnsCopyStringEx(W, cch=500 before NOACCESS) nb=%lu", (unsigned long)nb);

        /* Unterminated counted buffer (cch=3, no NUL before NOACCESS) */
        WCHAR *unterm_w = (WCHAR *)(two + 4096 - 3 * sizeof(WCHAR));
        unterm_w[0] = L'x'; unterm_w[1] = L'y'; unterm_w[2] = L'z';
        memset(out_w, 0xCC, sizeof(out_w));
        nb = fCopyEx(out_w, unterm_w, 3, 1, 1);
        CHECK(nb == 6 && wcscmp(out_w, L"xyz") == 0, "DnsCopyStringEx(W, unterminated cch=3) nb=%lu", (unsigned long)nb);

        /* Same for UTF8 (CS_UTF8=2) */
        char *tail_a = (char *)(two + 4096 - 4);
        tail_a[0] = 'd'; tail_a[1] = 'n'; tail_a[2] = 's'; tail_a[3] = 0;
        char out_a[64];
        memset(out_a, 0xCC, sizeof(out_a));
        nb = fCopyEx(out_a, tail_a, 500, 2 /* CS_UTF8 */, 2 /* CS_UTF8 */);
        CHECK(nb == 3 && strcmp(out_a, "dns") == 0, "DnsCopyStringEx(UTF8, cch=500 before NOACCESS) nb=%lu", (unsigned long)nb);

        char *unterm_a = (char *)(two + 4096 - 3);
        unterm_a[0] = 'p'; unterm_a[1] = 'q'; unterm_a[2] = 'r';
        memset(out_a, 0xCC, sizeof(out_a));
        nb = fCopyEx(out_a, unterm_a, 3, 2, 2);
        CHECK(nb == 3 && strcmp(out_a, "pqr") == 0, "DnsCopyStringEx(UTF8, unterminated cch=3) nb=%lu", (unsigned long)nb);

        VirtualFree(two, 0, MEM_RELEASE);
    }

    /* Racing embedded-NUL test on DnsCopyStringEx (cch=0, UTF-8) */
    char race_a[48];
    memset(race_a, 'x', 40);
    race_a[40] = 0;
    RaceCtx rctx = { NULL, &race_a[12], 0 };
    HANDLE th = CreateThread(NULL, 0, race_writer_a, &rctx, 0, NULL);
    int bad = 0;
    for (int i = 0; i < 600; i++) {
        char dst[64];
        memset(dst, 0xAA, sizeof(dst));
        DWORD n = fCopyEx(dst, race_a, 0, 2, 2);
        if ((n != 12 && n != 40) || strlen(dst) != n) {
            bad++;
            break;
        }
    }
    InterlockedExchange(&rctx.stop, 1);
    if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
    CHECK(bad == 0, "DnsCopyStringEx racing UTF-8 embedded-NUL count=%d", bad);
}

/* ---- 3. src/wer.cpp: read_guest_wstr (WerReportCreate / WerReportSetParameter) ---- */
typedef HRESULT (WINAPI *pWerReportCreate)(PCWSTR, DWORD, void *, HANDLE *);
typedef HRESULT (WINAPI *pWerReportSetParameter)(HANDLE, DWORD, PCWSTR, PCWSTR);
typedef HRESULT (WINAPI *pWerReportCloseHandle)(HANDLE);

static void test_wer_read_guest_wstr(void *noaccess_page)
{
    HMODULE wer = LoadLibraryA("wer.dll");
    CHECK(wer != NULL, "LoadLibraryA(wer.dll)");
    if (!wer) return;

    pWerReportCreate fCreate = (pWerReportCreate)(void *)GetProcAddress(wer, "WerReportCreate");
    pWerReportSetParameter fSetParam = (pWerReportSetParameter)(void *)GetProcAddress(wer, "WerReportSetParameter");
    pWerReportCloseHandle fClose = (pWerReportCloseHandle)(void *)GetProcAddress(wer, "WerReportCloseHandle");
    CHECK(fCreate && fSetParam && fClose, "wer exports");
    if (!fCreate || !fSetParam || !fClose) return;

    HANDLE hRep = NULL;
    CHECK(fCreate((PCWSTR)noaccess_page, 2, NULL, &hRep) == E_INVALIDARG, "WerReportCreate(NOACCESS)");
    CHECK(SUCCEEDED(fCreate(L"H47TestEvent", 2, NULL, &hRep)) && hRep != NULL, "WerReportCreate(normal)");
    if (!hRep) return;

    /* Unreadable param value -> E_INVALIDARG */
    CHECK(fSetParam(hRep, 0, L"P0", (PCWSTR)noaccess_page) == E_INVALIDARG, "WerReportSetParameter(NOACCESS val)");
    /* Exceeded param value (> 260 chars) -> WER_E_LENGTH_EXCEEDED (0x80070503) */
    WCHAR over_val[300];
    for (int i = 0; i < 299; i++) over_val[i] = L'V';
    over_val[299] = 0;
    HRESULT hr = fSetParam(hRep, 0, L"P0", over_val);
    CHECK(hr == (HRESULT)0x80070503u, "WerReportSetParameter(too long) hr=0x%08lx", (unsigned long)hr);

    /* Normal param */
    CHECK(SUCCEEDED(fSetParam(hRep, 0, L"Param0", L"Value0")), "WerReportSetParameter(normal)");
    fClose(hRep);
}

/* ---- 4. src/shlwapi_com.cpp: sub_name & SHPropertyBag_ReadStr ---- */
typedef struct FakePropBag FakePropBag;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(FakePropBag *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(FakePropBag *);
    ULONG   (WINAPI *Release)(FakePropBag *);
    HRESULT (WINAPI *Read)(FakePropBag *, LPCOLESTR, VARIANT *, IUnknown *);
    HRESULT (WINAPI *Write)(FakePropBag *, LPCOLESTR, VARIANT *);
} FakePropBagVtbl;

struct FakePropBag {
    const FakePropBagVtbl *vtbl;
    WCHAR last_name[260];
    BSTR  ret_bstr;
    int   bad_suffix;
};

static HRESULT WINAPI pb_qi(FakePropBag *self, REFIID riid, void **ppv)
{
    (void)riid;
    *ppv = self;
    return S_OK;
}
static ULONG WINAPI pb_addref(FakePropBag *self) { (void)self; return 2; }
static ULONG WINAPI pb_release(FakePropBag *self) { (void)self; return 1; }
static HRESULT WINAPI pb_read(FakePropBag *self, LPCOLESTR name, VARIANT *v, IUnknown *errlog)
{
    (void)errlog;
    if (name) {
        wcsncpy(self->last_name, name, 259);
        self->last_name[259] = 0;
    }
    v->vt = VT_BSTR;
    v->bstrVal = self->ret_bstr ? SysAllocString(self->ret_bstr) : NULL;
    return S_OK;
}
static HRESULT WINAPI pb_write(FakePropBag *self, LPCOLESTR name, VARIANT *v)
{
    (void)v;
    if (name) {
        size_t len = wcslen(name);
        /* SHPropertyBag_WritePOINTL always writes name+".x" and name+".y" */
        if (len < 2 || name[len - 2] != L'.' || (name[len - 1] != L'x' && name[len - 1] != L'y'))
            self->bad_suffix++;
        wcsncpy(self->last_name, name, 259);
        self->last_name[259] = 0;
    }
    return S_OK;
}

static const FakePropBagVtbl g_pb_vtbl = { pb_qi, pb_addref, pb_release, pb_read, pb_write };

typedef HRESULT (WINAPI *pSHPropertyBag_ReadStr)(IUnknown *, LPCWSTR, LPWSTR, int);
typedef HRESULT (WINAPI *pSHPropertyBag_WritePOINTL)(IUnknown *, LPCWSTR, const POINTL *);

static void test_shlwapi_propbag(void *noaccess_page)
{
    HMODULE shlw = LoadLibraryA("shlwapi.dll");
    CHECK(shlw != NULL, "LoadLibraryA(shlwapi.dll)");
    if (!shlw) return;

    pSHPropertyBag_ReadStr fReadStr = (pSHPropertyBag_ReadStr)(void *)GetProcAddress(shlw, (LPCSTR)(uintptr_t)494);
    pSHPropertyBag_WritePOINTL fWritePt = (pSHPropertyBag_WritePOINTL)(void *)GetProcAddress(shlw, (LPCSTR)(uintptr_t)522);
    CHECK(fReadStr && fWritePt, "shlwapi propbag ordinals 494/522");
    if (!fReadStr || !fWritePt) return;

    FakePropBag bag;
    memset(&bag, 0, sizeof(bag));
    bag.vtbl = &g_pb_vtbl;
    bag.ret_bstr = SysAllocString(L"HelloPropBag");

    WCHAR out[32];
    memset(out, 0xCC, sizeof(out));
    HRESULT hr = fReadStr((IUnknown *)&bag, L"MyKey", out, 32);
    CHECK(SUCCEEDED(hr) && wcscmp(out, L"HelloPropBag") == 0, "SHPropertyBag_ReadStr normal hr=0x%08lx", (unsigned long)hr);

    /* sub_name fault safety on unreadable name */
    POINTL pt = { 10, 20 };
    hr = fWritePt((IUnknown *)&bag, (LPCWSTR)noaccess_page, &pt);
    CHECK(FAILED(hr), "SHPropertyBag_WritePOINTL(NOACCESS) hr=0x%08lx", (unsigned long)hr);

    /* sub_name racing embedded-NUL test: suffix ".x"/".y" must NEVER be dropped! */
    WCHAR rname[48];
    for (int i = 0; i < 30; i++) rname[i] = L'k';
    rname[30] = 0;
    RaceCtx rctx = { &rname[8], NULL, 0 };
    HANDLE th = CreateThread(NULL, 0, race_writer_w, &rctx, 0, NULL);
    for (int i = 0; i < 500; i++) {
        hr = fWritePt((IUnknown *)&bag, rname, &pt);
        CHECK(SUCCEEDED(hr), "WritePOINTL race hr=0x%08lx", (unsigned long)hr);
    }
    InterlockedExchange(&rctx.stop, 1);
    if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
    CHECK(bag.bad_suffix == 0, "shlwapi sub_name dropped suffix count=%d", bag.bad_suffix);

    SysFreeString(bag.ret_bstr);
}

/* ---- 5. src/shreg.cpp: read_astr_u16 (SHRegOpenUSKeyA) ---- */
typedef LONG (WINAPI *pSHRegOpenUSKeyA)(LPCSTR, REGSAM, HANDLE, HANDLE *, BOOL);
typedef LONG (WINAPI *pSHRegCloseUSKey)(HANDLE);

static void test_shreg_read_astr_u16(void *noaccess_page)
{
    HMODULE shlw = LoadLibraryA("shlwapi.dll");
    pSHRegOpenUSKeyA fOpen = shlw ? (pSHRegOpenUSKeyA)(void *)GetProcAddress(shlw, "SHRegOpenUSKeyA") : NULL;
    pSHRegCloseUSKey fClose = shlw ? (pSHRegCloseUSKey)(void *)GetProcAddress(shlw, "SHRegCloseUSKey") : NULL;
    CHECK(fOpen && fClose, "SHRegOpenUSKeyA/CloseUSKey exports");
    if (!fOpen || !fClose) return;

    HANDLE hk = NULL;
    LONG rc = fOpen((LPCSTR)noaccess_page, KEY_READ, NULL, &hk, FALSE);
    CHECK(rc == ERROR_INVALID_PARAMETER, "SHRegOpenUSKeyA(NOACCESS) rc=%ld", (long)rc);

    rc = fOpen("Software", KEY_READ, NULL, &hk, FALSE);
    CHECK(rc == ERROR_SUCCESS && hk != NULL, "SHRegOpenUSKeyA(Software) rc=%ld", (long)rc);
    if (hk) fClose(hk);
}

/* ---- 6. src/odbc32.cpp: read_guest_multi_{w,a}str (SQLConfigDataSource{W,A}) ---- */
typedef BOOL (WINAPI *pSQLConfigDataSourceW)(HWND, WORD, LPCWSTR, LPCWSTR);
typedef BOOL (WINAPI *pSQLConfigDataSourceA)(HWND, WORD, LPCSTR, LPCSTR);

static void test_odbc32_readers(void *noaccess_page)
{
    HMODULE odbccp = LoadLibraryA("odbccp32.dll");
    CHECK(odbccp != NULL, "LoadLibraryA(odbccp32.dll)");
    if (!odbccp) return;

    pSQLConfigDataSourceW fCfgW = (pSQLConfigDataSourceW)(void *)GetProcAddress(odbccp, "SQLConfigDataSourceW");
    pSQLConfigDataSourceA fCfgA = (pSQLConfigDataSourceA)(void *)GetProcAddress(odbccp, "SQLConfigDataSource");
    CHECK(fCfgW && fCfgA, "odbccp32 SQLConfigDataSource exports");
    if (!fCfgW || !fCfgA) return;

    /* Unreadable multi-sz attributes -> FALSE (no crash) */
    CHECK(!fCfgW(NULL, 1 /* ODBC_ADD_DSN */, L"SQL Server", (LPCWSTR)noaccess_page),
          "SQLConfigDataSourceW(NOACCESS attrs)");
    CHECK(!fCfgA(NULL, 1 /* ODBC_ADD_DSN */, "SQL Server", (LPCSTR)noaccess_page),
          "SQLConfigDataSourceA(NOACCESS attrs)");

    /* Valid multi-sz add + remove */
    static const WCHAR attrs_w[] = L"DSN=H47TestDsnW\0Server=localhost\0";
    CHECK(fCfgW(NULL, 1 /* ODBC_ADD_DSN */, L"SQL Server", attrs_w), "SQLConfigDataSourceW(add)");
    static const WCHAR rm_w[] = L"DSN=H47TestDsnW\0";
    CHECK(fCfgW(NULL, 3 /* ODBC_REMOVE_DSN */, L"SQL Server", rm_w), "SQLConfigDataSourceW(remove)");

    static const char attrs_a[] = "DSN=H47TestDsnA\0Server=localhost\0";
    CHECK(fCfgA(NULL, 1 /* ODBC_ADD_DSN */, "SQL Server", attrs_a), "SQLConfigDataSourceA(add)");
    static const char rm_a[] = "DSN=H47TestDsnA\0";
    CHECK(fCfgA(NULL, 3 /* ODBC_REMOVE_DSN */, "SQL Server", rm_a), "SQLConfigDataSourceA(remove)");
}

/* ---- 7. src/webauthn.cpp: probe_wstr (WebAuthNAuthenticatorGetAssertion) ---- */
typedef HRESULT (WINAPI *pWebAuthNAuthenticatorGetAssertion)(HWND, LPCWSTR, const void *, const void *, void **);

static void test_webauthn_probe_wstr(void *noaccess_page)
{
    HMODULE wa = LoadLibraryA("webauthn.dll");
    pWebAuthNAuthenticatorGetAssertion fAssert = wa
        ? (pWebAuthNAuthenticatorGetAssertion)(void *)GetProcAddress(wa, "WebAuthNAuthenticatorGetAssertion")
        : NULL;
    CHECK(fAssert != NULL, "WebAuthNAuthenticatorGetAssertion export");
    if (!fAssert) return;

    void *out = NULL;
    /* Unreadable pwszRpId -> HRESULT_FROM_WIN32(ERROR_NOACCESS) = 0x800703E6 */
    HRESULT hr = fAssert(NULL, (LPCWSTR)noaccess_page, NULL, NULL, &out);
    CHECK(hr == (HRESULT)0x800703E6u, "WebAuthN(NOACCESS rpId) hr=0x%08lx want 0x800703E6", (unsigned long)hr);

    /* Too-long pwszRpId (> 255 chars) -> NTE_INVALID_PARAMETER = 0x80090027 (NOT HR_NOACCESS!) */
    WCHAR long_rp[300];
    for (int i = 0; i < 299; i++) long_rp[i] = L'r';
    long_rp[299] = 0;
    hr = fAssert(NULL, long_rp, NULL, NULL, &out);
    CHECK(hr == (HRESULT)0x80090027u, "WebAuthN(too-long rpId) hr=0x%08lx want 0x80090027", (unsigned long)hr);

    /* Empty required pwszRpId -> NTE_INVALID_PARAMETER = 0x80090027 */
    hr = fAssert(NULL, L"", NULL, NULL, &out);
    CHECK(hr == (HRESULT)0x80090027u, "WebAuthN(empty rpId) hr=0x%08lx want 0x80090027", (unsigned long)hr);
}

/* ---- 8. src/devenum.cpp: safe_probe_wstr / safe_probe_astr ---- */
typedef struct {
    DWORD     cbSize;
    void     *ImageList;
    ULONG_PTR Reserved;
} SP_CLASSIMAGELIST_DATA_;
typedef BOOL (WINAPI *pSetupDiGetClassImageListExW)(SP_CLASSIMAGELIST_DATA_ *, LPCWSTR, void *);
typedef BOOL (WINAPI *pSetupDiGetClassImageListExA)(SP_CLASSIMAGELIST_DATA_ *, LPCSTR, void *);
typedef BOOL (WINAPI *pSetupDiDestroyClassImageList)(SP_CLASSIMAGELIST_DATA_ *);

static void test_devenum_safe_probe(void *noaccess_page)
{
    HMODULE sa = LoadLibraryA("setupapi.dll");
    pSetupDiGetClassImageListExW fW = sa ? (pSetupDiGetClassImageListExW)(void *)GetProcAddress(sa, "SetupDiGetClassImageListExW") : NULL;
    pSetupDiGetClassImageListExA fA = sa ? (pSetupDiGetClassImageListExA)(void *)GetProcAddress(sa, "SetupDiGetClassImageListExA") : NULL;
    pSetupDiDestroyClassImageList fD = sa ? (pSetupDiDestroyClassImageList)(void *)GetProcAddress(sa, "SetupDiDestroyClassImageList") : NULL;
    CHECK(fW && fA && fD, "setupapi SetupDiGetClassImageListEx exports");
    if (!fW || !fA || !fD) return;

    SP_CLASSIMAGELIST_DATA_ d;
    memset(&d, 0, sizeof(d));
    d.cbSize = sizeof(d);
    SetLastError(0);
    CHECK(!fW(&d, (LPCWSTR)noaccess_page, NULL) && GetLastError() == ERROR_INVALID_USER_BUFFER,
          "SetupDiGetClassImageListExW(NOACCESS) le=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!fA(&d, (LPCSTR)noaccess_page, NULL) && GetLastError() == ERROR_INVALID_USER_BUFFER,
          "SetupDiGetClassImageListExA(NOACCESS) le=%lu", (unsigned long)GetLastError());

    if (fW(&d, L"", NULL)) fD(&d);
    memset(&d, 0, sizeof(d));
    d.cbSize = sizeof(d);
    if (fA(&d, "", NULL)) fD(&d);
}

/* ---- 9. src/dwrite_text.cpp (locale_tag_at) & src/dwrite_analysis.cpp (peek_locale_tags) ---- */
typedef struct DwSrc DwSrc;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(DwSrc *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(DwSrc *);
    ULONG   (WINAPI *Release)(DwSrc *);
    HRESULT (WINAPI *GetTextAtPosition)(DwSrc *, UINT32, const WCHAR **, UINT32 *);
    HRESULT (WINAPI *GetTextBeforePosition)(DwSrc *, UINT32, const WCHAR **, UINT32 *);
    int     (WINAPI *GetParagraphReadingDirection)(DwSrc *);
    HRESULT (WINAPI *GetLocaleName)(DwSrc *, UINT32, UINT32 *, const WCHAR **);
    HRESULT (WINAPI *GetNumberSubstitution)(DwSrc *, UINT32, UINT32 *, void **);
} DwSrcVtbl;

struct DwSrc {
    const DwSrcVtbl *vtbl;
    const WCHAR *text;
    UINT32       len;
    const WCHAR *locale;
};

static HRESULT WINAPI dwsrc_qi(DwSrc *s, REFIID r, void **p) { (void)r; *p = s; return S_OK; }
static ULONG   WINAPI dwsrc_ar(DwSrc *s) { (void)s; return 2; }
static ULONG   WINAPI dwsrc_rl(DwSrc *s) { (void)s; return 1; }
static HRESULT WINAPI dwsrc_gt(DwSrc *s, UINT32 pos, const WCHAR **t, UINT32 *n)
{
    if (pos >= s->len) { *t = NULL; *n = 0; return S_OK; }
    *t = s->text + pos;
    *n = s->len - pos;
    return S_OK;
}
static HRESULT WINAPI dwsrc_gb(DwSrc *s, UINT32 pos, const WCHAR **t, UINT32 *n)
{
    if (!pos) { *t = NULL; *n = 0; return S_OK; }
    *t = s->text;
    *n = pos <= s->len ? pos : s->len;
    return S_OK;
}
static int     WINAPI dwsrc_dir(DwSrc *s) { (void)s; return 0; }
static HRESULT WINAPI dwsrc_loc(DwSrc *s, UINT32 pos, UINT32 *n, const WCHAR **l)
{
    *n = pos < s->len ? s->len - pos : 0;
    *l = s->locale;
    return S_OK;
}
static HRESULT WINAPI dwsrc_num(DwSrc *s, UINT32 pos, UINT32 *n, void **sub)
{
    *n = pos < s->len ? s->len - pos : 0;
    *sub = NULL;
    return S_OK;
}
static const DwSrcVtbl g_dwsrc_vtbl = {
    dwsrc_qi, dwsrc_ar, dwsrc_rl, dwsrc_gt, dwsrc_gb, dwsrc_dir, dwsrc_loc, dwsrc_num
};

typedef struct DwSink DwSink;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(DwSink *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(DwSink *);
    ULONG   (WINAPI *Release)(DwSink *);
    HRESULT (WINAPI *SetScriptAnalysis)(DwSink *, UINT32, UINT32, const void *);
    HRESULT (WINAPI *SetLineBreakpoints)(DwSink *, UINT32, UINT32, const void *);
    HRESULT (WINAPI *SetBidiLevel)(DwSink *, UINT32, UINT32, UINT8, UINT8);
    HRESULT (WINAPI *SetNumberSubstitution)(DwSink *, UINT32, UINT32, void *);
} DwSinkVtbl;

struct DwSink {
    const DwSinkVtbl *vtbl;
    int bp_calls;
};

static HRESULT WINAPI dwsink_qi(DwSink *s, REFIID r, void **p) { (void)r; *p = s; return S_OK; }
static ULONG   WINAPI dwsink_ar(DwSink *s) { (void)s; return 2; }
static ULONG   WINAPI dwsink_rl(DwSink *s) { (void)s; return 1; }
static HRESULT WINAPI dwsink_sa(DwSink *s, UINT32 a, UINT32 b, const void *c) { (void)s; (void)a; (void)b; (void)c; return S_OK; }
static HRESULT WINAPI dwsink_bp(DwSink *s, UINT32 a, UINT32 b, const void *c) { (void)a; (void)b; (void)c; s->bp_calls++; return S_OK; }
static HRESULT WINAPI dwsink_bd(DwSink *s, UINT32 a, UINT32 b, UINT8 c, UINT8 d) { (void)s; (void)a; (void)b; (void)c; (void)d; return S_OK; }
static HRESULT WINAPI dwsink_ns(DwSink *s, UINT32 a, UINT32 b, void *c) { (void)s; (void)a; (void)b; (void)c; return S_OK; }
static const DwSinkVtbl g_dwsink_vtbl = {
    dwsink_qi, dwsink_ar, dwsink_rl, dwsink_sa, dwsink_bp, dwsink_bd, dwsink_ns
};

typedef HRESULT (WINAPI *pDWriteCreateFactory)(int, REFIID, void **);

static void test_dwrite_locale_readers(void *noaccess_page)
{
    HMODULE dw = LoadLibraryA("dwrite.dll");
    pDWriteCreateFactory fCreate = dw ? (pDWriteCreateFactory)(void *)GetProcAddress(dw, "DWriteCreateFactory") : NULL;
    CHECK(fCreate != NULL, "DWriteCreateFactory export");
    if (!fCreate) return;

    static const GUID kIID_IDWriteFactory =
        { 0xb859ee5au, 0xd838u, 0x4b5bu, { 0xa2, 0xe8, 0x1a, 0xdc, 0x7d, 0x93, 0xdb, 0x48 } };
    void *factory = NULL;
    HRESULT hr = fCreate(0 /* DWRITE_FACTORY_TYPE_SHARED */, &kIID_IDWriteFactory, &factory);
    CHECK(SUCCEEDED(hr) && factory != NULL, "DWriteCreateFactory hr=0x%08lx", (unsigned long)hr);
    if (FAILED(hr) || !factory) return;

    void **fvtbl = *(void ***)factory;
    typedef HRESULT (WINAPI *pCreateTextAnalyzer)(void *, void **);
    typedef ULONG   (WINAPI *pRelease)(void *);
    void *analyzer = NULL;
    hr = ((pCreateTextAnalyzer)fvtbl[21])(factory, &analyzer);
    CHECK(SUCCEEDED(hr) && analyzer != NULL, "CreateTextAnalyzer hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && analyzer) {
        void **avtbl = *(void ***)analyzer;
        typedef HRESULT (WINAPI *pAnalyzeLineBreakpoints)(void *, void *, UINT32, UINT32, void *);
        pAnalyzeLineBreakpoints fBP = (pAnalyzeLineBreakpoints)avtbl[6];

        DwSrc src = { &g_dwsrc_vtbl, L"Hello world", 11, (const WCHAR *)noaccess_page };
        DwSink sink = { &g_dwsink_vtbl, 0 };
        /* Unreadable locale pointer must not crash; locale_tag_at returns 0 and falls back cleanly */
        hr = fBP(analyzer, &src, 0, 11, &sink);
        CHECK(SUCCEEDED(hr) && sink.bp_calls > 0, "AnalyzeLineBreakpoints(NOACCESS locale) hr=0x%08lx", (unsigned long)hr);

        /* Racing locale writer on AnalyzeLineBreakpoints */
        WCHAR rloc[32];
        wcscpy(rloc, L"en-US-x-h47test");
        src.locale = rloc;
        RaceCtx rctx = { &rloc[5], NULL, 0 };
        HANDLE th = CreateThread(NULL, 0, race_writer_w, &rctx, 0, NULL);
        for (int i = 0; i < 200; i++) {
            hr = fBP(analyzer, &src, 0, 11, &sink);
            CHECK(SUCCEEDED(hr), "AnalyzeLineBreakpoints race hr=0x%08lx", (unsigned long)hr);
        }
        InterlockedExchange(&rctx.stop, 1);
        if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }

        ((pRelease)avtbl[2])(analyzer);
    }
    ((pRelease)fvtbl[2])(factory);
}

int main(void)
{
    void *noaccess = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    CHECK(noaccess != NULL, "VirtualAlloc PAGE_NOACCESS");
    if (!noaccess) return 1;

    test_menu_copy_flags_text(noaccess);
    test_dnsapi_readers(noaccess);
    test_wer_read_guest_wstr(noaccess);
    test_shlwapi_propbag(noaccess);
    test_shreg_read_astr_u16(noaccess);
    test_odbc32_readers(noaccess);
    test_webauthn_probe_wstr(noaccess);
    test_devenum_safe_probe(noaccess);
    test_dwrite_locale_readers(noaccess);

    VirtualFree(noaccess, 0, MEM_RELEASE);

    if (g_fails) {
        fprintf(stderr, "TEST_H47_P1_STR_CUSTOM_A_1440 FAILED (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_H47_P1_STR_CUSTOM_A_1440 OK\n");
    return 0;
}
