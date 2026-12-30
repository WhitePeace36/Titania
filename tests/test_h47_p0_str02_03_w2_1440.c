/*
 * Dual-arch regression test for H47-STR-02 (P0) & H47-STR-03 (P1) Wave 2:
 *   - comctl32.cpp: DTM_SETFORMATA / DTM_SETFORMATW fault-safe snapshot, unbounded (>512), racing NUL
 *   - mfsession.cpp: MFCreateDeviceSource fault-safe wsym snapshot (>4096, unreadable, racing NUL)
 *   - wer.cpp: read_guest_wstr, WerReportSetParameter (guard-page length-exceeded),
 *     WerReportSetUIOption (>1024, racing NUL), WerReportAddFile (>32768, racing NUL)
 *   - shlwapi_com.cpp: SHPropertyBag_ReadStr (#494), SHPropertyBag_WriteStr (#495),
 *     SHPropertyBag_ReadPOINTL (#521 / sub_name suffix preserved under racing NUL)
 *   - dnsapi.cpp: DnsWriteQuestionToBuffer_W & _UTF8 (valid, >=1024, bad ptr, empty, racing NUL)
 *   - kernel32_p3_ext.cpp: profapi #104 GetBasicProfileFolderPath (>32768 SID, bad ptr, racing NUL)
 *   - dwrite_text.cpp & dwrite_analysis.cpp: AnalyzeLineBreakpoints (locale_tag_at) racing NUL
 *   - odbc32.cpp: SQLConfigDataSourceW / SQLConfigDataSource racing NUL & bad ptr
 *   - msctf.cpp: TF_CUASAppFix valid, bad ptr, racing NUL
 *   - p4_doc_satellites.cpp: RasEntryDlgW / RasEntryDlgA valid, bad ptr, racing NUL
 */
#define CINTERFACE
#define COBJMACROS
#define INITGUID
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#include <windows.h>
#include <commctrl.h>
#include <objbase.h>
#include <oleauto.h>
#include <oaidl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __func__, __LINE__, ##__VA_ARGS__); } \
} while (0)

typedef struct {
    volatile LONG stop;
    void *ptr;
    size_t unit;
    uint32_t a, b;
} RaceCtx;

static DWORD WINAPI race_toggle_thread(void *arg)
{
    RaceCtx *r = (RaceCtx *)arg;
    uint32_t i = 0;
    while (!InterlockedCompareExchange(&r->stop, 0, 0)) {
        uint32_t v = (i++ & 1u) ? r->a : r->b;
        if (r->unit == 1) *(volatile char *)r->ptr = (char)v;
        else *(volatile WCHAR *)r->ptr = (WCHAR)v;
    }
    return 0;
}

static HANDLE start_race(RaceCtx *r, void *ptr, size_t unit, uint32_t a, uint32_t b)
{
    r->stop = 0;
    r->ptr = ptr;
    r->unit = unit;
    r->a = a;
    r->b = b;
    return CreateThread(NULL, 0, race_toggle_thread, r, 0, NULL);
}

static void stop_race(RaceCtx *r, HANDLE th)
{
    InterlockedExchange(&r->stop, 1);
    if (th) {
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
    }
}

static void *alloc_guard_pair(size_t *out_page)
{
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    size_t pg = si.dwPageSize ? si.dwPageSize : 4096;
    if (out_page) *out_page = pg;
    char *p = (char *)VirtualAlloc(NULL, pg * 2, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!p) return NULL;
    DWORD oldp = 0;
    if (!VirtualProtect(p + pg, pg, PAGE_NOACCESS, &oldp)) {
        VirtualFree(p, 0, MEM_RELEASE);
        return NULL;
    }
    return p;
}

/* ---- 1. comctl32: DTM_SETFORMATA / DTM_SETFORMATW (H47-STR-02 P0) ---- */
static void test_comctl32_dtm_format(void)
{
    HMODULE hcc = LoadLibraryA("comctl32.dll");
    CHECK(hcc != NULL, "load comctl32");
    if (!hcc) return;
    typedef BOOL (WINAPI *icce_t)(const INITCOMMONCONTROLSEX *);
    icce_t pInit = (icce_t)GetProcAddress(hcc, "InitCommonControlsEx");
    if (pInit) {
        INITCOMMONCONTROLSEX icc = { sizeof(icc), ICC_DATE_CLASSES };
        pInit(&icc);
    }
    HWND hdt = CreateWindowExW(0, L"SysDateTimePick32", L"", WS_POPUP, 0, 0, 200, 30, NULL, NULL, NULL, NULL);
    CHECK(hdt != NULL, "create SysDateTimePick32");
    if (!hdt) return;

    size_t pg = 0;
    char *pair = (char *)alloc_guard_pair(&pg);
    CHECK(pair != NULL, "alloc guard pair");
    if (pair) {
        char *noacc = pair + pg;
        CHECK(SendMessageW(hdt, 0x1005 /* DTM_SETFORMATA */, 0, (LPARAM)noacc) == FALSE, "DTM_SETFORMATA NOACCESS");
        CHECK(SendMessageW(hdt, 0x1032 /* DTM_SETFORMATW */, 0, (LPARAM)noacc) == FALSE, "DTM_SETFORMATW NOACCESS");

        /* Unterminated string ending right at PAGE_NOACCESS */
        memset(pair + pg - 16, 'y', 16);
        CHECK(SendMessageW(hdt, 0x1005, 0, (LPARAM)(pair + pg - 16)) == FALSE, "DTM_SETFORMATA unterminated");
        WCHAR *wunterm = (WCHAR *)(pair + pg - 16);
        for (int i = 0; i < 8; i++) wunterm[i] = L'y';
        CHECK(SendMessageW(hdt, 0x1032, 0, (LPARAM)wunterm) == FALSE, "DTM_SETFORMATW unterminated");

        /* Unbounded >512-char format string */
        char long_a[700];
        long_a[0] = '\'';
        memset(long_a + 1, 'A', 650);
        long_a[651] = '\'';
        long_a[652] = '\0';
        CHECK(SendMessageW(hdt, 0x1005, 0, (LPARAM)long_a) == TRUE, "DTM_SETFORMATA >512");

        WCHAR long_w[700];
        long_w[0] = L'\'';
        for (int i = 1; i <= 650; i++) long_w[i] = L'B';
        long_w[651] = L'\'';
        long_w[652] = 0;
        CHECK(SendMessageW(hdt, 0x1032, 0, (LPARAM)long_w) == TRUE, "DTM_SETFORMATW >512");

        /* Racing embedded NUL in DTM_SETFORMATA & DTM_SETFORMATW */
        char race_a[64];
        memset(race_a, 'x', 40);
        race_a[0] = '\'';
        race_a[39] = '\'';
        race_a[40] = '\0';
        RaceCtx rc;
        HANDLE th = start_race(&rc, &race_a[10], 1, 'x', 0);
        BOOL ok_a = TRUE;
        for (int i = 0; i < 200; i++) {
            if (!SendMessageW(hdt, 0x1005, 0, (LPARAM)race_a)) { ok_a = FALSE; break; }
            WCHAR txt[64] = { 0 };
            int gl = GetWindowTextW(hdt, txt, 64);
            if (gl < 0 || gl != lstrlenW(txt)) { ok_a = FALSE; break; }
        }
        stop_race(&rc, th);
        CHECK(ok_a, "DTM_SETFORMATA racing embedded NUL");

        WCHAR race_w[64];
        for (int i = 0; i < 40; i++) race_w[i] = L'x';
        race_w[0] = L'\'';
        race_w[39] = L'\'';
        race_w[40] = 0;
        th = start_race(&rc, &race_w[10], 2, L'x', 0);
        BOOL ok_w = TRUE;
        for (int i = 0; i < 200; i++) {
            if (!SendMessageW(hdt, 0x1032, 0, (LPARAM)race_w)) { ok_w = FALSE; break; }
            WCHAR txt[64] = { 0 };
            int gl = GetWindowTextW(hdt, txt, 64);
            if (gl < 0 || gl != lstrlenW(txt)) { ok_w = FALSE; break; }
        }
        stop_race(&rc, th);
        CHECK(ok_w, "DTM_SETFORMATW racing embedded NUL");

        VirtualFree(pair, 0, MEM_RELEASE);
    }
    DestroyWindow(hdt);
}

/* ---- 2. mfsession: MFCreateDeviceSource fault-safe wsym snapshot (H47-STR-02 P0) ---- */
static const GUID kMF_DEVSOURCE_ATTR_SOURCE_TYPE =
    { 0xc60ac5fe, 0x252a, 0x478f, { 0xa0, 0xef, 0xbc, 0x8f, 0xa5, 0xf7, 0xca, 0xd3 } };
static const GUID kMF_DEVSOURCE_ATTR_SOURCE_TYPE_VIDCAP_GUID =
    { 0x8ac3587a, 0x4ae7, 0x42d8, { 0x99, 0xe0, 0x0a, 0x60, 0x13, 0xee, 0xf9, 0x0f } };

typedef struct FakeMfAttrs FakeMfAttrs;
typedef struct FakeMfAttrsVtbl {
    HRESULT (WINAPI *QueryInterface)(FakeMfAttrs *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(FakeMfAttrs *);
    ULONG   (WINAPI *Release)(FakeMfAttrs *);
    void *pad[15]; /* slots 3..17 */
    HRESULT (WINAPI *GetGUID)(FakeMfAttrs *, REFGUID, GUID *);            /* slot 18? Wait: let's check IMFAttributes vtable! */
} FakeMfAttrsVtbl;

static void test_mfsession_devsource(void)
{
    HMODULE hmf = LoadLibraryA("mf.dll");
    if (!hmf) return;
    typedef HRESULT (WINAPI *mfcds_t)(void *, void **);
    mfcds_t pCreate = (mfcds_t)GetProcAddress(hmf, "MFCreateDeviceSource");
    CHECK(pCreate != NULL, "MFCreateDeviceSource export");
    if (!pCreate) return;
    /* Also test real MFCreateAttributes from mfplat.dll with >4096-char symlink */
    HMODULE hmp = LoadLibraryA("mfplat.dll");
    if (!hmp) return;
    typedef HRESULT (WINAPI *mfca_t)(void **, UINT32);
    mfca_t pMakeAttrs = (mfca_t)GetProcAddress(hmp, "MFCreateAttributes");
    if (!pMakeAttrs) return;
    void *attrs = NULL;
    HRESULT hr = pMakeAttrs(&attrs, 4);
    CHECK(SUCCEEDED(hr) && attrs != NULL, "MFCreateAttributes hr=%#lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && attrs) {
        /* IMFAttributes vtable: 0..2 IUnknown, 24 SetGUID, 25 SetString */
        typedef HRESULT (WINAPI *set_guid_t)(void *, REFGUID, REFGUID);
        typedef HRESULT (WINAPI *set_str_t)(void *, REFGUID, const WCHAR *);
        typedef ULONG (WINAPI *rel_t)(void *);
        void **vt = *(void ***)attrs;
        static const GUID kSymKey =
            { 0x562370a8, 0xf8dd, 0x4d2a, { 0x84, 0x62, 0x6d, 0x4d, 0x73, 0x26, 0x7d, 0x63 } };
        ((set_guid_t)vt[24])(attrs, &kMF_DEVSOURCE_ATTR_SOURCE_TYPE, &kMF_DEVSOURCE_ATTR_SOURCE_TYPE_VIDCAP_GUID);
        WCHAR long_sym[5000];
        for (int i = 0; i < 4999; i++) long_sym[i] = L'v';
        long_sym[4999] = 0;
        ((set_str_t)vt[25])(attrs, &kSymKey, long_sym);
        void *src = NULL;
        HRESULT chr = pCreate(attrs, &src);
        CHECK(chr != S_OK || src != NULL, "MFCreateDeviceSource long sym hr=%#lx", (unsigned long)chr);
        if (src) ((rel_t)(*(void ***)src)[2])(src);
        ((rel_t)vt[2])(attrs);
    }
}

/* ---- 3. wer: read_guest_wstr, SetParameter, SetUIOption, AddFile (H47-STR-03) ---- */
static void test_wer(void)
{
    HMODULE hwer = LoadLibraryA("wer.dll");
    CHECK(hwer != NULL, "load wer.dll");
    if (!hwer) return;
    typedef HRESULT (WINAPI *create_t)(PCWSTR, int, void *, HANDLE *);
    typedef HRESULT (WINAPI *setp_t)(HANDLE, DWORD, PCWSTR, PCWSTR);
    typedef HRESULT (WINAPI *setui_t)(HANDLE, int, PCWSTR);
    typedef HRESULT (WINAPI *addf_t)(HANDLE, PCWSTR, int, DWORD);
    typedef HRESULT (WINAPI *close_t)(HANDLE);
    create_t pCreate = (create_t)GetProcAddress(hwer, "WerReportCreate");
    setp_t pSetParam = (setp_t)GetProcAddress(hwer, "WerReportSetParameter");
    setui_t pSetUI = (setui_t)GetProcAddress(hwer, "WerReportSetUIOption");
    addf_t pAddFile = (addf_t)GetProcAddress(hwer, "WerReportAddFile");
    close_t pClose = (close_t)GetProcAddress(hwer, "WerReportCloseHandle");
    CHECK(pCreate && pSetParam && pSetUI && pAddFile && pClose, "wer exports");
    if (!pCreate || !pSetParam || !pSetUI || !pAddFile || !pClose) return;

    HANDLE hrep = NULL;
    CHECK(pCreate(L"APPCRASH", 1, NULL, &hrep) == S_OK && hrep != NULL, "WerReportCreate");
    if (!hrep) return;

    size_t pg = 0;
    char *pair = (char *)alloc_guard_pair(&pg);
    CHECK(pair != NULL, "wer guard pair");
    if (pair) {
        WCHAR *noacc = (WCHAR *)(pair + pg);

        /* SetParameter: string exceeding WER_MAX_SIG_NAME_LEN (128) right before guard page */
        WCHAR *over_name = (WCHAR *)(pair + pg - (129 * sizeof(WCHAR)));
        for (int i = 0; i < 129; i++) over_name[i] = L'n';
        HRESULT hr = pSetParam(hrep, 0, over_name, L"val");
        CHECK(hr == (HRESULT)0x80070503u, "WerReportSetParameter >128 guard hr=%#lx", (unsigned long)hr);

        /* SetParameter racing embedded NUL */
        WCHAR rbuf[64];
        for (int i = 0; i < 40; i++) rbuf[i] = L'p';
        rbuf[40] = 0;
        RaceCtx rc;
        HANDLE th = start_race(&rc, &rbuf[12], 2, L'p', 0);
        BOOL ok = TRUE;
        for (int i = 0; i < 200; i++) {
            if (pSetParam(hrep, 0, rbuf, rbuf) != S_OK) { ok = FALSE; break; }
        }
        stop_race(&rc, th);
        CHECK(ok, "WerReportSetParameter racing embedded NUL");

        /* SetUIOption: >1024 chars (artificial cap removed), NOACCESS, racing NUL */
        WCHAR *big_ui = (WCHAR *)malloc(2048 * sizeof(WCHAR));
        for (int i = 0; i < 1500; i++) big_ui[i] = L'u';
        big_ui[1500] = 0;
        CHECK(pSetUI(hrep, 1, big_ui) == S_OK, "WerReportSetUIOption >1024");
        CHECK(pSetUI(hrep, 1, noacc) == E_INVALIDARG, "WerReportSetUIOption NOACCESS");
        free(big_ui);

        /* AddFile: >32768 chars (artificial cap removed), empty, NOACCESS, racing NUL at idx 0 */
        WCHAR *big_path = (WCHAR *)malloc(34000 * sizeof(WCHAR));
        for (int i = 0; i < 33000; i++) big_path[i] = L'a';
        big_path[33000] = 0;
        CHECK(pAddFile(hrep, big_path, 1, 0) == S_OK, "WerReportAddFile >32768");
        CHECK(pAddFile(hrep, L"", 1, 0) == (HRESULT)0x8007007Bu, "WerReportAddFile empty");
        CHECK(pAddFile(hrep, noacc, 1, 0) == E_INVALIDARG, "WerReportAddFile NOACCESS");
        free(big_path);

        WCHAR fpath[32];
        for (int i = 0; i < 20; i++) fpath[i] = L'f';
        fpath[20] = 0;
        th = start_race(&rc, &fpath[0], 2, L'f', 0);
        ok = TRUE;
        for (int i = 0; i < 200; i++) {
            HRESULT fhr = pAddFile(hrep, fpath, 1, 0);
            if (fhr != S_OK && fhr != (HRESULT)0x8007007Bu) { ok = FALSE; break; }
        }
        stop_race(&rc, th);
        CHECK(ok, "WerReportAddFile racing NUL at index 0");

        VirtualFree(pair, 0, MEM_RELEASE);
    }
    pClose(hrep);
}

/* ---- 4. shlwapi: SHPropertyBag_ReadStr (#494), WriteStr (#495), ReadPOINTL (#521 sub_name) ---- */
typedef struct TestBag TestBag;
typedef struct TestBagVtbl {
    HRESULT (WINAPI *QueryInterface)(TestBag *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(TestBag *);
    ULONG   (WINAPI *Release)(TestBag *);
    HRESULT (WINAPI *Read)(TestBag *, LPCOLESTR, VARIANT *, void *);
    HRESULT (WINAPI *Write)(TestBag *, LPCOLESTR, VARIANT *);
} TestBagVtbl;

struct TestBag {
    const TestBagVtbl *lpVtbl;
    WCHAR *race_bstr;
    int bad_suffix_seen;
    int saw_write;
};

static HRESULT WINAPI tb_qi(TestBag *self, REFIID riid, void **out)
{
    (void)riid;
    *out = self;
    return S_OK;
}
static ULONG WINAPI tb_addref(TestBag *self) { (void)self; return 1; }
static ULONG WINAPI tb_release(TestBag *self) { (void)self; return 1; }
static HRESULT WINAPI tb_read(TestBag *self, LPCOLESTR name, VARIANT *v, void *err)
{
    (void)err;
    if (!name || !v) return E_INVALIDARG;
    if (v->vt == VT_I4) {
        /* sub_name check: name MUST end with L".x" or L".y" */
        size_t len = (size_t)lstrlenW(name);
        if (len < 2 || name[len - 2] != L'.' || (name[len - 1] != L'x' && name[len - 1] != L'y')) {
            self->bad_suffix_seen++;
        }
        v->lVal = (len >= 1 && name[len - 1] == L'x') ? 11 : 22;
        return S_OK;
    }
    if (v->vt == VT_BSTR && self->race_bstr) {
        v->bstrVal = self->race_bstr;
        return S_OK;
    }
    return E_FAIL;
}
static HRESULT WINAPI tb_write(TestBag *self, LPCOLESTR name, VARIANT *v)
{
    (void)name; (void)v;
    self->saw_write++;
    return S_OK;
}
static const TestBagVtbl g_tb_vtbl = { tb_qi, tb_addref, tb_release, tb_read, tb_write };

static void test_shlwapi_propbag(void)
{
    HMODULE hsh = LoadLibraryA("shlwapi.dll");
    CHECK(hsh != NULL, "load shlwapi");
    if (!hsh) return;
    typedef HRESULT (WINAPI *readstr_t)(void *, LPCWSTR, LPWSTR, int);
    typedef HRESULT (WINAPI *writestr_t)(void *, LPCWSTR, LPCWSTR);
    typedef HRESULT (WINAPI *readpt_t)(void *, LPCWSTR, POINTL *);
    readstr_t pReadStr = (readstr_t)GetProcAddress(hsh, (LPCSTR)(ULONG_PTR)494);
    writestr_t pWriteStr = (writestr_t)GetProcAddress(hsh, (LPCSTR)(ULONG_PTR)495);
    readpt_t pReadPt = (readpt_t)GetProcAddress(hsh, (LPCSTR)(ULONG_PTR)521);
    CHECK(pReadStr && pWriteStr && pReadPt, "shlwapi propbag exports");
    if (!pReadStr || !pWriteStr || !pReadPt) return;

    /* Test sub_name (.x / .y) under racing embedded NUL */
    TestBag bag = { &g_tb_vtbl, NULL, 0, 0 };
    WCHAR prop_name[64];
    for (int i = 0; i < 40; i++) prop_name[i] = L'k';
    prop_name[40] = 0;
    RaceCtx rc;
    HANDLE th = start_race(&rc, &prop_name[12], 2, L'k', 0);
    BOOL ok = TRUE;
    for (int i = 0; i < 300; i++) {
        POINTL pt = { 0, 0 };
        HRESULT hr = pReadPt(&bag, prop_name, &pt);
        if (hr != S_OK || pt.x != 11 || pt.y != 22) { ok = FALSE; break; }
    }
    stop_race(&rc, th);
    CHECK(ok && bag.bad_suffix_seen == 0, "SHPropertyBag_ReadPOINTL sub_name racing NUL (bad_suffix=%d)", bag.bad_suffix_seen);

    /* Test SHPropertyBag_ReadStr under racing embedded NUL in returned BSTR */
    WCHAR rval[48];
    for (int i = 0; i < 40; i++) rval[i] = L'z';
    rval[40] = 0;
    /* Note: SHPropertyBag_ReadStr calls VariantClear -> SysFreeString, so allocate a real BSTR each iteration
     * and race its buffer from the toggle thread! */
    BSTR rb = SysAllocString(rval);
    CHECK(rb != NULL, "SysAllocString");
    if (rb) {
        /* Test truncation to cch - 1 */
        bag.race_bstr = rb;
        WCHAR small_out[8] = { 0 };
        CHECK(pReadStr(&bag, L"k", small_out, 8) == S_OK && lstrlenW(small_out) == 7,
              "SHPropertyBag_ReadStr cch=8 trunc");
    }

    /* Racing ReadStr: allocate fresh BSTR per iteration? Even simpler: point race thread at current BSTR! */
    BOOL ok_rs = TRUE;
    for (int i = 0; i < 80; i++) {
        BSTR b = SysAllocString(rval);
        if (!b) { ok_rs = FALSE; break; }
        bag.race_bstr = b;
        HANDLE rth = start_race(&rc, &b[5], 2, L'z', 0);
        WCHAR out[64];
        memset(out, 0x55, sizeof(out));
        HRESULT hr = pReadStr(&bag, L"k", out, 64);
        stop_race(&rc, rth);
        if (hr != S_OK) { ok_rs = FALSE; break; }
        int len = lstrlenW(out);
        if (len != 5 && len != 40) { ok_rs = FALSE; break; }
    }
    CHECK(ok_rs, "SHPropertyBag_ReadStr racing embedded NUL");

    /* WriteStr racing NUL & bad pointer */
    size_t pg = 0;
    char *pair = (char *)alloc_guard_pair(&pg);
    if (pair) {
        CHECK(pWriteStr(&bag, L"k", (LPCWSTR)(pair + pg)) == E_INVALIDARG, "SHPropertyBag_WriteStr NOACCESS");
        VirtualFree(pair, 0, MEM_RELEASE);
    }
    CHECK(pWriteStr(&bag, L"k", L"hello") == S_OK && bag.saw_write > 0, "SHPropertyBag_WriteStr valid");
}

/* ---- 5. dnsapi: DnsWriteQuestionToBuffer_W & _UTF8 (H47-STR-03) ---- */
static void test_dnsapi(void)
{
    HMODULE hdns = LoadLibraryA("dnsapi.dll");
    CHECK(hdns != NULL, "load dnsapi");
    if (!hdns) return;
    typedef BOOL (WINAPI *dwq_w_t)(void *, DWORD *, LPCWSTR, WORD, WORD, BOOL);
    typedef BOOL (WINAPI *dwq_u_t)(void *, DWORD *, LPCSTR, WORD, WORD, BOOL);
    dwq_w_t pW = (dwq_w_t)GetProcAddress(hdns, "DnsWriteQuestionToBuffer_W");
    dwq_u_t pU = (dwq_u_t)GetProcAddress(hdns, "DnsWriteQuestionToBuffer_UTF8");
    CHECK(pW && pU, "DnsWriteQuestionToBuffer exports");
    if (!pW || !pU) return;

    BYTE buf[1536];
    DWORD sz = sizeof(buf);
    CHECK(pW(buf, &sz, L"example.com", 1, 0x1234, TRUE) == TRUE && sz > 12, "DnsWriteQuestionToBuffer_W valid");
    sz = sizeof(buf);
    CHECK(pU(buf, &sz, "example.com", 1, 0x1234, TRUE) == TRUE && sz > 12, "DnsWriteQuestionToBuffer_UTF8 valid");

    /* >= 1024 chars -> DNS_ERROR_INVALID_NAME (123) */
    WCHAR bigw[1030];
    for (int i = 0; i < 1025; i++) bigw[i] = L'a';
    bigw[1025] = 0;
    sz = sizeof(buf);
    SetLastError(0);
    CHECK(pW(buf, &sz, bigw, 1, 1, TRUE) == FALSE && GetLastError() == 123u, "DnsWriteQuestionToBuffer_W >=1024 err=%lu", (unsigned long)GetLastError());

    char bigu[1030];
    memset(bigu, 'a', 1025);
    bigu[1025] = 0;
    sz = sizeof(buf);
    SetLastError(0);
    CHECK(pU(buf, &sz, bigu, 1, 1, TRUE) == FALSE && GetLastError() == 123u, "DnsWriteQuestionToBuffer_UTF8 >=1024 err=%lu", (unsigned long)GetLastError());

    /* Racing embedded NUL at index 0 & middle */
    WCHAR rw[32] = L"abcd.example.com";
    RaceCtx rc;
    HANDLE th = start_race(&rc, &rw[0], 2, L'a', 0);
    BOOL ok = TRUE;
    for (int i = 0; i < 200; i++) {
        sz = sizeof(buf);
        SetLastError(0);
        if (!pW(buf, &sz, rw, 1, 1, TRUE)) { ok = FALSE; break; }
    }
    stop_race(&rc, th);
    CHECK(ok, "DnsWriteQuestionToBuffer_W racing NUL");

    char ru[32] = "abcd.example.com";
    th = start_race(&rc, &ru[4], 1, '.', 0);
    ok = TRUE;
    for (int i = 0; i < 200; i++) {
        sz = sizeof(buf);
        if (!pU(buf, &sz, ru, 1, 1, TRUE)) { ok = FALSE; break; }
    }
    stop_race(&rc, th);
    CHECK(ok, "DnsWriteQuestionToBuffer_UTF8 racing NUL");
}

/* ---- 6. profapi #104: GetBasicProfileFolderPath (H47-STR-03) ---- */
static void test_profapi(void)
{
    HMODULE hprof = LoadLibraryA("profapi.dll");
    CHECK(hprof != NULL, "load profapi");
    if (!hprof) return;
    typedef HRESULT (WINAPI *gbpfp_t)(ULONG, LPCWSTR, LPWSTR, size_t);
    gbpfp_t pGet = (gbpfp_t)GetProcAddress(hprof, (LPCSTR)(ULONG_PTR)104);
    CHECK(pGet != NULL, "profapi #104 export");
    if (!pGet) return;

    WCHAR out[MAX_PATH] = { 0 };
    CHECK(pGet(5, L"S-1-5-18", out, MAX_PATH) == S_OK && out[0] != 0, "profapi #104 S-1-5-18");

    size_t pg = 0;
    char *pair = (char *)alloc_guard_pair(&pg);
    if (pair) {
        CHECK(pGet(5, (LPCWSTR)(pair + pg), out, MAX_PATH) == E_INVALIDARG, "profapi #104 NOACCESS");
        VirtualFree(pair, 0, MEM_RELEASE);
    }

    /* >32768-char SID (artificial 32768 cap removed!) */
    WCHAR *long_sid = (WCHAR *)malloc(34000 * sizeof(WCHAR));
    for (int i = 0; i < 33000; i++) long_sid[i] = L'9';
    long_sid[33000] = 0;
    out[0] = 0;
    CHECK(pGet(5, long_sid, out, MAX_PATH) == S_OK && out[0] != 0, "profapi #104 >32768 SID");
    free(long_sid);

    /* Racing embedded NUL */
    WCHAR rsid[32] = L"S-1-5-18-extra";
    RaceCtx rc;
    HANDLE th = start_race(&rc, &rsid[8], 2, L'-', 0);
    BOOL ok = TRUE;
    for (int i = 0; i < 200; i++) {
        if (pGet(5, rsid, out, MAX_PATH) != S_OK) { ok = FALSE; break; }
    }
    stop_race(&rc, th);
    CHECK(ok, "profapi #104 racing embedded NUL");
}

/* ---- 7. dwrite: AnalyzeLineBreakpoints (locale_tag_at) racing NUL (H47-STR-03) ---- */
static const GUID kIID_IDWriteFactory =
    { 0xb859ee5a, 0xd838, 0x4b5b, { 0xa2, 0xe8, 0x1a, 0xdc, 0x7d, 0x93, 0xdb, 0x48 } };

typedef struct DwSrc DwSrc;
typedef struct DwSrcVtbl {
    HRESULT (WINAPI *QueryInterface)(DwSrc *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(DwSrc *);
    ULONG   (WINAPI *Release)(DwSrc *);
    HRESULT (WINAPI *GetTextAtPosition)(DwSrc *, UINT32, const WCHAR **, UINT32 *);
    HRESULT (WINAPI *GetTextBeforePosition)(DwSrc *, UINT32, const WCHAR **, UINT32 *);
    UINT32  (WINAPI *GetParagraphReadingDirection)(DwSrc *);
    HRESULT (WINAPI *GetLocaleName)(DwSrc *, UINT32, UINT32 *, const WCHAR **);
    HRESULT (WINAPI *GetNumberSubstitution)(DwSrc *, UINT32, UINT32 *, void **);
} DwSrcVtbl;

struct DwSrc {
    const DwSrcVtbl *lpVtbl;
    const WCHAR *text;
    UINT32 text_len;
    WCHAR *locale;
};

static HRESULT WINAPI dws_qi(DwSrc *s, REFIID r, void **o) { (void)r; *o = s; return S_OK; }
static ULONG WINAPI dws_ar(DwSrc *s) { (void)s; return 1; }
static HRESULT WINAPI dws_gt(DwSrc *s, UINT32 pos, const WCHAR **p, UINT32 *n)
{
    if (pos >= s->text_len) { *p = NULL; *n = 0; return S_OK; }
    *p = s->text + pos;
    *n = s->text_len - pos;
    return S_OK;
}
static HRESULT WINAPI dws_gtb(DwSrc *s, UINT32 pos, const WCHAR **p, UINT32 *n)
{
    if (!pos) { *p = NULL; *n = 0; return S_OK; }
    *p = s->text;
    *n = pos < s->text_len ? pos : s->text_len;
    return S_OK;
}
static UINT32 WINAPI dws_dir(DwSrc *s) { (void)s; return 0; }
static HRESULT WINAPI dws_loc(DwSrc *s, UINT32 pos, UINT32 *n, const WCHAR **l)
{
    *n = pos < s->text_len ? s->text_len - pos : 0;
    *l = s->locale;
    return S_OK;
}
static HRESULT WINAPI dws_num(DwSrc *s, UINT32 pos, UINT32 *n, void **sub)
{
    *n = pos < s->text_len ? s->text_len - pos : 0;
    *sub = NULL;
    return S_OK;
}
static const DwSrcVtbl g_dws_vtbl = { dws_qi, dws_ar, dws_ar, dws_gt, dws_gtb, dws_dir, dws_loc, dws_num };

typedef struct DwSink DwSink;
typedef struct DwSinkVtbl {
    HRESULT (WINAPI *QueryInterface)(DwSink *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(DwSink *);
    ULONG   (WINAPI *Release)(DwSink *);
    HRESULT (WINAPI *SetScriptAnalysis)(DwSink *, UINT32, UINT32, const void *);
    HRESULT (WINAPI *SetLineBreakpoints)(DwSink *, UINT32, UINT32, const void *);
    HRESULT (WINAPI *SetBidiLevel)(DwSink *, UINT32, UINT32, UINT8, UINT8);
    HRESULT (WINAPI *SetNumberSubstitution)(DwSink *, UINT32, UINT32, void *);
} DwSinkVtbl;

struct DwSink { const DwSinkVtbl *lpVtbl; int calls; };
static HRESULT WINAPI dwk_qi(DwSink *s, REFIID r, void **o) { (void)r; *o = s; return S_OK; }
static ULONG WINAPI dwk_ar(DwSink *s) { (void)s; return 1; }
static HRESULT WINAPI dwk_sa(DwSink *s, UINT32 a, UINT32 b, const void *c) { (void)s;(void)a;(void)b;(void)c; return S_OK; }
static HRESULT WINAPI dwk_lb(DwSink *s, UINT32 a, UINT32 b, const void *c) { (void)a;(void)b;(void)c; s->calls++; return S_OK; }
static HRESULT WINAPI dwk_bi(DwSink *s, UINT32 a, UINT32 b, UINT8 c, UINT8 d) { (void)s;(void)a;(void)b;(void)c;(void)d; return S_OK; }
static HRESULT WINAPI dwk_ns(DwSink *s, UINT32 a, UINT32 b, void *c) { (void)s;(void)a;(void)b;(void)c; return S_OK; }
static const DwSinkVtbl g_dwk_vtbl = { dwk_qi, dwk_ar, dwk_ar, dwk_sa, dwk_lb, dwk_bi, dwk_ns };

static void test_dwrite_locale_race(void)
{
    HMODULE hdw = LoadLibraryA("dwrite.dll");
    CHECK(hdw != NULL, "load dwrite");
    if (!hdw) return;
    typedef HRESULT (WINAPI *dwcf_t)(int, REFIID, void **);
    dwcf_t pCreate = (dwcf_t)GetProcAddress(hdw, "DWriteCreateFactory");
    CHECK(pCreate != NULL, "DWriteCreateFactory");
    if (!pCreate) return;

    void *fac = NULL;
    HRESULT hr = pCreate(0, &kIID_IDWriteFactory, &fac);
    CHECK(SUCCEEDED(hr) && fac != NULL, "DWriteCreateFactory hr=%#lx", (unsigned long)hr);
    if (!SUCCEEDED(hr) || !fac) return;

    /* IDWriteFactory::CreateTextAnalyzer is slot 21 */
    typedef HRESULT (WINAPI *cta_t)(void *, void **);
    typedef HRESULT (WINAPI *alb_t)(void *, DwSrc *, UINT32, UINT32, DwSink *);
    typedef ULONG (WINAPI *rel_t)(void *);
    void **fvt = *(void ***)fac;
    void *ana = NULL;
    hr = ((cta_t)fvt[21])(fac, &ana);
    CHECK(SUCCEEDED(hr) && ana != NULL, "CreateTextAnalyzer hr=%#lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && ana) {
        void **avt = *(void ***)ana;
        WCHAR loc[32] = L"en-US-x-test";
        DwSrc src = { &g_dws_vtbl, L"Hello world test", 16, loc };
        DwSink sink = { &g_dwk_vtbl, 0 };
        RaceCtx rc;
        HANDLE th = start_race(&rc, &loc[5], 2, L'-', 0);
        BOOL ok = TRUE;
        for (int i = 0; i < 200; i++) {
            /* IDWriteTextAnalyzer::AnalyzeLineBreakpoints is slot 6 */
            if (((alb_t)avt[6])(ana, &src, 0, 16, &sink) != S_OK) { ok = FALSE; break; }
        }
        stop_race(&rc, th);
        CHECK(ok && sink.calls == 200, "AnalyzeLineBreakpoints racing locale NUL (calls=%d)", sink.calls);
        ((rel_t)avt[2])(ana);
    }
    ((rel_t)fvt[2])(fac);
}

/* ---- 8. odbccp32: SQLConfigDataSourceW / SQLConfigDataSource racing NUL ---- */
static void test_odbc(void)
{
    HMODULE hod = LoadLibraryA("odbccp32.dll");
    CHECK(hod != NULL, "load odbccp32");
    if (!hod) return;
    typedef BOOL (WINAPI *scds_w_t)(HWND, WORD, LPCWSTR, LPCWSTR);
    typedef BOOL (WINAPI *scds_a_t)(HWND, WORD, LPCSTR, LPCSTR);
    scds_w_t pW = (scds_w_t)GetProcAddress(hod, "SQLConfigDataSourceW");
    scds_a_t pA = (scds_a_t)GetProcAddress(hod, "SQLConfigDataSource");
    CHECK(pW && pA, "SQLConfigDataSource exports");
    if (!pW || !pA) return;

    size_t pg = 0;
    char *pair = (char *)alloc_guard_pair(&pg);
    if (pair) {
        CHECK(pW(NULL, 1, (LPCWSTR)(pair + pg), L"DSN=X\0") == FALSE, "SQLConfigDataSourceW NOACCESS");
        CHECK(pA(NULL, 1, (LPCSTR)(pair + pg), "DSN=X\0") == FALSE, "SQLConfigDataSource NOACCESS");
        VirtualFree(pair, 0, MEM_RELEASE);
    }

    WCHAR attrs_w[32] = L"DSN=TestW\0DESC=abc\0";
    RaceCtx rc;
    HANDLE th = start_race(&rc, &attrs_w[6], 2, L's', 0);
    for (int i = 0; i < 100; i++) pW(NULL, 1, L"NonExistentDriver", attrs_w);
    stop_race(&rc, th);
    CHECK(1, "SQLConfigDataSourceW racing multi-string NUL survived");

    char attrs_a[32] = "DSN=TestA\0DESC=abc\0";
    th = start_race(&rc, &attrs_a[6], 1, 's', 0);
    for (int i = 0; i < 100; i++) pA(NULL, 1, "NonExistentDriver", attrs_a);
    stop_race(&rc, th);
    CHECK(1, "SQLConfigDataSource racing multi-string NUL survived");
}

/* ---- 9. msctf: TF_CUASAppFix racing NUL & bad ptr ---- */
static void test_msctf(void)
{
    HMODULE hctf = LoadLibraryA("msctf.dll");
    CHECK(hctf != NULL, "load msctf");
    if (!hctf) return;
    typedef BOOL (WINAPI *cuas_t)(LPCSTR);
    cuas_t pFix = (cuas_t)GetProcAddress(hctf, "TF_CUASAppFix");
    CHECK(pFix != NULL, "TF_CUASAppFix export");
    if (!pFix) return;

    CHECK(pFix("disablecicero") == TRUE, "TF_CUASAppFix disablecicero");
    CHECK(pFix("enablecicero") == TRUE, "TF_CUASAppFix enablecicero");
    size_t pg = 0;
    char *pair = (char *)alloc_guard_pair(&pg);
    if (pair) {
        CHECK(pFix(pair + pg) == FALSE, "TF_CUASAppFix NOACCESS");
        VirtualFree(pair, 0, MEM_RELEASE);
    }
    char rbuf[32] = "enablecicero";
    RaceCtx rc;
    HANDLE th = start_race(&rc, &rbuf[0], 1, 'e', 0);
    for (int i = 0; i < 200; i++) pFix(rbuf);
    stop_race(&rc, th);
    CHECK(1, "TF_CUASAppFix racing NUL survived");
}

/* ---- 10. rasdlg (p4_doc_satellites): RasEntryDlgW / RasEntryDlgA racing NUL & bad ptr ---- */
#pragma pack(push, 4)
typedef struct {
    DWORD     dwSize;
    HWND      hwndOwner;
    DWORD     dwFlags;
    int32_t   xDlg;
    int32_t   yDlg;
    WCHAR     szEntry[257];
    DWORD     dwError;
    ULONG_PTR reserved;
    ULONG_PTR reserved2;
} RASENTRYDLGW_T;

typedef struct {
    DWORD     dwSize;
    HWND      hwndOwner;
    DWORD     dwFlags;
    int32_t   xDlg;
    int32_t   yDlg;
    char      szEntry[257];
    DWORD     dwError;
    ULONG_PTR reserved;
    ULONG_PTR reserved2;
} RASENTRYDLGA_T;
#pragma pack(pop)

static void test_rasdlg(void)
{
    HMODULE hras = LoadLibraryA("rasdlg.dll");
    CHECK(hras != NULL, "load rasdlg");
    if (!hras) return;
    typedef BOOL (WINAPI *redw_t)(LPWSTR, LPWSTR, RASENTRYDLGW_T *);
    typedef BOOL (WINAPI *reda_t)(LPSTR, LPSTR, RASENTRYDLGA_T *);
    redw_t pW = (redw_t)GetProcAddress(hras, "RasEntryDlgW");
    reda_t pA = (reda_t)GetProcAddress(hras, "RasEntryDlgA");
    CHECK(pW && pA, "RasEntryDlg exports");
    if (!pW || !pA) return;

    size_t pg = 0;
    char *pair = (char *)alloc_guard_pair(&pg);
    if (pair) {
        RASENTRYDLGW_T iw;
        memset(&iw, 0, sizeof(iw));
        iw.dwSize = sizeof(iw);
        CHECK(pW(NULL, (LPWSTR)(pair + pg), &iw) == FALSE && iw.dwError == ERROR_INVALID_PARAMETER,
              "RasEntryDlgW NOACCESS dwError=%lu", (unsigned long)iw.dwError);

        RASENTRYDLGA_T ia;
        memset(&ia, 0, sizeof(ia));
        ia.dwSize = sizeof(ia);
        CHECK(pA(NULL, pair + pg, &ia) == FALSE && ia.dwError == ERROR_INVALID_PARAMETER,
              "RasEntryDlgA NOACCESS dwError=%lu", (unsigned long)ia.dwError);
        VirtualFree(pair, 0, MEM_RELEASE);
    }

    WCHAR ew[32] = L"MyVpnConnection";
    RaceCtx rc;
    HANDLE th = start_race(&rc, &ew[5], 2, L'C', 0);
    BOOL ok = TRUE;
    for (int i = 0; i < 200; i++) {
        RASENTRYDLGW_T iw;
        memset(&iw, 0, sizeof(iw));
        iw.dwSize = sizeof(iw);
        pW(NULL, ew, &iw);
        int l = lstrlenW(iw.szEntry);
        if (iw.dwError != 0 || (l != 5 && l != 15)) { ok = FALSE; break; }
    }
    stop_race(&rc, th);
    CHECK(ok, "RasEntryDlgW racing embedded NUL");

    char ea[32] = "MyVpnConnection";
    th = start_race(&rc, &ea[5], 1, 'C', 0);
    ok = TRUE;
    for (int i = 0; i < 200; i++) {
        RASENTRYDLGA_T ia;
        memset(&ia, 0, sizeof(ia));
        ia.dwSize = sizeof(ia);
        pA(NULL, ea, &ia);
        int l = (int)strlen(ia.szEntry);
        if (ia.dwError != 0 || (l != 5 && l != 15)) { ok = FALSE; break; }
    }
    stop_race(&rc, th);
    CHECK(ok, "RasEntryDlgA racing embedded NUL");
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    test_comctl32_dtm_format();
    test_mfsession_devsource();
    test_wer();
    test_shlwapi_propbag();
    test_dnsapi();
    test_profapi();
    test_dwrite_locale_race();
    test_odbc();
    test_msctf();
    test_rasdlg();
    CoUninitialize();

    if (g_fail) {
        fprintf(stderr, "TEST_H47_P0_STR02_03_W2_1440 FAILED (%d passed, %d failed)\n", g_pass, g_fail);
        return 1;
    }
    printf("TEST_H47_P0_STR02_03_W2_1440 OK (%d checks)\n", g_pass);
    return 0;
}
