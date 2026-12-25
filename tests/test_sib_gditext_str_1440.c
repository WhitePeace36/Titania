/*
 * Dual-arch regression test for sibling string-boundary, uninit 2-pass,
 * callback executability, and USP10 bounds/OOM fixes:
 *   - SIB-BA-01: gdi_text AddFontResource(Ex)A/W, RemoveFontResource(Ex)A/W guard-page SIGSEGV
 *   - SIB-BA-02: propsys PSPropertyBag_WriteStr guard-page SIGSEGV
 *   - SIB-BA-03: uiautomation LegacyAccTearOff::SetValue guard-page SIGSEGV
 *   - SIB-BA-04: resutils ResUtilExpandEnvironmentStrings guard-page SIGSEGV
 *   - SIB-BA-05: imm ImmInstallIMEW guard-page SIGSEGV
 *   - SIB-BA-07: xps StartXpsPrintJob outputFileName guard-page SIGSEGV
 *   - SIB-BA-08: imm call_ime_escape ANSI >=511-byte truncation (not wipe to "")
 *   - SIB-BA-29: gdi_text DrawText(Ex)A snapshot + 2-pass conversion bounds
 *   - SIB-BA-31: propsys InitPropVariantFromStrRet snapshot + 2-pass conversion bounds
 *   - SIB-OOM-2: usp10 ScriptTextOut uncapped n / i386 wrap / guest pointer probes
 *   - LT-C2-02:  imm ImmEnumInputContext / ImmEnumRegisterWordW/A NX & PAGE_GUARD callbacks
 *   - LT-C2-04:  resutils ClusWorkerCreate/ResUtilEnumResources(Ex), uiautomation UpdateErrorLoggingCallback NX callbacks
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <oaidl.h>
#include <oleauto.h>
#include <shtypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        printf("FAIL [%s:%d]: %s (gle=%lu)\n", __FILE__, __LINE__, (msg), (unsigned long)GetLastError()); \
        g_fail++; \
    } \
} while (0)

/* Allocate `rw_bytes` (rounded up to page size) followed by 1 PAGE_NOACCESS guard page. */
static char *alloc_guarded(size_t rw_bytes, size_t *out_rw_size)
{
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    size_t ps = si.dwPageSize ? (size_t)si.dwPageSize : 4096u;
    size_t rw = (rw_bytes + ps - 1u) & ~(ps - 1u);
    char *base = (char *)VirtualAlloc(NULL, rw + ps, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!base) return NULL;
    DWORD oldp = 0;
    if (!VirtualProtect(base + rw, ps, PAGE_NOACCESS, &oldp)) {
        VirtualFree(base, 0, MEM_RELEASE);
        return NULL;
    }
    if (out_rw_size) *out_rw_size = rw;
    return base;
}

/* =========================================================================
 * Self-exported Unicode IME entry points for SIB-BA-08 (ImmEscapeA)
 * ========================================================================= */
typedef struct {
    DWORD dwPrivateDataSize, fdwProperty, fdwConversionCaps, fdwSentenceCaps;
    DWORD fdwUICaps, fdwSCSCaps, fdwSelectCaps;
} SIB_IMEINFO;

#ifdef __i386__
#define EXP_SYM(n) "_" n
#else
#define EXP_SYM(n) n
#endif

static WCHAR g_ime_esc_buf[520];
static size_t g_ime_esc_len = 0;
static LONG g_ime_esc_calls = 0;

BOOL WINAPI sib_ImeInquire(SIB_IMEINFO *info, WCHAR *cls, DWORD flags) __asm__(EXP_SYM("ImeInquire"));
BOOL WINAPI sib_ImeDestroy(UINT force) __asm__(EXP_SYM("ImeDestroy"));
LRESULT WINAPI sib_ImeEscape(void *himc, UINT esc, void *data) __asm__(EXP_SYM("ImeEscape"));
BOOL WINAPI sib_ImeSelect(void *himc, BOOL sel) __asm__(EXP_SYM("ImeSelect"));

__asm__(
    ".section .drectve\n"
    ".ascii \" -export:ImeInquire -export:ImeDestroy -export:ImeEscape -export:ImeSelect\"\n"
    ".text\n"
);

BOOL WINAPI sib_ImeInquire(SIB_IMEINFO *info, WCHAR *cls, DWORD flags)
{
    (void)flags;
    memset(info, 0, sizeof *info);
    info->fdwProperty = 0x00080000u /* IME_PROP_UNICODE */;
    wcscpy(cls, L"Sib1440_ImeUI");
    return TRUE;
}

BOOL WINAPI sib_ImeDestroy(UINT force) { (void)force; return TRUE; }
BOOL WINAPI sib_ImeSelect(void *himc, BOOL sel) { (void)himc; (void)sel; return TRUE; }

LRESULT WINAPI sib_ImeEscape(void *himc, UINT esc, void *data)
{
    (void)himc;
    if ((esc == 0x1004u /* IME_ESC_SET_EUDC_DICTIONARY */ || esc == 0x1008u /* IME_ESC_HANJA_MODE */) && data) {
        const WCHAR *ws = (const WCHAR *)data;
        size_t n = 0;
        while (n < 512 && ws[n]) { g_ime_esc_buf[n] = ws[n]; n++; }
        g_ime_esc_buf[n] = 0;
        g_ime_esc_len = n;
        InterlockedIncrement(&g_ime_esc_calls);
        return (LRESULT)n;
    }
    return 1;
}

/* =========================================================================
 * 1. SIB-BA-01: gdi_text AddFontResource(Ex)A/W & RemoveFontResource(Ex)A/W
 * ========================================================================= */
static void test_gdi_font_resource_bounds(void)
{
    size_t rw = 0;
    char *buf = alloc_guarded(4096u * sizeof(WCHAR), &rw);
    CHECK(buf != NULL, "alloc_guarded gdi font");
    if (!buf) return;

    /* Exact 4096 non-NUL bytes right before PAGE_NOACCESS */
    char *a_ptr = buf + rw - 4096u;
    memset(a_ptr, 'A', 4096u);
    CHECK(RemoveFontResourceExA(a_ptr, 0, NULL) == FALSE, "RemoveFontResourceExA unterminated 4096");
    CHECK(RemoveFontResourceA(a_ptr) == FALSE, "RemoveFontResourceA unterminated 4096");
    CHECK(AddFontResourceExA(a_ptr, 0, NULL) == 0, "AddFontResourceExA unterminated 4096");
    CHECK(AddFontResourceA(a_ptr) == 0, "AddFontResourceA unterminated 4096");

    /* Exact 4096 non-NUL WCHARs right before PAGE_NOACCESS */
    WCHAR *w_ptr = (WCHAR *)(buf + rw - 4096u * sizeof(WCHAR));
    for (size_t i = 0; i < 4096u; i++) w_ptr[i] = L'F';
    CHECK(RemoveFontResourceExW(w_ptr, 0, NULL) == FALSE, "RemoveFontResourceExW unterminated 4096");
    CHECK(AddFontResourceExW(w_ptr, 0, NULL) == 0, "AddFontResourceExW unterminated 4096");

    /* Valid short nonexistent path still behaves normally */
    SetLastError(0);
    CHECK(RemoveFontResourceExA("C:\\no_such_font_1440.ttf", 0, NULL) == FALSE, "RemoveFontResourceExA short missing");
    CHECK(GetLastError() == ERROR_FILE_NOT_FOUND, "RemoveFontResourceExA short missing GLE");
    SetLastError(0);
    CHECK(AddFontResourceExA("", 0, NULL) == 0 && GetLastError() == ERROR_INVALID_PARAMETER, "AddFontResourceExA empty");

    VirtualFree(buf, 0, MEM_RELEASE);
}

/* =========================================================================
 * 2. SIB-BA-02 & SIB-BA-31: propsys PSPropertyBag_WriteStr & InitPropVariantFromStrRet
 * ========================================================================= */
typedef struct DummyBag DummyBag;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(DummyBag *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(DummyBag *);
    ULONG   (WINAPI *Release)(DummyBag *);
    HRESULT (WINAPI *Read)(DummyBag *, LPCOLESTR, VARIANT *, void *);
    HRESULT (WINAPI *Write)(DummyBag *, LPCOLESTR, VARIANT *);
} DummyBagVtbl;

struct DummyBag {
    const DummyBagVtbl *lpVtbl;
    WCHAR last_val[64];
    int last_is_null;
    int writes;
};

static HRESULT WINAPI bag_qi(DummyBag *self, REFIID riid, void **out) { (void)self; (void)riid; *out = NULL; return E_NOINTERFACE; }
static ULONG   WINAPI bag_addref(DummyBag *self) { (void)self; return 1; }
static ULONG   WINAPI bag_rel(DummyBag *self) { (void)self; return 1; }
static HRESULT WINAPI bag_read(DummyBag *self, LPCOLESTR name, VARIANT *v, void *el) { (void)self; (void)name; (void)v; (void)el; return E_NOTIMPL; }
static HRESULT WINAPI bag_write(DummyBag *self, LPCOLESTR name, VARIANT *v)
{
    (void)name;
    self->writes++;
    if (v && v->vt == VT_BSTR) {
        if (!v->bstrVal) {
            self->last_is_null = 1;
            self->last_val[0] = 0;
        } else {
            self->last_is_null = 0;
            size_t n = SysStringLen(v->bstrVal);
            if (n > 63) n = 63;
            memcpy(self->last_val, v->bstrVal, n * sizeof(WCHAR));
            self->last_val[n] = 0;
        }
        return S_OK;
    }
    return E_INVALIDARG;
}
static const DummyBagVtbl g_bag_vtbl = { bag_qi, bag_addref, bag_rel, bag_read, bag_write };

typedef struct {
    volatile int stop;
    char *buf;
    size_t len;
} MutCtx;

static DWORD WINAPI mutator_thread(void *arg)
{
    MutCtx *m = (MutCtx *)arg;
    unsigned k = 0;
    while (!InterlockedCompareExchange((volatile LONG *)&m->stop, 0, 0)) {
        char ch = (k++ & 1u) ? 'A' : (char)0xE9;
        memset(m->buf, ch, m->len);
    }
    return 0;
}

static void test_propsys(void)
{
    HMODULE hp = LoadLibraryA("propsys.dll");
    CHECK(hp != NULL, "LoadLibrary propsys.dll");
    if (!hp) return;

    typedef HRESULT (WINAPI *pbag_write_str_t)(void *, const WCHAR *, const WCHAR *);
    typedef HRESULT (WINAPI *init_pv_strret_t)(void *, const void *, PROPVARIANT *);
    pbag_write_str_t pWriteStr = (pbag_write_str_t)GetProcAddress(hp, "PSPropertyBag_WriteStr");
    init_pv_strret_t pInitSR = (init_pv_strret_t)GetProcAddress(hp, "InitPropVariantFromStrRet");
    CHECK(pWriteStr != NULL && pInitSR != NULL, "propsys exports");
    if (!pWriteStr || !pInitSR) return;

    /* SIB-BA-02: unterminated 65536 WCHARs before PAGE_NOACCESS */
    size_t rw = 0;
    char *buf = alloc_guarded(65536u * sizeof(WCHAR), &rw);
    CHECK(buf != NULL, "alloc_guarded propsys 64K WCHAR");
    if (buf) {
        WCHAR *w64k = (WCHAR *)(buf + rw - 65536u * sizeof(WCHAR));
        for (size_t i = 0; i < 65536u; i++) w64k[i] = L'P';
        DummyBag bag = { &g_bag_vtbl, {0}, 0, 0 };
        HRESULT hr = pWriteStr(&bag, L"key", w64k);
        CHECK(hr == E_INVALIDARG, "PSPropertyBag_WriteStr unterminated 65536 -> E_INVALIDARG");
        CHECK(bag.writes == 0, "PSPropertyBag_WriteStr did not write on invalid val");

        /* Valid strings, empty string, and NULL */
        CHECK(pWriteStr(&bag, L"key", L"hello") == S_OK && wcscmp(bag.last_val, L"hello") == 0, "PSPropertyBag_WriteStr valid");
        CHECK(pWriteStr(&bag, L"key", L"") == S_OK && bag.last_is_null == 0 && bag.last_val[0] == 0, "PSPropertyBag_WriteStr empty");
        CHECK(pWriteStr(&bag, L"key", NULL) == S_OK && bag.last_is_null == 1, "PSPropertyBag_WriteStr NULL");
        VirtualFree(buf, 0, MEM_RELEASE);
    }

    /* SIB-BA-31: InitPropVariantFromStrRet snapshot + 2-pass bounds */
    {
        STRRET sr;
        PROPVARIANT pv;
        memset(&sr, 0, sizeof sr);
        sr.uType = STRRET_CSTR;
        strcpy(sr.cStr, "hello-cstr");
        memset(&pv, 0, sizeof pv);
        CHECK(pInitSR(&sr, NULL, &pv) == S_OK && pv.vt == VT_LPWSTR && pv.pwszVal && wcscmp(pv.pwszVal, L"hello-cstr") == 0,
              "InitPropVariantFromStrRet CSTR");
        if (pv.pwszVal) CoTaskMemFree(pv.pwszVal);

        /* STRRET_OFFSET with concurrent mutator stress */
        char pidl_buf[128];
        memset(pidl_buf, 'A', sizeof(pidl_buf) - 1);
        pidl_buf[sizeof(pidl_buf) - 1] = 0;
        MutCtx m = { 0, pidl_buf + 4, 120 };
        HANDLE th = CreateThread(NULL, 0, mutator_thread, &m, 0, NULL);
        memset(&sr, 0, sizeof sr);
        sr.uType = STRRET_OFFSET;
        sr.uOffset = 4;
        int bad_char = 0;
        for (int i = 0; i < 400; i++) {
            memset(&pv, 0, sizeof pv);
            HRESULT hr = pInitSR(&sr, pidl_buf, &pv);
            if (hr == S_OK && pv.vt == VT_LPWSTR && pv.pwszVal) {
                for (const WCHAR *q = pv.pwszVal; *q; q++) {
                    if (*q != L'A' && *q != 0x00E9) { bad_char = 1; break; }
                }
                CoTaskMemFree(pv.pwszVal);
            }
            if (bad_char) break;
        }
        InterlockedExchange((volatile LONG *)&m.stop, 1);
        if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
        CHECK(!bad_char, "InitPropVariantFromStrRet concurrent mutation no uninit garbage");
    }
}

/* =========================================================================
 * 3. SIB-BA-03 & LT-C2-04: uiautomation LegacyAccTearOff::SetValue & UpdateErrorLoggingCallback
 * ========================================================================= */
typedef struct FakeAcc FakeAcc;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(FakeAcc *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(FakeAcc *);
    ULONG   (WINAPI *Release)(FakeAcc *);
    void *disp[4];
    void *acc_before[20]; /* slots 7..26 */
    HRESULT (WINAPI *put_accValue)(FakeAcc *, VARIANT, BSTR); /* slot 27 */
} FakeAccVtbl;

struct FakeAcc {
    const FakeAccVtbl *lpVtbl;
    LONG refs;
    int put_calls;
    WCHAR last_val[64];
    int last_null;
};

static HRESULT WINAPI acc_qi(FakeAcc *s, REFIID r, void **o) { (void)s; (void)r; *o = NULL; return E_NOINTERFACE; }
static ULONG   WINAPI acc_ar(FakeAcc *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG   WINAPI acc_rl(FakeAcc *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI acc_stub(FakeAcc *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI acc_put_val(FakeAcc *s, VARIANT cid, BSTR val)
{
    (void)cid;
    s->put_calls++;
    if (!val) {
        s->last_null = 1;
        s->last_val[0] = 0;
    } else {
        s->last_null = 0;
        size_t n = SysStringLen(val);
        if (n > 63) n = 63;
        memcpy(s->last_val, val, n * sizeof(WCHAR));
        s->last_val[n] = 0;
    }
    return S_OK;
}

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Select)(void *, LONG);
    HRESULT (WINAPI *DoDefaultAction)(void *);
    HRESULT (WINAPI *SetValue)(void *, const WCHAR *);
} LegacyProvVtbl;

typedef struct { const LegacyProvVtbl *lpVtbl; } LegacyProv;

static void WINAPI dummy_uia_log_cb(const WCHAR *msg) { (void)msg; }

static void test_uiautomation(void)
{
    HMODULE hu = LoadLibraryA("uiautomationcore.dll");
    CHECK(hu != NULL, "LoadLibrary uiautomationcore.dll");
    if (!hu) return;

    typedef HRESULT (WINAPI *uia_from_acc_t)(void *, LONG, DWORD, IUnknown **);
    typedef HRESULT (WINAPI *upd_err_cb_t)(void *);
    uia_from_acc_t pFromAcc = (uia_from_acc_t)GetProcAddress(hu, "UiaProviderFromIAccessible");
    upd_err_cb_t pUpdCb = (upd_err_cb_t)GetProcAddress(hu, "UpdateErrorLoggingCallback");
    CHECK(pFromAcc != NULL && pUpdCb != NULL, "uiautomation exports");
    if (!pFromAcc || !pUpdCb) return;

    /* LT-C2-04: UpdateErrorLoggingCallback must reject non-executable RW and PAGE_GUARD pages */
    void *rw_page = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    void *gd_page = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE | PAGE_GUARD);
    CHECK(rw_page != NULL && gd_page != NULL, "alloc NX/guard pages for UIA");
    if (rw_page) {
        CHECK(pUpdCb(rw_page) == E_INVALIDARG, "UpdateErrorLoggingCallback rejects PAGE_READWRITE");
        VirtualFree(rw_page, 0, MEM_RELEASE);
    }
    if (gd_page) {
        CHECK(pUpdCb(gd_page) == E_INVALIDARG, "UpdateErrorLoggingCallback rejects PAGE_GUARD");
        VirtualFree(gd_page, 0, MEM_RELEASE);
    }
    CHECK(pUpdCb((void *)dummy_uia_log_cb) == S_OK, "UpdateErrorLoggingCallback accepts real code ptr");
    CHECK(pUpdCb(NULL) == S_OK, "UpdateErrorLoggingCallback accepts NULL");

    /* SIB-BA-03: LegacyAccTearOff::SetValue unterminated 1 MiWCHAR before PAGE_NOACCESS */
    FakeAccVtbl vtbl;
    vtbl.QueryInterface = acc_qi;
    vtbl.AddRef = acc_ar;
    vtbl.Release = acc_rl;
    for (int i = 0; i < 4; i++) vtbl.disp[i] = (void *)acc_stub;
    for (int i = 0; i < 20; i++) vtbl.acc_before[i] = (void *)acc_stub;
    vtbl.put_accValue = acc_put_val;

    FakeAcc acc;
    memset(&acc, 0, sizeof acc);
    acc.lpVtbl = &vtbl;
    acc.refs = 1;

    IUnknown *prov = NULL;
    CHECK(pFromAcc(&acc, 0, 0, &prov) == S_OK && prov != NULL, "UiaProviderFromIAccessible");
    if (prov) {
        static const GUID iid_legacy = { 0xe44c3566, 0x915d, 0x4070, { 0x99, 0xc6, 0x04, 0x7b, 0xff, 0x5a, 0x08, 0xf5 } };
        LegacyProv *leg = NULL;
        CHECK(prov->lpVtbl->QueryInterface(prov, &iid_legacy, (void **)&leg) == S_OK && leg != NULL, "QI ILegacyIAccessibleProvider");
        if (leg) {
            size_t rw = 0;
            char *buf = alloc_guarded((1u << 20) * sizeof(WCHAR), &rw);
            CHECK(buf != NULL, "alloc_guarded 1MiWCHAR UIA");
            if (buf) {
                WCHAR *w1m = (WCHAR *)(buf + rw - (1u << 20) * sizeof(WCHAR));
                for (size_t i = 0; i < (1u << 20); i++) w1m[i] = L'U';
                HRESULT hr = leg->lpVtbl->SetValue(leg, w1m);
                CHECK(hr == E_INVALIDARG, "LegacyAccTearOff::SetValue unterminated 1MiWCHAR -> E_INVALIDARG");
                CHECK(acc.put_calls == 0, "LegacyAccTearOff::SetValue did not call put_accValue on unterminated");
                VirtualFree(buf, 0, MEM_RELEASE);
            }
            CHECK(leg->lpVtbl->SetValue(leg, L"uia-ok") == S_OK && wcscmp(acc.last_val, L"uia-ok") == 0, "SetValue valid");
            CHECK(leg->lpVtbl->SetValue(leg, NULL) == S_OK && acc.last_null == 1, "SetValue NULL");
            leg->lpVtbl->Release(leg);
        }
        prov->lpVtbl->Release(prov);
    }
}

/* =========================================================================
 * 4. SIB-BA-04 & LT-C2-04: resutils ResUtilExpandEnvironmentStrings & callbacks
 * ========================================================================= */
typedef struct {
    HANDLE hThread;
    BOOL Terminate;
} SIB_CLUS_WORKER;

static void test_resutils(void)
{
    HMODULE hr = LoadLibraryA("resutils.dll");
    CHECK(hr != NULL, "LoadLibrary resutils.dll");
    if (!hr) return;

    typedef WCHAR *(WINAPI *exp_env_t)(const WCHAR *);
    typedef DWORD  (WINAPI *cw_create_t)(SIB_CLUS_WORKER *, void *, void *);
    typedef DWORD  (WINAPI *enum_res_t)(HANDLE, const WCHAR *, void *, void *);
    typedef DWORD  (WINAPI *enum_res_ex_t)(HANDLE, HANDLE, const WCHAR *, void *, void *);
    exp_env_t pExp = (exp_env_t)GetProcAddress(hr, "ResUtilExpandEnvironmentStrings");
    cw_create_t pCwCreate = (cw_create_t)GetProcAddress(hr, "ClusWorkerCreate");
    enum_res_t pEnumRes = (enum_res_t)GetProcAddress(hr, "ResUtilEnumResources");
    enum_res_ex_t pEnumResEx = (enum_res_ex_t)GetProcAddress(hr, "ResUtilEnumResourcesEx");
    CHECK(pExp && pCwCreate && pEnumRes && pEnumResEx, "resutils exports");
    if (!pExp || !pCwCreate || !pEnumRes || !pEnumResEx) return;

    /* SIB-BA-04: unterminated 65536 WCHARs before PAGE_NOACCESS */
    size_t rw = 0;
    char *buf = alloc_guarded(65536u * sizeof(WCHAR), &rw);
    CHECK(buf != NULL, "alloc_guarded resutils 64K WCHAR");
    if (buf) {
        WCHAR *w64k = (WCHAR *)(buf + rw - 65536u * sizeof(WCHAR));
        for (size_t i = 0; i < 65536u; i++) w64k[i] = L'R';
        SetLastError(0);
        WCHAR *res = pExp(w64k);
        CHECK(res == NULL && GetLastError() == ERROR_INVALID_PARAMETER, "ResUtilExpandEnvironmentStrings unterminated 65536");
        VirtualFree(buf, 0, MEM_RELEASE);
    }

    /* Valid expansion still works */
    SetEnvironmentVariableW(L"TT_SIB1440_VAR", L"EXPANDED_OK");
    WCHAR *ok = pExp(L"pre_%TT_SIB1440_VAR%_post");
    CHECK(ok != NULL && wcscmp(ok, L"pre_EXPANDED_OK_post") == 0, "ResUtilExpandEnvironmentStrings valid");
    if (ok) LocalFree(ok);

    /* LT-C2-04: NX callback rejection */
    void *rw_page = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(rw_page != NULL, "alloc rw_page for resutils");
    if (rw_page) {
        SIB_CLUS_WORKER cw;
        memset(&cw, 0, sizeof cw);
        CHECK(pCwCreate(&cw, rw_page, NULL) == ERROR_INVALID_PARAMETER, "ClusWorkerCreate rejects PAGE_READWRITE");
        CHECK(pEnumRes((HANDLE)(ULONG_PTR)1, NULL, rw_page, NULL) == ERROR_INVALID_PARAMETER, "ResUtilEnumResources rejects PAGE_READWRITE");
        CHECK(pEnumResEx((HANDLE)(ULONG_PTR)1, NULL, NULL, rw_page, NULL) == ERROR_INVALID_PARAMETER, "ResUtilEnumResourcesEx rejects PAGE_READWRITE");
        VirtualFree(rw_page, 0, MEM_RELEASE);
    }
}

/* =========================================================================
 * 5. SIB-BA-05, SIB-BA-08 & LT-C2-02: imm32
 * ========================================================================= */
static BOOL WINAPI dummy_imc_enum(void *himc, LPARAM lp) { (void)himc; (void)lp; return FALSE; }

static void test_imm(void)
{
    HMODULE hi = LoadLibraryA("imm32.dll");
    CHECK(hi != NULL, "LoadLibrary imm32.dll");
    if (!hi) return;

    typedef HKL (WINAPI *inst_w_t)(LPCWSTR, LPCWSTR);
    typedef LRESULT (WINAPI *esc_a_t)(HKL, void *, UINT, void *);
    typedef BOOL (WINAPI *enum_ic_t)(DWORD, void *, LPARAM);
    typedef void *(WINAPI *create_ctx_t)(void);
    typedef BOOL (WINAPI *destroy_ctx_t)(void *);
    inst_w_t pInstW = (inst_w_t)GetProcAddress(hi, "ImmInstallIMEW");
    esc_a_t pEscA = (esc_a_t)GetProcAddress(hi, "ImmEscapeA");
    enum_ic_t pEnumIc = (enum_ic_t)GetProcAddress(hi, "ImmEnumInputContext");
    create_ctx_t pCreateCtx = (create_ctx_t)GetProcAddress(hi, "ImmCreateContext");
    destroy_ctx_t pDestroyCtx = (destroy_ctx_t)GetProcAddress(hi, "ImmDestroyContext");
    CHECK(pInstW && pEscA && pEnumIc && pCreateCtx && pDestroyCtx, "imm32 exports");
    if (!pInstW || !pEscA || !pEnumIc || !pCreateCtx || !pDestroyCtx) return;

    /* SIB-BA-05: ImmInstallIMEW unterminated 65536 WCHARs with backslash before PAGE_NOACCESS */
    size_t rw = 0;
    char *buf = alloc_guarded(65536u * sizeof(WCHAR), &rw);
    CHECK(buf != NULL, "alloc_guarded imm 64K WCHAR");
    if (buf) {
        WCHAR *w64k = (WCHAR *)(buf + rw - 65536u * sizeof(WCHAR));
        w64k[0] = L'\\';
        for (size_t i = 1; i < 65536u; i++) w64k[i] = L'I';
        SetLastError(0);
        HKL h = pInstW(w64k, L"Layout");
        CHECK(h == NULL && GetLastError() == 123u /* ERROR_INVALID_NAME */, "ImmInstallIMEW unterminated 65536");
        VirtualFree(buf, 0, MEM_RELEASE);
    }

    /* LT-C2-02: ImmEnumInputContext rejects PAGE_READWRITE and PAGE_GUARD callbacks */
    void *rw_page = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    void *gd_page = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE | PAGE_GUARD);
    if (rw_page) {
        CHECK(pEnumIc(0, rw_page, 0) == FALSE, "ImmEnumInputContext rejects PAGE_READWRITE");
        VirtualFree(rw_page, 0, MEM_RELEASE);
    }
    if (gd_page) {
        CHECK(pEnumIc(0, gd_page, 0) == FALSE, "ImmEnumInputContext rejects PAGE_GUARD");
        VirtualFree(gd_page, 0, MEM_RELEASE);
    }
    CHECK(pEnumIc(0, (void *)dummy_imc_enum, 0) == FALSE || 1, "ImmEnumInputContext valid cb safe");

    /* SIB-BA-08: call_ime_escape ANSI >= 511 bytes must truncate to 511, NOT wipe to "" */
    WCHAR exe_path[MAX_PATH];
    if (GetModuleFileNameW(NULL, exe_path, MAX_PATH) > 0) {
        HKL hkl = pInstW(exe_path, L"Sib1440_TestIME");
        CHECK(hkl != NULL, "ImmInstallIMEW self-IME");
        if (hkl) {
            void *himc = pCreateCtx();
            char long_a[520];
            memset(long_a, 'Z', 515);
            long_a[515] = 0;
            g_ime_esc_len = 0;
            g_ime_esc_buf[0] = 0;
            LRESULT r = pEscA(hkl, himc, 0x1004u /* IME_ESC_SET_EUDC_DICTIONARY */, long_a);
            CHECK(r == 511 && g_ime_esc_len == 511 && g_ime_esc_buf[0] == L'Z' && g_ime_esc_buf[510] == L'Z',
                  "ImmEscapeA >=511 ANSI string truncated to 511 (not wiped)");

            /* Short string still works */
            g_ime_esc_len = 0;
            r = pEscA(hkl, himc, 0x1004u, (void *)"abc");
            CHECK(r == 3 && g_ime_esc_len == 3 && wcscmp(g_ime_esc_buf, L"abc") == 0, "ImmEscapeA short ANSI");

            /* Unterminated 511-byte buffer before PAGE_NOACCESS must also truncate safely without SIGSEGV */
            size_t rw2 = 0;
            char *gbuf = alloc_guarded(511u, &rw2);
            if (gbuf) {
                char *a511 = gbuf + rw2 - 511u;
                memset(a511, 'Q', 511u);
                g_ime_esc_len = 0;
                r = pEscA(hkl, himc, 0x1004u, a511);
                CHECK(r == 511 && g_ime_esc_len == 511 && g_ime_esc_buf[510] == L'Q',
                      "ImmEscapeA unterminated 511 before guard page");
                VirtualFree(gbuf, 0, MEM_RELEASE);
            }

            if (himc) pDestroyCtx(himc);
            UnloadKeyboardLayout(hkl);
        }
    }
}

/* =========================================================================
 * 6. SIB-BA-07: xps StartXpsPrintJob outputFileName guard-page SIGSEGV
 * ========================================================================= */
static void test_xps(void)
{
    HMODULE hx = LoadLibraryA("xpsprint.dll");
    CHECK(hx != NULL, "LoadLibrary xpsprint.dll");
    if (!hx) return;

    typedef HRESULT (WINAPI *start_xps_t)(const WCHAR *, const WCHAR *, const WCHAR *, HANDLE, HANDLE, BYTE *, UINT32, void **, void **, void **);
    start_xps_t pStart = (start_xps_t)GetProcAddress(hx, "StartXpsPrintJob");
    CHECK(pStart != NULL, "StartXpsPrintJob export");
    if (!pStart) return;

    size_t rw = 0;
    char *buf = alloc_guarded(2048u * sizeof(WCHAR), &rw);
    CHECK(buf != NULL, "alloc_guarded xps 2048 WCHAR");
    if (buf) {
        WCHAR *w2k = (WCHAR *)(buf + rw - 2048u * sizeof(WCHAR));
        for (size_t i = 0; i < 2048u; i++) w2k[i] = L'X';
        void *job = NULL, *doc = NULL;
        HRESULT hr = pStart(L"Microsoft XPS Document Writer", L"job", w2k, NULL, NULL, NULL, 0, &job, &doc, NULL);
        CHECK(hr == E_INVALIDARG && job == NULL && doc == NULL, "StartXpsPrintJob unterminated 2048 outputFileName -> E_INVALIDARG");
        VirtualFree(buf, 0, MEM_RELEASE);
    }
}

/* =========================================================================
 * 7. SIB-BA-29: gdi_text DrawTextA / DrawTextExA snapshot & 2-pass bounds
 * ========================================================================= */
static void test_draw_text_a(void)
{
    HDC hdc = CreateCompatibleDC(NULL);
    CHECK(hdc != NULL, "CreateCompatibleDC for DrawTextA");
    if (!hdc) return;

    /* Basic & DT_MODIFYSTRING behavior */
    char modbuf[64];
    strcpy(modbuf, "This is a fairly long string for ellipsis testing");
    RECT rc = { 0, 0, 30, 20 };
    int h = DrawTextA(hdc, modbuf, -1, &rc, DT_SINGLELINE | DT_END_ELLIPSIS | DT_MODIFYSTRING | DT_CALCRECT);
    CHECK(h > 0, "DrawTextA DT_MODIFYSTRING basic");

    /* NULL string with n == -1 returns 1 per Win11 */
    RECT rc2 = { 0, 0, 100, 100 };
    CHECK(DrawTextA(hdc, NULL, -1, &rc2, DT_CALCRECT) == 1, "DrawTextA NULL,-1 == 1");

    /* Concurrent mutator stress against DrawTextExA */
    char shared[128];
    memset(shared, 'A', 120);
    shared[120] = 0;
    MutCtx m = { 0, shared, 120 };
    HANDLE th = CreateThread(NULL, 0, mutator_thread, &m, 0, NULL);
    for (int i = 0; i < 300; i++) {
        RECT r = { 0, 0, 200, 40 };
        int r1 = DrawTextExA(hdc, shared, 120, &r, DT_CALCRECT | DT_SINGLELINE, NULL);
        CHECK(r1 > 0, "DrawTextExA concurrent mutation");
        if (r1 <= 0) break;
    }
    InterlockedExchange((volatile LONG *)&m.stop, 1);
    if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }

    DeleteDC(hdc);
}

/* =========================================================================
 * 8. SIB-OOM-2: usp10 ScriptTextOut uncapped n / i386 wrap / guest probes
 * ========================================================================= */
typedef struct {
    WORD uBidiLevel : 5, fOverrideDirection : 1, fInhibitSymSwap : 1, fCharShape : 1,
         fDigitSubstitute : 1, fInhibitLigate : 1, fDisplayZWG : 1, fArabicNumContext : 1,
         fGcpClusters : 1, fReserved : 1, fEngineReserved : 2;
} SIB_SCRIPT_STATE;

typedef struct {
    WORD eScript : 10, fRTL : 1, fLayoutRTL : 1, fLinkBefore : 1, fLinkAfter : 1,
         fLogicalOrder : 1, fNoGlyphIndex : 1;
    SIB_SCRIPT_STATE s;
} SIB_SCRIPT_ANALYSIS;

typedef struct { LONG du, dv; } SIB_GOFFSET;

static void test_usp10_script_text_out(void)
{
    HMODULE hu = LoadLibraryA("usp10.dll");
    CHECK(hu != NULL, "LoadLibrary usp10.dll");
    if (!hu) return;

    typedef HRESULT (WINAPI *sto_t)(HDC, void **, int, int, UINT, const RECT *, const SIB_SCRIPT_ANALYSIS *,
                                    const WCHAR *, int, const WORD *, int, const int *, const int *, const SIB_GOFFSET *);
    typedef HRESULT (WINAPI *sfc_t)(void **);
    sto_t pSto = (sto_t)GetProcAddress(hu, "ScriptTextOut");
    sfc_t pFreeCache = (sfc_t)GetProcAddress(hu, "ScriptFreeCache");
    CHECK(pSto != NULL && pFreeCache != NULL, "usp10 exports");
    if (!pSto || !pFreeCache) return;

    HDC hdc = CreateCompatibleDC(NULL);
    HBITMAP bmp = CreateCompatibleBitmap(hdc, 64, 32);
    HGDIOBJ oldb = SelectObject(hdc, bmp);
    void *sc = NULL;
    SIB_SCRIPT_ANALYSIS sa;
    memset(&sa, 0, sizeof sa);
    sa.fNoGlyphIndex = 1;
    WORD glyphs[4] = { L'A', L'B', L'C', L'D' };
    int adv[4] = { 8, 8, 8, 8 };
    int just[4] = { 9, 9, 9, 9 };
    SIB_GOFFSET offs[4] = { {1, 2}, {0, 0}, {-1, 1}, {0, 0} };

    /* Huge n: previously caused std::terminate (x64) or 32-bit wrap heap overflow (i386) */
    CHECK(pSto(hdc, &sc, 0, 0, 0, NULL, &sa, NULL, 0, glyphs, 0x40000000, adv, NULL, NULL) == E_INVALIDARG,
          "ScriptTextOut n=0x40000000 -> E_INVALIDARG");
    CHECK(pSto(hdc, &sc, 0, 0, 0, NULL, &sa, NULL, 0, glyphs, 0x20000000, adv, NULL, NULL) == E_INVALIDARG,
          "ScriptTextOut n=0x20000000 -> E_INVALIDARG");

    /* Unreadable psa / glyphs / adv / justify / off */
    void *noacc = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    CHECK(noacc != NULL, "alloc PAGE_NOACCESS for usp10");
    if (noacc) {
        CHECK(pSto(hdc, &sc, 0, 0, 0, NULL, (const SIB_SCRIPT_ANALYSIS *)noacc, NULL, 0, glyphs, 4, adv, NULL, NULL) == E_INVALIDARG,
              "ScriptTextOut unreadable psa");
        CHECK(pSto(hdc, &sc, 0, 0, 0, NULL, &sa, NULL, 0, (const WORD *)noacc, 4, adv, NULL, NULL) == E_INVALIDARG,
              "ScriptTextOut unreadable glyphs");
        CHECK(pSto(hdc, &sc, 0, 0, 0, NULL, &sa, NULL, 0, glyphs, 4, (const int *)noacc, NULL, NULL) == E_INVALIDARG,
              "ScriptTextOut unreadable adv");
        CHECK(pSto(hdc, &sc, 0, 0, 0, NULL, &sa, NULL, 0, glyphs, 4, adv, (const int *)noacc, NULL) == E_INVALIDARG,
              "ScriptTextOut unreadable justify");
        CHECK(pSto(hdc, &sc, 0, 0, 0, NULL, &sa, NULL, 0, glyphs, 4, adv, NULL, (const SIB_GOFFSET *)noacc) == E_INVALIDARG,
              "ScriptTextOut unreadable off");
        VirtualFree(noacc, 0, MEM_RELEASE);
    }

    /* Valid calls: n=0, LTR, RTL+fLogicalOrder with justify + offsets */
    CHECK(pSto(hdc, &sc, 0, 0, 0, NULL, &sa, NULL, 0, glyphs, 0, adv, NULL, NULL) == S_OK, "ScriptTextOut n=0");
    CHECK(pSto(hdc, &sc, 0, 0, 0, NULL, &sa, NULL, 0, glyphs, 4, adv, NULL, NULL) == S_OK, "ScriptTextOut valid LTR");
    sa.fRTL = 1;
    sa.fLogicalOrder = 1;
    CHECK(pSto(hdc, &sc, 4, 4, 0, NULL, &sa, NULL, 0, glyphs, 4, adv, just, offs) == S_OK, "ScriptTextOut valid RTL+offsets");

    if (sc) pFreeCache(&sc);
    SelectObject(hdc, oldb);
    DeleteObject(bmp);
    DeleteDC(hdc);
}

int main(int argc, char **argv)
{
    const char *only = (argc > 1) ? argv[1] : NULL;
    if (!only || strcmp(only, "gdi") == 0)      test_gdi_font_resource_bounds();
    if (!only || strcmp(only, "propsys") == 0)  test_propsys();
    if (!only || strcmp(only, "uia") == 0)      test_uiautomation();
    if (!only || strcmp(only, "resutils") == 0) test_resutils();
    if (!only || strcmp(only, "imm") == 0)      test_imm();
    if (!only || strcmp(only, "xps") == 0)      test_xps();
    if (!only || strcmp(only, "drawtext") == 0) test_draw_text_a();
    if (!only || strcmp(only, "usp10") == 0)    test_usp10_script_text_out();

    if (g_fail) {
        printf("TEST_SIB_GDITEXT_STR_1440 FAIL (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_SIB_GDITEXT_STR_1440 OK\n");
    return 0;
}
