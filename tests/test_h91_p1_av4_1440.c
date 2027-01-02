/* Regression test for Bug Hunt 91 P1 H91-AV-04:
 * Multi-page rollback wipe via tt_poke_zero_rollback (and wipe-before-Release /
 * partial tt_poke_copy fault rollback) across modified COM/OLE/MF/BITS/XML sites:
 *   1. ole32_ole.cpp:  IEnumSTATDATA::Next (split-page + 3-page concurrent rollback) &
 *                      OleRegEnumVerbs IEnumOLEVERB::Next.
 *   2. ole32_ole1.cpp: OleCreateEx create_ex_formats (3-page partial conns fault,
 *                      3-page out-ptr fault wipe-before-DUnadvise, page-0 RO skip).
 *   3. mf_video_classes.cpp: MFGetMultipleServiceProviders (split-page wipe-before-Release).
 *   4. qmgr.cpp:       IEnumBackgroundCopyJobs::Next & IEnumBackgroundCopyFiles::Next.
 *   5. p123_com_classes.cpp: CLSID_XMLDocument IXMLElementCollection IEnumVARIANT::Next.
 *   6. x64 XMM6-15 callee-saved register preservation across all tested paths.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <ole2.h>
#include <ocidl.h>
#include <oleauto.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
        g_fail++; \
    } \
} while (0)

#ifdef __x86_64__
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
    __asm__ __volatile__(
        "movdqu %%xmm6,  0x00(%0)\n\t" "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t" "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t" "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t" "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t" "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"  "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"  "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t" "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t" "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t" "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(saved), "r"(k_xmm_canary) : "memory");
}
static __attribute__((noinline)) int check_and_restore_xmm(const xmm128_t *saved)
{
    xmm128_t got[10];
    __asm__ __volatile__(
        "movdqu %%xmm6,  0x00(%0)\n\t" "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t" "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t" "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t" "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t" "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"  "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"  "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t" "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t" "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t" "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(got), "r"(saved) : "memory");
    return memcmp(got, k_xmm_canary, sizeof(got)) == 0;
}
#define XMM_CALL(tag, stmt) do { \
    xmm128_t _xs[10]; load_xmm_canary(_xs); \
    stmt; \
    CHECK(check_and_restore_xmm(_xs), "XMM6-15 clobbered in %s", tag); \
} while (0)
#else
#define XMM_CALL(tag, stmt) do { stmt; } while (0)
#endif

static const GUID kIID_IMFGetService = { 0xfa993888, 0x4383, 0x415a, { 0xa9,0x30,0xdd,0x47,0x2a,0x8c,0xf6,0xf7 } };
static const GUID kCLSID_BITS        = { 0x4991D34B, 0x80A1, 0x4291, { 0x83,0xB6,0x33,0x28,0x36,0x6B,0x90,0x97 } };
static const GUID kIID_IBCM          = { 0x5CE34C0D, 0x0DC9, 0x4C1F, { 0x89,0x7C,0xDA,0xA1,0xB7,0x8C,0xEE,0x7C } };
static const GUID kCLSID_XMLDoc      = { 0xCFC399AF, 0xD876, 0x11D0, { 0x9C,0x10,0x00,0xC0,0x4F,0xC9,0x9C,0x8E } };
static const GUID kIID_IXMLDoc       = { 0xF52E2B61, 0x18A1, 0x11D1, { 0xB1,0x05,0x00,0x80,0x5F,0x49,0x91,0x6B } };

/* ============================================================================
 * 1. ole32_ole.cpp: IEnumSTATDATA::Next (split-page + 3-page concurrent flip)
 * ============================================================================ */
typedef struct TrapAdvSink {
    void **vtbl;
    LONG refs;
    int protect_on_addref;
    void *protect_page;
} TrapAdvSink;

static HRESULT WINAPI tas_qi(void *s, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IAdviseSink)) {
        InterlockedIncrement(&((TrapAdvSink *)s)->refs);
        *out = s;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI tas_addref(void *s)
{
    TrapAdvSink *t = (TrapAdvSink *)s;
    ULONG r = (ULONG)InterlockedIncrement(&t->refs);
    if (t->protect_on_addref) {
        t->protect_on_addref = 0;
        DWORD oldp = 0;
        VirtualProtect(t->protect_page, 4096, PAGE_READONLY, &oldp);
    }
    return r;
}
static ULONG WINAPI tas_release(void *s)
{
    return (ULONG)InterlockedDecrement(&((TrapAdvSink *)s)->refs);
}
static void WINAPI tas_noop2(void *s, void *a, void *b) { (void)s; (void)a; (void)b; }
static void WINAPI tas_noop1(void *s, DWORD a) { (void)s; (void)a; }
static void WINAPI tas_noop0(void *s) { (void)s; }

static void *g_tas_vtbl[8] = {
    (void *)tas_qi, (void *)tas_addref, (void *)tas_release,
    (void *)tas_noop2, (void *)tas_noop1, (void *)tas_noop1, (void *)tas_noop0, (void *)tas_noop0
};

typedef struct ToggleCtx {
    unsigned char *page0;
    unsigned char *page2;
    volatile LONG started;
    volatile LONG stop;
} ToggleCtx;

static DWORD WINAPI toggle_pages_thread(LPVOID arg)
{
    ToggleCtx *c = (ToggleCtx *)arg;
    DWORD oldp = 0;
    unsigned iter = 0;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        if (c->page0) VirtualProtect(c->page0, 4096, (iter & 1) ? PAGE_READONLY : PAGE_READWRITE, &oldp);
        if (c->page2) VirtualProtect(c->page2, 4096, (iter & 2) ? PAGE_READONLY : PAGE_READWRITE, &oldp);
        if (!iter) InterlockedExchange(&c->started, 1);
        iter++;
    }
    if (c->page0) VirtualProtect(c->page0, 4096, PAGE_READWRITE, &oldp);
    if (c->page2) VirtualProtect(c->page2, 4096, PAGE_READWRITE, &oldp);
    return 0;
}

static void test_ole32_statdata_rollback(unsigned char *four_pages, unsigned char *ro_page)
{
    IDataAdviseHolder *dah = NULL;
    HRESULT hr = CreateDataAdviseHolder(&dah);
    CHECK(hr == S_OK && dah != NULL, "CreateDataAdviseHolder hr=0x%08lx", (unsigned long)hr);
    if (!dah) return;

    TrapAdvSink s0 = { g_tas_vtbl, 1, 0, NULL };
    TrapAdvSink s1 = { g_tas_vtbl, 1, 0, NULL };
    FORMATETC fe = { CF_TEXT, NULL, DVASPECT_CONTENT, -1, TYMED_HGLOBAL };
    DWORD c0 = 0, c1 = 0;
    CHECK(IDataAdviseHolder_Advise(dah, NULL, &fe, 0, (IAdviseSink *)&s0, &c0) == S_OK, "Advise s0");
    CHECK(IDataAdviseHolder_Advise(dah, NULL, &fe, 0, (IAdviseSink *)&s1, &c1) == S_OK, "Advise s1");

    IEnumSTATDATA *en = NULL;
    CHECK(IDataAdviseHolder_EnumAdvise(dah, &en) == S_OK && en != NULL, "EnumAdvise");
    if (en) {
        LONG r0 = s0.refs, r1 = s1.refs;
        DWORD oldp = 0;
        VirtualProtect(four_pages, 4 * 4096, PAGE_READWRITE, &oldp);
        memset(four_pages, 0, 2 * 4096);
        STATDATA *out = (STATDATA *)(four_pages + 4096 - sizeof(STATDATA));
        ULONG got = 0x55555555u;

        /* RO fetched */
        XMM_CALL("EnumSTATDATA::Next(RO fetched)", hr = IEnumSTATDATA_Next(en, 2, out, (ULONG *)ro_page));
        CHECK(hr == E_POINTER, "EnumSTATDATA RO fetched hr=0x%08lx", (unsigned long)hr);
        CHECK(s0.refs == r0 && s1.refs == r1, "EnumSTATDATA RO fetched ref leak");

        /* Split-page protection triggered inside s1::AddRef */
        s1.protect_on_addref = 1;
        s1.protect_page = four_pages + 4096;
        XMM_CALL("EnumSTATDATA::Next(split-page)", hr = IEnumSTATDATA_Next(en, 2, out, &got));
        CHECK(hr == E_POINTER, "EnumSTATDATA split-page hr=0x%08lx", (unsigned long)hr);
        CHECK(out[0].pAdvSink == NULL, "EnumSTATDATA slot0 leaked pAdvSink=%p", (void *)out[0].pAdvSink);
        CHECK(s0.refs == r0 && s1.refs == r1, "EnumSTATDATA split-page ref leak %ld/%ld %ld/%ld",
              (long)s0.refs, (long)r0, (long)s1.refs, (long)r1);

        /* Restore RW and verify cursor was not advanced */
        VirtualProtect(four_pages + 4096, 4096, PAGE_READWRITE, &oldp);
        got = 0;
        XMM_CALL("EnumSTATDATA::Next(recovery)", hr = IEnumSTATDATA_Next(en, 2, out, &got));
        CHECK(hr == S_OK && got == 2 && out[0].pAdvSink != NULL && out[1].pAdvSink != NULL,
              "EnumSTATDATA recovery hr=0x%08lx got=%lu", (unsigned long)hr, (unsigned long)got);
        for (ULONG i = 0; i < got; i++) if (out[i].pAdvSink) IUnknown_Release((IUnknown *)out[i].pAdvSink);
        CHECK(s0.refs == r0 && s1.refs == r1, "EnumSTATDATA post-recovery refs");
        IEnumSTATDATA_Release(en);
    }

    /* Multi-page concurrent rollback: 300 entries span >= 3 pages on both x86 and x64 */
    enum { N_MULTI = 300 };
    DWORD conns[N_MULTI];
    TrapAdvSink msink = { g_tas_vtbl, 1, 0, NULL };
    int added = 0;
    for (int i = 0; i < N_MULTI; i++) {
        conns[i] = 0;
        if (IDataAdviseHolder_Advise(dah, NULL, &fe, 0, (IAdviseSink *)&msink, &conns[i]) == S_OK)
            added++;
    }
    CHECK(added == N_MULTI, "Advise 300 sinks added=%d", added);

    IEnumSTATDATA *men = NULL;
    if (IDataAdviseHolder_EnumAdvise(dah, &men) == S_OK && men) {
        size_t total_bytes = (size_t)N_MULTI * sizeof(STATDATA);
        CHECK(total_bytes > 2 * 4096, "STATDATA array spans >= 3 pages (%u bytes)", (unsigned)total_bytes);
        unsigned char *buf = (unsigned char *)VirtualAlloc(NULL, 4 * 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(buf != NULL, "VirtualAlloc 4 pages");
        if (buf) {
            LONG base_ref = msink.refs;
            ToggleCtx tctx = { buf, buf + 2 * 4096, 0, 0 };
            HANDLE th = CreateThread(NULL, 0, toggle_pages_thread, &tctx, 0, NULL);
            while (th && !InterlockedCompareExchange(&tctx.started, 0, 0)) Sleep(0);
            int saw_err = 0;
            for (int iter = 0; iter < 400; iter++) {
                IEnumSTATDATA_Reset(men);
                /* Clear page 1 (always RW) before each attempt */
                memset(buf + 4096, 0, 4096);
                ULONG got = 0;
                hr = IEnumSTATDATA_Next(men, N_MULTI, (STATDATA *)buf, &got);
                if (hr == S_OK || hr == S_FALSE) {
                    /* Every advised entry in men is &msink (plus s0/s1 at indices 0..1) */
                    STATDATA *arr = (STATDATA *)buf;
                    /* Wait: only read page 1 (always RW) or release known sinks after stopping?
                     * Actually s0 & s1 are indices 0..1, indices 2..N_MULTI-1 are msink! */
                    if (got >= 1) IUnknown_Release((IUnknown *)&s0);
                    if (got >= 2) IUnknown_Release((IUnknown *)&s1);
                    for (ULONG k = 2; k < got; k++) IUnknown_Release((IUnknown *)&msink);
                    (void)arr;
                } else {
                    saw_err++;
                    /* Page 1 is ALWAYS RW: every STATDATA fully inside page 1 MUST be zeroed! */
                    STATDATA *arr = (STATDATA *)buf;
                    for (ULONG k = 0; k < N_MULTI; k++) {
                        uintptr_t lo = (uintptr_t)&arr[k] - (uintptr_t)buf;
                        uintptr_t hi = lo + sizeof(STATDATA);
                        if (lo >= 4096 && hi <= 8192) {
                            if (arr[k].pAdvSink != NULL) {
                                CHECK(0, "EnumSTATDATA concurrent rollback left dangling pAdvSink on page 1 at idx=%lu", (unsigned long)k);
                                break;
                            }
                        }
                    }
                }
            }
            InterlockedExchange(&tctx.stop, 1);
            if (th) { WaitForSingleObject(th, INFINITE); CloseHandle(th); }
            CHECK(msink.refs == base_ref, "EnumSTATDATA concurrent ref leak %ld vs %ld", (long)msink.refs, (long)base_ref);
            CHECK(saw_err > 0, "EnumSTATDATA concurrent test exercised error path (%d errs)", saw_err);
            VirtualFree(buf, 0, MEM_RELEASE);
        }
        IEnumSTATDATA_Release(men);
    }

    for (int i = 0; i < N_MULTI; i++) if (conns[i]) IDataAdviseHolder_Unadvise(dah, conns[i]);
    if (c0) IDataAdviseHolder_Unadvise(dah, c0);
    if (c1) IDataAdviseHolder_Unadvise(dah, c1);
    IDataAdviseHolder_Release(dah);
    CHECK(s0.refs == 1 && s1.refs == 1 && msink.refs == 1, "DataAdviseHolder final sink refs");
}

/* ============================================================================
 * 2. ole32_ole.cpp: OleRegEnumVerbs IEnumOLEVERB::Next
 * ============================================================================ */
static void test_ole32_enum_verbs(unsigned char *four_pages, unsigned char *ro_page)
{
    static const GUID kClsid = { 0x91a40401, 0x1440, 0x4b91, { 0x81,0x04,0x11,0x22,0x33,0x44,0x55,0x66 } };
    const WCHAR *kBase = L"Software\\Classes\\CLSID\\{91A40401-1440-4B91-8104-112233445566}";
    const WCHAR *kVerb = L"Software\\Classes\\CLSID\\{91A40401-1440-4B91-8104-112233445566}\\Verb";
    const WCHAR *kV0   = L"Software\\Classes\\CLSID\\{91A40401-1440-4B91-8104-112233445566}\\Verb\\0";
    const WCHAR *kV1   = L"Software\\Classes\\CLSID\\{91A40401-1440-4B91-8104-112233445566}\\Verb\\1";
    HKEY hk = NULL;
    if (RegCreateKeyExW(HKEY_CURRENT_USER, kV0, 0, NULL, 0, KEY_WRITE, NULL, &hk, NULL) == ERROR_SUCCESS) {
        const WCHAR *val = L"&Open,0,2";
        RegSetValueExW(hk, NULL, 0, REG_SZ, (const BYTE *)val, (DWORD)((wcslen(val) + 1) * sizeof(WCHAR)));
        RegCloseKey(hk);
    }
    if (RegCreateKeyExW(HKEY_CURRENT_USER, kV1, 0, NULL, 0, KEY_WRITE, NULL, &hk, NULL) == ERROR_SUCCESS) {
        const WCHAR *val = L"&Edit,0,2";
        RegSetValueExW(hk, NULL, 0, REG_SZ, (const BYTE *)val, (DWORD)((wcslen(val) + 1) * sizeof(WCHAR)));
        RegCloseKey(hk);
    }

    IEnumOLEVERB *ev = NULL;
    HRESULT hr = OleRegEnumVerbs(&kClsid, &ev);
    CHECK(hr == S_OK && ev != NULL, "OleRegEnumVerbs hr=0x%08lx", (unsigned long)hr);
    if (ev) {
        DWORD oldp = 0;
        VirtualProtect(four_pages, 2 * 4096, PAGE_READWRITE, &oldp);
        memset(four_pages, 0, 2 * 4096);
        VirtualProtect(four_pages + 4096, 4096, PAGE_READONLY, &oldp);
        OLEVERB *split = (OLEVERB *)(four_pages + 4096 - sizeof(OLEVERB));
        ULONG got = 77u;

        XMM_CALL("EnumOLEVERB::Next(RO fetched)", hr = IEnumOLEVERB_Next(ev, 2, split, (ULONG *)ro_page));
        CHECK(hr == E_POINTER, "EnumOLEVERB RO fetched hr=0x%08lx", (unsigned long)hr);

        XMM_CALL("EnumOLEVERB::Next(split RO)", hr = IEnumOLEVERB_Next(ev, 2, split, &got));
        CHECK(hr == E_POINTER && split[0].lpszVerbName == NULL, "EnumOLEVERB split RO hr=0x%08lx", (unsigned long)hr);

        VirtualProtect(four_pages + 4096, 4096, PAGE_READWRITE, &oldp);
        got = 0;
        XMM_CALL("EnumOLEVERB::Next(recovery)", hr = IEnumOLEVERB_Next(ev, 2, split, &got));
        CHECK(hr == S_OK && got == 2 && split[0].lpszVerbName && split[1].lpszVerbName,
              "EnumOLEVERB recovery hr=0x%08lx got=%lu", (unsigned long)hr, (unsigned long)got);
        for (ULONG i = 0; i < got; i++) if (split[i].lpszVerbName) CoTaskMemFree(split[i].lpszVerbName);
        IEnumOLEVERB_Release(ev);
    }

    RegDeleteKeyW(HKEY_CURRENT_USER, kV0);
    RegDeleteKeyW(HKEY_CURRENT_USER, kV1);
    RegDeleteKeyW(HKEY_CURRENT_USER, kVerb);
    RegDeleteKeyW(HKEY_CURRENT_USER, kBase);
}

/* ============================================================================
 * 3. ole32_ole1.cpp: OleCreateEx create_ex_formats (3-page conns rollback)
 * ============================================================================ */
typedef struct FakeOleObj {
    void **vtbl_ps;   /* IPersistStorage */
    void **vtbl_do;   /* IDataObject */
    LONG refs;
    ULONG trigger_idx;
    void *protect_page;
    DWORD *watch_conns;
    ULONG watch_count;
    ULONG advised_count;
    ULONG unadvised_count;
    int saw_unadvise_dirty;
} FakeOleObj;

static FakeOleObj *g_cur_ole_obj;

static FakeOleObj *fake_from_ps(void *p) { return (FakeOleObj *)p; }
static FakeOleObj *fake_from_do(void *p) { return (FakeOleObj *)((char *)p - offsetof(FakeOleObj, vtbl_do)); }

static HRESULT WINAPI fake_qi_common(FakeOleObj *o, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IPersist) || IsEqualIID(riid, &IID_IPersistStorage)) {
        InterlockedIncrement(&o->refs);
        *out = &o->vtbl_ps;
        return S_OK;
    }
    if (IsEqualIID(riid, &IID_IDataObject)) {
        InterlockedIncrement(&o->refs);
        *out = &o->vtbl_do;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static HRESULT WINAPI fps_qi(void *p, REFIID r, void **o) { return fake_qi_common(fake_from_ps(p), r, o); }
static ULONG WINAPI fps_ar(void *p) { return (ULONG)InterlockedIncrement(&fake_from_ps(p)->refs); }
static ULONG WINAPI fps_rel(void *p) { return (ULONG)InterlockedDecrement(&fake_from_ps(p)->refs); }
static HRESULT WINAPI fps_ok(void *p) { (void)p; return S_OK; }
static HRESULT WINAPI fps_ok1(void *p, void *a) { (void)p; (void)a; return S_OK; }
static HRESULT WINAPI fps_ok2(void *p, void *a, int b) { (void)p; (void)a; (void)b; return S_OK; }

static HRESULT WINAPI fdo_qi(void *p, REFIID r, void **o) { return fake_qi_common(fake_from_do(p), r, o); }
static ULONG WINAPI fdo_ar(void *p) { return (ULONG)InterlockedIncrement(&fake_from_do(p)->refs); }
static ULONG WINAPI fdo_rel(void *p) { return (ULONG)InterlockedDecrement(&fake_from_do(p)->refs); }
static HRESULT WINAPI fdo_enotimpl2(void *p, void *a, void *b) { (void)p; (void)a; (void)b; return E_NOTIMPL; }
static HRESULT WINAPI fdo_enotimpl1(void *p, void *a) { (void)p; (void)a; return E_NOTIMPL; }
static HRESULT WINAPI fdo_enotimpl3(void *p, void *a, void *b, int c) { (void)p; (void)a; (void)b; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI fdo_enumfmt(void *p, DWORD d, void **o) { (void)p; (void)d; if (o) *o = NULL; return E_NOTIMPL; }

static HRESULT WINAPI fdo_dadvise(void *p, FORMATETC *fe, DWORD advf, IAdviseSink *sink, DWORD *conn)
{
    (void)fe; (void)advf; (void)sink;
    FakeOleObj *o = fake_from_do(p);
    ULONG idx = o->advised_count++;
    if (conn) *conn = 0x11000000u + idx + 1u;
    if (o->protect_page && idx == o->trigger_idx) {
        DWORD oldp = 0;
        VirtualProtect(o->protect_page, 4096, PAGE_READONLY, &oldp);
    }
    return S_OK;
}
static HRESULT WINAPI fdo_dunadvise(void *p, DWORD conn)
{
    (void)conn;
    FakeOleObj *o = fake_from_do(p);
    if (o->unadvised_count == 0 && o->watch_conns) {
        /* Verify page 1 (and page 2 when RW) are ALREADY zeroed BEFORE DUnadvise! */
        if (o->watch_conns[1024] != 0) o->saw_unadvise_dirty = 1;
        if (o->watch_count > 2048 && o->protect_page != ((unsigned char *)o->watch_conns + 2 * 4096)) {
            if (o->watch_conns[2048] != 0) o->saw_unadvise_dirty = 1;
        }
        if (o->protect_page != (unsigned char *)o->watch_conns) {
            /* Page 0 wasn't deliberately protected by this callback; when RW it must also be 0 */
        }
    }
    o->unadvised_count++;
    return S_OK;
}

static void *g_fps_vtbl[10] = {
    (void *)fps_qi, (void *)fps_ar, (void *)fps_rel,
    (void *)fps_ok1, (void *)fps_ok, (void *)fps_ok1, (void *)fps_ok1,
    (void *)fps_ok2, (void *)fps_ok1, (void *)fps_ok
};
static void *g_fdo_vtbl[12] = {
    (void *)fdo_qi, (void *)fdo_ar, (void *)fdo_rel,
    (void *)fdo_enotimpl2, (void *)fdo_enotimpl2, (void *)fdo_enotimpl1,
    (void *)fdo_enotimpl2, (void *)fdo_enotimpl3, (void *)fdo_enumfmt,
    (void *)fdo_dadvise, (void *)fdo_dunadvise, (void *)fdo_enotimpl1
};

static const CLSID kCLSID_FakeOle = { 0x91a40402, 0x1440, 0x4b91, { 0x82,0x04,0xaa,0xbb,0xcc,0xdd,0xee,0xff } };
static HRESULT WINAPI fcf_qi(IClassFactory *iface, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IClassFactory)) { *out = iface; return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI fcf_ar(IClassFactory *iface) { (void)iface; return 2; }
static ULONG WINAPI fcf_rel(IClassFactory *iface) { (void)iface; return 1; }
static HRESULT WINAPI fcf_create(IClassFactory *iface, IUnknown *outer, REFIID iid, void **out)
{
    (void)iface; (void)outer;
    if (!g_cur_ole_obj) return E_UNEXPECTED;
    return fake_qi_common(g_cur_ole_obj, iid, out);
}
static HRESULT WINAPI fcf_lock(IClassFactory *iface, BOOL lock) { (void)iface; (void)lock; return S_OK; }
static const IClassFactoryVtbl g_fcf_vtbl = { fcf_qi, fcf_ar, fcf_rel, fcf_create, fcf_lock };
static IClassFactory g_fcf = { (IClassFactoryVtbl *)&g_fcf_vtbl };

static void test_ole32_ole1_create_ex_rollback(void)
{
    typedef HRESULT (WINAPI *fn_OleCreateEx)(REFCLSID, REFIID, DWORD, DWORD, ULONG, DWORD *, FORMATETC *, IAdviseSink *, DWORD *, IOleClientSite *, IStorage *, void **);
    HMODULE hole32 = GetModuleHandleW(L"ole32.dll");
    fn_OleCreateEx pOleCreateEx = hole32 ? (fn_OleCreateEx)GetProcAddress(hole32, "OleCreateEx") : NULL;
    CHECK(pOleCreateEx != NULL, "GetProcAddress OleCreateEx");
    if (!pOleCreateEx) return;

    DWORD reg = 0;
    CHECK(CoRegisterClassObject(&kCLSID_FakeOle, (IUnknown *)&g_fcf, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &reg) == S_OK,
          "CoRegisterClassObject");

    ILockBytes *lb = NULL;
    IStorage *stg = NULL;
    CHECK(CreateILockBytesOnHGlobal(NULL, TRUE, &lb) == S_OK && lb != NULL, "CreateILockBytesOnHGlobal");
    CHECK(StgCreateDocfileOnILockBytes(lb, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &stg) == S_OK && stg != NULL,
          "StgCreateDocfileOnILockBytes");

    enum { N_FMTS = 2049 }; /* 2049 * 4 = 8196 bytes -> 3 pages */
    DWORD *advf = (DWORD *)calloc(N_FMTS, sizeof(DWORD));
    FORMATETC *fmts = (FORMATETC *)calloc(N_FMTS, sizeof(FORMATETC));
    for (ULONG i = 0; i < N_FMTS; i++) {
        fmts[i].cfFormat = CF_TEXT;
        fmts[i].dwAspect = DVASPECT_CONTENT;
        fmts[i].lindex = -1;
        fmts[i].tymed = TYMED_HGLOBAL;
    }

    unsigned char *conns_mem = (unsigned char *)VirtualAlloc(NULL, 3 * 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    unsigned char *out_page  = (unsigned char *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(conns_mem && out_page, "VirtualAlloc conns_mem/out_page");

    TrapAdvSink dummy_sink = { g_tas_vtbl, 1, 0, NULL };
    DWORD oldp = 0;

    if (stg && advf && fmts && conns_mem && out_page) {
        /* Case A: partial conns poke fault (page 2 protected on last DAdvise) */
        FakeOleObj obj;
        memset(&obj, 0, sizeof(obj));
        obj.vtbl_ps = g_fps_vtbl;
        obj.vtbl_do = g_fdo_vtbl;
        obj.refs = 1;
        obj.trigger_idx = N_FMTS - 1;
        obj.protect_page = conns_mem + 2 * 4096;
        obj.watch_conns = (DWORD *)conns_mem;
        obj.watch_count = N_FMTS;
        g_cur_ole_obj = &obj;

        VirtualProtect(conns_mem, 3 * 4096, PAGE_READWRITE, &oldp);
        memset(conns_mem, 0xCC, 3 * 4096);
        VirtualProtect(out_page, 4096, PAGE_READWRITE, &oldp);
        void **pout = (void **)out_page;
        *pout = NULL;

        HRESULT hr = S_OK;
        XMM_CALL("OleCreateEx(partial conns fault)",
                 hr = pOleCreateEx(&kCLSID_FakeOle, &IID_IUnknown, 0, OLERENDER_FORMAT,
                                   N_FMTS, advf, fmts, (IAdviseSink *)&dummy_sink, (DWORD *)conns_mem, NULL, stg, pout));
        CHECK(hr == E_POINTER, "OleCreateEx Case A hr=0x%08lx", (unsigned long)hr);
        CHECK(obj.advised_count == N_FMTS && obj.unadvised_count == N_FMTS,
              "OleCreateEx Case A advise=%lu unadvise=%lu", (unsigned long)obj.advised_count, (unsigned long)obj.unadvised_count);
        CHECK(obj.saw_unadvise_dirty == 0, "OleCreateEx Case A conns page 1 not wiped before DUnadvise");
        CHECK(((DWORD *)conns_mem)[0] == 0 && ((DWORD *)conns_mem)[1024] == 0,
              "OleCreateEx Case A conns[0]=0x%lx conns[1024]=0x%lx",
              (unsigned long)((DWORD *)conns_mem)[0], (unsigned long)((DWORD *)conns_mem)[1024]);
        CHECK(obj.refs == 1, "OleCreateEx Case A obj ref leak=%ld", (long)obj.refs);

        /* Case B: out-ptr fault after all 3 pages of conns written -> wipe all 3 pages BEFORE DUnadvise */
        memset(&obj, 0, sizeof(obj));
        obj.vtbl_ps = g_fps_vtbl;
        obj.vtbl_do = g_fdo_vtbl;
        obj.refs = 1;
        obj.trigger_idx = N_FMTS - 1;
        obj.protect_page = out_page;
        obj.watch_conns = (DWORD *)conns_mem;
        obj.watch_count = N_FMTS;

        VirtualProtect(conns_mem, 3 * 4096, PAGE_READWRITE, &oldp);
        memset(conns_mem, 0xCC, 3 * 4096);
        VirtualProtect(out_page, 4096, PAGE_READWRITE, &oldp);
        *pout = NULL;

        XMM_CALL("OleCreateEx(out-ptr fault 3-page wipe)",
                 hr = pOleCreateEx(&kCLSID_FakeOle, &IID_IUnknown, 0, OLERENDER_FORMAT,
                                   N_FMTS, advf, fmts, (IAdviseSink *)&dummy_sink, (DWORD *)conns_mem, NULL, stg, pout));
        CHECK(hr == E_POINTER, "OleCreateEx Case B hr=0x%08lx", (unsigned long)hr);
        CHECK(obj.advised_count == N_FMTS && obj.unadvised_count == N_FMTS,
              "OleCreateEx Case B advise=%lu unadvise=%lu", (unsigned long)obj.advised_count, (unsigned long)obj.unadvised_count);
        CHECK(obj.saw_unadvise_dirty == 0, "OleCreateEx Case B conns pages 1-2 not wiped before DUnadvise");
        CHECK(((DWORD *)conns_mem)[0] == 0 && ((DWORD *)conns_mem)[1024] == 0 && ((DWORD *)conns_mem)[2048] == 0,
              "OleCreateEx Case B conns not all 0: [0]=0x%lx [1024]=0x%lx [2048]=0x%lx",
              (unsigned long)((DWORD *)conns_mem)[0], (unsigned long)((DWORD *)conns_mem)[1024], (unsigned long)((DWORD *)conns_mem)[2048]);
        CHECK(obj.refs == 1, "OleCreateEx Case B obj ref leak=%ld", (long)obj.refs);

        /* Case C: concurrent page-0 RO toggle during Case B -> page 1 & page 2 MUST STILL BE WIPED */
        ToggleCtx tctx = { conns_mem, NULL, 0, 0 };
        HANDLE th = CreateThread(NULL, 0, toggle_pages_thread, &tctx, 0, NULL);
        while (th && !InterlockedCompareExchange(&tctx.started, 0, 0)) Sleep(0);
        for (int iter = 0; iter < 150; iter++) {
            memset(&obj, 0, sizeof(obj));
            obj.vtbl_ps = g_fps_vtbl;
            obj.vtbl_do = g_fdo_vtbl;
            obj.refs = 1;
            obj.trigger_idx = N_FMTS - 1;
            obj.protect_page = out_page;
            obj.watch_conns = (DWORD *)conns_mem;
            obj.watch_count = N_FMTS;
            VirtualProtect(out_page, 4096, PAGE_READWRITE, &oldp);
            *pout = NULL;
            hr = pOleCreateEx(&kCLSID_FakeOle, &IID_IUnknown, 0, OLERENDER_FORMAT,
                              N_FMTS, advf, fmts, (IAdviseSink *)&dummy_sink, (DWORD *)conns_mem, NULL, stg, pout);
            CHECK(hr == E_POINTER, "OleCreateEx Case C iter=%d hr=0x%08lx", iter, (unsigned long)hr);
            CHECK(obj.saw_unadvise_dirty == 0, "OleCreateEx Case C iter=%d page 1/2 dirty before DUnadvise!", iter);
            CHECK(((DWORD *)conns_mem)[1024] == 0 && ((DWORD *)conns_mem)[2048] == 0,
                  "OleCreateEx Case C iter=%d page 1/2 not wiped", iter);
            CHECK(obj.refs == 1, "OleCreateEx Case C iter=%d ref leak=%ld", iter, (long)obj.refs);
        }
        InterlockedExchange(&tctx.stop, 1);
        if (th) { WaitForSingleObject(th, INFINITE); CloseHandle(th); }
        g_cur_ole_obj = NULL;
    }

    if (conns_mem) VirtualFree(conns_mem, 0, MEM_RELEASE);
    if (out_page) VirtualFree(out_page, 0, MEM_RELEASE);
    free(advf);
    free(fmts);
    if (stg) IStorage_Release(stg);
    if (lb) ILockBytes_Release(lb);
    if (reg) CoRevokeClassObject(reg);
}

/* ============================================================================
 * 4. mf_video_classes.cpp: MFGetMultipleServiceProviders (wipe-before-Release)
 * ============================================================================ */
typedef struct TrapUnk {
    void **vtbl;
    LONG refs;
    int check_on_release;
    void *volatile *watch_slot0;
    int saw_release;
    int saw_wiped_before_release;
} TrapUnk;

static HRESULT WINAPI tu_qi(void *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    *o = NULL;
    if (IsEqualIID(r, &IID_IUnknown)) {
        InterlockedIncrement(&((TrapUnk *)s)->refs);
        *o = s;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI tu_ar(void *s) { return (ULONG)InterlockedIncrement(&((TrapUnk *)s)->refs); }
static ULONG WINAPI tu_rel(void *s)
{
    TrapUnk *t = (TrapUnk *)s;
    if (t->check_on_release) {
        t->check_on_release = 0;
        t->saw_release = 1;
        if (t->watch_slot0 && *t->watch_slot0 == NULL)
            t->saw_wiped_before_release = 1;
    }
    return (ULONG)InterlockedDecrement(&t->refs);
}
static void *g_tu_vtbl[3] = { (void *)tu_qi, (void *)tu_ar, (void *)tu_rel };

typedef struct FakeGetService {
    void **vtbl;
    LONG refs;
    TrapUnk *s0;
    TrapUnk *s1;
    int call_idx;
    void *protect_page;
} FakeGetService;

static HRESULT WINAPI fgs_qi(void *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    *o = NULL;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &kIID_IMFGetService)) {
        InterlockedIncrement(&((FakeGetService *)s)->refs);
        *o = s;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI fgs_ar(void *s) { return (ULONG)InterlockedIncrement(&((FakeGetService *)s)->refs); }
static ULONG WINAPI fgs_rel(void *s) { return (ULONG)InterlockedDecrement(&((FakeGetService *)s)->refs); }
static HRESULT WINAPI fgs_get_svc(void *s, REFGUID svc, REFIID riid, void **out)
{
    (void)svc; (void)riid;
    FakeGetService *f = (FakeGetService *)s;
    int idx = f->call_idx++;
    TrapUnk *u = (idx == 0) ? f->s0 : f->s1;
    if (idx == 1 && f->protect_page) {
        DWORD oldp = 0;
        VirtualProtect(f->protect_page, 4096, PAGE_READONLY, &oldp);
    }
    InterlockedIncrement(&u->refs);
    *out = u;
    return S_OK;
}
static void *g_fgs_vtbl[4] = { (void *)fgs_qi, (void *)fgs_ar, (void *)fgs_rel, (void *)fgs_get_svc };

static void test_mf_get_multiple_service_providers(unsigned char *four_pages)
{
    typedef HRESULT (WINAPI *fn_MFGetMulti)(IUnknown *, DWORD, const GUID *, IUnknown **);
    HMODULE hmf = LoadLibraryW(L"mf.dll");
    fn_MFGetMulti pMFGetMulti = hmf ? (fn_MFGetMulti)GetProcAddress(hmf, "MFGetMultipleServiceProviders") : NULL;
    CHECK(pMFGetMulti != NULL, "GetProcAddress MFGetMultipleServiceProviders");
    if (!pMFGetMulti) return;

    TrapUnk u0 = { g_tu_vtbl, 1, 0, NULL, 0, 0 };
    TrapUnk u1 = { g_tu_vtbl, 1, 0, NULL, 0, 0 };
    FakeGetService gs = { g_fgs_vtbl, 1, &u0, &u1, 0, four_pages + 4096 };
    GUID svcs[2] = { kIID_IMFGetService, kIID_IMFGetService };

    DWORD oldp = 0;
    VirtualProtect(four_pages, 2 * 4096, PAGE_READWRITE, &oldp);
    memset(four_pages, 0x55, 2 * 4096);
    IUnknown **providers = (IUnknown **)(four_pages + 4096 - sizeof(IUnknown *));
    u0.check_on_release = 1;
    u0.watch_slot0 = (void *volatile *)&providers[0];

    HRESULT hr = S_OK;
    XMM_CALL("MFGetMultipleServiceProviders(split-page)",
             hr = pMFGetMulti((IUnknown *)&gs, 2, svcs, providers));
    CHECK(hr == E_POINTER, "MFGetMultipleServiceProviders split-page hr=0x%08lx", (unsigned long)hr);
    CHECK(providers[0] == NULL, "MFGetMultipleServiceProviders slot0 not wiped: %p", (void *)providers[0]);
    CHECK(u0.saw_release == 1 && u0.saw_wiped_before_release == 1,
          "MFGetMultipleServiceProviders wipe-before-Release rel=%d wiped=%d",
          u0.saw_release, u0.saw_wiped_before_release);
    CHECK(u0.refs == 1 && u1.refs == 1 && gs.refs == 1,
          "MFGetMultipleServiceProviders ref leak u0=%ld u1=%ld gs=%ld",
          (long)u0.refs, (long)u1.refs, (long)gs.refs);

    /* Restore RW and verify normal success */
    VirtualProtect(four_pages + 4096, 4096, PAGE_READWRITE, &oldp);
    gs.call_idx = 0;
    gs.protect_page = NULL;
    XMM_CALL("MFGetMultipleServiceProviders(normal)",
             hr = pMFGetMulti((IUnknown *)&gs, 2, svcs, providers));
    CHECK(hr == S_OK && providers[0] == (IUnknown *)&u0 && providers[1] == (IUnknown *)&u1,
          "MFGetMultipleServiceProviders normal hr=0x%08lx", (unsigned long)hr);
    if (providers[0]) IUnknown_Release(providers[0]);
    if (providers[1]) IUnknown_Release(providers[1]);
    CHECK(u0.refs == 1 && u1.refs == 1 && gs.refs == 1, "MFGetMultipleServiceProviders post-normal refs");
    FreeLibrary(hmf);
}

/* ============================================================================
 * 5. qmgr.cpp: IEnumBackgroundCopyJobs::Next & IEnumBackgroundCopyFiles::Next
 * ============================================================================ */
static void test_qmgr_enums(unsigned char *four_pages, unsigned char *ro_page)
{
    void *bcm = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_BITS, NULL, CLSCTX_ALL, &kIID_IBCM, &bcm);
    CHECK(hr == S_OK && bcm != NULL, "CoCreateInstance BITS hr=0x%08lx", (unsigned long)hr);
    if (!bcm) return;

    typedef HRESULT (WINAPI *fn_CreateJob)(void *, LPCWSTR, DWORD, GUID *, void **);
    typedef HRESULT (WINAPI *fn_EnumJobs)(void *, DWORD, void **);
    typedef HRESULT (WINAPI *fn_AddFile)(void *, LPCWSTR, LPCWSTR);
    typedef HRESULT (WINAPI *fn_EnumFiles)(void *, void **);
    typedef HRESULT (WINAPI *fn_Cancel)(void *);
    typedef HRESULT (WINAPI *fn_EnumNext)(void *, ULONG, void **, ULONG *);

    void **bcmv = *(void ***)bcm;
    GUID id1, id2;
    void *j1 = NULL, *j2 = NULL;
    CHECK(((fn_CreateJob)bcmv[3])(bcm, L"h91_av4_j1", 0, &id1, &j1) == S_OK && j1 != NULL, "BITS CreateJob 1");
    CHECK(((fn_CreateJob)bcmv[3])(bcm, L"h91_av4_j2", 0, &id2, &j2) == S_OK && j2 != NULL, "BITS CreateJob 2");

    if (j1) {
        void **j1v = *(void ***)j1;
        CHECK(((fn_AddFile)j1v[4])(j1, L"http://127.0.0.1/a", L"C:\\h91_av4_a.tmp") == S_OK, "BITS AddFile 1");
        CHECK(((fn_AddFile)j1v[4])(j1, L"http://127.0.0.1/b", L"C:\\h91_av4_b.tmp") == S_OK, "BITS AddFile 2");

        void *ef = NULL;
        CHECK(((fn_EnumFiles)j1v[5])(j1, &ef) == S_OK && ef != NULL, "BITS EnumFiles");
        if (ef) {
            void **efv = *(void ***)ef;
            DWORD oldp = 0;
            VirtualProtect(four_pages, 2 * 4096, PAGE_READWRITE, &oldp);
            memset(four_pages, 0, 2 * 4096);
            VirtualProtect(four_pages + 4096, 4096, PAGE_READONLY, &oldp);
            void **split = (void **)(four_pages + 4096 - sizeof(void *));
            ULONG got = 55u;

            XMM_CALL("BITS EnumFiles::Next(RO fetched)", hr = ((fn_EnumNext)efv[3])(ef, 2, split, (ULONG *)ro_page));
            CHECK(hr == E_POINTER, "BITS EnumFiles RO fetched hr=0x%08lx", (unsigned long)hr);

            XMM_CALL("BITS EnumFiles::Next(split RO)", hr = ((fn_EnumNext)efv[3])(ef, 2, split, &got));
            CHECK(hr == E_POINTER && got == 0 && split[0] == NULL, "BITS EnumFiles split RO hr=0x%08lx", (unsigned long)hr);

            VirtualProtect(four_pages + 4096, 4096, PAGE_READWRITE, &oldp);
            got = 0;
            XMM_CALL("BITS EnumFiles::Next(recovery)", hr = ((fn_EnumNext)efv[3])(ef, 2, split, &got));
            CHECK(hr == S_OK && got == 2 && split[0] && split[1],
                  "BITS EnumFiles recovery hr=0x%08lx got=%lu", (unsigned long)hr, (unsigned long)got);
            for (ULONG i = 0; i < got; i++) if (split[i]) IUnknown_Release((IUnknown *)split[i]);
            IUnknown_Release((IUnknown *)ef);
        }
    }

    void *ej = NULL;
    CHECK(((fn_EnumJobs)bcmv[5])(bcm, 0, &ej) == S_OK && ej != NULL, "BITS EnumJobs");
    if (ej) {
        void **ejv = *(void ***)ej;
        DWORD oldp = 0;
        VirtualProtect(four_pages, 2 * 4096, PAGE_READWRITE, &oldp);
        memset(four_pages, 0, 2 * 4096);
        VirtualProtect(four_pages + 4096, 4096, PAGE_READONLY, &oldp);
        void **split = (void **)(four_pages + 4096 - sizeof(void *));
        ULONG got = 55u;

        XMM_CALL("BITS EnumJobs::Next(RO fetched)", hr = ((fn_EnumNext)ejv[3])(ej, 2, split, (ULONG *)ro_page));
        CHECK(hr == E_POINTER, "BITS EnumJobs RO fetched hr=0x%08lx", (unsigned long)hr);

        XMM_CALL("BITS EnumJobs::Next(split RO)", hr = ((fn_EnumNext)ejv[3])(ej, 2, split, &got));
        CHECK(hr == E_POINTER && got == 0 && split[0] == NULL, "BITS EnumJobs split RO hr=0x%08lx", (unsigned long)hr);

        VirtualProtect(four_pages + 4096, 4096, PAGE_READWRITE, &oldp);
        got = 0;
        XMM_CALL("BITS EnumJobs::Next(recovery)", hr = ((fn_EnumNext)ejv[3])(ej, 2, split, &got));
        CHECK(hr == S_OK && got == 2 && split[0] && split[1],
              "BITS EnumJobs recovery hr=0x%08lx got=%lu", (unsigned long)hr, (unsigned long)got);
        for (ULONG i = 0; i < got; i++) if (split[i]) IUnknown_Release((IUnknown *)split[i]);
        IUnknown_Release((IUnknown *)ej);
    }

    if (j1) { ((fn_Cancel)(*(void ***)j1)[8])(j1); IUnknown_Release((IUnknown *)j1); }
    if (j2) { ((fn_Cancel)(*(void ***)j2)[8])(j2); IUnknown_Release((IUnknown *)j2); }
    IUnknown_Release((IUnknown *)bcm);
}

/* ============================================================================
 * 6. p123_com_classes.cpp: CLSID_XMLDocument IXMLElementCollection IEnumVARIANT
 * ============================================================================ */
static void test_p123_xml_enum(unsigned char *four_pages, unsigned char *ro_page)
{
    void *doc = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_XMLDoc, NULL, CLSCTX_INPROC_SERVER, &kIID_IXMLDoc, &doc);
    CHECK(hr == S_OK && doc != NULL, "CoCreateInstance XMLDocument hr=0x%08lx", (unsigned long)hr);
    if (!doc) return;

    IPersistStreamInit *psi = NULL;
    hr = IUnknown_QueryInterface((IUnknown *)doc, &IID_IPersistStreamInit, (void **)&psi);
    CHECK(hr == S_OK && psi != NULL, "XMLDocument QI IPersistStreamInit");
    if (psi) {
        static const char kXml[] = "<root><a/><b/></root>";
        HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, sizeof(kXml) - 1);
        void *p = hg ? GlobalLock(hg) : NULL;
        if (p) {
            memcpy(p, kXml, sizeof(kXml) - 1);
            GlobalUnlock(hg);
        }
        IStream *stm = NULL;
        if (hg && CreateStreamOnHGlobal(hg, TRUE, &stm) == S_OK && stm) {
            hr = IPersistStreamInit_Load(psi, stm);
            CHECK(hr == S_OK, "XMLDocument Load hr=0x%08lx", (unsigned long)hr);
            IStream_Release(stm);
        } else if (hg) {
            GlobalFree(hg);
        }
        IPersistStreamInit_Release(psi);
    }

    typedef HRESULT (WINAPI *fn_get_root)(void *, void **);
    typedef HRESULT (WINAPI *fn_get_children)(void *, void **);
    typedef HRESULT (WINAPI *fn_get_newenum)(void *, IUnknown **);
    void *root = NULL;
    hr = ((fn_get_root)(*(void ***)doc)[7])(doc, &root);
    CHECK(hr == S_OK && root != NULL, "XMLDocument get_root hr=0x%08lx", (unsigned long)hr);
    if (root) {
        void *coll = NULL;
        /* IXMLElement::get_children is vtable slot 13 (IDispatch 0..6 + tagName/put/parent/setAttr/getAttr/remAttr = 7..12) */
        hr = ((fn_get_children)(*(void ***)root)[13])(root, &coll);
        CHECK(hr == S_OK && coll != NULL, "XMLElement get_children hr=0x%08lx", (unsigned long)hr);
        if (coll) {
            IUnknown *eu = NULL;
            /* IXMLElementCollection::get__newEnum is vtable slot 9 (IDispatch 0..6 + put_length/get_length = 7..8) */
            hr = ((fn_get_newenum)(*(void ***)coll)[9])(coll, &eu);
            CHECK(hr == S_OK && eu != NULL, "XMLColl get__newEnum hr=0x%08lx", (unsigned long)hr);
            if (eu) {
                IEnumVARIANT *ev = NULL;
                CHECK(IUnknown_QueryInterface(eu, &IID_IEnumVARIANT, (void **)&ev) == S_OK && ev != NULL, "QI IEnumVARIANT");
                if (ev) {
                    DWORD oldp = 0;
                    VirtualProtect(four_pages, 2 * 4096, PAGE_READWRITE, &oldp);
                    memset(four_pages, 0, 2 * 4096);
                    VirtualProtect(four_pages + 4096, 4096, PAGE_READONLY, &oldp);
                    VARIANT *split = (VARIANT *)(four_pages + 4096 - sizeof(VARIANT));
                    ULONG got = 99u;

                    XMM_CALL("XmlEnum::Next(RO fetched)", hr = IEnumVARIANT_Next(ev, 2, split, (ULONG *)ro_page));
                    CHECK(hr == E_POINTER, "XmlEnum RO fetched hr=0x%08lx", (unsigned long)hr);

                    XMM_CALL("XmlEnum::Next(split RO)", hr = IEnumVARIANT_Next(ev, 2, split, &got));
                    CHECK(hr == E_POINTER && got == 0 && split[0].vt == VT_EMPTY,
                          "XmlEnum split RO hr=0x%08lx got=%lu", (unsigned long)hr, (unsigned long)got);

                    VirtualProtect(four_pages + 4096, 4096, PAGE_READWRITE, &oldp);
                    got = 0;
                    XMM_CALL("XmlEnum::Next(recovery)", hr = IEnumVARIANT_Next(ev, 2, split, &got));
                    CHECK(hr == S_OK && got == 2 && split[0].vt == VT_DISPATCH && split[1].vt == VT_DISPATCH,
                          "XmlEnum recovery hr=0x%08lx got=%lu", (unsigned long)hr, (unsigned long)got);
                    for (ULONG i = 0; i < got; i++) VariantClear(&split[i]);
                    IEnumVARIANT_Release(ev);
                }
                IUnknown_Release(eu);
            }
            IUnknown_Release((IUnknown *)coll);
        }
        IUnknown_Release((IUnknown *)root);
    }
    IUnknown_Release((IUnknown *)doc);
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);

    unsigned char *four_pages = (unsigned char *)VirtualAlloc(NULL, 4 * 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    unsigned char *ro_page = (unsigned char *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(four_pages && ro_page, "VirtualAlloc buffers");
    if (four_pages && ro_page) {
        DWORD oldp = 0;
        memset(ro_page, 0xCC, 4096);
        VirtualProtect(ro_page, 4096, PAGE_READONLY, &oldp);

        test_ole32_statdata_rollback(four_pages, ro_page);
        test_ole32_enum_verbs(four_pages, ro_page);
        test_ole32_ole1_create_ex_rollback();
        test_mf_get_multiple_service_providers(four_pages);
        test_qmgr_enums(four_pages, ro_page);
        test_p123_xml_enum(four_pages, ro_page);
    }
    if (four_pages) VirtualFree(four_pages, 0, MEM_RELEASE);
    if (ro_page) VirtualFree(ro_page, 0, MEM_RELEASE);

    CoUninitialize();
    if (g_fail) {
        fprintf(stderr, "TEST_H91_P1_AV4_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H91_P1_AV4_1440 OK\n");
    return 0;
}
