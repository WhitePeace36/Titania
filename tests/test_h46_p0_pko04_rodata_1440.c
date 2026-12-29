/* Regression test for H46-PKO-01, H46-PKO-02, and H46-PKO-04:
 *  1. CryptEncodeObjectEx / CryptDecodeObjectEx CRYPT_*_ALLOC_FLAG: poke *len
 *     before *out and check both so a concurrent read-only fault on pcbEncoded /
 *     pcbStructInfo (or *out) frees the allocation via pfnFree, leaves *out NULL,
 *     and returns FALSE with STATUS_ACCESS_VIOLATION (0xC0000005).
 *  2. mspatcha!ApplyPatchToFileByBuffers write_out_buf: copy payload and
 *     check-poke new_size_out/new_time_out before publishing *new_buf_ptr;
 *     VirtualFree freshly allocated dst_buf on any fault (never free caller buf).
 *  3. H46-PKO-04 (i386 non-LAA < 2 GiB IID): guest COM QueryInterface callbacks
 *     reached through disp_table.h (MSXML IDispatch::Invoke), mlang
 *     (IMLangLineBreakConsole::BreakLineML), and hlink (IHlinkBrowseContext Save).
 */
#define COBJMACROS
#include <windows.h>
#include <wincrypt.h>
#include <objbase.h>
#include <oleauto.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do {                                              \
    if (!(cond)) {                                                              \
        printf("FAIL: " fmt "\n", ##__VA_ARGS__);                               \
        g_fail++;                                                               \
    }                                                                           \
} while (0)

/* ---- 1. H46-PKO-01: CryptEncodeObjectEx / CryptDecodeObjectEx ---- */
static void *g_crypt_protect_target = NULL;
static int g_crypt_allocs = 0;
static int g_crypt_frees = 0;
static void *g_crypt_last_alloc = NULL;
static void *g_crypt_last_free = NULL;

static void *WINAPI test_crypt_alloc(size_t cb)
{
    g_crypt_allocs++;
    if (g_crypt_protect_target) {
        DWORD old = 0;
        VirtualProtect(g_crypt_protect_target, 4096, PAGE_READONLY, &old);
    }
    void *p = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, cb ? cb : 1);
    g_crypt_last_alloc = p;
    return p;
}

static void WINAPI test_crypt_free(void *p)
{
    g_crypt_frees++;
    g_crypt_last_free = p;
    if (p) HeapFree(GetProcessHeap(), 0, p);
}

static void test_pko01_crypt_asn1(void)
{
    HMODULE hc = LoadLibraryA("crypt32.dll");
    CHECK(hc != NULL, "load crypt32.dll");
    if (!hc) return;

    typedef BOOL (WINAPI *enc_ex_t)(DWORD, LPCSTR, const void *, DWORD,
                                    PCRYPT_ENCODE_PARA, void *, DWORD *);
    typedef BOOL (WINAPI *dec_ex_t)(DWORD, LPCSTR, const BYTE *, DWORD, DWORD,
                                    PCRYPT_DECODE_PARA, void *, DWORD *);
    enc_ex_t pEnc = (enc_ex_t)GetProcAddress(hc, "CryptEncodeObjectEx");
    dec_ex_t pDec = (dec_ex_t)GetProcAddress(hc, "CryptDecodeObjectEx");
    CHECK(pEnc && pDec, "CryptEncodeObjectEx/CryptDecodeObjectEx exports");
    if (!pEnc || !pDec) return;

    DWORD *len_page = (DWORD *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    void **out_page = (void **)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(len_page && out_page, "alloc guard pages for crypt test");
    if (!len_page || !out_page) return;

    CRYPT_ENCODE_PARA epara = { sizeof(epara), test_crypt_alloc, test_crypt_free };
    CRYPT_DECODE_PARA dpara = { sizeof(dpara), test_crypt_alloc, test_crypt_free };
    int val = 0x123456;

    /* Baseline encode to get valid DER bytes */
    BYTE *good_der = NULL;
    DWORD good_len = 0;
    g_crypt_protect_target = NULL;
    g_crypt_allocs = g_crypt_frees = 0;
    BOOL ok = pEnc(X509_ASN_ENCODING, (LPCSTR)27 /* X509_INTEGER */, &val,
                   CRYPT_ENCODE_ALLOC_FLAG, &epara, &good_der, &good_len);
    CHECK(ok && good_der && good_len > 0 && g_crypt_allocs == 1 && g_crypt_frees == 0,
          "baseline CryptEncodeObjectEx ok=%d len=%lu", (int)ok, (unsigned long)good_len);

    /* Case 1a: CryptEncodeObjectEx — *len becomes PAGE_READONLY during pfnAlloc */
    DWORD old = 0;
    VirtualProtect(len_page, 4096, PAGE_READWRITE, &old);
    VirtualProtect(out_page, 4096, PAGE_READWRITE, &old);
    *len_page = 0xDEAD0001u;
    *out_page = (void *)(uintptr_t)0xCAFEBABEu;
    g_crypt_protect_target = len_page;
    g_crypt_allocs = g_crypt_frees = 0;
    g_crypt_last_alloc = g_crypt_last_free = NULL;
    SetLastError(0);
    ok = pEnc(X509_ASN_ENCODING, (LPCSTR)27, &val,
              CRYPT_ENCODE_ALLOC_FLAG, &epara, out_page, len_page);
    DWORD gle = GetLastError();
    CHECK(!ok && gle == 0xC0000005u && *out_page == NULL &&
          g_crypt_allocs == 1 && g_crypt_frees == 1 && g_crypt_last_free == g_crypt_last_alloc,
          "PKO-01 CryptEncodeObjectEx RO len: ok=%d gle=%#lx out=%p alloc=%d free=%d",
          (int)ok, (unsigned long)gle, *out_page, g_crypt_allocs, g_crypt_frees);

    /* Case 1b: CryptEncodeObjectEx — *out becomes PAGE_READONLY during pfnAlloc */
    VirtualProtect(len_page, 4096, PAGE_READWRITE, &old);
    VirtualProtect(out_page, 4096, PAGE_READWRITE, &old);
    *len_page = 0;
    *out_page = (void *)(uintptr_t)0xCAFEBABEu;
    g_crypt_protect_target = out_page;
    g_crypt_allocs = g_crypt_frees = 0;
    g_crypt_last_alloc = g_crypt_last_free = NULL;
    SetLastError(0);
    ok = pEnc(X509_ASN_ENCODING, (LPCSTR)27, &val,
              CRYPT_ENCODE_ALLOC_FLAG, &epara, out_page, len_page);
    gle = GetLastError();
    CHECK(!ok && gle == 0xC0000005u && *out_page == NULL &&
          g_crypt_allocs == 1 && g_crypt_frees == 1 && g_crypt_last_free == g_crypt_last_alloc,
          "PKO-01 CryptEncodeObjectEx RO out: ok=%d gle=%#lx out=%p alloc=%d free=%d",
          (int)ok, (unsigned long)gle, *out_page, g_crypt_allocs, g_crypt_frees);

    if (good_der) {
        /* Case 1c: CryptDecodeObjectEx — *len becomes PAGE_READONLY during pfnAlloc */
        VirtualProtect(len_page, 4096, PAGE_READWRITE, &old);
        VirtualProtect(out_page, 4096, PAGE_READWRITE, &old);
        *len_page = 0xDEAD0002u;
        *out_page = (void *)(uintptr_t)0xCAFEBABEu;
        g_crypt_protect_target = len_page;
        g_crypt_allocs = g_crypt_frees = 0;
        g_crypt_last_alloc = g_crypt_last_free = NULL;
        SetLastError(0);
        ok = pDec(X509_ASN_ENCODING, (LPCSTR)27, good_der, good_len,
                  CRYPT_DECODE_ALLOC_FLAG, &dpara, out_page, len_page);
        gle = GetLastError();
        CHECK(!ok && gle == 0xC0000005u && *out_page == NULL &&
              g_crypt_allocs == 1 && g_crypt_frees == 1 && g_crypt_last_free == g_crypt_last_alloc,
              "PKO-01 CryptDecodeObjectEx RO len: ok=%d gle=%#lx out=%p alloc=%d free=%d",
              (int)ok, (unsigned long)gle, *out_page, g_crypt_allocs, g_crypt_frees);

        /* Case 1d: CryptDecodeObjectEx — *out becomes PAGE_READONLY during pfnAlloc */
        VirtualProtect(len_page, 4096, PAGE_READWRITE, &old);
        VirtualProtect(out_page, 4096, PAGE_READWRITE, &old);
        *len_page = 0;
        *out_page = (void *)(uintptr_t)0xCAFEBABEu;
        g_crypt_protect_target = out_page;
        g_crypt_allocs = g_crypt_frees = 0;
        g_crypt_last_alloc = g_crypt_last_free = NULL;
        SetLastError(0);
        ok = pDec(X509_ASN_ENCODING, (LPCSTR)27, good_der, good_len,
                  CRYPT_DECODE_ALLOC_FLAG, &dpara, out_page, len_page);
        gle = GetLastError();
        CHECK(!ok && gle == 0xC0000005u && *out_page == NULL &&
              g_crypt_allocs == 1 && g_crypt_frees == 1 && g_crypt_last_free == g_crypt_last_alloc,
              "PKO-01 CryptDecodeObjectEx RO out: ok=%d gle=%#lx out=%p alloc=%d free=%d",
              (int)ok, (unsigned long)gle, *out_page, g_crypt_allocs, g_crypt_frees);

        test_crypt_free(good_der);
    }

    VirtualFree(len_page, 0, MEM_RELEASE);
    VirtualFree(out_page, 0, MEM_RELEASE);
}

/* ---- 2. H46-PKO-02: mspatcha!ApplyPatchToFileByBuffers ---- */
static void *g_pa19_ro_page = NULL;
static int g_pa19_cb_hits = 0;

static BOOL CALLBACK pa19_cb(PVOID ctx, ULONG cur, ULONG max)
{
    (void)ctx; (void)cur; (void)max;
    g_pa19_cb_hits++;
    if (g_pa19_ro_page) {
        DWORD old = 0;
        VirtualProtect(g_pa19_ro_page, 4096, PAGE_READONLY, &old);
    }
    return TRUE;
}

static void test_pko02_mspatcha(void)
{
    HMODULE hm = LoadLibraryA("mspatcha.dll");
    CHECK(hm != NULL, "load mspatcha.dll");
    if (!hm) return;

    typedef BOOL (WINAPI *apply_buf_t)(BYTE *, ULONG, BYTE *, ULONG, BYTE **, ULONG,
                                       ULONG *, FILETIME *, ULONG, void *, void *);
    apply_buf_t pApply = (apply_buf_t)GetProcAddress(hm, "ApplyPatchToFileByBuffers");
    CHECK(pApply != NULL, "ApplyPatchToFileByBuffers export");
    if (!pApply) return;

    /* Known-valid null-input uncompressed PA19 patch (65-byte output) */
    static const BYTE wine_new[] = {
        0xf0, 0x9b, 0x50, 0x8e, 0xd9, 0x89, 0x50, 0x0d, 0x9c, 0xd6, 0x8a, 0xf9, 0x6e, 0xb9, 0xef, 0xee,
        0x0f, 0x9c, 0xa6, 0xe1, 0x16, 0x54, 0x80, 0x55, 0x8b, 0x97, 0x65, 0x8d, 0x02, 0xa1, 0x85, 0xea,
        0x51, 0x08, 0xd6, 0xe6, 0x0b, 0x19, 0x01, 0xf5, 0x7f, 0x9d, 0x63, 0x71, 0x58, 0x28, 0x33, 0x70,
        0xa8, 0x93, 0xf8, 0x62, 0x5e, 0x56, 0x11, 0x47, 0x60, 0x22, 0x9e, 0x76, 0x26, 0x8c, 0xfc, 0x41,
        0x97 };
    static const BYTE wine_patch[] = {
        0x50, 0x41, 0x31, 0x39, 0x01, 0x00, 0xc4, 0x00, 0xc5, 0xa5, 0xba, 0x5c, 0xc1, 0x48, 0x7f, 0x15,
        0x2d, 0x01, 0x41, 0x81, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80, 0xd4, 0x52, 0x00, 0x00, 0x30,
        0x10, 0x04, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0xf0, 0x9b,
        0x50, 0x8e, 0xd9, 0x89, 0x50, 0x0d, 0x9c, 0xd6, 0x8a, 0xf9, 0x6e, 0xb9, 0xef, 0xee, 0x0f, 0x9c,
        0xa6, 0xe1, 0x16, 0x54, 0x80, 0x55, 0x8b, 0x97, 0x65, 0x8d, 0x02, 0xa1, 0x85, 0xea, 0x51, 0x08,
        0xd6, 0xe6, 0x0b, 0x19, 0x01, 0xf5, 0x7f, 0x9d, 0x63, 0x71, 0x58, 0x28, 0x33, 0x70, 0xa8, 0x93,
        0xf8, 0x62, 0x5e, 0x56, 0x11, 0x47, 0x60, 0x22, 0x9e, 0x76, 0x26, 0x8c, 0xfc, 0x41, 0x97, 0x00,
        0x0e, 0x73, 0xbf, 0xe4 };

    BYTE **ptr_page = (BYTE **)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    ULONG *sz_page  = (ULONG *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    BYTE *caller_buf = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(ptr_page && sz_page && caller_buf, "alloc PA19 pages");
    if (!ptr_page || !sz_page || !caller_buf) return;

    DWORD old = 0;

    /* Case 2a: new_size_out becomes PAGE_READONLY in progress callback —
     * must NOT publish *new_buf_ptr and must VirtualFree freshly allocated dst_buf. */
    *ptr_page = NULL;
    *sz_page = 0;
    g_pa19_ro_page = sz_page;
    g_pa19_cb_hits = 0;
    SetLastError(0);
    BOOL ok = pApply((BYTE *)wine_patch, sizeof(wine_patch), NULL, 0,
                     ptr_page, 0, sz_page, NULL, 0, (void *)pa19_cb, NULL);
    DWORD gle = GetLastError();
    CHECK(!ok && gle == ERROR_INVALID_PARAMETER && *ptr_page == NULL && g_pa19_cb_hits > 0,
          "PKO-02 RO new_size_out: ok=%d gle=%lu ptr=%p cb=%d",
          (int)ok, (unsigned long)gle, (void *)*ptr_page, g_pa19_cb_hits);

    /* Case 2b: new_buf_ptr becomes PAGE_READONLY in progress callback —
     * must fail with ERROR_INVALID_PARAMETER and VirtualFree dst_buf. */
    VirtualProtect(sz_page, 4096, PAGE_READWRITE, &old);
    VirtualProtect(ptr_page, 4096, PAGE_READWRITE, &old);
    *ptr_page = NULL;
    *sz_page = 0;
    g_pa19_ro_page = ptr_page;
    g_pa19_cb_hits = 0;
    SetLastError(0);
    ok = pApply((BYTE *)wine_patch, sizeof(wine_patch), NULL, 0,
                ptr_page, 0, sz_page, NULL, 0, (void *)pa19_cb, NULL);
    gle = GetLastError();
    CHECK(!ok && gle == ERROR_INVALID_PARAMETER && *ptr_page == NULL && g_pa19_cb_hits > 0,
          "PKO-02 RO new_buf_ptr: ok=%d gle=%lu ptr=%p cb=%d",
          (int)ok, (unsigned long)gle, (void *)*ptr_page, g_pa19_cb_hits);

    /* Case 2c: caller-supplied dst_buf becomes PAGE_READONLY in progress callback —
     * must fail without VirtualFree'ing caller_buf. */
    VirtualProtect(ptr_page, 4096, PAGE_READWRITE, &old);
    VirtualProtect(caller_buf, 4096, PAGE_READWRITE, &old);
    *ptr_page = caller_buf;
    *sz_page = 0;
    g_pa19_ro_page = caller_buf;
    g_pa19_cb_hits = 0;
    SetLastError(0);
    ok = pApply((BYTE *)wine_patch, sizeof(wine_patch), NULL, 0,
                ptr_page, 4096, sz_page, NULL, 0, (void *)pa19_cb, NULL);
    gle = GetLastError();
    MEMORY_BASIC_INFORMATION mbi;
    SIZE_T qsz = VirtualQuery(caller_buf, &mbi, sizeof(mbi));
    CHECK(!ok && gle == ERROR_INVALID_PARAMETER && qsz > 0 && mbi.State == MEM_COMMIT,
          "PKO-02 RO caller dst_buf: ok=%d gle=%lu state=%#lx",
          (int)ok, (unsigned long)gle, (unsigned long)mbi.State);

    /* Case 2d: normal writable outputs succeed with exact bytes */
    VirtualProtect(caller_buf, 4096, PAGE_READWRITE, &old);
    *ptr_page = NULL;
    *sz_page = 0;
    g_pa19_ro_page = NULL;
    g_pa19_cb_hits = 0;
    ok = pApply((BYTE *)wine_patch, sizeof(wine_patch), NULL, 0,
                ptr_page, 0, sz_page, NULL, 0, (void *)pa19_cb, NULL);
    CHECK(ok && *ptr_page != NULL && *sz_page == sizeof(wine_new) &&
          memcmp(*ptr_page, wine_new, sizeof(wine_new)) == 0,
          "PKO-02 normal ApplyPatchToFileByBuffers ok=%d sz=%lu", (int)ok, (unsigned long)*sz_page);
    if (*ptr_page) VirtualFree(*ptr_page, 0, MEM_RELEASE);

    VirtualFree(caller_buf, 0, MEM_RELEASE);
    VirtualFree(sz_page, 0, MEM_RELEASE);
    VirtualFree(ptr_page, 0, MEM_RELEASE);
}

/* ---- 3. H46-PKO-04: guest COM QueryInterface IID must be < 2 GiB on i386 ---- */
typedef struct ProbeComObj {
    const IUnknownVtbl *lpVtbl;
    LONG refs;
    int qi_calls;
    uintptr_t last_riid_addr;
    GUID last_riid;
    int saw_high_riid;
} ProbeComObj;

static HRESULT STDMETHODCALLTYPE probe_qi(IUnknown *self, REFIID riid, void **ppv)
{
    ProbeComObj *o = (ProbeComObj *)self;
    o->qi_calls++;
    o->last_riid_addr = (uintptr_t)riid;
    if (riid) o->last_riid = *riid;
#if defined(_M_IX86) || defined(__i386__)
    if ((uintptr_t)riid >= 0x80000000u) o->saw_high_riid = 1;
#endif
    if (ppv) *ppv = NULL;
    return E_NOINTERFACE;
}

static ULONG STDMETHODCALLTYPE probe_addref(IUnknown *self)
{
    return (ULONG)InterlockedIncrement(&((ProbeComObj *)self)->refs);
}

static ULONG STDMETHODCALLTYPE probe_release(IUnknown *self)
{
    return (ULONG)InterlockedDecrement(&((ProbeComObj *)self)->refs);
}

static const IUnknownVtbl g_probe_vtbl = { probe_qi, probe_addref, probe_release };

static void test_pko04_com_rodata_iids(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr) || hr == RPC_E_CHANGED_MODE, "CoInitializeEx hr=%#lx", (unsigned long)hr);

    /* 3a: disp_table.h DispArg::load via MSXML IDispatch::Invoke("appendChild", guest_unk) */
    {
        static const CLSID clsid_dom60 = { 0x88d96a05, 0xf192, 0x11d4, { 0xa6, 0x5f, 0x00, 0x40, 0x96, 0x32, 0x51, 0xe5 } };
        static const IID iid_ixmldomnode = { 0x2933bf80, 0x7b36, 0x11d2, { 0xb2, 0x0e, 0x00, 0xc0, 0x4f, 0x98, 0x3e, 0x60 } };
        IDispatch *disp = NULL;
        hr = CoCreateInstance(&clsid_dom60, NULL, CLSCTX_INPROC_SERVER, &IID_IDispatch, (void **)&disp);
        CHECK(SUCCEEDED(hr) && disp != NULL, "CoCreateInstance DOMDocument60 hr=%#lx", (unsigned long)hr);
        if (disp) {
            LPOLESTR name = (LPOLESTR)L"appendChild";
            DISPID did = -1;
            hr = IDispatch_GetIDsOfNames(disp, &IID_NULL, &name, 1, LOCALE_USER_DEFAULT, &did);
            CHECK(SUCCEEDED(hr), "DOMDocument60 GetIDsOfNames(appendChild) hr=%#lx", (unsigned long)hr);
            if (SUCCEEDED(hr)) {
                ProbeComObj guest = { &g_probe_vtbl, 1, 0, 0, { 0 }, 0 };
                VARIANT arg, res;
                VariantInit(&arg);
                VariantInit(&res);
                arg.vt = VT_UNKNOWN;
                arg.punkVal = (IUnknown *)&guest;
                DISPPARAMS dp = { &arg, NULL, 1, 0 };
                hr = IDispatch_Invoke(disp, did, &IID_NULL, LOCALE_USER_DEFAULT,
                                      DISPATCH_METHOD, &dp, &res, NULL, NULL);
                CHECK(guest.qi_calls >= 1 && !guest.saw_high_riid &&
                      memcmp(&guest.last_riid, &iid_ixmldomnode, sizeof(GUID)) == 0,
                      "PKO-04 disp_table.h QI: calls=%d high=%d addr=%p hr=%#lx",
                      guest.qi_calls, guest.saw_high_riid, (void *)guest.last_riid_addr, (unsigned long)hr);
                VariantClear(&res);
            }
            IDispatch_Release(disp);
        }
    }

    /* 3b: mlang.cpp IMLangLineBreakConsole::BreakLineML -> QueryInterface(IID_IMLangStringWStr) */
    {
        static const CLSID clsid_mlang = { 0x275C23E2, 0x3747, 0x11D0, { 0x9F, 0xEA, 0x00, 0xAA, 0x00, 0x3F, 0x86, 0x46 } };
        static const IID iid_lb = { 0xF5BE2EE1, 0xBFD7, 0x11D0, { 0xB1, 0x88, 0x00, 0xAA, 0x00, 0x38, 0xC9, 0x69 } };
        static const IID iid_mlwstr = { 0xC04D65D0, 0xB70D, 0x11D0, { 0xB1, 0x88, 0x00, 0xAA, 0x00, 0x38, 0xC9, 0x69 } };
        typedef struct IMLangLineBreakConsoleVtbl_ {
            HRESULT (STDMETHODCALLTYPE *QueryInterface)(void *, REFIID, void **);
            ULONG   (STDMETHODCALLTYPE *AddRef)(void *);
            ULONG   (STDMETHODCALLTYPE *Release)(void *);
            HRESULT (STDMETHODCALLTYPE *BreakLineML)(void *, void *, LONG, LONG, LONG, LONG, LONG *, LONG *);
        } IMLangLineBreakConsoleVtbl_;
        typedef struct IMLangLineBreakConsole_ { const IMLangLineBreakConsoleVtbl_ *lpVtbl; } IMLangLineBreakConsole_;

        IMLangLineBreakConsole_ *lb = NULL;
        hr = CoCreateInstance(&clsid_mlang, NULL, CLSCTX_INPROC_SERVER, &iid_lb, (void **)&lb);
        CHECK(SUCCEEDED(hr) && lb != NULL, "CoCreateInstance CMultiLanguage/LineBreak hr=%#lx", (unsigned long)hr);
        if (lb) {
            ProbeComObj guest = { &g_probe_vtbl, 1, 0, 0, { 0 }, 0 };
            LONG line_len = 0, skip_len = 0;
            hr = lb->lpVtbl->BreakLineML(lb, &guest, 0, 1, 1, 10, &line_len, &skip_len);
            CHECK(guest.qi_calls >= 1 && !guest.saw_high_riid &&
                  memcmp(&guest.last_riid, &iid_mlwstr, sizeof(GUID)) == 0,
                  "PKO-04 mlang BreakLineML QI: calls=%d high=%d addr=%p hr=%#lx",
                  guest.qi_calls, guest.saw_high_riid, (void *)guest.last_riid_addr, (unsigned long)hr);
            lb->lpVtbl->Release(lb);
        }
    }

    /* 3c: hlink.cpp StdHlinkBrowseContext IPersistStream::Save round-trip */
    {
        HMODULE hhl = LoadLibraryA("hlink.dll");
        CHECK(hhl != NULL, "load hlink.dll");
        if (hhl) {
            typedef HRESULT (WINAPI *hcbc_t)(IUnknown *, REFIID, void **);
            hcbc_t pCreateBC = (hcbc_t)GetProcAddress(hhl, "HlinkCreateBrowseContext");
            static const IID iid_bc = { 0x79EAC9C7, 0xBAF9, 0x11CE, { 0x8C, 0x82, 0x00, 0xAA, 0x00, 0x4B, 0xA9, 0x0B } };
            typedef struct IHlinkBrowseContextVtbl_ {
                HRESULT (STDMETHODCALLTYPE *QueryInterface)(void *, REFIID, void **);
                ULONG   (STDMETHODCALLTYPE *AddRef)(void *);
                ULONG   (STDMETHODCALLTYPE *Release)(void *);
                HRESULT (STDMETHODCALLTYPE *Register)(void *, DWORD, IUnknown *, void *, DWORD *);
                HRESULT (STDMETHODCALLTYPE *GetObject)(void *, void *, BOOL, IUnknown **);
                HRESULT (STDMETHODCALLTYPE *Revoke)(void *, DWORD);
                HRESULT (STDMETHODCALLTYPE *SetBrowseWindowInfo)(void *, void *);
                HRESULT (STDMETHODCALLTYPE *GetBrowseWindowInfo)(void *, void *);
                HRESULT (STDMETHODCALLTYPE *SetInitialHlink)(void *, void *, LPCWSTR, LPCWSTR);
            } IHlinkBrowseContextVtbl_;
            typedef struct IHlinkBrowseContext_ { const IHlinkBrowseContextVtbl_ *lpVtbl; } IHlinkBrowseContext_;

            IHlinkBrowseContext_ *bc = NULL;
            CHECK(pCreateBC != NULL, "HlinkCreateBrowseContext export");
            if (pCreateBC && SUCCEEDED(pCreateBC(NULL, &iid_bc, (void **)&bc)) && bc) {
                hr = bc->lpVtbl->SetInitialHlink(bc, NULL, L"#top", L"home");
                CHECK(SUCCEEDED(hr), "IHlinkBrowseContext::SetInitialHlink hr=%#lx", (unsigned long)hr);
                IPersistStream *ps = NULL;
                hr = bc->lpVtbl->QueryInterface(bc, &IID_IPersist, (void **)&ps);
                CHECK(SUCCEEDED(hr) && ps != NULL, "IHlinkBrowseContext QI IPersist hr=%#lx", (unsigned long)hr);
                if (ps) {
                    IStream *stm = NULL;
                    hr = CreateStreamOnHGlobal(NULL, TRUE, &stm);
                    CHECK(SUCCEEDED(hr) && stm != NULL, "CreateStreamOnHGlobal hr=%#lx", (unsigned long)hr);
                    if (stm) {
                        hr = IPersistStream_Save(ps, stm, TRUE);
                        CHECK(SUCCEEDED(hr), "PKO-04 hlink BrowseContext IPersistStream::Save hr=%#lx", (unsigned long)hr);
                        IStream_Release(stm);
                    }
                    IPersistStream_Release(ps);
                }
                bc->lpVtbl->Release(bc);
            }
        }
    }

    CoUninitialize();
}

int main(void)
{
    test_pko01_crypt_asn1();
    test_pko02_mspatcha();
    test_pko04_com_rodata_iids();
    if (g_fail) {
        printf("TEST_H46_P0_PKO04_RODATA_1440 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_H46_P0_PKO04_RODATA_1440 OK\n");
    return 0;
}
