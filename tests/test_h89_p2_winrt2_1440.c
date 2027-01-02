/* Regression test for Bug Hunt 89 P2 #7 (src/winrt_classes_ext.cpp GetMany siblings):
 *   1. EmptyVectorView<T>::GetMany & EmptyIterator<T>::GetMany
 *   2. SingleRectView::GetMany & SingleRectIterator::GetMany (WGC DirtyRegions)
 *   3. SinglePackageIterator::GetMany & SingleAppListEntryView::GetMany (PackageManager / Package3)
 *   4. VoiceVectorViewImpl::GetMany & InspectableSnapshotIterator::GetMany (SpeechSynthesizer)
 *   5. XmlDomNodeListImpl::VecViewTearOff::GetMany (XmlDocument ChildNodes)
 *   6. Siblings: StringVectorView/StringIterator (GlobalizationPreferences),
 *      WwwFormUrlDecoderImpl/WwwEntryIteratorImpl, StringMap MapIterator, and
 *      ConstraintVectorImpl::GetMany with live mid-call re-entrant VirtualProtect
 *      in guest AddRef() testing actual-fault and split-page items-fault rollbacks.
 *   7. x64 XMM6-15 callee-saved preservation across all tested paths.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

typedef void *HSTRING_;
typedef struct { int32_t X, Y, Width, Height; } RectInt32_;
typedef struct { int32_t Width, Height; } SizeInt32_;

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
    __asm__ __volatile__ (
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
        : : "r"(saved), "r"(k_xmm_canary) : "memory"
    );
}
static __attribute__((noinline)) int check_xmm_canary(const xmm128_t *saved)
{
    xmm128_t got[10];
    __asm__ __volatile__ (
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
        : : "r"(got), "r"(saved) : "memory"
    );
    return memcmp(got, k_xmm_canary, sizeof(got)) == 0;
}
static __thread xmm128_t g_xs[10];
#define XMM_BEGIN() load_xmm_canary(g_xs)
#define XMM_CHECK(tag) CHECK(check_xmm_canary(g_xs), "XMM6-15 clobbered in %s", tag)
#else
#define XMM_BEGIN() ((void)0)
#define XMM_CHECK(tag) ((void)(tag))
#endif

static unsigned char *g_ro_page;
static unsigned char *g_na_page;
static unsigned char *g_split_pages; /* [0..4095]=RW, [4096..8191]=RO */

static void check_ro_untouched(const char *tag)
{
    for (int i = 0; i < 64; i++) {
        if (g_ro_page[i] != 0xA5 || g_split_pages[4096 + i] != 0xA5) {
            CHECK(0, "RO page modified at offset %d during %s", i, tag);
            return;
        }
    }
}

static void reset_split_rw(void)
{
    memset(g_split_pages, 0x55, 4096);
}

static int is_all_zero(const void *p, size_t n)
{
    const unsigned char *b = (const unsigned char *)p;
    for (size_t i = 0; i < n; i++) if (b[i] != 0) return 0;
    return 1;
}

typedef HRESULT (WINAPI *fn_wcs_t)(const WCHAR *, UINT32, HSTRING_ *);
typedef HRESULT (WINAPI *fn_wds_t)(HSTRING_);
typedef HRESULT (WINAPI *fn_ro_gaf_t)(HSTRING_, const GUID *, void **);
typedef HRESULT (WINAPI *fn_ro_act_t)(HSTRING_, void **);
typedef HRESULT (WINAPI *fn_vv_many_t)(void *, uint32_t, uint32_t, void *, uint32_t *);
typedef HRESULT (WINAPI *fn_it_many_t)(void *, uint32_t, void *, uint32_t *);
typedef HRESULT (WINAPI *fn_it_has_t)(void *, uint8_t *);
typedef HRESULT (WINAPI *fn_first_t)(void *, void **);
typedef HRESULT (WINAPI *fn_get_ptr_t)(void *, void **);

static fn_wcs_t g_pWCS;
static fn_wds_t g_pWDS;
static fn_ro_gaf_t g_pRoGAF;
static fn_ro_act_t g_pRoAct;

static HSTRING_ mk_hstr(const WCHAR *s)
{
    HSTRING_ h = NULL;
    HRESULT hr = g_pWCS(s, (UINT32)wcslen(s), &h);
    CHECK(hr == S_OK && h != NULL, "WindowsCreateString failed hr=0x%08lx", (unsigned long)hr);
    return h;
}

static const GUID kIID_IUnknown                   = { 0x00000000, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IInspectable               = { 0xAF86E2E0, 0xB12D, 0x4C6A, { 0x9C,0x5A,0xD7,0xAA,0x65,0x10,0x1E,0x90 } };
static const GUID kIID_ISpeechRecognizer          = { 0x0BC3C9CB, 0xC26A, 0x40F2, { 0xAE,0xB5,0x80,0x96,0xB2,0xE4,0x80,0x73 } };
static const GUID kIID_ISpeechRecognizerStatics   = { 0x87A35EAC, 0xA7DC, 0x4B0B, { 0xBC,0xC9,0x24,0xF4,0x7C,0x0B,0x7E,0xBF } };
static const GUID kIID_IIterable_Language         = { 0x48409A10, 0x61B6, 0x5DB1, { 0xA6,0x9D,0x8A,0xBC,0x46,0xAC,0x60,0x8A } };
static const GUID kIID_IInstalledVoicesStatic     = { 0x7D526ECC, 0x7533, 0x4C3F, { 0x85,0xBE,0x88,0x8C,0x2B,0xAE,0xEB,0xDC } };
static const GUID kIID_IIterable_VoiceInfo        = { 0x3C33BB52, 0xBD98, 0x5C8C, { 0xAD,0xEE,0xEE,0x8D,0xA0,0x62,0x8E,0xFC } };
static const GUID kIID_IPackageManager            = { 0x9A7D4B65, 0x5E8F, 0x4FC7, { 0xA2,0xE5,0x7F,0x69,0x25,0xCB,0x8B,0x53 } };
static const GUID kIID_IPackage3                  = { 0x5F738B61, 0xF86A, 0x4917, { 0x93,0xD1,0xF1,0xEE,0x9D,0x3B,0x35,0xD9 } };
static const GUID kIID_IXmlDocument               = { 0xF7F3A506, 0x1E87, 0x42D6, { 0xBC,0xFB,0xB8,0xC8,0x09,0xFA,0x54,0x94 } };
static const GUID kIID_IXmlDocumentIO             = { 0x6CD0E74E, 0xEE65, 0x4489, { 0x9E,0xBF,0xCA,0x43,0xE8,0x7B,0xA6,0x37 } };
static const GUID kIID_IXmlNode                   = { 0x1C741D59, 0x2122, 0x47D5, { 0xA8,0x56,0x83,0xF3,0xD4,0x21,0x48,0x75 } };
static const GUID kIID_IVectorView_IXmlNode       = { 0x139D959E, 0xE7B5, 0x5CB6, { 0xA5,0x96,0x4B,0x54,0x44,0x78,0xDA,0x9B } };
static const GUID kIID_IGlobalizationPrefsStatics = { 0x01BF4326, 0xED37, 0x4E96, { 0xB0,0xE9,0xC1,0x34,0x0D,0x1E,0xA1,0x58 } };
static const GUID kIID_IIterable_HSTRING          = { 0xE2FCC7C1, 0x3BFC, 0x5A0B, { 0xB2,0xB0,0x72,0xE7,0x69,0xD1,0xCB,0x7E } };
static const GUID kIID_IWwwFormUrlDecoderFactory  = { 0x5B8C6B3D, 0x24AE, 0x41B5, { 0xA1,0xBF,0xF0,0xC3,0xD5,0x44,0x84,0x5B } };
static const GUID kIID_IVectorView_WwwEntry       = { 0xB1F00D3B, 0x1F06, 0x5117, { 0x93,0xEA,0x2A,0x0D,0x79,0x11,0x67,0x01 } };
static const GUID kIID_IIterable_WwwEntry         = { 0x876BE83B, 0x7218, 0x5BFB, { 0xA1,0x69,0x83,0x15,0x2E,0xF7,0xE1,0x46 } };
static const GUID kIID_IMap_HSTRING_HSTRING       = { 0xF6D1F700, 0x49C2, 0x52AE, { 0x81,0x54,0x82,0x6F,0x99,0x08,0x77,0x3C } };
static const GUID kIID_IIterable_KVP_SS           = { 0xE9BDAAF0, 0xCBF6, 0x5C72, { 0xBE,0x90,0x29,0xCB,0xF3,0xA1,0x31,0x9B } };
static const GUID kIID_IGraphicsCaptureItemInterop= { 0x3628E81B, 0x3CAC, 0x4C60, { 0xB7,0xF4,0x23,0xCE,0x0E,0x0C,0x33,0x56 } };
static const GUID kIID_IGraphicsCaptureItem       = { 0x79C3F95B, 0x31F7, 0x4EC2, { 0xA4,0x64,0x63,0x2E,0xF5,0xD3,0x07,0x60 } };
static const GUID kIID_ICaptureFramePoolStatics2  = { 0x589B103F, 0x6BBC, 0x5DF5, { 0xA9,0x91,0x02,0xE2,0x8B,0x3B,0x66,0xD5 } };
static const GUID kIID_IDirect3D11CaptureFrame2   = { 0x37869CFA, 0x2B48, 0x5EBF, { 0x9A,0xFB,0xDF,0xFD,0x80,0x5D,0xEF,0xDB } };
static const GUID kIID_IIterable_Rect             = { 0xD6222360, 0xB82E, 0x5EED, { 0x9E,0xAB,0x2E,0x27,0x5B,0x36,0xE4,0x7E } };

/* Generic matrix check for IVectorView::GetMany (slot 9) */
static void check_vv_errors(const char *tag, void *vv, uint32_t start, size_t elem_sz)
{
    void **vt = *(void ***)vv;
    fn_vv_many_t get_many = (fn_vv_many_t)vt[9];
    uint32_t actual = 0xDEADBEEFu;

    /* 1. cap=0 succeeds with NULL or RO items */
    CHECK(get_many(vv, start, 0, NULL, &actual) == S_OK && actual == 0u, "%s: cap=0 NULL", tag);
    actual = 0xDEADBEEFu;
    CHECK(get_many(vv, start, 0, g_ro_page, &actual) == S_OK && actual == 0u, "%s: cap=0 RO", tag);

    /* 2. Bad actual (NULL/RO/NOACCESS) returns E_POINTER and leaves valid items untouched */
    unsigned char sentinel[64];
    memset(sentinel, 0x3C, sizeof(sentinel));
    CHECK(get_many(vv, start, 2, sentinel, NULL) == E_POINTER && sentinel[0] == 0x3C, "%s: actual=NULL", tag);
    CHECK(get_many(vv, start, 2, sentinel, (uint32_t *)g_ro_page) == E_POINTER && sentinel[0] == 0x3C, "%s: actual=RO", tag);
    CHECK(get_many(vv, start, 2, sentinel, (uint32_t *)g_na_page) == E_POINTER && sentinel[0] == 0x3C, "%s: actual=NA", tag);

    /* 3. Bad items (NULL/RO/NOACCESS) returns E_POINTER and zeroes *actual */
    actual = 0xDEADBEEFu;
    CHECK(get_many(vv, start, 2, NULL, &actual) == E_POINTER && actual == 0u, "%s: items=NULL", tag);
    actual = 0xDEADBEEFu;
    CHECK(get_many(vv, start, 2, g_ro_page, &actual) == E_POINTER && actual == 0u, "%s: items=RO", tag);
    actual = 0xDEADBEEFu;
    CHECK(get_many(vv, start, 2, g_na_page, &actual) == E_POINTER && actual == 0u, "%s: items=NA", tag);

    /* 4. Split-page items (1 slot on RW page 0, rest on RO page 1):
     *    returns E_POINTER, resets *actual=0, wipes leading RW slot to 0, keeps RO page untouched */
    reset_split_rw();
    unsigned char *split_items = g_split_pages + 4096 - elem_sz;
    actual = 0xDEADBEEFu;
    CHECK(get_many(vv, start, 4, split_items, &actual) == E_POINTER && actual == 0u, "%s: split-page", tag);
    CHECK(is_all_zero(split_items, elem_sz), "%s: split-page leading RW slot not wiped", tag);

    /* 5. Overflow capacity on 32-bit (cap * elem_sz wraps size_t) */
    if (sizeof(void *) == 4) {
        uint32_t ovf_cap = (uint32_t)(0xFFFFFFFFu / elem_sz) + 2u;
        actual = 0xDEADBEEFu;
        CHECK(get_many(vv, start, ovf_cap, sentinel, &actual) == E_POINTER && actual == 0u, "%s: 32-bit ovf", tag);
    }
    check_ro_untouched(tag);
}

/* Generic matrix check for IIterator::GetMany (slot 9), verifying cursor preserved across all failures */
static void check_iter_errors(const char *tag, void *it, size_t elem_sz, uint8_t expect_has)
{
    void **vt = *(void ***)it;
    fn_it_has_t get_has = (fn_it_has_t)vt[7];
    fn_it_many_t get_many = (fn_it_many_t)vt[9];
    uint32_t actual = 0xDEADBEEFu;
    uint8_t has = 0xFF;

    CHECK(get_many(it, 0, NULL, &actual) == S_OK && actual == 0u, "%s: cap=0 NULL", tag);
    actual = 0xDEADBEEFu;
    CHECK(get_many(it, 0, g_ro_page, &actual) == S_OK && actual == 0u, "%s: cap=0 RO", tag);

    unsigned char sentinel[64];
    memset(sentinel, 0x4D, sizeof(sentinel));
    CHECK(get_many(it, 2, sentinel, NULL) == E_POINTER && sentinel[0] == 0x4D, "%s: actual=NULL", tag);
    CHECK(get_many(it, 2, sentinel, (uint32_t *)g_ro_page) == E_POINTER && sentinel[0] == 0x4D, "%s: actual=RO", tag);
    CHECK(get_many(it, 2, sentinel, (uint32_t *)g_na_page) == E_POINTER && sentinel[0] == 0x4D, "%s: actual=NA", tag);

    actual = 0xDEADBEEFu;
    CHECK(get_many(it, 2, NULL, &actual) == E_POINTER && actual == 0u, "%s: items=NULL", tag);
    actual = 0xDEADBEEFu;
    CHECK(get_many(it, 2, g_ro_page, &actual) == E_POINTER && actual == 0u, "%s: items=RO", tag);
    actual = 0xDEADBEEFu;
    CHECK(get_many(it, 2, g_na_page, &actual) == E_POINTER && actual == 0u, "%s: items=NA", tag);

    reset_split_rw();
    unsigned char *split_items = g_split_pages + 4096 - elem_sz;
    actual = 0xDEADBEEFu;
    CHECK(get_many(it, 4, split_items, &actual) == E_POINTER && actual == 0u, "%s: split-page", tag);
    CHECK(is_all_zero(split_items, elem_sz), "%s: split-page leading RW slot not wiped", tag);

    if (sizeof(void *) == 4) {
        uint32_t ovf_cap = (uint32_t)(0xFFFFFFFFu / elem_sz) + 2u;
        actual = 0xDEADBEEFu;
        CHECK(get_many(it, ovf_cap, sentinel, &actual) == E_POINTER && actual == 0u, "%s: 32-bit ovf", tag);
    }

    CHECK(get_has(it, &has) == S_OK && has == expect_has, "%s: cursor changed after errors (has=%u expect=%u)", tag, has, expect_has);
    check_ro_untouched(tag);
}

/* 1. EmptyVectorView<T> & EmptyIterator<T> */
static void test_empty_collections(void)
{
    XMM_BEGIN();
    HSTRING_ cls = mk_hstr(L"Windows.Media.SpeechRecognition.SpeechRecognizer");
    void *stat = NULL;
    CHECK(g_pRoGAF(cls, &kIID_ISpeechRecognizerStatics, &stat) == S_OK && stat != NULL, "SpeechRecognizerStatics");
    g_pWDS(cls);
    if (!stat) return;

    void *vv = NULL;
    /* ISpeechRecognizerStatics slot 7 = get_SupportedTopicLanguages -> EmptyVectorView<ILanguage_*> */
    CHECK(((fn_get_ptr_t)(*(void ***)stat)[7])(stat, &vv) == S_OK && vv != NULL, "get_SupportedTopicLanguages");
    if (vv) {
        check_vv_errors("EmptyVectorView(start=0)", vv, 0, sizeof(void *));
        check_vv_errors("EmptyVectorView(start=3)", vv, 3, sizeof(void *));
        void *buf[4];
        memset(buf, 0x77, sizeof(buf));
        uint32_t actual = 99u;
        CHECK(((fn_vv_many_t)(*(void ***)vv)[9])(vv, 0, 4, buf, &actual) == S_OK && actual == 0u &&
              is_all_zero(buf, sizeof(buf)), "EmptyVectorView valid zeroing");

        void *itbl = NULL;
        CHECK(IUnknown_QueryInterface((IUnknown *)vv, &kIID_IIterable_Language, &itbl) == S_OK && itbl != NULL, "EmptyVectorView QI IIterable");
        if (itbl) {
            void *it = NULL;
            CHECK(((fn_first_t)(*(void ***)itbl)[6])(itbl, &it) == S_OK && it != NULL, "EmptyIterable First");
            if (it) {
                check_iter_errors("EmptyIterator", it, sizeof(void *), 0);
                memset(buf, 0x88, sizeof(buf));
                actual = 99u;
                CHECK(((fn_it_many_t)(*(void ***)it)[9])(it, 4, buf, &actual) == S_OK && actual == 0u &&
                      is_all_zero(buf, sizeof(buf)), "EmptyIterator valid zeroing");
                IUnknown_Release((IUnknown *)it);
            }
            IUnknown_Release((IUnknown *)itbl);
        }
        IUnknown_Release((IUnknown *)vv);
    }
    IUnknown_Release((IUnknown *)stat);
    XMM_CHECK("test_empty_collections");
}

/* 2. SingleRectView & SingleRectIterator (Direct3D11CaptureFrame2::get_DirtyRegions) */
static void test_single_rect_wgc(void)
{
    XMM_BEGIN();
    HSTRING_ cls = mk_hstr(L"Windows.Graphics.Capture.GraphicsCaptureItem");
    void *interop = NULL;
    CHECK(g_pRoGAF(cls, &kIID_IGraphicsCaptureItemInterop, &interop) == S_OK && interop != NULL, "WGC Interop");
    g_pWDS(cls);
    if (!interop) return;

    POINT pt = { 0, 0 };
    HMONITOR hmon = MonitorFromPoint(pt, MONITOR_DEFAULTTOPRIMARY);
    void *item = NULL;
    typedef HRESULT (WINAPI *fn_cfm_t)(void *, HMONITOR, const GUID *, void **);
    CHECK(((fn_cfm_t)(*(void ***)interop)[4])(interop, hmon, &kIID_IGraphicsCaptureItem, &item) == S_OK && item != NULL, "CreateForMonitor");
    IUnknown_Release((IUnknown *)interop);
    if (!item) return;

    typedef HRESULT (WINAPI *fn_get_sz_t)(void *, SizeInt32_ *);
    SizeInt32_ item_sz = { 0, 0 };
    /* IGraphicsCaptureItem slot 7 = get_Size */
    CHECK(((fn_get_sz_t)(*(void ***)item)[7])(item, &item_sz) == S_OK && item_sz.Width > 0 && item_sz.Height > 0, "item get_Size");

    cls = mk_hstr(L"Windows.Graphics.Capture.Direct3D11CaptureFramePool");
    void *pstat2 = NULL;
    CHECK(g_pRoGAF(cls, &kIID_ICaptureFramePoolStatics2, &pstat2) == S_OK && pstat2 != NULL, "FramePoolStatics2");
    g_pWDS(cls);
    if (!pstat2) { IUnknown_Release((IUnknown *)item); return; }

    typedef HRESULT (WINAPI *fn_cft_t)(void *, void *, int32_t, int32_t, SizeInt32_, void **);
    SizeInt32_ sz = { 320, 240 };
    void *pool = NULL;
    CHECK(((fn_cft_t)(*(void ***)pstat2)[6])(pstat2, NULL, 87, 2, sz, &pool) == S_OK && pool != NULL, "CreateFreeThreaded");
    IUnknown_Release((IUnknown *)pstat2);
    if (!pool) { IUnknown_Release((IUnknown *)item); return; }

    typedef HRESULT (WINAPI *fn_ccs_t)(void *, void *, void **);
    typedef HRESULT (WINAPI *fn_start_t)(void *);
    void *sess = NULL;
    /* IDirect3D11CaptureFramePool slot 10 = CreateCaptureSession, slot 7 = TryGetNextFrame */
    CHECK(((fn_ccs_t)(*(void ***)pool)[10])(pool, item, &sess) == S_OK && sess != NULL, "CreateCaptureSession");
    if (sess) {
        CHECK(((fn_start_t)(*(void ***)sess)[6])(sess) == S_OK, "StartCapture");
        void *frame = NULL;
        for (int tries = 0; tries < 50 && !frame; tries++) {
            CHECK(((fn_get_ptr_t)(*(void ***)pool)[7])(pool, &frame) == S_OK, "TryGetNextFrame");
            if (!frame) Sleep(10);
        }
        CHECK(frame != NULL, "WGC synth frame arrived");
        if (frame) {
            void *f2 = NULL;
            CHECK(IUnknown_QueryInterface((IUnknown *)frame, &kIID_IDirect3D11CaptureFrame2, &f2) == S_OK && f2 != NULL, "QI CaptureFrame2");
            if (f2) {
                void *vv = NULL;
                /* IDirect3D11CaptureFrame2 slot 6 = get_DirtyRegions */
                CHECK(((fn_get_ptr_t)(*(void ***)f2)[6])(f2, &vv) == S_OK && vv != NULL, "get_DirtyRegions");
                if (vv) {
                    check_vv_errors("SingleRectView(start=0)", vv, 0, sizeof(RectInt32_));
                    check_vv_errors("SingleRectView(start=1)", vv, 1, sizeof(RectInt32_));

                    RectInt32_ rbuf[3];
                    memset(rbuf, 0xCC, sizeof(rbuf));
                    uint32_t actual = 99u;
                    CHECK(((fn_vv_many_t)(*(void ***)vv)[9])(vv, 1, 3, rbuf, &actual) == S_OK && actual == 0u &&
                          is_all_zero(rbuf, sizeof(rbuf)), "SingleRectView start=1 zeroes buffer");

                    memset(rbuf, 0xCC, sizeof(rbuf));
                    actual = 99u;
                    CHECK(((fn_vv_many_t)(*(void ***)vv)[9])(vv, 0, 3, rbuf, &actual) == S_OK && actual == 1u &&
                          rbuf[0].X == 0 && rbuf[0].Y == 0 && rbuf[0].Width == item_sz.Width && rbuf[0].Height == item_sz.Height &&
                          is_all_zero(&rbuf[1], 2 * sizeof(RectInt32_)), "SingleRectView valid fetch");

                    void *itbl = NULL;
                    CHECK(IUnknown_QueryInterface((IUnknown *)vv, &kIID_IIterable_Rect, &itbl) == S_OK && itbl != NULL, "SingleRectView QI IIterable");
                    if (itbl) {
                        void *it = NULL;
                        CHECK(((fn_first_t)(*(void ***)itbl)[6])(itbl, &it) == S_OK && it != NULL, "SingleRectIterable First");
                        if (it) {
                            check_iter_errors("SingleRectIterator", it, sizeof(RectInt32_), 1);

                            memset(rbuf, 0xBB, sizeof(rbuf));
                            actual = 99u;
                            CHECK(((fn_it_many_t)(*(void ***)it)[9])(it, 3, rbuf, &actual) == S_OK && actual == 1u &&
                                  rbuf[0].X == 0 && rbuf[0].Y == 0 && rbuf[0].Width == item_sz.Width && rbuf[0].Height == item_sz.Height &&
                                  is_all_zero(&rbuf[1], 2 * sizeof(RectInt32_)), "SingleRectIterator valid fetch");

                            /* Exhausted iterator still validates items and zeroes */
                            check_iter_errors("SingleRectIterator(exhausted)", it, sizeof(RectInt32_), 0);
                            memset(rbuf, 0xAA, sizeof(rbuf));
                            actual = 99u;
                            CHECK(((fn_it_many_t)(*(void ***)it)[9])(it, 2, rbuf, &actual) == S_OK && actual == 0u &&
                                  is_all_zero(rbuf, 2 * sizeof(RectInt32_)), "SingleRectIterator exhausted zeroes");
                            IUnknown_Release((IUnknown *)it);
                        }
                        IUnknown_Release((IUnknown *)itbl);
                    }
                    IUnknown_Release((IUnknown *)vv);
                }
                IUnknown_Release((IUnknown *)f2);
            }
            IUnknown_Release((IUnknown *)frame);
        }
        IUnknown_Release((IUnknown *)sess);
    }
    IUnknown_Release((IUnknown *)pool);
    IUnknown_Release((IUnknown *)item);
    XMM_CHECK("test_single_rect_wgc");
}

/* 3. SinglePackageIterator & SingleAppListEntryView */
static void test_package_views(void)
{
    XMM_BEGIN();
    HSTRING_ cls = mk_hstr(L"Windows.Management.Deployment.PackageManager");
    void *raw = NULL;
    CHECK(g_pRoAct(cls, &raw) == S_OK && raw != NULL, "Activate PackageManager");
    g_pWDS(cls);
    if (!raw) return;

    void *pm = NULL;
    CHECK(IUnknown_QueryInterface((IUnknown *)raw, &kIID_IPackageManager, &pm) == S_OK && pm != NULL, "QI IPackageManager");
    IUnknown_Release((IUnknown *)raw);
    if (!pm) return;

    void *pkgs = NULL;
    /* IPackageManager slot 11 = FindPackages */
    CHECK(((fn_get_ptr_t)(*(void ***)pm)[11])(pm, &pkgs) == S_OK && pkgs != NULL, "FindPackages");
    if (pkgs) {
        void *it = NULL;
        CHECK(((fn_first_t)(*(void ***)pkgs)[6])(pkgs, &it) == S_OK && it != NULL, "SinglePackageIterable First");
        if (it) {
            check_iter_errors("SinglePackageIterator", it, sizeof(void *), 1);

            void *pbuf[3];
            memset(pbuf, 0xCC, sizeof(pbuf));
            uint32_t actual = 99u;
            CHECK(((fn_it_many_t)(*(void ***)it)[9])(it, 3, pbuf, &actual) == S_OK && actual == 1u &&
                  pbuf[0] != NULL && pbuf[1] == NULL && pbuf[2] == NULL, "SinglePackageIterator valid fetch");

            check_iter_errors("SinglePackageIterator(exhausted)", it, sizeof(void *), 0);

            if (pbuf[0]) {
                void *pkg3 = NULL;
                CHECK(IUnknown_QueryInterface((IUnknown *)pbuf[0], &kIID_IPackage3, &pkg3) == S_OK && pkg3 != NULL, "QI IPackage3");
                if (pkg3) {
                    void *op = NULL;
                    /* IPackage3 slot 8 = GetAppListEntriesAsync */
                    CHECK(((fn_get_ptr_t)(*(void ***)pkg3)[8])(pkg3, &op) == S_OK && op != NULL, "GetAppListEntriesAsync");
                    if (op) {
                        void *av = NULL;
                        /* IAsyncOperation slot 8 = GetResults */
                        CHECK(((fn_get_ptr_t)(*(void ***)op)[8])(op, &av) == S_OK && av != NULL, "AppListEntries GetResults");
                        if (av) {
                            check_vv_errors("SingleAppListEntryView(start=0)", av, 0, sizeof(void *));
                            check_vv_errors("SingleAppListEntryView(start=1)", av, 1, sizeof(void *));

                            void *ebuf[4];
                            memset(ebuf, 0xDD, sizeof(ebuf));
                            actual = 99u;
                            CHECK(((fn_vv_many_t)(*(void ***)av)[9])(av, 1, 4, ebuf, &actual) == S_OK && actual == 0u &&
                                  is_all_zero(ebuf, sizeof(ebuf)), "SingleAppListEntryView start=1 zeroes");

                            memset(ebuf, 0xDD, sizeof(ebuf));
                            actual = 99u;
                            CHECK(((fn_vv_many_t)(*(void ***)av)[9])(av, 0, 4, ebuf, &actual) == S_OK && actual == 1u &&
                                  ebuf[0] != NULL && is_all_zero(&ebuf[1], 3 * sizeof(void *)),
                                  "SingleAppListEntryView valid fetch");
                            if (ebuf[0]) IUnknown_Release((IUnknown *)ebuf[0]);
                            IUnknown_Release((IUnknown *)av);
                        }
                        IUnknown_Release((IUnknown *)op);
                    }
                    IUnknown_Release((IUnknown *)pkg3);
                }
                IUnknown_Release((IUnknown *)pbuf[0]);
            }
            IUnknown_Release((IUnknown *)it);
        }
        IUnknown_Release((IUnknown *)pkgs);
    }
    IUnknown_Release((IUnknown *)pm);
    XMM_CHECK("test_package_views");
}

/* 4. VoiceVectorViewImpl & InspectableSnapshotIterator */
static void test_voice_view(void)
{
    XMM_BEGIN();
    HSTRING_ cls = mk_hstr(L"Windows.Media.SpeechSynthesis.SpeechSynthesizer");
    void *stat = NULL;
    CHECK(g_pRoGAF(cls, &kIID_IInstalledVoicesStatic, &stat) == S_OK && stat != NULL, "IInstalledVoicesStatic");
    g_pWDS(cls);
    if (!stat) return;

    void *vv = NULL;
    /* IInstalledVoicesStatic slot 6 = get_AllVoices */
    CHECK(((fn_get_ptr_t)(*(void ***)stat)[6])(stat, &vv) == S_OK && vv != NULL, "get_AllVoices");
    if (vv) {
        check_vv_errors("VoiceVectorView(start=0)", vv, 0, sizeof(void *));
        check_vv_errors("VoiceVectorView(start=1)", vv, 1, sizeof(void *));

        void *vbuf[4];
        memset(vbuf, 0xEE, sizeof(vbuf));
        uint32_t actual = 99u;
        CHECK(((fn_vv_many_t)(*(void ***)vv)[9])(vv, 1, 4, vbuf, &actual) == S_OK && actual == 0u &&
              is_all_zero(vbuf, sizeof(vbuf)), "VoiceVectorView start=1 zeroes");

        memset(vbuf, 0xEE, sizeof(vbuf));
        actual = 99u;
        CHECK(((fn_vv_many_t)(*(void ***)vv)[9])(vv, 0, 4, vbuf, &actual) == S_OK && actual == 1u &&
              vbuf[0] != NULL && is_all_zero(&vbuf[1], 3 * sizeof(void *)),
              "VoiceVectorView cap=4 zeroes trailing slots 1..3");
        if (vbuf[0]) IUnknown_Release((IUnknown *)vbuf[0]);

        void *itbl = NULL;
        CHECK(IUnknown_QueryInterface((IUnknown *)vv, &kIID_IIterable_VoiceInfo, &itbl) == S_OK && itbl != NULL, "VoiceView QI IIterable");
        if (itbl) {
            void *it = NULL;
            CHECK(((fn_first_t)(*(void ***)itbl)[6])(itbl, &it) == S_OK && it != NULL, "VoiceIterable First");
            if (it) {
                check_iter_errors("InspectableSnapshotIterator", it, sizeof(void *), 1);
                memset(vbuf, 0xEE, sizeof(vbuf));
                actual = 99u;
                CHECK(((fn_it_many_t)(*(void ***)it)[9])(it, 4, vbuf, &actual) == S_OK && actual == 1u &&
                      vbuf[0] != NULL && is_all_zero(&vbuf[1], 3 * sizeof(void *)),
                      "InspectableSnapshotIterator valid fetch");
                if (vbuf[0]) IUnknown_Release((IUnknown *)vbuf[0]);
                IUnknown_Release((IUnknown *)it);
            }
            IUnknown_Release((IUnknown *)itbl);
        }
        IUnknown_Release((IUnknown *)vv);
    }
    IUnknown_Release((IUnknown *)stat);
    XMM_CHECK("test_voice_view");
}

/* 5. XmlDomNodeListImpl::VecViewTearOff */
static void test_xml_nodelist(void)
{
    XMM_BEGIN();
    HSTRING_ cls = mk_hstr(L"Windows.Data.Xml.Dom.XmlDocument");
    void *raw = NULL;
    CHECK(g_pRoAct(cls, &raw) == S_OK && raw != NULL, "Activate XmlDocument");
    g_pWDS(cls);
    if (!raw) return;

    void *io = NULL, *doc = NULL;
    CHECK(IUnknown_QueryInterface((IUnknown *)raw, &kIID_IXmlDocumentIO, &io) == S_OK && io != NULL, "QI IXmlDocumentIO");
    CHECK(IUnknown_QueryInterface((IUnknown *)raw, &kIID_IXmlDocument, &doc) == S_OK && doc != NULL, "QI IXmlDocument");
    IUnknown_Release((IUnknown *)raw);

    if (io && doc) {
        HSTRING_ xml = mk_hstr(L"<root><a/><b/></root>");
        typedef HRESULT (WINAPI *fn_loadxml_t)(void *, HSTRING_);
        CHECK(((fn_loadxml_t)(*(void ***)io)[6])(io, xml) == S_OK, "LoadXml");
        g_pWDS(xml);

        void *elem = NULL;
        /* IXmlDocument slot 8 = get_DocumentElement */
        CHECK(((fn_get_ptr_t)(*(void ***)doc)[8])(doc, &elem) == S_OK && elem != NULL, "get_DocumentElement");
        if (elem) {
            void *node = NULL;
            CHECK(IUnknown_QueryInterface((IUnknown *)elem, &kIID_IXmlNode, &node) == S_OK && node != NULL, "QI IXmlNode");
            if (node) {
                void *nl = NULL;
                /* IXmlNode slot 11 = get_ChildNodes */
                CHECK(((fn_get_ptr_t)(*(void ***)node)[11])(node, &nl) == S_OK && nl != NULL, "get_ChildNodes");
                if (nl) {
                    void *vv = NULL;
                    CHECK(IUnknown_QueryInterface((IUnknown *)nl, &kIID_IVectorView_IXmlNode, &vv) == S_OK && vv != NULL, "QI IVectorView_IXmlNode");
                    if (vv) {
                        check_vv_errors("XmlDomNodeList(start=0)", vv, 0, sizeof(void *));
                        check_vv_errors("XmlDomNodeList(start=99)", vv, 99, sizeof(void *));

                        void *nbuf[4];
                        memset(nbuf, 0xCC, sizeof(nbuf));
                        uint32_t actual = 99u;
                        CHECK(((fn_vv_many_t)(*(void ***)vv)[9])(vv, 99, 4, nbuf, &actual) == S_OK && actual == 0u &&
                              is_all_zero(nbuf, sizeof(nbuf)), "XmlDomNodeList start=99 zeroes");

                        memset(nbuf, 0xCC, sizeof(nbuf));
                        actual = 99u;
                        CHECK(((fn_vv_many_t)(*(void ***)vv)[9])(vv, 0, 4, nbuf, &actual) == S_OK && actual == 2u &&
                              nbuf[0] != NULL && nbuf[1] != NULL && nbuf[2] == NULL && nbuf[3] == NULL,
                              "XmlDomNodeList valid fetch");
                        for (uint32_t i = 0; i < actual; i++) if (nbuf[i]) IUnknown_Release((IUnknown *)nbuf[i]);
                        IUnknown_Release((IUnknown *)vv);
                    }
                    IUnknown_Release((IUnknown *)nl);
                }
                IUnknown_Release((IUnknown *)node);
            }
            IUnknown_Release((IUnknown *)elem);
        }
    }
    if (io) IUnknown_Release((IUnknown *)io);
    if (doc) IUnknown_Release((IUnknown *)doc);
    XMM_CHECK("test_xml_nodelist");
}

/* 6a. Siblings: StringVectorView/StringIterator, WwwFormUrlDecoder/WwwEntryIterator, StringMap MapIterator */
static void test_collection_siblings(void)
{
    XMM_BEGIN();

    /* StringVectorView + StringIterator via GlobalizationPreferences::get_Languages */
    HSTRING_ cls = mk_hstr(L"Windows.System.UserProfile.GlobalizationPreferences");
    void *gp = NULL;
    CHECK(g_pRoGAF(cls, &kIID_IGlobalizationPrefsStatics, &gp) == S_OK && gp != NULL, "GlobalizationPrefsStatics");
    g_pWDS(cls);
    if (gp) {
        void *vv = NULL;
        /* slot 9 = get_Languages */
        CHECK(((fn_get_ptr_t)(*(void ***)gp)[9])(gp, &vv) == S_OK && vv != NULL, "get_Languages");
        if (vv) {
            check_vv_errors("StringVectorView", vv, 0, sizeof(HSTRING_));
            HSTRING_ hbuf[4];
            memset(hbuf, 0xCC, sizeof(hbuf));
            uint32_t actual = 99u;
            CHECK(((fn_vv_many_t)(*(void ***)vv)[9])(vv, 0, 4, hbuf, &actual) == S_OK && actual >= 1u &&
                  hbuf[0] != NULL && is_all_zero(&hbuf[actual], (4 - actual) * sizeof(HSTRING_)),
                  "StringVectorView valid fetch");
            for (uint32_t i = 0; i < actual; i++) if (hbuf[i]) g_pWDS(hbuf[i]);

            void *itbl = NULL;
            CHECK(IUnknown_QueryInterface((IUnknown *)vv, &kIID_IIterable_HSTRING, &itbl) == S_OK && itbl != NULL, "StrView QI IIterable");
            if (itbl) {
                void *it = NULL;
                CHECK(((fn_first_t)(*(void ***)itbl)[6])(itbl, &it) == S_OK && it != NULL, "StrIterable First");
                if (it) {
                    check_iter_errors("StringIterator", it, sizeof(HSTRING_), 1);
                    memset(hbuf, 0xCC, sizeof(hbuf));
                    actual = 99u;
                    CHECK(((fn_it_many_t)(*(void ***)it)[9])(it, 4, hbuf, &actual) == S_OK && actual >= 1u &&
                          hbuf[0] != NULL && is_all_zero(&hbuf[actual], (4 - actual) * sizeof(HSTRING_)),
                          "StringIterator valid fetch");
                    for (uint32_t i = 0; i < actual; i++) if (hbuf[i]) g_pWDS(hbuf[i]);
                    IUnknown_Release((IUnknown *)it);
                }
                IUnknown_Release((IUnknown *)itbl);
            }
            IUnknown_Release((IUnknown *)vv);
        }
        IUnknown_Release((IUnknown *)gp);
    }

    /* WwwFormUrlDecoderImpl + WwwEntryIteratorImpl */
    cls = mk_hstr(L"Windows.Foundation.WwwFormUrlDecoder");
    void *wf = NULL;
    CHECK(g_pRoGAF(cls, &kIID_IWwwFormUrlDecoderFactory, &wf) == S_OK && wf != NULL, "WwwFormUrlDecoderFactory");
    g_pWDS(cls);
    if (wf) {
        HSTRING_ q = mk_hstr(L"a=1&b=2");
        typedef HRESULT (WINAPI *fn_create_www_t)(void *, HSTRING_, void **);
        void *dec = NULL;
        CHECK(((fn_create_www_t)(*(void ***)wf)[6])(wf, q, &dec) == S_OK && dec != NULL, "CreateWwwFormUrlDecoder");
        g_pWDS(q);
        if (dec) {
            void *vv = NULL, *itbl = NULL;
            CHECK(IUnknown_QueryInterface((IUnknown *)dec, &kIID_IVectorView_WwwEntry, &vv) == S_OK && vv != NULL, "Www QI IVectorView");
            CHECK(IUnknown_QueryInterface((IUnknown *)dec, &kIID_IIterable_WwwEntry, &itbl) == S_OK && itbl != NULL, "Www QI IIterable");
            if (vv) {
                check_vv_errors("WwwFormUrlDecoderView", vv, 0, sizeof(void *));
                void *ebuf[4];
                memset(ebuf, 0xCC, sizeof(ebuf));
                uint32_t actual = 99u;
                CHECK(((fn_vv_many_t)(*(void ***)vv)[9])(vv, 0, 4, ebuf, &actual) == S_OK && actual == 2u &&
                      ebuf[0] != NULL && ebuf[1] != NULL && ebuf[2] == NULL && ebuf[3] == NULL,
                      "WwwFormUrlDecoderView valid fetch");
                for (uint32_t i = 0; i < actual; i++) if (ebuf[i]) IUnknown_Release((IUnknown *)ebuf[i]);
                IUnknown_Release((IUnknown *)vv);
            }
            if (itbl) {
                void *it = NULL;
                CHECK(((fn_first_t)(*(void ***)itbl)[6])(itbl, &it) == S_OK && it != NULL, "Www First");
                if (it) {
                    check_iter_errors("WwwEntryIterator", it, sizeof(void *), 1);
                    void *ebuf[4];
                    memset(ebuf, 0xCC, sizeof(ebuf));
                    uint32_t actual = 99u;
                    CHECK(((fn_it_many_t)(*(void ***)it)[9])(it, 4, ebuf, &actual) == S_OK && actual == 2u &&
                          ebuf[0] != NULL && ebuf[1] != NULL && ebuf[2] == NULL && ebuf[3] == NULL,
                          "WwwEntryIterator valid fetch");
                    for (uint32_t i = 0; i < actual; i++) if (ebuf[i]) IUnknown_Release((IUnknown *)ebuf[i]);
                    IUnknown_Release((IUnknown *)it);
                }
                IUnknown_Release((IUnknown *)itbl);
            }
            IUnknown_Release((IUnknown *)dec);
        }
        IUnknown_Release((IUnknown *)wf);
    }

    /* ObservableStringMapImpl::MapIterator (StringMap) */
    cls = mk_hstr(L"Windows.Foundation.Collections.StringMap");
    void *sm = NULL;
    CHECK(g_pRoAct(cls, &sm) == S_OK && sm != NULL, "Activate StringMap");
    g_pWDS(cls);
    if (sm) {
        void *mp = NULL, *itbl = NULL;
        CHECK(IUnknown_QueryInterface((IUnknown *)sm, &kIID_IMap_HSTRING_HSTRING, &mp) == S_OK && mp != NULL, "StringMap QI IMap");
        CHECK(IUnknown_QueryInterface((IUnknown *)sm, &kIID_IIterable_KVP_SS, &itbl) == S_OK && itbl != NULL, "StringMap QI IIterable");
        if (mp && itbl) {
            typedef HRESULT (WINAPI *fn_ins_t)(void *, HSTRING_, HSTRING_, uint8_t *);
            HSTRING_ k1 = mk_hstr(L"k1"), v1 = mk_hstr(L"v1"), k2 = mk_hstr(L"k2"), v2 = mk_hstr(L"v2");
            uint8_t repl = 0;
            /* IMap slot 10 = Insert */
            CHECK(((fn_ins_t)(*(void ***)mp)[10])(mp, k1, v1, &repl) == S_OK, "StringMap Insert k1");
            CHECK(((fn_ins_t)(*(void ***)mp)[10])(mp, k2, v2, &repl) == S_OK, "StringMap Insert k2");
            g_pWDS(k1); g_pWDS(v1); g_pWDS(k2); g_pWDS(v2);

            void *it = NULL;
            CHECK(((fn_first_t)(*(void ***)itbl)[6])(itbl, &it) == S_OK && it != NULL, "StringMap First");
            if (it) {
                check_iter_errors("StringMapIterator", it, sizeof(void *), 1);
                void *kbuf[4];
                memset(kbuf, 0xCC, sizeof(kbuf));
                uint32_t actual = 99u;
                CHECK(((fn_it_many_t)(*(void ***)it)[9])(it, 4, kbuf, &actual) == S_OK && actual == 2u &&
                      kbuf[0] != NULL && kbuf[1] != NULL && kbuf[2] == NULL && kbuf[3] == NULL,
                      "StringMapIterator valid fetch");
                for (uint32_t i = 0; i < actual; i++) if (kbuf[i]) IUnknown_Release((IUnknown *)kbuf[i]);
                IUnknown_Release((IUnknown *)it);
            }
        }
        if (mp) IUnknown_Release((IUnknown *)mp);
        if (itbl) IUnknown_Release((IUnknown *)itbl);
        IUnknown_Release((IUnknown *)sm);
    }

    XMM_CHECK("test_collection_siblings");
}

/* 6b. Live mid-call fault rollback on ConstraintVectorImpl::GetMany via guest AddRef() hook */
typedef struct MockConstraint {
    void **vtbl;
    LONG refs;
    int flip_mode;            /* 0=none, 1=flip actual RO, 2=scribble page0 & flip page1 RO, 3=reentrant iter GetMany */
    unsigned char *flip_page;
    unsigned char *scribble_ptr;
    size_t scribble_len;
    void *reent_iter;
    void *reent_out;
    uint32_t reent_actual;
    HRESULT reent_hr;
} MockConstraint;

static HRESULT WINAPI mc_qi(void *s, const GUID *riid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (riid && (memcmp(riid, &kIID_IUnknown, sizeof(GUID)) == 0 ||
                 memcmp(riid, &kIID_IInspectable, sizeof(GUID)) == 0)) {
        InterlockedIncrement(&((MockConstraint *)s)->refs);
        *out = s;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI mc_addref(void *s)
{
    MockConstraint *m = (MockConstraint *)s;
    ULONG r = (ULONG)InterlockedIncrement(&m->refs);
    if (m->flip_mode == 1 && m->flip_page) {
        DWORD oldp = 0;
        VirtualProtect(m->flip_page, 4096, PAGE_READONLY, &oldp);
        m->flip_mode = 0;
    } else if (m->flip_mode == 2 && m->flip_page) {
        if (m->scribble_ptr && m->scribble_len) memset(m->scribble_ptr, 0x5A, m->scribble_len);
        DWORD oldp = 0;
        VirtualProtect(m->flip_page, 4096, PAGE_READONLY, &oldp);
        m->flip_mode = 0;
    } else if (m->flip_mode == 3 && m->reent_iter) {
        m->flip_mode = 0;
        m->reent_out = NULL;
        m->reent_actual = 0xDEADBEEFu;
        m->reent_hr = ((fn_it_many_t)(*(void ***)m->reent_iter)[9])(m->reent_iter, 1, &m->reent_out, &m->reent_actual);
    }
    return r;
}
static ULONG WINAPI mc_release(void *s) { return (ULONG)InterlockedDecrement(&((MockConstraint *)s)->refs); }
static HRESULT WINAPI mc_getiids(void *s, ULONG *c, GUID **g) { (void)s; if (c) *c = 0; if (g) *g = NULL; return S_OK; }
static HRESULT WINAPI mc_getname(void *s, HSTRING_ *n) { (void)s; if (n) *n = NULL; return S_OK; }
static HRESULT WINAPI mc_gettrust(void *s, int *t) { (void)s; if (t) *t = 0; return S_OK; }
static void *g_mc_vtbl[6] = {
    (void *)mc_qi, (void *)mc_addref, (void *)mc_release,
    (void *)mc_getiids, (void *)mc_getname, (void *)mc_gettrust
};

static void test_constraint_vector_midcall_rollback(void)
{
    XMM_BEGIN();
    HSTRING_ cls = mk_hstr(L"Windows.Media.SpeechRecognition.SpeechRecognizer");
    void *raw = NULL;
    CHECK(g_pRoAct(cls, &raw) == S_OK && raw != NULL, "Activate SpeechRecognizer");
    g_pWDS(cls);
    if (!raw) return;

    void *sr = NULL;
    CHECK(IUnknown_QueryInterface((IUnknown *)raw, &kIID_ISpeechRecognizer, &sr) == S_OK && sr != NULL, "QI ISpeechRecognizer");
    IUnknown_Release((IUnknown *)raw);
    if (!sr) return;

    void *vec = NULL;
    /* ISpeechRecognizer slot 7 = get_Constraints */
    CHECK(((fn_get_ptr_t)(*(void ***)sr)[7])(sr, &vec) == S_OK && vec != NULL, "get_Constraints");
    if (vec) {
        MockConstraint m0 = { g_mc_vtbl, 1, 0, NULL, NULL, 0, NULL, NULL, 0, S_OK };
        MockConstraint m1 = { g_mc_vtbl, 1, 0, NULL, NULL, 0, NULL, NULL, 0, S_OK };
        typedef HRESULT (WINAPI *fn_append_t)(void *, void *);
        /* IVector slot 13 = Append, slot 16 = GetMany */
        CHECK(((fn_append_t)(*(void ***)vec)[13])(vec, &m0) == S_OK && m0.refs == 2, "Constraint Append m0");
        CHECK(((fn_append_t)(*(void ***)vec)[13])(vec, &m1) == S_OK && m1.refs == 2, "Constraint Append m1");

        unsigned char *two_pages = (unsigned char *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        unsigned char *act_page  = (unsigned char *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(two_pages != NULL && act_page != NULL, "VirtualAlloc midcall pages");
        if (two_pages && act_page) {
            fn_vv_many_t vec_get_many = (fn_vv_many_t)(*(void ***)vec)[16];
            DWORD oldp = 0;

            /* A: Mid-call AddRef flips actual page to RO -> commit fails on *actual FIRST,
             *    items stays zeroed, both refcounts roll back cleanly to 2 */
            uint32_t *act = (uint32_t *)act_page;
            *act = 0xDEADBEEFu;
            void *buf[4];
            memset(buf, 0xCC, sizeof(buf));
            m0.flip_mode = 1;
            m0.flip_page = act_page;
            CHECK(vec_get_many(vec, 0, 2, buf, act) == E_POINTER, "midcall RO actual -> E_POINTER");
            CHECK(*act == 0u && buf[0] == NULL && buf[1] == NULL, "midcall RO actual leaves items zeroed");
            CHECK(m0.refs == 2 && m1.refs == 2, "midcall RO actual refcount rollback (m0=%ld m1=%ld)", m0.refs, m1.refs);
            VirtualProtect(act_page, 4096, PAGE_READWRITE, &oldp);

            /* B: Mid-call AddRef scribbles page 0 of items & flips page 1 of items to RO ->
             *    commit pokes *actual=2 then fails tt_poke_copy, resets *actual=0,
             *    wipes leading RW slot via 3-arg tt_poke_zero, and rolls back both refcounts to 2 */
            memset(two_pages, 0x11, 8192);
            void **split_buf = (void **)(two_pages + 4096 - sizeof(void *));
            *act = 0xDEADBEEFu;
            m0.flip_mode = 2;
            m0.flip_page = two_pages + 4096;
            m0.scribble_ptr = (unsigned char *)split_buf;
            m0.scribble_len = sizeof(void *);
            CHECK(vec_get_many(vec, 0, 2, split_buf, act) == E_POINTER, "midcall split-page items -> E_POINTER");
            CHECK(*act == 0u, "midcall split-page reset *actual=0 (got %u)", *act);
            CHECK(split_buf[0] == NULL, "midcall split-page wiped leading RW slot (got %p)", split_buf[0]);
            CHECK(m0.refs == 2 && m1.refs == 2, "midcall split-page refcount rollback (m0=%ld m1=%ld)", m0.refs, m1.refs);
            VirtualProtect(two_pages + 4096, 4096, PAGE_READWRITE, &oldp);

            /* C: Valid fetch after rollbacks */
            memset(buf, 0xBB, sizeof(buf));
            *act = 99u;
            CHECK(vec_get_many(vec, 0, 3, buf, act) == S_OK && *act == 2u &&
                  buf[0] == &m0 && buf[1] == &m1 && buf[2] == NULL, "ConstraintVector valid fetch");
            CHECK(m0.refs == 3 && m1.refs == 3, "ConstraintVector valid refcounts (m0=%ld m1=%ld)", m0.refs, m1.refs);
            IUnknown_Release((IUnknown *)buf[0]);
            IUnknown_Release((IUnknown *)buf[1]);
            CHECK(m0.refs == 2 && m1.refs == 2, "ConstraintVector released refcounts");

            VirtualFree(two_pages, 0, MEM_RELEASE);
            VirtualFree(act_page, 0, MEM_RELEASE);
        }

        /* D: Re-entrant GetMany inside guest AddRef() on InspectableSnapshotIterator
         *    must claim disjoint items (outer gets m0, inner gets m1, cursor at end — no duplicates or rewind!)
         *    and mid-call fault must CAS-rollback cursor cleanly! */
        static const GUID kIID_IIterable_SpeechConstraint = { 0x88E6436C, 0x3253, 0x520B, { 0x9E,0xD8,0xA6,0x3B,0x17,0x8C,0x44,0xA2 } };
        void *itbl = NULL;
        CHECK(IUnknown_QueryInterface((IUnknown *)vec, &kIID_IIterable_SpeechConstraint, &itbl) == S_OK && itbl != NULL,
              "ConstraintVector QI IIterable");
        if (itbl) {
            void *it = NULL;
            CHECK(((fn_first_t)(*(void ***)itbl)[6])(itbl, &it) == S_OK && it != NULL, "ConstraintIterable First (reent)");
            if (it) {
                void *outer_out = NULL;
                uint32_t outer_act = 0xDEADBEEFu;
                m0.flip_mode = 3;
                m0.reent_iter = it;
                CHECK(((fn_it_many_t)(*(void ***)it)[9])(it, 1, &outer_out, &outer_act) == S_OK, "reent outer GetMany");
                CHECK(outer_act == 1u && outer_out == &m0, "reent outer got m0 (act=%u out=%p)", outer_act, outer_out);
                CHECK(m0.reent_hr == S_OK && m0.reent_actual == 1u && m0.reent_out == &m1,
                      "reent inner got disjoint m1 (hr=0x%lx act=%u out=%p)", (unsigned long)m0.reent_hr, m0.reent_actual, m0.reent_out);
                uint8_t has = 0xFF;
                CHECK(((fn_it_has_t)(*(void ***)it)[7])(it, &has) == S_OK && has == 0, "reent cursor at end (has=%u)", has);
                if (outer_out) IUnknown_Release((IUnknown *)outer_out);
                if (m0.reent_out) IUnknown_Release((IUnknown *)m0.reent_out);
                IUnknown_Release((IUnknown *)it);
            }
            /* Fresh iterator: mid-call RO actual rollback restores cursor to 0 */
            it = NULL;
            CHECK(((fn_first_t)(*(void ***)itbl)[6])(itbl, &it) == S_OK && it != NULL, "ConstraintIterable First (rollback)");
            if (it) {
                unsigned char *ap = (unsigned char *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
                CHECK(ap != NULL, "VirtualAlloc iter rollback page");
                if (ap) {
                    DWORD oldp = 0;
                    uint32_t *act = (uint32_t *)ap;
                    void *ibuf[2] = { NULL, NULL };
                    m0.flip_mode = 1;
                    m0.flip_page = ap;
                    CHECK(((fn_it_many_t)(*(void ***)it)[9])(it, 1, ibuf, act) == E_POINTER, "iter midcall RO actual -> E_POINTER");
                    uint8_t has = 0;
                    CHECK(((fn_it_has_t)(*(void ***)it)[7])(it, &has) == S_OK && has == 1, "iter cursor restored after rollback");
                    VirtualProtect(ap, 4096, PAGE_READWRITE, &oldp);
                    *act = 99u;
                    CHECK(((fn_it_many_t)(*(void ***)it)[9])(it, 2, ibuf, act) == S_OK && *act == 2u &&
                          ibuf[0] == &m0 && ibuf[1] == &m1, "iter fetches m0,m1 after rollback");
                    IUnknown_Release((IUnknown *)ibuf[0]);
                    IUnknown_Release((IUnknown *)ibuf[1]);
                    VirtualFree(ap, 0, MEM_RELEASE);
                }
                IUnknown_Release((IUnknown *)it);
            }
            IUnknown_Release((IUnknown *)itbl);
        }

        /* Clear vector so stack-allocated MockConstraints are released before returning */
        typedef HRESULT (WINAPI *fn_clear_t)(void *);
        CHECK(((fn_clear_t)(*(void ***)vec)[15])(vec) == S_OK, "ConstraintVector Clear");
        CHECK(m0.refs == 1 && m1.refs == 1, "ConstraintVector Clear dropped refs (m0=%ld m1=%ld)", m0.refs, m1.refs);
        IUnknown_Release((IUnknown *)vec);
    }
    IUnknown_Release((IUnknown *)sr);
    XMM_CHECK("test_constraint_vector_midcall_rollback");
}

typedef struct RaceArg {
    void *it;
    volatile LONG *ready;
    volatile LONG *go;
    volatile LONG *total;
    void *got[32];
    int n_got;
} RaceArg;

static DWORD WINAPI race_iter_proc(void *p)
{
    RaceArg *a = (RaceArg *)p;
    InterlockedIncrement(a->ready);
    while (!InterlockedCompareExchange(a->go, 1, 1)) SwitchToThread();
    for (;;) {
        void *item = NULL;
        uint32_t act = 0;
        HRESULT hr = ((fn_it_many_t)(*(void ***)a->it)[9])(a->it, 1, &item, &act);
        if (hr != S_OK || act == 0) break;
        if (a->n_got < 32) a->got[a->n_got++] = item;
        else if (item) IUnknown_Release((IUnknown *)item);
        InterlockedIncrement(a->total);
    }
    return 0;
}

static void test_concurrent_agile_iter(void)
{
    XMM_BEGIN();
    HSTRING_ cls = mk_hstr(L"Windows.Foundation.WwwFormUrlDecoder");
    void *wf = NULL;
    CHECK(g_pRoGAF(cls, &kIID_IWwwFormUrlDecoderFactory, &wf) == S_OK && wf != NULL, "WwwFactory (race)");
    g_pWDS(cls);
    if (!wf) return;

    HSTRING_ q = mk_hstr(L"k0=0&k1=1&k2=2&k3=3&k4=4&k5=5&k6=6&k7=7&k8=8&k9=9&k10=10&k11=11&k12=12&k13=13&k14=14&k15=15");
    typedef HRESULT (WINAPI *fn_create_www_t)(void *, HSTRING_, void **);
    void *dec = NULL;
    CHECK(((fn_create_www_t)(*(void ***)wf)[6])(wf, q, &dec) == S_OK && dec != NULL, "CreateWwwFormUrlDecoder (race)");
    g_pWDS(q);
    IUnknown_Release((IUnknown *)wf);
    if (!dec) return;

    void *itbl = NULL;
    CHECK(IUnknown_QueryInterface((IUnknown *)dec, &kIID_IIterable_WwwEntry, &itbl) == S_OK && itbl != NULL, "Www QI IIterable (race)");
    IUnknown_Release((IUnknown *)dec);
    if (!itbl) return;

    void *it = NULL;
    CHECK(((fn_first_t)(*(void ***)itbl)[6])(itbl, &it) == S_OK && it != NULL, "Www First (race)");
    IUnknown_Release((IUnknown *)itbl);
    if (!it) return;

    volatile LONG ready = 0, go = 0, total = 0;
    RaceArg args[4];
    HANDLE ths[4];
    for (int i = 0; i < 4; i++) {
        memset(&args[i], 0, sizeof(args[i]));
        args[i].it = it;
        args[i].ready = &ready;
        args[i].go = &go;
        args[i].total = &total;
        ths[i] = CreateThread(NULL, 0, race_iter_proc, &args[i], 0, NULL);
        CHECK(ths[i] != NULL, "CreateThread race %d", i);
    }
    while (InterlockedCompareExchange(&ready, 4, 4) < 4) Sleep(1);
    InterlockedExchange(&go, 1);
    WaitForMultipleObjects(4, ths, TRUE, 10000);
    for (int i = 0; i < 4; i++) CloseHandle(ths[i]);

    CHECK(total == 16, "concurrent WwwEntryIterator total=%ld (expect 16)", total);
    void *seen[16];
    int n_seen = 0;
    int dups = 0;
    for (int i = 0; i < 4; i++) {
        for (int j = 0; j < args[i].n_got; j++) {
            void *p = args[i].got[j];
            for (int k = 0; k < n_seen; k++) if (seen[k] == p) dups++;
            if (n_seen < 16) seen[n_seen++] = p;
            if (p) IUnknown_Release((IUnknown *)p);
        }
    }
    CHECK(n_seen == 16 && dups == 0, "concurrent WwwEntryIterator unique=%d dups=%d", n_seen, dups);
    IUnknown_Release((IUnknown *)it);
    XMM_CHECK("test_concurrent_agile_iter");
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);

    g_ro_page     = (unsigned char *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    g_na_page     = (unsigned char *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    g_split_pages = (unsigned char *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(g_ro_page && g_na_page && g_split_pages, "VirtualAlloc test pages");
    if (!g_ro_page || !g_na_page || !g_split_pages) return 1;

    DWORD oldp = 0;
    memset(g_ro_page, 0xA5, 4096);
    memset(g_split_pages, 0x55, 4096);
    memset(g_split_pages + 4096, 0xA5, 4096);
    CHECK(VirtualProtect(g_ro_page, 4096, PAGE_READONLY, &oldp), "VirtualProtect RO");
    CHECK(VirtualProtect(g_split_pages + 4096, 4096, PAGE_READONLY, &oldp), "VirtualProtect split page 1 RO");

    HMODULE cb = LoadLibraryA("combase.dll");
    CHECK(cb != NULL, "LoadLibrary combase.dll");
    if (cb) {
        g_pWCS   = (fn_wcs_t)(void *)GetProcAddress(cb, "WindowsCreateString");
        g_pWDS   = (fn_wds_t)(void *)GetProcAddress(cb, "WindowsDeleteString");
        g_pRoGAF = (fn_ro_gaf_t)(void *)GetProcAddress(cb, "RoGetActivationFactory");
        g_pRoAct = (fn_ro_act_t)(void *)GetProcAddress(cb, "RoActivateInstance");
        CHECK(g_pWCS && g_pWDS && g_pRoGAF && g_pRoAct, "combase exports");
        if (g_pWCS && g_pWDS && g_pRoGAF && g_pRoAct) {
            test_empty_collections();
            test_single_rect_wgc();
            test_package_views();
            test_voice_view();
            test_xml_nodelist();
            test_collection_siblings();
            test_constraint_vector_midcall_rollback();
            test_concurrent_agile_iter();
        }
    }

    VirtualFree(g_ro_page, 0, MEM_RELEASE);
    VirtualFree(g_na_page, 0, MEM_RELEASE);
    VirtualFree(g_split_pages, 0, MEM_RELEASE);
    CoUninitialize();

    if (g_fail) {
        fprintf(stderr, "TEST_H89_P2_WINRT2_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H89_P2_WINRT2_1440 OK\n");
    return 0;
}
