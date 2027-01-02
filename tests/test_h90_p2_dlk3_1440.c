/* Regression test for Bug Hunt 90 P2 SEH-unwind leaks (H90-DLK-09 & H90-DLK-10):
 *   1. H90-DLK-09a (src/winrt_classes_ext.cpp): JsonObjectImpl::SetNamedValue
 *      boxes both k and k_copy across v->AddRef() and old->Release() so >SSO
 *      keys do not leak on guest SEH unwind, plus sibling PropertySet::Insert.
 *   2. H90-DLK-09b (src/winrt_classes_ext.cpp): MediaPlayerImpl::SetUriSource
 *      boxes abs across u->get_AbsoluteUri and u->Release() so >SSO URIs do
 *      not leak on guest SEH unwind.
 *   3. H90-DLK-09c (src/winrt_classes_ext.cpp): UriRuntimeClassImpl::Equals
 *      scopes os/oa/od tightly around AppCalls so >SSO scheme/URI strings do
 *      not leak when get_AbsoluteUri or get_DisplayUri raises SEH.
 *   4. H90-DLK-10  (src/fusion.cpp): ApplicationContextImpl::RegisterKnownAssembly
 *      boxes url across pName->AddRef() and guards out_asm/ref across old_ref
 *      Release() so >SSO URLs and COM objects do not leak on SEH unwind.
 *   5. Happy paths, refcount parity, and x64 XMM6-15 preservation.
 */
#define COBJMACROS
#define CINTERFACE
#define INITGUID
#include <windows.h>
#include <objbase.h>
#include <setjmp.h>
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
#define XMM_BEGIN() xmm128_t _xmm_sv[10]; load_xmm_canary(_xmm_sv)
#define XMM_END(tag) CHECK(check_xmm_canary(_xmm_sv), "XMM6-15 clobbered in %s", (tag))
#else
#define XMM_BEGIN() do {} while (0)
#define XMM_END(tag) do { (void)(tag); } while (0)
#endif

typedef void *HSTRING;

static HRESULT (WINAPI *pRoInitialize)(int);
static void    (WINAPI *pRoUninitialize)(void);
static HRESULT (WINAPI *pRoActivateInstance)(HSTRING, void **);
static HRESULT (WINAPI *pRoGetActivationFactory)(HSTRING, const GUID *, void **);
static HRESULT (WINAPI *pWindowsCreateString)(const WCHAR *, UINT32, HSTRING *);
static HRESULT (WINAPI *pWindowsDeleteString)(HSTRING);
static const WCHAR *(WINAPI *pWindowsGetStringRawBuffer)(HSTRING, UINT32 *);

#define T_GUID(name, a,b,c, d0,d1,d2,d3,d4,d5,d6,d7) \
    static const GUID name = { a, b, c, { d0,d1,d2,d3,d4,d5,d6,d7 } }

T_GUID(T_IID_IInspectable,              0xaf86e2e0,0xb12d,0x4c6a, 0x9c,0x5a,0xd7,0xaa,0x65,0x10,0x1e,0x90);
T_GUID(T_IID_IJsonValue,                0xa3219ecb,0xf0b3,0x4dcd, 0xbe,0xee,0x19,0xd4,0x8c,0xd3,0xed,0x1e);
T_GUID(T_IID_IJsonObject,               0x064e24dd,0x29c2,0x4f83, 0x9a,0xc1,0x9e,0xe1,0x15,0x78,0xbe,0xb3);
T_GUID(T_IID_IMap_HSTRING_IInspectable, 0x1b0d3570,0x0877,0x5ec2, 0x8a,0x2c,0x3b,0x95,0x39,0x50,0x6a,0xca);
T_GUID(T_IID_IMediaPlayer,              0x381a83cb,0x6fff,0x499b, 0x8d,0x64,0x28,0x85,0xdf,0xc1,0x24,0x9e);
T_GUID(T_IID_IUriRuntimeClass,          0x9e365e57,0x48b2,0x4160, 0x95,0x6f,0xc7,0x38,0x51,0x20,0xbb,0xfc);
T_GUID(T_IID_IUriRuntimeClassFactory,   0x44a9796f,0x723e,0x4fdf, 0xa2,0x18,0x03,0x3e,0x75,0xb0,0xc0,0x84);
T_GUID(T_IID_IAssemblyName,             0xcd193bc0,0xb4bc,0x11d2, 0x98,0x33,0x00,0xc0,0x4f,0xc3,0x1d,0x2e);
T_GUID(T_IID_IApplicationContext,       0x7c23ff90,0x33af,0x11d3, 0x95,0xda,0x00,0xa0,0x24,0xa8,0x5b,0x51);
T_GUID(T_IID_IAssembly,                 0xff08d7d4,0x04c2,0x11d3, 0x94,0xaa,0x00,0xc0,0x4f,0xc3,0x08,0xff);

static void **vtbl_of(void *o) { return *(void ***)o; }
static ULONG com_addref(void *o) { return ((ULONG (WINAPI *)(void *))vtbl_of(o)[1])(o); }
static ULONG com_rel(void *o)    { return ((ULONG (WINAPI *)(void *))vtbl_of(o)[2])(o); }
static HRESULT com_qi(void *o, const GUID *iid, void **out)
{
    return ((HRESULT (WINAPI *)(void *, const GUID *, void **))vtbl_of(o)[0])(o, iid, out);
}
static ULONG com_refcount(void *o) { com_addref(o); return com_rel(o); }

static HSTRING make_hs(const WCHAR *s)
{
    HSTRING h = NULL;
    HRESULT hr = pWindowsCreateString(s, (UINT32)wcslen(s), &h);
    CHECK(hr == S_OK && (s[0] == 0 || h != NULL), "WindowsCreateString hr=0x%08lx", (unsigned long)hr);
    return h;
}

/* ==================================================================
 * VEH + setjmp/longjmp SEH harness
 * ================================================================== */
#define H90_EXC_CODE 0xE0000093u
static jmp_buf g_jb;
static volatile LONG g_armed = 0;
static volatile LONG g_throws = 0;
static DWORD g_tid = 0;

static LONG CALLBACK h90_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != H90_EXC_CODE)
        return EXCEPTION_CONTINUE_SEARCH;
    if (GetCurrentThreadId() != g_tid || !InterlockedCompareExchange(&g_armed, 0, 0))
        return EXCEPTION_CONTINUE_SEARCH;
    if (InterlockedIncrement(&g_throws) > 512) {
        InterlockedExchange(&g_armed, 0);
        return EXCEPTION_CONTINUE_SEARCH;
    }
    longjmp(g_jb, 1);
}

/* ==================================================================
 * 1. H90-DLK-09a: JsonObject::SetNamedValue (+ PropertySet::Insert)
 * ================================================================== */
typedef struct FakeJsonVal {
    void **lpVtbl;
    LONG refs;
    int throw_addref;
    int throw_release;
    int addref_calls;
    int release_calls;
} FakeJsonVal;

static HRESULT WINAPI fjv_qi(void *self, const GUID *riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    *ppv = NULL;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &T_IID_IInspectable) || IsEqualGUID(riid, &T_IID_IJsonValue)) {
        InterlockedIncrement(&((FakeJsonVal *)self)->refs);
        *ppv = self;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI fjv_addref(void *self)
{
    FakeJsonVal *f = (FakeJsonVal *)self;
    f->addref_calls++;
    if (f->throw_addref) RaiseException(H90_EXC_CODE, 0, 0, NULL);
    return (ULONG)InterlockedIncrement(&f->refs);
}
static ULONG WINAPI fjv_release(void *self)
{
    FakeJsonVal *f = (FakeJsonVal *)self;
    f->release_calls++;
    LONG r = InterlockedDecrement(&f->refs);
    if (f->throw_release) RaiseException(H90_EXC_CODE, 0, 0, NULL);
    return (ULONG)r;
}
static HRESULT WINAPI fjv_getiids(void *self, ULONG *c, GUID **g) { (void)self; if (c) *c = 0; if (g) *g = NULL; return S_OK; }
static HRESULT WINAPI fjv_getname(void *self, HSTRING *n) { (void)self; if (n) *n = NULL; return S_OK; }
static HRESULT WINAPI fjv_gettrust(void *self, int *l) { (void)self; if (l) *l = 0; return S_OK; }
static HRESULT WINAPI fjv_gettype(void *self, int32_t *t) { (void)self; if (t) *t = 3; return S_OK; }
static HRESULT WINAPI fjv_stringify(void *self, HSTRING *s) { (void)self; if (!s) return E_POINTER; *s = make_hs(L"\"custom\""); return S_OK; }
static HRESULT WINAPI fjv_getstr(void *self, HSTRING *s) { (void)self; if (!s) return E_POINTER; *s = make_hs(L"custom"); return S_OK; }
static HRESULT WINAPI fjv_getnum(void *self, double *v) { (void)self; if (v) *v = 0.0; return E_FAIL; }
static HRESULT WINAPI fjv_getbool(void *self, uint8_t *v) { (void)self; if (v) *v = 0; return E_FAIL; }
static HRESULT WINAPI fjv_getarr(void *self, void **v) { (void)self; if (v) *v = NULL; return E_FAIL; }
static HRESULT WINAPI fjv_getobj(void *self, void **v) { (void)self; if (v) *v = NULL; return E_FAIL; }

static void *g_fjv_vtbl[13] = {
    (void *)fjv_qi, (void *)fjv_addref, (void *)fjv_release,
    (void *)fjv_getiids, (void *)fjv_getname, (void *)fjv_gettrust,
    (void *)fjv_gettype, (void *)fjv_stringify, (void *)fjv_getstr,
    (void *)fjv_getnum, (void *)fjv_getbool, (void *)fjv_getarr, (void *)fjv_getobj
};

static void test_json_object_and_propertyset(void)
{
    HSTRING cls_json = make_hs(L"Windows.Data.Json.JsonObject");
    void *insp = NULL;
    HRESULT hr = pRoActivateInstance(cls_json, &insp);
    pWindowsDeleteString(cls_json);
    CHECK(hr == S_OK && insp != NULL, "activate JsonObject hr=0x%08lx", (unsigned long)hr);
    if (!insp) return;

    void *jobj = NULL;
    hr = com_qi(insp, &T_IID_IJsonObject, &jobj);
    com_rel(insp);
    CHECK(hr == S_OK && jobj != NULL, "QI IJsonObject hr=0x%08lx", (unsigned long)hr);
    if (!jobj) return;

    typedef HRESULT (WINAPI *p_get_nv)(void *, HSTRING, void **);
    typedef HRESULT (WINAPI *p_set_nv)(void *, HSTRING, void *);
    p_get_nv fn_get = (p_get_nv)vtbl_of(jobj)[6];
    p_set_nv fn_set = (p_set_nv)vtbl_of(jobj)[7];

    const WCHAR *long_key1 = L"json_key_exceeding_sso_capacity_threshold_0123456789_abcdefghijkl";
    const WCHAR *long_key2 = L"json_replace_key_exceeding_sso_threshold_9876543210_zyxwvutsrqpon";
    HSTRING hk1 = make_hs(long_key1);
    HSTRING hk2 = make_hs(long_key2);

    /* Happy path */
    FakeJsonVal v1 = { g_fjv_vtbl, 1, 0, 0, 0, 0 };
    XMM_BEGIN();
    hr = fn_set(jobj, hk1, &v1);
    XMM_END("JsonObject::SetNamedValue happy");
    CHECK(hr == S_OK, "SetNamedValue happy hr=0x%08lx", (unsigned long)hr);
    CHECK(v1.refs == 2, "SetNamedValue v1.refs=%ld expected 2", (long)v1.refs);

    void *got = NULL;
    hr = fn_get(jobj, hk1, &got);
    CHECK(hr == S_OK && got == (void *)&v1, "GetNamedValue hr=0x%08lx got=%p", (unsigned long)hr, got);
    if (got) com_rel(got);
    CHECK(v1.refs == 2, "after GetNamedValue+Release v1.refs=%ld", (long)v1.refs);

    /* SEH inside AddRef on >SSO key (loop to verify zero leaks & refcount stability) */
    ULONG rc_before = com_refcount(jobj);
    FakeJsonVal v_throw_ar = { g_fjv_vtbl, 1, 1, 0, 0, 0 };
    int caught = 0;
    for (int i = 0; i < 32; i++) {
        InterlockedExchange(&g_armed, 1);
        if (setjmp(g_jb) == 0) {
            (void)fn_set(jobj, hk2, &v_throw_ar);
            InterlockedExchange(&g_armed, 0);
        } else {
            InterlockedExchange(&g_armed, 0);
            caught++;
        }
    }
    CHECK(caught == 32, "JsonObject SetNamedValue AddRef SEH caught=%d expected 32", caught);
    CHECK(v_throw_ar.addref_calls == 32 && v_throw_ar.refs == 1,
          "v_throw_ar calls=%d refs=%ld", v_throw_ar.addref_calls, (long)v_throw_ar.refs);
    CHECK(com_refcount(jobj) == rc_before, "JsonObject refcount leaked after AddRef SEH: %lu vs %lu",
          (unsigned long)com_refcount(jobj), (unsigned long)rc_before);

    got = (void *)0x1;
    hr = fn_get(jobj, hk2, &got);
    CHECK(FAILED(hr) && got == NULL, "hk2 should not be present after AddRef SEH hr=0x%08lx", (unsigned long)hr);

    /* SEH inside Release when replacing an existing >SSO key */
    FakeJsonVal v_old = { g_fjv_vtbl, 1, 0, 0, 0, 0 };
    FakeJsonVal v_new = { g_fjv_vtbl, 1, 0, 0, 0, 0 };
    hr = fn_set(jobj, hk2, &v_old);
    CHECK(hr == S_OK && v_old.refs == 2, "insert v_old hr=0x%08lx refs=%ld", (unsigned long)hr, (long)v_old.refs);
    v_old.throw_release = 1;
    caught = 0;
    InterlockedExchange(&g_armed, 1);
    if (setjmp(g_jb) == 0) {
        (void)fn_set(jobj, hk2, &v_new);
        InterlockedExchange(&g_armed, 0);
    } else {
        InterlockedExchange(&g_armed, 0);
        caught = 1;
    }
    v_old.throw_release = 0;
    CHECK(caught == 1, "JsonObject SetNamedValue replace Release SEH caught=%d", caught);
    CHECK(v_old.refs == 1 && v_new.refs == 2, "replace Release SEH v_old.refs=%ld v_new.refs=%ld",
          (long)v_old.refs, (long)v_new.refs);
    CHECK(com_refcount(jobj) == rc_before, "JsonObject refcount leaked after Release SEH");

    got = NULL;
    hr = fn_get(jobj, hk2, &got);
    CHECK(hr == S_OK && got == (void *)&v_new, "post-SEH GetNamedValue returns v_new");
    if (got) com_rel(got);

    /* Cleanly release jobj and verify stored values drop to 1 */
    com_rel(jobj);
    CHECK(v1.refs == 1 && v_new.refs == 1, "after jobj Release v1.refs=%ld v_new.refs=%ld",
          (long)v1.refs, (long)v_new.refs);

    /* Sibling: PropertySet::Insert replacing >SSO key with throwing old Release */
    HSTRING cls_ps = make_hs(L"Windows.Foundation.Collections.PropertySet");
    void *ps_insp = NULL;
    hr = pRoActivateInstance(cls_ps, &ps_insp);
    pWindowsDeleteString(cls_ps);
    CHECK(hr == S_OK && ps_insp != NULL, "activate PropertySet hr=0x%08lx", (unsigned long)hr);
    if (ps_insp) {
        void *pmap = NULL;
        hr = com_qi(ps_insp, &T_IID_IMap_HSTRING_IInspectable, &pmap);
        com_rel(ps_insp);
        CHECK(hr == S_OK && pmap != NULL, "QI IMap<HSTRING,IInspectable> hr=0x%08lx", (unsigned long)hr);
        if (pmap) {
            typedef HRESULT (WINAPI *p_lookup)(void *, HSTRING, void **);
            typedef HRESULT (WINAPI *p_insert)(void *, HSTRING, void *, uint8_t *);
            p_lookup fn_lkp = (p_lookup)vtbl_of(pmap)[6];
            p_insert fn_ins = (p_insert)vtbl_of(pmap)[10];
            FakeJsonVal ps_old = { g_fjv_vtbl, 1, 0, 0, 0, 0 };
            FakeJsonVal ps_new = { g_fjv_vtbl, 1, 0, 0, 0, 0 };
            uint8_t rep = 0xFF;
            XMM_BEGIN();
            hr = fn_ins(pmap, hk1, &ps_old, &rep);
            XMM_END("PropertySet::Insert happy");
            CHECK(hr == S_OK && rep == 0 && ps_old.refs == 2, "PS insert1 hr=0x%08lx rep=%u refs=%ld",
                  (unsigned long)hr, (unsigned)rep, (long)ps_old.refs);

            ULONG ps_rc = com_refcount(pmap);
            ps_old.throw_release = 1;
            caught = 0;
            InterlockedExchange(&g_armed, 1);
            if (setjmp(g_jb) == 0) {
                (void)fn_ins(pmap, hk1, &ps_new, &rep);
                InterlockedExchange(&g_armed, 0);
            } else {
                InterlockedExchange(&g_armed, 0);
                caught = 1;
            }
            ps_old.throw_release = 0;
            CHECK(caught == 1, "PropertySet::Insert replace Release SEH caught=%d", caught);
            CHECK(ps_old.refs == 1 && ps_new.refs == 2, "PS SEH old.refs=%ld new.refs=%ld",
                  (long)ps_old.refs, (long)ps_new.refs);
            CHECK(com_refcount(pmap) == ps_rc, "PropertySet refcount leaked after SEH");

            void *lkp = NULL;
            hr = fn_lkp(pmap, hk1, &lkp);
            CHECK(hr == S_OK && lkp == (void *)&ps_new, "PS post-SEH Lookup returns ps_new");
            if (lkp) com_rel(lkp);

            com_rel(pmap);
            CHECK(ps_new.refs == 1, "after PropertySet Release ps_new.refs=%ld", (long)ps_new.refs);
        }
    }

    pWindowsDeleteString(hk1);
    pWindowsDeleteString(hk2);
}

/* ==================================================================
 * 2 & 3. H90-DLK-09b (MediaPlayer::SetUriSource) & H90-DLK-09c (Uri::Equals)
 * ================================================================== */
typedef struct FakeUri {
    void **lpVtbl;
    LONG refs;
    int throw_abs;
    int throw_disp;
    int throw_release;
    int release_calls;
    const WCHAR *scheme_str;
    const WCHAR *abs_str;
    const WCHAR *disp_str;
} FakeUri;

static HRESULT WINAPI furi_qi(void *self, const GUID *riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    *ppv = NULL;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &T_IID_IInspectable) || IsEqualGUID(riid, &T_IID_IUriRuntimeClass)) {
        InterlockedIncrement(&((FakeUri *)self)->refs);
        *ppv = self;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI furi_addref(void *self) { return (ULONG)InterlockedIncrement(&((FakeUri *)self)->refs); }
static ULONG WINAPI furi_release(void *self)
{
    FakeUri *u = (FakeUri *)self;
    u->release_calls++;
    LONG r = InterlockedDecrement(&u->refs);
    if (u->throw_release) RaiseException(H90_EXC_CODE, 0, 0, NULL);
    return (ULONG)r;
}
static HRESULT WINAPI furi_getiids(void *self, ULONG *c, GUID **g) { (void)self; if (c) *c = 0; if (g) *g = NULL; return S_OK; }
static HRESULT WINAPI furi_getname(void *self, HSTRING *n) { (void)self; if (n) *n = NULL; return S_OK; }
static HRESULT WINAPI furi_gettrust(void *self, int *l) { (void)self; if (l) *l = 0; return S_OK; }
static HRESULT WINAPI furi_get_abs(void *self, HSTRING *v)
{
    FakeUri *u = (FakeUri *)self;
    if (u->throw_abs) RaiseException(H90_EXC_CODE, 0, 0, NULL);
    if (!v) return E_POINTER;
    *v = u->abs_str ? make_hs(u->abs_str) : NULL;
    return S_OK;
}
static HRESULT WINAPI furi_get_disp(void *self, HSTRING *v)
{
    FakeUri *u = (FakeUri *)self;
    if (u->throw_disp) RaiseException(H90_EXC_CODE, 0, 0, NULL);
    if (!v) return E_POINTER;
    *v = u->disp_str ? make_hs(u->disp_str) : NULL;
    return S_OK;
}
static HRESULT WINAPI furi_get_scheme(void *self, HSTRING *v)
{
    FakeUri *u = (FakeUri *)self;
    if (!v) return E_POINTER;
    *v = u->scheme_str ? make_hs(u->scheme_str) : NULL;
    return S_OK;
}
static HRESULT WINAPI furi_stub_hs(void *self, HSTRING *v) { (void)self; if (v) *v = NULL; return S_OK; }
static HRESULT WINAPI furi_stub_ptr(void *self, void **v) { (void)self; if (v) *v = NULL; return E_NOTIMPL; }
static HRESULT WINAPI furi_stub_i32(void *self, int32_t *v) { (void)self; if (v) *v = 0; return S_OK; }
static HRESULT WINAPI furi_stub_u8(void *self, uint8_t *v) { (void)self; if (v) *v = 0; return S_OK; }
static HRESULT WINAPI furi_stub_eq(void *self, void *o, uint8_t *v) { (void)self; (void)o; if (v) *v = 0; return S_OK; }
static HRESULT WINAPI furi_stub_comb(void *self, HSTRING r, void **o) { (void)self; (void)r; if (o) *o = NULL; return E_NOTIMPL; }

/* IUriRuntimeClass: 6 IInspectable + 17 methods = 23 slots */
static void *g_furi_vtbl[23] = {
    (void *)furi_qi, (void *)furi_addref, (void *)furi_release,
    (void *)furi_getiids, (void *)furi_getname, (void *)furi_gettrust,
    (void *)furi_get_abs,   /* 6:  get_AbsoluteUri */
    (void *)furi_get_disp,  /* 7:  get_DisplayUri */
    (void *)furi_stub_hs,   /* 8:  get_Domain */
    (void *)furi_stub_hs,   /* 9:  get_Extension */
    (void *)furi_stub_hs,   /* 10: get_Fragment */
    (void *)furi_stub_hs,   /* 11: get_Host */
    (void *)furi_stub_hs,   /* 12: get_Password */
    (void *)furi_stub_hs,   /* 13: get_Path */
    (void *)furi_stub_hs,   /* 14: get_Query */
    (void *)furi_stub_ptr,  /* 15: get_QueryParsed */
    (void *)furi_stub_hs,   /* 16: get_RawUri */
    (void *)furi_get_scheme,/* 17: get_SchemeName */
    (void *)furi_stub_hs,   /* 18: get_UserName */
    (void *)furi_stub_i32,  /* 19: get_Port */
    (void *)furi_stub_u8,   /* 20: get_Suspicious */
    (void *)furi_stub_eq,   /* 21: Equals */
    (void *)furi_stub_comb  /* 22: CombineUri */
};

static void test_mediaplayer_set_uri_source(void)
{
    HSTRING cls_mp = make_hs(L"Windows.Media.Playback.MediaPlayer");
    void *insp = NULL;
    HRESULT hr = pRoActivateInstance(cls_mp, &insp);
    pWindowsDeleteString(cls_mp);
    CHECK(hr == S_OK && insp != NULL, "activate MediaPlayer hr=0x%08lx", (unsigned long)hr);
    if (!insp) return;

    void *mp = NULL;
    hr = com_qi(insp, &T_IID_IMediaPlayer, &mp);
    com_rel(insp);
    CHECK(hr == S_OK && mp != NULL, "QI IMediaPlayer hr=0x%08lx", (unsigned long)hr);
    if (!mp) return;

    /* IMediaPlayer slots: 6..11 get_AutoPlay..get_BufferingProgress, 12 get_CurrentState, ..., 45 Play, 46 Pause, 47 SetUriSource */
    typedef HRESULT (WINAPI *p_get_state)(void *, int32_t *);
    typedef HRESULT (WINAPI *p_set_uri)(void *, void *);
    p_get_state fn_state = (p_get_state)vtbl_of(mp)[12];
    p_set_uri   fn_set   = (p_set_uri)vtbl_of(mp)[47];

    /* Verify initial state is Closed (0) */
    int32_t st = -1;
    hr = fn_state(mp, &st);
    CHECK(hr == S_OK && st == 0, "initial MediaPlayer state=%d hr=0x%08lx", st, (unsigned long)hr);

    /* SEH inside u->Release() after >SSO get_AbsoluteUri */
    const WCHAR *long_uri = L"https://example.com/very/long/media/path/exceeding/sso/buffer/threshold/track_0123456789.mp4";
    ULONG mp_rc = com_refcount(mp);
    FakeUri fu_rel = { g_furi_vtbl, 1, 0, 0, 1, 0, L"https", long_uri, long_uri };
    int caught = 0;
    for (int i = 0; i < 16; i++) {
        InterlockedExchange(&g_armed, 1);
        if (setjmp(g_jb) == 0) {
            (void)fn_set(mp, &fu_rel);
            InterlockedExchange(&g_armed, 0);
        } else {
            InterlockedExchange(&g_armed, 0);
            caught++;
        }
    }
    CHECK(caught == 16, "MediaPlayer SetUriSource Release SEH caught=%d expected 16", caught);
    CHECK(fu_rel.release_calls == 16 && fu_rel.refs == 1,
          "fu_rel release_calls=%d refs=%ld (no double-release)", fu_rel.release_calls, (long)fu_rel.refs);
    CHECK(com_refcount(mp) == mp_rc, "MediaPlayer refcount leaked after Release SEH");
    st = -1;
    hr = fn_state(mp, &st);
    CHECK(hr == S_OK && st == 0, "MediaPlayer state stayed 0 after Release SEH, got %d", st);

    /* SEH inside u->get_AbsoluteUri() -> u_undo must still release u */
    FakeUri fu_abs = { g_furi_vtbl, 1, 1, 0, 0, 0, L"https", long_uri, long_uri };
    caught = 0;
    for (int i = 0; i < 8; i++) {
        InterlockedExchange(&g_armed, 1);
        if (setjmp(g_jb) == 0) {
            (void)fn_set(mp, &fu_abs);
            InterlockedExchange(&g_armed, 0);
        } else {
            InterlockedExchange(&g_armed, 0);
            caught++;
        }
    }
    CHECK(caught == 8, "MediaPlayer SetUriSource get_AbsoluteUri SEH caught=%d", caught);
    CHECK(fu_abs.release_calls == 8 && fu_abs.refs == 1,
          "fu_abs u_undo release_calls=%d refs=%ld", fu_abs.release_calls, (long)fu_abs.refs);
    CHECK(com_refcount(mp) == mp_rc, "MediaPlayer refcount leaked after get_AbsoluteUri SEH");

    /* Happy path with >SSO URI + NULL reset */
    FakeUri fu_ok = { g_furi_vtbl, 1, 0, 0, 0, 0, L"https", long_uri, long_uri };
    XMM_BEGIN();
    hr = fn_set(mp, &fu_ok);
    XMM_END("MediaPlayer::SetUriSource happy");
    CHECK(hr == S_OK && fu_ok.refs == 1 && fu_ok.release_calls == 1,
          "SetUriSource happy hr=0x%08lx refs=%ld rel=%d", (unsigned long)hr, (long)fu_ok.refs, fu_ok.release_calls);
    st = -1;
    hr = fn_state(mp, &st);
    CHECK(hr == S_OK && (st == 3 || st == 4), "MediaPlayer state=%d after happy SetUriSource", st);

    hr = fn_set(mp, NULL);
    CHECK(hr == S_OK, "SetUriSource(NULL) hr=0x%08lx", (unsigned long)hr);
    st = -1;
    hr = fn_state(mp, &st);
    CHECK(hr == S_OK && st == 0, "MediaPlayer state=%d after NULL reset", st);

    com_rel(mp);
}

static void test_uri_equals(void)
{
    HSTRING cls_uri = make_hs(L"Windows.Foundation.Uri");
    void *fac = NULL;
    HRESULT hr = pRoGetActivationFactory(cls_uri, &T_IID_IUriRuntimeClassFactory, &fac);
    pWindowsDeleteString(cls_uri);
    CHECK(hr == S_OK && fac != NULL, "get Uri factory hr=0x%08lx", (unsigned long)hr);
    if (!fac) return;

    typedef HRESULT (WINAPI *p_create_uri)(void *, HSTRING, void **);
    p_create_uri fn_create = (p_create_uri)vtbl_of(fac)[6];

    /* 1. URI with >SSO scheme so os is heap-allocated across get_AbsoluteUri */
    const WCHAR *long_scheme = L"customlongschemeexceedingssothreshold0123456789";
    const WCHAR *long_full   = L"customlongschemeexceedingssothreshold0123456789://example.com/very/long/path/exceeding/sso";
    HSTRING h_full = make_hs(long_full);
    void *uri1 = NULL, *uri2 = NULL;
    hr = fn_create(fac, h_full, &uri1);
    CHECK(hr == S_OK && uri1 != NULL, "CreateUri long scheme hr=0x%08lx", (unsigned long)hr);
    hr = fn_create(fac, h_full, &uri2);
    CHECK(hr == S_OK && uri2 != NULL, "CreateUri2 long scheme hr=0x%08lx", (unsigned long)hr);
    pWindowsDeleteString(h_full);

    if (uri1 && uri2) {
        typedef HRESULT (WINAPI *p_equals)(void *, void *, uint8_t *);
        p_equals fn_eq = (p_equals)vtbl_of(uri1)[21];

        uint8_t eq = 0xFF;
        XMM_BEGIN();
        hr = fn_eq(uri1, uri2, &eq);
        XMM_END("Uri::Equals happy same");
        CHECK(hr == S_OK && eq == 1, "Uri::Equals same hr=0x%08lx eq=%u", (unsigned long)hr, (unsigned)eq);

        eq = 0xFF;
        hr = fn_eq(uri1, NULL, &eq);
        CHECK(hr == S_OK && eq == 0, "Uri::Equals NULL hr=0x%08lx eq=%u", (unsigned long)hr, (unsigned)eq);

        /* SEH inside other->get_AbsoluteUri with matching >SSO scheme */
        ULONG u_rc = com_refcount(uri1);
        FakeUri other_abs = { g_furi_vtbl, 1, 1, 0, 0, 0, long_scheme, long_full, long_full };
        int caught = 0;
        for (int i = 0; i < 16; i++) {
            eq = 0xAA;
            InterlockedExchange(&g_armed, 1);
            if (setjmp(g_jb) == 0) {
                (void)fn_eq(uri1, &other_abs, &eq);
                InterlockedExchange(&g_armed, 0);
            } else {
                InterlockedExchange(&g_armed, 0);
                caught++;
            }
        }
        CHECK(caught == 16, "Uri::Equals get_AbsoluteUri SEH caught=%d expected 16", caught);
        CHECK(com_refcount(uri1) == u_rc, "Uri refcount leaked after get_AbsoluteUri SEH");

        /* Post-SEH happy call still works */
        eq = 0;
        hr = fn_eq(uri1, uri2, &eq);
        CHECK(hr == S_OK && eq == 1, "Uri::Equals post-SEH same hr=0x%08lx eq=%u", (unsigned long)hr, (unsigned)eq);
    }
    if (uri1) com_rel(uri1);
    if (uri2) com_rel(uri2);

    /* 2. URI with empty abs_ (http without authority) -> exercises get_DisplayUri SEH */
    HSTRING h_noauth = make_hs(L"http:relative/path/exceeding/sso/threshold/0123456789/display");
    void *uri_na = NULL;
    hr = fn_create(fac, h_noauth, &uri_na);
    pWindowsDeleteString(h_noauth);
    CHECK(hr == S_OK && uri_na != NULL, "CreateUri no-auth http hr=0x%08lx", (unsigned long)hr);
    if (uri_na) {
        typedef HRESULT (WINAPI *p_equals)(void *, void *, uint8_t *);
        p_equals fn_eq = (p_equals)vtbl_of(uri_na)[21];
        ULONG u_rc = com_refcount(uri_na);
        FakeUri other_disp = { g_furi_vtbl, 1, 0, 1, 0, 0, L"http", L"", L"http:relative/path/exceeding/sso/threshold/0123456789/display" };
        int caught = 0;
        for (int i = 0; i < 8; i++) {
            uint8_t eq = 0xAA;
            InterlockedExchange(&g_armed, 1);
            if (setjmp(g_jb) == 0) {
                (void)fn_eq(uri_na, &other_disp, &eq);
                InterlockedExchange(&g_armed, 0);
            } else {
                InterlockedExchange(&g_armed, 0);
                caught++;
            }
        }
        CHECK(caught == 8, "Uri::Equals get_DisplayUri SEH caught=%d expected 8", caught);
        CHECK(com_refcount(uri_na) == u_rc, "Uri refcount leaked after get_DisplayUri SEH");

        /* Happy display-uri match */
        other_disp.throw_disp = 0;
        uint8_t eq = 0;
        hr = fn_eq(uri_na, &other_disp, &eq);
        CHECK(hr == S_OK && eq == 1, "Uri::Equals display match hr=0x%08lx eq=%u", (unsigned long)hr, (unsigned)eq);
        com_rel(uri_na);
    }

    com_rel(fac);
}

/* ==================================================================
 * 4. H90-DLK-10: fusion!ApplicationContextImpl::RegisterKnownAssembly
 * ================================================================== */
typedef struct FakeAsmName {
    void **lpVtbl;
    LONG refs;
    int throw_addref;
    int throw_release;
    int addref_calls;
    int release_calls;
} FakeAsmName;

static HRESULT WINAPI fan_qi(void *self, const GUID *riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    *ppv = NULL;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &T_IID_IAssemblyName)) {
        InterlockedIncrement(&((FakeAsmName *)self)->refs);
        *ppv = self;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI fan_addref(void *self)
{
    FakeAsmName *f = (FakeAsmName *)self;
    f->addref_calls++;
    if (f->throw_addref) RaiseException(H90_EXC_CODE, 0, 0, NULL);
    return (ULONG)InterlockedIncrement(&f->refs);
}
static ULONG WINAPI fan_release(void *self)
{
    FakeAsmName *f = (FakeAsmName *)self;
    f->release_calls++;
    LONG r = InterlockedDecrement(&f->refs);
    if (f->throw_release) RaiseException(H90_EXC_CODE, 0, 0, NULL);
    return (ULONG)r;
}
static HRESULT WINAPI fan_stub(void *self) { (void)self; return E_NOTIMPL; }

/* IAssemblyName: 3 IUnknown + 9 methods = 12 slots */
static void *g_fan_vtbl[12] = {
    (void *)fan_qi, (void *)fan_addref, (void *)fan_release,
    (void *)fan_stub, (void *)fan_stub, (void *)fan_stub,
    (void *)fan_stub, (void *)fan_stub, (void *)fan_stub,
    (void *)fan_stub, (void *)fan_stub, (void *)fan_stub
};

static void test_fusion_register_known_assembly(void)
{
    HMODULE hfus = LoadLibraryA("fusion.dll");
    CHECK(hfus != NULL, "LoadLibrary fusion.dll err=%lu", (unsigned long)GetLastError());
    if (!hfus) return;

    typedef HRESULT (WINAPI *p_create_ctx)(void *, void **);
    p_create_ctx fn_create_ctx = (p_create_ctx)(void *)GetProcAddress(hfus, "CreateApplicationContext");
    CHECK(fn_create_ctx != NULL, "GetProcAddress CreateApplicationContext");
    if (!fn_create_ctx) { FreeLibrary(hfus); return; }

    void *ctx = NULL;
    HRESULT hr = fn_create_ctx(NULL, &ctx);
    CHECK(hr == S_OK && ctx != NULL, "CreateApplicationContext hr=0x%08lx", (unsigned long)hr);
    if (!ctx) { FreeLibrary(hfus); return; }

    /* IApplicationContext slot 9: RegisterKnownAssembly(pName, pwzAsmURL, ppAsmOut) */
    typedef HRESULT (WINAPI *p_reg_known)(void *, void *, const WCHAR *, void **);
    p_reg_known fn_reg = (p_reg_known)vtbl_of(ctx)[9];

    const WCHAR *long_url = L"file:///C:/very/long/fusion/assembly/path/exceeding/sso/threshold/0123456789/TestAsm.dll";
    const WCHAR *long_url_ci = L"FILE:///C:/VERY/LONG/FUSION/ASSEMBLY/PATH/EXCEEDING/SSO/THRESHOLD/0123456789/TestAsm.dll";

    /* SEH inside pName->AddRef() with >SSO pwzAsmURL */
    ULONG ctx_rc = com_refcount(ctx);
    FakeAsmName bad_ar = { g_fan_vtbl, 1, 1, 0, 0, 0 };
    int caught = 0;
    for (int i = 0; i < 32; i++) {
        void *out_asm = (void *)(uintptr_t)0xdeadbeef;
        InterlockedExchange(&g_armed, 1);
        if (setjmp(g_jb) == 0) {
            (void)fn_reg(ctx, &bad_ar, long_url, &out_asm);
            InterlockedExchange(&g_armed, 0);
        } else {
            InterlockedExchange(&g_armed, 0);
            caught++;
            CHECK(out_asm == NULL, "ppAsmOut should be cleared before AddRef SEH");
        }
    }
    CHECK(caught == 32, "RegisterKnownAssembly AddRef SEH caught=%d expected 32", caught);
    CHECK(bad_ar.addref_calls == 32 && bad_ar.refs == 1,
          "bad_ar calls=%d refs=%ld", bad_ar.addref_calls, (long)bad_ar.refs);
    CHECK(com_refcount(ctx) == ctx_rc, "ApplicationContext refcount leaked after AddRef SEH");

    /* Happy path: register asm1 with >SSO URL and inspect out_asm */
    FakeAsmName asm1 = { g_fan_vtbl, 1, 0, 0, 0, 0 };
    void *out1 = NULL;
    XMM_BEGIN();
    hr = fn_reg(ctx, &asm1, long_url, &out1);
    XMM_END("RegisterKnownAssembly happy");
    CHECK(hr == S_OK && out1 != NULL, "RegisterKnownAssembly happy hr=0x%08lx out1=%p", (unsigned long)hr, out1);
    CHECK(asm1.refs == 2, "asm1.refs=%ld expected 2", (long)asm1.refs);
    if (out1) {
        /* IAssembly slot 8: GetAssemblyPath(WCHAR *buf, DWORD *pcch) */
        typedef HRESULT (WINAPI *p_get_path)(void *, WCHAR *, DWORD *);
        typedef HRESULT (WINAPI *p_get_def)(void *, void **);
        WCHAR pbuf[256] = {0};
        DWORD cch = 256;
        hr = ((p_get_path)vtbl_of(out1)[8])(out1, pbuf, &cch);
        CHECK(hr == S_OK && wcscmp(pbuf, long_url) == 0, "GetAssemblyPath hr=0x%08lx", (unsigned long)hr);
        void *def = NULL;
        hr = ((p_get_def)vtbl_of(out1)[3])(out1, &def);
        CHECK(hr == S_OK && def == (void *)&asm1 && asm1.refs == 3,
              "GetAssemblyNameDef hr=0x%08lx refs=%ld", (unsigned long)hr, (long)asm1.refs);
        if (def) com_rel(def);
        com_rel(out1);
    }
    CHECK(asm1.refs == 2, "after out1 Release asm1.refs=%ld expected 2 (still in ctx)", (long)asm1.refs);

    /* SEH inside old_ref->Release() when replacing >SSO URL with ppAsmOut != NULL */
    FakeAsmName asm2 = { g_fan_vtbl, 1, 0, 0, 0, 0 };
    asm1.throw_release = 1;
    void *out2 = (void *)(uintptr_t)0xdeadbeef;
    caught = 0;
    InterlockedExchange(&g_armed, 1);
    if (setjmp(g_jb) == 0) {
        (void)fn_reg(ctx, &asm2, long_url_ci, &out2);
        InterlockedExchange(&g_armed, 0);
    } else {
        InterlockedExchange(&g_armed, 0);
        caught = 1;
    }
    asm1.throw_release = 0;
    CHECK(caught == 1, "RegisterKnownAssembly replace old_ref Release SEH caught=%d", caught);
    CHECK(out2 == NULL, "out2 remains NULL on old_ref Release SEH");
    CHECK(asm1.refs == 1, "asm1 released on replace SEH refs=%ld", (long)asm1.refs);
    CHECK(asm2.refs == 2, "asm2 retained once by ctx (out_asm & ref cleaned up) refs=%ld", (long)asm2.refs);
    CHECK(com_refcount(ctx) == ctx_rc, "ApplicationContext refcount leaked after replace SEH");

    /* Replace asm2 with asm3 (happy) and verify asm2 drops cleanly back to 1 (no NameBox/out_asm leak!) */
    FakeAsmName asm3 = { g_fan_vtbl, 1, 0, 0, 0, 0 };
    void *out3 = NULL;
    hr = fn_reg(ctx, &asm3, long_url, &out3);
    CHECK(hr == S_OK && out3 != NULL, "post-SEH RegisterKnownAssembly hr=0x%08lx", (unsigned long)hr);
    CHECK(asm2.refs == 1, "asm2 dropped cleanly to 1 (zero NameRef/out_asm leak), got %ld", (long)asm2.refs);
    if (out3) com_rel(out3);

    com_rel(ctx);
    CHECK(asm3.refs == 1, "after ctx Release asm3.refs=%ld expected 1", (long)asm3.refs);
    FreeLibrary(hfus);
}

int main(void)
{
    g_tid = GetCurrentThreadId();
    PVOID veh = AddVectoredExceptionHandler(1, h90_veh);
    CHECK(veh != NULL, "AddVectoredExceptionHandler");

    HMODULE hcb = LoadLibraryA("combase.dll");
    CHECK(hcb != NULL, "LoadLibrary combase.dll");
    if (hcb) {
        pRoInitialize               = (void *)GetProcAddress(hcb, "RoInitialize");
        pRoUninitialize             = (void *)GetProcAddress(hcb, "RoUninitialize");
        pRoActivateInstance         = (void *)GetProcAddress(hcb, "RoActivateInstance");
        pRoGetActivationFactory     = (void *)GetProcAddress(hcb, "RoGetActivationFactory");
        pWindowsCreateString        = (void *)GetProcAddress(hcb, "WindowsCreateString");
        pWindowsDeleteString        = (void *)GetProcAddress(hcb, "WindowsDeleteString");
        pWindowsGetStringRawBuffer  = (void *)GetProcAddress(hcb, "WindowsGetStringRawBuffer");
        CHECK(pRoInitialize && pRoUninitialize && pRoActivateInstance && pRoGetActivationFactory &&
              pWindowsCreateString && pWindowsDeleteString && pWindowsGetStringRawBuffer,
              "resolve combase WinRT exports");
        if (pRoInitialize && pRoActivateInstance && pRoGetActivationFactory &&
            pWindowsCreateString && pWindowsDeleteString) {
            HRESULT hr = pRoInitialize(1 /* RO_INIT_MULTITHREADED */);
            CHECK(SUCCEEDED(hr), "RoInitialize hr=0x%08lx", (unsigned long)hr);
            test_json_object_and_propertyset();
            test_mediaplayer_set_uri_source();
            test_uri_equals();
            if (pRoUninitialize) pRoUninitialize();
        }
        FreeLibrary(hcb);
    }

    test_fusion_register_known_assembly();

    if (veh) RemoveVectoredExceptionHandler(veh);

    if (g_fail) {
        fprintf(stderr, "TEST_H90_P2_DLK3_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H90_P2_DLK3_1440 OK\n");
    return 0;
}
