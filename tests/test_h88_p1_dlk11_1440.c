/*
 * Focused dual-arch regression test for Bug Hunt 88 Wave 6 (H88-DLK-11):
 *   DispatchVariantEnum::Next & Clone in src/p2_web_ifaces.cpp:
 *   - tt::SelfPin<DispatchVariantEnum> across guest AddRef/Release calls (re-entrant Release anti-UAF)
 *   - tt::BoxVec<IDispatch *> + tt::CallRefs staging with com_addref_safe/com_release_safe
 *   - SEH throw in item[k]->AddRef() (k >= 1) and chained SEH throw in Release() during unwind
 *   - Poke-fault rollback on rgVar / pCeltFetched / ppEnum (with and without throwing Release())
 *   - Clean pos_ rollback on both SEH unwind and poke fault
 *   - x86_64 XMM6-15 callee-saved register preservation
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <initguid.h>
#include <ole2.h>
#include <oleauto.h>
#include <msxml6.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0;
static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
    } \
} while (0)

#define H88_EXC_CODE 0xE0880011u

static jmp_buf g_seh_jb;
static volatile LONG g_seh_armed = 0;
static DWORD g_seh_tid = 0;

static LONG CALLBACK h88_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != H88_EXC_CODE)
        return EXCEPTION_CONTINUE_SEARCH;
    if (GetCurrentThreadId() != g_seh_tid || !InterlockedCompareExchange(&g_seh_armed, 0, 0))
        return EXCEPTION_CONTINUE_SEARCH;
    longjmp(g_seh_jb, 1);
}

#define RUN_EXPECT_UNWIND(stmt, tag) do { \
    PVOID _vh = AddVectoredExceptionHandler(1, h88_veh); \
    g_seh_tid = GetCurrentThreadId(); \
    volatile int _caught = 0; \
    if (setjmp(g_seh_jb) == 0) { \
        InterlockedExchange(&g_seh_armed, 1); \
        stmt; \
        InterlockedExchange(&g_seh_armed, 0); \
    } else { \
        InterlockedExchange(&g_seh_armed, 0); \
        _caught = 1; \
    } \
    RemoveVectoredExceptionHandler(_vh); \
    CHECK(_caught == 1, "%s: expected SEH unwind", tag); \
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
    xmm128_t cur[10];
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
        : : "r"(cur), "r"(saved) : "memory");
    return memcmp(cur, k_xmm_canary, sizeof(cur)) == 0;
}
#define XMM_GUARD(stmt, tag) do { \
    xmm128_t _xmm_s[10]; \
    load_xmm_canary(_xmm_s); \
    stmt; \
    CHECK(check_and_restore_xmm(_xmm_s), "XMM6-15 clobbered in %s", tag); \
} while (0)
#else
#define XMM_GUARD(stmt, tag) do { stmt; (void)(tag); } while (0)
#endif

typedef ULONG (WINAPI *pfn_AddRef)(void *);
typedef ULONG (WINAPI *pfn_Release)(void *);

#define NUM_ITEMS 3

typedef struct {
    void *obj;
    void **orig_vtbl;
    void *fake_vtbl[32];
    pfn_AddRef orig_addref;
    pfn_Release orig_release;
    LONG addref_cnt;
    LONG release_cnt;
    int throw_on_addref;
    int throw_on_release;
    IEnumVARIANT *reent_release_enum;
    ULONG reent_release_rc;
    void *protect_ro_addr;
} HookItem;

static HookItem g_hooks[NUM_ITEMS];

static HookItem *find_hook(void *self)
{
    for (int i = 0; i < NUM_ITEMS; i++) {
        if (g_hooks[i].obj == self) return &g_hooks[i];
    }
    return NULL;
}

static ULONG WINAPI hook_addref(void *self)
{
    HookItem *h = find_hook(self);
    if (!h) return 1;
    if (h->reent_release_enum) {
        IEnumVARIANT *ev = h->reent_release_enum;
        h->reent_release_enum = NULL;
        h->reent_release_rc = IEnumVARIANT_Release(ev);
    }
    if (h->throw_on_addref) {
        h->throw_on_addref = 0;
        RaiseException(H88_EXC_CODE, 0, 0, NULL);
    }
    ULONG r = h->orig_addref(self);
    InterlockedIncrement(&h->addref_cnt);
    if (h->protect_ro_addr) {
        void *addr = h->protect_ro_addr;
        DWORD oldp = 0;
        h->protect_ro_addr = NULL;
        VirtualProtect(addr, 4096, PAGE_READONLY, &oldp);
    }
    return r;
}

static ULONG WINAPI hook_release(void *self)
{
    HookItem *h = find_hook(self);
    if (!h) return 0;
    ULONG r = h->orig_release(self);
    InterlockedIncrement(&h->release_cnt);
    if (h->throw_on_release) {
        h->throw_on_release = 0;
        RaiseException(H88_EXC_CODE, 0, 0, NULL);
    }
    return r;
}

static ULONG raw_refcount(int idx)
{
    g_hooks[idx].orig_addref(g_hooks[idx].obj);
    return g_hooks[idx].orig_release(g_hooks[idx].obj);
}

static void reset_hook_state(void)
{
    for (int i = 0; i < NUM_ITEMS; i++) {
        g_hooks[i].addref_cnt = 0;
        g_hooks[i].release_cnt = 0;
        g_hooks[i].throw_on_addref = 0;
        g_hooks[i].throw_on_release = 0;
        g_hooks[i].reent_release_enum = NULL;
        g_hooks[i].reent_release_rc = 0xFFFFFFFFu;
        g_hooks[i].protect_ro_addr = NULL;
    }
}

static IEnumVARIANT *get_enum(ISchemaItemCollection *col)
{
    IUnknown *u = NULL;
    IEnumVARIANT *ev = NULL;
    if (FAILED(ISchemaItemCollection_get__newEnum(col, &u)) || !u) return NULL;
    if (FAILED(IUnknown_QueryInterface(u, &IID_IEnumVARIANT, (void **)&ev))) ev = NULL;
    IUnknown_Release(u);
    return ev;
}

static void verify_all_three_from_start(IEnumVARIANT *ev, const char *tag)
{
    VARIANT v[NUM_ITEMS];
    ULONG got = 99;
    for (int i = 0; i < NUM_ITEMS; i++) VariantInit(&v[i]);
    HRESULT hr = IEnumVARIANT_Next(ev, NUM_ITEMS, v, &got);
    CHECK(hr == S_OK && got == NUM_ITEMS, "%s: expected pos_==0 Next(3)==S_OK got=%lu hr=0x%08lx",
          tag, (unsigned long)got, (unsigned long)hr);
    for (int i = 0; i < NUM_ITEMS; i++) {
        CHECK(v[i].vt == VT_DISPATCH && v[i].pdispVal == (IDispatch *)g_hooks[i].obj,
              "%s: item[%d] mismatch vt=%u p=%p want=%p",
              tag, i, v[i].vt, (void *)v[i].pdispVal, g_hooks[i].obj);
        VariantClear(&v[i]);
    }
    CHECK(IEnumVARIANT_Reset(ev) == S_OK, "%s: Reset", tag);
}

static void test_dispatch_variant_enum(void)
{
    static const WCHAR kXsd[] =
        L"<xs:schema xmlns:xs='http://www.w3.org/2001/XMLSchema' targetNamespace='urn:dlk11'>"
        L"  <xs:simpleType name='T0'><xs:restriction base='xs:string'/></xs:simpleType>"
        L"  <xs:simpleType name='T1'><xs:restriction base='xs:string'/></xs:simpleType>"
        L"  <xs:simpleType name='T2'><xs:restriction base='xs:string'/></xs:simpleType>"
        L"</xs:schema>";

    IXMLDOMDocument2 *xsd_doc = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_DOMDocument60, NULL, CLSCTX_INPROC_SERVER,
                                  &IID_IXMLDOMDocument2, (void **)&xsd_doc);
    CHECK(hr == S_OK && xsd_doc != NULL, "CoCreateInstance(DOMDocument60) hr=0x%08lx", (unsigned long)hr);
    if (!xsd_doc) return;

    VARIANT_BOOL ok = VARIANT_FALSE;
    BSTR bx = SysAllocString(kXsd);
    hr = IXMLDOMDocument2_loadXML(xsd_doc, bx, &ok);
    SysFreeString(bx);
    CHECK(hr == S_OK && ok == VARIANT_TRUE, "loadXML XSD hr=0x%08lx ok=%d", (unsigned long)hr, (int)ok);

    IXMLDOMSchemaCollection2 *sc = NULL;
    hr = CoCreateInstance(&CLSID_XMLSchemaCache60, NULL, CLSCTX_INPROC_SERVER,
                          &IID_IXMLDOMSchemaCollection2, (void **)&sc);
    CHECK(hr == S_OK && sc != NULL, "CoCreateInstance(XMLSchemaCache60) hr=0x%08lx", (unsigned long)hr);
    if (!sc) { IXMLDOMDocument2_Release(xsd_doc); return; }

    BSTR ns = SysAllocString(L"urn:dlk11");
    VARIANT vdoc;
    VariantInit(&vdoc);
    vdoc.vt = VT_DISPATCH;
    vdoc.pdispVal = (IDispatch *)xsd_doc;
    hr = IXMLDOMSchemaCollection2_add(sc, ns, vdoc);
    CHECK(hr == S_OK, "SchemaCache::add hr=0x%08lx", (unsigned long)hr);

    ISchema *schema = NULL;
    hr = IXMLDOMSchemaCollection2_getSchema(sc, ns, &schema);
    SysFreeString(ns);
    CHECK(hr == S_OK && schema != NULL, "SchemaCache::getSchema hr=0x%08lx", (unsigned long)hr);
    if (!schema) {
        IXMLDOMSchemaCollection2_Release(sc);
        IXMLDOMDocument2_Release(xsd_doc);
        return;
    }

    ISchemaItemCollection *types = NULL;
    hr = ISchema_get_types(schema, &types);
    CHECK(hr == S_OK && types != NULL, "ISchema::get_types hr=0x%08lx", (unsigned long)hr);
    if (!types) {
        ISchema_Release(schema);
        IXMLDOMSchemaCollection2_Release(sc);
        IXMLDOMDocument2_Release(xsd_doc);
        return;
    }

    LONG tlen = 0;
    CHECK(ISchemaItemCollection_get_length(types, &tlen) == S_OK && tlen == NUM_ITEMS,
          "types length=%ld (want %d)", (long)tlen, NUM_ITEMS);

    ISchemaItem *items[NUM_ITEMS] = { NULL, NULL, NULL };
    ULONG base_rc[NUM_ITEMS] = { 0, 0, 0 };
    for (int i = 0; i < NUM_ITEMS; i++) {
        hr = ISchemaItemCollection_get_item(types, i, &items[i]);
        CHECK(hr == S_OK && items[i] != NULL, "get_item(%d) hr=0x%08lx", i, (unsigned long)hr);
        if (!items[i]) goto cleanup;
        g_hooks[i].obj = items[i];
        g_hooks[i].orig_vtbl = *(void ***)items[i];
        memcpy(g_hooks[i].fake_vtbl, g_hooks[i].orig_vtbl, sizeof(g_hooks[i].fake_vtbl));
        g_hooks[i].orig_addref = (pfn_AddRef)g_hooks[i].orig_vtbl[1];
        g_hooks[i].orig_release = (pfn_Release)g_hooks[i].orig_vtbl[2];
        g_hooks[i].fake_vtbl[1] = (void *)hook_addref;
        g_hooks[i].fake_vtbl[2] = (void *)hook_release;
        base_rc[i] = raw_refcount(i);
    }

    IEnumVARIANT *ev = get_enum(types);
    CHECK(ev != NULL, "ISchemaItemCollection::get__newEnum");
    if (!ev) goto cleanup;

    /* Install hooks on all 3 items held by DispatchVariantEnum */
    for (int i = 0; i < NUM_ITEMS; i++) *(void ***)items[i] = g_hooks[i].fake_vtbl;

    /* --- 1. Happy path + XMM6-15 preservation --- */
    reset_hook_state();
    {
        VARIANT v[3];
        ULONG got = 99;
        for (int i = 0; i < 3; i++) VariantInit(&v[i]);

        hr = IEnumVARIANT_Next(ev, 0, v, &got);
        CHECK(hr == S_OK && got == 0, "Next(0) hr=0x%08lx got=%lu", (unsigned long)hr, (unsigned long)got);

        XMM_GUARD(hr = IEnumVARIANT_Next(ev, 2, v, &got), "DispatchVariantEnum::Next(2)");
        CHECK(hr == S_OK && got == 2 && v[0].vt == VT_DISPATCH && v[1].vt == VT_DISPATCH,
              "Next(2) hr=0x%08lx got=%lu", (unsigned long)hr, (unsigned long)got);

        IEnumVARIANT *ev2 = NULL;
        XMM_GUARD(hr = IEnumVARIANT_Clone(ev, &ev2), "DispatchVariantEnum::Clone");
        CHECK(hr == S_OK && ev2 != NULL, "Clone hr=0x%08lx", (unsigned long)hr);
        if (ev2) {
            VARIANT v2[2];
            ULONG got2 = 0;
            VariantInit(&v2[0]); VariantInit(&v2[1]);
            hr = IEnumVARIANT_Next(ev2, 2, v2, &got2);
            CHECK(hr == S_FALSE && got2 == 1 && v2[0].pdispVal == (IDispatch *)items[2],
                  "Clone->Next(2) hr=0x%08lx got=%lu", (unsigned long)hr, (unsigned long)got2);
            VariantClear(&v2[0]);
            IEnumVARIANT_Release(ev2);
        }
        VariantClear(&v[0]);
        VariantClear(&v[1]);
        CHECK(IEnumVARIANT_Reset(ev) == S_OK, "Reset after happy path");
        for (int i = 0; i < NUM_ITEMS; i++) {
            CHECK(raw_refcount(i) == base_rc[i] + 1, "happy path refcount[%d]=%lu want=%lu",
                  i, (unsigned long)raw_refcount(i), (unsigned long)(base_rc[i] + 1));
        }
    }

    /* --- 2a. Next(): SEH throw on item[1]->AddRef() --- */
    reset_hook_state();
    {
        VARIANT v[NUM_ITEMS];
        ULONG got = 77;
        for (int i = 0; i < NUM_ITEMS; i++) VariantInit(&v[i]);
        g_hooks[1].throw_on_addref = 1;
        RUN_EXPECT_UNWIND(IEnumVARIANT_Next(ev, NUM_ITEMS, v, &got), "Next AddRef[1] throw");
        CHECK(got == 0, "Next AddRef[1] throw: fetched=%lu want 0", (unsigned long)got);
        CHECK(v[0].vt == VT_EMPTY && v[1].vt == VT_EMPTY && v[2].vt == VT_EMPTY,
              "Next AddRef[1] throw: rgVar left non-empty");
        CHECK(g_hooks[0].addref_cnt == 1 && g_hooks[0].release_cnt == 1,
              "Next AddRef[1] throw: item[0] ar=%ld rel=%ld",
              (long)g_hooks[0].addref_cnt, (long)g_hooks[0].release_cnt);
        for (int i = 0; i < NUM_ITEMS; i++) {
            CHECK(raw_refcount(i) == base_rc[i] + 1, "Next AddRef[1] throw: refcount[%d]=%lu want=%lu",
                  i, (unsigned long)raw_refcount(i), (unsigned long)(base_rc[i] + 1));
        }
        verify_all_three_from_start(ev, "Next AddRef[1] pos_ rollback");
    }

    /* --- 2b. Next(): SEH throw on item[2]->AddRef() + chained throw on item[1]->Release() --- */
    reset_hook_state();
    {
        VARIANT v[NUM_ITEMS];
        ULONG got = 77;
        for (int i = 0; i < NUM_ITEMS; i++) VariantInit(&v[i]);
        g_hooks[2].throw_on_addref = 1;
        g_hooks[1].throw_on_release = 1;
        RUN_EXPECT_UNWIND(IEnumVARIANT_Next(ev, NUM_ITEMS, v, &got), "Next AddRef[2]+Release[1] throw");
        CHECK(g_hooks[0].addref_cnt == 1 && g_hooks[0].release_cnt == 1,
              "Next chained throw: item[0] ar=%ld rel=%ld",
              (long)g_hooks[0].addref_cnt, (long)g_hooks[0].release_cnt);
        CHECK(g_hooks[1].addref_cnt == 1 && g_hooks[1].release_cnt == 1,
              "Next chained throw: item[1] ar=%ld rel=%ld",
              (long)g_hooks[1].addref_cnt, (long)g_hooks[1].release_cnt);
        for (int i = 0; i < NUM_ITEMS; i++) {
            CHECK(raw_refcount(i) == base_rc[i] + 1, "Next chained throw: refcount[%d]=%lu want=%lu",
                  i, (unsigned long)raw_refcount(i), (unsigned long)(base_rc[i] + 1));
        }
        verify_all_three_from_start(ev, "Next chained throw pos_ rollback");
    }

    /* --- 3a. Next(): re-entrant Release(ev_pin) during item[0]->AddRef() (SelfPin anti-UAF) --- */
    reset_hook_state();
    {
        IEnumVARIANT *ev_pin = get_enum(types);
        CHECK(ev_pin != NULL, "get_enum for Next SelfPin 3a");
        if (ev_pin) {
            VARIANT v[NUM_ITEMS];
            ULONG got = 0;
            for (int i = 0; i < NUM_ITEMS; i++) VariantInit(&v[i]);
            g_hooks[0].reent_release_enum = ev_pin;
            hr = IEnumVARIANT_Next(ev_pin, NUM_ITEMS, v, &got);
            /* ev_pin was released by ~SelfPin() upon return */
            CHECK(g_hooks[0].reent_release_rc >= 1 && g_hooks[0].reent_release_rc != 0xFFFFFFFFu,
                  "Next SelfPin 3a: re-entrant Release returned %lu (expected >=1)",
                  (unsigned long)g_hooks[0].reent_release_rc);
            CHECK(hr == S_OK && got == NUM_ITEMS, "Next SelfPin 3a: hr=0x%08lx got=%lu",
                  (unsigned long)hr, (unsigned long)got);
            for (int i = 0; i < NUM_ITEMS; i++) VariantClear(&v[i]);
            for (int i = 0; i < NUM_ITEMS; i++) {
                CHECK(raw_refcount(i) == base_rc[i] + 1, "Next SelfPin 3a: refcount[%d]=%lu want=%lu",
                      i, (unsigned long)raw_refcount(i), (unsigned long)(base_rc[i] + 1));
            }
        }
    }

    /* --- 3b. Next(): re-entrant Release(ev_pin2) + SEH throw in item[2]->AddRef() --- */
    reset_hook_state();
    {
        IEnumVARIANT *ev_pin2 = get_enum(types);
        CHECK(ev_pin2 != NULL, "get_enum for Next SelfPin 3b");
        if (ev_pin2) {
            VARIANT v[NUM_ITEMS];
            ULONG got = 0;
            for (int i = 0; i < NUM_ITEMS; i++) VariantInit(&v[i]);
            g_hooks[0].reent_release_enum = ev_pin2;
            g_hooks[2].throw_on_addref = 1;
            RUN_EXPECT_UNWIND(IEnumVARIANT_Next(ev_pin2, NUM_ITEMS, v, &got), "Next SelfPin 3b unwind");
            CHECK(g_hooks[0].reent_release_rc >= 1 && g_hooks[0].reent_release_rc != 0xFFFFFFFFu,
                  "Next SelfPin 3b: re-entrant Release returned %lu",
                  (unsigned long)g_hooks[0].reent_release_rc);
            for (int i = 0; i < NUM_ITEMS; i++) {
                CHECK(raw_refcount(i) == base_rc[i] + 1, "Next SelfPin 3b: refcount[%d]=%lu want=%lu",
                      i, (unsigned long)raw_refcount(i), (unsigned long)(base_rc[i] + 1));
            }
        }
    }

    /* --- 4a & 4b. Next(): poke-fault rollback (rgVar & pCeltFetched) with & without throwing Release() --- */
    {
        VARIANT *rg_page = (VARIANT *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        ULONG *fc_page = (ULONG *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(rg_page != NULL && fc_page != NULL, "VirtualAlloc poke-fault pages");
        if (rg_page && fc_page) {
            DWORD oldp = 0;
            /* 4a: rgVar becomes PAGE_READONLY inside item[2]->AddRef(), normal Release rollback */
            reset_hook_state();
            for (int i = 0; i < NUM_ITEMS; i++) VariantInit(&rg_page[i]);
            *fc_page = 55;
            g_hooks[2].protect_ro_addr = rg_page;
            hr = IEnumVARIANT_Next(ev, NUM_ITEMS, rg_page, fc_page);
            VirtualProtect(rg_page, 4096, PAGE_READWRITE, &oldp);
            CHECK(hr == E_POINTER && *fc_page == 0, "Next poke-fault 4a: hr=0x%08lx fc=%lu",
                  (unsigned long)hr, (unsigned long)*fc_page);
            for (int i = 0; i < NUM_ITEMS; i++) {
                CHECK(g_hooks[i].addref_cnt == 1 && g_hooks[i].release_cnt == 1,
                      "Next poke-fault 4a: item[%d] ar=%ld rel=%ld",
                      i, (long)g_hooks[i].addref_cnt, (long)g_hooks[i].release_cnt);
                CHECK(raw_refcount(i) == base_rc[i] + 1, "Next poke-fault 4a: refcount[%d]=%lu want=%lu",
                      i, (unsigned long)raw_refcount(i), (unsigned long)(base_rc[i] + 1));
            }
            verify_all_three_from_start(ev, "Next poke-fault 4a pos_ rollback");

            /* 4b: pCeltFetched becomes PAGE_READONLY inside item[2]->AddRef(), AND item[1]->Release() throws SEH! */
            reset_hook_state();
            for (int i = 0; i < NUM_ITEMS; i++) VariantInit(&rg_page[i]);
            *fc_page = 55;
            g_hooks[2].protect_ro_addr = fc_page;
            g_hooks[1].throw_on_release = 1;
            RUN_EXPECT_UNWIND(IEnumVARIANT_Next(ev, NUM_ITEMS, rg_page, fc_page),
                              "Next poke-fault 4b + throwing Release");
            VirtualProtect(fc_page, 4096, PAGE_READWRITE, &oldp);
            for (int i = 0; i < NUM_ITEMS; i++) {
                CHECK(rg_page[i].vt == VT_EMPTY, "Next poke-fault 4b: rg_page[%d].vt=%u want VT_EMPTY",
                      i, rg_page[i].vt);
                CHECK(g_hooks[i].addref_cnt == 1 && g_hooks[i].release_cnt == 1,
                      "Next poke-fault 4b: item[%d] ar=%ld rel=%ld",
                      i, (long)g_hooks[i].addref_cnt, (long)g_hooks[i].release_cnt);
                CHECK(raw_refcount(i) == base_rc[i] + 1, "Next poke-fault 4b: refcount[%d]=%lu want=%lu",
                      i, (unsigned long)raw_refcount(i), (unsigned long)(base_rc[i] + 1));
            }
            verify_all_three_from_start(ev, "Next poke-fault 4b pos_ rollback");
        }
        if (rg_page) VirtualFree(rg_page, 0, MEM_RELEASE);
        if (fc_page) VirtualFree(fc_page, 0, MEM_RELEASE);
    }

    /* --- 5. Clone(): SEH throw on item[2]->AddRef() + chained throw on item[1]->Release() --- */
    reset_hook_state();
    {
        CHECK(IEnumVARIANT_Skip(ev, 1) == S_OK, "Skip(1) before Clone throw");
        IEnumVARIANT *cloned = (IEnumVARIANT *)(uintptr_t)0x1;
        g_hooks[2].throw_on_addref = 1;
        g_hooks[1].throw_on_release = 1;
        RUN_EXPECT_UNWIND(IEnumVARIANT_Clone(ev, &cloned), "Clone AddRef[2]+Release[1] throw");
        CHECK(cloned == NULL, "Clone throw: *ppEnum=%p want NULL", (void *)cloned);
        CHECK(g_hooks[0].addref_cnt == 1 && g_hooks[0].release_cnt == 1,
              "Clone throw: item[0] ar=%ld rel=%ld",
              (long)g_hooks[0].addref_cnt, (long)g_hooks[0].release_cnt);
        CHECK(g_hooks[1].addref_cnt == 1 && g_hooks[1].release_cnt == 1,
              "Clone throw: item[1] ar=%ld rel=%ld",
              (long)g_hooks[1].addref_cnt, (long)g_hooks[1].release_cnt);
        for (int i = 0; i < NUM_ITEMS; i++) {
            CHECK(raw_refcount(i) == base_rc[i] + 1, "Clone throw: refcount[%d]=%lu want=%lu",
                  i, (unsigned long)raw_refcount(i), (unsigned long)(base_rc[i] + 1));
        }
        CHECK(IEnumVARIANT_Reset(ev) == S_OK, "Reset after Clone throw");
    }

    /* --- 6. Clone(): re-entrant Release(ev_c) during item[0]->AddRef() (SelfPin anti-UAF) --- */
    reset_hook_state();
    {
        IEnumVARIANT *ev_c = get_enum(types);
        CHECK(ev_c != NULL, "get_enum for Clone SelfPin");
        if (ev_c) {
            CHECK(IEnumVARIANT_Skip(ev_c, 1) == S_OK, "ev_c Skip(1)");
            IEnumVARIANT *cloned = NULL;
            g_hooks[0].reent_release_enum = ev_c;
            hr = IEnumVARIANT_Clone(ev_c, &cloned);
            CHECK(g_hooks[0].reent_release_rc >= 1 && g_hooks[0].reent_release_rc != 0xFFFFFFFFu,
                  "Clone SelfPin: re-entrant Release returned %lu",
                  (unsigned long)g_hooks[0].reent_release_rc);
            CHECK(hr == S_OK && cloned != NULL, "Clone SelfPin: hr=0x%08lx", (unsigned long)hr);
            if (cloned) {
                VARIANT v[3];
                ULONG got = 0;
                for (int i = 0; i < 3; i++) VariantInit(&v[i]);
                hr = IEnumVARIANT_Next(cloned, 3, v, &got);
                CHECK(hr == S_FALSE && got == 2 && v[0].pdispVal == (IDispatch *)items[1] &&
                      v[1].pdispVal == (IDispatch *)items[2],
                      "Clone SelfPin->Next(3): hr=0x%08lx got=%lu", (unsigned long)hr, (unsigned long)got);
                VariantClear(&v[0]);
                VariantClear(&v[1]);
                IEnumVARIANT_Release(cloned);
            }
            for (int i = 0; i < NUM_ITEMS; i++) {
                CHECK(raw_refcount(i) == base_rc[i] + 1, "Clone SelfPin: refcount[%d]=%lu want=%lu",
                      i, (unsigned long)raw_refcount(i), (unsigned long)(base_rc[i] + 1));
            }
        }
    }

    /* --- 7a & 7b. Clone(): poke-fault on ppEnum with and without throwing Release() --- */
    {
        IEnumVARIANT **pp_page = (IEnumVARIANT **)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(pp_page != NULL, "VirtualAlloc Clone pp_page");
        if (pp_page) {
            DWORD oldp = 0;
            /* 7a: non-throwing Release rollback */
            reset_hook_state();
            *pp_page = (IEnumVARIANT *)(uintptr_t)0x1;
            g_hooks[2].protect_ro_addr = pp_page;
            hr = IEnumVARIANT_Clone(ev, pp_page);
            VirtualProtect(pp_page, 4096, PAGE_READWRITE, &oldp);
            CHECK(hr == E_POINTER && *pp_page == NULL, "Clone poke-fault 7a: hr=0x%08lx p=%p",
                  (unsigned long)hr, (void *)*pp_page);
            for (int i = 0; i < NUM_ITEMS; i++) {
                CHECK(g_hooks[i].addref_cnt == 1 && g_hooks[i].release_cnt == 1,
                      "Clone poke-fault 7a: item[%d] ar=%ld rel=%ld",
                      i, (long)g_hooks[i].addref_cnt, (long)g_hooks[i].release_cnt);
                CHECK(raw_refcount(i) == base_rc[i] + 1, "Clone poke-fault 7a: refcount[%d]=%lu want=%lu",
                      i, (unsigned long)raw_refcount(i), (unsigned long)(base_rc[i] + 1));
            }

            /* 7b: throwing Release during DispatchVariantEnum::destroy rollback */
            reset_hook_state();
            *pp_page = (IEnumVARIANT *)(uintptr_t)0x1;
            g_hooks[2].protect_ro_addr = pp_page;
            g_hooks[1].throw_on_release = 1;
            RUN_EXPECT_UNWIND(IEnumVARIANT_Clone(ev, pp_page), "Clone poke-fault 7b + throwing Release");
            VirtualProtect(pp_page, 4096, PAGE_READWRITE, &oldp);
            CHECK(*pp_page == NULL, "Clone poke-fault 7b: *ppEnum=%p want NULL", (void *)*pp_page);
            for (int i = 0; i < NUM_ITEMS; i++) {
                CHECK(g_hooks[i].addref_cnt == 1 && g_hooks[i].release_cnt == 1,
                      "Clone poke-fault 7b: item[%d] ar=%ld rel=%ld",
                      i, (long)g_hooks[i].addref_cnt, (long)g_hooks[i].release_cnt);
                CHECK(raw_refcount(i) == base_rc[i] + 1, "Clone poke-fault 7b: refcount[%d]=%lu want=%lu",
                      i, (unsigned long)raw_refcount(i), (unsigned long)(base_rc[i] + 1));
            }
            VirtualFree(pp_page, 0, MEM_RELEASE);
        }
    }

    /* Restore original vtables before teardown */
    for (int i = 0; i < NUM_ITEMS; i++) *(void ***)items[i] = g_hooks[i].orig_vtbl;
    IEnumVARIANT_Release(ev);
    for (int i = 0; i < NUM_ITEMS; i++) {
        CHECK(raw_refcount(i) == base_rc[i], "final refcount[%d]=%lu want=%lu",
              i, (unsigned long)raw_refcount(i), (unsigned long)base_rc[i]);
    }

cleanup:
    for (int i = 0; i < NUM_ITEMS; i++) {
        if (items[i]) {
            if (g_hooks[i].orig_vtbl) *(void ***)items[i] = g_hooks[i].orig_vtbl;
            ISchemaItem_Release(items[i]);
        }
    }
    ISchemaItemCollection_Release(types);
    ISchema_Release(schema);
    IXMLDOMSchemaCollection2_Release(sc);
    IXMLDOMDocument2_Release(xsd_doc);
}

static void test_parse_error_collection_enum(void)
{
    IXMLDOMDocument2 *doc = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_DOMDocument60, NULL, CLSCTX_INPROC_SERVER,
                                  &IID_IXMLDOMDocument2, (void **)&doc);
    CHECK(hr == S_OK && doc != NULL, "ParseErrorCollection DOMDocument60");
    if (!doc) return;

    VARIANT_BOOL ok = VARIANT_TRUE;
    BSTR bad = SysAllocString(L"<broken><unclosed>");
    hr = IXMLDOMDocument2_loadXML(doc, bad, &ok);
    SysFreeString(bad);
    CHECK(hr == S_FALSE && ok == VARIANT_FALSE, "loadXML invalid");

    IXMLDOMParseError *pe = NULL;
    if (SUCCEEDED(IXMLDOMDocument2_get_parseError(doc, &pe)) && pe) {
        IXMLDOMParseError2 *pe2 = NULL;
        if (SUCCEEDED(IXMLDOMParseError_QueryInterface(pe, &IID_IXMLDOMParseError2, (void **)&pe2)) && pe2) {
            IXMLDOMParseErrorCollection *col = NULL;
            if (SUCCEEDED(IXMLDOMParseError2_get_allErrors(pe2, &col)) && col) {
                void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
                if (ro) {
                    CHECK(IXMLDOMParseErrorCollection_get__newEnum(col, (IUnknown **)ro) == E_POINTER,
                          "ParseErrorCollection::get__newEnum(RO)");
                    VirtualFree(ro, 0, MEM_RELEASE);
                }
                IUnknown *en = NULL;
                CHECK(IXMLDOMParseErrorCollection_get__newEnum(col, &en) == S_OK && en != NULL,
                      "ParseErrorCollection::get__newEnum(RW)");
                if (en) {
                    IEnumVARIANT *ev = NULL;
                    if (SUCCEEDED(IUnknown_QueryInterface(en, &IID_IEnumVARIANT, (void **)&ev)) && ev) {
                        VARIANT v;
                        ULONG got = 0;
                        VariantInit(&v);
                        CHECK(IEnumVARIANT_Next(ev, 1, &v, &got) == S_OK && got == 1 && v.vt == VT_DISPATCH,
                              "ParseErrorCollection enum Next(1)");
                        VariantClear(&v);
                        IEnumVARIANT *cl = NULL;
                        CHECK(IEnumVARIANT_Clone(ev, &cl) == S_OK && cl != NULL,
                              "ParseErrorCollection enum Clone");
                        if (cl) IEnumVARIANT_Release(cl);
                        IEnumVARIANT_Release(ev);
                    }
                    IUnknown_Release(en);
                }
                IXMLDOMParseErrorCollection_Release(col);
            }
            IXMLDOMParseError2_Release(pe2);
        }
        IXMLDOMParseError_Release(pe);
    }
    IXMLDOMDocument2_Release(doc);
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);

    test_dispatch_variant_enum();
    test_parse_error_collection_enum();

    CoUninitialize();

    if (g_fails != 0) {
        fprintf(stderr, "TEST_H88_P1_DLK11_1440 FAILED: %d/%d checks failed\n", g_fails, g_checks);
        return 1;
    }
    printf("TEST_H88_P1_DLK11_1440 OK (%d checks)\n", g_checks);
    return 0;
}
