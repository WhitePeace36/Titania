/* Regression test for P3 bug group:
 *  - RTA-4/4b, RTA-5, RTA-6, RTA-7 (src/oleaut32.cpp): SafeArray silent-jump + deep frame,
 *    user-built descriptors, overlapping CopyData + aliased BSTR swap, plain-over-interface CopyData
 *  - CRTN-2 (src/msvcrt_str.cpp): narrow/wide string copy/cat/search fast paths & overlap
 *  - ANSI1-4 (src/lzexpand.cpp): LZOpenFileA/W & GetExpandedNameW with ACP & non-ACP names
 *  - ANSI1-5 (src/nvcuda.cpp): cuModuleLoad ACP filename handling
 *  - W17-4 (src/dssenh.cpp): CPAcquireContext rejects 0x80, preserves *phProv on failure, no CPAcquireContextW
 */
#define COBJMACROS
#include <windows.h>
#include <oleauto.h>
#include <lzexpand.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include <setjmp.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL %d: %s (gle=%lu)\n", __LINE__, #c, GetLastError()); fails++; } } while (0)

/* ---- VEH + setjmp helpers ---- */
static jmp_buf g_jmp;
static volatile LONG g_armed;
static DWORD g_armed_tid;

static LONG CALLBACK test_veh(EXCEPTION_POINTERS *e)
{
    if (!g_armed || GetCurrentThreadId() != g_armed_tid) return EXCEPTION_CONTINUE_SEARCH;
    if (e->ExceptionRecord->ExceptionCode != 0xE0001440u) return EXCEPTION_CONTINUE_SEARCH;
    g_armed = 0;
    longjmp(g_jmp, 1);
}

#define CAUGHT_RAISE(expr) __extension__({ \
    int caught_ = 0; \
    g_armed_tid = GetCurrentThreadId(); \
    if (!setjmp(g_jmp)) { g_armed = 1; (void)(expr); } else { caught_ = 1; } \
    g_armed = 0; \
    caught_; \
})

/* ---- Test COM object ---- */
typedef struct {
    IUnknownVtbl *lpVtbl;
    LONG refs;
} TestObj;

static void (*g_on_release)(TestObj *o);
static int g_rel_count;

static HRESULT WINAPI obj_qi(IUnknown *t, REFIID r, void **o)
{
    (void)r;
    ((TestObj *)t)->refs++;
    *o = t;
    return S_OK;
}
static ULONG WINAPI obj_addref(IUnknown *t)
{
    return (ULONG)++((TestObj *)t)->refs;
}
static ULONG WINAPI obj_release(IUnknown *t)
{
    TestObj *o = (TestObj *)t;
    ULONG n = (ULONG)--o->refs;
    void (*fn)(TestObj *) = g_on_release;
    if (fn) { g_on_release = NULL; fn(o); g_on_release = fn; }
    return n;
}

static IUnknownVtbl g_obj_vtbl = { obj_qi, obj_addref, obj_release };
static TestObj g_objs[4];
static TestObj g_extra;
static SAFEARRAY *g_arr;
static void *g_silent_buf[5];

static void reset_objs(LONG init_refs)
{
    for (int i = 0; i < 4; i++) {
        g_objs[i].lpVtbl = &g_obj_vtbl;
        g_objs[i].refs = init_refs;
    }
    g_extra.lpVtbl = &g_obj_vtbl;
    g_extra.refs = 1;
}

static SAFEARRAY *make_unk_array(void)
{
    reset_objs(1);
    SAFEARRAY *sa = SafeArrayCreateVector(VT_UNKNOWN, 0, 4);
    CHECK(sa != NULL);
    if (!sa) return NULL;
    for (LONG i = 0; i < 4; i++) {
        CHECK(SafeArrayPutElement(sa, &i, &g_objs[i]) == S_OK);
    }
    return sa;
}

static BOOL heap_freed(void *p)
{
    return HeapSize(GetProcessHeap(), 0, p) == (SIZE_T)-1;
}

static void silent_jump_cb(TestObj *o)
{
    (void)o;
    if (!g_rel_count++) __builtin_longjmp(g_silent_buf, 1);
}

static __attribute__((noinline)) void run_silent_destroy(int all)
{
    if (!__builtin_setjmp(g_silent_buf)) {
        if (all) SafeArrayDestroy(g_arr);
        else SafeArrayDestroyData(g_arr);
        CHECK(!"silent_jump returned");
    }
}

/* Deep untouched frame covering dead mark frame left by silent_jump */
static __attribute__((noinline)) HRESULT deep_destroy(void)
{
    char room[65536];
    __asm__ volatile("" :: "r"(room) : "memory");
    HRESULT hr = SafeArrayDestroy(g_arr);
    __asm__ volatile("" :: "r"(room) : "memory");
    return hr;
}

static __attribute__((noinline)) HRESULT deep_redim(SAFEARRAYBOUND *nb)
{
    char room[65536];
    __asm__ volatile("" :: "r"(room) : "memory");
    HRESULT hr = SafeArrayRedim(g_arr, nb);
    __asm__ volatile("" :: "r"(room) : "memory");
    return hr;
}

static __attribute__((noinline)) HRESULT deep_destroy_desc(void)
{
    char room[65536];
    __asm__ volatile("" :: "r"(room) : "memory");
    HRESULT hr = SafeArrayDestroyDescriptor(g_arr);
    __asm__ volatile("" :: "r"(room) : "memory");
    return hr;
}

/* Filled deeper stack frame with small integers (4..16): sa_take must never overwrite live caller locals */
static __attribute__((noinline)) HRESULT deep_destroy_small_ints(int *corrupted)
{
    volatile unsigned long long room[8192];
    for (int i = 0; i < 8192; i++) room[i] = (unsigned long long)(4 + (i % 13));
    HRESULT hr = SafeArrayDestroy(g_arr);
    int bad = 0;
    for (int i = 0; i < 8192; i++) {
        if (room[i] != (unsigned long long)(4 + (i % 13))) bad++;
    }
    *corrupted = bad;
    return hr;
}

/* Minimal IRecordInfo for SetRecordInfo SEH unwind -> clear slot -> SetRecordInfo(ri2) -> Destroy regression */
typedef struct {
    IRecordInfoVtbl *lpVtbl;
    LONG refs;
    int raise_on_release;
    void *protect_page;
    DWORD protect_flags;
    SAFEARRAY *destroy_on_addref;
} TestRecInfo;

static HRESULT WINAPI tri_qi(IRecordInfo *t, REFIID r, void **o) { (void)r; ((TestRecInfo *)t)->refs++; *o = t; return S_OK; }
static ULONG WINAPI tri_addref(IRecordInfo *t)
{
    TestRecInfo *ri = (TestRecInfo *)t;
    ULONG n = (ULONG)++ri->refs;
    if (ri->destroy_on_addref) {
        SAFEARRAY *sa = ri->destroy_on_addref;
        ri->destroy_on_addref = NULL;
        CHECK(SafeArrayDestroy(sa) == S_OK);
    }
    return n;
}
static ULONG WINAPI tri_release(IRecordInfo *t)
{
    TestRecInfo *ri = (TestRecInfo *)t;
    ULONG n = (ULONG)--ri->refs;
    if (ri->protect_page) {
        DWORD oldp = 0;
        VirtualProtect(ri->protect_page, 4096, ri->protect_flags, &oldp);
        ri->protect_page = NULL;
    }
    if (ri->raise_on_release) {
        ri->raise_on_release = 0;
        RaiseException(0xE0001440u, 0, 0, NULL);
    }
    return n;
}
static HRESULT WINAPI tri_init(IRecordInfo *t, void *p) { (void)t; memset(p, 0, 16); return S_OK; }
static HRESULT WINAPI tri_clear(IRecordInfo *t, void *p) { (void)t; (void)p; return S_OK; }
static HRESULT WINAPI tri_copy(IRecordInfo *t, void *s, void *d) { (void)t; memcpy(d, s, 16); return S_OK; }
static HRESULT WINAPI tri_guid(IRecordInfo *t, GUID *g) { (void)t; memset(g, 0, sizeof(*g)); return S_OK; }
static HRESULT WINAPI tri_name(IRecordInfo *t, BSTR *b) { (void)t; *b = NULL; return S_OK; }
static HRESULT WINAPI tri_size(IRecordInfo *t, ULONG *s) { (void)t; *s = 16; return S_OK; }
static HRESULT WINAPI tri_info(IRecordInfo *t, ITypeInfo **i) { (void)t; *i = NULL; return E_NOTIMPL; }
static HRESULT WINAPI tri_no(void) { return E_NOTIMPL; }
static IRecordInfoVtbl g_tri_vtbl = {
    tri_qi, tri_addref, tri_release, tri_init, tri_clear, tri_copy, tri_guid, tri_name, tri_size, tri_info,
    (void *)tri_no, (void *)tri_no, (void *)tri_no, (void *)tri_no, (void *)tri_no,
    (void *)tri_no, (void *)tri_no, (void *)tri_no, (void *)tri_no
};

static void nested_redim_then_destroy_cb(TestObj *o)
{
    (void)o;
    if (g_rel_count++) return;
    SAFEARRAYBOUND one = { 1, 0 };
    CHECK(SafeArrayRedim(g_arr, &one) == S_OK);
    CHECK(SafeArrayDestroy(g_arr) == S_OK);
}

static void nested_redim_put_cb(TestObj *o)
{
    (void)o;
    if (g_rel_count++) return;
    SAFEARRAYBOUND four = { 4, 0 };
    LONG ix = 3;
    CHECK(SafeArrayRedim(g_arr, &four) == S_OK);
    CHECK(SafeArrayPutElement(g_arr, &ix, &g_extra) == S_OK);
    CHECK(g_extra.refs == 2);
}

static void raise_on_second_cb(TestObj *o)
{
    (void)o;
    if (++g_rel_count == 2) RaiseException(0xE0001440u, 0, 0, NULL);
}

static void *g_prot_page;
static DWORD g_prot_flags;
static void protect_desc_on_release_cb(TestObj *o)
{
    (void)o;
    if (!g_rel_count++ && g_prot_page) {
        DWORD oldp = 0;
        VirtualProtect(g_prot_page, 4096, g_prot_flags, &oldp);
        g_prot_page = NULL;
    }
}

static void raise_on_third_cb(TestObj *o)
{
    (void)o;
    if (++g_rel_count == 3) RaiseException(0xE0001440u, 0, 0, NULL);
}

/* ---- 1. RTA-4 / RTA-5 / RTA-6 / RTA-7 ---- */
static void test_oleaut_rta(void)
{
    /* RTA-4: silent jump out of DestroyData / Destroy, then deep_destroy() */
    for (int all = 0; all < 2; all++) {
        g_arr = make_unk_array();
        if (!g_arr) return;
        void *desc = (BYTE *)g_arr - 16;
        g_rel_count = 0;
        g_on_release = silent_jump_cb;
        run_silent_destroy(all);
        g_on_release = NULL;
        CHECK(g_rel_count == 1 && g_objs[0].refs == 1 && g_objs[1].refs == 2);
        CHECK(deep_destroy() == S_OK);
        CHECK(heap_freed(desc));
        for (int i = 0; i < 4; i++) CHECK(g_objs[i].refs == 1);
    }

    /* RTA-4 review: silent jump + deeper stack frame filled with small integers (4..16) must never be corrupted */
    for (int all = 0; all < 2; all++) {
        g_arr = make_unk_array();
        if (!g_arr) return;
        void *desc = (BYTE *)g_arr - 16;
        g_rel_count = 0;
        g_on_release = silent_jump_cb;
        run_silent_destroy(all);
        g_on_release = NULL;
        int corrupted = -1;
        CHECK(deep_destroy_small_ints(&corrupted) == S_OK);
        CHECK(corrupted == 0);
        CHECK(heap_freed(desc));
        for (int i = 0; i < 4; i++) CHECK(g_objs[i].refs == 1);
    }

    /* RTA-4: silent jump out of DestroyData / Destroy, then deep_redim() */
    for (int all = 0; all < 2; all++) {
        g_arr = make_unk_array();
        if (!g_arr) return;
        void *desc = (BYTE *)g_arr - 16;
        SAFEARRAYBOUND five = { 5, 0 };
        g_rel_count = 0;
        g_on_release = silent_jump_cb;
        run_silent_destroy(all);
        g_on_release = NULL;
        CHECK(deep_redim(&five) == S_OK);
        CHECK(g_arr->rgsabound[0].cElements == 5);
        CHECK(((IUnknown **)g_arr->pvData)[0] == NULL);
        CHECK(((IUnknown **)g_arr->pvData)[3] == (IUnknown *)&g_objs[3]);
        CHECK(SafeArrayDestroy(g_arr) == S_OK && heap_freed(desc));
        for (int i = 0; i < 4; i++) CHECK(g_objs[i].refs == 1);
    }

    /* RTA-4: silent jump on FADF_STATIC, program frees pv, deep_destroy_desc frees descriptor immediately */
    {
        g_arr = NULL;
        CHECK(SafeArrayAllocDescriptor(1, &g_arr) == S_OK && g_arr != NULL);
        if (!g_arr) return;
        void *desc = (BYTE *)g_arr - 16;
        void *pv = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, 4 * sizeof(IUnknown *));
        CHECK(pv != NULL);
        reset_objs(2);
        for (int i = 0; i < 4; i++) ((IUnknown **)pv)[i] = (IUnknown *)&g_objs[i];
        g_arr->fFeatures = FADF_UNKNOWN | FADF_STATIC;
        g_arr->cbElements = sizeof(IUnknown *);
        g_arr->rgsabound[0].cElements = 4;
        g_arr->pvData = pv;
        g_rel_count = 0;
        g_on_release = silent_jump_cb;
        run_silent_destroy(0);
        g_on_release = NULL;
        CHECK(HeapFree(GetProcessHeap(), 0, pv));
        CHECK(deep_destroy_desc() == S_OK);
        CHECK(heap_freed(desc));
    }

    /* RTA-4: nested Redim + Destroy and Redim + PutElement inside Release of Destroy/DestroyData */
    for (int all = 0; all < 2; all++) {
        g_arr = make_unk_array();
        if (!g_arr) return;
        void *desc = (BYTE *)g_arr - 16;
        g_rel_count = 0;
        g_on_release = nested_redim_then_destroy_cb;
        CHECK((all ? SafeArrayDestroy(g_arr) : SafeArrayDestroyData(g_arr)) == S_OK);
        g_on_release = NULL;
        CHECK(heap_freed(desc));
        for (int i = 0; i < 4; i++) CHECK(g_objs[i].refs == 1);
    }
    for (int all = 0; all < 2; all++) {
        g_arr = make_unk_array();
        if (!g_arr) return;
        void *desc = (BYTE *)g_arr - 16;
        g_rel_count = 0;
        g_on_release = nested_redim_put_cb;
        CHECK((all ? SafeArrayDestroy(g_arr) : SafeArrayDestroyData(g_arr)) == S_OK);
        g_on_release = NULL;
        if (!all) CHECK(!g_arr->pvData && SafeArrayDestroy(g_arr) == S_OK);
        CHECK(heap_freed(desc) && g_extra.refs == 1);
        for (int i = 0; i < 4; i++) CHECK(g_objs[i].refs == 1);
    }

    /* RTA-5 & RTA-7: user-built descriptor + plain-over-interface CopyData with exception */
    void *vh = AddVectoredExceptionHandler(1, test_veh);
    {
        static SAFEARRAY own;
        memset(&own, 0, sizeof(own));
        own.cDims = 1;
        own.fFeatures = FADF_UNKNOWN;
        own.cbElements = sizeof(IUnknown *);
        own.rgsabound[0].cElements = 4;
        CHECK(SafeArrayAllocData(&own) == S_OK && own.pvData != NULL);
        reset_objs(2);
        for (int i = 0; i < 4; i++) ((IUnknown **)own.pvData)[i] = (IUnknown *)&g_objs[i];
        g_rel_count = 0;
        g_on_release = raise_on_second_cb;
        CHECK(CAUGHT_RAISE(SafeArrayDestroyData(&own)));
        g_on_release = NULL;
        CHECK(g_rel_count == 2 && own.pvData != NULL);
        CHECK(SafeArrayDestroyData(&own) == S_OK && own.pvData == NULL);
        for (int i = 0; i < 4; i++) CHECK(g_objs[i].refs == 1);
    }
    {
        static void *plain_cells[4];
        SAFEARRAY *from = NULL;
        g_arr = make_unk_array();
        CHECK(SafeArrayAllocDescriptor(1, &from) == S_OK && from != NULL && g_arr != NULL);
        if (from && g_arr) {
            from->fFeatures = FADF_STATIC;
            from->cbElements = sizeof(void *);
            from->pvData = plain_cells;
            from->rgsabound[0] = g_arr->rgsabound[0];
            g_rel_count = 0;
            g_on_release = raise_on_third_cb;
            CHECK(CAUGHT_RAISE(SafeArrayCopyData(from, g_arr)));
            g_on_release = NULL;
            CHECK(g_rel_count == 3);
            CHECK(SafeArrayUnlock(from) == S_OK && SafeArrayDestroyDescriptor(from) == S_OK);
            CHECK(SafeArrayUnlock(g_arr) == S_OK && SafeArrayDestroy(g_arr) == S_OK);
            for (int i = 0; i < 4; i++) CHECK(g_objs[i].refs == 1);
        }
    }
    /* SetRecordInfo SEH unwind -> clear slot -> SetRecordInfo(ri2) -> Destroy must release ri2 (no leak) */
    {
        TestRecInfo ri1 = { &g_tri_vtbl, 1, 1, NULL, 0, NULL };
        TestRecInfo ri2 = { &g_tri_vtbl, 1, 0, NULL, 0, NULL };
        SAFEARRAYBOUND b = { 2, 0 };
        SAFEARRAY *rsa = SafeArrayCreateEx(VT_RECORD, 1, &b, (IRecordInfo *)&ri1);
        CHECK(rsa != NULL && ri1.refs == 2);
        if (rsa) {
            CHECK(CAUGHT_RAISE(SafeArraySetRecordInfo(rsa, (IRecordInfo *)&ri2)));
            CHECK(ri1.refs == 1 && ri2.refs == 1);
            CHECK(((IRecordInfo **)rsa)[-1] == (IRecordInfo *)&ri1);
            ((IRecordInfo **)rsa)[-1] = NULL;
            CHECK(SafeArraySetRecordInfo(rsa, (IRecordInfo *)&ri2) == S_OK);
            CHECK(ri2.refs == 2);
            CHECK(SafeArrayDestroy(rsa) == S_OK);
            CHECK(ri1.refs == 1 && ri2.refs == 1);
        }
    }
    RemoveVectoredExceptionHandler(vh);

    /* RTA-6: overlapping SafeArrayCopyData (VT_BSTR + aliased BSTR pointer s == *d, VT_VARIANT, VT_I4) */
    {
        SAFEARRAY *sa = SafeArrayCreateVector(VT_BSTR, 0, 4);
        SAFEARRAY *low = NULL, *high = NULL;
        CHECK(sa && SafeArrayAllocDescriptor(1, &low) == S_OK && SafeArrayAllocDescriptor(1, &high) == S_OK);
        if (sa && low && high) {
            for (LONG i = 0; i < 4; i++) {
                BSTR b = SysAllocString(L"ABCD" + i);
                CHECK(SafeArrayPutElement(sa, &i, b) == S_OK);
                SysFreeString(b);
            }
            low->fFeatures = high->fFeatures = FADF_BSTR;
            low->cbElements = high->cbElements = sizeof(BSTR);
            low->rgsabound[0].cElements = high->rgsabound[0].cElements = 3;
            low->pvData = sa->pvData;
            high->pvData = (BSTR *)sa->pvData + 1;
            /* down by 1 */
            CHECK(SafeArrayCopyData(high, low) == S_OK);
            BSTR *bs = (BSTR *)sa->pvData;
            CHECK(bs[0] && !wcscmp(bs[0], L"BCD"));
            CHECK(bs[1] && !wcscmp(bs[1], L"CD"));
            CHECK(bs[2] && !wcscmp(bs[2], L"D"));
            CHECK(bs[3] && !wcscmp(bs[3], L"D"));

            /* aliased BSTR pointer (s == *d) across two distinct descriptors: must copy before freeing *d */
            SAFEARRAY *alias_src = NULL, *alias_dst = NULL;
            CHECK(SafeArrayAllocDescriptor(1, &alias_src) == S_OK && SafeArrayAllocDescriptor(1, &alias_dst) == S_OK);
            BSTR shared = SysAllocString(L"AliasBstr1440");
            BSTR buf_src[2] = { shared, NULL };
            BSTR buf_dst[2] = { shared, NULL };
            alias_src->fFeatures = alias_dst->fFeatures = FADF_BSTR | FADF_STATIC;
            alias_src->cbElements = alias_dst->cbElements = sizeof(BSTR);
            alias_src->rgsabound[0].cElements = alias_dst->rgsabound[0].cElements = 2;
            alias_src->pvData = buf_src;
            alias_dst->pvData = buf_dst;
            CHECK(SafeArrayCopyData(alias_src, alias_dst) == S_OK);
            CHECK(buf_dst[0] != NULL && buf_dst[0] != shared && !wcscmp(buf_dst[0], L"AliasBstr1440"));
            SysFreeString(buf_dst[0]);
            alias_src->pvData = alias_dst->pvData = NULL;
            CHECK(SafeArrayDestroyDescriptor(alias_src) == S_OK && SafeArrayDestroyDescriptor(alias_dst) == S_OK);

            low->pvData = high->pvData = NULL;
            CHECK(SafeArrayDestroyDescriptor(low) == S_OK && SafeArrayDestroyDescriptor(high) == S_OK);
            CHECK(SafeArrayDestroy(sa) == S_OK);
        }
    }

    /* RTA-6: SafeArrayGetElement overlapping VARIANT cell */
    {
        SAFEARRAY *sa = SafeArrayCreateVector(VT_VARIANT, 0, 4);
        CHECK(sa != NULL);
        if (sa) {
            VARIANT v;
            VariantInit(&v);
            V_VT(&v) = VT_I4;
            V_I4(&v) = 0x1440;
            LONG ix = 1;
            VARIANT *part = (VARIANT *)((BYTE *)sa->pvData + sizeof(VARIANT) + 8);
            CHECK(SafeArrayPutElement(sa, &ix, &v) == S_OK);
            CHECK(SafeArrayGetElement(sa, &ix, part) == S_OK && V_VT(part) == VT_I4 && V_I4(part) == 0x1440);
            memset(sa->pvData, 0, 4 * sizeof(VARIANT));
            CHECK(SafeArrayDestroy(sa) == S_OK);
        }
    }

    /* SafeArraySetRecordInfo & SaMark::end when Release write-protects/unmaps descriptor page */
    {
        unsigned char *pg = (unsigned char *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(pg != NULL);
        if (pg) {
            DWORD oldp = 0;
            /* SetRecordInfo: both without SaTail and with valid SaTail */
            for (int with_tail = 0; with_tail < 2; with_tail++) {
                memset(pg, 0, 4096);
                SAFEARRAY *rsa = (SAFEARRAY *)(pg + 64);
                TestRecInfo old_ri = { &g_tri_vtbl, 2, 0, pg, PAGE_READONLY, NULL };
                TestRecInfo new_ri = { &g_tri_vtbl, 1, 0, NULL, 0, NULL };
                ((void **)rsa)[-1] = &old_ri;
                rsa->cDims = 1;
                rsa->fFeatures = FADF_RECORD;
                rsa->cbElements = 8;
                rsa->rgsabound[0].cElements = 1;
                if (with_tail) {
                    unsigned long long *tkey = (unsigned long long *)(rsa->rgsabound + 1);
                    *tkey = 0x53414D4B5A5A5A5AULL ^ (ULONG_PTR)tkey;
                }
                HRESULT hr = SafeArraySetRecordInfo(rsa, (IRecordInfo *)&new_ri);
                VirtualProtect(pg, 4096, PAGE_READWRITE, &oldp);
                CHECK(hr == E_INVALIDARG && old_ri.refs == 1 && new_ri.refs == 1);
            }
            /* DestroyData / SaMark::end + sa_clear_cells t->done with valid SaTail on NOACCESS / READONLY */
            for (int mode = 0; mode < 2; mode++) {
                memset(pg, 0, 4096);
                SAFEARRAY *dsa = (SAFEARRAY *)(pg + 64);
                reset_objs(2);
                IUnknown *elem_buf[2] = { (IUnknown *)&g_objs[0], (IUnknown *)&g_objs[1] };
                dsa->cDims = 1;
                dsa->fFeatures = FADF_UNKNOWN | FADF_STATIC;
                dsa->cbElements = sizeof(IUnknown *);
                dsa->pvData = elem_buf;
                dsa->rgsabound[0].cElements = 2;
                unsigned long long *tkey = (unsigned long long *)(dsa->rgsabound + 1);
                *tkey = 0x53414D4B5A5A5A5AULL ^ (ULONG_PTR)tkey;
                g_prot_page = pg;
                g_prot_flags = mode == 0 ? PAGE_NOACCESS : PAGE_READONLY;
                g_rel_count = 0;
                g_on_release = protect_desc_on_release_cb;
                HRESULT hr = SafeArrayDestroyData(dsa);
                g_on_release = NULL;
                VirtualProtect(pg, 4096, PAGE_READWRITE, &oldp);
                CHECK(hr == S_OK && g_objs[0].refs == 1 && g_objs[1].refs == 1);
            }
            VirtualFree(pg, 0, MEM_RELEASE);
        }
    }

    /* SetRecordInfo when new ri->AddRef destroys psa: old_ri must not be double-released, new_ri released back to 1 */
    {
        TestRecInfo old_ri = { &g_tri_vtbl, 1, 0, NULL, 0, NULL };
        TestRecInfo new_ri = { &g_tri_vtbl, 1, 0, NULL, 0, NULL };
        SAFEARRAYBOUND b = { 1, 0 };
        SAFEARRAY *rsa = SafeArrayCreateEx(VT_RECORD, 1, &b, (IRecordInfo *)&old_ri);
        CHECK(rsa != NULL && old_ri.refs == 2);
        if (rsa) {
            void *desc = (BYTE *)rsa - 16;
            new_ri.destroy_on_addref = rsa;
            CHECK(SafeArraySetRecordInfo(rsa, (IRecordInfo *)&new_ri) == S_OK);
            CHECK(old_ri.refs == 1 && new_ri.refs == 1 && heap_freed(desc));
        }
    }

    CHECK(HeapValidate(GetProcessHeap(), 0, NULL));
}

/* ---- 2. CRTN-2: msvcrt_str fast paths & overlap ---- */
static void test_crt_str(void)
{
    HMODULE crt = LoadLibraryA("msvcrt.dll");
    CHECK(crt != NULL);
    if (!crt) return;
    typedef char *(__cdecl *strcpy_fn)(char *, const char *);
    typedef char *(__cdecl *strncpy_fn)(char *, const char *, size_t);
    typedef char *(__cdecl *strcat_fn)(char *, const char *);
    typedef char *(__cdecl *strncat_fn)(char *, const char *, size_t);
    typedef char *(__cdecl *strstr_fn)(const char *, const char *);
    typedef wchar_t *(__cdecl *wcscpy_fn)(wchar_t *, const wchar_t *);
    typedef wchar_t *(__cdecl *wcsncpy_fn)(wchar_t *, const wchar_t *, size_t);
    typedef wchar_t *(__cdecl *wcsstr_fn)(const wchar_t *, const wchar_t *);

    strcpy_fn p_strcpy = (strcpy_fn)GetProcAddress(crt, "strcpy");
    strncpy_fn p_strncpy = (strncpy_fn)GetProcAddress(crt, "strncpy");
    strcat_fn p_strcat = (strcat_fn)GetProcAddress(crt, "strcat");
    strncat_fn p_strncat = (strncat_fn)GetProcAddress(crt, "strncat");
    strstr_fn p_strstr = (strstr_fn)GetProcAddress(crt, "strstr");
    wcscpy_fn p_wcscpy = (wcscpy_fn)GetProcAddress(crt, "wcscpy");
    wcsncpy_fn p_wcsncpy = (wcsncpy_fn)GetProcAddress(crt, "wcsncpy");
    wcsstr_fn p_wcsstr = (wcsstr_fn)GetProcAddress(crt, "wcsstr");
    CHECK(p_strcpy && p_strncpy && p_strcat && p_strncat && p_strstr && p_wcscpy && p_wcsncpy && p_wcsstr);

    char src[400], dst[420];
    for (int i = 0; i < 380; i++) src[i] = (char)('a' + (i % 26));
    src[380] = 0;

    /* Unaligned + long strcpy/strcat/strncat/strncpy */
    memset(dst, 0x5A, sizeof(dst));
    CHECK(p_strcpy(dst + 3, src + 1) == dst + 3 && !strcmp(dst + 3, src + 1));
    memset(dst, 0x5A, sizeof(dst));
    CHECK(p_strncpy(dst + 1, "hi", 300) == dst + 1 && !strcmp(dst + 1, "hi") && dst[300] == 0 && dst[301] == 0x5A);
    p_strcpy(dst, "prefix:");
    CHECK(p_strcat(dst, src) == dst && !strncmp(dst, "prefix:", 7) && !strcmp(dst + 7, src));
    p_strcpy(dst, "ab");
    CHECK(p_strncat(dst, src, 40) == dst && strlen(dst) == 42 && !memcmp(dst + 2, src, 40));

    /* strstr across long haystack */
    memcpy(src + 310, "NEEDLE42", 8);
    CHECK(p_strstr(src, "NEEDLE42") == src + 310);
    CHECK(p_strstr(src, "MISSING9") == NULL);
    CHECK(p_strstr(src, "") == src);

    /* Wide strings + unaligned */
    wchar_t wsrc[320], wdst[340];
    for (int i = 0; i < 300; i++) wsrc[i] = (wchar_t)(L'A' + (i % 26));
    wsrc[300] = 0;
    CHECK(p_wcscpy(wdst + 1, wsrc + 3) == wdst + 1 && !wcscmp(wdst + 1, wsrc + 3));
    memset(wdst, 0x5A, sizeof(wdst));
    CHECK(p_wcsncpy(wdst, L"ok", 100) == wdst && !wcscmp(wdst, L"ok") && wdst[99] == 0);
    wsrc[250] = L'Z'; wsrc[251] = L'9'; wsrc[252] = L'Q';
    CHECK(p_wcsstr(wsrc, L"Z9Q") == wsrc + 250);
    CHECK(p_wcsstr(wsrc, L"NOPE") == NULL);
}

/* ---- 3. ANSI1-4: LZOpenFileA/W with ACP and non-ACP names ---- */
static void test_lzexpand_ansi(void)
{
    WCHAR tmp[MAX_PATH], dir[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, tmp);
    CHECK(n > 0 && n < MAX_PATH);
    _snwprintf(dir, MAX_PATH, L"%slz1440_%lu", tmp, GetCurrentProcessId());
    CHECK(CreateDirectoryW(dir, NULL) || GetLastError() == ERROR_ALREADY_EXISTS);

    /* Non-ACP wide filename (Greek alpha + Polish l-stroke) via LZOpenFileW */
    WCHAR wpath[MAX_PATH];
    _snwprintf(wpath, MAX_PATH, L"%s\\test_\x03b1\x0142.txt", dir);
    HANDLE hf = CreateFileW(wpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE);
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        CHECK(WriteFile(hf, "hello_lz", 8, &wr, NULL) && wr == 8);
        CloseHandle(hf);
    }
    OFSTRUCT ofs;
    memset(&ofs, 0, sizeof(ofs));
    INT lz = LZOpenFileW(wpath, &ofs, OF_READ);
    CHECK(lz >= 0);
    if (lz >= 0) {
        char buf[16] = { 0 };
        CHECK(LZRead(lz, buf, 8) == 8 && !memcmp(buf, "hello_lz", 8));
        LZClose(lz);
    }

    /* ACP accented filename (e-acute U+00E9) via LZOpenFileA */
    WCHAR wacp[MAX_PATH];
    _snwprintf(wacp, MAX_PATH, L"%s\\caf\x00e9.txt", dir);
    hf = CreateFileW(wacp, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE);
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        CHECK(WriteFile(hf, "acp_data", 8, &wr, NULL) && wr == 8);
        CloseHandle(hf);
    }
    char apath[MAX_PATH] = { 0 };
    BOOL used_def = FALSE;
    int an = WideCharToMultiByte(CP_ACP, 0, wacp, -1, apath, MAX_PATH, NULL, &used_def);
    if (an > 0 && !used_def) {
        memset(&ofs, 0, sizeof(ofs));
        lz = LZOpenFileA(apath, &ofs, OF_READ);
        CHECK(lz >= 0);
        if (lz >= 0) {
            char buf[16] = { 0 };
            CHECK(LZRead(lz, buf, 8) == 8 && !memcmp(buf, "acp_data", 8));
            LZClose(lz);
        }
    }

    DeleteFileW(wpath);
    DeleteFileW(wacp);
    RemoveDirectoryW(dir);
}

/* ---- 4. ANSI1-5: nvcuda cuModuleLoad ACP path handling ---- */
static void test_nvcuda_acp(void)
{
    HMODULE h = LoadLibraryA("nvcuda.dll");
    CHECK(h != NULL);
    if (!h) return;
    typedef int (WINAPI *cuModuleLoad_fn)(void **, const char *);
    cuModuleLoad_fn pLoad = (cuModuleLoad_fn)GetProcAddress(h, "cuModuleLoad");
    CHECK(pLoad != NULL);
    if (!pLoad) { FreeLibrary(h); return; }

    void *mod = (void *)(ULONG_PTR)0x1234;
    CHECK(pLoad(NULL, "a.ptx") == 1 /* CUDA_ERROR_INVALID_VALUE */);
    CHECK(pLoad(&mod, "") == 1 /* CUDA_ERROR_INVALID_VALUE */);

    /* Non-ASCII CP1252 path ("C:\\caf\xe9\\no_such_1440.ptx"): must convert cleanly without crashing */
    int r = pLoad(&mod, "C:\\caf\xe9\\no_such_1440.ptx");
    CHECK(r != 0 /* must fail honestly: NO_DEVICE/NOT_INITIALIZED/FILE_NOT_FOUND/INVALID_CONTEXT */);
    CHECK(mod == (void *)(ULONG_PTR)0x1234);
    FreeLibrary(h);
}

/* ---- 5. W17-4: dssenh CPAcquireContext flag 0x80 & no CPAcquireContextW ---- */
static void test_dssenh_w17_4(void)
{
    HMODULE h = LoadLibraryA("dssenh.dll");
    CHECK(h != NULL);
    if (!h) return;
    CHECK(GetProcAddress(h, "CPAcquireContextW") == NULL);
    typedef BOOL (WINAPI *cp_acq_fn)(ULONG_PTR *, const char *, DWORD, const void *);
    cp_acq_fn pAcq = (cp_acq_fn)GetProcAddress(h, "CPAcquireContext");
    CHECK(pAcq != NULL);
    if (pAcq) {
        ULONG_PTR prov = (ULONG_PTR)0xDEADBEEFu;
        SetLastError(0);
        BOOL ok = pAcq(&prov, NULL, 0x80u /* CRYPT_DEFAULT_CONTAINER_OPTIONAL */, NULL);
        DWORD err = GetLastError();
        CHECK(!ok);
        CHECK(err == 0x80090009u /* NTE_BAD_FLAGS */);
        CHECK(prov == (ULONG_PTR)0xDEADBEEFu);
    }
    FreeLibrary(h);
}

int main(void)
{
    test_oleaut_rta();
    test_crt_str();
    test_lzexpand_ansi();
    test_nvcuda_acp();
    test_dssenh_w17_4();
    if (fails) {
        printf("TEST_P3_OLE_STR_LZ_CUDA_1440 FAILED (%d)\n", fails);
        return 1;
    }
    printf("TEST_P3_OLE_STR_LZ_CUDA_1440 OK\n");
    return 0;
}
