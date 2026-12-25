/*
 * Regression tests for Hunt-11 Wave 1B (shlwapi P1 hardening):
 * - H11W-1: WrapperStream Read/Write/Seek off-lock guest copies & fault safety
 * - H11W-2: PropertyBag off-lock VariantCopy/ChangeType/Clear & re-entrant COM callbacks
 * - H11W-3: shlwapi_ext COM vtable probing + AppCall + SHPropertyBag_ReadStrAlloc corrupt BSTR
 * - H11W-4: Stream::CopyTo, QISearch, SHGetObjectCompatFlags, SHPropertyBag_ReadStream probing + AppCall
 * - H11W-5: SHFindDataBlock / SHRemoveDataBlock / SHWriteDataBlockList bounds & container validation
 * - H11W-12: SHCreateThread sync ExitThread hang, Set/GetProcessReference race/re-entrancy, bad COM refs
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <ocidl.h>
#include <shlwapi.h>
#include <stdio.h>
#include <string.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL [%s:%d] " fmt "\n", __func__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

static void *alloc_guarded_page(void **guard_out)
{
    BYTE *base = (BYTE *)VirtualAlloc(NULL, 0x2000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!base) return NULL;
    DWORD oldp = 0;
    if (!VirtualProtect(base + 0x1000, 0x1000, PAGE_NOACCESS, &oldp)) {
        VirtualFree(base, 0, MEM_RELEASE);
        return NULL;
    }
    if (guard_out) *guard_out = base + 0x1000;
    return base;
}

/* ================================================================== H11W-1: WrapperStream */
typedef struct {
    volatile LONG stop;
    BYTE *page;
} ToggleCtx;

static DWORD WINAPI toggle_protect_thread(void *arg)
{
    ToggleCtx *c = (ToggleCtx *)arg;
    DWORD oldp = 0;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        VirtualProtect(c->page, 0x1000, PAGE_NOACCESS, &oldp);
        SwitchToThread();
        VirtualProtect(c->page, 0x1000, PAGE_READWRITE, &oldp);
        SwitchToThread();
    }
    VirtualProtect(c->page, 0x1000, PAGE_READWRITE, &oldp);
    return 0;
}

static void test_h11w1_wrapper_stream(HMODULE shl)
{
    typedef HRESULT (WINAPI *pfn_wrap)(BYTE *, DWORD, DWORD, IStream **);
    pfn_wrap fnWrap = (pfn_wrap)GetProcAddress(shl, "SHCreateStreamWrapper");
    CHECK(fnWrap != NULL, "SHCreateStreamWrapper export");
    if (!fnWrap) return;

    BYTE init[64];
    for (int i = 0; i < 64; i++) init[i] = (BYTE)(i ^ 0x5A);
    IStream *stm = NULL;
    HRESULT hr = fnWrap(init, sizeof(init), 0, &stm);
    CHECK(hr == S_OK && stm != NULL, "create wrapper hr=0x%lx", (unsigned long)hr);
    if (!stm) return;

    /* Invalid guest pointers must return STG_E_INVALIDPOINTER, not crash */
    ULONG cnt = 0;
    ULARGE_INTEGER uli;
    LARGE_INTEGER li;
    li.QuadPart = 0;
    CHECK(IStream_Read(stm, (void *)0x1234, 16, &cnt) == STG_E_INVALIDPOINTER, "Read bad pv");
    CHECK(IStream_Read(stm, init, 16, (ULONG *)0x1234) == STG_E_INVALIDPOINTER, "Read bad pcbRead");
    CHECK(IStream_Write(stm, (void *)0x1234, 16, &cnt) == STG_E_INVALIDPOINTER, "Write bad pv");
    CHECK(IStream_Write(stm, NULL, 0x20000000u, &cnt) == STG_E_INVALIDPOINTER, "Write NULL huge cb");
    CHECK(IStream_Write(stm, init, 16, (ULONG *)0x1234) == STG_E_INVALIDPOINTER, "Write bad pcbWritten");
    CHECK(IStream_Seek(stm, li, STREAM_SEEK_SET, (ULARGE_INTEGER *)0x1234) == STG_E_INVALIDPOINTER, "Seek bad out");

    /* Concurrent VirtualProtect race against Read/Write/Seek must not trigger tt_host_fault_fatal */
    BYTE *page = (BYTE *)VirtualAlloc(NULL, 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(page != NULL, "alloc toggle page");
    if (page) {
        ToggleCtx tctx = { 0, page };
        HANDLE th = CreateThread(NULL, 0, toggle_protect_thread, &tctx, 0, NULL);
        CHECK(th != NULL, "spawn toggle thread");
        if (th) {
            for (int i = 0; i < 400; i++) {
                li.QuadPart = 0;
                hr = IStream_Seek(stm, li, STREAM_SEEK_SET, (ULARGE_INTEGER *)(page + 0x100));
                CHECK(hr == S_OK || hr == STG_E_INVALIDPOINTER, "race Seek hr=0x%lx", (unsigned long)hr);
                hr = IStream_Write(stm, page, 32, (ULONG *)(page + 0x200));
                CHECK(hr == S_OK || hr == STG_E_INVALIDPOINTER, "race Write hr=0x%lx", (unsigned long)hr);
                li.QuadPart = 0;
                IStream_Seek(stm, li, STREAM_SEEK_SET, &uli);
                hr = IStream_Read(stm, page + 0x300, 32, (ULONG *)(page + 0x400));
                CHECK(hr == S_OK || hr == S_FALSE || hr == STG_E_INVALIDPOINTER, "race Read hr=0x%lx", (unsigned long)hr);
            }
            InterlockedExchange(&tctx.stop, 1);
            WaitForSingleObject(th, 5000);
            CloseHandle(th);
        }
        VirtualFree(page, 0, MEM_RELEASE);
    }

    /* Normal read/write still intact after race */
    li.QuadPart = 0;
    CHECK(IStream_Seek(stm, li, STREAM_SEEK_SET, &uli) == S_OK && uli.QuadPart == 0, "Seek 0");
    CHECK(IStream_Write(stm, init, 16, &cnt) == S_OK && cnt == 16, "Write 16");
    BYTE rb[16] = { 0 };
    CHECK(IStream_Seek(stm, li, STREAM_SEEK_SET, &uli) == S_OK, "Seek back");
    CHECK(IStream_Read(stm, rb, 16, &cnt) == S_OK && cnt == 16 && memcmp(rb, init, 16) == 0, "Read verify");
    IStream_Release(stm);
}

/* ================================================================== H11W-2: PropertyBag */
typedef struct ReentrantObj {
    IUnknown iface;
    LONG refs;
    IPropertyBag *bag;
    int addref_reentered;
    int release_reentered;
} ReentrantObj;

static HRESULT WINAPI re_qi(IUnknown *self, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown)) {
        *ppv = self;
        InterlockedIncrement(&((ReentrantObj *)self)->refs);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}

static ULONG WINAPI re_addref(IUnknown *self)
{
    ReentrantObj *o = (ReentrantObj *)self;
    LONG r = InterlockedIncrement(&o->refs);
    if (o->bag && !o->addref_reentered) {
        o->addref_reentered = 1;
        /* Re-entrantly Read and Write the SAME PropertyBag inside AddRef() */
        VARIANT v;
        VariantInit(&v);
        v.vt = VT_I4;
        v.lVal = 42;
        if (IPropertyBag_Write(o->bag, L"NestedKey", &v) == S_OK) {
            VARIANT rvar;
            VariantInit(&rvar);
            rvar.vt = VT_I4;
            if (IPropertyBag_Read(o->bag, L"NestedKey", &rvar, NULL) == S_OK && rvar.lVal == 42)
                o->addref_reentered = 2;
        }
    }
    return (ULONG)r;
}

static ULONG WINAPI re_release(IUnknown *self)
{
    ReentrantObj *o = (ReentrantObj *)self;
    if (o->bag && !o->release_reentered) {
        o->release_reentered = 1;
        VARIANT rvar;
        VariantInit(&rvar);
        rvar.vt = VT_I4;
        if (IPropertyBag_Read(o->bag, L"NestedKey", &rvar, NULL) == S_OK && rvar.lVal == 42)
            o->release_reentered = 2;
    }
    return (ULONG)InterlockedDecrement(&o->refs);
}

static IUnknownVtbl g_re_vtbl = { re_qi, re_addref, re_release };

typedef struct DropBagObj {
    IUnknown iface;
    LONG refs;
    IPropertyBag *bag_to_release;
    int dropped;
} DropBagObj;

static HRESULT WINAPI db_qi(IUnknown *self, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown)) { *ppv = self; InterlockedIncrement(&((DropBagObj *)self)->refs); return S_OK; }
    *ppv = NULL;
    return E_NOINTERFACE;
}

static ULONG WINAPI db_addref(IUnknown *self)
{
    DropBagObj *o = (DropBagObj *)self;
    LONG r = InterlockedIncrement(&o->refs);
    if (o->bag_to_release && !o->dropped) {
        o->dropped = 1;
        IPropertyBag_Release(o->bag_to_release);
        o->bag_to_release = NULL;
    }
    return (ULONG)r;
}

static ULONG WINAPI db_release(IUnknown *self)
{
    return (ULONG)InterlockedDecrement(&((DropBagObj *)self)->refs);
}

static IUnknownVtbl g_db_vtbl = { db_qi, db_addref, db_release };

static void test_h11w2_property_bag(HMODULE shl)
{
    typedef HRESULT (WINAPI *pfn_mem_bag)(DWORD, REFIID, void **);
    pfn_mem_bag fnBag = (pfn_mem_bag)GetProcAddress(shl, "SHCreatePropertyBagOnMemory");
    CHECK(fnBag != NULL, "SHCreatePropertyBagOnMemory export");
    if (!fnBag) return;

    IPropertyBag *bag = NULL;
    HRESULT hr = fnBag(STGM_READWRITE, &IID_IPropertyBag, (void **)&bag);
    CHECK(hr == S_OK && bag != NULL, "create bag hr=0x%lx", (unsigned long)hr);
    if (!bag) return;

    ReentrantObj obj = { { &g_re_vtbl }, 1, bag, 0, 0 };
    VARIANT v;
    VariantInit(&v);
    v.vt = VT_UNKNOWN;
    v.punkVal = &obj.iface;

    /* Write triggers VariantCopy -> re_addref -> re-entrant Write & Read (deadlocks on golden) */
    hr = IPropertyBag_Write(bag, L"ObjKey", &v);
    CHECK(hr == S_OK && obj.addref_reentered == 2 && obj.refs == 2,
          "Write re-entrant hr=0x%lx re=%d refs=%ld", (unsigned long)hr, obj.addref_reentered, obj.refs);

    /* Read triggers VariantCopy -> re_addref while reading */
    obj.addref_reentered = 0;
    VARIANT out;
    VariantInit(&out);
    out.vt = VT_UNKNOWN;
    hr = IPropertyBag_Read(bag, L"ObjKey", &out, NULL);
    CHECK(hr == S_OK && out.vt == VT_UNKNOWN && out.punkVal == &obj.iface && obj.addref_reentered == 2,
          "Read re-entrant hr=0x%lx re=%d", (unsigned long)hr, obj.addref_reentered);
    obj.release_reentered = 1; /* skip re-entry on manual VariantClear */
    VariantClear(&out);

    /* Overwrite triggers VariantClear -> re_release -> re-entrant Read (deadlocks on golden) */
    obj.release_reentered = 0;
    VARIANT repl;
    VariantInit(&repl);
    repl.vt = VT_I4;
    repl.lVal = 99;
    hr = IPropertyBag_Write(bag, L"ObjKey", &repl);
    CHECK(hr == S_OK && obj.release_reentered == 2 && obj.refs == 1,
          "Overwrite re-entrant hr=0x%lx rel=%d refs=%ld", (unsigned long)hr, obj.release_reentered, obj.refs);

    /* Concurrent VirtualProtect on guest pVar during Read/Write */
    BYTE *page = (BYTE *)VirtualAlloc(NULL, 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (page) {
        ToggleCtx tctx = { 0, page };
        HANDLE th = CreateThread(NULL, 0, toggle_protect_thread, &tctx, 0, NULL);
        if (th) {
            for (int i = 0; i < 300; i++) {
                VARIANT *pv = (VARIANT *)page;
                hr = IPropertyBag_Read(bag, L"ObjKey", pv, NULL);
                CHECK(hr == S_OK || hr == E_POINTER || hr == DISP_E_TYPEMISMATCH || hr == DISP_E_BADVARTYPE || hr == E_INVALIDARG,
                      "race bag Read hr=0x%lx", (unsigned long)hr);
            }
            InterlockedExchange(&tctx.stop, 1);
            WaitForSingleObject(th, 5000);
            CloseHandle(th);
        }
        VirtualFree(page, 0, MEM_RELEASE);
    }

    IPropertyBag_Release(bag);

    /* Review #1 regression: AddRef drops caller's last ref to PropertyBag during Write (must not UAF this) */
    IPropertyBag *bag2 = NULL;
    hr = fnBag(STGM_READWRITE, &IID_IPropertyBag, (void **)&bag2);
    CHECK(hr == S_OK && bag2 != NULL, "create bag2 hr=0x%lx", (unsigned long)hr);
    if (bag2) {
        DropBagObj dobj = { { &g_db_vtbl }, 1, bag2, 0 };
        VARIANT dv;
        VariantInit(&dv);
        dv.vt = VT_UNKNOWN;
        dv.punkVal = &dobj.iface;
        hr = IPropertyBag_Write(bag2, L"DropSelf", &dv);
        /* Write pinned this across VariantCopy, then self_ref released bag2 -> ~PropertyBag cleared dobj ref */
        CHECK(hr == S_OK && dobj.dropped == 1 && dobj.refs == 1,
              "Write self-drop hr=0x%lx dropped=%d refs=%ld", (unsigned long)hr, dobj.dropped, dobj.refs);
    }
}

/* ================================================================== H11W-3 & H11W-4: COM probes */
typedef struct { void *lpVtbl; } FakeObj;

/* Sparse IStream mock: only Write (slot 4) is populated */
typedef struct {
    void **vtbl;
    ULONG written;
} SparseStream;

static HRESULT WINAPI sparse_write(void *self, const void *pv, ULONG cb, ULONG *pcbWritten)
{
    SparseStream *s = (SparseStream *)self;
    (void)pv;
    s->written += cb;
    if (pcbWritten) *pcbWritten = cb;
    return S_OK;
}

/* Sparse IPropertyBag mock returning corrupt VT_BSTR or bad VT_UNKNOWN */
typedef struct {
    void **vtbl;
    VARTYPE ret_vt;
    void *ret_ptr;
} BadBag;

static HRESULT WINAPI badbag_read(void *self, const WCHAR *name, VARIANT *pVar, void *log)
{
    BadBag *b = (BadBag *)self;
    (void)name; (void)log;
    pVar->vt = b->ret_vt;
    pVar->byref = b->ret_ptr;
    return S_OK;
}

static HRESULT WINAPI badbag_write(void *self, const WCHAR *name, VARIANT *pVar)
{
    (void)self; (void)name; (void)pVar;
    return S_OK;
}

/* Sparse QI mock returning bad pointer for IPersist / IPersistPropertyBag */
typedef struct {
    void **vtbl;
    void *ret_obj;
} BadQiObj;

static HRESULT WINAPI badqi_qi(void *self, REFIID riid, void **ppv)
{
    (void)riid;
    *ppv = ((BadQiObj *)self)->ret_obj;
    return S_OK;
}

static ULONG WINAPI dummy_addref_rel(void *self) { (void)self; return 1; }

static void test_h11w3_and_h11w4_com_probes(HMODULE shl)
{
    void *guard = NULL;
    BYTE *page = (BYTE *)alloc_guarded_page(&guard);
    CHECK(page != NULL, "alloc guarded page");
    if (!page) return;

    FakeObj bad_vtbl = { (void *)0x1234 };
    void *null_vtbl_slots[12] = { 0 };
    FakeObj null_slots_obj = { null_vtbl_slots };
    /* Truncated vtable: only 2 pointers readable before PAGE_NOACCESS */
    void **trunc_vtbl = (void **)((BYTE *)guard - 2 * sizeof(void *));
    trunc_vtbl[0] = (void *)badqi_qi;
    trunc_vtbl[1] = (void *)dummy_addref_rel;
    FakeObj trunc_obj = { trunc_vtbl };

    /* 1. WrapperStream::CopyTo (H11W-3) */
    typedef HRESULT (WINAPI *pfn_wrap)(BYTE *, DWORD, DWORD, IStream **);
    pfn_wrap fnWrap = (pfn_wrap)GetProcAddress(shl, "SHCreateStreamWrapper");
    if (fnWrap) {
        BYTE data[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
        IStream *ws = NULL;
        if (fnWrap(data, sizeof(data), 0, &ws) == S_OK && ws) {
            ULARGE_INTEGER cb = { .QuadPart = 8 }, rd = { .QuadPart = 0 }, wr = { .QuadPart = 0 };
            CHECK(IStream_CopyTo(ws, (IStream *)&bad_vtbl, cb, &rd, &wr) == STG_E_INVALIDPOINTER, "Wrapper::CopyTo bad vtbl");
            CHECK(IStream_CopyTo(ws, (IStream *)&null_slots_obj, cb, &rd, &wr) == STG_E_INVALIDPOINTER, "Wrapper::CopyTo null slot");
            CHECK(IStream_CopyTo(ws, (IStream *)&trunc_obj, cb, &rd, &wr) == STG_E_INVALIDPOINTER, "Wrapper::CopyTo trunc vtbl");

            /* Sparse guest IStream mock (only slot 4 Write populated) must succeed */
            void *sparse_vt[5] = { NULL, NULL, NULL, NULL, (void *)sparse_write };
            SparseStream ss = { sparse_vt, 0 };
            CHECK(IStream_CopyTo(ws, (IStream *)&ss, cb, &rd, &wr) == S_OK && ss.written == 8 && rd.QuadPart == 8 && wr.QuadPart == 8,
                  "Wrapper::CopyTo sparse mock written=%lu", (unsigned long)ss.written);
            IStream_Release(ws);
        }
    }

    /* 2. SHSkipJunction (H11W-3) */
    typedef BOOL (WINAPI *pfn_skip)(IBindCtx *, const CLSID *);
    pfn_skip fnSkip = (pfn_skip)GetProcAddress(shl, "SHSkipJunction");
    CHECK(fnSkip != NULL, "SHSkipJunction export");
    if (fnSkip) {
        CLSID clsid = { 0x11111111, 0, 0, { 1, 2, 3, 4, 5, 6, 7, 8 } };
        CHECK(fnSkip((IBindCtx *)&bad_vtbl, &clsid) == FALSE, "SHSkipJunction bad vtbl");
        CHECK(fnSkip((IBindCtx *)&null_slots_obj, &clsid) == FALSE, "SHSkipJunction null slot");
        CHECK(fnSkip((IBindCtx *)&trunc_obj, &clsid) == FALSE, "SHSkipJunction trunc vtbl");
        CHECK(fnSkip((IBindCtx *)0x1234, &clsid) == FALSE, "SHSkipJunction bad ptr");
    }

    /* 3. SHLoadFromPropertyBag (H11W-3) */
    typedef HRESULT (WINAPI *pfn_load_bag)(IUnknown *, IPropertyBag *);
    pfn_load_bag fnLoadBag = (pfn_load_bag)GetProcAddress(shl, "SHLoadFromPropertyBag");
    CHECK(fnLoadBag != NULL, "SHLoadFromPropertyBag export");
    if (fnLoadBag) {
        void *bag_vt[5] = { NULL, NULL, NULL, (void *)badbag_read, (void *)badbag_write };
        BadBag good_bag = { bag_vt, VT_I4, NULL };
        CHECK(FAILED(fnLoadBag((IUnknown *)&bad_vtbl, (IPropertyBag *)&good_bag)), "SHLoadFromPropertyBag bad punk");
        CHECK(FAILED(fnLoadBag((IUnknown *)&null_slots_obj, (IPropertyBag *)&good_bag)), "SHLoadFromPropertyBag null slot");
        /* QI returns bad ppb object */
        void *qi_vt[3] = { (void *)badqi_qi, (void *)dummy_addref_rel, (void *)dummy_addref_rel };
        BadQiObj bad_ppb_qi = { qi_vt, &bad_vtbl };
        CHECK(FAILED(fnLoadBag((IUnknown *)&bad_ppb_qi, (IPropertyBag *)&good_bag)), "SHLoadFromPropertyBag bad ppb");
    }

    /* 4. SHPropertyBag_ReadStrAlloc & SHPropertyBag_WriteBSTR (H11W-3) */
    typedef HRESULT (WINAPI *pfn_read_str_alloc)(IPropertyBag *, LPCWSTR, LPWSTR *);
    typedef HRESULT (WINAPI *pfn_write_bstr)(IPropertyBag *, LPCWSTR, BSTR);
    pfn_read_str_alloc fnRSA = (pfn_read_str_alloc)GetProcAddress(shl, "SHPropertyBag_ReadStrAlloc");
    pfn_write_bstr fnWB = (pfn_write_bstr)GetProcAddress(shl, "SHPropertyBag_WriteBSTR");
    CHECK(fnRSA != NULL && fnWB != NULL, "SHPropertyBag_ReadStrAlloc/WriteBSTR exports");
    if (fnRSA && fnWB) {
        WCHAR *str = (WCHAR *)0x1;
        CHECK(fnRSA((IPropertyBag *)&bad_vtbl, L"k", &str) == E_INVALIDARG && str == NULL, "ReadStrAlloc bad vtbl");
        CHECK(fnRSA((IPropertyBag *)&trunc_obj, L"k", &str) == E_INVALIDARG, "ReadStrAlloc trunc vtbl");
        CHECK(fnWB((IPropertyBag *)&bad_vtbl, L"k", NULL) == E_INVALIDARG, "WriteBSTR bad vtbl");
        CHECK(fnWB((IPropertyBag *)&trunc_obj, L"k", NULL) == E_INVALIDARG, "WriteBSTR trunc vtbl");

        /* Guest bag returns corrupt VT_BSTR with unreadable bstrVal -> E_FAIL, no crash */
        void *bag_vt[5] = { NULL, NULL, NULL, (void *)badbag_read, (void *)badbag_write };
        BadBag corrupt_bstr_bag = { bag_vt, VT_BSTR, (void *)0x1234 };
        str = (WCHAR *)0x1;
        CHECK(fnRSA((IPropertyBag *)&corrupt_bstr_bag, L"k", &str) == E_FAIL && str == NULL,
              "ReadStrAlloc corrupt bstrVal");
        /* Sparse bag WriteBSTR succeeds */
        CHECK(fnWB((IPropertyBag *)&corrupt_bstr_bag, L"k", NULL) == S_OK, "WriteBSTR sparse bag");
    }

    /* 5. Stream::CopyTo (H11W-4) */
    typedef IStream *(WINAPI *pfn_mem_stm)(const BYTE *, UINT);
    pfn_mem_stm fnMemStm = (pfn_mem_stm)GetProcAddress(shl, "SHCreateMemStream");
    if (fnMemStm) {
        BYTE data[8] = { 9, 8, 7, 6, 5, 4, 3, 2 };
        IStream *ms = fnMemStm(data, sizeof(data));
        CHECK(ms != NULL, "SHCreateMemStream");
        if (ms) {
            ULARGE_INTEGER cb = { .QuadPart = 8 }, rd = { .QuadPart = 0 }, wr = { .QuadPart = 0 };
            CHECK(IStream_CopyTo(ms, (IStream *)0x1234, cb, &rd, &wr) == STG_E_INVALIDPOINTER, "MemStream::CopyTo bad dst ptr");
            CHECK(IStream_CopyTo(ms, (IStream *)&bad_vtbl, cb, &rd, &wr) == STG_E_INVALIDPOINTER, "MemStream::CopyTo bad vtbl");
            CHECK(IStream_CopyTo(ms, (IStream *)&trunc_obj, cb, &rd, &wr) == STG_E_INVALIDPOINTER, "MemStream::CopyTo trunc vtbl");
            void *sparse_vt[5] = { NULL, NULL, NULL, NULL, (void *)sparse_write };
            SparseStream ss = { sparse_vt, 0 };
            CHECK(IStream_CopyTo(ms, (IStream *)&ss, cb, &rd, &wr) == S_OK && ss.written == 8,
                  "MemStream::CopyTo sparse mock");
            IStream_Release(ms);
        }
    }

    /* 6. QISearch (H11W-4) */
    typedef HRESULT (WINAPI *pfn_qi_search)(void *, const QITAB *, REFIID, void **);
    pfn_qi_search fnQI = (pfn_qi_search)GetProcAddress(shl, "QISearch");
    if (fnQI) {
        void *out = (void *)0x1;
        QITAB bad_piid_tab[2] = { { (const IID *)0x1234, 0 }, { NULL, 0 } };
        QITAB good_tab[2] = { { &IID_IStream, 0 }, { NULL, 0 } };
        CHECK(fnQI(&bad_vtbl, good_tab, &IID_IStream, (void **)0x1234) == E_POINTER, "QISearch bad out");
        CHECK(fnQI(&bad_vtbl, good_tab, (REFIID)0x1234, &out) == E_INVALIDARG && out == NULL, "QISearch bad iid");
        CHECK(fnQI(&bad_vtbl, (const QITAB *)0x1234, &IID_IStream, &out) == E_INVALIDARG && out == NULL, "QISearch bad tab");
        CHECK(fnQI(&bad_vtbl, bad_piid_tab, &IID_IStream, &out) == E_INVALIDARG && out == NULL, "QISearch bad t->piid");
        CHECK(fnQI(&bad_vtbl, good_tab, &IID_IStream, &out) == E_INVALIDARG && out == NULL, "QISearch bad self vtbl");
        CHECK(fnQI(&bad_vtbl, good_tab, &IID_IUnknown, &out) == E_INVALIDARG && out == NULL, "QISearch bad self iunk");
        /* Sparse mock with only slot 1 AddRef succeeds */
        void *ar_vt[2] = { NULL, (void *)dummy_addref_rel };
        FakeObj ar_obj = { ar_vt };
        CHECK(fnQI(&ar_obj, good_tab, &IID_IStream, &out) == S_OK && out == &ar_obj, "QISearch sparse AddRef");
    }

    /* 7. SHGetObjectCompatFlags (H11W-4) */
    typedef DWORD (WINAPI *pfn_compat)(IUnknown *, const CLSID *);
    pfn_compat fnCompat = (pfn_compat)GetProcAddress(shl, "SHGetObjectCompatFlags");
    CHECK(fnCompat != NULL, "SHGetObjectCompatFlags export");
    if (fnCompat) {
        CHECK(fnCompat(NULL, (const CLSID *)0x1234) == 0, "SHGetObjectCompatFlags bad clsid");
        CHECK(fnCompat((IUnknown *)0x1234, NULL) == 0, "SHGetObjectCompatFlags bad obj");
        CHECK(fnCompat((IUnknown *)&bad_vtbl, NULL) == 0, "SHGetObjectCompatFlags bad obj vtbl");
        void *qi_vt[3] = { (void *)badqi_qi, (void *)dummy_addref_rel, (void *)dummy_addref_rel };
        BadQiObj bad_pers_qi = { qi_vt, &bad_vtbl };
        CHECK(fnCompat((IUnknown *)&bad_pers_qi, NULL) == 0, "SHGetObjectCompatFlags bad IPersist");
    }

    /* 8. SHPropertyBag_ReadStream (H11W-4) */
    typedef HRESULT (WINAPI *pfn_read_stm)(IPropertyBag *, LPCWSTR, IStream **);
    pfn_read_stm fnReadStm = (pfn_read_stm)GetProcAddress(shl, (LPCSTR)(ULONG_PTR)531);
    CHECK(fnReadStm != NULL, "SHPropertyBag_ReadStream ord 531");
    if (fnReadStm) {
        void *bag_vt[5] = { (void *)badqi_qi, (void *)dummy_addref_rel, (void *)dummy_addref_rel,
                            (void *)badbag_read, (void *)badbag_write };
        BadBag bad_unk_bag = { bag_vt, VT_UNKNOWN, &bad_vtbl };
        IStream *out_stm = (IStream *)0x1;
        CHECK(fnReadStm((IPropertyBag *)&bad_unk_bag, L"s", &out_stm) == E_FAIL && out_stm == NULL,
              "SHPropertyBag_ReadStream bad punkVal");
    }

    VirtualFree(page, 0, MEM_RELEASE);
}

/* ================================================================== H11W-5: Data-block lists */
typedef struct { DWORD size, sig; } DBH_t;

typedef struct {
    IStream iface;
    DBH_t *block2;
    int mode; /* 1: zero block2->size; 2: corrupt block2 to DB_CONTAINER size=8 */
    int calls;
} MutatingStream;

static HRESULT WINAPI ms_qi(IStream *self, REFIID riid, void **ppv) { (void)self; (void)riid; *ppv = NULL; return E_NOINTERFACE; }
static ULONG WINAPI ms_ar(IStream *self) { (void)self; return 1; }
static ULONG WINAPI ms_rel(IStream *self) { (void)self; return 1; }
static HRESULT WINAPI ms_read(IStream *self, void *pv, ULONG cb, ULONG *pcb) { (void)self; (void)pv; (void)cb; (void)pcb; return E_NOTIMPL; }
static HRESULT WINAPI ms_write(IStream *self, const void *pv, ULONG cb, ULONG *pcbWritten)
{
    MutatingStream *m = (MutatingStream *)self;
    (void)pv;
    m->calls++;
    if (m->calls == 1 && m->block2) {
        if (m->mode == 1) m->block2->size = 0;
        else if (m->mode == 2) { m->block2->size = 8; m->block2->sig = ~0u; }
    }
    if (pcbWritten) *pcbWritten = cb;
    return S_OK;
}
static IStreamVtbl g_ms_vtbl = { ms_qi, ms_ar, ms_rel, ms_read, ms_write, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL };

static void test_h11w5_data_blocks(HMODULE shl)
{
    typedef BOOL (WINAPI *pfn_add)(DBH_t **, const DBH_t *);
    typedef DBH_t *(WINAPI *pfn_find)(DBH_t *, DWORD);
    typedef BOOL (WINAPI *pfn_rem)(DBH_t **, DWORD);
    typedef void (WINAPI *pfn_free)(DBH_t *);
    typedef HRESULT (WINAPI *pfn_write)(IStream *, DBH_t *);
    pfn_add fnAdd = (pfn_add)GetProcAddress(shl, (LPCSTR)(ULONG_PTR)20);
    pfn_find fnFind = (pfn_find)GetProcAddress(shl, (LPCSTR)(ULONG_PTR)22);
    pfn_rem fnRem = (pfn_rem)GetProcAddress(shl, (LPCSTR)(ULONG_PTR)21);
    pfn_free fnFree = (pfn_free)GetProcAddress(shl, (LPCSTR)(ULONG_PTR)19);
    pfn_write fnWrite = (pfn_write)GetProcAddress(shl, (LPCSTR)(ULONG_PTR)17);
    CHECK(fnAdd && fnFind && fnRem && fnFree && fnWrite, "DataBlock exports");
    if (!fnAdd || !fnFind || !fnRem || !fnFree || !fnWrite) return;

    void *guard = NULL;
    BYTE *page = (BYTE *)alloc_guarded_page(&guard);
    CHECK(page != NULL, "alloc guarded page");
    if (!page) return;

    /* Case A: First block matches, trailing block is unreadable (causes underflow memmove on golden!) */
    DBH_t *bad_list = (DBH_t *)((BYTE *)guard - 12);
    bad_list->size = 12;
    bad_list->sig = 0x11111111u;
    /* Next block starts at guard (PAGE_NOACCESS)! */
    DBH_t *list_ptr = bad_list;
    CHECK(fnRem(&list_ptr, 0x11111111u) == FALSE && list_ptr == bad_list,
          "SHRemoveDataBlock corrupt tail must fail without underflow");
    CHECK(fnFind(bad_list, 0x22222222u) == NULL, "SHFindDataBlock corrupt tail");

    /* Case B: Malformed DB_CONTAINER with size == 8 right before PAGE_NOACCESS */
    DBH_t *bad_cont8 = (DBH_t *)((BYTE *)guard - 8);
    bad_cont8->size = 8;
    bad_cont8->sig = ~0u;
    CHECK(fnFind(bad_cont8, 0x33333333u) == NULL, "SHFindDataBlock container size=8");
    list_ptr = bad_cont8;
    CHECK(fnRem(&list_ptr, 0x33333333u) == FALSE, "SHRemoveDataBlock container size=8");

    /* Case C: Malformed DB_CONTAINER with inner_sz > outer_sz - 8 */
    BYTE cont_buf[24] = { 0 };
    DBH_t *c_outer = (DBH_t *)cont_buf;
    DBH_t *c_inner = (DBH_t *)(cont_buf + 8);
    c_outer->size = 16;
    c_outer->sig = ~0u;
    c_inner->size = 0x10000;
    c_inner->sig = 0x44444444u;
    *(DWORD *)(cont_buf + 16) = 0;
    CHECK(fnFind(c_outer, 0x44444444u) == NULL, "SHFindDataBlock inner_sz OOB");
    list_ptr = c_outer;
    CHECK(fnRem(&list_ptr, 0x44444444u) == FALSE, "SHRemoveDataBlock inner_sz OOB");

    IStream *stm = NULL;
    typedef IStream *(WINAPI *pfn_mem_stm)(const BYTE *, UINT);
    pfn_mem_stm fnMemStm = (pfn_mem_stm)GetProcAddress(shl, "SHCreateMemStream");
    if (fnMemStm) stm = fnMemStm(NULL, 0);
    if (stm) {
        CHECK(fnWrite(stm, c_outer) == E_INVALIDARG, "SHWriteDataBlockList inner_sz OOB");
        CHECK(fnWrite(stm, bad_list) == E_INVALIDARG, "SHWriteDataBlockList corrupt tail");
    }

    /* Case D: Valid aligned + odd-sized container items still work */
    DBH_t *valid = NULL;
    struct { DWORD size, sig; BYTE data[5]; } odd_item = { 13, 0x55555555u, { 1, 2, 3, 4, 5 } };
    struct { DWORD size, sig; DWORD val; } even_item = { 12, 0x66666666u, 0xABCD1234u };
    CHECK(fnAdd(&valid, (const DBH_t *)&odd_item) == TRUE, "SHAddDataBlock odd");
    CHECK(fnAdd(&valid, (const DBH_t *)&even_item) == TRUE, "SHAddDataBlock even");
    DBH_t *f1 = fnFind(valid, 0x55555555u);
    DBH_t *f2 = fnFind(valid, 0x66666666u);
    CHECK(f1 != NULL && f1->size == 13 && f2 != NULL && f2->size == 12, "SHFindDataBlock valid");
    if (stm) {
        CHECK(fnWrite(stm, valid) == S_OK, "SHWriteDataBlockList valid");
        IStream_Release(stm);
    }
    CHECK(fnRem(&valid, 0x55555555u) == TRUE && valid != NULL, "SHRemoveDataBlock odd");
    CHECK(fnFind(valid, 0x55555555u) == NULL && fnFind(valid, 0x66666666u) != NULL, "remaining item");
    CHECK(fnRem(&valid, 0x66666666u) == TRUE && valid == NULL, "SHRemoveDataBlock last frees");
    fnFree(valid);

    /* Review #2 regression: SHWriteDataBlockList TOCTOU when guest s->Write mutates next block */
    {
        BYTE mut_buf[28] = { 0 };
        DBH_t *b1 = (DBH_t *)(mut_buf + 0);
        DBH_t *b2 = (DBH_t *)(mut_buf + 12);
        b1->size = 12; b1->sig = 0x11111111u;
        b2->size = 12; b2->sig = 0x22222222u;
        *(DWORD *)(mut_buf + 24) = 0;
        MutatingStream ms1 = { { &g_ms_vtbl }, b2, 1, 0 };
        CHECK(fnWrite(&ms1.iface, b1) == E_INVALIDARG && ms1.calls == 1,
              "SHWriteDataBlockList TOCTOU zero-size block2 calls=%d", ms1.calls);

        b2->size = 12; b2->sig = 0x22222222u;
        MutatingStream ms2 = { { &g_ms_vtbl }, b2, 2, 0 };
        CHECK(fnWrite(&ms2.iface, b1) == E_INVALIDARG && ms2.calls == 1,
              "SHWriteDataBlockList TOCTOU bad-container block2 calls=%d", ms2.calls);
    }

    VirtualFree(page, 0, MEM_RELEASE);
}

/* ================================================================== H11W-12: SHCreateThread & ProcessRef */
static volatile LONG g_proc_ran = 0;

static DWORD WINAPI exit_in_sync_cb(void *arg)
{
    (void)arg;
    ExitThread(0);
    return 0;
}

static DWORD WINAPI never_run_proc(void *arg)
{
    (void)arg;
    InterlockedIncrement(&g_proc_ran);
    return 0;
}

typedef struct {
    IUnknown iface;
    LONG refs;
    HANDLE ev_entered;
    HANDLE ev_proceed;
    void (WINAPI *pSetProc)(IUnknown *);
    int reenter_set_null;
} ProcRefObj;

static HRESULT WINAPI pr_qi(IUnknown *self, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown)) { *ppv = self; InterlockedIncrement(&((ProcRefObj *)self)->refs); return S_OK; }
    *ppv = NULL;
    return E_NOINTERFACE;
}

static ULONG WINAPI pr_addref(IUnknown *self)
{
    ProcRefObj *o = (ProcRefObj *)self;
    if (o->reenter_set_null && o->pSetProc) {
        o->reenter_set_null = 0;
        o->pSetProc(NULL);
    }
    if (o->ev_entered) SetEvent(o->ev_entered);
    if (o->ev_proceed) WaitForSingleObject(o->ev_proceed, 5000);
    return (ULONG)InterlockedIncrement(&o->refs);
}

static ULONG WINAPI pr_release(IUnknown *self)
{
    return (ULONG)InterlockedDecrement(&((ProcRefObj *)self)->refs);
}

static IUnknownVtbl g_pr_vtbl = { pr_qi, pr_addref, pr_release };

typedef struct {
    HRESULT (WINAPI *pGetProc)(IUnknown **);
    HRESULT hr;
    IUnknown *out;
} GetProcCtx;

static DWORD WINAPI get_proc_thread(void *arg)
{
    GetProcCtx *c = (GetProcCtx *)arg;
    c->hr = c->pGetProc(&c->out);
    return 0;
}

typedef struct {
    void (WINAPI *pSetProc)(IUnknown *);
    volatile LONG done;
} SetNullCtx;

static DWORD WINAPI set_null_thread(void *arg)
{
    SetNullCtx *c = (SetNullCtx *)arg;
    c->pSetProc(NULL);
    InterlockedExchange(&c->done, 1);
    return 0;
}

static void test_h11w12_thread_and_procref(HMODULE shl)
{
    typedef BOOL (WINAPI *pfn_create_th)(LPTHREAD_START_ROUTINE, void *, DWORD, LPTHREAD_START_ROUTINE);
    typedef HRESULT (WINAPI *pfn_set_tref)(IUnknown *);
    typedef HRESULT (WINAPI *pfn_get_tref)(IUnknown **);
    typedef HRESULT (WINAPI *pfn_rel_tref)(void);
    pfn_create_th fnCreateTh = (pfn_create_th)GetProcAddress(shl, "SHCreateThread");
    pfn_set_tref fnSetTRef = (pfn_set_tref)GetProcAddress(shl, "SHSetThreadRef");
    pfn_get_tref fnGetTRef = (pfn_get_tref)GetProcAddress(shl, "SHGetThreadRef");
    pfn_rel_tref fnRelTRef = (pfn_rel_tref)GetProcAddress(shl, "SHReleaseThreadRef");
    HMODULE shc = LoadLibraryA("shcore.dll");
    void (WINAPI *pSetProc)(IUnknown *) = shc ? (void (WINAPI *)(IUnknown *))GetProcAddress(shc, "SetProcessReference") : NULL;
    HRESULT (WINAPI *pGetProc)(IUnknown **) = shc ? (HRESULT (WINAPI *)(IUnknown **))GetProcAddress(shc, "GetProcessReference") : NULL;
    CHECK(fnCreateTh && fnSetTRef && fnGetTRef && fnRelTRef && pSetProc && pGetProc, "thread/procref exports");
    if (!fnCreateTh || !pSetProc || !pGetProc) return;

    /* 1. SHCreateThread must NOT hang when sync callback calls ExitThread(0) */
    g_proc_ran = 0;
    BOOL ok = fnCreateTh(never_run_proc, NULL, 0, exit_in_sync_cb);
    CHECK(ok == TRUE && g_proc_ran == 0, "SHCreateThread sync ExitThread ok=%d ran=%ld", ok, g_proc_ran);

    /* 2. SetProcessReference(NULL) waits for in-flight GetProcessReference AddRef before returning */
    ProcRefObj *pr = (ProcRefObj *)VirtualAlloc(NULL, 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(pr != NULL, "alloc ProcRefObj");
    if (pr) {
        pr->iface.lpVtbl = &g_pr_vtbl;
        pr->refs = 1;
        pr->ev_entered = CreateEventA(NULL, TRUE, FALSE, NULL);
        pr->ev_proceed = CreateEventA(NULL, TRUE, FALSE, NULL);
        pr->pSetProc = pSetProc;
        pr->reenter_set_null = 0;

        pSetProc(&pr->iface);
        CHECK(pr->refs == 1, "SetProcessReference must not AddRef");

        GetProcCtx gctx = { pGetProc, E_UNEXPECTED, NULL };
        HANDLE th_get = CreateThread(NULL, 0, get_proc_thread, &gctx, 0, NULL);
        CHECK(th_get && WaitForSingleObject(pr->ev_entered, 5000) == WAIT_OBJECT_0, "reader entered AddRef");

        SetNullCtx sctx = { pSetProc, 0 };
        HANDLE th_set = CreateThread(NULL, 0, set_null_thread, &sctx, 0, NULL);
        CHECK(th_set != NULL, "spawn SetProcessReference(NULL)");
        /* Give setter a brief moment to block on the active reader */
        Sleep(20);
        CHECK(InterlockedCompareExchange(&sctx.done, 0, 0) == 0,
              "SetProcessReference(NULL) must wait while GetProcessReference AddRef is active");

        /* Let AddRef finish -> both reader and setter complete cleanly */
        SetEvent(pr->ev_proceed);
        CHECK(WaitForSingleObject(th_set, 5000) == WAIT_OBJECT_0 && sctx.done == 1, "setter drained");
        CHECK(WaitForSingleObject(th_get, 5000) == WAIT_OBJECT_0 && gctx.hr == S_OK && gctx.out == &pr->iface,
              "reader got ref hr=0x%lx", (unsigned long)gctx.hr);
        CloseHandle(th_set);
        CloseHandle(th_get);

        /* Re-entrant SetProcessReference(NULL) inside AddRef must NOT deadlock */
        HANDLE h_ent = pr->ev_entered, h_pro = pr->ev_proceed;
        pr->ev_entered = NULL;
        pr->ev_proceed = NULL;
        pr->reenter_set_null = 1;
        pSetProc(&pr->iface);
        IUnknown *u = NULL;
        CHECK(pGetProc(&u) == S_OK && u == &pr->iface, "re-entrant SetProcessReference(NULL) inside AddRef");
        IUnknown *u2 = (IUnknown *)0x1;
        CHECK(pGetProc(&u2) == E_FAIL && u2 == NULL, "cleared by re-entrant call");

        CloseHandle(h_ent);
        CloseHandle(h_pro);
        VirtualFree(pr, 0, MEM_RELEASE);
    }

    /* 3. Bad/unprobed COM refs in ProcessReference / ThreadRef / IShellFolder_EnumObjects */
    FakeObj bad_vtbl = { (void *)0x1234 };
    pSetProc((IUnknown *)&bad_vtbl);
    IUnknown *u = (IUnknown *)0x1;
    CHECK(pGetProc(&u) == E_FAIL && u == NULL, "GetProcessReference bad vtbl");
    pSetProc(NULL);

    fnSetTRef((IUnknown *)&bad_vtbl);
    u = (IUnknown *)0x1;
    CHECK(fnGetTRef(&u) == E_NOINTERFACE && u == NULL, "SHGetThreadRef bad vtbl");
    CHECK(fnRelTRef() == S_OK, "SHReleaseThreadRef bad vtbl no crash");
    fnSetTRef(NULL);

    typedef HRESULT (WINAPI *pfn_enum_obj)(void *, HWND, DWORD, void **);
    pfn_enum_obj fnEnumObj = (pfn_enum_obj)GetProcAddress(shl, (LPCSTR)(ULONG_PTR)404);
    if (fnEnumObj) {
        void *bad_slot_vt[5] = { (void *)badqi_qi, (void *)dummy_addref_rel, (void *)dummy_addref_rel,
                                 (void *)dummy_addref_rel, (void *)0x1234 };
        FakeObj bad_sf = { bad_slot_vt };
        void *pe = NULL;
        CHECK(fnEnumObj(&bad_sf, NULL, 0, &pe) == E_INVALIDARG, "IShellFolder_EnumObjects bad vt[4]");
    }
}

int main(void)
{
    HMODULE shl = LoadLibraryA("shlwapi.dll");
    CHECK(shl != NULL, "load shlwapi.dll");
    if (shl) {
        test_h11w1_wrapper_stream(shl);
        test_h11w2_property_bag(shl);
        test_h11w3_and_h11w4_com_probes(shl);
        test_h11w5_data_blocks(shl);
        test_h11w12_thread_and_procref(shl);
    }
    if (g_fails == 0) {
        printf("TEST_H11_W1B_SHLWAPI_1440 OK\n");
        return 0;
    }
    printf("TEST_H11_W1B_SHLWAPI_1440 FAILED (%d)\n", g_fails);
    return 1;
}
