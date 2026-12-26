/*
 * test_h16_winrt_1440.c — Dual-arch regression tests for Hunt-16 WinRT/OLE/TypeLib Siblings:
 *   - SIB-H16CB-12, SIB-H16IO-20: windows_storage.cpp, winrt_net.cpp, coremessaging.cpp
 *   - SIB-H16CB-13, SIB-H16IO-21, SIB-H16IO-12: winrt_classes_ext.cpp
 *   - SIB-H16CB-15, SIB-H16CB2-14: ole32_propset.cpp, oleaut32_ext.cpp
 *   - SIB-H16CB-31: oleaut32_var.cpp (ResolvedVar SEH unwind leak in VarCat/VarAdd)
 *   - SIB-H16IO-17: oleaut32_typelib.cpp (GetDocumentation, DispCallFunc post-AppCall raw I/O)
 */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <olectl.h>
#include <ocidl.h>
#include <shobjidl.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_fails;
#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        g_fails++; \
        printf("FAIL [test_h16_winrt_1440:%d]: ", __LINE__); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        fflush(stdout); \
    } \
} while (0)

static const DWORD kTestSehCode = 0xE0164488UL;
static jmp_buf g_seh_jmp;
static volatile LONG g_seh_armed = 0;

static LONG CALLBACK test_seh_veh(EXCEPTION_POINTERS *ep)
{
    if (g_seh_armed && ep->ExceptionRecord->ExceptionCode == kTestSehCode) {
        g_seh_armed = 0;
        longjmp(g_seh_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void *alloc_guard_page(void)
{
    return VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
}
static void protect_noaccess(void *p)
{
    DWORD old = 0;
    VirtualProtect(p, 4096, PAGE_NOACCESS, &old);
}
static void protect_rw(void *p)
{
    DWORD old = 0;
    VirtualProtect(p, 4096, PAGE_READWRITE, &old);
}

static int ptr_is_guest_rw(const void *p)
{
    if (!p) return 0;
#ifndef _WIN64
    if ((uintptr_t)p > 0x7FFEFFFFu) return 0;
#endif
    MEMORY_BASIC_INFORMATION mbi;
    memset(&mbi, 0, sizeof(mbi));
    if (VirtualQuery(p, &mbi, sizeof(mbi)) == 0) return 0;
    if (mbi.State != MEM_COMMIT) return 0;
    /* Must NOT be host .rodata (PAGE_READONLY) — guest heap is PAGE_READWRITE */
    if ((mbi.Protect & 0xFFu) != PAGE_READWRITE) return 0;
    return 1;
}

/* =========================================================================
 * WinRT APIs from combase.dll
 * ========================================================================= */
typedef void *HSTRING_;
typedef struct { int64_t value; } EventRegTok;

typedef HRESULT (WINAPI *PFN_WindowsCreateString)(LPCWSTR, UINT32, HSTRING_ *);
typedef HRESULT (WINAPI *PFN_WindowsDeleteString)(HSTRING_);
typedef HRESULT (WINAPI *PFN_RoInitialize)(int);
typedef void    (WINAPI *PFN_RoUninitialize)(void);
typedef HRESULT (WINAPI *PFN_RoGetActivationFactory)(HSTRING_, REFIID, void **);
typedef HRESULT (WINAPI *PFN_RoActivateInstance)(HSTRING_, void **);

static PFN_WindowsCreateString fnWcs;
static PFN_WindowsDeleteString fnWds;
static PFN_RoGetActivationFactory fnRoGet;
static PFN_RoActivateInstance fnRoAct;

/* =========================================================================
 * Generic Mock COM object (supports QI/AddRef/Release + extra slots)
 * ========================================================================= */
typedef struct MockObj MockObj;
typedef struct {
    HRESULT (WINAPI *QI)(MockObj *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(MockObj *);
    ULONG   (WINAPI *Release)(MockObj *);
    HRESULT (WINAPI *Slot3)(MockObj *, void *, void *, void *, void *);
    HRESULT (WINAPI *Slot4)(MockObj *, void *, void *, void *, void *);
    HRESULT (WINAPI *Slot5)(MockObj *, void *, void *, void *, void *);
    HRESULT (WINAPI *Slot6)(MockObj *, void *, void *, void *, void *);
    HRESULT (WINAPI *Slot7)(MockObj *, void *, void *, void *, void *);
    HRESULT (WINAPI *Slot8)(MockObj *, void *, void *, void *, void *);
    HRESULT (WINAPI *Slot9)(MockObj *, void *, void *, void *, void *);
    HRESULT (WINAPI *Slot10)(MockObj *, void *, void *, void *, void *);
    HRESULT (WINAPI *Slot11)(MockObj *, void *, void *, void *, void *);
    HRESULT (WINAPI *Slot12)(MockObj *, void *, void *, void *, void *);
    HRESULT (WINAPI *Slot13)(MockObj *, void *, void *, void *, void *);
    HRESULT (WINAPI *Slot14)(MockObj *, void *, void *, void *, void *);
    HRESULT (WINAPI *Slot15)(MockObj *, void *, void *, void *, void *);
    HRESULT (WINAPI *Slot16)(MockObj *, void *, void *, void *, void *);
    HRESULT (WINAPI *Slot17)(MockObj *, void *, void *, void *, void *);
} MockVtbl;

struct MockObj {
    MockVtbl *lpVtbl;
    LONG refs;
    IUnknown *drop_on_addref;
    void *protect_on_addref;
    int throw_on_addref;
    int addref_calls;
    int invoke_calls;
    void *protect_on_slot3;
    void *protect_on_slot6;
    void *protect_on_slot12;
    void *protect_on_slot16;
    IUnknown *drop_on_slot12;
    HSTRING_ str_to_return;
    GUID qi_match;
    int qi_has_match;
    int qi_always_self;
    void *protect_on_qi;
    ICreateTypeInfo2 *reenter_align_on_release;
    int reenter_align_done;
};

static HRESULT WINAPI mock_qi(MockObj *self, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (self->protect_on_qi) {
        void *pg = self->protect_on_qi;
        self->protect_on_qi = NULL;
        protect_noaccess(pg);
    }
    if (self->qi_always_self || IsEqualGUID(riid, &IID_IUnknown) ||
        (self->qi_has_match && IsEqualGUID(riid, &self->qi_match))) {
        self->lpVtbl->AddRef(self);
        *out = self;
        return S_OK;
    }
    return E_NOINTERFACE;
}

static ULONG WINAPI mock_addref(MockObj *self)
{
    LONG r = InterlockedIncrement(&self->refs);
    self->addref_calls++;
    if (self->drop_on_addref) {
        IUnknown *d = self->drop_on_addref;
        self->drop_on_addref = NULL;
        IUnknown_Release(d);
    }
    if (self->protect_on_addref) {
        void *pg = self->protect_on_addref;
        self->protect_on_addref = NULL;
        protect_noaccess(pg);
    }
    if (self->throw_on_addref) {
        self->throw_on_addref = 0;
        RaiseException(kTestSehCode, 0, 0, NULL);
    }
    return (ULONG)r;
}

static ULONG WINAPI mock_release(MockObj *self)
{
    LONG r = InterlockedDecrement(&self->refs);
    if (self->reenter_align_on_release) {
        ICreateTypeInfo2 *ti = self->reenter_align_on_release;
        self->reenter_align_on_release = NULL;
        HRESULT hr = ICreateTypeInfo2_SetAlignment(ti, 4);
        if (SUCCEEDED(hr)) self->reenter_align_done = 1;
    }
    return (ULONG)r;
}

static HRESULT WINAPI mock_slot3_invoke(MockObj *self, void *a, void *b, void *c, void *d)
{
    (void)a; (void)b; (void)c; (void)d;
    self->invoke_calls++;
    if (self->protect_on_slot3) {
        void *pg = self->protect_on_slot3;
        self->protect_on_slot3 = NULL;
        protect_noaccess(pg);
    }
    return S_OK;
}

static HRESULT WINAPI mock_slot6(MockObj *self, void *a, void *b, void *c, void *d)
{
    (void)b; (void)c; (void)d;
    if (self->protect_on_slot6) {
        void *pg = self->protect_on_slot6;
        self->protect_on_slot6 = NULL;
        protect_noaccess(pg);
    }
    if (self->str_to_return && a && fnWcs) {
        HSTRING_ dup = NULL;
        fnWcs(L"file:///C:/test.txt", 19, &dup);
        *(HSTRING_ *)a = dup;
        return S_OK;
    }
    return S_OK;
}

static HRESULT WINAPI mock_slot12(MockObj *self, void *a, void *b, void *c, void *d)
{
    (void)b; (void)c; (void)d;
    if (self->drop_on_slot12) {
        IUnknown *dr = self->drop_on_slot12;
        self->drop_on_slot12 = NULL;
        IUnknown_Release(dr);
    }
    if (self->protect_on_slot12) {
        void *pg = self->protect_on_slot12;
        self->protect_on_slot12 = NULL;
        protect_noaccess(pg);
    }
    if (self->str_to_return && a && fnWcs) {
        HSTRING_ dup = NULL;
        fnWcs(L"C:\\test.txt", 11, &dup);
        *(HSTRING_ *)a = dup;
        return S_OK;
    }
    if (a) *(void **)a = NULL;
    return E_FAIL;
}

static HRESULT WINAPI mock_slot16(MockObj *self, void *a, void *b, void *c, void *d)
{
    (void)b; (void)c; (void)d;
    if (self->protect_on_slot16) {
        void *pg = self->protect_on_slot16;
        self->protect_on_slot16 = NULL;
        protect_noaccess(pg);
    }
    if (self->str_to_return && a && fnWcs) {
        HSTRING_ dup = NULL;
        fnWcs(L"file:///C:/pkg.msix", 19, &dup);
        *(HSTRING_ *)a = dup;
        return S_OK;
    }
    return E_FAIL;
}

static HRESULT WINAPI mock_stub(MockObj *self, void *a, void *b, void *c, void *d)
{
    (void)self; (void)a; (void)b; (void)c; (void)d;
    return S_OK;
}

static MockVtbl g_mock_vtbl = {
    mock_qi, mock_addref, mock_release,
    mock_slot3_invoke, mock_stub, mock_stub, mock_slot6,
    mock_stub, mock_stub, mock_stub, mock_stub,
    mock_stub, mock_slot12, mock_stub, mock_stub,
    mock_stub, mock_slot16, mock_stub
};

static void init_mock(MockObj *m)
{
    memset(m, 0, sizeof(*m));
    m->lpVtbl = &g_mock_vtbl;
    m->refs = 1;
}

/* =========================================================================
 * 1. windows_storage.cpp (SIB-H16CB-12, SIB-H16IO-20)
 * ========================================================================= */
typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void *iids, *name, *trust;
    HRESULT (WINAPI *put_Completed)(void *, void *);
    HRESULT (WINAPI *get_Completed)(void *, void **);
    HRESULT (WINAPI *GetResults)(void *, void **);
} AsyncOpVtbl;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void *iids, *name, *trust;
    HRESULT (WINAPI *OpenReadAsync)(void *, void **);
} RasRefVtbl;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void *iids, *name, *trust;
    HRESULT (WINAPI *CreateFromFile)(void *, void *, void **);
    HRESULT (WINAPI *CreateFromUri)(void *, void *, void **);
    HRESULT (WINAPI *CreateFromStream)(void *, void *, void **);
} RasRefStaticsVtbl;

/* Minimal mock IShellLinkW for SerializeLinkToText */
typedef struct MockLink MockLink;
typedef struct {
    HRESULT (WINAPI *QI)(MockLink *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(MockLink *);
    ULONG   (WINAPI *Release)(MockLink *);
    HRESULT (WINAPI *GetPath)(MockLink *, LPWSTR, int, WIN32_FIND_DATAW *, DWORD);
    void *s4, *s5, *s6, *s7, *s8, *s9;
    HRESULT (WINAPI *GetArguments)(MockLink *, LPWSTR, int);
} MockLinkVtbl;
struct MockLink {
    MockLinkVtbl *lpVtbl;
    LONG refs;
    void *protect_on_getpath;
};
static HRESULT WINAPI ml_qi(MockLink *s, REFIID r, void **o)
{
    (void)r; *o = s; InterlockedIncrement(&s->refs); return S_OK;
}
static ULONG WINAPI ml_ar(MockLink *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI ml_rl(MockLink *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI ml_gp(MockLink *s, LPWSTR p, int n, WIN32_FIND_DATAW *fd, DWORD fl)
{
    (void)fd; (void)fl;
    if (p && n > 6) lstrcpyW(p, L"C:\\a");
    if (s->protect_on_getpath) {
        void *pg = s->protect_on_getpath;
        s->protect_on_getpath = NULL;
        protect_noaccess(pg);
    }
    return S_OK;
}
static HRESULT WINAPI ml_ga(MockLink *s, LPWSTR p, int n)
{
    (void)s;
    if (p && n > 2) lstrcpyW(p, L"x");
    return S_OK;
}
static MockLinkVtbl g_ml_vtbl = { ml_qi, ml_ar, ml_rl, ml_gp, NULL, NULL, NULL, NULL, NULL, NULL, ml_ga };

/* Minimal mock IEnumIDList for EnumShellItemsFromEnumFullIdList / Clone */
typedef struct MockEnumId MockEnumId;
typedef struct {
    HRESULT (WINAPI *QI)(MockEnumId *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(MockEnumId *);
    ULONG   (WINAPI *Release)(MockEnumId *);
    HRESULT (WINAPI *Next)(MockEnumId *, ULONG, void **, ULONG *);
    HRESULT (WINAPI *Skip)(MockEnumId *, ULONG);
    HRESULT (WINAPI *Reset)(MockEnumId *);
    HRESULT (WINAPI *Clone)(MockEnumId *, void **);
} MockEnumIdVtbl;
struct MockEnumId {
    MockEnumIdVtbl *lpVtbl;
    LONG refs;
    void *protect_on_addref;
    void *protect_on_clone;
};
static HRESULT WINAPI mei_qi(MockEnumId *s, REFIID r, void **o)
{
    (void)r; *o = s; InterlockedIncrement(&s->refs); return S_OK;
}
static ULONG WINAPI mei_ar(MockEnumId *s)
{
    if (s->protect_on_addref) {
        void *pg = s->protect_on_addref;
        s->protect_on_addref = NULL;
        protect_noaccess(pg);
    }
    return (ULONG)InterlockedIncrement(&s->refs);
}
static ULONG WINAPI mei_rl(MockEnumId *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI mei_next(MockEnumId *s, ULONG c, void **rg, ULONG *f)
{
    (void)s; (void)c; (void)rg;
    if (f) *f = 0;
    return S_FALSE;
}
static HRESULT WINAPI mei_skip(MockEnumId *s, ULONG c) { (void)s; (void)c; return S_OK; }
static HRESULT WINAPI mei_reset(MockEnumId *s) { (void)s; return S_OK; }
static HRESULT WINAPI mei_clone(MockEnumId *s, void **out)
{
    if (s->protect_on_clone) {
        void *pg = s->protect_on_clone;
        s->protect_on_clone = NULL;
        protect_noaccess(pg);
    }
    InterlockedIncrement(&s->refs);
    *out = s;
    return S_OK;
}
static MockEnumIdVtbl g_mei_vtbl = { mei_qi, mei_ar, mei_rl, mei_next, mei_skip, mei_reset, mei_clone };

static void test_windows_storage(void *page)
{
    if (fnRoGet && fnWcs && fnWds) {
        static const GUID IID_IRasRefStatics = { 0x857309dc, 0x3fbf, 0x4e7d, { 0x98, 0x6f, 0xef, 0x3b, 0x1a, 0x07, 0xa9, 0x64 } };
        static const GUID IID_IStorageItem   = { 0x4207a996, 0xca2f, 0x42f7, { 0xbd, 0xe8, 0x8b, 0x10, 0x45, 0x7a, 0x7f, 0x30 } };
        static const GUID IID_IUriRuntime    = { 0x9e365e57, 0x48b2, 0x4160, { 0x95, 0x6f, 0xc7, 0x38, 0x51, 0x20, 0xbb, 0xfc } };
        static const GUID IID_IRas           = { 0x905a0fe1, 0xbc53, 0x11df, { 0x8c, 0x49, 0x00, 0x1e, 0x4f, 0xc6, 0x86, 0xda } };
        HSTRING_ cls = NULL;
        fnWcs(L"Windows.Storage.Streams.RandomAccessStreamReference", 51, &cls);
        struct { RasRefStaticsVtbl *lpVtbl; } *fac = NULL;
        HRESULT hr = fnRoGet(cls, &IID_IRasRefStatics, (void **)&fac);
        CHECK(SUCCEEDED(hr) && fac != NULL, "WS: RoGetActivationFactory RasRef ok (hr=0x%lx)", (unsigned long)hr);
        if (fac) {
            /* 1a. CreateFromFile post-AppCall unmapped *out -> E_POINTER */
            MockObj mf;
            init_mock(&mf);
            mf.qi_has_match = 1; mf.qi_match = IID_IStorageItem;
            mf.str_to_return = (HSTRING_)1;
            mf.protect_on_slot12 = page;
            protect_rw(page);
            hr = fac->lpVtbl->CreateFromFile(fac, &mf, (void **)page);
            protect_rw(page);
            CHECK(hr == E_POINTER && mf.protect_on_slot12 == NULL,
                  "WS: CreateFromFile unmapped out -> E_POINTER (hr=0x%lx)", (unsigned long)hr);

            /* 1b. CreateFromUri post-AppCall unmapped *out -> E_POINTER */
            MockObj mu;
            init_mock(&mu);
            mu.qi_has_match = 1; mu.qi_match = IID_IUriRuntime;
            mu.str_to_return = (HSTRING_)1;
            mu.protect_on_slot6 = page;
            protect_rw(page);
            hr = fac->lpVtbl->CreateFromUri(fac, &mu, (void **)page);
            protect_rw(page);
            CHECK(hr == E_POINTER && mu.protect_on_slot6 == NULL,
                  "WS: CreateFromUri unmapped out -> E_POINTER (hr=0x%lx)", (unsigned long)hr);

            /* 1c. CreateFromStream + OpenReadAsync SelfPin + unmapped *op -> E_POINTER */
            MockObj mras;
            init_mock(&mras);
            mras.qi_has_match = 1; mras.qi_match = IID_IRas;
            struct { RasRefVtbl *lpVtbl; } *ref_obj = NULL;
            hr = fac->lpVtbl->CreateFromStream(fac, &mras, (void **)&ref_obj);
            CHECK(SUCCEEDED(hr) && ref_obj != NULL, "WS: CreateFromStream ok (hr=0x%lx)", (unsigned long)hr);
            if (ref_obj) {
                protect_rw(page);
                mras.drop_on_slot12 = (IUnknown *)ref_obj;
                mras.protect_on_slot12 = page;
                hr = ref_obj->lpVtbl->OpenReadAsync(ref_obj, (void **)page);
                protect_rw(page);
                CHECK(hr == E_POINTER && mras.drop_on_slot12 == NULL && mras.protect_on_slot12 == NULL,
                      "WS: OpenReadAsync SelfPin + unmapped op -> E_POINTER (hr=0x%lx)", (unsigned long)hr);
            }

            /* 1d. CompletedOpenReadOp::put_Completed SelfPin + get_Completed unmapped *h */
            ref_obj = NULL;
            init_mock(&mras);
            mras.qi_has_match = 1; mras.qi_match = IID_IRas;
            if (SUCCEEDED(fac->lpVtbl->CreateFromStream(fac, &mras, (void **)&ref_obj)) && ref_obj) {
                struct { AsyncOpVtbl *lpVtbl; } *op = NULL;
                hr = ref_obj->lpVtbl->OpenReadAsync(ref_obj, (void **)&op);
                ref_obj->lpVtbl->Release(ref_obj);
                CHECK(SUCCEEDED(hr) && op != NULL, "WS: OpenReadAsync normal ok (hr=0x%lx)", (unsigned long)hr);
                if (op) {
                    /* First test get_Completed unmapped *h on a live op */
                    MockObj h1;
                    init_mock(&h1);
                    hr = op->lpVtbl->put_Completed(op, &h1);
                    CHECK(hr == S_OK && h1.invoke_calls == 1, "WS: put_Completed normal ok");
                    LONG refs_before = h1.refs;
                    protect_rw(page);
                    h1.protect_on_addref = page;
                    hr = op->lpVtbl->get_Completed(op, (void **)page);
                    protect_rw(page);
                    CHECK(hr == E_POINTER && h1.refs == refs_before,
                          "WS: get_Completed unmapped out -> E_POINTER, balanced refs (hr=0x%lx refs=%ld/%ld)",
                          (unsigned long)hr, (long)h1.refs, (long)refs_before);
                    op->lpVtbl->Release(op);
                }
            }
            /* Fresh op for put_Completed SelfPin test (drop last external ref in handler->AddRef!) */
            ref_obj = NULL;
            init_mock(&mras);
            mras.qi_has_match = 1; mras.qi_match = IID_IRas;
            if (SUCCEEDED(fac->lpVtbl->CreateFromStream(fac, &mras, (void **)&ref_obj)) && ref_obj) {
                struct { AsyncOpVtbl *lpVtbl; } *op = NULL;
                if (SUCCEEDED(ref_obj->lpVtbl->OpenReadAsync(ref_obj, (void **)&op)) && op) {
                    MockObj h2;
                    init_mock(&h2);
                    h2.drop_on_addref = (IUnknown *)op;
                    hr = op->lpVtbl->put_Completed(op, &h2);
                    CHECK(hr == S_OK && h2.drop_on_addref == NULL && h2.refs == 1,
                          "WS: CompletedOpenReadOp::put_Completed SelfPin (hr=0x%lx refs=%ld)",
                          (unsigned long)hr, (long)h2.refs);
                }
                ref_obj->lpVtbl->Release(ref_obj);
            }
            fac->lpVtbl->Release(fac);
        }
        fnWds(cls);
    }

    /* 1e. windows.storage.dll: SerializeLinkToText & EnumShellItemsFromEnumFullIdList */
    HMODULE hWs = LoadLibraryW(L"windows.storage.dll");
    if (hWs) {
        typedef HRESULT (WINAPI *PFN_SerLink)(IUnknown *, LPWSTR *);
        typedef HRESULT (WINAPI *PFN_EnumFromId)(void *, REFIID, void **);
        PFN_SerLink fnSer = (PFN_SerLink)GetProcAddress(hWs, "SerializeLinkToText");
        PFN_EnumFromId fnEn = (PFN_EnumFromId)GetProcAddress(hWs, "EnumShellItemsFromEnumFullIdList");
        if (fnSer) {
            MockLink ml = { &g_ml_vtbl, 1, page };
            protect_rw(page);
            HRESULT hr = fnSer((IUnknown *)&ml, (LPWSTR *)page);
            protect_rw(page);
            CHECK(hr == E_POINTER && ml.protect_on_getpath == NULL,
                  "WS: SerializeLinkToText unmapped out -> E_POINTER (hr=0x%lx)", (unsigned long)hr);
        }
        if (fnEn) {
            static const GUID IID_IEnumShellItems_ = { 0x70629033, 0xe363, 0x4a28, { 0xa5, 0x67, 0x0d, 0xb7, 0x80, 0x06, 0xe6, 0xd7 } };
            MockEnumId mei = { &g_mei_vtbl, 1, page, NULL };
            protect_rw(page);
            memcpy(page, &IID_IEnumShellItems_, sizeof(GUID));
            IEnumShellItems *esi = NULL;
            HRESULT hr = fnEn(&mei, (REFIID)page, (void **)&esi);
            protect_rw(page);
            CHECK(SUCCEEDED(hr) && esi != NULL && mei.protect_on_addref == NULL,
                  "WS: EnumShellItemsFromEnumFullIdList snapshotted riid ok (hr=0x%lx)", (unsigned long)hr);
            if (esi) {
                mei.protect_on_clone = page;
                protect_rw(page);
                hr = esi->lpVtbl->Clone(esi, (IEnumShellItems **)page);
                protect_rw(page);
                CHECK(hr == E_POINTER && mei.protect_on_clone == NULL,
                      "WS: EnumShellItemsObj::Clone unmapped out -> E_POINTER (hr=0x%lx)", (unsigned long)hr);
                esi->lpVtbl->Release(esi);
            }
        }
    }

    /* 1f. StorageItemObj::FileTearOff::CopyAndReplaceAsync SelfPin + unmapped *op */
    if (hWs && fnWcs && fnWds) {
        typedef HRESULT (WINAPI *PFN_CreateStgItemFromPath)(LPCWSTR, DWORD, REFIID, void **);
        typedef struct {
            HRESULT (WINAPI *QI)(void *, REFIID, void **);
            ULONG   (WINAPI *AddRef)(void *);
            ULONG   (WINAPI *Release)(void *);
            void *iids, *name, *trust;
            void *get_FileType, *get_ContentType, *OpenAsync, *OpenTransactedWriteAsync;
            void *Copy1, *Copy2, *Copy3;
            HRESULT (WINAPI *CopyAndReplaceAsync)(void *, void *, void **);
        } WsFileVtbl;
        static const GUID IID_IStorageFile_ = { 0xfa3f6186, 0x4214, 0x428c, { 0xa6, 0x4c, 0x14, 0xc9, 0xac, 0x73, 0x15, 0xea } };
        static const GUID IID_IStorageItem_ = { 0x4207a996, 0xca2f, 0x42f7, { 0xbd, 0xe8, 0x8b, 0x10, 0x45, 0x7a, 0x7f, 0x30 } };
        PFN_CreateStgItemFromPath fnCsi = (PFN_CreateStgItemFromPath)GetProcAddress(hWs, "CreateStorageItemFromPath_FullTrustCaller");
        if (fnCsi) {
            WCHAR td[MAX_PATH], src_file[MAX_PATH];
            GetTempPathW(MAX_PATH, td);
            wsprintfW(src_file, L"%sh16_ws_src_%lu.txt", td, (unsigned long)GetCurrentProcessId());
            HANDLE hf = CreateFileW(src_file, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            if (hf != INVALID_HANDLE_VALUE) {
                DWORD nw = 0; WriteFile(hf, "hi", 2, &nw, NULL); CloseHandle(hf);
                struct { WsFileVtbl *lpVtbl; } *sf = NULL;
                HRESULT hr = fnCsi(src_file, 0, &IID_IStorageFile_, (void **)&sf);
                CHECK(SUCCEEDED(hr) && sf != NULL, "WS: CreateStorageItemFromPath ok (hr=0x%lx)", (unsigned long)hr);
                if (sf) {
                    MockObj dst;
                    init_mock(&dst);
                    dst.qi_has_match = 1; dst.qi_match = IID_IStorageItem_;
                    dst.str_to_return = (HSTRING_)1;
                    dst.drop_on_slot12 = (IUnknown *)sf;
                    dst.protect_on_slot12 = page;
                    protect_rw(page);
                    hr = sf->lpVtbl->CopyAndReplaceAsync(sf, &dst, (void **)page);
                    protect_rw(page);
                    CHECK(hr == E_POINTER && dst.drop_on_slot12 == NULL && dst.protect_on_slot12 == NULL,
                          "WS: FileTearOff::CopyAndReplaceAsync SelfPin + unmapped op -> E_POINTER (hr=0x%lx)", (unsigned long)hr);
                }
                DeleteFileW(src_file);
            }
        }
    }
}

/* =========================================================================
 * 2. winrt_net.cpp (SIB-H16CB-12, SIB-H16IO-20)
 * ========================================================================= */
typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void *iids, *name, *trust;
    HRESULT (WINAPI *CreateEndpointPair)(void *, void *, HSTRING_, void *, HSTRING_, void **);
} EpFacVtbl;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void *iids, *name, *trust;
    HRESULT (WINAPI *get_LocalHostName)(void *, void **);
    HRESULT (WINAPI *put_LocalHostName)(void *, void *);
    HRESULT (WINAPI *get_LocalServiceName)(void *, HSTRING_ *);
    HRESULT (WINAPI *put_LocalServiceName)(void *, HSTRING_);
    HRESULT (WINAPI *get_RemoteHostName)(void *, void **);
    HRESULT (WINAPI *put_RemoteHostName)(void *, void *);
} EpVtbl;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void *iids, *name, *trust;
    void *s6, *s7, *s8, *s9;
    HRESULT (WINAPI *GetProxyConfigurationAsync)(void *, void *, void **);
    HRESULT (WINAPI *GetSortedEndpointPairs)(void *, void *, uint32_t, void **);
} NetInfoStaticsVtbl;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void *iids, *name, *trust;
    HRESULT (WINAPI *GetAt)(void *, uint32_t, void **);
    HRESULT (WINAPI *get_Size)(void *, uint32_t *);
    HRESULT (WINAPI *IndexOf)(void *, void *, uint32_t *, uint8_t *);
    HRESULT (WINAPI *GetMany)(void *, uint32_t, uint32_t, void **, uint32_t *);
} ObjViewVtbl;

/* Mock IIterable/IIterator for GetSortedEndpointPairs */
typedef struct MockNetIter MockNetIter;
typedef struct {
    HRESULT (WINAPI *QI)(MockNetIter *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(MockNetIter *);
    ULONG   (WINAPI *Release)(MockNetIter *);
    void *iids, *name, *trust;
    HRESULT (WINAPI *First)(MockNetIter *, void **);
    HRESULT (WINAPI *get_HasCurrent)(MockNetIter *, uint8_t *);
    HRESULT (WINAPI *MoveNext)(MockNetIter *, uint8_t *);
} MockNetIterVtbl;
struct MockNetIter {
    MockNetIterVtbl *lpVtbl;
    LONG refs;
    int idx;
    IUnknown *item;
    void *protect_on_movenext;
};
static HRESULT WINAPI mni_qi(MockNetIter *s, REFIID r, void **o) { (void)r; *o = s; InterlockedIncrement(&s->refs); return S_OK; }
static ULONG WINAPI mni_ar(MockNetIter *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI mni_rl(MockNetIter *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI mni_first_or_cur(MockNetIter *s, void **out)
{
    /* Slot 6 is First() on IIterable AND get_Current() on IIterator! Distinguish by idx < 0 */
    if (s->idx < 0) {
        s->idx = 0;
        InterlockedIncrement(&s->refs);
        *out = s;
        return S_OK;
    }
    IUnknown_AddRef(s->item);
    *out = s->item;
    return S_OK;
}
static HRESULT WINAPI mni_has(MockNetIter *s, uint8_t *has) { *has = (s->idx == 0) ? 1 : 0; return S_OK; }
static HRESULT WINAPI mni_next(MockNetIter *s, uint8_t *has)
{
    s->idx++;
    *has = 0;
    if (s->protect_on_movenext) {
        void *pg = s->protect_on_movenext;
        s->protect_on_movenext = NULL;
        protect_noaccess(pg);
    }
    return S_OK;
}
static HRESULT WINAPI mni_stub(MockNetIter *s, void *a, void *b) { (void)s; (void)a; (void)b; return E_NOTIMPL; }
static MockNetIterVtbl g_mni_vtbl = { mni_qi, mni_ar, mni_rl, (void *)mni_stub, (void *)mni_stub, (void *)mni_stub, mni_first_or_cur, mni_has, mni_next };

static void test_winrt_net(void *page)
{
    if (!fnRoGet || !fnWcs || !fnWds) return;
    static const GUID IID_IEpFac  = { 0xb609d971, 0x64e0, 0x442b, { 0xaa, 0x6f, 0xcc, 0x8c, 0x8f, 0x18, 0x1f, 0x78 } };
    static const GUID IID_INetInf = { 0x5074f851, 0x950d, 0x4165, { 0x9c, 0x15, 0x36, 0x56, 0x19, 0x48, 0x1e, 0xea } };

    /* 2a. EndpointPair put_LocalHostName/put_RemoteHostName SelfPin + get_* unmapped out */
    HSTRING_ cls = NULL, svc = NULL;
    fnWcs(L"Windows.Networking.EndpointPair", 31, &cls);
    fnWcs(L"80", 2, &svc);
    struct { EpFacVtbl *lpVtbl; } *epfac = NULL;
    HRESULT hr = fnRoGet(cls, &IID_IEpFac, (void **)&epfac);
    CHECK(SUCCEEDED(hr) && epfac != NULL, "Net: RoGet EndpointPairFactory ok (hr=0x%lx)", (unsigned long)hr);
    if (epfac) {
        MockObj lh, rh;
        init_mock(&lh); init_mock(&rh);
        struct { EpVtbl *lpVtbl; } *ep = NULL;
        hr = epfac->lpVtbl->CreateEndpointPair(epfac, &lh, svc, &rh, svc, (void **)&ep);
        CHECK(SUCCEEDED(hr) && ep != NULL, "Net: CreateEndpointPair ok (hr=0x%lx)", (unsigned long)hr);
        if (ep) {
            LONG lr = lh.refs;
            protect_rw(page);
            lh.protect_on_addref = page;
            hr = ep->lpVtbl->get_LocalHostName(ep, (void **)page);
            protect_rw(page);
            CHECK(hr == E_POINTER && lh.refs == lr,
                  "Net: get_LocalHostName unmapped out -> E_POINTER, balanced refs (hr=0x%lx refs=%ld/%ld)",
                  (unsigned long)hr, (long)lh.refs, (long)lr);

            LONG rr = rh.refs;
            protect_rw(page);
            rh.protect_on_addref = page;
            hr = ep->lpVtbl->get_RemoteHostName(ep, (void **)page);
            protect_rw(page);
            CHECK(hr == E_POINTER && rh.refs == rr,
                  "Net: get_RemoteHostName unmapped out -> E_POINTER, balanced refs (hr=0x%lx refs=%ld/%ld)",
                  (unsigned long)hr, (long)rh.refs, (long)rr);

            /* SelfPin on put_LocalHostName */
            MockObj nh;
            init_mock(&nh);
            nh.drop_on_addref = (IUnknown *)ep;
            hr = ep->lpVtbl->put_LocalHostName(ep, &nh);
            CHECK(hr == S_OK && nh.drop_on_addref == NULL && nh.refs == 1,
                  "Net: put_LocalHostName SelfPin (hr=0x%lx refs=%ld)", (unsigned long)hr, (long)nh.refs);
        }

        /* SelfPin on put_RemoteHostName */
        ep = NULL;
        if (SUCCEEDED(epfac->lpVtbl->CreateEndpointPair(epfac, NULL, svc, NULL, svc, (void **)&ep)) && ep) {
            MockObj nh;
            init_mock(&nh);
            nh.drop_on_addref = (IUnknown *)ep;
            hr = ep->lpVtbl->put_RemoteHostName(ep, &nh);
            CHECK(hr == S_OK && nh.drop_on_addref == NULL && nh.refs == 1,
                  "Net: put_RemoteHostName SelfPin (hr=0x%lx refs=%ld)", (unsigned long)hr, (long)nh.refs);
        }
        epfac->lpVtbl->Release(epfac);
    }
    fnWds(svc);
    fnWds(cls);

    /* 2b. NetworkInformation: CompletedAsyncObj + GetSortedEndpointPairs + ObjView */
    fnWcs(L"Windows.Networking.Connectivity.NetworkInformation", 50, &cls);
    struct { NetInfoStaticsVtbl *lpVtbl; } *ni = NULL;
    hr = fnRoGet(cls, &IID_INetInf, (void **)&ni);
    CHECK(SUCCEEDED(hr) && ni != NULL, "Net: RoGet NetworkInformation ok (hr=0x%lx)", (unsigned long)hr);
    if (ni) {
        MockObj uri;
        init_mock(&uri);
        struct { AsyncOpVtbl *lpVtbl; } *op = NULL;
        hr = ni->lpVtbl->GetProxyConfigurationAsync(ni, &uri, (void **)&op);
        CHECK(SUCCEEDED(hr) && op != NULL, "Net: GetProxyConfigurationAsync ok (hr=0x%lx)", (unsigned long)hr);
        if (op) {
            MockObj h;
            init_mock(&h);
            h.drop_on_addref = (IUnknown *)op;
            hr = op->lpVtbl->put_Completed(op, &h);
            CHECK(hr == S_OK && h.drop_on_addref == NULL && h.refs == 1,
                  "Net: CompletedAsyncObj::put_Completed SelfPin (hr=0x%lx refs=%ld)", (unsigned long)hr, (long)h.refs);
        }

        /* GetSortedEndpointPairs unmapped *value */
        MockObj item;
        init_mock(&item);
        MockNetIter it = { &g_mni_vtbl, 1, -1, (IUnknown *)&item, page };
        protect_rw(page);
        hr = ni->lpVtbl->GetSortedEndpointPairs(ni, &it, 0, (void **)page);
        protect_rw(page);
        CHECK(hr == E_POINTER && it.protect_on_movenext == NULL && item.refs == 1,
              "Net: GetSortedEndpointPairs unmapped out -> E_POINTER, balanced item refs (hr=0x%lx refs=%ld)",
              (unsigned long)hr, (long)item.refs);

        /* Normal ObjView -> GetAt / GetMany unmapped out */
        it.idx = -1; it.protect_on_movenext = NULL;
        struct { ObjViewVtbl *lpVtbl; } *view = NULL;
        hr = ni->lpVtbl->GetSortedEndpointPairs(ni, &it, 0, (void **)&view);
        CHECK(SUCCEEDED(hr) && view != NULL, "Net: GetSortedEndpointPairs normal ok (hr=0x%lx)", (unsigned long)hr);
        if (view) {
            LONG ir = item.refs;
            protect_rw(page);
            item.protect_on_addref = page;
            hr = view->lpVtbl->GetAt(view, 0, (void **)page);
            protect_rw(page);
            CHECK(hr == E_POINTER && item.refs == ir,
                  "Net: ObjView::GetAt unmapped out -> E_POINTER, balanced refs (hr=0x%lx refs=%ld/%ld)",
                  (unsigned long)hr, (long)item.refs, (long)ir);

            protect_rw(page);
            item.protect_on_addref = page;
            uint32_t actual = 99;
            hr = view->lpVtbl->GetMany(view, 0, 1, (void **)page, &actual);
            protect_rw(page);
            CHECK(hr == E_POINTER && item.refs == ir,
                  "Net: ObjView::GetMany unmapped out -> E_POINTER, balanced refs (hr=0x%lx refs=%ld/%ld)",
                  (unsigned long)hr, (long)item.refs, (long)ir);
            view->lpVtbl->Release(view);
        }
        ni->lpVtbl->Release(ni);
    }
    fnWds(cls);
}

/* =========================================================================
 * 3. coremessaging.cpp (SIB-H16CB-12)
 * ========================================================================= */
typedef struct {
    DWORD dwSize;
    int threadType;
    int apartmentType;
} DQOptions_;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void *iids, *name, *trust;
    HRESULT (WINAPI *get_DispatcherQueue)(void *, void **);
    HRESULT (WINAPI *ShutdownQueueAsync)(void *, void **);
} DQCtrlVtbl;

static void test_coremessaging(void *page)
{
    HMODULE cm = LoadLibraryW(L"CoreMessaging.dll");
    if (!cm) return;
    typedef HRESULT (WINAPI *PFN_CreateDQC)(DQOptions_, void **);
    PFN_CreateDQC pCreate = (PFN_CreateDQC)GetProcAddress(cm, "CreateDispatcherQueueController");
    if (!pCreate) return;

    /* 3a. AsyncActionImpl::put_Completed SelfPin */
    DQOptions_ opts = { sizeof(opts), 2 /* DQTYPE_THREAD_CURRENT */, 0 /* DQTAT_COM_NONE */ };
    struct { DQCtrlVtbl *lpVtbl; } *ctrl = NULL;
    HRESULT hr = pCreate(opts, (void **)&ctrl);
    CHECK(SUCCEEDED(hr) && ctrl != NULL, "CM: CreateDispatcherQueueController ok (hr=0x%lx)", (unsigned long)hr);
    if (ctrl) {
        struct { AsyncOpVtbl *lpVtbl; } *act = NULL;
        hr = ctrl->lpVtbl->ShutdownQueueAsync(ctrl, (void **)&act);
        if (act) {
            MSG msg;
            while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
            ctrl->lpVtbl->Release(ctrl);
            ctrl = NULL;
            MockObj h;
            init_mock(&h);
            h.drop_on_addref = (IUnknown *)act;
            hr = act->lpVtbl->put_Completed(act, &h);
            CHECK(hr == S_OK && h.drop_on_addref == NULL && h.refs == 1,
                  "CM: AsyncActionImpl::put_Completed SelfPin (hr=0x%lx refs=%ld)", (unsigned long)hr, (long)h.refs);
        } else {
            CHECK(0, "CM: ShutdownQueueAsync ok (hr=0x%lx)", (unsigned long)hr);
            ctrl->lpVtbl->Release(ctrl);
        }
    }

    /* 3b. AsyncActionImpl::get_Completed unmapped out */
    ctrl = NULL;
    if (SUCCEEDED(pCreate(opts, (void **)&ctrl)) && ctrl) {
        struct { AsyncOpVtbl *lpVtbl; } *act = NULL;
        if (SUCCEEDED(ctrl->lpVtbl->ShutdownQueueAsync(ctrl, (void **)&act)) && act) {
            MSG msg;
            while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
            MockObj h;
            init_mock(&h);
            act->lpVtbl->put_Completed(act, &h);
            LONG hr_before = h.refs;
            protect_rw(page);
            h.protect_on_addref = page;
            hr = act->lpVtbl->get_Completed(act, (void **)page);
            protect_rw(page);
            CHECK(hr == E_POINTER && h.refs == hr_before,
                  "CM: AsyncActionImpl::get_Completed unmapped out -> E_POINTER, balanced refs (hr=0x%lx refs=%ld/%ld)",
                  (unsigned long)hr, (long)h.refs, (long)hr_before);
            act->lpVtbl->Release(act);
        }
        ctrl->lpVtbl->Release(ctrl);
    }
}

/* =========================================================================
 * 4. winrt_classes_ext.cpp (SIB-H16CB-13, SIB-H16IO-21, SIB-H16IO-12)
 * ========================================================================= */
typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void *iids, *name, *trust;
    void *s6, *s7, *s8, *s9, *s10, *s11;
    HRESULT (WINAPI *CreateWatcher)(void *, void **);
} DevInfoStaticsVtbl;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void *iids, *name, *trust;
    HRESULT (WINAPI *add_Added)(void *, void *, EventRegTok *);
} DevWatcherVtbl;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void *iids, *name, *trust;
    HRESULT (WINAPI *AddPackageAsync)(void *, void *, void *, uint32_t, void **);
    void *s7, *s8, *s9;
    HRESULT (WINAPI *RegisterPackageAsync)(void *, void *, void *, uint32_t, void **);
} PkgMgrVtbl;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void *iids, *name, *trust;
    HRESULT (WINAPI *put_Progress)(void *, void *);
    HRESULT (WINAPI *get_Progress)(void *, void **);
    HRESULT (WINAPI *put_Completed)(void *, void *);
    HRESULT (WINAPI *get_Completed)(void *, void **);
} DeployOpVtbl;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void *iids, *name, *trust;
    HRESULT (WINAPI *CreateToastNotification)(void *, void *, void **);
} ToastFacVtbl;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void *iids, *name, *trust;
    HRESULT (WINAPI *RequestAccessForCapabilitiesAsync)(void *, void *, void **);
} AppCapStaticsVtbl;

static void test_winrt_classes_ext(void *page)
{
    if (!fnRoGet || !fnRoAct || !fnWcs || !fnWds) return;
    static const GUID IID_IDevInfoStat = { 0xc17f100e, 0x3a46, 0x4a78, { 0x80, 0x13, 0x76, 0x9d, 0xc9, 0xb9, 0x73, 0x90 } };
    static const GUID IID_IPkgMgr      = { 0x9a7d4b65, 0x5e8f, 0x4fc7, { 0xa2, 0xe5, 0x7f, 0x69, 0x25, 0xcb, 0x8b, 0x53 } };
    static const GUID IID_IToastFac    = { 0x04124b20, 0x82c6, 0x4229, { 0xb1, 0x09, 0xfd, 0x9e, 0xd4, 0x66, 0x2b, 0x53 } };
    static const GUID IID_IUriRuntime  = { 0x9e365e57, 0x48b2, 0x4160, { 0x95, 0x6f, 0xc7, 0x38, 0x51, 0x20, 0xbb, 0xfc } };
    static const GUID IID_IAppCapStat  = { 0x7c353e2a, 0x46ee, 0x44e5, { 0xaf, 0x3d, 0x6a, 0xd3, 0xfc, 0x49, 0xbd, 0x22 } };
    static const GUID IID_IIterHstr    = { 0xe2fcc7c1, 0x3bfc, 0x5a0b, { 0xb2, 0xb0, 0x72, 0xe7, 0x69, 0xd1, 0xcb, 0x7e } };

    /* 4a. DeviceWatcher::add_Added SelfPin + unmapped token rollback */
    HSTRING_ cls = NULL;
    fnWcs(L"Windows.Devices.Enumeration.DeviceInformation", 45, &cls);
    struct { DevInfoStaticsVtbl *lpVtbl; } *dis = NULL;
    if (SUCCEEDED(fnRoGet(cls, &IID_IDevInfoStat, (void **)&dis)) && dis) {
        struct { DevWatcherVtbl *lpVtbl; } *dw = NULL;
        if (SUCCEEDED(dis->lpVtbl->CreateWatcher(dis, (void **)&dw)) && dw) {
            MockObj h;
            init_mock(&h);
            protect_rw(page);
            h.drop_on_addref = (IUnknown *)dw;
            h.protect_on_addref = page;
            HRESULT hr = dw->lpVtbl->add_Added(dw, &h, (EventRegTok *)page);
            protect_rw(page);
            CHECK(hr == E_POINTER && h.drop_on_addref == NULL && h.refs == 1,
                  "WCE: DeviceWatcher::add_Added SelfPin + unmapped tok rollback (hr=0x%lx refs=%ld)",
                  (unsigned long)hr, (long)h.refs);
        }
        dis->lpVtbl->Release(dis);
    }
    fnWds(cls);

    /* 4b. PackageManager AddPackageAsync/RegisterPackageAsync unmapped *op + DeploymentAsyncOpImpl SelfPin/get_* */
    fnWcs(L"Windows.Management.Deployment.PackageManager", 44, &cls);
    IUnknown *pm_u = NULL;
    if (SUCCEEDED(fnRoAct(cls, (void **)&pm_u)) && pm_u) {
        struct { PkgMgrVtbl *lpVtbl; } *pm = NULL;
        if (SUCCEEDED(IUnknown_QueryInterface(pm_u, &IID_IPkgMgr, (void **)&pm)) && pm) {
            MockObj uri;
            init_mock(&uri);
            uri.qi_has_match = 1; uri.qi_match = IID_IUriRuntime;
            uri.str_to_return = (HSTRING_)1;
            uri.protect_on_slot16 = page;
            protect_rw(page);
            HRESULT hr = pm->lpVtbl->AddPackageAsync(pm, &uri, NULL, 0, (void **)page);
            protect_rw(page);
            CHECK(hr == E_POINTER && uri.protect_on_slot16 == NULL,
                  "WCE: AddPackageAsync unmapped op -> E_POINTER (hr=0x%lx)", (unsigned long)hr);

            uri.protect_on_slot16 = page;
            protect_rw(page);
            hr = pm->lpVtbl->RegisterPackageAsync(pm, &uri, NULL, 0, (void **)page);
            protect_rw(page);
            CHECK(hr == E_POINTER && uri.protect_on_slot16 == NULL,
                  "WCE: RegisterPackageAsync unmapped op -> E_POINTER (hr=0x%lx)", (unsigned long)hr);

            /* DeploymentAsyncOpImpl::put_Progress / put_Completed SelfPin & get_Progress / get_Completed unmapped out */
            struct { DeployOpVtbl *lpVtbl; } *dop = NULL;
            uri.protect_on_slot16 = NULL;
            if (SUCCEEDED(pm->lpVtbl->AddPackageAsync(pm, &uri, NULL, 0, (void **)&dop)) && dop) {
                MockObj ph;
                init_mock(&ph);
                hr = dop->lpVtbl->put_Progress(dop, &ph);
                CHECK(hr == S_OK, "WCE: DeployOp::put_Progress ok");
                LONG pr = ph.refs;
                protect_rw(page);
                ph.protect_on_addref = page;
                hr = dop->lpVtbl->get_Progress(dop, (void **)page);
                protect_rw(page);
                CHECK(hr == E_POINTER && ph.refs == pr,
                      "WCE: DeployOp::get_Progress unmapped out -> E_POINTER, balanced refs (hr=0x%lx refs=%ld/%ld)",
                      (unsigned long)hr, (long)ph.refs, (long)pr);

                MockObj ch;
                init_mock(&ch);
                ch.drop_on_addref = (IUnknown *)dop;
                hr = dop->lpVtbl->put_Completed(dop, &ch);
                CHECK(hr == S_OK && ch.drop_on_addref == NULL && ch.refs == 1 && ph.refs == 1,
                      "WCE: DeployOp::put_Completed SelfPin (hr=0x%lx ch=%ld ph=%ld)",
                      (unsigned long)hr, (long)ch.refs, (long)ph.refs);
            }
            /* put_Progress SelfPin */
            dop = NULL;
            if (SUCCEEDED(pm->lpVtbl->AddPackageAsync(pm, &uri, NULL, 0, (void **)&dop)) && dop) {
                MockObj ph;
                init_mock(&ph);
                ph.drop_on_addref = (IUnknown *)dop;
                hr = dop->lpVtbl->put_Progress(dop, &ph);
                CHECK(hr == S_OK && ph.drop_on_addref == NULL && ph.refs == 1,
                      "WCE: DeployOp::put_Progress SelfPin (hr=0x%lx refs=%ld)", (unsigned long)hr, (long)ph.refs);
            }
            pm->lpVtbl->Release(pm);
        }
        IUnknown_Release(pm_u);
    }
    fnWds(cls);

    /* 4c. ToastNotificationFactory::CreateToastNotification unmapped *value */
    fnWcs(L"Windows.UI.Notifications.ToastNotification", 42, &cls);
    struct { ToastFacVtbl *lpVtbl; } *tf = NULL;
    if (SUCCEEDED(fnRoGet(cls, &IID_IToastFac, (void **)&tf)) && tf) {
        MockObj content;
        init_mock(&content);
        protect_rw(page);
        content.protect_on_addref = page;
        HRESULT hr = tf->lpVtbl->CreateToastNotification(tf, &content, (void **)page);
        protect_rw(page);
        CHECK(hr == E_POINTER && content.refs == 1,
              "WCE: CreateToastNotification unmapped out -> E_POINTER, balanced refs (hr=0x%lx refs=%ld)",
              (unsigned long)hr, (long)content.refs);
        tf->lpVtbl->Release(tf);
    }
    fnWds(cls);

    /* 4d. AppCapabilityStatics::RequestAccessForCapabilitiesAsync unmapped *op */
    fnWcs(L"Windows.Security.Authorization.AppCapabilityAccess.AppCapability", 64, &cls);
    struct { AppCapStaticsVtbl *lpVtbl; } *acs = NULL;
    if (SUCCEEDED(fnRoGet(cls, &IID_IAppCapStat, (void **)&acs)) && acs) {
        MockObj caps;
        init_mock(&caps);
        caps.qi_has_match = 1; caps.qi_match = IID_IIterHstr;
        caps.protect_on_qi = page;
        protect_rw(page);
        HRESULT hr = acs->lpVtbl->RequestAccessForCapabilitiesAsync(acs, &caps, (void **)page);
        protect_rw(page);
        CHECK(hr == E_POINTER && caps.protect_on_qi == NULL,
              "WCE: RequestAccessForCapabilitiesAsync unmapped out -> E_POINTER (hr=0x%lx)", (unsigned long)hr);
        acs->lpVtbl->Release(acs);
    }
    fnWds(cls);
}

/* =========================================================================
 * 5. ole32_propset.cpp (SIB-H16CB-15, SIB-H16CB2-14)
 * ========================================================================= */
typedef struct WrapStg WrapStg;
struct WrapStg {
    IStorageVtbl *lpVtbl;
    LONG refs;
    IStorage *inner;
    int name_checks;
    int bad_ptrs;
};

static HRESULT WINAPI ws_qi(IStorage *iface, REFIID riid, void **out)
{
    WrapStg *s = (WrapStg *)iface;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_IStorage)) {
        InterlockedIncrement(&s->refs); *out = s; return S_OK;
    }
    return IStorage_QueryInterface(s->inner, riid, out);
}
static ULONG WINAPI ws_ar(IStorage *iface) { return (ULONG)InterlockedIncrement(&((WrapStg *)iface)->refs); }
static ULONG WINAPI ws_rl(IStorage *iface) { return (ULONG)InterlockedDecrement(&((WrapStg *)iface)->refs); }
static void ws_check_name(WrapStg *s, const WCHAR *name)
{
    if (!name) return;
    s->name_checks++;
    if (!ptr_is_guest_rw(name)) s->bad_ptrs++;
}
static HRESULT WINAPI ws_create_stm(IStorage *iface, LPCOLESTR n, DWORD m, DWORD r1, DWORD r2, IStream **o)
{
    WrapStg *s = (WrapStg *)iface;
    ws_check_name(s, n);
    return IStorage_CreateStream(s->inner, n, m, r1, r2, o);
}
static HRESULT WINAPI ws_open_stm(IStorage *iface, LPCOLESTR n, void *r1, DWORD m, DWORD r2, IStream **o)
{
    WrapStg *s = (WrapStg *)iface;
    ws_check_name(s, n);
    return IStorage_OpenStream(s->inner, n, r1, m, r2, o);
}
static HRESULT WINAPI ws_create_stg(IStorage *iface, LPCOLESTR n, DWORD m, DWORD r1, DWORD r2, IStorage **o)
{
    WrapStg *s = (WrapStg *)iface;
    ws_check_name(s, n);
    return IStorage_CreateStorage(s->inner, n, m, r1, r2, o);
}
static HRESULT WINAPI ws_open_stg(IStorage *iface, LPCOLESTR n, IStorage *p, DWORD m, SNB snb, DWORD r, IStorage **o)
{
    WrapStg *s = (WrapStg *)iface;
    ws_check_name(s, n);
    return IStorage_OpenStorage(s->inner, n, p, m, snb, r, o);
}
static HRESULT WINAPI ws_copy_to(IStorage *i, DWORD a, const IID *b, SNB c, IStorage *d) { return IStorage_CopyTo(((WrapStg *)i)->inner, a, b, c, d); }
static HRESULT WINAPI ws_move_el(IStorage *i, LPCOLESTR a, IStorage *b, LPCOLESTR c, DWORD d) { return IStorage_MoveElementTo(((WrapStg *)i)->inner, a, b, c, d); }
static HRESULT WINAPI ws_commit(IStorage *i, DWORD f) { return IStorage_Commit(((WrapStg *)i)->inner, f); }
static HRESULT WINAPI ws_revert(IStorage *i) { return IStorage_Revert(((WrapStg *)i)->inner); }
static HRESULT WINAPI ws_enum(IStorage *i, DWORD a, void *b, DWORD c, IEnumSTATSTG **d) { return IStorage_EnumElements(((WrapStg *)i)->inner, a, b, c, d); }
static HRESULT WINAPI ws_destroy(IStorage *iface, LPCOLESTR n)
{
    WrapStg *s = (WrapStg *)iface;
    ws_check_name(s, n);
    return IStorage_DestroyElement(s->inner, n);
}
static HRESULT WINAPI ws_rename(IStorage *i, LPCOLESTR a, LPCOLESTR b) { return IStorage_RenameElement(((WrapStg *)i)->inner, a, b); }
static HRESULT WINAPI ws_set_times(IStorage *i, LPCOLESTR a, const FILETIME *b, const FILETIME *c, const FILETIME *d) { return IStorage_SetElementTimes(((WrapStg *)i)->inner, a, b, c, d); }
static HRESULT WINAPI ws_set_class(IStorage *i, REFCLSID c) { return IStorage_SetClass(((WrapStg *)i)->inner, c); }
static HRESULT WINAPI ws_set_state(IStorage *i, DWORD a, DWORD b) { return IStorage_SetStateBits(((WrapStg *)i)->inner, a, b); }
static HRESULT WINAPI ws_stat(IStorage *i, STATSTG *a, DWORD b) { return IStorage_Stat(((WrapStg *)i)->inner, a, b); }

static IStorageVtbl g_ws_vtbl = {
    ws_qi, ws_ar, ws_rl,
    ws_create_stm, ws_open_stm, ws_create_stg, ws_open_stg,
    ws_copy_to, ws_move_el, ws_commit, ws_revert, ws_enum,
    ws_destroy, ws_rename, ws_set_times, ws_set_class, ws_set_state, ws_stat
};

static void test_ole32_propset(void *page)
{
    static const GUID FMTID_S1 = { 0x22334455, 0x6677, 0x8899, { 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01, 0x02 } };
    static const GUID FMTID_S2 = { 0x22334455, 0x6677, 0x8899, { 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01, 0x03 } };

    ILockBytes *lb = NULL;
    IStorage *inner = NULL;
    if (FAILED(CreateILockBytesOnHGlobal(NULL, TRUE, &lb)) || !lb) return;
    if (FAILED(StgCreateDocfileOnILockBytes(lb, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &inner)) || !inner) {
        ILockBytes_Release(lb); return;
    }

    /* 5a. SIB-H16CB2-14: StgCreatePropStg(PROPSETFLAG_NONSIMPLE) passes guest-staged "CONTENTS" to guest IStorage */
    WrapStg wstg = { &g_ws_vtbl, 1, inner, 0, 0 };
    IPropertyStorage *ns_ps = NULL;
    HRESULT hr = StgCreatePropStg((IUnknown *)&wstg, &FMTID_S2, NULL, PROPSETFLAG_NONSIMPLE, 0, &ns_ps);
    CHECK(SUCCEEDED(hr) && ns_ps != NULL && wstg.name_checks >= 1 && wstg.bad_ptrs == 0,
          "PropSet: StgCreatePropStg(NONSIMPLE) guest-staged CONTENTS (hr=0x%lx checks=%d bad=%d)",
          (unsigned long)hr, wstg.name_checks, wstg.bad_ptrs);
    if (ns_ps) IPropertyStorage_Release(ns_ps);

    /* 5b. PropSetStg Create/Open/Delete + WriteMultiple SelfPin & SEH unwind */
    IPropertySetStorage *pss = NULL;
    hr = IStorage_QueryInterface(inner, &IID_IPropertySetStorage, (void **)&pss);
    CHECK(SUCCEEDED(hr) && pss != NULL, "PropSet: QI IPropertySetStorage ok");
    if (pss) {
        IPropertyStorage *ps = NULL;
        hr = IPropertySetStorage_Create(pss, &FMTID_S1, NULL, PROPSETFLAG_NONSIMPLE,
                                        STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, &ps);
        CHECK(SUCCEEDED(hr) && ps != NULL, "PropSet: Create NONSIMPLE ok (hr=0x%lx)", (unsigned long)hr);
        if (ps) {
            /* WriteMultiple SEH unwind on item 1 must release item 0 (VT_VECTOR|VT_VARIANT with VT_UNKNOWN) */
            MockObj u0, u1;
            init_mock(&u0); init_mock(&u1);
            u1.throw_on_addref = 1;
            PROPSPEC specs[2];
            specs[0].ulKind = PRSPEC_PROPID; specs[0].propid = 10;
            specs[1].ulKind = PRSPEC_PROPID; specs[1].propid = 11;
            PROPVARIANT elems[2], vals[2];
            memset(elems, 0, sizeof(elems));
            memset(vals, 0, sizeof(vals));
            elems[0].vt = VT_UNKNOWN; elems[0].punkVal = (IUnknown *)&u0;
            elems[1].vt = VT_UNKNOWN; elems[1].punkVal = (IUnknown *)&u1;
            vals[0].vt = VT_VECTOR | VT_VARIANT; vals[0].capropvar.cElems = 1; vals[0].capropvar.pElems = &elems[0];
            vals[1].vt = VT_VECTOR | VT_VARIANT; vals[1].capropvar.cElems = 1; vals[1].capropvar.pElems = &elems[1];
            g_seh_armed = 1;
            if (setjmp(g_seh_jmp) == 0) {
                IPropertyStorage_WriteMultiple(ps, 2, specs, vals, 2);
                g_seh_armed = 0;
                CHECK(0, "PropSet: WriteMultiple SEH should have unwound");
            } else {
                CHECK(u0.refs == 1, "PropSet: WriteMultiple SEH unwind released u0 (refs=%ld)", (long)u0.refs);
            }

            /* WriteMultiple normal then ReadMultiple unmapped out */
            init_mock(&u0);
            hr = IPropertyStorage_WriteMultiple(ps, 1, &specs[0], &vals[0], 2);
            CHECK(SUCCEEDED(hr) && u0.refs == 2, "PropSet: WriteMultiple VT_VECTOR|VT_VARIANT(VT_UNKNOWN) ok (hr=0x%lx refs=%ld)",
                  (unsigned long)hr, (long)u0.refs);
            protect_rw(page);
            u0.protect_on_addref = page;
            hr = IPropertyStorage_ReadMultiple(ps, 1, &specs[0], (PROPVARIANT *)page);
            protect_rw(page);
            CHECK(hr == E_POINTER && u0.refs == 2,
                  "PropSet: ReadMultiple unmapped out -> E_POINTER, balanced refs (hr=0x%lx refs=%ld)",
                  (unsigned long)hr, (long)u0.refs);

            /* WriteMultiple SelfPin: drop last external ref to ps inside AddRef! */
            MockObj u2;
            init_mock(&u2);
            u2.drop_on_addref = (IUnknown *)ps;
            PROPVARIANT e2, v2;
            memset(&e2, 0, sizeof(e2));
            memset(&v2, 0, sizeof(v2));
            e2.vt = VT_UNKNOWN; e2.punkVal = (IUnknown *)&u2;
            v2.vt = VT_VECTOR | VT_VARIANT; v2.capropvar.cElems = 1; v2.capropvar.pElems = &e2;
            hr = IPropertyStorage_WriteMultiple(ps, 1, &specs[1], &v2, 2);
            CHECK(SUCCEEDED(hr) && u2.drop_on_addref == NULL && u2.refs == 1 && u0.refs == 1,
                  "PropSet: WriteMultiple SelfPin survived (hr=0x%lx u2=%ld u0=%ld)",
                  (unsigned long)hr, (long)u2.refs, (long)u0.refs);
        }
        IPropertySetStorage_Release(pss);
    }
    IStorage_Release(inner);
    ILockBytes_Release(lb);
}

/* =========================================================================
 * 6. oleaut32_ext.cpp (SIB-H16CB-15, SIB-H16CB2-14)
 * ========================================================================= */
typedef struct CheckStream CheckStream;
struct CheckStream {
    IStreamVtbl *lpVtbl;
    LONG refs;
    int writes;
    int bad_ptrs;
};
static HRESULT WINAPI cs_qi(IStream *i, REFIID r, void **o) { (void)r; *o = i; InterlockedIncrement(&((CheckStream *)i)->refs); return S_OK; }
static ULONG WINAPI cs_ar(IStream *i) { return (ULONG)InterlockedIncrement(&((CheckStream *)i)->refs); }
static ULONG WINAPI cs_rl(IStream *i) { return (ULONG)InterlockedDecrement(&((CheckStream *)i)->refs); }
static HRESULT WINAPI cs_read(IStream *i, void *p, ULONG cb, ULONG *r) { (void)i; (void)p; (void)cb; if (r) *r = 0; return S_OK; }
static HRESULT WINAPI cs_write(IStream *i, const void *pv, ULONG cb, ULONG *w)
{
    CheckStream *s = (CheckStream *)i;
    s->writes++;
    if (!ptr_is_guest_rw(pv)) s->bad_ptrs++;
    if (w) *w = cb;
    return S_OK;
}
static HRESULT WINAPI cs_seek(IStream *i, LARGE_INTEGER a, DWORD b, ULARGE_INTEGER *c) { (void)i; (void)a; (void)b; if (c) c->QuadPart = 0; return S_OK; }
static HRESULT WINAPI cs_setsz(IStream *i, ULARGE_INTEGER a) { (void)i; (void)a; return S_OK; }
static HRESULT WINAPI cs_copy(IStream *i, IStream *a, ULARGE_INTEGER b, ULARGE_INTEGER *c, ULARGE_INTEGER *d) { (void)i; (void)a; (void)b; (void)c; (void)d; return E_NOTIMPL; }
static HRESULT WINAPI cs_commit(IStream *i, DWORD a) { (void)i; (void)a; return S_OK; }
static HRESULT WINAPI cs_revert(IStream *i) { (void)i; return S_OK; }
static HRESULT WINAPI cs_lock(IStream *i, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD c) { (void)i; (void)a; (void)b; (void)c; return S_OK; }
static HRESULT WINAPI cs_unlock(IStream *i, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD c) { (void)i; (void)a; (void)b; (void)c; return S_OK; }
static HRESULT WINAPI cs_stat(IStream *i, STATSTG *a, DWORD b) { (void)i; (void)b; if (a) memset(a, 0, sizeof(*a)); return S_OK; }
static HRESULT WINAPI cs_clone(IStream *i, IStream **a) { (void)i; *a = NULL; return E_NOTIMPL; }
static IStreamVtbl g_cs_vtbl = {
    cs_qi, cs_ar, cs_rl, cs_read, cs_write, cs_seek, cs_setsz, cs_copy, cs_commit, cs_revert, cs_lock, cs_unlock, cs_stat, cs_clone
};

static void test_oleaut32_ext(void)
{
    static const GUID G_CUST = { 0x33445566, 0x7788, 0x99aa, { 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01, 0x02, 0x03 } };
    WCHAR tmp_dir[MAX_PATH], tlb_path[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_dir);
    wsprintfW(tlb_path, L"%sh16_winrt_test_%lu.tlb", tmp_dir, (unsigned long)GetCurrentProcessId());

    /* 6a. CreateTypeLib2::SetCustData SelfPin */
    {
        ICreateTypeLib2 *ctl = NULL;
        HRESULT hr = CreateTypeLib2(SYS_WIN32, tlb_path, &ctl);
        CHECK(SUCCEEDED(hr) && ctl != NULL, "OAExt: CreateTypeLib2 ok (hr=0x%lx)", (unsigned long)hr);
        if (ctl) {
            MockObj u;
            init_mock(&u);
            u.drop_on_addref = (IUnknown *)ctl;
            VARIANT v;
            VariantInit(&v);
            v.vt = VT_UNKNOWN; v.punkVal = (IUnknown *)&u;
            hr = ICreateTypeLib2_SetCustData(ctl, &G_CUST, &v);
            CHECK(SUCCEEDED(hr) && u.drop_on_addref == NULL && u.refs == 1,
                  "OAExt: CreateTypeLib2::SetCustData SelfPin (hr=0x%lx refs=%ld)", (unsigned long)hr, (long)u.refs);
        }
    }

    /* 6b. CreateTypeInfo2::SetCustData, AddVarDesc, AddFuncDesc SelfPin & SEH unwind */
    {
        ICreateTypeLib2 *ctl = NULL;
        if (SUCCEEDED(CreateTypeLib2(SYS_WIN32, tlb_path, &ctl)) && ctl) {
            /* SetCustData SelfPin */
            ICreateTypeInfo *cti = NULL;
            ICreateTypeInfo2 *cti2 = NULL;
            if (SUCCEEDED(ICreateTypeLib2_CreateTypeInfo(ctl, (LPOLESTR)L"IFoo1", TKIND_DISPATCH, &cti)) && cti) {
                ICreateTypeInfo_QueryInterface(cti, &IID_ICreateTypeInfo2, (void **)&cti2);
                ICreateTypeInfo_Release(cti);
                if (cti2) {
                    MockObj u;
                    init_mock(&u);
                    u.drop_on_addref = (IUnknown *)cti2;
                    VARIANT v;
                    VariantInit(&v);
                    v.vt = VT_UNKNOWN; v.punkVal = (IUnknown *)&u;
                    HRESULT hr = ICreateTypeInfo2_SetCustData(cti2, &G_CUST, &v);
                    CHECK(SUCCEEDED(hr) && u.drop_on_addref == NULL,
                          "OAExt: CreateTypeInfo2::SetCustData SelfPin (hr=0x%lx)", (unsigned long)hr);
                }
            }

            /* AddVarDesc SelfPin (on TKIND_ENUM) */
            cti = NULL; cti2 = NULL;
            if (SUCCEEDED(ICreateTypeLib2_CreateTypeInfo(ctl, (LPOLESTR)L"EFoo1", TKIND_ENUM, &cti)) && cti) {
                ICreateTypeInfo_QueryInterface(cti, &IID_ICreateTypeInfo2, (void **)&cti2);
                ICreateTypeInfo_Release(cti);
                if (cti2) {
                    MockObj u;
                    init_mock(&u);
                    u.drop_on_addref = (IUnknown *)cti2;
                    VARIANT v;
                    VariantInit(&v);
                    v.vt = VT_UNKNOWN; v.punkVal = (IUnknown *)&u;
                    VARDESC vd;
                    memset(&vd, 0, sizeof(vd));
                    vd.memid = 1;
                    vd.varkind = VAR_CONST;
                    vd.elemdescVar.tdesc.vt = VT_I4;
                    vd.lpvarValue = &v;
                    HRESULT hr = ICreateTypeInfo2_AddVarDesc(cti2, 0, &vd);
                    CHECK(SUCCEEDED(hr) && u.drop_on_addref == NULL,
                          "OAExt: CreateTypeInfo2::AddVarDesc SelfPin (hr=0x%lx)", (unsigned long)hr);
                }
            }

            /* AddFuncDesc SEH unwind on param 1 must release param 0, + SelfPin */
            cti = NULL; cti2 = NULL;
            if (SUCCEEDED(ICreateTypeLib2_CreateTypeInfo(ctl, (LPOLESTR)L"IFoo2", TKIND_DISPATCH, &cti)) && cti) {
                ICreateTypeInfo_QueryInterface(cti, &IID_ICreateTypeInfo2, (void **)&cti2);
                ICreateTypeInfo_Release(cti);
                if (cti2) {
                    MockObj p0, p1;
                    init_mock(&p0); init_mock(&p1);
                    p1.throw_on_addref = 1;
                    PARAMDESCEX pdex0, pdex1;
                    memset(&pdex0, 0, sizeof(pdex0)); memset(&pdex1, 0, sizeof(pdex1));
                    pdex0.cBytes = sizeof(pdex0);
                    pdex0.varDefaultValue.vt = VT_UNKNOWN; pdex0.varDefaultValue.punkVal = (IUnknown *)&p0;
                    pdex1.cBytes = sizeof(pdex1);
                    pdex1.varDefaultValue.vt = VT_UNKNOWN; pdex1.varDefaultValue.punkVal = (IUnknown *)&p1;
                    ELEMDESC params[2];
                    memset(params, 0, sizeof(params));
                    params[0].tdesc.vt = VT_UNKNOWN; params[0].paramdesc.wParamFlags = PARAMFLAG_FHASDEFAULT; params[0].paramdesc.pparamdescex = &pdex0;
                    params[1].tdesc.vt = VT_UNKNOWN; params[1].paramdesc.wParamFlags = PARAMFLAG_FHASDEFAULT; params[1].paramdesc.pparamdescex = &pdex1;
                    FUNCDESC fd;
                    memset(&fd, 0, sizeof(fd));
                    fd.memid = 1; fd.funckind = FUNC_DISPATCH; fd.invkind = INVOKE_FUNC; fd.callconv = CC_STDCALL;
                    fd.cParams = 2; fd.lprgelemdescParam = params; fd.elemdescFunc.tdesc.vt = VT_VOID;
                    g_seh_armed = 1;
                    if (setjmp(g_seh_jmp) == 0) {
                        ICreateTypeInfo2_AddFuncDesc(cti2, 0, &fd);
                        g_seh_armed = 0;
                        CHECK(0, "OAExt: AddFuncDesc SEH should have unwound");
                    } else {
                        CHECK(p0.refs == 1, "OAExt: AddFuncDesc SEH unwind released p0 (refs=%ld)", (long)p0.refs);
                    }
                    /* Out-of-bounds AddFuncDesc(99, &fd): delete fs runs OFF lock so re-entrant Release->SetAlignment never deadlocks! */
                    init_mock(&p0);
                    p0.reenter_align_on_release = cti2;
                    fd.cParams = 1;
                    HRESULT hr = ICreateTypeInfo2_AddFuncDesc(cti2, 99, &fd);
                    CHECK(hr == TYPE_E_ELEMENTNOTFOUND && p0.reenter_align_done == 1 && p0.refs == 1,
                          "OAExt: AddFuncDesc OOB releases off-lock (hr=0x%lx reenter=%d refs=%ld)",
                          (unsigned long)hr, p0.reenter_align_done, (long)p0.refs);
                    /* Now SelfPin on AddFuncDesc */
                    init_mock(&p0);
                    p0.drop_on_addref = (IUnknown *)cti2;
                    fd.cParams = 1;
                    hr = ICreateTypeInfo2_AddFuncDesc(cti2, 0, &fd);
                    CHECK(SUCCEEDED(hr) && p0.drop_on_addref == NULL,
                          "OAExt: CreateTypeInfo2::AddFuncDesc SelfPin (hr=0x%lx)", (unsigned long)hr);
                }
            }
            ICreateTypeLib2_Release(ctl);
        }
    }

    /* 6c. SIB-H16CB2-14: IPicture::SaveAsFile passes guest-heap buf to guest IStream::Write */
    {
        HBITMAP hbmp = CreateBitmap(2, 2, 1, 32, NULL);
        if (hbmp) {
            PICTDESC pd;
            memset(&pd, 0, sizeof(pd));
            pd.cbSizeofstruct = sizeof(pd);
            pd.picType = PICTYPE_BITMAP;
            pd.bmp.hbitmap = hbmp;
            IPicture *pic = NULL;
            HRESULT hr = OleCreatePictureIndirect(&pd, &IID_IPicture, TRUE, (void **)&pic);
            CHECK(SUCCEEDED(hr) && pic != NULL, "OAExt: OleCreatePictureIndirect ok (hr=0x%lx)", (unsigned long)hr);
            if (pic) {
                CheckStream cs = { &g_cs_vtbl, 1, 0, 0 };
                LONG cb = 0;
                hr = IPicture_SaveAsFile(pic, (IStream *)&cs, TRUE, &cb);
                CHECK(SUCCEEDED(hr) && cs.writes >= 1 && cs.bad_ptrs == 0 && cb > 0,
                      "OAExt: IPicture::SaveAsFile guest-heap buf (hr=0x%lx writes=%d bad=%d cb=%ld)",
                      (unsigned long)hr, cs.writes, cs.bad_ptrs, (long)cb);
                IPicture_Release(pic);
            } else {
                DeleteObject(hbmp);
            }
        }
    }
    DeleteFileW(tlb_path);
}

/* =========================================================================
 * 7. oleaut32_var.cpp (SIB-H16CB-31: ResolvedVar SEH unwind leak)
 * ========================================================================= */
typedef struct MockDisp MockDisp;
struct MockDisp {
    IDispatchVtbl *lpVtbl;
    LONG refs;
    int throw_on_invoke;
    MockDisp *return_disp;
};
static HRESULT WINAPI md_qi(IDispatch *i, REFIID r, void **o)
{
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &IID_IDispatch)) {
        InterlockedIncrement(&((MockDisp *)i)->refs); *o = i; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI md_ar(IDispatch *i) { return (ULONG)InterlockedIncrement(&((MockDisp *)i)->refs); }
static ULONG WINAPI md_rl(IDispatch *i) { return (ULONG)InterlockedDecrement(&((MockDisp *)i)->refs); }
static HRESULT WINAPI md_gtc(IDispatch *i, UINT *c) { (void)i; *c = 0; return S_OK; }
static HRESULT WINAPI md_gti(IDispatch *i, UINT a, LCID b, ITypeInfo **c) { (void)i; (void)a; (void)b; *c = NULL; return E_NOTIMPL; }
static HRESULT WINAPI md_gon(IDispatch *i, REFIID a, LPOLESTR *b, UINT c, LCID d, DISPID *e) { (void)i; (void)a; (void)b; (void)c; (void)d; (void)e; return E_NOTIMPL; }
static HRESULT WINAPI md_inv(IDispatch *iface, DISPID id, REFIID riid, LCID lcid, WORD flags,
                             DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *argerr)
{
    (void)riid; (void)lcid; (void)flags; (void)dp; (void)ei; (void)argerr;
    MockDisp *s = (MockDisp *)iface;
    if (id != DISPID_VALUE) return DISP_E_MEMBERNOTFOUND;
    if (s->throw_on_invoke) {
        s->throw_on_invoke = 0;
        RaiseException(kTestSehCode, 0, 0, NULL);
    }
    if (res && s->return_disp) {
        VariantInit(res);
        res->vt = VT_DISPATCH;
        res->pdispVal = (IDispatch *)s->return_disp;
        InterlockedIncrement(&s->return_disp->refs);
        return S_OK;
    }
    return DISP_E_MEMBERNOTFOUND;
}
static IDispatchVtbl g_md_vtbl = { md_qi, md_ar, md_rl, md_gtc, md_gti, md_gon, md_inv };

static void test_oleaut32_var(void)
{
    /* Self-returning VT_DISPATCH reaches depth=8 so rl.owned holds an AddRef'd MockDisp!
     * Then pvarRight raises SEH during Invoke -> rl's UnwindUndo must release dl! */
    MockDisp dl = { &g_md_vtbl, 1, 0, NULL };
    dl.return_disp = &dl;
    MockDisp dr = { &g_md_vtbl, 1, 1, NULL };

    VARIANT vl, vr, vres;
    VariantInit(&vl); VariantInit(&vr); VariantInit(&vres);
    vl.vt = VT_DISPATCH; vl.pdispVal = (IDispatch *)&dl;
    vr.vt = VT_DISPATCH; vr.pdispVal = (IDispatch *)&dr;

    g_seh_armed = 1;
    if (setjmp(g_seh_jmp) == 0) {
        VarCat(&vl, &vr, &vres);
        g_seh_armed = 0;
        CHECK(0, "OAVar: VarCat SEH should have unwound");
    } else {
        CHECK(dl.refs == 1, "OAVar: VarCat SEH unwind released ResolvedVar rl (refs=%ld)", (long)dl.refs);
    }

    dr.throw_on_invoke = 1;
    g_seh_armed = 1;
    if (setjmp(g_seh_jmp) == 0) {
        VarAdd(&vl, &vr, &vres);
        g_seh_armed = 0;
        CHECK(0, "OAVar: VarAdd SEH should have unwound");
    } else {
        CHECK(dl.refs == 1, "OAVar: VarAdd SEH unwind released ResolvedVar rl (refs=%ld)", (long)dl.refs);
    }
}

/* =========================================================================
 * 8. oleaut32_typelib.cpp (SIB-H16IO-17)
 * ========================================================================= */
static void *g_dcf_page;
static LONG WINAPI dcf_unmap_callee(void)
{
    if (g_dcf_page) {
        void *pg = g_dcf_page;
        g_dcf_page = NULL;
        protect_noaccess(pg);
    }
    return 42;
}

static void test_oleaut32_typelib(void *page)
{
    /* 8a. DispCallFunc post-AppCall unmapped res -> E_INVALIDARG (no host SIGSEGV) */
    protect_rw(page);
    g_dcf_page = page;
    HRESULT hr = DispCallFunc(NULL, (ULONG_PTR)(void *)dcf_unmap_callee, CC_STDCALL, VT_I4, 0, NULL, NULL, (VARIANT *)page);
    protect_rw(page);
    CHECK(hr == E_INVALIDARG && g_dcf_page == NULL,
          "TLB: DispCallFunc unmapped res -> E_INVALIDARG (hr=0x%lx)", (unsigned long)hr);

    /* 8b. TypeInfoImpl::GetDocumentation with unmapped output pointer + cross-arch TKIND_ALIAS GetTypeAttr */
    WCHAR tmp_dir[MAX_PATH], tlb_path[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_dir);
    wsprintfW(tlb_path, L"%sh16_tlb_doc_%lu.tlb", tmp_dir, (unsigned long)GetCurrentProcessId());
    ICreateTypeLib2 *ctl = NULL;
#ifdef _WIN64
    SYSKIND xarch = SYS_WIN32;
#else
    SYSKIND xarch = SYS_WIN64;
#endif
    if (SUCCEEDED(CreateTypeLib2(xarch, tlb_path, &ctl)) && ctl) {
        ICreateTypeLib2_SetName(ctl, (LPOLESTR)L"H16DocLib");
        ICreateTypeInfo *cti = NULL, *cti_al = NULL;
        ITypeInfo *rec_ti = NULL;
        if (SUCCEEDED(ICreateTypeLib2_CreateTypeInfo(ctl, (LPOLESTR)L"DocRec", TKIND_RECORD, &cti)) && cti) {
            ICreateTypeInfo_SetDocString(cti, (LPOLESTR)L"Test doc");
            VARDESC vd;
            memset(&vd, 0, sizeof(vd));
            vd.memid = 1; vd.varkind = VAR_PERINSTANCE; vd.elemdescVar.tdesc.vt = VT_I4;
            ICreateTypeInfo_AddVarDesc(cti, 0, &vd);
            ICreateTypeInfo_LayOut(cti);
            ICreateTypeInfo_QueryInterface(cti, &IID_ITypeInfo, (void **)&rec_ti);
            ICreateTypeInfo_Release(cti);
        }
        if (rec_ti && SUCCEEDED(ICreateTypeLib2_CreateTypeInfo(ctl, (LPOLESTR)L"DocAlias", TKIND_ALIAS, &cti_al)) && cti_al) {
            HREFTYPE href = 0;
            if (SUCCEEDED(ICreateTypeInfo_AddRefTypeInfo(cti_al, rec_ti, &href))) {
                TYPEDESC td;
                memset(&td, 0, sizeof(td));
                td.vt = VT_USERDEFINED;
                td.hreftype = href;
                ICreateTypeInfo_SetTypeDescAlias(cti_al, &td);
            }
            ICreateTypeInfo_LayOut(cti_al);
            ICreateTypeInfo_Release(cti_al);
        }
        if (rec_ti) ITypeInfo_Release(rec_ti);
        hr = ICreateTypeLib2_SaveAllChanges(ctl);
        ICreateTypeLib2_Release(ctl);
        if (SUCCEEDED(hr)) {
            ITypeLib *tl = NULL;
            if (SUCCEEDED(LoadTypeLibEx(tlb_path, REGKIND_NONE, &tl)) && tl) {
                ITypeInfo *ti = NULL;
                if (SUCCEEDED(ITypeLib_GetTypeInfo(tl, 0, &ti)) && ti) {
                    protect_noaccess(page);
                    BSTR nm = NULL;
                    hr = ITypeInfo_GetDocumentation(ti, MEMBERID_NIL, &nm, (BSTR *)page, NULL, NULL);
                    protect_rw(page);
                    CHECK(hr == E_POINTER && nm == NULL,
                          "TLB: GetDocumentation unmapped doc -> E_POINTER, nm=NULL (hr=0x%lx nm=%p)",
                          (unsigned long)hr, (void *)nm);
                    if (nm) SysFreeString(nm);
                    ITypeInfo_Release(ti);
                }
                /* Cross-arch TKIND_ALIAS (VT_USERDEFINED) GetTypeAttr: tt_undo_left_below preserves a_undo & self_undo */
                ITypeInfo *al_ti = NULL;
                if (SUCCEEDED(ITypeLib_GetTypeInfo(tl, 1, &al_ti)) && al_ti) {
                    TYPEATTR *ta = NULL;
                    hr = ITypeInfo_GetTypeAttr(al_ti, &ta);
                    CHECK(hr == S_OK && ta != NULL && ta->typekind == TKIND_ALIAS && ta->cbSizeInstance == 4,
                          "TLB: cross-arch TKIND_ALIAS GetTypeAttr ok (hr=0x%lx ta=%p kind=%d sz=%lu)",
                          (unsigned long)hr, (void *)ta, ta ? (int)ta->typekind : -1, ta ? (unsigned long)ta->cbSizeInstance : 0UL);
                    if (ta) ITypeInfo_ReleaseTypeAttr(al_ti, ta);
                    /* Verify refcount stayed intact (no double-Release) */
                    ITypeInfo_AddRef(al_ti);
                    ULONG r = ITypeInfo_Release(al_ti);
                    CHECK(r >= 1, "TLB: cross-arch TKIND_ALIAS refcount intact (r=%lu)", (unsigned long)r);
                    ITypeInfo_Release(al_ti);
                }
                ITypeLib_Release(tl);
            }
        }
        DeleteFileW(tlb_path);
    }
}

int main(void)
{
    PVOID veh = AddVectoredExceptionHandler(1, test_seh_veh);
    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    HMODULE hCombase = LoadLibraryW(L"combase.dll");
    if (hCombase) {
        fnWcs   = (PFN_WindowsCreateString)GetProcAddress(hCombase, "WindowsCreateString");
        fnWds   = (PFN_WindowsDeleteString)GetProcAddress(hCombase, "WindowsDeleteString");
        fnRoGet = (PFN_RoGetActivationFactory)GetProcAddress(hCombase, "RoGetActivationFactory");
        fnRoAct = (PFN_RoActivateInstance)GetProcAddress(hCombase, "RoActivateInstance");
        PFN_RoInitialize fnRoInit = (PFN_RoInitialize)GetProcAddress(hCombase, "RoInitialize");
        if (fnRoInit) fnRoInit(1 /* RO_INIT_MULTITHREADED */);
    }

    void *page = alloc_guard_page();
    CHECK(page != NULL, "alloc_guard_page ok");
    if (page) {
        test_windows_storage(page);
        test_winrt_net(page);
        test_coremessaging(page);
        test_winrt_classes_ext(page);
        test_ole32_propset(page);
        test_oleaut32_ext();
        test_oleaut32_var();
        test_oleaut32_typelib(page);
        VirtualFree(page, 0, MEM_RELEASE);
    }

    if (veh) RemoveVectoredExceptionHandler(veh);
    CoUninitialize();

    if (g_fails) {
        printf("TEST_H16_WINRT_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H16_WINRT_1440 OK\n");
    return 0;
}
