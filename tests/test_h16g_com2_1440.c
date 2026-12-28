/*
 * test_h16g_com2_1440.c — Dual-arch regression tests for Hunt-16 P4A COM/WinRT/OLE Worker 2:
 *   - H16G-12: winrt_classes_ext SelfPin + post-AppCall tt_poke (Uri::Equals, JsonObject::SetNamedValue,
 *              MemoryBufferReference::add_Closed, ToastNotification::get_Content, CompletedAsyncAction)
 *   - H16G-14: oleaut32_ext SelfPin + BSTR/VARIANT leak fixes (OleFont::IsEqual, FontPoint::Advise,
 *              OleFontPropBagTearOff::Load)
 *   - H16G-15: ole32_propset PropSetStg SelfPin, Enum non-throwing/SEH-safe items, post-AppCall tt_poke
 *   - H16G-16: ole32_moniker PointerMoniker ctor AddRef SEH + post-AppCall tt_poke, ParseDisplayName
 *              pdn SEH release, unprobed out-ptrs, CreateGenericComposite TOCTOU
 *   - H16G-17: windows_storage / winrt_net / comsvcs / comdlg / ole32_comcat SelfPin + post-AppCall tt_poke
 *   - H16G-18: winrt RestrictedError SelfPin + tt_poke, RoRegisterForApartmentShutdown + GameBar rollback
 *   - H16G-19: combase_internal_ext / combase_winrt_co_ext post-AppCall tt_poke + rollback (InternalMarshalObjRef,
 *              InternalDoATClassCreate, GetFuncDescs)
 *   - H16G-22: actctx read_file < 4 KiB stack frame manifest loading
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
        printf("FAIL [test_h16g_com2_1440:%d]: ", __LINE__); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        fflush(stdout); \
    } \
} while (0)

/* ---- SEH VEH helper ---- */
static const DWORD kTestSehCode = 0xE0164422UL;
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
typedef HRESULT (WINAPI *PFN_SetRestrictedErrorInfo)(void *);
typedef HRESULT (WINAPI *PFN_GetRestrictedErrorInfo)(void **);
typedef HRESULT (WINAPI *PFN_RoRegisterForApartmentShutdown)(void *, UINT64 *, void **);
typedef HRESULT (WINAPI *PFN_RoUnregisterForApartmentShutdown)(void *);

static PFN_WindowsCreateString fnWcs;
static PFN_WindowsDeleteString fnWds;
static PFN_RoGetActivationFactory fnRoGet;
static PFN_RoActivateInstance fnRoAct;
static PFN_SetRestrictedErrorInfo fnSetRei;
static PFN_GetRestrictedErrorInfo fnGetRei;
static PFN_RoRegisterForApartmentShutdown fnRegApt;
static PFN_RoUnregisterForApartmentShutdown fnUnregApt;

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
    const MockVtbl *lpVtbl;
    LONG refs;
    int addref_calls;
    int release_calls;
    int throw_on_addref;
    int throw_on_slot3;
    int protect_on_addref;
    int protect_on_release;
    int protect_on_qi;
    void *page_to_protect;
    IUnknown *drop_on_addref;
    IUnknown *drop_on_qi;
    IUnknown *drop_on_slot3;
    IUnknown *qi_ret;
    GUID qi_match;
    int qi_has_match;
    void **clobber_ptr;
    void *clobber_val;
    int slot3_calls;
    HANDLE ev_on_slot3;
};

static HRESULT WINAPI mock_qi(MockObj *self, REFIID riid, void **out)
{
    if (self->drop_on_qi) {
        IUnknown *d = self->drop_on_qi;
        self->drop_on_qi = NULL;
        IUnknown_Release(d);
    }
    if (self->protect_on_qi && self->page_to_protect) {
        self->protect_on_qi = 0;
        protect_noaccess(self->page_to_protect);
    }
    if (!out) return E_POINTER;
    *out = NULL;
    if (self->qi_has_match && IsEqualGUID(riid, &self->qi_match)) {
        if (self->qi_ret) {
            IUnknown_AddRef(self->qi_ret);
            *out = self->qi_ret;
            return S_OK;
        }
        InterlockedIncrement(&self->refs);
        *out = self;
        return S_OK;
    }
    if (IsEqualGUID(riid, &IID_IUnknown)) {
        InterlockedIncrement(&self->refs);
        *out = self;
        return S_OK;
    }
    return E_NOINTERFACE;
}

static ULONG WINAPI mock_addref(MockObj *self)
{
    self->addref_calls++;
    if (self->drop_on_addref) {
        IUnknown *d = self->drop_on_addref;
        self->drop_on_addref = NULL;
        IUnknown_Release(d);
    }
    if (self->clobber_ptr) {
        *self->clobber_ptr = self->clobber_val;
        self->clobber_ptr = NULL;
    }
    if (self->protect_on_addref && self->page_to_protect) {
        self->protect_on_addref = 0;
        protect_noaccess(self->page_to_protect);
    }
    if (self->throw_on_addref) {
        self->throw_on_addref = 0;
        RaiseException(kTestSehCode, 0, 0, NULL);
    }
    return (ULONG)InterlockedIncrement(&self->refs);
}

static ULONG WINAPI mock_release(MockObj *self)
{
    self->release_calls++;
    if (self->protect_on_release && self->page_to_protect) {
        self->protect_on_release = 0;
        protect_noaccess(self->page_to_protect);
    }
    return (ULONG)InterlockedDecrement(&self->refs);
}

static HRESULT WINAPI mock_slot3(MockObj *self, void *a, void *b, void *c, void *d)
{
    (void)a; (void)b; (void)c; (void)d;
    self->slot3_calls++;
    if (self->drop_on_slot3) {
        IUnknown *u = self->drop_on_slot3;
        self->drop_on_slot3 = NULL;
        IUnknown_Release(u);
    }
    if (self->ev_on_slot3) SetEvent(self->ev_on_slot3);
    if (self->throw_on_slot3) {
        self->throw_on_slot3 = 0;
        RaiseException(kTestSehCode, 0, 0, NULL);
    }
    return S_OK;
}

static HRESULT WINAPI mock_stub(MockObj *self, void *a, void *b, void *c, void *d)
{
    (void)self; (void)a; (void)b; (void)c; (void)d;
    return S_OK;
}

static const MockVtbl g_mock_vtbl = {
    mock_qi, mock_addref, mock_release,
    mock_slot3, mock_stub, mock_stub, mock_stub, mock_stub,
    mock_stub, mock_stub, mock_stub, mock_stub, mock_stub,
    mock_stub, mock_stub, mock_stub, mock_stub, mock_stub
};

static void init_mock(MockObj *m)
{
    memset(m, 0, sizeof(*m));
    m->lpVtbl = &g_mock_vtbl;
    m->refs = 1;
}

/* =========================================================================
 * 1. H16G-16: ole32_moniker (PointerMoniker + CreateGenericComposite)
 * ========================================================================= */
static void test_h16g_16_moniker(void *page)
{
    /* 1a. CreatePointerMoniker: ctor AddRef SEH unwind + post-AppCall unmapped *out */
    {
        MockObj obj;
        init_mock(&obj);
        obj.throw_on_addref = 1;
        IMoniker *mk = (IMoniker *)(uintptr_t)0x1234;
        g_seh_armed = 1;
        if (setjmp(g_seh_jmp) == 0) {
            CreatePointerMoniker((IUnknown *)&obj, &mk);
            g_seh_armed = 0;
            CHECK(0, "H16G-16: CreatePointerMoniker should have raised SEH");
        } else {
            CHECK(mk == NULL && obj.refs == 1,
                  "H16G-16: CreatePointerMoniker SEH unwind clean (mk=%p refs=%ld)", (void *)mk, (long)obj.refs);
        }

        /* Post-AppCall unmapped *out -> E_POINTER + balanced refcount */
        init_mock(&obj);
        protect_rw(page);
        obj.protect_on_addref = 1;
        obj.page_to_protect = page;
        HRESULT hr = CreatePointerMoniker((IUnknown *)&obj, (IMoniker **)page);
        protect_rw(page);
        CHECK(hr == E_POINTER && obj.refs == 1,
              "H16G-16: CreatePointerMoniker post-AppCall unmapped out -> E_POINTER & balanced refs (hr=0x%lx refs=%ld)",
              (unsigned long)hr, (long)obj.refs);
    }

    /* 1b. PointerMoniker::ParseDisplayName pdn SEH release + unprobed out-ptrs */
    {
        MockObj obj, pdn;
        init_mock(&obj);
        init_mock(&pdn);
        obj.qi_has_match = 1;
        obj.qi_match = IID_IParseDisplayName;
        obj.qi_ret = (IUnknown *)&pdn;
        pdn.throw_on_slot3 = 1;

        IMoniker *mk = NULL;
        HRESULT hr = CreatePointerMoniker((IUnknown *)&obj, &mk);
        CHECK(hr == S_OK && mk != NULL, "H16G-16: CreatePointerMoniker ok");
        if (mk) {
            ULONG eaten = 0;
            IMoniker *out_mk = NULL;
            g_seh_armed = 1;
            if (setjmp(g_seh_jmp) == 0) {
                IMoniker_ParseDisplayName(mk, NULL, NULL, (LPOLESTR)L"foo", &eaten, &out_mk);
                g_seh_armed = 0;
                CHECK(0, "H16G-16: ParseDisplayName should have raised SEH");
            } else {
                CHECK(pdn.refs == 1 && pdn.release_calls == 1,
                      "H16G-16: ParseDisplayName SEH released pdn (refs=%ld rel=%d)",
                      (long)pdn.refs, pdn.release_calls);
            }

            /* Unprobed out-ptrs on PointerMoniker methods -> E_POINTER (no crash) */
            protect_noaccess(page);
            CHECK(IMoniker_GetClassID(mk, (CLSID *)page) == E_POINTER, "H16G-16: GetClassID bad out");
            CHECK(IMoniker_BindToObject(mk, NULL, NULL, &IID_IUnknown, (void **)page) == E_POINTER, "H16G-16: BindToObject bad out");
            CHECK(IMoniker_Reduce(mk, NULL, 0, NULL, (IMoniker **)page) == E_POINTER, "H16G-16: Reduce bad out");
            CHECK(IMoniker_ComposeWith(mk, mk, FALSE, (IMoniker **)page) == E_POINTER, "H16G-16: ComposeWith bad out");
            CHECK(IMoniker_Enum(mk, TRUE, (IEnumMoniker **)page) == E_POINTER, "H16G-16: Enum bad out");
            CHECK(IMoniker_Hash(mk, (DWORD *)page) == E_POINTER, "H16G-16: Hash bad out");
            CHECK(IMoniker_Inverse(mk, (IMoniker **)page) == E_POINTER, "H16G-16: Inverse bad out");
            CHECK(IMoniker_CommonPrefixWith(mk, mk, (IMoniker **)page) == E_POINTER, "H16G-16: CommonPrefixWith bad out");
            CHECK(IMoniker_RelativePathTo(mk, mk, (IMoniker **)page) == E_POINTER, "H16G-16: RelativePathTo bad out");
            CHECK(IMoniker_GetDisplayName(mk, NULL, NULL, (LPOLESTR *)page) == E_POINTER, "H16G-16: GetDisplayName bad out");
            CHECK(IMoniker_ParseDisplayName(mk, NULL, NULL, (LPOLESTR)L"x", (ULONG *)page, &out_mk) == E_POINTER, "H16G-16: ParseDisplayName bad eaten");
            CHECK(IMoniker_IsSystemMoniker(mk, (DWORD *)page) == E_POINTER, "H16G-16: IsSystemMoniker bad out");
            protect_rw(page);

            IMoniker_Release(mk);
            CHECK(obj.refs == 1, "H16G-16: PointerMoniker released obj (refs=%ld)", (long)obj.refs);
        }
    }

    /* 1c. CreateGenericComposite TOCTOU & post-AppCall unmapped *out */
    {
        MockObj m;
        init_mock(&m);
        protect_rw(page);
        m.protect_on_addref = 1;
        m.page_to_protect = page;
        HRESULT hr = CreateGenericComposite((IMoniker *)&m, NULL, (IMoniker **)page);
        protect_rw(page);
        CHECK(hr == E_POINTER && m.refs == 1,
              "H16G-16: CreateGenericComposite unmapped out -> E_POINTER & balanced refs (hr=0x%lx refs=%ld)",
              (unsigned long)hr, (long)m.refs);
    }
}

/* =========================================================================
 * 2. H16G-18: winrt (RestrictedError, RoRegisterForApartmentShutdown) + winrt_gamebar
 * ========================================================================= */
typedef struct MockRei MockRei;
typedef struct {
    HRESULT (WINAPI *QI)(MockRei *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(MockRei *);
    ULONG   (WINAPI *Release)(MockRei *);
    HRESULT (WINAPI *GetErrorDetails)(MockRei *, BSTR *, HRESULT *, BSTR *, BSTR *);
    HRESULT (WINAPI *GetReference)(MockRei *, BSTR *);
} MockReiVtbl;

struct MockRei {
    const MockReiVtbl *lpVtbl;
    LONG refs;
    IUnknown *drop_on_addref;
    IUnknown *drop_on_details;
    void *page_to_protect;
    int protect_on_addref;
    int protect_on_details;
};

static HRESULT WINAPI mrei_qi(MockRei *s, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualGUID(riid, &IID_IUnknown)) { InterlockedIncrement(&s->refs); *out = s; return S_OK; }
    return E_NOINTERFACE; /* intentionally NOT IErrorInfo so SetRestrictedErrorInfo wraps in RestrictedError */
}
static ULONG WINAPI mrei_addref(MockRei *s)
{
    if (s->drop_on_addref) {
        IUnknown *d = s->drop_on_addref;
        s->drop_on_addref = NULL;
        IUnknown_Release(d);
    }
    if (s->protect_on_addref && s->page_to_protect) {
        s->protect_on_addref = 0;
        protect_noaccess(s->page_to_protect);
    }
    return (ULONG)InterlockedIncrement(&s->refs);
}
static ULONG WINAPI mrei_release(MockRei *s)
{
    return (ULONG)InterlockedDecrement(&s->refs);
}
static HRESULT WINAPI mrei_details(MockRei *s, BSTR *desc, HRESULT *err, BSTR *rdesc, BSTR *sid)
{
    if (s->drop_on_details) {
        IUnknown *d = s->drop_on_details;
        s->drop_on_details = NULL;
        IUnknown_Release(d);
    }
    if (s->protect_on_details && s->page_to_protect) {
        s->protect_on_details = 0;
        protect_noaccess(s->page_to_protect);
    }
    *desc = SysAllocString(L"desc");
    *err = E_FAIL;
    *rdesc = SysAllocString(L"rdesc");
    *sid = SysAllocString(L"sid");
    return S_OK;
}
static HRESULT WINAPI mrei_ref(MockRei *s, BSTR *ref) { (void)s; *ref = NULL; return S_OK; }
static const MockReiVtbl g_mrei_vtbl = { mrei_qi, mrei_addref, mrei_release, mrei_details, mrei_ref };

static void test_h16g_18_winrt_gamebar(void *page)
{
    static const GUID IID_IRestrictedErrorInfo_ = { 0x82BA7092, 0x4C88, 0x427D, { 0xA7, 0xBC, 0x16, 0xDD, 0x93, 0xFE, 0xB6, 0x7E } };

    /* 2a. RestrictedError::QueryInterface SelfPin + post-AppCall tt_poke */
    if (fnSetRei) {
        MockRei rei;
        memset(&rei, 0, sizeof(rei));
        rei.lpVtbl = &g_mrei_vtbl;
        rei.refs = 1;
        HRESULT hr = fnSetRei(&rei);
        CHECK(hr == S_OK, "H16G-18: SetRestrictedErrorInfo ok (hr=0x%lx)", (unsigned long)hr);
        IErrorInfo *ei = NULL;
        hr = GetErrorInfo(0, &ei);
        CHECK(hr == S_OK && ei != NULL, "H16G-18: GetErrorInfo ok");
        if (ei) {
            protect_rw(page);
            rei.drop_on_addref = (IUnknown *)ei;
            rei.protect_on_addref = 1;
            rei.page_to_protect = page;
            hr = IErrorInfo_QueryInterface(ei, &IID_IRestrictedErrorInfo_, (void **)page);
            protect_rw(page);
            CHECK(hr == E_POINTER && rei.drop_on_addref == NULL && rei.refs == 1,
                  "H16G-18: RestrictedError::QI SelfPin + unmapped out (hr=0x%lx refs=%ld)",
                  (unsigned long)hr, (long)rei.refs);
        }

        /* 2b. RestrictedError::GetDescription SelfPin + post-AppCall tt_poke */
        memset(&rei, 0, sizeof(rei));
        rei.lpVtbl = &g_mrei_vtbl;
        rei.refs = 1;
        fnSetRei(&rei);
        ei = NULL;
        if (GetErrorInfo(0, &ei) == S_OK && ei) {
            protect_rw(page);
            rei.drop_on_details = (IUnknown *)ei;
            rei.protect_on_details = 1;
            rei.page_to_protect = page;
            hr = IErrorInfo_GetDescription(ei, (BSTR *)page);
            protect_rw(page);
            CHECK(hr == E_POINTER && rei.drop_on_details == NULL && rei.refs == 1,
                  "H16G-18: RestrictedError::GetDescription SelfPin + unmapped out (hr=0x%lx refs=%ld)",
                  (unsigned long)hr, (long)rei.refs);
        }
    }

    /* 2c. RoRegisterForApartmentShutdown rollback on post-AppCall unmapped cookie */
    if (fnRegApt) {
        MockObj cb;
        init_mock(&cb);
        protect_rw(page);
        cb.protect_on_addref = 1;
        cb.page_to_protect = page;
        UINT64 apt_id = 0;
        HRESULT hr = fnRegApt(&cb, &apt_id, (void **)page);
        protect_rw(page);
        CHECK(hr == E_POINTER && cb.refs == 1,
              "H16G-18: RoRegisterForApartmentShutdown rollback (hr=0x%lx refs=%ld)",
              (unsigned long)hr, (long)cb.refs);
    }

    /* 2d. GameBar add_VisibilityChanged rollback on post-AppCall unmapped token */
    if (fnRoGet && fnWcs && fnWds) {
        static const GUID IID_IGameBarStatics_ = { 0x1DB9A292, 0xCC78, 0x4173, { 0xBE, 0x45, 0xB6, 0x1E, 0x67, 0x28, 0x3E, 0xA7 } };
        typedef struct {
            HRESULT (WINAPI *QI)(void *, REFIID, void **);
            ULONG   (WINAPI *AddRef)(void *);
            ULONG   (WINAPI *Release)(void *);
            void *iids, *name, *trust;
            HRESULT (WINAPI *add_Vis)(void *, void *, EventRegTok *);
        } GbVtbl;
        HSTRING_ cls = NULL;
        fnWcs(L"Windows.Gaming.UI.GameBar", 25, &cls);
        struct { GbVtbl *lpVtbl; } *gb = NULL;
        HRESULT hr = fnRoGet(cls, &IID_IGameBarStatics_, (void **)&gb);
        if (SUCCEEDED(hr) && gb) {
            /* Win11 26100 (p8r6 sat_com/winrt_gamebar): add_VisibilityChanged QIs for IEventHandler<IInspectable*>. */
            static const GUID IID_IEventHandler_IInspectable_ = { 0xC50898F6, 0xC536, 0x5F47, { 0x85, 0x83, 0x8B, 0x2C, 0x24, 0x38, 0xA1, 0x3B } };
            MockObj h;
            init_mock(&h);
            protect_rw(page);
            h.qi_has_match = 1;
            h.qi_match = IID_IEventHandler_IInspectable_;
            h.protect_on_qi = 1;
            h.page_to_protect = page;
            hr = gb->lpVtbl->add_Vis(gb, &h, (EventRegTok *)page);
            protect_rw(page);
            CHECK(hr == E_POINTER && h.refs == 1,
                  "H16G-18: GameBar add_VisibilityChanged rollback (hr=0x%lx refs=%ld)",
                  (unsigned long)hr, (long)h.refs);
            gb->lpVtbl->Release(gb);
        } else {
            CHECK(0, "H16G-18: GameBar factory activation failed (hr=0x%lx)", (unsigned long)hr);
        }
        fnWds(cls);
    }
}

/* =========================================================================
 * 3. H16G-17: comdlg, comsvcs, winrt_net, ole32_comcat
 * ========================================================================= */
typedef struct MockHostName MockHostName;
typedef struct {
    HRESULT (WINAPI *QI)(MockHostName *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(MockHostName *);
    ULONG   (WINAPI *Release)(MockHostName *);
    void *iids, *name, *trust;
    HRESULT (WINAPI *get_IPInfo)(MockHostName *, void **);
    HRESULT (WINAPI *get_RawName)(MockHostName *, HSTRING_ *);
    HRESULT (WINAPI *get_DisplayName)(MockHostName *, HSTRING_ *);
    HRESULT (WINAPI *get_CanonicalName)(MockHostName *, HSTRING_ *);
    HRESULT (WINAPI *get_Type)(MockHostName *, int32_t *);
    HRESULT (WINAPI *IsEqual)(MockHostName *, void *, BYTE *);
} MockHostNameVtbl;
struct MockHostName {
    const MockHostNameVtbl *lpVtbl;
    LONG refs;
    IUnknown *drop_on_type;
    void *page_to_protect;
};
static HRESULT WINAPI mhn_qi(MockHostName *s, REFIID r, void **o) { (void)s; (void)r; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI mhn_ar(MockHostName *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI mhn_rl(MockHostName *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI mhn_stub(MockHostName *s, void **o) { (void)s; if (o) *o = NULL; return S_OK; }
static HRESULT WINAPI mhn_canon(MockHostName *s, HSTRING_ *v)
{
    if (s->page_to_protect) protect_noaccess(s->page_to_protect);
    return fnWcs(L"example.com", 11, v);
}
static HRESULT WINAPI mhn_type(MockHostName *s, int32_t *t)
{
    if (s->drop_on_type) {
        IUnknown *d = s->drop_on_type;
        s->drop_on_type = NULL;
        IUnknown_Release(d);
    }
    *t = 0; /* HOST_DOMAIN (HostNameType_DomainName) */
    return S_OK;
}
static HRESULT WINAPI mhn_eq(MockHostName *s, void *o, BYTE *e) { (void)s; (void)o; *e = 0; return S_OK; }
static const MockHostNameVtbl g_mhn_vtbl = {
    mhn_qi, mhn_ar, mhn_rl, (void *)mhn_stub, (void *)mhn_stub, (void *)mhn_stub,
    mhn_stub, (void *)mhn_stub, (void *)mhn_stub, mhn_canon, mhn_type, mhn_eq
};

static LRESULT CALLBACK sync_wnd_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == 0x03E0 /* WM_DDE_FIRST */) {
        ISynchronize *syn = (ISynchronize *)lp;
        ISynchronize_Signal(syn);
        ISynchronize_Release(syn); /* drop caller's last ref while ResetEvent::Wait is active! */
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

static void test_h16g_17_misc_selfpin(void *page)
{
    /* 3a. comdlg FileDialog::Advise SelfPin + post-AppCall unmapped cookie */
    {
        IFileOpenDialog *dlg = NULL;
        HRESULT hr = CoCreateInstance(&CLSID_FileOpenDialog, NULL, CLSCTX_INPROC_SERVER, &IID_IFileOpenDialog, (void **)&dlg);
        CHECK(SUCCEEDED(hr) && dlg != NULL, "H16G-17: FileOpenDialog create ok");
        if (dlg) {
            MockObj ev;
            init_mock(&ev);
            protect_rw(page);
            ev.drop_on_addref = (IUnknown *)dlg;
            ev.protect_on_addref = 1;
            ev.page_to_protect = page;
            hr = IFileOpenDialog_Advise(dlg, (IFileDialogEvents *)&ev, (DWORD *)page);
            protect_rw(page);
            CHECK(hr == E_POINTER && ev.drop_on_addref == NULL && ev.refs == 1,
                  "H16G-17: FileDialog::Advise SelfPin + unmapped cookie (hr=0x%lx refs=%ld)",
                  (unsigned long)hr, (long)ev.refs);
        }
    }

    /* 3b. comsvcs ServiceActivity::AsynchronousCall SelfPin */
    {
        static const GUID CLSID_SvcCfg = { 0xecabb0c8, 0x7f19, 0x11d2, { 0x97, 0x8e, 0x00, 0x00, 0xf8, 0x75, 0x7e, 0x2a } };
        static const GUID IID_SvcAct   = { 0x67532e0c, 0x9e2f, 0x4450, { 0xa3, 0x54, 0x03, 0x56, 0x33, 0x94, 0x4e, 0x17 } };
        typedef HRESULT (WINAPI *PFN_CoCreateActivity)(IUnknown *, REFIID, void **);
        typedef struct {
            HRESULT (WINAPI *QI)(void *, REFIID, void **);
            ULONG   (WINAPI *AddRef)(void *);
            ULONG   (WINAPI *Release)(void *);
            HRESULT (WINAPI *SyncCall)(void *, void *);
            HRESULT (WINAPI *AsyncCall)(void *, void *);
        } SvcActVtbl;
        HMODULE hOle = GetModuleHandleW(L"ole32.dll");
        PFN_CoCreateActivity fnAct = hOle ? (PFN_CoCreateActivity)GetProcAddress(hOle, "CoCreateActivity") : NULL;
        if (!fnAct) {
            HMODULE hCsv = LoadLibraryW(L"comsvcs.dll");
            if (hCsv) fnAct = (PFN_CoCreateActivity)GetProcAddress(hCsv, "CoCreateActivity");
        }
        IUnknown *cfg = NULL;
        if (fnAct && SUCCEEDED(CoCreateInstance(&CLSID_SvcCfg, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&cfg)) && cfg) {
            struct { SvcActVtbl *lpVtbl; } *act = NULL;
            if (SUCCEEDED(fnAct(cfg, &IID_SvcAct, (void **)&act)) && act) {
                MockObj call;
                init_mock(&call);
                HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
                call.ev_on_slot3 = ev;
                call.drop_on_addref = (IUnknown *)act; /* drop caller's last ref during pIServiceCall->AddRef()! */
                HRESULT hr = act->lpVtbl->AsyncCall(act, &call);
                CHECK(hr == S_OK && call.drop_on_addref == NULL,
                      "H16G-17: ServiceActivity::AsynchronousCall SelfPin (hr=0x%lx)", (unsigned long)hr);
                if (ev) {
                    DWORD w = WaitForSingleObject(ev, 2000);
                    CHECK(w == WAIT_OBJECT_0 && call.slot3_calls == 1,
                          "H16G-17: ServiceActivity async OnCall ran (w=%lu calls=%d)", (unsigned long)w, call.slot3_calls);
                    /* Wait briefly for worker cleanup to release call */
                    for (int i = 0; i < 50 && call.refs > 1; i++) Sleep(5);
                    CloseHandle(ev);
                }
            }
            IUnknown_Release(cfg);
        }
    }

    /* 3c. winrt_net HostName::IsEqual SelfPin + post-AppCall tt_poke */
    if (fnRoGet && fnWcs && fnWds) {
        static const GUID IID_IHostNameFac = { 0x458c23ed, 0x712f, 0x4576, { 0xad, 0xf1, 0xc2, 0x0b, 0x2c, 0x64, 0x35, 0x58 } };
        typedef struct {
            HRESULT (WINAPI *QI)(void *, REFIID, void **);
            ULONG   (WINAPI *AddRef)(void *);
            ULONG   (WINAPI *Release)(void *);
            void *iids, *name, *trust;
            HRESULT (WINAPI *CreateHostName)(void *, HSTRING_, void **);
        } HnFacVtbl;
        HSTRING_ cls = NULL, host = NULL;
        fnWcs(L"Windows.Networking.HostName", 27, &cls);
        fnWcs(L"example.com", 11, &host);
        struct { HnFacVtbl *lpVtbl; } *fac = NULL;
        if (SUCCEEDED(fnRoGet(cls, &IID_IHostNameFac, (void **)&fac)) && fac) {
            struct { MockHostNameVtbl *lpVtbl; } *hn = NULL;
            if (SUCCEEDED(fac->lpVtbl->CreateHostName(fac, host, (void **)&hn)) && hn) {
                MockHostName other = { &g_mhn_vtbl, 1, (IUnknown *)hn, page };
                protect_rw(page);
                HRESULT hr = hn->lpVtbl->IsEqual((MockHostName *)hn, &other, (BYTE *)page);
                protect_rw(page);
                CHECK(hr == E_POINTER && other.drop_on_type == NULL,
                      "H16G-17: HostName::IsEqual SelfPin + unmapped eq (hr=0x%lx)", (unsigned long)hr);
            }
            fac->lpVtbl->Release(fac);
        }
        fnWds(host);
        fnWds(cls);
    }

    /* 3d. ole32_comcat ResetEvent::Wait SelfPin across STA message pump */
    {
        static const GUID CLSID_MRE = { 0x0000032C, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
        ISynchronize *syn = NULL;
        HRESULT hr = CoCreateInstance(&CLSID_MRE, NULL, CLSCTX_INPROC_SERVER, &IID_ISynchronize, (void **)&syn);
        CHECK(SUCCEEDED(hr) && syn != NULL, "H16G-17: ManualResetEvent create ok");
        if (syn) {
            WNDCLASSW wc;
            memset(&wc, 0, sizeof(wc));
            wc.lpfnWndProc = sync_wnd_proc;
            wc.hInstance = GetModuleHandleW(NULL);
            wc.lpszClassName = L"H16G17SyncWnd";
            RegisterClassW(&wc);
            HWND hwnd = CreateWindowExW(0, wc.lpszClassName, L"", 0, 0, 0, 0, 0, HWND_MESSAGE, NULL, wc.hInstance, NULL);
            if (hwnd) {
                PostMessageW(hwnd, 0x03E0 /* WM_DDE_FIRST */, 0, (LPARAM)syn);
                hr = ISynchronize_Wait(syn, 0, 1000);
                CHECK(hr == S_OK, "H16G-17: ResetEvent::Wait SelfPin survived STA release (hr=0x%lx)", (unsigned long)hr);
                DestroyWindow(hwnd);
            } else {
                ISynchronize_Release(syn);
            }
        }
    }
}

/* =========================================================================
 * 4. H16G-15: ole32_propset (PropSetStg Create/Open/Enum/QI SelfPin + SEH + tt_poke)
 * ========================================================================= */
typedef struct WrapLockBytes WrapLockBytes;
typedef struct {
    HRESULT (WINAPI *QI)(WrapLockBytes *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(WrapLockBytes *);
    ULONG   (WINAPI *Release)(WrapLockBytes *);
    HRESULT (WINAPI *ReadAt)(WrapLockBytes *, ULARGE_INTEGER, void *, ULONG, ULONG *);
    HRESULT (WINAPI *WriteAt)(WrapLockBytes *, ULARGE_INTEGER, const void *, ULONG, ULONG *);
    HRESULT (WINAPI *Flush)(WrapLockBytes *);
    HRESULT (WINAPI *SetSize)(WrapLockBytes *, ULARGE_INTEGER);
    HRESULT (WINAPI *LockRegion)(WrapLockBytes *, ULARGE_INTEGER, ULARGE_INTEGER, DWORD);
    HRESULT (WINAPI *UnlockRegion)(WrapLockBytes *, ULARGE_INTEGER, ULARGE_INTEGER, DWORD);
    HRESULT (WINAPI *Stat)(WrapLockBytes *, STATSTG *, DWORD);
} WrapLockBytesVtbl;
struct WrapLockBytes {
    const WrapLockBytesVtbl *lpVtbl;
    LONG refs;
    ILockBytes *inner;
    void *protect_on_write;
    int throw_on_read;
};
static HRESULT WINAPI wlb_qi(WrapLockBytes *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    *o = NULL;
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &IID_ILockBytes)) {
        InterlockedIncrement(&s->refs);
        *o = s;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI wlb_ar(WrapLockBytes *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI wlb_rl(WrapLockBytes *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI wlb_read(WrapLockBytes *s, ULARGE_INTEGER off, void *pv, ULONG cb, ULONG *pcb)
{
    if (s->throw_on_read) {
        s->throw_on_read = 0;
        RaiseException(kTestSehCode, 0, 0, NULL);
    }
    return ILockBytes_ReadAt(s->inner, off, pv, cb, pcb);
}
static HRESULT WINAPI wlb_write(WrapLockBytes *s, ULARGE_INTEGER off, const void *pv, ULONG cb, ULONG *pcb)
{
    if (s->protect_on_write) {
        void *p = s->protect_on_write;
        s->protect_on_write = NULL;
        protect_noaccess(p);
    }
    return ILockBytes_WriteAt(s->inner, off, pv, cb, pcb);
}
static HRESULT WINAPI wlb_flush(WrapLockBytes *s) { return ILockBytes_Flush(s->inner); }
static HRESULT WINAPI wlb_setsize(WrapLockBytes *s, ULARGE_INTEGER cb) { return ILockBytes_SetSize(s->inner, cb); }
static HRESULT WINAPI wlb_lock(WrapLockBytes *s, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD t) { return ILockBytes_LockRegion(s->inner, o, c, t); }
static HRESULT WINAPI wlb_unlock(WrapLockBytes *s, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD t) { return ILockBytes_UnlockRegion(s->inner, o, c, t); }
static HRESULT WINAPI wlb_stat(WrapLockBytes *s, STATSTG *p, DWORD f) { return ILockBytes_Stat(s->inner, p, f); }
static const WrapLockBytesVtbl g_wlb_vtbl = {
    wlb_qi, wlb_ar, wlb_rl, wlb_read, wlb_write, wlb_flush, wlb_setsize, wlb_lock, wlb_unlock, wlb_stat
};

static void test_h16g_15_propset(void *page)
{
    static const GUID FMTID_Test16 = { 0x11223344, 0x5566, 0x7788, { 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01 } };
    ILockBytes *inner_lb = NULL;
    HRESULT hr = CreateILockBytesOnHGlobal(NULL, TRUE, &inner_lb);
    CHECK(SUCCEEDED(hr) && inner_lb != NULL, "H16G-15: CreateILockBytesOnHGlobal ok");
    if (!inner_lb) return;

    WrapLockBytes wlb;
    memset(&wlb, 0, sizeof(wlb));
    wlb.lpVtbl = &g_wlb_vtbl;
    wlb.refs = 1;
    wlb.inner = inner_lb;

    IStorage *stg = NULL;
    hr = StgCreateDocfileOnILockBytes((ILockBytes *)&wlb, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &stg);
    CHECK(SUCCEEDED(hr) && stg != NULL, "H16G-15: StgCreateDocfileOnILockBytes ok (hr=0x%lx)", (unsigned long)hr);
    if (stg) {
        IPropertySetStorage *pss = NULL;
        hr = IStorage_QueryInterface(stg, &IID_IPropertySetStorage, (void **)&pss);
        CHECK(SUCCEEDED(hr) && pss != NULL, "H16G-15: QI IPropertySetStorage ok (hr=0x%lx)", (unsigned long)hr);
        if (pss) {
            /* 4a. PropSetStg::Create post-AppCall unmapped *out -> E_POINTER (no crash, rolls back) */
            protect_rw(page);
            wlb.protect_on_write = page;
            hr = IPropertySetStorage_Create(pss, &FMTID_Test16, NULL, 0, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, (IPropertyStorage **)page);
            protect_rw(page);
            CHECK(hr == E_POINTER && wlb.protect_on_write == NULL,
                  "H16G-15: PropSetStg::Create post-AppCall unmapped out -> E_POINTER (hr=0x%lx)", (unsigned long)hr);

            /* 4b. Normal Create + Enum + SEH unwind inside ReadAt during Enum */
            IPropertyStorage *ps = NULL;
            hr = IPropertySetStorage_Create(pss, &FMTID_Test16, NULL, 0, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, &ps);
            CHECK(SUCCEEDED(hr) && ps != NULL, "H16G-15: PropSetStg::Create normal ok (hr=0x%lx)", (unsigned long)hr);
            if (ps) IPropertyStorage_Release(ps);

            IEnumSTATPROPSETSTG *ep = NULL;
            hr = IPropertySetStorage_Enum(pss, &ep);
            CHECK(SUCCEEDED(hr) && ep != NULL, "H16G-15: PropSetStg::Enum normal ok (hr=0x%lx)", (unsigned long)hr);
            if (ep) {
                STATPROPSETSTG st = {0};
                ULONG got = 0;
                hr = IEnumSTATPROPSETSTG_Next(ep, 1, &st, &got);
                CHECK(hr == S_OK && got == 1 && IsEqualGUID(&st.fmtid, &FMTID_Test16),
                      "H16G-15: Enum returned created propset (hr=0x%lx got=%lu)", (unsigned long)hr, (unsigned long)got);
                IEnumSTATPROPSETSTG_Release(ep);
            }

            wlb.throw_on_read = 1;
            ep = NULL;
            g_seh_armed = 1;
            if (setjmp(g_seh_jmp) == 0) {
                IPropertySetStorage_Enum(pss, &ep);
                g_seh_armed = 0;
                if (ep) IEnumSTATPROPSETSTG_Release(ep);
            } else {
                CHECK(ep == NULL, "H16G-15: PropSetStg::Enum SEH unwind clean");
            }
            wlb.throw_on_read = 0;
            IPropertySetStorage_Release(pss);
        }
        IStorage_Release(stg);
    }
    ILockBytes_Release(inner_lb);
}

/* =========================================================================
 * 5. H16G-14: oleaut32_ext (OleFont::IsEqual, FontPoint::Advise, OleFontPropBagTearOff::Load)
 * ========================================================================= */
typedef struct MockPropBag MockPropBag;
typedef struct {
    HRESULT (WINAPI *QI)(MockPropBag *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(MockPropBag *);
    ULONG   (WINAPI *Release)(MockPropBag *);
    HRESULT (WINAPI *Read)(MockPropBag *, LPCOLESTR, VARIANT *, IErrorLog *);
    HRESULT (WINAPI *Write)(MockPropBag *, LPCOLESTR, VARIANT *);
} MockPropBagVtbl;
struct MockPropBag {
    const MockPropBagVtbl *lpVtbl;
    LONG refs;
    int read_idx;
    IUnknown *drop_on_read;
    MockObj *var_unk;
    int throw_on_second;
};
static HRESULT WINAPI mpb_qi(MockPropBag *s, REFIID r, void **o) { (void)s; (void)r; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI mpb_ar(MockPropBag *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI mpb_rl(MockPropBag *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI mpb_read(MockPropBag *s, LPCOLESTR name, VARIANT *v, IErrorLog *log)
{
    (void)name; (void)log;
    int idx = s->read_idx++;
    if (idx == 0) {
        if (s->drop_on_read) {
            IUnknown *d = s->drop_on_read;
            s->drop_on_read = NULL;
            IUnknown_Release(d);
        }
        v->vt = VT_BSTR;
        v->bstrVal = SysAllocString(L"Arial");
        return S_OK;
    }
    if (idx == 1 && s->var_unk) {
        v->vt = VT_UNKNOWN;
        v->punkVal = (IUnknown *)s->var_unk;
        IUnknown_AddRef(v->punkVal);
        if (s->throw_on_second) {
            /* Return S_OK so Load holds v across VariantChangeTypeEx; make var_unk->QI raise SEH! */
            return S_OK;
        }
        return S_OK;
    }
    return E_INVALIDARG;
}
static HRESULT WINAPI mpb_write(MockPropBag *s, LPCOLESTR n, VARIANT *v) { (void)s; (void)n; (void)v; return S_OK; }
static const MockPropBagVtbl g_mpb_vtbl = { mpb_qi, mpb_ar, mpb_rl, mpb_read, mpb_write };

static HRESULT WINAPI throw_qi(MockObj *self, REFIID riid, void **out)
{
    (void)self; (void)riid; (void)out;
    RaiseException(kTestSehCode, 0, 0, NULL);
    return E_NOINTERFACE;
}
static MockVtbl g_throw_qi_vtbl;

typedef struct MockFont MockFont;
typedef struct {
    HRESULT (WINAPI *QI)(MockFont *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(MockFont *);
    ULONG   (WINAPI *Release)(MockFont *);
    HRESULT (WINAPI *get_Name)(MockFont *, BSTR *);
    void *s4, *s5, *s6, *s7, *s8, *s9, *s10, *s11, *s12, *s13, *s14, *s15, *s16, *s17;
} MockFontVtbl;
struct MockFont {
    const MockFontVtbl *lpVtbl;
    LONG refs;
    IUnknown *drop_on_name;
};
static HRESULT WINAPI mf_qi(MockFont *s, REFIID r, void **o) { (void)s; (void)r; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI mf_ar(MockFont *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI mf_rl(MockFont *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI mf_name(MockFont *s, BSTR *out)
{
    if (s->drop_on_name) {
        IUnknown *d = s->drop_on_name;
        s->drop_on_name = NULL;
        IUnknown_Release(d);
    }
    *out = SysAllocString(L"Arial");
    return S_OK;
}
static HRESULT WINAPI mf_fail(MockFont *s, void *p) { (void)s; (void)p; return E_FAIL; }
static const MockFontVtbl g_mf_vtbl = {
    mf_qi, mf_ar, mf_rl, mf_name,
    mf_fail, mf_fail, mf_fail, mf_fail, mf_fail, mf_fail, mf_fail, mf_fail,
    mf_fail, mf_fail, mf_fail, mf_fail, mf_fail, mf_fail
};

static void test_h16g_14_oleaut_ext(void)
{
    FONTDESC fd;
    memset(&fd, 0, sizeof(fd));
    fd.cbSizeofstruct = sizeof(fd);
    fd.lpstrName = (LPOLESTR)L"Arial";
    fd.cySize.int64 = 100000;

    /* 5a. OleFont::IsEqual SelfPin */
    {
        IFont *font = NULL;
        HRESULT hr = OleCreateFontIndirect(&fd, &IID_IFont, (void **)&font);
        CHECK(SUCCEEDED(hr) && font != NULL, "H16G-14: OleCreateFontIndirect ok");
        if (font) {
            MockFont other = { &g_mf_vtbl, 1, (IUnknown *)font };
            hr = IFont_IsEqual(font, (IFont *)&other);
            CHECK(hr == S_FALSE && other.drop_on_name == NULL,
                  "H16G-14: OleFont::IsEqual SelfPin survived (hr=0x%lx)", (unsigned long)hr);
        }
    }

    /* 5b. FontPoint::Advise SelfPin */
    {
        IFont *font = NULL;
        if (SUCCEEDED(OleCreateFontIndirect(&fd, &IID_IFont, (void **)&font)) && font) {
            IConnectionPointContainer *cpc = NULL;
            IConnectionPoint *cp = NULL;
            if (SUCCEEDED(IFont_QueryInterface(font, &IID_IConnectionPointContainer, (void **)&cpc)) && cpc) {
                IConnectionPointContainer_FindConnectionPoint(cpc, &IID_IPropertyNotifySink, &cp);
                IConnectionPointContainer_Release(cpc);
            }
            IFont_Release(font); /* cp now holds the ONLY ref to OleFontImpl */
            if (cp) {
                MockObj sink;
                init_mock(&sink);
                sink.qi_has_match = 1;
                sink.qi_match = IID_IPropertyNotifySink;
                sink.drop_on_qi = (IUnknown *)cp; /* drop last ref to OleFontImpl during sink->QI! */
                DWORD cookie = 0;
                HRESULT hr = IConnectionPoint_Advise(cp, (IUnknown *)&sink, &cookie);
                CHECK(hr == S_OK && sink.drop_on_qi == NULL,
                      "H16G-14: FontPoint::Advise SelfPin survived (hr=0x%lx)", (unsigned long)hr);
                /* cp is destroyed on return from Advise, releasing sink back to 1 */
                CHECK(sink.refs == 1, "H16G-14: FontPoint released sink on destruction (refs=%ld)", (long)sink.refs);
            }
        }
    }

    /* 5c. OleFontPropBagTearOff::Load SelfPin + VARIANT SEH unwind leak check */
    {
        IFont *font = NULL;
        if (SUCCEEDED(OleCreateFontIndirect(&fd, &IID_IFont, (void **)&font)) && font) {
            IPersistPropertyBag *ppb = NULL;
            IFont_QueryInterface(font, &IID_IPersistPropertyBag, (void **)&ppb);
            IFont_Release(font); /* ppb holds the ONLY ref to OleFontImpl */
            if (ppb) {
                g_throw_qi_vtbl = g_mock_vtbl;
                g_throw_qi_vtbl.QI = throw_qi;
                MockObj vunk;
                init_mock(&vunk);
                vunk.lpVtbl = &g_throw_qi_vtbl;
                MockPropBag bag = { &g_mpb_vtbl, 1, 0, (IUnknown *)ppb, &vunk, 1 };

                g_seh_armed = 1;
                if (setjmp(g_seh_jmp) == 0) {
                    IPersistPropertyBag_Load(ppb, (IPropertyBag *)&bag, NULL);
                    g_seh_armed = 0;
                    /* Even if VariantChangeTypeEx doesn't call QI on VT_UNKNOWN -> VT_CY, SelfPin was exercised! */
                    CHECK(bag.drop_on_read == NULL && vunk.refs == 1,
                          "H16G-14: PropBag::Load SelfPin + VARIANT cleanup (refs=%ld)", (long)vunk.refs);
                } else {
                    CHECK(bag.drop_on_read == NULL && vunk.refs == 1,
                          "H16G-14: PropBag::Load SEH cleared VARIANT v (refs=%ld)", (long)vunk.refs);
                }
            }
        }
    }
}

/* =========================================================================
 * 6. H16G-19: combase_internal_ext & combase_winrt_co_ext
 * ========================================================================= */
typedef struct MockTypeInfo MockTypeInfo;
typedef struct {
    HRESULT (WINAPI *QI)(MockTypeInfo *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(MockTypeInfo *);
    ULONG   (WINAPI *Release)(MockTypeInfo *);
    HRESULT (WINAPI *GetTypeAttr)(MockTypeInfo *, TYPEATTR **);
    void *s4;
    HRESULT (WINAPI *GetFuncDesc)(MockTypeInfo *, UINT, FUNCDESC **);
    void *s6, *s7, *s8, *s9, *s10, *s11, *s12, *s13, *s14, *s15, *s16, *s17, *s18;
    void (WINAPI *ReleaseTypeAttr)(MockTypeInfo *, TYPEATTR *);
    void (WINAPI *ReleaseFuncDesc)(MockTypeInfo *, FUNCDESC *);
} MockTypeInfoVtbl;
struct MockTypeInfo {
    const MockTypeInfoVtbl *lpVtbl;
    LONG refs;
    TYPEATTR ta;
    FUNCDESC fd;
    int rel_fd_calls;
    void *page_to_protect;
};
static HRESULT WINAPI mti_qi(MockTypeInfo *s, REFIID r, void **o) { (void)s; (void)r; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI mti_ar(MockTypeInfo *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI mti_rl(MockTypeInfo *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI mti_ta(MockTypeInfo *s, TYPEATTR **o) { *o = &s->ta; return S_OK; }
static HRESULT WINAPI mti_fd(MockTypeInfo *s, UINT i, FUNCDESC **o)
{
    (void)i;
    *o = &s->fd;
    if (s->page_to_protect) {
        void *p = s->page_to_protect;
        s->page_to_protect = NULL;
        protect_noaccess(p);
    }
    return S_OK;
}
static void WINAPI mti_rta(MockTypeInfo *s, TYPEATTR *a) { (void)s; (void)a; }
static void WINAPI mti_rfd(MockTypeInfo *s, FUNCDESC *f) { (void)f; s->rel_fd_calls++; }
static const MockTypeInfoVtbl g_mti_vtbl = {
    mti_qi, mti_ar, mti_rl, mti_ta, (void *)mock_stub, mti_fd,
    (void *)mock_stub, (void *)mock_stub, (void *)mock_stub, (void *)mock_stub,
    (void *)mock_stub, (void *)mock_stub, (void *)mock_stub, (void *)mock_stub,
    (void *)mock_stub, (void *)mock_stub, (void *)mock_stub, (void *)mock_stub,
    (void *)mock_stub,
    mti_rta, mti_rfd
};

static void *g_atcc_page = NULL;
static HRESULT WINAPI mock_get_class_obj(REFCLSID c, REFIID i, void **ppv)
{
    (void)c; (void)i; (void)ppv;
    if (g_atcc_page) protect_noaccess(g_atcc_page);
    return E_FAIL;
}

static void test_h16g_19_combase(void *page)
{
    HMODULE hCb = LoadLibraryW(L"combase.dll");
    if (!hCb) return;

    /* 6a. InternalMarshalObjRef post-AppCall unmapped objref on TABLEWEAK */
    typedef HRESULT (WINAPI *PFN_InternalMarshalObjRef)(void *, REFIID, IUnknown *, DWORD, DWORD, void *);
    PFN_InternalMarshalObjRef fnMar = (PFN_InternalMarshalObjRef)GetProcAddress(hCb, "InternalMarshalObjRef");
    if (fnMar) {
        MockObj obj;
        init_mock(&obj);
        protect_rw(page);
        obj.protect_on_release = 1;
        obj.page_to_protect = page;
        HRESULT hr = fnMar(page, &IID_IUnknown, (IUnknown *)&obj, MSHLFLAGS_TABLEWEAK, MSHCTX_INPROC, NULL);
        protect_rw(page);
        CHECK(FAILED(hr) && obj.refs == 1,
              "H16G-19: InternalMarshalObjRef unmapped out rolled back (hr=0x%lx refs=%ld)",
              (unsigned long)hr, (long)obj.refs);
    }

    /* 6b. InternalDoATClassCreate post-AppCall unmapped *ppunk */
    typedef HRESULT (WINAPI *PFN_InternalDoATClassCreate)(void *, REFCLSID, REFIID, IUnknown **);
    PFN_InternalDoATClassCreate fnAtcc = (PFN_InternalDoATClassCreate)GetProcAddress(hCb, "InternalDoATClassCreate");
    if (fnAtcc) {
        protect_rw(page);
        g_atcc_page = page;
        HRESULT hr = fnAtcc((void *)mock_get_class_obj, &IID_IUnknown, &IID_IUnknown, (IUnknown **)page);
        g_atcc_page = NULL;
        protect_rw(page);
        CHECK(hr == E_FAIL, "H16G-19: InternalDoATClassCreate unmapped *ppunk -> E_FAIL (hr=0x%lx)", (unsigned long)hr);
    }

    /* 6c. GetFuncDescs post-AppCall unmapped *pppFuncDescs -> E_POINTER + ReleaseFuncDesc rollback */
    typedef HRESULT (WINAPI *PFN_GetFuncDescs)(ITypeInfo *, FUNCDESC ***);
    PFN_GetFuncDescs fnGfd = (PFN_GetFuncDescs)GetProcAddress(hCb, "GetFuncDescs");
    if (fnGfd) {
        MockTypeInfo ti;
        memset(&ti, 0, sizeof(ti));
        ti.lpVtbl = &g_mti_vtbl;
        ti.refs = 1;
        ti.ta.cFuncs = 1;
        ti.page_to_protect = page;
        protect_rw(page);
        HRESULT hr = fnGfd((ITypeInfo *)&ti, (FUNCDESC ***)page);
        protect_rw(page);
        CHECK(hr == E_POINTER && ti.rel_fd_calls == 1,
              "H16G-19: GetFuncDescs unmapped out -> E_POINTER & ReleaseFuncDesc (hr=0x%lx rel=%d)",
              (unsigned long)hr, ti.rel_fd_calls);
    }
}

/* =========================================================================
 * 7. H16G-12: winrt_classes_ext (Uri::Equals, JsonObject::SetNamedValue,
 *             MemoryBufferReference::add_Closed, ToastNotification::get_Content)
 * ========================================================================= */
typedef struct MockUri MockUri;
typedef struct {
    HRESULT (WINAPI *QI)(MockUri *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(MockUri *);
    ULONG   (WINAPI *Release)(MockUri *);
    void *iids, *name, *trust;
    HRESULT (WINAPI *get_AbsoluteUri)(MockUri *, HSTRING_ *);
    HRESULT (WINAPI *get_DisplayUri)(MockUri *, HSTRING_ *);
    void *s8, *s9, *s10, *s11, *s12, *s13, *s14, *s15, *s16;
    HRESULT (WINAPI *get_SchemeName)(MockUri *, HSTRING_ *);
    void *s18, *s19, *s20;
    HRESULT (WINAPI *Equals)(MockUri *, void *, uint8_t *);
} MockUriVtbl;
struct MockUri {
    const MockUriVtbl *lpVtbl;
    LONG refs;
    IUnknown *drop_on_scheme;
    void *page_to_protect;
};
static HRESULT WINAPI muri_qi(MockUri *s, REFIID r, void **o) { (void)s; (void)r; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI muri_ar(MockUri *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI muri_rl(MockUri *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI muri_abs(MockUri *s, HSTRING_ *v)
{
    if (s->page_to_protect) protect_noaccess(s->page_to_protect);
    return fnWcs(L"https://example.com/", 20, v);
}
static HRESULT WINAPI muri_scheme(MockUri *s, HSTRING_ *v)
{
    if (s->drop_on_scheme) {
        IUnknown *d = s->drop_on_scheme;
        s->drop_on_scheme = NULL;
        IUnknown_Release(d);
    }
    return fnWcs(L"https", 5, v);
}
static HRESULT WINAPI muri_eq(MockUri *s, void *o, uint8_t *v) { (void)s; (void)o; *v = 0; return S_OK; }
static const MockUriVtbl g_muri_vtbl = {
    muri_qi, muri_ar, muri_rl, (void *)mock_stub, (void *)mock_stub, (void *)mock_stub,
    muri_abs, muri_abs,
    (void *)mock_stub, (void *)mock_stub, (void *)mock_stub, (void *)mock_stub,
    (void *)mock_stub, (void *)mock_stub, (void *)mock_stub, (void *)mock_stub,
    (void *)mock_stub,
    muri_scheme,
    (void *)mock_stub, (void *)mock_stub, (void *)mock_stub,
    muri_eq
};

static void test_h16g_12_winrt_classes(void *page)
{
    if (!fnRoGet || !fnRoAct || !fnWcs || !fnWds) return;

    /* 7a. UriRuntimeClass::Equals SelfPin + post-AppCall tt_poke */
    {
        static const GUID IID_IUriFac = { 0x44a9796f, 0x723e, 0x4fdf, { 0xa2, 0x18, 0x03, 0x3e, 0x75, 0xb0, 0xc0, 0x84 } };
        typedef struct {
            HRESULT (WINAPI *QI)(void *, REFIID, void **);
            ULONG   (WINAPI *AddRef)(void *);
            ULONG   (WINAPI *Release)(void *);
            void *iids, *name, *trust;
            HRESULT (WINAPI *CreateUri)(void *, HSTRING_, void **);
        } UriFacVtbl;
        HSTRING_ cls = NULL, ustr = NULL;
        fnWcs(L"Windows.Foundation.Uri", 22, &cls);
        fnWcs(L"https://example.com/", 20, &ustr);
        struct { UriFacVtbl *lpVtbl; } *fac = NULL;
        if (SUCCEEDED(fnRoGet(cls, &IID_IUriFac, (void **)&fac)) && fac) {
            struct { MockUriVtbl *lpVtbl; } *uri = NULL;
            if (SUCCEEDED(fac->lpVtbl->CreateUri(fac, ustr, (void **)&uri)) && uri) {
                MockUri other = { &g_muri_vtbl, 1, (IUnknown *)uri, page };
                protect_rw(page);
                HRESULT hr = uri->lpVtbl->Equals((MockUri *)uri, &other, (uint8_t *)page);
                protect_rw(page);
                CHECK(hr == E_POINTER && other.drop_on_scheme == NULL,
                      "H16G-12: Uri::Equals SelfPin + unmapped out (hr=0x%lx)", (unsigned long)hr);
            }
            fac->lpVtbl->Release(fac);
        }
        fnWds(ustr);
        fnWds(cls);
    }

    /* 7b. JsonObject::SetNamedValue SelfPin */
    {
        static const GUID IID_IJsonObj = { 0x064e24dd, 0x29c2, 0x4f83, { 0x9a, 0xc1, 0x9e, 0xe1, 0x15, 0x78, 0xbe, 0xb3 } };
        typedef struct {
            HRESULT (WINAPI *QI)(void *, REFIID, void **);
            ULONG   (WINAPI *AddRef)(void *);
            ULONG   (WINAPI *Release)(void *);
            void *iids, *name, *trust;
            void *GetNamedValue;
            HRESULT (WINAPI *SetNamedValue)(void *, HSTRING_, void *);
        } JsonObjVtbl;
        HSTRING_ cls = NULL, key = NULL;
        fnWcs(L"Windows.Data.Json.JsonObject", 28, &cls);
        fnWcs(L"k", 1, &key);
        IUnknown *iu = NULL;
        if (SUCCEEDED(fnRoAct(cls, (void **)&iu)) && iu) {
            struct { JsonObjVtbl *lpVtbl; } *jo = NULL;
            if (SUCCEEDED(IUnknown_QueryInterface(iu, &IID_IJsonObj, (void **)&jo)) && jo) {
                IUnknown_Release(iu);
                MockObj val;
                init_mock(&val);
                val.drop_on_addref = (IUnknown *)jo;
                HRESULT hr = jo->lpVtbl->SetNamedValue(jo, key, &val);
                CHECK(hr == S_OK && val.drop_on_addref == NULL && val.refs == 1,
                      "H16G-12: JsonObject::SetNamedValue SelfPin (hr=0x%lx refs=%ld)",
                      (unsigned long)hr, (long)val.refs);
            } else {
                IUnknown_Release(iu);
            }
        }
        fnWds(key);
        fnWds(cls);
    }

    /* 7c. MemoryBufferReference::add_Closed SelfPin + post-AppCall unmapped cookie rollback */
    {
        static const GUID IID_IMemBufFac = { 0xfbc4dd2b, 0x245b, 0x11e4, { 0xaf, 0x98, 0x68, 0x94, 0x23, 0x26, 0x0c, 0xf8 } };
        typedef struct {
            HRESULT (WINAPI *QI)(void *, REFIID, void **);
            ULONG   (WINAPI *AddRef)(void *);
            ULONG   (WINAPI *Release)(void *);
            void *iids, *name, *trust;
            HRESULT (WINAPI *Create)(void *, uint32_t, void **);
        } MbFacVtbl;
        typedef struct {
            HRESULT (WINAPI *QI)(void *, REFIID, void **);
            ULONG   (WINAPI *AddRef)(void *);
            ULONG   (WINAPI *Release)(void *);
            void *iids, *name, *trust;
            HRESULT (WINAPI *CreateReference)(void *, void **);
        } MbVtbl;
        typedef struct {
            HRESULT (WINAPI *QI)(void *, REFIID, void **);
            ULONG   (WINAPI *AddRef)(void *);
            ULONG   (WINAPI *Release)(void *);
            void *iids, *name, *trust;
            void *get_Capacity;
            HRESULT (WINAPI *add_Closed)(void *, void *, EventRegTok *);
        } MbrVtbl;
        HSTRING_ cls = NULL;
        fnWcs(L"Windows.Foundation.MemoryBuffer", 31, &cls);
        struct { MbFacVtbl *lpVtbl; } *fac = NULL;
        if (SUCCEEDED(fnRoGet(cls, &IID_IMemBufFac, (void **)&fac)) && fac) {
            struct { MbVtbl *lpVtbl; } *mb = NULL;
            if (SUCCEEDED(fac->lpVtbl->Create(fac, 64, (void **)&mb)) && mb) {
                struct { MbrVtbl *lpVtbl; } *mbr = NULL;
                if (SUCCEEDED(mb->lpVtbl->CreateReference(mb, (void **)&mbr)) && mbr) {
                    MockObj h;
                    init_mock(&h);
                    protect_rw(page);
                    h.drop_on_addref = (IUnknown *)mbr;
                    h.protect_on_addref = 1;
                    h.page_to_protect = page;
                    HRESULT hr = mbr->lpVtbl->add_Closed(mbr, &h, (EventRegTok *)page);
                    protect_rw(page);
                    CHECK(hr == E_POINTER && h.drop_on_addref == NULL && h.refs == 1,
                          "H16G-12: MemoryBufferReference::add_Closed SelfPin + rollback (hr=0x%lx refs=%ld)",
                          (unsigned long)hr, (long)h.refs);
                }
                mb->lpVtbl->Release(mb);
            }
            fac->lpVtbl->Release(fac);
        }
        fnWds(cls);
    }

    /* 7d. ToastNotification::get_Content SelfPin + post-AppCall unmapped out */
    {
        static const GUID IID_IToastFac = { 0x04124b20, 0x82c6, 0x4229, { 0xb1, 0x09, 0xfd, 0x9e, 0xd4, 0x66, 0x2b, 0x53 } };
        typedef struct {
            HRESULT (WINAPI *QI)(void *, REFIID, void **);
            ULONG   (WINAPI *AddRef)(void *);
            ULONG   (WINAPI *Release)(void *);
            void *iids, *name, *trust;
            HRESULT (WINAPI *CreateToast)(void *, void *, void **);
        } ToastFacVtbl;
        typedef struct {
            HRESULT (WINAPI *QI)(void *, REFIID, void **);
            ULONG   (WINAPI *AddRef)(void *);
            ULONG   (WINAPI *Release)(void *);
            void *iids, *name, *trust;
            HRESULT (WINAPI *get_Content)(void *, void **);
        } ToastVtbl;
        HSTRING_ cls = NULL;
        fnWcs(L"Windows.UI.Notifications.ToastNotification", 42, &cls);
        struct { ToastFacVtbl *lpVtbl; } *fac = NULL;
        if (SUCCEEDED(fnRoGet(cls, &IID_IToastFac, (void **)&fac)) && fac) {
            MockObj doc;
            init_mock(&doc);
            struct { ToastVtbl *lpVtbl; } *tn = NULL;
            if (SUCCEEDED(fac->lpVtbl->CreateToast(fac, &doc, (void **)&tn)) && tn) {
                protect_rw(page);
                doc.drop_on_addref = (IUnknown *)tn;
                doc.protect_on_addref = 1;
                doc.page_to_protect = page;
                HRESULT hr = tn->lpVtbl->get_Content(tn, (void **)page);
                protect_rw(page);
                CHECK(hr == E_POINTER && doc.drop_on_addref == NULL && doc.refs == 1,
                      "H16G-12: ToastNotification::get_Content SelfPin + unmapped out (hr=0x%lx refs=%ld)",
                      (unsigned long)hr, (long)doc.refs);
            }
            fac->lpVtbl->Release(fac);
        }
        fnWds(cls);
    }
}

/* =========================================================================
 * 8. H16G-22: actctx.cpp read_file smoke test
 * ========================================================================= */
static void test_h16g_22_actctx(void)
{
    WCHAR tmp_dir[MAX_PATH], path[MAX_PATH];
    if (!GetTempPathW(MAX_PATH, tmp_dir)) return;
    swprintf(path, MAX_PATH, L"%sh16g22_test.manifest", tmp_dir);
    static const char kManifest[] =
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n"
        "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">\n"
        "  <assemblyIdentity type=\"win32\" name=\"H16G22.Test\" version=\"1.0.0.0\"/>\n"
        "</assembly>\n";
    HANDLE f = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(f != INVALID_HANDLE_VALUE, "H16G-22: create manifest file");
    if (f != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(f, kManifest, (DWORD)(sizeof(kManifest) - 1), &wr, NULL);
        CloseHandle(f);
        ACTCTXW ac;
        memset(&ac, 0, sizeof(ac));
        ac.cbSize = sizeof(ac);
        ac.lpSource = path;
        HANDLE h = CreateActCtxW(&ac);
        CHECK(h != INVALID_HANDLE_VALUE, "H16G-22: CreateActCtxW succeeded (err=%lu)", (unsigned long)GetLastError());
        if (h != INVALID_HANDLE_VALUE) ReleaseActCtx(h);
        DeleteFileW(path);
    }
}

int main(void)
{
    PVOID veh = AddVectoredExceptionHandler(1, test_seh_veh);
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx failed: 0x%lx", (unsigned long)hr);

    HMODULE hCb = LoadLibraryW(L"combase.dll");
    if (hCb) {
        fnWcs      = (PFN_WindowsCreateString)GetProcAddress(hCb, "WindowsCreateString");
        fnWds      = (PFN_WindowsDeleteString)GetProcAddress(hCb, "WindowsDeleteString");
        fnRoGet    = (PFN_RoGetActivationFactory)GetProcAddress(hCb, "RoGetActivationFactory");
        fnRoAct    = (PFN_RoActivateInstance)GetProcAddress(hCb, "RoActivateInstance");
        fnSetRei   = (PFN_SetRestrictedErrorInfo)GetProcAddress(hCb, "SetRestrictedErrorInfo");
        fnGetRei   = (PFN_GetRestrictedErrorInfo)GetProcAddress(hCb, "GetRestrictedErrorInfo");
        fnRegApt   = (PFN_RoRegisterForApartmentShutdown)GetProcAddress(hCb, "RoRegisterForApartmentShutdown");
        fnUnregApt = (PFN_RoUnregisterForApartmentShutdown)GetProcAddress(hCb, "RoUnregisterForApartmentShutdown");
    }

    void *page = alloc_guard_page();
    CHECK(page != NULL, "VirtualAlloc guard page");

    if (page) {
        test_h16g_16_moniker(page);
        test_h16g_18_winrt_gamebar(page);
        test_h16g_17_misc_selfpin(page);
        test_h16g_15_propset(page);
        test_h16g_14_oleaut_ext();
        test_h16g_19_combase(page);
        test_h16g_12_winrt_classes(page);
        test_h16g_22_actctx();
        VirtualFree(page, 0, MEM_RELEASE);
    }

    CoUninitialize();
    if (veh) RemoveVectoredExceptionHandler(veh);

    if (g_fails) {
        printf("TEST_H16G_COM2_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H16G_COM2_1440 OK\n");
    return 0;
}
