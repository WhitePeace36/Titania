/*
 * Dual-arch regression test for Bug Hunt 52 P0+P1 COM/WinRT/DirectShow/MSHTML fixes:
 *   1. H52-COM-03 (shlwapi.cpp): QISearch post-AppCall tt_poke + com_release_safe rollback
 *      (both explicit IID match and IID_IUnknown fallback).
 *   2. H52-COM-03 (shlwapi_com.cpp): IUnknown_Set post-AppCall tt_peek_copy + tt_poke + rollback
 *      & IUnknown_AtomicRelease fault safety.
 *   3. H52-AV-10 + H52-COM-03 (oleaut32_ext.cpp): OlePicPersistTearOff::GetClassID
 *      tt_probe_poke_copy (NULL/RO/valid) + CreateTypeInfo2::GetRefTypeInfo post-AppCall rollback.
 *   4. H52-COM-03 (shell32_fs.cpp): ClassMoniker::RelativePathTo & CommonPrefixWith RO out-ptr.
 *   5. H52-COM-03 + H52-UNI-02 (urlmon.cpp): RegisterBindStatusCallback -> BscHolder::replace_callback
 *      post-AppCall tt_poke rollback + FindMimeFromData / CoInternetParseUrl (tt::Box).
 *   6. H52-COM-03/04/05 + H52-AV-07 + H52-UNI-03 (dshow_classes.cpp):
 *      - MediaStreamFilter::GetCurrentStreamTime guest-staged now (<2GiB on i386) + post-AppCall tt_poke.
 *      - AMTimelineGroup::GetTimeline post-AppCall tt_poke + rollback.
 *      - WmpSettings::get_baseURL / get_defaultFrame RO out-ptr fault handling + roundtrip.
 *      - WmpPlaylistCollection::importPlaylist post-AppCall rollback, getByName SEH unwind,
 *        and chained-SEH destroy(void*) draining all playlists.
 *      - FileWriterPersistStream::Save / Load guest IStream staging via tt_istream_{write,read}_exact.
 *   7. H52-COM-03 + H52-UNI-01/02 + H52-AV-07 + H52-DLK-05 (winrt_classes_ext.cpp):
 *      - GlobalizationPreferences fallible StringVectorView + RO out-ptr rollback.
 *      - DataWriterFactory::CreateDataWriter & DataReaderFactory::CreateDataReader post-AppCall rollback.
 *      - PackageManager -> DeploymentAsyncOpImpl ComBoxNode + chained-SEH destroy draining completed & progress.
 *      - DeviceWatcher::Start / Stop lifecycle (narrowed NoStop outside thread spawn).
 *   8. H52-AV-03 (mshtml_location.cpp): IHTMLLocation::Invoke DISPATCH_PROPERTYPUT single-fetch rgvarg.
 *   9. H52-AV-05 (mshtml_style.cpp): IHTMLStyle CSS decls + dynamic IDispatchEx expando intern/lookup.
 *  10. H52-AV-03 (p2_launcher_ui_classes.cpp): Shell::NameSpace VT_BYREF|VT_I4 valid + faulting byref.
 */
#define CINTERFACE
#define COBJMACROS
#define INITGUID
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#include <windows.h>
#include <initguid.h>
#include <objbase.h>
#include <oleauto.h>
#include <olectl.h>
#include <ocidl.h>
#include <dispex.h>
#include <shlwapi.h>
#include <urlmon.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { \
        g_fail++; \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __func__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
    } \
} while (0)

/* ---- VEH + setjmp/longjmp harness for SEH unwind tests ---- */
#define EXC_H52_1 0xE0520001u
#define EXC_H52_2 0xE0520002u

static jmp_buf g_seh_jb;
static volatile LONG g_seh_armed = 0;
static volatile LONG g_seh_hits = 0;
static DWORD g_seh_tid = 0;

static LONG CALLBACK h52_veh(EXCEPTION_POINTERS *ep)
{
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (code != EXC_H52_1 && code != EXC_H52_2) return EXCEPTION_CONTINUE_SEARCH;
    if (GetCurrentThreadId() != g_seh_tid) return EXCEPTION_CONTINUE_SEARCH;
    if (!InterlockedCompareExchange(&g_seh_armed, 0, 0)) return EXCEPTION_CONTINUE_SEARCH;
    InterlockedIncrement(&g_seh_hits);
    longjmp(g_seh_jb, 1);
}

#define RUN_CATCH(caught_var, stmt) do { \
    caught_var = 0; \
    InterlockedExchange(&g_seh_hits, 0); \
    g_seh_tid = GetCurrentThreadId(); \
    if (!setjmp(g_seh_jb)) { \
        InterlockedExchange(&g_seh_armed, 1); \
        stmt; \
    } else { \
        caught_var = 1; \
    } \
    InterlockedExchange(&g_seh_armed, 0); \
} while (0)

static void *alloc_page_rw(void)
{
    return VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
}

static void protect_page(void *p, DWORD prot)
{
    DWORD old = 0;
    VirtualProtect(p, 4096, prot, &old);
}

/* =========================================================================
 * 1 & 2. shlwapi!QISearch + shlwapi!IUnknown_Set / IUnknown_AtomicRelease
 * ========================================================================= */
typedef struct ProtectOnAddRef ProtectOnAddRef;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(ProtectOnAddRef *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(ProtectOnAddRef *);
    ULONG   (WINAPI *Release)(ProtectOnAddRef *);
} ProtectUnkVtbl;

struct ProtectOnAddRef {
    const ProtectUnkVtbl *lpVtbl;
    volatile LONG refs;
    volatile LONG addref_calls;
    volatile LONG rel_calls;
    void *page_to_ro;
    DWORD target_prot;
    int arm_on_call; /* 1-based AddRef call index that triggers protect_page; 0 = disabled */
};

static HRESULT WINAPI poa_qi(ProtectOnAddRef *s, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualIID(riid, &IID_IUnknown)) {
        InterlockedIncrement(&s->refs);
        *out = s;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI poa_addref(ProtectOnAddRef *s)
{
    LONG c = InterlockedIncrement(&s->addref_calls);
    LONG r = InterlockedIncrement(&s->refs);
    if (s->arm_on_call && c == s->arm_on_call && s->page_to_ro)
        protect_page(s->page_to_ro, s->target_prot ? s->target_prot : PAGE_READONLY);
    return (ULONG)r;
}
static ULONG WINAPI poa_release(ProtectOnAddRef *s)
{
    InterlockedIncrement(&s->rel_calls);
    return (ULONG)InterlockedDecrement(&s->refs);
}
static const ProtectUnkVtbl g_poa_vtbl = { poa_qi, poa_addref, poa_release };

static const GUID kGuidNull = { 0 };
static const GUID CLSID_StdPicture_t = { 0x0be35204, 0x8f91, 0x11ce, { 0x9d, 0xe3, 0x00, 0xaa, 0x00, 0x4b, 0xb8, 0x51 } };
static const GUID IID_H52_Dummy = { 0x52000001, 0x1440, 0x4520, { 0x80, 0x01, 0x52, 0x52, 0x52, 0x52, 0x00, 0x01 } };

static void test_shlwapi_qisearch_and_iunk_set(void)
{
    void *pg = alloc_page_rw();
    CHECK(pg != NULL, "VirtualAlloc failed");
    if (!pg) return;

    /* QISearch explicit IID match: AddRef turns out-page RO -> E_POINTER + Release rollback */
    ProtectOnAddRef obj = { &g_poa_vtbl, 1, 0, 0, pg, PAGE_READONLY, 1 };
    QITAB tab[2] = { { &IID_H52_Dummy, 0 }, { NULL, 0 } };
    void **out_slot = (void **)pg;
    *out_slot = (void *)(uintptr_t)0x1234;
    HRESULT hr = QISearch(&obj, tab, &IID_H52_Dummy, out_slot);
    CHECK(hr == E_POINTER, "QISearch explicit RO expected E_POINTER got 0x%08lx", (unsigned long)hr);
    CHECK(obj.refs == 1 && obj.addref_calls == 1 && obj.rel_calls == 1,
          "QISearch explicit rollback refs=%ld add=%ld rel=%ld", obj.refs, obj.addref_calls, obj.rel_calls);

    /* QISearch IID_IUnknown fallback: AddRef turns out-page RO -> E_POINTER + Release rollback */
    protect_page(pg, PAGE_READWRITE);
    obj.addref_calls = 0; obj.rel_calls = 0; obj.refs = 1; obj.arm_on_call = 1;
    hr = QISearch(&obj, tab, &IID_IUnknown, out_slot);
    CHECK(hr == E_POINTER, "QISearch IUnknown RO expected E_POINTER got 0x%08lx", (unsigned long)hr);
    CHECK(obj.refs == 1 && obj.addref_calls == 1 && obj.rel_calls == 1,
          "QISearch IUnknown rollback refs=%ld add=%ld rel=%ld", obj.refs, obj.addref_calls, obj.rel_calls);

    /* IUnknown_Set: AddRef turns slot page NOACCESS -> no crash + Release rollback */
    protect_page(pg, PAGE_READWRITE);
    IUnknown **pp = (IUnknown **)pg;
    ProtectOnAddRef old_obj = { &g_poa_vtbl, 2, 0, 0, NULL, 0, 0 };
    *pp = (IUnknown *)&old_obj;
    obj.addref_calls = 0; obj.rel_calls = 0; obj.refs = 1; obj.target_prot = PAGE_NOACCESS; obj.arm_on_call = 1;
    IUnknown_Set(pp, (IUnknown *)&obj);
    CHECK(obj.refs == 1 && obj.addref_calls == 1 && obj.rel_calls == 1,
          "IUnknown_Set NOACCESS rollback refs=%ld add=%ld rel=%ld", obj.refs, obj.addref_calls, obj.rel_calls);
    CHECK(old_obj.refs == 2, "IUnknown_Set fault must not release old_obj, refs=%ld", old_obj.refs);

    /* Normal IUnknown_Set + IUnknown_AtomicRelease */
    protect_page(pg, PAGE_READWRITE);
    obj.arm_on_call = 0; obj.addref_calls = 0; obj.rel_calls = 0; obj.refs = 1;
    IUnknown_Set(pp, (IUnknown *)&obj);
    CHECK(*pp == (IUnknown *)&obj && obj.refs == 2 && old_obj.refs == 1,
          "IUnknown_Set normal swap failed: refs=%ld old=%ld", obj.refs, old_obj.refs);
    IUnknown_AtomicRelease((void **)pp);
    CHECK(*pp == NULL && obj.refs == 1, "IUnknown_AtomicRelease failed: refs=%ld", obj.refs);

    VirtualFree(pg, 0, MEM_RELEASE);
}

/* =========================================================================
 * 3. oleaut32_ext: OlePicPersistTearOff::GetClassID + CreateTypeInfo2::GetRefTypeInfo
 * ========================================================================= */
typedef struct FakeTypeInfo FakeTypeInfo;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(FakeTypeInfo *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(FakeTypeInfo *);
    ULONG   (WINAPI *Release)(FakeTypeInfo *);
    HRESULT (WINAPI *GetTypeAttr)(FakeTypeInfo *, TYPEATTR **);
    HRESULT (WINAPI *GetTypeComp)(FakeTypeInfo *, ITypeComp **);
    HRESULT (WINAPI *GetFuncDesc)(FakeTypeInfo *, UINT, FUNCDESC **);
    HRESULT (WINAPI *GetVarDesc)(FakeTypeInfo *, UINT, VARDESC **);
    HRESULT (WINAPI *GetNames)(FakeTypeInfo *, MEMBERID, BSTR *, UINT, UINT *);
    HRESULT (WINAPI *GetRefTypeOfImplType)(FakeTypeInfo *, UINT, HREFTYPE *);
    HRESULT (WINAPI *GetImplTypeFlags)(FakeTypeInfo *, UINT, INT *);
    HRESULT (WINAPI *GetIDsOfNames)(FakeTypeInfo *, LPOLESTR *, UINT, MEMBERID *);
    HRESULT (WINAPI *Invoke)(FakeTypeInfo *, PVOID, MEMBERID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *GetDocumentation)(FakeTypeInfo *, MEMBERID, BSTR *, BSTR *, DWORD *, BSTR *);
    HRESULT (WINAPI *GetDllEntry)(FakeTypeInfo *, MEMBERID, INVOKEKIND, BSTR *, BSTR *, WORD *);
    HRESULT (WINAPI *GetRefTypeInfo)(FakeTypeInfo *, HREFTYPE, ITypeInfo **);
    HRESULT (WINAPI *AddressOfMember)(FakeTypeInfo *, MEMBERID, INVOKEKIND, PVOID *);
    HRESULT (WINAPI *CreateInstance)(FakeTypeInfo *, IUnknown *, REFIID, PVOID *);
    HRESULT (WINAPI *GetMops)(FakeTypeInfo *, MEMBERID, BSTR *);
    HRESULT (WINAPI *GetContainingTypeLib)(FakeTypeInfo *, ITypeLib **, UINT *);
    void    (WINAPI *ReleaseTypeAttr)(FakeTypeInfo *, TYPEATTR *);
    void    (WINAPI *ReleaseFuncDesc)(FakeTypeInfo *, FUNCDESC *);
    void    (WINAPI *ReleaseVarDesc)(FakeTypeInfo *, VARDESC *);
} FakeTypeInfoVtbl;

struct FakeTypeInfo {
    const FakeTypeInfoVtbl *lpVtbl;
    volatile LONG refs;
    volatile LONG addref_calls;
    volatile LONG rel_calls;
    void *page_to_ro;
    int arm_ro;
    TYPEATTR attr;
};

static HRESULT WINAPI fti_qi(FakeTypeInfo *s, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_ITypeInfo)) {
        InterlockedIncrement(&s->refs);
        *out = s;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI fti_addref(FakeTypeInfo *s)
{
    InterlockedIncrement(&s->addref_calls);
    LONG r = InterlockedIncrement(&s->refs);
    if (s->arm_ro && s->page_to_ro) {
        s->arm_ro = 0;
        protect_page(s->page_to_ro, PAGE_READONLY);
    }
    return (ULONG)r;
}
static ULONG WINAPI fti_release(FakeTypeInfo *s)
{
    InterlockedIncrement(&s->rel_calls);
    return (ULONG)InterlockedDecrement(&s->refs);
}
static HRESULT WINAPI fti_get_attr(FakeTypeInfo *s, TYPEATTR **pp) { *pp = &s->attr; return S_OK; }
static HRESULT WINAPI fti_notimpl0(FakeTypeInfo *s, void *a) { (void)s; (void)a; return E_NOTIMPL; }
static HRESULT WINAPI fti_notimpl2(FakeTypeInfo *s, UINT a, void **b) { (void)s; (void)a; (void)b; return E_NOTIMPL; }
static HRESULT WINAPI fti_names(FakeTypeInfo *s, MEMBERID a, BSTR *b, UINT c, UINT *d) { (void)s;(void)a;(void)b;(void)c;(void)d; return E_NOTIMPL; }
static HRESULT WINAPI fti_reft(FakeTypeInfo *s, UINT a, HREFTYPE *b) { (void)s;(void)a;(void)b; return E_NOTIMPL; }
static HRESULT WINAPI fti_implf(FakeTypeInfo *s, UINT a, INT *b) { (void)s;(void)a;(void)b; return E_NOTIMPL; }
static HRESULT WINAPI fti_ids(FakeTypeInfo *s, LPOLESTR *a, UINT b, MEMBERID *c) { (void)s;(void)a;(void)b;(void)c; return E_NOTIMPL; }
static HRESULT WINAPI fti_inv(FakeTypeInfo *s, PVOID a, MEMBERID b, WORD c, DISPPARAMS *d, VARIANT *e, EXCEPINFO *f, UINT *g) { (void)s;(void)a;(void)b;(void)c;(void)d;(void)e;(void)f;(void)g; return E_NOTIMPL; }
static HRESULT WINAPI fti_doc(FakeTypeInfo *s, MEMBERID a, BSTR *b, BSTR *c, DWORD *d, BSTR *e) { (void)s;(void)a;(void)b;(void)c;(void)d;(void)e; return E_NOTIMPL; }
static HRESULT WINAPI fti_dll(FakeTypeInfo *s, MEMBERID a, INVOKEKIND b, BSTR *c, BSTR *d, WORD *e) { (void)s;(void)a;(void)b;(void)c;(void)d;(void)e; return E_NOTIMPL; }
static HRESULT WINAPI fti_getrefti(FakeTypeInfo *s, HREFTYPE a, ITypeInfo **b) { (void)s;(void)a;(void)b; return E_NOTIMPL; }
static HRESULT WINAPI fti_addr(FakeTypeInfo *s, MEMBERID a, INVOKEKIND b, PVOID *c) { (void)s;(void)a;(void)b;(void)c; return E_NOTIMPL; }
static HRESULT WINAPI fti_ci(FakeTypeInfo *s, IUnknown *a, REFIID b, PVOID *c) { (void)s;(void)a;(void)b;(void)c; return E_NOTIMPL; }
static HRESULT WINAPI fti_mops(FakeTypeInfo *s, MEMBERID a, BSTR *b) { (void)s;(void)a;(void)b; return E_NOTIMPL; }
static HRESULT WINAPI fti_cont(FakeTypeInfo *s, ITypeLib **a, UINT *b) { (void)s; if (a) *a = NULL; if (b) *b = 0; return E_NOTIMPL; }
static void WINAPI fti_rel_void(FakeTypeInfo *s, void *p) { (void)s; (void)p; }

static const FakeTypeInfoVtbl g_fti_vtbl = {
    fti_qi, fti_addref, fti_release,
    fti_get_attr,
    (HRESULT (WINAPI *)(FakeTypeInfo *, ITypeComp **))fti_notimpl0,
    (HRESULT (WINAPI *)(FakeTypeInfo *, UINT, FUNCDESC **))fti_notimpl2,
    (HRESULT (WINAPI *)(FakeTypeInfo *, UINT, VARDESC **))fti_notimpl2,
    fti_names, fti_reft, fti_implf, fti_ids, fti_inv, fti_doc, fti_dll,
    fti_getrefti, fti_addr, fti_ci, fti_mops, fti_cont,
    (void (WINAPI *)(FakeTypeInfo *, TYPEATTR *))fti_rel_void,
    (void (WINAPI *)(FakeTypeInfo *, FUNCDESC *))fti_rel_void,
    (void (WINAPI *)(FakeTypeInfo *, VARDESC *))fti_rel_void,
};

static void test_oleaut32_ext(void)
{
    void *pg = alloc_page_rw();
    CHECK(pg != NULL, "VirtualAlloc failed");
    if (!pg) return;

    /* OlePicPersistTearOff::GetClassID (H52-AV-10) */
    PICTDESC pd = { sizeof(pd), PICTYPE_NONE };
    IPicture *pic = NULL;
    HRESULT hr = OleCreatePictureIndirect(&pd, &IID_IPicture, TRUE, (void **)&pic);
    CHECK(SUCCEEDED(hr) && pic != NULL, "OleCreatePictureIndirect hr=0x%08lx", (unsigned long)hr);
    if (pic) {
        IPersistStream *ps = NULL;
        hr = IPicture_QueryInterface(pic, &IID_IPersistStream, (void **)&ps);
        CHECK(SUCCEEDED(hr) && ps != NULL, "QI IPersistStream hr=0x%08lx", (unsigned long)hr);
        if (ps) {
            CHECK(IPersistStream_GetClassID(ps, NULL) == E_POINTER, "GetClassID(NULL) != E_POINTER");
            protect_page(pg, PAGE_READONLY);
            CHECK(IPersistStream_GetClassID(ps, (CLSID *)pg) == E_POINTER, "GetClassID(RO) != E_POINTER");
            GUID clsid = { 0 };
            CHECK(IPersistStream_GetClassID(ps, &clsid) == S_OK && IsEqualGUID(&clsid, &CLSID_StdPicture_t),
                  "GetClassID(valid) failed");
            IPersistStream_Release(ps);
        }
        IPicture_Release(pic);
    }

    /* CreateTypeInfo2::GetRefTypeInfo post-AppCall tt_poke rollback (H52-COM-03) */
    protect_page(pg, PAGE_READWRITE);
    ICreateTypeLib2 *ctl = NULL;
    hr = CreateTypeLib2(sizeof(void *) == 8 ? SYS_WIN64 : SYS_WIN32, L"h52_test.tlb", &ctl);
    CHECK(SUCCEEDED(hr) && ctl != NULL, "CreateTypeLib2 hr=0x%08lx", (unsigned long)hr);
    if (ctl) {
        ICreateTypeInfo *cti = NULL;
        hr = ICreateTypeLib2_CreateTypeInfo(ctl, L"MyIface", TKIND_INTERFACE, &cti);
        CHECK(SUCCEEDED(hr) && cti != NULL, "CreateTypeInfo hr=0x%08lx", (unsigned long)hr);
        if (cti) {
            FakeTypeInfo ext = { &g_fti_vtbl, 1, 0, 0, pg, 0, { { 0 } } };
            ext.attr.guid = IID_H52_Dummy;
            ext.attr.typekind = TKIND_INTERFACE;
            HREFTYPE href = 0;
            hr = ICreateTypeInfo_AddRefTypeInfo(cti, (ITypeInfo *)&ext, &href);
            CHECK(SUCCEEDED(hr), "AddRefTypeInfo hr=0x%08lx", (unsigned long)hr);
            ITypeInfo *ti = NULL;
            hr = ICreateTypeInfo_QueryInterface(cti, &IID_ITypeInfo, (void **)&ti);
            CHECK(SUCCEEDED(hr) && ti != NULL, "QI ITypeInfo hr=0x%08lx", (unsigned long)hr);
            if (ti) {
                LONG refs_before = ext.refs;
                ext.arm_ro = 1;
                hr = ITypeInfo_GetRefTypeInfo(ti, href, (ITypeInfo **)pg);
                CHECK(hr == E_POINTER, "GetRefTypeInfo RO expected E_POINTER got 0x%08lx", (unsigned long)hr);
                CHECK(ext.refs == refs_before, "GetRefTypeInfo rollback refs=%ld expected=%ld", ext.refs, refs_before);
                ITypeInfo_Release(ti);
            }
            ICreateTypeInfo_Release(cti);
        }
        ICreateTypeLib2_Release(ctl);
    }

    VirtualFree(pg, 0, MEM_RELEASE);
}

/* =========================================================================
 * 4. shell32_fs: ClassMoniker::RelativePathTo & CommonPrefixWith
 * ========================================================================= */
static void test_shell32_class_moniker(void)
{
    void *pg = alloc_page_rw();
    CHECK(pg != NULL, "VirtualAlloc failed");
    if (!pg) return;

    HMODULE sh32 = LoadLibraryW(L"shell32.dll");
    typedef HRESULT (WINAPI *cqcap_t)(IMoniker **);
    cqcap_t pCreate = sh32 ? (cqcap_t)GetProcAddress(sh32, "SHCreateQueryCancelAutoPlayMoniker") : NULL;
    CHECK(pCreate != NULL, "SHCreateQueryCancelAutoPlayMoniker missing");
    if (pCreate) {
        IMoniker *mk1 = NULL, *mk2 = NULL;
        HRESULT hr = pCreate(&mk1);
        CHECK(SUCCEEDED(hr) && mk1 != NULL, "SHCreateQueryCancelAutoPlayMoniker 1 hr=0x%08lx", (unsigned long)hr);
        if (mk1) {
            hr = pCreate(&mk2);
            CHECK(SUCCEEDED(hr) && mk2 != NULL, "SHCreateQueryCancelAutoPlayMoniker 2 hr=0x%08lx", (unsigned long)hr);
            if (mk2) {
                protect_page(pg, PAGE_READONLY);
                CHECK(IMoniker_RelativePathTo(mk1, mk2, (IMoniker **)pg) == E_POINTER,
                      "ClassMoniker RelativePathTo RO != E_POINTER");
                CHECK(IMoniker_CommonPrefixWith(mk1, mk1, (IMoniker **)pg) == E_POINTER,
                      "ClassMoniker CommonPrefixWith RO != E_POINTER");
                IMoniker *rel = NULL;
                hr = IMoniker_RelativePathTo(mk1, mk2, &rel);
                CHECK(SUCCEEDED(hr) && rel != NULL, "ClassMoniker RelativePathTo valid hr=0x%08lx", (unsigned long)hr);
                if (rel) IMoniker_Release(rel);
                IMoniker_Release(mk2);
            }
            IMoniker_Release(mk1);
        }
    }
    VirtualFree(pg, 0, MEM_RELEASE);
}

/* =========================================================================
 * 5. urlmon: RegisterBindStatusCallback -> BscHolder::replace_callback + tt::Box
 * ========================================================================= */
typedef struct FakeBsc FakeBsc;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(FakeBsc *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(FakeBsc *);
    ULONG   (WINAPI *Release)(FakeBsc *);
    HRESULT (WINAPI *OnStartBinding)(FakeBsc *, DWORD, IBinding *);
    HRESULT (WINAPI *GetPriority)(FakeBsc *, LONG *);
    HRESULT (WINAPI *OnLowResource)(FakeBsc *, DWORD);
    HRESULT (WINAPI *OnProgress)(FakeBsc *, ULONG, ULONG, ULONG, LPCWSTR);
    HRESULT (WINAPI *OnStopBinding)(FakeBsc *, HRESULT, LPCWSTR);
    HRESULT (WINAPI *GetBindInfo)(FakeBsc *, DWORD *, BINDINFO *);
    HRESULT (WINAPI *OnDataAvailable)(FakeBsc *, DWORD, DWORD, FORMATETC *, STGMEDIUM *);
    HRESULT (WINAPI *OnObjectAvailable)(FakeBsc *, REFIID, IUnknown *);
} FakeBscVtbl;

struct FakeBsc {
    const FakeBscVtbl *lpVtbl;
    volatile LONG refs;
    void *page_to_ro;
    int arm_ro_on_rel;
};

static HRESULT WINAPI fbsc_qi(FakeBsc *s, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IBindStatusCallback)) {
        InterlockedIncrement(&s->refs);
        *out = s;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI fbsc_addref(FakeBsc *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI fbsc_release(FakeBsc *s)
{
    if (s->arm_ro_on_rel && s->page_to_ro) {
        s->arm_ro_on_rel = 0;
        protect_page(s->page_to_ro, PAGE_READONLY);
    }
    return (ULONG)InterlockedDecrement(&s->refs);
}
static HRESULT WINAPI fbsc_ok1(FakeBsc *s, DWORD a, IBinding *b) { (void)s;(void)a;(void)b; return S_OK; }
static HRESULT WINAPI fbsc_prio(FakeBsc *s, LONG *p) { (void)s; if (p) *p = 0; return S_OK; }
static HRESULT WINAPI fbsc_low(FakeBsc *s, DWORD a) { (void)s;(void)a; return S_OK; }
static HRESULT WINAPI fbsc_prog(FakeBsc *s, ULONG a, ULONG b, ULONG c, LPCWSTR d) { (void)s;(void)a;(void)b;(void)c;(void)d; return S_OK; }
static HRESULT WINAPI fbsc_stop(FakeBsc *s, HRESULT a, LPCWSTR b) { (void)s;(void)a;(void)b; return S_OK; }
static HRESULT WINAPI fbsc_info(FakeBsc *s, DWORD *a, BINDINFO *b) { (void)s;(void)a;(void)b; return S_OK; }
static HRESULT WINAPI fbsc_data(FakeBsc *s, DWORD a, DWORD b, FORMATETC *c, STGMEDIUM *d) { (void)s;(void)a;(void)b;(void)c;(void)d; return S_OK; }
static HRESULT WINAPI fbsc_obj(FakeBsc *s, REFIID a, IUnknown *b) { (void)s;(void)a;(void)b; return S_OK; }
static const FakeBscVtbl g_fbsc_vtbl = {
    fbsc_qi, fbsc_addref, fbsc_release, fbsc_ok1, fbsc_prio, fbsc_low, fbsc_prog, fbsc_stop, fbsc_info, fbsc_data, fbsc_obj
};

static void test_urlmon(void)
{
    void *pg = alloc_page_rw();
    CHECK(pg != NULL, "VirtualAlloc failed");
    if (!pg) return;

    IBindCtx *bc = NULL;
    HRESULT hr = CreateBindCtx(0, &bc);
    CHECK(SUCCEEDED(hr) && bc != NULL, "CreateBindCtx hr=0x%08lx", (unsigned long)hr);
    if (bc) {
        FakeBsc bsc1 = { &g_fbsc_vtbl, 1, pg, 0 };
        FakeBsc bsc2 = { &g_fbsc_vtbl, 1, NULL, 0 };
        IBindStatusCallback *prev = NULL;
        hr = RegisterBindStatusCallback(bc, (IBindStatusCallback *)&bsc1, &prev, 0);
        CHECK(SUCCEEDED(hr), "RegisterBindStatusCallback 1 hr=0x%08lx", (unsigned long)hr);
        /* On replacement, bsc1->Release flips ppBSCBPrev page to RO -> E_POINTER + rollback */
        bsc1.arm_ro_on_rel = 1;
        hr = RegisterBindStatusCallback(bc, (IBindStatusCallback *)&bsc2, (IBindStatusCallback **)pg, 0);
        CHECK(hr == E_POINTER, "RegisterBindStatusCallback RO expected E_POINTER got 0x%08lx", (unsigned long)hr);
        CHECK(bsc1.refs == 1, "BscHolder replace rollback expected bsc1.refs==1 got %ld", bsc1.refs);
        IBindCtx_Release(bc);
        CHECK(bsc2.refs == 1, "bsc2 released cleanly refs=%ld", bsc2.refs);
    }

    /* Exercise urlmon tt::Box paths via FindMimeFromData */
    LPWSTR mime = NULL;
    const char html[] = "<html><body>hi</body></html>";
    hr = FindMimeFromData(NULL, L"http://example.com/a.html", (void *)html, sizeof(html) - 1, NULL, 0, &mime, 0);
    CHECK(SUCCEEDED(hr) && mime != NULL, "FindMimeFromData hr=0x%08lx", (unsigned long)hr);
    if (mime) CoTaskMemFree(mime);

    VirtualFree(pg, 0, MEM_RELEASE);
}

/* =========================================================================
 * 6. dshow_classes: MediaStreamFilter, AMTimelineGroup, WMP, FileWriter IStream
 * ========================================================================= */
static const GUID CLSID_MediaStreamFilter_t = { 0x49c47ce0, 0x9ba4, 0x11d0, { 0x82, 0x12, 0x00, 0xc0, 0x4f, 0xc3, 0x2c, 0x45 } };
static const GUID IID_IMediaStreamFilter_t  = { 0xbebe595e, 0x9a6f, 0x11d0, { 0x8f, 0xde, 0x00, 0xc0, 0x4f, 0xd9, 0x18, 0x9d } };
static const GUID IID_IReferenceClock_t     = { 0x56a86897, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID CLSID_FileWriter_t        = { 0x8596e5f0, 0x0da5, 0x11d0, { 0xbd, 0x21, 0x00, 0xa0, 0xc9, 0x11, 0xce, 0x86 } };
static const GUID IID_IFileSinkFilter_t     = { 0xa2104830, 0x7c70, 0x11cf, { 0x8b, 0xce, 0x00, 0xaa, 0x00, 0xa3, 0xf1, 0xa6 } };
static const GUID CLSID_AMTimeline_t        = { 0x78530b75, 0x61f9, 0x11d2, { 0x8c, 0xad, 0x00, 0xa0, 0x24, 0x58, 0x09, 0x02 } };
static const GUID IID_IAMTimeline_t         = { 0x78530b74, 0x61f9, 0x11d2, { 0x8c, 0xad, 0x00, 0xa0, 0x24, 0x58, 0x09, 0x02 } };
static const GUID IID_IAMTimelineGroup_t    = { 0x9eed4f00, 0xb8a6, 0x11d2, { 0x80, 0x23, 0x00, 0xc0, 0xdf, 0x10, 0xd4, 0x34 } };
static const GUID CLSID_WMP_t               = { 0x6bf52a52, 0x394a, 0x11d3, { 0xb1, 0x53, 0x00, 0xc0, 0x4f, 0x79, 0xfa, 0xa6 } };
static const GUID IID_IWMPPlayer_t          = { 0x6bf52a4f, 0x394a, 0x11d3, { 0xb1, 0x53, 0x00, 0xc0, 0x4f, 0x79, 0xfa, 0xa6 } };
static const GUID IID_IWMPSettings_t        = { 0x9104d1ab, 0x80c9, 0x4fed, { 0xab, 0xf0, 0x2e, 0x64, 0x17, 0xa6, 0xdf, 0x14 } };
static const GUID IID_IWMPPlaylistCol_t     = { 0x10a13217, 0x23a7, 0x439b, { 0xb1, 0xc0, 0xd8, 0x47, 0xc7, 0x9b, 0x77, 0x74 } };

/* Fake IReferenceClock */
typedef struct FakeClock FakeClock;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(FakeClock *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(FakeClock *);
    ULONG   (WINAPI *Release)(FakeClock *);
    HRESULT (WINAPI *GetTime)(FakeClock *, LONGLONG *);
    HRESULT (WINAPI *AdviseTime)(FakeClock *, LONGLONG, LONGLONG, ULONG_PTR, DWORD_PTR *);
    HRESULT (WINAPI *AdvisePeriodic)(FakeClock *, LONGLONG, LONGLONG, ULONG_PTR, DWORD_PTR *);
    HRESULT (WINAPI *Unadvise)(FakeClock *, DWORD_PTR);
} FakeClockVtbl;
struct FakeClock {
    const FakeClockVtbl *lpVtbl;
    volatile LONG refs;
    LONGLONG now;
    void *page_to_ro;
    int arm_ro;
    int saw_low_ptr;
};
static HRESULT WINAPI fclk_qi(FakeClock *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    *o = NULL;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IReferenceClock_t)) {
        InterlockedIncrement(&s->refs); *o = s; return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI fclk_addref(FakeClock *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI fclk_release(FakeClock *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI fclk_gettime(FakeClock *s, LONGLONG *pt)
{
    if (sizeof(void *) == 4 && (uintptr_t)pt < 0x80000000u) s->saw_low_ptr = 1;
    else if (sizeof(void *) == 8) s->saw_low_ptr = 1;
    *pt = s->now;
    if (s->arm_ro && s->page_to_ro) { s->arm_ro = 0; protect_page(s->page_to_ro, PAGE_READONLY); }
    return S_OK;
}
static HRESULT WINAPI fclk_adv(FakeClock *s, LONGLONG a, LONGLONG b, ULONG_PTR c, DWORD_PTR *d) { (void)s;(void)a;(void)b;(void)c;(void)d; return E_NOTIMPL; }
static HRESULT WINAPI fclk_unadv(FakeClock *s, DWORD_PTR a) { (void)s;(void)a; return S_OK; }
static const FakeClockVtbl g_fclk_vtbl = { fclk_qi, fclk_addref, fclk_release, fclk_gettime, fclk_adv, fclk_adv, fclk_unadv };

/* Minimal IMediaStreamFilter vtable (IPersist + IMediaFilter + IBaseFilter + IMediaStreamFilter) */
typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetClassID)(void *, CLSID *);
    HRESULT (WINAPI *Stop)(void *);
    HRESULT (WINAPI *Pause)(void *);
    HRESULT (WINAPI *Run)(void *, LONGLONG);
    HRESULT (WINAPI *GetState)(void *, DWORD, DWORD *);
    HRESULT (WINAPI *SetSyncSource)(void *, void *);
    HRESULT (WINAPI *GetSyncSource)(void *, void **);
    HRESULT (WINAPI *EnumPins)(void *, void **);
    HRESULT (WINAPI *FindPin)(void *, LPCWSTR, void **);
    HRESULT (WINAPI *QueryFilterInfo)(void *, void *);
    HRESULT (WINAPI *JoinFilterGraph)(void *, void *, LPCWSTR);
    HRESULT (WINAPI *QueryVendorInfo)(void *, LPWSTR *);
    HRESULT (WINAPI *AddMediaStream)(void *, void *);
    HRESULT (WINAPI *GetMediaStream)(void *, REFIID, void **);
    HRESULT (WINAPI *EnumMediaStreams)(void *, LONG, void **);
    HRESULT (WINAPI *SupportSeeking)(void *, BOOL);
    HRESULT (WINAPI *ReferenceTimeToStreamTime)(void *, LONGLONG *);
    HRESULT (WINAPI *GetCurrentStreamTime)(void *, LONGLONG *);
} MediaStreamFilterVtbl_t;

/* Fake IWMPPlaylist for importPlaylist / getByName / destroy chained-SEH */
typedef struct FakeWmpPl FakeWmpPl;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(FakeWmpPl *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(FakeWmpPl *);
    ULONG   (WINAPI *Release)(FakeWmpPl *);
    HRESULT (WINAPI *GetTypeInfoCount)(FakeWmpPl *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(FakeWmpPl *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(FakeWmpPl *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(FakeWmpPl *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get_count)(FakeWmpPl *, LONG *);
    HRESULT (WINAPI *get_name)(FakeWmpPl *, BSTR *);
    HRESULT (WINAPI *put_name)(FakeWmpPl *, BSTR);
} FakeWmpPlVtbl;

struct FakeWmpPl {
    const FakeWmpPlVtbl *lpVtbl;
    volatile LONG refs;
    volatile LONG rel_calls;
    void *page_to_ro;
    int arm_ro_on_addref;
    DWORD raise_on_get_name;
    DWORD raise_on_release;
    const WCHAR *name;
};

static HRESULT WINAPI fwpl_qi(FakeWmpPl *s, REFIID r, void **o) { (void)r; if (!o) return E_POINTER; InterlockedIncrement(&s->refs); *o = s; return S_OK; }
static ULONG WINAPI fwpl_addref(FakeWmpPl *s)
{
    LONG r = InterlockedIncrement(&s->refs);
    if (s->arm_ro_on_addref && s->page_to_ro) {
        s->arm_ro_on_addref = 0;
        protect_page(s->page_to_ro, PAGE_READONLY);
    }
    return (ULONG)r;
}
static ULONG WINAPI fwpl_release(FakeWmpPl *s)
{
    InterlockedIncrement(&s->rel_calls);
    LONG r = InterlockedDecrement(&s->refs);
    if (s->raise_on_release) RaiseException(s->raise_on_release, 0, 0, NULL);
    return (ULONG)r;
}
static HRESULT WINAPI fwpl_tic(FakeWmpPl *s, UINT *n) { (void)s; if (n) *n = 0; return S_OK; }
static HRESULT WINAPI fwpl_ti(FakeWmpPl *s, UINT i, LCID l, ITypeInfo **p) { (void)s;(void)i;(void)l;(void)p; return E_NOTIMPL; }
static HRESULT WINAPI fwpl_ids(FakeWmpPl *s, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *d) { (void)s;(void)r;(void)n;(void)c;(void)l;(void)d; return E_NOTIMPL; }
static HRESULT WINAPI fwpl_inv(FakeWmpPl *s, DISPID d, REFIID r, LCID l, WORD f, DISPPARAMS *p, VARIANT *v, EXCEPINFO *e, UINT *u) { (void)s;(void)d;(void)r;(void)l;(void)f;(void)p;(void)v;(void)e;(void)u; return E_NOTIMPL; }
static HRESULT WINAPI fwpl_cnt(FakeWmpPl *s, LONG *c) { (void)s; if (c) *c = 0; return S_OK; }
static HRESULT WINAPI fwpl_getname(FakeWmpPl *s, BSTR *pb)
{
    if (s->raise_on_get_name) RaiseException(s->raise_on_get_name, 0, 0, NULL);
    *pb = SysAllocString(s->name ? s->name : L"");
    return *pb ? S_OK : E_OUTOFMEMORY;
}
static HRESULT WINAPI fwpl_putname(FakeWmpPl *s, BSTR b) { (void)s; (void)b; return S_OK; }
static const FakeWmpPlVtbl g_fwpl_vtbl = {
    fwpl_qi, fwpl_addref, fwpl_release, fwpl_tic, fwpl_ti, fwpl_ids, fwpl_inv, fwpl_cnt, fwpl_getname, fwpl_putname
};

/* Custom guest ISequentialStream verifying guest-staged buffers (<2GiB on i386) + partial reads */
typedef struct MemSeqStm MemSeqStm;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(MemSeqStm *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(MemSeqStm *);
    ULONG   (WINAPI *Release)(MemSeqStm *);
    HRESULT (WINAPI *Read)(MemSeqStm *, void *, ULONG, ULONG *);
    HRESULT (WINAPI *Write)(MemSeqStm *, const void *, ULONG, ULONG *);
} MemSeqStmVtbl;

struct MemSeqStm {
    const MemSeqStmVtbl *lpVtbl;
    volatile LONG refs;
    BYTE buf[1024];
    ULONG len;
    ULONG pos;
    int all_low_ptrs;
};
static HRESULT WINAPI mstm_qi(MemSeqStm *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    *o = NULL;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_ISequentialStream) || IsEqualIID(r, &IID_IStream)) {
        InterlockedIncrement(&s->refs); *o = s; return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI mstm_addref(MemSeqStm *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI mstm_release(MemSeqStm *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI mstm_read(MemSeqStm *s, void *pv, ULONG cb, ULONG *got)
{
    if (sizeof(void *) == 4 && ((uintptr_t)pv >= 0x80000000u || (uintptr_t)got >= 0x80000000u))
        s->all_low_ptrs = 0;
    ULONG rem = s->pos < s->len ? (s->len - s->pos) : 0;
    /* Deliberately return partial chunks (max 5 bytes) to exercise tt_istream_read_exact looping */
    ULONG n = cb < rem ? cb : rem;
    if (n > 5) n = 5;
    if (n) memcpy(pv, s->buf + s->pos, n);
    s->pos += n;
    if (got) *got = n;
    return n == 0 ? S_FALSE : S_OK;
}
static HRESULT WINAPI mstm_write(MemSeqStm *s, const void *pv, ULONG cb, ULONG *put)
{
    if (sizeof(void *) == 4 && ((uintptr_t)pv >= 0x80000000u || (uintptr_t)put >= 0x80000000u))
        s->all_low_ptrs = 0;
    ULONG cap = sizeof(s->buf) - s->len;
    ULONG n = cb < cap ? cb : cap;
    if (n > 7) n = 7; /* partial writes */
    if (n) memcpy(s->buf + s->len, pv, n);
    s->len += n;
    if (put) *put = n;
    return S_OK;
}
static const MemSeqStmVtbl g_mstm_vtbl = { mstm_qi, mstm_addref, mstm_release, mstm_read, mstm_write };

static void test_dshow_classes(void)
{
    void *pg = alloc_page_rw();
    CHECK(pg != NULL, "VirtualAlloc failed");
    if (!pg) return;

    /* 6a. MediaStreamFilter::GetCurrentStreamTime */
    void *msf = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_MediaStreamFilter_t, NULL, CLSCTX_INPROC_SERVER, &IID_IMediaStreamFilter_t, &msf);
    CHECK(SUCCEEDED(hr) && msf != NULL, "CoCreateInstance MediaStreamFilter hr=0x%08lx", (unsigned long)hr);
    if (msf) {
        const MediaStreamFilterVtbl_t *vt = *(const MediaStreamFilterVtbl_t **)msf;
        FakeClock clk = { &g_fclk_vtbl, 1, 50000000LL, pg, 0, 0 };
        CHECK(SUCCEEDED(vt->SetSyncSource(msf, &clk)), "SetSyncSource failed");
        CHECK(SUCCEEDED(vt->Run(msf, 10000000LL)), "Run failed");
        LONGLONG st = -1;
        hr = vt->GetCurrentStreamTime(msf, &st);
        CHECK(hr == S_OK && st == 40000000LL && clk.saw_low_ptr,
              "GetCurrentStreamTime valid hr=0x%08lx st=%lld low=%d", (unsigned long)hr, (long long)st, clk.saw_low_ptr);
        /* Fault on post-AppCall tt_poke */
        clk.arm_ro = 1;
        hr = vt->GetCurrentStreamTime(msf, (LONGLONG *)pg);
        CHECK(hr == E_POINTER, "GetCurrentStreamTime RO expected E_POINTER got 0x%08lx", (unsigned long)hr);
        vt->SetSyncSource(msf, NULL);
        vt->Release(msf);
    }

    /* 6b. FileWriterPersistStream Save/Load via tt_istream_{write,read}_exact */
    IUnknown *fw = NULL;
    hr = CoCreateInstance(&CLSID_FileWriter_t, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&fw);
    CHECK(SUCCEEDED(hr) && fw != NULL, "CoCreateInstance FileWriter hr=0x%08lx", (unsigned long)hr);
    if (fw) {
        typedef struct {
            HRESULT (WINAPI *QI)(void *, REFIID, void **);
            ULONG (WINAPI *AddRef)(void *);
            ULONG (WINAPI *Release)(void *);
            HRESULT (WINAPI *SetFileName)(void *, LPCOLESTR, const void *);
            HRESULT (WINAPI *GetCurFile)(void *, LPOLESTR *, void *);
        } SinkVtbl;
        void *sink = NULL;
        IPersistStream *ps = NULL;
        CHECK(SUCCEEDED(IUnknown_QueryInterface(fw, &IID_IFileSinkFilter_t, &sink)), "QI IFileSinkFilter");
        CHECK(SUCCEEDED(IUnknown_QueryInterface(fw, &IID_IPersistStream, (void **)&ps)), "QI IPersistStream");
        if (sink && ps) {
            const SinkVtbl *svt = *(const SinkVtbl **)sink;
            CHECK(SUCCEEDED(svt->SetFileName(sink, L"C:\\h52_test_stream.avi", NULL)), "SetFileName");
            MemSeqStm stm = { &g_mstm_vtbl, 1, { 0 }, 0, 0, 1 };
            hr = IPersistStream_Save(ps, (IStream *)&stm, TRUE);
            CHECK(hr == S_OK && stm.len > 12 && stm.all_low_ptrs,
                  "FileWriter Save hr=0x%08lx len=%lu low=%d", (unsigned long)hr, stm.len, stm.all_low_ptrs);
            CHECK(SUCCEEDED(svt->SetFileName(sink, L"C:\\other.avi", NULL)), "SetFileName overwrite");
            stm.pos = 0;
            hr = IPersistStream_Load(ps, (IStream *)&stm);
            CHECK(hr == S_OK && stm.all_low_ptrs, "FileWriter Load hr=0x%08lx low=%d", (unsigned long)hr, stm.all_low_ptrs);
            LPOLESTR cur = NULL;
            hr = svt->GetCurFile(sink, &cur, NULL);
            CHECK(hr == S_OK && cur && wcscmp(cur, L"C:\\h52_test_stream.avi") == 0, "FileWriter roundtrip mismatch");
            if (cur) CoTaskMemFree(cur);
        }
        if (ps) IPersistStream_Release(ps);
        if (sink) (*(const SinkVtbl **)sink)->Release(sink);
        IUnknown_Release(fw);
    }

    /* 6c. WMP Settings get_baseURL/get_defaultFrame + WmpPlaylistCollection */
    void *wmp = NULL;
    hr = CoCreateInstance(&CLSID_WMP_t, NULL, CLSCTX_INPROC_SERVER, &IID_IWMPPlayer_t, &wmp);
    CHECK(SUCCEEDED(hr) && wmp != NULL, "CoCreateInstance WMP hr=0x%08lx", (unsigned long)hr);
    if (wmp) {
        typedef struct {
            HRESULT (WINAPI *QI)(void *, REFIID, void **);
            ULONG (WINAPI *AddRef)(void *);
            ULONG (WINAPI *Release)(void *);
            HRESULT (WINAPI *GetTypeInfoCount)(void *, UINT *);
            HRESULT (WINAPI *GetTypeInfo)(void *, UINT, LCID, ITypeInfo **);
            HRESULT (WINAPI *GetIDsOfNames)(void *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
            HRESULT (WINAPI *Invoke)(void *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
            HRESULT (WINAPI *close)(void *);
            HRESULT (WINAPI *get_URL)(void *, BSTR *);
            HRESULT (WINAPI *put_URL)(void *, BSTR);
            HRESULT (WINAPI *get_openState)(void *, LONG *);
            HRESULT (WINAPI *get_playState)(void *, LONG *);
            HRESULT (WINAPI *get_controls)(void *, IDispatch **);
            HRESULT (WINAPI *get_settings)(void *, IDispatch **);
            HRESULT (WINAPI *get_currentMedia)(void *, IDispatch **);
            HRESULT (WINAPI *put_currentMedia)(void *, IDispatch *);
            HRESULT (WINAPI *get_mediaCollection)(void *, IDispatch **);
            HRESULT (WINAPI *get_playlistCollection)(void *, IDispatch **);
        } WmpCoreVtbl;
        const WmpCoreVtbl *wvt = *(const WmpCoreVtbl **)wmp;

        /* Settings get_baseURL / get_defaultFrame */
        IDispatch *set_d = NULL;
        hr = wvt->get_settings(wmp, &set_d);
        CHECK(SUCCEEDED(hr) && set_d != NULL, "WMP get_settings hr=0x%08lx", (unsigned long)hr);
        if (set_d) {
            typedef struct {
                HRESULT (WINAPI *QI)(void *, REFIID, void **);
                ULONG (WINAPI *AddRef)(void *);
                ULONG (WINAPI *Release)(void *);
                void *d[4];
                HRESULT (WINAPI *get_isAvailable)(void *, BSTR, VARIANT_BOOL *);
                HRESULT (WINAPI *get_autoStart)(void *, VARIANT_BOOL *);
                HRESULT (WINAPI *put_autoStart)(void *, VARIANT_BOOL);
                HRESULT (WINAPI *get_baseURL)(void *, BSTR *);
                HRESULT (WINAPI *put_baseURL)(void *, BSTR);
                HRESULT (WINAPI *get_defaultFrame)(void *, BSTR *);
                HRESULT (WINAPI *put_defaultFrame)(void *, BSTR);
            } WmpSetVtbl;
            void *set = NULL;
            CHECK(SUCCEEDED(IDispatch_QueryInterface(set_d, &IID_IWMPSettings_t, &set)), "QI IWMPSettings");
            if (set) {
                const WmpSetVtbl *svt = *(const WmpSetVtbl **)set;
                BSTR u = SysAllocString(L"https://example.test/base/");
                BSTR f = SysAllocString(L"_main");
                CHECK(SUCCEEDED(svt->put_baseURL(set, u)), "put_baseURL");
                CHECK(SUCCEEDED(svt->put_defaultFrame(set, f)), "put_defaultFrame");
                BSTR gu = NULL, gf = NULL;
                CHECK(svt->get_baseURL(set, &gu) == S_OK && gu && wcscmp(gu, L"https://example.test/base/") == 0, "get_baseURL valid");
                CHECK(svt->get_defaultFrame(set, &gf) == S_OK && gf && wcscmp(gf, L"_main") == 0, "get_defaultFrame valid");
                if (gu) SysFreeString(gu);
                if (gf) SysFreeString(gf);
                protect_page(pg, PAGE_READONLY);
                CHECK(svt->get_baseURL(set, (BSTR *)pg) == E_POINTER, "get_baseURL RO != E_POINTER");
                CHECK(svt->get_defaultFrame(set, (BSTR *)pg) == E_POINTER, "get_defaultFrame RO != E_POINTER");
                SysFreeString(u);
                SysFreeString(f);
                svt->Release(set);
            }
            IDispatch_Release(set_d);
        }

        /* PlaylistCollection: importPlaylist RO rollback, getByName SEH unwind, destroy chained-SEH */
        IDispatch *plc_d = NULL;
        hr = wvt->get_playlistCollection(wmp, &plc_d);
        CHECK(SUCCEEDED(hr) && plc_d != NULL, "WMP get_playlistCollection hr=0x%08lx", (unsigned long)hr);
        if (plc_d) {
            typedef struct {
                HRESULT (WINAPI *QI)(void *, REFIID, void **);
                ULONG (WINAPI *AddRef)(void *);
                ULONG (WINAPI *Release)(void *);
                void *d[4];
                HRESULT (WINAPI *newPlaylist)(void *, BSTR, void **);
                HRESULT (WINAPI *getAll)(void *, void **);
                HRESULT (WINAPI *getByName)(void *, BSTR, void **);
                HRESULT (WINAPI *remove)(void *, void *);
                HRESULT (WINAPI *setDeleted)(void *, void *, VARIANT_BOOL);
                HRESULT (WINAPI *isDeleted)(void *, void *, VARIANT_BOOL *);
                HRESULT (WINAPI *importPlaylist)(void *, void *, void **);
            } WmpPlcVtbl;
            void *plc = NULL;
            CHECK(SUCCEEDED(IDispatch_QueryInterface(plc_d, &IID_IWMPPlaylistCol_t, &plc)), "QI IWMPPlaylistCollection");
            if (plc) {
                const WmpPlcVtbl *pvt = *(const WmpPlcVtbl **)plc;
                protect_page(pg, PAGE_READWRITE);
                FakeWmpPl pl1 = { &g_fwpl_vtbl, 1, 0, pg, 1, 0, 0, L"one" };
                /* importPlaylist: AddRef makes pg RO -> E_POINTER + caller ref rolled back (collection still holds 1) */
                hr = pvt->importPlaylist(plc, &pl1, (void **)pg);
                CHECK(hr == E_POINTER, "importPlaylist RO expected E_POINTER got 0x%08lx", (unsigned long)hr);
                CHECK(pl1.refs == 2, "importPlaylist RO expected pl1.refs==2 (base+collection) got %ld", pl1.refs);

                /* Add second playlist that raises SEH in get_name; verify getByName unwinds cleanly */
                FakeWmpPl pl2 = { &g_fwpl_vtbl, 1, 0, NULL, 0, EXC_H52_1, 0, L"two" };
                void *imp2 = NULL;
                CHECK(pvt->importPlaylist(plc, &pl2, &imp2) == S_OK && imp2 == &pl2, "importPlaylist 2 failed");
                if (imp2) fwpl_release((FakeWmpPl *)imp2);
                CHECK(pl2.refs == 2, "pl2 refs before getByName=%ld", pl2.refs);

                void *arr = NULL;
                BSTR want = SysAllocString(L"one");
                int caught = 0;
                RUN_CATCH(caught, (void)pvt->getByName(plc, want, &arr));
                CHECK(caught == 1, "getByName SEH not caught");
                CHECK(pl1.refs == 2 && pl2.refs == 2, "getByName SEH leaked snap/match refs: pl1=%ld pl2=%ld", pl1.refs, pl2.refs);
                SysFreeString(want);

                /* Release WMP + PlaylistCollection while BOTH pl1 and pl2 raise SEH on Release -> chained-SEH drains both! */
                pl1.raise_on_release = EXC_H52_1;
                pl2.raise_on_release = EXC_H52_2;
                pvt->Release(plc);
                IDispatch_Release(plc_d);
                plc_d = NULL;
                RUN_CATCH(caught, wvt->Release(wmp));
                wmp = NULL;
                CHECK(caught == 1, "WmpPlaylistCollection destroy SEH not caught");
                CHECK(pl1.refs == 1 && pl2.refs == 1,
                      "WmpPlaylistCollection chained-SEH destroy did not drain all items: pl1=%ld pl2=%ld", pl1.refs, pl2.refs);
            }
            if (plc_d) IDispatch_Release(plc_d);
        }
        if (wmp) wvt->Release(wmp);
    }

    VirtualFree(pg, 0, MEM_RELEASE);
}

/* =========================================================================
 * 7. winrt_classes_ext: GlobalizationPreferences, DataWriter/Reader,
 *    DeploymentAsyncOpImpl ComBoxNode chained-SEH, DeviceWatcher Start/Stop
 * ========================================================================= */
typedef void *HSTRING_t;
typedef HRESULT (WINAPI *ro_init_t)(int);
typedef void    (WINAPI *ro_uninit_t)(void);
typedef HRESULT (WINAPI *ro_get_af_t)(HSTRING_t, REFIID, void **);
typedef HRESULT (WINAPI *ro_act_t)(HSTRING_t, void **);
typedef HRESULT (WINAPI *wcreate_hstr_t)(LPCWSTR, UINT32, HSTRING_t *);
typedef HRESULT (WINAPI *wdel_hstr_t)(HSTRING_t);
typedef PCWSTR  (WINAPI *wget_raw_t)(HSTRING_t, UINT32 *);

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, HSTRING_t *);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
    HRESULT (WINAPI *get_Calendars)(void *, void **);
    HRESULT (WINAPI *get_Clocks)(void *, void **);
    HRESULT (WINAPI *get_Currencies)(void *, void **);
    HRESULT (WINAPI *get_Languages)(void *, void **);
} GlobPrefVtbl;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, HSTRING_t *);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
    HRESULT (WINAPI *GetAt)(void *, UINT32, HSTRING_t *);
    HRESULT (WINAPI *get_Size)(void *, UINT32 *);
} StrVecViewVtbl;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, HSTRING_t *);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
    HRESULT (WINAPI *Create)(void *, void *, void **);
} DataRWFactoryVtbl;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, HSTRING_t *);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
    HRESULT (WINAPI *AddPackageAsync)(void *, void *, void *, UINT32, void **);
    HRESULT (WINAPI *UpdatePackageAsync)(void *, void *, void *, UINT32, void **);
    HRESULT (WINAPI *RemovePackageAsync)(void *, HSTRING_t, void **);
} PkgMgrVtbl;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, HSTRING_t *);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
    HRESULT (WINAPI *put_Progress)(void *, IUnknown *);
    HRESULT (WINAPI *get_Progress)(void *, IUnknown **);
    HRESULT (WINAPI *put_Completed)(void *, void *);
    HRESULT (WINAPI *get_Completed)(void *, void **);
    HRESULT (WINAPI *GetResults)(void *, void **);
} DeployOpVtbl;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, HSTRING_t *);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
    void *m[6];
    HRESULT (WINAPI *CreateWatcher)(void *, void **);
} DevInfoStaticsVtbl;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, HSTRING_t *);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
    void *ev[10];
    HRESULT (WINAPI *get_Status)(void *, int32_t *);
    HRESULT (WINAPI *Start)(void *);
    HRESULT (WINAPI *Stop)(void *);
} DevWatcherVtbl;

typedef struct DeployCb DeployCb;
typedef struct {
    HRESULT (WINAPI *QI)(DeployCb *, REFIID, void **);
    ULONG (WINAPI *AddRef)(DeployCb *);
    ULONG (WINAPI *Release)(DeployCb *);
    HRESULT (WINAPI *Invoke)(DeployCb *, void *, int32_t);
} DeployCbVtbl;
struct DeployCb {
    const DeployCbVtbl *lpVtbl;
    volatile LONG refs;
    volatile LONG invoked;
    DWORD raise_on_rel;
};
static HRESULT WINAPI dcb_qi(DeployCb *s, REFIID r, void **o) { (void)r; if (!o) return E_POINTER; InterlockedIncrement(&s->refs); *o = s; return S_OK; }
static ULONG WINAPI dcb_addref(DeployCb *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI dcb_release(DeployCb *s)
{
    LONG r = InterlockedDecrement(&s->refs);
    if (s->raise_on_rel) RaiseException(s->raise_on_rel, 0, 0, NULL);
    return (ULONG)r;
}
static HRESULT WINAPI dcb_invoke(DeployCb *s, void *op, int32_t st) { (void)op; (void)st; InterlockedIncrement(&s->invoked); return S_OK; }
static const DeployCbVtbl g_dcb_vtbl = { dcb_qi, dcb_addref, dcb_release, dcb_invoke };

static const GUID IID_IGlobPref_t     = { 0x01bf4326, 0xed37, 0x4e96, { 0xb0, 0xe9, 0xc1, 0x34, 0x0d, 0x1e, 0xa1, 0x58 } };
static const GUID IID_IDataWriterF_t  = { 0x338c67c2, 0x8b84, 0x4c2b, { 0x9c, 0x50, 0x7b, 0x87, 0x67, 0x84, 0x7a, 0x1f } };
static const GUID IID_IDataReaderF_t  = { 0xd7527847, 0x57da, 0x4e15, { 0x91, 0x4c, 0x06, 0x80, 0x66, 0x99, 0xa0, 0x98 } };
static const GUID IID_IPkgMgr_t       = { 0x9a7d4b65, 0x5e8f, 0x4fc7, { 0xa2, 0xe5, 0x7f, 0x69, 0x25, 0xcb, 0x8b, 0x53 } };
static const GUID IID_IDeployOp_t     = { 0x5a97aab7, 0xb6ea, 0x55ac, { 0xa5, 0xdc, 0xd5, 0xb1, 0x64, 0xd9, 0x4e, 0x94 } };
static const GUID IID_IDevInfoStat_t  = { 0xc17f100e, 0x3a46, 0x4a78, { 0x80, 0x13, 0x76, 0x9d, 0xc9, 0xb9, 0x73, 0x90 } };

static void test_winrt_classes_ext(void)
{
    HMODULE combase = LoadLibraryW(L"combase.dll");
    CHECK(combase != NULL, "LoadLibrary combase.dll failed");
    if (!combase) return;
    ro_init_t pRoInit = (ro_init_t)GetProcAddress(combase, "RoInitialize");
    ro_uninit_t pRoUninit = (ro_uninit_t)GetProcAddress(combase, "RoUninitialize");
    ro_get_af_t pRoGetAF = (ro_get_af_t)GetProcAddress(combase, "RoGetActivationFactory");
    ro_act_t pRoAct = (ro_act_t)GetProcAddress(combase, "RoActivateInstance");
    wcreate_hstr_t pCreateHStr = (wcreate_hstr_t)GetProcAddress(combase, "WindowsCreateString");
    wdel_hstr_t pDelHStr = (wdel_hstr_t)GetProcAddress(combase, "WindowsDeleteString");
    wget_raw_t pGetRaw = (wget_raw_t)GetProcAddress(combase, "WindowsGetStringRawBuffer");
    CHECK(pRoInit && pRoGetAF && pRoAct && pCreateHStr && pDelHStr && pGetRaw, "WinRT procs missing");
    if (!pRoInit || !pRoGetAF || !pRoAct || !pCreateHStr || !pDelHStr || !pGetRaw) return;

    void *pg = alloc_page_rw();
    CHECK(pg != NULL, "VirtualAlloc failed");
    if (!pg) return;

    HRESULT rhr = pRoInit(1 /* RO_INIT_MULTITHREADED */);

    /* 7a. GlobalizationPreferences (fallible StringVectorView + wr_publish) */
    HSTRING_t hs = NULL;
    const WCHAR *gp_name = L"Windows.System.UserProfile.GlobalizationPreferences";
    pCreateHStr(gp_name, (UINT32)wcslen(gp_name), &hs);
    void *gp = NULL;
    HRESULT hr = pRoGetAF(hs, &IID_IGlobPref_t, &gp);
    pDelHStr(hs);
    CHECK(SUCCEEDED(hr) && gp != NULL, "GlobalizationPreferences factory hr=0x%08lx", (unsigned long)hr);
    if (gp) {
        const GlobPrefVtbl *gvt = *(const GlobPrefVtbl **)gp;
        void *cals = NULL;
        hr = gvt->get_Calendars(gp, &cals);
        CHECK(hr == S_OK && cals != NULL, "get_Calendars hr=0x%08lx", (unsigned long)hr);
        if (cals) {
            const StrVecViewVtbl *svt = *(const StrVecViewVtbl **)cals;
            UINT32 sz = 0;
            HSTRING_t item = NULL;
            CHECK(svt->get_Size(cals, &sz) == S_OK && sz == 1, "Calendars size=%u", sz);
            CHECK(svt->GetAt(cals, 0, &item) == S_OK && item != NULL, "Calendars GetAt(0)");
            if (item) {
                UINT32 slen = 0;
                PCWSTR raw = pGetRaw(item, &slen);
                CHECK(raw && wcscmp(raw, L"GregorianCalendar") == 0, "Calendars[0] mismatch");
                pDelHStr(item);
            }
            svt->Release(cals);
        }
        protect_page(pg, PAGE_READONLY);
        CHECK(gvt->get_Languages(gp, (void **)pg) == E_POINTER, "get_Languages RO != E_POINTER");
        gvt->Release(gp);
    }

    /* 7b. DataWriterFactory::CreateDataWriter & DataReaderFactory::CreateDataReader post-AppCall rollback */
    const WCHAR *dw_name = L"Windows.Storage.Streams.DataWriter";
    pCreateHStr(dw_name, (UINT32)wcslen(dw_name), &hs);
    void *dwf = NULL;
    hr = pRoGetAF(hs, &IID_IDataWriterF_t, &dwf);
    pDelHStr(hs);
    CHECK(SUCCEEDED(hr) && dwf != NULL, "DataWriterFactory hr=0x%08lx", (unsigned long)hr);
    if (dwf) {
        const DataRWFactoryVtbl *fvt = *(const DataRWFactoryVtbl **)dwf;
        protect_page(pg, PAGE_READWRITE);
        ProtectOnAddRef stm = { &g_poa_vtbl, 1, 0, 0, pg, PAGE_READONLY, 1 };
        hr = fvt->Create(dwf, &stm, (void **)pg);
        CHECK(hr == E_POINTER, "CreateDataWriter RO expected E_POINTER got 0x%08lx", (unsigned long)hr);
        CHECK(stm.refs == 1 && stm.addref_calls == 1 && stm.rel_calls == 1,
              "CreateDataWriter rollback refs=%ld add=%ld rel=%ld", stm.refs, stm.addref_calls, stm.rel_calls);
        fvt->Release(dwf);
    }

    const WCHAR *dr_name = L"Windows.Storage.Streams.DataReader";
    pCreateHStr(dr_name, (UINT32)wcslen(dr_name), &hs);
    void *drf = NULL;
    hr = pRoGetAF(hs, &IID_IDataReaderF_t, &drf);
    pDelHStr(hs);
    CHECK(SUCCEEDED(hr) && drf != NULL, "DataReaderFactory hr=0x%08lx", (unsigned long)hr);
    if (drf) {
        const DataRWFactoryVtbl *fvt = *(const DataRWFactoryVtbl **)drf;
        protect_page(pg, PAGE_READWRITE);
        ProtectOnAddRef stm = { &g_poa_vtbl, 1, 0, 0, pg, PAGE_READONLY, 1 };
        hr = fvt->Create(drf, &stm, (void **)pg);
        CHECK(hr == E_POINTER, "CreateDataReader RO expected E_POINTER got 0x%08lx", (unsigned long)hr);
        CHECK(stm.refs == 1 && stm.addref_calls == 1 && stm.rel_calls == 1,
              "CreateDataReader rollback refs=%ld add=%ld rel=%ld", stm.refs, stm.addref_calls, stm.rel_calls);
        fvt->Release(drf);
    }

    /* 7c. PackageManager -> DeploymentAsyncOpImpl ComBoxNode + chained-SEH destroy */
    const WCHAR *pm_name = L"Windows.Management.Deployment.PackageManager";
    pCreateHStr(pm_name, (UINT32)wcslen(pm_name), &hs);
    void *pm_i = NULL;
    hr = pRoAct(hs, &pm_i);
    pDelHStr(hs);
    CHECK(SUCCEEDED(hr) && pm_i != NULL, "PackageManager activate hr=0x%08lx", (unsigned long)hr);
    if (pm_i) {
        void *pm = NULL;
        hr = (*(HRESULT (WINAPI **)(void *, REFIID, void **))(*(void **)pm_i))(pm_i, &IID_IPkgMgr_t, &pm);
        CHECK(SUCCEEDED(hr) && pm != NULL, "QI IPackageManager hr=0x%08lx", (unsigned long)hr);
        if (pm) {
            const PkgMgrVtbl *pmvt = *(const PkgMgrVtbl **)pm;
            HSTRING_t fake_pkg = NULL;
            pCreateHStr(L"FakePkg_1.0", 11, &fake_pkg);
            void *op_i = NULL;
            hr = pmvt->RemovePackageAsync(pm, fake_pkg, &op_i);
            pDelHStr(fake_pkg);
            CHECK(SUCCEEDED(hr) && op_i != NULL, "RemovePackageAsync hr=0x%08lx", (unsigned long)hr);
            if (op_i) {
                void *op = NULL;
                hr = (*(HRESULT (WINAPI **)(void *, REFIID, void **))(*(void **)op_i))(op_i, &IID_IDeployOp_t, &op);
                CHECK(SUCCEEDED(hr) && op != NULL, "QI DeploymentAsyncOp hr=0x%08lx", (unsigned long)hr);
                if (op) {
                    const DeployOpVtbl *ovt = *(const DeployOpVtbl **)op;
                    DeployCb prog_cb = { &g_dcb_vtbl, 1, 0, 0 };
                    DeployCb comp_cb = { &g_dcb_vtbl, 1, 0, 0 };
                    CHECK(ovt->put_Progress(op, (IUnknown *)&prog_cb) == S_OK, "put_Progress");
                    CHECK(ovt->put_Completed(op, &comp_cb) == S_OK && comp_cb.invoked == 1, "put_Completed");
                    CHECK(prog_cb.refs == 2 && comp_cb.refs == 2, "deploy op refs prog=%ld comp=%ld", prog_cb.refs, comp_cb.refs);
                    /* Arm SEH on BOTH callbacks' Release and drop DeploymentAsyncOp -> chained-SEH drains both! */
                    prog_cb.raise_on_rel = EXC_H52_1;
                    comp_cb.raise_on_rel = EXC_H52_2;
                    ovt->Release(op);
                    int caught = 0;
                    RUN_CATCH(caught, (*(ULONG (WINAPI **)(void *))((char *)(*(void **)op_i) + 2 * sizeof(void *)))(op_i));
                    op_i = NULL;
                    CHECK(caught == 1, "DeploymentAsyncOp destroy SEH not caught");
                    CHECK(prog_cb.refs == 1 && comp_cb.refs == 1,
                          "DeploymentAsyncOp chained-SEH destroy did not drain both: prog=%ld comp=%ld", prog_cb.refs, comp_cb.refs);
                }
                if (op_i) (*(ULONG (WINAPI **)(void *))((char *)(*(void **)op_i) + 2 * sizeof(void *)))(op_i);
            }
            pmvt->Release(pm);
        }
        (*(ULONG (WINAPI **)(void *))((char *)(*(void **)pm_i) + 2 * sizeof(void *)))(pm_i);
    }

    /* 7d. DeviceWatcher::Start / Stop lifecycle (H52-DLK-05 narrowed NoStop) */
    const WCHAR *di_name = L"Windows.Devices.Enumeration.DeviceInformation";
    pCreateHStr(di_name, (UINT32)wcslen(di_name), &hs);
    void *dis = NULL;
    hr = pRoGetAF(hs, &IID_IDevInfoStat_t, &dis);
    pDelHStr(hs);
    CHECK(SUCCEEDED(hr) && dis != NULL, "DeviceInformationStatics hr=0x%08lx", (unsigned long)hr);
    if (dis) {
        const DevInfoStaticsVtbl *dvt = *(const DevInfoStaticsVtbl **)dis;
        void *w = NULL;
        hr = dvt->CreateWatcher(dis, &w);
        CHECK(SUCCEEDED(hr) && w != NULL, "CreateWatcher hr=0x%08lx", (unsigned long)hr);
        if (w) {
            const DevWatcherVtbl *wvt = *(const DevWatcherVtbl **)w;
            CHECK(wvt->Start(w) == S_OK, "DeviceWatcher Start failed");
            Sleep(15);
            HRESULT shr = wvt->Stop(w);
            CHECK(shr == S_OK || shr == (HRESULT)0x8000000Eu, "DeviceWatcher Stop hr=0x%08lx", (unsigned long)shr);
            wvt->Release(w);
        }
        dvt->Release(dis);
    }

    if (SUCCEEDED(rhr) && pRoUninit) pRoUninit();
    VirtualFree(pg, 0, MEM_RELEASE);
}

/* =========================================================================
 * 8 & 9. mshtml_location + mshtml_style
 * ========================================================================= */
static const GUID CLSID_HTMLDocument_t = { 0x25336920, 0x03f9, 0x11cf, { 0x8f, 0xd0, 0x00, 0xaa, 0x00, 0x68, 0x6f, 0x13 } };
static const GUID IID_IHTMLDoc2_t      = { 0x332c4425, 0x26cb, 0x11d0, { 0xb4, 0x83, 0x00, 0xc0, 0x4f, 0xd9, 0x01, 0x19 } };

static void test_mshtml_location_and_style(void)
{
    void *pg = alloc_page_rw();
    CHECK(pg != NULL, "VirtualAlloc failed");
    if (!pg) return;

    IDispatch *doc_d = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_HTMLDocument_t, NULL, CLSCTX_INPROC_SERVER, &IID_IDispatch, (void **)&doc_d);
    CHECK(SUCCEEDED(hr) && doc_d != NULL, "CoCreateInstance HTMLDocument hr=0x%08lx", (unsigned long)hr);
    if (doc_d) {
        /* Get location via IDispatch */
        LPOLESTR loc_nm = L"location";
        DISPID loc_id = 0;
        hr = IDispatch_GetIDsOfNames(doc_d, &kGuidNull, &loc_nm, 1, LOCALE_USER_DEFAULT, &loc_id);
        if (SUCCEEDED(hr)) {
            DISPPARAMS dp0 = { NULL, NULL, 0, 0 };
            VARIANT loc_v;
            VariantInit(&loc_v);
            hr = IDispatch_Invoke(doc_d, loc_id, &kGuidNull, LOCALE_USER_DEFAULT, DISPATCH_PROPERTYGET, &dp0, &loc_v, NULL, NULL);
            CHECK(SUCCEEDED(hr) && loc_v.vt == VT_DISPATCH && loc_v.pdispVal != NULL, "doc.location get hr=0x%08lx", (unsigned long)hr);
            if (SUCCEEDED(hr) && loc_v.vt == VT_DISPATCH && loc_v.pdispVal) {
                /* H52-AV-03: Invoke DISPATCH_PROPERTYPUT with rgvarg on NOACCESS page -> E_POINTER, no crash */
                protect_page(pg, PAGE_NOACCESS);
                DISPPARAMS bad_dp = { (VARIANT *)pg, NULL, 1, 0 };
                hr = IDispatch_Invoke(loc_v.pdispVal, 0, &kGuidNull, LOCALE_USER_DEFAULT, DISPATCH_PROPERTYPUT, &bad_dp, NULL, NULL, NULL);
                CHECK(hr == E_POINTER, "location Invoke bad rgvarg expected E_POINTER got 0x%08lx", (unsigned long)hr);

                /* Valid DISPATCH_PROPERTYPUT on href */
                VARIANT arg;
                VariantInit(&arg);
                arg.vt = VT_BSTR;
                arg.bstrVal = SysAllocString(L"https://example.test/h52");
                DISPPARAMS ok_dp = { &arg, NULL, 1, 0 };
                hr = IDispatch_Invoke(loc_v.pdispVal, 0, &kGuidNull, LOCALE_USER_DEFAULT, DISPATCH_PROPERTYPUT, &ok_dp, NULL, NULL, NULL);
                CHECK(SUCCEEDED(hr), "location Invoke valid href hr=0x%08lx", (unsigned long)hr);
                VariantClear(&arg);
            }
            VariantClear(&loc_v);
        }

        /* H52-AV-05: mshtml_style createElement("div").style -> set CSS + dynamic expando */
        LPOLESTR ce_nm = L"createElement";
        DISPID ce_id = 0;
        if (SUCCEEDED(IDispatch_GetIDsOfNames(doc_d, &kGuidNull, &ce_nm, 1, LOCALE_USER_DEFAULT, &ce_id))) {
            VARIANT tag, el_v;
            VariantInit(&tag); VariantInit(&el_v);
            tag.vt = VT_BSTR; tag.bstrVal = SysAllocString(L"div");
            DISPPARAMS cdp = { &tag, NULL, 1, 0 };
            hr = IDispatch_Invoke(doc_d, ce_id, &kGuidNull, LOCALE_USER_DEFAULT, DISPATCH_METHOD, &cdp, &el_v, NULL, NULL);
            VariantClear(&tag);
            if (SUCCEEDED(hr) && el_v.vt == VT_DISPATCH && el_v.pdispVal) {
                LPOLESTR st_nm = L"style";
                DISPID st_id = 0;
                if (SUCCEEDED(IDispatch_GetIDsOfNames(el_v.pdispVal, &kGuidNull, &st_nm, 1, LOCALE_USER_DEFAULT, &st_id))) {
                    DISPPARAMS dp0 = { NULL, NULL, 0, 0 };
                    VARIANT st_v; VariantInit(&st_v);
                    hr = IDispatch_Invoke(el_v.pdispVal, st_id, &kGuidNull, LOCALE_USER_DEFAULT, DISPATCH_PROPERTYGET, &dp0, &st_v, NULL, NULL);
                    CHECK(SUCCEEDED(hr) && st_v.vt == VT_DISPATCH && st_v.pdispVal, "el.style get");
                    if (SUCCEEDED(hr) && st_v.vt == VT_DISPATCH && st_v.pdispVal) {
                        IDispatchEx *dex = NULL;
                        hr = IDispatch_QueryInterface(st_v.pdispVal, &IID_IDispatchEx, (void **)&dex);
                        CHECK(SUCCEEDED(hr) && dex != NULL, "style QI IDispatchEx hr=0x%08lx", (unsigned long)hr);
                        if (dex) {
                            BSTR prop = SysAllocString(L"color");
                            DISPID did = 0;
                            hr = IDispatchEx_GetDispID(dex, prop, fdexNameEnsure, &did);
                            CHECK(SUCCEEDED(hr) && did >= 0x2000, "style GetDispID color hr=0x%08lx did=0x%lx", (unsigned long)hr, (long)did);
                            VARIANT val, got;
                            VariantInit(&val); VariantInit(&got);
                            val.vt = VT_BSTR; val.bstrVal = SysAllocString(L"red");
                            DISPID put_id = DISPID_PROPERTYPUT;
                            DISPPARAMS pdp = { &val, &put_id, 1, 1 };
                            hr = IDispatchEx_InvokeEx(dex, did, LOCALE_USER_DEFAULT, DISPATCH_PROPERTYPUT, &pdp, NULL, NULL, NULL);
                            CHECK(SUCCEEDED(hr), "style put color hr=0x%08lx", (unsigned long)hr);
                            hr = IDispatchEx_InvokeEx(dex, did, LOCALE_USER_DEFAULT, DISPATCH_PROPERTYGET, &dp0, &got, NULL, NULL);
                            CHECK(SUCCEEDED(hr) && got.vt == VT_BSTR && got.bstrVal && wcscmp(got.bstrVal, L"red") == 0,
                                  "style get color mismatch");
                            VariantClear(&val);
                            VariantClear(&got);
                            SysFreeString(prop);
                            IDispatchEx_Release(dex);
                        }
                    }
                    VariantClear(&st_v);
                }
            }
            VariantClear(&el_v);
        }
        IDispatch_Release(doc_d);
    }
    VirtualFree(pg, 0, MEM_RELEASE);
}

/* =========================================================================
 * 10. p2_launcher_ui_classes: Shell::NameSpace VT_BYREF|VT_I4 single-fetch
 * ========================================================================= */
static const GUID CLSID_Shell_t = { 0x13709620, 0xc279, 0x11ce, { 0xa4, 0x9e, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00 } };
static const GUID IID_IShellDispatch_t = { 0xd8f015c0, 0xc278, 0x11ce, { 0xa4, 0x9e, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00 } };

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    void *d[4];
    HRESULT (WINAPI *get_Application)(void *, IDispatch **);
    HRESULT (WINAPI *get_Parent)(void *, IDispatch **);
    HRESULT (WINAPI *NameSpace)(void *, VARIANT, IDispatch **);
} ShellDispVtbl;

static void test_shell_dispatch_byref(void)
{
    void *pg = alloc_page_rw();
    CHECK(pg != NULL, "VirtualAlloc failed");
    if (!pg) return;

    void *sh = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_Shell_t, NULL, CLSCTX_INPROC_SERVER, &IID_IShellDispatch_t, &sh);
    CHECK(SUCCEEDED(hr) && sh != NULL, "CoCreateInstance Shell hr=0x%08lx", (unsigned long)hr);
    if (sh) {
        const ShellDispVtbl *svt = *(const ShellDispVtbl **)sh;
        /* Valid VT_BYREF | VT_I4 */
        LONG csidl = 0x24 /* CSIDL_WINDOWS */;
        VARIANT v;
        VariantInit(&v);
        v.vt = VT_BYREF | VT_I4;
        v.plVal = &csidl;
        IDispatch *fld = NULL;
        hr = svt->NameSpace(sh, v, &fld);
        CHECK(hr == S_OK && fld != NULL, "Shell.NameSpace(VT_BYREF|VT_I4 valid) hr=0x%08lx", (unsigned long)hr);
        if (fld) IDispatch_Release(fld);

        /* Faulting VT_BYREF | VT_I4 pointing into PAGE_NOACCESS -> no crash, returns S_FALSE */
        protect_page(pg, PAGE_NOACCESS);
        v.vt = VT_BYREF | VT_I4;
        v.plVal = (LONG *)pg;
        fld = NULL;
        hr = svt->NameSpace(sh, v, &fld);
        CHECK(hr == S_FALSE && fld == NULL, "Shell.NameSpace(VT_BYREF|VT_I4 NOACCESS) hr=0x%08lx", (unsigned long)hr);
        svt->Release(sh);
    }
    VirtualFree(pg, 0, MEM_RELEASE);
}

int main(void)
{
    PVOID veh = AddVectoredExceptionHandler(1, h52_veh);
    HRESULT ci = CoInitializeEx(NULL, COINIT_MULTITHREADED);

    test_shlwapi_qisearch_and_iunk_set();
    test_oleaut32_ext();
    test_shell32_class_moniker();
    test_urlmon();
    test_dshow_classes();
    test_winrt_classes_ext();
    test_mshtml_location_and_style();
    test_shell_dispatch_byref();

    if (SUCCEEDED(ci)) CoUninitialize();
    if (veh) RemoveVectoredExceptionHandler(veh);

    if (g_fail) {
        fprintf(stderr, "TEST_H52_P0_COM3_B_1440 FAILED (%d passed, %d failed)\n", g_pass, g_fail);
        return 1;
    }
    printf("TEST_H52_P0_COM3_B_1440 OK (%d checks)\n", g_pass);
    return 0;
}
