/*
 * Regression test for H41-COR-02 (P0), H44-CSI-09 (P1, ole32_ext + mshtml_dom),
 * and H41-MEM-06 (P0, mshtml_dom):
 *   1. H41-COR-02 (src/ole32_ext.cpp):
 *      - ClassMoniker & ObjrefMoniker MarshalTearOff::UnmarshalInterface:
 *        ComSelfPin across owner_->Load(pstm), snapshotted local_iid across Load,
 *        and post-AppCall probe_poke_val(out) with Release() rollback.
 *      - ObjrefMoniker MarshalTearOff::GetMarshalSizeMax / MarshalInterface &
 *        ObjrefMoniker::GetSizeMax: ComSelfPin + com_addref_safe(obj_) +
 *        post-AppCall probe_poke_val(size/sz).
 *   2. H44-CSI-09 (src/ole32_ext.cpp):
 *      - FormatEtcEnum::Next & EnumStatData::Next: pre-probe + poke rgelt/fetched,
 *        straddling page boundary rejection without advancing pos_, Clone RO safety.
 *   3. H41-MEM-06 (src/mshtml_dom.cpp):
 *      - DomSelfPin across variant_to_u16 / VariantChangeType guest IDispatch::Invoke
 *        in Node3Sub::put_textContent, DomNode::set_var_attr, DomNode::put_nodeValue,
 *        DomElemCollection::item/tags, DomAttrCollection::item,
 *        DomImplementationObj::Impl2Sub::createDocumentType (+ hasFeature),
 *        plus post-AppCall dom_poke with Release() rollback.
 *   4. H44-CSI-09 (src/mshtml_dom.cpp):
 *      - DomAttr::get_nodeValue, DomNode::elem_get_attribute, DomNode expando getter:
 *        stage VariantBox copy into local VARIANT and publish via tt_probe_poke_copy
 *        (RO output page during guest AddRef() -> E_POINTER with zero ref leak).
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <ole2.h>
#include <oleauto.h>
#include <oaidl.h>
#include <objidl.h>
#include <dispex.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

#define VT(p) (*(void ***)(p))

static void *alloc_rw_page(void)
{
    void *p = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(p != NULL, "VirtualAlloc RW page");
    return p;
}

static void *alloc_guard_pair(void)
{
    /* 2 pages: page 0 = RW, page 1 = NOACCESS */
    void *p = VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(p != NULL, "VirtualAlloc guard pair");
    if (p) {
        DWORD old = 0;
        VirtualProtect((BYTE *)p + 4096, 4096, PAGE_NOACCESS, &old);
    }
    return p;
}

/* =========================================================================
 * 1. H41-COR-02: ClassMoniker & ObjrefMoniker Unmarshal/Marshal/GetSizeMax
 * ========================================================================= */
static const CLSID kCLSID_Dummy = { 0x14404102, 0x1111, 0x4222, { 0x80,0x01,0xaa,0xbb,0xcc,0xdd,0xee,0x01 } };

typedef struct EvilStream {
    const IStreamVtbl *lpVtbl;
    LONG refs;
    IStream *inner;
    IUnknown *drop_target;
    void *noaccess_page;
    void *ro_page;
    int fired;
} EvilStream;

static HRESULT WINAPI estm_QI(IStream *s, REFIID riid, void **ppv)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_ISequentialStream) || IsEqualIID(riid, &IID_IStream)) {
        IStream_AddRef(s);
        *ppv = s;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI estm_AddRef(IStream *s) { return (ULONG)InterlockedIncrement(&((EvilStream *)s)->refs); }
static ULONG WINAPI estm_Release(IStream *s) { return (ULONG)InterlockedDecrement(&((EvilStream *)s)->refs); }
static HRESULT WINAPI estm_Read(IStream *s, void *pv, ULONG cb, ULONG *pcbRead)
{
    EvilStream *e = (EvilStream *)s;
    if (!e->fired) {
        e->fired = 1;
        if (e->drop_target) {
            IUnknown *t = e->drop_target;
            e->drop_target = NULL;
            IUnknown_Release(t);
        }
        if (e->noaccess_page) {
            DWORD old = 0;
            VirtualProtect(e->noaccess_page, 4096, PAGE_NOACCESS, &old);
        }
        if (e->ro_page) {
            DWORD old = 0;
            VirtualProtect(e->ro_page, 4096, PAGE_READONLY, &old);
        }
    }
    return IStream_Read(e->inner, pv, cb, pcbRead);
}
static HRESULT WINAPI estm_Write(IStream *s, const void *pv, ULONG cb, ULONG *pcbWritten)
{ return IStream_Write(((EvilStream *)s)->inner, pv, cb, pcbWritten); }
static HRESULT WINAPI estm_Seek(IStream *s, LARGE_INTEGER d, DWORD o, ULARGE_INTEGER *n)
{ return IStream_Seek(((EvilStream *)s)->inner, d, o, n); }
static HRESULT WINAPI estm_SetSize(IStream *s, ULARGE_INTEGER n) { return IStream_SetSize(((EvilStream *)s)->inner, n); }
static HRESULT WINAPI estm_CopyTo(IStream *s, IStream *p, ULARGE_INTEGER c, ULARGE_INTEGER *r, ULARGE_INTEGER *w)
{ return IStream_CopyTo(((EvilStream *)s)->inner, p, c, r, w); }
static HRESULT WINAPI estm_Commit(IStream *s, DWORD f) { return IStream_Commit(((EvilStream *)s)->inner, f); }
static HRESULT WINAPI estm_Revert(IStream *s) { return IStream_Revert(((EvilStream *)s)->inner); }
static HRESULT WINAPI estm_LockRegion(IStream *s, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD t)
{ return IStream_LockRegion(((EvilStream *)s)->inner, o, c, t); }
static HRESULT WINAPI estm_UnlockRegion(IStream *s, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD t)
{ return IStream_UnlockRegion(((EvilStream *)s)->inner, o, c, t); }
static HRESULT WINAPI estm_Stat(IStream *s, STATSTG *p, DWORD f) { return IStream_Stat(((EvilStream *)s)->inner, p, f); }
static HRESULT WINAPI estm_Clone(IStream *s, IStream **p) { return IStream_Clone(((EvilStream *)s)->inner, p); }

static const IStreamVtbl g_estm_vtbl = {
    estm_QI, estm_AddRef, estm_Release,
    estm_Read, estm_Write, estm_Seek, estm_SetSize, estm_CopyTo,
    estm_Commit, estm_Revert, estm_LockRegion, estm_UnlockRegion,
    estm_Stat, estm_Clone
};

/* Custom marshalable guest object whose IMarshal::GetMarshalSizeMax / MarshalInterface
 * drops the last external ref on the owning ObjrefMoniker and flips output pages RO. */
typedef struct EvilMarshalObj {
    const IMarshalVtbl *lpVtbl;
    LONG refs;
    IUnknown *drop_moniker;
    void *ro_page;
    int saw_positive_refs;
    int calls;
} EvilMarshalObj;

static HRESULT WINAPI emo_QI(IMarshal *m, REFIID riid, void **ppv)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IMarshal)) {
        IMarshal_AddRef(m);
        *ppv = m;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI emo_AddRef(IMarshal *m) { return (ULONG)InterlockedIncrement(&((EvilMarshalObj *)m)->refs); }
static ULONG WINAPI emo_Release(IMarshal *m) { return (ULONG)InterlockedDecrement(&((EvilMarshalObj *)m)->refs); }
static HRESULT WINAPI emo_GetUnmarshalClass(IMarshal *m, REFIID riid, void *pv, DWORD ctx, void *pvctx, DWORD flags, CLSID *clsid)
{ (void)m; (void)riid; (void)pv; (void)ctx; (void)pvctx; (void)flags; *clsid = kCLSID_Dummy; return S_OK; }
static HRESULT WINAPI emo_GetMarshalSizeMax(IMarshal *m, REFIID riid, void *pv, DWORD ctx, void *pvctx, DWORD flags, DWORD *sz)
{
    EvilMarshalObj *o = (EvilMarshalObj *)m;
    (void)riid; (void)pv; (void)ctx; (void)pvctx; (void)flags;
    o->calls++;
    if (o->drop_moniker) {
        IUnknown *t = o->drop_moniker;
        o->drop_moniker = NULL;
        IUnknown_Release(t);
    }
    /* obj_ must still be pinned (refs >= 2: test owner + ObjrefMoniker pin) */
    if (o->refs >= 2) o->saw_positive_refs++;
    if (o->ro_page) {
        DWORD old = 0;
        VirtualProtect(o->ro_page, 4096, PAGE_READONLY, &old);
    }
    *sz = 64;
    return S_OK;
}
static HRESULT WINAPI emo_MarshalInterface(IMarshal *m, IStream *pstm, REFIID riid, void *pv, DWORD ctx, void *pvctx, DWORD flags)
{
    EvilMarshalObj *o = (EvilMarshalObj *)m;
    (void)riid; (void)pv; (void)ctx; (void)pvctx; (void)flags;
    o->calls++;
    if (o->drop_moniker) {
        IUnknown *t = o->drop_moniker;
        o->drop_moniker = NULL;
        IUnknown_Release(t);
    }
    if (o->refs >= 2) o->saw_positive_refs++;
    DWORD tag = 0x1440CAFEu;
    ULONG w = 0;
    return IStream_Write(pstm, &tag, sizeof(tag), &w);
}
static HRESULT WINAPI emo_UnmarshalInterface(IMarshal *m, IStream *pstm, REFIID riid, void **ppv)
{ (void)m; (void)pstm; (void)riid; *ppv = NULL; return E_NOTIMPL; }
static HRESULT WINAPI emo_ReleaseMarshalData(IMarshal *m, IStream *pstm) { (void)m; (void)pstm; return S_OK; }
static HRESULT WINAPI emo_DisconnectObject(IMarshal *m, DWORD r) { (void)m; (void)r; return S_OK; }

static const IMarshalVtbl g_emo_vtbl = {
    emo_QI, emo_AddRef, emo_Release,
    emo_GetUnmarshalClass, emo_GetMarshalSizeMax, emo_MarshalInterface,
    emo_UnmarshalInterface, emo_ReleaseMarshalData, emo_DisconnectObject
};

/* Minimal standard COM object (no custom IMarshal) for ObjrefMoniker Load/Unmarshal tests */
typedef struct PlainUnk {
    const IUnknownVtbl *lpVtbl;
    LONG refs;
} PlainUnk;
static HRESULT WINAPI pu_QI(IUnknown *u, REFIID riid, void **ppv)
{
    if (IsEqualIID(riid, &IID_IUnknown)) { IUnknown_AddRef(u); *ppv = u; return S_OK; }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI pu_AddRef(IUnknown *u) { return (ULONG)InterlockedIncrement(&((PlainUnk *)u)->refs); }
static ULONG WINAPI pu_Release(IUnknown *u) { return (ULONG)InterlockedDecrement(&((PlainUnk *)u)->refs); }
static const IUnknownVtbl g_pu_vtbl = { pu_QI, pu_AddRef, pu_Release };

static void test_h41_cor_02(void)
{
    /* 1a. ClassMoniker::MarshalTearOff::UnmarshalInterface:
     * drop last ref + flip IID page NOACCESS inside pstm->Read -> must still succeed! */
    IMoniker *cm_src = NULL;
    HRESULT hr = CreateClassMoniker(&kCLSID_Dummy, &cm_src);
    CHECK(SUCCEEDED(hr) && cm_src, "CreateClassMoniker src hr=0x%08lx", (unsigned long)hr);
    IStream *raw_stm = NULL;
    hr = CreateStreamOnHGlobal(NULL, TRUE, &raw_stm);
    CHECK(SUCCEEDED(hr) && raw_stm, "CreateStreamOnHGlobal hr=0x%08lx", (unsigned long)hr);
    if (cm_src && raw_stm) {
        IPersistStream *ps = NULL;
        hr = IMoniker_QueryInterface(cm_src, &IID_IPersistStream, (void **)&ps);
        CHECK(SUCCEEDED(hr) && ps, "QI IPersistStream");
        if (ps) {
            hr = IPersistStream_Save(ps, raw_stm, FALSE);
            CHECK(SUCCEEDED(hr), "ClassMoniker::Save hr=0x%08lx", (unsigned long)hr);
            IPersistStream_Release(ps);
        }
        IMoniker_Release(cm_src);

        /* Case A: drop last ref + IID page -> NOACCESS */
        LARGE_INTEGER z = { { 0, 0 } };
        IStream_Seek(raw_stm, z, STREAM_SEEK_SET, NULL);
        IMoniker *cm_dst = NULL;
        hr = CreateClassMoniker(&CLSID_NULL, &cm_dst);
        CHECK(SUCCEEDED(hr) && cm_dst, "CreateClassMoniker dst");
        IMarshal *mar = NULL;
        hr = IMoniker_QueryInterface(cm_dst, &IID_IMarshal, (void **)&mar);
        CHECK(SUCCEEDED(hr) && mar, "QI IMarshal on ClassMoniker");
        IMoniker_Release(cm_dst); /* mar now holds the ONLY external ref (refs==1) */

        GUID *iid_page = (GUID *)alloc_rw_page();
        *iid_page = IID_IMoniker;
        EvilStream es = { &g_estm_vtbl, 1, raw_stm, (IUnknown *)mar, iid_page, NULL, 0 };
        void *out_mk = NULL;
        hr = IMarshal_UnmarshalInterface(mar, (IStream *)&es, iid_page, &out_mk);
        CHECK(hr == S_OK && out_mk != NULL && es.fired == 1,
              "ClassMoniker UnmarshalInterface drop-ref+NOACCESS-iid hr=0x%08lx out=%p fired=%d",
              (unsigned long)hr, out_mk, es.fired);
        if (out_mk) {
            CLSID got = CLSID_NULL;
            hr = IMoniker_GetClassID((IMoniker *)out_mk, &got);
            CHECK(SUCCEEDED(hr), "unmarshaled ClassMoniker alive hr=0x%08lx", (unsigned long)hr);
            IUnknown_Release((IUnknown *)out_mk);
        }
        VirtualFree(iid_page, 0, MEM_RELEASE);

        /* Case B: drop last ref + out page -> READONLY -> E_POINTER, no SIGSEGV */
        IStream_Seek(raw_stm, z, STREAM_SEEK_SET, NULL);
        cm_dst = NULL; mar = NULL;
        CreateClassMoniker(&CLSID_NULL, &cm_dst);
        IMoniker_QueryInterface(cm_dst, &IID_IMarshal, (void **)&mar);
        IMoniker_Release(cm_dst);
        void **out_page = (void **)alloc_rw_page();
        EvilStream es2 = { &g_estm_vtbl, 1, raw_stm, (IUnknown *)mar, NULL, out_page, 0 };
        hr = IMarshal_UnmarshalInterface(mar, (IStream *)&es2, &IID_IMoniker, out_page);
        CHECK(hr == E_POINTER && es2.fired == 1,
              "ClassMoniker UnmarshalInterface RO out hr=0x%08lx fired=%d", (unsigned long)hr, es2.fired);
        VirtualFree(out_page, 0, MEM_RELEASE);
        IStream_Release(raw_stm);
    }

    /* 1b. ObjrefMoniker::MarshalTearOff::UnmarshalInterface */
    PlainUnk pu = { &g_pu_vtbl, 1 };
    IMoniker *om_src = NULL;
    hr = CreateObjrefMoniker((IUnknown *)&pu, &om_src);
    CHECK(SUCCEEDED(hr) && om_src, "CreateObjrefMoniker src hr=0x%08lx", (unsigned long)hr);
    raw_stm = NULL;
    CreateStreamOnHGlobal(NULL, TRUE, &raw_stm);
    if (om_src && raw_stm) {
        IPersistStream *ps = NULL;
        IMoniker_QueryInterface(om_src, &IID_IPersistStream, (void **)&ps);
        hr = IPersistStream_Save(ps, raw_stm, FALSE);
        CHECK(SUCCEEDED(hr), "ObjrefMoniker::Save hr=0x%08lx", (unsigned long)hr);
        IPersistStream_Release(ps);
        IMoniker_Release(om_src);

        /* Case A: drop last ref + IID page -> NOACCESS */
        LARGE_INTEGER z = { { 0, 0 } };
        IStream_Seek(raw_stm, z, STREAM_SEEK_SET, NULL);
        IMoniker *om_dst = NULL;
        IMarshal *mar = NULL;
        CreateObjrefMoniker(NULL, &om_dst);
        IMoniker_QueryInterface(om_dst, &IID_IMarshal, (void **)&mar);
        IMoniker_Release(om_dst);

        GUID *iid_page = (GUID *)alloc_rw_page();
        *iid_page = IID_IMoniker;
        EvilStream es = { &g_estm_vtbl, 1, raw_stm, (IUnknown *)mar, iid_page, NULL, 0 };
        void *out_mk = NULL;
        hr = IMarshal_UnmarshalInterface(mar, (IStream *)&es, iid_page, &out_mk);
        CHECK(hr == S_OK && out_mk != NULL && es.fired == 1,
              "ObjrefMoniker UnmarshalInterface drop-ref+NOACCESS-iid hr=0x%08lx out=%p fired=%d",
              (unsigned long)hr, out_mk, es.fired);
        if (out_mk) IUnknown_Release((IUnknown *)out_mk);
        VirtualFree(iid_page, 0, MEM_RELEASE);

        /* Case B: drop last ref + out page -> READONLY */
        /* Re-save fresh marshal data since previous Unmarshal consumed it */
        IStream_Release(raw_stm);
        raw_stm = NULL;
        CreateStreamOnHGlobal(NULL, TRUE, &raw_stm);
        CreateObjrefMoniker((IUnknown *)&pu, &om_src);
        IMoniker_QueryInterface(om_src, &IID_IPersistStream, (void **)&ps);
        IPersistStream_Save(ps, raw_stm, FALSE);
        IPersistStream_Release(ps);
        IMoniker_Release(om_src);
        IStream_Seek(raw_stm, z, STREAM_SEEK_SET, NULL);

        om_dst = NULL; mar = NULL;
        CreateObjrefMoniker(NULL, &om_dst);
        IMoniker_QueryInterface(om_dst, &IID_IMarshal, (void **)&mar);
        IMoniker_Release(om_dst);
        void **out_page = (void **)alloc_rw_page();
        EvilStream es2 = { &g_estm_vtbl, 1, raw_stm, (IUnknown *)mar, NULL, out_page, 0 };
        hr = IMarshal_UnmarshalInterface(mar, (IStream *)&es2, &IID_IMoniker, out_page);
        CHECK(hr == E_POINTER && es2.fired == 1,
              "ObjrefMoniker UnmarshalInterface RO out hr=0x%08lx fired=%d", (unsigned long)hr, es2.fired);
        VirtualFree(out_page, 0, MEM_RELEASE);
        IStream_Release(raw_stm);
    }

    /* 1c. ObjrefMoniker::GetSizeMax, MarshalTearOff::GetMarshalSizeMax & MarshalInterface
     * with guest IMarshal dropping ObjrefMoniker last ref + flipping *sz/*size RO */
    {
        EvilMarshalObj emo = { &g_emo_vtbl, 1, NULL, NULL, 0, 0 };
        IMoniker *om = NULL;
        hr = CreateObjrefMoniker((IUnknown *)&emo, &om);
        CHECK(SUCCEEDED(hr) && om, "CreateObjrefMoniker emo hr=0x%08lx", (unsigned long)hr);
        ULARGE_INTEGER *sz_page = (ULARGE_INTEGER *)alloc_rw_page();
        emo.drop_moniker = (IUnknown *)om;
        emo.ro_page = sz_page;
        hr = IMoniker_GetSizeMax(om, sz_page);
        CHECK(hr == E_POINTER && emo.calls == 1 && emo.saw_positive_refs == 1,
              "ObjrefMoniker::GetSizeMax drop-ref+RO sz hr=0x%08lx calls=%d pos=%d refs=%ld",
              (unsigned long)hr, emo.calls, emo.saw_positive_refs, (long)emo.refs);
        VirtualFree(sz_page, 0, MEM_RELEASE);
        CHECK(emo.refs == 1, "emo refs balanced after GetSizeMax (%ld)", (long)emo.refs);
    }
    {
        EvilMarshalObj emo = { &g_emo_vtbl, 1, NULL, NULL, 0, 0 };
        IMoniker *om = NULL;
        IMarshal *mar = NULL;
        CreateObjrefMoniker((IUnknown *)&emo, &om);
        IMoniker_QueryInterface(om, &IID_IMarshal, (void **)&mar);
        IMoniker_Release(om);
        DWORD *sz_page = (DWORD *)alloc_rw_page();
        emo.drop_moniker = (IUnknown *)mar;
        emo.ro_page = sz_page;
        hr = IMarshal_GetMarshalSizeMax(mar, &IID_IUnknown, NULL, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL, sz_page);
        CHECK(hr == E_POINTER && emo.calls == 1 && emo.saw_positive_refs == 1,
              "ObjrefMoniker::MarshalTearOff::GetMarshalSizeMax drop-ref+RO hr=0x%08lx calls=%d pos=%d",
              (unsigned long)hr, emo.calls, emo.saw_positive_refs);
        VirtualFree(sz_page, 0, MEM_RELEASE);
        CHECK(emo.refs == 1, "emo refs balanced after GetMarshalSizeMax (%ld)", (long)emo.refs);
    }
    {
        EvilMarshalObj emo = { &g_emo_vtbl, 1, NULL, NULL, 0, 0 };
        IMoniker *om = NULL;
        IMarshal *mar = NULL;
        CreateObjrefMoniker((IUnknown *)&emo, &om);
        IMoniker_QueryInterface(om, &IID_IMarshal, (void **)&mar);
        IMoniker_Release(om);
        IStream *stm = NULL;
        CreateStreamOnHGlobal(NULL, TRUE, &stm);
        emo.drop_moniker = (IUnknown *)mar;
        hr = IMarshal_MarshalInterface(mar, stm, &IID_IUnknown, NULL, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL);
        CHECK(SUCCEEDED(hr) && emo.calls >= 1 && emo.saw_positive_refs == emo.calls,
              "ObjrefMoniker::MarshalTearOff::MarshalInterface drop-ref hr=0x%08lx calls=%d pos=%d",
              (unsigned long)hr, emo.calls, emo.saw_positive_refs);
        IStream_Release(stm);
        CHECK(emo.refs == 1, "emo refs balanced after MarshalInterface (%ld)", (long)emo.refs);
    }
}

/* =========================================================================
 * 2. H44-CSI-09 (ole32_ext): FormatEtcEnum::Next & EnumStatData::Next
 * ========================================================================= */
static void test_h44_csi_09_ole32(void)
{
    IOleCache *cache = NULL;
    HRESULT hr = CreateDataCache(NULL, &CLSID_NULL, &IID_IOleCache, (void **)&cache);
    CHECK(SUCCEEDED(hr) && cache, "CreateDataCache hr=0x%08lx", (unsigned long)hr);
    if (!cache) return;

    FORMATETC f1 = { CF_DIB, NULL, DVASPECT_CONTENT, -1, TYMED_HGLOBAL };
    FORMATETC f2 = { CF_METAFILEPICT, NULL, DVASPECT_CONTENT, -1, TYMED_MFPICT };
    DWORD c1 = 0, c2 = 0;
    CHECK(SUCCEEDED(IOleCache_Cache(cache, &f1, 0, &c1)), "Cache CF_DIB");
    CHECK(SUCCEEDED(IOleCache_Cache(cache, &f2, 0, &c2)), "Cache CF_METAFILEPICT");

    void *ro = alloc_rw_page();
    DWORD old = 0;
    VirtualProtect(ro, 4096, PAGE_READONLY, &old);
    BYTE *guard = (BYTE *)alloc_guard_pair();

    /* 2a. FormatEtcEnum via IDataObject::EnumFormatEtc */
    IDataObject *dobj = NULL;
    hr = IOleCache_QueryInterface(cache, &IID_IDataObject, (void **)&dobj);
    CHECK(SUCCEEDED(hr) && dobj, "QI IDataObject");
    if (dobj) {
        IEnumFORMATETC *ef = NULL;
        hr = IDataObject_EnumFormatEtc(dobj, DATADIR_GET, &ef);
        CHECK(SUCCEEDED(hr) && ef, "EnumFormatEtc hr=0x%08lx", (unsigned long)hr);
        if (ef) {
            FORMATETC out[4];
            ULONG got = 99;
            /* RO rgelt -> E_POINTER, pos unchanged */
            hr = IEnumFORMATETC_Next(ef, 1, (FORMATETC *)ro, &got);
            CHECK(hr == E_POINTER && got == 99, "FormatEtcEnum RO rgelt hr=0x%08lx got=%lu", (unsigned long)hr, (unsigned long)got);
            /* RO fetched -> E_POINTER, pos unchanged */
            hr = IEnumFORMATETC_Next(ef, 1, out, (ULONG *)ro);
            CHECK(hr == E_POINTER, "FormatEtcEnum RO fetched hr=0x%08lx", (unsigned long)hr);
            /* Straddling boundary: room for 1 FORMATETC, ask for 2 -> E_POINTER, pos unchanged */
            FORMATETC *straddle = (FORMATETC *)(guard + 4096 - sizeof(FORMATETC));
            got = 77;
            hr = IEnumFORMATETC_Next(ef, 2, straddle, &got);
            CHECK(hr == E_POINTER && got == 77, "FormatEtcEnum straddle hr=0x%08lx got=%lu", (unsigned long)hr, (unsigned long)got);
            /* Clone with RO out -> E_POINTER */
            hr = IEnumFORMATETC_Clone(ef, (IEnumFORMATETC **)ro);
            CHECK(hr == E_POINTER, "FormatEtcEnum Clone RO hr=0x%08lx", (unsigned long)hr);
            /* Valid Next must still start from pos 0 and return both items */
            got = 0;
            hr = IEnumFORMATETC_Next(ef, 2, out, &got);
            CHECK(hr == S_OK && got == 2 && out[0].ptd == NULL && out[1].ptd == NULL,
                  "FormatEtcEnum valid Next hr=0x%08lx got=%lu", (unsigned long)hr, (unsigned long)got);
            IEnumFORMATETC_Release(ef);
        }
        IDataObject_Release(dobj);
    }

    /* 2b. EnumStatData via IOleCache::EnumCache */
    IEnumSTATDATA *es = NULL;
    hr = IOleCache_EnumCache(cache, &es);
    CHECK(SUCCEEDED(hr) && es, "EnumCache hr=0x%08lx", (unsigned long)hr);
    if (es) {
        STATDATA out[4];
        ULONG got = 88;
        hr = IEnumSTATDATA_Next(es, 1, (STATDATA *)ro, &got);
        CHECK(hr == E_POINTER && got == 88, "EnumStatData RO rgelt hr=0x%08lx got=%lu", (unsigned long)hr, (unsigned long)got);
        hr = IEnumSTATDATA_Next(es, 1, out, (ULONG *)ro);
        CHECK(hr == E_POINTER, "EnumStatData RO fetched hr=0x%08lx", (unsigned long)hr);
        STATDATA *straddle = (STATDATA *)(guard + 4096 - sizeof(STATDATA));
        got = 66;
        hr = IEnumSTATDATA_Next(es, 2, straddle, &got);
        CHECK(hr == E_POINTER && got == 66, "EnumStatData straddle hr=0x%08lx got=%lu", (unsigned long)hr, (unsigned long)got);
        hr = IEnumSTATDATA_Clone(es, (IEnumSTATDATA **)ro);
        CHECK(hr == E_POINTER, "EnumStatData Clone RO hr=0x%08lx", (unsigned long)hr);
        got = 0;
        hr = IEnumSTATDATA_Next(es, 2, out, &got);
        CHECK(hr == S_OK && got == 2, "EnumStatData valid Next hr=0x%08lx got=%lu", (unsigned long)hr, (unsigned long)got);
        IEnumSTATDATA_Release(es);
    }

    VirtualFree(ro, 0, MEM_RELEASE);
    VirtualFree(guard, 0, MEM_RELEASE);
    IOleCache_Release(cache);
}

/* =========================================================================
 * 3 & 4. H41-MEM-06 + H44-CSI-09 (src/mshtml_dom.cpp)
 * ========================================================================= */
static const CLSID kCLSID_HTMLDocument          = { 0x25336920, 0x03F9, 0x11CF, { 0x8F,0xD0,0x00,0xAA,0x00,0x68,0x6F,0x13 } };
static const IID   kIID_IHTMLDocument2          = { 0x332C4425, 0x26CB, 0x11D0, { 0xB4,0x83,0x00,0xC0,0x4F,0xD9,0x01,0x19 } };
static const IID   kIID_IHTMLDocument5          = { 0x3050F80C, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const IID   kIID_IHTMLDOMNode            = { 0x3050F5DA, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const IID   kIID_IHTMLDOMNode3           = { 0x305106E0, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const IID   kIID_IHTMLDOMAttribute       = { 0x3050F4B0, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const IID   kIID_IHTMLElement            = { 0x3050F1FF, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const IID   kIID_IHTMLBodyElement        = { 0x3050F1D8, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const IID   kIID_IHTMLElementCollection  = { 0x3050F21F, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const IID   kIID_IHTMLAttributeCollection= { 0x3050F4C3, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const IID   kIID_IHTMLDOMImplementation2 = { 0x3051073C, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const IID   kIID_IDispatchEx             = { 0xA6EF9860, 0xC720, 0x11D0, { 0x93,0x37,0x00,0xA0,0xC9,0x0D,0xCA,0xA9 } };

/* Guest IDispatch that (a) on Invoke(DISPID_VALUE) drops drop_target, flips ro_page, returns BSTR;
 * (b) on AddRef() optionally flips ro_on_addref to PAGE_READONLY (for H44-CSI-09 VariantBox tests). */
typedef struct EvilDisp {
    const IDispatchVtbl *lpVtbl;
    LONG refs;
    IUnknown *drop_target;
    void *ro_page;
    void *ro_on_addref;
    const WCHAR *ret_str;
    int invoke_calls;
    int addref_ro_fired;
} EvilDisp;

static HRESULT WINAPI ed_QI(IDispatch *d, REFIID riid, void **ppv)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IDispatch)) {
        IDispatch_AddRef(d);
        *ppv = d;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ed_AddRef(IDispatch *d)
{
    EvilDisp *e = (EvilDisp *)d;
    if (e->ro_on_addref) {
        void *pg = e->ro_on_addref;
        e->ro_on_addref = NULL;
        e->addref_ro_fired++;
        DWORD old = 0;
        VirtualProtect(pg, 4096, PAGE_READONLY, &old);
    }
    return (ULONG)InterlockedIncrement(&e->refs);
}
static ULONG WINAPI ed_Release(IDispatch *d) { return (ULONG)InterlockedDecrement(&((EvilDisp *)d)->refs); }
static HRESULT WINAPI ed_GetTypeInfoCount(IDispatch *d, UINT *n) { (void)d; *n = 0; return S_OK; }
static HRESULT WINAPI ed_GetTypeInfo(IDispatch *d, UINT i, LCID l, ITypeInfo **t) { (void)d; (void)i; (void)l; *t = NULL; return E_NOTIMPL; }
static HRESULT WINAPI ed_GetIDsOfNames(IDispatch *d, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *id)
{ (void)d; (void)r; (void)n; (void)c; (void)l; (void)id; return DISP_E_UNKNOWNNAME; }
static HRESULT WINAPI ed_Invoke(IDispatch *d, DISPID id, REFIID r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *ae)
{
    EvilDisp *e = (EvilDisp *)d;
    (void)r; (void)l; (void)f; (void)dp; (void)ei; (void)ae;
    if (id != DISPID_VALUE) return DISP_E_MEMBERNOTFOUND;
    e->invoke_calls++;
    if (e->drop_target) {
        IUnknown *t = e->drop_target;
        e->drop_target = NULL;
        IUnknown_Release(t);
    }
    if (e->ro_page) {
        void *pg = e->ro_page;
        e->ro_page = NULL;
        DWORD old = 0;
        VirtualProtect(pg, 4096, PAGE_READONLY, &old);
    }
    if (res) {
        VariantInit(res);
        res->vt = VT_BSTR;
        res->bstrVal = SysAllocString(e->ret_str ? e->ret_str : L"ok");
    }
    return S_OK;
}

static const IDispatchVtbl g_ed_vtbl = {
    ed_QI, ed_AddRef, ed_Release,
    ed_GetTypeInfoCount, ed_GetTypeInfo, ed_GetIDsOfNames, ed_Invoke
};

static IDispatch *disp_call_1bstr(IDispatch *obj, const WCHAR *method, const WCHAR *arg)
{
    LPOLESTR nm = (LPOLESTR)method;
    DISPID id = 0;
    if (FAILED(IDispatch_GetIDsOfNames(obj, &IID_NULL, &nm, 1, 0, &id))) return NULL;
    VARIANT a; VariantInit(&a); a.vt = VT_BSTR; a.bstrVal = SysAllocString(arg);
    DISPPARAMS dp = { &a, NULL, 1, 0 };
    VARIANT r; VariantInit(&r);
    HRESULT hr = IDispatch_Invoke(obj, id, &IID_NULL, 0, DISPATCH_METHOD, &dp, &r, NULL, NULL);
    SysFreeString(a.bstrVal);
    if (SUCCEEDED(hr) && r.vt == VT_DISPATCH) return r.pdispVal;
    VariantClear(&r);
    return NULL;
}

static IDispatch *disp_get_prop(IDispatch *obj, const WCHAR *prop)
{
    LPOLESTR nm = (LPOLESTR)prop;
    DISPID id = 0;
    if (FAILED(IDispatch_GetIDsOfNames(obj, &IID_NULL, &nm, 1, 0, &id))) return NULL;
    DISPPARAMS dp = { NULL, NULL, 0, 0 };
    VARIANT r; VariantInit(&r);
    HRESULT hr = IDispatch_Invoke(obj, id, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dp, &r, NULL, NULL);
    if (SUCCEEDED(hr) && r.vt == VT_DISPATCH) return r.pdispVal;
    VariantClear(&r);
    return NULL;
}

typedef HRESULT (WINAPI *fn_put_var)(void *, VARIANT);
typedef HRESULT (WINAPI *fn_get_var)(void *, VARIANT *);
typedef HRESULT (WINAPI *fn_get_disp)(void *, IDispatch **);
typedef HRESULT (WINAPI *fn_elem_set_attr)(void *, BSTR, VARIANT, LONG);
typedef HRESULT (WINAPI *fn_elem_get_attr)(void *, BSTR, LONG, VARIANT *);
typedef HRESULT (WINAPI *fn_col_item)(void *, VARIANT, VARIANT, IDispatch **);
typedef HRESULT (WINAPI *fn_col_tags)(void *, VARIANT, IDispatch **);
typedef HRESULT (WINAPI *fn_acol_item)(void *, VARIANT *, IDispatch **);
typedef HRESULT (WINAPI *fn_impl2_cdt)(void *, BSTR, VARIANT *, VARIANT *, void **);
typedef HRESULT (WINAPI *fn_impl2_hf)(void *, BSTR, VARIANT, VARIANT_BOOL *);

static void test_mshtml_h41_mem_06_and_h44_csi_09(void)
{
    IDispatch *doc = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_HTMLDocument, NULL, CLSCTX_INPROC_SERVER, &kIID_IHTMLDocument2, (void **)&doc);
    CHECK(SUCCEEDED(hr) && doc, "CoCreateInstance HTMLDocument hr=0x%08lx", (unsigned long)hr);
    if (!doc) return;

    /* 3a. Node3Sub::put_textContent (IHTMLDOMNode3 slot 11) with drop-last-ref inside Invoke */
    {
        IDispatch *div = disp_call_1bstr(doc, L"createElement", L"div");
        CHECK(div != NULL, "createElement div for put_textContent");
        if (div) {
            void *n3 = NULL;
            hr = IUnknown_QueryInterface((IUnknown *)div, &kIID_IHTMLDOMNode3, &n3);
            CHECK(SUCCEEDED(hr) && n3, "QI IHTMLDOMNode3");
            IDispatch_Release(div); /* n3 now holds the ONLY ref */
            EvilDisp ed = { &g_ed_vtbl, 1, (IUnknown *)n3, NULL, NULL, L"hello text", 0, 0 };
            VARIANT v; VariantInit(&v); v.vt = VT_DISPATCH; v.pdispVal = (IDispatch *)&ed;
            /* IHTMLDOMNode3: 7 put_prefix, 8 get_prefix, 9 get_localName, 10 get_namespaceURI, 11 put_textContent */
            hr = ((fn_put_var)VT(n3)[11])(n3, v);
            CHECK(hr == S_OK && ed.invoke_calls == 1,
                  "put_textContent drop-last-ref hr=0x%08lx calls=%d", (unsigned long)hr, ed.invoke_calls);
        }
    }

    /* 3b. DomNode::set_var_attr via IHTMLBodyElement::put_bgColor (slot 19) with drop-last-ref */
    {
        IDispatch *body = disp_call_1bstr(doc, L"createElement", L"body");
        CHECK(body != NULL, "createElement body");
        if (body) {
            void *be = NULL;
            hr = IUnknown_QueryInterface((IUnknown *)body, &kIID_IHTMLBodyElement, &be);
            CHECK(SUCCEEDED(hr) && be, "QI IHTMLBodyElement");
            IDispatch_Release(body); /* be holds the ONLY ref */
            EvilDisp ed = { &g_ed_vtbl, 1, (IUnknown *)be, NULL, NULL, L"#112233", 0, 0 };
            VARIANT v; VariantInit(&v); v.vt = VT_DISPATCH; v.pdispVal = (IDispatch *)&ed;
            /* IHTMLBodyElement: 7..8 background, 9..10 bgProperties, 11..18 margins, 19..20 noWrap, 21 put_bgColor */
            hr = ((fn_put_var)VT(be)[21])(be, v);
            CHECK(hr == S_OK && ed.invoke_calls == 1,
                  "set_var_attr(put_bgColor) drop-last-ref hr=0x%08lx calls=%d", (unsigned long)hr, ed.invoke_calls);
        }
    }

    /* 3c. DomNode::put_nodeValue (IHTMLDOMNode slot 21) on text node with drop-last-ref */
    {
        IDispatch *tn = disp_call_1bstr(doc, L"createTextNode", L"init");
        CHECK(tn != NULL, "createTextNode");
        if (tn) {
            void *dn = NULL;
            hr = IUnknown_QueryInterface((IUnknown *)tn, &kIID_IHTMLDOMNode, &dn);
            CHECK(SUCCEEDED(hr) && dn, "QI IHTMLDOMNode on text node");
            IDispatch_Release(tn); /* dn holds the ONLY ref */
            EvilDisp ed = { &g_ed_vtbl, 1, (IUnknown *)dn, NULL, NULL, L"updated", 0, 0 };
            VARIANT v; VariantInit(&v); v.vt = VT_DISPATCH; v.pdispVal = (IDispatch *)&ed;
            /* IHTMLDOMNode: 7 get_nodeType .. 20 get_nodeName, 21 put_nodeValue */
            hr = ((fn_put_var)VT(dn)[21])(dn, v);
            CHECK(hr == S_OK && ed.invoke_calls == 1,
                  "DomNode::put_nodeValue drop-last-ref hr=0x%08lx calls=%d", (unsigned long)hr, ed.invoke_calls);
        }
    }

    /* 3d. DomElemCollection::item & tags with drop-last-ref + RO post-AppCall out */
    {
        /* Use document.all collection */
        IDispatch *all1 = disp_get_prop(doc, L"all");
        CHECK(all1 != NULL, "doc.all 1");
        if (all1) {
            void *col = NULL;
            hr = IUnknown_QueryInterface((IUnknown *)all1, &kIID_IHTMLElementCollection, &col);
            CHECK(SUCCEEDED(hr) && col, "QI IHTMLElementCollection 1");
            IDispatch_Release(all1);
            EvilDisp ed = { &g_ed_vtbl, 1, (IUnknown *)col, NULL, NULL, L"missing_id", 0, 0 };
            VARIANT vname, vidx; VariantInit(&vname); VariantInit(&vidx);
            vname.vt = VT_DISPATCH; vname.pdispVal = (IDispatch *)&ed;
            IDispatch *out_d = (IDispatch *)(uintptr_t)0x1234;
            /* IHTMLElementCollection: 7 toString, 8 put_length, 9 get_length, 10 get__newEnum, 11 item, 12 tags */
            hr = ((fn_col_item)VT(col)[11])(col, vname, vidx, &out_d);
            CHECK(hr == S_OK && out_d == NULL && ed.invoke_calls == 1,
                  "DomElemCollection::item drop-last-ref hr=0x%08lx calls=%d", (unsigned long)hr, ed.invoke_calls);
        }
        IDispatch *all2 = disp_get_prop(doc, L"all");
        if (all2) {
            void *col = NULL;
            IUnknown_QueryInterface((IUnknown *)all2, &kIID_IHTMLElementCollection, &col);
            IDispatch_Release(all2);
            IDispatch **out_page = (IDispatch **)alloc_rw_page();
            EvilDisp ed = { &g_ed_vtbl, 1, (IUnknown *)col, out_page, NULL, L"div", 0, 0 };
            VARIANT vtag; VariantInit(&vtag); vtag.vt = VT_DISPATCH; vtag.pdispVal = (IDispatch *)&ed;
            hr = ((fn_col_tags)VT(col)[12])(col, vtag, out_page);
            CHECK(hr == E_POINTER && ed.invoke_calls == 1,
                  "DomElemCollection::tags drop-last-ref+RO out hr=0x%08lx calls=%d", (unsigned long)hr, ed.invoke_calls);
            VirtualFree(out_page, 0, MEM_RELEASE);
        }
    }

    /* 3e. DomAttrCollection::item with drop-last-ref + RO post-AppCall out */
    {
        IDispatch *div = disp_call_1bstr(doc, L"createElement", L"div");
        CHECK(div != NULL, "createElement div for attrs");
        if (div) {
            void *el = NULL, *dn = NULL;
            IUnknown_QueryInterface((IUnknown *)div, &kIID_IHTMLElement, &el);
            IUnknown_QueryInterface((IUnknown *)div, &kIID_IHTMLDOMNode, &dn);
            BSTR k = SysAllocString(L"data-k");
            VARIANT sv; VariantInit(&sv); sv.vt = VT_BSTR; sv.bstrVal = SysAllocString(L"val1");
            ((fn_elem_set_attr)VT(el)[7])(el, k, sv, 0);
            SysFreeString(sv.bstrVal);

            /* IHTMLDOMNode slot 11 = get_attributes */
            IDispatch *ac_d = NULL;
            hr = ((fn_get_disp)VT(dn)[11])(dn, &ac_d);
            CHECK(SUCCEEDED(hr) && ac_d, "get_attributes hr=0x%08lx", (unsigned long)hr);
            if (ac_d) {
                void *ac = NULL;
                IUnknown_QueryInterface((IUnknown *)ac_d, &kIID_IHTMLAttributeCollection, &ac);
                IDispatch_Release(ac_d);
                IDispatch **out_page = (IDispatch **)alloc_rw_page();
                EvilDisp ed = { &g_ed_vtbl, 1, (IUnknown *)ac, out_page, NULL, L"data-k", 0, 0 };
                VARIANT v; VariantInit(&v); v.vt = VT_DISPATCH; v.pdispVal = (IDispatch *)&ed;
                /* IHTMLAttributeCollection: 7 get_length, 8 get__newEnum, 9 item */
                hr = ((fn_acol_item)VT(ac)[9])(ac, &v, out_page);
                CHECK(hr == E_POINTER && ed.invoke_calls == 1,
                      "DomAttrCollection::item drop-last-ref+RO out hr=0x%08lx calls=%d", (unsigned long)hr, ed.invoke_calls);
                VirtualFree(out_page, 0, MEM_RELEASE);
            }
            SysFreeString(k);
            IUnknown_Release((IUnknown *)el);
            IUnknown_Release((IUnknown *)dn);
            IDispatch_Release(div);
        }
    }

    /* 3f. DomImplementationObj::Impl2Sub::createDocumentType & hasFeature */
    {
        void *doc5 = NULL;
        hr = IUnknown_QueryInterface((IUnknown *)doc, &kIID_IHTMLDocument5, &doc5);
        CHECK(SUCCEEDED(hr) && doc5, "QI IHTMLDocument5 hr=0x%08lx", (unsigned long)hr);
        /* IHTMLDocument5 slot 10 = get_implementation(void **p) */
        if (doc5) {
            void *impl_d = NULL;
            hr = ((fn_get_disp)VT(doc5)[10])(doc5, (IDispatch **)&impl_d);
            CHECK(SUCCEEDED(hr) && impl_d, "doc5.get_implementation hr=0x%08lx", (unsigned long)hr);
            if (impl_d) {
                void *impl2 = NULL;
                hr = IUnknown_QueryInterface((IUnknown *)impl_d, &kIID_IHTMLDOMImplementation2, &impl2);
                CHECK(SUCCEEDED(hr) && impl2, "QI IHTMLDOMImplementation2 hr=0x%08lx", (unsigned long)hr);
                IUnknown_Release((IUnknown *)impl_d); /* impl2 holds ONLY ref */
                if (impl2) {
                    void **out_page = (void **)alloc_rw_page();
                    EvilDisp ed_pub = { &g_ed_vtbl, 1, (IUnknown *)impl2, NULL, NULL, L"-//W3C//DTD HTML 4.01//EN", 0, 0 };
                    EvilDisp ed_sys = { &g_ed_vtbl, 1, NULL, out_page, NULL, L"http://example.invalid/dtd", 0, 0 };
                    VARIANT vpub, vsys; VariantInit(&vpub); VariantInit(&vsys);
                    vpub.vt = VT_DISPATCH; vpub.pdispVal = (IDispatch *)&ed_pub;
                    vsys.vt = VT_DISPATCH; vsys.pdispVal = (IDispatch *)&ed_sys;
                    BSTR qn = SysAllocString(L"html-very-long-qualified-name-exceeds-sso");
                    /* IHTMLDOMImplementation2 slot 7 = createDocumentType */
                    hr = ((fn_impl2_cdt)VT(impl2)[7])(impl2, qn, &vpub, &vsys, out_page);
                    CHECK(hr == E_POINTER && ed_pub.invoke_calls == 1 && ed_sys.invoke_calls == 1,
                          "createDocumentType drop-last-ref+RO out hr=0x%08lx pub=%d sys=%d",
                          (unsigned long)hr, ed_pub.invoke_calls, ed_sys.invoke_calls);
                    SysFreeString(qn);
                    VirtualFree(out_page, 0, MEM_RELEASE);
                }
            }
            /* Valid createDocumentType with drop-last-ref + writable out */
            impl_d = NULL;
            if (SUCCEEDED(((fn_get_disp)VT(doc5)[10])(doc5, (IDispatch **)&impl_d)) && impl_d) {
                void *impl2 = NULL;
                IUnknown_QueryInterface((IUnknown *)impl_d, &kIID_IHTMLDOMImplementation2, &impl2);
                IUnknown_Release((IUnknown *)impl_d);
                if (impl2) {
                    EvilDisp ed_pub = { &g_ed_vtbl, 1, (IUnknown *)impl2, NULL, NULL, L"pub-id", 0, 0 };
                    VARIANT vpub, vsys; VariantInit(&vpub); VariantInit(&vsys);
                    vpub.vt = VT_DISPATCH; vpub.pdispVal = (IDispatch *)&ed_pub;
                    BSTR qn = SysAllocString(L"html");
                    void *dt = NULL;
                    hr = ((fn_impl2_cdt)VT(impl2)[7])(impl2, qn, &vpub, &vsys, &dt);
                    CHECK(hr == S_OK && dt != NULL && ed_pub.invoke_calls == 1,
                          "createDocumentType drop-last-ref valid out hr=0x%08lx dt=%p", (unsigned long)hr, dt);
                    if (dt) IUnknown_Release((IUnknown *)dt);
                    SysFreeString(qn);
                }
            }
            /* hasFeature RO post-AppCall out */
            impl_d = NULL;
            if (SUCCEEDED(((fn_get_disp)VT(doc5)[10])(doc5, (IDispatch **)&impl_d)) && impl_d) {
                void *impl2 = NULL;
                IUnknown_QueryInterface((IUnknown *)impl_d, &kIID_IHTMLDOMImplementation2, &impl2);
                IUnknown_Release((IUnknown *)impl_d);
                if (impl2) {
                    VARIANT_BOOL *pf_page = (VARIANT_BOOL *)alloc_rw_page();
                    EvilDisp ed_ver = { &g_ed_vtbl, 1, NULL, pf_page, NULL, L"2.0", 0, 0 };
                    VARIANT vver; VariantInit(&vver); vver.vt = VT_DISPATCH; vver.pdispVal = (IDispatch *)&ed_ver;
                    BSTR feat = SysAllocString(L"Core-long-feature-name");
                    /* IHTMLDOMImplementation2 slot 10 = hasFeature */
                    hr = ((fn_impl2_hf)VT(impl2)[10])(impl2, feat, vver, pf_page);
                    CHECK(hr == E_POINTER && ed_ver.invoke_calls == 1,
                          "hasFeature RO out hr=0x%08lx calls=%d", (unsigned long)hr, ed_ver.invoke_calls);
                    SysFreeString(feat);
                    VirtualFree(pf_page, 0, MEM_RELEASE);
                    IUnknown_Release((IUnknown *)impl2);
                }
            }
            IUnknown_Release((IUnknown *)doc5);
        }
    }

    /* 4. H44-CSI-09 (mshtml_dom): VariantBox copy staged + tt_probe_poke_copy
     * in DomAttr::get_nodeValue, DomNode::elem_get_attribute, DomNode expando getter */
    {
        IDispatch *div = disp_call_1bstr(doc, L"createElement", L"div");
        CHECK(div != NULL, "createElement div for VariantBox");
        if (div) {
            void *el = NULL, *dn = NULL;
            IDispatchEx *dex = NULL;
            IUnknown_QueryInterface((IUnknown *)div, &kIID_IHTMLElement, &el);
            IUnknown_QueryInterface((IUnknown *)div, &kIID_IHTMLDOMNode, &dn);
            IUnknown_QueryInterface((IUnknown *)div, &kIID_IDispatchEx, (void **)&dex);

            EvilDisp stored = { &g_ed_vtbl, 1, NULL, NULL, NULL, L"stored_disp", 0, 0 };
            VARIANT vobj; VariantInit(&vobj); vobj.vt = VT_DISPATCH; vobj.pdispVal = (IDispatch *)&stored;

            /* 4a. setAttribute -> DomNode::elem_get_attribute + DomAttr::get_nodeValue */
            BSTR aname = SysAllocString(L"x-obj-attr");
            hr = ((fn_elem_set_attr)VT(el)[7])(el, aname, vobj, 0);
            CHECK(SUCCEEDED(hr), "setAttribute(VT_DISPATCH) hr=0x%08lx", (unsigned long)hr);
            LONG refs_after_set = stored.refs;
            CHECK(refs_after_set >= 2, "stored refs after setAttribute=%ld", (long)refs_after_set);

            /* elem_get_attribute with RO-on-AddRef output VARIANT */
            VARIANT *out_v1 = (VARIANT *)alloc_rw_page();
            stored.ro_on_addref = out_v1;
            hr = ((fn_elem_get_attr)VT(el)[8])(el, aname, 0, out_v1);
            CHECK(hr == E_POINTER && stored.addref_ro_fired == 1 && stored.refs == refs_after_set,
                  "elem_get_attribute RO-on-AddRef hr=0x%08lx fired=%d refs=%ld (exp %ld)",
                  (unsigned long)hr, stored.addref_ro_fired, (long)stored.refs, (long)refs_after_set);
            VirtualFree(out_v1, 0, MEM_RELEASE);

            /* DomAttr::get_nodeValue with RO-on-AddRef output VARIANT */
            IDispatch *ac_d = NULL;
            ((fn_get_disp)VT(dn)[11])(dn, &ac_d);
            if (ac_d) {
                void *ac = NULL;
                IUnknown_QueryInterface((IUnknown *)ac_d, &kIID_IHTMLAttributeCollection, &ac);
                IDispatch_Release(ac_d);
                VARIANT vkey; VariantInit(&vkey); vkey.vt = VT_BSTR; vkey.bstrVal = aname;
                IDispatch *attr_d = NULL;
                hr = ((fn_acol_item)VT(ac)[9])(ac, &vkey, &attr_d);
                CHECK(SUCCEEDED(hr) && attr_d, "attr collection item(x-obj-attr) hr=0x%08lx", (unsigned long)hr);
                if (attr_d) {
                    void *attr = NULL;
                    IUnknown_QueryInterface((IUnknown *)attr_d, &kIID_IHTMLDOMAttribute, &attr);
                    IDispatch_Release(attr_d);
                    VARIANT *out_v2 = (VARIANT *)alloc_rw_page();
                    stored.ro_on_addref = out_v2;
                    /* IHTMLDOMAttribute: 7 get_nodeName, 8 put_nodeValue, 9 get_nodeValue */
                    hr = ((fn_get_var)VT(attr)[9])(attr, out_v2);
                    CHECK(hr == E_POINTER && stored.addref_ro_fired == 2 && stored.refs == refs_after_set,
                          "DomAttr::get_nodeValue RO-on-AddRef hr=0x%08lx fired=%d refs=%ld (exp %ld)",
                          (unsigned long)hr, stored.addref_ro_fired, (long)stored.refs, (long)refs_after_set);
                    VirtualFree(out_v2, 0, MEM_RELEASE);
                    IUnknown_Release((IUnknown *)attr);
                }
                IUnknown_Release((IUnknown *)ac);
            }

            /* 4b. DomNode expando getter via IDispatchEx */
            if (dex) {
                BSTR ename = SysAllocString(L"myExpandoObj");
                DISPID eid = -1;
                hr = IDispatchEx_GetDispID(dex, ename, fdexNameEnsure, &eid);
                CHECK(SUCCEEDED(hr) && eid != -1, "GetDispID expando hr=0x%08lx eid=%ld", (unsigned long)hr, (long)eid);
                if (SUCCEEDED(hr)) {
                    DISPID put_id = DISPID_PROPERTYPUT;
                    DISPPARAMS dp_put = { &vobj, &put_id, 1, 1 };
                    hr = IDispatchEx_InvokeEx(dex, eid, 0, DISPATCH_PROPERTYPUT, &dp_put, NULL, NULL, NULL);
                    CHECK(SUCCEEDED(hr), "InvokeEx expando put hr=0x%08lx", (unsigned long)hr);
                    LONG refs_after_exp = stored.refs;
                    VARIANT *out_v3 = (VARIANT *)alloc_rw_page();
                    stored.ro_on_addref = out_v3;
                    DISPPARAMS dp_get = { NULL, NULL, 0, 0 };
                    hr = IDispatchEx_InvokeEx(dex, eid, 0, DISPATCH_PROPERTYGET, &dp_get, out_v3, NULL, NULL);
                    CHECK(hr == E_POINTER && stored.addref_ro_fired == 3 && stored.refs == refs_after_exp,
                          "DomNode expando get RO-on-AddRef hr=0x%08lx fired=%d refs=%ld (exp %ld)",
                          (unsigned long)hr, stored.addref_ro_fired, (long)stored.refs, (long)refs_after_exp);
                    VirtualFree(out_v3, 0, MEM_RELEASE);
                }
                SysFreeString(ename);
                IDispatchEx_Release(dex);
            }

            SysFreeString(aname);
            IUnknown_Release((IUnknown *)el);
            IUnknown_Release((IUnknown *)dn);
            IDispatch_Release(div);
            /* Once div is destroyed, stored must have returned to refs == 1 */
            CHECK(stored.refs == 1, "stored refs after div release=%ld (expected 1)", (long)stored.refs);
        }
    }

    IDispatch_Release(doc);
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);

    test_h41_cor_02();
    test_h44_csi_09_ole32();
    test_mshtml_h41_mem_06_and_h44_csi_09();

    CoUninitialize();
    if (g_fail) {
        fprintf(stderr, "TEST_H41_P0_OLE32_MSHTML_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H41_P0_OLE32_MSHTML_1440 OK\n");
    return 0;
}
