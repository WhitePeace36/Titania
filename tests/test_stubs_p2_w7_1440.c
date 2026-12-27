/* Slice 4 P2 Stubs Wave 7 + Sweep 145 S145-OPEN-10 regression test:
 * 1. usrmarshal.cpp (#58 + S145-OPEN-10): VARIANT_UserSize VT_BYREF/VT_RECORD NULL precedence,
 *    VT_RECORD / VT_RECORD|VT_BYREF / SF_RECORD full wire marshal/unmarshal/free roundtrips.
 * 2. fusion.cpp (#59): IApplicationContext::RegisterKnownAssembly, IAssemblyCacheItem::CreateStream
 *    (with IStream Clone/Seek/Stat) + Commit -> GAC install, AbortItem -> Commit == E_NOTIMPL.
 * 3. hlink.cpp (#60): StdHlinkBrowseContext PersistTearOff Save/Load roundtrip,
 *    HlinkSetSpecialReference/HlinkGetSpecialReference(HLSR_HISTORYFOLDER).
 * 4. mlang.cpp (#61): IMLangStringWStr + IMLangString::SetMLStr/GetMLStr + BreakLineML.
 * 5. opcservices.cpp (#62): PartContentStream/OpcFileStream Revert & Clone,
 *    IOpcFactory::CreateDigitalSignatureManager Sign/Validate/Enum/ReplaceXml/Remove.
 * 6. p3_com_sat.cpp (#63): IMetaDataTables::GetCodedTokenInfo, OpenScopeOnITypeInfo,
 *    FindAssembly, FindAssemblyModule, IMetaDataAssemblyImport::FindAssembliesByName.
 * 7. ole32_storage.cpp (#64): CfbStream::Revert (S_OK on live stream, STG_E_REVERTED after parent Revert).
 * 8. oleclip.cpp (#66): ClipDataObject::SetData(fRelease=FALSE) for IStream/GDI/ENHMF + EnumFormatEtc(SET)==E_NOTIMPL.
 * 9. oledrag.cpp (#67): OfferData GetDataHere (HGLOBAL/too-small/IStream), SetData (fRelease=FALSE/TRUE),
 *    EnumFormatEtc(DATADIR_SET & DATADIR_GET).
 */
#define COBJMACROS
#define _WIN32_WINNT 0x0A00
#include <initguid.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <wchar.h>
#include <windows.h>
#include <ole2.h>
#include <oleauto.h>
#include <shlwapi.h>
#include <fusion.h>
#include "test_hooks.h"

static int fails = 0;
#define CHECK(c) do { if (!(c)) { fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); fails++; } } while (0)

/* ================================================================== VEH helper for usrmarshal */
static volatile DWORD g_raised;
static volatile int g_expecting;
static LONG WINAPI test_veh(EXCEPTION_POINTERS *ep)
{
    if (!g_expecting) return EXCEPTION_CONTINUE_SEARCH;
    g_raised = ep->ExceptionRecord->ExceptionCode;
    return EXCEPTION_CONTINUE_EXECUTION;
}
#define EXPECT_RAISE(code, stmt) do { \
    g_raised = 0; g_expecting = 1; stmt; g_expecting = 0; \
    if (g_raised != (DWORD)(code)) { \
        fprintf(stderr, "FAIL %s:%d: expected raise 0x%08lx got 0x%08lx\n", __FILE__, __LINE__, (unsigned long)(code), (unsigned long)g_raised); \
        fails++; \
    } \
} while (0)

/* ================================================================== 1. usrmarshal.cpp (#58 + S145-OPEN-10) */
typedef struct MyRec {
    LONG id;
    BSTR tag;
} MyRec;

static const GUID kRecGuid = { 0x77112233, 0x4455, 0x6677, { 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01 } };
static const GUID kRawRecGuid = { 0x77112233, 0x4455, 0x6677, { 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x02 } };

typedef struct TestRecInfo {
    IRecordInfo iface;
    LONG refs;
    int raw_mode;
} TestRecInfo;

static HRESULT WINAPI tri_qi(IRecordInfo *This, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IRecordInfo)) {
        *ppv = This;
        InterlockedIncrement(&((TestRecInfo *)This)->refs);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI tri_addref(IRecordInfo *This) { return (ULONG)InterlockedIncrement(&((TestRecInfo *)This)->refs); }
static ULONG WINAPI tri_release(IRecordInfo *This) { return (ULONG)InterlockedDecrement(&((TestRecInfo *)This)->refs); }
static HRESULT WINAPI tri_init(IRecordInfo *This, PVOID pvNew)
{
    TestRecInfo *t = (TestRecInfo *)This;
    if (!pvNew) return E_INVALIDARG;
    memset(pvNew, 0, t->raw_mode ? 16 : sizeof(MyRec));
    return S_OK;
}
static HRESULT WINAPI tri_clear(IRecordInfo *This, PVOID pvExisting)
{
    TestRecInfo *t = (TestRecInfo *)This;
    if (!pvExisting) return E_INVALIDARG;
    if (!t->raw_mode) {
        MyRec *r = (MyRec *)pvExisting;
        if (r->tag) { SysFreeString(r->tag); r->tag = NULL; }
        r->id = 0;
    } else {
        memset(pvExisting, 0, 16);
    }
    return S_OK;
}
static HRESULT WINAPI tri_copy(IRecordInfo *This, PVOID pvExisting, PVOID pvNew)
{
    TestRecInfo *t = (TestRecInfo *)This;
    if (!pvExisting || !pvNew) return E_INVALIDARG;
    if (!t->raw_mode) {
        MyRec *s = (MyRec *)pvExisting, *d = (MyRec *)pvNew;
        d->id = s->id;
        d->tag = s->tag ? SysAllocString(s->tag) : NULL;
    } else {
        memcpy(pvNew, pvExisting, 16);
    }
    return S_OK;
}
static HRESULT WINAPI tri_getguid(IRecordInfo *This, GUID *pguid)
{
    TestRecInfo *t = (TestRecInfo *)This;
    if (!pguid) return E_INVALIDARG;
    *pguid = t->raw_mode ? kRawRecGuid : kRecGuid;
    return S_OK;
}
static HRESULT WINAPI tri_getname(IRecordInfo *This, BSTR *pbstrName)
{
    (void)This;
    if (!pbstrName) return E_INVALIDARG;
    *pbstrName = SysAllocString(L"MyRec");
    return S_OK;
}
static HRESULT WINAPI tri_getsize(IRecordInfo *This, ULONG *pcbSize)
{
    TestRecInfo *t = (TestRecInfo *)This;
    if (!pcbSize) return E_INVALIDARG;
    *pcbSize = t->raw_mode ? 16u : (ULONG)sizeof(MyRec);
    return S_OK;
}
static HRESULT WINAPI tri_gettypeinfo(IRecordInfo *This, ITypeInfo **ppTypeInfo)
{
    (void)This;
    if (ppTypeInfo) *ppTypeInfo = NULL;
    return E_NOTIMPL;
}
static HRESULT WINAPI tri_getfield(IRecordInfo *This, PVOID pvData, LPCOLESTR szFieldName, VARIANT *pvarField)
{
    TestRecInfo *t = (TestRecInfo *)This;
    if (t->raw_mode) return E_NOTIMPL;
    if (!pvData || !szFieldName || !pvarField) return E_INVALIDARG;
    MyRec *r = (MyRec *)pvData;
    VariantInit(pvarField);
    if (wcscmp(szFieldName, L"id") == 0) {
        V_VT(pvarField) = VT_I4;
        V_I4(pvarField) = r->id;
        return S_OK;
    }
    if (wcscmp(szFieldName, L"tag") == 0) {
        V_VT(pvarField) = VT_BSTR;
        V_BSTR(pvarField) = r->tag ? SysAllocString(r->tag) : SysAllocString(L"");
        return S_OK;
    }
    return TYPE_E_ELEMENTNOTFOUND;
}
static HRESULT WINAPI tri_getfieldnocopy(IRecordInfo *This, PVOID pvData, LPCOLESTR szFieldName, VARIANT *pvarField, PVOID *ppvDataCArray)
{
    (void)This; (void)pvData; (void)szFieldName; (void)pvarField; (void)ppvDataCArray;
    return E_NOTIMPL;
}
static HRESULT WINAPI tri_putfield(IRecordInfo *This, ULONG wFlags, PVOID pvData, LPCOLESTR szFieldName, VARIANT *pvarField)
{
    TestRecInfo *t = (TestRecInfo *)This;
    (void)wFlags;
    if (t->raw_mode) return E_NOTIMPL;
    if (!pvData || !szFieldName || !pvarField) return E_INVALIDARG;
    MyRec *r = (MyRec *)pvData;
    if (wcscmp(szFieldName, L"id") == 0 && V_VT(pvarField) == VT_I4) {
        r->id = V_I4(pvarField);
        return S_OK;
    }
    if (wcscmp(szFieldName, L"tag") == 0 && V_VT(pvarField) == VT_BSTR) {
        if (r->tag) SysFreeString(r->tag);
        r->tag = V_BSTR(pvarField) ? SysAllocString(V_BSTR(pvarField)) : NULL;
        return S_OK;
    }
    return E_INVALIDARG;
}
static HRESULT WINAPI tri_putfieldnocopy(IRecordInfo *This, ULONG wFlags, PVOID pvData, LPCOLESTR szFieldName, VARIANT *pvarField)
{
    (void)This; (void)wFlags; (void)pvData; (void)szFieldName; (void)pvarField;
    return E_NOTIMPL;
}
static HRESULT WINAPI tri_getfieldnames(IRecordInfo *This, ULONG *pcNames, BSTR *rgBstrNames)
{
    TestRecInfo *t = (TestRecInfo *)This;
    if (t->raw_mode) return E_NOTIMPL;
    if (!pcNames) return E_INVALIDARG;
    if (!rgBstrNames) { *pcNames = 2; return S_OK; }
    if (*pcNames > 0) rgBstrNames[0] = SysAllocString(L"id");
    if (*pcNames > 1) rgBstrNames[1] = SysAllocString(L"tag");
    *pcNames = *pcNames >= 2 ? 2 : *pcNames;
    return S_OK;
}
static BOOL WINAPI tri_ismatchingtype(IRecordInfo *This, IRecordInfo *pRecordInfo)
{
    return This == pRecordInfo;
}
static PVOID WINAPI tri_create(IRecordInfo *This)
{
    TestRecInfo *t = (TestRecInfo *)This;
    void *p = calloc(1, t->raw_mode ? 16 : sizeof(MyRec));
    return p;
}
static HRESULT WINAPI tri_createcopy(IRecordInfo *This, PVOID pvSource, PVOID *ppvDest)
{
    if (!ppvDest) return E_INVALIDARG;
    void *p = tri_create(This);
    if (!p) return E_OUTOFMEMORY;
    HRESULT hr = tri_copy(This, pvSource, p);
    if (FAILED(hr)) { free(p); return hr; }
    *ppvDest = p;
    return S_OK;
}
static HRESULT WINAPI tri_destroy(IRecordInfo *This, PVOID pvRecord)
{
    if (!pvRecord) return S_OK;
    tri_clear(This, pvRecord);
    free(pvRecord);
    return S_OK;
}

static IRecordInfoVtbl g_tri_vtbl = {
    tri_qi, tri_addref, tri_release,
    tri_init, tri_clear, tri_copy, tri_getguid, tri_getname, tri_getsize,
    tri_gettypeinfo, tri_getfield, tri_getfieldnocopy, tri_putfield, tri_putfieldnocopy,
    tri_getfieldnames, tri_ismatchingtype, tri_create, tri_createcopy, tri_destroy
};

static void test_usrmarshal(void)
{
    ULONG flags = MAKELONG(MSHCTX_INPROC, 0);
    VARIANT v;

    /* S145-OPEN-10: VT_BYREF && !byref -> 0x6F4 BEFORE vt_supported, and VT_RECORD with NULL pRecInfo -> 0x6F4 */
    VariantInit(&v);
    V_VT(&v) = VT_RECORD;
    V_RECORD(&v) = NULL;
    V_RECORDINFO(&v) = NULL;
    EXPECT_RAISE(RPC_X_NULL_REF_POINTER, VARIANT_UserSize(&flags, 0, &v));

    VariantInit(&v);
    V_VT(&v) = VT_I4 | VT_BYREF;
    V_I4REF(&v) = NULL;
    EXPECT_RAISE(RPC_X_NULL_REF_POINTER, VARIANT_UserSize(&flags, 0, &v));

    VariantInit(&v);
    V_VT(&v) = 0x7FFF; /* unsupported + VT_BYREF, NULL byref -> 0x6F4 (not DISP_E_BADVARTYPE!) */
    V_BYREF(&v) = NULL;
    EXPECT_RAISE(RPC_X_NULL_REF_POINTER, VARIANT_UserSize(&flags, 0, &v));

    VariantInit(&v);
    V_VT(&v) = 0x1FFF; /* unsupported without VT_BYREF -> DISP_E_BADVARTYPE */
    EXPECT_RAISE(DISP_E_BADVARTYPE, VARIANT_UserSize(&flags, 0, &v));

    /* Full VT_RECORD field-based VARIANT roundtrip */
    TestRecInfo tri = { { &g_tri_vtbl }, 1, 0 };
    MyRec rec = { 0x12345678, SysAllocString(L"hello_rec") };
    VariantInit(&v);
    V_VT(&v) = VT_RECORD;
    V_RECORD(&v) = &rec;
    V_RECORDINFO(&v) = &tri.iface;

    ULONG sz = VARIANT_UserSize(&flags, 0, &v);
    CHECK(sz > 32 && sz < 8192);
    unsigned char *buf = (unsigned char *)calloc(1, sz + 64);
    CHECK(buf != NULL);
    unsigned char *end = VARIANT_UserMarshal(&flags, buf, &v);
    CHECK(end > buf && (ULONG)(end - buf) <= sz);

    VARIANT out;
    VariantInit(&out);
    unsigned char *uend = VARIANT_UserUnmarshal(&flags, buf, &out);
    CHECK(uend == end);
    CHECK(V_VT(&out) == VT_RECORD);
    CHECK(V_RECORDINFO(&out) != NULL);
    CHECK(V_RECORD(&out) != NULL);
    if (V_RECORD(&out)) {
        MyRec *r2 = (MyRec *)V_RECORD(&out);
        CHECK(r2->id == 0x12345678);
        CHECK(r2->tag && wcscmp(r2->tag, L"hello_rec") == 0);
    }
    VARIANT_UserFree(&flags, &out);
    free(buf);
    SysFreeString(rec.tag);

    /* VT_RECORD with NULL pvRecord */
    VariantInit(&v);
    V_VT(&v) = VT_RECORD;
    V_RECORD(&v) = NULL;
    V_RECORDINFO(&v) = &tri.iface;
    sz = VARIANT_UserSize(&flags, 0, &v);
    CHECK(sz > 20);
    buf = (unsigned char *)calloc(1, sz + 64);
    end = VARIANT_UserMarshal(&flags, buf, &v);
    CHECK(end > buf && (ULONG)(end - buf) <= sz);
    VariantInit(&out);
    uend = VARIANT_UserUnmarshal(&flags, buf, &out);
    CHECK(uend == end);
    CHECK(V_VT(&out) == VT_RECORD);
    CHECK(V_RECORDINFO(&out) != NULL);
    CHECK(V_RECORD(&out) == NULL);
    VARIANT_UserFree(&flags, &out);
    free(buf);

    /* VT_RECORD | VT_BYREF roundtrip */
    MyRec rec_br = { -98765, SysAllocString(L"byref_rec") };
    VariantInit(&v);
    V_VT(&v) = VT_RECORD | VT_BYREF;
    V_RECORD(&v) = &rec_br;
    V_RECORDINFO(&v) = &tri.iface;
    sz = VARIANT_UserSize(&flags, 0, &v);
    CHECK(sz > 32);
    buf = (unsigned char *)calloc(1, sz + 64);
    end = VARIANT_UserMarshal(&flags, buf, &v);
    CHECK(end > buf && (ULONG)(end - buf) <= sz);
    VariantInit(&out);
    uend = VARIANT_UserUnmarshal(&flags, buf, &out);
    CHECK(uend == end);
    CHECK(V_VT(&out) == (VT_RECORD | VT_BYREF));
    CHECK(V_RECORDINFO(&out) != NULL && V_RECORD(&out) != NULL);
    if (V_RECORD(&out)) {
        MyRec *r2 = (MyRec *)V_RECORD(&out);
        CHECK(r2->id == -98765);
        CHECK(r2->tag && wcscmp(r2->tag, L"byref_rec") == 0);
    }
    VARIANT_UserFree(&flags, &out);
    /* R1 #2: unmarshal VT_RECORD|VT_BYREF into existing same-RI (no ref leak) and different-RI (reallocate cleanly) */
    {
        end = VARIANT_UserMarshal(&flags, buf, &v);
        MyRec existing_rec = { 11, SysAllocString(L"old") };
        VARIANT dst_same; VariantInit(&dst_same);
        V_VT(&dst_same) = VT_RECORD | VT_BYREF;
        V_RECORD(&dst_same) = &existing_rec;
        V_RECORDINFO(&dst_same) = &tri.iface;
        IRecordInfo_AddRef(&tri.iface);
        uend = VARIANT_UserUnmarshal(&flags, buf, &dst_same);
        CHECK(uend == end && V_VT(&dst_same) == (VT_RECORD | VT_BYREF));
        CHECK(V_RECORD(&dst_same) == &existing_rec && existing_rec.id == -98765);
        CHECK(existing_rec.tag && wcscmp(existing_rec.tag, L"byref_rec") == 0);
        if (existing_rec.tag) { SysFreeString(existing_rec.tag); existing_rec.tag = NULL; }
        IRecordInfo_Release(V_RECORDINFO(&dst_same));

        end = VARIANT_UserMarshal(&flags, buf, &v);
        TestRecInfo other_ri = { { &g_tri_vtbl }, 1, 1 };
        BYTE small_buf[16] = { 0 };
        VARIANT dst_diff; VariantInit(&dst_diff);
        V_VT(&dst_diff) = VT_RECORD | VT_BYREF;
        V_RECORD(&dst_diff) = small_buf;
        V_RECORDINFO(&dst_diff) = &other_ri.iface;
        IRecordInfo_AddRef(&other_ri.iface);
        uend = VARIANT_UserUnmarshal(&flags, buf, &dst_diff);
        CHECK(uend == end && V_VT(&dst_diff) == (VT_RECORD | VT_BYREF));
        CHECK(V_RECORD(&dst_diff) != small_buf && V_RECORD(&dst_diff) != NULL);
        CHECK(other_ri.refs == 1); /* old RI released */
        VARIANT_UserFree(&flags, &dst_diff);
    }
    free(buf);
    SysFreeString(rec_br.tag);

    /* Raw-byte fallback VT_RECORD (GetFieldNames -> E_NOTIMPL) */
    TestRecInfo raw_tri = { { &g_tri_vtbl }, 1, 1 };
    BYTE raw_in[16];
    for (int i = 0; i < 16; i++) raw_in[i] = (BYTE)(0xA0 + i);
    VariantInit(&v);
    V_VT(&v) = VT_RECORD;
    V_RECORD(&v) = raw_in;
    V_RECORDINFO(&v) = &raw_tri.iface;
    sz = VARIANT_UserSize(&flags, 0, &v);
    buf = (unsigned char *)calloc(1, sz + 64);
    end = VARIANT_UserMarshal(&flags, buf, &v);
    CHECK(end > buf && (ULONG)(end - buf) <= sz);
    VariantInit(&out);
    uend = VARIANT_UserUnmarshal(&flags, buf, &out);
    CHECK(uend == end && V_VT(&out) == VT_RECORD && V_RECORD(&out) != NULL);
    if (V_RECORD(&out)) CHECK(memcmp(V_RECORD(&out), raw_in, 16) == 0);
    VARIANT_UserFree(&flags, &out);
    free(buf);

    /* SF_RECORD LPSAFEARRAY roundtrip */
    SAFEARRAYBOUND bnd = { 2, 0 };
    SAFEARRAY *psa = SafeArrayCreateEx(VT_RECORD, 1, &bnd, &tri.iface);
    CHECK(psa != NULL);
    if (psa) {
        MyRec *elems = NULL;
        CHECK(SafeArrayAccessData(psa, (void **)&elems) == S_OK && elems != NULL);
        if (elems) {
            elems[0].id = 101; elems[0].tag = SysAllocString(L"alpha");
            elems[1].id = 202; elems[1].tag = SysAllocString(L"beta");
            SafeArrayUnaccessData(psa);
        }
        sz = LPSAFEARRAY_UserSize(&flags, 0, &psa);
        CHECK(sz > 32 && sz < 8192);
        buf = (unsigned char *)calloc(1, sz + 64);
        end = LPSAFEARRAY_UserMarshal(&flags, buf, &psa);
        CHECK(end > buf && (ULONG)(end - buf) <= sz);
        SAFEARRAY *psa_out = NULL;
        uend = LPSAFEARRAY_UserUnmarshal(&flags, buf, &psa_out);
        CHECK(uend == end && psa_out != NULL);
        if (psa_out) {
            IRecordInfo *ri2 = NULL;
            CHECK(SafeArrayGetRecordInfo(psa_out, &ri2) == S_OK && ri2 != NULL);
            if (ri2) IRecordInfo_Release(ri2);
            MyRec *e2 = NULL;
            CHECK(SafeArrayAccessData(psa_out, (void **)&e2) == S_OK && e2 != NULL);
            if (e2) {
                CHECK(e2[0].id == 101 && e2[0].tag && wcscmp(e2[0].tag, L"alpha") == 0);
                CHECK(e2[1].id == 202 && e2[1].tag && wcscmp(e2[1].tag, L"beta") == 0);
                SafeArrayUnaccessData(psa_out);
            }
            LPSAFEARRAY_UserFree(&flags, &psa_out);
        }
        free(buf);
        SafeArrayDestroy(psa);
    }
    CHECK(tri.refs == 1);
    CHECK(raw_tri.refs == 1);
}

/* ================================================================== Minimal CLR PE builder (for fusion & p3_com_sat) */
static BYTE *build_clr_dll_bytes(const char *asm_name, WORD v0, WORD v1, WORD v2, WORD v3, DWORD *out_sz)
{
    DWORD total_sz = 4096;
    BYTE *img = (BYTE *)calloc(1, total_sz);
    if (!img) return NULL;
    img[0] = 'M'; img[1] = 'Z';
    *(DWORD *)(img + 60) = 0x80;
    BYTE *nt = img + 0x80;
    nt[0] = 'P'; nt[1] = 'E';
    *(WORD *)(nt + 4)  = 0x014c;
    *(WORD *)(nt + 6)  = 1;
    *(WORD *)(nt + 20) = 0xE0;
    *(WORD *)(nt + 22) = 0x2102;
    BYTE *opt = nt + 24;
    *(WORD *)(opt + 0) = 0x010b;
    *(DWORD *)(opt + 32) = 0x1000;
    *(DWORD *)(opt + 36) = 0x200;
    *(DWORD *)(opt + 56) = 0x4000;
    *(DWORD *)(opt + 60) = 0x200;
    *(DWORD *)(opt + 92) = 16;
    *(DWORD *)(opt + 96 + 14 * 8) = 0x1000;
    *(DWORD *)(opt + 96 + 14 * 8 + 4) = 72;
    BYTE *sec = opt + 0xE0;
    memcpy(sec, ".text\0\0\0", 8);
    *(DWORD *)(sec + 8) = 0xC00;
    *(DWORD *)(sec + 12) = 0x1000;
    *(DWORD *)(sec + 16) = 0xC00;
    *(DWORD *)(sec + 20) = 0x200;
    BYTE *clr = img + 0x200;
    *(DWORD *)(clr + 0) = 72;
    *(WORD *)(clr + 4) = 2;
    *(WORD *)(clr + 6) = 5;
    *(DWORD *)(clr + 8) = 0x1050;
    *(DWORD *)(clr + 12) = 0x800;
    *(DWORD *)(clr + 16) = 1; /* ILONLY */
    BYTE *md = img + 0x250;
    *(DWORD *)(md + 0) = 0x424A5342u;
    *(WORD *)(md + 4) = 1; *(WORD *)(md + 6) = 1;
    const char *cver = "v2.0.50727";
    DWORD vlen = 12;
    *(DWORD *)(md + 12) = vlen;
    memcpy(md + 16, cver, strlen(cver));
    *(WORD *)(md + 16 + vlen + 2) = 3;
    BYTE *sh = md + 16 + vlen + 4;
    *(DWORD *)(sh + 0) = 0x100; *(DWORD *)(sh + 4) = 0x200; memcpy(sh + 8, "#~", 3); sh += 12;
    *(DWORD *)(sh + 0) = 0x300; *(DWORD *)(sh + 4) = 0x200; memcpy(sh + 8, "#Strings", 9); sh += 20;
    *(DWORD *)(sh + 0) = 0x500; *(DWORD *)(sh + 4) = 0x100; memcpy(sh + 8, "#Blob", 6);
    BYTE *strs = md + 0x300;
    memcpy(strs + 1, asm_name, strlen(asm_name) + 1);
    BYTE *blob = md + 0x500;
    blob[1] = 16;
    for (int i = 0; i < 16; i++) blob[2 + i] = (BYTE)(i + 1);
    BYTE *tbl = md + 0x100;
    tbl[4] = 2;
    uint64_t mask = (1ULL << 0x20);
    memcpy(tbl + 8, &mask, 8);
    *(DWORD *)(tbl + 24) = 1;
    BYTE *p = tbl + 28;
    *(DWORD *)(p + 0) = 0x8004;
    *(WORD *)(p + 4) = v0; *(WORD *)(p + 6) = v1; *(WORD *)(p + 8) = v2; *(WORD *)(p + 10) = v3;
    *(WORD *)(p + 16) = 1; /* pubkey blob */
    *(WORD *)(p + 18) = 1; /* name str */
    *out_sz = total_sz;
    return img;
}

/* ================================================================== 2. fusion.cpp (#59) */
typedef struct IAssemblyT IAssemblyT;
typedef struct IAssemblyTVtbl {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(IAssemblyT *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(IAssemblyT *);
    ULONG   (STDMETHODCALLTYPE *Release)(IAssemblyT *);
    HRESULT (STDMETHODCALLTYPE *GetAssemblyNameDef)(IAssemblyT *, IAssemblyName **);
    HRESULT (STDMETHODCALLTYPE *GetNextAssemblyNameRef)(IAssemblyT *, DWORD, IAssemblyName **);
    HRESULT (STDMETHODCALLTYPE *GetNextAssemblyModule)(IAssemblyT *, DWORD, IUnknown **);
    HRESULT (STDMETHODCALLTYPE *GetModuleByName)(IAssemblyT *, LPCWSTR, IUnknown **);
    HRESULT (STDMETHODCALLTYPE *GetManifestModulePath)(IAssemblyT *, LPWSTR, LPDWORD);
    HRESULT (STDMETHODCALLTYPE *GetAssemblyPath)(IAssemblyT *, LPWSTR, LPDWORD);
} IAssemblyTVtbl;
struct IAssemblyT { const IAssemblyTVtbl *lpVtbl; };

typedef struct IAppCtxT IAppCtxT;
typedef struct IAppCtxTVtbl {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(IAppCtxT *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(IAppCtxT *);
    ULONG   (STDMETHODCALLTYPE *Release)(IAppCtxT *);
    HRESULT (STDMETHODCALLTYPE *SetContextNameObject)(IAppCtxT *, IAssemblyName *);
    HRESULT (STDMETHODCALLTYPE *GetContextNameObject)(IAppCtxT *, IAssemblyName **);
    HRESULT (STDMETHODCALLTYPE *Set)(IAppCtxT *, LPCWSTR, LPVOID, DWORD, DWORD);
    HRESULT (STDMETHODCALLTYPE *Get)(IAppCtxT *, LPCWSTR, LPVOID, LPDWORD, DWORD);
    HRESULT (STDMETHODCALLTYPE *GetDynamicDirectory)(IAppCtxT *, LPWSTR, LPDWORD);
    HRESULT (STDMETHODCALLTYPE *GetAppCacheDirectory)(IAppCtxT *, LPWSTR, LPDWORD);
    HRESULT (STDMETHODCALLTYPE *RegisterKnownAssembly)(IAppCtxT *, IAssemblyName *, LPCWSTR, IAssemblyT **);
    HRESULT (STDMETHODCALLTYPE *PrefetchAppConfigFile)(IAppCtxT *);
    HRESULT (STDMETHODCALLTYPE *SxsActivateContext)(IAppCtxT *, ULONG_PTR *);
    HRESULT (STDMETHODCALLTYPE *SxsDeactivateContext)(IAppCtxT *, ULONG_PTR);
} IAppCtxTVtbl;
struct IAppCtxT { const IAppCtxTVtbl *lpVtbl; };

static const GUID kIID_IAssembly = { 0xff08d7d4, 0x04c2, 0x11d3, { 0x94, 0xaa, 0x00, 0xc0, 0x4f, 0xc3, 0x08, 0xff } };

static void test_fusion(void)
{
    HMODULE hm = LoadLibraryW(L"fusion.dll");
    CHECK(hm != NULL);
    if (!hm) return;
    typedef HRESULT (WINAPI *pCreateName_t)(LPASSEMBLYNAME *, LPCWSTR, DWORD, LPVOID);
    typedef HRESULT (WINAPI *pCreateAppCtx_t)(IAssemblyName *, void **);
    typedef HRESULT (WINAPI *pCreateCache_t)(IAssemblyCache **, DWORD);
    typedef HRESULT (WINAPI *pCopyPDBs_t)(void *);
    pCreateName_t pCreateName = (pCreateName_t)GetProcAddress(hm, "CreateAssemblyNameObject");
    pCreateAppCtx_t pCreateAppCtx = (pCreateAppCtx_t)GetProcAddress(hm, "CreateApplicationContext");
    pCreateCache_t pCreateCache = (pCreateCache_t)GetProcAddress(hm, "CreateAssemblyCache");
    pCopyPDBs_t pCopyPDBs = (pCopyPDBs_t)GetProcAddress(hm, "CopyPDBs");
    CHECK(pCreateName && pCreateAppCtx && pCreateCache && pCopyPDBs);

    /* RegisterKnownAssembly */
    IAssemblyName *an = NULL;
    CHECK(pCreateName(&an, L"KnownW7, Version=1.0.0.0, Culture=neutral", CANOF_PARSE_DISPLAY_NAME, NULL) == S_OK && an);
    IAppCtxT *ctx = NULL;
    CHECK(pCreateAppCtx(an, (void **)&ctx) == S_OK && ctx);
    IAssemblyT *iasm = NULL;
    CHECK(ctx->lpVtbl->RegisterKnownAssembly(ctx, NULL, L"C:\\a.dll", &iasm) == E_INVALIDARG);
    CHECK(ctx->lpVtbl->RegisterKnownAssembly(ctx, an, NULL, &iasm) == E_INVALIDARG);
    CHECK(ctx->lpVtbl->RegisterKnownAssembly(ctx, an, L"C:\\fake\\KnownW7.dll", &iasm) == S_OK && iasm != NULL);
    if (iasm) {
        void *qi_p = NULL;
        CHECK(iasm->lpVtbl->QueryInterface(iasm, &kIID_IAssembly, &qi_p) == S_OK && qi_p != NULL);
        if (qi_p) ((IUnknown *)qi_p)->lpVtbl->Release((IUnknown *)qi_p);
        IAssemblyName *an2 = NULL;
        CHECK(iasm->lpVtbl->GetAssemblyNameDef(iasm, &an2) == S_OK && an2 != NULL);
        if (an2) IAssemblyName_Release(an2);
        WCHAR pbuf[MAX_PATH] = { 0 };
        DWORD plen = MAX_PATH;
        CHECK(iasm->lpVtbl->GetManifestModulePath(iasm, pbuf, &plen) == S_OK && wcscmp(pbuf, L"C:\\fake\\KnownW7.dll") == 0);
        plen = MAX_PATH; pbuf[0] = 0;
        CHECK(iasm->lpVtbl->GetAssemblyPath(iasm, pbuf, &plen) == S_OK && wcscmp(pbuf, L"C:\\fake\\KnownW7.dll") == 0);
        IAssemblyName *ref_an = NULL;
        CHECK(iasm->lpVtbl->GetNextAssemblyNameRef(iasm, 0, &ref_an) == HRESULT_FROM_WIN32(ERROR_NO_MORE_ITEMS));
        iasm->lpVtbl->Release(iasm);
    }
    ctx->lpVtbl->Release(ctx);
    IAssemblyName_Release(an);

    /* IAssemblyCacheItem::CreateStream + IStream Clone/Seek/Stat + Commit -> GAC install */
    IAssemblyCache *ac = NULL;
    CHECK(pCreateCache(&ac, 0) == S_OK && ac);
    IUnknown *scav = (IUnknown *)1;
    CHECK(IAssemblyCache_CreateAssemblyScavenger(ac, &scav) == E_NOTIMPL && scav == NULL);
    CHECK(pCopyPDBs((void *)(uintptr_t)0x1234) == E_NOTIMPL);

    IAssemblyCacheItem *item = NULL;
    CHECK(IAssemblyCache_CreateAssemblyCacheItem(ac, 0, NULL, &item, NULL) == S_OK && item);
    IStream *stm = NULL;
    CHECK(IAssemblyCacheItem_CreateStream(item, 0, L"TitaniaStagedW7.dll", 1 /* MANIFEST */, 0, &stm, NULL) == S_OK && stm);
    DWORD dll_sz = 0;
    BYTE *dll_bytes = build_clr_dll_bytes("TitaniaStagedW7", 1, 2, 3, 4, &dll_sz);
    CHECK(dll_bytes != NULL);
    if (stm && dll_bytes) {
        ULONG wr = 0;
        CHECK(IStream_Write(stm, dll_bytes, dll_sz, &wr) == S_OK && wr == dll_sz);
        STATSTG st; memset(&st, 0, sizeof st);
        CHECK(IStream_Stat(stm, &st, STATFLAG_NONAME) == S_OK && st.cbSize.QuadPart == dll_sz);
        IStream *cl = NULL;
        CHECK(IStream_Clone(stm, &cl) == S_OK && cl != NULL);
        if (cl) {
            LARGE_INTEGER z = { 0 };
            ULARGE_INTEGER np = { 0 };
            CHECK(IStream_Seek(cl, z, STREAM_SEEK_SET, &np) == S_OK && np.QuadPart == 0);
            BYTE mz[2] = { 0 }; ULONG rd = 0;
            CHECK(IStream_Read(cl, mz, 2, &rd) == S_OK && rd == 2 && mz[0] == 'M' && mz[1] == 'Z');
            /* original cursor must still be at dll_sz */
            CHECK(IStream_Seek(stm, z, STREAM_SEEK_CUR, &np) == S_OK && np.QuadPart == dll_sz);
            IStream_Release(cl);
        }
        CHECK(IStream_Revert(stm) == S_OK);
        IStream_Release(stm);
    }
    free(dll_bytes);
    ULONG disp = 0;
    CHECK(IAssemblyCacheItem_Commit(item, 0, &disp) == S_OK && disp == 1);
    IAssemblyCacheItem_Release(item);

    /* QueryAssemblyInfo finds the stream-committed assembly */
    WCHAR gac_path[MAX_PATH] = { 0 };
    ASSEMBLY_INFO ai;
    memset(&ai, 0, sizeof ai);
    ai.cbAssemblyInfo = sizeof ai;
    ai.pszCurrentAssemblyPathBuf = gac_path;
    ai.cchBuf = MAX_PATH;
    CHECK(IAssemblyCache_QueryAssemblyInfo(ac, 0, L"TitaniaStagedW7, Version=1.2.3.4", &ai) == S_OK);
    CHECK(wcsstr(gac_path, L"TitaniaStagedW7.dll") != NULL);

    /* Uninstall cleanup */
    ULONG udisp = 0;
    CHECK(IAssemblyCache_UninstallAssembly(ac, 0, L"TitaniaStagedW7, Version=1.2.3.4", NULL, &udisp) == S_OK);

    /* AbortItem -> Commit == E_NOTIMPL (pinned Win11 parity) */
    IAssemblyCacheItem *item2 = NULL;
    CHECK(IAssemblyCache_CreateAssemblyCacheItem(ac, 0, NULL, &item2, NULL) == S_OK && item2);
    CHECK(IAssemblyCacheItem_AbortItem(item2) == S_OK);
    CHECK(IAssemblyCacheItem_Commit(item2, 0, &disp) == E_NOTIMPL);
    IAssemblyCacheItem_Release(item2);

    IAssemblyCache_Release(ac);
}

/* ================================================================== 3. hlink.cpp (#60) */
static const GUID kIID_IHlink = { 0x79eac9c3, 0xbaf9, 0x11ce, { 0x8c, 0x82, 0x00, 0xaa, 0x00, 0x4b, 0xa9, 0x0b } };
static const GUID kIID_IHlinkBrowseContext = { 0x79eac9c7, 0xbaf9, 0x11ce, { 0x8c, 0x82, 0x00, 0xaa, 0x00, 0x4b, 0xa9, 0x0b } };

typedef struct HLBWINFO_t {
    ULONG cbSize;
    DWORD grfHLBWIF;
    RECT rcFramePos;
    RECT rcDocPos;
    ULONG uDockType;
    RECT rcTbPos;
} HLBWINFO_t;

typedef struct HLITEM_t {
    ULONG uHLID;
    WCHAR *pwzFriendlyName;
} HLITEM_t;

typedef struct IEnumHLITEM_t IEnumHLITEM_t;
typedef struct IEnumHLITEM_tVtbl {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(IEnumHLITEM_t *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(IEnumHLITEM_t *);
    ULONG   (STDMETHODCALLTYPE *Release)(IEnumHLITEM_t *);
    HRESULT (STDMETHODCALLTYPE *Next)(IEnumHLITEM_t *, ULONG, HLITEM_t *, ULONG *);
    HRESULT (STDMETHODCALLTYPE *Skip)(IEnumHLITEM_t *, ULONG);
    HRESULT (STDMETHODCALLTYPE *Reset)(IEnumHLITEM_t *);
    HRESULT (STDMETHODCALLTYPE *Clone)(IEnumHLITEM_t *, IEnumHLITEM_t **);
} IEnumHLITEM_tVtbl;
struct IEnumHLITEM_t { const IEnumHLITEM_tVtbl *lpVtbl; };

typedef struct IHlinkBC_t IHlinkBC_t;
typedef struct IHlinkBC_tVtbl {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(IHlinkBC_t *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(IHlinkBC_t *);
    ULONG   (STDMETHODCALLTYPE *Release)(IHlinkBC_t *);
    HRESULT (STDMETHODCALLTYPE *Register)(IHlinkBC_t *, DWORD, IUnknown *, IMoniker *, DWORD *);
    HRESULT (STDMETHODCALLTYPE *GetObject)(IHlinkBC_t *, IMoniker *, BOOL, IUnknown **);
    HRESULT (STDMETHODCALLTYPE *Revoke)(IHlinkBC_t *, DWORD);
    HRESULT (STDMETHODCALLTYPE *SetBrowseWindowInfo)(IHlinkBC_t *, HLBWINFO_t *);
    HRESULT (STDMETHODCALLTYPE *GetBrowseWindowInfo)(IHlinkBC_t *, HLBWINFO_t *);
    HRESULT (STDMETHODCALLTYPE *SetInitialHlink)(IHlinkBC_t *, IMoniker *, LPCWSTR, LPCWSTR);
    HRESULT (STDMETHODCALLTYPE *OnNavigateHlink)(IHlinkBC_t *, DWORD, IMoniker *, LPCWSTR, LPCWSTR, ULONG *);
    HRESULT (STDMETHODCALLTYPE *UpdateHlink)(IHlinkBC_t *, ULONG, IMoniker *, LPCWSTR, LPCWSTR);
    HRESULT (STDMETHODCALLTYPE *EnumNavigationStack)(IHlinkBC_t *, DWORD, DWORD, IEnumHLITEM_t **);
    HRESULT (STDMETHODCALLTYPE *QueryHlink)(IHlinkBC_t *, DWORD, ULONG);
    HRESULT (STDMETHODCALLTYPE *GetHlink)(IHlinkBC_t *, ULONG, IUnknown **);
    HRESULT (STDMETHODCALLTYPE *SetCurrentHlink)(IHlinkBC_t *, ULONG);
} IHlinkBC_tVtbl;
struct IHlinkBC_t { const IHlinkBC_tVtbl *lpVtbl; };

static void test_hlink(void)
{
    HMODULE hm = LoadLibraryW(L"hlink.dll");
    CHECK(hm != NULL);
    if (!hm) return;
    typedef HRESULT (WINAPI *pCreateBC_t)(IUnknown *, REFIID, void **);
    typedef HRESULT (WINAPI *pGetSpec_t)(ULONG, LPWSTR *);
    typedef HRESULT (WINAPI *pSetSpec_t)(ULONG, LPCWSTR);
    pCreateBC_t pCreateBC = (pCreateBC_t)GetProcAddress(hm, "HlinkCreateBrowseContext");
    pGetSpec_t pGetSpec = (pGetSpec_t)GetProcAddress(hm, "HlinkGetSpecialReference");
    pSetSpec_t pSetSpec = (pSetSpec_t)GetProcAddress(hm, "HlinkSetSpecialReference");
    CHECK(pCreateBC && pGetSpec && pSetSpec);

    IHlinkBC_t *bc = NULL;
    CHECK(pCreateBC(NULL, &kIID_IHlinkBrowseContext, (void **)&bc) == S_OK && bc);
    HLBWINFO_t bw;
    memset(&bw, 0, sizeof bw);
    bw.cbSize = sizeof bw;
    bw.grfHLBWIF = 3;
    bw.rcFramePos.left = 10; bw.rcFramePos.top = 20; bw.rcFramePos.right = 640; bw.rcFramePos.bottom = 480;
    CHECK(bc->lpVtbl->SetBrowseWindowInfo(bc, &bw) == S_OK);

    IMoniker *mk1 = NULL, *mk2 = NULL;
    CHECK(CreateURLMonikerEx(NULL, L"https://example.com/p1", &mk1, 0) == S_OK && mk1);
    CHECK(CreateURLMonikerEx(NULL, L"https://example.com/p2", &mk2, 0) == S_OK && mk2);
    CHECK(bc->lpVtbl->SetInitialHlink(bc, mk1, L"top", L"Page1") == S_OK);
    ULONG hlid2 = 0;
    CHECK(bc->lpVtbl->OnNavigateHlink(bc, 0, mk2, L"sec2", L"Page2", &hlid2) == S_OK);
    IMoniker_Release(mk1);
    IMoniker_Release(mk2);

    /* IID_IPersistStream stays E_NOINTERFACE (Win11 mask 0x089); PersistTearOff via IID_IPersist implements IPersistStream */
    void *ps_bad = NULL;
    CHECK(bc->lpVtbl->QueryInterface(bc, &IID_IPersistStream, &ps_bad) == E_NOINTERFACE);
    IPersistStream *ps = NULL;
    CHECK(bc->lpVtbl->QueryInterface(bc, &IID_IPersist, (void **)&ps) == S_OK && ps != NULL);
    IStream *stm = NULL;
    CHECK(CreateStreamOnHGlobal(NULL, TRUE, &stm) == S_OK && stm);
    if (ps && stm) {
        CHECK(IPersistStream_IsDirty(ps) == S_OK);
        ULARGE_INTEGER szmax = { 0 };
        CHECK(IPersistStream_GetSizeMax(ps, &szmax) == S_OK && szmax.QuadPart >= 64);
        CHECK(IPersistStream_Save(ps, stm, TRUE) == S_OK);
        CHECK(IPersistStream_IsDirty(ps) == S_FALSE);
        IPersistStream_Release(ps);

        IHlinkBC_t *bc2 = NULL;
        CHECK(pCreateBC(NULL, &kIID_IHlinkBrowseContext, (void **)&bc2) == S_OK && bc2);
        IPersistStream *ps2 = NULL;
        CHECK(bc2->lpVtbl->QueryInterface(bc2, &IID_IPersist, (void **)&ps2) == S_OK && ps2);
        LARGE_INTEGER z = { 0 };
        CHECK(IStream_Seek(stm, z, STREAM_SEEK_SET, NULL) == S_OK);
        CHECK(IPersistStream_Load(ps2, stm) == S_OK);
        IPersistStream_Release(ps2);

        HLBWINFO_t bw2;
        memset(&bw2, 0, sizeof bw2);
        bw2.cbSize = sizeof bw2;
        CHECK(bc2->lpVtbl->GetBrowseWindowInfo(bc2, &bw2) == S_OK);
        CHECK(bw2.grfHLBWIF == 3 && bw2.rcFramePos.left == 10 && bw2.rcFramePos.right == 640);

        IEnumHLITEM_t *en = NULL;
        CHECK(bc2->lpVtbl->EnumNavigationStack(bc2, 0, 0, &en) == S_OK && en);
        if (en) {
            HLITEM_t items[4]; ULONG got = 0;
            CHECK(en->lpVtbl->Next(en, 4, items, &got) == S_FALSE && got == 2);
            if (got >= 2) {
                CHECK(items[0].pwzFriendlyName && wcscmp(items[0].pwzFriendlyName, L"Page1") == 0);
                CHECK(items[1].pwzFriendlyName && wcscmp(items[1].pwzFriendlyName, L"Page2") == 0);
            }
            for (ULONG i = 0; i < got; i++) CoTaskMemFree(items[i].pwzFriendlyName);
            en->lpVtbl->Release(en);
        }
        bc2->lpVtbl->Release(bc2);
    }
    if (stm) IStream_Release(stm);
    bc->lpVtbl->Release(bc);

    /* Win11 26100 (S146-RP-05): HLSR_HISTORYFOLDER (2) returns E_NOTIMPL */
    WCHAR *got_h = (WCHAR *)1;
    CHECK(pGetSpec(2, &got_h) == E_NOTIMPL && got_h == NULL);
    CHECK(pSetSpec(2, L"C:\\TestHistW7") == E_NOTIMPL);
}

/* ================================================================== 4. mlang.cpp (#61) */
static const GUID kCLSID_CMultiLanguage = { 0x275C23E2, 0x3747, 0x11D0, { 0x9F, 0xEA, 0x00, 0xAA, 0x00, 0x3F, 0x86, 0x46 } };
static const GUID kCLSID_CMLangString   = { 0xC04D65CF, 0xB70D, 0x11D0, { 0xB1, 0x88, 0x00, 0xAA, 0x00, 0x38, 0xC9, 0x69 } };
static const GUID kIID_IMLangString     = { 0xC04D65CE, 0xB70D, 0x11D0, { 0xB1, 0x88, 0x00, 0xAA, 0x00, 0x38, 0xC9, 0x69 } };
static const GUID kIID_IMLangStringWStr = { 0xC04D65D0, 0xB70D, 0x11D0, { 0xB1, 0x88, 0x00, 0xAA, 0x00, 0x38, 0xC9, 0x69 } };
static const GUID kIID_IMLangLineBreak  = { 0xF5BE2EE1, 0xBFD7, 0x11D0, { 0xB1, 0x88, 0x00, 0xAA, 0x00, 0x38, 0xC9, 0x69 } };

typedef struct IMLStrW_t IMLStrW_t;
typedef struct IMLStrW_tVtbl {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(IMLStrW_t *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(IMLStrW_t *);
    ULONG   (STDMETHODCALLTYPE *Release)(IMLStrW_t *);
    HRESULT (STDMETHODCALLTYPE *Sync)(IMLStrW_t *, BOOL);
    HRESULT (STDMETHODCALLTYPE *GetLength)(IMLStrW_t *, LONG *);
    HRESULT (STDMETHODCALLTYPE *SetMLStr)(IMLStrW_t *, LONG, LONG, IUnknown *, LONG, LONG);
    HRESULT (STDMETHODCALLTYPE *GetMLStr)(IMLStrW_t *, LONG, LONG, IUnknown *, DWORD, const GUID *, IUnknown **, LONG *, LONG *);
    HRESULT (STDMETHODCALLTYPE *SetWStr)(IMLStrW_t *, LONG, LONG, const WCHAR *, LONG, LONG *, LONG *);
    HRESULT (STDMETHODCALLTYPE *SetStrBufW)(IMLStrW_t *, LONG, LONG, IUnknown *, LONG *, LONG *);
    HRESULT (STDMETHODCALLTYPE *GetWStr)(IMLStrW_t *, LONG, LONG, WCHAR *, LONG, LONG *, LONG *);
    HRESULT (STDMETHODCALLTYPE *GetStrBufW)(IMLStrW_t *, LONG, LONG, IUnknown **, LONG *);
    HRESULT (STDMETHODCALLTYPE *LockWStr)(IMLStrW_t *, LONG, LONG, LONG, LONG, WCHAR **, LONG *, LONG *);
    HRESULT (STDMETHODCALLTYPE *UnlockWStr)(IMLStrW_t *, const WCHAR *, LONG, LONG *, LONG *);
    HRESULT (STDMETHODCALLTYPE *SetLocale)(IMLStrW_t *, LONG, LONG, DWORD);
    HRESULT (STDMETHODCALLTYPE *GetLocale)(IMLStrW_t *, LONG, LONG, DWORD *, LONG *, LONG *);
} IMLStrW_tVtbl;
struct IMLStrW_t { const IMLStrW_tVtbl *lpVtbl; };

typedef struct IMLBreak_t IMLBreak_t;
typedef struct IMLBreak_tVtbl {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(IMLBreak_t *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(IMLBreak_t *);
    ULONG   (STDMETHODCALLTYPE *Release)(IMLBreak_t *);
    HRESULT (STDMETHODCALLTYPE *BreakLineML)(IMLBreak_t *, IUnknown *, LONG, LONG, LONG, LONG, LONG *, LONG *);
    HRESULT (STDMETHODCALLTYPE *BreakLineW)(IMLBreak_t *, DWORD, const WCHAR *, LONG, LONG, LONG *, LONG *);
    HRESULT (STDMETHODCALLTYPE *BreakLineA)(IMLBreak_t *, DWORD, UINT, const char *, LONG, LONG, LONG *, LONG *);
} IMLBreak_tVtbl;
struct IMLBreak_t { const IMLBreak_tVtbl *lpVtbl; };

static void test_mlang(void)
{
    IMLStrW_t *s1 = NULL, *s2 = NULL;
    CHECK(CoCreateInstance(&kCLSID_CMLangString, NULL, CLSCTX_INPROC_SERVER, &kIID_IMLangStringWStr, (void **)&s1) == S_OK && s1);
    CHECK(CoCreateInstance(&kCLSID_CMLangString, NULL, CLSCTX_INPROC_SERVER, &kIID_IMLangStringWStr, (void **)&s2) == S_OK && s2);
    if (s1 && s2) {
        LONG act = 0, len = 0;
        CHECK(s1->lpVtbl->SetWStr(s1, 0, 0, L"Hello world from MLang", 22, &act, &len) == S_OK && act == 22 && len == 22);
        CHECK(s1->lpVtbl->GetLength(s1, &len) == S_OK && len == 22);
        CHECK(s1->lpVtbl->SetLocale(s1, 0, 22, 0x0409) == S_OK);
        DWORD loc = 0;
        CHECK(s1->lpVtbl->GetLocale(s1, 0, 22, &loc, NULL, NULL) == S_OK && loc == 0x0409);

        /* LockWStr / UnlockWStr (incl. R1 #8 MLSTR_WRITE on empty string with cchRequest > 0) */
        WCHAR *lp = NULL; LONG lch = 0, llen = -1;
        CHECK(s1->lpVtbl->LockWStr(s1, 0, 5, 1 /* MLSTR_READ */, 0, &lp, &lch, &llen) == S_OK && lp && lch == 5 && llen == 5);
        CHECK(wcsncmp(lp, L"Hello", 5) == 0);
        CHECK(s1->lpVtbl->UnlockWStr(s1, lp, lch, NULL, NULL) == S_OK);
        {
            IMLStrW_t *se = NULL;
            CHECK(CoCreateInstance(&kCLSID_CMLangString, NULL, CLSCTX_INPROC_SERVER, &kIID_IMLangStringWStr, (void **)&se) == S_OK && se);
            if (se) {
                WCHAR *wp = NULL; LONG wcap = 0, wlen = -1;
                CHECK(se->lpVtbl->LockWStr(se, 0, 0, 2 /* MLSTR_WRITE */, 16, &wp, &wcap, &wlen) == S_OK);
                CHECK(wp != NULL && wcap == 16 && wlen == 0);
                if (wp) memcpy(wp, L"abc", 3 * sizeof(WCHAR));
                CHECK(se->lpVtbl->UnlockWStr(se, wp, 3, NULL, NULL) == S_OK);
                WCHAR wb[16] = { 0 }; LONG wg = 0;
                CHECK(se->lpVtbl->GetWStr(se, 0, -1, wb, 16, &wg, NULL) == S_OK && wg == 3 && wcsncmp(wb, L"abc", 3) == 0);
                se->lpVtbl->Release(se);
            }
        }

        /* SetMLStr slice & self-copy */
        CHECK(s2->lpVtbl->SetMLStr(s2, 0, 0, (IUnknown *)s1, 6, 5) == S_OK);
        WCHAR wbuf[32] = { 0 }; LONG got = 0;
        CHECK(s2->lpVtbl->GetWStr(s2, 0, -1, wbuf, 32, &got, NULL) == S_OK && got == 5 && wcsncmp(wbuf, L"world", 5) == 0);
        CHECK(s2->lpVtbl->SetMLStr(s2, 5, 0, (IUnknown *)s2, 0, 5) == S_OK);
        memset(wbuf, 0, sizeof wbuf);
        CHECK(s2->lpVtbl->GetWStr(s2, 0, -1, wbuf, 32, &got, NULL) == S_OK && got == 10 && wcsncmp(wbuf, L"worldworld", 10) == 0);

        /* GetMLStr */
        IUnknown *sub_u = NULL; LONG dpos = -1, dlen = -1;
        CHECK(s1->lpVtbl->GetMLStr(s1, 6, 5, NULL, CLSCTX_INPROC_SERVER, &kIID_IMLangStringWStr, &sub_u, &dpos, &dlen) == S_OK);
        CHECK(sub_u != NULL && dpos == 0 && dlen == 5);
        if (sub_u) {
            IMLStrW_t *sub = (IMLStrW_t *)sub_u;
            memset(wbuf, 0, sizeof wbuf);
            CHECK(sub->lpVtbl->GetWStr(sub, 0, -1, wbuf, 32, &got, NULL) == S_OK && got == 5 && wcsncmp(wbuf, L"world", 5) == 0);
            sub->lpVtbl->Release(sub);
        }

        /* BreakLineML */
        IMLBreak_t *brk = NULL;
        CHECK(CoCreateInstance(&kCLSID_CMultiLanguage, NULL, CLSCTX_INPROC_SERVER, &kIID_IMLangLineBreak, (void **)&brk) == S_OK && brk);
        if (brk) {
            LONG ll = 0, sl = 0;
            CHECK(brk->lpVtbl->BreakLineML(brk, (IUnknown *)s1, 0, 22, 0, 14, &ll, &sl) == S_OK);
            CHECK(ll == 11 && sl == 1); /* "Hello world" + space */
            CHECK(brk->lpVtbl->BreakLineW(brk, 0x0409, L"Hello world test", 16, 8, &ll, &sl) == S_OK);
            CHECK(ll == 5 && sl == 1); /* S146-OPEN-5: Win11 26100 trailing space in skip_len */
            CHECK(brk->lpVtbl->BreakLineML(brk, (IUnknown *)s1, 0, 22, 13, 14, &ll, &sl) == S_OK);
            CHECK(ll == 14 && sl == 0); /* R1 #7: cMinColumns override clears skip_len */
            brk->lpVtbl->Release(brk);
        }
    }
    if (s1) s1->lpVtbl->Release(s1);
    if (s2) s2->lpVtbl->Release(s2);
}

/* ================================================================== 5. opcservices.cpp (#62) */
static const GUID kCLSID_OpcFactory = { 0x6B2D6BA0, 0x9F3E, 0x4F27, { 0x92, 0x0B, 0x31, 0x3C, 0xC4, 0x26, 0xA3, 0x9E } };
static const GUID kIID_IOpcFactory  = { 0x6D0B4446, 0xCD73, 0x4AB3, { 0x94, 0xF4, 0x8C, 0xCD, 0xF6, 0x11, 0x61, 0x54 } };

typedef struct IOpcFac_t IOpcFac_t;
typedef struct IOpcPkg_t IOpcPkg_t;
typedef struct IOpcPartSet_t IOpcPartSet_t;
typedef struct IOpcPart_t IOpcPart_t;
typedef struct IOpcDSM_t IOpcDSM_t;
typedef struct IOpcSigOpts_t IOpcSigOpts_t;
typedef struct IOpcSig_t IOpcSig_t;
typedef struct IOpcSigEnum_t IOpcSigEnum_t;

typedef struct IOpcFac_tVtbl {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(IOpcFac_t *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(IOpcFac_t *);
    ULONG   (STDMETHODCALLTYPE *Release)(IOpcFac_t *);
    HRESULT (STDMETHODCALLTYPE *CreatePackageRootUri)(IOpcFac_t *, IUnknown **);
    HRESULT (STDMETHODCALLTYPE *CreatePartUri)(IOpcFac_t *, LPCWSTR, IUnknown **);
    HRESULT (STDMETHODCALLTYPE *CreateStreamOnFile)(IOpcFac_t *, LPCWSTR, DWORD, void *, DWORD, IStream **);
    HRESULT (STDMETHODCALLTYPE *CreatePackage)(IOpcFac_t *, IOpcPkg_t **);
    HRESULT (STDMETHODCALLTYPE *ReadPackageFromStream)(IOpcFac_t *, IStream *, DWORD, IOpcPkg_t **);
    HRESULT (STDMETHODCALLTYPE *WritePackageToStream)(IOpcFac_t *, IOpcPkg_t *, DWORD, IStream *);
    HRESULT (STDMETHODCALLTYPE *CreateDigitalSignatureManager)(IOpcFac_t *, IOpcPkg_t *, IOpcDSM_t **);
} IOpcFac_tVtbl;
struct IOpcFac_t { const IOpcFac_tVtbl *lpVtbl; };

typedef struct IOpcPkg_tVtbl {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(IOpcPkg_t *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(IOpcPkg_t *);
    ULONG   (STDMETHODCALLTYPE *Release)(IOpcPkg_t *);
    HRESULT (STDMETHODCALLTYPE *GetPartSet)(IOpcPkg_t *, IOpcPartSet_t **);
    HRESULT (STDMETHODCALLTYPE *GetRelationshipSet)(IOpcPkg_t *, IUnknown **);
} IOpcPkg_tVtbl;
struct IOpcPkg_t { const IOpcPkg_tVtbl *lpVtbl; };

typedef struct IOpcPartSet_tVtbl {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(IOpcPartSet_t *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(IOpcPartSet_t *);
    ULONG   (STDMETHODCALLTYPE *Release)(IOpcPartSet_t *);
    HRESULT (STDMETHODCALLTYPE *GetPart)(IOpcPartSet_t *, IUnknown *, IOpcPart_t **);
    HRESULT (STDMETHODCALLTYPE *CreatePart)(IOpcPartSet_t *, IUnknown *, LPCWSTR, int32_t, IOpcPart_t **);
    HRESULT (STDMETHODCALLTYPE *DeletePart)(IOpcPartSet_t *, IUnknown *);
    HRESULT (STDMETHODCALLTYPE *PartExists)(IOpcPartSet_t *, IUnknown *, BOOL *);
    HRESULT (STDMETHODCALLTYPE *GetEnumerator)(IOpcPartSet_t *, IUnknown **);
} IOpcPartSet_tVtbl;
struct IOpcPartSet_t { const IOpcPartSet_tVtbl *lpVtbl; };

typedef struct IOpcPart_tVtbl {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(IOpcPart_t *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(IOpcPart_t *);
    ULONG   (STDMETHODCALLTYPE *Release)(IOpcPart_t *);
    HRESULT (STDMETHODCALLTYPE *GetRelationshipSet)(IOpcPart_t *, IUnknown **);
    HRESULT (STDMETHODCALLTYPE *GetContentStream)(IOpcPart_t *, IStream **);
    HRESULT (STDMETHODCALLTYPE *GetName)(IOpcPart_t *, IUnknown **);
    HRESULT (STDMETHODCALLTYPE *GetContentType)(IOpcPart_t *, LPWSTR *);
    HRESULT (STDMETHODCALLTYPE *GetCompressionOptions)(IOpcPart_t *, int32_t *);
} IOpcPart_tVtbl;
struct IOpcPart_t { const IOpcPart_tVtbl *lpVtbl; };

typedef struct IOpcSig_tVtbl {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(IOpcSig_t *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(IOpcSig_t *);
    ULONG   (STDMETHODCALLTYPE *Release)(IOpcSig_t *);
    HRESULT (STDMETHODCALLTYPE *GetNamespaces)(IOpcSig_t *, LPWSTR **, LPWSTR **, uint32_t *);
    HRESULT (STDMETHODCALLTYPE *GetSignatureId)(IOpcSig_t *, LPWSTR *);
    HRESULT (STDMETHODCALLTYPE *GetSignaturePartName)(IOpcSig_t *, IUnknown **);
    HRESULT (STDMETHODCALLTYPE *GetSignatureMethod)(IOpcSig_t *, LPWSTR *);
    HRESULT (STDMETHODCALLTYPE *GetCanonicalizationMethod)(IOpcSig_t *, DWORD *);
    HRESULT (STDMETHODCALLTYPE *GetSignatureValue)(IOpcSig_t *, uint8_t **, uint32_t *);
    HRESULT (STDMETHODCALLTYPE *GetSignaturePartReferenceEnumerator)(IOpcSig_t *, void **);
    HRESULT (STDMETHODCALLTYPE *GetSignatureRelationshipReferenceEnumerator)(IOpcSig_t *, void **);
    HRESULT (STDMETHODCALLTYPE *GetSigningTime)(IOpcSig_t *, LPWSTR *);
    HRESULT (STDMETHODCALLTYPE *GetTimeFormat)(IOpcSig_t *, DWORD *);
    HRESULT (STDMETHODCALLTYPE *GetPackageObjectReference)(IOpcSig_t *, void **);
    HRESULT (STDMETHODCALLTYPE *GetCertificateEnumerator)(IOpcSig_t *, void **);
    HRESULT (STDMETHODCALLTYPE *GetCustomReferenceEnumerator)(IOpcSig_t *, void **);
    HRESULT (STDMETHODCALLTYPE *GetCustomObjectEnumerator)(IOpcSig_t *, void **);
    HRESULT (STDMETHODCALLTYPE *GetSignatureXml)(IOpcSig_t *, uint8_t **, uint32_t *);
} IOpcSig_tVtbl;
struct IOpcSig_t { const IOpcSig_tVtbl *lpVtbl; };

typedef struct IOpcSigEnum_tVtbl {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(IOpcSigEnum_t *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(IOpcSigEnum_t *);
    ULONG   (STDMETHODCALLTYPE *Release)(IOpcSigEnum_t *);
    HRESULT (STDMETHODCALLTYPE *MoveNext)(IOpcSigEnum_t *, BOOL *);
    HRESULT (STDMETHODCALLTYPE *MovePrevious)(IOpcSigEnum_t *, BOOL *);
    HRESULT (STDMETHODCALLTYPE *GetCurrent)(IOpcSigEnum_t *, IOpcSig_t **);
    HRESULT (STDMETHODCALLTYPE *Clone)(IOpcSigEnum_t *, IOpcSigEnum_t **);
} IOpcSigEnum_tVtbl;
struct IOpcSigEnum_t { const IOpcSigEnum_tVtbl *lpVtbl; };

typedef struct IOpcSigOpts_tVtbl {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(IOpcSigOpts_t *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(IOpcSigOpts_t *);
    ULONG   (STDMETHODCALLTYPE *Release)(IOpcSigOpts_t *);
    HRESULT (STDMETHODCALLTYPE *GetSignatureId)(IOpcSigOpts_t *, LPWSTR *);
    HRESULT (STDMETHODCALLTYPE *SetSignatureId)(IOpcSigOpts_t *, LPCWSTR);
    HRESULT (STDMETHODCALLTYPE *GetSignatureMethod)(IOpcSigOpts_t *, LPWSTR *);
    HRESULT (STDMETHODCALLTYPE *SetSignatureMethod)(IOpcSigOpts_t *, LPCWSTR);
    HRESULT (STDMETHODCALLTYPE *GetDefaultDigestMethod)(IOpcSigOpts_t *, LPWSTR *);
    HRESULT (STDMETHODCALLTYPE *SetDefaultDigestMethod)(IOpcSigOpts_t *, LPCWSTR);
    HRESULT (STDMETHODCALLTYPE *GetCertificateEmbeddingOption)(IOpcSigOpts_t *, DWORD *);
    HRESULT (STDMETHODCALLTYPE *SetCertificateEmbeddingOption)(IOpcSigOpts_t *, DWORD);
    HRESULT (STDMETHODCALLTYPE *GetTimeFormat)(IOpcSigOpts_t *, DWORD *);
    HRESULT (STDMETHODCALLTYPE *SetTimeFormat)(IOpcSigOpts_t *, DWORD);
    HRESULT (STDMETHODCALLTYPE *GetSignaturePartReferenceSet)(IOpcSigOpts_t *, void **);
    HRESULT (STDMETHODCALLTYPE *GetSignatureRelationshipReferenceSet)(IOpcSigOpts_t *, void **);
    HRESULT (STDMETHODCALLTYPE *GetCustomObjectSet)(IOpcSigOpts_t *, void **);
    HRESULT (STDMETHODCALLTYPE *GetCustomReferenceSet)(IOpcSigOpts_t *, void **);
    HRESULT (STDMETHODCALLTYPE *GetCertificateSet)(IOpcSigOpts_t *, void **);
    HRESULT (STDMETHODCALLTYPE *GetSignaturePartName)(IOpcSigOpts_t *, IUnknown **);
    HRESULT (STDMETHODCALLTYPE *SetSignaturePartName)(IOpcSigOpts_t *, IUnknown *);
} IOpcSigOpts_tVtbl;
struct IOpcSigOpts_t { const IOpcSigOpts_tVtbl *lpVtbl; };

typedef struct IOpcDSM_tVtbl {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(IOpcDSM_t *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(IOpcDSM_t *);
    ULONG   (STDMETHODCALLTYPE *Release)(IOpcDSM_t *);
    HRESULT (STDMETHODCALLTYPE *GetSignatureOriginPartName)(IOpcDSM_t *, IUnknown **);
    HRESULT (STDMETHODCALLTYPE *SetSignatureOriginPartName)(IOpcDSM_t *, IUnknown *);
    HRESULT (STDMETHODCALLTYPE *GetSignatureEnumerator)(IOpcDSM_t *, IOpcSigEnum_t **);
    HRESULT (STDMETHODCALLTYPE *RemoveSignature)(IOpcDSM_t *, IUnknown *);
    HRESULT (STDMETHODCALLTYPE *CreateSigningOptions)(IOpcDSM_t *, IOpcSigOpts_t **);
    HRESULT (STDMETHODCALLTYPE *Validate)(IOpcDSM_t *, IOpcSig_t *, const void *, DWORD *);
    HRESULT (STDMETHODCALLTYPE *Sign)(IOpcDSM_t *, const void *, IOpcSigOpts_t *, IOpcSig_t **);
    HRESULT (STDMETHODCALLTYPE *ReplaceSignatureXml)(IOpcDSM_t *, IUnknown *, const uint8_t *, uint32_t, IOpcSig_t **);
} IOpcDSM_tVtbl;
struct IOpcDSM_t { const IOpcDSM_tVtbl *lpVtbl; };

static HRESULT STDMETHODCALLTYPE bad_sig_xml_w7(IOpcSig_t *This, uint8_t **xml, uint32_t *cnt)
{
    (void)This;
    if (xml) *xml = (uint8_t *)(uintptr_t)0x1000;
    if (cnt) *cnt = 32;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE bad_sig_ni_w7(void) { return E_NOTIMPL; }

static void test_opcservices(void)
{
    IOpcFac_t *fac = NULL;
    CHECK(CoCreateInstance(&kCLSID_OpcFactory, NULL, CLSCTX_INPROC_SERVER, &kIID_IOpcFactory, (void **)&fac) == S_OK && fac);
    if (!fac) return;

    /* OpcFileStream Revert + Clone (independent cursors) */
    WCHAR tmp_dir[MAX_PATH], tmp_file[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_dir);
    wsprintfW(tmp_file, L"%lsopc_w7_%lu.bin", tmp_dir, (unsigned long)GetCurrentProcessId());
    {
        IStream *ws = NULL;
        CHECK(fac->lpVtbl->CreateStreamOnFile(fac, tmp_file, 2 /* WRITE */, NULL, FILE_ATTRIBUTE_NORMAL, &ws) == S_OK && ws);
        if (ws) {
            const char *payload = "0123456789ABCDEFGHIJKLMNOPQRSTUV";
            ULONG wr = 0;
            CHECK(IStream_Write(ws, payload, 32, &wr) == S_OK && wr == 32);
            CHECK(IStream_Revert(ws) == S_OK);
            IStream_Release(ws);
        }
        IStream *rs = NULL;
        CHECK(fac->lpVtbl->CreateStreamOnFile(fac, tmp_file, 1 /* READ */, NULL, FILE_ATTRIBUTE_NORMAL, &rs) == S_OK && rs);
        if (rs) {
            CHECK(IStream_Revert(rs) == S_OK);
            LARGE_INTEGER off; off.QuadPart = 4;
            CHECK(IStream_Seek(rs, off, STREAM_SEEK_SET, NULL) == S_OK);
            IStream *cl = NULL;
            CHECK(IStream_Clone(rs, &cl) == S_OK && cl != NULL);
            char b1[5] = { 0 }, b2[5] = { 0 }, b3[5] = { 0 };
            ULONG rd = 0;
            CHECK(IStream_Read(rs, b1, 4, &rd) == S_OK && rd == 4 && strcmp(b1, "4567") == 0);
            if (cl) {
                off.QuadPart = 20;
                CHECK(IStream_Seek(cl, off, STREAM_SEEK_SET, NULL) == S_OK);
                CHECK(IStream_Read(cl, b2, 4, &rd) == S_OK && rd == 4 && strcmp(b2, "KLMN") == 0);
                IStream_Release(cl);
            }
            CHECK(IStream_Read(rs, b3, 4, &rd) == S_OK && rd == 4 && strcmp(b3, "89AB") == 0);
            IStream_Release(rs);
        }
        DeleteFileW(tmp_file);
    }

    /* PartContentStream::Revert + DigitalSignatureManager */
    IOpcPkg_t *pkg = NULL;
    CHECK(fac->lpVtbl->CreatePackage(fac, &pkg) == S_OK && pkg);
    IOpcPartSet_t *ps = NULL;
    CHECK(pkg->lpVtbl->GetPartSet(pkg, &ps) == S_OK && ps);
    IUnknown *part_uri = NULL;
    CHECK(fac->lpVtbl->CreatePartUri(fac, L"/doc.txt", &part_uri) == S_OK && part_uri);
    IOpcPart_t *part = NULL;
    CHECK(ps->lpVtbl->CreatePart(ps, part_uri, L"text/plain", 0, &part) == S_OK && part);
    IStream *pstm = NULL;
    CHECK(part->lpVtbl->GetContentStream(part, &pstm) == S_OK && pstm);
    CHECK(IStream_Revert(pstm) == S_OK);
    IStream_Release(pstm);
    part->lpVtbl->Release(part);
    IUnknown_Release(part_uri);
    ps->lpVtbl->Release(ps);

    IOpcDSM_t *dsm = NULL;
    CHECK(fac->lpVtbl->CreateDigitalSignatureManager(fac, pkg, &dsm) == S_OK && dsm);
    if (dsm) {
        IUnknown *orig_uri = (IUnknown *)1;
        CHECK(dsm->lpVtbl->GetSignatureOriginPartName(dsm, &orig_uri) == S_OK && orig_uri == NULL);
        IOpcSigOpts_t *opts = NULL;
        CHECK(dsm->lpVtbl->CreateSigningOptions(dsm, &opts) == S_OK && opts);
        CHECK(opts->lpVtbl->SetSignatureId(opts, L"idW7Sig") == S_OK);
        CHECK(opts->lpVtbl->SetSignatureMethod(opts, L"http://www.w3.org/2000/09/xmldsig#rsa-sha256") == S_OK);
        CHECK(opts->lpVtbl->SetDefaultDigestMethod(opts, L"http://www.w3.org/2001/04/xmlenc#sha256") == S_OK);
        IOpcSig_t *sig = NULL;
        DWORD dummy_cert[10] = { 1 };
        /* Win11 26100 (S150-RP-18): SetSignatureOriginPartName(NULL) -> S_OK; Sign(NULL cert) -> E_POINTER */
        CHECK(dsm->lpVtbl->SetSignatureOriginPartName(dsm, NULL) == S_OK);
        CHECK(dsm->lpVtbl->Sign(dsm, NULL, opts, &sig) == E_POINTER && sig == NULL);
        CHECK(dsm->lpVtbl->Sign(dsm, dummy_cert, opts, &sig) == S_OK && sig != NULL);
        opts->lpVtbl->Release(opts);
        if (sig) {
            LPWSTR sid = NULL, smeth = NULL;
            CHECK(sig->lpVtbl->GetSignatureId(sig, &sid) == S_OK && sid && wcscmp(sid, L"idW7Sig") == 0);
            CHECK(sig->lpVtbl->GetSignatureMethod(sig, &smeth) == S_OK && smeth && wcsstr(smeth, L"rsa-sha256") != NULL);
            CoTaskMemFree(sid);
            CoTaskMemFree(smeth);
            uint8_t *xml = NULL; uint32_t xlen = 0;
            CHECK(sig->lpVtbl->GetSignatureXml(sig, &xml, &xlen) == S_OK && xml && xlen > 20);
            CoTaskMemFree(xml);
            DWORD vres = 99;
            CHECK(dsm->lpVtbl->Validate(dsm, sig, NULL, &vres) == S_OK && vres == 0);

            /* Enumerator finds the signature */
            IOpcSigEnum_t *en = NULL;
            CHECK(dsm->lpVtbl->GetSignatureEnumerator(dsm, &en) == S_OK && en);
            BOOL has = FALSE;
            CHECK(en->lpVtbl->MoveNext(en, &has) == S_OK && has == TRUE);
            IOpcSig_t *cur = NULL;
            CHECK(en->lpVtbl->GetCurrent(en, &cur) == S_OK && cur != NULL);
            if (cur) cur->lpVtbl->Release(cur);
            en->lpVtbl->Release(en);

            /* ReplaceSignatureXml + RemoveSignature */
            IUnknown *sig_uri = NULL;
            CHECK(sig->lpVtbl->GetSignaturePartName(sig, &sig_uri) == S_OK && sig_uri != NULL);
            const char *new_xml = "<Signature Id=\"idReplaced\"><SignatureValue>AQID</SignatureValue></Signature>";
            IOpcSig_t *sig2 = NULL;
            CHECK(dsm->lpVtbl->ReplaceSignatureXml(dsm, sig_uri, (const uint8_t *)new_xml, (uint32_t)strlen(new_xml), &sig2) == S_OK && sig2);
            if (sig2) {
                LPWSTR sid2 = NULL;
                CHECK(sig2->lpVtbl->GetSignatureId(sig2, &sid2) == S_OK && sid2 && wcscmp(sid2, L"idReplaced") == 0);
                CoTaskMemFree(sid2);
                sig2->lpVtbl->Release(sig2);
            }
            CHECK(dsm->lpVtbl->RemoveSignature(dsm, sig_uri) == S_OK);
            IUnknown_Release(sig_uri);
            sig->lpVtbl->Release(sig);

            /* Enumerator now empty */
            en = NULL;
            CHECK(dsm->lpVtbl->GetSignatureEnumerator(dsm, &en) == S_OK && en);
            has = TRUE;
            CHECK(en->lpVtbl->MoveNext(en, &has) == S_OK && has == FALSE);
            en->lpVtbl->Release(en);

            /* R1 #14: Two default Sign() calls produce 2 distinct parts; re-signing same explicit URI does not duplicate rel */
            IOpcSigOpts_t *o2 = NULL;
            CHECK(dsm->lpVtbl->CreateSigningOptions(dsm, &o2) == S_OK && o2);
            CHECK(o2->lpVtbl->SetSignatureMethod(o2, L"http://www.w3.org/2000/09/xmldsig#rsa-sha256") == S_OK);
            CHECK(o2->lpVtbl->SetDefaultDigestMethod(o2, L"http://www.w3.org/2001/04/xmlenc#sha256") == S_OK);
            IOpcSig_t *sa = NULL, *sb = NULL, *sc = NULL;
            /* Package already has a signature origin part, so SetSignatureOriginPartName returns OPC_E_DS_SIGNATURE_ORIGIN_EXISTS */
            CHECK(dsm->lpVtbl->SetSignatureOriginPartName(dsm, NULL) == (HRESULT)0x80510054u);
            CHECK(o2->lpVtbl->SetSignatureId(o2, L"idA") == S_OK);
            CHECK(dsm->lpVtbl->Sign(dsm, dummy_cert, o2, &sa) == S_OK && sa);
            CHECK(o2->lpVtbl->SetSignatureId(o2, L"idB") == S_OK);
            CHECK(dsm->lpVtbl->Sign(dsm, dummy_cert, o2, &sb) == S_OK && sb);
            IUnknown *uri_a = NULL;
            CHECK(sa->lpVtbl->GetSignaturePartName(sa, &uri_a) == S_OK && uri_a);
            CHECK(o2->lpVtbl->SetSignaturePartName(o2, uri_a) == S_OK);
            CHECK(dsm->lpVtbl->Sign(dsm, dummy_cert, o2, &sc) == S_OK && sc);
            en = NULL; int sig_cnt = 0;
            CHECK(dsm->lpVtbl->GetSignatureEnumerator(dsm, &en) == S_OK && en);
            while (en->lpVtbl->MoveNext(en, &has) == S_OK && has) sig_cnt++;
            CHECK(sig_cnt == 2); /* no duplicate rel for uri_a */
            en->lpVtbl->Release(en);
            IUnknown_Release(uri_a);
            sa->lpVtbl->Release(sa);
            sb->lpVtbl->Release(sb);
            sc->lpVtbl->Release(sc);
            o2->lpVtbl->Release(o2);

            /* R1 #4: Validate with NULL GetSignatureXml slot -> E_INVALIDARG, and unreadable xml -> E_FAIL */
            {
                typedef struct BadSig { IOpcSig_t iface; } BadSig;
                IOpcSig_tVtbl bvt;
                memset(&bvt, 0, sizeof bvt);
                bvt.QueryInterface = (void *)bad_sig_ni_w7;
                bvt.AddRef = (void *)bad_sig_ni_w7;
                bvt.Release = (void *)bad_sig_ni_w7;
                BadSig bs = { { &bvt } };
                DWORD br = 99;
                CHECK(dsm->lpVtbl->Validate(dsm, &bs.iface, NULL, &br) == E_INVALIDARG);
                bvt.GetSignatureXml = bad_sig_xml_w7;
                CHECK(dsm->lpVtbl->Validate(dsm, &bs.iface, NULL, &br) == E_FAIL);
            }
        }
        dsm->lpVtbl->Release(dsm);
    }
    pkg->lpVtbl->Release(pkg);
    fac->lpVtbl->Release(fac);
}

/* ================================================================== 6. p3_com_sat.cpp (#63) */
static const GUID kCLSID_CorMetaDataDispenser = { 0xE5CB7A31, 0x7512, 0x11D2, { 0x89, 0xCE, 0x00, 0x80, 0xC7, 0x92, 0xE5, 0xD8 } };
static const GUID kIID_IMetaDataDispenserEx   = { 0x31BCFCE2, 0xDAFB, 0x11D2, { 0x9F, 0x81, 0x00, 0xC0, 0x4F, 0x79, 0xA0, 0xA3 } };
static const GUID kIID_IMetaDataImport        = { 0x7DAC8207, 0xD3AE, 0x4C75, { 0x9B, 0x67, 0x92, 0x80, 0x1A, 0x49, 0x7D, 0x44 } };
static const GUID kIID_IMetaDataTables        = { 0xD8F579AB, 0x402D, 0x4B8E, { 0x82, 0xD9, 0x5D, 0x63, 0xB1, 0x06, 0x5C, 0x68 } };
static const GUID kIID_IMetaDataAsmImport     = { 0xEE62470B, 0xE94B, 0x424E, { 0x9B, 0x7C, 0x2F, 0x00, 0xC9, 0x24, 0x9F, 0x93 } };

typedef struct IMDDisp_t IMDDisp_t;
typedef struct IMDDisp_tVtbl {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(IMDDisp_t *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(IMDDisp_t *);
    ULONG   (STDMETHODCALLTYPE *Release)(IMDDisp_t *);
    HRESULT (STDMETHODCALLTYPE *DefineScope)(IMDDisp_t *, REFIID, DWORD, REFIID, IUnknown **);
    HRESULT (STDMETHODCALLTYPE *OpenScope)(IMDDisp_t *, LPCWSTR, DWORD, REFIID, IUnknown **);
    HRESULT (STDMETHODCALLTYPE *OpenScopeOnMemory)(IMDDisp_t *, const void *, ULONG, DWORD, REFIID, IUnknown **);
    HRESULT (STDMETHODCALLTYPE *SetOption)(IMDDisp_t *, REFIID, const VARIANT *);
    HRESULT (STDMETHODCALLTYPE *GetOption)(IMDDisp_t *, REFIID, VARIANT *);
    HRESULT (STDMETHODCALLTYPE *OpenScopeOnITypeInfo)(IMDDisp_t *, ITypeInfo *, DWORD, REFIID, IUnknown **);
    HRESULT (STDMETHODCALLTYPE *GetCORSystemDirectory)(IMDDisp_t *, LPWSTR, DWORD, DWORD *);
    HRESULT (STDMETHODCALLTYPE *FindAssembly)(IMDDisp_t *, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, LPWSTR, ULONG, ULONG *);
    HRESULT (STDMETHODCALLTYPE *FindAssemblyModule)(IMDDisp_t *, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, LPWSTR, ULONG, ULONG *);
} IMDDisp_tVtbl;
struct IMDDisp_t { const IMDDisp_tVtbl *lpVtbl; };

typedef struct IMDTables_t IMDTables_t;
typedef struct IMDTables_tVtbl {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(IMDTables_t *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(IMDTables_t *);
    ULONG   (STDMETHODCALLTYPE *Release)(IMDTables_t *);
    HRESULT (STDMETHODCALLTYPE *GetStringHeapSize)(IMDTables_t *, ULONG *);
    HRESULT (STDMETHODCALLTYPE *GetBlobHeapSize)(IMDTables_t *, ULONG *);
    HRESULT (STDMETHODCALLTYPE *GetGuidHeapSize)(IMDTables_t *, ULONG *);
    HRESULT (STDMETHODCALLTYPE *GetUserStringHeapSize)(IMDTables_t *, ULONG *);
    HRESULT (STDMETHODCALLTYPE *GetNumTables)(IMDTables_t *, ULONG *);
    HRESULT (STDMETHODCALLTYPE *GetTableIndex)(IMDTables_t *, ULONG, ULONG *);
    HRESULT (STDMETHODCALLTYPE *GetTableInfo)(IMDTables_t *, ULONG, ULONG *, ULONG *, ULONG *, ULONG *, const char **);
    HRESULT (STDMETHODCALLTYPE *GetColumnInfo)(IMDTables_t *, ULONG, ULONG, ULONG *, ULONG *, ULONG *, const char **);
    HRESULT (STDMETHODCALLTYPE *GetCodedTokenInfo)(IMDTables_t *, ULONG, ULONG *, const ULONG **, const char **);
} IMDTables_tVtbl;
struct IMDTables_t { const IMDTables_tVtbl *lpVtbl; };

typedef struct IMDAsm_t IMDAsm_t;
typedef struct IMDAsm_tVtbl {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(IMDAsm_t *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(IMDAsm_t *);
    ULONG   (STDMETHODCALLTYPE *Release)(IMDAsm_t *);
    void *pad[9];
    HRESULT (STDMETHODCALLTYPE *GetAssemblyFromScope)(IMDAsm_t *, uint32_t *);
    void *pad2[3];
    HRESULT (STDMETHODCALLTYPE *FindAssembliesByName)(IMDAsm_t *, LPCWSTR, LPCWSTR, LPCWSTR, IUnknown **, ULONG, ULONG *);
} IMDAsm_tVtbl;
struct IMDAsm_t { const IMDAsm_tVtbl *lpVtbl; };

typedef struct IMDImp_t IMDImp_t;
typedef struct IMDImp_tVtbl {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(IMDImp_t *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(IMDImp_t *);
    ULONG   (STDMETHODCALLTYPE *Release)(IMDImp_t *);
    void    (STDMETHODCALLTYPE *CloseEnum)(IMDImp_t *, void *);
    HRESULT (STDMETHODCALLTYPE *CountEnum)(IMDImp_t *, void *, ULONG *);
    HRESULT (STDMETHODCALLTYPE *ResetEnum)(IMDImp_t *, void *, ULONG);
    HRESULT (STDMETHODCALLTYPE *EnumTypeDefs)(IMDImp_t *, void **, uint32_t *, ULONG, ULONG *);
    void *pad[3];
    HRESULT (STDMETHODCALLTYPE *GetScopeProps)(IMDImp_t *, LPWSTR, ULONG, ULONG *, GUID *);
} IMDImp_tVtbl;
struct IMDImp_t { const IMDImp_tVtbl *lpVtbl; };

/* Minimal ITypeInfo for OpenScopeOnITypeInfo */
typedef struct DummyTI { ITypeInfo iface; LONG refs; TYPEATTR ta; } DummyTI;
static HRESULT WINAPI dti_qi(ITypeInfo *This, REFIID riid, void **out) {
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_ITypeInfo)) { *out = This; InterlockedIncrement(&((DummyTI *)This)->refs); return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI dti_ar(ITypeInfo *This) { return (ULONG)InterlockedIncrement(&((DummyTI *)This)->refs); }
static ULONG WINAPI dti_rel(ITypeInfo *This) { return (ULONG)InterlockedDecrement(&((DummyTI *)This)->refs); }
static HRESULT WINAPI dti_getta(ITypeInfo *This, TYPEATTR **pp) { *pp = &((DummyTI *)This)->ta; return S_OK; }
static HRESULT WINAPI dti_getdoc(ITypeInfo *This, MEMBERID id, BSTR *name, BSTR *doc, DWORD *hc, BSTR *hf) {
    (void)This; (void)id;
    if (name) *name = SysAllocString(L"MyTypeW7");
    if (doc) *doc = NULL; if (hc) *hc = 0; if (hf) *hf = NULL;
    return S_OK;
}
static void WINAPI dti_relta(ITypeInfo *This, TYPEATTR *p) { (void)This; (void)p; }
static HRESULT WINAPI dti_ni(void) { return E_NOTIMPL; }
static ITypeInfoVtbl g_dti_vtbl = {
    dti_qi, dti_ar, dti_rel, dti_getta, (void *)dti_ni, (void *)dti_ni, (void *)dti_ni, (void *)dti_ni,
    (void *)dti_ni, (void *)dti_ni, (void *)dti_ni, (void *)dti_ni, dti_getdoc, (void *)dti_ni,
    (void *)dti_ni, (void *)dti_ni, (void *)dti_ni, (void *)dti_ni, (void *)dti_ni, dti_relta, (void *)dti_ni, (void *)dti_ni
};

static void test_p3_com_sat(void)
{
    HMODULE hm = LoadLibraryW(L"rometadata.dll");
    CHECK(hm != NULL);
    if (!hm) return;
    typedef HRESULT (WINAPI *pGetDisp_t)(REFCLSID, REFIID, void **);
    pGetDisp_t pGetDisp = (pGetDisp_t)GetProcAddress(hm, "MetaDataGetDispenser");
    CHECK(pGetDisp != NULL);
    IMDDisp_t *disp = NULL;
    CHECK(pGetDisp(&kCLSID_CorMetaDataDispenser, &kIID_IMetaDataDispenserEx, (void **)&disp) == S_OK && disp);

    /* Create temp appBase\sub\TitaniaProbeW7.dll */
    WCHAR tmp[MAX_PATH], app_base[MAX_PATH], sub_dir[MAX_PATH], dll_path[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    wsprintfW(app_base, L"%lsmd_w7_%lu", tmp, (unsigned long)GetCurrentProcessId());
    wsprintfW(sub_dir, L"%ls\\sub", app_base);
    wsprintfW(dll_path, L"%ls\\TitaniaProbeW7.dll", sub_dir);
    CreateDirectoryW(app_base, NULL);
    CreateDirectoryW(sub_dir, NULL);
    DWORD dll_sz = 0;
    BYTE *dll_bytes = build_clr_dll_bytes("TitaniaProbeW7", 2, 0, 0, 0, &dll_sz);
    CHECK(dll_bytes != NULL);
    HANDLE hf = CreateFileW(dll_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    DWORD wr = 0;
    CHECK(hf != INVALID_HANDLE_VALUE && WriteFile(hf, dll_bytes, dll_sz, &wr, NULL) && wr == dll_sz);
    if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);
    free(dll_bytes);

    /* IMetaDataTables::GetCodedTokenInfo */
    IMDTables_t *tbl = NULL;
    CHECK(disp->lpVtbl->OpenScope(disp, dll_path, 0, &kIID_IMetaDataTables, (IUnknown **)&tbl) == S_OK && tbl);
    if (tbl) {
        ULONG ctok = 0; const ULONG *toks = NULL; const char *name = NULL;
        CHECK(tbl->lpVtbl->GetCodedTokenInfo(tbl, 64, &ctok, &toks, &name) == S_OK);
        CHECK(ctok == 3 && toks && toks[0] == 0x02000000u && toks[1] == 0x01000000u && toks[2] == 0x1B000000u);
        CHECK(name && strcmp(name, "TypeDefOrRef") == 0);
        CHECK(tbl->lpVtbl->GetCodedTokenInfo(tbl, 0, &ctok, &toks, &name) == S_OK && ctok == 3);
        CHECK(tbl->lpVtbl->GetCodedTokenInfo(tbl, 74, &ctok, &toks, &name) == S_OK && ctok == 4 && strcmp(name, "CustomAttributeType") == 0);
        ctok = 3;
        CHECK(tbl->lpVtbl->GetCodedTokenInfo(tbl, 99, &ctok, &toks, &name) == E_INVALIDARG && ctok == 3);
        tbl->lpVtbl->Release(tbl);
    }
    /* S146-OPEN-12: rometadata GetCORSystemDirectory returns E_NOTIMPL on Win11 26100 */
    {
        WCHAR cdir[64]; DWORD cd_len = 0;
        CHECK(disp->lpVtbl->GetCORSystemDirectory(disp, cdir, 64, &cd_len) == E_NOTIMPL);
    }

    /* S150-RP-20: Win11 26100 rometadata.dll returns E_NOTIMPL for OpenScopeOnITypeInfo, FindAssembly, FindAssemblyModule */
    DummyTI dti;
    memset(&dti, 0, sizeof dti);
    dti.iface.lpVtbl = &g_dti_vtbl;
    dti.refs = 1;
    dti.ta.guid = kRecGuid;
    dti.ta.typekind = TKIND_RECORD;
    IMDImp_t *imp = NULL;
    CHECK(disp->lpVtbl->OpenScopeOnITypeInfo(disp, NULL, 0, &kIID_IMetaDataImport, (IUnknown **)&imp) == E_NOTIMPL);
    CHECK(disp->lpVtbl->OpenScopeOnITypeInfo(disp, &dti.iface, 0, &kIID_IMetaDataImport, (IUnknown **)&imp) == E_NOTIMPL && !imp);

    WCHAR found[MAX_PATH] = { 0 }; ULONG fcch = 0;
    CHECK(disp->lpVtbl->FindAssembly(disp, app_base, L"sub", NULL, L"TitaniaProbeW7", found, MAX_PATH, &fcch) == E_NOTIMPL);
    CHECK(disp->lpVtbl->FindAssemblyModule(disp, app_base, L"sub", NULL, L"TitaniaProbeW7", L"TitaniaProbeW7.dll", found, MAX_PATH, &fcch) == E_NOTIMPL);

    /* IMetaDataAssemblyImport::FindAssembliesByName */
    IMDAsm_t *asmi = NULL;
    CHECK(disp->lpVtbl->OpenScope(disp, dll_path, 0, &kIID_IMetaDataAsmImport, (IUnknown **)&asmi) == S_OK && asmi);
    if (asmi) {
        IUnknown *arr[2] = { NULL, NULL }; ULONG cnt = 0;
        /* R1 #9: i386 cMax * sizeof(void*) overflow check -> E_POINTER */
        CHECK(asmi->lpVtbl->FindAssembliesByName(asmi, app_base, L"sub", L"TitaniaProbeW7", arr, 0x40000001u, &cnt) == E_POINTER);
        CHECK(asmi->lpVtbl->FindAssembliesByName(asmi, app_base, L"sub", L"TitaniaProbeW7", arr, 2, &cnt) == S_OK);
        CHECK(cnt == 1 && arr[0] != NULL);
        if (arr[0]) {
            IMDAsm_t *a2 = NULL;
            CHECK(IUnknown_QueryInterface(arr[0], &kIID_IMetaDataAsmImport, (void **)&a2) == S_OK && a2 != NULL);
            if (a2) {
                uint32_t mda = 0;
                CHECK(a2->lpVtbl->GetAssemblyFromScope(a2, &mda) == S_OK && mda != 0);
                a2->lpVtbl->Release(a2);
            }
            IUnknown_Release(arr[0]);
        }
        asmi->lpVtbl->Release(asmi);
    }

    disp->lpVtbl->Release(disp);
    DeleteFileW(dll_path);
    RemoveDirectoryW(sub_dir);
    RemoveDirectoryW(app_base);
}

/* ================================================================== 7. ole32_storage.cpp (#64) */
static void test_ole32_storage(void)
{
    WCHAR tmp[MAX_PATH], stg_path[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    wsprintfW(stg_path, L"%lsstg_w7_%lu.doc", tmp, (unsigned long)GetCurrentProcessId());
    IStorage *stg = NULL;
    CHECK(StgCreateDocfile(stg_path, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE | STGM_TRANSACTED, 0, &stg) == S_OK && stg);
    if (stg) {
        IStream *s1 = NULL, *s2 = NULL;
        CHECK(IStorage_CreateStream(stg, L"s1", STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &s1) == S_OK && s1);
        ULONG wr = 0;
        CHECK(IStream_Write(s1, "abc", 3, &wr) == S_OK && wr == 3);
        CHECK(IStorage_Commit(stg, STGC_DEFAULT) == S_OK);
        /* Live stream Revert() -> S_OK */
        CHECK(IStream_Revert(s1) == S_OK);

        /* Uncommitted stream in transacted storage -> after parent Revert(), stream Revert() returns STG_E_REVERTED */
        CHECK(IStorage_CreateStream(stg, L"s2", STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &s2) == S_OK && s2);
        CHECK(IStorage_Revert(stg) == S_OK);
        CHECK(IStream_Revert(s2) == STG_E_REVERTED);
        IStream_Release(s2);
        IStream_Release(s1);
        IStorage_Release(stg);
    }
    DeleteFileW(stg_path);
}

/* ================================================================== 8. oleclip.cpp (#66 + S146-OPEN-4) */
typedef struct ClipOwnerW7 {
    IDataObject iface;
    LONG refs;
    HRESULT set_hr;
    int set_calls;
} ClipOwnerW7;

static HRESULT WINAPI co_qi(IDataObject *This, REFIID iid, void **out) {
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IDataObject)) { *out = This; InterlockedIncrement(&((ClipOwnerW7 *)This)->refs); return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI co_ar(IDataObject *This) { return (ULONG)InterlockedIncrement(&((ClipOwnerW7 *)This)->refs); }
static ULONG WINAPI co_rel(IDataObject *This) { return (ULONG)InterlockedDecrement(&((ClipOwnerW7 *)This)->refs); }
static HRESULT WINAPI co_gd(IDataObject *This, FORMATETC *f, STGMEDIUM *m) { (void)This; (void)f; (void)m; return DV_E_FORMATETC; }
static HRESULT WINAPI co_gdh(IDataObject *This, FORMATETC *f, STGMEDIUM *m) { (void)This; (void)f; (void)m; return E_NOTIMPL; }
static HRESULT WINAPI co_qgd(IDataObject *This, FORMATETC *f) { (void)This; (void)f; return DV_E_FORMATETC; }
static HRESULT WINAPI co_gcf(IDataObject *This, FORMATETC *in, FORMATETC *out) { (void)This; (void)in; (void)out; return DATA_S_SAMEFORMATETC; }
static HRESULT WINAPI co_sd(IDataObject *This, FORMATETC *f, STGMEDIUM *m, BOOL rel) {
    ClipOwnerW7 *o = (ClipOwnerW7 *)This;
    (void)f;
    o->set_calls++;
    if (SUCCEEDED(o->set_hr) && rel && m) ReleaseStgMedium(m);
    return o->set_hr;
}
static HRESULT WINAPI co_ef(IDataObject *This, DWORD dir, IEnumFORMATETC **out) { (void)This; (void)dir; if (out) *out = NULL; return E_NOTIMPL; }
static HRESULT WINAPI co_da(IDataObject *This, FORMATETC *f, DWORD a, IAdviseSink *s, DWORD *c) { (void)This; (void)f; (void)a; (void)s; (void)c; return OLE_E_ADVISENOTSUPPORTED; }
static HRESULT WINAPI co_du(IDataObject *This, DWORD c) { (void)This; (void)c; return OLE_E_ADVISENOTSUPPORTED; }
static HRESULT WINAPI co_ea(IDataObject *This, IEnumSTATDATA **o) { (void)This; if (o) *o = NULL; return OLE_E_ADVISENOTSUPPORTED; }
static IDataObjectVtbl g_co_vtbl = { co_qi, co_ar, co_rel, co_gd, co_gdh, co_qgd, co_gcf, co_sd, co_ef, co_da, co_du, co_ea };

static void test_oleclip(void)
{
    /* S146-OPEN-4: owner whose EnumFormatEtc & SetData return E_NOTIMPL -> SetData propagates E_NOTIMPL without polluting clipboard */
    ClipOwnerW7 rej = { { &g_co_vtbl }, 1, E_NOTIMPL, 0 };
    CHECK(OleSetClipboard(&rej.iface) == E_NOTIMPL);
    IDataObject *clip = NULL;
    CHECK(OleGetClipboard(&clip) == S_OK && clip);
    if (clip) {
        IEnumFORMATETC *en = (IEnumFORMATETC *)1;
        CHECK(IDataObject_EnumFormatEtc(clip, DATADIR_SET, &en) == E_NOTIMPL && en == NULL);

        FORMATETC ft = { CF_UNICODETEXT, NULL, DVASPECT_CONTENT, -1, TYMED_HGLOBAL };
        HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, 16);
        wcscpy((WCHAR *)GlobalLock(hg), L"nope"); GlobalUnlock(hg);
        STGMEDIUM mt; memset(&mt, 0, sizeof mt);
        mt.tymed = TYMED_HGLOBAL; mt.hGlobal = hg;
        CHECK(IDataObject_SetData(clip, &ft, &mt, FALSE) == E_NOTIMPL);
        CHECK(IDataObject_SetData(clip, &ft, &mt, TRUE) == E_NOTIMPL);
        CHECK(rej.set_calls == 2);
        /* Clipboard must NOT have been polluted */
        STGMEDIUM mgdh; memset(&mgdh, 0, sizeof mgdh);
        mgdh.tymed = TYMED_HGLOBAL; mgdh.hGlobal = GlobalAlloc(GMEM_MOVEABLE, 64);
        CHECK(IDataObject_GetDataHere(clip, &ft, &mgdh) == DV_E_FORMATETC);
        GlobalFree(mgdh.hGlobal);
        GlobalFree(hg);
        IDataObject_Release(clip);
        clip = NULL;
    }

    /* Live owner accepting SetData -> SetData(fRelease=FALSE) duplicates IStream/GDI/ENHMF cleanly */
    ClipOwnerW7 acc = { { &g_co_vtbl }, 1, S_OK, 0 };
    CHECK(OleSetClipboard(&acc.iface) == E_NOTIMPL);
    CHECK(OleGetClipboard(&clip) == S_OK && clip);
    if (!clip) return;

    /* SetData(fRelease=FALSE) with TYMED_ISTREAM */
    CLIPFORMAT cf_s = (CLIPFORMAT)RegisterClipboardFormatW(L"TitaniaW7ClipStream");
    IStream *stm = NULL;
    CHECK(CreateStreamOnHGlobal(NULL, TRUE, &stm) == S_OK && stm);
    if (stm) {
        ULONG wr = 0;
        CHECK(IStream_Write(stm, "ClipStmW7", 9, &wr) == S_OK);
        FORMATETC f = { cf_s, NULL, DVASPECT_CONTENT, -1, TYMED_ISTREAM };
        STGMEDIUM m; memset(&m, 0, sizeof m);
        m.tymed = TYMED_ISTREAM; m.pstm = stm;
        CHECK(IDataObject_SetData(clip, &f, &m, FALSE) == S_OK);
        /* Caller still owns stm and can read it */
        LARGE_INTEGER z = { 0 };
        CHECK(IStream_Seek(stm, z, STREAM_SEEK_SET, NULL) == S_OK);
        char b[16] = { 0 }; ULONG rd = 0;
        CHECK(IStream_Read(stm, b, 9, &rd) == S_OK && rd == 9 && strcmp(b, "ClipStmW7") == 0);
        IStream_Release(stm);

        FORMATETC fg = { cf_s, NULL, DVASPECT_CONTENT, -1, TYMED_HGLOBAL };
        STGMEDIUM mg; memset(&mg, 0, sizeof mg);
        CHECK(IDataObject_GetData(clip, &fg, &mg) == S_OK);
        if (mg.tymed == TYMED_HGLOBAL && mg.hGlobal) {
            void *p = GlobalLock(mg.hGlobal);
            CHECK(p && memcmp(p, "ClipStmW7", 9) == 0);
            GlobalUnlock(mg.hGlobal);
            ReleaseStgMedium(&mg);
        }
    }

    /* SetData(fRelease=FALSE) with TYMED_GDI (HBITMAP) */
    HDC hdc = GetDC(NULL);
    HBITMAP hbm = CreateCompatibleBitmap(hdc, 8, 8);
    ReleaseDC(NULL, hdc);
    CHECK(hbm != NULL);
    if (hbm) {
        FORMATETC f = { CF_BITMAP, NULL, DVASPECT_CONTENT, -1, TYMED_GDI };
        STGMEDIUM m; memset(&m, 0, sizeof m);
        m.tymed = TYMED_GDI; m.hBitmap = hbm;
        CHECK(IDataObject_SetData(clip, &f, &m, FALSE) == S_OK);
        BITMAP bm; memset(&bm, 0, sizeof bm);
        CHECK(GetObjectW(hbm, sizeof bm, &bm) > 0 && bm.bmWidth == 8);
        DeleteObject(hbm);

        STGMEDIUM mg; memset(&mg, 0, sizeof mg);
        CHECK(IDataObject_GetData(clip, &f, &mg) == S_OK && mg.tymed == TYMED_GDI && mg.hBitmap != NULL);
        if (mg.hBitmap) ReleaseStgMedium(&mg);
    }

    /* SetData(fRelease=FALSE) with TYMED_ENHMF */
    HDC mdc = CreateEnhMetaFileW(NULL, NULL, NULL, NULL);
    if (mdc) {
        Rectangle(mdc, 0, 0, 10, 10);
        HENHMETAFILE hemf = CloseEnhMetaFile(mdc);
        CHECK(hemf != NULL);
        if (hemf) {
            FORMATETC f = { CF_ENHMETAFILE, NULL, DVASPECT_CONTENT, -1, TYMED_ENHMF };
            STGMEDIUM m; memset(&m, 0, sizeof m);
            m.tymed = TYMED_ENHMF; m.hEnhMetaFile = hemf;
            CHECK(IDataObject_SetData(clip, &f, &m, FALSE) == S_OK);
            CHECK(GetEnhMetaFileBits(hemf, 0, NULL) > 0);
            DeleteEnhMetaFile(hemf);

            STGMEDIUM mg; memset(&mg, 0, sizeof mg);
            CHECK(IDataObject_GetData(clip, &f, &mg) == S_OK && mg.tymed == TYMED_ENHMF && mg.hEnhMetaFile != NULL);
            if (mg.hEnhMetaFile) ReleaseStgMedium(&mg);
        }
    }

    IDataObject_Release(clip);
    OleSetClipboard(NULL);
    CHECK(rej.refs == 1 && acc.refs == 1);
}

/* ================================================================== 9. oledrag.cpp (#67) */
typedef int (WINAPI *inject_drag_t)(int op, HWND win, int x, int y, const char *items, DWORD actions, char *mime_out);

static HRESULT WINAPI fail_stm_read_w7(IStream *s, void *pv, ULONG cb, ULONG *pcb)
{
    (void)s; (void)pv; (void)cb;
    if (pcb) *pcb = 0;
    return E_FAIL;
}
static HRESULT WINAPI fail_stm_seek_w7(IStream *s, LARGE_INTEGER m, DWORD o, ULARGE_INTEGER *np)
{
    (void)s; (void)m; (void)o; (void)np;
    return E_NOTIMPL;
}
static ULONG WINAPI fail_stm_ar_w7(IStream *s) { (void)s; return 1; }
static HRESULT WINAPI fail_stm_qi_w7(IStream *s, REFIID r, void **o) { (void)s; (void)r; if (o) *o = NULL; return E_NOINTERFACE; }

typedef struct DragTargetW7 {
    IDropTarget iface;
    LONG refs;
    int ran;
} DragTargetW7;

static HRESULT WINAPI dt_qi(IDropTarget *This, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IDropTarget)) {
        *out = This; InterlockedIncrement(&((DragTargetW7 *)This)->refs); return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI dt_ar(IDropTarget *This) { return (ULONG)InterlockedIncrement(&((DragTargetW7 *)This)->refs); }
static ULONG WINAPI dt_rel(IDropTarget *This) { return (ULONG)InterlockedDecrement(&((DragTargetW7 *)This)->refs); }
static HRESULT WINAPI dt_enter(IDropTarget *This, IDataObject *d, DWORD keys, POINTL pt, DWORD *eff)
{
    (void)keys; (void)pt;
    DragTargetW7 *dt = (DragTargetW7 *)This;
    dt->ran++;

    /* GetDataHere -> TYMED_HGLOBAL */
    FORMATETC f = { CF_UNICODETEXT, NULL, DVASPECT_CONTENT, -1, TYMED_HGLOBAL };
    STGMEDIUM m; memset(&m, 0, sizeof m);
    m.tymed = TYMED_HGLOBAL;
    m.hGlobal = GlobalAlloc(GMEM_MOVEABLE, 128);
    CHECK(IDataObject_GetDataHere(d, &f, &m) == S_OK);
    WCHAR *ws = (WCHAR *)GlobalLock(m.hGlobal);
    CHECK(ws && wcscmp(ws, L"HelloDragW7") == 0);
    GlobalUnlock(m.hGlobal);
    GlobalFree(m.hGlobal);

    /* GetDataHere -> too small HGLOBAL -> STG_E_MEDIUMFULL */
    m.hGlobal = GlobalAlloc(GMEM_MOVEABLE, 2);
    CHECK(IDataObject_GetDataHere(d, &f, &m) == STG_E_MEDIUMFULL);
    GlobalFree(m.hGlobal);

    /* GetDataHere -> TYMED_ISTREAM */
    FORMATETC fs = { CF_UNICODETEXT, NULL, DVASPECT_CONTENT, -1, TYMED_ISTREAM };
    IStream *dst = NULL;
    CHECK(CreateStreamOnHGlobal(NULL, TRUE, &dst) == S_OK && dst);
    memset(&m, 0, sizeof m);
    m.tymed = TYMED_ISTREAM; m.pstm = dst;
    CHECK(IDataObject_GetDataHere(d, &fs, &m) == S_OK);
    LARGE_INTEGER z = { 0 };
    CHECK(IStream_Seek(dst, z, STREAM_SEEK_SET, NULL) == S_OK);
    WCHAR wbuf[32] = { 0 }; ULONG rd = 0;
    CHECK(IStream_Read(dst, wbuf, sizeof wbuf, &rd) == S_OK && wcscmp(wbuf, L"HelloDragW7") == 0);
    IStream_Release(dst);

    /* SetData(fRelease=FALSE) for DragImageBits */
    CLIPFORMAT cf_dib = (CLIPFORMAT)RegisterClipboardFormatW(L"DragImageBits");
    CLIPFORMAT cf_dd  = (CLIPFORMAT)RegisterClipboardFormatW(L"DropDescription");
    FORMATETC fdib = { cf_dib, NULL, DVASPECT_CONTENT, -1, TYMED_HGLOBAL };
    HGLOBAL hg1 = GlobalAlloc(GMEM_MOVEABLE, 8);
    memcpy(GlobalLock(hg1), "IMG_BITS", 8); GlobalUnlock(hg1);
    memset(&m, 0, sizeof m); m.tymed = TYMED_HGLOBAL; m.hGlobal = hg1;
    CHECK(IDataObject_SetData(d, &fdib, &m, FALSE) == S_OK);
    /* Caller still owns hg1 */
    CHECK(GlobalSize(hg1) >= 8);
    GlobalFree(hg1);

    /* SetData(fRelease=TRUE) for DropDescription */
    FORMATETC fdd = { cf_dd, NULL, DVASPECT_CONTENT, -1, TYMED_HGLOBAL };
    HGLOBAL hg2 = GlobalAlloc(GMEM_MOVEABLE, 8);
    memcpy(GlobalLock(hg2), "DRP_DESC", 8); GlobalUnlock(hg2);
    memset(&m, 0, sizeof m); m.tymed = TYMED_HGLOBAL; m.hGlobal = hg2;
    CHECK(IDataObject_SetData(d, &fdd, &m, TRUE) == S_OK);

    /* QueryGetData & GetData return stored entries */
    CHECK(IDataObject_QueryGetData(d, &fdib) == S_OK);
    CHECK(IDataObject_QueryGetData(d, &fdd) == S_OK);
    memset(&m, 0, sizeof m);
    CHECK(IDataObject_GetData(d, &fdib, &m) == S_OK && m.tymed == TYMED_HGLOBAL && m.hGlobal);
    if (m.hGlobal) {
        CHECK(memcmp(GlobalLock(m.hGlobal), "IMG_BITS", 8) == 0);
        GlobalUnlock(m.hGlobal);
        ReleaseStgMedium(&m);
    }
    memset(&m, 0, sizeof m);
    CHECK(IDataObject_GetData(d, &fdd, &m) == S_OK && m.tymed == TYMED_HGLOBAL && m.hGlobal);
    if (m.hGlobal) {
        CHECK(memcmp(GlobalLock(m.hGlobal), "DRP_DESC", 8) == 0);
        GlobalUnlock(m.hGlobal);
        ReleaseStgMedium(&m);
    }

    /* EnumFormatEtc(DATADIR_SET), EnumFormatEtc(DATADIR_GET), invalid dir */
    IEnumFORMATETC *en_set = NULL, *en_get = NULL, *en_bad = NULL;
    CHECK(IDataObject_EnumFormatEtc(d, DATADIR_SET, &en_set) == S_OK && en_set);
    int found_dib = 0, found_dd = 0;
    if (en_set) {
        FORMATETC fx; ULONG got = 0;
        while (IEnumFORMATETC_Next(en_set, 1, &fx, &got) == S_OK && got == 1) {
            if (fx.cfFormat == cf_dib) found_dib++;
            if (fx.cfFormat == cf_dd) found_dd++;
        }
        IEnumFORMATETC_Release(en_set);
    }
    CHECK(found_dib == 1 && found_dd == 1);

    CHECK(IDataObject_EnumFormatEtc(d, DATADIR_GET, &en_get) == S_OK && en_get);
    int found_txt = 0, found_dib_g = 0;
    if (en_get) {
        FORMATETC fx; ULONG got = 0;
        while (IEnumFORMATETC_Next(en_get, 1, &fx, &got) == S_OK && got == 1) {
            if (fx.cfFormat == CF_UNICODETEXT) found_txt++;
            if (fx.cfFormat == cf_dib) found_dib_g++;
        }
        IEnumFORMATETC_Release(en_get);
    }
    CHECK(found_txt >= 1 && found_dib_g == 1);
    CHECK(IDataObject_EnumFormatEtc(d, 99, &en_bad) == E_INVALIDARG);

    /* R1 #13: SetData with failing IStream::Read must fail cleanly (not S_OK) */
    {
        typedef struct FailStm { IStream iface; } FailStm;
        IStreamVtbl fvt;
        memset(&fvt, 0, sizeof fvt);
        fvt.QueryInterface = fail_stm_qi_w7;
        fvt.AddRef = fail_stm_ar_w7;
        fvt.Release = fail_stm_ar_w7;
        fvt.Read = fail_stm_read_w7;
        fvt.Seek = fail_stm_seek_w7;
        FailStm fs_bad = { { &fvt } };
        CLIPFORMAT cf_fail = (CLIPFORMAT)RegisterClipboardFormatW(L"TitaniaW7FailStm");
        FORMATETC ff = { cf_fail, NULL, DVASPECT_CONTENT, -1, TYMED_ISTREAM };
        STGMEDIUM mf; memset(&mf, 0, sizeof mf);
        mf.tymed = TYMED_ISTREAM; mf.pstm = &fs_bad.iface;
        CHECK(FAILED(IDataObject_SetData(d, &ff, &mf, FALSE)));
    }

    *eff = DROPEFFECT_COPY;
    return S_OK;
}
static HRESULT WINAPI dt_over(IDropTarget *This, DWORD keys, POINTL pt, DWORD *eff) { (void)This; (void)keys; (void)pt; *eff = DROPEFFECT_COPY; return S_OK; }
static HRESULT WINAPI dt_leave(IDropTarget *This) { (void)This; return S_OK; }
static HRESULT WINAPI dt_drop(IDropTarget *This, IDataObject *d, DWORD keys, POINTL pt, DWORD *eff) { (void)This; (void)d; (void)keys; (void)pt; *eff = DROPEFFECT_COPY; return S_OK; }
static IDropTargetVtbl g_dt_vtbl = { dt_qi, dt_ar, dt_rel, dt_enter, dt_over, dt_leave, dt_drop };

static void test_oledrag(void)
{
    inject_drag_t inject = (inject_drag_t)GetProcAddress(GetModuleHandleW(L"ole32.dll"), "TitaniaInjectDrag");
    CHECK(inject != NULL || !test_hooks_on());
    if (!inject || inject(4, NULL, 0, 0, NULL, 0, NULL) == -2) {
        CHECK(!test_hooks_on());
        return;
    }
    WNDCLASSW wc; memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = DefWindowProcW;
    wc.lpszClassName = L"DragW7Class";
    RegisterClassW(&wc);
    HWND win = CreateWindowExW(0, L"DragW7Class", L"w7", WS_POPUP | WS_VISIBLE, 100, 100, 200, 200, NULL, NULL, NULL, NULL);
    CHECK(win != NULL);
    DragTargetW7 dt = { { &g_dt_vtbl }, 1, 0 };
    CHECK(RegisterDragDrop(win, &dt.iface) == S_OK);
    static const char items[] = "text/plain;charset=utf-8\0HelloDragW7\0";
    CHECK(inject(0, win, 50, 50, items, DROPEFFECT_COPY, NULL) == 1);
    MSG msg;
    while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) { TranslateMessage(&msg); DispatchMessageW(&msg); }
    CHECK(dt.ran == 1);
    inject(2, win, 0, 0, NULL, 0, NULL);
    while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) { TranslateMessage(&msg); DispatchMessageW(&msg); }
    CHECK(RevokeDragDrop(win) == S_OK);
    DestroyWindow(win);
}

int main(void)
{
    PVOID vh = AddVectoredExceptionHandler(1, test_veh);
    CHECK(OleInitialize(NULL) == S_OK);

    test_usrmarshal();
    test_fusion();
    test_hlink();
    test_mlang();
    test_opcservices();
    test_p3_com_sat();
    test_ole32_storage();
    test_oleclip();
    test_oledrag();

    OleUninitialize();
    if (vh) RemoveVectoredExceptionHandler(vh);

    if (!fails) printf("TEST_STUBS_P2_W7_1440 OK\n");
    return fails ? 1 : 0;
}
