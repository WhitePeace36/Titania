/*
 * oleaut32: IRecordInfo (GetRecordInfoFromTypeInfo, GetRecordInfoFromGuids): a record (UDT) of a type library,
 * as VT_RECORD VARIANTs, SAFEARRAYs of records and ITypeInfo::Invoke's [out, retval] UDTs carry it.
 *
 * The fields come from the TKIND_RECORD's VARDESCs (aliases followed, enums VT_I4, interfaces VT_UNKNOWN /
 * VT_DISPATCH, nested records with their own IRecordInfo). Records own their BSTRs, interfaces, VARIANTs,
 * SAFEARRAYs and nested records: RecordClear frees them (and nulls them), RecordCopy clears the destination and
 * deep-copies. RecordCreate memory is CoTaskMemAlloc'ed (VariantClear frees a VT_RECORD's data with
 * CoTaskMemFree after RecordClear, as Windows). IsMatchingType compares the GUIDs only (Windows: same GUID with
 * other fields matches, other GUIDs do not). Fixed arrays and pointers inside a record are plain bytes.
 */
#include "oaidl.h"
#include "util/com_alloc.h"
#include "util/com_box.h"
#include "util/com_slots.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/oleaut_decl.h"
#include "util/unwind_undo.h"
#include <algorithm>
#include <atomic>
#include <string>
#include <unordered_map>
#include <vector>

namespace {
template <class F> F fn(const char *dll, const char *n) { return (F)tt_builtin_lookup(dll, n); }
enum { TKIND_ENUM, TKIND_RECORD, TKIND_MODULE, TKIND_INTERFACE, TKIND_DISPATCH, TKIND_COCLASS, TKIND_ALIAS, TKIND_UNION };
enum { VAR_PERINSTANCE, VAR_STATIC, VAR_CONST, VAR_DISPATCH };
constexpr WORD TYPEFLAG_FDISPATCHABLE = 0x1000, INVOKE_PROPERTYPUT = 4, INVOKE_PROPERTYPUTREF = 8;
constexpr int MAX_NEST = 16;
TT_GUID(IID_IRecordInfo, 0x0000002F, 0, 0, 0xC0, 0, 0, 0, 0, 0, 0, 0x46);

void *task_alloc(size_t n) { return tt_CoTaskMemAlloc(n); }
void task_free(void *p) { if (p) tt_CoTaskMemFree(p); }
BSTR bstr_copy(BSTR s)
{
    if (!s) return nullptr;
    return tt_SysAllocStringByteLen((const char *)s, tt_SysStringByteLen(s));
}
HRESULT sa_copy(void *sa, void **out) { return fn<HRESULT (WINAPI *)(void *, void **)>("oleaut32", "SafeArrayCopy")(sa, out); }
void sa_destroy(void *sa) { if (sa) fn<HRESULT (WINAPI *)(void *)>("oleaut32", "SafeArrayDestroy")(sa); }

UINT vt_size(VARTYPE vt)
{
    if (vt & VT_ARRAY) return sizeof(void *);
    switch (vt) {
    case VT_I1: case VT_UI1: return 1;
    case VT_I2: case VT_UI2: case VT_BOOL: return 2;
    case VT_I4: case VT_UI4: case VT_INT: case VT_UINT: case VT_R4: case VT_ERROR: case VT_HRESULT: return 4;
    case VT_I8: case VT_UI8: case VT_R8: case VT_CY: case VT_DATE: return 8;
    case VT_BSTR: case VT_UNKNOWN: case VT_DISPATCH: case VT_PTR: case VT_LPSTR: case VT_LPWSTR:
    case VT_INT_PTR: case VT_UINT_PTR: return sizeof(void *);
    case VT_VARIANT: return sizeof(VARIANT);
    case VT_DECIMAL: return sizeof(DECIMAL_);
    }
    return 0;
}

class RecordInfo final : public IRecordInfo {
public:
    struct Field { std::basic_string<WCHAR> name; ULONG off, size; VARTYPE vt; IRecordInfo *sub; };
    std::atomic<LONG> ref{1};
    ITypeInfo *ti = nullptr;
    GUID guid{};
    BSTR name = nullptr;
    ULONG size = 0;
    std::vector<Field> fields;

    ~RecordInfo()
    {
        for (Field &f : fields) tt::com_release_safe(f.sub);
        tt_SysFreeString(name);
        tt::com_release_safe(ti);
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        *out = nullptr;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_POINTER;
        if (*piid == IID_IUnknown || *piid == IID_IRecordInfo) { AddRef(); *out = this; return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)++ref; }
    ULONG WINAPI Release() override { LONG r = --ref; if (!r) delete this; return (ULONG)r; }

    HRESULT WINAPI RecordInit(void *p) override
    {
        if (!p) return E_INVALIDARG;
        memset(p, 0, size);
        return S_OK;
    }
    static void clear_field(const Field &f, uint8_t *p)
    {
        if (f.vt & VT_ARRAY) { sa_destroy(*(void **)p); *(void **)p = nullptr; return; }
        switch (f.vt) {
        case VT_BSTR: tt_SysFreeString(*(BSTR *)p); *(BSTR *)p = nullptr; break;
        case VT_UNKNOWN: case VT_DISPATCH: {
            tt::IUnknown *u = *(tt::IUnknown **)p;
            *(void **)p = nullptr;
            if (u && tt_probe_com_iface(u, 3, true)) { tt::AppCall app; u->Release(); }
            break;
        }
        case VT_VARIANT: tt_VariantClear((VARIANT *)p); break;
        case VT_RECORD: { tt::AppCall app; f.sub->RecordClear(p); } break;
        }
    }
    HRESULT WINAPI RecordClear(void *p) override
    {
        if (!p) return E_INVALIDARG;
        for (const Field &f : fields) clear_field(f, (uint8_t *)p + f.off);
        return S_OK;
    }
    static void zero_owned_field(const Field &f, uint8_t *d)
    {
        if (f.vt & VT_ARRAY) { *(void **)d = nullptr; return; }
        switch (f.vt) {
        case VT_BSTR: case VT_UNKNOWN: case VT_DISPATCH: *(void **)d = nullptr; break;
        case VT_VARIANT: tt_VariantInit((VARIANT *)d); break;
        case VT_RECORD: memset(d, 0, f.size); break;
        }
    }
    /* a deep copy of field f from s over d (d has owned fields zeroed) */
    static HRESULT copy_field(const Field &f, const uint8_t *s, uint8_t *d)
    {
        if (f.vt & VT_ARRAY) {
            *(void **)d = nullptr;
            return *(void *const *)s ? sa_copy(*(void *const *)s, (void **)d) : S_OK;
        }
        switch (f.vt) {
        case VT_BSTR: if (*(BSTR const *)s && !(*(BSTR *)d = bstr_copy(*(BSTR const *)s))) return E_OUTOFMEMORY; break;
        case VT_UNKNOWN: case VT_DISPATCH: {
            tt::IUnknown *u = *(tt::IUnknown *const *)s;
            *(void **)d = nullptr;
            if (u) {
                if (!tt_probe_com_iface(u, 3, true)) return E_INVALIDARG;
                { tt::AppCall app; u->AddRef(); }
                *(void **)d = u;
            }
            break;
        }
        case VT_VARIANT: tt_VariantInit((VARIANT *)d); return tt_VariantCopy((VARIANT *)d, (const VARIANT *)s);
        case VT_RECORD: memset(d, 0, f.size); { tt::AppCall app; return f.sub->RecordCopy(const_cast<uint8_t *>(s), d); }
        }
        return S_OK;
    }
    HRESULT WINAPI RecordCopy(void *src, void *dst) override
    {
        if (!src || !dst) return E_INVALIDARG;
        if (src == dst) return S_OK;
        RecordClear(dst);
        memcpy(dst, src, size);
        /* Zero every owned pointer/subrecord before any AppCall so SEH unwind never leaves dst aliasing src */
        for (const Field &f : fields) zero_owned_field(f, (uint8_t *)dst + f.off);
        HRESULT res = S_OK;
        for (const Field &f : fields) {
            HRESULT hr = copy_field(f, (const uint8_t *)src + f.off, (uint8_t *)dst + f.off);
            if (hr < 0) { res = hr; break; }
        }
        return res;
    }
    HRESULT WINAPI GetGuid(GUID *g) override { if (!g) return E_INVALIDARG; *g = guid; return S_OK; }
    HRESULT WINAPI GetName(BSTR *n) override
    {
        if (!n) return E_INVALIDARG;
        *n = name ? tt_SysAllocString(name) : nullptr;
        return name && !*n ? E_OUTOFMEMORY : S_OK;
    }
    HRESULT WINAPI GetSize(ULONG *n) override { if (!n) return E_INVALIDARG; *n = size; return S_OK; }
    HRESULT WINAPI GetTypeInfo(ITypeInfo **out) override
    {
        if (!out) return E_INVALIDARG;
        if (!tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        if (!tt::com_addref_safe(ti)) { *out = nullptr; return E_FAIL; }
        *out = ti;
        return S_OK;
    }
    const Field *find(const WCHAR *n) const
    {
        if (!n) return nullptr;
        for (const Field &f : fields) if (f.name == n) return &f;
        return nullptr;
    }
    HRESULT WINAPI GetField(void *data, const WCHAR *n, VARIANT *v) override
    {
        if (!data || !n || !v) return E_INVALIDARG;
        const Field *f = find(n);
        if (!f) return DISP_E_UNKNOWNNAME;
        HRESULT hr = tt_VariantClear(v);
        if (hr < 0) return hr;
        const uint8_t *p = (const uint8_t *)data + f->off;
        if (f->vt == VT_VARIANT) return tt_VariantCopy(v, (const VARIANT *)p);
        if (f->vt == VT_RECORD) {
            void *r = nullptr;
            { tt::AppCall app; hr = f->sub->RecordCreateCopy(const_cast<uint8_t *>(p), &r); }
            if (hr < 0) return hr;
            { tt::AppCall app; f->sub->AddRef(); }
            v->rec.pvRecord = r; v->rec.pRecInfo = (tt::IUnknown *)f->sub; v->vt = VT_RECORD;
            return S_OK;
        }
        if (f->vt == VT_PTR || f->vt == VT_CARRAY || f->vt == VT_LPSTR || f->vt == VT_LPWSTR) return DISP_E_BADVARTYPE;
        VARIANT t; tt_VariantInit(&t);
        if (f->vt == VT_DECIMAL) memcpy(&t, p, sizeof(DECIMAL_));   /* the DECIMAL is the whole VARIANT (vt in wReserved) */
        else {   /* review 164 F1: the rest fit the union after vt (a 16-byte DECIMAL there overran i386's 16-byte VARIANT) */
            if (f->size > sizeof(VARIANT) - offsetof(VARIANT, llVal)) return DISP_E_BADVARTYPE;
            memcpy(&t.llVal, p, f->size);
            if ((hr = copy_field(*f, p, (uint8_t *)&t.llVal)) < 0) return hr;
        }
        t.vt = f->vt;
        *v = t;
        return S_OK;
    }
    HRESULT WINAPI GetFieldNoCopy(void *data, const WCHAR *n, VARIANT *v, void **carray) override
    {
        if (!data || !n || !v || !carray) return E_INVALIDARG;
        const Field *f = find(n);
        if (!f) return DISP_E_UNKNOWNNAME;
        HRESULT hr = tt_VariantClear(v);
        if (hr < 0) return hr;
        uint8_t *p = (uint8_t *)data + f->off;
        *carray = nullptr;
        if (f->vt == VT_RECORD) {   /* the nested record in place */
            v->rec.pvRecord = p; v->rec.pRecInfo = (tt::IUnknown *)f->sub; v->vt = VT_RECORD | VT_BYREF;
            return S_OK;
        }
        if (f->vt == VT_CARRAY) { *carray = p; v->byref = p; v->vt = VT_CARRAY | VT_BYREF; return S_OK; }
        if (f->vt == VT_PTR) return DISP_E_BADVARTYPE;
        v->byref = p; v->vt = (VARTYPE)(f->vt | VT_BYREF);
        return S_OK;
    }
    /* field f = v: a copy (PutField) or v's own data (PutFieldNoCopy; v of the field's type is moved) */
    HRESULT put(ULONG flags, void *data, const WCHAR *n, VARIANT *v, bool copy)
    {
        if (!data || !n || !v) return E_INVALIDARG;
        if (!(flags & (INVOKE_PROPERTYPUT | INVOKE_PROPERTYPUTREF))) return E_INVALIDARG;
        const Field *f = find(n);
        if (!f) return DISP_E_UNKNOWNNAME;
        uint8_t *p = (uint8_t *)data + f->off;
        VARIANT byref_snap;
        const VARIANT *src = v;
        if (v->vt == (VT_VARIANT | VT_BYREF) && v->pvarVal) {
            if (!tt_peek_copy(&byref_snap, v->pvarVal, sizeof(byref_snap))) return E_INVALIDARG;
            src = &byref_snap;
        }
        HRESULT hr;
        if (f->vt == VT_VARIANT) {
            if (!copy) { tt_VariantClear((VARIANT *)p); *(VARIANT *)p = *src; return S_OK; }
            VARIANT t; tt_VariantInit(&t);
            if ((hr = tt_VariantCopyInd(&t, src)) < 0) return hr;
            tt_VariantClear((VARIANT *)p); *(VARIANT *)p = t;
            return S_OK;
        }
        if (f->vt == VT_RECORD) {
            if ((src->vt & ~VT_BYREF) != VT_RECORD || !src->rec.pvRecord) return DISP_E_TYPEMISMATCH;
            RecordInfo *sub = (RecordInfo *)f->sub;
            if (!tt_record_fits((IRecordInfo *)src->rec.pRecInfo, sub->ti, sub)) return DISP_E_TYPEMISMATCH;   /* review 164 F4 */
            return f->sub->RecordCopy(src->rec.pvRecord, p);
        }
        if (f->vt == VT_PTR || f->vt == VT_CARRAY || f->vt == VT_LPSTR || f->vt == VT_LPWSTR) return DISP_E_BADVARTYPE;
        if (f->vt != VT_DECIMAL && f->size > sizeof(VARIANT) - offsetof(VARIANT, llVal)) return DISP_E_BADVARTYPE;
        VARIANT t; tt_VariantInit(&t);
        bool moved = !copy && src == v && v->vt == f->vt;
        if (moved) t = *v;
        else if (src->vt == f->vt && (f->vt & VT_ARRAY)) { if ((hr = sa_copy(src->parray, (void **)&t.parray)) < 0) return hr; t.vt = f->vt; }
        else if ((hr = tt_VariantChangeType(&t, src, 0, f->vt)) < 0) return hr;
        clear_field(*f, p);
        if (f->vt == VT_DECIMAL) { DECIMAL_ d = t.decVal; d.wReserved = 0; memcpy(p, &d, sizeof d); }
        else memcpy(p, &t.llVal, f->size);
        if (moved) { v->vt = VT_EMPTY; }   /* the field owns the data now */
        return S_OK;
    }
    HRESULT WINAPI PutField(ULONG flags, void *data, const WCHAR *n, VARIANT *v) override { return put(flags, data, n, v, true); }
    HRESULT WINAPI PutFieldNoCopy(ULONG flags, void *data, const WCHAR *n, VARIANT *v) override { return put(flags, data, n, v, false); }
    HRESULT WINAPI GetFieldNames(ULONG *count, BSTR *names) override
    {
        if (!count) return E_INVALIDARG;
        if (!names) { *count = (ULONG)fields.size(); return S_OK; }
        ULONG n = *count < fields.size() ? *count : (ULONG)fields.size();
        for (ULONG i = 0; i < n; i++) {
            if ((names[i] = tt_SysAllocString(fields[i].name.c_str()))) continue;
            while (i) { tt_SysFreeString(names[--i]); names[i] = NULL; }   /* no silent hole on OOM */
            return E_OUTOFMEMORY;
        }
        *count = n;
        return S_OK;
    }
    BOOL WINAPI IsMatchingType(IRecordInfo *o) override
    {
        if (!o || !tt_probe_com_slots(o, { 6 }, false)) return FALSE;
        GUID g{};
        HRESULT hr;
        { tt::AppCall app; hr = o->GetGuid(&g); }
        return hr >= 0 && g == guid;
    }
    void *WINAPI RecordCreate() override
    {
        void *p = task_alloc(size ? size : 1);
        if (p) memset(p, 0, size ? size : 1);
        return p;
    }
    HRESULT WINAPI RecordCreateCopy(void *src, void **out) override
    {
        if (!src || !out) return E_INVALIDARG;
        *out = RecordCreate();
        if (!*out) return E_OUTOFMEMORY;
        HRESULT hr = RecordCopy(src, *out);
        if (hr < 0) { RecordDestroy(*out); *out = nullptr; }
        return hr;
    }
    HRESULT WINAPI RecordDestroy(void *p) override
    {
        if (!p) return S_OK;
        HRESULT hr = RecordClear(p);
        task_free(p);
        return hr;
    }
};

/* one GetRecordInfoFromTypeInfo (review 164 F3): the records built so far, shared by every field of their type (a
 * DAG of k fields of the next type cost k^depth objects), and the fields made in all, bounded */
struct Build {
    std::unordered_map<ITypeInfo *, IRecordInfo *> done;
    struct HeldAttr { ITypeInfo *ti; TYPEATTR *a; };
    struct HeldVar { ITypeInfo *ti; VARDESC *vd; };
    std::vector<HeldAttr> attrs;
    std::vector<HeldVar> vars;
    std::vector<IRecordInfo *> subs;
    std::vector<RecordInfo *> recs;
    std::vector<ITypeInfo *> refs;
    size_t fields = 0;
    ~Build()
    {
        while (!vars.empty()) {
            HeldVar x = vars.back(); vars.pop_back();
            if (tt_probe_com_slots(x.ti, { 21 }, false)) { tt::AppCall app; x.ti->ReleaseVarDesc(x.vd); }
        }
        while (!attrs.empty()) {
            HeldAttr x = attrs.back(); attrs.pop_back();
            if (tt_probe_com_slots(x.ti, { 19 }, false)) { tt::AppCall app; x.ti->ReleaseTypeAttr(x.a); }
        }
        while (!subs.empty()) { auto *s = subs.back(); subs.pop_back(); tt::com_release_safe(s); }
        while (!recs.empty()) { auto *r = recs.back(); recs.pop_back(); r->Release(); }
        while (!refs.empty()) { auto *t = refs.back(); refs.pop_back(); tt::com_release_safe(t); }
        for (auto &d : done) d.second->Release();
    }
};
constexpr size_t MAX_FIELDS = 1u << 20;
HRESULT make(Build &b, ITypeInfo *ti, IRecordInfo **out, int depth);
/* the vt a field of type td is stored as; *sub: a nested record's IRecordInfo (sub null: only the vt and size, for
 * array elements, so a hostile library's records of arrays of themselves cost one level each) */
HRESULT field_vt(Build &b, ITypeInfo *owner, const TYPEDESC &td, VARTYPE *vt, ULONG *sz, IRecordInfo **sub, int depth)
{
    if (depth > MAX_NEST) return TYPE_E_CANTLOADLIBRARY;
    if (td.vt == VT_SAFEARRAY) { *vt = VT_ARRAY | VT_VARIANT; *sz = sizeof(void *);   /* the array carries its own type */
        if (!td.lptdesc || !tt_mem_readable(td.lptdesc, sizeof(TYPEDESC))) return TYPE_E_CANTLOADLIBRARY;
        VARTYPE e; ULONG es;
        if (field_vt(b, owner, *td.lptdesc, &e, &es, nullptr, depth + 1) >= 0 && !(e & VT_ARRAY) && e != VT_PTR && e != VT_CARRAY) *vt = (VARTYPE)(VT_ARRAY | e);
        return S_OK; }
    if (td.vt == VT_CARRAY) {
        const ARRAYDESC *a = td.lpadesc;
        if (!a || !tt_mem_readable(a, sizeof(ARRAYDESC))) return TYPE_E_CANTLOADLIBRARY;
        USHORT cdims = a->cDims;
        if (cdims > 64) return TYPE_E_CANTLOADLIBRARY;
        if (cdims > 1 && !tt_mem_readable(a, offsetof(ARRAYDESC, rgbounds) + (size_t)cdims * sizeof(SAFEARRAYBOUND)))
            return TYPE_E_CANTLOADLIBRARY;
        VARTYPE e; ULONG es;
        HRESULT hr = field_vt(b, owner, a->tdescElem, &e, &es, nullptr, depth + 1);
        if (hr < 0) return hr;
        uint64_t n = es;
        for (USHORT i = 0; i < cdims; i++) {
            ULONG ce = a->rgbounds[i].cElements;
            if (ce == 0) { n = 0; break; }
            if (n > 0x7FFFFFFFull / ce) return TYPE_E_CANTLOADLIBRARY;
            n *= ce;
        }
        if (n > 0x7FFFFFFF) return TYPE_E_CANTLOADLIBRARY;
        *vt = VT_CARRAY; *sz = (ULONG)n;
        return S_OK;
    }
    if (td.vt != VT_USERDEFINED) {
        *vt = td.vt == VT_INT ? (VARTYPE)VT_I4 : td.vt == VT_UINT ? (VARTYPE)VT_UI4 : td.vt == VT_HRESULT ? (VARTYPE)VT_ERROR : td.vt;
        *sz = vt_size(*vt);
        return *sz ? S_OK : DISP_E_BADVARTYPE;
    }
    if (!tt_probe_com_slots(owner, { 14 }, false)) return E_INVALIDARG;
    ITypeInfo *ref = nullptr;
    HRESULT hr;
    { tt::AppCall app; hr = owner->GetRefTypeInfo(td.hreftype, &ref); }
    if (hr < 0 || !ref) return hr < 0 ? hr : TYPE_E_CANTLOADLIBRARY;
    b.refs.push_back(ref);
    if (!tt_probe_com_slots(ref, { 3, 19 })) { b.refs.pop_back(); tt::com_release_safe(ref); return E_INVALIDARG; }
    TYPEATTR *a = nullptr;
    { tt::AppCall app; hr = ref->GetTypeAttr(&a); }
    if (hr < 0 || !a) { b.refs.pop_back(); tt::com_release_safe(ref); return hr < 0 ? hr : E_FAIL; }
    b.attrs.push_back({ ref, a });
    if (!tt_mem_readable(a, sizeof(TYPEATTR))) {
        b.attrs.pop_back(); { tt::AppCall app; ref->ReleaseTypeAttr(a); }
        b.refs.pop_back(); tt::com_release_safe(ref);
        return E_POINTER;
    }
    switch (a->typekind) {
    case TKIND_ALIAS: hr = field_vt(b, ref, a->tdescAlias, vt, sz, sub, depth + 1); break;
    case TKIND_ENUM: *vt = VT_I4; *sz = 4; break;
    case TKIND_INTERFACE: *vt = (a->wTypeFlags & TYPEFLAG_FDISPATCHABLE) ? VT_DISPATCH : VT_UNKNOWN; *sz = sizeof(void *); break;
    case TKIND_DISPATCH: *vt = VT_DISPATCH; *sz = sizeof(void *); break;
    case TKIND_COCLASS: *vt = VT_UNKNOWN; *sz = sizeof(void *); break;
    case TKIND_RECORD:
        if (!sub) { *vt = VT_RECORD; *sz = a->cbSizeInstance; }
        else if ((hr = make(b, ref, sub, depth + 1)) >= 0) {
            if (*sub) b.subs.push_back(*sub);
            *vt = VT_RECORD;
            { tt::AppCall app; (*sub)->GetSize(sz); }
        }
        break;
    case TKIND_UNION: *vt = VT_CARRAY; *sz = a->cbSizeInstance; break;   /* plain bytes */
    default: hr = DISP_E_BADVARTYPE; break;
    }
    b.attrs.pop_back();
    { tt::AppCall app; ref->ReleaseTypeAttr(a); }
    b.refs.pop_back();
    tt::com_release_safe(ref);
    return hr;
}
bool owned(VARTYPE vt) { return (vt & VT_ARRAY) || vt == VT_BSTR || vt == VT_UNKNOWN || vt == VT_DISPATCH || vt == VT_VARIANT || vt == VT_RECORD; }
/* review 164 F7: a field RecordClear frees or releases must not share bytes with another field (MIDL never emits that;
 * a hostile library's BSTR over an I4 would free whatever integer the program stores) */
bool overlaps(std::vector<RecordInfo::Field> fs)
{
    std::sort(fs.begin(), fs.end(), [](const RecordInfo::Field &x, const RecordInfo::Field &y) { return x.off < y.off; });
    uint64_t end = 0, owned_end = 0;
    for (const RecordInfo::Field &f : fs) {
        if (!f.size) continue;
        bool o = owned(f.vt);
        if (f.off < owned_end || (o && f.off < end)) return true;
        uint64_t e = (uint64_t)f.off + f.size;
        if (e > end) end = e;
        if (o && e > owned_end) owned_end = e;
    }
    return false;
}
HRESULT make(Build &b, ITypeInfo *ti, IRecordInfo **out, int depth)
{
    *out = nullptr;
    if (depth > MAX_NEST) return TYPE_E_CANTLOADLIBRARY;
    if (auto d = b.done.find(ti); d != b.done.end()) { d->second->AddRef(); *out = d->second; return S_OK; }
    if (!tt_probe_com_slots(ti, { 3, 19 })) return E_INVALIDARG;
    TYPEATTR *a = nullptr;
    HRESULT hr;
    { tt::AppCall app; hr = ti->GetTypeAttr(&a); }
    if (hr < 0 || !a) return hr < 0 ? hr : E_FAIL;
    b.attrs.push_back({ ti, a });
    if (!tt_mem_readable(a, sizeof(TYPEATTR))) { b.attrs.pop_back(); { tt::AppCall app; ti->ReleaseTypeAttr(a); } return E_POINTER; }
    if (a->typekind == TKIND_ALIAS && a->tdescAlias.vt == VT_USERDEFINED) {   /* typedef struct tagX X: the record */
        HREFTYPE href = a->tdescAlias.hreftype;
        b.attrs.pop_back();
        { tt::AppCall app; ti->ReleaseTypeAttr(a); }
        if (!tt_probe_com_slots(ti, { 14 }, false)) return E_INVALIDARG;
        ITypeInfo *ref = nullptr;
        { tt::AppCall app; hr = ti->GetRefTypeInfo(href, &ref); }
        if (hr < 0 || !ref) return hr < 0 ? hr : TYPE_E_CANTLOADLIBRARY;
        b.refs.push_back(ref);
        hr = make(b, ref, out, depth + 1);
        b.refs.pop_back();
        tt::com_release_safe(ref);
        return hr;
    }
    if (a->typekind != TKIND_RECORD) { b.attrs.pop_back(); { tt::AppCall app; ti->ReleaseTypeAttr(a); } return E_INVALIDARG; }
    RecordInfo *r = new (std::nothrow) RecordInfo;
    if (!r) { b.attrs.pop_back(); { tt::AppCall app; ti->ReleaseTypeAttr(a); } return E_OUTOFMEMORY; }
    b.recs.push_back(r);
    r->guid = a->guid; r->size = a->cbSizeInstance;
    WORD nvars = a->cVars;
    b.attrs.pop_back();
    { tt::AppCall app; ti->ReleaseTypeAttr(a); }
    { tt::AppCall app; ti->AddRef(); }
    r->ti = ti;
    if ((b.fields += nvars) > MAX_FIELDS) { b.recs.pop_back(); r->Release(); return TYPE_E_CANTLOADLIBRARY; }
    if (tt_probe_com_slots(ti, { 12 }, false)) {
        BSTR doc_name = nullptr;
        HRESULT dhr;
        { tt::AppCall app; dhr = ti->GetDocumentation(-1 /* MEMBERID_NIL */, &doc_name, nullptr, nullptr, nullptr); }
        if (dhr >= 0) r->name = doc_name;
    }
    if (nvars && !tt_probe_com_slots(ti, { 6, 21 }, false)) { b.recs.pop_back(); r->Release(); return E_INVALIDARG; }
    bool has_names = tt_probe_com_slots(ti, { 7 }, false);
    for (WORD i = 0; i < nvars && hr >= 0; i++) {
        VARDESC *vd = nullptr;
        { tt::AppCall app; hr = ti->GetVarDesc(i, &vd); }
        if (hr < 0 || !vd) { if (hr >= 0) hr = E_FAIL; break; }
        b.vars.push_back({ ti, vd });
        if (!tt_mem_readable(vd, sizeof(VARDESC))) { b.vars.pop_back(); { tt::AppCall app; ti->ReleaseVarDesc(vd); } hr = E_POINTER; break; }
        if (vd->varkind == VAR_PERINSTANCE) {
            RecordInfo::Field f{};
            f.off = vd->oInst;
            hr = field_vt(b, ti, vd->elemdescVar.tdesc, &f.vt, &f.size, &f.sub, depth);
            if (hr >= 0 && (f.off > r->size || f.size > r->size - f.off)) hr = TYPE_E_CANTLOADLIBRARY;   /* inside the record */
            BSTR nm = nullptr; UINT got = 0;
            HRESULT nhr = E_FAIL;
            if (hr >= 0 && has_names) { tt::AppCall app; nhr = ti->GetNames(vd->memid, &nm, 1, &got); }
            if (hr >= 0 && nhr >= 0 && got && nm) { f.name = nm; tt_SysFreeString(nm); }
            if (f.sub) b.subs.pop_back();
            if (hr >= 0) r->fields.push_back(f); else tt::com_release_safe(f.sub);
        }
        b.vars.pop_back();
        { tt::AppCall app; ti->ReleaseVarDesc(vd); }
    }
    if (hr >= 0 && overlaps(r->fields)) hr = TYPE_E_CANTLOADLIBRARY;
    b.recs.pop_back();
    if (hr < 0) { r->Release(); return hr; }
    r->AddRef(); b.done.emplace(ti, r);
    *out = r;
    return S_OK;
}
}

extern "C" WINAPI HRESULT tt_GetRecordInfoFromTypeInfo(ITypeInfo *ti, IRecordInfo **out)
{
    if (!ti || !out) return E_INVALIDARG;
    if (!tt_mem_writable(out, sizeof(*out))) return E_POINTER;
    *out = nullptr;
    Build *b = new (std::nothrow) Build();
    if (!b) return E_OUTOFMEMORY;
    tt::UnwindUndo b_undo(static_cast<void *>(b), [](void *p) { delete static_cast<Build *>(p); });
    HRESULT hr = make(*b, ti, out, 0);
    b_undo.end();
    delete b;
    return hr;
}
/* review 164 F4: a record src may stand for one of type dti (dri: that type's IRecordInfo, if any): Windows'
 * IsMatchingType compares the GUIDs only, so records without one (GUID_NULL) all match; here the record must be at
 * least as large and of the same GUID, or for GUID_NULL of the same type (object) */
bool tt_record_fits(IRecordInfo *src, ITypeInfo *dti, IRecordInfo *dri)
{
    if (!src || !dti) return false;
    if (src == dri) return true;
    if (!tt_probe_com_slots(dti, { 3, 19 })) return false;
    TYPEATTR *a = nullptr;
    HRESULT hr;
    { tt::AppCall app; hr = dti->GetTypeAttr(&a); }
    if (hr < 0 || !a) return false;
    bool ok_a = tt_mem_readable(a, sizeof(TYPEATTR));
    GUID g{};
    ULONG need = 0;
    if (ok_a) { g = a->guid; need = a->cbSizeInstance; }
    { tt::AppCall app; dti->ReleaseTypeAttr(a); }
    if (!ok_a) return false;
    if (!tt_probe_com_slots(src, { 8 })) return false;
    ULONG have = 0;
    { tt::AppCall app; hr = src->GetSize(&have); }
    if (hr < 0 || have < need) return false;
    if (!(g == GUID{})) {
        if (!tt_probe_com_slots(src, { 6 })) return false;
        GUID sg{};
        { tt::AppCall app; hr = src->GetGuid(&sg); }
        return hr >= 0 && sg == g;
    }
    if (!tt_probe_com_slots(src, { 9 })) return false;
    ITypeInfo *sti = nullptr;
    { tt::AppCall app; hr = src->GetTypeInfo(&sti); }
    if (hr < 0 || !sti) return false;
    bool same = sti == dti;
    tt::com_release_safe(sti);
    return same;
}
static WINAPI HRESULT tt_GetRecordInfoFromGuids(const GUID *lib, ULONG major, ULONG minor, LCID lcid, const GUID *type, IRecordInfo **out)
{
    if (!out) return E_INVALIDARG;
    *out = nullptr;
    if (!lib || !type) return E_INVALIDARG;
    ITypeLib *tl = nullptr;
    HRESULT hr = fn<HRESULT (WINAPI *)(const GUID &, WORD, WORD, LCID, ITypeLib **)>("oleaut32", "LoadRegTypeLib")(*lib, (WORD)major, (WORD)minor, lcid, &tl);
    if (hr < 0) return hr;
    ITypeInfo *ti = nullptr;
    hr = tl->GetTypeInfoOfGuid(*type, &ti);
    tl->Release();
    if (hr < 0) return hr;
    hr = tt_GetRecordInfoFromTypeInfo(ti, out);
    ti->Release();
    return hr;
}

TT_EXPORTS("oleaut32", oleaut32_record, TT_X(GetRecordInfoFromTypeInfo), TT_X(GetRecordInfoFromGuids))
