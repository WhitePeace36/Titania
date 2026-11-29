/*
 * The wire marshallers MIDL-generated code calls for types it cannot marshal itself
 * ([wire_marshal]/[user_marshal]): <type>_UserSize/_UserMarshal/_UserUnmarshal/_UserFree.
 *   oleaut32: BSTR, VARIANT, LPSAFEARRAY (MS-OAUT wire formats: FLAGGED_WORD_BLOB, wireVARIANT,
 *             wireSAFEARRAY)
 *   ole32:    HWND/HMENU/HACCEL/HBRUSH/HDC/HICON (RemotableHandle), HGLOBAL, HBITMAP, HPALETTE,
 *             CLIPFORMAT, interface pointers (WdtpInterfacePointer_*, an OBJREF from CoMarshalInterface)
 * The first argument is a USER_MARSHAL_CB whose first ULONG holds the flags: the low word is the
 * MSHCTX (in-process data passes handles, remote data carries contents), the high word the NDR data
 * representation. Bad wire data raises an exception, as on Windows (continuable).
 */
#include "oleauto.h"
#include "istream.h"

namespace {
constexpr DWORD WDT_INPROC_CALL = 0x48746457, WDT_REMOTE_CALL = 0x52746457, WDT_INPROC64_CALL = 0x50746457;
constexpr DWORD MSHCTX_DIFFERENTMACHINE = 2, MSHCTX_INPROC = 3;
constexpr DWORD RPC_S_INVALID_TAG = 1733, RPC_S_INVALID_BOUND = 1734, RPC_X_BAD_STUB_DATA = 1783, RPC_X_NO_MEMORY = 1764 + 0,
                RPC_S_CANNOT_SUPPORT = 1764;
constexpr DWORD DV_E_CLIPFORMAT_ = 0x8004006A;

void raise(DWORD code)
{
    ((void (WINAPI *)(DWORD, DWORD, DWORD, const ULONG_PTR *))tt_builtin_lookup("kernel32", "RaiseException"))(code, 0, 0, nullptr);
}
template <class F> F api(const char *dll, const char *n) { return (F)tt_builtin_lookup(dll, n); }
DWORD ctx_of(const ULONG *flags) { return *flags & 0xFFFF; }
ULONG align_len(ULONG n, ULONG a) { return (n + a) & ~a; }
unsigned char *align_ptr(unsigned char *p, ULONG a) { return (unsigned char *)(((ULONG_PTR)p + a) & ~(ULONG_PTR)a); }
template <class T> void put(unsigned char *&p, T v) { memcpy(p, &v, sizeof v); p += sizeof v; }
template <class T> T get(unsigned char *&p) { T v; memcpy(&v, p, sizeof v); p += sizeof v; return v; }
}   /* namespace */

/* ================================================================== interface pointers */

typedef HRESULT (WINAPI *marshal_t)(IStream_ *, const GUID &, tt::IUnknown *, DWORD, void *, DWORD);
typedef HRESULT (WINAPI *unmarshal_t)(IStream_ *, const GUID &, void **);
typedef HRESULT (WINAPI *sizemax_t)(ULONG *, const GUID &, tt::IUnknown *, DWORD, void *, DWORD);

extern "C" WINAPI ULONG tt_WdtpInterfacePointer_UserSize(ULONG *flags, ULONG real_flags, ULONG start, tt::IUnknown *unk, const GUID &iid)
{
    (void)flags;
    ULONG n = 0;
    if (!unk || api<sizemax_t>("ole32", "CoGetMarshalSizeMax")(&n, iid, unk, real_flags & 0xFFFF, nullptr, 0) < 0) return start;
    return align_len(start, 3) + 8 + n;
}
extern "C" WINAPI unsigned char *tt_WdtpInterfacePointer_UserMarshal(ULONG *flags, ULONG real_flags, unsigned char *buf, tt::IUnknown *unk, const GUID &iid)
{
    (void)flags;
    IStream_ *st = tt_create_memory_stream();
    if (api<marshal_t>("ole32", "CoMarshalInterface")(st, iid, unk, real_flags & 0xFFFF, nullptr, 0 /* MSHLFLAGS_NORMAL */) < 0) { st->Release(); return buf; }
    uint64_t size = 0;
    st->Seek(0, 1, &size);
    st->Seek(0, 0, nullptr);
    buf = align_ptr(buf, 3);
    put<DWORD>(buf, (DWORD)size);   /* MInterfacePointer: ulCntData, then the conformant byte array */
    put<DWORD>(buf, (DWORD)size);
    ULONG got = 0;
    st->Read(buf, (ULONG)size, &got);
    st->Release();
    return buf + size;
}
extern "C" WINAPI unsigned char *tt_WdtpInterfacePointer_UserUnmarshal(ULONG *flags, unsigned char *buf, tt::IUnknown **unk, const GUID &iid)
{
    (void)flags;
    buf = align_ptr(buf, 3);
    DWORD size = get<DWORD>(buf);
    if (get<DWORD>(buf) != size) { raise(RPC_X_BAD_STUB_DATA); return buf; }
    IStream_ *st = tt_create_memory_stream();
    ULONG put_n = 0;
    st->Write(buf, size, &put_n);
    st->Seek(0, 0, nullptr);
    tt::IUnknown *old = *unk, *got = nullptr;
    HRESULT hr = api<unmarshal_t>("ole32", "CoUnmarshalInterface")(st, iid, (void **)&got);
    st->Release();
    if (hr < 0) { raise((DWORD)hr); return buf + size; }
    *unk = got;
    if (old) old->Release();
    return buf + size;
}
extern "C" WINAPI void tt_WdtpInterfacePointer_UserFree(tt::IUnknown *unk) { if (unk) unk->Release(); }

/* ================================================================== BSTR */

typedef BSTR (WINAPI *bstr_bytelen_t)(const char *, UINT);
typedef UINT (WINAPI *bytelen_t)(BSTR);
static UINT bstr_bytes(BSTR b) { return b ? api<bytelen_t>("oleaut32", "SysStringByteLen")(b) : 0; }

extern "C" WINAPI ULONG tt_BSTR_UserSize(ULONG *flags, ULONG start, BSTR *s)
{
    (void)flags;
    return align_len(start, 3) + 12 + ((bstr_bytes(*s) + 1) & ~1u);
}
extern "C" WINAPI unsigned char *tt_BSTR_UserMarshal(ULONG *flags, unsigned char *buf, BSTR *s)
{
    (void)flags;
    buf = align_ptr(buf, 3);
    UINT bytes = bstr_bytes(*s), chars = (bytes + 1) / 2;
    put<DWORD>(buf, chars);                          /* FLAGGED_WORD_BLOB: max count, */
    put<DWORD>(buf, *s ? bytes : 0xFFFFFFFF);        /* byte length (all ones: a null BSTR), */
    put<DWORD>(buf, chars);                          /* count, the characters */
    if (chars) memcpy(buf, *s, chars * 2);           /* an odd byte count ends in the BSTR's terminator */
    return buf + chars * 2;
}
extern "C" WINAPI unsigned char *tt_BSTR_UserUnmarshal(ULONG *flags, unsigned char *buf, BSTR *s)
{
    (void)flags;
    buf = align_ptr(buf, 3);
    DWORD chars = get<DWORD>(buf), bytes = get<DWORD>(buf), chars2 = get<DWORD>(buf);
    if (chars != chars2 || (bytes != 0xFFFFFFFF && bytes > chars * 2)) { raise(RPC_X_BAD_STUB_DATA); return buf; }
    tt_SysFreeString(*s);
    *s = bytes == 0xFFFFFFFF ? nullptr : api<bstr_bytelen_t>("oleaut32", "SysAllocStringByteLen")((const char *)buf, bytes);
    return buf + chars * 2;
}
extern "C" WINAPI void tt_BSTR_UserFree(ULONG *flags, BSTR *s)
{
    (void)flags;
    tt_SysFreeString(*s);
    *s = nullptr;
}

/* ================================================================== SAFEARRAY */

namespace {
enum SfType : DWORD { SF_ERROR = VT_ERROR, SF_I1 = VT_I1, SF_I2 = VT_I2, SF_I4 = VT_I4, SF_I8 = VT_I8, SF_BSTR = VT_BSTR, SF_UNKNOWN = VT_UNKNOWN,
                      SF_DISPATCH = VT_DISPATCH, SF_VARIANT = VT_VARIANT, SF_RECORD = VT_RECORD, SF_HAVEIID = VT_UNKNOWN | 0x8000 };
typedef HRESULT (WINAPI *getvt_t)(SAFEARRAY *, VARTYPE *);
typedef HRESULT (WINAPI *getiid_t)(SAFEARRAY *, GUID *);
typedef SAFEARRAY *(WINAPI *createex_t)(VARTYPE, UINT, SAFEARRAYBOUND *, void *);
typedef HRESULT (WINAPI *allocdesc_t)(UINT, SAFEARRAY **);
typedef HRESULT (WINAPI *sa_t)(SAFEARRAY *);
typedef HRESULT (WINAPI *setiid_t)(SAFEARRAY *, const GUID &);

ULONG cell_count(const SAFEARRAY *sa)
{
    ULONG n = 1;
    for (USHORT i = 0; i < sa->cDims; i++) { if (!sa->rgsabound[i].cElements) return 0; n *= sa->rgsabound[i].cElements; }
    return n;
}
SfType sf_type(SAFEARRAY *sa, VARTYPE *vt_out)
{
    VARTYPE vt = 0;
    if (api<getvt_t>("oleaut32", "SafeArrayGetVartype")(sa, &vt) < 0) {
        if (sa->fFeatures & FADF_VARIANT) vt = VT_VARIANT;
        else switch (sa->cbElements) {
            case 1: vt = VT_I1; break;
            case 2: vt = VT_I2; break;
            case 4: vt = VT_I4; break;
            case 8: vt = VT_I8; break;
            default: return SF_ERROR;
        }
    }
    *vt_out = vt;
    if (sa->fFeatures & FADF_HAVEIID) return SF_HAVEIID;
    switch (vt) {
    case VT_I1: case VT_UI1: return SF_I1;
    case VT_BOOL: case VT_I2: case VT_UI2: return SF_I2;
    case VT_INT: case VT_UINT: case VT_I4: case VT_UI4: case VT_R4: case VT_ERROR: return SF_I4;
    case VT_DATE: case VT_CY: case VT_R8: case VT_I8: case VT_UI8: return SF_I8;
    case VT_INT_PTR: case VT_UINT_PTR: return sizeof(void *) == 4 ? SF_I4 : SF_I8;
    case VT_BSTR: return SF_BSTR;
    case VT_DISPATCH: return SF_DISPATCH;
    case VT_VARIANT: return SF_VARIANT;
    case VT_UNKNOWN: return SF_UNKNOWN;
    case VT_RECORD: return SF_RECORD;
    default: return SF_ERROR;
    }
}
constexpr ULONG VARIANT_WIRE_HEADER = 20;   /* clSize, rpcReserved, vt, 3 reserved, switch_is */
DWORD elem_wire_size(const SAFEARRAY *sa, SfType t)
{
    switch (t) {
    case SF_BSTR: case SF_HAVEIID: case SF_UNKNOWN: case SF_DISPATCH: return 4;
    case SF_VARIANT: return VARIANT_WIRE_HEADER - 4;
    default: return sa->cbElements;
    }
}
DWORD elem_mem_size(DWORD wire, SfType t)
{
    switch (t) {
    case SF_HAVEIID: case SF_UNKNOWN: case SF_DISPATCH: case SF_BSTR: return sizeof(void *);
    case SF_VARIANT: return sizeof(VARIANT);
    default: return wire;
    }
}
const GUID IID_IDispatch_ = { 0x00020400, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
}   /* namespace */

extern "C" WINAPI ULONG tt_VARIANT_UserSize(ULONG *flags, ULONG start, VARIANT *v);
extern "C" WINAPI unsigned char *tt_VARIANT_UserMarshal(ULONG *flags, unsigned char *buf, VARIANT *v);
extern "C" WINAPI unsigned char *tt_VARIANT_UserUnmarshal(ULONG *flags, unsigned char *buf, VARIANT *v);

/* an interface pointer in a VARIANT or an array: the pointer's low 32 bits (a referent ID; 0 for null), then the MInterfacePointer */
static ULONG iface_size(ULONG *flags, ULONG start, const GUID &iid, tt::IUnknown *unk)
{
    ULONG n = unk ? tt_WdtpInterfacePointer_UserSize(flags, *flags, 0, unk, iid) : 0;
    return start + n + 4;
}
static unsigned char *iface_marshal(ULONG *flags, unsigned char *buf, const GUID &iid, tt::IUnknown *unk)
{
    put<DWORD>(buf, (DWORD)(ULONG_PTR)unk);
    return unk ? tt_WdtpInterfacePointer_UserMarshal(flags, *flags, buf, unk, iid) : buf;
}
static unsigned char *iface_unmarshal(ULONG *flags, unsigned char *buf, const GUID &iid, tt::IUnknown **unk)
{
    if (!get<DWORD>(buf)) { if (*unk) (*unk)->Release(); *unk = nullptr; return buf; }
    return tt_WdtpInterfacePointer_UserUnmarshal(flags, buf, unk, iid);
}

extern "C" WINAPI ULONG tt_LPSAFEARRAY_UserSize(ULONG *flags, ULONG start, SAFEARRAY **psa)
{
    ULONG size = align_len(start, 3) + 4;   /* the pointer's referent ID */
    SAFEARRAY *sa = *psa;
    if (!sa) return size;
    VARTYPE vt;
    SfType t = sf_type(sa, &vt);
    if (t == SF_ERROR || t == SF_RECORD) { raise(t == SF_RECORD ? RPC_S_CANNOT_SUPPORT : (DWORD)DISP_E_BADVARTYPE); return size; }
    ULONG cells = cell_count(sa);
    size += 4 + 2 * 2 + 2 * 4;   /* cDims, then cDims, fFeatures, cbElements, cLocks|vt */
    size += 4 + 4 + 4;           /* union switch, element count, data referent ID */
    if (t == SF_HAVEIID) size += sizeof(GUID);
    size += sizeof(SAFEARRAYBOUND) * sa->cDims + 4;   /* bounds, conformance */
    switch (t) {
    case SF_BSTR: for (ULONG i = 0; i < cells; i++) size = tt_BSTR_UserSize(flags, size, (BSTR *)sa->pvData + i); break;
    case SF_UNKNOWN: case SF_DISPATCH: case SF_HAVEIID: {
        GUID iid = t == SF_DISPATCH ? IID_IDispatch_ : IID_IUnknown;
        if (t == SF_HAVEIID) api<getiid_t>("oleaut32", "SafeArrayGetIID")(sa, &iid);
        for (ULONG i = 0; i < cells; i++) size = iface_size(flags, size, iid, ((tt::IUnknown **)sa->pvData)[i]);
        break;
    }
    case SF_VARIANT: for (ULONG i = 0; i < cells; i++) size = tt_VARIANT_UserSize(flags, size, (VARIANT *)sa->pvData + i); break;
    case SF_I8: size = align_len(size, 7); [[fallthrough]];
    default: size += cells * sa->cbElements; break;
    }
    return size;
}
extern "C" WINAPI unsigned char *tt_LPSAFEARRAY_UserMarshal(ULONG *flags, unsigned char *buf, SAFEARRAY **psa)
{
    buf = align_ptr(buf, 3);
    SAFEARRAY *sa = *psa;
    put<DWORD>(buf, sa ? 1 : 0);
    if (!sa) return buf;
    VARTYPE vt;
    SfType t = sf_type(sa, &vt);
    if (t == SF_ERROR || t == SF_RECORD) { raise(t == SF_RECORD ? RPC_S_CANNOT_SUPPORT : (DWORD)DISP_E_BADVARTYPE); return buf; }
    ULONG cells = cell_count(sa);
    GUID iid = t == SF_DISPATCH ? IID_IDispatch_ : IID_IUnknown;
    if (t == SF_HAVEIID) api<getiid_t>("oleaut32", "SafeArrayGetIID")(sa, &iid);
    put<DWORD>(buf, sa->cDims);
    put<USHORT>(buf, sa->cDims);
    put<USHORT>(buf, sa->fFeatures);
    put<DWORD>(buf, elem_wire_size(sa, t));
    bool have_vt = !(sa->fFeatures & FADF_HAVEIID) && api<getvt_t>("oleaut32", "SafeArrayGetVartype")(sa, &vt) >= 0;
    put<DWORD>(buf, (USHORT)sa->cLocks | (DWORD)(have_vt ? vt : 0) << 16);
    put<DWORD>(buf, t);
    put<DWORD>(buf, cells);
    put<DWORD>(buf, sa->pvData ? 2 : 0);
    if (t == SF_HAVEIID) put<GUID>(buf, iid);
    for (int i = sa->cDims - 1; i >= 0; i--) put<SAFEARRAYBOUND>(buf, sa->rgsabound[i]);   /* first dimension first on the wire */
    put<DWORD>(buf, cells);
    if (!sa->pvData) return buf;
    switch (t) {
    case SF_BSTR: for (ULONG i = 0; i < cells; i++) buf = tt_BSTR_UserMarshal(flags, buf, (BSTR *)sa->pvData + i); break;
    case SF_UNKNOWN: case SF_DISPATCH: case SF_HAVEIID:
        for (ULONG i = 0; i < cells; i++) buf = iface_marshal(flags, buf, iid, ((tt::IUnknown **)sa->pvData)[i]);
        break;
    case SF_VARIANT: for (ULONG i = 0; i < cells; i++) buf = tt_VARIANT_UserMarshal(flags, buf, (VARIANT *)sa->pvData + i); break;
    case SF_I8: buf = align_ptr(buf, 7); [[fallthrough]];
    default: memcpy(buf, sa->pvData, (size_t)cells * sa->cbElements); buf += (size_t)cells * sa->cbElements; break;
    }
    return buf;
}
extern "C" WINAPI unsigned char *tt_LPSAFEARRAY_UserUnmarshal(ULONG *flags, unsigned char *buf, SAFEARRAY **psa)
{
    constexpr USHORT AUTOSET = FADF_HAVEIID | FADF_RECORD | FADF_HAVEVARTYPE | FADF_BSTR | FADF_UNKNOWN | FADF_DISPATCH | FADF_VARIANT | 0x2000 /* FADF_CREATEVECTOR */;
    buf = align_ptr(buf, 3);
    if (!get<DWORD>(buf)) {
        api<sa_t>("oleaut32", "SafeArrayDestroy")(*psa);
        *psa = nullptr;
        return buf;
    }
    DWORD dims = get<DWORD>(buf);
    USHORT wdims = get<USHORT>(buf), features = get<USHORT>(buf);
    DWORD wire_elem = get<DWORD>(buf), locks = get<DWORD>(buf);
    SfType t = (SfType)get<DWORD>(buf);
    DWORD cells = get<DWORD>(buf), data_ptr = get<DWORD>(buf);
    if (dims != wdims || !dims || dims > 64) { raise(RPC_S_INVALID_BOUND); return buf; }
    if (t != SF_I1 && t != SF_I2 && t != SF_I4 && t != SF_I8 && t != SF_BSTR && t != SF_UNKNOWN && t != SF_DISPATCH && t != SF_VARIANT && t != SF_HAVEIID) {
        raise(RPC_S_INVALID_TAG);
        return buf;
    }
    GUID iid = t == SF_DISPATCH ? IID_IDispatch_ : IID_IUnknown;
    if (t == SF_HAVEIID) iid = get<GUID>(buf);
    SAFEARRAYBOUND bounds[64];
    for (DWORD i = 0; i < dims; i++) bounds[dims - 1 - i] = get<SAFEARRAYBOUND>(buf);   /* back to storage order */
    VARTYPE vt = (VARTYPE)(locks >> 16);
    api<sa_t>("oleaut32", "SafeArrayDestroy")(*psa);
    SAFEARRAY *sa = nullptr;
    if (vt) {
        SAFEARRAYBOUND natural[64];   /* SafeArrayCreateEx takes the first dimension first */
        for (DWORD i = 0; i < dims; i++) natural[i] = bounds[dims - 1 - i];
        sa = api<createex_t>("oleaut32", "SafeArrayCreateEx")(vt, dims, natural, nullptr);
    } else if (api<allocdesc_t>("oleaut32", "SafeArrayAllocDescriptor")(dims, &sa) >= 0) {
        memcpy(sa->rgsabound, bounds, sizeof(SAFEARRAYBOUND) * dims);
        sa->cbElements = elem_mem_size(wire_elem, t);
        if (api<sa_t>("oleaut32", "SafeArrayAllocData")(sa) < 0) { api<sa_t>("oleaut32", "SafeArrayDestroyDescriptor")(sa); sa = nullptr; }
    }
    *psa = sa;
    if (!sa) { raise(RPC_X_NO_MEMORY); return buf; }
    sa->fFeatures = (USHORT)((sa->fFeatures & AUTOSET) | (features & ~AUTOSET));   /* only flags that describe the data */
    if (t == SF_HAVEIID) api<setiid_t>("oleaut32", "SafeArraySetIID")(sa, iid);
    if (get<DWORD>(buf) != cells || cell_count(sa) != cells) { raise(RPC_S_INVALID_BOUND); return buf; }
    if (!data_ptr) return buf;
    switch (t) {
    case SF_BSTR: for (DWORD i = 0; i < cells; i++) buf = tt_BSTR_UserUnmarshal(flags, buf, (BSTR *)sa->pvData + i); break;
    case SF_UNKNOWN: case SF_DISPATCH: case SF_HAVEIID:
        for (DWORD i = 0; i < cells; i++) buf = iface_unmarshal(flags, buf, iid, (tt::IUnknown **)sa->pvData + i);
        break;
    case SF_VARIANT: for (DWORD i = 0; i < cells; i++) buf = tt_VARIANT_UserUnmarshal(flags, buf, (VARIANT *)sa->pvData + i); break;
    case SF_I8: buf = align_ptr(buf, 7); [[fallthrough]];
    default:
        if (wire_elem != sa->cbElements) { raise(RPC_X_BAD_STUB_DATA); return buf; }
        memcpy(sa->pvData, buf, (size_t)cells * sa->cbElements);
        buf += (size_t)cells * sa->cbElements;
        break;
    }
    return buf;
}
extern "C" WINAPI void tt_LPSAFEARRAY_UserFree(ULONG *flags, SAFEARRAY **psa)
{
    (void)flags;
    api<sa_t>("oleaut32", "SafeArrayDestroy")(*psa);
    *psa = nullptr;
}

/* ================================================================== VARIANT */

namespace {
ULONG type_size(VARTYPE vt)
{
    if (vt & VT_ARRAY) return 4;
    switch (vt & ~VT_BYREF) {
    case VT_EMPTY: case VT_NULL: return 0;
    case VT_I1: case VT_UI1: return 1;
    case VT_I2: case VT_UI2: case VT_BOOL: return 2;
    case VT_I4: case VT_UI4: case VT_HRESULT: case VT_INT: case VT_UINT: case VT_R4: case VT_ERROR: return 4;
    case VT_I8: case VT_UI8: case VT_R8: case VT_DATE: case VT_CY: return 8;
    case VT_DECIMAL: return 16;
    case VT_BSTR: return 4;
    case VT_VARIANT: return sizeof(VARIANT);
    default: return 0;   /* VT_UNKNOWN, VT_DISPATCH: the pointer comes after */
    }
}
ULONG type_align(VARTYPE vt)
{
    if (vt & VT_BYREF) return 3;
    ULONG n = type_size(vt);
    return !n ? 0 : n <= 4 ? n - 1 : 7;
}
bool vt_supported(VARTYPE vt)
{
    VARTYPE base = vt & VT_TYPEMASK;
    if (vt & ~(VT_TYPEMASK | VT_BYREF | VT_ARRAY)) return false;
    if (base == VT_RECORD) return false;
    if (vt & VT_ARRAY) return true;
    switch (base) {
    case VT_EMPTY: case VT_NULL: case VT_I1: case VT_UI1: case VT_I2: case VT_UI2: case VT_BOOL: case VT_I4: case VT_UI4: case VT_HRESULT:
    case VT_INT: case VT_UINT: case VT_R4: case VT_ERROR: case VT_I8: case VT_UI8: case VT_R8: case VT_DATE: case VT_CY: case VT_DECIMAL:
    case VT_BSTR: case VT_UNKNOWN: case VT_DISPATCH: return true;
    case VT_VARIANT: return (vt & VT_BYREF) != 0;
    default: return false;
    }
}
}   /* namespace */

extern "C" WINAPI ULONG tt_VARIANT_UserSize(ULONG *flags, ULONG start, VARIANT *v)
{
    VARTYPE vt = v->vt;
    if (!vt_supported(vt)) { raise(vt == VT_RECORD || (vt & VT_TYPEMASK) == VT_RECORD ? RPC_S_CANNOT_SUPPORT : (DWORD)DISP_E_BADVARTYPE); return start; }
    ULONG size = align_len(start, 7) + VARIANT_WIRE_HEADER;
    if (vt & VT_BYREF) size += 4;
    size = align_len(size, type_align(vt));
    size += vt == (VT_VARIANT | VT_BYREF) ? 4 : type_size(vt);
    if (vt & VT_ARRAY) return tt_LPSAFEARRAY_UserSize(flags, size, vt & VT_BYREF ? (SAFEARRAY **)v->byref : &v->parray);
    switch (vt) {
    case VT_BSTR: return tt_BSTR_UserSize(flags, size, &v->bstrVal);
    case VT_BSTR | VT_BYREF: return tt_BSTR_UserSize(flags, size, v->pbstrVal);
    case VT_VARIANT | VT_BYREF: return tt_VARIANT_UserSize(flags, size, v->pvarVal);
    case VT_UNKNOWN: return iface_size(flags, size, IID_IUnknown, v->punkVal);
    case VT_UNKNOWN | VT_BYREF: return iface_size(flags, size, IID_IUnknown, *(tt::IUnknown **)v->byref);
    case VT_DISPATCH: return iface_size(flags, size, IID_IDispatch_, (tt::IUnknown *)v->pdispVal);
    case VT_DISPATCH | VT_BYREF: return iface_size(flags, size, IID_IDispatch_, *(tt::IUnknown **)v->byref);
    default: return size;
    }
}
extern "C" WINAPI unsigned char *tt_VARIANT_UserMarshal(ULONG *flags, unsigned char *buf, VARIANT *v)
{
    VARTYPE vt = v->vt;
    buf = align_ptr(buf, 7);
    if (!vt_supported(vt)) { raise((vt & VT_TYPEMASK) == VT_RECORD ? RPC_S_CANNOT_SUPPORT : (DWORD)DISP_E_BADVARTYPE); return buf; }
    unsigned char *start = buf;
    put<DWORD>(buf, 0);   /* clSize: in 8-byte units, filled in at the end */
    put<DWORD>(buf, 0);
    put<USHORT>(buf, vt);
    put<USHORT>(buf, v->wReserved1);
    put<USHORT>(buf, v->wReserved2);
    put<USHORT>(buf, v->wReserved3);
    put<DWORD>(buf, vt & VT_ARRAY ? vt & ~VT_TYPEMASK : vt);   /* the union arm */
    ULONG size = type_size(vt);
    buf = align_ptr(buf, type_align(vt));
    if (vt & VT_BYREF) {
        put<DWORD>(buf, size > 4 ? size : 4);
        if ((vt & VT_TYPEMASK) != VT_VARIANT) { memcpy(buf, v->byref, size); buf += size; }
        else put<DWORD>(buf, 'U' | 's' << 8 | 'e' << 16 | 'r' << 24);   /* a referent ID */
    } else {
        if ((vt & VT_TYPEMASK) == VT_DECIMAL) memcpy(buf, v, size);   /* DECIMAL overlays the whole VARIANT */
        else memcpy(buf, &v->ullVal, size);
        buf += size;
    }
    if (vt & VT_ARRAY) buf = tt_LPSAFEARRAY_UserMarshal(flags, buf, vt & VT_BYREF ? (SAFEARRAY **)v->byref : &v->parray);
    else switch (vt) {
    case VT_BSTR: buf = tt_BSTR_UserMarshal(flags, buf, &v->bstrVal); break;
    case VT_BSTR | VT_BYREF: buf = tt_BSTR_UserMarshal(flags, buf, v->pbstrVal); break;
    case VT_VARIANT | VT_BYREF: buf = tt_VARIANT_UserMarshal(flags, buf, v->pvarVal); break;
    case VT_UNKNOWN: buf = iface_marshal(flags, buf, IID_IUnknown, v->punkVal); break;
    case VT_UNKNOWN | VT_BYREF: buf = iface_marshal(flags, buf, IID_IUnknown, *(tt::IUnknown **)v->byref); break;
    case VT_DISPATCH: buf = iface_marshal(flags, buf, IID_IDispatch_, (tt::IUnknown *)v->pdispVal); break;
    case VT_DISPATCH | VT_BYREF: buf = iface_marshal(flags, buf, IID_IDispatch_, *(tt::IUnknown **)v->byref); break;
    }
    DWORD cl = (DWORD)(((buf - start) + 7) >> 3);
    memcpy(start, &cl, 4);
    return buf;
}
extern "C" WINAPI unsigned char *tt_VARIANT_UserUnmarshal(ULONG *flags, unsigned char *buf, VARIANT *v)
{
    buf = align_ptr(buf, 7);
    unsigned char *p = buf + 8;
    VARTYPE vt = get<USHORT>(p);
    USHORT r1 = get<USHORT>(p), r2 = get<USHORT>(p), r3 = get<USHORT>(p);
    DWORD arm = get<DWORD>(p);
    if (!vt_supported(vt) || arm != (vt & VT_ARRAY ? (DWORD)(vt & ~VT_TYPEMASK) : vt)) { raise(RPC_S_INVALID_TAG); return p; }
    ULONG size = type_size(vt);
    p = align_ptr(p, type_align(vt));
    if (vt & VT_BYREF) {
        p += 4;
        ULONG mem = (vt & VT_ARRAY) || (vt & VT_TYPEMASK) == VT_UNKNOWN || (vt & VT_TYPEMASK) == VT_DISPATCH || (vt & VT_TYPEMASK) == VT_BSTR
                    ? sizeof(void *) : size;
        if (v->vt != vt) {
            tt_VariantClear(v);
            v->byref = tt_heap_alloc(mem, true);
        } else if (!v->byref) v->byref = tt_heap_alloc(mem, true);
        VARTYPE base = vt & VT_TYPEMASK;
        if (!(vt & VT_ARRAY) && base != VT_BSTR && base != VT_VARIANT && base != VT_UNKNOWN && base != VT_DISPATCH) memcpy(v->byref, p, size);
        p += base == VT_VARIANT ? 4 : size;
    } else {
        tt_VariantClear(v);
        if ((vt & VT_TYPEMASK) == VT_DECIMAL) memcpy(v, p, size);
        else if (!(vt & VT_ARRAY) && vt != VT_BSTR && vt != VT_UNKNOWN && vt != VT_DISPATCH) memcpy(&v->ullVal, p, size);
        else v->ullVal = 0;   /* pointers are unmarshalled below, from null */
        p += size;
    }
    v->vt = vt;
    v->wReserved1 = r1; v->wReserved2 = r2; v->wReserved3 = r3;
    if (vt & VT_ARRAY) return tt_LPSAFEARRAY_UserUnmarshal(flags, p, vt & VT_BYREF ? (SAFEARRAY **)v->byref : &v->parray);
    switch (vt) {
    case VT_BSTR: return tt_BSTR_UserUnmarshal(flags, p, &v->bstrVal);
    case VT_BSTR | VT_BYREF: return tt_BSTR_UserUnmarshal(flags, p, v->pbstrVal);
    case VT_VARIANT | VT_BYREF: return tt_VARIANT_UserUnmarshal(flags, p, v->pvarVal);
    case VT_UNKNOWN: return iface_unmarshal(flags, p, IID_IUnknown, &v->punkVal);
    case VT_UNKNOWN | VT_BYREF: return iface_unmarshal(flags, p, IID_IUnknown, (tt::IUnknown **)v->byref);
    case VT_DISPATCH: return iface_unmarshal(flags, p, IID_IDispatch_, (tt::IUnknown **)&v->pdispVal);
    case VT_DISPATCH | VT_BYREF: return iface_unmarshal(flags, p, IID_IDispatch_, (tt::IUnknown **)v->byref);
    default: return p;
    }
}
extern "C" WINAPI void tt_VARIANT_UserFree(ULONG *flags, VARIANT *v)
{
    VARTYPE vt = v->vt;
    void *ref = vt & VT_BYREF ? v->byref : nullptr;
    tt_VariantClear(v);   /* clears values; by-reference contents are the unmarshaller's to free */
    if (!ref) return;
    if (vt & VT_ARRAY) tt_LPSAFEARRAY_UserFree(flags, (SAFEARRAY **)ref);
    else switch (vt) {
    case VT_BSTR | VT_BYREF: tt_BSTR_UserFree(flags, (BSTR *)ref); break;
    case VT_VARIANT | VT_BYREF: tt_VARIANT_UserFree(flags, (VARIANT *)ref); break;
    case VT_UNKNOWN | VT_BYREF: case VT_DISPATCH | VT_BYREF: if (*(tt::IUnknown **)ref) (*(tt::IUnknown **)ref)->Release(); break;
    }
    tt_heap_free(ref);
}

/* ================================================================== handles (ole32) */

static ULONG handle_size(ULONG *flags, ULONG start)
{
    if (ctx_of(flags) == MSHCTX_DIFFERENTMACHINE) { raise(RPC_S_INVALID_TAG); return start; }   /* a local handle cannot go to another machine */
    return align_len(start, 3) + 8;
}
static unsigned char *handle_marshal(ULONG *flags, unsigned char *buf, HANDLE *h)
{
    if (ctx_of(flags) == MSHCTX_DIFFERENTMACHINE) { raise(RPC_S_INVALID_TAG); return buf; }
    buf = align_ptr(buf, 3);
    put<DWORD>(buf, WDT_INPROC_CALL);   /* RemotableHandle: fContext, hInproc */
    put<LONG>(buf, (LONG)(LONG_PTR)*h);
    return buf;
}
static unsigned char *handle_unmarshal(ULONG *flags, unsigned char *buf, HANDLE *h)
{
    (void)flags;
    buf = align_ptr(buf, 3);
    if (get<DWORD>(buf) != WDT_INPROC_CALL) { raise(RPC_X_BAD_STUB_DATA); return buf; }
    *h = (HANDLE)(LONG_PTR)get<LONG>(buf);   /* user and GDI handles are 32-bit, sign-extended */
    return buf;
}
#define HANDLE_MARSHAL(T)                                                                                                         \
    extern "C" WINAPI ULONG tt_##T##_UserSize(ULONG *f, ULONG s, HANDLE *h) { (void)h; return handle_size(f, s); }               \
    extern "C" WINAPI unsigned char *tt_##T##_UserMarshal(ULONG *f, unsigned char *b, HANDLE *h) { return handle_marshal(f, b, h); } \
    extern "C" WINAPI unsigned char *tt_##T##_UserUnmarshal(ULONG *f, unsigned char *b, HANDLE *h) { return handle_unmarshal(f, b, h); } \
    extern "C" WINAPI void tt_##T##_UserFree(ULONG *f, HANDLE *h) { (void)f; (void)h; }
HANDLE_MARSHAL(HWND)
HANDLE_MARSHAL(HMENU)
HANDLE_MARSHAL(HACCEL)
HANDLE_MARSHAL(HBRUSH)
HANDLE_MARSHAL(HDC)
HANDLE_MARSHAL(HICON)

/* ---- CLIPFORMAT: registered formats travel by name to other machines ---- */
typedef int (WINAPI *cfname_t)(UINT, WCHAR *, int);
typedef UINT (WINAPI *cfreg_t)(const WCHAR *);
extern "C" WINAPI ULONG tt_CLIPFORMAT_UserSize(ULONG *flags, ULONG start, WORD *cf)
{
    ULONG size = align_len(start, 3) + 8;
    if (*cf >= 0xC000 && ctx_of(flags) == MSHCTX_DIFFERENTMACHINE) {
        WCHAR name[256];
        int n = api<cfname_t>("user32", "GetClipboardFormatNameW")(*cf, name, 255);
        if (!n) { raise(DV_E_CLIPFORMAT_); return size; }
        size += 12 + (ULONG)(n + 1) * 2;
    }
    return size;
}
extern "C" WINAPI unsigned char *tt_CLIPFORMAT_UserMarshal(ULONG *flags, unsigned char *buf, WORD *cf)
{
    buf = align_ptr(buf, 3);
    if (*cf >= 0xC000 && ctx_of(flags) == MSHCTX_DIFFERENTMACHINE) {
        WCHAR name[256];
        int n = api<cfname_t>("user32", "GetClipboardFormatNameW")(*cf, name, 255);
        if (!n) { raise(DV_E_CLIPFORMAT_); return buf; }
        put<DWORD>(buf, WDT_REMOTE_CALL);
        put<DWORD>(buf, *cf);   /* the name's referent ID */
        put<DWORD>(buf, (DWORD)n + 1);
        put<DWORD>(buf, 0);
        put<DWORD>(buf, (DWORD)n + 1);
        memcpy(buf, name, (size_t)(n + 1) * 2);
        return buf + (n + 1) * 2;
    }
    put<DWORD>(buf, WDT_INPROC_CALL);
    put<DWORD>(buf, *cf);
    return buf;
}
extern "C" WINAPI unsigned char *tt_CLIPFORMAT_UserUnmarshal(ULONG *flags, unsigned char *buf, WORD *cf)
{
    (void)flags;
    buf = align_ptr(buf, 3);
    DWORD context = get<DWORD>(buf);
    if (context == WDT_INPROC_CALL) { *cf = (WORD)get<DWORD>(buf); return buf; }
    if (context != WDT_REMOTE_CALL) { raise(RPC_S_INVALID_TAG); return buf; }
    if (!get<DWORD>(buf)) { raise(RPC_S_INVALID_BOUND); return buf; }
    DWORD len = get<DWORD>(buf);
    if (get<DWORD>(buf) != 0 || get<DWORD>(buf) != len || !len || ((WCHAR *)buf)[len - 1]) { raise(RPC_S_INVALID_BOUND); return buf; }
    UINT f = api<cfreg_t>("user32", "RegisterClipboardFormatW")((const WCHAR *)buf);
    if (!f) { raise(DV_E_CLIPFORMAT_); return buf + len * 2; }
    *cf = (WORD)f;
    return buf + len * 2;
}
extern "C" WINAPI void tt_CLIPFORMAT_UserFree(ULONG *flags, WORD *cf) { (void)flags; (void)cf; }

/* ---- HGLOBAL: the handle in-process, the contents otherwise ---- */
typedef SIZE_T (WINAPI *gsize_t)(HANDLE);
typedef void *(WINAPI *glock_t)(HANDLE);
typedef BOOL (WINAPI *gunlock_t)(HANDLE);
typedef HANDLE (WINAPI *galloc_t)(UINT, SIZE_T);
typedef HANDLE (WINAPI *gfree_t)(HANDLE);
extern "C" WINAPI ULONG tt_HGLOBAL_UserSize(ULONG *flags, ULONG start, HANDLE *h)
{
    ULONG size = align_len(start, 3) + 4;
    if (ctx_of(flags) == MSHCTX_INPROC) return size + sizeof(HANDLE);
    size += 4;
    if (*h) size += 12 + (ULONG)api<gsize_t>("kernel32", "GlobalSize")(*h);
    return size;
}
extern "C" WINAPI unsigned char *tt_HGLOBAL_UserMarshal(ULONG *flags, unsigned char *buf, HANDLE *h)
{
    buf = align_ptr(buf, 3);
    if (ctx_of(flags) == MSHCTX_INPROC) {
        put<DWORD>(buf, sizeof(HANDLE) == 8 ? WDT_INPROC64_CALL : WDT_INPROC_CALL);
        put<HANDLE>(buf, *h);
        return buf;
    }
    put<DWORD>(buf, WDT_REMOTE_CALL);
    put<DWORD>(buf, (DWORD)(ULONG_PTR)*h);
    if (!*h) return buf;
    DWORD n = (DWORD)api<gsize_t>("kernel32", "GlobalSize")(*h);
    put<DWORD>(buf, n);
    put<DWORD>(buf, (DWORD)(ULONG_PTR)*h);
    put<DWORD>(buf, n);
    void *mem = api<glock_t>("kernel32", "GlobalLock")(*h);
    if (n && mem) memcpy(buf, mem, n);
    api<gunlock_t>("kernel32", "GlobalUnlock")(*h);
    return buf + n;
}
extern "C" WINAPI unsigned char *tt_HGLOBAL_UserUnmarshal(ULONG *flags, unsigned char *buf, HANDLE *h)
{
    (void)flags;
    buf = align_ptr(buf, 3);
    DWORD context = get<DWORD>(buf);
    if (context == (sizeof(HANDLE) == 8 ? WDT_INPROC64_CALL : WDT_INPROC_CALL)) { *h = get<HANDLE>(buf); return buf; }
    if (context != WDT_REMOTE_CALL) { raise(RPC_S_INVALID_TAG); return buf; }
    DWORD handle = get<DWORD>(buf);
    if (!handle) { *h = nullptr; return buf; }
    DWORD n = get<DWORD>(buf);
    if (get<DWORD>(buf) != handle || get<DWORD>(buf) != n) { raise(RPC_X_BAD_STUB_DATA); return buf; }
    *h = api<galloc_t>("kernel32", "GlobalAlloc")(0x2 /* GMEM_MOVEABLE */, n);
    void *mem = api<glock_t>("kernel32", "GlobalLock")(*h);
    if (n && mem) memcpy(mem, buf, n);
    api<gunlock_t>("kernel32", "GlobalUnlock")(*h);
    return buf + n;
}
extern "C" WINAPI void tt_HGLOBAL_UserFree(ULONG *flags, HANDLE *h)
{
    if (ctx_of(flags) != MSHCTX_INPROC && *h) api<gfree_t>("kernel32", "GlobalFree")(*h);   /* only remote data made a copy */
}

/* ---- HBITMAP: the handle in-process, BITMAP + bits otherwise ---- */
namespace { struct BITMAP_ { LONG bmType, bmWidth, bmHeight, bmWidthBytes; WORD bmPlanes, bmBitsPixel; void *bmBits; }; constexpr ULONG BITMAP_HEADER = 16 + 4; }
typedef LONG (WINAPI *getbits_t)(HANDLE, LONG, void *);
typedef int (WINAPI *getobj_t)(HANDLE, int, void *);
typedef HANDLE (WINAPI *createbmi_t)(const BITMAP_ *);
typedef BOOL (WINAPI *delobj_t)(HANDLE);
extern "C" WINAPI ULONG tt_HBITMAP_UserSize(ULONG *flags, ULONG start, HANDLE *h)
{
    ULONG size = align_len(start, 3) + 4;
    if (ctx_of(flags) == MSHCTX_INPROC) return size + 4;
    size += 4;
    if (*h) size += 4 + BITMAP_HEADER + (ULONG)api<getbits_t>("gdi32", "GetBitmapBits")(*h, 0, nullptr);
    return size;
}
extern "C" WINAPI unsigned char *tt_HBITMAP_UserMarshal(ULONG *flags, unsigned char *buf, HANDLE *h)
{
    buf = align_ptr(buf, 3);
    bool inproc = ctx_of(flags) == MSHCTX_INPROC;
    put<DWORD>(buf, inproc ? WDT_INPROC_CALL : WDT_REMOTE_CALL);
    put<DWORD>(buf, (DWORD)(ULONG_PTR)*h);
    if (inproc || !*h) return buf;
    LONG n = api<getbits_t>("gdi32", "GetBitmapBits")(*h, 0, nullptr);
    BITMAP_ bm = {};
    api<getobj_t>("gdi32", "GetObjectW")(*h, sizeof bm, &bm);
    put<DWORD>(buf, (DWORD)n);
    memcpy(buf, &bm, BITMAP_HEADER);   /* userBITMAP up to cbSize */
    buf += BITMAP_HEADER;
    api<getbits_t>("gdi32", "GetBitmapBits")(*h, n, buf);
    return buf + n;
}
extern "C" WINAPI unsigned char *tt_HBITMAP_UserUnmarshal(ULONG *flags, unsigned char *buf, HANDLE *h)
{
    (void)flags;
    buf = align_ptr(buf, 3);
    DWORD context = get<DWORD>(buf);
    if (context == WDT_INPROC_CALL) { *h = (HANDLE)(LONG_PTR)get<LONG>(buf); return buf; }
    if (context != WDT_REMOTE_CALL) { raise(RPC_S_INVALID_TAG); return buf; }
    if (!get<DWORD>(buf)) { *h = nullptr; return buf; }
    DWORD n = get<DWORD>(buf);
    BITMAP_ bm = {};
    memcpy(&bm, buf, BITMAP_HEADER);
    buf += BITMAP_HEADER;
    bm.bmBits = buf;
    *h = api<createbmi_t>("gdi32", "CreateBitmapIndirect")(&bm);
    return buf + n;
}
extern "C" WINAPI void tt_HBITMAP_UserFree(ULONG *flags, HANDLE *h)
{
    if (ctx_of(flags) != MSHCTX_INPROC && *h) api<delobj_t>("gdi32", "DeleteObject")(*h);
}

/* ---- HPALETTE: the handle in-process, the LOGPALETTE otherwise ---- */
typedef UINT (WINAPI *palentries_t)(HANDLE, UINT, UINT, void *);
typedef HANDLE (WINAPI *createpal_t)(const void *);
extern "C" WINAPI ULONG tt_HPALETTE_UserSize(ULONG *flags, ULONG start, HANDLE *h)
{
    ULONG size = align_len(start, 3) + 8;
    if (ctx_of(flags) == MSHCTX_INPROC || !*h) return size;
    UINT n = api<palentries_t>("gdi32", "GetPaletteEntries")(*h, 0, 0, nullptr);
    return size + 4 + 4 + 4 * n;   /* conformance, palVersion + palNumEntries, the entries */
}
extern "C" WINAPI unsigned char *tt_HPALETTE_UserMarshal(ULONG *flags, unsigned char *buf, HANDLE *h)
{
    buf = align_ptr(buf, 3);
    bool inproc = ctx_of(flags) == MSHCTX_INPROC;
    put<DWORD>(buf, inproc ? WDT_INPROC_CALL : WDT_REMOTE_CALL);
    put<DWORD>(buf, (DWORD)(ULONG_PTR)*h);   /* the handle, or the LOGPALETTE's referent ID */
    if (inproc || !*h) return buf;
    UINT n = api<palentries_t>("gdi32", "GetPaletteEntries")(*h, 0, 0, nullptr);
    put<DWORD>(buf, n);
    put<WORD>(buf, 0x300);
    put<WORD>(buf, (WORD)n);
    api<palentries_t>("gdi32", "GetPaletteEntries")(*h, 0, n, buf);
    return buf + 4 * n;
}
extern "C" WINAPI unsigned char *tt_HPALETTE_UserUnmarshal(ULONG *flags, unsigned char *buf, HANDLE *h)
{
    (void)flags;
    buf = align_ptr(buf, 3);
    DWORD context = get<DWORD>(buf);
    if (context == WDT_INPROC_CALL) { *h = (HANDLE)(LONG_PTR)get<LONG>(buf); return buf; }
    if (context != WDT_REMOTE_CALL) { raise(RPC_S_INVALID_TAG); return buf; }
    if (!get<DWORD>(buf)) { *h = nullptr; return buf; }
    DWORD n = get<DWORD>(buf);
    unsigned char *pal = buf;   /* palVersion, palNumEntries, entries: a LOGPALETTE */
    if (((WORD *)pal)[1] != n) { raise(RPC_X_BAD_STUB_DATA); return buf; }
    *h = api<createpal_t>("gdi32", "CreatePalette")(pal);
    return buf + 4 + 4 * n;
}
extern "C" WINAPI void tt_HPALETTE_UserFree(ULONG *flags, HANDLE *h)
{
    if (ctx_of(flags) != MSHCTX_INPROC && *h) api<delobj_t>("gdi32", "DeleteObject")(*h);
}

TT_EXPORTS("oleaut32", oleaut32_usrmarshal,
    TT_X(BSTR_UserSize), TT_X(BSTR_UserMarshal), TT_X(BSTR_UserUnmarshal), TT_X(BSTR_UserFree),
    TT_X(VARIANT_UserSize), TT_X(VARIANT_UserMarshal), TT_X(VARIANT_UserUnmarshal), TT_X(VARIANT_UserFree),
    TT_X(LPSAFEARRAY_UserSize), TT_X(LPSAFEARRAY_UserMarshal), TT_X(LPSAFEARRAY_UserUnmarshal), TT_X(LPSAFEARRAY_UserFree))
TT_EXPORTS("ole32", ole32_usrmarshal,
    TT_X(HWND_UserSize), TT_X(HWND_UserMarshal), TT_X(HWND_UserUnmarshal), TT_X(HWND_UserFree),
    TT_X(HMENU_UserSize), TT_X(HMENU_UserMarshal), TT_X(HMENU_UserUnmarshal), TT_X(HMENU_UserFree),
    TT_X(HACCEL_UserSize), TT_X(HACCEL_UserMarshal), TT_X(HACCEL_UserUnmarshal), TT_X(HACCEL_UserFree),
    TT_X(HBRUSH_UserSize), TT_X(HBRUSH_UserMarshal), TT_X(HBRUSH_UserUnmarshal), TT_X(HBRUSH_UserFree),
    TT_X(HDC_UserSize), TT_X(HDC_UserMarshal), TT_X(HDC_UserUnmarshal), TT_X(HDC_UserFree),
    TT_X(HICON_UserSize), TT_X(HICON_UserMarshal), TT_X(HICON_UserUnmarshal), TT_X(HICON_UserFree),
    TT_X(CLIPFORMAT_UserSize), TT_X(CLIPFORMAT_UserMarshal), TT_X(CLIPFORMAT_UserUnmarshal), TT_X(CLIPFORMAT_UserFree),
    TT_X(HGLOBAL_UserSize), TT_X(HGLOBAL_UserMarshal), TT_X(HGLOBAL_UserUnmarshal), TT_X(HGLOBAL_UserFree),
    TT_X(HBITMAP_UserSize), TT_X(HBITMAP_UserMarshal), TT_X(HBITMAP_UserUnmarshal), TT_X(HBITMAP_UserFree),
    TT_X(HPALETTE_UserSize), TT_X(HPALETTE_UserMarshal), TT_X(HPALETTE_UserUnmarshal), TT_X(HPALETTE_UserFree),
    TT_X(WdtpInterfacePointer_UserSize), TT_X(WdtpInterfacePointer_UserMarshal), TT_X(WdtpInterfacePointer_UserUnmarshal),
    TT_X(WdtpInterfacePointer_UserFree))
