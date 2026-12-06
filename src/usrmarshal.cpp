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
#include "ndr.h"
#include <vector>

namespace {
constexpr DWORD WDT_INPROC_CALL = 0x48746457, WDT_REMOTE_CALL = 0x52746457, WDT_INPROC64_CALL = 0x50746457;
constexpr DWORD MSHCTX_DIFFERENTMACHINE = 2, MSHCTX_INPROC = 3;
constexpr DWORD RPC_S_INVALID_TAG = 1733, RPC_S_INVALID_BOUND = 1734, RPC_X_BAD_STUB_DATA = 1783, RPC_X_NO_MEMORY = 1764 + 0,
                RPC_S_CANNOT_SUPPORT = 1764, RPC_X_NULL_REF_POINTER = 1780;
constexpr DWORD DV_E_CLIPFORMAT_ = 0x8004006A;
constexpr int MAX_WIRE_DEPTH = 64;

static __attribute__((noinline)) void raise(DWORD code)
{
    ((void (WINAPI *)(DWORD, DWORD, DWORD, const ULONG_PTR *))tt_builtin_lookup("kernel32", "RaiseException"))(code, 0, 0, nullptr);
}
template <class F> F api(const char *dll, const char *n) { return (F)tt_builtin_lookup(dll, n); }
DWORD ctx_of(const ULONG *flags) { return (flags && tt_mem_readable(flags, sizeof(ULONG))) ? (*flags & 0xFFFF) : 0; }
ULONG align_len_checked(ULONG n, ULONG a, DWORD *err)
{
    if (*err) return n;
    if (n > 0xFFFFFFFFu - a) { *err = RPC_S_INVALID_BOUND; return n; }
    return (n + a) & ~a;
}
ULONG add_len_checked(ULONG n, uint64_t add, DWORD *err)
{
    if (*err) return n;
    if (add > 0xFFFFFFFFull - n) { *err = RPC_S_INVALID_BOUND; return n; }
    return n + (ULONG)add;
}
unsigned char *align_ptr(unsigned char *p, ULONG a) { return (unsigned char *)(((ULONG_PTR)p + a) & ~(ULONG_PTR)a); }
template <class T> void put(unsigned char *&p, T v) { memcpy(p, &v, sizeof v); p += sizeof v; }
/* non-zero 32-bit NDR referent ID for any non-NULL pointer (even 4 GiB-aligned 64-bit pointers) */
DWORD ref_id(const void *p)
{
    if (!p) return 0;
    DWORD lo = (DWORD)(ULONG_PTR)p;
    return lo ? lo : 1u;
}
/* bounds-checked wire cursor enforcing BufferEnd from USER_MARSHAL_CB when available;
 * records error status without raising inside C++ frames so exported boundaries raise cleanly */
struct Wire {
    unsigned char *p;
    unsigned char *end;
    int depth = 0;
    bool failed = false;
    DWORD err = 0;
    bool fail(DWORD code) { if (!err) err = code; failed = true; return false; }
    bool align(ULONG a)
    {
        if (!p) return fail(RPC_X_BAD_STUB_DATA);
        uintptr_t cur = (uintptr_t)p;
        uintptr_t next = (cur + a) & ~(uintptr_t)a;
        if (next < cur || (end && (unsigned char *)next > end)) return fail(RPC_X_BAD_STUB_DATA);
        p = (unsigned char *)next;
        return true;
    }
    bool need(size_t n)
    {
        if (!p) return fail(RPC_X_BAD_STUB_DATA);
        if (end) {
            if (p > end || (size_t)(end - p) < n) return fail(RPC_X_BAD_STUB_DATA);
        } else if (n > (~(uintptr_t)0) - (uintptr_t)p) {
            return fail(RPC_X_BAD_STUB_DATA);
        }
        return true;
    }
    template <class T> bool get(T &v)
    {
        if (!need(sizeof v)) return false;
        memcpy(&v, p, sizeof v);
        p += sizeof v;
        return true;
    }
};
unsigned char *buffer_end_of(const ULONG *flags, unsigned char *buf)
{
    if (!flags || !buf) return nullptr;
    if (!tt_mem_readable(flags, sizeof(USER_MARSHAL_CB_))) return nullptr;
    USER_MARSHAL_CB_ cb;
    memcpy(&cb, flags, sizeof cb);
    if (cb.Signature != 0x55535243u || !cb.pStubMsg || !tt_mem_readable(cb.pStubMsg, sizeof(MIDL_STUB_MESSAGE_))) return nullptr;
    unsigned char *bs = cb.pStubMsg->BufferStart, *be = cb.pStubMsg->BufferEnd;
    if (!be || (bs && (be < bs || buf < bs))) return nullptr;
    return be;
}
Wire make_wire(const ULONG *flags, unsigned char *buf) { return Wire{ buf, buffer_end_of(flags, buf), 0, false, 0 }; }
}   /* namespace */

/* ================================================================== interface pointers */

typedef HRESULT (WINAPI *marshal_t)(IStream_ *, const GUID &, tt::IUnknown *, DWORD, void *, DWORD);
typedef HRESULT (WINAPI *unmarshal_t)(IStream_ *, const GUID &, void **);
typedef HRESULT (WINAPI *sizemax_t)(ULONG *, const GUID &, tt::IUnknown *, DWORD, void *, DWORD);

static ULONG wdtp_size_e(ULONG *flags, ULONG real_flags, ULONG start, tt::IUnknown *unk, const GUID &iid, DWORD *err)
{
    (void)flags;
    if (*err) return start;
    ULONG n = 0;
    if (!unk || api<sizemax_t>("ole32", "CoGetMarshalSizeMax")(&n, iid, unk, real_flags & 0xFFFF, nullptr, 0) < 0) return start;
    ULONG s = align_len_checked(start, 3, err);
    return add_len_checked(s, 8ull + (uint64_t)n, err);
}
extern "C" WINAPI ULONG tt_WdtpInterfacePointer_UserSize(ULONG *flags, ULONG real_flags, ULONG start, tt::IUnknown *unk, const GUID &iid)
{
    DWORD err = 0;
    ULONG sz = wdtp_size_e(flags, real_flags, start, unk, iid, &err);
    if (err) raise(err);
    return sz;
}
static unsigned char *wdtp_marshal_e(ULONG *flags, ULONG real_flags, unsigned char *buf, tt::IUnknown *unk, const GUID &iid, DWORD *err)
{
    (void)flags;
    if (*err) return buf;
    IStream_ *st = tt_create_memory_stream();
    if (!st) { *err = RPC_X_NO_MEMORY; return buf; }
    if (api<marshal_t>("ole32", "CoMarshalInterface")(st, iid, unk, real_flags & 0xFFFF, nullptr, 0 /* MSHLFLAGS_NORMAL */) < 0) { st->Release(); return buf; }
    uint64_t size = 0;
    st->Seek(0, 1, &size);
    st->Seek(0, 0, nullptr);
    if (size > 0xFFFFFFFFull) { st->Release(); *err = RPC_S_INVALID_BOUND; return buf; }
    buf = align_ptr(buf, 3);
    put<DWORD>(buf, (DWORD)size);   /* MInterfacePointer: ulCntData, then the conformant byte array */
    put<DWORD>(buf, (DWORD)size);
    ULONG got = 0;
    st->Read(buf, (ULONG)size, &got);
    st->Release();
    return buf + (size_t)size;
}
extern "C" WINAPI unsigned char *tt_WdtpInterfacePointer_UserMarshal(ULONG *flags, ULONG real_flags, unsigned char *buf, tt::IUnknown *unk, const GUID &iid)
{
    DWORD err = 0;
    unsigned char *out = wdtp_marshal_e(flags, real_flags, buf, unk, iid, &err);
    if (err) raise(err);
    return out;
}
static void wdtp_unmarshal_w(ULONG *flags, Wire &w, tt::IUnknown **unk, const GUID &iid)
{
    (void)flags;
    if (!w.align(3)) return;
    DWORD size = 0, size2 = 0;
    if (!w.get(size) || !w.get(size2)) return;
    if (size2 != size) { w.fail(RPC_X_BAD_STUB_DATA); return; }
    if (!w.need(size)) return;
    IStream_ *st = tt_create_memory_stream();
    if (!st) { w.fail(RPC_X_NO_MEMORY); return; }
    ULONG put_n = 0;
    st->Write(w.p, size, &put_n);
    st->Seek(0, 0, nullptr);
    tt::IUnknown *old = *unk, *got = nullptr;
    HRESULT hr = api<unmarshal_t>("ole32", "CoUnmarshalInterface")(st, iid, (void **)&got);
    st->Release();
    w.p += size;
    if (hr < 0) { w.fail((DWORD)hr); return; }
    *unk = got;
    if (old) old->Release();
}
extern "C" WINAPI unsigned char *tt_WdtpInterfacePointer_UserUnmarshal(ULONG *flags, unsigned char *buf, tt::IUnknown **unk, const GUID &iid)
{
    Wire w = make_wire(flags, buf);
    wdtp_unmarshal_w(flags, w, unk, iid);
    if (w.err) raise(w.err);
    return w.p;
}
extern "C" WINAPI void tt_WdtpInterfacePointer_UserFree(tt::IUnknown *unk) { if (unk) unk->Release(); }

/* ================================================================== BSTR */

typedef BSTR (WINAPI *bstr_bytelen_t)(const char *, UINT);
typedef UINT (WINAPI *bytelen_t)(BSTR);
static UINT bstr_bytes(BSTR b) { return b ? api<bytelen_t>("oleaut32", "SysStringByteLen")(b) : 0; }

static ULONG bstr_size_e(ULONG *flags, ULONG start, BSTR *s, DWORD *err)
{
    (void)flags;
    if (*err) return start;
    ULONG sz = align_len_checked(start, 3, err);
    uint64_t bytes = bstr_bytes(*s);
    return add_len_checked(sz, 12ull + ((bytes + 1ull) & ~1ull), err);
}
extern "C" WINAPI ULONG tt_BSTR_UserSize(ULONG *flags, ULONG start, BSTR *s)
{
    DWORD err = 0;
    ULONG sz = bstr_size_e(flags, start, s, &err);
    if (err) raise(err);
    return sz;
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
static void bstr_unmarshal_w(Wire &w, BSTR *s)
{
    if (!w.align(3)) return;
    DWORD chars = 0, bytes = 0, chars2 = 0;
    if (!w.get(chars) || !w.get(bytes) || !w.get(chars2)) return;
    uint64_t wire_bytes = (uint64_t)chars * 2;
    if (chars != chars2 || wire_bytes > 0xFFFFFFFEull || wire_bytes > SIZE_MAX || (bytes != 0xFFFFFFFFu && (uint64_t)bytes > wire_bytes)) {
        w.fail(RPC_X_BAD_STUB_DATA);
        return;
    }
    if (!w.need((size_t)wire_bytes)) return;
    if (bytes == 0xFFFFFFFFu) {
        tt_SysFreeString(*s);
        *s = nullptr;
    } else {
        BSTR nb = api<bstr_bytelen_t>("oleaut32", "SysAllocStringByteLen")((const char *)w.p, bytes);
        if (!nb) { w.fail(RPC_X_NO_MEMORY); return; }
        tt_SysFreeString(*s);
        *s = nb;
    }
    w.p += (size_t)wire_bytes;
}
extern "C" WINAPI unsigned char *tt_BSTR_UserUnmarshal(ULONG *flags, unsigned char *buf, BSTR *s)
{
    Wire w = make_wire(flags, buf);
    bstr_unmarshal_w(w, s);
    if (w.err) raise(w.err);
    return w.p;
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

bool cell_count_checked(const SAFEARRAY *sa, ULONG *out)
{
    if (!sa || !sa->cDims) { *out = 0; return true; }
    uint64_t n = 1;
    for (USHORT i = 0; i < sa->cDims; i++) {
        ULONG c = sa->rgsabound[i].cElements;
        if (!c) { *out = 0; return true; }
        if (__builtin_mul_overflow(n, (uint64_t)c, &n) || n > 0xFFFFFFFFull) return false;
    }
    *out = (ULONG)n;
    return true;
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
bool vt_matches_sf(VARTYPE vt, SfType t)
{
    switch (t) {
    case SF_I1: return vt == VT_I1 || vt == VT_UI1;
    case SF_I2: return vt == VT_I2 || vt == VT_UI2 || vt == VT_BOOL;
    case SF_I4: return vt == VT_I4 || vt == VT_UI4 || vt == VT_INT || vt == VT_UINT || vt == VT_R4 || vt == VT_ERROR ||
                       (sizeof(void *) == 4 && (vt == VT_INT_PTR || vt == VT_UINT_PTR));
    case SF_I8: return vt == VT_I8 || vt == VT_UI8 || vt == VT_R8 || vt == VT_DATE || vt == VT_CY ||
                       (sizeof(void *) == 8 && (vt == VT_INT_PTR || vt == VT_UINT_PTR));
    case SF_BSTR: return vt == VT_BSTR;
    case SF_UNKNOWN: return vt == VT_UNKNOWN;
    case SF_DISPATCH: return vt == VT_DISPATCH;
    case SF_HAVEIID: return vt == VT_UNKNOWN || vt == VT_DISPATCH;
    case SF_VARIANT: return vt == VT_VARIANT;
    default: return false;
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

static ULONG variant_size_d(ULONG *flags, ULONG start, VARIANT *v, int depth, DWORD *err);
static unsigned char *variant_marshal_d(ULONG *flags, unsigned char *buf, VARIANT *v, int depth, DWORD *err);
static void variant_unmarshal_w(ULONG *flags, Wire &w, VARIANT *v);
static void variant_free_d(ULONG *flags, VARIANT *v, int depth);

/* an interface pointer in a VARIANT or an array: a non-zero 32-bit referent ID (0 for null), then the MInterfacePointer */
static ULONG iface_size_e(ULONG *flags, ULONG start, const GUID &iid, tt::IUnknown *unk, DWORD *err)
{
    if (*err) return start;
    ULONG n = unk ? wdtp_size_e(flags, flags ? *flags : 0, 0, unk, iid, err) : 0;
    return add_len_checked(start, (uint64_t)n + 4ull, err);
}
static unsigned char *iface_marshal_e(ULONG *flags, unsigned char *buf, const GUID &iid, tt::IUnknown *unk, DWORD *err)
{
    if (*err) return buf;
    put<DWORD>(buf, ref_id(unk));
    return unk ? wdtp_marshal_e(flags, flags ? *flags : 0, buf, unk, iid, err) : buf;
}
static void iface_unmarshal_w(ULONG *flags, Wire &w, const GUID &iid, tt::IUnknown **unk)
{
    DWORD id = 0;
    if (!w.get(id)) return;
    if (!id) { if (*unk) (*unk)->Release(); *unk = nullptr; return; }
    wdtp_unmarshal_w(flags, w, unk, iid);
}

static ULONG safearray_size_d(ULONG *flags, ULONG start, SAFEARRAY **psa, int depth, DWORD *err)
{
    if (*err) return start;
    if (depth >= MAX_WIRE_DEPTH) { *err = RPC_X_BAD_STUB_DATA; return start; }
    ULONG size = add_len_checked(align_len_checked(start, 3, err), 4, err);   /* the pointer's referent ID */
    SAFEARRAY *sa = *psa;
    if (!sa || *err) return size;
    VARTYPE vt;
    SfType t = sf_type(sa, &vt);
    if (t == SF_ERROR || t == SF_RECORD) { *err = t == SF_RECORD ? RPC_S_CANNOT_SUPPORT : (DWORD)DISP_E_BADVARTYPE; return size; }
    ULONG cells = 0;
    if (!cell_count_checked(sa, &cells)) { *err = RPC_S_INVALID_BOUND; return size; }
    uint64_t hdr = (4 + 2 * 2 + 2 * 4) + (4 + 4 + 4) + (t == SF_HAVEIID ? sizeof(GUID) : 0) + (uint64_t)sizeof(SAFEARRAYBOUND) * sa->cDims + 4;
    size = add_len_checked(size, hdr, err);
    if (*err) return size;
    switch (t) {
    case SF_BSTR: for (ULONG i = 0; i < cells && !*err; i++) size = bstr_size_e(flags, size, (BSTR *)sa->pvData + i, err); break;
    case SF_UNKNOWN: case SF_DISPATCH: case SF_HAVEIID: {
        GUID iid = t == SF_DISPATCH ? IID_IDispatch_ : IID_IUnknown;
        if (t == SF_HAVEIID) api<getiid_t>("oleaut32", "SafeArrayGetIID")(sa, &iid);
        for (ULONG i = 0; i < cells && !*err; i++) size = iface_size_e(flags, size, iid, ((tt::IUnknown **)sa->pvData)[i], err);
        break;
    }
    case SF_VARIANT: for (ULONG i = 0; i < cells && !*err; i++) size = variant_size_d(flags, size, (VARIANT *)sa->pvData + i, depth + 1, err); break;
    case SF_I8: size = align_len_checked(size, 7, err); [[fallthrough]];
    default: {
        uint64_t b = (uint64_t)cells * sa->cbElements;
        size = add_len_checked(size, b, err);
        break;
    }
    }
    return size;
}
extern "C" WINAPI ULONG tt_LPSAFEARRAY_UserSize(ULONG *flags, ULONG start, SAFEARRAY **psa)
{
    DWORD err = 0;
    ULONG sz = safearray_size_d(flags, start, psa, 0, &err);
    if (err) raise(err);
    return sz;
}
static unsigned char *safearray_marshal_d(ULONG *flags, unsigned char *buf, SAFEARRAY **psa, int depth, DWORD *err)
{
    if (*err) return buf;
    if (depth >= MAX_WIRE_DEPTH) { *err = RPC_X_BAD_STUB_DATA; return buf; }
    buf = align_ptr(buf, 3);
    SAFEARRAY *sa = *psa;
    put<DWORD>(buf, sa ? 1 : 0);
    if (!sa) return buf;
    VARTYPE vt;
    SfType t = sf_type(sa, &vt);
    if (t == SF_ERROR || t == SF_RECORD) { *err = t == SF_RECORD ? RPC_S_CANNOT_SUPPORT : (DWORD)DISP_E_BADVARTYPE; return buf; }
    ULONG cells = 0;
    if (!cell_count_checked(sa, &cells)) { *err = RPC_S_INVALID_BOUND; return buf; }
    GUID iid = t == SF_DISPATCH ? IID_IDispatch_ : IID_IUnknown;
    if (t == SF_HAVEIID) api<getiid_t>("oleaut32", "SafeArrayGetIID")(sa, &iid);
    put<DWORD>(buf, sa->cDims);
    put<USHORT>(buf, sa->cDims);
    put<USHORT>(buf, sa->fFeatures);
    put<DWORD>(buf, elem_wire_size(sa, t));
    bool have_vt = api<getvt_t>("oleaut32", "SafeArrayGetVartype")(sa, &vt) >= 0;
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
        for (ULONG i = 0; i < cells && !*err; i++) buf = iface_marshal_e(flags, buf, iid, ((tt::IUnknown **)sa->pvData)[i], err);
        break;
    case SF_VARIANT: for (ULONG i = 0; i < cells && !*err; i++) buf = variant_marshal_d(flags, buf, (VARIANT *)sa->pvData + i, depth + 1, err); break;
    case SF_I8: buf = align_ptr(buf, 7); [[fallthrough]];
    default: {
        uint64_t total = 0;
        if (__builtin_mul_overflow((uint64_t)cells, (uint64_t)sa->cbElements, &total) || total > SIZE_MAX) {
            *err = RPC_S_INVALID_BOUND;
            return buf;
        }
        if (total) memcpy(buf, sa->pvData, (size_t)total);
        buf += (size_t)total;
        break;
    }
    }
    return buf;
}
extern "C" WINAPI unsigned char *tt_LPSAFEARRAY_UserMarshal(ULONG *flags, unsigned char *buf, SAFEARRAY **psa)
{
    DWORD err = 0;
    unsigned char *out = safearray_marshal_d(flags, buf, psa, 0, &err);
    if (err) raise(err);
    return out;
}
static void safearray_unmarshal_w(ULONG *flags, Wire &w, SAFEARRAY **psa)
{
    constexpr USHORT AUTOSET = FADF_HAVEIID | FADF_RECORD | FADF_HAVEVARTYPE | FADF_BSTR | FADF_UNKNOWN | FADF_DISPATCH | FADF_VARIANT | 0x2000 /* FADF_CREATEVECTOR */;
    constexpr USHORT NO_COPY = AUTOSET | FADF_STATIC | FADF_EMBEDDED | FADF_AUTO;
    if (w.depth >= MAX_WIRE_DEPTH) { w.fail(RPC_X_BAD_STUB_DATA); return; }
    if (!w.align(3)) return;
    DWORD refid = 0;
    if (!w.get(refid)) return;
    if (!refid) {
        api<sa_t>("oleaut32", "SafeArrayDestroy")(*psa);
        *psa = nullptr;
        return;
    }
    DWORD dims = 0, wire_elem = 0, locks = 0, t_raw = 0, cells = 0, data_ptr = 0;
    USHORT wdims = 0, features = 0;
    if (!w.get(dims) || !w.get(wdims) || !w.get(features) || !w.get(wire_elem) || !w.get(locks) ||
        !w.get(t_raw) || !w.get(cells) || !w.get(data_ptr)) return;
    SfType t = (SfType)t_raw;
    if (dims != wdims || !dims || dims > 64) { w.fail(RPC_S_INVALID_BOUND); return; }
    if (t != SF_I1 && t != SF_I2 && t != SF_I4 && t != SF_I8 && t != SF_BSTR && t != SF_UNKNOWN && t != SF_DISPATCH && t != SF_VARIANT && t != SF_HAVEIID) {
        w.fail(RPC_S_INVALID_TAG);
        return;
    }
    GUID iid = t == SF_DISPATCH ? IID_IDispatch_ : IID_IUnknown;
    if (t == SF_HAVEIID && !w.get(iid)) return;
    SAFEARRAYBOUND bounds[64];
    uint64_t expected = 1;
    for (DWORD i = 0; i < dims; i++) {
        SAFEARRAYBOUND b;
        if (!w.get(b)) return;
        bounds[dims - 1 - i] = b;   /* back to storage order */
        if (!b.cElements) expected = 0;
        else if (expected && (__builtin_mul_overflow(expected, (uint64_t)b.cElements, &expected) || expected > 0xFFFFFFFFull)) {
            w.fail(RPC_S_INVALID_BOUND);
            return;
        }
    }
    DWORD conf = 0;
    if (!w.get(conf)) return;
    if (conf != cells || expected != cells) { w.fail(RPC_S_INVALID_BOUND); return; }
    if (t == SF_I1 || t == SF_I2 || t == SF_I4 || t == SF_I8) {
        DWORD expect_el = t == SF_I1 ? 1u : t == SF_I2 ? 2u : t == SF_I4 ? 4u : 8u;
        if (wire_elem != expect_el) { w.fail(RPC_X_BAD_STUB_DATA); return; }
    }
    if (data_ptr) {
        if (t == SF_I1 || t == SF_I2 || t == SF_I4 || t == SF_I8) {
            uint64_t need_bytes = 0;
            if (__builtin_mul_overflow((uint64_t)cells, (uint64_t)wire_elem, &need_bytes) ||
                need_bytes > 0xFFFFFFFFull || need_bytes > SIZE_MAX) {
                w.fail(RPC_X_BAD_STUB_DATA);
                return;
            }
            if (w.end) {
                unsigned char *p0 = t == SF_I8 ? (unsigned char *)(((uintptr_t)w.p + 7) & ~(uintptr_t)7) : w.p;
                if (p0 < w.p || p0 > w.end || (uint64_t)(w.end - p0) < need_bytes) { w.fail(RPC_X_BAD_STUB_DATA); return; }
            }
        } else if (w.end) {
            uint64_t min_el = t == SF_VARIANT ? VARIANT_WIRE_HEADER : t == SF_BSTR ? 12u : 4u;
            uint64_t min_bytes = 0;
            if (__builtin_mul_overflow((uint64_t)cells, min_el, &min_bytes) || min_bytes > (uint64_t)(w.end - w.p)) {
                w.fail(RPC_X_BAD_STUB_DATA);
                return;
            }
        }
    }
    VARTYPE vt = (VARTYPE)(locks >> 16);
    if (vt && !vt_matches_sf(vt, t)) { w.fail(RPC_S_INVALID_TAG); return; }
    if (!vt) {
        if (t == SF_HAVEIID) vt = (features & FADF_DISPATCH) ? VT_DISPATCH : VT_UNKNOWN;
        else if (t == SF_UNKNOWN) vt = VT_UNKNOWN;
        else if (t == SF_DISPATCH) vt = VT_DISPATCH;
        else if (t == SF_BSTR) vt = VT_BSTR;
        else if (t == SF_VARIANT) vt = VT_VARIANT;
    }
    api<sa_t>("oleaut32", "SafeArrayDestroy")(*psa);
    *psa = nullptr;
    SAFEARRAY *sa = nullptr;
    if (vt) {
        SAFEARRAYBOUND natural[64];   /* SafeArrayCreateEx takes the first dimension first */
        for (DWORD i = 0; i < dims; i++) natural[i] = bounds[dims - 1 - i];
        sa = api<createex_t>("oleaut32", "SafeArrayCreateEx")(vt, dims, natural, t == SF_HAVEIID ? (void *)&iid : nullptr);
    } else if (api<allocdesc_t>("oleaut32", "SafeArrayAllocDescriptor")(dims, &sa) >= 0) {
        memcpy(sa->rgsabound, bounds, sizeof(SAFEARRAYBOUND) * dims);
        sa->cbElements = elem_mem_size(wire_elem, t);
        if (api<sa_t>("oleaut32", "SafeArrayAllocData")(sa) < 0) { api<sa_t>("oleaut32", "SafeArrayDestroyDescriptor")(sa); sa = nullptr; }
    }
    if (!sa) { w.fail(RPC_X_NO_MEMORY); return; }
    constexpr USHORT TYPE_FLAGS = FADF_BSTR | FADF_UNKNOWN | FADF_DISPATCH | FADF_VARIANT | FADF_HAVEIID | FADF_HAVEVARTYPE | FADF_RECORD;
    sa->fFeatures = (USHORT)((sa->fFeatures & (AUTOSET | TYPE_FLAGS)) | (features & ~(NO_COPY | TYPE_FLAGS)));
    if (t == SF_HAVEIID) {
        sa->fFeatures |= FADF_HAVEIID;
        api<setiid_t>("oleaut32", "SafeArraySetIID")(sa, iid);
    }
    ULONG actual_cells = 0;
    bool bad_elem = sa->cbElements != elem_mem_size(wire_elem, t);
    if (bad_elem || !cell_count_checked(sa, &actual_cells) || actual_cells != cells) {
        api<sa_t>("oleaut32", "SafeArrayDestroy")(sa);
        w.fail(bad_elem ? RPC_X_BAD_STUB_DATA : RPC_S_INVALID_BOUND);
        return;
    }
    *psa = sa;
    if (!data_ptr) return;
    w.depth++;
    switch (t) {
    case SF_BSTR: for (DWORD i = 0; i < cells && !w.failed; i++) bstr_unmarshal_w(w, (BSTR *)sa->pvData + i); break;
    case SF_UNKNOWN: case SF_DISPATCH: case SF_HAVEIID:
        for (DWORD i = 0; i < cells && !w.failed; i++) iface_unmarshal_w(flags, w, iid, (tt::IUnknown **)sa->pvData + i);
        break;
    case SF_VARIANT: for (DWORD i = 0; i < cells && !w.failed; i++) variant_unmarshal_w(flags, w, (VARIANT *)sa->pvData + i); break;
    case SF_I8: if (!w.align(7)) break; [[fallthrough]];
    default: {
        uint64_t total = (uint64_t)cells * sa->cbElements;
        if (wire_elem != sa->cbElements || total > SIZE_MAX) { w.fail(RPC_X_BAD_STUB_DATA); break; }
        if (!w.need((size_t)total)) break;
        if (total) memcpy(sa->pvData, w.p, (size_t)total);
        w.p += (size_t)total;
        break;
    }
    }
    w.depth--;
}
extern "C" WINAPI unsigned char *tt_LPSAFEARRAY_UserUnmarshal(ULONG *flags, unsigned char *buf, SAFEARRAY **psa)
{
    Wire w = make_wire(flags, buf);
    safearray_unmarshal_w(flags, w, psa);
    if (w.err) raise(w.err);
    return w.p;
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

static ULONG variant_size_d(ULONG *flags, ULONG start, VARIANT *v, int depth, DWORD *err)
{
    if (*err) return start;
    if (depth >= MAX_WIRE_DEPTH) { *err = RPC_X_BAD_STUB_DATA; return start; }
    if (!v) { *err = RPC_X_NULL_REF_POINTER; return start; }
    VARTYPE vt = v->vt;
    if (!vt_supported(vt)) { *err = vt == VT_RECORD || (vt & VT_TYPEMASK) == VT_RECORD ? RPC_S_CANNOT_SUPPORT : (DWORD)DISP_E_BADVARTYPE; return start; }
    if ((vt & VT_BYREF) && !v->byref) { *err = RPC_X_NULL_REF_POINTER; return start; }
    ULONG size = add_len_checked(align_len_checked(start, 7, err), VARIANT_WIRE_HEADER, err);
    if (vt & VT_BYREF) size = add_len_checked(size, 4, err);
    size = align_len_checked(size, type_align(vt), err);
    size = add_len_checked(size, vt == (VT_VARIANT | VT_BYREF) ? 4 : type_size(vt), err);
    if (*err) return size;
    if (vt & VT_ARRAY) return safearray_size_d(flags, size, vt & VT_BYREF ? (SAFEARRAY **)v->byref : &v->parray, depth + 1, err);
    switch (vt) {
    case VT_BSTR: return bstr_size_e(flags, size, &v->bstrVal, err);
    case VT_BSTR | VT_BYREF: return bstr_size_e(flags, size, v->pbstrVal, err);
    case VT_VARIANT | VT_BYREF: return variant_size_d(flags, size, v->pvarVal, depth + 1, err);
    case VT_UNKNOWN: return iface_size_e(flags, size, IID_IUnknown, v->punkVal, err);
    case VT_UNKNOWN | VT_BYREF: return iface_size_e(flags, size, IID_IUnknown, *(tt::IUnknown **)v->byref, err);
    case VT_DISPATCH: return iface_size_e(flags, size, IID_IDispatch_, (tt::IUnknown *)v->pdispVal, err);
    case VT_DISPATCH | VT_BYREF: return iface_size_e(flags, size, IID_IDispatch_, *(tt::IUnknown **)v->byref, err);
    default: return size;
    }
}
extern "C" WINAPI ULONG tt_VARIANT_UserSize(ULONG *flags, ULONG start, VARIANT *v)
{
    DWORD err = 0;
    ULONG sz = variant_size_d(flags, start, v, 0, &err);
    if (err) raise(err);
    return sz;
}
static unsigned char *variant_marshal_d(ULONG *flags, unsigned char *buf, VARIANT *v, int depth, DWORD *err)
{
    if (*err) return buf;
    if (depth >= MAX_WIRE_DEPTH) { *err = RPC_X_BAD_STUB_DATA; return buf; }
    if (!v) { *err = RPC_X_NULL_REF_POINTER; return buf; }
    VARTYPE vt = v->vt;
    buf = align_ptr(buf, 7);
    if (!vt_supported(vt)) { *err = (vt & VT_TYPEMASK) == VT_RECORD ? RPC_S_CANNOT_SUPPORT : (DWORD)DISP_E_BADVARTYPE; return buf; }
    if ((vt & VT_BYREF) && !v->byref) { *err = RPC_X_NULL_REF_POINTER; return buf; }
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
    if (vt & VT_ARRAY) buf = safearray_marshal_d(flags, buf, vt & VT_BYREF ? (SAFEARRAY **)v->byref : &v->parray, depth + 1, err);
    else switch (vt) {
    case VT_BSTR: buf = tt_BSTR_UserMarshal(flags, buf, &v->bstrVal); break;
    case VT_BSTR | VT_BYREF: buf = tt_BSTR_UserMarshal(flags, buf, v->pbstrVal); break;
    case VT_VARIANT | VT_BYREF: buf = variant_marshal_d(flags, buf, v->pvarVal, depth + 1, err); break;
    case VT_UNKNOWN: buf = iface_marshal_e(flags, buf, IID_IUnknown, v->punkVal, err); break;
    case VT_UNKNOWN | VT_BYREF: buf = iface_marshal_e(flags, buf, IID_IUnknown, *(tt::IUnknown **)v->byref, err); break;
    case VT_DISPATCH: buf = iface_marshal_e(flags, buf, IID_IDispatch_, (tt::IUnknown *)v->pdispVal, err); break;
    case VT_DISPATCH | VT_BYREF: buf = iface_marshal_e(flags, buf, IID_IDispatch_, *(tt::IUnknown **)v->byref, err); break;
    }
    if (*err) return buf;
    DWORD cl = (DWORD)(((buf - start) + 7) >> 3);
    memcpy(start, &cl, 4);
    return buf;
}
extern "C" WINAPI unsigned char *tt_VARIANT_UserMarshal(ULONG *flags, unsigned char *buf, VARIANT *v)
{
    DWORD err = 0;
    unsigned char *out = variant_marshal_d(flags, buf, v, 0, &err);
    if (err) raise(err);
    return out;
}
static void variant_unmarshal_w(ULONG *flags, Wire &w, VARIANT *v)
{
    if (!v) { w.fail(RPC_X_NULL_REF_POINTER); return; }
    if (w.depth >= MAX_WIRE_DEPTH) { w.fail(RPC_X_BAD_STUB_DATA); return; }
    if (!w.align(7)) return;
    DWORD cl_size = 0, rpc_res = 0, arm = 0;
    VARTYPE vt = 0;
    USHORT r1 = 0, r2 = 0, r3 = 0;
    if (!w.get(cl_size) || !w.get(rpc_res) || !w.get(vt) || !w.get(r1) || !w.get(r2) || !w.get(r3) || !w.get(arm)) return;
    if (!vt_supported(vt) || arm != (vt & VT_ARRAY ? (DWORD)(vt & ~VT_TYPEMASK) : vt)) { w.fail(RPC_S_INVALID_TAG); return; }
    ULONG size = type_size(vt);
    if (!w.align(type_align(vt))) return;
    if (vt & VT_BYREF) {
        DWORD byref_sz = 0;
        if (!w.get(byref_sz)) return;
        VARTYPE base = vt & VT_TYPEMASK;
        ULONG wire_sz = base == VT_VARIANT ? 4 : size;
        if (!w.need(wire_sz)) return;
        ULONG mem = (vt & VT_ARRAY) || base == VT_UNKNOWN || base == VT_DISPATCH || base == VT_BSTR ? sizeof(void *) : size;
        if (v->vt != vt) {
            tt_VariantClear(v);
            v->byref = tt_heap_alloc(mem, true);
        } else if (!v->byref) v->byref = tt_heap_alloc(mem, true);
        if (!v->byref) { w.fail(RPC_X_NO_MEMORY); return; }
        if (!(vt & VT_ARRAY) && base != VT_BSTR && base != VT_VARIANT && base != VT_UNKNOWN && base != VT_DISPATCH) memcpy(v->byref, w.p, size);
        w.p += wire_sz;
    } else {
        if (!w.need(size)) return;
        tt_VariantClear(v);
        if ((vt & VT_TYPEMASK) == VT_DECIMAL) memcpy(v, w.p, size);
        else if (!(vt & VT_ARRAY) && vt != VT_BSTR && vt != VT_UNKNOWN && vt != VT_DISPATCH) memcpy(&v->ullVal, w.p, size);
        else v->ullVal = 0;   /* pointers are unmarshalled below, from null */
        w.p += size;
    }
    v->vt = vt;
    if (vt != VT_DECIMAL) { v->wReserved1 = r1; v->wReserved2 = r2; v->wReserved3 = r3; }   /* DECIMAL overlays wReserved1..3 with scale/sign/Hi32 */
    w.depth++;
    if (vt & VT_ARRAY) safearray_unmarshal_w(flags, w, vt & VT_BYREF ? (SAFEARRAY **)v->byref : &v->parray);
    else switch (vt) {
    case VT_BSTR: bstr_unmarshal_w(w, &v->bstrVal); break;
    case VT_BSTR | VT_BYREF: bstr_unmarshal_w(w, v->pbstrVal); break;
    case VT_VARIANT | VT_BYREF: variant_unmarshal_w(flags, w, v->pvarVal); break;
    case VT_UNKNOWN: iface_unmarshal_w(flags, w, IID_IUnknown, &v->punkVal); break;
    case VT_UNKNOWN | VT_BYREF: iface_unmarshal_w(flags, w, IID_IUnknown, (tt::IUnknown **)v->byref); break;
    case VT_DISPATCH: iface_unmarshal_w(flags, w, IID_IDispatch_, (tt::IUnknown **)&v->pdispVal); break;
    case VT_DISPATCH | VT_BYREF: iface_unmarshal_w(flags, w, IID_IDispatch_, (tt::IUnknown **)v->byref); break;
    default: break;
    }
    w.depth--;
}
extern "C" WINAPI unsigned char *tt_VARIANT_UserUnmarshal(ULONG *flags, unsigned char *buf, VARIANT *v)
{
    Wire w = make_wire(flags, buf);
    variant_unmarshal_w(flags, w, v);
    if (w.err) raise(w.err);
    return w.p;
}
static void variant_free_d(ULONG *flags, VARIANT *v, int depth)
{
    if (!v || depth >= MAX_WIRE_DEPTH) return;
    VARTYPE vt = v->vt;
    void *ref = vt & VT_BYREF ? v->byref : nullptr;
    tt_VariantClear(v);   /* clears values; by-reference contents are the unmarshaller's to free */
    if (!ref) return;
    if (vt & VT_ARRAY) tt_LPSAFEARRAY_UserFree(flags, (SAFEARRAY **)ref);
    else switch (vt) {
    case VT_BSTR | VT_BYREF: tt_BSTR_UserFree(flags, (BSTR *)ref); break;
    case VT_VARIANT | VT_BYREF: variant_free_d(flags, (VARIANT *)ref, depth + 1); break;
    case VT_UNKNOWN | VT_BYREF: case VT_DISPATCH | VT_BYREF: if (*(tt::IUnknown **)ref) (*(tt::IUnknown **)ref)->Release(); break;
    }
    tt_heap_free(ref);
}
extern "C" WINAPI void tt_VARIANT_UserFree(ULONG *flags, VARIANT *v)
{
    variant_free_d(flags, v, 0);
}

/* ================================================================== handles (ole32) */

static ULONG handle_size(ULONG *flags, ULONG start)
{
    DWORD err = 0;
    if (ctx_of(flags) == MSHCTX_DIFFERENTMACHINE) err = RPC_S_INVALID_TAG;   /* a local handle cannot go to another machine */
    ULONG sz = add_len_checked(align_len_checked(start, 3, &err), 8, &err);
    if (err) raise(err);
    return sz;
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
    Wire w = make_wire(flags, buf);
    if (w.align(3)) {
        DWORD ctx = 0; LONG hv = 0;
        if (w.get(ctx)) {
            if (ctx != WDT_INPROC_CALL) w.fail(RPC_X_BAD_STUB_DATA);
            else if (w.get(hv)) *h = (HANDLE)(LONG_PTR)hv;   /* user and GDI handles are 32-bit, sign-extended */
        }
    }
    if (w.err) raise(w.err);
    return w.p;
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
    if (!cf || !tt_mem_readable(cf, sizeof(WORD))) { raise(RPC_X_NULL_REF_POINTER); return start; }
    if (flags && !tt_mem_readable(flags, sizeof(ULONG))) { raise(RPC_X_NULL_REF_POINTER); return start; }
    DWORD err = 0;
    ULONG size = add_len_checked(align_len_checked(start, 3, &err), 8, &err);
    WORD fmt = *cf;
    if (!err && fmt >= 0xC000 && ctx_of(flags) == MSHCTX_DIFFERENTMACHINE) {
        WCHAR name[256];
        int n = api<cfname_t>("user32", "GetClipboardFormatNameW")(fmt, name, 255);
        if (!n) err = DV_E_CLIPFORMAT_;
        else size = add_len_checked(size, 12ull + (uint64_t)(n + 1) * 2ull, &err);
    }
    if (err) raise(err);
    return size;
}
extern "C" WINAPI unsigned char *tt_CLIPFORMAT_UserMarshal(ULONG *flags, unsigned char *buf, WORD *cf)
{
    if (!cf || !tt_mem_readable(cf, sizeof(WORD)) || !buf) { raise(RPC_X_NULL_REF_POINTER); return buf; }
    if (flags && !tt_mem_readable(flags, sizeof(ULONG))) { raise(RPC_X_NULL_REF_POINTER); return buf; }
    buf = align_ptr(buf, 3);
    WORD fmt = *cf;
    if (fmt >= 0xC000 && ctx_of(flags) == MSHCTX_DIFFERENTMACHINE) {
        WCHAR name[256];
        int n = api<cfname_t>("user32", "GetClipboardFormatNameW")(fmt, name, 255);
        if (!n) { raise(DV_E_CLIPFORMAT_); return buf; }
        size_t need = 20u + (size_t)(n + 1) * 2u;
        if (!tt_mem_writable(buf, need)) { raise(RPC_X_BAD_STUB_DATA); return buf; }
        put<DWORD>(buf, WDT_REMOTE_CALL);
        put<DWORD>(buf, fmt);   /* the name's referent ID */
        put<DWORD>(buf, (DWORD)n + 1);
        put<DWORD>(buf, 0);
        put<DWORD>(buf, (DWORD)n + 1);
        memcpy(buf, name, (size_t)(n + 1) * 2);
        return buf + (n + 1) * 2;
    }
    if (!tt_mem_writable(buf, 8)) { raise(RPC_X_BAD_STUB_DATA); return buf; }
    put<DWORD>(buf, WDT_INPROC_CALL);
    put<DWORD>(buf, fmt);
    return buf;
}
static void clipformat_unmarshal_w(Wire &w, WORD *cf)
{
    if (!w.align(3)) return;
    DWORD context = 0;
    if (!w.get(context)) return;
    if (context == WDT_INPROC_CALL) { DWORD v = 0; if (w.get(v)) *cf = (WORD)v; return; }
    if (context != WDT_REMOTE_CALL) { w.fail(RPC_S_INVALID_TAG); return; }
    DWORD refid = 0, len = 0, off = 0, act = 0;
    if (!w.get(refid)) return;
    if (!refid) { w.fail(RPC_S_INVALID_BOUND); return; }
    if (!w.get(len) || !w.get(off) || !w.get(act)) return;
    if (off != 0 || act != len || !len || len > 0x10000u) { w.fail(RPC_S_INVALID_BOUND); return; }
    size_t nbytes = (size_t)len * 2;
    if (!w.need(nbytes)) return;
    WCHAR last = 0;
    memcpy(&last, w.p + nbytes - 2, 2);
    if (last != 0) { w.fail(RPC_S_INVALID_BOUND); return; }
    UINT f = 0;
    {
        std::vector<WCHAR> name(len);
        memcpy(name.data(), w.p, nbytes);
        w.p += nbytes;
        f = api<cfreg_t>("user32", "RegisterClipboardFormatW")(name.data());
    }
    if (!f) { w.fail(DV_E_CLIPFORMAT_); return; }
    *cf = (WORD)f;
}
extern "C" WINAPI unsigned char *tt_CLIPFORMAT_UserUnmarshal(ULONG *flags, unsigned char *buf, WORD *cf)
{
    if (!cf || !tt_mem_writable(cf, sizeof(WORD))) { raise(RPC_X_NULL_REF_POINTER); return buf; }
    if (flags && !tt_mem_readable(flags, sizeof(ULONG))) { raise(RPC_X_NULL_REF_POINTER); return buf; }
    Wire w = make_wire(flags, buf);
    clipformat_unmarshal_w(w, cf);
    if (w.err) raise(w.err);
    return w.p;
}
extern "C" WINAPI void tt_CLIPFORMAT_UserFree(ULONG *flags, WORD *cf)
{
    if (flags && !tt_mem_readable(flags, sizeof(ULONG))) { raise(RPC_X_NULL_REF_POINTER); return; }
    if (!cf) return;
    if (!tt_mem_readable(cf, sizeof(WORD))) { raise(RPC_X_NULL_REF_POINTER); return; }
    /* Clipboard formats (both predefined and registered via RegisterClipboardFormatW) are
     * session-owned 16-bit atoms with no user-side allocation to release. */
    WORD fmt = 0;
    memcpy(&fmt, cf, sizeof fmt);
    DWORD ctx = ctx_of(flags);
    (void)fmt;
    (void)ctx;
}

/* ---- HGLOBAL: the handle in-process, the contents otherwise ---- */
typedef SIZE_T (WINAPI *gsize_t)(HANDLE);
typedef void *(WINAPI *glock_t)(HANDLE);
typedef BOOL (WINAPI *gunlock_t)(HANDLE);
typedef HANDLE (WINAPI *galloc_t)(UINT, SIZE_T);
typedef HANDLE (WINAPI *gfree_t)(HANDLE);
extern "C" WINAPI ULONG tt_HGLOBAL_UserSize(ULONG *flags, ULONG start, HANDLE *h)
{
    DWORD err = 0;
    ULONG size = add_len_checked(align_len_checked(start, 3, &err), 4, &err);
    if (ctx_of(flags) == MSHCTX_INPROC) size = add_len_checked(size, sizeof(HANDLE), &err);
    else {
        size = add_len_checked(size, 4, &err);
        if (!err && *h) size = add_len_checked(size, 12ull + (uint64_t)api<gsize_t>("kernel32", "GlobalSize")(*h), &err);
    }
    if (err) raise(err);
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
    DWORD rid = ref_id(*h);
    put<DWORD>(buf, rid);
    if (!*h) return buf;
    SIZE_T sz = api<gsize_t>("kernel32", "GlobalSize")(*h);
    if (sz > 0xFFFFFFFFu) { raise(RPC_S_INVALID_BOUND); return buf; }
    DWORD n = (DWORD)sz;
    put<DWORD>(buf, n);
    put<DWORD>(buf, rid);
    put<DWORD>(buf, n);
    void *mem = api<glock_t>("kernel32", "GlobalLock")(*h);
    if (n && mem) memcpy(buf, mem, n);
    api<gunlock_t>("kernel32", "GlobalUnlock")(*h);
    return buf + n;
}
static void hglobal_unmarshal_w(ULONG *flags, Wire &w, HANDLE *h)
{
    if (!w.align(3)) return;
    DWORD context = 0;
    if (!w.get(context)) return;
    bool inproc = ctx_of(flags) == MSHCTX_INPROC;
    if (inproc) {
        if (context != (sizeof(HANDLE) == 8 ? WDT_INPROC64_CALL : WDT_INPROC_CALL)) { w.fail(RPC_S_INVALID_TAG); return; }
        HANDLE hv = nullptr;
        if (w.get(hv)) *h = hv;
        return;
    }
    if (context != WDT_REMOTE_CALL) { w.fail(RPC_S_INVALID_TAG); return; }
    DWORD handle = 0;
    if (!w.get(handle)) return;
    if (!handle) { *h = nullptr; return; }
    DWORD n = 0, handle2 = 0, n2 = 0;
    if (!w.get(n) || !w.get(handle2) || !w.get(n2)) return;
    if (handle2 != handle || n2 != n) { w.fail(RPC_X_BAD_STUB_DATA); return; }
    if (!w.need(n)) return;
    HANDLE nh = api<galloc_t>("kernel32", "GlobalAlloc")(0x2 /* GMEM_MOVEABLE */, n);
    if (!nh) { w.fail(RPC_X_NO_MEMORY); return; }
    void *mem = api<glock_t>("kernel32", "GlobalLock")(nh);
    if (n && mem) memcpy(mem, w.p, n);
    api<gunlock_t>("kernel32", "GlobalUnlock")(nh);
    *h = nh;
    w.p += n;
}
extern "C" WINAPI unsigned char *tt_HGLOBAL_UserUnmarshal(ULONG *flags, unsigned char *buf, HANDLE *h)
{
    Wire w = make_wire(flags, buf);
    hglobal_unmarshal_w(flags, w, h);
    if (w.err) raise(w.err);
    return w.p;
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
    DWORD err = 0;
    ULONG size = add_len_checked(align_len_checked(start, 3, &err), 4, &err);
    if (ctx_of(flags) == MSHCTX_INPROC) size = add_len_checked(size, 4, &err);
    else {
        size = add_len_checked(size, 4, &err);
        if (!err && *h) {
            LONG n = api<getbits_t>("gdi32", "GetBitmapBits")(*h, 0, nullptr);
            if (n < 0) n = 0;
            size = add_len_checked(size, 4ull + BITMAP_HEADER + (uint64_t)(ULONG)n, &err);
        }
    }
    if (err) raise(err);
    return size;
}
extern "C" WINAPI unsigned char *tt_HBITMAP_UserMarshal(ULONG *flags, unsigned char *buf, HANDLE *h)
{
    buf = align_ptr(buf, 3);
    bool inproc = ctx_of(flags) == MSHCTX_INPROC;
    put<DWORD>(buf, inproc ? WDT_INPROC_CALL : WDT_REMOTE_CALL);
    put<DWORD>(buf, inproc ? (DWORD)(LONG)(LONG_PTR)*h : ref_id(*h));
    if (inproc || !*h) return buf;
    LONG n = api<getbits_t>("gdi32", "GetBitmapBits")(*h, 0, nullptr);
    if (n < 0) n = 0;
    BITMAP_ bm = {};
    api<getobj_t>("gdi32", "GetObjectW")(*h, sizeof bm, &bm);
    put<DWORD>(buf, (DWORD)n);
    memcpy(buf, &bm, BITMAP_HEADER);   /* userBITMAP up to cbSize */
    buf += BITMAP_HEADER;
    api<getbits_t>("gdi32", "GetBitmapBits")(*h, n, buf);
    return buf + n;
}
static void hbitmap_unmarshal_w(ULONG *flags, Wire &w, HANDLE *h)
{
    if (!w.align(3)) return;
    DWORD context = 0;
    if (!w.get(context)) return;
    bool inproc = ctx_of(flags) == MSHCTX_INPROC;
    if (inproc) {
        if (context != WDT_INPROC_CALL) { w.fail(RPC_S_INVALID_TAG); return; }
        LONG hv = 0;
        if (w.get(hv)) *h = (HANDLE)(LONG_PTR)hv;
        return;
    }
    if (context != WDT_REMOTE_CALL) { w.fail(RPC_S_INVALID_TAG); return; }
    DWORD rid = 0;
    if (!w.get(rid)) return;
    if (!rid) { *h = nullptr; return; }
    DWORD n = 0;
    if (!w.get(n) || !w.need(BITMAP_HEADER)) return;
    BITMAP_ bm = {};
    memcpy(&bm, w.p, BITMAP_HEADER);
    w.p += BITMAP_HEADER;
    if (!w.need(n)) return;
    uint64_t bpp = bm.bmBitsPixel ? (uint64_t)bm.bmBitsPixel : 1u;
    uint64_t width_bits = 0, min_stride = 0, stride = 0, row_bytes = 0, need_bits = 0;
    if (bm.bmWidth < 0 || bm.bmHeight < 0 || bm.bmWidthBytes < 0 || !bm.bmPlanes ||
        __builtin_mul_overflow((uint64_t)bm.bmWidth, bpp, &width_bits) ||
        width_bits > UINT64_MAX - 15u ||
        (min_stride = ((width_bits + 15u) / 16u) * 2u, bm.bmWidth > 0 && (uint64_t)bm.bmWidthBytes < min_stride) ||
        (stride = (uint64_t)bm.bmWidthBytes > min_stride ? (uint64_t)bm.bmWidthBytes : min_stride,
         __builtin_mul_overflow((uint64_t)bm.bmHeight, stride, &row_bytes)) ||
        __builtin_mul_overflow(row_bytes, (uint64_t)bm.bmPlanes, &need_bits) ||
        (uint64_t)n < need_bits) {
        w.fail(RPC_X_BAD_STUB_DATA);
        return;
    }
    bm.bmBits = w.p;
    *h = api<createbmi_t>("gdi32", "CreateBitmapIndirect")(&bm);
    w.p += n;
}
extern "C" WINAPI unsigned char *tt_HBITMAP_UserUnmarshal(ULONG *flags, unsigned char *buf, HANDLE *h)
{
    Wire w = make_wire(flags, buf);
    hbitmap_unmarshal_w(flags, w, h);
    if (w.err) raise(w.err);
    return w.p;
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
    DWORD err = 0;
    ULONG size = add_len_checked(align_len_checked(start, 3, &err), 8, &err);
    if (!err && ctx_of(flags) != MSHCTX_INPROC && *h) {
        UINT n = api<palentries_t>("gdi32", "GetPaletteEntries")(*h, 0, 0, nullptr);
        size = add_len_checked(size, 8ull + 4ull * (uint64_t)n, &err);   /* conformance, palVersion + palNumEntries, the entries */
    }
    if (err) raise(err);
    return size;
}
extern "C" WINAPI unsigned char *tt_HPALETTE_UserMarshal(ULONG *flags, unsigned char *buf, HANDLE *h)
{
    buf = align_ptr(buf, 3);
    bool inproc = ctx_of(flags) == MSHCTX_INPROC;
    put<DWORD>(buf, inproc ? WDT_INPROC_CALL : WDT_REMOTE_CALL);
    put<DWORD>(buf, inproc ? (DWORD)(LONG)(LONG_PTR)*h : ref_id(*h));   /* the handle, or the LOGPALETTE's referent ID */
    if (inproc || !*h) return buf;
    UINT n = api<palentries_t>("gdi32", "GetPaletteEntries")(*h, 0, 0, nullptr);
    put<DWORD>(buf, n);
    put<WORD>(buf, 0x300);
    put<WORD>(buf, (WORD)n);
    api<palentries_t>("gdi32", "GetPaletteEntries")(*h, 0, n, buf);
    return buf + 4 * n;
}
static void hpalette_unmarshal_w(ULONG *flags, Wire &w, HANDLE *h)
{
    if (!w.align(3)) return;
    DWORD context = 0;
    if (!w.get(context)) return;
    bool inproc = ctx_of(flags) == MSHCTX_INPROC;
    if (inproc) {
        if (context != WDT_INPROC_CALL) { w.fail(RPC_S_INVALID_TAG); return; }
        LONG hv = 0;
        if (w.get(hv)) *h = (HANDLE)(LONG_PTR)hv;
        return;
    }
    if (context != WDT_REMOTE_CALL) { w.fail(RPC_S_INVALID_TAG); return; }
    DWORD rid = 0;
    if (!w.get(rid)) return;
    if (!rid) { *h = nullptr; return; }
    DWORD n = 0;
    if (!w.get(n)) return;
    if (n > 0xFFFFu) { w.fail(RPC_X_BAD_STUB_DATA); return; }
    size_t pal_bytes = 4 + (size_t)n * 4;
    if (!w.need(pal_bytes)) return;
    WORD pal_num = 0;
    memcpy(&pal_num, w.p + 2, 2);
    if (pal_num != n) { w.fail(RPC_X_BAD_STUB_DATA); return; }
    *h = api<createpal_t>("gdi32", "CreatePalette")(w.p);
    w.p += pal_bytes;
}
extern "C" WINAPI unsigned char *tt_HPALETTE_UserUnmarshal(ULONG *flags, unsigned char *buf, HANDLE *h)
{
    Wire w = make_wire(flags, buf);
    hpalette_unmarshal_w(flags, w, h);
    if (w.err) raise(w.err);
    return w.p;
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
