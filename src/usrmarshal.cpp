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
#include "oaidl.h"
#include "istream.h"
#include "ndr.h"
#include "util/com_alloc.h"
#include "util/com_box.h"
#include "util/com_slots.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/k32_alloc.h"
#include "util/oleaut_decl.h"
#include "util/read_once.h"
#include "util/try_alloc.h"
#include "util/stack_room.h"
#include "util/unwind_lock.h"
#include "util/unwind_undo.h"
#include "util/wire_buf.h"
#include <pthread.h>
#include <unordered_set>
#include <vector>

namespace {
constexpr DWORD WDT_INPROC_CALL = 0x48746457, WDT_REMOTE_CALL = 0x52746457, WDT_INPROC64_CALL = 0x50746457;
constexpr DWORD MSHCTX_DIFFERENTMACHINE = 2, MSHCTX_INPROC = 3;
constexpr DWORD RPC_S_INVALID_TAG = 1733, RPC_S_INVALID_BOUND = 1734, RPC_X_BAD_STUB_DATA = 1783, RPC_X_NO_MEMORY = 14u,
                RPC_S_CANNOT_SUPPORT = 1764, RPC_X_NULL_REF_POINTER = 1780, STATUS_ACCESS_VIOLATION_ = 0xC0000005u;
constexpr DWORD DV_E_CLIPFORMAT_ = 0x8004006A;

static WINAPI __attribute__((noinline)) void raise(DWORD code)
{
    static void *s_re = nullptr;
    ((void (WINAPI *)(DWORD, DWORD, DWORD, const ULONG_PTR *))tt_cached_builtin(&s_re, "kernel32", "RaiseException"))(code, 0, 0, nullptr);
}
static WINAPI __attribute__((noinline)) void raise_av(const void *addr) { tt_raise_av(false, addr); }
#define API_FN(dll, name, ...) ({ static void *slot_ = nullptr; (__VA_ARGS__)tt_cached_builtin(&slot_, "" dll, "" name); })
ULONG flags_val(const ULONG *flags) { return (flags && tt_mem_readable(flags, sizeof(ULONG))) ? *flags : 0u; }
DWORD ctx_of(const ULONG *flags) { return flags_val(flags) & 0xFFFFu; }
using tt::align_len_checked;
using tt::add_len_checked;
using tt::Wire;
using tt::WireWrite;
using tt::buffer_end_of;
using tt::make_wire;
using tt::make_wire_write;
/* deterministic non-zero 32-bit NDR referent ID for any non-NULL pointer (never leaks raw host heap address bits) */
DWORD ref_id(const void *p) { return p ? 0x72657355u : 0u; }

/* track VT_BYREF allocations made by VARIANT_UserUnmarshal so VARIANT_UserFree never frees caller-owned stack memory */
pthread_mutex_t g_byref_lock = PTHREAD_MUTEX_INITIALIZER;
std::unordered_set<void *> g_byref_allocs;
void *byref_alloc(size_t n)
{
    void *p = tt_heap_alloc(n ? n : 1, true);
    if (!p) return nullptr;
    {
        tt::ScopedLock lk(g_byref_lock);
        if (!tt::try_hash_insert_probe(g_byref_allocs)) {
            lk.unlock();
            tt_heap_free(p);
            return nullptr;
        }
        g_byref_allocs.insert(p);
    }
    return p;
}
bool byref_take(void *p)
{
    if (!p) return false;
    tt::ScopedLock lk(g_byref_lock);
    auto it = g_byref_allocs.find(p);
    bool owned = it != g_byref_allocs.end();
    if (owned) g_byref_allocs.erase(it);
    return owned;
}

/* bounds-checked wire cursors live in util/wire_buf.h */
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
    if (!unk) return start;
    HRESULT hr = API_FN("ole32", "CoGetMarshalSizeMax", sizemax_t)(&n, iid, unk, real_flags & 0xFFFF, nullptr, 0);
    if (hr < 0) { *err = (DWORD)hr; return start; }
    ULONG s = align_len_checked(start, 3, err);
    return add_len_checked(s, 8ull + (uint64_t)n, err);
}
extern "C" WINAPI ULONG tt_WdtpInterfacePointer_UserSize(ULONG *flags, ULONG real_flags, ULONG start, tt::IUnknown *unk, const GUID *iid)
{
    if (!unk) return start;
    if (!iid || !tt_mem_readable(iid, sizeof(GUID))) { raise(RPC_X_NULL_REF_POINTER); return start; }
    DWORD err = 0;
    ULONG sz = wdtp_size_e(flags, real_flags, start, unk, *iid, &err);
    if (err) raise(err);
    return sz;
}
static void unwind_release_stream(void *p) { if (p && !tt_unwind_ending) ((IStream_ *)p)->Release(); }
static void unwind_release_com(void *p) { if (p && !tt_unwind_ending) tt::com_release_safe(static_cast<tt::IUnknown *>(p)); }

static void wdtp_marshal_w(ULONG *flags, ULONG real_flags, WireWrite &ww, tt::IUnknown *unk, const GUID &iid)
{
    (void)flags;
    if (ww.failed) return;
    if (!unk) return;   /* Windows writes nothing and raises nothing for a null interface (ole32:usrmarshal.c:705-708) */
    IStream_ *st = tt_create_memory_stream();
    if (!st) { ww.fail(RPC_X_NO_MEMORY); return; }
    HRESULT hr;
    {
        tt::UnwindUndo st_undo(st, unwind_release_stream);
        hr = API_FN("ole32", "CoMarshalInterface", marshal_t)(st, iid, unk, real_flags & 0xFFFF, nullptr, 0 /* MSHLFLAGS_NORMAL */);
        st_undo.end();
    }
    if (hr < 0) { st->Release(); ww.fail((DWORD)hr); return; }
    auto abort_marshal = [&]() {
        if (st->Seek(0, 0, nullptr) >= 0) {
            typedef HRESULT (WINAPI *crmd_t)(IStream_ *);
            if (auto crmd = API_FN("ole32", "CoReleaseMarshalData", crmd_t)) {
                tt::UnwindUndo st_undo(st, unwind_release_stream);
                crmd(st);
                st_undo.end();
            }
        }
        st->Release();
    };
    uint64_t size = 0;
    if (st->Seek(0, 1, &size) < 0 || st->Seek(0, 0, nullptr) < 0) { abort_marshal(); ww.fail(RPC_X_BAD_STUB_DATA); return; }
    if (size > 0xFFFFFFFFull) { abort_marshal(); ww.fail(RPC_S_INVALID_BOUND); return; }
    if (!ww.align(3) || !ww.put<DWORD>((DWORD)size) || !ww.put<DWORD>((DWORD)size) || !ww.need((size_t)size)) { abort_marshal(); return; }
    ULONG got = 0;
    if (size && (st->Read(ww.p, (ULONG)size, &got) < 0 || got != (ULONG)size)) { abort_marshal(); ww.fail(RPC_X_BAD_STUB_DATA); return; }
    st->Release();
    ww.p += (size_t)size;
}
extern "C" WINAPI unsigned char *tt_WdtpInterfacePointer_UserMarshal(ULONG *flags, ULONG real_flags, unsigned char *buf, tt::IUnknown *unk, const GUID *iid)
{
    if (!unk) return buf;
    if (!iid || !tt_mem_readable(iid, sizeof(GUID))) { raise(RPC_X_NULL_REF_POINTER); return buf; }
    WireWrite ww = make_wire_write(flags, buf);
    wdtp_marshal_w(flags, real_flags, ww, unk, *iid);
    if (ww.err) raise(ww.err);
    return ww.p;
}
static void wdtp_unmarshal_w(ULONG *flags, Wire &w, tt::IUnknown **unk, const GUID &iid)
{
    (void)flags;
    if (!unk || !tt_mem_writable(unk, sizeof(*unk))) { w.fail(RPC_X_NULL_REF_POINTER); return; }
    if (!w.align(3)) return;
    DWORD size = 0, size2 = 0;
    if (!w.get(size) || !w.get(size2)) return;
    if (size2 != size) { w.fail(RPC_X_BAD_STUB_DATA); return; }
    if (!w.need(size)) return;
    IStream_ *st = tt_create_memory_stream();
    if (!st) { w.fail(RPC_X_NO_MEMORY); return; }
    ULONG put_n = 0;
    if (size && (st->Write(w.p, size, &put_n) < 0 || put_n != size)) { st->Release(); w.fail(RPC_X_BAD_STUB_DATA); return; }
    st->Seek(0, 0, nullptr);
    tt::IUnknown *old = *unk, *got = nullptr;
    HRESULT hr;
    {
        tt::UnwindUndo st_undo(st, unwind_release_stream);
        hr = API_FN("ole32", "CoUnmarshalInterface", unmarshal_t)(st, iid, (void **)&got);
        st_undo.end();
    }
    st->Release();
    w.p += size;
    if (hr < 0) { w.fail((DWORD)hr); return; }
    *unk = got;
    tt::com_release_safe(old);
}
extern "C" WINAPI unsigned char *tt_WdtpInterfacePointer_UserUnmarshal(ULONG *flags, unsigned char *buf, tt::IUnknown **unk, const GUID *iid)
{
    if (!iid || !tt_mem_readable(iid, sizeof(GUID))) { raise(RPC_X_NULL_REF_POINTER); return buf; }
    Wire w = make_wire(flags, buf);
    wdtp_unmarshal_w(flags, w, unk, *iid);
    if (w.err) raise(w.err);
    return w.p;
}
extern "C" WINAPI void tt_WdtpInterfacePointer_UserFree(tt::IUnknown *unk) { tt::com_release_safe(unk); }

/* ================================================================== BSTR */

static bool bstr_probe_bytes(BSTR b, DWORD *bytes_out)
{
    if (!b) { *bytes_out = 0; return true; }
    if ((uintptr_t)b < 4 || !tt_mem_readable((const uint8_t *)b - 4, 4 + sizeof(WCHAR))) return false;
    DWORD len = 0;
    if (!tt_probe_peek_copy(&len, (const uint8_t *)b - 4, 4)) return false;
    *bytes_out = len;
    return true;
}

static ULONG bstr_size_e(ULONG *flags, ULONG start, BSTR *s, DWORD *err)
{
    (void)flags;
    if (*err) return start;
    if (!s) { *err = RPC_X_NULL_REF_POINTER; return start; }
    if (!tt_mem_readable(s, sizeof(*s))) { *err = STATUS_ACCESS_VIOLATION_; return start; }
    BSTR b = nullptr;
    tt_read_once(b, s);
    DWORD bytes = 0;
    if (!bstr_probe_bytes(b, &bytes)) { *err = STATUS_ACCESS_VIOLATION_; return start; }
    ULONG sz = align_len_checked(start, 3, err);
    return add_len_checked(sz, 12ull + (((uint64_t)bytes + 1ull) & ~1ull), err);
}
extern "C" WINAPI ULONG tt_BSTR_UserSize(ULONG *flags, ULONG start, BSTR *s)
{
    if (!s) return start;
    DWORD err = 0;
    ULONG sz = bstr_size_e(flags, start, s, &err);
    if (err) raise(err);
    return sz;
}
static void bstr_marshal_w(WireWrite &ww, BSTR *s)
{
    if (ww.failed) return;
    if (!s) { ww.fail(RPC_X_NULL_REF_POINTER); return; }
    if (!tt_mem_readable(s, sizeof(*s))) { ww.fail(STATUS_ACCESS_VIOLATION_); return; }
    BSTR b = nullptr;
    tt_read_once(b, s);
    DWORD bytes_dw = 0;
    if (!bstr_probe_bytes(b, &bytes_dw)) { ww.fail(STATUS_ACCESS_VIOLATION_); return; }
    if (!ww.align(3)) return;
    uint64_t bytes = bytes_dw;
    uint64_t chars = (bytes + 1ull) / 2ull;
    uint64_t wire_bytes = chars * 2ull;
    if (bytes == 0xFFFFFFFFu || wire_bytes > 0xFFFFFFFEull || wire_bytes > SIZE_MAX) { ww.fail(RPC_S_INVALID_BOUND); return; }
    if (wire_bytes && (!b || !tt_mem_readable(b, (size_t)wire_bytes))) { ww.fail(STATUS_ACCESS_VIOLATION_); return; }
    if (!ww.put<DWORD>((DWORD)chars)) return;                        /* FLAGGED_WORD_BLOB: max count, */
    if (!ww.put<DWORD>(b ? (DWORD)bytes : 0xFFFFFFFFu)) return;      /* byte length (all ones: a null BSTR), */
    if (!ww.put<DWORD>((DWORD)chars)) return;                        /* count, the characters */
    if (wire_bytes) ww.write(b, (size_t)wire_bytes);                 /* an odd byte count ends in the BSTR's terminator */
}
extern "C" WINAPI unsigned char *tt_BSTR_UserMarshal(ULONG *flags, unsigned char *buf, BSTR *s)
{
    if (!s) return buf;
    WireWrite ww = make_wire_write(flags, buf);
    bstr_marshal_w(ww, s);
    if (ww.err) raise(ww.err);
    return ww.p;
}
static void bstr_unmarshal_w(Wire &w, BSTR *s)
{
    if (!s) { w.fail(RPC_X_NULL_REF_POINTER); return; }
    if (!tt_mem_writable(s, sizeof(*s))) { w.fail(STATUS_ACCESS_VIOLATION_); return; }
    BSTR old = nullptr;
    tt_read_once(old, s);
    if (old && ((uintptr_t)old < 4 || !tt_mem_readable((const uint8_t *)old - 4, 4 + sizeof(WCHAR)))) {
        w.fail(STATUS_ACCESS_VIOLATION_);
        return;
    }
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
        if (old) tt_SysFreeString(old);
        *s = nullptr;
    } else {
        BSTR nb = tt_SysAllocStringByteLen((const char *)w.p, bytes);
        if (!nb) { w.fail(RPC_X_NO_MEMORY); return; }
        if (old) tt_SysFreeString(old);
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
    if (!s) return;
    if (!tt_mem_writable(s, sizeof(*s))) { raise_av(s); return; }
    BSTR b = nullptr;
    tt_read_once(b, s);
    if (b) {
        if ((uintptr_t)b < 4 || !tt_mem_readable((const uint8_t *)b - 4, 4 + sizeof(WCHAR))) {
            raise_av((const uint8_t *)b - 4);
            return;
        }
        tt_SysFreeString(b);
    }
    *s = nullptr;
}

/* ================================================================== SAFEARRAY */

namespace {
enum SfType : DWORD { SF_ERROR = VT_ERROR, SF_I1 = VT_I1, SF_I2 = VT_I2, SF_I4 = VT_I4, SF_I8 = VT_I8, SF_BSTR = VT_BSTR, SF_UNKNOWN = VT_UNKNOWN,
                      SF_DISPATCH = VT_DISPATCH, SF_VARIANT = VT_VARIANT, SF_RECORD = VT_RECORD, SF_HAVEIID = VT_UNKNOWN | 0x8000 };
typedef HRESULT (WINAPI *getvt_t)(SAFEARRAY *, VARTYPE *);
typedef HRESULT (WINAPI *getiid_t)(SAFEARRAY *, GUID *);
typedef HRESULT (WINAPI *getri_t)(SAFEARRAY *, IRecordInfo **);
typedef HRESULT (WINAPI *getri_guids_t)(const GUID *, ULONG, ULONG, LCID, const GUID *, IRecordInfo **);
typedef SAFEARRAY *(WINAPI *createex_t)(VARTYPE, UINT, SAFEARRAYBOUND *, void *);
typedef HRESULT (WINAPI *allocdesc_t)(UINT, SAFEARRAY **);
typedef HRESULT (WINAPI *sa_t)(SAFEARRAY *);
typedef HRESULT (WINAPI *setiid_t)(SAFEARRAY *, const GUID &);
const GUID IID_IRecordInfo_ = { 0x0000002F, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
const GUID GUID_NULL_ = { 0, 0, 0, { 0, 0, 0, 0, 0, 0, 0, 0 } };

bool probe_safearray_desc(SAFEARRAY *sa, bool writable, USHORT *dims_out)
{
    if (!sa) return false;
    if (writable ? !tt_mem_writable(sa, sizeof(SAFEARRAY)) : !tt_mem_readable(sa, sizeof(SAFEARRAY)))
        return false;
    USHORT dims = 0;
    tt_read_once(dims, &sa->cDims);
    if (dims > 1) {
        size_t extra = 0, total = 0;
        if (__builtin_mul_overflow((size_t)(dims - 1), sizeof(SAFEARRAYBOUND), &extra) ||
            __builtin_add_overflow(sizeof(SAFEARRAY), extra, &total))
            return false;
        if (writable ? !tt_mem_writable(sa, total) : !tt_mem_readable(sa, total))
            return false;
    }
    *dims_out = dims;
    return true;
}
bool cell_count_checked(const SAFEARRAY *sa, USHORT dims, ULONG *out)
{
    if (!sa || !dims) { *out = 0; return true; }
    uint64_t n = 1;
    for (USHORT i = 0; i < dims; i++) {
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
    if (API_FN("oleaut32", "SafeArrayGetVartype", getvt_t)(sa, &vt) < 0) {
        if (sa->fFeatures & FADF_VARIANT) vt = VT_VARIANT;
        else switch (sa->cbElements) {
            case 1: vt = VT_I1; break;
            case 2: vt = VT_I2; break;
            case 4: vt = VT_I4; break;
            case 8: vt = VT_I8; break;
            default: return SF_ERROR;
        }
    }
    *vt_out = (sa->fFeatures & FADF_HAVEIID) ? 0 : vt;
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
    case SF_RECORD: return vt == VT_RECORD;
    default: return false;
    }
}
constexpr ULONG VARIANT_WIRE_HEADER = 20;   /* clSize, rpcReserved, vt, 3 reserved, switch_is */
DWORD elem_wire_size(ULONG cb_el, SfType t)
{
    switch (t) {
    case SF_BSTR: case SF_HAVEIID: case SF_UNKNOWN: case SF_DISPATCH: return 4;
    case SF_VARIANT: return VARIANT_WIRE_HEADER - 4;
    default: return cb_el;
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
static void variant_marshal_w(ULONG *flags, WireWrite &ww, VARIANT *v);
static void variant_unmarshal_w(ULONG *flags, Wire &w, VARIANT *v);
static void variant_free_d(ULONG *flags, VARIANT *v, int depth, bool *freed_byref_ri = nullptr);
static ULONG iface_size_e(ULONG *flags, ULONG start, const GUID &iid, tt::IUnknown *unk, DWORD *err);
static void iface_marshal_w(ULONG *flags, WireWrite &ww, const GUID &iid, tt::IUnknown *unk);
static void iface_unmarshal_w(ULONG *flags, Wire &w, const GUID &iid, tt::IUnknown **unk);

struct RecInfoDesc {
    bool has_guids = false;
    GUID libid{};
    DWORD major = 0, minor = 0;
    LCID lcid = 0;
    GUID rec_guid{};
    ULONG rec_size = 0;
};

static bool recinfo_inspect(IRecordInfo *ri, RecInfoDesc &out, DWORD *err)
{
    out = {};
    if (!ri) { *err = RPC_X_NULL_REF_POINTER; return false; }
    if (!tt_probe_com_slots(ri, { 6, 8 })) { *err = STATUS_ACCESS_VIOLATION_; return false; }
    HRESULT hr;
    { tt::AppCall app; hr = ri->GetSize(&out.rec_size); }
    if (hr < 0) { *err = (DWORD)hr; return false; }
    HRESULT ghr;
    { tt::AppCall app; ghr = ri->GetGuid(&out.rec_guid); }
    if (ghr >= 0 && !(out.rec_guid == GUID_NULL_) && tt_probe_com_slots(ri, { 9 })) {
        ITypeInfo *ti = nullptr;
        { tt::AppCall app; ghr = ri->GetTypeInfo(&ti); }
        if (ghr >= 0 && ti) {
            tt::UnwindUndo ti_u(ti, unwind_release_com);
            if (tt_probe_com_slots(ti, { 18 })) {
                ITypeLib *tl = nullptr;
                UINT idx = 0;
                { tt::AppCall app; ghr = ti->GetContainingTypeLib(&tl, &idx); }
                if (ghr >= 0 && tl) {
                    tt::UnwindUndo tl_u(tl, unwind_release_com);
                    if (tt_probe_com_slots(tl, { 7, 12 })) {
                        TLIBATTR *la = nullptr;
                        { tt::AppCall app; ghr = tl->GetLibAttr(&la); }
                        if (ghr >= 0 && la) {
                            TLIBATTR copy{};
                            if (tt_peek_copy(&copy, la, sizeof copy)) {
                                out.libid = copy.guid;
                                out.major = copy.wMajorVerNum;
                                out.minor = copy.wMinorVerNum;
                                out.lcid = copy.lcid;
                            }
                            { tt::AppCall app; tl->ReleaseTLibAttr(la); }
                        }
                    }
                    tl_u.end();
                    tt::com_release_safe(tl);
                }
            }
            ti_u.end();
            tt::com_release_safe(ti);
        }
        if (!(out.libid == GUID_NULL_)) {
            IRecordInfo *probe = nullptr;
            if (API_FN("oleaut32", "GetRecordInfoFromGuids", getri_guids_t)(&out.libid, out.major, out.minor, out.lcid, &out.rec_guid, &probe) >= 0 && probe) {
                tt::com_release_safe(probe);
                out.has_guids = true;
            }
        }
    }
    return true;
}

static ULONG recinfo_wire_size(ULONG *flags, ULONG start, IRecordInfo *ri, RecInfoDesc &desc, DWORD *err)
{
    if (*err) return start;
    if (!recinfo_inspect(ri, desc, err)) return start;
    ULONG size = add_len_checked(align_len_checked(start, 3, err), 4, err);   /* mode: 1=guids, 2=iface */
    if (*err) return size;
    if (desc.has_guids)
        return add_len_checked(size, sizeof(GUID) + 12ull + sizeof(GUID), err);
    return iface_size_e(flags, size, IID_IRecordInfo_, ri, err);
}

static void recinfo_marshal_w(ULONG *flags, WireWrite &ww, IRecordInfo *ri, const RecInfoDesc &desc)
{
    if (ww.failed) return;
    if (!ww.align(3)) return;
    if (desc.has_guids) {
        if (!ww.put<DWORD>(1u) || !ww.put<GUID>(desc.libid) || !ww.put<DWORD>(desc.major) ||
            !ww.put<DWORD>(desc.minor) || !ww.put<DWORD>(desc.lcid) || !ww.put<GUID>(desc.rec_guid))
            return;
    } else {
        if (!ww.put<DWORD>(2u)) return;
        iface_marshal_w(flags, ww, IID_IRecordInfo_, ri);
    }
}

static void recinfo_unmarshal_w(ULONG *flags, Wire &w, IRecordInfo **out)
{
    *out = nullptr;
    if (!w.align(3)) return;
    DWORD mode = 0;
    if (!w.get(mode)) return;
    if (mode == 1u) {
        GUID libid{}, rec_guid{};
        DWORD major = 0, minor = 0, lcid = 0;
        if (!w.get(libid) || !w.get(major) || !w.get(minor) || !w.get(lcid) || !w.get(rec_guid)) return;
        IRecordInfo *ri = nullptr;
        HRESULT hr = API_FN("oleaut32", "GetRecordInfoFromGuids", getri_guids_t)(&libid, major, minor, (LCID)lcid, &rec_guid, &ri);
        if (hr < 0 || !ri) { w.fail(hr < 0 ? (DWORD)hr : RPC_X_BAD_STUB_DATA); return; }
        *out = ri;
    } else if (mode == 2u) {
        tt::IUnknown *u = nullptr;
        iface_unmarshal_w(flags, w, IID_IRecordInfo_, &u);
        if (w.failed) return;
        if (!u) { w.fail(RPC_X_NULL_REF_POINTER); return; }
        *out = static_cast<IRecordInfo *>(u);
    } else {
        w.fail(RPC_S_INVALID_TAG);
    }
}

struct RecFieldList {
    std::vector<BSTR> names;
    std::vector<VARIANT> vals;
    void drain_vals()
    {
        while (!vals.empty()) {
            VARIANT tmp = vals.back();
            vals.pop_back();
            tt_VariantClear(&tmp);
        }
    }
    void drain_names()
    {
        while (!names.empty()) {
            BSTR b = names.back();
            names.pop_back();
            if (b) tt_SysFreeString(b);
        }
    }
    ~RecFieldList()
    {
        if (!tt_unwind_ending) drain_vals();
        drain_names();
    }
};

static void drop_rec_field_list(void *p)
{
    auto *fl = static_cast<RecFieldList *>(p);
    if (!fl) return;
    if (!tt_unwind_ending && !fl->vals.empty()) {
        tt::UnwindUndo rearm(fl, drop_rec_field_list, false);
        fl->drain_vals();
        rearm.end();
    }
    fl->drain_names();
    delete fl;
}

struct RecFieldPair {
    BSTR name = nullptr;
    VARIANT val{};
};

static void drop_rec_field_pair(void *p)
{
    auto *q = static_cast<RecFieldPair *>(p);
    if (!q) return;
    if (!tt_unwind_ending && q->val.vt != VT_EMPTY) {
        tt::UnwindUndo rearm(q, drop_rec_field_pair, false);
        VARIANT tmp = q->val;
        tt_VariantInit(&q->val);
        tt_VariantClear(&tmp);
        rearm.end();
    }
    if (q->name) {
        BSTR nm = q->name;
        q->name = nullptr;
        tt_SysFreeString(nm);
    }
    tt_heap_free(q);
}

static void drop_variant_stage(void *p)
{
    auto *v = static_cast<VARIANT *>(p);
    if (!v) return;
    if (!tt_unwind_ending && v->vt != VT_EMPTY) {
        tt::UnwindUndo rearm(v, drop_variant_stage, false);
        VARIANT tmp = *v;
        tt_VariantInit(v);
        tt_VariantClear(&tmp);
        rearm.end();
    }
    tt_heap_free(v);
}

static bool record_extract_fields(IRecordInfo *ri, void *rec, RecFieldList &out)
{
    if (!ri || !rec || !tt_probe_com_slots(ri, { 10, 12, 14 })) return false;
    ULONG *nf_stage = static_cast<ULONG *>(tt_heap_alloc(sizeof(ULONG), true));
    if (!nf_stage) return false;
    tt::UnwindUndo nf_u(nf_stage, tt_heap_free);
    HRESULT hr;
    { tt::AppCall app; hr = ri->GetFieldNames(nf_stage, nullptr); }
    ULONG nf = *nf_stage;
    nf_u.end();
    tt_heap_free(nf_stage);
    if (hr < 0 || !nf) return false;
    if (!tt::try_vec_grow(out.names, nf) || !tt::try_vec_grow(out.vals, nf)) return false;
    struct NamesStage {
        ULONG cap;
        ULONG got;
        BSTR names[1];
    };
    size_t names_bytes = 0, stage_bytes = 0;
    if (!tt::checked_mul((size_t)nf, sizeof(BSTR), &names_bytes) ||
        !tt::checked_add(offsetof(NamesStage, names), names_bytes, &stage_bytes))
        return false;
    auto *st = static_cast<NamesStage *>(tt_heap_alloc(stage_bytes, true));
    if (!st) return false;
    st->cap = nf;
    st->got = nf;
    auto drop_stage = [](void *p) {
        auto *s = static_cast<NamesStage *>(p);
        if (!s) return;
        for (ULONG i = 0; i < s->cap; i++) {
            if (s->names[i]) { tt_SysFreeString(s->names[i]); s->names[i] = nullptr; }
        }
        tt_heap_free(s);
    };
    tt::UnwindUndo st_u(st, drop_stage);
    { tt::AppCall app; hr = ri->GetFieldNames(&st->got, st->names); }
    ULONG got = st->got;
    if (hr < 0 || !got || got > nf) {
        st_u.end();
        drop_stage(st);
        return false;
    }
    out.names.assign(st->names, st->names + got);
    for (ULONG i = got; i < nf; i++) {
        if (st->names[i]) { tt_SysFreeString(st->names[i]); st->names[i] = nullptr; }
    }
    st_u.end();
    tt_heap_free(st);
    auto *fv_stage = static_cast<VARIANT *>(tt_heap_alloc(sizeof(VARIANT), true));
    if (!fv_stage) return false;
    tt_VariantInit(fv_stage);
    tt::UnwindUndo fv_u(fv_stage, drop_variant_stage, false);
    for (ULONG i = 0; i < got; i++) {
        tt_VariantInit(fv_stage);
        { tt::AppCall app; hr = ri->GetField(rec, out.names[i], fv_stage); }
        if (hr < 0) {
            VARIANT tmp = *fv_stage;
            tt_VariantInit(fv_stage);
            tt_VariantClear(&tmp);
            fv_u.end();
            tt_heap_free(fv_stage);
            return false;
        }
        VARIANT fv = *fv_stage;
        tt_VariantInit(fv_stage);
        out.vals.push_back(fv);
    }
    fv_u.end();
    tt_heap_free(fv_stage);
    return true;
}

static ULONG record_payload_size(ULONG *flags, ULONG start, IRecordInfo *ri, void *rec, ULONG rec_size, int depth, DWORD *err)
{
    (void)depth;
    if (*err) return start;
    if (tt_stack_ends(65536)) { *err = RPC_X_BAD_STUB_DATA; return start; }
    ULONG size = add_len_checked(align_len_checked(start, 3, err), 4, err);   /* payload mode: 0=null, 1=fields, 2=raw */
    if (*err || !rec) return size;
    if (rec_size && !tt_mem_readable(rec, rec_size)) { *err = STATUS_ACCESS_VIOLATION_; return size; }
    auto *fl = new (std::nothrow) RecFieldList();
    if (!fl) { *err = RPC_X_NO_MEMORY; return size; }
    tt::UnwindUndo fl_u(fl, drop_rec_field_list, false);
    if (record_extract_fields(ri, rec, *fl)) {
        size = add_len_checked(size, 4, err);   /* field count */
        for (size_t i = 0; i < fl->names.size() && !*err; i++) {
            size = bstr_size_e(flags, size, &fl->names[i], err);
            size = variant_size_d(flags, size, &fl->vals[i], depth + 1, err);
        }
    } else {
        size = add_len_checked(size, 4ull + (uint64_t)rec_size, err);
    }
    fl->drain_vals();
    fl->drain_names();
    fl_u.end();
    delete fl;
    return size;
}

static void record_payload_marshal(ULONG *flags, WireWrite &ww, IRecordInfo *ri, void *rec, ULONG rec_size)
{
    if (ww.failed) return;
    if (tt_stack_ends(65536)) { ww.fail(RPC_X_BAD_STUB_DATA); return; }
    if (!ww.align(3)) return;
    if (!rec) { ww.put<DWORD>(0u); return; }
    if (rec_size && !tt_mem_readable(rec, rec_size)) { ww.fail(STATUS_ACCESS_VIOLATION_); return; }
    auto *fl = new (std::nothrow) RecFieldList();
    if (!fl) { ww.fail(RPC_X_NO_MEMORY); return; }
    tt::UnwindUndo fl_u(fl, drop_rec_field_list, false);
    if (record_extract_fields(ri, rec, *fl)) {
        if (ww.put<DWORD>(1u) && ww.put<DWORD>((DWORD)fl->names.size())) {
            ww.depth++;
            for (size_t i = 0; i < fl->names.size() && !ww.failed; i++) {
                bstr_marshal_w(ww, &fl->names[i]);
                variant_marshal_w(flags, ww, &fl->vals[i]);
            }
            ww.depth--;
        }
    } else {
        if (ww.put<DWORD>(2u) && ww.put<DWORD>(rec_size))
            ww.write(rec, rec_size);
    }
    fl->drain_vals();
    fl->drain_names();
    fl_u.end();
    delete fl;
}

static void record_payload_unmarshal_into(ULONG *flags, Wire &w, IRecordInfo *ri, void *dst_rec, ULONG rec_size, DWORD pmode)
{
    if (pmode == 1u) {
        DWORD nf = 0;
        if (!w.get(nf)) return;
        if (!tt_probe_com_slots(ri, { 12 })) { w.fail(RPC_X_BAD_STUB_DATA); return; }
        w.depth++;
        for (DWORD i = 0; i < nf && !w.failed; i++) {
            auto *fp = static_cast<RecFieldPair *>(tt_heap_alloc(sizeof(RecFieldPair), true));
            if (!fp) { w.fail(RPC_X_NO_MEMORY); break; }
            tt_VariantInit(&fp->val);
            tt::UnwindUndo fp_u(fp, drop_rec_field_pair, false);
            bstr_unmarshal_w(w, &fp->name);
            if (!w.failed) variant_unmarshal_w(flags, w, &fp->val);
            if (!w.failed) {
                HRESULT phr;
                { tt::AppCall app; phr = ri->PutField(4 /* INVOKE_PROPERTYPUT */, dst_rec, fp->name, &fp->val); }
                if (phr < 0) w.fail((DWORD)phr);
            }
            if (fp->val.vt != VT_EMPTY) {
                VARIANT tmp = fp->val;
                tt_VariantInit(&fp->val);
                tt_VariantClear(&tmp);
            }
            if (fp->name) {
                BSTR nm = fp->name;
                fp->name = nullptr;
                tt_SysFreeString(nm);
            }
            fp_u.end();
            tt_heap_free(fp);
        }
        w.depth--;
    } else if (pmode == 2u) {
        DWORD raw_len = 0;
        if (!w.get(raw_len)) return;
        if (raw_len != rec_size) { w.fail(RPC_X_BAD_STUB_DATA); return; }
        if (!w.need(raw_len)) return;
        if (raw_len && !tt_poke_copy(dst_rec, w.p, raw_len)) { w.fail(STATUS_ACCESS_VIOLATION_); return; }
        w.p += raw_len;
    } else {
        w.fail(RPC_S_INVALID_TAG);
    }
}

/* an interface pointer in a VARIANT or an array: a non-zero 32-bit referent ID (0 for null), then the MInterfacePointer */
static ULONG iface_size_e(ULONG *flags, ULONG start, const GUID &iid, tt::IUnknown *unk, DWORD *err)
{
    if (*err) return start;
    ULONG s = add_len_checked(start, 4ull, err);
    return unk ? wdtp_size_e(flags, flags_val(flags), s, unk, iid, err) : s;
}
static void iface_marshal_w(ULONG *flags, WireWrite &ww, const GUID &iid, tt::IUnknown *unk)
{
    if (ww.failed) return;
    DWORD id = 0;
    if (unk) {
        uint32_t low = 0;
        memcpy(&low, &unk, sizeof(low));
        id = (low + 1u) ? (low + 1u) : 1u;
    }
    if (!ww.put<DWORD>(id)) return;
    if (unk) wdtp_marshal_w(flags, flags_val(flags), ww, unk, iid);
}
static void iface_unmarshal_w(ULONG *flags, Wire &w, const GUID &iid, tt::IUnknown **unk)
{
    if (!unk || !tt_mem_writable(unk, sizeof(*unk))) { w.fail(RPC_X_NULL_REF_POINTER); return; }
    DWORD id = 0;
    if (!w.get(id)) return;
    if (!id) {
        tt::IUnknown *old = *unk;
        *unk = nullptr;
        tt::com_release_safe(old);
        return;
    }
    wdtp_unmarshal_w(flags, w, unk, iid);
}

/* elem_iid (LPSAFEARRAY_Size/Marshal/Unmarshal): the interface the elements of an interface array travel as,
 * instead of the array's own (IUnknown, IDispatch or its FADF_HAVEIID one) */
static ULONG safearray_size_d(ULONG *flags, ULONG start, SAFEARRAY **psa, int depth, DWORD *err, const GUID *elem_iid = nullptr)
{
    (void)depth;
    if (*err) return start;
    if (tt_stack_ends(65536)) { *err = RPC_X_BAD_STUB_DATA; return start; }
    if (!psa) { *err = RPC_X_NULL_REF_POINTER; return start; }
    GUID eiid{};
    bool has_eiid = false;
    if (elem_iid) {
        if (!tt_mem_readable(elem_iid, sizeof(GUID))) { *err = RPC_X_NULL_REF_POINTER; return start; }
        memcpy(&eiid, elem_iid, sizeof(eiid));
        has_eiid = true;
    }
    SAFEARRAY *sa = nullptr;
    if (!tt_peek_copy(&sa, psa, sizeof(sa))) { *err = STATUS_ACCESS_VIOLATION_; return start; }
    ULONG size = add_len_checked(align_len_checked(start, 3, err), 4, err);   /* the pointer's referent ID */
    if (!sa || *err) return size;
    USHORT dims = 0;
    if (!probe_safearray_desc(sa, false, &dims)) { *err = STATUS_ACCESS_VIOLATION_; return size; }
    void *pv = sa->pvData;
    ULONG cb_el = sa->cbElements;
    VARTYPE vt;
    SfType t = sf_type(sa, &vt);
    if (t == SF_ERROR) { *err = (DWORD)DISP_E_BADVARTYPE; return size; }
    ULONG cells = 0;
    if (!cell_count_checked(sa, dims, &cells)) { *err = RPC_S_INVALID_BOUND; return size; }
    IRecordInfo *ri = nullptr;
    RecInfoDesc ri_desc{};
    tt::UnwindUndo ri_u(nullptr, unwind_release_com, false);
    if (t == SF_RECORD) {
        HRESULT rhr = API_FN("oleaut32", "SafeArrayGetRecordInfo", getri_t)(sa, &ri);
        if (rhr < 0 || !ri) { *err = RPC_X_NULL_REF_POINTER; return size; }
        ri_u.held(ri);
    }
    uint64_t hdr = (4 + 2 * 2 + 2 * 4) + (4 + 4 + 4) + (t == SF_HAVEIID ? sizeof(GUID) : 0);
    size = add_len_checked(size, hdr, err);
    if (t == SF_RECORD && !*err) size = recinfo_wire_size(flags, size, ri, ri_desc, err);
    size = add_len_checked(size, (uint64_t)sizeof(SAFEARRAYBOUND) * dims + 4, err);
    if (*err || !pv) { ri_u.end(); tt::com_release_safe(ri); return size; }
    switch (t) {
    case SF_BSTR: {
        uint64_t need = 0;
        if (__builtin_mul_overflow((uint64_t)cells, (uint64_t)sizeof(BSTR), &need) || need > SIZE_MAX) { *err = RPC_S_INVALID_BOUND; break; }
        if (need && !tt_mem_readable(pv, (size_t)need)) { *err = STATUS_ACCESS_VIOLATION_; break; }
        size = add_len_checked(size, (uint64_t)cells * 4ull, err);
        for (ULONG i = 0; i < cells && !*err; i++) {
            BSTR b = nullptr;
            if (!tt_peek_copy(&b, (const BSTR *)pv + i, sizeof(b))) { *err = STATUS_ACCESS_VIOLATION_; break; }
            if (b) size = bstr_size_e(flags, size, &b, err);
        }
        break;
    }
    case SF_UNKNOWN: case SF_DISPATCH: case SF_HAVEIID: {
        uint64_t need = 0;
        if (__builtin_mul_overflow((uint64_t)cells, (uint64_t)sizeof(tt::IUnknown *), &need) || need > SIZE_MAX) { *err = RPC_S_INVALID_BOUND; break; }
        if (need && !tt_mem_readable(pv, (size_t)need)) { *err = STATUS_ACCESS_VIOLATION_; break; }
        GUID iid = t == SF_DISPATCH ? IID_IDispatch_ : IID_IUnknown;
        if (t == SF_HAVEIID) API_FN("oleaut32", "SafeArrayGetIID", getiid_t)(sa, &iid);
        if (has_eiid) iid = eiid;
        for (ULONG i = 0; i < cells && !*err; i++) {
            tt::IUnknown *u = nullptr;
            if (!tt_peek_copy(&u, (tt::IUnknown *const *)pv + i, sizeof(u))) { *err = STATUS_ACCESS_VIOLATION_; break; }
            size = iface_size_e(flags, size, iid, u, err);
        }
        break;
    }
    case SF_VARIANT: {
        uint64_t need = 0;
        if (__builtin_mul_overflow((uint64_t)cells, (uint64_t)sizeof(VARIANT), &need) || need > SIZE_MAX) { *err = RPC_S_INVALID_BOUND; break; }
        if (need && !tt_mem_readable(pv, (size_t)need)) { *err = STATUS_ACCESS_VIOLATION_; break; }
        size = add_len_checked(size, (uint64_t)cells * 4ull, err);
        for (ULONG i = 0; i < cells && !*err; i++) {
            VARIANT *vp = (VARIANT *)pv + i;
            if (!tt_mem_readable(vp, sizeof(VARIANT))) { *err = STATUS_ACCESS_VIOLATION_; break; }
            size = variant_size_d(flags, size, vp, depth + 1, err);
        }
        break;
    }
    case SF_RECORD: {
        uint64_t need = 0;
        if (__builtin_mul_overflow((uint64_t)cells, (uint64_t)cb_el, &need) || need > SIZE_MAX) { *err = RPC_S_INVALID_BOUND; break; }
        if (need && !tt_mem_readable(pv, (size_t)need)) { *err = STATUS_ACCESS_VIOLATION_; break; }
        for (ULONG i = 0; i < cells && !*err; i++)
            size = record_payload_size(flags, size, ri, (uint8_t *)pv + (size_t)i * cb_el, cb_el, depth + 1, err);
        break;
    }
    case SF_I8: size = align_len_checked(size, 7, err); [[fallthrough]];
    default: {
        uint64_t b = 0;
        if (__builtin_mul_overflow((uint64_t)cells, (uint64_t)cb_el, &b) || b > SIZE_MAX) { *err = RPC_S_INVALID_BOUND; break; }
        if (b && !tt_mem_readable(pv, (size_t)b)) { *err = STATUS_ACCESS_VIOLATION_; break; }
        size = add_len_checked(size, b, err);
        break;
    }
    }
    ri_u.end();
    tt::com_release_safe(ri);
    return size;
}
extern "C" WINAPI ULONG tt_LPSAFEARRAY_UserSize(ULONG *flags, ULONG start, SAFEARRAY **psa)
{
    if (!psa) return start;
    DWORD err = 0;
    ULONG sz = safearray_size_d(flags, start, psa, 0, &err);
    if (err) raise(err);
    return sz;
}
static void safearray_marshal_w(ULONG *flags, WireWrite &ww, SAFEARRAY **psa, const GUID *elem_iid = nullptr)
{
    if (ww.failed) return;
    if (tt_stack_ends(65536)) { ww.fail(RPC_X_BAD_STUB_DATA); return; }
    if (!psa) { ww.fail(RPC_X_NULL_REF_POINTER); return; }
    GUID eiid{};
    bool has_eiid = false;
    if (elem_iid) {
        if (!tt_mem_readable(elem_iid, sizeof(GUID))) { ww.fail(RPC_X_NULL_REF_POINTER); return; }
        memcpy(&eiid, elem_iid, sizeof(eiid));
        has_eiid = true;
    }
    if (!ww.align(3)) return;
    SAFEARRAY *sa = nullptr;
    if (!tt_peek_copy(&sa, psa, sizeof(sa))) { ww.fail(STATUS_ACCESS_VIOLATION_); return; }
    if (!ww.put<DWORD>(sa ? 1u : 0u)) return;
    if (!sa) return;
    USHORT dims = 0;
    if (!probe_safearray_desc(sa, false, &dims)) { ww.fail(STATUS_ACCESS_VIOLATION_); return; }
    USHORT feat = sa->fFeatures;
    ULONG cb_el = sa->cbElements;
    ULONG locks = sa->cLocks;
    void *pv = sa->pvData;
    VARTYPE vt;
    SfType t = sf_type(sa, &vt);
    if (t == SF_ERROR) { ww.fail((DWORD)DISP_E_BADVARTYPE); return; }
    ULONG cells = 0;
    if (!cell_count_checked(sa, dims, &cells)) { ww.fail(RPC_S_INVALID_BOUND); return; }
    IRecordInfo *ri = nullptr;
    RecInfoDesc ri_desc{};
    tt::UnwindUndo ri_u(nullptr, unwind_release_com, false);
    if (t == SF_RECORD) {
        HRESULT rhr = API_FN("oleaut32", "SafeArrayGetRecordInfo", getri_t)(sa, &ri);
        if (rhr < 0 || !ri) { ww.fail(RPC_X_NULL_REF_POINTER); return; }
        ri_u.held(ri);
        DWORD ierr = 0;
        if (!recinfo_inspect(ri, ri_desc, &ierr)) { ri_u.end(); tt::com_release_safe(ri); ww.fail(ierr); return; }
    }
    GUID iid = t == SF_DISPATCH ? IID_IDispatch_ : IID_IUnknown;
    if (t == SF_HAVEIID) API_FN("oleaut32", "SafeArrayGetIID", getiid_t)(sa, &iid);
    bool have_vt = !(feat & FADF_HAVEIID) && API_FN("oleaut32", "SafeArrayGetVartype", getvt_t)(sa, &vt) >= 0;
    DWORD wire_el = elem_wire_size(cb_el, t);
    if (!ww.put<DWORD>(dims) || !ww.put<USHORT>(dims) || !ww.put<USHORT>(feat) ||
        !ww.put<DWORD>(wire_el) || !ww.put<DWORD>((USHORT)locks | (DWORD)(have_vt ? vt : 0) << 16) ||
        !ww.put<DWORD>(t) || !ww.put<DWORD>(cells) || !ww.put<DWORD>(pv ? 2u : 0u)) { ri_u.end(); tt::com_release_safe(ri); return; }
    if (t == SF_HAVEIID && !ww.put<GUID>(iid)) { ri_u.end(); tt::com_release_safe(ri); return; }
    if (t == SF_RECORD) { recinfo_marshal_w(flags, ww, ri, ri_desc); if (ww.failed) { ri_u.end(); tt::com_release_safe(ri); return; } }
    for (int i = dims - 1; i >= 0; i--) {
        SAFEARRAYBOUND b{};
        if (!tt_peek_copy(&b, &sa->rgsabound[i], sizeof(b))) { ri_u.end(); tt::com_release_safe(ri); ww.fail(STATUS_ACCESS_VIOLATION_); return; }
        if (!ww.put<SAFEARRAYBOUND>(b)) { ri_u.end(); tt::com_release_safe(ri); return; }   /* first dimension first on the wire */
    }
    if (!ww.put<DWORD>(cells)) { ri_u.end(); tt::com_release_safe(ri); return; }
    if (!pv) { ri_u.end(); tt::com_release_safe(ri); return; }
    ww.depth++;
    switch (t) {
    case SF_BSTR: {
        uint64_t need = 0;
        if (__builtin_mul_overflow((uint64_t)cells, (uint64_t)sizeof(BSTR), &need) || need > SIZE_MAX) { ww.fail(RPC_S_INVALID_BOUND); break; }
        if (need && !tt_mem_readable(pv, (size_t)need)) { ww.fail(STATUS_ACCESS_VIOLATION_); break; }
        for (ULONG i = 0; i < cells && !ww.failed; i++) {
            BSTR b = nullptr;
            if (!tt_peek_copy(&b, (const BSTR *)pv + i, sizeof(b))) { ww.fail(STATUS_ACCESS_VIOLATION_); break; }
            ww.put<DWORD>(b ? (0x00020000u + (i & 0xFFFFu)) : 0u);
        }
        for (ULONG i = 0; i < cells && !ww.failed; i++) {
            BSTR b = nullptr;
            if (!tt_peek_copy(&b, (const BSTR *)pv + i, sizeof(b))) { ww.fail(STATUS_ACCESS_VIOLATION_); break; }
            if (b) bstr_marshal_w(ww, &b);
        }
        break;
    }
    case SF_UNKNOWN: case SF_DISPATCH: case SF_HAVEIID: {
        uint64_t need = 0;
        if (__builtin_mul_overflow((uint64_t)cells, (uint64_t)sizeof(tt::IUnknown *), &need) || need > SIZE_MAX) { ww.fail(RPC_S_INVALID_BOUND); break; }
        if (need && !tt_mem_readable(pv, (size_t)need)) { ww.fail(STATUS_ACCESS_VIOLATION_); break; }
        for (ULONG i = 0; i < cells && !ww.failed; i++) {
            tt::IUnknown *u = nullptr;
            if (!tt_peek_copy(&u, (tt::IUnknown *const *)pv + i, sizeof(u))) { ww.fail(STATUS_ACCESS_VIOLATION_); break; }
            iface_marshal_w(flags, ww, has_eiid ? eiid : iid, u);
        }
        break;
    }
    case SF_VARIANT: {
        uint64_t need = 0;
        if (__builtin_mul_overflow((uint64_t)cells, (uint64_t)sizeof(VARIANT), &need) || need > SIZE_MAX) { ww.fail(RPC_S_INVALID_BOUND); break; }
        if (need && !tt_mem_readable(pv, (size_t)need)) { ww.fail(STATUS_ACCESS_VIOLATION_); break; }
        for (ULONG i = 0; i < cells && !ww.failed; i++) ww.put<DWORD>(0x00020000u + (i & 0xFFFFu));
        for (ULONG i = 0; i < cells && !ww.failed; i++) {
            VARIANT *vp = (VARIANT *)pv + i;
            if (!tt_mem_readable(vp, sizeof(VARIANT))) { ww.fail(STATUS_ACCESS_VIOLATION_); break; }
            variant_marshal_w(flags, ww, vp);
        }
        break;
    }
    case SF_RECORD: {
        uint64_t total = 0;
        if (__builtin_mul_overflow((uint64_t)cells, (uint64_t)cb_el, &total) || total > SIZE_MAX) {
            ww.fail(RPC_S_INVALID_BOUND);
            break;
        }
        if (total && !tt_mem_readable(pv, (size_t)total)) { ww.fail(STATUS_ACCESS_VIOLATION_); break; }
        for (ULONG i = 0; i < cells && !ww.failed; i++)
            record_payload_marshal(flags, ww, ri, (uint8_t *)pv + (size_t)i * cb_el, cb_el);
        break;
    }
    case SF_I8: if (!ww.align(7)) break; [[fallthrough]];
    default: {
        uint64_t total = 0;
        if (__builtin_mul_overflow((uint64_t)cells, (uint64_t)cb_el, &total) || total > SIZE_MAX) {
            ww.fail(RPC_S_INVALID_BOUND);
            break;
        }
        if (total && !tt_mem_readable(pv, (size_t)total)) { ww.fail(STATUS_ACCESS_VIOLATION_); break; }
        ww.write(pv, (size_t)total);
        break;
    }
    }
    ww.depth--;
    ri_u.end();
    tt::com_release_safe(ri);
}
extern "C" WINAPI unsigned char *tt_LPSAFEARRAY_UserMarshal(ULONG *flags, unsigned char *buf, SAFEARRAY **psa)
{
    if (!psa) return buf;
    WireWrite ww = make_wire_write(flags, buf);
    safearray_marshal_w(flags, ww, psa);
    if (ww.err) raise(ww.err);
    return ww.p;
}
static void safearray_unmarshal_w(ULONG *flags, Wire &w, SAFEARRAY **psa, const GUID *elem_iid = nullptr)
{
    constexpr USHORT AUTOSET = FADF_HAVEIID | FADF_RECORD | FADF_HAVEVARTYPE | FADF_BSTR | FADF_UNKNOWN | FADF_DISPATCH | FADF_VARIANT | 0x2000 /* FADF_CREATEVECTOR */;
    constexpr USHORT NO_COPY = AUTOSET | FADF_STATIC | FADF_EMBEDDED | FADF_AUTO;
    if (!psa) { w.fail(RPC_X_NULL_REF_POINTER); return; }
    if (!tt_mem_writable(psa, sizeof(*psa))) { w.fail(STATUS_ACCESS_VIOLATION_); return; }
    GUID eiid{};
    bool has_eiid = false;
    if (elem_iid) {
        if (!tt_mem_readable(elem_iid, sizeof(GUID))) { w.fail(RPC_X_NULL_REF_POINTER); return; }
        memcpy(&eiid, elem_iid, sizeof(eiid));
        has_eiid = true;
    }
    if (tt_stack_ends(65536)) { w.fail(RPC_X_BAD_STUB_DATA); return; }
    if (!w.align(3)) return;
    SAFEARRAY *old_sa = nullptr;
    if (!tt_peek_copy(&old_sa, psa, sizeof(old_sa))) { w.fail(STATUS_ACCESS_VIOLATION_); return; }
    DWORD refid = 0;
    if (!w.get(refid)) return;
    if (!refid) {
        if (old_sa) {
            HRESULT dhr = API_FN("oleaut32", "SafeArrayDestroy", sa_t)(old_sa);
            if (dhr < 0) { w.fail((DWORD)dhr); return; }
            SAFEARRAY *z = nullptr;
            if (!tt_poke_copy(psa, &z, sizeof(z))) { w.fail(STATUS_ACCESS_VIOLATION_); return; }
        }
        return;
    }
    DWORD dims = 0, wire_elem = 0, locks = 0, t_raw = 0, cells = 0, data_ptr = 0;
    USHORT wdims = 0, features = 0;
    if (!w.get(dims) || !w.get(wdims) || !w.get(features) || !w.get(wire_elem) || !w.get(locks) ||
        !w.get(t_raw) || !w.get(cells) || !w.get(data_ptr)) return;
    SfType t = (SfType)t_raw;
    if (dims != wdims || !dims || dims > 64) { w.fail(RPC_S_INVALID_BOUND); return; }
    if (t != SF_I1 && t != SF_I2 && t != SF_I4 && t != SF_I8 && t != SF_BSTR && t != SF_UNKNOWN && t != SF_DISPATCH && t != SF_VARIANT && t != SF_HAVEIID && t != SF_RECORD) {
        w.fail(RPC_S_INVALID_TAG);
        return;
    }
    GUID iid = t == SF_DISPATCH ? IID_IDispatch_ : IID_IUnknown;
    if (t == SF_HAVEIID && !w.get(iid)) return;
    IRecordInfo *ri = nullptr;
    tt::UnwindUndo ri_u(nullptr, unwind_release_com, false);
    if (t == SF_RECORD) {
        recinfo_unmarshal_w(flags, w, &ri);
        if (w.failed || !ri) return;
        ri_u.held(ri);
        ULONG ri_sz = 0;
        HRESULT shr = E_FAIL;
        if (tt_probe_com_slots(ri, { 8 })) { tt::AppCall app; shr = ri->GetSize(&ri_sz); }
        if (shr < 0 || ri_sz != wire_elem) {
            ri_u.end();
            tt::com_release_safe(ri);
            w.fail(RPC_X_BAD_STUB_DATA);
            return;
        }
    }
    SAFEARRAYBOUND bounds[64];
    uint64_t expected = 1;
    for (DWORD i = 0; i < dims; i++) {
        SAFEARRAYBOUND b;
        if (!w.get(b)) { ri_u.end(); tt::com_release_safe(ri); return; }
        bounds[dims - 1 - i] = b;   /* back to storage order */
        if (!b.cElements) expected = 0;
        else if (expected && (__builtin_mul_overflow(expected, (uint64_t)b.cElements, &expected) || expected > 0xFFFFFFFFull)) {
            ri_u.end();
            tt::com_release_safe(ri);
            w.fail(RPC_S_INVALID_BOUND);
            return;
        }
    }
    DWORD conf = 0;
    if (!w.get(conf)) { ri_u.end(); tt::com_release_safe(ri); return; }
    if (conf != cells || expected != cells) { ri_u.end(); tt::com_release_safe(ri); w.fail(RPC_S_INVALID_BOUND); return; }
    if (t == SF_I1 || t == SF_I2 || t == SF_I4 || t == SF_I8) {
        DWORD expect_el = t == SF_I1 ? 1u : t == SF_I2 ? 2u : t == SF_I4 ? 4u : 8u;
        if (wire_elem != expect_el) { ri_u.end(); tt::com_release_safe(ri); w.fail(RPC_X_BAD_STUB_DATA); return; }
    }
    uint64_t mem_bytes = 0;
    if (__builtin_mul_overflow((uint64_t)cells, (uint64_t)elem_mem_size(wire_elem, t), &mem_bytes) ||
        mem_bytes > SIZE_MAX) {
        ri_u.end();
        tt::com_release_safe(ri);
        w.fail(RPC_X_BAD_STUB_DATA);
        return;
    }
    if (data_ptr) {
        if (t == SF_I1 || t == SF_I2 || t == SF_I4 || t == SF_I8) {
            uint64_t need_bytes = 0;
            if (__builtin_mul_overflow((uint64_t)cells, (uint64_t)wire_elem, &need_bytes) ||
                need_bytes > 0xFFFFFFFFull || need_bytes > SIZE_MAX) {
                ri_u.end(); tt::com_release_safe(ri);
                w.fail(RPC_X_BAD_STUB_DATA);
                return;
            }
            unsigned char *p0 = t == SF_I8 ? (unsigned char *)(((uintptr_t)w.p + 7) & ~(uintptr_t)7) : w.p;
            if (p0 < w.p || (w.end ? (p0 > w.end || (uint64_t)(w.end - p0) < need_bytes)
                                   : (need_bytes > (~(uintptr_t)0) - (uintptr_t)p0)) ||
                (need_bytes && !tt_mem_readable(p0, (size_t)need_bytes))) {
                ri_u.end(); tt::com_release_safe(ri);
                w.fail(RPC_X_BAD_STUB_DATA);
                return;
            }
        } else {
            uint64_t min_el = 4u;
            uint64_t min_bytes = 0;
            if (__builtin_mul_overflow((uint64_t)cells, min_el, &min_bytes) || min_bytes > SIZE_MAX ||
                (w.end ? min_bytes > (uint64_t)(w.end - w.p)
                       : min_bytes > (~(uintptr_t)0) - (uintptr_t)w.p) ||
                (min_bytes && !tt_mem_readable(w.p, (size_t)min_bytes))) {
                ri_u.end(); tt::com_release_safe(ri);
                w.fail(RPC_X_BAD_STUB_DATA);
                return;
            }
        }
    }
    VARTYPE vt = (VARTYPE)(locks >> 16);
    if (vt && !vt_matches_sf(vt, t)) { ri_u.end(); tt::com_release_safe(ri); w.fail(RPC_S_INVALID_TAG); return; }
    if (!vt) {
        if (t == SF_HAVEIID) vt = (features & FADF_DISPATCH) ? VT_DISPATCH : VT_UNKNOWN;
        else if (t == SF_UNKNOWN) vt = VT_UNKNOWN;
        else if (t == SF_DISPATCH) vt = VT_DISPATCH;
        else if (t == SF_BSTR) vt = VT_BSTR;
        else if (t == SF_VARIANT) vt = VT_VARIANT;
        else if (t == SF_RECORD) vt = VT_RECORD;
    }
    constexpr USHORT TYPE_FLAGS = FADF_BSTR | FADF_UNKNOWN | FADF_DISPATCH | FADF_VARIANT | FADF_HAVEIID | FADF_HAVEVARTYPE | FADF_RECORD;
    SAFEARRAY *sa = nullptr;
    bool reused = false;
    USHORT old_dims = 0;
    if (old_sa && t != SF_RECORD && probe_safearray_desc(old_sa, true, &old_dims) &&
        (old_sa->fFeatures & FADF_STATIC) && !(old_sa->fFeatures & FADF_RECORD) &&
        old_dims == dims && old_sa->pvData && old_sa->cLocks == 0) {
        ULONG old_cells = 0;
        uint64_t old_bytes = 0;
        bool prefix_ok = t == SF_HAVEIID ? (old_sa->fFeatures & FADF_HAVEIID) != 0
                                         : (!vt || (old_sa->fFeatures & FADF_HAVEVARTYPE) != 0);
        bool vt_prefix_writable = !((old_sa->fFeatures & FADF_HAVEVARTYPE) && vt) ||
                                  ((uintptr_t)old_sa >= sizeof(DWORD) && tt_mem_writable((DWORD *)old_sa - 1, sizeof(DWORD)));
        bool data_writable = !mem_bytes || tt_mem_writable(old_sa->pvData, (size_t)mem_bytes);
        if (prefix_ok && vt_prefix_writable && data_writable && cell_count_checked(old_sa, old_dims, &old_cells) &&
            !__builtin_mul_overflow((uint64_t)old_cells, (uint64_t)old_sa->cbElements, &old_bytes) &&
            old_bytes >= mem_bytes) {
            HRESULT dhr = API_FN("oleaut32", "SafeArrayDestroyData", sa_t)(old_sa);
            if (dhr < 0) { w.fail((DWORD)dhr); return; }
            USHORT re_dims = 0;
            if (!probe_safearray_desc(old_sa, true, &re_dims) || re_dims != dims) {
                w.fail(STATUS_ACCESS_VIOLATION_);
                return;
            }
            sa = old_sa;
            reused = true;
            memcpy(sa->rgsabound, bounds, sizeof(SAFEARRAYBOUND) * dims);
            sa->cbElements = elem_mem_size(wire_elem, t);
            USHORT new_type = 0;
            if (t == SF_BSTR) new_type = FADF_BSTR | (sa->fFeatures & FADF_HAVEVARTYPE);
            else if (t == SF_UNKNOWN) new_type = FADF_UNKNOWN | (sa->fFeatures & FADF_HAVEVARTYPE);
            else if (t == SF_DISPATCH) new_type = FADF_DISPATCH | (sa->fFeatures & FADF_HAVEVARTYPE);
            else if (t == SF_VARIANT) new_type = FADF_VARIANT | (sa->fFeatures & FADF_HAVEVARTYPE);
            else if (t == SF_HAVEIID) new_type = FADF_HAVEIID | (features & (FADF_UNKNOWN | FADF_DISPATCH));
            else if (vt) new_type = (sa->fFeatures & FADF_HAVEVARTYPE);
            sa->fFeatures = (USHORT)((sa->fFeatures & (NO_COPY & ~TYPE_FLAGS)) | new_type | (features & ~(NO_COPY | TYPE_FLAGS)));
            if ((sa->fFeatures & FADF_HAVEVARTYPE) && vt) {
                DWORD vt32 = vt;
                if ((uintptr_t)sa < sizeof(DWORD) || !tt_poke_copy((DWORD *)sa - 1, &vt32, sizeof(vt32))) {
                    w.fail(STATUS_ACCESS_VIOLATION_);
                    return;
                }
            }
            if (t == SF_HAVEIID) API_FN("oleaut32", "SafeArraySetIID", setiid_t)(sa, iid);
        }
    }
    if (!reused) {
        if (old_sa) {
            HRESULT dhr = API_FN("oleaut32", "SafeArrayDestroy", sa_t)(old_sa);
            if (dhr < 0) { ri_u.end(); tt::com_release_safe(ri); w.fail((DWORD)dhr); return; }
            SAFEARRAY *z = nullptr;
            if (!tt_poke_copy(psa, &z, sizeof(z))) { ri_u.end(); tt::com_release_safe(ri); w.fail(STATUS_ACCESS_VIOLATION_); return; }
        }
        if (vt) {
            SAFEARRAYBOUND natural[64];   /* SafeArrayCreateEx takes the first dimension first */
            for (DWORD i = 0; i < dims; i++) natural[i] = bounds[dims - 1 - i];
            void *extra = t == SF_HAVEIID ? (void *)&iid : (t == SF_RECORD ? (void *)ri : nullptr);
            sa = API_FN("oleaut32", "SafeArrayCreateEx", createex_t)(vt, dims, natural, extra);
        } else if (API_FN("oleaut32", "SafeArrayAllocDescriptor", allocdesc_t)(dims, &sa) >= 0) {
            memcpy(sa->rgsabound, bounds, sizeof(SAFEARRAYBOUND) * dims);
            sa->cbElements = elem_mem_size(wire_elem, t);
            if (API_FN("oleaut32", "SafeArrayAllocData", sa_t)(sa) < 0) { API_FN("oleaut32", "SafeArrayDestroyDescriptor", sa_t)(sa); sa = nullptr; }
        }
        if (!sa) { ri_u.end(); tt::com_release_safe(ri); w.fail(RPC_X_NO_MEMORY); return; }
        sa->fFeatures = (USHORT)((sa->fFeatures & (AUTOSET | TYPE_FLAGS)) | (features & ~(NO_COPY | TYPE_FLAGS)));
        if (t == SF_HAVEIID) {
            sa->fFeatures |= FADF_HAVEIID;
            API_FN("oleaut32", "SafeArraySetIID", setiid_t)(sa, iid);
        }
    }
    ULONG actual_cells = 0;
    bool bad_elem = sa->cbElements != elem_mem_size(wire_elem, t);
    if (bad_elem || !cell_count_checked(sa, (USHORT)dims, &actual_cells) || actual_cells != cells) {
        if (!reused) API_FN("oleaut32", "SafeArrayDestroy", sa_t)(sa);
        ri_u.end(); tt::com_release_safe(ri);
        w.fail(bad_elem ? RPC_X_BAD_STUB_DATA : RPC_S_INVALID_BOUND);
        return;
    }
    if (!tt_poke_copy(psa, &sa, sizeof(sa))) {
        if (!reused) API_FN("oleaut32", "SafeArrayDestroy", sa_t)(sa);
        ri_u.end(); tt::com_release_safe(ri);
        w.fail(STATUS_ACCESS_VIOLATION_);
        return;
    }
    if (!data_ptr) { ri_u.end(); tt::com_release_safe(ri); return; }
    void *pv = sa->pvData;
    if (mem_bytes && (!pv || !tt_mem_writable(pv, (size_t)mem_bytes))) { ri_u.end(); tt::com_release_safe(ri); w.fail(STATUS_ACCESS_VIOLATION_); return; }
    w.depth++;
    switch (t) {
    case SF_BSTR: {
        uint64_t ref_bytes = (uint64_t)cells * 4ull;
        if (ref_bytes > SIZE_MAX || !w.need((size_t)ref_bytes)) { if (!w.failed) w.fail(RPC_X_BAD_STUB_DATA); break; }
        const unsigned char *ref_p = w.p;
        w.p += (size_t)ref_bytes;
        for (DWORD i = 0; i < cells && !w.failed; i++) {
            DWORD r = 0;
            memcpy(&r, ref_p + (size_t)i * 4, 4);
            if (r) {
                BSTR *slot = (BSTR *)pv + i;
                if (!tt_mem_writable(slot, sizeof(*slot))) { w.fail(STATUS_ACCESS_VIOLATION_); break; }
                bstr_unmarshal_w(w, slot);
            }
        }
        break;
    }
    case SF_UNKNOWN: case SF_DISPATCH: case SF_HAVEIID:
        for (DWORD i = 0; i < cells && !w.failed; i++) iface_unmarshal_w(flags, w, has_eiid ? eiid : iid, (tt::IUnknown **)pv + i);
        break;
    case SF_VARIANT: {
        uint64_t ref_bytes = (uint64_t)cells * 4ull;
        if (ref_bytes > SIZE_MAX || !w.need((size_t)ref_bytes)) { if (!w.failed) w.fail(RPC_X_BAD_STUB_DATA); break; }
        const unsigned char *ref_p = w.p;
        w.p += (size_t)ref_bytes;
        for (DWORD i = 0; i < cells && !w.failed; i++) {
            DWORD r = 0;
            memcpy(&r, ref_p + (size_t)i * 4, 4);
            if (r) {
                VARIANT *slot = (VARIANT *)pv + i;
                if (!tt_mem_writable(slot, sizeof(*slot))) { w.fail(STATUS_ACCESS_VIOLATION_); break; }
                variant_unmarshal_w(flags, w, slot);
            }
        }
        break;
    }
    case SF_RECORD: {
        for (DWORD i = 0; i < cells && !w.failed; i++) {
            if (!w.align(3)) break;
            DWORD pmode = 0;
            if (!w.get(pmode)) break;
            if (pmode == 0u) continue;
            record_payload_unmarshal_into(flags, w, ri, (uint8_t *)pv + (size_t)i * sa->cbElements, sa->cbElements, pmode);
        }
        break;
    }
    case SF_I8: if (!w.align(7)) break; [[fallthrough]];
    default: {
        uint64_t total = (uint64_t)cells * sa->cbElements;
        if (wire_elem != sa->cbElements || total > SIZE_MAX) { w.fail(RPC_X_BAD_STUB_DATA); break; }
        if (!w.need((size_t)total)) break;
        if (total && !tt_poke_copy(pv, w.p, (size_t)total)) { w.fail(STATUS_ACCESS_VIOLATION_); break; }
        w.p += (size_t)total;
        break;
    }
    }
    w.depth--;
    ri_u.end();
    tt::com_release_safe(ri);
}
extern "C" WINAPI unsigned char *tt_LPSAFEARRAY_UserUnmarshal(ULONG *flags, unsigned char *buf, SAFEARRAY **psa)
{
    Wire w = make_wire(flags, buf);
    safearray_unmarshal_w(flags, w, psa);
    if (w.err) raise(w.err);
    return w.p;
}
/* The User* routines with the element interface named by the caller (the typelib marshaller's SAFEARRAY(IFoo *)
 * parameters); a NULL iid is the User* behaviour. */
static WINAPI ULONG tt_LPSAFEARRAY_Size(ULONG *flags, ULONG start, SAFEARRAY **psa, const GUID *iid)
{
    DWORD err = 0;
    ULONG sz = safearray_size_d(flags, start, psa, 0, &err, iid);
    if (err) raise(err);
    return sz;
}
static WINAPI unsigned char *tt_LPSAFEARRAY_Marshal(ULONG *flags, unsigned char *buf, SAFEARRAY **psa, const GUID *iid)
{
    WireWrite ww = make_wire_write(flags, buf);
    safearray_marshal_w(flags, ww, psa, iid);
    if (ww.err) raise(ww.err);
    return ww.p;
}
static WINAPI unsigned char *tt_LPSAFEARRAY_Unmarshal(ULONG *flags, unsigned char *buf, SAFEARRAY **psa, const GUID *iid)
{
    Wire w = make_wire(flags, buf);
    safearray_unmarshal_w(flags, w, psa, iid);
    if (w.err) raise(w.err);
    return w.p;
}
extern "C" WINAPI void tt_LPSAFEARRAY_UserFree(ULONG *flags, SAFEARRAY **psa)
{
    (void)flags;
    SAFEARRAY *sa = nullptr;
    if (!psa || !tt_peek_copy(&sa, psa, sizeof(sa)) || !sa) return;
    if (API_FN("oleaut32", "SafeArrayDestroy", sa_t)(sa) >= 0) {
        SAFEARRAY *z = nullptr;
        tt_poke_copy(psa, &z, sizeof(z));
    }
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
    if (vt & VT_ARRAY) return true;
    switch (base) {
    case VT_EMPTY: case VT_NULL: return (vt & VT_BYREF) == 0;
    case VT_I1: case VT_UI1: case VT_I2: case VT_UI2: case VT_BOOL: case VT_I4: case VT_UI4: case VT_HRESULT:
    case VT_INT: case VT_UINT: case VT_R4: case VT_ERROR: case VT_I8: case VT_UI8: case VT_R8: case VT_DATE: case VT_CY: case VT_DECIMAL:
    case VT_BSTR: case VT_UNKNOWN: case VT_DISPATCH: case VT_RECORD: return true;
    case VT_VARIANT: return (vt & VT_BYREF) != 0;
    default: return false;
    }
}
}   /* namespace */

static ULONG variant_size_d(ULONG *flags, ULONG start, VARIANT *v, int depth, DWORD *err)
{
    (void)depth;
    if (*err) return start;
    if (tt_stack_ends(65536)) { *err = RPC_X_BAD_STUB_DATA; return start; }
    if (!v) { *err = RPC_X_NULL_REF_POINTER; return start; }
    VARIANT sv{};
    if (!tt_peek_copy(&sv, v, sizeof(sv))) { *err = STATUS_ACCESS_VIOLATION_; return start; }
    VARTYPE vt = sv.vt;
    if ((vt & VT_BYREF) && !sv.byref) { *err = RPC_X_NULL_REF_POINTER; return start; }
    if (!vt_supported(vt)) { *err = (DWORD)DISP_E_BADVARTYPE; return start; }
    if (!(vt & VT_ARRAY) && (vt & VT_TYPEMASK) == VT_RECORD && !sv.rec.pRecInfo) {
        *err = RPC_X_NULL_REF_POINTER;
        return start;
    }
    if (vt & VT_BYREF) {
        VARTYPE base = vt & VT_TYPEMASK;
        size_t need_byref = ((vt & VT_ARRAY) || base == VT_BSTR || base == VT_UNKNOWN || base == VT_DISPATCH)
                                ? sizeof(void *) : (base == VT_VARIANT ? sizeof(VARIANT) : (base == VT_RECORD ? 0u : type_size(vt)));
        if (need_byref && !tt_mem_readable(sv.byref, need_byref)) { *err = STATUS_ACCESS_VIOLATION_; return start; }
    }
    ULONG size = add_len_checked(align_len_checked(start, 7, err), VARIANT_WIRE_HEADER, err);
    if (vt & VT_BYREF) size = add_len_checked(size, 4, err);
    size = align_len_checked(size, type_align(vt), err);
    size = add_len_checked(size, vt == (VT_VARIANT | VT_BYREF) ? 4 : type_size(vt), err);
    if (*err) return size;
    if (vt & VT_ARRAY) return safearray_size_d(flags, size, vt & VT_BYREF ? (SAFEARRAY **)sv.byref : &sv.parray, depth + 1, err);
    switch (vt) {
    case VT_BSTR: return bstr_size_e(flags, size, &sv.bstrVal, err);
    case VT_BSTR | VT_BYREF: return bstr_size_e(flags, size, sv.pbstrVal, err);
    case VT_VARIANT | VT_BYREF: return variant_size_d(flags, size, sv.pvarVal, depth + 1, err);
    case VT_UNKNOWN: return iface_size_e(flags, size, IID_IUnknown, sv.punkVal, err);
    case VT_UNKNOWN | VT_BYREF: {
        tt::IUnknown *u = nullptr;
        if (!tt_peek_copy(&u, sv.byref, sizeof(u))) { *err = STATUS_ACCESS_VIOLATION_; return start; }
        return iface_size_e(flags, size, IID_IUnknown, u, err);
    }
    case VT_DISPATCH: return iface_size_e(flags, size, IID_IDispatch_, (tt::IUnknown *)sv.pdispVal, err);
    case VT_DISPATCH | VT_BYREF: {
        tt::IUnknown *u = nullptr;
        if (!tt_peek_copy(&u, sv.byref, sizeof(u))) { *err = STATUS_ACCESS_VIOLATION_; return start; }
        return iface_size_e(flags, size, IID_IDispatch_, u, err);
    }
    case VT_RECORD:
    case VT_RECORD | VT_BYREF: {
        IRecordInfo *ri = static_cast<IRecordInfo *>(sv.rec.pRecInfo);
        RecInfoDesc desc{};
        size = recinfo_wire_size(flags, size, ri, desc, err);
        if (!*err) size = record_payload_size(flags, size, ri, sv.rec.pvRecord, desc.rec_size, depth + 1, err);
        return size;
    }
    default: return size;
    }
}
extern "C" WINAPI ULONG tt_VARIANT_UserSize(ULONG *flags, ULONG start, VARIANT *v)
{
    if (!v) return start;
    DWORD err = 0;
    ULONG sz = variant_size_d(flags, start, v, 0, &err);
    if (err) raise(err);
    return sz;
}
static void variant_marshal_w(ULONG *flags, WireWrite &ww, VARIANT *v)
{
    if (ww.failed) return;
    if (tt_stack_ends(65536)) { ww.fail(RPC_X_BAD_STUB_DATA); return; }
    if (!v) { ww.fail(RPC_X_NULL_REF_POINTER); return; }
    VARIANT sv{};
    if (!tt_peek_copy(&sv, v, sizeof(sv))) { ww.fail(STATUS_ACCESS_VIOLATION_); return; }
    VARTYPE vt = sv.vt;
    if ((vt & VT_BYREF) && !sv.byref) { ww.fail(RPC_X_NULL_REF_POINTER); return; }
    if (!vt_supported(vt)) { ww.fail((DWORD)DISP_E_BADVARTYPE); return; }
    if (!(vt & VT_ARRAY) && (vt & VT_TYPEMASK) == VT_RECORD && !sv.rec.pRecInfo) { ww.fail(RPC_X_NULL_REF_POINTER); return; }
    if (!ww.align(7)) return;
    unsigned char *start = ww.p;
    if (!ww.put<DWORD>(0) || !ww.put<DWORD>(0) || !ww.put<USHORT>(vt) || !ww.put<USHORT>(sv.wReserved1) ||
        !ww.put<USHORT>(sv.wReserved2) || !ww.put<USHORT>(sv.wReserved3) ||
        !ww.put<DWORD>(vt & VT_ARRAY ? (DWORD)(vt & ~VT_TYPEMASK) : (DWORD)vt)) return;   /* the union arm */
    ULONG size = type_size(vt);
    if (!ww.align(type_align(vt))) return;   /* L2: zero-fills 4-byte alignment padding for 8-byte arms */
    if (vt & VT_BYREF) {
        if (!ww.put<DWORD>(size > 4 ? size : 4)) return;
        VARTYPE base = vt & VT_TYPEMASK;
        if (base == VT_VARIANT) {
            if (!ww.put<DWORD>('U' | 's' << 8 | 'e' << 16 | 'r' << 24)) return;   /* a referent ID */
        } else if ((vt & VT_ARRAY) || base == VT_BSTR) {
            void *refp = nullptr;
            if (!tt_peek_copy(&refp, sv.byref, sizeof(refp))) { ww.fail(STATUS_ACCESS_VIOLATION_); return; }
            if (!ww.put<DWORD>(ref_id(refp))) return;   /* H8: never leak raw host pointer bits */
        } else if (size) {
            uint8_t val_buf[16];
            if (size > sizeof(val_buf) || !tt_peek_copy(val_buf, sv.byref, size)) { ww.fail(STATUS_ACCESS_VIOLATION_); return; }
            if (!ww.write(val_buf, size)) return;
        }
    } else {
        if ((vt & VT_TYPEMASK) == VT_DECIMAL) {
            if (!ww.write(&sv, size)) return;   /* DECIMAL overlays the whole VARIANT */
        } else if ((vt & VT_ARRAY) || vt == VT_BSTR) {
            if (!ww.put<DWORD>(ref_id(sv.byref))) return;   /* H8: never leak raw host pointer bits */
        } else if (size) {
            if (!ww.write(&sv.ullVal, size)) return;
        }
    }
    ww.depth++;
    if (vt & VT_ARRAY) safearray_marshal_w(flags, ww, vt & VT_BYREF ? (SAFEARRAY **)sv.byref : &sv.parray);
    else switch (vt) {
    case VT_BSTR: bstr_marshal_w(ww, &sv.bstrVal); break;
    case VT_BSTR | VT_BYREF: bstr_marshal_w(ww, sv.pbstrVal); break;
    case VT_VARIANT | VT_BYREF: variant_marshal_w(flags, ww, sv.pvarVal); break;
    case VT_UNKNOWN: iface_marshal_w(flags, ww, IID_IUnknown, sv.punkVal); break;
    case VT_UNKNOWN | VT_BYREF: {
        tt::IUnknown *u = nullptr;
        if (!tt_peek_copy(&u, sv.byref, sizeof(u))) { ww.fail(STATUS_ACCESS_VIOLATION_); break; }
        iface_marshal_w(flags, ww, IID_IUnknown, u);
        break;
    }
    case VT_DISPATCH: iface_marshal_w(flags, ww, IID_IDispatch_, (tt::IUnknown *)sv.pdispVal); break;
    case VT_DISPATCH | VT_BYREF: {
        tt::IUnknown *u = nullptr;
        if (!tt_peek_copy(&u, sv.byref, sizeof(u))) { ww.fail(STATUS_ACCESS_VIOLATION_); break; }
        iface_marshal_w(flags, ww, IID_IDispatch_, u);
        break;
    }
    case VT_RECORD:
    case VT_RECORD | VT_BYREF: {
        IRecordInfo *ri = static_cast<IRecordInfo *>(sv.rec.pRecInfo);
        RecInfoDesc desc{};
        DWORD ierr = 0;
        if (!recinfo_inspect(ri, desc, &ierr)) { ww.fail(ierr); break; }
        recinfo_marshal_w(flags, ww, ri, desc);
        if (!ww.failed) record_payload_marshal(flags, ww, ri, sv.rec.pvRecord, desc.rec_size);
        break;
    }
    }
    ww.depth--;
    if (ww.failed) return;
    DWORD cl = (DWORD)(((ww.p - start) + 7) >> 3);
    memcpy(start, &cl, 4);
}
extern "C" WINAPI unsigned char *tt_VARIANT_UserMarshal(ULONG *flags, unsigned char *buf, VARIANT *v)
{
    if (!v) return buf;
    WireWrite ww = make_wire_write(flags, buf);
    variant_marshal_w(flags, ww, v);
    if (ww.err) raise(ww.err);
    return ww.p;
}
static void variant_unmarshal_w(ULONG *flags, Wire &w, VARIANT *v)
{
    if (!v) { w.fail(RPC_X_NULL_REF_POINTER); return; }
    if (!tt_mem_writable(v, sizeof(VARIANT))) { w.fail(STATUS_ACCESS_VIOLATION_); return; }
    if (tt_stack_ends(65536)) { w.fail(RPC_X_BAD_STUB_DATA); return; }
    if (!w.align(7)) return;
    unsigned char *var_start = w.p;
    DWORD cl_size = 0, rpc_res = 0, arm = 0;
    VARTYPE vt = 0;
    USHORT r1 = 0, r2 = 0, r3 = 0;
    if (!w.get(cl_size) || !w.get(rpc_res) || !w.get(vt) || !w.get(r1) || !w.get(r2) || !w.get(r3) || !w.get(arm)) return;
    if (cl_size < 3u || (w.end && ((uint64_t)(cl_size - 1u) * 8ull) >= (uint64_t)(w.end - var_start))) {
        w.fail(RPC_X_BAD_STUB_DATA);
        return;
    }
    if (!vt_supported(vt) || arm != (vt & VT_ARRAY ? (DWORD)(vt & ~VT_TYPEMASK) : vt)) { w.fail(RPC_S_INVALID_TAG); return; }
    ULONG size = type_size(vt);
    if (!w.align(type_align(vt))) return;
    if (vt == VT_RECORD || vt == (VT_RECORD | VT_BYREF)) {
        if (vt & VT_BYREF) {
            DWORD byref_sz = 0;
            if (!w.get(byref_sz)) return;
            if (byref_sz != 4u) { w.fail(RPC_X_BAD_STUB_DATA); return; }
        }
        IRecordInfo *ri = nullptr;
        recinfo_unmarshal_w(flags, w, &ri);
        if (w.failed || !ri) return;
        tt::UnwindUndo ri_u(ri, unwind_release_com, false);
        ULONG rec_size = 0;
        HRESULT shr = E_FAIL;
        if (tt_probe_com_slots(ri, { 8 })) { tt::AppCall app; shr = ri->GetSize(&rec_size); }
        if (shr < 0) { ri_u.end(); tt::com_release_safe(ri); w.fail((DWORD)shr); return; }
        if (!w.align(3)) { ri_u.end(); tt::com_release_safe(ri); return; }
        DWORD pmode = 0;
        if (!w.get(pmode)) { ri_u.end(); tt::com_release_safe(ri); return; }
        void *dst_rec = nullptr;
        bool alloc_byref = false;
        bool reused_byref = false;
        if (vt == (VT_RECORD | VT_BYREF)) {
            bool can_reuse = false;
            if (v->vt == vt && v->rec.pvRecord && v->rec.pRecInfo &&
                tt_mem_writable(v->rec.pvRecord, rec_size ? rec_size : 1)) {
                IRecordInfo *old_ri_p = static_cast<IRecordInfo *>(v->rec.pRecInfo);
                if (old_ri_p == ri) {
                    can_reuse = true;
                } else {
                    ULONG old_sz = 0;
                    GUID old_g{}, new_g{};
                    HRESULT ghr1 = E_FAIL, ghr2 = E_FAIL, szhr = E_FAIL;
                    if (tt_probe_com_slots(old_ri_p, { 6, 8 }) && tt_probe_com_slots(ri, { 6 })) {
                        tt::AppCall app;
                        ghr1 = old_ri_p->GetGuid(&old_g);
                        ghr2 = ri->GetGuid(&new_g);
                        szhr = old_ri_p->GetSize(&old_sz);
                    }
                    if (ghr1 >= 0 && ghr2 >= 0 && szhr >= 0 && old_g == new_g && old_sz >= rec_size)
                        can_reuse = true;
                }
            }
            tt::IUnknown *old_ri = nullptr;
            if (can_reuse) {
                dst_rec = v->rec.pvRecord;
                reused_byref = true;
                old_ri = v->rec.pRecInfo;
                if (tt_probe_com_slots(v->rec.pRecInfo, { 4 })) {
                    tt::AppCall app;
                    static_cast<IRecordInfo *>(v->rec.pRecInfo)->RecordClear(dst_rec);
                }
            } else {
                tt::IUnknown *prev_ri = (v->vt == vt) ? v->rec.pRecInfo : nullptr;
                bool prev_ri_freed = false;
                variant_free_d(flags, v, w.depth, &prev_ri_freed);
                if (prev_ri && !prev_ri_freed) old_ri = prev_ri;
                dst_rec = byref_alloc(rec_size);
                if (!dst_rec) {
                    if (old_ri) tt::com_release_safe(old_ri);
                    ri_u.end(); tt::com_release_safe(ri); w.fail(RPC_X_NO_MEMORY); return;
                }
                alloc_byref = true;
            }
            struct ByrefRecGuard {
                IRecordInfo *ri; void *rec; bool active; bool taken; tt::IUnknown *old_ri;
                static void drop(void *p)
                {
                    auto *g = static_cast<ByrefRecGuard *>(p);
                    if (!g) return;
                    if (g->active && g->rec) {
                        g->active = false;
                        if (byref_take(g->rec)) g->taken = true;
                        else g->rec = nullptr;
                    }
                    if (g->taken && g->rec) {
                        if (g->ri && !tt_unwind_ending) {
                            IRecordInfo *clear_ri = g->ri;
                            g->ri = nullptr;
                            tt::UnwindUndo rearm(g, drop, false);
                            if (tt_probe_com_slots(clear_ri, { 4 })) { tt::AppCall app; clear_ri->RecordClear(g->rec); }
                            rearm.end();
                        }
                        void *rec = g->rec;
                        g->rec = nullptr;
                        g->taken = false;
                        tt_heap_free(rec);
                    }
                    if (g->old_ri) {
                        tt::IUnknown *o = g->old_ri;
                        g->old_ri = nullptr;
                        if (!tt_unwind_ending) {
                            tt::UnwindUndo rearm(g, drop, false);
                            tt::com_release_safe(o);
                            rearm.end();
                        }
                    }
                    delete g;
                }
            };
            auto *brg = new (std::nothrow) ByrefRecGuard{ ri, dst_rec, alloc_byref, false, reused_byref ? nullptr : old_ri };
            if (!brg) {
                if (alloc_byref && byref_take(dst_rec)) tt_heap_free(dst_rec);
                if (!reused_byref && old_ri) tt::com_release_safe(old_ri);
                ri_u.end();
                tt::com_release_safe(ri);
                w.fail(RPC_X_NO_MEMORY);
                return;
            }
            tt::UnwindUndo br_u(brg, ByrefRecGuard::drop, false);
            if (pmode != 0u) {
                record_payload_unmarshal_into(flags, w, ri, dst_rec, rec_size, pmode);
                if (w.failed) {
                    if (brg->active && brg->rec) {
                        brg->active = false;
                        if (byref_take(brg->rec)) brg->taken = true;
                        else brg->rec = nullptr;
                    }
                    if (brg->taken && brg->rec) {
                        IRecordInfo *clear_ri = brg->ri;
                        brg->ri = nullptr;
                        if (clear_ri && tt_probe_com_slots(clear_ri, { 4 })) { tt::AppCall app; clear_ri->RecordClear(brg->rec); }
                        void *rec = brg->rec;
                        brg->rec = nullptr;
                        brg->taken = false;
                        tt_heap_free(rec);
                    } else if (reused_byref && tt_probe_com_slots(ri, { 4 })) {
                        tt::AppCall app;
                        ri->RecordClear(dst_rec);
                    }
                    if (brg->old_ri) {
                        tt::IUnknown *o = brg->old_ri;
                        brg->old_ri = nullptr;
                        tt::com_release_safe(o);
                    }
                    br_u.end();
                    delete brg;
                    ri_u.end();
                    tt::com_release_safe(ri);
                    return;
                }
            }
            br_u.end();
            delete brg;
            v->vt = vt;
            v->wReserved1 = r1; v->wReserved2 = r2; v->wReserved3 = r3;
            v->rec.pvRecord = dst_rec;
            v->rec.pRecInfo = ri;
            ri_u.end();
            if (old_ri) tt::com_release_safe(old_ri);
            return;
        }
        variant_free_d(flags, v, w.depth);
        if (pmode != 0u) {
            size_t alloc_sz = rec_size ? (size_t)rec_size : 1u;
            dst_rec = tt_CoTaskMemAlloc(alloc_sz);
            if (!dst_rec) { ri_u.end(); tt::com_release_safe(ri); w.fail(RPC_X_NO_MEMORY); return; }
            memset(dst_rec, 0, alloc_sz);
            struct ValRecGuard {
                IRecordInfo *ri; void *rec;
                static void drop(void *p)
                {
                    auto *g = static_cast<ValRecGuard *>(p);
                    if (!g) return;
                    if (g->rec) {
                        if (g->ri && !tt_unwind_ending) {
                            IRecordInfo *clear_ri = g->ri;
                            g->ri = nullptr;
                            tt::UnwindUndo rearm(g, drop, false);
                            if (tt_probe_com_slots(clear_ri, { 4 })) { tt::AppCall app; clear_ri->RecordClear(g->rec); }
                            rearm.end();
                        }
                        void *rec = g->rec;
                        g->rec = nullptr;
                        tt_CoTaskMemFree(rec);
                    }
                    delete g;
                }
            };
            auto *vrg = new (std::nothrow) ValRecGuard{ ri, dst_rec };
            if (!vrg) {
                tt_CoTaskMemFree(dst_rec);
                ri_u.end();
                tt::com_release_safe(ri);
                w.fail(RPC_X_NO_MEMORY);
                return;
            }
            tt::UnwindUndo vr_u(vrg, ValRecGuard::drop, false);
            if (tt_probe_com_slots(ri, { 3 })) { tt::AppCall app; ri->RecordInit(dst_rec); }
            record_payload_unmarshal_into(flags, w, ri, dst_rec, rec_size, pmode);
            if (w.failed) {
                if (vrg->ri) {
                    IRecordInfo *clear_ri = vrg->ri;
                    vrg->ri = nullptr;
                    if (tt_probe_com_slots(clear_ri, { 4 })) { tt::AppCall app; clear_ri->RecordClear(vrg->rec); }
                }
                if (vrg->rec) {
                    void *rec = vrg->rec;
                    vrg->rec = nullptr;
                    tt_CoTaskMemFree(rec);
                }
                vr_u.end();
                delete vrg;
                ri_u.end();
                tt::com_release_safe(ri);
                return;
            }
            vr_u.end();
            delete vrg;
        }
        v->vt = VT_RECORD;
        v->wReserved1 = r1; v->wReserved2 = r2; v->wReserved3 = r3;
        v->rec.pvRecord = dst_rec;
        v->rec.pRecInfo = ri;
        ri_u.end();
        return;
    }
    void *byref_dst = nullptr;
    if (vt & VT_BYREF) {
        DWORD byref_sz = 0;
        if (!w.get(byref_sz)) return;
        VARTYPE base = vt & VT_TYPEMASK;
        DWORD expect_byref = size > 4 ? size : 4;
        bool ok_sz = (base == VT_VARIANT) ? (byref_sz == sizeof(VARIANT) || byref_sz == 16u || byref_sz == 24u)
                                          : (byref_sz == expect_byref);
        if (!ok_sz) { w.fail(RPC_X_BAD_STUB_DATA); return; }
        ULONG wire_sz = base == VT_VARIANT ? 4 : size;
        if (!w.need(wire_sz)) return;
        ULONG mem = (vt & VT_ARRAY) || base == VT_UNKNOWN || base == VT_DISPATCH || base == VT_BSTR ? sizeof(void *) : size;
        if (v->vt != vt) {
            variant_free_d(flags, v, w.depth);
            byref_dst = byref_alloc(mem);
            v->byref = byref_dst;
        } else {
            void *cur = nullptr;
            if (!tt_peek_copy(&cur, &v->byref, sizeof(cur))) { w.fail(STATUS_ACCESS_VIOLATION_); return; }
            byref_dst = cur;
            if (!byref_dst) {
                byref_dst = byref_alloc(mem);
                v->byref = byref_dst;
            }
        }
        if (!byref_dst) { w.fail(RPC_X_NO_MEMORY); return; }
        if (mem && !tt_mem_writable(byref_dst, mem)) { w.fail(STATUS_ACCESS_VIOLATION_); return; }
        if (!(vt & VT_ARRAY) && base != VT_BSTR && base != VT_VARIANT && base != VT_UNKNOWN && base != VT_DISPATCH) {
            if (size && !tt_poke_copy(byref_dst, w.p, size)) { w.fail(STATUS_ACCESS_VIOLATION_); return; }
            if (base == VT_DECIMAL) {
                USHORT zero = 0;
                if (!tt_poke_copy(byref_dst, &zero, sizeof(zero))) { w.fail(STATUS_ACCESS_VIOLATION_); return; }
            }
        }
        w.p += wire_sz;
    } else {
        if (!w.need(size)) return;
        variant_free_d(flags, v, w.depth);
        if ((vt & VT_TYPEMASK) == VT_DECIMAL) memcpy(v, w.p, size);
        else if (!(vt & VT_ARRAY) && vt != VT_BSTR && vt != VT_UNKNOWN && vt != VT_DISPATCH) memcpy(&v->ullVal, w.p, size);
        else v->ullVal = 0;   /* pointers are unmarshalled below, from null */
        w.p += size;
    }
    v->vt = vt;
    if (vt != VT_DECIMAL) { v->wReserved1 = r1; v->wReserved2 = r2; v->wReserved3 = r3; }   /* DECIMAL overlays wReserved1..3 with scale/sign/Hi32 */
    w.depth++;
    if (vt & VT_ARRAY) safearray_unmarshal_w(flags, w, vt & VT_BYREF ? (SAFEARRAY **)byref_dst : &v->parray);
    else switch (vt) {
    case VT_BSTR: bstr_unmarshal_w(w, &v->bstrVal); break;
    case VT_BSTR | VT_BYREF: bstr_unmarshal_w(w, (BSTR *)byref_dst); break;
    case VT_VARIANT | VT_BYREF: variant_unmarshal_w(flags, w, (VARIANT *)byref_dst); break;
    case VT_UNKNOWN: iface_unmarshal_w(flags, w, IID_IUnknown, &v->punkVal); break;
    case VT_UNKNOWN | VT_BYREF: iface_unmarshal_w(flags, w, IID_IUnknown, (tt::IUnknown **)byref_dst); break;
    case VT_DISPATCH: iface_unmarshal_w(flags, w, IID_IDispatch_, (tt::IUnknown **)&v->pdispVal); break;
    case VT_DISPATCH | VT_BYREF: iface_unmarshal_w(flags, w, IID_IDispatch_, (tt::IUnknown **)byref_dst); break;
    default: break;
    }
    w.depth--;
}
extern "C" WINAPI unsigned char *tt_VARIANT_UserUnmarshal(ULONG *flags, unsigned char *buf, VARIANT *v)
{
    if (!v) return buf;
    Wire w = make_wire(flags, buf);
    variant_unmarshal_w(flags, w, v);
    if (w.err) raise(w.err);
    return w.p;
}
static void variant_free_d(ULONG *flags, VARIANT *v, int depth, bool *freed_byref_ri)
{
    (void)depth;
    if (freed_byref_ri) *freed_byref_ri = false;
    void *owned_cur = nullptr;
    while (v && tt_mem_writable(v, sizeof(VARIANT))) {
        VARTYPE vt = v->vt;
        void *ref = vt & VT_BYREF ? v->byref : nullptr;
        IRecordInfo *byref_ri = (vt == (VT_RECORD | VT_BYREF)) ? static_cast<IRecordInfo *>(v->rec.pRecInfo) : nullptr;
        tt_VariantClear(v);   /* clears values; by-reference contents are freed only if allocated by the unmarshaller */
        if (owned_cur) { tt_heap_free(owned_cur); owned_cur = nullptr; }
        if (!ref || !byref_take(ref)) return;
        if (vt & VT_ARRAY) {
            tt_LPSAFEARRAY_UserFree(flags, (SAFEARRAY **)ref);
            tt_heap_free(ref);
            return;
        }
        switch (vt) {
        case VT_BSTR | VT_BYREF:
            tt_BSTR_UserFree(flags, (BSTR *)ref);
            tt_heap_free(ref);
            return;
        case VT_VARIANT | VT_BYREF:
            owned_cur = ref;
            v = (VARIANT *)ref;
            freed_byref_ri = nullptr;
            continue;
        case VT_UNKNOWN | VT_BYREF: case VT_DISPATCH | VT_BYREF: {
            tt::IUnknown *old = *(tt::IUnknown **)ref;
            *(tt::IUnknown **)ref = nullptr;
            tt_heap_free(ref);
            tt::com_release_safe(old);
            return;
        }
        case VT_RECORD | VT_BYREF: {
            if (byref_ri && tt_probe_com_slots(byref_ri, { 4 })) { tt::AppCall app; byref_ri->RecordClear(ref); }
            tt_heap_free(ref);
            tt::com_release_safe(byref_ri);
            if (freed_byref_ri) *freed_byref_ri = true;
            return;
        }
        default:
            tt_heap_free(ref);
            return;
        }
    }
    if (owned_cur) tt_heap_free(owned_cur);
}
extern "C" WINAPI void tt_VARIANT_UserFree(ULONG *flags, VARIANT *v)
{
    variant_free_d(flags, v, 0);
}

/* ================================================================== handles (ole32) */

static ULONG handle_size(ULONG *flags, ULONG start, HANDLE *h)
{
    if (!h) return start;
    if (!tt_mem_readable(h, sizeof(HANDLE))) { raise(RPC_X_NULL_REF_POINTER); return start; }
    if (flags && !tt_mem_readable(flags, sizeof(ULONG))) { raise(RPC_X_NULL_REF_POINTER); return start; }
    DWORD err = 0;
    if (ctx_of(flags) == MSHCTX_DIFFERENTMACHINE) err = RPC_S_INVALID_TAG;   /* a local handle cannot go to another machine */
    ULONG sz = add_len_checked(align_len_checked(start, 3, &err), 8, &err);
    if (err) raise(err);
    return sz;
}
static unsigned char *handle_marshal(ULONG *flags, unsigned char *buf, HANDLE *h)
{
    if (!h) return buf;
    if (!tt_mem_readable(h, sizeof(HANDLE))) { raise(RPC_X_NULL_REF_POINTER); return buf; }
    if (flags && !tt_mem_readable(flags, sizeof(ULONG))) { raise(RPC_X_NULL_REF_POINTER); return buf; }
    if (!buf) { raise(RPC_X_BAD_STUB_DATA); return buf; }
    if (ctx_of(flags) == MSHCTX_DIFFERENTMACHINE) { raise(RPC_S_INVALID_TAG); return buf; }
    WireWrite ww = make_wire_write(flags, buf);
    if (!ww.align(3) || !ww.need(8) || !tt_mem_writable(ww.p, 8)) { raise(ww.err ? ww.err : RPC_X_BAD_STUB_DATA); return buf; }
    HANDLE hv = nullptr;
    memcpy(&hv, h, sizeof(hv));
    if (ww.put<DWORD>(WDT_INPROC_CALL))   /* RemotableHandle: fContext, hInproc */
        ww.put<LONG>((LONG)(LONG_PTR)hv);
    if (ww.err) raise(ww.err);
    return ww.p;
}
static unsigned char *handle_unmarshal(ULONG *flags, unsigned char *buf, HANDLE *h)
{
    if (!flags || !tt_mem_readable(flags, sizeof(ULONG))) { raise_av(flags); return buf; }
    if (!h || !tt_mem_writable(h, sizeof(HANDLE))) { raise(RPC_X_NULL_REF_POINTER); return buf; }
    if (!buf) { raise(RPC_X_BAD_STUB_DATA); return buf; }
    Wire w = make_wire(flags, buf);
    if (w.align(3)) {
        if (!w.need(8) || !tt_mem_readable(w.p, 8)) {
            w.fail(RPC_X_BAD_STUB_DATA);
        } else {
            DWORD ctx = 0; LONG hv = 0;
            if (w.get(ctx)) {
                if (ctx != WDT_INPROC_CALL) w.fail(RPC_X_BAD_STUB_DATA);
                else if (w.get(hv)) {
                    HANDLE out_h = (HANDLE)(LONG_PTR)hv;   /* user and GDI handles are 32-bit, sign-extended */
                    memcpy(h, &out_h, sizeof(out_h));
                }
            }
        }
    }
    if (w.err) raise(w.err);
    return w.p;
}
static void handle_free(ULONG *flags, HANDLE *h)
{
    if (flags && tt_mem_readable(flags, sizeof(ULONG)) && ctx_of(flags) == MSHCTX_DIFFERENTMACHINE) {
        raise(RPC_S_INVALID_TAG);
        return;
    }
    (void)h;
}
#define HANDLE_MARSHAL(T)                                                                                                         \
    extern "C" WINAPI ULONG tt_##T##_UserSize(ULONG *f, ULONG s, HANDLE *h) { return handle_size(f, s, h); }                      \
    extern "C" WINAPI unsigned char *tt_##T##_UserMarshal(ULONG *f, unsigned char *b, HANDLE *h) { return handle_marshal(f, b, h); } \
    extern "C" WINAPI unsigned char *tt_##T##_UserUnmarshal(ULONG *f, unsigned char *b, HANDLE *h) { return handle_unmarshal(f, b, h); } \
    extern "C" WINAPI void tt_##T##_UserFree(ULONG *f, HANDLE *h) { handle_free(f, h); }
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
    if (!cf) return start;
    if (!tt_mem_readable(cf, sizeof(WORD))) { raise(RPC_X_NULL_REF_POINTER); return start; }
    DWORD err = 0;
    /* Win11 26100 x64 adds 4 extra unused bytes to all CLIPFORMAT_UserSize results (userCLIPFORMAT pointer union). */
    ULONG size = add_len_checked(align_len_checked(start, 3, &err), sizeof(void *) == 8 ? 12 : 8, &err);
    WORD fmt = *cf;
    if (!err && fmt >= 0xC000) {
        if (flags && !tt_mem_readable(flags, sizeof(ULONG))) { raise(RPC_X_NULL_REF_POINTER); return start; }
        if (ctx_of(flags) != MSHCTX_INPROC) {
            WCHAR name[256];
            int n = API_FN("user32", "GetClipboardFormatNameW", cfname_t)(fmt, name, 255);
            if (!n) err = DV_E_CLIPFORMAT_;
            else size = add_len_checked(size, 12ull + (uint64_t)(n + 1) * 2ull, &err);
        }
    }
    if (err) raise(err);
    return size;
}
extern "C" WINAPI unsigned char *tt_CLIPFORMAT_UserMarshal(ULONG *flags, unsigned char *buf, WORD *cf)
{
    if (!cf) return buf;
    if (!tt_mem_readable(cf, sizeof(WORD)) || !buf) { raise(RPC_X_NULL_REF_POINTER); return buf; }
    WORD fmt = *cf;
    bool flags_ok = !flags || tt_mem_readable(flags, sizeof(ULONG));
    if (fmt >= 0xC000 && !flags_ok) { raise(RPC_X_NULL_REF_POINTER); return buf; }
    WireWrite ww = make_wire_write(flags_ok ? flags : nullptr, buf);
    if (!ww.align(3)) { raise(ww.err); return buf; }
    if (fmt >= 0xC000 && ctx_of(flags) != MSHCTX_INPROC) {
        WCHAR name[256];
        int n = API_FN("user32", "GetClipboardFormatNameW", cfname_t)(fmt, name, 255);
        if (!n) { raise(DV_E_CLIPFORMAT_); return ww.p; }
        size_t need = 20u + (size_t)(n + 1) * 2u;
        if (!ww.need(need) || !tt_mem_writable(ww.p, need)) { raise(RPC_X_BAD_STUB_DATA); return ww.p; }
        ww.put<DWORD>(WDT_REMOTE_CALL);
        ww.put<DWORD>(fmt);   /* the name's referent ID */
        ww.put<DWORD>((DWORD)n + 1);
        ww.put<DWORD>(0);
        ww.put<DWORD>((DWORD)n + 1);
        ww.write(name, (size_t)(n + 1) * 2);
        if (ww.err) raise(ww.err);
        return ww.p;
    }
    if (!ww.need(8) || !tt_mem_writable(ww.p, 8)) { raise(RPC_X_BAD_STUB_DATA); return ww.p; }
    ww.put<DWORD>(WDT_INPROC_CALL);
    ww.put<DWORD>(fmt);
    if (ww.err) raise(ww.err);
    return ww.p;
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
    if (!tt_probe_peek_copy(&last, w.p + nbytes - 2, 2)) { w.fail(RPC_X_BAD_STUB_DATA); return; }
    if (last != 0) { w.fail(RPC_S_INVALID_BOUND); return; }
    UINT f = 0;
    {
        std::vector<WCHAR> name;
        if (!tt::try_vec_grow(name, len)) { w.fail(RPC_X_NO_MEMORY); return; }
        name.resize(len);
        if (!tt_probe_peek_copy(name.data(), w.p, nbytes)) { w.fail(RPC_X_BAD_STUB_DATA); return; }
        name[len - 1] = 0;
        w.p += nbytes;
        f = API_FN("user32", "RegisterClipboardFormatW", cfreg_t)(name.data());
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
    (void)flags;
    (void)cf;
}

/* ---- HGLOBAL: the handle in-process, the contents otherwise ---- */
extern "C" WINAPI ULONG tt_HGLOBAL_UserSize(ULONG *flags, ULONG start, HANDLE *h)
{
    if (!h) return start;
    if (!tt_mem_readable(h, sizeof(HANDLE))) { raise(RPC_X_NULL_REF_POINTER); return start; }
    if (flags && !tt_mem_readable(flags, sizeof(ULONG))) { raise(RPC_X_NULL_REF_POINTER); return start; }
    DWORD err = 0;
    ULONG size = add_len_checked(align_len_checked(start, 3, &err), 4, &err);
    if (ctx_of(flags) == MSHCTX_INPROC) {
        if constexpr (sizeof(HANDLE) == 8) size = align_len_checked(size, 7, &err);   /* WDT_INPROC64_CALL: 8-byte HYPER alignment */
        size = add_len_checked(size, sizeof(HANDLE), &err);
    } else {
        size = add_len_checked(size, 4 + sizeof(HANDLE), &err);   /* Win11 reserves +4 (x86) / +8 (x64) extra unused bytes */
        if (!err && *h) size = add_len_checked(size, 12ull + (uint64_t)tt_GlobalSize(*h), &err);
    }
    if (err) raise(err);
    return size;
}
extern "C" WINAPI unsigned char *tt_HGLOBAL_UserMarshal(ULONG *flags, unsigned char *buf, HANDLE *h)
{
    if (!h) return buf;
    if (!tt_mem_readable(h, sizeof(HANDLE))) { raise(RPC_X_NULL_REF_POINTER); return buf; }
    if (flags && !tt_mem_readable(flags, sizeof(ULONG))) { raise(RPC_X_NULL_REF_POINTER); return buf; }
    if (!buf) { raise(RPC_X_BAD_STUB_DATA); return buf; }
    WireWrite ww = make_wire_write(flags, buf);
    if (!ww.align(3)) { raise(ww.err); return buf; }
    if (ctx_of(flags) == MSHCTX_INPROC) {
        if (ww.put<DWORD>(sizeof(HANDLE) == 8 ? WDT_INPROC64_CALL : WDT_INPROC_CALL)) {
            if constexpr (sizeof(HANDLE) == 8) ww.align(7);
            if (!ww.failed) ww.put<HANDLE>(*h);
        }
        if (ww.err) raise(ww.err);
        return ww.p;
    }
    DWORD rid = 0;
    if (*h) {
        uint32_t low = 0;
        memcpy(&low, h, sizeof(low));
        rid = low ? low : 1u;
    }
    if (!ww.put<DWORD>(WDT_REMOTE_CALL) || !ww.put<DWORD>(rid)) { raise(ww.err); return ww.p; }
    if (!*h) return ww.p;
    SIZE_T sz = tt_GlobalSize(*h);
    if (sz > 0xFFFFFFFFu) { raise(RPC_S_INVALID_BOUND); return ww.p; }
    DWORD n = (DWORD)sz;
    if (!ww.put<DWORD>(n) || !ww.put<DWORD>(rid) || !ww.put<DWORD>(n) || !ww.need(n)) { raise(ww.err); return ww.p; }
    if (n) {
        void *mem = tt_GlobalLock(*h);
        if (!mem) { raise(RPC_X_BAD_STUB_DATA); return ww.p; }
        memcpy(ww.p, mem, n);
        tt_GlobalUnlock(*h);
        ww.p += n;
    }
    return ww.p;
}
static void hglobal_unmarshal_w(ULONG *flags, Wire &w, HANDLE *h)
{
    if (!h) { w.fail(RPC_X_NULL_REF_POINTER); return; }
    if (!w.align(3)) return;
    DWORD context = 0;
    if (!w.get(context)) return;
    bool inproc = ctx_of(flags) == MSHCTX_INPROC;
    if (inproc) {
        if (context != (sizeof(HANDLE) == 8 ? WDT_INPROC64_CALL : WDT_INPROC_CALL)) { w.fail(RPC_S_INVALID_TAG); return; }
        if constexpr (sizeof(HANDLE) == 8) { if (!w.align(7)) return; }
        HANDLE hv = nullptr;
        if (w.get(hv)) *h = hv;
        return;
    }
    if (context != WDT_REMOTE_CALL) { w.fail(RPC_S_INVALID_TAG); return; }
    DWORD handle = 0;
    if (!w.get(handle)) return;
    if (!handle) {
        if (*h) tt_GlobalFree(*h);
        *h = nullptr;
        return;
    }
    DWORD n = 0, handle2 = 0, n2 = 0;
    if (!w.get(n) || !w.get(handle2) || !w.get(n2)) return;
    if (handle2 != handle || n2 != n) { w.fail(RPC_X_BAD_STUB_DATA); return; }
    if (!w.need(n)) return;
    HANDLE nh = tt_GlobalAlloc(0x2 /* GMEM_MOVEABLE */, n);
    if (!nh) { w.fail(RPC_X_NO_MEMORY); return; }
    if (n) {
        void *mem = tt_GlobalLock(nh);
        if (!mem) { tt_GlobalFree(nh); w.fail(RPC_X_NO_MEMORY); return; }
        memcpy(mem, w.p, n);
        tt_GlobalUnlock(nh);
    }
    if (*h) tt_GlobalFree(*h);
    *h = nh;
    w.p += n;
}
extern "C" WINAPI unsigned char *tt_HGLOBAL_UserUnmarshal(ULONG *flags, unsigned char *buf, HANDLE *h)
{
    if (!flags || !tt_mem_readable(flags, sizeof(ULONG))) { raise_av(flags); return buf; }
    if (!h || !tt_mem_writable(h, sizeof(HANDLE))) { raise(RPC_X_NULL_REF_POINTER); return buf; }
    if (!buf) { raise(RPC_X_BAD_STUB_DATA); return buf; }
    Wire w = make_wire(flags, buf);
    hglobal_unmarshal_w(flags, w, h);
    if (w.err) raise(w.err);
    return w.p;
}
extern "C" WINAPI void tt_HGLOBAL_UserFree(ULONG *flags, HANDLE *h)
{
    if (!h || !tt_mem_writable(h, sizeof(HANDLE))) return;
    if (flags && !tt_mem_readable(flags, sizeof(ULONG))) return;
    if (ctx_of(flags) != MSHCTX_INPROC && *h) {
        tt_GlobalFree(*h);   /* only remote data made a copy */
        *h = nullptr;
    }
}

/* ---- HBITMAP: the handle in-process, userBITMAP (BITMAP_HEADER + cbSize + bits) otherwise ---- */
namespace { struct BITMAP_ { LONG bmType, bmWidth, bmHeight, bmWidthBytes; WORD bmPlanes, bmBitsPixel; void *bmBits; }; constexpr ULONG BITMAP_HEADER = 16 + 4; }
typedef LONG (WINAPI *getbits_t)(HANDLE, LONG, void *);
typedef int (WINAPI *getobj_t)(HANDLE, int, void *);
typedef HANDLE (WINAPI *createbmi_t)(const BITMAP_ *);
typedef BOOL (WINAPI *delobj_t)(HANDLE);
extern "C" WINAPI ULONG tt_HBITMAP_UserSize(ULONG *flags, ULONG start, HANDLE *h)
{
    if (!h) return start;
    if (!tt_mem_readable(h, sizeof(HANDLE))) { raise(RPC_X_NULL_REF_POINTER); return start; }
    DWORD err = 0;
    ULONG size = add_len_checked(align_len_checked(start, 3, &err), 8, &err);
    if (!err && *h) {
        if (flags && !tt_mem_readable(flags, sizeof(ULONG))) { raise(RPC_X_NULL_REF_POINTER); return start; }
        if (ctx_of(flags) != MSHCTX_INPROC) {
            BITMAP_ bm = {};
            if (API_FN("gdi32", "GetObjectW", getobj_t)(*h, sizeof bm, &bm) < (int)BITMAP_HEADER) err = RPC_X_BAD_STUB_DATA;
            else {
                LONG n = API_FN("gdi32", "GetBitmapBits", getbits_t)(*h, 0, nullptr);
                if (n < 0) err = RPC_X_BAD_STUB_DATA;
                /* Win11 26100 adds 4 extra unused bytes for userBITMAP padding (ole32:usrmarshal:1247) */
                else size = add_len_checked(size, 8ull + BITMAP_HEADER + (uint64_t)(ULONG)n, &err);   /* cbSize + BITMAP_HEADER + pad + bits */
            }
        }
    }
    if (err) raise(err);
    return size;
}
extern "C" WINAPI unsigned char *tt_HBITMAP_UserMarshal(ULONG *flags, unsigned char *buf, HANDLE *h)
{
    if (!h) return buf;
    if (!tt_mem_readable(h, sizeof(HANDLE))) { raise(RPC_X_NULL_REF_POINTER); return buf; }
    if (flags && !tt_mem_readable(flags, sizeof(ULONG))) { raise(RPC_X_NULL_REF_POINTER); return buf; }
    if (!buf) { raise(RPC_X_BAD_STUB_DATA); return buf; }
    WireWrite ww = make_wire_write(flags, buf);
    if (!ww.align(3)) { raise(ww.err); return buf; }
    bool inproc = ctx_of(flags) == MSHCTX_INPROC;
    DWORD h32 = (DWORD)(ULONG_PTR)*h;
    if (!inproc && *h && !h32) h32 = 1u;
    if (!ww.put<DWORD>(inproc ? WDT_INPROC_CALL : WDT_REMOTE_CALL) ||
        !ww.put<DWORD>(h32)) { raise(ww.err); return ww.p; }
    if (inproc || !*h) return ww.p;
    BITMAP_ bm = {};
    if (API_FN("gdi32", "GetObjectW", getobj_t)(*h, sizeof bm, &bm) < (int)BITMAP_HEADER) { raise(RPC_X_BAD_STUB_DATA); return ww.p; }
    LONG n = API_FN("gdi32", "GetBitmapBits", getbits_t)(*h, 0, nullptr);
    if (n < 0) { raise(RPC_X_BAD_STUB_DATA); return ww.p; }
    if (!ww.put<DWORD>((DWORD)n) || !ww.write(&bm, BITMAP_HEADER) || !ww.need((size_t)n)) {
        raise(ww.err);
        return ww.p;
    }
    if (n && API_FN("gdi32", "GetBitmapBits", getbits_t)(*h, n, ww.p) != n) { raise(RPC_X_BAD_STUB_DATA); return ww.p; }
    ww.p += (size_t)n;
    return ww.p;
}
static void hbitmap_unmarshal_w(ULONG *flags, Wire &w, HANDLE *h)
{
    if (!h) { w.fail(RPC_X_NULL_REF_POINTER); return; }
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
    if (!rid) {
        if (*h) API_FN("gdi32", "DeleteObject", delobj_t)(*h);
        *h = nullptr;
        return;
    }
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
    HANDLE nb = API_FN("gdi32", "CreateBitmapIndirect", createbmi_t)(&bm);
    if (!nb) { w.fail(RPC_X_NO_MEMORY); return; }
    if (*h) API_FN("gdi32", "DeleteObject", delobj_t)(*h);
    *h = nb;
    w.p += n;
}
extern "C" WINAPI unsigned char *tt_HBITMAP_UserUnmarshal(ULONG *flags, unsigned char *buf, HANDLE *h)
{
    if (!flags || !tt_mem_readable(flags, sizeof(ULONG))) { raise_av(flags); return buf; }
    if (!h || !tt_mem_writable(h, sizeof(HANDLE))) { raise(RPC_X_NULL_REF_POINTER); return buf; }
    if (!buf) { raise(RPC_X_BAD_STUB_DATA); return buf; }
    Wire w = make_wire(flags, buf);
    hbitmap_unmarshal_w(flags, w, h);
    if (w.err) raise(w.err);
    return w.p;
}
extern "C" WINAPI void tt_HBITMAP_UserFree(ULONG *flags, HANDLE *h)
{
    if (!h || !tt_mem_writable(h, sizeof(HANDLE))) return;
    if (flags && !tt_mem_readable(flags, sizeof(ULONG))) return;
    if (ctx_of(flags) != MSHCTX_INPROC && *h) {
        API_FN("gdi32", "DeleteObject", delobj_t)(*h);
        *h = nullptr;
    }
}

/* ---- HPALETTE: the handle in-process, the LOGPALETTE otherwise ---- */
typedef UINT (WINAPI *palentries_t)(HANDLE, UINT, UINT, void *);
typedef HANDLE (WINAPI *createpal_t)(const void *);
extern "C" WINAPI ULONG tt_HPALETTE_UserSize(ULONG *flags, ULONG start, HANDLE *h)
{
    if (!h) return start;
    if (!tt_mem_readable(h, sizeof(HANDLE))) { raise(RPC_X_NULL_REF_POINTER); return start; }
    DWORD err = 0;
    ULONG size = add_len_checked(align_len_checked(start, 3, &err), 8, &err);
    if (!err && *h) {
        if (flags && !tt_mem_readable(flags, sizeof(ULONG))) { raise(RPC_X_NULL_REF_POINTER); return start; }
        if (ctx_of(flags) != MSHCTX_INPROC) {
            UINT n = API_FN("gdi32", "GetPaletteEntries", palentries_t)(*h, 0, 0, nullptr);
            if (n > 0xFFFFu) err = RPC_S_INVALID_BOUND;
            else size = add_len_checked(size, 8ull + 4ull * (uint64_t)n, &err);   /* conformance, palVersion + palNumEntries, the entries */
        }
    }
    if (err) raise(err);
    return size;
}
extern "C" WINAPI unsigned char *tt_HPALETTE_UserMarshal(ULONG *flags, unsigned char *buf, HANDLE *h)
{
    if (!h) return buf;
    if (!tt_mem_readable(h, sizeof(HANDLE))) { raise(RPC_X_NULL_REF_POINTER); return buf; }
    if (flags && !tt_mem_readable(flags, sizeof(ULONG))) { raise(RPC_X_NULL_REF_POINTER); return buf; }
    if (!buf) { raise(RPC_X_BAD_STUB_DATA); return buf; }
    WireWrite ww = make_wire_write(flags, buf);
    if (!ww.align(3)) { raise(ww.err); return buf; }
    bool inproc = ctx_of(flags) == MSHCTX_INPROC;
    if (!ww.put<DWORD>(inproc ? WDT_INPROC_CALL : WDT_REMOTE_CALL) ||
        !ww.put<DWORD>(inproc ? (DWORD)(LONG)(LONG_PTR)*h : ref_id(*h))) { raise(ww.err); return ww.p; }   /* the handle, or the LOGPALETTE's referent ID */
    if (inproc || !*h) return ww.p;
    UINT n = API_FN("gdi32", "GetPaletteEntries", palentries_t)(*h, 0, 0, nullptr);
    if (n > 0xFFFFu) { raise(RPC_S_INVALID_BOUND); return ww.p; }
    if (!ww.put<DWORD>(n) || !ww.put<WORD>(0x300) || !ww.put<WORD>((WORD)n) || !ww.need(4u * (size_t)n)) {
        raise(ww.err);
        return ww.p;
    }
    if (n && API_FN("gdi32", "GetPaletteEntries", palentries_t)(*h, 0, n, ww.p) != n) { raise(RPC_X_BAD_STUB_DATA); return ww.p; }
    ww.p += 4u * (size_t)n;
    return ww.p;
}
static void hpalette_unmarshal_w(ULONG *flags, Wire &w, HANDLE *h)
{
    if (!h) { w.fail(RPC_X_NULL_REF_POINTER); return; }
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
    if (!rid) {
        if (*h) API_FN("gdi32", "DeleteObject", delobj_t)(*h);
        *h = nullptr;
        return;
    }
    DWORD n = 0;
    if (!w.get(n)) return;
    if (n > 0xFFFFu) { w.fail(RPC_X_BAD_STUB_DATA); return; }
    size_t pal_bytes = 4 + (size_t)n * 4;
    if (!w.need(pal_bytes)) return;
    WORD pal_num = 0;
    memcpy(&pal_num, w.p + 2, 2);
    if (pal_num != n) { w.fail(RPC_X_BAD_STUB_DATA); return; }
    HANDLE np = API_FN("gdi32", "CreatePalette", createpal_t)(w.p);
    if (!np) { w.fail(RPC_X_NO_MEMORY); return; }
    if (*h) API_FN("gdi32", "DeleteObject", delobj_t)(*h);
    *h = np;
    w.p += pal_bytes;
}
extern "C" WINAPI unsigned char *tt_HPALETTE_UserUnmarshal(ULONG *flags, unsigned char *buf, HANDLE *h)
{
    if (!flags || !tt_mem_readable(flags, sizeof(ULONG))) { raise_av(flags); return buf; }
    if (!h || !tt_mem_writable(h, sizeof(HANDLE))) { raise(RPC_X_NULL_REF_POINTER); return buf; }
    if (!buf) { raise(RPC_X_BAD_STUB_DATA); return buf; }
    Wire w = make_wire(flags, buf);
    hpalette_unmarshal_w(flags, w, h);
    if (w.err) raise(w.err);
    return w.p;
}
extern "C" WINAPI void tt_HPALETTE_UserFree(ULONG *flags, HANDLE *h)
{
    if (!h || !tt_mem_writable(h, sizeof(HANDLE))) return;
    if (flags && !tt_mem_readable(flags, sizeof(ULONG))) return;
    if (ctx_of(flags) != MSHCTX_INPROC && *h) {
        API_FN("gdi32", "DeleteObject", delobj_t)(*h);
        *h = nullptr;
    }
}

TT_EXPORTS("oleaut32", oleaut32_usrmarshal,
    TT_X(BSTR_UserSize), TT_X(BSTR_UserMarshal), TT_X(BSTR_UserUnmarshal), TT_X(BSTR_UserFree),
    { "BSTR_UserSize64", (void *)tt_BSTR_UserSize }, { "BSTR_UserMarshal64", (void *)tt_BSTR_UserMarshal },
    { "BSTR_UserUnmarshal64", (void *)tt_BSTR_UserUnmarshal }, { "BSTR_UserFree64", (void *)tt_BSTR_UserFree },
    TT_X(VARIANT_UserSize), TT_X(VARIANT_UserMarshal), TT_X(VARIANT_UserUnmarshal), TT_X(VARIANT_UserFree),
    { "VARIANT_UserSize64", (void *)tt_VARIANT_UserSize }, { "VARIANT_UserMarshal64", (void *)tt_VARIANT_UserMarshal },
    { "VARIANT_UserUnmarshal64", (void *)tt_VARIANT_UserUnmarshal }, { "VARIANT_UserFree64", (void *)tt_VARIANT_UserFree },
    TT_X(LPSAFEARRAY_UserSize), TT_X(LPSAFEARRAY_UserMarshal), TT_X(LPSAFEARRAY_UserUnmarshal), TT_X(LPSAFEARRAY_UserFree),
    TT_X(LPSAFEARRAY_Size), TT_X(LPSAFEARRAY_Marshal), TT_X(LPSAFEARRAY_Unmarshal),
    { "LPSAFEARRAY_UserSize64", (void *)tt_LPSAFEARRAY_UserSize }, { "LPSAFEARRAY_UserMarshal64", (void *)tt_LPSAFEARRAY_UserMarshal },
    { "LPSAFEARRAY_UserUnmarshal64", (void *)tt_LPSAFEARRAY_UserUnmarshal }, { "LPSAFEARRAY_UserFree64", (void *)tt_LPSAFEARRAY_UserFree })

TT_EXPORTS("ole32", ole32_usrmarshal,
    TT_X(HWND_UserSize), TT_X(HWND_UserMarshal), TT_X(HWND_UserUnmarshal), TT_X(HWND_UserFree),
    { "HWND_UserSize64", (void *)tt_HWND_UserSize }, { "HWND_UserMarshal64", (void *)tt_HWND_UserMarshal },
    { "HWND_UserUnmarshal64", (void *)tt_HWND_UserUnmarshal }, { "HWND_UserFree64", (void *)tt_HWND_UserFree },
    TT_X(HMENU_UserSize), TT_X(HMENU_UserMarshal), TT_X(HMENU_UserUnmarshal), TT_X(HMENU_UserFree),
    { "HMENU_UserSize64", (void *)tt_HMENU_UserSize }, { "HMENU_UserMarshal64", (void *)tt_HMENU_UserMarshal },
    { "HMENU_UserUnmarshal64", (void *)tt_HMENU_UserUnmarshal }, { "HMENU_UserFree64", (void *)tt_HMENU_UserFree },
    TT_X(HACCEL_UserSize), TT_X(HACCEL_UserMarshal), TT_X(HACCEL_UserUnmarshal), TT_X(HACCEL_UserFree),
    { "HACCEL_UserSize64", (void *)tt_HACCEL_UserSize }, { "HACCEL_UserMarshal64", (void *)tt_HACCEL_UserMarshal },
    { "HACCEL_UserUnmarshal64", (void *)tt_HACCEL_UserUnmarshal }, { "HACCEL_UserFree64", (void *)tt_HACCEL_UserFree },
    TT_X(HBRUSH_UserSize), TT_X(HBRUSH_UserMarshal), TT_X(HBRUSH_UserUnmarshal), TT_X(HBRUSH_UserFree),
    { "HBRUSH_UserSize64", (void *)tt_HBRUSH_UserSize }, { "HBRUSH_UserMarshal64", (void *)tt_HBRUSH_UserMarshal },
    { "HBRUSH_UserUnmarshal64", (void *)tt_HBRUSH_UserUnmarshal }, { "HBRUSH_UserFree64", (void *)tt_HBRUSH_UserFree },
    TT_X(HDC_UserSize), TT_X(HDC_UserMarshal), TT_X(HDC_UserUnmarshal), TT_X(HDC_UserFree),
    { "HDC_UserSize64", (void *)tt_HDC_UserSize }, { "HDC_UserMarshal64", (void *)tt_HDC_UserMarshal },
    { "HDC_UserUnmarshal64", (void *)tt_HDC_UserUnmarshal }, { "HDC_UserFree64", (void *)tt_HDC_UserFree },
    TT_X(HICON_UserSize), TT_X(HICON_UserMarshal), TT_X(HICON_UserUnmarshal), TT_X(HICON_UserFree),
    { "HICON_UserSize64", (void *)tt_HICON_UserSize }, { "HICON_UserMarshal64", (void *)tt_HICON_UserMarshal },
    { "HICON_UserUnmarshal64", (void *)tt_HICON_UserUnmarshal }, { "HICON_UserFree64", (void *)tt_HICON_UserFree },
    TT_X(CLIPFORMAT_UserSize), TT_X(CLIPFORMAT_UserMarshal), TT_X(CLIPFORMAT_UserUnmarshal), TT_X(CLIPFORMAT_UserFree),
    { "CLIPFORMAT_UserSize64", (void *)tt_CLIPFORMAT_UserSize }, { "CLIPFORMAT_UserMarshal64", (void *)tt_CLIPFORMAT_UserMarshal },
    { "CLIPFORMAT_UserUnmarshal64", (void *)tt_CLIPFORMAT_UserUnmarshal }, { "CLIPFORMAT_UserFree64", (void *)tt_CLIPFORMAT_UserFree },
    TT_X(HGLOBAL_UserSize), TT_X(HGLOBAL_UserMarshal), TT_X(HGLOBAL_UserUnmarshal), TT_X(HGLOBAL_UserFree),
    { "HGLOBAL_UserSize64", (void *)tt_HGLOBAL_UserSize }, { "HGLOBAL_UserMarshal64", (void *)tt_HGLOBAL_UserMarshal },
    { "HGLOBAL_UserUnmarshal64", (void *)tt_HGLOBAL_UserUnmarshal }, { "HGLOBAL_UserFree64", (void *)tt_HGLOBAL_UserFree },
    TT_X(HBITMAP_UserSize), TT_X(HBITMAP_UserMarshal), TT_X(HBITMAP_UserUnmarshal), TT_X(HBITMAP_UserFree),
    { "HBITMAP_UserSize64", (void *)tt_HBITMAP_UserSize }, { "HBITMAP_UserMarshal64", (void *)tt_HBITMAP_UserMarshal },
    { "HBITMAP_UserUnmarshal64", (void *)tt_HBITMAP_UserUnmarshal }, { "HBITMAP_UserFree64", (void *)tt_HBITMAP_UserFree },
    TT_X(HPALETTE_UserSize), TT_X(HPALETTE_UserMarshal), TT_X(HPALETTE_UserUnmarshal), TT_X(HPALETTE_UserFree),
    { "HPALETTE_UserSize64", (void *)tt_HPALETTE_UserSize }, { "HPALETTE_UserMarshal64", (void *)tt_HPALETTE_UserMarshal },
    { "HPALETTE_UserUnmarshal64", (void *)tt_HPALETTE_UserUnmarshal }, { "HPALETTE_UserFree64", (void *)tt_HPALETTE_UserFree },
    TT_X(WdtpInterfacePointer_UserSize), TT_X(WdtpInterfacePointer_UserMarshal), TT_X(WdtpInterfacePointer_UserUnmarshal), TT_X(WdtpInterfacePointer_UserFree),
    { "WdtpInterfacePointer_UserSize64", (void *)tt_WdtpInterfacePointer_UserSize }, { "WdtpInterfacePointer_UserMarshal64", (void *)tt_WdtpInterfacePointer_UserMarshal },
    { "WdtpInterfacePointer_UserUnmarshal64", (void *)tt_WdtpInterfacePointer_UserUnmarshal }, { "WdtpInterfacePointer_UserFree64", (void *)tt_WdtpInterfacePointer_UserFree })

TT_EXPORTS("combase", combase_usrmarshal,
    TT_X(HWND_UserSize), TT_X(HWND_UserMarshal), TT_X(HWND_UserUnmarshal), TT_X(HWND_UserFree),
    { "HWND_UserSize64", (void *)tt_HWND_UserSize }, { "HWND_UserMarshal64", (void *)tt_HWND_UserMarshal },
    { "HWND_UserUnmarshal64", (void *)tt_HWND_UserUnmarshal }, { "HWND_UserFree64", (void *)tt_HWND_UserFree },
    TT_X(HMENU_UserSize), TT_X(HMENU_UserMarshal), TT_X(HMENU_UserUnmarshal), TT_X(HMENU_UserFree),
    { "HMENU_UserSize64", (void *)tt_HMENU_UserSize }, { "HMENU_UserMarshal64", (void *)tt_HMENU_UserMarshal },
    { "HMENU_UserUnmarshal64", (void *)tt_HMENU_UserUnmarshal }, { "HMENU_UserFree64", (void *)tt_HMENU_UserFree },
    TT_X(HACCEL_UserSize), TT_X(HACCEL_UserMarshal), TT_X(HACCEL_UserUnmarshal), TT_X(HACCEL_UserFree),
    { "HACCEL_UserSize64", (void *)tt_HACCEL_UserSize }, { "HACCEL_UserMarshal64", (void *)tt_HACCEL_UserMarshal },
    { "HACCEL_UserUnmarshal64", (void *)tt_HACCEL_UserUnmarshal }, { "HACCEL_UserFree64", (void *)tt_HACCEL_UserFree },
    TT_X(HBRUSH_UserSize), TT_X(HBRUSH_UserMarshal), TT_X(HBRUSH_UserUnmarshal), TT_X(HBRUSH_UserFree),
    { "HBRUSH_UserSize64", (void *)tt_HBRUSH_UserSize }, { "HBRUSH_UserMarshal64", (void *)tt_HBRUSH_UserMarshal },
    { "HBRUSH_UserUnmarshal64", (void *)tt_HBRUSH_UserUnmarshal }, { "HBRUSH_UserFree64", (void *)tt_HBRUSH_UserFree },
    TT_X(HDC_UserSize), TT_X(HDC_UserMarshal), TT_X(HDC_UserUnmarshal), TT_X(HDC_UserFree),
    { "HDC_UserSize64", (void *)tt_HDC_UserSize }, { "HDC_UserMarshal64", (void *)tt_HDC_UserMarshal },
    { "HDC_UserUnmarshal64", (void *)tt_HDC_UserUnmarshal }, { "HDC_UserFree64", (void *)tt_HDC_UserFree },
    TT_X(HICON_UserSize), TT_X(HICON_UserMarshal), TT_X(HICON_UserUnmarshal), TT_X(HICON_UserFree),
    { "HICON_UserSize64", (void *)tt_HICON_UserSize }, { "HICON_UserMarshal64", (void *)tt_HICON_UserMarshal },
    { "HICON_UserUnmarshal64", (void *)tt_HICON_UserUnmarshal }, { "HICON_UserFree64", (void *)tt_HICON_UserFree },
    TT_X(CLIPFORMAT_UserSize), TT_X(CLIPFORMAT_UserMarshal), TT_X(CLIPFORMAT_UserUnmarshal), TT_X(CLIPFORMAT_UserFree),
    { "CLIPFORMAT_UserSize64", (void *)tt_CLIPFORMAT_UserSize }, { "CLIPFORMAT_UserMarshal64", (void *)tt_CLIPFORMAT_UserMarshal },
    { "CLIPFORMAT_UserUnmarshal64", (void *)tt_CLIPFORMAT_UserUnmarshal }, { "CLIPFORMAT_UserFree64", (void *)tt_CLIPFORMAT_UserFree },
    TT_X(HGLOBAL_UserSize), TT_X(HGLOBAL_UserMarshal), TT_X(HGLOBAL_UserUnmarshal), TT_X(HGLOBAL_UserFree),
    { "HGLOBAL_UserSize64", (void *)tt_HGLOBAL_UserSize }, { "HGLOBAL_UserMarshal64", (void *)tt_HGLOBAL_UserMarshal },
    { "HGLOBAL_UserUnmarshal64", (void *)tt_HGLOBAL_UserUnmarshal }, { "HGLOBAL_UserFree64", (void *)tt_HGLOBAL_UserFree },
    TT_X(HBITMAP_UserSize), TT_X(HBITMAP_UserMarshal), TT_X(HBITMAP_UserUnmarshal), TT_X(HBITMAP_UserFree),
    { "HBITMAP_UserSize64", (void *)tt_HBITMAP_UserSize }, { "HBITMAP_UserMarshal64", (void *)tt_HBITMAP_UserMarshal },
    { "HBITMAP_UserUnmarshal64", (void *)tt_HBITMAP_UserUnmarshal }, { "HBITMAP_UserFree64", (void *)tt_HBITMAP_UserFree },
    TT_X(HPALETTE_UserSize), TT_X(HPALETTE_UserMarshal), TT_X(HPALETTE_UserUnmarshal), TT_X(HPALETTE_UserFree),
    { "HPALETTE_UserSize64", (void *)tt_HPALETTE_UserSize }, { "HPALETTE_UserMarshal64", (void *)tt_HPALETTE_UserMarshal },
    { "HPALETTE_UserUnmarshal64", (void *)tt_HPALETTE_UserUnmarshal }, { "HPALETTE_UserFree64", (void *)tt_HPALETTE_UserFree },
    TT_X(WdtpInterfacePointer_UserSize), TT_X(WdtpInterfacePointer_UserMarshal), TT_X(WdtpInterfacePointer_UserUnmarshal), TT_X(WdtpInterfacePointer_UserFree),
    { "WdtpInterfacePointer_UserSize64", (void *)tt_WdtpInterfacePointer_UserSize }, { "WdtpInterfacePointer_UserMarshal64", (void *)tt_WdtpInterfacePointer_UserMarshal },
    { "WdtpInterfacePointer_UserUnmarshal64", (void *)tt_WdtpInterfacePointer_UserUnmarshal }, { "WdtpInterfacePointer_UserFree64", (void *)tt_WdtpInterfacePointer_UserFree })
