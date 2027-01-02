/*
 * ole32 property sets ([MS-OLEPS]): IPropertySetStorage on a compound file storage, IPropertyStorage,
 * StgCreatePropSetStg, StgCreatePropStg / StgOpenPropStg, FmtIdToPropStgName / PropStgNameToFmtId,
 * PropVariantClear / PropVariantCopy / FreePropVariantArray.
 *
 * A simple property set is a stream ("\5SummaryInformation", "\5" + the FMTID in base 32), a
 * non-simple one a storage holding the stream "CONTENTS". FMTID_UserDefinedProperties is the second
 * section of "\5DocumentSummaryInformation"; other sections of a stream are kept as they are.
 * A property storage reads its section when opened and writes it on Commit, on the last Release, or
 * after every change with PROPSETFLAG_UNBUFFERED. Strings: VT_LPSTR is in the program's ANSI code
 * page and stored in the set's code page (1200: UTF-16; the default unless PROPSETFLAG_ANSI), as are
 * BSTRs and dictionary names. Everything read is bounds-checked; sizes come from what the stream holds.
 */
#include "ole32_storage.h"
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif
#include "util/box_vec.h"
#include "util/call_refs.h"
#include "util/com_alloc.h"
#include "util/com_box.h"
#include "util/com_cold.h"
#include "util/com_slots.h"
#include "util/filetime.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/io_threads.h"
#include "util/istream_read.h"
#include "util/oleaut_decl.h"
#include "util/peek_len.h"
#include "util/plain_lock.h"
#include "util/try_shared.h"
#include "util/unwind_lock.h"
#include "util/unwind_undo.h"
#include <pthread.h>
#include <string.h>
#include <cstddef>
#include <cstdlib>
#include <map>
#include <memory>
#include <new>
#include <string>
#include <unordered_map>
#include <vector>

using namespace tt_stg;
using cfb::ustr;

template <class F> static F api(const char *dll, const char *n) { return (F)tt_builtin_lookup(dll, n); }
#define TT_API(dll, name, ...) ({ static void *tt_slot_ = nullptr; (__VA_ARGS__)tt_cached_builtin(&tt_slot_, "" dll, "" name); })

namespace {

TT_GUID(FMTID_SummaryInformation_, 0xF29F85E0, 0x4FF9, 0x1068, 0xAB, 0x91, 0x08, 0x00, 0x2B, 0x27, 0xB3, 0xD9);
TT_GUID(FMTID_DocSummaryInformation_, 0xD5CDD502, 0x2E9C, 0x101B, 0x93, 0x97, 0x08, 0x00, 0x2B, 0x2C, 0xF9, 0xAE);
TT_GUID(FMTID_UserDefinedProperties_, 0xD5CDD505, 0x2E9C, 0x101B, 0x93, 0x97, 0x08, 0x00, 0x2B, 0x2C, 0xF9, 0xAE);

enum : DWORD { PROPSETFLAG_NONSIMPLE = 1, PROPSETFLAG_ANSI = 2, PROPSETFLAG_UNBUFFERED = 4, PROPSETFLAG_CASE_SENSITIVE = 8 };
enum : DWORD { PID_DICTIONARY = 0, PID_CODEPAGE = 1, PID_FIRST_USABLE = 2, PID_LOCALE = 0x80000000, PID_MODIFY_TIME = 0x80000001,
               PID_SECURITY = 0x80000002, PID_BEHAVIOR = 0x80000003, PID_ILLEGAL = 0xFFFFFFFF };
enum : ULONG { PRSPEC_LPWSTR = 0, PRSPEC_PROPID = 1 };
enum : USHORT { VT_FILETIME_ = 64, VT_CF_ = 71, VT_STREAM_ = 66, VT_STORAGE_ = 67, VT_VERSIONED_STREAM_ = 73 };
constexpr UINT CP_UNICODE = 1200;

} // namespace

namespace tt_propset_com {

struct CLIPDATA_ { ULONG cbSize; LONG ulClipFmt; BYTE *pClipData; };
struct VERSIONEDSTREAM_ { GUID guidVersion; void *pStream; };
static_assert(sizeof(VERSIONEDSTREAM_) == 16 + sizeof(void *));
struct PV {
    USHORT vt, r1, r2, r3;
    union {
        char cVal; BYTE bVal; short iVal; USHORT uiVal; LONG lVal; ULONG ulVal; int64_t hVal; uint64_t uhVal;
        float fltVal; double dblVal; char *pszVal; WCHAR *pwszVal; GUID *puuid; CLIPDATA_ *pclipdata; VERSIONEDSTREAM_ *pVersionedStream; void *punk; void *parray;
        struct { ULONG n; void *p; } ca;
        struct { ULONG cb; BYTE *p; } blob;
    };
};
static_assert(sizeof(PV) == (TT_64 ? 24 : 16));
struct PROPSPEC_ { ULONG ulKind; union { ULONG propid; WCHAR *lpwstr; }; };
struct STATPROPSTG_ { WCHAR *lpwstrName; ULONG propid; USHORT vt; };
struct STATPROPSETSTG_ { GUID fmtid, clsid; DWORD grfFlags; FILETIME_ mtime, ctime, atime; DWORD dwOSVersion; };

struct IEnumSTATPROPSTG_ : tt::IUnknown {
    virtual HRESULT WINAPI Next(ULONG n, STATPROPSTG_ *out, ULONG *fetched) = 0;
    virtual HRESULT WINAPI Skip(ULONG n) = 0;
    virtual HRESULT WINAPI Reset() = 0;
    virtual HRESULT WINAPI Clone(IEnumSTATPROPSTG_ **out) = 0;
};
struct IPropertyStorage_ : tt::IUnknown {
    virtual HRESULT WINAPI ReadMultiple(ULONG n, const PROPSPEC_ *spec, PV *out) = 0;
    virtual HRESULT WINAPI WriteMultiple(ULONG n, const PROPSPEC_ *spec, const PV *in, ULONG first) = 0;
    virtual HRESULT WINAPI DeleteMultiple(ULONG n, const PROPSPEC_ *spec) = 0;
    virtual HRESULT WINAPI ReadPropertyNames(ULONG n, const ULONG *ids, WCHAR **names) = 0;
    virtual HRESULT WINAPI WritePropertyNames(ULONG n, const ULONG *ids, WCHAR *const *names) = 0;
    virtual HRESULT WINAPI DeletePropertyNames(ULONG n, const ULONG *ids) = 0;
    virtual HRESULT WINAPI Commit(DWORD flags) = 0;
    virtual HRESULT WINAPI Revert() = 0;
    virtual HRESULT WINAPI Enum(IEnumSTATPROPSTG_ **out) = 0;
    virtual HRESULT WINAPI SetTimes(const FILETIME_ *c, const FILETIME_ *a, const FILETIME_ *m) = 0;
    virtual HRESULT WINAPI SetClass(const GUID &clsid) = 0;
    virtual HRESULT WINAPI Stat(STATPROPSETSTG_ *st) = 0;
};
struct IEnumSTATPROPSETSTG_ : tt::IUnknown {
    virtual HRESULT WINAPI Next(ULONG n, STATPROPSETSTG_ *out, ULONG *fetched) = 0;
    virtual HRESULT WINAPI Skip(ULONG n) = 0;
    virtual HRESULT WINAPI Reset() = 0;
    virtual HRESULT WINAPI Clone(IEnumSTATPROPSETSTG_ **out) = 0;
};
struct IPropertySetStorage_ : tt::IUnknown {
    /* REFFMTID as C has it: a program may pass NULL, which a reference cannot be tested for */
    virtual HRESULT WINAPI Create(const GUID *fmtid, const GUID *clsid, DWORD flags, DWORD mode, IPropertyStorage_ **out) = 0;
    virtual HRESULT WINAPI Open(const GUID *fmtid, DWORD mode, IPropertyStorage_ **out) = 0;
    virtual HRESULT WINAPI Delete(const GUID *fmtid) = 0;
    virtual HRESULT WINAPI Enum(IEnumSTATPROPSETSTG_ **out) = 0;
};

} // namespace tt_propset_com

namespace {
using namespace tt_propset_com;

void *co_alloc(size_t n) { return tt_CoTaskMemAlloc(n ? n : 1); }
void co_free(void *p) { if (p) tt_CoTaskMemFree(p); }
void bstr_free(WCHAR *s) { if (s) tt_SysFreeString(s); }
UINT bstr_len(const WCHAR *s) { return s ? tt_SysStringLen(const_cast<WCHAR *>(s)) : 0; }
HRESULT sa_destroy(void *p) { auto f = TT_BUILTIN_FN("oleaut32", SafeArrayDestroy, HRESULT, void *); return (p && f) ? f(p) : S_OK; }
HRESULT sa_copy(void *p, void **out) { auto f = TT_BUILTIN_FN("oleaut32", SafeArrayCopy, HRESULT, void *, void **); return f ? f(p, out) : E_FAIL; }

/* the in-memory size of one vector element */
/* the fewest bytes an element of a vector takes in the stream */
size_t min_wire(USHORT vt)
{
    switch (vt) {
    case VT_I1: case VT_UI1: return 1;
    case VT_I2: case VT_UI2: case VT_BOOL: return 2;
    case VT_I8: case VT_UI8: case VT_R8: case VT_CY: case VT_DATE: case VT_FILETIME_: return 8;
    case VT_CLSID: return 16;
    case VT_CF_: return 8;
    default: return 4;   /* 4-byte values; strings and variants start with a 4-byte count or type */
    }
}
size_t elem_size(USHORT vt)
{
    switch (vt) {
    case VT_I1: case VT_UI1: return 1;
    case VT_I2: case VT_UI2: case VT_BOOL: return 2;
    case VT_I4: case VT_UI4: case VT_R4: case VT_ERROR: case VT_INT: case VT_UINT: return 4;
    case VT_I8: case VT_UI8: case VT_R8: case VT_CY: case VT_DATE: case VT_FILETIME_: return 8;
    case VT_LPSTR: case VT_LPWSTR: case VT_BSTR: return sizeof(void *);
    case VT_CLSID: return 16;
    case VT_VARIANT: return sizeof(PV);
    case VT_CF_: return sizeof(CLIPDATA_);
    default: return 0;
    }
}
bool scalar_ok(USHORT vt)
{
    switch (vt) {
    case VT_EMPTY: case VT_NULL: case VT_I1: case VT_UI1: case VT_I2: case VT_UI2: case VT_BOOL: case VT_I4: case VT_UI4:
    case VT_R4: case VT_ERROR: case VT_INT: case VT_UINT: case VT_I8: case VT_UI8: case VT_R8: case VT_CY: case VT_DATE:
    case VT_FILETIME_: case VT_LPSTR: case VT_LPWSTR: case VT_BSTR: case VT_CLSID: case VT_CF_: case VT_BLOB:
        return true;
    default: return false;
    }
}
/* VT_BYREF to a plain number: Windows writes the value it points at (Win11 26100 WriteMultiple accepts it) */
bool byref_value(const PV &v, PV *out)
{
    USHORT b = v.vt & (USHORT)~VT_BYREF;
    if (!(v.vt & VT_BYREF)) return false;
    switch (b) {
    case VT_I1: case VT_UI1: case VT_I2: case VT_UI2: case VT_BOOL: case VT_I4: case VT_UI4: case VT_R4: case VT_ERROR:
    case VT_INT: case VT_UINT: case VT_I8: case VT_UI8: case VT_R8: case VT_CY: case VT_DATE: break;
    default: return false;
    }
    size_t n = elem_size(b);
    *out = PV{};
    if (!v.punk || !tt_peek_copy(&out->hVal, v.punk, n)) return false;
    out->vt = b;
    return true;
}
bool vt_ok(USHORT vt)
{
    if (vt & VT_VECTOR) { USHORT b = vt & ~VT_VECTOR; return b != VT_EMPTY && b != VT_NULL && b != VT_BLOB && (scalar_ok(b) || b == VT_VARIANT); }
    return scalar_ok(vt);
}

/* the types PropVariantClear and PropVariantCopy know: a plain value, and which of them may be an array, a reference
 * or a vector (ole32's own table, which Wine's propvariant.c test reads off Windows) */
bool pv_type_ok(USHORT vt)
{
    USHORT b = vt & VT_TYPEMASK, f = vt & (USHORT)~VT_TYPEMASK;
    bool automation = (b >= VT_I2 && b <= VT_DECIMAL) || (b >= VT_I1 && b <= VT_UINT) || b == VT_RECORD;
    if (f == VT_VECTOR)
        return (b >= VT_I2 && b <= VT_VARIANT && b != VT_DISPATCH) || (b >= VT_I1 && b <= VT_UI8) ||
               b == VT_LPSTR || b == VT_LPWSTR || b == VT_FILETIME_ || b == VT_CF_ || b == VT_CLSID;
    if (f == VT_ARRAY || f == VT_BYREF || f == (VT_ARRAY | VT_BYREF)) return automation;
    if (f) return false;
    return automation || b == VT_EMPTY || b == VT_NULL || b == VT_LPSTR || b == VT_LPWSTR || (b >= VT_FILETIME_ && b <= VT_VERSIONED_STREAM_);
}

constexpr int PV_MAX_DEPTH = 16;

HRESULT pv_clear(PV *p, int depth = 0);
bool pv_depth_ok(const PV *p, int depth)
{
    if (depth > PV_MAX_DEPTH) return false;
    PV snap;
    if (!tt_peek_copy(&snap, p, sizeof(snap))) return false;
    if (snap.vt != (VT_VECTOR | VT_VARIANT) || !snap.ca.p) return true;
    size_t total = 0;
    if (!tt::checked_mul((size_t)snap.ca.n, sizeof(PV), &total) || total > (size_t)PTRDIFF_MAX / 2) return false;
    if (total && !tt_mem_readable(snap.ca.p, total)) return false;
    for (ULONG i = 0; i < snap.ca.n; i++)
        if (!pv_depth_ok(static_cast<const PV *>(snap.ca.p) + i, depth + 1)) return false;
    return true;
}
/* frees what one element owns */
HRESULT elem_clear(USHORT vt, void *e, int depth = 0)
{
    switch (vt) {
    case VT_LPSTR: case VT_LPWSTR: {
        void *p = nullptr;
        if (!tt_peek_ptr(e, &p)) return E_POINTER;
        (void)tt_poke(static_cast<void **>(e), (void *)nullptr);
        co_free(p);
        return S_OK;
    }
    case VT_BSTR: {
        WCHAR *s = nullptr;
        if (!tt_peek_ptr(e, (void **)&s)) return E_POINTER;
        (void)tt_poke(static_cast<WCHAR **>(e), (WCHAR *)nullptr);
        bstr_free(s);
        return S_OK;
    }
    case VT_CF_: {
        CLIPDATA_ *c = static_cast<CLIPDATA_ *>(e);
        BYTE *p = nullptr;
        if (!tt_peek_ptr(&c->pClipData, (void **)&p)) return E_POINTER;
        (void)tt_poke(&c->pClipData, (BYTE *)nullptr);
        co_free(p);
        return S_OK;
    }
    case VT_VARIANT: return pv_clear((PV *)e, depth);
    default: return S_OK;
    }
}
HRESULT elem_copy(USHORT vt, void *d, const void *s, int depth = 0);

HRESULT pv_clear(PV *p, int depth)
{
    if (!p) return S_OK;
    if (depth > PV_MAX_DEPTH) return cfb::STG_E_INVALIDPARAMETER;
    if (!tt_mem_writable(p, sizeof(PV))) return E_POINTER;
    PV snap;
    if (!tt_peek_copy(&snap, p, sizeof(snap))) return E_POINTER;
    USHORT vt = snap.vt;
    static const PV zero{};
    if (vt == 0xFFFF /* VT_ILLEGAL */) return tt_poke_copy(p, &zero, sizeof zero) ? S_OK : E_POINTER;
    if (!pv_type_ok(vt)) return tt_poke_copy(p, &zero, sizeof zero) ? cfb::STG_E_INVALIDPARAMETER : E_POINTER;
    if (vt == (VT_VECTOR | VT_VARIANT) && depth == 0 && !pv_depth_ok(p, 0))
        return cfb::STG_E_INVALIDPARAMETER;   /* cyclic / over-deep vector: do not free potentially-cyclic storage */
    if (!tt_poke_copy(p, &zero, sizeof zero)) return E_POINTER;   /* clear before guest Release/IMallocSpy so SEH unwind or re-entry cannot double-Release */
    if (vt & VT_VECTOR) {
        USHORT b = vt & ~VT_VECTOR;
        size_t es = elem_size(b);
        if (snap.ca.p) {
            if (snap.ca.n && es) {
                size_t total = 0;
                if (!tt::checked_mul((size_t)snap.ca.n, es, &total) || total > (size_t)PTRDIFF_MAX / 2 ||
                    !tt_mem_writable(snap.ca.p, total)) {
                    return tt_poke_copy(p, &snap, sizeof snap) ? cfb::STG_E_INVALIDPARAMETER : E_POINTER;
                }
            }
            HRESULT hr = S_OK;
            for (ULONG i = 0; i < snap.ca.n; i++) {
                HRESULT ehr = elem_clear(b, (uint8_t *)snap.ca.p + i * es, depth + 1);
                if (ehr < 0 && hr >= 0) hr = ehr;
            }
            if (hr < 0) return tt_poke_copy(p, &snap, sizeof snap) ? hr : E_POINTER;
            co_free(snap.ca.p);
        }
    } else if ((vt & VT_ARRAY) && !(vt & VT_BYREF)) {
        if (snap.parray) {
            HRESULT hr = sa_destroy(snap.parray);
            if (hr < 0) return tt_poke_copy(p, &snap, sizeof snap) ? hr : E_POINTER;
        }
    } else switch (vt) {
    case VT_LPSTR: case VT_LPWSTR: co_free(snap.pszVal); break;
    case VT_BSTR: bstr_free(snap.pwszVal); break;
    case VT_CLSID: co_free(snap.puuid); break;
    case VT_BLOB: case 70 /* VT_BLOB_OBJECT */: co_free(snap.blob.p); break;
    case VT_CF_:
        if (snap.pclipdata) {
            BYTE *cd = nullptr;
            if (tt_peek_ptr(&snap.pclipdata->pClipData, (void **)&cd)) {
                (void)tt_poke(&snap.pclipdata->pClipData, (BYTE *)nullptr);
                co_free(cd);
            }
            co_free(snap.pclipdata);
        }
        break;
    case VT_VERSIONED_STREAM_:
        if (snap.pVersionedStream) {
            void *stm = nullptr;
            if (tt_peek_ptr(&snap.pVersionedStream->pStream, &stm)) {
                (void)tt_poke(&snap.pVersionedStream->pStream, (void *)nullptr);
                if (stm) tt::com_release_safe((tt::IUnknown *)stm);
            }
            co_free(snap.pVersionedStream);
        }
        break;
    case VT_UNKNOWN: case VT_DISPATCH: case VT_STREAM_: case VT_STORAGE_: case 68 /* STREAMED_OBJECT */: case 69 /* STORED_OBJECT */:
        if (snap.punk) tt::com_release_safe((tt::IUnknown *)snap.punk);
        break;
    default: break;   /* numbers; references: not ours to free here */
    }
    return S_OK;
}

bool pv_probe_readable(const PV &s, int depth = 0);
bool elem_probe_readable(USHORT vt, const void *s, int depth = 0)
{
    if (depth > PV_MAX_DEPTH) return false;
    switch (vt) {
    case VT_LPSTR: {
        const char *x = *(char *const *)s;
        size_t n = 0;
        return !x || tt_peek_len(x, &n);
    }
    case VT_LPWSTR: {
        const WCHAR *x = *(WCHAR *const *)s;
        size_t n = 0;
        return !x || tt_peek_len(x, &n);
    }
    case VT_BSTR: {
        const WCHAR *x = *(WCHAR *const *)s;
        if (!x) return true;
        if ((uintptr_t)x < 4 || !tt_mem_readable((const BYTE *)x - 4, 4)) return false;
        UINT blen = bstr_len(x);
        size_t bytes = 0;
        if (!tt::checked_mul((size_t)blen, sizeof(WCHAR), &bytes)) return false;
        return !blen || tt_mem_readable(x, bytes);
    }
    case VT_CF_: {
        const CLIPDATA_ *c = (const CLIPDATA_ *)s;
        return !c->pClipData || c->cbSize <= 4 || tt_mem_readable(c->pClipData, c->cbSize - 4);
    }
    case VT_VARIANT: return pv_probe_readable(*(const PV *)s, depth);
    default: return true;
    }
}
bool pv_probe_readable(const PV &s, int depth)
{
    if (depth > PV_MAX_DEPTH) return false;
    USHORT vt = s.vt;
    if (vt & VT_VECTOR) {
        USHORT b = vt & (USHORT)~VT_VECTOR;
        size_t es = elem_size(b);
        if (!es) return true;
        if (s.ca.n && s.ca.p) {
            size_t total = 0;
            if (!tt::checked_mul((size_t)s.ca.n, es, &total) || total > (size_t)PTRDIFF_MAX / 2 || !tt_mem_readable(s.ca.p, total))
                return false;
            for (ULONG i = 0; i < s.ca.n; i++)
                if (!elem_probe_readable(b, (const uint8_t *)s.ca.p + i * es, depth + 1)) return false;
        }
        return true;
    }
    switch (vt) {
    case VT_LPSTR: case VT_LPWSTR: case VT_BSTR: return elem_probe_readable(vt, &s.pszVal, depth);
    case VT_CLSID: return !s.puuid || tt_mem_readable(s.puuid, 16);
    case VT_BLOB: case 70: return !s.blob.cb || !s.blob.p || tt_mem_readable(s.blob.p, s.blob.cb);
    case VT_CF_:
        if (!s.pclipdata) return true;
        return tt_mem_readable(s.pclipdata, sizeof(CLIPDATA_)) && elem_probe_readable(VT_CF_, s.pclipdata, depth);
    case VT_VERSIONED_STREAM_:
        return !s.pVersionedStream || tt_mem_readable(s.pVersionedStream, sizeof(VERSIONEDSTREAM_));
    default: return true;
    }
}
HRESULT pv_copy(PV *d, const PV *s, int depth = 0);
HRESULT elem_copy(USHORT vt, void *d, const void *s, int depth)
{
    if (depth > PV_MAX_DEPTH) return E_INVALIDARG;
    switch (vt) {
    case VT_LPSTR: {
        const char *x = nullptr;
        if (!tt_peek_ptr(s, (void **)&x)) return E_INVALIDARG;
        char *r = nullptr;
        if (x) {
            size_t len = 0;
            if (!tt_peek_len(x, &len)) return E_INVALIDARG;
            r = (char *)co_alloc(len + 1);
            if (!r) return E_OUTOFMEMORY;
            if (len && !tt_peek_copy(r, x, len)) { co_free(r); return E_INVALIDARG; }
            r[len] = 0;
        }
        *(char **)d = r;
        return S_OK;
    }
    case VT_LPWSTR: {
        const WCHAR *x = nullptr;
        if (!tt_peek_ptr(s, (void **)&x)) return E_INVALIDARG;
        WCHAR *r = nullptr;
        if (x) {
            size_t len = 0, bytes = 0;
            if (!tt_peek_len(x, &len)) return E_INVALIDARG;
            if (!tt::checked_mul(len + 1, sizeof(WCHAR), &bytes)) return E_OUTOFMEMORY;
            r = (WCHAR *)co_alloc(bytes);
            if (!r) return E_OUTOFMEMORY;
            if (len && !tt_peek_copy(r, x, len * sizeof(WCHAR))) { co_free(r); return E_INVALIDARG; }
            r[len] = 0;
        }
        *(WCHAR **)d = r;
        return S_OK;
    }
    case VT_BSTR: {
        const WCHAR *x = nullptr;
        if (!tt_peek_ptr(s, (void **)&x)) return E_INVALIDARG;
        if (!x) { *(WCHAR **)d = nullptr; return S_OK; }
        if ((uintptr_t)x < 4 || !tt_mem_readable((const BYTE *)x - 4, 4)) return E_INVALIDARG;
        UINT n = bstr_len(x);
        size_t bytes = 0;
        if (!tt::checked_mul((size_t)n, sizeof(WCHAR), &bytes)) return E_OUTOFMEMORY;
        if (bytes && !tt_mem_readable(x, bytes)) return E_INVALIDARG;
        WCHAR *b = tt_alloc_bstr(x, n);
        *(WCHAR **)d = b;
        return !b ? E_OUTOFMEMORY : S_OK;
    }
    case VT_CF_: {
        CLIPDATA_ src;
        if (!tt_peek_copy(&src, s, sizeof(src))) return E_INVALIDARG;
        CLIPDATA_ *o = (CLIPDATA_ *)d;
        *o = src;
        o->pClipData = nullptr;
        if (src.pClipData && src.cbSize > 4) {
            size_t payload = (size_t)src.cbSize - 4u;
            if (!tt_mem_readable(src.pClipData, payload)) return E_INVALIDARG;
            if (!(o->pClipData = (BYTE *)co_alloc(payload))) return E_OUTOFMEMORY;
            if (!tt_peek_copy(o->pClipData, src.pClipData, payload)) { co_free(o->pClipData); o->pClipData = nullptr; return E_INVALIDARG; }
        }
        return S_OK;
    }
    case VT_VARIANT: return pv_copy((PV *)d, (const PV *)s, depth);
    default: return tt_peek_copy(d, s, elem_size(vt)) ? S_OK : E_INVALIDARG;
    }
}
HRESULT pv_copy(PV *d, const PV *s, int depth)
{
    if (depth > PV_MAX_DEPTH) return E_INVALIDARG;
    if (!tt_mem_writable(d, sizeof(PV))) return E_POINTER;
    PV t;
    if (!tt_peek_copy(&t, s, sizeof(t))) return E_POINTER;
    USHORT vt = t.vt;
    HRESULT hr = S_OK;
    if (!pv_type_ok(vt)) return (HRESULT)0x80020008;   /* DISP_E_BADVARTYPE */
    auto commit_pv = [&](PV &val) -> HRESULT {
        if (!tt_poke_copy(d, &val, sizeof(val))) {
            pv_clear(&val);
            return E_POINTER;
        }
        return S_OK;
    };
    if (vt & VT_VECTOR) {
        USHORT b = vt & ~VT_VECTOR;
        size_t es = elem_size(b);
        if (!es) return (HRESULT)0x80020008;
        ULONG cnt = t.ca.n;
        const void *src_p = t.ca.p;
        t.ca.p = nullptr;
        if (cnt && src_p) {
            size_t total = 0;
            if (!tt::checked_mul((size_t)cnt, es, &total) || total > (size_t)PTRDIFF_MAX / 2) return E_OUTOFMEMORY;
            if (!tt_mem_readable(src_p, total)) return E_INVALIDARG;
            struct VecGuard {
                PV pv{};
                USHORT elem_vt = 0;
                size_t es = 0;
                int depth = 0;
                void drain()
                {
                    if (!pv.ca.p) return;
                    while (pv.ca.n) {
                        ULONG idx = --pv.ca.n;
                        elem_clear(elem_vt, (uint8_t *)pv.ca.p + idx * es, depth + 1);
                    }
                    void *mem = pv.ca.p;
                    pv.ca.p = nullptr;
                    pv.vt = VT_EMPTY;
                    co_free(mem);
                }
            };
            auto *vg = new (std::nothrow) VecGuard{};
            if (!vg) return E_OUTOFMEMORY;
            vg->pv.vt = vt;
            vg->pv.ca.n = 0;
            vg->elem_vt = b;
            vg->es = es;
            vg->depth = depth;
            tt::UnwindUndo vg_u(vg, [](void *p) {
                auto *g = static_cast<VecGuard *>(p);
                if (!g) return;
                g->drain();
                delete g;
            });
            if (!(vg->pv.ca.p = co_alloc(total))) { vg_u.end(); delete vg; return E_OUTOFMEMORY; }
            memset(vg->pv.ca.p, 0, total);
            for (ULONG i = 0; i < cnt && hr >= 0; i++) {
                hr = elem_copy(b, (uint8_t *)vg->pv.ca.p + i * es, (const uint8_t *)src_p + i * es, depth + 1);
                if (hr >= 0) vg->pv.ca.n = i + 1;
            }
            if (hr < 0) {
                vg->drain();
                vg_u.end();
                delete vg;
                return hr;
            }
            if (!tt_poke_copy(d, &vg->pv, sizeof(vg->pv))) {
                vg->drain();
                vg_u.end();
                delete vg;
                return E_POINTER;
            }
            vg->pv.ca.p = nullptr;
            vg->pv.ca.n = 0;
            vg_u.end();
            delete vg;
            return S_OK;
        }
        return commit_pv(t);
    }
    if ((vt & VT_ARRAY) && !(vt & VT_BYREF)) {
        void *src_sa = t.parray;
        t.uhVal = 0;   /* Windows clears the whole 8-byte value (i386: the high dword too), then copies the array */
        if (src_sa && (hr = sa_copy(src_sa, &t.parray)) < 0) return hr;
        return commit_pv(t);
    }
    switch (vt) {
    case VT_LPSTR: case VT_LPWSTR: case VT_BSTR: { void *sp = t.pszVal; if ((hr = elem_copy(vt, &t.pszVal, &sp)) < 0) return hr; break; }
    case VT_CLSID: if (t.puuid) {
        GUID *src_g = t.puuid;
        GUID g{};
        if (!tt_peek_copy(&g, src_g, 16)) return E_INVALIDARG;
        if (!(t.puuid = (GUID *)co_alloc(16))) return E_OUTOFMEMORY;
        memcpy(t.puuid, &g, 16);
    } break;
    case VT_BLOB: case 70: {
        ULONG cb = t.blob.cb;
        const BYTE *bp = t.blob.p;
        t.blob.p = nullptr;
        if (cb && bp) {
            if (!tt_mem_readable(bp, cb)) return E_INVALIDARG;
            if (!(t.blob.p = (BYTE *)co_alloc(cb))) return E_OUTOFMEMORY;
            if (!tt_peek_copy(t.blob.p, bp, cb)) { co_free(t.blob.p); return E_INVALIDARG; }
        }
        break;
    }
    case VT_CF_:
        if (t.pclipdata) {
            const CLIPDATA_ *src_cf = t.pclipdata;
            if (!tt_mem_readable(src_cf, sizeof(CLIPDATA_))) return E_INVALIDARG;
            if (!(t.pclipdata = (CLIPDATA_ *)co_alloc(sizeof(CLIPDATA_)))) return E_OUTOFMEMORY;
            hr = elem_copy(VT_CF_, t.pclipdata, src_cf);
            if (hr < 0) { co_free(t.pclipdata); return hr; }
        }
        break;
    case VT_VERSIONED_STREAM_:
        if (t.pVersionedStream) {
            const VERSIONEDSTREAM_ *src_vs = t.pVersionedStream;
            VERSIONEDSTREAM_ snap_vs;
            if (!tt_peek_copy(&snap_vs, src_vs, sizeof(snap_vs))) return E_INVALIDARG;
            if (!(t.pVersionedStream = (VERSIONEDSTREAM_ *)co_alloc(sizeof(VERSIONEDSTREAM_)))) return E_OUTOFMEMORY;
            memcpy(t.pVersionedStream, &snap_vs, sizeof(snap_vs));
            tt::UnwindUndo vs_undo(t.pVersionedStream, co_free);
            if (snap_vs.pStream && !tt::com_addref_safe((tt::IUnknown *)snap_vs.pStream)) {
                vs_undo.end();
                co_free(t.pVersionedStream);
                return E_POINTER;
            }
            vs_undo.end();
        }
        break;
    case VT_UNKNOWN: case VT_DISPATCH: case VT_STREAM_: case VT_STORAGE_: case 68: case 69:
        if (t.punk && !tt::com_addref_safe((tt::IUnknown *)t.punk)) return E_POINTER;
        break;
    case VT_EMPTY: case VT_NULL: case VT_I1: case VT_UI1: case VT_I2: case VT_UI2: case VT_BOOL: case VT_I4: case VT_UI4:
    case VT_R4: case VT_ERROR: case VT_INT: case VT_UINT: case VT_I8: case VT_UI8: case VT_R8: case VT_CY: case VT_DATE:
    case VT_FILETIME_: case VT_DECIMAL: case VT_HRESULT:
        break;
    default: return (HRESULT)0x80020008;
    }
    return commit_pv(t);
}

/* ------------------------------------------------------------------ code pages */

typedef int (WINAPI *mbwc_t)(UINT, DWORD, const char *, int, WCHAR *, int);
typedef int (WINAPI *wcmb_t)(UINT, DWORD, const WCHAR *, int, char *, int, const char *, BOOL *);
static UINT g_acp = 0;
static WINAPI __attribute__((noinline, cold)) UINT acp_init_slow()
{
    static void *s;
    auto fn = (UINT (WINAPI *)())tt_cached_builtin(&s, "kernel32", "GetACP");
    UINT cp = fn ? fn() : 1252u;
    __atomic_store_n(&g_acp, cp, __ATOMIC_RELAXED);
    return cp;
}
UINT acp()
{
    UINT cp = __atomic_load_n(&g_acp, __ATOMIC_RELAXED);
    return __builtin_expect(cp != 0, 1) ? cp : acp_init_slow();
}
ustr mb_to_u(const char *s, size_t n, UINT cp)
{
    static void *f_s;
    const mbwc_t f = (mbwc_t)tt_cached_builtin(&f_s, "kernel32", "MultiByteToWideChar");
    if (!n) return ustr();
    int k = f(cp, 0, s, (int)n, nullptr, 0);
    if (k <= 0) { ustr r; for (size_t i = 0; i < n; i++) r += (char16_t)(uint8_t)s[i]; return r; }
    ustr r((size_t)k, 0);
    f(cp, 0, s, (int)n, (WCHAR *)r.data(), k);
    return r;
}
std::string u_to_mb(const ustr &s, UINT cp)
{
    static void *f_s;
    const wcmb_t f = (wcmb_t)tt_cached_builtin(&f_s, "kernel32", "WideCharToMultiByte");
    if (s.empty()) return std::string();
    int k = f(cp, 0, (const WCHAR *)s.data(), (int)s.size(), nullptr, 0, nullptr, nullptr);
    if (k <= 0) return std::string();
    std::string r((size_t)k, 0);
    f(cp, 0, (const WCHAR *)s.data(), (int)s.size(), r.data(), k, nullptr, nullptr);
    return r;
}
ustr wz(const WCHAR *s) { ustr r; if (s) while (*s) r += (char16_t)*s++; return r; }
WCHAR *co_wstr(const ustr &s)
{
    WCHAR *r = (WCHAR *)co_alloc((s.size() + 1) * 2);
    if (!r) return nullptr;
    memcpy(r, s.data(), s.size() * 2);
    r[s.size()] = 0;
    return r;
}
char *co_str(const std::string &s)
{
    char *r = (char *)co_alloc(s.size() + 1);
    if (!r) return nullptr;
    memcpy(r, s.data(), s.size());
    r[s.size()] = 0;
    return r;
}

/* ------------------------------------------------------------------ serialisation */

struct Out {
    std::vector<uint8_t> b;
    void u16(uint16_t v) { b.push_back((uint8_t)v); b.push_back((uint8_t)(v >> 8)); }
    void u32(uint32_t v) { for (int i = 0; i < 4; i++) b.push_back((uint8_t)(v >> (8 * i))); }
    void u64(uint64_t v) { u32((uint32_t)v); u32((uint32_t)(v >> 32)); }
    void raw(const void *p, size_t n) { b.insert(b.end(), (const uint8_t *)p, (const uint8_t *)p + n); }
    void pad() { while (b.size() & 3) b.push_back(0); }
    void put32(size_t at, uint32_t v) { for (int i = 0; i < 4; i++) b[at + i] = (uint8_t)(v >> (8 * i)); }
};
struct In {
    const uint8_t *p; size_t n, at = 0; bool bad = false;
    In(const uint8_t *d, size_t len) : p(d), n(len) {}
    bool have(size_t k) { if (bad || k > n - at) { bad = true; return false; } return true; }
    uint16_t u16() { if (!have(2)) return 0; uint16_t v = (uint16_t)(p[at] | p[at + 1] << 8); at += 2; return v; }
    uint32_t u32() { if (!have(4)) return 0; uint32_t v = p[at] | p[at + 1] << 8 | p[at + 2] << 16 | (uint32_t)p[at + 3] << 24; at += 4; return v; }
    uint64_t u64() { uint64_t lo = u32(); return lo | (uint64_t)u32() << 32; }
    const uint8_t *take(size_t k) { if (!have(k)) return nullptr; const uint8_t *r = p + at; at += k; return r; }
    void pad() { size_t k = (4 - (at & 3)) & 3; if (k <= n - at) at += k; else at = n; }
};

/* a CodePageString in the set's code page from the program's ANSI string */
void put_cpstr(Out &o, const char *s, UINT cp)
{
    std::string a = s ? s : "";
    if (cp == CP_UNICODE) {
        ustr u = mb_to_u(a.data(), a.size(), acp());
        o.u32((uint32_t)(u.size() + 1) * 2);
        for (char16_t c : u) o.u16(c);
        o.u16(0);
    } else {
        std::string x = cp == acp() ? a : u_to_mb(mb_to_u(a.data(), a.size(), acp()), cp);
        o.u32((uint32_t)x.size() + 1);
        o.raw(x.data(), x.size());
        o.b.push_back(0);
    }
    o.pad();
}
void put_wstr(Out &o, const WCHAR *s, size_t len)
{
    o.u32((uint32_t)len + 1);
    for (size_t i = 0; i < len; i++) o.u16(s[i]);
    o.u16(0);
    o.pad();
}
void put_bstr(Out &o, const WCHAR *s, UINT cp)
{
    ustr u(s ? (const char16_t *)s : u"", bstr_len(s));
    if (cp == CP_UNICODE) { o.u32((uint32_t)(u.size() + 1) * 2); for (char16_t c : u) o.u16(c); o.u16(0); }
    else { std::string x = u_to_mb(u, cp); o.u32((uint32_t)x.size() + 1); o.raw(x.data(), x.size()); o.b.push_back(0); }
    o.pad();
}

void put_elem(Out &o, USHORT vt, const void *e, UINT cp, bool packed, int depth = 0);
void put_value(Out &o, const PV &v, UINT cp, int depth = 0)
{
    if (depth > PV_MAX_DEPTH) { o.u16(VT_EMPTY); o.u16(0); return; }
    o.u16(v.vt); o.u16(0);
    if (v.vt & VT_VECTOR) {
        USHORT b = v.vt & ~VT_VECTOR;
        size_t es = elem_size(b);
        o.u32(v.ca.n);
        for (ULONG i = 0; i < v.ca.n; i++) put_elem(o, b, (const uint8_t *)v.ca.p + i * es, cp, true, depth + 1);
        o.pad();
        return;
    }
    switch (v.vt) {
    case VT_EMPTY: case VT_NULL: break;
    case VT_BLOB: o.u32(v.blob.cb); if (v.blob.cb) o.raw(v.blob.p, v.blob.cb); o.pad(); break;
    case VT_CLSID: { GUID z = {}; o.raw(v.puuid ? v.puuid : &z, 16); break; }
    case VT_CF_: { CLIPDATA_ z = {}; put_elem(o, VT_CF_, v.pclipdata ? v.pclipdata : &z, cp, false, depth + 1); break; }
    default: put_elem(o, v.vt, &v.cVal, cp, false, depth + 1); o.pad(); break;
    }
}
void put_elem(Out &o, USHORT vt, const void *e, UINT cp, bool packed, int depth)
{
    (void)packed;
    switch (vt) {
    case VT_I1: case VT_UI1: o.b.push_back(*(const uint8_t *)e); break;
    case VT_I2: case VT_UI2: case VT_BOOL: o.u16(*(const uint16_t *)e); break;
    case VT_I4: case VT_UI4: case VT_R4: case VT_ERROR: case VT_INT: case VT_UINT: o.u32(*(const uint32_t *)e); break;
    case VT_I8: case VT_UI8: case VT_R8: case VT_CY: case VT_DATE: case VT_FILETIME_: { uint64_t v; memcpy(&v, e, 8); o.u64(v); break; }
    case VT_LPSTR: put_cpstr(o, *(char *const *)e, cp); break;
    case VT_LPWSTR: { const WCHAR *s = *(WCHAR *const *)e; put_wstr(o, s ? s : (const WCHAR *)u"", s ? tt_wcslen(s) : 0); break; }
    case VT_BSTR: put_bstr(o, *(WCHAR *const *)e, cp); break;
    case VT_CLSID: o.raw(e, 16); break;
    case VT_CF_: {
        const CLIPDATA_ *c = (const CLIPDATA_ *)e;
        ULONG n = c->cbSize >= 4 && c->pClipData ? c->cbSize - 4 : 0;
        o.u32(n + 4); o.u32((uint32_t)c->ulClipFmt);
        if (n) o.raw(c->pClipData, n);
        o.pad();
        break;
    }
    case VT_VARIANT: put_value(o, *(const PV *)e, cp, depth); break;
    }
}

/* the inverse: false on anything malformed */
bool get_cpstr(In &r, UINT cp, char **out, WCHAR **bout, bool bstr)
{
    uint32_t n = r.u32();
    const uint8_t *s = r.take(n);
    if (!s) return false;
    ustr u;
    if (cp == CP_UNICODE) { for (uint32_t i = 0; i + 1 < n; i += 2) u += (char16_t)(s[i] | s[i + 1] << 8); }
    else u = mb_to_u((const char *)s, n, cp);
    while (!u.empty() && !u.back()) u.pop_back();
    r.pad();
    if (bstr) { WCHAR *b = tt_alloc_bstr((const WCHAR *)u.data(), u.size()); *bout = b; return b != nullptr; }
    *out = co_str(u_to_mb(u, acp()));
    return *out != nullptr;
}
bool get_value(In &r, PV &v, UINT cp, int depth);
bool get_elem(In &r, USHORT vt, void *e, UINT cp, int depth)
{
    switch (vt) {
    case VT_I1: case VT_UI1: { const uint8_t *p = r.take(1); if (!p) return false; *(uint8_t *)e = *p; return true; }
    case VT_I2: case VT_UI2: case VT_BOOL: *(uint16_t *)e = r.u16(); return !r.bad;
    case VT_I4: case VT_UI4: case VT_R4: case VT_ERROR: case VT_INT: case VT_UINT: *(uint32_t *)e = r.u32(); return !r.bad;
    case VT_I8: case VT_UI8: case VT_R8: case VT_CY: case VT_DATE: case VT_FILETIME_: { uint64_t x = r.u64(); memcpy(e, &x, 8); return !r.bad; }
    case VT_LPSTR: return get_cpstr(r, cp, (char **)e, nullptr, false);
    case VT_BSTR: return get_cpstr(r, cp, nullptr, (WCHAR **)e, true);
    case VT_LPWSTR: {
        uint32_t n = r.u32();
        if (r.bad || n > (r.n - r.at) / 2) { r.bad = true; return false; }
        const uint8_t *s = r.take((size_t)n * 2);
        ustr u;
        for (uint32_t i = 0; i < n; i++) u += (char16_t)(s[i * 2] | s[i * 2 + 1] << 8);
        while (!u.empty() && !u.back()) u.pop_back();
        r.pad();
        return (*(WCHAR **)e = co_wstr(u)) != nullptr;
    }
    case VT_CLSID: { const uint8_t *p = r.take(16); if (!p) return false; memcpy(e, p, 16); return true; }
    case VT_CF_: {
        CLIPDATA_ *c = (CLIPDATA_ *)e;
        uint32_t n = r.u32();
        if (r.bad || n < 4) { r.bad = true; return false; }
        c->cbSize = n;
        c->ulClipFmt = (LONG)r.u32();
        const uint8_t *d = r.take(n - 4);
        if (!d) return false;
        c->pClipData = nullptr;
        if (n > 4) { if (!(c->pClipData = (BYTE *)co_alloc(n - 4))) return false; memcpy(c->pClipData, d, n - 4); }
        r.pad();
        return true;
    }
    case VT_VARIANT: return get_value(r, *(PV *)e, cp, depth + 1);
    default: return false;
    }
}
bool get_value(In &r, PV &v, UINT cp, int depth)
{
    memset(&v, 0, sizeof v);
    USHORT vt = r.u16();
    r.u16();
    if (r.bad || depth > 2 || !vt_ok(vt)) return false;
    if (vt & VT_VECTOR) {
        USHORT b = vt & ~VT_VECTOR;
        if (b == VT_VARIANT && depth) return false;   /* a variant vector inside one */
        size_t es = elem_size(b);
        uint32_t n = r.u32();
        /* every element takes at least its smallest encoding in the stream: that bounds the allocation */
        size_t total = 0;
        if (r.bad || !es || n > (r.n - r.at) / min_wire(b) || !tt::checked_mul((size_t)n, es, &total)) return false;
        v.vt = vt;
        if (n) {
            if (!(v.ca.p = co_alloc(total))) return false;
            memset(v.ca.p, 0, total);
        }
        for (uint32_t i = 0; i < n; i++) {
            if (!get_elem(r, b, (uint8_t *)v.ca.p + i * es, cp, depth)) { v.ca.n = i; pv_clear(&v); return false; }
            v.ca.n = i + 1;
        }
        r.pad();
        return true;
    }
    v.vt = vt;
    switch (vt) {
    case VT_EMPTY: case VT_NULL: return true;
    case VT_BLOB: {
        uint32_t n = r.u32();
        const uint8_t *d = r.take(n);
        if (!d) { v.vt = 0; return false; }
        v.blob.cb = n;
        if (n && !(v.blob.p = (BYTE *)co_alloc(n))) { v.vt = 0; return false; }
        if (n) memcpy(v.blob.p, d, n);
        r.pad();
        return true;
    }
    case VT_CLSID:
        if (!(v.puuid = (GUID *)co_alloc(16)) || !get_elem(r, VT_CLSID, v.puuid, cp, depth)) { co_free(v.puuid); v.vt = 0; return false; }
        return true;
    case VT_CF_:
        if (!(v.pclipdata = (CLIPDATA_ *)co_alloc(sizeof(CLIPDATA_))) || !get_elem(r, VT_CF_, v.pclipdata, cp, depth)) { co_free(v.pclipdata); v.vt = 0; return false; }
        return true;
    default:
        if (!get_elem(r, vt, &v.cVal, cp, depth)) { v.vt = 0; return false; }
        r.pad();
        return true;
    }
}

/* ------------------------------------------------------------------ names */

const char B32[] = "abcdefghijklmnopqrstuvwxyz012345";
static const char16_t SUMMARY_NAME[] = u"\5SummaryInformation", DOCSUM_NAME[] = u"\5DocumentSummaryInformation";
ustr fmtid_name(const GUID &g)
{
    if (g == FMTID_SummaryInformation_) return SUMMARY_NAME;
    if (g == FMTID_DocSummaryInformation_ || g == FMTID_UserDefinedProperties_) return DOCSUM_NAME;
    ustr r = u"\5";
    const uint8_t *b = (const uint8_t *)&g;
    for (int bit = 0; bit < 128; bit += 5) {
        unsigned v = 0;
        for (int k = 0; k < 5 && bit + k < 128; k++) v |= ((b[(bit + k) / 8] >> ((bit + k) % 8)) & 1u) << k;
        char16_t c = (char16_t)B32[v];
        if (!(bit % 8) && c >= u'a' && c <= u'z') c -= 32;   /* a character that starts a byte is upper case (as Windows writes) */
        r += c;
    }
    return r;
}
HRESULT name_fmtid(const ustr &n, GUID *g)
{
    if (!cfb::name_cmp(n, SUMMARY_NAME)) { *g = FMTID_SummaryInformation_; return S_OK; }
    if (!cfb::name_cmp(n, DOCSUM_NAME)) { *g = FMTID_DocSummaryInformation_; return S_OK; }
    if (n.size() != 27 || n[0] != 5) return cfb::STG_E_INVALIDNAME;
    uint8_t b[17] = {};
    for (int i = 0; i < 26; i++) {
        char16_t c = n[1 + i];
        if (c >= u'A' && c <= u'Z') c += 32;
        const char *p = c < 0x80 ? strchr(B32, (char)c) : nullptr;
        if (!p || !c) return cfb::STG_E_INVALIDNAME;
        unsigned v = (unsigned)(p - B32);
        for (int k = 0; k < 5; k++) { int bit = i * 5 + k; if (bit < 136 && (v >> k & 1)) b[bit / 8] |= (uint8_t)(1u << (bit % 8)); }
    }
    memcpy(g, b, 16);
    return S_OK;
}

/* ------------------------------------------------------------------ a property set stream */

struct Section { GUID fmtid; std::vector<uint8_t> raw; };

/* parse the stream header and the sections */
HRESULT parse_stream(const uint8_t *d, size_t dlen, std::vector<Section> &secs, GUID *clsid, DWORD *osver)
{
    In r(d, dlen);
    if (r.u16() != 0xFFFE) return cfb::STG_E_INVALIDHEADER;
    uint16_t ver = r.u16();
    *osver = r.u32();
    const uint8_t *c = r.take(16);
    uint32_t n = r.u32();
    if (r.bad || ver > 1 || !n || n > 16) return cfb::STG_E_INVALIDHEADER;
    memcpy(clsid, c, 16);
    std::vector<std::pair<GUID, uint32_t>> list;
    for (uint32_t i = 0; i < n; i++) {
        GUID g; const uint8_t *p = r.take(16); uint32_t off = r.u32();
        if (r.bad) return cfb::STG_E_INVALIDHEADER;
        memcpy(&g, p, 16);
        list.push_back({ g, off });
    }
    for (auto &l : list) {
        if (l.second > dlen || dlen - l.second < 8) return cfb::STG_E_INVALIDHEADER;
        uint32_t size = d[l.second] | d[l.second + 1] << 8 | d[l.second + 2] << 16 | (uint32_t)d[l.second + 3] << 24;
        if (size < 8 || size > dlen - l.second) return cfb::STG_E_INVALIDHEADER;
        Section s; s.fmtid = l.first;
        s.raw.assign(d + l.second, d + l.second + size);
        secs.push_back(std::move(s));
    }
    return S_OK;
}

/* ------------------------------------------------------------------ IPropertyStorage */

class PropEnum final : public tt::Com<PropEnum, IEnumSTATPROPSTG_> {
public:
    struct Item { ustr name; bool named; ULONG id; USHORT vt; };
    std::shared_ptr<std::vector<Item>> items;
    size_t at = 0;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IEnumSTATPROPSTG }); }
    HRESULT WINAPI Next(ULONG n, STATPROPSTG_ *out, ULONG *fetched) override
    {
        ULONG zero = 0;
        if (fetched && (!tt_mem_writable(fetched, sizeof(*fetched)) || !tt_probe_poke_copy(fetched, &zero, sizeof(zero))))
            return E_POINTER;
        if (!out || (n != 1 && !fetched)) return E_INVALIDARG;
        if (n && !tt_probe_write_array(out, n, sizeof(*out))) return E_POINTER;
        ULONG avail = (ULONG)std::min<size_t>(n, items->size() - at);
        std::vector<WCHAR *> allocs;
        auto rollback = [&]() {
            for (WCHAR *w : allocs) co_free(w);
            STATPROPSTG_ z = {};
            for (ULONG j = 0; j < allocs.size(); j++) (void)tt_probe_poke_copy(out + j, &z, sizeof(z));
        };
        if (avail && !tt::try_vec_grow(allocs, avail)) return E_OUTOFMEMORY;
        ULONG k = 0;
        for (; k < avail; k++) {
            const Item &it = (*items)[at + k];
            WCHAR *ws = nullptr;
            if (it.named) {
                ws = co_wstr(it.name);
                if (!ws) { rollback(); return E_OUTOFMEMORY; }
            }
            allocs.push_back(ws);
            STATPROPSTG_ st = { ws, it.id, it.vt };
            if (!tt_probe_poke_copy(out + k, &st, sizeof(st))) { rollback(); return E_POINTER; }
        }
        if (fetched && !tt_probe_poke_copy(fetched, &k, sizeof(k))) { rollback(); return E_POINTER; }
        at += k;
        return k == n ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Skip(ULONG n) override { size_t left = items->size() - at; if (n > left) { at = items->size(); return S_FALSE; } at += n; return S_OK; }
    HRESULT WINAPI Reset() override { at = 0; return S_OK; }
    HRESULT WINAPI Clone(IEnumSTATPROPSTG_ **out) override
    {
        if (!out) return E_INVALIDARG;
        IEnumSTATPROPSTG_ *z = nullptr;
        if (!tt_mem_writable(out, sizeof(*out)) || !tt_probe_poke_copy(out, &z, sizeof(z))) return E_POINTER;
        PropEnum *e = new (std::nothrow) PropEnum();
        if (!e) return E_OUTOFMEMORY;
        e->items = items; e->at = at;
        IEnumSTATPROPSTG_ *res = e;
        if (!tt_probe_poke_copy(out, &res, sizeof(res))) { e->Release(); return E_POINTER; }
        return S_OK;
    }
};

struct OwnedPV {
    PV v{};
    OwnedPV() = default;
    ~OwnedPV() { pv_clear(&v); }
    OwnedPV(const OwnedPV &) = delete;
    OwnedPV &operator=(const OwnedPV &) = delete;
};

class PropStg final : public tt::Com<PropStg, IPropertyStorage_> {
    LONG own_refs_ = 1;
public:
    IStream *stm;
    IStorage *holder = nullptr;      /* a non-simple set: its storage */
    GUID fmtid, clsid = {};
    DWORD flags, mode, osver = 0x00020A00;
    UINT cp = CP_UNICODE;
    bool have_locale = false, dirty = false, found = false;   /* found: load() saw our section */
    uint64_t dirty_gen = 0;
    bool have_ctime = false, have_atime = false, have_mtime = false;
    FILETIME_ ctime = {}, atime = {}, mtime = {};
    ULONG locale = 0;
    std::map<ULONG, std::shared_ptr<OwnedPV>> props;
    std::map<ULONG, ustr> names;
    std::unordered_map<ustr, ULONG> name_index;
    std::vector<Section> others;     /* the stream's other sections, kept */
    size_t index = 0;                /* where ours goes among them */
    tt::CallMutex lock;
    pthread_mutex_t io_mu = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t io_cv = PTHREAD_COND_INITIALIZER;
    uint64_t io_owner = 0;
    unsigned io_depth = 0;

    static void io_gate_undo(void *arg)
    {
        auto *self = static_cast<PropStg *>(arg);
        if (!self) return;
        tt::PlainLock l(self->io_mu);
        if (self->io_depth && --self->io_depth == 0) {
            self->io_owner = 0;
            pthread_cond_broadcast(&self->io_cv);
        }
    }
    struct IoGate {
        PropStg *p;
        bool reentrant = false;
        tt::UnwindUndo u;
        __attribute__((always_inline)) explicit IoGate(PropStg *s) : p(nullptr), u(nullptr, io_gate_undo, /*at_end=*/true)
        {
            uint64_t me = tt_cur_fiber_id_get();
            pthread_mutex_lock(&s->io_mu);
            while (s->io_depth && s->io_owner != me && !tt_process_only_exiter())
                tt_cond_wait_look(&s->io_cv, &s->io_mu);
            if (!s->io_depth || s->io_owner == me) {
                reentrant = (s->io_depth > 0);
                s->io_owner = me;
                s->io_depth++;
                p = s;
                u.held(s);
            }
            pthread_mutex_unlock(&s->io_mu);
        }
        __attribute__((always_inline)) ~IoGate()
        {
            if (!p) return;
            pthread_mutex_lock(&p->io_mu);
            u.end();
            if (p->io_depth && --p->io_depth == 0) {
                p->io_owner = 0;
                pthread_cond_broadcast(&p->io_cv);
            }
            pthread_mutex_unlock(&p->io_mu);
        }
        bool ok() const { return p != nullptr; }
        IoGate(const IoGate &) = delete;
        IoGate &operator=(const IoGate &) = delete;
    };

    static bool try_fold_name(const ustr &n, ustr &r)
    {
        typedef WCHAR (WINAPI *upcase_t)(WCHAR);
        static void *upf_s;
        const upcase_t upf = (upcase_t)tt_cached_builtin(&upf_s, "ntdll", "RtlUpcaseUnicodeChar");
        if (!tt::try_str_reset_resize(r, n.size())) return false;
        for (size_t i = 0; i < n.size(); i++) {
            char16_t c = n[i];
            if (c >= u'a' && c <= u'z') r[i] = (char16_t)(c - 32);
            else if (c < 128 || !upf) r[i] = c;
            else r[i] = (char16_t)upf((WCHAR)c);
        }
        return true;
    }
    static ustr fold_name(const ustr &n)
    {
        ustr r;
        (void)try_fold_name(n, r);
        return r;
    }
    ustr name_key(const ustr &n) const { return (flags & PROPSETFLAG_CASE_SENSITIVE) ? n : fold_name(n); }
    void rebuild_name_index()
    {
        name_index.clear();
        name_index.reserve(names.size());
        for (const auto &x : names) name_index.emplace(name_key(x.second), x.first);
    }
    bool set_name(ULONG id, const ustr &nm)
    {
        ustr key, nm_copy, old_key;
        if (flags & PROPSETFLAG_CASE_SENSITIVE) {
            if (!tt::try_str_reserve(key, nm.size())) return false;
            key.assign(nm);
        } else if (!try_fold_name(nm, key)) {
            return false;
        }
        if (!tt::try_str_reserve(nm_copy, nm.size())) return false;
        nm_copy.assign(nm);
        auto it = names.find(id);
        if (it != names.end() && !(flags & PROPSETFLAG_CASE_SENSITIVE) && !try_fold_name(it->second, old_key))
            return false;
        size_t need_map = (it == names.end()) ? (sizeof(decltype(names)::value_type) + 64u) : 0u;
        size_t need_idx = 0u;
        if (name_index.find(key) == name_index.end() && !tt::hash_insert_probe_bytes(name_index, &need_idx))
            return false;
        size_t total = 0u;
        if (__builtin_add_overflow(need_map, need_idx, &total) || (total && !tt::try_alloc_probe(total)))
            return false;
        if (it != names.end()) {
            const ustr &ok_ref = (flags & PROPSETFLAG_CASE_SENSITIVE) ? it->second : old_key;
            if (ok_ref != key) {
                auto idx = name_index.find(ok_ref);
                if (idx != name_index.end() && idx->second == id) name_index.erase(idx);
            }
            it->second = std::move(nm_copy);
        } else {
            names.emplace(id, std::move(nm_copy));
        }
        auto iit = name_index.find(key);
        if (iit != name_index.end()) iit->second = id;
        else name_index.emplace(std::move(key), id);
        return true;
    }
    void erase_name(ULONG id)
    {
        auto it = names.find(id);
        if (it == names.end()) return;
        auto idx = name_index.find(name_key(it->second));
        if (idx != name_index.end() && idx->second == id) name_index.erase(idx);
        names.erase(it);
    }

    /* Adopts already-retained stm and holder so operator new never runs guest AddRef(). */
    PropStg(IStream *s, IStorage *h, const GUID &f, DWORD fl, DWORD m) : stm(s), holder(h), fmtid(f), flags(fl), mode(m) {}
    static PropStg *create(IStream *s, IStorage *h, const GUID &f, DWORD fl, DWORD m)
    {
        auto rel = [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); };
        IStream *rs = (s && tt::com_addref_safe(s)) ? s : nullptr;
        tt::UnwindUndo rs_u(rs, rel);
        IStorage *rh = (h && tt::com_addref_safe(h)) ? h : nullptr;
        tt::UnwindUndo rh_u(rh, rel);
        PropStg *p = new (std::nothrow) PropStg(rs, rh, f, fl, m);
        if (!p) {
            rh_u.end();
            tt::com_release_safe(rh);
            rs_u.end();
            tt::com_release_safe(rs);
            return nullptr;
        }
        rh_u.end();
        rs_u.end();
        return p;
    }
    ~PropStg()
    {
        names.clear(); name_index.clear(); others.clear();
    }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<PropStg *>(p);
        if (!self || tt_unwind_ending) return;
        bool need_save = self->dirty && self->writable() && !self->holder;
        if (need_save || !self->props.empty() || self->stm || self->holder) {
            tt::UnwindUndo retry(self, destroy);
            if (need_save) {
                /* a non-simple set keeps only committed changes: Release drops the rest (Win11 26100) */
                self->dirty = false;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                (void)self->save();   /* Release has no error to give: who wants to know calls Commit */
            }
            while (!self->props.empty()) {
                auto it = self->props.begin();
                auto pv = std::move(it->second);
                self->props.erase(it);
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                pv.reset();
            }
            if (IStream *s = self->stm) {
                self->stm = nullptr;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                tt::com_release_safe(s);
            }
            if (IStorage *h = self->holder) {
                self->holder = nullptr;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                tt::com_release_safe(h);
            }
            retry.end();
        }
        delete self;
    }
    ULONG WINAPI __attribute__((no_stack_protector)) AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }
    bool writable() const { return (mode & 3) != STGM_READ; }
    /* the set's stream is gone (IPropertySetStorage::Delete or Create over it, its storage reverted or released):
     * Windows then fails every call with STG_E_REVERTED */
    bool reverted(STATSTG *st_out = nullptr)
    {
        if (!stm || !tt_probe_com_slots(stm, {12}, false)) return true;
        STATSTG st = {};
        HRESULT hr = tt_istream_stat(stm, &st, sizeof(st), STATFLAG_NONAME, false);
        if (st_out && hr >= 0) *st_out = st;
        return hr == cfb::STG_E_REVERTED;
    }
    bool clear(std::vector<std::shared_ptr<OwnedPV>> *defer = nullptr)
    {
        if (defer && !props.empty()) {
            size_t want = 0;
            if (__builtin_add_overflow(defer->size(), props.size(), &want) || !tt::try_vec_grow(*defer, want))
                return false;
            for (auto &p : props) defer->push_back(std::move(p.second));
        }
        props.clear(); names.clear(); name_index.clear(); others.clear();
        return true;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IPropertyStorage }); }

    HRESULT read_stream_unlocked(tt::TryBuf &raw)
    {
        if (!stm || !tt_probe_com_slots(stm, {3, 5, 12}, false)) return E_POINTER;
        STATSTG st = {};
        HRESULT hr = tt_istream_stat(stm, &st, sizeof(st), STATFLAG_NONAME, false);
        if (hr < 0) return hr;
        if (st.cbSize > (uint64_t)SIZE_MAX) return cfb::STG_E_INSUFFICIENTMEMORY;
        hr = tt_istream_seek(stm, 0, 0, nullptr, false);
        if (hr < 0) return hr;
        hr = tt_istream_read_all(stm, raw, st.cbSize);
        if (hr < 0) return hr == E_OUTOFMEMORY ? cfb::STG_E_INSUFFICIENTMEMORY : hr;
        return S_OK;
    }
    HRESULT apply_loaded_locked(const tt::TryBuf &raw, std::vector<std::shared_ptr<OwnedPV>> *defer = nullptr)
    {
        if (!clear(defer)) return E_OUTOFMEMORY;
        std::vector<Section> secs;
        HRESULT hr = parse_stream(reinterpret_cast<const uint8_t *>(raw.data()), raw.size(), secs, &clsid, &osver);
        if (hr < 0) return hr;
        size_t mine = secs.size();
        for (size_t i = 0; i < secs.size(); i++) if (secs[i].fmtid == fmtid) { mine = i; break; }
        if (mine == secs.size()) {
            /* the user-defined properties are the second section of the document summary stream */
            if (fmtid != FMTID_UserDefinedProperties_) return cfb::STG_E_FILENOTFOUND;
            found = false;
            others = std::move(secs);
            index = others.size();
            return S_OK;
        }
        hr = parse_section(secs[mine].raw, defer);
        found = true;
        secs.erase(secs.begin() + (ptrdiff_t)mine);
        others = std::move(secs);
        index = mine;
        return hr;
    }
    HRESULT load(std::vector<std::shared_ptr<OwnedPV>> *defer = nullptr)
    {
        tt::Box<tt::TryBuf> raw_b;
        if (!raw_b) return cfb::STG_E_INSUFFICIENTMEMORY;
        HRESULT hr = read_stream_unlocked(*raw_b);
        if (hr < 0) {
            if (!clear(defer)) return E_OUTOFMEMORY;
            return hr;
        }
        return apply_loaded_locked(*raw_b, defer);
    }
    HRESULT parse_section(const std::vector<uint8_t> &s, std::vector<std::shared_ptr<OwnedPV>> *defer = nullptr)
    {
        In r(s.data(), s.size());
        r.u32();
        uint32_t n = r.u32();
        if (n > (s.size() - 8) / 8) return cfb::STG_E_INVALIDHEADER;
        std::vector<std::pair<uint32_t, uint32_t>> ids;
        if (n && !tt::try_vec_grow(ids, n)) return E_OUTOFMEMORY;
        for (uint32_t i = 0; i < n; i++) { uint32_t id = r.u32(), off = r.u32(); ids.push_back({ id, off }); }
        if (r.bad) return cfb::STG_E_INVALIDHEADER;
        cp = CP_UNICODE;
        bool have_cp = false;
        for (auto &x : ids) if (x.first == PID_CODEPAGE && x.second <= s.size() && s.size() - x.second >= 8) {   /* no uint32 wrap */
            In v(s.data() + x.second, s.size() - x.second);
            if (v.u16() == VT_I2) { v.u16(); cp = v.u16(); have_cp = true; }
        }
        (void)have_cp;
        for (auto &x : ids) {
            if (x.second >= s.size()) return cfb::STG_E_INVALIDHEADER;
            In v(s.data() + x.second, s.size() - x.second);
            if (x.first == PID_CODEPAGE) continue;
            if (x.first == PID_DICTIONARY) { if (!parse_dict(v)) return cfb::STG_E_INVALIDHEADER; continue; }
            if (x.first == PID_LOCALE) { if (v.u16() == VT_UI4) { v.u16(); locale = v.u32(); have_locale = true; } continue; }
            if (x.first == PID_BEHAVIOR) { if (v.u16() == VT_UI4) { v.u16(); if (v.u32() & 1) flags |= PROPSETFLAG_CASE_SENSITIVE; } continue; }
            PV val;
            if (!get_value(v, val, cp, 0)) return cfb::STG_E_INVALIDHEADER;
            auto owned = tt::try_make_shared<OwnedPV>();
            if (!owned) { pv_clear(&val); return E_OUTOFMEMORY; }
            owned->v = val;
            auto it = props.find(x.first);
            if (it != props.end() && defer) {
                if (!tt::try_vec_grow(*defer, defer->size() + 1)) return E_OUTOFMEMORY;
                defer->push_back(std::move(it->second));
            }
            props[x.first] = std::move(owned);
        }
        rebuild_name_index();
        return S_OK;
    }
    bool parse_dict(In &r)
    {
        uint32_t n = r.u32();
        if (r.bad || n > (r.n - r.at) / 8) return false;
        for (uint32_t i = 0; i < n; i++) {
            uint32_t id = r.u32(), len = r.u32();
            if (r.bad) return false;
            ustr nm;
            if (cp == CP_UNICODE) {
                if (len > (r.n - r.at) / 2) return false;
                const uint8_t *s = r.take((size_t)len * 2);
                for (uint32_t k = 0; k < len; k++) nm += (char16_t)(s[k * 2] | s[k * 2 + 1] << 8);
                r.pad();
            } else {
                const uint8_t *s = r.take(len);
                if (!s) return false;
                nm = mb_to_u((const char *)s, len, cp);
            }
            while (!nm.empty() && !nm.back()) nm.pop_back();
            names[id] = nm;
        }
        return true;
    }
    std::vector<uint8_t> build_section()
    {
        Out o;
        std::vector<std::pair<ULONG, std::vector<uint8_t>>> vals;
        if (!names.empty()) {
            Out d;
            d.u32((uint32_t)names.size());
            for (auto &n : names) {
                d.u32(n.first);
                if (cp == CP_UNICODE) { d.u32((uint32_t)n.second.size() + 1); for (char16_t c : n.second) d.u16(c); d.u16(0); d.pad(); }
                else { std::string a = u_to_mb(n.second, cp); d.u32((uint32_t)a.size() + 1); d.raw(a.data(), a.size()); d.b.push_back(0); }
            }
            d.pad();
            vals.push_back({ PID_DICTIONARY, d.b });
        }
        { Out c; c.u16(VT_I2); c.u16(0); c.u16((uint16_t)cp); c.u16(0); vals.push_back({ PID_CODEPAGE, c.b }); }
        for (auto &p : props) { Out v; put_value(v, p.second->v, cp); vals.push_back({ p.first, v.b }); }
        if (have_locale) { Out c; c.u16(VT_UI4); c.u16(0); c.u32(locale); vals.push_back({ PID_LOCALE, c.b }); }
        if (flags & PROPSETFLAG_CASE_SENSITIVE) { Out c; c.u16(VT_UI4); c.u16(0); c.u32(1); vals.push_back({ PID_BEHAVIOR, c.b }); }
        o.u32(0); o.u32((uint32_t)vals.size());
        size_t off = 8 + vals.size() * 8;
        for (auto &v : vals) { o.u32(v.first); o.u32((uint32_t)off); off += v.second.size(); }
        for (auto &v : vals) o.raw(v.second.data(), v.second.size());
        o.put32(0, (uint32_t)o.b.size());
        return o.b;
    }
    void build_stream_locked(std::vector<uint8_t> &out)
    {
        std::vector<Section> secs = others;
        Section me; me.fmtid = fmtid; me.raw = build_section();
        if (fmtid == FMTID_UserDefinedProperties_ && secs.empty()) {
            /* the document summary section comes first, even empty */
            Section ds; ds.fmtid = FMTID_DocSummaryInformation_;
            Out e; e.u32(16); e.u32(1); e.u32(PID_CODEPAGE); e.u32(16);
            e.u16(VT_I2); e.u16(0); e.u16((uint16_t)cp); e.u16(0);
            e.put32(0, (uint32_t)e.b.size());
            ds.raw = e.b;
            secs.push_back(ds);
        }
        secs.insert(secs.begin() + (ptrdiff_t)std::min(index, secs.size()), me);
        bool v1 = (flags & PROPSETFLAG_CASE_SENSITIVE) != 0;
        for (auto &n : names) if (n.second.size() > 255) v1 = true;
        Out o;
        o.u16(0xFFFE); o.u16(v1 ? 1 : 0); o.u32(osver); o.raw(&clsid, 16); o.u32((uint32_t)secs.size());
        size_t off = 28 + secs.size() * 20;
        for (auto &s : secs) { o.raw(&s.fmtid, 16); o.u32((uint32_t)off); off += s.raw.size(); }
        for (auto &s : secs) o.raw(s.raw.data(), s.raw.size());
        out.swap(o.b);
    }
    /* a full disk is met before the old set in the stream is written over, and gets it back */
    [[nodiscard]] HRESULT write_stream_unlocked(std::vector<uint8_t> &raw)
    {
        if (!stm || !tt_probe_com_slots(stm, {3, 4, 5, 6, 8, 12}, false)) {
            std::vector<uint8_t>().swap(raw);
            return E_POINTER;
        }
        tt::Box<std::vector<uint8_t>> out_box;
        if (!out_box) {
            std::vector<uint8_t>().swap(raw);
            return cfb::STG_E_INSUFFICIENTMEMORY;
        }
        out_box->swap(raw);
        /* nothing of ours on the heap across the stream's calls: one that raises would leak it */
        std::vector<uint8_t>().swap(raw);
        size_t out_sz = out_box->size();
        STATSTG st = {};
        bool have_stat = tt_istream_stat(stm, &st, sizeof(st), STATFLAG_NONAME, false) >= 0;
        bool grow = have_stat && st.cbSize < out_sz;
        bool have_was = false;
        size_t was_sz = 0;
        tt::Box<tt::TryBuf> was_box;
        HRESULT hr = tt_istream_seek(stm, 0, 0, nullptr, false);
        if (hr >= 0 && have_stat && st.cbSize <= (uint64_t)SIZE_MAX) {
            if (st.cbSize == 0) {
                have_was = true;
            } else if (was_box) {
                was_sz = (size_t)st.cbSize;
                HRESULT rhr = tt_istream_read_all(stm, *was_box, st.cbSize);
                have_was = (rhr >= 0 && was_box->size() == was_sz);
                hr = tt_istream_seek(stm, 0, 0, nullptr, false);
            }
        }
        if (hr >= 0 && grow) {
            { tt::CallOut app; hr = stm->SetSize(out_sz); }
            if (hr >= 0) hr = tt_istream_seek(stm, 0, 0, nullptr, false);
        }
        if (hr >= 0) hr = put(out_box->data(), out_sz);
        if (hr >= 0 && !grow) { tt::CallOut app; hr = stm->SetSize(out_sz); }
        if (hr < 0 && have_was) {
            HRESULT rhr;
            { tt::CallOut app; rhr = stm->SetSize(was_sz); }
            if (rhr >= 0 && tt_istream_seek(stm, 0, 0, nullptr, false) >= 0 && was_sz)
                (void)put(reinterpret_cast<const uint8_t *>(was_box->data()), was_sz);
        }
        if (hr >= 0) {
            HRESULT c;
            { tt::CallOut app; c = stm->Commit(0); }
            if (c < 0 && c != E_NOTIMPL) hr = c;
        }
        return hr;
    }
    [[nodiscard]] HRESULT save()
    {
        std::vector<uint8_t> raw;
        build_stream_locked(raw);
        HRESULT hr = write_stream_unlocked(raw);
        if (hr >= 0) dirty = false;
        return hr;
    }
    /* Serialize stream I/O via IoGate (acquired off lock, with at_end=true UnwindUndo off lock/io_mu)
     * and loop while dirty so concurrent commits/unbuffered writes never interleave or lose newer writes. */
    [[nodiscard]] HRESULT flush_dirty()
    {
        IoGate gate(this);
        if (!gate.ok()) return (HRESULT)0x80004004u /* E_ABORT */;
        if (gate.reentrant) return S_OK;
        for (;;) {
            std::vector<uint8_t> raw;
            uint64_t gen;
            {
                tt::CallLock l(&lock);
                if (!dirty) return S_OK;
                build_stream_locked(raw);
                gen = dirty_gen;
            }
            HRESULT hr = write_stream_unlocked(raw);
            if (hr < 0) return hr;
            {
                tt::CallLock l(&lock);
                if (dirty_gen == gen) { dirty = false; return S_OK; }
                if (!dirty) return S_OK;
            }
        }
    }
    HRESULT put(const uint8_t *p, size_t n)
    {
        if (!n) return S_OK;
        return tt_istream_write_exact(stm, p, n, nullptr, cfb::STG_E_MEDIUMFULL, false, false);
    }
    bool mark_changed_locked()
    {
        dirty = true;
        dirty_gen++;
        return (flags & PROPSETFLAG_UNBUFFERED) != 0;
    }
    struct StagedSpec {
        ULONG kind = 0;
        ULONG propid = 0;
        bool has_name = false;
        ustr name;
    };
    template <class T>
    static bool try_resize_vec(std::vector<T> &v, size_t n)
    {
        if (!n) { v.clear(); return true; }
        size_t bytes = 0;
        if (n > v.max_size() || !tt::checked_mul(n, sizeof(T), &bytes)) return false;
        if (n > v.capacity() && !tt::try_alloc_probe(bytes)) return false;
        v.resize(n);
        return true;
    }
    static HRESULT stage_specs(ULONG n, const PROPSPEC_ *spec, std::vector<StagedSpec> &out)
    {
        size_t bytes = 0;
        if (!tt::checked_mul((size_t)n, sizeof(PROPSPEC_), &bytes) || !tt_mem_readable(spec, bytes))
            return E_POINTER;
        if (!try_resize_vec(out, n)) return E_OUTOFMEMORY;
        for (ULONG i = 0; i < n; i++) {
            PROPSPEC_ ps{};
            memcpy(&ps, &spec[i], sizeof ps);
            out[i].kind = ps.ulKind;
            if (ps.ulKind == PRSPEC_PROPID) {
                out[i].propid = ps.propid;
            } else if (ps.ulKind == PRSPEC_LPWSTR && ps.lpwstr) {
                size_t wlen = 0, wbytes = 0;
                if (!tt_peek_len(ps.lpwstr, &wlen)) return E_POINTER;
                if (!tt::checked_mul(wlen, sizeof(WCHAR), &wbytes)) return E_OUTOFMEMORY;
                out[i].has_name = true;
                if (!tt_probe_try_resize_str(out[i].name, wlen)) return E_OUTOFMEMORY;
                if (wlen && !tt_peek_copy(&out[i].name[0], ps.lpwstr, wbytes)) return E_POINTER;
            }
        }
        return S_OK;
    }
    bool find_name_u(const ustr &n, ULONG *id) const
    {
        auto it = (flags & PROPSETFLAG_CASE_SENSITIVE) ? name_index.find(n) : name_index.find(fold_name(n));
        if (it == name_index.end()) return false;
        *id = it->second;
        return true;
    }
    bool find_name(const WCHAR *w, ULONG *id) { return find_name_u(wz(w), id); }

    HRESULT WINAPI ReadMultiple(ULONG n, const PROPSPEC_ *spec, PV *out) override
    {
        if (!n) return S_FALSE;
        if (!spec || !out) return E_INVALIDARG;
        size_t ob = 0;
        if (!tt::checked_mul((size_t)n, sizeof(PV), &ob) || !tt_mem_writable(out, ob)) return E_POINTER;
        tt::CallRefs self_refs;
        AddRef();
        self_refs.hold(static_cast<PropStg *>(this));
        struct ReadPlan {
            enum { NONE, CODEPAGE, LOCALE, PROP } kind = NONE;
            short cp = 0;
            ULONG locale = 0;
            std::shared_ptr<OwnedPV> prop;
        };
        struct ReadBatch {
            std::vector<StagedSpec> specs;
            std::vector<ReadPlan> plan;
            std::vector<PV> staged_out;
            void drain()
            {
                while (!staged_out.empty()) {
                    PV pv = staged_out.back();
                    staged_out.pop_back();
                    pv_clear(&pv);
                }
                while (!plan.empty()) {
                    auto prop = std::move(plan.back().prop);
                    plan.pop_back();
                    prop.reset();
                }
            }
            ~ReadBatch() { drain(); }
        };
        auto *rb = new (std::nothrow) ReadBatch();
        if (!rb) return E_OUTOFMEMORY;
        tt::UnwindUndo rb_u(rb, [](void *p) { delete static_cast<ReadBatch *>(p); });
        auto finish_read = [&](HRESULT rhr) -> HRESULT {
            rb->drain();
            rb_u.end();
            delete rb;
            return rhr;
        };
        HRESULT shr = stage_specs(n, spec, rb->specs);
        if (shr < 0) return finish_read(shr);
        /* the dictionary and an empty name cannot be read (Win11 26100) */
        for (ULONG i = 0; i < n; i++)
            if ((rb->specs[i].kind == PRSPEC_PROPID && rb->specs[i].propid == PID_DICTIONARY) ||
                (rb->specs[i].kind == PRSPEC_LPWSTR && rb->specs[i].has_name && rb->specs[i].name.empty()))
                return finish_read(cfb::STG_E_INVALIDPARAMETER);
        if (!try_resize_vec(rb->plan, n) || !try_resize_vec(rb->staged_out, n))
            return finish_read(E_OUTOFMEMORY);
        HRESULT hr = reverted() ? cfb::STG_E_REVERTED : S_OK;
        if (hr >= 0) {
            tt::CallLock l(&lock);
            for (ULONG i = 0; i < n; i++) {
                ULONG id;
                if (rb->specs[i].kind == PRSPEC_LPWSTR) { if (!rb->specs[i].has_name || !find_name_u(rb->specs[i].name, &id)) continue; }
                else if (rb->specs[i].kind == PRSPEC_PROPID) id = rb->specs[i].propid;
                else { hr = E_INVALIDARG; break; }
                if (id == PID_CODEPAGE) { rb->plan[i].kind = ReadPlan::CODEPAGE; rb->plan[i].cp = (short)cp; continue; }
                if (id == PID_LOCALE && have_locale) { rb->plan[i].kind = ReadPlan::LOCALE; rb->plan[i].locale = locale; continue; }
                auto it = props.find(id);
                if (it == props.end()) continue;
                rb->plan[i].kind = ReadPlan::PROP;
                rb->plan[i].prop = it->second;
            }
        }
        rb->specs.clear();
        rb->specs.shrink_to_fit();
        if (hr < 0) return finish_read(hr);
        bool any = false;
        for (ULONG i = 0; i < n; i++) {
            if (rb->plan[i].kind == ReadPlan::CODEPAGE) {
                rb->staged_out[i].vt = VT_I2; rb->staged_out[i].iVal = rb->plan[i].cp; any = true;
            } else if (rb->plan[i].kind == ReadPlan::LOCALE) {
                rb->staged_out[i].vt = VT_UI4; rb->staged_out[i].ulVal = rb->plan[i].locale; any = true;
            } else if (rb->plan[i].kind == ReadPlan::PROP) {
                hr = pv_copy(&rb->staged_out[i], &rb->plan[i].prop->v);
                if (hr < 0) return finish_read(hr);
                any = true;
            }
        }
        if (!tt_poke_copy(out, rb->staged_out.data(), (size_t)n * sizeof(PV)))
            return finish_read(E_POINTER);
        rb->staged_out.clear();
        return finish_read(any ? S_OK : S_FALSE);
    }
    HRESULT WINAPI WriteMultiple(ULONG n, const PROPSPEC_ *spec, const PV *in, ULONG first) override
    {
        if (!n) return S_OK;
        if (!spec || !in) return E_INVALIDARG;
        size_t ib = 0;
        if (!tt::checked_mul((size_t)n, sizeof(PV), &ib) || !tt_mem_readable(in, ib)) return E_POINTER;
        tt::SelfPin<PropStg> self_pin(this);
        struct WriteBatch {
            std::vector<StagedSpec> specs;
            std::vector<PV> in_snap;
            std::vector<std::shared_ptr<OwnedPV>> staged_objs;
            std::vector<PV> raw_vts;
            std::vector<std::shared_ptr<OwnedPV>> to_clear;
            static void drain_vec(std::vector<std::shared_ptr<OwnedPV>> &v)
            {
                while (!v.empty()) {
                    auto cur = std::move(v.back());
                    v.pop_back();
                    cur.reset();
                }
            }
            void drain()
            {
                drain_vec(to_clear);
                drain_vec(staged_objs);
            }
            ~WriteBatch() { drain(); }
        };
        auto *wb = new (std::nothrow) WriteBatch();
        if (!wb) return E_OUTOFMEMORY;
        tt::UnwindUndo wb_u(wb, [](void *p) { delete static_cast<WriteBatch *>(p); });
        auto finish = [&](HRESULT rhr) -> HRESULT {
            wb->drain();
            wb_u.end();
            delete wb;
            return rhr;
        };
        HRESULT shr = stage_specs(n, spec, wb->specs);
        if (shr < 0) return finish(shr);
        if (!try_resize_vec(wb->in_snap, n)) return finish(E_OUTOFMEMORY);
        if (!tt_peek_copy(wb->in_snap.data(), in, ib)) return finish(E_POINTER);
        if (!try_resize_vec(wb->staged_objs, n) || !try_resize_vec(wb->raw_vts, n)) return finish(E_OUTOFMEMORY);
        for (ULONG i = 0; i < n; i++) {
            PV v = wb->in_snap[i];
            PV ref{};
            if (byref_value(v, &ref)) v = ref;
            if (!vt_ok(v.vt)) {
                wb->raw_vts[i].vt = v.vt;   /* validated under lock after reverted/writable checks */
                continue;
            }
            if (!pv_probe_readable(v)) return finish(E_POINTER);
            auto owned = tt::try_make_shared<OwnedPV>();
            if (!owned) return finish(E_OUTOFMEMORY);
            wb->staged_objs[i] = std::move(owned);
            HRESULT hr = pv_copy(&wb->staged_objs[i]->v, &v);
            if (hr < 0) return finish(hr);
        }
        if (reverted()) return finish(cfb::STG_E_REVERTED);
        bool need_save = false;
        HRESULT res = S_OK;
        {
            tt::CallLock l(&lock);
            if (!writable()) { res = cfb::STG_E_ACCESSDENIED; }
            else {
                /* validate every entry first: Windows writes nothing when one of them is bad (Win11 26100) */
                bool grows = false;   /* an earlier entry of this call adds a property */
                ULONG next_id = first;
                for (int pass = 0; pass < 2 && res >= 0; pass++) {
                    if (pass == 1) {
                        size_t need = 0;
                        if (__builtin_add_overflow(wb->to_clear.size(), (size_t)n, &need) || !tt::try_vec_grow(wb->to_clear, need)) {
                            res = E_OUTOFMEMORY;
                            break;
                        }
                    }
                    for (ULONG i = 0; i < n; i++) {
                        ULONG id;
                        if (wb->specs[i].kind == PRSPEC_LPWSTR) {
                            if (!wb->specs[i].has_name) { res = E_INVALIDARG; break; }
                            if (!find_name_u(wb->specs[i].name, &id)) {
                                if (first < PID_FIRST_USABLE || first >= PID_LOCALE) { res = cfb::STG_E_INVALIDPARAMETER; break; }
                                if (!pass) id = PID_FIRST_USABLE;   /* a new name gets an ordinary ID */
                                else {
                                    for (id = next_id; id < PID_LOCALE && (props.count(id) || names.count(id)); id++) {}
                                    if (id >= PID_LOCALE) { res = cfb::STG_E_INVALIDPARAMETER; break; }
                                    if (!set_name(id, wb->specs[i].name)) { res = E_OUTOFMEMORY; break; }
                                    next_id = id + 1;
                                }
                            }
                        } else if (wb->specs[i].kind == PRSPEC_PROPID) id = wb->specs[i].propid;
                        else { res = E_INVALIDARG; break; }
                        const PV &v = wb->staged_objs[i] ? wb->staged_objs[i]->v : wb->raw_vts[i];
                        if (id == PID_DICTIONARY || id == PID_BEHAVIOR || id == PID_ILLEGAL || id == PID_MODIFY_TIME || id == PID_SECURITY)
                            { res = cfb::STG_E_INVALIDPARAMETER; break; }
                        if (id == PID_CODEPAGE) {
                            if (!pass && (v.vt != VT_I2 || grows || !props.empty() || !names.empty())) { res = cfb::STG_E_INVALIDPARAMETER; break; }
                            if (pass) cp = (USHORT)v.iVal;
                            continue;
                        }
                        if (id == PID_LOCALE) {
                            if (!pass && (v.vt != VT_UI4 || grows || !props.empty())) { res = cfb::STG_E_INVALIDPARAMETER; break; }
                            if (pass) { locale = v.ulVal; have_locale = true; }
                            continue;
                        }
                        if (!vt_ok(v.vt)) { res = cfb::STG_E_INVALIDPARAMETER; break; }
                        grows = true;
                        if (!pass) continue;
                        auto it = props.find(id);
                        if (it != props.end()) {
                            wb->to_clear.push_back(std::move(it->second));
                            it->second = std::move(wb->staged_objs[i]);
                        } else {
                            if (!tt::try_alloc_probe(sizeof(decltype(props)::value_type) + 64u)) {
                                res = E_OUTOFMEMORY;
                                break;
                            }
                            props.emplace(id, std::move(wb->staged_objs[i]));
                        }
                    }
                }
                if (res >= 0) need_save = mark_changed_locked();
            }
        }
        if (need_save) res = flush_dirty();
        return finish(res);
    }
    HRESULT WINAPI DeleteMultiple(ULONG n, const PROPSPEC_ *spec) override
    {
        if (!n) return S_OK;
        if (!spec) return E_INVALIDARG;
        tt::CallRefs self_refs;
        AddRef();
        self_refs.hold(static_cast<PropStg *>(this));
        tt::BoxVec<StagedSpec> specs_b;
        tt::BoxVec<std::shared_ptr<OwnedPV>> to_clear_b;
        if (!specs_b.v || !to_clear_b.v) return E_OUTOFMEMORY;
        auto &specs = *specs_b.v;
        auto &to_clear = *to_clear_b.v;
        HRESULT shr = stage_specs(n, spec, specs);
        if (shr < 0) return shr;
        if (reverted()) return cfb::STG_E_REVERTED;
        bool need_save = false;
        HRESULT res = S_OK;
        {
            tt::CallLock l(&lock);
            if (!writable()) { res = cfb::STG_E_ACCESSDENIED; }
            else {
                for (ULONG i = 0; i < n; i++) {
                    ULONG id;
                    if (specs[i].kind == PRSPEC_LPWSTR) { if (!specs[i].has_name) { res = E_INVALIDARG; break; } if (!find_name_u(specs[i].name, &id)) continue; }
                    else if (specs[i].kind == PRSPEC_PROPID) id = specs[i].propid;
                    else { res = E_INVALIDARG; break; }
                    if (id == PID_DICTIONARY) { res = cfb::STG_E_INVALIDPARAMETER; break; }
                    if (id == PID_CODEPAGE) continue;   /* Win11 26100: S_OK, the code page stays */
                    auto it = props.find(id);
                    if (it != props.end()) {
                        if (!tt::try_vec_grow(to_clear, to_clear.size() + 1)) { res = E_OUTOFMEMORY; break; }
                        to_clear.push_back(std::move(it->second));
                        props.erase(it);
                    }
                }
                if (res >= 0) need_save = mark_changed_locked();
            }
        }
        if (need_save) res = flush_dirty();
        while (!to_clear.empty()) {
            auto cur = std::move(to_clear.back());
            to_clear.pop_back();
            cur.reset();
        }
        return res;
    }
    HRESULT WINAPI ReadPropertyNames(ULONG n, const ULONG *ids, WCHAR **out) override
    {
        if (!n) return S_FALSE;
        if (!ids || !out) return E_INVALIDARG;
        size_t idb = 0, ob = 0;
        if (!tt::checked_mul((size_t)n, sizeof(ULONG), &idb) || !tt_mem_readable(ids, idb) ||
            !tt::checked_mul((size_t)n, sizeof(WCHAR *), &ob) || !tt_mem_writable(out, ob))
            return E_POINTER;
        tt::CallRefs self_refs;
        AddRef();
        self_refs.hold(static_cast<PropStg *>(this));
        tt::BoxVec<ULONG> klist_b;
        tt::BoxVec<std::pair<bool, ustr>> snap_b;
        if (!klist_b.v || !snap_b.v || !try_resize_vec(*klist_b.v, n) || !try_resize_vec(*snap_b.v, n))
            return E_OUTOFMEMORY;
        auto &klist = *klist_b.v;
        auto &snap = *snap_b.v;
        if (!tt_peek_copy(klist.data(), ids, idb)) return E_POINTER;
        if (reverted()) return cfb::STG_E_REVERTED;
        {
            tt::CallLock l(&lock);
            for (ULONG i = 0; i < n; i++) {
                auto it = names.find(klist[i]);
                if (it != names.end()) { snap[i].first = true; snap[i].second = it->second; }
            }
        }
        struct NameAllocs {
            std::vector<WCHAR *> v;
            void drain()
            {
                while (!v.empty()) {
                    WCHAR *w = v.back();
                    v.pop_back();
                    co_free(w);
                }
            }
            ~NameAllocs() { drain(); }
        };
        auto *allocs = new (std::nothrow) NameAllocs();
        if (!allocs) return E_OUTOFMEMORY;
        tt::UnwindUndo allocs_u(allocs, [](void *p) { delete static_cast<NameAllocs *>(p); });
        if (!try_resize_vec(allocs->v, n)) { allocs_u.end(); delete allocs; return E_OUTOFMEMORY; }
        bool any = false;
        for (ULONG i = 0; i < n; i++) {
            if (snap[i].first) {
                WCHAR *w = co_wstr(snap[i].second);
                if (!w) {
                    allocs->drain();
                    allocs_u.end();
                    delete allocs;
                    return E_OUTOFMEMORY;
                }
                allocs->v[i] = w;
                any = true;
            }
        }
        if (!tt_poke_copy(out, allocs->v.data(), ob)) {
            allocs->drain();
            allocs_u.end();
            delete allocs;
            return E_POINTER;
        }
        allocs->v.clear();
        allocs_u.end();
        delete allocs;
        return any ? S_OK : S_FALSE;
    }
    HRESULT WINAPI WritePropertyNames(ULONG n, const ULONG *ids, WCHAR *const *nm) override
    {
        if (!n) return S_OK;
        if (!ids || !nm) return E_INVALIDARG;
        size_t idb = 0, nmb = 0;
        if (!tt::checked_mul((size_t)n, sizeof(ULONG), &idb) || !tt_mem_readable(ids, idb) ||
            !tt::checked_mul((size_t)n, sizeof(WCHAR *), &nmb) || !tt_mem_readable(nm, nmb))
            return E_POINTER;
        tt::CallRefs self_refs;
        AddRef();
        self_refs.hold(static_cast<PropStg *>(this));
        tt::BoxVec<ULONG> klist_b;
        tt::BoxVec<cfb::ustr> nlist_b;
        tt::BoxVec<uint8_t> has_nm_b;
        if (!klist_b.v || !nlist_b.v || !has_nm_b.v ||
            !try_resize_vec(*klist_b.v, n) || !try_resize_vec(*nlist_b.v, n) || !try_resize_vec(*has_nm_b.v, n))
            return E_OUTOFMEMORY;
        auto &klist = *klist_b.v;
        auto &nlist = *nlist_b.v;
        auto &has_nm = *has_nm_b.v;
        {
            std::vector<const WCHAR *> nm_ptrs;
            if (!try_resize_vec(nm_ptrs, n)) return E_OUTOFMEMORY;
            if (!tt_peek_copy(klist.data(), ids, idb) || !tt_peek_copy(nm_ptrs.data(), nm, nmb))
                return E_POINTER;
            for (ULONG i = 0; i < n; i++) {
                if (klist[i] == PID_DICTIONARY) continue;
                if (nm_ptrs[i]) {
                    has_nm[i] = 1;
                    tt_probe_str_status st = tt_peek_cstr_u16(nm_ptrs[i], nlist[i], SIZE_MAX, false);
                    if (st == TT_PROBE_STR_OOM) return E_OUTOFMEMORY;
                    if (st != TT_PROBE_STR_OK) return E_POINTER;
                }
            }
        }
        if (reverted()) return cfb::STG_E_REVERTED;
        bool need_save = false;
        {
            tt::CallLock l(&lock);
            if (!writable()) return cfb::STG_E_ACCESSDENIED;
            for (ULONG i = 0; i < n; i++) {
                if (klist[i] == PID_DICTIONARY) continue;   /* skipped, S_OK (Win11 26100) */
                if (klist[i] == PID_CODEPAGE || klist[i] >= PID_LOCALE || !has_nm[i]) return cfb::STG_E_INVALIDPARAMETER;
                ULONG other;
                if (find_name_u(nlist[i], &other) && other != klist[i]) return cfb::STG_E_INVALIDPARAMETER;
                if (!set_name(klist[i], nlist[i])) return E_OUTOFMEMORY;
            }
            need_save = mark_changed_locked();
        }
        return need_save ? flush_dirty() : S_OK;
    }
    HRESULT WINAPI DeletePropertyNames(ULONG n, const ULONG *ids) override
    {
        if (!n) return S_OK;
        if (!ids) return E_INVALIDARG;
        size_t idb = 0;
        if (!tt::checked_mul((size_t)n, sizeof(ULONG), &idb) || !tt_mem_readable(ids, idb)) return E_POINTER;
        tt::CallRefs self_refs;
        AddRef();
        self_refs.hold(static_cast<PropStg *>(this));
        tt::BoxVec<ULONG> klist_b;
        if (!klist_b.v || !try_resize_vec(*klist_b.v, n)) return E_OUTOFMEMORY;
        auto &klist = *klist_b.v;
        if (!tt_peek_copy(klist.data(), ids, idb)) return E_POINTER;
        if (reverted()) return cfb::STG_E_REVERTED;
        bool need_save = false;
        {
            tt::CallLock l(&lock);
            if (!writable()) return cfb::STG_E_ACCESSDENIED;
            for (ULONG i = 0; i < n; i++) erase_name(klist[i]);
            need_save = mark_changed_locked();
        }
        return need_save ? flush_dirty() : S_OK;
    }
    HRESULT WINAPI Commit(DWORD f) override
    {
        if (f & ~0xFu) return cfb::STG_E_INVALIDFLAG;
        tt::CallRefs self_refs;
        AddRef();
        self_refs.hold(static_cast<PropStg *>(this));
        if (reverted()) return cfb::STG_E_REVERTED;
        if (!writable()) return cfb::STG_E_ACCESSDENIED;   /* opened for reading (Win11 26100) */
        HRESULT hr = flush_dirty();
        if (hr >= 0 && holder) {
            /* Win11 26100 (S150-RP-22): non-simple Commit updates backing storage mtime. */
            if (tt_probe_com_slots(holder, {14}, false)) {
                FILETIME_ *gft = (FILETIME_ *)tt_heap_alloc(sizeof(FILETIME_), false);
                if (gft) {
                    uint64_t now = tt_now_ft100();
                    gft->lo = (DWORD)now;
                    gft->hi = (DWORD)(now >> 32);
                    tt::UnwindUndo gft_u(gft, tt_heap_free);
                    { tt::CallOut app; holder->SetElementTimes(nullptr, nullptr, nullptr, gft); }
                    gft_u.end();
                    tt_heap_free(gft);
                    tt::CallLock l(&lock);
                    have_mtime = false;
                }
            }
            if (!tt_probe_com_slots(holder, {9}, false)) return E_POINTER;
            tt::AppCall app;
            hr = holder->Commit(f);
        }
        return hr;
    }
    HRESULT WINAPI Revert() override
    {
        tt::CallRefs self_refs;
        AddRef();
        self_refs.hold(static_cast<PropStg *>(this));
        tt::BoxVec<std::shared_ptr<OwnedPV>> to_clear_b;
        if (!to_clear_b.v) return E_OUTOFMEMORY;
        if (reverted()) return cfb::STG_E_REVERTED;
        tt::Box<tt::TryBuf> raw_b;
        if (!raw_b) return cfb::STG_E_INSUFFICIENTMEMORY;
        HRESULT hr = S_OK;
        {
            IoGate gate(this);
            if (!gate.ok()) return (HRESULT)0x80004004u /* E_ABORT */;
            HRESULT read_hr = read_stream_unlocked(*raw_b);
            tt::CallLock l(&lock);
            if (!tt::try_vec_grow(*to_clear_b.v, props.size())) return E_OUTOFMEMORY;
            dirty = false;
            dirty_gen++;
            have_ctime = have_atime = have_mtime = false;
            ctime = atime = mtime = {};
            if (read_hr < 0) {
                if (!clear(to_clear_b.v)) return E_OUTOFMEMORY;
                hr = read_hr;
            } else {
                hr = apply_loaded_locked(*raw_b, to_clear_b.v);
            }
        }
        while (!to_clear_b.v->empty()) {
            auto cur = std::move(to_clear_b.v->back());
            to_clear_b.v->pop_back();
            cur.reset();
        }
        return hr == cfb::STG_E_FILENOTFOUND ? S_OK : hr;
    }
    HRESULT WINAPI Enum(IEnumSTATPROPSTG_ **out) override
    {
        if (!out) return E_INVALIDARG;
        if (!tt_mem_writable(out, sizeof(*out)) || !tt_poke(out, (IEnumSTATPROPSTG_ *)nullptr)) return E_POINTER;
        tt::CallRefs self_refs;
        AddRef();
        self_refs.hold(static_cast<PropStg *>(this));
        if (reverted()) return cfb::STG_E_REVERTED;
        PropEnum *e = nullptr;
        {
            tt::CallLock l(&lock);
            auto items = tt::try_make_shared<std::vector<PropEnum::Item>>();
            if (!items) return E_OUTOFMEMORY;
            e = new (std::nothrow) PropEnum();
            if (!e) return E_OUTOFMEMORY;
            e->items = std::move(items);
            if (!tt::try_vec_grow(*e->items, props.size())) { e->Release(); return E_OUTOFMEMORY; }
            for (auto &p : props) {
                auto it = names.find(p.first);
                e->items->push_back({ it == names.end() ? ustr() : it->second, it != names.end(), p.first, p.second->v.vt });
            }
        }
        if (!tt_poke(out, static_cast<IEnumSTATPROPSTG_ *>(e))) { e->Release(); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI SetTimes(const FILETIME_ *c, const FILETIME_ *a, const FILETIME_ *m) override
    {
        FILETIME_ cv = {}, av = {}, mv = {};
        if (c && (!tt_mem_readable(c, sizeof(*c)) || !tt_peek_copy(&cv, c, sizeof cv))) return E_POINTER;
        if (a && (!tt_mem_readable(a, sizeof(*a)) || !tt_peek_copy(&av, a, sizeof av))) return E_POINTER;
        if (m && (!tt_mem_readable(m, sizeof(*m)) || !tt_peek_copy(&mv, m, sizeof mv))) return E_POINTER;
        tt::CallRefs self_refs;
        AddRef();
        self_refs.hold(static_cast<PropStg *>(this));
        if (reverted()) return cfb::STG_E_REVERTED;
        FILETIME_ *gft = nullptr;
        if (c || a || m) {
            gft = (FILETIME_ *)tt_heap_alloc(3 * sizeof(FILETIME_), false);
            if (!gft) return E_OUTOFMEMORY;
            gft[0] = cv; gft[1] = av; gft[2] = mv;
        }
        tt::UnwindUndo gft_u(gft, tt_heap_free);
        HRESULT res = S_OK;
        {
            tt::CallLock l(&lock);
            if (!writable()) res = cfb::STG_E_ACCESSDENIED;
            /* Win11 26100 (S150-RP-22): simple property sets have no timestamps; SetTimes is a no-op returning S_OK. */
            else if (holder && (c || a || m)) {
                if (!tt_probe_com_slots(holder, {14}, false)) res = E_POINTER;
                else {
                    { tt::CallOut app; res = holder->SetElementTimes(nullptr, c ? &gft[0] : nullptr, a ? &gft[1] : nullptr, m ? &gft[2] : nullptr); }
                    if (res >= 0) {
                        if (c) { ctime = cv; have_ctime = true; }
                        if (a) { atime = av; have_atime = true; }
                        if (m) { mtime = mv; have_mtime = true; }
                    }
                }
            }
        }
        gft_u.end();
        if (gft) tt_heap_free(gft);
        return res;
    }
    HRESULT WINAPI SetClass(const GUID &c) override
    {
        const GUID *pc = tt_refiid_ptr(c);
        if (!pc || !tt_mem_readable(pc, sizeof(GUID))) return E_POINTER;
        GUID g{}; memcpy(&g, pc, sizeof g);
        tt::CallRefs self_refs;
        AddRef();
        self_refs.hold(static_cast<PropStg *>(this));
        if (reverted()) return cfb::STG_E_REVERTED;
        bool need_save = false;
        {
            tt::CallLock l(&lock);
            if (!writable()) return cfb::STG_E_ACCESSDENIED;
            clsid = g;
            need_save = mark_changed_locked();
        }
        return need_save ? flush_dirty() : S_OK;
    }
    HRESULT WINAPI Stat(STATPROPSETSTG_ *st) override
    {
        if (!st) return E_INVALIDARG;
        if (!tt_mem_writable(st, sizeof(*st))) return E_POINTER;
        tt::CallRefs self_refs;
        AddRef();
        self_refs.hold(static_cast<PropStg *>(this));
        STATSTG sst = {};
        if (reverted(&sst)) return cfb::STG_E_REVERTED;
        auto *hst = static_cast<STATSTG *>(tt_heap_alloc(sizeof(STATSTG), true));
        tt::UnwindUndo hst_u(hst, tt_heap_free);
        STATPROPSETSTG_ local = {};
        {
            tt::CallLock l(&lock);
            local.fmtid = fmtid; local.clsid = clsid;
            local.grfFlags = (cp == CP_UNICODE ? 0u : (DWORD)PROPSETFLAG_ANSI) | (flags & (PROPSETFLAG_NONSIMPLE | PROPSETFLAG_CASE_SENSITIVE));
            local.dwOSVersion = osver;
            if (holder && tt_probe_com_slots(holder, {17}, false)) {
                if (hst) {
                    HRESULT hhr;
                    { tt::CallOut app; hhr = holder->Stat(hst, STATFLAG_NONAME); }
                    if (hhr >= 0) { local.ctime = hst->ctime; local.atime = hst->atime; local.mtime = hst->mtime; }
                }
            } else {
                local.ctime = sst.ctime; local.atime = sst.atime; local.mtime = sst.mtime;
            }
            if (have_ctime) local.ctime = ctime;
            if (have_atime) local.atime = atime;
            if (have_mtime) local.mtime = mtime;
        }
        hst_u.end();
        if (hst) tt_heap_free(hst);
        return tt_poke_copy(st, &local, sizeof local) ? S_OK : E_POINTER;
    }
};

void unwind_release_unk(void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); }

/* a new, empty property set in `stm`; nullptr and *hr when it cannot be saved there */
PropStg *new_set(IStream *stm, IStorage *holder, const GUID &fmtid, const GUID *clsid, DWORD flags, DWORD mode, bool keep_others, HRESULT *hr)
{
    PropStg *p = PropStg::create(stm, holder, fmtid, flags, mode);
    if (!p) { *hr = E_OUTOFMEMORY; return nullptr; }
    tt::UnwindUndo p_u(p, unwind_release_unk);
    if (clsid) p->clsid = *clsid;
    p->cp = (flags & PROPSETFLAG_ANSI) ? acp() : CP_UNICODE;
    p->have_locale = true;
    p->locale = 0x0409;   /* Windows writes PID_LOCALE on newly created property sets */
    if (keep_others) {
        /* the user-defined section next to an existing document summary section */
        PropStg *probe = PropStg::create(stm, nullptr, fmtid, 0, STGM_READ);
        if (!probe) { p_u.end(); p->Release(); *hr = E_OUTOFMEMORY; return nullptr; }
        tt::UnwindUndo probe_u(probe, unwind_release_unk);
        if (probe->load() >= 0) { p->others = std::move(probe->others); p->index = p->others.size(); p->clsid = probe->clsid; }
        probe->others.clear();
        probe_u.end();
        probe->Release();
        if (fmtid == FMTID_DocSummaryInformation_) {
            /* the document summary section goes first */
            p->index = 0;
            for (size_t i = 0; i < p->others.size(); i++) if (p->others[i].fmtid == FMTID_DocSummaryInformation_) { p->others.erase(p->others.begin() + (ptrdiff_t)i); break; }
        }
    }
    if ((*hr = p->save()) < 0) { p_u.end(); p->Release(); return nullptr; }
    p_u.end();
    return p;
}

/* ------------------------------------------------------------------ IPropertySetStorage */

class SetEnum final : public tt::Com<SetEnum, IEnumSTATPROPSETSTG_> {
public:
    std::shared_ptr<std::vector<STATPROPSETSTG_>> items;
    size_t at = 0;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IEnumSTATPROPSETSTG }); }
    HRESULT WINAPI TT_NOSP Next(ULONG n, STATPROPSETSTG_ *out, ULONG *fetched) override
    {
        ULONG zero = 0;
        if (fetched && (!tt_mem_writable(fetched, sizeof(*fetched)) || !tt_probe_poke_copy(fetched, &zero, sizeof(zero))))
            return E_POINTER;
        if (!out || (n != 1 && !fetched)) return E_INVALIDARG;
        if (n && !tt_probe_write_array(out, n, sizeof(*out))) return E_POINTER;
        ULONG k = 0;
        for (; k < n && at + k < items->size(); k++) {
            const STATPROPSETSTG_ &st = (*items)[at + k];
            if (!tt_probe_poke_copy(out + k, &st, sizeof(st))) return E_POINTER;
        }
        if (fetched && !tt_probe_poke_copy(fetched, &k, sizeof(k))) return E_POINTER;
        at += k;
        return k == n ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Skip(ULONG n) override { size_t left = items->size() - at; if (n > left) { at = items->size(); return S_FALSE; } at += n; return S_OK; }
    HRESULT WINAPI Reset() override { at = 0; return S_OK; }
    HRESULT WINAPI Clone(IEnumSTATPROPSETSTG_ **out) override
    {
        if (!out) return E_INVALIDARG;
        IEnumSTATPROPSETSTG_ *z = nullptr;
        if (!tt_mem_writable(out, sizeof(*out)) || !tt_probe_poke_copy(out, &z, sizeof(z))) return E_POINTER;
        SetEnum *e = new (std::nothrow) SetEnum();
        if (!e) return E_OUTOFMEMORY;
        e->items = items; e->at = at;
        IEnumSTATPROPSETSTG_ *res = e;
        if (!tt_probe_poke_copy(out, &res, sizeof(res))) { e->Release(); return E_POINTER; }
        return S_OK;
    }
};

class PropSetStg final : public IPropertySetStorage_ {
    PropSetStg *pin_target() { return (stg && tt_probe_com_slots(stg, {1, 2}, false)) ? this : nullptr; }
public:
    IStorage *stg;
    explicit PropSetStg(IStorage *s) : stg(s) {}
    ULONG WINAPI TT_NOSP AddRef() override
    {
        if (!stg || !tt_probe_com_slots(stg, {1}, false)) return 0;
        tt::CallOut app;
        return stg->AddRef();
    }
    ULONG WINAPI TT_NOSP Release() override
    {
        if (!stg || !tt_probe_com_slots(stg, {2}, false)) return 0;
        tt::CallOut app;
        return stg->Release();
    }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_poke(out, (void *)nullptr)) return E_POINTER;
        const GUID *piid = tt_refiid_ptr(iid);
        GUID giid{};
        if (!tt_probe_read_guid(piid, &giid)) return E_POINTER;
        if (giid == IID_IPropertySetStorage) {
            AddRef();
            if (!tt_poke(out, static_cast<void *>(this))) { Release(); return E_POINTER; }
            return S_OK;
        }
        if (!stg || !tt_probe_com_slots(stg, {0}, false)) return E_POINTER;
        tt::CallOut app;
        return stg->QueryInterface(giid, out);   /* the storage's identity */
    }
    HRESULT WINAPI Create(const GUID *pfmtid, const GUID *clsid, DWORD flags, DWORD mode, IPropertyStorage_ **out) override
    {
        if (!out) return E_INVALIDARG;
        if (!tt_poke(out, (IPropertyStorage_ *)nullptr)) return E_POINTER;
        if (!pfmtid) return E_INVALIDARG;   /* Windows; bug: a fault */
        GUID fmtid{}, cid{};
        if (!tt_probe_read_guid(pfmtid, &fmtid)) return E_POINTER;
        if (clsid && !tt_probe_read_guid(clsid, &cid)) return E_POINTER;
        const GUID *pclsid = clsid ? &cid : nullptr;
        /* PROPSETFLAG_UNBUFFERED is StgCreatePropStg's only (Win11 26100) */
        if (flags & ~(PROPSETFLAG_NONSIMPLE | PROPSETFLAG_ANSI | PROPSETFLAG_CASE_SENSITIVE)) return cfb::STG_E_INVALIDFLAG;
        if ((mode & 0x70) != STGM_SHARE_EXCLUSIVE || (mode & 3) != STGM_READWRITE || (mode & ~(0x73u | STGM_CREATE | STGM_TRANSACTED | STGM_DIRECT)))
            return cfb::STG_E_INVALIDFLAG;
        if (!stg) return E_POINTER;
        tt::SelfPin<PropSetStg> self_pin(pin_target());
        WCHAR *gname = nullptr;
        {
            ustr name = fmtid_name(fmtid);
            gname = (WCHAR *)tt_heap_alloc((name.size() + 1) * sizeof(WCHAR), false);
            if (!gname) return E_OUTOFMEMORY;
            memcpy(gname, name.c_str(), (name.size() + 1) * sizeof(WCHAR));
        }
        tt::UnwindUndo gname_u(gname, tt_heap_free);
        DWORD sm = STGM_READWRITE | STGM_SHARE_EXCLUSIVE;
        HRESULT hr;
        bool shared = fmtid == FMTID_UserDefinedProperties_ || fmtid == FMTID_DocSummaryInformation_;
        /* STGM_CREATE replaces the set even while it is open: that instance is reverted (Win11 26100) */
        if ((mode & STGM_CREATE) && !shared && tt_probe_com_slots(stg, {12}, false)) {
            tt::CallOut app;
            stg->DestroyElement(gname);
        }
        if (flags & PROPSETFLAG_NONSIMPLE) {
            if (!tt_probe_com_slots(stg, {5}, false)) { gname_u.end(); tt_heap_free(gname); return E_POINTER; }
            IStorage *sub = nullptr;
            { tt::CallOut app; hr = stg->CreateStorage(gname, sm | (mode & STGM_CREATE), 0, 0, &sub); }
            if (hr < 0 || !sub) { gname_u.end(); tt_heap_free(gname); return hr < 0 ? hr : E_FAIL; }
            tt::UnwindUndo sub_u(sub, unwind_release_unk);
            if (!tt_probe_com_slots(sub, {1, 2, 3}, false)) {
                sub_u.end();
                tt::com_release_safe(sub);
                if (tt_probe_com_slots(stg, {12}, false)) { tt::CallOut app; stg->DestroyElement(gname); }
                gname_u.end();
                tt_heap_free(gname);
                return E_POINTER;
            }
            IStream *s = nullptr;
            WCHAR *gcontents = (WCHAR *)tt_heap_alloc(9 * sizeof(WCHAR), false);
            if (!gcontents) {
                sub_u.end();
                tt::com_release_safe(sub);
                if (tt_probe_com_slots(stg, {12}, false)) { tt::CallOut app; stg->DestroyElement(gname); }
                gname_u.end();
                tt_heap_free(gname);
                return E_OUTOFMEMORY;
            }
            static const WCHAR contents[] = { 'C', 'O', 'N', 'T', 'E', 'N', 'T', 'S', 0 };
            memcpy(gcontents, contents, sizeof(contents));
            tt::UnwindUndo gc_u(gcontents, tt_heap_free);
            { tt::CallOut app; hr = sub->CreateStream(gcontents, sm | STGM_CREATE, 0, 0, &s); }
            gc_u.end();
            tt_heap_free(gcontents);
            PropStg *p = nullptr;
            if (hr >= 0 && s) {
                tt::UnwindUndo s_u(s, unwind_release_unk);
                if (!tt_probe_com_slots(s, {1, 2}, false)) hr = E_POINTER;
                else p = new_set(s, sub, fmtid, pclsid, flags, mode, false, &hr);
                tt::UnwindUndo p_u(p, unwind_release_unk);
                s_u.end();
                tt::com_release_safe(s);
                sub_u.end();
                tt::com_release_safe(sub);
                sub = nullptr;
                if (p && !tt_poke(out, static_cast<IPropertyStorage_ *>(p))) {
                    p_u.end();
                    p->Release();
                    p = nullptr;
                    hr = E_POINTER;
                } else {
                    p_u.end();
                }
            } else if (hr >= 0) {
                hr = E_FAIL;
            }
            if (sub) { sub_u.end(); tt::com_release_safe(sub); }
            if (hr < 0 && tt_probe_com_slots(stg, {12}, false)) { tt::CallOut app; stg->DestroyElement(gname); }
            gname_u.end();
            tt_heap_free(gname);
            return hr < 0 ? hr : S_OK;
        }
        IStream *s = nullptr;
        bool keep = false;
        if (shared) {
            /* the two share a stream: creating one keeps the other */
            if (!tt_probe_com_slots(stg, {4}, false)) { gname_u.end(); tt_heap_free(gname); return E_POINTER; }
            { tt::CallOut app; hr = stg->OpenStream(gname, nullptr, sm, 0, &s); }
            if (hr >= 0 && s) {
                tt::UnwindUndo s_u(s, unwind_release_unk);
                if (!tt_probe_com_slots(s, {1, 2}, false)) { s_u.end(); tt::com_release_safe(s); gname_u.end(); tt_heap_free(gname); return E_POINTER; }
                PropStg *probe = PropStg::create(s, nullptr, fmtid, 0, STGM_READ);
                if (!probe) { s_u.end(); tt::com_release_safe(s); gname_u.end(); tt_heap_free(gname); return E_OUTOFMEMORY; }
                tt::UnwindUndo probe_u(probe, unwind_release_unk);
                bool exists = (probe->load() >= 0 && probe->found);
                probe_u.end();
                probe->Release();
                if (exists && !(mode & STGM_CREATE)) { s_u.end(); tt::com_release_safe(s); gname_u.end(); tt_heap_free(gname); return cfb::STG_E_FILEALREADYEXISTS; }
                s_u.end();
                keep = true;
            } else if (hr == cfb::STG_E_ACCESSDENIED) { gname_u.end(); tt_heap_free(gname); return hr; }   /* the other set of the stream is open (Win11 26100) */
        }
        if (!s) {
            if (!tt_probe_com_slots(stg, {3}, false)) { gname_u.end(); tt_heap_free(gname); return E_POINTER; }
            { tt::CallOut app; hr = stg->CreateStream(gname, sm | (mode & STGM_CREATE), 0, 0, &s); }
            if (hr < 0 || !s) { gname_u.end(); tt_heap_free(gname); return hr < 0 ? hr : E_FAIL; }
        }
        tt::UnwindUndo s_u(s, unwind_release_unk);
        if (!tt_probe_com_slots(s, {1, 2}, false)) {
            s_u.end();
            tt::com_release_safe(s);
            if (!keep && tt_probe_com_slots(stg, {12}, false)) { tt::CallOut app; stg->DestroyElement(gname); }
            gname_u.end();
            tt_heap_free(gname);
            return E_POINTER;
        }
        PropStg *p = new_set(s, nullptr, fmtid, pclsid, flags, mode, keep, &hr);
        tt::UnwindUndo p_u(p, unwind_release_unk);
        s_u.end();
        tt::com_release_safe(s);
        if (p && !tt_poke(out, static_cast<IPropertyStorage_ *>(p))) {
            p_u.end();
            p->Release();
            p = nullptr;
            hr = E_POINTER;
        } else {
            p_u.end();
        }
        if (!p && !keep && tt_probe_com_slots(stg, {12}, false)) { tt::CallOut app; stg->DestroyElement(gname); }   /* no set that is not one */
        gname_u.end();
        tt_heap_free(gname);
        return p ? S_OK : hr;
    }
    HRESULT WINAPI Open(const GUID *pfmtid, DWORD mode, IPropertyStorage_ **out) override
    {
        if (!out) return E_INVALIDARG;
        if (!tt_poke(out, (IPropertyStorage_ *)nullptr)) return E_POINTER;
        if (!pfmtid) return E_INVALIDARG;   /* Windows; bug: a fault */
        GUID fmtid{};
        if (!tt_probe_read_guid(pfmtid, &fmtid)) return E_POINTER;
        if ((mode & 0x70) != STGM_SHARE_EXCLUSIVE || (mode & ~(0x73u | STGM_TRANSACTED | STGM_DIRECT))) return cfb::STG_E_INVALIDFLAG;
        if (!stg || !tt_probe_com_slots(stg, {4}, false)) return E_POINTER;
        tt::SelfPin<PropSetStg> self_pin(pin_target());
        WCHAR *gname = nullptr;
        {
            ustr name = fmtid_name(fmtid);
            gname = (WCHAR *)tt_heap_alloc((name.size() + 1) * sizeof(WCHAR), false);
            if (!gname) return E_OUTOFMEMORY;
            memcpy(gname, name.c_str(), (name.size() + 1) * sizeof(WCHAR));
        }
        tt::UnwindUndo gname_u(gname, tt_heap_free);
        DWORD sm = (mode & 3) | STGM_SHARE_EXCLUSIVE;
        IStream *s = nullptr;
        IStorage *sub = nullptr;
        HRESULT hr;
        { tt::CallOut app; hr = stg->OpenStream(gname, nullptr, sm, 0, &s); }
        DWORD flags = 0;
        tt::UnwindUndo sub_u(nullptr, unwind_release_unk);
        if (hr == cfb::STG_E_FILENOTFOUND && tt_probe_com_slots(stg, {6}, false)) {
            /* non-simple: a storage with the CONTENTS stream */
            HRESULT ohr;
            { tt::CallOut app; ohr = stg->OpenStorage(gname, nullptr, sm, nullptr, 0, &sub); }
            if (ohr >= 0 && sub) {
                sub_u.held(sub);
                if (!tt_probe_com_slots(sub, {1, 2, 4}, false)) {
                    sub_u.end();
                    tt::com_release_safe(sub);
                    gname_u.end();
                    tt_heap_free(gname);
                    return E_POINTER;
                }
                WCHAR *gcontents = (WCHAR *)tt_heap_alloc(9 * sizeof(WCHAR), false);
                if (!gcontents) {
                    sub_u.end();
                    tt::com_release_safe(sub);
                    gname_u.end();
                    tt_heap_free(gname);
                    return E_OUTOFMEMORY;
                }
                static const WCHAR contents[] = { 'C', 'O', 'N', 'T', 'E', 'N', 'T', 'S', 0 };
                memcpy(gcontents, contents, sizeof(contents));
                tt::UnwindUndo gc_u(gcontents, tt_heap_free);
                { tt::CallOut app; hr = sub->OpenStream(gcontents, nullptr, sm, 0, &s); }
                gc_u.end();
                tt_heap_free(gcontents);
                flags = PROPSETFLAG_NONSIMPLE;
                if (hr < 0 || !s) { sub_u.end(); tt::com_release_safe(sub); sub = nullptr; if (hr >= 0) hr = E_FAIL; }
            }
        }
        gname_u.end();
        tt_heap_free(gname);
        if (hr < 0 || !s) {
            if (sub) { sub_u.end(); tt::com_release_safe(sub); }
            return hr < 0 ? hr : E_FAIL;
        }
        tt::UnwindUndo s_u(s, unwind_release_unk);
        if (!tt_probe_com_slots(s, {1, 2}, false)) {
            s_u.end(); tt::com_release_safe(s);
            if (sub) { sub_u.end(); tt::com_release_safe(sub); }
            return E_POINTER;
        }
        PropStg *p = PropStg::create(s, sub, fmtid, flags, mode);
        tt::UnwindUndo p_u(p, unwind_release_unk);
        s_u.end();
        tt::com_release_safe(s);
        if (sub) { sub_u.end(); tt::com_release_safe(sub); }
        if (!p) return E_OUTOFMEMORY;
        if ((hr = p->load()) < 0 || !p->found) { p_u.end(); p->Release(); return hr < 0 ? hr : cfb::STG_E_FILENOTFOUND; }
        if (!tt_poke(out, static_cast<IPropertyStorage_ *>(p))) { p_u.end(); p->Release(); return E_POINTER; }
        p_u.end();
        return S_OK;
    }
    HRESULT WINAPI Delete(const GUID *pfmtid) override
    {
        if (!pfmtid) return E_INVALIDARG;   /* Windows; bug: a fault */
        GUID fmtid{};
        if (!tt_probe_read_guid(pfmtid, &fmtid)) return E_POINTER;
        if (!stg) return E_POINTER;
        tt::SelfPin<PropSetStg> self_pin(pin_target());
        WCHAR *gname = nullptr;
        {
            ustr name = fmtid_name(fmtid);
            gname = (WCHAR *)tt_heap_alloc((name.size() + 1) * sizeof(WCHAR), false);
            if (!gname) return E_OUTOFMEMORY;
            memcpy(gname, name.c_str(), (name.size() + 1) * sizeof(WCHAR));
        }
        tt::UnwindUndo gname_u(gname, tt_heap_free);
        IStream *s = nullptr;
        HRESULT hr = cfb::STG_E_FILENOTFOUND;
        if (fmtid == FMTID_UserDefinedProperties_) {
            if (!tt_probe_com_slots(stg, {4}, false)) { gname_u.end(); tt_heap_free(gname); return E_POINTER; }
            tt::CallOut app;
            hr = stg->OpenStream(gname, nullptr, STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &s);
        }
        if (hr != cfb::STG_E_FILENOTFOUND) {
            /* simple user-defined set: only its section goes; non-simple (a storage) goes whole like any other set */
            gname_u.end();
            tt_heap_free(gname);
            if (hr < 0 || !s) return hr < 0 ? hr : E_FAIL;
            tt::UnwindUndo s_u(s, unwind_release_unk);
            if (!tt_probe_com_slots(s, {1, 2}, false)) { s_u.end(); tt::com_release_safe(s); return E_POINTER; }
            PropStg *p = PropStg::create(s, nullptr, FMTID_DocSummaryInformation_, 0, STGM_READWRITE);
            tt::UnwindUndo p_u(p, unwind_release_unk);
            s_u.end();
            tt::com_release_safe(s);
            if (!p) return E_OUTOFMEMORY;
            hr = p->load();
            if (hr >= 0) {
                bool had = false;
                for (size_t i = 0; i < p->others.size(); i++) if (p->others[i].fmtid == FMTID_UserDefinedProperties_) { p->others.erase(p->others.begin() + (ptrdiff_t)i); had = true; break; }
                hr = had ? p->save() : cfb::STG_E_FILENOTFOUND;
            }
            p->dirty = false;
            p_u.end();
            p->Release();
            return hr;
        }
        if (!tt_probe_com_slots(stg, {12}, false)) { gname_u.end(); tt_heap_free(gname); return E_POINTER; }
        { tt::CallOut app; hr = stg->DestroyElement(gname); }
        gname_u.end();
        tt_heap_free(gname);
        return hr;
    }
    HRESULT WINAPI Enum(IEnumSTATPROPSETSTG_ **out) override
    {
        if (!out) return E_INVALIDARG;
        if (!tt_poke(out, (IEnumSTATPROPSETSTG_ *)nullptr)) return E_POINTER;
        if (!stg || !tt_probe_com_slots(stg, {11}, false)) return E_POINTER;
        tt::SelfPin<PropSetStg> self_pin(pin_target());
        IEnumSTATSTG *e = nullptr;
        HRESULT hr;
        { tt::CallOut app; hr = stg->EnumElements(0, nullptr, 0, &e); }
        if (hr < 0 || !e) return hr < 0 ? hr : E_FAIL;
        tt::UnwindUndo e_u(e, unwind_release_unk);
        if (!tt_probe_com_slots(e, {2, 3}, false)) { e_u.end(); tt::com_release_safe(e); return E_POINTER; }
        auto *raw_items = new (std::nothrow) std::vector<STATPROPSETSTG_>();
        if (!raw_items) { e_u.end(); tt::com_release_safe(e); return E_OUTOFMEMORY; }
        tt::UnwindUndo items_u(raw_items, [](void *p) { delete static_cast<std::vector<STATPROPSETSTG_> *>(p); });
        STATSTG st;
        ULONG got;
        for (;;) {
            memset(&st, 0, sizeof(st));
            got = 0;
            HRESULT nhr;
            { tt::CallOut app; nhr = e->Next(1, &st, &got); }
            if (nhr != S_OK) break;
            GUID g;
            ustr n;
            bool ok_name = st.pwcsName && tt_read_guest_wstr(st.pwcsName, n);
            co_free(st.pwcsName);
            if (!ok_name || n.empty() || n[0] != 5 || name_fmtid(n, &g) < 0) continue;
            IPropertyStorage_ *ps = nullptr;
            STATPROPSETSTG_ s = {};
            if (Open(&g, STGM_READ | STGM_SHARE_EXCLUSIVE, &ps) >= 0 && ps) {
                tt::UnwindUndo ps_u(ps, unwind_release_unk);
                ps->Stat(&s);
                ps_u.end();
                ps->Release();
            } else {
                s.fmtid = g;
                s.clsid = st.clsid;
                s.mtime = st.mtime;
                s.ctime = st.ctime;
                s.atime = st.atime;
            }
            if (!tt::try_vec_grow(*raw_items, raw_items->size() + 1)) {
                e_u.end();
                tt::com_release_safe(e);
                items_u.end();
                delete raw_items;
                return E_OUTOFMEMORY;
            }
            raw_items->push_back(s);   /* the user-defined section rides in the document summary stream: Windows lists only the stream */
        }
        e_u.end();
        tt::com_release_safe(e);
        items_u.end();
        auto items = tt::try_wrap_shared<std::vector<STATPROPSETSTG_>>(raw_items);
        if (!items) return E_OUTOFMEMORY;
        SetEnum *se = new (std::nothrow) SetEnum();
        if (!se) return E_OUTOFMEMORY;
        se->items = std::move(items);
        if (!tt_poke(out, static_cast<IEnumSTATPROPSETSTG_ *>(se))) {
            se->Release();
            return E_POINTER;
        }
        return S_OK;
    }
};

} // namespace

namespace tt_stg {
HRESULT propset_create(IStorage *stg, void **out)
{
    *out = new (std::nothrow) PropSetStg(stg);
    return *out ? S_OK : E_OUTOFMEMORY;
}
void propset_destroy(void *ps)
{
    delete static_cast<PropSetStg *>(ps);
}
}

/* ------------------------------------------------------------------ exports */

static WINAPI HRESULT tt_StgCreatePropSetStg(IStorage *stg, DWORD reserved, void **out)
{
    if (!out) return E_INVALIDARG;
    if (!tt_poke(out, (void *)nullptr)) return E_POINTER;
    if (!stg) return E_INVALIDARG;
    if (reserved > 1) return cfb::STG_E_INVALIDPARAMETER;
    if (!tt_probe_com_slots(stg, {0}, false)) return E_POINTER;
    void *res = nullptr;
    HRESULT hr = tt::com_qi_guest(stg, IID_IPropertySetStorage, &res);
    if (hr < 0) return hr;
    if (!tt_poke(out, res)) { if (res) tt::com_release_safe(res); return E_POINTER; }
    return hr;
}

/* the stream of a set on `unk`: itself (simple) or the "CONTENTS" stream of a storage */
static HRESULT set_stream(tt::IUnknown *unk, DWORD flags, bool create, IStream **s, IStorage **holder)
{
    *s = nullptr; *holder = nullptr;
    if (!tt_probe_com_slots(unk, {0}, false)) return E_POINTER;
    if (flags & PROPSETFLAG_NONSIMPLE) {
        IStorage *st = nullptr;
        HRESULT hr = tt::com_qi_guest(unk, IID_IStorage, (void **)&st);
        if (hr < 0 || !st) return hr < 0 ? hr : E_NOINTERFACE;
        if (!tt_probe_com_slots(st, { 1u, 2u, create ? 3u : 4u }, false)) { tt::com_release_safe(st); return E_POINTER; }
        tt::UnwindUndo st_u(st, unwind_release_unk);
        struct OpenStage { WCHAR name[9]; IStream *res; };
        tt::GuestScratch<OpenStage> stage;
        if (!stage) { st_u.end(); tt::com_release_safe(st); return E_OUTOFMEMORY; }
        static const WCHAR contents[] = { 'C', 'O', 'N', 'T', 'E', 'N', 'T', 'S', 0 };
        memcpy(stage->name, contents, sizeof(contents));
        stage->res = nullptr;
        tt::UnwindUndo gc_u(stage.heap ? (void *)stage.get() : nullptr, tt_heap_free);
        {
            tt::AppCall app;
            hr = create ? st->CreateStream(stage->name, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &stage->res)
                        : st->OpenStream(stage->name, nullptr, STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &stage->res);
        }
        *s = stage->res;
        gc_u.end();
        if (hr < 0 || !*s) { st_u.end(); tt::com_release_safe(st); return hr < 0 ? hr : (HRESULT)0x8000FFFF; }
        if (!tt_probe_com_slots(*s, {1, 2}, false)) {
            tt::com_release_safe(*s);
            *s = nullptr;
            st_u.end();
            tt::com_release_safe(st);
            return E_POINTER;
        }
        st_u.end();
        *holder = st;
        return S_OK;
    }
    HRESULT hr = tt::com_qi_guest(unk, IID_IStream, (void **)s);
    if (hr < 0 || !*s) return hr < 0 ? hr : E_NOINTERFACE;
    if (!tt_probe_com_slots(*s, {1, 2}, false)) {
        tt::com_release_safe(*s);
        *s = nullptr;
        return E_POINTER;
    }
    return S_OK;
}

static WINAPI HRESULT tt_StgCreatePropStg(tt::IUnknown *unk, const GUID *fmtid, const GUID *clsid, DWORD flags, DWORD reserved, void **out)
{
    if (!out) return E_INVALIDARG;
    if (!tt_poke(out, (void *)nullptr)) return E_POINTER;
    if (!unk || !fmtid) return E_INVALIDARG;
    if (reserved) return cfb::STG_E_INVALIDPARAMETER;
    if (flags & ~(PROPSETFLAG_NONSIMPLE | PROPSETFLAG_ANSI | PROPSETFLAG_UNBUFFERED | PROPSETFLAG_CASE_SENSITIVE)) return cfb::STG_E_INVALIDFLAG;
    GUID fid{}, cid{};
    if (!tt_probe_read_guid(fmtid, &fid)) return E_POINTER;
    if (clsid && !tt_probe_read_guid(clsid, &cid)) return E_POINTER;
    IStream *s; IStorage *h;
    HRESULT hr = set_stream(unk, flags, true, &s, &h);
    if (hr < 0) return hr;
    tt::UnwindUndo s_u(s, unwind_release_unk), h_u(h, unwind_release_unk);
    PropStg *p = new_set(s, h, fid, clsid ? &cid : nullptr, flags, STGM_READWRITE | STGM_SHARE_EXCLUSIVE, false, &hr);
    tt::UnwindUndo p_u(p, unwind_release_unk);
    s_u.end();
    tt::com_release_safe(s);
    h_u.end();
    tt::com_release_safe(h);
    if (p && !tt_poke(out, static_cast<void *>(static_cast<IPropertyStorage_ *>(p)))) {
        p_u.end();
        p->Release();
        return E_POINTER;
    }
    p_u.end();
    return p ? S_OK : hr;
}

static WINAPI HRESULT tt_StgOpenPropStg(tt::IUnknown *unk, const GUID *fmtid, DWORD flags, DWORD reserved, void **out)
{
    if (!out) return E_INVALIDARG;
    if (!tt_poke(out, (void *)nullptr)) return E_POINTER;
    if (!unk || !fmtid) return E_INVALIDARG;
    if (reserved) return cfb::STG_E_INVALIDPARAMETER;
    GUID fid{};
    if (!tt_probe_read_guid(fmtid, &fid)) return E_POINTER;
    IStream *s; IStorage *h;
    HRESULT hr = set_stream(unk, flags, false, &s, &h);
    if (hr < 0) return hr;
    tt::UnwindUndo s_u(s, unwind_release_unk), h_u(h, unwind_release_unk);
    PropStg *p = PropStg::create(s, h, fid, flags & (PROPSETFLAG_NONSIMPLE | PROPSETFLAG_UNBUFFERED), STGM_READWRITE | STGM_SHARE_EXCLUSIVE);
    tt::UnwindUndo p_u(p, unwind_release_unk);
    s_u.end();
    tt::com_release_safe(s);
    h_u.end();
    tt::com_release_safe(h);
    if (!p) return E_OUTOFMEMORY;
    if ((hr = p->load()) < 0) { p_u.end(); p->Release(); return hr; }
    if (!tt_poke(out, static_cast<void *>(static_cast<IPropertyStorage_ *>(p)))) {
        p_u.end();
        p->Release();
        return E_POINTER;
    }
    p_u.end();
    return S_OK;
}

static WINAPI HRESULT tt_FmtIdToPropStgName(const GUID *fmtid, WCHAR *name)
{
    if (!fmtid || !name) { tt_set_last_error(0); return E_INVALIDARG; }
    GUID g;
    if (!tt_peek_copy(&g, fmtid, sizeof(g))) return E_POINTER;
    ustr n = fmtid_name(g);
    if (!tt_poke_copy(name, n.c_str(), (n.size() + 1) * 2)) return E_POINTER;
    return S_OK;
}

static WINAPI HRESULT tt_PropStgNameToFmtId(const WCHAR *name, GUID *fmtid)
{
    if (!fmtid) return E_INVALIDARG;
    if (!name) return cfb::STG_E_INVALIDNAME;
    if (!tt_mem_writable(fmtid, sizeof(GUID))) return E_POINTER;
    size_t nlen = 0;
    if (!tt_peek_len(name, &nlen)) return cfb::STG_E_INVALIDNAME;
    GUID g{};
    if (nlen <= 32) {
        char16_t tmp[32];
        if (nlen && !tt_peek_copy(tmp, name, nlen * sizeof(WCHAR))) return cfb::STG_E_INVALIDNAME;
        if (name_fmtid(ustr(tmp, nlen), &g) < 0) memset(&g, 0, sizeof g);   /* any other name: S_OK too (Win11 26100) */
    }
    if (!tt_poke_copy(fmtid, &g, sizeof g)) return E_POINTER;
    return S_OK;
}

/* Pure scalar VARTYPEs that own no heap/COM/array resources and copy/clear with plain stores. */
static inline bool pv_is_scalar_fast(USHORT vt)
{
    constexpr uint64_t mask =
        (1ull << VT_EMPTY) | (1ull << VT_NULL) | (1ull << VT_I2) | (1ull << VT_I4) |
        (1ull << VT_R4) | (1ull << VT_R8) | (1ull << VT_CY) | (1ull << VT_DATE) |
        (1ull << VT_ERROR) | (1ull << VT_BOOL) | (1ull << VT_DECIMAL) |
        (1ull << VT_I1) | (1ull << VT_UI1) | (1ull << VT_UI2) | (1ull << VT_UI4) |
        (1ull << VT_I8) | (1ull << VT_UI8) | (1ull << VT_INT) | (1ull << VT_UINT);
    return (vt < 64u && ((mask >> vt) & 1ull)) || vt == VT_FILETIME_;
}
static WINAPI __attribute__((noinline, cold)) HRESULT pv_clear_slow(PV *p) { return pv_clear(p); }
static WINAPI __attribute__((noinline, cold)) HRESULT pv_copy_slow(PV *d, const PV *s) { return pv_copy(d, s); }

extern "C" WINAPI __attribute__((no_stack_protector)) HRESULT tt_PropVariantClear(PROPVARIANT *p)
{
    if (!p) return S_OK;
    USHORT vt = 0;
    if (__builtin_expect(!tt_peek_copy(&vt, p, sizeof vt), 0)) return E_POINTER;
    if (__builtin_expect(pv_is_scalar_fast(vt), 1)) {
        PV z{};
        if (__builtin_expect(!tt_poke_copy(p, &z, sizeof z), 0)) return E_POINTER;
        return S_OK;
    }
    return pv_clear_slow((PV *)p);
}
extern "C" WINAPI __attribute__((no_stack_protector)) HRESULT tt_PropVariantCopy(PROPVARIANT *d, const PROPVARIANT *s)
{
    if (!d || !s) return E_INVALIDARG;
    USHORT vt = 0;
    if (__builtin_expect(!tt_peek_copy(&vt, s, sizeof vt), 0)) return E_POINTER;
    if (__builtin_expect(pv_is_scalar_fast(vt), 1)) {
        PV t;
        if (__builtin_expect(!tt_peek_copy(&t, s, sizeof t) || !tt_poke_copy(d, &t, sizeof t), 0)) return E_POINTER;
        return S_OK;
    }
    return pv_copy_slow((PV *)d, (const PV *)s);
}
static WINAPI HRESULT tt_FreePropVariantArray(ULONG n, PV *v)
{
    if (!n) return S_OK;
    if (!v) return E_INVALIDARG;
    size_t total = 0;
    if (!tt::checked_mul((size_t)n, sizeof(PV), &total) || !tt_mem_writable(v, total)) return E_POINTER;
    for (ULONG i = 0; i < n; i++) pv_clear(&v[i]);
    return S_OK;
}

TT_EXPORTS("ole32", ole32_propset, TT_X(StgCreatePropSetStg), TT_X(StgCreatePropStg), TT_X(StgOpenPropStg),
           TT_X(FmtIdToPropStgName), TT_X(PropStgNameToFmtId), TT_X(PropVariantClear), TT_X(PropVariantCopy),
           TT_X(FreePropVariantArray))
