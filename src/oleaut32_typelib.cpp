/*
 * Type libraries (oleaut32): LoadTypeLib(Ex), LoadRegTypeLib, QueryPathOfRegTypeLib, RegisterTypeLib(ForUser),
 * UnRegisterTypeLib(ForUser); ITypeLib2 / ITypeInfo2 / ITypeComp over MSFT type libraries (.tlb files and the
 * TYPELIB resources of PE files); ITypeInfo::Invoke through DispCallFunc; DispInvoke, DispGetIDsOfNames,
 * DispGetParam and CreateStdDispatch.
 *
 * Type libraries arrive inside untrusted installers: the reader checks every offset, length and count against
 * the file and the segment it belongs to when the library is loaded, and every hreftype when it is used. Type
 * descriptions are bounded in depth (a cycle is a broken file). A library that fails a check is not loaded
 * (TYPE_E_CANTLOADLIBRARY). SLTG libraries (16-bit era tools) are not read.
 *
 * A dual interface is one MSFT entry (TKIND_DISPATCH with TYPEFLAG_FDUAL holding the interface's functions). As
 * on Windows the library shows its dispatch view (the inherited IUnknown/IDispatch functions first, every one
 * FUNC_DISPATCH, cbSizeVft of IDispatch) and GetRefTypeOfImplType(-1) leads to the interface view
 * (TKIND_INTERFACE, its own functions with their vtable offsets).
 *
 * Out-of-process COM's type library marshaller (orpc_types.cpp) reads the registration RegisterTypeLib writes:
 * Interface\{iid}\ProxyStubClsid32 = PSOAInterface / PSDispatch and Interface\{iid}\TypeLib.
 */
#include "titania.h"
#include "util/sysv_lock.h"
#include "util/fd_io.h"
#include "util/fiber_tls.h"
#include "oaidl.h"
#include "ndr.h"
#include "util/guid.h"
#include "util/reg_list.h"
#include "util/com_alloc.h"
#include "util/k32_alloc.h"
#include "util/oleaut_decl.h"
#include "util/com_box.h"
#include "util/com_cold.h"
#include "util/com_publish.h"
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif
#include "util/box_vec.h"
#include "util/stack_room.h"
#include "util/call_refs.h"
#include "util/com_slots.h"
#include "util/code_ptr.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/peek_len.h"
#include "util/try_alloc.h"
#include "util/unwind_undo.h"
#include <pthread.h>
#include <sys/stat.h>
#include <deque>
#include <memory>
#include <string>
#include <unordered_set>
#include <vector>
#include <new>

extern "C" {
WINAPI ULONG tt_BSTR_UserSize(ULONG *flags, ULONG start, BSTR *s);
WINAPI unsigned char *tt_BSTR_UserMarshal(ULONG *flags, unsigned char *buf, BSTR *s);
WINAPI unsigned char *tt_BSTR_UserUnmarshal(ULONG *flags, unsigned char *buf, BSTR *s);
WINAPI ULONG tt_VARIANT_UserSize(ULONG *flags, ULONG start, VARIANT *v);
WINAPI unsigned char *tt_VARIANT_UserMarshal(ULONG *flags, unsigned char *buf, VARIANT *v);
WINAPI unsigned char *tt_VARIANT_UserUnmarshal(ULONG *flags, unsigned char *buf, VARIANT *v);
WINAPI void tt_VARIANT_UserFree(ULONG *flags, VARIANT *v);
}

namespace {
#define API_FN(dll, name, ...) ({ static void *slot_ = nullptr; (__VA_ARGS__)tt_cached_builtin(&slot_, "" dll, "" name); })

enum { TKIND_ENUM, TKIND_RECORD, TKIND_MODULE, TKIND_INTERFACE, TKIND_DISPATCH, TKIND_COCLASS, TKIND_ALIAS, TKIND_UNION };
enum { FUNC_VIRTUAL, FUNC_PUREVIRTUAL, FUNC_NONVIRTUAL, FUNC_STATIC, FUNC_DISPATCH };
enum { INVOKE_FUNC = 1, INVOKE_PROPERTYGET = 2, INVOKE_PROPERTYPUT = 4, INVOKE_PROPERTYPUTREF = 8 };
enum { VAR_PERINSTANCE, VAR_STATIC, VAR_CONST, VAR_DISPATCH };
enum { SYS_WIN16, SYS_WIN32, SYS_MAC, SYS_WIN64 };
enum { DESCKIND_NONE, DESCKIND_FUNCDESC, DESCKIND_VARDESC, DESCKIND_TYPECOMP };
enum { PARAMFLAG_FIN = 1, PARAMFLAG_FOUT = 2, PARAMFLAG_FLCID = 4, PARAMFLAG_FRETVAL = 8, PARAMFLAG_FOPT = 0x10, PARAMFLAG_FHASDEFAULT = 0x20 };
enum { TYPEFLAG_FDUAL = 0x40, TYPEFLAG_FOLEAUTOMATION = 0x100, TYPEFLAG_FDISPATCHABLE = 0x1000, TYPEFLAG_FRESTRICTED = 0x200 };
enum { CC_CDECL = 1, CC_PASCAL = 2, CC_STDCALL = 4 };
constexpr MEMBERID MEMBERID_NIL = -1, DISPID_PROPERTYPUT = -3;
constexpr HRESULT TYPE_E_ELEMENTNOTFOUND = (HRESULT)0x8002802B, TYPE_E_REGISTRYACCESS = (HRESULT)0x8002801C,
    TYPE_E_BADMODULEKIND = (HRESULT)0x800288BD, TYPE_E_WRONGTYPEKIND = (HRESULT)0x8002802A, TYPE_E_TYPEMISMATCH = (HRESULT)0x80028CA0,
    DISP_E_BADPARAMCOUNT = (HRESULT)0x8002000E, DISP_E_PARAMNOTOPTIONAL = (HRESULT)0x8002000F, DISP_E_PARAMNOTFOUND = (HRESULT)0x80020004,
    DISP_E_NONAMEDARGS = (HRESULT)0x80020007, DISP_E_NOTACOLLECTION = (HRESULT)0x80020011, DISP_E_BADCALLEE = (HRESULT)0x80020010,
    DISP_E_EXCEPTION = (HRESULT)0x80020009, DISP_E_UNKNOWNINTERFACE = (HRESULT)0x80020001, TYPE_E_DLLFUNCTIONNOTFOUND = (HRESULT)0x8002802F,
    STG_E_SEEKERROR_TLB = (HRESULT)0x80030019, STG_E_READFAULT_TLB = (HRESULT)0x8003001E;
constexpr DWORD REGKIND_DEFAULT = 0, REGKIND_REGISTER = 1, REGKIND_NONE = 2;
constexpr USHORT MAX_DIMS = 64;  /* of a C array */
TT_GUID(IID_ITypeInfo, 0x00020401, 0, 0, 0xC0, 0, 0, 0, 0, 0, 0, 0x46);
TT_GUID(IID_ITypeInfo2, 0x00020412, 0, 0, 0xC0, 0, 0, 0, 0, 0, 0, 0x46);
TT_GUID(IID_ITypeLib, 0x00020402, 0, 0, 0xC0, 0, 0, 0, 0, 0, 0, 0x46);
TT_GUID(IID_ITypeLib2, 0x00020411, 0, 0, 0xC0, 0, 0, 0, 0, 0, 0, 0x46);
TT_GUID(IID_ITypeComp, 0x00020403, 0, 0, 0xC0, 0, 0, 0, 0, 0, 0, 0x46);
TT_GUID(IID_IDispatch_, 0x00020400, 0, 0, 0xC0, 0, 0, 0, 0, 0, 0, 0x46);
TT_GUID(CLSID_PSDispatch, 0x00020420, 0, 0, 0xC0, 0, 0, 0, 0, 0, 0, 0x46);
TT_GUID(CLSID_PSOAInterface, 0x00020424, 0, 0, 0xC0, 0, 0, 0, 0, 0, 0, 0x46);

BSTR bstr(const WCHAR *s) { return s ? tt_SysAllocString(s) : nullptr; }
bool wieq(const WCHAR *a, const WCHAR *b)
{
    for (;; a++, b++) {
        WCHAR x = *a >= 'a' && *a <= 'z' ? *a - 32 : *a, y = *b >= 'a' && *b <= 'z' ? *b - 32 : *b;
        if (x != y) return false;
        if (!x) return true;
    }
}
void *xalloc(size_t n) { return tt_heap_alloc(n ? n : 1, true); }

/* ================================================================== the parsed library */
struct Param { TYPEDESC td; USHORT flags; const WCHAR *name; VARIANT def; int32_t cust; USHORT hash; };
struct Func {
    MEMBERID memid; int funckind, invkind, callconv; SHORT oVft; WORD flags; TYPEDESC ret;
    std::vector<Param> params; SHORT nopt; const WCHAR *name, *doc, *entry; DWORD helpctx, helpstrctx; int32_t cust; int32_t entry_ord;
    USHORT hash;
};
struct Var { MEMBERID memid; int varkind; TYPEDESC td; WORD flags; ULONG oInst; VARIANT value; const WCHAR *name, *doc; DWORD helpctx, helpstrctx; int32_t cust; USHORT hash; };
struct Impl { HREFTYPE href; INT flags; int32_t cust; };
struct Type {
    int kind = 0, index = 0; GUID guid{}; WORD flags = 0, major = 0, minor = 0, vft = 0, align = 0; ULONG size = 0;
    TYPEDESC alias{}; const WCHAR *name = nullptr, *doc = nullptr, *dllname = nullptr; DWORD helpctx = 0, helpstrctx = 0; int32_t cust = -1;
    USHORT hash = 0;   /* the stored hash of the name (the low word of LHashValOfNameSys) */
    std::u16string mops;
    std::vector<Func> funcs; std::vector<Var> vars; std::vector<Impl> impls;
};
struct Lib {
    GUID guid{}; LCID lcid = 0; int syskind = 0; WORD major = 0, minor = 0, flags = 0;
    const WCHAR *name = nullptr, *doc = nullptr, *helpfile = nullptr, *helpdll = nullptr; DWORD helpctx = 0, helpstrctx = 0;
    int32_t cust = -1, dispatch_href = -1; ULONG nnames = 0, nchars = 0;
    ULONG hash_hi = 0;   /* the high word of the names' LHashValOfNameSys (their syskind and LCID's table) */
    bool hash_strict = false;   /* the names were hashed with a specific LCID's table (not 0 / a default one) */
    /* a name with stored hash nh may be the one hashed as h: a caller's hash of the library's specific table must
     * match the stored one (Windows looks names up by hash); none (0), a stored 0, another table's or a library of
     * LCID 0 fall back to the name alone (review 164 F2: an LCID 0 library's hashes come from the build machine's
     * table, the caller's from the user's: a Spanish or Russian user's differ for names with W or Y) */
    bool may(ULONG h, USHORT nh) const { return !hash_strict || !nh || (h & 0xFFFF0000u) != hash_hi || (USHORT)h == nh; }
    std::vector<Type> types;
    std::deque<TYPEDESC> tds;                  /* type descriptions (stable addresses) */
    std::deque<std::vector<uint8_t>> blobs;    /* ARRAYDESCs */
    std::deque<std::basic_string<WCHAR>> strs;
    tt::TryBuf d;                              /* the file: import tables, custom data */
    int32_t seg_off[15]{}, seg_len[15]{};
};

/* ------------------------------------------------------------------ MSFT reader */
enum { S_TYPEINFO, S_IMPINFO, S_IMPFILES, S_REFTAB, S_GUIDHASH, S_GUID, S_NAMEHASH, S_NAME, S_STRING, S_TYPEDESC,
       S_ARRAYDESC, S_CUSTDATA, S_CDGUIDS };
struct Reader {
    Lib &L;
    bool bad = false;
    bool oom = false;
    HRESULT err = TYPE_E_CANTLOADLIBRARY;
    /* parsed type descriptions by offset / 8: the copy and visit state (0 unseen / 1 active / 2 done) */
    struct Memo { TYPEDESC *td; uint8_t state; };
    std::unique_ptr<Memo[]> memo;
    size_t memo_len = 0;
    explicit Reader(Lib &l) : L(l) {}
    const uint8_t *bytes() const { return reinterpret_cast<const uint8_t *>(L.d.data()); }
    size_t n() const { return L.d.size(); }
    bool in(int64_t off, int64_t len) const { return off >= 0 && len >= 0 && (uint64_t)off <= n() && (uint64_t)len <= n() - (uint64_t)off; }
    int32_t i32(size_t off) const { int32_t v = 0; if (in((int64_t)off, 4)) memcpy(&v, bytes() + off, 4); return v; }
    uint16_t u16(size_t off) const { uint16_t v = 0; if (in((int64_t)off, 2)) memcpy(&v, bytes() + off, 2); return v; }
    /* off..off+len inside segment s */
    bool seg(int s, int64_t off, int64_t len) const
    {
        return L.seg_off[s] >= 0 && off >= 0 && len >= 0 && off <= L.seg_len[s] && len <= L.seg_len[s] - off;
    }
    const WCHAR *keep(const char *a, size_t len)
    {
        std::basic_string<WCHAR> w;
        if (!widen(a, len, w) || !tt::try_deque_push_ok(L.strs)) { oom = true; return nullptr; }
        L.strs.push_back(std::move(w));
        return L.strs.back().c_str();
    }
    /* the library's ANSI text as UTF-16 */
    static bool widen(const char *a, size_t len, std::basic_string<WCHAR> &w)
    {
        w.clear();
        typedef int (WINAPI *mb_t)(UINT, DWORD, const char *, int, WCHAR *, int);
        mb_t mb = API_FN("kernel32", "MultiByteToWideChar", mb_t);
        if (len && mb) {
            if (!tt::try_str_reset_resize(w, len)) return false;
            int k = mb(0 /* CP_ACP */, 0, a, (int)len, &w[0], (int)len);
            w.resize(k > 0 ? (size_t)k : 0);
        }
        return true;
    }
    USHORT last_hash = 0;   /* the stored hash of the last name() */
    const WCHAR *name(int32_t off)
    {
        last_hash = 0;
        if (off == -1) return nullptr;
        if (!seg(S_NAME, off, 12)) { bad = true; return nullptr; }
        size_t at = (size_t)L.seg_off[S_NAME] + (size_t)off;
        size_t len = bytes()[at + 8];
        if (!seg(S_NAME, (int64_t)off + 12, (int64_t)len)) { bad = true; return nullptr; }
        last_hash = u16(at + 10);
        return keep((const char *)(bytes() + at + 12), len);
    }
    const WCHAR *string(int32_t off)
    {
        if (off < 0) return nullptr;
        if (!seg(S_STRING, off, 2)) { bad = true; return nullptr; }
        size_t at = (size_t)L.seg_off[S_STRING] + (size_t)off, len = u16(at);
        if (!seg(S_STRING, (int64_t)off + 2, (int64_t)len)) { bad = true; return nullptr; }
        return keep((const char *)(bytes() + at + 2), len);
    }
    bool guid(int32_t off, GUID *g) const
    {
        if (!seg(S_GUID, off, 16)) return false;
        memcpy(g, bytes() + (size_t)L.seg_off[S_GUID] + (size_t)off, 16);
        return true;
    }
    TYPEDESC *keep_td(const TYPEDESC &t)
    {
        if (!tt::try_deque_push_ok(L.tds)) { oom = true; return nullptr; }
        L.tds.push_back(t);
        return &L.tds.back();
    }
    /* a type description: negative = a base type inline, else an offset into the type description table */
    bool td(int32_t v, TYPEDESC &out)
    {
        memset(&out, 0, sizeof out);
        if (v < 0) {
            out.vt = (VARTYPE)(v & VT_TYPEMASK);
            if (out.vt == VT_PTR || out.vt == VT_SAFEARRAY || out.vt == VT_CARRAY || out.vt == VT_USERDEFINED) return false;
            return true;
        }
        if (!memo) {
            size_t cnt = (size_t)L.seg_len[S_TYPEDESC] / 8 + 1;
            memo.reset(new (std::nothrow) Memo[cnt]());
            if (!memo) { oom = true; return false; }
            memo_len = cnt;
        }
        struct Frame { size_t mi; VARTYPE vt; USHORT dims; size_t arr_off; };
        std::vector<Frame> stack;
        auto clear_active = [&]() {
            for (const Frame &f : stack) memo[f.mi].state = 0;
        };
        TYPEDESC cur{};
        int32_t cur_v = v;
        for (;;) {
            if (cur_v < 0) {
                cur.vt = (VARTYPE)(cur_v & VT_TYPEMASK);
                if (cur.vt == VT_PTR || cur.vt == VT_SAFEARRAY || cur.vt == VT_CARRAY || cur.vt == VT_USERDEFINED) {
                    clear_active();
                    return false;
                }
                break;
            }
            if (cur_v % 8 || !seg(S_TYPEDESC, cur_v, 8)) { clear_active(); return false; }
            size_t mi = (size_t)cur_v / 8, at = (size_t)L.seg_off[S_TYPEDESC] + (size_t)cur_v;
            if (mi >= memo_len || memo[mi].state == 1) { clear_active(); return false; }
            if (memo[mi].state == 2) { cur = *memo[mi].td; break; }
            memo[mi].state = 1;
            VARTYPE vt = (VARTYPE)(u16(at) & VT_TYPEMASK);
            int32_t ref = i32(at + 4);
            if (vt == VT_PTR || vt == VT_SAFEARRAY) {
                if (!tt::try_vec_grow(stack, stack.size() + 1)) { memo[mi].state = 0; clear_active(); oom = true; return false; }
                stack.push_back(Frame{ mi, vt, 0, 0 });
                cur_v = ref < 0 ? (int32_t)(0x80000000u | (uint32_t)(ref & 0xFFFF)) : ref;
            } else if (vt == VT_CARRAY) {
                if (!seg(S_ARRAYDESC, ref, 8)) { memo[mi].state = 0; clear_active(); return false; }
                size_t a = (size_t)L.seg_off[S_ARRAYDESC] + (size_t)ref;
                USHORT dims = u16(a + 4);
                /* at most 64 dimensions (review 110-2 F1: 65535 of them, nested, made descriptions of megabytes) */
                if (!dims || dims > MAX_DIMS || !seg(S_ARRAYDESC, (int64_t)ref + 8, (int64_t)dims * 8)) {
                    memo[mi].state = 0; clear_active(); return false;
                }
                if (!tt::try_vec_grow(stack, stack.size() + 1)) { memo[mi].state = 0; clear_active(); oom = true; return false; }
                stack.push_back(Frame{ mi, vt, dims, a });
                cur_v = i32(a);
            } else {
                memset(&cur, 0, sizeof cur);
                cur.vt = vt;
                if (vt == VT_USERDEFINED) cur.hreftype = (HREFTYPE)ref;
                TYPEDESC *saved = keep_td(cur);
                if (!saved) { memo[mi].state = 0; clear_active(); return false; }
                memo[mi].td = saved;
                memo[mi].state = 2;
                break;
            }
        }
        for (size_t i = stack.size(); i-- > 0;) {
            const Frame &f = stack[i];
            TYPEDESC next{};
            next.vt = f.vt;
            if (f.vt == VT_PTR || f.vt == VT_SAFEARRAY) {
                next.lptdesc = keep_td(cur);
                if (!next.lptdesc) { clear_active(); return false; }
            } else {
                size_t bsz = sizeof(ARRAYDESC) + (size_t)f.dims * sizeof(SAFEARRAYBOUND);
                std::vector<uint8_t> b;
                if (!tt::try_vec_grow(b, bsz)) { clear_active(); oom = true; return false; }
                b.resize(bsz);
                ARRAYDESC *ad = (ARRAYDESC *)b.data();
                ad->tdescElem = cur; ad->cDims = f.dims;
                for (USHORT k = 0; k < f.dims; k++) {
                    ad->rgbounds[k].cElements = (ULONG)i32(f.arr_off + 8 + k * 8u);
                    ad->rgbounds[k].lLbound = i32(f.arr_off + 12 + k * 8u);
                }
                if (!tt::try_deque_push_ok(L.blobs)) { clear_active(); oom = true; return false; }
                L.blobs.push_back(std::move(b));
                next.lpadesc = (ARRAYDESC *)L.blobs.back().data();
            }
            TYPEDESC *saved = keep_td(next);
            if (!saved) { clear_active(); return false; }
            memo[f.mi].td = saved;
            memo[f.mi].state = 2;
            cur = next;
        }
        out = cur;
        return true;
    }
    /* a constant: negative = vt and a 26-bit value inline, else vt and data in the custom data segment */
    bool value(int32_t v, VARIANT *out)
    {
        tt_VariantInit(out);
        if (v < 0) {   /* inline: integer types only (review 110-2 F2: a pointer type made the payload a pointer) */
            VARTYPE vt = (VARTYPE)(((uint32_t)v & 0x7C000000u) >> 26);
            int32_t x = v & 0x3FFFFFF;
            switch (vt) {
            case VT_I1: case VT_UI1: case VT_I2: case VT_UI2: case VT_I4: case VT_UI4: case VT_INT: case VT_UINT: case VT_BOOL:
            case VT_ERROR: case VT_HRESULT: break;
            case VT_EMPTY: case VT_NULL: if (x) return false; break;
            case VT_VARIANT: vt = VT_I4; break;   /* widl: an integer default of a VARIANT parameter */
            default: return false;
            }
            out->vt = vt; out->lVal = x;
            return true;
        }
        if (!seg(S_CUSTDATA, v, 2)) return false;
        size_t at = (size_t)L.seg_off[S_CUSTDATA] + (size_t)v;
        VARTYPE vt = u16(at);
        int64_t sz;
        switch (vt) {
        case VT_I1: case VT_UI1: sz = 1; break;
        case VT_I2: case VT_UI2: case VT_BOOL: sz = 2; break;
        case VT_I4: case VT_UI4: case VT_INT: case VT_UINT: case VT_R4: case VT_ERROR: case VT_HRESULT: sz = 4; break;
        case VT_I8: case VT_UI8: case VT_R8: case VT_CY: case VT_DATE: sz = 8; break;
        case VT_EMPTY: case VT_NULL: sz = 0; break;
        case VT_BSTR: case VT_LPSTR: case VT_LPWSTR: {
            if (!seg(S_CUSTDATA, (int64_t)v + 2, 4)) return false;
            int32_t len = i32(at + 2);
            out->vt = VT_BSTR;
            if (len < 0) return true;   /* a NULL string */
            if (!seg(S_CUSTDATA, (int64_t)v + 6, len)) return false;
            /* converted here, not kept: value() also runs on a shared library from any thread (review 110-2 F8) */
            std::basic_string<WCHAR> w;
            if (!widen((const char *)(bytes() + at + 6), (size_t)len, w)) { oom = true; return false; }
            out->bstrVal = tt_alloc_bstr(w.c_str(), tt_wcslen(w.c_str()));
            return true;
        }
        default: return false;
        }
        if (!seg(S_CUSTDATA, (int64_t)v + 2, sz)) return false;
        out->vt = vt;
        if (sz) memcpy(&out->llVal, bytes() + at + 2, (size_t)sz);
        return true;
    }
    bool type(int idx, Type &t);
    bool parse();
};

bool Reader::type(int idx, Type &t)
{
    size_t ti = (size_t)L.seg_off[S_TYPEINFO] + (size_t)idx * 0x64;
    int32_t k = i32(ti);
    t.index = idx;
    t.kind = k & 0xF;
    t.align = (WORD)((k >> 11) & 0x1F);
    if (t.kind > TKIND_UNION) return false;
    int32_t pg = i32(ti + 0x2C);
    if (pg != -1 && !guid(pg, &t.guid)) return false;
    t.flags = (WORD)i32(ti + 0x30);
    t.name = name(i32(ti + 0x34)); t.hash = last_hash;
    int32_t ver = i32(ti + 0x38);
    t.major = (WORD)ver; t.minor = (WORD)((uint32_t)ver >> 16);
    t.doc = string(i32(ti + 0x3C));
    t.helpstrctx = (DWORD)i32(ti + 0x40);
    t.helpctx = (DWORD)i32(ti + 0x44);
    t.cust = i32(ti + 0x48);
    WORD nimpl = u16(ti + 0x4C);
    t.vft = u16(ti + 0x4E);
    t.size = (ULONG)i32(ti + 0x50);
    int32_t dt1 = i32(ti + 0x54);
    if (bad || oom || !t.name) return false;
    if (t.kind == TKIND_ALIAS && !td(dt1, t.alias)) return false;
    if (t.kind == TKIND_MODULE && dt1 != -1) { t.dllname = string(dt1); if (bad || oom) return false; }
    if (t.kind == TKIND_COCLASS) {   /* implemented interfaces: a chain of reference records */
        int32_t r = dt1;
        for (int i = 0; i < nimpl && r != -1; i++) {
            if (r % 4 || !seg(S_REFTAB, r, 16)) return false;
            size_t at = (size_t)L.seg_off[S_REFTAB] + (size_t)r;
            t.impls.push_back(Impl{ (HREFTYPE)i32(at), i32(at + 4), i32(at + 8) });
            r = i32(at + 12);
        }
    } else if ((t.kind == TKIND_INTERFACE || t.kind == TKIND_DISPATCH) && dt1 != -1) t.impls.push_back(Impl{ (HREFTYPE)dt1, 0, -1 });
    int32_t cel = i32(ti + 0x18), nf = cel & 0xFFFF, nv = (int32_t)((uint32_t)cel >> 16);
    if (!nf && !nv) return true;
    int32_t mo = i32(ti + 4);
    if (mo < 0 || (uint64_t)mo > n()) { err = STG_E_SEEKERROR_TLB; return false; }
    if (!in(mo, 4)) { err = STG_E_READFAULT_TLB; return false; }
    int32_t infolen = i32((size_t)mo);
    int64_t rec = (int64_t)mo + 4, tot = nf + nv;
    if (infolen < 0 || !in(rec, infolen) || !in(rec + infolen, tot * 12)) {
        err = (infolen < 0) ? STG_E_SEEKERROR_TLB : STG_E_READFAULT_TLB;
        return false;
    }
    size_t tail = (size_t)(rec + infolen);
    for (int64_t i = 0; i < tot; i++) {
        int32_t off = i32(tail + 8 * (size_t)tot + 4 * (size_t)i);
        if (off < 0 || (int64_t)off + 4 > infolen) return false;   /* (review 110-2 N1: no int32 overflow) */
        size_t r = (size_t)rec + (size_t)off;
        int32_t len = i32(r) & 0xFFFF;
        if (len > infolen - off) return false;
        MEMBERID memid = i32(tail + 4 * (size_t)i);
        const WCHAR *nm = name(i32(tail + 4 * (size_t)tot + 4 * (size_t)i));
        USHORT nh = last_hash;
        if (bad || oom) return false;
        if (i < nf) {
            if (len < 24) return false;
            Func f{};
            f.memid = memid; f.name = nm; f.hash = nh;
            int32_t fk = i32(r + 16);
            f.funckind = fk & 7; f.invkind = (fk >> 3) & 0xF; f.callconv = (fk >> 8) & 0xF;
            f.flags = (WORD)i32(r + 8);
            f.oVft = (SHORT)u16(r + 12);
            int nargs = u16(r + 20);
            f.nopt = (SHORT)u16(r + 22);
            bool defaults = fk & 0x1000;
            int64_t fixed = 24 + (int64_t)nargs * 12 + (defaults ? (int64_t)nargs * 4 : 0);
            if (fixed > len || f.nopt > nargs || f.funckind > FUNC_DISPATCH ||
                !(f.invkind == 1 || f.invkind == 2 || f.invkind == 4 || f.invkind == 8)) return false;
            if (!td(i32(r + 4), f.ret)) return false;
            int nopt = (int)((len - fixed) / 4);   /* the optional fields present */
            f.helpctx = nopt > 0 ? (DWORD)i32(r + 24) : 0;
            f.doc = nopt > 1 ? string(i32(r + 28)) : nullptr;
            f.entry_ord = -1; f.entry = nullptr;
            if (nopt > 2) {   /* a module's entry: a string offset, or an ordinal (fk 0x2000) */
                int32_t e = i32(r + 32);
                if (fk & 0x2000) f.entry_ord = e & 0xFFFF; else if (e != -1 && e != 0) f.entry = string(e);
            }
            f.helpstrctx = nopt > 5 ? (DWORD)i32(r + 44) : 0;
            f.cust = nopt > 6 ? i32(r + 48) : -1;
            size_t pi = r + (size_t)len - (size_t)nargs * 12, di = pi - (size_t)nargs * 4;
            for (int a = 0; a < nargs; a++) {
                Param p{};
                if (!td(i32(pi + a * 12u), p.td)) return false;
                p.name = name(i32(pi + a * 12u + 4)); p.hash = last_hash;
                p.flags = (USHORT)i32(pi + a * 12u + 8);
                p.cust = nopt > 7 + a ? i32(r + 52 + 4u * a) : -1;   /* field 7 + a (review 110 N8) */
                tt_VariantInit(&p.def);
                if (defaults && (p.flags & PARAMFLAG_FHASDEFAULT)) {
                    int32_t dv = i32(di + a * 4u);
                    if (dv != -1 && !value(dv, &p.def)) return false;
                }
                f.params.push_back(p);
            }
            if (bad || oom) return false;
            t.funcs.push_back(std::move(f));
        } else {
            if (len < 20) return false;
            Var v{};
            v.memid = memid; v.name = nm; v.hash = nh;
            v.flags = (WORD)i32(r + 8);
            v.varkind = u16(r + 12);
            if (v.varkind > VAR_DISPATCH || !td(i32(r + 4), v.td)) return false;
            int32_t ov = i32(r + 16);
            tt_VariantInit(&v.value);
            if (v.varkind == VAR_CONST) { if (!value(ov, &v.value)) return false; }
            else v.oInst = (ULONG)ov;
            int nopt = (len - 20) / 4;
            v.helpctx = nopt > 0 ? (DWORD)i32(r + 20) : 0;
            v.doc = nopt > 1 ? string(i32(r + 24)) : nullptr;
            v.cust = nopt > 3 ? i32(r + 32) : -1;
            v.helpstrctx = nopt > 4 ? (DWORD)i32(r + 36) : 0;
            if (bad || oom) return false;
            t.vars.push_back(v);
        }
    }
    return true;
}

bool Reader::parse()
{
    if (n() < 4 || i32(0) != 0x5446534D) return false;   /* "MSFT" */
    if (n() < 0x54) { err = STG_E_READFAULT_TLB; return false; }
    int32_t varflags = i32(0x14), ntypes = i32(0x20);
    L.syskind = varflags & 0xF;
    if (L.syskind > SYS_WIN64 || ntypes < 0 || ntypes > 0xFFFF) return false;
    size_t seg0 = 0x54 + ((varflags & 0x100) ? 4 : 0) + (size_t)ntypes * 4;
    if (seg0 > n()) { err = STG_E_SEEKERROR_TLB; return false; }
    if (!in((int64_t)seg0, 15 * 16)) { err = STG_E_READFAULT_TLB; return false; }
    for (int s = 0; s < 15; s++) {
        int32_t o = i32(seg0 + s * 16u), l = i32(seg0 + s * 16u + 4);
        if (o == -1 || l == 0) { L.seg_off[s] = -1; L.seg_len[s] = 0; continue; }
        if (o < 0 || l < 0 || (uint64_t)o > n()) { err = STG_E_SEEKERROR_TLB; return false; }
        if (!in(o, l)) { err = STG_E_READFAULT_TLB; return false; }
        L.seg_off[s] = o; L.seg_len[s] = l;
    }
    if (ntypes > 0 && !seg(S_TYPEINFO, 0, (int64_t)ntypes * 0x64)) return false;
    int32_t pg = i32(0x08);
    if (pg != -1 && !guid(pg, &L.guid)) return false;
    L.lcid = (LCID)i32(0x10);   /* the library's LCID (0x0C: the LCID its names were hashed with) */
    L.hash_hi = tt_LHashValOfNameSysA(L.syskind, (LCID)i32(0x0C), "") & 0xFFFF0000u;
    L.hash_strict = (i32(0x0C) & 0x3FF) != 0;   /* LANG_NEUTRAL (0, user / system default): the runtime user's */
    int32_t ver = i32(0x18);
    L.major = (WORD)ver; L.minor = (WORD)((uint32_t)ver >> 16);
    L.flags = (WORD)i32(0x1C);
    L.doc = string(i32(0x24));
    L.helpstrctx = (DWORD)i32(0x28);
    L.helpctx = (DWORD)i32(0x2C);
    L.nnames = (ULONG)i32(0x30); L.nchars = (ULONG)i32(0x34);
    L.name = name(i32(0x38));
    L.helpfile = string(i32(0x3C));
    L.cust = i32(0x40);
    L.dispatch_href = i32(0x4C);
    if (varflags & 0x100) L.helpdll = string(i32(0x54));
    if (bad || oom || !L.name) return false;
    if (!tt::try_vec_grow(L.types, (size_t)ntypes)) { oom = true; return false; }
    L.types.resize((size_t)ntypes);
    for (int i = 0; i < ntypes; i++) if (!type(i, L.types[(size_t)i]) || bad || oom) return false;
    return true;
}

/* ------------------------------------------------------------------ files */
HRESULT read_file(const WCHAR *path, tt::TryBuf &out)
{
    out = tt::TryBuf();
    char *u = tt_w2u(path, -1);
    char *unix_path = u ? tt_win_to_unix(u) : nullptr;
    free(u);
    if (!unix_path) return TYPE_E_CANTLOADLIBRARY;
    struct stat st{};
    int fd = tt_open_regular_ro(unix_path, &st, false);
    free(unix_path);
    if (fd < 0) return TYPE_E_CANTLOADLIBRARY;
    uint8_t chunk[2048];
    for (;;) {
        ssize_t r = tt_read_some_fd(fd, chunk, sizeof(chunk));
        if (r < 0) { close(fd); out = tt::TryBuf(); return TYPE_E_CANTLOADLIBRARY; }
        if (r == 0) break;
        if (!out.append(chunk, (size_t)r)) { close(fd); out = tt::TryBuf(); return E_OUTOFMEMORY; }
    }
    close(fd);
    return out.size() ? S_OK : TYPE_E_CANTLOADLIBRARY;
}
/* the TYPELIB resource res of a PE file */
HRESULT read_resource(const WCHAR *path, int res, tt::TryBuf &out)
{
    typedef HMODULE (WINAPI *ll_t)(const WCHAR *, HANDLE, DWORD);
    HMODULE m = API_FN("kernel32", "LoadLibraryExW", ll_t)(path, nullptr, 0x22 /* AS_DATAFILE | AS_IMAGE_RESOURCE */);
    out = tt::TryBuf();
    if (!m) return TYPE_E_CANTLOADLIBRARY;
    static const WCHAR type[] = { 'T', 'Y', 'P', 'E', 'L', 'I', 'B', 0 };
    void *r = API_FN("kernel32", "FindResourceW", void *(WINAPI *)(HMODULE, const WCHAR *, const WCHAR *))(m, (const WCHAR *)(uintptr_t)res, type);
    HRESULT hr = TYPE_E_CANTLOADLIBRARY;
    if (r) {
        DWORD sz = API_FN("kernel32", "SizeofResource", DWORD (WINAPI *)(HMODULE, void *))(m, r);
        void *h = API_FN("kernel32", "LoadResource", void *(WINAPI *)(HMODULE, void *))(m, r);
        const uint8_t *p = (const uint8_t *)API_FN("kernel32", "LockResource", void *(WINAPI *)(void *))(h);
        if (p && sz) hr = out.append(p, sz) ? S_OK : E_OUTOFMEMORY;
    }
    API_FN("kernel32", "FreeLibrary", BOOL (WINAPI *)(HMODULE))(m);
    return hr;
}
} // namespace

/* ================================================================== COM objects */
class TypeLibImpl;
class TypeInfoImpl;
HRESULT tt_load_typelib(const WCHAR *file, DWORD regkind, ITypeLib **out);
static HRESULT load_reg_typelib(const GUID &g, WORD ma, WORD mi, LCID lcid, ITypeLib **out);

namespace {
/* one view of a type: the library's own entry, or the interface view of a dual interface */
struct DispFunc { TypeInfoImpl *owner; size_t idx; };
}

class TypeCompImpl final : public ITypeComp {
public:
    tt::IUnknown *owner; TypeLibImpl *lib; TypeInfoImpl *ti;
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt_probe_out_ptr(out)) return E_POINTER;
        const GUID *piid = tt_refiid_ptr(iid);
        GUID giid{};
        if (!tt_probe_read_guid(piid, &giid)) return E_POINTER;
        if (giid == IID_ITypeComp) {
            AddRef();
            void *p = this;
            if (!tt_probe_poke_copy(out, &p, sizeof(p))) { Release(); return E_POINTER; }
            return S_OK;
        }
        return owner->QueryInterface(giid, out);   /* the type library or type info it belongs to */
    }
    ULONG WINAPI AddRef() override { return owner->AddRef(); }
    ULONG WINAPI Release() override { return owner->Release(); }
    HRESULT WINAPI Bind(WCHAR *name, ULONG hash, WORD flags, ITypeInfo **ti_out, int *kind, BINDPTR *bp) override;
    HRESULT WINAPI BindType(WCHAR *name, ULONG hash, ITypeInfo **ti_out, ITypeComp **tc) override;
};

class TypeInfoImpl final : public ITypeInfo2 {
public:
    TypeLibImpl *lib; Type *t; int kind; WORD flags, vft; bool iface_view;   /* iface_view: the interface side of a dual */
    LONG refs = 0;   /* own COM refcount: holds 1 ref on lib while refs > 0 (Windows) */
    TypeCompImpl comp;
    std::vector<DispFunc> disp;   /* a dual's dispatch view: inherited functions first (built on first use) */
    std::vector<TypeInfoImpl *> disp_owners;   /* distinct base TypeInfoImpls referenced by inherited HREFTYPEs */
    std::vector<ITypeInfo *> held;  /* the bases disp refers to */
    std::unordered_set<void *> live_funcdescs, live_vardescs;
    int disp_state = 0;
    TypeInfoImpl(TypeLibImpl *l, Type *ty, bool iv);
    bool publish();
    ~TypeInfoImpl();
    bool dual_disp() const { return kind == TKIND_DISPATCH && (t->flags & TYPEFLAG_FDUAL); }
    bool syntax2_disp() const { return kind == TKIND_DISPATCH && !(t->flags & TYPEFLAG_FDUAL) && t->funcs.empty() && !t->impls.empty(); }
    bool has_disp_funcs() const { return dual_disp() || syntax2_disp(); }
    void build_disp();
    size_t nfuncs() { if (has_disp_funcs()) { build_disp(); return disp.size(); } return t->funcs.size(); }
    /* function i of this view and the type it belongs to */
    const Func *func(size_t i, TypeInfoImpl **owner = nullptr)
    {
        if (has_disp_funcs()) { build_disp(); if (i >= disp.size()) return nullptr; if (owner) *owner = disp[i].owner; return &disp[i].owner->t->funcs[disp[i].idx]; }
        if (i >= t->funcs.size()) return nullptr;
        if (owner) *owner = this;
        return &t->funcs[i];
    }
    int funckind_of(const Func &f) const { return kind == TKIND_DISPATCH ? FUNC_DISPATCH : f.funckind; }
    /* a dispatch view made from an interface's functions shows them as IDispatch callers see them (Windows):
     * no [lcid] parameters, a final [retval] pointer becomes the return type, an HRESULT otherwise returns nothing */
    bool disp_retval(const Func &f) const
    {
        return has_disp_funcs() && !f.params.empty() && (f.params.back().flags & PARAMFLAG_FRETVAL) && f.params.back().td.vt == VT_PTR;
    }
    bool hidden_param(const Func &f, size_t k) const
    {
        return has_disp_funcs() && ((f.params[k].flags & PARAMFLAG_FLCID) || (k + 1 == f.params.size() && disp_retval(f)));
    }
    TYPEDESC disp_ret(const Func &f) const
    {
        if (disp_retval(f)) return *f.params.back().td.lptdesc;
        if (has_disp_funcs() && f.ret.vt == VT_HRESULT) { TYPEDESC v{}; v.vt = VT_VOID; return v; }
        return f.ret;
    }
    TypeInfoImpl *iface();   /* the interface view of a dual dispatch view */

    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    ULONG addref_sysv();
    ULONG release_sysv();
    HRESULT WINAPI GetTypeAttr(TYPEATTR **out) override;
    HRESULT WINAPI GetTypeComp(ITypeComp **out) override
    {
        if (!out) return E_INVALIDARG;
        return tt::com_publish(out, &comp);
    }
    HRESULT WINAPI GetFuncDesc(UINT i, FUNCDESC **out) override;
    HRESULT WINAPI GetVarDesc(UINT i, VARDESC **out) override;
    HRESULT WINAPI GetNames(MEMBERID id, BSTR *names, UINT max, UINT *got) override;
    HRESULT WINAPI GetRefTypeOfImplType(UINT i, HREFTYPE *out) override;
    HRESULT WINAPI GetImplTypeFlags(UINT i, INT *out) override;
    HRESULT WINAPI GetIDsOfNames(WCHAR **names, UINT n, MEMBERID *ids) override;
    HRESULT WINAPI Invoke(void *inst, MEMBERID id, WORD flags, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *argerr) override;
    HRESULT WINAPI GetDocumentation(MEMBERID id, BSTR *name, BSTR *doc, DWORD *ctx, BSTR *file) override;
    HRESULT WINAPI GetDllEntry(MEMBERID id, int ik, BSTR *dll, BSTR *name, WORD *ord) override;
    HRESULT WINAPI GetRefTypeInfo(HREFTYPE h, ITypeInfo **out) override;
    HRESULT WINAPI AddressOfMember(MEMBERID, int, void **pp) override
    {
        if (pp && !tt::com_clear(pp)) return E_POINTER;
        return kind == TKIND_MODULE ? TYPE_E_DLLFUNCTIONNOTFOUND : TYPE_E_BADMODULEKIND;
    }
    HRESULT WINAPI CreateInstance(tt::IUnknown *outer, const GUID &iid, void **out) override;
    HRESULT WINAPI GetMops(MEMBERID, BSTR *m) override
    {
        if (!m) return E_INVALIDARG;
        BSTR nil = nullptr;
        if (!tt_probe_poke_copy(m, &nil, sizeof(nil))) return E_INVALIDARG;
        if (!t->mops.empty()) {
            BSTR b = tt_alloc_bstr(t->mops);
            if (!b) return E_OUTOFMEMORY;
            if (!tt_probe_poke_copy(m, &b, sizeof(b))) { tt_SysFreeString(b); return E_INVALIDARG; }
        }
        return S_OK;
    }
    HRESULT WINAPI GetContainingTypeLib(ITypeLib **tl, UINT *idx) override;
    void WINAPI ReleaseTypeAttr(TYPEATTR *a) override { tt_heap_free(a); }
    void WINAPI ReleaseFuncDesc(FUNCDESC *f) override;
    void WINAPI ReleaseVarDesc(VARDESC *v) override;
    HRESULT WINAPI GetTypeKind(int *k) override
    {
        if (!k) return E_INVALIDARG;
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(k), static_cast<uint32_t>(kind)) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI GetTypeFlags(ULONG *f) override
    {
        if (!f) return E_INVALIDARG;
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(f), static_cast<uint32_t>(flags)) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI GetFuncIndexOfMemId(MEMBERID id, int ik, UINT *idx) override;
    HRESULT WINAPI GetVarIndexOfMemId(MEMBERID id, UINT *idx) override;
    HRESULT WINAPI GetCustData(const GUID &g, VARIANT *v) override;
    HRESULT WINAPI GetFuncCustData(UINT i, const GUID &g, VARIANT *v) override;
    HRESULT WINAPI GetParamCustData(UINT i, UINT p, const GUID &g, VARIANT *v) override;
    HRESULT WINAPI GetVarCustData(UINT i, const GUID &g, VARIANT *v) override;
    HRESULT WINAPI GetImplTypeCustData(UINT i, const GUID &g, VARIANT *v) override;
    HRESULT WINAPI GetDocumentation2(MEMBERID id, LCID, BSTR *hs, DWORD *ctx, BSTR *dll) override;
    HRESULT WINAPI GetAllCustData(CUSTDATA *c) override;
    HRESULT WINAPI GetAllFuncCustData(UINT i, CUSTDATA *c) override;
    HRESULT WINAPI GetAllParamCustData(UINT i, UINT p, CUSTDATA *c) override;
    HRESULT WINAPI GetAllVarCustData(UINT i, CUSTDATA *c) override;
    HRESULT WINAPI GetAllImplTypeCustData(UINT i, CUSTDATA *c) override;
    HRESULT invoke(void *inst, MEMBERID id, WORD flags, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *argerr);
};

namespace {
pthread_mutex_t cache_lock = PTHREAD_MUTEX_INITIALIZER;
TypeLibImpl *cache_head;
pthread_mutex_t g_live_typeinfos_lock = PTHREAD_MUTEX_INITIALIZER;
std::unordered_set<TypeInfoImpl *> g_live_typeinfos;
}

class TypeLibImpl final : public ITypeLib2 {
public:
    LONG refs = 1;
    Lib L;
    std::vector<TypeInfoImpl *> infos, ifaces;   /* ifaces[i]: the interface view of dual type i */
    TypeCompImpl comp;
    std::basic_string<WCHAR> key;   /* the cache key: full path (upper case) and resource */
    TypeLibImpl *next = nullptr;
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    TypeLibImpl() { comp.owner = this; comp.lib = this; comp.ti = nullptr; }
    ~TypeLibImpl()
    {
        for (TypeInfoImpl *i : infos) delete i;
        for (TypeInfoImpl *i : ifaces) delete i;
        pthread_mutex_destroy(&lock);
    }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<TypeLibImpl *>(p);
        if (!self || tt_unwind_ending) return;
        {
            tt::UnwindUndo retry(self, destroy);
            auto drain_infos = [](std::vector<TypeInfoImpl *> &vec) {
                for (TypeInfoImpl *ti : vec) {
                    if (!ti) continue;
                    while (!ti->held.empty()) {
                        ITypeInfo *h = ti->held.back();
                        ti->held.pop_back();
                        __atomic_signal_fence(__ATOMIC_SEQ_CST);
                        if (h) h->Release();
                    }
                }
            };
            drain_infos(self->infos);
            drain_infos(self->ifaces);
            for (Type &t : self->L.types) {
                for (Func &f : t.funcs) {
                    for (Param &pm : f.params) {
                        if (pm.def.vt != VT_EMPTY) {
                            VARIANT tmp = pm.def;
                            pm.def.vt = VT_EMPTY;
                            __atomic_signal_fence(__ATOMIC_SEQ_CST);
                            tt_VariantClear(&tmp);
                        }
                    }
                }
                for (Var &v : t.vars) {
                    if (v.value.vt != VT_EMPTY) {
                        VARIANT tmp = v.value;
                        v.value.vt = VT_EMPTY;
                        __atomic_signal_fence(__ATOMIC_SEQ_CST);
                        tt_VariantClear(&tmp);
                    }
                }
            }
            retry.end();
        }
        delete self;
    }
    static void unlink_and_destroy(TypeLibImpl *self)
    {
        {   /* out of the cache before it goes (a lookup takes a reference only while the count is not 0) */
            tt::SysvScopedLock l(cache_lock);
            for (TypeLibImpl **p = &cache_head; *p; p = &(*p)->next) if (*p == self) { *p = self->next; break; }
        }
        destroy(self);
    }
    bool finish()
    {
        if (!tt::try_vec_grow(infos, L.types.size()) || !tt::try_vec_grow(ifaces, L.types.size()))
            return false;
        for (Type &t : L.types) {
            TypeInfoImpl *ti = new (std::nothrow) TypeInfoImpl(this, &t, false);
            if (!ti || !ti->publish()) { delete ti; return false; }
            infos.push_back(ti);
            if (t.kind == TKIND_DISPATCH && (t.flags & TYPEFLAG_FDUAL)) {
                TypeInfoImpl *iface = new (std::nothrow) TypeInfoImpl(this, &t, true);
                if (!iface || !iface->publish()) { delete iface; return false; }
                ifaces.push_back(iface);
            } else {
                ifaces.push_back(nullptr);
            }
        }
        return true;
    }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt_probe_out_ptr(out)) return E_POINTER;
        const GUID *piid = tt_refiid_ptr(iid);
        GUID giid{};
        if (!tt_probe_read_guid(piid, &giid)) return E_POINTER;
        if (giid == IID_IUnknown || giid == IID_ITypeLib || giid == IID_ITypeLib2) {
            AddRef();
            void *p = this;
            if (!tt_probe_poke_copy(out, &p, sizeof(p))) { Release(); return E_POINTER; }
            return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL);
        if (r) return (ULONG)r;
        TT_COM_COLD(unlink_and_destroy(this));
        return 0;
    }
    UINT WINAPI GetTypeInfoCount() override { return (UINT)infos.size(); }
    HRESULT WINAPI GetTypeInfo(UINT i, ITypeInfo **out) override
    {
        if (!out) return E_INVALIDARG;
        if (!tt_poke_zero(out, sizeof(*out))) return E_POINTER;
        if (i >= infos.size()) return TYPE_E_ELEMENTNOTFOUND;
        return tt::com_publish(out, infos[i]);
    }
    HRESULT WINAPI GetTypeInfoType(UINT i, int *k) override
    {
        if (!k) return E_INVALIDARG;
        if (i >= infos.size()) return TYPE_E_ELEMENTNOTFOUND;
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(k), static_cast<uint32_t>(L.types[i].kind)) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI GetTypeInfoOfGuid(const GUID &g, ITypeInfo **out) override
    {
        if (!out) return E_INVALIDARG;
        if (!tt_poke_zero(out, sizeof(*out))) return E_POINTER;
        const GUID *pg = tt_refiid_ptr(g);
        GUID lg{};
        if (!pg || !tt_probe_peek_copy(&lg, pg, sizeof(lg))) return E_POINTER;
        for (size_t i = 0; i < infos.size(); i++)
            if (L.types[i].guid == lg) {
                infos[i]->addref_sysv();
                if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), infos[i])) {
                    infos[i]->release_sysv();
                    return E_POINTER;
                }
                return S_OK;
            }
        return TYPE_E_ELEMENTNOTFOUND;
    }
    HRESULT WINAPI GetLibAttr(TLIBATTR **out) override
    {
        if (!out) return E_INVALIDARG;
        if (!tt_poke_zero(out, sizeof(*out))) return E_POINTER;
        TLIBATTR *a = (TLIBATTR *)xalloc(sizeof *a);
        if (!a) return E_OUTOFMEMORY;
        a->guid = L.guid; a->lcid = L.lcid; a->syskind = L.syskind; a->wMajorVerNum = L.major; a->wMinorVerNum = L.minor; a->wLibFlags = L.flags;
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), a)) {
            tt_heap_free(a);
            return E_POINTER;
        }
        return S_OK;
    }
    HRESULT WINAPI GetTypeComp(ITypeComp **out) override
    {
        if (!out) return E_INVALIDARG;
        return tt::com_publish(out, &comp);
    }
    HRESULT WINAPI GetDocumentation(INT i, BSTR *name, BSTR *doc, DWORD *ctx, BSTR *file) override
    {
        if (i < -1 || i >= (INT)infos.size()) return TYPE_E_ELEMENTNOTFOUND;
        if (i >= 0) return infos[(size_t)i]->GetDocumentation(MEMBERID_NIL, name, doc, ctx, file);
        if ((name && !tt_mem_writable(name, sizeof(*name))) ||
            (doc && !tt_mem_writable(doc, sizeof(*doc))) ||
            (ctx && !tt_mem_writable(ctx, sizeof(*ctx))) ||
            (file && !tt_mem_writable(file, sizeof(*file))))
            return E_POINTER;
        BSTR bn = name ? bstr(L.name) : nullptr;
        if (name && L.name && !bn) return E_OUTOFMEMORY;
        BSTR bd = doc ? bstr(L.doc) : nullptr;
        if (doc && L.doc && !bd) { if (bn) tt_SysFreeString(bn); return E_OUTOFMEMORY; }
        BSTR bf = file ? bstr(L.helpfile) : nullptr;
        if (file && L.helpfile && !bf) { if (bn) tt_SysFreeString(bn); if (bd) tt_SysFreeString(bd); return E_OUTOFMEMORY; }
        if ((name && !tt::com_poke_ptr_ms(reinterpret_cast<void **>(name), bn)) ||
            (doc && !tt::com_poke_ptr_ms(reinterpret_cast<void **>(doc), bd)) ||
            (ctx && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(ctx), L.helpctx)) ||
            (file && !tt::com_poke_ptr_ms(reinterpret_cast<void **>(file), bf))) {
            if (name) tt::com_clear(name);
            if (doc) tt::com_clear(doc);
            if (file) tt::com_clear(file);
            if (bn) tt_SysFreeString(bn);
            if (bd) tt_SysFreeString(bd);
            if (bf) tt_SysFreeString(bf);
            return E_POINTER;
        }
        return S_OK;
    }
    HRESULT WINAPI IsName(WCHAR *name, ULONG hash, BOOL *found) override;
    HRESULT WINAPI FindName(WCHAR *name, ULONG hash, ITypeInfo **tis, MEMBERID *ids, USHORT *n) override;
    void WINAPI ReleaseTLibAttr(TLIBATTR *a) override { tt_heap_free(a); }
    HRESULT WINAPI GetCustData(const GUID &g, VARIANT *v) override;
    HRESULT WINAPI GetLibStatistics(ULONG *names, ULONG *chars) override
    {
        if (!names) return E_INVALIDARG;
        if (!tt_mem_writable(names, sizeof(*names)) || (chars && !tt_mem_writable(chars, sizeof(*chars))))
            return E_POINTER;
        if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(names), L.nnames) ||
            (chars && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(chars), L.nchars)))
            return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI GetDocumentation2(INT i, LCID, BSTR *hs, DWORD *ctx, BSTR *dll) override
    {
        if (i < -1 || i >= (INT)infos.size()) return TYPE_E_ELEMENTNOTFOUND;
        if (i >= 0) return infos[(size_t)i]->GetDocumentation2(MEMBERID_NIL, 0, hs, ctx, dll);
        if ((hs && !tt_mem_writable(hs, sizeof(*hs))) ||
            (ctx && !tt_mem_writable(ctx, sizeof(*ctx))) ||
            (dll && !tt_mem_writable(dll, sizeof(*dll))))
            return E_POINTER;
        BSTR bh = hs ? bstr(L.doc) : nullptr;
        if (hs && L.doc && !bh) return E_OUTOFMEMORY;
        BSTR bd = dll ? bstr(L.helpdll) : nullptr;
        if (dll && L.helpdll && !bd) { if (bh) tt_SysFreeString(bh); return E_OUTOFMEMORY; }
        if ((hs && !tt::com_poke_ptr_ms(reinterpret_cast<void **>(hs), bh)) ||
            (ctx && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(ctx), L.helpstrctx)) ||
            (dll && !tt::com_poke_ptr_ms(reinterpret_cast<void **>(dll), bd))) {
            if (hs) tt::com_clear(hs);
            if (dll) tt::com_clear(dll);
            if (bh) tt_SysFreeString(bh);
            if (bd) tt_SysFreeString(bd);
            return E_POINTER;
        }
        return S_OK;
    }
    HRESULT WINAPI GetAllCustData(CUSTDATA *c) override;
    /* the type behind an hreftype of this library */
    HRESULT ref_info(HREFTYPE h, ITypeInfo **out);
};

/* ------------------------------------------------------------------ custom data */
namespace {
/* walks a custom data chain (CDGuids entries: guid, value, next); f(guid, value offset) returns false to stop */
template <class F> void cust_walk(const Lib &L, int32_t head, F f)
{
    Reader rd(const_cast<Lib &>(L));
    int32_t c = head;
    for (int guard = 0; c != -1 && guard < 4096; guard++) {
        if (!rd.seg(S_CDGUIDS, c, 12)) return;
        size_t at = (size_t)L.seg_off[S_CDGUIDS] + (size_t)c;
        GUID g;
        if (!rd.guid(rd.i32(at), &g)) return;
        if (!f(g, rd.i32(at + 4))) return;
        c = rd.i32(at + 8);
    }
}
HRESULT cust_get(TypeLibImpl *lib, int32_t head, const GUID &g, VARIANT *v)
{
    if (!v) return E_INVALIDARG;
    tt_VariantInit(v);
    cust_walk(lib->L, head, [&](const GUID &x, int32_t val) {
        if (!(x == g)) return true;
        Reader rd(lib->L);
        rd.value(val, v);
        return false;
    });
    return S_OK;   /* none: VT_EMPTY */
}
HRESULT cust_all(TypeLibImpl *lib, int32_t head, CUSTDATA *c)
{
    if (!c) return E_INVALIDARG;
    std::vector<std::pair<GUID, int32_t>> items;
    cust_walk(lib->L, head, [&](const GUID &g, int32_t val) { items.push_back({ g, val }); return true; });
    c->cCustData = (DWORD)items.size();
    c->prgCustData = items.empty() ? nullptr
                                   : (CUSTDATAITEM *)tt_CoTaskMemAlloc(items.size() * sizeof(CUSTDATAITEM));
    if (!items.empty() && !c->prgCustData) { c->cCustData = 0; return E_OUTOFMEMORY; }
    Reader rd(lib->L);
    for (size_t i = 0; i < items.size(); i++) { c->prgCustData[i].guid = items[i].first; rd.value(items[i].second, &c->prgCustData[i].varValue); }
    return S_OK;
}
} // namespace
HRESULT WINAPI TypeLibImpl::GetCustData(const GUID &g, VARIANT *v) { return cust_get(this, L.cust, g, v); }
HRESULT WINAPI TypeLibImpl::GetAllCustData(CUSTDATA *c) { return cust_all(this, L.cust, c); }

/* ------------------------------------------------------------------ hreftypes */
TypeInfoImpl *our_info(ITypeInfo *ti)
{
    if (!ti) return nullptr;
    auto *cand = static_cast<TypeInfoImpl *>(ti);
    TypeLibImpl *tl = nullptr;
    {
        tt::SysvScopedLock l(g_live_typeinfos_lock);
        if (g_live_typeinfos.find(cand) == g_live_typeinfos.end()) return nullptr;
        TypeLibImpl *lib = cand->lib;
        LONG r = __atomic_load_n(&lib->refs, __ATOMIC_ACQUIRE);
        while (r > 0 && !__atomic_compare_exchange_n(&lib->refs, &r, r + 1, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {}
        if (r <= 0) return nullptr;
        tl = lib;
    }
    cand->addref_sysv();
    tl->Release();
    return cand;   /* owning ref, released by caller */
}

/* hreftypes: an offset into the type table (a multiple of 0x64), that | 2 for the interface view of a dual
 * (GetRefTypeOfImplType(-1)), or an offset into the import table | 1 (a type of another library) */
HRESULT TypeLibImpl::ref_info(HREFTYPE h, ITypeInfo **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    if (h == (HREFTYPE)-1) return TYPE_E_ELEMENTNOTFOUND;
    if (!(h & 1)) {
        bool view = h & 2;
        HREFTYPE o = h & ~3u;
        if (o % 0x64 || o / 0x64 >= infos.size()) return TYPE_E_ELEMENTNOTFOUND;
        TypeInfoImpl *t = (view && ifaces[o / 0x64]) ? ifaces[o / 0x64] : infos[o / 0x64];
        if (!t) return TYPE_E_ELEMENTNOTFOUND;
        t->addref_sysv();
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), t)) {
            t->release_sysv();
            return E_POINTER;
        }
        return S_OK;
    }
    Reader rd(L);
    int32_t ii = (int32_t)(h & ~3u);
    if (!rd.seg(S_IMPINFO, ii, 12)) return TYPE_E_ELEMENTNOTFOUND;
    size_t at = (size_t)L.seg_off[S_IMPINFO] + (size_t)ii;
    int32_t flags = rd.i32(at), ofile = rd.i32(at + 4), oguid = rd.i32(at + 8);
    if (!rd.seg(S_IMPFILES, ofile, 12)) return TYPE_E_ELEMENTNOTFOUND;
    size_t fi = (size_t)L.seg_off[S_IMPFILES] + (size_t)ofile;
    GUID libid;
    if (!rd.guid(rd.i32(fi), &libid)) return TYPE_E_ELEMENTNOTFOUND;
    LCID lcid = (LCID)rd.i32(fi + 4);
    uint32_t ver = (uint32_t)rd.i32(fi + 8);
    ITypeLib *other = nullptr;
    HRESULT hr = S_OK;
    if (libid == L.guid) {
        AddRef();
        other = this;
    } else {
        WORD ma = (WORD)ver, mi = (WORD)(ver >> 16);
        {
            tt::SysvScopedLock l(cache_lock);
            TypeLibImpl *fallback = nullptr;
            for (TypeLibImpl *c = cache_head; c; c = c->next) {
                if (!(c->L.guid == libid) || c->L.major != ma || c->L.minor != mi) continue;
                if (c->L.lcid == lcid) {
                    LONG r = __atomic_load_n(&c->refs, __ATOMIC_ACQUIRE);
                    while (r > 0 && !__atomic_compare_exchange_n(&c->refs, &r, r + 1, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {}
                    if (r > 0) { other = c; break; }
                } else if (!fallback && __atomic_load_n(&c->refs, __ATOMIC_ACQUIRE) > 0) {
                    fallback = c;
                }
            }
            if (!other && fallback) {
                LONG r = __atomic_load_n(&fallback->refs, __ATOMIC_ACQUIRE);
                while (r > 0 && !__atomic_compare_exchange_n(&fallback->refs, &r, r + 1, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {}
                if (r > 0) other = fallback;
            }
        }
        if (!other) {
            hr = load_reg_typelib(libid, ma, mi, lcid, &other);
            if (hr == TYPE_E_LIBNOTREGISTERED) hr = TYPE_E_CANTLOADLIBRARY;
        }
    }
    if (hr < 0) return hr;
    if (flags & 0x10000) {   /* oGuid: the type's GUID */
        GUID g;
        hr = rd.guid(oguid, &g) ? other->GetTypeInfoOfGuid(g, out) : TYPE_E_ELEMENTNOTFOUND;
    } else hr = other->GetTypeInfo((UINT)oguid, out);   /* oGuid: the type's index there */
    other->Release();
    return hr;
}

TypeInfoImpl::TypeInfoImpl(TypeLibImpl *l, Type *ty, bool iv) : lib(l), t(ty), iface_view(iv)
{
    kind = iv ? TKIND_INTERFACE : ty->kind;
    flags = ty->flags;
    vft = ty->vft;
    if (kind == TKIND_DISPATCH) vft = (WORD)(7 * sizeof(void *));   /* IDispatch's (Windows) */
    else if (kind == TKIND_INTERFACE) {
        if (TT_64 && l->L.syskind == 1 /* SYS_WIN32 */) vft = (WORD)(ty->vft * 2u);
        else if (!TT_64 && l->L.syskind == 3 /* SYS_WIN64 */) vft = (WORD)(ty->vft / 2u);
    }
    comp.owner = this; comp.lib = nullptr; comp.ti = this;
}
bool TypeInfoImpl::publish()
{
    tt::SysvScopedLock lk(g_live_typeinfos_lock);
    if (g_live_typeinfos.find(this) == g_live_typeinfos.end() && !tt::try_hash_insert_probe(g_live_typeinfos))
        return false;
    g_live_typeinfos.insert(this);
    return true;
}
TypeInfoImpl::~TypeInfoImpl()
{
    tt::SysvScopedLock lk(g_live_typeinfos_lock);
    g_live_typeinfos.erase(this);
}
HRESULT WINAPI TT_NOSP TypeInfoImpl::QueryInterface(const GUID &iid, void **out)
{
    if (!tt_probe_out_ptr(out)) return E_POINTER;
    const GUID *piid = tt_refiid_ptr(iid);
    GUID giid{};
    if (!tt_probe_read_guid(piid, &giid)) return E_POINTER;
    if (giid == IID_IUnknown || giid == IID_ITypeInfo || giid == IID_ITypeInfo2) {
        AddRef();
        void *p = this;
        if (!tt_probe_poke_copy(out, &p, sizeof(p))) { Release(); return E_POINTER; }
        return S_OK;
    }
    if (giid == IID_ITypeComp) {
        AddRef();
        void *p = &comp;
        if (!tt_probe_poke_copy(out, &p, sizeof(p))) { Release(); return E_POINTER; }
        return S_OK;
    }
    return E_NOINTERFACE;
}
/* each ITypeInfo has its own external refcount and holds 1 ref on its library while live */
ULONG WINAPI TypeInfoImpl::AddRef()
{
    tt::ScopedLock l(lib->lock);
    if (++refs == 1) __atomic_add_fetch(&lib->refs, 1, __ATOMIC_ACQ_REL);
    return (ULONG)refs;
}
ULONG WINAPI TypeInfoImpl::Release()
{
    TypeLibImpl *tl = lib;
    ULONG r;
    {
        tt::ScopedLock l(tl->lock);
        r = (ULONG)--refs;
    }
    if (r == 0) tl->Release();
    return r;
}
ULONG TypeInfoImpl::addref_sysv()
{
    tt::SysvScopedLock l(lib->lock);
    if (++refs == 1) __atomic_add_fetch(&lib->refs, 1, __ATOMIC_ACQ_REL);
    return (ULONG)refs;
}
ULONG TypeInfoImpl::release_sysv()
{
    TypeLibImpl *tl = lib;
    ULONG r;
    {
        tt::SysvScopedLock l(tl->lock);
        r = (ULONG)--refs;
    }
    if (r == 0) tl->Release();
    return r;
}
TypeInfoImpl *TypeInfoImpl::iface() { return dual_disp() ? lib->ifaces[(size_t)t->index] : this; }

/* the functions of a dual's dispatch view: those of its bases (interface views; IUnknown and IDispatch from stdole2)
 * and then its own */
void TypeInfoImpl::build_disp()
{
    if (__builtin_expect(__atomic_load_n(&disp_state, __ATOMIC_ACQUIRE), 1)) return;
    /* Walk the immutable base-interface chain without holding lib->lock so cross-library COM calls never invert locks. */
    std::vector<TypeInfoImpl *> chain;   /* from this interface to the root */
    std::vector<ITypeInfo *> local_held;
    ITypeInfo *cur = nullptr;
    bool is_syntax2 = false;
    if (dual_disp()) {
        cur = iface();
        cur->AddRef();
    } else if (syntax2_disp()) {
        HREFTYPE href = t->impls[0].href;
        if (lib->L.dispatch_href == -1 || href != (HREFTYPE)lib->L.dispatch_href) {
            is_syntax2 = true;
            if (lib->ref_info(href, &cur) < 0) cur = nullptr;
        }
    }
    std::unordered_set<TypeInfoImpl *> seen;
    for (bool first = true; cur; first = false) {
        TypeInfoImpl *o = our_info(cur);
        cur->Release();
        cur = nullptr;
        if (!o) break;
        if (is_syntax2 && first && o->t->guid == IID_IDispatch_) { o->release_sysv(); break; }
        TypeInfoImpl *iv = o->iface();
        if (seen.count(iv)) { o->release_sysv(); break; }
        if (!tt::try_vec_grow(chain, chain.size() + 1) ||
            (o->lib != lib && !tt::try_vec_grow(local_held, local_held.size() + 1)) ||
            !tt::try_hash_insert_probe(seen)) { o->release_sysv(); break; }
        seen.insert(iv);
        if (o->lib == lib) o->release_sysv();   /* (a reference to our own library would keep it alive for ever) */
        else local_held.push_back(o);      /* keeps the other library alive */
        o = iv;
        chain.push_back(o);
        HREFTYPE h;
        ITypeInfo *b = nullptr;
        if (!o->t->impls.empty() && o->GetRefTypeOfImplType(0, &h) >= 0 && o->lib->ref_info(h, &b) >= 0) cur = b;
    }
    if (cur) cur->Release();
    {
        tt::SysvScopedLock l(lib->lock);
        if (!disp_state) {
            TypeInfoImpl *self_iv = iface();
            size_t n_owners = 0, n_funcs = 0;
            bool ok = true;
            for (TypeInfoImpl *o : chain)
                if (o != this && o != self_iv) n_owners++;
            for (size_t k = chain.size(); k-- > 0;)
                if (__builtin_add_overflow(n_funcs, chain[k]->t->funcs.size(), &n_funcs)) { ok = false; break; }
            if (ok && tt::try_vec_grow(disp_owners, n_owners) && tt::try_vec_grow(disp, n_funcs)) {
                held.swap(local_held);
                for (TypeInfoImpl *o : chain)
                    if (o != this && o != self_iv) disp_owners.push_back(o);
                for (size_t k = chain.size(); k-- > 0;)
                    for (size_t i = 0; i < chain[k]->t->funcs.size(); i++) disp.push_back(DispFunc{ chain[k], i });
                __atomic_store_n(&disp_state, 1, __ATOMIC_RELEASE);
            }
        }
    }
    for (ITypeInfo *h : local_held) h->Release();
}

/* ------------------------------------------------------------------ descriptions (one heap block each) */
namespace {
bool td_extra(const TYPEDESC &t, size_t *out)
{
    size_t total = 0;
    const TYPEDESC *cur = &t;
    for (;;) {
        if (cur->vt == VT_PTR || cur->vt == VT_SAFEARRAY) {
            if (!cur->lptdesc) break;
            if (__builtin_add_overflow(total, sizeof(TYPEDESC), &total)) return false;
            cur = cur->lptdesc;
        } else if (cur->vt == VT_CARRAY) {
            if (!cur->lpadesc) break;
            size_t sz = sizeof(ARRAYDESC) + cur->lpadesc->cDims * sizeof(SAFEARRAYBOUND);
            if (__builtin_add_overflow(total, sz, &total)) return false;
            cur = &cur->lpadesc->tdescElem;
        } else {
            break;
        }
    }
    *out = total;
    return true;
}
void td_copy(TYPEDESC &dst, const TYPEDESC &src, uint8_t *&p)
{
    TYPEDESC *d = &dst;
    const TYPEDESC *s = &src;
    for (;;) {
        *d = *s;
        if (s->vt == VT_PTR || s->vt == VT_SAFEARRAY) {
            if (!s->lptdesc) break;
            TYPEDESC *n = (TYPEDESC *)p; p += sizeof(TYPEDESC);
            d->lptdesc = n;
            d = n;
            s = s->lptdesc;
        } else if (s->vt == VT_CARRAY) {
            if (!s->lpadesc) break;
            size_t sz = sizeof(ARRAYDESC) + s->lpadesc->cDims * sizeof(SAFEARRAYBOUND);
            ARRAYDESC *a = (ARRAYDESC *)p; p += sz;
            memcpy(a, s->lpadesc, sz);
            d->lpadesc = a;
            d = &a->tdescElem;
            s = &s->lpadesc->tdescElem;
        } else {
            break;
        }
    }
}
constexpr size_t al(size_t n) { return (n + 15) & ~(size_t)15; }
}

HRESULT WINAPI TypeInfoImpl::GetTypeAttr(TYPEATTR **out)
{
    if (!out) return E_INVALIDARG;
    if (!tt_mem_writable(out, sizeof(*out))) return E_POINTER;
    *out = nullptr;
    size_t extra = 0, n = al(sizeof(TYPEATTR));
    if (!td_extra(t->alias, &extra) || __builtin_add_overflow(n, extra, &n)) return E_OUTOFMEMORY;
    TYPEATTR *a = (TYPEATTR *)xalloc(n);
    if (!a) return E_OUTOFMEMORY;
    tt::SelfPin<TypeInfoImpl> self_pin(this);
    tt::UnwindUndo a_undo(a, tt_heap_free);
    a->guid = t->guid; a->lcid = lib->L.lcid; a->memidConstructor = a->memidDestructor = MEMBERID_NIL;
    a->cbSizeInstance = t->size; a->typekind = kind;
    a->cFuncs = (WORD)nfuncs(); a->cVars = (WORD)t->vars.size();
    a->cImplTypes = (WORD)t->impls.size();
    if (kind == TKIND_DISPATCH) a->cImplTypes = 1;   /* IDispatch */
    a->cbSizeVft = vft; a->cbAlignment = t->align; a->wTypeFlags = flags;
    if (iface_view) a->wTypeFlags = flags;
    else if (dual_disp()) a->wTypeFlags = (WORD)(flags & ~TYPEFLAG_FOLEAUTOMATION);   /* the dispatch side is not [oleautomation] */
    a->wMajorVerNum = t->major; a->wMinorVerNum = t->minor;
    if (kind == TKIND_INTERFACE || kind == TKIND_DISPATCH || kind == TKIND_COCLASS) {
        if (TT_64 && lib->L.syskind == 1 /* SYS_WIN32 */) {
            a->cbSizeInstance = sizeof(void *);
            if (a->cbAlignment == 4) a->cbAlignment = sizeof(void *);
        } else if (!TT_64 && lib->L.syskind == 3 /* SYS_WIN64 */) {
            a->cbSizeInstance = sizeof(void *);
        }
    } else if (kind == TKIND_ALIAS) {
        bool x32_on_64 = TT_64 && lib->L.syskind == 1 /* SYS_WIN32 */;
        bool x64_on_32 = !TT_64 && lib->L.syskind == 3 /* SYS_WIN64 */;
        if (x32_on_64 || x64_on_32) {
            VARTYPE avt = (VARTYPE)(t->alias.vt & VT_TYPEMASK);
            if (avt == VT_BSTR || avt == VT_DISPATCH || avt == VT_UNKNOWN || avt == VT_PTR ||
                avt == VT_SAFEARRAY || avt == VT_LPSTR || avt == VT_LPWSTR) {
                a->cbSizeInstance = sizeof(void *);
                if (x32_on_64) a->cbAlignment = sizeof(void *);
            } else if (avt == VT_VARIANT) {
                a->cbSizeInstance = sizeof(VARIANT);
                if (x32_on_64) a->cbAlignment = sizeof(void *);
            } else if (x32_on_64 && (avt == VT_R8 || avt == VT_CY || avt == VT_DATE || avt == VT_I8 || avt == VT_UI8 || avt == VT_DECIMAL)) {
                a->cbAlignment = sizeof(void *);
            } else if (avt == VT_USERDEFINED) {
                static tt::FiberVal<int> alias_depth;
                tt_undo_left_below();
                if (alias_depth.get() < 16) {
                    int saved_depth = 0;
                    tt::UnwindUndo depth_undo(
                        [&] { return (void *)(uintptr_t)(saved_depth = alias_depth.get()); },
                        [](void *p) { alias_depth.set((int)(uintptr_t)p); });
                    struct AliasDepthGuard {
                        int saved; tt::UnwindUndo &u;
                        AliasDepthGuard(int s, tt::UnwindUndo &uu) : saved(s), u(uu) { alias_depth.set(s + 1); }
                        ~AliasDepthGuard() { u.back(); alias_depth.set(saved); }
                    } dg(saved_depth, depth_undo);
                    ITypeInfo *ref = nullptr;
                    TYPEATTR *ra = nullptr;
                    if (GetRefTypeInfo(t->alias.hreftype, &ref) >= 0 && ref) {
                        tt::UnwindUndo ref_undo(static_cast<void *>(ref), [](void *q) { tt::com_release_safe(static_cast<ITypeInfo *>(q)); });
                        if (tt_probe_com_slots(ref, { 3, 19 })) {
                            HRESULT ghr;
                            { tt::AppCall app; ghr = ref->GetTypeAttr(&ra); }
                            if (ghr >= 0 && ra) {
                                if (tt_mem_readable(ra, sizeof(TYPEATTR))) {
                                    a->cbSizeInstance = ra->cbSizeInstance;
                                    a->cbAlignment = ra->cbAlignment;
                                }
                                { tt::AppCall app; ref->ReleaseTypeAttr(ra); }
                            }
                        }
                        ref_undo.end();
                        tt::com_release_safe(ref);
                    }
                }
            }
        }
    }
    uint8_t *p = (uint8_t *)a + al(sizeof(TYPEATTR));
    td_copy(a->tdescAlias, t->alias, p);
    if (!tt_poke(out, a)) {
        a_undo.end();
        tt_heap_free(a);
        return E_POINTER;
    }
    a_undo.end();
    return S_OK;
}
HRESULT WINAPI TypeInfoImpl::GetFuncDesc(UINT i, FUNCDESC **out)
{
    if (!out) return E_INVALIDARG;
    *out = nullptr;
    TypeInfoImpl *owner = this;
    const Func *f = func(i, &owner);
    if (!f) return TYPE_E_ELEMENTNOTFOUND;
    HREFTYPE href_tag = 0;
    if (owner != this && owner != iface()) {
        for (size_t k = 0; k < disp_owners.size() && k < 63; k++)
            if (disp_owners[k] == owner) { href_tag = (HREFTYPE)((k + 1) << 26); break; }
    }
    auto tag_td = [&](TYPEDESC &td) -> void {
        if (!href_tag) return;
        TYPEDESC *cur = &td;
        for (;;) {
            if (cur->vt == VT_USERDEFINED) {
                cur->hreftype = (cur->hreftype & 0x03FFFFFFu) | href_tag;
                break;
            } else if ((cur->vt == VT_PTR || cur->vt == VT_SAFEARRAY) && cur->lptdesc) {
                cur = cur->lptdesc;
            } else if (cur->vt == VT_CARRAY && cur->lpadesc) {
                cur = &cur->lpadesc->tdescElem;
            } else {
                break;
            }
        }
    };
    /* checked sums (review 110-2 F1) */
    std::vector<const Param *> shown;
    for (size_t k = 0; k < f->params.size(); k++) if (!hidden_param(*f, k)) shown.push_back(&f->params[k]);
    const TYPEDESC ret = disp_ret(*f);
    size_t np = shown.size(), ret_extra = 0, n = al(sizeof(FUNCDESC)) + al(np * sizeof(ELEMDESC));
    if (!td_extra(ret, &ret_extra) || __builtin_add_overflow(n, ret_extra, &n)) return E_OUTOFMEMORY;
    for (const Param *p : shown) {
        size_t pe = 0, pd = (p->def.vt != VT_EMPTY ? al(sizeof(PARAMDESCEX)) + 16 : 0);
        if (!td_extra(p->td, &pe) || __builtin_add_overflow(pe, pd, &pe) || __builtin_add_overflow(n, pe, &n))
            return E_OUTOFMEMORY;
    }
    if (__builtin_add_overflow(n, (size_t)16, &n)) return E_OUTOFMEMORY;
    FUNCDESC *d = (FUNCDESC *)xalloc(n);
    if (!d) return E_OUTOFMEMORY;
    uint8_t *p = (uint8_t *)d + al(sizeof(FUNCDESC));
    d->memid = f->memid; d->funckind = funckind_of(*f); d->invkind = f->invkind; d->callconv = f->callconv;
    d->cParams = (SHORT)np; d->cParamsOpt = f->nopt; d->wFuncFlags = f->flags;
    SHORT ovft = f->oVft;
    if (kind == TKIND_DISPATCH && !has_disp_funcs()) ovft = 0;   /* a plain dispinterface has no vtable slots (Windows) */
    else if (TT_64 && owner->lib->L.syskind == 1 /* SYS_WIN32 */) ovft = (SHORT)((USHORT)ovft * 2u);
    else if (!TT_64 && owner->lib->L.syskind == 3 /* SYS_WIN64 */) ovft = (SHORT)((USHORT)ovft / 2u);
    d->oVft = ovft;
    d->lprgelemdescParam = np ? (ELEMDESC *)p : nullptr;
    p += al(np * sizeof(ELEMDESC));
    td_copy(d->elemdescFunc.tdesc, ret, p);
    tag_td(d->elemdescFunc.tdesc);
    for (size_t k = 0; k < np; k++) {
        const Param &pa = *shown[k];
        ELEMDESC &e = d->lprgelemdescParam[k];
        td_copy(e.tdesc, pa.td, p);
        tag_td(e.tdesc);
        e.paramdesc.wParamFlags = pa.flags;
        if (pa.def.vt != VT_EMPTY) {
            p = (uint8_t *)(((uintptr_t)p + 15) & ~(uintptr_t)15);
            PARAMDESCEX *x = (PARAMDESCEX *)p; p += al(sizeof(PARAMDESCEX));
            x->cBytes = sizeof(PARAMDESCEX);
            tt_VariantInit(&x->varDefaultValue);
            HRESULT vhr = tt_VariantCopy(&x->varDefaultValue, &pa.def);
            if (vhr < 0) {
                for (size_t j = 0; j < k; j++) {
                    PARAMDESCEX *px = d->lprgelemdescParam[j].paramdesc.pparamdescex;
                    if (px) tt_VariantClear(&px->varDefaultValue);
                }
                tt_heap_free(d);
                return vhr;
            }
            e.paramdesc.pparamdescex = x;
        }
    }
    bool reg_ok = false;
    {
        tt::SysvScopedLock l(lib->lock);
        if (live_funcdescs.find(d) != live_funcdescs.end() || tt::try_hash_insert_probe(live_funcdescs)) {
            live_funcdescs.insert(d);
            reg_ok = true;
        }
    }
    if (!reg_ok) {
        for (SHORT k = 0; k < d->cParams && d->lprgelemdescParam; k++) {
            PARAMDESCEX *x = d->lprgelemdescParam[k].paramdesc.pparamdescex;
            if ((d->lprgelemdescParam[k].paramdesc.wParamFlags & PARAMFLAG_FHASDEFAULT) && x) tt_VariantClear(&x->varDefaultValue);
        }
        tt_heap_free(d);
        return E_OUTOFMEMORY;
    }
    if (!tt_poke(out, d)) { ReleaseFuncDesc(d); return E_POINTER; }
    return S_OK;
}
void WINAPI TypeInfoImpl::ReleaseFuncDesc(FUNCDESC *d)
{
    if (!d) return;
    {
        tt::SysvScopedLock l(lib->lock);
        if (!live_funcdescs.erase(d)) return;
    }
    for (SHORT k = 0; k < d->cParams && d->lprgelemdescParam; k++) {
        PARAMDESCEX *x = d->lprgelemdescParam[k].paramdesc.pparamdescex;
        if ((d->lprgelemdescParam[k].paramdesc.wParamFlags & PARAMFLAG_FHASDEFAULT) && x) tt_VariantClear(&x->varDefaultValue);
    }
    tt_heap_free(d);
}
HRESULT WINAPI TypeInfoImpl::GetVarDesc(UINT i, VARDESC **out)
{
    if (!out) return E_INVALIDARG;
    *out = nullptr;
    if (i >= t->vars.size()) return TYPE_E_ELEMENTNOTFOUND;
    const Var &v = t->vars[i];
    size_t extra = 0, n = al(sizeof(VARDESC)) + al(sizeof(VARIANT));
    if (!td_extra(v.td, &extra) || __builtin_add_overflow(n, extra, &n)) return E_OUTOFMEMORY;
    VARDESC *d = (VARDESC *)xalloc(n);
    if (!d) return E_OUTOFMEMORY;
    uint8_t *p = (uint8_t *)d + al(sizeof(VARDESC));
    d->memid = v.memid; d->wVarFlags = v.flags; d->varkind = v.varkind;
    if (v.varkind == VAR_CONST) {
        d->lpvarValue = (VARIANT *)p;
        tt_VariantInit(d->lpvarValue);
        HRESULT vhr = tt_VariantCopy(d->lpvarValue, &v.value);
        if (vhr < 0) { tt_heap_free(d); return vhr; }
    } else d->oInst = v.oInst;
    p += al(sizeof(VARIANT));
    td_copy(d->elemdescVar.tdesc, v.td, p);
    bool reg_ok = false;
    {
        tt::SysvScopedLock l(lib->lock);
        if (live_vardescs.find(d) != live_vardescs.end() || tt::try_hash_insert_probe(live_vardescs)) {
            live_vardescs.insert(d);
            reg_ok = true;
        }
    }
    if (!reg_ok) {
        if (d->varkind == VAR_CONST && d->lpvarValue) tt_VariantClear(d->lpvarValue);
        tt_heap_free(d);
        return E_OUTOFMEMORY;
    }
    if (!tt_poke(out, d)) { ReleaseVarDesc(d); return E_POINTER; }
    return S_OK;
}
void WINAPI TypeInfoImpl::ReleaseVarDesc(VARDESC *d)
{
    if (!d) return;
    {
        tt::SysvScopedLock l(lib->lock);
        if (!live_vardescs.erase(d)) return;
    }
    if (d->varkind == VAR_CONST && d->lpvarValue) tt_VariantClear(d->lpvarValue);
    tt_heap_free(d);
}

/* ------------------------------------------------------------------ names and documentation */
/* calls on a base type info: a damaged library may make a type its own base (directly or through others) */
struct BaseCall;
static tt::FiberVal<BaseCall *> base_call_head;
struct BaseCall {
    struct Drain { __attribute__((always_inline)) Drain() { tt_undo_left(); } } drain_;
    const TypeInfoImpl *node;
    BaseCall *prev = nullptr;
    tt::UnwindUndo undo;
    bool ok;
    __attribute__((always_inline)) explicit BaseCall(const TypeInfoImpl *ti)
        : node(ti),
          undo([&] { return static_cast<void *>(prev = base_call_head.get()); },
               [](void *p) { base_call_head.set(static_cast<BaseCall *>(p)); }),
          ok(!tt_stack_ends(65536))
    {
        for (BaseCall *c = prev; ok && c; c = c->prev)
            if (c->node == ti) ok = false;
        if (ok && !base_call_head.set(this)) ok = false;
        if (!ok) undo.end();
    }
    __attribute__((always_inline)) ~BaseCall()
    {
        if (ok) { undo.back(); base_call_head.set(prev); }
    }
    BaseCall(const BaseCall &) = delete;
    BaseCall &operator=(const BaseCall &) = delete;
};
static void tlb_com_rel(void *p) { if (p && !tt_unwind_ending) tt::com_release_safe(static_cast<tt::IUnknown *>(p)); }
HRESULT WINAPI TypeInfoImpl::GetNames(MEMBERID id, BSTR *names, UINT max, UINT *got)
{
    if (!names || !got) return E_INVALIDARG;
    *got = 0;
    for (size_t i = 0, n = nfuncs(); i < n; i++) {
        const Func *f = func(i);
        if (f->memid != id) continue;
        if (max) names[(*got)++] = bstr(f->name);
        for (size_t k = 0; k < f->params.size() && *got < max; k++) {
            /* a property put's value has no name the caller may use (Windows leaves it out) */
            if ((f->invkind & (INVOKE_PROPERTYPUT | INVOKE_PROPERTYPUTREF)) && k + 1 == f->params.size()) break;
            if (hidden_param(*f, k)) continue;
            names[(*got)++] = bstr(f->params[k].name);
        }
        return S_OK;
    }
    for (const Var &v : t->vars)
        if (v.memid == id) { if (max) names[(*got)++] = bstr(v.name); return S_OK; }
    BaseCall bc(this);
    if (bc.ok && kind == TKIND_INTERFACE && !t->impls.empty()) {   /* inherited */
        HREFTYPE h; ITypeInfo *b = nullptr;
        if (GetRefTypeOfImplType(0, &h) >= 0 && GetRefTypeInfo(h, &b) >= 0 && b) {
            tt::UnwindUndo b_undo(static_cast<void *>(b), tlb_com_rel);
            HRESULT hr = TYPE_E_ELEMENTNOTFOUND;
            if (tt_probe_com_slots(b, { 7 })) { tt::AppCall app; hr = b->GetNames(id, names, max, got); }
            b_undo.end();
            tt::com_release_safe(b);
            return hr;
        }
    }
    return TYPE_E_ELEMENTNOTFOUND;
}
HRESULT WINAPI TypeInfoImpl::GetIDsOfNames(WCHAR **names, UINT n, MEMBERID *ids)
{
    if (!names || !n || !ids) return E_INVALIDARG;
    for (UINT i = 0; i < n; i++) ids[i] = MEMBERID_NIL;
    if (!names[0]) return E_INVALIDARG;
    for (size_t i = 0, nf = nfuncs(); i < nf; i++) {
        const Func *f = func(i);
        if (!f->name || !wieq(f->name, names[0])) continue;
        ids[0] = f->memid;
        HRESULT hr = S_OK;
        for (UINT k = 1; k < n; k++) {   /* the arguments: their positions */
            bool found = false;
            for (size_t a = 0; a < f->params.size() && !found; a++)
                if (names[k] && f->params[a].name && wieq(f->params[a].name, names[k])) { ids[k] = (MEMBERID)a; found = true; }
            if (!found) hr = DISP_E_UNKNOWNNAME;
        }
        return hr;
    }
    for (const Var &v : t->vars)
        if (v.name && wieq(v.name, names[0])) { ids[0] = v.memid; return n > 1 ? DISP_E_UNKNOWNNAME : S_OK; }
    BaseCall bc(this);
    if (bc.ok && kind == TKIND_INTERFACE && !t->impls.empty()) {
        HREFTYPE h; ITypeInfo *b = nullptr;
        if (GetRefTypeOfImplType(0, &h) >= 0 && GetRefTypeInfo(h, &b) >= 0 && b) {
            tt::UnwindUndo b_undo(static_cast<void *>(b), tlb_com_rel);
            HRESULT hr = DISP_E_UNKNOWNNAME;
            if (tt_probe_com_slots(b, { 10 })) { tt::AppCall app; hr = b->GetIDsOfNames(names, n, ids); }
            b_undo.end();
            tt::com_release_safe(b);
            return hr;
        }
    }
    return DISP_E_UNKNOWNNAME;
}
HRESULT WINAPI TypeInfoImpl::GetDocumentation(MEMBERID id, BSTR *name, BSTR *doc, DWORD *ctx, BSTR *file)
{
    const WCHAR *nm = nullptr, *dc = nullptr; DWORD c = 0; bool found = false;
    if (id == MEMBERID_NIL) { nm = t->name; dc = t->doc; c = t->helpctx; found = true; }
    for (size_t i = 0, n = nfuncs(); i < n && !found; i++) {
        const Func *f = func(i);
        if (f->memid == id) { nm = f->name; dc = f->doc; c = f->helpctx; found = true; }
    }
    for (const Var &v : t->vars) if (!found && v.memid == id) { nm = v.name; dc = v.doc; c = v.helpctx; found = true; }
    if (!found) {
        BaseCall bc(this);
        if (bc.ok && kind == TKIND_INTERFACE && !t->impls.empty()) {
            HREFTYPE h; ITypeInfo *b = nullptr;
            if (GetRefTypeOfImplType(0, &h) >= 0 && GetRefTypeInfo(h, &b) >= 0 && b) {
                tt::UnwindUndo b_undo(static_cast<void *>(b), tlb_com_rel);
                HRESULT hr = TYPE_E_ELEMENTNOTFOUND;
                if (tt_probe_com_slots(b, { 12 })) { tt::AppCall app; hr = b->GetDocumentation(id, name, doc, ctx, file); }
                b_undo.end();
                tt::com_release_safe(b);
                return hr;
            }
        }
        return TYPE_E_ELEMENTNOTFOUND;
    }
    if ((name && !tt_mem_writable(name, sizeof(*name))) ||
        (doc && !tt_mem_writable(doc, sizeof(*doc))) ||
        (ctx && !tt_mem_writable(ctx, sizeof(*ctx))) ||
        (file && !tt_mem_writable(file, sizeof(*file))))
        return E_POINTER;
    BSTR bn = name ? bstr(nm) : nullptr;
    BSTR bd = doc ? bstr(dc) : nullptr;
    BSTR bf = file ? bstr(lib->L.helpfile) : nullptr;
    if ((name && !tt_poke(name, bn)) ||
        (doc && !tt_poke(doc, bd)) ||
        (ctx && !tt_poke(ctx, c)) ||
        (file && !tt_poke(file, bf))) {
        BSTR z = nullptr;
        if (name) tt_poke(name, z);
        if (doc) tt_poke(doc, z);
        if (file) tt_poke(file, z);
        if (bn) tt_SysFreeString(bn);
        if (bd) tt_SysFreeString(bd);
        if (bf) tt_SysFreeString(bf);
        return E_POINTER;
    }
    return S_OK;
}
HRESULT WINAPI TypeInfoImpl::GetDocumentation2(MEMBERID id, LCID, BSTR *hs, DWORD *ctx, BSTR *dll)
{
    const WCHAR *dc = nullptr; DWORD c = 0; bool found = false;
    if (id == MEMBERID_NIL) { dc = t->doc; c = t->helpstrctx; found = true; }
    for (size_t i = 0, n = nfuncs(); i < n && !found; i++) { const Func *f = func(i); if (f->memid == id) { dc = f->doc; c = f->helpstrctx; found = true; } }
    for (const Var &v : t->vars) if (!found && v.memid == id) { dc = v.doc; c = v.helpstrctx; found = true; }
    if (!found) return TYPE_E_ELEMENTNOTFOUND;
    if ((hs && !tt_mem_writable(hs, sizeof(*hs))) ||
        (ctx && !tt_mem_writable(ctx, sizeof(*ctx))) ||
        (dll && !tt_mem_writable(dll, sizeof(*dll))))
        return E_POINTER;
    BSTR bh = hs ? bstr(dc) : nullptr;
    if (hs && dc && !bh) return E_OUTOFMEMORY;
    BSTR bd = dll ? bstr(lib->L.helpdll) : nullptr;
    if (dll && lib->L.helpdll && !bd) { if (bh) tt_SysFreeString(bh); return E_OUTOFMEMORY; }
    if ((hs && !tt::com_poke_ptr_ms(reinterpret_cast<void **>(hs), bh)) ||
        (ctx && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(ctx), c)) ||
        (dll && !tt::com_poke_ptr_ms(reinterpret_cast<void **>(dll), bd))) {
        if (hs) tt::com_clear(hs);
        if (dll) tt::com_clear(dll);
        if (bh) tt_SysFreeString(bh);
        if (bd) tt_SysFreeString(bd);
        return E_POINTER;
    }
    return S_OK;
}
[[gnu::noinline, gnu::section(".text"), gnu::no_stack_protector]]
static WINAPI bool tlb_poke_u16_ms(WORD *dst, WORD val)
{
    return dst && tt_probe_poke_copy(dst, &val, sizeof(val));
}
HRESULT WINAPI TypeInfoImpl::GetDllEntry(MEMBERID id, int ik, BSTR *dll, BSTR *name, WORD *ord)
{
    if ((dll && !tt_mem_writable(dll, sizeof(*dll))) ||
        (name && !tt_mem_writable(name, sizeof(*name))) ||
        (ord && !tt_mem_writable(ord, sizeof(*ord))))
        return E_POINTER;
    if ((dll && !tt::com_clear(dll)) ||
        (name && !tt::com_clear(name)) ||
        (ord && !tlb_poke_u16_ms(ord, 0u)))
        return E_POINTER;
    if (kind != TKIND_MODULE) return TYPE_E_BADMODULEKIND;
    for (const Func &f : t->funcs) {
        if (f.memid != id || !(f.invkind & ik)) continue;
        const WCHAR *dn = t->dllname ? t->dllname : (t->doc ? t->doc : t->name);
        BSTR bd = dll ? bstr(dn) : nullptr;
        if (dll && dn && !bd) return E_OUTOFMEMORY;
        const WCHAR *en = (f.entry_ord < 0) ? (f.entry ? f.entry : f.name) : nullptr;
        BSTR bn = (name && f.entry_ord < 0) ? bstr(en) : nullptr;
        if (name && f.entry_ord < 0 && en && !bn) { if (bd) tt_SysFreeString(bd); return E_OUTOFMEMORY; }
        WORD ov = f.entry_ord >= 0 ? (WORD)f.entry_ord : 0;
        if ((dll && !tt::com_poke_ptr_ms(reinterpret_cast<void **>(dll), bd)) ||
            (f.entry_ord >= 0 && ord && !tlb_poke_u16_ms(ord, ov)) ||
            (f.entry_ord < 0 && name && !tt::com_poke_ptr_ms(reinterpret_cast<void **>(name), bn))) {
            if (dll) tt::com_clear(dll);
            if (name) tt::com_clear(name);
            if (bd) tt_SysFreeString(bd);
            if (bn) tt_SysFreeString(bn);
            return E_POINTER;
        }
        return S_OK;
    }
    return TYPE_E_ELEMENTNOTFOUND;
}

/* ------------------------------------------------------------------ implemented types */
HRESULT WINAPI TypeInfoImpl::GetRefTypeOfImplType(UINT i, HREFTYPE *out)
{
    if (!out) return E_INVALIDARG;
    HREFTYPE hr = 0;
    if (dual_disp() && i == (UINT)-1) {
        hr = (HREFTYPE)-2;   /* the interface view */
    } else if (kind == TKIND_DISPATCH) {
        if (i) return TYPE_E_ELEMENTNOTFOUND;
        /* always IDispatch (the library's own reference to it, or the dual's base when there is none) */
        if (lib->L.dispatch_href != -1) hr = (HREFTYPE)lib->L.dispatch_href;
        else if (t->impls.empty()) return TYPE_E_ELEMENTNOTFOUND;
        else hr = t->impls[0].href;
    } else {
        if (i >= t->impls.size()) return TYPE_E_ELEMENTNOTFOUND;
        hr = t->impls[i].href;
        if (kind == TKIND_INTERFACE && !(hr & 1)) {
            HREFTYPE o = hr & ~3u;
            if (o % 0x64 == 0 && o / 0x64 < lib->ifaces.size() && lib->ifaces[o / 0x64]) hr = o | 2;
        }
    }
    return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(out), static_cast<uint32_t>(hr)) ? S_OK : E_POINTER;
}
HRESULT WINAPI TypeInfoImpl::GetImplTypeFlags(UINT i, INT *out)
{
    if (!out) return E_INVALIDARG;
    if (kind == TKIND_DISPATCH ? i != 0 : i >= t->impls.size()) {
        if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(out), 0u)) return E_POINTER;
        return TYPE_E_ELEMENTNOTFOUND;
    }
    INT f = kind == TKIND_COCLASS ? t->impls[i].flags : 0;
    return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(out), static_cast<uint32_t>(f)) ? S_OK : E_POINTER;
}
HRESULT WINAPI TypeInfoImpl::GetRefTypeInfo(HREFTYPE h, ITypeInfo **out)
{
    if (!out) return E_INVALIDARG;
    if (!tt::com_clear(out)) return E_POINTER;
    if ((h == (HREFTYPE)-1 || h == (HREFTYPE)-2) && dual_disp()) {
        TypeInfoImpl *v = iface();
        return v ? tt::com_publish(out, v) : TYPE_E_ELEMENTNOTFOUND;
    }   /* (Windows) */
    if ((h & 0xFC000000u) != 0 && has_disp_funcs()) {
        build_disp();
        size_t oidx = (size_t)((h >> 26) - 1);
        if (oidx < disp_owners.size()) return disp_owners[oidx]->GetRefTypeInfo(h & 0x03FFFFFFu, out);
    }
    return lib->ref_info(h, out);
}
HRESULT WINAPI TypeInfoImpl::CreateInstance(tt::IUnknown *outer, const GUID &iid, void **out)
{
    if (!out) return E_INVALIDARG;
    if (!tt_poke_zero(out, sizeof(*out))) return E_POINTER;
    if (kind != TKIND_COCLASS) return TYPE_E_WRONGTYPEKIND;
    typedef HRESULT (WINAPI *cci_t)(const GUID &, tt::IUnknown *, DWORD, const GUID &, void **);
    return API_FN("ole32", "CoCreateInstance", cci_t)(t->guid, outer, 0x17 /* CLSCTX_ALL */, iid, out);
}
HRESULT WINAPI TypeInfoImpl::GetContainingTypeLib(ITypeLib **tl, UINT *idx)
{
    if ((tl && !tt_mem_writable(tl, sizeof(*tl))) || (idx && !tt_mem_writable(idx, sizeof(*idx))))
        return E_POINTER;
    if (idx && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(idx), static_cast<uint32_t>(t->index)))
        return E_POINTER;
    if (tl) return tt::com_publish(tl, lib);
    return S_OK;
}
HRESULT WINAPI TypeInfoImpl::GetFuncIndexOfMemId(MEMBERID id, int ik, UINT *idx)
{
    if (!idx) return E_INVALIDARG;
    for (size_t i = 0, n = nfuncs(); i < n; i++) {
        const Func *f = func(i);
        if (f->memid == id && (f->invkind & ik))
            return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(idx), static_cast<uint32_t>(i)) ? S_OK : E_POINTER;
    }
    return TYPE_E_ELEMENTNOTFOUND;
}
HRESULT WINAPI TypeInfoImpl::GetVarIndexOfMemId(MEMBERID id, UINT *idx)
{
    if (!idx) return E_INVALIDARG;
    for (size_t i = 0; i < t->vars.size(); i++)
        if (t->vars[i].memid == id)
            return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(idx), static_cast<uint32_t>(i)) ? S_OK : E_POINTER;
    return TYPE_E_ELEMENTNOTFOUND;
}
HRESULT WINAPI TypeInfoImpl::GetCustData(const GUID &g, VARIANT *v) { return cust_get(lib, t->cust, g, v); }
HRESULT WINAPI TypeInfoImpl::GetFuncCustData(UINT i, const GUID &g, VARIANT *v)
{
    TypeInfoImpl *o; const Func *f = func(i, &o);
    if (!f) return TYPE_E_ELEMENTNOTFOUND;
    return cust_get(o->lib, f->cust, g, v);
}
HRESULT WINAPI TypeInfoImpl::GetParamCustData(UINT i, UINT p, const GUID &g, VARIANT *v)
{
    TypeInfoImpl *o; const Func *f = func(i, &o);
    if (!f || p >= f->params.size()) return TYPE_E_ELEMENTNOTFOUND;
    return cust_get(o->lib, f->params[p].cust, g, v);
}
HRESULT WINAPI TypeInfoImpl::GetVarCustData(UINT i, const GUID &g, VARIANT *v)
{
    if (i >= t->vars.size()) return TYPE_E_ELEMENTNOTFOUND;
    return cust_get(lib, t->vars[i].cust, g, v);
}
HRESULT WINAPI TypeInfoImpl::GetImplTypeCustData(UINT i, const GUID &g, VARIANT *v)
{
    if (i >= t->impls.size()) return TYPE_E_ELEMENTNOTFOUND;
    return cust_get(lib, t->impls[i].cust, g, v);
}
HRESULT WINAPI TypeInfoImpl::GetAllCustData(CUSTDATA *c) { return cust_all(lib, t->cust, c); }
HRESULT WINAPI TypeInfoImpl::GetAllFuncCustData(UINT i, CUSTDATA *c)
{
    TypeInfoImpl *o; const Func *f = func(i, &o);
    if (!f) return TYPE_E_ELEMENTNOTFOUND;
    return cust_all(o->lib, f->cust, c);
}
HRESULT WINAPI TypeInfoImpl::GetAllParamCustData(UINT i, UINT p, CUSTDATA *c)
{
    TypeInfoImpl *o; const Func *f = func(i, &o);
    if (!f || p >= f->params.size()) return TYPE_E_ELEMENTNOTFOUND;
    return cust_all(o->lib, f->params[p].cust, c);
}
HRESULT WINAPI TypeInfoImpl::GetAllVarCustData(UINT i, CUSTDATA *c)
{
    if (i >= t->vars.size()) return TYPE_E_ELEMENTNOTFOUND;
    return cust_all(lib, t->vars[i].cust, c);
}
HRESULT WINAPI TypeInfoImpl::GetAllImplTypeCustData(UINT i, CUSTDATA *c)
{
    if (i >= t->impls.size()) return TYPE_E_ELEMENTNOTFOUND;
    return cust_all(lib, t->impls[i].cust, c);
}

/* ------------------------------------------------------------------ names in the library, ITypeComp */
HRESULT WINAPI TypeLibImpl::IsName(WCHAR *name, ULONG h, BOOL *found)
{
    if (!name || !found) return E_INVALIDARG;
    *found = FALSE;
    auto hit = [&](const WCHAR *n, USHORT nh) {
        if (!n || !L.may(h, nh) || !wieq(n, name)) return false;
        memcpy(name, n, (tt_wcslen(n) + 1) * sizeof(WCHAR));   /* the library's spelling (same length) */
        *found = TRUE;
        return true;
    };
    for (Type &t : L.types) {
        if (hit(t.name, t.hash)) return S_OK;
        for (Func &f : t.funcs) { if (hit(f.name, f.hash)) return S_OK; for (Param &p : f.params) if (hit(p.name, p.hash)) return S_OK; }
        for (Var &v : t.vars) if (hit(v.name, v.hash)) return S_OK;
    }
    return S_OK;
}
HRESULT WINAPI TypeLibImpl::FindName(WCHAR *name, ULONG h, ITypeInfo **tis, MEMBERID *ids, USHORT *n)
{
    if (!name || !tis || !ids || !n || !*n) return E_INVALIDARG;
    USHORT got = 0;
    const WCHAR *matched = nullptr;
    for (size_t i = 0; i < L.types.size() && got < *n; i++) {
        Type &t = L.types[i];
        MEMBERID id = 0; bool hit = false;
        if (t.name && L.may(h, t.hash) && wieq(t.name, name)) { id = MEMBERID_NIL; hit = true; if (!matched) matched = t.name; }
        for (Func &f : t.funcs) if (!hit && f.name && L.may(h, f.hash) && wieq(f.name, name)) { id = f.memid; hit = true; if (!matched) matched = f.name; }
        for (Var &v : t.vars) if (!hit && v.name && L.may(h, v.hash) && wieq(v.name, name)) { id = v.memid; hit = true; if (!matched) matched = v.name; }
        if (!hit) continue;
        infos[i]->addref_sysv();
        tis[got] = infos[i]; ids[got] = id; got++;
    }
    if (matched) memcpy(name, matched, (tt_wcslen(matched) + 1) * sizeof(WCHAR));
    *n = got;
    return S_OK;
}
HRESULT WINAPI TypeCompImpl::Bind(WCHAR *name, ULONG h, WORD flags, ITypeInfo **ti_out, int *kind, BINDPTR *bp)
{
    if (!name || !ti_out || !kind || !bp) return E_INVALIDARG;
    *ti_out = nullptr; *kind = DESCKIND_NONE; bp->lpfuncdesc = nullptr;
    if (lib) {   /* the library: members of modules and enums, then the names of those types */
        for (TypeInfoImpl *t : lib->infos) {
            if (t->kind != TKIND_MODULE && t->kind != TKIND_ENUM) continue;
            HRESULT hr = t->comp.Bind(name, h, flags, ti_out, kind, bp);
            if (hr < 0 || *kind != DESCKIND_NONE) return hr;
        }
        for (TypeInfoImpl *t : lib->infos)
            if ((t->kind == TKIND_MODULE || t->kind == TKIND_ENUM) && t->t->name && lib->L.may(h, t->t->hash) && wieq(t->t->name, name)) {
                *kind = DESCKIND_TYPECOMP; t->comp.AddRef(); bp->lptcomp = &t->comp;
                return S_OK;
            }
        return S_OK;
    }
    bool name_seen = false;
    for (size_t i = 0, n = ti->nfuncs(); i < n; i++) {
        TypeInfoImpl *fo = ti;
        const Func *f = ti->func(i, &fo);
        if (!f->name || !fo->lib->L.may(h, f->hash) || !wieq(f->name, name)) continue;
        name_seen = true;
        if (flags && !(f->invkind & flags)) continue;
        HRESULT hr = ti->GetFuncDesc((UINT)i, &bp->lpfuncdesc);
        if (hr < 0) return hr;
        *kind = DESCKIND_FUNCDESC; ti->addref_sysv(); *ti_out = ti;
        return S_OK;
    }
    for (size_t i = 0; i < ti->t->vars.size(); i++)
        if (ti->t->vars[i].name && ti->lib->L.may(h, ti->t->vars[i].hash) && wieq(ti->t->vars[i].name, name)) {
            HRESULT hr = ti->GetVarDesc((UINT)i, &bp->lpvardesc);
            if (hr < 0) return hr;
            *kind = DESCKIND_VARDESC; ti->addref_sysv(); *ti_out = ti;
            return S_OK;
        }
    if (name_seen) return TYPE_E_TYPEMISMATCH;   /* the name, not with that invoke kind */
    BaseCall bc(ti);
    if (bc.ok && ti->kind == TKIND_INTERFACE && !ti->t->impls.empty()) {   /* inherited */
        HREFTYPE href; ITypeInfo *b = nullptr; ITypeComp *c = nullptr;
        if (ti->GetRefTypeOfImplType(0, &href) >= 0 && ti->GetRefTypeInfo(href, &b) >= 0 && b) {
            tt::UnwindUndo c_undo(nullptr, tlb_com_rel);
            HRESULT hr = E_FAIL;
            {
                tt::UnwindUndo b_undo(static_cast<void *>(b), tlb_com_rel);
                if (tt_probe_com_slots(b, { 4 })) { tt::AppCall app; hr = b->GetTypeComp(&c); }
                if (hr >= 0 && c) c_undo.held(static_cast<void *>(c));
                b_undo.end();
                tt::com_release_safe(b);
            }
            if (hr >= 0 && c) {
                if (tt_probe_com_slots(c, { 3 })) { tt::AppCall app; hr = c->Bind(name, h, flags, ti_out, kind, bp); }
                else hr = E_FAIL;
                c_undo.end();
                tt::com_release_safe(c);
                return hr;
            }
            c_undo.end();
        }
    }
    return S_OK;
}
HRESULT WINAPI TypeCompImpl::BindType(WCHAR *name, ULONG h, ITypeInfo **ti_out, ITypeComp **tc)
{
    if (!name || !ti_out || !tc) return E_INVALIDARG;
    *ti_out = nullptr; *tc = nullptr;
    if (!lib) return S_OK;   /* a type's members are no types */
    for (TypeInfoImpl *t : lib->infos)
        if (t->t->name && lib->L.may(h, t->t->hash) && wieq(t->t->name, name)) { t->AddRef(); *ti_out = t; return S_OK; }
    return S_OK;
}

/* ================================================================== DispCallFunc */
/* calls fn with the argument slots (x64: 8 bytes each, the first four also in rcx/rdx/r8/r9 and xmm0-3; i386:
 * 4-byte stack words, stdcall or cdecl); out[0] = rax (i386 edx:eax), out[1] = xmm0 (i386 st0 as a double when
 * fpret) */
extern "C" int tt_dispcall_asm(void *fn, const void *slots, size_t n, uint64_t *out, int fpret);
#if TT_64
asm(".text\n.p2align 4\n.globl tt_dispcall_asm\n.type tt_dispcall_asm, @function\ntt_dispcall_asm:\n"
    ".cfi_startproc\n"   /* unwind information for host backtraces over this frame (review 110-2 F9) */
    "pushq %rbp\n.cfi_def_cfa_offset 16\n.cfi_offset %rbp, -16\nmovq %rsp, %rbp\n.cfi_def_cfa_register %rbp\n"
    "pushq %rbx\n.cfi_offset %rbx, -24\npushq %r12\n.cfi_offset %r12, -32\n"
    "movq %rdi, %r10\nmovq %rcx, %r12\n"
    "movq %rdx, %rax\ncmpq $4, %rax\njae 1f\nmovq $4, %rax\n"
    "1:\nshlq $3, %rax\naddq $15, %rax\nandq $-16, %rax\nsubq %rax, %rsp\nandq $-16, %rsp\n"
    "movq %rsp, %rdi\nmovq %rdx, %rcx\ncld\nrep movsq\n"
    "movq (%rsp), %rcx\nmovq 8(%rsp), %rdx\nmovq 16(%rsp), %r8\nmovq 24(%rsp), %r9\n"
    "movq %rcx, %xmm0\nmovq %rdx, %xmm1\nmovq %r8, %xmm2\nmovq %r9, %xmm3\n"
    "call *%r10\n"
    "movq %rax, (%r12)\nmovq %xmm0, 8(%r12)\n"
    "xorl %eax, %eax\n"
    "leaq -16(%rbp), %rsp\npopq %r12\npopq %rbx\npopq %rbp\n.cfi_def_cfa %rsp, 8\nret\n"
    ".cfi_endproc\n.size tt_dispcall_asm, .-tt_dispcall_asm\n");
#else
asm(".text\n.p2align 4\n.globl tt_dispcall_asm\n.type tt_dispcall_asm, @function\ntt_dispcall_asm:\n"
    ".cfi_startproc\n"
    "pushl %ebp\n.cfi_def_cfa_offset 8\n.cfi_offset %ebp, -8\nmovl %esp, %ebp\n.cfi_def_cfa_register %ebp\n"
    "pushl %esi\n.cfi_offset %esi, -12\npushl %edi\n.cfi_offset %edi, -16\npushl %ebx\n.cfi_offset %ebx, -20\n"
    "subl $16, %esp\n"   /* guard above saved regs if a bad stdcall callee reads/writes past n slots */
    "movl 16(%ebp), %ecx\nmovl 12(%ebp), %esi\nleal (,%ecx,4), %eax\nsubl %eax, %esp\nandl $-16, %esp\n"
    "movl %esp, %edi\ncld\nrep movsl\n"
    "movl %esp, %esi\n"   /* callee-saved pre-call %esp to verify stdcall callee-pop byte count */
    "call *8(%ebp)\n"
    "movl 20(%ebp), %ebx\nmovl %eax, (%ebx)\nmovl %edx, 4(%ebx)\n"
    "movl %esp, %eax\nsubl %esi, %eax\nmovl 16(%ebp), %ecx\nshll $2, %ecx\nsubl %ecx, %eax\n"
    "cmpl $0, 24(%ebp)\nje 2f\nfstpl 8(%ebx)\n"
    "2:\nleal -12(%ebp), %esp\npopl %ebx\npopl %edi\npopl %esi\npopl %ebp\n.cfi_def_cfa %esp, 4\nret\n"
    ".cfi_endproc\n.size tt_dispcall_asm, .-tt_dispcall_asm\n");
#endif

extern "C" WINAPI HRESULT tt_DispCallFunc(void *inst, ULONG_PTR ovft, int cc, VARTYPE rvt, UINT n, VARTYPE *vts, VARIANT **args, VARIANT *res)
{
    bool cc_ok = cc == CC_STDCALL || cc == CC_CDECL;
#ifdef __x86_64__
    cc_ok |= cc == CC_PASCAL;   /* one calling convention: the name does not matter */
#endif
    if ((n && (!vts || !args)) || !cc_ok || rvt == VT_HRESULT) return E_INVALIDARG;
    if (res && !tt_mem_writable(res, sizeof(VARIANT))) return E_INVALIDARG;
    if (n) {
        size_t vts_bytes = 0, args_bytes = 0;
        if (!tt::checked_mul((size_t)n, sizeof(VARTYPE), &vts_bytes) || !tt_mem_readable(vts, vts_bytes)) return E_INVALIDARG;
        if (!tt::checked_mul((size_t)n, sizeof(VARIANT *), &args_bytes) || !tt_mem_readable(args, args_bytes)) return E_INVALIDARG;
    }
    void *f = nullptr;
    if (inst) {
        if ((ovft % sizeof(void *)) != 0 || !tt_peek_com_slot(inst, (size_t)(ovft / sizeof(void *)), &f, false))
            return E_INVALIDARG;
    } else {
        f = (void *)ovft;
        if (!f || !tt_code_callable(f)) return E_INVALIDARG;
    }
    bool hidden = rvt == VT_VARIANT || rvt == VT_DECIMAL;   /* returned in memory: a pointer after this */
    if (hidden && !res) return E_INVALIDARG;
    constexpr size_t INLINE_SLOTS = 64;
    uintptr_t s_inline[INLINE_SLOTS];
    size_t n_slots = 0, need = 0, slot_bytes = 0;
    if (!tt::checked_mul((size_t)n, (size_t)(TT_64 ? 1 : 4), &n_slots) ||
        !tt::checked_add(n_slots, (size_t)2, &need) ||
        !tt::checked_mul(need, sizeof(uintptr_t), &slot_bytes))
        return E_OUTOFMEMORY;
    uintptr_t *s_heap = need > INLINE_SLOTS ? (uintptr_t *)malloc(slot_bytes) : nullptr;
    if (need > INLINE_SLOTS && !s_heap) return E_OUTOFMEMORY;
    struct HeapFree { uintptr_t *p; ~HeapFree() { free(p); } } s_guard{ s_heap };
    uintptr_t *s = s_heap ? s_heap : s_inline;
    size_t sn = 0;
    auto push = [&](uintptr_t v) { s[sn++] = v; };
    if (inst) push((uintptr_t)inst);
    if (hidden) push((uintptr_t)res);
    for (UINT i = 0; i < n; i++) {
        VARIANT *a = args[i];
        VARTYPE vt = vts[i];
        if (!a || !tt_mem_readable(a, sizeof(VARIANT))) return E_INVALIDARG;
        if (vt & (VT_BYREF | VT_ARRAY)) { push((uintptr_t)a->byref); continue; }
        switch (vt) {
        case VT_VARIANT: case VT_DECIMAL:   /* x64: by reference to the caller's copy; i386: 16 bytes on the stack */
            if (TT_64) push((uintptr_t)a);
            else for (int k = 0; k < 4; k++) push(((const uint32_t *)a)[k]);
            break;
        case VT_R8: case VT_DATE: case VT_CY: case VT_I8: case VT_UI8:
            if (TT_64) push((uintptr_t)a->llVal);
            else { push((uint32_t)a->llVal); push((uint32_t)((uint64_t)a->llVal >> 32)); }
            break;
        case VT_R4: { uint32_t b; memcpy(&b, &a->fltVal, 4); push(b); break; }
        case VT_I1: push((uintptr_t)(intptr_t)a->cVal); break;
        case VT_UI1: push(a->bVal); break;
        case VT_I2: push((uintptr_t)(uint32_t)a->ulVal); break;
        case VT_BOOL: push(TT_64 ? (uintptr_t)(uint32_t)a->ulVal : (uintptr_t)(intptr_t)a->iVal); break;
        case VT_UI2: push(a->uiVal); break;
        case VT_I4: case VT_INT: case VT_ERROR: case VT_HRESULT: push((uintptr_t)(intptr_t)a->lVal); break;
        case VT_UI4: case VT_UINT: push(a->ulVal); break;
        case VT_RECORD: push((uintptr_t)a->rec.pvRecord); break;
        case VT_EMPTY: if (TT_64) push((uintptr_t)a->ullVal); break;
        default: push((uintptr_t)a->byref); break;   /* BSTR, interfaces, pointers, SAFEARRAY */
        }
    }
    if (TT_64 && rvt == VT_VARIANT) res->vt = VT_VARIANT;   /* Win64 DispCallFunc tags hidden VARIANT return before call */
    uint64_t out[2] = { 0, 0 };
    int esp_delta = 0;
    {
        tt::UnwindUndo s_undo(static_cast<void *>(s_heap), free);
        { tt::AppCall app; esp_delta = tt_dispcall_asm(f, s, sn, out, !TT_64 && (rvt == VT_R4 || rvt == VT_R8 || rvt == VT_DATE)); }
        s_undo.end();
    }
    if (!TT_64 && cc == CC_STDCALL && esp_delta != 0) return DISP_E_BADCALLEE;
    if (!res || hidden) return S_OK;
    if (rvt == VT_EMPTY || rvt == VT_VOID) {
        VARTYPE vt_empty = VT_EMPTY;
        if (!tt_poke_copy(&res->vt, &vt_empty, sizeof(vt_empty))) return E_INVALIDARG;
        if (TT_64) {
            LONGLONG ll = (LONGLONG)out[0];
            if (!tt_poke_copy(&res->llVal, &ll, sizeof(ll))) return E_INVALIDARG;
        }
        return S_OK;
    }
    VARIANT rv;
    tt_VariantInit(&rv);
    switch (rvt) {
    case VT_R4:
        if (TT_64) memcpy(&rv.fltVal, &out[1], 4);
        else { double d; memcpy(&d, &out[1], 8); rv.fltVal = (float)d; }
        break;
    case VT_R8: case VT_DATE: memcpy(&rv.dblVal, &out[1], 8); break;
    case VT_I8: case VT_UI8: case VT_CY: rv.llVal = (LONGLONG)out[0]; break;
    default: rv.llVal = TT_64 ? (LONGLONG)out[0] : (LONGLONG)(uint32_t)out[0]; break;
    }
    rv.vt = rvt;
    if (!tt_poke_copy(res, &rv, sizeof(rv))) return E_INVALIDARG;
    return S_OK;
}

/* ================================================================== ITypeInfo::Invoke */
namespace {
/* what a type is passed as: a base vt (aliases followed, enums VT_I4), or an interface with its IID */
struct RType { VARTYPE vt; GUID iid; bool iface; };
struct ResolveFrame {
    ITypeInfo *owner;
    HREFTYPE href;
    bool has_href;
    const TYPEDESC *td;
    const ResolveFrame *prev;
};
HRESULT resolve(ITypeInfo *owner, const TYPEDESC &td, RType &r, ITypeInfo **rec = nullptr, const ResolveFrame *seen = nullptr, const TYPEDESC *td_key = nullptr)
{
    r.iface = false; r.iid = IID_IUnknown;
    if (tt_stack_ends(65536)) return TYPE_E_ELEMENTNOTFOUND;
    const TYPEDESC *key = td_key ? td_key : &td;
    for (const ResolveFrame *f = seen; f; f = f->prev) {
        if (f->td == key) return TYPE_E_ELEMENTNOTFOUND;
        if (td.vt == VT_USERDEFINED && f->has_href && f->owner == owner && f->href == td.hreftype)
            return TYPE_E_ELEMENTNOTFOUND;
    }
    ResolveFrame frame{ owner, td.vt == VT_USERDEFINED ? td.hreftype : 0u, td.vt == VT_USERDEFINED, key, seen };
    if (td.vt == VT_PTR) {
        TYPEDESC sub{};
        if (!td.lptdesc || !tt_mem_readable(td.lptdesc, sizeof(TYPEDESC)) || !tt_peek_copy(&sub, td.lptdesc, sizeof(TYPEDESC)))
            return DISP_E_BADVARTYPE;
        if (sub.vt == VT_USERDEFINED) {   /* IFoo *: the interface */
            HRESULT hr = resolve(owner, sub, r, nullptr, &frame, td.lptdesc);
            if (hr < 0 || r.iface) return hr;
            r.vt = VT_PTR; r.iface = false;
            return S_OK;
        }
    }
    if (td.vt == VT_SAFEARRAY) {   /* SAFEARRAY(T): VT_ARRAY | T, as a VARIANT carries it (review 110-2 F3) */
        TYPEDESC sub{};
        if (!td.lptdesc || !tt_mem_readable(td.lptdesc, sizeof(TYPEDESC)) || !tt_peek_copy(&sub, td.lptdesc, sizeof(TYPEDESC)))
            return DISP_E_BADVARTYPE;
        RType e;
        HRESULT hr = resolve(owner, sub, e, nullptr, &frame, td.lptdesc);
        if (hr < 0) return hr;
        if (e.vt & (VT_ARRAY | VT_BYREF) || e.vt == VT_PTR || e.vt == VT_CARRAY || e.vt == VT_VOID) return DISP_E_BADVARTYPE;
        r.vt = (VARTYPE)(VT_ARRAY | e.vt);
        return S_OK;
    }
    if (td.vt != VT_USERDEFINED) {
        r.vt = td.vt == VT_INT ? (VARTYPE)VT_I4 : td.vt == VT_UINT ? (VARTYPE)VT_UI4 : td.vt == VT_HRESULT ? (VARTYPE)VT_ERROR : td.vt;
        if (td.vt == VT_UNKNOWN || td.vt == VT_DISPATCH) { r.iface = true; if (td.vt == VT_DISPATCH) r.iid = IID_IDispatch_; }
        return S_OK;
    }
    if (!owner || !tt_probe_com_slots(owner, { 14 })) return E_INVALIDARG;
    ITypeInfo *ref = nullptr;
    HRESULT hr;
    { tt::AppCall app; hr = owner->GetRefTypeInfo(td.hreftype, &ref); }
    if (hr < 0 || !ref) return hr < 0 ? hr : TYPE_E_ELEMENTNOTFOUND;
    tt::UnwindUndo ref_undo(static_cast<void *>(ref), tlb_com_rel);
    if (!tt_probe_com_slots(ref, { 3, 19 })) { ref_undo.end(); tt::com_release_safe(ref); return E_INVALIDARG; }
    TYPEATTR *a = nullptr;
    { tt::AppCall app; hr = ref->GetTypeAttr(&a); }
    if (hr < 0 || !a) { ref_undo.end(); tt::com_release_safe(ref); return hr < 0 ? hr : E_FAIL; }
    struct TypeAttrHold {
        ITypeInfo *ti;
        TYPEATTR *a;
        static void drop(void *p)
        {
            auto *h = static_cast<TypeAttrHold *>(p);
            if (!h) return;
            ITypeInfo *ti = h->ti;
            TYPEATTR *attr = h->a;
            delete h;
            if (!tt_unwind_ending && ti && attr && tt_probe_com_slots(ti, { 19 }, false)) {
                tt::AppCall app;
                ti->ReleaseTypeAttr(attr);
            }
        }
    };
    auto *ah = new (std::nothrow) TypeAttrHold{ ref, a };
    tt::UnwindUndo a_undo(ah, TypeAttrHold::drop);
    TYPEATTR attr{};
    if (!tt_mem_readable(a, sizeof(TYPEATTR)) || !tt_peek_copy(&attr, a, sizeof(TYPEATTR))) {
        a_undo.end();
        delete ah;
        { tt::AppCall app; ref->ReleaseTypeAttr(a); }
        ref_undo.end();
        tt::com_release_safe(ref);
        return E_POINTER;
    }
    switch (attr.typekind) {
    case TKIND_ALIAS: hr = resolve(ref, attr.tdescAlias, r, rec, &frame, &a->tdescAlias); break;
    case TKIND_ENUM: r.vt = VT_I4; break;
    case TKIND_INTERFACE: r.vt = (attr.wTypeFlags & TYPEFLAG_FDISPATCHABLE) ? VT_DISPATCH : VT_UNKNOWN; r.iface = true; r.iid = attr.guid; break;
    case TKIND_DISPATCH: r.vt = VT_DISPATCH; r.iface = true; r.iid = attr.guid; break;
    case TKIND_COCLASS: {
        r.vt = VT_UNKNOWN; r.iface = true;
        HREFTYPE def_hr = 0, first_hr = 0;
        bool has_def = false, has_first = false;
        if (attr.cImplTypes && tt_probe_com_slots(ref, { 8, 9 }, false)) {
            for (UINT i = 0; i < attr.cImplTypes; i++) {
                INT fl = 0;
                HRESULT fhr;
                { tt::AppCall app; fhr = ref->GetImplTypeFlags(i, &fl); }
                if (fhr < 0) continue;
                if (fl & 2 /* IMPLTYPEFLAG_FSOURCE */) continue;
                HREFTYPE ih = 0;
                { tt::AppCall app; fhr = ref->GetRefTypeOfImplType(i, &ih); }
                if (fhr < 0) continue;
                if (!has_first) { first_hr = ih; has_first = true; }
                if (fl & 1 /* IMPLTYPEFLAG_FDEFAULT */) { def_hr = ih; has_def = true; break; }
            }
        }
        if ((has_def || has_first) && tt_probe_com_slots(ref, { 14 }, false)) {
            ITypeInfo *iti = nullptr;
            HRESULT ihr;
            { tt::AppCall app; ihr = ref->GetRefTypeInfo(has_def ? def_hr : first_hr, &iti); }
            if (ihr >= 0 && iti) {
                tt::UnwindUndo iti_undo(static_cast<void *>(iti), tlb_com_rel);
                if (tt_probe_com_slots(iti, { 3, 19 })) {
                    TYPEATTR *ia = nullptr;
                    HRESULT ahr;
                    { tt::AppCall app; ahr = iti->GetTypeAttr(&ia); }
                    if (ahr >= 0 && ia) {
                        TYPEATTR iattr{};
                        if (tt_mem_readable(ia, sizeof(TYPEATTR)) && tt_peek_copy(&iattr, ia, sizeof(TYPEATTR))) {
                            r.iid = iattr.guid;
                            r.vt = (iattr.typekind == TKIND_DISPATCH || (iattr.wTypeFlags & TYPEFLAG_FDISPATCHABLE)) ? VT_DISPATCH : VT_UNKNOWN;
                        }
                        { tt::AppCall app; iti->ReleaseTypeAttr(ia); }
                    }
                }
                iti_undo.end();
                tt::com_release_safe(iti);
            }
        }
        break;
    }
    case TKIND_RECORD: case TKIND_UNION:
        r.vt = VT_RECORD;
        if (rec && attr.typekind == TKIND_RECORD && !*rec && tt::com_addref_safe(ref)) *rec = ref;   /* the record's type, for IRecordInfo */
        break;
    default: hr = DISP_E_BADVARTYPE; break;
    }
    a_undo.end();
    delete ah;
    { tt::AppCall app; ref->ReleaseTypeAttr(a); }
    ref_undo.end();
    tt::com_release_safe(ref);
    return hr;
}
struct Slot {
    VARIANT v, tmp;
    tt::IUnknown *qi;
    tt::IUnknown *iface_cell;
    tt::IUnknown *iface_in;
    tt::IUnknown **iface_wb;
    bool iface_in_flag;
    bool iface_out_flag;
    bool iface_want_disp;
};
/* the IUnknown in v (by value or by reference; empty and null: none) */
bool unk_of(const VARIANT *v, tt::IUnknown **u)
{
    switch (v->vt) {
    case VT_UNKNOWN: case VT_DISPATCH: *u = v->punkVal; return true;
    case VT_UNKNOWN | VT_BYREF: case VT_DISPATCH | VT_BYREF:
        if (!v->byref) { *u = nullptr; return true; }
        return tt_peek_copy(u, v->byref, sizeof(tt::IUnknown *));
    case VT_EMPTY: case VT_NULL: *u = nullptr; return true;
    /* one level, as VariantCopyInd (bug: a by-ref variant pointing at itself recursed until the stack overflowed) */
    case VT_VARIANT | VT_BYREF: {
        VARIANT inner;
        if (!v->pvarVal || !tt_peek_copy(&inner, v->pvarVal, sizeof(VARIANT))) return false;
        return inner.vt != (VT_VARIANT | VT_BYREF) && unk_of(&inner, u);
    }
    }
    return false;
}
HRESULT change(VARIANT *dst, const VARIANT *src, VARTYPE vt)
{
    VARIANT inner;
    if (src->vt == (VT_VARIANT | VT_BYREF) && src->pvarVal) {
        if (!tt_peek_copy(&inner, src->pvarVal, sizeof(VARIANT))) return E_INVALIDARG;
        src = &inner;
    }
    if (src->vt == VT_ERROR && src->scode == DISP_E_PARAMNOTFOUND) { tt_VariantInit(dst); dst->vt = vt; return S_OK; }   /* a missing optional: zero */
    return tt_VariantChangeType(dst, src, 0, vt);
}
/* one argument of the parameter type td from the caller's sv */
HRESULT coerce(ITypeInfo *owner, const TYPEDESC &td, USHORT pflags, VARIANT *sv, Slot &s, VARTYPE &vt, bool own)
{
    VARIANT sv_snap;
    if (!sv || !tt_peek_copy(&sv_snap, sv, sizeof sv_snap)) return E_INVALIDARG;
    RType r;
    HRESULT hr;
    if (td.vt == VT_PTR) {
        TYPEDESC sub{};
        if (!td.lptdesc || !tt_mem_readable(td.lptdesc, sizeof(TYPEDESC)) || !tt_peek_copy(&sub, td.lptdesc, sizeof(TYPEDESC)))
            return DISP_E_BADVARTYPE;
        ITypeInfo *rti = nullptr;
        hr = resolve(owner, sub, r, &rti, nullptr, td.lptdesc);
        struct SafeTiRel { ITypeInfo *&p; ~SafeTiRel() { tt::com_release_safe(p); } } rti_ref{rti};
        if (hr < 0) return hr;
        if (!(r.iface && sub.vt == VT_USERDEFINED)) {   /* (IFoo * is the interface itself, below) */
            VARTYPE want = r.vt;
            vt = (VARTYPE)(VT_BYREF | want);
            if (want == VT_VARIANT) {
                if (own) {   /* a default or "missing": a copy of the callee's own, not the library's (review 110-2 F4) */
                    if ((hr = tt_VariantCopy(&s.tmp, &sv_snap)) < 0) return hr;
                    s.v.byref = &s.tmp;
                } else s.v.byref = sv_snap.vt == (VT_BYREF | VT_VARIANT) ? (void *)sv_snap.pvarVal : (void *)sv;
                return S_OK;
            }
            /* review 164 F4: a record (also VT_RECORD | VT_BYREF, or in a VARIANT *: the by-reference matches below took
             * those as they were) only for a record parameter of its type (or GUID) and at least its size */
            VARIANT rs_inner;
            const VARIANT *rs = &sv_snap;
            if (sv_snap.vt == (VT_BYREF | VT_VARIANT) && sv_snap.pvarVal) {
                if (!tt_peek_copy(&rs_inner, sv_snap.pvarVal, sizeof(VARIANT))) return E_INVALIDARG;
                rs = &rs_inner;
            }
            if ((rs->vt & ~VT_BYREF) == VT_RECORD) {
                if (want != VT_RECORD || !rs->rec.pvRecord || !tt_record_fits((IRecordInfo *)rs->rec.pRecInfo, rti)) return DISP_E_TYPEMISMATCH;
                s.v.byref = rs->rec.pvRecord;
                return S_OK;
            }
            if (r.iface && (sv_snap.vt == (VT_BYREF | VT_UNKNOWN) || sv_snap.vt == (VT_BYREF | VT_DISPATCH))) {
                bool same_iid = (r.iid == IID_IUnknown && sv_snap.vt == (VT_BYREF | VT_UNKNOWN)) ||
                                (r.iid == IID_IDispatch_ && sv_snap.vt == (VT_BYREF | VT_DISPATCH));
                if (same_iid) { s.v.byref = sv_snap.byref; return S_OK; }
                /* Bridge IFoo ** when caller passed IUnknown** or IDispatch**: QI to r.iid before call so
                 * a marshaled IUnknown proxy (3-slot ident_vtbl) is never called through a derived vtable. */
                bool is_out = (pflags & PARAMFLAG_FOUT) != 0;
                bool is_in = (pflags & PARAMFLAG_FIN) != 0 || !is_out;
                if (!sv_snap.byref || !(is_out ? tt_mem_writable(sv_snap.byref, sizeof(void *)) : tt_mem_readable(sv_snap.byref, sizeof(void *))))
                    return DISP_E_TYPEMISMATCH;
                tt::IUnknown **caller_pp = (tt::IUnknown **)sv_snap.byref;
                if (is_in) {
                    tt::IUnknown *orig = nullptr;
                    if (!tt_peek_copy(&orig, caller_pp, sizeof orig)) return DISP_E_TYPEMISMATCH;
                    if (orig) {
                        if (!tt_probe_com_slots(orig, { 0 })) return DISP_E_TYPEMISMATCH;
                        HRESULT qhr;
                        { tt::AppCall app; qhr = orig->QueryInterface(r.iid, (void **)&s.iface_cell); }
                        if (qhr < 0) return DISP_E_TYPEMISMATCH;
                        s.iface_in = s.iface_cell;
                    }
                }
                s.iface_wb = caller_pp;
                s.iface_in_flag = is_in;
                s.iface_out_flag = is_out;
                s.iface_want_disp = (sv_snap.vt == (VT_BYREF | VT_DISPATCH));
                s.v.byref = &s.iface_cell;
                return S_OK;
            }
            if (sv_snap.vt == (VT_BYREF | want)) { s.v.byref = sv_snap.byref; return S_OK; }
            if (sv_snap.vt == (VT_BYREF | VT_VARIANT) && sv_snap.pvarVal && rs->vt == want) {
                s.v.byref = want == VT_DECIMAL ? (void *)&sv_snap.pvarVal->decVal : (void *)&sv_snap.pvarVal->llVal;
                return S_OK;
            }
            if ((want & VT_ARRAY) && sv_snap.vt == want) { s.v.byref = &sv->parray; return S_OK; }   /* SAFEARRAY(T) * from an array */
            if (want == VT_RECORD || want == VT_CARRAY || want == VT_PTR || want == VT_USERDEFINED) return DISP_E_TYPEMISMATCH;
            if ((hr = change(&s.tmp, &sv_snap, want == VT_LPWSTR ? (VARTYPE)VT_BSTR : want)) < 0) return hr;   /* by value: a copy (not written back) */
            s.v.byref = want == VT_DECIMAL ? (void *)&s.tmp.decVal : (void *)&s.tmp.llVal;
            return S_OK;
        }
    } else if ((hr = resolve(owner, td, r)) < 0) return hr;
    if (r.iface) {   /* an interface pointer: the object's interface of that IID */
        tt::IUnknown *u;
        if (!unk_of(&sv_snap, &u)) return DISP_E_TYPEMISMATCH;
        vt = VT_UNKNOWN;
        if (u && !(r.iid == IID_IUnknown)) {
            if (!tt_probe_com_slots(u, { 0 })) return DISP_E_TYPEMISMATCH;
            HRESULT qhr;
            { tt::AppCall app; qhr = u->QueryInterface(r.iid, (void **)&s.qi); }
            if (qhr < 0) return DISP_E_TYPEMISMATCH;
            u = s.qi;
        }
        s.v.punkVal = u;
        return S_OK;
    }
    if (r.vt & VT_ARRAY) {   /* SAFEARRAY(T) by value: the caller's array */
        vt = r.vt;
        VARIANT sa_inner;
        const VARIANT *sa_sv = &sv_snap;
        if (sv_snap.vt == (VT_BYREF | VT_VARIANT) && sv_snap.pvarVal) {
            if (!tt_peek_copy(&sa_inner, sv_snap.pvarVal, sizeof(VARIANT))) return E_INVALIDARG;
            sa_sv = &sa_inner;
        }
        if (sa_sv->vt == r.vt) { s.v.parray = sa_sv->parray; return S_OK; }
        if (sa_sv->vt == (VT_BYREF | r.vt) && sa_sv->byref) {
            if (!tt_peek_copy(&s.v.parray, sa_sv->byref, sizeof(SAFEARRAY *))) return E_INVALIDARG;
            return S_OK;
        }
        return DISP_E_TYPEMISMATCH;
    }
    switch (r.vt) {
    case VT_VARIANT:   /* by value: the caller's variant (the callee gets a copy of the structure) */
        if (sv_snap.vt == (VT_BYREF | VT_VARIANT)) {
            if (!sv_snap.pvarVal || !tt_peek_copy(&s.v, sv_snap.pvarVal, sizeof(VARIANT))) return E_INVALIDARG;
            if (s.v.vt == (VT_BYREF | VT_VARIANT)) return E_INVALIDARG;
        } else {
            s.v = sv_snap;
        }
        vt = VT_VARIANT;
        return S_OK;
    case VT_LPWSTR:
        if ((hr = change(&s.tmp, &sv_snap, VT_BSTR)) < 0) return hr;
        s.v.byref = s.tmp.bstrVal; vt = VT_LPWSTR;
        return S_OK;
    case VT_RECORD: case VT_CARRAY: case VT_LPSTR: case VT_PTR: case VT_USERDEFINED: case VT_VOID: return DISP_E_BADVARTYPE;
    }
    if ((hr = change(&s.tmp, &sv_snap, r.vt)) < 0) return hr;
    s.v = s.tmp;   /* (the copy owns nothing: s.tmp is cleared afterwards) */
    vt = r.vt;
    return S_OK;
}
/* review 110 N10: an LPWSTR / LPSTR result is no VARIANT type (VariantClear refuses it, the string leaked): it
 * comes back as a BSTR, and the callee's CoTaskMem string is freed */
HRESULT automation_string(VARIANT *v)
{
    if (v->vt != VT_LPWSTR && v->vt != VT_LPSTR) return S_OK;
    void *p = v->byref;
    BSTR b = nullptr;
    if (p && v->vt == VT_LPWSTR) b = tt_SysAllocString((const WCHAR *)p);
    else if (p) {
        auto a2w = API_FN("kernel32", "MultiByteToWideChar", int (WINAPI *)(UINT, DWORD, const char *, int, WCHAR *, int));
        int n = a2w(0 /* CP_ACP */, 0, (const char *)p, -1, nullptr, 0);
        if (n > 0 && (b = tt_alloc_bstr(nullptr, (size_t)(n - 1)))) a2w(0, 0, (const char *)p, -1, b, n);
    }
    tt_CoTaskMemFree(p);
    v->vt = VT_BSTR; v->bstrVal = b;
    return p && !b ? E_OUTOFMEMORY : S_OK;
}
struct FillExcepState {
    IErrorInfo *e;
    EXCEPINFO tmp;
};
static void fill_excep_unwind(void *p)
{
    auto *st = static_cast<FillExcepState *>(p);
    if (!st) return;
    if (!tt_unwind_ending) {
        tt::UnwindUndo cont(st, fill_excep_unwind);
        if (st->tmp.bstrSource) { BSTR b = st->tmp.bstrSource; st->tmp.bstrSource = nullptr; tt_SysFreeString(b); }
        if (st->tmp.bstrDescription) { BSTR b = st->tmp.bstrDescription; st->tmp.bstrDescription = nullptr; tt_SysFreeString(b); }
        if (st->tmp.bstrHelpFile) { BSTR b = st->tmp.bstrHelpFile; st->tmp.bstrHelpFile = nullptr; tt_SysFreeString(b); }
        if (st->e) { IErrorInfo *e = st->e; st->e = nullptr; tt::com_release_safe(e); }
        cont.end();
    }
    tt_heap_free(st);
}
void fill_excepinfo(EXCEPINFO *ei, HRESULT code)
{
    if (!ei) return;
    EXCEPINFO tmp = {};
    tmp.scode = code;
    typedef HRESULT (WINAPI *gei_t)(ULONG, tt::IUnknown **);
    auto gei = API_FN("oleaut32", "GetErrorInfo", gei_t);
    tt::IUnknown *u = nullptr;
    if (gei && gei(0, &u) == S_OK && u) {
        auto *st = static_cast<FillExcepState *>(tt_heap_alloc(sizeof(FillExcepState), true));
        if (st) {
            st->e = (IErrorInfo *)u;   /* GetErrorInfo hands out an IErrorInfo */
            st->tmp.scode = code;
            tt::UnwindUndo st_undo(st, fill_excep_unwind);
            if (tt_probe_com_slots(st->e, { 4, 5, 6, 7 })) {
                tt::AppCall app;
                st->e->GetSource(&st->tmp.bstrSource);
                st->e->GetDescription(&st->tmp.bstrDescription);
                st->e->GetHelpFile(&st->tmp.bstrHelpFile);
                st->e->GetHelpContext(&st->tmp.dwHelpContext);
            }
            IErrorInfo *e = st->e;
            st->e = nullptr;
            tt::com_release_safe(e);
            tmp = st->tmp;
            st_undo.end();
            tt_heap_free(st);
        } else {
            tt::com_release_safe(u);
        }
    }
    if (!tt_poke_copy(ei, &tmp, sizeof tmp)) {
        tt_SysFreeString(tmp.bstrSource);
        tt_SysFreeString(tmp.bstrDescription);
        tt_SysFreeString(tmp.bstrHelpFile);
    }
}
} // namespace

HRESULT WINAPI TypeInfoImpl::Invoke(void *inst, MEMBERID id, WORD wflags, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *argerr)
{
    return invoke(inst, id, wflags, dp, res, ei, argerr);
}
HRESULT TypeInfoImpl::invoke(void *inst, MEMBERID id, WORD wflags, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *argerr)
{
    if (ei && !tt_poke_zero(ei, sizeof *ei)) return E_POINTER;
    if (!inst) return E_INVALIDARG;
    TypeInfoImpl *ti = iface();   /* a dual's dispatch view calls through its interface */
    const Func *f = nullptr, *propget = nullptr;
    bool seen = false, any_unrestricted = false;
    for (const Func &x : ti->t->funcs) {
        if (x.memid != id) continue;
        seen = true;
        if (!(id >= 0 && (x.flags & 1 /* FUNCFLAG_FRESTRICTED */))) any_unrestricted = true;
        if ((x.invkind & wflags) && !f) f = &x;
        if ((x.invkind & INVOKE_PROPERTYGET) && !propget) propget = &x;
    }
    if (seen && !any_unrestricted) return DISP_E_MEMBERNOTFOUND;   /* [restricted] fails before dp validation (Windows) */
    DISPPARAMS dpl{};
    if (!dp || !tt_peek_copy(&dpl, dp, sizeof dpl)) return E_INVALIDARG;
    if (dpl.cNamedArgs > dpl.cArgs || (dpl.cArgs && !dpl.rgvarg) || (dpl.cNamedArgs && !dpl.rgdispidNamedArgs))
        return E_INVALIDARG;
    if ((dpl.cArgs && !tt_probe_read_array(dpl.rgvarg, dpl.cArgs, sizeof(VARIANT))) ||
        (dpl.cNamedArgs && !tt_probe_read_array(dpl.rgdispidNamedArgs, dpl.cNamedArgs, sizeof(DISPID))))
        return E_INVALIDARG;
    if ((res && !tt_probe_write_obj(res)) || (argerr && !tt_probe_write_obj(argerr)))
        return E_POINTER;
    if (!f) {
        if (propget && (wflags & (INVOKE_PROPERTYPUT | INVOKE_PROPERTYPUTREF))) {
            size_t gnin = 0;
            for (const Param &p : propget->params)
                if (!(p.flags & (PARAMFLAG_FRETVAL | PARAMFLAG_FLCID))) gnin++;
            if ((gnin == 0 && dpl.cArgs <= 1) || (gnin > 0 && dpl.cArgs == gnin + 1)) return DISP_E_BADPARAMCOUNT;
        }
        BaseCall bc(ti);
        if (bc.ok && !seen && ti->kind == TKIND_INTERFACE && !ti->t->impls.empty()) {   /* inherited */
            HREFTYPE h; ITypeInfo *b = nullptr;
            if (ti->GetRefTypeOfImplType(0, &h) >= 0 && ti->GetRefTypeInfo(h, &b) >= 0 && b) {
                tt::UnwindUndo b_undo(static_cast<void *>(b), tlb_com_rel);
                HRESULT hr;
                if (!tt_probe_com_slots(b, { 11 })) hr = DISP_E_MEMBERNOTFOUND;
                else { tt::AppCall app; hr = b->Invoke(inst, id, wflags, dp, res, ei, argerr); }
                b_undo.end();
                tt::com_release_safe(b);
                return hr;
            }
        }
        return DISP_E_MEMBERNOTFOUND;
    }
    if (id >= 0 && (f->flags & 1 /* FUNCFLAG_FRESTRICTED */)) return DISP_E_MEMBERNOTFOUND;
    if (ti->kind == TKIND_DISPATCH || f->funckind == FUNC_DISPATCH) {   /* a dispinterface: through the object's IDispatch */
        if (!inst || !tt_probe_com_iface(inst, 3, true)) return DISP_E_MEMBERNOTFOUND;
        IDispatch *d = nullptr;
        GUID giid_disp = IID_IDispatch_;
        HRESULT qhr;
        { tt::AppCall app; qhr = ((tt::IUnknown *)inst)->QueryInterface(giid_disp, (void **)&d); }
        if (qhr < 0 || !d) return DISP_E_MEMBERNOTFOUND;
        tt::UnwindUndo d_undo(static_cast<void *>(d), tlb_com_rel);
        if (!tt_probe_com_iface(d, 7, true)) { d_undo.end(); tt::com_release_safe(d); return E_INVALIDARG; }
        GUID null_iid{};
        HRESULT hr;
        { tt::AppCall app; hr = d->Invoke(id, null_iid, 0, wflags, dp, res, ei, argerr); }
        d_undo.end();
        tt::com_release_safe(d);
        return hr;
    }
    if (ti->kind != TKIND_INTERFACE || (f->funckind != FUNC_PUREVIRTUAL && f->funckind != FUNC_VIRTUAL)) return DISP_E_MEMBERNOTFOUND;
    size_t np = f->params.size();
    auto is_in = [&](size_t a) { return !(f->params[a].flags & (PARAMFLAG_FRETVAL | PARAMFLAG_FLCID)); };
    size_t nin = 0, last_in = np;
    for (size_t a = 0; a < np; a++) if (is_in(a)) { nin++; last_in = a; }
    bool is_vararg = (f->nopt == -1 && nin > 0 && last_in < np);
    if (is_vararg && dpl.cNamedArgs > 0) return DISP_E_NONAMEDARGS;
    if ((f->invkind & (INVOKE_PROPERTYPUT | INVOKE_PROPERTYPUTREF))) {
        bool has_put = false;
        for (UINT i = 0; i < dpl.cNamedArgs; i++) {
            DISPID nd;
            if (!tt_peek_copy(&nd, &dpl.rgdispidNamedArgs[i], sizeof nd)) return E_INVALIDARG;
            if (nd == DISPID_PROPERTYPUT) { has_put = true; break; }
        }
        if (!has_put) return DISP_E_PARAMNOTFOUND;
    }
    if (!is_vararg && dpl.cArgs > nin) {
        if (f->invkind == INVOKE_PROPERTYGET && nin == 0) {
            /* Indexed property-get on an object property: invoke 0-arg getter, then forward args to DISPID_VALUE */
            const TYPEDESC *ret_td = &f->ret;
            for (size_t a = 0; a < np; a++)
                if ((f->params[a].flags & PARAMFLAG_FRETVAL) && f->params[a].td.vt == VT_PTR && f->params[a].td.lptdesc) { ret_td = f->params[a].td.lptdesc; break; }
            RType rr;
            bool may_disp = (resolve(ti, *ret_td, rr) >= 0) &&
                (rr.vt == VT_DISPATCH || rr.vt == VT_VARIANT || rr.vt == VT_UNKNOWN || rr.iface);
            if (!may_disp) return DISP_E_NOTACOLLECTION;
            DISPPARAMS empty_dp = {};
            VARIANT obj; tt_VariantInit(&obj);
            HRESULT ghr = invoke(inst, id, INVOKE_PROPERTYGET, &empty_dp, &obj, ei, nullptr);
            if (ghr < 0) { tt_VariantClear(&obj); return ghr; }
            IDispatch *sub = nullptr;
            if (obj.vt == VT_DISPATCH && obj.pdispVal) {
                sub = obj.pdispVal;
                obj.pdispVal = nullptr; obj.vt = VT_EMPTY;
                if (!tt_probe_com_iface(sub, 7, true)) { tt::com_release_safe(sub); sub = nullptr; }
            } else if (obj.vt == VT_UNKNOWN && obj.punkVal) {
                tt::IUnknown *unk = obj.punkVal;
                obj.punkVal = nullptr; obj.vt = VT_EMPTY;
                if (tt_probe_com_iface(unk, 3, true)) {
                    tt::UnwindUndo unk_undo(static_cast<void *>(unk), tlb_com_rel);
                    GUID giid_disp = IID_IDispatch_;
                    HRESULT qhr;
                    { tt::AppCall app; qhr = unk->QueryInterface(giid_disp, (void **)&sub); }
                    if (qhr < 0) sub = nullptr;
                    tt::UnwindUndo sub_undo(static_cast<void *>(sub), tlb_com_rel);
                    unk_undo.end();
                    tt::com_release_safe(unk);
                    sub_undo.end();
                } else {
                    tt::com_release_safe(unk);
                }
            }
            tt_VariantClear(&obj);
            if (!sub) return DISP_E_NOTACOLLECTION;
            tt::UnwindUndo sub_undo(static_cast<void *>(sub), tlb_com_rel);
            if (!tt_probe_com_iface(sub, 7, true)) { sub_undo.end(); tt::com_release_safe(sub); return E_INVALIDARG; }
            GUID null_iid{};
            LCID call_lcid = ti->lib && ti->lib->L.lcid ? ti->lib->L.lcid : 0;
            HRESULT dhr;
            { tt::AppCall app; dhr = sub->Invoke(0 /* DISPID_VALUE */, null_iid, call_lcid, wflags, dp, res, ei, argerr); }
            sub_undo.end();
            tt::com_release_safe(sub);
            return dhr;
        }
        return DISP_E_BADPARAMCOUNT;
    }
    struct InvokeState {
        std::vector<int> src;
        std::vector<Slot> sl;
        std::vector<VARTYPE> vts;
        std::vector<VARIANT *> ptrs;
        SAFEARRAY *vararg_sa = nullptr;
        IRecordInfo *rv_rec = nullptr;
        void *rv_rec_mem = nullptr;
        static void cleanup(void *p)
        {
            auto *ist = static_cast<InvokeState *>(p);
            if (!ist) return;
            if (!tt_unwind_ending) {
                tt::UnwindUndo cont(ist, cleanup);
                if (ist->rv_rec_mem && ist->rv_rec) {
                    void *mem = ist->rv_rec_mem;
                    ist->rv_rec_mem = nullptr;
                    ist->rv_rec->RecordDestroy(mem);   /* review 164 F6: what a failed callee left in it, too */
                }
                if (ist->rv_rec) {
                    IRecordInfo *rec = ist->rv_rec;
                    ist->rv_rec = nullptr;
                    tt::com_release_safe(rec);
                }
                while (!ist->sl.empty()) {
                    Slot &s = ist->sl.back();
                    if (s.tmp.vt != VT_EMPTY) {
                        VARIANT tmp = s.tmp;
                        tt_VariantInit(&s.tmp);
                        tt_VariantClear(&tmp);
                    }
                    if (s.qi) {
                        tt::IUnknown *q = s.qi;
                        s.qi = nullptr;
                        tt::com_release_safe(q);
                    }
                    if (s.iface_in) {
                        tt::IUnknown *in = s.iface_in;
                        s.iface_in = nullptr;
                        tt::com_release_safe(in);
                    }
                    ist->sl.pop_back();
                }
                if (ist->vararg_sa) {
                    SAFEARRAY *sa = ist->vararg_sa;
                    ist->vararg_sa = nullptr;
                    if (auto sad = API_FN("oleaut32", "SafeArrayDestroy", HRESULT (WINAPI *)(SAFEARRAY *)))
                        sad(sa);
                }
                cont.end();
            }
            delete ist;
        }
    };
    InvokeState *ist = new (std::nothrow) InvokeState();
    if (!ist) return E_OUTOFMEMORY;
    tt::UnwindUndo ist_undo(ist, InvokeState::cleanup);
    struct InvokeClean {
        InvokeState *st;
        tt::UnwindUndo *u;
        ~InvokeClean() { if (st) { u->end(); InvokeState::cleanup(st); } }
    } invoke_clean{ ist, &ist_undo };

    ist->src.assign(np, -1);   /* the rgvarg index of each parameter */
    std::vector<int> &src = ist->src;
    VARIANT vararg_var; tt_VariantInit(&vararg_var);
    if (is_vararg) {
        size_t fixed = nin - 1;
        UINT k = 0;
        for (size_t a = 0; a < last_in && k < dpl.cArgs; a++)
            if (is_in(a)) src[a] = (int)(dpl.cArgs - 1 - k++);
        UINT extra = dpl.cArgs > fixed ? (UINT)(dpl.cArgs - fixed) : 0;
        if (!extra) {
            HRESULT ahr = API_FN("oleaut32", "SafeArrayAllocDescriptor", HRESULT (WINAPI *)(UINT, SAFEARRAY **))(1, &ist->vararg_sa);
            if (ahr < 0 || !ist->vararg_sa) return ahr < 0 ? ahr : E_OUTOFMEMORY;
        } else {
            ist->vararg_sa = API_FN("oleaut32", "SafeArrayCreateVector", SAFEARRAY *(WINAPI *)(VARTYPE, LONG, ULONG))(VT_VARIANT, 0, extra);
            if (!ist->vararg_sa) return E_OUTOFMEMORY;
            for (UINT i = 0; i < extra; i++) {
                VARIANT varg;
                if (!tt_peek_copy(&varg, &dpl.rgvarg[extra - 1 - i], sizeof varg)) return E_INVALIDARG;
                HRESULT chr = tt_VariantCopyInd(&((VARIANT *)ist->vararg_sa->pvData)[i], &varg);
                if (chr < 0) return chr;
            }
        }
        vararg_var.vt = VT_ARRAY | VT_VARIANT;
        vararg_var.parray = ist->vararg_sa;
    } else {
        for (UINT i = 0; i < dpl.cNamedArgs; i++) {
            DISPID nd;
            if (!tt_peek_copy(&nd, &dpl.rgdispidNamedArgs[i], sizeof nd)) return E_INVALIDARG;
            size_t a;
            if (nd == DISPID_PROPERTYPUT && (wflags & (INVOKE_PROPERTYPUT | INVOKE_PROPERTYPUTREF)) && last_in < np) a = last_in;
            else if (nd >= 0 && (size_t)nd < np && is_in((size_t)nd)) a = (size_t)nd;
            else { if (argerr) tt_poke(argerr, i); return DISP_E_PARAMNOTFOUND; }
            if (src[a] != -1) { if (argerr) tt_poke(argerr, i); return DISP_E_PARAMNOTFOUND; }
            src[a] = (int)i;
        }
        UINT npos = dpl.cArgs - dpl.cNamedArgs, k = 0;
        for (size_t a = 0; a < np && k < npos; a++)   /* positional arguments, last first in rgvarg */
            if (is_in(a) && src[a] == -1) src[a] = (int)(dpl.cArgs - 1 - k++);
        if (k < npos) return DISP_E_BADPARAMCOUNT;
    }
    ist->sl.resize(np);
    ist->vts.resize(np);
    ist->ptrs.resize(np);
    std::vector<Slot> &sl = ist->sl;
    std::vector<VARTYPE> &vts = ist->vts;
    std::vector<VARIANT *> &ptrs = ist->ptrs;
    VARIANT rv; tt_VariantInit(&rv);
    VARTYPE rv_vt = VT_EMPTY;
    bool rv_variant = false, has_rv = false;
    HRESULT hr = S_OK;
    for (size_t a = 0; a < np; a++) {
        tt_VariantInit(&sl[a].v);
        tt_VariantInit(&sl[a].tmp);
        sl[a].qi = nullptr;
        sl[a].iface_cell = nullptr;
        sl[a].iface_in = nullptr;
        sl[a].iface_wb = nullptr;
        sl[a].iface_in_flag = false;
        sl[a].iface_out_flag = false;
        sl[a].iface_want_disp = false;
        ptrs[a] = &sl[a].v;
    }
    for (size_t a = 0; a < np && hr >= 0; a++) {
        const Param &p = f->params[a];
        Slot &s = sl[a];
        if (p.flags & PARAMFLAG_FLCID) {
            vts[a] = VT_I4;
            LCID lcid_val = ti->lib && ti->lib->L.lcid ? ti->lib->L.lcid : API_FN("kernel32", "GetUserDefaultLCID", LCID (WINAPI *)())();
            s.v.lVal = (LONG)lcid_val;
            continue;
        }
        if (p.flags & PARAMFLAG_FRETVAL) {
            RType r;
            TYPEDESC sub{};
            if (p.td.vt != VT_PTR || !p.td.lptdesc || !tt_mem_readable(p.td.lptdesc, sizeof(TYPEDESC)) ||
                !tt_peek_copy(&sub, p.td.lptdesc, sizeof(TYPEDESC))) { hr = DISP_E_BADVARTYPE; break; }
            ITypeInfo *rti = nullptr;
            hr = resolve(ti, sub, r, &rti, nullptr, p.td.lptdesc);
            if (hr >= 0 && r.vt == VT_RECORD) {   /* a UDT: the callee fills a record of the type's size (review 110-2 F3) */
                hr = rti ? tt_GetRecordInfoFromTypeInfo(rti, &ist->rv_rec) : DISP_E_BADVARTYPE;   /* (a union has none) */
                if (hr >= 0) {
                    rv.rec.pvRecord = ist->rv_rec->RecordCreate();
                    ist->rv_rec_mem = rv.rec.pvRecord;
                    if (!rv.rec.pvRecord) hr = E_OUTOFMEMORY;
                }
            }
            tt::com_release_safe(rti);
            if (hr < 0) break;
            has_rv = true;
            vts[a] = VT_BYREF | VT_I4;
            /* review 110-2 F3: a DECIMAL fills the whole VARIANT */
            if (r.vt == VT_VARIANT) { rv_variant = true; s.v.byref = &rv; }   /* *res can be one of the arguments: written after the call */
            else if (r.vt == VT_DECIMAL) { rv_vt = VT_DECIMAL; s.v.byref = &rv; }
            else if (r.vt == VT_RECORD) { rv_vt = VT_RECORD; s.v.byref = rv.rec.pvRecord; }
            else if (r.vt == VT_CARRAY || r.vt == VT_PTR || r.vt == VT_VOID || r.vt == VT_USERDEFINED) { hr = DISP_E_BADVARTYPE; break; }
            else { rv_vt = r.vt; s.v.byref = &rv.llVal; }
            continue;
        }
        VARIANT missing; tt_VariantInit(&missing);
        VARIANT *sv = (is_vararg && a == last_in) ? &vararg_var : (src[a] >= 0 ? &dpl.rgvarg[src[a]] : nullptr);
        VARIANT sv_snap, sv_inner;
        const VARIANT *sv_eff = nullptr;
        if (sv) {
            if (!tt_peek_copy(&sv_snap, sv, sizeof sv_snap)) {
                if (argerr && src[a] >= 0) tt_poke(argerr, (UINT)src[a]);
                hr = E_INVALIDARG;
                break;
            }
            sv_eff = &sv_snap;
            if (sv_snap.vt == (VT_BYREF | VT_VARIANT) && sv_snap.pvarVal) {
                if (!tt_peek_copy(&sv_inner, sv_snap.pvarVal, sizeof(VARIANT))) {
                    if (argerr && src[a] >= 0) tt_poke(argerr, (UINT)src[a]);
                    hr = E_INVALIDARG;
                    break;
                }
                sv_eff = &sv_inner;
            }
        }
        bool is_missing_sentinel = sv_eff && sv_eff->vt == VT_ERROR && sv_eff->scode == DISP_E_PARAMNOTFOUND;
        bool accepts_missing = (p.td.vt == VT_VARIANT || p.td.vt == VT_ERROR ||
                                (p.td.vt == VT_PTR && p.td.lptdesc && (p.td.lptdesc->vt == VT_VARIANT || p.td.lptdesc->vt == VT_ERROR)));
        bool omitted = !sv || (is_missing_sentinel && ((p.flags & (PARAMFLAG_FOPT | PARAMFLAG_FHASDEFAULT)) || !accepts_missing));
        if (omitted) {
            if ((p.flags & PARAMFLAG_FHASDEFAULT) && p.def.vt != VT_EMPTY) sv = const_cast<VARIANT *>(&p.def);
            else if (p.flags & (PARAMFLAG_FOPT | PARAMFLAG_FHASDEFAULT)) { missing.vt = VT_ERROR; missing.scode = DISP_E_PARAMNOTFOUND; sv = &missing; }
            else { if (argerr && src[a] >= 0) tt_poke(argerr, (UINT)src[a]); hr = src[a] < 0 ? DISP_E_BADPARAMCOUNT : DISP_E_PARAMNOTOPTIONAL; break; }
        }
        if ((hr = coerce(ti, p.td, p.flags, sv, s, vts[a], omitted)) < 0 && argerr && src[a] >= 0) tt_poke(argerr, (UINT)src[a]);
    }
    if (hr >= 0) {
        RType rt;
        VARTYPE rvt = VT_EMPTY;
        if (f->ret.vt != VT_VOID && f->ret.vt != VT_HRESULT) {
            hr = resolve(ti, f->ret, rt);
            rvt = rt.vt;
            /* a UDT returned by value: a hidden pointer DispCallFunc does not pass */
            if (hr >= 0 && (rvt == VT_RECORD || rvt == VT_CARRAY || rvt == VT_USERDEFINED)) hr = DISP_E_BADVARTYPE;
            /* review 164 F5: a string returned by value has no known allocator (an object's own buffer): refused, as
             * Wine does ([out, retval] LPWSTR * is CoTaskMem's by the COM rules, above) */
            if (hr >= 0 && (rvt == VT_LPWSTR || rvt == VT_LPSTR)) hr = DISP_E_BADVARTYPE;
        } else if (f->ret.vt == VT_HRESULT) rvt = VT_ERROR;
        VARIANT out; tt_VariantInit(&out);
        bool called = false;
        if (hr >= 0) {
            called = true;
            hr = tt_DispCallFunc(inst, (ULONG_PTR)(USHORT)f->oVft, f->callconv, rvt, (UINT)np, vts.data(), ptrs.data(), &out);
        }
        if (rv_variant) {
            if (res) {
                if (!tt_poke_copy(res, &rv, sizeof rv)) { tt_VariantClear(&rv); if (hr >= 0) hr = E_POINTER; }
            } else tt_VariantClear(&rv);
        }
        if (called && hr >= 0) {
            for (Slot &s : sl) {
                if (!s.iface_wb) continue;
                tt::IUnknown *in = s.iface_in;
                tt::IUnknown *cell = s.iface_cell;
                tt::IUnknown **wb_slot = s.iface_wb;
                s.iface_in = nullptr;
                s.iface_cell = nullptr;
                s.iface_wb = nullptr;
                if (s.iface_in_flag && cell == in) {
                    tt::com_release_safe(in);
                } else {
                    if (s.iface_out_flag) {
                        if (s.iface_in_flag) {
                            tt::IUnknown *old_u = nullptr;
                            if (tt_peek_copy(&old_u, wb_slot, sizeof(old_u)) && old_u)
                                tt::com_release_safe(old_u);
                        }
                        tt_poke(wb_slot, (tt::IUnknown *)nullptr);
                        if (cell) {
                            GUID back_iid = s.iface_want_disp ? IID_IDispatch_ : IID_IUnknown;
                            tt::IUnknown *wb = nullptr;
                            HRESULT qhr = E_FAIL;
                            if (tt_probe_com_slots(cell, { 0 })) {
                                tt::AppCall app;
                                qhr = cell->QueryInterface(back_iid, (void **)&wb);
                            }
                            if (qhr >= 0 && wb) {
                                tt_poke(wb_slot, wb);
                                tt::com_release_safe(cell);
                            } else {
                                tt_poke(wb_slot, cell);
                            }
                        }
                    } else if (cell) {
                        tt::com_release_safe(cell);
                    }
                }
            }
        }
        if (hr >= 0 && f->ret.vt == VT_HRESULT) {
            if (out.scode < 0) {   /* the method failed: DISP_E_EXCEPTION with its error (and error object) */
                fill_excepinfo(ei, out.scode);
                if (!rv_variant) rv.vt = VT_EMPTY;
                hr = DISP_E_EXCEPTION;
            } else if (has_rv && !rv_variant) {
                if (rv_vt == VT_RECORD) { rv.rec.pRecInfo = (tt::IUnknown *)ist->rv_rec; ist->rv_rec = nullptr; ist->rv_rec_mem = nullptr; }   /* the VARIANT owns both */
                rv.vt = rv_vt;
                if ((hr = automation_string(&rv)) < 0) tt_VariantClear(&rv);
                else if (res) { if (!tt_poke_copy(res, &rv, sizeof rv)) { tt_VariantClear(&rv); hr = E_POINTER; } }
                else tt_VariantClear(&rv);
            }
        } else if (hr >= 0) {
            if ((hr = automation_string(&out)) < 0) tt_VariantClear(&out);
            else if (res && rvt != VT_EMPTY) { if (!tt_poke_copy(res, &out, sizeof out)) { tt_VariantClear(&out); hr = E_POINTER; } }
            else tt_VariantClear(&out);
        }
    }
    return hr;
}

/* ================================================================== loading */
namespace {
bool full_path(const WCHAR *f) { return (f[0] == '\\' && f[1] == '\\') || (f[0] && f[1] == ':'); }
/* the full path of an existing file: as given when it names a directory, else searched (program directory, system
 * directories, PATH) */
bool find_file(const WCHAR *name, std::basic_string<WCHAR> &out)
{
    bool dir = false;
    for (const WCHAR *c = name; *c; c++) dir |= *c == '\\' || *c == '/' || *c == ':';
    auto full_fn = API_FN("kernel32", "GetFullPathNameW", DWORD (WINAPI *)(const WCHAR *, DWORD, WCHAR *, WCHAR **));
    auto search_fn = API_FN("kernel32", "SearchPathW", DWORD (WINAPI *)(const WCHAR *, const WCHAR *, const WCHAR *, DWORD, WCHAR *, WCHAR **));
    DWORD need = dir ? full_fn(name, 0, nullptr, nullptr)
                     : search_fn(nullptr, name, nullptr, 0, nullptr, nullptr);
    if (!need) return false;
    size_t bytes = 0;
    if (!tt::checked_mul((size_t)need, sizeof(WCHAR), &bytes) || !tt::try_alloc_probe(bytes)) return false;
    out.resize(need);
    DWORD k = dir ? full_fn(name, need, out.data(), nullptr)
                  : search_fn(nullptr, name, nullptr, need, out.data(), nullptr);
    if (!k || k >= need) { out.clear(); return false; }
    out.resize(k);
    DWORD a = API_FN("kernel32", "GetFileAttributesW", DWORD (WINAPI *)(const WCHAR *))(out.c_str());
    return a != 0xFFFFFFFFu && !(a & 0x10 /* FILE_ATTRIBUTE_DIRECTORY */);
}
HRESULT file_bytes(const WCHAR *path, int res, tt::TryBuf &d)
{
    char *u = tt_w2u(path, -1);
    char *unix_path = u ? tt_win_to_unix(u) : nullptr;
    free(u);
    if (!unix_path) return TYPE_E_CANTLOADLIBRARY;
    int fd = tt_open_regular_ro(unix_path);
    free(unix_path);
    if (fd < 0) return TYPE_E_CANTLOADLIBRARY;
    char mz[2] = { 0, 0 };
    bool pe = tt_read_all_fd(fd, mz, 2) && mz[0] == 'M' && mz[1] == 'Z';
    close(fd);
    if (pe) return read_resource(path, res, d);
    if (res != 1) return TYPE_E_CANTLOADLIBRARY;   /* a resource number of a file that has none */
    return read_file(path, d);
}
}

namespace {
struct ActiveCtlEntry {
    std::basic_string<WCHAR> key;
    ITypeLib *tl;
    bool (*try_addref)(void *);
    void *ctx;
};
std::vector<ActiveCtlEntry> g_active_ctls;

std::basic_string<WCHAR> ctl_norm_path_key(const WCHAR *path)
{
    WCHAR full[1024];
    std::basic_string<WCHAR> dyn;
    const WCHAR *use = path ? path : (const WCHAR *)u"";
    if (path && path[0]) {
        auto gfp = API_FN("kernel32", "GetFullPathNameW", DWORD (WINAPI *)(const WCHAR *, DWORD, WCHAR *, WCHAR **));
        if (gfp) {
            DWORD k = gfp(path, 1024, full, nullptr);
            if (k > 0 && k < 1024) {
                use = full;
            } else if (k >= 1024) {
                size_t bytes = 0;
                if (tt::checked_mul((size_t)k + 1, sizeof(WCHAR), &bytes) && tt::try_alloc_probe(bytes)) {
                    dyn.resize((size_t)k + 1);
                    DWORD k2 = gfp(path, k + 1, dyn.data(), nullptr);
                    if (k2 > 0 && k2 <= k) { dyn.resize(k2); use = dyn.c_str(); }
                }
            }
        }
    }
    std::basic_string<WCHAR> key;
    for (const WCHAR *c = use; *c; c++)
        key.push_back(*c >= 'a' && *c <= 'z' ? (WCHAR)(*c - 32) : *c);
    key.push_back('\\');
    key.push_back((WCHAR)1);
    return key;
}
}

void tt_typelib_ctl_register(const WCHAR *path, ITypeLib *tl, bool (*try_addref)(void *), void *ctx)
{
    if (!path || !path[0] || !tl || !try_addref || !ctx) return;
    std::basic_string<WCHAR> key = ctl_norm_path_key(path);
    tt::SysvScopedLock l(cache_lock);
    g_active_ctls.push_back({ std::move(key), tl, try_addref, ctx });
}

void tt_typelib_ctl_unregister(void *ctx)
{
    if (!ctx) return;
    tt::SysvScopedLock l(cache_lock);
    for (auto it = g_active_ctls.begin(); it != g_active_ctls.end(); ++it) {
        if (it->ctx == ctx) { g_active_ctls.erase(it); return; }
    }
}

bool tt_typelib_disk_path_loaded(const WCHAR *path)
{
    if (!path || !path[0]) return false;
    std::basic_string<WCHAR> key = ctl_norm_path_key(path);
    tt::SysvScopedLock l(cache_lock);
    for (TypeLibImpl *c = cache_head; c; c = c->next) {
        if (c->key == key && __atomic_load_n(&c->refs, __ATOMIC_ACQUIRE) > 0)
            return true;
    }
    return false;
}

HRESULT register_typelib(ITypeLib *tl, const WCHAR *path, const WCHAR *helpdir, bool user);
static bool per_user_registration;

HRESULT tt_load_typelib(const WCHAR *file, DWORD regkind, ITypeLib **out)
{
    if (!file || !out || regkind > REGKIND_NONE) return E_INVALIDARG;
    *out = nullptr;
    size_t n = tt_wcslen(file);
    if (!n) return (HRESULT)0x80030002;   /* STG_E_FILENOTFOUND */
    {
        std::basic_string<WCHAR> ckey = ctl_norm_path_key(file);
        ITypeLib *live_ctl = nullptr;
        {
            tt::SysvScopedLock l(cache_lock);
            for (size_t i = g_active_ctls.size(); i > 0; i--) {
                auto &e = g_active_ctls[i - 1];
                if (e.key == ckey && e.try_addref(e.ctx)) { live_ctl = e.tl; break; }
            }
        }
        if (live_ctl) {
            if (regkind == REGKIND_REGISTER || (regkind == REGKIND_DEFAULT && !full_path(file))) {
                HRESULT rhr = register_typelib(live_ctl, file, nullptr, per_user_registration);
                if (rhr < 0) { live_ctl->Release(); return rhr; }
            }
            *out = live_ctl;
            return S_OK;
        }
    }
    size_t name_bytes = 0;
    if (!tt::checked_mul(n + 1, sizeof(WCHAR), &name_bytes) || !tt::try_alloc_probe(name_bytes))
        return E_OUTOFMEMORY;
    std::basic_string<WCHAR> name(file, n), full;
    int res = 1;
    if (!find_file(name.c_str(), full)) {   /* "file.dll\2": the type library resource 2 */
        size_t bs = name.rfind((WCHAR)'\\');
        if (bs == std::basic_string<WCHAR>::npos || bs + 1 >= name.size()) return TYPE_E_CANTLOADLIBRARY;
        long v = 0;
        for (size_t i = bs + 1; i < name.size(); i++) {
            WCHAR ch = name[i];
            if (ch < '0' || ch > '9' || v > 0xFFFF) return TYPE_E_CANTLOADLIBRARY;
            v = v * 10 + (ch - '0');
        }
        if (!v || v > 0xFFFF) return TYPE_E_CANTLOADLIBRARY;
        name.resize(bs); res = (int)v;
        if (!find_file(name.c_str(), full)) return TYPE_E_CANTLOADLIBRARY;
    }
    std::basic_string<WCHAR> key;
    for (WCHAR ch : full) key.push_back(ch >= 'a' && ch <= 'z' ? (WCHAR)(ch - 32) : ch);
    key.push_back('\\'); key.push_back((WCHAR)res);
    TypeLibImpl *tl = nullptr;
    {
        tt::SysvScopedLock l(cache_lock);
        for (TypeLibImpl *c = cache_head; c; c = c->next) {
            if (c->key != key) continue;
            LONG r = __atomic_load_n(&c->refs, __ATOMIC_ACQUIRE);
            while (r > 0 && !__atomic_compare_exchange_n(&c->refs, &r, r + 1, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {}
            if (r > 0) { tl = c; break; }   /* (0: on its way out) */
        }
    }
    if (!tl) {
        constexpr size_t tl_probe = sizeof(TypeLibImpl) +
            ((sizeof(TYPEDESC) > 512u ? sizeof(TYPEDESC) : 512u) + 16u * sizeof(void *)) +
            ((sizeof(std::vector<uint8_t>) > 512u ? sizeof(std::vector<uint8_t>) : 512u) + 16u * sizeof(void *)) +
            ((sizeof(std::basic_string<WCHAR>) > 512u ? sizeof(std::basic_string<WCHAR>) : 512u) + 16u * sizeof(void *));
        tl = tt::try_alloc_probe(tl_probe) ? new (std::nothrow) TypeLibImpl : nullptr;
        if (!tl) return E_OUTOFMEMORY;
        HRESULT hr = file_bytes(full.c_str(), res, tl->L.d);
        Reader rd(tl->L);
        if (hr >= 0 && !rd.parse()) {
            hr = rd.oom ? E_OUTOFMEMORY : rd.err;
            if (!rd.oom) TT_TRACE("oleaut32: %s is no type library Titania can read\n", tt::U8(full.c_str()).c_str());
        }
        if (hr < 0) { TypeLibImpl::destroy(tl); return hr; }
        tl->L.flags |= 0x8 /* LIBFLAG_FHASDISKIMAGE */;
        if (!tl->finish()) { TypeLibImpl::destroy(tl); return E_OUTOFMEMORY; }
        tl->key = key;
        tt::SysvScopedLock l(cache_lock);
        tl->next = cache_head;
        cache_head = tl;
    }
    if (regkind == REGKIND_REGISTER || (regkind == REGKIND_DEFAULT && !full_path(file))) {
        HRESULT hr = register_typelib(tl, full.c_str(), nullptr, per_user_registration);
        if (hr < 0) { tl->Release(); return hr; }
    }
    *out = tl;
    return S_OK;
}

/* ================================================================== registration */
namespace {
typedef LONG (WINAPI *open_t)(HANDLE, const WCHAR *, DWORD, DWORD, HANDLE *);
typedef LONG (WINAPI *create_t)(HANDLE, const WCHAR *, DWORD, WCHAR *, DWORD, DWORD, void *, HANDLE *, DWORD *);
typedef LONG (WINAPI *setv_t)(HANDLE, const WCHAR *, DWORD, DWORD, const void *, DWORD);
typedef LONG (WINAPI *getv_t)(HANDLE, const WCHAR *, const WCHAR *, DWORD, DWORD *, void *, DWORD *);
typedef LONG (WINAPI *enum_t)(HANDLE, DWORD, WCHAR *, DWORD *, DWORD *, WCHAR *, DWORD *, void *);
typedef LONG (WINAPI *delex_t)(HANDLE, const WCHAR *, DWORD, DWORD);
typedef LONG (WINAPI *close_t)(HANDLE);
const WCHAR empty[1] = { 0 }, version_w[] = { 'V', 'e', 'r', 's', 'i', 'o', 'n', 0 };
const HANDLE HKCR = (HANDLE)(ULONG_PTR)0x80000000, HKCU = (HANDLE)(ULONG_PTR)0x80000001;
static bool reg_get_sz(HANDLE root, const WCHAR *sub, DWORD flags, std::basic_string<WCHAR> &out, bool *oom = nullptr)
{
    out.clear();
    if (oom) *oom = false;
    auto getv = API_FN("advapi32", "RegGetValueW", getv_t);
    if (!getv) return false;
    WCHAR sbuf[512];
    DWORD n = sizeof sbuf;
    LONG r = getv(root, sub, nullptr, flags, nullptr, sbuf, &n);
    if (!r) {
        size_t wlen = n / sizeof(WCHAR);
        if (wlen > 512) wlen = 512;
        size_t slen = 0;
        while (slen < wlen && sbuf[slen]) slen++;
        if (!tt::try_str_reserve(out, slen)) { if (oom) *oom = true; return false; }
        out.assign(sbuf, slen);
        return true;
    }
    if (r != 234 /* ERROR_MORE_DATA */) return false;
    std::vector<WCHAR> buf;
    for (int tries = 0; tries < 8; tries++) {
        size_t chars = (size_t)(n / sizeof(WCHAR)) + 2u;
        size_t buf_bytes = 0;
        if (!tt::checked_mul(chars - 1u, sizeof(WCHAR), &buf_bytes) || buf_bytes > UINT32_MAX ||
            !tt::try_vec_grow(buf, chars)) { if (oom) *oom = true; return false; }
        buf.assign(chars, 0);
        DWORD got = (DWORD)buf_bytes;
        r = getv(root, sub, nullptr, flags, nullptr, buf.data(), &got);
        if (!r) {
            size_t wlen = got / sizeof(WCHAR);
            if (wlen >= chars) wlen = chars - 1u;
            size_t slen = 0;
            while (slen < wlen && buf[slen]) slen++;
            if (!tt::try_str_reserve(out, slen)) { if (oom) *oom = true; return false; }
            out.assign(buf.data(), slen);
            return true;
        }
        if (r != 234 /* ERROR_MORE_DATA */) return false;
        n = got;
    }
    return false;
}
struct Reg {
    HANDLE root; const char *prefix;   /* HKCR, or HKCU\Software\Classes */
    DWORD view;                        /* 0, KEY_WOW64_32KEY or KEY_WOW64_64KEY */
    explicit Reg(bool user, DWORD v = 0) : root(user ? HKCU : HKCR), prefix(user ? "Software\\Classes\\" : ""), view(v) {}
    std::basic_string<WCHAR> k(const char *sub) const
    {
        size_t plen = strlen(prefix), slen = sub ? strlen(sub) : 0, need = 0;
        std::string s;
        if (!tt::checked_add(plen, slen, &need) || !tt::try_str_reserve(s, need)) return {};
        s.assign(prefix, plen);
        if (slen) s.append(sub, slen);
        tt::U16 w(s.c_str());
        if (!w.c_str()) return {};
        size_t wlen = tt_wcslen(w.c_str());
        std::basic_string<WCHAR> out;
        if (!tt::try_str_reserve(out, wlen)) return {};
        out.assign(w.c_str(), wlen);
        return out;
    }
    /* only_new: only when the key did not exist yet */
    bool set(const char *sub, const WCHAR *vname, const WCHAR *val, bool only_new = false) const
    {
        auto ks = k(sub);
        if ((prefix[0] || (sub && *sub)) && ks.empty()) return false;
        HANDLE h; DWORD disp = 0;
        if (API_FN("advapi32", "RegCreateKeyExW", create_t)(root, ks.c_str(), 0, nullptr, 0, 0xF003F | view, nullptr, &h, &disp)) return false;
        if (only_new && disp != 1 /* REG_CREATED_NEW_KEY */) { API_FN("advapi32", "RegCloseKey", close_t)(h); return true; }
        bool ok = !API_FN("advapi32", "RegSetValueExW", setv_t)(h, vname, 0, 1 /* REG_SZ */, val ? val : empty, (DWORD)((val ? tt_wcslen(val) : 0) + 1) * 2);
        API_FN("advapi32", "RegCloseKey", close_t)(h);
        return ok;
    }
    bool set(const char *sub, const char *val) const
    {
        tt::U16 w(val);
        return (!val || w.c_str()) && set(sub, nullptr, w.c_str());
    }
    bool get(const char *sub, WCHAR *out, DWORD bytes) const
    {
        out[0] = 0;
        auto ks = k(sub);
        if ((prefix[0] || (sub && *sub)) && ks.empty()) return false;
        return !API_FN("advapi32", "RegGetValueW", getv_t)(root, ks.c_str(), nullptr, 2 /* RRF_RT_REG_SZ */ | rrf_view(), nullptr, out, &bytes);
    }
    bool get(const char *sub, std::basic_string<WCHAR> &out) const
    {
        auto ks = k(sub);
        if ((prefix[0] || (sub && *sub)) && ks.empty()) return false;
        return reg_get_sz(root, ks.c_str(), 2u /* RRF_RT_REG_SZ */ | rrf_view(), out);
    }
    DWORD rrf_view() const { return view == 0x200 ? 0x20000 : view == 0x100 ? 0x10000 : 0; }   /* RRF_SUBKEY_WOW64xxKEY */
    int subkeys(const char *sub) const   /* -1: no such key */
    {
        auto ks = k(sub);
        if ((prefix[0] || (sub && *sub)) && ks.empty()) return -1;
        HANDLE h;
        if (API_FN("advapi32", "RegOpenKeyExW", open_t)(root, ks.c_str(), 0, 0x20019 | view, &h)) return -1;
        int n = 0; WCHAR nm[256];
        for (;; n++) { DWORD l = 256; if (API_FN("advapi32", "RegEnumKeyExW", enum_t)(h, (DWORD)n, nm, &l, nullptr, nullptr, nullptr, nullptr)) break; }
        API_FN("advapi32", "RegCloseKey", close_t)(h);
        return n;
    }
    void del(const char *sub) const { auto ks = k(sub); if (ks.empty()) return; API_FN("advapi32", "RegDeleteKeyExW", delex_t)(root, ks.c_str(), view, 0); }
    void del_tree(const char *sub) const { auto ks = k(sub); if (ks.empty()) return; tt_reg_delete_tree(root, (const char16_t *)ks.c_str(), view); }
};
void gstr(const GUID &g, char *b)
{
    tt_guid_format_a(g, b, 40, true, true);
}
const char *platform(int syskind) { return syskind == SYS_WIN64 ? "win64" : syskind == SYS_WIN32 ? "win32" : syskind == SYS_WIN16 ? "win16" : nullptr; }
/* the automation interfaces of a library: (IID, name, dispinterface?) */
template <class F> void each_oa_interface(ITypeLib *tl, F f)
{
    if (!tt_probe_com_slots(tl, { 3, 4 }, false)) return;
    UINT n = 0;
    { tt::AppCall app; n = tl->GetTypeInfoCount(); }
    for (UINT i = 0; i < n; i++) {
        ITypeInfo *ti = nullptr; TYPEATTR *a = nullptr;
        HRESULT hr;
        { tt::AppCall app; hr = tl->GetTypeInfo(i, &ti); }
        if (hr == TYPE_E_ELEMENTNOTFOUND) break;
        if (hr < 0 || !ti) continue;
        tt::UnwindUndo ti_undo(static_cast<void *>(ti), tlb_com_rel);
        if (tt_probe_com_iface(ti, 20, true)) {
            HRESULT ahr;
            { tt::AppCall app; ahr = ti->GetTypeAttr(&a); }
            if (ahr >= 0 && a) {
                bool ok_a = tt_mem_readable(a, sizeof(TYPEATTR));
                int tk = 0; WORD wf = 0; GUID iid{};
                if (ok_a) { tk = a->typekind; wf = a->wTypeFlags; iid = a->guid; }
                { tt::AppCall app; ti->ReleaseTypeAttr(a); }
                if (ok_a && ((tk == TKIND_INTERFACE && (wf & TYPEFLAG_FOLEAUTOMATION)) || tk == TKIND_DISPATCH)) {
                    BSTR nm = nullptr;
                    HRESULT dhr;
                    { tt::AppCall app; dhr = ti->GetDocumentation(MEMBERID_NIL, &nm, nullptr, nullptr, nullptr); }
                    if (dhr < 0) nm = nullptr;
                    size_t nlen = 0;
                    const WCHAR *safe_nm = (nm && tt_peek_len(nm, &nlen)) ? nm : nullptr;
                    f(iid, const_cast<BSTR>(safe_nm), tk == TKIND_DISPATCH && !(wf & TYPEFLAG_FDUAL));
                    if (nm) tt_SysFreeString(nm);
                }
            }
        }
        ti_undo.end();
        tt::com_release_safe(ti);
    }
}
} // namespace

/* HKCR\TypeLib\{libid}\<maj>.<min> (its help string or name), its FLAGS and HELPDIR subkeys and <lcid>\win32|win64 =
 * path; for every automation interface Interface\{iid} with ProxyStubClsid(32) = the type library marshaller
 * (PSOAInterface; PSDispatch for a dispinterface) and TypeLib = the library and its version */
HRESULT register_typelib(ITypeLib *tl, const WCHAR *path, const WCHAR *helpdir, bool user)
{
    if (!tl || !path || !tt_probe_com_iface(tl, 13, true)) return E_INVALIDARG;
    TLIBATTR *a = nullptr;
    HRESULT hr;
    { tt::AppCall app; hr = tl->GetLibAttr(&a); }
    if (hr < 0 || !a) return hr < 0 ? hr : E_FAIL;
    bool ok_a = tt_mem_readable(a, sizeof(TLIBATTR));
    TLIBATTR attr{};
    if (ok_a) attr = *a;
    { tt::AppCall app; tl->ReleaseTLibAttr(a); }
    if (!ok_a) return E_POINTER;
    const char *plat = platform(attr.syskind);
    if (!plat) return TYPE_E_REGISTRYACCESS;
    Reg r(user);
    char lib[40], ver[16], key[200];
    gstr(attr.guid, lib);
    snprintf(ver, sizeof ver, "%x.%x", attr.wMajorVerNum, attr.wMinorVerNum);
    BSTR name = nullptr, doc = nullptr;
    HRESULT dhr;
    { tt::AppCall app; dhr = tl->GetDocumentation(-1, &name, &doc, nullptr, nullptr); }
    if (dhr < 0) { name = nullptr; doc = nullptr; }
    size_t dlen = 0, nlen = 0;
    const WCHAR *safe_doc = (doc && tt_peek_len(doc, &dlen)) ? doc : nullptr;
    const WCHAR *safe_name = (name && tt_peek_len(name, &nlen)) ? name : nullptr;
    bool ok = true;
    snprintf(key, sizeof key, "TypeLib\\%s\\%s", lib, ver);
    ok &= r.set(key, nullptr, safe_doc && *safe_doc ? safe_doc : safe_name);
    snprintf(key, sizeof key, "TypeLib\\%s\\%s\\FLAGS", lib, ver);
    char fl[16]; snprintf(fl, sizeof fl, "%u", (unsigned)(attr.wLibFlags & ~0x8u /* LIBFLAG_FHASDISKIMAGE */));
    ok &= r.set(key, fl);
    snprintf(key, sizeof key, "TypeLib\\%s\\%s\\HELPDIR", lib, ver);
    std::basic_string<WCHAR> dir;
    if (helpdir) dir = helpdir;
    else {   /* the library's directory */
        dir = path;
        size_t s = dir.find_last_of(u'\\');
        dir.resize(s == std::basic_string<WCHAR>::npos ? 0 : s);
    }
    /* review 110-2 N2: an existing HELPDIR stays unless a help directory is given (Windows) */
    ok &= r.set(key, nullptr, dir.c_str(), !helpdir);
    snprintf(key, sizeof key, "TypeLib\\%s\\%s\\%lx\\%s", lib, ver, (unsigned long)attr.lcid, plat);
    ok &= r.set(key, nullptr, path);
    if (name) tt_SysFreeString(name);
    if (doc) tt_SysFreeString(doc);
    /* Interface is a redirected key: the interfaces go into both registry views, so that a process of the other
     * architecture marshals them too (Windows; the library's own key is shared) */
    for (DWORD view : { 0u, TT_64 ? 0x200u /* KEY_WOW64_32KEY */ : 0x100u /* KEY_WOW64_64KEY */ }) {
        Reg ri(user, view);
        each_oa_interface(tl, [&](const GUID &iid, BSTR nm, bool disp) {
            char g[40], ps[40]; gstr(iid, g); gstr(disp ? CLSID_PSDispatch : CLSID_PSOAInterface, ps);
            snprintf(key, sizeof key, "Interface\\%s", g);
            ok &= ri.set(key, nullptr, nm);
            snprintf(key, sizeof key, "Interface\\%s\\ProxyStubClsid", g); ok &= ri.set(key, ps);
            snprintf(key, sizeof key, "Interface\\%s\\ProxyStubClsid32", g); ok &= ri.set(key, ps);
            snprintf(key, sizeof key, "Interface\\%s\\TypeLib", g);
            ok &= ri.set(key, lib);
            tt::U16 wver(ver);
            ok &= wver.c_str() && ri.set(key, version_w, wver.c_str());
        });
    }
    return ok ? S_OK : TYPE_E_REGISTRYACCESS;
}

static HRESULT unregister_typelib(const GUID *g, WORD ma, WORD mi, LCID lcid, int syskind, bool user)
{
    if (!g) return E_INVALIDARG;
    const char *plat = platform(syskind);
    if (!plat) return E_INVALIDARG;
    if (!tt_mem_readable(g, sizeof(*g))) return TYPE_E_REGISTRYACCESS;
    Reg r(user);
    char lib[40], vkey[120], key[200];
    gstr(*g, lib);
    snprintf(vkey, sizeof vkey, "TypeLib\\%s\\%x.%x", lib, ma, mi);
    if (r.subkeys(vkey) < 0) return TYPE_E_REGISTRYACCESS;
    snprintf(key, sizeof key, "%s\\%lx\\%s", vkey, (unsigned long)lcid, plat);
    std::basic_string<WCHAR> path;
    if (!r.get(key, path)) return TYPE_E_REGISTRYACCESS;
    ITypeLib *tl = nullptr;
    if (tt_load_typelib(path.c_str(), REGKIND_NONE, &tl) >= 0) {   /* its interfaces, where they still name this library */
        for (DWORD view : { 0u, TT_64 ? 0x200u : 0x100u }) {   /* both views, as registered */
            Reg ri(user, view);
            each_oa_interface(tl, [&](const GUID &iid, BSTR, bool) {
                char ig[40], ik[120]; WCHAR v[64];
                gstr(iid, ig);
                snprintf(ik, sizeof ik, "Interface\\%s\\TypeLib", ig);
                tt::U16 wlib(lib);
                if (!wlib.c_str() || !ri.get(ik, v, sizeof v) || !wieq(v, wlib.c_str())) return;
                snprintf(ik, sizeof ik, "Interface\\%s\\ProxyStubClsid", ig); ri.del(ik);
                snprintf(ik, sizeof ik, "Interface\\%s\\ProxyStubClsid32", ig); ri.del(ik);
                snprintf(ik, sizeof ik, "Interface\\%s\\TypeLib", ig); ri.del(ik);
                snprintf(ik, sizeof ik, "Interface\\%s", ig);
                if (!ri.subkeys(ik)) ri.del(ik);
            });
        }
        tl->Release();
    }
    r.del(key);
    snprintf(key, sizeof key, "%s\\%lx", vkey, (unsigned long)lcid);
    if (!r.subkeys(key)) r.del(key);
    /* no LCID left: the version goes (with FLAGS and HELPDIR), then the library key when it is empty */
    int left = r.subkeys(vkey);
    snprintf(key, sizeof key, "%s\\FLAGS", vkey); left -= r.subkeys(key) >= 0;
    snprintf(key, sizeof key, "%s\\HELPDIR", vkey); left -= r.subkeys(key) >= 0;
    if (left <= 0) r.del_tree(vkey);
    snprintf(key, sizeof key, "TypeLib\\%s", lib);
    if (!r.subkeys(key)) r.del(key);
    return S_OK;
}

/* HKCR\TypeLib\{guid}\<maj>.<min>\<lcid>\win32|win64: the version is the major one asked for with that minor, else the
 * highest minor of that major, also one below the minor asked (review 110 R3; 0xFFFF.0xFFFF: the highest of all); the
 * LCID, then its primary language, then 0; this process's platform first, then the other one */
static HRESULT typelib_path(const GUID *g, WORD ma, WORD mi, LCID lcid, const char *plat, BSTR *path)
{
    char lib[40], k[80];
    gstr(*g, lib);
    snprintf(k, sizeof k, "TypeLib\\%s", lib);
    HANDLE hk;
    tt::U16 wk(k);
    if (!wk.c_str() || API_FN("advapi32", "RegOpenKeyExW", open_t)(HKCR, wk.c_str(), 0, 0x20019 /* KEY_READ */, &hk)) return TYPE_E_LIBNOTREGISTERED;
    long best_ma = -1, best_mi = -1;
    std::vector<std::u16string> versions;
    tt_reg_list_keys(hk, versions);
    for (const auto &name : versions) {
        tt::U8 a((const WCHAR *)name.c_str());
        if (!a.c_str()) continue;
        char *e; unsigned long vma = strtoul(a.c_str(), &e, 16), vmi;
        if (*e != '.') continue;
        vmi = strtoul(e + 1, &e, 16);
        if (*e || vma > 0xFFFF || vmi > 0xFFFF) continue;
        if (ma == 0xFFFF && mi == 0xFFFF) {
            if ((long)vma > best_ma || ((long)vma == best_ma && (long)vmi > best_mi)) { best_ma = (long)vma; best_mi = (long)vmi; }
        } else if (vma == ma && vmi >= mi) {
            best_ma = (long)vma;
            if (vmi == mi) { best_mi = (long)vmi; break; }
            if ((long)vmi > best_mi) best_mi = (long)vmi;
        }
    }
    HRESULT hr = TYPE_E_LIBNOTREGISTERED;
    if (best_ma >= 0 && best_mi >= 0) {
        LCID tries[3] = { lcid, lcid & 0x3FF, 0 };
        for (int t = 0; t < 3 && hr != S_OK; t++) {
            if (t && tries[t] == tries[t - 1]) continue;
            char sub[64]; snprintf(sub, sizeof sub, "%lx.%lx\\%lx\\%s", best_ma, best_mi, (unsigned long)tries[t], plat);
            std::basic_string<WCHAR> val;
            bool oom = false;
            tt::U16 wsub(sub);
            if (!wsub.c_str()) { hr = E_OUTOFMEMORY; break; }
            if (reg_get_sz(hk, wsub.c_str(), 2u /* RRF_RT_REG_SZ */, val, &oom) && !val.empty()) {
                BSTR b = tt_SysAllocString(val.c_str());
                if (!b) { hr = E_OUTOFMEMORY; break; }
                if (!tt_poke(path, b)) { tt_SysFreeString(b); hr = E_POINTER; break; }
                hr = S_OK;
            } else if (oom) {
                hr = E_OUTOFMEMORY;
                break;
            }
        }
    }
    API_FN("advapi32", "RegCloseKey", close_t)(hk);
    return hr;
}
struct ActCtxKeyedDataAsmMeta_ {
    void *lpInformation;
    void *lpSectionBase;
    ULONG ulSectionLength;
    void *lpSectionGlobalDataBase;
    ULONG ulSectionGlobalDataLength;
};
struct ActCtxKeyedData_ {
    ULONG cbSize, ulDataFormatVersion;
    void *lpData; ULONG ulLength;
    void *lpSectionGlobalData; ULONG ulSectionGlobalDataLength;
    void *lpSectionBase; ULONG ulSectionTotalLength;
    HANDLE hActCtx;
    ULONG ulAssemblyRosterIndex;
    ULONG ulFlags;
    ActCtxKeyedDataAsmMeta_ AssemblyMetadata;
};
struct ActCtxTlibRedirect_ {
    ULONG size;
    DWORD res;
    ULONG name_len;
    ULONG name_offset;
    WORD langid;
    WORD flags;
    ULONG help_len;
    ULONG help_offset;
    WORD major_version;
    WORD minor_version;
};
static_assert(sizeof(ActCtxKeyedData_) == (TT_64 ? 112 : 64), "ACTCTX_SECTION_KEYED_DATA ABI");
static_assert(sizeof(ActCtxTlibRedirect_) == 32, "tlibredirect_data ABI");

/* S_OK: found in active SxS manifest; S_FALSE: not in ActCtx; negative: version/path failure */
static HRESULT typelib_path_actctx(const GUID *g, WORD ma, WORD mi, BSTR *p)
{
    typedef BOOL (WINAPI *find_guid_t)(DWORD, const void *, ULONG, const void *, void *);
    auto find_guid = API_FN("kernel32", "FindActCtxSectionGuid", find_guid_t);
    if (!find_guid) return S_FALSE;
    ActCtxKeyedData_ kd = {};
    kd.cbSize = sizeof kd;
    if (!find_guid(0, nullptr, 6 /* ACTIVATION_CONTEXT_SECTION_COM_TYPE_LIBRARY_REDIRECTION */, g, &kd))
        return S_FALSE;
    if (!kd.lpData || kd.ulLength < sizeof(ActCtxTlibRedirect_) || !kd.lpSectionBase)
        return TYPE_E_LIBNOTREGISTERED;
    ActCtxTlibRedirect_ rec = {};
    memcpy(&rec, kd.lpData, sizeof rec);
    bool any_ver = (ma == 0xFFFF && mi == 0xFFFF);
    if (!any_ver && (rec.major_version != ma || rec.minor_version < mi))
        return TYPE_E_LIBNOTREGISTERED;
    if (!rec.name_len || (rec.name_len & 1u) ||
        (uint64_t)rec.name_offset + rec.name_len > kd.ulSectionTotalLength)
        return TYPE_E_LIBNOTREGISTERED;
    size_t wlen = rec.name_len / sizeof(WCHAR);
    std::u16string name(wlen, 0);
    memcpy(name.data(), (const BYTE *)kd.lpSectionBase + rec.name_offset, rec.name_len);
    WCHAR full[1024] = {};
    std::basic_string<WCHAR> dyn;
    typedef DWORD (WINAPI *search_t)(const WCHAR *, const WCHAR *, const WCHAR *, DWORD, WCHAR *, WCHAR **);
    auto sp = API_FN("kernel32", "SearchPathW", search_t);
    const WCHAR *use = (const WCHAR *)name.c_str();
    if (sp) {
        DWORD n = sp(nullptr, use, nullptr, 1024, full, nullptr);
        if (n > 0 && n < 1024) {
            use = full;
        } else if (n >= 1024) {
            size_t bytes = 0;
            if (tt::checked_mul((size_t)n + 1, sizeof(WCHAR), &bytes) && tt::try_alloc_probe(bytes)) {
                dyn.resize((size_t)n + 1);
                DWORD n2 = sp(nullptr, use, nullptr, n + 1, dyn.data(), nullptr);
                if (n2 > 0 && n2 <= n) { dyn.resize(n2); use = dyn.c_str(); }
            }
        }
    }
    BSTR res = tt_SysAllocString(use);
    if (!res) return E_OUTOFMEMORY;
    if (!tt_poke(p, res)) { tt_SysFreeString(res); return E_POINTER; }
    return S_OK;
}
static WINAPI HRESULT tt_QueryPathOfRegTypeLib(const GUID *g, WORD ma, WORD mi, LCID l, BSTR *p)
{
    if (!g || !p) return E_INVALIDARG;
    if (!tt_mem_readable(g, sizeof *g) || !tt_mem_writable(p, sizeof *p)) return E_POINTER;
    *p = NULL;
    HRESULT ahr = typelib_path_actctx(g, ma, mi, p);
    if (ahr != S_FALSE) return ahr;
    HRESULT hr = typelib_path(g, ma, mi, l, TT_64 ? "win64" : "win32", p);
    return hr == TYPE_E_LIBNOTREGISTERED ? typelib_path(g, ma, mi, l, TT_64 ? "win32" : "win64", p) : hr;
}
static HRESULT load_reg_typelib(const GUID &g, WORD ma, WORD mi, LCID lcid, ITypeLib **out)
{
    BSTR path = nullptr;
    bool from_actctx = false;
    HRESULT hr = typelib_path_actctx(&g, ma, mi, &path);
    if (hr == S_OK) {
        from_actctx = true;
    } else if (hr == S_FALSE) {
        hr = typelib_path(&g, ma, mi, lcid, TT_64 ? "win64" : "win32", &path);
        if (hr == TYPE_E_LIBNOTREGISTERED)
            hr = typelib_path(&g, ma, mi, lcid, TT_64 ? "win32" : "win64", &path);
    }
    if (hr < 0) return hr;
    hr = tt_load_typelib(path, REGKIND_NONE, out);
    tt_SysFreeString(path);
    if (from_actctx && hr >= 0 && *out && !(ma == 0xFFFF && mi == 0xFFFF)) {
        TLIBATTR *la = nullptr;
        if ((*out)->GetLibAttr(&la) >= 0 && la) {
            bool match = (la->wMajorVerNum == ma && la->wMinorVerNum >= mi);
            (*out)->ReleaseTLibAttr(la);
            if (!match) {
                (*out)->Release();
                *out = nullptr;
                return TYPE_E_LIBNOTREGISTERED;
            }
        }
    }
    return hr;
}

/* ================================================================== exports */
static WINAPI HRESULT tt_LoadTypeLibEx(const WCHAR *f, DWORD kind, ITypeLib **tl) { return tt_load_typelib(f, kind, tl); }
static WINAPI HRESULT tt_LoadTypeLib(const WCHAR *f, ITypeLib **tl) { return tt_load_typelib(f, REGKIND_DEFAULT, tl); }
static WINAPI HRESULT tt_LoadRegTypeLib(const GUID *g, WORD ma, WORD mi, LCID l, ITypeLib **tl)
{
    if (!tl) return E_INVALIDARG;
    if (!tt_mem_writable(tl, sizeof(*tl)) || !tt_poke(tl, (ITypeLib *)nullptr)) return E_POINTER;
    if (!g) return E_INVALIDARG;
    GUID gg{};
    if (!tt_probe_read_guid(g, &gg)) return E_POINTER;
    ITypeLib *res = nullptr;
    HRESULT hr = load_reg_typelib(gg, ma, mi, l, &res);
    if (hr < 0) return hr;
    if (!tt_poke(tl, res)) { if (res) res->Release(); return E_POINTER; }
    return hr;
}
static WINAPI HRESULT tt_RegisterTypeLib(ITypeLib *tl, const WCHAR *path, const WCHAR *help) { return register_typelib(tl, path, help, per_user_registration); }
static WINAPI HRESULT tt_RegisterTypeLibForUser(ITypeLib *tl, WCHAR *path, WCHAR *help) { return register_typelib(tl, path, help, true); }
static WINAPI HRESULT tt_UnRegisterTypeLib(const GUID *g, WORD ma, WORD mi, LCID l, int sk) { return unregister_typelib(g, ma, mi, l, sk, per_user_registration); }
static WINAPI HRESULT tt_UnRegisterTypeLibForUser(const GUID *g, WORD ma, WORD mi, LCID l, int sk) { return unregister_typelib(g, ma, mi, l, sk, true); }
/* RegisterTypeLib and UnRegisterTypeLib then write HKCU\Software\Classes (Vista+, for processes without admin rights) */
static WINAPI void tt_OaEnablePerUserTLibRegistration(void) { per_user_registration = true; }
static WINAPI void tt_ClearCustData(CUSTDATA *c)
{
    CUSTDATA cd{};
    if (!c || !tt_mem_writable(c, sizeof(*c)) || !tt_peek_copy(&cd, c, sizeof(cd))) return;
    if (cd.prgCustData) {
        size_t bytes = 0;
        if (cd.cCustData) {
            if (tt::checked_mul((size_t)cd.cCustData, sizeof(CUSTDATAITEM), &bytes) &&
                tt_mem_writable(cd.prgCustData, bytes)) {
                for (DWORD i = 0; i < cd.cCustData; i++) tt_VariantClear(&cd.prgCustData[i].varValue);
                tt_CoTaskMemFree(cd.prgCustData);
            }
        } else if (tt_mem_readable(cd.prgCustData, 1)) {
            tt_CoTaskMemFree(cd.prgCustData);
        }
    }
    cd.prgCustData = nullptr; cd.cCustData = 0;
    tt_poke_copy(c, &cd, sizeof(cd));
}
static WINAPI HRESULT tt_DispGetIDsOfNames(ITypeInfo *ti, WCHAR **names, UINT n, DISPID *ids)
{
    if (!ti || !tt_probe_com_slots(ti, { 10 })) return E_INVALIDARG;
    tt::AppCall app;
    return ti->GetIDsOfNames(names, n, ids);
}
static WINAPI HRESULT tt_DispInvoke(void *self, ITypeInfo *ti, DISPID id, WORD flags, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *argerr)
{
    if (!ti || !tt_probe_com_slots(ti, { 11 })) return E_INVALIDARG;
    tt::AppCall app;
    return ti->Invoke(self, id, flags, dp, res, ei, argerr);
}
/* argument `pos` (a named argument with that DISPID first, else the positional one) as vt */
static WINAPI TT_NOSP HRESULT tt_DispGetParam(DISPPARAMS *dp, UINT pos, VARTYPE vt, VARIANT *res, UINT *argerr)
{
    if (argerr && !tt_probe_write_obj(argerr)) return E_POINTER;
    DISPPARAMS dpl{};
    if (!dp || !tt_peek_copy(&dpl, dp, sizeof dpl)) return E_INVALIDARG;
    if (dpl.cNamedArgs > dpl.cArgs || (dpl.cArgs && !dpl.rgvarg) || (dpl.cNamedArgs && !dpl.rgdispidNamedArgs)) {
        if (argerr) tt_poke(argerr, 0u);
        return E_INVALIDARG;
    }
    if ((dpl.cArgs && !tt_probe_read_array(dpl.rgvarg, dpl.cArgs, sizeof(VARIANT))) ||
        (dpl.cNamedArgs && !tt_probe_read_array(dpl.rgdispidNamedArgs, dpl.cNamedArgs, sizeof(DISPID)))) {
        if (argerr) tt_poke(argerr, 0u);
        return E_INVALIDARG;
    }
    int idx = -1;
    for (UINT i = 0; i < dpl.cNamedArgs; i++) {
        DISPID nd;
        if (!tt_peek_copy(&nd, &dpl.rgdispidNamedArgs[i], sizeof nd)) {
            if (argerr) tt_poke(argerr, 0u);
            return E_INVALIDARG;
        }
        if (nd == (DISPID)pos) { idx = (int)i; break; }
    }
    if (idx < 0) {
        UINT npos = dpl.cArgs - dpl.cNamedArgs;
        if (pos >= npos) return DISP_E_PARAMNOTFOUND;
        idx = (int)(dpl.cArgs - 1 - pos);
    }
    if (!res) { if (argerr) tt_poke(argerr, 0u); return E_INVALIDARG; }
    if (!tt_probe_write_obj(res)) return E_POINTER;
    VARIANT arg;
    if (!tt_peek_copy(&arg, &dpl.rgvarg[idx], sizeof arg)) {
        if (argerr) tt_poke(argerr, (UINT)idx);
        return E_INVALIDARG;
    }
    HRESULT hr = tt_VariantChangeType(res, &arg, 0, vt);
    if ((hr == DISP_E_TYPEMISMATCH || hr == DISP_E_OVERFLOW || hr == DISP_E_BADVARTYPE) && argerr) tt_poke(argerr, (UINT)idx);
    return hr;
}

/* ------------------------------------------------------------------ CreateStdDispatch */
class StdDispatch final : public IDispatch {
    struct InnerUnk final : tt::IUnknown {
        StdDispatch *self_;
        explicit InnerUnk(StdDispatch *s) : self_(s) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
        {
            GUID g{};
            if (!tt_com_qi_begin(tt_refiid_ptr(iid), out, &g)) return E_POINTER;
            if (g == IID_IUnknown) {
                self_->inner_addref();
                return tt_com_qi_publish_ref(out, static_cast<tt::IUnknown *>(this), static_cast<tt::IUnknown *>(this));
            }
            return self_->inner_qi(g, out);
        }
        ULONG WINAPI TT_NOSP AddRef() override { return self_->inner_addref(); }
        ULONG WINAPI TT_NOSP Release() override { return self_->inner_release(); }
    };
    LONG refs_ = 1;
    tt::IUnknown *outer_ = nullptr;
    InnerUnk inner_{ this };
public:
    void *self; ITypeInfo *ti;
    /* Adopts an already-AddRef'd ITypeInfo (pre-retained by tt_CreateStdDispatch before operator new). */
    StdDispatch(tt::IUnknown *o, void *s, ITypeInfo *owned_t) : outer_(o), self(s), ti(owned_t) {}
    ~StdDispatch() = default;
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *d = static_cast<StdDispatch *>(p);
        if (!d || tt_unwind_ending) return;
        {
            tt::UnwindUndo rearm(d, destroy);
            if (ITypeInfo *t = d->ti) { d->ti = nullptr; tt::com_release_safe(t); }
            rearm.end();
        }
        delete d;
    }
    tt::IUnknown *inner_unknown() { return &inner_; }
    ULONG inner_addref() { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG inner_release()
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }
    HRESULT inner_qi(const GUID &iid, void **out)
    {
        if (!out) return E_POINTER;
        *out = nullptr;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_POINTER;
        if (!outer_ && *piid == IID_IUnknown) { inner_addref(); *out = inner_unknown(); return S_OK; }
        if (*piid == IID_IDispatch_) {
            if (outer_ && !tt::com_outer_slot_ok(outer_, 1)) return E_FAIL;
            AddRef();
            return tt_com_qi_publish_ref(out, static_cast<IDispatch *>(this), static_cast<IDispatch *>(this));
        }
        return E_NOINTERFACE;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (outer_) return tt_com_outer_qi(outer_, tt_refiid_ptr(iid), out);
        GUID g{};
        if (!tt_com_qi_begin(tt_refiid_ptr(iid), out, &g)) return E_POINTER;
        return inner_qi(g, out);
    }
    ULONG WINAPI TT_NOSP AddRef() override
    {
        if (outer_) {
            if (!tt::com_outer_slot_ok(outer_, 1)) return 0;
            tt::AppCall app;
            return outer_->AddRef();
        }
        return inner_addref();
    }
    ULONG WINAPI TT_NOSP Release() override
    {
        if (outer_) {
            if (!tt::com_outer_slot_ok(outer_, 2)) return 0;
            tt::AppCall app;
            return outer_->Release();
        }
        return inner_release();
    }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { if (!n) return E_INVALIDARG; *n = 1; return S_OK; }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID, ITypeInfo **out) override
    {
        if (!out) return E_INVALIDARG;
        if (!tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        *out = nullptr;
        if (i) return DISP_E_BADINDEX;
        ITypeInfo *t = ti;
        { tt::AppCall app; t->AddRef(); }
        if (!tt_probe_poke_copy(out, &t, sizeof(t))) { tt::com_release_safe(t); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI GetIDsOfNames(const GUID &iid, WCHAR **names, UINT n, LCID, DISPID *ids) override
    {
        static const GUID null_iid{};
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID)) || !(*piid == null_iid)) return DISP_E_UNKNOWNINTERFACE;
        tt::AppCall app;
        return ti->GetIDsOfNames(names, n, ids);
    }
    HRESULT WINAPI Invoke(DISPID id, const GUID &iid, LCID, WORD flags, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *argerr) override
    {
        static const GUID null_iid{};
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID)) || !(*piid == null_iid)) return DISP_E_UNKNOWNINTERFACE;
        tt::AppCall app;
        return ti->Invoke(self, id, flags, dp, res, ei, argerr);
    }
};
/* *out: the object's own (inner) IUnknown; its IDispatch calls ptinfo->Invoke on pvThis */
static WINAPI HRESULT tt_CreateStdDispatch(tt::IUnknown *outer, void *self, ITypeInfo *ti, tt::IUnknown **out)
{
    if (!self || !ti || !out || !tt_probe_com_slots(ti, { 10, 11 }) || (outer && !tt_probe_com_iface(outer, 3, true)) || !tt_mem_writable(out, sizeof(*out))) return E_INVALIDARG;   /* *out is left alone */
    *out = nullptr;
    tt::CallRefs refs;
    { tt::AppCall app; ti->AddRef(); }
    refs.hold(ti, [](void *p) { tt::com_release_safe(static_cast<ITypeInfo *>(p)); });
    StdDispatch *d = new (std::nothrow) StdDispatch(outer, self, ti);
    if (!d) return E_OUTOFMEMORY;
    refs.give(ti);
    /* Win11 always returns the separate inner IUnknown (distinct from IDispatch), even when outer == NULL. */
    if (!tt_poke(out, d->inner_unknown())) { d->inner_release(); return E_POINTER; }
    return S_OK;
}

/* ---- Automation typelib proxy/stub factory (CLSID_PSOAInterface / CLSID_PSDispatch) ---- */
extern "C" uintptr_t WINAPI tt_orpc_invoke(void *fn, const void *slots, size_t n); /* src/orpc.cpp */

namespace tt_oleaut_psoa {
struct RPCOLEMESSAGE_oa {
    void *reserved1;
    ULONG dataRepresentation;
    void *Buffer;
    ULONG cbBuffer;
    ULONG iMethod;
    void *reserved2[5];
    ULONG rpcFlags;
};
static_assert(sizeof(RPCOLEMESSAGE_oa) == (TT_64 ? 80 : 44), "RPCOLEMESSAGE ABI");

struct IRpcChannelBuffer_oa : tt::IUnknown {
    virtual HRESULT WINAPI GetBuffer(RPCOLEMESSAGE_oa *msg, const GUID &iid) = 0;
    virtual HRESULT WINAPI SendReceive(RPCOLEMESSAGE_oa *msg, ULONG *status) = 0;
    virtual HRESULT WINAPI FreeBuffer(RPCOLEMESSAGE_oa *msg) = 0;
    virtual HRESULT WINAPI GetDestCtx(DWORD *ctx, void **pv) = 0;
    virtual HRESULT WINAPI IsConnected() = 0;
};
struct IRpcProxyBuffer_oa : tt::IUnknown {
    virtual HRESULT WINAPI Connect(tt::IUnknown *channel) = 0;
    virtual void WINAPI Disconnect() = 0;
};
struct IRpcStubBuffer_oa : tt::IUnknown {
    virtual HRESULT WINAPI Connect(tt::IUnknown *server) = 0;
    virtual void WINAPI Disconnect() = 0;
    virtual HRESULT WINAPI Invoke(void *msg, tt::IUnknown *channel) = 0;
    virtual IRpcStubBuffer_oa *WINAPI IsIIDSupported(const GUID &iid) = 0;
    virtual ULONG WINAPI CountRefs() = 0;
    virtual HRESULT WINAPI DebugServerQueryInterface(void **ppv) = 0;
    virtual void WINAPI DebugServerRelease(void *pv) = 0;
};
struct IPSFactoryBuffer_oa : tt::IUnknown {
    virtual HRESULT WINAPI CreateProxy(tt::IUnknown *outer, const GUID &iid, void **proxy, void **ppv) = 0;
    virtual HRESULT WINAPI CreateStub(const GUID &iid, tt::IUnknown *server, void **stub) = 0;
};
struct IStream_oa : tt::IUnknown {
    virtual HRESULT WINAPI Read(void *pv, ULONG cb, ULONG *pcbRead) = 0;
    virtual HRESULT WINAPI Write(const void *pv, ULONG cb, ULONG *pcbWritten) = 0;
    virtual HRESULT WINAPI Seek(int64_t move, DWORD origin, uint64_t *newPos) = 0;
};
} // namespace tt_oleaut_psoa

extern "C" char tt_psoa_thunks[];
#if TT_64
asm(".text\n.p2align 4\n.globl tt_psoa_thunks\ntt_psoa_thunks:\n"
    ".set i, 0\n.rept 1024\n.p2align 4\nmovl $i, %eax\njmp tt_psoa_proxy_entry\n.set i, i+1\n.endr\n"
    ".p2align 4\ntt_psoa_proxy_entry:\n"
    "movq %rcx, 8(%rsp)\nmovq %rdx, 16(%rsp)\nmovq %r8, 24(%rsp)\nmovq %r9, 32(%rsp)\n"
    "pushq %rbp\nmovq %rsp, %rbp\nsubq $64, %rsp\nandq $-16, %rsp\n"
    "movq %xmm0, -32(%rbp)\nmovq %xmm1, -24(%rbp)\nmovq %xmm2, -16(%rbp)\nmovq %xmm3, -8(%rbp)\n"
    "movl %eax, %ecx\nleaq 16(%rbp), %rdx\nleaq -32(%rbp), %r8\n"
    "call tt_psoa_proxy_call\nleave\nret\n");
#else
asm(".text\n.p2align 4\n.globl tt_psoa_thunks\ntt_psoa_thunks:\n"
    ".set i, 0\n.rept 1024\n.p2align 4\nmovl $i, %eax\njmp tt_psoa_proxy_entry\n.set i, i+1\n.endr\n"
    ".p2align 4\ntt_psoa_proxy_entry:\n"
    "pushl %ebp\nmovl %esp, %ebp\nsubl $8, %esp\nandl $-16, %esp\nsubl $4, %esp\n"
    "leal -4(%ebp), %ecx\npushl %ecx\nleal 8(%ebp), %ecx\npushl %ecx\npushl %eax\n"
    "call tt_psoa_proxy_call32\naddl $12, %esp\n"
    "movl -4(%ebp), %ecx\nleave\npopl %edx\naddl %ecx, %esp\njmp *%edx\n");
#endif

namespace {
using namespace tt_oleaut_psoa;
TT_GUID(IID_IPSFactoryBuffer_oa, 0xD5F569D0, 0x593B, 0x101A, 0xB5, 0x69, 0x08, 0x00, 0x2B, 0x2D, 0xBF, 0x7A);
TT_GUID(IID_IRpcProxyBuffer_oa,  0xD5F56A34, 0x593B, 0x101A, 0xB5, 0x69, 0x08, 0x00, 0x2B, 0x2D, 0xBF, 0x7A);
TT_GUID(IID_IRpcStubBuffer_oa,   0xD5F56AFC, 0x593B, 0x101A, 0xB5, 0x69, 0x08, 0x00, 0x2B, 0x2D, 0xBF, 0x7A);
TT_GUID(IID_IRpcChannelBuffer_oa,0xD5F56B60, 0x593B, 0x101A, 0xB5, 0x69, 0x08, 0x00, 0x2B, 0x2D, 0xBF, 0x7A);
constexpr HRESULT RPC_E_DISCONNECTED_OA = (HRESULT)0x80010108;
constexpr HRESULT RPC_E_SERVERFAULT_OA  = (HRESULT)0x80010105;
constexpr HRESULT E_UNEXPECTED_OA       = (HRESULT)0x8000FFFF;

struct PsoaParam {
    VARTYPE vt = VT_EMPTY;
    bool is_ptr = false;
    bool is_in = false;
    bool is_out = false;
    bool is_retval = false;
    GUID iface_iid{};
};
struct PsoaMethod {
    uint32_t slot = 0;
    uint32_t stack_pop = sizeof(void *);
    VARTYPE ret_vt = VT_HRESULT;
    std::vector<PsoaParam> params;
};
struct PsoaIfaceInfo {
    GUID iid{};
    bool is_dispatch_based = false;
    uint32_t nmethods = 3;
    std::vector<PsoaMethod> methods;
};

static uint32_t psoa_vt_stack_bytes(VARTYPE vt, bool is_ptr)
{
    if (is_ptr) return (uint32_t)sizeof(void *);
    if (TT_64) return 8u; /* x64 passes >8B structs (VARIANT/DECIMAL) by pointer in an 8-byte slot */
    switch (vt) {
    case VT_I8: case VT_UI8: case VT_R8: case VT_DATE: case VT_CY: return 8u;
    case VT_VARIANT: case VT_DECIMAL: return 16u;
    default: return 4u;
    }
}

static size_t psoa_vt_pointee_size(VARTYPE vt)
{
    switch (vt) {
    case VT_I1: case VT_UI1: return 1;
    case VT_I2: case VT_UI2: case VT_BOOL: return 2;
    case VT_I4: case VT_UI4: case VT_INT: case VT_UINT: case VT_ERROR: case VT_HRESULT: case VT_R4: return 4;
    case VT_I8: case VT_UI8: case VT_R8: case VT_DATE: case VT_CY: return 8;
    case VT_BSTR: case VT_UNKNOWN: case VT_DISPATCH: case VT_LPSTR: case VT_LPWSTR: return sizeof(void *);
    case VT_VARIANT: return sizeof(VARIANT);
    case VT_DECIMAL: return sizeof(DECIMAL_);
    default: return (vt & VT_ARRAY) ? sizeof(void *) : sizeof(void *);
    }
}

static void psoa_safe_release(void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); }

static HRESULT psoa_load_typeinfo_by_iid(const GUID &iid, ITypeInfo **ti_out)
{
    *ti_out = nullptr;
    if (iid == IID_IUnknown || iid == IID_IDispatch_) return S_OK;
    char ig[40], key[96];
    gstr(iid, ig);
    snprintf(key, sizeof key, "Interface\\%s\\TypeLib", ig);
    HANDLE hk = nullptr;
    auto open_k = API_FN("advapi32", "RegOpenKeyExW", open_t);
    tt::U16 key_w(key);
    if (open_k(HKCR, key_w.c_str(), 0, 0x20019 /* KEY_READ */, &hk) &&
        open_k(HKCR, key_w.c_str(), 0, 0x20019u | (TT_64 ? 0x200u /* KEY_WOW64_32KEY */ : 0x100u /* KEY_WOW64_64KEY */), &hk))
        return TYPE_E_LIBNOTREGISTERED;
    WCHAR lib_w[64] = {}, ver_w[32] = {};
    DWORD nlib = sizeof lib_w, nver = sizeof ver_w;
    bool have_lib = !API_FN("advapi32", "RegGetValueW", getv_t)(hk, nullptr, nullptr, 2, nullptr, lib_w, &nlib) && lib_w[0];
    bool have_ver = !API_FN("advapi32", "RegGetValueW", getv_t)(hk, nullptr, tt::U16("Version").c_str(), 2, nullptr, ver_w, &nver) && ver_w[0];
    API_FN("advapi32", "RegCloseKey", close_t)(hk);
    GUID lib_id{};
    if (!have_lib || !tt_guid_parse_w(lib_w, &lib_id, TT_GUID_BRACED_ONLY)) return TYPE_E_LIBNOTREGISTERED;
    WORD ma = 0xFFFF, mi = 0xFFFF;
    if (have_ver) {
        char va[32]; tt_utf16_to_utf8(ver_w, -1, va, sizeof va);
        char *e = nullptr;
        unsigned long vma = strtoul(va, &e, 16);
        if (e && *e == '.') {
            unsigned long vmi = strtoul(e + 1, &e, 16);
            if (e && !*e && vma <= 0xFFFF && vmi <= 0xFFFF) { ma = (WORD)vma; mi = (WORD)vmi; }
        }
    }
    ITypeLib *tl = nullptr;
    HRESULT hr = load_reg_typelib(lib_id, ma, mi, 0, &tl);
    if (hr < 0 || !tl) return hr < 0 ? hr : TYPE_E_LIBNOTREGISTERED;
    tt::CallRefs refs;
    refs.hold(tl, psoa_safe_release);
    if (!tt_probe_com_slots(tl, { 6 }, false)) return E_FAIL;
    ITypeInfo *ti = nullptr;
    GUID giid = iid;
    { tt::AppCall app; hr = tl->GetTypeInfoOfGuid(giid, &ti); }
    if (hr < 0 || !ti) return hr < 0 ? hr : TYPE_E_ELEMENTNOTFOUND;
    refs.hold(ti, psoa_safe_release);
    refs.undo(tl);
    refs.give(ti);
    *ti_out = ti;
    return S_OK;
}

struct PsoaTdFrame {
    const TYPEDESC *td_ptr;
    const ITypeInfo *ti;
    HREFTYPE href;
    const PsoaTdFrame *prev;
};

static bool psoa_td_seen(const PsoaTdFrame *f, const TYPEDESC *td_ptr, const ITypeInfo *ti, HREFTYPE href)
{
    for (; f; f = f->prev) {
        if (td_ptr && f->td_ptr == td_ptr) return true;
        if (ti && f->ti == ti && f->href == href) return true;
    }
    return false;
}

static void psoa_resolve_tdesc(ITypeInfo *ti, const TYPEDESC &td, PsoaParam &out, const PsoaTdFrame *seen = nullptr)
{
    if (tt_stack_ends(65536)) { out.vt = VT_I4; return; }
    if (td.vt == VT_PTR && td.lptdesc) {
        if (psoa_td_seen(seen, td.lptdesc, nullptr, 0)) { out.vt = VT_I4; return; }
        PsoaTdFrame next{ td.lptdesc, nullptr, 0, seen };
        TYPEDESC sub{};
        if (!tt_peek_copy(&sub, td.lptdesc, sizeof(sub))) { out.vt = VT_I4; return; }
        if (!out.is_ptr) {
            /* Single pointer level: check if pointee is an interface (USERDEFINED/DISPATCH/UNKNOWN) */
            if (sub.vt == VT_USERDEFINED && ti && tt_probe_com_slots(ti, { 14 }, false)) {
                if (psoa_td_seen(&next, nullptr, ti, sub.hreftype)) { out.vt = VT_I4; return; }
                ITypeInfo *rti = nullptr;
                HRESULT hr;
                { tt::AppCall app; hr = ti->GetRefTypeInfo(sub.hreftype, &rti); }
                if (hr >= 0 && rti) {
                    tt::CallRefs refs;
                    refs.hold(rti, psoa_safe_release);
                    TYPEATTR *rta = nullptr;
                    if (tt_probe_com_slots(rti, { 3 }, false)) {
                        { tt::AppCall app; hr = rti->GetTypeAttr(&rta); }
                    } else {
                        hr = E_FAIL;
                    }
                    if (hr >= 0 && rta) {
                        TYPEATTR ta_copy{};
                        bool ta_ok = tt_peek_copy(&ta_copy, rta, sizeof(ta_copy));
                        if (tt_probe_com_slots(rti, { 19 }, false)) { tt::AppCall app; rti->ReleaseTypeAttr(rta); }
                        if (ta_ok) {
                            if (ta_copy.typekind == TKIND_INTERFACE || ta_copy.typekind == TKIND_DISPATCH) {
                                out.vt = (ta_copy.typekind == TKIND_DISPATCH && !(ta_copy.wTypeFlags & TYPEFLAG_FDUAL)) ? VT_DISPATCH : VT_UNKNOWN;
                                out.iface_iid = ta_copy.guid;
                                return;
                            }
                            if (ta_copy.typekind == TKIND_ENUM) {
                                out.is_ptr = true; out.vt = VT_I4;
                                return;
                            }
                            if (ta_copy.typekind == TKIND_ALIAS) {
                                PsoaTdFrame af{ nullptr, ti, sub.hreftype, &next };
                                out.is_ptr = true;
                                psoa_resolve_tdesc(rti, ta_copy.tdescAlias, out, &af);
                                return;
                            }
                        }
                    }
                }
            }
            out.is_ptr = true;
            psoa_resolve_tdesc(ti, sub, out, &next);
            return;
        }
        /* Pointer to interface pointer (e.g. IFoo** [out]) */
        PsoaParam inner{};
        psoa_resolve_tdesc(ti, sub, inner, &next);
        out.vt = inner.vt;
        out.iface_iid = inner.iface_iid;
        return;
    }
    if (td.vt == VT_SAFEARRAY && td.lptdesc) {
        if (psoa_td_seen(seen, td.lptdesc, nullptr, 0)) { out.vt = VT_I4; return; }
        PsoaTdFrame next{ td.lptdesc, nullptr, 0, seen };
        TYPEDESC sub{};
        if (!tt_peek_copy(&sub, td.lptdesc, sizeof(sub))) { out.vt = VT_I4; return; }
        PsoaParam elem{};
        psoa_resolve_tdesc(ti, sub, elem, &next);
        out.vt = (VARTYPE)(VT_ARRAY | (elem.vt & 0x0FFFu));
        return;
    }
    if (td.vt == VT_USERDEFINED && ti && tt_probe_com_slots(ti, { 14 }, false)) {
        if (psoa_td_seen(seen, nullptr, ti, td.hreftype)) { out.vt = VT_I4; return; }
        ITypeInfo *rti = nullptr;
        HRESULT hr;
        { tt::AppCall app; hr = ti->GetRefTypeInfo(td.hreftype, &rti); }
        if (hr >= 0 && rti) {
            tt::CallRefs refs;
            refs.hold(rti, psoa_safe_release);
            TYPEATTR *rta = nullptr;
            if (tt_probe_com_slots(rti, { 3 }, false)) {
                { tt::AppCall app; hr = rti->GetTypeAttr(&rta); }
            } else {
                hr = E_FAIL;
            }
            if (hr >= 0 && rta) {
                TYPEATTR ta_copy{};
                bool ta_ok = tt_peek_copy(&ta_copy, rta, sizeof(ta_copy));
                if (tt_probe_com_slots(rti, { 19 }, false)) { tt::AppCall app; rti->ReleaseTypeAttr(rta); }
                if (ta_ok) {
                    if (ta_copy.typekind == TKIND_ENUM) out.vt = VT_I4;
                    else if (ta_copy.typekind == TKIND_ALIAS) {
                        PsoaTdFrame af{ nullptr, ti, td.hreftype, seen };
                        psoa_resolve_tdesc(rti, ta_copy.tdescAlias, out, &af);
                        return;
                    } else if (ta_copy.typekind == TKIND_INTERFACE || ta_copy.typekind == TKIND_DISPATCH) {
                        out.vt = (ta_copy.typekind == TKIND_DISPATCH) ? VT_DISPATCH : VT_UNKNOWN;
                        out.iface_iid = ta_copy.guid;
                    } else {
                        out.vt = VT_I4;
                    }
                }
            }
        }
        return;
    }
    out.vt = td.vt;
}

struct PsoaIfaceFrame {
    const ITypeInfo *ti;
    int kind;
    GUID guid;
    const PsoaIfaceFrame *prev;
};

static HRESULT psoa_collect_iface(ITypeInfo *ti, PsoaIfaceInfo &info, const PsoaIfaceFrame *seen = nullptr)
{
    if (!ti || tt_stack_ends(65536)) return S_OK;
    for (const PsoaIfaceFrame *f = seen; f; f = f->prev) if (f->ti == ti) return S_OK;
    if (!tt_probe_com_slots(ti, { 3 }, false)) return E_FAIL;
    TYPEATTR *ta = nullptr;
    HRESULT hr;
    { tt::AppCall app; hr = ti->GetTypeAttr(&ta); }
    if (hr < 0 || !ta) return hr < 0 ? hr : E_FAIL;
    TYPEATTR ta_copy{};
    bool ta_ok = tt_peek_copy(&ta_copy, ta, sizeof(ta_copy));
    if (tt_probe_com_slots(ti, { 19 }, false)) { tt::AppCall app; ti->ReleaseTypeAttr(ta); }
    if (!ta_ok) return E_FAIL;
    if (ta_copy.guid != GUID{}) {
        for (const PsoaIfaceFrame *f = seen; f; f = f->prev)
            if (f->kind == ta_copy.typekind && f->guid == ta_copy.guid) return S_OK;
    }
    PsoaIfaceFrame frame{ ti, ta_copy.typekind, ta_copy.guid, seen };
    if (ta_copy.guid == IID_IUnknown) return S_OK;
    if (ta_copy.guid == IID_IDispatch_) {
        info.is_dispatch_based = true;
        if (info.nmethods < 7) info.nmethods = 7;
        return S_OK;
    }
    if (ta_copy.typekind == TKIND_DISPATCH && (ta_copy.wTypeFlags & TYPEFLAG_FDUAL)) {
        HREFTYPE href = 0;
        hr = E_FAIL;
        if (tt_probe_com_slots(ti, { 8 }, false)) { tt::AppCall app; hr = ti->GetRefTypeOfImplType((UINT)-1, &href); }
        if (hr >= 0 && tt_probe_com_slots(ti, { 14 }, false)) {
            ITypeInfo *iti = nullptr;
            { tt::AppCall app; hr = ti->GetRefTypeInfo(href, &iti); }
            if (hr >= 0 && iti) {
                tt::CallRefs refs;
                refs.hold(iti, psoa_safe_release);
                return psoa_collect_iface(iti, info, &frame);
            }
        }
        info.is_dispatch_based = true;
        if (info.nmethods < 7) info.nmethods = 7;
        return S_OK;
    }
    if (ta_copy.typekind == TKIND_DISPATCH) {
        info.is_dispatch_based = true;
        if (info.nmethods < 7) info.nmethods = 7;
        return S_OK;
    }
    WORD cImpl = ta_copy.cImplTypes;
    WORD cFuncs = ta_copy.cFuncs;
    WORD vft_slots = (WORD)(ta_copy.cbSizeVft / sizeof(void *));
    if (vft_slots > info.nmethods) info.nmethods = vft_slots;

    tt::CallRefs refs;
    for (WORD b = 0; b < cImpl; b++) {
        if (!tt_probe_com_slots(ti, { 8 }, false)) break;
        HREFTYPE href = 0;
        { tt::AppCall app; hr = ti->GetRefTypeOfImplType(b, &href); }
        if (hr >= 0 && tt_probe_com_slots(ti, { 14 }, false)) {
            ITypeInfo *bti = nullptr;
            { tt::AppCall app; hr = ti->GetRefTypeInfo(href, &bti); }
            if (hr >= 0 && bti) {
                refs.hold(bti, psoa_safe_release);
                psoa_collect_iface(bti, info, &frame);
                refs.undo(bti);
            }
        }
    }
    struct PsoaFdGuard { ITypeInfo *ti; FUNCDESC *fd; };
    auto rel_fd = [](void *x) {
        auto *g = static_cast<PsoaFdGuard *>(x);
        ITypeInfo *gti = g->ti;
        FUNCDESC *gfd = g->fd;
        delete g;
        if (gti && gfd && tt_probe_com_slots(gti, { 20 }, false)) {
            tt::AppCall app; gti->ReleaseFuncDesc(gfd);
        }
    };
    for (WORD i = 0; i < cFuncs; i++) {
        if (!tt_probe_com_slots(ti, { 5 }, false)) break;
        FUNCDESC *fd = nullptr;
        { tt::AppCall app; hr = ti->GetFuncDesc(i, &fd); }
        if (hr < 0 || !fd) continue;
        auto *fg = new (std::nothrow) PsoaFdGuard{ ti, fd };
        if (!fg) {
            if (tt_probe_com_slots(ti, { 20 }, false)) { tt::AppCall app; ti->ReleaseFuncDesc(fd); }
            return E_OUTOFMEMORY;
        }
        refs.hold(fg, rel_fd);
        FUNCDESC fd_copy{};
        if (tt_peek_copy(&fd_copy, fd, sizeof(fd_copy)) && fd_copy.oVft >= (SHORT)(3 * sizeof(void *)) && fd_copy.cParams >= 0) {
            uint32_t slot = (uint32_t)fd_copy.oVft / (uint32_t)sizeof(void *);
            size_t pbytes = 0;
            bool params_ok = (fd_copy.cParams == 0) ||
                (fd_copy.lprgelemdescParam && tt::checked_mul((size_t)fd_copy.cParams, sizeof(ELEMDESC), &pbytes) &&
                 tt_mem_readable(fd_copy.lprgelemdescParam, pbytes));
            if (params_ok && slot < 1024 && slot >= (info.is_dispatch_based ? 7u : 3u)) {
                tt::BoxVec<PsoaParam> params;
                if (!params.v) return E_OUTOFMEMORY;
                uint32_t stack_pop = (uint32_t)sizeof(void *);
                bool elem_ok = true;
                for (SHORT p = 0; p < fd_copy.cParams; p++) {
                    ELEMDESC ed{};
                    if (!tt_peek_copy(&ed, fd_copy.lprgelemdescParam + p, sizeof(ed))) { elem_ok = false; break; }
                    PsoaParam pp{};
                    USHORT pf = ed.paramdesc.wParamFlags;
                    psoa_resolve_tdesc(ti, ed.tdesc, pp);
                    pp.is_in = (pf & PARAMFLAG_FIN) != 0;
                    pp.is_out = (pf & PARAMFLAG_FOUT) != 0;
                    pp.is_retval = (pf & PARAMFLAG_FRETVAL) != 0;
                    if (!pp.is_in && !pp.is_out) pp.is_in = true;
                    stack_pop += psoa_vt_stack_bytes(pp.vt, pp.is_ptr);
                    params.v->push_back(pp);
                }
                if (elem_ok) {
                    PsoaMethod pm{};
                    pm.slot = slot;
                    pm.ret_vt = fd_copy.elemdescFunc.tdesc.vt;
                    pm.stack_pop = stack_pop;
                    pm.params = std::move(*params.v);
                    if (slot + 1 > info.nmethods) info.nmethods = slot + 1;
                    bool dup = false;
                    for (auto &ex : info.methods) if (ex.slot == slot) { ex = std::move(pm); dup = true; break; }
                    if (!dup) info.methods.push_back(std::move(pm));
                }
            }
        }
        refs.undo(fg);
    }
    return S_OK;
}

static HRESULT psoa_build_info(const GUID &iid, PsoaIfaceInfo &info)
{
    info = PsoaIfaceInfo{};
    info.iid = iid;
    if (iid == IID_IUnknown) { info.nmethods = 3; return S_OK; }
    if (iid == IID_IDispatch_) { info.is_dispatch_based = true; info.nmethods = 7; return S_OK; }
    ITypeInfo *ti = nullptr;
    HRESULT hr = psoa_load_typeinfo_by_iid(iid, &ti);
    if (hr < 0) return hr;
    if (ti) {
        tt::CallRefs refs;
        refs.hold(ti, psoa_safe_release);
        hr = psoa_collect_iface(ti, info);
    }
    return hr;
}

/* ---- Compact binary serializer/deserializer for PSOAInterface / PSDispatch over IRpcChannelBuffer ---- */
struct PsoaWr {
    tt::TryBuf buf;
    bool ok = true;
    void bytes(const void *p, size_t n) { if (ok && n && !buf.append(p, n)) ok = false; }
    void align(size_t a)
    {
        if (!ok || a <= 1) return;
        size_t rem = buf.size() & (a - 1);
        if (rem) {
            uint8_t z[8] = {};
            bytes(z, a - rem);
        }
    }
    void u8(uint8_t v) { bytes(&v, 1); }
    void u16(uint16_t v) { bytes(&v, 2); }
    void u32(uint32_t v) { bytes(&v, 4); }
    void u64(uint64_t v) { bytes(&v, 8); }
    void guid(const GUID &g) { bytes(&g, sizeof g); }
    void bstr(BSTR s)
    {
        if (!s) { u8(0); return; }
        UINT blen = tt_SysStringByteLen(s);
        u8(1); u32(blen);
        if (blen) bytes(s, blen);
    }
    void wstr(const WCHAR *s)
    {
        if (!s) { u8(0); return; }
        size_t n = 0, nb = 0;
        if (!tt_peek_len(s, &n) || n > UINT32_MAX / 2u || !tt::checked_mul(n, sizeof(WCHAR), &nb)) { ok = false; return; }
        u8(1); u32((uint32_t)n);
        if (n) {
            std::unique_ptr<WCHAR[]> tmp(new (std::nothrow) WCHAR[n]);
            if (!tmp || !tt_peek_copy(tmp.get(), s, nb)) { ok = false; return; }
            bytes(tmp.get(), nb);
        }
    }
    void iface(tt::IUnknown *unk, const GUID &iid)
    {
        if (!unk) { u32(0); return; }
        typedef HRESULT (WINAPI *csoh_t)(void *, BOOL, IStream_oa **);
        typedef HRESULT (WINAPI *cmi_t)(IStream_oa *, const GUID &, tt::IUnknown *, DWORD, void *, DWORD);
        typedef HRESULT (WINAPI *ghfs_t)(IStream_oa *, void **);
        auto csoh = API_FN("ole32", "CreateStreamOnHGlobal", csoh_t);
        auto cmi = API_FN("ole32", "CoMarshalInterface", cmi_t);
        auto ghfs = API_FN("ole32", "GetHGlobalFromStream", ghfs_t);
        if (!csoh || !cmi || !ghfs) { ok = false; return; }
        IStream_oa *stm = nullptr;
        HRESULT hr = csoh(nullptr, TRUE, &stm);
        if (hr < 0 || !stm) { ok = false; return; }
        tt::CallRefs refs;
        refs.hold(stm);
        GUID giid = iid;
        { tt::AppCall app; hr = cmi(stm, giid, unk, 3 /* MSHCTX_INPROC */, nullptr, 0 /* MSHLFLAGS_NORMAL */); }
        if (hr < 0) { ok = false; return; }
        void *hg = nullptr;
        if (ghfs(stm, &hg) < 0 || !hg) { ok = false; return; }
        SIZE_T sz = tt_GlobalSize(hg);
        void *p = tt_GlobalLock(hg);
        if (!p || sz > UINT32_MAX) { if (p) tt_GlobalUnlock(hg); ok = false; return; }
        u32((uint32_t)sz);
        bytes(p, (size_t)sz);
        tt_GlobalUnlock(hg);
    }
    struct SerFrame { const void *ptr; const SerFrame *prev; };
    static bool ser_seen(const SerFrame *f, const void *p)
    {
        for (; f; f = f->prev) if (f->ptr == p) return true;
        return false;
    }
    void safearray(SAFEARRAY *sa, const SerFrame *seen = nullptr)
    {
        if (!sa) { u8(0); return; }
        if (ser_seen(seen, sa) || tt_stack_ends(65536)) { ok = false; return; }
        SerFrame frame{ sa, seen };
        SAFEARRAY hdr{};
        if (!tt_peek_copy(&hdr, sa, sizeof hdr)) { ok = false; return; }
        USHORT dims = hdr.cDims;
        USHORT feat = hdr.fFeatures;
        ULONG cb = hdr.cbElements;
        void *pv = hdr.pvData;
        if (!dims || dims > 64) { ok = false; return; }
        SAFEARRAYBOUND bounds[64];
        if (!tt_peek_copy(bounds, &sa->rgsabound[0], (size_t)dims * sizeof(SAFEARRAYBOUND))) { ok = false; return; }
        typedef HRESULT (WINAPI *sagvt_t)(SAFEARRAY *, VARTYPE *);
        VARTYPE elem_vt = VT_UI1;
        auto sagvt = API_FN("oleaut32", "SafeArrayGetVartype", sagvt_t);
        if (sagvt) sagvt(sa, &elem_vt);
        u8(1); u16(dims); u16(feat); u16(elem_vt); u32(cb);
        size_t total = 1;
        for (USHORT d = 0; d < dims; d++) {
            u32(bounds[d].cElements);
            u32((uint32_t)bounds[d].lLbound);
            if (!tt::checked_mul(total, (size_t)bounds[d].cElements, &total)) { ok = false; return; }
        }
        size_t data_bytes = 0;
        if (!tt::checked_mul(total, (size_t)cb, &data_bytes)) { ok = false; return; }
        if (!data_bytes) return;
        if (!pv || !tt_mem_readable(pv, data_bytes)) { ok = false; return; }
        if (feat & FADF_BSTR) {
            if (cb < sizeof(BSTR)) { ok = false; return; }
            const auto *arr = static_cast<const BSTR *>(pv);
            for (size_t i = 0; i < total && ok; i++) {
                BSTR el = nullptr;
                if (!tt_peek_copy(&el, arr + i, sizeof el)) { ok = false; return; }
                bstr(el);
            }
        } else if (feat & FADF_VARIANT) {
            if (cb < sizeof(VARIANT)) { ok = false; return; }
            const auto *arr = static_cast<const VARIANT *>(pv);
            for (size_t i = 0; i < total && ok; i++) {
                VARIANT el{};
                if (!tt_peek_copy(&el, arr + i, sizeof el)) { ok = false; return; }
                variant(el, &frame);
            }
        } else if (feat & (FADF_UNKNOWN | FADF_DISPATCH)) {
            if (cb < sizeof(tt::IUnknown *)) { ok = false; return; }
            auto *const *arr = static_cast<tt::IUnknown *const *>(pv);
            GUID giid = (feat & FADF_DISPATCH) ? IID_IDispatch_ : IID_IUnknown;
            for (size_t i = 0; i < total && ok; i++) {
                tt::IUnknown *el = nullptr;
                if (!tt_peek_copy(&el, arr + i, sizeof el)) { ok = false; return; }
                iface(el, giid);
            }
        } else {
            uint8_t chunk[4096];
            const auto *p = static_cast<const uint8_t *>(pv);
            for (size_t off = 0; off < data_bytes && ok; ) {
                size_t take = std::min(sizeof(chunk), data_bytes - off);
                if (!tt_peek_copy(chunk, p + off, take)) { ok = false; return; }
                bytes(chunk, take);
                off += take;
            }
        }
    }
    void variant(const VARIANT &v, const SerFrame *seen = nullptr)
    {
        if (tt_stack_ends(65536)) { ok = false; return; }
        VARTYPE vt = v.vt;
        u16(vt);
        if (vt & VT_BYREF) {
            VARTYPE base = (VARTYPE)(vt & ~VT_BYREF);
            if (!v.byref) { u8(0); return; }
            u8(1);
            if (base == VT_VARIANT) {
                if (ser_seen(seen, v.pvarVal)) { ok = false; return; }
                SerFrame frame{ v.pvarVal, seen };
                VARIANT inner{};
                if (!tt_peek_copy(&inner, v.pvarVal, sizeof inner)) { ok = false; return; }
                variant(inner, &frame);
                return;
            }
            if (base & VT_ARRAY) {
                SAFEARRAY *sa = nullptr;
                if (!tt_peek_copy(&sa, v.byref, sizeof sa)) { ok = false; return; }
                safearray(sa, seen);
                return;
            }
            VARIANT tmp{};
            tmp.vt = base;
            size_t psz = psoa_vt_pointee_size(base);
            if (base == VT_DECIMAL) {
                if (!tt_peek_copy(&tmp.decVal, v.byref, sizeof(DECIMAL_))) { ok = false; return; }
            } else if (psz <= 8) {
                if (!tt_peek_copy(&tmp.llVal, v.byref, psz)) { ok = false; return; }
            } else { ok = false; return; }
            variant_payload(tmp, seen);
            return;
        }
        variant_payload(v, seen);
    }
    void variant_payload(const VARIANT &v, const SerFrame *seen)
    {
        VARTYPE vt = v.vt;
        if (vt & VT_ARRAY) { safearray(v.parray, seen); return; }
        switch (vt) {
        case VT_EMPTY: case VT_NULL: break;
        case VT_I1: case VT_UI1: u8(v.bVal); break;
        case VT_I2: case VT_UI2: case VT_BOOL: u16(v.uiVal); break;
        case VT_I4: case VT_UI4: case VT_INT: case VT_UINT: case VT_ERROR: case VT_HRESULT: case VT_R4: u32(v.ulVal); break;
        case VT_I8: case VT_UI8: case VT_R8: case VT_DATE: case VT_CY: u64(v.ullVal); break;
        case VT_DECIMAL: bytes(&v.decVal, sizeof(DECIMAL_)); break;
        case VT_BSTR: bstr(v.bstrVal); break;
        case VT_UNKNOWN: iface(v.punkVal, IID_IUnknown); break;
        case VT_DISPATCH: iface(v.pdispVal, IID_IDispatch_); break;
        default: ok = false; break;
        }
    }
};

struct PsoaRd {
    const uint8_t *p = nullptr;
    size_t len = 0, pos = 0;
    bool ok = true;
    PsoaRd(const void *data, size_t n) : p(static_cast<const uint8_t *>(data)), len(n) {}
    void bytes(void *dst, size_t n)
    {
        if (!ok || n > len - pos) { ok = false; return; }
        if (n) memcpy(dst, p + pos, n);
        pos += n;
    }
    void align(size_t a)
    {
        if (!ok || a <= 1) return;
        size_t next = (pos + a - 1) & ~(a - 1);
        if (next < pos || next > len) { ok = false; return; }
        pos = next;
    }
    uint8_t u8() { uint8_t v = 0; bytes(&v, 1); return v; }
    uint16_t u16() { uint16_t v = 0; bytes(&v, 2); return v; }
    uint32_t u32() { uint32_t v = 0; bytes(&v, 4); return v; }
    uint64_t u64() { uint64_t v = 0; bytes(&v, 8); return v; }
    GUID guid() { GUID g{}; bytes(&g, sizeof g); return g; }
    BSTR bstr()
    {
        uint8_t pres = u8();
        if (!ok || !pres) return nullptr;
        uint32_t blen = u32();
        if (!ok || blen > len - pos) { ok = false; return nullptr; }
        BSTR s = tt_SysAllocStringByteLen(reinterpret_cast<const char *>(p + pos), blen);
        if (!s) { ok = false; return nullptr; }
        pos += blen;
        return s;
    }
    std::u16string wstr_u16(bool *present_out = nullptr)
    {
        std::u16string out;
        uint8_t pres = u8();
        if (present_out) *present_out = (pres != 0);
        if (!ok || !pres) return out;
        uint32_t n = u32();
        size_t nb = 0;
        if (!ok || !tt::checked_mul((size_t)n, sizeof(char16_t), &nb) || nb > len - pos) { ok = false; return out; }
        if (!tt::try_alloc_probe(nb + 2u)) { ok = false; return out; }
        out.resize(n);
        if (nb) memcpy(out.data(), p + pos, nb);
        pos += nb;
        return out;
    }
    WCHAR *wstr_cotask()
    {
        bool pres = false;
        std::u16string s = wstr_u16(&pres);
        if (!ok || !pres) return nullptr;
        typedef void *(WINAPI *cta_t)(size_t);
        auto cta = API_FN("ole32", "CoTaskMemAlloc", cta_t);
        size_t nb = 0;
        if (!cta || !tt::checked_mul(s.size() + 1u, sizeof(WCHAR), &nb)) { ok = false; return nullptr; }
        WCHAR *buf = static_cast<WCHAR *>(cta(nb));
        if (!buf) { ok = false; return nullptr; }
        if (!s.empty()) memcpy(buf, s.data(), s.size() * sizeof(WCHAR));
        buf[s.size()] = 0;
        return buf;
    }
    tt::IUnknown *iface(const GUID &iid)
    {
        uint32_t sz = u32();
        if (!ok || !sz) return nullptr;
        if (sz > len - pos) { ok = false; return nullptr; }
        typedef HRESULT (WINAPI *csoh_t)(void *, BOOL, IStream_oa **);
        typedef HRESULT (WINAPI *cui_t)(IStream_oa *, const GUID &, void **);
        auto csoh = API_FN("ole32", "CreateStreamOnHGlobal", csoh_t);
        auto cui = API_FN("ole32", "CoUnmarshalInterface", cui_t);
        if (!csoh || !cui) { ok = false; return nullptr; }
        void *hg = tt_GlobalAlloc(0x2 /* GMEM_MOVEABLE */, sz);
        if (!hg) { ok = false; return nullptr; }
        void *mp = tt_GlobalLock(hg);
        if (!mp) { tt_GlobalFree(hg); ok = false; return nullptr; }
        memcpy(mp, p + pos, sz);
        tt_GlobalUnlock(hg);
        pos += sz;
        IStream_oa *stm = nullptr;
        if (csoh(hg, TRUE, &stm) < 0 || !stm) { tt_GlobalFree(hg); ok = false; return nullptr; }
        tt::CallRefs refs;
        refs.hold(stm);
        void *obj = nullptr;
        GUID giid = iid;
        HRESULT hr;
        { tt::AppCall app; hr = cui(stm, giid, &obj); }
        if (hr < 0) { ok = false; return nullptr; }
        return static_cast<tt::IUnknown *>(obj);
    }
    SAFEARRAY *safearray()
    {
        if (tt_stack_ends(65536)) { ok = false; return nullptr; }
        uint8_t pres = u8();
        if (!ok || !pres) return nullptr;
        USHORT dims = u16(), feat = u16();
        VARTYPE elem_vt = u16();
        ULONG cb = u32();
        if (!ok || !dims || dims > 64) { ok = false; return nullptr; }
        SAFEARRAYBOUND bounds[64];
        size_t total = 1;
        for (USHORT d = 0; d < dims; d++) {
            bounds[d].cElements = u32();
            bounds[d].lLbound = (LONG)u32();
            if (!tt::checked_mul(total, (size_t)bounds[d].cElements, &total)) { ok = false; return nullptr; }
        }
        if (!ok) return nullptr;
        typedef SAFEARRAY *(WINAPI *sac_t)(VARTYPE, UINT, SAFEARRAYBOUND *);
        typedef HRESULT (WINAPI *sad_t)(SAFEARRAY *);
        auto sac = API_FN("oleaut32", "SafeArrayCreate", sac_t);
        auto sad = API_FN("oleaut32", "SafeArrayDestroy", sad_t);
        if (!sac || !sad) { ok = false; return nullptr; }
        /* SafeArrayCreate expects bounds in reverse order relative to rgsabound */
        SAFEARRAYBOUND cbounds[64];
        for (USHORT d = 0; d < dims; d++) cbounds[d] = bounds[dims - 1 - d];
        SAFEARRAY *sa = sac(elem_vt, dims, cbounds);
        if (!sa) { ok = false; return nullptr; }
        constexpr USHORT SA_TYPE_MASK = FADF_BSTR | FADF_VARIANT | FADF_UNKNOWN | FADF_DISPATCH;
        if ((sa->fFeatures & SA_TYPE_MASK) != (feat & SA_TYPE_MASK)) { sad(sa); ok = false; return nullptr; }
        size_t data_bytes = 0;
        if (!tt::checked_mul(total, (size_t)sa->cbElements, &data_bytes)) { sad(sa); ok = false; return nullptr; }
        if (data_bytes && sa->pvData) {
            if (sa->fFeatures & FADF_BSTR) {
                auto *arr = static_cast<BSTR *>(sa->pvData);
                for (size_t i = 0; i < total && ok; i++) arr[i] = bstr();
            } else if (sa->fFeatures & FADF_VARIANT) {
                auto *arr = static_cast<VARIANT *>(sa->pvData);
                for (size_t i = 0; i < total && ok; i++) variant(arr[i]);
            } else if (sa->fFeatures & (FADF_UNKNOWN | FADF_DISPATCH)) {
                auto *arr = static_cast<tt::IUnknown **>(sa->pvData);
                GUID giid = (sa->fFeatures & FADF_DISPATCH) ? IID_IDispatch_ : IID_IUnknown;
                for (size_t i = 0; i < total && ok; i++) arr[i] = iface(giid);
            } else {
                if (cb != sa->cbElements || data_bytes > len - pos) ok = false;
                else bytes(sa->pvData, data_bytes);
            }
        }
        if (!ok) { sad(sa); return nullptr; }
        return sa;
    }
    void variant(VARIANT &v)
    {
        tt_VariantInit(&v);
        if (tt_stack_ends(65536)) { ok = false; return; }
        VARTYPE vt = u16();
        if (!ok) return;
        if (vt & VT_BYREF) {
            /* Decode byref payload into value variant (caller maps back to byref storage) */
            VARTYPE base = (VARTYPE)(vt & ~VT_BYREF);
            uint8_t pres = u8();
            if (!ok || !pres) { v.vt = VT_EMPTY; return; }
            if (base == VT_VARIANT) { variant(v); return; }
            v.vt = base;
            variant_payload(v);
            return;
        }
        v.vt = vt;
        variant_payload(v);
    }
    void variant_payload(VARIANT &v)
    {
        VARTYPE vt = v.vt;
        if (vt & VT_ARRAY) { v.parray = safearray(); return; }
        switch (vt) {
        case VT_EMPTY: case VT_NULL: break;
        case VT_I1: case VT_UI1: v.bVal = u8(); break;
        case VT_I2: case VT_UI2: case VT_BOOL: v.uiVal = u16(); break;
        case VT_I4: case VT_UI4: case VT_INT: case VT_UINT: case VT_ERROR: case VT_HRESULT: case VT_R4: v.ulVal = u32(); break;
        case VT_I8: case VT_UI8: case VT_R8: case VT_DATE: case VT_CY: v.ullVal = u64(); break;
        case VT_DECIMAL: bytes(&v.decVal, sizeof(DECIMAL_)); v.vt = VT_DECIMAL; break;
        case VT_BSTR: v.bstrVal = bstr(); break;
        case VT_UNKNOWN: v.punkVal = iface(IID_IUnknown); break;
        case VT_DISPATCH: v.pdispVal = static_cast<IDispatch *>(iface(IID_IDispatch_)); break;
        default: ok = false; break;
        }
    }
};

static void psoa_marshal_val(PsoaWr &w, VARTYPE vt, const GUID &iid, const void *ptr)
{
    if (!ptr) { w.ok = false; return; }
    if (vt & VT_ARRAY) { SAFEARRAY *sa = nullptr; memcpy(&sa, ptr, sizeof sa); w.safearray(sa); return; }
    switch (vt) {
    case VT_I1: case VT_UI1: { uint8_t v = 0; memcpy(&v, ptr, 1); w.u8(v); break; }
    case VT_I2: case VT_UI2: case VT_BOOL: { uint16_t v = 0; memcpy(&v, ptr, 2); w.u16(v); break; }
    case VT_I4: case VT_UI4: case VT_INT: case VT_UINT: case VT_ERROR: case VT_HRESULT: case VT_R4: { uint32_t v = 0; memcpy(&v, ptr, 4); w.u32(v); break; }
    case VT_I8: case VT_UI8: case VT_R8: case VT_DATE: case VT_CY: { uint64_t v = 0; memcpy(&v, ptr, 8); w.u64(v); break; }
    case VT_BSTR: { BSTR s = nullptr; memcpy(&s, ptr, sizeof s); w.bstr(s); break; }
    case VT_VARIANT: { VARIANT v{}; memcpy(&v, ptr, sizeof v); w.variant(v); break; }
    case VT_DECIMAL: { DECIMAL_ d{}; memcpy(&d, ptr, sizeof d); w.bytes(&d, sizeof d); break; }
    case VT_UNKNOWN: case VT_DISPATCH: {
        tt::IUnknown *u = nullptr; memcpy(&u, ptr, sizeof u);
        GUID giid = (iid == GUID{}) ? (vt == VT_DISPATCH ? IID_IDispatch_ : IID_IUnknown) : iid;
        w.iface(u, giid);
        break;
    }
    case VT_LPWSTR: { const WCHAR *s = nullptr; memcpy(&s, ptr, sizeof s); w.wstr(s); break; }
    default: w.ok = false; break;
    }
}

static void psoa_unmarshal_val(PsoaRd &r, VARTYPE vt, const GUID &iid, void *dst)
{
    if (!dst) { r.ok = false; return; }
    if (vt & VT_ARRAY) { SAFEARRAY *sa = r.safearray(); if (r.ok) memcpy(dst, &sa, sizeof sa); return; }
    switch (vt) {
    case VT_I1: case VT_UI1: { uint8_t v = r.u8(); if (r.ok) memcpy(dst, &v, 1); break; }
    case VT_I2: case VT_UI2: case VT_BOOL: { uint16_t v = r.u16(); if (r.ok) memcpy(dst, &v, 2); break; }
    case VT_I4: case VT_UI4: case VT_INT: case VT_UINT: case VT_ERROR: case VT_HRESULT: case VT_R4: { uint32_t v = r.u32(); if (r.ok) memcpy(dst, &v, 4); break; }
    case VT_I8: case VT_UI8: case VT_R8: case VT_DATE: case VT_CY: { uint64_t v = r.u64(); if (r.ok) memcpy(dst, &v, 8); break; }
    case VT_BSTR: { BSTR s = r.bstr(); if (r.ok) memcpy(dst, &s, sizeof s); break; }
    case VT_VARIANT: { VARIANT v{}; r.variant(v); if (r.ok) memcpy(dst, &v, sizeof v); else tt_VariantClear(&v); break; }
    case VT_DECIMAL: { DECIMAL_ d{}; r.bytes(&d, sizeof d); if (r.ok) memcpy(dst, &d, sizeof d); break; }
    case VT_UNKNOWN: case VT_DISPATCH: {
        GUID giid = (iid == GUID{}) ? (vt == VT_DISPATCH ? IID_IDispatch_ : IID_IUnknown) : iid;
        tt::IUnknown *u = r.iface(giid);
        if (r.ok) memcpy(dst, &u, sizeof u);
        break;
    }
    case VT_LPWSTR: {
        WCHAR *s = r.wstr_cotask();
        if (r.ok) memcpy(dst, &s, sizeof s);
        break;
    }
    default: r.ok = false; break;
    }
}

static void psoa_free_val(VARTYPE vt, void *ptr)
{
    if (!ptr) return;
    if (vt & VT_ARRAY) {
        SAFEARRAY *sa = nullptr; memcpy(&sa, ptr, sizeof sa);
        typedef HRESULT (WINAPI *sad_t)(SAFEARRAY *);
        if (sa) if (auto sad = API_FN("oleaut32", "SafeArrayDestroy", sad_t)) sad(sa);
        return;
    }
    switch (vt) {
    case VT_BSTR: { BSTR s = nullptr; memcpy(&s, ptr, sizeof s); if (s) tt_SysFreeString(s); break; }
    case VT_VARIANT: { VARIANT v{}; memcpy(&v, ptr, sizeof v); tt_VariantClear(&v); break; }
    case VT_UNKNOWN: case VT_DISPATCH: {
        tt::IUnknown *u = nullptr; memcpy(&u, ptr, sizeof u);
        if (u) tt::com_release_safe(u);
        break;
    }
    case VT_LPWSTR: {
        WCHAR *s = nullptr; memcpy(&s, ptr, sizeof s);
        typedef void (WINAPI *ctf_t)(void *);
        if (s) if (auto ctf = API_FN("ole32", "CoTaskMemFree", ctf_t)) ctf(s);
        break;
    }
    default: break;
    }
}

/* ---- PSOAProxyBuffer ---- */
/* ---- MS-OAUT NDR helpers for IDispatch (CLSID_PSDispatch / CLSID_PSOAInterface slots 3..6) ---- */
static WINAPI __attribute__((noinline, cold)) void psoa_disp_rpc_raise(DWORD code)
{
    auto p = API_FN("rpcrt4", "RpcRaiseException", void (WINAPI *)(LONG));
    if (p) p((LONG)code);
}

static void psoa_ndr_marshal_variant(PsoaWr &w, const VARIANT &v)
{
    w.align(8);
    if (!w.ok) return;
    ULONG fl = 3u /* MSHCTX_INPROC */;
    VARIANT vc = v;
    struct SzA { ULONG *fl; VARIANT *v; ULONG sz; } sza{ &fl, &vc, 0 };
    DWORD code = 0;
    if (!tt_seh_guard([](void *p) { auto *a = (SzA *)p; a->sz = tt_VARIANT_UserSize(a->fl, 0, a->v); }, &sza, nullptr, nullptr, &code) ||
        !sza.sz || (size_t)sza.sz > SIZE_MAX - 7u) {
        w.ok = false;
        return;
    }
    size_t nq = ((size_t)sza.sz + 7u) / 8u;
    if (!tt::try_alloc_probe(nq * 8u)) { w.ok = false; return; }
    std::vector<uint64_t> tmp(nq, 0);
    auto *buf = reinterpret_cast<unsigned char *>(tmp.data());
    MIDL_STUB_MESSAGE_ sm{};
    sm.BufferStart = buf;
    sm.BufferEnd = buf + sza.sz;
    USER_MARSHAL_CB_ cb{};
    cb.Flags = fl;
    cb.pStubMsg = &sm;
    cb.Signature = 0x55535243u;
    struct MrA { ULONG *fl; unsigned char *b; VARIANT *v; unsigned char *end; } mra{ &cb.Flags, buf, &vc, nullptr };
    if (!tt_seh_guard([](void *p) { auto *a = (MrA *)p; a->end = tt_VARIANT_UserMarshal(a->fl, a->b, a->v); }, &mra, nullptr, nullptr, &code) ||
        !mra.end || mra.end < buf || mra.end > buf + sza.sz) {
        w.ok = false;
        return;
    }
    w.bytes(buf, (size_t)(mra.end - buf));
}

static void psoa_ndr_unmarshal_variant(PsoaRd &r, VARIANT &out, DWORD *rpc_exc = nullptr)
{
    r.align(8);
    if (!r.ok || r.pos >= r.len) {
        r.ok = false;
        if (rpc_exc && !*rpc_exc) *rpc_exc = ndr::RPC_X_BAD_STUB_DATA;
        return;
    }
    size_t rem = r.len - r.pos;
    std::vector<uint64_t> aligned_copy;
    unsigned char *src = nullptr;
    if (((uintptr_t)(r.p + r.pos) & 7u) == 0) {
        src = const_cast<unsigned char *>(r.p + r.pos);
    } else {
        if (rem > SIZE_MAX - 7u) { r.ok = false; if (rpc_exc && !*rpc_exc) *rpc_exc = ndr::RPC_S_OUT_OF_MEMORY; return; }
        size_t nq = (rem + 7u) / 8u;
        if (!tt::try_alloc_probe(nq * 8u)) { r.ok = false; if (rpc_exc && !*rpc_exc) *rpc_exc = ndr::RPC_S_OUT_OF_MEMORY; return; }
        aligned_copy.assign(nq, 0);
        memcpy(aligned_copy.data(), r.p + r.pos, rem);
        src = reinterpret_cast<unsigned char *>(aligned_copy.data());
    }
    MIDL_STUB_MESSAGE_ sm{};
    sm.BufferStart = src;
    sm.BufferEnd = src + rem;
    USER_MARSHAL_CB_ cb{};
    cb.Flags = 3u /* MSHCTX_INPROC */;
    cb.pStubMsg = &sm;
    cb.Signature = 0x55535243u;
    struct UmA { ULONG *fl; unsigned char *b; VARIANT *v; unsigned char *end; } uma{ &cb.Flags, src, &out, nullptr };
    DWORD code = 0;
    if (!tt_seh_guard([](void *p) { auto *a = (UmA *)p; a->end = tt_VARIANT_UserUnmarshal(a->fl, a->b, a->v); }, &uma, nullptr, nullptr, &code)) {
        r.ok = false;
        if (rpc_exc && !*rpc_exc) *rpc_exc = code ? code : ndr::RPC_X_BAD_STUB_DATA;
        return;
    }
    if (!uma.end || uma.end < src || uma.end > src + rem) {
        r.ok = false;
        if (rpc_exc && !*rpc_exc) *rpc_exc = ndr::RPC_X_BAD_STUB_DATA;
        return;
    }
    r.pos += (size_t)(uma.end - src);
}

static void psoa_ndr_marshal_bstr(PsoaWr &w, BSTR s)
{
    w.align(4);
    if (!w.ok) return;
    ULONG fl = 3u /* MSHCTX_INPROC */;
    BSTR sc = s;
    struct SzA { ULONG *fl; BSTR *s; ULONG sz; } sza{ &fl, &sc, 0 };
    DWORD code = 0;
    if (!tt_seh_guard([](void *p) { auto *a = (SzA *)p; a->sz = tt_BSTR_UserSize(a->fl, 0, a->s); }, &sza, nullptr, nullptr, &code) ||
        !sza.sz || (size_t)sza.sz > SIZE_MAX - 3u) {
        w.ok = false;
        return;
    }
    size_t nd = ((size_t)sza.sz + 3u) / 4u;
    if (!tt::try_alloc_probe(nd * 4u)) { w.ok = false; return; }
    std::vector<uint32_t> tmp(nd, 0);
    auto *buf = reinterpret_cast<unsigned char *>(tmp.data());
    MIDL_STUB_MESSAGE_ sm{};
    sm.BufferStart = buf;
    sm.BufferEnd = buf + sza.sz;
    USER_MARSHAL_CB_ cb{};
    cb.Flags = fl;
    cb.pStubMsg = &sm;
    cb.Signature = 0x55535243u;
    struct MrA { ULONG *fl; unsigned char *b; BSTR *s; unsigned char *end; } mra{ &cb.Flags, buf, &sc, nullptr };
    if (!tt_seh_guard([](void *p) { auto *a = (MrA *)p; a->end = tt_BSTR_UserMarshal(a->fl, a->b, a->s); }, &mra, nullptr, nullptr, &code) ||
        !mra.end || mra.end < buf || mra.end > buf + sza.sz) {
        w.ok = false;
        return;
    }
    w.bytes(buf, (size_t)(mra.end - buf));
}

static BSTR psoa_ndr_unmarshal_bstr(PsoaRd &r, DWORD *rpc_exc = nullptr)
{
    r.align(4);
    if (!r.ok || r.pos >= r.len) {
        r.ok = false;
        if (rpc_exc && !*rpc_exc) *rpc_exc = ndr::RPC_X_BAD_STUB_DATA;
        return nullptr;
    }
    size_t rem = r.len - r.pos;
    std::vector<uint32_t> aligned_copy;
    unsigned char *src = nullptr;
    if (((uintptr_t)(r.p + r.pos) & 3u) == 0) {
        src = const_cast<unsigned char *>(r.p + r.pos);
    } else {
        if (rem > SIZE_MAX - 3u) { r.ok = false; if (rpc_exc && !*rpc_exc) *rpc_exc = ndr::RPC_S_OUT_OF_MEMORY; return nullptr; }
        size_t nd = (rem + 3u) / 4u;
        if (!tt::try_alloc_probe(nd * 4u)) { r.ok = false; if (rpc_exc && !*rpc_exc) *rpc_exc = ndr::RPC_S_OUT_OF_MEMORY; return nullptr; }
        aligned_copy.assign(nd, 0);
        memcpy(aligned_copy.data(), r.p + r.pos, rem);
        src = reinterpret_cast<unsigned char *>(aligned_copy.data());
    }
    MIDL_STUB_MESSAGE_ sm{};
    sm.BufferStart = src;
    sm.BufferEnd = src + rem;
    USER_MARSHAL_CB_ cb{};
    cb.Flags = 3u /* MSHCTX_INPROC */;
    cb.pStubMsg = &sm;
    cb.Signature = 0x55535243u;
    BSTR out = nullptr;
    struct UmA { ULONG *fl; unsigned char *b; BSTR *s; unsigned char *end; } uma{ &cb.Flags, src, &out, nullptr };
    DWORD code = 0;
    if (!tt_seh_guard([](void *p) { auto *a = (UmA *)p; a->end = tt_BSTR_UserUnmarshal(a->fl, a->b, a->s); }, &uma, nullptr, nullptr, &code)) {
        tt_SysFreeString(out);
        r.ok = false;
        if (rpc_exc && !*rpc_exc) *rpc_exc = code ? code : ndr::RPC_X_BAD_STUB_DATA;
        return nullptr;
    }
    if (!uma.end || uma.end < src || uma.end > src + rem) {
        tt_SysFreeString(out);
        r.ok = false;
        if (rpc_exc && !*rpc_exc) *rpc_exc = ndr::RPC_X_BAD_STUB_DATA;
        return nullptr;
    }
    r.pos += (size_t)(uma.end - src);
    return out;
}

static void psoa_ndr_marshal_lpolestr(PsoaWr &w, const WCHAR *s)
{
    w.align(4);
    if (!w.ok || !s) return;
    size_t n = 0, nb = 0;
    if (!tt_peek_len(s, &n) || n >= UINT32_MAX / 2u || !tt::checked_mul(n + 1u, sizeof(WCHAR), &nb)) { w.ok = false; return; }
    uint32_t cnt = (uint32_t)(n + 1u);
    w.u32(cnt); w.u32(0u); w.u32(cnt);
    std::unique_ptr<WCHAR[]> tmp(new (std::nothrow) WCHAR[cnt]);
    if (!tmp || (n && !tt_peek_copy(tmp.get(), s, n * sizeof(WCHAR)))) { w.ok = false; return; }
    tmp[n] = 0;
    w.bytes(tmp.get(), nb);
}

static std::u16string psoa_ndr_unmarshal_lpolestr(PsoaRd &r, DWORD *rpc_exc = nullptr)
{
    std::u16string out;
    r.align(4);
    uint32_t max_c = r.u32(), off = r.u32(), act_c = r.u32();
    if (!r.ok) {
        if (rpc_exc && !*rpc_exc) *rpc_exc = ndr::RPC_X_BAD_STUB_DATA;
        return out;
    }
    /* Win11 26100 (Wave R12 / F32): conformant string bound/NUL failures raise RPC_S_INVALID_BOUND (1734). */
    if (off != 0 || act_c == 0 || act_c > max_c) {
        r.ok = false;
        if (rpc_exc && !*rpc_exc) *rpc_exc = ndr::RPC_S_INVALID_BOUND;
        return out;
    }
    size_t nb = 0;
    if (!tt::checked_mul((size_t)act_c, sizeof(char16_t), &nb) || nb > r.len - r.pos) {
        r.ok = false;
        if (rpc_exc && !*rpc_exc) *rpc_exc = ndr::RPC_S_INVALID_BOUND;
        return out;
    }
    if (!tt::try_alloc_probe(nb)) {
        r.ok = false;
        if (rpc_exc && !*rpc_exc) *rpc_exc = ndr::RPC_S_OUT_OF_MEMORY;
        return out;
    }
    out.resize(act_c);
    memcpy(out.data(), r.p + r.pos, nb);
    r.pos += nb;
    if (out.back() != 0) {
        r.ok = false;
        if (rpc_exc && !*rpc_exc) *rpc_exc = ndr::RPC_S_INVALID_BOUND;
        out.clear();
        return out;
    }
    out.pop_back();
    return out;
}

class PSOAProxyBuffer final : public tt::Com<PSOAProxyBuffer, IRpcProxyBuffer_oa> {
public:
    struct ItfSub { void *const *vtbl; PSOAProxyBuffer *owner; };
    ItfSub itf_sub = { nullptr, this }; /* interface pointer handed to caller is &itf_sub */
private:
    LONG own_refs_ = 1;
    PsoaIfaceInfo info_;
    std::vector<void *> vtbl_;
    tt::IUnknown *outer_ = nullptr;
    tt::ComBoxNode<IRpcChannelBuffer_oa> *chan_ = nullptr;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    static void release_ch(void *p) { static_cast<tt::ComBoxNode<IRpcChannelBuffer_oa> *>(p)->release(); }

    static PSOAProxyBuffer *from_itf(void *itf)
    {
        return static_cast<ItfSub *>(itf)->owner;
    }
    static HRESULT WINAPI itf_qi(void *itf, const GUID &iid, void **out)
    {
        PSOAProxyBuffer *self = from_itf(itf);
        if (self->outer_ && tt_probe_com_slots(self->outer_, { 0 }, false)) {
            GUID g{};
            const GUID *p = tt_refiid_ptr(iid);
            if (!p || !tt_mem_readable(p, sizeof g)) return E_POINTER;
            memcpy(&g, p, sizeof g);
            tt::AppCall app;
            return self->outer_->QueryInterface(g, out);
        }
        return self->QueryInterface(iid, out);
    }
    static ULONG WINAPI itf_addref(void *itf)
    {
        PSOAProxyBuffer *self = from_itf(itf);
        if (self->outer_ && tt_probe_com_slots(self->outer_, { 1 }, false)) { tt::AppCall app; return self->outer_->AddRef(); }
        return self->AddRef();
    }
    static ULONG WINAPI itf_release(void *itf)
    {
        PSOAProxyBuffer *self = from_itf(itf);
        if (self->outer_ && tt_probe_com_slots(self->outer_, { 2 }, false)) { tt::AppCall app; return self->outer_->Release(); }
        return self->Release();
    }

    HRESULT send_call(uint32_t slot, const PsoaWr &req, tt::TryBuf &rep)
    {
        if (!req.ok) return E_OUTOFMEMORY;
        tt::CallRefs refs;
        AddRef();
        refs.hold(this);
        tt::ComBoxNode<IRpcChannelBuffer_oa> *keep = nullptr;
        {
            tt::SysvScopedLock l(mu_);
            keep = chan_;
            if (keep) keep->pin();
        }
        if (!keep) return RPC_E_DISCONNECTED_OA;
        refs.hold(keep, release_ch);
        IRpcChannelBuffer_oa *ch = keep->ptr;
        if (!ch || !tt_probe_com_slots(ch, { 3, 4, 5 }, true)) return RPC_E_DISCONNECTED_OA;
        RPCOLEMESSAGE_oa msg{};
        msg.dataRepresentation = 0x00000010u; /* NDR_LOCAL_DATA_REPRESENTATION */
        msg.cbBuffer = (ULONG)req.buf.size();
        msg.iMethod = slot;
        GUID giid = info_.iid;
        HRESULT hr;
        { tt::AppCall app; hr = ch->GetBuffer(&msg, giid); }
        if (hr < 0) return hr;
        auto finish = [&](HRESULT res) -> HRESULT {
            if (ch && msg.Buffer) { tt::AppCall app; ch->FreeBuffer(&msg); }
            return res;
        };
        if (req.buf.size()) {
            if (!msg.Buffer || !tt_poke_copy(msg.Buffer, req.buf.data(), req.buf.size())) return finish(E_OUTOFMEMORY);
        }
        ULONG status = 0;
        { tt::AppCall app; hr = ch->SendReceive(&msg, &status); }
        if (hr < 0) return finish(hr);
        if (msg.cbBuffer) {
            if (!msg.Buffer || !tt_mem_readable(msg.Buffer, msg.cbBuffer)) return finish(E_UNEXPECTED_OA);
            size_t old_sz = rep.size(), new_sz = 0;
            if (__builtin_add_overflow(old_sz, (size_t)msg.cbBuffer, &new_sz) || !rep.resize(new_sz)) return finish(E_OUTOFMEMORY);
            if (!tt_peek_copy(rep.data() + old_sz, msg.Buffer, msg.cbBuffer)) {
                rep.resize(old_sz);
                return finish(E_UNEXPECTED_OA);
            }
        }
        return finish(S_OK);
    }

    HRESULT invoke_dispatch(uint32_t slot, uint8_t *args, uint32_t *pop)
    {
        if (slot == 3) {
            *pop = (uint32_t)(2 * sizeof(void *));
            UINT *pct = nullptr;
            memcpy(&pct, args + sizeof(void *), sizeof pct);
            if (!pct || !tt_mem_writable(pct, sizeof *pct)) return E_POINTER;
            PsoaWr w; tt::TryBuf rep;
            HRESULT hr = send_call(3, w, rep);
            if (hr < 0) return hr;
            PsoaRd r(rep.data(), rep.size());
            uint32_t cnt = r.u32();
            HRESULT rhr = (HRESULT)r.u32();
            if (!r.ok) return E_UNEXPECTED_OA;
            *pct = cnt;
            return rhr;
        }
        if (slot == 4) {
            *pop = (uint32_t)(4 * sizeof(void *));
            UINT iTInfo = 0; LCID lcid = 0; ITypeInfo **pp = nullptr;
            memcpy(&iTInfo, args + sizeof(void *), sizeof iTInfo);
            memcpy(&lcid, args + 2 * sizeof(void *), sizeof lcid);
            memcpy(&pp, args + 3 * sizeof(void *), sizeof pp);
            if (!pp || !tt_mem_writable(pp, sizeof *pp)) return E_POINTER;
            *pp = nullptr;
            PsoaWr w; w.u32(iTInfo); w.u32(lcid);
            tt::TryBuf rep;
            HRESULT hr = send_call(4, w, rep);
            if (hr < 0) return hr;
            PsoaRd r(rep.data(), rep.size());
            ITypeInfo *ti = static_cast<ITypeInfo *>(r.iface(IID_ITypeInfo));
            HRESULT rhr = (HRESULT)r.u32();
            if (!r.ok) { if (ti) tt::com_release_safe(ti); return E_UNEXPECTED_OA; }
            *pp = ti;
            return rhr;
        }
        if (slot == 5) {
            *pop = (uint32_t)(6 * sizeof(void *));
            const GUID *riid = nullptr; WCHAR **names = nullptr; UINT cNames = 0; LCID lcid = 0; DISPID *rgDispId = nullptr;
            memcpy(&riid, args + sizeof(void *), sizeof riid);
            memcpy(&names, args + 2 * sizeof(void *), sizeof names);
            memcpy(&cNames, args + 3 * sizeof(void *), sizeof cNames);
            memcpy(&lcid, args + 4 * sizeof(void *), sizeof lcid);
            memcpy(&rgDispId, args + 5 * sizeof(void *), sizeof rgDispId);
            GUID g{};
            if (!riid || !tt_peek_copy(&g, riid, sizeof g)) return E_POINTER;
            size_t nb = 0, ib = 0;
            if (cNames && (!names || !rgDispId ||
                           !tt::checked_mul((size_t)cNames, sizeof(WCHAR *), &nb) || !tt_mem_readable(names, nb) ||
                           !tt::checked_mul((size_t)cNames, sizeof(DISPID), &ib) || !tt_mem_writable(rgDispId, ib)))
                return E_POINTER;
            std::vector<WCHAR *> name_ptrs;
            if (cNames) {
                if ((size_t)cNames > name_ptrs.max_size() || !tt::try_alloc_probe(nb)) return E_OUTOFMEMORY;
                name_ptrs.resize(cNames, nullptr);
                if (!tt_peek_copy(name_ptrs.data(), names, nb)) return E_POINTER;
            }
            PsoaWr w;
            w.guid(g);
            w.u32(cNames); /* rgszNames conformant max_count */
            for (UINT i = 0; i < cNames && w.ok; i++) w.u32(name_ptrs[i] ? (0x00020000u + i * 4u) : 0u);
            for (UINT i = 0; i < cNames && w.ok; i++) if (name_ptrs[i]) psoa_ndr_marshal_lpolestr(w, name_ptrs[i]);
            w.align(4); w.u32(cNames); w.u32(lcid);
            tt::TryBuf rep;
            HRESULT hr = send_call(5, w, rep);
            if (hr < 0) return hr;
            PsoaRd r(rep.data(), rep.size());
            uint32_t out_max = r.u32();
            if (!r.ok || out_max != cNames) return E_UNEXPECTED_OA;
            for (UINT i = 0; i < cNames && r.ok; i++) rgDispId[i] = (DISPID)r.u32();
            HRESULT rhr = (HRESULT)r.u32();
            return r.ok ? rhr : E_UNEXPECTED_OA;
        }
        if (slot == 6) {
            *pop = (uint32_t)(9 * sizeof(void *));
            DISPID dispId = 0; const GUID *riid = nullptr; LCID lcid = 0; WORD wFlags = 0;
            DISPPARAMS *dp = nullptr; VARIANT *res = nullptr; EXCEPINFO *ei = nullptr; UINT *argerr = nullptr;
            memcpy(&dispId, args + sizeof(void *), sizeof dispId);
            memcpy(&riid, args + 2 * sizeof(void *), sizeof riid);
            memcpy(&lcid, args + 3 * sizeof(void *), sizeof lcid);
            memcpy(&wFlags, args + 4 * sizeof(void *), sizeof wFlags);
            memcpy(&dp, args + 5 * sizeof(void *), sizeof dp);
            memcpy(&res, args + 6 * sizeof(void *), sizeof res);
            memcpy(&ei, args + 7 * sizeof(void *), sizeof ei);
            memcpy(&argerr, args + 8 * sizeof(void *), sizeof argerr);
            GUID g{};
            if (!riid || !tt_peek_copy(&g, riid, sizeof g)) return E_POINTER;
            if (!dp || !tt_mem_readable(dp, sizeof *dp)) return E_INVALIDARG;
            DISPPARAMS dpc{};
            memcpy(&dpc, dp, sizeof dpc);
            size_t ab = 0, nab = 0;
            if (dpc.cArgs && (!dpc.rgvarg || !tt::checked_mul((size_t)dpc.cArgs, sizeof(VARIANT), &ab) || !tt_mem_readable(dpc.rgvarg, ab)))
                return E_INVALIDARG;
            if (dpc.cNamedArgs && (!dpc.rgdispidNamedArgs || !tt::checked_mul((size_t)dpc.cNamedArgs, sizeof(DISPID), &nab) || !tt_mem_readable(dpc.rgdispidNamedArgs, nab)))
                return E_INVALIDARG;
            uint32_t dwFlags = (uint32_t)wFlags | (res ? 0u : 0x00020000u) | (ei ? 0u : 0x00040000u) | (argerr ? 0u : 0x00080000u);
            uint32_t rgv_ref = (dpc.cArgs && dpc.rgvarg) ? 0x00020000u : 0u;
            uint32_t rgn_ref = (dpc.cNamedArgs && dpc.rgdispidNamedArgs) ? 0x00020004u : 0u;
            PsoaWr w;
            w.u32((uint32_t)dispId); w.guid(g); w.u32(lcid); w.u32(dwFlags);
            w.u32(rgv_ref); w.u32(rgn_ref); w.u32(dpc.cArgs); w.u32(dpc.cNamedArgs);
            if (rgv_ref) {
                w.u32(dpc.cArgs);
                for (UINT i = 0; i < dpc.cArgs && w.ok; i++) psoa_ndr_marshal_variant(w, dpc.rgvarg[i]);
            }
            if (rgn_ref) {
                w.align(4);
                w.u32(dpc.cNamedArgs);
                for (UINT i = 0; i < dpc.cNamedArgs && w.ok; i++) w.u32((uint32_t)dpc.rgdispidNamedArgs[i]);
            }
            w.align(4);
            w.u32(0u); /* cVarRef */
            w.u32(0u); /* rgVarRefIdx max_count */
            w.u32(0u); /* rgVarRef max_count */
            tt::TryBuf rep;
            HRESULT hr = send_call(6, w, rep);
            if (hr < 0) return hr;
            PsoaRd r(rep.data(), rep.size());
            ULONG ufl = 3u /* MSHCTX_INPROC */;
            VARIANT rv{}; tt_VariantInit(&rv);
            psoa_ndr_unmarshal_variant(r, rv);
            if (r.ok && res && tt_mem_writable(res, sizeof *res)) memcpy(res, &rv, sizeof rv);
            else tt_VARIANT_UserFree(&ufl, &rv);
            r.align(4);
            EXCEPINFO e{};
            e.wCode = r.u16(); (void)r.u16();
            e.bstrSource = psoa_ndr_unmarshal_bstr(r);
            e.bstrDescription = psoa_ndr_unmarshal_bstr(r);
            e.bstrHelpFile = psoa_ndr_unmarshal_bstr(r);
            r.align(4);
            e.dwHelpContext = r.u32(); (void)r.u32(); (void)r.u32(); e.scode = (SCODE)r.u32();
            if (r.ok && ei && tt_mem_writable(ei, sizeof *ei)) memcpy(ei, &e, sizeof e);
            else { tt_SysFreeString(e.bstrSource); tt_SysFreeString(e.bstrDescription); tt_SysFreeString(e.bstrHelpFile); }
            uint32_t ae = r.u32();
            if (r.ok && argerr && tt_mem_writable(argerr, sizeof *argerr)) *argerr = ae;
            uint32_t vref_cnt = r.u32();
            for (uint32_t i = 0; i < vref_cnt && r.ok; i++) {
                VARIANT tmp{}; tt_VariantInit(&tmp);
                psoa_ndr_unmarshal_variant(r, tmp);
                tt_VARIANT_UserFree(&ufl, &tmp);
            }
            r.align(4);
            HRESULT rhr = (HRESULT)r.u32();
            return r.ok ? rhr : E_UNEXPECTED_OA;
        }
        return E_NOTIMPL;
    }

public:
    PSOAProxyBuffer(PsoaIfaceInfo &&info, tt::IUnknown *outer)
        : info_(std::move(info)), outer_(outer)
    {
        uint32_t n = std::min<uint32_t>(std::max<uint32_t>(info_.nmethods, 3u), 1024u);
        vtbl_.resize(n, nullptr);
        vtbl_[0] = (void *)itf_qi;
        vtbl_[1] = (void *)itf_addref;
        vtbl_[2] = (void *)itf_release;
        for (uint32_t i = 3; i < n; i++) vtbl_[i] = tt_psoa_thunks + 16 * i;
        itf_sub.vtbl = vtbl_.data();
    }
    ~PSOAProxyBuffer()
    {
        pthread_mutex_destroy(&mu_);
    }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<PSOAProxyBuffer *>(p);
        if (!self || tt_unwind_ending) return;
        tt::ComBoxNode<IRpcChannelBuffer_oa> *old = nullptr;
        {
            tt::SysvScopedLock l(self->mu_);
            old = self->chan_;
            self->chan_ = nullptr;
        }
        if (old) {
            tt::UnwindUndo retry(self, destroy);
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            old->release();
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
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        *out = nullptr;
        const GUID *p = tt_refiid_ptr(iid);
        if (!p || !tt_mem_readable(p, sizeof(GUID))) return E_POINTER;
        if (*p == IID_IUnknown || *p == IID_IRpcProxyBuffer_oa) { AddRef(); *out = static_cast<IRpcProxyBuffer_oa *>(this); return S_OK; }
        if (*p == info_.iid) {
            if (outer_) {
                tt::IUnknown *out_unk = outer_;
                if (!tt_probe_com_slots(out_unk, { 1 }, false)) return E_FAIL;
                AddRef();
                tt::CallRefs pin;
                pin.hold(static_cast<IRpcProxyBuffer_oa *>(this));
                void *res = static_cast<void *>(&itf_sub);
                { tt::AppCall app; out_unk->AddRef(); }
                if (!tt_poke(out, res)) {
                    tt::com_release_safe(out_unk);
                    return E_POINTER;
                }
            } else {
                AddRef();
                *out = &itf_sub;
            }
            return S_OK;
        }
        return E_NOINTERFACE;
    }
    HRESULT WINAPI Connect(tt::IUnknown *channel) override
    {
        if (!channel) return E_INVALIDARG;
        if (!tt_probe_com_slots(channel, { 0, 1, 2 }, false)) return E_FAIL;
        AddRef();
        tt::CallRefs pin;
        pin.hold(static_cast<IRpcProxyBuffer_oa *>(this));
        void *ch_raw = nullptr;
        GUID ch_iid = IID_IRpcChannelBuffer_oa;
        HRESULT hr;
        { tt::AppCall app; hr = channel->QueryInterface(ch_iid, &ch_raw); }
        if (hr < 0 || !ch_raw) return hr < 0 ? hr : E_NOINTERFACE;
        auto *next = tt::ComBoxNode<IRpcChannelBuffer_oa>::adopt(static_cast<IRpcChannelBuffer_oa *>(ch_raw));
        if (!next) { tt::com_release_safe(static_cast<tt::IUnknown *>(ch_raw)); return E_OUTOFMEMORY; }
        tt::ComBoxNode<IRpcChannelBuffer_oa> *old = nullptr;
        {
            tt::SysvScopedLock l(mu_);
            old = chan_;
            chan_ = next;
        }
        if (old) old->release();
        return S_OK;
    }
    void WINAPI Disconnect() override
    {
        tt::ComBoxNode<IRpcChannelBuffer_oa> *old = nullptr;
        {
            tt::ScopedLock l(mu_);
            old = chan_;
            chan_ = nullptr;
        }
        if (old) old->release();
    }

    uint64_t dispatch_call(uint32_t slot, uint8_t *args, const uint64_t *fregs, uint32_t *pop)
    {
        *pop = (uint32_t)sizeof(void *);
        if (info_.is_dispatch_based && slot >= 3 && slot <= 6)
            return (uint64_t)(int64_t)invoke_dispatch(slot, args, pop);
        const PsoaMethod *pm = nullptr;
        for (const auto &m : info_.methods) if (m.slot == slot) { pm = &m; break; }
        if (!pm) return (uint64_t)(int64_t)E_NOTIMPL;
        *pop = pm->stack_pop;
        PsoaWr w;
        size_t aoff = sizeof(void *);
        std::vector<void *> out_ptrs(pm->params.size(), nullptr);
        for (size_t i = 0; i < pm->params.size() && w.ok; i++) {
            const PsoaParam &pp = pm->params[i];
            uint32_t sb = psoa_vt_stack_bytes(pp.vt, pp.is_ptr);
            uint8_t *ap = args + aoff;
            if (TT_64 && fregs && !pp.is_ptr && (pp.vt == VT_R4 || pp.vt == VT_R8 || pp.vt == VT_DATE) && aoff <= 24)
                memcpy(ap, &fregs[aoff / 8], 8);
            if (pp.is_ptr) {
                void *ptr = nullptr;
                memcpy(&ptr, ap, sizeof ptr);
                out_ptrs[i] = ptr;
                if (pp.is_in) {
                    w.u8(ptr ? 1 : 0);
                    if (ptr) {
                        size_t psz = psoa_vt_pointee_size(pp.vt);
                        if (!tt_mem_readable(ptr, psz)) return (uint64_t)(int64_t)E_POINTER;
                        psoa_marshal_val(w, pp.vt, pp.iface_iid, ptr);
                    }
                } else if (pp.is_out) {
                    w.u8(ptr ? 1 : 0);
                }
            } else {
                const void *vptr = ap;
                if (TT_64 && (pp.vt == VT_VARIANT || pp.vt == VT_DECIMAL)) {
                    memcpy(&vptr, ap, sizeof vptr);
                    if (!vptr || !tt_mem_readable(vptr, psoa_vt_pointee_size(pp.vt))) return (uint64_t)(int64_t)E_POINTER;
                }
                if (pp.is_in) psoa_marshal_val(w, pp.vt, pp.iface_iid, vptr);
            }
            aoff += sb;
        }
        tt::TryBuf rep;
        HRESULT hr = send_call(slot, w, rep);
        if (hr < 0) return (uint64_t)(int64_t)hr;
        PsoaRd r(rep.data(), rep.size());
        for (size_t i = 0; i < pm->params.size() && r.ok; i++) {
            const PsoaParam &pp = pm->params[i];
            if (!pp.is_out || !pp.is_ptr) continue;
            uint8_t pres = r.u8();
            if (!pres) continue;
            void *dst = out_ptrs[i];
            size_t psz = psoa_vt_pointee_size(pp.vt);
            uint8_t tmp[32] = {};
            psoa_unmarshal_val(r, pp.vt, pp.iface_iid, tmp);
            if (r.ok) {
                if (dst && tt_mem_writable(dst, psz)) {
                    if (pp.is_in) psoa_free_val(pp.vt, dst);
                    memcpy(dst, tmp, psz);
                } else {
                    psoa_free_val(pp.vt, tmp);
                    r.ok = false;
                }
            }
        }
        uint64_t ret = r.u64();
        return r.ok ? ret : (uint64_t)(int64_t)E_UNEXPECTED_OA;
    }

    static uint64_t thunk_call(uint32_t slot, uint8_t *args, const uint64_t *fregs, uint32_t *pop)
    {
        void *itf = nullptr;
        memcpy(&itf, args, sizeof itf);
        if (!itf) { *pop = (uint32_t)sizeof(void *); return (uint64_t)(int64_t)E_INVALIDARG; }
        return from_itf(itf)->dispatch_call(slot, args, fregs, pop);
    }
};
} // namespace

extern "C" {
#if TT_64
WINAPI TT_NOSP uint64_t tt_psoa_proxy_call(uint32_t slot, uint8_t *args, uint64_t *fregs)
{
    uint32_t pop = 0;
    return PSOAProxyBuffer::thunk_call(slot, args, fregs, &pop);
}
#else
__attribute__((cdecl, used)) uint32_t tt_psoa_proxy_call32(uint32_t slot, uint8_t *args, uint32_t *pop)
{
    uint32_t n = 4;
    uint32_t r = (uint32_t)PSOAProxyBuffer::thunk_call(slot, args, nullptr, &n);
    *pop = n ? n : 4;
    return r;
}
#endif
}

namespace {
class PSOAStubBuffer final : public tt::Com<PSOAStubBuffer, IRpcStubBuffer_oa> {
    LONG own_refs_ = 1;
    GUID iid_;
    PsoaIfaceInfo info_;
    tt::ComBoxNode<tt::IUnknown> *server_ = nullptr;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    static void release_box(void *p) { static_cast<tt::ComBoxNode<tt::IUnknown> *>(p)->release(); }

    HRESULT send_reply(RPCOLEMESSAGE_oa *msg, IRpcChannelBuffer_oa *ch, const PsoaWr &w)
    {
        if (!w.ok) return E_OUTOFMEMORY;
        msg->cbBuffer = (ULONG)w.buf.size();
        GUID giid = iid_;
        HRESULT hr;
        { tt::AppCall app; hr = ch->GetBuffer(msg, giid); }
        if (hr < 0) return hr;
        if (w.buf.size()) {
            if (!msg->Buffer || !tt_poke_copy(msg->Buffer, w.buf.data(), w.buf.size())) return E_OUTOFMEMORY;
        }
        return S_OK;
    }

    /* Win11 rpcrt4!NdrConvert2 in-place big-endian -> little-endian pass for IDispatch::RemoteInvoke
     * when (msg->dataRepresentation & NDR_INT_REP_MASK) == 0 (DCE/RPC big-endian). */
    static bool psoa_ndr_convert_invoke_be(uint8_t *buf, size_t len, DWORD *rpc_exc)
    {
        size_t pos = 0;
        auto align = [&](size_t a) { pos = (pos + (a - 1u)) & ~(a - 1u); };
        auto swap16 = [&]() -> bool {
            if (pos > len || len - pos < 2u) return false;
            std::swap(buf[pos], buf[pos + 1]);
            pos += 2u;
            return true;
        };
        auto swap32 = [&](uint32_t *out = nullptr) -> bool {
            if (pos > len || len - pos < 4u) return false;
            std::swap(buf[pos], buf[pos + 3]);
            std::swap(buf[pos + 1], buf[pos + 2]);
            if (out) memcpy(out, buf + pos, 4u);
            pos += 4u;
            return true;
        };
        auto fail = [&]() -> bool { *rpc_exc = ndr::RPC_X_BAD_STUB_DATA; return false; };

        if (!swap32()) return fail();                                       /* dispIdMember */
        if (!swap32() || !swap16() || !swap16() || len - pos < 8u) return fail(); /* riid */
        pos += 8u;
        if (!swap32() || !swap32()) return fail();                          /* lcid, dwFlags */
        uint32_t rgv_ref = 0, rgn_ref = 0;
        if (!swap32(&rgv_ref) || !swap32(&rgn_ref) || !swap32() || !swap32()) return fail();

        auto conv_arr = [&](bool is_var) -> bool {
            align(4);
            uint32_t mc = 0;
            if (!swap32(&mc)) return false;
            /* Win11 NdrConformantArrayConvert treats max_count as signed: <= 0 skips convert loop
             * so unmarshal raises RPC_S_INVALID_BOUND (1734); > 0 validates buffer bounds (1783). */
            int32_t cnt = (int32_t)mc;
            if (cnt <= 0) return true;
            if ((size_t)cnt > (len - pos) / 4u) return false;
            for (int32_t i = 0; i < cnt; i++) {
                uint32_t v = 0;
                if (!swap32(&v)) return false;
                if (is_var && v != 0) return false;
            }
            return true;
        };

        if (rgv_ref && !conv_arr(true)) return fail();
        if (rgn_ref && !conv_arr(false)) return fail();
        align(4);
        if (!swap32()) return fail();          /* cVarRef */
        if (!conv_arr(false)) return fail();   /* rgVarRefIdx */
        if (!conv_arr(true)) return fail();    /* rgVarRef */
        return true;
    }

    HRESULT invoke_dispatch_stub(tt::IUnknown *srv, RPCOLEMESSAGE_oa *msg, IRpcChannelBuffer_oa *ch, DWORD *rpc_exc)
    {
        if (!tt_probe_com_slots(srv, { 3, 4, 5, 6 }, true)) return E_NOINTERFACE;
        auto *disp = static_cast<IDispatch *>(srv);
        /* Snapshot guest message buffer once into an 8-byte-aligned copy (no TOCTOU, no per-variant recopy) */
        size_t cb = (size_t)msg->cbBuffer;
        std::vector<uint64_t> snap;
        if (cb) {
            if (cb > SIZE_MAX - 7u) return E_OUTOFMEMORY;
            size_t nq = (cb + 7u) / 8u;
            if (!tt::try_alloc_probe(nq * 8u)) return E_OUTOFMEMORY;
            snap.assign(nq, 0);
            if (!msg->Buffer || !tt_peek_copy(snap.data(), msg->Buffer, cb)) return E_INVALIDARG;
        }
        if (msg->iMethod == 6 && (msg->dataRepresentation & 0x000000F0u) == 0u) {
            if (!psoa_ndr_convert_invoke_be(cb ? reinterpret_cast<uint8_t *>(snap.data()) : nullptr, cb, rpc_exc))
                return E_INVALIDARG;
        }
        PsoaRd r(cb ? static_cast<const void *>(snap.data()) : nullptr, cb);
        PsoaWr w;
        if (msg->iMethod == 3) {
            UINT cnt = 0;
            HRESULT hr = S_OK;
            struct A { IDispatch *d; UINT *c; HRESULT hr; } a{ disp, &cnt, S_OK };
            DWORD code = 0;
            bool ok;
            { tt::AppCall app; ok = tt_seh_guard([](void *p) { auto *x = (A *)p; x->hr = x->d->GetTypeInfoCount(x->c); }, &a, nullptr, nullptr, &code); }
            if (!ok) return RPC_E_SERVERFAULT_OA;
            hr = a.hr;
            w.u32(cnt); w.u32((uint32_t)hr);
            return send_reply(msg, ch, w);
        }
        if (msg->iMethod == 4) {
            UINT it = r.u32(); LCID lcid = r.u32();
            if (!r.ok) { *rpc_exc = ndr::RPC_X_BAD_STUB_DATA; return E_INVALIDARG; }
            ITypeInfo *ti = nullptr;
            struct A { IDispatch *d; UINT i; LCID l; ITypeInfo **t; HRESULT hr; } a{ disp, it, lcid, &ti, S_OK };
            DWORD code = 0;
            bool ok;
            { tt::AppCall app; ok = tt_seh_guard([](void *p) { auto *x = (A *)p; x->hr = x->d->GetTypeInfo(x->i, x->l, x->t); }, &a, nullptr, nullptr, &code); }
            if (!ok) return RPC_E_SERVERFAULT_OA;
            w.iface(ti, IID_ITypeInfo);
            if (ti) tt::com_release_safe(ti);
            w.u32((uint32_t)a.hr);
            return send_reply(msg, ch, w);
        }
        if (msg->iMethod == 5) {
            GUID giid = r.guid();
            uint32_t max_names = r.u32();
            if (!r.ok) { *rpc_exc = ndr::RPC_X_BAD_STUB_DATA; return E_INVALIDARG; }
            if (max_names > 0x7FFFFFFFu) { *rpc_exc = ndr::RPC_S_INVALID_BOUND; return E_INVALIDARG; }
            if ((size_t)max_names > (r.len - r.pos) / 4u) { *rpc_exc = ndr::RPC_X_BAD_STUB_DATA; return E_INVALIDARG; }
            std::vector<uint32_t> nrefs;
            std::vector<std::u16string> sbuf;
            std::vector<WCHAR *> ptrs;
            std::vector<DISPID> ids;
            if (max_names) {
                size_t rb = 0, sb = 0, pb = 0, ib = 0, total = 0;
                if ((size_t)max_names > nrefs.max_size() || (size_t)max_names > sbuf.max_size() ||
                    (size_t)max_names > ptrs.max_size() || (size_t)max_names > ids.max_size() ||
                    !tt::checked_mul((size_t)max_names, sizeof(uint32_t), &rb) ||
                    !tt::checked_mul((size_t)max_names, sizeof(std::u16string), &sb) ||
                    !tt::checked_mul((size_t)max_names, sizeof(WCHAR *), &pb) ||
                    !tt::checked_mul((size_t)max_names, sizeof(DISPID), &ib) ||
                    !tt::checked_add(rb, sb, &total) ||
                    !tt::checked_add(total, pb, &total) ||
                    !tt::checked_add(total, ib, &total) ||
                    !tt::try_alloc_probe(total))
                    return E_OUTOFMEMORY;
                nrefs.resize(max_names);
                sbuf.resize(max_names);
                ptrs.resize(max_names, nullptr);
                ids.resize(max_names, MEMBERID_NIL);
            }
            for (UINT i = 0; i < max_names && r.ok; i++) nrefs[i] = r.u32();
            for (UINT i = 0; i < max_names && r.ok; i++) {
                if (nrefs[i]) {
                    sbuf[i] = psoa_ndr_unmarshal_lpolestr(r, rpc_exc);
                    ptrs[i] = (WCHAR *)sbuf[i].c_str();
                }
            }
            r.align(4);
            UINT cNames = r.u32();
            LCID lcid = r.u32();
            if (!r.ok || cNames != max_names) {
                if (!*rpc_exc) *rpc_exc = ndr::RPC_X_BAD_STUB_DATA;
                return E_INVALIDARG;
            }
            struct A { IDispatch *d; GUID g; WCHAR **n; UINT c; LCID l; DISPID *id; HRESULT hr; } a{ disp, giid, ptrs.data(), cNames, lcid, ids.data(), S_OK };
            DWORD code = 0;
            bool ok;
            { tt::AppCall app; ok = tt_seh_guard([](void *p) { auto *x = (A *)p; x->hr = x->d->GetIDsOfNames(x->g, x->n, x->c, x->l, x->id); }, &a, nullptr, nullptr, &code); }
            if (!ok) return RPC_E_SERVERFAULT_OA;
            w.u32(cNames);
            for (UINT i = 0; i < cNames; i++) w.u32((uint32_t)ids[i]);
            w.u32((uint32_t)a.hr);
            return send_reply(msg, ch, w);
        }
        if (msg->iMethod == 6) {
            /* MS-OAUT 3.1.4.4 IDispatch::RemoteInvoke NDR unmarshal (deferred NdrCorrelationPass) */
            DISPID dispId = (DISPID)r.u32();
            GUID giid = r.guid();
            LCID lcid = r.u32();
            uint32_t dwFlags = r.u32();
            uint32_t rgv_ref = r.u32(), rgn_ref = r.u32(), cArgs = r.u32(), cNamed = r.u32();
            if (!r.ok) {
                *rpc_exc = ndr::RPC_X_BAD_STUB_DATA;
                return E_INVALIDARG;
            }
            std::vector<VARIANT> vargs;
            struct ClearArgs {
                std::vector<VARIANT> &v;
                ~ClearArgs() {
                    ULONG fl = 3u /* MSHCTX_INPROC */;
                    for (auto &x : v) tt_VARIANT_UserFree(&fl, &x);
                }
            } ca{ vargs };
            uint32_t rgv_max = 0;
            if (rgv_ref) {
                rgv_max = r.u32();
                if (!r.ok) { *rpc_exc = ndr::RPC_X_BAD_STUB_DATA; return E_INVALIDARG; }
                if (rgv_max > 0x7FFFFFFFu) { *rpc_exc = ndr::RPC_S_INVALID_BOUND; return E_INVALIDARG; }
                if ((size_t)rgv_max > (r.len - r.pos) / 4u) {
                    *rpc_exc = ndr::RPC_X_BAD_STUB_DATA;
                    return E_INVALIDARG;
                }
                if (rgv_max) {
                    size_t vb = 0;
                    if ((size_t)rgv_max > vargs.max_size() || !tt::checked_mul((size_t)rgv_max, sizeof(VARIANT), &vb) || !tt::try_alloc_probe(vb))
                        return E_OUTOFMEMORY;
                    vargs.resize(rgv_max);
                    for (UINT i = 0; i < rgv_max; i++) tt_VariantInit(&vargs[i]);
                    for (UINT i = 0; i < rgv_max && r.ok; i++) psoa_ndr_unmarshal_variant(r, vargs[i], rpc_exc);
                    if (!r.ok) { if (!*rpc_exc) *rpc_exc = ndr::RPC_X_BAD_STUB_DATA; return E_INVALIDARG; }
                }
            }
            std::vector<DISPID> named;
            uint32_t rgn_max = 0;
            if (rgn_ref) {
                r.align(4);
                rgn_max = r.u32();
                if (!r.ok) { *rpc_exc = ndr::RPC_X_BAD_STUB_DATA; return E_INVALIDARG; }
                if (rgn_max > 0x7FFFFFFFu) { *rpc_exc = ndr::RPC_S_INVALID_BOUND; return E_INVALIDARG; }
                if ((size_t)rgn_max > (r.len - r.pos) / 4u) {
                    *rpc_exc = ndr::RPC_X_BAD_STUB_DATA;
                    return E_INVALIDARG;
                }
                if (rgn_max) {
                    size_t nb = 0;
                    if ((size_t)rgn_max > named.max_size() || !tt::checked_mul((size_t)rgn_max, sizeof(DISPID), &nb) || !tt::try_alloc_probe(nb))
                        return E_OUTOFMEMORY;
                    named.resize(rgn_max);
                    for (UINT i = 0; i < rgn_max && r.ok; i++) named[i] = (DISPID)r.u32();
                    if (!r.ok) { *rpc_exc = ndr::RPC_X_BAD_STUB_DATA; return E_INVALIDARG; }
                }
            }
            r.align(4);
            uint32_t cVarRef = r.u32();
            uint32_t idx_max = r.u32();
            if (!r.ok) { *rpc_exc = ndr::RPC_X_BAD_STUB_DATA; return E_INVALIDARG; }
            if (idx_max > 0x7FFFFFFFu) { *rpc_exc = ndr::RPC_S_INVALID_BOUND; return E_INVALIDARG; }
            if ((size_t)idx_max > (r.len - r.pos) / 4u) {
                *rpc_exc = ndr::RPC_X_BAD_STUB_DATA;
                return E_INVALIDARG;
            }
            std::vector<uint32_t> vref_idx;
            if (idx_max) {
                size_t ib = 0;
                if ((size_t)idx_max > vref_idx.max_size() || !tt::checked_mul((size_t)idx_max, sizeof(uint32_t), &ib) || !tt::try_alloc_probe(ib))
                    return E_OUTOFMEMORY;
                vref_idx.resize(idx_max);
                for (UINT i = 0; i < idx_max && r.ok; i++) vref_idx[i] = r.u32();
                if (!r.ok) { *rpc_exc = ndr::RPC_X_BAD_STUB_DATA; return E_INVALIDARG; }
            }
            r.align(4);
            uint32_t ref_max = r.u32();
            if (!r.ok) { *rpc_exc = ndr::RPC_X_BAD_STUB_DATA; return E_INVALIDARG; }
            if (ref_max > 0x7FFFFFFFu) { *rpc_exc = ndr::RPC_S_INVALID_BOUND; return E_INVALIDARG; }
            if ((size_t)ref_max > (r.len - r.pos) / 4u) {
                *rpc_exc = ndr::RPC_X_BAD_STUB_DATA;
                return E_INVALIDARG;
            }
            std::vector<VARIANT> vrefs;
            ClearArgs cr{ vrefs };
            if (ref_max) {
                size_t vb = 0;
                if ((size_t)ref_max > vrefs.max_size() || !tt::checked_mul((size_t)ref_max, sizeof(VARIANT), &vb) || !tt::try_alloc_probe(vb))
                    return E_OUTOFMEMORY;
                vrefs.resize(ref_max);
                for (UINT i = 0; i < ref_max; i++) tt_VariantInit(&vrefs[i]);
                for (UINT i = 0; i < ref_max && r.ok; i++) psoa_ndr_unmarshal_variant(r, vrefs[i], rpc_exc);
                if (!r.ok) { if (!*rpc_exc) *rpc_exc = ndr::RPC_X_BAD_STUB_DATA; return E_INVALIDARG; }
            }
            /* Deferred NdrCorrelationPass + vref_idx bounds/uniqueness validation */
            if (cNamed > cArgs || (!rgv_ref && cArgs != 0) || (!rgn_ref && cNamed != 0) ||
                rgv_max != cArgs || rgn_max != cNamed || idx_max != cVarRef || ref_max != cVarRef ||
                cVarRef > cArgs) {
                *rpc_exc = ndr::RPC_X_BAD_STUB_DATA;
                return E_INVALIDARG;
            }
            if (cVarRef) {
                if (!tt::try_alloc_probe(cArgs)) return E_OUTOFMEMORY;
                std::vector<uint8_t> seen(cArgs, 0);
                for (UINT i = 0; i < cVarRef; i++) {
                    if (vref_idx[i] >= cArgs || seen[vref_idx[i]]) {
                        *rpc_exc = ndr::RPC_X_BAD_STUB_DATA;
                        return E_INVALIDARG;
                    }
                    seen[vref_idx[i]] = 1;
                }
            }
            /* Wire [in, out] rgVarRef entries into rgvarg[vref_idx[i]] before Invoke, then swap back */
            for (UINT i = 0; i < cVarRef; i++) std::swap(vargs[vref_idx[i]], vrefs[i]);
            bool want_res = (dwFlags & 0x00020000u) == 0;
            bool want_ei  = (dwFlags & 0x00040000u) == 0;
            bool want_ae  = (dwFlags & 0x00080000u) == 0;
            DISPPARAMS dp{ cArgs ? vargs.data() : nullptr, cNamed ? named.data() : nullptr, cArgs, cNamed };
            VARIANT res{}; tt_VariantInit(&res);
            EXCEPINFO ei{};
            UINT ae = 0;
            struct A { IDispatch *d; DISPID id; GUID g; LCID l; WORD fl; DISPPARAMS *dp; VARIANT *res; EXCEPINFO *ei; UINT *ae; HRESULT hr; }
                a{ disp, dispId, giid, lcid, (WORD)(dwFlags & 0xFFFFu), &dp, want_res ? &res : nullptr, want_ei ? &ei : nullptr, want_ae ? &ae : nullptr, S_OK };
            DWORD code = 0;
            bool ok;
            { tt::AppCall app; ok = tt_seh_guard([](void *p) { auto *x = (A *)p; x->hr = x->d->Invoke(x->id, x->g, x->l, x->fl, x->dp, x->res, x->ei, x->ae); }, &a, nullptr, nullptr, &code); }
            for (UINT i = 0; i < cVarRef; i++) std::swap(vargs[vref_idx[i]], vrefs[i]);
            if (!ok) {
                tt_VariantClear(&res);
                tt_SysFreeString(ei.bstrSource); tt_SysFreeString(ei.bstrDescription); tt_SysFreeString(ei.bstrHelpFile);
                return RPC_E_SERVERFAULT_OA;
            }
            psoa_ndr_marshal_variant(w, res);
            tt_VariantClear(&res);
            w.align(4);
            if (want_ei && ei.pfnDeferredFillIn && tt_code_callable((void *)ei.pfnDeferredFillIn)) {
                DWORD df_code = 0;
                bool df_ok;
                {
                    tt::AppCall app;
                    df_ok = tt_seh_guard([](void *p) { auto *x = (EXCEPINFO *)p; x->pfnDeferredFillIn(x); }, &ei, nullptr, nullptr, &df_code);
                }
                if (!df_ok) {
                    tt_SysFreeString(ei.bstrSource); tt_SysFreeString(ei.bstrDescription); tt_SysFreeString(ei.bstrHelpFile);
                    return RPC_E_SERVERFAULT_OA;
                }
            }
            w.u16(ei.wCode); w.u16(0u);
            psoa_ndr_marshal_bstr(w, ei.bstrSource);
            psoa_ndr_marshal_bstr(w, ei.bstrDescription);
            psoa_ndr_marshal_bstr(w, ei.bstrHelpFile);
            w.align(4);
            w.u32(ei.dwHelpContext); w.u32(0u); w.u32(0u); w.u32((uint32_t)ei.scode);
            tt_SysFreeString(ei.bstrSource); tt_SysFreeString(ei.bstrDescription); tt_SysFreeString(ei.bstrHelpFile);
            w.u32(ae);
            w.u32(cVarRef);
            for (UINT i = 0; i < cVarRef && w.ok; i++) psoa_ndr_marshal_variant(w, vrefs[i]);
            w.align(4);
            w.u32((uint32_t)a.hr);
            return send_reply(msg, ch, w);
        }
        return E_NOTIMPL;
    }

public:
    explicit PSOAStubBuffer(const GUID &iid, PsoaIfaceInfo &&info) : iid_(iid), info_(std::move(info)) {}
    ~PSOAStubBuffer()
    {
        pthread_mutex_destroy(&mu_);
    }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<PSOAStubBuffer *>(p);
        if (!self || tt_unwind_ending) return;
        tt::ComBoxNode<tt::IUnknown> *old = nullptr;
        {
            tt::SysvScopedLock l(self->mu_);
            old = self->server_;
            self->server_ = nullptr;
        }
        if (old) {
            tt::UnwindUndo retry(self, destroy);
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            old->release();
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
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_IRpcStubBuffer_oa });
    }
    static bool probe_iunk(const void *p) { return tt_probe_com_iface(p, 3, true); }
    HRESULT WINAPI Connect(tt::IUnknown *server) override
    {
        tt::CallRefs refs;
        AddRef();
        refs.hold(this);
        tt::ComBoxNode<tt::IUnknown> *next = nullptr;
        if (server) {
            if (!probe_iunk(server)) return E_INVALIDARG;
            void *obj = nullptr;
            GUID giid = iid_;
            HRESULT hr;
            { tt::AppCall app; hr = server->QueryInterface(giid, &obj); }
            if (hr >= 0 && obj && probe_iunk(obj)) {
                next = tt::ComBoxNode<tt::IUnknown>::adopt(static_cast<tt::IUnknown *>(obj));
            } else {
                { tt::AppCall app; server->AddRef(); }
                next = tt::ComBoxNode<tt::IUnknown>::adopt(server);
            }
            if (!next) return E_OUTOFMEMORY;
        }
        tt::ComBoxNode<tt::IUnknown> *old = nullptr;
        pthread_mutex_lock(&mu_);
        old = server_;
        server_ = next;
        pthread_mutex_unlock(&mu_);
        if (old) old->release();
        return S_OK;
    }
    void WINAPI Disconnect() override
    {
        tt::ComBoxNode<tt::IUnknown> *old = nullptr;
        pthread_mutex_lock(&mu_);
        old = server_;
        server_ = nullptr;
        pthread_mutex_unlock(&mu_);
        if (old) old->release();
    }
    HRESULT WINAPI invoke_inner(void *msg_raw, tt::IUnknown *chan_raw, DWORD *rpc_exc)
    {
        if (!msg_raw || !chan_raw || !tt_mem_writable(msg_raw, sizeof(RPCOLEMESSAGE_oa))) return E_INVALIDARG;
        if (!tt_probe_com_slots(chan_raw, { 0, 1, 2 }, false)) return E_INVALIDARG;
        auto *msg = static_cast<RPCOLEMESSAGE_oa *>(msg_raw);
        if (msg->cbBuffer && (!msg->Buffer || !tt_mem_readable(msg->Buffer, msg->cbBuffer))) return E_INVALIDARG;
        tt::CallRefs refs;
        AddRef();
        refs.hold(this);
        tt::ComBoxNode<tt::IUnknown> *keep = nullptr;
        {
            tt::SysvScopedLock l(mu_);
            keep = server_;
            if (keep) keep->pin();
        }
        if (!keep || !keep->ptr) return RPC_E_DISCONNECTED_OA;
        refs.hold(keep, release_box);
        void *ch_qi = nullptr;
        GUID chiid = IID_IRpcChannelBuffer_oa;
        HRESULT hr;
        { tt::AppCall app; hr = chan_raw->QueryInterface(chiid, &ch_qi); }
        IRpcChannelBuffer_oa *ch = (hr >= 0 && ch_qi) ? static_cast<IRpcChannelBuffer_oa *>(ch_qi)
                                                      : static_cast<IRpcChannelBuffer_oa *>(chan_raw);
        if (hr >= 0 && ch_qi) refs.hold(ch);
        if (!tt_probe_com_slots(ch, { 3 }, true)) return E_INVALIDARG;

        if (info_.is_dispatch_based && msg->iMethod >= 3 && msg->iMethod <= 6)
            return invoke_dispatch_stub(keep->ptr, msg, ch, rpc_exc);

        const PsoaMethod *pm = nullptr;
        for (const auto &m : info_.methods) if (m.slot == msg->iMethod) { pm = &m; break; }
        if (!pm) return E_NOTIMPL;
        if (!tt_probe_com_slots(keep->ptr, { pm->slot }, true)) return E_NOINTERFACE;
        void *fn_ptr = (*reinterpret_cast<void *const *const *>(keep->ptr))[pm->slot];
        if (!tt_code_callable(fn_ptr)) return E_FAIL;

        PsoaRd r(msg->Buffer, msg->cbBuffer);
        struct ParamStore { uint8_t buf[32] = {}; bool present = false; bool allocated = false; };
        std::vector<ParamStore> pstore(pm->params.size());
        struct StoreClean {
            const std::vector<PsoaParam> &params;
            std::vector<ParamStore> &st;
            ~StoreClean() {
                for (size_t i = 0; i < params.size(); i++)
                    if (st[i].allocated) psoa_free_val(params[i].vt, st[i].buf);
            }
        } sc{ pm->params, pstore };

        std::vector<uintptr_t> slots;
        slots.push_back(reinterpret_cast<uintptr_t>(keep->ptr));
        for (size_t i = 0; i < pm->params.size() && r.ok; i++) {
            const PsoaParam &pp = pm->params[i];
            if (pp.is_ptr) {
                uint8_t pres = r.u8();
                pstore[i].present = (pres != 0);
                if (pres && pp.is_in) {
                    psoa_unmarshal_val(r, pp.vt, pp.iface_iid, pstore[i].buf);
                    if (r.ok) pstore[i].allocated = true;
                }
                slots.push_back(pres ? reinterpret_cast<uintptr_t>(pstore[i].buf) : 0);
            } else {
                if (pp.is_in) {
                    psoa_unmarshal_val(r, pp.vt, pp.iface_iid, pstore[i].buf);
                    if (r.ok) pstore[i].allocated = true;
                }
                if (TT_64) {
                    if (pp.vt == VT_VARIANT || pp.vt == VT_DECIMAL) {
                        slots.push_back(reinterpret_cast<uintptr_t>(pstore[i].buf));
                    } else {
                        uintptr_t v = 0;
                        memcpy(&v, pstore[i].buf, std::min<size_t>(psoa_vt_pointee_size(pp.vt), sizeof v));
                        slots.push_back(v);
                    }
                } else {
                    uint32_t sb = psoa_vt_stack_bytes(pp.vt, false);
                    for (uint32_t k = 0; k < sb; k += 4) {
                        uintptr_t v = 0;
                        memcpy(&v, pstore[i].buf + k, 4);
                        slots.push_back(v);
                    }
                }
            }
        }
        if (!r.ok) return E_INVALIDARG;

        struct InvArg { void *fn; const uintptr_t *sl; size_t n; uintptr_t ret; } ia{ fn_ptr, slots.data(), slots.size(), 0 };
        DWORD code = 0;
        bool ok;
        { tt::AppCall app; ok = tt_seh_guard([](void *p) { auto *a = (InvArg *)p; a->ret = tt_orpc_invoke(a->fn, a->sl, a->n); }, &ia, nullptr, nullptr, &code); }
        for (size_t i = 0; i < pm->params.size(); i++)
            if (pm->params[i].is_ptr && pm->params[i].is_out && pstore[i].present) pstore[i].allocated = true;
        if (!ok) return RPC_E_SERVERFAULT_OA;

        PsoaWr w;
        for (size_t i = 0; i < pm->params.size() && w.ok; i++) {
            const PsoaParam &pp = pm->params[i];
            if (!pp.is_out || !pp.is_ptr) continue;
            w.u8(pstore[i].present ? 1 : 0);
            if (pstore[i].present) psoa_marshal_val(w, pp.vt, pp.iface_iid, pstore[i].buf);
        }
        w.u64((uint64_t)(int64_t)(intptr_t)ia.ret);
        return send_reply(msg, ch, w);
    }
    HRESULT WINAPI TT_NOSP Invoke(void *msg_raw, tt::IUnknown *chan_raw) override
    {
        DWORD rpc_exc = 0;
        HRESULT hr = invoke_inner(msg_raw, chan_raw, &rpc_exc);
        if (rpc_exc) {
            psoa_disp_rpc_raise(rpc_exc);
            return (HRESULT)(0x80070000u | (rpc_exc & 0xFFFFu));
        }
        return hr;
    }
    IRpcStubBuffer_oa *WINAPI IsIIDSupported(const GUID &iid) override
    {
        const GUID *p = tt_refiid_ptr(iid);
        if (!p || !tt_mem_readable(p, sizeof(GUID)) || !(*p == iid_)) return nullptr;
        AddRef();
        return this;
    }
    ULONG WINAPI CountRefs() override
    {
        pthread_mutex_lock(&mu_);
        ULONG n = server_ ? 1u : 0u;
        pthread_mutex_unlock(&mu_);
        return n;
    }
    HRESULT WINAPI DebugServerQueryInterface(void **ppv) override
    {
        if (!ppv || !tt_mem_writable(ppv, sizeof(void *))) return E_POINTER;
        *ppv = nullptr;
        tt::ComBoxNode<tt::IUnknown> *keep = nullptr;
        pthread_mutex_lock(&mu_);
        keep = server_;
        if (keep) keep->pin();
        pthread_mutex_unlock(&mu_);
        if (!keep) return E_NOINTERFACE;
        tt::CallRefs refs;
        refs.hold(keep, release_box);
        tt::IUnknown *raw = keep->ptr;
        if (!raw || !tt::com_addref_safe(raw)) return E_NOINTERFACE;
        refs.hold(raw, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
        if (!tt_poke(ppv, static_cast<void *>(raw))) return E_POINTER;
        refs.give(raw);
        return S_OK;
    }
    void WINAPI DebugServerRelease(void *pv) override
    {
        tt::com_release_safe(static_cast<tt::IUnknown *>(pv));
    }
};

class PSOAFactoryBuffer final : public tt::Com<PSOAFactoryBuffer, IPSFactoryBuffer_oa> {
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_IPSFactoryBuffer_oa });
    }
    HRESULT WINAPI CreateProxy(tt::IUnknown *outer, const GUID &iid, void **proxy, void **ppv) override
    {
        if (!proxy || !ppv || !tt_mem_writable(proxy, sizeof(void *)) || !tt_mem_writable(ppv, sizeof(void *)))
            return E_POINTER;
        *proxy = nullptr;
        *ppv = nullptr;
        const GUID *p = tt_refiid_ptr(iid);
        if (!p || !tt_mem_readable(p, sizeof(GUID))) return E_INVALIDARG;
        GUID g{};
        memcpy(&g, p, sizeof g);
        if (outer && !tt_probe_com_slots(outer, { 0, 1, 2 }, false)) return E_INVALIDARG;
        auto *info = new (std::nothrow) PsoaIfaceInfo();
        if (!info) return E_OUTOFMEMORY;
        tt::UnwindUndo info_u(info, [](void *x) { delete static_cast<PsoaIfaceInfo *>(x); });
        HRESULT hr = psoa_build_info(g, *info);
        if (hr < 0) { info_u.end(); delete info; return hr; }
        auto *pb = new (std::nothrow) PSOAProxyBuffer(std::move(*info), outer);
        info_u.end();
        delete info;
        if (!pb) return E_OUTOFMEMORY;
        if (outer) {
            tt::UnwindUndo pb_u(pb, [](void *x) { static_cast<PSOAProxyBuffer *>(x)->Release(); });
            { tt::AppCall app; outer->AddRef(); }
            pb_u.end();
        } else {
            pb->AddRef();
        }
        if (!tt_poke(proxy, static_cast<void *>(static_cast<IRpcProxyBuffer_oa *>(pb))) ||
            !tt_poke(ppv, static_cast<void *>(&pb->itf_sub))) {
            tt_poke(proxy, static_cast<void *>(nullptr));
            if (outer) { tt::AppCall app; tt::com_release_safe(outer); }
            else pb->Release();
            pb->Release();
            return E_POINTER;
        }
        return S_OK;
    }
    HRESULT WINAPI CreateStub(const GUID &iid, tt::IUnknown *server, void **stub) override
    {
        if (!stub || !tt_mem_writable(stub, sizeof(void *))) return E_POINTER;
        *stub = nullptr;
        const GUID *p = tt_refiid_ptr(iid);
        if (!p || !tt_mem_readable(p, sizeof(GUID))) return E_INVALIDARG;
        GUID g{};
        memcpy(&g, p, sizeof g);
        auto *info = new (std::nothrow) PsoaIfaceInfo();
        if (!info) return E_OUTOFMEMORY;
        tt::UnwindUndo info_u(info, [](void *x) { delete static_cast<PsoaIfaceInfo *>(x); });
        HRESULT hr = psoa_build_info(g, *info);
        if (hr < 0) { info_u.end(); delete info; return hr; }
        auto *sb = new (std::nothrow) PSOAStubBuffer(g, std::move(*info));
        info_u.end();
        delete info;
        if (!sb) return E_OUTOFMEMORY;
        tt::UnwindUndo sb_u(sb, [](void *x) { static_cast<PSOAStubBuffer *>(x)->Release(); });
        if (server) {
            hr = sb->Connect(server);
            if (hr < 0) { sb_u.end(); sb->Release(); return hr; }
        }
        if (!tt_poke(stub, static_cast<void *>(static_cast<IRpcStubBuffer_oa *>(sb)))) {
            sb_u.end();
            sb->Release();
            return E_POINTER;
        }
        sb_u.end();
        return S_OK;
    }
};

HRESULT create_psoa_factory(const GUID &iid, void **out)
{
    auto *f = new (std::nothrow) PSOAFactoryBuffer();
    if (!f) return E_OUTOFMEMORY;
    HRESULT hr = f->QueryInterface(iid, out);
    f->Release();
    return hr;
}
} // namespace

TT_COM_CLASS(PSOAInterface, CLSID_PSOAInterface, create_psoa_factory)
TT_COM_CLASS(PSDispatch, CLSID_PSDispatch, create_psoa_factory)

TT_EXPORTS("oleaut32", oleaut32_typelib,
    TT_X(LoadTypeLib), TT_X(LoadTypeLibEx), TT_X(LoadRegTypeLib), TT_X(RegisterTypeLib), TT_X(RegisterTypeLibForUser),
    TT_X(UnRegisterTypeLib), TT_X(UnRegisterTypeLibForUser), TT_X(QueryPathOfRegTypeLib), TT_X(OaEnablePerUserTLibRegistration),
    TT_X(ClearCustData), TT_X(DispGetIDsOfNames), TT_X(DispInvoke), TT_X(DispGetParam), TT_X(DispCallFunc), TT_X(CreateStdDispatch))
