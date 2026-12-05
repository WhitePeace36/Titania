/*
 * libFuzzer harness for src/usrmarshal.cpp (BSTR, VARIANT, SAFEARRAY, HGLOBAL, HBITMAP, HPALETTE,
 * CLIPFORMAT, HWND/RemotableHandle, WdtpInterfacePointer) and src/ndr.cpp (ndr::Eng wire unmarshaling
 * across MIDL type descriptors).
 *
 * Byte 0 selects the wire target (0..8: usrmarshal, 9..15: NDR engine types).
 * Byte 1 selects MSHCTX (bits 0..1) and starting buffer alignment offset (bits 2..3).
 * Remaining bytes are placed into an exact-sized heap buffer with BufferEnd enforced so ASan catches
 * any 1-byte overrun, and every allocated object is freed so LSan verifies zero leaks on both success
 * and error paths.
 */
#include "fuzz_common.h"
#include "oleauto.h"
#include "istream.h"
#include "ndr_engine.h"
#include <stdlib.h>
#include <string.h>
#include <string>
#include <unordered_map>
#include <vector>

extern "C" {
WINAPI ULONG tt_BSTR_UserSize(ULONG *, ULONG, BSTR *);
WINAPI unsigned char *tt_BSTR_UserMarshal(ULONG *, unsigned char *, BSTR *);
WINAPI unsigned char *tt_BSTR_UserUnmarshal(ULONG *, unsigned char *, BSTR *);
WINAPI void tt_BSTR_UserFree(ULONG *, BSTR *);

WINAPI ULONG tt_VARIANT_UserSize(ULONG *, ULONG, VARIANT *);
WINAPI unsigned char *tt_VARIANT_UserMarshal(ULONG *, unsigned char *, VARIANT *);
WINAPI unsigned char *tt_VARIANT_UserUnmarshal(ULONG *, unsigned char *, VARIANT *);
WINAPI void tt_VARIANT_UserFree(ULONG *, VARIANT *);

WINAPI ULONG tt_LPSAFEARRAY_UserSize(ULONG *, ULONG, SAFEARRAY **);
WINAPI unsigned char *tt_LPSAFEARRAY_UserMarshal(ULONG *, unsigned char *, SAFEARRAY **);
WINAPI unsigned char *tt_LPSAFEARRAY_UserUnmarshal(ULONG *, unsigned char *, SAFEARRAY **);
WINAPI void tt_LPSAFEARRAY_UserFree(ULONG *, SAFEARRAY **);

WINAPI ULONG tt_HWND_UserSize(ULONG *, ULONG, HANDLE *);
WINAPI unsigned char *tt_HWND_UserMarshal(ULONG *, unsigned char *, HANDLE *);
WINAPI unsigned char *tt_HWND_UserUnmarshal(ULONG *, unsigned char *, HANDLE *);
WINAPI void tt_HWND_UserFree(ULONG *, HANDLE *);

WINAPI ULONG tt_CLIPFORMAT_UserSize(ULONG *, ULONG, WORD *);
WINAPI unsigned char *tt_CLIPFORMAT_UserMarshal(ULONG *, unsigned char *, WORD *);
WINAPI unsigned char *tt_CLIPFORMAT_UserUnmarshal(ULONG *, unsigned char *, WORD *);
WINAPI void tt_CLIPFORMAT_UserFree(ULONG *, WORD *);

WINAPI ULONG tt_HGLOBAL_UserSize(ULONG *, ULONG, HANDLE *);
WINAPI unsigned char *tt_HGLOBAL_UserMarshal(ULONG *, unsigned char *, HANDLE *);
WINAPI unsigned char *tt_HGLOBAL_UserUnmarshal(ULONG *, unsigned char *, HANDLE *);
WINAPI void tt_HGLOBAL_UserFree(ULONG *, HANDLE *);

WINAPI ULONG tt_HBITMAP_UserSize(ULONG *, ULONG, HANDLE *);
WINAPI unsigned char *tt_HBITMAP_UserMarshal(ULONG *, unsigned char *, HANDLE *);
WINAPI unsigned char *tt_HBITMAP_UserUnmarshal(ULONG *, unsigned char *, HANDLE *);
WINAPI void tt_HBITMAP_UserFree(ULONG *, HANDLE *);

WINAPI ULONG tt_HPALETTE_UserSize(ULONG *, ULONG, HANDLE *);
WINAPI unsigned char *tt_HPALETTE_UserMarshal(ULONG *, unsigned char *, HANDLE *);
WINAPI unsigned char *tt_HPALETTE_UserUnmarshal(ULONG *, unsigned char *, HANDLE *);
WINAPI void tt_HPALETTE_UserFree(ULONG *, HANDLE *);

WINAPI ULONG tt_WdtpInterfacePointer_UserSize(ULONG *, ULONG, ULONG, tt::IUnknown *, const GUID &);
WINAPI unsigned char *tt_WdtpInterfacePointer_UserMarshal(ULONG *, ULONG, unsigned char *, tt::IUnknown *, const GUID &);
WINAPI unsigned char *tt_WdtpInterfacePointer_UserUnmarshal(ULONG *, unsigned char *, tt::IUnknown **, const GUID &);
WINAPI void tt_WdtpInterfacePointer_UserFree(tt::IUnknown *);
}

namespace {

DWORD g_raised = 0;

/* Minimal in-memory IStream_ for WdtpInterfacePointer and ndr::Eng interface pointers. */
struct FuzzStream final : IStream_ {
    ULONG refs = 1;
    std::vector<uint8_t> buf;
    size_t pos = 0;

    HRESULT WINAPI QueryInterface(const GUID &riid, void **out) override
    {
        if (!out) return E_POINTER;
        if (!memcmp(&riid, &IID_IUnknown, sizeof(GUID)) || !memcmp(&riid, &IID_IStream_, sizeof(GUID))) {
            *out = this;
            AddRef();
            return S_OK;
        }
        *out = nullptr;
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return ++refs; }
    ULONG WINAPI Release() override { ULONG r = --refs; if (!r) delete this; return r; }
    HRESULT WINAPI Read(void *dst, ULONG cb, ULONG *got) override
    {
        size_t avail = pos < buf.size() ? buf.size() - pos : 0;
        ULONG n = (ULONG)(cb < avail ? cb : avail);
        if (n) memcpy(dst, buf.data() + pos, n);
        pos += n;
        if (got) *got = n;
        return n == cb ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Write(const void *src, ULONG cb, ULONG *put) override
    {
        if (cb > (16u << 20)) return E_OUTOFMEMORY;
        if (pos + cb > buf.size()) buf.resize(pos + cb);
        if (cb) memcpy(buf.data() + pos, src, cb);
        pos += cb;
        if (put) *put = cb;
        return S_OK;
    }
    HRESULT WINAPI Seek(int64_t move, DWORD origin, uint64_t *npos) override
    {
        int64_t base = origin == 0 ? 0 : origin == 1 ? (int64_t)pos : (int64_t)buf.size();
        int64_t target = base + move;
        if (target < 0) return E_INVALIDARG;
        pos = (size_t)target;
        if (npos) *npos = pos;
        return S_OK;
    }
    HRESULT WINAPI SetSize(uint64_t sz) override { if (sz > (16u << 20)) return E_OUTOFMEMORY; buf.resize((size_t)sz); return S_OK; }
    HRESULT WINAPI CopyTo(IStream_ *, uint64_t, uint64_t *, uint64_t *) override { return E_NOTIMPL; }
    HRESULT WINAPI Commit(DWORD) override { return S_OK; }
    HRESULT WINAPI Revert() override { return S_OK; }
    HRESULT WINAPI LockRegion(uint64_t, uint64_t, DWORD) override { return E_NOTIMPL; }
    HRESULT WINAPI UnlockRegion(uint64_t, uint64_t, DWORD) override { return E_NOTIMPL; }
    HRESULT WINAPI Stat(STATSTG_ *st, DWORD) override { if (st) { memset(st, 0, sizeof *st); st->cbSize = buf.size(); } return S_OK; }
    HRESULT WINAPI Clone(IStream_ **) override { return E_NOTIMPL; }
};

/* Refcounted dummy COM object returned by CoUnmarshalInterface so LSan verifies Release(). */
struct FuzzUnk final : tt::IUnknown {
    ULONG refs = 1;
    std::vector<uint8_t> payload;
    HRESULT WINAPI QueryInterface(const GUID &riid, void **out) override
    {
        if (!out) return E_POINTER;
        if (!memcmp(&riid, &IID_IUnknown, sizeof(GUID))) { *out = this; AddRef(); return S_OK; }
        *out = nullptr;
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return ++refs; }
    ULONG WINAPI Release() override { ULONG r = --refs; if (!r) delete this; return r; }
};

/* Malloc-backed HGLOBAL shim (exact allocation sizes so ASan/LSan catch OOB and leaks). */
struct GlobalObj {
    uint8_t *data;
    size_t size;
};
std::unordered_map<HANDLE, GlobalObj> g_globals;

WINAPI HANDLE shim_GlobalAlloc(UINT, SIZE_T n)
{
    if (n > (16u << 20)) return nullptr;
    GlobalObj *o = new GlobalObj{ (uint8_t *)calloc(1, n ? n : 1), n };
    g_globals[o] = *o;
    return o;
}
WINAPI void *shim_GlobalLock(HANDLE h)
{
    auto it = g_globals.find(h);
    return it == g_globals.end() ? nullptr : it->second.data;
}
WINAPI BOOL shim_GlobalUnlock(HANDLE h) { return g_globals.find(h) != g_globals.end(); }
WINAPI SIZE_T shim_GlobalSize(HANDLE h)
{
    auto it = g_globals.find(h);
    return it == g_globals.end() ? 0 : it->second.size;
}
WINAPI HANDLE shim_GlobalFree(HANDLE h)
{
    auto it = g_globals.find(h);
    if (it == g_globals.end()) return h;
    free(it->second.data);
    g_globals.erase(it);
    delete (GlobalObj *)h;
    return nullptr;
}

/* Malloc-backed GDI BITMAP / HPALETTE shim: touches all expected bitmap/palette bytes so ASan catches OOB. */
struct BITMAP_ { LONG bmType, bmWidth, bmHeight, bmWidthBytes; WORD bmPlanes, bmBitsPixel; void *bmBits; };
struct GdiObj {
    bool is_bmp;
    BITMAP_ bm{};
    std::vector<uint8_t> bits;
    std::vector<uint8_t> pal_entries;
};
std::unordered_map<HANDLE, GdiObj *> g_gdi;

WINAPI HANDLE shim_CreateBitmapIndirect(const BITMAP_ *bm)
{
    if (!bm || bm->bmWidth < 0 || bm->bmHeight < 0 || bm->bmWidthBytes < 0 || !bm->bmPlanes) return nullptr;
    uint64_t sz = (uint64_t)bm->bmWidthBytes * (uint64_t)bm->bmHeight * (uint64_t)bm->bmPlanes;
    if (sz > (4u << 20)) return nullptr;
    GdiObj *o = new GdiObj{};
    o->is_bmp = true;
    o->bm = *bm;
    o->bm.bmBits = nullptr;
    o->bits.resize((size_t)sz);
    if (sz && bm->bmBits) memcpy(o->bits.data(), bm->bmBits, (size_t)sz);
    g_gdi[o] = o;
    return o;
}
WINAPI LONG shim_GetBitmapBits(HANDLE h, LONG cb, void *out)
{
    auto it = g_gdi.find(h);
    if (it == g_gdi.end() || !it->second->is_bmp) return 0;
    const auto &b = it->second->bits;
    if (!out) return (LONG)b.size();
    size_t n = (size_t)cb < b.size() ? (size_t)cb : b.size();
    if (n) memcpy(out, b.data(), n);
    return (LONG)n;
}
WINAPI int shim_GetObjectW(HANDLE h, int cb, void *out)
{
    auto it = g_gdi.find(h);
    if (it == g_gdi.end() || !it->second->is_bmp) return 0;
    if (!out) return (int)sizeof(BITMAP_);
    int n = cb < (int)sizeof(BITMAP_) ? cb : (int)sizeof(BITMAP_);
    if (n > 0) memcpy(out, &it->second->bm, (size_t)n);
    return n;
}
WINAPI HANDLE shim_CreatePalette(const void *lp)
{
    if (!lp) return nullptr;
    WORD ver = 0, num = 0;
    memcpy(&ver, lp, 2);
    memcpy(&num, (const uint8_t *)lp + 2, 2);
    GdiObj *o = new GdiObj{};
    o->is_bmp = false;
    o->pal_entries.resize((size_t)num * 4);
    if (num) memcpy(o->pal_entries.data(), (const uint8_t *)lp + 4, (size_t)num * 4);
    g_gdi[o] = o;
    return o;
}
WINAPI UINT shim_GetPaletteEntries(HANDLE h, UINT start, UINT count, void *out)
{
    auto it = g_gdi.find(h);
    if (it == g_gdi.end() || it->second->is_bmp) return 0;
    UINT total = (UINT)(it->second->pal_entries.size() / 4);
    if (!out) return total;
    if (start >= total) return 0;
    UINT avail = total - start;
    UINT n = count < avail ? count : avail;
    if (n) memcpy(out, it->second->pal_entries.data() + (size_t)start * 4, (size_t)n * 4);
    return n;
}
WINAPI BOOL shim_DeleteObject(HANDLE h)
{
    auto it = g_gdi.find(h);
    if (it == g_gdi.end()) return FALSE;
    delete it->second;
    g_gdi.erase(it);
    return TRUE;
}

/* Clipboard format shim (bounded table so fuzzing doesn't grow memory unboundedly). */
std::vector<std::basic_string<WCHAR>> g_clipfmts;
WINAPI UINT shim_RegisterClipboardFormatW(const WCHAR *name)
{
    if (!name || !*name) return 0;
    std::basic_string<WCHAR> s(name, tt_wcslen(name));
    if (s.size() > 255) s.resize(255);
    for (size_t i = 0; i < g_clipfmts.size(); i++)
        if (g_clipfmts[i] == s) return 0xC000u + (UINT)i;
    if (g_clipfmts.size() >= 64) g_clipfmts.clear();
    g_clipfmts.push_back(std::move(s));
    return 0xC000u + (UINT)(g_clipfmts.size() - 1);
}
WINAPI int shim_GetClipboardFormatNameW(UINT fmt, WCHAR *out, int max)
{
    if (fmt < 0xC000u || fmt - 0xC000u >= g_clipfmts.size() || max <= 1) return 0;
    const auto &s = g_clipfmts[fmt - 0xC000u];
    int n = (int)(s.size() < (size_t)(max - 1) ? s.size() : (size_t)(max - 1));
    memcpy(out, s.data(), (size_t)n * sizeof(WCHAR));
    out[n] = 0;
    return n;
}

/* Minimal CoMarshalInterface / CoUnmarshalInterface / CoGetMarshalSizeMax for WdtpInterfacePointer & NDR FC_IP. */
WINAPI HRESULT shim_CoGetMarshalSizeMax(ULONG *sz, const GUID &, tt::IUnknown *unk, DWORD, void *, DWORD)
{
    if (!sz || !unk) return E_INVALIDARG;
    FuzzUnk *u = static_cast<FuzzUnk *>(unk);
    *sz = (ULONG)(4 + u->payload.size());
    return S_OK;
}
WINAPI HRESULT shim_CoMarshalInterface(IStream_ *st, const GUID &, tt::IUnknown *unk, DWORD, void *, DWORD)
{
    if (!st || !unk) return E_INVALIDARG;
    FuzzUnk *u = static_cast<FuzzUnk *>(unk);
    uint32_t magic = 0x574F454Du; /* 'MEOW' */
    ULONG put = 0;
    st->Write(&magic, 4, &put);
    if (!u->payload.empty()) st->Write(u->payload.data(), (ULONG)u->payload.size(), &put);
    return S_OK;
}
WINAPI HRESULT shim_CoUnmarshalInterface(IStream_ *st, const GUID &, void **out)
{
    if (!st || !out) return E_INVALIDARG;
    *out = nullptr;
    uint32_t magic = 0;
    ULONG got = 0;
    if (st->Read(&magic, 4, &got) != S_OK || got != 4 || magic != 0x574F454Du) return (HRESULT)0x8001011D;
    STATSTG_ stat{};
    st->Stat(&stat, 0);
    if (stat.cbSize < 4 || stat.cbSize > 65536) return E_FAIL;
    FuzzUnk *u = new FuzzUnk();
    u->payload.resize((size_t)(stat.cbSize - 4));
    if (!u->payload.empty()) st->Read(u->payload.data(), (ULONG)u->payload.size(), &got);
    *out = u;
    return S_OK;
}

WINAPI void shim_RaiseException(DWORD code, DWORD, DWORD, const ULONG_PTR *) { g_raised = code ? code : 1; }
WINAPI void *shim_CoTaskMemAlloc(SIZE_T n) { return tt_heap_alloc(n, false); }
WINAPI void shim_CoTaskMemFree(void *p) { tt_heap_free(p); }

void *WINAPI ndr_alloc(size_t n) { return tt_heap_alloc(n, false); }
void WINAPI ndr_free(void *p) { tt_heap_free(p); }

const USER_MARSHAL_ROUTINE_QUADRUPLE_ g_user_quads[] = {
    { (ULONG (WINAPI *)(ULONG *, ULONG, void *))tt_BSTR_UserSize,
      (uint8_t *(WINAPI *)(ULONG *, uint8_t *, void *))tt_BSTR_UserMarshal,
      (uint8_t *(WINAPI *)(ULONG *, uint8_t *, void *))tt_BSTR_UserUnmarshal,
      (void (WINAPI *)(ULONG *, void *))tt_BSTR_UserFree },
    { (ULONG (WINAPI *)(ULONG *, ULONG, void *))tt_VARIANT_UserSize,
      (uint8_t *(WINAPI *)(ULONG *, uint8_t *, void *))tt_VARIANT_UserMarshal,
      (uint8_t *(WINAPI *)(ULONG *, uint8_t *, void *))tt_VARIANT_UserUnmarshal,
      (void (WINAPI *)(ULONG *, void *))tt_VARIANT_UserFree },
    { (ULONG (WINAPI *)(ULONG *, ULONG, void *))tt_LPSAFEARRAY_UserSize,
      (uint8_t *(WINAPI *)(ULONG *, uint8_t *, void *))tt_LPSAFEARRAY_UserMarshal,
      (uint8_t *(WINAPI *)(ULONG *, uint8_t *, void *))tt_LPSAFEARRAY_UserUnmarshal,
      (void (WINAPI *)(ULONG *, void *))tt_LPSAFEARRAY_UserFree },
};

/* Helper: build USER_MARSHAL_CB_ with exact BufferStart/BufferEnd bounds. */
void setup_cb(USER_MARSHAL_CB_ &cb, MIDL_STUB_MESSAGE_ &sm, uint32_t mshctx, uint8_t *start, uint8_t *end)
{
    memset(&sm, 0, sizeof sm);
    sm.BufferStart = start;
    sm.Buffer = start;
    sm.BufferEnd = end;
    sm.dwDestContext = mshctx;
    memset(&cb, 0, sizeof cb);
    cb.Flags = (0x10u << 16) | (mshctx & 0xFFFFu);
    cb.pStubMsg = &sm;
    cb.Signature = 0x55535243u;
}

/* ---- NDR MIDL type format descriptors for fuzzing src/ndr.cpp ---- */

/* 0: conformant struct with trailing FC_CARRAY of FC_LONG (size_is(count)) */
const uint8_t fmt_cstruct[] = {
    /* 0: FC_CARRAY [align=3, elem_sz=4, corr={0x08 (conformance struct), FC_LONG, off=-4}, elem=FC_LONG, FC_END] */
    ndr::FC_CARRAY, 3, 4, 0, 0x08, ndr::FC_LONG, 0xFC, 0xFF, ndr::FC_LONG, ndr::FC_END,
    /* 10: FC_CSTRUCT [align=3, mem_sz=4, off_to_arr=-10, members: FC_LONG, FC_END] */
    ndr::FC_CSTRUCT, 3, 4, 0, 0xF6, 0xFF, ndr::FC_LONG, ndr::FC_END,
};

/* 1: FC_BOGUS_STRUCT { long tag; BSTR s; WCHAR *w; VARIANT v; } */
const uint8_t fmt_bogus_struct[] = {
    /* 0: FC_UP -> FC_C_WSTRING */
    ndr::FC_UP, ndr::FC_SIMPLE_POINTER, ndr::FC_C_WSTRING, ndr::FC_PAD,
    /* 4: FC_USER_MARSHAL BSTR (quad 0, flags=0x80|3 (UP), mem_sz=8, wire_sz=4, off_to_wire=0) */
    ndr::FC_USER_MARSHAL, 0x83, 0, 0, (uint8_t)sizeof(void *), 0, 4, 0, 0, 0,
    /* 14: FC_USER_MARSHAL VARIANT (quad 1, flags=0x07 (align 8), mem_sz=sizeof(VARIANT), wire_sz=4, off=0) */
    ndr::FC_USER_MARSHAL, 0x07, 1, 0, (uint8_t)sizeof(VARIANT), 0, 4, 0, 0, 0,
    /* 24: pointer layout for FC_BOGUS_STRUCT (just the FC_UP at offset 0: rel = -24 = 0xFFE8) */
    /* 24: FC_BOGUS_STRUCT [align=7, mem_sz=48, arr_off=0, ptr_off=-24, members: FC_LONG, FC_ALIGNM8, FC_EMBEDDED_COMPLEX(BSTR), FC_POINTER(w), FC_EMBEDDED_COMPLEX(VARIANT), FC_END] */
    ndr::FC_BOGUS_STRUCT, 7, (uint8_t)(sizeof(void *) * 3 + sizeof(VARIANT)), 0,
    0, 0,
    0xE2, 0xFF, /* ptr_off from 30 -> 0 = -30 = 0xFFE2 */
    ndr::FC_LONG, ndr::FC_ALIGNM8,
    ndr::FC_EMBEDDED_COMPLEX, 0, 0xDC, 0xFF, /* from 36 -> 4 = -32 = 0xFFE0? wait: rel is p + s16(p), p=36, 4-36=-32 */
    ndr::FC_POINTER,
    ndr::FC_EMBEDDED_COMPLEX, 0, 0xE7, 0xFF, /* adjusted cleanly below via builder */
    ndr::FC_END,
};

/* Helper to write signed 16-bit relative offset at buf[pos] targeting `target`. */
void set_rel(std::vector<uint8_t> &b, size_t pos, size_t target)
{
    int16_t d = (int16_t)((ptrdiff_t)target - (ptrdiff_t)pos);
    memcpy(&b[pos], &d, 2);
}

struct NdrCase {
    std::vector<uint8_t> types;
    size_t root_off = 0;
    size_t mem_size = 0;
};

std::vector<NdrCase> g_ndr_cases;

void build_ndr_cases()
{
    g_ndr_cases.clear();

    /* Case 0 (sel 9): FC_BOGUS_STRUCT { long tag; BSTR (USER_MARSHAL); WCHAR *w (UP); VARIANT (USER_MARSHAL); } */
    {
        NdrCase c;
        auto &t = c.types;
        size_t o_wstr = t.size();
        t.insert(t.end(), { ndr::FC_UP, ndr::FC_SIMPLE_POINTER, ndr::FC_C_WSTRING, ndr::FC_PAD });
        size_t o_bstr = t.size();
        t.insert(t.end(), { ndr::FC_USER_MARSHAL, 0x83, 0, 0, (uint8_t)sizeof(BSTR), 0, 4, 0, 0, 0 });
        size_t o_var = t.size();
        t.insert(t.end(), { ndr::FC_USER_MARSHAL, 0x07, 1, 0, (uint8_t)sizeof(VARIANT), 0, 4, 0, 0, 0 });
        c.root_off = t.size();
        /* layout: [0..3] long, [4..7] pad, [8..15] BSTR, [16..23] WCHAR*, [24..47] VARIANT => 48 bytes on x64 */
        size_t msz = 8 + sizeof(BSTR) + sizeof(void *) + sizeof(VARIANT);
        t.insert(t.end(), { ndr::FC_BOGUS_STRUCT, 7, (uint8_t)msz, 0, 0, 0, 0, 0 });
        size_t p_ptrs = t.size() - 2;
        t.push_back(ndr::FC_LONG);
        t.push_back(ndr::FC_ALIGNM8);
        t.push_back(ndr::FC_EMBEDDED_COMPLEX); t.push_back(0);
        size_t p_bstr = t.size(); t.push_back(0); t.push_back(0);
        t.push_back(ndr::FC_POINTER);
        t.push_back(ndr::FC_EMBEDDED_COMPLEX); t.push_back(0);
        size_t p_var = t.size(); t.push_back(0); t.push_back(0);
        t.push_back(ndr::FC_END);
        set_rel(t, p_ptrs, o_wstr);
        set_rel(t, p_bstr, o_bstr);
        set_rel(t, p_var, o_var);
        c.mem_size = msz;
        g_ndr_cases.push_back(std::move(c));
    }

    /* Case 1 (sel 10): FC_UP -> FC_CSTRUCT { long n; long items[n]; } */
    {
        NdrCase c;
        auto &t = c.types;
        size_t o_arr = t.size();
        t.insert(t.end(), { ndr::FC_CARRAY, 3, 4, 0, (uint8_t)(0x00 | ndr::FC_LONG), 0, 0xFC, 0xFF, ndr::FC_LONG, ndr::FC_END });
        size_t o_cs = t.size();
        t.insert(t.end(), { ndr::FC_CSTRUCT, 3, 4, 0, 0, 0, ndr::FC_LONG, ndr::FC_END });
        set_rel(t, o_cs + 4, o_arr);
        c.root_off = t.size();
        t.insert(t.end(), { ndr::FC_UP, 0, 0, 0 });
        set_rel(t, c.root_off + 2, o_cs);
        c.mem_size = sizeof(void *);
        g_ndr_cases.push_back(std::move(c));
    }

    /* Case 2 (sel 11): FC_UP -> FC_CVARRAY of FC_SHORT (top-level conformant varying) */
    {
        NdrCase c;
        auto &t = c.types;
        size_t o_arr = t.size();
        t.insert(t.end(), {
            ndr::FC_CVARRAY, 1, 2, 0,
            0xFF, 0xFF, 0, 0,   /* no expr conformance */
            0xFF, 0xFF, 0, 0,   /* no expr variance */
            ndr::FC_SHORT, ndr::FC_END
        });
        c.root_off = t.size();
        t.insert(t.end(), { ndr::FC_UP, 0, 0, 0 });
        set_rel(t, c.root_off + 2, o_arr);
        c.mem_size = sizeof(void *);
        g_ndr_cases.push_back(std::move(c));
    }

    /* Case 3 (sel 12): FC_UP -> FC_BOGUS_ARRAY of FC_UP -> FC_C_WSTRING */
    {
        NdrCase c;
        auto &t = c.types;
        size_t o_arr = t.size();
        t.insert(t.end(), {
            ndr::FC_BOGUS_ARRAY, 3, 0, 0,
            0x40, ndr::FC_ULONG, 0, 0,   /* constant/expr? use 0xFF no-corr? Wait: conf needs != 0xFFFF; use 0x20/0x00 or struct! */
            0xFF, 0xFF, 0, 0,
            ndr::FC_UP, ndr::FC_SIMPLE_POINTER, ndr::FC_C_WSTRING, ndr::FC_PAD, ndr::FC_END
        });
        /* Actually wrap inside a FC_BOGUS_STRUCT { ulong n; WCHAR **arr; } so conformance comes from struct field `n`! */
        t.clear();
        size_t o_ba = t.size();
        t.insert(t.end(), {
            ndr::FC_BOGUS_ARRAY, 3, 0, 0,
            (uint8_t)(0x10 | ndr::FC_ULONG), 0, 0, 0,   /* FC_POINTER_CONFORMANCE: offset 0 in struct */
            0xFF, 0xFF, 0, 0,
            ndr::FC_UP, ndr::FC_SIMPLE_POINTER, ndr::FC_C_WSTRING, ndr::FC_PAD, ndr::FC_END
        });
        size_t o_pba = t.size();
        t.insert(t.end(), { ndr::FC_UP, 0, 0, 0 });
        set_rel(t, o_pba + 2, o_ba);
        c.root_off = t.size();
        size_t msz = 8 + sizeof(void *);
        t.insert(t.end(), { ndr::FC_BOGUS_STRUCT, 7, (uint8_t)msz, 0, 0, 0, 0, 0,
                            ndr::FC_ULONG, ndr::FC_ALIGNM8, ndr::FC_POINTER, ndr::FC_END });
        set_rel(t, c.root_off + 6, o_pba);
        c.mem_size = msz;
        g_ndr_cases.push_back(std::move(c));
    }

    /* Case 4 (sel 13): FC_ENCAPSULATED_UNION { long tag; union { 1: long; 2: UP->C_CSTRING; 3: hyper; default: short; } } */
    {
        NdrCase c;
        auto &t = c.types;
        size_t o_cstr = t.size();
        t.insert(t.end(), { ndr::FC_UP, ndr::FC_SIMPLE_POINTER, ndr::FC_C_CSTRING, ndr::FC_PAD });
        c.root_off = t.size();
        /* FC_ENCAPSULATED_UNION, (8<<4)|FC_LONG (body at offset 8), memsize=8, arms_count=3 */
        t.insert(t.end(), { ndr::FC_ENCAPSULATED_UNION, (uint8_t)((8 << 4) | ndr::FC_LONG), 8, 0,
                            3, 0,
                            1, 0, 0, 0, ndr::FC_LONG, 0x80,
                            2, 0, 0, 0, 0, 0,
                            3, 0, 0, 0, ndr::FC_HYPER, 0x80,
                            ndr::FC_SHORT, 0x80 });
        set_rel(t, c.root_off + 4 + 2 + 6 + 4, o_cstr);
        c.mem_size = 16;
        g_ndr_cases.push_back(std::move(c));
    }

    /* Case 5 (sel 14): FC_FP -> self-referential linked list FC_BOGUS_STRUCT { long val; FP next; } */
    {
        NdrCase c;
        auto &t = c.types;
        size_t o_node = t.size();
        size_t msz = 8 + sizeof(void *);
        t.insert(t.end(), { ndr::FC_BOGUS_STRUCT, 7, (uint8_t)msz, 0, 0, 0, 0, 0,
                            ndr::FC_LONG, ndr::FC_ALIGNM8, ndr::FC_POINTER, ndr::FC_END });
        size_t o_fp = t.size();
        t.insert(t.end(), { ndr::FC_FP, 0, 0, 0 });
        set_rel(t, o_fp + 2, o_node);
        set_rel(t, o_node + 6, o_fp);
        c.root_off = o_fp;
        c.mem_size = sizeof(void *);
        g_ndr_cases.push_back(std::move(c));
    }

    /* Case 6 (sel 15): FC_BOGUS_STRUCT { FC_RANGE(long, 0, 1000); LPSAFEARRAY (USER_MARSHAL); FC_C_CSTRING[16]; } */
    {
        NdrCase c;
        auto &t = c.types;
        size_t o_rng = t.size();
        t.insert(t.end(), { ndr::FC_RANGE, ndr::FC_LONG, 0, 0, 0, 0, 0xE8, 0x03, 0, 0 });
        size_t o_sa = t.size();
        t.insert(t.end(), { ndr::FC_USER_MARSHAL, 0x83, 2, 0, (uint8_t)sizeof(SAFEARRAY *), 0, 4, 0, 0, 0 });
        size_t o_fstr = t.size();
        t.insert(t.end(), { ndr::FC_CSTRING, ndr::FC_PAD, 16, 0 });
        c.root_off = t.size();
        size_t msz = 8 + sizeof(SAFEARRAY *) + 16;
        t.insert(t.end(), { ndr::FC_BOGUS_STRUCT, 7, (uint8_t)msz, 0, 0, 0, 0, 0,
                            ndr::FC_EMBEDDED_COMPLEX, 0, 0, 0,
                            ndr::FC_ALIGNM8,
                            ndr::FC_EMBEDDED_COMPLEX, 0, 0, 0,
                            ndr::FC_EMBEDDED_COMPLEX, 0, 0, 0,
                            ndr::FC_END });
        set_rel(t, c.root_off + 10, o_rng);
        set_rel(t, c.root_off + 15, o_sa);
        set_rel(t, c.root_off + 19, o_fstr);
        c.mem_size = msz;
        g_ndr_cases.push_back(std::move(c));
    }
}

void fuzz_ndr_case(size_t idx, uint32_t mshctx, const uint8_t *wire, size_t n)
{
    const NdrCase &nc = g_ndr_cases[idx % g_ndr_cases.size()];
    std::vector<uint8_t> buf(wire, wire + n);
    if (buf.empty()) buf.push_back(0);
    std::vector<uint8_t> mem(nc.mem_size, 0);

    RPC_MESSAGE_ rmsg{};
    MIDL_STUB_DESC_ desc{};
    desc.pfnAllocate = ndr_alloc;
    desc.pfnFree = ndr_free;
    desc.pFormatTypes = nc.types.data();
    desc.aUserMarshalQuadruple = g_user_quads;

    MIDL_STUB_MESSAGE_ sm{};
    sm.RpcMsg = &rmsg;
    sm.StubDesc = &desc;
    sm.pfnAllocate = ndr_alloc;
    sm.pfnFree = ndr_free;
    sm.BufferStart = buf.data();
    sm.Buffer = buf.data();
    sm.BufferEnd = buf.data() + n;
    sm.dwDestContext = mshctx;
    sm.IsClient = 0;

    ndr::FullPtr fp{};
    std::vector<ndr::Check> checks;
    std::vector<ndr::LogEntry> log;
    ndr::Eng eng(&sm, ndr::M_UNMARSHAL);
    eng.full = &fp;
    eng.checks = &checks;
    eng.log = &log;
    eng.must_alloc = true;
    volatile uint8_t anchor = 0;
    eng.stack_floor = (uintptr_t)&anchor > 131072 ? (uintptr_t)&anchor - 131072 : 0;

    g_raised = 0;
    eng.walk(mem.data(), nc.types.data() + nc.root_off);
    if (!eng.err) eng.finish_checks();

    if (eng.err || g_raised) {
        eng.rollback();
        return;
    }

    /* Round-trip: size + marshal + free */
    sm.BufferLength = 0;
    sm.Buffer = nullptr;
    sm.BufferStart = nullptr;
    sm.BufferEnd = nullptr;
    ndr::FullPtr fp_sz{};
    ndr::Eng sz_eng(&sm, ndr::M_MARSHAL);
    sz_eng.dry = true;
    sz_eng.full = &fp_sz;
    sz_eng.stack_floor = eng.stack_floor;
    g_raised = 0;
    sz_eng.walk(mem.data(), nc.types.data() + nc.root_off);
    size_t need = (uintptr_t)sm.Buffer;
    if (!sz_eng.err && !g_raised && need <= (2u << 20)) {
        std::vector<uint8_t> out(need ? need : 1, 0);
        sm.BufferStart = out.data();
        sm.Buffer = out.data();
        sm.BufferEnd = out.data() + need;
        ndr::FullPtr fp_m{};
        ndr::Eng m_eng(&sm, ndr::M_MARSHAL);
        m_eng.full = &fp_m;
        m_eng.stack_floor = eng.stack_floor;
        m_eng.walk(mem.data(), nc.types.data() + nc.root_off);
    }

    ndr::FullPtr fp_f{};
    ndr::Eng f_eng(&sm, ndr::M_FREE);
    f_eng.full = &fp_f;
    f_eng.stack_floor = eng.stack_floor;
    f_eng.walk(mem.data(), nc.types.data() + nc.root_off);
}

} /* namespace */

IStream_ *tt_create_memory_stream(void) { return new FuzzStream(); }

bool tt_seh_guard(void (*fn)(void *), void *arg, tt_seh_filter_fn, void *, DWORD *code)
{
    g_raised = 0;
    fn(arg);
    if (g_raised) {
        if (code) *code = g_raised;
        return false;
    }
    return true;
}

void *fuzz_lookup_hook(const char *dll, const char *fn)
{
    if (!strcmp(dll, "kernel32")) {
        if (!strcmp(fn, "RaiseException")) return (void *)shim_RaiseException;
        if (!strcmp(fn, "GlobalAlloc")) return (void *)shim_GlobalAlloc;
        if (!strcmp(fn, "GlobalLock")) return (void *)shim_GlobalLock;
        if (!strcmp(fn, "GlobalUnlock")) return (void *)shim_GlobalUnlock;
        if (!strcmp(fn, "GlobalSize")) return (void *)shim_GlobalSize;
        if (!strcmp(fn, "GlobalFree")) return (void *)shim_GlobalFree;
    } else if (!strcmp(dll, "gdi32")) {
        if (!strcmp(fn, "CreateBitmapIndirect")) return (void *)shim_CreateBitmapIndirect;
        if (!strcmp(fn, "GetBitmapBits")) return (void *)shim_GetBitmapBits;
        if (!strcmp(fn, "GetObjectW")) return (void *)shim_GetObjectW;
        if (!strcmp(fn, "CreatePalette")) return (void *)shim_CreatePalette;
        if (!strcmp(fn, "GetPaletteEntries")) return (void *)shim_GetPaletteEntries;
        if (!strcmp(fn, "DeleteObject")) return (void *)shim_DeleteObject;
    } else if (!strcmp(dll, "user32")) {
        if (!strcmp(fn, "RegisterClipboardFormatW")) return (void *)shim_RegisterClipboardFormatW;
        if (!strcmp(fn, "GetClipboardFormatNameW")) return (void *)shim_GetClipboardFormatNameW;
    } else if (!strcmp(dll, "ole32")) {
        if (!strcmp(fn, "CoGetMarshalSizeMax")) return (void *)shim_CoGetMarshalSizeMax;
        if (!strcmp(fn, "CoMarshalInterface")) return (void *)shim_CoMarshalInterface;
        if (!strcmp(fn, "CoUnmarshalInterface")) return (void *)shim_CoUnmarshalInterface;
        if (!strcmp(fn, "CoTaskMemAlloc")) return (void *)shim_CoTaskMemAlloc;
        if (!strcmp(fn, "CoTaskMemFree")) return (void *)shim_CoTaskMemFree;
    }
    return nullptr;
}

extern "C" int LLVMFuzzerInitialize(int *, char ***)
{
    fuzz_init();
    build_ndr_cases();
    return 0;
}

template <class Obj, class SzFn, class MFn, class UFn, class FFn>
static void fuzz_user_type(uint32_t mshctx, size_t align_off, const uint8_t *payload, size_t n,
                           Obj init_val, SzFn sz_fn, MFn m_fn, UFn u_fn, FFn f_fn)
{
    std::vector<uint8_t> raw(align_off + n);
    if (n) memcpy(raw.data() + align_off, payload, n);

    USER_MARSHAL_CB_ cb{};
    MIDL_STUB_MESSAGE_ sm{};
    setup_cb(cb, sm, mshctx, raw.data(), raw.data() + raw.size());

    Obj obj = init_val;
    g_raised = 0;
    uint8_t *end = u_fn(&cb.Flags, raw.data() + align_off, &obj);
    if (end < raw.data() + align_off || end > raw.data() + raw.size()) abort();

    if (!g_raised) {
        g_raised = 0;
        ULONG sz = sz_fn(&cb.Flags, 0, &obj);
        if (!g_raised && sz <= (4u << 20)) {
            std::vector<uint8_t> out(sz ? sz : 1, 0);
            g_raised = 0;
            uint8_t *mend = m_fn(&cb.Flags, out.data(), &obj);
            if (!g_raised) {
                if (mend < out.data() || mend > out.data() + sz) abort();
                USER_MARSHAL_CB_ cb2{};
                MIDL_STUB_MESSAGE_ sm2{};
                setup_cb(cb2, sm2, mshctx, out.data(), mend);
                Obj obj2 = init_val;
                g_raised = 0;
                u_fn(&cb2.Flags, out.data(), &obj2);
                f_fn(&cb2.Flags, &obj2);
            }
        }
    }
    f_fn(&cb.Flags, &obj);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 2) return 0;
    uint8_t sel = data[0] & 0x0F;
    uint8_t fl = data[1];
    uint32_t mshctx = fl & 3u;
    size_t align_off = (fl >> 2) & 3u;
    const uint8_t *p = data + 2;
    size_t n = size - 2;

    switch (sel) {
    case 0:
        fuzz_user_type<BSTR>(mshctx, align_off, p, n, nullptr,
                             tt_BSTR_UserSize, tt_BSTR_UserMarshal, tt_BSTR_UserUnmarshal, tt_BSTR_UserFree);
        break;
    case 1: {
        VARIANT init{};
        tt_VariantInit(&init);
        fuzz_user_type<VARIANT>(mshctx, align_off, p, n, init,
                                tt_VARIANT_UserSize, tt_VARIANT_UserMarshal, tt_VARIANT_UserUnmarshal, tt_VARIANT_UserFree);
        break;
    }
    case 2:
        fuzz_user_type<SAFEARRAY *>(mshctx, align_off, p, n, nullptr,
                                    tt_LPSAFEARRAY_UserSize, tt_LPSAFEARRAY_UserMarshal, tt_LPSAFEARRAY_UserUnmarshal, tt_LPSAFEARRAY_UserFree);
        break;
    case 3:
        fuzz_user_type<HANDLE>(mshctx, align_off, p, n, nullptr,
                               tt_HGLOBAL_UserSize, tt_HGLOBAL_UserMarshal, tt_HGLOBAL_UserUnmarshal, tt_HGLOBAL_UserFree);
        break;
    case 4:
        fuzz_user_type<HANDLE>(mshctx, align_off, p, n, nullptr,
                               tt_HBITMAP_UserSize, tt_HBITMAP_UserMarshal, tt_HBITMAP_UserUnmarshal, tt_HBITMAP_UserFree);
        break;
    case 5:
        fuzz_user_type<HANDLE>(mshctx, align_off, p, n, nullptr,
                               tt_HPALETTE_UserSize, tt_HPALETTE_UserMarshal, tt_HPALETTE_UserUnmarshal, tt_HPALETTE_UserFree);
        break;
    case 6:
        fuzz_user_type<WORD>(mshctx, align_off, p, n, 0,
                             tt_CLIPFORMAT_UserSize, tt_CLIPFORMAT_UserMarshal, tt_CLIPFORMAT_UserUnmarshal, tt_CLIPFORMAT_UserFree);
        break;
    case 7:
        fuzz_user_type<HANDLE>(mshctx, align_off, p, n, nullptr,
                               tt_HWND_UserSize, tt_HWND_UserMarshal, tt_HWND_UserUnmarshal, tt_HWND_UserFree);
        break;
    case 8: {
        std::vector<uint8_t> raw(align_off + n);
        if (n) memcpy(raw.data() + align_off, p, n);
        USER_MARSHAL_CB_ cb{};
        MIDL_STUB_MESSAGE_ sm{};
        setup_cb(cb, sm, mshctx, raw.data(), raw.data() + raw.size());
        tt::IUnknown *unk = nullptr;
        g_raised = 0;
        uint8_t *end = tt_WdtpInterfacePointer_UserUnmarshal(&cb.Flags, raw.data() + align_off, &unk, IID_IUnknown);
        if (end < raw.data() + align_off || end > raw.data() + raw.size()) abort();
        if (!g_raised && unk) {
            ULONG sz = tt_WdtpInterfacePointer_UserSize(&cb.Flags, cb.Flags, 0, unk, IID_IUnknown);
            if (!g_raised && sz <= (4u << 20)) {
                std::vector<uint8_t> out(sz ? sz : 1, 0);
                uint8_t *mend = tt_WdtpInterfacePointer_UserMarshal(&cb.Flags, cb.Flags, out.data(), unk, IID_IUnknown);
                if (!g_raised) {
                    if (mend < out.data() || mend > out.data() + sz) abort();
                    USER_MARSHAL_CB_ cb2{};
                    MIDL_STUB_MESSAGE_ sm2{};
                    setup_cb(cb2, sm2, mshctx, out.data(), mend);
                    tt::IUnknown *unk2 = nullptr;
                    tt_WdtpInterfacePointer_UserUnmarshal(&cb2.Flags, out.data(), &unk2, IID_IUnknown);
                    tt_WdtpInterfacePointer_UserFree(unk2);
                }
            }
        }
        tt_WdtpInterfacePointer_UserFree(unk);
        break;
    }
    default:
        fuzz_ndr_case(sel - 9, mshctx, p, n);
        break;
    }

    /* Catch any handle leak in the shim tables across every iteration. */
    if (!g_globals.empty()) abort();
    if (!g_gdi.empty()) abort();
    return 0;
}
