/*
 * WIC metadata: in-memory metadata readers (GIF LSD/IMD/GCE/APE/comments, PNG chunks, JPEG/TIFF IFDs),
 * block readers, the metadata query language ("/app1/ifd/{ushort=274}", "/grctlext/Delay",
 * "/[1]appext/Application") and an in-memory query writer the encoders read back.
 *
 * Values the API hands out are CoTaskMem copies (PropVariantClear frees them).
 */
#include "wic.h"
#define TT_CACHED_FN(dll, name) ({ static void *slot_ = nullptr; tt_cached_builtin(&slot_, "" dll, "" name); })
#include "nls.h"
#include "oleauto.h"
#include "com_server.h"
#include "util/call_refs.h"
#include "util/com_alloc.h"
#include "util/com_box.h"
#include "util/com_publish.h"
#include "util/com_slots.h"
#include "util/istream_read.h"
#include "util/guest_copy.h"
#include "util/poke_rollback.h"
#include "util/guest_probe.h"
#include "util/guid.h"
#include "util/stack_room.h"
#include "util/str_conv.h"
#include "util/try_alloc.h"
#include "util/unwind_undo.h"
#include "util/sysv_lock.h"
#include <algorithm>
#include <atomic>
#include <climits>
#include <new>
#include <unistd.h>
#include <unordered_map>
#include <unordered_set>
#include <wctype.h>

static IWICMetadataReader_ *wic_parse_ifd_ex(const BYTE *tiff, size_t n, size_t off, bool le, const GUID &fmt, IStream_ *src_stream, DWORD opts);

/* ===================================================================== PROPVARIANT helpers */
static void *co_alloc(size_t n) { return tt_CoTaskMemAlloc(n ? n : 1); }

void wic_pv_clear(PROPVARIANT *v) { if (v) tt_PropVariantClear(v); }

static WCHAR *dup_wstr(const WCHAR *s)
{
    if (!s) return nullptr;
    size_t n = (tt_wcslen(s) + 1) * 2;
    WCHAR *r = (WCHAR *)co_alloc(n);
    if (r) memcpy(r, s, n);
    return r;
}

template <class T>
static inline __attribute__((always_inline)) bool probe_out_ptr(T **p)
{
    return tt::com_clear(p);
}

HRESULT wic_pv_copy(PROPVARIANT *d, const PROPVARIANT *s)
{
    if (!d || !s) return E_INVALIDARG;
    if ((s->vt == VT_CLSID && !s->puuid) ||
        ((s->vt == VT_BLOB || (s->vt & VT_VECTOR)) && s->blob.cbSize && !s->blob.pBlobData)) {
        memset(d, 0, sizeof *d);
        return E_INVALIDARG;
    }
    return tt_PropVariantCopy(d, s);
}

PROPVARIANT wic_pv_ui(USHORT vt, uint64_t v) { PROPVARIANT p; memset(&p, 0, sizeof p); p.vt = vt; p.uhVal = v; return p; }
PROPVARIANT wic_pv_str(const char *s, size_t n)
{
    PROPVARIANT p; memset(&p, 0, sizeof p);
    if (n == (size_t)-1) n = strlen(s);
    if (n == SIZE_MAX) return p;
    char *r = (char *)co_alloc(n + 1);
    if (!r) return p;
    if (n) memcpy(r, s, n);
    r[n] = 0;
    p.vt = VT_LPSTR; p.pwszVal = (WCHAR *)r;
    return p;
}
PROPVARIANT wic_pv_wstr(const WCHAR *s)
{
    PROPVARIANT p; memset(&p, 0, sizeof p);
    WCHAR *r = dup_wstr(s);
    if (!r) return p;
    p.vt = VT_LPWSTR; p.pwszVal = r;
    return p;
}
PROPVARIANT wic_pv_blob(USHORT vt, const void *data, size_t n)
{
    PROPVARIANT p; memset(&p, 0, sizeof p);
    if (!n) { p.vt = vt; return p; }
    BYTE *b = (BYTE *)co_alloc(n);
    if (!b) return p;
    p.vt = vt; p.blob.cbSize = (ULONG)n; p.blob.pBlobData = b;
    memcpy(b, data, n);
    return p;
}
PROPVARIANT wic_pv_unknown(tt::IUnknown *u) { PROPVARIANT p; memset(&p, 0, sizeof p); p.vt = VT_UNKNOWN; p.punkVal = u; return p; }

static int wcsicmp_(const WCHAR *a, const WCHAR *b)
{
    for (;; a++, b++) {
        WCHAR x = tt_upcase16_hot(*a), y = tt_upcase16_hot(*b);
        if (x != y) return x - y;
        if (!x) return 0;
    }
}
bool wic_pv_equal(const PROPVARIANT &a, const PROPVARIANT &b)
{
    if ((a.vt == VT_LPSTR && (b.vt == VT_LPWSTR || b.vt == VT_BSTR)) ||
        ((a.vt == VT_LPWSTR || a.vt == VT_BSTR) && b.vt == VT_LPSTR)) {
        const char *as = (const char *)(a.vt == VT_LPSTR ? a.pwszVal : b.pwszVal);
        const WCHAR *ws = (a.vt == VT_LPSTR ? b.pwszVal : a.pwszVal);
        if (!as || !ws) return !as && !ws;
        std::string sa;
        std::u16string sw;
        if (!tt_peek_guest_astr(as, sa) || !tt_peek_guest_wstr(ws, sw)) return false;
        WCHAR *w = tt_u2w(sa.c_str(), -1);
        if (!w) return false;
        bool eq = !wcsicmp_(w, (const WCHAR *)sw.c_str());
        free(w);
        return eq;
    }
    if (a.vt != b.vt) return false;
    switch (a.vt) {
    case VT_EMPTY: return true;
    case VT_LPSTR: {
        if (!a.pwszVal || !b.pwszVal) return a.pwszVal == b.pwszVal;
        std::string sa, sb;
        if (!tt_peek_guest_astr((const char *)a.pwszVal, sa) || !tt_peek_guest_astr((const char *)b.pwszVal, sb)) return false;
        return !strcasecmp(sa.c_str(), sb.c_str());
    }
    case VT_LPWSTR: case VT_BSTR: {
        if (!a.pwszVal || !b.pwszVal) return a.pwszVal == b.pwszVal;
        std::u16string sa, sb;
        if (!tt_peek_guest_wstr(a.pwszVal, sa) || !tt_peek_guest_wstr(b.pwszVal, sb)) return false;
        return !wcsicmp_((const WCHAR *)sa.c_str(), (const WCHAR *)sb.c_str());
    }
    case VT_CLSID: {
        if (!a.puuid || !b.puuid) return a.puuid == b.puuid;
        GUID ga{}, gb{};
        if (!tt_peek_copy(&ga, a.puuid, sizeof(ga)) || !tt_peek_copy(&gb, b.puuid, sizeof(gb))) return false;
        return ga == gb;
    }
    case VT_I1: case VT_UI1: return (BYTE)a.uhVal == (BYTE)b.uhVal;
    case VT_I2: case VT_UI2: case VT_BOOL: return (uint16_t)a.uhVal == (uint16_t)b.uhVal;
    case VT_I4: case VT_UI4: case VT_R4: return (uint32_t)a.uhVal == (uint32_t)b.uhVal;
    case VT_I8: case VT_UI8: case VT_R8: return a.uhVal == b.uhVal;
    }
    return false;
}

/* ===================================================================== short names */
static const struct { const GUID *g; const char *name; } short_names[] = {
    { &GUID_ContainerFormatBmp, "bmp" }, { &GUID_ContainerFormatPng, "png" }, { &GUID_ContainerFormatIco, "ico" },
    { &GUID_ContainerFormatJpeg, "jpg" }, { &GUID_ContainerFormatTiff, "tiff" }, { &GUID_ContainerFormatGif, "gif" },
    { &GUID_ContainerFormatWmp, "wmphoto" }, { &GUID_MetadataFormatUnknown, "unknown" }, { &GUID_MetadataFormatIfd, "ifd" },
    { &GUID_MetadataFormatSubIfd, "sub" }, { &GUID_MetadataFormatExif, "exif" }, { &GUID_MetadataFormatGps, "gps" },
    { &GUID_MetadataFormatInterop, "interop" }, { &GUID_MetadataFormatApp0, "app0" }, { &GUID_MetadataFormatApp1, "app1" },
    { &GUID_MetadataFormatApp13, "app13" }, { &GUID_MetadataFormatIPTC, "iptc" }, { &GUID_MetadataFormatIRB, "irb" },
    { &GUID_MetadataFormat8BIMIPTC, "8bimiptc" }, { &GUID_MetadataFormat8BIMResolutionInfo, "8bimResInfo" },
    { &GUID_MetadataFormat8BIMIPTCDigest, "8bimiptcdigest" }, { &GUID_MetadataFormatXMP, "xmp" },
    { &GUID_MetadataFormatThumbnail, "thumb" }, { &GUID_MetadataFormatChunktEXt, "tEXt" }, { &GUID_MetadataFormatXMPStruct, "xmpstruct" },
    { &GUID_MetadataFormatXMPBag, "xmpbag" }, { &GUID_MetadataFormatXMPSeq, "xmpseq" }, { &GUID_MetadataFormatXMPAlt, "xmpalt" },
    { &GUID_MetadataFormatLSD, "logscrdesc" }, { &GUID_MetadataFormatIMD, "imgdesc" }, { &GUID_MetadataFormatGCE, "grctlext" },
    { &GUID_MetadataFormatAPE, "appext" }, { &GUID_MetadataFormatJpegChrominance, "chrominance" },
    { &GUID_MetadataFormatJpegLuminance, "luminance" }, { &GUID_MetadataFormatJpegComment, "com" },
    { &GUID_MetadataFormatGifComment, "commentext" }, { &GUID_MetadataFormatChunkgAMA, "gAMA" }, { &GUID_MetadataFormatChunkbKGD, "bKGD" },
    { &GUID_MetadataFormatChunkiTXt, "iTXt" }, { &GUID_MetadataFormatChunkcHRM, "cHRM" }, { &GUID_MetadataFormatChunkhIST, "hIST" },
    { &GUID_MetadataFormatChunkiCCP, "iCCP" }, { &GUID_MetadataFormatChunksRGB, "sRGB" }, { &GUID_MetadataFormatChunktIME, "tIME" },
    { &GUID_MetadataFormatDds, "dds" },
};

static HRESULT copy_map_string(const char *s, UINT cch, WCHAR *out, UINT *actual)
{
    UINT len = (UINT)strlen(s) + 1;
    if (!out) {
        if (actual && !tt::com_poke_u32_ms(actual, len)) return E_INVALIDARG;
        return S_OK;
    }
    if (!cch) return E_INVALIDARG;
    size_t copy_n = cch < len ? (size_t)(cch - 1) : (size_t)(len - 1);
    size_t tot_bytes = 0;
    if (!tt::checked_mul(copy_n + 1, sizeof(WCHAR), &tot_bytes) || !tt_mem_writable(out, tot_bytes))
        return E_INVALIDARG;
    if (cch >= len && actual && !tt_mem_writable(actual, sizeof(*actual)))
        return E_INVALIDARG;
    WCHAR sbo[64];
    std::vector<WCHAR> dyn;
    WCHAR *tmp = sbo;
    if (copy_n + 1 > 64) {
        if (!tt::try_vec_grow(dyn, copy_n + 1)) return E_OUTOFMEMORY;
        dyn.resize(copy_n + 1);
        tmp = dyn.data();
    }
    for (size_t i = 0; i < copy_n; i++) tmp[i] = (WCHAR)(unsigned char)s[i];
    tmp[copy_n] = 0;
    if (!tt_poke_copy(out, tmp, tot_bytes)) return E_INVALIDARG;
    if (cch < len) return WIC_HR_WIN32(122);
    if (actual && !tt::com_poke_u32_ms(actual, len)) return E_INVALIDARG;
    return S_OK;
}

static const struct { const char *uri, *name; } xmp_schemas[] = {
    { "http://www.w3.org/1999/02/22-rdf-syntax-ns#", "rdf" },
    { "http://purl.org/dc/elements/1.1/", "dc" },
    { "http://ns.adobe.com/xap/1.0/", "xmp" },
    { "http://ns.adobe.com/xmp/Identifier/qual/1.0/", "xmpidq" },
    { "http://ns.adobe.com/xap/1.0/rights/", "xmpRights" },
    { "http://ns.adobe.com/xap/1.0/mm/", "xmpMM" },
    { "http://ns.adobe.com/xap/1.0/bj/", "xmpBJ" },
    { "http://ns.adobe.com/xap/1.0/t/pg/", "xmpTPg" },
    { "http://ns.adobe.com/pdf/1.3/", "pdf" },
    { "http://ns.adobe.com/photoshop/1.0/", "photoshop" },
    { "http://ns.adobe.com/tiff/1.0/", "tiff" },
    { "http://ns.adobe.com/exif/1.0/", "exif" },
    { "http://ns.adobe.com/xap/1.0/sType/Dimensions#", "stDim" },
    { "http://ns.adobe.com/xap/1.0/g/img/", "xapGImg" },
    { "http://ns.adobe.com/xap/1.0/sType/ResourceEvent#", "stEvt" },
    { "http://ns.adobe.com/xap/1.0/sType/ResourceRef#", "stRef" },
    { "http://ns.adobe.com/xap/1.0/sType/Version#", "stVer" },
    { "http://ns.adobe.com/xap/1.0/sType/Job#", "stJob" },
    { "http://ns.adobe.com/exif/1.0/aux/", "aux" },
    { "http://ns.adobe.com/camera-raw-settings/1.0/", "crs" },
    { "http://ns.adobe.com/xmp/1.0/DynamicMedia/", "xmpDM" },
    { "http://iptc.org/std/Iptc4xmpCore/1.0/xmlns/", "Iptc4xmpCore" },
    { "http://ns.microsoft.com/photo/1.0/", "MicrosoftPhoto" },
    { "http://ns.microsoft.com/photo/1.2/", "MP" },
    { "http://ns.microsoft.com/photo/1.2/t/RegionInfo#", "MPRI" },
    { "http://ns.microsoft.com/photo/1.2/t/Region#", "MPReg" },
};

HRESULT wic_map_schema_to_name(const GUID *fmt, const WCHAR *schema, UINT cch, WCHAR *name, UINT *actual)
{
    if (!fmt || !schema || !actual || (name && !cch)) return E_INVALIDARG;
    if (!(*fmt == GUID_MetadataFormatXMP || *fmt == GUID_MetadataFormatXMPStruct)) return WINCODEC_ERR_PROPERTYNOTFOUND;
    char *u = tt_w2u(schema, -1);
    if (!u) return E_OUTOFMEMORY;
    HRESULT hr = WINCODEC_ERR_PROPERTYNOTFOUND;
    for (auto &x : xmp_schemas)
        if (!strcmp(u, x.uri)) { hr = copy_map_string(x.name, cch, name, actual); break; }
    free(u);
    return hr;
}

static const char *expand_xmp_schema(const std::u16string &name)
{
    std::string a;
    a.reserve(name.size());
    for (char16_t c : name) { if (c > 0x7f) return nullptr; a += (char)c; }
    for (auto &x : xmp_schemas) if (!strcasecmp(a.c_str(), x.name)) return x.uri;
    return nullptr;
}

HRESULT wic_guid_to_short_name(const GUID &g, UINT cch, WCHAR *name, UINT *actual)
{
    for (auto &s : short_names)
        if (*s.g == g) return copy_map_string(s.name, cch, name, actual);
    return WINCODEC_ERR_PROPERTYNOTFOUND;
}
bool wic_short_name_to_guid(const WCHAR *name, size_t len, GUID *out)
{
    for (auto &s : short_names) {
        size_t n = strlen(s.name);
        if (n != len) continue;
        size_t i = 0;
        for (; i < n; i++) if (tt_downcase16_hot(name[i]) != tt_downcase16_hot((WCHAR)(unsigned char)s.name[i])) break;
        if (i == n) { *out = *s.g; return true; }
    }
    return false;
}
static std::u16string short_name(const GUID &g)
{
    for (auto &s : short_names) if (*s.g == g) { std::u16string r; for (const char *p = s.name; *p; p++) r += (char16_t)*p; return r; }
    return u"unknown";
}

/* ===================================================================== readers */
static const GUID *find_reader_clsid(const GUID &fmt);

static IWICMetadataReader_ *as_reader(const PROPVARIANT &v)
{
    if (v.vt != VT_UNKNOWN || !v.punkVal || !tt_probe_com_iface(v.punkVal, 3, true)) return nullptr;
    IWICMetadataReader_ *r = nullptr;
    HRESULT hr;
    GUID iid = IID_IWICMetadataReader;
    asm volatile("" : "+m"(iid));
    { tt::AppCall app; hr = ((tt::IUnknown *)v.punkVal)->QueryInterface(iid, (void **)&r); }
    if (hr != S_OK || !r) return nullptr;
    if (!tt_probe_com_slots(r, { 3, 5, 6, 7 })) { tt::com_release_safe(r); return nullptr; }
    return r;   /* caller owns the QueryInterface reference */
}

static IWICMetadataWriter_ *as_writer(const PROPVARIANT &v)
{
    if (v.vt != VT_UNKNOWN || !v.punkVal || !tt_probe_com_iface(v.punkVal, 3, true)) return nullptr;
    IWICMetadataWriter_ *w = nullptr;
    HRESULT hr;
    GUID iid = IID_IWICMetadataWriter;
    asm volatile("" : "+m"(iid));
    { tt::AppCall app; hr = ((tt::IUnknown *)v.punkVal)->QueryInterface(iid, (void **)&w); }
    if (hr != S_OK || !w) return nullptr;
    if (!tt_probe_com_slots(w, { 3, 5, 6, 7, 9, 11 })) { tt::com_release_safe(w); return nullptr; }
    return w;
}

namespace {
using SelfPin = tt::SelfPin<tt::IUnknown>;
static void pv_detach_clear(PROPVARIANT *v)
{
    if (!v || v->vt == VT_EMPTY) return;
    PROPVARIANT tmp = *v;
    memset(v, 0, sizeof(*v));
    wic_pv_clear(&tmp);
}
static void pv_free_cb(void *x)
{
    if (!x) return;
    PROPVARIANT tmp = *(PROPVARIANT *)x;
    memset(x, 0, sizeof(PROPVARIANT));
    tt_heap_free(x);
    wic_pv_clear(&tmp);
}
struct BoxedU16 {
    std::u16string *p;
    tt::UnwindUndo undo;
    __attribute__((always_inline)) explicit BoxedU16(std::u16string *s)
        : p(s), undo(s, [](void *x) { if (x) delete static_cast<std::u16string *>(x); }) {}
    __attribute__((always_inline)) ~BoxedU16() { undo.end(); delete p; }
    BoxedU16(const BoxedU16 &) = delete;
    BoxedU16 &operator=(const BoxedU16 &) = delete;
};
static std::u16string *snapshot_wstr_box(const WCHAR *w, HRESULT *err)
{
    auto *s = new (std::nothrow) std::u16string();
    if (!s) { *err = E_OUTOFMEMORY; return nullptr; }
    bool oom = false;
    if (!tt_peek_guest_wstr(w, *s, false, &oom)) {
        delete s;
        *err = oom ? E_OUTOFMEMORY : E_INVALIDARG;
        return nullptr;
    }
    *err = S_OK;
    return s;
}
struct StreamBox {
    std::atomic<uint32_t> refs{1};
    IStream_ *s;
    explicit StreamBox(IStream_ *st) : s(st) {}
    void retain() { refs.fetch_add(1, std::memory_order_relaxed); }
    void release()
    {
        if (refs.fetch_sub(1, std::memory_order_acq_rel) == 1) {
            IStream_ *p = s;
            delete this;
            if (p) tt::com_release_safe(p);
        }
    }
};
struct ItemRef {
    std::atomic<uint32_t> refs{1};
    wic_item it;
    explicit ItemRef(const wic_item &x) : it(x) {}
    void retain() { refs.fetch_add(1, std::memory_order_relaxed); }
    [[gnu::noinline]] static void clear_and_delete(void *p)
    {
        ItemRef *self = static_cast<ItemRef *>(p);
        if (!self) return;
        if (!tt_unwind_ending) {
            tt::UnwindUndo retry(self, clear_and_delete);
            PROPVARIANT tmp;
            if (self->it.schema.vt != VT_EMPTY) {
                tmp = self->it.schema;
                memset(&self->it.schema, 0, sizeof(tmp));
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                wic_pv_clear(&tmp);
            }
            if (self->it.id.vt != VT_EMPTY) {
                tmp = self->it.id;
                memset(&self->it.id, 0, sizeof(tmp));
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                wic_pv_clear(&tmp);
            }
            if (self->it.value.vt != VT_EMPTY) {
                tmp = self->it.value;
                memset(&self->it.value, 0, sizeof(tmp));
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                wic_pv_clear(&tmp);
            }
            retry.end();
        }
        delete self;
    }
    void release()
    {
        if (refs.fetch_sub(1, std::memory_order_acq_rel) == 1)
            clear_and_delete(this);
    }
};
[[gnu::noinline]] static void drain_item_refs_vec(void *p)
{
    auto *v = static_cast<std::vector<ItemRef *> *>(p);
    if (!v) return;
    if (!tt_unwind_ending && !v->empty()) {
        tt::UnwindUndo retry(v, drain_item_refs_vec);
        while (!v->empty()) {
            ItemRef *r = v->back();
            v->pop_back();
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            if (r) r->release();
        }
        retry.end();
    }
    delete v;
}
static void release_item_refs(std::vector<ItemRef *> &list)
{
    if (list.empty()) return;
    auto *heap = new (std::nothrow) std::vector<ItemRef *>();
    if (heap) {
        heap->swap(list);
        drain_item_refs_vec(heap);
        return;
    }
    while (!list.empty()) { ItemRef *r = list.back(); list.pop_back(); if (r) r->release(); }
}
static bool push_item_ref(std::vector<ItemRef *> &dst, const wic_item &it)
{
    ItemRef *r = new (std::nothrow) ItemRef(it);
    if (!r) {
        wic_item dead = it;
        wic_pv_clear(&dead.schema); wic_pv_clear(&dead.id); wic_pv_clear(&dead.value);
        return false;
    }
    dst.push_back(r);
    return true;
}

#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif
[[gnu::noinline, gnu::section(".text"), gnu::no_stack_protector]]
static WINAPI bool wic_meta_poke_u32_pair(UINT *a, UINT va, UINT *b, UINT vb)
{
    if (!a || !b) return false;
    UINT old_a = 0;
    if (!tt_peek_copy(&old_a, a, sizeof(old_a))) return false;
    if (!tt::com_poke_u32_ms(a, va)) return false;
    if (!tt::com_poke_u32_ms(b, vb)) {
        (void)tt::com_poke_u32_ms(a, old_a);
        return false;
    }
    return true;
}

class MetaReader;
class EnumItems;

class MetaReader final : public tt::Com<MetaReader, IWICMetadataWriter_> {
public:
    struct PersistSub final : IWICPersistStream_ {
        MetaReader *outer;
        explicit PersistSub(MetaReader *o) : outer(o) {}
        HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **o) override { return outer->QueryInterface(iid, o); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI TT_NOSP GetClassID(GUID *c) override { return (c && tt_poke_copy(c, &outer->clsid, sizeof(*c))) ? S_OK : E_INVALIDARG; }
        HRESULT WINAPI IsDirty() override { tt::ScopedLock l(outer->mu); return outer->dirty ? S_OK : S_FALSE; }
        HRESULT WINAPI Load(IStream_ *s) override { return LoadEx(s, nullptr, 0); }
        HRESULT WINAPI Save(IStream_ *s, BOOL clear) override { return SaveEx(s, 0, clear); }
        HRESULT WINAPI GetSizeMax(uint64_t *sz) override
        {
            if (!sz || !tt_mem_writable(sz, sizeof(*sz))) return E_INVALIDARG;
            SelfPin self_pin(static_cast<IWICMetadataWriter_ *>(outer));
            DWORD opts = 0;
            { tt::SysvScopedLock l(outer->mu); opts = outer->persist_opts; }
            auto *buf = new (std::nothrow) tt::TryBuf();
            if (!buf) return E_OUTOFMEMORY;
            tt::UnwindUndo bu(buf, [](void *p) { delete (tt::TryBuf *)p; });
            HRESULT hr = outer->serialize_items(opts, *buf);
            uint64_t n = buf->size();
            bu.end();
            delete buf;
            if (FAILED(hr)) return hr;
            return tt_poke_copy(sz, &n, sizeof(n)) ? S_OK : E_INVALIDARG;
        }
        HRESULT WINAPI LoadEx(IStream_ *s, const GUID *vendor, DWORD opts) override { return outer->load_stream(s, vendor, opts); }
        HRESULT WINAPI SaveEx(IStream_ *s, DWORD opts, BOOL clear) override { return outer->save_stream(s, opts, clear); }
    };
    struct StreamProvSub final : IWICStreamProvider_ {
        MetaReader *outer;
        explicit StreamProvSub(MetaReader *o) : outer(o) {}
        HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **o) override { return outer->QueryInterface(iid, o); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetStream(IStream_ **s) override
        {
            if (!s || !probe_out_ptr(s)) return E_INVALIDARG;
            SelfPin self_pin(static_cast<IWICMetadataWriter_ *>(outer));
            StreamBox *sb = nullptr;
            uint64_t pos = 0;
            {
                tt::SysvScopedLock l(outer->mu);
                sb = outer->stream_box;
                if (sb) sb->retain();
                pos = outer->load_pos;
            }
            if (!sb) return WINCODEC_ERR_STREAMNOTAVAILABLE;
            tt::UnwindUndo sb_undo(sb, [](void *p) { ((StreamBox *)p)->release(); });
            IStream_ *st = sb->s;
            if (pos <= (uint64_t)INT64_MAX && tt_probe_com_slots(st, { 5 }))
                (void)tt_istream_seek(st, (int64_t)pos, 0, nullptr, true);
            if (!tt::com_addref_safe(st)) { sb_undo.end(); sb->release(); return E_FAIL; }
            if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(s), st)) {
                tt::com_release_safe(st);
                sb_undo.end();
                sb->release();
                return E_INVALIDARG;
            }
            sb_undo.end();
            sb->release();
            return S_OK;
        }
        HRESULT WINAPI GetPersistOptions(DWORD *opts) override
        {
            if (!opts || !tt_mem_writable(opts, sizeof(*opts))) return E_INVALIDARG;
            DWORD v;
            { tt::ScopedLock l(outer->mu); v = outer->persist_opts; }
            return tt::com_poke_u32_ms(opts, v) ? S_OK : E_INVALIDARG;
        }
        HRESULT WINAPI TT_NOSP GetPreferredVendorGUID(GUID *g) override
        {
            if (!g || !tt_mem_writable(g, sizeof(*g))) return E_INVALIDARG;
            GUID v;
            { tt::ScopedLock l(outer->mu); v = outer->vendor; }
            return tt_poke_copy(g, &v, sizeof(v)) ? S_OK : E_INVALIDARG;
        }
        HRESULT WINAPI RefreshStream() override { return S_OK; }
    };
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    PersistSub persist{this};
    StreamProvSub stream_prov{this};
    GUID fmt = {};
    GUID clsid = {};
    bool has_clsid = false;
    bool is_writer = false;
    bool dirty = false;
    StreamBox *stream_box = nullptr;
    uint64_t load_pos = 0;
    DWORD persist_opts = 0;
    GUID vendor = {};
    std::vector<ItemRef *> items;
    ~MetaReader()
    {
        if (stream_box) stream_box->release();
        release_item_refs(items);
    }
    bool set_initial_stream(IStream_ *st, uint64_t pos, DWORD opts)
    {
        StreamBox *nb = new (std::nothrow) StreamBox(st);
        if (!nb) { tt::com_release_safe(st); return false; }
        StreamBox *old = nullptr;
        { tt::SysvScopedLock l(mu); old = stream_box; stream_box = nb; load_pos = pos; persist_opts = opts; }
        if (old) old->release();
        return true;
    }
    void init_defaults_into(std::vector<ItemRef *> &dst)
    {
        auto add_w = [&](const char *name, PROPVARIANT v) {
            wic_item it; memset(&it, 0, sizeof it);
            WCHAR w[32]; int k = 0; for (; name[k] && k < 31; k++) w[k] = (WCHAR)name[k]; w[k] = 0;
            it.id = wic_pv_wstr(w); it.value = v; push_item_ref(dst, it);
        };
        auto add_u2 = [&](uint16_t id, PROPVARIANT v) {
            wic_item it; memset(&it, 0, sizeof it);
            it.id = wic_pv_ui(VT_UI2, id); it.value = v; push_item_ref(dst, it);
        };
        if (fmt == GUID_MetadataFormatUnknown) {
            wic_item it; memset(&it, 0, sizeof it);
            it.value = wic_pv_blob(VT_BLOB, nullptr, 0);
            push_item_ref(dst, it);
        } else if (fmt == GUID_MetadataFormatChunkgAMA) {
            add_w("ImageGamma", wic_pv_ui(VT_UI4, 45455));
        } else if (fmt == GUID_MetadataFormatChunkcHRM) {
            static const char *const names[8] = { "WhitePointX", "WhitePointY", "RedX", "RedY", "GreenX", "GreenY", "BlueX", "BlueY" };
            static const uint32_t defs[8] = { 31270, 32900, 64000, 33000, 30000, 60000, 15000, 6000 };
            for (int i = 0; i < 8; i++) add_w(names[i], wic_pv_ui(VT_UI4, defs[i]));
        } else if (fmt == GUID_MetadataFormatChunkhIST) {
            add_w("Frequencies", wic_pv_blob(VT_UI2 | VT_VECTOR, nullptr, 0));
        } else if (fmt == GUID_MetadataFormatChunktIME) {
            add_w("Year", wic_pv_ui(VT_UI2, 0)); add_w("Month", wic_pv_ui(VT_UI1, 1));
            add_w("Day", wic_pv_ui(VT_UI1, 1)); add_w("Hour", wic_pv_ui(VT_UI1, 0));
            add_w("Minute", wic_pv_ui(VT_UI1, 0)); add_w("Second", wic_pv_ui(VT_UI1, 0));
        } else if (fmt == GUID_MetadataFormatChunkbKGD) {
            PROPVARIANT empty; memset(&empty, 0, sizeof empty);
            add_w("BackgroundColor", empty);
        } else if (fmt == GUID_MetadataFormatGifComment) {
            add_w("TextEntry", wic_pv_str("", 0));
        } else if (fmt == GUID_MetadataFormatGCE) {
            add_w("Disposal", wic_pv_ui(VT_UI1, 0));
            add_w("UserInputFlag", wic_pv_ui(VT_BOOL, 0));
            add_w("TransparencyFlag", wic_pv_ui(VT_BOOL, 0));
            add_w("Delay", wic_pv_ui(VT_UI2, 0));
            add_w("TransparentColorIndex", wic_pv_ui(VT_UI1, 0));
        } else if (fmt == GUID_MetadataFormatAPE) {
            PROPVARIANT empty; memset(&empty, 0, sizeof empty);
            add_w("Application", empty);
            add_w("Data", wic_pv_blob(VT_UI1 | VT_VECTOR, nullptr, 0));
        } else if (fmt == GUID_MetadataFormatApp0) {
            add_u2(0, wic_pv_ui(VT_UI2, 0));
            add_u2(1, wic_pv_ui(VT_UI1, 0));
            add_u2(2, wic_pv_ui(VT_UI2, 0));
            add_u2(3, wic_pv_ui(VT_UI2, 0));
            add_u2(4, wic_pv_ui(VT_UI1, 0));
            add_u2(5, wic_pv_ui(VT_UI1, 0));
            add_u2(6, wic_pv_blob(VT_BLOB, nullptr, 0));
        }
    }
    void init_defaults()
    {
        std::vector<ItemRef *> fresh, prev;
        init_defaults_into(fresh);
        { tt::SysvScopedLock l(mu); prev.swap(items); items.swap(fresh); items_gen++; }
        release_item_refs(prev);
    }
    HRESULT load_stream(IStream_ *s, const GUID *pv, DWORD opts)
    {
        if (s && !tt_probe_com_slots(s, { 3, 5 })) return E_INVALIDARG;
        GUID vend = GUID_VendorMicrosoft;
        if (pv && !tt_peek_copy(&vend, pv, sizeof(vend))) return E_INVALIDARG;
        SelfPin self_pin(static_cast<IWICMetadataWriter_ *>(this));
        std::vector<ItemRef *> old_items;
        StreamBox *old_stream = nullptr;
        {
            tt::SysvScopedLock l(mu);
            persist_opts = opts;
            vendor = vend;
            old_items.swap(items);
            old_stream = stream_box;
            stream_box = nullptr;
            load_pos = 0;
            items_gen++;
        }
        tt::UnwindUndo old_undo(old_stream, [](void *p) { if (p) ((StreamBox *)p)->release(); });
        struct StreamDrop { StreamBox *p; tt::UnwindUndo &u; ~StreamDrop() { u.end(); if (p) p->release(); } } drop_old{ old_stream, old_undo };
        release_item_refs(old_items);
        if (!s) {
            init_defaults();
            return S_OK;
        }
        if (!(opts & 0x00000004u /* WICPersistOptionNoCacheStream */)) {
            { tt::AppCall app; s->AddRef(); }
            StreamBox *nb = new (std::nothrow) StreamBox(s);
            if (!nb) { tt::com_release_safe(s); return E_OUTOFMEMORY; }
            StreamBox *raced = nullptr;
            { tt::SysvScopedLock l(mu); raced = stream_box; stream_box = nb; }
            if (raced) raced->release();
        }
        uint64_t start_pos = 0;
        (void)tt_istream_seek(s, 0, 1, &start_pos, true);
        { tt::SysvScopedLock l(mu); load_pos = start_pos; }
        /* Read from current stream position into fallible buffer; keep buf_heap guarded across later AppCalls */
        auto *buf_heap = new (std::nothrow) tt::TryBuf();
        if (!buf_heap) return E_OUTOFMEMORY;
        tt::UnwindUndo buf_undo(buf_heap, [](void *p) { delete (tt::TryBuf *)p; });
        struct BufGuard { tt::TryBuf *p; tt::UnwindUndo &u; ~BufGuard() { u.end(); delete p; } } buf_guard{ buf_heap, buf_undo };
        HRESULT rhr = tt_istream_read_all(s, *buf_heap);
        if (FAILED(rhr)) return rhr;
        auto *fresh_heap = new (std::nothrow) std::vector<ItemRef *>();
        if (!fresh_heap) return E_OUTOFMEMORY;
        tt::UnwindUndo fresh_undo(fresh_heap, drain_item_refs_vec);
        struct FreshGuard {
            std::vector<ItemRef *> *p; tt::UnwindUndo &u;
            ~FreshGuard() { u.end(); if (p) drain_item_refs_vec(p); }
        } fresh_guard{ fresh_heap, fresh_undo };
        auto &fresh = *fresh_heap;
        const BYTE *p = (const BYTE *)buf_heap->data(); size_t n = buf_heap->size();
        auto be32 = [](const BYTE *q) -> uint32_t { return ((uint32_t)q[0] << 24) | ((uint32_t)q[1] << 16) | ((uint32_t)q[2] << 8) | q[3]; };
        auto be16 = [](const BYTE *q) -> uint16_t { return (uint16_t)(((uint16_t)q[0] << 8) | q[1]); };
        auto le16 = [](const BYTE *q) -> uint16_t { return (uint16_t)(q[0] | ((uint16_t)q[1] << 8)); };
        auto add_w = [&](const char *name, PROPVARIANT v) {
            wic_item it; memset(&it, 0, sizeof it);
            WCHAR w[32]; int k = 0; for (; name[k] && k < 31; k++) w[k] = (WCHAR)name[k]; w[k] = 0;
            it.id = wic_pv_wstr(w); it.value = v; push_item_ref(fresh, it);
        };
        auto add_u2 = [&](uint16_t id, PROPVARIANT v) {
            wic_item it; memset(&it, 0, sizeof it);
            it.id = wic_pv_ui(VT_UI2, id); it.value = v; push_item_ref(fresh, it);
        };
        if (fmt == GUID_MetadataFormatChunktEXt) {
            const BYTE *d = p; size_t len = n;
            if (n >= 8 && !memcmp(p + 4, "tEXt", 4)) {
                uint32_t clen = be32(p);
                if ((uint64_t)clen + 8 <= n) { d = p + 8; len = clen; }
            }
            const BYTE *z = len ? (const BYTE *)memchr(d, 0, len) : nullptr;
            if (z) {
                wic_item it; memset(&it, 0, sizeof it);
                it.id = wic_pv_str((const char *)d, (size_t)(z - d));
                it.value = wic_pv_str((const char *)z + 1, len - (size_t)(z - d) - 1);
                push_item_ref(fresh, it);
            }
        } else if (fmt == GUID_MetadataFormatChunkgAMA) {
            const BYTE *d = (n >= 12 && !memcmp(p + 4, "gAMA", 4)) ? p + 8 : p;
            size_t len = (d == p) ? n : n - 8;
            if (len >= 4) add_w("ImageGamma", wic_pv_ui(VT_UI4, be32(d)));
            else init_defaults_into(fresh);
        } else if (fmt == GUID_MetadataFormatChunkhIST) {
            const BYTE *d = p; size_t len = n;
            if (n >= 8 && !memcmp(p + 4, "hIST", 4)) {
                uint32_t clen = be32(p);
                if ((uint64_t)clen + 8 <= n) { d = p + 8; len = clen; }
            }
            size_t cnt = len / 2;
            PROPVARIANT v; memset(&v, 0, sizeof v);
            v.vt = VT_UI2 | VT_VECTOR;
            if (cnt) {
                USHORT *arr = (USHORT *)co_alloc(cnt * sizeof(USHORT));
                if (arr) {
                    for (size_t i = 0; i < cnt; i++) arr[i] = be16(d + 2 * i);
                    v.blob.cbSize = (ULONG)cnt;
                    v.blob.pBlobData = (BYTE *)arr;
                }
            }
            add_w("Frequencies", v);
        } else if (fmt == GUID_MetadataFormatChunktIME) {
            const BYTE *d = (n >= 15 && !memcmp(p + 4, "tIME", 4)) ? p + 8 : p;
            size_t len = (d == p) ? n : n - 8;
            if (len >= 7) {
                add_w("Year", wic_pv_ui(VT_UI2, be16(d))); add_w("Month", wic_pv_ui(VT_UI1, d[2]));
                add_w("Day", wic_pv_ui(VT_UI1, d[3])); add_w("Hour", wic_pv_ui(VT_UI1, d[4]));
                add_w("Minute", wic_pv_ui(VT_UI1, d[5])); add_w("Second", wic_pv_ui(VT_UI1, d[6]));
            }
        } else if (fmt == GUID_MetadataFormatChunkbKGD) {
            const BYTE *d = p;
            size_t len = n;
            if (n >= 8 && !memcmp(p + 4, "bKGD", 4)) {
                uint32_t clen = be32(p);
                if ((uint64_t)clen + 8 <= n) { d = p + 8; len = clen; }
            }
            if (len == 1) {
                add_w("BackgroundColor", wic_pv_ui(VT_UI1, d[0]));
            } else if (len == 2) {
                add_w("BackgroundColor", wic_pv_ui(VT_UI2, be16(d)));
            } else if (len >= 6) {
                PROPVARIANT v; memset(&v, 0, sizeof v);
                USHORT *arr = (USHORT *)co_alloc(3 * sizeof(USHORT));
                if (arr) {
                    arr[0] = (USHORT)be16(d);
                    arr[1] = (USHORT)be16(d + 2);
                    arr[2] = (USHORT)be16(d + 4);
                    v.vt = VT_VECTOR | VT_UI2;
                    v.blob.cbSize = 3;
                    v.blob.pBlobData = (BYTE *)arr;
                    add_w("BackgroundColor", v);
                }
            } else {
                init_defaults_into(fresh);
            }
        } else if (fmt == GUID_MetadataFormatChunksRGB) {
            const BYTE *d = (n >= 9 && !memcmp(p + 4, "sRGB", 4)) ? p + 8 : p;
            size_t len = (d == p) ? n : n - 8;
            if (len >= 1) add_w("RenderingIntent", wic_pv_ui(VT_UI1, d[0]));
        } else if (fmt == GUID_MetadataFormatChunkcHRM) {
            const BYTE *d = (n >= 40 && !memcmp(p + 4, "cHRM", 4)) ? p + 8 : p;
            size_t len = (d == p) ? n : n - 8;
            if (len >= 32) {
                static const char *const names[] = { "WhitePointX", "WhitePointY", "RedX", "RedY", "GreenX", "GreenY", "BlueX", "BlueY" };
                for (int i = 0; i < 8; i++) add_w(names[i], wic_pv_ui(VT_UI4, be32(d + 4 * i)));
            } else init_defaults_into(fresh);
        } else if (fmt == GUID_MetadataFormatApp0) {
            if (n < 14 || memcmp(p, "JFIF\0", 5)) return (HRESULT)0x88982f63u;
            BYTE xt = p[12], yt = p[13];
            size_t tsz = (size_t)xt * yt * 3;
            if (14 + tsz > n) tsz = n - 14;
            add_u2(0, wic_pv_ui(VT_UI2, be16(p + 5)));
            add_u2(1, wic_pv_ui(VT_UI1, p[7]));
            add_u2(2, wic_pv_ui(VT_UI2, be16(p + 8)));
            add_u2(3, wic_pv_ui(VT_UI2, be16(p + 10)));
            add_u2(4, wic_pv_ui(VT_UI1, xt));
            add_u2(5, wic_pv_ui(VT_UI1, yt));
            add_u2(6, wic_pv_blob(VT_BLOB, tsz ? p + 14 : nullptr, tsz));
        } else if (fmt == GUID_MetadataFormatApp1) {
            if (n < 14 || memcmp(p, "Exif\0\0", 6)) return (HRESULT)0x88982f63u;
            const BYTE *t = p + 6;
            bool le = (t[0] == 'I' && t[1] == 'I' && t[2] == 0x2A && t[3] == 0x00);
            bool be = (t[0] == 'M' && t[1] == 'M' && t[2] == 0x00 && t[3] == 0x2A);
            if (!le && !be) return (HRESULT)0x88982f63u;
            uint32_t ifd_off = le ? ((uint32_t)t[4] | ((uint32_t)t[5] << 8) | ((uint32_t)t[6] << 16) | ((uint32_t)t[7] << 24))
                                  : be32(t + 4);
            if (start_pos <= (uint64_t)INT64_MAX - 6 && ifd_off <= n - 6) {
                IWICStream_ *sub = nullptr;
                if (SUCCEEDED(wic_create_stream(&sub)) && sub) {
                    tt::UnwindUndo sub_undo(sub, [](void *x) { ((IWICStream_ *)x)->Release(); });
                    if (SUCCEEDED(sub->InitializeFromIStreamRegion(s, start_pos + 6, (uint64_t)(n - 6)))) {
                        uint64_t np = 0;
                        if (SUCCEEDED(sub->Seek((int64_t)ifd_off, 0, &np))) {
                            MetaReader *ifd = new (std::nothrow) MetaReader();
                            if (ifd) {
                                tt::UnwindUndo ifd_undo(ifd, [](void *x) { ((MetaReader *)x)->Release(); });
                                ifd->fmt = GUID_MetadataFormatIfd;
                                ifd->clsid = CLSID_WICIfdMetadataReader;
                                ifd->has_clsid = true;
                                DWORD ifd_opts = (opts & ~1u) | (le ? 0u : 1u);
                                HRESULT ihr = ifd->load_stream(sub, &vend, ifd_opts);
                                ifd_undo.end();
                                if (SUCCEEDED(ihr)) {
                                    wic_item it; memset(&it, 0, sizeof it);
                                    it.id = wic_pv_ui(VT_UI2, 0);
                                    it.value.vt = VT_UNKNOWN;
                                    it.value.punkVal = static_cast<IWICMetadataReader_ *>(ifd);
                                    push_item_ref(fresh, it);
                                    ifd = nullptr;
                                }
                                if (ifd) ifd->Release();
                            }
                        }
                    }
                    sub_undo.end();
                    sub->Release();
                }
            }
        } else if (fmt == GUID_MetadataFormatIfd || fmt == GUID_MetadataFormatExif || fmt == GUID_MetadataFormatGps) {
            uint64_t cur_off = 0;
            /* buf was read from current stream pos; to resolve absolute TIFF offsets, also read from start if cur_off > 0 */
            auto *full_heap = new (std::nothrow) tt::TryBuf();
            if (!full_heap) return E_OUTOFMEMORY;
            tt::UnwindUndo full_undo(full_heap, [](void *x) { delete (tt::TryBuf *)x; });
            BufGuard full_guard{ full_heap, full_undo };
            bool le = !(opts & 1);   /* WICPersistOptionBigEndian = 1 */
            HRESULT shr = tt_istream_seek(s, 0, 1, &cur_off, true);
            if (SUCCEEDED(shr)) {
                /* cur_off is now after our read; compute original offset = cur_off - n */
                uint64_t orig_off = cur_off >= n ? cur_off - n : 0;
                HRESULT zhr = E_FAIL;
                if (orig_off > 0 && orig_off <= (uint64_t)INT64_MAX && orig_off <= SIZE_MAX)
                    zhr = tt_istream_seek(s, 0, 0, nullptr, true);
                if (SUCCEEDED(zhr)) {
                    HRESULT fhr = tt_istream_read_all(s, *full_heap);
                    if (fhr == E_OUTOFMEMORY) return E_OUTOFMEMORY;
                    (void)tt_istream_seek(s, (int64_t)cur_off, 0, nullptr, true);
                }
                const BYTE *base = !full_heap->size() ? p : (const BYTE *)full_heap->data();
                size_t blen = !full_heap->size() ? n : full_heap->size();
                size_t ioff = !full_heap->size() ? 0 : (size_t)orig_off;
                if (IWICMetadataReader_ *parsed = ::wic_parse_ifd_ex(base, blen, ioff, le, fmt, s, opts)) {
                    UINT cnt = 0;
                    if (SUCCEEDED(parsed->GetCount(&cnt))) {
                        for (UINT k = 0; k < cnt; k++) {
                            wic_item it = {};
                            if (SUCCEEDED(parsed->GetValueByIndex(k, &it.schema, &it.id, &it.value)))
                                push_item_ref(fresh, it);
                        }
                    }
                    parsed->Release();
                }
            }
        } else if (fmt == GUID_MetadataFormatLSD) {
            if (n >= 13) {
                BYTE packed = p[10];
                add_w("Signature", wic_pv_blob(VT_UI1 | VT_VECTOR, p, 6));
                add_w("Width", wic_pv_ui(VT_UI2, le16(p + 6)));
                add_w("Height", wic_pv_ui(VT_UI2, le16(p + 8)));
                add_w("GlobalColorTableFlag", wic_pv_ui(VT_BOOL, (packed & 0x80u) ? 1u : 0u));
                add_w("ColorResolution", wic_pv_ui(VT_UI1, (packed >> 4) & 7u));
                add_w("SortFlag", wic_pv_ui(VT_BOOL, (packed & 8u) ? 1u : 0u));
                add_w("GlobalColorTableSize", wic_pv_ui(VT_UI1, packed & 7u));
                add_w("BackgroundColorIndex", wic_pv_ui(VT_UI1, p[11]));
                add_w("PixelAspectRatio", wic_pv_ui(VT_UI1, p[12]));
            }
        } else if (fmt == GUID_MetadataFormatIMD) {
            if (n >= 9) {
                BYTE packed = p[8];
                add_w("Left", wic_pv_ui(VT_UI2, le16(p)));
                add_w("Top", wic_pv_ui(VT_UI2, le16(p + 2)));
                add_w("Width", wic_pv_ui(VT_UI2, le16(p + 4)));
                add_w("Height", wic_pv_ui(VT_UI2, le16(p + 6)));
                add_w("LocalColorTableFlag", wic_pv_ui(VT_BOOL, (packed & 0x80u) ? 1u : 0u));
                add_w("InterlaceFlag", wic_pv_ui(VT_BOOL, (packed & 0x40u) ? 1u : 0u));
                add_w("SortFlag", wic_pv_ui(VT_BOOL, (packed & 0x20u) ? 1u : 0u));
                add_w("LocalColorTableSize", wic_pv_ui(VT_UI1, packed & 7u));
            }
        } else if (fmt == GUID_MetadataFormatGCE) {
            size_t pos = 0;
            if (n >= 7 && p[0] == 0x21 && p[1] == 0xF9 && p[2] == 0x04) pos = 3;
            if (pos + 4 <= n) {
                BYTE packed = p[pos];
                add_w("Disposal", wic_pv_ui(VT_UI1, (packed >> 2) & 7u));
                add_w("UserInputFlag", wic_pv_ui(VT_BOOL, (packed & 2u) ? 1u : 0u));
                add_w("TransparencyFlag", wic_pv_ui(VT_BOOL, (packed & 1u) ? 1u : 0u));
                add_w("Delay", wic_pv_ui(VT_UI2, (uint16_t)(p[pos + 1] | ((uint16_t)p[pos + 2] << 8))));
                add_w("TransparentColorIndex", wic_pv_ui(VT_UI1, p[pos + 3]));
            }
        } else if (fmt == GUID_MetadataFormatGifComment) {
            size_t pos = 0;
            if (n >= 2 && p[0] == 0x21 && p[1] == 0xFE) pos = 2;
            std::string text;
            while (pos < n) {
                BYTE blen = p[pos++];
                if (!blen) break;
                size_t take = std::min<size_t>(blen, n - pos);
                text.append((const char *)p + pos, take);
                pos += take;
            }
            add_w("TextEntry", wic_pv_str(text.c_str(), text.size()));
        } else if (fmt == GUID_MetadataFormatAPE) {
            size_t pos = 0;
            if (n >= 2 && p[0] == 0x21 && p[1] == 0xFF) pos = 2;
            if (pos < n && p[pos] == 11 && pos + 1 + 11 <= n) {
                pos++;
                add_w("Application", wic_pv_blob(VT_UI1 | VT_VECTOR, p + pos, 11));
                pos += 11;
                std::vector<BYTE> data;
                while (pos < n) {
                    BYTE blen = p[pos++];
                    if (!blen) break;
                    size_t take = std::min<size_t>(blen, n - pos);
                    data.push_back((BYTE)take);
                    data.insert(data.end(), p + pos, p + pos + take);
                    pos += take;
                }
                if (!data.empty()) add_w("Data", wic_pv_blob(VT_UI1 | VT_VECTOR, data.data(), data.size()));
            }
        } else if (fmt == GUID_MetadataFormatUnknown) {
            wic_item it; memset(&it, 0, sizeof it);
            it.value = wic_pv_blob(VT_BLOB, n ? p : nullptr, n);
            push_item_ref(fresh, it);
        }
        {
            tt::SysvScopedLock l(mu);
            items.swap(fresh);
            items_gen++;
            dirty = false;
        }
        return S_OK;
    }
    static bool pv_as_u64(const PROPVARIANT &v, uint64_t *out)
    {
        switch (v.vt) {
        case VT_UI1: *out = (uint8_t)v.uhVal; return true;
        case VT_I1: *out = (uint64_t)(int8_t)v.uhVal; return true;
        case VT_UI2: *out = (uint16_t)v.uhVal; return true;
        case VT_I2: *out = (uint64_t)(int16_t)v.uhVal; return true;
        case VT_UI4: case VT_UINT: *out = (uint32_t)v.uhVal; return true;
        case VT_I4: case VT_INT: *out = (uint64_t)(int32_t)v.uhVal; return true;
        case VT_UI8: case VT_I8: *out = v.uhVal; return true;
        case VT_BOOL: *out = ((int16_t)v.uhVal != 0) ? 1u : 0u; return true;
        default: return false;
        }
    }
    static std::string pv_as_utf8(const PROPVARIANT &v)
    {
        if (v.vt == VT_LPSTR && v.pwszVal) return std::string((const char *)v.pwszVal);
        if ((v.vt == VT_LPWSTR || v.vt == VT_BSTR) && v.pwszVal) return tt_u16_to_utf8(v.pwszVal);
        return {};
    }
    static bool pv_id_eq_ascii(const PROPVARIANT &id, const char *want)
    {
        std::string s = pv_as_utf8(id);
        return !strcasecmp(s.c_str(), want);
    }
    static bool put16(tt::TryBuf &b, uint16_t v, bool le)
    {
        BYTE t[2];
        if (le) { t[0] = (BYTE)v; t[1] = (BYTE)(v >> 8); }
        else { t[0] = (BYTE)(v >> 8); t[1] = (BYTE)v; }
        return b.append(t, 2);
    }
    static bool put32(tt::TryBuf &b, uint32_t v, bool le)
    {
        BYTE t[4];
        if (le) { t[0] = (BYTE)v; t[1] = (BYTE)(v >> 8); t[2] = (BYTE)(v >> 16); t[3] = (BYTE)(v >> 24); }
        else { t[0] = (BYTE)(v >> 24); t[1] = (BYTE)(v >> 16); t[2] = (BYTE)(v >> 8); t[3] = (BYTE)v; }
        return b.append(t, 4);
    }
    HRESULT serialize_items(DWORD opts, tt::TryBuf &out, uint32_t base_off = 0)
    {
        auto *snap_heap = new (std::nothrow) std::vector<ItemRef *>();
        if (!snap_heap) return E_OUTOFMEMORY;
        tt::UnwindUndo snap_undo(snap_heap, drain_item_refs_vec);
        struct SnapDrop {
            std::vector<ItemRef *> *p; tt::UnwindUndo &u;
            ~SnapDrop() { u.end(); if (p) drain_item_refs_vec(p); }
        } drop{ snap_heap, snap_undo };
        auto &snap = *snap_heap;
        GUID cur_fmt;
        {
            tt::SysvScopedLock l(mu);
            cur_fmt = fmt;
            if (!tt::try_vec_grow(snap, items.size())) return E_OUTOFMEMORY;
            for (ItemRef *r : items) { r->retain(); snap.push_back(r); }
        }
        bool le = !(opts & 1u); /* WICPersistOptionBigEndian = 1 */
        auto find_by_name = [&](const char *name) -> const PROPVARIANT * {
            for (const ItemRef *r : snap) if (pv_id_eq_ascii(r->it.id, name)) return &r->it.value;
            return nullptr;
        };
        auto find_by_u2 = [&](uint16_t id) -> const PROPVARIANT * {
            for (const ItemRef *r : snap) {
                uint64_t v = 0;
                if (pv_as_u64(r->it.id, &v) && v == id) return &r->it.value;
            }
            return nullptr;
        };
        auto get_u64 = [&](const PROPVARIANT *p, uint64_t def = 0) -> uint64_t {
            uint64_t v = def;
            if (p) pv_as_u64(*p, &v);
            return v;
        };
        if (cur_fmt == GUID_MetadataFormatChunktEXt) {
            if (!snap.empty()) {
                std::string k = pv_as_utf8(snap[0]->it.id), v = pv_as_utf8(snap[0]->it.value);
                if (!out.append(k.data(), k.size()) || !out.append("", 1) || !out.append(v.data(), v.size()))
                    return E_OUTOFMEMORY;
            }
            return S_OK;
        }
        if (cur_fmt == GUID_MetadataFormatChunkgAMA) {
            uint32_t g = (uint32_t)get_u64(find_by_name("ImageGamma"), 45455);
            return put32(out, g, false) ? S_OK : E_OUTOFMEMORY;
        }
        if (cur_fmt == GUID_MetadataFormatChunksRGB) {
            BYTE v = (BYTE)get_u64(find_by_name("RenderingIntent"), 0);
            return out.append(&v, 1) ? S_OK : E_OUTOFMEMORY;
        }
        if (cur_fmt == GUID_MetadataFormatChunkcHRM) {
            static const char *const names[8] = { "WhitePointX", "WhitePointY", "RedX", "RedY", "GreenX", "GreenY", "BlueX", "BlueY" };
            for (int i = 0; i < 8; i++)
                if (!put32(out, (uint32_t)get_u64(find_by_name(names[i]), 0), false)) return E_OUTOFMEMORY;
            return S_OK;
        }
        if (cur_fmt == GUID_MetadataFormatChunktIME) {
            uint16_t yr = (uint16_t)get_u64(find_by_name("Year"), 1970);
            BYTE tail[5] = {
                (BYTE)get_u64(find_by_name("Month"), 1), (BYTE)get_u64(find_by_name("Day"), 1),
                (BYTE)get_u64(find_by_name("Hour"), 0), (BYTE)get_u64(find_by_name("Minute"), 0),
                (BYTE)get_u64(find_by_name("Second"), 0)
            };
            return (put16(out, yr, false) && out.append(tail, 5)) ? S_OK : E_OUTOFMEMORY;
        }
        if (cur_fmt == GUID_MetadataFormatChunkbKGD) {
            const PROPVARIANT *v = find_by_name("BackgroundColor");
            if (!v) return S_OK;
            if (v->vt == VT_UI1) { BYTE b = (BYTE)v->uhVal; return out.append(&b, 1) ? S_OK : E_OUTOFMEMORY; }
            if (v->vt == VT_UI2) return put16(out, (uint16_t)v->uhVal, false) ? S_OK : E_OUTOFMEMORY;
            if (v->vt == (VT_VECTOR | VT_UI2) && v->blob.pBlobData) {
                const USHORT *a = (const USHORT *)v->blob.pBlobData;
                for (ULONG i = 0; i < v->blob.cbSize && i < 3; i++)
                    if (!put16(out, a[i], false)) return E_OUTOFMEMORY;
            }
            return S_OK;
        }
        if (cur_fmt == GUID_MetadataFormatChunkhIST) {
            const PROPVARIANT *v = find_by_name("Frequencies");
            if (v && v->vt == (VT_VECTOR | VT_UI2) && v->blob.pBlobData) {
                const USHORT *a = (const USHORT *)v->blob.pBlobData;
                for (ULONG i = 0; i < v->blob.cbSize; i++)
                    if (!put16(out, a[i], false)) return E_OUTOFMEMORY;
            }
            return S_OK;
        }
        if (cur_fmt == GUID_MetadataFormatApp0) {
            if (!out.append("JFIF\0", 5)) return E_OUTOFMEMORY;
            if (!put16(out, (uint16_t)get_u64(find_by_u2(0), 0x0101), false)) return E_OUTOFMEMORY;
            BYTE units = (BYTE)get_u64(find_by_u2(1), 0);
            if (!out.append(&units, 1)) return E_OUTOFMEMORY;
            if (!put16(out, (uint16_t)get_u64(find_by_u2(2), 1), false)) return E_OUTOFMEMORY;
            if (!put16(out, (uint16_t)get_u64(find_by_u2(3), 1), false)) return E_OUTOFMEMORY;
            BYTE xy[2] = { (BYTE)get_u64(find_by_u2(4), 0), (BYTE)get_u64(find_by_u2(5), 0) };
            if (!out.append(xy, 2)) return E_OUTOFMEMORY;
            if (const PROPVARIANT *tb = find_by_u2(6); tb && tb->vt == VT_BLOB && tb->blob.cbSize && tb->blob.pBlobData)
                if (!out.append(tb->blob.pBlobData, tb->blob.cbSize)) return E_OUTOFMEMORY;
            return S_OK;
        }
        if (cur_fmt == GUID_MetadataFormatApp1) {
            if (tt_stack_ends(32768)) return E_FAIL;
            if (!out.append("Exif\0\0", 6)) return E_OUTOFMEMORY;
            BYTE tiff_hdr[8];
            memcpy(tiff_hdr, le ? "II\x2A\x00" : "MM\x00\x2A", 4);
            if (le) { tiff_hdr[4] = 8; tiff_hdr[5] = 0; tiff_hdr[6] = 0; tiff_hdr[7] = 0; }
            else { tiff_hdr[4] = 0; tiff_hdr[5] = 0; tiff_hdr[6] = 0; tiff_hdr[7] = 8; }
            if (const PROPVARIANT *subv = find_by_u2(0); subv && subv->vt == VT_UNKNOWN && subv->punkVal) {
                IWICPersistStream_ *sps = nullptr;
                HRESULT hr = E_NOINTERFACE;
                if (tt_probe_com_slots(subv->punkVal, { 0 })) {
                    GUID giid = IID_IWICPersistStream; asm volatile("" : "+m"(giid));
                    tt::AppCall app;
                    hr = static_cast<tt::IUnknown *>(subv->punkVal)->QueryInterface(giid, (void **)&sps);
                }
                if (SUCCEEDED(hr) && sps) {
                    tt::UnwindUndo su(sps, [](void *x) { tt::com_release_safe(static_cast<tt::IUnknown *>(x)); });
                    IStream_ *mem = nullptr;
                    typedef HRESULT (WINAPI *csohg_t)(HANDLE, BOOL, void **);
                    auto fn_csohg = (csohg_t)TT_CACHED_FN("ole32", "CreateStreamOnHGlobal");
                    if (fn_csohg && SUCCEEDED(fn_csohg(nullptr, TRUE, (void **)&mem)) && mem) {
                        tt::UnwindUndo mu2(mem, [](void *x) { tt::com_release_safe(static_cast<tt::IUnknown *>(x)); });
                        HRESULT whr = tt_istream_write_exact(mem, tiff_hdr, 8);
                        if (SUCCEEDED(whr) && tt_probe_com_slots(sps, { 9 })) {
                            HRESULT shr;
                            { tt::AppCall app; shr = sps->SaveEx(mem, opts, FALSE); }
                            if (SUCCEEDED(shr)) {
                                (void)tt_istream_seek(mem, 0, 0, nullptr);
                                HRESULT rhr = tt_istream_read_all(mem, out, ~0ull, true);
                                mu2.end(); tt::com_release_safe(mem);
                                su.end(); tt::com_release_safe(sps);
                                return rhr == E_OUTOFMEMORY ? E_OUTOFMEMORY : S_OK;
                            }
                        }
                        mu2.end(); tt::com_release_safe(mem);
                    }
                    su.end(); tt::com_release_safe(sps);
                }
            }
            if (!out.append(tiff_hdr, 8)) return E_OUTOFMEMORY;
            return S_OK;
        }
        if (cur_fmt == GUID_MetadataFormatIfd || cur_fmt == GUID_MetadataFormatExif ||
            cur_fmt == GUID_MetadataFormatGps || cur_fmt == GUID_MetadataFormatInterop ||
            cur_fmt == GUID_MetadataFormatSubIfd) {
            struct IfdRec { uint16_t tag, type; uint32_t count; tt::TryBuf raw; };
            std::vector<IfdRec> recs;
            recs.reserve(snap.size());
            for (const ItemRef *r : snap) {
                uint64_t tid = 0;
                if (!pv_as_u64(r->it.id, &tid) || tid > 0xFFFFu) continue;
                const PROPVARIANT &v = r->it.value;
                IfdRec rec;
                rec.tag = (uint16_t)tid;
                rec.type = 0;
                rec.count = 0;
                auto append_u16 = [&](uint16_t x) { return put16(rec.raw, x, le); };
                auto append_u32 = [&](uint32_t x) { return put32(rec.raw, x, le); };
                switch (v.vt) {
                case VT_UI1: { BYTE b = (BYTE)v.uhVal; rec.type = 1; rec.count = 1; if (!rec.raw.append(&b, 1)) return E_OUTOFMEMORY; break; }
                case VT_I1: { BYTE b = (BYTE)v.uhVal; rec.type = 6; rec.count = 1; if (!rec.raw.append(&b, 1)) return E_OUTOFMEMORY; break; }
                case VT_UI2: rec.type = 3; rec.count = 1; if (!append_u16((uint16_t)v.uhVal)) return E_OUTOFMEMORY; break;
                case VT_I2: rec.type = 8; rec.count = 1; if (!append_u16((uint16_t)v.uhVal)) return E_OUTOFMEMORY; break;
                case VT_UI4: case VT_UINT: rec.type = 4; rec.count = 1; if (!append_u32((uint32_t)v.uhVal)) return E_OUTOFMEMORY; break;
                case VT_I4: case VT_INT: rec.type = 9; rec.count = 1; if (!append_u32((uint32_t)v.uhVal)) return E_OUTOFMEMORY; break;
                case VT_UI8: rec.type = 5; rec.count = 1; if (!append_u32((uint32_t)(v.uhVal & 0xFFFFFFFFu)) || !append_u32((uint32_t)(v.uhVal >> 32))) return E_OUTOFMEMORY; break;
                case VT_I8: rec.type = 10; rec.count = 1; if (!append_u32((uint32_t)(v.uhVal & 0xFFFFFFFFu)) || !append_u32((uint32_t)(v.uhVal >> 32))) return E_OUTOFMEMORY; break;
                case VT_R4: { uint32_t bits = (uint32_t)v.uhVal; rec.type = 11; rec.count = 1; if (!append_u32(bits)) return E_OUTOFMEMORY; break; }
                case VT_R8: {
                    rec.type = 12; rec.count = 1;
                    BYTE t[8];
                    uint64_t u = v.uhVal;
                    for (int k = 0; k < 8; k++) t[le ? k : (7 - k)] = (BYTE)(u >> (k * 8));
                    if (!rec.raw.append(t, 8)) return E_OUTOFMEMORY;
                    break;
                }
                case VT_LPSTR: case VT_LPWSTR: case VT_BSTR: {
                    std::string s = pv_as_utf8(v);
                    if (s.size() >= 0xFFFFFFFFu) return E_INVALIDARG;
                    rec.type = 2; /* ASCII */
                    rec.count = (uint32_t)(s.size() + 1);
                    if (!rec.raw.append(s.data(), s.size()) || !rec.raw.append("", 1)) return E_OUTOFMEMORY;
                    break;
                }
                case VT_BLOB: case (VT_VECTOR | VT_UI1): {
                    rec.type = (v.vt == VT_BLOB) ? 7 /* UNDEFINED */ : 1 /* BYTE */;
                    rec.count = v.blob.cbSize;
                    if (v.blob.cbSize && v.blob.pBlobData && !rec.raw.append(v.blob.pBlobData, v.blob.cbSize)) return E_OUTOFMEMORY;
                    break;
                }
                case (VT_VECTOR | VT_UI2): case (VT_VECTOR | VT_I2): {
                    rec.type = (v.vt == (VT_VECTOR | VT_UI2)) ? 3 : 8;
                    rec.count = v.blob.cbSize;
                    const uint16_t *a = (const uint16_t *)v.blob.pBlobData;
                    for (ULONG i = 0; i < v.blob.cbSize && a; i++) if (!append_u16(a[i])) return E_OUTOFMEMORY;
                    break;
                }
                case (VT_VECTOR | VT_UI4): case (VT_VECTOR | VT_I4): {
                    rec.type = (v.vt == (VT_VECTOR | VT_UI4)) ? 4 : 9;
                    rec.count = v.blob.cbSize;
                    const uint32_t *a = (const uint32_t *)v.blob.pBlobData;
                    for (ULONG i = 0; i < v.blob.cbSize && a; i++) if (!append_u32(a[i])) return E_OUTOFMEMORY;
                    break;
                }
                case (VT_VECTOR | VT_UI8): case (VT_VECTOR | VT_I8): {
                    rec.type = (v.vt == (VT_VECTOR | VT_UI8)) ? 5 : 10;
                    rec.count = v.blob.cbSize;
                    const uint64_t *a = (const uint64_t *)v.blob.pBlobData;
                    for (ULONG i = 0; i < v.blob.cbSize && a; i++)
                        if (!append_u32((uint32_t)(a[i] & 0xFFFFFFFFu)) || !append_u32((uint32_t)(a[i] >> 32))) return E_OUTOFMEMORY;
                    break;
                }
                default: continue;
                }
                recs.push_back(std::move(rec));
            }
            std::sort(recs.begin(), recs.end(), [](const IfdRec &a, const IfdRec &b) { return a.tag < b.tag; });
            if (recs.size() > 0xFFFFu) return E_INVALIDARG;
            uint64_t data_off = (uint64_t)base_off + 2ull + (uint64_t)recs.size() * 12ull + 4ull;
            if (data_off > 0xFFFFFFFFull) return E_INVALIDARG;
            if (!put16(out, (uint16_t)recs.size(), le)) return E_OUTOFMEMORY;
            tt::TryBuf extra;
            for (const IfdRec &rec : recs) {
                if (!put16(out, rec.tag, le) || !put16(out, rec.type, le) || !put32(out, rec.count, le)) return E_OUTOFMEMORY;
                if (rec.raw.size() <= 4) {
                    BYTE inline4[4] = {};
                    if (rec.raw.size()) memcpy(inline4, rec.raw.data(), rec.raw.size());
                    if (!out.append(inline4, 4)) return E_OUTOFMEMORY;
                } else {
                    uint64_t voff = data_off + (uint64_t)extra.size();
                    if (voff > 0xFFFFFFFFull) return E_INVALIDARG;
                    if (!put32(out, (uint32_t)voff, le)) return E_OUTOFMEMORY;
                    if (!extra.append(rec.raw.data(), rec.raw.size())) return E_OUTOFMEMORY;
                    if (extra.size() & 1u) { BYTE z = 0; if (!extra.append(&z, 1)) return E_OUTOFMEMORY; }
                }
            }
            if (!put32(out, 0u, le)) return E_OUTOFMEMORY; /* next IFD offset = 0 */
            if (extra.size() && !out.append(extra.data(), extra.size())) return E_OUTOFMEMORY;
            return S_OK;
        }
        if (cur_fmt == GUID_MetadataFormatGCE) {
            BYTE packed = (BYTE)(((get_u64(find_by_name("Disposal"), 0) & 7u) << 2) |
                                 ((get_u64(find_by_name("UserInputFlag"), 0) ? 1u : 0u) << 1) |
                                 (get_u64(find_by_name("TransparencyFlag"), 0) ? 1u : 0u));
            uint16_t delay = (uint16_t)get_u64(find_by_name("Delay"), 0);
            BYTE tci = (BYTE)get_u64(find_by_name("TransparentColorIndex"), 0);
            return (out.append(&packed, 1) && put16(out, delay, true) && out.append(&tci, 1)) ? S_OK : E_OUTOFMEMORY;
        }
        if (cur_fmt == GUID_MetadataFormatGifComment) {
            const PROPVARIANT *v = find_by_name("TextEntry");
            std::string s = v ? pv_as_utf8(*v) : std::string();
            for (size_t pos = 0; pos < s.size(); ) {
                size_t chunk = std::min<size_t>(255, s.size() - pos);
                BYTE len = (BYTE)chunk;
                if (!out.append(&len, 1) || !out.append(s.data() + pos, chunk)) return E_OUTOFMEMORY;
                pos += chunk;
            }
            BYTE z = 0;
            return out.append(&z, 1) ? S_OK : E_OUTOFMEMORY;
        }
        if (cur_fmt == GUID_MetadataFormatLSD) {
            BYTE sig[6] = { 'G', 'I', 'F', '8', '9', 'a' };
            if (const PROPVARIANT *sv = find_by_name("Signature"); sv && (sv->vt == (VT_UI1 | VT_VECTOR) || sv->vt == VT_BLOB) && sv->blob.cbSize >= 6 && sv->blob.pBlobData)
                memcpy(sig, sv->blob.pBlobData, 6);
            BYTE packed = (BYTE)((get_u64(find_by_name("GlobalColorTableFlag"), 0) ? 0x80u : 0u) |
                                 ((get_u64(find_by_name("ColorResolution"), 0) & 7u) << 4) |
                                 (get_u64(find_by_name("SortFlag"), 0) ? 8u : 0u) |
                                 (get_u64(find_by_name("GlobalColorTableSize"), 0) & 7u));
            BYTE tail[3] = { packed, (BYTE)get_u64(find_by_name("BackgroundColorIndex"), 0), (BYTE)get_u64(find_by_name("PixelAspectRatio"), 0) };
            return (out.append(sig, 6) && put16(out, (uint16_t)get_u64(find_by_name("Width"), 0), true) &&
                    put16(out, (uint16_t)get_u64(find_by_name("Height"), 0), true) && out.append(tail, 3)) ? S_OK : E_OUTOFMEMORY;
        }
        if (cur_fmt == GUID_MetadataFormatIMD) {
            BYTE packed = (BYTE)((get_u64(find_by_name("LocalColorTableFlag"), 0) ? 0x80u : 0u) |
                                 (get_u64(find_by_name("InterlaceFlag"), 0) ? 0x40u : 0u) |
                                 (get_u64(find_by_name("SortFlag"), 0) ? 0x20u : 0u) |
                                 (get_u64(find_by_name("LocalColorTableSize"), 0) & 7u));
            return (put16(out, (uint16_t)get_u64(find_by_name("Left"), 0), true) &&
                    put16(out, (uint16_t)get_u64(find_by_name("Top"), 0), true) &&
                    put16(out, (uint16_t)get_u64(find_by_name("Width"), 0), true) &&
                    put16(out, (uint16_t)get_u64(find_by_name("Height"), 0), true) &&
                    out.append(&packed, 1)) ? S_OK : E_OUTOFMEMORY;
        }
        if (cur_fmt == GUID_MetadataFormatAPE) {
            BYTE alen = 11, app[11] = {};
            if (const PROPVARIANT *av = find_by_name("Application");
                av && (av->vt == VT_BLOB || av->vt == (VT_UI1 | VT_VECTOR)) && av->blob.pBlobData)
                memcpy(app, av->blob.pBlobData, std::min<size_t>(11, av->blob.cbSize));
            if (!out.append(&alen, 1) || !out.append(app, 11)) return E_OUTOFMEMORY;
            if (const PROPVARIANT *dv = find_by_name("Data");
                dv && (dv->vt == VT_BLOB || dv->vt == (VT_UI1 | VT_VECTOR)) && dv->blob.cbSize && dv->blob.pBlobData)
                if (!out.append(dv->blob.pBlobData, dv->blob.cbSize)) return E_OUTOFMEMORY;
            BYTE z = 0;
            return out.append(&z, 1) ? S_OK : E_OUTOFMEMORY;
        }
        if (cur_fmt == GUID_MetadataFormatXMP) {
            static const char hdr[] = "<?xpacket begin=\"\" id=\"W5M0MpCehiHzreSzNTczkc9d\"?><x:xmpmeta xmlns:x=\"adobe:ns:meta/\"><rdf:RDF xmlns:rdf=\"http://www.w3.org/1999/02/22-rdf-syntax-ns#\"><rdf:Description rdf:about=\"\"/>";
            static const char ftr[] = "</rdf:RDF></x:xmpmeta><?xpacket end=\"w\"?>";
            if (!out.append(hdr, sizeof(hdr) - 1) || !out.append(ftr, sizeof(ftr) - 1)) return E_OUTOFMEMORY;
            return S_OK;
        }
        if (cur_fmt == GUID_MetadataFormatUnknown) {
            if (!snap.empty() && snap[0]->it.value.vt == VT_BLOB && snap[0]->it.value.blob.cbSize && snap[0]->it.value.blob.pBlobData)
                if (!out.append(snap[0]->it.value.blob.pBlobData, snap[0]->it.value.blob.cbSize)) return E_OUTOFMEMORY;
            return S_OK;
        }
        return S_OK;
    }
    HRESULT save_stream(IStream_ *s, DWORD opts, BOOL clear)
    {
        if (!s || !tt_probe_com_slots(s, { 4 })) return E_INVALIDARG;
        SelfPin self_pin(static_cast<IWICMetadataWriter_ *>(this));
        uint32_t base_off = 0;
        if (tt_probe_com_slots(s, { 5 })) {
            uint64_t cur_pos = 0;
            if (SUCCEEDED(tt_istream_seek(s, 0, 1 /* STREAM_SEEK_CUR */, &cur_pos))) {
                if (cur_pos > 0xFFFFFFFFull) return E_INVALIDARG;
                base_off = (uint32_t)cur_pos;
            }
        }
        auto *buf = new (std::nothrow) tt::TryBuf();
        if (!buf) return E_OUTOFMEMORY;
        tt::UnwindUndo bu(buf, [](void *p) { delete (tt::TryBuf *)p; });
        HRESULT hr = serialize_items(opts, *buf, base_off);
        if (FAILED(hr)) { bu.end(); delete buf; return hr; }
        if (buf->size() > 0)
            hr = tt_istream_write_exact(s, buf->data(), buf->size(), nullptr, WINCODEC_ERR_STREAMWRITE);
        bu.end();
        delete buf;
        (void)clear; /* Win11 26100 metadata writers keep IsDirty() == S_OK across SaveEx */
        return hr;
    }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **o) override
    {
        GUID g{};
        if (!tt_com_qi_begin(tt_refiid_ptr(iid), o, &g)) return E_POINTER;
        void *res = nullptr;
        if (g == IID_WicIPersist || g == IID_WicIPersistStream || g == IID_IWICPersistStream)
            res = static_cast<IWICPersistStream_ *>(&persist);
        else if (g == IID_IWICStreamProvider)
            res = static_cast<IWICStreamProvider_ *>(&stream_prov);
        else if (is_writer && g == IID_IWICMetadataWriter)
            res = static_cast<IWICMetadataWriter_ *>(this);
        else if (g == IID_IUnknown || g == IID_IWICMetadataReader)
            res = static_cast<IWICMetadataWriter_ *>(this);
        if (!res) return E_NOINTERFACE;
        AddRef();
        return tt_com_qi_publish_ref(o, res, this);
    }
    HRESULT WINAPI TT_NOSP GetMetadataFormat(GUID *g) override { return (g && tt_poke_copy(g, &fmt, sizeof(*g))) ? S_OK : E_INVALIDARG; }
    HRESULT WINAPI GetMetadataHandlerInfo(void **info) override
    {
        if (!info) return E_INVALIDARG;
        if (!probe_out_ptr(info)) return E_INVALIDARG;
        if (!has_clsid || !wic_component_cache_warm()) return WINCODEC_ERR_COMPONENTNOTFOUND;
        return wic_create_component_info(clsid, (IWICComponentInfo_ **)info);
    }
    HRESULT WINAPI GetCount(UINT *n) override
    {
        if (!n || !tt_mem_writable(n, sizeof(*n))) return E_INVALIDARG;
        UINT sz;
        { tt::ScopedLock l(mu); sz = (UINT)items.size(); }
        return tt::com_poke_u32_ms(n, sz) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI GetValueByIndex(UINT i, PROPVARIANT *schema, PROPVARIANT *id, PROPVARIANT *val) override
    {
        if ((schema && !tt_mem_writable(schema, sizeof(*schema))) ||
            (id && !tt_mem_writable(id, sizeof(*id))) ||
            (val && !tt_mem_writable(val, sizeof(*val))))
            return E_INVALIDARG;
        ItemRef *ref = nullptr;
        {
            tt::SysvScopedLock l(mu);
            if (i >= items.size()) return E_INVALIDARG;
            ref = items[i];
            ref->retain();
        }
        tt::UnwindUndo ref_undo(ref, [](void *p) { ((ItemRef *)p)->release(); });
        PROPVARIANT os = {}, oi = {}, ov = {};
        HRESULT hr = S_OK;
        if (schema) hr = wic_pv_copy(&os, &ref->it.schema);
        if (SUCCEEDED(hr) && id) hr = wic_pv_copy(&oi, &ref->it.id);
        if (SUCCEEDED(hr) && val) hr = wic_pv_copy(&ov, &ref->it.value);
        bool ok = SUCCEEDED(hr);
        bool poked_s = false, poked_i = false;
        if (ok && schema) { ok = tt_poke_copy(schema, &os, sizeof(os)); poked_s = ok; }
        if (ok && id) { ok = tt_poke_copy(id, &oi, sizeof(oi)); poked_i = ok; }
        if (ok && val) ok = tt_poke_copy(val, &ov, sizeof(ov));
        if (!ok) {
            if (poked_s) (void)tt_poke_zero(schema, sizeof(os));
            if (poked_i) (void)tt_poke_zero(id, sizeof(oi));
            wic_pv_clear(&os); wic_pv_clear(&oi); wic_pv_clear(&ov);
            ref_undo.end();
            ref->release();
            return FAILED(hr) ? hr : E_INVALIDARG;
        }
        ref_undo.end();
        ref->release();
        return S_OK;
    }
    static bool is_named_png_fixed(const GUID &f)
    {
        return f == GUID_MetadataFormatChunkgAMA || f == GUID_MetadataFormatChunkcHRM ||
               f == GUID_MetadataFormatChunkhIST || f == GUID_MetadataFormatChunktIME ||
               f == GUID_MetadataFormatChunkbKGD || f == GUID_MetadataFormatChunksRGB;
    }
    static bool is_fixed_schema(const GUID &f)
    {
        return f == GUID_MetadataFormatUnknown || is_named_png_fixed(f) ||
               f == GUID_MetadataFormatGCE || f == GUID_MetadataFormatAPE ||
               f == GUID_MetadataFormatGifComment || f == GUID_MetadataFormatApp0;
    }
    static bool is_str_vt(USHORT vt) { return vt == VT_LPSTR || vt == VT_LPWSTR || vt == VT_BSTR; }
    HRESULT WINAPI GetValue(const PROPVARIANT *schema, const PROPVARIANT *id, PROPVARIANT *val) override
    {
        PROPVARIANT id_copy = {}, sc_copy = {};
        if (!id || !tt_peek_copy(&id_copy, id, sizeof(id_copy))) return E_INVALIDARG;
        if (schema && !tt_peek_copy(&sc_copy, schema, sizeof(sc_copy))) return E_INVALIDARG;
        if (val && !tt_mem_writable(val, sizeof(*val))) return E_INVALIDARG;
        if (is_named_png_fixed(fmt) && !is_str_vt(id_copy.vt)) return E_INVALIDARG;
        SelfPin self_pin(static_cast<IWICMetadataWriter_ *>(this));
        bool by_clsid = (id_copy.vt == VT_CLSID && id_copy.puuid);
        GUID want_clsid = {};
        if (by_clsid && !tt_peek_copy(&want_clsid, id_copy.puuid, sizeof(want_clsid))) return E_INVALIDARG;
        std::vector<void *> *tried = by_clsid ? new (std::nothrow) std::vector<void *>() : nullptr;
        if (by_clsid && !tried) return E_OUTOFMEMORY;
        tt::UnwindUndo tried_undo(tried, [](void *p) { delete (std::vector<void *> *)p; });
        struct TriedDrop { std::vector<void *> *p; tt::UnwindUndo &u; ~TriedDrop() { u.end(); delete p; } } drop_tried{ tried, tried_undo };
        for (size_t k = 0; ; ) {
            ItemRef *ref = nullptr;
            uint64_t gen = 0;
            {
                tt::SysvScopedLock l(mu);
                if (k >= items.size()) break;
                ref = items[k];
                ref->retain();
                gen = items_gen;
            }
            tt::UnwindUndo ref_undo(ref, [](void *p) { ((ItemRef *)p)->release(); });
            if (schema && sc_copy.vt != VT_EMPTY && ref->it.schema.vt != VT_EMPTY && !wic_pv_equal(sc_copy, ref->it.schema)) {
                ref_undo.end(); ref->release();
                k++; continue;
            }
            if (wic_pv_equal(id_copy, ref->it.id)) {
                HRESULT chr = S_OK;
                if (val) {
                    PROPVARIANT ov = {};
                    chr = wic_pv_copy(&ov, &ref->it.value);
                    if (SUCCEEDED(chr) && !tt_poke_copy(val, &ov, sizeof(ov))) {
                        wic_pv_clear(&ov);
                        chr = E_INVALIDARG;
                    }
                }
                ref_undo.end(); ref->release();
                return chr;
            }
            if (by_clsid && ref->it.value.vt == VT_UNKNOWN && ref->it.value.punkVal) {
                void *unk = ref->it.value.punkVal;
                if (std::find(tried->begin(), tried->end(), unk) != tried->end()) {
                    ref_undo.end(); ref->release();
                    k++; continue;
                }
                tried->push_back(unk);
                if (IWICMetadataReader_ *sub = as_reader(ref->it.value)) {
                    tt::UnwindUndo sub_undo(sub, [](void *p) { tt::com_release_safe((IWICMetadataReader_ *)p); });
                    GUID sub_fmt = {};
                    HRESULT fhr;
                    { tt::AppCall app; fhr = sub->GetMetadataFormat(&sub_fmt); }
                    bool match = SUCCEEDED(fhr) && (sub_fmt == want_clsid);
                    if (match) {
                        if (!val) { sub_undo.end(); tt::com_release_safe(sub); ref_undo.end(); ref->release(); return S_OK; }
                        PROPVARIANT ov = {};
                        HRESULT chr = wic_pv_copy(&ov, &ref->it.value);
                        if (SUCCEEDED(chr) && !tt_poke_copy(val, &ov, sizeof(ov))) {
                            wic_pv_clear(&ov);
                            chr = E_INVALIDARG;
                        }
                        sub_undo.end(); tt::com_release_safe(sub);
                        ref_undo.end(); ref->release();
                        return chr;
                    }
                    sub_undo.end();
                    tt::com_release_safe(sub);
                }
                uint64_t cur_gen;
                { tt::SysvScopedLock l(mu); cur_gen = items_gen; }
                ref_undo.end(); ref->release();
                if (cur_gen != gen) { k = 0; continue; }
                k++; continue;
            }
            ref_undo.end(); ref->release();
            k++;
        }
        return WINCODEC_ERR_PROPERTYNOTFOUND;
    }
    HRESULT WINAPI GetEnumerator(IWICEnumMetadataItem_ **e) override;
    HRESULT WINAPI SetValue(const PROPVARIANT *schema, const PROPVARIANT *id, const PROPVARIANT *val) override
    {
        PROPVARIANT id_in = {}, val_in = {}, sc_in = {};
        if (!id || !val || !tt_peek_copy(&id_in, id, sizeof(id_in)) || !tt_peek_copy(&val_in, val, sizeof(val_in))) return E_INVALIDARG;
        if (schema && !tt_peek_copy(&sc_in, schema, sizeof(sc_in))) return E_INVALIDARG;
        SelfPin self_pin(static_cast<IWICMetadataWriter_ *>(this));
        if (fmt == GUID_MetadataFormatUnknown) {
            if (id_in.vt != VT_EMPTY || val_in.vt != VT_BLOB) return E_INVALIDARG;
        } else if (is_named_png_fixed(fmt)) {
            if (!is_str_vt(id_in.vt)) return E_INVALIDARG;
            if (fmt == GUID_MetadataFormatChunkbKGD) {
                bool ok_vt = (val_in.vt == VT_EMPTY || val_in.vt == VT_UI1 || val_in.vt == VT_UI2 ||
                              (val_in.vt == (VT_UI2 | VT_VECTOR) && val_in.blob.cbSize == 3));
                if (!ok_vt) return E_INVALIDARG;
            } else if (fmt == GUID_MetadataFormatChunksRGB) {
                if (val_in.vt != VT_UI1) return E_INVALIDARG;
            } else if (fmt == GUID_MetadataFormatChunkgAMA) {
                if (val_in.vt != VT_UI4) return E_INVALIDARG;
            }
        } else if (fmt == GUID_MetadataFormatChunktEXt) {
            if (!is_str_vt(val_in.vt)) return WINCODEC_ERR_UNEXPECTEDMETADATATYPE;
        }
        PROPVARIANT norm_id = id_in;
        const PROPVARIANT *use_schema = schema ? &sc_in : nullptr;
        const PROPVARIANT *use_id = &id_in;
        if (fmt == GUID_MetadataFormatIfd || fmt == GUID_MetadataFormatExif ||
            fmt == GUID_MetadataFormatGps || fmt == GUID_MetadataFormatInterop) {
            use_schema = nullptr;
        } else if (fmt == GUID_MetadataFormatApp1) {
            use_schema = nullptr;
            IWICMetadataReader_ *sub = as_reader(val_in);
            if (!sub) return E_INVALIDARG;
            tt::UnwindUndo sub_undo(sub, [](void *x) { tt::com_release_safe((IWICMetadataReader_ *)x); });
            GUID sub_fmt = {};
            { tt::AppCall app; sub->GetMetadataFormat(&sub_fmt); }
            sub_undo.end();
            tt::com_release_safe(sub);
            if (is_str_vt(id_in.vt)) return WINCODEC_ERR_PROPERTYNOTFOUND;
            int64_t iv = -1;
            auto round_even = [](double d) -> int64_t {
                if (!(d >= -1.0 && d <= 65536.0)) return -1;
                int64_t f = (int64_t)d;
                if (d < (double)f) f--;
                double frac = d - (double)f;
                if (frac > 0.5) return f + 1;
                if (frac < 0.5) return f;
                return (f & 1) ? f + 1 : f;
            };
            switch (id_in.vt) {
            case VT_I1: iv = (int8_t)id_in.uhVal; break;
            case VT_UI1: iv = (uint8_t)id_in.uhVal; break;
            case VT_I2: iv = (int16_t)id_in.uhVal; break;
            case VT_UI2: iv = (uint16_t)id_in.uhVal; break;
            case VT_I4: case VT_INT: iv = (int32_t)id_in.uhVal; break;
            case VT_UI4: case VT_UINT: iv = (uint32_t)id_in.uhVal; break;
            case VT_I8: iv = (int64_t)id_in.uhVal; break;
            case VT_UI8: iv = id_in.uhVal <= 65535 ? (int64_t)id_in.uhVal : -1; break;
            case VT_R4: { float fv; memcpy(&fv, &id_in.uhVal, sizeof fv); iv = round_even((double)fv); break; }
            case VT_R8: { double dv; memcpy(&dv, &id_in.uhVal, sizeof dv); iv = round_even(dv); break; }
            default: return E_INVALIDARG;
            }
            if (iv < 0 || iv > 1) return E_INVALIDARG;
            if (iv == 0 && sub_fmt != GUID_MetadataFormatIfd) return WINCODEC_ERR_UNEXPECTEDMETADATATYPE;
            if (iv == 1 && sub_fmt != GUID_MetadataFormatThumbnail) return WINCODEC_ERR_UNEXPECTEDMETADATATYPE;
            norm_id = wic_pv_ui(VT_UI2, (uint16_t)iv);
            use_id = &norm_id;
        }
        PROPVARIANT cs = {}, ci = {}, cv = {};
        HRESULT hr = S_OK;
        if (use_schema) hr = wic_pv_copy(&cs, use_schema);
        if (SUCCEEDED(hr)) hr = wic_pv_copy(&ci, use_id);
        if (SUCCEEDED(hr)) hr = wic_pv_copy(&cv, &val_in);
        if (FAILED(hr)) { wic_pv_clear(&cs); wic_pv_clear(&ci); wic_pv_clear(&cv); return hr; }
        ItemRef *nr = new (std::nothrow) ItemRef({ cs, ci, cv });
        if (!nr) { wic_pv_clear(&cs); wic_pv_clear(&ci); wic_pv_clear(&cv); return E_OUTOFMEMORY; }
        ItemRef *old = nullptr;
        bool oom = false;
        {
            tt::SysvScopedLock l(mu);
            for (auto *&ref : items) {
                if (use_schema && cs.vt != VT_EMPTY && ref->it.schema.vt != VT_EMPTY && !wic_pv_equal(cs, ref->it.schema)) continue;
                if (wic_pv_equal(ci, ref->it.id)) {
                    old = ref;
                    ref = nr;
                    items_gen++;
                    nr = nullptr;
                    break;
                }
            }
            if (nr) {
                if (!tt::try_vec_grow(items, items.size() + 1)) {
                    oom = true;
                } else {
                    items.push_back(nr);
                    items_gen++;
                    nr = nullptr;
                }
            }
            if (!oom) dirty = true;
        }
        if (oom) { nr->release(); return E_OUTOFMEMORY; }
        if (old) old->release();
        return S_OK;
    }
    HRESULT WINAPI SetValueByIndex(UINT idx, const PROPVARIANT *schema, const PROPVARIANT *id, const PROPVARIANT *val) override
    {
        if (fmt == GUID_MetadataFormatIfd || fmt == GUID_MetadataFormatExif ||
            fmt == GUID_MetadataFormatGps || fmt == GUID_MetadataFormatInterop)
            return WINCODEC_ERR_UNSUPPORTEDOPERATION;
        PROPVARIANT sc_in = {}, id_in = {}, val_in = {};
        if (!id || !val || !tt_peek_copy(&id_in, id, sizeof(id_in)) || !tt_peek_copy(&val_in, val, sizeof(val_in))) return E_INVALIDARG;
        if (schema && !tt_peek_copy(&sc_in, schema, sizeof(sc_in))) return E_INVALIDARG;
        {
            tt::SysvScopedLock l(mu);
            if (idx >= items.size()) return E_INVALIDARG;
        }
        SelfPin self_pin(static_cast<IWICMetadataWriter_ *>(this));
        PROPVARIANT cs = {}, ci = {}, cv = {};
        HRESULT hr = S_OK;
        if (schema) hr = wic_pv_copy(&cs, &sc_in);
        if (SUCCEEDED(hr)) hr = wic_pv_copy(&ci, &id_in);
        if (SUCCEEDED(hr)) hr = wic_pv_copy(&cv, &val_in);
        if (FAILED(hr)) { wic_pv_clear(&cs); wic_pv_clear(&ci); wic_pv_clear(&cv); return hr; }
        ItemRef *nr = new (std::nothrow) ItemRef({ cs, ci, cv });
        if (!nr) { wic_pv_clear(&cs); wic_pv_clear(&ci); wic_pv_clear(&cv); return E_OUTOFMEMORY; }
        ItemRef *old = nullptr;
        {
            tt::SysvScopedLock l(mu);
            if (idx >= items.size()) {
                l.unlock();
                nr->release();
                return E_INVALIDARG;
            }
            old = items[idx];
            items[idx] = nr;
            items_gen++;
            dirty = true;
        }
        if (old) old->release();
        return S_OK;
    }
    HRESULT WINAPI RemoveValue(const PROPVARIANT *schema, const PROPVARIANT *id) override
    {
        PROPVARIANT id_copy = {}, sc_copy = {};
        if (!id || !tt_peek_copy(&id_copy, id, sizeof(id_copy))) return E_INVALIDARG;
        if (schema && !tt_peek_copy(&sc_copy, schema, sizeof(sc_copy))) return E_INVALIDARG;
        if (fmt == GUID_MetadataFormatUnknown) return WINCODEC_ERR_UNSUPPORTEDOPERATION;
        SelfPin self_pin(static_cast<IWICMetadataWriter_ *>(this));
        bool by_clsid = (id_copy.vt == VT_CLSID && id_copy.puuid);
        GUID want_clsid = {};
        if (by_clsid && !tt_peek_copy(&want_clsid, id_copy.puuid, sizeof(want_clsid))) return E_INVALIDARG;
        std::vector<void *> *tried = by_clsid ? new (std::nothrow) std::vector<void *>() : nullptr;
        if (by_clsid && !tried) return E_OUTOFMEMORY;
        tt::UnwindUndo tried_undo(tried, [](void *p) { delete (std::vector<void *> *)p; });
        struct TriedDrop { std::vector<void *> *p; tt::UnwindUndo &u; ~TriedDrop() { u.end(); delete p; } } drop_tried{ tried, tried_undo };
        auto erase_ref = [&](ItemRef *target) -> bool {
            ItemRef *dead = nullptr;
            {
                tt::SysvScopedLock l(mu);
                for (size_t j = 0; j < items.size(); j++) {
                    if (items[j] == target) {
                        dead = items[j];
                        items.erase(items.begin() + j);
                        items_gen++;
                        dirty = true;
                        break;
                    }
                }
            }
            if (!dead) return false;
            dead->release();
            return true;
        };
        for (size_t k = 0; ; ) {
            ItemRef *ref = nullptr;
            uint64_t gen = 0;
            {
                tt::SysvScopedLock l(mu);
                if (k >= items.size()) break;
                ref = items[k];
                ref->retain();
                gen = items_gen;
            }
            tt::UnwindUndo ref_undo(ref, [](void *p) { ((ItemRef *)p)->release(); });
            if (schema && sc_copy.vt != VT_EMPTY && ref->it.schema.vt != VT_EMPTY && !wic_pv_equal(sc_copy, ref->it.schema)) {
                ref_undo.end(); ref->release();
                k++; continue;
            }
            if (wic_pv_equal(id_copy, ref->it.id)) {
                bool removed = erase_ref(ref);
                ref_undo.end(); ref->release();
                return removed ? S_OK : WINCODEC_ERR_PROPERTYNOTFOUND;
            }
            if (by_clsid && ref->it.value.vt == VT_UNKNOWN && ref->it.value.punkVal) {
                void *unk = ref->it.value.punkVal;
                if (std::find(tried->begin(), tried->end(), unk) != tried->end()) {
                    ref_undo.end(); ref->release();
                    k++; continue;
                }
                tried->push_back(unk);
                bool match = false;
                if (IWICMetadataReader_ *sub = as_reader(ref->it.value)) {
                    tt::UnwindUndo sub_undo(sub, [](void *p) { tt::com_release_safe((IWICMetadataReader_ *)p); });
                    GUID sub_fmt = {};
                    HRESULT fhr;
                    { tt::AppCall app; fhr = sub->GetMetadataFormat(&sub_fmt); }
                    match = SUCCEEDED(fhr) && (sub_fmt == want_clsid);
                    sub_undo.end();
                    tt::com_release_safe(sub);
                }
                if (match) {
                    bool removed = erase_ref(ref);
                    ref_undo.end(); ref->release();
                    return removed ? S_OK : WINCODEC_ERR_PROPERTYNOTFOUND;
                }
                uint64_t cur_gen;
                { tt::SysvScopedLock l(mu); cur_gen = items_gen; }
                ref_undo.end(); ref->release();
                if (cur_gen != gen) { k = 0; continue; }
                k++; continue;
            }
            ref_undo.end(); ref->release();
            k++;
        }
        return WINCODEC_ERR_PROPERTYNOTFOUND;
    }
    HRESULT WINAPI RemoveValueByIndex(UINT idx) override
    {
        if (is_fixed_schema(fmt)) return WINCODEC_ERR_UNSUPPORTEDOPERATION;
        SelfPin self_pin(static_cast<IWICMetadataWriter_ *>(this));
        ItemRef *dead = nullptr;
        {
            tt::SysvScopedLock l(mu);
            if (idx >= items.size()) return E_INVALIDARG;
            dead = items[idx];
            items.erase(items.begin() + idx);
            items_gen++;
            dirty = true;
        }
        dead->release();
        return S_OK;
    }
    uint64_t items_gen = 0;
};

class EnumItems final : public tt::Com<EnumItems, IWICEnumMetadataItem_> {
public:
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    MetaReader *owner; size_t pos = 0;
    explicit EnumItems(MetaReader *o) : owner(o) { o->AddRef(); }
    ~EnumItems() { owner->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **o) override { return qi(iid, o, { &IID_IWICEnumMetadataItem }); }
    HRESULT WINAPI Next(ULONG n, PROPVARIANT *schema, PROPVARIANT *id, PROPVARIANT *val, ULONG *fetched) override
    {
        if (!id || (n > 1 && !fetched)) return E_INVALIDARG;
        if (!tt_probe_write_array(id, n, sizeof(PROPVARIANT)) ||
            (schema && !tt_probe_write_array(schema, n, sizeof(PROPVARIANT))) ||
            (val && !tt_probe_write_array(val, n, sizeof(PROPVARIANT))) ||
            (fetched && !tt_mem_writable(fetched, sizeof(*fetched))))
            return E_INVALIDARG;
        SelfPin self_pin(static_cast<IWICEnumMetadataItem_ *>(this));
        auto rollback_prev = [&](ULONG count) {
            for (ULONG j = 0; j < count; j++) {
                PROPVARIANT tmp = {};
                if (schema && tt_peek_copy(&tmp, &schema[j], sizeof(tmp))) { wic_pv_clear(&tmp); (void)tt_poke_zero(&schema[j], sizeof(tmp)); }
                if (tt_peek_copy(&tmp, &id[j], sizeof(tmp))) { wic_pv_clear(&tmp); (void)tt_poke_zero(&id[j], sizeof(tmp)); }
                if (val && tt_peek_copy(&tmp, &val[j], sizeof(tmp))) { wic_pv_clear(&tmp); (void)tt_poke_zero(&val[j], sizeof(tmp)); }
            }
        };
        ULONG k = 0;
        for (; k < n; k++) {
            ItemRef *ref = nullptr;
            {
                tt::SysvScopedLock el(mu);
                tt::SysvScopedLock ol(owner->mu);
                if (pos >= owner->items.size()) break;
                ref = owner->items[pos++];
                ref->retain();
            }
            tt::UnwindUndo ref_undo(ref, [](void *p) { ((ItemRef *)p)->release(); });
            PROPVARIANT os = {}, oi = {}, ov = {};
            HRESULT hr = S_OK;
            if (schema) hr = wic_pv_copy(&os, &ref->it.schema);
            if (SUCCEEDED(hr)) hr = wic_pv_copy(&oi, &ref->it.id);
            if (SUCCEEDED(hr) && val) hr = wic_pv_copy(&ov, &ref->it.value);
            ref_undo.end();
            ref->release();
            bool ok = SUCCEEDED(hr);
            bool poked_s = false, poked_i = false;
            if (ok && schema) { ok = tt_poke_copy(&schema[k], &os, sizeof(os)); poked_s = ok; }
            if (ok) { ok = tt_poke_copy(&id[k], &oi, sizeof(oi)); poked_i = ok; }
            if (ok && val) ok = tt_poke_copy(&val[k], &ov, sizeof(ov));
            if (!ok) {
                if (poked_s) (void)tt_poke_zero(&schema[k], sizeof(os));
                if (poked_i) (void)tt_poke_zero(&id[k], sizeof(oi));
                wic_pv_clear(&os); wic_pv_clear(&oi); wic_pv_clear(&ov);
                rollback_prev(k);
                if (fetched) (void)tt_poke(fetched, (ULONG)0);
                return FAILED(hr) ? hr : E_INVALIDARG;
            }
        }
        if (fetched && !tt_poke(fetched, k)) {
            rollback_prev(k);
            return E_INVALIDARG;
        }
        return k == n ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Skip(ULONG n) override
    {
        tt::ScopedLock el(mu);
        tt::ScopedLock ol(owner->mu);
        size_t sz = owner->items.size();
        if (pos > sz) pos = sz;
        size_t rem = sz - pos;
        bool ok = (size_t)n <= rem;
        pos += ok ? (size_t)n : rem;
        return ok ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Reset() override { tt::ScopedLock el(mu); pos = 0; return S_OK; }
    HRESULT WINAPI Clone(IWICEnumMetadataItem_ **out) override
    {
        if (!out) return E_INVALIDARG;
        if (!tt::com_clear(out)) return E_INVALIDARG;
        size_t cur;
        { tt::SysvScopedLock el(mu); cur = pos; }
        EnumItems *e = new (std::nothrow) EnumItems(owner);
        if (!e) return E_OUTOFMEMORY;
        e->pos = cur;
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), static_cast<IWICEnumMetadataItem_ *>(e))) { e->Release(); return E_INVALIDARG; }
        return S_OK;
    }
};

HRESULT WINAPI MetaReader::GetEnumerator(IWICEnumMetadataItem_ **e)
{
    if (!e) return E_INVALIDARG;
    if (!probe_out_ptr(e)) return E_INVALIDARG;
    EnumItems *en = new (std::nothrow) EnumItems(this);
    if (!en) return E_OUTOFMEMORY;
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(e), static_cast<IWICEnumMetadataItem_ *>(en))) { en->Release(); return E_INVALIDARG; }
    return S_OK;
}

class EnumStrings final : public tt::Com<EnumStrings, IEnumString_> {
public:
    std::vector<std::u16string> s; size_t pos = 0;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **o) override { return qi(iid, o, { &IID_IEnumString_ }); }
    [[gnu::noinline]] HRESULT next_impl(ULONG n, WCHAR **out, ULONG *fetched)
    {
        if (!tt_probe_write_array(out, n, sizeof(WCHAR *)) ||
            (fetched && !tt_mem_writable(fetched, sizeof(*fetched))))
            return E_INVALIDARG;
        size_t rem = pos < s.size() ? s.size() - pos : 0;
        ULONG want = (ULONG)((size_t)n < rem ? (size_t)n : rem);
        WCHAR *sbo[16];
        std::vector<WCHAR *> dyn;
        WCHAR **staged = sbo;
        if (want > 16) {
            if (!tt::try_vec_grow(dyn, want)) return E_OUTOFMEMORY;
            dyn.resize(want, nullptr);
            staged = dyn.data();
        }
        auto free_staged = [&](ULONG count) {
            for (ULONG j = 0; j < count; j++)
                if (staged[j]) tt_CoTaskMemFree(staged[j]);
        };
        size_t saved = pos;
        ULONG k = 0;
        for (; k < want; k++) {
            WCHAR *w = dup_wstr((const WCHAR *)s[pos + k].c_str());
            if (!w) { free_staged(k); return E_OUTOFMEMORY; }
            staged[k] = w;
        }
        size_t out_bytes = (size_t)k * sizeof(WCHAR *);
        bool ok = !fetched || tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(fetched), k);
        bool attempted_out = false;
        if (ok && k) {
            attempted_out = true;
            ok = tt_poke_copy(out, staged, out_bytes);
        }
        if (!ok) {
            if (fetched) (void)tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(fetched), 0u);
            if (attempted_out) tt_poke_zero_rollback(out, out_bytes);
            free_staged(k);
            pos = saved;
            return E_INVALIDARG;
        }
        pos = saved + k;
        return k == n ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Next(ULONG n, WCHAR **out, ULONG *fetched) override
    {
        if (!out) return E_INVALIDARG;
        if (n > 1 && !fetched) return E_INVALIDARG;
        return next_impl(n, out, fetched);
    }
    HRESULT WINAPI Skip(ULONG n) override
    {
        if (n <= s.size() - pos) { pos += n; return S_OK; }
        pos = s.size();
        return S_FALSE;
    }
    HRESULT WINAPI Reset() override { pos = 0; return S_OK; }
    [[gnu::noinline]] HRESULT clone_impl(IEnumString_ **out)
    {
        if (!tt::com_clear(out)) return E_INVALIDARG;
        EnumStrings *e = new (std::nothrow) EnumStrings();
        if (!e) return E_OUTOFMEMORY;
        if (!s.empty() && !tt::try_vec_grow(e->s, s.size())) { e->Release(); return E_OUTOFMEMORY; }
        e->s = s; e->pos = pos;
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), static_cast<IEnumString_ *>(e))) { e->Release(); return E_INVALIDARG; }
        return S_OK;
    }
    HRESULT WINAPI Clone(IEnumString_ **out) override
    {
        if (!out) return E_INVALIDARG;
        return clone_impl(out);
    }
};

/* "{ushort=274}" and friends <-> item ids */
static std::u16string id_to_query(const PROPVARIANT &id)
{
    char buf[64];
    auto num = [&](const char *t, long long v) { snprintf(buf, sizeof buf, "{%s=%lld}", t, v); std::u16string r; for (char *p = buf; *p; p++) r += (char16_t)*p; return r; };
    switch (id.vt) {
    case VT_UI1: return num("uchar", (BYTE)id.uhVal);
    case VT_I1: return num("char", (int8_t)id.uhVal);
    case VT_UI2: return num("ushort", (uint16_t)id.uhVal);
    case VT_I2: return num("short", (int16_t)id.uhVal);
    case VT_UI4: return num("uint", (uint32_t)id.uhVal);
    case VT_I4: return num("int", (int32_t)id.uhVal);
    case VT_UI8: return num("ulonglong", (long long)id.uhVal);
    case VT_I8: return num("longlong", (long long)id.uhVal);
    case VT_LPWSTR: return id.pwszVal ? std::u16string((const char16_t *)id.pwszVal) : u"";
    case VT_LPSTR: { std::u16string r = u"{str="; if (id.pwszVal) for (const char *p = (const char *)id.pwszVal; *p; p++) r += (char16_t)(unsigned char)*p; return r + u"}"; }
    }
    return u"{}";
}

struct QElem {
    int index = 0;
    bool has_index = false;
    bool wildcard = false;
    bool has_schema = false;
    bool schema_is_typed = false;
    std::u16string schema_name;
    PROPVARIANT schema = {};
    std::u16string name;
    bool is_id = false;
    bool escaped = false;
    PROPVARIANT id = {};
    ~QElem() { clear(); }
    QElem() = default;
    QElem(const QElem &) = delete;
    QElem &operator=(const QElem &) = delete;
    void clear() { pv_detach_clear(&schema); pv_detach_clear(&id); }
    void reset() {
        clear();
        index = 0; has_index = false; wildcard = false;
        has_schema = false; schema_is_typed = false;
        is_id = false; escaped = false;
        schema_name.clear(); name.clear();
    }
};

static bool parse_guid_ascii(const std::string &s, GUID &g)
{
    return tt_guid_parse_a(s.data(), s.size(), &g, TT_GUID_BRACES_OPT);
}

static HRESULT parse_dec_i64(const std::string &s, bool is_signed, int64_t &sval, uint64_t &uval)
{
    if (s.empty()) return (HRESULT)0x80020005u; /* DISP_E_TYPEMISMATCH */
    size_t i = 0;
    bool neg = false;
    if (s[0] == '-' || s[0] == '+') { neg = (s[0] == '-'); i = 1; }
    if (i >= s.size() || (neg && !is_signed)) return (HRESULT)0x80020005u;
    uint64_t acc = 0;
    for (; i < s.size(); i++) {
        if (s[i] < '0' || s[i] > '9') return (HRESULT)0x80020005u;
        acc = acc * 10 + (unsigned)(s[i] - '0');
    }
    uval = acc;
    sval = neg ? (int64_t)(0ull - acc) : (int64_t)acc;
    return S_OK;
}

static HRESULT parse_typed_pv(const char16_t *&p, PROPVARIANT &out)
{
    memset(&out, 0, sizeof out);
    if (p[1] == '}') { p += 2; return S_OK; }
    const char16_t *eq = p + 1;
    while (*eq && *eq != '=' && *eq != '}') eq++;
    if (*eq != '=') return WINCODEC_ERR_INVALIDQUERYREQUEST;
    std::string t;
    for (const char16_t *q = p + 1; q < eq; q++) {
        if (*q == '\\' || *q > 0x7f) return WINCODEC_ERR_WRONGSTATE;
        t += (char)tt_downcase16_hot((WCHAR)*q);
    }
    std::u16string val;
    const char16_t *q = eq + 1;
    while (*q && *q != '}') {
        if (*q == '\\') {
            if (!q[1]) return WINCODEC_ERR_INVALIDQUERYREQUEST;
            val += q[1];
            q += 2;
            continue;
        }
        val += *q++;
    }
    if (*q != '}') return WINCODEC_ERR_INVALIDQUERYREQUEST;
    p = q + 1;
    if (t == "wstr") { out = wic_pv_wstr((const WCHAR *)val.c_str()); return S_OK; }
    std::string v; v.reserve(val.size());
    bool ascii_only = true;
    for (char16_t c : val) {
        if (c > 0x7f) ascii_only = false;
        v += (char)c;
    }
    if (t == "str") { out = wic_pv_str(v.c_str(), v.size()); return S_OK; }
    if (t == "guid") {
        if (!ascii_only) return WINCODEC_ERR_INVALIDQUERYREQUEST;
        GUID g = {};
        if (!parse_guid_ascii(v, g)) return WINCODEC_ERR_INVALIDQUERYREQUEST;
        GUID *gp = (GUID *)co_alloc(sizeof(GUID));
        if (!gp) return E_OUTOFMEMORY;
        *gp = g;
        out.vt = VT_CLSID; out.puuid = gp;
        return S_OK;
    }
    int64_t sv = 0; uint64_t uv = 0;
    if (t == "ushort" || t == "uint" || t == "ulong" || t == "uchar" || t == "ulonglong") {
        if (!ascii_only) return (HRESULT)0x80020005u;
        HRESULT hr = parse_dec_i64(v, false, sv, uv);
        if (FAILED(hr)) return hr;
        if (t == "ushort") out = wic_pv_ui(VT_UI2, (uint16_t)uv);
        else if (t == "uint" || t == "ulong") out = wic_pv_ui(VT_UI4, (uint32_t)uv);
        else if (t == "uchar") out = wic_pv_ui(VT_UI1, (BYTE)uv);
        else out = wic_pv_ui(VT_UI8, uv);
        return S_OK;
    }
    if (t == "short" || t == "int" || t == "long" || t == "char" || t == "longlong") {
        if (!ascii_only) return (HRESULT)0x80020005u;
        HRESULT hr = parse_dec_i64(v, true, sv, uv);
        if (FAILED(hr)) return hr;
        if (t == "short") out = wic_pv_ui(VT_I2, (uint16_t)(int16_t)sv);
        else if (t == "int" || t == "long") out = wic_pv_ui(VT_I4, (uint32_t)(int32_t)sv);
        else if (t == "char") out = wic_pv_ui(VT_I1, (BYTE)(int8_t)sv);
        else out = wic_pv_ui(VT_I8, (uint64_t)sv);
        return S_OK;
    }
    return WINCODEC_ERR_WRONGSTATE;
}

static HRESULT parse_plain(const char16_t *&p, std::u16string &out, bool stop_on_colon, bool &escaped)
{
    while (*p && *p != '/' && (!stop_on_colon || *p != ':')) {
        if (*p == '\\') {
            if (!p[1]) return WINCODEC_ERR_INVALIDQUERYREQUEST;
            out += p[1];
            escaped = true;
            p += 2;
            continue;
        }
        if (*p == '[' || *p == ']' || *p == '{' || *p == '}') return WINCODEC_ERR_INVALIDQUERYCHARACTER;
        out += *p++;
    }
    return S_OK;
}

static HRESULT parse_elem(const char16_t *&p, QElem &e)
{
    if (*p == '[') {
        p++;
        if (*p == '*' && p[1] == ']') {
            e.wildcard = true; e.has_index = true; p += 2;
        } else {
            int v = 0; bool any = false;
            while (*p >= '0' && *p <= '9') {
                int d = *p - '0';
                if (v > (INT_MAX - d) / 10) return WINCODEC_ERR_INVALIDQUERYREQUEST;
                v = v * 10 + d;
                p++; any = true;
            }
            if (*p != ']') return WINCODEC_ERR_INVALIDQUERYCHARACTER;
            if (!any) return WINCODEC_ERR_INVALIDQUERYREQUEST;
            p++; e.index = v; e.has_index = true;
        }
    }
    if (*p == '{') {
        PROPVARIANT tmp = {};
        HRESULT hr = parse_typed_pv(p, tmp);
        if (FAILED(hr)) return hr;
        if (*p == ':') {
            e.has_schema = true; e.schema_is_typed = true; e.schema = tmp; p++;
            if (*p == '{') {
                hr = parse_typed_pv(p, e.id);
                if (FAILED(hr)) return hr;
                e.is_id = true;
            } else {
                hr = parse_plain(p, e.name, false, e.escaped);
                if (FAILED(hr)) return hr;
                if (e.name.empty()) return WINCODEC_ERR_INVALIDQUERYREQUEST;
                e.id = wic_pv_wstr((const WCHAR *)e.name.c_str());
                e.is_id = true;
            }
        } else {
            e.id = tmp; e.is_id = true;
        }
        return S_OK;
    }
    std::u16string first;
    HRESULT hr = parse_plain(p, first, true, e.escaped);
    if (FAILED(hr)) return hr;
    if (first.empty()) return WINCODEC_ERR_INVALIDQUERYREQUEST;
    if (*p == ':') {
        e.has_schema = true; e.schema_is_typed = false; e.schema_name = std::move(first); p++;
        if (*p == '{') {
            hr = parse_typed_pv(p, e.id);
            if (FAILED(hr)) return hr;
            e.is_id = true;
        } else {
            hr = parse_plain(p, e.name, false, e.escaped);
            if (FAILED(hr)) return hr;
            if (e.name.empty()) return WINCODEC_ERR_INVALIDQUERYREQUEST;
            e.id = wic_pv_wstr((const WCHAR *)e.name.c_str());
            e.is_id = true;
        }
        return S_OK;
    }
    e.name = std::move(first);
    return S_OK;
}

static HRESULT copy_location(const std::u16string &loc, UINT cch, WCHAR *s, UINT *actual)
{
    if (!actual || (cch && !s) || !tt_mem_writable(actual, sizeof(*actual))) return E_INVALIDARG;
    UINT len = (UINT)loc.size() + 1;
    if (!s) return tt::com_poke_u32_ms(actual, len) ? S_OK : E_INVALIDARG;
    if (cch < len) return WINCODEC_ERR_INSUFFICIENTBUFFER;
    size_t bytes = 0;
    if (!tt::checked_mul((size_t)len, sizeof(WCHAR), &bytes) || !tt_mem_writable(s, bytes)) return E_INVALIDARG;
    if (!tt_poke_copy(s, loc.c_str(), bytes)) return E_INVALIDARG;
    return tt::com_poke_u32_ms(actual, len) ? S_OK : E_INVALIDARG;
}

static tt::IUnknown *make_nested_query_writer(IWICMetadataReader_ *r, const std::u16string &loc);

static pthread_mutex_t wic_qr_live_lock = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_set<const void *> live_wic_qrs;
static pthread_mutex_t wic_qw_live_lock = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_set<const void *> live_wic_qws;

static bool wic_meta_count_ok(UINT cnt, size_t elem_sz)
{
    size_t est = 0;
    if (!cnt) return true;
    if (!tt::checked_mul((size_t)cnt, elem_sz, &est) || !tt::can_alloc_hw(est)) return false;
    return cnt <= 1024u || tt::try_alloc_probe(est);
}

class QueryReader final : public tt::Com<QueryReader, IWICMetadataQueryReader_> {
    LONG own_refs_ = 1;
public:
    GUID container;
    IWICMetadataBlockReader_ *block_reader = nullptr;
    std::vector<IWICMetadataReader_ *> blocks;   /* root: the blocks (if !block_reader); nested: one reader */
    bool nested = false;
    bool as_writer = false;
    std::u16string location = u"/";
    QueryReader() = default;
    bool publish()
    {
        tt::SysvScopedLock l(wic_qr_live_lock);
        if (!tt::try_hash_insert_probe(live_wic_qrs)) return false;
        live_wic_qrs.insert(static_cast<IWICMetadataQueryReader_ *>(this));
        return true;
    }
    void unreg()
    {
        tt::SysvScopedLock l(wic_qr_live_lock);
        live_wic_qrs.erase(static_cast<IWICMetadataQueryReader_ *>(this));
    }
    ~QueryReader() { unreg(); }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *q = static_cast<QueryReader *>(p);
        if (!q) return;
        q->unreg();
        if (!tt_unwind_ending && (q->block_reader || !q->blocks.empty())) {
            tt::UnwindUndo retry(q, destroy);
            if (auto *br = q->block_reader) {
                q->block_reader = nullptr;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                tt::com_release_safe(br);
            }
            while (!q->blocks.empty()) {
                auto *b = q->blocks.back();
                q->blocks.pop_back();
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                tt::com_release_safe(b);
            }
            retry.end();
        }
        delete q;
    }
    bool try_addref()
    {
        LONG cur = __atomic_load_n(&own_refs_, __ATOMIC_ACQUIRE);
        while (cur > 0) {
            if (__atomic_compare_exchange_n(&own_refs_, &cur, cur + 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                return true;
        }
        return false;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) destroy(this);
        return (ULONG)r;
    }
    static QueryReader *acquire_own(IWICMetadataQueryReader_ *r)
    {
        if (!r) return nullptr;
        tt::SysvScopedLock l(wic_qr_live_lock);
        if (!live_wic_qrs.count(r)) return nullptr;
        QueryReader *q = static_cast<QueryReader *>(r);
        return q->try_addref() ? q : nullptr;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **o) override
    {
        return qi(iid, o, { &IID_IWICMetadataQueryReader });
    }
    HRESULT WINAPI TT_NOSP GetContainerFormat(GUID *g) override { return (g && tt_poke_copy(g, &container, sizeof(*g))) ? S_OK : E_INVALIDARG; }
    HRESULT WINAPI GetLocation(UINT cch, WCHAR *s, UINT *actual) override { return copy_location(location, cch, s, actual); }
    static QueryReader *make_nested(IWICMetadataReader_ *r, const std::u16string &loc)
    {
        GUID fmt = {};
        { tt::AppCall app; r->GetMetadataFormat(&fmt); }
        if (!tt::com_addref_safe(r)) return nullptr;
        QueryReader *q = new (std::nothrow) QueryReader();
        if (!q) { tt::com_release_safe(r); return nullptr; }
        q->container = fmt;
        q->blocks.push_back(r); q->nested = true; q->location = loc;
        if (!q->publish()) { q->Release(); return nullptr; }
        return q;
    }
    static void com_release_cb(void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); }
    void snapshot_root_blocks(std::vector<IWICMetadataReader_ *> &out) const
    {
        release_all(out);
        if (block_reader) {
            UINT cnt = 0;
            HRESULT chr;
            { tt::AppCall app; chr = block_reader->GetCount(&cnt); }
            if (SUCCEEDED(chr) && wic_meta_count_ok(cnt, sizeof(ItemRef))) {
                for (UINT i = 0; i < cnt; i++) {
                    IWICMetadataReader_ *r = nullptr;
                    HRESULT rhr;
                    { tt::AppCall app; rhr = block_reader->GetReaderByIndex(i, &r); }
                    if (SUCCEEDED(rhr) && r) {
                        size_t need = 0;
                        if (tt_probe_com_slots(r, { 3, 5, 6, 7 }) &&
                            tt::checked_add(out.size(), (size_t)1, &need) && tt::try_vec_grow(out, need))
                            out.push_back(r);
                        else
                            tt::com_release_safe(r);
                    }
                }
            }
        } else {
            for (auto *b : blocks) {
                size_t need = 0;
                if (!tt::checked_add(out.size(), (size_t)1, &need) || !tt::try_vec_grow(out, need)) break;
                { tt::AppCall app; b->AddRef(); }
                out.push_back(b);
            }
        }
    }
    static IWICMetadataReader_ *find_reader_by_guid_ref(const std::vector<IWICMetadataReader_ *> &list, const GUID &g, int index)
    {
        int k = 0;
        for (auto *r : list) {
            GUID f = {};
            { tt::AppCall app; r->GetMetadataFormat(&f); }
            if (f == g && k++ == index) { { tt::AppCall app; r->AddRef(); } return r; }
        }
        return nullptr;
    }
    static IWICMetadataReader_ *find_reader_ref(const std::vector<IWICMetadataReader_ *> &list, const std::u16string &name, int index)
    {
        GUID g;
        if (!wic_short_name_to_guid((const WCHAR *)name.c_str(), name.size(), &g)) return nullptr;
        return find_reader_by_guid_ref(list, g, index);
    }
    static void release_all(std::vector<IWICMetadataReader_ *> &list)
    {
        while (!list.empty()) {
            IWICMetadataReader_ *r = list.back();
            list.pop_back();
            tt::com_release_safe(r);
        }
    }
    static PROPVARIANT resolve_schema(IWICMetadataReader_ *cur, const QElem &e)
    {
        PROPVARIANT sc = {};
        if (!e.has_schema) return sc;
        if (e.schema_is_typed) { (void)wic_pv_copy(&sc, &e.schema); return sc; }
        GUID cf = {};
        HRESULT fhr = E_FAIL;
        if (cur) { tt::AppCall app; fhr = cur->GetMetadataFormat(&cf); }
        if (SUCCEEDED(fhr) &&
            (cf == GUID_MetadataFormatXMP || cf == GUID_MetadataFormatXMPStruct)) {
            if (const char *uri = expand_xmp_schema(e.schema_name)) {
                WCHAR *w = tt_u2w(uri, -1);
                if (w) { sc = wic_pv_wstr(w); free(w); return sc; }
            }
        }
        return wic_pv_wstr((const WCHAR *)e.schema_name.c_str());
    }
    static HRESULT commit_pv(PROPVARIANT *out, PROPVARIANT &v)
    {
        if (!out) { pv_detach_clear(&v); return S_OK; }
        if (!tt_poke_copy(out, &v, sizeof(v))) { pv_detach_clear(&v); return E_INVALIDARG; }
        memset(&v, 0, sizeof(v));
        return S_OK;
    }
    HRESULT WINAPI GetMetadataByName(const WCHAR *wname, PROPVARIANT *out) override
    {
        if (!wname) return E_INVALIDARG;
        if (out && !tt_mem_writable(out, sizeof(*out))) return E_INVALIDARG;
        HRESULT snap_hr = S_OK;
        std::u16string *qs = snapshot_wstr_box(wname, &snap_hr);
        if (!qs) return snap_hr;
        BoxedU16 qbox(qs);
        const char16_t *p = qbox.p->c_str();
        if (*p != '/') return WINCODEC_ERR_PROPERTYNOTSUPPORTED;
        SelfPin self_pin(static_cast<IWICMetadataQueryReader_ *>(this));
        tt::CallRefs refs;
        IWICMetadataReader_ *cur = nullptr;
        if (nested && !blocks.empty()) {
            cur = blocks[0];
            { tt::AppCall app; cur->AddRef(); }
            refs.hold(cur, com_release_cb);
        }
        if (p[1] == 0) {
            if (!cur) return WINCODEC_ERR_INVALIDQUERYREQUEST;
            PROPVARIANT es = {}, eid = {};
            auto *pv = (PROPVARIANT *)tt_heap_alloc(sizeof(PROPVARIANT), true);
            if (!pv) return E_OUTOFMEMORY;
            tt::UnwindUndo pv_undo(pv, pv_free_cb);
            HRESULT hr;
            { tt::AppCall app; hr = cur->GetValue(&es, &eid, pv); }
            refs.undo(cur);
            HRESULT res = FAILED(hr) ? hr : commit_pv(out, *pv);
            pv_detach_clear(pv);
            pv_undo.end();
            tt_heap_free(pv);
            return res;
        }
        struct QueryState {
            std::u16string loc, raw_seg;
            QElem e;
            std::vector<IWICMetadataReader_ *> roots;
            PROPVARIANT *gpv = nullptr;   /* [0]=sc, [1]=qid/id, [2]=v (< 2 GiB guest heap) */
            static void destroy(void *x) {
                if (!x || tt_unwind_ending) return;
                auto *st = static_cast<QueryState *>(x);
                tt::UnwindUndo again(st, destroy);
                while (!st->roots.empty()) {
                    IWICMetadataReader_ *r = st->roots.back();
                    st->roots.pop_back();
                    tt::com_release_safe(r);
                }
                if (st->gpv) {
                    pv_detach_clear(&st->gpv[2]);
                    pv_detach_clear(&st->gpv[0]);
                    pv_detach_clear(&st->gpv[1]);
                    PROPVARIANT *g = st->gpv;
                    st->gpv = nullptr;
                    tt_heap_free(g);
                }
                pv_detach_clear(&st->e.schema);
                pv_detach_clear(&st->e.id);
                again.end();
                delete st;
            }
            ~QueryState() {
                if (gpv) { tt_heap_free(gpv); gpv = nullptr; }
            }
        };
        auto *st = new (std::nothrow) QueryState();
        if (!st) return E_OUTOFMEMORY;
        st->gpv = (PROPVARIANT *)tt_heap_alloc(3 * sizeof(PROPVARIANT), true);
        if (!st->gpv) { delete st; return E_OUTOFMEMORY; }
        tt::UnwindUndo st_undo(st, QueryState::destroy);
        if (nested) st->loc = location;
        HRESULT result = WINCODEC_ERR_INVALIDQUERYREQUEST;
        while (*p == '/') {
            p++;
            const char16_t *seg_start = p;
            st->e.reset();
            HRESULT hr = parse_elem(p, st->e);
            if (FAILED(hr)) { st->e.clear(); result = hr; break; }
            if (*p && *p != '/') { st->e.clear(); result = WINCODEC_ERR_INVALIDQUERYREQUEST; break; }
            st->raw_seg.assign(seg_start, p);
            bool last = !*p;
            if (!cur) {
                snapshot_root_blocks(st->roots);
                if (st->e.wildcard) {
                    pv_detach_clear(&st->gpv[1]);
                    if (st->e.is_id) (void)wic_pv_copy(&st->gpv[1], &st->e.id);
                    else st->gpv[1] = wic_pv_wstr((const WCHAR *)st->e.name.c_str());
                    HRESULT last_hr = WINCODEC_ERR_PROPERTYNOTFOUND;
                    bool found = false;
                    for (auto *r : st->roots) {
                        pv_detach_clear(&st->gpv[0]);
                        pv_detach_clear(&st->gpv[2]);
                        st->gpv[0] = resolve_schema(r, st->e);
                        HRESULT ghr;
                        { tt::AppCall app; ghr = r->GetValue(&st->gpv[0], &st->gpv[1], &st->gpv[2]); }
                        pv_detach_clear(&st->gpv[0]);
                        if (SUCCEEDED(ghr)) {
                            found = true;
                            IWICMetadataReader_ *c = as_reader(st->gpv[2]);
                            if (c) refs.hold(c, com_release_cb);
                            if (last) {
                                if (c) {
                                    if (out) {
                                        st->loc += u"/";
                                        st->loc += st->raw_seg;
                                        tt::IUnknown *obj = as_writer ? make_nested_query_writer(c, st->loc) : (tt::IUnknown *)make_nested(c, st->loc);
                                        if (!obj) { refs.undo(c); pv_detach_clear(&st->gpv[2]); last_hr = E_OUTOFMEMORY; break; }
                                        PROPVARIANT uv = wic_pv_unknown(obj);
                                        last_hr = commit_pv(out, uv);
                                    } else last_hr = S_OK;
                                    refs.undo(c); pv_detach_clear(&st->gpv[2]);
                                } else last_hr = commit_pv(out, st->gpv[2]);
                            } else if (c) {
                                pv_detach_clear(&st->gpv[2]);
                                st->loc += u"/";
                                st->loc += st->raw_seg;
                                cur = c;
                                last_hr = S_OK;
                            } else {
                                pv_detach_clear(&st->gpv[2]);
                                last_hr = WINCODEC_ERR_PROPERTYNOTFOUND;
                            }
                            break;
                        }
                    }
                    pv_detach_clear(&st->gpv[1]);
                    release_all(st->roots);
                    st->e.clear();
                    result = last_hr;
                    if (!found || last || FAILED(last_hr)) break;
                    continue;
                }
                IWICMetadataReader_ *r = nullptr;
                if (!st->e.is_id && !st->e.has_schema) r = find_reader_ref(st->roots, st->e.name, st->e.index);
                else if (st->e.is_id && !st->e.has_schema && st->e.id.vt == VT_CLSID && st->e.id.puuid)
                    r = find_reader_by_guid_ref(st->roots, *st->e.id.puuid, st->e.index);
                if (r) refs.hold(r, com_release_cb);
                release_all(st->roots);
                st->e.clear();
                if (!r) { result = WINCODEC_ERR_PROPERTYNOTFOUND; break; }
                st->loc += u"/";
                st->loc += st->raw_seg;
                cur = r;
                if (last) {
                    if (out) {
                        tt::IUnknown *obj = as_writer ? make_nested_query_writer(r, st->loc) : (tt::IUnknown *)make_nested(r, st->loc);
                        if (!obj) { result = E_OUTOFMEMORY; break; }
                        PROPVARIANT uv = wic_pv_unknown(obj);
                        result = commit_pv(out, uv);
                    } else result = S_OK;
                    break;
                }
                continue;
            }
            if (st->e.wildcard) { st->e.clear(); result = WINCODEC_ERR_REQUESTONLYVALIDATMETADATAROOT; break; }
            if (!st->e.is_id && !st->e.has_schema) {
                GUID sg = {};
                bool is_short = !st->e.escaped && wic_short_name_to_guid((const WCHAR *)st->e.name.c_str(), st->e.name.size(), &sg);
                if (st->e.has_index && !is_short) { st->e.clear(); result = E_INVALIDARG; break; }
                if (is_short) {
                    PROPVARIANT es = {}, cid = {};
                    cid.vt = VT_CLSID; cid.puuid = &sg;
                    pv_detach_clear(&st->gpv[2]);
                    HRESULT ghr;
                    { tt::AppCall app; ghr = cur->GetValue(&es, &cid, &st->gpv[2]); }
                    if (SUCCEEDED(ghr)) {
                        IWICMetadataReader_ *c = as_reader(st->gpv[2]);
                        if (c) {
                            refs.hold(c, com_release_cb);
                            pv_detach_clear(&st->gpv[2]);
                            st->loc += u"/";
                            st->loc += st->raw_seg;
                            refs.undo(cur);
                            cur = c;
                            st->e.clear();
                            if (last) {
                                if (out) {
                                    tt::IUnknown *obj = as_writer ? make_nested_query_writer(c, st->loc) : (tt::IUnknown *)make_nested(c, st->loc);
                                    if (!obj) { result = E_OUTOFMEMORY; break; }
                                    PROPVARIANT uv = wic_pv_unknown(obj);
                                    result = commit_pv(out, uv);
                                } else result = S_OK;
                                break;
                            }
                            continue;
                        }
                        pv_detach_clear(&st->gpv[2]);
                    }
                }
                st->e.id = wic_pv_wstr((const WCHAR *)st->e.name.c_str());
            } else if (st->e.has_index) {
                st->e.clear(); result = E_INVALIDARG; break;
            }
            pv_detach_clear(&st->gpv[0]);
            pv_detach_clear(&st->gpv[1]);
            pv_detach_clear(&st->gpv[2]);
            st->gpv[1] = st->e.id;
            memset(&st->e.id, 0, sizeof(st->e.id));
            st->gpv[0] = resolve_schema(cur, st->e);
            { tt::AppCall app; hr = cur->GetValue(&st->gpv[0], &st->gpv[1], &st->gpv[2]); }
            pv_detach_clear(&st->gpv[0]);
            pv_detach_clear(&st->gpv[1]);
            st->e.clear();
            if (FAILED(hr)) { result = hr; break; }
            IWICMetadataReader_ *c = as_reader(st->gpv[2]);
            if (c) refs.hold(c, com_release_cb);
            if (last) {
                if (c) {
                    if (out) {
                        st->loc += u"/";
                        st->loc += st->raw_seg;
                        tt::IUnknown *obj = as_writer ? make_nested_query_writer(c, st->loc) : (tt::IUnknown *)make_nested(c, st->loc);
                        if (!obj) { refs.undo(c); pv_detach_clear(&st->gpv[2]); result = E_OUTOFMEMORY; break; }
                        PROPVARIANT uv = wic_pv_unknown(obj);
                        result = commit_pv(out, uv);
                    } else result = S_OK;
                    refs.undo(c);
                    pv_detach_clear(&st->gpv[2]);
                } else result = commit_pv(out, st->gpv[2]);
                break;
            }
            if (!c) { pv_detach_clear(&st->gpv[2]); result = WINCODEC_ERR_PROPERTYNOTFOUND; break; }
            pv_detach_clear(&st->gpv[2]);
            st->loc += u"/";
            st->loc += st->raw_seg;
            refs.undo(cur);
            cur = c;   /* adopts as_reader's reference (tracked in refs) */
        }
        st_undo.end();
        QueryState::destroy(st);
        if (cur) refs.undo(cur);
        return result;
    }
    HRESULT WINAPI GetEnumerator(IEnumString_ **e) override
    {
        if (!e || !tt_mem_writable(e, sizeof(*e))) return E_INVALIDARG;
        if (!tt_poke(e, (IEnumString_ *)nullptr)) return E_INVALIDARG;
        SelfPin self_pin(static_cast<IWICMetadataQueryReader_ *>(this));
        EnumStrings *en = new (std::nothrow) EnumStrings();
        if (!en) return E_OUTOFMEMORY;
        tt::UnwindUndo en_undo(en, [](void *p) { if (p) ((EnumStrings *)p)->Release(); });
        struct EnumState {
            std::vector<IWICMetadataReader_ *> roots;
            std::vector<std::pair<GUID, int>> seen;
            PROPVARIANT *gpv = nullptr;   /* [0]=id, [1]=v (< 2 GiB guest heap) */
            static void destroy(void *x) {
                if (!x || tt_unwind_ending) return;
                auto *st = static_cast<EnumState *>(x);
                tt::UnwindUndo again(st, destroy);
                while (!st->roots.empty()) {
                    IWICMetadataReader_ *r = st->roots.back();
                    st->roots.pop_back();
                    tt::com_release_safe(r);
                }
                if (st->gpv) {
                    pv_detach_clear(&st->gpv[0]);
                    pv_detach_clear(&st->gpv[1]);
                    PROPVARIANT *g = st->gpv;
                    st->gpv = nullptr;
                    tt_heap_free(g);
                }
                again.end();
                delete st;
            }
            ~EnumState() {
                if (gpv) { tt_heap_free(gpv); gpv = nullptr; }
            }
        };
        auto *st = new (std::nothrow) EnumState();
        if (!st) { en_undo.end(); en->Release(); return E_OUTOFMEMORY; }
        st->gpv = (PROPVARIANT *)tt_heap_alloc(2 * sizeof(PROPVARIANT), true);
        if (!st->gpv) { delete st; en_undo.end(); en->Release(); return E_OUTOFMEMORY; }
        tt::UnwindUndo st_undo(st, EnumState::destroy);
        if (!nested) {
            snapshot_root_blocks(st->roots);
            for (auto *b : st->roots) {
                GUID f = {};
                { tt::AppCall app; b->GetMetadataFormat(&f); }
                int k = 0; for (auto &s : st->seen) if (s.first == f) k = ++s.second;
                if (!k) {
                    size_t need = 0;
                    if (tt::checked_add(st->seen.size(), (size_t)1, &need) && tt::try_vec_grow(st->seen, need))
                        st->seen.push_back({ f, 0 });
                }
                std::u16string n = u"/";
                if (k) {
                    char num[16];
                    int len = snprintf(num, sizeof num, "[%d]", k);
                    for (int j = 0; j < len; j++) n.push_back((char16_t)(unsigned char)num[j]);
                }
                size_t en_need = 0;
                if (tt::checked_add(en->s.size(), (size_t)1, &en_need) && tt::try_vec_grow(en->s, en_need))
                    en->s.push_back(n + short_name(f));
            }
            release_all(st->roots);
        } else {
            IWICMetadataReader_ *r = blocks[0];
            UINT n = 0;
            HRESULT chr;
            { tt::AppCall app; chr = r->GetCount(&n); }
            if (SUCCEEDED(chr)) {
                if (!wic_meta_count_ok(n, sizeof(ItemRef))) {
                    st_undo.end(); EnumState::destroy(st);
                    en_undo.end(); en->Release();
                    (void)tt_poke(e, (IEnumString_ *)nullptr);
                    return E_OUTOFMEMORY;
                }
                for (UINT i = 0; i < n; i++) {
                    pv_detach_clear(&st->gpv[0]);
                    pv_detach_clear(&st->gpv[1]);
                    HRESULT vhr;
                    { tt::AppCall app; vhr = r->GetValueByIndex(i, nullptr, &st->gpv[0], &st->gpv[1]); }
                    if (vhr != S_OK) continue;
                    size_t en_need = 0;
                    if (tt::checked_add(en->s.size(), (size_t)1, &en_need) && tt::try_vec_grow(en->s, en_need))
                        en->s.push_back(u"/" + id_to_query(st->gpv[0]));
                    pv_detach_clear(&st->gpv[0]); pv_detach_clear(&st->gpv[1]);
                }
            }
        }
        st_undo.end();
        EnumState::destroy(st);
        en_undo.end();
        if (!tt_poke(e, (IEnumString_ *)en)) { en->Release(); return E_INVALIDARG; }
        return S_OK;
    }
};

class BlockReader final : public tt::Com<BlockReader, IWICMetadataBlockReader_> {
public:
    LONG own_refs_ = 1;
    tt::IUnknown *owner; GUID container; std::vector<IWICMetadataReader_ *> blocks;
    ~BlockReader() = default;
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<BlockReader *>(p);
        if (!self) return;
        if (!tt_unwind_ending && (!self->blocks.empty() || self->owner)) {
            tt::UnwindUndo retry(self, destroy, false, true);
            while (!self->blocks.empty()) {
                IWICMetadataReader_ *b = self->blocks.back();
                self->blocks.pop_back();
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                if (b) tt::com_release_safe(b);
            }
            if (tt::IUnknown *o = self->owner) {
                self->owner = nullptr;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                tt::com_release_safe(o);
            }
            retry.end();
        }
        delete self;
    }
    [[gnu::noinline, gnu::cold]] static void WINAPI destroy_cold(BlockReader *p) { destroy(p); }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) destroy_cold(this);
        return (ULONG)r;
    }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **o) override
    {
        GUID g{};
        if (!tt_com_qi_begin(tt_refiid_ptr(iid), o, &g)) return E_POINTER;
        if (g == IID_IWICMetadataBlockReader) {
            AddRef();
            return tt_com_qi_publish_ref(o, this, this);
        }
        return owner->QueryInterface(g, o);   /* a tear-off: the owner is the identity */
    }
    HRESULT WINAPI TT_NOSP GetContainerFormat(GUID *g) override { return (g && tt_poke_copy(g, &container, sizeof(*g))) ? S_OK : E_INVALIDARG; }
    HRESULT WINAPI TT_NOSP GetCount(UINT *n) override { return tt::com_poke_u32_ms(n, (UINT)blocks.size()) ? S_OK : E_INVALIDARG; }
    HRESULT WINAPI GetReaderByIndex(UINT i, IWICMetadataReader_ **r) override
    {
        if (!r) return E_INVALIDARG;
        if (!probe_out_ptr(r)) return E_INVALIDARG;
        if (i >= blocks.size())
            return container == GUID_ContainerFormatGif ? E_INVALIDARG : WINCODEC_ERR_VALUEOUTOFRANGE;
        blocks[i]->AddRef();
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(r), blocks[i])) { blocks[i]->Release(); return E_INVALIDARG; }
        return S_OK;
    }
    HRESULT WINAPI GetEnumerator(IEnumUnknown_ **e) override
    {
        if (!e || !probe_out_ptr(e)) return E_INVALIDARG;
        std::vector<tt::IUnknown *> v;
        if (!blocks.empty() && !tt::try_vec_grow(v, blocks.size())) return E_OUTOFMEMORY;
        for (auto *b : blocks) { b->AddRef(); v.push_back(b); }
        return wic_create_enum_unknown(std::move(v), e);
    }
};

struct QwItem {
    std::atomic<uint32_t> refs{1};
    std::u16string key;
    PROPVARIANT val;
    QwItem(std::u16string k, const PROPVARIANT &v) : key(std::move(k)), val(v) {}
    void retain() { refs.fetch_add(1, std::memory_order_relaxed); }
    void release()
    {
        if (refs.fetch_sub(1, std::memory_order_acq_rel) == 1) {
            PROPVARIANT dead = val;
            delete this;
            wic_pv_clear(&dead);
        }
    }
};

class QueryWriter final : public tt::Com<QueryWriter, IWICMetadataQueryWriter_> {
    LONG own_refs_ = 1;
public:
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    GUID container;
    IWICMetadataBlockWriter_ *block_writer = nullptr;
    IWICMetadataReader_ *nested_reader = nullptr;
    std::u16string location = u"/";
    std::vector<QwItem *> items;
    QueryWriter() = default;
    bool publish()
    {
        tt::SysvScopedLock l(wic_qw_live_lock);
        if (!tt::try_hash_insert_probe(live_wic_qws)) return false;
        live_wic_qws.insert(static_cast<IWICMetadataQueryReader_ *>(this));
        return true;
    }
    void unreg()
    {
        tt::SysvScopedLock l(wic_qw_live_lock);
        live_wic_qws.erase(static_cast<IWICMetadataQueryReader_ *>(this));
    }
    ~QueryWriter()
    {
        unreg();
        pthread_mutex_destroy(&mu);
    }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *q = static_cast<QueryWriter *>(p);
        if (!q) return;
        q->unreg();
        if (!tt_unwind_ending && (q->block_writer || q->nested_reader || !q->items.empty())) {
            tt::UnwindUndo retry(q, destroy);
            if (auto *bw = q->block_writer) {
                q->block_writer = nullptr;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                tt::com_release_safe(bw);
            }
            if (auto *nr = q->nested_reader) {
                q->nested_reader = nullptr;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                tt::com_release_safe(nr);
            }
            while (!q->items.empty()) {
                QwItem *it = q->items.back();
                q->items.pop_back();
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                it->release();
            }
            retry.end();
        }
        delete q;
    }
    bool try_addref()
    {
        LONG cur = __atomic_load_n(&own_refs_, __ATOMIC_ACQUIRE);
        while (cur > 0) {
            if (__atomic_compare_exchange_n(&own_refs_, &cur, cur + 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                return true;
        }
        return false;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) destroy(this);
        return (ULONG)r;
    }
    static QueryWriter *acquire_own(IWICMetadataQueryReader_ *r)
    {
        if (!r) return nullptr;
        tt::SysvScopedLock l(wic_qw_live_lock);
        if (!live_wic_qws.count(r)) return nullptr;
        QueryWriter *q = static_cast<QueryWriter *>(r);
        return q->try_addref() ? q : nullptr;
    }
    static QueryWriter *make_nested(IWICMetadataReader_ *r, const std::u16string &loc)
    {
        GUID fmt = {};
        { tt::AppCall app; r->GetMetadataFormat(&fmt); }
        if (!tt::com_addref_safe(r)) return nullptr;
        QueryWriter *q = new (std::nothrow) QueryWriter();
        if (!q) { tt::com_release_safe(r); return nullptr; }
        q->container = fmt;
        q->nested_reader = r;
        q->location = loc;
        if (!q->publish()) { q->Release(); return nullptr; }
        return q;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **o) override
    {
        return qi(iid, o, { &IID_IWICMetadataQueryWriter, &IID_IWICMetadataQueryReader });
    }
    HRESULT WINAPI TT_NOSP GetContainerFormat(GUID *g) override { return (g && tt_poke_copy(g, &container, sizeof(*g))) ? S_OK : E_INVALIDARG; }
    HRESULT WINAPI GetLocation(UINT cch, WCHAR *s, UINT *actual) override { return copy_location(location, cch, s, actual); }
    HRESULT WINAPI GetMetadataByName(const WCHAR *name, PROPVARIANT *v) override
    {
        if (!name) return E_INVALIDARG;
        if (v && !tt_mem_writable(v, sizeof(*v))) return E_INVALIDARG;
        HRESULT snap_hr = S_OK;
        std::u16string *qs = snapshot_wstr_box(name, &snap_hr);
        if (!qs) return snap_hr;
        BoxedU16 qbox(qs);
        SelfPin self_pin(static_cast<IWICMetadataQueryWriter_ *>(this));
        if (block_writer || nested_reader) {
            QueryReader *qr = nullptr;
            if (block_writer) {
                GUID c = {};
                HRESULT hr;
                { tt::AppCall app; hr = block_writer->GetContainerFormat(&c); }
                if (FAILED(hr)) return hr;
                qr = new (std::nothrow) QueryReader();
                if (!qr) return E_OUTOFMEMORY;
                qr->container = c;
                tt::UnwindUndo qr_init_undo(qr, [](void *p) { ((QueryReader *)p)->Release(); });
                { tt::AppCall app; block_writer->AddRef(); }
                qr_init_undo.end();
                qr->block_reader = block_writer;
                if (!qr->publish()) { qr->Release(); return E_OUTOFMEMORY; }
            } else {
                qr = QueryReader::make_nested(nested_reader, location);
                if (!qr) return E_OUTOFMEMORY;
            }
            tt::UnwindUndo qr_undo(qr, [](void *p) { ((QueryReader *)p)->Release(); });
            qr->as_writer = true;
            HRESULT hr = qr->GetMetadataByName((const WCHAR *)qbox.p->c_str(), v);
            qr_undo.end();
            qr->Release();
            return hr;
        }
        QwItem *hit = nullptr;
        {
            tt::SysvScopedLock l(mu);
            for (auto *i : items)
                if (!wcsicmp_((const WCHAR *)i->key.c_str(), (const WCHAR *)qbox.p->c_str())) {
                    hit = i; hit->retain(); break;
                }
        }
        if (!hit) return WINCODEC_ERR_PROPERTYNOTFOUND;
        tt::UnwindUndo hit_undo(hit, [](void *p) { ((QwItem *)p)->release(); });
        HRESULT hr = S_OK;
        if (v) {
            PROPVARIANT ov = {};
            hr = wic_pv_copy(&ov, &hit->val);
            if (SUCCEEDED(hr) && !tt_poke_copy(v, &ov, sizeof(ov))) {
                wic_pv_clear(&ov);
                hr = E_INVALIDARG;
            }
        }
        hit_undo.end();
        hit->release();
        return hr;
    }
    HRESULT WINAPI GetEnumerator(IEnumString_ **e) override
    {
        if (!tt::com_clear(e)) return E_INVALIDARG;
        SelfPin self_pin(static_cast<IWICMetadataQueryWriter_ *>(this));
        if (block_writer) {
            IWICMetadataQueryReader_ *qr = nullptr;
            HRESULT hr = wic_query_reader_from_block_reader(block_writer, &qr);
            if (FAILED(hr)) return hr;
            tt::UnwindUndo qr_undo(qr, [](void *p) { ((IWICMetadataQueryReader_ *)p)->Release(); });
            IEnumString_ *en = nullptr;
            hr = qr->GetEnumerator(&en);
            qr_undo.end();
            qr->Release();
            if (FAILED(hr)) return hr;
            if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(e), en)) { if (en) en->Release(); return E_INVALIDARG; }
            return S_OK;
        }
        if (nested_reader) {
            QueryReader *qr = QueryReader::make_nested(nested_reader, location);
            if (!qr) return E_OUTOFMEMORY;
            tt::UnwindUndo qr_undo(qr, [](void *p) { ((QueryReader *)p)->Release(); });
            IEnumString_ *en = nullptr;
            HRESULT hr = qr->GetEnumerator(&en);
            qr_undo.end();
            qr->Release();
            if (FAILED(hr)) return hr;
            if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(e), en)) { if (en) en->Release(); return E_INVALIDARG; }
            return S_OK;
        }
        EnumStrings *en = new (std::nothrow) EnumStrings();
        if (!en) return E_OUTOFMEMORY;
        bool oom = false;
        {
            tt::SysvScopedLock l(mu);
            if (!tt::try_vec_grow(en->s, items.size())) {
                oom = true;
            } else {
                for (auto *i : items) {
                    std::u16string kcopy;
                    if (!tt::try_str_reserve(kcopy, i->key.size())) { oom = true; break; }
                    kcopy.assign(i->key);
                    en->s.push_back(std::move(kcopy));
                }
            }
        }
        if (oom) { en->Release(); return E_OUTOFMEMORY; }
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(e), static_cast<IEnumString_ *>(en))) { en->Release(); return E_INVALIDARG; }
        return S_OK;
    }
    IWICMetadataWriter_ *find_root_writer(const GUID &fmt, int idx, UINT *out_idx) const
    {
        UINT cnt = 0;
        HRESULT chr;
        { tt::AppCall app; chr = block_writer->GetCount(&cnt); }
        if (FAILED(chr) || !wic_meta_count_ok(cnt, sizeof(ItemRef))) return nullptr;
        tt::CallRefs refs;
        int k = 0;
        for (UINT i = 0; i < cnt; i++) {
            IWICMetadataWriter_ *w = nullptr;
            HRESULT ghr;
            { tt::AppCall app; ghr = block_writer->GetWriterByIndex(i, &w); }
            if (SUCCEEDED(ghr) && w) {
                refs.hold(w, QueryReader::com_release_cb);
                if (tt_probe_com_slots(w, { 3, 5, 6, 7, 9, 11 })) {
                    GUID f = {};
                    { tt::AppCall app; w->GetMetadataFormat(&f); }
                    if (f == fmt && k++ == idx) {
                        if (out_idx) *out_idx = i;
                        refs.give(w);
                        return w;
                    }
                }
                refs.undo(w);
            }
        }
        return nullptr;
    }
    static IWICMetadataWriter_ *find_child_writer(IWICMetadataWriter_ *parent, const GUID &fmt, int idx)
    {
        UINT cnt = 0;
        HRESULT chr;
        { tt::AppCall app; chr = parent->GetCount(&cnt); }
        if (FAILED(chr) || !wic_meta_count_ok(cnt, sizeof(ItemRef))) return nullptr;
        auto *iv = (PROPVARIANT *)tt_heap_alloc(sizeof(PROPVARIANT), true);
        if (!iv) return nullptr;
        tt::UnwindUndo iv_undo(iv, pv_free_cb);
        tt::CallRefs refs;
        IWICMetadataWriter_ *found = nullptr;
        int k = 0;
        for (UINT i = 0; i < cnt; i++) {
            pv_detach_clear(iv);
            HRESULT vhr;
            { tt::AppCall app; vhr = parent->GetValueByIndex(i, nullptr, nullptr, iv); }
            if (vhr == S_OK) {
                if (IWICMetadataWriter_ *cw = as_writer(*iv)) {
                    refs.hold(cw, QueryReader::com_release_cb);
                    GUID cf = {};
                    { tt::AppCall app; cw->GetMetadataFormat(&cf); }
                    if (cf == fmt && k++ == idx) {
                        found = cw;
                        break;
                    }
                    refs.undo(cw);
                }
                pv_detach_clear(iv);
            }
        }
        pv_detach_clear(iv);
        iv_undo.end();
        tt_heap_free(iv);
        if (found) refs.give(found);
        return found;
    }
    /* Borrows initial cur (owned by caller's CallRefs); p points into caller's boxed host string. */
    static HRESULT walk_writer_path(IWICMetadataWriter_ *cur, const char16_t *p, const PROPVARIANT *v)
    {
        if (p[0] == '/' && p[1] == 0) {
            PROPVARIANT es = {}, eid = {};
            HRESULT hr;
            { tt::AppCall app; hr = v ? cur->SetValue(&es, &eid, v) : cur->RemoveValue(&es, &eid); }
            return hr;
        }
        struct WalkState {
            QElem se;
            PROPVARIANT *gpv = nullptr;   /* [0]=sc, [1]=id (< 2 GiB guest heap) */
            static void destroy(void *x) {
                if (!x || tt_unwind_ending) return;
                auto *st = static_cast<WalkState *>(x);
                tt::UnwindUndo again(st, destroy);
                if (st->gpv) {
                    pv_detach_clear(&st->gpv[0]);
                    pv_detach_clear(&st->gpv[1]);
                    PROPVARIANT *g = st->gpv;
                    st->gpv = nullptr;
                    tt_heap_free(g);
                }
                pv_detach_clear(&st->se.schema);
                pv_detach_clear(&st->se.id);
                again.end();
                delete st;
            }
            ~WalkState() {
                if (gpv) { tt_heap_free(gpv); gpv = nullptr; }
            }
        };
        auto *st = new (std::nothrow) WalkState();
        if (!st) return E_OUTOFMEMORY;
        st->gpv = (PROPVARIANT *)tt_heap_alloc(2 * sizeof(PROPVARIANT), true);
        if (!st->gpv) { delete st; return E_OUTOFMEMORY; }
        tt::UnwindUndo st_undo(st, WalkState::destroy);
        tt::CallRefs refs;
        IWICMetadataWriter_ *owned_cur = nullptr;
        HRESULT result = WINCODEC_ERR_INVALIDQUERYREQUEST;
        while (*p == '/') {
            p++;
            st->se.reset();
            HRESULT hr = parse_elem(p, st->se);
            if (FAILED(hr)) { result = hr; break; }
            if (*p && *p != '/') { result = WINCODEC_ERR_INVALIDQUERYREQUEST; break; }
            if (*p == '/') {
                GUID cf = {};
                IWICMetadataWriter_ *child = nullptr;
                if (!st->se.is_id && wic_short_name_to_guid((const WCHAR *)st->se.name.c_str(), st->se.name.size(), &cf)) {
                    child = find_child_writer(cur, cf, st->se.index);
                    if (child) refs.hold(child, QueryReader::com_release_cb);
                    if (v && !child && st->se.index == 0) {
                        hr = wic_create_metadata_writer(&cf, nullptr, 0, &child);
                        if (SUCCEEDED(hr) && child) {
                            refs.hold(child, QueryReader::com_release_cb);
                            PROPVARIANT empty_schema = {};
                            pv_detach_clear(&st->gpv[1]);
                            st->gpv[1] = wic_pv_wstr((const WCHAR *)st->se.name.c_str());
                            PROPVARIANT uv = {}; uv.vt = VT_UNKNOWN; uv.punkVal = child;
                            { tt::AppCall app; hr = cur->SetValue(&empty_schema, &st->gpv[1], &uv); }
                            pv_detach_clear(&st->gpv[1]);
                            if (FAILED(hr)) { refs.undo(child); child = nullptr; }
                        }
                    }
                }
                st->se.clear();
                if (!child) { result = FAILED(hr) ? hr : WINCODEC_ERR_PROPERTYNOTFOUND; break; }
                if (owned_cur) refs.undo(owned_cur);
                owned_cur = child;
                cur = child;
                continue;
            }
            PROPVARIANT empty_schema = {};
            if (!v && !st->se.is_id && !st->se.has_schema) {
                GUID cf = {};
                if (wic_short_name_to_guid((const WCHAR *)st->se.name.c_str(), st->se.name.size(), &cf)) {
                    PROPVARIANT cid = {}; cid.vt = VT_CLSID; cid.puuid = &cf;
                    { tt::AppCall app; hr = cur->RemoveValue(&empty_schema, &cid); }
                    if (SUCCEEDED(hr)) { result = hr; break; }
                }
            }
            pv_detach_clear(&st->gpv[0]);
            pv_detach_clear(&st->gpv[1]);
            if (!st->se.is_id) st->gpv[1] = wic_pv_wstr((const WCHAR *)st->se.name.c_str());
            else { st->gpv[1] = st->se.id; memset(&st->se.id, 0, sizeof(st->se.id)); }
            st->gpv[0] = QueryReader::resolve_schema(cur, st->se);
            { tt::AppCall app; hr = v ? cur->SetValue(&st->gpv[0], &st->gpv[1], v) : cur->RemoveValue(&st->gpv[0], &st->gpv[1]); }
            result = hr;
            break;
        }
        st_undo.end();
        WalkState::destroy(st);
        if (owned_cur) refs.undo(owned_cur);
        return result;
    }
    HRESULT WINAPI SetMetadataByName(const WCHAR *name, const PROPVARIANT *v) override
    {
        if (!name || !v) return E_INVALIDARG;
        PROPVARIANT v_snap = {};
        if (!tt_peek_copy(&v_snap, v, sizeof(v_snap))) return E_INVALIDARG;
        HRESULT snap_hr = S_OK;
        std::u16string *qs = snapshot_wstr_box(name, &snap_hr);
        if (!qs) return snap_hr;
        BoxedU16 qbox(qs);
        if (qbox.p->empty()) return (HRESULT)0x88982F92u; /* WINCODEC_ERR_INVALIDQUERYCHARACTER (Win11 26100 S140-OPEN-11) */
        if ((*qbox.p)[0] != u'/') return WINCODEC_ERR_PROPERTYNOTSUPPORTED;
        SelfPin self_pin(static_cast<IWICMetadataQueryWriter_ *>(this));
        if (block_writer) {
            const char16_t *p = qbox.p->c_str() + 1;
            QElem e;
            HRESULT hr = parse_elem(p, e);
            if (FAILED(hr)) { e.clear(); return hr; }
            if (*p && *p != '/') { e.clear(); return WINCODEC_ERR_INVALIDQUERYREQUEST; }
            GUID root_fmt = {};
            if (e.is_id || !wic_short_name_to_guid((const WCHAR *)e.name.c_str(), e.name.size(), &root_fmt)) {
                e.clear();
                return WINCODEC_ERR_PROPERTYNOTSUPPORTED;
            }
            int root_idx = e.index;
            e.clear();
            for (const char16_t *vp = p; *vp == '/'; ) {
                vp++;
                QElem se;
                hr = parse_elem(vp, se);
                se.clear();
                if (FAILED(hr)) return hr;
                if (*vp && *vp != '/') return WINCODEC_ERR_INVALIDQUERYREQUEST;
                if (*vp == '/') {
                    GUID cf = {};
                    if (se.is_id || !wic_short_name_to_guid((const WCHAR *)se.name.c_str(), se.name.size(), &cf))
                        return WINCODEC_ERR_PROPERTYNOTFOUND;
                }
            }
            tt::CallRefs refs;
            UINT match_idx = 0;
            IWICMetadataWriter_ *cur = find_root_writer(root_fmt, root_idx, &match_idx);
            if (cur) refs.hold(cur, QueryReader::com_release_cb);
            if (!*p) {
                if (IWICMetadataWriter_ *nw = as_writer(v_snap)) {
                    refs.hold(nw, QueryReader::com_release_cb);
                    { tt::AppCall app; hr = cur ? block_writer->SetWriterByIndex(match_idx, nw) : block_writer->AddWriter(nw); }
                    return hr;
                }
                if (!cur) {
                    if (root_idx != 0) return WINCODEC_ERR_PROPERTYNOTFOUND;
                    hr = wic_create_metadata_writer(&root_fmt, nullptr, 0, &cur);
                    if (FAILED(hr)) return hr;
                    refs.hold(cur, QueryReader::com_release_cb);
                    { tt::AppCall app; hr = block_writer->AddWriter(cur); }
                    return hr;
                }
                return S_OK;
            }
            if (!cur) {
                if (root_idx != 0) return WINCODEC_ERR_PROPERTYNOTFOUND;
                hr = wic_create_metadata_writer(&root_fmt, nullptr, 0, &cur);
                if (FAILED(hr)) return hr;
                refs.hold(cur, QueryReader::com_release_cb);
                { tt::AppCall app; hr = block_writer->AddWriter(cur); }
                if (FAILED(hr)) return hr;
            }
            return walk_writer_path(cur, p, &v_snap);
        }
        if (nested_reader) {
            tt::CallRefs refs;
            IWICMetadataWriter_ *cur = nullptr;
            HRESULT qhr;
            { GUID iid_mw = IID_IWICMetadataWriter; asm volatile("" : "+m"(iid_mw)); tt::AppCall app; qhr = nested_reader->QueryInterface(iid_mw, (void **)&cur); }
            if (qhr != S_OK || !cur)
                return WINCODEC_ERR_UNSUPPORTEDOPERATION;
            refs.hold(cur, QueryReader::com_release_cb);
            if (!tt_probe_com_slots(cur, { 3, 5, 6, 7, 9, 11 })) return E_INVALIDARG;
            return walk_writer_path(cur, qbox.p->c_str(), &v_snap);
        }
        if (container == GUID_ContainerFormatPng) {
            auto has_ci_prefix = [](const WCHAR *s, const char *p) {
                for (; *p; s++, p++) {
                    WCHAR c = tt_upcase16_hot(*s);
                    WCHAR d = tt_upcase16_hot((WCHAR)(unsigned char)*p);
                    if (c != d) return false;
                }
                return true;
            };
            const WCHAR *qname = (const WCHAR *)qbox.p->c_str();
            if (has_ci_prefix(qname, "/sRGB/")) {
                if (v_snap.vt != VT_UI1) return E_INVALIDARG;
            } else if (has_ci_prefix(qname, "/gAMA/")) {
                if (v_snap.vt != VT_UI4) return E_INVALIDARG;
            } else if (has_ci_prefix(qname, "/tEXt/")) {
                if (v_snap.vt != VT_LPSTR && v_snap.vt != VT_LPWSTR && v_snap.vt != VT_BSTR)
                    return WINCODEC_ERR_UNEXPECTEDMETADATATYPE;
            }
        }
        PROPVARIANT c = {};
        HRESULT hr = wic_pv_copy(&c, &v_snap);
        if (FAILED(hr)) return hr;
        QwItem *ni = new (std::nothrow) QwItem(std::move(*qbox.p), c);
        if (!ni) { wic_pv_clear(&c); return E_OUTOFMEMORY; }
        QwItem *old = nullptr;
        bool oom = false;
        {
            tt::SysvScopedLock l(mu);
            for (auto *&i : items)
                if (!wcsicmp_((const WCHAR *)i->key.c_str(), (const WCHAR *)ni->key.c_str())) {
                    old = i; i = ni; ni = nullptr; break;
                }
            if (ni) {
                size_t need = 0;
                if (!tt::checked_add(items.size(), (size_t)1, &need) || !tt::try_vec_grow(items, need)) {
                    oom = true;
                } else {
                    items.push_back(ni);
                    ni = nullptr;
                }
            }
        }
        if (old) old->release();
        if (oom) { ni->release(); return E_OUTOFMEMORY; }
        return S_OK;
    }
    HRESULT WINAPI RemoveMetadataByName(const WCHAR *name) override
    {
        if (!name) return E_INVALIDARG;
        HRESULT snap_hr = S_OK;
        std::u16string *qs = snapshot_wstr_box(name, &snap_hr);
        if (!qs) return snap_hr;
        BoxedU16 qbox(qs);
        SelfPin self_pin(static_cast<IWICMetadataQueryWriter_ *>(this));
        if (block_writer) {
            const char16_t *p = qbox.p->c_str();
            if (*p != '/') return WINCODEC_ERR_PROPERTYNOTSUPPORTED;
            p++;
            QElem e;
            HRESULT hr = parse_elem(p, e);
            if (FAILED(hr)) { e.clear(); return hr; }
            if (*p && *p != '/') { e.clear(); return WINCODEC_ERR_INVALIDQUERYREQUEST; }
            GUID root_fmt = {};
            if (e.is_id || !wic_short_name_to_guid((const WCHAR *)e.name.c_str(), e.name.size(), &root_fmt)) {
                e.clear();
                return WINCODEC_ERR_PROPERTYNOTFOUND;
            }
            int root_idx = e.index;
            e.clear();
            tt::CallRefs refs;
            UINT match_idx = 0;
            IWICMetadataWriter_ *cur = find_root_writer(root_fmt, root_idx, &match_idx);
            if (!cur) return WINCODEC_ERR_PROPERTYNOTFOUND;
            refs.hold(cur, QueryReader::com_release_cb);
            if (!*p) { refs.undo(cur); tt::AppCall app; return block_writer->RemoveWriterByIndex(match_idx); }
            return walk_writer_path(cur, p, nullptr);
        }
        if (nested_reader) {
            const char16_t *p = qbox.p->c_str();
            if (*p != '/') return WINCODEC_ERR_PROPERTYNOTSUPPORTED;
            tt::CallRefs refs;
            IWICMetadataWriter_ *cur = nullptr;
            HRESULT qhr;
            { GUID iid_mw = IID_IWICMetadataWriter; asm volatile("" : "+m"(iid_mw)); tt::AppCall app; qhr = nested_reader->QueryInterface(iid_mw, (void **)&cur); }
            if (qhr != S_OK || !cur)
                return WINCODEC_ERR_UNSUPPORTEDOPERATION;
            refs.hold(cur, QueryReader::com_release_cb);
            if (!tt_probe_com_slots(cur, { 3, 5, 6, 7, 9, 11 })) return E_INVALIDARG;
            return walk_writer_path(cur, p, nullptr);
        }
        QwItem *dead = nullptr;
        {
            tt::SysvScopedLock l(mu);
            for (size_t k = 0; k < items.size(); k++)
                if (!wcsicmp_((const WCHAR *)items[k]->key.c_str(), (const WCHAR *)qbox.p->c_str())) {
                    dead = items[k];
                    items.erase(items.begin() + k);
                    break;
                }
        }
        if (dead) { dead->release(); return S_OK; }
        return WINCODEC_ERR_PROPERTYNOTFOUND;
    }
};

static tt::IUnknown *make_nested_query_writer(IWICMetadataReader_ *r, const std::u16string &loc)
{
    return QueryWriter::make_nested(r, loc);
}
}

IWICMetadataReader_ *wic_meta_reader(const GUID &fmt, std::vector<wic_item> items)
{
    MetaReader *r = new (std::nothrow) MetaReader();
    if (!r) {
        for (auto &i : items) { wic_pv_clear(&i.schema); wic_pv_clear(&i.id); wic_pv_clear(&i.value); }
        return nullptr;
    }
    r->fmt = fmt;
    for (auto &it : items) push_item_ref(r->items, it);
    if (const GUID *c = find_reader_clsid(fmt)) { r->clsid = *c; r->has_clsid = true; }
    return r;
}
IWICMetadataQueryReader_ *wic_query_reader(const GUID &container, std::vector<IWICMetadataReader_ *> blocks)
{
    QueryReader *q = new (std::nothrow) QueryReader();
    if (!q) {
        for (auto *m : blocks) if (m) m->Release();
        return nullptr;
    }
    q->container = container; q->blocks = std::move(blocks);
    if (!q->publish()) { q->Release(); return nullptr; }
    return q;
}
IWICMetadataBlockReader_ *wic_block_reader(tt::IUnknown *owner, const GUID &container, std::vector<IWICMetadataReader_ *> blocks)
{
    BlockReader *b = new (std::nothrow) BlockReader();
    if (!b) {
        for (auto *m : blocks) if (m) m->Release();
        return nullptr;
    }
    owner->AddRef(); b->owner = owner; b->container = container; b->blocks = std::move(blocks);
    return b;
}
IWICMetadataQueryWriter_ *wic_query_writer(const GUID &container)
{
    QueryWriter *w = new (std::nothrow) QueryWriter();
    if (!w) return nullptr;
    w->container = container;
    if (!w->publish()) { w->Release(); return nullptr; }
    return w;
}
bool wic_query_writer_items(IWICMetadataQueryWriter_ *w, std::vector<std::pair<std::u16string, PROPVARIANT>> &out)
{
    out.clear();
    IEnumString_ *e = nullptr;
    if (!w || w->GetEnumerator(&e) != S_OK) return false;
    WCHAR *name; ULONG got;
    while (e->Next(1, &name, &got) == S_OK && got) {
        PROPVARIANT v; memset(&v, 0, sizeof v);
        if (w->GetMetadataByName(name, &v) == S_OK) out.push_back({ std::u16string((const char16_t *)name), v });
        tt_CoTaskMemFree(name);
    }
    e->Release();
    return true;
}

/* ===================================================================== IFDs (TIFF, EXIF) */
static uint16_t g16(const BYTE *p, bool le) { return le ? (uint16_t)(p[0] | p[1] << 8) : (uint16_t)(p[0] << 8 | p[1]); }
static uint32_t g32(const BYTE *p, bool le) { return le ? (uint32_t)(p[0] | p[1] << 8 | p[2] << 16 | (uint32_t)p[3] << 24) : ((uint32_t)p[0] << 24 | p[1] << 16 | p[2] << 8 | p[3]); }

static IWICMetadataReader_ *parse_ifd(const BYTE *t, size_t n, size_t off, bool le, const GUID &fmt, int depth, IStream_ *src_stream = nullptr, DWORD opts = 0)
{
    std::vector<wic_item> items;
    if (depth < 4 && off <= n && n - off >= 2) {
        unsigned count = g16(t + off, le);
        size_t max_cnt = std::min<size_t>(count, (n - off - 2) / 12);
        for (size_t i = 0; i < max_cnt; i++) {
            const BYTE *e = t + off + 2 + 12 * i;
            uint16_t tag = g16(e, le), type = g16(e + 2, le);
            uint32_t cnt = g32(e + 4, le);
            static const BYTE sizes[] = { 0, 1, 1, 2, 4, 8, 1, 1, 2, 4, 8, 4, 8, 4 };
            if (type == 0 || type > 13) continue;
            if (!cnt) {
                if (type == 1 || type == 3 || type == 4 || type == 6 || type == 8 || type == 9 || type == 11 || type == 13) cnt = 1;
                else continue;
            }
            uint64_t bytes = (uint64_t)sizes[type] * cnt;
            const BYTE *d = bytes <= 4 ? e + 8 : nullptr;
            if (!d) { uint32_t o = g32(e + 8, le); if (o > n || bytes > n - o) continue; d = t + o; }
            wic_item it; memset(&it, 0, sizeof it);
            it.id = wic_pv_ui(VT_UI2, tag);
            if ((tag == 34665 || tag == 34853 || tag == 40965) && (type == 4 || type == 13)) {
                const GUID &sub = tag == 34665 ? GUID_MetadataFormatExif : tag == 34853 ? GUID_MetadataFormatGps : GUID_MetadataFormatInterop;
                uint32_t sub_off = g32(d, le);
                IWICMetadataReader_ *sub_r = parse_ifd(t, n, sub_off, le, sub, depth + 1, src_stream, opts);
                if (!sub_r) continue;
                if (src_stream && !(opts & 0x00000004u)) {
                    IWICStream_ *sub_stm = nullptr;
                    if (SUCCEEDED(wic_create_stream(&sub_stm)) && sub_stm) {
                        if (SUCCEEDED(sub_stm->InitializeFromIStream(src_stream))) {
                            auto *mr = static_cast<MetaReader *>(sub_r);
                            mr->set_initial_stream(sub_stm, sub_off, opts);
                            sub_stm = nullptr;
                        }
                        if (sub_stm) sub_stm->Release();
                    }
                }
                it.value = wic_pv_unknown(sub_r);
                items.push_back(it);
                continue;
            }
            USHORT vt;
            switch (type) {
            case 1: vt = VT_UI1; break;
            case 2: {
                size_t l = cnt;
                while (l && !d[l - 1]) l--;
                it.value = wic_pv_str((const char *)d, l);
                if (it.value.vt == VT_EMPTY) break;
                items.push_back(it);
                continue;
            }
            case 3: vt = VT_UI2; break;
            case 4: case 13: vt = VT_UI4; break;
            case 5: vt = VT_UI8; break;
            case 6: vt = VT_I1; break;
            case 7: {
                it.value = wic_pv_blob(VT_BLOB, d, cnt);
                if (it.value.vt == VT_EMPTY) break;
                items.push_back(it);
                continue;
            }
            case 8: vt = VT_I2; break;
            case 9: vt = VT_I4; break;
            case 10: vt = VT_I8; break;
            case 11: vt = VT_R4; break;
            default: vt = VT_R8; break;
            }
            if (type == 2 || type == 7) break;   /* co_alloc OOM */
            auto elem = [&](uint32_t k) -> uint64_t {
                const BYTE *p = d + (size_t)k * sizes[type];
                switch (sizes[type]) {
                case 1: return p[0];
                case 2: return g16(p, le);
                case 4: return g32(p, le);
                default:
                    if (type == 12) return le ? ((uint64_t)g32(p + 4, le) << 32 | g32(p, le)) : ((uint64_t)g32(p, le) << 32 | g32(p + 4, le));
                    return (uint64_t)g32(p + 4, le) << 32 | g32(p, le);   /* rational: numerator low, denominator high */
                }
            };
            if (cnt == 1) {
                it.value = wic_pv_ui(vt, elem(0));
            } else {
                size_t es = sizes[type];
                BYTE *raw = (BYTE *)co_alloc((size_t)bytes);
                if (!raw) break;
                for (uint32_t k = 0; k < cnt; k++) { uint64_t v = elem(k); memcpy(raw + (size_t)k * es, &v, es); }
                it.value.vt = (USHORT)(VT_VECTOR | vt);
                it.value.blob.cbSize = cnt;
                it.value.blob.pBlobData = raw;
            }
            items.push_back(it);
        }
    }
    return wic_meta_reader(fmt, std::move(items));
}

static IWICMetadataReader_ *wic_parse_ifd_ex(const BYTE *tiff, size_t n, size_t off, bool le, const GUID &fmt, IStream_ *src_stream, DWORD opts)
{
    return parse_ifd(tiff, n, off, le, fmt, 0, src_stream, opts);
}

IWICMetadataReader_ *wic_parse_ifd(const BYTE *tiff, size_t n, size_t off, bool le, const GUID &fmt)
{
    return wic_parse_ifd_ex(tiff, n, off, le, fmt, nullptr, 0);
}

/* ===================================================================== metadata handlers & component info */
namespace {
static HRESULT copy_ascii_meta(const char *s, UINT cch, WCHAR *out, UINT *actual)
{
    WCHAR w[256];
    size_t i = 0;
    for (; s[i] && i + 1 < 256; i++) w[i] = (WCHAR)(unsigned char)s[i];
    w[i] = 0;
    return wic_copy_string(w, cch, out, actual);
}

struct MetaPatDef {
    const GUID *container;
    uint64_t pos;
    UINT len;
    const BYTE *pat;
    const BYTE *mask;
    uint64_t data_off;
};

struct MetaHandlerDef {
    const GUID *clsid;
    const GUID *fmt;
    const char *name;
    bool writer;
    const GUID *const *containers;
    UINT ncontainers;
    const MetaPatDef *pats;
    UINT npats;
};

static const BYTE pat_text_b[8] = { 0, 0, 0, 0, 't', 'E', 'X', 't' };
static const BYTE pat_gama_b[8] = { 0, 0, 0, 0, 'g', 'A', 'M', 'A' };
static const BYTE pat_chrm_b[8] = { 0, 0, 0, 0, 'c', 'H', 'R', 'M' };
static const BYTE pat_hist_b[8] = { 0, 0, 0, 0, 'h', 'I', 'S', 'T' };
static const BYTE pat_time_b[8] = { 0, 0, 0, 0, 't', 'I', 'M', 'E' };
static const BYTE pat_srgb_b[8] = { 0, 0, 0, 0, 's', 'R', 'G', 'B' };
static const BYTE pat_iccp_b[8] = { 0, 0, 0, 0, 'i', 'C', 'C', 'P' };
static const BYTE pat_bkgd_b[8] = { 0, 0, 0, 0, 'b', 'K', 'G', 'D' };
static const BYTE pat_app0_b[9] = { 0xff, 0xe0, 0, 0, 'J', 'F', 'I', 'F', 0 };
static const BYTE pat_app0_m[9] = { 0xff, 0xff, 0, 0, 0xff, 0xff, 0xff, 0xff, 0xff };
static const BYTE pat_png_m[8]  = { 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff };
static const BYTE pat_gif_lsd_b[6] = { 'G', 'I', 'F', '8', '9', 'a' };
static const BYTE pat_gif_lsd_m[6] = { 0xff, 0xff, 0xff, 0xff, 0, 0xff };
static const BYTE pat_gif_imd_b[1] = { 0x2c };
static const BYTE pat_gif_gce_b[2] = { 0x21, 0xf9 };
static const BYTE pat_gif_ape_b[2] = { 0x21, 0xff };
static const BYTE pat_gif_cmt_b[2] = { 0x21, 0xfe };
static const BYTE pat_app1_b[10]   = { 0xff, 0xe1, 0, 0, 'E', 'x', 'i', 'f', 0, 0 };
static const BYTE pat_app1_m[10]   = { 0xff, 0xff, 0, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };
static const BYTE pat_ff_m[6]      = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };
static const BYTE pat_xmp_s_b[1]   = { 0 };
static const BYTE pat_xmp_s_m[1]   = { 0 };

static const GUID *const c_png[] = { &GUID_ContainerFormatPng };
static const GUID *const c_gif[] = { &GUID_ContainerFormatGif };
static const GUID *const c_ifd[] = { &GUID_ContainerFormatTiff, &GUID_MetadataFormatApp1 };
static const GUID *const c_exif[] = { &GUID_MetadataFormatIfd, &GUID_MetadataFormatApp1 };
static const GUID *const c_app1[] = { &GUID_ContainerFormatJpeg };
static const GUID *const c_xmp_struct[] = { &GUID_MetadataFormatXMP, &GUID_MetadataFormatXMPStruct };

static const MetaPatDef p_text[] = { { &GUID_ContainerFormatPng, 0, 8, pat_text_b, pat_png_m, 0 } };
static const MetaPatDef p_gama[] = { { &GUID_ContainerFormatPng, 0, 8, pat_gama_b, pat_png_m, 0 } };
static const MetaPatDef p_chrm[] = { { &GUID_ContainerFormatPng, 0, 8, pat_chrm_b, pat_png_m, 0 } };
static const MetaPatDef p_hist[] = { { &GUID_ContainerFormatPng, 0, 8, pat_hist_b, pat_png_m, 0 } };
static const MetaPatDef p_time[] = { { &GUID_ContainerFormatPng, 0, 8, pat_time_b, pat_png_m, 0 } };
static const MetaPatDef p_srgb[] = { { &GUID_ContainerFormatPng, 0, 8, pat_srgb_b, pat_png_m, 0 } };
static const MetaPatDef p_iccp[] = { { &GUID_ContainerFormatPng, 0, 8, pat_iccp_b, pat_png_m, 0 } };
static const MetaPatDef p_bkgd[] = { { &GUID_ContainerFormatPng, 0, 8, pat_bkgd_b, pat_png_m, 0 } };
static const MetaPatDef p_app0[] = { { &GUID_ContainerFormatJpeg, 0, 9, pat_app0_b, pat_app0_m, 4 } };
static const MetaPatDef p_lsd[]  = { { &GUID_ContainerFormatGif, 0, 6, pat_gif_lsd_b, pat_gif_lsd_m, 0 } };
static const MetaPatDef p_imd[]  = { { &GUID_ContainerFormatGif, 0, 1, pat_gif_imd_b, pat_ff_m, 0 } };
static const MetaPatDef p_gce[]  = { { &GUID_ContainerFormatGif, 0, 2, pat_gif_gce_b, pat_ff_m, 0 } };
static const MetaPatDef p_ape[]  = { { &GUID_ContainerFormatGif, 0, 2, pat_gif_ape_b, pat_ff_m, 0 } };
static const MetaPatDef p_cmt[]  = { { &GUID_ContainerFormatGif, 0, 2, pat_gif_cmt_b, pat_ff_m, 0 } };
static const MetaPatDef p_app1[] = { { &GUID_ContainerFormatJpeg, 0, 10, pat_app1_b, pat_app1_m, 4 } };
static const MetaPatDef p_xmp_struct[] = { { &GUID_MetadataFormatXMP, 0, 1, pat_xmp_s_b, pat_xmp_s_m, 0 } };

static const MetaHandlerDef meta_handlers[] = {
    { &CLSID_WICUnknownMetadataReader,    &GUID_MetadataFormatUnknown,    "Unknown Metadata Reader",     false, nullptr, 0, nullptr, 0 },
    { &CLSID_WICLSDMetadataReader,        &GUID_MetadataFormatLSD,        "Logical Screen Descriptor Reader", false, c_gif, 1, p_lsd, 1 },
    { &CLSID_WICIMDMetadataReader,        &GUID_MetadataFormatIMD,        "Image Descriptor Reader",          false, c_gif, 1, p_imd, 1 },
    { &CLSID_WICGCEMetadataReader,        &GUID_MetadataFormatGCE,        "Graphic Control Extension Reader", false, c_gif, 1, p_gce, 1 },
    { &CLSID_WICAPEMetadataReader,        &GUID_MetadataFormatAPE,        "Application Extension Reader",     false, c_gif, 1, p_ape, 1 },
    { &CLSID_WICGifCommentMetadataReader, &GUID_MetadataFormatGifComment, "Comment Extension Reader",         false, c_gif, 1, p_cmt, 1 },
    { &CLSID_WICPngTextMetadataReader,    &GUID_MetadataFormatChunktEXt,  "PNG tEXt Metadata Reader",    false, c_png, 1, p_text, 1 },
    { &CLSID_WICPngGamaMetadataReader,    &GUID_MetadataFormatChunkgAMA,  "PNG gAMA Metadata Reader",    false, c_png, 1, p_gama, 1 },
    { &CLSID_WICPngChrmMetadataReader,    &GUID_MetadataFormatChunkcHRM,  "PNG cHRM Metadata Reader",    false, c_png, 1, p_chrm, 1 },
    { &CLSID_WICPngHistMetadataReader,    &GUID_MetadataFormatChunkhIST,  "PNG hIST Metadata Reader",    false, c_png, 1, p_hist, 1 },
    { &CLSID_WICPngTimeMetadataReader,    &GUID_MetadataFormatChunktIME,  "PNG tIME Metadata Reader",    false, c_png, 1, p_time, 1 },
    { &CLSID_WICPngSrgbMetadataReader,    &GUID_MetadataFormatChunksRGB,  "PNG sRGB Metadata Reader",    false, c_png, 1, p_srgb, 1 },
    { &CLSID_WICPngIccpMetadataReader,    &GUID_MetadataFormatChunkiCCP,  "PNG iCCP Metadata Reader",    false, c_png, 1, p_iccp, 1 },
    { &CLSID_WICIfdMetadataReader,        &GUID_MetadataFormatIfd,        "IFD Metadata Reader",         false, c_ifd, 2, nullptr, 0 },
    { &CLSID_WICGpsMetadataReader,        &GUID_MetadataFormatGps,        "GPS Metadata Reader",         false, c_exif, 2, nullptr, 0 },
    { &CLSID_WICExifMetadataReader,       &GUID_MetadataFormatExif,       "EXIF Metadata Reader",        false, c_exif, 2, nullptr, 0 },
    { &CLSID_WICApp1MetadataReader,       &GUID_MetadataFormatApp1,       "APP1 Metadata Reader",        false, c_app1, 1, p_app1, 1 },
    { &CLSID_WICXMPMetadataReader,        &GUID_MetadataFormatXMP,        "XMP Metadata Reader",         false, c_png, 1, nullptr, 0 },
    { &CLSID_WICXMPStructMetadataReader,  &GUID_MetadataFormatXMPStruct,  "XMP Struct Metadata Reader",  false, c_xmp_struct, 2, p_xmp_struct, 1 },
    { &CLSID_WICUnknownMetadataWriter,    &GUID_MetadataFormatUnknown,    "Unknown Metadata Writer",     true,  nullptr, 0, nullptr, 0 },
    { &CLSID_WICIfdMetadataWriter,        &GUID_MetadataFormatIfd,        "IFD Metadata Writer",         true,  c_ifd, 2, nullptr, 0 },
    { &CLSID_WICGpsMetadataWriter,        &GUID_MetadataFormatGps,        "GPS Metadata Writer",         true,  c_exif, 2, nullptr, 0 },
    { &CLSID_WICExifMetadataWriter,       &GUID_MetadataFormatExif,       "EXIF Metadata Writer",        true,  c_exif, 2, nullptr, 0 },
    { &CLSID_WICApp1MetadataWriter,       &GUID_MetadataFormatApp1,       "APP1 Metadata Writer",        true,  c_app1, 1, nullptr, 0 },
    { &CLSID_WICPngTextMetadataWriter,    &GUID_MetadataFormatChunktEXt,  "PNG tEXt Metadata Writer",    true,  c_png, 1, nullptr, 0 },
    { &CLSID_WICPngBkgdMetadataReader,    &GUID_MetadataFormatChunkbKGD,  "PNG bKGD Metadata Reader",    false, c_png, 1, p_bkgd, 1 },
    { &CLSID_WICPngBkgdMetadataWriter,    &GUID_MetadataFormatChunkbKGD,  "PNG bKGD Metadata Writer",    true,  c_png, 1, nullptr, 0 },
    { &CLSID_WICPngGamaMetadataWriter,    &GUID_MetadataFormatChunkgAMA,  "PNG gAMA Metadata Writer",    true,  c_png, 1, nullptr, 0 },
    { &CLSID_WICPngChrmMetadataWriter,    &GUID_MetadataFormatChunkcHRM,  "PNG cHRM Metadata Writer",    true,  c_png, 1, nullptr, 0 },
    { &CLSID_WICPngHistMetadataWriter,    &GUID_MetadataFormatChunkhIST,  "PNG hIST Metadata Writer",    true,  c_png, 1, nullptr, 0 },
    { &CLSID_WICPngTimeMetadataWriter,    &GUID_MetadataFormatChunktIME,  "PNG tIME Metadata Writer",    true,  c_png, 1, nullptr, 0 },
    { &CLSID_WICPngSrgbMetadataWriter,    &GUID_MetadataFormatChunksRGB,  "PNG sRGB Metadata Writer",    true,  c_png, 1, nullptr, 0 },
    { &CLSID_WICPngIccpMetadataWriter,    &GUID_MetadataFormatChunkiCCP,  "PNG iCCP Metadata Writer",    true,  c_png, 1, nullptr, 0 },
    { &CLSID_WICLSDMetadataWriter,        &GUID_MetadataFormatLSD,        "LSD Metadata Writer",         true,  c_gif, 1, nullptr, 0 },
    { &CLSID_WICIMDMetadataWriter,        &GUID_MetadataFormatIMD,        "IMD Metadata Writer",         true,  c_gif, 1, nullptr, 0 },
    { &CLSID_WICGCEMetadataWriter,        &GUID_MetadataFormatGCE,        "GCE Metadata Writer",         true,  c_gif, 1, nullptr, 0 },
    { &CLSID_WICAPEMetadataWriter,        &GUID_MetadataFormatAPE,        "APE Metadata Writer",         true,  c_gif, 1, nullptr, 0 },
    { &CLSID_WICGifCommentMetadataWriter, &GUID_MetadataFormatGifComment, "GIF Comment Metadata Writer", true,  c_gif, 1, nullptr, 0 },
    { &CLSID_WICApp0MetadataReader,       &GUID_MetadataFormatApp0,       "APP0 Metadata Reader",        false, c_app1, 1, p_app0, 1 },
    { &CLSID_WICApp0MetadataWriter,       &GUID_MetadataFormatApp0,       "APP0 Metadata Writer",        true,  c_app1, 1, nullptr, 0 },
};

static MetaReader *make_handler(const MetaHandlerDef *h)
{
    MetaReader *r = new (std::nothrow) MetaReader();
    if (!r) return nullptr;
    r->fmt = *h->fmt;
    r->clsid = *h->clsid;
    r->has_clsid = true;
    r->is_writer = h->writer;
    r->vendor = GUID_VendorMicrosoft;
    r->init_defaults();
    return r;
}

template <class D, class I> class MetaInfoBase : public tt::Com<D, I> {
public:
    const MetaHandlerDef *h;
    explicit MetaInfoBase(const MetaHandlerDef *hd) : h(hd) {}
    HRESULT WINAPI TT_NOSP GetComponentType(DWORD *t) override { return tt::com_poke_u32_ms(t, h->writer ? WICMetadataWriter : WICMetadataReader) ? S_OK : E_INVALIDARG; }
    HRESULT WINAPI TT_NOSP GetCLSID(GUID *g) override { return (g && tt_poke_copy(g, h->clsid, sizeof(*g))) ? S_OK : E_INVALIDARG; }
    HRESULT WINAPI TT_NOSP GetSigningStatus(DWORD *s) override { return tt::com_poke_u32_ms(s, 1u) ? S_OK : E_INVALIDARG; }
    HRESULT WINAPI GetAuthor(UINT cch, WCHAR *s, UINT *a) override { return copy_ascii_meta("Microsoft", cch, s, a); }
    HRESULT WINAPI TT_NOSP GetVendorGUID(GUID *g) override { GUID v = GUID_VendorMicrosoft; return (g && tt_poke_copy(g, &v, sizeof(v))) ? S_OK : E_INVALIDARG; }
    HRESULT WINAPI GetVersion(UINT cch, WCHAR *s, UINT *a) override { return copy_ascii_meta("1.0.0.0", cch, s, a); }
    HRESULT WINAPI GetSpecVersion(UINT cch, WCHAR *s, UINT *a) override { return copy_ascii_meta("1.0.0.0", cch, s, a); }
    HRESULT WINAPI GetFriendlyName(UINT cch, WCHAR *s, UINT *a) override { return copy_ascii_meta(h->name, cch, s, a); }
    HRESULT WINAPI TT_NOSP GetMetadataFormat(GUID *g) override { return (g && tt_poke_copy(g, h->fmt, sizeof(*g))) ? S_OK : E_INVALIDARG; }
    HRESULT WINAPI GetContainerFormats(UINT count, GUID *fmts, UINT *actual) override
    {
        if (!actual || !tt_mem_writable(actual, sizeof(*actual)) || (count && !fmts)) return E_INVALIDARG;
        if (!fmts) return tt::com_poke_u32_ms(actual, h->ncontainers) ? S_OK : E_INVALIDARG;
        UINT k = std::min(count, h->ncontainers);
        if (k && !tt_probe_write_array(fmts, k, sizeof(GUID))) return E_INVALIDARG;
        for (UINT i = 0; i < k; i++)
            if (!tt_poke_copy(&fmts[i], h->containers[i], sizeof(GUID))) return E_INVALIDARG;
        return tt::com_poke_u32_ms(actual, k) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI GetDeviceManufacturer(UINT cch, WCHAR *s, UINT *a) override { return copy_ascii_meta("", cch, s, a); }
    HRESULT WINAPI GetDeviceModels(UINT cch, WCHAR *s, UINT *a) override { return copy_ascii_meta("", cch, s, a); }
    HRESULT WINAPI TT_NOSP DoesRequireFullStream(BOOL *r) override { return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(r), FALSE) ? S_OK : E_INVALIDARG; }
    HRESULT WINAPI TT_NOSP DoesSupportPadding(BOOL *r) override { return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(r), FALSE) ? S_OK : E_INVALIDARG; }
    HRESULT WINAPI TT_NOSP DoesRequireFixedSize(BOOL *r) override { return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(r), FALSE) ? S_OK : E_INVALIDARG; }
};

class MetadataReaderInfo final : public MetaInfoBase<MetadataReaderInfo, IWICMetadataReaderInfo_> {
public:
    using MetaInfoBase::MetaInfoBase;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **o) override
    {
        return qi(iid, o, { &IID_IWICComponentInfo, &IID_IWICMetadataHandlerInfo, &IID_IWICMetadataReaderInfo });
    }
    HRESULT WINAPI GetPatterns(const GUID *container, UINT size, WICMetadataPattern *p, UINT *count, UINT *actual) override
    {
        GUID cg{};
        if (!container || !tt_peek_copy(&cg, container, sizeof(cg)) ||
            !count || !tt_mem_writable(count, sizeof(*count)) ||
            !actual || !tt_mem_writable(actual, sizeof(*actual)))
            return E_INVALIDARG;
        UINT cnt = 0;
        uint64_t total = 0;
        for (UINT i = 0; i < h->npats; i++) {
            if (*h->pats[i].container != cg) continue;
            cnt++;
            total += sizeof(WICMetadataPattern) + 2ull * h->pats[i].len;
        }
        if (!cnt) return WINCODEC_ERR_COMPONENTNOTFOUND;
        if (total > 0xffffffffull) return WIC_E_OVERFLOW;
        if (!p || size < total) {
            if (!wic_meta_poke_u32_pair(count, cnt, actual, (UINT)total)) return E_INVALIDARG;
            return !p ? S_OK : WINCODEC_ERR_INSUFFICIENTBUFFER;
        }
        if (!tt_mem_writable(p, (size_t)total)) return E_INVALIDARG;
        tt::TryBuf stage;
        if (!stage.resize((size_t)total)) return E_OUTOFMEMORY;
        auto *sp = reinterpret_cast<WICMetadataPattern *>(stage.bytes());
        BYTE *extra_guest = reinterpret_cast<BYTE *>(p + cnt);
        BYTE *extra_stage = stage.bytes() + (size_t)cnt * sizeof(WICMetadataPattern);
        UINT idx = 0;
        for (UINT i = 0; i < h->npats; i++) {
            if (*h->pats[i].container != cg) continue;
            sp[idx].Position = h->pats[i].pos;
            sp[idx].Length = h->pats[i].len;
            sp[idx].Pattern = extra_guest;
            memcpy(extra_stage, h->pats[i].pat, h->pats[i].len);
            extra_guest += h->pats[i].len;
            extra_stage += h->pats[i].len;
            sp[idx].Mask = extra_guest;
            memcpy(extra_stage, h->pats[i].mask, h->pats[i].len);
            extra_guest += h->pats[i].len;
            extra_stage += h->pats[i].len;
            sp[idx].DataOffset = h->pats[i].data_off;
            idx++;
        }
        if (!tt_poke_copy(p, stage.bytes(), (size_t)total)) return E_INVALIDARG;
        return wic_meta_poke_u32_pair(count, cnt, actual, (UINT)total) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI MatchesPattern(const GUID *container, IStream_ *s, BOOL *r) override
    {
        GUID cg{};
        if (!container || !tt_peek_copy(&cg, container, sizeof(cg)) ||
            !tt_probe_com_slots(s, { 3, 5 }) || !r || !tt_mem_writable(r, sizeof(*r)))
            return E_INVALIDARG;
        SelfPin self_pin(static_cast<IWICMetadataReaderInfo_ *>(this));
        if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(r), FALSE)) return E_INVALIDARG;
        BOOL matched = FALSE;
        uint64_t saved = 0;
        (void)tt_istream_seek(s, 0, 1, &saved);
        for (UINT i = 0; i < h->npats; i++) {
            if (*h->pats[i].container != cg) continue;
            const MetaPatDef &pd = h->pats[i];
            if (pd.len > 64) continue;
            BYTE buf[64];
            if (FAILED(tt_istream_seek(s, (int64_t)(saved + pd.pos), 0, nullptr))) continue;
            if (FAILED(tt_istream_read_exact(s, buf, pd.len))) continue;
            bool ok = true;
            for (UINT k = 0; k < pd.len; k++) if ((buf[k] & pd.mask[k]) != (pd.pat[k] & pd.mask[k])) { ok = false; break; }
            if (ok) { matched = TRUE; break; }
        }
        (void)tt_istream_seek(s, (int64_t)saved, 0, nullptr);
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(r), (uint32_t)matched) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI CreateInstance(IWICMetadataReader_ **r) override
    {
        if (!r) return E_INVALIDARG;
        if (!probe_out_ptr(r)) return E_INVALIDARG;
        MetaReader *m = make_handler(h);
        if (!m) return E_OUTOFMEMORY;
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(r), static_cast<IWICMetadataReader_ *>(m))) { m->Release(); return E_INVALIDARG; }
        return S_OK;
    }
};

class MetadataWriterInfo final : public MetaInfoBase<MetadataWriterInfo, IWICMetadataWriterInfo_> {
public:
    using MetaInfoBase::MetaInfoBase;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **o) override
    {
        return qi(iid, o, { &IID_IWICComponentInfo, &IID_IWICMetadataHandlerInfo, &IID_IWICMetadataWriterInfo });
    }
    HRESULT WINAPI GetHeader(const GUID *container, UINT size, WICMetadataHeader *hdr, UINT *actual) override
    {
        GUID cg{};
        if (!container || !tt_peek_copy(&cg, container, sizeof(cg)) || !actual || !tt_mem_writable(actual, sizeof(*actual)))
            return E_INVALIDARG;
        const BYTE *pat = nullptr;
        if (cg == GUID_ContainerFormatPng) {
            if (*h->fmt == GUID_MetadataFormatChunktEXt) pat = pat_text_b;
            else if (*h->fmt == GUID_MetadataFormatChunkgAMA) pat = pat_gama_b;
            else if (*h->fmt == GUID_MetadataFormatChunkcHRM) pat = pat_chrm_b;
            else if (*h->fmt == GUID_MetadataFormatChunkhIST) pat = pat_hist_b;
            else if (*h->fmt == GUID_MetadataFormatChunktIME) pat = pat_time_b;
            else if (*h->fmt == GUID_MetadataFormatChunksRGB) pat = pat_srgb_b;
            else if (*h->fmt == GUID_MetadataFormatChunkiCCP) pat = pat_iccp_b;
            else if (*h->fmt == GUID_MetadataFormatChunkbKGD) pat = pat_bkgd_b;
        }
        if (!pat) return WINCODEC_ERR_COMPONENTNOTFOUND;
        const UINT total = (UINT)(sizeof(WICMetadataHeader) + 8u);
        if (!hdr || size < total) {
            if (!tt::com_poke_u32_ms(actual, total)) return E_INVALIDARG;
            return !hdr ? S_OK : WINCODEC_ERR_INSUFFICIENTBUFFER;
        }
        if (!tt_mem_writable(hdr, total)) return E_INVALIDARG;
        BYTE stage[sizeof(WICMetadataHeader) + 8u] = {};
        WICMetadataHeader out{};
        out.Position = 0;
        out.Length = 8u;
        out.Header = reinterpret_cast<BYTE *>(hdr + 1);
        out.DataOffset = 0;
        memcpy(stage, &out, sizeof(out));
        memcpy(stage + sizeof(out), pat, 8u);
        if (!tt_poke_copy(hdr, stage, total)) return E_INVALIDARG;
        return tt::com_poke_u32_ms(actual, total) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI CreateInstance(IWICMetadataWriter_ **w) override
    {
        if (!w) return E_INVALIDARG;
        if (!probe_out_ptr(w)) return E_INVALIDARG;
        MetaReader *m = make_handler(h);
        if (!m) return E_OUTOFMEMORY;
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(w), static_cast<IWICMetadataWriter_ *>(m))) { m->Release(); return E_INVALIDARG; }
        return S_OK;
    }
};

template <size_t I> static HRESULT meta_handler_class(const GUID &iid, void **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    MetaReader *r = make_handler(&meta_handlers[I]);
    if (!r) return E_OUTOFMEMORY;
    HRESULT hr = r->QueryInterface(iid, out);
    r->Release();
    return hr;
}
}

static const GUID *find_reader_clsid(const GUID &fmt)
{
    for (const auto &h : meta_handlers)
        if (!h.writer && *h.fmt == fmt) return h.clsid;
    return nullptr;
}

TT_COM_CLASS(wic_meta_unknown_r,  CLSID_WICUnknownMetadataReader,    meta_handler_class<0>)
TT_COM_CLASS(wic_meta_lsd_r,      CLSID_WICLSDMetadataReader,        meta_handler_class<1>)
TT_COM_CLASS(wic_meta_imd_r,      CLSID_WICIMDMetadataReader,        meta_handler_class<2>)
TT_COM_CLASS(wic_meta_gce_r,      CLSID_WICGCEMetadataReader,        meta_handler_class<3>)
TT_COM_CLASS(wic_meta_ape_r,      CLSID_WICAPEMetadataReader,        meta_handler_class<4>)
TT_COM_CLASS(wic_meta_gifcmt_r,   CLSID_WICGifCommentMetadataReader, meta_handler_class<5>)
TT_COM_CLASS(wic_meta_pngtext_r,  CLSID_WICPngTextMetadataReader,    meta_handler_class<6>)
TT_COM_CLASS(wic_meta_pnggama_r,  CLSID_WICPngGamaMetadataReader,    meta_handler_class<7>)
TT_COM_CLASS(wic_meta_pngchrm_r,  CLSID_WICPngChrmMetadataReader,    meta_handler_class<8>)
TT_COM_CLASS(wic_meta_pnghist_r,  CLSID_WICPngHistMetadataReader,    meta_handler_class<9>)
TT_COM_CLASS(wic_meta_pngtime_r,  CLSID_WICPngTimeMetadataReader,    meta_handler_class<10>)
TT_COM_CLASS(wic_meta_pngsrgb_r,  CLSID_WICPngSrgbMetadataReader,    meta_handler_class<11>)
TT_COM_CLASS(wic_meta_pngiccp_r,  CLSID_WICPngIccpMetadataReader,    meta_handler_class<12>)
TT_COM_CLASS(wic_meta_ifd_r,      CLSID_WICIfdMetadataReader,        meta_handler_class<13>)
TT_COM_CLASS(wic_meta_gps_r,      CLSID_WICGpsMetadataReader,        meta_handler_class<14>)
TT_COM_CLASS(wic_meta_exif_r,     CLSID_WICExifMetadataReader,       meta_handler_class<15>)
TT_COM_CLASS(wic_meta_app1_r,     CLSID_WICApp1MetadataReader,       meta_handler_class<16>)
TT_COM_CLASS(wic_meta_xmp_r,      CLSID_WICXMPMetadataReader,        meta_handler_class<17>)
TT_COM_CLASS(wic_meta_xmps_r,     CLSID_WICXMPStructMetadataReader,  meta_handler_class<18>)
TT_COM_CLASS(wic_meta_unknown_w,  CLSID_WICUnknownMetadataWriter,    meta_handler_class<19>)
TT_COM_CLASS(wic_meta_ifd_w,      CLSID_WICIfdMetadataWriter,        meta_handler_class<20>)
TT_COM_CLASS(wic_meta_gps_w,      CLSID_WICGpsMetadataWriter,        meta_handler_class<21>)
TT_COM_CLASS(wic_meta_exif_w,     CLSID_WICExifMetadataWriter,       meta_handler_class<22>)
TT_COM_CLASS(wic_meta_app1_w,     CLSID_WICApp1MetadataWriter,       meta_handler_class<23>)
TT_COM_CLASS(wic_meta_pngtext_w,  CLSID_WICPngTextMetadataWriter,    meta_handler_class<24>)
TT_COM_CLASS(wic_meta_pngbkgd_r,  CLSID_WICPngBkgdMetadataReader,    meta_handler_class<25>)
TT_COM_CLASS(wic_meta_pngbkgd_w,  CLSID_WICPngBkgdMetadataWriter,    meta_handler_class<26>)
TT_COM_CLASS(wic_meta_pnggama_w,  CLSID_WICPngGamaMetadataWriter,    meta_handler_class<27>)
TT_COM_CLASS(wic_meta_pngchrm_w,  CLSID_WICPngChrmMetadataWriter,    meta_handler_class<28>)
TT_COM_CLASS(wic_meta_pnghist_w,  CLSID_WICPngHistMetadataWriter,    meta_handler_class<29>)
TT_COM_CLASS(wic_meta_pngtime_w,  CLSID_WICPngTimeMetadataWriter,    meta_handler_class<30>)
TT_COM_CLASS(wic_meta_pngsrgb_w,  CLSID_WICPngSrgbMetadataWriter,    meta_handler_class<31>)
TT_COM_CLASS(wic_meta_pngiccp_w,  CLSID_WICPngIccpMetadataWriter,    meta_handler_class<32>)
TT_COM_CLASS(wic_meta_lsd_w,      CLSID_WICLSDMetadataWriter,        meta_handler_class<33>)
TT_COM_CLASS(wic_meta_imd_w,      CLSID_WICIMDMetadataWriter,        meta_handler_class<34>)
TT_COM_CLASS(wic_meta_gce_w,      CLSID_WICGCEMetadataWriter,        meta_handler_class<35>)
TT_COM_CLASS(wic_meta_ape_w,      CLSID_WICAPEMetadataWriter,        meta_handler_class<36>)
TT_COM_CLASS(wic_meta_gifcmt_w,   CLSID_WICGifCommentMetadataWriter, meta_handler_class<37>)
TT_COM_CLASS(wic_meta_app0_r,     CLSID_WICApp0MetadataReader,       meta_handler_class<38>)
TT_COM_CLASS(wic_meta_app0_w,     CLSID_WICApp0MetadataWriter,       meta_handler_class<39>)

HRESULT wic_create_metadata_handler_info(const GUID &clsid, IWICComponentInfo_ **out)
{
    if (!tt::com_clear(out)) return E_INVALIDARG;
    for (const auto &h : meta_handlers) {
        if (*h.clsid == clsid) {
            IWICComponentInfo_ *info = h.writer
                ? static_cast<IWICComponentInfo_ *>(new (std::nothrow) MetadataWriterInfo(&h))
                : static_cast<IWICComponentInfo_ *>(new (std::nothrow) MetadataReaderInfo(&h));
            if (!info) return E_OUTOFMEMORY;
            if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), info)) { info->Release(); return E_INVALIDARG; }
            return S_OK;
        }
    }
    return WINCODEC_ERR_COMPONENTNOTFOUND;
}

void wic_enum_metadata_handlers(DWORD types, std::vector<tt::IUnknown *> &items)
{
    for (const auto &h : meta_handlers) {
        if (!(types & (h.writer ? WICMetadataWriter : WICMetadataReader))) continue;
        IWICComponentInfo_ *info = nullptr;
        if (wic_create_component_info(*h.clsid, &info) == S_OK && info) items.push_back(info);
    }
}

HRESULT wic_create_metadata_reader(const GUID *fmt, const GUID *vendor, DWORD opts, IStream_ *s, IWICMetadataReader_ **out)
{
    GUID fg{}, vg{};
    if (!fmt || !tt_peek_copy(&fg, fmt, sizeof(fg)) || (vendor && !tt_peek_copy(&vg, vendor, sizeof(vg))) ||
        !tt::com_clear(out))
        return E_INVALIDARG;
    const MetaHandlerDef *found = nullptr;
    for (const auto &h : meta_handlers)
        if (!h.writer && *h.fmt == fg) { found = &h; break; }
    if (!found) {
        if (opts & WICMetadataCreationFailUnknown) return WINCODEC_ERR_COMPONENTNOTFOUND;
        found = &meta_handlers[0];   /* CLSID_WICUnknownMetadataReader */
    }
    MetaReader *r = make_handler(found);
    if (!r) return E_OUTOFMEMORY;
    if (s) {
        tt::UnwindUndo r_undo(r, [](void *p) { ((MetaReader *)p)->Release(); });
        HRESULT hr = r->load_stream(s, vendor ? &vg : nullptr, opts & 0xffffu);
        r_undo.end();
        if (FAILED(hr)) { r->Release(); return hr; }
    }
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), static_cast<IWICMetadataReader_ *>(r))) { r->Release(); return E_INVALIDARG; }
    return S_OK;
}

HRESULT wic_create_metadata_reader_from_container(const GUID *container, const GUID *vendor, DWORD opts, IStream_ *s, IWICMetadataReader_ **out)
{
    GUID cg{}, vg{};
    if (!container || !tt_peek_copy(&cg, container, sizeof(cg)) ||
        (vendor && !tt_peek_copy(&vg, vendor, sizeof(vg))) ||
        !tt_probe_com_slots(s, { 3, 5 }) || !tt::com_clear(out))
        return E_INVALIDARG;
    uint64_t saved = 0;
    (void)tt_istream_seek(s, 0, 1, &saved);
    const MetaHandlerDef *found = nullptr;
    uint64_t data_off = 0;
    for (const auto &h : meta_handlers) {
        if (h.writer || !h.npats) continue;
        for (UINT i = 0; i < h.npats; i++) {
            if (*h.pats[i].container != cg) continue;
            const MetaPatDef &pd = h.pats[i];
            if (pd.len > 64) continue;
            BYTE buf[64];
            if (FAILED(tt_istream_seek(s, (int64_t)(saved + pd.pos), 0, nullptr))) continue;
            if (FAILED(tt_istream_read_exact(s, buf, pd.len))) continue;
            bool ok = true;
            for (UINT k = 0; k < pd.len; k++) if ((buf[k] & pd.mask[k]) != (pd.pat[k] & pd.mask[k])) { ok = false; break; }
            if (ok) { found = &h; data_off = pd.data_off; break; }
        }
        if (found) break;
    }
    if (saved > (uint64_t)INT64_MAX || data_off > (uint64_t)INT64_MAX - saved) return E_INVALIDARG;
    (void)tt_istream_seek(s, (int64_t)(saved + data_off), 0, nullptr);
    if (!found) {
        if (opts & WICMetadataCreationFailUnknown) return WINCODEC_ERR_COMPONENTNOTFOUND;
        found = &meta_handlers[0];   /* Unknown */
    }
    MetaReader *r = make_handler(found);
    if (!r) return E_OUTOFMEMORY;
    tt::UnwindUndo r_undo(r, [](void *p) { ((MetaReader *)p)->Release(); });
    HRESULT hr = r->load_stream(s, vendor ? &vg : nullptr, opts & 0xffffu);
    r_undo.end();
    if (FAILED(hr)) { r->Release(); return hr; }
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), static_cast<IWICMetadataReader_ *>(r))) { r->Release(); return E_INVALIDARG; }
    return S_OK;
}

HRESULT wic_create_metadata_writer(const GUID *fmt, const GUID *vendor, DWORD opts, IWICMetadataWriter_ **out)
{
    GUID fg{}, vg{};
    if (!fmt || !tt_peek_copy(&fg, fmt, sizeof(fg)) || (vendor && !tt_peek_copy(&vg, vendor, sizeof(vg))) ||
        !tt::com_clear(out) || (opts & 0xffffu))
        return E_INVALIDARG;
    const MetaHandlerDef *found = nullptr;
    for (const auto &h : meta_handlers)
        if (h.writer && *h.fmt == fg) { found = &h; break; }
    if (!found) {
        if (opts & WICMetadataCreationFailUnknown) return WINCODEC_ERR_COMPONENTNOTFOUND;
        for (const auto &h : meta_handlers)
            if (h.writer && *h.clsid == CLSID_WICUnknownMetadataWriter) { found = &h; break; }
    }
    if (!found) return WINCODEC_ERR_COMPONENTNOTFOUND;
    MetaReader *w = make_handler(found);
    if (!w) return E_OUTOFMEMORY;
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), static_cast<IWICMetadataWriter_ *>(w))) { w->Release(); return E_INVALIDARG; }
    return S_OK;
}

static HRESULT wic_create_metadata_writer_from_reader_depth(IWICMetadataReader_ *r, const GUID *vendor, int depth, size_t *budget, IWICMetadataReader_ **ancestors, IWICMetadataWriter_ **out)
{
    GUID vg{};
    if (!tt_probe_com_slots(r, { 3, 5, 6 }) || (vendor && !tt_peek_copy(&vg, vendor, sizeof(vg))) || !tt::com_clear(out))
        return E_INVALIDARG;
    const GUID *safe_vendor = vendor ? &vg : nullptr;
    for (int a = 0; a < depth; a++) {
        if (ancestors[a] == r) return E_OUTOFMEMORY;
    }
    ancestors[depth] = r;
    GUID fmt = {};
    HRESULT hr;
    { tt::AppCall app; hr = r->GetMetadataFormat(&fmt); }
    if (FAILED(hr)) return hr;
    IWICMetadataWriter_ *w = nullptr;
    hr = wic_create_metadata_writer(&fmt, safe_vendor, 0, &w);
    if (FAILED(hr)) return hr;
    tt::UnwindUndo w_undo(w, [](void *x) { ((IWICMetadataWriter_ *)x)->Release(); });
    auto *mr = static_cast<MetaReader *>(w);
    if (fmt != GUID_MetadataFormatUnknown) mr->fmt = fmt;
    IWICStreamProvider_ *sp = nullptr;
    HRESULT qhr;
    GUID iid_sp = IID_IWICStreamProvider;
    asm volatile("" : "+m"(iid_sp));
    { tt::AppCall app; qhr = r->QueryInterface(iid_sp, (void **)&sp); }
    if (SUCCEEDED(qhr) && sp) {
        tt::UnwindUndo sp_undo(sp, [](void *x) { tt::com_release_safe((IWICStreamProvider_ *)x); });
        if (tt_probe_com_slots(sp, { 3, 4, 5 })) {
            DWORD popts = 0;
            HRESULT phr;
            { tt::AppCall app; phr = sp->GetPersistOptions(&popts); }
            if (SUCCEEDED(phr)) mr->persist_opts = popts;
            GUID pv = {};
            { tt::AppCall app; phr = sp->GetPreferredVendorGUID(&pv); }
            if (SUCCEEDED(phr)) mr->vendor = pv;
            IStream_ *src_stm = nullptr;
            { tt::AppCall app; phr = sp->GetStream(&src_stm); }
            if (SUCCEEDED(phr) && src_stm) {
                tt::UnwindUndo stm_undo(src_stm, [](void *x) { tt::com_release_safe((IStream_ *)x); });
                if (tt_probe_com_slots(src_stm, { 3, 5 })) {
                    uint64_t pos = 0;
                    (void)tt_istream_seek(src_stm, 0, 1 /* STREAM_SEEK_CUR */, &pos);
                    IWICStream_ *cloned = nullptr;
                    if (SUCCEEDED(wic_create_stream(&cloned)) && cloned) {
                        tt::UnwindUndo cl_undo(cloned, [](void *x) { ((IWICStream_ *)x)->Release(); });
                        HRESULT ihr = cloned->InitializeFromIStream(src_stm);
                        cl_undo.end();
                        if (SUCCEEDED(ihr)) {
                            mr->set_initial_stream(cloned, pos, mr->persist_opts);
                            cloned = nullptr;
                        }
                        if (cloned) cloned->Release();
                    }
                }
                stm_undo.end();
                tt::com_release_safe(src_stm);
            }
        }
        sp_undo.end();
        tt::com_release_safe(sp);
    }
    UINT cnt = 0;
    HRESULT chr;
    { tt::AppCall app; chr = r->GetCount(&cnt); }
    if (SUCCEEDED(chr)) {
        if (budget && cnt > *budget) { w_undo.end(); w->Release(); return E_OUTOFMEMORY; }
        if (!wic_meta_count_ok(cnt, sizeof(ItemRef))) {
            w_undo.end(); w->Release(); return E_OUTOFMEMORY;
        }
        struct PvTriple {
            PROPVARIANT sc, id, val;
            static void clear_one(PROPVARIANT &v)
            {
                if (v.vt != VT_EMPTY) {
                    PROPVARIANT tmp = v;
                    memset(&v, 0, sizeof v);
                    wic_pv_clear(&tmp);
                }
            }
            void drain()
            {
                clear_one(sc);
                clear_one(id);
                clear_one(val);
            }
            static void cleanup(void *x)
            {
                auto *t = static_cast<PvTriple *>(x);
                if (!t) return;
                if (!tt_unwind_ending) {
                    tt::UnwindUndo rearm(t, cleanup);
                    t->drain();
                    rearm.end();
                }
                tt_heap_free(t);
            }
        };
        PvTriple *pvs = static_cast<PvTriple *>(tt_heap_alloc(sizeof(PvTriple), true));
        if (!pvs) { w_undo.end(); w->Release(); return E_OUTOFMEMORY; }
        tt::UnwindUndo pv_undo(pvs, PvTriple::cleanup);
        bool fast_ifd_ui = (mr->fmt == GUID_MetadataFormatIfd || mr->fmt == GUID_MetadataFormatExif ||
                            mr->fmt == GUID_MetadataFormatGps || mr->fmt == GUID_MetadataFormatInterop);
        auto *idx_map = fast_ifd_ui ? new (std::nothrow) std::unordered_map<uint64_t, size_t>() : nullptr;
        tt::UnwindUndo map_undo(idx_map, [](void *x) { delete static_cast<std::unordered_map<uint64_t, size_t> *>(x); });
        for (UINT i = 0; i < cnt; i++) {
            if (budget) {
                if (*budget == 0) {
                    map_undo.end(); delete idx_map;
                    pv_undo.end(); tt_heap_free(pvs);
                    w_undo.end(); w->Release();
                    return E_OUTOFMEMORY;
                }
                (*budget)--;
            }
            memset(pvs, 0, sizeof *pvs);
            HRESULT vhr;
            { tt::AppCall app; vhr = r->GetValueByIndex(i, &pvs->sc, &pvs->id, &pvs->val); }
            if (SUCCEEDED(vhr)) {
                if (depth + 1 < 16) {
                    if (IWICMetadataReader_ *sub_r = as_reader(pvs->val)) {
                        tt::UnwindUndo sub_r_undo(sub_r, [](void *x) { if (!tt_unwind_ending) tt::com_release_safe((IWICMetadataReader_ *)x); });
                        IWICMetadataWriter_ *sub_w = nullptr;
                        HRESULT shr = wic_create_metadata_writer_from_reader_depth(sub_r, safe_vendor, depth + 1, budget, ancestors, &sub_w);
                        if (shr == E_OUTOFMEMORY) {
                            if (sub_w) sub_w->Release();
                            sub_r_undo.end();
                            tt::com_release_safe(sub_r);
                            pvs->drain();
                            map_undo.end(); delete idx_map;
                            pv_undo.end(); tt_heap_free(pvs);
                            w_undo.end(); w->Release();
                            return E_OUTOFMEMORY;
                        }
                        if (SUCCEEDED(shr) && sub_w) {
                            PROPVARIANT old_val = pvs->val;
                            memset(&pvs->val, 0, sizeof pvs->val);
                            pvs->val.vt = VT_UNKNOWN;
                            pvs->val.punkVal = sub_w;
                            wic_pv_clear(&old_val);
                        }
                        sub_r_undo.end();
                        tt::com_release_safe(sub_r);
                    }
                }
                if (idx_map && (pvs->id.vt == VT_UI2 || pvs->id.vt == VT_UI4)) {
                    uint64_t k = ((uint64_t)pvs->id.vt << 32) | (pvs->id.vt == VT_UI2 ? (pvs->id.uhVal & 0xffffu) : (pvs->id.uhVal & 0xffffffffu));
                    PROPVARIANT cs = {}, ci = {}, cv = {};
                    HRESULT chr2 = wic_pv_copy(&ci, &pvs->id);
                    if (SUCCEEDED(chr2)) chr2 = wic_pv_copy(&cv, &pvs->val);
                    if (SUCCEEDED(chr2)) {
                        ItemRef *nr = new (std::nothrow) ItemRef({ cs, ci, cv });
                        if (nr) {
                            auto it = idx_map->find(k);
                            if (it != idx_map->end()) {
                                ItemRef *old = mr->items[it->second];
                                mr->items[it->second] = nr;
                                if (old) old->release();
                            } else {
                                (*idx_map)[k] = mr->items.size();
                                mr->items.push_back(nr);
                            }
                            mr->items_gen++;
                        } else {
                            wic_pv_clear(&ci); wic_pv_clear(&cv);
                        }
                    } else {
                        wic_pv_clear(&ci); wic_pv_clear(&cv);
                    }
                } else {
                    w->SetValue(&pvs->sc, &pvs->id, &pvs->val);
                }
            }
            pvs->drain();
        }
        map_undo.end();
        delete idx_map;
        pv_undo.end();
        tt_heap_free(pvs);
    }
    w_undo.end();
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), w)) { w->Release(); return E_INVALIDARG; }
    return S_OK;
}

HRESULT wic_create_metadata_writer_from_reader_budgeted(IWICMetadataReader_ *r, const GUID *vendor, size_t *budget, IWICMetadataWriter_ **out)
{
    IWICMetadataReader_ *ancestors[16] = {};
    return wic_create_metadata_writer_from_reader_depth(r, vendor, 0, budget, ancestors, out);
}

HRESULT wic_create_metadata_writer_from_reader(IWICMetadataReader_ *r, const GUID *vendor, IWICMetadataWriter_ **out)
{
    IWICMetadataReader_ *ancestors[16] = {};
    return wic_create_metadata_writer_from_reader_depth(r, vendor, 0, nullptr, ancestors, out);
}

HRESULT wic_create_query_writer_for_format(const GUID *fmt, const GUID *vendor, IWICMetadataQueryWriter_ **out)
{
    GUID fg{}, vg{};
    if (!fmt || !tt_peek_copy(&fg, fmt, sizeof(fg)) || (vendor && !tt_peek_copy(&vg, vendor, sizeof(vg))) || !tt::com_clear(out))
        return E_INVALIDARG;
    IWICMetadataWriter_ *mw = nullptr;
    HRESULT hr = wic_create_metadata_writer(&fg, vendor ? &vg : nullptr, 0, &mw);
    if (FAILED(hr)) return hr;
    GUID actual_fmt = {};
    mw->GetMetadataFormat(&actual_fmt);
    QueryWriter *qw = QueryWriter::make_nested(mw, u"/" + short_name(actual_fmt));
    mw->Release();
    if (!qw) return E_OUTOFMEMORY;
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), static_cast<IWICMetadataQueryWriter_ *>(qw))) { qw->Release(); return E_INVALIDARG; }
    return S_OK;
}

HRESULT wic_create_query_writer_from_reader(IWICMetadataQueryReader_ *r, const GUID *vendor, IWICMetadataQueryWriter_ **out)
{
    GUID vg{};
    if (!r || (vendor && !tt_peek_copy(&vg, vendor, sizeof(vg))) || !tt::com_clear(out)) return E_INVALIDARG;
    IWICMetadataReader_ *src_reader = nullptr;
    if (QueryReader *qr = QueryReader::acquire_own(r)) {
        if (qr->nested && !qr->blocks.empty() && tt::com_addref_safe(qr->blocks[0]))
            src_reader = qr->blocks[0];
        qr->Release();
    } else if (QueryWriter *qwr = QueryWriter::acquire_own(r)) {
        if (qwr->nested_reader && tt::com_addref_safe(qwr->nested_reader))
            src_reader = qwr->nested_reader;
        qwr->Release();
    }
    if (!src_reader) return WINCODEC_ERR_UNEXPECTEDMETADATATYPE;
    IWICMetadataWriter_ *mw = nullptr;
    HRESULT hr = wic_create_metadata_writer_from_reader(src_reader, vendor ? &vg : nullptr, &mw);
    tt::com_release_safe(src_reader);
    if (FAILED(hr)) return hr;
    GUID actual_fmt = {};
    mw->GetMetadataFormat(&actual_fmt);
    QueryWriter *qw = QueryWriter::make_nested(mw, u"/" + short_name(actual_fmt));
    mw->Release();
    if (!qw) return E_OUTOFMEMORY;
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), static_cast<IWICMetadataQueryWriter_ *>(qw))) { qw->Release(); return E_INVALIDARG; }
    return S_OK;
}

HRESULT wic_query_reader_from_block_reader(IWICMetadataBlockReader_ *br, IWICMetadataQueryReader_ **out)
{
    if (!tt_probe_com_slots(br, { 3, 4, 5 }) || !tt::com_clear(out)) return E_INVALIDARG;
    GUID container = {};
    HRESULT hr;
    { tt::AppCall app; hr = br->GetContainerFormat(&container); }
    if (FAILED(hr)) return hr;
    if (!tt::com_addref_safe(br)) return E_INVALIDARG;
    QueryReader *q = new (std::nothrow) QueryReader();
    if (!q) { tt::com_release_safe(br); return E_OUTOFMEMORY; }
    q->container = container;
    q->block_reader = br;
    if (!q->publish()) { q->Release(); return E_OUTOFMEMORY; }
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), static_cast<IWICMetadataQueryReader_ *>(q))) { q->Release(); return E_INVALIDARG; }
    return S_OK;
}

HRESULT wic_query_writer_from_block_writer(IWICMetadataBlockWriter_ *bw, IWICMetadataQueryWriter_ **out)
{
    if (!tt_probe_com_slots(bw, { 3, 4, 5, 8, 9, 10, 11 }) || !tt::com_clear(out)) return E_INVALIDARG;
    GUID container = {};
    HRESULT hr;
    { tt::AppCall app; hr = bw->GetContainerFormat(&container); }
    if (FAILED(hr)) return hr;
    if (!tt::com_addref_safe(bw)) return E_INVALIDARG;
    QueryWriter *q = new (std::nothrow) QueryWriter();
    if (!q) { tt::com_release_safe(bw); return E_OUTOFMEMORY; }
    q->container = container;
    q->block_writer = bw;
    if (!q->publish()) { q->Release(); return E_OUTOFMEMORY; }
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), static_cast<IWICMetadataQueryWriter_ *>(q))) { q->Release(); return E_INVALIDARG; }
    return S_OK;
}
