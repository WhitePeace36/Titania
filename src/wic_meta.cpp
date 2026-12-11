/*
 * WIC metadata: in-memory metadata readers (GIF LSD/IMD/GCE/APE/comments, PNG chunks, JPEG/TIFF IFDs),
 * block readers, the metadata query language ("/app1/ifd/{ushort=274}", "/grctlext/Delay",
 * "/[1]appext/Application") and an in-memory query writer the encoders read back.
 *
 * Values the API hands out are CoTaskMem copies (PropVariantClear frees them).
 */
#include "wic.h"
#include "nls.h"
#include "oleauto.h"
#include "com_server.h"
#include <algorithm>
#include <new>
#include <wctype.h>

static IWICMetadataReader_ *wic_parse_ifd_ex(const BYTE *tiff, size_t n, size_t off, bool le, const GUID &fmt, IStream_ *src_stream, DWORD opts);

/* ===================================================================== PROPVARIANT helpers */
static void *co_alloc(size_t n) { return tt_heap_alloc(n ? n : 1, false); }

static size_t vec_elem(USHORT t)
{
    switch (t) {
    case VT_I1: case VT_UI1: return 1;
    case VT_I2: case VT_UI2: case VT_BOOL: return 2;
    case VT_I4: case VT_UI4: case VT_R4: case VT_INT: case VT_UINT: case VT_ERROR: return 4;
    case VT_I8: case VT_UI8: case VT_R8: case VT_CY: case VT_DATE: return 8;
    case VT_CLSID: return 16;
    case VT_LPSTR: case VT_LPWSTR: case VT_BSTR: case VT_UNKNOWN: case VT_DISPATCH: return sizeof(void *);
    }
    return 0;
}

void wic_pv_clear(PROPVARIANT *v)
{
    if (!v) return;
    switch (v->vt) {
    case VT_BSTR: tt_SysFreeString((BSTR)v->pwszVal); break;
    case VT_LPSTR: case VT_LPWSTR: case VT_CLSID: tt_heap_free(v->pwszVal); break;
    case VT_BLOB: tt_heap_free(v->blob.pBlobData); break;
    case VT_UNKNOWN: case VT_DISPATCH: if (v->punkVal) ((tt::IUnknown *)v->punkVal)->Release(); break;
    default:
        if (v->vt & VT_VECTOR) {
            USHORT t = v->vt & VT_TYPEMASK;
            if (v->blob.pBlobData) {
                if (t == VT_LPSTR || t == VT_LPWSTR)
                    for (ULONG i = 0; i < v->blob.cbSize; i++) tt_heap_free(((void **)(void *)v->blob.pBlobData)[i]);
                else if (t == VT_BSTR)
                    for (ULONG i = 0; i < v->blob.cbSize; i++) tt_SysFreeString(((BSTR *)(void *)v->blob.pBlobData)[i]);
                else if (t == VT_UNKNOWN || t == VT_DISPATCH)
                    for (ULONG i = 0; i < v->blob.cbSize; i++)
                        if (((tt::IUnknown **)(void *)v->blob.pBlobData)[i]) ((tt::IUnknown **)(void *)v->blob.pBlobData)[i]->Release();
            }
            tt_heap_free(v->blob.pBlobData);
        }
    }
    memset(v, 0, sizeof *v);
}

static char *dup_str(const char *s)
{
    if (!s) return nullptr;
    size_t n = strlen(s) + 1;
    char *r = (char *)co_alloc(n);
    if (r) memcpy(r, s, n);
    return r;
}
static WCHAR *dup_wstr(const WCHAR *s)
{
    if (!s) return nullptr;
    size_t n = (tt_wcslen(s) + 1) * 2;
    WCHAR *r = (WCHAR *)co_alloc(n);
    if (r) memcpy(r, s, n);
    return r;
}

HRESULT wic_pv_copy(PROPVARIANT *d, const PROPVARIANT *s)
{
    if (!d || !s) return E_INVALIDARG;
    *d = *s;
    switch (s->vt) {
    case VT_LPSTR:
        if (!s->pwszVal) { d->pwszVal = nullptr; break; }
        d->pwszVal = (WCHAR *)dup_str((const char *)s->pwszVal);
        if (!d->pwszVal) { memset(d, 0, sizeof *d); return E_OUTOFMEMORY; }
        break;
    case VT_LPWSTR:
        if (!s->pwszVal) { d->pwszVal = nullptr; break; }
        d->pwszVal = dup_wstr(s->pwszVal);
        if (!d->pwszVal) { memset(d, 0, sizeof *d); return E_OUTOFMEMORY; }
        break;
    case VT_BSTR:
        if (!s->pwszVal) { d->pwszVal = nullptr; break; }
        d->pwszVal = (WCHAR *)tt_SysAllocStringLen((BSTR)s->pwszVal, tt_SysStringLen((BSTR)s->pwszVal));
        if (!d->pwszVal) { memset(d, 0, sizeof *d); return E_OUTOFMEMORY; }
        break;
    case VT_CLSID:
        if (!s->puuid) { memset(d, 0, sizeof *d); return E_INVALIDARG; }
        d->puuid = (GUID *)co_alloc(16);
        if (!d->puuid) { memset(d, 0, sizeof *d); return E_OUTOFMEMORY; }
        memcpy(d->puuid, s->puuid, 16);
        break;
    case VT_BLOB:
        if (s->blob.cbSize && !s->blob.pBlobData) { memset(d, 0, sizeof *d); return E_INVALIDARG; }
        if (!s->blob.cbSize) { d->blob.pBlobData = nullptr; break; }
        d->blob.pBlobData = (BYTE *)co_alloc(s->blob.cbSize);
        if (!d->blob.pBlobData) { memset(d, 0, sizeof *d); return E_OUTOFMEMORY; }
        memcpy(d->blob.pBlobData, s->blob.pBlobData, s->blob.cbSize);
        break;
    case VT_UNKNOWN: case VT_DISPATCH:
        if (s->punkVal) ((tt::IUnknown *)s->punkVal)->AddRef();
        break;
    default:
        if (s->vt & VT_VECTOR) {
            USHORT t = s->vt & VT_TYPEMASK;
            size_t es = vec_elem(t), n = s->blob.cbSize;
            if (!es || (n && !s->blob.pBlobData)) { memset(d, 0, sizeof *d); return E_INVALIDARG; }
            if (!n) { d->blob.pBlobData = nullptr; break; }
            if (n > SIZE_MAX / es) { memset(d, 0, sizeof *d); return E_OUTOFMEMORY; }
            d->blob.pBlobData = (BYTE *)co_alloc(es * n);
            if (!d->blob.pBlobData) { memset(d, 0, sizeof *d); return E_OUTOFMEMORY; }
            if (t == VT_LPSTR) {
                char **dst = (char **)(void *)d->blob.pBlobData;
                char **src = (char **)(void *)s->blob.pBlobData;
                for (size_t i = 0; i < n; i++) {
                    if (!src[i]) { dst[i] = nullptr; continue; }
                    dst[i] = dup_str(src[i]);
                    if (!dst[i]) {
                        for (size_t j = 0; j < i; j++) tt_heap_free(dst[j]);
                        tt_heap_free(d->blob.pBlobData);
                        memset(d, 0, sizeof *d);
                        return E_OUTOFMEMORY;
                    }
                }
            } else if (t == VT_LPWSTR) {
                WCHAR **dst = (WCHAR **)(void *)d->blob.pBlobData;
                WCHAR **src = (WCHAR **)(void *)s->blob.pBlobData;
                for (size_t i = 0; i < n; i++) {
                    if (!src[i]) { dst[i] = nullptr; continue; }
                    dst[i] = dup_wstr(src[i]);
                    if (!dst[i]) {
                        for (size_t j = 0; j < i; j++) tt_heap_free(dst[j]);
                        tt_heap_free(d->blob.pBlobData);
                        memset(d, 0, sizeof *d);
                        return E_OUTOFMEMORY;
                    }
                }
            } else if (t == VT_BSTR) {
                BSTR *dst = (BSTR *)(void *)d->blob.pBlobData;
                BSTR *src = (BSTR *)(void *)s->blob.pBlobData;
                for (size_t i = 0; i < n; i++) {
                    if (!src[i]) { dst[i] = nullptr; continue; }
                    dst[i] = tt_SysAllocStringLen(src[i], tt_SysStringLen(src[i]));
                    if (!dst[i]) {
                        for (size_t j = 0; j < i; j++) tt_SysFreeString(dst[j]);
                        tt_heap_free(d->blob.pBlobData);
                        memset(d, 0, sizeof *d);
                        return E_OUTOFMEMORY;
                    }
                }
            } else if (t == VT_UNKNOWN || t == VT_DISPATCH) {
                tt::IUnknown **dst = (tt::IUnknown **)(void *)d->blob.pBlobData;
                tt::IUnknown **src = (tt::IUnknown **)(void *)s->blob.pBlobData;
                for (size_t i = 0; i < n; i++) {
                    dst[i] = src[i];
                    if (dst[i]) dst[i]->AddRef();
                }
            } else {
                memcpy(d->blob.pBlobData, s->blob.pBlobData, es * n);
            }
        }
    }
    return S_OK;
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
    BYTE *b = (BYTE *)co_alloc(n);
    if (!b) return p;
    p.vt = vt; p.blob.cbSize = (ULONG)n; p.blob.pBlobData = b;
    if (n) memcpy(b, data, n);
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
        WCHAR *w = tt_u2w(as, -1);
        if (!w) return false;
        bool eq = !wcsicmp_(w, ws);
        free(w);
        return eq;
    }
    if (a.vt != b.vt) return false;
    switch (a.vt) {
    case VT_EMPTY: return true;
    case VT_LPSTR:
        if (!a.pwszVal || !b.pwszVal) return a.pwszVal == b.pwszVal;
        return !strcasecmp((const char *)a.pwszVal, (const char *)b.pwszVal);
    case VT_LPWSTR: case VT_BSTR:
        if (!a.pwszVal || !b.pwszVal) return a.pwszVal == b.pwszVal;
        return !wcsicmp_(a.pwszVal, b.pwszVal);
    case VT_CLSID:
        if (!a.puuid || !b.puuid) return a.puuid == b.puuid;
        return *a.puuid == *b.puuid;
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

HRESULT wic_guid_to_short_name(const GUID &g, UINT cch, WCHAR *name, UINT *actual)
{
    for (auto &s : short_names)
        if (*s.g == g) {
            WCHAR w[32]; size_t i = 0;
            for (; s.name[i]; i++) w[i] = (WCHAR)s.name[i];
            w[i] = 0;
            HRESULT hr = wic_copy_string(w, cch, name, actual);
            return hr == WINCODEC_ERR_INSUFFICIENTBUFFER ? WIC_HR_WIN32(122) : hr;
        }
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
    if (v.vt != VT_UNKNOWN || !v.punkVal) return nullptr;
    IWICMetadataReader_ *r = nullptr;
    if (((tt::IUnknown *)v.punkVal)->QueryInterface(IID_IWICMetadataReader, (void **)&r) != S_OK) return nullptr;
    return r;   /* caller owns the QueryInterface reference */
}

namespace {
class EnumItems final : public tt::Com<EnumItems, IWICEnumMetadataItem_> {
public:
    IWICMetadataReader_ *owner; std::vector<wic_item> *items; size_t pos = 0;
    EnumItems(IWICMetadataReader_ *o, std::vector<wic_item> *it) : owner(o), items(it) { o->AddRef(); }
    ~EnumItems() { owner->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **o) override { return qi(iid, o, { &IID_IWICEnumMetadataItem }); }
    HRESULT WINAPI Next(ULONG n, PROPVARIANT *schema, PROPVARIANT *id, PROPVARIANT *val, ULONG *fetched) override
    {
        if (!id || (n > 1 && !fetched)) return E_INVALIDARG;
        ULONG k = 0;
        for (; k < n && pos < items->size(); k++, pos++) {
            HRESULT hr = S_OK;
            if (schema) hr = wic_pv_copy(&schema[k], &(*items)[pos].schema);
            if (SUCCEEDED(hr)) hr = wic_pv_copy(&id[k], &(*items)[pos].id);
            else memset(&id[k], 0, sizeof id[k]);
            if (SUCCEEDED(hr) && val) hr = wic_pv_copy(&val[k], &(*items)[pos].value);
            else if (val) memset(&val[k], 0, sizeof val[k]);
            if (FAILED(hr)) {
                for (ULONG j = 0; j <= k; j++) {
                    if (schema) wic_pv_clear(&schema[j]);
                    wic_pv_clear(&id[j]);
                    if (val) wic_pv_clear(&val[j]);
                }
                if (fetched) *fetched = 0;
                return hr;
            }
        }
        if (fetched) *fetched = k;
        return k == n ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Skip(ULONG n) override { pos = std::min(pos + n, items->size()); return pos < items->size() || n == 0 ? S_OK : S_FALSE; }
    HRESULT WINAPI Reset() override { pos = 0; return S_OK; }
    HRESULT WINAPI Clone(IWICEnumMetadataItem_ **out) override
    {
        if (!out) return E_INVALIDARG;
        EnumItems *e = new (std::nothrow) EnumItems(owner, items);
        if (!e) { *out = nullptr; return E_OUTOFMEMORY; }
        e->pos = pos; *out = e;
        return S_OK;
    }
};

class MetaReader final : public tt::Com<MetaReader, IWICMetadataWriter_> {
public:
    struct PersistSub final : IWICPersistStream_ {
        MetaReader *outer;
        explicit PersistSub(MetaReader *o) : outer(o) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **o) override { return outer->QueryInterface(iid, o); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetClassID(GUID *c) override { if (!c) return E_INVALIDARG; *c = outer->clsid; return S_OK; }
        HRESULT WINAPI IsDirty() override { return S_FALSE; }
        HRESULT WINAPI Load(IStream_ *s) override { return LoadEx(s, nullptr, 0); }
        HRESULT WINAPI Save(IStream_ *s, BOOL clear) override { return SaveEx(s, 0, clear); }
        HRESULT WINAPI GetSizeMax(uint64_t *sz) override { if (!sz) return E_INVALIDARG; *sz = 0; return S_OK; }
        HRESULT WINAPI LoadEx(IStream_ *s, const GUID *vendor, DWORD opts) override { return outer->load_stream(s, vendor, opts); }
        HRESULT WINAPI SaveEx(IStream_ *s, DWORD opts, BOOL clear) override { (void)s; (void)opts; (void)clear; return S_OK; }
    };
    struct StreamProvSub final : IWICStreamProvider_ {
        MetaReader *outer;
        explicit StreamProvSub(MetaReader *o) : outer(o) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **o) override { return outer->QueryInterface(iid, o); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetStream(IStream_ **s) override
        {
            if (!s) return E_INVALIDARG;
            *s = nullptr;
            if (!outer->stream) return WINCODEC_ERR_STREAMNOTAVAILABLE;
            if (outer->load_pos <= (uint64_t)INT64_MAX) {
                uint64_t np = 0;
                (void)outer->stream->Seek((int64_t)outer->load_pos, 0, &np);
            }
            outer->stream->AddRef(); *s = outer->stream;
            return S_OK;
        }
        HRESULT WINAPI GetPersistOptions(DWORD *opts) override
        {
            if (!opts) return E_INVALIDARG;
            *opts = outer->persist_opts;
            return S_OK;
        }
        HRESULT WINAPI GetPreferredVendorGUID(GUID *g) override
        {
            if (!g) return E_INVALIDARG;
            *g = outer->vendor;
            return S_OK;
        }
        HRESULT WINAPI RefreshStream() override { return S_OK; }
    };
    PersistSub persist{this};
    StreamProvSub stream_prov{this};
    GUID fmt = {};
    GUID clsid = {};
    bool has_clsid = false;
    bool is_writer = false;
    IStream_ *stream = nullptr;
    uint64_t load_pos = 0;
    DWORD persist_opts = 0;
    GUID vendor = {};
    std::vector<wic_item> items;
    ~MetaReader()
    {
        if (stream) stream->Release();
        for (auto &i : items) { wic_pv_clear(&i.schema); wic_pv_clear(&i.id); wic_pv_clear(&i.value); }
    }
    void clear_items()
    {
        for (auto &i : items) { wic_pv_clear(&i.schema); wic_pv_clear(&i.id); wic_pv_clear(&i.value); }
        items.clear();
    }
    void init_defaults()
    {
        auto add_w = [&](const char *name, PROPVARIANT v) {
            wic_item it; memset(&it, 0, sizeof it);
            WCHAR w[32]; int k = 0; for (; name[k] && k < 31; k++) w[k] = (WCHAR)name[k]; w[k] = 0;
            it.id = wic_pv_wstr(w); it.value = v; items.push_back(it);
        };
        if (fmt == GUID_MetadataFormatChunktIME) {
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
        }
    }
    HRESULT load_stream(IStream_ *s, const GUID *pv, DWORD opts)
    {
        persist_opts = opts;
        vendor = pv ? *pv : GUID_VendorMicrosoft;
        clear_items();
        if (!s) {
            if (stream) { stream->Release(); stream = nullptr; }
            init_defaults();
            return S_OK;
        }
        s->AddRef();
        if (stream) stream->Release();
        stream = (opts & 0x00010000u /* WICPersistOptionNoCacheStream */) ? (s->Release(), nullptr) : s;
        load_pos = 0;
        (void)s->Seek(0, 1, &load_pos);
        /* Read from current stream position up to 16 MiB cap (untrusted input) */
        std::vector<BYTE> buf;
        BYTE tmp[4096];
        constexpr size_t kMaxMetaBytes = 16u << 20;
        for (;;) {
            ULONG got = 0;
            HRESULT hr = s->Read(tmp, sizeof tmp, &got);
            if (FAILED(hr)) return hr;
            if (!got) break;
            if (got > sizeof tmp) got = sizeof tmp;
            size_t take = std::min<size_t>(got, kMaxMetaBytes - buf.size());
            buf.insert(buf.end(), tmp, tmp + take);
            if (buf.size() >= kMaxMetaBytes || hr == S_FALSE) break;
        }
        const BYTE *p = buf.data(); size_t n = buf.size();
        auto be32 = [](const BYTE *q) -> uint32_t { return ((uint32_t)q[0] << 24) | ((uint32_t)q[1] << 16) | ((uint32_t)q[2] << 8) | q[3]; };
        auto be16 = [](const BYTE *q) -> uint16_t { return (uint16_t)(((uint16_t)q[0] << 8) | q[1]); };
        auto add_w = [&](const char *name, PROPVARIANT v) {
            wic_item it; memset(&it, 0, sizeof it);
            WCHAR w[32]; int k = 0; for (; name[k] && k < 31; k++) w[k] = (WCHAR)name[k]; w[k] = 0;
            it.id = wic_pv_wstr(w); it.value = v; items.push_back(it);
        };
        if (fmt == GUID_MetadataFormatChunktEXt) {
            const BYTE *d = p; size_t len = n;
            if (n >= 12 && !memcmp(p + 4, "tEXt", 4)) {
                uint32_t clen = be32(p);
                if ((uint64_t)clen + 12 <= n) { d = p + 8; len = clen; }
            }
            const BYTE *z = len ? (const BYTE *)memchr(d, 0, len) : nullptr;
            if (z) {
                wic_item it; memset(&it, 0, sizeof it);
                it.id = wic_pv_str((const char *)d, (size_t)(z - d));
                it.value = wic_pv_str((const char *)z + 1, len - (size_t)(z - d) - 1);
                items.push_back(it);
            }
        } else if (fmt == GUID_MetadataFormatChunkgAMA) {
            const BYTE *d = (n >= 16 && !memcmp(p + 4, "gAMA", 4)) ? p + 8 : p;
            size_t len = (d == p) ? n : n - 8;
            if (len >= 4) add_w("ImageGamma", wic_pv_ui(VT_UI4, be32(d)));
        } else if (fmt == GUID_MetadataFormatChunktIME) {
            const BYTE *d = (n >= 19 && !memcmp(p + 4, "tIME", 4)) ? p + 8 : p;
            size_t len = (d == p) ? n : n - 8;
            if (len >= 7) {
                add_w("Year", wic_pv_ui(VT_UI2, be16(d))); add_w("Month", wic_pv_ui(VT_UI1, d[2]));
                add_w("Day", wic_pv_ui(VT_UI1, d[3])); add_w("Hour", wic_pv_ui(VT_UI1, d[4]));
                add_w("Minute", wic_pv_ui(VT_UI1, d[5])); add_w("Second", wic_pv_ui(VT_UI1, d[6]));
            }
        } else if (fmt == GUID_MetadataFormatChunkbKGD) {
            const BYTE *d = p;
            size_t len = n;
            if (n >= 12 && !memcmp(p + 4, "bKGD", 4)) {
                size_t clen = be32(p);
                d = p + 8;
                len = (clen <= n - 8) ? clen : (n - 8);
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
                init_defaults();
            }
        } else if (fmt == GUID_MetadataFormatChunksRGB) {
            const BYTE *d = (n >= 13 && !memcmp(p + 4, "sRGB", 4)) ? p + 8 : p;
            size_t len = (d == p) ? n : n - 8;
            if (len >= 1) add_w("RenderingIntent", wic_pv_ui(VT_UI1, d[0]));
        } else if (fmt == GUID_MetadataFormatChunkcHRM) {
            const BYTE *d = (n >= 44 && !memcmp(p + 4, "cHRM", 4)) ? p + 8 : p;
            size_t len = (d == p) ? n : n - 8;
            if (len >= 32) {
                static const char *const names[] = { "WhitePointX", "WhitePointY", "RedX", "RedY", "GreenX", "GreenY", "BlueX", "BlueY" };
                for (int i = 0; i < 8; i++) add_w(names[i], wic_pv_ui(VT_UI4, be32(d + 4 * i)));
            }
        } else if (fmt == GUID_MetadataFormatApp1) {
            if (n >= 14 && !memcmp(p, "Exif\0\0", 6)) {
                const BYTE *t = p + 6;
                bool le = (t[0] == 'I' && t[1] == 'I' && t[2] == 0x2A && t[3] == 0x00);
                bool be = (t[0] == 'M' && t[1] == 'M' && t[2] == 0x00 && t[3] == 0x2A);
                if (le || be) {
                    uint32_t ifd_off = le ? ((uint32_t)t[4] | ((uint32_t)t[5] << 8) | ((uint32_t)t[6] << 16) | ((uint32_t)t[7] << 24))
                                          : be32(t + 4);
                    if (load_pos <= (uint64_t)INT64_MAX - 6 && ifd_off <= n - 6) {
                        IWICStream_ *sub = nullptr;
                        if (SUCCEEDED(wic_create_stream(&sub)) && sub) {
                            if (SUCCEEDED(sub->InitializeFromIStreamRegion(s, load_pos + 6, (uint64_t)(n - 6)))) {
                                uint64_t np = 0;
                                if (SUCCEEDED(sub->Seek((int64_t)ifd_off, 0, &np))) {
                                    MetaReader *ifd = new (std::nothrow) MetaReader();
                                    if (ifd) {
                                        ifd->fmt = GUID_MetadataFormatIfd;
                                        ifd->clsid = CLSID_WICIfdMetadataReader;
                                        ifd->has_clsid = true;
                                        DWORD ifd_opts = (opts & ~1u) | (le ? 0u : 1u);
                                        if (SUCCEEDED(ifd->load_stream(sub, pv, ifd_opts))) {
                                            wic_item it; memset(&it, 0, sizeof it);
                                            it.id = wic_pv_ui(VT_UI2, 0);
                                            it.value.vt = VT_UNKNOWN;
                                            it.value.punkVal = static_cast<IWICMetadataReader_ *>(ifd);
                                            items.push_back(it);
                                            ifd = nullptr;
                                        }
                                        if (ifd) ifd->Release();
                                    }
                                }
                            }
                            sub->Release();
                        }
                    }
                }
            }
        } else if (fmt == GUID_MetadataFormatIfd || fmt == GUID_MetadataFormatExif || fmt == GUID_MetadataFormatGps) {
            uint64_t cur_off = 0, np = 0;
            /* buf was read from current stream pos; to resolve absolute TIFF offsets, also read from start if cur_off > 0 */
            std::vector<BYTE> full;
            bool le = !(opts & 1);   /* WICPersistOptionBigEndian = 1 */
            if (SUCCEEDED(s->Seek(0, 1, &cur_off))) {
                /* cur_off is now after our read; compute original offset = cur_off - n */
                uint64_t orig_off = cur_off >= n ? cur_off - n : 0;
                if (orig_off > 0 && orig_off <= kMaxMetaBytes && SUCCEEDED(s->Seek(0, 0, &np))) {
                    for (;;) {
                        ULONG got = 0;
                        HRESULT rhr = s->Read(tmp, sizeof tmp, &got);
                        if (FAILED(rhr) || !got) break;
                        if (got > sizeof tmp) got = sizeof tmp;
                        size_t take = std::min<size_t>(got, kMaxMetaBytes - full.size());
                        full.insert(full.end(), tmp, tmp + take);
                        if (full.size() >= kMaxMetaBytes || rhr == S_FALSE) break;
                    }
                    s->Seek((int64_t)cur_off, 0, &np);
                }
                const BYTE *base = full.empty() ? p : full.data();
                size_t blen = full.empty() ? n : full.size();
                size_t ioff = full.empty() ? 0 : (size_t)orig_off;
                if (IWICMetadataReader_ *parsed = ::wic_parse_ifd_ex(base, blen, ioff, le, fmt, s, opts)) {
                    UINT cnt = 0;
                    if (SUCCEEDED(parsed->GetCount(&cnt))) {
                        for (UINT k = 0; k < cnt; k++) {
                            wic_item it = {};
                            if (SUCCEEDED(parsed->GetValueByIndex(k, &it.schema, &it.id, &it.value)))
                                items.push_back(it);
                        }
                    }
                    parsed->Release();
                }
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
            if (n) {
                wic_item it; memset(&it, 0, sizeof it);
                it.value = wic_pv_blob(VT_BLOB, p, n);
                items.push_back(it);
            }
        }
        return S_OK;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **o) override
    {
        if (!o) return E_POINTER;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) { *o = nullptr; return E_INVALIDARG; }
        if (*piid == IID_WicIPersist || *piid == IID_WicIPersistStream || *piid == IID_IWICPersistStream) {
            AddRef(); *o = static_cast<IWICPersistStream_ *>(&persist); return S_OK;
        }
        if (*piid == IID_IWICStreamProvider) {
            AddRef(); *o = static_cast<IWICStreamProvider_ *>(&stream_prov); return S_OK;
        }
        if (is_writer && *piid == IID_IWICMetadataWriter) {
            AddRef(); *o = static_cast<IWICMetadataWriter_ *>(this); return S_OK;
        }
        return qi(iid, o, { &IID_IWICMetadataReader });
    }
    HRESULT WINAPI GetMetadataFormat(GUID *g) override { if (!g) return E_INVALIDARG; *g = fmt; return S_OK; }
    HRESULT WINAPI GetMetadataHandlerInfo(void **info) override
    {
        if (!info) return E_INVALIDARG;
        *info = nullptr;
        if (!has_clsid) return WINCODEC_ERR_COMPONENTNOTFOUND;
        return wic_create_component_info(clsid, (IWICComponentInfo_ **)info);
    }
    HRESULT WINAPI GetCount(UINT *n) override { if (!n) return E_INVALIDARG; *n = (UINT)items.size(); return S_OK; }
    HRESULT WINAPI GetValueByIndex(UINT i, PROPVARIANT *schema, PROPVARIANT *id, PROPVARIANT *val) override
    {
        if (i >= items.size()) return E_INVALIDARG;
        HRESULT hr = S_OK;
        if (schema) hr = wic_pv_copy(schema, &items[i].schema);
        if (SUCCEEDED(hr) && id) hr = wic_pv_copy(id, &items[i].id);
        else if (id) memset(id, 0, sizeof *id);
        if (SUCCEEDED(hr) && val) hr = wic_pv_copy(val, &items[i].value);
        else if (val) memset(val, 0, sizeof *val);
        if (FAILED(hr)) {
            if (schema) wic_pv_clear(schema);
            if (id) wic_pv_clear(id);
            if (val) wic_pv_clear(val);
            return hr;
        }
        return S_OK;
    }
    HRESULT WINAPI GetValue(const PROPVARIANT *schema, const PROPVARIANT *id, PROPVARIANT *val) override
    {
        if (!id) return E_INVALIDARG;
        for (auto &i : items) {
            if (schema && schema->vt != VT_EMPTY && i.schema.vt != VT_EMPTY && !wic_pv_equal(*schema, i.schema)) continue;
            if (wic_pv_equal(*id, i.id))
                return val ? wic_pv_copy(val, &i.value) : S_OK;
            if (id->vt == VT_CLSID && id->puuid && i.value.vt == VT_UNKNOWN && i.value.punkVal) {
                IWICMetadataReader_ *sub = nullptr;
                if (SUCCEEDED(static_cast<tt::IUnknown *>(i.value.punkVal)->QueryInterface(IID_IWICMetadataReader, (void **)&sub)) && sub) {
                    GUID sub_fmt = {};
                    bool match = SUCCEEDED(sub->GetMetadataFormat(&sub_fmt)) && (sub_fmt == *id->puuid);
                    sub->Release();
                    if (match) return val ? wic_pv_copy(val, &i.value) : S_OK;
                }
            }
        }
        return WINCODEC_ERR_PROPERTYNOTFOUND;
    }
    HRESULT WINAPI GetEnumerator(IWICEnumMetadataItem_ **e) override
    {
        if (!e) return E_INVALIDARG;
        EnumItems *en = new (std::nothrow) EnumItems(this, &items);
        if (!en) { *e = nullptr; return E_OUTOFMEMORY; }
        *e = en;
        return S_OK;
    }
    HRESULT WINAPI SetValue(const PROPVARIANT *schema, const PROPVARIANT *id, const PROPVARIANT *val) override
    {
        if (!id || !val) return E_INVALIDARG;
        PROPVARIANT cs = {}, ci = {}, cv = {};
        HRESULT hr = S_OK;
        if (schema) hr = wic_pv_copy(&cs, schema);
        if (SUCCEEDED(hr)) hr = wic_pv_copy(&ci, id);
        if (SUCCEEDED(hr)) hr = wic_pv_copy(&cv, val);
        if (FAILED(hr)) { wic_pv_clear(&cs); wic_pv_clear(&ci); wic_pv_clear(&cv); return hr; }
        for (auto &i : items) {
            if (schema && schema->vt != VT_EMPTY && i.schema.vt != VT_EMPTY && !wic_pv_equal(*schema, i.schema)) continue;
            if (wic_pv_equal(*id, i.id)) {
                wic_pv_clear(&i.schema); wic_pv_clear(&i.id); wic_pv_clear(&i.value);
                i.schema = cs; i.id = ci; i.value = cv;
                return S_OK;
            }
        }
        items.push_back({ cs, ci, cv });
        return S_OK;
    }
    HRESULT WINAPI SetValueByIndex(UINT idx, const PROPVARIANT *schema, const PROPVARIANT *id, const PROPVARIANT *val) override
    {
        if (idx >= items.size() || !id || !val) return E_INVALIDARG;
        PROPVARIANT cs = {}, ci = {}, cv = {};
        HRESULT hr = S_OK;
        if (schema) hr = wic_pv_copy(&cs, schema);
        if (SUCCEEDED(hr)) hr = wic_pv_copy(&ci, id);
        if (SUCCEEDED(hr)) hr = wic_pv_copy(&cv, val);
        if (FAILED(hr)) { wic_pv_clear(&cs); wic_pv_clear(&ci); wic_pv_clear(&cv); return hr; }
        wic_pv_clear(&items[idx].schema); wic_pv_clear(&items[idx].id); wic_pv_clear(&items[idx].value);
        items[idx] = { cs, ci, cv };
        return S_OK;
    }
    HRESULT WINAPI RemoveValue(const PROPVARIANT *schema, const PROPVARIANT *id) override
    {
        if (!id) return E_INVALIDARG;
        for (size_t k = 0; k < items.size(); k++) {
            if (schema && schema->vt != VT_EMPTY && items[k].schema.vt != VT_EMPTY && !wic_pv_equal(*schema, items[k].schema)) continue;
            if (wic_pv_equal(*id, items[k].id)) {
                wic_pv_clear(&items[k].schema); wic_pv_clear(&items[k].id); wic_pv_clear(&items[k].value);
                items.erase(items.begin() + k);
                return S_OK;
            }
        }
        return WINCODEC_ERR_PROPERTYNOTFOUND;
    }
    HRESULT WINAPI RemoveValueByIndex(UINT idx) override
    {
        if (idx >= items.size()) return E_INVALIDARG;
        if (fmt == GUID_MetadataFormatChunktIME || fmt == GUID_MetadataFormatChunkbKGD ||
            fmt == GUID_MetadataFormatGCE || fmt == GUID_MetadataFormatAPE || fmt == GUID_MetadataFormatGifComment)
            return WINCODEC_ERR_UNSUPPORTEDOPERATION;
        wic_pv_clear(&items[idx].schema); wic_pv_clear(&items[idx].id); wic_pv_clear(&items[idx].value);
        items.erase(items.begin() + idx);
        return S_OK;
    }
};

class EnumStrings final : public tt::Com<EnumStrings, IEnumString_> {
public:
    std::vector<std::u16string> s; size_t pos = 0;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **o) override { return qi(iid, o, { &IID_IEnumString_ }); }
    HRESULT WINAPI Next(ULONG n, WCHAR **out, ULONG *fetched) override
    {
        if (!out || (n > 1 && !fetched)) return E_INVALIDARG;
        ULONG k = 0;
        for (; k < n && pos < s.size(); k++, pos++) out[k] = dup_wstr((const WCHAR *)s[pos].c_str());
        if (fetched) *fetched = k;
        return k == n ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Skip(ULONG n) override { pos = std::min(pos + n, s.size()); return pos < s.size() ? S_OK : S_FALSE; }
    HRESULT WINAPI Reset() override { pos = 0; return S_OK; }
    HRESULT WINAPI Clone(IEnumString_ **out) override
    {
        if (!out) return E_INVALIDARG;
        EnumStrings *e = new (std::nothrow) EnumStrings();
        if (!e) { *out = nullptr; return E_OUTOFMEMORY; }
        e->s = s; e->pos = pos; *out = e;
        return S_OK;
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

struct QElem { int index = 0; bool has_index = false; std::u16string name; bool is_id = false; PROPVARIANT id = {}; };

static HRESULT parse_elem(const char16_t *&p, QElem &e)
{
    if (*p == '[') {
        p++; int v = 0; bool any = false;
        while (*p >= '0' && *p <= '9') { v = v * 10 + (*p - '0'); p++; any = true; }
        if (*p == '*') { p++; any = true; }
        if (!any || *p != ']') return WINCODEC_ERR_INVALIDQUERYREQUEST;
        p++; e.index = v; e.has_index = true;
    }
    if (*p == '{') {
        const char16_t *eq = p + 1;
        while (*eq && *eq != '=' && *eq != '}') eq++;
        if (*eq != '=') return WINCODEC_ERR_INVALIDQUERYREQUEST;
        std::u16string type(p + 1, eq);
        const char16_t *end = eq + 1;
        while (*end && *end != '}') end++;
        if (*end != '}') return WINCODEC_ERR_INVALIDQUERYREQUEST;
        std::u16string val(eq + 1, end);
        p = end + 1;
        e.is_id = true;
        std::string t; for (char16_t c : type) t += (char)tt_downcase16_hot((WCHAR)c);
        std::string v; for (char16_t c : val) v += (char)c;
        auto n = [&]() { return strtoll(v.c_str(), nullptr, 0); };
        if (t == "ushort") e.id = wic_pv_ui(VT_UI2, (uint16_t)n());
        else if (t == "short") e.id = wic_pv_ui(VT_I2, (uint16_t)n());
        else if (t == "uint" || t == "ulong") e.id = wic_pv_ui(VT_UI4, (uint32_t)n());
        else if (t == "int" || t == "long") e.id = wic_pv_ui(VT_I4, (uint32_t)n());
        else if (t == "uchar") e.id = wic_pv_ui(VT_UI1, (BYTE)n());
        else if (t == "char") e.id = wic_pv_ui(VT_I1, (BYTE)n());
        else if (t == "ulonglong") e.id = wic_pv_ui(VT_UI8, (uint64_t)strtoull(v.c_str(), nullptr, 0));
        else if (t == "longlong") e.id = wic_pv_ui(VT_I8, (uint64_t)n());
        else if (t == "str") e.id = wic_pv_str(v.c_str());
        else if (t == "wstr") e.id = wic_pv_wstr((const WCHAR *)val.c_str());
        else return WINCODEC_ERR_INVALIDQUERYREQUEST;
        return S_OK;
    }
    const char16_t *s = p;
    while (*p && *p != '/') {
        if (*p == '[' || *p == ']' || *p == '{' || *p == '}') return WINCODEC_ERR_INVALIDQUERYCHARACTER;
        p++;
    }
    if (p == s) return WINCODEC_ERR_INVALIDQUERYREQUEST;
    e.name.assign(s, p);
    return S_OK;
}

class QueryWriter;
static tt::IUnknown *make_nested_query_writer(IWICMetadataReader_ *r, const std::u16string &loc);

class QueryReader final : public tt::Com<QueryReader, IWICMetadataQueryReader_> {
public:
    GUID container;
    IWICMetadataBlockReader_ *block_reader = nullptr;
    std::vector<IWICMetadataReader_ *> blocks;   /* root: the blocks (if !block_reader); nested: one reader */
    bool nested = false;
    bool as_writer = false;
    std::u16string location = u"/";
    ~QueryReader()
    {
        if (block_reader) block_reader->Release();
        for (auto *b : blocks) b->Release();
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **o) override { return qi(iid, o, { &IID_IWICMetadataQueryReader }); }
    HRESULT WINAPI GetContainerFormat(GUID *g) override { if (!g) return E_INVALIDARG; *g = container; return S_OK; }
    HRESULT WINAPI GetLocation(UINT cch, WCHAR *s, UINT *actual) override
    {
        HRESULT hr = wic_copy_string((const WCHAR *)location.c_str(), cch, s, actual);
        return hr == WINCODEC_ERR_INSUFFICIENTBUFFER ? WIC_HR_WIN32(122) : hr;
    }
    static QueryReader *make_nested(IWICMetadataReader_ *r, const std::u16string &loc)
    {
        QueryReader *q = new (std::nothrow) QueryReader();
        if (!q) return nullptr;
        r->GetMetadataFormat(&q->container);
        r->AddRef(); q->blocks.push_back(r); q->nested = true; q->location = loc;
        return q;
    }
    std::vector<IWICMetadataReader_ *> snapshot_root_blocks() const
    {
        std::vector<IWICMetadataReader_ *> out;
        if (block_reader) {
            UINT cnt = 0;
            if (SUCCEEDED(block_reader->GetCount(&cnt))) {
                for (UINT i = 0; i < cnt; i++) {
                    IWICMetadataReader_ *r = nullptr;
                    if (SUCCEEDED(block_reader->GetReaderByIndex(i, &r)) && r) out.push_back(r);
                }
            }
        } else {
            for (auto *b : blocks) { b->AddRef(); out.push_back(b); }
        }
        return out;
    }
    /* returns an AddRef'd reader matching short name + index */
    static IWICMetadataReader_ *find_reader_ref(const std::vector<IWICMetadataReader_ *> &list, const std::u16string &name, int index)
    {
        GUID g;
        if (!wic_short_name_to_guid((const WCHAR *)name.c_str(), name.size(), &g)) return nullptr;
        int k = 0;
        for (auto *r : list) {
            GUID f = {};
            r->GetMetadataFormat(&f);
            if (f == g && k++ == index) { r->AddRef(); return r; }
        }
        return nullptr;
    }
    static std::vector<IWICMetadataReader_ *> children_ref(IWICMetadataReader_ *r)
    {
        std::vector<IWICMetadataReader_ *> out;
        UINT n = 0; r->GetCount(&n);
        for (UINT i = 0; i < n; i++) {
            PROPVARIANT v; memset(&v, 0, sizeof v);
            if (r->GetValueByIndex(i, nullptr, nullptr, &v) == S_OK) {
                if (IWICMetadataReader_ *c = as_reader(v)) out.push_back(c);
                wic_pv_clear(&v);
            }
        }
        return out;
    }
    static void release_all(std::vector<IWICMetadataReader_ *> &list)
    {
        for (auto *r : list) r->Release();
        list.clear();
    }
    HRESULT WINAPI GetMetadataByName(const WCHAR *wname, PROPVARIANT *out) override
    {
        if (!wname) return E_INVALIDARG;
        const char16_t *p = (const char16_t *)wname;
        if (*p != '/') return WINCODEC_ERR_PROPERTYNOTSUPPORTED;
        IWICMetadataReader_ *cur = nullptr;
        if (nested && !blocks.empty()) { cur = blocks[0]; cur->AddRef(); }
        std::u16string loc = nested ? location : u"";
        HRESULT result = WINCODEC_ERR_INVALIDQUERYREQUEST;
        while (*p == '/') {
            p++;
            QElem e;
            HRESULT hr = parse_elem(p, e);
            if (FAILED(hr)) { wic_pv_clear(&e.id); result = hr; break; }
            if (*p && *p != '/') { wic_pv_clear(&e.id); result = WINCODEC_ERR_INVALIDQUERYREQUEST; break; }
            bool last = !*p;
            if (!cur) {
                /* root: a block by short name */
                auto roots = snapshot_root_blocks();
                IWICMetadataReader_ *r = e.is_id ? nullptr : find_reader_ref(roots, e.name, e.index);
                release_all(roots);
                wic_pv_clear(&e.id);
                if (!r) { result = WINCODEC_ERR_PROPERTYNOTFOUND; break; }
                loc += u"/" + (e.has_index ? u"[" + std::u16string(1, (char16_t)('0' + e.index)) + u"]" : u"") + e.name;
                cur = r;
                if (last) {
                    if (out) {
                        tt::IUnknown *obj = as_writer ? make_nested_query_writer(r, loc) : (tt::IUnknown *)make_nested(r, loc);
                        if (!obj) { result = E_OUTOFMEMORY; break; }
                        *out = wic_pv_unknown(obj);
                    }
                    result = S_OK;
                    break;
                }
                continue;
            }
            if (!e.is_id) {
                auto ch = children_ref(cur);
                IWICMetadataReader_ *c = find_reader_ref(ch, e.name, e.index);
                release_all(ch);
                if (c) {
                    loc += u"/" + e.name;
                    cur->Release();
                    cur = c;
                    if (last) {
                        if (out) {
                            tt::IUnknown *obj = as_writer ? make_nested_query_writer(c, loc) : (tt::IUnknown *)make_nested(c, loc);
                            if (!obj) { result = E_OUTOFMEMORY; break; }
                            *out = wic_pv_unknown(obj);
                        }
                        result = S_OK;
                        break;
                    }
                    continue;
                }
                e.id = wic_pv_wstr((const WCHAR *)e.name.c_str());
            }
            PROPVARIANT empty_schema = {}, v = {};
            hr = cur->GetValue(&empty_schema, &e.id, &v);
            std::u16string idq = id_to_query(e.id);
            wic_pv_clear(&e.id);
            if (FAILED(hr)) { result = hr; break; }
            IWICMetadataReader_ *c = as_reader(v);
            if (last) {
                if (c) {
                    if (out) {
                        tt::IUnknown *obj = as_writer ? make_nested_query_writer(c, loc + u"/" + idq) : (tt::IUnknown *)make_nested(c, loc + u"/" + idq);
                        if (!obj) { c->Release(); wic_pv_clear(&v); result = E_OUTOFMEMORY; break; }
                        *out = wic_pv_unknown(obj);
                    }
                    c->Release();
                    wic_pv_clear(&v);
                } else if (out) *out = v;
                else wic_pv_clear(&v);
                result = S_OK;
                break;
            }
            if (!c) { wic_pv_clear(&v); result = WINCODEC_ERR_PROPERTYNOTFOUND; break; }
            wic_pv_clear(&v);
            loc += u"/" + idq;
            cur->Release();
            cur = c;   /* adopts as_reader's reference */
        }
        if (cur) cur->Release();
        return result;
    }
    HRESULT WINAPI GetEnumerator(IEnumString_ **e) override
    {
        if (!e) return E_INVALIDARG;
        EnumStrings *en = new (std::nothrow) EnumStrings();
        if (!en) { *e = nullptr; return E_OUTOFMEMORY; }
        if (!nested) {
            auto roots = snapshot_root_blocks();
            std::vector<std::pair<GUID, int>> seen;
            for (auto *b : roots) {
                GUID f = {}; b->GetMetadataFormat(&f);
                int k = 0; for (auto &s : seen) if (s.first == f) k = ++s.second;
                if (!k) seen.push_back({ f, 0 });
                std::u16string n = u"/";
                if (k) { n += u"["; n += (char16_t)('0' + k); n += u"]"; }
                en->s.push_back(n + short_name(f));
            }
            release_all(roots);
        } else {
            IWICMetadataReader_ *r = blocks[0];
            UINT n = 0; r->GetCount(&n);
            for (UINT i = 0; i < n; i++) {
                PROPVARIANT id, v; memset(&id, 0, sizeof id); memset(&v, 0, sizeof v);
                if (r->GetValueByIndex(i, nullptr, &id, &v) != S_OK) continue;
                if (IWICMetadataReader_ *c = as_reader(v)) { GUID f = {}; c->GetMetadataFormat(&f); c->Release(); en->s.push_back(u"/" + short_name(f)); }
                else en->s.push_back(u"/" + id_to_query(id));
                wic_pv_clear(&id); wic_pv_clear(&v);
            }
        }
        *e = en;
        return S_OK;
    }
};

class BlockReader final : public tt::Com<BlockReader, IWICMetadataBlockReader_> {
public:
    tt::IUnknown *owner; GUID container; std::vector<IWICMetadataReader_ *> blocks;
    ~BlockReader() { for (auto *b : blocks) b->Release(); owner->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **o) override
    {
        if (!o || !tt_mem_writable(o, sizeof(*o))) return E_POINTER;
        *o = nullptr;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_POINTER;
        if (*piid == IID_IWICMetadataBlockReader) { AddRef(); *o = this; return S_OK; }
        return owner->QueryInterface(*piid, o);   /* a tear-off: the owner is the identity */
    }
    HRESULT WINAPI GetContainerFormat(GUID *g) override { if (!g) return E_INVALIDARG; *g = container; return S_OK; }
    HRESULT WINAPI GetCount(UINT *n) override { if (!n) return E_INVALIDARG; *n = (UINT)blocks.size(); return S_OK; }
    HRESULT WINAPI GetReaderByIndex(UINT i, IWICMetadataReader_ **r) override
    {
        if (!r) return E_INVALIDARG;
        if (i >= blocks.size()) { *r = nullptr; return WINCODEC_ERR_VALUEOUTOFRANGE; }
        blocks[i]->AddRef(); *r = blocks[i];
        return S_OK;
    }
    HRESULT WINAPI GetEnumerator(IEnumUnknown_ **e) override
    {
        if (!e) return E_INVALIDARG;
        std::vector<tt::IUnknown *> v;
        for (auto *b : blocks) { b->AddRef(); v.push_back(b); }
        return wic_create_enum_unknown(std::move(v), e);
    }
};

class QueryWriter final : public tt::Com<QueryWriter, IWICMetadataQueryWriter_> {
public:
    GUID container;
    IWICMetadataBlockWriter_ *block_writer = nullptr;
    IWICMetadataReader_ *nested_reader = nullptr;
    std::u16string location = u"/";
    std::vector<std::pair<std::u16string, PROPVARIANT>> items;
    ~QueryWriter()
    {
        if (block_writer) block_writer->Release();
        if (nested_reader) nested_reader->Release();
        for (auto &i : items) wic_pv_clear(&i.second);
    }
    static QueryWriter *make_nested(IWICMetadataReader_ *r, const std::u16string &loc)
    {
        QueryWriter *q = new (std::nothrow) QueryWriter();
        if (!q) return nullptr;
        r->GetMetadataFormat(&q->container);
        r->AddRef();
        q->nested_reader = r;
        q->location = loc;
        return q;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **o) override { return qi(iid, o, { &IID_IWICMetadataQueryWriter, &IID_IWICMetadataQueryReader }); }
    HRESULT WINAPI GetContainerFormat(GUID *g) override { if (!g) return E_INVALIDARG; *g = container; return S_OK; }
    HRESULT WINAPI GetLocation(UINT cch, WCHAR *s, UINT *actual) override
    {
        HRESULT hr = wic_copy_string((const WCHAR *)location.c_str(), cch, s, actual);
        return hr == WINCODEC_ERR_INSUFFICIENTBUFFER ? WIC_HR_WIN32(122) : hr;
    }
    HRESULT WINAPI GetMetadataByName(const WCHAR *name, PROPVARIANT *v) override
    {
        if (!name) return E_INVALIDARG;
        if (block_writer || nested_reader) {
            QueryReader *qr = nullptr;
            if (block_writer) {
                GUID c = {};
                HRESULT hr = block_writer->GetContainerFormat(&c);
                if (FAILED(hr)) return hr;
                qr = new (std::nothrow) QueryReader();
                if (!qr) return E_OUTOFMEMORY;
                qr->container = c;
                block_writer->AddRef();
                qr->block_reader = block_writer;
            } else {
                qr = QueryReader::make_nested(nested_reader, location);
                if (!qr) return E_OUTOFMEMORY;
            }
            qr->as_writer = true;
            HRESULT hr = qr->GetMetadataByName(name, v);
            qr->Release();
            return hr;
        }
        for (auto &i : items)
            if (!wcsicmp_((const WCHAR *)i.first.c_str(), name)) return v ? wic_pv_copy(v, &i.second) : S_OK;
        return WINCODEC_ERR_PROPERTYNOTFOUND;
    }
    HRESULT WINAPI GetEnumerator(IEnumString_ **e) override
    {
        if (!e) return E_INVALIDARG;
        if (block_writer) {
            IWICMetadataQueryReader_ *qr = nullptr;
            HRESULT hr = wic_query_reader_from_block_reader(block_writer, &qr);
            if (FAILED(hr)) return hr;
            hr = qr->GetEnumerator(e);
            qr->Release();
            return hr;
        }
        if (nested_reader) {
            QueryReader *qr = QueryReader::make_nested(nested_reader, location);
            if (!qr) { *e = nullptr; return E_OUTOFMEMORY; }
            HRESULT hr = qr->GetEnumerator(e);
            qr->Release();
            return hr;
        }
        EnumStrings *en = new (std::nothrow) EnumStrings();
        if (!en) { *e = nullptr; return E_OUTOFMEMORY; }
        for (auto &i : items) en->s.push_back(i.first);
        *e = en;
        return S_OK;
    }
    IWICMetadataWriter_ *find_root_writer(const GUID &fmt, int idx, UINT *out_idx) const
    {
        UINT cnt = 0;
        if (FAILED(block_writer->GetCount(&cnt))) return nullptr;
        int k = 0;
        for (UINT i = 0; i < cnt; i++) {
            IWICMetadataWriter_ *w = nullptr;
            if (SUCCEEDED(block_writer->GetWriterByIndex(i, &w)) && w) {
                GUID f = {};
                w->GetMetadataFormat(&f);
                if (f == fmt && k++ == idx) { if (out_idx) *out_idx = i; return w; }
                w->Release();
            }
        }
        return nullptr;
    }
    static IWICMetadataWriter_ *find_child_writer(IWICMetadataWriter_ *parent, const GUID &fmt, int idx)
    {
        UINT cnt = 0;
        if (FAILED(parent->GetCount(&cnt))) return nullptr;
        int k = 0;
        for (UINT i = 0; i < cnt; i++) {
            PROPVARIANT iv = {};
            if (parent->GetValueByIndex(i, nullptr, nullptr, &iv) == S_OK) {
                if (iv.vt == VT_UNKNOWN && iv.punkVal) {
                    IWICMetadataWriter_ *cw = nullptr;
                    if (((tt::IUnknown *)iv.punkVal)->QueryInterface(IID_IWICMetadataWriter, (void **)&cw) == S_OK) {
                        GUID cf = {};
                        cw->GetMetadataFormat(&cf);
                        if (cf == fmt && k++ == idx) { wic_pv_clear(&iv); return cw; }
                        cw->Release();
                    }
                }
                wic_pv_clear(&iv);
            }
        }
        return nullptr;
    }
    HRESULT WINAPI SetMetadataByName(const WCHAR *name, const PROPVARIANT *v) override
    {
        if (!name || !v) return E_INVALIDARG;
        if (name[0] != '/') return WINCODEC_ERR_PROPERTYNOTSUPPORTED;
        if (block_writer) {
            const char16_t *p = (const char16_t *)name + 1;
            QElem e;
            HRESULT hr = parse_elem(p, e);
            if (FAILED(hr)) { wic_pv_clear(&e.id); return hr; }
            if (*p && *p != '/') { wic_pv_clear(&e.id); return WINCODEC_ERR_INVALIDQUERYREQUEST; }
            GUID root_fmt = {};
            if (e.is_id || !wic_short_name_to_guid((const WCHAR *)e.name.c_str(), e.name.size(), &root_fmt)) {
                wic_pv_clear(&e.id);
                return WINCODEC_ERR_PROPERTYNOTSUPPORTED;
            }
            wic_pv_clear(&e.id);
            for (const char16_t *vp = p; *vp == '/'; ) {
                vp++;
                QElem se;
                hr = parse_elem(vp, se);
                wic_pv_clear(&se.id);
                if (FAILED(hr)) return hr;
                if (*vp && *vp != '/') return WINCODEC_ERR_INVALIDQUERYREQUEST;
                if (*vp == '/') {
                    GUID cf = {};
                    if (se.is_id || !wic_short_name_to_guid((const WCHAR *)se.name.c_str(), se.name.size(), &cf))
                        return WINCODEC_ERR_PROPERTYNOTFOUND;
                }
            }
            UINT match_idx = 0;
            IWICMetadataWriter_ *cur = find_root_writer(root_fmt, e.index, &match_idx);
            if (!*p) {
                if (v->vt == VT_UNKNOWN && v->punkVal) {
                    IWICMetadataWriter_ *nw = nullptr;
                    if (((tt::IUnknown *)v->punkVal)->QueryInterface(IID_IWICMetadataWriter, (void **)&nw) == S_OK) {
                        hr = cur ? block_writer->SetWriterByIndex(match_idx, nw) : block_writer->AddWriter(nw);
                        nw->Release();
                        if (cur) cur->Release();
                        return hr;
                    }
                }
                if (!cur) {
                    if (e.index != 0) return WINCODEC_ERR_PROPERTYNOTFOUND;
                    hr = wic_create_metadata_writer(&root_fmt, nullptr, 0, &cur);
                    if (FAILED(hr)) return hr;
                    hr = block_writer->AddWriter(cur);
                    cur->Release();
                    return hr;
                }
                cur->Release();
                return S_OK;
            }
            if (!cur) {
                if (e.index != 0) return WINCODEC_ERR_PROPERTYNOTFOUND;
                hr = wic_create_metadata_writer(&root_fmt, nullptr, 0, &cur);
                if (FAILED(hr)) return hr;
                hr = block_writer->AddWriter(cur);
                if (FAILED(hr)) { cur->Release(); return hr; }
            }
            while (*p == '/') {
                p++;
                QElem se;
                hr = parse_elem(p, se);
                if (FAILED(hr)) { wic_pv_clear(&se.id); cur->Release(); return hr; }
                if (*p && *p != '/') { wic_pv_clear(&se.id); cur->Release(); return WINCODEC_ERR_INVALIDQUERYREQUEST; }
                if (*p == '/') {
                    GUID cf = {};
                    IWICMetadataWriter_ *child = nullptr;
                    if (!se.is_id && wic_short_name_to_guid((const WCHAR *)se.name.c_str(), se.name.size(), &cf)) {
                        child = find_child_writer(cur, cf, se.index);
                        if (!child && se.index == 0) {
                            hr = wic_create_metadata_writer(&cf, nullptr, 0, &child);
                            if (SUCCEEDED(hr)) {
                                PROPVARIANT empty_schema = {};
                                PROPVARIANT id = wic_pv_wstr((const WCHAR *)se.name.c_str());
                                PROPVARIANT uv = {}; uv.vt = VT_UNKNOWN; uv.punkVal = child;
                                hr = cur->SetValue(&empty_schema, &id, &uv);
                                wic_pv_clear(&id);
                                if (FAILED(hr)) { child->Release(); child = nullptr; }
                            }
                        }
                    }
                    wic_pv_clear(&se.id);
                    if (!child) { cur->Release(); return FAILED(hr) ? hr : WINCODEC_ERR_PROPERTYNOTFOUND; }
                    cur->Release();
                    cur = child;
                    continue;
                }
                if (!se.is_id) se.id = wic_pv_wstr((const WCHAR *)se.name.c_str());
                PROPVARIANT empty_schema = {};
                hr = cur->SetValue(&empty_schema, &se.id, v);
                wic_pv_clear(&se.id);
                cur->Release();
                return hr;
            }
            cur->Release();
            return WINCODEC_ERR_INVALIDQUERYREQUEST;
        }
        if (nested_reader) {
            IWICMetadataWriter_ *cur = nullptr;
            if (nested_reader->QueryInterface(IID_IWICMetadataWriter, (void **)&cur) != S_OK || !cur)
                return WINCODEC_ERR_UNSUPPORTEDOPERATION;
            const char16_t *p = (const char16_t *)name;
            while (*p == '/') {
                p++;
                QElem se;
                HRESULT hr = parse_elem(p, se);
                if (FAILED(hr)) { wic_pv_clear(&se.id); cur->Release(); return hr; }
                if (*p && *p != '/') { wic_pv_clear(&se.id); cur->Release(); return WINCODEC_ERR_INVALIDQUERYREQUEST; }
                if (*p == '/') {
                    GUID cf = {};
                    IWICMetadataWriter_ *child = (!se.is_id && wic_short_name_to_guid((const WCHAR *)se.name.c_str(), se.name.size(), &cf))
                                                 ? find_child_writer(cur, cf, se.index) : nullptr;
                    wic_pv_clear(&se.id);
                    cur->Release();
                    if (!child) return WINCODEC_ERR_PROPERTYNOTFOUND;
                    cur = child;
                    continue;
                }
                if (!se.is_id) se.id = wic_pv_wstr((const WCHAR *)se.name.c_str());
                PROPVARIANT empty_schema = {};
                hr = cur->SetValue(&empty_schema, &se.id, v);
                wic_pv_clear(&se.id);
                cur->Release();
                return hr;
            }
            cur->Release();
            return WINCODEC_ERR_INVALIDQUERYREQUEST;
        }
        PROPVARIANT c;
        HRESULT hr = wic_pv_copy(&c, v);
        if (FAILED(hr)) return hr;
        for (auto &i : items)
            if (!wcsicmp_((const WCHAR *)i.first.c_str(), name)) { wic_pv_clear(&i.second); i.second = c; return S_OK; }
        items.push_back({ std::u16string((const char16_t *)name), c });
        return S_OK;
    }
    HRESULT WINAPI RemoveMetadataByName(const WCHAR *name) override
    {
        if (!name) return E_INVALIDARG;
        if (block_writer) {
            const char16_t *p = (const char16_t *)name;
            if (*p != '/') return WINCODEC_ERR_PROPERTYNOTSUPPORTED;
            p++;
            QElem e;
            HRESULT hr = parse_elem(p, e);
            if (FAILED(hr)) { wic_pv_clear(&e.id); return hr; }
            if (*p && *p != '/') { wic_pv_clear(&e.id); return WINCODEC_ERR_INVALIDQUERYREQUEST; }
            GUID root_fmt = {};
            if (e.is_id || !wic_short_name_to_guid((const WCHAR *)e.name.c_str(), e.name.size(), &root_fmt)) {
                wic_pv_clear(&e.id);
                return WINCODEC_ERR_PROPERTYNOTFOUND;
            }
            wic_pv_clear(&e.id);
            UINT match_idx = 0;
            IWICMetadataWriter_ *cur = find_root_writer(root_fmt, e.index, &match_idx);
            if (!cur) return WINCODEC_ERR_PROPERTYNOTFOUND;
            if (!*p) { cur->Release(); return block_writer->RemoveWriterByIndex(match_idx); }
            while (*p == '/') {
                p++;
                QElem se;
                hr = parse_elem(p, se);
                if (FAILED(hr)) { wic_pv_clear(&se.id); cur->Release(); return hr; }
                if (*p && *p != '/') { wic_pv_clear(&se.id); cur->Release(); return WINCODEC_ERR_INVALIDQUERYREQUEST; }
                if (*p == '/') {
                    GUID cf = {};
                    IWICMetadataWriter_ *child = (!se.is_id && wic_short_name_to_guid((const WCHAR *)se.name.c_str(), se.name.size(), &cf))
                                                 ? find_child_writer(cur, cf, se.index) : nullptr;
                    wic_pv_clear(&se.id);
                    cur->Release();
                    if (!child) return WINCODEC_ERR_PROPERTYNOTFOUND;
                    cur = child;
                    continue;
                }
                if (!se.is_id) se.id = wic_pv_wstr((const WCHAR *)se.name.c_str());
                PROPVARIANT empty_schema = {};
                hr = cur->RemoveValue(&empty_schema, &se.id);
                wic_pv_clear(&se.id);
                cur->Release();
                return hr;
            }
            cur->Release();
            return WINCODEC_ERR_INVALIDQUERYREQUEST;
        }
        if (nested_reader) {
            const char16_t *p = (const char16_t *)name;
            if (*p != '/') return WINCODEC_ERR_PROPERTYNOTSUPPORTED;
            IWICMetadataWriter_ *cur = nullptr;
            if (nested_reader->QueryInterface(IID_IWICMetadataWriter, (void **)&cur) != S_OK || !cur)
                return WINCODEC_ERR_UNSUPPORTEDOPERATION;
            while (*p == '/') {
                p++;
                QElem se;
                HRESULT hr = parse_elem(p, se);
                if (FAILED(hr)) { wic_pv_clear(&se.id); cur->Release(); return hr; }
                if (*p && *p != '/') { wic_pv_clear(&se.id); cur->Release(); return WINCODEC_ERR_INVALIDQUERYREQUEST; }
                if (*p == '/') {
                    GUID cf = {};
                    IWICMetadataWriter_ *child = (!se.is_id && wic_short_name_to_guid((const WCHAR *)se.name.c_str(), se.name.size(), &cf))
                                                 ? find_child_writer(cur, cf, se.index) : nullptr;
                    wic_pv_clear(&se.id);
                    cur->Release();
                    if (!child) return WINCODEC_ERR_PROPERTYNOTFOUND;
                    cur = child;
                    continue;
                }
                if (!se.is_id) se.id = wic_pv_wstr((const WCHAR *)se.name.c_str());
                PROPVARIANT empty_schema = {};
                hr = cur->RemoveValue(&empty_schema, &se.id);
                wic_pv_clear(&se.id);
                cur->Release();
                return hr;
            }
            cur->Release();
            return WINCODEC_ERR_INVALIDQUERYREQUEST;
        }
        for (size_t k = 0; k < items.size(); k++)
            if (!wcsicmp_((const WCHAR *)items[k].first.c_str(), name)) { wic_pv_clear(&items[k].second); items.erase(items.begin() + k); return S_OK; }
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
    MetaReader *r = new MetaReader();
    r->fmt = fmt; r->items = std::move(items);
    if (const GUID *c = find_reader_clsid(fmt)) { r->clsid = *c; r->has_clsid = true; }
    return r;
}
IWICMetadataQueryReader_ *wic_query_reader(const GUID &container, std::vector<IWICMetadataReader_ *> blocks)
{
    QueryReader *q = new QueryReader();
    q->container = container; q->blocks = std::move(blocks);
    return q;
}
IWICMetadataBlockReader_ *wic_block_reader(tt::IUnknown *owner, const GUID &container, std::vector<IWICMetadataReader_ *> blocks)
{
    BlockReader *b = new BlockReader();
    owner->AddRef(); b->owner = owner; b->container = container; b->blocks = std::move(blocks);
    return b;
}
IWICMetadataQueryWriter_ *wic_query_writer(const GUID &container) { QueryWriter *w = new QueryWriter(); w->container = container; return w; }
bool wic_query_writer_items(IWICMetadataQueryWriter_ *w, std::vector<std::pair<std::u16string, PROPVARIANT>> &out)
{
    out.clear();
    IEnumString_ *e = nullptr;
    if (!w || w->GetEnumerator(&e) != S_OK) return false;
    WCHAR *name; ULONG got;
    while (e->Next(1, &name, &got) == S_OK && got) {
        PROPVARIANT v; memset(&v, 0, sizeof v);
        if (w->GetMetadataByName(name, &v) == S_OK) out.push_back({ std::u16string((const char16_t *)name), v });
        tt_heap_free(name);
    }
    e->Release();
    return true;
}

/* ===================================================================== IFDs (TIFF, EXIF) */
static uint16_t g16(const BYTE *p, bool le) { return le ? (uint16_t)(p[0] | p[1] << 8) : (uint16_t)(p[0] << 8 | p[1]); }
static uint32_t g32(const BYTE *p, bool le) { return le ? (uint32_t)(p[0] | p[1] << 8 | p[2] << 16 | (uint32_t)p[3] << 24) : ((uint32_t)p[0] << 24 | p[1] << 16 | p[2] << 8 | p[3]); }

struct ifd_budget {
    size_t bytes_left;
    size_t items_left;
};

static IWICMetadataReader_ *parse_ifd(const BYTE *t, size_t n, size_t off, bool le, const GUID &fmt, int depth, ifd_budget &budget, IStream_ *src_stream = nullptr, DWORD opts = 0)
{
    std::vector<wic_item> items;
    if (depth < 4 && off <= n && n - off >= 2) {
        unsigned count = g16(t + off, le);
        size_t max_cnt = std::min<size_t>(count, (n - off - 2) / 12);
        for (size_t i = 0; i < max_cnt && budget.items_left > 0; i++) {
            const BYTE *e = t + off + 2 + 12 * i;
            uint16_t tag = g16(e, le), type = g16(e + 2, le);
            uint32_t cnt = g32(e + 4, le);
            static const BYTE sizes[] = { 0, 1, 1, 2, 4, 8, 1, 1, 2, 4, 8, 4, 8, 4 };
            if (type == 0 || type > 13 || !cnt) continue;
            uint64_t bytes = (uint64_t)sizes[type] * cnt;
            const BYTE *d = bytes <= 4 ? e + 8 : nullptr;
            if (!d) { uint32_t o = g32(e + 8, le); if (o > n || bytes > n - o) continue; d = t + o; }
            wic_item it; memset(&it, 0, sizeof it);
            it.id = wic_pv_ui(VT_UI2, tag);
            if ((tag == 34665 || tag == 34853 || tag == 40965) && (type == 4 || type == 13)) {
                const GUID &sub = tag == 34665 ? GUID_MetadataFormatExif : tag == 34853 ? GUID_MetadataFormatGps : GUID_MetadataFormatInterop;
                budget.items_left--;
                uint32_t sub_off = g32(d, le);
                IWICMetadataReader_ *sub_r = parse_ifd(t, n, sub_off, le, sub, depth + 1, budget, src_stream, opts);
                if (sub_r && src_stream && !(opts & 0x00010000u)) {
                    IWICStream_ *sub_stm = nullptr;
                    if (SUCCEEDED(wic_create_stream(&sub_stm)) && sub_stm) {
                        if (SUCCEEDED(sub_stm->InitializeFromIStream(src_stream))) {
                            auto *mr = static_cast<MetaReader *>(sub_r);
                            mr->stream = sub_stm;
                            mr->load_pos = sub_off;
                            mr->persist_opts = opts;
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
                size_t cost = l + 1;
                if (cost > budget.bytes_left) continue;
                it.value = wic_pv_str((const char *)d, l);
                if (it.value.vt == VT_EMPTY) break;
                budget.bytes_left -= cost;
                budget.items_left--;
                items.push_back(it);
                continue;
            }
            case 3: vt = VT_UI2; break;
            case 4: case 13: vt = VT_UI4; break;
            case 5: vt = VT_UI8; break;
            case 6: vt = VT_I1; break;
            case 7: {
                if (cnt > budget.bytes_left) continue;
                it.value = wic_pv_blob(VT_BLOB, d, cnt);
                if (it.value.vt == VT_EMPTY) break;
                budget.bytes_left -= cnt;
                budget.items_left--;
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
                if (bytes > budget.bytes_left) continue;
                BYTE *raw = (BYTE *)co_alloc((size_t)bytes);
                if (!raw) break;
                for (uint32_t k = 0; k < cnt; k++) { uint64_t v = elem(k); memcpy(raw + (size_t)k * es, &v, es); }
                it.value.vt = (USHORT)(VT_VECTOR | vt);
                it.value.blob.cbSize = cnt;
                it.value.blob.pBlobData = raw;
                budget.bytes_left -= (size_t)bytes;
            }
            budget.items_left--;
            items.push_back(it);
        }
    }
    return wic_meta_reader(fmt, std::move(items));
}

static IWICMetadataReader_ *wic_parse_ifd_ex(const BYTE *tiff, size_t n, size_t off, bool le, const GUID &fmt, IStream_ *src_stream, DWORD opts)
{
    constexpr size_t MAX_META_BYTES = 32u << 20;
    size_t byte_cap = n < (MAX_META_BYTES - 65536) / 4 ? n * 4 + 65536 : MAX_META_BYTES;
    ifd_budget budget{ byte_cap, 8192 };
    return parse_ifd(tiff, n, off, le, fmt, 0, budget, src_stream, opts);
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
static const BYTE pat_app0_b[5] = { 'J', 'F', 'I', 'F', 0 };
static const BYTE pat_png_m[8]  = { 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff };
static const BYTE pat_gif_lsd_b[6] = { 'G', 'I', 'F', '8', '9', 'a' };
static const BYTE pat_gif_lsd_m[6] = { 0xff, 0xff, 0xff, 0xff, 0, 0xff };
static const BYTE pat_gif_imd_b[1] = { 0x2c };
static const BYTE pat_gif_gce_b[2] = { 0x21, 0xf9 };
static const BYTE pat_gif_ape_b[2] = { 0x21, 0xff };
static const BYTE pat_gif_cmt_b[2] = { 0x21, 0xfe };
static const BYTE pat_app1_b[6]    = { 'E', 'x', 'i', 'f', 0, 0 };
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
static const MetaPatDef p_app0[] = { { &GUID_ContainerFormatJpeg, 0, 5, pat_app0_b, pat_ff_m, 0 } };
static const MetaPatDef p_lsd[]  = { { &GUID_ContainerFormatGif, 0, 6, pat_gif_lsd_b, pat_gif_lsd_m, 0 } };
static const MetaPatDef p_imd[]  = { { &GUID_ContainerFormatGif, 0, 1, pat_gif_imd_b, pat_ff_m, 0 } };
static const MetaPatDef p_gce[]  = { { &GUID_ContainerFormatGif, 0, 2, pat_gif_gce_b, pat_ff_m, 0 } };
static const MetaPatDef p_ape[]  = { { &GUID_ContainerFormatGif, 0, 2, pat_gif_ape_b, pat_ff_m, 0 } };
static const MetaPatDef p_cmt[]  = { { &GUID_ContainerFormatGif, 0, 2, pat_gif_cmt_b, pat_ff_m, 0 } };
static const MetaPatDef p_app1[] = { { &GUID_ContainerFormatJpeg, 0, 6, pat_app1_b, pat_ff_m, 0 } };
static const MetaPatDef p_xmp_struct[] = { { &GUID_MetadataFormatXMP, 0, 1, pat_xmp_s_b, pat_xmp_s_m, 0 } };

static const MetaHandlerDef meta_handlers[] = {
    { &CLSID_WICUnknownMetadataReader,    &GUID_MetadataFormatUnknown,    "Unknown Metadata Reader",     false, nullptr, 0, nullptr, 0 },
    { &CLSID_WICLSDMetadataReader,        &GUID_MetadataFormatLSD,        "LSD Metadata Reader",         false, c_gif, 1, p_lsd, 1 },
    { &CLSID_WICIMDMetadataReader,        &GUID_MetadataFormatIMD,        "IMD Metadata Reader",         false, c_gif, 1, p_imd, 1 },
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
    HRESULT WINAPI GetComponentType(DWORD *t) override { if (!t) return E_INVALIDARG; *t = h->writer ? WICMetadataWriter : WICMetadataReader; return S_OK; }
    HRESULT WINAPI GetCLSID(GUID *g) override { if (!g) return E_INVALIDARG; *g = *h->clsid; return S_OK; }
    HRESULT WINAPI GetSigningStatus(DWORD *s) override { if (!s) return E_INVALIDARG; *s = 1; return S_OK; }
    HRESULT WINAPI GetAuthor(UINT cch, WCHAR *s, UINT *a) override { return copy_ascii_meta("Microsoft", cch, s, a); }
    HRESULT WINAPI GetVendorGUID(GUID *g) override { if (!g) return E_INVALIDARG; *g = GUID_VendorMicrosoft; return S_OK; }
    HRESULT WINAPI GetVersion(UINT cch, WCHAR *s, UINT *a) override { return copy_ascii_meta("1.0.0.0", cch, s, a); }
    HRESULT WINAPI GetSpecVersion(UINT cch, WCHAR *s, UINT *a) override { return copy_ascii_meta("1.0.0.0", cch, s, a); }
    HRESULT WINAPI GetFriendlyName(UINT cch, WCHAR *s, UINT *a) override { return copy_ascii_meta(h->name, cch, s, a); }
    HRESULT WINAPI GetMetadataFormat(GUID *g) override { if (!g) return E_INVALIDARG; *g = *h->fmt; return S_OK; }
    HRESULT WINAPI GetContainerFormats(UINT count, GUID *fmts, UINT *actual) override
    {
        if (!actual || (count && !fmts)) return E_INVALIDARG;
        if (!fmts) { *actual = h->ncontainers; return S_OK; }
        UINT k = std::min(count, h->ncontainers);
        for (UINT i = 0; i < k; i++) fmts[i] = *h->containers[i];
        *actual = k;
        return S_OK;
    }
    HRESULT WINAPI GetDeviceManufacturer(UINT cch, WCHAR *s, UINT *a) override { return copy_ascii_meta("", cch, s, a); }
    HRESULT WINAPI GetDeviceModels(UINT cch, WCHAR *s, UINT *a) override { return copy_ascii_meta("", cch, s, a); }
    HRESULT WINAPI DoesRequireFullStream(BOOL *r) override { if (!r) return E_INVALIDARG; *r = FALSE; return S_OK; }
    HRESULT WINAPI DoesSupportPadding(BOOL *r) override { if (!r) return E_INVALIDARG; *r = FALSE; return S_OK; }
    HRESULT WINAPI DoesRequireFixedSize(BOOL *r) override { if (!r) return E_INVALIDARG; *r = FALSE; return S_OK; }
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
        if (!container || !count || !actual) return E_INVALIDARG;
        UINT cnt = 0;
        uint64_t total = 0;
        for (UINT i = 0; i < h->npats; i++) {
            if (*h->pats[i].container != *container) continue;
            cnt++;
            total += sizeof(WICMetadataPattern) + 2ull * h->pats[i].len;
        }
        if (!cnt) return WINCODEC_ERR_COMPONENTNOTFOUND;
        if (total > 0xffffffffull) return WIC_E_OVERFLOW;
        *count = cnt;
        *actual = (UINT)total;
        if (!p) return S_OK;
        if (size < total) return WINCODEC_ERR_INSUFFICIENTBUFFER;
        BYTE *extra = (BYTE *)(p + cnt);
        UINT idx = 0;
        for (UINT i = 0; i < h->npats; i++) {
            if (*h->pats[i].container != *container) continue;
            p[idx].Position = h->pats[i].pos;
            p[idx].Length = h->pats[i].len;
            p[idx].Pattern = extra;
            memcpy(extra, h->pats[i].pat, h->pats[i].len);
            extra += h->pats[i].len;
            p[idx].Mask = extra;
            memcpy(extra, h->pats[i].mask, h->pats[i].len);
            extra += h->pats[i].len;
            p[idx].DataOffset = h->pats[i].data_off;
            idx++;
        }
        return S_OK;
    }
    HRESULT WINAPI MatchesPattern(const GUID *container, IStream_ *s, BOOL *r) override
    {
        if (!container || !s || !r) return E_INVALIDARG;
        *r = FALSE;
        uint64_t saved = 0, np = 0;
        s->Seek(0, 1, &saved);
        for (UINT i = 0; i < h->npats; i++) {
            if (*h->pats[i].container != *container) continue;
            const MetaPatDef &pd = h->pats[i];
            if (pd.len > 64) continue;
            BYTE buf[64];
            if (FAILED(s->Seek((int64_t)(saved + pd.pos), 0, &np))) continue;
            ULONG got = 0;
            if (FAILED(s->Read(buf, pd.len, &got)) || got < pd.len) continue;
            bool ok = true;
            for (UINT k = 0; k < pd.len; k++) if ((buf[k] & pd.mask[k]) != (pd.pat[k] & pd.mask[k])) { ok = false; break; }
            if (ok) { *r = TRUE; break; }
        }
        s->Seek((int64_t)saved, 0, &np);
        return S_OK;
    }
    HRESULT WINAPI CreateInstance(IWICMetadataReader_ **r) override
    {
        if (!r) return E_INVALIDARG;
        *r = nullptr;
        MetaReader *m = make_handler(h);
        if (!m) return E_OUTOFMEMORY;
        *r = m;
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
        (void)size; (void)hdr;
        if (!container || !actual) return E_INVALIDARG;
        return WINCODEC_ERR_COMPONENTNOTFOUND;
    }
    HRESULT WINAPI CreateInstance(IWICMetadataWriter_ **w) override
    {
        if (!w) return E_INVALIDARG;
        *w = nullptr;
        MetaReader *m = make_handler(h);
        if (!m) return E_OUTOFMEMORY;
        *w = m;
        return S_OK;
    }
};

template <size_t I> static HRESULT meta_handler_class(const GUID &iid, void **out)
{
    if (!out) return E_POINTER;
    *out = nullptr;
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
    if (!out) return E_INVALIDARG;
    *out = nullptr;
    for (const auto &h : meta_handlers) {
        if (*h.clsid == clsid) {
            if (h.writer) *out = new MetadataWriterInfo(&h);
            else *out = new MetadataReaderInfo(&h);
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
    if (!fmt || !out) return E_INVALIDARG;
    *out = nullptr;
    const MetaHandlerDef *found = nullptr;
    for (const auto &h : meta_handlers)
        if (!h.writer && *h.fmt == *fmt) { found = &h; break; }
    if (!found) {
        if (opts & WICMetadataCreationFailUnknown) return WINCODEC_ERR_COMPONENTNOTFOUND;
        found = &meta_handlers[0];   /* CLSID_WICUnknownMetadataReader */
    }
    MetaReader *r = make_handler(found);
    if (!r) return E_OUTOFMEMORY;
    if (s) {
        HRESULT hr = r->load_stream(s, vendor, opts & 0xffffu);
        if (FAILED(hr)) { r->Release(); return hr; }
    }
    *out = r;
    return S_OK;
}

HRESULT wic_create_metadata_reader_from_container(const GUID *container, const GUID *vendor, DWORD opts, IStream_ *s, IWICMetadataReader_ **out)
{
    if (!container || !s || !out) return E_INVALIDARG;
    *out = nullptr;
    uint64_t saved = 0, np = 0;
    s->Seek(0, 1, &saved);
    const MetaHandlerDef *found = nullptr;
    for (const auto &h : meta_handlers) {
        if (h.writer || !h.npats) continue;
        for (UINT i = 0; i < h.npats; i++) {
            if (*h.pats[i].container != *container) continue;
            const MetaPatDef &pd = h.pats[i];
            if (pd.len > 64) continue;
            BYTE buf[64];
            if (FAILED(s->Seek((int64_t)(saved + pd.pos), 0, &np))) continue;
            ULONG got = 0;
            if (FAILED(s->Read(buf, pd.len, &got)) || got < pd.len) continue;
            bool ok = true;
            for (UINT k = 0; k < pd.len; k++) if ((buf[k] & pd.mask[k]) != (pd.pat[k] & pd.mask[k])) { ok = false; break; }
            if (ok) { found = &h; break; }
        }
        if (found) break;
    }
    s->Seek((int64_t)saved, 0, &np);
    if (!found) {
        if (opts & WICMetadataCreationFailUnknown) return WINCODEC_ERR_COMPONENTNOTFOUND;
        found = &meta_handlers[0];   /* Unknown */
    }
    MetaReader *r = make_handler(found);
    if (!r) return E_OUTOFMEMORY;
    HRESULT hr = r->load_stream(s, vendor, opts & 0xffffu);
    if (FAILED(hr)) { r->Release(); return hr; }
    *out = r;
    return S_OK;
}

HRESULT wic_create_metadata_writer(const GUID *fmt, const GUID *vendor, DWORD opts, IWICMetadataWriter_ **out)
{
    (void)vendor;
    if (!fmt || !out) return E_INVALIDARG;
    *out = nullptr;
    const MetaHandlerDef *found = nullptr;
    for (const auto &h : meta_handlers)
        if (h.writer && *h.fmt == *fmt) { found = &h; break; }
    if (!found) {
        if (opts & WICMetadataCreationFailUnknown) return WINCODEC_ERR_COMPONENTNOTFOUND;
        for (const auto &h : meta_handlers)
            if (h.writer && *h.clsid == CLSID_WICUnknownMetadataWriter) { found = &h; break; }
    }
    if (!found) return WINCODEC_ERR_COMPONENTNOTFOUND;
    MetaReader *w = make_handler(found);
    if (!w) return E_OUTOFMEMORY;
    *out = w;
    return S_OK;
}

HRESULT wic_create_metadata_writer_from_reader(IWICMetadataReader_ *r, const GUID *vendor, IWICMetadataWriter_ **out)
{
    if (!r || !out) return E_INVALIDARG;
    *out = nullptr;
    GUID fmt = {};
    HRESULT hr = r->GetMetadataFormat(&fmt);
    if (FAILED(hr)) return hr;
    IWICMetadataWriter_ *w = nullptr;
    hr = wic_create_metadata_writer(&fmt, vendor, 0, &w);
    if (FAILED(hr)) return hr;
    auto *mr = static_cast<MetaReader *>(w);
    if (fmt != GUID_MetadataFormatUnknown) mr->fmt = fmt;
    IWICStreamProvider_ *sp = nullptr;
    if (SUCCEEDED(r->QueryInterface(IID_IWICStreamProvider, (void **)&sp)) && sp) {
        DWORD popts = 0;
        if (SUCCEEDED(sp->GetPersistOptions(&popts))) mr->persist_opts = popts;
        GUID pv = {};
        if (SUCCEEDED(sp->GetPreferredVendorGUID(&pv))) mr->vendor = pv;
        IStream_ *src_stm = nullptr;
        if (SUCCEEDED(sp->GetStream(&src_stm)) && src_stm) {
            uint64_t pos = 0;
            (void)src_stm->Seek(0, 1 /* STREAM_SEEK_CUR */, &pos);
            IWICStream_ *cloned = nullptr;
            if (SUCCEEDED(wic_create_stream(&cloned)) && cloned) {
                if (SUCCEEDED(cloned->InitializeFromIStream(src_stm))) {
                    mr->stream = cloned;
                    mr->load_pos = pos;
                    cloned = nullptr;
                }
                if (cloned) cloned->Release();
            }
            src_stm->Release();
        }
        sp->Release();
    }
    UINT cnt = 0;
    if (SUCCEEDED(r->GetCount(&cnt))) {
        for (UINT i = 0; i < cnt; i++) {
            PROPVARIANT sc = {}, id = {}, val = {};
            if (SUCCEEDED(r->GetValueByIndex(i, &sc, &id, &val))) {
                w->SetValue(&sc, &id, &val);
                wic_pv_clear(&sc); wic_pv_clear(&id); wic_pv_clear(&val);
            }
        }
    }
    *out = w;
    return S_OK;
}

HRESULT wic_query_reader_from_block_reader(IWICMetadataBlockReader_ *br, IWICMetadataQueryReader_ **out)
{
    if (!br || !out) return E_INVALIDARG;
    *out = nullptr;
    GUID container = {};
    HRESULT hr = br->GetContainerFormat(&container);
    if (FAILED(hr)) return hr;
    QueryReader *q = new QueryReader();
    q->container = container;
    br->AddRef();
    q->block_reader = br;
    *out = q;
    return S_OK;
}

HRESULT wic_query_writer_from_block_writer(IWICMetadataBlockWriter_ *bw, IWICMetadataQueryWriter_ **out)
{
    if (!bw || !out) return E_INVALIDARG;
    *out = nullptr;
    GUID container = {};
    HRESULT hr = bw->GetContainerFormat(&container);
    if (FAILED(hr)) return hr;
    QueryWriter *q = new QueryWriter();
    q->container = container;
    bw->AddRef();
    q->block_writer = bw;
    *out = q;
    return S_OK;
}
