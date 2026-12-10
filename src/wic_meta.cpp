/*
 * WIC metadata: in-memory metadata readers (GIF LSD/IMD/GCE/APE/comments, PNG chunks, JPEG/TIFF IFDs),
 * block readers, the metadata query language ("/app1/ifd/{ushort=274}", "/grctlext/Delay",
 * "/[1]appext/Application") and an in-memory query writer the encoders read back.
 *
 * Values the API hands out are CoTaskMem copies (PropVariantClear frees them).
 */
#include "wic.h"
#include "nls.h"
#include <algorithm>
#include <wctype.h>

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
    case VT_LPSTR: case VT_LPWSTR: case VT_UNKNOWN: return sizeof(void *);
    }
    return 0;
}

void wic_pv_clear(PROPVARIANT *v)
{
    if (!v) return;
    switch (v->vt) {
    case VT_LPSTR: case VT_LPWSTR: case VT_CLSID: tt_heap_free(v->pwszVal); break;
    case VT_BLOB: tt_heap_free(v->blob.pBlobData); break;
    case VT_UNKNOWN: if (v->punkVal) ((tt::IUnknown *)v->punkVal)->Release(); break;
    default:
        if (v->vt & VT_VECTOR) {
            USHORT t = v->vt & VT_TYPEMASK;
            if (t == VT_LPSTR || t == VT_LPWSTR) for (ULONG i = 0; i < v->blob.cbSize; i++) tt_heap_free(((void **)(void *)v->blob.pBlobData)[i]);
            tt_heap_free(v->blob.pBlobData);
        }
    }
    memset(v, 0, sizeof *v);
}

static char *dup_str(const char *s)
{
    size_t n = strlen(s) + 1;
    char *r = (char *)co_alloc(n);
    if (r) memcpy(r, s, n);
    return r;
}
static WCHAR *dup_wstr(const WCHAR *s)
{
    size_t n = (tt_wcslen(s) + 1) * 2;
    WCHAR *r = (WCHAR *)co_alloc(n);
    if (r) memcpy(r, s, n);
    return r;
}

HRESULT wic_pv_copy(PROPVARIANT *d, const PROPVARIANT *s)
{
    *d = *s;
    switch (s->vt) {
    case VT_LPSTR:
        d->pwszVal = (WCHAR *)dup_str((const char *)s->pwszVal);
        if (!d->pwszVal) { memset(d, 0, sizeof *d); return E_OUTOFMEMORY; }
        break;
    case VT_LPWSTR:
        d->pwszVal = dup_wstr(s->pwszVal);
        if (!d->pwszVal) { memset(d, 0, sizeof *d); return E_OUTOFMEMORY; }
        break;
    case VT_CLSID:
        d->puuid = (GUID *)co_alloc(16);
        if (!d->puuid) { memset(d, 0, sizeof *d); return E_OUTOFMEMORY; }
        memcpy(d->puuid, s->puuid, 16);
        break;
    case VT_BLOB:
        d->blob.pBlobData = (BYTE *)co_alloc(s->blob.cbSize);
        if (!d->blob.pBlobData) { memset(d, 0, sizeof *d); return E_OUTOFMEMORY; }
        if (s->blob.cbSize) memcpy(d->blob.pBlobData, s->blob.pBlobData, s->blob.cbSize);
        break;
    case VT_UNKNOWN: if (s->punkVal) ((tt::IUnknown *)s->punkVal)->AddRef(); break;
    default:
        if (s->vt & VT_VECTOR) {
            USHORT t = s->vt & VT_TYPEMASK;
            size_t es = vec_elem(t), n = s->blob.cbSize;
            if (es && n > SIZE_MAX / es) { memset(d, 0, sizeof *d); return E_OUTOFMEMORY; }
            d->blob.pBlobData = (BYTE *)co_alloc(es * n);
            if (!d->blob.pBlobData) { memset(d, 0, sizeof *d); return E_OUTOFMEMORY; }
            if (t == VT_LPSTR) {
                char **dst = (char **)(void *)d->blob.pBlobData;
                char **src = (char **)(void *)s->blob.pBlobData;
                for (size_t i = 0; i < n; i++) {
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
                    dst[i] = dup_wstr(src[i]);
                    if (!dst[i]) {
                        for (size_t j = 0; j < i; j++) tt_heap_free(dst[j]);
                        tt_heap_free(d->blob.pBlobData);
                        memset(d, 0, sizeof *d);
                        return E_OUTOFMEMORY;
                    }
                }
            } else if (es && n) memcpy(d->blob.pBlobData, s->blob.pBlobData, es * n);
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
    if (a.vt != b.vt) return false;
    switch (a.vt) {
    case VT_EMPTY: return true;
    case VT_LPSTR: return !strcasecmp((const char *)a.pwszVal, (const char *)b.pwszVal);
    case VT_LPWSTR: return !wcsicmp_(a.pwszVal, b.pwszVal);
    case VT_CLSID: return *a.puuid == *b.puuid;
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
        for (; i < n; i++) if (towlower(name[i]) != (wint_t)tolower((unsigned char)s.name[i])) break;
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
static IWICMetadataReader_ *as_reader(const PROPVARIANT &v)
{
    if (v.vt != VT_UNKNOWN || !v.punkVal) return nullptr;
    IWICMetadataReader_ *r = nullptr;
    if (((tt::IUnknown *)v.punkVal)->QueryInterface(IID_IWICMetadataReader, (void **)&r) != S_OK) return nullptr;
    r->Release();   /* the item keeps it alive */
    return r;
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
        EnumItems *e = new EnumItems(owner, items); e->pos = pos; *out = e;
        return S_OK;
    }
};

class MetaReader final : public tt::Com<MetaReader, IWICMetadataReader_> {
public:
    GUID fmt;
    std::vector<wic_item> items;
    ~MetaReader() { for (auto &i : items) { wic_pv_clear(&i.schema); wic_pv_clear(&i.id); wic_pv_clear(&i.value); } }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **o) override { return qi(iid, o, { &IID_IWICMetadataReader }); }
    HRESULT WINAPI GetMetadataFormat(GUID *g) override { if (!g) return E_INVALIDARG; *g = fmt; return S_OK; }
    HRESULT WINAPI GetMetadataHandlerInfo(void **info) override { if (!info) return E_INVALIDARG; *info = nullptr; return E_NOTIMPL; }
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
            if (!wic_pv_equal(*id, i.id)) continue;
            return val ? wic_pv_copy(val, &i.value) : S_OK;
        }
        return WINCODEC_ERR_PROPERTYNOTFOUND;
    }
    HRESULT WINAPI GetEnumerator(IWICEnumMetadataItem_ **e) override
    {
        if (!e) return E_INVALIDARG;
        *e = new EnumItems(this, &items);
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
        EnumStrings *e = new EnumStrings(); e->s = s; e->pos = pos; *out = e;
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
    case VT_LPWSTR: return std::u16string((const char16_t *)id.pwszVal);
    case VT_LPSTR: { std::u16string r = u"{str="; for (const char *p = (const char *)id.pwszVal; *p; p++) r += (char16_t)(unsigned char)*p; return r + u"}"; }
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
        std::string t; for (char16_t c : type) t += (char)towlower(c);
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

class QueryReader final : public tt::Com<QueryReader, IWICMetadataQueryReader_> {
public:
    GUID container;
    std::vector<IWICMetadataReader_ *> blocks;   /* root: the blocks; nested: one reader */
    bool nested = false;
    std::u16string location = u"/";
    ~QueryReader() { for (auto *b : blocks) b->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **o) override { return qi(iid, o, { &IID_IWICMetadataQueryReader }); }
    HRESULT WINAPI GetContainerFormat(GUID *g) override { if (!g) return E_INVALIDARG; *g = container; return S_OK; }
    HRESULT WINAPI GetLocation(UINT cch, WCHAR *s, UINT *actual) override
    {
        HRESULT hr = wic_copy_string((const WCHAR *)location.c_str(), cch, s, actual);
        return hr == WINCODEC_ERR_INSUFFICIENTBUFFER ? WIC_HR_WIN32(122) : hr;
    }
    static QueryReader *make_nested(IWICMetadataReader_ *r, const std::u16string &loc)
    {
        QueryReader *q = new QueryReader();
        r->GetMetadataFormat(&q->container);
        r->AddRef(); q->blocks.push_back(r); q->nested = true; q->location = loc;
        return q;
    }
    /* the n-th nested reader among items (or root blocks) whose format has this short name */
    static IWICMetadataReader_ *find_reader(const std::vector<IWICMetadataReader_ *> &list, const std::u16string &name, int index)
    {
        GUID g;
        if (!wic_short_name_to_guid((const WCHAR *)name.c_str(), name.size(), &g)) return nullptr;
        int k = 0;
        for (auto *r : list) { GUID f; r->GetMetadataFormat(&f); if (f == g && k++ == index) return r; }
        return nullptr;
    }
    static std::vector<IWICMetadataReader_ *> children(IWICMetadataReader_ *r)
    {
        std::vector<IWICMetadataReader_ *> out;
        UINT n = 0; r->GetCount(&n);
        for (UINT i = 0; i < n; i++) {
            PROPVARIANT v; memset(&v, 0, sizeof v);
            if (r->GetValueByIndex(i, nullptr, nullptr, &v) == S_OK) {
                if (IWICMetadataReader_ *c = as_reader(v)) out.push_back(c);   /* kept alive by r's item */
                wic_pv_clear(&v);
            }
        }
        return out;
    }
    HRESULT WINAPI GetMetadataByName(const WCHAR *wname, PROPVARIANT *out) override
    {
        if (!wname) return E_INVALIDARG;
        const char16_t *p = (const char16_t *)wname;
        if (*p != '/') return WINCODEC_ERR_PROPERTYNOTSUPPORTED;
        IWICMetadataReader_ *cur = nested ? blocks[0] : nullptr;
        std::u16string loc = nested ? location : u"";
        while (*p == '/') {
            p++;
            QElem e;
            HRESULT hr = parse_elem(p, e);
            if (FAILED(hr)) { wic_pv_clear(&e.id); return hr; }
            if (*p && *p != '/') { wic_pv_clear(&e.id); return WINCODEC_ERR_INVALIDQUERYREQUEST; }
            bool last = !*p;
            if (!cur) {
                /* root: a block by short name */
                IWICMetadataReader_ *r = e.is_id ? nullptr : find_reader(blocks, e.name, e.index);
                wic_pv_clear(&e.id);
                if (!r) return WINCODEC_ERR_PROPERTYNOTFOUND;
                loc += u"/" + (e.has_index ? u"[" + std::u16string(1, (char16_t)('0' + e.index)) + u"]" : u"") + e.name;
                cur = r;
                if (last) { if (out) *out = wic_pv_unknown(make_nested(r, loc)); return S_OK; }
                continue;
            }
            if (!e.is_id) {
                if (IWICMetadataReader_ *c = find_reader(children(cur), e.name, e.index)) {
                    loc += u"/" + e.name;
                    cur = c;
                    if (last) { if (out) *out = wic_pv_unknown(make_nested(c, loc)); return S_OK; }
                    continue;
                }
                e.id = wic_pv_wstr((const WCHAR *)e.name.c_str());
            }
            PROPVARIANT v; memset(&v, 0, sizeof v);
            hr = cur->GetValue(nullptr, &e.id, &v);
            std::u16string idq = id_to_query(e.id);
            wic_pv_clear(&e.id);
            if (FAILED(hr)) return hr;
            IWICMetadataReader_ *c = as_reader(v);
            if (last) {
                if (c) { if (out) *out = wic_pv_unknown(make_nested(c, loc + u"/" + idq)); wic_pv_clear(&v); }
                else if (out) *out = v;
                else wic_pv_clear(&v);
                return S_OK;
            }
            if (!c) { wic_pv_clear(&v); return WINCODEC_ERR_PROPERTYNOTFOUND; }
            c->AddRef(); wic_pv_clear(&v);
            loc += u"/" + idq;
            cur = c;
            c->Release();   /* owned by its parent reader's item */
        }
        return WINCODEC_ERR_INVALIDQUERYREQUEST;
    }
    HRESULT WINAPI GetEnumerator(IEnumString_ **e) override
    {
        if (!e) return E_INVALIDARG;
        EnumStrings *en = new EnumStrings();
        if (!nested) {
            std::vector<std::pair<GUID, int>> seen;
            for (auto *b : blocks) {
                GUID f; b->GetMetadataFormat(&f);
                int k = 0; for (auto &s : seen) if (s.first == f) k = ++s.second;
                if (!k) seen.push_back({ f, 0 });
                std::u16string n = u"/";
                if (k) { n += u"["; n += (char16_t)('0' + k); n += u"]"; }
                en->s.push_back(n + short_name(f));
            }
        } else {
            IWICMetadataReader_ *r = blocks[0];
            UINT n = 0; r->GetCount(&n);
            for (UINT i = 0; i < n; i++) {
                PROPVARIANT id, v; memset(&id, 0, sizeof id); memset(&v, 0, sizeof v);
                if (r->GetValueByIndex(i, nullptr, &id, &v) != S_OK) continue;
                if (IWICMetadataReader_ *c = as_reader(v)) { GUID f; c->GetMetadataFormat(&f); en->s.push_back(u"/" + short_name(f)); }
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
        if (!o) return E_POINTER;
        if (iid == IID_IWICMetadataBlockReader) { AddRef(); *o = this; return S_OK; }
        return owner->QueryInterface(iid, o);   /* a tear-off: the owner is the identity */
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
    std::vector<std::pair<std::u16string, PROPVARIANT>> items;
    ~QueryWriter() { for (auto &i : items) wic_pv_clear(&i.second); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **o) override { return qi(iid, o, { &IID_IWICMetadataQueryWriter, &IID_IWICMetadataQueryReader }); }
    HRESULT WINAPI GetContainerFormat(GUID *g) override { if (!g) return E_INVALIDARG; *g = container; return S_OK; }
    HRESULT WINAPI GetLocation(UINT cch, WCHAR *s, UINT *actual) override
    {
        HRESULT hr = wic_copy_string((const WCHAR *)u"/", cch, s, actual);
        return hr == WINCODEC_ERR_INSUFFICIENTBUFFER ? WIC_HR_WIN32(122) : hr;
    }
    HRESULT WINAPI GetMetadataByName(const WCHAR *name, PROPVARIANT *v) override
    {
        if (!name) return E_INVALIDARG;
        for (auto &i : items)
            if (!wcsicmp_((const WCHAR *)i.first.c_str(), name)) return v ? wic_pv_copy(v, &i.second) : S_OK;
        return WINCODEC_ERR_PROPERTYNOTFOUND;
    }
    HRESULT WINAPI GetEnumerator(IEnumString_ **e) override
    {
        if (!e) return E_INVALIDARG;
        EnumStrings *en = new EnumStrings();
        for (auto &i : items) en->s.push_back(i.first);
        *e = en;
        return S_OK;
    }
    HRESULT WINAPI SetMetadataByName(const WCHAR *name, const PROPVARIANT *v) override
    {
        if (!name || !v) return E_INVALIDARG;
        if (name[0] != '/') return WINCODEC_ERR_PROPERTYNOTSUPPORTED;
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
        for (size_t k = 0; k < items.size(); k++)
            if (!wcsicmp_((const WCHAR *)items[k].first.c_str(), name)) { wic_pv_clear(&items[k].second); items.erase(items.begin() + k); return S_OK; }
        return WINCODEC_ERR_PROPERTYNOTFOUND;
    }
};
}

IWICMetadataReader_ *wic_meta_reader(const GUID &fmt, std::vector<wic_item> items)
{
    MetaReader *r = new MetaReader();
    r->fmt = fmt; r->items = std::move(items);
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

static IWICMetadataReader_ *parse_ifd(const BYTE *t, size_t n, size_t off, bool le, const GUID &fmt, int depth, ifd_budget &budget)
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
                it.value = wic_pv_unknown(parse_ifd(t, n, g32(d, le), le, sub, depth + 1, budget));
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

IWICMetadataReader_ *wic_parse_ifd(const BYTE *tiff, size_t n, size_t off, bool le, const GUID &fmt)
{
    constexpr size_t MAX_META_BYTES = 32u << 20;
    size_t byte_cap = n < (MAX_META_BYTES - 65536) / 4 ? n * 4 + 65536 : MAX_META_BYTES;
    ifd_budget budget{ byte_cap, 8192 };
    return parse_ifd(tiff, n, off, le, fmt, 0, budget);
}
