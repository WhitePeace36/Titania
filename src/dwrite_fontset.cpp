/*
 * DirectWrite 3 font sets, builder, font face references, string lists and download queue:
 * IDWriteStringList, IDWriteFontFaceReference, IDWriteFontSet, IDWriteFontSetBuilder and
 * IDWriteFontDownloadQueue (dwrite_3.h).
 */
#include "dwrite.h"
#include <sys/stat.h>
#include <array>
#include <algorithm>
#include <new>
#include <unordered_set>

namespace {
typedef std::u16string ws;

ws W(const WCHAR *s) { return s ? ws((const char16_t *)s) : ws(); }

ws lower_ascii(const ws &s)
{
    ws r = s;
    for (char16_t &c : r) if (c < 128) c = (char16_t)tolower(c);
    return r;
}

bool ieq(const ws &a, const ws &b)
{
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); i++) {
        char16_t x = a[i], y = b[i];
        if (x < 128) x = (char16_t)tolower(x);
        if (y < 128) y = (char16_t)tolower(y);
        if (x != y) return false;
    }
    return true;
}

HRESULT copy_out(const ws &s, WCHAR *buf, UINT32 size)
{
    if (!buf || size < s.size() + 1) {
        if (buf && size) buf[0] = 0;
        return E_NOT_SUFFICIENT_BUFFER_;
    }
    memcpy(buf, s.c_str(), (s.size() + 1) * 2);
    return S_OK;
}

ws u16_dec(int v)
{
    char buf[32];
    int n = snprintf(buf, sizeof buf, "%d", v);
    ws r;
    if (n > 0) {
        r.reserve((size_t)n);
        for (int i = 0; i < n; i++) r.push_back((char16_t)(unsigned char)buf[i]);
    }
    return r;
}

bool parse_u16_int(const ws &s, int *out)
{
    if (s.empty()) return false;
    int v = 0;
    for (char16_t c : s) {
        if (c < u'0' || c > u'9') return false;
        if (v > 1000000) return false;
        v = v * 10 + (c - u'0');
    }
    *out = v;
    return true;
}

int64_t stat_file_time(const struct stat &st)
{
    return ((int64_t)st.st_mtim.tv_sec + 11644473600LL) * 10000000LL + st.st_mtim.tv_nsec / 100;
}

bool valid_prop_id(int id)
{
    return id > DWRITE_FONT_PROPERTY_ID_NONE_ && id < DWRITE_FONT_PROPERTY_ID_TOTAL_RS3_;
}

/* ================================================================== IDWriteStringList */

struct StringList final : tt::Com<StringList, IDWriteStringList> {
    std::vector<std::pair<ws, ws>> items;   /* locale, string */
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IDWriteStringList }); }
    UINT32 WINAPI GetCount() override { return (UINT32)items.size(); }
    HRESULT WINAPI GetLocaleNameLength(UINT32 i, UINT32 *len) override
    {
        if (i >= items.size() || !len) return E_INVALIDARG;
        *len = (UINT32)items[i].first.size();
        return S_OK;
    }
    HRESULT WINAPI GetLocaleName(UINT32 i, WCHAR *buf, UINT32 size) override
    {
        if (i >= items.size()) return E_INVALIDARG;
        return copy_out(items[i].first, buf, size);
    }
    HRESULT WINAPI GetStringLength(UINT32 i, UINT32 *len) override
    {
        if (i >= items.size() || !len) return E_INVALIDARG;
        *len = (UINT32)items[i].second.size();
        return S_OK;
    }
    HRESULT WINAPI GetString(UINT32 i, WCHAR *buf, UINT32 size) override
    {
        if (i >= items.size()) return E_INVALIDARG;
        return copy_out(items[i].second, buf, size);
    }
};

/* ================================================================== IDWriteFontDownloadQueue */

struct FontDownloadQueue final : tt::Com<FontDownloadQueue, IDWriteFontDownloadQueue> {
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    std::vector<std::pair<UINT32, IDWriteFontDownloadListener *>> listeners;
    UINT32 next_token = 1;
    ~FontDownloadQueue()
    {
        for (auto &p : listeners) p.second->Release();
        listeners.clear();
        pthread_mutex_destroy(&lock);
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IDWriteFontDownloadQueue }); }
    HRESULT WINAPI AddListener(IDWriteFontDownloadListener *listener, UINT32 *token) override
    {
        if (!token) return E_INVALIDARG;
        *token = 0;
        if (!listener) return E_INVALIDARG;
        listener->AddRef();
        tt::ScopedLock g(lock);
        UINT32 t = next_token++;
        if (!t) t = next_token++;
        listeners.push_back({ t, listener });
        *token = t;
        return S_OK;
    }
    HRESULT WINAPI RemoveListener(UINT32 token) override
    {
        IDWriteFontDownloadListener *dropped = NULL;
        {
            tt::ScopedLock g(lock);
            for (size_t i = 0; i < listeners.size(); i++) {
                if (listeners[i].first == token) {
                    dropped = listeners[i].second;
                    listeners.erase(listeners.begin() + (long)i);
                    break;
                }
            }
        }
        if (!dropped) return E_INVALIDARG;
        dropped->Release();
        return S_OK;
    }
    BOOL WINAPI IsEmpty() override { return TRUE; }
    HRESULT WINAPI BeginDownload(tt::IUnknown *context) override { (void)context; return S_OK; }
    HRESULT WINAPI CancelDownload() override { return S_OK; }
    UINT64 WINAPI GetGenerationCount() override { return 0; }
};

/* ================================================================== IDWriteFontFaceReference */

TT_GUID(IID_TitaniaFontFaceRef, 0x7469746e, 0x6466, 0x7265, 0x66, 0x00, 0x64, 0x77, 0x72, 0x69, 0x74, 0x65);
std::atomic<const void *> font_face_ref_vtable{ nullptr };

struct FontFaceReference final : tt::Com<FontFaceReference, IDWriteFontFaceReference> {
    std::atomic<IDWriteFontFile *> file{ nullptr };
    std::string unix_path;
    UINT32 index = 0;
    int sims = 0;
    std::atomic<bool> have_size{ false };
    std::atomic<UINT64> cached_size{ 0 };

    FontFaceReference()
    {
        font_face_ref_vtable.store(*(void *const *)static_cast<IDWriteFontFaceReference *>(this), std::memory_order_relaxed);
    }
    ~FontFaceReference()
    {
        if (IDWriteFontFile *f = file.load(std::memory_order_relaxed)) f->Release();
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_IDWriteFontFaceReference, &IID_TitaniaFontFaceRef });
    }

    tt::ComPtr<IDWriteFontFile> ensure_file()
    {
        IDWriteFontFile *f = file.load(std::memory_order_acquire);
        if (!f) {
            if (unix_path.empty()) return {};
            IDWriteFontFile *lf = dwrite_local_file(unix_path);
            if (!lf) return {};
            IDWriteFontFile *expected = nullptr;
            if (file.compare_exchange_strong(expected, lf, std::memory_order_acq_rel, std::memory_order_acquire)) {
                f = lf;
            } else {
                lf->Release();
                f = expected;
            }
        }
        f->AddRef();
        return tt::ComPtr<IDWriteFontFile>(f);
    }

    HRESULT WINAPI CreateFontFace(IDWriteFontFace3 **fontface) override
    {
        return CreateFontFaceWithSimulations(sims, fontface);
    }
    HRESULT WINAPI CreateFontFaceWithSimulations(int simulations, IDWriteFontFace3 **fontface) override
    {
        if (!fontface) return E_INVALIDARG;
        *fontface = NULL;
        if ((simulations & ~3) != 0) return E_INVALIDARG;
        auto f = ensure_file();
        return dwrite_create_face_from_file(f.get(), unix_path, index, simulations, fontface);
    }
    BOOL WINAPI Equals(IDWriteFontFaceReference *other) override;
    UINT32 WINAPI GetFontFaceIndex() override { return index; }
    int WINAPI GetSimulations() override { return sims; }
    HRESULT WINAPI GetFontFile(IDWriteFontFile **fontfile) override
    {
        if (!fontfile) return E_INVALIDARG;
        *fontfile = NULL;
        auto f = ensure_file();
        if (!f) return DWRITE_E_FILENOTFOUND;
        *fontfile = f.get();
        (*fontfile)->AddRef();
        return S_OK;
    }
    UINT64 WINAPI GetFileSize() override
    {
        if (have_size.load(std::memory_order_acquire)) return cached_size.load(std::memory_order_relaxed);
        UINT64 sz = 0;
        if (!unix_path.empty()) {
            struct stat st;
            if (stat(unix_path.c_str(), &st) == 0 && st.st_size > 0) sz = (UINT64)st.st_size;
        } else if (auto f = ensure_file()) {
            const void *key = NULL; UINT32 key_size = 0;
            IDWriteFontFileLoader *loader = NULL;
            if (!FAILED(f->GetReferenceKey(&key, &key_size)) && !FAILED(f->GetLoader(&loader)) && loader) {
                IDWriteFontFileStream *s = NULL;
                if (!FAILED(loader->CreateStreamFromKey(key, key_size, &s)) && s) {
                    s->GetFileSize(&sz);
                    s->Release();
                }
                loader->Release();
            }
        }
        cached_size.store(sz, std::memory_order_relaxed);
        have_size.store(true, std::memory_order_release);
        return sz;
    }
    UINT64 WINAPI GetLocalFileSize() override { return GetFileSize(); }
    HRESULT WINAPI GetFileTime(FILETIME *writetime) override
    {
        if (!writetime) return E_INVALIDARG;
        writetime->dwLowDateTime = 0;
        writetime->dwHighDateTime = 0;
        if (!unix_path.empty()) {
            struct stat st;
            if (stat(unix_path.c_str(), &st) != 0) return DWRITE_E_FILENOTFOUND;
            int64_t t = stat_file_time(st);
            writetime->dwLowDateTime = (DWORD)t;
            writetime->dwHighDateTime = (DWORD)((UINT64)t >> 32);
            return S_OK;
        }
        auto f = ensure_file();
        if (!f) return DWRITE_E_FILENOTFOUND;
        const void *key = NULL; UINT32 key_size = 0;
        IDWriteFontFileLoader *loader = NULL;
        if (FAILED(f->GetReferenceKey(&key, &key_size)) || FAILED(f->GetLoader(&loader)) || !loader) return E_FAIL;
        IDWriteFontFileStream *s = NULL;
        HRESULT hr = loader->CreateStreamFromKey(key, key_size, &s);
        loader->Release();
        if (FAILED(hr) || !s) return hr ? hr : E_FAIL;
        UINT64 t = 0;
        hr = s->GetLastWriteTime(&t);
        s->Release();
        if (FAILED(hr)) return hr;
        writetime->dwLowDateTime = (DWORD)t;
        writetime->dwHighDateTime = (DWORD)(t >> 32);
        return S_OK;
    }
    int WINAPI GetLocality() override { return DWRITE_LOCALITY_LOCAL_; }
    HRESULT WINAPI EnqueueFontDownloadRequest() override { return S_OK; }
    HRESULT WINAPI EnqueueCharacterDownloadRequest(const WCHAR *chars, UINT32 count) override
    {
        if (count && !chars) return E_INVALIDARG;
        return S_OK;
    }
    HRESULT WINAPI EnqueueGlyphDownloadRequest(const UINT16 *glyphs, UINT32 count) override
    {
        if (count && !glyphs) return E_INVALIDARG;
        return S_OK;
    }
    HRESULT WINAPI EnqueueFileFragmentDownloadRequest(UINT64 offset, UINT64 size) override
    {
        (void)offset; (void)size;
        return S_OK;
    }
};

tt::ComPtr<FontFaceReference> as_font_face_ref(IDWriteFontFaceReference *r)
{
    void *p = NULL;
    if (!r || r->QueryInterface(IID_TitaniaFontFaceRef, &p) != S_OK || !p) return {};
    const void *vt = font_face_ref_vtable.load(std::memory_order_relaxed);
    if (!vt || *(void *const *)p != vt) { static_cast<tt::IUnknown *>(p)->Release(); return {}; }
    return tt::ComPtr<FontFaceReference>(static_cast<FontFaceReference *>((IDWriteFontFaceReference *)p));
}

BOOL WINAPI FontFaceReference::Equals(IDWriteFontFaceReference *other)
{
    if (!other) return FALSE;
    if (other == static_cast<IDWriteFontFaceReference *>(this)) return TRUE;
    if (auto o = as_font_face_ref(other)) {
        if (index != o->index || sims != o->sims) return FALSE;
        if (!unix_path.empty() && !o->unix_path.empty()) return unix_path == o->unix_path ? TRUE : FALSE;
        auto fa = ensure_file(), fb = o->ensure_file();
        return dwrite_font_files_equal(fa.get(), fb.get()) ? TRUE : FALSE;
    }
    if (other->GetFontFaceIndex() != index || other->GetSimulations() != sims) return FALSE;
    IDWriteFontFile *of = NULL;
    if (FAILED(other->GetFontFile(&of)) || !of) return FALSE;
    auto fa = ensure_file();
    bool eq = dwrite_font_files_equal(fa.get(), of);
    of->Release();
    return eq ? TRUE : FALSE;
}

/* ================================================================== IDWriteFontSet */

struct FontSetEntry {
    std::string unix_path;
    tt::ComPtr<IDWriteFontFile> file;
    tt::ComPtr<IDWriteFontFaceReference> ref;
    UINT32 index = 0;
    int sims = 0;
    int weight = 400, stretch = 5, style = 0;
    std::array<std::vector<std::pair<ws, ws>>, DWRITE_FONT_PROPERTY_ID_TOTAL_RS3_> props;

    HRESULT get_ref(IDWriteFontFaceReference **out) const
    {
        if (ref) {
            *out = ref.get();
            (*out)->AddRef();
            return S_OK;
        }
        return dwrite_create_font_face_ref(file.get(), unix_path, index, sims, out);
    }

    bool matches_identity(const std::string &opath, IDWriteFontFile *ofile, UINT32 oidx, int osims) const
    {
        if (index != oidx || sims != osims) return false;
        if (!unix_path.empty() && !opath.empty()) return unix_path == opath;
        if (file && ofile) return dwrite_font_files_equal(file.get(), ofile);
        if (!unix_path.empty() && ofile) {
            IDWriteFontFile *lf = dwrite_local_file(unix_path);
            bool eq = lf && dwrite_font_files_equal(lf, ofile);
            if (lf) lf->Release();
            return eq;
        }
        if (file && !opath.empty()) {
            IDWriteFontFile *lf = dwrite_local_file(opath);
            bool eq = lf && dwrite_font_files_equal(file.get(), lf);
            if (lf) lf->Release();
            return eq;
        }
        if (ref && ofile) {
            IDWriteFontFile *rf = NULL;
            if (!FAILED(ref->GetFontFile(&rf)) && rf) {
                bool eq = dwrite_font_files_equal(rf, ofile);
                rf->Release();
                return eq;
            }
        }
        return false;
    }

    bool matches_prop(const DWRITE_FONT_PROPERTY_ &p) const
    {
        if (!valid_prop_id(p.propertyId) || !p.propertyValue) return false;
        ws want = W(p.propertyValue);
        ws loc = (p.localeName && p.localeName[0]) ? W(p.localeName) : ws();
        for (const auto &kv : props[(size_t)p.propertyId]) {
            if (!ieq(kv.second, want)) continue;
            if (!loc.empty() && !ieq(kv.first, loc)) continue;
            return true;
        }
        return false;
    }

    bool matches_family(const ws &family) const
    {
        for (int pid : { (int)DWRITE_FONT_PROPERTY_ID_WEIGHT_STRETCH_STYLE_FAMILY_NAME_,
                         (int)DWRITE_FONT_PROPERTY_ID_TYPOGRAPHIC_FAMILY_NAME_,
                         (int)DWRITE_FONT_PROPERTY_ID_WIN32_FAMILY_NAME_ }) {
            for (const auto &kv : props[(size_t)pid])
                if (ieq(kv.second, family)) return true;
        }
        return false;
    }

    ws first_prop(int pid) const
    {
        if (!valid_prop_id(pid) || props[(size_t)pid].empty()) return {};
        return props[(size_t)pid][0].second;
    }
};

std::shared_ptr<FontSetEntry> entry_from_desc(const DWriteFontDesc &d)
{
    auto e = std::make_shared<FontSetEntry>();
    e->unix_path = d.unix_path;
    e->file = d.file;
    e->index = d.index;
    e->sims = d.sims;
    e->weight = d.weight;
    e->stretch = d.stretch;
    e->style = d.style;
    if (!d.family.empty()) {
        e->props[DWRITE_FONT_PROPERTY_ID_WEIGHT_STRETCH_STYLE_FAMILY_NAME_].push_back({ u"en-us", d.family });
        e->props[DWRITE_FONT_PROPERTY_ID_TYPOGRAPHIC_FAMILY_NAME_].push_back({ u"en-us", d.family });
        e->props[DWRITE_FONT_PROPERTY_ID_WIN32_FAMILY_NAME_].push_back({ u"en-us", d.family });
    }
    if (!d.face_name.empty()) {
        e->props[DWRITE_FONT_PROPERTY_ID_WEIGHT_STRETCH_STYLE_FACE_NAME_].push_back({ u"en-us", d.face_name });
        e->props[DWRITE_FONT_PROPERTY_ID_TYPOGRAPHIC_FACE_NAME_].push_back({ u"en-us", d.face_name });
    }
    ws full = !d.full_name.empty() ? d.full_name : (!d.family.empty() && !d.face_name.empty() ? d.family + u" " + d.face_name : d.family);
    if (!full.empty()) e->props[DWRITE_FONT_PROPERTY_ID_FULL_NAME_].push_back({ u"en-us", std::move(full) });
    if (!d.postscript.empty()) e->props[DWRITE_FONT_PROPERTY_ID_POSTSCRIPT_NAME_].push_back({ u"en-us", d.postscript });
    e->props[DWRITE_FONT_PROPERTY_ID_WEIGHT_].push_back({ u"", u16_dec(e->weight) });
    e->props[DWRITE_FONT_PROPERTY_ID_STRETCH_].push_back({ u"", u16_dec(e->stretch) });
    e->props[DWRITE_FONT_PROPERTY_ID_STYLE_].push_back({ u"", u16_dec(e->style) });
    return e;
}

void read_localized_strings(IDWriteLocalizedStrings *ls, std::vector<std::pair<ws, ws>> &out)
{
    if (!ls) return;
    UINT32 n = ls->GetCount();
    if (n > 4096) n = 4096;
    for (UINT32 i = 0; i < n; i++) {
        UINT32 llen = 0, slen = 0;
        if (FAILED(ls->GetLocaleNameLength(i, &llen)) || FAILED(ls->GetStringLength(i, &slen))) continue;
        if (llen > 65536 || slen > 65536) continue;
        ws loc, val;
        if (llen) {
            std::vector<WCHAR> lb(llen + 1);
            if (!FAILED(ls->GetLocaleName(i, lb.data(), llen + 1))) loc.assign((const char16_t *)lb.data(), llen);
        }
        std::vector<WCHAR> sb(slen + 1);
        if (!FAILED(ls->GetString(i, sb.data(), slen + 1))) val.assign((const char16_t *)sb.data(), slen);
        if (!val.empty()) out.push_back({ std::move(loc), std::move(val) });
    }
}

HRESULT populate_entry_from_face(IDWriteFontFace3 *face, FontSetEntry &e)
{
    e.weight = face->GetWeight();
    e.stretch = face->GetStretch();
    e.style = face->GetStyle();
    IDWriteLocalizedStrings *ls = NULL;
    if (!FAILED(face->GetFamilyNames(&ls)) && ls) {
        read_localized_strings(ls, e.props[DWRITE_FONT_PROPERTY_ID_WEIGHT_STRETCH_STYLE_FAMILY_NAME_]);
        ls->Release(); ls = NULL;
    }
    if (!FAILED(face->GetFaceNames(&ls)) && ls) {
        read_localized_strings(ls, e.props[DWRITE_FONT_PROPERTY_ID_WEIGHT_STRETCH_STYLE_FACE_NAME_]);
        ls->Release(); ls = NULL;
    }
    static const struct { int info_id; int prop_id; } map[] = {
        { 13, DWRITE_FONT_PROPERTY_ID_TYPOGRAPHIC_FAMILY_NAME_ },
        { 14, DWRITE_FONT_PROPERTY_ID_TYPOGRAPHIC_FACE_NAME_ },
        { 11, DWRITE_FONT_PROPERTY_ID_WIN32_FAMILY_NAME_ },
        { 16, DWRITE_FONT_PROPERTY_ID_FULL_NAME_ },
        { 17, DWRITE_FONT_PROPERTY_ID_POSTSCRIPT_NAME_ },
    };
    for (const auto &m : map) {
        BOOL exists = FALSE; ls = NULL;
        if (!FAILED(face->GetInformationalStrings(m.info_id, &ls, &exists)) && exists && ls) {
            read_localized_strings(ls, e.props[(size_t)m.prop_id]);
            ls->Release();
        }
    }
    if (e.props[DWRITE_FONT_PROPERTY_ID_TYPOGRAPHIC_FAMILY_NAME_].empty())
        e.props[DWRITE_FONT_PROPERTY_ID_TYPOGRAPHIC_FAMILY_NAME_] = e.props[DWRITE_FONT_PROPERTY_ID_WEIGHT_STRETCH_STYLE_FAMILY_NAME_];
    if (e.props[DWRITE_FONT_PROPERTY_ID_WIN32_FAMILY_NAME_].empty())
        e.props[DWRITE_FONT_PROPERTY_ID_WIN32_FAMILY_NAME_] = e.props[DWRITE_FONT_PROPERTY_ID_WEIGHT_STRETCH_STYLE_FAMILY_NAME_];
    if (e.props[DWRITE_FONT_PROPERTY_ID_TYPOGRAPHIC_FACE_NAME_].empty())
        e.props[DWRITE_FONT_PROPERTY_ID_TYPOGRAPHIC_FACE_NAME_] = e.props[DWRITE_FONT_PROPERTY_ID_WEIGHT_STRETCH_STYLE_FACE_NAME_];
    e.props[DWRITE_FONT_PROPERTY_ID_WEIGHT_].push_back({ u"", u16_dec(e.weight) });
    e.props[DWRITE_FONT_PROPERTY_ID_STRETCH_].push_back({ u"", u16_dec(e.stretch) });
    e.props[DWRITE_FONT_PROPERTY_ID_STYLE_].push_back({ u"", u16_dec(e.style) });
    return S_OK;
}

std::vector<ws> split_locales(const WCHAR *locales)
{
    std::vector<ws> out;
    if (!locales || !locales[0]) return out;
    ws cur;
    for (const WCHAR *p = locales; ; p++) {
        if (*p == 0 || *p == u';') {
            size_t a = 0, b = cur.size();
            while (a < b && (cur[a] == u' ' || cur[a] == u'\t')) a++;
            while (b > a && (cur[b - 1] == u' ' || cur[b - 1] == u'\t')) b--;
            if (b > a) out.push_back(lower_ascii(cur.substr(a, b - a)));
            cur.clear();
            if (*p == 0) break;
        } else {
            cur.push_back((char16_t)*p);
        }
    }
    return out;
}

const std::pair<ws, ws> &pick_preferred_value(const std::vector<std::pair<ws, ws>> &vals, const std::vector<ws> &prefs)
{
    for (const ws &pref : prefs) {
        for (const auto &kv : vals) if (ieq(kv.first, pref)) return kv;
        size_t dash = pref.find(u'-');
        ws lang = dash == ws::npos ? pref : pref.substr(0, dash);
        for (const auto &kv : vals) {
            ws kl = lower_ascii(kv.first);
            if (kl == lang || (kl.size() > lang.size() && kl.compare(0, lang.size(), lang) == 0 && kl[lang.size()] == u'-'))
                return kv;
        }
    }
    for (const auto &kv : vals) if (ieq(kv.first, u"en-us")) return kv;
    return vals[0];
}

TT_GUID(IID_TitaniaFontSet, 0x7469746e, 0x6466, 0x7365, 0x74, 0x00, 0x64, 0x77, 0x72, 0x69, 0x74, 0x65);
std::atomic<const void *> font_set_vtable{ nullptr };

struct FontSet final : tt::Com<FontSet, IDWriteFontSet> {
    std::vector<std::shared_ptr<FontSetEntry>> entries;

    FontSet()
    {
        font_set_vtable.store(*(void *const *)static_cast<IDWriteFontSet *>(this), std::memory_order_relaxed);
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_IDWriteFontSet, &IID_TitaniaFontSet });
    }
    UINT32 WINAPI GetFontCount() override { return (UINT32)entries.size(); }
    HRESULT WINAPI GetFontFaceReference(UINT32 index, IDWriteFontFaceReference **reference) override
    {
        if (!reference) return E_INVALIDARG;
        *reference = NULL;
        if (index >= entries.size()) return E_INVALIDARG;
        return entries[index]->get_ref(reference);
    }
    HRESULT WINAPI FindFontFaceReference(IDWriteFontFaceReference *reference, UINT32 *index, BOOL *exists) override
    {
        if (index) *index = 0xFFFFFFFF;
        if (exists) *exists = FALSE;
        if (!reference || !index || !exists) return E_INVALIDARG;
        std::string opath;
        tt::ComPtr<IDWriteFontFile> ofile;
        UINT32 oidx = 0; int osims = 0;
        if (auto r = as_font_face_ref(reference)) {
            opath = r->unix_path;
            ofile = r->ensure_file();
            oidx = r->index;
            osims = r->sims;
        } else {
            IDWriteFontFile *f = NULL;
            if (!FAILED(reference->GetFontFile(&f)) && f) {
                opath = dwrite_font_file_unix_path(f);
                ofile = tt::ComPtr<IDWriteFontFile>(f);
            }
            oidx = reference->GetFontFaceIndex();
            osims = reference->GetSimulations();
        }
        for (size_t i = 0; i < entries.size(); i++) {
            if (entries[i]->matches_identity(opath, ofile.get(), oidx, osims)) {
                *index = (UINT32)i;
                *exists = TRUE;
                return S_OK;
            }
        }
        return S_OK;
    }
    HRESULT WINAPI FindFontFace(IDWriteFontFace *fontface, UINT32 *index, BOOL *exists) override
    {
        if (index) *index = 0xFFFFFFFF;
        if (exists) *exists = FALSE;
        if (!fontface || !index || !exists) return E_INVALIDARG;
        std::string opath;
        tt::ComPtr<IDWriteFontFile> ofile;
        UINT32 oidx = 0; int osims = 0;
        if (!dwrite_face_identity(fontface, &opath, &ofile, &oidx, &osims)) return S_OK;
        for (size_t i = 0; i < entries.size(); i++) {
            if (entries[i]->matches_identity(opath, ofile.get(), oidx, osims)) {
                *index = (UINT32)i;
                *exists = TRUE;
                return S_OK;
            }
        }
        return S_OK;
    }
    /* Slot 7: GetPropertyValues(id, &string_list) */
    HRESULT WINAPI GetPropertyValues(int id, IDWriteStringList **values) override
    {
        if (!values) return E_INVALIDARG;
        *values = NULL;
        if (!valid_prop_id(id)) return E_INVALIDARG;
        auto *sl = new (std::nothrow) StringList();
        if (!sl) return E_OUTOFMEMORY;
        std::unordered_set<ws> seen;
        for (const auto &e : entries) {
            for (const auto &kv : e->props[(size_t)id]) {
                ws key = lower_ascii(kv.first) + ws(1, u'\0') + lower_ascii(kv.second);
                if (seen.insert(std::move(key)).second) sl->items.push_back(kv);
            }
        }
        *values = sl;
        return S_OK;
    }
    /* Slot 8: GetPropertyValues(id, preferred_locales, &string_list) */
    HRESULT WINAPI GetPropertyValues(int id, const WCHAR *preferred_locales, IDWriteStringList **values) override
    {
        if (!values) return E_INVALIDARG;
        *values = NULL;
        if (!valid_prop_id(id)) return E_INVALIDARG;
        auto prefs = split_locales(preferred_locales);
        auto *sl = new (std::nothrow) StringList();
        if (!sl) return E_OUTOFMEMORY;
        std::unordered_set<ws> seen;
        for (const auto &e : entries) {
            const auto &v = e->props[(size_t)id];
            if (v.empty()) continue;
            const auto &chosen = pick_preferred_value(v, prefs);
            if (seen.insert(lower_ascii(chosen.second)).second) sl->items.push_back(chosen);
        }
        *values = sl;
        return S_OK;
    }
    /* Slot 9: GetPropertyValues(index, id, &exists, &localized_strings) */
    HRESULT WINAPI GetPropertyValues(UINT32 index, int id, BOOL *exists, IDWriteLocalizedStrings **values) override
    {
        if (!exists || !values) return E_INVALIDARG;
        *exists = FALSE;
        *values = NULL;
        if (index >= entries.size() || !valid_prop_id(id)) return E_INVALIDARG;
        const auto &v = entries[index]->props[(size_t)id];
        if (v.empty()) return S_OK;
        *values = dwrite_make_localized_strings(v);
        *exists = TRUE;
        return S_OK;
    }
    HRESULT WINAPI GetPropertyOccurrenceCount(const DWRITE_FONT_PROPERTY_ *property, UINT32 *count) override
    {
        if (!count) return E_INVALIDARG;
        *count = 0;
        if (!property || !valid_prop_id(property->propertyId) || !property->propertyValue) return E_INVALIDARG;
        UINT32 n = 0;
        for (const auto &e : entries) if (e->matches_prop(*property)) n++;
        *count = n;
        return S_OK;
    }
    /* Slot 11: GetMatchingFonts(family, weight, stretch, style, &fontset) */
    HRESULT WINAPI GetMatchingFonts(const WCHAR *family, int weight, int stretch, int style, IDWriteFontSet **fontset) override
    {
        if (!fontset) return E_INVALIDARG;
        *fontset = NULL;
        if (!family) return E_INVALIDARG;
        ws fam = W(family);
        std::vector<std::pair<int64_t, size_t>> scored;
        for (size_t i = 0; i < entries.size(); i++) {
            const FontSetEntry &e = *entries[i];
            if (!e.matches_family(fam)) continue;
            int64_t s = llabs((int64_t)e.stretch - (int64_t)stretch) * 100000;
            if (e.style != style) s += (style == 0 || e.style == 0) ? 20000 : 10000;
            int64_t wd = (int64_t)e.weight - (int64_t)weight;
            if (weight < 400) s += wd <= 0 ? -wd : 1000 + wd;
            else if (weight > 500) s += wd >= 0 ? wd : 1000 - wd;
            else s += (e.weight >= weight && e.weight <= 500) ? wd : 2000 + llabs(wd);
            scored.push_back({ s, i });
        }
        std::stable_sort(scored.begin(), scored.end(), [](const auto &a, const auto &b) { return a.first < b.first; });
        auto *fs = new (std::nothrow) FontSet();
        if (!fs) return E_OUTOFMEMORY;
        fs->entries.reserve(scored.size());
        for (const auto &p : scored) fs->entries.push_back(entries[p.second]);
        *fontset = fs;
        return S_OK;
    }
    /* Slot 12: GetMatchingFonts(props, count, &fontset)
     * Duplicate propertyIds are ORed; distinct propertyIds are ANDed. */
    HRESULT WINAPI GetMatchingFonts(const DWRITE_FONT_PROPERTY_ *props, UINT32 count, IDWriteFontSet **fontset) override
    {
        if (!fontset) return E_INVALIDARG;
        *fontset = NULL;
        if (count && !props) return E_INVALIDARG;
        uint32_t needed = 0;
        for (UINT32 i = 0; i < count; i++) {
            if (!valid_prop_id(props[i].propertyId) || !props[i].propertyValue) return E_INVALIDARG;
            needed |= 1u << (unsigned)props[i].propertyId;
        }
        auto *fs = new (std::nothrow) FontSet();
        if (!fs) return E_OUTOFMEMORY;
        for (const auto &e : entries) {
            uint32_t matched = 0;
            for (UINT32 i = 0; i < count; i++) {
                uint32_t bit = 1u << (unsigned)props[i].propertyId;
                if (!(matched & bit) && e->matches_prop(props[i])) matched |= bit;
            }
            if (matched == needed) fs->entries.push_back(e);
        }
        *fontset = fs;
        return S_OK;
    }
};

tt::ComPtr<FontSet> as_font_set(IDWriteFontSet *fs)
{
    void *p = NULL;
    if (!fs || fs->QueryInterface(IID_TitaniaFontSet, &p) != S_OK || !p) return {};
    const void *vt = font_set_vtable.load(std::memory_order_relaxed);
    if (!vt || *(void *const *)p != vt) { static_cast<tt::IUnknown *>(p)->Release(); return {}; }
    return tt::ComPtr<FontSet>(static_cast<FontSet *>((IDWriteFontSet *)p));
}

/* ================================================================== IDWriteFontSetBuilder */

struct FontSetBuilder final : tt::Com<FontSetBuilder, IDWriteFontSetBuilder> {
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    std::vector<std::shared_ptr<FontSetEntry>> entries;

    ~FontSetBuilder() { pthread_mutex_destroy(&lock); }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IDWriteFontSetBuilder }); }

    /* Slot 3: AddFontFaceReference(ref, props, prop_count) */
    HRESULT WINAPI AddFontFaceReference(IDWriteFontFaceReference *ref, const DWRITE_FONT_PROPERTY_ *props, UINT32 prop_count) override
    {
        if (!ref || (prop_count && !props)) return E_INVALIDARG;
        for (UINT32 i = 0; i < prop_count; i++) {
            if (!valid_prop_id(props[i].propertyId) || !props[i].propertyValue) return E_INVALIDARG;
        }
        if (prop_count == 0) return AddFontFaceReference(ref);

        auto e = std::make_shared<FontSetEntry>();
        ref->AddRef(); e->ref = tt::ComPtr<IDWriteFontFaceReference>(ref);
        if (auto r = as_font_face_ref(ref)) {
            e->unix_path = r->unix_path;
            e->file = r->ensure_file();
            e->index = r->index;
            e->sims = r->sims;
        } else {
            IDWriteFontFile *f = NULL;
            if (!FAILED(ref->GetFontFile(&f)) && f) {
                e->unix_path = dwrite_font_file_unix_path(f);
                e->file = tt::ComPtr<IDWriteFontFile>(f);
            }
            e->index = ref->GetFontFaceIndex();
            e->sims = ref->GetSimulations();
        }
        bool has_w = false, has_st = false, has_sl = false;
        for (UINT32 i = 0; i < prop_count; i++) {
            int pid = props[i].propertyId;
            ws val = W(props[i].propertyValue);
            ws loc = props[i].localeName ? W(props[i].localeName) : ws();
            e->props[(size_t)pid].push_back({ loc, val });
            int parsed = 0;
            if (pid == DWRITE_FONT_PROPERTY_ID_WEIGHT_ && parse_u16_int(val, &parsed) && parsed >= 1 && parsed <= 999) {
                e->weight = parsed; has_w = true;
            } else if (pid == DWRITE_FONT_PROPERTY_ID_STRETCH_ && parse_u16_int(val, &parsed) && parsed >= 1 && parsed <= 9) {
                e->stretch = parsed; has_st = true;
            } else if (pid == DWRITE_FONT_PROPERTY_ID_STYLE_ && parse_u16_int(val, &parsed) && parsed >= 0 && parsed <= 2) {
                e->style = parsed; has_sl = true;
            }
        }
        if (!has_w || !has_st || !has_sl) {
            IDWriteFontFace3 *face = NULL;
            if (!FAILED(ref->CreateFontFace(&face)) && face) {
                if (!has_w) { e->weight = face->GetWeight(); e->props[DWRITE_FONT_PROPERTY_ID_WEIGHT_].push_back({ u"", u16_dec(e->weight) }); }
                if (!has_st) { e->stretch = face->GetStretch(); e->props[DWRITE_FONT_PROPERTY_ID_STRETCH_].push_back({ u"", u16_dec(e->stretch) }); }
                if (!has_sl) { e->style = face->GetStyle(); e->props[DWRITE_FONT_PROPERTY_ID_STYLE_].push_back({ u"", u16_dec(e->style) }); }
                face->Release();
            }
        }
        tt::ScopedLock g(lock);
        entries.push_back(std::move(e));
        return S_OK;
    }

    /* Slot 4: AddFontFaceReference(ref) */
    HRESULT WINAPI AddFontFaceReference(IDWriteFontFaceReference *ref) override
    {
        if (!ref) return E_INVALIDARG;
        IDWriteFontFace3 *face = NULL;
        HRESULT hr = ref->CreateFontFace(&face);
        if (FAILED(hr) || !face) return hr ? hr : DWRITE_E_FILEFORMAT;

        auto e = std::make_shared<FontSetEntry>();
        ref->AddRef(); e->ref = tt::ComPtr<IDWriteFontFaceReference>(ref);
        if (auto r = as_font_face_ref(ref)) {
            e->unix_path = r->unix_path;
            e->file = r->ensure_file();
            e->index = r->index;
            e->sims = r->sims;
        } else {
            IDWriteFontFile *f = NULL;
            if (!FAILED(ref->GetFontFile(&f)) && f) {
                e->unix_path = dwrite_font_file_unix_path(f);
                e->file = tt::ComPtr<IDWriteFontFile>(f);
            }
            e->index = ref->GetFontFaceIndex();
            e->sims = ref->GetSimulations();
        }
        populate_entry_from_face(face, *e);
        face->Release();

        tt::ScopedLock g(lock);
        entries.push_back(std::move(e));
        return S_OK;
    }

    HRESULT WINAPI AddFontSet(IDWriteFontSet *fontset) override
    {
        if (!fontset) return E_INVALIDARG;
        if (auto fs = as_font_set(fontset)) {
            tt::ScopedLock g(lock);
            entries.insert(entries.end(), fs->entries.begin(), fs->entries.end());
            return S_OK;
        }
        /* External IDWriteFontSet implementation: extract references and properties */
        UINT32 count = fontset->GetFontCount();
        if (count > 65536) count = 65536;
        std::vector<std::shared_ptr<FontSetEntry>> added;
        added.reserve(std::min<UINT32>(count, 4096));
        for (UINT32 i = 0; i < count; i++) {
            IDWriteFontFaceReference *ref = NULL;
            if (FAILED(fontset->GetFontFaceReference(i, &ref)) || !ref) continue;
            auto e = std::make_shared<FontSetEntry>();
            e->ref = tt::ComPtr<IDWriteFontFaceReference>(ref);   /* adopts ref */
            IDWriteFontFile *f = NULL;
            if (!FAILED(ref->GetFontFile(&f)) && f) {
                e->unix_path = dwrite_font_file_unix_path(f);
                e->file = tt::ComPtr<IDWriteFontFile>(f);
            }
            e->index = ref->GetFontFaceIndex();
            e->sims = ref->GetSimulations();
            for (int pid = 1; pid < DWRITE_FONT_PROPERTY_ID_TOTAL_RS3_; pid++) {
                BOOL exists = FALSE; IDWriteLocalizedStrings *ls = NULL;
                if (!FAILED(fontset->GetPropertyValues(i, pid, &exists, &ls)) && exists && ls) {
                    read_localized_strings(ls, e->props[(size_t)pid]);
                    ls->Release();
                }
            }
            int parsed = 0;
            if (parse_u16_int(e->first_prop(DWRITE_FONT_PROPERTY_ID_WEIGHT_), &parsed) && parsed >= 1 && parsed <= 999) e->weight = parsed;
            if (parse_u16_int(e->first_prop(DWRITE_FONT_PROPERTY_ID_STRETCH_), &parsed) && parsed >= 1 && parsed <= 9) e->stretch = parsed;
            if (parse_u16_int(e->first_prop(DWRITE_FONT_PROPERTY_ID_STYLE_), &parsed) && parsed >= 0 && parsed <= 2) e->style = parsed;
            added.push_back(std::move(e));
        }
        tt::ScopedLock g(lock);
        entries.insert(entries.end(), added.begin(), added.end());
        return S_OK;
    }

    HRESULT WINAPI CreateFontSet(IDWriteFontSet **fontset) override
    {
        if (!fontset) return E_INVALIDARG;
        auto *fs = new (std::nothrow) FontSet();
        if (!fs) { *fontset = NULL; return E_OUTOFMEMORY; }
        {
            tt::ScopedLock g(lock);
            fs->entries = entries;
        }
        *fontset = fs;
        return S_OK;
    }
};

pthread_once_t system_fontset_once = PTHREAD_ONCE_INIT;
FontSet *system_fontset = NULL;
void build_system_fontset(void)
{
    auto descs = dwrite_system_font_descs();
    auto *fs = new FontSet();
    fs->entries.reserve(descs.size());
    for (const DWriteFontDesc &d : descs) fs->entries.push_back(entry_from_desc(d));
    system_fontset = fs;
}

} // namespace

/* ================================================================== entry points for src/dwrite.cpp */

HRESULT dwrite_create_font_face_ref(IDWriteFontFile *file, const std::string &unix_path, UINT32 index, int sims, IDWriteFontFaceReference **out)
{
    if (!out) return E_INVALIDARG;
    *out = NULL;
    if ((!file && unix_path.empty()) || (sims & ~3) != 0) return E_INVALIDARG;
    auto *r = new FontFaceReference();
    if (file) { file->AddRef(); r->file.store(file, std::memory_order_relaxed); }
    r->unix_path = unix_path;
    r->index = index;
    r->sims = sims;
    *out = r;
    return S_OK;
}

HRESULT dwrite_create_font_set_from_descs(const std::vector<DWriteFontDesc> &descs, IDWriteFontSet **out)
{
    if (!out) return E_INVALIDARG;
    auto *fs = new FontSet();
    fs->entries.reserve(descs.size());
    for (const DWriteFontDesc &d : descs) fs->entries.push_back(entry_from_desc(d));
    *out = fs;
    return S_OK;
}

HRESULT dwrite_get_system_font_set(IDWriteFontSet **out)
{
    if (!out) return E_INVALIDARG;
    pthread_once(&system_fontset_once, build_system_fontset);
    *out = system_fontset;
    (*out)->AddRef();
    return S_OK;
}

HRESULT dwrite_create_font_set_builder(IDWriteFontSetBuilder **out)
{
    if (!out) return E_INVALIDARG;
    *out = new FontSetBuilder();
    return S_OK;
}

HRESULT dwrite_create_collection_from_font_set(IDWriteFontSet *fontset, IDWriteFontCollection1 **out)
{
    if (!out) return E_INVALIDARG;
    *out = NULL;
    if (!fontset) return E_INVALIDARG;
    std::vector<DWriteFontDesc> descs;
    if (auto fs = as_font_set(fontset)) {
        descs.reserve(fs->entries.size());
        for (const auto &e : fs->entries) {
            DWriteFontDesc d;
            d.unix_path = e->unix_path;
            d.file = e->file;
            d.index = e->index;
            d.sims = e->sims;
            d.weight = e->weight;
            d.stretch = e->stretch;
            d.style = e->style;
            d.family = e->first_prop(DWRITE_FONT_PROPERTY_ID_WEIGHT_STRETCH_STYLE_FAMILY_NAME_);
            if (d.family.empty()) d.family = e->first_prop(DWRITE_FONT_PROPERTY_ID_TYPOGRAPHIC_FAMILY_NAME_);
            if (d.family.empty()) d.family = e->first_prop(DWRITE_FONT_PROPERTY_ID_WIN32_FAMILY_NAME_);
            d.face_name = e->first_prop(DWRITE_FONT_PROPERTY_ID_WEIGHT_STRETCH_STYLE_FACE_NAME_);
            if (d.face_name.empty()) d.face_name = e->first_prop(DWRITE_FONT_PROPERTY_ID_TYPOGRAPHIC_FACE_NAME_);
            d.full_name = e->first_prop(DWRITE_FONT_PROPERTY_ID_FULL_NAME_);
            d.postscript = e->first_prop(DWRITE_FONT_PROPERTY_ID_POSTSCRIPT_NAME_);
            descs.push_back(std::move(d));
        }
    } else {
        /* External IDWriteFontSet implementation */
        UINT32 count = fontset->GetFontCount();
        if (count > 65536) count = 65536;
        descs.reserve(std::min<UINT32>(count, 4096));
        for (UINT32 i = 0; i < count; i++) {
            IDWriteFontFaceReference *ref = NULL;
            if (FAILED(fontset->GetFontFaceReference(i, &ref)) || !ref) continue;
            DWriteFontDesc d;
            IDWriteFontFile *f = NULL;
            if (!FAILED(ref->GetFontFile(&f)) && f) {
                d.unix_path = dwrite_font_file_unix_path(f);
                d.file = tt::ComPtr<IDWriteFontFile>(f);
            }
            d.index = ref->GetFontFaceIndex();
            d.sims = ref->GetSimulations();
            ref->Release();
            auto get_first = [&](int pid) -> ws {
                BOOL exists = FALSE; IDWriteLocalizedStrings *ls = NULL;
                ws r;
                if (!FAILED(fontset->GetPropertyValues(i, pid, &exists, &ls)) && exists && ls) {
                    std::vector<std::pair<ws, ws>> items;
                    read_localized_strings(ls, items);
                    if (!items.empty()) r = std::move(items[0].second);
                    ls->Release();
                }
                return r;
            };
            d.family = get_first(DWRITE_FONT_PROPERTY_ID_WEIGHT_STRETCH_STYLE_FAMILY_NAME_);
            if (d.family.empty()) d.family = get_first(DWRITE_FONT_PROPERTY_ID_TYPOGRAPHIC_FAMILY_NAME_);
            if (d.family.empty()) d.family = get_first(DWRITE_FONT_PROPERTY_ID_WIN32_FAMILY_NAME_);
            d.face_name = get_first(DWRITE_FONT_PROPERTY_ID_WEIGHT_STRETCH_STYLE_FACE_NAME_);
            if (d.face_name.empty()) d.face_name = get_first(DWRITE_FONT_PROPERTY_ID_TYPOGRAPHIC_FACE_NAME_);
            d.full_name = get_first(DWRITE_FONT_PROPERTY_ID_FULL_NAME_);
            d.postscript = get_first(DWRITE_FONT_PROPERTY_ID_POSTSCRIPT_NAME_);
            int parsed = 0;
            if (parse_u16_int(get_first(DWRITE_FONT_PROPERTY_ID_WEIGHT_), &parsed) && parsed >= 1 && parsed <= 999) d.weight = parsed;
            if (parse_u16_int(get_first(DWRITE_FONT_PROPERTY_ID_STRETCH_), &parsed) && parsed >= 1 && parsed <= 9) d.stretch = parsed;
            if (parse_u16_int(get_first(DWRITE_FONT_PROPERTY_ID_STYLE_), &parsed) && parsed >= 0 && parsed <= 2) d.style = parsed;
            descs.push_back(std::move(d));
        }
    }
    return dwrite_create_collection_from_descs(std::move(descs), fontset, out);
}

HRESULT dwrite_create_download_queue(IDWriteFontDownloadQueue **out)
{
    if (!out) return E_INVALIDARG;
    *out = new FontDownloadQueue();
    return S_OK;
}
