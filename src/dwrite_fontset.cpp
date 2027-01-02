/*
 * DirectWrite 3 font sets, builder, font face references, string lists and download queue:
 * IDWriteStringList, IDWriteFontFaceReference, IDWriteFontSet, IDWriteFontSetBuilder and
 * IDWriteFontDownloadQueue (dwrite_3.h).
 */
#include "dwrite.h"
#include "util/sysv_lock.h"
#include "util/ascii.h"
#include "util/call_refs.h"
#include "util/com_box.h"
#include "util/com_slots.h"
#include "util/east_asian_fonts.h"
#include "util/filetime.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/peek_len.h"
#include "util/read_once.h"
#include "util/try_alloc.h"
#include "util/try_shared.h"
#include "util/unwind_undo.h"
#include <sys/stat.h>
#include <math.h>
#include <array>
#include <algorithm>
#include <new>
#include <unordered_map>
#include <unordered_set>

#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif

namespace tt_dwrite_fontset {
typedef std::u16string ws;

ws W(const WCHAR *s) { return s ? ws((const char16_t *)s) : ws(); }

ws lower_ascii(const ws &s) { return tt_u16_ascii_lower(s); }

bool ieq(const ws &a, const ws &b) { return tt_u16_ieq(a, b); }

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
    return (int64_t)tt_unix_timespec_to_ft100(st.st_mtim);
}

bool valid_prop_id(int id)
{
    return id > DWRITE_FONT_PROPERTY_ID_NONE_ && id < DWRITE_FONT_PROPERTY_ID_TOTAL_RS3_;
}
static void com_release_app(void *p) { tt::AppCall app; ((tt::IUnknown *)p)->Release(); }

struct FontProp {
    int propertyId;
    ws propertyValue, localeName;
};

bool read_guest_wstr_unbounded(const WCHAR *p, ws &out, bool allow_null = false)
{
    out.clear();
    if (!p) return allow_null;
    size_t len = 0;
    if (!tt_peek_len(p, &len)) return false;
    if (!len) return true;
    size_t bytes = 0;
    if (!tt::checked_mul(len, sizeof(char16_t), &bytes) || !tt::try_str_reserve(out, len)) return false;
    out.resize(len);
    if (!tt_probe_peek_copy(&out[0], p, bytes)) { out.clear(); return false; }
    return true;
}

template <class T> bool vec_ready(std::vector<T> &v, size_t add = 1)
{
    size_t need = 0;
    return tt::checked_add(v.size(), add, &need) && tt::try_vec_grow(v, need);
}

/* the program's properties, each read once (its threads, and its objects that the callers ask, may change them): false for
 * one that is not valid */
bool read_props(const DWRITE_FONT_PROPERTY_ *props, UINT32 count, std::vector<FontProp> &own)
{
    if (!count) return true;
    size_t cb = 0;
    if (!props || !tt::checked_mul((size_t)count, sizeof(DWRITE_FONT_PROPERTY_), &cb) || !tt_mem_readable(props, cb))
        return false;
    if (!vec_ready(own, count)) return false;
    for (UINT32 i = 0; i < count; i++) {
        DWRITE_FONT_PROPERTY_ p{};
        if (!tt_peek_copy(&p, props + i, sizeof p)) return false;
        if (!valid_prop_id(p.propertyId) || !p.propertyValue) return false;
        ws val, loc;
        if (!read_guest_wstr_unbounded(p.propertyValue, val, false)) return false;
        if (p.localeName && !read_guest_wstr_unbounded(p.localeName, loc, false)) return false;
        own.push_back({ p.propertyId, std::move(val), std::move(loc) });
    }
    return true;
}

/* ================================================================== IDWriteStringList */

struct StringList final : tt::Com<StringList, IDWriteStringList> {
    std::vector<std::pair<ws, ws>> items;   /* locale, string */
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IDWriteStringList }); }
    UINT32 WINAPI GetCount() override { return (UINT32)items.size(); }
    HRESULT WINAPI GetLocaleNameLength(UINT32 i, UINT32 *len) override
    {
        if (!len) return E_INVALIDARG;
        if (i >= items.size()) { *len = ~0u; return E_FAIL; }
        *len = (UINT32)items[i].first.size();
        return S_OK;
    }
    HRESULT WINAPI GetLocaleName(UINT32 i, WCHAR *buf, UINT32 size) override
    {
        if (i >= items.size()) return E_FAIL;
        return copy_out(items[i].first, buf, size);
    }
    HRESULT WINAPI GetStringLength(UINT32 i, UINT32 *len) override
    {
        if (!len) return E_INVALIDARG;
        if (i >= items.size()) { *len = ~0u; return E_FAIL; }
        *len = (UINT32)items[i].second.size();
        return S_OK;
    }
    HRESULT WINAPI GetString(UINT32 i, WCHAR *buf, UINT32 size) override
    {
        if (i >= items.size()) return E_FAIL;
        return copy_out(items[i].second, buf, size);
    }
};

/* ================================================================== IDWriteFontDownloadQueue */

struct FontDownloadQueue final : tt::Com<FontDownloadQueue, IDWriteFontDownloadQueue> {
    LONG own_refs_ = 1;
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    std::vector<std::pair<UINT32, IDWriteFontDownloadListener *>> listeners;
    UINT32 next_token = 1;
    ~FontDownloadQueue()
    {
        pthread_mutex_destroy(&lock);
    }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *q = static_cast<FontDownloadQueue *>(p);
        if (!q) return;
        if (!tt_unwind_ending && !q->listeners.empty()) {
            tt::UnwindUndo retry(q, destroy, false, true);
            while (!q->listeners.empty()) {
                IDWriteFontDownloadListener *l = q->listeners.back().second;
                q->listeners.pop_back();
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                tt::com_release_safe(l);
            }
            retry.end();
        }
        delete q;
    }
    [[gnu::noinline, gnu::cold]] static void WINAPI destroy_ms(FontDownloadQueue *q) { destroy(q); }
    ULONG WINAPI TT_NOSP AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI TT_NOSP Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) destroy_ms(this);
        return (ULONG)r;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IDWriteFontDownloadQueue }); }
    HRESULT WINAPI AddListener(IDWriteFontDownloadListener *listener, UINT32 *token) override
    {
        if (!token || !tt_mem_writable(token, sizeof *token)) return E_INVALIDARG;
        *token = 0;
        if (!listener || !tt_probe_com_iface(listener, 3, true)) return E_INVALIDARG;
        tt::SelfPin<FontDownloadQueue> self_pin(this);
        if (!tt::com_addref_safe(listener)) return E_INVALIDARG;
        UINT32 t = 0;
        bool oom = false;
        {
            tt::SysvScopedLock g(lock);
            if (!vec_ready(listeners)) {
                oom = true;
            } else {
                t = next_token++;
                if (!t) t = next_token++;
                listeners.push_back({ t, listener });
            }
        }
        if (oom) {
            tt::com_release_safe(listener);
            return E_OUTOFMEMORY;
        }
        if (!tt_probe_poke_copy(token, &t, sizeof(t))) {
            IDWriteFontDownloadListener *dropped = NULL;
            {
                tt::SysvScopedLock g(lock);
                for (size_t i = listeners.size(); i > 0; i--) {
                    if (listeners[i - 1].first == t) {
                        dropped = listeners[i - 1].second;
                        listeners.erase(listeners.begin() + (long)(i - 1));
                        break;
                    }
                }
            }
            if (dropped) tt::com_release_safe(dropped);
            return E_INVALIDARG;
        }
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
        tt::com_release_safe(dropped);
        return S_OK;
    }
    BOOL WINAPI IsEmpty() override { return TRUE; }
    HRESULT WINAPI BeginDownload(tt::IUnknown *context) override { (void)context; return S_OK; }
    HRESULT WINAPI CancelDownload() override { return S_OK; }
    UINT64 WINAPI GetGenerationCount() override { return 0; }
};

/* ================================================================== IDWriteFontFaceReference */

struct FontFaceReference final : tt::Com<FontFaceReference, IDWriteFontFaceReference1> {
    LONG own_refs_ = 1;
    std::atomic<IDWriteFontFile *> file{ nullptr };
    std::string unix_path;
    UINT32 index = 0;
    int sims = 0;
    std::vector<DWRITE_FONT_AXIS_VALUE_> axis_values;
    tt::IUnknown *owner_factory = nullptr;
    std::atomic<bool> have_size{ false };
    std::atomic<unsigned long long> cached_size{ 0 };

    static inline tt::LiveSet<FontFaceReference, IDWriteFontFaceReference1> *s_live_ = nullptr;
    static WINAPI __attribute__((noinline, cold)) tt::LiveSet<FontFaceReference, IDWriteFontFaceReference1> *live_init_slow()
    {
        alignas(tt::LiveSet<FontFaceReference, IDWriteFontFaceReference1>) static unsigned char storage[sizeof(tt::LiveSet<FontFaceReference, IDWriteFontFaceReference1>)];
        static auto *s = new (storage) tt::LiveSet<FontFaceReference, IDWriteFontFaceReference1>();
        __atomic_store_n(&s_live_, s, __ATOMIC_RELEASE);
        return s;
    }
    static tt::LiveSet<FontFaceReference, IDWriteFontFaceReference1> &live()
    {
        auto *p = __atomic_load_n(&s_live_, __ATOMIC_ACQUIRE);
        return __builtin_expect(p != nullptr, 1) ? *p : *live_init_slow();
    }
    bool publish() { return live().add(this); }
    void unreg() { live().remove(this); }
    bool try_addref()
    {
        LONG cur = __atomic_load_n(&own_refs_, __ATOMIC_ACQUIRE);
        while (cur > 0) {
            if (__atomic_compare_exchange_n(&own_refs_, &cur, cur + 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                return true;
        }
        return false;
    }
    ~FontFaceReference() { unreg(); }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *r = static_cast<FontFaceReference *>(p);
        if (!r) return;
        r->unreg();
        if (!tt_unwind_ending) {
            tt::UnwindUndo retry(r, destroy, false, true);
            if (IDWriteFontFile *f = r->file.exchange(nullptr, std::memory_order_acq_rel)) {
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                tt::com_release_safe(f);
            }
            if (tt::IUnknown *of = r->owner_factory) {
                r->owner_factory = nullptr;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                tt::com_release_safe(of);
            }
            retry.end();
        } else {
            r->file.store(nullptr, std::memory_order_relaxed);
            r->owner_factory = nullptr;
        }
        delete r;
    }
    [[gnu::noinline, gnu::cold]] static void WINAPI destroy_ms(FontFaceReference *r) { destroy(r); }
    ULONG WINAPI TT_NOSP AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI TT_NOSP Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) destroy_ms(this);
        return (ULONG)r;
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_IDWriteFontFaceReference, &IID_IDWriteFontFaceReference1 });
    }

    IDWriteFontFile *ensure_file_raw()
    {
        IDWriteFontFile *f = file.load(std::memory_order_acquire);
        if (!f) {
            if (unix_path.empty()) return nullptr;
            IDWriteFontFile *lf = dwrite_local_file(unix_path);
            if (!lf) return nullptr;
            IDWriteFontFile *expected = nullptr;
            if (file.compare_exchange_strong(expected, lf, std::memory_order_acq_rel, std::memory_order_acquire)) {
                f = lf;
            } else {
                lf->Release();
                f = expected;
            }
        }
        if (!tt_probe_com_iface(f, 3, true)) return nullptr;
        { tt::AppCall app; f->AddRef(); }
        return f;
    }
    tt::ComPtr<IDWriteFontFile> ensure_file()
    {
        return tt::ComPtr<IDWriteFontFile>(ensure_file_raw());
    }
    IDWriteFontFile *ensure_file_held(tt::CallRefs &refs)
    {
        IDWriteFontFile *f = ensure_file_raw();
        if (f) refs.hold(f, com_release_app);
        return f;
    }

    HRESULT WINAPI CreateFontFace(IDWriteFontFace3 **fontface) override
    {
        return CreateFontFaceWithSimulations(sims, fontface);
    }
    HRESULT WINAPI CreateFontFaceWithSimulations(int simulations, IDWriteFontFace3 **fontface) override
    {
        if (!fontface || !tt_mem_writable(fontface, sizeof *fontface)) return E_INVALIDARG;
        *fontface = NULL;
        if ((simulations & ~3) != 0) return E_INVALIDARG;
        tt::SelfPin<FontFaceReference> self_pin(this);
        tt::CallRefs refs;
        IDWriteFontFile *f = ensure_file_held(refs);
        IDWriteFontFace3 *out_face = NULL;
        HRESULT hr = dwrite_create_face_from_file(f, unix_path, index, simulations, &out_face);
        if (FAILED(hr)) return hr == E_INVALIDARG ? DWRITE_E_FILEFORMAT : hr;
        if (!tt_probe_poke_copy(fontface, &out_face, sizeof(out_face))) {
            if (out_face) tt::com_release_safe(out_face);
            return E_INVALIDARG;
        }
        return hr;
    }
    BOOL WINAPI Equals(IDWriteFontFaceReference *other) override;
    UINT32 WINAPI GetFontFaceIndex() override { return index; }
    int WINAPI GetSimulations() override { return sims; }
    HRESULT WINAPI GetFontFile(IDWriteFontFile **fontfile) override
    {
        if (!fontfile || !tt_mem_writable(fontfile, sizeof *fontfile)) return E_INVALIDARG;
        *fontfile = NULL;
        tt::SelfPin<FontFaceReference> self_pin(this);
        tt::CallRefs refs;
        IDWriteFontFile *f = ensure_file_held(refs);
        if (!f) return DWRITE_E_FILENOTFOUND;
        IDWriteFontFile *cloned = dwrite_clone_font_file(f, unix_path);
        if (!cloned) return E_OUTOFMEMORY;
        if (!tt_probe_poke_copy(fontfile, &cloned, sizeof(cloned))) {
            tt::com_release_safe(cloned);
            return E_INVALIDARG;
        }
        return S_OK;
    }
    static HRESULT create_stream_from_key_guest(IDWriteFontFileLoader *loader, const void *key, UINT32 key_size, IDWriteFontFileStream **s)
    {
        void *gkey = nullptr;
        if (key && key_size) {
            if (!tt_mem_readable(key, key_size)) return E_INVALIDARG;
            gkey = tt_heap_alloc(key_size, false);
            if (!gkey) return E_OUTOFMEMORY;
            if (!tt_peek_copy(gkey, key, key_size)) {
                tt_heap_free(gkey);
                return E_INVALIDARG;
            }
        }
        tt::UnwindUndo gkey_undo(gkey, [](void *p) { if (p) tt_heap_free(p); });
        HRESULT hr;
        { tt::AppCall app; hr = loader->CreateStreamFromKey(gkey, key_size, s); }
        gkey_undo.end();
        if (gkey) tt_heap_free(gkey);
        return hr;
    }
    UINT64 WINAPI GetFileSize() override
    {
        if (have_size.load(std::memory_order_acquire)) return cached_size.load(std::memory_order_relaxed);
        tt::SelfPin<FontFaceReference> self_pin(this);
        UINT64 sz = 0;
        if (!unix_path.empty()) {
            struct stat st;
            if (stat(unix_path.c_str(), &st) == 0 && st.st_size > 0) sz = (UINT64)st.st_size;
        } else {
            tt::CallRefs refs;
            IDWriteFontFile *f = ensure_file_held(refs);
            if (f && tt_probe_com_slots(f, { 3, 4 })) {
                const void *key = NULL; UINT32 key_size = 0;
                IDWriteFontFileLoader *loader = NULL;
                HRESULT hr;
                { tt::AppCall app; hr = f->GetReferenceKey(&key, &key_size); }
                if (!FAILED(hr)) {
                    { tt::AppCall app; hr = f->GetLoader(&loader); }
                    if (!FAILED(hr) && loader) {
                        if (tt_probe_com_slots(loader, { 3 })) {
                            refs.hold(loader, com_release_app);
                            IDWriteFontFileStream *s = NULL;
                            hr = create_stream_from_key_guest(loader, key, key_size, &s);
                            refs.undo(loader);
                            if (!FAILED(hr) && s) {
                                if (tt_probe_com_slots(s, { 5 })) {
                                    refs.hold(s, com_release_app);
                                    { tt::AppCall app; s->GetFileSize(&sz); }
                                    refs.undo(s);
                                } else if (tt_probe_com_iface(s, 3, true)) {
                                    com_release_app(s);
                                }
                            }
                        } else if (tt_probe_com_iface(loader, 3, true)) {
                            com_release_app(loader);
                        }
                    }
                }
            }
        }
        cached_size.store(sz, std::memory_order_relaxed);
        have_size.store(true, std::memory_order_release);
        return sz;
    }
    UINT64 WINAPI GetLocalFileSize() override { return GetFileSize(); }
    HRESULT WINAPI GetFileTime(FILETIME *writetime) override
    {
        if (!writetime || !tt_mem_writable(writetime, sizeof(*writetime))) return E_INVALIDARG;
        writetime->dwLowDateTime = 0;
        writetime->dwHighDateTime = 0;
        if (!unix_path.empty()) {
            struct stat st;
            if (stat(unix_path.c_str(), &st) != 0) return DWRITE_E_FILENOTFOUND;
            int64_t t = stat_file_time(st);
            FILETIME ft = { (DWORD)t, (DWORD)((UINT64)t >> 32) };
            if (!tt_probe_poke_copy(writetime, &ft, sizeof(ft))) return E_INVALIDARG;
            return S_OK;
        }
        tt::SelfPin<FontFaceReference> self_pin(this);
        tt::CallRefs refs;
        IDWriteFontFile *f = ensure_file_held(refs);
        if (!f || !tt_probe_com_slots(f, { 3, 4 })) return DWRITE_E_FILENOTFOUND;
        const void *key = NULL; UINT32 key_size = 0;
        IDWriteFontFileLoader *loader = NULL;
        HRESULT hr;
        { tt::AppCall app; hr = f->GetReferenceKey(&key, &key_size); }
        if (FAILED(hr)) return E_FAIL;
        { tt::AppCall app; hr = f->GetLoader(&loader); }
        if (FAILED(hr) || !loader) return E_FAIL;
        if (!tt_probe_com_slots(loader, { 3 })) {
            if (tt_probe_com_iface(loader, 3, true)) com_release_app(loader);
            return E_FAIL;
        }
        refs.hold(loader, com_release_app);
        IDWriteFontFileStream *s = NULL;
        hr = create_stream_from_key_guest(loader, key, key_size, &s);
        refs.undo(loader);
        if (FAILED(hr) || !s) return hr ? hr : E_FAIL;
        if (!tt_probe_com_slots(s, { 6 })) {
            if (tt_probe_com_iface(s, 3, true)) com_release_app(s);
            return E_FAIL;
        }
        refs.hold(s, com_release_app);
        UINT64 t = 0;
        { tt::AppCall app; hr = s->GetLastWriteTime(&t); }
        if (FAILED(hr)) return hr;
        FILETIME ft = { (DWORD)t, (DWORD)(t >> 32) };
        if (!tt_probe_poke_copy(writetime, &ft, sizeof(ft))) return E_INVALIDARG;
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
    /* ---- IDWriteFontFaceReference1 */
    HRESULT WINAPI CreateFontFace(IDWriteFontFace5 **fontface) override
    {
        if (!fontface || !tt_poke_zero(fontface, sizeof *fontface)) return E_INVALIDARG;
        tt::SelfPin<FontFaceReference> self_pin(this);
        tt::CallRefs refs;
        IDWriteFontFile *f = ensure_file_held(refs);
        IDWriteFontFace5 *out_face = NULL;
        HRESULT hr = dwrite_create_face_from_file_axes(f, unix_path, index, sims,
            axis_values.empty() ? nullptr : axis_values.data(), (UINT32)axis_values.size(), &out_face);
        if (FAILED(hr)) return hr == E_INVALIDARG ? DWRITE_E_FILEFORMAT : hr;
        if (!tt_probe_poke_copy(fontface, &out_face, sizeof(out_face))) {
            if (out_face) tt::com_release_safe(out_face);
            return E_INVALIDARG;
        }
        return hr;
    }
    UINT32 WINAPI GetFontAxisValueCount() override { return (UINT32)axis_values.size(); }
    HRESULT WINAPI GetFontAxisValues(DWRITE_FONT_AXIS_VALUE_ *values, UINT32 num_values) override
    {
        if (num_values && !values) return E_INVALIDARG;
        if (num_values < axis_values.size()) return (HRESULT)0x8007007A;   /* E_NOT_SUFFICIENT_BUFFER */
        size_t cb = 0;
        if (!axis_values.empty()) {
            if (!tt::checked_mul(axis_values.size(), sizeof(DWRITE_FONT_AXIS_VALUE_), &cb) || !tt_poke_copy(values, axis_values.data(), cb)) return E_INVALIDARG;
        }
        return S_OK;
    }
};

tt::ComPtr<FontFaceReference> as_font_face_ref(IDWriteFontFaceReference *r)
{
    return FontFaceReference::live().acquire(r);
}

static bool axis_values_equal(const std::vector<DWRITE_FONT_AXIS_VALUE_> &a, const DWRITE_FONT_AXIS_VALUE_ *b, size_t bn)
{
    if (a.size() != bn) return false;
    for (size_t i = 0; i < bn; i++) {
        if (a[i].axisTag != b[i].axisTag || a[i].value != b[i].value) return false;
    }
    return true;
}

BOOL WINAPI FontFaceReference::Equals(IDWriteFontFaceReference *other)
{
    if (!other) return FALSE;
    if (other == static_cast<IDWriteFontFaceReference *>(this)) return TRUE;
    tt::SelfPin<FontFaceReference> self_pin(this);
    if (auto o = as_font_face_ref(other)) {
        if (index != o->index || sims != o->sims) return FALSE;
        if (!axis_values_equal(axis_values, o->axis_values.data(), o->axis_values.size())) return FALSE;
        if (!unix_path.empty() && !o->unix_path.empty()) return unix_path == o->unix_path ? TRUE : FALSE;
        tt::UnwindUndo o_undo(o.get(), [](void *p) { static_cast<FontFaceReference *>(p)->Release(); });
        tt::CallRefs refs;
        IDWriteFontFile *fa = ensure_file_held(refs), *fb = o->ensure_file_held(refs);
        bool eq = dwrite_font_files_equal(fa, fb);
        o_undo.end();
        return eq ? TRUE : FALSE;
    }
    if (!tt_probe_com_slots(other, { 6, 7, 8 })) return FALSE;
    UINT32 oidx = 0; int osims = 0;
    { tt::AppCall app; oidx = other->GetFontFaceIndex(); osims = other->GetSimulations(); }
    if (oidx != index || osims != sims) return FALSE;
    tt::CallRefs refs;
    void *p1 = NULL;
    HRESULT qhr;
    { GUID iid_ref1 = IID_IDWriteFontFaceReference1; tt::AppCall app; qhr = other->QueryInterface(iid_ref1, &p1); }
    if (qhr == S_OK && p1) {
        auto *r1 = static_cast<IDWriteFontFaceReference1 *>(p1);
        if (!tt_probe_com_slots(r1, { 18, 19 })) {
            if (tt_probe_com_iface(r1, 3, true)) com_release_app(r1);
            return FALSE;
        }
        refs.hold(r1, com_release_app);
        UINT32 oc = 0;
        { tt::AppCall app; oc = r1->GetFontAxisValueCount(); }
        bool aeq = (oc == axis_values.size());
        if (aeq && oc) {
            size_t cb = 0;
            if (!tt::checked_mul((size_t)oc, sizeof(DWRITE_FONT_AXIS_VALUE_), &cb)) return FALSE;
            auto *ov = (DWRITE_FONT_AXIS_VALUE_ *)tt_heap_alloc(cb, true);
            if (!ov) return FALSE;
            tt::UnwindUndo ov_undo(ov, tt_heap_free);
            HRESULT ahr;
            { tt::AppCall app; ahr = r1->GetFontAxisValues(ov, oc); }
            ov_undo.end();
            aeq = !FAILED(ahr) && axis_values_equal(axis_values, ov, oc);
            tt_heap_free(ov);
        }
        refs.undo(r1);
        if (!aeq) return FALSE;
    } else if (!axis_values.empty()) {
        return FALSE;
    }
    IDWriteFontFile *of = NULL;
    HRESULT fhr;
    { tt::AppCall app; fhr = other->GetFontFile(&of); }
    if (FAILED(fhr) || !of) return FALSE;
    if (!tt_probe_com_slots(of, { 3, 4 })) {
        if (tt_probe_com_iface(of, 3, true)) com_release_app(of);
        return FALSE;
    }
    refs.hold(of, com_release_app);
    IDWriteFontFile *fa = ensure_file_held(refs);
    return dwrite_font_files_equal(fa, of) ? TRUE : FALSE;
}

/* ================================================================== IDWriteFontSet */

struct FontSetEntry {
    std::string unix_path;
    tt::ComPtr<IDWriteFontFile> file;
    tt::ComPtr<IDWriteFontFaceReference> ref;
    UINT32 index = 0;
    int sims = 0;
    int weight = 400, stretch = 5, style = 0;
    std::vector<DWRITE_FONT_AXIS_VALUE_> axis_values;
    std::vector<DWRITE_FONT_AXIS_RANGE_> axis_ranges;
    std::array<std::vector<std::pair<ws, ws>>, DWRITE_FONT_PROPERTY_ID_TOTAL_RS3_> props;

    HRESULT get_ref1(IDWriteFontFaceReference1 **out) const
    {
        if (!axis_values.empty())
            return dwrite_create_font_face_ref1(file.get(), unix_path, index, sims, axis_values.data(), (UINT32)axis_values.size(), out);
        DWRITE_FONT_AXIS_VALUE_ std_axes[4] = {
            { DWRITE_FONT_AXIS_TAG_WEIGHT_, (FLOAT)weight },
            { DWRITE_FONT_AXIS_TAG_WIDTH_, dwrite_stretch_to_width(stretch) },
            { DWRITE_FONT_AXIS_TAG_ITALIC_, style == 2 ? 1.0f : 0.0f },
            { DWRITE_FONT_AXIS_TAG_SLANT_, style == 1 ? -20.0f : 0.0f },
        };
        return dwrite_create_font_face_ref1(file.get(), unix_path, index, sims, std_axes, 4, out);
    }
    template <class Fn>
    void for_each_effective_range(Fn &&fn) const
    {
        if (!axis_ranges.empty()) {
            for (const auto &r : axis_ranges) fn(r);
        } else if (!axis_values.empty()) {
            for (const auto &v : axis_values) fn(DWRITE_FONT_AXIS_RANGE_{ v.axisTag, v.value, v.value });
        } else {
            fn(DWRITE_FONT_AXIS_RANGE_{ DWRITE_FONT_AXIS_TAG_WEIGHT_, (FLOAT)weight, (FLOAT)weight });
            FLOAT wd = dwrite_stretch_to_width(stretch);
            fn(DWRITE_FONT_AXIS_RANGE_{ DWRITE_FONT_AXIS_TAG_WIDTH_, wd, wd });
            FLOAT sl = style == 1 ? -20.0f : 0.0f;
            fn(DWRITE_FONT_AXIS_RANGE_{ DWRITE_FONT_AXIS_TAG_SLANT_, sl, sl });
            FLOAT it = style == 2 ? 1.0f : 0.0f;
            fn(DWRITE_FONT_AXIS_RANGE_{ DWRITE_FONT_AXIS_TAG_ITALIC_, it, it });
        }
    }
    std::vector<DWRITE_FONT_AXIS_RANGE_> effective_ranges() const
    {
        if (!axis_ranges.empty()) return axis_ranges;
        std::vector<DWRITE_FONT_AXIS_RANGE_> out;
        for_each_effective_range([&](const DWRITE_FONT_AXIS_RANGE_ &r) { out.push_back(r); });
        return out;
    }
    bool matches_axis_range(const DWRITE_FONT_AXIS_RANGE_ &q) const
    {
        bool found = false, match = false;
        for_each_effective_range([&](const DWRITE_FONT_AXIS_RANGE_ &r) {
            if (!found && r.axisTag == q.axisTag) {
                found = true;
                match = (r.minValue <= q.maxValue && r.maxValue >= q.minValue);
            }
        });
        return match;
    }
    double axis_distance(const DWRITE_FONT_AXIS_VALUE_ *vals, UINT32 count) const
    {
        if (!vals || !count) return 0.0;
        double dist = 0.0;
        for (UINT32 i = 0; i < count; i++) {
            double best = 1000.0;
            bool found = false;
            for_each_effective_range([&](const DWRITE_FONT_AXIS_RANGE_ &r) {
                if (found || r.axisTag != vals[i].axisTag) return;
                FLOAT v = vals[i].value;
                FLOAT d = v < r.minValue ? (r.minValue - v) : (v > r.maxValue ? (v - r.maxValue) : 0.0f);
                best = (double)d;
                found = true;
            });
            dist += best;
        }
        return dist;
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
        if (ref && ofile && tt_probe_com_slots(ref.get(), { 8 })) {
            tt::CallRefs refs;
            IDWriteFontFile *rf = NULL;
            HRESULT hr;
            { tt::AppCall app; hr = ref->GetFontFile(&rf); }
            if (!FAILED(hr) && rf) {
                if (tt_probe_com_slots(rf, { 3, 4 })) {
                    refs.hold(rf, com_release_app);
                    return dwrite_font_files_equal(rf, ofile);
                }
                if (tt_probe_com_iface(rf, 3, true)) com_release_app(rf);
            }
        }
        return false;
    }

    bool matches_prop(const FontProp &p) const
    {
        if (!valid_prop_id(p.propertyId)) return false;
        for (const auto &kv : props[(size_t)p.propertyId]) {
            if (!ieq(kv.second, p.propertyValue)) continue;
            if (!p.localeName.empty() && !ieq(kv.first, p.localeName)) continue;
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
        const char *en = tt_ea_english(family);   /* an East Asian font by the name in its own language */
        return en && matches_family(ws(en, en + strlen(en)));
    }

    ws first_prop(int pid) const
    {
        if (!valid_prop_id(pid) || props[(size_t)pid].empty()) return {};
        return props[(size_t)pid][0].second;
    }
};

std::shared_ptr<FontSetEntry> entry_from_desc(const DWriteFontDesc &d)
{
    auto e = tt::try_make_shared<FontSetEntry>();
    if (!e) return nullptr;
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
    if (!ls || !tt_probe_com_slots(ls, { 3, 5, 6, 7, 8 })) return;
    UINT32 n = 0;
    { tt::AppCall app; n = ls->GetCount(); }
    for (UINT32 i = 0; i < n; i++) {
        UINT32 llen = 0, slen = 0;
        HRESULT hr1, hr2;
        { tt::AppCall app; hr1 = ls->GetLocaleNameLength(i, &llen); hr2 = ls->GetStringLength(i, &slen); }
        if (FAILED(hr1) || FAILED(hr2)) continue;
        if (llen == UINT32_MAX || slen == UINT32_MAX) continue;
        size_t lcap = (size_t)llen + 1, scap = (size_t)slen + 1, tot_chars = 0, tot_bytes = 0;
        if (!tt::checked_add(lcap, scap, &tot_chars) || !tt::checked_mul(tot_chars, sizeof(WCHAR), &tot_bytes)) continue;
        auto *gbuf = (WCHAR *)tt_heap_alloc(tot_bytes, true);
        if (!gbuf) continue;
        WCHAR *glb = gbuf;
        WCHAR *gsb = gbuf + lcap;
        tt::UnwindUndo gbuf_undo(gbuf, tt_heap_free);
        HRESULT lhr = S_OK, shr = S_OK;
        if (llen) { tt::AppCall app; lhr = ls->GetLocaleName(i, glb, (UINT32)lcap); }
        { tt::AppCall app; shr = ls->GetString(i, gsb, (UINT32)scap); }
        gbuf_undo.end();
        if (!FAILED(shr) && slen && vec_ready(out)) {
            ws loc, val;
            bool ok_loc = !llen || FAILED(lhr) || tt::try_str_reserve(loc, llen);
            bool ok_val = ok_loc && tt::try_str_reserve(val, slen);
            if (ok_val) {
                if (llen && !FAILED(lhr)) loc.assign((const char16_t *)glb, llen);
                val.assign((const char16_t *)gsb, slen);
                if (!val.empty()) out.push_back({ std::move(loc), std::move(val) });
            }
        }
        tt_heap_free(gbuf);
    }
}

HRESULT populate_entry_from_face(IDWriteFontFace3 *face, FontSetEntry &e)
{
    if (!tt_probe_com_slots(face, { 37, 38, 39, 40, 41, 42 })) return E_INVALIDARG;
    {
        tt::AppCall app;
        e.weight = face->GetWeight();
        e.stretch = face->GetStretch();
        e.style = face->GetStyle();
    }
    tt::CallRefs refs;
    IDWriteLocalizedStrings *ls = NULL;
    HRESULT hr;
    { tt::AppCall app; hr = face->GetFamilyNames(&ls); }
    if (!FAILED(hr) && ls) {
        if (tt_probe_com_iface(ls, 3, true)) {
            refs.hold(ls, com_release_app);
            read_localized_strings(ls, e.props[DWRITE_FONT_PROPERTY_ID_WEIGHT_STRETCH_STYLE_FAMILY_NAME_]);
            refs.undo(ls);
        }
        ls = NULL;
    }
    { tt::AppCall app; hr = face->GetFaceNames(&ls); }
    if (!FAILED(hr) && ls) {
        if (tt_probe_com_iface(ls, 3, true)) {
            refs.hold(ls, com_release_app);
            read_localized_strings(ls, e.props[DWRITE_FONT_PROPERTY_ID_WEIGHT_STRETCH_STYLE_FACE_NAME_]);
            refs.undo(ls);
        }
        ls = NULL;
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
        { tt::AppCall app; hr = face->GetInformationalStrings(m.info_id, &ls, &exists); }
        if (!FAILED(hr) && exists && ls) {
            if (tt_probe_com_iface(ls, 3, true)) {
                refs.hold(ls, com_release_app);
                read_localized_strings(ls, e.props[(size_t)m.prop_id]);
                refs.undo(ls);
            }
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

struct FontSet;
static tt::LiveSet<FontSet, IDWriteFontSet> *g_font_set_live = nullptr;
static WINAPI __attribute__((noinline, cold)) tt::LiveSet<FontSet, IDWriteFontSet> *font_set_live_init()
{
    alignas(tt::LiveSet<FontSet, IDWriteFontSet>) static unsigned char storage[sizeof(tt::LiveSet<FontSet, IDWriteFontSet>)];
    static auto *s = new (storage) tt::LiveSet<FontSet, IDWriteFontSet>();
    __atomic_store_n(&g_font_set_live, s, __ATOMIC_RELEASE);
    return s;
}
tt::LiveSet<FontSet, IDWriteFontSet> &font_set_live()
{
    auto *p = __atomic_load_n(&g_font_set_live, __ATOMIC_ACQUIRE);
    return __builtin_expect(p != nullptr, 1) ? *p : *font_set_live_init();
}

template <class Out, class Obj>
static inline HRESULT dwrite_publish_fontset(Out **out, Obj *fs)
{
    fs->publish();
    Out *p = fs;
    if (!tt_probe_poke_copy(out, &p, sizeof(p))) {
        fs->Release();
        return E_INVALIDARG;
    }
    return S_OK;
}

struct FontSet final : tt::Com<FontSet, IDWriteFontSet4> {
    std::vector<std::shared_ptr<FontSetEntry>> entries;
    bool is_system = false;
    std::atomic<HANDLE> expiration_event{ nullptr };
    LONG fs_refs = 1;
    tt::IUnknown *owner = nullptr;
    void (*detach_fn)(void *, IDWriteFontSet2 *) = nullptr;
    void *detach_ctx = nullptr;

    FontSet() = default;
    void publish() { font_set_live().add(this); }
    bool try_addref()
    {
        LONG cur = __atomic_load_n(&fs_refs, __ATOMIC_ACQUIRE);
        while (cur > 0) {
            if (__atomic_compare_exchange_n(&fs_refs, &cur, cur + 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) return true;
        }
        return false;
    }
    [[gnu::noinline, gnu::cold]] static void WINAPI destroy_ms(FontSet *self)
    {
        font_set_live().remove(self);
        tt::IUnknown *ow = self->owner; self->owner = nullptr;
        auto df = self->detach_fn; void *dc = self->detach_ctx; self->detach_fn = nullptr; self->detach_ctx = nullptr;
        if (df) df(dc, static_cast<IDWriteFontSet2 *>(self));
        delete self;
        if (ow) ow->Release();
    }
    ULONG WINAPI TT_NOSP AddRef() override { return (ULONG)__atomic_add_fetch(&fs_refs, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI TT_NOSP Release() override
    {
        LONG r = __atomic_sub_fetch(&fs_refs, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) destroy_ms(this);
        return (ULONG)r;
    }
    ~FontSet()
    {
        font_set_live().remove(this);
        if (HANDLE ev = expiration_event.exchange(nullptr, std::memory_order_acq_rel)) dwrite_close_event(ev);
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_IDWriteFontSet, &IID_IDWriteFontSet1, &IID_IDWriteFontSet2, &IID_IDWriteFontSet3, &IID_IDWriteFontSet4 });
    }
    UINT32 WINAPI GetFontCount() override { return (UINT32)entries.size(); }
    HRESULT WINAPI GetFontFaceReference(UINT32 index, IDWriteFontFaceReference **reference) override
    {
        if (!reference || !tt_mem_writable(reference, sizeof(*reference))) return E_INVALIDARG;
        *reference = NULL;
        if (index >= entries.size()) return E_INVALIDARG;
        tt::SelfPin<FontSet> self_pin(this);
        IDWriteFontFaceReference1 *ref = NULL;
        HRESULT hr = entries[index]->get_ref1(&ref);
        if (FAILED(hr)) return hr;
        IDWriteFontFaceReference *out_ref = ref;
        if (!tt_probe_poke_copy(reference, &out_ref, sizeof(out_ref))) {
            if (ref) ref->Release();
            return E_INVALIDARG;
        }
        return hr;
    }
    HRESULT WINAPI FindFontFaceReference(IDWriteFontFaceReference *reference, UINT32 *index, BOOL *exists) override
    {
        if (index && !tt_mem_writable(index, sizeof(*index))) return E_INVALIDARG;
        if (exists && !tt_mem_writable(exists, sizeof(*exists))) return E_INVALIDARG;
        if (index) *index = 0xFFFFFFFF;
        if (exists) *exists = FALSE;
        if (!reference || !index || !exists) return E_INVALIDARG;
        tt::SelfPin<FontSet> self_pin(this);
        tt::CallRefs refs;
        auto *opath = new (std::nothrow) std::string();
        if (!opath) return E_OUTOFMEMORY;
        refs.hold(opath, [](void *p) { delete static_cast<std::string *>(p); });
        IDWriteFontFile *ofile = nullptr;
        UINT32 oidx = 0; int osims = 0;
        if (auto r = as_font_face_ref(reference)) {
            *opath = r->unix_path;
            ofile = r->ensure_file_held(refs);
            oidx = r->index;
            osims = r->sims;
        } else {
            if (!tt_probe_com_slots(reference, { 6, 7, 8 })) return E_INVALIDARG;
            IDWriteFontFile *f = NULL;
            HRESULT hr;
            { tt::AppCall app; hr = reference->GetFontFile(&f); }
            if (!FAILED(hr) && f) {
                if (tt_probe_com_iface(f, 3, true)) {
                    refs.hold(f, com_release_app);
                    *opath = dwrite_font_file_unix_path(f);
                    ofile = f;
                }
            }
            { tt::AppCall app; oidx = reference->GetFontFaceIndex(); osims = reference->GetSimulations(); }
        }
        for (size_t i = 0; i < entries.size(); i++) {
            if (entries[i]->matches_identity(*opath, ofile, oidx, osims)) {
                UINT32 idx_val = (UINT32)i;
                UINT32 invalid_idx = 0xFFFFFFFFu;
                BOOL ex_val = TRUE;
                if (!tt_probe_poke_copy(index, &idx_val, sizeof(idx_val))) return E_INVALIDARG;
                if (!tt_probe_poke_copy(exists, &ex_val, sizeof(ex_val))) {
                    (void)tt_probe_poke_copy(index, &invalid_idx, sizeof(invalid_idx));
                    return E_INVALIDARG;
                }
                return S_OK;
            }
        }
        return S_OK;
    }
    HRESULT WINAPI FindFontFace(IDWriteFontFace *fontface, UINT32 *index, BOOL *exists) override
    {
        if (index && !tt_mem_writable(index, sizeof(*index))) return E_INVALIDARG;
        if (exists && !tt_mem_writable(exists, sizeof(*exists))) return E_INVALIDARG;
        if (index) *index = 0xFFFFFFFF;
        if (exists) *exists = FALSE;
        if (!fontface || !index || !exists) return E_INVALIDARG;
        tt::SelfPin<FontSet> self_pin(this);
        tt::CallRefs refs;
        struct FaceIdState { std::string opath; tt::ComPtr<IDWriteFontFile> ofile; };
        auto *st = new (std::nothrow) FaceIdState();
        if (!st) return E_OUTOFMEMORY;
        refs.hold(st, [](void *p) {
            auto *s = static_cast<FaceIdState *>(p);
            tt::AppCall app;
            delete s;
        });
        UINT32 oidx = 0; int osims = 0;
        if (!dwrite_face_identity(fontface, &st->opath, &st->ofile, &oidx, &osims)) return S_OK;
        for (size_t i = 0; i < entries.size(); i++) {
            if (entries[i]->matches_identity(st->opath, st->ofile.get(), oidx, osims)) {
                UINT32 idx_val = (UINT32)i;
                UINT32 invalid_idx = 0xFFFFFFFFu;
                BOOL ex_val = TRUE;
                if (!tt_probe_poke_copy(index, &idx_val, sizeof(idx_val))) return E_INVALIDARG;
                if (!tt_probe_poke_copy(exists, &ex_val, sizeof(ex_val))) {
                    (void)tt_probe_poke_copy(index, &invalid_idx, sizeof(invalid_idx));
                    return E_INVALIDARG;
                }
                return S_OK;
            }
        }
        return S_OK;
    }
    /* Slot 7: GetPropertyValues(id, &string_list) */
    HRESULT WINAPI GetPropertyValues(int id, IDWriteStringList **values) override
    {
        if (!values || !tt_mem_writable(values, sizeof(*values))) return E_INVALIDARG;
        *values = NULL;
        if (!valid_prop_id(id)) return E_INVALIDARG;
        auto *sl = new (std::nothrow) StringList();
        if (!sl) return E_OUTOFMEMORY;
        std::unordered_set<ws> seen;
        for (const auto &e : entries) {
            for (const auto &kv : e->props[(size_t)id]) {
                if (!tt::try_hash_insert_probe(seen) || !vec_ready(sl->items)) { sl->Release(); return E_OUTOFMEMORY; }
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
        if (!values || !tt_mem_writable(values, sizeof *values)) return E_INVALIDARG;
        *values = NULL;
        if (!valid_prop_id(id)) return E_INVALIDARG;
        ws loc_buf;
        if (!read_guest_wstr_unbounded(preferred_locales, loc_buf, true)) return E_INVALIDARG;
        auto prefs = split_locales(loc_buf.empty() ? nullptr : (const WCHAR *)loc_buf.c_str());
        auto *sl = new (std::nothrow) StringList();
        if (!sl) return E_OUTOFMEMORY;
        std::unordered_set<ws> seen;
        for (const auto &e : entries) {
            const auto &v = e->props[(size_t)id];
            if (v.empty()) continue;
            const auto &chosen = pick_preferred_value(v, prefs);
            if (!tt::try_hash_insert_probe(seen) || !vec_ready(sl->items)) { sl->Release(); return E_OUTOFMEMORY; }
            if (seen.insert(lower_ascii(chosen.second)).second) sl->items.push_back(chosen);
        }
        *values = sl;
        return S_OK;
    }
    /* Slot 9: GetPropertyValues(index, id, &exists, &localized_strings) */
    HRESULT WINAPI GetPropertyValues(UINT32 index, int id, BOOL *exists, IDWriteLocalizedStrings **values) override
    {
        if (!exists || !values || !tt_mem_writable(exists, sizeof(*exists)) || !tt_mem_writable(values, sizeof(*values)))
            return E_INVALIDARG;
        *exists = FALSE;
        *values = NULL;
        if (index >= entries.size() || !valid_prop_id(id)) return E_INVALIDARG;
        const auto &v = entries[index]->props[(size_t)id];
        if (v.empty()) return S_OK;
        IDWriteLocalizedStrings *ls = dwrite_make_localized_strings(v);
        if (!ls) return E_OUTOFMEMORY;
        *values = ls;
        *exists = TRUE;
        return S_OK;
    }
    HRESULT WINAPI GetPropertyOccurrenceCount(const DWRITE_FONT_PROPERTY_ *property, UINT32 *count) override
    {
        if (!count || !tt_mem_writable(count, sizeof(*count))) return E_INVALIDARG;
        *count = 0;
        std::vector<FontProp> own;
        if (!property || !read_props(property, 1, own)) return E_INVALIDARG;
        UINT32 n = 0;
        for (const auto &e : entries) if (e->matches_prop(own[0])) n++;
        *count = n;
        return S_OK;
    }
    /* Slot 11: GetMatchingFonts(family, weight, stretch, style, &fontset) */
    HRESULT WINAPI GetMatchingFonts(const WCHAR *family, int weight, int stretch, int style, IDWriteFontSet **fontset) override
    {
        if (!fontset || !tt_mem_writable(fontset, sizeof(*fontset))) return E_INVALIDARG;
        *fontset = NULL;
        ws fam;
        if (!family || !read_guest_wstr_unbounded(family, fam, false)) return E_INVALIDARG;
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
            if (!vec_ready(scored)) return E_OUTOFMEMORY;
            scored.push_back({ s, i });
        }
        std::stable_sort(scored.begin(), scored.end(), [](const auto &a, const auto &b) { return a.first < b.first; });
        auto *fs = new (std::nothrow) FontSet();
        if (!fs) return E_OUTOFMEMORY;
        if (!vec_ready(fs->entries, scored.size())) { delete fs; return E_OUTOFMEMORY; }
        for (const auto &p : scored) fs->entries.push_back(entries[p.second]);
        return dwrite_publish_fontset(fontset, fs);
    }
    /* Slot 12: GetMatchingFonts(props, count, &fontset)
     * Duplicate propertyIds are ORed; distinct propertyIds are ANDed. */
    HRESULT WINAPI GetMatchingFonts(const DWRITE_FONT_PROPERTY_ *props, UINT32 count, IDWriteFontSet **fontset) override
    {
        if (!fontset || !tt_mem_writable(fontset, sizeof(*fontset))) return E_INVALIDARG;
        *fontset = NULL;
        std::vector<FontProp> own;
        if ((count && !props) || !read_props(props, count, own)) return E_INVALIDARG;
        uint32_t needed = 0;
        for (const auto &p : own) needed |= 1u << (unsigned)p.propertyId;
        auto *fs = new (std::nothrow) FontSet();
        if (!fs) return E_OUTOFMEMORY;
        for (const auto &e : entries) {
            uint32_t matched = 0;
            for (const auto &p : own) {
                uint32_t bit = 1u << (unsigned)p.propertyId;
                if (!(matched & bit) && e->matches_prop(p)) matched |= bit;
            }
            if (matched == needed) {
                if (!vec_ready(fs->entries)) { delete fs; return E_OUTOFMEMORY; }
                fs->entries.push_back(e);
            }
        }
        return dwrite_publish_fontset(fontset, fs);
    }

    /* ---- IDWriteFontSet1 */
    HRESULT WINAPI GetMatchingFonts(const DWRITE_FONT_PROPERTY_ *property, const DWRITE_FONT_AXIS_VALUE_ *axis_values, UINT32 num_values, IDWriteFontSet1 **fontset) override
    {
        if (!fontset || !tt_mem_writable(fontset, sizeof(*fontset))) return E_INVALIDARG;
        *fontset = NULL;
        size_t cb = 0;
        std::vector<FontProp> own;
        if ((num_values && (!axis_values || !tt::checked_mul((size_t)num_values, sizeof(DWRITE_FONT_AXIS_VALUE_), &cb) || !tt_mem_readable(axis_values, cb))) ||
            (property && !read_props(property, 1, own))) return E_INVALIDARG;
        if (num_values && !tt::can_alloc_hw(cb)) return E_OUTOFMEMORY;
        std::unique_ptr<DWRITE_FONT_AXIS_VALUE_[]> av(num_values ? new (std::nothrow) DWRITE_FONT_AXIS_VALUE_[num_values] : nullptr);
        if (num_values) {
            if (!av) return E_OUTOFMEMORY;
            if (!tt_probe_peek_copy(av.get(), axis_values, cb)) return E_INVALIDARG;
        }
        std::vector<std::pair<double, size_t>> scored;
        for (size_t i = 0; i < entries.size(); i++) {
            if (!own.empty() && !entries[i]->matches_prop(own[0])) continue;
            if (!vec_ready(scored)) return E_OUTOFMEMORY;
            scored.push_back({ entries[i]->axis_distance(av.get(), num_values), i });
        }
        std::stable_sort(scored.begin(), scored.end(), [](const auto &a, const auto &b) { return a.first < b.first; });
        auto *fs = new (std::nothrow) FontSet();
        if (!fs) return E_OUTOFMEMORY;
        if (!vec_ready(fs->entries, scored.size())) { delete fs; return E_OUTOFMEMORY; }
        for (const auto &p : scored) fs->entries.push_back(entries[p.second]);
        fs->publish();
        IDWriteFontSet1 *out_fs = fs;
        if (!tt_probe_poke_copy(fontset, &out_fs, sizeof(out_fs))) { fs->Release(); return E_INVALIDARG; }
        return S_OK;
    }
    HRESULT WINAPI GetFirstFontResources(IDWriteFontSet1 **fontset) override
    {
        if (!fontset || !tt_mem_writable(fontset, sizeof(*fontset))) return E_INVALIDARG;
        *fontset = NULL;
        tt::SelfPin<FontSet> self_pin(this);
        struct PathKey {
            const std::string *path;
            UINT32 index;
            bool operator==(const PathKey &o) const { return index == o.index && *path == *o.path; }
        };
        struct PathKeyHash {
            size_t operator()(const PathKey &k) const
            {
                return std::hash<std::string>{}(*k.path) ^ ((size_t)k.index * 0x9e3779b9u);
            }
        };
        struct MemKey {
            void *loader;
            UINT32 index;
            std::string key;
            bool operator==(const MemKey &o) const { return loader == o.loader && index == o.index && key == o.key; }
        };
        struct MemKeyHash {
            size_t operator()(const MemKey &k) const
            {
                return std::hash<void *>{}(k.loader) ^ ((size_t)k.index * 0x9e3779b9u) ^ (std::hash<std::string>{}(k.key) << 1);
            }
        };
        struct FirstResState {
            std::unordered_set<PathKey, PathKeyHash> seen_paths;
            std::unordered_set<MemKey, MemKeyHash> mem_seen_set;
            std::vector<const FontSetEntry *> mem_seen_fallback;
            std::vector<std::shared_ptr<FontSetEntry>> picked;
        };
        tt::CallRefs refs;
        auto *st = new (std::nothrow) FirstResState();
        if (!st) return E_OUTOFMEMORY;
        refs.hold(st, [](void *p) { delete static_cast<FirstResState *>(p); });
        if (!entries.empty()) {
            size_t bbytes = 0;
            if (!tt::checked_mul(std::max<size_t>(entries.size(), (size_t)16u), 3u * sizeof(void *), &bbytes) ||
                !tt::try_alloc_probe(bbytes))
                return E_OUTOFMEMORY;
            st->seen_paths.reserve(entries.size());
        }
        for (const auto &e : entries) {
            if (!e->unix_path.empty()) {
                if (!tt::try_hash_insert_probe(st->seen_paths)) return E_OUTOFMEMORY;
                if (!st->seen_paths.insert(PathKey{ &e->unix_path, e->index }).second) continue;
                if (!vec_ready(st->picked)) return E_OUTOFMEMORY;
                st->picked.push_back(e);
            } else {
                bool handled = false;
                if (e->file && tt_probe_com_slots(e->file.get(), { 3, 4 })) {
                    IDWriteFontFileLoader *ldr = NULL;
                    const void *rk = NULL; UINT32 rs = 0;
                    HRESULT hr1;
                    { tt::AppCall app; hr1 = e->file->GetLoader(&ldr); }
                    if (!FAILED(hr1) && ldr) {
                        bool ldr_ok = tt_probe_com_iface(ldr, 3, true);
                        if (ldr_ok) refs.hold(ldr, com_release_app);
                        HRESULT hr2;
                        { tt::AppCall app; hr2 = e->file->GetReferenceKey(&rk, &rs); }
                        if (ldr_ok) refs.undo(ldr);
                        bool ok_rk = !FAILED(hr2) && (rs == 0 || (rk != NULL && tt_mem_readable(rk, rs)));
                        if (ok_rk) {
                            std::string key_str;
                            bool key_ok = true;
                            if (rs) {
                                if (!tt::try_str_reserve(key_str, rs)) return E_OUTOFMEMORY;
                                key_str.resize(rs);
                                key_ok = tt_probe_peek_copy(&key_str[0], rk, rs);
                            }
                            if (key_ok) {
                                handled = true;
                                if (!tt::try_hash_insert_probe(st->mem_seen_set)) return E_OUTOFMEMORY;
                                MemKey mk{ (void *)ldr, e->index, std::move(key_str) };
                                if (st->mem_seen_set.insert(std::move(mk)).second) {
                                    if (!vec_ready(st->picked)) return E_OUTOFMEMORY;
                                    st->picked.push_back(e);
                                }
                            }
                        }
                    }
                }
                if (!handled) {
                    bool dup = false;
                    for (const FontSetEntry *k : st->mem_seen_fallback) {
                        if (k->index == e->index && k->file && e->file && dwrite_font_files_equal(k->file.get(), e->file.get())) {
                            dup = true;
                            break;
                        }
                    }
                    if (!dup) {
                        if (e->file) {
                            if (!vec_ready(st->mem_seen_fallback)) return E_OUTOFMEMORY;
                            st->mem_seen_fallback.push_back(e.get());
                        }
                        if (!vec_ready(st->picked)) return E_OUTOFMEMORY;
                        st->picked.push_back(e);
                    }
                }
            }
        }
        auto *fs = new (std::nothrow) FontSet();
        if (!fs) return E_OUTOFMEMORY;
        fs->entries = std::move(st->picked);
        fs->publish();
        IDWriteFontSet1 *out_fs = fs;
        if (!tt_probe_poke_copy(fontset, &out_fs, sizeof(out_fs))) {
            fs->Release();
            return E_INVALIDARG;
        }
        return S_OK;
    }
    /* Slot 2 of IDWriteFontSet1: GetFilteredFonts(indices, num_indices, fontset) */
    HRESULT WINAPI GetFilteredFonts(const UINT32 *indices, UINT32 num_indices, IDWriteFontSet1 **fontset) override
    {
        if (!fontset || !tt_mem_writable(fontset, sizeof(*fontset))) return E_INVALIDARG;
        *fontset = NULL;
        size_t cb = 0;
        if (num_indices && (!indices || !tt::checked_mul((size_t)num_indices, sizeof(UINT32), &cb) || !tt_mem_readable(indices, cb)))
            return E_INVALIDARG;
        if (num_indices && !tt::can_alloc_hw(cb)) return E_OUTOFMEMORY;
        std::unique_ptr<UINT32[]> snap(num_indices ? new (std::nothrow) UINT32[num_indices] : nullptr);
        if (num_indices) {
            if (!snap) return E_OUTOFMEMORY;
            if (!tt_probe_peek_copy(snap.get(), indices, cb)) return E_INVALIDARG;
            for (UINT32 i = 0; i < num_indices; i++)
                if (snap[i] >= entries.size()) return E_INVALIDARG;
        }
        auto *fs = new (std::nothrow) FontSet();
        if (!fs) return E_OUTOFMEMORY;
        if (num_indices) {
            if (!tt::try_vec_grow(fs->entries, num_indices)) { fs->Release(); return E_OUTOFMEMORY; }
            for (UINT32 i = 0; i < num_indices; i++)
                fs->entries.push_back(entries[snap[i]]);
        }
        fs->publish();
        IDWriteFontSet1 *out_fs = fs;
        if (!tt_probe_poke_copy(fontset, &out_fs, sizeof(out_fs))) {
            fs->Release();
            return E_INVALIDARG;
        }
        return S_OK;
    }
    /* Slot 3 of IDWriteFontSet1: GetFilteredFonts(axis_ranges, num_ranges, select_any_range, fontset) */
    HRESULT WINAPI GetFilteredFonts(const DWRITE_FONT_AXIS_RANGE_ *axis_ranges, UINT32 num_ranges, BOOL select_any_range, IDWriteFontSet1 **fontset) override
    {
        if (!fontset || !tt_mem_writable(fontset, sizeof(*fontset))) return E_INVALIDARG;
        *fontset = NULL;
        size_t cb = 0;
        if (num_ranges && (!axis_ranges || !tt::checked_mul((size_t)num_ranges, sizeof(DWRITE_FONT_AXIS_RANGE_), &cb) || !tt_mem_readable(axis_ranges, cb)))
            return E_INVALIDARG;
        if (num_ranges && !tt::can_alloc_hw(cb)) return E_OUTOFMEMORY;
        std::unique_ptr<DWRITE_FONT_AXIS_RANGE_[]> ar(num_ranges ? new (std::nothrow) DWRITE_FONT_AXIS_RANGE_[num_ranges] : nullptr);
        if (num_ranges) {
            if (!ar) return E_OUTOFMEMORY;
            if (!tt_probe_peek_copy(ar.get(), axis_ranges, cb)) return E_INVALIDARG;
        }
        auto *fs = new (std::nothrow) FontSet();
        if (!fs) return E_OUTOFMEMORY;
        for (const auto &e : entries) {
            bool ok = num_ranges == 0 ? true : (select_any_range ? false : true);
            for (UINT32 i = 0; i < num_ranges; i++) {
                bool m = e->matches_axis_range(ar[i]);
                if (select_any_range) { if (m) { ok = true; break; } }
                else { if (!m) { ok = false; break; } }
            }
            if (ok) {
                if (!vec_ready(fs->entries)) { delete fs; return E_OUTOFMEMORY; }
                fs->entries.push_back(e);
            }
        }
        fs->publish();
        IDWriteFontSet1 *out_fs = fs;
        if (!tt_probe_poke_copy(fontset, &out_fs, sizeof(out_fs))) { fs->Release(); return E_INVALIDARG; }
        return S_OK;
    }
    /* Slot 4 of IDWriteFontSet1: GetFilteredFonts(props, num_properties, select_any_property, fontset) */
    HRESULT WINAPI GetFilteredFonts(const DWRITE_FONT_PROPERTY_ *props, UINT32 num_properties, BOOL select_any_property, IDWriteFontSet1 **fontset) override
    {
        if (!fontset || !tt_mem_writable(fontset, sizeof(*fontset))) return E_INVALIDARG;
        *fontset = NULL;
        std::vector<FontProp> own;
        if ((num_properties && !props) || !read_props(props, num_properties, own)) return E_INVALIDARG;
        auto *fs = new (std::nothrow) FontSet();
        if (!fs) return E_OUTOFMEMORY;
        for (const auto &e : entries) {
            bool ok = own.empty() ? true : (select_any_property ? false : true);
            for (const auto &p : own) {
                bool m = e->matches_prop(p);
                if (select_any_property) { if (m) { ok = true; break; } }
                else { if (!m) { ok = false; break; } }
            }
            if (ok) {
                if (!vec_ready(fs->entries)) { delete fs; return E_OUTOFMEMORY; }
                fs->entries.push_back(e);
            }
        }
        return dwrite_publish_fontset(fontset, fs);
    }
    /* Slot 5 of IDWriteFontSet1: GetFilteredFontIndices(ranges, ...) */
    HRESULT WINAPI GetFilteredFontIndices(const DWRITE_FONT_AXIS_RANGE_ *ranges, UINT32 num_ranges, BOOL select_any_range,
        UINT32 *indices, UINT32 num_indices, UINT32 *actual_num_indices) override
    {
        if (!actual_num_indices || !tt_mem_writable(actual_num_indices, sizeof(*actual_num_indices))) return E_INVALIDARG;
        *actual_num_indices = 0;
        size_t cb = 0;
        if ((num_ranges && (!ranges || !tt::checked_mul((size_t)num_ranges, sizeof(DWRITE_FONT_AXIS_RANGE_), &cb) || !tt_mem_readable(ranges, cb))) ||
            (num_indices && !indices))
            return E_INVALIDARG;
        if (num_ranges && !tt::can_alloc_hw(cb)) return E_OUTOFMEMORY;
        std::unique_ptr<DWRITE_FONT_AXIS_RANGE_[]> ar(num_ranges ? new (std::nothrow) DWRITE_FONT_AXIS_RANGE_[num_ranges] : nullptr);
        if (num_ranges) {
            if (!ar) return E_OUTOFMEMORY;
            if (!tt_probe_peek_copy(ar.get(), ranges, cb)) return E_INVALIDARG;
        }
        std::vector<UINT32> found;
        for (size_t idx = 0; idx < entries.size(); idx++) {
            bool ok = num_ranges == 0 ? true : (select_any_range ? false : true);
            for (UINT32 i = 0; i < num_ranges; i++) {
                bool m = entries[idx]->matches_axis_range(ar[i]);
                if (select_any_range) { if (m) { ok = true; break; } }
                else { if (!m) { ok = false; break; } }
            }
            if (ok) {
                if (!vec_ready(found)) return E_OUTOFMEMORY;
                found.push_back((UINT32)idx);
            }
        }
        size_t copy_n = std::min<size_t>(num_indices, found.size());
        if (copy_n && (!tt::checked_mul(copy_n, sizeof(UINT32), &cb) || !tt_mem_writable(indices, cb))) return E_INVALIDARG;
        UINT32 actual_val = (UINT32)found.size();
        if (copy_n && !tt_probe_poke_copy(indices, found.data(), cb)) return E_INVALIDARG;
        if (!tt_probe_poke_copy(actual_num_indices, &actual_val, sizeof(actual_val))) return E_INVALIDARG;
        return num_indices < found.size() ? E_NOT_SUFFICIENT_BUFFER_ : S_OK;
    }
    /* Slot 6 of IDWriteFontSet1: GetFilteredFontIndices(props, ...) */
    HRESULT WINAPI GetFilteredFontIndices(const DWRITE_FONT_PROPERTY_ *props, UINT32 num_properties, BOOL select_any_property,
        UINT32 *indices, UINT32 num_indices, UINT32 *actual_num_indices) override
    {
        if (!actual_num_indices || !tt_mem_writable(actual_num_indices, sizeof(*actual_num_indices))) return E_INVALIDARG;
        *actual_num_indices = 0;
        std::vector<FontProp> own;
        if ((num_properties && !props) || (num_indices && !indices) || !read_props(props, num_properties, own)) return E_INVALIDARG;
        std::vector<UINT32> found;
        for (size_t idx = 0; idx < entries.size(); idx++) {
            bool ok = own.empty() ? true : (select_any_property ? false : true);
            for (const auto &p : own) {
                bool m = entries[idx]->matches_prop(p);
                if (select_any_property) { if (m) { ok = true; break; } }
                else { if (!m) { ok = false; break; } }
            }
            if (ok) {
                if (!vec_ready(found)) return E_OUTOFMEMORY;
                found.push_back((UINT32)idx);
            }
        }
        size_t cb = 0, copy_n = std::min<size_t>(num_indices, found.size());
        if (copy_n && (!tt::checked_mul(copy_n, sizeof(UINT32), &cb) || !tt_mem_writable(indices, cb))) return E_INVALIDARG;
        UINT32 actual_val = (UINT32)found.size();
        if (copy_n && !tt_probe_poke_copy(indices, found.data(), cb)) return E_INVALIDARG;
        if (!tt_probe_poke_copy(actual_num_indices, &actual_val, sizeof(actual_val))) return E_INVALIDARG;
        return num_indices < found.size() ? E_NOT_SUFFICIENT_BUFFER_ : S_OK;
    }
    /* Slot 7 of IDWriteFontSet1: GetFontAxisRanges(font_index, ...) */
    HRESULT WINAPI GetFontAxisRanges(UINT32 font_index, DWRITE_FONT_AXIS_RANGE_ *axis_ranges, UINT32 num_ranges, UINT32 *actual_num_ranges) override
    {
        UINT32 zero = 0;
        if (!actual_num_ranges || !tt_mem_writable(actual_num_ranges, sizeof(*actual_num_ranges)) ||
            !tt_probe_poke_copy(actual_num_ranges, &zero, sizeof(zero)))
            return E_INVALIDARG;
        if (font_index >= entries.size() || (num_ranges && !axis_ranges)) return E_INVALIDARG;
        auto rs = entries[font_index]->effective_ranges();
        size_t cb = 0, copy_n = std::min<size_t>(num_ranges, rs.size());
        if (copy_n && (!tt::checked_mul(copy_n, sizeof(DWRITE_FONT_AXIS_RANGE_), &cb) || !tt_mem_writable(axis_ranges, cb)))
            return E_INVALIDARG;
        if (copy_n && !tt_probe_poke_copy(axis_ranges, rs.data(), cb)) return E_INVALIDARG;
        UINT32 total = (UINT32)rs.size();
        if (!tt_probe_poke_copy(actual_num_ranges, &total, sizeof(total))) return E_INVALIDARG;
        return num_ranges < rs.size() ? E_NOT_SUFFICIENT_BUFFER_ : S_OK;
    }
    /* Slot 8 of IDWriteFontSet1: GetFontAxisRanges(axis_ranges, ...) */
    HRESULT WINAPI GetFontAxisRanges(DWRITE_FONT_AXIS_RANGE_ *axis_ranges, UINT32 num_ranges, UINT32 *actual_num_ranges) override
    {
        UINT32 zero = 0;
        if (!actual_num_ranges || !tt_mem_writable(actual_num_ranges, sizeof(*actual_num_ranges)) ||
            !tt_probe_poke_copy(actual_num_ranges, &zero, sizeof(zero)))
            return E_INVALIDARG;
        if (num_ranges && !axis_ranges) return E_INVALIDARG;
        std::vector<DWRITE_FONT_AXIS_RANGE_> all;
        std::unordered_map<UINT32, size_t> tag_idx;
        bool oom = false;
        for (const auto &e : entries) {
            e->for_each_effective_range([&](const DWRITE_FONT_AXIS_RANGE_ &r) {
                if (oom) return;
                auto it = tag_idx.find(r.axisTag);
                if (it != tag_idx.end()) {
                    auto &a = all[it->second];
                    a.minValue = std::min(a.minValue, r.minValue);
                    a.maxValue = std::max(a.maxValue, r.maxValue);
                } else {
                    if (!tt::try_vec_grow(all, all.size() + 1) || !tt::try_hash_insert_probe(tag_idx)) {
                        oom = true;
                        return;
                    }
                    tag_idx.emplace(r.axisTag, all.size());
                    all.push_back(r);
                }
            });
            if (oom) return E_OUTOFMEMORY;
        }
        size_t cb = 0, copy_n = std::min<size_t>(num_ranges, all.size());
        if (copy_n && (!tt::checked_mul(copy_n, sizeof(DWRITE_FONT_AXIS_RANGE_), &cb) || !tt_mem_writable(axis_ranges, cb)))
            return E_INVALIDARG;
        if (copy_n && !tt_probe_poke_copy(axis_ranges, all.data(), cb)) return E_INVALIDARG;
        UINT32 total = (UINT32)all.size();
        if (!tt_probe_poke_copy(actual_num_ranges, &total, sizeof(total))) return E_INVALIDARG;
        return num_ranges < all.size() ? E_NOT_SUFFICIENT_BUFFER_ : S_OK;
    }
    HRESULT WINAPI GetFontFaceReference(UINT32 index, IDWriteFontFaceReference1 **reference) override
    {
        if (!reference || !tt_mem_writable(reference, sizeof(*reference))) return E_INVALIDARG;
        *reference = NULL;
        if (index >= entries.size()) return E_INVALIDARG;
        tt::SelfPin<FontSet> self_pin(this);
        IDWriteFontFaceReference1 *ref = NULL;
        HRESULT hr = entries[index]->get_ref1(&ref);
        if (FAILED(hr)) return hr;
        if (!tt_probe_poke_copy(reference, &ref, sizeof(ref))) {
            if (ref) ref->Release();
            return E_INVALIDARG;
        }
        return hr;
    }
    HRESULT WINAPI CreateFontResource(UINT32 index, IDWriteFontResource **resource) override
    {
        if (!resource || !tt_mem_writable(resource, sizeof(*resource))) return E_INVALIDARG;
        *resource = NULL;
        if (index >= entries.size()) return E_INVALIDARG;
        tt::SelfPin<FontSet> self_pin(this);
        const auto &e = entries[index];
        IDWriteFontResource *res = NULL;
        HRESULT hr = dwrite_create_font_resource(e->file.get(), e->unix_path, e->index, &res);
        if (FAILED(hr)) return hr;
        if (!tt_probe_poke_copy(resource, &res, sizeof(res))) {
            if (res) res->Release();
            return E_INVALIDARG;
        }
        return hr;
    }
    HRESULT WINAPI CreateFontFace(UINT32 index, IDWriteFontFace5 **fontface) override
    {
        if (!fontface || !tt_mem_writable(fontface, sizeof(*fontface))) return E_INVALIDARG;
        *fontface = NULL;
        if (index >= entries.size()) return E_INVALIDARG;
        tt::SelfPin<FontSet> self_pin(this);
        const auto &e = entries[index];
        IDWriteFontFace5 *ff = NULL;
        HRESULT hr = dwrite_create_face_from_file_axes(e->file.get(), e->unix_path, e->index, e->sims,
            e->axis_values.empty() ? nullptr : e->axis_values.data(), (UINT32)e->axis_values.size(), &ff);
        if (FAILED(hr)) return hr;
        if (!tt_probe_poke_copy(fontface, &ff, sizeof(ff))) {
            if (ff) ff->Release();
            return E_INVALIDARG;
        }
        return hr;
    }
    int WINAPI GetFontLocality(UINT32 index) override
    {
        return index < entries.size() ? DWRITE_LOCALITY_LOCAL_ : DWRITE_LOCALITY_REMOTE_;
    }

    /* ---- IDWriteFontSet2 */
    HANDLE WINAPI GetExpirationEvent() override
    {
        if (!is_system) return NULL;
        HANDLE ev = expiration_event.load(std::memory_order_acquire);
        if (ev) return ev;
        HANDLE created = dwrite_create_event(TRUE, FALSE);
        if (!created) return NULL;
        HANDLE expected = nullptr;
        if (expiration_event.compare_exchange_strong(expected, created, std::memory_order_acq_rel, std::memory_order_acquire))
            return created;
        dwrite_close_event(created);
        return expected;
    }

    /* ---- IDWriteFontSet3 */
    DWRITE_FONT_SOURCE_TYPE_ WINAPI GetFontSourceType(UINT32 index) override
    {
        if (index >= entries.size()) return DWRITE_FONT_SOURCE_TYPE_UNKNOWN_;
        return !entries[index]->unix_path.empty() ? DWRITE_FONT_SOURCE_TYPE_PER_MACHINE_ : DWRITE_FONT_SOURCE_TYPE_UNKNOWN_;
    }
    ws source_name_at(UINT32 index) const
    {
        if (index >= entries.size() || entries[index]->unix_path.empty()) return {};
        char *wp = tt_unix_to_win(entries[index]->unix_path.c_str());
        if (!wp) return {};
        WCHAR *w = tt_u2w(wp, -1);
        free(wp);
        ws r = W(w);
        free(w);
        return r;
    }
    UINT32 WINAPI GetFontSourceNameLength(UINT32 index) override
    {
        return (UINT32)source_name_at(index).size();
    }
    HRESULT WINAPI GetFontSourceName(UINT32 index, WCHAR *buffer, UINT32 buffer_size) override
    {
        if (index >= entries.size()) return E_INVALIDARG;
        return copy_out(source_name_at(index), buffer, buffer_size);
    }

    /* ---- IDWriteFontSet4 */
    UINT32 WINAPI ConvertWeightStretchStyleToFontAxisValues(const DWRITE_FONT_AXIS_VALUE_ *input_axis_values, UINT32 input_axis_count,
        int weight, int stretch, int style, FLOAT size, DWRITE_FONT_AXIS_VALUE_ *output_axis_values) override
    {
        return dwrite_wss_to_axes(input_axis_values, input_axis_count, weight, stretch, style, size, output_axis_values);
    }
    HRESULT WINAPI GetMatchingFonts(const WCHAR *family_name, const DWRITE_FONT_AXIS_VALUE_ *axis_values, UINT32 axis_value_count,
        int allowed_simulations, IDWriteFontSet4 **fonts) override
    {
        if (!fonts || !tt_mem_writable(fonts, sizeof *fonts)) return E_INVALIDARG;
        *fonts = NULL;
        ws fam;
        size_t cb = 0;
        if (!family_name || !read_guest_wstr_unbounded(family_name, fam, false) || (allowed_simulations & ~3) != 0 ||
            (axis_value_count && (!axis_values || !tt::checked_mul((size_t)axis_value_count, sizeof(DWRITE_FONT_AXIS_VALUE_), &cb) || !tt_mem_readable(axis_values, cb))))
            return E_INVALIDARG;
        if (axis_value_count && !tt::can_alloc_hw(cb)) return E_OUTOFMEMORY;
        std::unique_ptr<DWRITE_FONT_AXIS_VALUE_[]> ax_copy(axis_value_count ? new (std::nothrow) DWRITE_FONT_AXIS_VALUE_[axis_value_count] : nullptr);
        if (axis_value_count) {
            if (!ax_copy) return E_OUTOFMEMORY;
            if (!tt_probe_peek_copy(ax_copy.get(), axis_values, cb)) return E_INVALIDARG;
        }
        std::vector<std::pair<double, size_t>> scored;
        for (size_t i = 0; i < entries.size(); i++) {
            if (!entries[i]->matches_family(fam)) continue;
            if (!vec_ready(scored)) return E_OUTOFMEMORY;
            scored.push_back({ entries[i]->axis_distance(ax_copy.get(), axis_value_count), i });
        }
        std::stable_sort(scored.begin(), scored.end(), [](const auto &a, const auto &b) { return a.first < b.first; });
        auto *fs = new (std::nothrow) FontSet();
        if (!fs) return E_OUTOFMEMORY;
        if (!vec_ready(fs->entries, scored.size())) { delete fs; return E_OUTOFMEMORY; }
        for (const auto &p : scored) fs->entries.push_back(entries[p.second]);
        fs->publish();
        IDWriteFontSet4 *out_fs = fs;
        if (!tt_probe_poke_copy(fonts, &out_fs, sizeof(out_fs))) { fs->Release(); return E_INVALIDARG; }
        return S_OK;
    }
};

tt::ComPtr<FontSet> as_font_set(IDWriteFontSet *fs)
{
    return font_set_live().acquire(fs);
}

/* ================================================================== IDWriteFontSetBuilder */

struct FontSetBuilder final : tt::Com<FontSetBuilder, IDWriteFontSetBuilder2> {
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    tt::ComPtr<tt::IUnknown> factory;
    std::vector<std::shared_ptr<FontSetEntry>> entries;

    explicit FontSetBuilder(tt::IUnknown *f = nullptr) : factory(f) { if (f) f->AddRef(); }
    ~FontSetBuilder() { pthread_mutex_destroy(&lock); }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_IDWriteFontSetBuilder, &IID_IDWriteFontSetBuilder1, &IID_IDWriteFontSetBuilder2 });
    }

    /* Slot 3: AddFontFaceReference(ref, props, prop_count) */
    HRESULT WINAPI AddFontFaceReference(IDWriteFontFaceReference *ref, const DWRITE_FONT_PROPERTY_ *props, UINT32 prop_count) override
    {
        if (!ref || (prop_count && !props)) return E_INVALIDARG;
        if (prop_count == 0) return AddFontFaceReference(ref);
        struct Work {
            std::vector<FontProp> own;
            std::shared_ptr<FontSetEntry> e;
        };
        auto *wk = new (std::nothrow) Work();
        if (!wk) return E_OUTOFMEMORY;
        std::unique_ptr<Work> wk_own(wk);
        if (!read_props(props, prop_count, wk->own)) return E_INVALIDARG;

        tt::SelfPin<FontSetBuilder> self_pin(this);
        tt::CallRefs refs;
        tt::UnwindUndo wk_undo(wk, [](void *p) { delete static_cast<Work *>(p); });
        wk->e = tt::try_make_shared<FontSetEntry>();
        if (!wk->e) return E_OUTOFMEMORY;
        auto &e = wk->e;
        IDWriteFontFile *raw_f = nullptr;
        bool is_own = false;
        {
            auto r = as_font_face_ref(ref);
            if (r) {
                is_own = true;
                e->unix_path = r->unix_path;
                e->index = r->index;
                e->sims = r->sims;
                tt::UnwindUndo r_undo(r.get(), [](void *p) { static_cast<FontFaceReference *>(p)->Release(); });
                raw_f = r->ensure_file_held(refs);
                r_undo.end();
            }
        }
        if (!is_own) {
            if (!tt_probe_com_slots(ref, { 6, 7, 8 })) return E_INVALIDARG;
            IDWriteFontFile *f = NULL;
            HRESULT hr;
            { tt::AppCall app; hr = ref->GetFontFile(&f); }
            if (!FAILED(hr) && f && tt_probe_com_iface(f, 3, true)) {
                refs.hold(f, com_release_app);
                e->unix_path = dwrite_font_file_unix_path(f);
                raw_f = f;
            }
            { tt::AppCall app; e->index = ref->GetFontFaceIndex(); e->sims = ref->GetSimulations(); }
        }
        bool has_w = false, has_st = false, has_sl = false;
        for (auto &p : wk->own) {
            int pid = p.propertyId;
            int parsed = 0;
            if (pid == DWRITE_FONT_PROPERTY_ID_WEIGHT_ && parse_u16_int(p.propertyValue, &parsed) && parsed >= 1 && parsed <= 999) {
                e->weight = parsed; has_w = true;
            } else if (pid == DWRITE_FONT_PROPERTY_ID_STRETCH_ && parse_u16_int(p.propertyValue, &parsed) && parsed >= 1 && parsed <= 9) {
                e->stretch = parsed; has_st = true;
            } else if (pid == DWRITE_FONT_PROPERTY_ID_STYLE_ && parse_u16_int(p.propertyValue, &parsed) && parsed >= 0 && parsed <= 2) {
                e->style = parsed; has_sl = true;
            }
            if (!vec_ready(e->props[(size_t)pid])) return E_OUTOFMEMORY;
            e->props[(size_t)pid].push_back({ std::move(p.localeName), std::move(p.propertyValue) });
        }
        if (!has_w || !has_st || !has_sl) {
            if (is_own || tt_probe_com_slots(ref, { 3 })) {
                IDWriteFontFace3 *face = NULL;
                HRESULT fhr;
                { tt::AppCall app; fhr = ref->CreateFontFace(&face); }
                if (!FAILED(fhr) && face && tt_probe_com_slots(face, { 37, 38, 39 })) {
                    refs.hold(face, com_release_app);
                    if (!has_w) { { tt::AppCall app; e->weight = face->GetWeight(); } e->props[DWRITE_FONT_PROPERTY_ID_WEIGHT_].push_back({ u"", u16_dec(e->weight) }); }
                    if (!has_st) { { tt::AppCall app; e->stretch = face->GetStretch(); } e->props[DWRITE_FONT_PROPERTY_ID_STRETCH_].push_back({ u"", u16_dec(e->stretch) }); }
                    if (!has_sl) { { tt::AppCall app; e->style = face->GetStyle(); } e->props[DWRITE_FONT_PROPERTY_ID_STYLE_].push_back({ u"", u16_dec(e->style) }); }
                    refs.undo(face);
                } else if (!FAILED(fhr) && face && tt_probe_com_iface(face, 3, true)) {
                    com_release_app(face);
                }
            }
        }
        if (raw_f) { refs.give(raw_f); e->file = tt::ComPtr<IDWriteFontFile>(raw_f); }
        tt::SysvScopedLock g(lock);
        if (!vec_ready(entries)) return E_OUTOFMEMORY;
        entries.push_back(std::move(e));
        return S_OK;
    }

    /* Slot 4: AddFontFaceReference(ref) */
    HRESULT WINAPI AddFontFaceReference(IDWriteFontFaceReference *ref) override
    {
        if (!ref) return E_INVALIDARG;
        struct Work {
            tt::ComPtr<FontFaceReference> r;
            std::shared_ptr<FontSetEntry> e;
        };
        auto *wk = new (std::nothrow) Work();
        if (!wk) return E_OUTOFMEMORY;
        std::unique_ptr<Work> wk_own(wk);
        wk->r = as_font_face_ref(ref);
        if (!wk->r && !tt_probe_com_slots(ref, { 3, 6, 7, 8 })) return E_INVALIDARG;
        tt::SelfPin<FontSetBuilder> self_pin(this);
        tt::CallRefs refs;
        tt::UnwindUndo wk_undo(wk, [](void *p) { delete static_cast<Work *>(p); });
        IDWriteFontFace3 *face = NULL;
        HRESULT hr;
        { tt::AppCall app; hr = ref->CreateFontFace(&face); }
        if (FAILED(hr) || !face) return hr ? hr : DWRITE_E_FILEFORMAT;
        if (!tt_probe_com_iface(face, 3, true)) return E_INVALIDARG;
        refs.hold(face, com_release_app);

        wk->e = tt::try_make_shared<FontSetEntry>();
        if (!wk->e) return E_OUTOFMEMORY;
        auto &e = wk->e;
        IDWriteFontFile *raw_f = nullptr;
        if (wk->r) {
            e->unix_path = wk->r->unix_path;
            raw_f = wk->r->ensure_file_held(refs);
            e->index = wk->r->index;
            e->sims = wk->r->sims;
        } else {
            IDWriteFontFile *f = NULL;
            HRESULT fhr;
            { tt::AppCall app; fhr = ref->GetFontFile(&f); }
            if (!FAILED(fhr) && f && tt_probe_com_iface(f, 3, true)) {
                refs.hold(f, com_release_app);
                e->unix_path = dwrite_font_file_unix_path(f);
                raw_f = f;
            }
            { tt::AppCall app; e->index = ref->GetFontFaceIndex(); e->sims = ref->GetSimulations(); }
        }
        hr = populate_entry_from_face(face, *e);
        refs.undo(face);
        if (FAILED(hr)) return hr;
        if (raw_f) { refs.give(raw_f); e->file = tt::ComPtr<IDWriteFontFile>(raw_f); }

        tt::SysvScopedLock g(lock);
        if (!vec_ready(entries)) return E_OUTOFMEMORY;
        entries.push_back(std::move(e));
        return S_OK;
    }

    HRESULT WINAPI AddFontSet(IDWriteFontSet *fontset) override
    {
        if (!fontset) return E_INVALIDARG;
        if (auto fs = as_font_set(fontset)) {
            tt::SysvScopedLock g(lock);
            if (!vec_ready(entries, fs->entries.size())) return E_OUTOFMEMORY;
            entries.insert(entries.end(), fs->entries.begin(), fs->entries.end());
            return S_OK;
        }
        /* External IDWriteFontSet implementation: extract references and properties */
        if (!tt_probe_com_slots(fontset, { 3, 4, 9 })) return E_INVALIDARG;
        tt::SelfPin<FontSetBuilder> self_pin(this);
        tt::CallRefs refs;
        UINT32 count = 0;
        { tt::AppCall app; count = fontset->GetFontCount(); }
        struct Pending {
            std::shared_ptr<FontSetEntry> e;
            IDWriteFontFaceReference *ref;
            IDWriteFontFile *file;
        };
        auto *added = new (std::nothrow) std::vector<Pending>();
        if (!added) return E_OUTOFMEMORY;
        std::unique_ptr<std::vector<Pending>> added_own(added);
        tt::UnwindUndo added_undo(added, [](void *p) { delete static_cast<std::vector<Pending> *>(p); });
        for (UINT32 i = 0; i < count; i++) {
            IDWriteFontFaceReference *ref = NULL;
            HRESULT hr;
            { tt::AppCall app; hr = fontset->GetFontFaceReference(i, &ref); }
            if (FAILED(hr) || !ref) continue;
            if (!tt_probe_com_slots(ref, { 6, 7, 8 })) {
                if (tt_probe_com_iface(ref, 3, true)) com_release_app(ref);
                continue;
            }
            refs.hold(ref, com_release_app);
            auto e = tt::try_make_shared<FontSetEntry>();
            if (!e || !vec_ready(*added)) return E_OUTOFMEMORY;
            added->push_back({ std::move(e), ref, nullptr });
            Pending &cur = added->back();
            IDWriteFontFile *f = NULL;
            { tt::AppCall app; hr = ref->GetFontFile(&f); }
            if (!FAILED(hr) && f && tt_probe_com_iface(f, 3, true)) {
                refs.hold(f, com_release_app);
                cur.e->unix_path = dwrite_font_file_unix_path(f);
                cur.file = f;
            }
            { tt::AppCall app; cur.e->index = ref->GetFontFaceIndex(); cur.e->sims = ref->GetSimulations(); }
            for (int pid = 1; pid < DWRITE_FONT_PROPERTY_ID_TOTAL_RS3_; pid++) {
                BOOL exists = FALSE; IDWriteLocalizedStrings *ls = NULL;
                { tt::AppCall app; hr = fontset->GetPropertyValues(i, pid, &exists, &ls); }
                if (!FAILED(hr) && exists && ls && tt_probe_com_iface(ls, 3, true)) {
                    refs.hold(ls, com_release_app);
                    read_localized_strings(ls, cur.e->props[(size_t)pid]);
                    refs.undo(ls);
                }
            }
            int parsed = 0;
            if (parse_u16_int(cur.e->first_prop(DWRITE_FONT_PROPERTY_ID_WEIGHT_), &parsed) && parsed >= 1 && parsed <= 999) cur.e->weight = parsed;
            if (parse_u16_int(cur.e->first_prop(DWRITE_FONT_PROPERTY_ID_STRETCH_), &parsed) && parsed >= 1 && parsed <= 9) cur.e->stretch = parsed;
            if (parse_u16_int(cur.e->first_prop(DWRITE_FONT_PROPERTY_ID_STYLE_), &parsed) && parsed >= 0 && parsed <= 2) cur.e->style = parsed;
        }
        /* No more guest calls: hand over refs from CallRefs into entries */
        for (auto &p : *added) {
            if (p.file) { refs.give(p.file); p.e->file = tt::ComPtr<IDWriteFontFile>(p.file); }
            refs.give(p.ref);
            p.e->ref = tt::ComPtr<IDWriteFontFaceReference>(p.ref);
        }
        tt::SysvScopedLock g(lock);
        if (!vec_ready(entries, added->size())) return E_OUTOFMEMORY;
        for (auto &p : *added) entries.push_back(std::move(p.e));
        return S_OK;
    }

    HRESULT WINAPI CreateFontSet(IDWriteFontSet **fontset) override
    {
        if (!fontset || !tt_mem_writable(fontset, sizeof(*fontset)) || !tt_poke_zero(fontset, sizeof(*fontset))) return E_INVALIDARG;
        auto *fs = new (std::nothrow) FontSet();
        if (!fs) return E_OUTOFMEMORY;
        {
            tt::SysvScopedLock g(lock);
            if (!vec_ready(fs->entries, entries.size())) { g.unlock(); delete fs; return E_OUTOFMEMORY; }
            fs->entries = entries;
        }
        return dwrite_publish_fontset(fontset, fs);
    }

    /* ---- IDWriteFontSetBuilder1 */
    HRESULT WINAPI AddFontFile(IDWriteFontFile *file) override
    {
        if (!file || !tt_probe_com_slots(file, { 5 })) return E_INVALIDARG;
        tt::SelfPin<FontSetBuilder> self_pin(this);
        BOOL sup = FALSE; int ft = 0, facet = 0; UINT32 num_faces = 0;
        HRESULT hr;
        { tt::AppCall app; hr = file->Analyze(&sup, &ft, &facet, &num_faces); }
        if (FAILED(hr)) return hr;
        if (!sup || !num_faces) return DWRITE_E_FILEFORMAT;
        size_t need_bytes = 0;
        if (!tt::checked_mul((size_t)num_faces, sizeof(FontSetEntry), &need_bytes) ||
            !tt::try_alloc_probe(need_bytes))
            return E_OUTOFMEMORY;
        if (num_faces > 1024u) {
            long pages = sysconf(_SC_PHYS_PAGES), psize = sysconf(_SC_PAGE_SIZE);
            uint64_t phys = (pages > 0 && psize > 0) ? (uint64_t)pages * (uint64_t)psize : 0;
            if (phys && (uint64_t)need_bytes > phys) return E_OUTOFMEMORY;
        }
        auto *up = new (std::nothrow) std::string(dwrite_font_file_unix_path(file));
        if (!up) return E_OUTOFMEMORY;
        std::unique_ptr<std::string> up_own(up);
        tt::CallRefs refs;
        tt::UnwindUndo up_undo(up, [](void *p) { delete static_cast<std::string *>(p); });
        for (UINT32 i = 0; i < num_faces; i++) {
            IDWriteFontFaceReference *ref = NULL;
            hr = dwrite_create_font_face_ref(file, *up, i, 0, &ref);
            if (FAILED(hr) || !ref) return hr ? hr : E_FAIL;
            refs.hold(ref, com_release_app);
            hr = AddFontFaceReference(ref);
            refs.undo(ref);
            if (FAILED(hr)) return hr;
        }
        return S_OK;
    }

    /* ---- IDWriteFontSetBuilder2 */
    HRESULT WINAPI AddFont(IDWriteFontFile *fontfile, UINT32 face_index, int simulations,
        const DWRITE_FONT_AXIS_VALUE_ *axis_values, UINT32 num_values,
        const DWRITE_FONT_AXIS_RANGE_ *axis_ranges, UINT32 num_ranges,
        const DWRITE_FONT_PROPERTY_ *props, UINT32 num_properties) override
    {
        size_t val_cb = 0, rng_cb = 0, prop_cb = 0;
        if (!fontfile || !tt_probe_com_iface(fontfile, 3, true) || (simulations & ~3) != 0 ||
            (num_values && (!axis_values || !tt::checked_mul((size_t)num_values, sizeof(DWRITE_FONT_AXIS_VALUE_), &val_cb) || !tt_mem_readable(axis_values, val_cb))) ||
            (num_ranges && (!axis_ranges || !tt::checked_mul((size_t)num_ranges, sizeof(DWRITE_FONT_AXIS_RANGE_), &rng_cb) || !tt_mem_readable(axis_ranges, rng_cb))) ||
            (num_properties && (!props || !tt::checked_mul((size_t)num_properties, sizeof(DWRITE_FONT_PROPERTY_), &prop_cb) || !tt_mem_readable(props, prop_cb))))
            return E_INVALIDARG;
        struct Work {
            std::vector<FontProp> own;
            std::shared_ptr<FontSetEntry> e;
        };
        auto *wk = new (std::nothrow) Work();
        if (!wk) return E_OUTOFMEMORY;
        std::unique_ptr<Work> wk_own(wk);
        if (!read_props(props, num_properties, wk->own)) return E_INVALIDARG;
        tt::SelfPin<FontSetBuilder> self_pin(this);
        tt::CallRefs refs;
        tt::UnwindUndo wk_undo(wk, [](void *p) { delete static_cast<Work *>(p); });
        wk->e = tt::try_make_shared<FontSetEntry>();
        if (!wk->e) return E_OUTOFMEMORY;
        auto &e = wk->e;
        if (num_values) {
            if (!tt::try_vec_grow(e->axis_values, num_values)) return E_OUTOFMEMORY;
            e->axis_values.resize(num_values);
            if (!tt_probe_peek_copy(e->axis_values.data(), axis_values, val_cb)) return E_INVALIDARG;
        }
        if (num_ranges) {
            if (!tt::try_vec_grow(e->axis_ranges, num_ranges)) return E_OUTOFMEMORY;
            e->axis_ranges.resize(num_ranges);
            if (!tt_probe_peek_copy(e->axis_ranges.data(), axis_ranges, rng_cb)) return E_INVALIDARG;
        }
        { tt::AppCall app; fontfile->AddRef(); }
        refs.hold(fontfile, com_release_app);
        e->unix_path = dwrite_font_file_unix_path(fontfile);
        e->index = face_index;
        e->sims = simulations;
        if (!wk->own.empty()) {
            for (auto &p : wk->own) {
                int pid = p.propertyId;
                int parsed = 0;
                if (pid == DWRITE_FONT_PROPERTY_ID_WEIGHT_ && parse_u16_int(p.propertyValue, &parsed) && parsed >= 1 && parsed <= 999) e->weight = parsed;
                else if (pid == DWRITE_FONT_PROPERTY_ID_STRETCH_ && parse_u16_int(p.propertyValue, &parsed) && parsed >= 1 && parsed <= 9) e->stretch = parsed;
                else if (pid == DWRITE_FONT_PROPERTY_ID_STYLE_ && parse_u16_int(p.propertyValue, &parsed) && parsed >= 0 && parsed <= 2) e->style = parsed;
                if (!vec_ready(e->props[(size_t)pid])) return E_OUTOFMEMORY;
                e->props[(size_t)pid].push_back({ std::move(p.localeName), std::move(p.propertyValue) });
            }
            if (num_values) dwrite_axes_to_wss(e->axis_values.data(), num_values, &e->weight, &e->stretch, &e->style);
        } else {
            IDWriteFontFace5 *face = NULL;
            HRESULT hr = dwrite_create_face_from_file_axes(fontfile, e->unix_path, face_index, simulations,
                e->axis_values.empty() ? nullptr : e->axis_values.data(), num_values, &face);
            if (FAILED(hr) || !face) return hr ? hr : DWRITE_E_FILEFORMAT;
            refs.hold(face, com_release_app);
            hr = populate_entry_from_face(face, *e);
            refs.undo(face);
            if (FAILED(hr)) return hr;
        }
        refs.give(fontfile);
        e->file = tt::ComPtr<IDWriteFontFile>(fontfile);
        tt::SysvScopedLock g(lock);
        if (!vec_ready(entries)) return E_OUTOFMEMORY;
        entries.push_back(std::move(e));
        return S_OK;
    }
    HRESULT WINAPI AddFontFile(const WCHAR *filepath) override
    {
        std::u16string fp;
        bool oom = false;
        if (!filepath || !tt_peek_guest_wstr(filepath, fp, false, &oom))
            return oom ? E_OUTOFMEMORY : E_INVALIDARG;
        if (fp.empty() || fp.size() > (size_t)INT_MAX) return E_INVALIDARG;
        char *u = tt_w2u((const WCHAR *)fp.c_str(), (int)fp.size());
        if (!u) return E_OUTOFMEMORY;
        char *x = tt_win_to_unix(u);
        free(u);
        std::string up = x ? x : "";
        free(x);
        if (up.empty()) return DWRITE_E_FILENOTFOUND;
        IDWriteFontFile *lf = dwrite_local_file(up);
        if (!lf) return DWRITE_E_FILENOTFOUND;
        HRESULT hr = AddFontFile(lf);
        lf->Release();
        return hr;
    }
};

pthread_once_t system_fontset_once = PTHREAD_ONCE_INIT;
FontSet *system_fontset = NULL;
void build_system_fontset(void)
{
    auto descs = dwrite_system_font_descs();
    auto *fs = new (std::nothrow) FontSet();
    if (!fs) return;
    fs->is_system = true;
    if (!tt::try_vec_grow(fs->entries, descs.size())) { delete fs; return; }
    for (const DWriteFontDesc &d : descs) {
        auto e = entry_from_desc(d);
        if (!e) { delete fs; return; }
        fs->entries.push_back(std::move(e));
    }
    fs->publish();
    system_fontset = fs;
}

} // namespace tt_dwrite_fontset

/* ================================================================== entry points for src/dwrite.cpp */

HRESULT dwrite_create_font_face_ref1(IDWriteFontFile *file, const std::string &unix_path, UINT32 index, int sims,
    const DWRITE_FONT_AXIS_VALUE_ *axes, UINT32 num_axes, IDWriteFontFaceReference1 **out, tt::IUnknown *owner_factory)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_INVALIDARG;
    *out = NULL;
    size_t cb = 0;
    if ((!file && unix_path.empty()) || (file && !tt_probe_com_iface(file, 3, true)) || (sims & ~3) != 0 ||
        (num_axes && (!axes || !tt::checked_mul((size_t)num_axes, sizeof(DWRITE_FONT_AXIS_VALUE_), &cb) || !tt_mem_readable(axes, cb))))
        return E_INVALIDARG;
    tt::CallRefs refs;
    if (file) {
        { tt::AppCall app; file->AddRef(); }
        refs.hold(file, tt_dwrite_fontset::com_release_app);
    }
    std::vector<DWRITE_FONT_AXIS_VALUE_> own_axes;
    if (num_axes) {
        if (!tt::try_vec_grow(own_axes, num_axes)) return E_OUTOFMEMORY;
        own_axes.resize(num_axes);
        if (!tt_peek_copy(own_axes.data(), axes, cb)) return E_INVALIDARG;
    }
    auto *r = new (std::nothrow) tt_dwrite_fontset::FontFaceReference();
    if (!r) return E_OUTOFMEMORY;
    if (file) { refs.give(file); r->file.store(file, std::memory_order_relaxed); }
    if (owner_factory) { owner_factory->AddRef(); r->owner_factory = owner_factory; }
    r->unix_path = unix_path;
    r->index = index;
    r->sims = sims;
    if (!own_axes.empty()) r->axis_values = std::move(own_axes);
    r->publish();
    if (!tt_poke(out, static_cast<IDWriteFontFaceReference1 *>(r))) {
        r->Release();
        return E_INVALIDARG;
    }
    return S_OK;
}

HRESULT dwrite_create_font_face_ref(IDWriteFontFile *file, const std::string &unix_path, UINT32 index, int sims, IDWriteFontFaceReference **out, tt::IUnknown *owner_factory)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_INVALIDARG;
    *out = NULL;
    IDWriteFontFaceReference1 *r1 = NULL;
    HRESULT hr = dwrite_create_font_face_ref1(file, unix_path, index, sims, nullptr, 0, &r1, owner_factory);
    if (FAILED(hr)) return hr;
    if (!tt_poke(out, static_cast<IDWriteFontFaceReference *>(r1))) {
        if (r1) r1->Release();
        return E_INVALIDARG;
    }
    return hr;
}

HRESULT dwrite_create_font_set1_from_descs(const std::vector<DWriteFontDesc> &descs, IDWriteFontSet1 **out)
{
    if (!out || !tt_poke_zero(out, sizeof(*out))) return E_INVALIDARG;
    auto *fs = new (std::nothrow) tt_dwrite_fontset::FontSet();
    if (!fs) return E_OUTOFMEMORY;
    if (!tt::try_vec_grow(fs->entries, descs.size())) { delete fs; return E_OUTOFMEMORY; }
    for (const DWriteFontDesc &d : descs) {
        auto e = tt_dwrite_fontset::entry_from_desc(d);
        if (!e) { delete fs; return E_OUTOFMEMORY; }
        fs->entries.push_back(std::move(e));
    }
    return tt_dwrite_fontset::dwrite_publish_fontset(out, fs);
}

HRESULT dwrite_create_font_set_from_descs(const std::vector<DWriteFontDesc> &descs, IDWriteFontSet **out)
{
    if (!out) return E_INVALIDARG;
    IDWriteFontSet *z = NULL;
    if (!tt_probe_poke_copy(out, &z, sizeof z)) return E_INVALIDARG;
    IDWriteFontSet1 *fs1 = NULL;
    HRESULT hr = dwrite_create_font_set1_from_descs(descs, &fs1);
    if (hr >= 0 && fs1) {
        IDWriteFontSet *res = fs1;
        if (!tt_probe_poke_copy(out, &res, sizeof res)) {
            fs1->Release();
            return E_INVALIDARG;
        }
    }
    return hr;
}

void dwrite_prime_system_font_set(void)
{
    pthread_once(&tt_dwrite_fontset::system_fontset_once, tt_dwrite_fontset::build_system_fontset);
}

HRESULT dwrite_create_system_font_set_instance(IDWriteFontSet2 **out, tt::IUnknown *owner, void (*detach)(void *, IDWriteFontSet2 *), void *detach_ctx)
{
    if (!out) return E_INVALIDARG;
    IDWriteFontSet2 *z = nullptr;
    if (!tt_poke(out, z)) return E_POINTER;
    pthread_once(&tt_dwrite_fontset::system_fontset_once, tt_dwrite_fontset::build_system_fontset);
    if (!tt_dwrite_fontset::system_fontset) return E_OUTOFMEMORY;
    auto *fs = new (std::nothrow) tt_dwrite_fontset::FontSet();
    if (!fs) return E_OUTOFMEMORY;
    fs->is_system = true;
    if (!tt::try_vec_grow(fs->entries, tt_dwrite_fontset::system_fontset->entries.size())) {
        delete fs;
        return E_OUTOFMEMORY;
    }
    fs->entries = tt_dwrite_fontset::system_fontset->entries;
    if (owner) { owner->AddRef(); fs->owner = owner; }
    fs->detach_fn = detach;
    fs->detach_ctx = detach_ctx;
    fs->publish();
    IDWriteFontSet2 *res = fs;
    if (!tt_poke(out, res)) { fs->Release(); return E_POINTER; }
    return S_OK;
}

bool dwrite_font_set_try_addref(IDWriteFontSet2 *fs)
{
    return fs ? static_cast<tt_dwrite_fontset::FontSet *>(fs)->try_addref() : false;
}

HRESULT dwrite_get_system_font_set(IDWriteFontSet **out)
{
    if (!out) return E_INVALIDARG;
    IDWriteFontSet *z = nullptr;
    if (!tt_poke(out, z)) return E_POINTER;
    pthread_once(&tt_dwrite_fontset::system_fontset_once, tt_dwrite_fontset::build_system_fontset);
    if (!tt_dwrite_fontset::system_fontset) return E_OUTOFMEMORY;
    IDWriteFontSet *fs = tt_dwrite_fontset::system_fontset;
    fs->AddRef();
    if (!tt_poke(out, fs)) { fs->Release(); return E_POINTER; }
    return S_OK;
}

HRESULT dwrite_get_system_font_set1(IDWriteFontSet1 **out)
{
    if (!out) return E_INVALIDARG;
    IDWriteFontSet1 *z = nullptr;
    if (!tt_poke(out, z)) return E_POINTER;
    pthread_once(&tt_dwrite_fontset::system_fontset_once, tt_dwrite_fontset::build_system_fontset);
    if (!tt_dwrite_fontset::system_fontset) return E_OUTOFMEMORY;
    IDWriteFontSet1 *fs = tt_dwrite_fontset::system_fontset;
    fs->AddRef();
    if (!tt_poke(out, fs)) { fs->Release(); return E_POINTER; }
    return S_OK;
}

HRESULT dwrite_get_system_font_set2(IDWriteFontSet2 **out)
{
    if (!out) return E_INVALIDARG;
    IDWriteFontSet2 *z = nullptr;
    if (!tt_poke(out, z)) return E_POINTER;
    pthread_once(&tt_dwrite_fontset::system_fontset_once, tt_dwrite_fontset::build_system_fontset);
    if (!tt_dwrite_fontset::system_fontset) return E_OUTOFMEMORY;
    IDWriteFontSet2 *fs = tt_dwrite_fontset::system_fontset;
    fs->AddRef();
    if (!tt_poke(out, fs)) { fs->Release(); return E_POINTER; }
    return S_OK;
}

HRESULT dwrite_create_font_set_builder(IDWriteFontSetBuilder **out, tt::IUnknown *factory)
{
    if (!out) return E_INVALIDARG;
    IDWriteFontSetBuilder *z = nullptr;
    if (!tt_poke(out, z)) return E_POINTER;
    IDWriteFontSetBuilder *b = new (std::nothrow) tt_dwrite_fontset::FontSetBuilder(factory);
    if (!b) return E_OUTOFMEMORY;
    if (!tt_poke(out, b)) { b->Release(); return E_POINTER; }
    return S_OK;
}

HRESULT dwrite_create_font_set_builder1(IDWriteFontSetBuilder1 **out, tt::IUnknown *factory)
{
    if (!out) return E_INVALIDARG;
    IDWriteFontSetBuilder1 *z = nullptr;
    if (!tt_poke(out, z)) return E_POINTER;
    IDWriteFontSetBuilder1 *b = new (std::nothrow) tt_dwrite_fontset::FontSetBuilder(factory);
    if (!b) return E_OUTOFMEMORY;
    if (!tt_poke(out, b)) { b->Release(); return E_POINTER; }
    return S_OK;
}

HRESULT dwrite_create_font_set_builder2(IDWriteFontSetBuilder2 **out, tt::IUnknown *factory)
{
    if (!out) return E_INVALIDARG;
    IDWriteFontSetBuilder2 *z = nullptr;
    if (!tt_poke(out, z)) return E_POINTER;
    IDWriteFontSetBuilder2 *b = new (std::nothrow) tt_dwrite_fontset::FontSetBuilder(factory);
    if (!b) return E_OUTOFMEMORY;
    if (!tt_poke(out, b)) { b->Release(); return E_POINTER; }
    return S_OK;
}

HRESULT dwrite_create_collection_from_font_set(IDWriteFontSet *fontset, IDWriteFontCollection1 **out, DWRITE_FONT_FAMILY_MODEL_ model)
{
    using namespace tt_dwrite_fontset;
    if (!out) return E_INVALIDARG;
    IDWriteFontCollection1 *z = nullptr;
    if (!tt_poke(out, z)) return E_POINTER;
    if (!fontset) return E_INVALIDARG;
    std::vector<DWriteFontDesc> descs;
    if (auto fs = as_font_set(fontset)) {
        if (!tt::try_vec_grow(descs, fs->entries.size())) return E_OUTOFMEMORY;
        for (const auto &e : fs->entries) {
            DWriteFontDesc d;
            d.unix_path = e->unix_path;
            d.file = e->file;
            d.index = e->index;
            d.sims = e->sims;
            d.weight = e->weight;
            d.stretch = e->stretch;
            d.style = e->style;
            if (model == DWRITE_FONT_FAMILY_MODEL_TYPOGRAPHIC_) {
                d.family = e->first_prop(DWRITE_FONT_PROPERTY_ID_TYPOGRAPHIC_FAMILY_NAME_);
                if (d.family.empty()) d.family = e->first_prop(DWRITE_FONT_PROPERTY_ID_WEIGHT_STRETCH_STYLE_FAMILY_NAME_);
                if (d.family.empty()) d.family = e->first_prop(DWRITE_FONT_PROPERTY_ID_WIN32_FAMILY_NAME_);
                d.face_name = e->first_prop(DWRITE_FONT_PROPERTY_ID_TYPOGRAPHIC_FACE_NAME_);
                if (d.face_name.empty()) d.face_name = e->first_prop(DWRITE_FONT_PROPERTY_ID_WEIGHT_STRETCH_STYLE_FACE_NAME_);
            } else {
                d.family = e->first_prop(DWRITE_FONT_PROPERTY_ID_WEIGHT_STRETCH_STYLE_FAMILY_NAME_);
                if (d.family.empty()) d.family = e->first_prop(DWRITE_FONT_PROPERTY_ID_TYPOGRAPHIC_FAMILY_NAME_);
                if (d.family.empty()) d.family = e->first_prop(DWRITE_FONT_PROPERTY_ID_WIN32_FAMILY_NAME_);
                d.face_name = e->first_prop(DWRITE_FONT_PROPERTY_ID_WEIGHT_STRETCH_STYLE_FACE_NAME_);
                if (d.face_name.empty()) d.face_name = e->first_prop(DWRITE_FONT_PROPERTY_ID_TYPOGRAPHIC_FACE_NAME_);
            }
            d.full_name = e->first_prop(DWRITE_FONT_PROPERTY_ID_FULL_NAME_);
            d.postscript = e->first_prop(DWRITE_FONT_PROPERTY_ID_POSTSCRIPT_NAME_);
            descs.push_back(std::move(d));
        }
    } else {
        /* External IDWriteFontSet implementation: heap-box working state across guest AppCalls. */
        if (!tt_probe_com_slots(fontset, { 3, 4, 9 })) return E_INVALIDARG;
        struct ExtState {
            std::vector<DWriteFontDesc> descs;
            std::vector<IDWriteFontFile *> held_files;
            DWriteFontDesc cur;
            std::vector<std::pair<ws, ws>> items;
            ws tmp;
        };
        tt::CallRefs refs;
        struct ExtBox {
            ExtState *p;
            tt::UnwindUndo u;
            __attribute__((always_inline)) ExtBox()
                : p(new (std::nothrow) ExtState()),
                  u(p, [](void *x) { delete static_cast<ExtState *>(x); }, false) {}
            __attribute__((always_inline)) ~ExtBox() { u.end(); delete p; }
            ExtBox(const ExtBox &) = delete;
            ExtBox &operator=(const ExtBox &) = delete;
        } st;
        if (!st.p) return E_OUTOFMEMORY;
        UINT32 count = 0;
        { tt::AppCall app; count = fontset->GetFontCount(); }
        for (UINT32 i = 0; i < count; i++) {
            IDWriteFontFaceReference *ref = NULL;
            HRESULT hr;
            { tt::AppCall app; hr = fontset->GetFontFaceReference(i, &ref); }
            if (FAILED(hr) || !ref) continue;
            if (!tt_probe_com_slots(ref, { 6, 7, 8 })) {
                if (tt_probe_com_iface(ref, 3, true)) com_release_app(ref);
                continue;
            }
            refs.hold(ref, com_release_app);
            st.p->cur = DWriteFontDesc{};
            IDWriteFontFile *f = NULL, *raw_f = nullptr;
            { tt::AppCall app; hr = ref->GetFontFile(&f); }
            if (!FAILED(hr) && f && tt_probe_com_iface(f, 3, true)) {
                refs.hold(f, com_release_app);
                st.p->cur.unix_path = dwrite_font_file_unix_path(f);
                raw_f = f;
            }
            { tt::AppCall app; st.p->cur.index = ref->GetFontFaceIndex(); st.p->cur.sims = ref->GetSimulations(); }
            refs.undo(ref);
            auto get_first = [&](int pid, ws &dst) {
                dst.clear();
                st.p->items.clear();
                BOOL exists = FALSE; IDWriteLocalizedStrings *ls = NULL;
                HRESULT phr;
                { tt::AppCall app; phr = fontset->GetPropertyValues(i, pid, &exists, &ls); }
                if (!FAILED(phr) && exists && ls && tt_probe_com_iface(ls, 3, true)) {
                    refs.hold(ls, com_release_app);
                    read_localized_strings(ls, st.p->items);
                    refs.undo(ls);
                    if (!st.p->items.empty()) dst = std::move(st.p->items[0].second);
                    st.p->items.clear();
                }
            };
            if (model == DWRITE_FONT_FAMILY_MODEL_TYPOGRAPHIC_) {
                get_first(DWRITE_FONT_PROPERTY_ID_TYPOGRAPHIC_FAMILY_NAME_, st.p->cur.family);
                if (st.p->cur.family.empty()) get_first(DWRITE_FONT_PROPERTY_ID_WEIGHT_STRETCH_STYLE_FAMILY_NAME_, st.p->cur.family);
                if (st.p->cur.family.empty()) get_first(DWRITE_FONT_PROPERTY_ID_WIN32_FAMILY_NAME_, st.p->cur.family);
                get_first(DWRITE_FONT_PROPERTY_ID_TYPOGRAPHIC_FACE_NAME_, st.p->cur.face_name);
                if (st.p->cur.face_name.empty()) get_first(DWRITE_FONT_PROPERTY_ID_WEIGHT_STRETCH_STYLE_FACE_NAME_, st.p->cur.face_name);
            } else {
                get_first(DWRITE_FONT_PROPERTY_ID_WEIGHT_STRETCH_STYLE_FAMILY_NAME_, st.p->cur.family);
                if (st.p->cur.family.empty()) get_first(DWRITE_FONT_PROPERTY_ID_TYPOGRAPHIC_FAMILY_NAME_, st.p->cur.family);
                if (st.p->cur.family.empty()) get_first(DWRITE_FONT_PROPERTY_ID_WIN32_FAMILY_NAME_, st.p->cur.family);
                get_first(DWRITE_FONT_PROPERTY_ID_WEIGHT_STRETCH_STYLE_FACE_NAME_, st.p->cur.face_name);
                if (st.p->cur.face_name.empty()) get_first(DWRITE_FONT_PROPERTY_ID_TYPOGRAPHIC_FACE_NAME_, st.p->cur.face_name);
            }
            get_first(DWRITE_FONT_PROPERTY_ID_FULL_NAME_, st.p->cur.full_name);
            get_first(DWRITE_FONT_PROPERTY_ID_POSTSCRIPT_NAME_, st.p->cur.postscript);
            int parsed = 0;
            get_first(DWRITE_FONT_PROPERTY_ID_WEIGHT_, st.p->tmp);
            if (parse_u16_int(st.p->tmp, &parsed) && parsed >= 1 && parsed <= 999) st.p->cur.weight = parsed;
            get_first(DWRITE_FONT_PROPERTY_ID_STRETCH_, st.p->tmp);
            if (parse_u16_int(st.p->tmp, &parsed) && parsed >= 1 && parsed <= 9) st.p->cur.stretch = parsed;
            get_first(DWRITE_FONT_PROPERTY_ID_STYLE_, st.p->tmp);
            if (parse_u16_int(st.p->tmp, &parsed) && parsed >= 0 && parsed <= 2) st.p->cur.style = parsed;
            if (!vec_ready(st.p->descs) || !vec_ready(st.p->held_files)) return E_OUTOFMEMORY;
            st.p->descs.push_back(std::move(st.p->cur));
            st.p->held_files.push_back(raw_f);
        }
        /* No more guest calls: hand over file refs from CallRefs into descs */
        for (size_t i = 0; i < st.p->descs.size(); i++) {
            if (st.p->held_files[i]) { refs.give(st.p->held_files[i]); st.p->descs[i].file = tt::ComPtr<IDWriteFontFile>(st.p->held_files[i]); }
        }
        descs = std::move(st.p->descs);
    }
    return dwrite_create_collection_from_descs(std::move(descs), fontset, out, model);
}

HRESULT dwrite_create_download_queue(IDWriteFontDownloadQueue **out)
{
    if (!out) return E_INVALIDARG;
    IDWriteFontDownloadQueue *z = nullptr;
    if (!tt_poke(out, z)) return E_POINTER;
    IDWriteFontDownloadQueue *q = new (std::nothrow) tt_dwrite_fontset::FontDownloadQueue();
    if (!q) return E_OUTOFMEMORY;
    if (!tt_poke(out, q)) { q->Release(); return E_POINTER; }
    return S_OK;
}
