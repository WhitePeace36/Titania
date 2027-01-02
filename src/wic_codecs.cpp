/*
 * WIC codecs: the generic decoder/frame and encoder/frame objects, the codec table and component
 * infos, encoder property bags, and the PNG (libpng), BMP and JPEG (libjpeg-turbo, loaded with dlopen)
 * codecs. GIF, ICO, TIFF and DDS decode in src/wic_formats.cpp.
 *
 * Decoders read the whole stream at Initialize (Titania's own memory and file streams are used in
 * place, files are mmap'd), so WICDecodeMetadataCacheOnLoad and OnDemand behave the same and the
 * application may release its stream. Frames decode on first CopyPixels; a full-frame CopyPixels
 * decodes straight into the caller's buffer.
 */
#include "wic.h"
#include "util/sysv_lock.h"
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif
#include "util/call_refs.h"
#include "util/com_alloc.h"
#include "util/com_box.h"
#include "util/com_publish.h"
#include "util/com_slots.h"
#include "util/istream_read.h"
#include "util/dib.h"
#include "util/endian.h"
#include "util/guest_copy.h"
#include "util/poke_rollback.h"
#include "util/guest_probe.h"
#include "util/peek_len.h"
#include "util/try_alloc.h"
#include "util/try_shared.h"
#include "util/unwind_undo.h"
#include "nls.h"
#include "oleauto.h"
#include <png.h>
#include <zlib.h>
#include <setjmp.h>
#include <dlfcn.h>
#include <math.h>
#include <pthread.h>
#include <wctype.h>
#include <algorithm>
#include <memory>
#include <new>
#include <unordered_set>

void *tt_bundled_dlopen(const char *soname, int flags);   /* proton.cpp: Titania's own lib/<arch>/<soname>, else the host's */
HRESULT wic_create_metadata_writer_from_reader(IWICMetadataReader_ *r, const GUID *vendor, IWICMetadataWriter_ **out);

static inline uint16_t le16(const BYTE *p) { return tt_rd16_le(p); }
static inline uint32_t le32(const BYTE *p) { return tt_rd32_le(p); }
static inline uint32_t be32(const BYTE *p) { return tt_rd32_be(p); }
static inline uint16_t be16(const BYTE *p) { return tt_rd16_be(p); }

static WCHAR *ascii_w(const char *s, WCHAR *buf, size_t n)
{
    size_t i = 0;
    for (; s[i] && i + 1 < n; i++) buf[i] = (WCHAR)s[i];
    buf[i] = 0;
    return buf;
}
static HRESULT copy_ascii(const char *s, UINT cch, WCHAR *out, UINT *actual)
{
    WCHAR buf[256];
    return wic_copy_string(ascii_w(s, buf, 256), cch, out, actual);
}

/* ===================================================================== property bags */
static_assert(sizeof(VARIANT_) == sizeof(VARIANT));
namespace {
using SelfPin = tt::SelfPin<tt::IUnknown>;
static HRESULT wic_pin_qi(tt::IUnknown *self, void *iface, const GUID &iid, void **out,
                          std::initializer_list<const GUID *> iids)
{
    GUID g{};
    if (!tt_com_qi_begin(tt_refiid_ptr(iid), out, &g)) return E_POINTER;
    bool match = g == IID_IUnknown;
    for (const GUID *x : iids) match = match || g == *x;
    if (!match) return E_NOINTERFACE;
    self->AddRef();
    return tt_com_qi_publish_ref(out, iface, self);
}

template <class T>
static inline __attribute__((always_inline)) bool probe_out_ptr(T **p)
{
    return tt::com_clear(p);
}

[[gnu::noinline, gnu::section(".text"), gnu::no_stack_protector]]
static WINAPI bool wic_codecs_poke_u32_pair(UINT *a, UINT va, UINT *b, UINT vb)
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

[[gnu::noinline, gnu::section(".text"), gnu::no_stack_protector]]
static WINAPI bool wic_codecs_poke_f64_pair(double *a, double va, double *b, double vb)
{
    if (!a || !b) return false;
    double old_a = 0;
    if (!tt_peek_copy(&old_a, a, sizeof(old_a))) return false;
    if (!tt_poke_copy(a, &va, sizeof(va))) return false;
    if (!tt_poke_copy(b, &vb, sizeof(vb))) {
        (void)tt_poke_copy(a, &old_a, sizeof(old_a));
        return false;
    }
    return true;
}

template <class Derived, class I> class PinComDestroy : public I {
    LONG refs_ = 1;
    static uintptr_t TT_COLD_FN __attribute__((no_stack_protector)) destroy_cold(uintptr_t self, uintptr_t)
    {
        Derived::destroy_cb(static_cast<Derived *>(reinterpret_cast<PinComDestroy *>(self)));
        return 0;
    }
public:
    bool try_addref()
    {
        LONG cur = __atomic_load_n(&refs_, __ATOMIC_ACQUIRE);
        while (cur > 0) {
            if (__atomic_compare_exchange_n(&refs_, &cur, cur + 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                return true;
        }
        return false;
    }
    ULONG WINAPI __attribute__((no_stack_protector)) AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) return (ULONG)TT_COLD_CALL(destroy_cold, this, 0);
        return (ULONG)r;
    }
protected:
    HRESULT qi(const GUID &iid, void **out, std::initializer_list<const GUID *> iids)
    {
        return wic_pin_qi(this, static_cast<I *>(this), iid, out, iids);
    }
};

template <class Derived, class I> class PinCom : public tt::Com<Derived, I> {
protected:
    HRESULT qi(const GUID &iid, void **out, std::initializer_list<const GUID *> iids)
    {
        return wic_pin_qi(this, static_cast<I *>(this), iid, out, iids);
    }
};

template <class T>
struct FalliblePtrList {
    T **p_ = nullptr;
    size_t n_ = 0, cap_ = 0;
    ~FalliblePtrList() { free(p_); }
    FalliblePtrList() = default;
    FalliblePtrList(const FalliblePtrList &) = delete;
    FalliblePtrList &operator=(const FalliblePtrList &) = delete;
    size_t size() const { return n_; }
    bool empty() const { return n_ == 0; }
    T *back() const { return p_[n_ - 1]; }
    void pop_back() { if (n_) n_--; }
    T *&operator[](size_t i) { return p_[i]; }
    T *const &operator[](size_t i) const { return p_[i]; }
    T **begin() { return p_; }
    T **end() { return p_ + n_; }
    T *const *begin() const { return p_; }
    T *const *end() const { return p_ + n_; }
    bool reserve(size_t want)
    {
        if (want <= cap_) return true;
        size_t bytes = 0;
        if (!tt::checked_mul(want, sizeof(T *), &bytes)) return false;
        T **q = (T **)realloc(p_, bytes);
        if (!q) return false;
        p_ = q;
        cap_ = want;
        return true;
    }
    bool push_back(T *v)
    {
        if (n_ == cap_) {
            size_t nc = cap_ ? cap_ + cap_ / 2 + 1 : 8;
            if (nc < n_ + 1) nc = n_ + 1;
            if (!reserve(nc) && !reserve(n_ + 1)) return false;
        }
        p_[n_++] = v;
        return true;
    }
    void erase_at(size_t i)
    {
        if (i >= n_) return;
        if (i + 1 < n_) memmove(p_ + i, p_ + i + 1, (n_ - i - 1) * sizeof(T *));
        n_--;
    }
    void swap(FalliblePtrList &o)
    {
        std::swap(p_, o.p_);
        std::swap(n_, o.n_);
        std::swap(cap_, o.cap_);
    }
};

class PropBag final : public PinComDestroy<PropBag, IPropertyBag2_> {
public:
    struct Prop {
        std::unique_ptr<char16_t[]> name;
        size_t name_len = 0;
        USHORT vt = 0;
        PROPVARIANT v = {};
    };
    std::unique_ptr<Prop[]> props;
    size_t props_n = 0;
    ~PropBag() = default;
    [[gnu::noinline, gnu::cold]] static void destroy_cb(void *p)
    {
        auto *b = static_cast<PropBag *>(p);
        if (!b) return;
        if (!tt_unwind_ending && b->props && b->props_n) {
            tt::UnwindUndo retry(b, destroy_cb);
            while (b->props_n) {
                size_t i = --b->props_n;
                VARIANT v;
                memcpy(&v, &b->props[i].v, sizeof v);
                memset(&b->props[i].v, 0, sizeof b->props[i].v);
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                tt_VariantClear(&v);
            }
            retry.end();
        }
        delete b;
    }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **o) override { return qi(iid, o, { &IID_IPropertyBag2_ }); }
    Prop *find(const WCHAR *n)
    {
        size_t len = 0;
        if (!n || !tt_peek_len(n, &len)) return nullptr;
        size_t bytes = 0;
        if (!tt::checked_mul(len, sizeof(WCHAR), &bytes)) return nullptr;
        WCHAR sbuf[128];
        std::unique_ptr<WCHAR[]> hbuf;
        WCHAR *q = sbuf;
        if (len >= 128) {
            hbuf.reset(new (std::nothrow) WCHAR[len + 1]);
            if (!hbuf) return nullptr;
            q = hbuf.get();
        }
        if (bytes && !tt_peek_copy(q, n, bytes)) return nullptr;
        q[len] = 0;
        for (size_t i = 0; i < props_n; i++) {
            Prop &p = props[i];
            if (p.name_len != len) continue;
            size_t j = 0;
            while (j < len && tt_upcase16_hot(p.name[j]) == tt_upcase16_hot((char16_t)q[j])) j++;
            if (j == len) return &p;
        }
        return nullptr;
    }
    HRESULT WINAPI Read(ULONG n, PROPBAG2_ *pp, void *log, VARIANT_ *vals, HRESULT *errs) override
    {
        (void)log;
        if (!pp || !vals) return E_INVALIDARG;
        if (!n) return S_OK;
        size_t pp_bytes = 0, val_bytes = 0, err_bytes = 0;
        if (!tt::checked_mul((size_t)n, sizeof(*pp), &pp_bytes) || !tt_mem_readable(pp, pp_bytes) ||
            !tt::checked_mul((size_t)n, sizeof(*vals), &val_bytes) || !tt_mem_writable(vals, val_bytes) ||
            (errs && (!tt::checked_mul((size_t)n, sizeof(*errs), &err_bytes) || !tt_mem_writable(errs, err_bytes))))
            return E_INVALIDARG;
        for (ULONG i = 0; i < n; i++) {
            PROPBAG2_ pb{};
            if (!tt_peek_copy(&pb, (const BYTE *)pp + (size_t)i * sizeof(pb), sizeof(pb)))
                return E_INVALIDARG;
            Prop *p = find(pb.pstrName);
            if (!p) return E_FAIL;
            VARIANT_ tmp{};
            HRESULT hr = tt_VariantCopy((VARIANT *)&tmp, (const VARIANT *)&p->v);
            if (FAILED(hr)) {
                if (errs) (void)tt_poke_copy((BYTE *)errs + (size_t)i * sizeof(hr), &hr, sizeof(hr));
                return hr;
            }
            if (!tt_poke_copy((BYTE *)vals + (size_t)i * sizeof(tmp), &tmp, sizeof(tmp))) {
                tt_VariantClear((VARIANT *)&tmp);
                return E_INVALIDARG;
            }
            if (errs) {
                HRESULT ok = S_OK;
                if (!tt_poke_copy((BYTE *)errs + (size_t)i * sizeof(ok), &ok, sizeof(ok))) {
                    (void)tt_poke_zero((BYTE *)vals + (size_t)i * sizeof(tmp), sizeof(tmp));
                    tt_VariantClear((VARIANT *)&tmp);
                    return E_INVALIDARG;
                }
            }
        }
        return S_OK;
    }
    HRESULT WINAPI Write(ULONG n, PROPBAG2_ *pp, VARIANT_ *vals) override
    {
        if (!pp || !vals) return E_INVALIDARG;
        size_t pp_bytes = 0, val_bytes = 0;
        if (n && (!tt::checked_mul((size_t)n, sizeof(*pp), &pp_bytes) || !tt_mem_readable(pp, pp_bytes) ||
                  !tt::checked_mul((size_t)n, sizeof(*vals), &val_bytes) || !tt_mem_readable(vals, val_bytes)))
            return E_INVALIDARG;
        for (ULONG i = 0; i < n; i++) {
            PROPBAG2_ pb{};
            VARIANT_ v{};
            if (!tt_peek_copy(&pb, (const BYTE *)pp + (size_t)i * sizeof(pb), sizeof(pb)) ||
                !tt_peek_copy(&v, (const BYTE *)vals + (size_t)i * sizeof(v), sizeof(v)))
                return E_INVALIDARG;
            Prop *p = find(pb.pstrName);
            if (!p) return E_FAIL;
            if (v.vt != p->vt) return WINCODEC_ERR_PROPERTYUNEXPECTEDTYPE;
            HRESULT hr = tt_VariantCopy((VARIANT *)&p->v, (const VARIANT *)&v);
            if (FAILED(hr)) return hr;
        }
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP CountProperties(ULONG *n) override
    {
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(n), (uint32_t)props_n) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI GetPropertyInfo(ULONG first, ULONG n, PROPBAG2_ *pp, ULONG *got) override
    {
        if (!pp || !got || !tt_mem_writable(got, sizeof(*got))) return E_INVALIDARG;
        if (!n && !first) return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(got), 0) ? S_OK : E_INVALIDARG;
        if (first >= props_n || n > props_n - first) return WINCODEC_ERR_VALUEOUTOFRANGE;
        size_t pp_bytes = 0;
        if (!tt::checked_mul((size_t)n, sizeof(*pp), &pp_bytes) || !tt_mem_writable(pp, pp_bytes))
            return E_INVALIDARG;
        PROPBAG2_ *staged = (PROPBAG2_ *)calloc(n, sizeof(PROPBAG2_));
        if (!staged) return E_OUTOFMEMORY;
        for (ULONG i = 0; i < n; i++) {
            const Prop &p = props[first + i];
            staged[i].dwType = 1;   /* PROPBAG2_TYPE_DATA */
            staged[i].vt = p.vt;
            staged[i].pstrName = tt_co_wcsdup_alloc((const WCHAR *)p.name.get());
            if (!staged[i].pstrName) {
                for (ULONG j = 0; j < i; j++) tt_CoTaskMemFree(staged[j].pstrName);
                free(staged);
                (void)tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(got), 0);
                return E_OUTOFMEMORY;
            }
        }
        bool ok = tt_poke_copy(pp, staged, pp_bytes);
        if (ok && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(got), n)) {
            (void)tt_poke_zero(pp, pp_bytes);
            ok = false;
        }
        if (!ok) {
            for (ULONG j = 0; j < n; j++) tt_CoTaskMemFree(staged[j].pstrName);
            free(staged);
            return E_INVALIDARG;
        }
        free(staged);
        return S_OK;
    }
    HRESULT WINAPI LoadObject(const WCHAR *, DWORD, tt::IUnknown *, void *) override { return E_NOTIMPL; }
};
}

HRESULT wic_create_property_bag(const wic_bag_prop *props, UINT n, IPropertyBag2_ **out)
{
    if (!tt::com_clear(out)) return E_INVALIDARG;
    PropBag *b = new (std::nothrow) PropBag();
    if (!b) return E_OUTOFMEMORY;
    if (n) {
        b->props.reset(new (std::nothrow) PropBag::Prop[n]);
        if (!b->props) { b->Release(); return E_OUTOFMEMORY; }
    }
    for (UINT i = 0; i < n; i++) {
        PropBag::Prop &p = b->props[i];
        size_t len = strlen(props[i].name);
        p.name.reset(new (std::nothrow) char16_t[len + 1]);
        if (!p.name) { b->Release(); return E_OUTOFMEMORY; }
        for (size_t j = 0; j < len; j++) p.name[j] = (char16_t)(unsigned char)props[i].name[j];
        p.name[len] = 0;
        p.name_len = len;
        p.vt = props[i].vt;
        memset(&p.v, 0, sizeof p.v);
        if (!props[i].init_empty) {
            p.v.vt = p.vt;
            switch (p.vt) {
            case VT_R4: p.v.fltVal = (float)props[i].def; break;
            case VT_R8: p.v.dblVal = props[i].def; break;
            case VT_BOOL: p.v.boolVal = props[i].def ? -1 : 0; break;
            default: p.v.uhVal = (uint64_t)(int64_t)props[i].def; break;
            }
        }
        b->props_n = i + 1;
    }
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), static_cast<IPropertyBag2_ *>(b))) { b->Release(); return E_INVALIDARG; }
    return S_OK;
}
HRESULT wic_create_property_bag_from_pb2(const PROPBAG2_ *opts, UINT n, IPropertyBag2_ **out)
{
    if (!tt::com_clear(out)) return E_INVALIDARG;
    size_t opts_bytes = 0;
    if (n && (!opts || !tt::checked_mul((size_t)n, sizeof(*opts), &opts_bytes) || !tt_mem_readable(opts, opts_bytes)))
        return E_INVALIDARG;
    size_t prop_bytes = 0;
    if (n && (!tt::checked_mul((size_t)n, sizeof(PropBag::Prop), &prop_bytes) || !tt::can_alloc_hw(prop_bytes)))
        return E_OUTOFMEMORY;
    PropBag *b = new (std::nothrow) PropBag();
    if (!b) return E_OUTOFMEMORY;
    if (n) {
        b->props.reset(new (std::nothrow) PropBag::Prop[n]);
        if (!b->props) { b->Release(); return E_OUTOFMEMORY; }
    }
    for (UINT i = 0; i < n; i++) {
        PROPBAG2_ opt;
        if (!tt_peek_copy(&opt, (const BYTE *)opts + (size_t)i * sizeof(opt), sizeof(opt))) {
            b->Release();
            return E_INVALIDARG;
        }
        size_t len = 0, bytes = 0;
        if (!opt.pstrName || !tt_peek_len(opt.pstrName, &len)) {
            b->Release();
            return E_INVALIDARG;
        }
        if (len == SIZE_MAX || !tt::checked_mul(len, sizeof(WCHAR), &bytes)) {
            b->Release();
            return E_OUTOFMEMORY;
        }
        PropBag::Prop &p = b->props[i];
        p.name.reset(new (std::nothrow) char16_t[len + 1]);
        if (!p.name) {
            b->Release();
            return E_OUTOFMEMORY;
        }
        if (bytes && !tt_peek_copy(p.name.get(), opt.pstrName, bytes)) {
            b->Release();
            return E_INVALIDARG;
        }
        p.name[len] = 0;
        p.name_len = len;
        p.vt = opt.vt;
        memset(&p.v, 0, sizeof p.v);
        p.v.vt = p.vt;
        b->props_n = i + 1;
    }
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), static_cast<IPropertyBag2_ *>(b))) { b->Release(); return E_INVALIDARG; }
    return S_OK;
}
bool wic_property_bag_get(IPropertyBag2_ *bag, const char *name, PROPVARIANT *v)
{
    if (!tt_probe_com_iface(bag, 4, true)) return false;
    WCHAR w[64];
    PROPBAG2_ pb; memset(&pb, 0, sizeof pb);
    pb.pstrName = ascii_w(name, w, 64);
    HRESULT err = S_OK;
    memset(v, 0, sizeof *v);
    HRESULT hr;
    { tt::AppCall app; hr = bag->Read(1, &pb, nullptr, v, &err); }
    return hr == S_OK && err == S_OK;
}
static double bag_num(IPropertyBag2_ *bag, const char *name, double def)
{
    PROPVARIANT v;
    if (!wic_property_bag_get(bag, name, &v)) return def;
    double r;
    switch (v.vt) {
    case VT_EMPTY: return def;
    case VT_R4: r = v.fltVal; break;
    case VT_R8: r = v.dblVal; break;
    case VT_BOOL: r = v.boolVal ? 1 : 0; break;
    case VT_UI1: r = (BYTE)v.uhVal; break;
    default: r = (double)(int32_t)v.uhVal; break;
    }
    tt_VariantClear((VARIANT *)&v);
    return r;
}

/* ===================================================================== decoders */
namespace {
static bool wic_tiff_extract_icc(const BYTE *p, size_t n, UINT frame_idx, std::vector<BYTE> &out);
static bool wic_jpeg_extract_thumb(const BYTE *p, size_t n, wic_buf &bgr, UINT &tw, UINT &th);
static bool wic_tiff_extract_thumb(const BYTE *p, size_t n, UINT frame_idx, wic_buf &bgr, UINT &tw, UINT &th);
static bool wic_jpeg_probe_mem(const BYTE *p, size_t n, UINT *w, UINT *h, int *tjpf, int *invert_cmyk);
static HRESULT wic_jpeg_decode_mem(const BYTE *p, size_t n, BYTE *dst, UINT stride, UINT w, UINT h, int tjpf, int invert_cmyk);

static bool wic_backend_icc_profile(wic_decoder_backend *be, const wic_codec *codec, UINT frame_idx, std::vector<BYTE> &out)
{
    if (be->icc_profile(frame_idx, out)) return true;
    if (*codec->container == GUID_ContainerFormatTiff && be->data)
        return wic_tiff_extract_icc(be->data->p, be->data->n, frame_idx, out);
    return false;
}

static HRESULT wic_fill_color_contexts(const std::vector<BYTE> &icc, bool has, UINT count, IWICColorContext_ **ctx, UINT *actual)
{
    if (!has || !ctx || !count)
        return tt::com_poke_u32_ms(actual, has ? 1u : 0u) ? S_OK : E_INVALIDARG;
    IWICColorContext_ *c0 = nullptr;
    if (!tt_peek_copy(&c0, ctx, sizeof(c0)) || !tt_probe_com_iface(c0, 5, true)) return E_INVALIDARG;
    if (!tt_mem_writable(actual, sizeof(*actual))) return E_INVALIDARG;
    if (icc.size() > UINT32_MAX) return E_OUTOFMEMORY;
    UINT icc_sz = (UINT)icc.size();
    BYTE *gicc = nullptr;
    if (icc_sz) {
        gicc = (BYTE *)tt_heap_alloc(icc_sz, false);
        if (!gicc) return E_OUTOFMEMORY;
        memcpy(gicc, icc.data(), icc_sz);
    }
    tt::UnwindUndo gicc_undo(gicc, [](void *x) { if (x) tt_heap_free(x); });
    HRESULT hr;
    { tt::AppCall app; hr = c0->InitializeFromMemory(gicc, icc_sz); }
    gicc_undo.end();
    if (gicc) tt_heap_free(gicc);
    if (SUCCEEDED(hr) && !tt::com_poke_u32_ms(actual, 1u)) return E_INVALIDARG;
    return hr;
}

static HRESULT wic_backend_thumbnail(const std::shared_ptr<wic_bytes> &data, const wic_codec *codec, UINT frame_idx, IWICBitmapSource_ **out)
{
    if (!data || !data->p) return WINCODEC_ERR_CODECNOTHUMBNAIL;
    wic_buf bgr;
    UINT tw = 0, th = 0;
    bool ok = false;
    if (*codec->container == GUID_ContainerFormatJpeg)
        ok = wic_jpeg_extract_thumb(data->p, data->n, bgr, tw, th);
    else if (*codec->container == GUID_ContainerFormatTiff)
        ok = wic_tiff_extract_thumb(data->p, data->n, frame_idx, bgr, tw, th);
    if (!ok || !tw || !th || !bgr.p) return WINCODEC_ERR_CODECNOTHUMBNAIL;
    IWICBitmap_ *bmp = nullptr;
    HRESULT hr = wic_create_bitmap_mem(tw, th, GUID_WICPixelFormat24bppBGR, tw * 3u, bgr.p, bgr.n, &bmp);
    if (FAILED(hr) || !bmp) return FAILED(hr) ? hr : E_OUTOFMEMORY;
    IWICBitmapSource_ *src = static_cast<IWICBitmapSource_ *>(bmp);
    if (!tt_poke(out, src)) { bmp->Release(); return E_POINTER; }
    return S_OK;
}

template <int Tag>
struct WicLiveSet {
    using Set = std::unordered_set<const void *>;
    static inline Set *ptr = nullptr;
    static WINAPI __attribute__((noinline, cold)) Set *init_slow()
    {
        alignas(Set) static unsigned char buf[sizeof(Set)];
        static Set *s = new (buf) Set();
        __atomic_store_n(&ptr, s, __ATOMIC_RELEASE);
        return s;
    }
    static inline Set &get()
    {
        Set *p = __atomic_load_n(&ptr, __ATOMIC_ACQUIRE);
        return __builtin_expect(p != nullptr, 1) ? *p : *init_slow();
    }
};

static pthread_mutex_t g_wic_frame_lock = PTHREAD_MUTEX_INITIALIZER;
static inline std::unordered_set<const void *> &wic_live_frames() { return WicLiveSet<0>::get(); }

class Decoder;

class Frame final : public PinCom<Frame, IWICBitmapFrameDecode_> {
public:
    Decoder *dec; UINT index;
    BYTE *cache = nullptr; UINT cstride = 0; bool cached = false;   /* malloc'd: a failed allocation is E_OUTOFMEMORY, not an abort */
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    Frame(Decoder *d, UINT i);
    ~Frame();
    bool register_live();
    const wic_frame_info &fi() const;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **o) override;
    HRESULT WINAPI TT_NOSP GetSize(UINT *w, UINT *h) override { return wic_codecs_poke_u32_pair(w, fi().w, h, fi().h) ? S_OK : E_INVALIDARG; }
    HRESULT WINAPI TT_NOSP GetPixelFormat(GUID *f) override { return (f && tt_poke_copy(f, fi().fmt, sizeof(*f))) ? S_OK : E_INVALIDARG; }
    HRESULT WINAPI TT_NOSP GetResolution(double *x, double *y) override { return wic_codecs_poke_f64_pair(x, fi().dx, y, fi().dy) ? S_OK : E_INVALIDARG; }
    HRESULT WINAPI CopyPalette(IWICPalette_ *p) override
    {
        if (!tt_probe_com_iface(p, 5, true)) return E_INVALIDARG;
        if (!fi().has_pal) return WINCODEC_ERR_PALETTEUNAVAILABLE;
        const auto &pal = fi().pal;
        UINT cnt = (UINT)pal.size();
        WICColor *gpal = nullptr;
        if (cnt) {
            size_t bytes = 0;
            if (!tt::checked_mul((size_t)cnt, sizeof(WICColor), &bytes)) return E_OUTOFMEMORY;
            gpal = (WICColor *)tt_heap_alloc(bytes, false);
            if (!gpal) return E_OUTOFMEMORY;
            memcpy(gpal, pal.data(), bytes);
        }
        tt::UnwindUndo gpal_undo(gpal, [](void *x) { if (x) tt_heap_free(x); });
        HRESULT hr;
        { tt::AppCall app; hr = p->InitializeCustom(gpal, cnt); }
        gpal_undo.end();
        if (gpal) tt_heap_free(gpal);
        return hr;
    }
    HRESULT WINAPI CopyPixels(const WICRect *rc, UINT stride, UINT size, BYTE *buf) override;
    HRESULT WINAPI GetMetadataQueryReader(IWICMetadataQueryReader_ **r) override;
    HRESULT WINAPI GetColorContexts(UINT count, IWICColorContext_ **ctx, UINT *actual) override;
    HRESULT WINAPI GetThumbnail(IWICBitmapSource_ **t) override;
};

class FrameBlocks;
class DdsFrame;

static pthread_mutex_t g_wic_decoder_lock = PTHREAD_MUTEX_INITIALIZER;
static inline std::unordered_set<const void *> &wic_live_decoders() { return WicLiveSet<1>::get(); }
static pthread_mutex_t g_wic_frame_encode_lock = PTHREAD_MUTEX_INITIALIZER;
static inline std::unordered_set<const void *> &wic_live_frame_encodes() { return WicLiveSet<2>::get(); }

class Decoder final : public PinComDestroy<Decoder, IWICBitmapDecoder_> {
public:
    const wic_codec *codec;
    wic_decoder_backend *be;
    IStream_ *stream = nullptr;
    bool init = false;
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    Decoder(const wic_codec *c, wic_decoder_backend *b) : codec(c), be(b) {}
    bool register_live()
    {
        tt::SysvScopedLock l(g_wic_decoder_lock);
        auto &s = wic_live_decoders();
        if (!tt::try_hash_insert_probe(s)) return false;
        s.insert(static_cast<const IWICBitmapDecoder_ *>(this));
        return true;
    }
    ~Decoder()
    {
        delete be;
        pthread_mutex_destroy(&lock);
    }
    [[gnu::noinline, gnu::cold]] static void destroy_cb(void *p)
    {
        auto *d = static_cast<Decoder *>(p);
        if (!d) return;
        {
            tt::SysvScopedLock l(g_wic_decoder_lock);
            wic_live_decoders().erase(static_cast<const IWICBitmapDecoder_ *>(d));
        }
        if (d->be) {
            delete d->be;
            d->be = nullptr;
        }
        if (!tt_unwind_ending && d->stream) {
            tt::UnwindUndo retry(d, destroy_cb);
            if (IStream_ *s = d->stream) {
                d->stream = nullptr;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                tt::com_release_safe(s);
            }
            retry.end();
        }
        delete d;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **o) override;
    HRESULT WINAPI QueryCapability(IStream_ *s, DWORD *caps) override
    {
        if (!tt_probe_com_iface(s, 6, true) || !caps || !tt_mem_writable(caps, sizeof(*caps))) return E_INVALIDARG;
        SelfPin self_pin(static_cast<IWICBitmapDecoder_ *>(this));
        {
            tt::SysvScopedLock l(lock);
            if (init) return WINCODEC_ERR_WRONGSTATE;
        }
        uint64_t saved = 0;
        (void)tt_istream_seek(s, 0, 1, &saved, true);
        BYTE head[128]; ULONG got = 0;
        HRESULT hr = wic_stream_head(s, head, sizeof head, &got);   /* bug: a Read of sizeof head crossed a short stream's end */
        if (FAILED(hr)) { (void)tt_istream_seek(s, (int64_t)saved, 0, nullptr, true); return hr; }
        if (!wic_codec_matches(codec, head, got)) {
            (void)tt_istream_seek(s, (int64_t)saved, 0, nullptr, true);
            return tt_poke(caps, (DWORD)0) ? S_OK : E_INVALIDARG;
        }
        auto *tmp = new (std::nothrow) std::shared_ptr<wic_bytes>();
        if (!tmp) return E_OUTOFMEMORY;
        auto drop_tmp = [](void *p) {
            if (!p || tt_unwind_ending) return;
            auto *b = static_cast<std::shared_ptr<wic_bytes> *>(p);
            std::shared_ptr<wic_bytes> hold = std::move(*b);
            delete b;
            hold.reset();
        };
        tt::UnwindUndo tmp_undo(tmp, drop_tmp);
        hr = wic_stream_bytes(s, *tmp, true);
        (void)tt_istream_seek(s, (int64_t)saved, 0, nullptr, true);
        if (FAILED(hr)) { tmp_undo.end(); drop_tmp(tmp); return tt_poke(caps, (DWORD)0) ? S_OK : E_INVALIDARG; }
        DWORD out_caps = 0;
        bool raced = false;
        bool adopted = false;
        { tt::AppCall app; s->AddRef(); }
        {
            tt::SysvScopedLock l(lock);
            if (init) {
                raced = true;
            } else {
                be->data = std::move(*tmp);
                be->frames.clear();
                be->active_frame = 0;
                hr = be->parse();
                if (SUCCEEDED(hr)) {
                    init = true;
                    stream = s;
                    adopted = true;
                    out_caps = be->caps();
                } else {
                    be->data.reset();
                    be->frames.clear();
                }
            }
        }
        tmp_undo.end();
        drop_tmp(tmp);
        if (!adopted) { tt::AppCall app; s->Release(); }
        if (raced) return WINCODEC_ERR_WRONGSTATE;
        if (FAILED(hr)) return tt_poke(caps, (DWORD)0) ? S_OK : E_INVALIDARG;
        return tt_poke(caps, out_caps) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI Initialize(IStream_ *s, DWORD opt) override
    {
        (void)opt;
        if (!tt_probe_com_iface(s, 6, true)) return E_INVALIDARG;
        SelfPin self_pin(static_cast<IWICBitmapDecoder_ *>(this));
        {
            tt::SysvScopedLock l(lock);
            if (init) return WINCODEC_ERR_WRONGSTATE;
        }
        auto *tmp = new (std::nothrow) std::shared_ptr<wic_bytes>();
        if (!tmp) return E_OUTOFMEMORY;
        auto drop_tmp = [](void *p) {
            if (!p || tt_unwind_ending) return;
            auto *b = static_cast<std::shared_ptr<wic_bytes> *>(p);
            std::shared_ptr<wic_bytes> hold = std::move(*b);
            delete b;
            hold.reset();
        };
        tt::UnwindUndo tmp_undo(tmp, drop_tmp);
        HRESULT hr = wic_stream_bytes(s, *tmp);
        if (FAILED(hr)) { tmp_undo.end(); drop_tmp(tmp); return hr; }
        bool adopted = false;
        { tt::AppCall app; s->AddRef(); }
        {
            tt::SysvScopedLock l(lock);
            if (init) {
                hr = WINCODEC_ERR_WRONGSTATE;
            } else {
                be->data = std::move(*tmp);
                be->frames.clear();
                be->active_frame = 0;
                hr = be->parse();
                if (SUCCEEDED(hr)) {
                    init = true;
                    stream = s;
                    adopted = true;
                } else {
                    be->data.reset();
                    be->frames.clear();
                }
            }
        }
        tmp_undo.end();
        drop_tmp(tmp);
        if (!adopted) { tt::AppCall app; s->Release(); }
        if (FAILED(hr)) return hr;
        (void)tt_istream_seek(s, 0, 0, nullptr, true);
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetContainerFormat(GUID *g) override { return (g && tt_poke_copy(g, codec->container, sizeof(*g))) ? S_OK : E_INVALIDARG; }
    HRESULT WINAPI GetDecoderInfo(IWICBitmapDecoderInfo_ **info) override
    {
        if (!info) return E_INVALIDARG;
        return wic_create_component_info(*codec->clsid, (IWICComponentInfo_ **)info);
    }
    HRESULT WINAPI CopyPalette(IWICPalette_ *p) override
    {
        if (be->is_dds()) return WINCODEC_ERR_PALETTEUNAVAILABLE;
        if (!tt_probe_com_iface(p, 5, true)) return E_INVALIDARG;
        WICColor *gpal = nullptr;
        UINT cnt = 0;
        {
            std::vector<WICColor> c;
            {
                tt::SysvScopedLock l(lock);
                if (!init) return (*codec->clsid == CLSID_WICGifDecoder) ? WINCODEC_ERR_WRONGSTATE : WINCODEC_ERR_PALETTEUNAVAILABLE;
                if (!be->global_palette(c)) return WINCODEC_ERR_PALETTEUNAVAILABLE;
            }
            cnt = (UINT)c.size();
            if (cnt) {
                size_t bytes = 0;
                if (!tt::checked_mul((size_t)cnt, sizeof(WICColor), &bytes)) return E_OUTOFMEMORY;
                gpal = (WICColor *)tt_heap_alloc(bytes, false);
                if (!gpal) return E_OUTOFMEMORY;
                memcpy(gpal, c.data(), bytes);
            }
        }
        tt::UnwindUndo gpal_undo(gpal, [](void *x) { if (x) tt_heap_free(x); });
        HRESULT hr;
        { tt::AppCall app; hr = p->InitializeCustom(gpal, cnt); }
        gpal_undo.end();
        if (gpal) tt_heap_free(gpal);
        return hr;
    }
    HRESULT WINAPI GetMetadataQueryReader(IWICMetadataQueryReader_ **r) override
    {
        if (!tt_probe_out_ptr((void **)r)) return E_INVALIDARG;
        std::vector<IWICMetadataReader_ *> blocks;
        {
            tt::SysvScopedLock l(lock);
            if (!init) return WINCODEC_ERR_WRONGSTATE;
            if (!be->decoder_meta(blocks)) return WINCODEC_ERR_UNSUPPORTEDOPERATION;
        }
        IWICMetadataQueryReader_ *qr = wic_query_reader(*codec->container, std::move(blocks));
        if (!qr) return E_OUTOFMEMORY;
        if (!tt_probe_poke_copy(r, &qr, sizeof(qr))) { qr->Release(); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetPreview(IWICBitmapSource_ **s) override { if (s && !tt::com_clear(s)) return E_INVALIDARG; return WINCODEC_ERR_UNSUPPORTEDOPERATION; }
    HRESULT WINAPI GetColorContexts(UINT count, IWICColorContext_ **ctx, UINT *actual) override
    {
        if (!actual || !tt_mem_writable(actual, sizeof(*actual))) return E_INVALIDARG;
        if (*codec->container == GUID_ContainerFormatBmp || *codec->container == GUID_ContainerFormatGif ||
            *codec->container == GUID_ContainerFormatIco || *codec->container == GUID_ContainerFormatDds)
            return WINCODEC_ERR_UNSUPPORTEDOPERATION;
        std::vector<BYTE> icc;
        bool has = false;
        {
            tt::SysvScopedLock l(lock);
            if (!init) return WINCODEC_ERR_WRONGSTATE;
            has = wic_backend_icc_profile(be, codec, 0, icc);
        }
        return wic_fill_color_contexts(icc, has, count, ctx, actual);
    }
    HRESULT WINAPI GetThumbnail(IWICBitmapSource_ **s) override
    {
        if (!s || !tt_mem_writable(s, sizeof(*s)) || !tt_poke(s, (IWICBitmapSource_ *)nullptr))
            return E_INVALIDARG;
        std::shared_ptr<wic_bytes> data;
        {
            tt::SysvScopedLock l(lock);
            if (!init) return WINCODEC_ERR_WRONGSTATE;
            if (be) data = be->data;
        }
        return wic_backend_thumbnail(data, codec, 0, s);
    }
    HRESULT WINAPI GetFrameCount(UINT *n) override
    {
        if (!n || !tt_mem_writable(n, sizeof *n)) return E_INVALIDARG;
        UINT cnt = 0;
        {
            tt::SysvScopedLock l(lock);
            if (!init) {
                if (be->is_dds()) return WINCODEC_ERR_WRONGSTATE;
            } else {
                cnt = (UINT)be->frames.size();
            }
        }
        return tt::com_poke_u32_ms(n, cnt) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI GetFrame(UINT i, IWICBitmapFrameDecode_ **f) override
    {
        if (!tt::com_clear(f)) return E_INVALIDARG;
        {
            tt::SysvScopedLock l(lock);
            if (!init || i >= be->frames.size()) return WINCODEC_ERR_FRAMEMISSING;
            be->active_frame = i;
        }
        auto *fr = new (std::nothrow) Frame(this, i);
        if (!fr) return E_OUTOFMEMORY;
        if (!fr->register_live()) { fr->Release(); return E_OUTOFMEMORY; }
        return tt::com_publish_owned(f, static_cast<IWICBitmapFrameDecode_ *>(fr), fr);
    }
};

Frame::Frame(Decoder *d, UINT i) : dec(d), index(i)
{
    d->AddRef();
}
bool Frame::register_live()
{
    tt::SysvScopedLock l(g_wic_frame_lock);
    auto &s = wic_live_frames();
    if (!tt::try_hash_insert_probe(s)) return false;
    s.insert(static_cast<const IWICBitmapFrameDecode_ *>(this));
    return true;
}
Frame::~Frame()
{
    {
        tt::SysvScopedLock l(g_wic_frame_lock);
        wic_live_frames().erase(static_cast<const IWICBitmapFrameDecode_ *>(this));
    }
    free(cache);
    dec->Release();
    pthread_mutex_destroy(&lock);
}
const wic_frame_info &Frame::fi() const { return dec->be->frames.data()[index]; }

HRESULT WINAPI Frame::CopyPixels(const WICRect *rc, UINT stride, UINT size, BYTE *buf)
{
    const wic_frame_info &f = fi();
    const wic_pf *pf = wic_pf_find(*f.fmt);
    WICRect r_in{};
    if (rc) {
        if (!tt_peek_copy(&r_in, rc, sizeof(r_in))) return E_INVALIDARG;
        if (dec->be->is_dds() && (r_in.Width <= 0 || r_in.Height <= 0)) return E_INVALIDARG;
        /* decoder frames reject a negative rect as E_INVALIDARG; only IWICBitmap reports the intsafe overflow */
        if (r_in.X < 0 || r_in.Y < 0 || r_in.Width < 0 || r_in.Height < 0) return E_INVALIDARG;
    }
    WICRect r;
    HRESULT hr = wic_check_rect(rc ? &r_in : nullptr, f.w, f.h, pf->bpp, stride, size, buf, &r);
    if (hr != S_OK || !r.Width || !r.Height) return hr;
    size_t dst_span = (size_t)stride * (size_t)(r.Height - 1) + (size_t)wic_row_bytes(pf->bpp, r.Width);
    if (!tt_mem_writable(buf, dst_span)) return E_INVALIDARG;
    {
        tt::SysvScopedLock l(lock);
        if (!cached) {
            if (!r.X && !r.Y && (UINT)r.Width == f.w && (UINT)r.Height == f.h) {
                tt::SysvScopedLock dl(dec->lock);
                return dec->be->decode(index, buf, stride);   /* the caller's buffer, no cache */
            }
            uint64_t cs = 0, total = 0, band_bytes = 0;
            if (!tt_dib_stride(f.w, pf->bpp, &cs) || cs > UINT32_MAX) return E_OUTOFMEMORY;
            bool total_ok = tt_dib_bytes(cs, f.h, &total, SIZE_MAX);
            /* A large frame (a 64k x 64k PNG is 16 GiB): only the rows asked for, when the codec can decode
             * them on their own. Smaller frames are cached whole: callers that read in bands decode once. */
            if ((!total_ok || total > (256u << 20)) && tt_dib_bytes(cs, r.Height, &band_bytes, SIZE_MAX)) {
                BYTE *band = (BYTE *)calloc(1, (size_t)band_bytes);
                if (!band) return E_OUTOFMEMORY;
                {
                    tt::SysvScopedLock dl(dec->lock);
                    hr = dec->be->decode_rows(index, r.Y, r.Height, band, (UINT)cs);
                }
                if (hr != E_NOTIMPL) {
                    l.unlock();
                    WICRect br = { r.X, 0, r.Width, r.Height };
                    if (SUCCEEDED(hr)) hr = wic_copy_rect(band, (UINT)cs, f.w, r.Height, pf->bpp, &br, stride, size, buf);
                    free(band);
                    return hr;
                }
                free(band);
            }
            if (!total_ok) return E_OUTOFMEMORY;   /* would wrap the cache size */
            cstride = (UINT)cs;
            cache = (BYTE *)calloc(1, (size_t)total);
            if (!cache) return E_OUTOFMEMORY;
            {
                tt::SysvScopedLock dl(dec->lock);
                if (FAILED(hr = dec->be->decode(index, cache, cstride))) { free(cache); cache = nullptr; return hr; }
            }
            cached = true;
        }
    }
    return wic_copy_rect(cache, cstride, f.w, f.h, pf->bpp, &r, stride, size, buf);
}
HRESULT WINAPI Frame::GetMetadataQueryReader(IWICMetadataQueryReader_ **r)
{
    if (!tt_probe_out_ptr((void **)r)) return E_INVALIDARG;
    std::vector<IWICMetadataReader_ *> blocks;
    if (!dec->be->frame_meta(index, blocks)) return WINCODEC_ERR_UNSUPPORTEDOPERATION;
    IWICMetadataQueryReader_ *qr = wic_query_reader(*dec->codec->container, std::move(blocks));
    if (!qr) return E_OUTOFMEMORY;
    if (!tt_probe_poke_copy(r, &qr, sizeof(qr))) { qr->Release(); return E_POINTER; }
    return S_OK;
}
HRESULT WINAPI Frame::GetColorContexts(UINT count, IWICColorContext_ **ctx, UINT *actual)
{
    if (!actual || !tt_mem_writable(actual, sizeof(*actual))) return E_INVALIDARG;
    if (*dec->codec->container == GUID_ContainerFormatBmp) return WINCODEC_ERR_UNSUPPORTEDOPERATION;
    std::vector<BYTE> icc;
    bool has = false;
    {
        tt::SysvScopedLock dl(dec->lock);
        has = wic_backend_icc_profile(dec->be, dec->codec, index, icc);
    }
    return wic_fill_color_contexts(icc, has, count, ctx, actual);
}
HRESULT WINAPI Frame::GetThumbnail(IWICBitmapSource_ **t)
{
    if (!t || !tt_mem_writable(t, sizeof(*t)) || !tt_poke(t, (IWICBitmapSource_ *)nullptr))
        return E_INVALIDARG;
    if (dec->be->frame_thumbnail_is_self())
        return tt::com_publish(t, static_cast<IWICBitmapSource_ *>(this), this);
    std::shared_ptr<wic_bytes> data;
    {
        tt::SysvScopedLock dl(dec->lock);
        if (dec->be) data = dec->be->data;
    }
    return wic_backend_thumbnail(data, dec->codec, index, t);
}

class DdsDecoderTearoff final : public tt::Com<DdsDecoderTearoff, IWICDdsDecoder_> {
public:
    Decoder *dec;
    explicit DdsDecoderTearoff(Decoder *d) : dec(d) { d->AddRef(); }
    ~DdsDecoderTearoff() { dec->Release(); }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **o) override
    {
        GUID g{};
        if (!tt_com_qi_begin(tt_refiid_ptr(iid), o, &g)) return E_POINTER;
        if (g == IID_IWICDdsDecoder) { AddRef(); return tt_com_qi_publish_ref(o, this, this); }
        return dec->QueryInterface(g, o);
    }
    HRESULT WINAPI GetParameters(WICDdsParameters *p) override
    {
        if (!p) return E_INVALIDARG;
        WICDdsParameters local{};
        HRESULT hr;
        {
            tt::SysvScopedLock l(dec->lock);
            if (!dec->init) return WINCODEC_ERR_WRONGSTATE;
            hr = dec->be->dds_params(&local);
        }
        if (FAILED(hr)) return hr;
        return tt_poke_copy(p, &local, sizeof(local)) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI GetFrame(UINT a, UINT m, UINT s, IWICBitmapFrameDecode_ **f) override
    {
        if (!tt::com_clear(f)) return E_INVALIDARG;
        UINT idx;
        {
            tt::SysvScopedLock l(dec->lock);
            if (!dec->init) return WINCODEC_ERR_WRONGSTATE;
            HRESULT hr = dec->be->dds_index(a, m, s, &idx);
            if (FAILED(hr)) return hr;
        }
        return dec->GetFrame(idx, f);
    }
};

class DdsFrame final : public tt::Com<DdsFrame, IWICDdsFrameDecode_> {
public:
    Frame *fr;
    explicit DdsFrame(Frame *f) : fr(f) { f->AddRef(); }
    ~DdsFrame() { fr->Release(); }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **o) override
    {
        GUID g{};
        if (!tt_com_qi_begin(tt_refiid_ptr(iid), o, &g)) return E_POINTER;
        if (g == IID_IWICDdsFrameDecode) { AddRef(); return tt_com_qi_publish_ref(o, this, this); }
        return fr->QueryInterface(g, o);
    }
    HRESULT WINAPI TT_NOSP GetSizeInBlocks(UINT *w, UINT *h) override
    {
        if (!w || !h) return E_INVALIDARG;
        WICDdsFormatInfo i{};
        UINT lw = 0, lh = 0;
        HRESULT hr = fr->dec->be->dds_format(fr->index, &i, &lw, &lh);
        if (FAILED(hr)) return hr;
        return wic_codecs_poke_u32_pair(w, lw, h, lh) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI TT_NOSP GetFormatInfo(WICDdsFormatInfo *i) override
    {
        if (!i) return E_INVALIDARG;
        WICDdsFormatInfo li{};
        UINT w = 0, h = 0;
        HRESULT hr = fr->dec->be->dds_format(fr->index, &li, &w, &h);
        if (FAILED(hr)) return hr;
        return tt_poke_copy(i, &li, sizeof(li)) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI CopyBlocks(const WICRect *rc, UINT stride, UINT size, BYTE *buf) override
    {
        return fr->dec->be->dds_blocks(fr->index, rc, stride, size, buf);
    }
};

[[gnu::noinline, gnu::cold]] static HRESULT WINAPI decoder_qi_tearoff_cold(Decoder *self, bool is_dds_qi, void **o)
{
    if (!is_dds_qi) {
        std::vector<IWICMetadataReader_ *> blocks;
        bool ok = false;
        {
            tt::SysvScopedLock l(self->lock);
            if (self->init) ok = self->be->decoder_meta(blocks);
        }
        if (ok) {
            auto *br = wic_block_reader(self, *self->codec->container, std::move(blocks));
            return tt::com_publish_owned(o, br, br);
        }
        return E_NOINTERFACE;
    }
    if (self->be->is_dds()) {
        auto *dt = new (std::nothrow) DdsDecoderTearoff(self);
        return tt::com_publish_owned(o, dt, dt);
    }
    return E_NOINTERFACE;
}
HRESULT WINAPI TT_NOSP Decoder::QueryInterface(const GUID &iid, void **o)
{
    GUID g{};
    if (!tt_com_qi_begin(tt_refiid_ptr(iid), o, &g)) return E_POINTER;
    if (__builtin_expect(g == IID_IWICMetadataBlockReader, 0)) return decoder_qi_tearoff_cold(this, false, o);
    if (__builtin_expect(g == IID_IWICDdsDecoder, 0)) return decoder_qi_tearoff_cold(this, true, o);
    return qi(g, o, { &IID_IWICBitmapDecoder });
}
[[gnu::noinline, gnu::cold]] static HRESULT WINAPI frame_qi_tearoff_cold(Frame *self, bool is_dds_qi, void **o)
{
    if (!is_dds_qi) {
        std::vector<IWICMetadataReader_ *> blocks;
        if (self->dec->be->frame_meta(self->index, blocks)) {
            auto *br = wic_block_reader(self, *self->dec->codec->container, std::move(blocks));
            return tt::com_publish_owned(o, br, br);
        }
        return E_NOINTERFACE;
    }
    if (self->dec->be->is_dds()) {
        auto *df = new (std::nothrow) DdsFrame(self);
        return tt::com_publish_owned(o, df, df);
    }
    return E_NOINTERFACE;
}
HRESULT WINAPI TT_NOSP Frame::QueryInterface(const GUID &iid, void **o)
{
    GUID g{};
    if (!tt_com_qi_begin(tt_refiid_ptr(iid), o, &g)) return E_POINTER;
    if (__builtin_expect(g == IID_IWICMetadataBlockReader, 0)) return frame_qi_tearoff_cold(this, false, o);
    if (__builtin_expect(g == IID_IWICDdsFrameDecode, 0)) return frame_qi_tearoff_cold(this, true, o);
    return qi(g, o, { &IID_IWICBitmapFrameDecode, &IID_IWICBitmapSource });
}
}

/* ===================================================================== PNG */
namespace {
struct png_src { const BYTE *p; size_t n, pos; };
void png_read_mem(png_structp png, png_bytep out, png_size_t len)
{
    png_src *s = (png_src *)png_get_io_ptr(png);
    if (s->pos > s->n || len > s->n - s->pos) png_error(png, "truncated");
    memcpy(out, s->p + s->pos, len);
    s->pos += len;
}
struct png_err_ctx { volatile bool short_idat; };
void png_err_cb(png_structp png, png_const_charp msg)
{
    if (png_err_ctx *e = (png_err_ctx *)png_get_error_ptr(png))
        e->short_idat = msg && (strstr(msg, "Not enough image data") || strstr(msg, "Too few"));
    tt_real_siglongjmp(png_jmpbuf(png), 1);
}
void png_warn_cb(png_structp, png_const_charp) {}

static const BYTE png_sig[8] = { 0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a };

class PngBackend final : public wic_decoder_backend {
public:
    int ct = 0, depth = 0; bool trns = false;
    HRESULT parse() override
    {
        ct = 0; depth = 0; trns = false;
        const BYTE *p = data->p; size_t n = data->n;
        if (n < 8 || memcmp(p, png_sig, 8)) return WINCODEC_ERR_UNKNOWNIMAGEFORMAT;
        if (n < 33 || memcmp(p + 12, "IHDR", 4)) return WINCODEC_ERR_UNKNOWNIMAGEFORMAT;
        wic_frame_info f;
        f.w = be32(p + 16); f.h = be32(p + 20); depth = p[24]; ct = p[25];
        if (!f.w || !f.h) return WINCODEC_ERR_BADHEADER;
        bool valid_ct_depth = false;
        switch (ct) {
        case 0: valid_ct_depth = (depth == 1 || depth == 2 || depth == 4 || depth == 8 || depth == 16); break;
        case 2: case 4: case 6: valid_ct_depth = (depth == 8 || depth == 16); break;
        case 3: valid_ct_depth = (depth == 1 || depth == 2 || depth == 4 || depth == 8); break;
        default: valid_ct_depth = false; break;
        }
        if (!valid_ct_depth) return WINCODEC_ERR_UNKNOWNIMAGEFORMAT;
        std::vector<WICColor> pal; std::vector<BYTE> alpha;
        bool has_plte = false;
        for (size_t o = 8; o + 12 <= n;) {
            uint32_t len = be32(p + o); const BYTE *t = p + o + 4, *d = t + 4;
            uint64_t next_o = 0;
            if (__builtin_add_overflow((uint64_t)o, 12ull, &next_o) ||
                __builtin_add_overflow(next_o, (uint64_t)len, &next_o) || next_o > n) break;
            if (!memcmp(t, "PLTE", 4)) {
                has_plte = true;
                for (uint32_t i = 0; i + 3 <= len && pal.size() < 256; i += 3) pal.push_back(0xff000000u | d[i] << 16 | d[i + 1] << 8 | d[i + 2]);
            }
            else if (!memcmp(t, "tRNS", 4)) { trns = true; alpha.assign(d, d + std::min<uint32_t>(len, 257u)); }
            else if (!memcmp(t, "pHYs", 4) && len >= 9 && d[8] == 1) { f.dx = be32(d) * 0.0254; f.dy = be32(d + 4) * 0.0254; }
            else if (!memcmp(t, "IEND", 4)) break;
            o = (size_t)next_o;
        }
        trns = trns && ((ct == 0 && alpha.size() == 2) || (ct == 2 && alpha.size() == 6) || (ct == 3 && !alpha.empty()));
        switch (ct) {
        case 3:
            if (!has_plte) return WINCODEC_ERR_UNKNOWNIMAGEFORMAT;
            f.fmt = depth == 1 ? &GUID_WICPixelFormat1bppIndexed : depth == 2 ? &GUID_WICPixelFormat2bppIndexed :
                    depth == 4 ? &GUID_WICPixelFormat4bppIndexed : &GUID_WICPixelFormat8bppIndexed;
            for (size_t i = 0; i < pal.size() && i < alpha.size(); i++) pal[i] = (pal[i] & 0xffffff) | (WICColor)alpha[i] << 24;
            f.pal = pal; f.has_pal = true;
            break;
        case 0:
            if (trns && depth <= 8) {
                f.fmt = depth == 1 ? &GUID_WICPixelFormat1bppIndexed : depth == 2 ? &GUID_WICPixelFormat2bppIndexed :
                        depth == 4 ? &GUID_WICPixelFormat4bppIndexed : &GUID_WICPixelFormat8bppIndexed;
                UINT nc = 1u << depth;
                f.pal.resize(nc);
                for (UINT i = 0; i < nc; i++) {
                    UINT v = nc > 1 ? (i * 255u + (nc - 1) / 2) / (nc - 1) : 0;
                    f.pal[i] = 0xff000000u | (v << 16) | (v << 8) | v;
                }
                if (alpha.size() >= 2) {
                    UINT tidx = be16(alpha.data());
                    if (tidx < nc) f.pal[tidx] &= 0x00ffffffu;
                }
                f.has_pal = true;
            } else if (trns) {
                f.fmt = &GUID_WICPixelFormat64bppRGBA;
            } else {
                f.fmt = depth == 1 ? &GUID_WICPixelFormatBlackWhite : depth == 2 ? &GUID_WICPixelFormat2bppGray :
                        depth == 4 ? &GUID_WICPixelFormat4bppGray : depth == 8 ? &GUID_WICPixelFormat8bppGray : &GUID_WICPixelFormat16bppGray;
            }
            break;
        case 2: f.fmt = trns ? (depth == 16 ? &GUID_WICPixelFormat64bppRGBA : &GUID_WICPixelFormat32bppBGRA)
                             : (depth == 16 ? &GUID_WICPixelFormat48bppRGB : &GUID_WICPixelFormat24bppBGR); break;
        case 4: case 6: f.fmt = depth == 16 ? &GUID_WICPixelFormat64bppRGBA : &GUID_WICPixelFormat32bppBGRA; break;
        default: return WINCODEC_ERR_UNKNOWNIMAGEFORMAT;
        }
        frames.push_back(f);
        return S_OK;
    }
    HRESULT decode(UINT, BYTE *dst, UINT stride) override { return read_rows(0, frames[0].h, dst, stride); }
    HRESULT decode_rows(UINT, UINT y0, UINT rows, BYTE *dst, UINT stride) override { return read_rows(y0, rows, dst, stride); }
    /* rows y0 .. y0 + rows - 1 row by row (no row pointer array: a tall image needs gigabytes of them);
     * the rows above y0 are decoded into a scratch row. Interlaced images only whole (E_NOTIMPL). */
    HRESULT read_rows(UINT y0, UINT rows, BYTE *dst, UINT stride)
    {
        const wic_frame_info &f = frames[0];
        bool whole = !y0 && rows == f.h;
        if (!whole && p_interlaced()) return E_NOTIMPL;
        UINT scratch_size = y0 ? stride : 0;
        BYTE *volatile scratch = y0 ? (BYTE *)malloc(scratch_size) : nullptr;   /* freed after a longjmp too */
        if (y0 && !scratch) return E_OUTOFMEMORY;
        png_src src = { data->p, data->n, 0 };
        png_err_ctx err_ctx = { false };
        png_structp png = png_create_read_struct(PNG_LIBPNG_VER_STRING, &err_ctx, png_err_cb, png_warn_cb);
        if (!png) { free(scratch); return E_OUTOFMEMORY; }
        png_infop info = png_create_info_struct(png);
        if (!info) { png_destroy_read_struct(&png, nullptr, nullptr); free(scratch); return E_OUTOFMEMORY; }
        volatile bool in_rows = false;
        volatile UINT cur_y = 0;
        if (setjmp(png_jmpbuf(png))) {
            bool short_idat = in_rows && cur_y >= y0 && err_ctx.short_idat;
            png_destroy_read_struct(&png, &info, nullptr);
            free(scratch);
            return short_idat ? S_OK : WINCODEC_ERR_BADIMAGE;
        }
        png_set_read_fn(png, &src, png_read_mem);
        png_set_crc_action(png, PNG_CRC_QUIET_USE, PNG_CRC_QUIET_USE);
        png_set_user_limits(png, 0x7fffffff, 0x7fffffff);
        png_read_info(png, info);
        bool gray = !(ct & 2);
        if (*f.fmt == GUID_WICPixelFormat32bppBGRA) {
            if (depth < 8) png_set_expand_gray_1_2_4_to_8(png);
            if (trns) png_set_tRNS_to_alpha(png);
            if (gray) png_set_gray_to_rgb(png);
            png_set_bgr(png);
        } else if (*f.fmt == GUID_WICPixelFormat64bppRGBA) {
            if (trns) png_set_tRNS_to_alpha(png);
            if (gray) png_set_gray_to_rgb(png);
            png_set_swap(png);
        } else if (*f.fmt == GUID_WICPixelFormat24bppBGR) png_set_bgr(png);
        else if (depth == 16) png_set_swap(png);
        int passes = png_set_interlace_handling(png);
        png_read_update_info(png, info);
        size_t rb = png_get_rowbytes(png, info);
        if (rb > stride) { png_destroy_read_struct(&png, &info, nullptr); free(scratch); return WINCODEC_ERR_BADIMAGE; }
        for (UINT i = 0; i < rows; i++) memset(dst + (size_t)i * stride, 0, rb);
        in_rows = true;
        for (int pass = 0; pass < passes; pass++)
            for (UINT y = 0; y < y0 + rows; y++) { cur_y = y; png_read_row(png, y < y0 ? scratch : dst + (size_t)(y - y0) * stride, nullptr); }
        png_destroy_read_struct(&png, &info, nullptr);
        free(scratch);
        return S_OK;
    }
    bool p_interlaced() const { return data->n > 28 && data->p[28] != 0; }   /* IHDR interlace method */
    bool frame_meta(UINT, std::vector<IWICMetadataReader_ *> &out) override
    {
        const BYTE *p = data->p; size_t n = data->n;
        for (size_t o = 8; o + 12 <= n;) {
            uint32_t len = be32(p + o); const BYTE *t = p + o + 4, *d = t + 4;
            if (o + 12 + (uint64_t)len > n) break;
            std::vector<wic_item> items;
            auto add = [&](const char *name, PROPVARIANT v) {
                wic_item it; memset(&it, 0, sizeof it);
                WCHAR w[32]; it.id = wic_pv_wstr(ascii_w(name, w, 32)); it.value = v; items.push_back(it);
            };
            if (!memcmp(t, "tEXt", 4)) {
                const BYTE *z = (const BYTE *)memchr(d, 0, len);
                if (z) {
                    wic_item it; memset(&it, 0, sizeof it);
                    it.id = wic_pv_str((const char *)d, z - d);
                    it.value = wic_pv_str((const char *)z + 1, len - (z - d) - 1);
                    items.push_back(it);
                    if (auto *mr = wic_meta_reader(GUID_MetadataFormatChunktEXt, std::move(items))) out.push_back(mr);
                }
            } else if (!memcmp(t, "gAMA", 4) && len >= 4) {
                add("ImageGamma", wic_pv_ui(VT_UI4, be32(d)));
                if (auto *mr = wic_meta_reader(GUID_MetadataFormatChunkgAMA, std::move(items))) out.push_back(mr);
            } else if (!memcmp(t, "cHRM", 4) && len >= 32) {
                static const char *const names[] = { "WhitePointX", "WhitePointY", "RedX", "RedY", "GreenX", "GreenY", "BlueX", "BlueY" };
                for (int i = 0; i < 8; i++) add(names[i], wic_pv_ui(VT_UI4, be32(d + 4 * i)));
                if (auto *mr = wic_meta_reader(GUID_MetadataFormatChunkcHRM, std::move(items))) out.push_back(mr);
            } else if (!memcmp(t, "sRGB", 4) && len >= 1) {
                add("RenderingIntent", wic_pv_ui(VT_UI1, d[0]));
                if (auto *mr = wic_meta_reader(GUID_MetadataFormatChunksRGB, std::move(items))) out.push_back(mr);
            } else if (!memcmp(t, "tIME", 4) && len >= 7) {
                add("Year", wic_pv_ui(VT_UI2, be16(d))); add("Month", wic_pv_ui(VT_UI1, d[2])); add("Day", wic_pv_ui(VT_UI1, d[3]));
                add("Hour", wic_pv_ui(VT_UI1, d[4])); add("Minute", wic_pv_ui(VT_UI1, d[5])); add("Second", wic_pv_ui(VT_UI1, d[6]));
                if (auto *mr = wic_meta_reader(GUID_MetadataFormatChunktIME, std::move(items))) out.push_back(mr);
            } else if (!memcmp(t, "iCCP", 4)) {
                const BYTE *z = (const BYTE *)memchr(d, 0, len);
                if (z) {
                    add("ProfileName", wic_pv_str((const char *)d, z - d));
                    if (auto *mr = wic_meta_reader(GUID_MetadataFormatChunkiCCP, std::move(items))) out.push_back(mr);
                }
            } else if (!memcmp(t, "IEND", 4)) break;
            o += 12 + len;
        }
        return true;
    }
    bool icc_profile(UINT, std::vector<BYTE> &out) override
    {
        const BYTE *p = data->p; size_t n = data->n;
        for (size_t o = 8; o + 12 <= n;) {
            uint32_t len = be32(p + o); const BYTE *t = p + o + 4, *d = t + 4;
            uint64_t next_o = 0;
            if (__builtin_add_overflow((uint64_t)o, 12ull, &next_o) ||
                __builtin_add_overflow(next_o, (uint64_t)len, &next_o) || next_o > n) break;
            if (!memcmp(t, "iCCP", 4) && len > 2) {
                const BYTE *z = (const BYTE *)memchr(d, 0, len);
                if (z && (size_t)(z - d) + 2 < len && z[1] == 0) {
                    const BYTE *comp = z + 2;
                    size_t clen = len - (size_t)(comp - d);
                    z_stream zs = {};
                    if (inflateInit(&zs) == Z_OK) {
                        zs.next_in = (Bytef *)comp;
                        zs.avail_in = (uInt)clen;
                        tt::TryBuf dec;
                        BYTE buf[2048];
                        int ret = Z_OK;
                        bool overflow = false;
                        while (ret == Z_OK) {
                            zs.next_out = buf;
                            zs.avail_out = sizeof buf;
                            ret = inflate(&zs, Z_NO_FLUSH);
                            size_t have = sizeof buf - zs.avail_out;
                            if (have && !dec.append(buf, have)) { overflow = true; break; }
                        }
                        inflateEnd(&zs);
                        if (!overflow && dec.size() && ret == Z_STREAM_END) {
                            out.clear();
                            if (!tt::try_vec_grow(out, dec.size())) return false;
                            out.resize(dec.size());
                            memcpy(out.data(), dec.data(), dec.size());
                            return true;
                        }
                    }
                }
            } else if (!memcmp(t, "IEND", 4)) break;
            o = (size_t)next_o;
        }
        return false;
    }
    DWORD caps() override { return 2 | 8; }
};
}

HRESULT wic_png_to_bgra(const BYTE *p, size_t n, wic_buf &out, UINT &w, UINT &h)
{
    PngBackend be;
    be.data = tt::try_make_shared<wic_bytes>();
    if (!be.data) return E_OUTOFMEMORY;
    be.data->p = p; be.data->n = n;
    HRESULT hr = be.parse();
    if (FAILED(hr)) return hr;
    const wic_frame_info &f = be.frames[0];
    const wic_pf *pf = wic_pf_find(*f.fmt), *bgra = wic_pf_find(GUID_WICPixelFormat32bppBGRA);
    w = f.w; h = f.h;
    /* review R2: the sizes the header claims, checked (a 70000 x 70000 PNG wrapped to a small buffer in a 32-bit
     * process and the decode wrote past it; in a 64-bit one the allocation failure terminated the process) */
    uint64_t st = 0, tsz64 = 0, osz64 = 0;
    if (!tt_dib_stride(w, pf->bpp, &st) || st > UINT32_MAX || w > UINT32_MAX / 4u ||
        !tt::checked_mul(st, (uint64_t)h, &tsz64) || tsz64 > UINT32_MAX ||
        !tt::checked_mul((uint64_t)w * 4u, (uint64_t)h, &osz64) || osz64 > UINT32_MAX)
        return E_OUTOFMEMORY;
    size_t tsz = (size_t)tsz64, osz = (size_t)osz64;
    wic_buf tmp;
    if (!tmp.alloc(tsz) || !out.alloc(osz)) return E_OUTOFMEMORY;
    if (FAILED(hr = be.decode(0, tmp.p, (UINT)st))) return hr;
    wic_convert(pf, tmp.p, (UINT)st, bgra, out.p, w * 4, w, h, f.pal.data(), (UINT)f.pal.size(), nullptr, 0, 0);
    return S_OK;
}

/* ===================================================================== BMP */
namespace {
static int mask_shift(uint32_t m) { int s = 0; if (!m) return 0; while (!(m & 1)) { m >>= 1; s++; } return s; }
static int mask_bits(uint32_t m) { m >>= mask_shift(m); int b = 0; while (m & 1) { m >>= 1; b++; } return b; }
static inline BYTE mask_val(uint32_t v, uint32_t m)
{
    if (!m) return 0;
    int s = mask_shift(m), b = mask_bits(m);
    uint32_t x = (v & m) >> s;
    if (b >= 8) return (BYTE)(x >> (b - 8));
    /* replicate bits up to 8 */
    uint32_t r = 0; int have = 0;
    while (have < 8) { r = (r << b) | x; have += b; }
    return (BYTE)(r >> (have - 8));
}

class BmpBackend final : public wic_decoder_backend {
public:
    bool dib = false;    /* no BITMAPFILEHEADER (ICO entries) */
    size_t hdr = 0, bits = 0;
    int bpp = 0, comp = 0; LONG width = 0, height = 0; bool topdown = false;
    uint32_t masks[4] = {};
    enum { RAW, BITFIELDS_GENERIC, RLE8, RLE4 } mode = RAW;
    HRESULT parse() override
    {
        hdr = 0; bits = 0; bpp = 0; comp = 0; width = 0; height = 0; topdown = false;
        memset(masks, 0, sizeof masks); mode = RAW;
        const BYTE *p = data->p; size_t n = data->n;
        size_t o = 0;
        if (!dib) {
            if (n < 14 || p[0] != 'B' || p[1] != 'M') return WINCODEC_ERR_UNKNOWNIMAGEFORMAT;
            bits = le32(p + 10); o = 14;
        }
        if (n < o + 12) return WINCODEC_ERR_BADHEADER;
        uint32_t hsize = le32(p + o);
        wic_frame_info f;
        std::vector<WICColor> pal;
        int palent;
        if (hsize == 12) {   /* BITMAPCOREHEADER */
            width = le16(p + o + 4); height = (int16_t)le16(p + o + 6); bpp = le16(p + o + 10); comp = 0; palent = 3;
        } else {
            if (hsize < 40 || hsize > 124) return WINCODEC_ERR_UNKNOWNIMAGEFORMAT;   /* no BITMAPINFOHEADER..V5HEADER (Win11 26100) */
            if (hsize > n - o) return WINCODEC_ERR_BADHEADER;   /* not o + hsize: wraps in 32 bits */
            width = (LONG)le32(p + o + 4); height = (LONG)le32(p + o + 8); bpp = le16(p + o + 14); comp = (int)le32(p + o + 16);
            LONG xppm = (LONG)le32(p + o + 24), yppm = (LONG)le32(p + o + 28);
            if (xppm > 0 && yppm > 0) { f.dx = xppm * 0.0254; f.dy = yppm * 0.0254; }
            palent = 4;
            if (comp == 3 || comp == 6) {
                if (hsize >= 52) for (int i = 0; i < 3; i++) masks[i] = le32(p + o + 40 + 4 * i);
                else if (n >= o + hsize + 12) for (int i = 0; i < 3; i++) masks[i] = le32(p + o + hsize + 4 * i);
                if (hsize >= 56) masks[3] = le32(p + o + 52);
            }
        }
        if (width <= 0 || !height || height == INT32_MIN) return WINCODEC_ERR_BADHEADER;
        topdown = height < 0;
        f.w = (UINT)width; f.h = (UINT)(topdown ? -height : height);
        /* Win11 WIC BMP decoder does not support BI_JPEG (4) or BI_PNG (5) printer passthrough */
        if (comp == 4 || comp == 5) return WINCODEC_ERR_UNSUPPORTEDOPERATION;
        if (bpp <= 8) {
            uint32_t used = hsize >= 40 ? le32(p + o + 32) : 0;
            uint32_t cnt = used ? std::min<uint32_t>(used, 256) : 1u << bpp;
            size_t po = o + hsize + ((comp == 3 && hsize == 40) ? 12 : 0);
            for (uint32_t i = 0; i < cnt && po + palent * (i + 1) <= n; i++) { const BYTE *c = p + po + palent * i; pal.push_back(0xff000000u | (WICColor)c[2] << 16 | (WICColor)c[1] << 8 | c[0]); }
            if (dib) bits = o + hsize + (size_t)cnt * palent;
        } else if (dib) bits = o + hsize + ((comp == 3 && hsize == 40) ? 12 : 0);
        hdr = o;
        if (comp == 1 && bpp == 8) { mode = RLE8; f.fmt = &GUID_WICPixelFormat32bppBGR; }
        else if (comp == 2 && bpp == 4) { mode = RLE4; f.fmt = &GUID_WICPixelFormat32bppBGR; }
        else if (comp == 0) {
            switch (bpp) {
            case 1: f.fmt = &GUID_WICPixelFormat1bppIndexed; break;
            case 2: f.fmt = &GUID_WICPixelFormat2bppIndexed; break;
            case 4: f.fmt = &GUID_WICPixelFormat4bppIndexed; break;
            case 8: f.fmt = &GUID_WICPixelFormat8bppIndexed; break;
            case 16: f.fmt = &GUID_WICPixelFormat16bppBGR555; break;
            case 24: f.fmt = &GUID_WICPixelFormat24bppBGR; break;
            case 32: f.fmt = &GUID_WICPixelFormat32bppBGR; break;
            default: return WINCODEC_ERR_BADHEADER;
            }
        } else if ((comp == 3 || comp == 6) && (bpp == 16 || bpp == 32)) {
            if (bpp == 16 && masks[0] == 0x7c00 && masks[1] == 0x3e0 && masks[2] == 0x1f && !masks[3]) f.fmt = &GUID_WICPixelFormat16bppBGR555;
            else if (bpp == 16 && masks[0] == 0xf800 && masks[1] == 0x7e0 && masks[2] == 0x1f && !masks[3]) f.fmt = &GUID_WICPixelFormat16bppBGR565;
            else if (bpp == 32 && masks[0] == 0xff0000 && masks[1] == 0xff00 && masks[2] == 0xff) f.fmt = masks[3] == 0xff000000u ? &GUID_WICPixelFormat32bppBGRA : &GUID_WICPixelFormat32bppBGR;
            else { mode = BITFIELDS_GENERIC; f.fmt = &GUID_WICPixelFormat32bppBGR; }
        } else return WINCODEC_ERR_UNSUPPORTEDOPERATION;
        if (bpp <= 8) {
            UINT max_pal = 1u << bpp;
            if (pal.size() > max_pal) pal.resize(max_pal);
            f.pal = pal; f.has_pal = !pal.empty();
        }
        uint64_t sstride64 = 0;
        if (!tt_dib_stride(f.w, (uint32_t)bpp, &sstride64) || sstride64 > UINT32_MAX) return WINCODEC_ERR_BADHEADER;
        frames.push_back(f);
        return S_OK;
    }
    HRESULT decode(UINT, BYTE *dst, UINT stride) override
    {
        const wic_frame_info &f = frames[0];
        const BYTE *p = data->p; size_t n = data->n;
        uint64_t sstride = 0;
        if (!tt_dib_stride(f.w, (uint32_t)bpp, &sstride)) return WINCODEC_ERR_BADHEADER;
        auto row = [&](UINT y) -> BYTE * { return dst + (size_t)(topdown ? y : f.h - 1 - y) * stride; };
        if (mode == RAW) {
            UINT rb = wic_row_bytes(bpp, f.w);
            for (UINT y = 0; y < f.h; y++) {
                uint64_t so = (uint64_t)bits + (uint64_t)y * sstride;
                BYTE *d = row(y);
                if (so <= n && rb <= n - so) memcpy(d, p + (size_t)so, rb);   /* not so + rb: wraps in 32 bits */
                else { memset(d, 0, rb); if (so < n) memcpy(d, p + (size_t)so, (size_t)(n - so)); }
            }
            return S_OK;
        }
        if (mode == BITFIELDS_GENERIC) {
            for (UINT y = 0; y < f.h; y++) {
                BYTE *d = row(y);
                for (UINT x = 0; x < f.w; x++) {
                    uint64_t so = (uint64_t)bits + (uint64_t)y * sstride + (uint64_t)x * (bpp / 8);
                    uint32_t v = so <= n && (uint64_t)(bpp / 8) <= n - so ? (bpp == 16 ? le16(p + (size_t)so) : le32(p + (size_t)so)) : 0;
                    d[4 * x] = mask_val(v, masks[2]); d[4 * x + 1] = mask_val(v, masks[1]); d[4 * x + 2] = mask_val(v, masks[0]);
                    d[4 * x + 3] = 0;
                }
            }
            return S_OK;
        }
        /* RLE: decode to 32bppBGR, untouched pixels black */
        for (UINT y = 0; y < f.h; y++) memset(row(y), 0, (size_t)f.w * 4);
        UINT x = 0, y = 0; size_t o = bits;
        auto put = [&](unsigned idx) {
            if (x < f.w && y < f.h) { WICColor c = idx < f.pal.size() ? f.pal[idx] : 0u; uint32_t v = c & 0x00ffffffu; memcpy(row(y) + 4 * x, &v, 4); }
            x++;
        };
        while (o < n && n - o >= 2u && y < f.h) {
            BYTE a = p[o], b = p[o + 1]; o += 2u;
            if (a) {
                for (BYTE i = 0; i < a; i++) put(mode == RLE8 ? b : (i & 1 ? b & 15 : b >> 4));
            } else if (b == 0) { x = 0; y++; }
            else if (b == 1) break;
            else if (b == 2) { if (n - o < 2u) break; x += p[o]; y += p[o + 1]; o += 2u; }
            else {
                size_t avail = n - o;
                if (mode == RLE8) {
                    for (BYTE i = 0; i < b && (size_t)i < avail; i++) put(p[o + i]);
                    size_t adv = ((size_t)b + 1u) & ~1u;
                    if (adv > avail) break;
                    o += adv;
                } else {
                    for (BYTE i = 0; i < b; i++) {
                        size_t bi = (size_t)i / 2u;
                        if (bi >= avail) break;
                        put(i & 1 ? p[o + bi] & 15 : p[o + bi] >> 4);
                    }
                    size_t adv = (((size_t)b + 3u) / 4u) * 2u;
                    if (adv > avail) break;
                    o += adv;
                }
            }
        }
        return S_OK;
    }
};

/* ===================================================================== JPEG (libjpeg-turbo, dlopen) */
struct tj_api {
    void *(*initd)(void);
    void *(*initc)(void);
    int (*header3)(void *, const unsigned char *, unsigned long, int *, int *, int *, int *);
    int (*decompress2)(void *, const unsigned char *, unsigned long, unsigned char *, int, int, int, int, int);
    int (*compress2)(void *, const unsigned char *, int, int, int, int, unsigned char **, unsigned long *, int, int, int);
    void (*tjfree)(unsigned char *);
    int (*destroy)(void *);
};
static tj_api tj;
static int tj_state;   /* 0 unknown, 1 loaded, -1 missing */
static pthread_mutex_t tj_lock = PTHREAD_MUTEX_INITIALIZER;
static bool tj_load(void)
{
    int s = __atomic_load_n(&tj_state, __ATOMIC_ACQUIRE);
    if (s) return s > 0;
    tt::SysvScopedLock l(tj_lock);
    if (tj_state) return tj_state > 0;
    void *h = tt_bundled_dlopen("libturbojpeg.so.0", RTLD_NOW | RTLD_LOCAL);
    bool ok = h;
    if (h) {
        tj.initd = (void *(*)(void))dlsym(h, "tjInitDecompress");
        tj.initc = (void *(*)(void))dlsym(h, "tjInitCompress");
        tj.header3 = (int (*)(void *, const unsigned char *, unsigned long, int *, int *, int *, int *))dlsym(h, "tjDecompressHeader3");
        tj.decompress2 = (int (*)(void *, const unsigned char *, unsigned long, unsigned char *, int, int, int, int, int))dlsym(h, "tjDecompress2");
        tj.compress2 = (int (*)(void *, const unsigned char *, int, int, int, int, unsigned char **, unsigned long *, int, int, int))dlsym(h, "tjCompress2");
        tj.tjfree = (void (*)(unsigned char *))dlsym(h, "tjFree");
        tj.destroy = (int (*)(void *))dlsym(h, "tjDestroy");
        ok = tj.initd && tj.initc && tj.header3 && tj.decompress2 && tj.compress2 && tj.tjfree && tj.destroy;
        if (!ok) tt_log("windowscodecs: libturbojpeg.so.0 lacks the TurboJPEG 2 API; JPEG is unavailable\n");
    } else tt_log("windowscodecs: libturbojpeg.so.0 not found (install libjpeg-turbo for this architecture); JPEG is unavailable\n");
    __atomic_store_n(&tj_state, ok ? 1 : -1, __ATOMIC_RELEASE);
    return ok;
}
static bool jpeg_available(void) { return tj_load(); }
enum { TJPF_BGR = 1, TJPF_GRAY = 6, TJPF_CMYK = 11, TJCS_GRAY = 2, TJCS_CMYK = 3, TJCS_YCCK = 4,
       TJSAMP_444 = 0, TJSAMP_422 = 1, TJSAMP_420 = 2, TJSAMP_GRAY = 3, TJSAMP_440 = 4 };

class JpegBackend final : public wic_decoder_backend {
public:
    HRESULT parse() override
    {
        const BYTE *p = data->p; size_t n = data->n;
        if (n < 3 || p[0] != 0xff || p[1] != 0xd8) return WINCODEC_ERR_UNKNOWNIMAGEFORMAT;
        if (!tj_load()) return WINCODEC_ERR_COMPONENTNOTFOUND;
        void *h = tj.initd();
        if (!h) return E_OUTOFMEMORY;
        int w, hh, sub, cs;
        int r = tj.header3(h, p, (unsigned long)n, &w, &hh, &sub, &cs);
        tj.destroy(h);
        if (r || w <= 0 || hh <= 0) return WINCODEC_ERR_BADHEADER;
        wic_frame_info f;
        f.w = (UINT)w; f.h = (UINT)hh;
        f.fmt = cs == TJCS_GRAY ? &GUID_WICPixelFormat8bppGray : (cs == TJCS_CMYK || cs == TJCS_YCCK) ? &GUID_WICPixelFormat32bppCMYK : &GUID_WICPixelFormat24bppBGR;
        f.aux[0] = cs == TJCS_GRAY ? TJPF_GRAY : (cs == TJCS_CMYK || cs == TJCS_YCCK) ? TJPF_CMYK : TJPF_BGR;
        /* resolution: JFIF density, else the EXIF resolution, else 96 dpi */
        bool have_res = false, adobe_app14 = false;
        for (size_t o = 2; o + 4 <= n && p[o] == 0xff;) {
            BYTE m = p[o + 1];
            if (m == 0xd8 || (m >= 0xd0 && m <= 0xd7) || m == 0x01) { o += 2; continue; }
            if (m == 0xda || m == 0xd9) break;
            size_t len = be16(p + o + 2);
            if (len < 2) break;   /* the length counts itself: a smaller one is corrupt */
            if (o + 2 + len > n) break;
            const BYTE *d = p + o + 4;
            if (m == 0xee && len >= 14 && !memcmp(d, "Adobe", 5)) {
                adobe_app14 = true;
            } else if (m == 0xe0 && len >= 16 && !memcmp(d, "JFIF\0", 5) && !have_res) {
                int units = d[7]; double x = be16(d + 8), y = be16(d + 10);
                if (units == 1) { f.dx = x; f.dy = y; have_res = true; }
                else if (units == 2) { f.dx = x * 2.54; f.dy = y * 2.54; have_res = true; }
            } else if (m == 0xe1 && len >= 16 && !memcmp(d, "Exif\0\0", 6) && !have_res) {
                IWICMetadataReader_ *ifd = exif_reader(d + 6, len - 8);
                if (ifd) {
                    PROPVARIANT empty_schema = {};
                    PROPVARIANT id = wic_pv_ui(VT_UI2, 282), v = {};
                    if (ifd->GetValue(&empty_schema, &id, &v) == S_OK && v.vt == VT_UI8 && (v.uhVal >> 32)) {
                        double x = (double)(uint32_t)v.uhVal / (double)(v.uhVal >> 32), y = x;
                        PROPVARIANT id2 = wic_pv_ui(VT_UI2, 283), v2 = {};
                        if (ifd->GetValue(&empty_schema, &id2, &v2) == S_OK && v2.vt == VT_UI8 && (v2.uhVal >> 32)) y = (double)(uint32_t)v2.uhVal / (double)(v2.uhVal >> 32);
                        PROPVARIANT id3 = wic_pv_ui(VT_UI2, 296), v3 = {};
                        int unit = ifd->GetValue(&empty_schema, &id3, &v3) == S_OK ? (int)(uint16_t)v3.uhVal : 2;
                        if (unit == 3) { x *= 2.54; y *= 2.54; }
                        if (unit == 2 || unit == 3) { f.dx = x; f.dy = y; have_res = true; }
                    }
                    ifd->Release();
                }
            }
            o += 2 + len;
        }
        /* libjpeg-turbo returns Adobe-inverted CMYK (255-C, 255-M, 255-Y, 255-K) for YCCK / Adobe APP14 CMYK */
        f.aux[1] = (f.aux[0] == TJPF_CMYK && (cs == TJCS_YCCK || adobe_app14)) ? 1 : 0;
        frames.push_back(f);
        return S_OK;
    }
    static IWICMetadataReader_ *exif_reader(const BYTE *t, size_t n)
    {
        if (n < 8) return nullptr;
        bool le = t[0] == 'I';
        if (!(le || t[0] == 'M')) return nullptr;
        uint32_t off = le ? le32(t + 4) : be32(t + 4);
        return wic_parse_ifd(t, n, off, le, GUID_MetadataFormatIfd);
    }
    HRESULT decode(UINT, BYTE *dst, UINT stride) override
    {
        const wic_frame_info &f = frames[0];
        if (stride > INT32_MAX) return E_INVALIDARG;
        void *h = tj.initd();
        if (!h) return E_OUTOFMEMORY;
        int r = tj.decompress2(h, data->p, (unsigned long)data->n, dst, (int)f.w, (int)stride, (int)f.h, (int)f.aux[0], 0);
        tj.destroy(h);
        if (r) return WINCODEC_ERR_BADIMAGE;
        if (f.aux[1]) {
            for (UINT y = 0; y < f.h; y++) {
                BYTE *row = dst + (size_t)y * stride;
                for (size_t x = 0; x < (size_t)f.w * 4; x++) row[x] ^= 0xFF;
            }
        }
        return S_OK;
    }
    bool frame_meta(UINT, std::vector<IWICMetadataReader_ *> &out) override
    {
        const BYTE *p = data->p; size_t n = data->n;
        bool has_luma = false, has_chroma = false;
        uint16_t luma_tbl[64] = {}, chroma_tbl[64] = {};
        auto add_w = [](std::vector<wic_item> &items, const char *name, PROPVARIANT v) {
            wic_item it; memset(&it, 0, sizeof it);
            WCHAR w[32]; it.id = wic_pv_wstr(ascii_w(name, w, 32)); it.value = v; items.push_back(it);
        };
        for (size_t o = 2; o + 4 <= n && p[o] == 0xff;) {
            BYTE m = p[o + 1];
            if (m == 0xd8 || (m >= 0xd0 && m <= 0xd7) || m == 0x01) { o += 2; continue; }
            if (m == 0xda || m == 0xd9) break;
            size_t len = be16(p + o + 2);
            if (len < 2) break;   /* the length counts itself: a smaller one is corrupt */
            if (o + 2 + len > n) break;
            const BYTE *d = p + o + 4;
            if (m == 0xe0 && len >= 16 && !memcmp(d, "JFIF\0", 5)) {
                std::vector<wic_item> items;
                add_w(items, "Version", wic_pv_ui(VT_UI2, be16(d + 5)));
                add_w(items, "Units", wic_pv_ui(VT_UI1, d[7]));
                add_w(items, "XDensity", wic_pv_ui(VT_UI2, be16(d + 8)));
                add_w(items, "YDensity", wic_pv_ui(VT_UI2, be16(d + 10)));
                add_w(items, "XThumbnail", wic_pv_ui(VT_UI1, d[12]));
                add_w(items, "YThumbnail", wic_pv_ui(VT_UI1, d[13]));
                size_t tlen = len > 16 ? len - 16 : 0;
                PROPVARIANT tv = tlen ? wic_pv_blob(VT_VECTOR | VT_UI1, d + 14, tlen) : PROPVARIANT{};
                add_w(items, "ThumbnailData", tv);
                if (auto *mr = wic_meta_reader(GUID_MetadataFormatApp0, std::move(items))) out.push_back(mr);
            } else if (m == 0xdb) {
                for (size_t q = 0; q < len - 2;) {
                    BYTE pt = d[q++];
                    int pq = pt >> 4, tq = pt & 0x0f;
                    size_t tsz = pq ? 128 : 64;
                    if (q + tsz > len - 2) break;
                    uint16_t *dst = (tq == 0) ? luma_tbl : (tq == 1 ? chroma_tbl : nullptr);
                    if (dst) {
                        for (int i = 0; i < 64; i++)
                            dst[i] = pq ? be16(d + q + (size_t)i * 2) : (uint16_t)d[q + i];
                        if (tq == 0) has_luma = true; else has_chroma = true;
                    }
                    q += tsz;
                }
            } else if (m == 0xe1 && len >= 16 && !memcmp(d, "Exif\0\0", 6)) {
                if (IWICMetadataReader_ *ifd = exif_reader(d + 6, len - 8)) {
                    std::vector<wic_item> items(1);
                    memset(&items[0], 0, sizeof items[0]);
                    items[0].id = wic_pv_ui(VT_UI2, 0);
                    items[0].value = wic_pv_unknown(ifd);
                    if (auto *mr = wic_meta_reader(GUID_MetadataFormatApp1, std::move(items))) out.push_back(mr);
                }
            } else if (m == 0xfe) {
                std::vector<wic_item> items(1);
                memset(&items[0], 0, sizeof items[0]);
                items[0].id = wic_pv_wstr((const WCHAR *)u"TextEntry");
                items[0].value = wic_pv_str((const char *)d, len - 2);
                if (auto *mr = wic_meta_reader(GUID_MetadataFormatJpegComment, std::move(items))) out.push_back(mr);
            }
            o += 2 + len;
        }
        auto emit_qt = [&](const GUID &fmt, const uint16_t tbl[64]) {
            std::vector<wic_item> items;
            PROPVARIANT pv = wic_pv_blob(VT_VECTOR | VT_UI2, tbl, 64 * sizeof(uint16_t));
            if (pv.blob.pBlobData) pv.blob.cbSize = 64;
            add_w(items, "QuantizationTable", pv);
            if (auto *mr = wic_meta_reader(fmt, std::move(items))) out.push_back(mr);
        };
        if (has_chroma) emit_qt(GUID_MetadataFormatJpegChrominance, chroma_tbl);
        if (has_luma) emit_qt(GUID_MetadataFormatJpegLuminance, luma_tbl);
        return true;
    }
    bool icc_profile(UINT, std::vector<BYTE> &out) override
    {
        const BYTE *p = data->p; size_t n = data->n;
        std::vector<std::vector<BYTE>> chunks;
        UINT expected = 0;
        for (size_t o = 2; o + 4 <= n && p[o] == 0xff;) {
            BYTE m = p[o + 1];
            if (m == 0xd8 || (m >= 0xd0 && m <= 0xd7) || m == 0x01) { o += 2; continue; }
            if (m == 0xda || m == 0xd9) break;
            size_t len = be16(p + o + 2);
            if (len < 2 || o + 2 + len > n) break;
            if (m == 0xe2 && len >= 16 && !memcmp(p + o + 4, "ICC_PROFILE\0", 12)) {
                BYTE seq = p[o + 16], cnt = p[o + 17];
                if (seq >= 1 && cnt >= 1 && seq <= cnt) {
                    if (!expected) {
                        if (!tt::try_vec_grow(chunks, cnt)) return false;
                        expected = cnt;
                        chunks.resize(cnt);
                    }
                    if (cnt == expected && chunks[seq - 1].empty()) {
                        const BYTE *d = p + o + 18;
                        size_t dlen = len - 16;
                        if (!tt::try_vec_grow(chunks[seq - 1], dlen)) return false;
                        chunks[seq - 1].resize(dlen);
                        if (dlen) memcpy(chunks[seq - 1].data(), d, dlen);
                    }
                }
            }
            o += 2 + len;
        }
        if (!expected) return false;
        size_t total = 0;
        for (const auto &c : chunks) {
            if (c.empty()) return false;
            if (__builtin_add_overflow(total, c.size(), &total)) return false;
        }
        out.clear();
        if (!tt::try_vec_grow(out, total)) return false;
        for (const auto &c : chunks) out.insert(out.end(), c.begin(), c.end());
        return !out.empty();
    }
    DWORD caps() override { return 2 | 8; }
};

static bool wic_jpeg_probe_mem(const BYTE *p, size_t n, UINT *w, UINT *h, int *tjpf, int *invert_cmyk)
{
    if (!p || n < 3 || p[0] != 0xff || p[1] != 0xd8 || !tj_load()) return false;
    void *hdec = tj.initd();
    if (!hdec) return false;
    int iw = 0, ih = 0, sub = 0, cs = 0;
    int r = tj.header3(hdec, p, (unsigned long)n, &iw, &ih, &sub, &cs);
    tj.destroy(hdec);
    if (r || iw <= 0 || ih <= 0) return false;
    *w = (UINT)iw; *h = (UINT)ih;
    *tjpf = cs == TJCS_GRAY ? TJPF_GRAY : (cs == TJCS_CMYK || cs == TJCS_YCCK) ? TJPF_CMYK : TJPF_BGR;
    *invert_cmyk = (*tjpf == TJPF_CMYK && cs == TJCS_YCCK) ? 1 : 0;
    return true;
}

static HRESULT wic_jpeg_decode_mem(const BYTE *p, size_t n, BYTE *dst, UINT stride, UINT w, UINT h, int tjpf, int invert_cmyk)
{
    if (!tj_load() || stride > INT32_MAX) return WINCODEC_ERR_COMPONENTNOTFOUND;
    void *hdec = tj.initd();
    if (!hdec) return E_OUTOFMEMORY;
    int r = tj.decompress2(hdec, p, (unsigned long)n, dst, (int)w, (int)stride, (int)h, tjpf, 0);
    tj.destroy(hdec);
    if (r) return WINCODEC_ERR_BADIMAGE;
    if (invert_cmyk) {
        for (UINT y = 0; y < h; y++) {
            BYTE *row = dst + (size_t)y * stride;
            for (size_t x = 0; x < (size_t)w * 4; x++) row[x] ^= 0xFF;
        }
    }
    return S_OK;
}

static bool wic_tiff_find_ifd(const BYTE *p, size_t n, UINT frame_idx, bool *out_le, size_t *out_off)
{
    if (!p || n < 8) return false;
    bool le = (p[0] == 'I' && p[1] == 'I' && p[2] == 42 && p[3] == 0);
    bool be = (p[0] == 'M' && p[1] == 'M' && p[2] == 0 && p[3] == 42);
    if (!le && !be) return false;
    auto r16 = [&](size_t o) -> uint16_t { return le ? le16(p + o) : be16(p + o); };
    auto r32 = [&](size_t o) -> uint32_t { return le ? le32(p + o) : be32(p + o); };
    size_t off = r32(4);
    for (UINT f = 0; f <= frame_idx; f++) {
        if (!off || off > n || n - off < 2) return false;
        if (f == frame_idx) { *out_le = le; *out_off = off; return true; }
        uint16_t cnt = r16(off);
        size_t next_pos = off + 2 + (size_t)cnt * 12;
        if (next_pos > n || n - next_pos < 4) return false;
        off = r32(next_pos);
    }
    return false;
}

static bool wic_tiff_extract_icc(const BYTE *p, size_t n, UINT frame_idx, std::vector<BYTE> &out)
{
    bool le = true; size_t off = 0;
    if (!wic_tiff_find_ifd(p, n, frame_idx, &le, &off)) return false;
    auto r16 = [&](size_t o) -> uint16_t { return le ? le16(p + o) : be16(p + o); };
    auto r32 = [&](size_t o) -> uint32_t { return le ? le32(p + o) : be32(p + o); };
    uint16_t cnt = r16(off);
    for (uint16_t i = 0; i < cnt && off + 2 + ((size_t)i + 1) * 12 <= n; i++) {
        size_t e = off + 2 + (size_t)i * 12;
        if (r16(e) == 34675u /* ICCProfile */) {
            uint32_t sz = r32(e + 4);
            if (!sz) return false;
            if (sz <= 4) {
                out.clear();
                if (!tt::try_vec_grow(out, sz)) return false;
                out.resize(sz);
                memcpy(out.data(), p + e + 8, sz);
                return true;
            }
            uint32_t doff = r32(e + 8);
            if (doff > n || sz > n - doff) return false;
            out.clear();
            if (!tt::try_vec_grow(out, sz)) return false;
            out.resize(sz);
            memcpy(out.data(), p + doff, sz);
            return true;
        }
    }
    return false;
}

static bool wic_jpeg_extract_thumb(const BYTE *p, size_t n, wic_buf &bgr, UINT &tw, UINT &th)
{
    if (!p || n < 4 || p[0] != 0xff || p[1] != 0xd8 || !tj_load()) return false;
    for (size_t o = 2; o + 4 <= n && p[o] == 0xff;) {
        BYTE m = p[o + 1];
        if (m == 0xd8 || (m >= 0xd0 && m <= 0xd7) || m == 0x01) { o += 2; continue; }
        if (m == 0xda || m == 0xd9) break;
        size_t len = be16(p + o + 2);
        if (len < 2 || o + 2 + len > n) break;
        const BYTE *d = p + o + 4;
        if (m == 0xe1 && len >= 16 && !memcmp(d, "Exif\0\0", 6)) {
            const BYTE *t = d + 6;
            size_t tn = len - 8;
            bool le = true; size_t ifd1 = 0;
            if (wic_tiff_find_ifd(t, tn, 1, &le, &ifd1)) {
                auto r16 = [&](size_t x) -> uint16_t { return le ? le16(t + x) : be16(t + x); };
                auto r32 = [&](size_t x) -> uint32_t { return le ? le32(t + x) : be32(t + x); };
                uint16_t cnt = r16(ifd1);
                uint32_t joff = 0, jlen = 0;
                for (uint16_t i = 0; i < cnt && ifd1 + 2 + ((size_t)i + 1) * 12 <= tn; i++) {
                    size_t e = ifd1 + 2 + (size_t)i * 12;
                    uint16_t tag = r16(e), ty = r16(e + 2);
                    uint32_t val = (ty == 3) ? r16(e + 8) : r32(e + 8);
                    if (tag == 513u) joff = val;
                    else if (tag == 514u) jlen = val;
                }
                if (joff && jlen && joff < tn && jlen <= tn - joff) {
                    int tjpf = 0, inv = 0;
                    if (wic_jpeg_probe_mem(t + joff, jlen, &tw, &th, &tjpf, &inv)) {
                        size_t bytes = 0;
                        if (wic_alloc_size(tw, th, 3, &bytes) && bgr.alloc(bytes)) {
                            if (SUCCEEDED(wic_jpeg_decode_mem(t + joff, jlen, bgr.p, tw * 3u, tw, th, TJPF_BGR, 0)))
                                return true;
                        }
                    }
                }
            }
        }
        o += 2 + len;
    }
    return false;
}

static bool wic_tiff_extract_thumb(const BYTE *p, size_t n, UINT frame_idx, wic_buf &bgr, UINT &tw, UINT &th)
{
    bool le = true; size_t off = 0;
    if (!wic_tiff_find_ifd(p, n, frame_idx, &le, &off)) return false;
    auto r16 = [&](size_t x) -> uint16_t { return le ? le16(p + x) : be16(p + x); };
    auto r32 = [&](size_t x) -> uint32_t { return le ? le32(p + x) : be32(p + x); };
    uint16_t cnt = r16(off);
    uint32_t sub_off = 0;
    for (uint16_t i = 0; i < cnt && off + 2 + ((size_t)i + 1) * 12 <= n; i++) {
        size_t e = off + 2 + (size_t)i * 12;
        if (r16(e) == 330u /* SubIFDs */) {
            uint32_t c = r32(e + 4);
            if (c == 1) sub_off = r32(e + 8);
            else if (c > 1) { uint32_t lo = r32(e + 8); if (lo <= n && n - lo >= 4) sub_off = r32(lo); }
            break;
        }
    }
    if (!sub_off || sub_off > n || n - sub_off < 2) return false;
    uint16_t scnt = r16(sub_off);
    uint32_t w = 0, h = 0, comp = 1, photo = 2, spp = 3, strip_off = 0, strip_len = 0;
    for (uint16_t i = 0; i < scnt && sub_off + 2 + ((size_t)i + 1) * 12 <= n; i++) {
        size_t e = sub_off + 2 + (size_t)i * 12;
        uint16_t tag = r16(e), ty = r16(e + 2);
        uint32_t val = (ty == 3) ? r16(e + 8) : r32(e + 8);
        if (tag == 256) w = val;
        else if (tag == 257) h = val;
        else if (tag == 259) comp = val;
        else if (tag == 262) photo = val;
        else if (tag == 273) strip_off = val;
        else if (tag == 277) spp = val;
        else if (tag == 279) strip_len = val;
    }
    if (!w || !h || comp != 1 || photo != 2 || spp != 3) return false;
    size_t need = 0;
    if (!wic_alloc_size(w, h, 3, &need) || strip_off > n || strip_len < need || need > n - strip_off) return false;
    if (!bgr.alloc(need)) return false;
    const BYTE *src = p + strip_off;
    for (size_t i = 0; i < need; i += 3) {
        bgr.p[i + 0] = src[i + 2];
        bgr.p[i + 1] = src[i + 1];
        bgr.p[i + 2] = src[i + 0];
    }
    tw = w; th = h;
    return true;
}
}

/* ===================================================================== encoders */
namespace {
struct EncThumb {
    UINT w = 0, h = 0;
    wic_buf bgr;
    UINT stride = 0;
};
struct EncFrame {
    UINT w = 0, h = 0; double dx = 96, dy = 96;
    const wic_pf *pf = nullptr;
    wic_buf px; UINT stride = 0, lines = 0;   /* calloc: a frame too big to allocate is E_OUTOFMEMORY, not std::terminate */
    std::vector<WICColor> pal; bool has_pal = false;
    std::vector<BYTE> icc_profile;
    EncThumb thumb;
    IPropertyBag2_ *bag = nullptr;
    IWICMetadataQueryWriter_ *meta = nullptr;
    bool initialized = false, committed = false, unexpected_size = false;
    FalliblePtrList<IWICMetadataWriter_> meta_writers;
    ~EncFrame() = default;
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *f = static_cast<EncFrame *>(p);
        if (!f) return;
        if (!tt_unwind_ending && (!f->meta_writers.empty() || f->bag || f->meta)) {
            tt::UnwindUndo retry(f, destroy);
            while (!f->meta_writers.empty()) {
                auto *w = f->meta_writers.back();
                f->meta_writers.pop_back();
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                tt::com_release_safe(w);
            }
            if (IPropertyBag2_ *b = f->bag) {
                f->bag = nullptr;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                tt::com_release_safe(b);
            }
            if (IWICMetadataQueryWriter_ *m = f->meta) {
                f->meta = nullptr;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                tt::com_release_safe(m);
            }
            retry.end();
        }
        delete f;
    }
    static std::shared_ptr<EncFrame> create() noexcept
    {
        auto *f = new (std::nothrow) EncFrame();
        return tt::try_wrap_shared<EncFrame>(f, [](EncFrame *x) { EncFrame::destroy(x); });
    }
};

static HRESULT wic_extract_icc_from_contexts(UINT count, IWICColorContext_ **ctx, std::vector<BYTE> &out)
{
    if (count && !ctx) return E_INVALIDARG;
    if (!count) { out.clear(); return S_OK; }
    size_t abytes = 0;
    if (!tt::checked_mul((size_t)count, sizeof(*ctx), &abytes) || !tt_mem_readable(ctx, abytes)) return E_INVALIDARG;
    for (UINT i = 0; i < count; i++) {
        IWICColorContext_ *c = nullptr;
        if (!tt_peek_copy(&c, ctx + i, sizeof c) || !tt_probe_com_slots(c, { 6, 7 })) return E_INVALIDARG;
        DWORD ty = 0;
        HRESULT hr;
        { tt::AppCall app; hr = c->GetType(&ty); }
        if (FAILED(hr)) return hr;
        if (ty == 1u /* WICColorContextProfile */) {
            UINT sz = 0;
            { tt::AppCall app; hr = c->GetProfileBytes(0, nullptr, &sz); }
            if (FAILED(hr) || !sz) return FAILED(hr) ? hr : E_INVALIDARG;
            BYTE *gbuf = (BYTE *)tt_heap_alloc(sz, false);
            if (!gbuf) return E_OUTOFMEMORY;
            tt::UnwindUndo g_undo(gbuf, [](void *p) { tt_heap_free(p); });
            UINT got = 0;
            { tt::AppCall app; hr = c->GetProfileBytes(sz, gbuf, &got); }
            if (SUCCEEDED(hr) && got) {
                if (got > sz) { g_undo.end(); tt_heap_free(gbuf); return WINCODEC_ERR_BADHEADER; }
                out.clear();
                if (!tt::try_vec_grow(out, got)) { g_undo.end(); tt_heap_free(gbuf); return E_OUTOFMEMORY; }
                out.assign(gbuf, gbuf + got);
            }
            g_undo.end();
            tt_heap_free(gbuf);
            return hr;
        }
    }
    return S_OK;
}

static HRESULT wic_capture_thumb_bgr24(IWICBitmapSource_ *s, EncThumb &dst)
{
    if (!tt_probe_com_iface(s, 8, true)) return E_INVALIDARG;
    UINT sw = 0, sh = 0;
    GUID g = {};
    HRESULT hr;
    { tt::AppCall app; hr = s->GetSize(&sw, &sh); }
    if (FAILED(hr) || !sw || !sh) return FAILED(hr) ? hr : E_INVALIDARG;
    { tt::AppCall app; hr = s->GetPixelFormat(&g); }
    if (FAILED(hr)) return hr;
    const wic_pf *bgr_pf = wic_pf_find(GUID_WICPixelFormat24bppBGR);
    wic_buf px; UINT w = 0, h = 0, st = 0;
    if (g == GUID_WICPixelFormat24bppBGR) {
        hr = wic_read_source(s, bgr_pf, px, w, h, st);
    } else {
        IWICFormatConverter_ *c = nullptr;
        if (FAILED(hr = wic_create_converter(&c)) || !c) return FAILED(hr) ? hr : E_OUTOFMEMORY;
        tt::UnwindUndo c_undo(c, [](void *p) { ((IWICFormatConverter_ *)p)->Release(); });
        hr = c->Initialize(s, &GUID_WICPixelFormat24bppBGR, 0, nullptr, 0, WICBitmapPaletteTypeCustom);
        if (SUCCEEDED(hr)) hr = wic_read_source(c, bgr_pf, px, w, h, st);
        c_undo.end();
        c->Release();
    }
    if (FAILED(hr)) return hr;
    dst.w = w; dst.h = h; dst.stride = st;
    free(dst.bgr.p); dst.bgr.p = px.p; dst.bgr.n = px.n; px.p = nullptr; px.n = 0;
    return S_OK;
}

struct EncKind {
    const wic_bag_prop *props; UINT nprops;
    bool has_meta;
    const GUID *(*negotiate)(const GUID &want, IPropertyBag2_ *bag);
    HRESULT (*write)(tt::TryBuf &out, EncFrame &f);
    HRESULT (*write_multi)(tt::TryBuf &out, const std::vector<std::shared_ptr<EncFrame>> &frames, const std::vector<WICColor> &global_pal) = nullptr;
    bool meta_before_init = false;
};

class BlockWriterEnum final : public PinComDestroy<BlockWriterEnum, IEnumUnknown_> {
public:
    FalliblePtrList<tt::IUnknown> items;
    size_t pos = 0;
    ~BlockWriterEnum() = default;
    [[gnu::noinline, gnu::cold]] static void destroy_cb(void *p)
    {
        auto *e = static_cast<BlockWriterEnum *>(p);
        if (!e) return;
        if (!tt_unwind_ending && !e->items.empty()) {
            tt::UnwindUndo retry(e, destroy_cb);
            while (!e->items.empty()) {
                tt::IUnknown *u = e->items.back();
                e->items.pop_back();
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                tt::com_release_safe(u);
            }
            retry.end();
        }
        delete e;
    }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **o) override { return qi(iid, o, { &IID_IEnumUnknown_ }); }
    HRESULT WINAPI Next(ULONG n, tt::IUnknown **out, ULONG *fetched) override
    {
        if (!out || (n > 1 && !fetched)) return E_INVALIDARG;
        if (fetched && !tt_mem_writable(fetched, sizeof(*fetched))) return E_INVALIDARG;
        size_t out_bytes = 0;
        if (n && (!tt::checked_mul((size_t)n, sizeof(*out), &out_bytes) || !tt_mem_writable(out, out_bytes))) return E_INVALIDARG;
        SelfPin self_pin(static_cast<IEnumUnknown_ *>(this));
        size_t start = pos;
        size_t avail = start < items.size() ? items.size() - start : 0;
        ULONG take = (size_t)n < avail ? n : (ULONG)avail;
        tt::CallRefs refs;
        size_t staged_bytes = 0;
        if (take && !tt::checked_mul((size_t)take, sizeof(tt::IUnknown *), &staged_bytes)) return E_OUTOFMEMORY;
        tt::IUnknown **staged = take ? (tt::IUnknown **)malloc(staged_bytes) : nullptr;
        if (take && !staged) return E_OUTOFMEMORY;
        tt::UnwindUndo staged_undo(staged, [](void *p) { free(p); });
        for (ULONG i = 0; i < take; i++) {
            tt::IUnknown *u = items[start + i];
            { tt::AppCall app; u->AddRef(); }
            refs.hold(u, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
            staged[i] = u;
        }
        size_t copy_bytes = (size_t)take * sizeof(*out);
        bool ok = !fetched || tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(fetched), take);
        bool attempted_out = false;
        if (ok && take > 0) {
            attempted_out = true;
            ok = tt_poke_copy(out, staged, copy_bytes);
        }
        if (!ok) {
            if (fetched) (void)tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(fetched), 0u);
            if (attempted_out) tt_poke_zero_rollback(out, copy_bytes);
            staged_undo.end();
            free(staged);
            return E_INVALIDARG;
        }
        pos = start + take;
        for (ULONG i = 0; i < take; i++) refs.give(staged[i]);
        staged_undo.end();
        free(staged);
        return take == n ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Skip(ULONG n) override
    {
        size_t rem = items.size() - pos;
        if ((size_t)n <= rem) { pos += n; return S_OK; }
        pos = items.size();
        return S_FALSE;
    }
    HRESULT WINAPI Reset() override { pos = 0; return S_OK; }
    HRESULT WINAPI Clone(IEnumUnknown_ **out) override
    {
        if (!tt::com_clear(out)) return E_INVALIDARG;
        SelfPin self_pin(static_cast<IEnumUnknown_ *>(this));
        BlockWriterEnum *e = new (std::nothrow) BlockWriterEnum();
        if (!e) return E_OUTOFMEMORY;
        tt::UnwindUndo e_undo(e, [](void *p) { ((BlockWriterEnum *)p)->Release(); });
        if (items.size() && !e->items.reserve(items.size())) {
            e_undo.end();
            e->Release();
            return E_OUTOFMEMORY;
        }
        for (size_t i = 0; i < items.size(); i++) {
            tt::IUnknown *u = items[i];
            { tt::AppCall app; u->AddRef(); }
            if (!e->items.push_back(u)) {
                tt::com_release_safe(u);
                e_undo.end();
                e->Release();
                return E_OUTOFMEMORY;
            }
        }
        e->pos = pos;
        if (!tt_poke(out, static_cast<IEnumUnknown_ *>(e))) {
            e_undo.end();
            e->Release();
            return E_INVALIDARG;
        }
        e_undo.end();
        return S_OK;
    }
};

class Encoder;
class FrameEncode;
class FrameEncodeBlockWriter final : public IWICMetadataBlockWriter_ {
public:
    FrameEncode *fe;
    explicit FrameEncodeBlockWriter(FrameEncode *p) : fe(p) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **o) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI GetContainerFormat(GUID *g) override;
    HRESULT WINAPI GetCount(UINT *c) override;
    HRESULT WINAPI GetReaderByIndex(UINT i, IWICMetadataReader_ **r) override;
    HRESULT WINAPI GetEnumerator(IEnumUnknown_ **e) override;
    HRESULT WINAPI InitializeFromBlockReader(IWICMetadataBlockReader_ *r) override;
    HRESULT WINAPI GetWriterByIndex(UINT i, IWICMetadataWriter_ **w) override;
    HRESULT WINAPI AddWriter(IWICMetadataWriter_ *w) override;
    HRESULT WINAPI SetWriterByIndex(UINT i, IWICMetadataWriter_ *w) override;
    HRESULT WINAPI RemoveWriterByIndex(UINT i) override;
};

class FrameEncode final : public PinCom<FrameEncode, IWICBitmapFrameEncode_> {
public:
    Encoder *enc; std::shared_ptr<EncFrame> f;
    FrameEncodeBlockWriter bw{ this };
    FrameEncode(Encoder *e, std::shared_ptr<EncFrame> fr);
    ~FrameEncode();
    bool register_live();
    const EncKind *kind() const;
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **o) override
    {
        GUID g{};
        if (!tt_com_qi_begin(tt_refiid_ptr(iid), o, &g)) return E_POINTER;
        if ((g == IID_IWICMetadataBlockWriter || g == IID_IWICMetadataBlockReader) && kind()->has_meta) {
            AddRef();
            return tt_com_qi_publish_ref(o, static_cast<IWICMetadataBlockWriter_ *>(&bw), this);
        }
        return qi(g, o, { &IID_IWICBitmapFrameEncode });
    }
    HRESULT WINAPI Initialize(IPropertyBag2_ *opts) override;
    HRESULT WINAPI SetSize(UINT w, UINT h) override
    {
        if (!f->initialized || f->lines || f->committed) return WINCODEC_ERR_WRONGSTATE;
        if (!w || !h) return E_INVALIDARG;
        f->w = w; f->h = h;
        return S_OK;
    }
    HRESULT WINAPI SetResolution(double x, double y) override
    {
        if (!f->initialized || f->lines || f->committed) return WINCODEC_ERR_WRONGSTATE;
        if (!isfinite(x) || !isfinite(y) || x <= 0 || y <= 0) return E_INVALIDARG;
        f->dx = x; f->dy = y;
        return S_OK;
    }
    HRESULT WINAPI SetPixelFormat(GUID *fmt) override;
    HRESULT WINAPI SetColorContexts(UINT count, IWICColorContext_ **ctx) override
    {
        if (count && !ctx) return E_INVALIDARG;
        if (!f->initialized || f->committed) return WINCODEC_ERR_WRONGSTATE;
        SelfPin self_pin(static_cast<IWICBitmapFrameEncode_ *>(this));
        return wic_extract_icc_from_contexts(count, ctx, f->icc_profile);
    }
    HRESULT WINAPI SetPalette(IWICPalette_ *p) override
    {
        if (!p) return E_INVALIDARG;
        if (!tt_probe_com_iface(p, 10, true)) return E_INVALIDARG;
        if (!f->initialized) return WINCODEC_ERR_NOTINITIALIZED;
        if (f->committed) return WINCODEC_ERR_WRONGSTATE;
        SelfPin self_pin(static_cast<IWICBitmapFrameEncode_ *>(this));
        UINT cnt = 0;
        HRESULT phr;
        { tt::AppCall app; phr = p->GetColorCount(&cnt); }
        if (FAILED(phr) || cnt == 0) return WINCODEC_ERR_NOTINITIALIZED;
        f->pal = wic_palette_get(p); f->has_pal = true;
        return S_OK;
    }
    HRESULT WINAPI SetThumbnail(IWICBitmapSource_ *s) override;
    HRESULT WINAPI WritePixels(UINT lines, UINT stride, UINT size, BYTE *px) override
    {
        if (!f->initialized || f->committed) return WINCODEC_ERR_WRONGSTATE;
        if (!f->w) return WINCODEC_ERR_NOTINITIALIZED;   /* before SetSize (Win11 26100) */
        if (!f->pf) return WINCODEC_ERR_WRONGSTATE;
        if (!px && lines) return E_INVALIDARG;
        if (f->lines + (uint64_t)lines > f->h) return WINCODEC_ERR_CODECTOOMANYSCANLINES;
        uint64_t rb64 = ((uint64_t)f->pf->bpp * f->w + 7) / 8;
        uint64_t st64 = 0;
        if (rb64 > UINT32_MAX || !tt_dib_stride(f->w, f->pf->bpp, &st64) || st64 > UINT32_MAX) return E_OUTOFMEMORY;
        UINT rb = (UINT)rb64;
        if (lines) {
            uint64_t need = (uint64_t)stride * (lines - 1) + rb;
            if (stride < rb || need > size) return E_INVALIDARG;
            if (need > SIZE_MAX || !tt_mem_readable(px, (size_t)need)) return E_INVALIDARG;
        }
        if (!f->px.p) {
            uint64_t bytes64 = 0;
            if (!tt::checked_mul(st64, (uint64_t)f->h, &bytes64) || bytes64 > UINT32_MAX || !f->px.alloc((size_t)bytes64)) return E_OUTOFMEMORY;
            f->stride = (UINT)st64;
        }
        for (UINT y = 0; y < lines; y++) {
            if (!tt_peek_copy(f->px.p + (size_t)(f->lines + y) * f->stride, px + (size_t)y * stride, rb))
                return E_INVALIDARG;
        }
        f->lines += lines;
        return S_OK;
    }
    HRESULT WINAPI WriteSource(IWICBitmapSource_ *s, WICRect *rc) override
    {
        if (!tt_probe_com_iface(s, 8, true)) return E_INVALIDARG;
        if (!f->initialized || f->committed) return WINCODEC_ERR_WRONGSTATE;
        SelfPin self_pin(static_cast<IWICBitmapFrameEncode_ *>(this));
        HRESULT hr;
        UINT sw, sh;
        { tt::AppCall app; hr = s->GetSize(&sw, &sh); }
        if (FAILED(hr)) return hr;
        WICRect r = { 0, 0, (INT)sw, (INT)sh };
        if (rc && !tt_peek_copy(&r, rc, sizeof r)) return E_INVALIDARG;
        if (r.X < 0 || r.Y < 0 || r.Width <= 0 || r.Height <= 0 || (uint64_t)r.X + r.Width > sw || (uint64_t)r.Y + r.Height > sh) return E_INVALIDARG;
        if (!f->pf) {
            GUID g;
            { tt::AppCall app; hr = s->GetPixelFormat(&g); }
            if (FAILED(hr)) return hr;
            if (FAILED(hr = SetPixelFormat(&g))) return hr;
        }
        if (!f->w) { f->w = r.Width; f->h = r.Height; }
        if ((UINT)r.Width != f->w) return E_INVALIDARG;
        if (f->lines + (uint64_t)r.Height > f->h) return WINCODEC_ERR_CODECTOOMANYSCANLINES;
        /* source pixels in the frame's format */
        GUID g = {};
        { tt::AppCall app; hr = s->GetPixelFormat(&g); }
        if (FAILED(hr)) return hr;
        const wic_pf *spf = wic_pf_find(g);
        if (!spf) return WINCODEC_ERR_UNSUPPORTEDPIXELFORMAT;
        wic_buf px; UINT w, h, st;
        if (spf == f->pf) {
            std::vector<WICColor> spal;
            if (FAILED(hr = wic_read_source(s, spf, px, w, h, st, &spal, &r))) return hr;
            if ((f->pf->flags & PF_INDEXED) && !f->has_pal) { f->pal = std::move(spal); f->has_pal = !f->pal.empty(); }
        } else {
            if ((f->pf->flags & PF_INDEXED) && !f->has_pal) {
                wic_buf bgra; UINT bw, bh, bst;
                if (FAILED(hr = wic_read_source(s, wic_pf_find(GUID_WICPixelFormat32bppBGRA), bgra, bw, bh, bst, nullptr, &r))) return hr;
                f->pal = wic_median_cut(bgra.p, bst, bw, bh, 1u << f->pf->bpp, false);
                if (f->pal.empty()) return E_OUTOFMEMORY;
                f->has_pal = true;
            }
            IWICFormatConverter_ *c = nullptr;
            if (FAILED(hr = wic_create_converter(&c)) || !c) return FAILED(hr) ? hr : E_OUTOFMEMORY;
            tt::UnwindUndo c_undo(c, [](void *x) { ((IWICFormatConverter_ *)x)->Release(); });
            IWICPalette_ *p = nullptr;
            tt::UnwindUndo p_undo(nullptr, [](void *x) { if (x) ((IWICPalette_ *)x)->Release(); });
            if (f->has_pal) {
                if (FAILED(hr = wic_create_palette(&p)) || !p) {
                    c_undo.end(); c->Release();
                    return FAILED(hr) ? hr : E_OUTOFMEMORY;
                }
                p_undo.held(p);
                hr = p->InitializeCustom(f->pal.data(), (UINT)f->pal.size());
                if (FAILED(hr)) {
                    p_undo.end(); p->Release();
                    c_undo.end(); c->Release();
                    return hr;
                }
            }
            hr = c->Initialize(s, f->pf->guid, 0, p, 0, WICBitmapPaletteTypeCustom);
            p_undo.end();
            if (p) { p->Release(); p = nullptr; }
            if (SUCCEEDED(hr)) hr = wic_read_source(c, f->pf, px, w, h, st, nullptr, &r);
            c_undo.end();
            c->Release();
            if (FAILED(hr)) return hr == WINCODEC_ERR_UNSUPPORTEDOPERATION ? WINCODEC_ERR_UNSUPPORTEDPIXELFORMAT : hr;
        }
        if (f->dx == 96 && f->dy == 96) {
            tt::UnwindUndo px_undo(px.p, free);
            double x, y; HRESULT rhr;
            { tt::AppCall app; rhr = s->GetResolution(&x, &y); }
            px_undo.end();
            if (rhr == S_OK && isfinite(x) && isfinite(y) && x > 0 && y > 0) { f->dx = x; f->dy = y; }
        }
        return WritePixels(h, st, (UINT)px.n, px.p);
    }
    HRESULT WINAPI Commit() override
    {
        if (!f->initialized || f->committed) return WINCODEC_ERR_WRONGSTATE;
        if (!f->w && !f->lines) { f->committed = true; return S_OK; }   /* nothing sized or written: Win11 26100 commits it */
        if (!f->pf || !f->h) return WINCODEC_ERR_WRONGSTATE;
        if (f->unexpected_size || f->lines != f->h) return (f->unexpected_size || f->lines) ? (HRESULT)0x88982f8fu /* WINCODEC_ERR_UNEXPECTEDSIZE */ : WINCODEC_ERR_WRONGSTATE;
        if ((f->pf->flags & PF_INDEXED) && !f->has_pal) return WINCODEC_ERR_PALETTEUNAVAILABLE;
        f->committed = true;
        return S_OK;
    }
    HRESULT WINAPI GetMetadataQueryWriter(IWICMetadataQueryWriter_ **w) override;
};

class Encoder final : public PinComDestroy<Encoder, IWICBitmapEncoder_> {
public:
    const wic_codec *codec; const EncKind *kind;
    IStream_ *stream = nullptr;
    std::vector<std::shared_ptr<EncFrame>> frames;
    std::vector<WICColor> global_pal;
    bool has_global_pal = false;
    bool committed = false;
    WICDdsParameters dds_params = { 1, 1, 1, 1, 1, 77 /* DXGI_FORMAT_BC3_UNORM */, 1 /* WICDdsTexture2D */, 0 /* WICDdsAlphaModeUnknown */ };
    bool dds_bad_init = false;
    Encoder(const wic_codec *c, const EncKind *k) : codec(c), kind(k) {}
    ~Encoder() = default;
    [[gnu::noinline, gnu::cold]] static void destroy_cb(void *p)
    {
        auto *e = static_cast<Encoder *>(p);
        if (!e) return;
        if (!tt_unwind_ending && (e->stream || !e->frames.empty())) {
            tt::UnwindUndo retry(e, destroy_cb);
            if (IStream_ *s = e->stream) {
                e->stream = nullptr;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                tt::com_release_safe(s);
            }
            while (!e->frames.empty()) {
                auto fr = std::move(e->frames.back());
                e->frames.pop_back();
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                fr.reset();
            }
            retry.end();
        }
        delete e;
    }
    bool is_dds() const { return *codec->container == GUID_ContainerFormatDds; }
    static bool dds_valid_params(const WICDdsParameters &p, uint64_t *out_total_bytes = nullptr)
    {
        if (!p.Width || !p.Height || !p.Depth || !p.MipLevels || !p.ArraySize) return false;
        if (p.MipLevels > 32u) return false;
        if (!(p.DxgiFormat == 71 || p.DxgiFormat == 72 || p.DxgiFormat == 74 || p.DxgiFormat == 75 || p.DxgiFormat == 77 || p.DxgiFormat == 78)) return false;
        if (p.Dimension > 2u) return false; /* 1D, 2D, 3D only; cubemaps unsupported on Win11 WIC DDS */
        if (p.Dimension == 0u && p.Height != 1u) return false;
        if (p.Dimension == 2u ? (p.ArraySize != 1u) : (p.Depth != 1u)) return false;
        if (p.AlphaMode > 4u) return false;
        UINT max_dim = std::max(p.Width, std::max(p.Height, p.Depth));
        if (p.MipLevels > 1u && (max_dim >> (p.MipLevels - 1u)) == 0u) return false;
        uint32_t block_bytes = (p.DxgiFormat == 71 || p.DxgiFormat == 72) ? 8u : 16u;
        uint64_t total_frames = 0;
        uint64_t total_bytes = 148u; /* "DDS " + 124B DDS_HEADER + 20B DDS_HEADER_DXT10 */
        for (UINT m = 0; m < p.MipLevels; m++) {
            UINT mw = std::max(1u, p.Width >> m);
            UINT mh = std::max(1u, p.Height >> m);
            UINT dd = (p.Dimension == 2u) ? std::max(1u, p.Depth >> m) : 1u;
            uint64_t bw = ((uint64_t)mw + 3u) / 4u;
            uint64_t bh = ((uint64_t)mh + 3u) / 4u;
            uint64_t blocks = 0, slice_bytes = 0, mip_slices = 0, mip_bytes = 0;
            if (__builtin_mul_overflow(bw, bh, &blocks) ||
                __builtin_mul_overflow(blocks, (uint64_t)block_bytes, &slice_bytes)) return false;
            if (m == 0u && slice_bytes > UINT32_MAX) return false;
            if (__builtin_mul_overflow((uint64_t)dd, (uint64_t)p.ArraySize, &mip_slices)) return false;
            if (__builtin_add_overflow(total_frames, mip_slices, &total_frames) || total_frames > SIZE_MAX) return false;
            if (__builtin_mul_overflow(slice_bytes, mip_slices, &mip_bytes)) return false;
            if (__builtin_add_overflow(total_bytes, mip_bytes, &total_bytes) || total_bytes > SIZE_MAX) return false;
        }
        if (out_total_bytes) *out_total_bytes = total_bytes;
        return true;
    }
    bool dds_subresource_at(size_t idx, UINT *out_a, UINT *out_m, UINT *out_s, UINT *out_w = nullptr, UINT *out_h = nullptr) const
    {
        size_t per_array = 0;
        for (UINT m = 0; m < dds_params.MipLevels; m++) {
            UINT dd = (dds_params.Dimension == 2u && m < 32u) ? std::max(1u, dds_params.Depth >> m) : 1u;
            if (__builtin_add_overflow(per_array, (size_t)dd, &per_array)) return false;
        }
        if (!per_array) return false;
        size_t a = idx / per_array;
        if (a >= dds_params.ArraySize) return false;
        size_t rem = idx % per_array;
        for (UINT m = 0; m < dds_params.MipLevels; m++) {
            UINT dd = (dds_params.Dimension == 2u && m < 32u) ? std::max(1u, dds_params.Depth >> m) : 1u;
            if (rem < dd) {
                if (out_a) *out_a = (UINT)a;
                if (out_m) *out_m = m;
                if (out_s) *out_s = (UINT)rem;
                if (out_w) *out_w = m < 32u ? std::max(1u, dds_params.Width >> m) : 1u;
                if (out_h) *out_h = m < 32u ? std::max(1u, dds_params.Height >> m) : 1u;
                return true;
            }
            rem -= dd;
        }
        return false;
    }
    size_t dds_total_frames() const
    {
        size_t total = 0;
        for (UINT m = 0; m < dds_params.MipLevels; m++) {
            UINT dd = (dds_params.Dimension == 2u && m < 32u) ? std::max(1u, dds_params.Depth >> m) : 1u;
            total += (size_t)dd * dds_params.ArraySize;
        }
        return total;
    }
    HRESULT create_dds_frame(IWICBitmapFrameEncode_ **out, UINT *out_a, UINT *out_m, UINT *out_s)
    {
        if (!out || !tt_mem_writable(out, sizeof(*out)) ||
            (out_a && !tt_mem_writable(out_a, sizeof(*out_a))) ||
            (out_m && !tt_mem_writable(out_m, sizeof(*out_m))) ||
            (out_s && !tt_mem_writable(out_s, sizeof(*out_s))))
            return E_INVALIDARG;
        if (!tt::com_clear(out)) return E_INVALIDARG;
        if (!stream) return WINCODEC_ERR_NOTINITIALIZED;
        if (committed) return WINCODEC_ERR_WRONGSTATE;
        if (!frames.empty() && !frames.back()->committed) return WINCODEC_ERR_WRONGSTATE;
        UINT a = 0, m = 0, s = 0;
        if (!dds_subresource_at(frames.size(), &a, &m, &s)) return WINCODEC_ERR_WRONGSTATE;
        auto fr = EncFrame::create();
        if (!fr || !tt::try_vec_grow(frames, frames.size() + 1)) return E_OUTOFMEMORY;
        frames.push_back(fr);
        auto *fe = new (std::nothrow) FrameEncode(this, fr);
        if (!fe || !fe->register_live()) { if (fe) fe->Release(); frames.pop_back(); return E_OUTOFMEMORY; }
        UINT old_a = 0, old_m = 0, old_s = 0;
        bool wrote_a = false, wrote_m = false, wrote_s = false;
        bool ok = true;
        if (out_a) { ok = tt_peek_copy(&old_a, out_a, sizeof(old_a)) && tt::com_poke_u32_ms(out_a, a); wrote_a = ok; }
        if (ok && out_m) { ok = tt_peek_copy(&old_m, out_m, sizeof(old_m)) && tt::com_poke_u32_ms(out_m, m); wrote_m = ok; }
        if (ok && out_s) { ok = tt_peek_copy(&old_s, out_s, sizeof(old_s)) && tt::com_poke_u32_ms(out_s, s); wrote_s = ok; }
        if (ok) ok = tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), static_cast<IWICBitmapFrameEncode_ *>(fe));
        if (!ok) {
            if (wrote_a) (void)tt::com_poke_u32_ms(out_a, old_a);
            if (wrote_m) (void)tt::com_poke_u32_ms(out_m, old_m);
            if (wrote_s) (void)tt::com_poke_u32_ms(out_s, old_s);
            frames.pop_back();
            fe->Release();
            return E_INVALIDARG;
        }
        return S_OK;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **o) override;
    HRESULT WINAPI Initialize(IStream_ *s, DWORD cache) override
    {
        if (is_dds()) {
            if (dds_bad_init) return E_INVALIDARG;
            if (!tt_probe_com_iface(s, 6, true)) return E_INVALIDARG;
            if (stream) return WINCODEC_ERR_WRONGSTATE;
            if (cache != 2u /* WICBitmapEncoderNoCache */) { dds_bad_init = true; return WINCODEC_ERR_UNSUPPORTEDOPERATION; }
            SelfPin self_pin(static_cast<IWICBitmapEncoder_ *>(this));
            { tt::AppCall app; s->AddRef(); }
            stream = s;
            return S_OK;
        }
        (void)cache;
        if (!tt_probe_com_iface(s, 6, true)) return E_INVALIDARG;
        if (stream) return WINCODEC_ERR_WRONGSTATE;
        SelfPin self_pin(static_cast<IWICBitmapEncoder_ *>(this));
        { tt::AppCall app; s->AddRef(); }
        stream = s;
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetContainerFormat(GUID *g) override { return (g && tt_poke_copy(g, codec->container, sizeof(*g))) ? S_OK : E_INVALIDARG; }
    HRESULT WINAPI GetEncoderInfo(IWICBitmapEncoderInfo_ **info) override
    {
        if (!info) return E_INVALIDARG;
        return wic_create_component_info(*codec->clsid, (IWICComponentInfo_ **)info);
    }
    HRESULT WINAPI SetColorContexts(UINT count, IWICColorContext_ **ctx) override
    {
        if (count && !ctx) return E_INVALIDARG;
        if (!stream) return WINCODEC_ERR_NOTINITIALIZED;
        if (committed) return WINCODEC_ERR_WRONGSTATE;
        /* Win11 26100 native PNG/JPEG/TIFF/BMP/GIF/ICO encoders only support frame-level SetColorContexts */
        return WINCODEC_ERR_UNSUPPORTEDOPERATION;
    }
    HRESULT WINAPI SetPalette(IWICPalette_ *p) override
    {
        if (!tt_probe_com_iface(p, 10, true)) return E_INVALIDARG;
        if (!stream) return WINCODEC_ERR_NOTINITIALIZED;
        SelfPin self_pin(static_cast<IWICBitmapEncoder_ *>(this));
        if (*codec->container == GUID_ContainerFormatGif) {
            global_pal = wic_palette_get(p);
            has_global_pal = !global_pal.empty();
            return S_OK;
        }
        return WINCODEC_ERR_UNSUPPORTEDOPERATION;
    }
    HRESULT WINAPI SetThumbnail(IWICBitmapSource_ *s) override
    {
        if (!s) return E_INVALIDARG;
        if (!stream) return WINCODEC_ERR_NOTINITIALIZED;
        if (committed) return WINCODEC_ERR_WRONGSTATE;
        /* Win11 26100 native JPEG/TIFF/PNG/BMP/GIF/ICO encoders only support frame-level SetThumbnail */
        return WINCODEC_ERR_UNSUPPORTEDOPERATION;
    }
    HRESULT WINAPI SetPreview(IWICBitmapSource_ *) override { return WINCODEC_ERR_UNSUPPORTEDOPERATION; }
    HRESULT WINAPI CreateNewFrame(IWICBitmapFrameEncode_ **out, IPropertyBag2_ **opts) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out)) ||
            (opts && !tt_mem_writable(opts, sizeof(*opts))))
            return E_INVALIDARG;
        if (!probe_out_ptr(out) || (opts && !probe_out_ptr(opts))) return E_INVALIDARG;
        if (is_dds()) return create_dds_frame(out, nullptr, nullptr, nullptr);
        if (!stream) return WINCODEC_ERR_NOTINITIALIZED;
        if (committed) return WINCODEC_ERR_WRONGSTATE;
        if (!codec->multiframe && !frames.empty()) return WINCODEC_ERR_UNSUPPORTEDOPERATION;   /* single-frame formats */
        auto fr = EncFrame::create();
        if (!fr || !tt::try_vec_grow(frames, frames.size() + 1)) return E_OUTOFMEMORY;
        if (has_global_pal) { fr->pal = global_pal; fr->has_pal = true; }
        frames.push_back(fr);
        IPropertyBag2_ *bag = nullptr;
        if (opts) {
            HRESULT ohr = wic_create_property_bag(kind->props, kind->nprops, &bag);
            if (FAILED(ohr)) { frames.pop_back(); return ohr; }
        }
        auto *fe = new (std::nothrow) FrameEncode(this, fr);
        if (!fe || !fe->register_live()) {
            if (fe) fe->Release();
            frames.pop_back();
            if (bag) bag->Release();
            return E_OUTOFMEMORY;
        }
        bool opts_poked = false;
        if (opts) {
            if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(opts), bag)) {
                frames.pop_back();
                fe->Release();
                if (bag) bag->Release();
                return E_INVALIDARG;
            }
            opts_poked = true;
        }
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), static_cast<IWICBitmapFrameEncode_ *>(fe))) {
            if (opts_poked) {
                (void)tt::com_clear(opts);
                if (bag) bag->Release();
            }
            frames.pop_back();
            fe->Release();
            return E_INVALIDARG;
        }
        return S_OK;
    }
    HRESULT dds_write_all(wic_buf &out) const;
    HRESULT WINAPI Commit() override
    {
        if (!stream) return WINCODEC_ERR_NOTINITIALIZED;
        if (committed) return WINCODEC_ERR_WRONGSTATE;
        if (frames.empty()) return WINCODEC_ERR_FRAMEMISSING;
        /* a frame not committed: wrong state (Win11 26100); one committed without a size has nothing to write */
        for (const auto &fr : frames) if (!fr->committed || !fr->w || !fr->pf || !fr->px.p) return WINCODEC_ERR_WRONGSTATE;
        SelfPin self_pin(static_cast<IWICBitmapEncoder_ *>(this));
        if (is_dds()) {
            wic_buf dds_out;
            HRESULT hr = dds_write_all(dds_out);
            if (FAILED(hr)) return hr;
            tt::UnwindUndo dds_undo(dds_out.p, free);
            hr = wic_stream_write(stream, dds_out.p, dds_out.n);
            dds_undo.end();
            if (FAILED(hr)) return hr;
            committed = true;
            return S_OK;
        }
        auto *out = new (std::nothrow) tt::TryBuf();
        if (!out) return E_OUTOFMEMORY;
        tt::UnwindUndo out_undo(out, [](void *p) { delete (tt::TryBuf *)p; });
        HRESULT hr = kind->write_multi ? kind->write_multi(*out, frames, global_pal) : kind->write(*out, *frames[0]);
        if (SUCCEEDED(hr)) hr = wic_stream_write(stream, (const BYTE *)out->data(), out->size());
        if (SUCCEEDED(hr) && *codec->container == GUID_ContainerFormatBmp) (void)tt_istream_seek(stream, 0, 0, nullptr, true);
        out_undo.end();
        delete out;
        if (FAILED(hr)) return hr;
        committed = true;
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetMetadataQueryWriter(IWICMetadataQueryWriter_ **w) override
    {
        if (!tt::com_clear(w)) return E_INVALIDARG;
        return WINCODEC_ERR_UNSUPPORTEDOPERATION;
    }
};

class DdsEncoderTearoff final : public tt::Com<DdsEncoderTearoff, IWICDdsEncoder_> {
public:
    Encoder *enc;
    explicit DdsEncoderTearoff(Encoder *e) : enc(e) { e->AddRef(); }
    ~DdsEncoderTearoff() { enc->Release(); }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **o) override
    {
        GUID g{};
        if (!tt_com_qi_begin(tt_refiid_ptr(iid), o, &g)) return E_POINTER;
        if (g == IID_IWICDdsEncoder) { AddRef(); return tt_com_qi_publish_ref(o, this, this); }
        return enc->QueryInterface(g, o);
    }
    HRESULT WINAPI TT_NOSP SetParameters(WICDdsParameters *p) override
    {
        WICDdsParameters local{};
        if (!p || !tt_peek_copy(&local, p, sizeof(local))) return E_INVALIDARG;
        if (!enc->stream || !enc->frames.empty() || enc->committed) return WINCODEC_ERR_WRONGSTATE;
        if (!Encoder::dds_valid_params(local)) return WINCODEC_ERR_BADHEADER;
        enc->dds_params = local;
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetParameters(WICDdsParameters *p) override
    {
        if (!p) return E_INVALIDARG;
        if (!enc->stream) return WINCODEC_ERR_WRONGSTATE;
        return tt_poke_copy(p, &enc->dds_params, sizeof(*p)) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI CreateNewFrame(IWICBitmapFrameEncode_ **out, UINT *a, UINT *m, UINT *s) override
    {
        return enc->create_dds_frame(out, a, m, s);
    }
};

[[gnu::noinline, gnu::cold]] static HRESULT WINAPI encoder_qi_dds_cold(Encoder *self, void **o)
{
    if (!self->is_dds()) return E_NOINTERFACE;
    auto *et = new (std::nothrow) DdsEncoderTearoff(self);
    return tt::com_publish_owned(o, et, et);
}
HRESULT WINAPI TT_NOSP Encoder::QueryInterface(const GUID &iid, void **o)
{
    GUID g{};
    if (!tt_com_qi_begin(tt_refiid_ptr(iid), o, &g)) return E_POINTER;
    if (__builtin_expect(g == IID_IWICDdsEncoder, 0))
        return encoder_qi_dds_cold(this, o);
    return qi(g, o, { &IID_IWICBitmapEncoder });
}

HRESULT WINAPI FrameEncode::SetPixelFormat(GUID *fmt)
{
    GUID want{};
    if (!fmt || !tt_peek_copy(&want, fmt, sizeof(want)) || !tt_mem_writable(fmt, sizeof(*fmt))) return E_INVALIDARG;
    if (!f->initialized) return enc->is_dds() ? WINCODEC_ERR_NOTINITIALIZED : WINCODEC_ERR_WRONGSTATE;
    if (f->lines || f->committed) return WINCODEC_ERR_WRONGSTATE;
    const GUID *g = enc->is_dds()
        ? (enc->dds_params.AlphaMode == 2u ? &GUID_WICPixelFormat32bppPBGRA : &GUID_WICPixelFormat32bppBGRA)
        : kind()->negotiate(want, f->bag);
    if (!tt_poke_copy(fmt, g, sizeof(*fmt))) return E_INVALIDARG;
    f->pf = wic_pf_find(*g);
    return S_OK;
}

HRESULT WINAPI FrameEncode::SetThumbnail(IWICBitmapSource_ *s)
{
    if (!s) return E_INVALIDARG;
    if (!f->initialized || f->committed) return WINCODEC_ERR_WRONGSTATE;
    if (*enc->codec->container != GUID_ContainerFormatJpeg && *enc->codec->container != GUID_ContainerFormatTiff)
        return WINCODEC_ERR_UNSUPPORTEDOPERATION;
    SelfPin self_pin(static_cast<IWICBitmapFrameEncode_ *>(this));
    return wic_capture_thumb_bgr24(s, f->thumb);
}

FrameEncode::FrameEncode(Encoder *e, std::shared_ptr<EncFrame> fr) : enc(e), f(std::move(fr))
{
    e->AddRef();
}
bool FrameEncode::register_live()
{
    tt::SysvScopedLock l(g_wic_frame_encode_lock);
    auto &s = wic_live_frame_encodes();
    if (!tt::try_hash_insert_probe(s)) return false;
    s.insert(static_cast<const IWICBitmapFrameEncode_ *>(this));
    return true;
}
FrameEncode::~FrameEncode()
{
    {
        tt::SysvScopedLock l(g_wic_frame_encode_lock);
        wic_live_frame_encodes().erase(static_cast<const IWICBitmapFrameEncode_ *>(this));
    }
    enc->Release();
}
const EncKind *FrameEncode::kind() const { return enc->kind; }
HRESULT WINAPI FrameEncode::Initialize(IPropertyBag2_ *opts)
{
    if (f->initialized) return WINCODEC_ERR_WRONGSTATE;
    SelfPin self_pin(static_cast<IWICBitmapFrameEncode_ *>(this));
    if (opts) {
        if (!tt_probe_com_iface(opts, 4, true)) return E_INVALIDARG;
        double q = bag_num(opts, "ImageQuality", 0.9);
        if (!(q >= 0 && q <= 1)) return E_INVALIDARG;
        { tt::AppCall app; opts->AddRef(); }
        if (f->bag) { tt::AppCall app; f->bag->Release(); }
        f->bag = opts;
    }
    f->initialized = true;
    if (*enc->codec->container == GUID_ContainerFormatJpeg && f->meta_writers.empty()) {
        IWICMetadataWriter_ *app0 = nullptr;
        if (SUCCEEDED(wic_create_metadata_writer(&GUID_MetadataFormatApp0, nullptr, 0, &app0)) && app0) {
            if (!f->meta_writers.push_back(app0)) app0->Release();
        }
    }
    return S_OK;
}
HRESULT WINAPI FrameEncode::GetMetadataQueryWriter(IWICMetadataQueryWriter_ **w)
{
    if (!w) return E_INVALIDARG;
    if (!probe_out_ptr(w)) return E_INVALIDARG;
    if (!f->initialized && !kind()->meta_before_init) return WINCODEC_ERR_NOTINITIALIZED;
    if (!kind()->has_meta) return WINCODEC_ERR_UNSUPPORTEDOPERATION;
    if (!f->meta) {
        f->meta = wic_query_writer(*enc->codec->container);
        if (!f->meta) return E_OUTOFMEMORY;
    }
    f->meta->AddRef();
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(w), f->meta)) {
        f->meta->Release();
        return E_INVALIDARG;
    }
    return S_OK;
}

HRESULT WINAPI TT_NOSP FrameEncodeBlockWriter::QueryInterface(const GUID &iid, void **o) { return fe->QueryInterface(iid, o); }
ULONG WINAPI FrameEncodeBlockWriter::AddRef() { return fe->AddRef(); }
ULONG WINAPI FrameEncodeBlockWriter::Release() { return fe->Release(); }
HRESULT WINAPI TT_NOSP FrameEncodeBlockWriter::GetContainerFormat(GUID *g)
{
    return (g && tt_poke_copy(g, fe->enc->codec->container, sizeof(*g))) ? S_OK : E_INVALIDARG;
}
HRESULT WINAPI TT_NOSP FrameEncodeBlockWriter::GetCount(UINT *c)
{
    return tt::com_poke_u32_ms(c, (UINT)fe->f->meta_writers.size()) ? S_OK : E_INVALIDARG;
}
HRESULT WINAPI FrameEncodeBlockWriter::GetReaderByIndex(UINT i, IWICMetadataReader_ **r)
{
    if (!tt::com_clear(r)) return E_INVALIDARG;
    if (i >= fe->f->meta_writers.size()) return E_INVALIDARG;
    SelfPin self_pin(static_cast<IWICBitmapFrameEncode_ *>(fe));
    IWICMetadataWriter_ *w = fe->f->meta_writers[i];
    { tt::AppCall app; w->AddRef(); }
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(r), static_cast<IWICMetadataReader_ *>(w))) {
        tt::com_release_safe(w);
        return E_INVALIDARG;
    }
    return S_OK;
}
HRESULT WINAPI FrameEncodeBlockWriter::GetEnumerator(IEnumUnknown_ **e)
{
    if (!tt::com_clear(e)) return E_INVALIDARG;
    SelfPin self_pin(static_cast<IWICBitmapFrameEncode_ *>(fe));
    BlockWriterEnum *en = new (std::nothrow) BlockWriterEnum();
    if (!en) return E_OUTOFMEMORY;
    tt::UnwindUndo en_undo(en, [](void *p) { ((BlockWriterEnum *)p)->Release(); });
    if (fe->f->meta_writers.size() && !en->items.reserve(fe->f->meta_writers.size())) {
        en_undo.end();
        en->Release();
        return E_OUTOFMEMORY;
    }
    for (size_t i = 0; i < fe->f->meta_writers.size(); i++) {
        IWICMetadataWriter_ *w = fe->f->meta_writers[i];
        { tt::AppCall app; w->AddRef(); }
        if (!en->items.push_back(w)) {
            tt::com_release_safe(w);
            en_undo.end();
            en->Release();
            return E_OUTOFMEMORY;
        }
    }
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(e), static_cast<IEnumUnknown_ *>(en))) {
        en_undo.end();
        en->Release();
        return E_INVALIDARG;
    }
    en_undo.end();
    return S_OK;
}
static void drain_writers(void *p)
{
    auto *v = static_cast<FalliblePtrList<IWICMetadataWriter_> *>(p);
    if (!v) return;
    if (!tt_unwind_ending && !v->empty()) {
        tt::UnwindUndo retry(v, drain_writers);
        while (!v->empty()) {
            auto *w = v->back();
            v->pop_back();
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            if (w) tt::com_release_safe(w);
        }
        retry.end();
    }
    delete v;
}
HRESULT WINAPI FrameEncodeBlockWriter::InitializeFromBlockReader(IWICMetadataBlockReader_ *r)
{
    if (!tt_probe_com_slots(r, { 3, 4, 5 })) return E_INVALIDARG;
    SelfPin self_pin(static_cast<IWICBitmapFrameEncode_ *>(fe));
    UINT n = 0;
    HRESULT hr;
    { tt::AppCall app; hr = r->GetCount(&n); }
    if (FAILED(hr)) return hr;
    size_t writer_bytes = 0, est_bytes = 0;
    /* Each entry allocates an IWICMetadataWriter COM object (>64 B) plus its pointer slot in next. */
    if (n && (!tt::checked_mul((size_t)n, sizeof(IWICMetadataWriter_ *), &writer_bytes) ||
              !tt::checked_mul((size_t)n, sizeof(IWICMetadataWriter_ *) + 64u, &est_bytes) ||
              !tt::can_alloc_hw(est_bytes)))
        return E_OUTOFMEMORY;
    if (n > 1024u && !tt::try_alloc_probe(writer_bytes)) return E_OUTOFMEMORY;
    auto *next = new (std::nothrow) FalliblePtrList<IWICMetadataWriter_>();
    if (!next) return E_OUTOFMEMORY;
    tt::UnwindUndo next_undo(next, drain_writers);
    if (n && !next->reserve(std::min<UINT>(n, 256u))) {
        next_undo.end();
        delete next;
        return E_OUTOFMEMORY;
    }
    for (UINT i = 0; i < n; i++) {
        IWICMetadataReader_ *mr = nullptr;
        HRESULT rhr;
        { tt::AppCall app; rhr = r->GetReaderByIndex(i, &mr); }
        if (SUCCEEDED(rhr) && mr) {
            tt::UnwindUndo mr_undo(mr, [](void *p) { tt::com_release_safe((IWICMetadataReader_ *)p); });
            IWICMetadataWriter_ *mw = nullptr;
            HRESULT whr = wic_create_metadata_writer_from_reader(mr, nullptr, &mw);
            if (whr == E_OUTOFMEMORY) {
                if (mw) mw->Release();
                mr_undo.end();
                tt::com_release_safe(mr);
                next_undo.end();
                drain_writers(next);
                return E_OUTOFMEMORY;
            }
            if (SUCCEEDED(whr) && mw) {
                if (!next->push_back(mw)) {
                    mw->Release();
                    mr_undo.end();
                    tt::com_release_safe(mr);
                    next_undo.end();
                    drain_writers(next);
                    return E_OUTOFMEMORY;
                }
            }
            mr_undo.end();
            tt::com_release_safe(mr);
        }
    }
    fe->f->meta_writers.swap(*next);
    next_undo.end();
    drain_writers(next);
    return S_OK;
}
HRESULT WINAPI FrameEncodeBlockWriter::GetWriterByIndex(UINT i, IWICMetadataWriter_ **w)
{
    if (!tt::com_clear(w)) return E_INVALIDARG;
    if (i >= fe->f->meta_writers.size()) return E_INVALIDARG;
    SelfPin self_pin(static_cast<IWICBitmapFrameEncode_ *>(fe));
    IWICMetadataWriter_ *cur = fe->f->meta_writers[i];
    { tt::AppCall app; cur->AddRef(); }
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(w), cur)) {
        tt::com_release_safe(cur);
        return E_INVALIDARG;
    }
    return S_OK;
}
HRESULT WINAPI FrameEncodeBlockWriter::AddWriter(IWICMetadataWriter_ *w)
{
    if (!tt_probe_com_slots(w, { 3, 5, 6, 7, 9, 11 })) return E_INVALIDARG;
    SelfPin self_pin(static_cast<IWICBitmapFrameEncode_ *>(fe));
    if (fe->f->meta_writers.size() == SIZE_MAX) return E_OUTOFMEMORY;
    { tt::AppCall app; w->AddRef(); }
    if (!fe->f->meta_writers.push_back(w)) {
        tt::com_release_safe(w);
        return E_OUTOFMEMORY;
    }
    return S_OK;
}
HRESULT WINAPI FrameEncodeBlockWriter::SetWriterByIndex(UINT i, IWICMetadataWriter_ *w)
{
    if (!tt_probe_com_slots(w, { 3, 5, 6, 7, 9, 11 }) || i >= fe->f->meta_writers.size()) return E_INVALIDARG;
    SelfPin self_pin(static_cast<IWICBitmapFrameEncode_ *>(fe));
    { tt::AppCall app; w->AddRef(); }
    if (i >= fe->f->meta_writers.size()) { tt::com_release_safe(w); return E_INVALIDARG; }
    IWICMetadataWriter_ *old = fe->f->meta_writers[i];
    fe->f->meta_writers[i] = w;
    tt::com_release_safe(old);
    return S_OK;
}
HRESULT WINAPI FrameEncodeBlockWriter::RemoveWriterByIndex(UINT i)
{
    if (i >= fe->f->meta_writers.size()) return E_INVALIDARG;
    SelfPin self_pin(static_cast<IWICBitmapFrameEncode_ *>(fe));
    IWICMetadataWriter_ *old = fe->f->meta_writers[i];
    fe->f->meta_writers.erase_at(i);
    tt::com_release_safe(old);
    return S_OK;
}

/* ---- PNG encoder ---- */
static const wic_bag_prop png_props[] = { { "InterlaceOption", VT_BOOL, 0 }, { "FilterOption", VT_UI1, 0 } };
static const GUID *png_negotiate(const GUID &g, IPropertyBag2_ *)
{
    static const GUID *const direct[] = { &GUID_WICPixelFormatBlackWhite, &GUID_WICPixelFormat2bppGray, &GUID_WICPixelFormat4bppGray,
        &GUID_WICPixelFormat8bppGray, &GUID_WICPixelFormat16bppGray, &GUID_WICPixelFormat24bppBGR, &GUID_WICPixelFormat48bppRGB,
        &GUID_WICPixelFormat32bppBGRA, &GUID_WICPixelFormat64bppRGBA, &GUID_WICPixelFormat1bppIndexed, &GUID_WICPixelFormat2bppIndexed,
        &GUID_WICPixelFormat4bppIndexed, &GUID_WICPixelFormat8bppIndexed };
    for (const GUID *d : direct) if (*d == g) return d;
    const wic_pf *pf = wic_pf_find(g);
    if (pf && (pf->flags & PF_GRAY)) return pf->bpp > 8 && pf->num == NUM_UINT ? &GUID_WICPixelFormat16bppGray : &GUID_WICPixelFormat8bppGray;
    if (pf && pf->bpp > 32 && (pf->flags & PF_ALPHA)) return &GUID_WICPixelFormat64bppRGBA;
    if (pf && pf->bpp > 32) return &GUID_WICPixelFormat48bppRGB;
    if (pf && !(pf->flags & PF_ALPHA)) return &GUID_WICPixelFormat24bppBGR;
    return &GUID_WICPixelFormat32bppBGRA;
}
struct png_io { tt::TryBuf *out; volatile bool oom; };
static void png_write_vec(png_structp png, png_bytep d, png_size_t n)
{
    png_io *io = (png_io *)png_get_io_ptr(png);
    if (!io->out->append(d, n)) { io->oom = true; png_error(png, "oom"); }
}
static void png_flush_nop(png_structp) {}
struct png_job {
    tt::TryBuf *out; UINT w, h; int depth, ct, interlace, filter; bool bgr, swap;
    png_bytep *rows; png_color *plte; int nplte; BYTE *trns; int ntrns; png_text *texts; int ntexts; png_uint_32 ppmx, ppmy;
    int srgb_intent; png_fixed_point gamma_fixed;
    const BYTE *icc; png_uint_32 icc_len;
};
/* libpng's longjmp lands here: no C++ objects with destructors live in this frame */
__attribute__((noinline)) static HRESULT png_write_job(const png_job *j)
{
    png_io io = { j->out, false };
    png_structp png = png_create_write_struct(PNG_LIBPNG_VER_STRING, nullptr, png_err_cb, png_warn_cb);
    if (!png) return E_OUTOFMEMORY;
    png_infop info = png_create_info_struct(png);
    if (!info) { png_destroy_write_struct(&png, nullptr); return E_OUTOFMEMORY; }
    if (setjmp(png_jmpbuf(png))) { png_destroy_write_struct(&png, &info); return io.oom ? E_OUTOFMEMORY : WINCODEC_ERR_STREAMWRITE; }
    png_set_write_fn(png, &io, png_write_vec, png_flush_nop);
    png_set_IHDR(png, info, j->w, j->h, j->depth, j->ct, j->interlace, PNG_COMPRESSION_TYPE_DEFAULT, PNG_FILTER_TYPE_DEFAULT);
    if (j->icc && j->icc_len)
        png_set_iCCP(png, info, "ICC Profile", PNG_COMPRESSION_TYPE_BASE, j->icc, j->icc_len);
    else
        png_set_sRGB(png, info, j->srgb_intent);
    png_set_gAMA_fixed(png, info, j->gamma_fixed);
    if (j->nplte) png_set_PLTE(png, info, j->plte, j->nplte);
    if (j->ntrns) png_set_tRNS(png, info, j->trns, j->ntrns, nullptr);
    png_set_pHYs(png, info, j->ppmx, j->ppmy, PNG_RESOLUTION_METER);
    if (j->ntexts) png_set_text(png, info, j->texts, j->ntexts);
    static const int filters[] = { 0, PNG_FILTER_NONE, PNG_FILTER_SUB, PNG_FILTER_UP, PNG_FILTER_AVG, PNG_FILTER_PAETH, PNG_ALL_FILTERS };
    if (j->filter > 0 && j->filter <= 6) png_set_filter(png, 0, filters[j->filter]);
    png_write_info(png, info);
    if (j->bgr) png_set_bgr(png);
    if (j->swap) png_set_swap(png);
    if (j->interlace) png_set_interlace_handling(png);
    png_write_image(png, j->rows);
    png_write_end(png, info);
    png_destroy_write_struct(&png, &info);
    return S_OK;
}
static inline uint32_t dpi_scale_u32(double d, double factor)
{
    if (!isfinite(d) || d <= 0.0) d = 96.0;
    double scaled = d * factor + 0.5;
    if (!isfinite(scaled) || scaled <= 0.0) return 0;
    if (scaled >= (double)UINT32_MAX) return UINT32_MAX;
    return (uint32_t)scaled;
}
static HRESULT png_write(tt::TryBuf &out, EncFrame &f)
{
    /* PNG spec (ISO 15948): IHDR width/height are 31-bit (PNG_UINT_31_MAX) */
    if (f.w > 0x7fffffffu || f.h > 0x7fffffffu) return WINCODEC_ERR_IMAGESIZEOUTOFRANGE;
    int ct, depth; bool bgr = false, swap = false;
    const GUID &g = *f.pf->guid;
    if (g == GUID_WICPixelFormat24bppBGR) { ct = PNG_COLOR_TYPE_RGB; depth = 8; bgr = true; }
    else if (g == GUID_WICPixelFormat32bppBGRA) { ct = PNG_COLOR_TYPE_RGBA; depth = 8; bgr = true; }
    else if (g == GUID_WICPixelFormat48bppRGB) { ct = PNG_COLOR_TYPE_RGB; depth = 16; swap = true; }
    else if (g == GUID_WICPixelFormat64bppRGBA) { ct = PNG_COLOR_TYPE_RGBA; depth = 16; swap = true; }
    else if (f.pf->flags & PF_INDEXED) { ct = PNG_COLOR_TYPE_PALETTE; depth = f.pf->bpp; }
    else { ct = PNG_COLOR_TYPE_GRAY; depth = f.pf->bpp; swap = depth == 16; }
    size_t rows_bytes = 0;
    wic_buf rows_buf;
    if (!tt::checked_mul((size_t)f.h, sizeof(png_bytep), &rows_bytes) || !rows_buf.alloc(rows_bytes))
        return E_OUTOFMEMORY;
    png_bytep *rows = (png_bytep *)(void *)rows_buf.p;
    for (UINT y = 0; y < f.h; y++) rows[y] = f.px.p + (size_t)y * f.stride;
    std::vector<png_color> plte; std::vector<BYTE> trns;
    std::vector<png_text> texts; std::vector<std::string> strs;
    int srgb_intent = PNG_sRGB_INTENT_PERCEPTUAL;
    png_fixed_point gamma_fixed = 45455;
    if (f.meta) {
        std::vector<std::pair<std::u16string, PROPVARIANT>> items;
        wic_query_writer_items(f.meta, items);
        auto ieq16 = [](const std::u16string &a, const char16_t *b) {
            size_t i = 0;
            for (; i < a.size() && b[i]; i++) {
                char16_t x = a[i], y = b[i];
                if (x >= u'A' && x <= u'Z') x += 32;
                if (y >= u'A' && y <= u'Z') y += 32;
                if (x != y) return false;
            }
            return i == a.size() && b[i] == 0;
        };
        for (auto &it : items) {
            const std::u16string &n = it.first;
            std::u16string pre = u"/tEXt/{str=";
            if (n.size() > pre.size() + 1 && n.compare(0, pre.size(), pre) == 0 && n.back() == u'}' && it.second.vt == VT_LPSTR && it.second.pwszVal != nullptr) {
                std::string key; for (size_t k = pre.size(); k + 1 < n.size(); k++) key += (char)n[k];
                strs.push_back(key); strs.push_back((const char *)it.second.pwszVal);
            } else if (ieq16(n, u"/sRGB/RenderingIntent") && it.second.vt == VT_UI1) {
                srgb_intent = (int)(it.second.uhVal & 0xffu);
            } else if (ieq16(n, u"/gAMA/ImageGamma") && it.second.vt == VT_UI4) {
                gamma_fixed = (png_fixed_point)(uint32_t)it.second.uhVal;
            }
            wic_pv_clear(&it.second);
        }
        for (size_t k = 0; k + 1 < strs.size(); k += 2) {
            png_text t; memset(&t, 0, sizeof t);
            t.compression = PNG_TEXT_COMPRESSION_NONE; t.key = (png_charp)strs[k].c_str(); t.text = (png_charp)strs[k + 1].c_str();
            texts.push_back(t);
        }
    }
    if (ct == PNG_COLOR_TYPE_PALETTE) {
        bool any_alpha = false;
        size_t max_plte = std::min(f.pal.size(), (size_t)(1u << depth));
        for (size_t i = 0; i < max_plte; i++) { WICColor c = f.pal[i]; plte.push_back({ (BYTE)(c >> 16), (BYTE)(c >> 8), (BYTE)c }); trns.push_back((BYTE)(c >> 24)); any_alpha |= (c >> 24) != 255; }
        if (!any_alpha) trns.clear();
        while (!trns.empty() && trns.back() == 255) trns.pop_back();
    }
    int interlace = bag_num(f.bag, "InterlaceOption", 0) ? PNG_INTERLACE_ADAM7 : PNG_INTERLACE_NONE;
    double fd = bag_num(f.bag, "FilterOption", 0);
    int filter = (isfinite(fd) && fd >= 0.0 && fd <= 255.0) ? (int)fd : 0;
    png_job job = { &out, f.w, f.h, depth, ct, interlace, filter, bgr, swap, rows, plte.data(), (int)plte.size(), trns.data(), (int)trns.size(),
                    texts.data(), (int)texts.size(), (png_uint_32)dpi_scale_u32(f.dx, 1.0 / 0.0254), (png_uint_32)dpi_scale_u32(f.dy, 1.0 / 0.0254),
                    srgb_intent, gamma_fixed,
                    f.icc_profile.empty() ? nullptr : f.icc_profile.data(),
                    f.icc_profile.size() <= UINT32_MAX ? (png_uint_32)f.icc_profile.size() : 0u };
    return png_write_job(&job);
}
static const EncKind png_kind = { png_props, 2, true, png_negotiate, png_write };

/* ---- BMP encoder ---- */
static const wic_bag_prop bmp_props[] = { { "EnableV5Header32bppBGRA", VT_BOOL, 0 } };
static const GUID *bmp_negotiate(const GUID &g, IPropertyBag2_ *bag)
{
    (void)bag;
    static const GUID *const direct[] = { &GUID_WICPixelFormat1bppIndexed, &GUID_WICPixelFormat4bppIndexed, &GUID_WICPixelFormat8bppIndexed,
        &GUID_WICPixelFormat16bppBGR555, &GUID_WICPixelFormat16bppBGR565, &GUID_WICPixelFormat24bppBGR, &GUID_WICPixelFormat32bppBGR,
        &GUID_WICPixelFormat32bppBGRA, &GUID_WICPixelFormat32bppPBGRA };
    for (const GUID *d : direct) if (*d == g) return d;
    if (g == GUID_WICPixelFormatBlackWhite) return &GUID_WICPixelFormat1bppIndexed;
    if (g == GUID_WICPixelFormat2bppIndexed) return &GUID_WICPixelFormat4bppIndexed;
    if (g == GUID_WICPixelFormat8bppGray) return &GUID_WICPixelFormat8bppIndexed;   /* Win11 26100 */
    const wic_pf *pf = wic_pf_find(g);
    return pf && (pf->flags & PF_ALPHA) ? &GUID_WICPixelFormat32bppBGR : &GUID_WICPixelFormat24bppBGR;
}
static inline bool put8(tt::TryBuf &v, BYTE b) { return v.append(&b, 1); }
static inline bool put16(tt::TryBuf &v, uint16_t x) { BYTE b[2] = { (BYTE)x, (BYTE)(x >> 8) }; return v.append(b, 2); }
static inline bool put32(tt::TryBuf &v, uint32_t x) { BYTE b[4] = { (BYTE)x, (BYTE)(x >> 8), (BYTE)(x >> 16), (BYTE)(x >> 24) }; return v.append(b, 4); }
static HRESULT bmp_write(tt::TryBuf &out, EncFrame &f)
{
    UINT bpp = f.pf->bpp;
    bool v5 = (*f.pf->guid == GUID_WICPixelFormat32bppBGRA || *f.pf->guid == GUID_WICPixelFormat32bppPBGRA) &&
              bag_num(f.bag, "EnableV5Header32bppBGRA", 0) != 0;
    bool bf = *f.pf->guid == GUID_WICPixelFormat16bppBGR565;
    UINT ncol = (f.pf->flags & PF_INDEXED) ? std::min<UINT>((UINT)f.pal.size(), 256u) : 0;
    UINT hsize = v5 ? 124 : 40, extra = bf ? 12 : 0;
    /* 64-bit: w * bpp passes 2^32 for wide frames (bug: the stride wrapped, the sizes in the headers were wrong and Commit
     * reported success); biWidth is a LONG */
    uint64_t rstride = 0, img_bytes = 0;
    uint64_t off = 14 + hsize + extra + ncol * 4;
    if (f.w > 0x7fffffffu || !tt_dib_size(f.w, f.h, bpp, &rstride, &img_bytes, 0xffffffffull - off))
        return WINCODEC_ERR_IMAGESIZEOUTOFRANGE;
    uint64_t total = off + img_bytes;
    if (total > SIZE_MAX) return E_OUTOFMEMORY;
    bool ok = out.append("BM", 2) && put32(out, (uint32_t)total) && put32(out, 0) && put32(out, (uint32_t)off) &&
              put32(out, hsize) && put32(out, f.w) && put32(out, f.h) && put16(out, 1) && put16(out, (uint16_t)bpp) &&
              put32(out, v5 || bf ? 3 : 0) && put32(out, (uint32_t)(rstride * f.h)) &&
              put32(out, dpi_scale_u32(f.dx, 1.0 / 0.0254)) && put32(out, dpi_scale_u32(f.dy, 1.0 / 0.0254)) &&
              put32(out, ncol) && put32(out, ncol);
    if (ok && v5) {
        ok = put32(out, 0xff0000) && put32(out, 0xff00) && put32(out, 0xff) && put32(out, 0xff000000u) &&
             put32(out, 0x73524742);   /* LCS_sRGB */
        for (int i = 0; ok && i < 12; i++) ok = put32(out, 0);   /* endpoints, gamma */
        ok = ok && put32(out, 4 /* LCS_GM_IMAGES */) && put32(out, 0) && put32(out, 0) && put32(out, 0);
    }
    if (ok && bf) ok = put32(out, 0xf800) && put32(out, 0x7e0) && put32(out, 0x1f);
    for (UINT i = 0; ok && i < ncol; i++) ok = put32(out, f.pal[i] & 0xffffff);
    if (!ok) return E_OUTOFMEMORY;
    UINT rb = wic_row_bytes(bpp, f.w);
    static const BYTE zeros[4] = {};
    for (UINT y = 0; y < f.h; y++) {
        const BYTE *r = f.px.p + (size_t)(f.h - 1 - y) * f.stride;
        if (!out.append(r, rb) || (rstride > rb && !out.append(zeros, (size_t)(rstride - rb))))
            return E_OUTOFMEMORY;
    }
    return S_OK;
}
static const EncKind bmp_kind = { bmp_props, 1, false, bmp_negotiate, bmp_write };

/* ---- JPEG encoder ---- */
static const wic_bag_prop jpeg_props[] = {
    { "ImageQuality", VT_R4, 0.9, true }, { "BitmapTransform", VT_UI1, 0 },
    { "Luminance", (USHORT)(VT_I4 | VT_ARRAY), 0, true }, { "Chrominance", (USHORT)(VT_I4 | VT_ARRAY), 0, true },
    { "JpegYCrCbSubsampling", VT_UI1, 0 }, { "SuppressApp0", VT_BOOL, 0 }
};
static const GUID *jpeg_negotiate(const GUID &g, IPropertyBag2_ *)
{
    if (g == GUID_WICPixelFormat8bppGray || g == GUID_WICPixelFormat24bppBGR || g == GUID_WICPixelFormat32bppCMYK) {
        if (g == GUID_WICPixelFormat8bppGray) return &GUID_WICPixelFormat8bppGray;
        if (g == GUID_WICPixelFormat32bppCMYK) return &GUID_WICPixelFormat32bppCMYK;
        return &GUID_WICPixelFormat24bppBGR;
    }
    const wic_pf *pf = wic_pf_find(g);
    if (pf && (pf->flags & PF_GRAY)) return &GUID_WICPixelFormat8bppGray;
    return &GUID_WICPixelFormat24bppBGR;
}
static HRESULT jpeg_write(tt::TryBuf &out, EncFrame &f)
{
    if (!tj_load()) return WINCODEC_ERR_COMPONENTNOTFOUND;
    int pf = *f.pf->guid == GUID_WICPixelFormat8bppGray ? TJPF_GRAY : *f.pf->guid == GUID_WICPixelFormat32bppCMYK ? TJPF_CMYK : TJPF_BGR;
    double qd = bag_num(f.bag, "ImageQuality", 0.9) * 100.0 + 0.5;
    int q = !(qd > 1.0) ? 1 : qd >= 100.0 ? 100 : (int)qd;
    int sub = TJSAMP_420;
    double sd = bag_num(f.bag, "JpegYCrCbSubsampling", 0);
    switch ((isfinite(sd) && sd >= 0.0 && sd <= 255.0) ? (int)sd : 0) { case 2: sub = TJSAMP_422; break; case 3: sub = TJSAMP_444; break; case 4: sub = TJSAMP_440; break; }
    if (pf == TJPF_GRAY) sub = TJSAMP_GRAY;
    void *h = tj.initc();
    if (!h) return E_OUTOFMEMORY;
    unsigned char *buf = nullptr; unsigned long len = 0;
    int r = tj.compress2(h, f.px.p, (int)f.w, (int)f.stride, (int)f.h, pf, &buf, &len, sub, q, 0);
    tj.destroy(h);
    if (r) { if (buf) tj.tjfree(buf); return WINCODEC_ERR_STREAMWRITE; }
    /* JFIF density: TurboJPEG writes an aspect ratio, Windows the resolution in dpi */
    if (len > 20 && buf[2] == 0xff && buf[3] == 0xe0 && !memcmp(buf + 6, "JFIF\0", 5)) {
        double dx = f.dx + 0.5, dy = f.dy + 0.5;
        uint16_t x = !(dx > 1.0) ? 1u : dx >= 65535.0 ? 65535u : (uint16_t)dx;
        uint16_t y = !(dy > 1.0) ? 1u : dy >= 65535.0 ? 65535u : (uint16_t)dy;
        buf[13] = 1; buf[14] = (BYTE)(x >> 8); buf[15] = (BYTE)x; buf[16] = (BYTE)(y >> 8); buf[17] = (BYTE)y;
    }
    /* Find insertion point right after SOI (+ APP0 if present) for APP1 thumbnail and APP2 ICC_PROFILE */
    size_t ins = 2;
    if (len >= 6 && buf[2] == 0xff && buf[3] == 0xe0) {
        size_t a0 = be16(buf + 4);
        if (a0 >= 2 && 4 + a0 <= len) ins = 4 + a0;
    }
    bool ok = out.append(buf, ins);
    /* Embed EXIF APP1 IFD1 JPEG thumbnail if set */
    if (ok && f.thumb.bgr.p && f.thumb.w && f.thumb.h) {
        void *th = tj.initc();
        if (th) {
            unsigned char *tbuf = nullptr; unsigned long tlen = 0;
            int tr = tj.compress2(th, f.thumb.bgr.p, (int)f.thumb.w, (int)f.thumb.stride, (int)f.thumb.h, TJPF_BGR, &tbuf, &tlen, TJSAMP_420, 80, 0);
            tj.destroy(th);
            if (!tr && tbuf && tlen > 0 && tlen <= 0xFFFFu - 64u) {
                /* Exif\0\0 + TIFF II* (8) + IFD0 (2+4=6, at 8) + IFD1 (2+3*12+4=42, at 14) + thumb JPEG at 56 */
                size_t tiff_len = 56 + tlen;
                size_t seg_len = 2 + 6 + tiff_len;
                if (seg_len <= 0xFFFF) {
                    BYTE ah[66];
                    ah[0] = 0xff; ah[1] = 0xe1;
                    ah[2] = (BYTE)(seg_len >> 8); ah[3] = (BYTE)seg_len;
                    memcpy(ah + 4, "Exif\0\0", 6);
                    BYTE *t = ah + 10;
                    t[0] = 'I'; t[1] = 'I'; t[2] = 42; t[3] = 0;
                    t[4] = 8; t[5] = 0; t[6] = 0; t[7] = 0;       /* IFD0 offset = 8 */
                    t[8] = 0; t[9] = 0;                            /* IFD0 count = 0 */
                    t[10] = 14; t[11] = 0; t[12] = 0; t[13] = 0;   /* IFD1 offset = 14 */
                    t[14] = 3; t[15] = 0;                          /* IFD1 count = 3 */
                    auto put_ent = [&](size_t o, uint16_t tag, uint16_t ty, uint32_t cnt, uint32_t val) {
                        t[o + 0] = (BYTE)tag; t[o + 1] = (BYTE)(tag >> 8);
                        t[o + 2] = (BYTE)ty;  t[o + 3] = (BYTE)(ty >> 8);
                        t[o + 4] = (BYTE)cnt; t[o + 5] = (BYTE)(cnt >> 8); t[o + 6] = (BYTE)(cnt >> 16); t[o + 7] = (BYTE)(cnt >> 24);
                        t[o + 8] = (BYTE)val; t[o + 9] = (BYTE)(val >> 8); t[o + 10] = (BYTE)(val >> 16); t[o + 11] = (BYTE)(val >> 24);
                    };
                    put_ent(16, 259, 3, 1, 6);                     /* Compression = JPEG */
                    put_ent(28, 513, 4, 1, 56);                    /* JPEGInterchangeFormat */
                    put_ent(40, 514, 4, 1, (uint32_t)tlen);        /* JPEGInterchangeFormatLength */
                    t[52] = 0; t[53] = 0; t[54] = 0; t[55] = 0;    /* next IFD = 0 */
                    ok = out.append(ah, 10 + 56) && out.append(tbuf, tlen);
                }
            }
            if (tbuf) tj.tjfree(tbuf);
        }
    }
    /* Embed APP2 ICC_PROFILE chunks if set */
    if (ok && !f.icc_profile.empty()) {
        constexpr size_t MAX_CHUNK = 65519;
        size_t nchunks = (f.icc_profile.size() + MAX_CHUNK - 1) / MAX_CHUNK;
        if (nchunks <= 255) {
            for (size_t ci = 0; ok && ci < nchunks; ci++) {
                size_t off = ci * MAX_CHUNK;
                size_t clen = std::min(MAX_CHUNK, f.icc_profile.size() - off);
                uint16_t seg_len = (uint16_t)(2 + 12 + 2 + clen);
                BYTE hdr[18] = { 0xff, 0xe2, (BYTE)(seg_len >> 8), (BYTE)seg_len,
                                 'I', 'C', 'C', '_', 'P', 'R', 'O', 'F', 'I', 'L', 'E', 0,
                                 (BYTE)(ci + 1), (BYTE)nchunks };
                ok = out.append(hdr, sizeof hdr) && out.append(f.icc_profile.data() + off, clen);
            }
        }
    }
    if (ok) ok = out.append(buf + ins, len - ins);
    tj.tjfree(buf);
    return ok ? S_OK : E_OUTOFMEMORY;
}
static const EncKind jpeg_kind = { jpeg_props, 6, true, jpeg_negotiate, jpeg_write };

/* ---- GIF encoder (GIF89a with clear-code LZW) ---- */
static const GUID *gif_negotiate(const GUID &, IPropertyBag2_ *) { return &GUID_WICPixelFormat8bppIndexed; }
static bool gif_lzw_encode(tt::TryBuf &out, const BYTE *px, UINT w, UINT h, UINT stride)
{
    const int min_code = 8;
    const uint32_t clear_code = 256, eoi_code = 257;
    if (!put8(out, (BYTE)min_code)) return false;
    BYTE sub[256];
    size_t sub_n = 0;
    uint32_t bitbuf = 0;
    int bitcnt = 0;
    bool ok = true;
    auto flush_sub = [&]() {
        if (!sub_n || !ok) return;
        if (!put8(out, (BYTE)sub_n) || !out.append(sub, sub_n)) { ok = false; return; }
        sub_n = 0;
    };
    auto emit9 = [&](uint32_t code) {
        if (!ok) return;
        bitbuf |= (code & 0x1ffu) << bitcnt;
        bitcnt += 9;
        while (bitcnt >= 8) {
            sub[sub_n++] = (BYTE)(bitbuf & 0xffu);
            bitbuf >>= 8;
            bitcnt -= 8;
            if (sub_n == 255) flush_sub();
        }
    };
    emit9(clear_code);
    int run = 0;
    for (UINT y = 0; ok && y < h; y++) {
        const BYTE *row = px + (size_t)y * stride;
        for (UINT x = 0; ok && x < w; x++) {
            emit9(row[x]);
            if (++run == 252) { emit9(clear_code); run = 0; }
        }
    }
    emit9(eoi_code);
    if (ok && bitcnt > 0) sub[sub_n++] = (BYTE)(bitbuf & 0xffu);
    flush_sub();
    return ok && put8(out, 0);   /* block terminator */
}
static HRESULT gif_write_multi(tt::TryBuf &out, const std::vector<std::shared_ptr<EncFrame>> &frames, const std::vector<WICColor> &global_pal)
{
    if (frames.empty()) return WINCODEC_ERR_FRAMEMISSING;
    const EncFrame &f0 = *frames[0];
    if (f0.w > 0xffff || f0.h > 0xffff) return WINCODEC_ERR_IMAGESIZEOUTOFRANGE;
    const std::vector<WICColor> &gpal = !global_pal.empty() ? global_pal : f0.pal;
    if (!out.append("GIF89a", 6) || !put16(out, (uint16_t)f0.w) || !put16(out, (uint16_t)f0.h) ||
        !put8(out, 0xf7) || !put8(out, 0) || !put8(out, 0))
        return E_OUTOFMEMORY;
    BYTE ct[256 * 3];
    for (UINT i = 0; i < 256; i++) {
        WICColor c = i < gpal.size() ? gpal[i] : (0xff000000u | (i << 16) | (i << 8) | i);
        ct[i * 3 + 0] = (BYTE)(c >> 16);
        ct[i * 3 + 1] = (BYTE)(c >> 8);
        ct[i * 3 + 2] = (BYTE)c;
    }
    if (!out.append(ct, sizeof(ct))) return E_OUTOFMEMORY;
    for (size_t fi = 0; fi < frames.size(); fi++) {
        const EncFrame &fr = *frames[fi];
        if (fr.w > 0xffff || fr.h > 0xffff) return WINCODEC_ERR_IMAGESIZEOUTOFRANGE;
        bool use_lct = !fr.pal.empty() && fr.pal != gpal;
        if (!put8(out, 0x2c) || !put16(out, 0) || !put16(out, 0) ||
            !put16(out, (uint16_t)fr.w) || !put16(out, (uint16_t)fr.h) || !put8(out, use_lct ? 0x87 : 0x00))
            return E_OUTOFMEMORY;
        if (use_lct) {
            for (UINT i = 0; i < 256; i++) {
                WICColor c = i < fr.pal.size() ? fr.pal[i] : 0xff000000u;
                ct[i * 3 + 0] = (BYTE)(c >> 16);
                ct[i * 3 + 1] = (BYTE)(c >> 8);
                ct[i * 3 + 2] = (BYTE)c;
            }
            if (!out.append(ct, sizeof(ct))) return E_OUTOFMEMORY;
        }
        if (!gif_lzw_encode(out, fr.px.p, fr.w, fr.h, fr.stride)) return E_OUTOFMEMORY;
    }
    return put8(out, 0x3b) ? S_OK : E_OUTOFMEMORY;   /* GIF trailer */
}
static const EncKind gif_kind = { nullptr, 0, true, gif_negotiate, nullptr, gif_write_multi };

/* ---- TIFF encoder (uncompressed little-endian multi-frame TIFF) ---- */
static const wic_bag_prop tiff_props[] = { { "TiffCompressionMethod", VT_UI1, 0 }, { "CompressionQuality", VT_R4, 0.0, true } };
static const GUID *tiff_negotiate(const GUID &g, IPropertyBag2_ *)
{
    static const GUID *const direct[] = {
        &GUID_WICPixelFormatBlackWhite, &GUID_WICPixelFormat4bppGray, &GUID_WICPixelFormat8bppGray, &GUID_WICPixelFormat16bppGray,
        &GUID_WICPixelFormat1bppIndexed, &GUID_WICPixelFormat4bppIndexed, &GUID_WICPixelFormat8bppIndexed,
        &GUID_WICPixelFormat24bppBGR, &GUID_WICPixelFormat32bppBGRA, &GUID_WICPixelFormat32bppPBGRA,
        &GUID_WICPixelFormat48bppRGB, &GUID_WICPixelFormat64bppRGBA, &GUID_WICPixelFormat64bppPRGBA, &GUID_WICPixelFormat32bppCMYK
    };
    for (const GUID *d : direct) if (*d == g) return d;
    if (g == GUID_WICPixelFormatBlackWhite) return &GUID_WICPixelFormat1bppIndexed;
    if (g == GUID_WICPixelFormat2bppIndexed) return &GUID_WICPixelFormat4bppIndexed;
    if (g == GUID_WICPixelFormat32bppBGR) return &GUID_WICPixelFormat24bppBGR;
    const wic_pf *pf = wic_pf_find(g);
    return pf && (pf->flags & PF_ALPHA) ? &GUID_WICPixelFormat32bppBGRA : &GUID_WICPixelFormat24bppBGR;
}
static HRESULT tiff_write_multi(tt::TryBuf &out, const std::vector<std::shared_ptr<EncFrame>> &frames, const std::vector<WICColor> &)
{
    if (frames.empty()) return WINCODEC_ERR_FRAMEMISSING;
    auto patch32 = [&](size_t off, uint32_t v) {
        BYTE *p = (BYTE *)const_cast<char *>(out.data()) + off;
        p[0] = (BYTE)v; p[1] = (BYTE)(v >> 8);
        p[2] = (BYTE)(v >> 16); p[3] = (BYTE)(v >> 24);
    };
    const BYTE hdr[4] = { 'I', 'I', 42, 0 };
    if (!out.append(hdr, 4)) return E_OUTOFMEMORY;
    size_t prev_next_off = out.size();
    if (!put32(out, 0)) return E_OUTOFMEMORY;
    for (const auto &fp : frames) {
        const EncFrame &f = *fp;
        const GUID &g = *f.pf->guid;
        uint16_t bps = 8, spp = 1, photo = 1, extra = 0;
        bool has_extra = false, swap_bgr = false, has_cmap = false;
        if (g == GUID_WICPixelFormatBlackWhite) { bps = 1; spp = 1; photo = 1; }
        else if (g == GUID_WICPixelFormat4bppGray) { bps = 4; spp = 1; photo = 1; }
        else if (g == GUID_WICPixelFormat8bppGray) { bps = 8; spp = 1; photo = 1; }
        else if (g == GUID_WICPixelFormat16bppGray) { bps = 16; spp = 1; photo = 1; }
        else if (g == GUID_WICPixelFormat1bppIndexed) { bps = 1; spp = 1; photo = 3; has_cmap = true; }
        else if (g == GUID_WICPixelFormat4bppIndexed) { bps = 4; spp = 1; photo = 3; has_cmap = true; }
        else if (g == GUID_WICPixelFormat8bppIndexed) { bps = 8; spp = 1; photo = 3; has_cmap = true; }
        else if (g == GUID_WICPixelFormat24bppBGR) { bps = 8; spp = 3; photo = 2; swap_bgr = true; }
        else if (g == GUID_WICPixelFormat32bppBGRA) { bps = 8; spp = 4; photo = 2; swap_bgr = true; has_extra = true; extra = 2; }
        else if (g == GUID_WICPixelFormat32bppPBGRA) { bps = 8; spp = 4; photo = 2; swap_bgr = true; has_extra = true; extra = 1; }
        else if (g == GUID_WICPixelFormat48bppRGB) { bps = 16; spp = 3; photo = 2; }
        else if (g == GUID_WICPixelFormat64bppRGBA) { bps = 16; spp = 4; photo = 2; has_extra = true; extra = 2; }
        else if (g == GUID_WICPixelFormat64bppPRGBA) { bps = 16; spp = 4; photo = 2; has_extra = true; extra = 1; }
        else if (g == GUID_WICPixelFormat32bppCMYK) { bps = 8; spp = 4; photo = 5; }
        else return WINCODEC_ERR_UNSUPPORTEDPIXELFORMAT;

        uint64_t rb64 = ((uint64_t)f.w * f.pf->bpp + 7ull) / 8ull;
        uint64_t strip_bytes64 = 0, need_bytes = 0;
        if (__builtin_mul_overflow(rb64, (uint64_t)f.h, &strip_bytes64) || strip_bytes64 > 0xffffffffull ||
            __builtin_add_overflow((uint64_t)out.size(), strip_bytes64, &need_bytes) ||
            need_bytes > 0xffffffffull - 4096ull || need_bytes > SIZE_MAX)
            return WINCODEC_ERR_IMAGESIZEOUTOFRANGE;
        size_t rb = (size_t)rb64;
        uint32_t strip_off = (uint32_t)out.size();
        uint32_t strip_bytes = (uint32_t)strip_bytes64;
        if (swap_bgr) {
            BYTE chunk[2048];
            UINT per = spp == 3 ? (UINT)(sizeof(chunk) / 3) : (UINT)(sizeof(chunk) / 4);
            for (UINT y = 0; y < f.h; y++) {
                const BYTE *r = f.px.p + (size_t)y * f.stride;
                for (UINT x0 = 0; x0 < f.w; ) {
                    UINT n = std::min(per, f.w - x0);
                    if (spp == 3) {
                        for (UINT i = 0; i < n; i++) {
                            const BYTE *p = r + (size_t)(x0 + i) * 3u;
                            chunk[i * 3u + 0] = p[2]; chunk[i * 3u + 1] = p[1]; chunk[i * 3u + 2] = p[0];
                        }
                        if (!out.append(chunk, (size_t)n * 3u)) return E_OUTOFMEMORY;
                    } else {
                        for (UINT i = 0; i < n; i++) {
                            const BYTE *p = r + (size_t)(x0 + i) * 4u;
                            chunk[i * 4u + 0] = p[2]; chunk[i * 4u + 1] = p[1]; chunk[i * 4u + 2] = p[0]; chunk[i * 4u + 3] = p[3];
                        }
                        if (!out.append(chunk, (size_t)n * 4u)) return E_OUTOFMEMORY;
                    }
                    x0 += n;
                }
            }
        } else {
            for (UINT y = 0; y < f.h; y++) {
                const BYTE *r = f.px.p + (size_t)y * f.stride;
                if (!out.append(r, rb)) return E_OUTOFMEMORY;
            }
        }
        if ((out.size() & 1) && !put8(out, 0)) return E_OUTOFMEMORY;
        uint32_t xres_off = (uint32_t)out.size();
        if (!put32(out, dpi_scale_u32(f.dx, 1000.0)) || !put32(out, 1000)) return E_OUTOFMEMORY;
        uint32_t yres_off = (uint32_t)out.size();
        if (!put32(out, dpi_scale_u32(f.dy, 1000.0)) || !put32(out, 1000)) return E_OUTOFMEMORY;
        uint32_t bps_off = 0;
        if (spp > 2) {
            bps_off = (uint32_t)out.size();
            for (uint16_t k = 0; k < spp; k++) if (!put16(out, bps)) return E_OUTOFMEMORY;
        }
        uint32_t cmap_off = 0;
        uint32_t cmap_cnt = 0;
        if (has_cmap) {
            cmap_off = (uint32_t)out.size();
            UINT nc = 1u << bps;
            cmap_cnt = 3u * nc;
            for (int ch = 0; ch < 3; ch++) {
                int sh = ch == 0 ? 16 : ch == 1 ? 8 : 0;
                for (UINT k = 0; k < nc; k++) {
                    BYTE v = k < f.pal.size() ? (BYTE)(f.pal[k] >> sh) : 0;
                    if (!put16(out, (uint16_t)v * 257u)) return E_OUTOFMEMORY;
                }
            }
        }
        struct Tag { uint16_t id, type; uint32_t count, val; };
        std::vector<Tag> tags;
        tags.push_back({ 254, 4, 1, 0 });   /* NewSubfileType */
        tags.push_back({ 256, 4, 1, f.w });
        tags.push_back({ 257, 4, 1, f.h });
        tags.push_back({ 258, 3, spp, spp == 1 ? (uint32_t)bps : spp == 2 ? ((uint32_t)bps | ((uint32_t)bps << 16)) : bps_off });
        tags.push_back({ 259, 3, 1, 1 });   /* uncompressed */
        tags.push_back({ 262, 3, 1, photo });
        tags.push_back({ 266, 3, 1, 1 });   /* FillOrder */
        tags.push_back({ 273, 4, 1, strip_off });
        tags.push_back({ 277, 3, 1, spp });
        tags.push_back({ 278, 4, 1, f.h });
        tags.push_back({ 279, 4, 1, strip_bytes });
        tags.push_back({ 282, 5, 1, xres_off });
        tags.push_back({ 283, 5, 1, yres_off });
        tags.push_back({ 284, 3, 1, 1 });   /* chunky */
        tags.push_back({ 296, 3, 1, 2 });   /* inch */
        if (has_cmap) tags.push_back({ 320, 3, cmap_cnt, cmap_off });
        if (has_extra) tags.push_back({ 338, 3, 1, extra });
        /* Embed SubIFD thumbnail (tag 330) if present */
        if (f.thumb.bgr.p && f.thumb.w && f.thumb.h) {
            if ((out.size() & 1) && !put8(out, 0)) return E_OUTOFMEMORY;
            uint32_t tstrip_off = (uint32_t)out.size();
            uint64_t tpx = (uint64_t)f.thumb.w * f.thumb.h;
            uint64_t tstrip_bytes64 = 0, tneed = 0;
            if (!__builtin_mul_overflow(tpx, 3ull, &tstrip_bytes64) && tstrip_bytes64 <= 0xffffffffull &&
                !__builtin_add_overflow((uint64_t)out.size(), tstrip_bytes64, &tneed) &&
                tneed <= 0xffffffffull - 256ull && tneed <= SIZE_MAX) {
                BYTE rgb[3];
                for (UINT y = 0; y < f.thumb.h; y++) {
                    const BYTE *r = f.thumb.bgr.p + (size_t)y * f.thumb.stride;
                    for (UINT x = 0; x < f.thumb.w; x++) {
                        rgb[0] = r[(size_t)x * 3 + 2];
                        rgb[1] = r[(size_t)x * 3 + 1];
                        rgb[2] = r[(size_t)x * 3 + 0];
                        if (!out.append(rgb, 3)) return E_OUTOFMEMORY;
                    }
                }
                if ((out.size() & 1) && !put8(out, 0)) return E_OUTOFMEMORY;
                uint32_t tbps_off = (uint32_t)out.size();
                if (!put16(out, 8) || !put16(out, 8) || !put16(out, 8)) return E_OUTOFMEMORY;
                uint32_t subifd_off = (uint32_t)out.size();
                Tag stags[] = {
                    { 254, 4, 1, 1 },                         /* NewSubfileType = reduced-resolution */
                    { 256, 4, 1, f.thumb.w },
                    { 257, 4, 1, f.thumb.h },
                    { 258, 3, 3, tbps_off },
                    { 259, 3, 1, 1 },                         /* uncompressed */
                    { 262, 3, 1, 2 },                         /* RGB */
                    { 273, 4, 1, tstrip_off },
                    { 277, 3, 1, 3 },                         /* SamplesPerPixel */
                    { 278, 4, 1, f.thumb.h },
                    { 279, 4, 1, (uint32_t)tstrip_bytes64 },
                    { 284, 3, 1, 1 },                         /* PlanarConfiguration */
                };
                if (!put16(out, (uint16_t)(sizeof(stags) / sizeof(stags[0])))) return E_OUTOFMEMORY;
                for (const auto &st : stags)
                    if (!put16(out, st.id) || !put16(out, st.type) || !put32(out, st.count) || !put32(out, st.val))
                        return E_OUTOFMEMORY;
                if (!put32(out, 0)) return E_OUTOFMEMORY;
                tags.push_back({ 330, 4, 1, subifd_off });
            }
        }
        /* Embed ICC profile (tag 34675) if present */
        if (!f.icc_profile.empty() && f.icc_profile.size() <= UINT32_MAX) {
            if ((out.size() & 1) && !put8(out, 0)) return E_OUTOFMEMORY;
            if ((uint64_t)out.size() + f.icc_profile.size() + 256ull <= 0xffffffffull) {
                uint32_t icc_val = 0;
                if (f.icc_profile.size() <= 4) {
                    for (size_t k = 0; k < f.icc_profile.size(); k++) icc_val |= (uint32_t)f.icc_profile[k] << (8 * k);
                } else {
                    icc_val = (uint32_t)out.size();
                    if (!out.append(f.icc_profile.data(), f.icc_profile.size())) return E_OUTOFMEMORY;
                }
                tags.push_back({ 34675, 7, (uint32_t)f.icc_profile.size(), icc_val });
            }
        }
        if (f.meta) {
            std::vector<std::pair<std::u16string, PROPVARIANT>> items;
            wic_query_writer_items(f.meta, items);
            bool meta_oom = false;
            auto emit_bytes = [&](uint16_t tid, uint16_t ttype, uint32_t cnt, const BYTE *src, size_t nbytes) {
                if (meta_oom || tags.size() >= 0xFFFF) return;
                for (auto &ex : tags) if (ex.id == tid) return;
                uint32_t val = 0;
                if (nbytes <= 4) {
                    for (size_t k = 0; k < nbytes; k++) val |= (uint32_t)src[k] << (8 * k);
                } else {
                    if ((out.size() & 1) && !put8(out, 0)) { meta_oom = true; return; }
                    uint64_t ifd_headroom = (uint64_t)(tags.size() + 2) * 12ull + 16ull;
                    if ((uint64_t)out.size() + (uint64_t)nbytes + ifd_headroom > 0xffffffffull) return;
                    val = (uint32_t)out.size();
                    if (!out.append(src, nbytes)) { meta_oom = true; return; }
                }
                tags.push_back({ tid, ttype, cnt, val });
            };
            for (auto &it : items) {
                const std::u16string &n = it.first;
                /* Match /ifd/{ushort=<id>} (case-insensitive prefix) */
                auto lc = [](char16_t c) -> char16_t { return (c >= u'A' && c <= u'Z') ? (char16_t)(c + 32) : c; };
                std::u16string low; low.reserve(n.size());
                for (char16_t c : n) low += lc(c);
                const std::u16string pre = u"/ifd/{ushort=";
                if (low.size() > pre.size() + 1 && low.compare(0, pre.size(), pre) == 0 && low.back() == u'}') {
                    uint32_t tid = 0; bool ok = true;
                    for (size_t k = pre.size(); k + 1 < low.size(); k++) {
                        if (low[k] < u'0' || low[k] > u'9') { ok = false; break; }
                        tid = tid * 10u + (uint32_t)(low[k] - u'0');
                        if (tid > 0xFFFFu) { ok = false; break; }
                    }
                    if (ok) {
                        const PROPVARIANT &v = it.second;
                        if (v.vt == VT_LPSTR && v.pwszVal) {
                            const char *s = (const char *)v.pwszVal;
                            size_t sl = strlen(s) + 1;
                            emit_bytes((uint16_t)tid, 2, (uint32_t)sl, (const BYTE *)s, sl);
                        } else if (v.vt == VT_UI1) {
                            BYTE b = (BYTE)v.ulVal;
                            emit_bytes((uint16_t)tid, 1, 1, &b, 1);
                        } else if (v.vt == VT_UI2 || v.vt == VT_I2) {
                            BYTE b[2] = { (BYTE)v.ulVal, (BYTE)(v.ulVal >> 8) };
                            emit_bytes((uint16_t)tid, v.vt == VT_UI2 ? 3 : 8, 1, b, 2);
                        } else if (v.vt == VT_UI4 || v.vt == VT_I4) {
                            uint32_t u = v.ulVal;
                            BYTE b[4] = { (BYTE)u, (BYTE)(u >> 8), (BYTE)(u >> 16), (BYTE)(u >> 24) };
                            emit_bytes((uint16_t)tid, v.vt == VT_UI4 ? 4 : 9, 1, b, 4);
                        } else if (v.vt == VT_UI8 || v.vt == VT_I8) {
                            uint64_t u = v.uhVal;
                            BYTE b[8];
                            for (int k = 0; k < 8; k++) b[k] = (BYTE)(u >> (8 * k));
                            emit_bytes((uint16_t)tid, v.vt == VT_UI8 ? 5 : 10, 1, b, 8);
                        } else if (v.vt == VT_BLOB && v.blob.pBlobData && v.blob.cbSize) {
                            emit_bytes((uint16_t)tid, 7, v.blob.cbSize, v.blob.pBlobData, v.blob.cbSize);
                        }
                    }
                }
                wic_pv_clear(&it.second);
            }
            if (meta_oom) return E_OUTOFMEMORY;
        }
        std::sort(tags.begin(), tags.end(), [](const Tag &a, const Tag &b) { return a.id < b.id; });
        if ((out.size() & 1) && !put8(out, 0)) return E_OUTOFMEMORY;
        uint32_t ifd_off = (uint32_t)out.size();
        patch32(prev_next_off, ifd_off);
        if (!put16(out, (uint16_t)tags.size())) return E_OUTOFMEMORY;
        for (const auto &t : tags) {
            if (!put16(out, t.id) || !put16(out, t.type) || !put32(out, t.count) || !put32(out, t.val))
                return E_OUTOFMEMORY;
        }
        prev_next_off = out.size();
        if (!put32(out, 0)) return E_OUTOFMEMORY;
    }
    return S_OK;
}
static const EncKind tiff_kind = { tiff_props, 2, true, tiff_negotiate, nullptr, tiff_write_multi };

/* ---- WMPhoto (JPEG XR) encoder ---- */
static const GUID *wmp_negotiate(const GUID &g, IPropertyBag2_ *)
{
    static const GUID *const direct[] = { &GUID_WICPixelFormat24bppBGR, &GUID_WICPixelFormat32bppBGRA, &GUID_WICPixelFormat32bppPBGRA,
        &GUID_WICPixelFormat8bppGray, &GUID_WICPixelFormat16bppGray, &GUID_WICPixelFormat48bppRGB, &GUID_WICPixelFormat64bppRGBA, &GUID_WICPixelFormat32bppCMYK };
    for (const GUID *d : direct) if (*d == g) return d;
    return &GUID_WICPixelFormat24bppBGR;
}
static HRESULT wmp_write(tt::TryBuf &, EncFrame &) { return WINCODEC_ERR_UNSUPPORTEDOPERATION; }
static const EncKind wmp_kind = { nullptr, 0, true, wmp_negotiate, wmp_write, nullptr, true };

/* ---- DDS (BC1/BC2/BC3) encoder ---- */
static const GUID *dds_negotiate(const GUID &, IPropertyBag2_ *) { return &GUID_WICPixelFormat32bppBGRA; }
static const EncKind dds_kind = { nullptr, 0, false, dds_negotiate, nullptr, nullptr, false };

static uint16_t dds_pack_rgb565(BYTE r, BYTE g, BYTE b)
{
    return (uint16_t)(((uint32_t)(r * 31u + 127u) / 255u) << 11)
         | (uint16_t)(((uint32_t)(g * 63u + 127u) / 255u) << 5)
         | (uint16_t)((uint32_t)(b * 31u + 127u) / 255u);
}
static void dds_unpack_rgb565(uint16_t c, BYTE rgb[3])
{
    rgb[0] = (BYTE)(((c >> 11) & 31u) * 255u / 31u);
    rgb[1] = (BYTE)(((c >> 5) & 63u) * 255u / 63u);
    rgb[2] = (BYTE)((c & 31u) * 255u / 31u);
}
static void dds_encode_bc_color(const BYTE px[16][4], bool bc1_alpha, BYTE out[8])
{
    BYTE min_c[3] = { 255, 255, 255 }, max_c[3] = { 0, 0, 0 };
    bool has_trans = false, has_opaque = false;
    for (int i = 0; i < 16; i++) {
        if (bc1_alpha && px[i][3] < 128) { has_trans = true; continue; }
        has_opaque = true;
        for (int k = 0; k < 3; k++) {
            if (px[i][k] < min_c[k]) min_c[k] = px[i][k];
            if (px[i][k] > max_c[k]) max_c[k] = px[i][k];
        }
    }
    if (!has_opaque) { min_c[0] = min_c[1] = min_c[2] = 0; max_c[0] = max_c[1] = max_c[2] = 0; }
    uint16_t c0 = dds_pack_rgb565(max_c[2], max_c[1], max_c[0]);
    uint16_t c1 = dds_pack_rgb565(min_c[2], min_c[1], min_c[0]);
    if (bc1_alpha && has_trans) { if (c0 > c1) std::swap(c0, c1); }
    else if (c0 < c1) { std::swap(c0, c1); }
    BYTE pal[4][3] = {};
    dds_unpack_rgb565(c0, pal[0]);
    dds_unpack_rgb565(c1, pal[1]);
    int ncolors = 4;
    if (bc1_alpha && has_trans) {
        ncolors = 3;
        for (int k = 0; k < 3; k++) pal[2][k] = (BYTE)((pal[0][k] + pal[1][k]) / 2);
    } else if (c0 > c1 || !bc1_alpha) {
        for (int k = 0; k < 3; k++) {
            pal[2][k] = (BYTE)((2 * pal[0][k] + pal[1][k] + 1) / 3);
            pal[3][k] = (BYTE)((pal[0][k] + 2 * pal[1][k] + 1) / 3);
        }
    } else {
        ncolors = 3;
        for (int k = 0; k < 3; k++) pal[2][k] = pal[0][k];
    }
    uint32_t bits = 0;
    for (int i = 0; i < 16; i++) {
        uint32_t best = 0;
        if (bc1_alpha && has_trans && px[i][3] < 128) {
            best = 3;
        } else {
            uint32_t best_d = UINT32_MAX;
            for (int j = 0; j < ncolors; j++) {
                int dr = (int)px[i][2] - (int)pal[j][0];
                int dg = (int)px[i][1] - (int)pal[j][1];
                int db = (int)px[i][0] - (int)pal[j][2];
                uint32_t d = (uint32_t)(dr * dr + dg * dg + db * db);
                if (d < best_d) { best_d = d; best = (uint32_t)j; }
            }
        }
        bits |= (best << (2 * i));
    }
    out[0] = (BYTE)(c0 & 0xff); out[1] = (BYTE)(c0 >> 8);
    out[2] = (BYTE)(c1 & 0xff); out[3] = (BYTE)(c1 >> 8);
    out[4] = (BYTE)(bits & 0xff); out[5] = (BYTE)((bits >> 8) & 0xff);
    out[6] = (BYTE)((bits >> 16) & 0xff); out[7] = (BYTE)((bits >> 24) & 0xff);
}
static void dds_encode_bc3_alpha(const BYTE px[16][4], BYTE out[8])
{
    BYTE min_a = 255, max_a = 0;
    for (int i = 0; i < 16; i++) {
        if (px[i][3] < min_a) min_a = px[i][3];
        if (px[i][3] > max_a) max_a = px[i][3];
    }
    BYTE pal[8];
    pal[0] = max_a; pal[1] = min_a;
    if (max_a > min_a) {
        for (int k = 1; k < 7; k++) pal[k + 1] = (BYTE)(((7 - k) * max_a + k * min_a + 3) / 7);
    } else {
        for (int k = 2; k < 8; k++) pal[k] = max_a;
    }
    uint64_t bits = 0;
    for (int i = 0; i < 16; i++) {
        uint64_t best = 0;
        int best_d = 999;
        for (int j = 0; j < 8; j++) {
            int d = std::abs((int)px[i][3] - (int)pal[j]);
            if (d < best_d) { best_d = d; best = (uint64_t)j; }
        }
        bits |= (best << (3 * i));
    }
    out[0] = max_a; out[1] = min_a;
    for (int k = 0; k < 6; k++) out[2 + k] = (BYTE)((bits >> (8 * k)) & 0xff);
}
HRESULT Encoder::dds_write_all(wic_buf &out) const
{
    uint64_t total_bytes = 0;
    if (!dds_valid_params(dds_params, &total_bytes)) return WINCODEC_ERR_BADHEADER;
    if (frames.size() != dds_total_frames()) return WINCODEC_ERR_FRAMEMISSING;
    for (size_t i = 0; i < frames.size(); i++) {
        UINT mw = 0, mh = 0;
        dds_subresource_at(i, nullptr, nullptr, nullptr, &mw, &mh);
        if (frames[i]->w != mw || frames[i]->h != mh) return WINCODEC_ERR_WRONGSTATE;
    }
    if (total_bytes > SIZE_MAX || !tt::can_alloc_hw((size_t)total_bytes) || !out.alloc((size_t)total_bytes)) return E_OUTOFMEMORY;
    bool is_bc1 = dds_params.DxgiFormat == 71 || dds_params.DxgiFormat == 72;
    bool is_bc2 = dds_params.DxgiFormat == 74 || dds_params.DxgiFormat == 75;
    UINT block_bytes = is_bc1 ? 8u : 16u;
    uint64_t bw0 = ((uint64_t)dds_params.Width + 3u) / 4u, bh0 = ((uint64_t)dds_params.Height + 3u) / 4u;
    uint32_t lin_sz = (uint32_t)(bw0 * bh0 * (uint64_t)block_bytes);
    uint32_t flags = 0x1u | 0x2u | 0x4u | 0x1000u | 0x80000u;
    if (dds_params.MipLevels > 1u) flags |= 0x20000u;
    if (dds_params.Dimension == 2u) flags |= 0x800000u;
    uint32_t caps = 0x1000u;
    if (dds_params.MipLevels > 1u || dds_params.ArraySize > 1u || dds_params.Dimension == 2u) caps |= 0x8u;
    if (dds_params.MipLevels > 1u) caps |= 0x400000u;
    uint32_t caps2 = (dds_params.Dimension == 2u) ? 0x200000u : 0u;
    size_t off = 0;
    auto wr32 = [&](uint32_t v) { tt_wr32_le(out.p + off, v); off += 4; };
    /* "DDS " + 124B DDS_HEADER + 20B DDS_HEADER_DXT10 */
    memcpy(out.p + off, "DDS ", 4); off += 4;
    wr32(124); wr32(flags); wr32(dds_params.Height); wr32(dds_params.Width);
    wr32(lin_sz); wr32(dds_params.Dimension == 2u ? dds_params.Depth : 1u);
    wr32(dds_params.MipLevels);
    off += 11 * 4; /* reserved1[11] already zeroed by calloc */
    /* DDS_PIXELFORMAT (32 bytes) */
    wr32(32); wr32(4 /* DDPF_FOURCC */);
    memcpy(out.p + off, "DX10", 4); off += 4;
    off += 5 * 4; /* bitcount + RGBA masks already zeroed */
    wr32(caps); wr32(caps2); off += 3 * 4;
    /* DDS_HEADER_DXT10 (20 bytes) */
    wr32(dds_params.DxgiFormat);
    wr32(dds_params.Dimension == 0u ? 2u : (dds_params.Dimension == 2u ? 4u : 3u));
    wr32(0);
    wr32(dds_params.ArraySize);
    wr32(dds_params.AlphaMode);
    for (const auto &fr : frames) {
        uint64_t bw = ((uint64_t)fr->w + 3u) / 4u, bh = ((uint64_t)fr->h + 3u) / 4u;
        for (uint64_t by = 0; by < bh; by++) {
            for (uint64_t bx = 0; bx < bw; bx++) {
                if (off + block_bytes > out.n) return WINCODEC_ERR_BADIMAGE;
                BYTE px[16][4];
                for (int k = 0; k < 16; k++) {
                    UINT x = (UINT)std::min<uint64_t>(bx * 4u + (uint64_t)(k & 3), fr->w - 1u);
                    UINT y = (UINT)std::min<uint64_t>(by * 4u + (uint64_t)(k >> 2), fr->h - 1u);
                    memcpy(px[k], fr->px.p + (size_t)y * fr->stride + 4u * x, 4);
                }
                if (is_bc1) {
                    dds_encode_bc_color(px, true, out.p + off);
                    off += 8;
                } else {
                    BYTE *ablk = out.p + off;
                    if (is_bc2) {
                        for (int k = 0; k < 16; k++) {
                            BYTE a4 = (BYTE)((px[k][3] * 15u + 127u) / 255u);
                            ablk[k / 2] |= (BYTE)(a4 << (4 * (k & 1)));
                        }
                    } else {
                        dds_encode_bc3_alpha(px, ablk);
                    }
                    dds_encode_bc_color(px, false, out.p + off + 8);
                    off += 16;
                }
            }
        }
    }
    return S_OK;
}
}

/* ===================================================================== codec table */
static const BYTE pat_bmp[] = { 'B', 'M' }, pat_png[] = { 0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a }, pat_ico[] = { 0, 0, 1, 0 },
    pat_cur[] = { 0, 0, 2, 0 }, pat_jpg[] = { 0xff, 0xd8, 0xff }, pat_gif7[] = { 'G', 'I', 'F', '8', '7', 'a' }, pat_gif9[] = { 'G', 'I', 'F', '8', '9', 'a' },
    pat_tii[] = { 'I', 'I', 42, 0 }, pat_tmm[] = { 'M', 'M', 0, 42 }, pat_dds[] = { 'D', 'D', 'S', ' ' };
static const wic_pattern pats_bmp[] = { { pat_bmp, 2 } }, pats_png[] = { { pat_png, 8 } }, pats_ico[] = { { pat_ico, 4 }, { pat_cur, 4 } },
    pats_jpg[] = { { pat_jpg, 3 } }, pats_gif[] = { { pat_gif7, 6 }, { pat_gif9, 6 } }, pats_tif[] = { { pat_tii, 4 }, { pat_tmm, 4 } },
    pats_dds[] = { { pat_dds, 4 } };

#define G(n) &GUID_WICPixelFormat##n
static const GUID *const fmts_bmp_dec[] = { G(1bppIndexed), G(2bppIndexed), G(4bppIndexed), G(8bppIndexed), G(16bppBGR555), G(16bppBGR565), G(24bppBGR), G(32bppBGR), G(32bppBGRA), nullptr };
static const GUID *const fmts_bmp_enc[] = { G(1bppIndexed), G(4bppIndexed), G(8bppIndexed), G(16bppBGR555), G(16bppBGR565), G(24bppBGR), G(32bppBGR), G(32bppBGRA), G(32bppPBGRA), nullptr };
static const GUID *const fmts_png[] = { G(1bppIndexed), G(2bppIndexed), G(4bppIndexed), G(8bppIndexed), G(BlackWhite), G(2bppGray), G(4bppGray), G(8bppGray), G(16bppGray), G(24bppBGR), G(32bppBGRA), G(48bppRGB), G(64bppRGBA), nullptr };
static const GUID *const fmts_jpg[] = { G(8bppGray), G(24bppBGR), G(32bppCMYK), nullptr };
static const GUID *const fmts_gif[] = { G(8bppIndexed), nullptr };
static const GUID *const fmts_ico[] = { G(32bppBGRA), nullptr };
static const GUID *const fmts_tif[] = { G(BlackWhite), G(4bppGray), G(8bppGray), G(16bppGray), G(4bppIndexed), G(8bppIndexed), G(24bppBGR), G(32bppBGRA), G(32bppPBGRA), G(48bppRGB), G(64bppRGBA), G(32bppCMYK), nullptr };
static const GUID *const fmts_dds[] = { G(32bppBGRA), G(32bppPBGRA), G(32bppBGR), G(32bppRGBA), G(16bppBGR565), G(16bppBGRA5551), G(24bppBGR), G(8bppGray), G(8bppAlpha), G(64bppRGBAHalf), G(128bppRGBAFloat), nullptr };
static const GUID *const fmts_dds_enc[] = { G(32bppBGRA), G(32bppPBGRA), nullptr };
static const GUID *const fmts_wmp[] = { G(24bppBGR), G(32bppBGRA), G(32bppPBGRA), G(8bppGray), G(16bppGray), G(48bppRGB), G(64bppRGBA), G(32bppCMYK), nullptr };
#undef G

template <class B> static HRESULT make_dec(const wic_codec *c, B *be, void **out)
{
    if (!tt::com_clear(out)) { delete be; return E_INVALIDARG; }
    if (!be) return E_OUTOFMEMORY;
    Decoder *d = new (std::nothrow) Decoder(c, be);
    if (!d) { delete be; return E_OUTOFMEMORY; }
    if (!d->register_live()) { delete d; return E_OUTOFMEMORY; }
    if (!tt::com_poke_ptr_ms(out, d)) { d->Release(); return E_INVALIDARG; }
    return S_OK;
}
static HRESULT create_bmp_dec(void **o);
static HRESULT create_png_dec(void **o);
static HRESULT create_ico_dec(void **o);
static HRESULT create_jpg_dec(void **o);
static HRESULT create_gif_dec(void **o);
static HRESULT create_tif_dec(void **o);
static HRESULT create_dds_dec(void **o);
static HRESULT create_bmp_enc(void **o);
static HRESULT create_png_enc(void **o);
static HRESULT create_jpg_enc(void **o);
static HRESULT create_gif_enc(void **o);
static HRESULT create_tif_enc(void **o);
static HRESULT create_wmp_enc(void **o);
static HRESULT create_dds_enc(void **o);

static const wic_codec codecs[] = {
    { &CLSID_WICPngDecoder, &GUID_ContainerFormatPng, "PNG Decoder", "image/png", ".png", fmts_png, false, false, true, false, pats_png, 1, create_png_dec, nullptr },
    { &CLSID_WICJpegDecoder, &GUID_ContainerFormatJpeg, "JPEG Decoder", "image/jpeg,image/jpe,image/jpg", ".jpeg,.jpe,.jpg,.jfif,.exif", fmts_jpg, false, false, false, false, pats_jpg, 1, create_jpg_dec, jpeg_available },
    { &CLSID_WICBmpDecoder, &GUID_ContainerFormatBmp, "BMP Decoder", "image/bmp", ".bmp,.dib,.rle", fmts_bmp_dec, false, false, true, false, pats_bmp, 1, create_bmp_dec, nullptr },
    { &CLSID_WICGifDecoder, &GUID_ContainerFormatGif, "GIF Decoder", "image/gif", ".gif", fmts_gif, false, true, true, true, pats_gif, 2, create_gif_dec, nullptr },
    { &CLSID_WICIcoDecoder, &GUID_ContainerFormatIco, "ICO Decoder", "image/ico,image/x-icon", ".ico,.icon", fmts_ico, false, false, true, true, pats_ico, 2, create_ico_dec, nullptr },
    { &CLSID_WICTiffDecoder, &GUID_ContainerFormatTiff, "TIFF Decoder", "image/tiff,image/tif", ".tiff,.tif", fmts_tif, false, false, true, true, pats_tif, 2, create_tif_dec, nullptr },
    { &CLSID_WICDdsDecoder, &GUID_ContainerFormatDds, "DDS Decoder", "image/vnd.ms-dds", ".dds", fmts_dds, false, false, false, true, pats_dds, 1, create_dds_dec, nullptr },
    { &CLSID_WICPngEncoder, &GUID_ContainerFormatPng, "PNG Encoder", "image/png", ".png", fmts_png, true, false, true, false, nullptr, 0, create_png_enc, nullptr },
    { &CLSID_WICBmpEncoder, &GUID_ContainerFormatBmp, "BMP Encoder", "image/bmp", ".bmp,.dib,.rle", fmts_bmp_enc, true, false, true, false, nullptr, 0, create_bmp_enc, nullptr },
    { &CLSID_WICJpegEncoder, &GUID_ContainerFormatJpeg, "JPEG Encoder", "image/jpeg,image/jpe,image/jpg", ".jpeg,.jpe,.jpg,.jfif,.exif", fmts_jpg, true, false, false, false, nullptr, 0, create_jpg_enc, jpeg_available },
    { &CLSID_WICGifEncoder, &GUID_ContainerFormatGif, "GIF Encoder", "image/gif", ".gif", fmts_gif, true, true, true, true, nullptr, 0, create_gif_enc, nullptr },
    { &CLSID_WICTiffEncoder, &GUID_ContainerFormatTiff, "TIFF Encoder", "image/tiff,image/tif", ".tiff,.tif", fmts_tif, true, false, true, true, nullptr, 0, create_tif_enc, nullptr },
    { &CLSID_WICWmpEncoder, &GUID_ContainerFormatWmp, "WMPhoto Encoder", "image/vnd.ms-photo", ".wdp,.jxr", fmts_wmp, true, false, false, false, nullptr, 0, create_wmp_enc, nullptr },
    { &CLSID_WICDdsEncoder, &GUID_ContainerFormatDds, "DDS Encoder", "image/vnd.ms-dds", ".dds", fmts_dds_enc, true, false, false, true, nullptr, 0, create_dds_enc, nullptr },
};
static HRESULT create_png_dec(void **o) { return make_dec(&codecs[0], new (std::nothrow) PngBackend(), o); }
static HRESULT create_jpg_dec(void **o) { return make_dec(&codecs[1], new (std::nothrow) JpegBackend(), o); }
static HRESULT create_bmp_dec(void **o) { return make_dec(&codecs[2], new (std::nothrow) BmpBackend(), o); }
static HRESULT create_gif_dec(void **o) { return make_dec(&codecs[3], wic_new_gif_backend(), o); }
static HRESULT create_ico_dec(void **o) { return make_dec(&codecs[4], wic_new_ico_backend(), o); }
static HRESULT create_tif_dec(void **o) { return make_dec(&codecs[5], wic_new_tiff_backend(), o); }
static HRESULT create_dds_dec(void **o) { return make_dec(&codecs[6], wic_new_dds_backend(), o); }
static HRESULT make_enc(const wic_codec *c, const EncKind *k, void **o)
{
    if (!tt::com_clear(o)) return E_INVALIDARG;
    auto *enc = new (std::nothrow) Encoder(c, k);
    if (!enc) return E_OUTOFMEMORY;
    if (!tt::com_poke_ptr_ms(o, enc)) { enc->Release(); return E_INVALIDARG; }
    return S_OK;
}
static HRESULT create_png_enc(void **o) { return make_enc(&codecs[7], &png_kind, o); }
static HRESULT create_bmp_enc(void **o) { return make_enc(&codecs[8], &bmp_kind, o); }
static HRESULT create_jpg_enc(void **o) { return make_enc(&codecs[9], &jpeg_kind, o); }
static HRESULT create_gif_enc(void **o) { return make_enc(&codecs[10], &gif_kind, o); }
static HRESULT create_tif_enc(void **o) { return make_enc(&codecs[11], &tiff_kind, o); }
static HRESULT create_wmp_enc(void **o) { return make_enc(&codecs[12], &wmp_kind, o); }
static HRESULT create_dds_enc(void **o) { return make_enc(&codecs[13], &dds_kind, o); }

/* the DIB decoder ICO uses for BMP entries */
wic_decoder_backend *wic_new_dib_backend() { BmpBackend *b = new (std::nothrow) BmpBackend(); if (b) b->dib = true; return b; }

static FrameEncode *wic_frame_encode_try_pin(IWICBitmapFrameEncode_ *iface)
{
    if (!iface) return nullptr;
    tt::SysvScopedLock l(g_wic_frame_encode_lock);
    auto &live = wic_live_frame_encodes();
    if (!live.count(static_cast<const void *>(iface))) return nullptr;
    FrameEncode *fe = static_cast<FrameEncode *>(iface);
    return fe->try_addref() ? fe : nullptr;
}

HRESULT wic_frame_encode_write_source_proxy(IWICBitmapFrameEncode_ *iface, IWICBitmapSource_ *s, WICRect *prc)
{
    if (!tt_probe_com_iface(iface, 12, true)) return E_INVALIDARG;
    WICRect rc = {};
    if (prc && !tt_peek_copy(&rc, prc, sizeof rc)) return E_INVALIDARG;
    if (!prc || (rc.Width > 0 && rc.Height > 0)) { tt::AppCall app; return iface->WriteSource(s, prc); }
    if (FrameEncode *fe = wic_frame_encode_try_pin(iface)) {
        tt::UnwindUndo fe_undo(fe, [](void *p) { if (p) static_cast<FrameEncode *>(p)->Release(); });
        HRESULT hr = S_OK;
        if (!fe->f->w) {
            if (rc.Width < 0) {
                hr = WIC_E_OVERFLOW;
            } else if (rc.Height < 0) {
                hr = fe->WriteSource(s, nullptr);
                if (SUCCEEDED(hr)) fe->f->unexpected_size = true;
            } else {
                hr = fe->WriteSource(s, nullptr);
            }
        } else {
            hr = fe->WriteSource(s, nullptr);
        }
        fe_undo.end();
        fe->Release();
        return hr;
    }
    { tt::AppCall app; return iface->WriteSource(s, nullptr); }
}

const wic_codec *wic_codecs(size_t *n) { *n = sizeof codecs / sizeof codecs[0]; return codecs; }
const wic_codec *wic_find_codec(const GUID &g, bool encoder)
{
    for (const wic_codec &c : codecs) if (c.encoder == encoder && (*c.container == g || *c.clsid == g)) return &c;
    return nullptr;
}
bool wic_codec_matches(const wic_codec *c, const BYTE *head, size_t n)
{
    for (UINT i = 0; i < c->npatterns; i++)
        if (n >= c->patterns[i].len && !memcmp(head, c->patterns[i].bytes, c->patterns[i].len)) return true;
    return false;
}

/* CoCreateInstance(CLSID_WIC*Decoder/Encoder) */
template <int I> static HRESULT codec_class(const GUID &iid, void **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    if (codecs[I].available && !codecs[I].available()) return REGDB_E_CLASSNOTREG;
    tt::IUnknown *u = nullptr;
    HRESULT hr = codecs[I].create((void **)&u);
    if (FAILED(hr)) return hr;
    hr = u->QueryInterface(iid, out);
    u->Release();
    return hr;
}
TT_COM_CLASS(wic_png_dec, CLSID_WICPngDecoder, codec_class<0>)
TT_COM_CLASS(wic_png_dec2, CLSID_WICPngDecoder1, codec_class<0>)
TT_COM_CLASS(wic_jpg_dec, CLSID_WICJpegDecoder, codec_class<1>)
TT_COM_CLASS(wic_bmp_dec, CLSID_WICBmpDecoder, codec_class<2>)
TT_COM_CLASS(wic_gif_dec, CLSID_WICGifDecoder, codec_class<3>)
TT_COM_CLASS(wic_ico_dec, CLSID_WICIcoDecoder, codec_class<4>)
TT_COM_CLASS(wic_tif_dec, CLSID_WICTiffDecoder, codec_class<5>)
TT_COM_CLASS(wic_dds_dec, CLSID_WICDdsDecoder, codec_class<6>)
TT_COM_CLASS(wic_png_enc, CLSID_WICPngEncoder, codec_class<7>)
TT_COM_CLASS(wic_bmp_enc, CLSID_WICBmpEncoder, codec_class<8>)
TT_COM_CLASS(wic_jpg_enc, CLSID_WICJpegEncoder, codec_class<9>)
TT_COM_CLASS(wic_gif_enc, CLSID_WICGifEncoder, codec_class<10>)
TT_COM_CLASS(wic_tif_enc, CLSID_WICTiffEncoder, codec_class<11>)
TT_COM_CLASS(wic_wmp_enc, CLSID_WICWmpEncoder, codec_class<12>)
TT_COM_CLASS(wic_dds_enc, CLSID_WICDdsEncoder, codec_class<13>)

/* ===================================================================== component infos */
namespace {
template <class D, class I> class InfoBase : public PinCom<D, I> {
public:
    virtual const GUID &clsid() const = 0;
    virtual DWORD type() const = 0;
    virtual const char *name() const = 0;
    HRESULT WINAPI TT_NOSP GetComponentType(DWORD *t) override { DWORD v = type(); return (t && tt_mem_writable(t, sizeof(*t)) && tt_probe_poke_copy(t, &v, sizeof(v))) ? S_OK : E_INVALIDARG; }
    HRESULT WINAPI TT_NOSP GetCLSID(GUID *g) override { GUID v = clsid(); return (g && tt_mem_writable(g, sizeof(*g)) && tt_probe_poke_copy(g, &v, sizeof(v))) ? S_OK : E_INVALIDARG; }
    HRESULT WINAPI TT_NOSP GetSigningStatus(DWORD *s) override { DWORD v = 1; return (s && tt_mem_writable(s, sizeof(*s)) && tt_probe_poke_copy(s, &v, sizeof(v))) ? S_OK : E_INVALIDARG; }
    HRESULT WINAPI GetAuthor(UINT cch, WCHAR *s, UINT *a) override { return copy_ascii("Microsoft", cch, s, a); }
    HRESULT WINAPI TT_NOSP GetVendorGUID(GUID *g) override { GUID v = GUID_VendorMicrosoft; return (g && tt_mem_writable(g, sizeof(*g)) && tt_probe_poke_copy(g, &v, sizeof(v))) ? S_OK : E_INVALIDARG; }
    HRESULT WINAPI GetVersion(UINT cch, WCHAR *s, UINT *a) override { return copy_ascii("1.0.0.0", cch, s, a); }
    HRESULT WINAPI GetSpecVersion(UINT cch, WCHAR *s, UINT *a) override { return copy_ascii("1.0.0.0", cch, s, a); }
    HRESULT WINAPI GetFriendlyName(UINT cch, WCHAR *s, UINT *a) override { return copy_ascii(name(), cch, s, a); }
};

class PixelFormatInfo final : public InfoBase<PixelFormatInfo, IWICPixelFormatInfo2_> {
public:
    const wic_pf *pf;
    explicit PixelFormatInfo(const wic_pf *p) : pf(p) {}
    const GUID &clsid() const override { return *pf->guid; }
    DWORD type() const override { return WICPixelFormat; }
    const char *name() const override { return pf->name; }
    HRESULT WINAPI TT_NOSP GetVersion(UINT cch, WCHAR *s, UINT *a) override { UINT z = 0; if (!a || (cch && !s) || !tt_mem_writable(a, sizeof(*a)) || !tt_probe_poke_copy(a, &z, sizeof(z))) return E_INVALIDARG; return S_OK; }
    HRESULT WINAPI TT_NOSP GetSpecVersion(UINT cch, WCHAR *s, UINT *a) override { UINT z = 0; if (!a || (cch && !s) || !tt_mem_writable(a, sizeof(*a)) || !tt_probe_poke_copy(a, &z, sizeof(z))) return E_INVALIDARG; return S_OK; }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **o) override { return qi(iid, o, { &IID_IWICComponentInfo, &IID_IWICPixelFormatInfo, &IID_IWICPixelFormatInfo2 }); }
    HRESULT WINAPI TT_NOSP GetFormatGUID(GUID *g) override { GUID v = *pf->guid; return (g && tt_mem_writable(g, sizeof(*g)) && tt_probe_poke_copy(g, &v, sizeof(v))) ? S_OK : E_INVALIDARG; }
    HRESULT WINAPI GetColorContext(IWICColorContext_ **c) override
    {
        if (!tt_probe_out_ptr((void **)c)) return E_INVALIDARG;
        IWICColorContext_ *cc = nullptr;
        HRESULT hr = wic_create_color_context(&cc);
        if (FAILED(hr)) return hr;
        cc->InitializeFromExifColorSpace(1);   /* sRGB */
        if (!tt_probe_poke_copy(c, &cc, sizeof(cc))) {
            cc->Release();
            return E_INVALIDARG;
        }
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetBitsPerPixel(UINT *b) override { UINT v = pf->bpp; return (b && tt_mem_writable(b, sizeof(*b)) && tt_probe_poke_copy(b, &v, sizeof(v))) ? S_OK : E_INVALIDARG; }
    HRESULT WINAPI TT_NOSP GetChannelCount(UINT *n) override { UINT v = pf->channels; return (n && tt_mem_writable(n, sizeof(*n)) && tt_probe_poke_copy(n, &v, sizeof(v))) ? S_OK : E_INVALIDARG; }
    HRESULT WINAPI TT_NOSP GetChannelMask(UINT ch, UINT cb, BYTE *mask, UINT *actual) override
    {
        if (!actual || ch >= pf->channels || !tt_mem_writable(actual, sizeof(*actual))) return E_INVALIDARG;
        UINT len = (pf->bpp + 7) / 8;
        if (!mask) return tt::com_poke_u32_ms(actual, len) ? S_OK : E_INVALIDARG;
        if (cb < len) {
            (void)tt::com_poke_u32_ms(actual, len);
            return E_INVALIDARG;
        }
        if (len > 32 || !tt_mem_writable(mask, len)) return E_INVALIDARG;
        BYTE local_mask[32] = {};
        UINT lo, bits;
        switch (pf->id) {
        case PFI_555: case PFI_5551: lo = ch * 5; bits = ch == 3 ? 1 : 5; break;
        case PFI_565: lo = ch == 0 ? 0 : ch == 1 ? 5 : 11; bits = ch == 1 ? 6 : 5; break;
        case PFI_BGR101010: case PFI_RGBA1010102: case PFI_RGBA1010102XR: case PFI_R10G10B10A2: lo = ch * 10; bits = ch == 3 ? 2 : 10; break;
        default:
            bits = pf->bpp % pf->channels == 0 ? pf->bpp / pf->channels : pf->bpp / (pf->channels + 1);
            lo = ch * bits;
        }
        for (UINT b = lo; b < lo + bits && b / 8 < len; b++) local_mask[b / 8] |= (BYTE)(1u << (b % 8));
        if (!tt_probe_poke_copy(mask, local_mask, len)) return E_INVALIDARG;
        return tt::com_poke_u32_ms(actual, len) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI TT_NOSP SupportsTransparency(BOOL *r) override { BOOL v = (pf->flags & PF_ALPHA) != 0; return (r && tt_mem_writable(r, sizeof(*r)) && tt_probe_poke_copy(r, &v, sizeof(v))) ? S_OK : E_INVALIDARG; }
    HRESULT WINAPI TT_NOSP GetNumericRepresentation(DWORD *r) override { DWORD v = pf->num; return (r && tt_mem_writable(r, sizeof(*r)) && tt_probe_poke_copy(r, &v, sizeof(v))) ? S_OK : E_INVALIDARG; }
};

template <class D, class I> class CodecInfoBase : public InfoBase<D, I> {
public:
    const wic_codec *c;
    explicit CodecInfoBase(const wic_codec *cc) : c(cc) {}
    const GUID &clsid() const override { return *c->clsid; }
    DWORD type() const override { return c->encoder ? WICEncoder : WICDecoder; }
    const char *name() const override { return c->name; }
    HRESULT WINAPI TT_NOSP GetContainerFormat(GUID *g) override { GUID v = *c->container; return (g && tt_mem_writable(g, sizeof(*g)) && tt_probe_poke_copy(g, &v, sizeof(v))) ? S_OK : E_INVALIDARG; }
    HRESULT WINAPI TT_NOSP GetPixelFormats(UINT count, GUID *fmts, UINT *actual) override
    {
        if (!actual || (count && !fmts) || !tt_mem_writable(actual, sizeof(*actual))) return E_INVALIDARG;
        UINT n = 0; while (c->formats[n]) n++;
        if (!fmts) return tt_probe_poke_copy(actual, &n, sizeof(n)) ? S_OK : E_INVALIDARG;
        UINT k = std::min(count, n);
        size_t bytes = 0;
        if (k && (!tt::checked_mul((size_t)k, sizeof(GUID), &bytes) || !tt_mem_writable(fmts, bytes))) return E_INVALIDARG;
        for (UINT i = 0; i < k; i++)
            if (!tt_probe_poke_copy(&fmts[i], c->formats[i], sizeof(GUID))) return E_INVALIDARG;
        return tt_probe_poke_copy(actual, &k, sizeof(k)) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI GetColorManagementVersion(UINT cch, WCHAR *s, UINT *a) override { return copy_ascii("1.0.0.0", cch, s, a); }
    HRESULT WINAPI GetDeviceManufacturer(UINT cch, WCHAR *s, UINT *a) override { return copy_ascii("", cch, s, a); }
    HRESULT WINAPI GetDeviceModels(UINT cch, WCHAR *s, UINT *a) override { return copy_ascii("", cch, s, a); }
    HRESULT WINAPI GetMimeTypes(UINT cch, WCHAR *s, UINT *a) override { return copy_ascii(c->mime, cch, s, a); }
    HRESULT WINAPI GetFileExtensions(UINT cch, WCHAR *s, UINT *a) override { return copy_ascii(c->exts, cch, s, a); }
    HRESULT WINAPI TT_NOSP DoesSupportAnimation(BOOL *r) override { BOOL v = c->animation; return (r && tt_mem_writable(r, sizeof(*r)) && tt_probe_poke_copy(r, &v, sizeof(v))) ? S_OK : E_INVALIDARG; }
    HRESULT WINAPI TT_NOSP DoesSupportChromaKey(BOOL *r) override { BOOL v = *c->container == GUID_ContainerFormatGif || *c->container == GUID_ContainerFormatPng; return (r && tt_mem_writable(r, sizeof(*r)) && tt_probe_poke_copy(r, &v, sizeof(v))) ? S_OK : E_INVALIDARG; }
    HRESULT WINAPI TT_NOSP DoesSupportLossless(BOOL *r) override { BOOL v = c->lossless; return (r && tt_mem_writable(r, sizeof(*r)) && tt_probe_poke_copy(r, &v, sizeof(v))) ? S_OK : E_INVALIDARG; }
    HRESULT WINAPI TT_NOSP DoesSupportMultiframe(BOOL *r) override { BOOL v = c->multiframe; return (r && tt_mem_writable(r, sizeof(*r)) && tt_probe_poke_copy(r, &v, sizeof(v))) ? S_OK : E_INVALIDARG; }
    HRESULT WINAPI MatchesMimeType(const WCHAR *mime, BOOL *r) override
    {
        if (!mime || !r || !tt_mem_writable(r, sizeof(*r))) return E_INVALIDARG;
        std::u16string mstr;
        bool oom = false;
        if (!tt_peek_guest_wstr(mime, mstr, false, &oom)) return oom ? E_OUTOFMEMORY : E_INVALIDARG;
        BOOL matched = FALSE;
        const char *m = c->mime;
        while (*m) {
            const char *e = strchr(m, ','); size_t l = e ? (size_t)(e - m) : strlen(m);
            if (l == mstr.size()) {
                size_t k = 0;
                while (k < l && tt_downcase16_hot((WCHAR)mstr[k]) == tt_downcase16_hot((WCHAR)(unsigned char)m[k])) k++;
                if (k == l) { matched = TRUE; break; }
            }
            m += l; if (*m == ',') m++;
        }
        return tt_probe_poke_copy(r, &matched, sizeof(matched)) ? S_OK : E_INVALIDARG;
    }
};

class DecoderInfo final : public CodecInfoBase<DecoderInfo, IWICBitmapDecoderInfo_> {
public:
    using CodecInfoBase::CodecInfoBase;
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **o) override { return qi(iid, o, { &IID_IWICComponentInfo, &IID_IWICBitmapCodecInfo, &IID_IWICBitmapDecoderInfo }); }
    HRESULT WINAPI GetPatterns(UINT size, WICBitmapPattern *p, UINT *count, UINT *actual) override
    {
        if (!count || !actual || !tt_mem_writable(count, sizeof(*count)) || !tt_mem_writable(actual, sizeof(*actual))) return E_INVALIDARG;
        UINT total = c->npatterns * sizeof(WICBitmapPattern);
        for (UINT i = 0; i < c->npatterns; i++) total += 2 * c->patterns[i].len;
        if (!p || size < total) {
            if (!wic_codecs_poke_u32_pair(count, c->npatterns, actual, total)) return E_INVALIDARG;
            return !p ? S_OK : WINCODEC_ERR_INSUFFICIENTBUFFER;
        }
        if (!tt_mem_writable(p, total)) return E_INVALIDARG;
        tt::TryBuf stage;
        if (!stage.resize(total)) return E_OUTOFMEMORY;
        auto *sp = reinterpret_cast<WICBitmapPattern *>(stage.bytes());
        BYTE *extra_off = reinterpret_cast<BYTE *>(p + c->npatterns);
        BYTE *extra_st = stage.bytes() + c->npatterns * sizeof(WICBitmapPattern);
        for (UINT i = 0; i < c->npatterns; i++) {
            sp[i].Position = 0; sp[i].Length = c->patterns[i].len; sp[i].EndOfStream = FALSE;
            sp[i].Pattern = extra_off; memcpy(extra_st, c->patterns[i].bytes, c->patterns[i].len); extra_off += c->patterns[i].len; extra_st += c->patterns[i].len;
            sp[i].Mask = extra_off; memset(extra_st, 0xff, c->patterns[i].len); extra_off += c->patterns[i].len; extra_st += c->patterns[i].len;
        }
        if (!tt_probe_poke_copy(p, stage.bytes(), total)) return E_INVALIDARG;
        return wic_codecs_poke_u32_pair(count, c->npatterns, actual, total) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI MatchesPattern(IStream_ *s, BOOL *r) override
    {
        if (!tt_probe_com_iface(s, 6, true) || !r || !tt_mem_writable(r, sizeof(*r))) return E_INVALIDARG;
        SelfPin self_pin(static_cast<IWICBitmapDecoderInfo_ *>(this));
        uint64_t pos = 0;
        (void)tt_istream_seek(s, 0, 1, &pos, true);
        BYTE head[16]; ULONG got = 0;
        HRESULT hr = wic_stream_head(s, head, sizeof head, &got);   /* bug: a Read of sizeof head crossed a short stream's end */
        (void)tt_istream_seek(s, (int64_t)pos, 0, nullptr, true);
        if (FAILED(hr)) return hr;
        BOOL matched = wic_codec_matches(c, head, got) ? TRUE : FALSE;
        if (!tt_poke(r, matched)) return E_INVALIDARG;
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP CreateInstance(IWICBitmapDecoder_ **d) override
    {
        if (!d) return E_INVALIDARG;
        if (!probe_out_ptr(d)) return E_INVALIDARG;
        IWICBitmapDecoder_ *dec = nullptr;
        HRESULT hr = c->create((void **)&dec);
        if (FAILED(hr)) return hr;
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(d), dec)) { dec->Release(); return E_INVALIDARG; }
        return S_OK;
    }
};
class EncoderInfo final : public CodecInfoBase<EncoderInfo, IWICBitmapEncoderInfo_> {
public:
    using CodecInfoBase::CodecInfoBase;
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **o) override { return qi(iid, o, { &IID_IWICComponentInfo, &IID_IWICBitmapCodecInfo, &IID_IWICBitmapEncoderInfo }); }
    HRESULT WINAPI TT_NOSP CreateInstance(IWICBitmapEncoder_ **e) override
    {
        if (!e) return E_INVALIDARG;
        if (!probe_out_ptr(e)) return E_INVALIDARG;
        IWICBitmapEncoder_ *enc = nullptr;
        HRESULT hr = c->create((void **)&enc);
        if (FAILED(hr)) return hr;
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(e), enc)) { enc->Release(); return E_INVALIDARG; }
        return S_OK;
    }
};

class ConverterInfo final : public InfoBase<ConverterInfo, IWICFormatConverterInfo_> {
public:
    const GUID &clsid() const override { return CLSID_WICDefaultFormatConverter; }
    DWORD type() const override { return WICPixelFormatConverter; }
    const char *name() const override { return "Default Format Converter"; }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **o) override { return qi(iid, o, { &IID_IWICComponentInfo, &IID_IWICFormatConverterInfo }); }
    HRESULT WINAPI GetPixelFormats(UINT count, GUID *fmts, UINT *actual) override
    {
        if (!actual || (count && !fmts) || !tt_mem_writable(actual, sizeof(*actual))) return E_INVALIDARG;
        size_t n; const wic_pf *l = wic_pf_list(&n);
        UINT k = 0;
        for (size_t i = 0; i < n; i++) if (l[i].flags & PF_CONVERT) k++;
        if (!fmts) return tt::com_poke_u32_ms(actual, k) ? S_OK : E_INVALIDARG;
        UINT want = std::min(count, k);
        if (want && !tt_probe_write_array(fmts, want, sizeof(GUID))) return E_INVALIDARG;
        UINT copied = 0;
        for (size_t i = 0; i < n && copied < want; i++) if (l[i].flags & PF_CONVERT) {
            if (!tt_probe_poke_copy(&fmts[copied], l[i].guid, sizeof(GUID))) return E_INVALIDARG;
            copied++;
        }
        return tt::com_poke_u32_ms(actual, copied) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI CreateInstance(IWICFormatConverter_ **c) override { return wic_create_converter(c); }
};
}

static pthread_mutex_t g_ci_cache_lock = PTHREAD_MUTEX_INITIALIZER;
static std::vector<std::pair<GUID, IWICComponentInfo_ *>> &ci_cache()
{
    alignas(std::vector<std::pair<GUID, IWICComponentInfo_ *>>) static unsigned char storage[sizeof(std::vector<std::pair<GUID, IWICComponentInfo_ *>>)];
    static auto *c = new (storage) std::vector<std::pair<GUID, IWICComponentInfo_ *>>();
    return *c;
}

HRESULT wic_create_component_info(const GUID &clsid, IWICComponentInfo_ **out)
{
    if (!tt_probe_out_ptr((void **)out)) return E_INVALIDARG;
    GUID key = clsid;
    if (key == CLSID_WICPngDecoder1 || key == CLSID_WICPngDecoder2) key = CLSID_WICPngDecoder;
    IWICComponentInfo_ *hit = nullptr, *drop = nullptr;
    {
        tt::SysvScopedLock l(g_ci_cache_lock);
        for (auto &e : ci_cache())
            if (e.first == key) { hit = e.second; break; }
        if (!hit) {
            IWICComponentInfo_ *fresh = nullptr;
            for (const wic_codec &c : codecs)
                if (*c.clsid == key) {
                    if (c.available && !c.available()) break;
                    if (c.encoder) fresh = new (std::nothrow) EncoderInfo(&c); else fresh = new (std::nothrow) DecoderInfo(&c);
                    if (!fresh) return E_OUTOFMEMORY;
                    break;
                }
            if (!fresh && key == CLSID_WICDefaultFormatConverter) {
                fresh = new (std::nothrow) ConverterInfo();
                if (!fresh) return E_OUTOFMEMORY;
            }
            if (!fresh) {
                if (const wic_pf *pf = wic_pf_find(key)) if (pf->bpp) {
                    fresh = new (std::nothrow) PixelFormatInfo(pf);
                    if (!fresh) return E_OUTOFMEMORY;
                }
            }
            if (!fresh) {
                HRESULT hr = wic_create_metadata_handler_info(key, &fresh);
                if (FAILED(hr)) return hr;
            }
            if (!fresh) return WINCODEC_ERR_COMPONENTNOTFOUND;
            if (!tt::try_vec_grow(ci_cache(), ci_cache().size() + 1u)) {
                drop = fresh;
            } else {
                ci_cache().push_back({ key, fresh });   /* cache owns 1 ref so singleton identity persists */
                hit = fresh;
            }
        }
    }
    if (drop) {
        drop->Release();
        return E_OUTOFMEMORY;
    }
    hit->AddRef();
    if (!tt_probe_poke_copy(out, &hit, sizeof(hit))) {
        hit->Release();
        return E_INVALIDARG;
    }
    return S_OK;
}

static Decoder *wic_decoder_try_pin(IWICBitmapDecoder_ *d)
{
    if (!d) return nullptr;
    tt::SysvScopedLock l(g_wic_decoder_lock);
    auto &live = wic_live_decoders();
    if (!live.count(static_cast<const void *>(d))) return nullptr;
    Decoder *dec = static_cast<Decoder *>(d);
    return dec->try_addref() ? dec : nullptr;
}

std::shared_ptr<wic_bytes> wic_decoder_bytes(IWICBitmapDecoder_ *d)
{
    Decoder *dec = wic_decoder_try_pin(d);
    if (!dec) return nullptr;
    std::shared_ptr<wic_bytes> data;
    {
        tt::SysvScopedLock l(dec->lock);
        if (dec->init && dec->be) data = dec->be->data;
    }
    dec->Release();
    return data;
}

IStream_ *wic_decoder_backing_stream(IWICBitmapDecoder_ *d)
{
    Decoder *dec = wic_decoder_try_pin(d);
    if (!dec) return nullptr;
    tt::UnwindUndo dec_undo(dec, [](void *p) { if (p) static_cast<Decoder *>(p)->Release(); });
    IStream_ *s = nullptr;
    {
        tt::SysvScopedLock l(dec->lock);
        if (dec->init) s = dec->stream;
    }
    if (s && !tt::com_addref_safe(s)) s = nullptr;
    dec_undo.end();
    dec->Release();
    return s;
}

IStream_ *wic_frame_backing_stream(IWICBitmapFrameDecode_ *f)
{
    if (!f) return nullptr;
    Decoder *dec = nullptr;
    {
        tt::SysvScopedLock l(g_wic_frame_lock);
        if (wic_live_frames().count(static_cast<const void *>(f))) {
            Frame *fr = static_cast<Frame *>(f);
            if (fr->dec && fr->dec->try_addref()) dec = fr->dec;
        }
    }
    if (!dec) return nullptr;
    tt::UnwindUndo dec_undo(dec, [](void *p) { if (p) static_cast<Decoder *>(p)->Release(); });
    IStream_ *s = nullptr;
    {
        tt::SysvScopedLock l(dec->lock);
        if (dec->init) s = dec->stream;
    }
    if (s && !tt::com_addref_safe(s)) s = nullptr;
    dec_undo.end();
    dec->Release();
    return s;
}
