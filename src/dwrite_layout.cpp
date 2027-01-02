/*
 * DirectWrite text formats and layouts: IDWriteTextFormat, IDWriteTextLayout (also the GDI-compatible
 * one) and the ellipsis trimming sign.
 *
 * A layout keeps its formatting as ranges over [0, ~0u) (past the end too, as Windows reports them).
 * Its analysis runs on first use after a text or formatting change: the text analyzer's script runs,
 * bidi levels and line breakpoints; fonts per character (the range's family, else a fallback face
 * the layout already uses, else fontconfig's for the character); shaped runs of at most 4k
 * characters (GetGlyphs and the natural or GDI-compatible placements); clusters. A change of the
 * box, alignment, wrapping, trimming or line spacing keeps those and redoes only the lines: greedy breaking at the
 * analyzer's opportunities (WRAP and EMERGENCY_BREAK also break inside a word that does not fit,
 * WHOLE_WORD never, CHARACTER at any cluster), whitespace hanging at line ends, mandatory breaks at
 * newlines, line heights from the fonts on the line (or the uniform/proportional spacing), bidi
 * reordering of a line's runs (UAX #9 L1 for trailing whitespace, L2), alignment (leading,
 * trailing, center, justified on whitespace) and paragraph alignment. Trimming cuts a line that
 * is wider than the box, or the last line that fits its height, at a cluster or word boundary and
 * draws the sign after it. Draw hands glyph runs, underlines, strikethroughs and inline objects to
 * the renderer in visual order; hit testing and metrics work on the same clusters.
 * Vertical text (TOP_TO_BOTTOM/BOTTOM_TO_TOP reading, LEFT_TO_RIGHT/RIGHT_TO_LEFT flow) is laid out as
 * horizontal lines along the box's height, each run upright (sideways glyphs) or turned as
 * AnalyzeVerticalGlyphOrientation says (BOTTOM_TO_TOP: all turned a quarter left) and centred on the
 * line's baseline, then turned onto the page for Draw (IDWriteTextRenderer1 gets the orientation
 * angles), the metrics and hit testing. Reading and flow directions that are not perpendicular fail
 * with DWRITE_E_FLOWDIRECTIONCONFLICTS. IDWriteTextFormat1
 * (formats and layouts): vertical glyph orientation, last-line wrapping, optical alignment, font fallback.
 * IDWriteTextFormat2: line spacing with leading distribution and line gap usage. IDWriteTextLayout1-3: pair
 * kerning and character spacing per range (in shaping: the 'kern' feature, ApplyCharacterSpacing on each run),
 * DWRITE_TEXT_METRICS1, DWRITE_LINE_METRICS1, InvalidateLayout.
 * Not yet: trimming delimiters, IDWriteTextFormat3/IDWriteTextLayout4 (font axes).
 */
#include "dwrite.h"
#include "util/com_box.h"
#include "util/com_publish.h"
#include "util/com_slots.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/retire_drain.h"
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif
/* Non-COMDAT WINAPI guest probe/poke helpers: keep tt_peek_table relocations strictly in plain .text
 * while letting WINAPI COM methods avoid SysV XMM6-15 spills and stack canaries. */
static __attribute__((noinline, used)) bool WINAPI TT_NOSP dw_peek_copy(void *dst, const void *src, size_t n)
{
    return tt_peek_copy(dst, src, n);
}
static __attribute__((noinline, used)) bool WINAPI TT_NOSP dw_poke_copy(void *dst, const void *src, size_t n)
{
    return tt_poke_copy(dst, src, n);
}
static __attribute__((noinline, used)) bool WINAPI TT_NOSP dw_poke_zero(void *dst, size_t n)
{
    size_t written = 0;
    return tt_poke_zero(dst, n, &written) && written == n;
}
static inline __attribute__((always_inline)) bool dw_poke_u32(void *dst, uint32_t v)
{
    return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(dst), v);
}
static inline __attribute__((always_inline)) bool dw_poke_ptr(void *dst, void *v)
{
    return tt::com_poke_ptr_ms(reinterpret_cast<void **>(dst), v);
}
static __attribute__((noinline, used)) bool WINAPI TT_NOSP dw_writable_ms(void *p, size_t n)
{
    if (!n) return true;
    if (!p) return false;
    uintptr_t a = (uintptr_t)p, last = a + n - 1u;
    if (last < a) return false;
    for (;;) {
        if (!tt_touch_write_byte((void *)a)) return false;
        if ((a | 4095u) >= last) return true;
        a = (a | 4095u) + 1u;
    }
}
static inline __attribute__((always_inline)) bool probe_out_ptr(void **ppv) { return tt_probe_out_ptr_ms(ppv); }
template <typename T> static inline bool layout_poke(T *p, T v)
{
    if constexpr (std::is_pointer_v<T>) return dw_poke_ptr(p, (void *)v);
    else if constexpr (sizeof(T) == 4) { uint32_t u; memcpy(&u, &v, 4); return dw_poke_u32(p, u); }
    else return dw_poke_copy(p, &v, sizeof(v));
}
#include "util/unwind_lock.h"
#include "util/unwind_undo.h"
#include "util/read_once.h"
#include <math.h>
#include <map>
#include <optional>
#include <string>
#include <algorithm>
#include <unicode/ubrk.h>

TT_GUID(IID_IDWriteTextFormat, 0x9c906818, 0x31d7, 0x4fd3, 0xa1, 0x51, 0x7c, 0x5e, 0x22, 0x5d, 0xb5, 0x5a);
TT_GUID(IID_IDWriteTextLayout, 0x53737037, 0x6d14, 0x410b, 0x9b, 0xfe, 0x0b, 0x18, 0x2b, 0xb7, 0x09, 0x61);
TT_GUID(IID_IDWriteInlineObject, 0x8339fde3, 0x106f, 0x47ab, 0x83, 0x73, 0x1c, 0x62, 0x95, 0xeb, 0x10, 0xb3);

namespace tt_dwrite_layout {

typedef std::u16string ws;
bool read_wstr(const WCHAR *s, ws &out, bool *oom = nullptr)
{
    if (oom) *oom = false;
    out.clear();
    if (!s) return true;
    if (!tt_peek_guest_wstr(s, out, false, oom)) return false;
    out.resize(std::char_traits<char16_t>::length(out.c_str()));   /* guest may write NUL between count and copy */
    return true;
}
/* a locale name of the program in lower case, each character read once. false: Windows 11 refuses it (q1440.locale.*): parts of 1
 * to 8 letters or digits with one - or _ between them, the first of letters; as many as wanted, or none */
bool read_locale(const WCHAR *s, ws &out, bool *oom = nullptr)
{
    if (oom) *oom = false;
    out.clear();
    if (!s || !tt_peek_guest_wstr(s, out, false, oom)) return false;
    out.resize(std::char_traits<char16_t>::length(out.c_str()));   /* guest may write NUL between count and copy */
    size_t part = 0;
    bool first = true;
    for (char16_t &ch : out) {
        WCHAR c = (WCHAR)ch;
        WCHAR low = c >= 'A' && c <= 'Z' ? c + ('a' - 'A') : c;
        if (c == '-' || c == '_') {
            if (!part) return false;
            part = 0; first = false;
        } else if (!((low >= 'a' && low <= 'z') || (!first && c >= '0' && c <= '9')) || ++part > 8) return false;
        ch = (char16_t)low;
    }
    return part || out.empty();
}
static __attribute__((noinline)) HRESULT WINAPI TT_NOSP copy_out(const ws &s, WCHAR *buf, UINT32 size)
{
    if (!buf || size < s.size() + 1) {
        if (buf && size) {
            WCHAR z = 0;
            if (!dw_poke_copy(buf, &z, sizeof(z))) return E_INVALIDARG;
        }
        return E_NOT_SUFFICIENT_BUFFER_;
    }
    size_t bytes = 0;
    if (!tt::checked_mul(s.size() + 1, sizeof(WCHAR), &bytes) || !tt_mem_writable(buf, bytes))
        return E_INVALIDARG;
    return dw_poke_copy(buf, s.c_str(), bytes) ? S_OK : E_INVALIDARG;
}
static __attribute__((noinline)) HRESULT WINAPI TT_NOSP copy_out_range(
    const ws &s, WCHAR *buf, UINT32 size, DWRITE_TEXT_RANGE_ *r, const DWRITE_TEXT_RANGE_ *rv, bool require_buf)
{
    if (require_buf && !buf) return E_INVALIDARG;
    if (r && !tt_mem_writable(r, sizeof(*r))) return E_INVALIDARG;
    if (buf && size >= s.size() + 1) {
        size_t bytes = 0;
        if (!tt::checked_mul(s.size() + 1, sizeof(WCHAR), &bytes) || !tt_mem_writable(buf, bytes))
            return E_INVALIDARG;
    } else if (buf && size && !tt_mem_writable(buf, sizeof(WCHAR))) {
        return E_INVALIDARG;
    }
    DWRITE_TEXT_RANGE_ old_r = {};
    bool have_old_r = r && dw_peek_copy(&old_r, r, sizeof(old_r));
    if (r && !dw_poke_copy(r, rv, sizeof(*rv))) return E_INVALIDARG;
    HRESULT hr = copy_out(s, buf, size);
    if (hr == E_INVALIDARG && r && have_old_r) (void)dw_poke_copy(r, &old_r, sizeof(old_r));
    return hr;
}
static __attribute__((noinline)) bool WINAPI TT_NOSP dw_poke_u32_range(
    uint32_t *out, uint32_t val, DWRITE_TEXT_RANGE_ *r, const DWRITE_TEXT_RANGE_ *rv)
{
    if (!out || !tt_mem_writable(out, sizeof(*out)) || (r && !tt_mem_writable(r, sizeof(*r)))) return false;
    DWRITE_TEXT_RANGE_ old_r = {};
    bool have_old_r = r && dw_peek_copy(&old_r, r, sizeof(old_r));
    if (r && !dw_poke_copy(r, rv, sizeof(*rv))) return false;
    if (!dw_poke_u32(out, val)) {
        if (r && have_old_r) (void)dw_poke_copy(r, &old_r, sizeof(old_r));
        return false;
    }
    return true;
}
static __attribute__((noinline)) bool WINAPI TT_NOSP dw_poke_3f_range(
    FLOAT *a, FLOAT va, FLOAT *b, FLOAT vb, FLOAT *c, FLOAT vc, DWRITE_TEXT_RANGE_ *r, const DWRITE_TEXT_RANGE_ *rv)
{
    if (!a || !b || !c || !tt_mem_writable(a, sizeof(*a)) || !tt_mem_writable(b, sizeof(*b)) ||
        !tt_mem_writable(c, sizeof(*c)) || (r && !tt_mem_writable(r, sizeof(*r))))
        return false;
    FLOAT oa = 0, ob = 0; DWRITE_TEXT_RANGE_ old_r = {};
    bool ha = dw_peek_copy(&oa, a, sizeof(oa)), hb = dw_peek_copy(&ob, b, sizeof(ob));
    bool hr = r && dw_peek_copy(&old_r, r, sizeof(old_r));
    if (r && !dw_poke_copy(r, rv, sizeof(*rv))) return false;
    if (!layout_poke(a, va)) { if (r && hr) (void)dw_poke_copy(r, &old_r, sizeof(old_r)); return false; }
    if (!layout_poke(b, vb)) {
        if (ha) (void)layout_poke(a, oa);
        if (r && hr) (void)dw_poke_copy(r, &old_r, sizeof(old_r));
        return false;
    }
    if (!layout_poke(c, vc)) {
        if (hb) (void)layout_poke(b, ob);
        if (ha) (void)layout_poke(a, oa);
        if (r && hr) (void)dw_poke_copy(r, &old_r, sizeof(old_r));
        return false;
    }
    return true;
}
static inline __attribute__((always_inline)) bool dw_peek_iunk_slot(const void *obj, size_t slot, void **fn_out)
{
    uintptr_t oa = (uintptr_t)obj;
    if (!oa || oa + sizeof(void *) - 1u < oa) return false;
    void *vtbl = nullptr;
    if (!tt_probe_peek_copy(&vtbl, obj, sizeof(void *)) || !vtbl) return false;
    uintptr_t va = (uintptr_t)vtbl;
    size_t off = slot * sizeof(void *);
    if (va + off + sizeof(void *) - 1u < va) return false;
    void *fn = nullptr;
    if (!tt_probe_peek_copy(&fn, (const uint8_t *)vtbl + off, sizeof(void *))) return false;
    if (!tt_code_callable(fn)) return false;
    *fn_out = fn;
    return true;
}
static __attribute__((noinline)) void *WINAPI TT_NOSP dw_addref_raw(void *p)
{
    void *fn = nullptr;
    if (!dw_peek_iunk_slot(p, 1, &fn)) return nullptr;
    { tt::CallOut app; reinterpret_cast<ULONG (WINAPI *)(void *)>(fn)(p); }
    return p;
}
static __attribute__((noinline)) void WINAPI TT_NOSP dw_release_raw(void *p)
{
    void *fn = nullptr;
    if (dw_peek_iunk_slot(p, 2, &fn)) { tt::CallOut app; reinterpret_cast<ULONG (WINAPI *)(void *)>(fn)(p); }
}
static __attribute__((noinline)) IDWriteFontCollection *WINAPI dw_system_collection()
{
    return dwrite_system_collection();
}
template <class T> static inline T *addref(T *p) { return p ? static_cast<T *>(dw_addref_raw(p)) : nullptr; }
template <class T> static inline void release(T *p) { if (p) dw_release_raw(p); }
/* Host-refcounted pin box so getters can snapshot a COM pointer under mu without calling guest AddRef() under the lock,
 * while preserving exact per-AppPtr guest AddRef/Release counts on copy/destroy. */
using ObjBox = tt::ComBoxNode<void>;
static __attribute__((noinline, cold)) ObjBox *WINAPI dw_make_box(void *p) { return p ? new (std::nothrow) ObjBox(p) : nullptr; }
static __attribute__((noinline)) void WINAPI dw_drop_box(ObjBox *b)
{
    if (!b) return;
    if (__atomic_sub_fetch(&b->refs, 1, __ATOMIC_ACQ_REL) == 0) {
        void *p = b->ptr;
        delete b;
        if (p) dw_release_raw(p);
    }
}
static __attribute__((noinline)) HRESULT WINAPI dw_publish_com_out(
    tt::IUnknown *self, ObjBox *pin, bool use_sys_coll,
    void **out_ptr, void *aux_dst, const void *aux_src, size_t aux_sz)
{
    tt::UnwindUndo self_undo(self, [](void *x) { if (x && !tt_unwind_ending) static_cast<tt::IUnknown *>(x)->Release(); });
    tt::ComBoxPin<void> pin_guard(pin);
    void *target = pin ? pin->ptr : (use_sys_coll ? (void *)dw_system_collection() : nullptr);
    void *raw = target ? dw_addref_raw(target) : nullptr;
    tt::UnwindUndo raw_undo(raw, [](void *x) { if (x && !tt_unwind_ending) dw_release_raw(x); });
    pin_guard.reset();
    self_undo.back();
    self_undo.end();
    if (self) self->Release();
    raw_undo.back();
    raw_undo.end();
    if (!tt_mem_writable(out_ptr, sizeof(*out_ptr)) || (aux_dst && !tt_mem_writable(aux_dst, aux_sz))) {
        if (raw) dw_release_raw(raw);
        return E_INVALIDARG;
    }
    uint8_t old_aux[16] = {};
    bool have_old = aux_dst && aux_sz <= sizeof(old_aux) && dw_peek_copy(old_aux, aux_dst, aux_sz);
    if (aux_dst && !dw_poke_copy(aux_dst, aux_src, aux_sz)) {
        if (raw) dw_release_raw(raw);
        return E_INVALIDARG;
    }
    if (!layout_poke(out_ptr, raw)) {
        if (aux_dst && have_old) (void)dw_poke_copy(aux_dst, old_aux, aux_sz);
        if (raw) dw_release_raw(raw);
        return E_INVALIDARG;
    }
    return S_OK;
}
/* owning pointer to an object of the program: its AddRef and Release run under the layout's lock (copies of the formatting)
 * and may change the layout, and not any more in a thread that was ended (tt::CallOut). A move calls neither. */
template <class T> class AppPtr {
    T *p_ = nullptr;
    mutable ObjBox *b_ = nullptr;
public:
    AppPtr() = default;
    explicit AppPtr(T *p) : p_(p), b_(dw_make_box(p)) {}   /* adopts the reference */
    AppPtr(const AppPtr &o) : p_(addref(o.p_)), b_(dw_make_box(p_)) {}
    AppPtr(AppPtr &&o) noexcept : p_(o.p_), b_(o.b_) { o.p_ = nullptr; o.b_ = nullptr; }
    AppPtr &operator=(AppPtr o) noexcept { swap(o); return *this; }
    void swap(AppPtr &o) noexcept { std::swap(p_, o.p_); std::swap(b_, o.b_); }
    __attribute__((always_inline)) ~AppPtr()
    {
        T *p = p_; ObjBox *b = b_;
        p_ = nullptr; b_ = nullptr;
        if (b) dw_drop_box(b);
        else if (p) release(p);
    }
    ObjBox *pin_host(bool *oom = nullptr) const noexcept
    {
        if (oom) *oom = false;
        if (!p_) return nullptr;
        if (!b_) {
            b_ = dw_make_box(p_);
            if (!b_) { if (oom) *oom = true; return nullptr; }
        }
        b_->pin();
        return b_;
    }
    T *operator->() const { return p_; }
    T *get() const { return p_; }
    explicit operator bool() const { return p_ != nullptr; }
};
template <class T> static inline __attribute__((always_inline)) AppPtr<T> ref(T *p) { return AppPtr<T>(addref(p)); }
UINT16 glyph_of(IDWriteFontFace *f, UINT32 cp)
{
    if (!f) return 0;
    if (dwrite_face_data(f, nullptr)) {
        UINT16 g = 0;
        return f->GetGlyphIndices(&cp, 1, &g) ? 0 : g;
    }
    if (!tt_probe_com_slots(f, { 11 })) return 0;
    struct OneGlyphBuf { UINT32 cp; UINT16 g; };
    auto *gb = (OneGlyphBuf *)tt_heap_alloc(sizeof(OneGlyphBuf), true);
    if (!gb) return 0;
    gb->cp = cp;
    tt::UnwindUndo gb_undo(gb, tt_heap_free);
    HRESULT hr;
    { tt::CallOut app; hr = f->GetGlyphIndices(&gb->cp, 1, &gb->g); }
    UINT16 g = hr ? 0 : gb->g;
    gb_undo.end();
    tt_heap_free(gb);
    return g;
}

bool valid_weight(int w) { return w >= 1 && w <= 999; }
bool valid_style(int s) { return s >= 0 && s <= 2; }
bool valid_stretch(int s) { return s >= 1 && s <= 9; }

/* ================================================================== format */

/* Fallible COW POD buffer and refcounted immutable axis list (zero throwing STL under -fno-exceptions). */
template <class T>
class TryVec {
    struct Buf { LONG rc; size_t cap; T a[1]; };
    Buf *b_ = nullptr;
    size_t n_ = 0;
    void drop() noexcept { if (b_ && !__atomic_sub_fetch(&b_->rc, 1, __ATOMIC_ACQ_REL)) free(b_); b_ = nullptr; n_ = 0; }
public:
    TryVec() = default;
    TryVec(const TryVec &o) noexcept : b_(o.b_), n_(o.n_) { if (b_) __atomic_add_fetch(&b_->rc, 1, __ATOMIC_RELAXED); }
    TryVec &operator=(const TryVec &o) noexcept
    {
        if (this != &o) { drop(); b_ = o.b_; n_ = o.n_; if (b_) __atomic_add_fetch(&b_->rc, 1, __ATOMIC_RELAXED); }
        return *this;
    }
    TryVec(TryVec &&o) noexcept : b_(o.b_), n_(o.n_) { o.b_ = nullptr; o.n_ = 0; }
    TryVec &operator=(TryVec &&o) noexcept
    {
        if (this != &o) { drop(); b_ = o.b_; n_ = o.n_; o.b_ = nullptr; o.n_ = 0; }
        return *this;
    }
    ~TryVec() { drop(); }
    T *data() { return b_ ? b_->a : nullptr; }
    const T *data() const { return b_ ? b_->a : nullptr; }
    size_t size() const { return n_; }
    bool empty() const { return n_ == 0; }
    T *begin() { return data(); }
    T *end() { return data() + n_; }
    const T *begin() const { return data(); }
    const T *end() const { return data() + n_; }
    T &operator[](size_t i) { return b_->a[i]; }
    const T &operator[](size_t i) const { return b_->a[i]; }
    bool try_reserve(size_t need)
    {
        size_t cap = b_ ? b_->cap : 0;
        bool shared = b_ && __atomic_load_n(&b_->rc, __ATOMIC_ACQUIRE) > 1;
        if (need <= cap && !shared) return true;
        size_t min_c = need > n_ ? need : n_;
        size_t c = min_c > cap ? min_c : cap;
        size_t grow = 0;
        if (cap && tt::checked_add(cap, cap / 2, &grow) && c < grow) c = grow;
        auto alloc_buf = [](size_t cnt) -> Buf * {
            size_t abytes = 0, total = 0;
            if (!tt::checked_mul(cnt, sizeof(T), &abytes) || !tt::checked_add(offsetof(Buf, a), abytes, &total)) return nullptr;
            Buf *q = (Buf *)malloc(total);
            if (q) { q->rc = 1; q->cap = cnt; }
            return q;
        };
        Buf *q = alloc_buf(c);
        if (!q && c > min_c) { c = min_c; q = alloc_buf(c); }
        if (!q) return false;
        if (n_) memcpy(q->a, b_->a, n_ * sizeof(T));
        size_t old_n = n_;
        drop();
        b_ = q; n_ = old_n;
        return true;
    }
    bool try_resize(size_t n)
    {
        if (n && !try_reserve(n)) return false;
        if (n > n_) memset(b_->a + n_, 0, (n - n_) * sizeof(T));
        n_ = n;
        return true;
    }
    bool try_push_back(const T &v)
    {
        if (!try_reserve(n_ + 1)) return false;
        b_->a[n_++] = v;
        return true;
    }
};
struct AxisBuf {
    struct Impl { LONG rc; size_t n; DWRITE_FONT_AXIS_VALUE_ a[1]; };
    Impl *p = nullptr;
    AxisBuf() = default;
    AxisBuf(const AxisBuf &o) noexcept : p(o.p) { if (p) __atomic_add_fetch(&p->rc, 1, __ATOMIC_RELAXED); }
    AxisBuf(AxisBuf &&o) noexcept : p(o.p) { o.p = nullptr; }
    ~AxisBuf() { reset(); }
    AxisBuf &operator=(const AxisBuf &o) noexcept { if (this != &o) { reset(); p = o.p; if (p) __atomic_add_fetch(&p->rc, 1, __ATOMIC_RELAXED); } return *this; }
    AxisBuf &operator=(AxisBuf &&o) noexcept { if (this != &o) { reset(); p = o.p; o.p = nullptr; } return *this; }
    void reset() noexcept { if (p && !__atomic_sub_fetch(&p->rc, 1, __ATOMIC_ACQ_REL)) free(p); p = nullptr; }
    void clear() noexcept { reset(); }
    size_t size() const { return p ? p->n : 0; }
    bool empty() const { return !p || !p->n; }
    const DWRITE_FONT_AXIS_VALUE_ *data() const { return p ? p->a : nullptr; }
    const DWRITE_FONT_AXIS_VALUE_ &operator[](size_t i) const { return p->a[i]; }
    bool try_assign(const DWRITE_FONT_AXIS_VALUE_ *src, size_t n, bool *faulted = nullptr)
    {
        if (faulted) *faulted = false;
        reset();
        if (!n) return true;
        size_t abytes = 0, total = 0;
        if (!tt::checked_mul(n, sizeof(DWRITE_FONT_AXIS_VALUE_), &abytes) ||
            !tt::checked_add(offsetof(Impl, a), abytes, &total)) return false;
        Impl *q = (Impl *)malloc(total);
        if (!q) return false;
        q->rc = 1; q->n = n;
        if (!dw_peek_copy(q->a, src, abytes)) {
            free(q);
            if (faulted) *faulted = true;
            return false;
        }
        p = q;
        return true;
    }
};

struct FormatData {
    AppPtr<IDWriteFontCollection> coll;   /* null: the system collection */
    ws family, locale;
    int weight = 400, style = 0, stretch = 5;
    FLOAT size = 12;
    int align = 0, palign = 0, wrap = 0, reading = 0, flow = 0;
    FLOAT tab = 48;
    DWRITE_TRIMMING_ trim = { 0, 0, 0 };
    AppPtr<IDWriteInlineObject> sign;
    int spacing_method = 0; FLOAT spacing = 0, baseline = 0;
    FLOAT leading_before = 0; int gap_usage = 0;   /* IDWriteTextFormat2: DWRITE_LINE_SPACING */
    /* IDWriteTextFormat1 */
    int vorient = 0, optical = 0; BOOL last_wrap = TRUE;
    AppPtr<IDWriteFontFallback> fallback;   /* null: the system's */
    /* IDWriteTextFormat3 */
    AxisBuf axes;
    DWRITE_AUTOMATIC_FONT_AXES_ auto_axes = DWRITE_AUTOMATIC_FONT_AXES_NONE_;
};

struct Laid;
void drop_laid(Laid *p);
/* a format's or layout's lock (review 139 L5): recursive, since the analysis calls the program (inline
 * objects, the trimming sign) and that may call the layout again */
struct LayoutLock : tt::CallMutex {
    /* the depth of the call that calls the program in the middle of its work on the analysis (0: none). One from in there that
     * does the same finds it here, works in an analysis of its own, and puts the first one's back when it ends or is left */
    unsigned busy = 0;
    bool aborted = false;             /* an analysis was left half way */
    tt::IUnknown *owner = nullptr;    /* owning TextLayout (releases enter()'s AddRef on SEH unwind) */
    struct Outer { Outer *next; Laid *laid, **place; uint8_t *dirty; unsigned busy, depth; } *outer = nullptr;
    Laid *kept = nullptr;             /* the last one's own analysis, until the first one ends */
    bool pop()   /* the end of a busy call. false: it was the first one */
    {
        Outer *o = outer;
        if (!o || o->depth != depth) { busy = 0; return false; }
        if (*o->place != o->laid) *o->dirty = 1;
        *o->place = o->laid; busy = o->busy; outer = o->next;
        return true;
    }
};
static LayoutLock::Outer *g_dw_outer_retire_head = nullptr;
static void drain_retired_dw_outers();
TT_RETIRE_DRAIN_HOOK(g_dw_outer_retire_hook, drain_retired_dw_outers)
static void repush_retired_dw_outers(void *p)
{
    auto *list = static_cast<LayoutLock::Outer *>(p);
    if (!list) return;
    LayoutLock::Outer *tail = list;
    while (tail->next) tail = tail->next;
    LayoutLock::Outer *head = __atomic_load_n(&g_dw_outer_retire_head, __ATOMIC_RELAXED);
    do { tail->next = head; }
    while (!__atomic_compare_exchange_n(&g_dw_outer_retire_head, &head, list, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    tt_retire_drain_mark(&g_dw_outer_retire_hook);
}
static void drain_retired_dw_outers()
{
    if (__builtin_expect(!__atomic_load_n(&g_dw_outer_retire_head, __ATOMIC_ACQUIRE), 1)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
        tt_retire_drain_mark(&g_dw_outer_retire_hook);
        return;
    }
    tt::UnwindUndo repush_u(nullptr, repush_retired_dw_outers, /*at_end=*/true);
    LayoutLock::Outer *list = nullptr;
    {
        tt::NoStop ns;
        list = __atomic_exchange_n(&g_dw_outer_retire_head, (LayoutLock::Outer *)nullptr, __ATOMIC_ACQ_REL);
        repush_u.held(list);
    }
    while (list) {
        LayoutLock::Outer *cur = list;
        {
            tt::NoStop ns;
            list = cur->next;
            cur->next = nullptr;
            repush_u.held(list);
        }
        delete cur;
    }
    repush_u.end();
}
static void retire_dw_outer(LayoutLock::Outer *o)
{
    if (!o) return;
    LayoutLock::Outer *head = __atomic_load_n(&g_dw_outer_retire_head, __ATOMIC_RELAXED);
    do { o->next = head; }
    while (!__atomic_compare_exchange_n(&g_dw_outer_retire_head, &head, o, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    tt_retire_drain_mark(&g_dw_outer_retire_hook);
}
/* (a thread that is ended finishes the call, or ends where it would call the program: tt::CallEntry) */
struct LockGuard {
    LayoutLock &l;
    tt::CallEntry entry;
    static void drop(void *p)
    {
        LayoutLock *x = (LayoutLock *)p;
        if (!x) return;
        bool was_entered = (x->busy == x->depth);
        Laid *release_laid = nullptr;
        if (was_entered) {
            LayoutLock::Outer *o = x->outer;
            Laid **place = o ? o->place : nullptr;
            Laid *mine = place ? *place : nullptr;
            if (x->pop()) {
                if (tt_unwind_ending || tt_nosuspend) retire_dw_outer(o);
                else delete o;
                if (mine != *place) std::swap(mine, x->kept);
                release_laid = mine;
            } else {
                x->aborted = true;
                release_laid = std::exchange(x->kept, nullptr);
            }
        }
        tt::IUnknown *rel = was_entered ? x->owner : nullptr;
        x->unlock();
        if (!tt_unwind_ending) {
            if (release_laid) {
                tt::UnwindUndo rel_undo(rel, [](void *u) { if (u && !tt_unwind_ending) static_cast<tt::IUnknown *>(u)->Release(); });
                drop_laid(release_laid);
                rel_undo.end();
            }
            if (rel) rel->Release();
        }
    }
    __attribute__((always_inline)) explicit LockGuard(LayoutLock &x) : l(x), entry(drop) { entry.lock(&x, &x); }
    __attribute__((always_inline)) ~LockGuard() { entry.unlock(&l); }
    LockGuard(const LockGuard &) = delete;
    LockGuard &operator=(const LockGuard &) = delete;
};

static __attribute__((noinline)) bool WINAPI TT_NOSP dw_probe_slots_inl(void *o) { return tt_probe_com_slots(o, { 4, 5, 6 }); }
static __attribute__((noinline)) bool WINAPI TT_NOSP dw_probe_slots_fb(void *f) { return tt_probe_com_slots(f, { 3 }); }

/* the IDWriteTextFormat methods, for the format and the layout */
template <class I> struct FormatImpl : I {
    FormatData fd;
    uint8_t dirty = 1;      /* the layout's analysis is out of date; AT_WORK: being made */
    bool relayout = true;   /* its lines are */
    LayoutLock mu;          /* guards fd, the flags and a layout's state */
    HRESULT WINAPI TT_NOSP SetTextAlignment(int a) override { LockGuard g(mu); if (a < 0 || a > 3) return E_INVALIDARG; fd.align = a; relayout = true; return S_OK; }
    HRESULT WINAPI TT_NOSP SetParagraphAlignment(int a) override { LockGuard g(mu); if (a < 0 || a > 2) return E_INVALIDARG; fd.palign = a; relayout = true; return S_OK; }
    HRESULT WINAPI TT_NOSP SetWordWrapping(int w) override { LockGuard g(mu); if (w < 0 || w > 4) return E_INVALIDARG; fd.wrap = w; relayout = true; return S_OK; }
    HRESULT WINAPI TT_NOSP SetReadingDirection(int d) override { LockGuard g(mu); if (d < 0 || d > 3) return E_INVALIDARG; fd.reading = d; dirty = true; return S_OK; }
    HRESULT WINAPI TT_NOSP SetFlowDirection(int d) override { LockGuard g(mu); if (d < 0 || d > 3) return E_INVALIDARG; fd.flow = d; dirty = true; return S_OK; }
    HRESULT WINAPI TT_NOSP SetIncrementalTabStop(FLOAT t) override { LockGuard g(mu); if (!(t > 0)) return E_INVALIDARG; fd.tab = t; relayout = true; return S_OK; }
    __attribute__((noinline)) HRESULT WINAPI TT_NOSP SetTrimming(const DWRITE_TRIMMING_ *t, IDWriteInlineObject *sign) override
    {
        DWRITE_TRIMMING_ tv{};
        if (!t || !dw_peek_copy(&tv, t, sizeof tv)) return E_INVALIDARG;
        if (sign && !dw_probe_slots_inl(sign)) return E_INVALIDARG;
        if (tv.granularity < 0 || tv.granularity > 2) return E_INVALIDARG;
        AppPtr<IDWriteInlineObject> s = ref(sign);
        AppPtr<IDWriteInlineObject> old;
        {
            LockGuard g(mu);
            fd.trim = tv; old = std::move(fd.sign); fd.sign = std::move(s); relayout = true;
        }
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP SetLineSpacing(int method, FLOAT spacing, FLOAT baseline) override
    { LockGuard g(mu);
        if (method < 0 || method > 2 || !(spacing >= 0) || isnan(baseline)) return E_INVALIDARG;
        fd.spacing_method = method; fd.spacing = spacing; fd.baseline = baseline; relayout = true;
        return S_OK;
    }
    int WINAPI TT_NOSP GetTextAlignment() override { LockGuard g(mu); return fd.align; }
    int WINAPI TT_NOSP GetParagraphAlignment() override { LockGuard g(mu); return fd.palign; }
    int WINAPI TT_NOSP GetWordWrapping() override { LockGuard g(mu); return fd.wrap; }
    int WINAPI TT_NOSP GetReadingDirection() override { LockGuard g(mu); return fd.reading; }
    int WINAPI TT_NOSP GetFlowDirection() override { LockGuard g(mu); return fd.flow; }
    FLOAT WINAPI TT_NOSP GetIncrementalTabStop() override { LockGuard g(mu); return fd.tab; }
    HRESULT WINAPI TT_NOSP GetTrimming(DWRITE_TRIMMING_ *t, IDWriteInlineObject **sign) override
    {
        if (!t || !sign || !tt_mem_writable(t, sizeof *t) || !probe_out_ptr((void **)sign)) return E_INVALIDARG;
        DWRITE_TRIMMING_ tv{};
        ObjBox *pin = nullptr;
        bool oom = false;
        tt::IUnknown *self = static_cast<IDWriteTextFormat3 *>(this);
        {
            LockGuard g(mu);
            tv = fd.trim;
            pin = fd.sign.pin_host(&oom);
            if (!oom) self->AddRef();
        }
        if (oom) return E_OUTOFMEMORY;
        return dw_publish_com_out(self, pin, false, (void **)sign, t, &tv, sizeof tv);
    }
    HRESULT WINAPI TT_NOSP GetLineSpacing(int *method, FLOAT *spacing, FLOAT *baseline) override
    {
        if (!method || !spacing || !baseline ||
            !tt_mem_writable(method, sizeof *method) || !tt_mem_writable(spacing, sizeof *spacing) || !tt_mem_writable(baseline, sizeof *baseline))
            return E_INVALIDARG;
        uint32_t m_bits = 0, sp_bits = 0, bl_bits = 0;
        {
            LockGuard g(mu);
            memcpy(&m_bits, &fd.spacing_method, 4);
            memcpy(&sp_bits, &fd.spacing, 4);
            memcpy(&bl_bits, &fd.baseline, 4);
        }
        uint32_t om = 0, osp = 0;
        bool hm = dw_peek_copy(&om, method, sizeof om), hsp = dw_peek_copy(&osp, spacing, sizeof osp);
        if (!dw_poke_u32(method, m_bits)) return E_INVALIDARG;
        if (!dw_poke_u32(spacing, sp_bits)) { if (hm) (void)dw_poke_u32(method, om); return E_INVALIDARG; }
        if (!dw_poke_u32(baseline, bl_bits)) {
            if (hsp) (void)dw_poke_u32(spacing, osp);
            if (hm) (void)dw_poke_u32(method, om);
            return E_INVALIDARG;
        }
        return S_OK;
    }
    /* IDWriteTextFormat2, IDWriteTextLayout3 (the three-value form above keeps leadingBefore and the gap usage) */
    HRESULT WINAPI TT_NOSP SetLineSpacing(const DWRITE_LINE_SPACING_ *s) override
    {
        DWRITE_LINE_SPACING_ sv{};
        if (!s || !dw_peek_copy(&sv, s, sizeof sv)) return E_INVALIDARG;
        if (sv.method < 0 || sv.method > 2 || !(sv.height >= 0) || isnan(sv.baseline) || !(sv.leadingBefore >= 0 && sv.leadingBefore <= 1))
            return E_INVALIDARG;
        LockGuard g(mu);
        fd.spacing_method = sv.method; fd.spacing = sv.height; fd.baseline = sv.baseline;
        fd.leading_before = sv.leadingBefore; fd.gap_usage = sv.fontLineGapUsage; relayout = true;
        return S_OK;
    }
    __attribute__((noinline)) HRESULT WINAPI TT_NOSP GetLineSpacing(DWRITE_LINE_SPACING_ *s) override
    {
        if (!s || !tt_mem_writable(s, sizeof *s)) return E_INVALIDARG;
        DWRITE_LINE_SPACING_ sv;
        {
            LockGuard g(mu);
            sv = { fd.spacing_method, fd.spacing, fd.baseline, fd.leading_before, fd.gap_usage };
        }
        return dw_poke_copy(s, &sv, sizeof sv) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI TT_NOSP GetFontCollection(IDWriteFontCollection **c) override
    {
        if (!probe_out_ptr((void **)c)) return E_INVALIDARG;
        ObjBox *pin = nullptr;
        bool oom = false, use_sys = false;
        tt::IUnknown *self = static_cast<IDWriteTextFormat3 *>(this);
        {
            LockGuard g(mu);
            pin = fd.coll.pin_host(&oom);
            if (!oom) {
                use_sys = !pin;
                self->AddRef();
            }
        }
        if (oom) return E_OUTOFMEMORY;
        return dw_publish_com_out(self, pin, use_sys, (void **)c, nullptr, nullptr, 0);
    }
    UINT32 WINAPI TT_NOSP GetFontFamilyNameLength() override { LockGuard g(mu); return (UINT32)fd.family.size(); }
    __attribute__((noinline)) HRESULT WINAPI get_fmt_str_impl(ws FormatData::*field, WCHAR *name, UINT32 size)
    {
        ws snap;
        {
            LockGuard g(mu);
            const ws &src = fd.*field;
            if (!src.empty() && !tt::try_str_reserve(snap, src.size())) return E_OUTOFMEMORY;
            snap = src;
        }
        return copy_out(snap, name, size);
    }
    HRESULT WINAPI TT_NOSP GetFontFamilyName(WCHAR *name, UINT32 size) override { return get_fmt_str_impl(&FormatData::family, name, size); }
    int WINAPI TT_NOSP GetFontWeight() override { LockGuard g(mu); return fd.weight; }
    int WINAPI TT_NOSP GetFontStyle() override { LockGuard g(mu); return fd.style; }
    int WINAPI TT_NOSP GetFontStretch() override { LockGuard g(mu); return fd.stretch; }
    FLOAT WINAPI TT_NOSP GetFontSize() override { LockGuard g(mu); return fd.size; }
    UINT32 WINAPI TT_NOSP GetLocaleNameLength() override { LockGuard g(mu); return (UINT32)fd.locale.size(); }
    HRESULT WINAPI TT_NOSP GetLocaleName(WCHAR *name, UINT32 size) override { return get_fmt_str_impl(&FormatData::locale, name, size); }
    /* IDWriteTextFormat1 */
    HRESULT WINAPI TT_NOSP SetVerticalGlyphOrientation(int o) override { LockGuard g(mu); if (o < 0 || o > 1) return E_INVALIDARG; fd.vorient = o; dirty = true; return S_OK; }
    int WINAPI TT_NOSP GetVerticalGlyphOrientation() override { LockGuard g(mu); return fd.vorient; }
    HRESULT WINAPI TT_NOSP SetLastLineWrapping(BOOL w) override { LockGuard g(mu); fd.last_wrap = w != 0; relayout = true; return S_OK; }
    BOOL WINAPI TT_NOSP GetLastLineWrapping() override { LockGuard g(mu); return fd.last_wrap; }
    HRESULT WINAPI TT_NOSP SetOpticalAlignment(int a) override { LockGuard g(mu); if (a < 0 || a > 1) return E_INVALIDARG; fd.optical = a; relayout = true; return S_OK; }
    int WINAPI TT_NOSP GetOpticalAlignment() override { LockGuard g(mu); return fd.optical; }
    __attribute__((noinline)) HRESULT WINAPI TT_NOSP SetFontFallback(IDWriteFontFallback *f) override
    {
        if (f && !dw_probe_slots_fb(f)) return E_INVALIDARG;
        AppPtr<IDWriteFontFallback> fb = ref(f);   /* AddRef before the lock, the old one's Release after it */
        LockGuard g(mu);
        std::swap(fd.fallback, fb); dirty = true;
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetFontFallback(IDWriteFontFallback **f) override
    {
        if (!probe_out_ptr((void **)f)) return E_INVALIDARG;
        ObjBox *pin = nullptr;
        bool oom = false;
        tt::IUnknown *self = static_cast<IDWriteTextFormat3 *>(this);
        {
            LockGuard g(mu);
            pin = fd.fallback.pin_host(&oom);
            if (!oom) self->AddRef();
        }
        if (oom) return E_OUTOFMEMORY;
        return dw_publish_com_out(self, pin, false, (void **)f, nullptr, nullptr, 0);
    }
    /* IDWriteTextFormat3 */
    __attribute__((noinline)) HRESULT WINAPI set_fmt_axis_values_impl(const DWRITE_FONT_AXIS_VALUE_ *values, UINT32 count)
    {
        size_t cb = 0;
        if (count && (!values || !tt::checked_mul((size_t)count, sizeof(DWRITE_FONT_AXIS_VALUE_), &cb) || !tt_mem_readable(values, cb)))
            return E_INVALIDARG;
        AxisBuf copy;
        bool faulted = false;
        if (count && !copy.try_assign(values, count, &faulted)) return faulted ? E_INVALIDARG : E_OUTOFMEMORY;
        LockGuard g(mu);
        fd.axes = std::move(copy);
        dirty = true;
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP SetFontAxisValues(const DWRITE_FONT_AXIS_VALUE_ *values, UINT32 count) override
    {
        if (count && !values) return E_INVALIDARG;
        return set_fmt_axis_values_impl(values, count);
    }
    UINT32 WINAPI TT_NOSP GetFontAxisValueCount() override { LockGuard g(mu); return (UINT32)fd.axes.size(); }
    __attribute__((noinline)) HRESULT WINAPI get_fmt_axis_values_impl(DWRITE_FONT_AXIS_VALUE_ *values, UINT32 count)
    {
        AxisBuf copy;
        {
            LockGuard g(mu);
            if (count < fd.axes.size()) return E_NOT_SUFFICIENT_BUFFER_;
            copy = fd.axes;
        }
        size_t total_cb = 0;
        if (count) {
            if (!tt::checked_mul((size_t)count, sizeof(DWRITE_FONT_AXIS_VALUE_), &total_cb) || !tt_mem_writable(values, total_cb))
                return E_INVALIDARG;
            if (!dw_poke_zero(values, total_cb)) return E_INVALIDARG;
        }
        if (!copy.empty() && !dw_poke_copy(values, copy.data(), copy.size() * sizeof(DWRITE_FONT_AXIS_VALUE_)))
            return E_INVALIDARG;
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetFontAxisValues(DWRITE_FONT_AXIS_VALUE_ *values, UINT32 count) override
    {
        if (count && !values) return E_INVALIDARG;
        return get_fmt_axis_values_impl(values, count);
    }
    DWRITE_AUTOMATIC_FONT_AXES_ WINAPI TT_NOSP GetAutomaticFontAxes() override { LockGuard g(mu); return fd.auto_axes; }
    HRESULT WINAPI TT_NOSP SetAutomaticFontAxes(DWRITE_AUTOMATIC_FONT_AXES_ axes) override
    { LockGuard g(mu);
        /* Win11 26100: TextFormat3 accepts arbitrary automatic font axes; TextLayout4 validates flags. */
        fd.auto_axes = axes;
        dirty = true;
        return S_OK;
    }
};

struct TextFormat final : tt::Com<TextFormat, FormatImpl<IDWriteTextFormat3>> {
    LONG own_refs_ = 1;
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<TextFormat *>(p);
        if (!self || tt_unwind_ending) return;
        if (self->fd.coll || self->fd.sign || self->fd.fallback) {
            tt::UnwindUndo retry(self, destroy, false, true);
            if (self->fd.coll) { auto tmp = std::move(self->fd.coll); __atomic_signal_fence(__ATOMIC_SEQ_CST); (void)tmp; }
            if (self->fd.sign) { auto tmp = std::move(self->fd.sign); __atomic_signal_fence(__ATOMIC_SEQ_CST); (void)tmp; }
            if (self->fd.fallback) { auto tmp = std::move(self->fd.fallback); __atomic_signal_fence(__ATOMIC_SEQ_CST); (void)tmp; }
            retry.end();
        }
        delete self;
    }
    ULONG WINAPI __attribute__((no_stack_protector)) AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) destroy(this);
        return (ULONG)r;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_IDWriteTextFormat, &IID_IDWriteTextFormat1, &IID_IDWriteTextFormat2, &IID_IDWriteTextFormat3 });
    }
};

const void *format_vtable;   /* a TextFormat's, set before the first one is handed out */
void publish(TextFormat *f) { __atomic_store_n(&format_vtable, *(const void *const *)static_cast<IDWriteTextFormat *>(f), __ATOMIC_RELAXED); }
/* a name of a format of the program, which may say a length no memory is enough for, or give a name without its end */
template <class F> HRESULT read_name(UINT32 n, ws &out, F get)
{
    if (n == UINT32_MAX) return E_INVALIDARG;   /* the size with the end does not fit get's argument */
    size_t cb = 0;
    if (!tt::checked_mul((size_t)n + 1, sizeof(WCHAR), &cb)) return E_OUTOFMEMORY;
    auto *name = (WCHAR *)tt_heap_alloc(cb, true);
    if (!name) return E_OUTOFMEMORY;
    tt::UnwindUndo name_undo(name, tt_heap_free);
    HRESULT hr = get(name, n + 1) ? E_INVALIDARG : S_OK;
    name_undo.end();
    name[n] = 0;
    if (!hr && !dwrite_copy_text(out, name, std::char_traits<char16_t>::length((const char16_t *)name))) hr = E_OUTOFMEMORY;
    tt_heap_free(name);
    return hr;
}
/* the format of any IDWriteTextFormat (ours, or a layout used as a format) */
HRESULT read_format(IDWriteTextFormat *f, FormatData &d)
{
    if (!f || !tt_probe_com_iface(f, 28, true)) return E_INVALIDARG;
    const void *vt = nullptr;
    if (!dw_peek_copy(&vt, f, sizeof(vt))) return E_INVALIDARG;
    if (vt && vt == __atomic_load_n(&format_vtable, __ATOMIC_RELAXED)) {   /* one lock, not one for each of twenty getters */
        auto *own = static_cast<TextFormat *>(static_cast<IDWriteTextFormat3 *>(f));
        ObjBox *p_coll = nullptr, *p_sign = nullptr, *p_fb = nullptr;
        bool oom = false;
        {
            LockGuard g(own->mu);
            const FormatData &s = own->fd;
            if ((!s.family.empty() && !tt::try_str_reserve(d.family, s.family.size())) ||
                (!s.locale.empty() && !tt::try_str_reserve(d.locale, s.locale.size()))) {
                oom = true;
            } else {
                p_coll = s.coll.pin_host(&oom);
                if (!oom) p_sign = s.sign.pin_host(&oom);
                if (!oom) p_fb = s.fallback.pin_host(&oom);
                if (!oom) {
                    d.family = s.family; d.locale = s.locale;
                    d.weight = s.weight; d.style = s.style; d.stretch = s.stretch; d.size = s.size;
                    d.align = s.align; d.palign = s.palign; d.wrap = s.wrap; d.reading = s.reading; d.flow = s.flow;
                    d.tab = s.tab; d.trim = s.trim;
                    d.spacing_method = s.spacing_method; d.spacing = s.spacing; d.baseline = s.baseline;
                    d.leading_before = s.leading_before; d.gap_usage = s.gap_usage;
                    d.vorient = s.vorient; d.optical = s.optical; d.last_wrap = s.last_wrap;
                    d.axes = s.axes; d.auto_axes = s.auto_axes;
                    own->AddRef();
                }
            }
        }
        if (oom) {
            dw_drop_box(p_fb); dw_drop_box(p_sign); dw_drop_box(p_coll);
            return E_OUTOFMEMORY;
        }
        tt::UnwindUndo own_undo(own, [](void *x) { if (x && !tt_unwind_ending) static_cast<TextFormat *>(x)->Release(); });
        tt::ComBoxPin<void> u_coll(p_coll), u_sign(p_sign), u_fb(p_fb);
        d.coll = AppPtr<IDWriteFontCollection>(addref(u_coll ? static_cast<IDWriteFontCollection *>(u_coll.get()) : dwrite_system_collection()));
        u_coll.reset();
        d.sign = AppPtr<IDWriteInlineObject>(addref(u_sign ? static_cast<IDWriteInlineObject *>(u_sign.get()) : nullptr));
        u_sign.reset();
        d.fallback = AppPtr<IDWriteFontFallback>(addref(u_fb ? static_cast<IDWriteFontFallback *>(u_fb.get()) : nullptr));
        u_fb.reset();
        own_undo.back();
        own_undo.end();
        own->Release();
        return d.coll ? S_OK : E_INVALIDARG;
    }
    IDWriteFontCollection *c = NULL;
    HRESULT hr;
    { tt::CallOut app; hr = f->GetFontCollection(&c); }
    if (hr || !c) return E_INVALIDARG;
    if (!tt_probe_com_iface(c, 7, true)) {
        if (tt_probe_com_iface(c, 3, true)) release(c);
        return E_INVALIDARG;
    }
    d.coll = AppPtr<IDWriteFontCollection>(c);
    UINT32 fn_len = 0, loc_len = 0;
    { tt::CallOut app; fn_len = f->GetFontFamilyNameLength(); }
    hr = read_name(fn_len, d.family, [f](WCHAR *name, UINT32 size) { tt::CallOut app; return f->GetFontFamilyName(name, size); });
    if (!hr) {
        { tt::CallOut app; loc_len = f->GetLocaleNameLength(); }
        hr = read_name(loc_len, d.locale, [f](WCHAR *name, UINT32 size) { tt::CallOut app; return f->GetLocaleName(name, size); });
    }
    if (hr) return hr;
    {
        tt::CallOut app;
        d.weight = f->GetFontWeight(); d.style = f->GetFontStyle(); d.stretch = f->GetFontStretch(); d.size = f->GetFontSize();
        d.align = f->GetTextAlignment(); d.palign = f->GetParagraphAlignment(); d.wrap = f->GetWordWrapping();
        d.reading = f->GetReadingDirection(); d.flow = f->GetFlowDirection(); d.tab = f->GetIncrementalTabStop();
    }
    IDWriteInlineObject *sign = NULL;
    DWRITE_TRIMMING_ trim = d.trim;
    { tt::CallOut app; f->GetTrimming(&trim, &sign); }
    d.trim = trim;
    if (sign && !tt_probe_com_iface(sign, 7, true)) {
        if (tt_probe_com_iface(sign, 3, true)) release(sign);
        return E_INVALIDARG;
    }
    d.sign = AppPtr<IDWriteInlineObject>(sign);
    int sm = d.spacing_method; FLOAT sp = d.spacing, bl = d.baseline;
    { tt::CallOut app; f->GetLineSpacing(&sm, &sp, &bl); }
    d.spacing_method = sm; d.spacing = sp; d.baseline = bl;
    void *p = NULL;
    GUID iid1 = IID_IDWriteTextFormat1;
    { tt::CallOut app; hr = f->QueryInterface(iid1, &p); }
    if (hr == S_OK && p) {
        if (!tt_probe_com_iface(p, 36, true)) {
            if (tt_probe_com_iface(p, 3, true)) release(static_cast<tt::IUnknown *>(p));
            return E_INVALIDARG;
        }
        auto *f1 = static_cast<IDWriteTextFormat1 *>(p);
        tt::UnwindUndo f1_undo(f1, [](void *x) { release(static_cast<IDWriteTextFormat1 *>(x)); });
        IDWriteFontFallback *fb = NULL;
        HRESULT fbhr;
        {
            tt::CallOut app;
            d.vorient = f1->GetVerticalGlyphOrientation(); d.last_wrap = f1->GetLastLineWrapping(); d.optical = f1->GetOpticalAlignment();
            fbhr = f1->GetFontFallback(&fb);
        }
        tt::UnwindUndo fb_undo((fbhr == S_OK && fb) ? fb : nullptr, [](void *x) { if (x) release(static_cast<IDWriteFontFallback *>(x)); });
        f1_undo.end();
        release(f1);
        fb_undo.end();
        if (fbhr == S_OK && fb) {
            if (!tt_probe_com_iface(fb, 4, true)) {
                if (tt_probe_com_iface(fb, 3, true)) release(fb);
                return E_INVALIDARG;
            }
            d.fallback = AppPtr<IDWriteFontFallback>(fb);
        }
    }
    p = NULL;
    GUID iid2 = IID_IDWriteTextFormat2;
    { tt::CallOut app; hr = f->QueryInterface(iid2, &p); }
    if (hr == S_OK && p) {
        if (!tt_probe_com_iface(p, 38, true)) {
            if (tt_probe_com_iface(p, 3, true)) release(static_cast<tt::IUnknown *>(p));
            return E_INVALIDARG;
        }
        auto *f2 = static_cast<IDWriteTextFormat2 *>(p);
        tt::UnwindUndo f2_undo(f2, [](void *x) { release(static_cast<IDWriteTextFormat2 *>(x)); });
        DWRITE_LINE_SPACING_ ls;
        HRESULT lshr;
        { tt::CallOut app; lshr = f2->GetLineSpacing(&ls); }
        f2_undo.end();
        release(f2);
        if (lshr == S_OK) { d.leading_before = ls.leadingBefore; d.gap_usage = ls.fontLineGapUsage; }
    }
    p = NULL;
    GUID iid3 = IID_IDWriteTextFormat3;
    { tt::CallOut app; hr = f->QueryInterface(iid3, &p); }
    if (hr == S_OK && p) {
        if (!tt_probe_com_iface(p, 43, true)) {
            if (tt_probe_com_iface(p, 3, true)) release(static_cast<tt::IUnknown *>(p));
            return E_INVALIDARG;
        }
        auto *f3 = static_cast<IDWriteTextFormat3 *>(p);
        tt::UnwindUndo f3_undo(f3, [](void *x) { release(static_cast<IDWriteTextFormat3 *>(x)); });
        UINT32 na = 0;
        { tt::CallOut app; na = f3->GetFontAxisValueCount(); }
        if (na) {
            size_t gbytes = 0;
            if (!tt::checked_mul((size_t)na, sizeof(DWRITE_FONT_AXIS_VALUE_), &gbytes)) { f3_undo.end(); release(f3); return E_OUTOFMEMORY; }
            auto *gax = (DWRITE_FONT_AXIS_VALUE_ *)tt_heap_alloc(gbytes, true);
            if (!gax) { f3_undo.end(); release(f3); return E_OUTOFMEMORY; }
            tt::UnwindUndo gax_undo(gax, tt_heap_free);
            HRESULT axhr;
            { tt::CallOut app; axhr = f3->GetFontAxisValues(gax, na); }
            gax_undo.end();
            bool ok_copy = true;
            if (!FAILED(axhr)) ok_copy = d.axes.try_assign(gax, na);
            else d.axes.clear();
            tt_heap_free(gax);
            if (!ok_copy) { f3_undo.end(); release(f3); return E_OUTOFMEMORY; }
        }
        { tt::CallOut app; d.auto_axes = f3->GetAutomaticFontAxes(); }
        f3_undo.end();
        release(f3);
    }
    return S_OK;
}

/* the first font of a family in a collection matching weight/style/stretch */
IDWriteFont *find_font(IDWriteFontCollection *c, const ws &family, int weight, int style, int stretch)
{
    UINT32 i = 0; BOOL ex = FALSE;
    if (!c || !tt_probe_com_slots(c, { 4, 5 })) return NULL;
    size_t fbytes = (family.size() + 1) * sizeof(WCHAR);
    auto *gfam = (WCHAR *)tt_heap_alloc(fbytes, false);
    if (!gfam) return NULL;
    memcpy(gfam, family.c_str(), fbytes);
    tt::UnwindUndo gfam_undo(gfam, tt_heap_free);
    HRESULT fhr;
    { tt::CallOut app; fhr = c->FindFamilyName(gfam, &i, &ex); }
    gfam_undo.end();
    tt_heap_free(gfam);
    if (fhr || !ex) return NULL;
    IDWriteFontFamily *fam = NULL; IDWriteFont *font = NULL;
    { tt::CallOut app; if (c->GetFontFamily(i, &fam) || !fam) return NULL; }
    if (!tt_probe_com_slots(fam, { 7 })) { release(fam); return NULL; }
    {
        tt::UnwindUndo fam_undo(fam, [](void *p) { release(static_cast<IDWriteFontFamily *>(p)); });
        { tt::CallOut app; fam->GetFirstMatchingFont(weight, stretch, style, &font); }
        fam_undo.end();
    }
    release(fam);
    if (font && !tt_probe_com_slots(font, { 12, 13 })) { release(font); return NULL; }
    return font;
}
/* a face that shows cp in the requested family, else fontconfig's fallback for it */
IDWriteFontFace *face_for(IDWriteFontCollection *c, const ws &family, int weight, int style, int stretch, UINT32 cp, const ws &locale = ws())
{
    IDWriteFont *font = find_font(c, family, weight, style, stretch);
    BOOL has = FALSE;
    if (font && cp) {
        if (tt_probe_com_slots(font, { 12 })) {
            tt::UnwindUndo f_undo(font, [](void *p) { release(static_cast<IDWriteFont *>(p)); });
            { tt::CallOut app; if (font->HasCharacter(cp, &has)) has = FALSE; }
            f_undo.end();
        }
        if (!has) { release(font); font = NULL; }
    }
    if (!font && dwrite_fallback_font((const WCHAR *)family.c_str(), (const WCHAR *)locale.c_str(), cp ? cp : 'a', weight, style, stretch, &font)) font = NULL;
    if (!font) font = find_font(c, family, weight, style, stretch);
    if (!font) return NULL;
    if (!tt_probe_com_slots(font, { 13 })) { release(font); return NULL; }
    IDWriteFontFace *face = NULL;
    {
        tt::UnwindUndo f_undo(font, [](void *p) { release(static_cast<IDWriteFont *>(p)); });
        { tt::CallOut app; font->CreateFontFace(&face); }
        f_undo.end();
    }
    release(font);
    if (face && !tt_probe_com_slots(face, { 8, 10, 11 })) { release(face); return NULL; }
    return face;
}

/* ================================================================== ellipsis trimming sign */

template <size_t SBO>
struct DrawGuestBuf {
    alignas(8) uint8_t sbo[SBO];
    uint8_t *heap = nullptr;
    size_t heap_cap = 0;
    bool sbo_ok = false;
    tt::UnwindUndo undo;
    static void free_cb(void *p) { if (p && !tt_unwind_ending) tt_heap_free(p); }
    [[gnu::always_inline]] DrawGuestBuf() noexcept : undo(nullptr, free_cb)
    {
        uintptr_t p = (uintptr_t)sbo;
        uintptr_t umax = tt_probe_user_max();
        bool on_host = ::tt_syscall_on_stack(p);
#ifdef __x86_64__
        on_host = on_host || tt::tt_ntb_on_stack_fn(p);
#endif
        sbo_ok = !on_host && p <= umax && umax - p >= SBO - 1u;
    }
    uint8_t *acquire(size_t need, bool zero) noexcept
    {
        if (sbo_ok && need <= SBO) {
            if (zero && need) memset(sbo, 0, need);
            return sbo;
        }
        if (need > heap_cap) {
            size_t cap_try = need;
            if (heap_cap && heap_cap <= SIZE_MAX / 2 && heap_cap * 2 > cap_try) cap_try = heap_cap * 2;
            uint8_t *np = (uint8_t *)tt_heap_alloc(cap_try, zero);
            if (!np && cap_try > need) { cap_try = need; np = (uint8_t *)tt_heap_alloc(cap_try, zero); }
            if (!np) return nullptr;
            uint8_t *old = heap;
            heap = np;
            heap_cap = cap_try;
            undo.held(heap);
            if (old) tt_heap_free(old);
            return heap;
        }
        if (zero && need) memset(heap, 0, need);
        return heap;
    }
    [[gnu::always_inline]] ~DrawGuestBuf() noexcept
    {
        undo.end();
        if (heap) tt_heap_free(heap);
    }
    DrawGuestBuf(const DrawGuestBuf &) = delete;
    DrawGuestBuf &operator=(const DrawGuestBuf &) = delete;
};

struct EllipsisSign final : tt::Com<EllipsisSign, IDWriteInlineObject> {
    AppPtr<IDWriteFontFace> face; FLOAT size = 12; UINT16 glyph = 0; FLOAT advance = 0, ascent = 0, descent = 0; int reading = 0;
    ws locale;
    static __attribute__((noinline, cold)) void WINAPI release_cold(EllipsisSign *e) { e->Release(); }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!probe_out_ptr(out)) return E_POINTER;
        const void *piid = &iid;
        __asm__("" : "+r"(piid));
        GUID gval;
        if (!tt_probe_read_guid_ms(piid, &gval)) return E_POINTER;
        void *res = nullptr;
        HRESULT hr = qi(gval, &res, { &IID_IDWriteInlineObject });
        if (hr == S_OK && !layout_poke(out, res)) { release_cold(this); return E_POINTER; }
        return hr;
    }
    __attribute__((noinline)) HRESULT WINAPI draw_impl(void *ctx, IDWriteTextRenderer *r, FLOAT x, FLOAT y, BOOL sideways, BOOL rtl)
    {
        if (!tt_probe_com_iface(r, 10, true)) return E_INVALIDARG;
        if (!face) return S_OK;
        struct EllDrawBuf {
            DWRITE_GLYPH_RUN_ run;
            DWRITE_GLYPH_RUN_DESCRIPTION_ desc;
            DWRITE_GLYPH_OFFSET_ off;
            FLOAT advance;
            UINT16 glyph;
            UINT16 cluster;
            WCHAR ell[2];
        };
        size_t loc_bytes = (locale.size() + 1) * sizeof(WCHAR);
        DrawGuestBuf<256> gscratch;
        auto *gb = (EllDrawBuf *)gscratch.acquire(sizeof(EllDrawBuf) + loc_bytes, true);
        if (!gb) return E_OUTOFMEMORY;
        WCHAR *gloc = (WCHAR *)(gb + 1);
        memcpy(gloc, locale.c_str(), loc_bytes);
        gb->off = { 0, 0 };
        gb->advance = advance;
        gb->glyph = glyph;
        gb->cluster = 0;
        gb->ell[0] = 0x2026; gb->ell[1] = 0;
        gb->run = { face.get(), size, 1, &gb->glyph, &gb->advance, &gb->off, sideways, rtl ? 1u : 0u };
        gb->desc = { gloc, gb->ell, 1, &gb->cluster, 0 };
        HRESULT hr;
        { tt::CallOut app; hr = r->DrawGlyphRun(ctx, rtl ? x + gb->advance : x, y, 0 /* NATURAL */, &gb->run, &gb->desc, NULL); }
        return hr;
    }
    HRESULT WINAPI TT_NOSP Draw(void *ctx, IDWriteTextRenderer *r, FLOAT x, FLOAT y, BOOL sideways, BOOL rtl, tt::IUnknown *effect) override
    {
        (void)effect;
        if (!r) return E_INVALIDARG;
        return draw_impl(ctx, r, x, y, sideways, rtl);
    }
    HRESULT WINAPI TT_NOSP GetMetrics(DWRITE_INLINE_OBJECT_METRICS_ *m) override
    {
        if (!m || !tt_mem_writable(m, sizeof *m)) return E_INVALIDARG;
        DWRITE_INLINE_OBJECT_METRICS_ v = { advance, 0.0f, 0.0f, FALSE };
        return dw_poke_copy(m, &v, sizeof v) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI TT_NOSP GetOverhangMetrics(DWRITE_OVERHANG_METRICS_ *m) override
    {
        if (!m || !tt_mem_writable(m, sizeof *m)) return E_INVALIDARG;
        DWRITE_OVERHANG_METRICS_ v = { 0, 0, 0, 0 };
        return dw_poke_copy(m, &v, sizeof v) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI TT_NOSP GetBreakConditions(int *before, int *after) override
    {
        if (!before || !after || !tt_mem_writable(before, sizeof *before) || !tt_mem_writable(after, sizeof *after))
            return E_INVALIDARG;
        if (!layout_poke(before, (int)DWRITE_BREAK_NEUTRAL) || !layout_poke(after, (int)DWRITE_BREAK_NEUTRAL))
            return E_INVALIDARG;
        return S_OK;
    }
};

/* ================================================================== layout */

struct RangeObjects {
    AppPtr<IDWriteFontCollection> coll;
    AppPtr<tt::IUnknown> effect;
    AppPtr<IDWriteInlineObject> inl;
    AppPtr<IDWriteTypography> typo;
};
struct RangeValues {
    ws family, locale;
    int weight, style, stretch;
    FLOAT size;
    BOOL underline = FALSE, strike = FALSE;
    BOOL kern = FALSE;                         /* IDWriteTextLayout1 */
    FLOAT lead = 0, trail = 0, min_adv = 0;
    AxisBuf axes; /* IDWriteTextLayout4 */
};
struct Props : RangeObjects, RangeValues {
    __attribute__((always_inline)) static bool same_name(const ws &a, const ws &b) { return a.size() == b.size() && !memcmp(a.data(), b.data(), a.size() * 2); }
    bool same_font(const Props &o) const
    {
        /* the names last: neighbours differ in something cheaper as a rule */
        if (!(effect.get() == o.effect.get() && size == o.size && weight == o.weight && style == o.style && stretch == o.stretch &&
              underline == o.underline && strike == o.strike && coll.get() == o.coll.get() && inl.get() == o.inl.get() && typo.get() == o.typo.get() &&
              kern == o.kern && lead == o.lead && trail == o.trail && min_adv == o.min_adv && axes.size() == o.axes.size() &&
              same_name(family, o.family) && same_name(locale, o.locale)))
            return false;
        for (size_t i = 0; i < axes.size(); i++)
            if (axes[i].axisTag != o.axes[i].axisTag || axes[i].value != o.axes[i].value) return false;
        return true;
    }
};
struct Span { UINT32 start; Props p; };   /* formatting from start to the next span */

/* a shaped run (logical) */
struct Run {
    UINT32 start, len;
    int props;                                /* index into the spans */
    AppPtr<IDWriteFontFace> face;
    DWRITE_SCRIPT_ANALYSIS_ sa;
    UINT8 level;                              /* for reordering (upright runs of vertical text: even) */
    bool rtl = false;                         /* shaped right to left */
    bool side = false; int angle = 0;         /* vertical text: a sideways (upright) run, DWRITE_GLYPH_ORIENTATION_ANGLE */
    FLOAT em = 0;                             /* font size: the range's, times a fallback's scale */
    FLOAT shift = 0;                          /* vertical text: the run's baseline below the line's (central) one */
    TryVec<UINT16> clusters, glyphs;          /* clusters: per character, relative to the run */
    TryVec<FLOAT> adv;
    TryVec<DWRITE_GLYPH_OFFSET_> off;
    TryVec<DWRITE_SHAPING_GLYPH_PROPERTIES_> gprops;
    FLOAT ascent = 0, descent = 0, gap = 0, cap_height = 0;   /* DIPs */
    FLOAT ul_pos = 0, ul_thick = 0, st_pos = 0, st_thick = 0;
    bool inline_obj = false;
    FLOAT obj_width = 0, obj_baseline = 0;
};
struct Cluster {
    UINT32 start, len, run, g0, g1;   /* g0..g1: glyphs in the run */
    FLOAT width, natural;             /* width as laid out (tabs, justification), shaped width */
    bool can_wrap, ws, newline, soft_hyphen, rtl;
    UINT8 level;
    /* placement */
    UINT32 line = 0; FLOAT x = 0; bool visible = true;
};
struct Seg { UINT32 run, c0, c1; UINT8 level; FLOAT x, width; };   /* a line's visual piece: clusters c0..c1 of one run */
struct Line {
    UINT32 c0, c1;                    /* clusters (c1 exclusive) */
    UINT32 start, len, trailing_ws, newline_len;
    FLOAT width, width_ws, height, baseline, top, x;
    FLOAT lead_before, lead_after;    /* DWRITE_LINE_METRICS1: the line's room above its ascent and below its descent */
    bool trimmed = false, hidden = false, sign = false;
    bool adjusted = false;            /* a cluster's width is not its shaped width (tabs, justification) */
    UINT32 visible_end;               /* clusters drawn (trimming) */
    FLOAT sign_x = 0;
    std::vector<Seg> segs;
};

/* the analyzer's source and sink over the layout's text */
struct Analysis final : IDWriteTextAnalysisSource1 {
    const ws *text; UINT32 para_dir; const ws *locale; int vorient = 0;
    WCHAR *guest_text = nullptr;
    WCHAR *guest_locale = nullptr;
    std::vector<DWRITE_SCRIPT_ANALYSIS_> script;
    std::vector<UINT8> level;
    std::vector<DWRITE_LINE_BREAKPOINT_> breaks;
    std::vector<uint8_t> rtl, side, angle;   /* from AnalyzeVerticalGlyphOrientation (vertical text) */
    ~Analysis() { if (guest_text) tt_heap_free(guest_text); if (guest_locale) tt_heap_free(guest_locale); }
    void ensure_guest_buffers()
    {
        if (!guest_text && text) {
            size_t tb = (text->size() + 1) * sizeof(WCHAR);
            guest_text = (WCHAR *)tt_heap_alloc(tb, false);
            if (guest_text) memcpy(guest_text, text->c_str(), tb);
        }
        if (!guest_locale && locale) {
            size_t lb = (locale->size() + 1) * sizeof(WCHAR);
            guest_locale = (WCHAR *)tt_heap_alloc(lb, false);
            if (guest_locale) memcpy(guest_locale, locale->c_str(), lb);
        }
    }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &, void **out) override
    {
        return probe_out_ptr(out) ? E_NOINTERFACE : E_POINTER;
    }
    ULONG WINAPI AddRef() override { return 1; }
    ULONG WINAPI Release() override { return 1; }
    HRESULT WINAPI TT_NOSP GetTextAtPosition(UINT32 pos, const WCHAR **t, UINT32 *n) override
    {
        if (!t || !n || !dw_writable_ms(t, sizeof *t) || !dw_writable_ms(n, sizeof *n)) return E_INVALIDARG;
        size_t tlen = text ? text->size() : 0;
        const WCHAR *out_t = pos >= tlen ? NULL : (guest_text ? guest_text : (const WCHAR *)text->data()) + pos;
        UINT32 out_n = pos >= tlen ? 0u : (UINT32)(tlen - pos);
        if (!layout_poke(t, out_t) || !layout_poke(n, out_n)) return E_INVALIDARG;
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetTextBeforePosition(UINT32 pos, const WCHAR **t, UINT32 *n) override
    {
        if (!t || !n || !dw_writable_ms(t, sizeof *t) || !dw_writable_ms(n, sizeof *n)) return E_INVALIDARG;
        size_t tlen = text ? text->size() : 0;
        const WCHAR *out_t = (!pos || pos > tlen) ? NULL : (guest_text ? guest_text : (const WCHAR *)text->data());
        UINT32 out_n = (!pos || pos > tlen) ? 0u : pos;
        if (!layout_poke(t, out_t) || !layout_poke(n, out_n)) return E_INVALIDARG;
        return S_OK;
    }
    int WINAPI GetParagraphReadingDirection() override { return (int)para_dir; }
    HRESULT WINAPI TT_NOSP GetLocaleName(UINT32 pos, UINT32 *n, const WCHAR **l) override
    {
        if (!n || !l || !dw_writable_ms(n, sizeof *n) || !dw_writable_ms(l, sizeof *l)) return E_INVALIDARG;
        UINT32 tlen = text ? (UINT32)text->size() : 0;
        UINT32 out_n = pos < tlen ? tlen - pos : 0u;
        const WCHAR *out_l = guest_locale ? guest_locale : (locale ? (const WCHAR *)locale->c_str() : NULL);
        if (!layout_poke(n, out_n) || !layout_poke(l, out_l)) return E_INVALIDARG;
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetNumberSubstitution(UINT32 pos, UINT32 *n, IDWriteNumberSubstitution **s) override
    {
        /* Win11 26100 (p8s3/dw_numsubst): IDWriteTextLayout does not auto-synthesize locale number substitution. */
        if (!n || !s || !tt_mem_writable(n, sizeof *n) || !probe_out_ptr((void **)s)) return E_INVALIDARG;
        UINT32 tlen = text ? (UINT32)text->size() : 0;
        UINT32 out_n = pos < tlen ? tlen - pos : 0;
        if (!layout_poke(n, out_n)) return E_INVALIDARG;
        return S_OK;
    }
    /* the format's orientation over runs of one bidi level */
    HRESULT WINAPI TT_NOSP GetVerticalGlyphOrientation(UINT32 pos, UINT32 *n, int *o, UINT8 *l) override
    {
        if (!n || !o || !l || !dw_writable_ms(n, sizeof *n) || !dw_writable_ms(o, sizeof *o) || !dw_writable_ms(l, sizeof *l))
            return E_INVALIDARG;
        UINT32 e = pos;
        while (e < level.size() && level[e] == level[pos]) e++;
        UINT32 out_n = e - pos;
        UINT8 out_l = pos < level.size() ? level[pos] : 0;
        if (!layout_poke(n, out_n) || !layout_poke(o, vorient) || !layout_poke(l, out_l)) return E_INVALIDARG;
        return S_OK;
    }
};
struct AnalysisSink final : IDWriteTextAnalysisSink1 {
    Analysis *a;
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &, void **out) override
    {
        return probe_out_ptr(out) ? E_NOINTERFACE : E_POINTER;
    }
    ULONG WINAPI AddRef() override { return 1; }
    ULONG WINAPI Release() override { return 1; }
    HRESULT WINAPI TT_NOSP SetScriptAnalysis(UINT32 pos, UINT32 len, const DWRITE_SCRIPT_ANALYSIS_ *sa) override
    {
        auto *dst = a->script.data() + pos;
        DWRITE_SCRIPT_ANALYSIS_ v = *sa;
        for (UINT32 i = 0; i < len; i++) {
            dst[i] = v;
            __asm__ volatile("" : "+r"(dst) :: "memory");
        }
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP SetLineBreakpoints(UINT32 pos, UINT32 len, const DWRITE_LINE_BREAKPOINT_ *bp) override
    {
        if (len && bp && pos < a->breaks.size()) {
            size_t cnt = std::min<size_t>(len, a->breaks.size() - pos);
            auto *dst = a->breaks.data() + pos;
            for (size_t i = 0; i < cnt; i++) {
                dst[i] = bp[i];
                __asm__ volatile("" : "+r"(dst) :: "memory");
            }
        }
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP SetBidiLevel(UINT32 pos, UINT32 len, UINT8, UINT8 r) override
    {
        UINT8 *dst = a->level.data() + pos;
        for (UINT32 i = 0; i < len; i++) {
            dst[i] = r;
            __asm__ volatile("" : "+r"(dst) :: "memory");
        }
        return S_OK;
    }
    HRESULT WINAPI SetNumberSubstitution(UINT32, UINT32, IDWriteNumberSubstitution *) override { return S_OK; }
    HRESULT WINAPI TT_NOSP SetGlyphOrientation(UINT32 pos, UINT32 len, int angle, UINT8 level, BOOL side, BOOL rtl) override
    {
        size_t lim = a->level.size();
        UINT8 *lv = a->level.data();
        uint8_t *rt = a->rtl.data(), *sd = a->side.data(), *ag = a->angle.data();
        uint8_t rv = rtl != 0, sv = side != 0, av = (uint8_t)angle;
        for (UINT32 i = pos; i < pos + len && i < lim; i++) {
            lv[i] = level; rt[i] = rv; sd[i] = sv; ag[i] = av;
            __asm__ volatile("" : "+r"(lv) :: "memory");
        }
        return S_OK;
    }
};

UINT32 cp_at(const ws &t, UINT32 i)
{
    char16_t c = t[i];
    if (c >= 0xD800 && c < 0xDC00 && i + 1 < t.size() && t[i + 1] >= 0xDC00 && t[i + 1] < 0xE000) return 0x10000 + ((c - 0xD800) << 10) + (t[i + 1] - 0xDC00);
    return c;
}
/* break conditions between two neighbours: MUST wins, then MAY_NOT, then CAN; two NEUTRALs can break */
int combine(int after, int before)
{
    if (after == DWRITE_BREAK_MUST || before == DWRITE_BREAK_MUST) return DWRITE_BREAK_MUST;
    if (after == DWRITE_BREAK_MAY_NOT || before == DWRITE_BREAK_MAY_NOT) return DWRITE_BREAK_MAY_NOT;
    return DWRITE_BREAK_CAN;
}

struct Ink {
    FLOAT l = 0, t = 0, r = 0, b = 0; bool any = false;
    void add(FLOAT x0, FLOAT y0, FLOAT x1, FLOAT y1)
    {
        if (!any) { l = x0; t = y0; r = x1; b = y1; any = true; }
        else { l = std::min(l, x0); t = std::min(t, y0); r = std::max(r, x1); b = std::max(b, y1); }
    }
};
/* a layout's analysis: what Draw, the metrics and hit testing read. Draw holds a reference and runs
 * without the layout's lock, so the program's renderer (or another thread) may change and re-analyse
 * the layout meanwhile: the analysis is then redone in a new one (copy on write), never in the one
 * being drawn. */
struct LaidData {
    std::vector<Span> spans;           /* the formatting the runs were made from (Run::props) */
    std::vector<Run> runs;
    std::vector<Cluster> cl;
    std::vector<Line> lines;
    FLOAT top = 0, height = 0;
    UINT32 max_level = 0;
    int reading = 0, flow = 0;         /* the format's, when the lines were made */
    AppPtr<IDWriteInlineObject> sign;
    DWRITE_INLINE_OBJECT_METRICS_ sign_m = {};
    DWRITE_TEXT_METRICS_ tm = {};
    FLOAT height_ws = 0;               /* DWRITE_TEXT_METRICS1 */
    Ink ink; bool inked = false;       /* the text's, once GetOverhangMetrics has asked the fonts for it */
};
struct Laid : LaidData {
    std::atomic<int> refs{1};
    Laid() = default;
    explicit Laid(const LaidData &d) : LaidData(d) {}
};
class LaidRef {
    Laid *p_;
public:
    LaidRef() : p_(new (std::nothrow) Laid()) {}
    explicit LaidRef(Laid *p) : p_(p) {}
    LaidRef(const LaidRef &o) : p_(o.p_) { if (p_) p_->refs.fetch_add(1, std::memory_order_relaxed); }
    LaidRef &operator=(const LaidRef &) = delete;
    ~LaidRef() { drop(p_); }
    static void drop(Laid *p) { if (p && p->refs.fetch_sub(1, std::memory_order_acq_rel) == 1) delete p; }
    Laid *operator->() const { return p_; }
    Laid *get() const { return p_; }
    Laid **place() { return &p_; }
    void reset(Laid *p) { Laid *o = p_; p_ = p; drop(o); }
    bool shared() const { return p_ && p_->refs.load(std::memory_order_acquire) > 1; }
};
void drop_laid(Laid *p) { LaidRef::drop(p); }

/* a layout is also an IDWriteTextFormat3 (a second vtable: FormatImpl's methods implement both) */
struct LayoutIfaces : IDWriteTextLayout4, IDWriteTextFormat3 {};
struct TextLayout final : tt::Com<TextLayout, FormatImpl<LayoutIfaces>> {
    LONG own_refs_ = 1;
    ws text;                           /* never changes */
    FLOAT maxw = 0, maxh = 0;
    int mode = 0; FLOAT ppd = 1; DWRITE_MATRIX_ xform = { 1, 0, 0, 1, 0, 0 }; bool has_xform = false;
    std::map<UINT32, Props> spans;
    LaidRef L;                         /* the analysis (under mu) */
    bool lost = false;                 /* the program changed the text's formatting while it was made: seen with the next change */

    TextLayout() { mu.owner = static_cast<IDWriteTextLayout4 *>(this); }

    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<TextLayout *>(p);
        if (!self || tt_unwind_ending) return;
        tt::UnwindUndo retry(self, destroy, false, true);
        self->settle();
        /* the last Release of a program's object may still ask the layout (q1440.effect.layout_Release.Release.GetMetrics), or
         * take and give back a reference to it: keep own_refs_ >= 1 while draining so nested Release() never re-enters destroy(). */
        if (__atomic_load_n(&self->own_refs_, __ATOMIC_ACQUIRE) == 0)
            __atomic_store_n(&self->own_refs_, 1, __ATOMIC_RELEASE);
        unsigned c;
        do {
            c = self->changes;
            self->dirty = true;
            while (Laid *lp = self->L.get()) {
                if (!lp->runs.empty()) {
                    if (lp->runs.back().face) { auto tmp = std::move(lp->runs.back().face); __atomic_signal_fence(__ATOMIC_SEQ_CST); (void)tmp; continue; }
                    lp->runs.pop_back();
                    continue;
                }
                if (!lp->spans.empty()) {
                    Span &sp = lp->spans.back();
                    if (sp.p.coll) { auto tmp = std::move(sp.p.coll); __atomic_signal_fence(__ATOMIC_SEQ_CST); (void)tmp; continue; }
                    if (sp.p.effect) { auto tmp = std::move(sp.p.effect); __atomic_signal_fence(__ATOMIC_SEQ_CST); (void)tmp; continue; }
                    if (sp.p.inl) { auto tmp = std::move(sp.p.inl); __atomic_signal_fence(__ATOMIC_SEQ_CST); (void)tmp; continue; }
                    if (sp.p.typo) { auto tmp = std::move(sp.p.typo); __atomic_signal_fence(__ATOMIC_SEQ_CST); (void)tmp; continue; }
                    lp->spans.pop_back();
                    continue;
                }
                if (lp->sign) { auto tmp = std::move(lp->sign); __atomic_signal_fence(__ATOMIC_SEQ_CST); (void)tmp; continue; }
                lp->cl.clear();
                lp->lines.clear();
                break;
            }
            if (self->fd.coll) { auto tmp = std::move(self->fd.coll); __atomic_signal_fence(__ATOMIC_SEQ_CST); (void)tmp; }
            if (self->fd.sign) { auto tmp = std::move(self->fd.sign); __atomic_signal_fence(__ATOMIC_SEQ_CST); (void)tmp; }
            if (self->fd.fallback) { auto tmp = std::move(self->fd.fallback); __atomic_signal_fence(__ATOMIC_SEQ_CST); (void)tmp; }
            for (auto it = self->spans.begin(); it != self->spans.end(); ) {
                UINT32 at = it->first;
                if (it->second.coll) { auto tmp = std::move(it->second.coll); __atomic_signal_fence(__ATOMIC_SEQ_CST); (void)tmp; it = self->spans.lower_bound(at); continue; }
                if (it->second.effect) { auto tmp = std::move(it->second.effect); __atomic_signal_fence(__ATOMIC_SEQ_CST); (void)tmp; it = self->spans.lower_bound(at); continue; }
                if (it->second.inl) { auto tmp = std::move(it->second.inl); __atomic_signal_fence(__ATOMIC_SEQ_CST); (void)tmp; it = self->spans.lower_bound(at); continue; }
                if (it->second.typo) { auto tmp = std::move(it->second.typo); __atomic_signal_fence(__ATOMIC_SEQ_CST); (void)tmp; it = self->spans.lower_bound(at); continue; }
                it = self->spans.upper_bound(at);
            }
            self->settle();
        } while (c != self->changes || (self->L.get() && (!self->L->spans.empty() || !self->L->runs.empty() || self->L->sign)) || self->fd.coll || self->fd.sign || self->fd.fallback);
        retry.end();
        delete self;
    }
    ULONG WINAPI __attribute__((no_stack_protector)) AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) destroy(this);
        return (ULONG)r;
    }
    ~TextLayout() = default;
    /* an analysis that was left half way may have left L as anything: it stays behind */
    void settle() { if (__builtin_expect(mu.aborted, 0)) renew(); }
    void settle_sysv() { if (__builtin_expect(mu.aborted, 0)) renew_sysv(); }
    __attribute__((noinline, cold)) void renew_sysv() { mu.aborted = false; dirty = 1; new (&L) LaidRef(); }
    __attribute__((noinline, cold)) void WINAPI renew() { renew_sysv(); }
    static __attribute__((noinline, cold)) void WINAPI release_cold(TextLayout *l) { l->Release(); }
    __attribute__((noinline)) HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!probe_out_ptr(out)) return E_POINTER;
        const GUID *piid = tt_refiid_ptr(iid);
        GUID gval{};
        if (!tt_probe_read_guid_ms(piid, &gval)) return E_POINTER;
        if (gval == IID_IDWriteTextFormat || gval == IID_IDWriteTextFormat1 || gval == IID_IDWriteTextFormat2 || gval == IID_IDWriteTextFormat3) {
            AddRef();
            void *res = static_cast<IDWriteTextFormat3 *>(this);
            if (!layout_poke(out, res)) { release_cold(this); return E_POINTER; }
            return S_OK;
        }
        void *res = nullptr;
        HRESULT hr = qi(gval, &res, { &IID_IDWriteTextLayout, &IID_IDWriteTextLayout1,
            &IID_IDWriteTextLayout2, &IID_IDWriteTextLayout3, &IID_IDWriteTextLayout4 });
        if (hr == S_OK && !layout_poke(out, res)) { release_cold(this); return E_POINTER; }
        return hr;
    }
    HRESULT WINAPI SetAutomaticFontAxes(DWRITE_AUTOMATIC_FONT_AXES_ axes) override
    { LockGuard g(mu);
        if (axes != DWRITE_AUTOMATIC_FONT_AXES_NONE_ && axes != DWRITE_AUTOMATIC_FONT_AXES_OPTICAL_SIZE_) return E_INVALIDARG;
        fd.auto_axes = axes;
        dirty = true;
        return S_OK;
    }

    /* A call that reads the analysis: LockGuard, and once it calls the program (enter) a reference to the layout, whose last one
     * the program may release in there */
    template<bool Sysv = false>
    struct ReadingT {
        struct Held { TextLayout *t = nullptr; ~Held() { if (__builtin_expect(t != nullptr, 0)) { if constexpr (Sysv) t->Release(); else let_go(t); } } } held;   /* released after the lock */
        LockGuard g;
        TextLayout &t;
        __attribute__((always_inline)) explicit ReadingT(TextLayout &l) : g(l.mu), t(l) {}
        __attribute__((always_inline)) ~ReadingT() { if (__builtin_expect(t.mu.busy == t.mu.depth, 0)) { if constexpr (Sysv) t.leave_sysv(); else t.leave(); held.t = &t; } }
    };
    using Reading = ReadingT<false>;
    using ReadingSysv = ReadingT<true>;
    static __attribute__((noinline, cold)) void WINAPI let_go(TextLayout *t) { t->Release(); }   /* (WINAPI: see analyze_changed) */
    /* before the first call of the program in the middle of the work on L: from now on L stays as it is for this call, and nested
     * ones that analyse do so in another one (LayoutLock::busy) */
    bool enter()
    {
        if (mu.busy == mu.depth) return true;
        if (mu.busy) {
            if (!tt_nosuspend) drain_retired_dw_outers();
            auto *o = new (std::nothrow) LayoutLock::Outer{ mu.outer, L.get(), L.place(), &dirty, mu.busy, mu.depth };
            if (!o) return false;
            if (L.get()) L->refs.fetch_add(1, std::memory_order_relaxed);
            mu.outer = o;
        }
        AddRef();
        mu.busy = mu.depth;
        return true;
    }
    /* its end. The last Release of an object that only a nested call's analysis holds waits for the end of the first call */
    __attribute__((noinline, cold)) void leave_sysv()
    {
        Laid *mine = L.get();
        LayoutLock::Outer *o = mu.outer;
        if (mu.pop()) {
            delete o;
            if (mine != L.get()) std::swap(mine, mu.kept);
        } else mine = std::exchange(mu.kept, nullptr);
        if (mine) LaidRef::drop(mine);
    }
    __attribute__((noinline, cold)) void WINAPI leave() { leave_sysv(); }

    /* ---------------- ranges */
    UINT32 len() const { return (UINT32)text.size(); }
    __attribute__((noinline)) std::map<UINT32, Props>::iterator span_at_multi_sysv(UINT32 pos)
    {
        auto it = spans.upper_bound(pos);
        return it == spans.begin() ? spans.begin() : std::prev(it);
    }
    __attribute__((noinline)) std::map<UINT32, Props>::iterator WINAPI span_at_multi(UINT32 pos)
    {
        auto it = spans.upper_bound(pos);
        return it == spans.begin() ? spans.begin() : std::prev(it);
    }
    __attribute__((always_inline)) std::map<UINT32, Props>::iterator span_at(UINT32 pos)
    {
        if (__builtin_expect(spans.size() == 1, 1)) return spans.begin();
        return span_at_multi(pos);
    }
    std::map<UINT32, Props>::const_iterator span_at(UINT32 pos) const
    {
        auto it = spans.upper_bound(pos);
        return it == spans.begin() ? spans.begin() : std::prev(it);
    }
    unsigned changes = 0;   /* counts the walks of set_range */
    /* References to a range's objects, for a copy of it. The program's AddRef (and Release: the copy may have held others)
     * may change the ranges, as on Windows: so each is taken while the object is in its place, and never during a walk.
     * false: they have changed, `of` may be gone; what `o` holds by then is not asked for again.
     * twice: the analysis takes one more for a moment (q1440.effect.GetMetrics.Release) */
    bool hold(RangeObjects &o, const RangeObjects &of, bool twice = false)
    {
        const unsigned c = changes;
        auto one = [&](auto &p, const auto &q) {
            if (p.get() != q.get()) { p = ref(q.get()); if (twice) auto again = p; }
            return c == changes;
        };
        return one(o.coll, of.coll) && one(o.effect, of.effect) && one(o.inl, of.inl) && one(o.typo, of.typo);
    }
    /* it, a span that begins before pos and goes on after it, ends at pos; nxt: the one after it, o: from hold. The rest of it */
    std::map<UINT32, Props>::iterator cut(std::map<UINT32, Props>::iterator it, std::map<UINT32, Props>::iterator nxt, UINT32 pos, RangeObjects &o)
    {
        return spans.emplace_hint(nxt, std::piecewise_construct, std::forward_as_tuple(pos),
            std::forward_as_tuple(std::move(o), static_cast<const RangeValues &>(it->second)));
    }
    /* the spans cover [0, ~0u): formatting set past the end of the text is kept (the getters return it),
     * the rest of that is the format's.
     * What a program's AddRef changes meanwhile comes first, then this call (q1440.effect.SetDrawingEffect.AddRef and
     * SetFontSize_part_of_the_range.AddRef): `ready` and the cuts take their references until none of them changed the
     * ranges, then the walk calls nobody. The Releases come after the lock. (always_inline: each has one caller) */
    template <class F, class R> __attribute__((always_inline)) HRESULT set_range(DWRITE_TEXT_RANGE_ r, F apply, R ready)
    {
        std::optional<RangeObjects> o0, o1;                        /* for the cuts */
        std::map<UINT32, Props>::node_type gone[2];                /* the spans that go away; more than two are rare */
        std::optional<std::vector<std::map<UINT32, Props>::node_type>> more;
        size_t ngone = 0;
        LockGuard g(mu);
        if (r.length > UINT32_MAX - r.startPosition) return E_INVALIDARG;
        if (!r.length) return S_OK;
        const UINT32 start = r.startPosition, end = start + r.length;
        std::map<UINT32, Props>::iterator i0, i0n, i1;   /* the span that holds start, the next one, the span that holds end */
        bool one = true;                                  /* the range is in one span */
        for (unsigned c = changes - 1; c != changes; ) {
            c = changes;
            i0 = span_at(start);
            i0n = std::next(i0);
            one = i0n == spans.end() || i0n->first >= end;
            if (!one) i1 = end == UINT32_MAX ? spans.end() : span_at(end);
            else i1 = (i0n == spans.end() ? end == UINT32_MAX : i0n->first == end) ? i0n : i0;
            if (i0->first != start && !hold(o0 ? *o0 : o0.emplace(), i0->second)) continue;
            if (i1 != spans.end() && i1->first != end && !hold(o1 ? *o1 : o1.emplace(), i1->second)) continue;
            if (!ready(i0, one ? i0 : i1, end)) return E_OUTOFMEMORY;
        }
        auto span_cut_bytes = [](const Props &p) -> size_t {
            size_t b = sizeof(std::map<UINT32, Props>::value_type) + 64u;
            if (!p.family.empty()) b += (p.family.size() + 1u) * sizeof(char16_t);
            if (!p.locale.empty()) b += (p.locale.size() + 1u) * sizeof(char16_t);
            return b;
        };
        size_t cut_bytes = 0;
        if (i0->first != start) cut_bytes += span_cut_bytes(i0->second);
        if (i1 != spans.end() && i1->first != end) cut_bytes += span_cut_bytes(i1->second);
        if (cut_bytes && !tt::try_alloc_probe(cut_bytes))
            return E_OUTOFMEMORY;
        changes++;
        if (start < len() || (len() == 0 && start == 0)) dirty = true;
        if (i0->first != start) { bool both = i0 == i1; i0 = cut(i0, i0n, start, *o0); if (both) i1 = i0; }
        if (i1 != spans.end() && i1->first != end) i1 = cut(i1, one ? i0n : std::next(i1), end, *o1);
        if (one) apply(i0->second);
        else for (auto it = i0; it != i1; ++it) apply(it->second);
        /* coalesce adjacent identical spans across the modified range and its boundaries */
        auto cur = (i0 != spans.begin()) ? std::prev(i0) : i0;
        for (bool last = false; !last;) {   /* i1 is the last one looked at */
            auto nxt = std::next(cur);
            if (nxt == spans.end()) break;
            last = nxt == i1;
            if (nxt->second.same_font(cur->second)) {
                if (ngone < 2) gone[ngone++] = spans.extract(nxt);
                else {
                    auto &mv = more ? *more : more.emplace();
                    if (!tt::try_vec_grow(mv, mv.size() + 1)) break;
                    mv.push_back(spans.extract(nxt));
                }
            } else cur = nxt;
        }
        return S_OK;
    }
    template <class F> __attribute__((always_inline)) HRESULT set_range(DWRITE_TEXT_RANGE_ r, F apply) { return set_range(r, apply, [](auto, auto, UINT32) { return true; }); }
    /* an object for the range */
    __attribute__((noinline)) HRESULT WINAPI set_range_val(DWRITE_TEXT_RANGE_ r, void (*apply)(Props &, const void *), const void *ctx)
    {
        return set_range(r, [apply, ctx](Props &p) { apply(p, ctx); });
    }
    template <class T> __attribute__((noinline)) HRESULT WINAPI set_object_impl(DWRITE_TEXT_RANGE_ r, AppPtr<T> RangeObjects::*m, T *o)
    {
        AppPtr<T> one;   /* a reference for each span, then what the span had; more than one is rare: no memory for it */
        std::optional<std::vector<AppPtr<T>>> more;
        size_t have = 0, used = 0;
        return set_range(r, [&](Props &p) { (p.*m).swap(used ? (*more)[used - 1] : one); used++; }, [&](auto i0, auto i1, UINT32 end) __attribute__((always_inline)) -> bool {
            const unsigned c = changes;
            size_t n = 1;
            if (i0 != i1) for (auto it = std::next(i0); it != spans.end() && it->first < end; ++it) n++;
            for (; have < n && c == changes; have++) {
                if (!have) one = ref(o);
                else {
                    auto &mv = more ? *more : more.emplace();
                    if (!tt::try_vec_grow(mv, mv.size() + 1)) return false;
                    mv.push_back(ref(o));
                }
            }
            return true;
        });
    }
    /* the value at pos and the unified formatting run containing it (to ~0u when it runs to the end, as on Windows) */
    __attribute__((noinline)) const Props *get_range_multi_sysv(UINT32 pos, DWRITE_TEXT_RANGE_ *r)
    {
        auto it = span_at_multi_sysv(pos);
        auto nxt = std::next(it);
        if (r) *r = { it->first, (nxt != spans.end() ? nxt->first : UINT32_MAX) - it->first };
        return &it->second;
    }
    __attribute__((noinline)) const Props *WINAPI get_range_multi(UINT32 pos, DWRITE_TEXT_RANGE_ *r)
    {
        return get_range_multi_sysv(pos, r);
    }
    __attribute__((always_inline)) const Props &get_range(UINT32 pos, DWRITE_TEXT_RANGE_ *r)
    {
        if (__builtin_expect(spans.size() == 1, 1)) {
            auto it = spans.begin();
            if (r) *r = { it->first, UINT32_MAX - it->first };
            return it->second;
        }
        return *get_range_multi(pos, r);
    }
    __attribute__((always_inline)) const Props &get_range_sysv(UINT32 pos, DWRITE_TEXT_RANGE_ *r)
    {
        if (__builtin_expect(spans.size() == 1, 1)) {
            auto it = spans.begin();
            if (r) *r = { it->first, UINT32_MAX - it->first };
            return it->second;
        }
        return *get_range_multi_sysv(pos, r);
    }

    /* ---------------- IDWriteTextLayout: formatting */
    HRESULT WINAPI TT_NOSP SetMaxWidth(FLOAT w) override { LockGuard g(mu); if (!(w >= 0)) return E_INVALIDARG; maxw = w; relayout = true; return S_OK; }
    HRESULT WINAPI TT_NOSP SetMaxHeight(FLOAT h) override { LockGuard g(mu); if (!(h >= 0)) return E_INVALIDARG; maxh = h; relayout = true; return S_OK; }
    static __attribute__((noinline)) bool WINAPI TT_NOSP probe_slots_coll(void *c) { return tt_probe_com_slots(c, { 4, 5 }); }
    static __attribute__((noinline)) bool WINAPI TT_NOSP probe_slots_unk(void *e) { return tt_probe_com_slots(e, {}); }
    static __attribute__((noinline)) bool WINAPI TT_NOSP probe_slots_inl(void *o) { return tt_probe_com_slots(o, { 4, 5, 6 }); }
    HRESULT WINAPI TT_NOSP SetFontCollection(IDWriteFontCollection *c, DWRITE_TEXT_RANGE_ r) override
    {
        if (c && !probe_slots_coll(c)) return E_INVALIDARG;
        if (r.length > UINT32_MAX - r.startPosition) return E_INVALIDARG;
        if (!r.length) return S_OK;
        return set_object_impl(r, &Props::coll, c);
    }
    __attribute__((noinline)) HRESULT WINAPI set_font_family_impl(const WCHAR *name, DWRITE_TEXT_RANGE_ r)
    {
        ws n;
        bool oom = false;
        if (!read_wstr(name, n, &oom)) return oom ? E_OUTOFMEMORY : E_INVALIDARG;
        return set_range(r, [&](Props &p) { p.family = n; }, [&](auto i0, auto i1, UINT32 end) -> bool {
            if (n.empty()) return true;
            if (i0->first == r.startPosition) {
                if (!tt::try_str_reserve(i0->second.family, n.size())) return false;
            }
            if (i0 != i1) {
                for (auto it = std::next(i0); it != spans.end() && it->first < end; ++it)
                    if (!tt::try_str_reserve(it->second.family, n.size())) return false;
            }
            if (i0->first != r.startPosition) {
                size_t nb = 0;
                if (!tt::checked_mul(n.size() + 1u, sizeof(char16_t), &nb) || !tt::try_alloc_probe(nb))
                    return false;
            }
            return true;
        });
    }
    HRESULT WINAPI TT_NOSP SetFontFamilyName(const WCHAR *name, DWRITE_TEXT_RANGE_ r) override
    {
        if (!name) return E_INVALIDARG;
        return set_font_family_impl(name, r);
    }
    HRESULT WINAPI TT_NOSP SetFontWeight(int w, DWRITE_TEXT_RANGE_ r) override
    {
        if (!valid_weight(w) || r.length > UINT32_MAX - r.startPosition) return E_INVALIDARG;
        if (!r.length) return S_OK;
        return set_range_val(r, [](Props &p, const void *ctx) { p.weight = *(const int *)ctx; }, &w);
    }
    HRESULT WINAPI TT_NOSP SetFontStyle(int s, DWRITE_TEXT_RANGE_ r) override
    {
        if (!valid_style(s) || r.length > UINT32_MAX - r.startPosition) return E_INVALIDARG;
        if (!r.length) return S_OK;
        return set_range_val(r, [](Props &p, const void *ctx) { p.style = *(const int *)ctx; }, &s);
    }
    HRESULT WINAPI TT_NOSP SetFontStretch(int s, DWRITE_TEXT_RANGE_ r) override
    {
        if (!valid_stretch(s) || r.length > UINT32_MAX - r.startPosition) return E_INVALIDARG;
        if (!r.length) return S_OK;
        return set_range_val(r, [](Props &p, const void *ctx) { p.stretch = *(const int *)ctx; }, &s);
    }
    HRESULT WINAPI TT_NOSP SetFontSize(FLOAT s, DWRITE_TEXT_RANGE_ r) override
    {
        if (!(s > 0) || r.length > UINT32_MAX - r.startPosition) return E_INVALIDARG;
        if (!r.length) return S_OK;
        return set_range_val(r, [](Props &p, const void *ctx) { p.size = *(const FLOAT *)ctx; }, &s);
    }
    HRESULT WINAPI TT_NOSP SetUnderline(BOOL u, DWRITE_TEXT_RANGE_ r) override
    {
        if (r.length > UINT32_MAX - r.startPosition) return E_INVALIDARG;
        if (!r.length) return S_OK;
        return set_range_val(r, [](Props &p, const void *ctx) { p.underline = *(const BOOL *)ctx != 0; }, &u);
    }
    HRESULT WINAPI TT_NOSP SetStrikethrough(BOOL s, DWRITE_TEXT_RANGE_ r) override
    {
        if (r.length > UINT32_MAX - r.startPosition) return E_INVALIDARG;
        if (!r.length) return S_OK;
        return set_range_val(r, [](Props &p, const void *ctx) { p.strike = *(const BOOL *)ctx != 0; }, &s);
    }
    HRESULT WINAPI TT_NOSP SetDrawingEffect(tt::IUnknown *e, DWRITE_TEXT_RANGE_ r) override
    {
        if (e && !probe_slots_unk(e)) return E_INVALIDARG;
        if (r.length > UINT32_MAX - r.startPosition) return E_INVALIDARG;
        if (!r.length) return S_OK;
        return set_object_impl(r, &Props::effect, e);
    }
    HRESULT WINAPI TT_NOSP SetInlineObject(IDWriteInlineObject *o, DWRITE_TEXT_RANGE_ r) override
    {
        if (o && !probe_slots_inl(o)) return E_INVALIDARG;
        if (r.length > UINT32_MAX - r.startPosition) return E_INVALIDARG;
        if (!r.length) return S_OK;
        return set_object_impl(r, &Props::inl, o);
    }
    HRESULT WINAPI TT_NOSP SetTypography(IDWriteTypography *t, DWRITE_TEXT_RANGE_ r) override
    {
        if (t && !probe_slots_coll(t)) return E_INVALIDARG;
        if (r.length > UINT32_MAX - r.startPosition) return E_INVALIDARG;
        if (!r.length) return S_OK;
        return set_object_impl(r, &Props::typo, t);
    }
    __attribute__((noinline)) HRESULT WINAPI set_locale_impl(const WCHAR *name, DWRITE_TEXT_RANGE_ r)
    {
        ws l;
        bool oom = false;
        if (!read_locale(name, l, &oom)) return oom ? E_OUTOFMEMORY : E_INVALIDARG;
        return set_range(r, [&](Props &p) { p.locale = l; }, [&](auto i0, auto i1, UINT32 end) -> bool {
            if (l.empty()) return true;
            if (i0->first == r.startPosition) {
                if (!tt::try_str_reserve(i0->second.locale, l.size())) return false;
            }
            if (i0 != i1) {
                for (auto it = std::next(i0); it != spans.end() && it->first < end; ++it)
                    if (!tt::try_str_reserve(it->second.locale, l.size())) return false;
            }
            if (i0->first != r.startPosition) {
                size_t lb = 0;
                if (!tt::checked_mul(l.size() + 1u, sizeof(char16_t), &lb) || !tt::try_alloc_probe(lb))
                    return false;
            }
            return true;
        });
    }
    HRESULT WINAPI TT_NOSP SetLocaleName(const WCHAR *name, DWRITE_TEXT_RANGE_ r) override
    {
        if (!name) return E_INVALIDARG;
        return set_locale_impl(name, r);
    }
    FLOAT WINAPI TT_NOSP GetMaxWidth() override { LockGuard g(mu); return maxw; }
    FLOAT WINAPI TT_NOSP GetMaxHeight() override { LockGuard g(mu); return maxh; }
    HRESULT WINAPI TT_NOSP GetFontCollection(UINT32 pos, IDWriteFontCollection **c, DWRITE_TEXT_RANGE_ *r) override
    {
        if (!c || (r && !tt_mem_writable(r, sizeof *r)) || !probe_out_ptr((void **)c)) return E_INVALIDARG;
        DWRITE_TEXT_RANGE_ rv = {};
        ObjBox *pin = nullptr;
        bool oom = false, use_sys = false;
        tt::IUnknown *self = static_cast<IDWriteTextLayout4 *>(this);
        {
            LockGuard g(mu);
            const Props &p = get_range(pos, r ? &rv : nullptr);
            pin = p.coll.pin_host(&oom);
            if (!oom) {
                use_sys = !pin;
                self->AddRef();
            }
        }
        if (oom) return E_OUTOFMEMORY;
        return dw_publish_com_out(self, pin, use_sys, (void **)c, r, &rv, sizeof rv);
    }
    HRESULT WINAPI TT_NOSP GetFontFamilyNameLength(UINT32 pos, UINT32 *n, DWRITE_TEXT_RANGE_ *r) override
    {
        if (!n) return E_INVALIDARG;
        UINT32 val = 0; DWRITE_TEXT_RANGE_ rv = {};
        {
            LockGuard g(mu);
            val = (UINT32)get_range(pos, r ? &rv : nullptr).family.size();
        }
        return dw_poke_u32_range(n, val, r, &rv) ? S_OK : E_INVALIDARG;
    }
    __attribute__((noinline)) HRESULT WINAPI get_range_str_impl(UINT32 pos, ws RangeValues::*field, WCHAR *name, UINT32 size, DWRITE_TEXT_RANGE_ *r, bool require_buf)
    {
        if (require_buf && !name) return E_INVALIDARG;
        if (r && !tt_mem_writable(r, sizeof *r)) return E_INVALIDARG;
        ws snap; DWRITE_TEXT_RANGE_ rv = {};
        {
            LockGuard g(mu);
            const ws &src = get_range_sysv(pos, r ? &rv : nullptr).*field;
            if (!src.empty() && !tt::try_str_reserve(snap, src.size())) return E_OUTOFMEMORY;
            snap = src;
        }
        return copy_out_range(snap, name, size, r, &rv, require_buf);
    }
    HRESULT WINAPI TT_NOSP GetFontFamilyName(UINT32 pos, WCHAR *name, UINT32 size, DWRITE_TEXT_RANGE_ *r) override
    { return get_range_str_impl(pos, &RangeValues::family, name, size, r, false); }
    HRESULT WINAPI TT_NOSP GetFontWeight(UINT32 pos, int *w, DWRITE_TEXT_RANGE_ *r) override
    {
        if (!w) return E_INVALIDARG;
        uint32_t val = 0; DWRITE_TEXT_RANGE_ rv = {};
        { LockGuard g(mu); val = (uint32_t)get_range(pos, r ? &rv : nullptr).weight; }
        return dw_poke_u32_range((uint32_t *)w, val, r, &rv) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI TT_NOSP GetFontStyle(UINT32 pos, int *s, DWRITE_TEXT_RANGE_ *r) override
    {
        if (!s) return E_INVALIDARG;
        uint32_t val = 0; DWRITE_TEXT_RANGE_ rv = {};
        { LockGuard g(mu); val = (uint32_t)get_range(pos, r ? &rv : nullptr).style; }
        return dw_poke_u32_range((uint32_t *)s, val, r, &rv) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI TT_NOSP GetFontStretch(UINT32 pos, int *s, DWRITE_TEXT_RANGE_ *r) override
    {
        if (!s) return E_INVALIDARG;
        uint32_t val = 0; DWRITE_TEXT_RANGE_ rv = {};
        { LockGuard g(mu); val = (uint32_t)get_range(pos, r ? &rv : nullptr).stretch; }
        return dw_poke_u32_range((uint32_t *)s, val, r, &rv) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI TT_NOSP GetFontSize(UINT32 pos, FLOAT *s, DWRITE_TEXT_RANGE_ *r) override
    {
        if (!s) return E_INVALIDARG;
        FLOAT fval = 0; DWRITE_TEXT_RANGE_ rv = {};
        { LockGuard g(mu); fval = get_range(pos, r ? &rv : nullptr).size; }
        uint32_t u = 0; memcpy(&u, &fval, 4);
        return dw_poke_u32_range((uint32_t *)s, u, r, &rv) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI TT_NOSP GetUnderline(UINT32 pos, BOOL *u, DWRITE_TEXT_RANGE_ *r) override
    {
        if (!u) return E_INVALIDARG;
        uint32_t val = 0; DWRITE_TEXT_RANGE_ rv = {};
        { LockGuard g(mu); val = (uint32_t)get_range(pos, r ? &rv : nullptr).underline; }
        return dw_poke_u32_range((uint32_t *)u, val, r, &rv) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI TT_NOSP GetStrikethrough(UINT32 pos, BOOL *s, DWRITE_TEXT_RANGE_ *r) override
    {
        if (!s) return E_INVALIDARG;
        uint32_t val = 0; DWRITE_TEXT_RANGE_ rv = {};
        { LockGuard g(mu); val = (uint32_t)get_range(pos, r ? &rv : nullptr).strike; }
        return dw_poke_u32_range((uint32_t *)s, val, r, &rv) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI TT_NOSP GetDrawingEffect(UINT32 pos, tt::IUnknown **e, DWRITE_TEXT_RANGE_ *r) override
    {
        if (!e || (r && !tt_mem_writable(r, sizeof *r)) || !probe_out_ptr((void **)e)) return E_INVALIDARG;
        DWRITE_TEXT_RANGE_ rv = {};
        ObjBox *pin = nullptr;
        bool oom = false;
        tt::IUnknown *self = static_cast<IDWriteTextLayout4 *>(this);
        {
            LockGuard g(mu);
            const Props &p = get_range(pos, r ? &rv : nullptr);
            pin = p.effect.pin_host(&oom);
            if (!oom) self->AddRef();
        }
        if (oom) return E_OUTOFMEMORY;
        return dw_publish_com_out(self, pin, false, (void **)e, r, &rv, sizeof rv);
    }
    HRESULT WINAPI TT_NOSP GetInlineObject(UINT32 pos, IDWriteInlineObject **o, DWRITE_TEXT_RANGE_ *r) override
    {
        if (!o || (r && !tt_mem_writable(r, sizeof *r)) || !probe_out_ptr((void **)o)) return E_INVALIDARG;
        DWRITE_TEXT_RANGE_ rv = {};
        ObjBox *pin = nullptr;
        bool oom = false;
        tt::IUnknown *self = static_cast<IDWriteTextLayout4 *>(this);
        {
            LockGuard g(mu);
            const Props &p = get_range(pos, r ? &rv : nullptr);
            pin = p.inl.pin_host(&oom);
            if (!oom) self->AddRef();
        }
        if (oom) return E_OUTOFMEMORY;
        return dw_publish_com_out(self, pin, false, (void **)o, r, &rv, sizeof rv);
    }
    HRESULT WINAPI TT_NOSP GetTypography(UINT32 pos, IDWriteTypography **t, DWRITE_TEXT_RANGE_ *r) override
    {
        if (!t || (r && !tt_mem_writable(r, sizeof *r)) || !probe_out_ptr((void **)t)) return E_INVALIDARG;
        DWRITE_TEXT_RANGE_ rv = {};
        ObjBox *pin = nullptr;
        bool oom = false;
        tt::IUnknown *self = static_cast<IDWriteTextLayout4 *>(this);
        {
            LockGuard g(mu);
            const Props &p = get_range(pos, r ? &rv : nullptr);
            pin = p.typo.pin_host(&oom);
            if (!oom) self->AddRef();
        }
        if (oom) return E_OUTOFMEMORY;
        return dw_publish_com_out(self, pin, false, (void **)t, r, &rv, sizeof rv);
    }
    HRESULT WINAPI TT_NOSP GetLocaleNameLength(UINT32 pos, UINT32 *n, DWRITE_TEXT_RANGE_ *r) override
    {
        if (!n) return E_INVALIDARG;
        UINT32 val = 0; DWRITE_TEXT_RANGE_ rv = {};
        {
            LockGuard g(mu);
            val = (UINT32)get_range(pos, r ? &rv : nullptr).locale.size();
        }
        return dw_poke_u32_range(n, val, r, &rv) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI TT_NOSP GetLocaleName(UINT32 pos, WCHAR *name, UINT32 size, DWRITE_TEXT_RANGE_ *r) override
    { return get_range_str_impl(pos, &RangeValues::locale, name, size, r, true); }

    /* ---------------- analysis */
    /* (the direction L is made for: the program's objects may set another meanwhile) */
    bool rtl_para() const { return L->reading == 1; }
    /* vertical text is laid out as horizontal lines (u along a line, v across the lines) and turned onto the page */
    bool vert() const { return L->reading >= 2; }
    FLOAT line_max() const { return vert() ? maxh : maxw; }   /* the box along the lines */
    FLOAT para_max() const { return vert() ? maxw : maxh; }   /* and across them */
    void font_metrics(Run &r, FLOAT size)
    {
        DWRITE_FONT_METRICS_ m = {};
        if (r.face && tt_probe_com_slots(r.face.get(), { 8 })) { tt::CallOut app; r.face->GetMetrics(&m); }
        FLOAT s = size / (m.designUnitsPerEm ? m.designUnitsPerEm : 2048);
        r.ascent = m.ascent * s; r.descent = m.descent * s; r.gap = m.lineGap * s; r.cap_height = m.capHeight * s;
        r.ul_pos = -m.underlinePosition * s; r.ul_thick = m.underlineThickness * s;
        r.st_pos = -m.strikethroughPosition * s; r.st_thick = m.strikethroughThickness * s;
    }
    /* what an analysis asks an inline object or the trimming sign: Windows does it twice (q1440.callback.inline.*, q1440.sign.*) */
    static DWRITE_INLINE_OBJECT_METRICS_ object_metrics(IDWriteInlineObject *o)
    {
        if (!o || !tt_probe_com_slots(o, { 4 })) return {};
        DWRITE_INLINE_OBJECT_METRICS_ m = {};
        HRESULT hr = S_OK;
        for (int i = 0; i < 2; i++) { tt::CallOut app; hr = o->GetMetrics(&m); }
        return FAILED(hr) ? DWRITE_INLINE_OBJECT_METRICS_{} : m;
    }
    HRESULT shape_run(Run &r, IDWriteTextAnalyzer *an)
    {
        const Props &p = L->spans[r.props].p;
        if (p.inl) {
            DWRITE_INLINE_OBJECT_METRICS_ m = object_metrics(p.inl.get());
            r.inline_obj = true; r.obj_width = m.width; r.obj_baseline = m.baseline;
            r.ascent = m.baseline; r.descent = m.height - m.baseline;
            return S_OK;
        }
        font_metrics(r, r.em);
        if (vert()) {   /* vertical lines centre every run on their central baseline */
            FLOAT half = (r.ascent + r.descent) / 2;
            r.shift = r.side ? 0 : (r.ascent - r.descent) / 2;
            r.ascent = r.descent = half;
        }
        const WCHAR *s = (const WCHAR *)text.data() + r.start;
        auto *feats_ptr = new (std::nothrow) TryVec<DWRITE_FONT_FEATURE_>();
        if (!feats_ptr) return E_OUTOFMEMORY;
        std::unique_ptr<TryVec<DWRITE_FONT_FEATURE_>> feats_own(feats_ptr);
        tt::UnwindUndo feats_undo(feats_ptr, [](void *x) { delete static_cast<TryVec<DWRITE_FONT_FEATURE_> *>(x); });
        auto &feats = *feats_ptr;
        DWRITE_TYPOGRAPHIC_FEATURES_ tf = { NULL, 0 }; const DWRITE_TYPOGRAPHIC_FEATURES_ *tfp = &tf; UINT32 tlen = r.len;
        if (p.kern && !feats.try_push_back({ 0x6e72656b /* 'kern' */, 1 })) return E_OUTOFMEMORY;   /* first: the range's typography may turn it off again */
        if (p.typo && tt_probe_com_slots(p.typo.get(), { 4, 5 }))
        {
            UINT32 n = 0;
            { tt::CallOut app; n = p.typo->GetFontFeatureCount(); }
            for (UINT32 i = 0; i < n; i++) {
                DWRITE_FONT_FEATURE_ f = {}; HRESULT fhr;
                { tt::CallOut app; fhr = p.typo->GetFontFeature(i, &f); }
                if (!fhr && !feats.try_push_back(f)) return E_OUTOFMEMORY;
            }
        }
        tf = { feats.data(), (UINT32)feats.size() };
        UINT32 nf = feats.empty() ? 0 : 1;
        uint64_t max64 = (uint64_t)r.len + (uint64_t)r.len / 2 + 16;
        UINT32 max = max64 > UINT32_MAX ? UINT32_MAX : (UINT32)max64, count = 0;
        auto *tprops = r.len ? new (std::nothrow) DWRITE_SHAPING_TEXT_PROPERTIES_[r.len]() : nullptr;
        if (r.len && !tprops) return E_OUTOFMEMORY;
        std::unique_ptr<DWRITE_SHAPING_TEXT_PROPERTIES_[]> tprops_own(tprops);
        tt::UnwindUndo tprops_undo(tprops, [](void *x) { delete[] static_cast<DWRITE_SHAPING_TEXT_PROPERTIES_ *>(x); });
        if (!r.clusters.try_resize(r.len)) return E_OUTOFMEMORY;
        HRESULT hr;
        for (;;) {
            if (!r.glyphs.try_resize(max) || !r.gprops.try_resize(max)) return E_OUTOFMEMORY;
            hr = an->GetGlyphs(s, r.len, r.face.get(), r.side, r.rtl, &r.sa, (const WCHAR *)p.locale.c_str(), NULL, nf ? &tfp : NULL, nf ? &tlen : NULL, nf,
                               max, r.clusters.data(), tprops, r.glyphs.data(), r.gprops.data(), &count);
            if (hr != E_NOT_SUFFICIENT_BUFFER_ || max >= UINT32_MAX) break;
            max = max > UINT32_MAX / 2 ? UINT32_MAX : max * 2;
        }
        if (hr) return hr;
        if (!r.glyphs.try_resize(count) || !r.gprops.try_resize(count) || !r.adv.try_resize(count) || !r.off.try_resize(count))
            return E_OUTOFMEMORY;
        if (mode == 0)
            hr = an->GetGlyphPlacements(s, r.clusters.data(), tprops, r.len, r.glyphs.data(), r.gprops.data(), count, r.face.get(), r.em, r.side, r.rtl,
                                        &r.sa, (const WCHAR *)p.locale.c_str(), nf ? &tfp : NULL, nf ? &tlen : NULL, nf, r.adv.data(), r.off.data());
        else
            hr = an->GetGdiCompatibleGlyphPlacements(s, r.clusters.data(), tprops, r.len, r.glyphs.data(), r.gprops.data(), count, r.face.get(), r.em, ppd,
                                                     has_xform ? &xform : NULL, mode == 2, r.side, r.rtl, &r.sa, (const WCHAR *)p.locale.c_str(),
                                                     nf ? &tfp : NULL, nf ? &tlen : NULL, nf, r.adv.data(), r.off.data());
        if (!hr && (p.lead || p.trail || p.min_adv))   /* SetCharacterSpacing: what Windows' layout applies, per cluster */
            hr = static_cast<DWriteTextAnalyzer2 *>(an)->ApplyCharacterSpacing(p.lead, p.trail, p.min_adv, r.len, count, r.clusters.data(), r.adv.data(),
                                                                               r.off.data(), r.gprops.data(), r.adv.data(), r.off.data());
        return hr;
    }
    /* runs are shaped at most 4k characters at a time (GetGlyphs' cluster map holds 16-bit glyph indices):
     * a longer one is split at its last line break opportunity in the second half of that, else at a
     * grapheme boundary (never inside a surrogate pair). Built in a single O(R) pass into a new vector. */
    HRESULT split_long_runs(const std::vector<DWRITE_LINE_BREAKPOINT_> &breaks)
    {
        const UINT32 max = 4096;
        bool any = false;
        size_t est = L->runs.size();
        for (const Run &r : L->runs) {
            if (r.len > max && !L->spans[r.props].p.inl) { any = true; est += r.len / (max / 2); }
        }
        if (!any) return S_OK;
        auto *out_ptr = new (std::nothrow) std::vector<Run>();
        if (!out_ptr) return E_OUTOFMEMORY;
        tt::UnwindUndo out_undo(out_ptr, [](void *p) {
            auto *v = static_cast<std::vector<Run> *>(p);
            drain_runs(*v);
            delete v;
        });
        if (!tt::try_vec_grow(*out_ptr, est)) { out_undo.end(); delete out_ptr; return E_OUTOFMEMORY; }
        auto &out = *out_ptr;
        for (Run &orig : L->runs) {
            if (orig.len <= max || L->spans[orig.props].p.inl) {
                if (!tt::try_vec_grow(out, out.size() + 1)) { drain_runs(out); out_undo.end(); delete out_ptr; return E_OUTOFMEMORY; }
                out.push_back(std::move(orig));
                continue;
            }
            UINT32 cur_start = orig.start, rem_len = orig.len;
            bool first = true;
            while (rem_len > max) {
                UINT32 cut = 0;
                for (UINT32 k = max; k > max / 2 && !cut; k--)
                    if (breaks[cur_start + k - 1].breakConditionAfter == DWRITE_BREAK_CAN || breaks[cur_start + k - 1].breakConditionAfter == DWRITE_BREAK_MUST) cut = k;
                if (!cut) {
                    UINT32 win = std::min<UINT32>(rem_len, max + 2);
                    if (UBreakIterator *bi = dwrite_char_breaks((const WCHAR *)text.data() + cur_start, win)) {
                        int32_t b = ubrk_preceding(bi, (int32_t)max + 1);
                        if (b > 0) cut = (UINT32)b;
                    }
                }
                if (!cut) cut = max - (text[cur_start + max] >= 0xDC00 && text[cur_start + max] < 0xE000 ? 1 : 0);   /* one huge grapheme */
                Run piece;
                piece.start = cur_start; piece.len = cut; piece.props = orig.props;
                piece.sa = orig.sa; piece.level = orig.level;
                piece.rtl = orig.rtl; piece.side = orig.side; piece.angle = orig.angle; piece.em = orig.em;
                piece.face = first ? std::move(orig.face) : out.back().face;
                first = false;
                if (!tt::try_vec_grow(out, out.size() + 1)) { drain_runs(out); out_undo.end(); delete out_ptr; return E_OUTOFMEMORY; }
                out.push_back(std::move(piece));
                cur_start += cut;
                rem_len -= cut;
            }
            Run last;
            last.start = cur_start; last.len = rem_len; last.props = orig.props;
            last.sa = orig.sa; last.level = orig.level;
            last.rtl = orig.rtl; last.side = orig.side; last.angle = orig.angle; last.em = orig.em;
            last.face = first ? std::move(orig.face) : out.back().face;
            if (!tt::try_vec_grow(out, out.size() + 1)) { drain_runs(out); out_undo.end(); delete out_ptr; return E_OUTOFMEMORY; }
            out.push_back(std::move(last));
        }
        L->runs.swap(out);
        drain_runs(out);
        out_undo.end();
        delete out_ptr;
        return S_OK;
    }
    HRESULT relayout_lines(FLOAT w, FLOAT h)
    {
        if (L.shared()) {
            Laid *nl = new (std::nothrow) Laid(static_cast<const LaidData &>(*L.get()));   /* being drawn: lay out a copy */
            if (!nl) return E_OUTOFMEMORY;
            L.reset(nl);
        }
        L->tm.layoutWidth = w; L->tm.layoutHeight = h;
        L->sign = fd.sign;
        L->sign_m = L->sign && fd.trim.granularity ? object_metrics(L->sign.get()) : DWRITE_INLINE_OBJECT_METRICS_{};   /* it may change the box */
        L->lines.clear(); L->inked = false;
        for (Cluster &c : L->cl) c.width = c.natural;   /* tabs and justification change widths in place */
        if (!break_lines() || !place_lines()) return E_OUTOFMEMORY;
        return S_OK;
    }
    /* text and formatting changes redo everything; the box, alignment, wrapping, trimming and line
     * spacing only the lines (runs and clusters are kept) */
    /* under mu. The program may call the layout from in here, and the nested call analyses by itself (enter). What it changes
     * counts where the analysis has not come to it yet (the lines are broken after the program was asked), and else with the
     * next change: the analysis is taken as up to date (q1440.callback.inline.*.SetFontSize_40, asked again: "from before") */
    enum { AT_WORK = 2 };
    __attribute__((always_inline)) HRESULT analyze()
    {
        settle();
        if (conflict()) return DWRITE_E_FLOWDIRECTIONCONFLICTS;
        return !dirty && !relayout ? S_OK : analyze_changed();
    }
    __attribute__((always_inline)) HRESULT analyze_sysv()
    {
        settle_sysv();
        if (conflict()) return DWRITE_E_FLOWDIRECTIONCONFLICTS;
        return !dirty && !relayout ? S_OK : analyze_changed_sysv();
    }
    bool conflict() const { return (fd.reading >= 2) == (fd.flow < 2); }   /* lines must cross the flow */
    static void drain_spans(std::vector<Span> *v)
    {
        while (!v->empty()) {
            RangeObjects ro = std::move(static_cast<RangeObjects &>(v->back().p));
            v->pop_back();
        }
    }
    static void drain_runs(std::vector<Run> &v)
    {
        while (!v.empty()) {
            AppPtr<IDWriteFontFace> f = std::move(v.back().face);
            v.pop_back();
        }
    }
    /* WINAPI wrapper for 0-spill query callers; spilling callers invoke analyze_changed_sysv directly */
    __attribute__((noinline)) HRESULT WINAPI analyze_changed() { return analyze_changed_sysv(); }
    __attribute__((noinline)) HRESULT analyze_changed_sysv()
    {
        if (!L.get()) {
            Laid *nl = new (std::nothrow) Laid();
            if (!nl) return E_OUTOFMEMORY;
            L.reset(nl);
        }
        if (!enter()) return E_OUTOFMEMORY;
        const bool all = dirty || lost;
        const FLOAT w = maxw, h = maxh;   /* the metrics give the box as it is now, whatever the lines are made for (q1440.effect.GetMetrics.AddRef.SetMaxWidth_60) */
        auto *now = new (std::nothrow) std::vector<Span>();
        if (!now) return E_OUTOFMEMORY;
        tt::UnwindUndo now_undo(now, [](void *p) {
            auto *v = static_cast<std::vector<Span> *>(p);
            drain_spans(v);
            delete v;
        });
        struct NowEnd {
            std::vector<Span> *v;
            tt::UnwindUndo &u;
            ~NowEnd() { drain_spans(v); u.end(); delete v; }
        } now_end{ now, now_undo };
        dirty = AT_WORK;
        if (all) {
            if (!L.shared()) now->swap(L->spans);
            drain_spans(now);
            if (!copy_ranges(*now)) { dirty = 1; return E_OUTOFMEMORY; }
            if (conflict()) { dirty = 1; return DWRITE_E_FLOWDIRECTIONCONFLICTS; }
        }
        HRESULT hr = S_OK;
        if (all) hr = analyze_all(*now, w, h);
        else hr = relayout_lines(w, h);
        lost = dirty != AT_WORK;
        dirty = hr != S_OK; relayout = false;
        return hr;
    }
    /* The ranges with references to their objects, one after the other, each with the values it has before its AddRef: a
     * change that an AddRef or Release makes meanwhile counts from the next range on, and is taken as seen, as on Windows
     * (q1440.effect.GetMetrics.AddRef and .Release, SetFontSize_40 and SetFontFamilyName) */
    bool copy_ranges(std::vector<Span> &now)
    {
        if (!tt::try_vec_grow(now, spans.size())) return false;
        for (UINT32 at = 0, next; ; at = next) {
            auto it = span_at(at), after = std::next(it);
            next = after == spans.end() ? 0 : after->first;
            if (!tt::try_vec_grow(now, now.size() + 1)) return false;
            Span &s = now.emplace_back();
            s.start = at;
            if ((!it->second.family.empty() && !tt::try_str_reserve(s.p.family, it->second.family.size())) ||
                (!it->second.locale.empty() && !tt::try_str_reserve(s.p.locale, it->second.locale.size())))
                return false;
            static_cast<RangeValues &>(s.p) = it->second;
            while (!hold(s.p, it->second, true)) it = span_at(at);
            if (!next) break;
        }
        return true;
    }
    HRESULT analyze_all(std::vector<Span> &now, FLOAT w, FLOAT h)
    {
        if (L.shared()) {
            Laid *nl = new (std::nothrow) Laid();   /* being drawn: analyse into a new one */
            if (!nl) return E_OUTOFMEMORY;
            L.reset(nl);
        }
        static constexpr UINT32 kGlyphBatch = 256;
        struct GuestGlyphBuf {
            UINT32 *cps = nullptr;
            UINT16 *gids = nullptr;
            ~GuestGlyphBuf() { if (cps) tt_heap_free(cps); }
            bool ensure()
            {
                if (cps) return true;
                auto *p = (uint8_t *)tt_heap_alloc(kGlyphBatch * (sizeof(UINT32) + sizeof(UINT16)), false);
                if (!p) return false;
                cps = (UINT32 *)p;
                gids = (UINT16 *)(p + kGlyphBatch * sizeof(UINT32));
                return true;
            }
        };
        struct Pick {
            const Props *p;
            AppPtr<IDWriteFontFace> face;
            bool native = false;
            bool slot11 = false;
        };
        struct AnalyzeWork {
            AppPtr<IDWriteFontFallback> own_fallback;
            Analysis a;
            tt::ComPtr<IDWriteTextAnalyzer> an_ref;
            std::vector<Pick> prim, mru;
            std::vector<UINT32> missing;
            AppPtr<IDWriteFontFace> primary, fb_face;
            GuestGlyphBuf gb;
            UINT32 chunk_pos[kGlyphBatch];
            UINT32 chunk_cp[kGlyphBatch];
            UINT8 chunk_step[kGlyphBatch];
            UINT16 chunk_g[kGlyphBatch];
            UINT16 mru_g[kGlyphBatch];
        };
        auto batch_glyphs = [](IDWriteFontFace *f, bool native, bool slot11, GuestGlyphBuf &gb, const UINT32 *cps, UINT32 cnt, UINT16 *out) -> bool {
            if (!f || !cnt) return false;
            if (native) return f->GetGlyphIndices(cps, cnt, out) == S_OK;
            if (!slot11 || !gb.ensure()) return false;
            memcpy(gb.cps, cps, (size_t)cnt * sizeof(UINT32));
            memset(gb.gids, 0, (size_t)cnt * sizeof(UINT16));
            HRESULT ghr;
            { tt::CallOut app; ghr = f->GetGlyphIndices(gb.cps, cnt, gb.gids); }
            if (ghr) return false;
            memcpy(out, gb.gids, (size_t)cnt * sizeof(UINT16));
            return true;
        };
        auto is_control_cp = [](UINT32 cp) -> bool {
            return cp < 0x20 || (cp >= 0x7F && cp < 0xA0) || cp == 0x2028 || cp == 0x2029;
        };
        auto needs_fallback = [&](UINT16 g, UINT32 cp) -> bool {
            return !g && !is_control_cp(cp) && !(cp >= 0x200B && cp <= 0x200F) && !(cp >= 0xFE00 && cp <= 0xFE0F);
        };
        auto *wk = new (std::nothrow) AnalyzeWork();
        if (!wk) return E_OUTOFMEMORY;
        std::unique_ptr<AnalyzeWork> wk_own(wk);
        tt::UnwindUndo wk_undo(wk, [](void *p) { delete static_cast<AnalyzeWork *>(p); });
        L->reading = fd.reading; L->flow = fd.flow;
        wk->own_fallback = fd.fallback;   /* the program's code it calls may take it from the format */
        drain_runs(L->runs); L->cl.clear(); L->lines.clear(); L->max_level = 0;
        drain_spans(&L->spans);
        L->spans = std::move(now);
        UINT32 n = len();
        Analysis &a = wk->a; AnalysisSink sink; sink.a = &a;
        /* the analyzer's bidi takes BOTTOM_TO_TOP as RTL; a layout's bottom-to-top lines are LTR text turned (rtl_para) */
        a.text = &text; a.para_dir = rtl_para() ? 1 : 0; a.locale = &fd.locale;
        if (!tt::try_vec_grow(a.script, n) || !tt::try_vec_grow(a.level, n) || !tt::try_vec_grow(a.breaks, n))
            return E_OUTOFMEMORY;
        a.script.assign(n, { 0, 0 }); a.level.assign(n, rtl_para() ? 1 : 0); a.breaks.assign(n, {});
        IDWriteTextAnalyzer *an = NULL;
        if (FAILED(dwrite_create_text_analyzer((void **)&an)) || !an) return E_OUTOFMEMORY;
        wk->an_ref = tt::ComPtr<IDWriteTextAnalyzer>(an);
        if (n) {
            an->AnalyzeScript(&a, 0, n, &sink);
            an->AnalyzeBidi(&a, 0, n, &sink);
            an->AnalyzeLineBreakpoints(&a, 0, n, &sink);
        }
        if (!tt::try_vec_grow(a.rtl, n) || !tt::try_vec_grow(a.side, n) || !tt::try_vec_grow(a.angle, n))
            return E_OUTOFMEMORY;
        a.rtl.resize(n); a.side.assign(n, 0); a.angle.assign(n, 0);
        for (UINT32 i = 0; i < n; i++) a.rtl[i] = a.level[i] & 1;
        if (n && L->reading == 3) std::fill(a.angle.begin(), a.angle.end(), (uint8_t)3);   /* bottom to top: everything turns a quarter left, as on a book's spine */
        else if (n && vert()) {   /* upright and turned runs, their reordering levels (the analyzer is ours: TextAnalyzer) */
            a.vorient = fd.vorient;
            HRESULT hr = static_cast<DWriteTextAnalyzer2 *>(an)->AnalyzeVerticalGlyphOrientation(&a, 0, n, &sink);
            if (hr) return hr;
        }
        for (UINT32 l : a.level) L->max_level = std::max<UINT32>(L->max_level, l);
        /* runs: script, level, formatting and font changes */
        auto &prim = wk->prim; auto &mru = wk->mru;
        auto &missing = wk->missing;
        auto &own_fallback = wk->own_fallback;
        auto same_req = [](const Props &x, const Props &y) {
            return x.coll.get() == y.coll.get() && x.family == y.family && x.locale == y.locale && x.weight == y.weight && x.style == y.style && x.stretch == y.stretch;
        };
        for (size_t si = 0; si < L->spans.size() && L->spans[si].start < n; si++) {
            UINT32 s0 = L->spans[si].start, s1 = si + 1 < L->spans.size() ? std::min(L->spans[si + 1].start, n) : n;
            const Props &p = L->spans[si].p;
            if (p.inl) {   /* an inline object replaces its whole contiguous range; only first position's effect applies */
                if (!L->runs.empty() && L->runs.back().start + L->runs.back().len == s0 &&
                    L->spans[L->runs.back().props].p.inl.get() == p.inl.get()) {
                    L->runs.back().len += s1 - s0;
                } else {
                    if (!tt::try_vec_grow(L->runs, L->runs.size() + 1)) return E_OUTOFMEMORY;
                    Run r; r.start = s0; r.len = s1 - s0; r.props = (int)si; r.sa = { 0, 0 }; r.level = a.level[s0]; r.rtl = a.rtl[s0]; r.em = p.size;
                    L->runs.push_back(std::move(r));
                }
                continue;
            }
            /* Keep combining marks attached to their preceding base run across effect/underline/strike span splits. */
            while (s0 < s1 && !L->runs.empty() && !L->spans[L->runs.back().props].p.inl) {
                UINT32 cp0 = cp_at(text, s0);
                int ct = u_charType((UChar32)cp0);
                if (ct != U_NON_SPACING_MARK && ct != U_ENCLOSING_MARK) break;
                Run &prev = L->runs.back();
                const Props &pp = L->spans[prev.props].p;
                if (prev.start + prev.len != s0 || prev.level != a.level[s0] || prev.sa.script != a.script[s0].script ||
                    pp.family != p.family || pp.size != p.size || pp.weight != p.weight || pp.style != p.style || pp.stretch != p.stretch ||
                    pp.kern != p.kern || pp.typo.get() != p.typo.get())
                    break;
                UINT32 st0 = cp0 > 0xFFFF && s0 + 2 <= s1 ? 2 : 1;
                prev.len += st0;
                s0 += st0;
            }
            if (s0 >= s1) continue;
            IDWriteFontCollection *coll = p.coll ? p.coll.get() : dwrite_system_collection();
            auto &primary = wk->primary;
            primary = AppPtr<IDWriteFontFace>();
            bool prim_native = false, prim_slot11 = false;
            for (const Pick &k : prim) {
                if (same_req(*k.p, p)) { primary = k.face; prim_native = k.native; prim_slot11 = k.slot11; break; }
            }
            if (!primary) {
                IDWriteFontFace *pf = face_for(coll, p.family, p.weight, p.style, p.stretch, 0);
                prim_native = pf && dwrite_face_data(pf, nullptr) != nullptr;
                prim_slot11 = prim_native || (pf && tt_probe_com_slots(pf, { 11 }));
                primary = AppPtr<IDWriteFontFace>(pf);
                if (!tt::try_vec_grow(prim, prim.size() + 1)) return E_OUTOFMEMORY;
                prim.push_back({ &p, primary, prim_native, prim_slot11 });
            }
            auto &fb_face = wk->fb_face;   /* the format fallback's last answer, good up to fb_end */
            fb_face = AppPtr<IDWriteFontFace>();
            FLOAT fb_em = 0; UINT32 fb_end = s0;
            bool own_fb_ok = own_fallback && tt_probe_com_slots(own_fallback.get(), { 3 });
            for (UINT32 chunk_start = s0; chunk_start < s1;) {
                UINT32 cn = 0;
                UINT32 scan = chunk_start;
                while (scan < s1 && cn < kGlyphBatch) {
                    UINT32 cp = cp_at(text, scan);
                    UINT8 step = (cp > 0xFFFF && scan + 2 <= s1) ? 2 : 1;
                    wk->chunk_pos[cn] = scan;
                    wk->chunk_cp[cn] = cp;
                    wk->chunk_step[cn] = step;
                    cn++;
                    scan += step;
                }
                if (primary) {
                    if (!batch_glyphs(primary.get(), prim_native, prim_slot11, wk->gb, wk->chunk_cp, cn, wk->chunk_g)) {
                        for (UINT32 ci = 0; ci < cn; ci++) {
                            if (!batch_glyphs(primary.get(), prim_native, prim_slot11, wk->gb, &wk->chunk_cp[ci], 1, &wk->chunk_g[ci]))
                                wk->chunk_g[ci] = 0;
                        }
                    }
                } else {
                    memset(wk->chunk_g, 0, cn * sizeof(UINT16));
                }
                IDWriteFontFace *mru_batch_face = nullptr;
                UINT32 mru_batch_off = 0, mru_batch_end = 0;
                for (UINT32 ci = 0; ci < cn; ci++) {
                    /* the face for the character at i (marks and joiners stay with their base) */
                    UINT32 i = wk->chunk_pos[ci];
                    UINT32 cp = wk->chunk_cp[ci];
                    UINT32 step = wk->chunk_step[ci];
                    IDWriteFontFace *face = primary.get();
                    FLOAT em = p.size;
                    UINT16 g = wk->chunk_g[ci];
                    bool control = is_control_cp(cp);
                    bool fallback = needs_fallback(g, cp);
                    if (fallback && own_fb_ok) {   /* the format's fallback replaces the system's */
                        fallback = false;
                        if (i >= fb_end) {   /* each CreateFontFace makes a new face, and runs join only on the same face */
                            a.ensure_guest_buffers();
                            size_t fb_bytes = (p.family.size() + 1) * sizeof(WCHAR);
                            auto *gfam = (WCHAR *)tt_heap_alloc(fb_bytes, false);
                            if (!gfam) return E_OUTOFMEMORY;
                            memcpy(gfam, p.family.c_str(), fb_bytes);
                            tt::UnwindUndo gfam_undo(gfam, tt_heap_free);
                            UINT32 mapped = 0; IDWriteFont *font = NULL; FLOAT scale = 1;
                            { tt::CallOut app; own_fallback->MapCharacters(&a, i, s1 - i, coll, gfam, p.weight, p.style, p.stretch, &mapped, &font, &scale); }
                            gfam_undo.end();
                            tt_heap_free(gfam);
                            fb_face = AppPtr<IDWriteFontFace>(); fb_em = p.size; fb_end = i + std::min(mapped, s1 - i);
                            if (font) {
                                if (tt_probe_com_slots(font, { 13 })) {
                                    IDWriteFontFace *ff = NULL;
                                    HRESULT fhr;
                                    {
                                        tt::UnwindUndo font_undo(font, [](void *x) { release(static_cast<IDWriteFont *>(x)); });
                                        { tt::CallOut app; fhr = font->CreateFontFace(&ff); }
                                        font_undo.end();
                                    }
                                    if (!fhr && ff) {
                                        if (tt_probe_com_slots(ff, { 8, 10, 11 })) {
                                            fb_face = AppPtr<IDWriteFontFace>(ff);
                                            if (scale > 0 && isfinite(scale)) fb_em = p.size * scale;
                                        } else release(ff);
                                    }
                                }
                                release(font);
                            }
                        }
                        if (fb_face) { face = fb_face.get(); em = fb_em; }
                    }
                    if (fallback && std::find(missing.begin(), missing.end(), cp) == missing.end()) {
                        face = NULL;
                        size_t k_start = 0;
                        if (!mru.empty() && same_req(*mru[0].p, p)) {
                            if (mru_batch_face != mru[0].face.get() || ci < mru_batch_off || ci >= mru_batch_end) {
                                UINT32 fb_run_end = ci + 1;
                                while (fb_run_end < cn && needs_fallback(wk->chunk_g[fb_run_end], wk->chunk_cp[fb_run_end]))
                                    fb_run_end++;
                                if (fb_run_end - ci >= 2 &&
                                    batch_glyphs(mru[0].face.get(), mru[0].native, mru[0].slot11, wk->gb, wk->chunk_cp + ci, fb_run_end - ci, wk->mru_g)) {
                                    mru_batch_face = mru[0].face.get();
                                    mru_batch_off = ci;
                                    mru_batch_end = fb_run_end;
                                } else {
                                    mru_batch_face = nullptr;
                                }
                            }
                            if (mru_batch_face == mru[0].face.get() && ci >= mru_batch_off && ci < mru_batch_end) {
                                if (wk->mru_g[ci - mru_batch_off]) face = mru[0].face.get();
                                k_start = 1;
                            }
                        }
                        if (!face) {
                            for (size_t k = k_start; k < mru.size(); k++) {   /* a fallback face this layout already uses */
                                UINT16 mg = 0;
                                if (!same_req(*mru[k].p, p) ||
                                    !batch_glyphs(mru[k].face.get(), mru[k].native, mru[k].slot11, wk->gb, &cp, 1, &mg) || !mg)
                                    continue;
                                face = mru[k].face.get();
                                std::rotate(mru.begin(), mru.begin() + (long)k, mru.begin() + (long)k + 1);
                                mru_batch_face = nullptr;
                                break;
                            }
                        }
                        if (!face) {
                            IDWriteFontFace *raw_f = face_for(coll, p.family, p.weight, p.style, p.stretch, cp, p.locale);
                            if (raw_f) {
                                bool rn = dwrite_face_data(raw_f, nullptr) != nullptr;
                                bool rs11 = rn || tt_probe_com_slots(raw_f, { 11 });
                                tt::UnwindUndo raw_undo(raw_f, [](void *x) { release(static_cast<IDWriteFontFace *>(x)); });
                                UINT16 fg = 0;
                                if (!batch_glyphs(raw_f, rn, rs11, wk->gb, &cp, 1, &fg)) fg = 0;
                                raw_undo.end();
                                if (fg) {
                                    face = raw_f;   /* mru keeps it */
                                    if (!tt::try_vec_grow(mru, mru.size() + 1)) { release(raw_f); return E_OUTOFMEMORY; }
                                    mru.insert(mru.begin(), { &p, AppPtr<IDWriteFontFace>(raw_f), rn, rs11 });
                                    if (mru.size() > 8) mru.pop_back();
                                    mru_batch_face = nullptr;
                                } else {
                                    release(raw_f);
                                    if (missing.size() < 64 && tt::try_vec_grow(missing, missing.size() + 1)) missing.push_back(cp);
                                }
                            } else if (missing.size() < 64 && tt::try_vec_grow(missing, missing.size() + 1)) missing.push_back(cp);
                        }
                        if (!face) face = primary.get();
                    }
                    /* a range that splits a surrogate pair takes its halves apart */
                    Run *last = L->runs.empty() ? NULL : &L->runs.back();
                    bool same = last && last->start + last->len == i && last->props == (int)si && last->sa.script == a.script[i].script &&
                                last->sa.shapes == a.script[i].shapes && last->level == a.level[i] && last->rtl == (a.rtl[i] != 0) &&
                                last->side == (a.side[i] != 0) && last->angle == a.angle[i];
                    bool joins = same && ((last->face.get() == face && last->em == em) || (control && last->face));
                    /* combining marks and joiners keep their base's face */
                    if (!joins && same && (cp == 0x200D || cp == 0x200C || (cp >= 0x300 && cp < 0x370) || (cp >= 0xFE00 && cp <= 0xFE0F)))
                        joins = true;
                    if (joins) last->len += step;
                    else {
                        if (!tt::try_vec_grow(L->runs, L->runs.size() + 1)) return E_OUTOFMEMORY;
                        Run r; r.start = i; r.len = step; r.props = (int)si; r.face = ref(face); r.sa = a.script[i]; r.level = a.level[i];
                        r.rtl = a.rtl[i]; r.side = a.side[i]; r.angle = a.angle[i]; r.em = em;
                        L->runs.push_back(std::move(r));
                    }
                }
                chunk_start = scan;
            }
        }
        if (HRESULT hr = split_long_runs(a.breaks)) return hr;
        for (Run &r : L->runs) {
            if (!r.inline_obj && !L->spans[r.props].p.inl && !r.face) return E_FAIL;
            HRESULT hr = shape_run(r, an);
            if (hr) return hr;
        }
        /* clusters */
        for (UINT32 ri = 0; ri < L->runs.size(); ri++) {
            Run &r = L->runs[ri];
            if (r.inline_obj) {
                int before = DWRITE_BREAK_MAY_NOT, after = DWRITE_BREAK_MAY_NOT;
                HRESULT bhr = E_FAIL;
                if (L->spans[r.props].p.inl && tt_probe_com_slots(L->spans[r.props].p.inl.get(), { 6 })) {
                    tt::CallOut app;
                    bhr = L->spans[r.props].p.inl->GetBreakConditions(&before, &after);
                }
                if (FAILED(bhr))
                    before = after = DWRITE_BREAK_MAY_NOT;
                if (!L->cl.empty()) L->cl.back().can_wrap = combine(L->cl.back().can_wrap ? DWRITE_BREAK_CAN : DWRITE_BREAK_MAY_NOT, before) != DWRITE_BREAK_MAY_NOT;
                bool all_ws = r.len > 0;
                for (UINT32 k = r.start; k < r.start + r.len; k++) if (!a.breaks[k].isWhitespace) { all_ws = false; break; }
                /* (text after it has a say: "e" of "efgh" as an object is one word with the rest, q1440.callback.inline.DetermineMinWidth) */
                UINT32 next = r.start + r.len;
                if (next < n && !L->spans[L->runs[ri + 1].props].p.inl) after = combine(after, a.breaks[next].breakConditionBefore);
                Cluster c = { r.start, r.len, ri, 0, 0, r.obj_width, r.obj_width, after != DWRITE_BREAK_MAY_NOT, all_ws, false, false, (r.level & 1) != 0, r.level };
                if (!tt::try_vec_grow(L->cl, L->cl.size() + 1)) return E_OUTOFMEMORY;
                L->cl.push_back(c);
                continue;
            }
            for (UINT32 i = 0; i < r.len;) {
                UINT32 g0 = r.clusters[i], j = i + 1;
                while (j < r.len && r.clusters[j] == g0) j++;
                UINT32 g1 = j < r.len ? r.clusters[j] : (UINT32)r.glyphs.size();
                /* Split CRLF into two separate 1-char clusters: CR has isNewline=0, LF has isNewline=1 (Win11). */
                if (j - i == 2 && text[r.start + i] == u'\r' && text[r.start + i + 1] == u'\n') {
                    if (!tt::try_vec_grow(L->cl, L->cl.size() + 2)) return E_OUTOFMEMORY;
                    for (UINT32 step = 0; step < 2; step++) {
                        Cluster c = {};
                        c.start = r.start + i + step; c.len = 1; c.run = ri;
                        c.g0 = step == 0 ? g0 : g1; c.g1 = g1;
                        c.can_wrap = step == 1; c.newline = step == 1; c.ws = true;
                        c.rtl = r.level & 1; c.level = r.level;
                        L->cl.push_back(c);
                    }
                    i = j;
                    continue;
                }
                Cluster c = {};
                c.start = r.start + i; c.len = j - i; c.run = ri; c.g0 = g0; c.g1 = g1;
                for (UINT32 g = g0; g < g1; g++) c.width += r.adv[g];
                c.natural = c.width;
                const DWRITE_LINE_BREAKPOINT_ &last = a.breaks[c.start + c.len - 1];
                c.can_wrap = last.breakConditionAfter == DWRITE_BREAK_CAN || last.breakConditionAfter == DWRITE_BREAK_MUST;
                c.newline = last.breakConditionAfter == DWRITE_BREAK_MUST;
                c.ws = true;
                for (UINT32 k = c.start; k < c.start + c.len; k++) if (!a.breaks[k].isWhitespace) c.ws = false;
                c.soft_hyphen = a.breaks[c.start].isSoftHyphen;
                c.rtl = r.level & 1; c.level = r.level;
                if (c.newline) c.width = c.natural = 0;
                if (!tt::try_vec_grow(L->cl, L->cl.size() + 1)) return E_OUTOFMEMORY;
                L->cl.push_back(c);
                i = j;
            }
        }
        if (!L->cl.empty()) L->cl.back().can_wrap = true;
        return relayout_lines(w, h);
    }

    /* the default line height: the face of the format (for empty lines) */
    void empty_line_metrics(FLOAT *asc, FLOAT *desc, FLOAT *gap)
    {
        *asc = *desc = *gap = 0;
        const Props &p = L->spans.front().p;   /* (there is no text) */
        IDWriteFontCollection *coll = p.coll ? p.coll.get() : dwrite_system_collection();
        IDWriteFontFace *f = face_for(coll, p.family, p.weight, p.style, p.stretch, 0);
        if (!f) return;
        Run r; r.face = AppPtr<IDWriteFontFace>(f);
        font_metrics(r, p.size);
        *asc = r.ascent; *desc = r.descent; *gap = r.gap;
        if (vert()) *asc = *desc = (r.ascent + r.descent) / 2;   /* centred, as shape_run's runs */
    }

    bool break_lines()
    {
        auto &runs = L->runs;
        auto &cl = L->cl;
        auto &lines = L->lines;
        UINT32 n = (UINT32)cl.size();
        bool wrap = fd.wrap != 1 /* NO_WRAP */;
        const FLOAT eps = 1e-3f;
        UINT32 i = 0;
        while (i < n) {
            UINT32 start = i, end = n;   /* exclusive */
            FLOAT w = 0;
            int last_break = -1;
            for (UINT32 j = i; j < n; j++) {
                Cluster &c = cl[j];
                if (c.start < len() && text[c.start] == u'\t' && !runs[c.run].inline_obj) {   /* tabs: to the next stop */
                    FLOAT stop = fd.tab > 0 ? fd.tab : 1;
                    FLOAT next = (floorf(w / stop + eps) + 1) * stop;
                    c.width = next - w;
                }
                if (c.newline) {
                    end = j + 1;
                    if (end < n && cl[end].newline && c.start < len() && text[c.start] == u'\r' && cl[end].start < len() && text[cl[end].start] == u'\n') end++;
                    break;
                }
                if (wrap && !c.ws && j > start && w + c.width > line_max() + eps) {
                    if (fd.wrap == 4 /* CHARACTER */) end = j;
                    else if (last_break >= (int)start) end = (UINT32)last_break + 1;
                    /* WHOLE_WORD, or (Win11) trimming is on: keep word whole so trim_line trims it */
                    else if (fd.wrap == 3 || fd.trim.granularity) {
                        UINT32 k = j;
                        while (k < n && !cl[k].can_wrap && !cl[k].newline) k++;
                        end = k < n ? k + 1 : n;
                    } else end = j;   /* WRAP, EMERGENCY_BREAK: inside the word */
                    /* whitespace after the break hangs on this line */
                    while (end < n && cl[end].ws && !cl[end].newline) end++;
                    if (end < n && cl[end].newline && cl[end - 1].ws) end++;
                    break;
                }
                w += c.width;
                if (c.can_wrap) last_break = (int)j;
            }
            Line l = {};
            l.c0 = start; l.c1 = end;
            if (!tt::try_vec_grow(lines, lines.size() + 1)) return false;
            lines.push_back(l);
            i = end;
        }
        /* a final empty line after a trailing newline, or for no text */
        if (lines.empty() || cl[lines.back().c1 - 1].newline) {
            if (!tt::try_vec_grow(lines, lines.size() + 1)) return false;
            Line l = {}; l.c0 = l.c1 = n; lines.push_back(l);
        }
        return true;
    }

    bool place_lines()
    {
        measure_lines();
        if (!fd.last_wrap && unwrap_last_line()) measure_lines();
        FLOAT box = para_max();
        L->top = fd.palign == 1 ? box - L->height : fd.palign == 2 ? (box - L->height) / 2 : 0;
        trim();
        for (UINT32 li = 0; li < L->lines.size(); li++)
            if (!order_line(li)) return false;
        text_metrics();
        return true;
    }
    /* SetLastLineWrapping(FALSE): the last line that fits the box takes the rest of its paragraph unwrapped */
    bool unwrap_last_line()
    {
        auto &lines = L->lines;
        size_t k = 0, j;
        while (k + 1 < lines.size() && lines[k + 1].top + lines[k + 1].height <= para_max() + 1e-3f) k++;
        for (j = k; j + 1 < lines.size() && !lines[j].newline_len && lines[j + 1].c0 < lines[j + 1].c1; j++) {}
        if (j == k) return false;
        lines[k].c1 = lines[j].c1;
        lines.erase(lines.begin() + (long)k + 1, lines.begin() + (long)j + 1);
        return true;
    }
    /* SetOpticalAlignment(NO_SIDE_BEARINGS): the side bearings (DIPs) of the ink at the line's left and right ends; the
     * paragraph's direction decides which (shortcut: a mixed-direction line takes its logical ends) */
    void edge_bearings(const Line &l, FLOAT *left, FLOAT *right)
    {
        auto &cl = L->cl;
        auto &runs = L->runs;
        *left = *right = 0;
        UINT32 first = 0, last = 0; bool any = false;
        for (UINT32 k = l.c0; k < l.visible_end; k++)
            if (!cl[k].ws && !cl[k].newline && !runs[cl[k].run].inline_obj && cl[k].g1 > cl[k].g0) { if (!any) first = k; last = k; any = true; }
        if (!any) return;
        /* a glyph's bearing on its left (sideways: top) or right side */
        auto bearing = [&](UINT32 k, UINT32 g, bool left_side) -> FLOAT {
            const Run &r = runs[cl[k].run];
            struct EdgeBuf { UINT16 glyph; DWRITE_GLYPH_METRICS_ gm; DWRITE_FONT_METRICS_ fm; };
            auto *eb = (EdgeBuf *)tt_heap_alloc(sizeof(EdgeBuf), true);
            if (!eb) return 0;
            eb->glyph = r.glyphs[g];
            tt::UnwindUndo eb_undo(eb, tt_heap_free);
            HRESULT ghr;
            { tt::CallOut app; ghr = r.face->GetDesignGlyphMetrics(&eb->glyph, 1, &eb->gm, r.side); }
            if (ghr) { eb_undo.end(); tt_heap_free(eb); return 0; }
            { tt::CallOut app; r.face->GetMetrics(&eb->fm); }
            INT32 b = r.side ? (left_side ? eb->gm.topSideBearing : eb->gm.bottomSideBearing) : (left_side ? eb->gm.leftSideBearing : eb->gm.rightSideBearing);
            UINT16 dupem = eb->fm.designUnitsPerEm ? eb->fm.designUnitsPerEm : 2048;
            eb_undo.end();
            tt_heap_free(eb);
            return b * r.em / dupem;
        };
        if (rtl_para()) { *right = bearing(first, cl[first].g0, false); *left = bearing(last, cl[last].g1 - 1, true); }
        else { *left = bearing(first, cl[first].g0, true); *right = bearing(last, cl[last].g1 - 1, false); }
    }
    FLOAT line_gap(FLOAT gap) const { return fd.gap_usage == 1 /* DWRITE_FONT_LINE_GAP_USAGE_DISABLED */ ? 0 : gap; }
    void measure_lines()
    {
        auto &runs = L->runs;
        auto &cl = L->cl;
        auto &lines = L->lines;
        FLOAT &height = L->height;
        FLOAT y = 0;
        for (UINT32 li = 0; li < lines.size(); li++) {
            Line &l = lines[li];
            /* text range, trailing whitespace and newline */
            l.start = l.c0 < cl.size() ? cl[l.c0].start : len();
            l.len = 0; l.trailing_ws = 0; l.newline_len = 0;
            for (UINT32 k = l.c0; k < l.c1; k++) l.len += cl[k].len;
            for (UINT32 k = l.c1; k > l.c0; k--) {
                const Cluster &c = cl[k - 1];
                if (c.newline) { l.newline_len += c.len; l.trailing_ws += c.len; continue; }
                if (l.newline_len > 0 && c.len == 1 && c.start < len() && text[c.start] == u'\r' &&
                    k < l.c1 && cl[k].newline && cl[k].start < len() && text[cl[k].start] == u'\n') {
                    l.newline_len += c.len; l.trailing_ws += c.len; continue;
                }
                if (!c.ws) break;
                l.trailing_ws += c.len;
            }
            /* widths */
            l.width = l.width_ws = 0;
            UINT32 content_end = l.c0;
            for (UINT32 k = l.c0; k < l.c1; k++) { l.width_ws += cl[k].width; if (!cl[k].ws && !cl[k].newline) content_end = k + 1; }
            for (UINT32 k = l.c0; k < content_end; k++) l.width += cl[k].width;
            /* height */
            FLOAT asc = 0, desc = 0, base = 0, gap = 0;   /* base: ascent and line gap, of the font that needs most (an object has no gap) */
            for (UINT32 k = l.c0; k < l.c1; k++) { const Run &r = runs[cl[k].run]; asc = std::max(asc, r.ascent); desc = std::max(desc, r.descent); base = std::max(base, r.ascent + line_gap(r.gap)); }
            if (l.c0 == l.c1) {
                if (!cl.empty() && l.c0 == cl.size()) { const Run &r = runs[cl.back().run]; asc = r.ascent; desc = r.descent; gap = r.gap; }
                else empty_line_metrics(&asc, &desc, &gap);
                base = asc + line_gap(gap);
            }
            if (fd.spacing_method == 1) { l.height = fd.spacing; l.baseline = fd.baseline; }
            else if (fd.spacing_method == 2) {   /* leadingBefore: the share of the added leading that goes above the line */
                l.height = (base + desc) * fd.spacing;
                l.baseline = base * fd.baseline + (l.height - (base + desc)) * fd.leading_before;
            } else { l.height = base + desc; l.baseline = base; }
            l.lead_before = l.baseline - asc; l.lead_after = l.height - l.baseline - desc;
            l.top = y;
            y += l.height;
            l.visible_end = l.c1;
        }
        height = y;
    }

    /* GetMetrics' answer, made with the lines */
    void text_metrics()
    {
        auto &cl = L->cl;
        FLOAT left = 0, width = 0, width_ws = 0; bool first = true;
        for (const Line &l : L->lines) {
            FLOAT content = l.trimmed ? 0 : l.width, lx = l.x;
            if (l.trimmed) { for (UINT32 k = l.c0; k < l.visible_end; k++) content += cl[k].width; if (l.sign) content += L->sign_m.width; }
            if (rtl_para() && !l.trimmed) lx += l.width_ws - l.width;   /* trailing whitespace is on the left */
            if (first || lx < left) left = lx;
            first = false;
            width = std::max(width, content);
            width_ws = std::max(width_ws, l.trimmed ? content : l.width_ws);
        }
        L->tm = { left, L->top, width, width_ws, L->height, L->tm.layoutWidth, L->tm.layoutHeight, L->max_level + 1, (UINT32)L->lines.size() };
        L->height_ws = L->height;
        if (vert()) {   /* the lines' box on the page; trailing whitespace runs down the page, not across it */
            DWRITE_TEXT_METRICS_ &tm = L->tm;
            DWRITE_HIT_TEST_METRICS_ b = { 0, 0, left, L->top, width, L->height, 0, FALSE, FALSE };
            page_rect(*L.get(), b);
            tm.left = b.left; tm.top = b.top; tm.width = tm.widthIncludingTrailingWhitespace = b.width; tm.height = b.height;
            DWRITE_HIT_TEST_METRICS_ bw = { 0, 0, left, L->top, width_ws, L->height, 0, FALSE, FALSE };
            page_rect(*L.get(), bw);
            L->height_ws = bw.height;
        }
    }
    /* vertical text: a point of the lines (u along a line, v across them from the layout's top) on the page. A line's
     * ascent faces the page's right (top to bottom) or left (bottom to top): lines flowing the other way are mirrored
     * within themselves (l: the line, or null for spans of whole lines). The box is the one the lines were made for. */
    static void to_page(const LaidData &d, const Line *l, FLOAT u, FLOAT v, FLOAT *x, FLOAT *y)
    {
        bool ttb = d.reading == 2, rtl_flow = d.flow == 3;
        if (l && ttb != rtl_flow) v = 2 * (d.top + l->top) + l->height - v;
        *x = rtl_flow ? d.tm.layoutWidth - v : v;
        *y = ttb ? u : d.tm.layoutHeight - u;
    }
    /* and back (the inverse without a line's mirroring) */
    static void from_page(const LaidData &d, FLOAT x, FLOAT y, FLOAT *u, FLOAT *v)
    {
        *u = d.reading == 2 ? y : d.tm.layoutHeight - y;
        *v = d.flow == 3 ? d.tm.layoutWidth - x : x;
    }
    /* a box of whole lines (left/width along them, top/height across) on the page */
    static void page_rect(const LaidData &d, DWRITE_HIT_TEST_METRICS_ &m)
    {
        FLOAT x0, y0, x1, y1;
        to_page(d, nullptr, m.left, m.top, &x0, &y0);
        to_page(d, nullptr, m.left + m.width, m.top + m.height, &x1, &y1);
        m.left = std::min(x0, x1); m.top = std::min(y0, y1); m.width = fabsf(x1 - x0); m.height = fabsf(y1 - y0);
    }
    void trim_line(Line &l, bool more)
    {
        auto &cl = L->cl;
        FLOAT avail = line_max() - L->sign_m.width;
        UINT32 end = l.c1;
        /* drop trailing whitespace and newlines, then clusters until the rest fits */
        FLOAT w = 0;
        for (UINT32 k = l.c0; k < end; k++) w += cl[k].width;
        while (end > l.c0 && (cl[end - 1].ws || cl[end - 1].newline)) w -= cl[--end].width;
        if (w <= line_max() + 1e-3f && !more) return;
        UINT32 orig_end = end;
        /* Win11 never trims the first cluster of a non-empty line. */
        while (end > l.c0 + 1 && w > avail + 1e-3f) w -= cl[--end].width;
        if (fd.trim.granularity == 2 /* WORD */) {
            UINT32 k = end;
            while (k > l.c0 + 1 && !cl[k - 1].can_wrap) k--;
            if (k > l.c0) end = k;
            while (end > l.c0 + 1 && cl[end - 1].ws) end--;
        }
        l.visible_end = end; l.trimmed = true;
        l.sign = (end < orig_end || more) && (bool)L->sign;
    }
    void trim()
    {
        auto &cl = L->cl;
        auto &lines = L->lines;
        FLOAT &height = L->height;
        if (!fd.trim.granularity) return;
        /* lines past the box's height: the last line that fits shows the sign */
        if (height > para_max() + 1e-3f && lines.size() > 1) {
            UINT32 keep = 0;
            while (keep + 1 < lines.size() && lines[keep + 1].top + lines[keep + 1].height <= para_max() + 1e-3f) keep++;
            /* Win11: when not even the first line fits, it stays whole and the hidden lines report isTrimmed */
            bool fits = lines[keep].top + lines[keep].height <= para_max() + 1e-3f;
            for (UINT32 li = keep + 1; li < lines.size(); li++) { lines[li].hidden = true; lines[li].visible_end = lines[li].c0; lines[li].trimmed = !fits; }
            if (fits) trim_line(lines[keep], lines[keep].c1 < cl.size());
        }
        for (Line &l : lines) if (!l.hidden && !l.trimmed && l.width > line_max() + 1e-3f) trim_line(l, false);
    }

    /* visual order and positions of a line's clusters */
    bool order_line(UINT32 li)
    {
        auto &cl = L->cl;
        auto &lines = L->lines;
        Line &l = lines[li];
        l.segs.clear();
        UINT8 para = rtl_para() ? 1 : 0;
        /* trailing whitespace takes the paragraph level (UAX #9 L1) */
        std::vector<UINT8> lv;
        if (l.c1 > l.c0 && !tt::try_vec_grow(lv, l.c1 - l.c0)) return false;
        lv.resize(l.c1 - l.c0);
        for (UINT32 k = l.c0; k < l.c1; k++) lv[k - l.c0] = cl[k].level;
        for (UINT32 k = l.c1; k > l.c0 && (cl[k - 1].ws || cl[k - 1].newline); k--) lv[k - 1 - l.c0] = para;
        UINT32 vend = l.visible_end;
        for (UINT32 k = l.c0; k < l.c1; k++) cl[k].visible = k < vend && !l.hidden;
        for (UINT32 k = l.c0; k < vend;) {
            UINT32 j = k + 1;
            while (j < vend && cl[j].run == cl[k].run && lv[j - l.c0] == lv[k - l.c0]) j++;
            Seg s = { cl[k].run, k, j, lv[k - l.c0], 0, 0 };
            for (UINT32 m = k; m < j; m++) s.width += cl[m].width;
            if (!tt::try_vec_grow(l.segs, l.segs.size() + 1)) return false;
            l.segs.push_back(s);
            k = j;
        }
        /* L2: reverse every sequence at or above each odd level, from the highest down */
        UINT8 hi = 0, lo_odd = 255;
        for (const Seg &s : l.segs) { hi = std::max(hi, s.level); if (s.level & 1) lo_odd = std::min(lo_odd, s.level); }
        for (int lev = hi; lev >= (int)lo_odd && lev > 0; lev--)
            for (size_t k = 0; k < l.segs.size();) {
                if (l.segs[k].level < lev) { k++; continue; }
                size_t j = k;
                while (j < l.segs.size() && l.segs[j].level >= lev) j++;
                std::reverse(l.segs.begin() + (long)k, l.segs.begin() + (long)j);
                k = j;
            }
        /* alignment */
        FLOAT sw = l.sign ? L->sign_m.width : 0;
        FLOAT total = 0;
        for (UINT32 k = l.c0; k < vend; k++) total += cl[k].width;
        FLOAT content = l.trimmed ? total + sw : l.width;
        FLOAT trailing = l.trimmed ? 0 : l.width_ws - l.width;
        bool rtl = rtl_para();
        FLOAT box = line_max();
        FLOAT ob_l = 0, ob_r = 0;   /* optical alignment: the ink, not the advances, meets the box */
        if (fd.optical) { edge_bearings(l, &ob_l, &ob_r); content -= ob_l + ob_r; }
        FLOAT x0;
        int align = fd.align;
        bool last_of_para = li + 1 == lines.size() || l.newline_len;
        FLOAT room = box + ob_l + ob_r;   /* advances that put the ink on both box edges */
        if (align == 3 /* JUSTIFIED */ && !last_of_para && !l.trimmed && room > l.width) {
            /* spread the free space over the whitespace inside the line */
            UINT32 slots = 0, content_end = l.c0;
            for (UINT32 k = l.c0; k < l.c1; k++) if (!cl[k].ws && !cl[k].newline) content_end = k + 1;
            for (UINT32 k = l.c0; k < content_end; k++) if (cl[k].ws) slots++;
            if (slots) {
                FLOAT extra = (room - l.width) / slots;
                for (UINT32 k = l.c0; k < content_end; k++) if (cl[k].ws) cl[k].width += extra;
                for (Seg &s : l.segs) { s.width = 0; for (UINT32 m = s.c0; m < s.c1; m++) s.width += cl[m].width; }
                content = box;
            }
            align = 0;
        } else if (align == 3) align = 0;
        if (align == 0) x0 = rtl ? box - content - trailing : 0;
        else if (align == 1) x0 = rtl ? -trailing : box - content;
        else x0 = (box - content) / 2 - (rtl ? trailing : 0);
        x0 -= ob_l;
        bool sign_left = l.sign && (l.visible_end < l.c1 ? (cl[l.visible_end].level & 1) != 0 : rtl);
        if (sign_left) x0 += sw;   /* RTL trimmed run: sign sits on the left */
        if (mode != 0 && !vert()) x0 = floorf(x0);
        l.x = x0;
        FLOAT x = x0;
        for (Seg &s : l.segs) {
            s.x = x;
            if (s.level & 1) {
                FLOAT cx = x + s.width;
                for (UINT32 m = s.c0; m < s.c1; m++) { cx -= cl[m].width; cl[m].x = cx; cl[m].line = li; }
            } else {
                FLOAT cx = x;
                for (UINT32 m = s.c0; m < s.c1; m++) { cl[m].x = cx; cl[m].line = li; cx += cl[m].width; }
            }
            x += s.width;
        }
        l.sign_x = sign_left ? x0 - sw : x;
        /* hidden clusters: at the sign, or at the line's end */
        for (UINT32 k = vend; k < l.c1; k++) { cl[k].line = li; cl[k].x = l.sign ? l.sign_x : x; cl[k].visible = false; }
        if (l.hidden) for (UINT32 k = l.c0; k < l.c1; k++) cl[k].x = x0;
        l.adjusted = false;
        for (UINT32 k = l.c0; k < l.c1; k++) if (cl[k].width != cl[k].natural) { l.adjusted = true; break; }
        return true;
    }

    /* ---------------- drawing */
    /* draws a reference to the analysis, without the lock: the renderer may use the layout */
    HRESULT WINAPI TT_NOSP Draw(void *ctx, IDWriteTextRenderer *r, FLOAT ox, FLOAT oy) override
    {
        if (!r) return E_INVALIDARG;
        return draw_impl(ctx, r, ox, oy);
    }
    __attribute__((noinline)) HRESULT WINAPI draw_impl(void *ctx, IDWriteTextRenderer *r, FLOAT ox, FLOAT oy)
    {
        if (!tt_probe_com_iface(r, 10, true)) return E_INVALIDARG;
        tt::SelfPin<TextLayout> self_pin(this);   /* the renderer may release the program's last reference */
        HRESULT hr;
        Laid *held;
        {
            ReadingSysv g(*this);
            hr = analyze_sysv();
            if (hr) return hr;
            held = L.get();
            held->refs.fetch_add(1, std::memory_order_relaxed);
        }
        LaidRef L(held);   /* this call's: shadows the layout's */
        tt::UnwindUndo laid_undo(held, [](void *p) { LaidRef::drop(static_cast<Laid *>(p)); });
        auto &runs = L->runs;
        auto &cl = L->cl;
        auto &lines = L->lines;
        FLOAT &top = L->top;
        auto &spans = L->spans;
        BOOL nosnap = FALSE;
        { tt::CallOut app; r->IsPixelSnappingDisabled(ctx, &nosnap); }
        DWRITE_MATRIX_ m = { 1, 0, 0, 1, 0, 0 }; FLOAT dpp = 1;
        if (!nosnap) { tt::CallOut app; r->GetCurrentTransform(ctx, &m); r->GetPixelsPerDip(ctx, &dpp); }
        /* whole device pixels for baselines (diagonal or anti-diagonal transforms, matching Windows) */
        auto snap = [&](FLOAT y) -> FLOAT {
            if (nosnap || !(dpp > 0.0f)) return y;
            if ((m.m11 * m.m22 != 0.0f && (m.m12 != 0.0f || m.m21 != 0.0f)) ||
                (m.m12 * m.m21 != 0.0f && (m.m11 != 0.0f || m.m22 != 0.0f)))
                return y;
            FLOAT det = m.m11 * m.m22 - m.m12 * m.m21;
            if (fabsf(det) > 1e-10f) {
                FLOAT v1 = y * dpp;
                FLOAT p0 = floorf(m.m21 * v1 + m.dx + 0.5f);
                FLOAT p1 = floorf(m.m22 * v1 + m.dy + 0.5f);
                return ((-m.m12 * p0 + m.m11 * p1 - (m.m11 * m.dy - m.m12 * m.dx)) / det) / dpp;
            }
            return floorf(y * dpp + 0.5f) / dpp;
        };
        auto copy_lower_loc = [](WCHAR *dst, const ws &loc) {
            for (size_t i = 0; i < loc.size(); i++) {
                char16_t c = loc[i];
                dst[i] = (WCHAR)((c >= u'A' && c <= u'Z') ? (c + (u'a' - u'A')) : c);
            }
            dst[loc.size()] = 0;
        };
        auto loc_ieq = [](const ws &a, const ws &b) -> bool {
            if (a.size() != b.size()) return false;
            for (size_t i = 0; i < a.size(); i++) {
                char16_t ca = a[i], cb = b[i];
                if (ca >= u'A' && ca <= u'Z') ca = (char16_t)(ca + (u'a' - u'A'));
                if (cb >= u'A' && cb <= u'Z') cb = (char16_t)(cb + (u'a' - u'A'));
                if (ca != cb) return false;
            }
            return true;
        };
        auto align8 = [](size_t x) -> size_t { return (x + 7u) & ~size_t(7u); };
        auto *seg_order_ptr = new (std::nothrow) std::vector<size_t>();
        if (!seg_order_ptr) return E_OUTOFMEMORY;
        std::unique_ptr<std::vector<size_t>> seg_order_own(seg_order_ptr);
        tt::UnwindUndo seg_order_undo(seg_order_ptr, [](void *p) { delete static_cast<std::vector<size_t> *>(p); });
        auto &seg_order = *seg_order_ptr;
        int reading = L->reading, flow = L->flow;
        /* vertical text: positions turn onto the page (see to_page); a renderer that knows orientations gets them
         * (shortcut: baselines are not snapped to pixels) */
        bool vertical = reading >= 2;
        int base_angle = reading == 3 ? 3 /* 270 */ : 1 /* 90: the lines' direction on the page */;
        AppPtr<IDWriteTextRenderer1> r1;
        tt::UnwindUndo r1_undo((void *)nullptr, [](void *p) {
            if (p && tt_probe_com_iface(p, 3, true)) release(static_cast<IDWriteTextRenderer1 *>(p));
        });
        if (vertical) {
            void *p1 = NULL; HRESULT qhr;
            GUID iid1 = IID_IDWriteTextRenderer1;
            { tt::CallOut app; qhr = r->QueryInterface(iid1, &p1); }
            if (qhr == S_OK && p1) {
                if (!tt_probe_com_iface(p1, 14, true)) {
                    if (tt_probe_com_iface(p1, 3, true)) release(static_cast<tt::IUnknown *>(p1));
                    return E_INVALIDARG;
                }
                r1 = AppPtr<IDWriteTextRenderer1>(static_cast<IDWriteTextRenderer1 *>(p1));
                r1_undo.held(p1);
            }
        }
        const Line *cur = nullptr;
        auto page = [&](FLOAT u, FLOAT v, FLOAT *x, FLOAT *y) { to_page(*L.get(), cur, u, v, x, y); *x += ox; *y += oy; };
        /* a box's top left corner on the page */
        auto page_box = [&](FLOAT u, FLOAT v, FLOAT w, FLOAT h, FLOAT *x, FLOAT *y) {
            FLOAT x1, y1; page(u, v, x, y); page(u + w, v + h, &x1, &y1);
            *x = std::min(*x, x1); *y = std::min(*y, y1);
        };
        auto inline_obj = [&](FLOAT u, FLOAT v, FLOAT w, FLOAT h, IDWriteInlineObject *o, BOOL rtl, tt::IUnknown *e) -> HRESULT {
            if (!vertical) { tt::CallOut app; return r->DrawInlineObject(ctx, ox + u, v, o, FALSE, rtl, e); }
            FLOAT x, y; page_box(u, v, w, h, &x, &y);
            tt::CallOut app;
            return r1 ? r1->DrawInlineObject(ctx, x, y, base_angle, o, FALSE, rtl, e) : r->DrawInlineObject(ctx, x, y, o, FALSE, rtl, e);
        };
        DrawGuestBuf<1024> gscratch;
        for (const Line &l : lines) {
            if (l.hidden) continue;
            cur = &l;
            FLOAT ly = oy + top + l.top, by = snap(ly + l.baseline);
            FLOAT vb = top + l.top + l.baseline;   /* vertical: the baseline across the lines */
            /* Windows draws all glyph runs first (in logical order), then inline objects, then underlines/strikethroughs. */
            if (!tt::try_vec_grow(seg_order, l.segs.size())) return E_OUTOFMEMORY;
            seg_order.resize(l.segs.size());
            for (size_t si = 0; si < l.segs.size(); si++) seg_order[si] = si;
            std::sort(seg_order.begin(), seg_order.end(), [&](size_t a, size_t b) { return l.segs[a].c0 < l.segs[b].c0; });
            for (size_t si : seg_order) {
                const Seg &s = l.segs[si];
                const Run &run = runs[s.run];
                if (run.inline_obj) continue;
                const Props &p = spans[run.props].p;
                FLOAT sx = ox + s.x;
                UINT32 g0 = cl[s.c0].g0, g1 = cl[s.c1 - 1].g1;
                UINT32 t0 = cl[s.c0].start, t1 = cl[s.c1 - 1].start + cl[s.c1 - 1].len;
                bool rtl = s.level & 1;
                bool no_vis = (run.sa.shapes & 1) != 0;
                if (no_vis || g1 > g0) {
                    UINT32 ng = no_vis ? 0u : (g1 - g0);
                    UINT32 ng_alloc = ng ? ng : 1u;
                    UINT32 nt = t1 - t0;
                    size_t off_desc = align8(sizeof(DWRITE_GLYPH_RUN_));
                    size_t off_goff = align8(off_desc + sizeof(DWRITE_GLYPH_RUN_DESCRIPTION_));
                    size_t off_adv  = align8(off_goff + (size_t)ng_alloc * sizeof(DWRITE_GLYPH_OFFSET_));
                    size_t off_gidx = align8(off_adv  + (size_t)ng_alloc * sizeof(FLOAT));
                    size_t off_cmap = align8(off_gidx + (size_t)ng_alloc * sizeof(UINT16));
                    size_t off_str  = align8(off_cmap + (size_t)(nt ? nt : 1u) * sizeof(UINT16));
                    size_t off_loc  = align8(off_str  + (size_t)(nt + 1u) * sizeof(WCHAR));
                    size_t total    = off_loc + (p.locale.size() + 1u) * sizeof(WCHAR);
                    auto *gbuf = gscratch.acquire(total, true);
                    if (!gbuf) return E_OUTOFMEMORY;
                    auto *ggr   = (DWRITE_GLYPH_RUN_ *)gbuf;
                    auto *gdesc = (DWRITE_GLYPH_RUN_DESCRIPTION_ *)(gbuf + off_desc);
                    auto *goff  = (DWRITE_GLYPH_OFFSET_ *)(gbuf + off_goff);
                    auto *gadv  = (FLOAT *)(gbuf + off_adv);
                    auto *ggidx = (UINT16 *)(gbuf + off_gidx);
                    auto *gcmap = (UINT16 *)(gbuf + off_cmap);
                    auto *gstr  = (WCHAR *)(gbuf + off_str);
                    auto *gloc  = (WCHAR *)(gbuf + off_loc);
                    if (!no_vis) {
                        memcpy(ggidx, run.glyphs.data() + g0, (size_t)ng * sizeof(UINT16));
                        memcpy(gadv,  run.adv.data() + g0,    (size_t)ng * sizeof(FLOAT));
                        memcpy(goff,  run.off.data() + g0,    (size_t)ng * sizeof(DWRITE_GLYPH_OFFSET_));
                        if (l.adjusted)
                            for (UINT32 c = s.c0; c < s.c1; c++)
                                if (cl[c].width != cl[c].natural && cl[c].g1 > cl[c].g0) gadv[cl[c].g1 - 1 - g0] += cl[c].width - cl[c].natural;
                        for (UINT32 t = t0; t < t1; t++) gcmap[t - t0] = (UINT16)(run.clusters[t - run.start] - g0);
                    } else {
                        for (UINT32 t = t0; t < t1; t++) gcmap[t - t0] = (UINT16)(t - t0);
                    }
                    if (nt) memcpy(gstr, text.data() + t0, (size_t)nt * sizeof(WCHAR));
                    gstr[nt] = 0;
                    copy_lower_loc(gloc, p.locale);
                    bool against = vertical && run.angle == (base_angle + 2) % 4, grtl = against ? run.rtl : rtl;
                    *ggr = {
                        run.face.get(), run.em, ng,
                        ggidx, gadv, goff,
                        run.side, (UINT32)(grtl ? s.level | 1 : s.level)
                    };
                    *gdesc = { gloc, gstr, nt, gcmap, t0 };
                    if (!vertical) { tt::CallOut app; hr = r->DrawGlyphRun(ctx, rtl ? sx + s.width : sx, by, mode, ggr, gdesc, p.effect.get()); }
                    else {
                        FLOAT x, y;
                        page(grtl != against ? s.x + s.width : s.x, vb + (against ? -run.shift : run.shift), &x, &y);
                        tt::CallOut app;
                        hr = r1 ? r1->DrawGlyphRun(ctx, x, y, run.angle, mode, ggr, gdesc, p.effect.get()) : r->DrawGlyphRun(ctx, x, y, mode, ggr, gdesc, p.effect.get());
                    }
                    if (FAILED(hr)) return hr;
                }
            }
            for (size_t si : seg_order) {
                const Seg &s = l.segs[si];
                const Run &run = runs[s.run];
                if (!run.inline_obj) continue;
                const Props &p = spans[run.props].p;
                hr = inline_obj(s.x, vertical ? vb - run.obj_baseline : by - run.obj_baseline, run.obj_width, run.ascent + run.descent,
                                p.inl.get(), s.level & 1, p.effect.get());
                if (FAILED(hr)) return hr;
            }
            for (size_t si = 0; si < l.segs.size(); ) {
                const Seg &s = l.segs[si];
                const Run &run = runs[s.run];
                if (run.inline_obj || !spans[run.props].p.underline) { si++; continue; }
                const Props &p = spans[run.props].p;
                bool rtl = s.level & 1;
                FLOAT sx0 = ox + s.x, w = s.width;
                size_t sj = si + 1;
                while (sj < l.segs.size()) {
                    const Seg &ns = l.segs[sj];
                    const Run &nr = runs[ns.run];
                    if (nr.inline_obj) break;
                    const Props &np = spans[nr.props].p;
                    if (!np.underline || ((ns.level & 1) != rtl) || np.effect.get() != p.effect.get() || !loc_ieq(np.locale, p.locale)) break;
                    w += ns.width;
                    sj++;
                }
                size_t uoff = align8(sizeof(DWRITE_UNDERLINE_));
                auto *gbuf = gscratch.acquire(uoff + (p.locale.size() + 1u) * sizeof(WCHAR), false);
                if (!gbuf) return E_OUTOFMEMORY;
                auto *gu = (DWRITE_UNDERLINE_ *)gbuf;
                auto *gloc = (WCHAR *)(gbuf + uoff);
                copy_lower_loc(gloc, p.locale);
                *gu = { w, run.ul_thick, run.ul_pos, run.cap_height, vertical ? reading : rtl ? 1 : 0, flow, gloc, mode };
                if (!vertical) { tt::CallOut app; hr = r->DrawUnderline(ctx, rtl ? sx0 + w : sx0, by, gu, p.effect.get()); }
                else {   /* along the line from its start on the page */
                    FLOAT x, y;
                    page(s.x, vb + run.shift, &x, &y);
                    tt::CallOut app;
                    hr = r1 ? r1->DrawUnderline(ctx, x, y, base_angle, gu, p.effect.get()) : r->DrawUnderline(ctx, x, y, gu, p.effect.get());
                }
                if (FAILED(hr)) return hr;
                si = sj;
            }
            for (size_t si = 0; si < l.segs.size(); ) {
                const Seg &s = l.segs[si];
                const Run &run = runs[s.run];
                if (run.inline_obj || !spans[run.props].p.strike) { si++; continue; }
                const Props &p = spans[run.props].p;
                bool rtl = s.level & 1;
                FLOAT sx0 = ox + s.x, w = s.width;
                size_t sj = si + 1;
                while (sj < l.segs.size()) {
                    const Seg &ns = l.segs[sj];
                    const Run &nr = runs[ns.run];
                    if (nr.inline_obj) break;
                    const Props &np = spans[nr.props].p;
                    if (!np.strike || ((ns.level & 1) != rtl) || np.effect.get() != p.effect.get() || !loc_ieq(np.locale, p.locale)) break;
                    w += ns.width;
                    sj++;
                }
                size_t soff = align8(sizeof(DWRITE_STRIKETHROUGH_));
                auto *gbuf = gscratch.acquire(soff + (p.locale.size() + 1u) * sizeof(WCHAR), false);
                if (!gbuf) return E_OUTOFMEMORY;
                auto *gst = (DWRITE_STRIKETHROUGH_ *)gbuf;
                auto *gloc = (WCHAR *)(gbuf + soff);
                copy_lower_loc(gloc, p.locale);
                *gst = { w, run.st_thick, run.st_pos, vertical ? reading : rtl ? 1 : 0, flow, gloc, mode };
                if (!vertical) { tt::CallOut app; hr = r->DrawStrikethrough(ctx, rtl ? sx0 + w : sx0, by, gst, p.effect.get()); }
                else {
                    FLOAT x, y;
                    page(s.x, vb + run.shift, &x, &y);
                    tt::CallOut app;
                    hr = r1 ? r1->DrawStrikethrough(ctx, x, y, base_angle, gst, p.effect.get()) : r->DrawStrikethrough(ctx, x, y, gst, p.effect.get());
                }
                if (FAILED(hr)) return hr;
                si = sj;
            }
            if (l.sign && L->sign) {
                DWRITE_INLINE_OBJECT_METRICS_ sm = {};
                { tt::CallOut app; L->sign->GetMetrics(&sm); }
                hr = inline_obj(l.sign_x, vertical ? vb - sm.baseline : by - sm.baseline, sm.width, sm.height, L->sign.get(), reading == 1, NULL);
                if (FAILED(hr)) return hr;
            }
        }
        return S_OK;
    }

    /* ---------------- metrics */
    HRESULT WINAPI TT_NOSP GetLineMetrics(DWRITE_LINE_METRICS_ *m, UINT32 max, UINT32 *count) override
    {
        if (!count || !tt_mem_writable(count, sizeof *count)) return E_INVALIDARG;
        Reading g(*this);
        HRESULT hr = analyze();
        if (hr) { layout_poke(count, (UINT32)0); return hr; }   /* Win11 */
        auto &lines = L->lines;
        if (max < lines.size() || !m) {
            if (!layout_poke(count, (UINT32)lines.size())) return E_INVALIDARG;
            return E_NOT_SUFFICIENT_BUFFER_;
        }
        size_t mcb = 0;
        if (!lines.empty() && (!tt::checked_mul(lines.size(), sizeof *m, &mcb) || !tt_mem_writable(m, mcb)))
            return E_INVALIDARG;
        for (size_t i = 0; i < lines.size(); i++) {
            const Line &l = lines[i];
            DWRITE_LINE_METRICS_ lm = { l.len, l.trailing_ws, l.newline_len, l.height, l.baseline, l.trimmed };
            if (!dw_poke_copy(m + i, &lm, sizeof lm)) return E_INVALIDARG;
        }
        if (!layout_poke(count, (UINT32)lines.size())) return E_INVALIDARG;
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetMetrics(DWRITE_TEXT_METRICS_ *m) override
    {
        if (!m || !tt_mem_writable(m, sizeof *m)) return E_INVALIDARG;
        Reading g(*this);
        HRESULT hr = analyze();
        if (hr) return hr;
        return dw_poke_copy(m, &L->tm, sizeof L->tm) ? S_OK : E_INVALIDARG;
    }

    /* ---------------- IDWriteTextLayout1-3 */
    HRESULT WINAPI TT_NOSP SetPairKerning(BOOL k, DWRITE_TEXT_RANGE_ r) override
    {
        if (r.length > UINT32_MAX - r.startPosition) return E_INVALIDARG;
        if (!r.length) return S_OK;
        return set_range_val(r, [](Props &p, const void *ctx) { p.kern = *(const BOOL *)ctx != 0; }, &k);
    }
    HRESULT WINAPI TT_NOSP GetPairKerning(UINT32 pos, BOOL *k, DWRITE_TEXT_RANGE_ *r) override
    {
        if (!k) return E_INVALIDARG;
        uint32_t val = 0; DWRITE_TEXT_RANGE_ rv = {};
        { LockGuard g(mu); val = (uint32_t)get_range(pos, r ? &rv : nullptr).kern; }
        return dw_poke_u32_range((uint32_t *)k, val, r, &rv) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI TT_NOSP SetCharacterSpacing(FLOAT lead, FLOAT trail, FLOAT min_adv, DWRITE_TEXT_RANGE_ r) override
    {
        if (!isfinite(lead) || !isfinite(trail) || !(min_adv >= 0) || !isfinite(min_adv) || r.length > UINT32_MAX - r.startPosition) return E_INVALIDARG;
        if (!r.length) return S_OK;
        struct Cs { FLOAT lead, trail, min_adv; } cs = { lead, trail, min_adv };
        return set_range_val(r, [](Props &p, const void *ctx) {
            auto *c = (const Cs *)ctx; p.lead = c->lead; p.trail = c->trail; p.min_adv = c->min_adv;
        }, &cs);
    }
    HRESULT WINAPI TT_NOSP GetCharacterSpacing(UINT32 pos, FLOAT *lead, FLOAT *trail, FLOAT *min_adv, DWRITE_TEXT_RANGE_ *r) override
    {
        if (!lead || !trail || !min_adv) return E_INVALIDARG;
        FLOAT vl = 0, vt = 0, vm = 0; DWRITE_TEXT_RANGE_ rv = {};
        {
            LockGuard g(mu);
            const Props &p = get_range(pos, r ? &rv : nullptr);
            vl = p.lead; vt = p.trail; vm = p.min_adv;
        }
        return dw_poke_3f_range(lead, vl, trail, vt, min_adv, vm, r, &rv) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI TT_NOSP GetMetrics(DWRITE_TEXT_METRICS1_ *m) override
    {
        if (!m || !tt_mem_writable(m, sizeof *m)) return E_INVALIDARG;
        Reading g(*this);
        HRESULT hr = analyze();
        if (hr) return hr;
        DWRITE_TEXT_METRICS1_ out_m = {};
        static_cast<DWRITE_TEXT_METRICS_ &>(out_m) = L->tm;
        out_m.heightIncludingTrailingWhitespace = L->height_ws;
        return dw_poke_copy(m, &out_m, sizeof out_m) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI TT_NOSP InvalidateLayout() override { LockGuard g(mu); dirty = true; return S_OK; }
    /* ---- IDWriteTextLayout4 */
    __attribute__((noinline)) HRESULT WINAPI set_font_axis_values_impl(const DWRITE_FONT_AXIS_VALUE_ *values, UINT32 count, DWRITE_TEXT_RANGE_ r)
    {
        size_t cb = 0;
        if (count && (!values || !tt::checked_mul((size_t)count, sizeof(DWRITE_FONT_AXIS_VALUE_), &cb) || !tt_mem_readable(values, cb)))
            return E_INVALIDARG;
        AxisBuf copy;
        bool faulted = false;
        if (count && !copy.try_assign(values, count, &faulted)) return faulted ? E_INVALIDARG : E_OUTOFMEMORY;
        return set_range(r, [&](Props &p) { p.axes = copy; });
    }
    HRESULT WINAPI TT_NOSP SetFontAxisValues(const DWRITE_FONT_AXIS_VALUE_ *values, UINT32 count, DWRITE_TEXT_RANGE_ r) override
    {
        if (count && !values) return E_INVALIDARG;
        return set_font_axis_values_impl(values, count, r);
    }
    UINT32 WINAPI TT_NOSP GetFontAxisValueCount(UINT32 pos) override
    { LockGuard g(mu);
        return (UINT32)span_at(pos)->second.axes.size();
    }
    __attribute__((noinline)) HRESULT WINAPI get_font_axis_values_impl(UINT32 pos, DWRITE_FONT_AXIS_VALUE_ *values, UINT32 count, DWRITE_TEXT_RANGE_ *r)
    {
        AxisBuf copy;
        DWRITE_TEXT_RANGE_ out_r = {};
        {
            LockGuard g(mu);
            const Props &p = get_range_sysv(pos, &out_r);
            if (count < p.axes.size()) return E_NOT_SUFFICIENT_BUFFER_;
            copy = p.axes;
        }
        size_t total_cb = 0;
        if (count) {
            if (!tt::checked_mul((size_t)count, sizeof(DWRITE_FONT_AXIS_VALUE_), &total_cb) || !tt_mem_writable(values, total_cb))
                return E_INVALIDARG;
        }
        if (r && !tt_mem_writable(r, sizeof *r)) return E_INVALIDARG;
        if (count && !dw_poke_zero(values, total_cb)) return E_INVALIDARG;
        if (!copy.empty() && !dw_poke_copy(values, copy.data(), copy.size() * sizeof(DWRITE_FONT_AXIS_VALUE_)))
            return E_INVALIDARG;
        if (r && !dw_poke_copy(r, &out_r, sizeof out_r)) return E_INVALIDARG;
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetFontAxisValues(UINT32 pos, DWRITE_FONT_AXIS_VALUE_ *values, UINT32 count, DWRITE_TEXT_RANGE_ *r) override
    {
        if (count && !values) return E_INVALIDARG;
        if (r && !tt_mem_writable(r, sizeof *r)) return E_INVALIDARG;
        return get_font_axis_values_impl(pos, values, count, r);
    }
    HRESULT WINAPI TT_NOSP GetLineMetrics(DWRITE_LINE_METRICS1_ *m, UINT32 max, UINT32 *count) override
    {
        if (!count || !tt_mem_writable(count, sizeof *count)) return E_INVALIDARG;
        Reading g(*this);
        HRESULT hr = analyze();
        if (hr) { layout_poke(count, (UINT32)0); return hr; }   /* Win11 */
        auto &lines = L->lines;
        if (max < lines.size() || !m) {
            if (!layout_poke(count, (UINT32)lines.size())) return E_INVALIDARG;
            return E_NOT_SUFFICIENT_BUFFER_;
        }
        size_t mcb = 0;
        if (!lines.empty() && (!tt::checked_mul(lines.size(), sizeof *m, &mcb) || !tt_mem_writable(m, mcb)))
            return E_INVALIDARG;
        for (size_t i = 0; i < lines.size(); i++) {
            const Line &l = lines[i];
            DWRITE_LINE_METRICS1_ lm = { { l.len, l.trailing_ws, l.newline_len, l.height, l.baseline, l.trimmed }, l.lead_before, l.lead_after };
            if (!dw_poke_copy(m + i, &lm, sizeof lm)) return E_INVALIDARG;
        }
        if (!layout_poke(count, (UINT32)lines.size())) return E_INVALIDARG;
        return S_OK;
    }
    /* the ink of the text (q1440.callback.inline.GetOverhangMetrics), asked for once for these lines */
    __attribute__((noinline)) void WINAPI ink_text()
    {
        Ink ink; bool all = true;
        for (const Line &l : L->lines) {
            if (l.hidden) continue;
            FLOAT base = L->top + l.top + l.baseline;
            for (const Seg &s : l.segs) {
                const Run &run = L->runs[s.run];
                UINT32 g0 = L->cl[s.c0].g0, g1 = L->cl[s.c1 - 1].g1;
                if (run.inline_obj || g1 <= g0 || (run.sa.shapes & 1)) continue;   /* no visual: Draw gives none either (inferred for Windows) */
                if (!run.face || !tt_probe_com_slots(run.face.get(), { 8, 10 })) { all = false; continue; }
                UINT32 ng = g1 - g0;
                size_t fm_off = (sizeof(DWRITE_FONT_METRICS_) + 7u) & ~size_t(7u);
                size_t gm_bytes = 0, gi_bytes = 0, tmp = 0, total = 0;
                if (!tt::checked_mul((size_t)ng, sizeof(DWRITE_GLYPH_METRICS_), &gm_bytes) ||
                    !tt::checked_mul((size_t)ng, sizeof(UINT16), &gi_bytes) ||
                    !tt::checked_add(fm_off, gm_bytes, &tmp) ||
                    !tt::checked_add(tmp, gi_bytes, &total)) { all = false; continue; }
                if (!enter()) return;
                auto *gbuf = (uint8_t *)tt_heap_alloc(total, true);
                if (!gbuf) { all = false; continue; }
                auto *gfm = (DWRITE_FONT_METRICS_ *)gbuf;
                auto *ggm = (DWRITE_GLYPH_METRICS_ *)(gbuf + fm_off);
                auto *ggi = (UINT16 *)(gbuf + fm_off + gm_bytes);
                memcpy(ggi, run.glyphs.data() + g0, gi_bytes);
                tt::UnwindUndo gbuf_undo(gbuf, tt_heap_free);
                HRESULT ghr;
                { tt::CallOut app; run.face->GetMetrics(gfm); }
                { tt::CallOut app; ghr = run.face->GetDesignGlyphMetrics(ggi, ng, ggm, FALSE); }
                gbuf_undo.end();
                if (ghr) { tt_heap_free(gbuf); all = false; continue; }
                FLOAT sc = run.em / (gfm->designUnitsPerEm ? gfm->designUnitsPerEm : 2048);
                for (UINT32 k = s.c0; k < s.c1; k++) {
                    const Cluster &c = L->cl[k];
                    FLOAT x = run.rtl ? c.x + c.width : c.x;
                    for (UINT32 i = c.g0; i < c.g1; i++) {
                        const DWRITE_GLYPH_METRICS_ &q = ggm[i - g0];
                        if (run.rtl) x -= run.adv[i];
                        FLOAT w = ((INT32)q.advanceWidth - q.leftSideBearing - q.rightSideBearing) * sc, h = ((INT32)q.advanceHeight - q.topSideBearing - q.bottomSideBearing) * sc;
                        FLOAT left = x + (run.rtl ? -run.off[i].advanceOffset : run.off[i].advanceOffset) + q.leftSideBearing * sc;
                        FLOAT up = base - run.off[i].ascenderOffset - (q.verticalOriginY - q.topSideBearing) * sc;
                        if (w > 0 && h > 0) ink.add(left, up, left + w, up + h);
                        if (!run.rtl) x += run.adv[i];
                    }
                }
                tt_heap_free(gbuf);
            }
        }
        L->ink = ink; L->inked = all;
    }
    __attribute__((noinline)) void WINAPI add_object_overhang(Ink &ink, IDWriteInlineObject *o, FLOAT x, FLOAT baseline)
    {
        if (!o || !tt_probe_com_slots(o, { 4, 5 })) return;
        DWRITE_INLINE_OBJECT_METRICS_ om = {}; DWRITE_OVERHANG_METRICS_ oo = {};
        if (!enter()) return;
        HRESULT ohr;
        { tt::CallOut app; ohr = o->GetMetrics(&om); }
        if (FAILED(ohr)) om = {};
        { tt::CallOut app; (void)o->GetOverhangMetrics(&oo); }
        FLOAT y = baseline - om.baseline;
        ink.add(x - oo.left, y - oo.top, x + om.width + oo.right, y + om.height + oo.bottom);
    }
    HRESULT WINAPI TT_NOSP GetOverhangMetrics(DWRITE_OVERHANG_METRICS_ *m) override
    {
        if (!m || !tt_mem_writable(m, sizeof *m)) return E_INVALIDARG;
        Reading g(*this);
        HRESULT hr = analyze();
        if (hr) return hr;
        const DWRITE_TEXT_METRICS_ &tm = L->tm;
        const Run *runs_data = L->runs.data();
        const Span *spans_data = L->spans.data();
        auto &lines = L->lines;
        if (!L->inked && L->reading < 2) ink_text();
        Ink ink = L->ink;
        /* an object's box and what it says to stick out of that (Win11 26100 ignores its HRESULT: layout.c:1199) */
        for (const Line &l : lines) {
            if (l.hidden) continue;
            for (const Seg &s : l.segs) {
                const Run &run = runs_data[s.run];
                if (run.inline_obj && spans_data[run.props].p.inl) add_object_overhang(ink, spans_data[run.props].p.inl.get(), s.x, L->top + l.top + l.baseline);
            }
            if (l.sign && L->sign) add_object_overhang(ink, L->sign.get(), l.sign_x, L->top + l.top + l.baseline);
        }
        DWRITE_OVERHANG_METRICS_ om = (ink.any && L->reading < 2)
            ? DWRITE_OVERHANG_METRICS_{ -ink.l, -ink.t, ink.r - tm.layoutWidth, ink.b - tm.layoutHeight }
            : DWRITE_OVERHANG_METRICS_{ -tm.left, -tm.top, tm.left + tm.width - tm.layoutWidth, tm.top + tm.height - tm.layoutHeight };
        return dw_poke_copy(m, &om, sizeof om) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI TT_NOSP GetClusterMetrics(DWRITE_CLUSTER_METRICS_ *m, UINT32 max, UINT32 *count) override
    {
        if (!count || !tt_mem_writable(count, sizeof *count)) return E_INVALIDARG;
        Reading g(*this);
        HRESULT hr = analyze();
        if (hr) { layout_poke(count, (UINT32)0); return hr; }   /* Win11 */
        auto &cl = L->cl;
        UINT32 copy = m ? std::min<UINT32>(max, (UINT32)cl.size()) : 0;
        size_t mcb = 0;
        if (copy && (!tt::checked_mul((size_t)copy, sizeof *m, &mcb) || !tt_mem_writable(m, mcb)))
            return E_INVALIDARG;
        const Cluster *cl_data = cl.data();
        for (UINT32 i = 0; i < copy; i++) {
            const Cluster &c = cl_data[i];
            DWRITE_CLUSTER_METRICS_ cm = {};
            cm.width = c.width; cm.length = (UINT16)c.len;
            cm.canWrapLineAfter = c.can_wrap; cm.isWhitespace = c.ws; cm.isNewline = c.newline; cm.isSoftHyphen = c.soft_hyphen; cm.isRightToLeft = c.rtl;
            if (!dw_poke_copy(m + i, &cm, sizeof cm)) return E_INVALIDARG;
        }
        if (!layout_poke(count, (UINT32)cl.size())) return E_INVALIDARG;
        if (max < cl.size() || (!m && !cl.empty())) return E_NOT_SUFFICIENT_BUFFER_;
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP DetermineMinWidth(FLOAT *w) override
    {
        if (!w || !tt_mem_writable(w, sizeof *w)) return E_INVALIDARG;
        Reading g(*this);
        HRESULT hr = analyze();
        if (hr) return hr;
        auto &cl = L->cl;
        /* the widest word: clusters between wrap opportunities, trailing whitespace excluded */
        FLOAT best = 0, cur = 0, ws_run = 0;
        for (const Cluster &c : cl) {
            if (c.ws || c.newline) ws_run += c.natural;
            else { cur += ws_run + c.natural; ws_run = 0; }
            best = std::max(best, cur);
            if (c.can_wrap || c.newline) { cur = 0; ws_run = 0; }
        }
        return layout_poke(w, best) ? S_OK : E_INVALIDARG;
    }

    /* ---------------- hit testing */
    void WINAPI TT_NOSP cluster_metrics(UINT32 k, DWRITE_HIT_TEST_METRICS_ *m)
    {
        const Run *runs = L->runs.data();
        const Cluster *cl = L->cl.data();
        const Line *lines = L->lines.data();
        FLOAT &top = L->top;
        const Cluster &c = cl[k];
        const Line &l = lines[c.line];
        if (l.hidden) {
            UINT32 fh = c.line;
            while (fh > 0 && lines[fh - 1].hidden) fh--;
            UINT32 tstart = lines[fh].start;
            *m = { tstart, len() > tstart ? len() - tstart : 0, lines[fh].x, top + lines[fh].top, 0.0f, 0.0f, c.level, TRUE, TRUE };
            return;
        }
        if (!c.visible && l.trimmed) {
            UINT32 v0 = l.visible_end < l.c1 ? l.visible_end : k;
            UINT32 t0 = cl[v0].start;
            UINT32 t1 = cl[l.c1 - 1].start + cl[l.c1 - 1].len;
            FLOAT sw = l.sign ? L->sign_m.width : 0.0f;
            FLOAT sx = l.sign ? l.sign_x : c.x;
            *m = { t0, t1 - t0, sx, top + l.top, sw, l.height, c.level, TRUE, TRUE };
            return;
        }
        const Run &run = runs[c.run];
        if (run.inline_obj) {
            *m = { c.start, c.len, c.x, top + l.top + l.baseline - run.obj_baseline, c.visible ? c.width : 0, run.ascent + run.descent, c.level, FALSE, !c.visible };
            return;
        }
        *m = { c.start, c.len, c.x, top + l.top, c.visible ? c.width : 0, l.height, c.level, TRUE, !c.visible };
        if (!fd.spacing_method) {   /* as high as its font: something else may make the line higher (q1440.callback.inline.HitTestTextPosition) */
            FLOAT up = run.ascent + line_gap(run.gap);
            m->top += l.baseline - up; m->height = up + run.descent;
        }
    }
    UINT32 cluster_of(UINT32 pos) const
    {
        UINT32 lo = 0, hi = (UINT32)L->cl.size();
        const Cluster *cl = L->cl.data();
        while (hi - lo > 1) { UINT32 mid = (lo + hi) / 2; if (cl[mid].start <= pos) lo = mid; else hi = mid; }
        return lo;
    }
    static __attribute__((noinline, cold)) void WINAPI hit_test_vert_ms(const Laid &l, DWRITE_HIT_TEST_METRICS_ *om, FLOAT *ox, FLOAT *oy)
    {
        FLOAT u = *ox;
        page_rect(l, *om);
        to_page(l, nullptr, u, 0, ox, oy);
        *ox = om->left;
    }
    HRESULT WINAPI TT_NOSP HitTestTextPosition(UINT32 pos, BOOL trailing, FLOAT *x, FLOAT *y, DWRITE_HIT_TEST_METRICS_ *m) override
    {
        if (!x || !y || !m || !tt_mem_writable(x, sizeof *x) || !tt_mem_writable(y, sizeof *y) || !tt_mem_writable(m, sizeof *m)) return E_INVALIDARG;
        Reading g(*this);
        HRESULT hr = analyze();
        if (hr) return hr;
        const Run *runs = L->runs.data();
        auto &cl = L->cl;
        const Cluster *cl_data = cl.data();
        auto &lines = L->lines;
        FLOAT &top = L->top;
        FLOAT ox = 0, oy = 0;
        DWRITE_HIT_TEST_METRICS_ om = {};
        if (cl.empty() || pos >= len()) {
            /* past the text: the end of the last line */
            const Line &l = lines.data()[lines.size() - 1];
            FLOAT ex = l.x;   /* an empty last line: where its text would start */
            UINT32 lv = rtl_para() ? 1u : 0u;
            BOOL is_txt = TRUE;
            if (l.c0 < l.c1) {
                const Cluster &c = cl_data[l.c1 - 1];
                ex = c.rtl ? c.x : c.x + (c.visible ? c.width : 0);
                lv = c.level;
                is_txt = !runs[c.run].inline_obj;
            }
            ox = ex; oy = top + l.top;
            om = { len(), 0, ex, top + l.top, 0, l.height, lv, is_txt, FALSE };
        } else {
            UINT32 k = cluster_of(pos);
            cluster_metrics(k, &om);
            const Cluster &c = cl_data[k];
            bool right = (trailing != 0) != c.rtl;
            ox = right ? om.left + om.width : om.left;
            oy = om.top;
        }
        if (__builtin_expect(vert(), 0)) hit_test_vert_ms(*L.get(), &om, &ox, &oy);   /* the caret's point on the page: the line's left edge */
        uint32_t ox_b = 0, oy_b = 0;
        memcpy(&ox_b, &ox, 4);
        memcpy(&oy_b, &oy, 4);
        return (dw_poke_u32(x, ox_b) && dw_poke_u32(y, oy_b) && dw_poke_copy(m, &om, sizeof om)) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI TT_NOSP HitTestPoint(FLOAT x, FLOAT y, BOOL *trailing, BOOL *inside, DWRITE_HIT_TEST_METRICS_ *m) override
    {
        if (!trailing || !inside || !m || !tt_mem_writable(trailing, sizeof *trailing) || !tt_mem_writable(inside, sizeof *inside) || !tt_mem_writable(m, sizeof *m)) return E_INVALIDARG;
        return hit_test_point_impl(x, y, trailing, inside, m);
    }
    __attribute__((noinline)) HRESULT WINAPI hit_test_point_impl(FLOAT x, FLOAT y, BOOL *trailing, BOOL *inside, DWRITE_HIT_TEST_METRICS_ *m)
    { ReadingSysv g(*this);
        HRESULT hr = analyze_sysv();
        if (hr) { DWRITE_HIT_TEST_METRICS_ z = {}; layout_poke(trailing, (BOOL)FALSE); layout_poke(inside, (BOOL)FALSE); dw_poke_copy(m, &z, sizeof z); return hr; }   /* Win11 */
        auto &cl = L->cl;
        auto &lines = L->lines;
        FLOAT &top = L->top;
        if (vert()) from_page(*L.get(), x, y, &x, &y);
        bool in = true;
        /* the line */
        UINT32 li = 0;
        FLOAT ly = y - top;
        if (ly < 0) in = false;
        while (li + 1 < lines.size() && (lines[li + 1].hidden ? false : ly >= lines[li + 1].top)) li++;
        if (ly >= lines[li].top + lines[li].height) in = false;
        const Line &l = lines[li];
        /* the line's clusters in visual order */
        std::vector<UINT32> vis;
        for (const Seg &s : l.segs) {
            if (!tt::try_vec_grow(vis, vis.size() + (size_t)(s.c1 - s.c0))) return E_OUTOFMEMORY;
            if (s.level & 1) for (UINT32 k = s.c1; k > s.c0; k--) vis.push_back(k - 1);
            else for (UINT32 k = s.c0; k < s.c1; k++) vis.push_back(k);
        }
        DWRITE_HIT_TEST_METRICS_ om = {};
        if (vis.empty()) {
            if (l.c0 < l.c1) {
                if (!tt::try_vec_grow(vis, vis.size() + 1)) return E_OUTOFMEMORY;
                vis.push_back(l.c0);
            } else {   /* an empty line: Win11 counts its zero-width box (edges included) and reports isText */
                BOOL tr = FALSE, ins = in && x == l.x;
                om = { l.start, 0, l.x, top + l.top, 0, l.height, rtl_para() ? 1u : 0u, TRUE, FALSE };
                if (vert()) page_rect(*L.get(), om);
                return (layout_poke(trailing, tr) && layout_poke(inside, ins) && tt_probe_poke_copy(m, &om, sizeof om)) ? S_OK : E_INVALIDARG;
            }
        }
        bool has_sign_box = l.trimmed && l.sign && l.visible_end < l.c1;
        const DWRITE_INLINE_OBJECT_METRICS_ &sm = L->sign_m;
        FLOAT sw = has_sign_box ? sm.width : 0.0f;
        bool sign_left = has_sign_box && ((cl[l.visible_end].level & 1) != 0);
        auto hit_sign = [&](bool tr, bool ins) -> HRESULT {
            UINT32 t0 = cl[l.visible_end].start;
            UINT32 t1 = cl[l.c1 - 1].start + cl[l.c1 - 1].len;
            om = { t0, t1 - t0, l.sign_x, top + l.top + l.baseline - sm.baseline, sw, sm.height, cl[l.visible_end].level, FALSE, TRUE };   /* its own box (q1440.sign.sign.HitTestPoint.GetMetrics.SetMaxWidth_60) */
            if (vert()) page_rect(*L.get(), om);
            return (layout_poke(trailing, (BOOL)tr) && layout_poke(inside, (BOOL)ins) && tt_probe_poke_copy(m, &om, sizeof om)) ? S_OK : E_INVALIDARG;
        };
        if (has_sign_box) {
            if (sign_left && x < l.sign_x) return hit_sign(true, false);
            if (!sign_left && x > l.sign_x + sw) return hit_sign(true, false);
            if (x >= l.sign_x && x <= l.sign_x + sw) return hit_sign((x >= l.sign_x + sw / 2) != sign_left, in);
        }
        UINT32 k = vis[0];
        bool trail = false;
        const Cluster &first = cl[vis[0]], &last = cl[vis.back()];
        if (x < first.x) { k = vis[0]; trail = first.rtl; in = false; }
        else if (x > last.x + last.width) { k = vis.back(); trail = !last.rtl && !last.newline; in = false; }   /* past a hard break: before it (Win11 26100) */
        else {   /* the right edge itself is inside (Win11 26100) */
            k = vis.back();
            for (UINT32 v : vis) if (x >= cl[v].x && x < cl[v].x + cl[v].width) { k = v; break; }
            trail = !cl[k].newline && ((x >= cl[k].x + cl[k].width / 2) != cl[k].rtl);
        }
        /* the end of a CR LF is its CR (Win11 26100: sweep60, sweep83; bug: the LF, since they are two clusters) */
        if (cl[k].newline && k > l.c0 && text[cl[k].start] == u'\n' && text[cl[k].start - 1] == u'\r') k--;
        cluster_metrics(k, &om);
        if (cl[k].newline) om.length = 1;
        if (vert()) page_rect(*L.get(), om);
        return (layout_poke(trailing, (BOOL)trail) && layout_poke(inside, (BOOL)in) && tt_probe_poke_copy(m, &om, sizeof om)) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI TT_NOSP HitTestTextRange(UINT32 pos, UINT32 n, FLOAT ox, FLOAT oy, DWRITE_HIT_TEST_METRICS_ *m, UINT32 max, UINT32 *count) override
    {
        if (!count || !tt_mem_writable(count, sizeof *count)) return E_INVALIDARG;
        return hit_test_range_impl(pos, n, ox, oy, m, max, count);
    }
    __attribute__((noinline)) HRESULT WINAPI hit_test_range_impl(UINT32 pos, UINT32 n, FLOAT ox, FLOAT oy, DWRITE_HIT_TEST_METRICS_ *m, UINT32 max, UINT32 *count)
    { ReadingSysv g(*this);
        if (!layout_poke(count, (UINT32)0)) return E_INVALIDARG;
        HRESULT hr = analyze_sysv();
        if (hr) return hr;
        auto &runs = L->runs;
        auto &cl = L->cl;
        auto &lines = L->lines;
        FLOAT &top = L->top;
        std::vector<DWRITE_HIT_TEST_METRICS_> out;
        if (!n || cl.empty() || pos >= len()) {
            FLOAT x, y; DWRITE_HIT_TEST_METRICS_ h;
            HitTestTextPosition(pos, FALSE, &x, &y, &h);
            h.width = 0; h.left = x; h.length = 0;   /* an empty range is a caret, length 0 (Win11 26100) */
            if (!tt::try_vec_grow(out, out.size() + 1)) return E_OUTOFMEMORY;
            out.push_back(h);
        } else {
            UINT32 end = n > len() - pos ? len() : pos + n;
            for (const Line &l : lines) {
                if (l.hidden) continue;
                /* visible clusters of the range in visual order, merged when adjacent */
                bool open = false; DWRITE_HIT_TEST_METRICS_ cur = {};
                auto flush = [&]() -> bool {
                    if (!open) return true;
                    if (!tt::try_vec_grow(out, out.size() + 1)) return false;
                    out.push_back(cur);
                    open = false;
                    return true;
                };
                for (const Seg &s : l.segs) {
                    bool rtl = s.level & 1;
                    for (UINT32 i = 0; i < s.c1 - s.c0; i++) {
                        UINT32 k = rtl ? s.c1 - 1 - i : s.c0 + i;
                        const Cluster &c = cl[k];
                        if (c.start + c.len <= pos || c.start >= end) { if (!flush()) return E_OUTOFMEMORY; continue; }
                        const Run &run = runs[c.run];
                        BOOL is_txt = !run.inline_obj;
                        FLOAT ct = run.inline_obj ? (top + l.top + l.baseline - run.obj_baseline) : (top + l.top);
                        FLOAT ch = run.inline_obj ? (run.ascent + run.descent) : l.height;
                        if (open && cur.isText == is_txt && cur.bidiLevel == c.level && fabsf(cur.left + cur.width - c.x) < 1e-3f &&
                            fabsf(cur.top - ct) < 1e-3f && fabsf(cur.height - ch) < 1e-3f) {
                            cur.width += c.width; cur.length += c.len; cur.textPosition = std::min(cur.textPosition, c.start);
                        } else {
                            if (!flush()) return E_OUTOFMEMORY;
                            cur = { c.start, c.len, c.x, ct, c.width, ch, c.level, is_txt, FALSE };
                            open = true;
                        }
                    }
                }
                if (!flush()) return E_OUTOFMEMORY;
            }
            if (vert()) for (auto &h : out) page_rect(*L.get(), h);   /* the empty range's caret came from HitTestTextPosition */
        }
        for (auto &h : out) { h.left += ox; h.top += oy; }
        if (max < out.size() || !m) {
            if (!layout_poke(count, (UINT32)out.size())) return E_INVALIDARG;
            return E_NOT_SUFFICIENT_BUFFER_;
        }
        size_t mcb = 0;
        if (!out.empty() && (!tt::checked_mul(out.size(), sizeof *m, &mcb) || !tt_mem_writable(m, mcb)))
            return E_INVALIDARG;
        if (!out.empty() && !tt_probe_poke_copy(m, out.data(), mcb)) return E_INVALIDARG;
        if (!layout_poke(count, (UINT32)out.size())) return E_INVALIDARG;
        return S_OK;
    }
};

} // namespace tt_dwrite_layout

HRESULT dwrite_create_text_format(const WCHAR *family, IDWriteFontCollection *c, int weight, int style, int stretch, FLOAT size, const WCHAR *locale, void **out)
{
    using namespace tt_dwrite_layout;
    if (!out || !tt_mem_writable(out, sizeof *out) || !layout_poke(out, (void *)NULL)) return E_INVALIDARG;
    if (!family || !locale || !(size > 0) || !valid_weight(weight) || !valid_style(style) || !valid_stretch(stretch)) return E_INVALIDARG;
    if (c && !tt_probe_com_slots(c, { 4, 5 })) return E_INVALIDARG;
    ws fam, loc;
    bool oom = false;
    if (!read_wstr(family, fam, &oom)) return oom ? E_OUTOFMEMORY : E_INVALIDARG;
    if (!read_locale(locale, loc, &oom)) return oom ? E_OUTOFMEMORY : E_INVALIDARG;
    auto *f = new (std::nothrow) TextFormat();
    if (!f) return E_OUTOFMEMORY;
    f->fd.family = std::move(fam); f->fd.locale = std::move(loc);
    f->fd.weight = weight; f->fd.style = style; f->fd.stretch = stretch; f->fd.size = size; f->fd.tab = size * 4;
    {
        tt::UnwindUndo f_undo(f, [](void *p) { static_cast<TextFormat *>(p)->Release(); });
        f->fd.coll = ref(c);
        f_undo.end();
    }
    publish(f);
    if (!layout_poke(out, static_cast<void *>(static_cast<IDWriteTextFormat *>(f)))) { f->Release(); return E_INVALIDARG; }
    return S_OK;
}

HRESULT dwrite_create_text_format3(const WCHAR *family, IDWriteFontCollection *c, const DWRITE_FONT_AXIS_VALUE_ *axis_values, UINT32 num_axis,
    FLOAT size, const WCHAR *locale, IDWriteTextFormat3 **out)
{
    using namespace tt_dwrite_layout;
    if (!out || !tt_mem_writable(out, sizeof *out) || !layout_poke(out, (IDWriteTextFormat3 *)NULL)) return E_INVALIDARG;
    size_t cb = 0;
    if (!family || !locale || !(size > 0) ||
        (num_axis && (!axis_values || !tt::checked_mul((size_t)num_axis, sizeof(DWRITE_FONT_AXIS_VALUE_), &cb) || !tt_mem_readable(axis_values, cb))))
        return E_INVALIDARG;
    if (c && !tt_probe_com_slots(c, { 4, 5 })) return E_INVALIDARG;
    AxisBuf copy;
    bool faulted = false;
    if (num_axis && !copy.try_assign(axis_values, num_axis, &faulted)) return faulted ? E_INVALIDARG : E_OUTOFMEMORY;
    ws fam, loc;
    bool oom = false;
    if (!read_wstr(family, fam, &oom)) return oom ? E_OUTOFMEMORY : E_INVALIDARG;
    if (!read_locale(locale, loc, &oom)) return oom ? E_OUTOFMEMORY : E_INVALIDARG;
    int weight = 400, stretch = 5, style = 0;
    if (num_axis) dwrite_axes_to_wss(copy.data(), num_axis, &weight, &stretch, &style);
    auto *f = new (std::nothrow) TextFormat();
    if (!f) return E_OUTOFMEMORY;
    f->fd.family = std::move(fam); f->fd.locale = std::move(loc);
    f->fd.weight = weight; f->fd.style = style; f->fd.stretch = stretch; f->fd.size = size; f->fd.tab = size * 4;
    f->fd.axes = std::move(copy);
    {
        tt::UnwindUndo f_undo(f, [](void *p) { static_cast<TextFormat *>(p)->Release(); });
        f->fd.coll = ref(c);
        f_undo.end();
    }
    publish(f);
    if (!layout_poke(out, static_cast<IDWriteTextFormat3 *>(f))) { f->Release(); return E_INVALIDARG; }
    return S_OK;
}

HRESULT dwrite_create_text_layout(const WCHAR *s, UINT32 len, void *format, FLOAT w, FLOAT h, int mode, FLOAT ppd, const DWRITE_MATRIX_ *t, void **out)
{
    using namespace tt_dwrite_layout;
    if (!out || !tt_mem_writable(out, sizeof *out)) return E_INVALIDARG;
    if (!layout_poke(out, (void *)NULL)) return E_INVALIDARG;
    if (!format || !s || !(w >= 0) || !(h >= 0)) return E_INVALIDARG;
    size_t sb = 0;
    if (len) {
        if (!tt_mem_readable(s, sizeof(WCHAR))) return E_INVALIDARG;
        size_t chars = 0, ab = 0;
        if ((size_t)len > std::u16string().max_size() ||
            !tt::checked_mul((size_t)len, sizeof(WCHAR), &sb) ||
            !tt::checked_add((size_t)len, (size_t)1, &chars) ||
            !tt::checked_mul(chars, sizeof(char16_t), &ab) ||
            !tt::can_alloc_hw(ab))
            return E_OUTOFMEMORY;
        if (!tt_mem_readable(s, sb)) return E_INVALIDARG;
    }
    DWRITE_MATRIX_ xform = {};
    if (t && !tt_probe_peek_copy(&xform, t, sizeof xform)) return E_INVALIDARG;
    auto *l = new (std::nothrow) TextLayout();
    if (!l || !l->L.get()) { if (l) l->Release(); return E_OUTOFMEMORY; }
    {
        tt::UnwindUndo l_undo(l, [](void *p) { static_cast<TextLayout *>(p)->Release(); });
        if (HRESULT hr = read_format((IDWriteTextFormat *)format, l->fd)) { l_undo.end(); l->Release(); return hr; }
        if (len) {
            if (!tt::try_str_reset_resize(l->text, (size_t)len)) { l_undo.end(); l->Release(); return E_OUTOFMEMORY; }
            if (!tt_probe_peek_copy(&l->text[0], s, sb)) { l_undo.end(); l->Release(); return E_INVALIDARG; }
        }
        l->maxw = w; l->maxh = h; l->mode = mode; l->ppd = ppd > 0 ? ppd : 1;
        if (t) { l->xform = xform; l->has_xform = true; }
        Props p;
        p.coll = l->fd.coll; p.family = l->fd.family; p.locale = l->fd.locale;
        p.weight = l->fd.weight; p.style = l->fd.style; p.stretch = l->fd.stretch; p.size = l->fd.size;
        p.axes = l->fd.axes;
        if (!tt::try_alloc_probe(sizeof(std::map<UINT32, Props>::value_type) + 64u)) { l_undo.end(); l->Release(); return E_OUTOFMEMORY; }
        l->spans.emplace(0, std::move(p));
        l_undo.end();
    }
    if (!layout_poke(out, static_cast<void *>(static_cast<IDWriteTextLayout *>(l)))) { l->Release(); return E_INVALIDARG; }
    return S_OK;
}

HRESULT dwrite_create_ellipsis_sign(void *format, void **out)
{
    using namespace tt_dwrite_layout;
    if (!out || !tt_mem_writable(out, sizeof *out) || !layout_poke(out, (void *)NULL)) return E_INVALIDARG;
    if (!format) return E_INVALIDARG;
    auto *d = new (std::nothrow) FormatData();
    if (!d) return E_OUTOFMEMORY;
    tt::UnwindUndo d_undo(d, [](void *p) { delete static_cast<FormatData *>(p); });
    if (HRESULT hr = read_format((IDWriteTextFormat *)format, *d)) { d_undo.end(); delete d; return hr; }
    if ((d->reading >= 2) == (d->flow < 2)) { d_undo.end(); delete d; return DWRITE_E_FLOWDIRECTIONCONFLICTS; }
    auto *e = new (std::nothrow) EllipsisSign();
    if (!e) { d_undo.end(); delete d; return E_OUTOFMEMORY; }
    tt::UnwindUndo e_undo(e, [](void *p) { static_cast<EllipsisSign *>(p)->Release(); });
    FLOAT sz = d->size;
    e->size = sz; e->reading = d->reading; e->locale = d->locale;
    e->face = AppPtr<IDWriteFontFace>(face_for(d->coll.get(), d->family, d->weight, d->style, d->stretch, 0x2026, d->locale));
    d_undo.end();
    delete d;
    if (e->face) {
        e->glyph = glyph_of(e->face.get(), 0x2026);
        if (tt_probe_com_iface(e->face.get(), 11, true)) {
            struct EllMetBuf { UINT16 glyph; DWRITE_FONT_METRICS_ fm; DWRITE_GLYPH_METRICS_ gm; };
            auto *mb = (EllMetBuf *)tt_heap_alloc(sizeof(EllMetBuf), true);
            if (!mb) { e_undo.end(); e->Release(); return E_OUTOFMEMORY; }
            mb->glyph = e->glyph;
            tt::UnwindUndo mb_undo(mb, tt_heap_free);
            { tt::CallOut app; e->face->GetMetrics(&mb->fm); }
            { tt::CallOut app; e->face->GetDesignGlyphMetrics(&mb->glyph, 1, &mb->gm, FALSE); }
            FLOAT sc = sz / (mb->fm.designUnitsPerEm ? mb->fm.designUnitsPerEm : 2048);
            e->advance = mb->gm.advanceWidth * sc; e->ascent = mb->fm.ascent * sc; e->descent = mb->fm.descent * sc;
            mb_undo.end();
            tt_heap_free(mb);
        }
    }
    e_undo.end();
    if (!layout_poke(out, static_cast<void *>(static_cast<IDWriteInlineObject *>(e)))) { e->Release(); return E_INVALIDARG; }
    return S_OK;
}
