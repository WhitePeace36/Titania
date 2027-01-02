/*
 * ole32: drag and drop. RegisterDragDrop / RevokeDragDrop keep the windows' IDropTarget; DoDragDrop
 * runs the drag on the calling thread.
 *
 *  - With a Wayland pointer button held over one of our windows, DoDragDrop starts a Wayland drag
 *    (wl_data_device.start_drag) offering the data object's formats as MIME types (the clipboard's
 *    mapping). Requests for data (from other clients or our own windows) are rendered from the
 *    IDataObject on the dragging thread; the compositor's action is the effect. IDropSource gets
 *    QueryContinueDrag (the button counts as held until the compositor reports the drop; Escape
 *    cancels) and GiveFeedback with the action.
 *  - Otherwise DoDragDrop tracks the mouse itself, as Windows does: QueryContinueDrag every round,
 *    the registered target under the pointer (the window or its nearest registered ancestor) gets
 *    DragEnter / DragOver / DragLeave with the allowed effects, GiveFeedback the effect it answered,
 *    and Drop when the source says DRAGDROP_S_DROP over a target that takes it.
 *  - Drags from Wayland clients over a window with a registered IDropTarget become DragEnter /
 *    DragOver / DragLeave / Drop on that window's thread, with an IDataObject that reads the offer
 *    (CF_HDROP from text/uri-list, CF_UNICODETEXT / CF_TEXT, CF_DIB from PNG or BMP, registered
 *    formats); the effect the target answers becomes the offer's accepted MIME type and action. Our
 *    own DoDragDrop over a target on the same thread hands the target the source's data object
 *    itself (reading through the compositor would wait for the thread that is reading).
 */
#include "user.h"
#include "com.h"
#include "istream.h"
#include "util/box_vec.h"
#include "util/istream_read.h"
#include "util/call_refs.h"
#include "util/com_alloc.h"
#include "util/com_box.h"
#include "util/com_slots.h"
#include "util/guest_copy.h"
#include "util/k32_alloc.h"
#include "util/owned_calls.h"
#include "util/read_once.h"
#include "util/try_alloc.h"
#include "util/unwind_undo.h"
#include "util/sysv_lock.h"
#include <new>
#include <string>
#include <vector>
#include <unistd.h>

#define API_FN(dll, name, ...) ({ static void *slot_ = nullptr; (__VA_ARGS__)tt_cached_builtin(&slot_, "" dll, "" name); })

#define DRAGDROP_S_DROP ((HRESULT)0x00040100)
#define DRAGDROP_S_CANCEL ((HRESULT)0x00040101)
#define DRAGDROP_S_USEDEFAULTCURSORS ((HRESULT)0x00040102)
#define DRAGDROP_E_NOTREGISTERED ((HRESULT)0x80040100)
#define DRAGDROP_E_ALREADYREGISTERED ((HRESULT)0x80040101)
#define DRAGDROP_E_INVALIDHWND ((HRESULT)0x80040102)
#define DV_E_FORMATETC ((HRESULT)0x80040064)
#define DV_E_TYMED ((HRESULT)0x80040069)
#define DV_E_DVASPECT ((HRESULT)0x8004006B)
#define DV_E_LINDEX ((HRESULT)0x80040068)
#define STG_E_MEDIUMFULL ((HRESULT)0x80030070)
#define OLE_E_ADVISENOTSUPPORTED ((HRESULT)0x80040003)
#define E_UNEXPECTED_ ((HRESULT)0x8000FFFF)
#define SUCCEEDED(hr) ((HRESULT)(hr) >= 0)
#define FAILED(hr) ((HRESULT)(hr) < 0)

/* interfaces we call on the program's objects: not in an anonymous namespace, or GCC devirtualises
 * the calls to our own implementations */
namespace tt_ole {
struct POINTL_ { LONG x, y; };
struct FORMATETC_ { WORD cfFormat; void *ptd; DWORD dwAspect; LONG lindex; DWORD tymed; };
struct STGMEDIUM_ { DWORD tymed; HANDLE hGlobal; tt::IUnknown *pUnkForRelease; };
struct IEnumFORMATETC_ : tt::IUnknown {
    virtual HRESULT WINAPI Next(ULONG n, FORMATETC_ *out, ULONG *fetched) = 0;
    virtual HRESULT WINAPI Skip(ULONG n) = 0;
    virtual HRESULT WINAPI Reset() = 0;
    virtual HRESULT WINAPI Clone(IEnumFORMATETC_ **out) = 0;
};
struct IDataObject_ : tt::IUnknown {
    virtual HRESULT WINAPI GetData(FORMATETC_ *f, STGMEDIUM_ *m) = 0;
    virtual HRESULT WINAPI GetDataHere(FORMATETC_ *f, STGMEDIUM_ *m) = 0;
    virtual HRESULT WINAPI QueryGetData(FORMATETC_ *f) = 0;
    virtual HRESULT WINAPI GetCanonicalFormatEtc(FORMATETC_ *in, FORMATETC_ *out) = 0;
    virtual HRESULT WINAPI SetData(FORMATETC_ *f, STGMEDIUM_ *m, BOOL release) = 0;
    virtual HRESULT WINAPI EnumFormatEtc(DWORD dir, IEnumFORMATETC_ **out) = 0;
    virtual HRESULT WINAPI DAdvise(FORMATETC_ *f, DWORD flags, void *sink, DWORD *conn) = 0;
    virtual HRESULT WINAPI DUnadvise(DWORD conn) = 0;
    virtual HRESULT WINAPI EnumDAdvise(void **out) = 0;
};
struct IDropTarget_ : tt::IUnknown {
    virtual HRESULT WINAPI DragEnter(IDataObject_ *data, DWORD keys, POINTL_ pt, DWORD *effect) = 0;
    virtual HRESULT WINAPI DragOver(DWORD keys, POINTL_ pt, DWORD *effect) = 0;
    virtual HRESULT WINAPI DragLeave() = 0;
    virtual HRESULT WINAPI Drop(IDataObject_ *data, DWORD keys, POINTL_ pt, DWORD *effect) = 0;
};
struct IDropSource_ : tt::IUnknown {
    virtual HRESULT WINAPI QueryContinueDrag(BOOL escape, DWORD keys) = 0;
    virtual HRESULT WINAPI GiveFeedback(DWORD effect) = 0;
};
TT_GUID(IID_IDataObject_, 0x0000010E, 0, 0, 0xC0, 0, 0, 0, 0, 0, 0, 0x46);
TT_GUID(IID_IEnumFORMATETC_, 0x00000103, 0, 0, 0xC0, 0, 0, 0, 0, 0, 0, 0x46);

}   // namespace tt_ole
using namespace tt_ole;

namespace {

constexpr DWORD MK_LBUTTON = 1, MK_RBUTTON = 2, MK_MBUTTON = 0x10, TYMED_HGLOBAL = 1, TYMED_ISTREAM = 4, TYMED_GDI = 16, TYMED_MFPICT = 32, TYMED_ENHMF = 64, DVASPECT_CONTENT = 1;
constexpr DWORD DROPEFFECT_COPY = 1, DROPEFFECT_MOVE = 2;

struct DropBox {
    LONG refs = 1;
    IDropTarget_ *p;
    explicit DropBox(IDropTarget_ *u) : p(u) {}
    void pin() { __atomic_add_fetch(&refs, 1, __ATOMIC_RELAXED); }
    void unpin()
    {
        if (__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL) == 0) {
            IDropTarget_ *u = p;
            delete this;
            tt::com_release_safe(u);
        }
    }
};
class DropRef {
    DropBox *b_ = nullptr;
    tt::UnwindUndo undo_;
    static void undo_unpin(void *p) { if (p) static_cast<DropBox *>(p)->unpin(); }
public:
    __attribute__((always_inline)) explicit DropRef(DropBox *b) : b_(b), undo_(b, undo_unpin, false) {}
    DropRef(const DropRef &) = delete;
    DropRef &operator=(const DropRef &) = delete;
    __attribute__((always_inline)) ~DropRef() { undo_.end(); if (b_) b_->unpin(); }
};

pthread_mutex_t drop_lock = PTHREAD_RECURSIVE_MUTEX_INITIALIZER_NP;
__attribute__((constructor)) static void drop_lock_region(void) { tt_mutex_region(&drop_lock); }
/* Raw DropBox* entries so process exit never runs COM Release() from a global destructor. */
std::vector<std::pair<HWND, DropBox *>> drop_targets;

DWORD current_tid() { return API_FN("kernel32", "GetCurrentThreadId", DWORD (WINAPI *)(void))(); }
/* pure read-only lookup for tt-wayland (no Win32 TEB/SEH: never call PE COM AddRef/Release here) */
HWND find_target_hwnd(HWND h)
{
    HWND seen_sbo[64];
    size_t seen_n = 0;
    std::vector<HWND> seen_ov;
    auto visit = [&](HWND x) -> bool {
        for (size_t i = 0; i < seen_n; i++) if (seen_sbo[i] == x) return false;
        for (HWND s : seen_ov) if (s == x) return false;
        if (seen_n < 64) { seen_sbo[seen_n++] = x; return true; }
        if (!tt::try_vec_grow(seen_ov, seen_ov.size() + 1u)) return false;
        seen_ov.push_back(x);
        return true;
    };
    while (h && visit(h)) {
        {
            tt::SysvScopedLock l(drop_lock);
            for (auto &d : drop_targets) if (d.first == h) return h;
        }
        tt_window *w = tt_window_get(h);
        if (!w || !(w->style & 0x40000000 /* WS_CHILD */)) break;
        h = w->parent;
    }
    return nullptr;
}
/* the registered target of a window or its nearest ancestor (a reference for the caller) */
IDropTarget_ *target_of(HWND h, HWND *found)
{
    DropBox *box = nullptr;
    HWND hit = nullptr;
    {
        HWND seen_sbo[64];
        size_t seen_n = 0;
        std::vector<HWND> seen_ov;
        auto visit = [&](HWND x) -> bool {
            for (size_t i = 0; i < seen_n; i++) if (seen_sbo[i] == x) return false;
            for (HWND s : seen_ov) if (s == x) return false;
            if (seen_n < 64) { seen_sbo[seen_n++] = x; return true; }
            if (!tt::try_vec_grow(seen_ov, seen_ov.size() + 1u)) return false;
            seen_ov.push_back(x);
            return true;
        };
        while (h && visit(h)) {
            {
                tt::SysvScopedLock l(drop_lock);
                for (auto &d : drop_targets) if (d.first == h) { box = d.second; box->pin(); hit = h; break; }
            }
            if (box) break;
            tt_window *w = tt_window_get(h);
            if (!w || !(w->style & 0x40000000 /* WS_CHILD */)) break;
            h = w->parent;
        }
    }
    if (!box) return nullptr;
    DropRef ref(box);
    IDropTarget_ *t = box->p;
    if (!tt::com_addref_safe(t)) return nullptr;
    if (found) *found = hit;
    return t;
}
DWORD key_state()
{
    typedef SHORT (WINAPI *gaks_t)(int);
    gaks_t g = API_FN("user32", "GetAsyncKeyState", gaks_t);
    DWORD k = 0;
    if (g(0x01) < 0) k |= 0x0001;   /* MK_LBUTTON */
    if (g(0x02) < 0) k |= 0x0002;   /* MK_RBUTTON */
    if (g(0x10) < 0) k |= 0x0004;   /* MK_SHIFT */
    if (g(0x11) < 0) k |= 0x0008;   /* MK_CONTROL */
    if (g(0x04) < 0) k |= 0x0010;   /* MK_MBUTTON */
    if (g(0x12) < 0) k |= 0x0020;   /* MK_ALT */
    return k;
}
DWORD effect_of_action(uint32_t a) { return (a & 1 ? DROPEFFECT_COPY : 0) | (a & 2 ? DROPEFFECT_MOVE : 0); }
uint32_t actions_of_effect(DWORD e) { return (e & DROPEFFECT_COPY ? 1u : 0u) | (e & DROPEFFECT_MOVE ? 2u : 0u); }
void set_cursor_for(DWORD eff)
{
    typedef HANDLE (WINAPI *lc_t)(HINSTANCE, const WCHAR *); typedef HANDLE (WINAPI *sc_t)(HANDLE);
    UINT id = eff ? 32512 /* IDC_ARROW */ : 32648 /* IDC_NO */;
    API_FN("user32", "SetCursor", sc_t)(API_FN("user32", "LoadCursorW", lc_t)(nullptr, (const WCHAR *)(ULONG_PTR)id));
}
bool is_input(UINT m) { return (m >= 0x0100 && m <= 0x0109) || (m >= 0x0200 && m <= 0x020E); }
/* the formats a data object offers in HGLOBALs (EnumFormatEtc, else probing the common ones) */
std::vector<UINT> formats_of(IDataObject_ *d)
{
    tt::BoxVec<UINT> box;   /* lives across the data object's calls */
    if (!box.v) return {};
    std::vector<UINT> &out = *box.v;
    IEnumFORMATETC_ *en = nullptr;
    HRESULT ehr;
    { tt::AppCall app; ehr = d->EnumFormatEtc(1 /* DATADIR_GET */, &en); }
    if (SUCCEEDED(ehr) && en && tt_probe_com_iface(en, 6, true)) {
        tt::CallRefs refs;
        refs.hold(en);
        FORMATETC_ f;
        int n = 0;
        for (; n < 256; n++) {
            HRESULT nhr;
            { tt::AppCall app; nhr = en->Next(1, &f, nullptr); }
            if (nhr != S_OK) break;
            if (f.ptd) tt_CoTaskMemFree(f.ptd);
            if (f.tymed & TYMED_HGLOBAL) out.push_back(f.cfFormat);
        }
        HRESULT rhr = E_FAIL;
        if (n > 0) { tt::AppCall app; rhr = en->Reset(); }
        if (n > 0 && SUCCEEDED(rhr)) {
            out.clear();
            for (int k = 0; k < 256; k++) {
                HRESULT nhr;
                { tt::AppCall app; nhr = en->Next(1, &f, nullptr); }
                if (nhr != S_OK) break;
                if (f.ptd) tt_CoTaskMemFree(f.ptd);
                if (f.tymed & TYMED_HGLOBAL) out.push_back(f.cfFormat);
            }
        }
        refs.undo(en);
        if (n > 0) {
            FORMATETC_ q = { 1 /* CF_TEXT */, nullptr, DVASPECT_CONTENT, -1, TYMED_HGLOBAL };
            tt::AppCall app;
            d->QueryGetData(&q);
        }
    } else if (SUCCEEDED(ehr) && en) {
        tt::com_release_safe(en);
    }
    if (out.empty())
        for (UINT c : { 13u, 1u, 15u, 8u, 17u }) {
            FORMATETC_ f = { (WORD)c, nullptr, DVASPECT_CONTENT, -1, TYMED_HGLOBAL };
            HRESULT qhr;
            { tt::AppCall app; qhr = d->QueryGetData(&f); }
            if (qhr == S_OK) out.push_back(c);
        }
    return std::move(out);
}
std::string global_bytes(HANDLE h)
{
    void *p = h ? tt_GlobalLock(h) : nullptr;
    if (!p) return std::string();
    std::string s((const char *)p, tt_GlobalSize(h));
    tt_GlobalUnlock(h);
    return s;
}
/* a format's bytes from a data object (HGLOBAL) */
bool data_bytes(IDataObject_ *d, UINT fmt, std::string &out)
{
    FORMATETC_ f = { (WORD)fmt, nullptr, DVASPECT_CONTENT, -1, TYMED_HGLOBAL };
    STGMEDIUM_ m = {};
    HRESULT ghr;
    { tt::AppCall app; ghr = d->GetData(&f, &m); }
    if (FAILED(ghr)) return false;
    if (m.tymed != TYMED_HGLOBAL) {
        API_FN("ole32", "ReleaseStgMedium", void (WINAPI *)(STGMEDIUM_ *))(&m);
        return false;
    }
    out = global_bytes(m.hGlobal);
    API_FN("ole32", "ReleaseStgMedium", void (WINAPI *)(STGMEDIUM_ *))(&m);
    return true;
}

/* ---- an IDataObject over a Wayland offer (or the test hook's fake offer) ---- */
class FormatEnum final : public tt::Com<FormatEnum, IEnumFORMATETC_> {
    std::vector<FORMATETC_> f_; size_t pos_ = 0;
public:
    explicit FormatEnum(std::vector<FORMATETC_> f) : f_(std::move(f)) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IEnumFORMATETC_ }); }
    HRESULT WINAPI Next(ULONG n, FORMATETC_ *out, ULONG *fetched) override
    {
        if (fetched && !tt_mem_writable(fetched, sizeof *fetched)) return E_POINTER;
        if (!out) return E_POINTER;
        size_t bytes = 0;
        if (n && (!tt::checked_mul((size_t)n, sizeof *out, &bytes) || !tt_mem_writable(out, bytes))) return E_POINTER;
        ULONG k = 0;
        for (; k < n && pos_ < f_.size(); k++, pos_++) out[k] = f_[pos_];
        if (fetched) *fetched = k;
        return k == n ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Skip(ULONG n) override { if (n > f_.size() - pos_) { pos_ = f_.size(); return S_FALSE; } pos_ += n; return S_OK; }
    HRESULT WINAPI Reset() override { pos_ = 0; return S_OK; }
    HRESULT WINAPI Clone(IEnumFORMATETC_ **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        *out = nullptr;
        FormatEnum *e = new (std::nothrow) FormatEnum(f_);
        if (!e) return E_OUTOFMEMORY;
        e->pos_ = pos_;
        *out = e;
        return S_OK;
    }
};

struct fake_offer { std::vector<std::pair<std::string, std::string>> items; DWORD last_effect = 0; std::string last_mime; bool finished = false; DWORD finish_effect = 0; };
fake_offer test_offer;   /* TitaniaInjectDrag */
constexpr uint64_t TEST_OFFER = ~0ull;
bool offer_read(uint64_t id, const char *mime, tt::TryBuf &out)
{
    if (id == TEST_OFFER) {
        out = tt::TryBuf();
        for (auto &i : test_offer.items) if (i.first == mime) return out.append(i.second.data(), i.second.size());
        return false;
    }
    return tt_wl_dnd_read(id, mime, out, 3000);
}

HANDLE dup_global_dnd(HANDLE h)
{
    void *s = h ? tt_GlobalLock(h) : nullptr;
    if (!s) return nullptr;
    SIZE_T n = tt_GlobalSize(h);
    HANDLE r = tt_GlobalAlloc(0x0042 /* GMEM_MOVEABLE | GMEM_ZEROINIT */, n ? n : 1);
    if (!r) { tt_GlobalUnlock(h); return nullptr; }
    void *d = tt_GlobalLock(r);
    if (!d) { tt_GlobalUnlock(h); tt_GlobalFree(r); return nullptr; }
    if (n) memcpy(d, s, n);
    tt_GlobalUnlock(h);
    tt_GlobalUnlock(r);
    return r;
}

bool read_stream_to_buf_dnd(IStream_ *s, tt::TryBuf &out)
{
    if (!s || !tt_probe_com_slots(s, { 3 })) return false;
    uint64_t old = 0;
    bool have_old = false;
    if (tt_probe_com_slots(s, { 5 })) {
        have_old = tt_istream_seek(s, 0, 1 /* STREAM_SEEK_CUR */, &old) >= 0;
        (void)tt_istream_seek(s, 0, 0 /* STREAM_SEEK_SET */, nullptr);
    }
    HRESULT rhr = tt_istream_read_all(s, out);
    if (have_old) (void)tt_istream_seek(s, (int64_t)old, 0 /* STREAM_SEEK_SET */, nullptr);
    return rhr >= 0;
}

bool dup_medium_dnd(WORD cf, const STGMEDIUM_ &src, STGMEDIUM_ &dst)
{
    dst = {};
    switch (src.tymed) {
    case TYMED_HGLOBAL: {
        HANDLE h = dup_global_dnd(src.hGlobal);
        if (!h) return false;
        dst.tymed = TYMED_HGLOBAL;
        dst.hGlobal = h;
        return true;
    }
    case TYMED_ISTREAM: {
        auto *buf = new (std::nothrow) tt::TryBuf();
        if (!buf) return false;
        tt::UnwindUndo buf_u(buf, [](void *p) { delete static_cast<tt::TryBuf *>(p); }, false);
        bool ok = read_stream_to_buf_dnd((IStream_ *)src.hGlobal, *buf);
        IStream_ *ns = nullptr;
        if (ok) {
            HANDLE hg = tt_GlobalAlloc(0x0042, buf->size() ? buf->size() : 1);
            if (hg) {
                void *d = tt_GlobalLock(hg);
                if (d) {
                    if (buf->size()) memcpy(d, buf->data(), buf->size());
                    tt_GlobalUnlock(hg);
                    if (API_FN("ole32", "CreateStreamOnHGlobal", HRESULT (WINAPI *)(HANDLE, BOOL, IStream_ **))(hg, TRUE, &ns) < 0) {
                        tt_GlobalFree(hg);
                        ns = nullptr;
                    } else if (ns && buf->size() == 0) {
                        ns->SetSize(0);
                    }
                } else {
                    tt_GlobalFree(hg);
                }
            }
        }
        buf_u.end();
        delete buf;
        if (!ns) return false;
        dst.tymed = TYMED_ISTREAM;
        dst.hGlobal = (HANDLE)ns;
        return true;
    }
    case TYMED_GDI:
    case TYMED_MFPICT:
    case TYMED_ENHMF: {
        HANDLE h = nullptr;
        if (src.tymed == TYMED_ENHMF) {
            auto cemf = API_FN("gdi32", "CopyEnhMetaFileW", HANDLE (WINAPI *)(HANDLE, const WCHAR *));
            h = cemf ? cemf(src.hGlobal, nullptr) : nullptr;
        } else {
            h = API_FN("ole32", "OleDuplicateData", HANDLE (WINAPI *)(HANDLE, WORD, UINT))(src.hGlobal, cf, 0);
        }
        if (!h) return false;
        dst.tymed = src.tymed;
        dst.hGlobal = h;
        return true;
    }
    default:
        return false;
    }
}

class OfferData final : public IDataObject_ {
    LONG refs_ = 1;
    struct StoredMed {
        LONG refs = 1;
        STGMEDIUM_ med = {};
        explicit StoredMed(const STGMEDIUM_ &m) : med(m) {}
        void pin() { __atomic_add_fetch(&refs, 1, __ATOMIC_RELAXED); }
        void unpin()
        {
            if (__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL) == 0) {
                STGMEDIUM_ m = med;
                delete this;
                if (!tt_unwind_ending && m.tymed) {
                    if (auto rel = API_FN("ole32", "ReleaseStgMedium", void (WINAPI *)(STGMEDIUM_ *))) rel(&m);
                }
            }
        }
        static void unpin_cb(void *p) { if (p) static_cast<StoredMed *>(p)->unpin(); }
    };
    struct StoredEntry {
        FORMATETC_ fe;
        bool has_bytes = false;
        std::vector<uint8_t> bytes;
        StoredMed *med = nullptr;
    };
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    uint64_t id_;
    std::vector<std::pair<UINT, std::string>> formats_;   /* format, the MIME type it is read from */
    std::vector<StoredEntry> stored_;
    const std::string *mime_of(UINT fmt) const { for (auto &f : formats_) if (f.first == fmt) return &f.second; return nullptr; }
    int find_stored_locked(const FORMATETC_ &f) const
    {
        for (size_t i = 0; i < stored_.size(); i++) {
            const FORMATETC_ &e = stored_[i].fe;
            if (e.cfFormat == f.cfFormat && e.dwAspect == f.dwAspect && e.lindex == f.lindex)
                return (int)i;
        }
        return -1;
    }
    HRESULT check_offer(const FORMATETC_ &f, const std::string **mime) const
    {
        if (f.dwAspect != DVASPECT_CONTENT) return DV_E_DVASPECT;
        if (f.lindex != -1) return DV_E_LINDEX;
        return !(*mime = mime_of(f.cfFormat)) ? DV_E_FORMATETC : !(f.tymed & (TYMED_HGLOBAL | TYMED_ISTREAM)) ? DV_E_TYMED : S_OK;
    }
    static bool make_medium_from_bytes(DWORD req_tymed, DWORD stored_tymed, const uint8_t *data, size_t len, STGMEDIUM_ &dst)
    {
        dst = {};
        bool want_stream = (req_tymed & TYMED_ISTREAM) && (!(req_tymed & TYMED_HGLOBAL) || stored_tymed == TYMED_ISTREAM);
        HANDLE hg = tt_GlobalAlloc(0x0042 /* GMEM_MOVEABLE | GMEM_ZEROINIT */, len ? len : 1);
        if (!hg) return false;
        void *d = tt_GlobalLock(hg);
        if (!d) { tt_GlobalFree(hg); return false; }
        if (len) memcpy(d, data, len);
        tt_GlobalUnlock(hg);
        if (want_stream) {
            IStream_ *st = nullptr;
            HRESULT hr = API_FN("ole32", "CreateStreamOnHGlobal", HRESULT (WINAPI *)(HANDLE, BOOL, IStream_ **))(hg, TRUE, &st);
            if (FAILED(hr) || !st) { tt_GlobalFree(hg); return false; }
            if (len == 0) st->SetSize(0);
            dst.tymed = TYMED_ISTREAM;
            dst.hGlobal = (HANDLE)st;
            return true;
        }
        dst.tymed = TYMED_HGLOBAL;
        dst.hGlobal = hg;
        return true;
    }
public:
    OfferData(uint64_t id, const std::vector<std::string> &mimes) : id_(id), formats_(tt_clip_formats_of_mimes(mimes)) {}
    static void destroy_cb(void *x)
    {
        auto *self = static_cast<OfferData *>(x);
        if (!self) return;
        if (!tt_unwind_ending) {
            tt::UnwindUndo cont(self, destroy_cb);
            for (;;) {
                StoredMed *m = nullptr;
                {
                    tt::SysvScopedLock l(self->lock_);
                    while (!self->stored_.empty()) {
                        StoredEntry e = std::move(self->stored_.back());
                        self->stored_.pop_back();
                        if (!e.has_bytes && e.med) {
                            m = e.med;
                            break;
                        }
                    }
                }
                if (!m) break;
                m->unpin();
            }
            cont.end();
        }
        delete self;
    }
    [[gnu::noinline, gnu::cold]] static void WINAPI destroy_cold(OfferData *p) { destroy_cb(p); }
    ~OfferData()
    {
        pthread_mutex_destroy(&lock_);
    }
    ULONG WINAPI __attribute__((no_stack_protector)) AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) destroy_cold(this);
        return (ULONG)r;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = tt_com_qi_check1(tt_refiid_ptr(iid), out, &IID_IDataObject_, true);
        if (hr != S_OK) return hr;
        AddRef();
        return tt_com_qi_publish_ref(out, static_cast<IDataObject_ *>(this), static_cast<IDataObject_ *>(this));
    }
    HRESULT WINAPI QueryGetData(FORMATETC_ *f) override
    {
        FORMATETC_ fe = {};
        if (!f || !tt_peek_copy(&fe, f, sizeof fe)) return E_INVALIDARG;
        {
            tt::SysvScopedLock l(lock_);
            int idx = find_stored_locked(fe);
            if (idx >= 0) {
                DWORD avail = stored_[idx].has_bytes ? (TYMED_HGLOBAL | TYMED_ISTREAM) : (stored_[idx].med ? stored_[idx].med->med.tymed : 0);
                return (avail & fe.tymed) ? S_OK : DV_E_TYMED;
            }
        }
        const std::string *mime;
        return check_offer(fe, &mime);
    }
    HRESULT WINAPI GetData(FORMATETC_ *f, STGMEDIUM_ *m) override
    {
        FORMATETC_ fe = {};
        if (!f || !m || !tt_peek_copy(&fe, f, sizeof fe) || !tt_mem_writable(m, sizeof *m)) return E_INVALIDARG;
        {
            bool found_stored = false, tymed_ok = false, is_bytes = false;
            DWORD stored_tymed = 0;
            WORD snap_cf = 0;
            StoredMed *snap_med = nullptr;
            std::vector<uint8_t> snap_bytes;
            STGMEDIUM_ dup = {};
            bool dup_ok = false;
            {
                tt::SysvScopedLock l(lock_);
                int idx = find_stored_locked(fe);
                if (idx >= 0) {
                    found_stored = true;
                    is_bytes = stored_[idx].has_bytes;
                    stored_tymed = stored_[idx].fe.tymed;
                    DWORD avail = is_bytes ? (TYMED_HGLOBAL | TYMED_ISTREAM) : (stored_[idx].med ? stored_[idx].med->med.tymed : 0);
                    tymed_ok = (avail & fe.tymed) != 0;
                    if (tymed_ok) {
                        if (is_bytes) {
                            if (tt::try_vec_grow(snap_bytes, stored_[idx].bytes.size())) {
                                snap_bytes.assign(stored_[idx].bytes.begin(), stored_[idx].bytes.end());
                                dup_ok = true;
                            }
                        } else if (stored_[idx].med) {
                            snap_cf = stored_[idx].fe.cfFormat;
                            snap_med = stored_[idx].med;
                            snap_med->pin();
                        }
                    }
                }
            }
            if (found_stored) {
                if (!tymed_ok) return DV_E_TYMED;
                if (!is_bytes && snap_med) {
                    tt::UnwindUndo sm_u(snap_med, StoredMed::unpin_cb);
                    dup_ok = dup_medium_dnd(snap_cf, snap_med->med, dup);
                    sm_u.end();
                    snap_med->unpin();
                }
                if (!dup_ok) return E_OUTOFMEMORY;
                if (is_bytes && !make_medium_from_bytes(fe.tymed, stored_tymed, snap_bytes.data(), snap_bytes.size(), dup))
                    return E_OUTOFMEMORY;
                if (!tt_poke_copy(m, &dup, sizeof dup)) {
                    API_FN("ole32", "ReleaseStgMedium", void (WINAPI *)(STGMEDIUM_ *))(&dup);
                    return E_POINTER;
                }
                return S_OK;
            }
        }
        const std::string *found;
        HRESULT hr = check_offer(fe, &found);
        if (hr != S_OK) return hr;
        const std::string mime = *found;   /* the program may release the object during the read */
        tt::TryBuf b;
        if (!offer_read(id_, mime.c_str(), b)) return E_UNEXPECTED_;
        bool oom = false;
        HANDLE hg = tt_clip_import(fe.cfFormat, mime, b.data(), b.size(), &oom);
        if (!hg) return oom ? E_OUTOFMEMORY : E_UNEXPECTED_;
        STGMEDIUM_ out_m = {};
        if (!(fe.tymed & TYMED_HGLOBAL) && (fe.tymed & TYMED_ISTREAM)) {
            IStream_ *st = nullptr;
            hr = API_FN("ole32", "CreateStreamOnHGlobal", HRESULT (WINAPI *)(HANDLE, BOOL, IStream_ **))(hg, TRUE, &st);
            if (FAILED(hr) || !st) { tt_GlobalFree(hg); return FAILED(hr) ? hr : E_OUTOFMEMORY; }
            out_m.tymed = TYMED_ISTREAM;
            out_m.hGlobal = (HANDLE)st;
        } else {
            out_m.tymed = TYMED_HGLOBAL;
            out_m.hGlobal = hg;
        }
        if (!tt_poke_copy(m, &out_m, sizeof out_m)) {
            API_FN("ole32", "ReleaseStgMedium", void (WINAPI *)(STGMEDIUM_ *))(&out_m);
            return E_POINTER;
        }
        return S_OK;
    }
    HRESULT WINAPI GetDataHere(FORMATETC_ *f, STGMEDIUM_ *m) override
    {
        FORMATETC_ fe = {};
        STGMEDIUM_ lm = {};
        if (!f || !m || !tt_peek_copy(&fe, f, sizeof fe) || !tt_peek_copy(&lm, m, sizeof lm)) return E_INVALIDARG;
        if (lm.tymed != TYMED_HGLOBAL && lm.tymed != TYMED_ISTREAM) return DV_E_TYMED;
        if (!lm.hGlobal) return E_INVALIDARG;
        FORMATETC_ g = fe;
        g.tymed = TYMED_HGLOBAL | TYMED_ISTREAM;
        STGMEDIUM_ *tmp = new (std::nothrow) STGMEDIUM_{};
        if (!tmp) return E_OUTOFMEMORY;
        HRESULT hr = GetData(&g, tmp);
        if (FAILED(hr)) { delete tmp; return hr; }
        tt::UnwindUndo tmp_u(tmp, [](void *p) {
            auto *sm = static_cast<STGMEDIUM_ *>(p);
            if (!sm) return;
            STGMEDIUM_ stg = *sm;
            delete sm;
            if (!tt_unwind_ending && stg.tymed)
                API_FN("ole32", "ReleaseStgMedium", void (WINAPI *)(STGMEDIUM_ *))(&stg);
        }, false);
        auto *buf = new (std::nothrow) tt::TryBuf();
        if (!buf) {
            STGMEDIUM_ stg = *tmp;
            tmp_u.end();
            delete tmp;
            API_FN("ole32", "ReleaseStgMedium", void (WINAPI *)(STGMEDIUM_ *))(&stg);
            return E_OUTOFMEMORY;
        }
        tt::UnwindUndo buf_u(buf, [](void *p) { delete static_cast<tt::TryBuf *>(p); }, false);
        bool have_bytes = false;
        if (tmp->tymed == TYMED_HGLOBAL && tmp->hGlobal) {
            void *s = tt_GlobalLock(tmp->hGlobal);
            if (s) {
                SIZE_T n = tt_GlobalSize(tmp->hGlobal);
                have_bytes = buf->append(s, n);
                tt_GlobalUnlock(tmp->hGlobal);
            }
        } else if (tmp->tymed == TYMED_ISTREAM && tmp->hGlobal) {
            have_bytes = read_stream_to_buf_dnd((IStream_ *)tmp->hGlobal, *buf);
        }
        {
            STGMEDIUM_ stg = *tmp;
            tmp_u.end();
            delete tmp;
            API_FN("ole32", "ReleaseStgMedium", void (WINAPI *)(STGMEDIUM_ *))(&stg);
        }
        if (!have_bytes) { buf_u.end(); delete buf; return E_OUTOFMEMORY; }
        if (lm.tymed == TYMED_HGLOBAL) {
            if (tt_GlobalSize(lm.hGlobal) < buf->size()) {
                hr = STG_E_MEDIUMFULL;
            } else {
                void *d = tt_GlobalLock(lm.hGlobal);
                if (!d) hr = E_OUTOFMEMORY;
                else {
                    if (buf->size()) memcpy(d, buf->data(), buf->size());
                    tt_GlobalUnlock(lm.hGlobal);
                    hr = S_OK;
                }
            }
        } else {
            if (!tt_probe_com_slots(lm.hGlobal, { 4 })) {
                hr = E_INVALIDARG;
            } else if (buf->size() == 0) {
                hr = S_OK;
            } else {
                hr = tt_istream_write_exact(lm.hGlobal, buf->data(), buf->size(), nullptr, STG_E_MEDIUMFULL);
            }
        }
        buf_u.end();
        delete buf;
        return hr;
    }
    HRESULT WINAPI GetCanonicalFormatEtc(FORMATETC_ *in, FORMATETC_ *out) override
    {
        FORMATETC_ lf = {};
        if (!in || !out || !tt_peek_copy(&lf, in, sizeof lf)) return E_INVALIDARG;
        lf.ptd = nullptr;
        if (!tt_poke_copy(out, &lf, sizeof lf)) return E_POINTER;
        return 0x00040130;   /* DATA_S_SAMEFORMATETC */
    }
    HRESULT WINAPI SetData(FORMATETC_ *f, STGMEDIUM_ *m, BOOL release) override
    {
        FORMATETC_ fe = {};
        STGMEDIUM_ lm = {};
        if (!f || !m || !tt_peek_copy(&fe, f, sizeof fe) || !tt_peek_copy(&lm, m, sizeof lm)) return E_INVALIDARG;
        if (lm.tymed != TYMED_HGLOBAL && lm.tymed != TYMED_ISTREAM && lm.tymed != TYMED_GDI &&
            lm.tymed != TYMED_MFPICT && lm.tymed != TYMED_ENHMF)
            return DV_E_TYMED;
        if (!lm.hGlobal) return E_INVALIDARG;
        fe.ptd = nullptr;
        fe.tymed = lm.tymed;
        StoredEntry entry;
        entry.fe = fe;
        if (lm.tymed == TYMED_HGLOBAL || lm.tymed == TYMED_ISTREAM) {
            entry.has_bytes = true;
            if (lm.tymed == TYMED_HGLOBAL) {
                void *s = tt_GlobalLock(lm.hGlobal);
                if (!s) return E_OUTOFMEMORY;
                SIZE_T n = tt_GlobalSize(lm.hGlobal);
                bool ok = !n || tt::try_vec_grow(entry.bytes, n);
                if (ok && n) entry.bytes.assign((const uint8_t *)s, (const uint8_t *)s + n);
                tt_GlobalUnlock(lm.hGlobal);
                if (!ok) return E_OUTOFMEMORY;
            } else {
                auto *tb = new (std::nothrow) tt::TryBuf();
                if (!tb) return E_OUTOFMEMORY;
                tt::UnwindUndo tb_u(tb, [](void *p) { delete static_cast<tt::TryBuf *>(p); }, false);
                bool ok = read_stream_to_buf_dnd((IStream_ *)lm.hGlobal, *tb);
                if (ok && tb->size()) {
                    ok = tt::try_vec_grow(entry.bytes, tb->size());
                    if (ok) entry.bytes.assign(tb->data(), tb->data() + tb->size());
                }
                tb_u.end();
                delete tb;
                if (!ok) return E_OUTOFMEMORY;
            }
        } else {
            STGMEDIUM_ dup_m = {};
            if (!dup_medium_dnd(fe.cfFormat, lm, dup_m)) return E_OUTOFMEMORY;
            entry.med = new (std::nothrow) StoredMed(dup_m);
            if (!entry.med) {
                if (auto rel = API_FN("ole32", "ReleaseStgMedium", void (WINAPI *)(STGMEDIUM_ *))) rel(&dup_m);
                return E_OUTOFMEMORY;
            }
        }
        StoredMed *old_med = nullptr;
        {
            tt::SysvScopedLock l(lock_);
            int idx = find_stored_locked(fe);
            if (idx >= 0) {
                if (!stored_[idx].has_bytes && stored_[idx].med) old_med = stored_[idx].med;
                stored_[idx] = std::move(entry);
            } else {
                if (!tt::try_vec_grow(stored_, stored_.size() + 1)) {
                    l.unlock();
                    if (entry.med) entry.med->unpin();
                    return E_OUTOFMEMORY;
                }
                stored_.push_back(std::move(entry));
            }
        }
        if (old_med) old_med->unpin();
        if (release) API_FN("ole32", "ReleaseStgMedium", void (WINAPI *)(STGMEDIUM_ *))(tt_mem_writable(m, sizeof *m) ? m : &lm);
        return S_OK;
    }
    HRESULT WINAPI EnumFormatEtc(DWORD dir, IEnumFORMATETC_ **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_INVALIDARG;
        if (!tt_poke(out, (IEnumFORMATETC_ *)nullptr)) return E_INVALIDARG;
        if (dir != 1 /* DATADIR_GET */ && dir != 2 /* DATADIR_SET */) return E_INVALIDARG;
        std::vector<FORMATETC_> list;
        if (dir == 1) {
            if (!formats_.empty() && !tt::try_vec_grow(list, formats_.size())) return E_OUTOFMEMORY;
            for (const auto &x : formats_)
                list.push_back({ (WORD)x.first, nullptr, DVASPECT_CONTENT, -1, TYMED_HGLOBAL | TYMED_ISTREAM });
        }
        {
            tt::SysvScopedLock l(lock_);
            for (const auto &s : stored_) {
                bool dup = false;
                for (auto &it : list) {
                    if (it.cfFormat == s.fe.cfFormat && it.dwAspect == s.fe.dwAspect && it.lindex == s.fe.lindex) {
                        it.tymed |= s.fe.tymed;
                        dup = true;
                        break;
                    }
                }
                if (!dup) {
                    if (!tt::try_vec_grow(list, list.size() + 1u)) return E_OUTOFMEMORY;
                    list.push_back(s.fe);
                }
            }
        }
        auto *en = new (std::nothrow) FormatEnum(std::move(list));
        if (!en) return E_OUTOFMEMORY;
        if (!tt_poke(out, static_cast<IEnumFORMATETC_ *>(en))) { en->Release(); return E_INVALIDARG; }
        return S_OK;
    }
    HRESULT WINAPI DAdvise(FORMATETC_ *, DWORD, void *, DWORD *) override { return OLE_E_ADVISENOTSUPPORTED; }
    HRESULT WINAPI DUnadvise(DWORD) override { return OLE_E_ADVISENOTSUPPORTED; }
    HRESULT WINAPI EnumDAdvise(void **out) override { if (out && !tt_probe_out_ptr(out)) return E_POINTER; return OLE_E_ADVISENOTSUPPORTED; }
};

/* ---- drag images (IDragSourceHelper): kept per data object until its DoDragDrop ---- */
struct drag_image { IDataObject_ *data; int w, h; POINT hot; std::unique_ptr<uint32_t[]> px; };
std::vector<drag_image> drag_images;   /* drop_lock; each holds a reference to its data object */
/* straight-alpha BGRA of a bitmap; pixels of the colour key are transparent; a bitmap without any alpha
 * is opaque */
bool bitmap_pixels(HANDLE bmp, DWORD key, int *w, int *h, std::unique_ptr<uint32_t[]> &px)
{
    struct BITMAP_ { LONG type, width, height, widthBytes; WORD planes, bpp; void *bits; } b = {};
    if (!bmp || !API_FN("gdi32", "GetObjectW", int (WINAPI *)(HANDLE, int, void *))(bmp, sizeof b, &b) ||
        b.width <= 0 || b.height == 0 || b.height == INT32_MIN) return false;
    *w = b.width; *h = b.height < 0 ? -b.height : b.height;
    size_t npix = 0, nbytes = 0;
    if (!tt::checked_mul((size_t)*w, (size_t)*h, &npix) || !tt::checked_mul(npix, 4u, &nbytes) ||
        nbytes > (size_t)INT32_MAX) return false;
    struct { DWORD size; LONG w, h; WORD planes, bpp; DWORD comp, image, xppm, yppm, used, important; } bi = { 40, *w, -*h, 1, 32, 0, 0, 0, 0, 0, 0 };
    std::unique_ptr<uint32_t[]> buf(new (std::nothrow) uint32_t[npix]());
    if (!buf) return false;
    HDC dc = API_FN("user32", "GetDC", HDC (WINAPI *)(HWND))(nullptr);
    int lines = API_FN("gdi32", "GetDIBits", int (WINAPI *)(HDC, HANDLE, UINT, UINT, void *, void *, UINT))(dc, bmp, 0, (UINT)*h, buf.get(), &bi, 0);
    API_FN("user32", "ReleaseDC", int (WINAPI *)(HWND, HDC))(nullptr, dc);
    if (lines != *h) return false;
    bool alpha = false;
    for (size_t i = 0; i < npix; i++) if (buf[i] >> 24) { alpha = true; break; }
    uint32_t k = (key & 0xFF) << 16 | (key & 0xFF00) | (key >> 16 & 0xFF);   /* a COLORREF: 0x00BBGGRR */
    for (size_t i = 0; i < npix; i++) {
        uint32_t p = buf[i];
        if (!alpha) p |= 0xFF000000;
        if (key != 0xFFFFFFFF && (p & 0xFFFFFF) == k) p = 0;
        buf[i] = p;
    }
    px = std::move(buf);
    return true;
}
/* drops an image; its data object is released by the caller after drop_lock (the app's Release may run
 * its destructor, which may wait for a thread that registers a drop target) */
IDataObject_ *forget_image_locked(size_t i) { IDataObject_ *d = drag_images[i].data; drag_images.erase(drag_images.begin() + (long)i); return d; }

/* ---- our DoDragDrop (one per process at a time) ---- */
struct source_state {
    bool active = false, wayland = false;
    DWORD tid = 0;
    tt_thread *thread = nullptr;
    IDataObject_ *data = nullptr;
    /* from the compositor (applied on the dragging thread) */
    uint32_t action = 0; bool dropped = false, finished = false, cancelled = false;
};
source_state src;
tt_thread *g_ole_src_thread;   /* atomic mirror of src.active ? src.thread : nullptr (under drop_lock) */

/* ---- a Wayland drag over one of our targets (on the target window's thread) ---- */
struct IncomingRefs {
    LONG refs = 1;
    IDropTarget_ *t = nullptr;
    IDataObject_ *data = nullptr;
    IncomingRefs(IDropTarget_ *tt, IDataObject_ *dd) : t(tt), data(dd) {}
    void pin() { __atomic_add_fetch(&refs, 1, __ATOMIC_RELAXED); }
    void unpin()
    {
        if (__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL) == 0) {
            IDropTarget_ *ut = t;
            IDataObject_ *ud = data;
            delete this;
            tt::com_release_safe(ut);
            tt::com_release_safe(ud);
        }
    }
};
struct incoming {
    uint64_t id = 0;
    HWND target = nullptr;
    IncomingRefs *obj = nullptr;
    DWORD allowed = 0, effect = 0;
    std::string mime;
};
incoming in;   /* protected by drop_lock */
tt::OwnedCalls posted;   /* drop_lock: the events on their way to a window's thread */
struct dnd_event : tt::OwnedCall { int kind; uint64_t id; HWND target; POINT pt; std::vector<std::string> mimes; DWORD allowed; };
void feedback(uint64_t id, DWORD eff, const std::string &mime)
{
    if (id == TEST_OFFER) { test_offer.last_effect = eff; test_offer.last_mime = eff ? mime : std::string(); return; }
    tt_wl_dnd_feedback(id, actions_of_effect(eff), eff && !mime.empty() ? mime.c_str() : nullptr);
}
void finish(uint64_t id, DWORD eff)
{
    if (id == TEST_OFFER) { test_offer.finished = true; test_offer.finish_effect = eff; return; }
    tt_wl_dnd_finish(id, actions_of_effect(eff));
}
void unpin(void *o) { ((IncomingRefs *)o)->unpin(); }
void forget_current(bool leave, uint64_t only_id = 0)
{
    IncomingRefs *old = nullptr;
    {
        tt::SysvScopedLock l(drop_lock);
        if (only_id && in.id != only_id) return;
        old = in.obj;
        in = incoming();
    }
    if (old) {
        tt::CallRefs refs;
        refs.hold(old, unpin);
        if (leave && old->t && tt_probe_com_iface(old->t, 7, true)) { tt::AppCall app; old->t->DragLeave(); }
    }
}
/* the event is over: a drop nobody answered (its target did not come back, its thread ended) took nothing */
void event_over(void *p)
{
    dnd_event *e = (dnd_event *)p;
    if (e->kind == 3) finish(e->id, 0);
    delete e;
}
void on_dnd(void *p)
{
    dnd_event *e;
    { tt::SysvScopedLock l(drop_lock); e = static_cast<dnd_event *>(posted.take(p)); }
    if (!e) return;
    tt::CallRefs refs;   /* the target may raise an exception */
    refs.hold(e, event_over);
    POINTL_ pt = { e->pt.x, e->pt.y };
    DWORD cur_k = key_state();
    DWORD keys = cur_k | ((cur_k & (MK_LBUTTON | MK_RBUTTON | MK_MBUTTON)) ? 0u : MK_LBUTTON);
    HWND th = nullptr;
    IDropTarget_ *t = e->kind == 2 ? nullptr : target_of(e->target, &th);
    if (t) refs.hold(t);
    bool entered_new = false, same_id = false;
    IncomingRefs *old = nullptr, *over = nullptr;
    DWORD over_allowed = 0;
    {
        tt::SysvScopedLock l(drop_lock);
        if (e->kind != 2 && (in.id != e->id || th != in.target)) {
            entered_new = true;
            same_id = (in.id == e->id);
            old = in.obj;
            in = incoming();
        } else if (e->kind == 1 && in.obj && in.obj->t) {
            over = in.obj;
            over->pin();
            over_allowed = in.allowed;
        }
    }
    if (entered_new) {   /* entered a (new) target */
        if (old) {
            refs.hold(old, unpin);
            if (same_id && old->t && tt_probe_com_iface(old->t, 7, true)) { tt::AppCall app; old->t->DragLeave(); }
            refs.undo(old);
        }
        if (t) {
            DWORD allowed = e->allowed ? e->allowed : DROPEFFECT_COPY | DROPEFFECT_MOVE;
            auto *mime_p = new (std::nothrow) std::string();   /* on the heap under refs: DragEnter may raise */
            if (!mime_p) { feedback(e->id, 0, std::string()); return; }
            refs.hold(mime_p, [](void *m) { delete static_cast<std::string *>(m); });
            std::string &mime = *mime_p;
            { auto fm = tt_clip_formats_of_mimes(e->mimes); if (!fm.empty()) mime = fm[0].second; }
            bool own = false;
            for (const std::string &m : e->mimes) if (m == tt_wl_drag_marker()) own = true;
            IDataObject_ *src_data = nullptr;
            if (own) {
                tt::SysvScopedLock l(drop_lock);
                if (src.active && src.tid == current_tid()) src_data = src.data;
            }
            IDataObject_ *data = nullptr;
            if (src_data && tt::com_addref_safe(src_data)) { data = src_data; }
            else data = new (std::nothrow) OfferData(e->id, e->mimes);
            if (!data) { feedback(e->id, 0, std::string()); return; }
            IncomingRefs *nr = new (std::nothrow) IncomingRefs(t, data);
            if (!nr) { tt::com_release_safe(data); feedback(e->id, 0, std::string()); return; }
            refs.give(t);
            nr->pin();   /* keep alive across DragEnter even if DragEnter re-enters */
            refs.hold(nr, unpin);
            IncomingRefs *prev = nullptr;
            {
                tt::SysvScopedLock l(drop_lock);
                prev = in.obj;
                in = incoming();
                in.id = e->id; in.target = th; in.obj = nr;
                in.allowed = allowed; in.effect = 0; in.mime = mime;
            }
            if (prev) prev->unpin();
            DWORD eff = allowed;
            HRESULT ehr = E_INVALIDARG;
            if (tt_probe_com_iface(nr->t, 7, true)) { tt::AppCall app; ehr = nr->t->DragEnter(nr->data, keys, pt, &eff); }
            if (FAILED(ehr)) eff = 0;
            DWORD masked = eff & allowed;
            {
                tt::SysvScopedLock l(drop_lock);
                if (in.obj == nr && in.id == e->id) in.effect = masked;
            }
            feedback(e->id, masked, mime);
            refs.undo(nr);
        } else {
            {
                tt::SysvScopedLock l(drop_lock);
                if (!in.obj) in.id = e->id;
            }
            feedback(e->id, 0, std::string());
        }
    } else if (over) {   /* over the same target */
        refs.hold(over, unpin);
        DWORD eff = over_allowed;
        HRESULT ohr = E_INVALIDARG;
        if (tt_probe_com_iface(over->t, 7, true)) { tt::AppCall app; ohr = over->t->DragOver(keys, pt, &eff); }
        if (FAILED(ohr)) eff = 0;
        DWORD masked = eff & over_allowed;
        bool changed = false;
        std::string fb_mime;
        {
            tt::SysvScopedLock l(drop_lock);
            if (in.obj == over && in.id == e->id && masked != in.effect) {
                in.effect = masked;
                fb_mime = in.mime;
                changed = true;
            }
        }
        if (changed) feedback(e->id, masked, fb_mime);
        refs.undo(over);
    }
    if (e->kind == 2) forget_current(true, e->id);
    else if (e->kind == 3) {
        IncomingRefs *drop_obj = nullptr;
        bool can_drop = false, do_leave = false;
        DWORD drop_allowed = 0;
        {
            tt::SysvScopedLock l(drop_lock);
            drop_obj = in.obj;
            can_drop = drop_obj && drop_obj->t && in.id == e->id && in.effect != 0;
            do_leave = !can_drop && (in.id == e->id);
            drop_allowed = in.allowed;
            in = incoming();
        }
        if (drop_obj) refs.hold(drop_obj, unpin);
        DWORD eff = 0;
        if (can_drop) {
            eff = drop_allowed;
            HRESULT dhr = E_INVALIDARG;
            if (tt_probe_com_iface(drop_obj->t, 7, true)) { tt::AppCall app; dhr = drop_obj->t->Drop(drop_obj->data, keys & ~(MK_LBUTTON | MK_RBUTTON | MK_MBUTTON), pt, &eff); }
            if (FAILED(dhr)) eff = 0;
            eff &= drop_allowed;
        } else if (do_leave && drop_obj && drop_obj->t && tt_probe_com_iface(drop_obj->t, 7, true)) {
            tt::AppCall app;
            drop_obj->t->DragLeave();
        }
        if (drop_obj) refs.undo(drop_obj);
        finish(e->id, eff);
        e->kind = 2;   /* answered */
    }
}

/* the drag's own window has the mouse */
void end_capture(void *cap)
{
    if (API_FN("user32", "GetCapture", HWND (WINAPI *)(void))() == cap) API_FN("user32", "ReleaseCapture", BOOL (WINAPI *)(void))();
    API_FN("user32", "DestroyWindow", BOOL (WINAPI *)(HWND))((HWND)cap);
}
void set_cursor(void *c) { API_FN("user32", "SetCursor", HANDLE (WINAPI *)(HANDLE))((HANDLE)c); }

/* ---- DoDragDrop without the compositor: the mouse as Windows tracks it ---- */
HRESULT local_drag(IDataObject_ *data, IDropSource_ *source, DWORD ok, DWORD *effect)
{
    typedef BOOL (WINAPI *gcp_t)(POINT *); typedef HWND (WINAPI *wfp_t)(POINT); typedef SHORT (WINAPI *gaks_t)(int);
    typedef BOOL (WINAPI *pm_t)(MSG *, HWND, UINT, UINT, UINT); typedef LRESULT (WINAPI *dm_t)(const MSG *);
    typedef DWORD (WINAPI *mw_t)(DWORD, const HANDLE *, BOOL, DWORD, DWORD);
    typedef HANDLE (WINAPI *gc_t)(void);
    typedef HWND (WINAPI *cwe_t)(DWORD, const WCHAR *, const WCHAR *, DWORD, int, int, int, int, HWND, HANDLE, HINSTANCE, void *);
    typedef HWND (WINAPI *scap_t)(HWND);
    gcp_t gcp = API_FN("user32", "GetCursorPos", gcp_t); wfp_t wfp = API_FN("user32", "WindowFromPoint", wfp_t); gaks_t gaks = API_FN("user32", "GetAsyncKeyState", gaks_t);
    pm_t pm = API_FN("user32", "PeekMessageW", pm_t); dm_t dm = API_FN("user32", "DispatchMessageW", dm_t); mw_t mw = API_FN("user32", "MsgWaitForMultipleObjects", mw_t);
    tt::CallRefs refs;   /* undone at the end, last first, also when the source or a target raises an exception */
    refs.hold(API_FN("user32", "GetCursor", gc_t)(), set_cursor);
    POINT *gp = (POINT *)tt_heap_alloc(sizeof(POINT), false);
    if (gp) refs.hold(gp, tt_heap_free);
    WCHAR cls_static[] = { 'S','T','A','T','I','C',0 };
    WCHAR empty_w[] = { 0 };
    /* hidden capture window so GetCapture() is non-NULL during callbacks without blocking WindowFromPoint */
    HWND cap = API_FN("user32", "CreateWindowExW", cwe_t)(0, cls_static, empty_w, 0x80000000u /* WS_POPUP */, 0, 0, 0, 0, nullptr, nullptr, nullptr, nullptr);
    if (cap) { refs.hold(cap, end_capture); API_FN("user32", "SetCapture", scap_t)(cap); }
    IDropTarget_ *cur = nullptr;
    HWND cur_hwnd = nullptr;
    DWORD eff = 0;
    HRESULT result = DRAGDROP_S_CANCEL;
    bool escape = false;
    bool first = true;
    tt::GuestScratch<MSG> msg;
    if (!msg) { *effect = 0; return E_OUTOFMEMORY; }
    tt::UnwindUndo msg_undo(msg.heap ? (void *)msg.get() : nullptr, [](void *p) { if (p) tt_heap_free(p); });
    for (;;) {
        DWORD keys = key_state();
        HRESULT q;
        { tt::AppCall app; q = source->QueryContinueDrag(escape, keys); }
        POINT p = {};
        if (gp) { *gp = {}; if (gcp(gp)) p = *gp; }
        POINTL_ pl = { p.x, p.y };
        if (q == DRAGDROP_S_CANCEL || FAILED(q)) {
            if (cur && tt_probe_com_iface(cur, 7, true)) { tt::AppCall app; cur->DragLeave(); }
            eff = 0;
            result = FAILED(q) ? q : DRAGDROP_S_CANCEL;
            break;
        }
        HWND under = wfp(p), th = nullptr;
        IDropTarget_ *t = under ? target_of(under, &th) : nullptr;
        if (th != cur_hwnd) {
            if (t) refs.hold(t);
            if (cur) { if (tt_probe_com_iface(cur, 7, true)) { tt::AppCall app; cur->DragLeave(); } refs.undo(cur); }
            cur = t; cur_hwnd = th; t = nullptr;
            eff = 0;
            if (cur && tt_probe_com_iface(cur, 7, true)) { DWORD e = ok; HRESULT ehr; { tt::AppCall app; ehr = cur->DragEnter(data, keys, pl, &e); } if (FAILED(ehr)) e = 0; eff = e & ok; }
            HRESULT fb;
            { tt::AppCall app; fb = source->GiveFeedback(eff); }
            if (fb == DRAGDROP_S_USEDEFAULTCURSORS) set_cursor_for(eff);
            if (q == S_OK && cur && first) {
                DWORD e = ok;
                HRESULT ohr = E_INVALIDARG;
                if (tt_probe_com_iface(cur, 7, true)) { tt::AppCall app; ohr = cur->DragOver(keys, pl, &e); }
                if (FAILED(ohr)) e = 0;
                eff = e & ok;
                { tt::AppCall app; fb = source->GiveFeedback(eff); }
                if (fb == DRAGDROP_S_USEDEFAULTCURSORS) set_cursor_for(eff);
            }
        } else {
            if (t) tt::com_release_safe(t);
            if (q != DRAGDROP_S_DROP) {
                if (cur && tt_probe_com_iface(cur, 7, true)) {
                    DWORD e = ok;
                    HRESULT ohr;
                    { tt::AppCall app; ohr = cur->DragOver(keys, pl, &e); }
                    if (FAILED(ohr)) e = 0;
                    eff = e & ok;
                }
                HRESULT fb;
                { tt::AppCall app; fb = source->GiveFeedback(eff); }
                if (fb == DRAGDROP_S_USEDEFAULTCURSORS) set_cursor_for(eff);
            }
        }
        first = false;
        if (q == DRAGDROP_S_DROP) {
            if (cur && eff && tt_probe_com_iface(cur, 7, true)) {
                DWORD e = ok;
                HRESULT dhr;
                { tt::AppCall app; dhr = cur->Drop(data, keys, pl, &e); }
                eff = e;
                result = FAILED(dhr) ? dhr : DRAGDROP_S_DROP;
            } else {
                if (cur && tt_probe_com_iface(cur, 7, true)) { tt::AppCall app; cur->DragLeave(); }
                eff = 0;
                result = DRAGDROP_S_DROP;
            }
            break;
        }
        /* wait for input; mouse and keyboard input belong to the drag, the rest is dispatched */
        mw(0, nullptr, FALSE, 20, 0x04FF /* QS_ALLINPUT */);
        escape = false;
        while (pm(msg.get(), nullptr, 0, 0, 1 /* PM_REMOVE */)) {
            if (msg->message == 0x0100 /* WM_KEYDOWN */ && msg->wParam == 0x1B) escape = true;
            if (is_input(msg->message)) continue;
            if (msg->message == 0x0012 /* WM_QUIT */) { API_FN("user32", "PostQuitMessage", void (WINAPI *)(int))((int)msg->wParam); escape = true; break; }
            dm(msg.get());
        }
        if (gaks(0x1B) < 0) escape = true;
    }
    *effect = eff;
    return result;
}

/* ---- DoDragDrop as a Wayland drag ---- */
struct src_event : tt::OwnedCall { int ev; std::string mime; int fd; uint32_t action; };
tt::OwnedCalls src_posted;   /* drop_lock */
void src_event_over(void *p) { src_event *e = (src_event *)p; if (e->fd >= 0) close(e->fd); delete e; }
void on_src_event(void *p)   /* the dragging thread */
{
    src_event *e;
    { tt::SysvScopedLock l(drop_lock); e = static_cast<src_event *>(src_posted.take(p)); }
    if (!e) return;
    tt::CallRefs refs;   /* the data object may raise an exception: who reads its data sees the end */
    refs.hold(e, src_event_over);
    if (src.active && src.wayland) switch (e->ev) {
    case TT_DRAG_SEND: {
        UINT fmt = tt_clip_format_of_mime(e->mime), use = fmt;
        std::string raw;
        bool got = false;
        if (fmt == 13 /* CF_UNICODETEXT */) {   /* text from whichever text format the object has */
            for (UINT t : { 13u, 1u, 7u }) if (!got && data_bytes(src.data, t, raw)) { got = true; use = t; }
        } else if (fmt == 8 /* CF_DIB */) {     /* image from whichever DIB format the object has */
            for (UINT t : { 8u, 17u }) if (!got && data_bytes(src.data, t, raw)) { got = true; use = t; }
        } else if (fmt) got = data_bytes(src.data, fmt, raw);
        if (got) { tt_clip_write_async(e->fd, tt_clip_export(e->mime, use, raw)); e->fd = -1; }
        break;
    }
    case TT_DRAG_ACTION: src.action = e->action; break;
    case TT_DRAG_DROPPED: src.dropped = true; break;
    case TT_DRAG_FINISHED: src.finished = true; break;
    case TT_DRAG_CANCELLED: src.cancelled = true; break;
    }
}
void src_callback(int ev, const char *mime, int fd, uint32_t action)   /* the event thread */
{
    src_event *e = new (std::nothrow) src_event{ {}, ev, mime ? mime : "", fd, action };
    if (!e) { if (fd >= 0) close(fd); return; }
    tt::SysvScopedLock l(drop_lock);
    if (!src.active || !src_posted.post(src.thread, on_src_event, e)) src_event_over(e);
}
bool test_wl_drag_arm = false, test_wl_drag_active = false;   /* drop_lock */
std::vector<std::string> test_wl_drag_mimes;                   /* drop_lock */
int test_wl_send_fd = -1;                                      /* drop_lock */
HRESULT wayland_drag(IDropSource_ *source, DWORD ok, DWORD *effect, DWORD drag_btn)
{
    typedef BOOL (WINAPI *pm_t)(MSG *, HWND, UINT, UINT, UINT); typedef LRESULT (WINAPI *dm_t)(const MSG *);
    typedef DWORD (WINAPI *mw_t)(DWORD, const HANDLE *, BOOL, DWORD, DWORD); typedef SHORT (WINAPI *gaks_t)(int);
    pm_t pm = API_FN("user32", "PeekMessageW", pm_t); dm_t dm = API_FN("user32", "DispatchMessageW", dm_t);
    mw_t mw = API_FN("user32", "MsgWaitForMultipleObjects", mw_t); gaks_t gaks = API_FN("user32", "GetAsyncKeyState", gaks_t);
    tt::CallRefs refs;   /* as in local_drag */
    refs.hold(API_FN("user32", "GetCursor", HANDLE (WINAPI *)(void))(), set_cursor);
    refs.hold(&src, [](void *) {
        bool was_test = false;
        {
            tt::SysvScopedLock l(drop_lock);
            was_test = test_wl_drag_active;
            test_wl_drag_active = false;
        }
        if (!was_test) tt_wl_drag_end();
    });
    DWORD last_fb = (DWORD)-1;
    HRESULT result = DRAGDROP_S_CANCEL;
    *effect = 0;
    tt::GuestScratch<MSG> msg;
    if (!msg) return E_OUTOFMEMORY;
    tt::UnwindUndo msg_undo(msg.heap ? (void *)msg.get() : nullptr, [](void *p) { if (p) tt_heap_free(p); });
    for (;;) {
        bool escape = false;
        while (pm(msg.get(), nullptr, 0, 0, 1)) {   /* the compositor's events arrive as TT_WM_CALLs in here */
            if (msg->message == 0x0100 && msg->wParam == 0x1B) escape = true;
            if (is_input(msg->message)) continue;
            if (msg->message == 0x0012) { API_FN("user32", "PostQuitMessage", void (WINAPI *)(int))((int)msg->wParam); escape = true; break; }
            dm(msg.get());
        }
        if (gaks(0x1B) < 0) escape = true;
        if (src.cancelled) { { tt::AppCall app; source->QueryContinueDrag(FALSE, key_state() & ~drag_btn); } break; }   /* nobody took it */
        if (src.dropped || src.finished) {   /* released over a target: the source decides, as on Windows */
            HRESULT q;
            { tt::AppCall app; q = source->QueryContinueDrag(FALSE, key_state() & ~drag_btn); }
            if (q == DRAGDROP_S_CANCEL || FAILED(q)) break;
            /* the target reads the data now: serve it until dnd_finished (or a cancel), preserving any WM_QUIT */
            struct QuitSave { bool seen; int code; };
            auto *qs = new (std::nothrow) QuitSave{ false, 0 };
            if (!qs) { result = E_OUTOFMEMORY; break; }
            tt::UnwindUndo quit_undo(qs, [](void *p) {
                auto *s = static_cast<QuitSave *>(p);
                bool seen = s->seen;
                int code = s->code;
                delete s;
                if (seen) API_FN("user32", "PostQuitMessage", void (WINAPI *)(int))(code);
            }, false);
            for (int k = 0; k < 1000 && !src.finished && !src.cancelled; k++) {
                mw(0, nullptr, FALSE, 10, 0x04FF);
                while (pm(msg.get(), nullptr, 0, 0, 1)) {
                    if (msg->message == 0x0012 /* WM_QUIT */) { qs->seen = true; qs->code = (int)msg->wParam; continue; }
                    if (!is_input(msg->message)) dm(msg.get());
                }
            }
            quit_undo.end();
            bool seen = qs->seen;
            int code = qs->code;
            delete qs;
            if (seen) API_FN("user32", "PostQuitMessage", void (WINAPI *)(int))(code);
            DWORD eff = effect_of_action(src.action) & ok;
            if (eff && src.finished && !src.cancelled) { result = DRAGDROP_S_DROP; *effect = eff; }
            break;
        }
        HRESULT q;
        { tt::AppCall app; q = source->QueryContinueDrag(escape, key_state() | drag_btn); }   /* the compositor holds the button */
        if (q == DRAGDROP_S_CANCEL || FAILED(q)) break;
        DWORD fb = effect_of_action(src.action) & ok;
        if (fb != last_fb) {
            last_fb = fb;
            HRESULT fhr;
            { tt::AppCall app; fhr = source->GiveFeedback(fb); }
            if (fhr == DRAGDROP_S_USEDEFAULTCURSORS) set_cursor_for(fb);
        }
        mw(0, nullptr, FALSE, 20, 0x04FF);
    }
    return result;
}

void source_over(void *)
{
    tt_thread *t = nullptr;
    {
        tt::SysvScopedLock l(drop_lock);
        t = src.thread;
        src = source_state();
        __atomic_store_n(&g_ole_src_thread, (tt_thread *)nullptr, __ATOMIC_RELEASE);
    }
    if (t) tt_thread_unref(t);
}

}   // namespace

/* a thread ends (its windows are gone): what is left in its queue is answered, and a drag it was in the middle of ends */
void tt_ole_thread_exit(tt_thread *t)
{
    if (posted.empty() && src_posted.empty() && __atomic_load_n(&g_ole_src_thread, __ATOMIC_ACQUIRE) != t) return;
    bool drag = false;
    tt_thread *unpin_t = nullptr;
    for (;;) {
        dnd_event *e; src_event *s;
        {
            tt::SysvScopedLock l(drop_lock);
            e = static_cast<dnd_event *>(posted.take_from(t));
            s = e ? nullptr : static_cast<src_event *>(src_posted.take_from(t));
            if (!e && !s && src.active && src.thread == t) {
                drag = src.wayland;
                unpin_t = src.thread;
                src = source_state();
                __atomic_store_n(&g_ole_src_thread, (tt_thread *)nullptr, __ATOMIC_RELEASE);
            }
        }
        if (e) event_over(e);
        else if (s) src_event_over(s);
        else break;
    }
    if (unpin_t) tt_thread_unref(unpin_t);
    if (drag) tt_wl_drag_end();
}

/* event thread: the window with a registered drop target at a surface point of top, or NULL (then
 * the files path, WM_DROPFILES, applies); screen gets the point in screen coordinates */
HWND tt_ole_drop_target_at(tt_window *top, double sx, double sy, POINT *screen)
{
    HWND h = tt_user_window_at(top, sx, sy, screen);
    return h ? find_target_hwnd(h) : nullptr;
}
/* event thread: a Wayland drag (kind 0 enter, 1 motion, 2 leave, 3 drop) for the window's thread */
void tt_ole_on_dnd(int kind, uint64_t id, HWND target, POINT screen, const std::vector<std::string> &mimes, uint32_t src_actions)
{
    tt_window *w = tt_window_get(target);
    tt_thread *t = w ? w->thread : nullptr;
    dnd_event *e = new (std::nothrow) dnd_event{ {}, kind, id, target, screen, mimes, effect_of_action(src_actions) };
    if (!e) { if (kind == 3) finish(id, 0); return; }
    bool sent;
    {
        tt::SysvScopedLock l(drop_lock);
        sent = t && tt_window_get(target) && posted.post(t, on_dnd, e);   /* (a thread that ends has no window any more when it looks at what is left) */
    }
    if (!sent) event_over(e);
}

bool tt_ole_initialized(void);   /* misc.cpp */
bool tt_ole_dragdrop_ready(void);   /* misc.cpp */
WINAPI long tt_com_apartment(void);     /* misc.cpp */
static const WCHAR ole_drop_prop[] = { 'O','l','e','D','r','o','p','T','a','r','g','e','t','I','n','t','e','r','f','a','c','e',0 };
static WINAPI HRESULT tt_RegisterDragDrop(HWND h, tt::IUnknown *target)
{
    if (!target) return E_INVALIDARG;
    if (!tt_window_get(h)) return DRAGDROP_E_INVALIDHWND;
    if (!tt_ole_dragdrop_ready()) return E_OUTOFMEMORY;   /* CoInitialize is not enough, as on Windows */
    if (tt_com_apartment() < 0) return (HRESULT)0x800401F0 /* CO_E_NOTINITIALIZED */;
    {
        tt::SysvScopedLock l(drop_lock);
        for (auto &d : drop_targets) if (d.first == h) return DRAGDROP_E_ALREADYREGISTERED;
    }
    if (!tt_probe_com_iface(target, 3, true)) return E_INVALIDARG;
    { tt::AppCall app; target->AddRef(); }
    DropBox *box = new (std::nothrow) DropBox((IDropTarget_ *)target);
    if (!box) { tt::com_release_safe(target); return E_OUTOFMEMORY; }
    bool dup = false, oom = false;
    {
        tt::SysvScopedLock l(drop_lock);
        for (auto &d : drop_targets) if (d.first == h) { dup = true; break; }
        if (!dup) {
            if (!tt::try_vec_grow(drop_targets, drop_targets.size() + 1u)) oom = true;
            else drop_targets.push_back({ h, box });
        }
    }
    if (dup) { box->unpin(); return DRAGDROP_E_ALREADYREGISTERED; }
    if (oom) { box->unpin(); return E_OUTOFMEMORY; }
    API_FN("user32", "SetPropW", BOOL (WINAPI *)(HWND, const WCHAR *, HANDLE))(h, ole_drop_prop, (HANDLE)target);
    return S_OK;
}
static WINAPI HRESULT tt_RevokeDragDrop(HWND h)
{
    bool valid = tt_window_get(h) != nullptr;
    DropBox *b = nullptr;
    {
        tt::SysvScopedLock l(drop_lock);
        for (size_t k = 0; k < drop_targets.size(); k++) if (drop_targets[k].first == h) { b = drop_targets[k].second; drop_targets.erase(drop_targets.begin() + (long)k); break; }
    }
    if (valid) API_FN("user32", "RemovePropW", HANDLE (WINAPI *)(HWND, const WCHAR *))(h, ole_drop_prop);
    if (!valid) { if (b) b->unpin(); return DRAGDROP_E_INVALIDHWND; }
    if (!b) return DRAGDROP_E_NOTREGISTERED;
    b->unpin();
    return S_OK;
}
static WINAPI HRESULT tt_DoDragDrop(IDataObject_ *data, IDropSource_ *source, DWORD ok, DWORD *effect)
{
    if (!tt_ole_initialized()) return (HRESULT)0x800401F0 /* CO_E_NOTINITIALIZED */;
    if (!data || !source || !effect || !tt_mem_writable(effect, sizeof(*effect))) return E_INVALIDARG;
    if (!tt_probe_com_iface(data, 9, true) || !tt_probe_com_iface(source, 5, true)) return E_INVALIDARG;
    *effect = 0;
    {
        tt::SysvScopedLock l(drop_lock);
        if (src.active) return E_UNEXPECTED_;   /* one drag at a time */
        src = source_state();
        src.active = true; src.data = data; src.tid = current_tid(); src.thread = tt_current(); if (src.thread) tt_thread_ref(src.thread);
        __atomic_store_n(&g_ole_src_thread, src.thread, __ATOMIC_RELEASE);
    }
    tt::CallRefs refs;   /* the program's objects may raise an exception */
    refs.hold(&src, source_over);
    auto *img = new (std::nothrow) drag_image{};   /* boxed across gone->Release() so the Wayland drag starts only after */
    if (!img) return E_OUTOFMEMORY;
    refs.hold(img, [](void *p) { delete static_cast<drag_image *>(p); });
    tt::BoxVec<std::string> mimes;
    if (!mimes.v) return E_OUTOFMEMORY;
    *mimes.v = tt_clip_mimes_of_formats(formats_of(data));
    IDataObject_ *gone = nullptr;
    {
        tt::SysvScopedLock l(drop_lock);
        for (size_t i = 0; i < drag_images.size(); i++) if (drag_images[i].data == data) { *img = std::move(drag_images[i]); img->data = nullptr; gone = forget_image_locked(i); break; }
    }
    if (gone) tt::com_release_safe(gone);
    bool wl = false;
    if (!mimes.v->empty()) {
        tt_drag_icon icon = { img->w, img->h, (int)img->hot.x, (int)img->hot.y, img->px.get() };
        {
            tt::SysvScopedLock l(drop_lock);
            if (test_wl_drag_arm) {
                test_wl_drag_arm = false;
                test_wl_drag_active = true;
                test_wl_drag_mimes = *mimes.v;
                wl = true;
            }
        }
        wl = wl || tt_wl_drag_start(*mimes.v, actions_of_effect(ok), src_callback, icon.px ? &icon : nullptr);
    }
    refs.undo(img);
    std::vector<std::string>().swap(*mimes.v);
    DWORD drag_btn = key_state() & (MK_LBUTTON | MK_RBUTTON | MK_MBUTTON);
    if (!drag_btn) drag_btn = MK_LBUTTON;
    if (wl) {
        src.wayland = true;
        return wayland_drag(source, ok, effect, drag_btn);
    }
    return local_drag(data, source, ok, effect);
}
/* the test hook (TITANIA_TEST_HOOKS=1): a fake Wayland offer through the same path. Kinds 0-3 as
 * tt_ole_on_dnd at surface point (x, y) of top (kind 0 takes "mime\0data\0...\0" items); kind 4
 * returns the last feedback effect (its MIME type into mime_out), kind 5 the finish effect (-1:
 * not finished). */
static WINAPI LONG tt_TitaniaInjectDrag(int kind, HWND top, int x, int y, const char *items, DWORD allowed, char *mime_out)
{
    const char *e = getenv("TITANIA_TEST_HOOKS");
    if (!e || e[0] != '1') return -2;
    if (kind == 4) {
        size_t mlen = test_offer.last_mime.size() + 1;
        if (mime_out && tt_mem_writable(mime_out, mlen)) memcpy(mime_out, test_offer.last_mime.c_str(), mlen);
        return (LONG)test_offer.last_effect;
    }
    if (kind == 5) return test_offer.finished ? (LONG)test_offer.finish_effect : -1;
    if (kind == 10) {
        /* Arm fake Wayland DoDragDrop source mode (headless test hook). */
        tt::SysvScopedLock l(drop_lock);
        test_wl_drag_arm = (allowed != 0);
        test_wl_drag_mimes.clear();
        return 1;
    }
    if (kind == 11) {
        /* Trigger src_callback(TT_DRAG_SEND, items, pipe_w, 0) from any thread; read result via kind 13. */
        int pfd[2];
        if (!items || pipe2(pfd, 0x80000 /* O_CLOEXEC */)) return -3;
        int old_fd = -1;
        {
            tt::SysvScopedLock l(drop_lock);
            old_fd = test_wl_send_fd;
            test_wl_send_fd = pfd[0];
        }
        if (old_fd >= 0) close(old_fd);
        src_callback(TT_DRAG_SEND, items, pfd[1], 0);
        return 1;
    }
    if (kind == 12) {
        /* Trigger src_callback(ev=x, nullptr, -1, action=actions_of_effect(allowed)). */
        src_callback(x, nullptr, -1, actions_of_effect(allowed));
        return 1;
    }
    if (kind == 13) {
        /* Read bytes written by kind 11 into mime_out (capacity = allowed); returns byte count or -1. */
        int rfd = -1;
        {
            tt::SysvScopedLock l(drop_lock);
            rfd = test_wl_send_fd;
            test_wl_send_fd = -1;
        }
        if (rfd < 0) return -1;
        size_t cap = (size_t)allowed;
        if (cap && (!mime_out || !tt_mem_writable(mime_out, cap))) { close(rfd); return -3; }
        size_t got = 0;
        char scratch[256];
        for (;;) {
            ssize_t r = read(rfd, (got < cap) ? (mime_out + got) : scratch,
                             (got < cap) ? (cap - got) : sizeof scratch);
            if (r < 0 && errno == EINTR) continue;
            if (r <= 0) break;
            got += (size_t)r;
        }
        close(rfd);
        return (LONG)got;
    }
    if (kind == 14) {
        /* Query whether test_wl_drag_mimes contains MIME `items`. */
        tt::SysvScopedLock l(drop_lock);
        if (!items) return (LONG)test_wl_drag_mimes.size();
        for (const std::string &m : test_wl_drag_mimes) if (m == items) return 1;
        return 0;
    }
    if (kind == 0) {
        test_offer = fake_offer();
        for (const char *p = items; p && *p; ) {
            std::string m = p; p += m.size() + 1;
            std::string d = p; p += d.size() + 1;
            test_offer.items.push_back({ m, d });
        }
    }
    std::vector<std::string> mimes;
    for (auto &i : test_offer.items) mimes.push_back(i.first);
    tt_window *w = tt_window_get(top);
    if (!w) return -3;
    POINT pt = {};
    HWND t = tt_ole_drop_target_at(w, x, y, &pt);
    tt_ole_on_dnd(kind, TEST_OFFER, t ? t : top, pt, mimes, actions_of_effect(allowed));
    return t ? 1 : 0;
}

/* ---- CLSID_DragDropHelper: IDragSourceHelper2 (the drag image; the compositor draws it over every
 * window, so IDropTargetHelper, the target's side, has nothing to do) ---- */
namespace tt_oledrag_com {
struct SHDRAGIMAGE_ { SIZE size; POINT offset; HANDLE bmp; DWORD key; };
struct IDragSourceHelper2_ : tt::IUnknown {
    virtual HRESULT WINAPI InitializeFromBitmap(SHDRAGIMAGE_ *img, IDataObject_ *data) = 0;
    virtual HRESULT WINAPI InitializeFromWindow(HWND h, POINT *pt, IDataObject_ *data) = 0;
    virtual HRESULT WINAPI SetFlags(DWORD flags) = 0;
};
struct IDropTargetHelper_ : tt::IUnknown {
    virtual HRESULT WINAPI DragEnter(HWND target, IDataObject_ *data, POINT *pt, DWORD effect) = 0;
    virtual HRESULT WINAPI DragLeave() = 0;
    virtual HRESULT WINAPI DragOver(POINT *pt, DWORD effect) = 0;
    virtual HRESULT WINAPI Drop(IDataObject_ *data, POINT *pt, DWORD effect) = 0;
    virtual HRESULT WINAPI Show(BOOL show) = 0;
};
} // namespace tt_oledrag_com
namespace {
using namespace tt_oledrag_com;
TT_GUID(CLSID_DragDropHelper_, 0x4657278A, 0x411B, 0x11D2, 0x83, 0x9A, 0x00, 0xC0, 0x4F, 0xD9, 0x18, 0xD0);
TT_GUID(IID_IDropTargetHelper_, 0x4657278B, 0x411B, 0x11D2, 0x83, 0x9A, 0x00, 0xC0, 0x4F, 0xD9, 0x18, 0xD0);
TT_GUID(IID_IDragSourceHelper_, 0xDE5BF786, 0x477A, 0x11D2, 0x83, 0x9D, 0x00, 0xC0, 0x4F, 0xD9, 0x18, 0xD0);
TT_GUID(IID_IDragSourceHelper2_, 0x83E07D0D, 0x0C5F, 0x4163, 0xBF, 0x1A, 0x60, 0xB2, 0x74, 0x05, 0x1E, 0x40);
struct DragHelper;
struct DropTargetHelper final : IDropTargetHelper_ {   /* a tear-off sharing the helper's count */
    DragHelper *o;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI DragEnter(HWND, IDataObject_ *data, POINT *pt, DWORD) override { return data && pt ? S_OK : E_INVALIDARG; }
    HRESULT WINAPI DragLeave() override { return S_OK; }
    HRESULT WINAPI DragOver(POINT *pt, DWORD) override { return pt ? S_OK : E_INVALIDARG; }
    HRESULT WINAPI Drop(IDataObject_ *data, POINT *pt, DWORD) override { return data && pt ? S_OK : E_INVALIDARG; }
    HRESULT WINAPI Show(BOOL) override { return S_OK; }
};
struct DragHelper final : tt::Com<DragHelper, IDragSourceHelper2_> {
    DropTargetHelper target;
    DragHelper() { target.o = this; }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) { *out = nullptr; return E_POINTER; }
        GUID g{};
        memcpy(&g, piid, sizeof(g));
        if (g == IID_IDropTargetHelper_) { AddRef(); *out = static_cast<IDropTargetHelper_ *>(&target); return S_OK; }
        return qi(g, out, { &IID_IDragSourceHelper_, &IID_IDragSourceHelper2_ });
    }
    static HRESULT init_from_bitmap_impl(const SHDRAGIMAGE_ &snap, IDataObject_ *data, bool delete_on_ok)
    {
        auto *d = new (std::nothrow) drag_image{};
        if (!d) return E_OUTOFMEMORY;
        tt::UnwindUndo d_u(d, [](void *p) { delete static_cast<drag_image *>(p); }, false);
        if (!bitmap_pixels(snap.bmp, snap.key, &d->w, &d->h, d->px)) {
            d_u.end();
            delete d;
            return E_FAIL;
        }
        d->hot = snap.offset;
        { tt::AppCall app; data->AddRef(); }
        d->data = data;
        IDataObject_ *gone[2] = {};
        bool oom = false;
        {
            tt::SysvScopedLock l(drop_lock);
            if (drag_images.size() < 8 && !tt::try_vec_grow(drag_images, drag_images.size() + 1)) {
                oom = true;
            } else {
                for (size_t i = 0; i < drag_images.size(); i++) if (drag_images[i].data == data) { gone[0] = forget_image_locked(i); break; }
                if (drag_images.size() >= 8) gone[1] = forget_image_locked(0);   /* images never dragged: the oldest goes */
                drag_images.push_back(std::move(*d));
            }
        }
        d_u.end();
        delete d;
        if (oom) {
            tt::com_release_safe(data);
            return E_OUTOFMEMORY;
        }
        if (delete_on_ok) API_FN("gdi32", "DeleteObject", BOOL (WINAPI *)(HANDLE))(snap.bmp);
        tt::CallRefs refs;
        for (IDataObject_ *g : gone) if (g) refs.hold(g, [](void *p) { tt::com_release_safe(static_cast<IDataObject_ *>(p)); });
        return S_OK;
    }
    /* the image goes with the data object to its DoDragDrop; the bitmap is ours (deleted) on success */
    HRESULT WINAPI InitializeFromBitmap(SHDRAGIMAGE_ *img, IDataObject_ *data) override
    {
        if (!img || !data || !tt_mem_readable(img, sizeof(*img)) || !tt_probe_com_iface(data, 3, true)) return E_INVALIDARG;
        SHDRAGIMAGE_ snap{};
        memcpy(&snap, img, sizeof(snap));
        return init_from_bitmap_impl(snap, data, true);
    }
    /* the window draws its own image: DI_GETDRAGIMAGE ("ShellGetDragImage") */
    HRESULT WINAPI InitializeFromWindow(HWND h, POINT *pt, IDataObject_ *data) override
    {
        (void)pt;
        if (!data || !tt_probe_com_iface(data, 3, true)) return E_INVALIDARG;
        if (!h || !tt_window_get(h)) return E_FAIL;
        UINT msg = API_FN("user32", "RegisterWindowMessageW", UINT (WINAPI *)(const WCHAR *))((const WCHAR *)u"ShellGetDragImage");
        SHDRAGIMAGE_ img = {};
        {
            tt::GuestScratch<SHDRAGIMAGE_> g_img;
            if (!g_img) return E_OUTOFMEMORY;
            tt::UnwindUndo g_u(g_img.heap ? (void *)g_img.get() : nullptr, tt_heap_free);
            if (!API_FN("user32", "SendMessageW", LRESULT (WINAPI *)(HWND, UINT, WPARAM, LPARAM))(h, msg, 0, (LPARAM)g_img.get()) || !g_img->bmp) return E_FAIL;
            img = *g_img.get();
        }
        tt::UnwindUndo bmp_u(img.bmp, [](void *p) { if (p) API_FN("gdi32", "DeleteObject", BOOL (WINAPI *)(HANDLE))(p); }, false);
        HRESULT hr = init_from_bitmap_impl(img, data, false);
        bmp_u.end();
        API_FN("gdi32", "DeleteObject", BOOL (WINAPI *)(HANDLE))(img.bmp);
        return hr;
    }
    HRESULT WINAPI SetFlags(DWORD) override { return S_OK; }   /* DSH_ALLOWDROPDESCRIPTIONTEXT: no text drawn here */
};
HRESULT WINAPI DropTargetHelper::QueryInterface(const GUID &iid, void **out) { return o->QueryInterface(iid, out); }
ULONG WINAPI DropTargetHelper::AddRef() { return o->AddRef(); }
ULONG WINAPI DropTargetHelper::Release() { return o->Release(); }
HRESULT create_drag_helper(const GUID &iid, void **out)
{
    DragHelper *h = new (std::nothrow) DragHelper();
    if (!h) return E_OUTOFMEMORY;
    HRESULT hr = h->QueryInterface(iid, out);
    h->Release();
    return hr;
}
}
TT_COM_CLASS(DragDropHelper, CLSID_DragDropHelper_, create_drag_helper)

TT_EXPORTS("ole32", ole32_dragdrop, TT_X(RegisterDragDrop), TT_X(RevokeDragDrop), TT_X(DoDragDrop), TT_X(TitaniaInjectDrag))
