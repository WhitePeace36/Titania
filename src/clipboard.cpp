/*
 * user32: the clipboard, shared with every Wayland client through wl_data_device (wayland.cpp).
 *
 *  - OpenClipboard / EmptyClipboard / SetClipboardData / CloseClipboard: the data stays with the
 *    process (HGLOBALs, HBITMAPs); CloseClipboard after a change takes the Wayland selection and
 *    offers MIME types for the formats: text (CF_UNICODETEXT, CF_TEXT, CF_OEMTEXT) as UTF-8 with
 *    LF line ends, images (CF_DIB, CF_DIBV5, CF_BITMAP) as image/png and image/bmp, files (CF_HDROP)
 *    as text/uri-list and x-special/gnome-copied-files (cut or copy: "Preferred DropEffect", also as
 *    application/x-kde-cutselection), "HTML Format" as text/html without its header, "Rich Text Format"
 *    as text/rtf, registered formats as application/x-titania-cf;name=..., other predefined
 *    formats as application/x-titania-cf;fmt=N. The data goes out on a writer thread from a snapshot
 *    taken at CloseClipboard; formats set for delayed rendering (SetClipboardData(fmt, NULL)) are
 *    rendered with WM_RENDERFORMAT on the owner's thread when someone asks.
 *  - Someone else's selection (another program, another Titania process) appears as the formats its
 *    MIME types stand for; GetClipboardData reads them on demand and converts (CRLF line ends,
 *    BMP and PNG to a DIB, a CF_BITMAP from it, URIs to DROPFILES with Windows paths).
 *  - CF_TEXT / CF_OEMTEXT / CF_UNICODETEXT and CF_DIB / CF_DIBV5 / CF_BITMAP are synthesized from
 *    each other as on Windows. Listeners get WM_CLIPBOARDUPDATE, the viewer chain WM_DRAWCLIPBOARD.
 *  - The owner gets WM_DESTROYCLIPBOARD when someone else takes the selection, WM_RENDERALLFORMATS when it
 *    is destroyed with formats still delayed. A selection set without the keyboard focus waits for it
 *    (wayland.cpp): this process has the data at once, other clients (another Titania process too) get it
 *    through our earlier selection if that still is the selection, else see the old one until the focus;
 *    a newer selection of another program made meanwhile wins and the queued one is dropped.
 *  - Titania processes share it through /dev/shm too (sync_shm_clip), the only clipboard of a process without
 *    a Wayland window; someone else's text is mirrored there (the bridge, a worker thread). Without a Wayland
 *    seat (headless) that is all. The selection a compositor sends again with every focus is no change when its MIME
 *    types and text are those of the foreign selection we have (check_resend): a window-less process's copy since stays.
 */
#include "user.h"
#include "util/nested_suspend.h"
#include "gdi.h"
#include "xwindow.h"
#include "util/dib.h"
#include "util/acp_cut.h"
#include "util/ascii.h"
#include "util/guest_raise.h"
#include "util/guest_copy.h"
#include "util/host_name.h"
#include "util/fd_io.h"
#include "util/file_url.h"
#include "util/unflocked_mmap.h"
#include "util/io_threads.h"
#include "util/k32_alloc.h"
#include "util/owned_calls.h"
#include "util/plain_lock.h"
#include "util/poll_eintr.h"
#include "util/guest_probe.h"
#include "util/try_alloc.h"
#include "util/fiber_tls.h"
#include "util/unwind_undo.h"
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif
extern __thread bool tt_unwind_ending;
#include "util/url_pct.h"
#include "util/win_id.h"
#include "util/sysv_lock.h"
#include <algorithm>
#include <string_view>
#include <fcntl.h>
#include <png.h>
#include <string>
#include <time.h>
#include <vector>
bool tt_global_is_handle_table(const void *p); /* kernel32_heap.cpp */
typedef bool (*tt_wl_clip_test_read_fn)(const char *mime, tt::TryBuf &out, int timeout_ms, size_t cap);
void tt_wl_clip_set_test_reader(tt_wl_clip_test_read_fn fn);   /* wayland_clipboard.cpp */
int tt_wl_clip_paste_test(int which);                          /* wayland_clipboard.cpp */
#include <strings.h>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#include <wctype.h>

#define K32(name, ...) ({ static void *slot_ = nullptr; (__VA_ARGS__)tt_cached_builtin(&slot_, "kernel32", "" name); })
#define U32(name, ...) ({ static void *slot_ = nullptr; (__VA_ARGS__)tt_cached_builtin(&slot_, "user32", "" name); })
#define G32(name, ...) ({ static void *slot_ = nullptr; (__VA_ARGS__)tt_cached_builtin(&slot_, "gdi32", "" name); })

namespace {

enum {
    CF_TEXT = 1, CF_BITMAP = 2, CF_METAFILEPICT = 3, CF_OEMTEXT = 7, CF_DIB = 8, CF_PALETTE = 9,
    CF_UNICODETEXT = 13, CF_ENHMETAFILE = 14, CF_HDROP = 15, CF_LOCALE = 16, CF_DIBV5 = 17,
    CF_DSPBITMAP = 0x82, CF_DSPMETAFILEPICT = 0x83, CF_DSPENHMETAFILE = 0x8E
};
struct METAFILEPICT_ { LONG mm, xExt, yExt; HANDLE hMF; };
constexpr const char *MIME_UTF8 = "text/plain;charset=utf-8", *CF_PREFIX = "application/x-titania-cf;";

struct clip_entry {
    UINT fmt;
    HANDLE data;          /* NULL: delayed rendering, or not read yet (foreign) */
    bool synthesized = false;
    bool gdi_pinned = false;
    std::string mime;     /* someone else's data in this MIME type */
};
pthread_mutex_t clip_lock = PTHREAD_RECURSIVE_MUTEX_INITIALIZER_NP;
__attribute__((constructor)) static void clip_lock_region(void) { tt_mutex_region(&clip_lock); }
/* One thread at a time opens or closes the clipboard: what this process and the shared file say about it change together.
 * Uses a suspend-safe single-flight gate so clip_open_lock is never held across F_OFD_SETLKW, wait_resend_locked, or SHM I/O. */
pthread_mutex_t clip_open_lock = PTHREAD_MUTEX_INITIALIZER;
pthread_cond_t clip_open_cv = PTHREAD_COND_INITIALIZER;
DWORD clip_open_gate_tid = 0;
unsigned clip_open_gate_depth = 0;
void clip_open_gate_unwind(void *p)
{
    if (!p) return;
    tt::PlainLock l(clip_open_lock);
    if (clip_open_gate_depth && --clip_open_gate_depth == 0) {
        clip_open_gate_tid = 0;
        pthread_cond_broadcast(&clip_open_cv);
    }
}
struct ClipOpenGate {
    tt::UnwindUndo undo_;
    bool held_ = false;
    [[gnu::noinline]] void acquire(DWORD me)
    {
        tt::SysvScopedLock l(clip_open_lock);
        while (clip_open_gate_tid && clip_open_gate_tid != me) {
            if (tt_process_only_exiter()) return;
            tt_cond_wait_look(&clip_open_cv, &clip_open_lock);
        }
        clip_open_gate_tid = me;
        clip_open_gate_depth++;
        held_ = true;
        undo_.held((void *)1);
        tt_nosuspend_enter();
    }
    [[gnu::noinline]] void unlock()
    {
        if (!held_) return;
        tt::SysvScopedLock l(clip_open_lock);
        held_ = false;
        if (clip_open_gate_depth && --clip_open_gate_depth == 0) {
            clip_open_gate_tid = 0;
            pthread_cond_broadcast(&clip_open_cv);
        }
        undo_.end();
        tt_nosuspend_leave();
    }
    __attribute__((always_inline)) explicit ClipOpenGate(DWORD me)
        : undo_(nullptr, clip_open_gate_unwind, /*at_end=*/true) { acquire(me); }
    __attribute__((always_inline)) ~ClipOpenGate() { unlock(); }
    ClipOpenGate(const ClipOpenGate &) = delete;
    ClipOpenGate &operator=(const ClipOpenGate &) = delete;
};
std::vector<clip_entry> clip;
std::vector<HANDLE> clip_deferred_free;   /* replaced local moveable handles freed at EmptyClipboard */
std::vector<HWND> clip_listeners;
HWND clip_owner, clip_open_wnd, clip_viewer;
tt_thread *clip_owner_thread;             /* renders delayed formats */
DWORD clip_open_tid;
pid_t clip_open_host_tid;
struct clip_hwnd_bloom {
    uint64_t bits = 0;
    size_t count = 0;
    size_t bit_cnt[64] = {};
    static inline uint64_t hash_key(uintptr_t k)
    {
        uint64_t x = (uint64_t)k * 0x9e3779b97f4a7c15ull;
        return x ^ (x >> 33);
    }
    bool may_match(uintptr_t k) const
    {
        if (!__atomic_load_n(&count, __ATOMIC_ACQUIRE)) return false;
        uint64_t b = __atomic_load_n(&bits, __ATOMIC_ACQUIRE);
        uint64_t x = hash_key(k);
        uint64_t m = (1ull << (x & 63u)) | (1ull << ((x >> 6) & 63u));
        return (b & m) == m;
    }
    void add_locked(uintptr_t k)
    {
        uint64_t x = hash_key(k);
        unsigned b0 = (unsigned)(x & 63u), b1 = (unsigned)((x >> 6) & 63u);
        uint64_t nb = bits;
        if (++bit_cnt[b0] == 1) nb |= (1ull << b0);
        if (b1 != b0 && ++bit_cnt[b1] == 1) nb |= (1ull << b1);
        __atomic_store_n(&bits, nb, __ATOMIC_RELEASE);
        __atomic_store_n(&count, count + 1, __ATOMIC_RELEASE);
    }
    void remove_locked(uintptr_t k)
    {
        uint64_t x = hash_key(k);
        unsigned b0 = (unsigned)(x & 63u), b1 = (unsigned)((x >> 6) & 63u);
        uint64_t nb = bits;
        if (bit_cnt[b0] && --bit_cnt[b0] == 0) nb &= ~(1ull << b0);
        if (b1 != b0 && bit_cnt[b1] && --bit_cnt[b1] == 0) nb &= ~(1ull << b1);
        __atomic_store_n(&bits, nb, __ATOMIC_RELEASE);
        if (count) __atomic_store_n(&count, count - 1, __ATOMIC_RELEASE);
    }
};
clip_hwnd_bloom clip_listeners_bloom;
static inline void set_clip_owner_locked(HWND h, tt_thread *t)
{
    __atomic_store_n(&clip_owner, h, __ATOMIC_RELEASE);
    __atomic_store_n(&clip_owner_thread, t, __ATOMIC_RELEASE);
}
static inline void set_clip_viewer_locked(HWND h)
{
    __atomic_store_n(&clip_viewer, h, __ATOMIC_RELEASE);
}
static inline void set_clip_open_locked(DWORD tid, HWND h)
{
    __atomic_store_n(&clip_open_wnd, h, __ATOMIC_RELEASE);
    tt_thread *ct = tid ? tt_current() : nullptr;
    __atomic_store_n(&clip_open_host_tid, ct ? ct->tid : (pid_t)0, __ATOMIC_RELEASE);
    __atomic_store_n(&clip_open_tid, tid, __ATOMIC_RELEASE);
}
DWORD clip_seq = 1;
bool clip_changed;
bool clip_synth_ready = true;
std::vector<DWORD> clip_render_tids;   /* owner threads currently inside WM_RENDERFORMAT */
tt::FiberVal<bool> in_render_format;
thread_local bool clip_get_oom;
DWORD clip_render_all_tid;   /* the owner's thread in its WM_RENDERALLFORMATS: data it sets again is not a change */
DWORD cur_tid() { return K32("GetCurrentThreadId", DWORD (WINAPI *)(void))(); }
uint32_t hwnd32(HWND h) { return (uint32_t)(uintptr_t)h; }
HWND hwnd_from32(uint32_t v) { return (HWND)(uintptr_t)v; }
bool is_gdi_fmt(UINT f) { return f == CF_BITMAP || f == CF_DSPBITMAP || f == CF_PALETTE || f == CF_ENHMETAFILE || f == CF_DSPENHMETAFILE; }
bool is_metafile_fmt(UINT f) { return f == CF_METAFILEPICT || f == CF_ENHMETAFILE; }
bool tid_is_rendering(DWORD tid)
{
    for (DWORD t : clip_render_tids) if (t == tid) return true;
    return false;
}
bool foreign_pending; std::vector<std::string> foreign_mimes;   /* from the event thread, applied by the next call */
uint64_t foreign_offer_id, applied_foreign_id;   /* monotonic foreign offer IDs (immune to SHM clip_seq overwrites) */
std::vector<std::string> applied_foreign_mimes;
void clear_foreign_cache_locked();
int64_t foreign_ns;   /* when the last of them came (CLOCK_MONOTONIC: one clock for every process) */

/* ---- memory ---- */
HANDLE global_alloc(size_t n) { return tt_GlobalAlloc(2 /* GMEM_MOVEABLE */, n ? n : 1); }
HANDLE global_alloc_as(size_t n, bool fixed) { return tt_GlobalAlloc(fixed ? 0 /* GMEM_FIXED */ : 2 /* GMEM_MOVEABLE */, n ? n : 1); }
void global_free(HANDLE h) { if (h) tt_GlobalFree(h); }
void *global_lock(HANDLE h) { return tt_GlobalLock(h); }
void global_unlock(HANDLE h) { tt_GlobalUnlock(h); }
size_t global_size(HANDLE h) { return tt_GlobalSize(h); }
HANDLE global_from(const void *p, size_t n)
{
    HANDLE g = global_alloc(n);
    void *d = g ? global_lock(g) : nullptr;
    if (!d) { global_free(g); return nullptr; }
    if (global_size(g) < n) { global_unlock(g); global_free(g); return nullptr; }
    if (n) memcpy(d, p, n);
    global_unlock(g);
    return g;
}
HANDLE global_from_fixed(const void *p, size_t n)
{
    HANDLE g = tt_GlobalAlloc(0 /* GMEM_FIXED */, n ? n : 1);
    if (!g) return nullptr;
    if (global_size(g) < n) { global_free(g); return nullptr; }
    if (n) memcpy(g, p, n);
    return g;
}
HANDLE global_from_as(const void *p, size_t n, bool fixed) { return fixed ? global_from_fixed(p, n) : global_from(p, n); }
bool safe_read_guest(void *dst, const void *src, size_t n)
{
    if (!n) return true;
    return src && tt_peek_copy(dst, src, n);
}
/* fallible refcounted byte buffer for export snapshots (avoids std::bad_alloc abort on large clips) */
struct SharedBytes {
    struct Rep { LONG refs; size_t size; char data[]; };
    Rep *r = nullptr;
    SharedBytes() = default;
    SharedBytes(const SharedBytes &o) : r(o.r) { if (r) __atomic_add_fetch(&r->refs, 1, __ATOMIC_RELAXED); }
    SharedBytes(SharedBytes &&o) noexcept : r(o.r) { o.r = nullptr; }
    SharedBytes &operator=(const SharedBytes &o) { if (this != &o) { reset(); r = o.r; if (r) __atomic_add_fetch(&r->refs, 1, __ATOMIC_RELAXED); } return *this; }
    SharedBytes &operator=(SharedBytes &&o) noexcept { if (this != &o) { reset(); r = o.r; o.r = nullptr; } return *this; }
    ~SharedBytes() { reset(); }
    void reset() { if (r && __atomic_sub_fetch(&r->refs, 1, __ATOMIC_ACQ_REL) == 0) free(r); r = nullptr; }
    static SharedBytes alloc(size_t n) {
        SharedBytes b;
        size_t tot = 0;
        if (__builtin_add_overflow(n, sizeof(Rep) + 1, &tot)) return b;
        Rep *p = (Rep *)malloc(tot);
        if (!p) return b;
        p->refs = 1; p->size = n; p->data[n] = 0;
        b.r = p;
        return b;
    }
    static SharedBytes copy_of(const char *s, size_t n) {
        SharedBytes b = alloc(n);
        if (b.r && n) memcpy(b.r->data, s, n);
        return b;
    }
    const char *data() const { return r ? r->data : ""; }
    char *wdata() { return r ? r->data : nullptr; }
    size_t size() const { return r ? r->size : 0; }
    bool empty() const { return !r || !r->size; }
};
SharedBytes global_bytes_try(HANDLE h)
{
    void *p = h ? global_lock(h) : nullptr;
    if (!p) return SharedBytes();
    size_t n = global_size(h);
    SharedBytes b;
    if (n) {
        b = SharedBytes::alloc(n);
        if (b.r && !safe_read_guest(b.wdata(), p, n)) b.reset();
    }
    global_unlock(h);
    return b;
}
void pin_gdi_clip(clip_entry &e)
{
    if (!e.data || e.gdi_pinned || (e.fmt != CF_BITMAP && e.fmt != CF_PALETTE)) return;
    gdi_guard g;
    if (gdi_obj *o = gdi_get(e.data)) {
        o->selected++;
        e.gdi_pinned = true;
    }
}
void free_entry(clip_entry &e)
{
    if (!e.data) return;
    if (e.fmt == CF_BITMAP || e.fmt == CF_DSPBITMAP || e.fmt == CF_PALETTE) {
        if (e.gdi_pinned) {
            bool del = false;
            {
                gdi_guard g;
                if (gdi_obj *o = gdi_get(e.data)) {
                    bool was_doomed = o->doomed;
                    gdi_unpin_obj(o);
                    del = !was_doomed && gdi_get(e.data) != nullptr;
                }
            }
            e.gdi_pinned = false;
            if (del) G32("DeleteObject", BOOL (WINAPI *)(HANDLE))(e.data);
        } else {
            G32("DeleteObject", BOOL (WINAPI *)(HANDLE))(e.data);
        }
    } else if (e.fmt == CF_ENHMETAFILE || e.fmt == CF_DSPENHMETAFILE) {
        G32("DeleteEnhMetaFile", BOOL (WINAPI *)(HANDLE))(e.data);
    } else if (e.fmt == CF_METAFILEPICT || e.fmt == CF_DSPMETAFILEPICT) {
        if (void *p = global_lock(e.data)) {
            if (global_size(e.data) >= sizeof(METAFILEPICT_)) {
                METAFILEPICT_ mp;
                if (safe_read_guest(&mp, p, sizeof mp) && mp.hMF)
                    G32("DeleteMetaFile", BOOL (WINAPI *)(HANDLE))(mp.hMF);
            }
            global_unlock(e.data);
        }
        global_free(e.data);
    } else {
        global_free(e.data);
    }
    e.data = nullptr;
    e.gdi_pinned = false;
}
void flush_deferred_free()
{
    for (HANDLE h : clip_deferred_free) global_free(h);
    clip_deferred_free.clear();
}

/* ---- format names and MIME types ---- */
std::string utf8(const std::u16string &s) { tt::U8 u((const WCHAR *)s.c_str()); return u.c_str() ? std::string(u.c_str()) : std::string(); }
std::u16string utf16(const std::string &s) { tt::U16 w(s.c_str()); return w.c_str() ? std::u16string((const char16_t *)w.c_str()) : std::u16string(); }
/* CF_TEXT is in the ANSI code page, CF_OEMTEXT in the OEM one */
unsigned text_cp(UINT fmt) { return fmt == 7 /* CF_OEMTEXT */ ? tt_oemcp : tt_acp; }
std::u16string from_cp(const std::string &s, UINT fmt) { tt::A16 w(s.c_str(), -1, text_cp(fmt)); return std::u16string(w.c_str() ? (const char16_t *)w.c_str() : u""); }
/* registered formats live in the session's user atom table (atom.cpp), shared with
 * RegisterWindowMessage and the other Titania processes */
UINT register_name(const std::u16string &n) { return tt_user_atom_add((const WCHAR *)n.c_str()); }
/* the registered name of a format, empty if it has none */
std::u16string format_name(UINT f)
{
    WCHAR b[256];
    int n = tt_user_atom_lookup(f, b, 256);
    return n > 0 ? std::u16string((const char16_t *)b, (size_t)n) : std::u16string();
}
/* RFC 2046 text MIME ranking: exact utf-8 (5) > other UTF-8 text/plain (4) > UTF8_STRING (3) > plain/ASCII text/plain (2) > STRING/TEXT (1) > non-UTF-8/other (0) */
int text_mime_rank(std::string_view m)
{
    if (m == MIME_UTF8) return 5;
    if (m == "UTF8_STRING") return 3;
    if (m == "STRING" || m == "TEXT") return 1;
    auto trim = [](std::string_view s) {
        while (!s.empty() && (s.front() == ' ' || s.front() == '\t')) s.remove_prefix(1);
        while (!s.empty() && (s.back() == ' ' || s.back() == '\t')) s.remove_suffix(1);
        return s;
    };
    size_t semi = m.find(';');
    std::string_view type = trim(semi == std::string_view::npos ? m : m.substr(0, semi));
    if (!tt_ascii_ieq(type, "text/plain")) return 0;
    if (semi == std::string_view::npos) return 2;
    int rank = 2;
    std::string_view rest = m.substr(semi + 1);
    while (!rest.empty()) {
        size_t next = rest.find(';');
        std::string_view tok = trim(next == std::string_view::npos ? rest : rest.substr(0, next));
        rest = next == std::string_view::npos ? std::string_view() : rest.substr(next + 1);
        size_t eq = tok.find('=');
        if (eq == std::string_view::npos) continue;
        std::string_view k = trim(tok.substr(0, eq));
        std::string_view v = trim(tok.substr(eq + 1));
        if (v.size() >= 2 && v.front() == '"' && v.back() == '"') v = v.substr(1, v.size() - 2);
        if (tt_ascii_ieq(k, "charset")) {
            if (tt_ascii_ieq(v, "utf-8") || tt_ascii_ieq(v, "utf8")) rank = 4;
            else if (tt_ascii_ieq(v, "us-ascii") || tt_ascii_ieq(v, "ascii")) rank = 2;
            else return 0;
        }
    }
    return rank;
}
bool is_text_mime(const std::string &m) { return text_mime_rank(m) > 0; }
bool is_text(UINT f) { return f == CF_TEXT || f == CF_OEMTEXT || f == CF_UNICODETEXT; }
bool is_image(UINT f) { return f == CF_DIB || f == CF_DIBV5 || f == CF_BITMAP; }
/* registered formats with a native MIME type: "HTML Format" (text/html), "Rich Text Format" (text/rtf),
 * "Preferred DropEffect" (cut or copy of CF_HDROP: x-special/gnome-copied-files, application/x-kde-cutselection) */
UINT cf_html() { return register_name(u"HTML Format"); }
UINT cf_rtf() { return register_name(u"Rich Text Format"); }
UINT cf_pde() { return register_name(u"Preferred DropEffect"); }
constexpr const char *MIME_GNOME_FILES = "x-special/gnome-copied-files", *MIME_KDE_CUT = "application/x-kde-cutselection";
/* of several text types the one to read: UTF-8 */
bool better_text(const std::string &cur, const std::string &m)
{
    int r = text_mime_rank(m);
    return r > 0 && r > text_mime_rank(cur);
}
std::vector<std::string> ranked_text_mimes(const std::vector<std::string> &mimes, const std::string &primary = std::string())
{
    std::vector<std::string> out, rest;
    if (!primary.empty() && text_mime_rank(primary) > 0) out.push_back(primary);
    for (const std::string &m : mimes) {
        if (text_mime_rank(m) <= 0 || m == primary) continue;
        if (std::find(rest.begin(), rest.end(), m) == rest.end()) rest.push_back(m);
    }
    std::stable_sort(rest.begin(), rest.end(), [](const std::string &a, const std::string &b) {
        return text_mime_rank(a) > text_mime_rank(b);
    });
    for (std::string &m : rest) out.push_back(std::move(m));
    return out;
}
bool is_rtf_mime(const std::string &m) { return m == "text/rtf" || m == "application/rtf" || m == "text/richtext"; }
bool is_html_mime(const std::string &m) { return m == "text/html" || (!m.compare(0, 10, "text/html;")); }
/* the MIME types offered for the formats on the clipboard */
std::vector<std::string> mimes_for(const std::vector<clip_entry> &c)
{
    std::vector<std::string> out;
    bool text = false, image = false;
    for (const clip_entry &e : c) {
        if (e.synthesized) continue;
        if (is_text(e.fmt)) text = true;
        else if (is_image(e.fmt)) image = true;
        else if (e.fmt == CF_HDROP) { out.push_back("text/uri-list"); out.push_back(MIME_GNOME_FILES); }
        else if (e.fmt == cf_html()) out.push_back("text/html");
        else if (e.fmt == cf_rtf()) { out.push_back("text/rtf"); out.push_back("application/rtf"); }
        else if (!format_name(e.fmt).empty()) {
            out.push_back(std::string(CF_PREFIX) + "name=" + utf8(format_name(e.fmt)));
            if (e.fmt == cf_pde()) out.push_back(MIME_KDE_CUT);
        }
        else if (e.fmt != CF_LOCALE) out.push_back(std::string(CF_PREFIX) + "fmt=" + std::to_string(e.fmt));
    }
    if (image) { out.insert(out.begin(), "image/bmp"); out.insert(out.begin(), "image/png"); }
    if (text) for (const char *m : { "TEXT", "STRING", "text/plain", "UTF8_STRING", MIME_UTF8 }) out.insert(out.begin(), m);
    return out;
}
/* the format a MIME type is the export of, and back */
UINT format_of_mime(const std::string &m)
{
    if (is_text_mime(m)) return CF_UNICODETEXT;
    if (m == "image/png" || m == "image/bmp") return CF_DIB;
    if (m == "text/uri-list" || m == MIME_GNOME_FILES) return CF_HDROP;
    if (is_html_mime(m)) return cf_html();
    if (is_rtf_mime(m)) return cf_rtf();
    if (m == MIME_KDE_CUT) return cf_pde();
    if (!m.compare(0, strlen(CF_PREFIX), CF_PREFIX)) {
        std::string rest = m.substr(strlen(CF_PREFIX));
        if (!rest.compare(0, 5, "name=")) return register_name(utf16(rest.substr(5)));
        if (!rest.compare(0, 4, "fmt=")) return (UINT)atoi(rest.c_str() + 4);
    }
    return 0;
}

/* ---- conversions ---- */
std::u16string text_in(std::string_view b)    /* CRLF line ends */
{
    const char *nul = b.data() ? (const char *)memchr(b.data(), 0, b.size()) : nullptr;
    std::string s(b.data() ? b.data() : "", nul ? (size_t)(nul - b.data()) : b.size());   /* up to a NUL */
    std::u16string w = utf16(s), t;
    for (size_t i = 0; i < w.size(); i++) { if (w[i] == u'\n' && (i == 0 || w[i - 1] != u'\r')) t += u'\r'; t += w[i]; }
    return t;
}
struct BIH { DWORD size; LONG w, h; WORD planes, bpp; DWORD comp, image_size; LONG xppm, yppm; DWORD used, important; };
size_t dib_header_bytes(const char *data, size_t len)
{
    if (len < sizeof(BIH)) return 0;
    BIH h;
    memcpy(&h, data, sizeof h);
    if (h.size < sizeof(BIH) || h.size > len) return 0;
    size_t colors = h.used ? h.used : (h.bpp <= 8 ? (1u << h.bpp) : 0);
    if (colors > 65536) return 0;
    size_t masks = (h.comp == 3 /* BI_BITFIELDS */ && h.size == 40) ? 12 : 0;
    size_t total = (size_t)h.size + masks + colors * 4;
    return total <= len ? total : 0;
}
size_t dib_header_bytes(const std::string &dib)
{
    return dib_header_bytes(dib.data(), dib.size());
}
std::string bmp_from_dib(const std::string &dib)
{
    size_t off = 14 + dib_header_bytes(dib);
    std::string f(14, '\0');
    f[0] = 'B'; f[1] = 'M';
    DWORD size = (DWORD)(14 + dib.size()), o = (DWORD)off;
    memcpy(&f[2], &size, 4); memcpy(&f[10], &o, 4);
    return f + dib;
}
/* 32-bit top-down BGRA pixels of a DIB (BI_RGB 24/32-bit and BI_BITFIELDS 32-bit); false otherwise */
bool dib_pixels(const char *data, size_t len, int *w, int *h, uint32_t **px_out)
{
    *px_out = nullptr;
    if (len < sizeof(BIH)) return false;
    const BIH *bh = (const BIH *)data;
    if ((bh->bpp != 24 && bh->bpp != 32) || (bh->comp != 0 && bh->comp != 3)) return false;
    *w = bh->w; *h = bh->h == INT32_MIN ? 0 : bh->h < 0 ? -bh->h : bh->h;
    if (*w <= 0 || *h <= 0) return false;
    /* 64-bit: in a 32-bit process the row size and the image size wrapped, the check passed and the pixel loop
     * ran past both buffers (review R2) */
    uint64_t stride = 0, img_bytes = 0, off = dib_header_bytes(data, len);
    if (!off || len < off ||
        !tt_dib_size((uint64_t)*w, (uint64_t)*h, bh->bpp, &stride, &img_bytes, len - off))
        return false;   /* the pixels lie in the data */
    size_t npix = 0, pbytes = 0;
    if (!tt::checked_mul((size_t)*w, (size_t)*h, &npix) || !tt::checked_mul(npix, sizeof(uint32_t), &pbytes))
        return false;
    uint32_t *px = (uint32_t *)malloc(pbytes);
    if (!px) return false;
    for (int y = 0; y < *h; y++) {
        const BYTE *row = (const BYTE *)data + off + (size_t)stride * (size_t)(bh->h < 0 ? y : *h - 1 - y);
        for (int x = 0; x < *w; x++) {
            const BYTE *p = row + x * (bh->bpp / 8);
            px[(size_t)y * *w + x] = (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)(bh->bpp == 32 ? p[3] : 0xFF) << 24;
        }
    }
    /* a 32-bit DIB without any alpha is opaque */
    bool any = false; for (size_t i = 0; i < npix; i++) if (px[i] >> 24) { any = true; break; }
    if (!any) for (size_t i = 0; i < npix; i++) px[i] |= 0xFF000000;
    *px_out = px;
    return true;
}
std::string png_from_dib(const std::string &dib)
{
    int w, h; uint32_t *px = nullptr;
    if (!dib_pixels(dib.data(), dib.size(), &w, &h, &px)) return std::string();
    png_image img = {};
    img.version = PNG_IMAGE_VERSION; img.width = (png_uint_32)w; img.height = (png_uint_32)h; img.format = PNG_FORMAT_BGRA;
    png_alloc_size_t n = 0;
    if (!png_image_write_to_memory(&img, nullptr, &n, 0, px, 0, nullptr)) { free(px); return std::string(); }
    std::string out(n, '\0');
    if (!png_image_write_to_memory(&img, &out[0], &n, 0, px, 0, nullptr)) { free(px); return std::string(); }
    free(px);
    out.resize(n);
    return out;
}
SharedBytes dib_from_png_try(const char *data, size_t len)
{
    png_image img = {};
    img.version = PNG_IMAGE_VERSION;
    if (!data || !len || !png_image_begin_read_from_memory(&img, data, len)) return SharedBytes();
    img.format = PNG_FORMAT_BGRA;
    /* Bounded only by BIH::biSizeImage (DWORD) and pointer-width address space; SharedBytes::alloc is fallible. */
    const uint64_t max_img = std::min<uint64_t>(UINT32_MAX, (uint64_t)SIZE_MAX - sizeof(BIH));
    /* a few bytes may claim a huge image: its rows (at least a filter byte and 1 bit per pixel) must fit what
     * deflate can expand the file to (at most 1032:1), or the claim is a lie and nothing is allocated */
    uint64_t raw_min = (uint64_t)img.height * (1 + ((uint64_t)img.width + 7) / 8);
    uint64_t stride = 0, img_bytes = 0;
    if (!img.width || !img.height || img.width > INT32_MAX / 4 || img.height > INT32_MAX ||
        !tt_dib_size(img.width, img.height, 32, &stride, &img_bytes, max_img) ||
        raw_min > (uint64_t)len * 1032 + 4096) {
        png_image_free(&img); return SharedBytes();
    }
    /* straight into the DIB (bottom-up: a negative row stride) */
    BIH bh = { 40, (LONG)img.width, (LONG)img.height, 1, 32, 0, (DWORD)img_bytes, 0, 0, 0, 0 };
    SharedBytes d = SharedBytes::alloc(sizeof bh + (size_t)img_bytes);
    if (!d.r) { png_image_free(&img); return SharedBytes(); }
    memcpy(d.wdata(), &bh, sizeof bh);
    if (!png_image_finish_read(&img, nullptr, d.wdata() + sizeof bh, -(png_int_32)stride, nullptr)) { png_image_free(&img); return SharedBytes(); }
    return d;
}
/* CF_HDROP: DROPFILES { pFiles, pt, fNC, fWide } and the double-NUL list */
std::string urilist_from_hdrop(const std::string &d)
{
    if (d.size() < 20) return std::string();
    DWORD off; memcpy(&off, d.data(), 4);
    int wide; memcpy(&wide, d.data() + 16, 4);
    std::string out;
    for (size_t p = off; p < d.size();) {
        std::string path;
        if (wide) { std::u16string w; while (p + 1 < d.size() && (d[p] || d[p + 1])) { w += (char16_t)((BYTE)d[p] | (BYTE)d[p + 1] << 8); p += 2; } p += 2; path = utf8(w); }
        else { std::string a; while (p < d.size() && d[p]) a += d[p++]; p++; path = utf8(from_cp(a, 1)); }   /* an ANSI DROPFILES: the ANSI code page */
        if (path.empty()) break;
        char *u = tt_win_to_unix(path.c_str());
        if (!u) continue;
        out += "file://";
        out += tt_pct_encode_pred(u, strlen(u), [](char ch) {
            unsigned char uc = (unsigned char)ch;
            return !tt_pct_is_unreserved(uc) && uc != '/';
        });
        out += "\r\n";
        free(u);
    }
    return out;
}
std::string hdrop_from_urilist(std::string_view l)
{
    std::u16string files;
    size_t p = 0;
    while (p < l.size()) {
        size_t e = l.find('\n', p);
        std::string line(l.substr(p, e == std::string_view::npos ? l.size() - p : e - p));
        p = e == std::string_view::npos ? l.size() : e + 1;
        if (!line.empty() && line.back() == '\r') line.pop_back();
        std::string path;
        if (line.empty() || line[0] == '#' || !tt_posix_file_uri_to_path(line, path)) continue;
        auto w = tt_win_name_of_host(path);
        if (w.empty()) continue;
        files.append((const char16_t *)w.c_str(), w.size() + 1);
    }
    if (files.empty()) return std::string();
    files += u'\0';
    DWORD head[5] = { 20, 0, 0, 0, 1 /* fWide */ };
    std::string d((const char *)head, 20);
    d.append((const char *)files.data(), files.size() * 2);
    return d;
}
/* "HTML Format": a header with byte offsets (StartHTML/EndHTML, StartFragment/EndFragment) before UTF-8
 * HTML; text/html is the HTML alone */
std::string html_export(const std::string &raw)
{
    std::string s(raw.c_str());   /* up to the terminator */
    std::string head = s.substr(0, s.find('<'));
    auto num = [&](const char *key) -> long {
        size_t p = head.find(key);
        return p == std::string::npos ? -1 : strtol(head.c_str() + p + strlen(key), nullptr, 10);
    };
    long a = num("StartHTML:"), e = num("EndHTML:");
    if (a < 0 || e <= a) { a = num("StartFragment:"); e = num("EndFragment:"); }   /* StartHTML:-1 (Version 1.0 without context) */
    if (a >= 0 && (size_t)a < s.size()) return s.substr((size_t)a, e > a ? (size_t)(e - a) : std::string::npos);
    return head.size() < s.size() && head.find("Version:") != std::string::npos ? s.substr(head.size()) : s;
}
std::string html_import(std::string_view b)
{
    std::string h;
    if (b.size() >= 2 && (BYTE)b[0] == 0xFF && (BYTE)b[1] == 0xFE) {   /* UTF-16 with a BOM (older Firefox) */
        std::u16string w;
        for (size_t i = 2; i + 1 < b.size(); i += 2) {
            char16_t ch = (char16_t)((BYTE)b[i] | (BYTE)b[i + 1] << 8);
            if (!ch) break;
            w += ch;
        }
        h = utf8(w);
    } else {
        size_t off = (b.size() >= 3 && (BYTE)b[0] == 0xEF && (BYTE)b[1] == 0xBB && (BYTE)b[2] == 0xBF) ? 3 : 0;
        const char *p = b.data() ? b.data() + off : "";
        size_t rem = b.size() - off;
        const char *nul = rem ? (const char *)memchr(p, 0, rem) : nullptr;
        h.assign(p, nul ? (size_t)(nul - p) : rem);
    }
    size_t fs = h.find("<!--StartFragment-->"), fe = h.find("<!--EndFragment-->"), f0, f1;
    std::string body;
    if (fs != std::string::npos && fe != std::string::npos && fe > fs) { body = h; f0 = fs + 20; f1 = fe; }
    else {
        std::string pre = "<html><body>\r\n<!--StartFragment-->";
        body = pre + h + "<!--EndFragment-->\r\n</body></html>";
        f0 = pre.size(); f1 = pre.size() + h.size();
    }
    const char *fmt = "Version:0.9\r\nStartHTML:%010zu\r\nEndHTML:%010zu\r\nStartFragment:%010zu\r\nEndFragment:%010zu\r\n";
    size_t hl = (size_t)snprintf(nullptr, 0, fmt, (size_t)0, (size_t)0, (size_t)0, (size_t)0);
    char head[160];
    snprintf(head, sizeof head, fmt, hl, hl + body.size(), hl + f0, hl + f1);
    return std::string(head) + body + std::string(1, '\0');
}
/* Preferred DropEffect: cut is DROPEFFECT_MOVE without DROPEFFECT_COPY (Explorer: 2 cut, 5 copy) */
bool pde_cut(const std::string &raw) { DWORD v = 0; if (raw.size() >= 4) memcpy(&v, raw.data(), 4); return (v & 2) && !(v & 1); }
/* x-special/gnome-copied-files: "copy" or "cut", then one URI per line */
std::string gnome_files(const std::string &hdrop, bool cut)
{
    std::string l = urilist_from_hdrop(hdrop), out = cut ? "cut" : "copy";
    for (size_t p = 0; p < l.size();) {
        size_t e = l.find("\r\n", p);
        out += "\n" + l.substr(p, e == std::string::npos ? std::string::npos : e - p);
        p = e == std::string::npos ? l.size() : e + 2;
    }
    return out;
}
/* DIB bytes of an HBITMAP (GetDIBits, 32-bit) */
SharedBytes dib_of_bitmap(HANDLE bmp)
{
    struct BITMAP_ { LONG type, width, height, widthBytes; WORD planes, bpp; void *bits; } b = {};
    if (!bmp || !G32("GetObjectW", int (WINAPI *)(HANDLE, int, void *))(bmp, sizeof b, &b) || b.width <= 0 || b.height <= 0) return SharedBytes();
    uint64_t stride = 0, bytes = 0;
    const uint64_t max_img = std::min<uint64_t>(UINT32_MAX, (uint64_t)SIZE_MAX - sizeof(BIH));
    if (!tt_dib_size((uint32_t)b.width, (uint32_t)b.height, 32, &stride, &bytes, max_img)) return SharedBytes();
    BIH bh = { 40, b.width, b.height, 1, 32, 0, (DWORD)bytes, 0, 0, 0, 0 };
    SharedBytes d = SharedBytes::alloc(sizeof bh + (size_t)bytes);
    if (!d.r) return SharedBytes();
    memcpy(d.wdata(), &bh, sizeof bh);
    HDC dc = U32("GetDC", HDC (WINAPI *)(HWND))(nullptr);
    int lines = G32("GetDIBits", int (WINAPI *)(HDC, HANDLE, UINT, UINT, void *, void *, UINT))(dc, bmp, 0, (UINT)b.height, d.wdata() + sizeof bh, d.wdata(), 0);
    U32("ReleaseDC", int (WINAPI *)(HWND, HDC))(nullptr, dc);
    if (lines <= 0) return SharedBytes();
    return d;
}
HANDLE bitmap_of_dib(const char *data, size_t len)
{
    size_t off = dib_header_bytes(data, len);
    if (!off) return nullptr;
    HDC dc = U32("GetDC", HDC (WINAPI *)(HWND))(nullptr);
    HANDLE b = G32("CreateDIBitmap", HANDLE (WINAPI *)(HDC, const void *, DWORD, const void *, const void *, UINT))(dc, data, 4 /* CBM_INIT */,
                   data + off, data, 0);
    U32("ReleaseDC", int (WINAPI *)(HWND, HDC))(nullptr, dc);
    return b;
}

clip_entry *find(UINT fmt) { for (clip_entry &e : clip) if (e.fmt == fmt) return &e; return nullptr; }
/* a stored (not synthesized) format: the only valid source for synthesizing another one */
clip_entry *real(UINT fmt) { clip_entry *e = find(fmt); return e && !e->synthesized ? e : nullptr; }
int add_synth_slots();

/* the formats someone else's MIME types provide, with the type each is read from (the best of several:
 * UTF-8 text, PNG, text/uri-list, a Titania format over its native type); dnd: text also as CF_TEXT /
 * CF_OEMTEXT and CF_HDROP first (a drag's data object synthesizes nothing) */
std::vector<std::pair<UINT, std::string>> foreign_formats(const std::vector<std::string> &mimes, bool dnd)
{
    std::string text, image, files, html, rtf, pde;
    std::vector<std::pair<UINT, std::string>> out, other;
    const UINT pde_f = cf_pde();
    for (const std::string &m : mimes) {
        UINT f;
        if (is_text_mime(m)) { if (better_text(text, m)) text = m; }
        else if (m == "image/png" || (m == "image/bmp" && image.empty())) image = m;
        else if (m == "text/uri-list" || (m == MIME_GNOME_FILES && files.empty())) {
            files = m;
            if (m == MIME_GNOME_FILES && (pde.empty() || pde == MIME_KDE_CUT)) pde = m;
        }
        else if (m == MIME_GNOME_FILES) { if (pde.empty() || pde == MIME_KDE_CUT) pde = m; }
        else if (m == MIME_KDE_CUT) { if (pde.empty()) pde = m; }
        else if (is_html_mime(m)) { if (html.empty() || m == "text/html") html = m; }
        else if (is_rtf_mime(m)) { if (rtf.empty() || m == "text/rtf") rtf = m; }
        else if ((f = format_of_mime(m)) == pde_f) pde = m;   /* a Titania process's own DWORD */
        else if (f) other.push_back({ f, m });
    }
    if (pde == MIME_GNOME_FILES && files.empty()) pde.clear();
    if (dnd && !files.empty()) out.push_back({ CF_HDROP, files });
    if (!text.empty()) {
        out.push_back({ CF_UNICODETEXT, text });
        if (dnd) { out.push_back({ CF_TEXT, text }); out.push_back({ CF_OEMTEXT, text }); }
    }
    if (!image.empty()) out.push_back({ CF_DIB, image });
    if (!dnd && !files.empty()) out.push_back({ CF_HDROP, files });
    if (!html.empty()) out.push_back({ cf_html(), html });
    if (!rtf.empty()) out.push_back({ cf_rtf(), rtf });
    if (!pde.empty()) out.push_back({ pde_f, pde });
    for (auto &o : other) { bool dup = false; for (auto &x : out) dup = dup || x.first == o.first; if (!dup) out.push_back(o); }
    return out;
}
/* bytes read in a MIME type -> UTF-16LE NUL-terminated bytes for TEB-less bridge/resend workers */
std::string import_u16_text(const char *data, size_t len)
{
    std::u16string t = text_in(std::string_view(data ? data : "", len));
    return std::string((const char *)t.c_str(), (t.size() + 1) * 2);
}

/* cross-process session clipboard in /dev/shm (headless + sibling Titania processes) */
constexpr uint32_t CLIP_SHM_MAGIC = 0x504C4355u /* 'UCLP' v2 */;
constexpr uint32_t CLIP_LST_MAGIC = 0x54534C43u /* 'CLST' */;
enum : uint32_t {
    SHM_HGLOBAL = 0, SHM_BITMAP = 1, SHM_PALETTE = 2, SHM_METAFILEPICT = 3, SHM_ENHMETAFILE = 4,
    SHM_BRIDGED = 5 /* fmt 0 (readers skip it): a mirrored foreign selection, its int64 arrival time */,
    SHM_DELAYED = 6 /* delayed format (len 0) */,
    SHM_SYNTH = 7   /* synthesized format slot (len 0) */
};
constexpr uint32_t CLIP_SHM_F_OPEN = 1u;
constexpr uint32_t CLIP_SHM_F_SYNTH = 2u;
constexpr uint32_t CLIP_SHM_MAX_LISTENERS = 16u;
struct ShmClipHdr {
    uint32_t magic;
    uint32_t seq;
    uint32_t count;
    uint32_t flags;
    uint64_t owner_id;
    uint32_t owner_hwnd;
    uint32_t owner_pid;
    uint32_t open_hwnd;
    uint32_t open_pid;
    uint32_t open_tid;
    uint32_t render_pid;
    uint32_t viewer_hwnd;
    uint32_t listener_cnt;
    uint32_t listeners[CLIP_SHM_MAX_LISTENERS];
};
static_assert(sizeof(ShmClipHdr) == 120, "32/64 SHM clipboard header ABI");
struct ShmClipItem { uint32_t fmt, kind, len; };
struct ShmLstHdr { uint32_t magic, count; };
static_assert(sizeof(ShmLstHdr) == 8, "32/64 SHM listener header ABI");
uint32_t local_shm_seq;
uint64_t local_pub_gen;
constexpr const char *CLIP_SHM_NAME = "clipboard2";   /* 2: never shorter than its header */
constexpr const char *CLIP_LST_NAME = "clipboard2_listeners";
const ShmClipHdr *clip_shm_page;   /* the file's header, for a look at seq without its lock */
pthread_mutex_t clip_shm_lock = PTHREAD_MUTEX_INITIALIZER;
pthread_cond_t clip_shm_cv = PTHREAD_COND_INITIALIZER;
bool clip_shm_busy = false;
int clip_shm_ofd_fd = -1;
bool lock_clip_shm(int fd, short type);
void clip_shm_gate_unwind(void *p)
{
    if (!p) return;
    int fd = -1;
    {
        tt::PlainLock l(clip_shm_lock);
        fd = clip_shm_ofd_fd;
        clip_shm_ofd_fd = -1;
    }
    if (fd >= 0) lock_clip_shm(fd, F_UNLCK);
    tt::PlainLock l(clip_shm_lock);
    clip_shm_busy = false;
    pthread_cond_broadcast(&clip_shm_cv);
}
struct ClipShmGate {
    tt::UnwindUndo undo_;
    bool held_ = false;
    [[gnu::noinline]] void acquire()
    {
        tt::SysvScopedLock l(clip_shm_lock);
        while (clip_shm_busy) {
            if (tt_process_only_exiter()) return;
            tt_cond_wait_look(&clip_shm_cv, &clip_shm_lock);
        }
        clip_shm_busy = true;
        held_ = true;
        undo_.held((void *)1);
        tt_nosuspend_enter();
    }
    [[gnu::noinline]] void release()
    {
        if (!held_) return;
        int fd = -1;
        {
            tt::SysvScopedLock l(clip_shm_lock);
            fd = clip_shm_ofd_fd;
        }
        if (fd >= 0) lock_clip_shm(fd, F_UNLCK);
        tt::SysvScopedLock l(clip_shm_lock);
        clip_shm_ofd_fd = -1;
        held_ = false;
        clip_shm_busy = false;
        undo_.end();
        pthread_cond_broadcast(&clip_shm_cv);
        tt_nosuspend_leave();
    }
    __attribute__((always_inline)) ClipShmGate()
        : undo_(nullptr, clip_shm_gate_unwind, /*at_end=*/true) { acquire(); }
    bool locked() const { return held_; }
    bool lock_ofd(int fd, short type)
    {
        if (!held_ || fd < 0) return false;
        {
            tt::SysvScopedLock l(clip_shm_lock);
            clip_shm_ofd_fd = fd;
        }
        if (!lock_clip_shm(fd, type)) {
            tt::SysvScopedLock l(clip_shm_lock);
            if (clip_shm_ofd_fd == fd) clip_shm_ofd_fd = -1;
            return false;
        }
        return true;
    }
    void unlock_ofd(int fd)
    {
        if (fd >= 0) lock_clip_shm(fd, F_UNLCK);
        tt::SysvScopedLock l(clip_shm_lock);
        if (clip_shm_ofd_fd == fd) clip_shm_ofd_fd = -1;
    }
    __attribute__((always_inline)) ~ClipShmGate() { release(); }
    ClipShmGate(const ClipShmGate &) = delete;
    ClipShmGate &operator=(const ClipShmGate &) = delete;
};
int clip_shm_fd = -1;
int clip_lst_fd = -1;

struct ShmBuf {
    char *data = nullptr;
    size_t size = 0, cap = 0;
    ShmBuf() = default;
    ShmBuf(const ShmBuf &) = delete;
    ShmBuf &operator=(const ShmBuf &) = delete;
    ShmBuf(ShmBuf &&o) noexcept : data(o.data), size(o.size), cap(o.cap) { o.data = nullptr; o.size = o.cap = 0; }
    ShmBuf &operator=(ShmBuf &&o) noexcept
    {
        if (this != &o) {
            free(data);
            data = o.data; size = o.size; cap = o.cap;
            o.data = nullptr; o.size = o.cap = 0;
        }
        return *this;
    }
    ~ShmBuf() { free(data); }
    bool reserve(size_t want)
    {
        if (want <= cap) return true;
        size_t next = cap ? cap : 4096;
        while (next < want) {
            if (next > SIZE_MAX / 2) { next = want; break; }
            next *= 2;
        }
        char *p = (char *)realloc(data, next);
        if (!p) return false;
        data = p; cap = next;
        return true;
    }
    bool resize(size_t n)
    {
        if (!reserve(n)) return false;
        size = n;
        return true;
    }
    bool append(const void *src, size_t n)
    {
        if (n > SIZE_MAX - size || !reserve(size + n)) return false;
        if (n) memcpy(data + size, src, n);
        size += n;
        return true;
    }
};

uint64_t local_owner_id()
{
    static uint64_t id;
    uint64_t v = __atomic_load_n(&id, __ATOMIC_ACQUIRE);
    if (!v) {
        struct timespec ts{};
        clock_gettime(CLOCK_MONOTONIC, &ts);
        uint64_t cand = (((uint64_t)(uint32_t)getpid()) << 32) ^
                        ((uint64_t)(uint32_t)ts.tv_nsec) ^
                        (((uint64_t)(uint32_t)ts.tv_sec) << 20);
        if (!cand) cand = 1;
        uint64_t expected = 0;
        if (__atomic_compare_exchange_n(&id, &expected, cand, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
            v = cand;
        else
            v = expected;
    }
    return v;
}

bool lock_clip_shm(int fd, short type);
/* Persistent pinned fd: tt_session_shm_open holds LOCK_SH for the process's lifetime so
 * sweep_stale_tables() in another prefix cannot unlink our live clipboard SHM. Caller holds ClipShmGate. */
int get_clip_shm_fd(ClipShmGate &sl)
{
    if (clip_shm_fd >= 0) return clip_shm_fd;
    char name[128];
    if (!tt_session_shm_name(name, sizeof name, CLIP_SHM_NAME, nullptr)) return -1;
    int fd = tt_session_shm_open(name);
    if (fd >= 0) {
        struct stat st{};
        if (fstat(fd, &st) != 0 || st.st_uid != getuid() || (st.st_mode & 077)) {
            close(fd);
            return -1;
        }
        clip_shm_fd = fd;
        const bool locked = st.st_size < (off_t)sizeof(ShmClipHdr) && sl.lock_ofd(fd, F_WRLCK);   /* (another process may write its first data) */
        const bool filled = tt_fd_fill(fd, sizeof(ShmClipHdr));
        if (locked) sl.unlock_ofd(fd);
        void *p = filled ? tt::mmap_unflocked(fd, sizeof(ShmClipHdr), PROT_READ) : MAP_FAILED;
        if (p != MAP_FAILED) __atomic_store_n(&clip_shm_page, (const ShmClipHdr *)p, __ATOMIC_RELEASE);
    }
    return clip_shm_fd;
}

int get_clip_lst_fd()
{
    if (clip_lst_fd >= 0) return clip_lst_fd;
    char name[128];
    if (!tt_session_shm_name(name, sizeof name, CLIP_LST_NAME, nullptr)) return -1;
    int fd = tt_session_shm_open(name);
    if (fd >= 0) {
        struct stat st{};
        if (fstat(fd, &st) != 0 || st.st_uid != getuid() || (st.st_mode & 077)) {
            close(fd);
            return -1;
        }
        clip_lst_fd = fd;
    }
    return clip_lst_fd;
}

/* Cross-process read/write lock independent of tt_session_shm_open's lifetime flock(LOCK_SH). */
bool lock_clip_shm(int fd, short type)
{
    struct flock fl{};
    fl.l_type = type;
    fl.l_whence = SEEK_SET;
    fl.l_start = 0;
    fl.l_len = 0;
    int cmd = (type == F_UNLCK) ? F_OFD_SETLK : F_OFD_SETLKW;
    int fallback = (type == F_UNLCK) ? F_SETLK : F_SETLKW;
    for (;;) {
        int r;
        if (type != F_UNLCK) {
            tt_nosuspend_enter(); tt_ns_blocked++; __atomic_signal_fence(__ATOMIC_SEQ_CST); tt_promote_nested_suspend();
            r = fcntl(fd, cmd, &fl);
            int err = errno;
            __atomic_signal_fence(__ATOMIC_SEQ_CST); tt_ns_blocked--; tt_nosuspend_leave();
            errno = err;
        } else {
            r = fcntl(fd, cmd, &fl);
        }
        if (r == 0) return true;
        if (errno == EINTR) continue;
        if (errno == EINVAL && cmd != fallback) { cmd = fallback; continue; }
        return false;
    }
}

bool shm_pid_alive(uint32_t pid)
{
    if (!pid) return false;
    return (pid_t)pid == getpid() || tt_pid_alive((pid_t)pid);
}

void shm_sanitize_hdr(ShmClipHdr &hdr)
{
    if (hdr.open_pid && !shm_pid_alive(hdr.open_pid)) {
        hdr.flags &= ~CLIP_SHM_F_OPEN;
        hdr.open_pid = 0; hdr.open_tid = 0; hdr.open_hwnd = 0;
    }
    if (hdr.render_pid && !shm_pid_alive(hdr.render_pid)) hdr.render_pid = 0;
    if (hdr.owner_pid && !shm_pid_alive(hdr.owner_pid)) {
        hdr.owner_hwnd = 0; hdr.owner_pid = 0;
    }
}

bool shm_kind_valid(uint32_t fmt, uint32_t kind)
{
    if (!fmt || fmt == CF_DSPBITMAP) return false;
    if (kind == SHM_DELAYED || kind == SHM_SYNTH) return true;
    if (fmt == CF_BITMAP) return kind == SHM_BITMAP;
    if (fmt == CF_PALETTE) return kind == SHM_PALETTE;
    if (fmt == CF_METAFILEPICT || fmt == CF_DSPMETAFILEPICT) return kind == SHM_METAFILEPICT;
    if (fmt == CF_ENHMETAFILE || fmt == CF_DSPENHMETAFILE) return kind == SHM_ENHMETAFILE;
    return kind == SHM_HGLOBAL;
}

void advance_local_shm_seq(uint32_t seq, bool sync_clip_seq = false)
{
    if (seq && (!local_shm_seq || (int32_t)(seq - local_shm_seq) > 0))
        local_shm_seq = seq;
    if (sync_clip_seq && seq && (!clip_seq || (int32_t)(seq - clip_seq) > 0))
        clip_seq = seq;
}
void shm_prune_dead_listeners(std::vector<uint32_t> &lst)
{
    size_t w = 0;
    for (size_t i = 0; i < lst.size(); i++) {
        HWND lh = hwnd_from32(lst[i]);
        if (lh && (tt_window_get(lh) || tt_xwin_owner(lh, nullptr)))
            lst[w++] = lst[i];
    }
    lst.resize(w);
}

bool read_all_fd(int fd, void *buf, size_t n)
{
    size_t got = 0;
    while (got < n) {
        ssize_t r = read(fd, (char *)buf + got, n - got);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) return false;
        got += (size_t)r;
    }
    return true;
}

bool write_all_fd(int fd, const void *buf, size_t n)
{
    return tt_write_all_fd(fd, buf, n);
}

/* the file's new contents (locked). It stays as long as its header meanwhile: clip_shm_page of any process */
bool rewrite_clip_shm(int fd, const void *buf, size_t n)
{
    return lseek(fd, 0, SEEK_SET) == 0 && tt_ftruncate_eintr(fd, sizeof(ShmClipHdr)) == 0 && write_all_fd(fd, buf, n);
}

bool shm_read_hdr(ShmClipHdr *out)
{
    *out = {};
    ClipShmGate sl;
    if (!sl.locked()) return false;
    int fd = get_clip_shm_fd(sl);
    if (fd < 0) return false;
    bool ok = false;
    if (sl.lock_ofd(fd, F_RDLCK)) {
        if (tt_pread_all(fd, out, sizeof *out, 0) && out->magic == CLIP_SHM_MAGIC) {
            shm_sanitize_hdr(*out);
            ok = true;
        }
        sl.unlock_ofd(fd);
    }
    return ok;
}

template <class Fn>
bool shm_update_hdr(Fn fn)
{
    ClipShmGate sl;
    if (!sl.locked()) return false;
    int fd = get_clip_shm_fd(sl);
    if (fd < 0) return false;
    bool ok = false;
    if (sl.lock_ofd(fd, F_WRLCK)) {
        ShmClipHdr hdr{};
        bool existed = (lseek(fd, 0, SEEK_SET) == 0 && read_all_fd(fd, &hdr, sizeof hdr) && hdr.magic == CLIP_SHM_MAGIC);
        if (!existed) {
            hdr = {};
            hdr.magic = CLIP_SHM_MAGIC;
            hdr.seq = 1;
            hdr.flags = CLIP_SHM_F_SYNTH;
        } else {
            shm_sanitize_hdr(hdr);
        }
        fn(hdr);
        ok = existed ? lseek(fd, 0, SEEK_SET) == 0 && write_all_fd(fd, &hdr, sizeof hdr) : rewrite_clip_shm(fd, &hdr, sizeof hdr);
        sl.unlock_ofd(fd);
    }
    return ok;
}

bool shm_read_listeners(std::vector<uint32_t> &out)
{
    out.clear();
    ClipShmGate sl;
    if (!sl.locked()) return false;
    int fd = get_clip_lst_fd();
    if (fd < 0) return false;
    bool ok = false;
    if (sl.lock_ofd(fd, F_RDLCK)) {
        struct stat st{};
        ShmLstHdr lh{};
        if (fstat(fd, &st) == 0 && st.st_size >= (off_t)sizeof(lh) &&
            lseek(fd, 0, SEEK_SET) == 0 && read_all_fd(fd, &lh, sizeof lh) && lh.magic == CLIP_LST_MAGIC) {
            uint64_t avail = ((uint64_t)st.st_size - sizeof(lh)) / sizeof(uint32_t);
            uint64_t cnt = std::min<uint64_t>(lh.count, avail);
            if (cnt <= SIZE_MAX / sizeof(uint32_t) && tt::try_vec_grow(out, (size_t)cnt)) {
                out.resize((size_t)cnt);
                if (!cnt || read_all_fd(fd, out.data(), (size_t)cnt * sizeof(uint32_t)))
                    ok = true;
                else
                    out.clear();
            }
        }
        sl.unlock_ofd(fd);
    }
    return ok;
}

template <class Fn>
bool shm_update_listeners(Fn fn)
{
    ClipShmGate sl;
    if (!sl.locked()) return false;
    int fd = get_clip_lst_fd();
    if (fd < 0) return false;
    bool ok = false;
    if (sl.lock_ofd(fd, F_WRLCK)) {
        std::vector<uint32_t> lst;
        struct stat st{};
        ShmLstHdr lh{};
        if (fstat(fd, &st) == 0 && st.st_size >= (off_t)sizeof(lh) &&
            lseek(fd, 0, SEEK_SET) == 0 && read_all_fd(fd, &lh, sizeof lh) && lh.magic == CLIP_LST_MAGIC) {
            uint64_t avail = ((uint64_t)st.st_size - sizeof(lh)) / sizeof(uint32_t);
            uint64_t cnt = std::min<uint64_t>(lh.count, avail);
            if (cnt > SIZE_MAX / sizeof(uint32_t)) {
                sl.unlock_ofd(fd);
                return false;
            }
            if (cnt) {
                if (!tt::try_vec_grow(lst, (size_t)cnt)) {
                    sl.unlock_ofd(fd);
                    return false;
                }
                lst.resize((size_t)cnt);
                if (!read_all_fd(fd, lst.data(), (size_t)cnt * sizeof(uint32_t))) {
                    sl.unlock_ofd(fd);
                    return false;
                }
            }
        }
        fn(lst);
        ShmBuf buf;
        ShmLstHdr nh{ CLIP_LST_MAGIC, (uint32_t)std::min<size_t>(lst.size(), UINT32_MAX) };
        size_t bytes = (size_t)nh.count * sizeof(uint32_t);
        if (buf.append(&nh, sizeof nh) && (!bytes || buf.append(lst.data(), bytes))) {
            ok = lseek(fd, 0, SEEK_SET) == 0 && tt_ftruncate_eintr(fd, 0) == 0 && write_all_fd(fd, buf.data, buf.size);
        }
        sl.unlock_ofd(fd);
    }
    return ok;
}

/* test hook (TitaniaClipTest 0): { thread id, state } twice: that thread stops at the next gap (state 1, at most 10 s) until the
 * test sets 2 */
volatile LONG *clip_test_gaps;
__attribute__((noinline, cold)) void test_gap()
{
    volatile LONG *g = clip_test_gaps;
    for (int i = 0; i < 2; i++, g += 2) {
        if ((DWORD)__atomic_load_n(&g[0], __ATOMIC_ACQUIRE) != cur_tid() || __atomic_load_n(&g[1], __ATOMIC_ACQUIRE)) continue;
        __atomic_store_n(&g[1], 1, __ATOMIC_RELEASE);
        for (int t = 0; t < 10000 && __atomic_load_n(&g[1], __ATOMIC_ACQUIRE) != 2; t++) usleep(1000);
        return;
    }
}
inline void gap() { if (__builtin_expect(clip_test_gaps != nullptr, 0)) test_gap(); }

uint32_t owner_pid_for_hwnd(HWND h)
{
    if (!h) return 0;
    if (h == U32("GetDesktopWindow", HWND (WINAPI *)(void))()) return 0;
    if (tt_window_get(h)) return (uint32_t)getpid();
    pid_t p = tt_xwin_owner(h, nullptr);
    return p > 0 ? (uint32_t)p : 0;
}

bool serialize_one_item(ShmBuf &out, uint32_t &count, UINT fmt, HANDLE data, bool synthesized, bool delayed)
{
    if (count == UINT32_MAX || fmt == CF_DSPBITMAP) return false;
    auto push_item = [&](uint32_t kind, const void *buf, size_t len) -> bool {
        if (len > UINT32_MAX) return false;
        ShmClipItem ih = { (uint32_t)fmt, kind, (uint32_t)len };
        size_t mark = out.size;
        if (!out.append(&ih, sizeof ih) || (len && !out.append(buf, len))) {
            out.size = mark;
            return false;
        }
        count++;
        return true;
    };
    if (synthesized && !data) return push_item(SHM_SYNTH, nullptr, 0);
    if (delayed || !data) return push_item(SHM_DELAYED, nullptr, 0);
    if (fmt == CF_BITMAP) {
        struct BITMAP_ { LONG type, width, height, widthBytes; WORD planes, bpp; void *bits; } bm = {};
        if (!G32("GetObjectW", int (WINAPI *)(HANDLE, int, void *))(data, sizeof bm, &bm) || bm.bits) return false; /* DIB sections are not shared */
        SharedBytes dib = dib_of_bitmap(data);
        return !dib.empty() && push_item(SHM_BITMAP, dib.data(), dib.size());
    } else if (fmt == CF_PALETTE) {
        auto gpe = G32("GetPaletteEntries", UINT (WINAPI *)(HANDLE, UINT, UINT, void *));
        UINT n = gpe ? gpe(data, 0, 0, nullptr) : 0;
        if (n > 0 && n <= 65536) {
            ShmBuf pal;
            if (pal.resize((size_t)n * 4) && gpe(data, 0, n, pal.data) == n)
                return push_item(SHM_PALETTE, pal.data, pal.size);
        }
        return false;
    } else if (fmt == CF_METAFILEPICT || fmt == CF_DSPMETAFILEPICT) {
        void *p = global_lock(data);
        if (p && global_size(data) >= sizeof(METAFILEPICT_)) {
            METAFILEPICT_ mp;
            bool ok = safe_read_guest(&mp, p, sizeof mp);
            global_unlock(data);
            auto gmfb = G32("GetMetaFileBitsEx", UINT (WINAPI *)(HANDLE, UINT, void *));
            UINT n = (ok && mp.hMF && gmfb) ? gmfb(mp.hMF, 0, nullptr) : 0;
            if (n > 0 && (size_t)n <= SIZE_MAX - 12u) {
                ShmBuf buf;
                if (buf.resize(12 + (size_t)n)) {
                    memcpy(buf.data, &mp.mm, 4); memcpy(buf.data + 4, &mp.xExt, 4); memcpy(buf.data + 8, &mp.yExt, 4);
                    if (gmfb(mp.hMF, n, buf.data + 12) == n) return push_item(SHM_METAFILEPICT, buf.data, buf.size);
                }
            }
        } else if (p) {
            global_unlock(data);
        }
        return false;
    } else if (fmt == CF_ENHMETAFILE || fmt == CF_DSPENHMETAFILE) {
        auto gemfb = G32("GetEnhMetaFileBits", UINT (WINAPI *)(HANDLE, UINT, void *));
        UINT n = gemfb ? gemfb(data, 0, nullptr) : 0;
        if (n > 0) {
            ShmBuf bits;
            if (bits.resize(n) && gemfb(data, n, bits.data) == n)
                return push_item(SHM_ENHMETAFILE, bits.data, bits.size);
        }
        return false;
    } else {
        void *p = global_lock(data);
        if (!p) return false;
        size_t n = global_size(data);
        bool ok = false;
        size_t need = 0;
        if (n <= UINT32_MAX && tt::checked_add(out.size, sizeof(ShmClipItem), &need) && tt::checked_add(need, n, &need)) {
            ShmClipItem ih = { (uint32_t)fmt, SHM_HGLOBAL, (uint32_t)n };
            size_t mark = out.size;
            if (out.append(&ih, sizeof ih) && (!n || (out.resize(out.size + n) && safe_read_guest(out.data + mark + sizeof ih, p, n)))) {
                count++;
                ok = true;
            } else {
                out.size = mark;
            }
        }
        global_unlock(data);
        return ok;
    }
}

ShmBuf serialize_clip_shm()
{
    ShmBuf out;
    ShmClipHdr hdr{};
    hdr.magic = CLIP_SHM_MAGIC;
    hdr.seq = clip_seq;
    hdr.flags = (clip_open_tid ? CLIP_SHM_F_OPEN : 0u) | (clip_synth_ready ? CLIP_SHM_F_SYNTH : 0u);
    hdr.owner_id = local_owner_id();
    hdr.owner_hwnd = hwnd32(clip_owner);
    hdr.owner_pid = owner_pid_for_hwnd(clip_owner);
    hdr.open_hwnd = hwnd32(clip_open_wnd);
    hdr.open_pid = clip_open_tid ? (uint32_t)getpid() : 0u;
    hdr.open_tid = clip_open_tid;
    if (!out.append(&hdr, sizeof hdr)) return ShmBuf();
    uint32_t count = 0;
    for (const clip_entry &e : clip) {
        if (e.synthesized && !e.data && e.fmt != CF_LOCALE) {
            serialize_one_item(out, count, e.fmt, nullptr, true, false);
            continue;
        }
        if (e.synthesized && e.fmt != CF_LOCALE) continue;
        if (!e.data && !e.mime.empty()) continue;
        serialize_one_item(out, count, e.fmt, e.data, e.synthesized, !e.data);
    }
    hdr.count = count;
    memcpy(out.data, &hdr, sizeof hdr);
    return out;
}

/* expect >= 0: only over that seq (0: none yet), so a newer copy of another process is never overwritten.
 * seq_mode: 0 = keep payload.seq (or max with cur), 1 = cur + seq_delta (bump), 2 = keep cur unchanged (render). */
uint32_t publish_clip_shm(ShmBuf payload, uint64_t gen, int64_t expect = -1, int seq_mode = 1, uint32_t seq_delta = 1, bool preserve_open = false)
{
    if (payload.size < sizeof(ShmClipHdr)) return 0;
    ClipShmGate sl;
    if (!sl.locked()) return 0;
    if (gen && __atomic_load_n(&local_pub_gen, __ATOMIC_ACQUIRE) != gen) return 0;
    int fd = get_clip_shm_fd(sl);
    if (fd < 0) return 0;
    uint32_t seq = 0;
    if (sl.lock_ofd(fd, F_WRLCK)) {
        ShmClipHdr old{};
        bool had = (lseek(fd, 0, SEEK_SET) == 0 && read_all_fd(fd, &old, sizeof old) && old.magic == CLIP_SHM_MAGIC);
        if (had) shm_sanitize_hdr(old);
        uint32_t cur = had ? old.seq : 0;
        ShmClipHdr hdr{};
        memcpy(&hdr, payload.data, sizeof hdr);
        if (had) {
            hdr.viewer_hwnd = old.viewer_hwnd;
            hdr.render_pid = old.render_pid;
            if (preserve_open) {
                hdr.flags = (hdr.flags & ~CLIP_SHM_F_OPEN) | (old.flags & CLIP_SHM_F_OPEN);
                hdr.open_hwnd = old.open_hwnd;
                hdr.open_pid = old.open_pid;
                hdr.open_tid = old.open_tid;
            }
        }
        if (seq_mode == 1) {
            seq = (cur ? cur : 1) + seq_delta;
            if (!seq) seq = 1;
        } else if (seq_mode == 2) {
            seq = cur ? cur : (hdr.seq ? hdr.seq : 1);
        } else {
            seq = hdr.seq ? hdr.seq : (cur ? cur : 1);
            if (cur && (int32_t)(seq - cur) < 0) {
                seq = cur + 1;
                if (!seq) seq = 1;
            }
        }
        hdr.seq = seq;
        memcpy(payload.data, &hdr, sizeof hdr);
        if ((expect >= 0 && cur != (uint32_t)expect) ||
            !rewrite_clip_shm(fd, payload.data, payload.size))
            seq = 0;
        sl.unlock_ofd(fd);
    }
    return seq;
}

/* Cross-process SetClipboardData (when another process holds clipboard open or triggered WM_RENDERFORMAT):
 * merges one item directly into SHM under F_WRLCK. */
bool shm_merge_item(UINT fmt, HANDLE h, bool bump_seq, uint32_t *out_seq)
{
    ShmBuf item_buf;
    uint32_t one = 0;
    if (!serialize_one_item(item_buf, one, fmt, h, false, !h) || one != 1) return false;
    ClipShmGate sl;
    if (!sl.locked()) return false;
    int fd = get_clip_shm_fd(sl);
    if (fd < 0) return false;
    bool ok = false;
    if (sl.lock_ofd(fd, F_WRLCK)) {
        ShmClipHdr hdr{};
        ShmBuf old_data;
        struct stat st{};
        if (fstat(fd, &st) == 0 && st.st_size >= (off_t)sizeof(hdr) && (uint64_t)st.st_size - sizeof(hdr) <= SIZE_MAX &&
            lseek(fd, 0, SEEK_SET) == 0 && read_all_fd(fd, &hdr, sizeof hdr) && hdr.magic == CLIP_SHM_MAGIC) {
            shm_sanitize_hdr(hdr);
            size_t rem = (size_t)st.st_size - sizeof hdr;
            if (!rem || (old_data.resize(rem) && read_all_fd(fd, old_data.data, rem))) {
                ShmBuf out;
                ShmClipHdr nh = hdr;
                nh.owner_id = local_owner_id();
                if (bump_seq) { nh.seq = (nh.seq ? nh.seq : 1) + 1; if (!nh.seq) nh.seq = 1; }
                uint32_t ncnt = 0;
                if (out.append(&nh, sizeof nh)) {
                    size_t off = 0;
                    bool replaced = false;
                    for (uint32_t i = 0; i < hdr.count; i++) {
                        if (sizeof(ShmClipItem) > old_data.size - off) break;
                        ShmClipItem it;
                        memcpy(&it, old_data.data + off, sizeof it);
                        off += sizeof it;
                        if (it.len > old_data.size - off) break;
                        const char *p = old_data.data + off;
                        off += (size_t)it.len;
                        if (it.fmt == fmt && !replaced) {
                            if (out.append(item_buf.data, item_buf.size)) ncnt++;
                            replaced = true;
                        } else if (it.fmt == fmt || (it.kind == SHM_SYNTH &&
                                   ((is_text(fmt) && (is_text(it.fmt) || it.fmt == CF_LOCALE)) ||
                                    (is_image(fmt) && is_image(it.fmt)) ||
                                    (is_metafile_fmt(fmt) && is_metafile_fmt(it.fmt))))) {
                            /* drop superseded duplicate/synth slot */
                        } else {
                            if (out.append(&it, sizeof it) && (!it.len || out.append(p, (size_t)it.len))) ncnt++;
                        }
                    }
                    if (!replaced && out.append(item_buf.data, item_buf.size)) ncnt++;
                    nh.count = ncnt;
                    memcpy(out.data, &nh, sizeof nh);
                    if (rewrite_clip_shm(fd, out.data, out.size)) {
                        if (out_seq) *out_seq = nh.seq;
                        ok = true;
                    }
                }
            }
        }
        sl.unlock_ofd(fd);
    }
    return ok;
}

uint32_t peek_shm_seq()
{
    ShmClipHdr hdr{};
    return shm_read_hdr(&hdr) ? hdr.seq : 0;
}

/* Called with clip_lock held; temporarily releases clip_lock during /dev/shm I/O and GDI conversions. */
void sync_shm_clip(bool allow_open = false, bool force_reload = false)
{
    uint32_t cur_seq = local_shm_seq;
    const ShmClipHdr *page = __atomic_load_n(&clip_shm_page, __ATOMIC_ACQUIRE);
    if (page && !force_reload && __atomic_load_n(&page->seq, __ATOMIC_ACQUIRE) == cur_seq) return;   /* programs poll the clipboard */
    pthread_mutex_unlock(&clip_lock);
    ShmBuf data;
    ShmClipHdr hdr{};
    bool newer = false, self_pub = false;
    {
        ClipShmGate sl;
        int fd = sl.locked() ? get_clip_shm_fd(sl) : -1;
        if (fd >= 0 && sl.lock_ofd(fd, F_RDLCK)) {
            struct stat st{};
            if (fstat(fd, &st) == 0 && st.st_size >= (off_t)sizeof(hdr) && (uint64_t)st.st_size - sizeof(hdr) <= SIZE_MAX &&
                tt_pread_all(fd, &hdr, sizeof hdr, 0) &&
                hdr.magic == CLIP_SHM_MAGIC && hdr.seq != 0) {
                shm_sanitize_hdr(hdr);
                bool seq_diff = hdr.seq != cur_seq;
                if (hdr.owner_id == local_owner_id() && !force_reload) {
                    if (seq_diff) self_pub = true;
                } else if (seq_diff || force_reload) {
                    size_t rem = (size_t)st.st_size - sizeof hdr;
                    if (!rem || (data.resize(rem) && tt_pread_all(fd, data.data, rem, sizeof hdr))) newer = true;
                }
            }
            sl.unlock_ofd(fd);
        }
    }
    if (self_pub) {
        pthread_mutex_lock(&clip_lock);
        advance_local_shm_seq(hdr.seq);
        if (hdr.seq > clip_seq) clip_seq = hdr.seq;
        return;
    }
    if (!newer) {
        pthread_mutex_lock(&clip_lock);
        return;
    }
    std::vector<clip_entry> imported;
    size_t off = 0;
    int64_t bridged_ns = 0;
    bool had_synth_slot = false;
    for (uint32_t i = 0; i < hdr.count; i++) {
        if (sizeof(ShmClipItem) > data.size - off) break;
        ShmClipItem it;
        memcpy(&it, data.data + off, sizeof it);
        off += sizeof it;
        if (it.len > data.size - off) break;
        const char *p = data.data + off;
        off += (size_t)it.len;
        if (!it.fmt && it.kind == SHM_BRIDGED && it.len == sizeof bridged_ns) memcpy(&bridged_ns, p, sizeof bridged_ns);
        if (!shm_kind_valid(it.fmt, it.kind)) continue;
        if (it.kind == SHM_DELAYED) {
            if (tt::try_vec_grow(imported, imported.size() + 1u))
                imported.push_back({ (UINT)it.fmt, nullptr, false, false, std::string() });
            continue;
        }
        if (it.kind == SHM_SYNTH) {
            had_synth_slot = true;
            if (tt::try_vec_grow(imported, imported.size() + 1u))
                imported.push_back({ (UINT)it.fmt, nullptr, true, false, std::string() });
            continue;
        }
        HANDLE h = nullptr;
        if (it.kind == SHM_HGLOBAL) {
            h = global_from_fixed(p, (size_t)it.len);
        } else if (it.kind == SHM_BITMAP) {
            h = bitmap_of_dib(p, (size_t)it.len);
        } else if (it.kind == SHM_PALETTE && it.len >= 4 && it.len <= 65536u * 4u && (it.len % 4) == 0) {
            UINT n = (UINT)(it.len / 4);
            WORD ver = 0x0300, cnt = (WORD)std::min<UINT>(n, 0xFFFF);
            ShmBuf lp;
            if (lp.resize(4 + (size_t)cnt * 4)) {
                memcpy(lp.data, &ver, 2); memcpy(lp.data + 2, &cnt, 2);
                memcpy(lp.data + 4, p, (size_t)cnt * 4);
                h = G32("CreatePalette", HANDLE (WINAPI *)(const void *))(lp.data);
            }
        } else if (it.kind == SHM_METAFILEPICT && it.len > 12 && it.len - 12 <= UINT32_MAX) {
            auto smfb = G32("SetMetaFileBitsEx", HANDLE (WINAPI *)(UINT, const void *));
            HANDLE hmf = smfb ? smfb((UINT)(it.len - 12), p + 12) : nullptr;
            if (hmf) {
                METAFILEPICT_ mp{};
                memcpy(&mp.mm, p, 4); memcpy(&mp.xExt, p + 4, 4); memcpy(&mp.yExt, p + 8, 4);
                mp.hMF = hmf;
                h = global_from_fixed(&mp, sizeof mp);
                if (!h) G32("DeleteMetaFile", BOOL (WINAPI *)(HANDLE))(hmf);
            }
        } else if (it.kind == SHM_ENHMETAFILE && it.len > 0 && it.len <= UINT32_MAX) {
            auto semfb = G32("SetEnhMetaFileBits", HANDLE (WINAPI *)(UINT, const void *));
            if (semfb) h = semfb((UINT)it.len, p);
        }
        if (h) {
            if (tt::try_vec_grow(imported, imported.size() + 1u)) {
                imported.push_back({ (UINT)it.fmt, h, false, false, std::string() });
                pin_gdi_clip(imported.back());
            } else {
                clip_entry drop{ (UINT)it.fmt, h, false, false, std::string() };
                free_entry(drop);
            }
        }
    }
    pthread_mutex_lock(&clip_lock);
    if (foreign_pending || (!force_reload && local_shm_seq && (int32_t)(hdr.seq - local_shm_seq) <= 0) ||
        (bridged_ns && foreign_ns >= bridged_ns)) {   /* a mirror of a selection no newer than the one we got ourselves */
        for (clip_entry &e : imported) free_entry(e);
        if (!foreign_pending) advance_local_shm_seq(hdr.seq);
        return;
    }
    if (allow_open && clip_open_tid) {
        if (!force_reload && hdr.open_pid != (uint32_t)getpid()) {
            for (clip_entry &e : imported) free_entry(e);
            return;
        }
        /* Defer-free all replaced HGLOBAL handles (both fixed and moveable) while clipboard is open
         * so handles previously returned by GetClipboardData stay valid until EmptyClipboard/CloseClipboard. */
        size_t need_defer = 0;
        for (const clip_entry &e : clip) {
            if (e.data && !is_gdi_fmt(e.fmt) && e.fmt != CF_METAFILEPICT && e.fmt != CF_DSPMETAFILEPICT)
                need_defer++;
        }
        size_t want_defer = 0;
        if (need_defer && (!tt::checked_add(clip_deferred_free.size(), need_defer, &want_defer) ||
                           !tt::try_vec_grow(clip_deferred_free, want_defer))) {
            for (clip_entry &e : imported) free_entry(e);
            return;
        }
        for (clip_entry &e : clip) {
            if (e.data && !is_gdi_fmt(e.fmt) && e.fmt != CF_METAFILEPICT && e.fmt != CF_DSPMETAFILEPICT) {
                clip_deferred_free.push_back(e.data);
                e.data = nullptr;
                continue;
            }
            free_entry(e);
        }
    } else {
        for (clip_entry &e : clip) free_entry(e);
        flush_deferred_free();
    }
    clip = std::move(imported);
    HWND new_owner = hwnd_from32(hdr.owner_hwnd);
    tt_window *ow = new_owner ? tt_window_get(new_owner) : nullptr;
    set_clip_owner_locked(new_owner, ow ? ow->thread : nullptr);
    clip_synth_ready = (hdr.flags & CLIP_SHM_F_SYNTH) != 0;
    local_shm_seq = hdr.seq;
    clip_seq = hdr.seq;
    applied_foreign_id = 0;
    applied_foreign_mimes.clear();
    clear_foreign_cache_locked();
    if (clip_synth_ready && !had_synth_slot) add_synth_slots();
}

/* The bridge: processes without a Wayland window (CEF/CoherentUI hosts, headless workers) never get the
 * selection, only /dev/shm. A foreign selection's text is mirrored there by a worker thread (never the event
 * thread: the read waits on the other client, bounded by a short timeout), as an SHM_BRIDGED snapshot that
 * never takes the Wayland selection (sync_shm_clip only imports). Anything else (no text, a password, another
 * Titania process's copy, which it published itself) withdraws our earlier mirror if it is still the current
 * one. Text only: images and other formats stay lazy. */
bool bridge_want, bridge_running;
DWORD bridged_clip_seq, foreign_clip_seq;   /* last mirrored generation; last foreign offer generation */
/* Cached raw foreign selection bytes + in-flight dedup per (foreign_offer_id, mime) to eliminate
 * duplicate/concurrent wl_data_offer_receive between bridge_worker / check_resend and GetClipboardData. */
struct foreign_cache_entry {
    uint64_t offer_id = 0;
    std::string mime;
    SharedBytes data;   /* fallible refcounted buffer; valid even when size == 0 */
    bool valid = false;
};
foreign_cache_entry foreign_cache;
pthread_mutex_t foreign_read_lock = PTHREAD_MUTEX_INITIALIZER;
pthread_cond_t foreign_read_cv = PTHREAD_COND_INITIALIZER;
bool foreign_read_active;
uint64_t foreign_read_id, foreign_read_token, foreign_read_next_tok;
std::string foreign_read_mime;
pid_t foreign_read_tid;
void (*clip_test_apply_gap_fn)(void);
bool (*clip_test_decide_fn)(uint32_t gen, bool take_foreign);
int64_t clip_mono_ns()
{
    struct timespec ts{};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000000000LL + ts.tv_nsec;
}
void clear_foreign_cache_locked()
{
    foreign_cache.valid = false;
    foreign_cache.offer_id = 0;
    foreign_cache.mime.clear();
    foreign_cache.data.reset();
}
/* clip_lock held; lock order: clip_lock -> foreign_read_lock (leaf lock) */
uint64_t begin_foreign_read_locked(uint64_t offer_id, const std::string &mime, pid_t tid = 0)
{
    tt::SysvScopedLock fl(foreign_read_lock);
    uint64_t tok = ++foreign_read_next_tok;
    foreign_read_id = offer_id;
    foreign_read_token = tok;
    foreign_read_mime = mime;
    __atomic_store_n(&foreign_read_tid, tid, __ATOMIC_RELEASE);
    __atomic_store_n(&foreign_read_active, true, __ATOMIC_RELEASE);
    return tok;
}
void end_foreign_read_locked(uint64_t tok)
{
    tt::SysvScopedLock fl(foreign_read_lock);
    if (foreign_read_active && foreign_read_token == tok) {
        __atomic_store_n(&foreign_read_active, false, __ATOMIC_RELEASE);
        foreign_read_id = 0;
        foreign_read_token = 0;
        foreign_read_mime.clear();
        __atomic_store_n(&foreign_read_tid, (pid_t)0, __ATOMIC_RELEASE);
        pthread_cond_broadcast(&foreign_read_cv);
    }
}
void wait_foreign_read_locked(uint64_t offer_id, const std::string &mime, int max_ms)
{
    int64_t deadline = clip_mono_ns() + (int64_t)max_ms * 1000000LL;
    for (;;) {
        bool busy = false;
        {
            tt::SysvScopedLock fl(foreign_read_lock);
            busy = foreign_read_active && foreign_read_id == offer_id &&
                   (mime.empty() || foreign_read_mime == mime);
        }
        if (!busy || tt_process_only_exiter()) return;
        pthread_mutex_unlock(&clip_lock);
        bool keep = true;
        {
            tt::SysvScopedLock fl(foreign_read_lock);
            while (foreign_read_active && foreign_read_id == offer_id &&
                   (mime.empty() || foreign_read_mime == mime) && !tt_process_only_exiter()) {
                if (foreign_read_tid && tt_thread_tid_stopped(foreign_read_tid, false)) {
                    __atomic_store_n(&foreign_read_active, false, __ATOMIC_RELEASE);
                    foreign_read_id = 0;
                    foreign_read_mime.clear();
                    __atomic_store_n(&foreign_read_tid, (pid_t)0, __ATOMIC_RELEASE);
                    pthread_cond_broadcast(&foreign_read_cv);
                    break;
                }
                if (!tt_cond_wait_look(&foreign_read_cv, &foreign_read_lock, deadline)) {
                    keep = false;
                    break;
                }
            }
        }
        pthread_mutex_lock(&clip_lock);
        if (!keep) return;
    }
}
bool read_ranked_text(const std::vector<std::string> &tries, tt::TryBuf &out, std::string &used_mime, int total_ms, size_t cap)
{
    out = tt::TryBuf();
    used_mime.clear();
    if (tries.empty()) return false;
    if (tries.size() == 1) {
        if (!tt_wl_clip_read(tries[0].c_str(), out, total_ms, cap)) return false;
        used_mime = tries[0];
        return true;
    }
    int64_t end = clip_mono_ns() + (int64_t)total_ms * 1000000LL;
    bool have_empty = false;
    std::string empty_mime;
    for (size_t i = 0; i < tries.size(); i++) {
        int64_t rem = (end - clip_mono_ns() + 999999LL) / 1000000LL;
        if (rem <= 0) break;
        int step = (int)std::max<int64_t>(1, rem / (int64_t)(tries.size() - i));
        tt::TryBuf b;
        if (!tt_wl_clip_read(tries[i].c_str(), b, step, cap)) continue;
        if (b.size() > 0) {
            out = std::move(b);
            used_mime = tries[i];
            return true;
        }
        if (!have_empty) { have_empty = true; empty_mime = tries[i]; }
    }
    if (have_empty) {
        out = tt::TryBuf();
        used_mime = std::move(empty_mime);
        return true;
    }
    return false;
}
bool decide_pending_call(uint32_t gen, bool take_foreign)
{
    if (__builtin_expect(clip_test_decide_fn != nullptr, 0)) return clip_test_decide_fn(gen, take_foreign);
    return tt_wl_clip_decide_pending(gen, take_foreign);
}
bool has_password_hint(const std::vector<std::string> &mimes)
{
    for (const std::string &m : mimes) if (m == "x-kde-passwordManagerHint") return true;
    return false;
}
uint32_t bridged_shm_seq;         /* its SHM seq while it may still be current, else 0 */
DWORD bridge_s0_for; uint32_t bridge_s0;           /* the SHM seq when the bridge first saw that generation */
std::string bridge_text; DWORD bridge_text_seq;   /* CF_UNICODETEXT GetClipboardData already read */
/* The compositor sends the selection again with every keyboard focus. One with the MIME types of the foreign selection
 * we have waits for the bridge to compare its text (resend_*): the same text is no change, so a copy made since in a
 * window-less Titania process (/dev/shm only: BDO's CoherentUI_Host) is neither replaced here nor overwritten by the
 * mirror. foreign_text_hash: that selection's text as read (0: not read, or a copy of ours since). */
size_t foreign_text_hash, queued_foreign_hash, resend_want_hash;
bool resend_pending, resend_active;
unsigned resend_gen;
uint32_t resend_pending_gen;
DWORD resend_failed_seq;
std::vector<std::string> resend_mimes;
pthread_mutex_t resend_wait_lock = PTHREAD_MUTEX_INITIALIZER;
pthread_cond_t resend_cv = PTHREAD_COND_INITIALIZER;
size_t text_hash(const char *data, size_t len)
{
    size_t h = std::hash<std::string_view>()(std::string_view(data ? data : "", len));
    return h ? h : 1;
}
/* clip_lock held; lock order: clip_lock -> resend_wait_lock */
void set_resend_locked(bool on)
{
    resend_pending = on;
    tt::SysvScopedLock rl(resend_wait_lock);
    resend_active = on;
    if (!on) pthread_cond_broadcast(&resend_cv);
}
/* clip_lock held: block callers until check_resend decides, so GetClipboardData / IsClipboardFormatAvailable
 * never see stale cached data while a same-MIME offer (e.g. a new copy or a slow peer) is being checked */
void wait_resend_locked()
{
    while (resend_pending && !tt_process_only_exiter()) {
        pthread_mutex_unlock(&clip_lock);
        {
            tt::SysvScopedLock rl(resend_wait_lock);
            while (resend_active && !tt_process_only_exiter())
                tt_cond_wait_look(&resend_cv, &resend_wait_lock);
        }
        pthread_mutex_lock(&clip_lock);
    }
}
HWND offer_locked(const std::vector<std::string> &mimes, bool *remote_defer = nullptr);
void offer_told(HWND old, bool remote_defer = false);
void notify_listeners(bool local_on = true, bool remote_on = true);
/* bridge worker. shortcut: the same text copied again elsewhere while we had no focus is taken for the resend (no
 * wl_data_device event tells them apart); ext-data-control would, where the compositor offers it. */
void check_resend()
{
    std::vector<std::string> mimes;
    std::vector<std::string> tries;
    std::string got_mime;
    tt::TryBuf b;
    unsigned gen;
    uint32_t pgen;
    size_t want;
    {
        tt::SysvScopedLock l(clip_lock);
        if (!resend_pending) return;
        mimes = resend_mimes; gen = resend_gen; pgen = resend_pending_gen; want = resend_want_hash;
    }
    tries = ranked_text_mimes(mimes);
    bool read_ok = read_ranked_text(tries, b, got_mime, 1000, (size_t)4 << 20);
    size_t got_hash = read_ok ? text_hash(b.data(), b.size()) : 0;
    bool same = read_ok && got_hash == want;
    std::string imported_u16 = (read_ok && !same) ? import_u16_text(b.data(), b.size()) : std::string();
    SharedBytes cache_sb = (read_ok && !same && !has_password_hint(mimes)) ? SharedBytes::copy_of(b.data(), b.size()) : SharedBytes();
    bool acted = pgen ? decide_pending_call(pgen, !same) : true;
    HWND old = nullptr;
    bool tell = false, remote_defer = false;
    {
        tt::SysvScopedLock l(clip_lock);
        if (!resend_pending || resend_gen != gen) return;   /* a newer selection event or local set decides */
        if (!same && acted) {
            queued_foreign_hash = 0;
            old = offer_locked(mimes, &remote_defer);   /* new (or unreadable): someone else's selection after all */
            if (read_ok) {
                foreign_text_hash = got_hash;
                bridge_text = std::move(imported_u16);
                bridge_text_seq = clip_seq;
                if (cache_sb.r) foreign_cache = { foreign_offer_id, got_mime, std::move(cache_sb), true };
            } else {
                resend_failed_seq = clip_seq;
            }
            tell = true;
        }
        set_resend_locked(false);
    }
    if (tell) offer_told(old, remote_defer);
}
ShmBuf bridge_blob(int64_t ns, const std::string *text)
{
    const bool has_text = text && text->size() <= UINT32_MAX;
    ShmBuf out;
    ShmClipHdr hdr{};
    hdr.magic = CLIP_SHM_MAGIC;
    hdr.count = has_text ? 2u : 1u;
    hdr.flags = CLIP_SHM_F_SYNTH;
    hdr.owner_id = local_owner_id();
    ShmClipItem meta = { 0, SHM_BRIDGED, sizeof ns };
    if (!out.append(&hdr, sizeof hdr) || !out.append(&meta, sizeof meta) || !out.append(&ns, sizeof ns)) return ShmBuf();
    if (has_text) {
        ShmClipItem it = { CF_UNICODETEXT, SHM_HGLOBAL, (uint32_t)text->size() };
        if (!out.append(&it, sizeof it) || !out.append(text->data(), text->size())) return ShmBuf();
    }
    return out;
}
/* no TEB: host calls only (no atoms, no HGLOBALs) */
void *bridge_worker(void *)
{
    for (;;) {
        check_resend();
        DWORD seq;
        uint64_t offer_id = 0;
        int64_t ns;
        uint32_t mine, s0 = 0;
        bool have_s0, skip_read = false;
        uint64_t read_tok = 0;
        std::vector<std::string> tries;
        std::string text;
        SharedBytes cached_raw;
        bool have_cached = false;
        bool skip_bridge = false;
        {
            tt::SysvScopedLock l(clip_lock);
            if (resend_pending) continue;
            if (!bridge_want) { bridge_running = false; return nullptr; }
            bridge_want = false;
            std::string given = std::move(bridge_text);
            bridge_text.clear();
            if (bridged_clip_seq == clip_seq || foreign_clip_seq != clip_seq) continue;
            seq = clip_seq; offer_id = foreign_offer_id; ns = foreign_ns; mine = bridged_shm_seq;
            have_s0 = bridge_s0_for == seq; s0 = bridge_s0;
            static const char src[] = "application/x-titania-source;";   /* clip_marker (wayland.cpp) */
            for (const std::string &m : foreign_mimes)
                skip_bridge |= !m.compare(0, sizeof src - 1, src) || m == "x-kde-passwordManagerHint";
            if (!skip_bridge) tries = ranked_text_mimes(foreign_mimes);
            if (!tries.empty() && bridge_text_seq == seq) text = std::move(given);
            if (!tries.empty() && text.empty()) {
                wait_foreign_read_locked(offer_id, std::string(), 5500);
                if (clip_seq != seq || foreign_offer_id != offer_id) continue;
                if (bridge_text_seq == seq && !bridge_text.empty()) {
                    text = std::move(bridge_text);
                    bridge_text.clear();
                } else if (foreign_cache.valid && foreign_cache.offer_id == offer_id &&
                           std::find(tries.begin(), tries.end(), foreign_cache.mime) != tries.end()) {
                    cached_raw = foreign_cache.data;
                    have_cached = true;
                }
            }
            skip_read = text.empty() && !have_cached && resend_failed_seq == seq;
            if (!tries.empty() && text.empty() && !have_cached && !skip_read)
                read_tok = begin_foreign_read_locked(offer_id, tries[0], 0);
        }
        bool retry = false;   /* the read failed: GetClipboardData's may still bring the text */
        size_t read_hash = 0;
        std::string got_mime;
        SharedBytes cache_sb;
        bool cache_ok = false;
        if (!tries.empty()) {
            if (!have_s0) s0 = peek_shm_seq();   /* before the read: a copy anyone makes meanwhile is newer */
            if (have_cached) {
                read_hash = text_hash(cached_raw.data(), cached_raw.size());
                text = import_u16_text(cached_raw.data(), cached_raw.size());
            } else if (text.empty()) {
                tt::TryBuf b;
                if (skip_read) retry = true;
                /* 4 MiB of UTF-8 (at most 16 MiB as CRLF UTF-16): speculative background SHM mirror only (pastes stay uncapped) */
                else if (read_ranked_text(tries, b, got_mime, 1000, (size_t)4 << 20)) {
                    read_hash = text_hash(b.data(), b.size());
                    text = import_u16_text(b.data(), b.size());
                    cache_sb = SharedBytes::copy_of(b.data(), b.size());
                    cache_ok = (cache_sb.r != nullptr);
                } else retry = true;
            }
            if (text.size() <= 2) text.clear();
        }
        if (read_tok) {
            tt::SysvScopedLock l(clip_lock);
            if (cache_ok && foreign_offer_id == offer_id)
                foreign_cache = { offer_id, got_mime, std::move(cache_sb), true };
            end_foreign_read_locked(read_tok);
        }
        uint32_t pub = 0;
        if (!text.empty() || mine) {
            uint64_t gen;
            {
                tt::SysvScopedLock l(clip_lock);
                if (clip_seq != seq) continue;   /* a newer selection (bridge_want again) or a copy of ours */
                gen = __atomic_load_n(&local_pub_gen, __ATOMIC_ACQUIRE);
            }
            /* text: over what was there at the selection; withdrawal: only our mirror */
            pub = publish_clip_shm(bridge_blob(ns, text.empty() ? nullptr : &text), gen, text.empty() ? mine : s0, 1, 1, true);
        }
        bool notify_remote = false;
        {
            tt::SysvScopedLock l(clip_lock);
            if (pub) advance_local_shm_seq(pub);
            bridged_shm_seq = text.empty() ? 0 : pub;   /* a withdrawal, or a write of someone else's: no mirror left */
            if (clip_seq != seq) continue;
            if (read_hash) foreign_text_hash = read_hash;
            if (!retry) bridged_clip_seq = seq;
            if (!tries.empty()) { bridge_s0_for = seq; bridge_s0 = pub ? pub : s0; }   /* our withdrawal is no newer copy */
            notify_remote = (pub != 0) || (!skip_bridge && !tries.empty());
        }
        if (notify_remote) notify_listeners(false, true);
    }
}
/* clip_lock held: (re)run the bridge for the current selection */
void bridge_kick_locked()
{
    bridge_want = true;
    if (bridge_running) return;
    pthread_t t; pthread_attr_t a; pthread_attr_init(&a); pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED);
    bridge_running = !pthread_create(&t, &a, bridge_worker, nullptr);
    pthread_attr_destroy(&a);
}

/* someone else's selection replaces ours (event thread -> the next clipboard call) */
void apply_foreign()
{
    if (clip_open_tid) return;
    wait_resend_locked();
    if (clip_open_tid) return;
    if (!foreign_pending) { sync_shm_clip(); return; }
    while (foreign_pending && !clip_open_tid) {
        foreign_pending = false;
        applied_foreign_id = foreign_offer_id;
        applied_foreign_mimes = foreign_mimes;
        for (clip_entry &e : clip) free_entry(e);
        clip.clear();
        set_clip_owner_locked(nullptr, nullptr);
        for (auto &f : foreign_formats(applied_foreign_mimes, false)) clip.push_back({ f.first, nullptr, false, false, f.second });
        add_synth_slots();
        pthread_mutex_unlock(&clip_lock);
        if (__builtin_expect(clip_test_apply_gap_fn != nullptr, 0)) clip_test_apply_gap_fn();
        uint32_t shm_seq = peek_shm_seq();
        pthread_mutex_lock(&clip_lock);
        advance_local_shm_seq(shm_seq);
        if (!clip_open_tid) wait_resend_locked();
    }
}

/* convert UTF-8 host text (LF -> CRLF) directly into an HGLOBAL without throwing STL copies */
HANDLE import_text_to_hglobal(UINT fmt, const char *data, size_t len, bool *oom, bool fixed = false)
{
    if (oom) *oom = false;
    if (!data) len = 0;
    const char *nul = len ? (const char *)memchr(data, 0, len) : nullptr;
    if (nul) len = (size_t)(nul - data);
    if (len > (size_t)INT_MAX) { if (oom) *oom = true; return nullptr; }
    size_t bare_lf = 0;
    for (size_t i = 0; i < len; i++) {
        if (data[i] == '\n' && (i == 0 || data[i - 1] != '\r')) bare_lf++;
    }
    int base_u16 = len ? tt_utf8_to_utf16(data, (int)len, nullptr, 0) : 0;
    if (base_u16 < 0) return nullptr;
    size_t u16_len = 0;
    if (__builtin_add_overflow((size_t)base_u16, bare_lf, &u16_len) || u16_len > (size_t)INT_MAX - 1) {
        if (oom) *oom = true;
        return nullptr;
    }
    auto fill_u16 = [&](WCHAR *dst) {
        size_t out = 0, p = 0;
        while (p < len) {
            const char *nl = (const char *)memchr(data + p, '\n', len - p);
            size_t seg = nl ? (size_t)(nl - (data + p)) : (len - p);
            if (seg) {
                int w = tt_utf8_to_utf16(data + p, (int)seg, dst + out, (int)(u16_len - out));
                if (w > 0) out += (size_t)w;
            }
            if (nl) {
                if (nl == data || nl[-1] != '\r') dst[out++] = u'\r';
                dst[out++] = u'\n';
                p = (size_t)(nl - data) + 1;
            } else break;
        }
        dst[out] = 0;
        return out;
    };
    if (fmt == CF_UNICODETEXT) {
        size_t bytes = 0;
        if (__builtin_mul_overflow(u16_len + 1, sizeof(WCHAR), &bytes)) { if (oom) *oom = true; return nullptr; }
        HANDLE g = global_alloc_as(bytes, fixed);
        void *d = g ? global_lock(g) : nullptr;
        if (!d || global_size(g) < bytes) {
            if (d) global_unlock(g);
            global_free(g);
            if (oom) *oom = true;
            return nullptr;
        }
        fill_u16((WCHAR *)d);
        global_unlock(g);
        return g;
    }
    size_t wbytes = 0;
    if (__builtin_mul_overflow(u16_len + 1, sizeof(WCHAR), &wbytes)) { if (oom) *oom = true; return nullptr; }
    WCHAR *wtmp = (WCHAR *)malloc(wbytes);
    if (!wtmp) { if (oom) *oom = true; return nullptr; }
    size_t wout = fill_u16(wtmp);
    auto w2m = K32("WideCharToMultiByte", int (WINAPI *)(UINT, DWORD, const WCHAR *, int, char *, int, const char *, BOOL *));
    int abody = wout ? w2m(text_cp(fmt), 0, wtmp, (int)wout, nullptr, 0, nullptr, nullptr) : 0;
    if (wout && abody <= 0) { free(wtmp); return nullptr; }
    HANDLE g = global_alloc_as((size_t)abody + 1, fixed);
    void *d = g ? global_lock(g) : nullptr;
    if (!d || global_size(g) < (size_t)abody + 1) {
        if (d) global_unlock(g);
        global_free(g);
        free(wtmp);
        if (oom) *oom = true;
        return nullptr;
    }
    if (abody) w2m(text_cp(fmt), 0, wtmp, (int)wout, (char *)d, abody, nullptr, nullptr);
    ((char *)d)[abody] = 0;
    global_unlock(g);
    free(wtmp);
    return g;
}

/* convert raw MIME bytes directly into an HGLOBAL without throwing STL copies on large payloads */
HANDLE import_to_hglobal(UINT fmt, const std::string &mime, const char *data, size_t len, bool *oom, bool allow_empty, bool fixed = false)
{
    if (oom) *oom = false;
    if (!data) len = 0;
    if (is_text(fmt)) return import_text_to_hglobal(fmt, data, len, oom, fixed);
    if (fmt == CF_DIB) {
        if (mime == "image/png") {
            SharedBytes sb = dib_from_png_try(data, len);
            HANDLE g = sb.empty() ? nullptr : global_from_as(sb.data(), sb.size(), fixed);
            if (!sb.empty() && !g && oom) *oom = true;
            return g;
        }
        if (len <= 14 || data[0] != 'B' || data[1] != 'M') return nullptr;
        HANDLE g = global_from_as(data + 14, len - 14, fixed);
        if (!g && oom) *oom = true;
        return g;
    }
    if (fmt == CF_HDROP) {
        std::string_view sv(data ? data : "", len);
        if (mime == MIME_GNOME_FILES) {
            size_t nl = sv.find('\n');   /* "copy" / "cut", then the URIs */
            if (nl == std::string_view::npos) return nullptr;
            sv.remove_prefix(nl + 1);
        }
        std::string d = hdrop_from_urilist(sv);
        if (d.empty()) return nullptr;
        HANDLE g = global_from_as(d.data(), d.size(), fixed);
        if (!g && oom) *oom = true;
        return g;
    }
    if (fmt == cf_html()) {
        std::string d = html_import(std::string_view(data ? data : "", len));
        if (d.empty() && !allow_empty) return nullptr;
        HANDLE g = global_from_as(d.data(), d.size(), fixed);
        if (!g && oom) *oom = true;
        return g;
    }
    if (fmt == cf_rtf()) {
        const char *nul = len ? (const char *)memchr(data, 0, len) : nullptr;
        size_t n = nul ? (size_t)(nul - data) : len;
        size_t bytes = 0;
        if (__builtin_add_overflow(n, (size_t)1, &bytes)) { if (oom) *oom = true; return nullptr; }
        HANDLE g = global_alloc_as(bytes, fixed);
        void *dst = g ? global_lock(g) : nullptr;
        if (!dst || global_size(g) < bytes) {
            if (dst) global_unlock(g);
            global_free(g);
            if (oom) *oom = true;
            return nullptr;
        }
        if (n) memcpy(dst, data, n);
        ((char *)dst)[n] = 0;
        global_unlock(g);
        return g;
    }
    if (fmt == cf_pde() && (mime == MIME_GNOME_FILES || mime == MIME_KDE_CUT)) {
        bool cut = mime == MIME_KDE_CUT ? (len >= 1 && data[0] == '1') : (len >= 3 && !memcmp(data, "cut", 3));
        DWORD v = cut ? 2 /* DROPEFFECT_MOVE */ : 5 /* DROPEFFECT_COPY | DROPEFFECT_LINK, as Explorer */;
        HANDLE g = global_from_as(&v, 4, fixed);
        if (!g && oom) *oom = true;
        return g;
    }
    if (!len && (!allow_empty || is_image(fmt))) return nullptr;
    HANDLE g = global_from_as(data ? data : "", len, fixed);
    if (!g && oom) *oom = true;
    return g;
}

/* data for a foreign entry: read and converted outside clip_lock so tt-wayland never stalls */
HANDLE render_foreign(UINT fmt, const std::string &mime)
{
    DWORD seq = clip_seq;
    uint64_t offer_id = applied_foreign_id;
    std::vector<std::string> tries = (fmt == CF_UNICODETEXT) ? ranked_text_mimes(applied_foreign_mimes, mime) : std::vector<std::string>{ mime };
    bool pwd_hint = has_password_hint(applied_foreign_mimes);
    SharedBytes cached;
    std::string used_mime;
    bool hit_cache = false;
    uint64_t read_tok = 0;
    if (fmt == CF_UNICODETEXT && offer_id && offer_id == foreign_offer_id) {
        wait_foreign_read_locked(offer_id, std::string(), 1500);
        clip_entry *e0 = clip_open_tid ? find(fmt) : nullptr;
        if (!e0 || e0->mime != mime) return nullptr;
        if (e0->data) return e0->data;
        if (foreign_cache.valid && foreign_cache.offer_id == offer_id &&
            std::find(tries.begin(), tries.end(), foreign_cache.mime) != tries.end()) {
            cached = foreign_cache.data;
            used_mime = foreign_cache.mime;
            hit_cache = true;
        } else if (offer_id == foreign_offer_id) {
            read_tok = begin_foreign_read_locked(offer_id, tries.empty() ? mime : tries[0], tt_current() ? tt_current()->tid : 0);
        }
    }
    pthread_mutex_unlock(&clip_lock);
    tt::TryBuf b;
    bool ok = hit_cache;
    if (!hit_cache) {
        if (fmt == CF_UNICODETEXT) ok = read_ranked_text(tries, b, used_mime, 5000, 0);
        else { ok = tt_wl_clip_read(mime.c_str(), b, 5000); used_mime = mime; }
    }
    const char *raw_p = hit_cache ? cached.data() : b.data();
    size_t raw_n = hit_cache ? cached.size() : b.size();
    std::string d;
    SharedBytes cache_sb;
    HANDLE h = nullptr;
    bool oom = false;
    size_t got_hash = 0;
    if (ok) {
        h = import_to_hglobal(fmt, used_mime, raw_p, raw_n, &oom, true, /*fixed=*/true);
        if (fmt == CF_UNICODETEXT) got_hash = text_hash(raw_p, raw_n);
        if (h && fmt == CF_UNICODETEXT && raw_n <= (4u << 20)) {
            SharedBytes sb = global_bytes_try(h);
            if (!sb.empty()) d.assign(sb.data(), sb.size());
        }
        if (fmt == CF_UNICODETEXT && !hit_cache && read_tok && !pwd_hint && raw_n <= (4u << 20))
            cache_sb = SharedBytes::copy_of(raw_p, raw_n);
    }
    pthread_mutex_lock(&clip_lock);
    if (ok && cache_sb.r && foreign_offer_id == offer_id)
        foreign_cache = { offer_id, used_mime, std::move(cache_sb), true };
    if (read_tok) end_foreign_read_locked(read_tok);
    if (oom) clip_get_oom = true;
    if (!ok || !h) return nullptr;
    /* Keep the open transaction's entries intact even if a newer foreign offer arrived concurrently;
     * only discard if the clipboard closed or the entry was removed/replaced locally. */
    clip_entry *e = clip_open_tid ? find(fmt) : nullptr;
    if (!e || e->mime != mime) {
        global_free(h);
        return nullptr;
    }
    if (fmt == CF_UNICODETEXT && foreign_offer_id == offer_id) foreign_text_hash = got_hash;
    if (e->data) {
        global_free(h);
        return e->data;
    }
    e->data = h;
    if (fmt == CF_UNICODETEXT && !d.empty() && clip_seq == seq && foreign_clip_seq == clip_seq && bridged_clip_seq != clip_seq) {   /* the bridge's own read failed or is still running */
        bridge_text = std::move(d); bridge_text_seq = clip_seq;
        bridge_kick_locked();
    }
    return h;
}

static void render_tid_undo_fn(void *p)
{
    uintptr_t tid = (uintptr_t)p;
    if (!tid) return;
    tt::PlainLock l(clip_lock);
    for (size_t i = clip_render_tids.size(); i-- > 0;)
        if ((uintptr_t)clip_render_tids[i] == tid) { clip_render_tids[i] = clip_render_tids.back(); clip_render_tids.pop_back(); break; }
}
static void render_flag_undo_fn(void *p) { if (p && !tt_unwind_ending) in_render_format.set(false); }
static void rpid_undo_fn(void *p)
{
    uintptr_t v = (uintptr_t)p;
    if (!v) return;
    uint32_t prev = (uint32_t)((v - 1u) & 0xFFFFFFFFu);
    shm_update_hdr([&](ShmClipHdr &hdr) { hdr.render_pid = prev; });
}
struct GetUndos {
    tt::UnwindUndo &tid;
    tt::UnwindUndo &flag;
    tt::UnwindUndo &rpid;
};
/* formats derived from others: text from text, images from images */
HANDLE synthesize(UINT want, GetUndos &gu);
HANDLE get(UINT fmt, GetUndos &gu)
{
    clip_entry *e = find(fmt);
    if (e && e->synthesized && !e->data) return synthesize(fmt, gu);
    if (e) {
        if (!e->data && !e->mime.empty()) {
            std::string mime = e->mime;
            return render_foreign(fmt, mime);
        }
        if (!e->data && clip_owner && !in_render_format.get()) {   /* delayed rendering: drop clip_lock to prevent cross-thread ABBA deadlock */
            HWND owner = clip_owner;
            tt_window *ow = tt_window_get(owner);
            pid_t xpid = ow ? getpid() : tt_xwin_owner(owner, nullptr);
            if (!ow && !xpid) return nullptr;
            DWORD owner_tid = (ow && ow->thread) ? tt_win_id(ow->thread->tid) : (clip_owner_thread ? tt_win_id(clip_owner_thread->tid) : cur_tid());
            bool remote = !ow;
            if (!remote && !tt::try_vec_grow(clip_render_tids, clip_render_tids.size() + 1)) {
                clip_get_oom = true;
                return nullptr;
            }
            if (!remote) {
                clip_render_tids.push_back(owner_tid);
                gu.tid.held((void *)(uintptr_t)owner_tid);
            }
            in_render_format.set(true);
            gu.flag.held((void *)1);
            pthread_mutex_unlock(&clip_lock);
            uint32_t prev_rpid = 0;
            if (remote) {
                shm_update_hdr([&](ShmClipHdr &hdr) { prev_rpid = hdr.render_pid; hdr.render_pid = (uint32_t)xpid; });
                gu.rpid.held((void *)(uintptr_t)(prev_rpid + 1u));
            }
            struct RenderArg { HWND owner; UINT fmt; } ra = { owner, fmt };
            DWORD code = 0;
            tt_seh_guard([](void *a) {
                RenderArg *r = (RenderArg *)a;
                U32("SendMessageW", LRESULT (WINAPI *)(HWND, UINT, WPARAM, LPARAM))(r->owner, 0x0305 /* WM_RENDERFORMAT */, r->fmt, 0);
            }, &ra, nullptr, nullptr, &code);
            gu.rpid.back();
            gu.rpid.held(nullptr);
            if (remote) shm_update_hdr([&](ShmClipHdr &hdr) { hdr.render_pid = prev_rpid; });
            pthread_mutex_lock(&clip_lock);
            gu.flag.held(nullptr);
            in_render_format.set(false);
            gu.tid.held(nullptr);
            if (!remote) {
                for (size_t i = clip_render_tids.size(); i-- > 0;)
                    if (clip_render_tids[i] == owner_tid) { clip_render_tids[i] = clip_render_tids.back(); clip_render_tids.pop_back(); break; }
            }
            if (foreign_pending) return nullptr;
            if (remote) sync_shm_clip(true, true);
            e = find(fmt);
        }
        return e ? e->data : nullptr;
    }
    return synthesize(fmt, gu);
}
HANDLE synthesize(UINT want, GetUndos &gu)
{
    if (!clip_synth_ready && !find(want)) return nullptr;   /* a slot from the last CloseClipboard stays renderable */
    HANDLE out = nullptr;
    if (want == CF_LOCALE) {
        if (!real(CF_UNICODETEXT) && !real(CF_TEXT) && !real(CF_OEMTEXT)) return nullptr;
        HANDLE kl = U32("GetKeyboardLayout", HANDLE (WINAPI *)(DWORD))(0);
        DWORD lcid = (DWORD)((uintptr_t)kl & 0xFFFFu);
        if (!lcid) lcid = 0x0409u;
        out = global_from_fixed(&lcid, sizeof lcid);
    } else if (is_text(want)) {
        UINT order[3] = { CF_UNICODETEXT, CF_TEXT, CF_OEMTEXT };
        auto w2m = K32("WideCharToMultiByte", int (WINAPI *)(UINT, DWORD, const WCHAR *, int, char *, int, const char *, BOOL *));
        auto m2w = K32("MultiByteToWideChar", int (WINAPI *)(UINT, DWORD, const char *, int, WCHAR *, int));
        for (UINT from : order) {
            if (from == want || !real(from)) continue;
            HANDLE src = get(from, gu);
            void *sp = src ? global_lock(src) : nullptr;
            if (!sp) continue;
            size_t sn = global_size(src);
            if (!sn || sn > (size_t)INT_MAX || !tt_mem_readable(sp, sn)) { global_unlock(src); continue; }
            if (from == CF_UNICODETEXT) {
                if (sn < 2) { global_unlock(src); continue; }
                size_t wbody = sn / 2 - 1;
                int abody = wbody ? w2m(text_cp(want), 0, (const WCHAR *)sp, (int)wbody, nullptr, 0, nullptr, nullptr) : 0;
                if (wbody && abody <= 0) { global_unlock(src); continue; }
                size_t bytes = (size_t)abody + 1;
                HANDLE g = tt_GlobalAlloc(0 /* GMEM_FIXED */, bytes);
                if (!g || global_size(g) < bytes) { global_free(g); global_unlock(src); clip_get_oom = true; return nullptr; }
                char *dst = (char *)g;
                if (abody) w2m(text_cp(want), 0, (const WCHAR *)sp, (int)wbody, dst, abody, nullptr, nullptr);
                dst[abody] = 0;
                global_unlock(src);
                out = g;
            } else {
                size_t blen = sn - 1;
                if (want == CF_UNICODETEXT) {
                    int wbody = blen ? m2w(text_cp(from), 0, (const char *)sp, (int)blen, nullptr, 0) : 0;
                    if (blen && wbody <= 0) { global_unlock(src); continue; }
                    size_t bytes = 0;
                    if (__builtin_mul_overflow((size_t)wbody + 1, sizeof(WCHAR), &bytes)) { global_unlock(src); clip_get_oom = true; return nullptr; }
                    HANDLE g = tt_GlobalAlloc(0 /* GMEM_FIXED */, bytes);
                    if (!g || global_size(g) < bytes) { global_free(g); global_unlock(src); clip_get_oom = true; return nullptr; }
                    WCHAR *dst = (WCHAR *)g;
                    if (wbody) m2w(text_cp(from), 0, (const char *)sp, (int)blen, dst, wbody);
                    dst[wbody] = 0;
                    global_unlock(src);
                    out = g;
                } else if (text_cp(from) == text_cp(want)) {
                    size_t bytes = blen + 1;
                    HANDLE g = tt_GlobalAlloc(0 /* GMEM_FIXED */, bytes);
                    if (!g || global_size(g) < bytes) { global_free(g); global_unlock(src); clip_get_oom = true; return nullptr; }
                    if (blen) memcpy(g, sp, blen);
                    ((char *)g)[blen] = 0;
                    global_unlock(src);
                    out = g;
                } else {
                    int wbody = blen ? m2w(text_cp(from), 0, (const char *)sp, (int)blen, nullptr, 0) : 0;
                    if (blen && wbody <= 0) { global_unlock(src); continue; }
                    size_t wbytes = 0;
                    if (wbody && __builtin_mul_overflow((size_t)wbody, sizeof(WCHAR), &wbytes)) { global_unlock(src); clip_get_oom = true; return nullptr; }
                    WCHAR *wtmp = wbody ? (WCHAR *)malloc(wbytes) : nullptr;
                    if (wbody && !wtmp) { global_unlock(src); clip_get_oom = true; return nullptr; }
                    if (wbody) m2w(text_cp(from), 0, (const char *)sp, (int)blen, wtmp, wbody);
                    int abody = wbody ? w2m(text_cp(want), 0, wtmp, wbody, nullptr, 0, nullptr, nullptr) : 0;
                    if (wbody && abody <= 0) { free(wtmp); global_unlock(src); continue; }
                    size_t bytes = (size_t)abody + 1;
                    HANDLE g = tt_GlobalAlloc(0 /* GMEM_FIXED */, bytes);
                    if (!g || global_size(g) < bytes) { global_free(g); free(wtmp); global_unlock(src); clip_get_oom = true; return nullptr; }
                    char *dst = (char *)g;
                    if (abody) w2m(text_cp(want), 0, wtmp, wbody, dst, abody, nullptr, nullptr);
                    dst[abody] = 0;
                    free(wtmp);
                    global_unlock(src);
                    out = g;
                }
            }
            break;
        }
    } else if (is_image(want)) {
        SharedBytes dib;
        bool from_v5 = false;
        if (real(CF_DIB) && want != CF_DIB) dib = global_bytes_try(get(CF_DIB, gu));
        else if (real(CF_DIBV5) && want != CF_DIBV5) { dib = global_bytes_try(get(CF_DIBV5, gu)); from_v5 = true; }
        else if (real(CF_BITMAP) && want != CF_BITMAP) dib = dib_of_bitmap(get(CF_BITMAP, gu));
        if (dib.empty()) return nullptr;
        if (want == CF_BITMAP) out = bitmap_of_dib(dib.data(), dib.size());
        else if (want == CF_DIB) {
            /* Vista+ / Win11 26100: synthesizing CF_DIB from CF_DIBV5 with unspecified bV5CSType==0 fails (clipboard.c:829) */
            if (from_v5 && dib.size() >= 124) {
                DWORD cs = 0;
                memcpy(&cs, dib.data() + 56, 4);
                if (cs == 0) return nullptr;
            }
            out = global_from_fixed(dib.data(), dib.size());
        }
        else {   /* CF_DIBV5: the same pixels behind a BITMAPV5HEADER */
            int w, h; uint32_t *px = nullptr;
            if (!dib_pixels(dib.data(), dib.size(), &w, &h, &px)) return nullptr;
            BYTE v5[124] = {}; DWORD sz = 124; memcpy(v5, &sz, 4); memcpy(v5 + 4, &w, 4); LONG hh = h; memcpy(v5 + 8, &hh, 4);
            WORD planes = 1, bpp = 32; memcpy(v5 + 12, &planes, 2); memcpy(v5 + 14, &bpp, 2);
            DWORD masks[4] = { 0x00FF0000, 0x0000FF00, 0x000000FF, 0xFF000000 }, comp = 3, cs = 0x73524742 /* 'sRGB' */;
            memcpy(v5 + 16, &comp, 4); memcpy(v5 + 40, masks, 16); memcpy(v5 + 56, &cs, 4);
            size_t row_bytes = (size_t)w * 4u, total = 0;
            if (tt::checked_mul(row_bytes, (size_t)h, &total) && tt::checked_add(total, (size_t)124u, &total)) {
                out = tt_GlobalAlloc(0 /* GMEM_FIXED */, total);
                if (out) {
                    char *dst = (char *)out;
                    memcpy(dst, v5, 124);
                    for (int y = 0; y < h; y++) memcpy(dst + 124 + (size_t)(h - 1 - y) * row_bytes, &px[(size_t)y * w], row_bytes);
                }
            }
            free(px);
        }
    } else if (want == CF_METAFILEPICT && real(CF_ENHMETAFILE)) {
        HANDLE hemf = get(CF_ENHMETAFILE, gu);
        if (!hemf) return nullptr;
        auto gwmf = G32("GetWinMetaFileBits", UINT (WINAPI *)(HANDLE, UINT, BYTE *, int, HDC));
        auto smf = G32("SetMetaFileBitsEx", HANDLE (WINAPI *)(UINT, const void *));
        if (!gwmf || !smf) return nullptr;
        HDC dc = U32("GetDC", HDC (WINAPI *)(HWND))(nullptr);
        UINT n = gwmf(hemf, 0, nullptr, 8 /* MM_ANISOTROPIC */, dc);
        if (n > 0) {
            BYTE *bits = (BYTE *)malloc(n);
            if (bits) {
                if (gwmf(hemf, n, bits, 8 /* MM_ANISOTROPIC */, dc) == n) {
                    if (HANDLE hmf = smf(n, bits)) {
                        METAFILEPICT_ mp = { 8 /* MM_ANISOTROPIC */, 0, 0, hmf };
                        BYTE eh[108] = {};
                        auto geh = G32("GetEnhMetaFileHeader", UINT (WINAPI *)(HANDLE, UINT, void *));
                        if (geh && geh(hemf, sizeof eh, eh) >= 40) {
                            RECT frame;
                            memcpy(&frame, eh + 24, sizeof frame);
                            mp.xExt = frame.right - frame.left;
                            mp.yExt = frame.bottom - frame.top;
                        }
                        out = global_from_fixed(&mp, sizeof mp);
                        if (!out) G32("DeleteMetaFile", BOOL (WINAPI *)(HANDLE))(hmf);
                    }
                }
                free(bits);
            }
        }
        U32("ReleaseDC", int (WINAPI *)(HWND, HDC))(nullptr, dc);
    } else if (want == CF_ENHMETAFILE && real(CF_METAFILEPICT)) {
        HANDLE hmfp = get(CF_METAFILEPICT, gu);
        if (!hmfp) return nullptr;
        METAFILEPICT_ mp{};
        bool ok = false;
        if (void *p = global_lock(hmfp)) {
            if (global_size(hmfp) >= sizeof(METAFILEPICT_)) ok = safe_read_guest(&mp, p, sizeof mp);
            global_unlock(hmfp);
        }
        auto gmfb = G32("GetMetaFileBitsEx", UINT (WINAPI *)(HANDLE, UINT, void *));
        auto swmf = G32("SetWinMetaFileBits", HANDLE (WINAPI *)(UINT, const void *, HDC, const void *));
        UINT n = (ok && mp.hMF && gmfb && swmf) ? gmfb(mp.hMF, 0, nullptr) : 0;
        if (n > 0) {
            BYTE *bits = (BYTE *)malloc(n);
            if (bits) {
                if (gmfb(mp.hMF, n, bits) == n) {
                    HDC dc = U32("GetDC", HDC (WINAPI *)(HWND))(nullptr);
                    out = swmf(n, bits, dc, &mp);
                    U32("ReleaseDC", int (WINAPI *)(HWND, HDC))(nullptr, dc);
                }
                free(bits);
            }
        }
    } else return nullptr;
    if (out) {
        if (clip_entry *ex = find(want)) {
            if (ex->data) {
                if (want == CF_BITMAP) G32("DeleteObject", BOOL (WINAPI *)(HANDLE))(out);
                else if (want == CF_ENHMETAFILE) G32("DeleteEnhMetaFile", BOOL (WINAPI *)(HANDLE))(out);
                else if (want == CF_METAFILEPICT) { clip_entry tmp{ want, out, true, false, std::string() }; free_entry(tmp); }
                else global_free(out);
                return ex->data;
            }
            ex->data = out;
            pin_gdi_clip(*ex);
        } else {
            clip.push_back({ want, out, true, false, std::string() });
            pin_gdi_clip(clip.back());
        }
    }
    return out;
}
/* a format of the clipboard owner's own (not synthesized) it can be synthesized from */
bool has_source(UINT fmt)
{
    if (fmt == CF_LOCALE || is_text(fmt)) return real(CF_UNICODETEXT) || real(CF_TEXT) || real(CF_OEMTEXT);
    if (is_metafile_fmt(fmt)) return real(CF_METAFILEPICT) || real(CF_ENHMETAFILE);
    if (is_image(fmt)) return real(CF_DIB) || real(CF_DIBV5) || real(CF_BITMAP);
    return false;
}
bool available(UINT fmt)
{
    if (find(fmt)) return true;
    return clip_synth_ready && has_source(fmt);
}
/* CloseClipboard (or a new foreign selection) appends the synthesizable formats as slots: Windows lists them in that
 * order and keeps them while a later open session adds formats (ULTO + P stays ULTOP). Returns number of slots added. */
int add_synth_slots()
{
    clip_synth_ready = true;
    int added = 0;
    for (UINT s : { (UINT)CF_LOCALE, (UINT)CF_TEXT, (UINT)CF_OEMTEXT, (UINT)CF_UNICODETEXT,
                    (UINT)CF_METAFILEPICT, (UINT)CF_ENHMETAFILE, (UINT)CF_BITMAP, (UINT)CF_DIB, (UINT)CF_DIBV5 }) {
        if (!find(s) && available(s)) {
            HANDLE init_data = nullptr;
            if (s == CF_LOCALE) {
                HANDLE kl = U32("GetKeyboardLayout", HANDLE (WINAPI *)(DWORD))(0);
                DWORD lcid = (DWORD)((uintptr_t)kl & 0xFFFFu);
                if (!lcid) lcid = 0x0409u;
                init_data = global_from_fixed(&lcid, sizeof lcid);
            }
            clip.push_back({ s, init_data, true, false, std::string() });
            added++;
        }
    }
    return added;
}
/* the formats EnumClipboardFormats lists, in clipboard order */
std::vector<UINT> format_list()
{
    std::vector<UINT> f;
    for (clip_entry &e : clip) f.push_back(e.fmt);
    return f;
}

/* ---- exporting our data ---- */
/* the bytes for a MIME type, from a snapshot of the format's data */
struct export_item { std::string mime; UINT fmt; SharedBytes raw; bool delayed; std::string pde; /* gnome-copied-files: cut or copy */ };
std::vector<export_item> exports;   /* the selection we offer, prepared at CloseClipboard */
uint64_t export_gen;
SharedBytes text_out_try(UINT fmt, const char *raw, size_t n)
{
    if (!raw || !n) return SharedBytes();
    const WCHAR *wsrc = nullptr;
    size_t wlen = 0;
    WCHAR *wowned = nullptr;
    if (fmt == CF_UNICODETEXT) {
        wsrc = (const WCHAR *)raw;
        size_t maxw = n / 2;
        while (wlen < maxw && wsrc[wlen]) wlen++;
    } else {
        const char *nul = (const char *)memchr(raw, 0, n);
        size_t alen = nul ? (size_t)(nul - raw) : n;
        if (!alen || alen > (size_t)INT_MAX) return SharedBytes();
        int need = tt_mb_to_utf16(text_cp(fmt), raw, (int)alen, nullptr, 0);
        if (need <= 0) return SharedBytes();
        size_t wb = 0;
        if (__builtin_mul_overflow((size_t)need, sizeof(WCHAR), &wb)) return SharedBytes();
        wowned = (WCHAR *)malloc(wb);
        if (!wowned) return SharedBytes();
        tt_mb_to_utf16(text_cp(fmt), raw, (int)alen, wowned, need);
        wsrc = wowned;
        wlen = (size_t)need;
    }
    /* Pass 1: count UTF-8 bytes stripping \r before \n */
    size_t u8_len = 0;
    size_t p = 0;
    while (p < wlen) {
        size_t start = p;
        while (p < wlen && !(wsrc[p] == u'\r' && p + 1 < wlen && wsrc[p + 1] == u'\n')) p++;
        if (p > start) {
            int seg = tt_utf16_to_utf8(wsrc + start, (int)(p - start), nullptr, 0);
            if (seg > 0) u8_len += (size_t)seg;
        }
        if (p < wlen) p++;   /* skip '\r' before '\n' */
    }
    SharedBytes out = SharedBytes::alloc(u8_len);
    if (!out.r) { free(wowned); return out; }
    size_t pos = 0;
    p = 0;
    while (p < wlen) {
        size_t start = p;
        while (p < wlen && !(wsrc[p] == u'\r' && p + 1 < wlen && wsrc[p + 1] == u'\n')) p++;
        if (p > start) {
            int seg = tt_utf16_to_utf8(wsrc + start, (int)(p - start), out.wdata() + pos, (int)(u8_len - pos));
            if (seg > 0) pos += (size_t)seg;
        }
        if (p < wlen) p++;
    }
    free(wowned);
    return out;
}
SharedBytes convert_out_try(const export_item &x)
{
    if (is_text_mime(x.mime)) return text_out_try(x.fmt, x.raw.data(), x.raw.size());
    if (is_rtf_mime(x.mime)) { const char *nul = (const char *)memchr(x.raw.data(), 0, x.raw.size()); size_t n = nul ? (size_t)(nul - x.raw.data()) : x.raw.size(); return SharedBytes::copy_of(x.raw.data(), n); }
    if (x.mime == "image/bmp" || x.mime == "image/png" || x.mime == "text/uri-list" ||
        x.mime == MIME_GNOME_FILES || x.mime == MIME_KDE_CUT || is_html_mime(x.mime)) {
        std::string raw_str(x.raw.data(), x.raw.size());
        if (x.mime == "image/bmp") { std::string r = bmp_from_dib(raw_str); return SharedBytes::copy_of(r.data(), r.size()); }
        if (x.mime == "image/png") { std::string r = png_from_dib(raw_str); return SharedBytes::copy_of(r.data(), r.size()); }
        if (x.mime == "text/uri-list") { std::string r = urilist_from_hdrop(raw_str); return SharedBytes::copy_of(r.data(), r.size()); }
        if (x.mime == MIME_GNOME_FILES) { std::string r = gnome_files(raw_str, pde_cut(x.pde)); return SharedBytes::copy_of(r.data(), r.size()); }
        if (x.mime == MIME_KDE_CUT) { const char *r = pde_cut(raw_str) ? "1" : "0"; return SharedBytes::copy_of(r, 1); }
        std::string r = html_export(raw_str);
        return SharedBytes::copy_of(r.data(), r.size());
    }
    return x.raw;
}
std::string convert_out(const export_item &x)
{
    SharedBytes b = convert_out_try(x);
    return std::string(b.data(), b.size());
}
/* the raw bytes of a format for export (CF_BITMAP and CF_DIBV5 become a DIB), fallible on OOM */
SharedBytes raw_of(UINT fmt, UINT *as)
{
    *as = fmt;
    if (is_image(fmt)) {
        *as = CF_DIB;
        if (find(CF_DIB) && find(CF_DIB)->data) return global_bytes_try(find(CF_DIB)->data);
        if (find(CF_DIBV5) && find(CF_DIBV5)->data) return global_bytes_try(find(CF_DIBV5)->data);
        if (find(CF_BITMAP) && find(CF_BITMAP)->data) return dib_of_bitmap(find(CF_BITMAP)->data);
        return SharedBytes();
    }
    if (is_text(fmt)) {
        for (UINT t : { (UINT)CF_UNICODETEXT, (UINT)CF_TEXT, (UINT)CF_OEMTEXT }) if (find(t) && find(t)->data) { *as = t; return global_bytes_try(find(t)->data); }
        return SharedBytes();
    }
    clip_entry *e = find(fmt);
    return e && e->data ? global_bytes_try(e->data) : SharedBytes();
}
void prepare_exports()
{
    exports.clear();
    export_gen++;
    bool have_text = false, have_img = false;
    UINT text_as = 0, img_as = 0;
    SharedBytes text_snap, img_snap;
    for (const std::string &m : mimes_for(clip)) {
        UINT fmt = format_of_mime(m), as = fmt;
        clip_entry *e = nullptr;
        if (is_text(fmt)) { for (UINT t : { (UINT)CF_UNICODETEXT, (UINT)CF_TEXT, (UINT)CF_OEMTEXT }) if (!e) e = real(t); }
        else if (is_image(fmt)) { for (UINT t : { (UINT)CF_DIB, (UINT)CF_DIBV5, (UINT)CF_BITMAP }) if (!e) e = real(t); }
        else e = find(fmt);
        if (!e) continue;
        export_item x{ m, e->fmt, SharedBytes(), !e->data, std::string() };
        if (e->data) {
            if (is_text(e->fmt)) {
                if (!have_text) { text_snap = raw_of(e->fmt, &text_as); have_text = true; }
                x.raw = text_snap; x.fmt = text_as;
            } else if (is_image(e->fmt)) {
                if (!have_img) { img_snap = raw_of(e->fmt, &img_as); have_img = true; }
                x.raw = img_snap; x.fmt = img_as;
            } else {
                x.raw = raw_of(e->fmt, &as); x.fmt = as;
            }
        }
        if (m == MIME_GNOME_FILES) {
            clip_entry *p = find(cf_pde());
            if (p && p->data) {
                SharedBytes pb = global_bytes_try(p->data);
                if (pb.size() >= 4) x.pde.assign(pb.data(), 4);
            }
        }
        exports.push_back(std::move(x));
    }
}
struct writer_job { int fd; std::string bytes; export_item item; bool convert; };
/* non-blocking bounded write to a Wayland selection pipe: a stalled reader cannot pin a writer thread forever */
static void write_pipe_timeout(int fd, const void *buf, size_t n, int timeout_ms)
{
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl >= 0) (void)fcntl(fd, F_SETFL, fl | O_NONBLOCK);
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    uint64_t end_ns = (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec + (uint64_t)timeout_ms * 1000000ull;
    const uint8_t *p = (const uint8_t *)buf;
    size_t done = 0;
    while (done < n) {
        ssize_t w = write(fd, p + done, n - done);
        if (w > 0) { done += (size_t)w; continue; }
        if (w < 0 && errno == EINTR) continue;
        if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            clock_gettime(CLOCK_MONOTONIC, &ts);
            uint64_t now_ns = (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
            if (now_ns >= end_ns) break;
            uint64_t left = (end_ns - now_ns + 999999ull) / 1000000ull;
            int poll_ms = left > (uint64_t)INT_MAX ? INT_MAX : (int)left;
            if (tt_poll_fd_eintr(fd, POLLOUT, poll_ms) <= 0) break;
            continue;
        }
        break;
    }
}
void *writer(void *p)
{
    writer_job *j = (writer_job *)p;
    if (j->convert) {
        SharedBytes b = convert_out_try(j->item);
        write_pipe_timeout(j->fd, b.data(), b.size(), 5000);
    } else {
        write_pipe_timeout(j->fd, j->bytes.data(), j->bytes.size(), 5000);
    }
    close(j->fd);
    delete j;
    return nullptr;
}
void start_writer(int fd, const export_item &x)
{
    writer_job *j = new (std::nothrow) writer_job{ fd, std::string(), x, true };
    if (!j) { close(fd); return; }
    pthread_t t; pthread_attr_t a; pthread_attr_init(&a); pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED);
    if (pthread_create(&t, &a, writer, j)) { close(fd); delete j; }
    pthread_attr_destroy(&a);
}
/* a delayed format, on the owner's thread: WM_RENDERFORMAT, then the snapshot */
struct delayed_job : tt::OwnedCall { int fd; std::string mime; uint64_t gen; };
tt::OwnedCalls delayed_jobs;   /* clip_lock */
void render_delayed(void *p)
{
    tt_undo_left();
    delayed_job *j;
    { tt::SysvScopedLock l(clip_lock); j = static_cast<delayed_job *>(delayed_jobs.take(p)); }
    if (!j) return;
    export_item x{ j->mime, 0, SharedBytes(), false, std::string() };
    tt_undo_left();
    tt::UnwindUndo render_tid_undo((void *)nullptr, render_tid_undo_fn, /*at_end=*/true);
    tt::UnwindUndo render_flag_undo((void *)nullptr, render_flag_undo_fn);
    tt::UnwindUndo rpid_undo((void *)nullptr, rpid_undo_fn);
    GetUndos gu{ render_tid_undo, render_flag_undo, rpid_undo };
    {
        tt::SysvScopedLock l(clip_lock);
        if (j->gen == export_gen) {
            bool found = false;
            for (export_item &e : exports) if (e.mime == j->mime) { x = e; found = true; break; }
            if (found && x.fmt) {
                HANDLE h = get(x.fmt, gu);
                UINT as;
                if (h && j->gen == export_gen) { x.raw = raw_of(x.fmt, &as); x.fmt = as; }
            }
        }
    }
    start_writer(j->fd, x);
    delete j;
}

/* sent without waiting, as Windows does (Wine user32:clipboard: a viewer's thread that waits for the caller hung both);
 * suppress same-thread re-entrant WM_DRAWCLIPBOARD when a viewer modifies the clipboard inside its handler (msg.c:18844) */
tt::FiberVal<bool> in_draw_clipboard;
void draw_clipboard(HWND viewer, HWND owner)
{
    tt_undo_left();
    if (in_draw_clipboard.get()) return;
    tt::UnwindUndo on_unwind((void *)1, [](void *) { if (!tt_unwind_ending) in_draw_clipboard.set(false); });   /* a viewer of this thread may not come back */
    in_draw_clipboard.set(true);
    U32("SendNotifyMessageW", BOOL (WINAPI *)(HWND, UINT, WPARAM, LPARAM))(viewer, 0x0308 /* WM_DRAWCLIPBOARD */, (WPARAM)owner, 0);
    on_unwind.back();
    on_unwind.end();
    in_draw_clipboard.set(false);
}
extern "C" bool tt_xproc_post_native(HWND h, UINT msg, WPARAM wp, LPARAM lp, bool notify);
void notify_listeners(bool local_on, bool remote_on)
{
    HWND viewer = nullptr, owner = nullptr;
    {
        std::vector<HWND> l;
        {
            tt::SysvScopedLock lk(clip_lock);
            if (tt::try_vec_grow(l, clip_listeners.size())) l = clip_listeners;
            viewer = clip_viewer; owner = clip_owner;
        }
        ShmClipHdr shdr{};
        if (shm_read_hdr(&shdr)) {
            if (!viewer && shdr.viewer_hwnd) viewer = hwnd_from32(shdr.viewer_hwnd);
        }
        {
            std::vector<uint32_t> slst;
            if (shm_read_listeners(slst)) {
                for (uint32_t h32 : slst) {
                    HWND lh = hwnd_from32(h32);
                    if (!lh) continue;
                    bool dup = false;
                    for (HWND x : l) if (x == lh) { dup = true; break; }
                    if (!dup && tt::try_vec_grow(l, l.size() + 1u)) l.push_back(lh);
                }
            }
        }
        for (HWND h : l) {
            if (tt_window_get(h)) {
                if (local_on) tt_post_native(h, 0x031D /* WM_CLIPBOARDUPDATE */, 0, 0);
            } else if (remote_on && tt_xwin_owner(h, nullptr)) {
                if (tt_thread_has_teb())
                    U32("PostMessageW", BOOL (WINAPI *)(HWND, UINT, WPARAM, LPARAM))(h, 0x031D /* WM_CLIPBOARDUPDATE */, 0, 0);
                else
                    tt_xproc_post_native(h, 0x031D /* WM_CLIPBOARDUPDATE */, 0, 0, false);
            }
        }
    }
    if (!viewer) return;
    if (tt_window_get(viewer)) {
        if (!local_on) return;
        if (tt_thread_has_teb()) draw_clipboard(viewer, owner);
        else tt_post_native(viewer, 0x0308 /* WM_DRAWCLIPBOARD */, (WPARAM)owner, 0);
    } else if (remote_on && tt_xwin_owner(viewer, nullptr)) {
        if (tt_thread_has_teb()) draw_clipboard(viewer, owner);
        else tt_xproc_post_native(viewer, 0x0308 /* WM_DRAWCLIPBOARD */, (WPARAM)owner, 0, true);
    }
}

}   // namespace

/* ---- the clipboard's MIME mapping for drag and drop (oledrag.cpp) ---- */
/* the formats an offer's MIME types provide (as the clipboard takes someone else's selection), with
 * the MIME type each is read from; text also as CF_TEXT / CF_OEMTEXT */
std::vector<std::pair<UINT, std::string>> tt_clip_formats_of_mimes(const std::vector<std::string> &mimes)
{
    tt::SysvScopedLock l(clip_lock);
    return foreign_formats(mimes, true);
}
/* bytes read in a MIME type -> moveable HGLOBAL in fmt (NULL: not convertible or OOM) */
HANDLE tt_clip_import(UINT fmt, const std::string &mime, const char *data, size_t len, bool *oom)
{
    return import_to_hglobal(fmt, mime, data, len, oom, false);
}
std::vector<std::string> tt_clip_mimes_of_formats(const std::vector<UINT> &fmts)
{
    tt::SysvScopedLock l(clip_lock);
    std::vector<clip_entry> c;
    if (!tt::try_vec_grow(c, fmts.size())) return {};
    for (UINT f : fmts) c.push_back({ f, nullptr, false, false, std::string() });
    return mimes_for(c);
}
UINT tt_clip_format_of_mime(const std::string &mime) { tt::SysvScopedLock l(clip_lock); return format_of_mime(mime); }
/* a format's raw HGLOBAL contents -> the bytes for a MIME type */
std::string tt_clip_export(const std::string &mime, UINT fmt, const std::string &raw) { return convert_out(export_item{ mime, fmt, SharedBytes::copy_of(raw.data(), raw.size()), false, std::string() }); }
void tt_clip_write_async(int fd, const std::string &bytes)
{
    writer_job *j = new (std::nothrow) writer_job{ fd, bytes, export_item(), false };   /* bytes already converted */
    if (!j) { close(fd); return; }
    pthread_t t; pthread_attr_t a; pthread_attr_init(&a); pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED);
    if (pthread_create(&t, &a, writer, j)) { close(fd); delete j; }
    pthread_attr_destroy(&a);
}

namespace {
/* clip_lock held: someone else's selection (empty: none) replaces ours, applied by the next clipboard call;
 * returns the owner offer_told tells */
HWND offer_locked(const std::vector<std::string> &mimes, bool *remote_defer)
{
    foreign_pending = true;
    foreign_mimes = mimes;
    clip_seq++;
    foreign_clip_seq = clip_seq;
    foreign_offer_id++;
    foreign_text_hash = 0;   /* until its text is read */
    clear_foreign_cache_locked();
    struct timespec ts{};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    foreign_ns = (int64_t)ts.tv_sec * 1000000000 + ts.tv_nsec;
    static const char src[] = "application/x-titania-source;";
    bool text = false, peer_src = false, skip = false;
    for (const std::string &m : mimes) {
        text |= is_text_mime(m);
        bool is_peer = !m.compare(0, sizeof src - 1, src);
        peer_src |= is_peer;
        skip |= is_peer || m == "x-kde-passwordManagerHint";
    }
    bool had_mirror = bridged_shm_seq != 0;
    if (text || had_mirror || bridge_running) bridge_kick_locked();   /* something to mirror or to withdraw */
    /* A peer Titania process's Wayland echo already sent WM_DESTROYCLIPBOARD and remote listener/viewer
     * notifications when publishing to SHM; suppress duplicate remote notifications and never destroy
     * the peer's own live clipboard owner. */
    if (remote_defer) *remote_defer = peer_src || (bridge_running && ((!skip && text) || had_mirror));
    /* the owner learns at once that someone else emptied the clipboard (OleIsCurrentClipboard, editors that
     * drop their delayed data); it stayed the owner until the next clipboard call in this process */
    HWND old = clip_owner;
    set_clip_owner_locked(nullptr, nullptr);
    if (peer_src && old && !tt_window_get(old)) old = nullptr;
    return old;
}
void offer_told(HWND old, bool remote_defer)
{
    if (old) {
        if (tt_window_get(old)) tt_post_native(old, 0x0307 /* WM_DESTROYCLIPBOARD */, 0, 0);
        else if (tt_xwin_owner(old, nullptr)) tt_xproc_post_native(old, 0x0307 /* WM_DESTROYCLIPBOARD */, 0, 0, false);
    }
    notify_listeners(true, !remote_defer);
}
}   // namespace
/* event thread: someone else's selection (empty: none); pending_gen != 0: deciding a same-MIME queued set */
void tt_user_on_clip_offer(const std::vector<std::string> &mimes, uint32_t pending_gen)
{
    HWND old = nullptr;
    bool commit_pending = false, drop_pending = false, remote_defer = false;
    unsigned my_gen = 0;
    {
        tt::SysvScopedLock l(clip_lock);
        my_gen = ++resend_gen;
        if (pending_gen) {
            bool has_text = false;
            for (const std::string &m : mimes) has_text |= is_text_mime(m);
            if (queued_foreign_hash && has_text) {
                resend_mimes = mimes;
                resend_want_hash = queued_foreign_hash;
                resend_pending_gen = pending_gen;
                set_resend_locked(true);
                bridge_kick_locked();
                if (bridge_running) return;
            }
            set_resend_locked(false);
            if (has_text) drop_pending = true;   /* cannot prove text unchanged: drop stale queued set */
            else commit_pending = true;          /* non-text same-MIME: MIME-only queued-set rule */
        } else {
            queued_foreign_hash = 0;
            if (foreign_text_hash && !mimes.empty() && mimes == foreign_mimes) {
                resend_mimes = mimes;
                resend_want_hash = foreign_text_hash;
                resend_pending_gen = 0;
                set_resend_locked(true);
                bridge_kick_locked();
                if (bridge_running) return;
            }
            set_resend_locked(false);
            old = offer_locked(mimes, &remote_defer);
        }
    }
    if (commit_pending) {
        decide_pending_call(pending_gen, false);
        return;
    }
    if (drop_pending) {
        if (!decide_pending_call(pending_gen, true)) return;
        {
            tt::SysvScopedLock l(clip_lock);
            if (resend_gen != my_gen) return;
            queued_foreign_hash = 0;
            old = offer_locked(mimes, &remote_defer);
        }
        offer_told(old, remote_defer);
        return;
    }
    offer_told(old, remote_defer);
}
/* event thread: our selection was replaced while we could not see by whom (no keyboard focus, so no
 * selection event): the clipboard is someone else's and empty here until the focus brings their offer;
 * pasting our old data would be wrong */
void tt_user_on_clip_lost(void) { tt_user_on_clip_offer(std::vector<std::string>()); }
/* the clipboard owner is being destroyed (called before WM_DESTROY): it renders its delayed formats
 * (WM_RENDERALLFORMATS), which stay on the clipboard; unrendered delayed formats are dropped, incrementing
 * clip_seq and notifying viewers/listeners before WM_DESTROY. Viewer/listener/open handles stay intact
 * until after WM_NCDESTROY (tt_clip_window_destroyed). */
void tt_clip_owner_destroying(HWND h)
{
    if (!h || __atomic_load_n(&clip_owner, __ATOMIC_ACQUIRE) != h) return;
    bool delayed = false, is_owner = false;
    {
        tt::SysvScopedLock l(clip_lock);
        if (h == clip_owner) {
            is_owner = true;
            for (clip_entry &e : clip) if (!e.data && e.mime.empty() && !e.synthesized) delayed = true;
            if (delayed) clip_render_all_tid = cur_tid();
        }
    }
    if (!is_owner) return;
    if (delayed) {
        DWORD code = 0;
        tt_seh_guard([](void *a) {
            U32("SendMessageW", LRESULT (WINAPI *)(HWND, UINT, WPARAM, LPARAM))((HWND)a, 0x0306 /* WM_RENDERALLFORMATS */, 0, 0);
        }, (void *)h, nullptr, nullptr, &code);
    }
    bool notify = false, dropped_delayed = false;
    uint64_t pub_gen = 0;
    ShmBuf shm_blob;
    {
        tt::SysvScopedLock l(clip_lock);
        clip_render_all_tid = 0;
        if (clip_owner != h) return;   /* emptied or taken meanwhile */
        size_t w = 0;
        for (size_t k = 0; k < clip.size(); k++) {
            if (!clip[k].data && clip[k].mime.empty() && !clip[k].synthesized) {
                dropped_delayed = true;
                continue;
            }
            if (w != k) clip[w] = std::move(clip[k]);
            w++;
        }
        clip.erase(clip.begin() + (ptrdiff_t)w, clip.end());
        w = 0;
        for (size_t k = 0; k < clip.size(); k++) {   /* synthesized slots whose only source was dropped go too, except CF_LOCALE */
            if (clip[k].synthesized && clip[k].fmt != CF_LOCALE && !has_source(clip[k].fmt)) {
                free_entry(clip[k]);
                continue;
            }
            if (w != k) clip[w] = std::move(clip[k]);
            w++;
        }
        clip.erase(clip.begin() + (ptrdiff_t)w, clip.end());
        for (export_item &x : exports) {   /* what was rendered is served from the snapshot now */
            if (!x.delayed) continue;
            UINT as, f = format_of_mime(x.mime);
            clip_entry *e = is_text(f) || is_image(f) ? nullptr : find(f);
            if (is_text(f)) for (UINT t : { (UINT)CF_UNICODETEXT, (UINT)CF_TEXT, (UINT)CF_OEMTEXT }) if (!e && real(t) && real(t)->data) e = real(t);
            if (is_image(f)) for (UINT t : { (UINT)CF_DIB, (UINT)CF_DIBV5, (UINT)CF_BITMAP }) if (!e && real(t) && real(t)->data) e = real(t);
            if (!e || !e->data) continue;
            x.raw = raw_of(e->fmt, &as); x.fmt = as; x.delayed = false;
        }
        if (dropped_delayed) clip_seq++;
        set_clip_owner_locked(nullptr, nullptr);
        if (dropped_delayed || clip_changed) {
            clip_changed = false;
            notify = true;
        }
        pub_gen = __atomic_add_fetch(&local_pub_gen, 1, __ATOMIC_ACQ_REL);
        shm_blob = serialize_clip_shm();
    }
    uint32_t seq = publish_clip_shm(std::move(shm_blob), pub_gen, -1, dropped_delayed ? 1 : 2, 1, true);
    if (seq) {
        tt::SysvScopedLock l(clip_lock);
        advance_local_shm_seq(seq, true);
    }
    if (notify) notify_listeners();
}
/* Called after WM_NCDESTROY once the window is fully torn down: clear viewer, listener, open window, and owner. */
extern "C" {
void tt_clip_window_destroyed(HWND h)
{
    if (!h) return;
    if (__atomic_load_n(&clip_viewer, __ATOMIC_ACQUIRE) != h &&
        __atomic_load_n(&clip_open_wnd, __ATOMIC_ACQUIRE) != h &&
        __atomic_load_n(&clip_owner, __ATOMIC_ACQUIRE) != h &&
        !clip_listeners_bloom.may_match((uintptr_t)h))
        return;
    bool upd_shm = false;
    uint32_t h32 = hwnd32(h);
    {
        tt::SysvScopedLock l(clip_lock);
        if (clip_viewer == h) { set_clip_viewer_locked(nullptr); upd_shm = true; }
        for (size_t k = 0; k < clip_listeners.size();) {
            if (clip_listeners[k] == h) {
                clip_listeners[k] = clip_listeners.back();
                clip_listeners.pop_back();
                clip_listeners_bloom.remove_locked((uintptr_t)h);
                upd_shm = true;
            } else k++;
        }
        if (clip_open_wnd == h) { set_clip_open_locked(0, nullptr); clip_changed = false; upd_shm = true; }
        if (clip_owner == h) { set_clip_owner_locked(nullptr, nullptr); upd_shm = true; }
    }
    if (upd_shm) {
        shm_update_hdr([&](ShmClipHdr &hdr) {
            if (hdr.viewer_hwnd == h32) hdr.viewer_hwnd = 0;
            if (hdr.open_hwnd == h32 && hdr.open_pid == (uint32_t)getpid()) {
                hdr.flags &= ~CLIP_SHM_F_OPEN;
                hdr.open_hwnd = 0; hdr.open_pid = 0; hdr.open_tid = 0;
            }
            if (hdr.owner_hwnd == h32) { hdr.owner_hwnd = 0; hdr.owner_pid = 0; }
        });
        shm_update_listeners([&](std::vector<uint32_t> &lst) {
            lst.erase(std::remove(lst.begin(), lst.end(), h32), lst.end());
        });
    }
}
}
/* event thread: our selection is asked for in a MIME type; fd is written and closed by a writer
 * thread, delayed formats are rendered on the owner's thread first */
void tt_user_on_clip_send(const char *mime, int fd)
{
    tt::SysvScopedLock l(clip_lock);
    for (export_item &x : exports) {
        if (x.mime != mime) continue;
        if (!x.delayed) { start_writer(fd, x); return; }
        if (clip_owner_thread) {
            auto *j = new (std::nothrow) delayed_job{ {}, fd, mime, export_gen };
            if (j) {
                if (delayed_jobs.post(clip_owner_thread, render_delayed, j)) return;
                delete j;
            }
        }
        break;
    }
    close(fd);
}

static bool is_valid_wnd(HWND h)
{
    return h && (tt_window_get(h) || U32("IsWindow", BOOL (WINAPI *)(HWND))(h));
}
static WINAPI BOOL tt_CloseClipboard(void);
static BOOL close_clipboard_for(DWORD owner_tid, bool set_err);
/* this process does not have it open any more */
static void shm_set_closed()
{
    shm_update_hdr([](ShmClipHdr &hdr) {
        if (hdr.open_pid != (uint32_t)getpid()) return;
        hdr.flags &= ~CLIP_SHM_F_OPEN;
        hdr.open_hwnd = 0; hdr.open_pid = 0; hdr.open_tid = 0;
    });
}
static WINAPI BOOL tt_OpenClipboard(HWND h)
{
    if (h && !is_valid_wnd(h)) { tt_set_last_error(1400 /* ERROR_INVALID_WINDOW_HANDLE */); return FALSE; }
    DWORD me = K32("GetCurrentThreadId", DWORD (WINAPI *)(void))();
    { tt::SysvScopedLock l(clip_lock); if (!clip_open_tid) wait_resend_locked(); }   /* (before clip_open_lock: up to a second) */
    ClipOpenGate ol(me);
    DWORD dead_open_tid = 0;
    pid_t dead_open_host = 0;
    {
        tt::SysvScopedLock l(clip_lock);
        if (clip_open_tid && clip_open_tid != me && clip_open_host_tid) {
            dead_open_tid = clip_open_tid;
            dead_open_host = clip_open_host_tid;
        }
    }
    if (dead_open_tid && tt_thread_tid_stopped(dead_open_host, false))
        close_clipboard_for(dead_open_tid, false);
    bool again = false;
    {
        tt::SysvScopedLock l(clip_lock);
        if (clip_open_tid && (h != clip_open_wnd || (!h && clip_open_tid != me))) {
            tt_set_last_error(5 /* ERROR_ACCESS_DENIED */);
            return FALSE;
        }
        again = clip_open_tid != 0;
    }
    if (!again) {
        bool shm_busy = false;
        shm_update_hdr([&](ShmClipHdr &hdr) {
            if ((hdr.flags & CLIP_SHM_F_OPEN) && hdr.open_pid && hdr.open_pid != (uint32_t)getpid()) {
                if (!h || hwnd_from32(hdr.open_hwnd) != h) {
                    shm_busy = true;
                    return;
                }
            }
            hdr.flags |= CLIP_SHM_F_OPEN;
            hdr.open_hwnd = hwnd32(h);
            hdr.open_pid = (uint32_t)getpid();
            hdr.open_tid = me;
        });
        gap();
        if (shm_busy) { tt_set_last_error(5 /* ERROR_ACCESS_DENIED */); return FALSE; }
        tt::SysvScopedLock l(clip_lock);
        apply_foreign();
        /* Win11: when clipboard is not owned by a window in this process (e.g. OpenClipboard(NULL)),
         * moveable handles placed before CloseClipboard are freed and returned as GMEM_FIXED on next open. */
        DWORD owner_pid = 0;
        bool own_proc = clip_owner && U32("GetWindowThreadProcessId", DWORD (WINAPI *)(HWND, DWORD *))(clip_owner, &owner_pid) &&
                        owner_pid == K32("GetCurrentProcessId", DWORD (WINAPI *)(void))();
        if (!own_proc) {
            for (clip_entry &e : clip) {
                if (!e.data || e.synthesized || is_gdi_fmt(e.fmt) || e.fmt == CF_METAFILEPICT || e.fmt == CF_DSPMETAFILEPICT)
                    continue;
                void *p = global_lock(e.data);
                if (!p) continue;
                size_t sz = global_size(e.data);
                bool mov = (p != e.data);
                if (mov || sz == 0) {
                    void *buf = nullptr;
                    bool ok = true;
                    if (sz) {
                        buf = malloc(sz);
                        ok = buf && safe_read_guest(buf, p, sz);
                    }
                    global_unlock(e.data);
                    if (ok) {
                        HANDLE fixed = global_from_fixed(buf, sz);
                        if (fixed) {
                            global_free(e.data);
                            e.data = fixed;
                        }
                    }
                    free(buf);
                } else {
                    global_unlock(e.data);
                }
            }
        }
        set_clip_open_locked(me, h);
    } else {
        {
            tt::SysvScopedLock l(clip_lock);
            set_clip_open_locked(me, h);
        }
        gap();
        shm_update_hdr([&](ShmClipHdr &hdr) {
            if (__atomic_load_n(&clip_open_tid, __ATOMIC_ACQUIRE) != me) return;   /* its window went meanwhile */
            hdr.flags |= CLIP_SHM_F_OPEN;
            hdr.open_hwnd = hwnd32(h);
            hdr.open_pid = (uint32_t)getpid();
            hdr.open_tid = me;
        });
    }
    return TRUE;
}
static BOOL close_clipboard_for(DWORD owner_tid, bool set_err)
{
    bool changed;
    int added = 0;
    uint64_t pub_gen = 0;
    std::vector<std::string> mimes;
    ShmBuf shm_blob;
    ClipOpenGate ol(cur_tid());
    {
        tt::SysvScopedLock l(clip_lock);
        if (!clip_open_tid || clip_open_tid != owner_tid) { if (set_err) tt_set_last_error(1418 /* ERROR_CLIPBOARD_NOT_OPEN */); return FALSE; }
        uint32_t pre_shm_seq = local_shm_seq;
        sync_shm_clip(true, false);
        if (!clip_open_tid || clip_open_tid != owner_tid) { if (set_err) tt_set_last_error(1418 /* ERROR_CLIPBOARD_NOT_OPEN */); return FALSE; }
        if (local_shm_seq != pre_shm_seq) clip_changed = true;
        set_clip_open_locked(0, nullptr);
        flush_deferred_free();
        changed = clip_changed; clip_changed = false;
        added = add_synth_slots();
        if (added > 0) clip_seq += (DWORD)added;
        if (changed || added > 0) {
            if (changed) {
                tt_window *ow = clip_owner ? tt_window_get(clip_owner) : nullptr;
                tt_thread *ot = (ow && ow->thread) ? ow->thread : tt_ensure_thread();
                __atomic_store_n(&clip_owner_thread, ot, __ATOMIC_RELEASE);
                tt_thread_pin(ot);
                prepare_exports();
                if (tt::try_vec_grow(mimes, exports.size())) {
                    for (export_item &x : exports) {
                        std::string ms;
                        if (!tt::try_str_reserve(ms, x.mime.size())) break;
                        ms.assign(x.mime);
                        mimes.push_back(std::move(ms));
                    }
                }
                if (foreign_text_hash) queued_foreign_hash = foreign_text_hash;
                foreign_text_hash = 0; resend_gen++; set_resend_locked(false);   /* ours is newer than any repeated selection */
                applied_foreign_id = 0; applied_foreign_mimes.clear(); clear_foreign_cache_locked();
            }
            pub_gen = __atomic_add_fetch(&local_pub_gen, 1, __ATOMIC_ACQ_REL);
            shm_blob = serialize_clip_shm();
        }
    }
    gap();
    if (changed || added > 0) {
        uint32_t seq = publish_clip_shm(std::move(shm_blob), pub_gen, -1, added > 0 ? 1 : 2, (uint32_t)added, false);
        if (seq) {
            tt::SysvScopedLock l(clip_lock);
            advance_local_shm_seq(seq, true);
        } else shm_set_closed();   /* a newer state was written meanwhile (a delayed format, the owner's window): it left the clipboard open */
    } else shm_set_closed();
    ol.unlock();
    if (changed) {
        tt_wl_clip_set(mimes);
        notify_listeners();
    }
    return TRUE;
}
static WINAPI BOOL tt_CloseClipboard(void)
{
    return close_clipboard_for(cur_tid(), true);
}
/* ExitProcess on the thread that has the clipboard open: it closes, and a viewer window of this process is told nothing.
 * Not from an FLS callback: that slot is the program's to see, belongs to a fiber, and runs while the thread still has its windows. */
void tt_clip_process_exit(void)
{
    DWORD o = __atomic_load_n(&clip_open_tid, __ATOMIC_ACQUIRE);
    if (!o || o != cur_tid()) return;
    if (tt_window_get(__atomic_load_n(&clip_viewer, __ATOMIC_ACQUIRE))) in_draw_clipboard.set(true);
    tt_CloseClipboard();
}
void tt_ole_thread_exit(tt_thread *t);   /* oledrag.cpp */
/* a thread ends (its windows are gone): the clipboard it left open closes, and it renders no delayed format any more */
void tt_clip_thread_exit(tt_thread *t)
{
    tt_ole_thread_exit(t);
    /* (what is this thread's changes on this thread only; the lock may be held while a clipboard is read) */
    if (t->tid && __atomic_load_n(&clip_open_tid, __ATOMIC_ACQUIRE) == tt_win_id(t->tid))
        close_clipboard_for(tt_win_id(t->tid), false);
    if (t->tid && __atomic_load_n(&foreign_read_active, __ATOMIC_ACQUIRE) &&
        __atomic_load_n(&foreign_read_tid, __ATOMIC_ACQUIRE) == t->tid) {
        tt::SysvScopedLock fl(foreign_read_lock);
        if (foreign_read_active && foreign_read_tid == t->tid) {
            __atomic_store_n(&foreign_read_active, false, __ATOMIC_RELEASE);
            foreign_read_id = 0;
            foreign_read_mime.clear();
            __atomic_store_n(&foreign_read_tid, (pid_t)0, __ATOMIC_RELEASE);
            pthread_cond_broadcast(&foreign_read_cv);
        }
    }
    if (!__atomic_load_n(&clip_owner, __ATOMIC_ACQUIRE) && __atomic_load_n(&clip_owner_thread, __ATOMIC_ACQUIRE) != t && delayed_jobs.empty()) return;
    tt::SysvScopedLock l(clip_lock);
    if (clip_owner_thread == t) __atomic_store_n(&clip_owner_thread, (tt_thread *)nullptr, __ATOMIC_RELEASE);
    if (clip_owner && !is_valid_wnd(clip_owner)) set_clip_owner_locked(nullptr, nullptr);
    while (delayed_job *j = static_cast<delayed_job *>(delayed_jobs.take_from(t))) {   /* asked for in its queue: what was rendered at the window's end, else nothing */
        if (j->gen == export_gen) tt_user_on_clip_send(j->mime.c_str(), j->fd);
        else close(j->fd);
        delete j;
    }
}
static WINAPI BOOL tt_EmptyClipboard(void)
{
    DWORD me = cur_tid();
    HWND old;
    {
        tt::SysvScopedLock l(clip_lock);
        if (!clip_open_tid || clip_open_tid != me) { tt_set_last_error(1418); return FALSE; }
        old = clip_owner;
    }
    /* Win11 sends WM_DESTROYCLIPBOARD with SendMessage (ISMEX_SEND) BEFORE clearing clipboard formats
     * and switching clip_owner (CountClipboardFormats() inside WM_DESTROYCLIPBOARD sees the old count). */
    if (old && (tt_window_get(old) || tt_xwin_owner(old, nullptr)))
        U32("SendMessageW", LRESULT (WINAPI *)(HWND, UINT, WPARAM, LPARAM))(old, 0x0307 /* WM_DESTROYCLIPBOARD */, 0, 0);
    uint64_t pub_gen = 0;
    ShmBuf shm_blob;
    {
        tt::SysvScopedLock l(clip_lock);
        if (!clip_open_tid || clip_open_tid != me) { tt_set_last_error(1418); return FALSE; }
        for (clip_entry &e : clip) free_entry(e);
        clip.clear();
        flush_deferred_free();
        HWND new_owner = clip_open_wnd;
        tt_window *ow = new_owner ? tt_window_get(new_owner) : nullptr;
        set_clip_owner_locked(new_owner, ow ? ow->thread : nullptr);
        clip_seq++; clip_changed = true; clip_synth_ready = false;
        applied_foreign_id = 0; applied_foreign_mimes.clear(); clear_foreign_cache_locked();
        pub_gen = __atomic_add_fetch(&local_pub_gen, 1, __ATOMIC_ACQ_REL);
        shm_blob = serialize_clip_shm();
    }
    gap();
    uint32_t seq = publish_clip_shm(std::move(shm_blob), pub_gen, -1, 1, 1, true);   /* (its window may have closed it meanwhile) */
    if (seq) {
        tt::SysvScopedLock l(clip_lock);
        advance_local_shm_seq(seq, true);
    }
    return TRUE;
}
static WINAPI HANDLE tt_SetClipboardData(UINT fmt, HANDLE h)
{
    DWORD tid = cur_tid();
    bool rendering = false;
    bool xproc_open = false, xproc_render = false;
    auto can_set_local = [&]() -> bool {
        if (clip_open_tid == tid || rendering) return true;
        if (!clip_open_tid) return false;
        if (clip_owner == clip_open_wnd) return true;
        if (!clip_owner) return false;
        tt_window *ow = tt_window_get(clip_owner);
        return ow && ow->thread == tt_ensure_thread();
    };
    bool need_shm_check = false;
    {
        tt::SysvScopedLock l(clip_lock);
        rendering = tid_is_rendering(tid);
        if (!can_set_local()) {
            need_shm_check = true;
        } else if (!fmt) {
            tt_set_last_error(1418 /* ERROR_CLIPBOARD_NOT_OPEN */);
            return nullptr;
        }
    }
    if (need_shm_check) {
        ShmClipHdr shdr{};
        bool has_shdr = shm_read_hdr(&shdr);
        if (has_shdr && shdr.render_pid == (uint32_t)getpid() && shdr.open_pid != (uint32_t)getpid()) {
            rendering = true;
            xproc_render = true;
        } else if (has_shdr && (shdr.flags & CLIP_SHM_F_OPEN) && shdr.open_pid && shdr.open_pid != (uint32_t)getpid() &&
                   shdr.open_hwnd == shdr.owner_hwnd) {
            /* Win11 win32k!_SetClipboardData: when open_hwnd == owner_hwnd (including NULL == NULL),
             * another process may set data (user32:clipboard set_clipboard_data 1..4). */
            xproc_open = true;
        } else {
            tt_set_last_error(1418);
            return nullptr;
        }
        if (!fmt) { tt_set_last_error(1418 /* ERROR_CLIPBOARD_NOT_OPEN */); return nullptr; }
    }
    /* Validate non-GDI handles and force NUL termination on text handles outside clip_lock */
    if (h && !is_gdi_fmt(fmt)) {
        tt_set_last_error(0);
        tt_peek_fault_vm = 0;
        void *p = tt_GlobalLock(h);
        if (!p) {
            bool guard_fault = (tt_peek_fault_vm == 1);
            if (is_text(fmt)) { tt_set_last_error(ERROR_NOACCESS); return nullptr; }
            /* Win11 26100 (wave_999): accept committed PAGE_NOACCESS/PAGE_GUARD GMEM_FIXED blocks
             * for non-text formats; CloseClipboard's fault-safe reader skips unreadable pages cleanly. */
            struct MBI_ { void *Base, *AllocBase; DWORD AllocProt; SIZE_T RegionSize; DWORD State, Protect, Type; } mbi{};
            static_assert(sizeof(mbi) == (TT_64 ? 48 : 28), "MEMORY_BASIC_INFORMATION layout");
            DWORD vq_err = 0;
            bool noaccess_fixed = !tt_global_is_handle_table(h) && (uintptr_t)h >= 0x10000 &&
                !((uintptr_t)h & (2 * sizeof(void *) - 1)) &&
                tt_virtual_query(h, &mbi, sizeof mbi, &vq_err) >= sizeof mbi &&
                mbi.State == 0x1000 /* MEM_COMMIT */ &&
                (guard_fault || (mbi.Protect & 0xFFu) == 0x01 /* PAGE_NOACCESS */ || (mbi.Protect & 0x100u /* PAGE_GUARD */));
            if (!noaccess_fixed) return nullptr;
            tt_set_last_error(0);
        } else {
            SIZE_T sz = tt_GlobalSize(h);
            if (is_text(fmt)) {
                if (!sz && tt_get_last_error() == ERROR_INVALID_HANDLE) {
                    tt_GlobalUnlock(h);
                    tt_set_last_error(ERROR_NOACCESS);
                    return nullptr;
                }
                if (fmt == CF_UNICODETEXT) {
                    if (sz < sizeof(WCHAR)) {
                        tt_GlobalUnlock(h);
                        return nullptr;
                    }
                    char *tail = (char *)p + (sz - sizeof(WCHAR));
                    if (!tt_mem_writable(tail, sizeof(WCHAR))) {
                        tt_GlobalUnlock(h);
                        tt_set_last_error(ERROR_NOACCESS);
                        return nullptr;
                    }
                    tail[0] = 0; tail[1] = 0;
                } else if (sz) {
                    char *tail = (char *)p + (sz - 1);
                    if (!tt_mem_writable(tail, 1)) {
                        tt_GlobalUnlock(h);
                        tt_set_last_error(ERROR_NOACCESS);
                        return nullptr;
                    }
                    *tail = 0;
                }
            }
            tt_GlobalUnlock(h);
        }
    }
    if (xproc_open || (xproc_render && !__atomic_load_n(&clip_open_tid, __ATOMIC_ACQUIRE))) {
        uint32_t nseq = 0;
        if (!shm_merge_item(fmt, h, !rendering, &nseq)) {
            tt_set_last_error(1418);
            return nullptr;
        }
        tt::SysvScopedLock l(clip_lock);
        if (h) {
            bool replaced = false;
            for (clip_entry &e : clip) {
                if (e.fmt == fmt) {
                    bool same = (e.data == h);
                    if (!same) free_entry(e);
                    bool was_pinned = same && e.gdi_pinned;
                    e = { fmt, h, false, was_pinned, std::string() };
                    if (!was_pinned) pin_gdi_clip(e);
                    replaced = true;
                    break;
                }
            }
            if (!replaced) {
                if (!tt::try_vec_grow(clip, clip.size() + 1)) {
                    tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                    return nullptr;
                }
                clip.push_back({ fmt, h, false, false, std::string() });
                pin_gdi_clip(clip.back());
            }
        }
        if (nseq) {
            advance_local_shm_seq(nseq, true);
        }
        return h;
    }
    uint64_t pub_gen = 0;
    ShmBuf shm_blob;
    bool bump = false;
    {
        tt::SysvScopedLock l(clip_lock);
        rendering = rendering || tid_is_rendering(tid);
        if (!can_set_local()) { tt_set_last_error(1418); return nullptr; }
        bool any_rendering = rendering || !clip_render_tids.empty();
        /* a format set again replaces the old data in its enumeration slot (Windows: e.g. OLE delayed formats
         * rendered by OleFlushClipboard keep their order); synthesized copies of others go */
        bool replaced = false;
        for (size_t k = 0; k < clip.size();) {
            clip_entry &e = clip[k];
            if (e.fmt == fmt && !replaced) {
                bool same = (e.data == h);
                if (!same) free_entry(e);
                bool was_pinned = same && e.gdi_pinned;
                e = { fmt, h, false, was_pinned, std::string() };
                if (!was_pinned) pin_gdi_clip(e);
                replaced = true;
                k++;
            } else if (e.fmt == fmt || (!any_rendering && e.synthesized &&
                       ((is_text(fmt) && (is_text(e.fmt) || e.fmt == CF_LOCALE)) ||
                        (is_image(fmt) && is_image(e.fmt)) ||
                        (is_metafile_fmt(fmt) && is_metafile_fmt(e.fmt))))) {
                if (e.data != h) free_entry(e);
                clip.erase(clip.begin() + (long)k);
            } else k++;
        }
        if (!replaced) {
            if (!tt::try_vec_grow(clip, clip.size() + 1)) {
                tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                return nullptr;
            }
            clip.push_back({ fmt, h, false, false, std::string() });
            pin_gdi_clip(clip.back());
        }
        if (!any_rendering && (!clip_render_all_tid || clip_render_all_tid != tid)) {
            clip_seq++;
            bump = true;
            clip_changed = true;
            if (clip_open_tid == tid) clip_synth_ready = false;
        }
        pub_gen = __atomic_add_fetch(&local_pub_gen, 1, __ATOMIC_ACQ_REL);
        shm_blob = serialize_clip_shm();
    }
    uint32_t seq = publish_clip_shm(std::move(shm_blob), pub_gen, -1, bump ? 1 : 2, 1, true);
    if (seq) {
        tt::SysvScopedLock l(clip_lock);
        advance_local_shm_seq(seq, true);
    }
    return h;
}
static WINAPI HANDLE tt_GetClipboardData(UINT fmt)
{
    tt_undo_left();
    tt::UnwindUndo render_tid_undo((void *)nullptr, render_tid_undo_fn, /*at_end=*/true);
    tt::UnwindUndo render_flag_undo((void *)nullptr, render_flag_undo_fn);
    tt::UnwindUndo rpid_undo((void *)nullptr, rpid_undo_fn);
    GetUndos gu{ render_tid_undo, render_flag_undo, rpid_undo };
    tt::SysvScopedLock l(clip_lock);
    DWORD me = cur_tid();
    if (!clip_open_tid || clip_open_tid != me) { tt_set_last_error(1418); return nullptr; }
    sync_shm_clip(true, false);
    clip_get_oom = false;
    HANDLE h = get(fmt, gu);
    if (!h) tt_set_last_error(clip_get_oom ? ERROR_NOT_ENOUGH_MEMORY : 1168 /* ERROR_NOT_FOUND */);
    return h;
}
static WINAPI BOOL tt_IsClipboardFormatAvailable(UINT fmt) { tt::SysvScopedLock l(clip_lock); apply_foreign(); return available(fmt); }
static WINAPI int tt_CountClipboardFormats(void) { tt::SysvScopedLock l(clip_lock); apply_foreign(); return (int)format_list().size(); }
static WINAPI UINT tt_EnumClipboardFormats(UINT fmt)
{
    tt::SysvScopedLock l(clip_lock);
    DWORD me = cur_tid();
    tt_set_last_error(0);
    if (!clip_open_tid || clip_open_tid != me) { tt_set_last_error(1418); return 0; }
    std::vector<UINT> f = format_list();
    if (!fmt) return f.empty() ? 0 : f[0];
    for (size_t k = 0; k + 1 < f.size(); k++) if (f[k] == fmt) return f[k + 1];
    return 0;
}
static WINAPI int tt_GetPriorityClipboardFormat(UINT *list, int n)
{
    std::vector<UINT> fmts;
    {
        tt::SysvScopedLock l(clip_lock);
        apply_foreign();
        fmts = format_list();
    }
    if (fmts.empty()) return 0;
    if (!list || n <= 0) return -1;
    size_t bytes = 0;
    if (!tt::checked_mul((size_t)n, sizeof(UINT), &bytes) || !tt_mem_readable(list, bytes)) { tt_set_last_error(ERROR_NOACCESS); return -1; }
    for (int i = 0; i < n; i++) {
        UINT f = 0;
        if (!tt_peek_u32(&list[i], &f)) { tt_set_last_error(ERROR_NOACCESS); return -1; }
        for (UINT cur : fmts) if (cur == f) return (int)f;
    }
    return -1;
}
static WINAPI BOOL tt_GetUpdatedClipboardFormats(UINT *out, UINT n, UINT *count)
{
    NTSTATUS pst = 0;
    if (!count || !tt_probe_write_range(count, sizeof *count, &pst)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    std::vector<UINT> f;
    {
        tt::SysvScopedLock l(clip_lock);
        apply_foreign();
        f = format_list();
    }
    UINT cnt = (UINT)f.size();
    if (f.size() > n) {
        if (!tt_poke_copy(count, &cnt, sizeof cnt)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
        tt_set_last_error(122 /* ERROR_INSUFFICIENT_BUFFER */);
        return FALSE;
    }
    if (!f.empty()) {
        size_t bytes = f.size() * sizeof(UINT);
        if (!out || !tt_probe_write_range(out, bytes, &pst) || !tt_poke_copy(out, f.data(), bytes)) {
            tt_set_last_error(998 /* ERROR_NOACCESS */);
            return FALSE;
        }
    }
    if (!tt_poke_copy(count, &cnt, sizeof cnt)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    return TRUE;
}
static WINAPI UINT tt_RegisterClipboardFormatW(LPCWSTR name)
{
    if (!name) { tt_set_last_error(87); return 0; }
    if ((uintptr_t)name < 0x10000) return tt_user_atom_add(name);
    WCHAR first = 0;
    if (!tt_peek_u16(name, &first)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return 0; }
    if (!first) return 0;
    size_t len = 0;
    if (!tt_safe_wcsnlen(name, 256, &len)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return 0; }
    if (len > 255) { tt_set_last_error(87 /* ERROR_INVALID_PARAMETER */); return 0; }
    WCHAR snap[256];
    if (!tt_peek_copy(snap, name, len * sizeof(WCHAR))) { tt_set_last_error(998 /* ERROR_NOACCESS */); return 0; }
    snap[len] = 0;
    return tt_user_atom_add(snap);
}
static WINAPI UINT tt_RegisterClipboardFormatA(LPCSTR name)
{
    if (!name) { tt_set_last_error(87); return 0; }
    if ((uintptr_t)name < 0x10000) return tt_RegisterClipboardFormatW((LPCWSTR)name);
    char first = 0;
    if (!tt_peek_u8(name, (uint8_t *)&first)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return 0; }
    if (!first) return 0;
    size_t len = 0;
    if (!tt_safe_strnlen(name, 1, 1025, &len)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return 0; }
    if (len >= 1025) { tt_set_last_error(87 /* ERROR_INVALID_PARAMETER */); return 0; }
    char snap[1025];
    if (!tt_peek_copy(snap, name, len)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return 0; }
    snap[len] = '\0';
    tt::A16 w(snap);
    if (!w.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
    return tt_RegisterClipboardFormatW(w.c_str());
}
extern "C" BOOL tt_user32_class_atom_name(ATOM atom, WCHAR *buf, size_t cap, size_t *len_out);
static WINAPI int tt_GetClipboardFormatNameW(UINT fmt, LPWSTR buf, int n)
{
    if (fmt < 0xC000 || fmt > 0xFFFF) { tt_set_last_error(87); return 0; }
    DWORD saved_err = tt_get_last_error();
    WCHAR tmp[256];
    int len = tt_user_atom_name(fmt, tmp, 256);
    bool from_class = false;
    if (!len) {
        size_t clen = 0;
        if (!tt_user32_class_atom_name((ATOM)fmt, tmp, 256, &clen)) return 0;   /* unknown format: ERROR_INVALID_HANDLE */
        len = (int)clen;
        from_class = true;
    }
    if (!buf) {
        if (n != 0) tt_set_last_error(998 /* ERROR_NOACCESS */);
        else if (from_class) tt_set_last_error(saved_err);
        return 0;
    }
    if (n < 0) { tt_set_last_error(998 /* ERROR_NOACCESS */); return 0; }
    if (n <= 1) { tt_set_last_error(122 /* ERROR_INSUFFICIENT_BUFFER */); return 0; }
    if (from_class) tt_set_last_error(saved_err);
    int copy = len < n - 1 ? len : n - 1;
    tmp[copy] = 0;
    tt_guest_write(buf, tmp, ((size_t)copy + 1) * sizeof(WCHAR));
    return copy;
}
static WINAPI int tt_GetClipboardFormatNameA(UINT fmt, LPSTR buf, int n)
{
    WCHAR w[256];
    int wlen = tt_GetClipboardFormatNameW(fmt, w, 256);
    if (!wlen) return 0;
    if (n < 0) { tt_set_last_error(8 /* ERROR_NOT_ENOUGH_MEMORY */); return 0; }
    if (n <= 1) { tt_set_last_error(122 /* ERROR_INSUFFICIENT_BUFFER */); return 0; }
    if (!buf) { tt_set_last_error(998 /* ERROR_NOACCESS */); return 0; }
    char tmp[1024];
    size_t cap = (size_t)n < sizeof(tmp) ? (size_t)n : sizeof(tmp);
    tt_utf16_to_acp_cut(w, (size_t)wlen, tmp, cap);
    size_t len = strlen(tmp);
    tt_guest_write(buf, tmp, len + 1);
    return (int)len;
}
static WINAPI DWORD tt_GetClipboardSequenceNumber(void) { tt::SysvScopedLock l(clip_lock); apply_foreign(); return clip_seq; }
static WINAPI HWND tt_GetClipboardOwner(void) { tt::SysvScopedLock l(clip_lock); apply_foreign(); return clip_owner; }
static WINAPI __attribute__((noinline, cold)) HWND get_open_clipboard_window_shm(void)
{
    ShmClipHdr shdr{};
    if (shm_read_hdr(&shdr) && (shdr.flags & CLIP_SHM_F_OPEN)) return hwnd_from32(shdr.open_hwnd);
    return nullptr;
}
static WINAPI TT_NOSP HWND tt_GetOpenClipboardWindow(void)
{
    {
        tt::ScopedLock l(clip_lock);
        if (clip_open_tid) return clip_open_wnd;
    }
    return get_open_clipboard_window_shm();
}
static WINAPI BOOL tt_AddClipboardFormatListener(HWND h)
{
    if (!is_valid_wnd(h)) { tt_set_last_error(1400 /* ERROR_INVALID_WINDOW_HANDLE */); return FALSE; }
    {
        tt::SysvScopedLock l(clip_lock);
        for (HWND x : clip_listeners) if (x == h) { tt_set_last_error(87 /* ERROR_INVALID_PARAMETER */); return FALSE; }
        if (!tt::try_vec_grow(clip_listeners, clip_listeners.size() + 1)) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        clip_listeners.push_back(h);
        clip_listeners_bloom.add_locked((uintptr_t)h);
    }
    uint32_t h32 = hwnd32(h);
    shm_update_listeners([&](std::vector<uint32_t> &lst) {
        shm_prune_dead_listeners(lst);
        for (uint32_t x : lst) if (x == h32) return;
        if (tt::try_vec_grow(lst, lst.size() + 1)) lst.push_back(h32);
    });
    return TRUE;
}
static WINAPI BOOL tt_RemoveClipboardFormatListener(HWND h)
{
    if (!is_valid_wnd(h)) { tt_set_last_error(1400 /* ERROR_INVALID_WINDOW_HANDLE */); return FALSE; }
    bool found = false;
    {
        tt::SysvScopedLock l(clip_lock);
        for (size_t k = 0; k < clip_listeners.size(); k++) {
            if (clip_listeners[k] == h) {
                clip_listeners[k] = clip_listeners.back();
                clip_listeners.pop_back();
                clip_listeners_bloom.remove_locked((uintptr_t)h);
                found = true;
                break;
            }
        }
    }
    if (!found) { tt_set_last_error(87); return FALSE; }
    uint32_t h32 = hwnd32(h);
    shm_update_listeners([&](std::vector<uint32_t> &lst) {
        lst.erase(std::remove(lst.begin(), lst.end(), h32), lst.end());
    });
    return TRUE;
}
/* the clipboard viewer chain (pre-Vista API): the first viewer gets WM_DRAWCLIPBOARD and passes it on */
static WINAPI HWND tt_SetClipboardViewer(HWND h)
{
    if (!is_valid_wnd(h)) { tt_set_last_error(1400); return nullptr; }
    HWND prev = nullptr, owner = nullptr;
    { tt::SysvScopedLock l(clip_lock); prev = clip_viewer; set_clip_viewer_locked(h); owner = clip_owner; }
    uint32_t h32 = hwnd32(h), prev32 = 0;
    shm_update_hdr([&](ShmClipHdr &hdr) {
        prev32 = hdr.viewer_hwnd;
        hdr.viewer_hwnd = h32;
    });
    shm_update_listeners([](std::vector<uint32_t> &lst) { shm_prune_dead_listeners(lst); });
    if (!prev && prev32 && prev32 != h32) {
        HWND sp = hwnd_from32(prev32);
        if (is_valid_wnd(sp)) prev = sp;
    }
    draw_clipboard(h, owner);
    return prev;
}
static WINAPI __attribute__((noinline, cold)) HWND get_clipboard_viewer_shm(void)
{
    ShmClipHdr shdr{};
    if (shm_read_hdr(&shdr) && shdr.viewer_hwnd) {
        HWND v = hwnd_from32(shdr.viewer_hwnd);
        if (is_valid_wnd(v)) return v;
    }
    return nullptr;
}
static WINAPI TT_NOSP HWND tt_GetClipboardViewer(void)
{
    {
        tt::ScopedLock l(clip_lock);
        if (clip_viewer) return clip_viewer;
    }
    return get_clipboard_viewer_shm();
}
static WINAPI BOOL tt_ChangeClipboardChain(HWND remove, HWND next)
{
    if (!is_valid_wnd(remove) || (next && !is_valid_wnd(next))) { tt_set_last_error(1400); return FALSE; }
    HWND first = nullptr;
    {
        tt::SysvScopedLock l(clip_lock);
        first = clip_viewer;
        if (remove == clip_viewer) set_clip_viewer_locked(next);
    }
    uint32_t r32 = hwnd32(remove), n32 = hwnd32(next), sf32 = 0;
    shm_update_hdr([&](ShmClipHdr &hdr) {
        sf32 = hdr.viewer_hwnd;
        if (hdr.viewer_hwnd == r32) hdr.viewer_hwnd = n32;
    });
    if (!first && sf32) first = hwnd_from32(sf32);
    if (!first || (!tt_window_get(first) && !tt_xwin_owner(first, nullptr)) || first == remove) return FALSE;
    return (BOOL)U32("SendMessageW", LRESULT (WINAPI *)(HWND, UINT, WPARAM, LPARAM))(first, 0x030D /* WM_CHANGECBCHAIN */, (WPARAM)remove, (LPARAM)next);
}


/* ---- files dropped from other clients (drag and drop, wayland.cpp) ---- */
namespace {
struct drop_post { HWND target; tt::TryBuf uris; POINT pt; };
void deliver_drop(void *p)
{
    drop_post *d = (drop_post *)p;
    std::string files = hdrop_from_urilist(std::string_view(d->uris.data() ? d->uris.data() : "", d->uris.size()));
    tt_window *w = tt_window_get(d->target);
    if (w && !files.empty()) {
        /* DROPFILES.pt in the target's client coordinates; fNC when outside its client area */
        LONG ox = 0, oy = 0; tt_window_client_origin(w, &ox, &oy);
        LONG x = d->pt.x - ox, y = d->pt.y - oy;
        BOOL nc = x < 0 || y < 0 || x >= w->client.right - w->client.left || y >= w->client.bottom - w->client.top;
        memcpy(&files[4], &x, 4); memcpy(&files[8], &y, 4); memcpy(&files[12], &nc, 4);
        HANDLE g = global_from(files.data(), files.size());
        if (g && !U32("PostMessageW", BOOL (WINAPI *)(HWND, UINT, WPARAM, LPARAM))(d->target, 0x0233 /* WM_DROPFILES */, (WPARAM)g, 0)) global_free(g);
    }
    delete d;
}
}
/* helper thread: the dropped text/uri-list goes to the target window's thread as WM_DROPFILES */
void tt_user_on_drop_files(HWND target, tt::TryBuf &&uri_list, POINT screen)
{
    tt_window *w = tt_window_get(target);
    if (!w || !w->thread) return;
    drop_post *d = new (std::nothrow) drop_post{ target, std::move(uri_list), screen };
    if (!d) return;
    if (!tt_post_thread_call(w->thread, deliver_drop, d)) delete d;
}
/* the same conversion for tests and shell32: an HDROP from a text/uri-list */
HANDLE tt_hdrop_from_uri_list(const char *uris)
{
    std::string files = hdrop_from_urilist(uris ? uris : "");
    return files.empty() ? nullptr : global_from(files.data(), files.size());
}

/* test hook (TITANIA_TEST_HOOKS=1), op 0: p: see test_gap, NULL turns it off   1: mirrors a foreign text to the other processes, as
 * the bridge does   2: p: another process has the shared file locked, NULL: not any more   3: someone else asks for our selection as
 * MIME type p   4: waits p ms for the end of what 3 gives: its length, -1: not at its end */
static WINAPI LONG tt_TitaniaClipTest(int op, void *p)
{
    static int lock_fd = -1, read_fd = -1;
    const char *e = getenv("TITANIA_TEST_HOOKS");
    if (!e || e[0] != '1') return -2;
    struct MockEntryHost {
        std::string mime, data;
        uint32_t len = 0, delay_ms = 0, flags = 0, reads = 0;
    };
    struct MockStateHost {
        pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
        uint32_t total_reads = 0;
        std::vector<MockEntryHost> entries;
    };
    static MockStateHost mock;
    struct ClipMockEntryGuest {
        const char *mime;
        const char *data;
        uint32_t len, delay_ms, flags, reads;
    };
    struct ClipMockCfgGuest {
        uint32_t count, total_reads;
        ClipMockEntryGuest entries[8];
    };
    struct ClipOfferArgGuest {
        const char *mimes;
        uint32_t pending_gen, out_decided, out_take_foreign, clear_queued_hash;
    };
    auto split_mimes = [](const char *s) {
        std::vector<std::string> v;
        if (!s || !*s) return v;
        const char *cur = s;
        for (;;) {
            const char *bar = strchr(cur, '|');
            if (!bar) { v.emplace_back(cur); break; }
            v.emplace_back(cur, (size_t)(bar - cur));
            cur = bar + 1;
        }
        return v;
    };
    if (op == 0) clip_test_gaps = (volatile LONG *)p;
    else if (op == 1) {
        std::string t((const char *)u"mirror", 14);
        return publish_clip_shm(bridge_blob(0, &t), 0, -1, 1, 1, true) != 0;
    } else if (op == 2) {
        char name[128];
        if (lock_fd < 0 && (!tt_session_shm_name(name, sizeof name, CLIP_SHM_NAME, nullptr) || (lock_fd = tt_session_shm_open(name)) < 0)) return -3;
        return lock_clip_shm(lock_fd, p ? F_WRLCK : F_UNLCK);
    } else if (op == 3) {
        int fd[2];
        if (pipe2(fd, O_CLOEXEC)) return -3;
        if (read_fd >= 0) close(read_fd);
        read_fd = fd[0];
        tt_user_on_clip_send((const char *)p, fd[1]);
    } else if (op == 4) {
        char *b = (char *)malloc(4096);
        if (!b) return -3;
        for (LONG n = 0;;) {
            if (tt_poll_fd_eintr(read_fd, POLLIN, (int)(intptr_t)p) <= 0) { free(b); return -1; }
            ssize_t k = tt_read_some_fd(read_fd, b, 4096);
            if (k <= 0) { free(b); return n; }
            n += (LONG)k;
        }
    } else if (op == 10) {
        if (!p) {
            tt_wl_clip_set_test_reader(nullptr);
            tt::SysvScopedLock ml(mock.mu);
            mock.entries.clear();
            mock.total_reads = 0;
            return 0x14400010;
        }
        ClipMockCfgGuest g{};
        if (!tt_peek_copy(&g, p, sizeof g) || g.count > 8) return -3;
        std::vector<MockEntryHost> staged;
        if (!tt::try_vec_grow(staged, g.count)) return -4;
        for (uint32_t i = 0; i < g.count; i++) {
            MockEntryHost me;
            if (g.entries[i].mime && !tt_peek_guest_astr(g.entries[i].mime, me.mime)) return -3;
            me.len = g.entries[i].len;
            me.delay_ms = g.entries[i].delay_ms;
            me.flags = g.entries[i].flags;
            if (!(me.flags & 4u) && g.entries[i].data && me.len) {
                if (!tt::try_str_reset_resize(me.data, me.len)) return -4;
                if (!tt_peek_copy(&me.data[0], g.entries[i].data, me.len)) return -3;
            }
            staged.push_back(std::move(me));
        }
        {
            tt::SysvScopedLock ml(mock.mu);
            mock.entries.swap(staged);
            mock.total_reads = 0;
        }
        tt_wl_clip_set_test_reader([](const char *mime, tt::TryBuf &out, int timeout_ms, size_t cap) -> bool {
            uint32_t delay_ms = 0, flags = 0, len = 0, call_num = 0;
            std::string data;
            bool found = false;
            {
                tt::SysvScopedLock ml(mock.mu);
                mock.total_reads++;
                for (MockEntryHost &me : mock.entries) {
                    if (mime && me.mime == mime) {
                        call_num = ++me.reads;
                        delay_ms = me.delay_ms;
                        flags = me.flags;
                        len = me.len;
                        data = me.data;
                        found = true;
                        break;
                    }
                }
            }
            if (!found) return false;
            if (delay_ms) {
                uint32_t wait_ms = ((flags & 1u) && timeout_ms > 0 && delay_ms > (uint32_t)timeout_ms) ? (uint32_t)timeout_ms : delay_ms;
                struct timespec req = { (time_t)(wait_ms / 1000), (long)((wait_ms % 1000) * 1000000L) };
                while (nanosleep(&req, &req) < 0 && errno == EINTR) {}
            }
            if (flags & 1u /* MOCK_FAIL */) return false;
            if ((flags & 2u /* MOCK_ONE_SHOT */) && call_num > 1) return false;
            if (flags & 4u /* MOCK_LARGE_5M */) {
                if (cap && len > cap) return false;
                char *chunk = (char *)malloc(4096);
                if (!chunk) return false;
                memset(chunk, 'A', 4096);
                uint32_t done = 0;
                while (done < len) {
                    uint32_t step = (len - done) < 4096u ? (len - done) : 4096u;
                    if (done == 0) chunk[0] = 'B';
                    if (done + step == len) chunk[step - 1] = 'Z';
                    if (!out.append(chunk, step)) { free(chunk); return false; }
                    if (done == 0) chunk[0] = 'A';
                    if (done + step == len) chunk[step - 1] = 'A';
                    done += step;
                }
                free(chunk);
                return true;
            }
            if (cap && data.size() > cap) return false;
            return out.append(data.data(), data.size());
        });
        return 0x14400010;
    } else if (op == 11) {
        ClipOfferArgGuest a{};
        if (!p || !tt_peek_copy(&a, p, sizeof a)) return -3;
        tt_user_on_clip_offer(split_mimes(a.mimes), a.pending_gen);
        return 0x14400011;
    } else if (op == 12) {
        int ms = (int)(intptr_t)p;
        int64_t end = clip_mono_ns() + (int64_t)(ms > 0 ? ms : 1000) * 1000000LL;
        for (;;) {
            {
                tt::SysvScopedLock l(clip_lock);
                if (!bridge_running && !resend_pending) return 0x14400012;
            }
            if (clip_mono_ns() >= end) return 0;
            struct timespec ts = { 0, 2000000 };
            while (nanosleep(&ts, &ts) < 0 && errno == EINTR && clip_mono_ns() < end) {}
        }
    } else if (op == 13) {
        static std::vector<std::string> gap_mimes;
        if (!p) {
            clip_test_apply_gap_fn = nullptr;
            gap_mimes.clear();
            return 0x14400013;
        }
        gap_mimes = split_mimes((const char *)p);
        clip_test_apply_gap_fn = []() {
            clip_test_apply_gap_fn = nullptr;
            tt_user_on_clip_offer(gap_mimes, 0);
        };
        return 0x14400013;
    } else if (op == 14) {
        ClipOfferArgGuest a{};
        if (!p || !tt_peek_copy(&a, p, sizeof a)) return -3;
        static uint32_t dec_seen = 0, dec_take = 0;
        dec_seen = 0; dec_take = 0;
        if (a.clear_queued_hash) {
            tt::SysvScopedLock l(clip_lock);
            queued_foreign_hash = 0;
        }
        clip_test_decide_fn = [](uint32_t /*gen*/, bool take_foreign) -> bool {
            dec_seen = 1;
            dec_take = take_foreign ? 1u : 0u;
            return true;
        };
        tt_user_on_clip_offer(split_mimes(a.mimes), a.pending_gen);
        clip_test_decide_fn = nullptr;
        a.out_decided = dec_seen;
        a.out_take_foreign = dec_take;
        if (!tt_poke_copy(p, &a, sizeof a)) return -3;
        return 0x14400014;
    } else if (op == 15) {
        return tt_wl_clip_paste_test((int)(intptr_t)p);
    } else if (op == 16) {
        ClipMockCfgGuest g{};
        if (!p || !tt_peek_copy(&g, p, sizeof g)) return -3;
        {
            tt::SysvScopedLock ml(mock.mu);
            g.total_reads = mock.total_reads;
            for (uint32_t i = 0; i < g.count && i < mock.entries.size() && i < 8; i++)
                g.entries[i].reads = mock.entries[i].reads;
        }
        if (!tt_poke_copy(p, &g, sizeof g)) return -3;
        return 0x14400016;
    } else if (op == 17) {
        /* Run tt_user_on_clip_offer on a native TEB-less thread (mirrors Wayland event thread). */
        ClipOfferArgGuest a{};
        if (!p || !tt_peek_copy(&a, p, sizeof a)) return -3;
        struct OfferJob { std::vector<std::string> mimes; uint32_t pgen; };
        OfferJob *job = new (std::nothrow) OfferJob{ split_mimes(a.mimes), a.pending_gen };
        if (!job) return -3;
        pthread_t th;
        if (pthread_create(&th, nullptr, [](void *arg) -> void * {
            OfferJob *j = (OfferJob *)arg;
            tt_user_on_clip_offer(j->mimes, j->pgen);
            delete j;
            return nullptr;
        }, job)) {
            delete job;
            return -3;
        }
        pthread_join(th, nullptr);
        return 0x14400017;
    }
    return 1;
}

TT_EXPORTS("user32", user32_clipboard,
    TT_X(TitaniaClipTest),
    TT_X(OpenClipboard), TT_X(CloseClipboard), TT_X(EmptyClipboard), TT_X(SetClipboardData), TT_X(GetClipboardData),
    TT_X(IsClipboardFormatAvailable), TT_X(CountClipboardFormats), TT_X(EnumClipboardFormats), TT_X(RegisterClipboardFormatW),
    TT_X(RegisterClipboardFormatA), TT_X(GetClipboardFormatNameW), TT_X(GetClipboardFormatNameA), TT_X(GetClipboardSequenceNumber),
    TT_X(GetClipboardOwner), TT_X(GetOpenClipboardWindow), TT_X(AddClipboardFormatListener), TT_X(GetClipboardViewer), TT_X(RemoveClipboardFormatListener),
    TT_X(SetClipboardViewer), TT_X(ChangeClipboardChain), TT_X(GetPriorityClipboardFormat), TT_X(GetUpdatedClipboardFormats))
