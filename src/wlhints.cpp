/*
 * user32's side of the optional Wayland window hints (wayland.cpp has the protocol objects):
 * test hooks (TITANIA_TEST_HOOKS=1) for the pointer warp and the hints a toplevel carries.
 */
#include "user.h"
#include "user_focus.h"
#include <algorithm>
#include <math.h>
#include <pthread.h>
#include <string>
#include <sys/eventfd.h>
#include <unistd.h>

#define TT_CACHED_FN(dll, name) ({ static void *slot_ = nullptr; tt_cached_builtin(&slot_, "" dll, "" name); })
#define U32_FN(name) TT_CACHED_FN("user32", name)

/* ------------------------------------------------------------------ the window icon
 *
 * WM_SETICON/WM_GETICON as DefWindowProc keeps them (Wine's win32u semantics: ICON_SMALL2 is the
 * small icon, or one made from the big icon when there is no small one), and the Wayland toplevel's
 * icon from them: the big icon (else the class hIcon) and the small one (else the class hIconSm), each
 * at its own size, plus every size the compositor prefers, scaled from the closest larger image. */
struct src_image { int w, h; std::vector<uint32_t> px; };
/* a square copy, the image centred on transparency */
static tt_wl_icon_image squared(const src_image &s)
{
    int n = std::max(s.w, s.h), ox = (n - s.w) / 2, oy = (n - s.h) / 2;
    tt_wl_icon_image r{ n, std::vector<uint32_t>((size_t)n * n, 0) };
    for (int y = 0; y < s.h; y++) std::copy(s.px.begin() + (size_t)y * s.w, s.px.begin() + (size_t)(y + 1) * s.w, r.px.begin() + (size_t)(y + oy) * n + ox);
    return r;
}
static bool icon_dim_ok(int w, int h)
{
    if (w <= 0 || h <= 0) return false;
    uint64_t sq = (uint64_t)std::max(w, h);
    return sq <= 23170u && sq * sq * 4ull <= (uint64_t)INT32_MAX;   /* wl_shm_create_pool int32_t wire limit */
}
/* area-averaged scaling of a square premultiplied image */
static tt_wl_icon_image scaled(const tt_wl_icon_image &s, int d)
{
    tt_wl_icon_image r{ d, std::vector<uint32_t>((size_t)d * d) };
    double k = (double)s.size / d;
    for (int dy = 0; dy < d; dy++) for (int dx = 0; dx < d; dx++) {
        double y0 = dy * k, y1 = (dy + 1) * k, x0 = dx * k, x1 = (dx + 1) * k, acc[4] = { 0, 0, 0, 0 }, wsum = 0;
        for (int sy = (int)y0; sy < s.size && sy < y1; sy++) {
            double wy = std::min(y1, sy + 1.0) - std::max(y0, (double)sy);
            for (int sx = (int)x0; sx < s.size && sx < x1; sx++) {
                double wgt = wy * (std::min(x1, sx + 1.0) - std::max(x0, (double)sx));
                uint32_t p = s.px[(size_t)sy * s.size + sx];
                for (int c = 0; c < 4; c++) acc[c] += wgt * (double)((p >> (8 * c)) & 255);
                wsum += wgt;
            }
        }
        uint32_t o = 0;
        for (int c = 0; c < 4; c++) o |= (uint32_t)std::min(255L, lround(wsum > 0 ? acc[c] / wsum : 0)) << (8 * c);
        r.px[(size_t)dy * d + dx] = o;
    }
    return r;
}
bool tt_cursoricon_is_application(HICON h);   /* cursoricon.cpp */
void tt_cursoricon_exe_icons(void (*cb)(int w, int h, const uint32_t *px, void *ctx), void *ctx);   /* cursoricon.cpp */
extern std::string tt_wl_app_id(void);   /* wayland_surface.cpp */
extern int tt_wl_test_h17b12(void);      /* wayland_surface.cpp */
extern int tt_wl_test_h18a_popup(tt_window *w);    /* wayland_popup.cpp */
extern int tt_wl_test_h18a_surface(tt_window *w);  /* wayland_surface.cpp */
extern int tt_wl_test_h18a_input(tt_window *w);    /* wayland_input.cpp */
extern int tt_wl_test_h18a_monitors(void);         /* wayland.cpp */
extern int tt_wl_test_h24_input(tt_window *w);     /* wayland_input.cpp */
extern int tt_wl_test_h24_foreign(HWND h);         /* wayland_foreign.cpp */
extern int tt_wl_test_sj_wsi(tt_window *w);        /* wayland_popup.cpp */
extern int tt_wl_test_sj_inspect_window(tt_window *w); /* wayland_popup.cpp */
extern int tt_gl_test_sj_wsi(HDC dc);              /* opengl.cpp */
extern int tt_vk_test_sj_wsi(HWND h);              /* vulkan.cpp */

std::vector<tt_wl_icon_image> tt_wlhints_icon_scale(const std::vector<tt_wl_icon_image> &native_in, const std::vector<int> &sizes)
{
    std::vector<tt_wl_icon_image> out = native_in;
    if (out.empty()) return out;
    std::sort(out.begin(), out.end(), [](const tt_wl_icon_image &a, const tt_wl_icon_image &b) { return a.size < b.size; });
    size_t native = out.size();
    for (int want : sizes) {
        if (!icon_dim_ok(want, want)) continue;
        bool have = false;
        for (const tt_wl_icon_image &o : out) have |= o.size == want;
        if (have) continue;
        size_t from = native - 1;   /* the smallest image at least as large, else the largest */
        for (size_t i = 0; i < native; i++) if (out[i].size >= want) { from = i; break; }
        out.push_back(scaled(out[from], want));
    }
    return out;
}

static pthread_once_t exe_icon_once = PTHREAD_ONCE_INIT;
static std::vector<tt_wl_icon_image> *exe_icon_cache;
static void exe_icon_collect(int w, int h, const uint32_t *px, void *ctx)
{
    auto *v = (std::vector<tt_wl_icon_image> *)ctx;
    if (!icon_dim_ok(w, h) || !px) return;
    src_image s{ w, h, std::vector<uint32_t>(px, px + (size_t)w * (size_t)h) };
    tt_wl_icon_image q = squared(s);
    for (const tt_wl_icon_image &o : *v) if (o.size == q.size) return;
    v->push_back(std::move(q));
}
static void exe_icon_init(void)
{
    auto *v = new (std::nothrow) std::vector<tt_wl_icon_image>;
    if (!v) return;
    tt_cursoricon_exe_icons(exe_icon_collect, v);
    exe_icon_cache = v;
}
static const std::vector<tt_wl_icon_image> &exe_fallback_icons(void)
{
    pthread_once(&exe_icon_once, exe_icon_init);
    static const std::vector<tt_wl_icon_image> empty;
    return exe_icon_cache ? *exe_icon_cache : empty;
}
/* the native (unscaled) images for the toplevel from its icons, falling back to the main .exe's embedded RT_GROUP_ICON */
static std::vector<tt_wl_icon_image> icon_images_native(tt_window *w)
{
    HICON big = w->icon_big ? w->icon_big : w->cls ? w->cls->icon : nullptr;
    HICON small = w->icon_small2 ? w->icon_small2 : w->icon_small;
    if (!small && w->cls) small = w->cls->icon_sm ? w->cls->icon_sm : w->cls->icon_sm_intern;
    std::vector<tt_wl_icon_image> out;
    for (HICON h : { big, small }) {
        src_image s;
        /* the system's "some application" picture says less than the program's embedded or desktop icon */
        if (h && tt_cursoricon_is_application(h)) continue;
        if (h && tt_cursoricon_pixels(h, s.px, &s.w, &s.h) && icon_dim_ok(s.w, s.h)) {
            tt_wl_icon_image q = squared(s);
            bool dup = false;
            for (const tt_wl_icon_image &o : out) dup |= o.size == q.size;
            if (!dup) out.push_back(std::move(q));
        }
    }
    if (out.empty()) out = exe_fallback_icons();
    std::sort(out.begin(), out.end(), [](const tt_wl_icon_image &a, const tt_wl_icon_image &b) { return a.size < b.size; });
    return out;
}
static std::vector<tt_wl_icon_image> icon_images(tt_window *w)
{
    return tt_wlhints_icon_scale(icon_images_native(w), tt_wl_icon_sizes());
}
static void update_icon(tt_window *w)
{
    if (!w || !w->wl || w->wl_popup || !tt_wl_icon_supported()) return;   /* xdg_popups carry no icon */
    tt_wl_set_icon(w->wl, icon_images_native(w));
}
static HICON small_from_big(HICON big)
{
    typedef HANDLE (WINAPI *ci_t)(HANDLE, UINT, int, int, UINT);
    typedef int (WINAPI *gsm_t)(int);
    gsm_t gsm = (gsm_t)U32_FN("GetSystemMetrics");
    return (HICON)((ci_t)U32_FN("CopyImage"))(big, 1 /* IMAGE_ICON */, gsm(49 /* SM_CXSMICON */), gsm(50 /* SM_CYSMICON */), 0);
}
static void destroy_icon(HICON h) { if (h) ((BOOL (WINAPI *)(HICON))U32_FN("DestroyIcon"))(h); }
LRESULT tt_wlhints_set_icon(tt_window *w, WPARAM type, HICON icon)
{
    HICON ret;
    switch (type) {
    case 0:   /* ICON_SMALL */
        ret = w->icon_small;
        if (ret && !icon && w->icon_big) w->icon_small2 = small_from_big(w->icon_big);   /* the small one goes: made from the big one */
        else if (icon && w->icon_small2) { destroy_icon(w->icon_small2); w->icon_small2 = nullptr; }
        w->icon_small = icon;
        break;
    case 1:   /* ICON_BIG */
        ret = w->icon_big;
        if (w->icon_small2) { destroy_icon(w->icon_small2); w->icon_small2 = nullptr; }
        if (icon && !w->icon_small) w->icon_small2 = small_from_big(icon);
        w->icon_big = icon;
        break;
    default: return 0;   /* ICON_SMALL2 and others set nothing */
    }
    update_icon(w);
    return (LRESULT)ret;
}
/* DestroyWindow: the small icon made from the big one is the window's own (it outlived the window) */
void tt_wlhints_destroyed(tt_window *w)
{
    if (w && w->icon_small2) { destroy_icon(w->icon_small2); w->icon_small2 = nullptr; }
}
LRESULT tt_wlhints_get_icon(tt_window *w, WPARAM type)
{
    switch (type) {
    case 0: return (LRESULT)w->icon_small;
    case 1: return (LRESULT)w->icon_big;
    case 2: return (LRESULT)(w->icon_small ? w->icon_small : w->icon_small2);   /* ICON_SMALL2 */
    }
    return 0;
}
/* a class icon changed: its windows' toplevels follow */
static BOOL WINAPI class_icon_cb(HWND h, LPARAM lp)
{
    tt_window *w = tt_window_get(h);
    if (w && w->cls == (tt_class *)lp) update_icon(w);
    return TRUE;
}
void tt_wlhints_class_icon(tt_class *c)
{
    if (!c || !tt_wl_icon_supported()) return;
    ((BOOL (WINAPI *)(BOOL (WINAPI *)(HWND, LPARAM), LPARAM))U32_FN("EnumWindows"))(class_icon_cb, (LPARAM)c);
}
/* ------------------------------------------------------------------ owned windows
 * The owner's toplevel becomes the xdg parent; a dialog (#32770) or a window whose owner is disabled
 * (DialogBox, MessageBox, modal loops) is a dialog, modal while the owner is disabled. */
/* the top-level window that owns w: an owner given as a child window is its top-level ancestor
 * (Windows stores that one; Titania keeps the handle as given) */
static tt_window *owner_top(tt_window *w)
{
    tt_window *o = tt_window_get(w->owner);
    for (int i = 0; o && tt_is_child_style(o->style) && tt_window_get(o->parent) && i < 64; i++) o = tt_window_get(o->parent);
    return o;
}
static void update_owner(tt_window *w)
{
    if (!w || !w->wl || w->wl_popup || tt_is_child(w)) return;
    tt_window *o = owner_top(w);
    struct tt_wl_window *ow = o && o != w && o->wl && !o->wl_popup ? o->wl : nullptr;
    if (ow) o->owns_windows = true;
    static const char16_t dialog_class[] = u"#32770";
    bool dialog = w->cls && !memcmp(w->cls->name, dialog_class, sizeof dialog_class);
    tt_wl_set_owner(w->wl, ow, dialog, ow && !o->enabled && !tt_window_is_click_through(w));
}
static BOOL WINAPI owned_cb(HWND h, LPARAM lp)
{
    tt_window *w = tt_window_get(h);
    if (w && w->visible && w->owner && owner_top(w) == (tt_window *)lp) update_owner(w);
    return TRUE;
}
/* EnableWindow changed w's state: the windows it owns are modal dialogs or not. Only top-level
 * windows that own a mapped window look (dialog controls are enabled and disabled all the time;
 * EnumWindows scans the window table) */
void tt_wlhints_enabled_changed(tt_window *w)
{
    if (!w || tt_is_child(w) || !w->owns_windows || !tt_wl_available()) return;
    ((BOOL (WINAPI *)(BOOL (WINAPI *)(HWND, LPARAM), LPARAM))U32_FN("EnumWindows"))(owned_cb, (LPARAM)w);
}
static bool is_tooltip_class(const tt_window *w)
{
    if (!w || !w->cls) return false;
    static const char16_t tip[] = u"tooltips_class32";
    for (size_t i = 0; i < sizeof(tip) / sizeof(tip[0]); i++) {
        char16_t a = w->cls->name[i], b = tip[i];
        if (a >= u'A' && a <= u'Z') a = (char16_t)(a + (u'a' - u'A'));
        if (a != b) return false;
    }
    return true;
}
void tt_wlhints_owner_changed(tt_window *w)
{
    if (!w) return;
    if (w->wl_popup && w->wl) {
        tt_window *o = owner_top(w);
        struct tt_wl_window *ow = o && o != w ? __atomic_load_n(&o->wl, __ATOMIC_ACQUIRE) : nullptr;
        tt_wl_set_popup_parent(w->wl, ow);
        return;
    }
    if (w->visible) update_owner(w);
}

/* ShowWindow is about to map w's toplevel: the first mapping takes the icons (later ones keep the
 * images made then: an icon the application destroyed after WM_SETICON still shows) */
void tt_wlhints_before_show(tt_window *w)
{
    if (w->wl && !tt_wl_icon_known(w->wl)) update_icon(w);
    if (w->wl_popup && w->wl) {
        if (w->owner) {
            tt_window *o = owner_top(w);
            struct tt_wl_window *ow = o && o != w ? __atomic_load_n(&o->wl, __ATOMIC_ACQUIRE) : nullptr;
            tt_wl_set_popup_parent(w->wl, ow);
        } else if (!is_tooltip_class(w)) {
            tt_wl_set_popup_parent(w->wl, nullptr);
        }
    }
    update_owner(w);
    tt_layered_sync_input_region(w);
}

static bool hooks_on(void) { const char *e = getenv("TITANIA_TEST_HOOKS"); return e && e[0] == '1'; }

/* pointer input through the compositor (op 0 absolute, 1 relative, 2/3 left button down/up); FALSE
 * without test hooks or without the compositor's fake input */
static WINAPI BOOL tt_TitaniaWlTestFakePointer(int op, int x, int y) { return hooks_on() && tt_wl_test_fake_pointer(op, x, y); }
/* pointer warps sent, locked-pointer hints sent, warps whose sync has not returned; -1 without hooks */
static WINAPI int tt_TitaniaWlTestWarps(int *hints, int *pending)
{
    if (!hooks_on()) return -1;
    int h = 0, p = 0, n = tt_wl_test_warps(&h, &p);
    if (hints) *hints = h;
    if (pending) *pending = p;
    return n;
}

/* what a toplevel's Wayland surface carries: 0 its content-type-v1 type (0 none), 1 its shortcuts
 * inhibitor (0 none, 1 inactive, 2 active, 3 none: the user deactivated it; 0x10: the compositor
 * deactivates it now, as its escape shortcut would, then the state; 0x11: the same with the keyboard
 * leaving in the same read, as a compositor may send it on a focus change), 2 the images of its icon (0 the default icon), 3 its set_icon
 * requests, 4 owned-window state (1 xdg parent, 2 xdg_dialog_v1, 4 modal), 5 FlashWindow attention requests,
 * 6 xdg_activation activate requests sent for them (the token arrived), 7 the compositor has xdg_activation_v1, 8 focus tokens
 * asked for it (SetForegroundWindow/BringWindowToTop with our input serial), 9 activate requests made with them, 10 it has the keyboard focus,
 * 11/12 the compositor's wl_keyboard.leave/enter for it, then 1: another program is taken to be in front; any h:
 * 0x40 activate requests made with the launcher's XDG_ACTIVATION_TOKEN, 0x41 that token is still unused, 0x42 tokens made
 * for child processes, 0x43 tokens asked for them; 0x20 (any h): the icon
 * image sets alive in the process, 0x30: the pointer enters h (as the backend reports it; also
 * without a Wayland surface), 0x100 + size: the centre pixel of its icon image of that size; -1 without hooks or
 * for a window without a Wayland toplevel */
extern int tt_imm_test_text_input_wanted(HWND h);
extern int tt_wl_test_text_input(struct tt_wl_window *ww);
extern int tt_wl_test_tray_classify(const tt_window *w);
extern int tt_wl_test_h66_wsi(void);
extern int tt_wl_test_h67_wsi(tt_window *w);
extern "C" int32_t tt_d3dkmt_host_share_fd(int fd, uint32_t kind, const void *meta, size_t meta_sz, void **out_nt_or_kmt);
extern "C" int tt_d3dkmt_host_open_fd(void *nt_or_kmt, void *meta_out, size_t *meta_sz);
extern "C" void tt_d3dkmt_host_release_kmt(void *kmt_handle);

static WINAPI int tt_TitaniaWlTestHints(HWND h, int what)
{
    if (what == 0x20) return hooks_on() ? tt_wl_test_icon(nullptr, 2) : -1;
    if (what >= 0x40 && what <= 0x43) return hooks_on() ? tt_wl_test_activate(nullptr, what == 0x43 ? 6 : what - 0x40 + 2) : -1;
    if (what == 0x45) return hooks_on() ? tt_wl_test_layer(nullptr, 1) : -1;
    if (what == 0x48) return hooks_on() ? tt_wl_test_activate(nullptr, 7) : -1;
    if (what == 0x49) return hooks_on() ? tt_wl_test_activate(nullptr, 8) : -1;
    tt_window *w = hooks_on() ? tt_window_get(h) : nullptr;
    if (what == 0x4C) return hooks_on() ? tt_wl_test_layer(w ? w->wl : nullptr, 6) : -1;
    if (what == 0x4F) return hooks_on() ? tt_wl_test_keyboard(nullptr, false) : -1;
    if (what == 0x50) return hooks_on() ? tt_imm_test_text_input_wanted(h) : -1;
    if (what == 0x51) return hooks_on() ? tt_wl_test_text_input(w ? w->wl : nullptr) : -1;
    if (what == 0x57) { if (!hooks_on()) return -1; tt_wl_note_tray_menu(); return 1; }
    if (what == 0x58) return hooks_on() ? tt_wl_test_tray_classify(nullptr) : -1;
    if (what == 0x59) return hooks_on() && w ? tt_wl_test_tray_classify(w) : -1;
    if (what == 0x5A) { if (!hooks_on()) return -1; tt_wl_set_tray_activation_token("titania-test-tray-token"); return 1; }
    if (what == 0x5B) return hooks_on() && w && w->wl ? (tt_wl_layer_update(w->wl) ? 1 : 0) : -1;
    if (what == 0x5F) return hooks_on() ? (tt_wl_may_activate() ? 1 : 0) : -1;
    if (what == 0x64) return hooks_on() ? tt_wl_test_h17b12() : -1;
    if (what == 0x65 && w) {
        return tt_wl_test_h18a_popup(w) | tt_wl_test_h18a_surface(w) |
               tt_wl_test_h18a_input(w) | tt_wl_test_h18a_monitors();
    }
    if (what == 0x66 && w) return tt_wl_test_h24_input(w);
    if (what == 0x67 && w) return tt_wl_test_h24_foreign(h);
    if (what == 0x68) return hooks_on() ? tt_wl_test_h66_wsi() : -1;
    if (what == 0x69) return hooks_on() && w ? tt_wl_test_h67_wsi(w) : -1;
    if (what == 0x6A) {
        if (!hooks_on()) return -1;
        int efd = eventfd(0, EFD_CLOEXEC);
        if (efd < 0) return -1;
        uint8_t init_meta[64];
        memset(init_meta, 0x5A, sizeof init_meta);
        void *kmt_h = nullptr;
        int32_t st = tt_d3dkmt_host_share_fd(efd, 2u /* TT_D3D_SHARE_MEM_KMT */, init_meta, sizeof init_meta, &kmt_h);
        close(efd);
        return st == 0 ? (int)(uintptr_t)kmt_h : -1;
    }
    if (what == 0x6B) {
        if (!hooks_on() || !h) return -1;
        uint8_t buf[4096];
        size_t sz = sizeof buf;
        int fd = tt_d3dkmt_host_open_fd((void *)h, buf, &sz);
        if (fd < 0) return -2;
        close(fd);
        size_t n = sz < sizeof buf ? sz : sizeof buf;
        if (n > 0) {
            uint8_t b0 = buf[0];
            for (size_t i = 1; i < n; i++) if (buf[i] != b0) return -3;
        }
        return (int)sz;
    }
    if (what == 0x6C) {
        if (!hooks_on() || !h) return -1;
        tt_d3dkmt_host_release_kmt((void *)h);
        return 1;
    }
    if (what == 0x6D) return hooks_on() && w ? tt_wl_test_sj_wsi(w) : -1;
    if (what == 0x6E) return hooks_on() && h ? tt_gl_test_sj_wsi((HDC)h) : -1;
    if (what == 0x6F) return hooks_on() ? tt_vk_test_sj_wsi(h) : -1;
    if (what == 0x70) return hooks_on() && w ? tt_wl_test_sj_inspect_window(w) : -1;
    if (what == 0x60 && w) return (int)icon_images(w).size();
    if (what >= 0x1000 && what <= 0x1400 && w) {
        int want = what - 0x1000;
        for (const tt_wl_icon_image &i : icon_images(w))
            if (i.size == want) return (int)i.px[(size_t)(i.size / 2) * i.size + i.size / 2];
        return 0;
    }
    if (what == 0x30 && w) { tt_user_on_pointer_enter(w, true); return 0; }   /* as the backend's wl_pointer.enter on h */
    if (what >= 0x7000 && what < 0x7200) return w && w->wl ? tt_wl_test_keyboard_move(w->wl, (uint32_t)(what - 0x7000)) : -1;   /* keyboard to h, evdev key held */
    if (!w || !w->wl) return -1;
    switch (what) {
    case 0: return tt_wl_test_content_type(w->wl);
    case 1: return tt_wl_test_inhibit(w->wl);
    case 0x10: return tt_wl_test_inhibit_deactivate(w->wl, false);
    case 0x11: return tt_wl_test_inhibit_deactivate(w->wl, true);
    case 2: return tt_wl_test_icon(w->wl, 0);
    case 3: return tt_wl_test_icon(w->wl, 1);
    case 4: return tt_wl_test_dialog(w->wl);
    case 5: return tt_wl_test_attention(w->wl, 0);
    case 6: return tt_wl_test_attention(w->wl, 1);
    case 7: return tt_wl_test_attention(w->wl, 2);
    case 8: return tt_wl_test_activate(w->wl, 0);
    case 9: return tt_wl_test_activate(w->wl, 1);
    case 10: return tt_wl_test_activate(w->wl, 5);
    case 11: return tt_wl_test_keyboard(w->wl, false);
    case 12: return tt_wl_test_keyboard(w->wl, true);
    case 13: return tt_wl_test_keyboard_dead(w->wl);
    case 0x44: return tt_wl_test_layer(w->wl, 0);
    case 0x46: return tt_wl_test_layer(w->wl, 2);
    case 0x47: return tt_wl_test_layer(w->wl, 3);
    case 0x4A: return tt_wl_test_layer(w->wl, 4);
    case 0x4B: return tt_wl_test_layer(w->wl, 5);
    case 0x4D: return tt_wl_test_layer(w->wl, 7);
    case 0x4E: return tt_wl_test_layer(w->wl, 8);
    case 0x52: return tt_wl_test_suspended(w->wl, 0);
    case 0x53: return tt_wl_test_suspended(w->wl, 1);
    case 0x54: return tt_wl_test_suspended(w->wl, 2);
    case 0x55: return tt_wl_test_layer(w->wl, 9);
    case 0x56: return tt_wl_test_layer(w->wl, 10);
    case 0x5C: return tt_wl_test_suspended(w->wl, 3);
    case 0x5D: return tt_wl_test_suspended(w->wl, 4);
    case 0x5E: return tt_wl_test_layer(w->wl, 11);
    }
    if (what >= 0x100) return tt_wl_test_icon(w->wl, what);
    return -1;
}

/* monitor hotplug without a compositor (ops: tt_wl_test_hotplug); 6: a tray click's cursor position at x, y. 0 without hooks */
extern uint32_t tt_wl_test_hotplug(int op, int w, int h);
static WINAPI DWORD tt_TitaniaWlTestHotplug(int op, int x, int y)
{
    if (!hooks_on()) return 0;
    if (op == 6) { tt_user_set_cursor_pos_hint(x, y); return 1; }
    return tt_wl_test_hotplug(op, x, y);
}

static WINAPI int tt_TitaniaWlTestAppId(char *buf, int cap)
{
    if (!hooks_on() || !buf || cap <= 0) return -1;
    NTSTATUS pst = 0;
    if (!tt_probe_write_range(buf, (size_t)cap, &pst)) return -1;
    std::string id = tt_wl_app_id();
    size_t n = std::min<size_t>(id.size(), (size_t)cap - 1);
    memcpy(buf, id.data(), n);
    buf[n] = 0;
    return (int)n;
}

TT_EXPORTS("user32", user32_wlhints, TT_X(TitaniaWlTestHotplug), TT_X(TitaniaWlTestFakePointer), TT_X(TitaniaWlTestWarps), TT_X(TitaniaWlTestHints), TT_X(TitaniaWlTestAppId))
