/* wayland_popup.cpp: popups (menus and tooltips), content-type-v1 (split from wayland.cpp) */
#include "wayland_internal.h"
#include "user_focus.h"
#include "util/try_alloc.h"
#include <sys/socket.h>
#include <unistd.h>
#include <unordered_set>

extern void *tt_wl_display(void);

/* ------------------------------------------------------------------ popups: menus and tooltips
 *
 * A popup window (class #32768 or tooltips_class32) owned by a shown window becomes an xdg_popup of
 * its owner's surface, so it can extend beyond the owner. Its place is relative to the parent surface:
 * the anchor is the window's top-left corner (as user32 computed it), the compositor may slide or flip
 * it to keep it on screen and reports the result (popup_configure), which user32 takes over. Menus
 * grab the pointer and keyboard (a click elsewhere dismisses them: popup_done); a nested menu must be
 * the child of the topmost grabbing popup, so it is parented there. */
static std::vector<struct tt_wl_window *> grab_stack;
static std::vector<struct tt_wl_window *> mapped_popups;   /* all mapped xdg_popups (grabbing + non-grabbing), under tt_wl_lock() */
static std::vector<struct tt_wl_window *> all_popups;      /* all live popup tt_wl_windows (including unmapped), under tt_wl_lock() */
int tt_wl::ngrab;
bool tt_wl::keyboard_grabbed_away;   /* the toplevel lost the keyboard to our own grabbing popup */
static int popup_unmap(struct tt_wl_window *ww, bool dismiss_grabs = false);
static void subsurface_map(struct tt_wl_window *ww, bool commit_parent);
static int subsurface_unmap(struct tt_wl_window *ww, bool dismiss_grabs, bool commit_parent);
static int replace_surface(struct tt_wl_window *ww, bool with_xdg_roles = true);
static void apply_popup_input_region(struct tt_wl_window *ww);
static void grab_remove(struct tt_wl_window *ww)
{
    auto it = std::find(grab_stack.begin(), grab_stack.end(), ww);
    if (it != grab_stack.end()) {
        grab_stack.erase(it);
        ngrab = (int)grab_stack.size();
    }
}
static void mapped_popup_add(struct tt_wl_window *ww)
{
    if (std::find(mapped_popups.begin(), mapped_popups.end(), ww) == mapped_popups.end() &&
        tt::try_vec_grow(mapped_popups, mapped_popups.size() + 1))
        mapped_popups.push_back(ww);
}
static void mapped_popup_remove(struct tt_wl_window *ww)
{
    mapped_popups.erase(std::remove(mapped_popups.begin(), mapped_popups.end(), ww), mapped_popups.end());
}
/* under the lock: unmap any grabbing popups above ww on grab_stack[] top-down (xdg_wm_base::not_the_topmost_popup) */
static void unmap_popups_above(struct tt_wl_window *ww, bool dismiss_grabs = false, int *lost_out = NULL)
{
    while (ngrab > 0) {
        int idx = -1;
        for (int i = 0; i < ngrab; i++) if (grab_stack[i] == ww) { idx = i; break; }
        if (idx < 0 || idx == ngrab - 1) break;
        int lost = popup_unmap(grab_stack[ngrab - 1], dismiss_grabs);
        if (lost_out) *lost_out |= (lost & 1);
    }
}
static bool popup_is_deact_unmapped(const struct tt_wl_window *p)
{
    return p && p->is_popup && !p->is_subsurface && !p->grab &&
           !(p->win && (p->win->exstyle & 0x00000008u /* WS_EX_TOPMOST */));
}
/* under the lock: unmap all live child popups (grabbing or non-grabbing) descended from parent, top-down.
 * keep_subsurfaces (the parent is minimized or suspended): shadow subsurfaces stay, as part of the parent's
 * window, but xdg_popups hanging off them go. only_non_topmost (Alt-Tab deactivation): keep subsurfaces,
 * grabbing popups, and WS_EX_TOPMOST popups, unmapping only non-grabbing non-topmost xdg_popups. */
bool tt_wl::unmap_child_popups(struct tt_wl_window *parent, bool dismiss_grabs, bool keep_subsurfaces, int *lost_out, bool only_non_topmost)
{
    bool any = false;
    for (;;) {
        struct tt_wl_window *child = NULL;
        for (int i = (int)mapped_popups.size() - 1; i >= 0; i--) {
            struct tt_wl_window *p = mapped_popups[i];
            if (p != parent && p->parent == parent &&
                !(keep_subsurfaces && p->is_subsurface) &&
                (!only_non_topmost || popup_is_deact_unmapped(p))) { child = p; break; }
        }
        if (!child) break;
        any = true;
        int lost = child->is_subsurface ? subsurface_unmap(child, dismiss_grabs, false) : popup_unmap(child, dismiss_grabs);
        if (lost_out) *lost_out |= (lost & 1);
    }
    if (keep_subsurfaces || only_non_topmost) {
        struct tt_wl_window *sbo[8];
        size_t nsbo = 0;
        std::vector<struct tt_wl_window *> kept;
        for (struct tt_wl_window *p : mapped_popups) {
            if (p != parent && p->parent == parent) {
                if (nsbo < 8) sbo[nsbo++] = p;
                else if (tt::try_vec_grow(kept, kept.size() + 1u)) kept.push_back(p);
            }
        }
        for (size_t i = 0; i < nsbo; i++) any |= unmap_child_popups(sbo[i], dismiss_grabs, true, lost_out, only_non_topmost);
        for (struct tt_wl_window *p : kept) any |= unmap_child_popups(p, dismiss_grabs, true, lost_out, only_non_topmost);
    }
    return any;
}
/* the window whose surface ww is placed on: its parent, but for an xdg_popup the nearest ancestor that is no
 * subsurface (only xdg and layer surfaces parent an xdg_popup) */
static struct tt_wl_window *place_parent(struct tt_wl_window *ww)
{
    struct tt_wl_window *p = ww->parent, *slow = p;
    for (bool step = false; !ww->is_subsurface && p && p->is_subsurface; step = !step) {
        p = p->parent;
        if (step && slow) slow = slow->parent;
        if (p == slow) break;
    }
    return p;
}
/* under the lock: scale factor and letterbox offset inherited from a scaled non-popup ancestor (walking nested popups).
 * invert=false: surface units per app pixel (for popup_positioner); invert=true: app pixels per surface unit (for popup_configure). */
static void popup_layer_scale(struct tt_wl_window *ww, bool invert, double *sx_out, double *sy_out, int *ox_out = NULL, int *oy_out = NULL)
{
    double sx = 1.0, sy = 1.0;
    int ox = 0, oy = 0;
    struct tt_wl_window *pp = place_parent(ww);
    struct tt_wl_window *slow = ww->parent;
    bool step = false;
    for (struct tt_wl_window *a = ww->parent; a; a = a->is_popup ? a->parent : NULL) {
        if (!a->is_popup) {
            RECT ar = {};
            if (a->win) tt_window_surface_rect(a->win, &ar);
            int aw = a->app_w > 0 ? a->app_w : (ar.right - ar.left);
            int ah = a->app_h > 0 ? a->app_h : (ar.bottom - ar.top);
            bool scaled = (a->app_w != a->surf_w || a->app_h != a->surf_h) || a->is_layer;
            int vw = (scaled && a->vk_w > 0 && a->vk_h > 0) ? a->vk_w : a->surf_w;
            int vh = (scaled && a->vk_w > 0 && a->vk_h > 0) ? a->vk_h : a->surf_h;
            if (vw > 0 && aw > 0) sx = invert ? ((double)aw / (double)vw) : ((double)vw / (double)aw);
            if (vh > 0 && ah > 0) sy = invert ? ((double)ah / (double)vh) : ((double)vh / (double)ah);
            if (pp == a && scaled && a->vk_w > 0 && a->vk_h > 0) { ox = a->vk_x; oy = a->vk_y; }
            break;
        }
        if (step && slow) slow = slow->is_popup ? slow->parent : NULL;
        step = !step;
        if (a->parent == slow && slow) break;
    }
    *sx_out = sx;
    *sy_out = sy;
    if (ox_out) *ox_out = ox;
    if (oy_out) *oy_out = oy;
}
static void popup_configure(void *d, struct xdg_popup *p, int32_t x, int32_t y, int32_t w, int32_t h)
{
    struct tt_wl_window *ww = (tt_wl_window *)d;
    tt_window *win = NULL;
    int px = 0, py = 0, rw = w, rh = h;
    tt_wl_lock();
    /* a configure for an older placement than the last one asked for is stale; tooltips (no input)
     * keep the place the application gave them: a quickly moved tooltip (tracking) could otherwise
     * take an earlier configure's position */
    struct tt_wl_window *pp = ww->popup == p ? place_parent(ww) : NULL;
    if (pp && pp->win && ww->win && ww->parent && ww->parent->win && ww->repositioned_token == ww->reposition_token && ww->grab) {
        if (w > 0 && h > 0) { ww->surf_w = w; ww->surf_h = h; apply_popup_input_region(ww); }
        RECT pr; tt_window_surface_rect(pp->win, &pr);
        double inv_x = 1.0, inv_y = 1.0;
        int off_x = 0, off_y = 0;
        popup_layer_scale(ww, true, &inv_x, &inv_y, &off_x, &off_y);
        win = ww->win;
        px = pr.left + (int)lround((x - off_x) * inv_x);
        py = pr.top + (int)lround((y - off_y) * inv_y);
        rw = (int)lround(w * inv_x);
        rh = (int)lround(h * inv_y);
    }
    tt_wl_unlock();
    if (win) tt_user_on_popup_configure(win, px, py, rw, rh);
}
static void popup_done(void *d, struct xdg_popup *p)
{
    struct tt_wl_window *ww = (tt_wl_window *)d;
    tt_window *win = NULL;
    bool unmapped = false;
    int lost = 0;
    tt_wl_lock();
    if (ww && p && ww->popup == p) {
        win = ww->win;
        ww->want_show = false;
        lost = popup_unmap(ww);
        unmapped = true;
        if (ngrab == 0 && keyboard_grabbed_away) mark_grab_focus_loss_locked();
    }
    tt_wl_unlock();
    if (unmapped) wl_mark_flush();
    if (win && (lost & 1)) { tt_user_on_pointer_enter(win, false); tt_user_on_pointer_buttons_lost(); }
    if (win) tt_user_on_popup_done(win);
}
static void popup_repositioned(void *d, struct xdg_popup *p, uint32_t token) { struct tt_wl_window *ww = (tt_wl_window *)d; tt_wl_lock(); if (ww->popup == p) ww->repositioned_token = token; tt_wl_unlock(); }
static const struct xdg_popup_listener popup_listener = { popup_configure, popup_done, popup_repositioned };
static void popup_xdg_configure(void *d, struct xdg_surface *x, uint32_t serial)
{
    struct tt_wl_window *ww = (tt_wl_window *)d;
    tt_wl_lock();
    if (!configure_current(ww, x)) { tt_wl_unlock(); return; }
    prepare_background_locked(ww);
    if (!configure_current(ww, x)) { tt_wl_unlock(); return; }
    xdg_surface_ack_configure(x, serial);
    bool mapped_now = !ww->configured;
    ww->configured = true;
    sync_shown_state_locked(ww);
    update_vk_viewport(ww);
    attach_background(ww);
    sync_gl_children(ww, false);
    if (ww->in_on && (ww->in_surf_w != ww->surf_w || ww->in_surf_h != ww->surf_h ||
                      ww->in_app_w != ww->app_w || ww->in_app_h != ww->app_h))
        apply_popup_input_region(ww);
    wl_surface_commit(ww->surface);
    if (mapped_now) map_child_popups(ww);
    tt_wl_unlock();
    wl_mark_flush();
    if (mapped_now) tt_xembed_relayout();
}
static const struct xdg_surface_listener popup_surface_listener = { popup_xdg_configure };

/* under the lock: ww's place and size in its place parent's surface units. Scaled, both edges are rounded,
 * so adjoining popups (a shadow's four sides) leave no seam between them */
static void popup_rel_geom(struct tt_wl_window *ww, int *x, int *y, int *sw, int *sh)
{
    RECT me, pr;
    tt_window_surface_rect(ww->win, &me);
    tt_window_surface_rect(place_parent(ww)->win, &pr);
    double sx = 1.0, sy = 1.0;
    int off_x = 0, off_y = 0;
    popup_layer_scale(ww, false, &sx, &sy, &off_x, &off_y);
    int aw = ww->app_w > 0 ? ww->app_w : 1, ah = ww->app_h > 0 ? ww->app_h : 1;
    *x = off_x + (int)lround((me.left - pr.left) * sx);
    *y = off_y + (int)lround((me.top - pr.top) * sy);
    *sw = sx != 1.0 ? std::max(1, off_x + (int)lround((me.left - pr.left + aw) * sx) - *x) : aw;
    *sh = sy != 1.0 ? std::max(1, off_y + (int)lround((me.top - pr.top + ah) * sy) - *y) : ah;
}
static struct xdg_positioner *popup_positioner(struct tt_wl_window *ww, int *sw_out = NULL, int *sh_out = NULL)
{
    struct tt_wl_window *pp = place_parent(ww);
    int pw = pp->surf_w > 0 ? pp->surf_w : 1, ph = pp->surf_h > 0 ? pp->surf_h : 1;
    int x, y, sw, sh;
    popup_rel_geom(ww, &x, &y, &sw, &sh);
    ww->popup_x = x; ww->popup_y = y;
    if (sw_out) *sw_out = sw;
    if (sh_out) *sh_out = sh;
    /* the anchor point must lie on the parent; past its edges the offset carries the rest */
    int ax = x < 0 ? 0 : x >= pw ? pw - 1 : x, ay = y < 0 ? 0 : y >= ph ? ph - 1 : y;
    struct xdg_positioner *pos = xdg_wm_base_create_positioner(wl.wm_base);
    if (!pos) return NULL;
    xdg_positioner_set_size(pos, sw, sh);
    /* a drop-down right below its owner (a combo box's list, a menu bar's menu): anchored to the
     * owner's rectangle, so a flip for lack of room puts it above the owner instead of over it.
     * Local owners only: GetWindowRect on a foreign HWND runs blocking hbroker IPC under tt_wl_lock(). */
    if (ww->grab && ww->win->owner) {
        if (tt_window *ow = tt_window_get(ww->win->owner)) {
            RECT pr;
            tt_window_surface_rect(pp->win, &pr);
            double sx = 1.0, sy = 1.0;
            int off_x = 0, off_y = 0;
            popup_layer_scale(ww, false, &sx, &sy, &off_x, &off_y);
            RECT o = ow->rect;
            if (tt_window *p = tt_window_get(ow->parent)) {
                LONG cx = 0, cy = 0;
                tt_window_client_origin(p, &cx, &cy);
                o.left += cx; o.right += cx; o.top += cy; o.bottom += cy;
            } else if (ow->parent && tt_is_child(ow)) {
                POINT fo;
                if (tt_xembed_origin(ow->parent, &fo)) {
                    o.left += fo.x; o.right += fo.x; o.top += fo.y; o.bottom += fo.y;
                }
            }
            int ox = off_x + (int)lround((o.left - pr.left) * sx), oy = off_y + (int)lround((o.top - pr.top) * sy);
            int ow_w = (int)lround((o.right - o.left) * sx), oh = (int)lround((o.bottom - o.top) * sy);
            if (abs(x - ox) <= 4 && abs(y - (oy + oh)) <= 4 && ow_w > 0 && oh > 0 && ox >= 0 && oy >= 0 && ox + ow_w <= pw && oy + oh <= ph) {
                xdg_positioner_set_anchor_rect(pos, ox, oy, ow_w, oh);
                xdg_positioner_set_anchor(pos, XDG_POSITIONER_ANCHOR_BOTTOM_LEFT);
                xdg_positioner_set_gravity(pos, XDG_POSITIONER_GRAVITY_BOTTOM_RIGHT);
                if (x != ox || y != oy + oh) xdg_positioner_set_offset(pos, x - ox, y - (oy + oh));
                xdg_positioner_set_constraint_adjustment(pos, XDG_POSITIONER_CONSTRAINT_ADJUSTMENT_SLIDE_X | XDG_POSITIONER_CONSTRAINT_ADJUSTMENT_FLIP_Y | XDG_POSITIONER_CONSTRAINT_ADJUSTMENT_SLIDE_Y);
                return pos;
            }
        }
    }
    xdg_positioner_set_anchor_rect(pos, ax, ay, 1, 1);
    xdg_positioner_set_anchor(pos, XDG_POSITIONER_ANCHOR_TOP_LEFT);
    xdg_positioner_set_gravity(pos, XDG_POSITIONER_GRAVITY_BOTTOM_RIGHT);
    if (x != ax || y != ay) xdg_positioner_set_offset(pos, x - ax, y - ay);
    uint32_t adj = ww->grab
        ? (XDG_POSITIONER_CONSTRAINT_ADJUSTMENT_SLIDE_X | XDG_POSITIONER_CONSTRAINT_ADJUSTMENT_SLIDE_Y |
           XDG_POSITIONER_CONSTRAINT_ADJUSTMENT_FLIP_X | XDG_POSITIONER_CONSTRAINT_ADJUSTMENT_FLIP_Y)
        : (ww->popup_no_input
            ? (XDG_POSITIONER_CONSTRAINT_ADJUSTMENT_SLIDE_X | XDG_POSITIONER_CONSTRAINT_ADJUSTMENT_SLIDE_Y)
            : XDG_POSITIONER_CONSTRAINT_ADJUSTMENT_NONE);
    xdg_positioner_set_constraint_adjustment(pos, adj);
    return pos;
}
static bool popup_parent_cycles(struct tt_wl_window *ww, struct tt_wl_window *parent)
{
    for (struct tt_wl_window *a = parent; a; a = a->parent)
        if (a == ww) return true;
    return false;
}
struct tt_wl_window *tt_wl_create_popup(tt_window *w, struct tt_wl_window *parent, bool grab, bool no_input, bool subsurface)
{
    struct tt_wl_window *ww = tt_wl_create_toplevel(w);
    if (!ww) return NULL;   /* no surface (out of memory, no compositor): the callers take w->wl == NULL */
    ww->is_popup = true;
    ww->is_subsurface = subsurface;
    ww->grab = grab;
    ww->popup_no_input = no_input;
    ww->decorated = false;
    tt_wl_lock();
    if (!tt::try_vec_grow(all_popups, all_popups.size() + 1u)) {
        tt_wl_unlock();
        tt_wl_destroy(ww);
        return NULL;
    }
    ww->parent = (parent && parent != ww && parent->win && !popup_parent_cycles(ww, parent)) ? parent : NULL;
    all_popups.push_back(ww);
    tt_wl_unlock();
    return ww;
}
bool tt_wl_promote_popup(struct tt_wl_window *ww, struct tt_wl_window *parent, bool subsurface)
{
    if (!ww || !parent || parent == ww) return false;
    tt_wl_lock();
    /* surf_role: a surface that had a role keeps it (a subsurface or xdg_popup role on it is a protocol error) */
    if (!ww->win || !parent->win || ww->is_popup || ww->shown || ww->xdg || ww->top || ww->layer_surf || ww->surf_role != 0 ||
        popup_parent_cycles(ww, parent) || !tt::try_vec_grow(all_popups, all_popups.size() + 1u)) {
        tt_wl_unlock();
        return false;
    }
    ww->is_popup = true;
    ww->is_subsurface = subsurface;
    ww->grab = false;
    ww->popup_no_input = false;
    ww->decorated = false;
    ww->parent = parent;
    ww->owner_ww = NULL;
    for (size_t i = 0; i < dlg.owned.size(); ) {
        if (dlg.owned[i] == ww) { dlg.owned[i] = dlg.owned.back(); dlg.owned.pop_back(); }
        else i++;
    }
    all_popups.push_back(ww);
    tt_wl_unlock();
    return true;
}
void tt_wl_set_popup_parent(struct tt_wl_window *ww, struct tt_wl_window *parent)
{
    if (!ww || parent == ww) return;
    int lost = 0;
    tt_wl_lock();
    bool sent = false;
    if (ww->is_popup && !ww->shown) {
        if (!parent) ww->parent = NULL;
        else if (parent->win && !popup_parent_cycles(ww, parent)) ww->parent = parent;
    } else if (ww->sub && parent != ww->parent && (!parent || (parent->win && !popup_parent_cycles(ww, parent)))) {
        lost = subsurface_unmap(ww, false, true);
        ww->parent = parent;
        sent = true;
    }
    /* a shown shadow re-owned (GWLP_HWNDPARENT) goes onto the new owner's surface at once */
    if (ww->is_subsurface && ww->want_show && !ww->shown && ww->win && !__atomic_load_n(&ww->win->dwm_cloaked, __ATOMIC_ACQUIRE)) {
        subsurface_map(ww, true);
        sent |= ww->shown;
    }
    tt_window *w = ww->win;
    tt_wl_unlock();
    if (sent) flush();
    if (w && (lost & 1)) { tt_user_on_pointer_enter(w, false); tt_user_on_pointer_buttons_lost(); }
}
static bool window_rect_empty(const tt_window *w)
{
    if (!w) return false;
    RECT r = tt_rect_load((w->minimized && w->has_normal_rect) ? &w->normal_rect : &w->rect);
    return r.right <= r.left || r.bottom <= r.top;
}
static bool should_defer_empty(const struct tt_wl_window *ww)
{
    if (!ww || !ww->win) return false;
    if (ww->fullscreen || ww->maximized || ww->cfg_fullscreen || ww->cfg_maximized) return false;
    if (window_rect_empty(ww->win)) return true;
    /* SDL3/CEF tray context menus first ShowWindow at 2x1 before WM_NCCALCSIZE + resize: defer the
     * tiny unowned placeholder while a tray menu click is pending so no throwaway 1x1 xdg_toplevel maps. */
    if (!ww->is_popup && !ww->is_layer && tray_menu_pending() && !toplevel_mapped(ww->owner_ww) &&
        (ww->win->style & 0x80000000u /* WS_POPUP */) && !(ww->win->style & 0x40000000u /* WS_CHILD */) &&
        (ww->win->exstyle & 0x00000080u /* WS_EX_TOOLWINDOW */) && !(ww->win->exstyle & 0x00040000u /* WS_EX_APPWINDOW */)) {
        RECT r = tt_rect_load((ww->win->minimized && ww->win->has_normal_rect) ? &ww->win->normal_rect : &ww->win->rect);
        if ((r.right - r.left) <= 2 && (r.bottom - r.top) <= 2) return true;
    }
    return false;
}
static void apply_popup_input_region(struct tt_wl_window *ww)
{
    if (!ww->surface) return;
    if (ww->popup_no_input || (!ww->in_on && ww->is_subsurface && ww->win && tt_window_is_click_through(ww->win))) {
        if (struct wl_region *none = wl.compositor ? wl_compositor_create_region(wl.compositor) : NULL) {
            wl_surface_set_input_region(ww->surface, none);
            if (ww->vk_surface) wl_surface_set_input_region(ww->vk_surface, none);
            wl_region_destroy(none);
            ww->input_rects = 0;
        }
    } else if (ww->in_on) {
        send_input_region(ww);
    }
}
static bool ensure_popup_surface(struct tt_wl_window *ww)
{
    if (ww->surface) return true;
    create_bare_surface(ww, false);
    if (!ww->surface) return false;
    apply_popup_input_region(ww);
    return true;
}
static bool popup_ancestor_hidden(const struct tt_wl_window *ww, bool check_deact = false)
{
    const struct tt_wl_window *slow = ww ? ww->parent : NULL;
    bool step = false;
    for (const struct tt_wl_window *a = slow; a; ) {
        if (a->minimized || a->cfg_suspended || (check_deact && a->deactivated) ||
            (a->win && __atomic_load_n(&a->win->minimized, __ATOMIC_ACQUIRE)))
            return true;
        a = a->is_popup ? a->parent : NULL;
        if (step && slow) slow = slow->is_popup ? slow->parent : NULL;
        step = !step;
        if (a && a == slow) break;
    }
    return false;
}
/* ------------------------------------------------------------------ owned click-through shadows: subsurfaces
 * A WPF/ControlzEx GlowWindow (is_owned_shadow_popup) is drawn as part of its owner: as an xdg_popup it was a
 * window of its own to the compositor, which faded it out separately on minimize and showed it on the desktop
 * while the minimized owner was previewed (the toplevel's suspended state dropped for the task bar thumbnail).
 * Placed like the xdg_popups (popup_rel_geom), above the owner's content subsurfaces; a subsurface's place and
 * existence are state of the parent surface, committed with it. */
static bool subsurface_ancestor_minimized(const struct tt_wl_window *ww)
{
    const struct tt_wl_window *slow = ww->parent;
    bool step = false;
    for (const struct tt_wl_window *a = slow; a; ) {
        if (a->minimized || (a->win && __atomic_load_n(&a->win->minimized, __ATOMIC_ACQUIRE))) return true;
        a = a->is_popup ? a->parent : NULL;
        if (step && slow) slow = slow->is_popup ? slow->parent : NULL;
        step = !step;
        if (a && a == slow) break;
    }
    return false;
}
/* under the lock: the parent's topmost content subsurface (OpenGL children above Vulkan surfaces), NULL none */
static struct wl_surface *top_parent_content(struct tt_wl_window *parent)
{
    struct wl_surface *top = NULL;
    uint32_t z = 0;
    if (parent->vk_sub) { top = parent->vk_surface; z = parent->vk_z; }
    for (auto *x = parent->vk_extras; x; x = x->next) if (x->sub && (!top || x->z > z)) { z = x->z; top = x->s; }
    struct wl_surface *gl = NULL;
    uint32_t gl_z = 0;
    for (auto *c = parent->gl_children; c; c = c->next) if (c->sub && (!gl || c->z >= gl_z)) { gl_z = c->z; gl = c->s; }
    return gl ? gl : top;
}
/* under the lock: place gl_children above anchor in ascending c->z order (preserving tt_wl_child_presented raises) */
static void restack_gl_children_above_locked(struct tt_wl_window *ww, struct wl_surface *anchor)
{
    if (!anchor) return;
    for (int64_t done = -1;;) {
        struct tt_wl_child *low = NULL;
        for (auto *c = ww->gl_children; c; c = c->next)
            if (c->sub && (int64_t)c->z > done && (!low || c->z < low->z)) low = c;
        if (!low) break;
        wl_subsurface_place_above(low->sub, anchor);
        anchor = low->s;
        done = low->z;
    }
}
/* under the lock: a content subsurface of parent was raised; its shadows go back above it (owned windows are above
 * their owner). The caller commits parent */
static void restack_child_subsurfaces_locked(struct tt_wl_window *parent)
{
    struct wl_surface *top = top_parent_content(parent);
    if (!top) return;
    for (struct tt_wl_window *p : mapped_popups)
        if (p->sub && p->parent == parent && p->sub_parent_surface == parent->surface) { wl_subsurface_place_above(p->sub, top); top = p->surface; }
}
/* under the lock (may let go of it: prepare_background_locked); commit_parent false: the caller commits the parent */
static void subsurface_map(struct tt_wl_window *ww, bool commit_parent)
{
    auto ready = [ww] {
        struct tt_wl_window *p = ww->parent;
        return ww->win && ww->want_show && !ww->shown && !ww->sub && wl.subcompositor &&
               !__atomic_load_n(&ww->win->dwm_cloaked, __ATOMIC_ACQUIRE) &&
               p && p != ww && p->win && p->shown && p->configured && p->surface &&
               !window_rect_empty(ww->win) && !subsurface_ancestor_minimized(ww) && (ww->surf_role == 0 || ww->surf_role == 3);
    };
    if (!ready() || !ensure_popup_surface(ww)) return;
    prepare_background_locked(ww);
    if (!ready() || !ww->surface) return;
    if (std::find(mapped_popups.begin(), mapped_popups.end(), ww) == mapped_popups.end() &&
        !tt::try_vec_grow(mapped_popups, mapped_popups.size() + 1u))
        return;
    struct tt_wl_window *parent = ww->parent;
    int x, y, sw, sh;
    popup_rel_geom(ww, &x, &y, &sw, &sh);
    ww->sub = wl_subcompositor_get_subsurface(wl.subcompositor, ww->surface, parent->surface);
    if (!ww->sub) return;
    ww->surf_role = 3;
    ww->sub_parent_surface = parent->surface;
    wl_subsurface_set_desync(ww->sub);   /* its frames show at once, without a commit of the owner */
    wl_subsurface_set_position(ww->sub, x, y);   /* (a new subsurface is on top of its siblings) */
    ww->popup_x = x; ww->popup_y = y;
    ww->surf_w = sw; ww->surf_h = sh;
    apply_popup_input_region(ww);
    ww->shown = ww->configured = true;
    sync_shown_state_locked(ww);
    mapped_popup_add(ww);
    update_vk_viewport(ww);
    attach_background(ww);
    sync_gl_children(ww, false);
    if (ww->in_on && (ww->in_surf_w != ww->surf_w || ww->in_surf_h != ww->surf_h ||
                      ww->in_app_w != ww->app_w || ww->in_app_h != ww->app_h))
        apply_popup_input_region(ww);
    wl_surface_commit(ww->surface);
    if (commit_parent) wl_surface_commit(parent->surface);
    map_child_popups(ww);
}
/* under the lock: tear down the subsurface role; commit_parent true commits the parent so it repaints at once */
static int subsurface_unmap(struct tt_wl_window *ww, bool dismiss_grabs, bool commit_parent)
{
    int lost = 0;
    unmap_child_popups(ww, dismiss_grabs, false, &lost);
    struct tt_wl_window *parent = ww->parent;
    struct wl_surface *ps = ww->sub_parent_surface;
    bool had = ww->shown || ww->sub;
    ww->shown = ww->configured = false;
    sync_shown_state_locked(ww);
    mapped_popup_remove(ww);
    pres_defer_remove(ww);
    if (ww->sub) { wl_subsurface_destroy(ww->sub); ww->sub = NULL; }
    ww->sub_parent_surface = NULL;
    if (had && ww->surface) {
        if (ww->win && embeds_has(ww->surface)) {
            lost |= (replace_surface(ww, false) & 1);
            apply_popup_input_region(ww);
        } else {
            if (wl.pointer_focus == ww) { wl.pointer_focus = NULL; wl.pointer_serial = 0; wl.buttons_down = 0; lost |= 1; }
            embeds_detach(ww->surface);
            wl_surface_attach(ww->surface, NULL, 0, 0);
            __atomic_store_n(&ww->attached_buf, (struct wl_buffer *)NULL, __ATOMIC_RELEASE);
            wl_surface_commit(ww->surface);
            update_constraint();
        }
    } else {
        bool lost_ptr = (wl.pointer_focus == ww);
        if (lost_ptr) { wl.pointer_focus = NULL; wl.pointer_serial = 0; wl.buttons_down = 0; lost |= 1; }
        if (had || lost_ptr) update_constraint();
    }
    if (commit_parent && parent && ps && parent->surface == ps && parent->configured && parent->shown) wl_surface_commit(parent->surface);
    return lost;
}
/* under the lock: true if anything changed */
static bool subsurface_reposition_locked(struct tt_wl_window *ww, bool commit_parent)
{
    struct tt_wl_window *parent = ww->parent;
    if (!ww->sub || !ww->shown || !ww->win || !parent || !parent->win || parent->surface != ww->sub_parent_surface) return false;
    int x, y, sw, sh;
    popup_rel_geom(ww, &x, &y, &sw, &sh);
    /* the minimized owner's rect is at (-32000, -32000): the shadow keeps its place until the restore */
    bool moved = (x != ww->popup_x || y != ww->popup_y) && !subsurface_ancestor_minimized(ww);
    bool sized = sw != ww->surf_w || sh != ww->surf_h;
    if (moved) {
        wl_subsurface_set_position(ww->sub, x, y);
        ww->popup_x = x; ww->popup_y = y;
        if (commit_parent && parent->configured && parent->shown) wl_surface_commit(parent->surface);
    }
    if (sized) {
        ww->surf_w = sw; ww->surf_h = sh;
        apply_popup_input_region(ww);
        update_vk_viewport(ww);
        attach_background(ww);
        wl_surface_commit(ww->surface);
    }
    return moved || sized;
}
static void popup_map(struct tt_wl_window *ww)
{
    if (ww && ww->is_subsurface) { subsurface_map(ww, true); return; }
    if (!ww || !ww->win || !wl.compositor || !wl.wm_base || ww->popup || ww->xdg) return;
    if (window_rect_empty(ww->win) || __atomic_load_n(&ww->win->dwm_cloaked, __ATOMIC_ACQUIRE)) return;
    if (ww->grab && ngrab && grab_stack[ngrab - 1] != ww) ww->parent = grab_stack[ngrab - 1];   /* nested menus */
    if (!ww->parent || ww->parent == ww || !ww->parent->win || !ww->parent->shown || !ww->parent->configured) return;
    if (popup_ancestor_hidden(ww, popup_is_deact_unmapped(ww))) return;
    struct tt_wl_window *xp = place_parent(ww);   /* past a shadow subsurface parent */
    if (!xp || !xp->win || !xp->shown || !xp->configured) return;
    bool parent_layer = xp->is_layer && xp->layer_surf != NULL;
    if (!parent_layer && !xp->xdg) return;
    /* xdg-shell requires the parent xdg_surface to be mapped (configured + buffer attached) before get_popup;
     * Weston 15 segfaults if get_popup references an unmapped toplevel (Wine user32:menu test_mbs_help). */
    if (!parent_layer && !xp->attached_buf && !xp->vk_surface && !xp->vk_extras) return;
    if (xp->is_popup && !xp->popup) return;
    if (!ensure_popup_surface(ww)) return;
    if ((ww->grab && wl.seat && !tt::try_vec_grow(grab_stack, grab_stack.size() + 1)) ||
        !tt::try_vec_grow(mapped_popups, mapped_popups.size() + 1))
        return;
    ww->geom_w = ww->geom_h = 0;
    ww->xdg = xdg_wm_base_get_xdg_surface(wl.wm_base, ww->surface);
    if (!ww->xdg) return;
    xdg_surface_add_listener(ww->xdg, &popup_surface_listener, ww);
    int sw = ww->app_w > 0 ? ww->app_w : 1, sh = ww->app_h > 0 ? ww->app_h : 1;
    struct xdg_positioner *pos = popup_positioner(ww, &sw, &sh);
    if (!pos) { xdg_surface_destroy(ww->xdg); ww->xdg = NULL; return; }
    ww->surf_w = sw; ww->surf_h = sh;
    apply_popup_input_region(ww);   /* after surf_w/surf_h update so scaled parents scale in_rgn accurately */
    ww->repositioned_token = ww->reposition_token;   /* a new popup: its first configure is current */
    if (parent_layer) {
        ww->popup = xdg_surface_get_popup(ww->xdg, NULL, pos);
        if (ww->popup) zwlr_layer_surface_v1_get_popup(xp->layer_surf, ww->popup);
    } else {
        ww->popup = xdg_surface_get_popup(ww->xdg, xp->xdg, pos);
    }
    xdg_positioner_destroy(pos);
    if (!ww->popup) { xdg_surface_destroy(ww->xdg); ww->xdg = NULL; return; }
    ww->surf_role = 1;
    xdg_popup_add_listener(ww->popup, &popup_listener, ww);
    if (ww->grab && wl.seat) {
        xdg_popup_grab(ww->popup, wl.seat, wl.last_serial);
        grab_stack.push_back(ww);
        ngrab = (int)grab_stack.size();
    }
    mapped_popup_add(ww);
    ww->shown = true;
    ww->configured = false;
    sync_shown_state_locked(ww);
    wl_surface_commit(ww->surface);
}
static int popup_unmap(struct tt_wl_window *ww, bool dismiss_grabs)
{
    if (!ww) return 0;
    if (ww->is_subsurface) return subsurface_unmap(ww, dismiss_grabs, true);
    if (dismiss_grabs && ww->grab) ww->want_show = false;
    int lost = 0;
    unmap_popups_above(ww, dismiss_grabs, &lost);
    unmap_child_popups(ww, dismiss_grabs, false, &lost);
    bool had_role = ww->shown || ww->popup || ww->xdg;
    ww->shown = false;
    ww->configured = false;
    sync_shown_state_locked(ww);
    grab_remove(ww);
    mapped_popup_remove(ww);
    pres_defer_remove(ww);
    if (ww->popup) { xdg_popup_destroy(ww->popup); ww->popup = NULL; }
    if (ww->xdg) { xdg_surface_destroy(ww->xdg); ww->xdg = NULL; }
    ww->geom_w = ww->geom_h = 0;
    if (had_role && ww->surface) {
        if (ww->win) {
            /* Give the popup a fresh wl_surface on hide so embeds_detach tears down every child subsurface
             * cleanly and the next xdg_popup gets a fresh viewport/opaque state (Steam hover-switch blackout). */
            lost |= (replace_surface(ww, false) & 1);
            apply_popup_input_region(ww);
        } else {
            if (wl.pointer_focus == ww) { wl.pointer_focus = NULL; wl.pointer_serial = 0; wl.buttons_down = 0; lost |= 1; }
            embeds_detach(ww->surface);
            wl_surface_attach(ww->surface, NULL, 0, 0);
            __atomic_store_n(&ww->attached_buf, (struct wl_buffer *)NULL, __ATOMIC_RELEASE);
            wl_surface_commit(ww->surface);
            update_constraint();
        }
    } else {
        bool lost_ptr = (wl.pointer_focus == ww);
        if (lost_ptr) { wl.pointer_focus = NULL; wl.pointer_serial = 0; wl.buttons_down = 0; lost |= 1; }
        if (had_role || lost_ptr) update_constraint();
    }
    return lost;
}
static bool popup_reposition_locked(struct tt_wl_window *ww)
{
    if (!ww || !ww->shown || !ww->popup || !ww->parent || !ww->parent->win) return false;
    if (xdg_popup_get_version(ww->popup) >= XDG_POPUP_REPOSITION_SINCE_VERSION) {
        int sw = ww->app_w, sh = ww->app_h;
        struct xdg_positioner *pos = popup_positioner(ww, &sw, &sh);
        if (!pos) return false;
        ww->surf_w = sw; ww->surf_h = sh;
        apply_popup_input_region(ww);
        xdg_popup_reposition(ww->popup, pos, ++ww->reposition_token);
        xdg_positioner_destroy(pos);
        return true;
    } else if (!ww->grab) {
        popup_unmap(ww);
        popup_map(ww);
        return true;
    }   /* old compositors: remap non-grabbing popups; grabbing popups keep scaled surf_w/surf_h */
    return false;
}
bool tt_wl::map_child_popups(struct tt_wl_window *parent)
{
    if (!parent || parent->minimized || (parent->win && __atomic_load_n(&parent->win->minimized, __ATOMIC_ACQUIRE)))
        return false;
    /* xdg_popups wait out a compositor-suspended (minimized) ancestor too; non-topmost non-grabbing
     * xdg_popups also wait out a deactivated (Alt-Tabbed) ancestor; shadow subsurfaces go with the parent */
    bool xdg_ok = !parent->cfg_suspended && !popup_ancestor_hidden(parent);
    bool act_ok = !parent->deactivated && !popup_ancestor_hidden(parent, true);
    bool sub_ok = !subsurface_ancestor_minimized(parent);
    struct tt_wl_window *sbo[8];
    size_t nsbo = 0;
    std::vector<struct tt_wl_window *> kids;
    for (struct tt_wl_window *p : all_popups) {
        if (!p || p == parent || p->parent != parent) continue;
        if (p->is_subsurface ? sub_ok : (xdg_ok && (!popup_is_deact_unmapped(p) || act_ok))) {
            if (nsbo < 8) sbo[nsbo++] = p;
            else if (tt::try_vec_grow(kids, kids.size() + 1u)) kids.push_back(p);
        }
    }
    bool any = false, subs = false;
    auto map_one = [&](struct tt_wl_window *p) {
        /* (again: subsurface_map may have let go of the lock) */
        if (p->parent != parent || !p->win) return;
        if (p->shown) {
            if (p->is_subsurface || !popup_is_deact_unmapped(p)) any |= map_child_popups(p);
            return;
        }
        if (!p->want_show || __atomic_load_n(&p->win->dwm_cloaked, __ATOMIC_ACQUIRE)) return;
        if (p->is_subsurface) subsurface_map(p, false);
        else popup_map(p);
        (p->is_subsurface ? subs : any) |= p->shown;
    };
    for (size_t i = 0; i < nsbo; i++) map_one(sbo[i]);
    for (struct tt_wl_window *p : kids) map_one(p);
    if (subs && parent->surface && parent->shown && parent->configured) wl_surface_commit(parent->surface);   /* all of them at once */
    return any || subs;
}
bool tt_wl::reposition_child_popups_locked(struct tt_wl_window *root, bool root_commit_parent, int depth)
{
    (void)depth;
    if (!root || mapped_popups.empty()) return false;
    auto collect_kids = [&](struct tt_wl_window *par) {
        std::vector<struct tt_wl_window *> kids;
        for (struct tt_wl_window *p : mapped_popups) {
            if (p && p != par && p->parent == par && p->shown && (p->popup || p->sub)) {
                if (!tt::try_vec_grow(kids, kids.size() + 1)) break;
                kids.push_back(p);
            }
        }
        return kids;
    };
    struct Frame {
        struct tt_wl_window *parent;
        bool commit_parent;
        bool subs;
        std::vector<struct tt_wl_window *> kids;
        size_t pos;
    };
    std::vector<Frame> stack;
    std::unordered_set<struct tt_wl_window *> visited;
    if (!tt::try_vec_grow(stack, 1) || !tt::try_hash_insert_probe(visited)) return false;
    visited.insert(root);
    stack.push_back({ root, root_commit_parent, false, collect_kids(root), 0 });
    bool sent = false;
    while (!stack.empty()) {
        const size_t top = stack.size() - 1;
        if (stack[top].pos < stack[top].kids.size()) {
            struct tt_wl_window *p = stack[top].kids[stack[top].pos++];
            struct tt_wl_window *par = stack[top].parent;
            if (p->parent != par || !p->shown || visited.count(p) || !tt::try_hash_insert_probe(visited)) continue;
            visited.insert(p);
            if (p->sub) stack[top].subs |= subsurface_reposition_locked(p, false);
            else if (p->popup) sent |= popup_reposition_locked(p);
            if (p->shown && (p->popup || p->sub)) {
                auto pkids = collect_kids(p);
                if (!pkids.empty() && tt::try_vec_grow(stack, stack.size() + 1))
                    stack.push_back({ p, true, false, std::move(pkids), 0 });
            }
        } else {
            Frame done = std::move(stack.back());
            stack.pop_back();
            if (done.subs && done.commit_parent && done.parent->surface && done.parent->shown && done.parent->configured)
                wl_surface_commit(done.parent->surface);
            sent |= done.subs;
        }
    }
    return sent;
}
void tt_wl_popup_reposition_children(struct tt_wl_window *parent)
{
    if (!parent || !wl.ok) return;
    tt_wl_lock();
    bool sent = reposition_child_popups_locked(parent);
    tt_wl_unlock();
    if (sent) flush();
}
void tt_wl_popup_update(struct tt_wl_window *ww)
{
    if (!ww) return;
    int lost = 0;
    tt_wl_lock();
    if (!ww->is_popup || !ww->win) { tt_wl_unlock(); return; }
    RECT sr; tt_window_surface_rect(ww->win, &sr);
    int w = sr.right - sr.left, h = sr.bottom - sr.top;
    ww->app_w = w > 0 ? w : 1; ww->app_h = h > 0 ? h : 1;
    bool empty = window_rect_empty(ww->win);
    bool sent = false;
    if (ww->shown && empty) {
        lost = popup_unmap(ww);
        ww->surf_w = ww->app_w; ww->surf_h = ww->app_h;
        sent = true;
    } else if (ww->shown && ww->sub) {
        sent = subsurface_reposition_locked(ww, true);
        if (ww->shown && ww->sub) sent |= reposition_child_popups_locked(ww, true);
    } else if (ww->shown && ww->popup && ww->parent && ww->parent->win) {
        sent = popup_reposition_locked(ww);
        if (ww->shown && ww->popup) sent |= reposition_child_popups_locked(ww, true);
    } else if (!ww->shown && ww->want_show && !empty && !__atomic_load_n(&ww->win->dwm_cloaked, __ATOMIC_ACQUIRE)) {
        ww->surf_w = ww->app_w; ww->surf_h = ww->app_h;
        popup_map(ww);
        sent = ww->shown;
    } else if (!ww->shown || !ww->popup) {
        ww->surf_w = ww->app_w; ww->surf_h = ww->app_h;
    }
    tt_window *win = ww->win;
    tt_wl_unlock();
    if (sent) flush();
    if (win && (lost & 1)) { tt_user_on_pointer_enter(win, false); tt_user_on_pointer_buttons_lost(); }
}

/* A toplevel surface given up on hide (replace_surface), destroyed once the compositor has sent
 * what it had for it: the leave events of the unmap come before the sync's done. Its fifo/timer and
 * viewport/fractional-scale objects go with it; feedback still pending for it ends as discarded. */
struct old_surface { struct wl_surface *s; struct wp_fifo_v1 *fifo; struct wp_commit_timer_v1 *timer; struct wp_viewport *vp; struct wp_fractional_scale_v1 *fs; };
static void old_surface_done(void *d, struct wl_callback *cb, uint32_t t)
{
    (void)t;
    old_surface *o = (old_surface *)d;
    wl_callback_destroy(cb);
    tt_wl_lock();
    if (o->fifo) wp_fifo_v1_destroy(o->fifo);
    if (o->timer) wp_commit_timer_v1_destroy(o->timer);
    if (o->vp) wp_viewport_destroy(o->vp);
    if (o->fs) wp_fractional_scale_v1_destroy(o->fs);
    wl_surface_destroy(o->s);
    tt_wl_unlock();
    wl_mark_flush();
    delete o;
}
static const struct wl_callback_listener old_surface_listener = { old_surface_done };
extern bool tt_wl_h15a_fail_proxy;
static bool sync_listen(const struct wl_callback_listener *l, void *d)
{
    struct wl_callback *cb = __builtin_expect(tt_wl_h15a_fail_proxy, 0) ? NULL : wl_display_sync(wl_cb_display());
    if (!cb) return false;
    wl_callback_add_listener(cb, l, d);
    return true;
}
/* Emit wl_display.sync immediately into the same wire buffer on the default queue so wl_callback.done
 * dispatches in exact wire order relative to xdg_surface.configure, kb_enter/leave, and dd_selection. Under tt_wl_lock(). */
bool tt_wl::sync_listen_default_locked(const struct wl_callback_listener *l, void *d)
{
    if (__builtin_expect(tt_wl_h15a_fail_proxy, 0)) return false;
    if (pthread_self() == wl.thread) {
        struct wl_callback *cb = wl_display_sync(wl.display);
        if (!cb) return false;
        wl_callback_add_listener(cb, l, d);
        return true;
    }
    struct wl_callback *cb = wl_display_sync(wl_cb_display());
    if (!cb) return false;
    wl_callback_add_listener(cb, l, d);
    wl_proxy_set_queue((struct wl_proxy *)cb, NULL);
    return true;
}
/* Under the lock, on hide, the role objects already destroyed (that unmaps), when a paced commit
 * may still wait in the compositor (fifo barrier, commit timestamp). The unmapping commit would
 * queue behind it, and xdg_wm_base.get_xdg_surface on the same surface would meet its buffer: a
 * protocol error on Weston ("xdg_surface must not have a buffer at creation"). Waiting for it is no
 * answer: a minimised window's frames wait for a refresh that may never take them (100 ms per hide
 * on KWin), and letting go of the lock meanwhile let a concurrent show slip in. So the window gets
 * a fresh wl_surface with its own objects and role objects, ready for the next show (also once a
 * wait_barrier went out on the surface at all: Weston 15 may keep it for every later commit, see
 * pace_wait_sent; a hide then met its own unmapping commit queued, under load); the queued
 * commits go with the old surface. Mapped state that hangs off the surface moves along: the
 * content subsurface, a pointer lock or confinement, an idle inhibitor, the content type. The window loses pointer
 * and keyboard focus here, not by the compositor's leave events (they may come after the old
 * surface is gone, naming no surface); the old surface names no window from now on, so late
 * events for it change nothing. Returns what focus was lost: 1 pointer, 2 keyboard (the caller
 * tells user32 once it has let go of the lock). */
static void content_type_swapchain(struct tt_wl_window *ww);
static int replace_surface(struct tt_wl_window *ww, bool with_xdg_roles)
{
    int child_lost = 0;
    unmap_child_popups(ww, false, false, &child_lost);   /* shadow subsurfaces are on the old surface (the callers took them down already) */
    struct wl_surface *old = ww->surface;
    embeds_detach(old);   /* embedded children of other processes: their subsurfaces go with it (placed anew on the new one) */
    int lost = (wl.pointer_focus == ww ? 1 : 0) | (wl.keyboard_focus == ww ? 2 : 0);
    if (lost & 1) { wl.pointer_focus = NULL; wl.pointer_serial = 0; wl.buttons_down = 0; }
    if (lost & 2) { wl.keyboard_focus = NULL; stop_repeat(); if (ngrab == 0) clear_grab_focus_loss_locked(); ksi_focus_lost(ww); }
    wl_surface_set_user_data(old, NULL);
    struct wp_fifo_v1 *old_fifo = ww->fifo;
    struct wp_commit_timer_v1 *old_timer = ww->timer;
    struct wp_viewport *old_vp = ww->viewport;
    struct wp_fractional_scale_v1 *old_fs = ww->fscale;
    old_surface *o = new (std::nothrow) old_surface{ old, old_fifo, old_timer, old_vp, old_fs };
    ww->surface = NULL; __atomic_store_n(&ww->attached_buf, (struct wl_buffer *)NULL, __ATOMIC_RELEASE); ww->fifo = NULL; ww->timer = NULL; ww->viewport = NULL; ww->fscale = NULL; ww->scale = 0.0; ww->scale120 = 0;
    sync_shown_state_locked(ww);
    ww->surf_role = 0;
    ww->geom_w = ww->geom_h = 0;
    ww->nouts = 0; ww->out_last = NULL;     /* the new surface reports its own outputs */
    ww->fb_main = NULL;                        /* that request ends with the old surface (fb_finish lets it go) */
    ww->opaque_state = -1; ww->opaque_decls = 0;   /* the new surface has no opaque region yet */
    ww->in_surf_w = ww->in_surf_h = ww->in_app_w = ww->in_app_h = 0;
    /* the alpha multiplier belongs to the old surface: a request on it once that is destroyed is the
     * protocol error no_surface (the connection ends), and the new surface has no multiplier yet; the next
     * commit makes one (apply_alpha_modifier). Bug (review 99 H1): kept, a hidden and shown layered window
     * came back opaque and its next alpha change ended the program's Wayland connection. */
    if (ww->amod) wp_alpha_modifier_surface_v1_destroy(ww->amod);
    ww->amod = NULL; ww->amod_for = NULL; ww->amod_sent = UINT32_MAX;
    ww->pace_waiting = 0; ww->pace_gen++;      /* nothing of the new surface is queued */
    ww->pace_wait_sent = false;
    tt_pace_restart(&ww->pace);
    ww->pace_replaced++;
    /* the content surface stays the same wl_surface (only its subsurface role object is made anew
     * below), so what hangs off it stays valid: the linux-drm-syncobj-v1 object and dmabuf feedback
     * for other processes' frames, tearing control, a WSI's own objects */
    if (ww->vk_sub) { wl_subsurface_destroy(ww->vk_sub); ww->vk_sub = NULL; }
    for (auto *x = ww->vk_extras; x; x = x->next) if (x->sub) { wl_subsurface_destroy(x->sub); x->sub = NULL; }
    for (auto *c = ww->gl_children; c; c = c->next) if (c->sub) { wl_subsurface_destroy(c->sub); c->sub = NULL; c->px = c->py = INT_MIN; }
    if (with_xdg_roles) create_surfaces(ww);
    else create_bare_surface(ww, false);
    /* the content surfaces again in their stacking order (each new subsurface goes on top) */
    for (int64_t done = -1; ww->surface && (ww->vk_surface || ww->vk_extras);) {
        tt_wl_window::vk_extra *low = NULL;
        for (auto *x = ww->vk_extras; x; x = x->next) if (x->z > done && (!low || x->z < low->z)) low = x;
        if (ww->vk_surface && !ww->vk_sub && ww->vk_z > done && (!low || ww->vk_z < low->z)) {
            ww->vk_sub = wl.subcompositor ? wl_subcompositor_get_subsurface(wl.subcompositor, ww->vk_surface, ww->surface) : NULL;
            if (ww->vk_sub) {
                wl_subsurface_set_position(ww->vk_sub, ww->vk_x, ww->vk_y);
                wl_subsurface_set_desync(ww->vk_sub);
            }
            done = ww->vk_z;
        } else if (low) { attach_extra(ww, low); done = low->z; }
        else break;
    }
    if (ww->surface) sync_gl_children(ww, false);
    if (wl.idle_inhibitor && wl.inhibit_surface == old) {
        zwp_idle_inhibitor_v1_destroy(wl.idle_inhibitor);
        wl.idle_inhibitor = NULL;
        wl.inhibit_surface = NULL;
        sync_idle_inhibit_locked();
        if (!wl.idle_inhibitor && wl.want_idle_inhibit && ww->surface) {
            wl.idle_inhibitor = zwp_idle_inhibit_manager_v1_create_inhibitor(wl.idle_mgr, ww->surface);
            wl.inhibit_surface = wl.idle_inhibitor ? ww->surface : NULL;
        }
        wl_mark_flush();
    }
    if (wl.confined && wl.confined_surface == old) { zwp_confined_pointer_v1_destroy(wl.confined); wl.confined = NULL; wl.confined_surface = NULL; }
    if (wl.locked && wl.locked_surface == old) drop_lock(false);
    update_constraint();   /* made again on the new surface, following the focus */
    if (ww->ctype) { wp_content_type_v1_destroy(ww->ctype); ww->ctype = NULL; content_type_swapchain(ww); }   /* the content type moves too */
    if (!o || !sync_listen(&old_surface_listener, o)) {
        if (old_fifo) wp_fifo_v1_destroy(old_fifo);
        if (old_timer) wp_commit_timer_v1_destroy(old_timer);
        if (old_vp) wp_viewport_destroy(old_vp);
        if (old_fs) wp_fractional_scale_v1_destroy(old_fs);
        wl_surface_destroy(old);
        delete o;
    }
    return lost | (child_lost & 1);
}

/* ------------------------------------------------------------------ zwlr_layer_shell_v1 (unowned tray popup menus)
 *
 * Wayland xdg_toplevel windows cannot position themselves at global screen coordinates, so an unowned
 * system-tray context menu (whose owner is NULL or a hidden tray message window) would open in the
 * middle of the screen. When the compositor advertises zwlr_layer_shell_v1 (KWin/Plasma, Sway, Hyprland,
 * wlroots), unowned borderless tool popups shown right after a tray ContextMenu click are mapped as
 * overlay layer surfaces anchored TOP|LEFT with margins at the requested screen coordinates. Compositors
 * without zwlr_layer_shell_v1 (GNOME, Weston) fall back cleanly to xdg_toplevel + xdg_activation_v1. */
static std::vector<struct tt_wl_window *> layer_stack;
static bool layer_add(struct tt_wl_window *ww)
{
    if (std::find(layer_stack.begin(), layer_stack.end(), ww) != layer_stack.end()) return true;
    if (!tt::try_vec_grow(layer_stack, layer_stack.size() + 1u)) return false;
    layer_stack.push_back(ww);
    return true;
}
static void layer_remove(struct tt_wl_window *ww)
{
    for (size_t i = 0; i < layer_stack.size(); i++) {
        if (layer_stack[i] == ww) { layer_stack[i] = layer_stack.back(); layer_stack.pop_back(); break; }
    }
}
void tt_wl::dismiss_layers_locked(std::vector<tt_window *> &out)
{
    for (struct tt_wl_window *lw : layer_stack) {
        if (lw && lw->shown && lw->win && tt::try_vec_grow(out, out.size() + 1u))
            out.push_back(lw->win);
    }
}
static void layer_configure(void *d, struct zwlr_layer_surface_v1 *ls, uint32_t serial, uint32_t w, uint32_t h)
{
    struct tt_wl_window *ww = (struct tt_wl_window *)d;
    tt_wl_lock();
    if (ww->layer_surf != ls || !ww->surface || !ww->shown) { tt_wl_unlock(); return; }
    prepare_background_locked(ww);
    if (ww->layer_surf != ls || !ww->surface || !ww->shown) { tt_wl_unlock(); return; }
    zwlr_layer_surface_v1_ack_configure(ls, serial);
    if (w > 0 && h > 0) { ww->surf_w = (int)w; ww->surf_h = (int)h; }
    update_vk_viewport(ww);
    attach_background(ww);
    pres_request(ww, false);
    sync_gl_children(ww, false);
    if (ww->in_on && (ww->in_surf_w != ww->surf_w || ww->in_surf_h != ww->surf_h ||
                      ww->in_app_w != ww->app_w || ww->in_app_h != ww->app_h))
        apply_popup_input_region(ww);
    wl_surface_commit(ww->surface);
    bool mapped_now = !ww->configured;
    ww->configured = true;
    sync_shown_state_locked(ww);
    if (mapped_now) map_child_popups(ww);
    bool activated_now = mapped_now && !ww->layer_note && tt_wl_has_runtime_token() && startup_activate(ww);
    tt_wl_unlock();
    wl_mark_flush();
    if (activated_now) flush();
    if (mapped_now) tt_xembed_relayout();
}
static void layer_closed(void *d, struct zwlr_layer_surface_v1 *ls)
{
    struct tt_wl_window *ww = (struct tt_wl_window *)d;
    int lost = 0;
    tt_wl_lock();
    tt_window *win = (ww && ww->layer_surf == ls) ? ww->win : NULL;
    if (ww && ww->layer_surf == ls) {
        unmap_child_popups(ww, false, false, &lost);
        layer_remove(ww);
        zwlr_layer_surface_v1_destroy(ww->layer_surf);
        ww->layer_surf = NULL;
        ww->is_layer = false;
        ww->layer_excl_pending = false;
        ww->shown = false;
        ww->configured = false;
        sync_shown_state_locked(ww);
        pres_defer_remove(ww);
        update_inhibit_locked(ww);
        if (ww->surface) lost |= replace_surface(ww, false);
        else update_constraint();
    }
    tt_wl_unlock();
    wl_mark_flush();
    if (win && (lost & 1)) { tt_user_on_pointer_enter(win, false); tt_user_on_pointer_buttons_lost(); }
    if (win && (lost & 2)) tt_user_on_focus(win, false);
    if (win) tt_user_on_popup_done(win);
}
static const struct zwlr_layer_surface_v1_listener layer_surface_listener = { layer_configure, layer_closed };

/* under the lock: map ww->win's screen rect to a target wl_output and logical (lx, ly, lw, lh).
 * Returns false if the rect is outside output bounds or no usable output exists. */
static bool compute_layer_geom(struct tt_wl_window *ww, struct wl_output **out_out, int *mon_out, int *lx_out, int *ly_out, int *lw_out, int *lh_out)
{
    if (!ww || !ww->win) return false;
    RECT sr;
    tt_window_surface_rect(ww->win, &sr);
    int rw = sr.right - sr.left, rh = sr.bottom - sr.top;
    if (rw <= 0) rw = ww->app_w > 0 ? ww->app_w : 1;
    if (rh <= 0) rh = ww->app_h > 0 ? ww->app_h : 1;
    int best = -1;
    int64_t best_area = 0;
    bool pt_in_any = false;
    for (int i = 0; i < tt_wl_monitor_count(); i++) {
        tt_monitor *m = tt_wl_monitor(i);
        if (!m->output || m->logical_w <= 0 || m->logical_h <= 0) continue;
        RECT mr = tt_user_monitor_rect(i);
        if (sr.left >= mr.left && sr.left < mr.right && sr.top >= mr.top && sr.top < mr.bottom) {
            pt_in_any = true;
            best = i;
            break;
        }
        int64_t ox = (int64_t)std::min(sr.right, mr.right) - std::max(sr.left, mr.left);
        int64_t oy = (int64_t)std::min(sr.bottom, mr.bottom) - std::max(sr.top, mr.top);
        if (ox > 0 && oy > 0 && ox * oy > best_area) {
            best_area = ox * oy;
            best = i;
        }
    }
    bool note = ww->layer_note;
    if (note && best < 0) best = tt_user32::monitor_from_rect(&sr, nullptr);   /* it slides in from outside */
    else if (best < 0 || (!pt_in_any && best_area <= 0)) return false;
    tt_monitor *m = tt_wl_monitor(best);
    RECT mr = tt_user_monitor_rect(best);
    int mr_w = mr.right - mr.left, mr_h = mr.bottom - mr.top;
    if (mr_w <= 0 || mr_h <= 0) return false;
    double sx = (double)m->logical_w / (double)mr_w;
    double sy = (double)m->logical_h / (double)mr_h;
    int lw = std::max(1, (int)lround(rw * sx));
    int lh = std::max(1, (int)lround(rh * sy));
    int lx = (int)lround((sr.left - mr.left) * sx);
    int ly = (int)lround((sr.top - mr.top) * sy);
    int max_x = std::max(0, m->logical_w - lw);
    int max_y = std::max(0, m->logical_h - lh);
    if (!note) {
        lx = std::clamp(lx, 0, max_x);
        ly = std::clamp(ly, 0, max_y);
    }
    if (out_out) *out_out = (struct wl_output *)m->output;
    if (mon_out) *mon_out = best;
    if (lx_out) *lx_out = lx;
    if (ly_out) *ly_out = ly;
    if (lw_out) *lw_out = lw;
    if (lh_out) *lh_out = lh;
    return true;
}

/* under the lock: may w be a note: a frameless window shown without activation (a launcher's message, an overlay)? As a
 * toplevel it would get the keyboard from the compositor and the program in front would lose it (bug: full-screen games paused);
 * a layer surface without the keyboard does not. Not what may be a program's main window: with a task bar entry, buttons, a
 * sizing border, or over the whole monitor (but for WS_EX_NOACTIVATE: an overlay). */
static bool note_fits(const tt_window *w)
{
    DWORD style = w->style, ex = w->exstyle;
    /* SDL3/Chromium borderless tool toasts carry WS_CAPTION|WS_MINIMIZEBOX and strip the frame via WM_NCCALCSIZE */
    bool custom_tool = __atomic_load_n(&w->custom_frame, __ATOMIC_ACQUIRE) && (ex & 0x00000080u /* WS_EX_TOOLWINDOW */);
    DWORD forbid = custom_tool ? 0x40050000u /* WS_CHILD, THICKFRAME, MAXIMIZEBOX */
                               : 0x40470000u /* WS_CHILD, DLGFRAME, THICKFRAME, MINIMIZEBOX, MAXIMIZEBOX */;
    if (!(style & 0x80000000u /* WS_POPUP */) || (style & forbid) ||
        (ex & 0x00040000u /* WS_EX_APPWINDOW */) || !(ex & 0x08000088u /* NOACTIVATE, TOOLWINDOW, TOPMOST */) || w->minimized || w->maximized) return false;
    RECT r = tt_rect_load(&w->rect), m = tt_user_monitor_rect(tt_user32::monitor_from_rect(&r, nullptr));
    return (ex & 0x08000000u /* NOACTIVATE */) || r.left > m.left || r.top > m.top || r.right < m.right || r.bottom < m.bottom;
}
/* Borderless tool popup eligible for zwlr_layer_surface_v1 when a tray menu is pending (includes WM_NCCALCSIZE-borderless SDL3/CEF menus). */
static bool tray_fits(const tt_window *w)
{
    DWORD style = w->style, ex = w->exstyle;
    return (style & 0x80000000u /* WS_POPUP */) && !(style & 0x40050000u /* WS_CHILD, THICKFRAME, MAXIMIZEBOX */) &&
           (!(style & 0x00400000u /* WS_DLGFRAME (covers WS_CAPTION) */) || __atomic_load_n(&w->custom_frame, __ATOMIC_ACQUIRE)) &&
           (ex & 0x00000080u /* WS_EX_TOOLWINDOW */) && !(ex & 0x00040000u /* WS_EX_APPWINDOW */) &&
           !w->minimized && !w->maximized && !w->fullscreen;
}
/* under the lock: true when ww qualifies to be mapped as a positioned zwlr_layer_surface_v1: a tray popup, or a note */
static bool should_use_layer(struct tt_wl_window *ww, struct wl_output **out_out, int *mon_out, int *lx_out, int *ly_out, int *lw_out, int *lh_out)
{
    if (!wl.layer_shell || !ww || !ww->win || ww->is_popup) return false;
    ww->layer_note = false;
    bool tray = (tray_menu_pending() || !layer_stack.empty()) && tray_fits(ww->win) && !ww->fullscreen;
    if (tray) ww->passive = false;   /* the user's click on the icon opened it: it takes the keyboard, however it is shown */
    else if (!(ww->layer_note = ww->passive && note_fits(ww->win))) return false;
    if (!toplevel_mapped(ww->owner_ww) && compute_layer_geom(ww, out_out, mon_out, lx_out, ly_out, lw_out, lh_out)) return true;
    return ww->layer_note = false;
}

/* under the lock: attach a zwlr_layer_surface_v1 role to ww->surface (surf_role must be 0 or 2) */
static void create_layer_role(struct tt_wl_window *ww, struct wl_output *target_out, int mon_idx, int lx, int ly, int lw, int lh)
{
    if (!ww->surface || !wl.layer_shell) return;
    if (!ww->layer_note && std::find(layer_stack.begin(), layer_stack.end(), ww) == layer_stack.end() &&
        !tt::try_vec_grow(layer_stack, layer_stack.size() + 1u))
        return;
    ww->layer_surf = zwlr_layer_shell_v1_get_layer_surface(wl.layer_shell, ww->surface, target_out,
                                                           ww->layer_note && !(ww->win->exstyle & 0x8u /* WS_EX_TOPMOST */) ? ZWLR_LAYER_SHELL_V1_LAYER_TOP : ZWLR_LAYER_SHELL_V1_LAYER_OVERLAY,
                                                           ww->layer_note ? "titania-notification" : "titania-tray-menu");
    if (!ww->layer_surf) return;
    ww->surf_role = 2;
    ww->is_layer = true;
    ww->layer_mon = mon_idx;
    ww->layer_x = lx; ww->layer_y = ly;
    ww->layer_w = lw; ww->layer_h = lh;
    ww->surf_w = lw; ww->surf_h = lh;
    if (ww->in_on) send_input_region(ww);
    zwlr_layer_surface_v1_add_listener(ww->layer_surf, &layer_surface_listener, ww);
    zwlr_layer_surface_v1_set_size(ww->layer_surf, (uint32_t)lw, (uint32_t)lh);
    zwlr_layer_surface_v1_set_anchor(ww->layer_surf, ZWLR_LAYER_SURFACE_V1_ANCHOR_TOP | ZWLR_LAYER_SURFACE_V1_ANCHOR_LEFT);
    zwlr_layer_surface_v1_set_exclusive_zone(ww->layer_surf, -1);
    zwlr_layer_surface_v1_set_margin(ww->layer_surf, ly, 0, 0, lx);
    uint32_t ver = zwlr_layer_surface_v1_get_version(ww->layer_surf);
    bool can_ondemand = ver >= ZWLR_LAYER_SURFACE_V1_KEYBOARD_INTERACTIVITY_ON_DEMAND_SINCE_VERSION;
    uint32_t ki = ZWLR_LAYER_SURFACE_V1_KEYBOARD_INTERACTIVITY_NONE;
    ww->layer_excl_pending = false;
    if (!ww->layer_note && can_ondemand) {
        /* Start tray menus EXCLUSIVE so KWin grants immediate keyboard focus on map even when Plasma SNI
         * provided no activation token; kb_enter() immediately downgrades to ON_DEMAND so clicks outside dismiss. */
        ki = ZWLR_LAYER_SURFACE_V1_KEYBOARD_INTERACTIVITY_EXCLUSIVE;
        ww->layer_excl_pending = true;
    } else if (ww->note_keys && can_ondemand) {
        ki = ZWLR_LAYER_SURFACE_V1_KEYBOARD_INTERACTIVITY_ON_DEMAND;
    }
    zwlr_layer_surface_v1_set_keyboard_interactivity(ww->layer_surf, ki);
    if (!ww->layer_note) layer_add(ww);
    TT_TRACE("wayland: layer_surface hwnd=%p pos=(%d,%d) size=%dx%d mon=%d\n", ww->win ? ww->win->hwnd : NULL, lx, ly, lw, lh, mon_idx);
}

static bool layer_update_locked(struct tt_wl_window *ww, int *lost_out, tt_window **win_out, bool *sent_out)
{
    if (!ww->is_layer || !ww->layer_surf || !ww->win) return false;
    RECT sr;
    tt_window_surface_rect(ww->win, &sr);
    int old_app_w = ww->app_w, old_app_h = ww->app_h;
    ww->app_w = std::max(1, (int)(sr.right - sr.left));
    ww->app_h = std::max(1, (int)(sr.bottom - sr.top));
    bool app_changed = (ww->app_w != old_app_w || ww->app_h != old_app_h);
    struct wl_output *target_out = NULL;
    int lx = ww->layer_x, ly = ww->layer_y, lw = ww->layer_w, lh = ww->layer_h, mon = ww->layer_mon;
    if (compute_layer_geom(ww, &target_out, &mon, &lx, &ly, &lw, &lh)) {
        if (mon != ww->layer_mon && target_out) {
            int lost = 0;
            unmap_child_popups(ww, false, false, &lost);
            layer_remove(ww);
            zwlr_layer_surface_v1_destroy(ww->layer_surf);
            ww->layer_surf = NULL;
            ww->is_layer = false;
            ww->layer_excl_pending = false;
            ww->configured = false;
            sync_shown_state_locked(ww);
            pres_defer_remove(ww);
            if (ww->surface) lost |= replace_surface(ww, false);
            if (!ww->surface) create_bare_surface(ww, false);
            if (ww->surface) {
                create_layer_role(ww, target_out, mon, lx, ly, lw, lh);
                if (ww->layer_surf && ww->shown) wl_surface_commit(ww->surface);
            }
            if (lost_out) *lost_out = lost;
            if (win_out) *win_out = ww->win;
            if (sent_out) *sent_out = true;
            return true;
        }
        bool dirty = false;
        bool size_changed = (lw != ww->layer_w || lh != ww->layer_h);
        if (size_changed) {
            zwlr_layer_surface_v1_set_size(ww->layer_surf, (uint32_t)lw, (uint32_t)lh);
            ww->layer_w = lw; ww->layer_h = lh;
            ww->surf_w = lw; ww->surf_h = lh;
            dirty = true;
        }
        if (lx != ww->layer_x || ly != ww->layer_y) {
            zwlr_layer_surface_v1_set_margin(ww->layer_surf, ly, 0, 0, lx);
            ww->layer_x = lx; ww->layer_y = ly;
            dirty = true;
        }
        if ((size_changed || app_changed) && ww->in_on) {
            send_input_region(ww);
            dirty = true;
        }
        if (dirty || app_changed) {
            if (ww->configured && ww->shown && ww->surface) {
                prepare_background_locked(ww);
                if (ww->configured && ww->shown && ww->surface) {
                    update_vk_viewport(ww);
                    attach_background(ww);
                    sync_gl_children(ww, false);
                    update_constraint(ww);
                    wl_surface_commit(ww->surface);
                    if (sent_out) *sent_out = true;
                }
            } else if (ww->shown && ww->surface) {
                wl_surface_commit(ww->surface);
                if (sent_out) *sent_out = true;
            }
        }
    }
    return true;
}

static void state_reset_wait(struct tt_wl_window *ww);
static void show_apply_locked(struct tt_wl_window *ww, bool show, int *lost_out, tt_window **grab_win_out);

bool tt_wl_layer_update(struct tt_wl_window *ww)
{
    if (!ww || !wl.ok) return false;
    int lost = 0;
    tt_window *win = NULL;
    tt_window *grab_win = NULL;
    bool sent = false;
    tt_wl_lock();
    if (ww->is_layer && ww->shown && should_defer_empty(ww)) {
        show_apply_locked(ww, false, &lost, &grab_win);
        win = ww->win;
        tt_wl_unlock();
        flush();
        if (grab_win) tt_user_on_grab_end(grab_win);
        if (win && (lost & 1)) { tt_user_on_pointer_enter(win, false); tt_user_on_pointer_buttons_lost(); }
        if (win && (lost & 2)) tt_user_on_focus(win, false);
        return true;
    }
    if (ww->is_layer && ww->layer_note && ww->shown && ww->win && !note_fits(ww->win)) {   /* it became a window that only a toplevel can be */
        ww->passive = false;
        tt_wl_unlock();
        tt_wl_show(ww, false); tt_wl_show(ww, true);
        return false;
    }
    /* SDL3/CEF tray menus may show at 2x1 before WM_NCCALCSIZE + resize sets custom_frame: promote in-place once it qualifies */
    struct wl_output *target_out = NULL;
    int mon_idx = -1, lx = 0, ly = 0, lw = 0, lh = 0;
    if (!ww->is_layer && !ww->is_popup && ww->shown && ww->win && wl.layer_shell && !should_defer_empty(ww) &&
        (tray_menu_pending() || !layer_stack.empty()) && tray_fits(ww->win) && !ww->fullscreen &&
        !toplevel_mapped(ww->owner_ww) && compute_layer_geom(ww, &target_out, &mon_idx, &lx, &ly, &lw, &lh)) {
        ww->passive = false;
        ww->layer_note = false;
        RECT sr, wc = tt_rect_load(&ww->win->client);
        tt_window_surface_rect(ww->win, &sr);
        ww->app_w = std::max(1, (int)(sr.right - sr.left));
        ww->app_h = std::max(1, (int)(sr.bottom - sr.top));
        ww->content_x = std::max(0, (int)(wc.left - sr.left));
        ww->content_y = std::max(0, (int)(wc.top - sr.top));
        unmap_child_popups(ww, false, false, &lost);
        if (wl.grab_ww == ww) {
            grab_win = ww->win;
            wl.grab_ww = NULL;
            wl.grab_left = false;
            wl.grab_resizing = false;
        }
        ww->configured = false;
        ww->cfg_fullscreen = ww->cfg_maximized = ww->cfg_tiled = ww->cfg_suspended = ww->pending_suspended = ww->deactivated = false;
        sync_shown_state_locked(ww);
        state_reset_wait(ww);
        __atomic_store_n(&ww->win->tiled, false, __ATOMIC_RELAXED);
        pres_defer_remove(ww);
        ww->test_replace = false;
        drop_dialog(ww);
        if (ww->deco) { zxdg_toplevel_decoration_v1_destroy(ww->deco); ww->deco = NULL; }
        if (ww->top) { xdg_toplevel_destroy(ww->top); ww->top = NULL; }
        owner_gone(ww);
        if (ww->xdg) { xdg_surface_destroy(ww->xdg); ww->xdg = NULL; }
        ww->geom_w = ww->geom_h = 0;
        if (ww->surface) lost |= replace_surface(ww, false);
        else create_bare_surface(ww, false);
        if (ww->surface) {
            create_layer_role(ww, target_out, mon_idx, lx, ly, lw, lh);
            if (ww->layer_surf) {
                /* Clear stale held_leave/held_dead from the retired xdg_toplevel so an async
                 * wl_keyboard.leave(old) cannot fire tt_user_on_focus_gone() at the promoted tray menu. */
                clear_held_leave_locked();
                ww->shown = true;
                sync_shown_state_locked(ww);
                wl_surface_commit(ww->surface);
            } else {
                ww->shown = false;
                sync_shown_state_locked(ww);
            }
        } else {
            ww->shown = false;
            sync_shown_state_locked(ww);
        }
        update_inhibit_locked(ww);
        bool promoted = ww->is_layer;
        win = ww->win;
        tt_wl_unlock();
        flush();
        if (grab_win) tt_user_on_grab_end(grab_win);
        if (win && (lost & 1)) { tt_user_on_pointer_enter(win, false); tt_user_on_pointer_buttons_lost(); }
        /* Do not fire WM_ACTIVATE(WA_INACTIVE) for lost & 2 when promotion succeeded: the window stays shown as a layer surface. */
        if (!promoted && win && (lost & 2)) tt_user_on_focus(win, false);
        return promoted;
    }
    bool handled = layer_update_locked(ww, &lost, &win, &sent);
    tt_wl_unlock();
    if (!handled) return false;
    if (sent) flush();
    if (win && (lost & 1)) { tt_user_on_pointer_enter(win, false); tt_user_on_pointer_buttons_lost(); }
    if (win && (lost & 2)) tt_user_on_focus(win, false);
    return true;
}

int tt_wl_test_layer(struct tt_wl_window *ww, int what)
{
    if (what == 1) { tt_wl_lock(); int r = wl.layer_shell != NULL ? 1 : 0; tt_wl_unlock(); return r; }
    if (what == 6) {
        tt_wl_lock();
        int r = (ngrab & 0xFF) | (keyboard_grabbed_away ? 0x100 : 0) | (ww && wl.grab_ww == ww ? 0x200 : 0) | (ww && wl.pointer_focus == ww ? 0x400 : 0);
        tt_wl_unlock();
        return r;
    }
    if (!ww) return -1;
    if (what == 5 || what == 8) {
        tt_wl_lock();
        struct xdg_popup *p = ww->popup;
        tt_wl_unlock();
        if (p) popup_done(ww, p);
        if (what == 5) flush_layer_kb_leaves();
        flush();
        tt_wl_lock();
        int r = ngrab;
        tt_wl_unlock();
        return r;
    }
    if (what == 7) { test_stale_top_close(ww); return 0; }
    tt_wl_lock();
    int r = -1;
    if (what == 0) r = ww->is_layer && ww->layer_surf ? 1 : 0;
    else if (what == 2) r = (int)((unsigned)(ww->layer_x & 0xFFFF) | ((unsigned)(ww->layer_y & 0xFFFF) << 16));
    else if (what == 3) r = (int)((unsigned)(ww->layer_w & 0xFFFF) | ((unsigned)(ww->layer_h & 0xFFFF) << 16));
    else if (what == 4) r = (ww->is_popup ? 1 : 0) | (ww->popup ? 2 : 0) | (ww->configured ? 4 : 0) | (ww->parent && ww->parent->is_layer ? 8 : 0) |
                            (ww->is_subsurface ? 0x10 : 0) | (ww->sub ? 0x20 : 0);
    else if (what == 9) r = (int)((unsigned)(ww->popup_x & 0xFFFF) | ((unsigned)(ww->popup_y & 0xFFFF) << 16));
    else if (what == 10) r = (int)((unsigned)(ww->geom_w & 0xFFFF) | ((unsigned)(ww->geom_h & 0xFFFF) << 16));
    else if (what == 11) r = ww->layer_excl_pending ? 1 : 0;
    tt_wl_unlock();
    return r;
}
int tt_wl_test_tray_classify(const tt_window *w)
{
    bool pend = tray_menu_pending();
    if (!w) return pend ? 1 : 0;
    bool tf = tray_fits(w);
    return (tf ? 1 : 0) | (note_fits(w) ? 2 : 0) | ((pend && tf) ? 4 : 0);
}

/* whether the coming show of ww is one without activation */
void tt_wl_set_passive(struct tt_wl_window *ww, bool passive)
{
    tt_wl_lock();
    if (!ww->shown) { ww->passive = passive; ww->note_keys = false; if (passive) ww->passive_ns = mono_ns(); }
    tt_wl_unlock();
}
/* ww's window became the active one. A note may have the keyboard then: by the user's click, or, for a tool window, when we have
 * the right to ask for it (a compositor may give it at once). Else it becomes a toplevel: it may be the program's main window, which
 * belongs in the task bar, and without that right the compositor decides, as for any window. */
void tt_wl_note_activated(struct tt_wl_window *ww, bool click)
{
    if (!ww || !ww->layer_note) return;
    tt_wl_lock();
    bool on = ww->layer_note && ww->is_layer && ww->layer_surf && ww->shown && !ww->note_keys;
    bool keys = on && (click || ((ww->win->exstyle & 0x08000080u /* NOACTIVATE, TOOLWINDOW */) && (focus_request(ww) || startup_activate(ww))));
    if (keys) {
        ww->note_keys = true;
        if (zwlr_layer_surface_v1_get_version(ww->layer_surf) >= ZWLR_LAYER_SURFACE_V1_KEYBOARD_INTERACTIVITY_ON_DEMAND_SINCE_VERSION)
            zwlr_layer_surface_v1_set_keyboard_interactivity(ww->layer_surf, ZWLR_LAYER_SURFACE_V1_KEYBOARD_INTERACTIVITY_ON_DEMAND);
        if (ww->configured) wl_surface_commit(ww->surface);
    } else if (on) { ww->passive = false; ww->want_focus = true; }   /* asked for when the toplevel is mapped */
    tt_wl_unlock();
    if (keys) flush();
    else if (on) { tt_wl_show(ww, false); tt_wl_show(ww, true); }
}
static void state_before_show(struct tt_wl_window *ww);
static void state_after_commit(struct tt_wl_window *ww);
static void state_reset_wait(struct tt_wl_window *ww);
static void state_guard_erase(struct tt_wl_window *ww);
namespace tt_wl {
void state_roles_reset(struct tt_wl_window *ww);
void state_on_configure(struct tt_wl_window *ww, bool pending_fs, bool pending_max, bool fs_done_now, bool max_done_now);
void send_minimized_locked(struct tt_wl_window *ww);
}
/* under the lock: map/unmap a non-popup window without touching ww->want_show */
static void show_apply_locked(struct tt_wl_window *ww, bool show, int *lost_out, tt_window **grab_win_out)
{
    int lost = 0;
    if (show && !ww->shown) {
        struct wl_output *target_out = NULL;
        int mon_idx = -1, lx = 0, ly = 0, lw = 0, lh = 0;
        if (should_use_layer(ww, &target_out, &mon_idx, &lx, &ly, &lw, &lh)) {
            if (ww->surface && ww->surf_role != 0) {
                unmap_child_popups(ww, false, false, &lost);
                /* This wl_surface already carried a role; tear it down and replace with a fresh bare surface. */
                if (ww->surf_role == 1) {
                    drop_dialog(ww);
                    if (ww->deco) { zxdg_toplevel_decoration_v1_destroy(ww->deco); ww->deco = NULL; }
                    if (ww->top) { xdg_toplevel_destroy(ww->top); ww->top = NULL; }
                    owner_gone(ww);
                    if (ww->xdg) { xdg_surface_destroy(ww->xdg); ww->xdg = NULL; }
                    ww->geom_w = ww->geom_h = 0;
                }
                lost |= replace_surface(ww, false);
            } else if (!ww->surface) {
                create_bare_surface(ww, false);
            }
            if (ww->surface) {
                create_layer_role(ww, target_out, mon_idx, lx, ly, lw, lh);
                if (ww->layer_surf) {
                    ww->shown = true;
                    ww->configured = false;
                    sync_shown_state_locked(ww);
                    wl_surface_commit(ww->surface);    /* initial commit without buffer -> configure */
                }
            }
        } else {
            if (ww->surface && ww->surf_role == 2) {
                unmap_child_popups(ww, false, false, &lost);
                /* Previously used as a layer surface: give it a fresh wl_surface for xdg_toplevel. */
                lost |= replace_surface(ww, true);
            } else if (!ww->surface) {
                create_surfaces(ww);
            } else if (!ww->xdg) {
                if (!ww->fifo && !ww->timer) pace_attach(ww);
                create_roles(ww);
            }
            if (ww->surface && ww->xdg) {
                if (ww->top) state_before_show(ww);
                ww->shown = true;
                ww->configured = false;
                sync_shown_state_locked(ww);
                wl_surface_commit(ww->surface);    /* initial commit without buffer -> configure */
                if (ww->top) state_after_commit(ww);
                sync_idle_inhibit_locked();
            }
        }
    } else if (!show && ww->shown) {
        unmap_child_popups(ww, false, false, &lost);
        if (keyboard_grabbed_away && wl.keyboard_focus == ww) {
            wl.keyboard_focus = NULL;
            stop_repeat();
            if (ngrab == 0) clear_grab_focus_loss_locked();
            ksi_focus_lost(ww);
            lost |= 2;
        }
        if (wl.grab_ww == ww) {
            if (grab_win_out) *grab_win_out = ww->win;
            wl.grab_ww = NULL;
            wl.grab_left = false;
            wl.grab_resizing = false;
        }
        ww->shown = false;
        ww->configured = false;   /* the new role objects get their own first configure */
        ww->cfg_fullscreen = ww->cfg_maximized = ww->cfg_tiled = ww->cfg_suspended = ww->pending_suspended = ww->deactivated = false;
        sync_shown_state_locked(ww);
        state_reset_wait(ww);
        if (ww->win) __atomic_store_n(&ww->win->tiled, false, __ATOMIC_RELAXED);
        pres_defer_remove(ww);
        /* a paced frame may still wait in the compositor: the unmapping commit would queue behind it
         * and the new xdg_surface would meet its buffer (replace_surface); also replace when hosting
         * embedded children so all child subsurfaces detach cleanly before the next map */
        update_inhibit_locked(ww);
        bool queued = ww->surface && (ww->pace_waiting > 0 || ww->pace_wait_sent || ww->test_replace || embeds_has(ww->surface));
        ww->test_replace = false;
        ww->pace_hide_waiting = ww->pace_waiting;
        ww->pace_hide_wait_sent = ww->pace_wait_sent;
        if (ww->is_layer) {
            layer_remove(ww);
            if (ww->layer_surf) { zwlr_layer_surface_v1_destroy(ww->layer_surf); ww->layer_surf = NULL; }
            ww->is_layer = false;
            ww->layer_excl_pending = false;
            if (ww->surface) lost |= replace_surface(ww, false);
            else update_constraint();
        } else {
            if (ww->surface && !queued) { wl_surface_attach(ww->surface, NULL, 0, 0); __atomic_store_n(&ww->attached_buf, (struct wl_buffer *)NULL, __ATOMIC_RELEASE); wl_surface_commit(ww->surface); }
            /* xdg requires re-creating the role objects to map again (destroying the toplevel unmaps) */
            drop_dialog(ww);
            if (ww->deco) { zxdg_toplevel_decoration_v1_destroy(ww->deco); ww->deco = NULL; }
            if (ww->top) { xdg_toplevel_destroy(ww->top); ww->top = NULL; }
            owner_gone(ww);
            if (ww->xdg) { xdg_surface_destroy(ww->xdg); ww->xdg = NULL; }
            ww->geom_w = ww->geom_h = 0;
            if (queued) lost |= replace_surface(ww, true);
            else {
                if (ww->surface) { create_roles(ww); update_constraint(); }
                else if (lost & 2) update_constraint();
                sync_idle_inhibit_locked();
            }
        }
    }
    if (lost_out) *lost_out |= lost;
}
void tt_wl_show(struct tt_wl_window *ww, bool show)
{
    if (!ww || !wl.ok) return;
    int lost = 0;
    tt_window *grab_win = NULL;
    tt_wl_lock();
    if (!ww->win) { tt_wl_unlock(); return; }
    ww->want_show = show;
    bool want_map = show && !__atomic_load_n(&ww->win->dwm_cloaked, __ATOMIC_ACQUIRE) && !should_defer_empty(ww);
    if (want_map == ww->shown) { tt_wl_unlock(); return; }
    TT_TRACE("wayland: %s window %p (%s)\n", want_map ? "show" : "hide", ww->win->hwnd, ww->is_popup ? "popup" : "toplevel");
    if (ww->is_popup) {
        if (want_map && !ww->shown) {
            if (ww->parent && !ww->surface) ensure_popup_surface(ww);
            popup_map(ww);
        } else if (!want_map && ww->shown) {
            lost = popup_unmap(ww);
        }
        tt_window *w = ww->win;
        tt_wl_unlock();
        flush();
        if (w && (lost & 1)) { tt_user_on_pointer_enter(w, false); tt_user_on_pointer_buttons_lost(); }
        return;
    }
    show_apply_locked(ww, want_map, &lost, &grab_win);
    tt_window *w = ww->win;
    tt_wl_unlock();
    flush();
    if (grab_win) tt_user_on_grab_end(grab_win);
    /* what the leave events of a replaced surface would have said (replace_surface) */
    if (w && (lost & 1)) { tt_user_on_pointer_enter(w, false); tt_user_on_pointer_buttons_lost(); }
    if (w && (lost & 2)) tt_user_on_focus(w, false);
}

static void destroy_extra(struct tt_wl_window *ww, struct tt_wl_window::vk_extra *x, bool keep = false);
static void keep_dead_wsi(struct wl_surface *s, struct wsi_dead_node *n, void *cleanup_ptr = NULL, void (*cleanup)(void *) = NULL);
void tt_wl_destroy(struct tt_wl_window *ww)
{
    if (!ww) return;
    tt_wl_lock();
    /* the leave events will name no window: user32 learns here that the releases go elsewhere (bug: held keys and buttons stayed down) */
    tt_window *pwin = wl.pointer_focus == ww ? ww->win : NULL, *kwin = wl.keyboard_focus == ww ? ww->win : NULL;
    if (wl.pointer_focus == ww) { wl.pointer_focus = NULL; wl.pointer_serial = 0; wl.buttons_down = 0; }
    if (wl.keyboard_focus == ww) { wl.keyboard_focus = NULL; stop_repeat(); clear_grab_focus_loss_locked(); }
    if (ww->attn) { ww->attn->ww = NULL; ww->attn = NULL; }   /* its token comes for nobody */
    if (ww->act) { ww->act->ww = NULL; ww->act = NULL; }
    warp_forget(ww);
    text_input_forget(ww);
    dnd_forget_window(ww);
    touch_tablet_forget(ww);
    for (size_t i = 0; i < wl.toplevels.size(); ) {
        if (wl.toplevels[i] == ww) { wl.toplevels[i] = wl.toplevels.back(); wl.toplevels.pop_back(); }
        else i++;
    }
    if (wl.confine_ww == ww) wl.confine_ww = NULL;   /* ClipCursor's window: its confinement ends with it */
    /* a compositor move/resize of this window ends with it: later pointer events must not take the dead
     * window for the grab's owner, and user32 learns that the drag is over (its hand drag state) */
    tt_window *grab_win = wl.grab_ww == ww ? ww->win : NULL;
    if (wl.grab_ww == ww) { wl.grab_ww = NULL; wl.grab_left = false; wl.grab_resizing = false; }
    /* Unmap any grabbing popups above ww and any live child popups top-down before tearing down ww's role. */
    int child_lost = 0;
    unmap_popups_above(ww, false, &child_lost);
    unmap_child_popups(ww, false, false, &child_lost);
    mapped_popup_remove(ww);
    if (ww->sub) {
        struct tt_wl_window *parent = ww->parent;
        struct wl_surface *ps = ww->sub_parent_surface;
        wl_subsurface_destroy(ww->sub);
        ww->sub = NULL;
        ww->sub_parent_surface = NULL;
        if (parent && ps && parent->surface == ps && parent->configured && parent->shown) wl_surface_commit(parent->surface);
    } else {
        ww->sub_parent_surface = NULL;
    }
    for (size_t i = 0; i < all_popups.size(); ) {
        if (all_popups[i] == ww) { all_popups[i] = all_popups.back(); all_popups.pop_back(); }
        else { if (all_popups[i]->parent == ww) all_popups[i]->parent = NULL; ++i; }
    }
    /* a confinement, idle inhibitor or pointer lock made for its surfaces ends with them: kept, it
     * blocked the next one (each is made only while none exists), and its surface pointer could
     * match a later surface at the same address (replace_surface would move it there) */
    if (ww->surface || ww->vk_surface) {
        auto mine = [ww](struct wl_surface *s) { return s && (s == ww->surface || s == ww->vk_surface); };
        if (wl.confined && mine(wl.confined_surface)) { zwp_confined_pointer_v1_destroy(wl.confined); wl.confined = NULL; }
        if (wl.idle_inhibitor && mine(wl.inhibit_surface)) { zwp_idle_inhibitor_v1_destroy(wl.idle_inhibitor); wl.idle_inhibitor = NULL; }
        if (wl.locked && mine(wl.locked_surface)) drop_lock(false);
        if (mine(wl.confined_surface)) wl.confined_surface = NULL;
        if (mine(wl.inhibit_surface)) wl.inhibit_surface = NULL;
        if (mine(wl.locked_surface)) wl.locked_surface = NULL;
    }
    if (wl.want_idle_inhibit && !wl.idle_inhibitor) sync_idle_inhibit_locked();
    ww->win = NULL;
    if (ww->surface) embeds_detach(ww->surface);
    ww->gdi_last = -1;
    ww->gdi_deferred = false;
    for (int i = 0; i < 3; i++) {
        ww->gdi[i].owner = NULL;
        if (ww->gdi[i].writing || ww->gdi[i].busy > 0) ww->gdi[i].retired = true;
        else gdi_buf_free(&ww->gdi[i]);
    }
    free(ww->pend); ww->pend = NULL; ww->pend_composed = false;
    if (ww->tearing) wp_tearing_control_v1_destroy(ww->tearing);
    if (ww->vk_ctype) { wp_content_type_v1_destroy(ww->vk_ctype); ww->vk_ctype = NULL; }
    if (ww->ctype) { wp_content_type_v1_destroy(ww->ctype); ww->ctype = NULL; }
    pres_defer_remove(ww);
    ww->pres_anchored = false;
    if (ww->ksi) { zwp_keyboard_shortcuts_inhibitor_v1_destroy(ww->ksi); ww->ksi = NULL; }
    if (ww->syncobj) wp_linux_drm_syncobj_surface_v1_destroy(ww->syncobj);
    ww->syncobj = NULL;
    dmabuf_fb_end(ww->content_fb);
    if (ww->vk_viewport) wp_viewport_destroy(ww->vk_viewport);
    if (ww->vk_sub) wl_subsurface_destroy(ww->vk_sub);
    /* a Vulkan surface's wl_surface outlives the window until vkDestroySurfaceKHR: Mesa's WSI still names it */
    while (ww->vk_extras) destroy_extra(ww, ww->vk_extras, true);
    detach_gl_children(ww);
    if (ww->vk_surface) {
        if (ww->wsi_surfaces > 0) keep_dead_wsi(ww->vk_surface, &ww->vk_dead_node);
        else wl_surface_destroy(ww->vk_surface);
    }
    ww->wsi_surfaces = 0;
    if (ww->deco) zxdg_toplevel_decoration_v1_destroy(ww->deco);
    grab_remove(ww);
    if (ww->popup) xdg_popup_destroy(ww->popup);
    layer_remove(ww);
    if (ww->layer_surf) { zwlr_layer_surface_v1_destroy(ww->layer_surf); ww->layer_surf = NULL; }
    ww->is_layer = false;
    ww->layer_excl_pending = false;
    ww->deactivated = false;
    ww->surf_role = 0;
    drop_dialog(ww);
    if (ww->top) { xdg_toplevel_destroy(ww->top); ww->top = NULL; }
    owner_gone(ww);
    ww->parent_sent = NULL; ww->owner_ww = NULL;
    for (size_t i = 0; i < dlg.owned.size(); ) {
        if (dlg.owned[i] == ww) { dlg.owned[i] = dlg.owned.back(); dlg.owned.pop_back(); }
        else i++;
    }
    icon_release(ww->icon, ww->icon_bufs); ww->icon = NULL; ww->icon_bufs = NULL; ww->icon_on_top = false;
    if (ww->icon_images) { delete ww->icon_images; ww->icon_images = NULL; icon_sets--; }   /* the struct is kept, its pixels not */
    if (ww->icon_native) { delete ww->icon_native; ww->icon_native = NULL; }
    if (ww->xdg) xdg_surface_destroy(ww->xdg);
    if (ww->fscale) wp_fractional_scale_v1_destroy(ww->fscale);
    if (ww->viewport) wp_viewport_destroy(ww->viewport);
    if (ww->amod) wp_alpha_modifier_surface_v1_destroy(ww->amod);
    ww->amod = NULL; ww->amod_for = NULL; ww->amod_sent = UINT32_MAX; ww->input_rects = -1;
    if (ww->c_clip_on) pixman_region32_fini(&ww->c_clip);
    if (ww->c_solid_on) pixman_region32_fini(&ww->c_solid);
    if (ww->in_on) pixman_region32_fini(&ww->in_rgn);
    ww->c_solid_on = false;
    __atomic_store_n(&ww->c_clip_on, false, __ATOMIC_RELEASE);
    __atomic_store_n(&ww->in_on, false, __ATOMIC_RELEASE);
    pace_detach(ww);
    free(ww->pace_log); ww->pace_log = NULL; ww->pace_nlog = 0;
    free(ww->cached_title); ww->cached_title = NULL;
    if (ww->surface) wl_surface_destroy(ww->surface);
    __atomic_store_n(&ww->attached_buf, (struct wl_buffer *)NULL, __ATOMIC_RELEASE);
    if (ww->bg) { buf_retire(ww->bg); ww->bg = NULL; }
    /* in-flight events (configure_current) see a dead window: nothing left to use */
    ww->tearing = NULL; ww->tearing_async = false; ww->vk_viewport = NULL; ww->vk_sub = NULL; ww->vk_surface = NULL; ww->vk_opaque_state = -1; ww->vk_presented = false; ww->deco = NULL; ww->popup = NULL; ww->top = NULL;
    ww->xdg = NULL; ww->fscale = NULL; ww->viewport = NULL; ww->surface = NULL; ww->geom_w = ww->geom_h = 0; ww->shown = false; ww->want_show = false; ww->configured = false; ww->remote_content = false; ww->cfg_fullscreen = ww->cfg_maximized = ww->cfg_tiled = ww->cfg_suspended = ww->minimized = false;
    sync_shown_state_locked(ww);
    ww->fs_req = 0; ww->max_req = 0;
    state_guard_erase(ww);
    tt_wl_unlock();
    if (grab_win) tt_user_on_grab_end(grab_win);
    if (!pwin && (child_lost & 1)) tt_user_on_pointer_enter(NULL, false);
    if ((pwin || (child_lost & 1)) && !grab_win) tt_user_on_pointer_buttons_lost();
    if (kwin) tt_user_on_keys_lost(kwin);
    flush();
    /* listeners may still reference ww for in-flight events; leak the small struct (its buffers, lists and the
     * dmabuf feedback's format vectors are freed above). shortcut: one struct per destroyed window, freeing it
     * needs a deferred reap after a wl_display_roundtrip proves no event names it; upgrade if long sessions
     * create windows by the hundred thousand */
}

void tt_wl_set_title(struct tt_wl_window *ww, const char *title)
{
    if (!ww) return;
    char *copy = title ? wire_title(strdup(title)) : NULL;
    tt_wl_lock();
    char *drop = copy;
    bool sent = false;
    if (ww->win) {
        drop = ww->cached_title;
        ww->cached_title = copy;
        sent = copy && ww->top != NULL;
        if (sent) xdg_toplevel_set_title(ww->top, copy);
    }
    tt_wl_unlock();
    free(drop);
    if (sent) flush();
}

void tt_wl_set_app_size(struct tt_wl_window *ww, int w, int h, bool resizable)
{
    if (!ww) return;
    int lost = 0;
    tt_window *win = NULL;
    bool sent = false;
    tt_wl_lock();
    if (!ww->win) { tt_wl_unlock(); return; }
    if (wl.ok && ww->is_layer && !should_defer_empty(ww)) {
        ww->resizable = resizable;
        if (layer_update_locked(ww, &lost, &win, &sent)) {
            tt_wl_unlock();
            if (sent) flush();
            if (win && (lost & 1)) { tt_user_on_pointer_enter(win, false); tt_user_on_pointer_buttons_lost(); }
            if (win && (lost & 2)) tt_user_on_focus(win, false);
            return;
        }
    }
    if (w <= 0) w = 1;
    if (h <= 0) h = 1;
    int old_app_w = ww->app_w, old_app_h = ww->app_h;
    int old_surf_w = ww->surf_w, old_surf_h = ww->surf_h;
    bool old_resizable = ww->resizable;
    ww->app_w = w; ww->app_h = h;
    ww->resizable = resizable;
    /* keep the compositor-configured surface size while maximized/fullscreen until xdg_configure confirms exit */
    if (!ww->cfg_fullscreen && !ww->cfg_maximized) {
        double s = dpi_scale_locked(ww);
        ww->surf_w = s > 1.0 ? std::max(1, (int)lround(w / s)) : w;
        ww->surf_h = s > 1.0 ? std::max(1, (int)lround(h / s)) : h;
    }
    if (wl.ok && !ww->is_popup) {
        bool want_map = ww->want_show && !__atomic_load_n(&ww->win->dwm_cloaked, __ATOMIC_ACQUIRE) && !should_defer_empty(ww);
        if (want_map != ww->shown) {
            if (want_map) size_limits(ww);
            tt_window *grab_win = NULL;
            show_apply_locked(ww, want_map, &lost, &grab_win);
            tt_window *w_cb = ww->win;
            tt_wl_unlock();
            flush();
            if (grab_win) tt_user_on_grab_end(grab_win);
            if (w_cb && (lost & 1)) { tt_user_on_pointer_enter(w_cb, false); tt_user_on_pointer_buttons_lost(); }
            if (w_cb && (lost & 2)) tt_user_on_focus(w_cb, false);
            return;
        }
    }
    bool limits_changed = size_limits(ww);
    bool unchanged = ww->app_w == old_app_w && ww->app_h == old_app_h &&
                     ww->surf_w == old_surf_w && ww->surf_h == old_surf_h &&
                     ww->resizable == old_resizable && !limits_changed;
    if (unchanged && (!ww->configured || !ww->shown || !ww->surface || parent_surface_in_sync(ww))) {
        bool moved = (ww->configured && ww->shown && ww->surface) && reposition_child_popups_locked(ww, true);
        tt_wl_unlock();
        if (moved) flush();
        return;
    }
    bool committed = false;
    if (ww->configured && ww->shown && ww->surface) {
        prepare_background_locked(ww);
        if (ww->configured && ww->shown && ww->surface) {
            update_vk_viewport(ww);
            attach_background(ww);
            update_constraint(ww);   /* clip region in surface units follows the new floating size; committed right below */
            if (ww->in_on && (ww->in_surf_w != ww->surf_w || ww->in_surf_h != ww->surf_h ||
                              ww->in_app_w != ww->app_w || ww->in_app_h != ww->app_h))
                send_input_region(ww);
            reposition_child_popups_locked(ww, false);
            wl_surface_commit(ww->surface);
            committed = true;
        }
    } else if (limits_changed && ww->shown && ww->surface) {
        wl_surface_commit(ww->surface);
        committed = true;
    }
    tt_wl_unlock();
    if (committed || limits_changed) flush();
}

/* under the lock. A fixed size is taken back once the window may change size (WS_THICKFRAME, fullscreen, maximized):
 * kept, it pinned a fullscreen window to its old floating size (bug: SDL's borderless fullscreen stayed floating) */
bool tt_wl::size_limits(struct tt_wl_window *ww)
{
    if (!ww->top) return false;
    bool fixed = !ww->resizable && !ww->fullscreen && !ww->maximized && !ww->cfg_fullscreen && !ww->cfg_maximized;
    int w = fixed ? (ww->surf_w > 0 ? ww->surf_w : ww->app_w) : 0;
    int h = fixed ? (ww->surf_h > 0 ? ww->surf_h : ww->app_h) : 0;
    if (w == ww->fixed_w && h == ww->fixed_h) return false;
    xdg_toplevel_set_min_size(ww->top, w, h); xdg_toplevel_set_max_size(ww->top, w, h);
    ww->fixed_w = w; ww->fixed_h = h;
    return true;
}
void tt_wl_get_client_size(struct tt_wl_window *ww, int *w, int *h)
{
    if (!ww) { if (w) *w = 0; if (h) *h = 0; return; }
    tt_wl_lock();
    if (w) *w = ww->app_w;
    if (h) *h = ww->app_h;
    tt_wl_unlock();
}
void tt_wl_set_content_offset(struct tt_wl_window *ww, int x, int y)
{
    if (!ww) return;
    tt_wl_lock();
    if (ww->content_x == x && ww->content_y == y) { tt_wl_unlock(); return; }
    ww->content_x = x; ww->content_y = y;
    bool sent = ww->configured && ww->shown && ww->surface && (ww->vk_sub || ww->vk_extras || ww->gl_children);
    if (sent) {
        update_vk_viewport(ww);
        update_constraint(ww);
        if (!gdi_flush_deferred_locked(ww)) wl_surface_commit(ww->surface);
    }
    tt_wl_unlock();
    if (sent) flush();
}

/* The compositor's answer to a set_(un)fullscreen, set_(un)maximized, or set_minimized request:
 * - KWS-2 / KWS-3: a new fullscreen or maximize request goes out only once the last one is answered
 *   (xdg_configure, or 500 ms after its wl_display.sync for a silent/refusing compositor); rapid
 *   unanswered toggles coalesce to the latest wish so KWin does not destroy/replace decorations twice.
 * - P2W-2: set_minimized tracks its wl_display.sync so a delayed pre-minimize wl_keyboard.enter does
 *   not restore a window minimized right after creation/map. */
static struct tt_wl_window *state_guards_head;
static int64_t deco_due;   /* earliest due_ns across deco/fs/max, 0 none; written under tt_wl_lock */
static wl_state_guard *state_guard_find(struct tt_wl_window *ww)
{
    return (ww && ww->sg_linked) ? &ww->sg : NULL;
}
static wl_state_guard &state_guard(struct tt_wl_window *ww)
{
    if (!ww->sg_linked) {
        ww->sg = {};
        ww->sg_prev = NULL;
        ww->sg_next = state_guards_head;
        if (state_guards_head) state_guards_head->sg_prev = ww;
        state_guards_head = ww;
        ww->sg_linked = true;
    }
    return ww->sg;
}
static void state_guard_erase(struct tt_wl_window *ww)
{
    if (!ww || !ww->sg_linked) return;
    if (ww->sg_prev) ww->sg_prev->sg_next = ww->sg_next;
    else state_guards_head = ww->sg_next;
    if (ww->sg_next) ww->sg_next->sg_prev = ww->sg_prev;
    ww->sg_prev = ww->sg_next = NULL;
    ww->sg_linked = false;
    ww->sg = {};
}
static void state_reset_wait(struct tt_wl_window *ww)
{
    if (wl_state_guard *g = state_guard_find(ww)) {
        g->fs_wait = g->max_wait = g->min_wait = false;
        g->min_req = g->min_done = 0;
        g->fs_due_ns = g->max_due_ns = g->fs_sync_ns = g->max_sync_ns = 0;
    }
}
static void state_arm_due(int64_t &slot, int64_t due = 0)
{
    if (!due) due = mono_ns() + 500000000;
    slot = due;
    int64_t cur = __atomic_load_n(&deco_due, __ATOMIC_ACQUIRE);
    if (!cur || due < cur) {
        __atomic_store_n(&deco_due, due, __ATOMIC_RELEASE);
        if (pthread_self() != wl.thread) wl_wake_event_thread();
    }
}
static uint32_t fs_seq, fs_done;
static bool fs_refuse_test;   /* test hook: the compositor ignores set_(un)fullscreen */
static void fs_sync_done(void *d, struct wl_callback *cb, uint32_t t)
{
    (void)t;
    wl_callback_destroy(cb);
    uint32_t seq = (uint32_t)((uintptr_t)d & 0xFFFFFFFFu);
    __atomic_store_n(&fs_done, seq, __ATOMIC_RELEASE);
    tt_wl_lock();
    for (struct tt_wl_window *ww = state_guards_head; ww; ww = ww->sg_next) {
        wl_state_guard &g = ww->sg;
        if (g.fs_wait_seq == seq) {
            g.fs_done = seq;
            g.fs_sync_ns = mono_ns();
            bool want_diff = ww->fullscreen != g.fs_sent || (ww->fullscreen && g.fs_want_mon != g.fs_sent_mon);
            if (g.fs_wait && want_diff && !g.fs_due_ns) state_arm_due(g.fs_due_ns, g.fs_sync_ns + 500000000);
            else if (!want_diff && ww->fs_req) g.fs_done = ww->fs_req;
        }
    }
    tt_wl_unlock();
}
static const struct wl_callback_listener fs_sync_listener = { fs_sync_done };
/* under the lock: the request a configure arriving now answers (the low 28 bits, never 0), 0 none or not yet */
uint32_t tt_wl::fs_settled(struct tt_wl_window *ww)
{
    if (!ww->fs_req) return 0;
    wl_state_guard *g = state_guard_find(ww);
    uint32_t done_seq = g ? g->fs_done : __atomic_load_n(&fs_done, __ATOMIC_ACQUIRE);
    bool done = (int32_t)(done_seq - ww->fs_req) >= 0 || mono_ns() - ww->fs_req_ns > 500000000;
    return done ? ww->fs_req & 0x0FFFFFFF : 0;
}
static bool fs_send_locked(struct tt_wl_window *ww)
{
    wl_state_guard *g = state_guard_find(ww);
    if (!g || !ww->top || !ww->shown || !ww->configured) return false;
    bool want_diff = ww->fullscreen != g->fs_sent || (ww->fullscreen && g->fs_want_mon != g->fs_sent_mon);
    if (!want_diff) {
        if (!g->fs_wait && ww->fs_req) g->fs_done = ww->fs_req;
        return false;
    }
    if (g->fs_wait) {
        if (g->fs_wait_seq && (int32_t)(g->fs_done - g->fs_wait_seq) >= 0) {
            int64_t due = g->fs_sync_ns + 500000000;
            if (mono_ns() >= due) { g->fs_wait = false; g->fs_due_ns = 0; }
            else { if (!g->fs_due_ns) state_arm_due(g->fs_due_ns, due); return false; }
        } else return false;
    }
    /* min/max size is double-buffered while set_fullscreen is immediate: lift fixed limits before asking */
    if (!fs_refuse_test) {
        if (ww->fullscreen && size_limits(ww) && ww->surface) wl_surface_commit(ww->surface);
        if (ww->fullscreen) {
            tt_monitor *m = tt_wl_monitor(g->fs_want_mon);
            xdg_toplevel_set_fullscreen(ww->top, m ? (struct wl_output *)m->output : NULL);
        } else xdg_toplevel_unset_fullscreen(ww->top);   /* xdg_configure restores fixed limits once unfullscreened */
    }
    g->fs_sent = ww->fullscreen;
    g->fs_sent_mon = g->fs_want_mon;
    g->fs_prev_cfg = ww->cfg_fullscreen;
    g->fs_wait = true;
    g->fs_due_ns = 0;
    g->fs_sync_ns = 0;
    if (!ww->fs_req) { do fs_seq++; while (!(fs_seq & 0x0FFFFFFF)); ww->fs_req = fs_seq; ww->fs_req_ns = mono_ns(); }
    g->fs_wait_seq = ww->fs_req;
    if (wl.ok) sync_listen_default_locked(&fs_sync_listener, (void *)(uintptr_t)g->fs_wait_seq);
    return true;
}
uint32_t tt_wl_set_fullscreen(struct tt_wl_window *ww, bool fs, int monitor)
{
    if (!ww) return 0;
    tt_wl_lock();
    if (!ww->win) { tt_wl_unlock(); return 0; }
    ww->fullscreen = fs;
    wl_state_guard &g = state_guard(ww);
    g.fs_want_mon = monitor;
    do fs_seq++; while (!(fs_seq & 0x0FFFFFFF));
    ww->fs_req = fs_seq; ww->fs_req_ns = mono_ns();
    if (!ww->top || !ww->shown) {
        g.fs_wait_seq = 0;   /* armed in tt_wl_show after initial wl_surface_commit */
    } else if (!fs_send_locked(ww) && !g.fs_wait && ww->configured) {
        g.fs_wait_seq = fs_seq;
        if (wl.ok) sync_listen_default_locked(&fs_sync_listener, (void *)(uintptr_t)fs_seq);
    }
    uint32_t r = fs_seq & 0x0FFFFFFF;
    update_inhibit_locked(ww);
    tt_wl_unlock();
    flush();
    return r;
}
void tt_wl_test_refuse_fullscreen(bool on) { tt_wl_lock(); fs_refuse_test = on; tt_wl_unlock(); }
/* test hook: a configure from the compositor (flags as tt_user_on_configure's: 1 fullscreen, 2 maximized, 4 sized),
 * sent only once the window's last fullscreen request is answered (false: not yet) */
bool tt_wl_test_configure(struct tt_wl_window *ww, int w, int h, int flags)
{
    if (!ww) return false;
    tt_wl_lock();
    uint32_t settled = fs_settled(ww);
    tt_window *win = ww->win;
    tt_wl_unlock();
    if (!settled || !win) return false;
    tt_user_on_configure(win, w, h, flags & 1, flags & 2, true, flags & 4, settled);
    return true;
}
static uint32_t max_seq, max_done;
static void max_sync_done(void *d, struct wl_callback *cb, uint32_t t)
{
    (void)t;
    wl_callback_destroy(cb);
    uint32_t seq = (uint32_t)((uintptr_t)d & 0xFFFFFFFFu);
    __atomic_store_n(&max_done, seq, __ATOMIC_RELEASE);
    tt_wl_lock();
    for (struct tt_wl_window *ww = state_guards_head; ww; ww = ww->sg_next) {
        wl_state_guard &g = ww->sg;
        if (g.max_wait_seq == seq) {
            g.max_done = seq;
            g.max_sync_ns = mono_ns();
            bool want_diff = (ww->maximized && !ww->fullscreen) != g.max_sent;
            if (g.max_wait && want_diff && !g.max_due_ns) state_arm_due(g.max_due_ns, g.max_sync_ns + 500000000);
            else if (!want_diff && ww->max_req) g.max_done = ww->max_req;
        }
    }
    tt_wl_unlock();
}
static const struct wl_callback_listener max_sync_listener = { max_sync_done };
bool tt_wl::max_settled(struct tt_wl_window *ww)
{
    if (!ww->max_req) return false;
    wl_state_guard *g = state_guard_find(ww);
    uint32_t done_seq = g ? g->max_done : __atomic_load_n(&max_done, __ATOMIC_ACQUIRE);
    return (int32_t)(done_seq - ww->max_req) >= 0 || mono_ns() - ww->max_req_ns > 500000000;
}
static bool max_send_locked(struct tt_wl_window *ww)
{
    wl_state_guard *g = state_guard_find(ww);
    if (!g || !ww->top || !ww->shown || !ww->configured) return false;
    bool want_max = ww->maximized && !ww->fullscreen;
    if (want_max == g->max_sent) {
        if (!g->max_wait && ww->max_req) { g->max_done = ww->max_req; ww->max_req = 0; }
        return false;
    }
    if (g->max_wait) {
        if (g->max_wait_seq && (int32_t)(g->max_done - g->max_wait_seq) >= 0) {
            int64_t due = g->max_sync_ns + 500000000;
            if (mono_ns() >= due) { g->max_wait = false; g->max_due_ns = 0; }
            else { if (!g->max_due_ns) state_arm_due(g->max_due_ns, due); return false; }
        } else return false;
    }
    /* min/max size is double-buffered while set_maximized is immediate: lift fixed limits before asking */
    if (want_max && size_limits(ww) && ww->surface) wl_surface_commit(ww->surface);
    if (want_max) xdg_toplevel_set_maximized(ww->top);
    else xdg_toplevel_unset_maximized(ww->top);   /* xdg_configure restores fixed limits once unmaximized */
    g->max_sent = want_max;
    g->max_prev_cfg = ww->cfg_maximized;
    g->max_wait = true;
    g->max_due_ns = 0;
    g->max_sync_ns = 0;
    if (!ww->max_req) { do max_seq++; while (!max_seq); ww->max_req = max_seq; ww->max_req_ns = mono_ns(); }
    g->max_wait_seq = ww->max_req;
    if (wl.ok) sync_listen_default_locked(&max_sync_listener, (void *)(uintptr_t)g->max_wait_seq);
    return true;
}
void tt_wl_set_maximized(struct tt_wl_window *ww, bool m)
{
    if (!ww) return;
    tt_wl_lock();
    if (!ww->win) { tt_wl_unlock(); return; }
    ww->maximized = m;   /* until the compositor's configure says otherwise; a later mapping asks again */
    wl_state_guard &g = state_guard(ww);
    do max_seq++; while (!max_seq);
    ww->max_req = max_seq; ww->max_req_ns = mono_ns();
    if (!ww->top || !ww->shown) {
        g.max_wait_seq = 0;   /* armed in tt_wl_show after initial wl_surface_commit */
    } else if (!max_send_locked(ww) && !g.max_wait && ww->configured) {
        g.max_wait_seq = max_seq;
        if (wl.ok) sync_listen_default_locked(&max_sync_listener, (void *)(uintptr_t)max_seq);
    }
    tt_wl_unlock();
    flush();
}
/* under the lock: called by create_roles after initial set_fullscreen/set_maximized on a fresh toplevel */
void tt_wl::state_roles_reset(struct tt_wl_window *ww)
{
    wl_state_guard &g = state_guard(ww);
    g.fs_sent = ww->fullscreen;
    g.fs_sent_mon = g.fs_want_mon = ww->win ? ww->win->fs_monitor : 0;
    g.fs_wait = g.fs_prev_cfg = false; g.fs_due_ns = g.fs_sync_ns = 0;
    g.max_sent = ww->maximized && !ww->fullscreen;
    g.max_wait = g.max_prev_cfg = false; g.max_due_ns = g.max_sync_ns = 0;
}
/* under the lock: right before initial commit on show when ww->top was already created while hidden */
static void state_before_show(struct tt_wl_window *ww)
{
    wl_state_guard *g = state_guard_find(ww);
    if (g && ww->top) {
        if (!fs_refuse_test && (ww->fullscreen != g->fs_sent || (ww->fullscreen && g->fs_want_mon != g->fs_sent_mon))) {
            if (ww->fullscreen) {
                size_limits(ww);
                tt_monitor *m = tt_wl_monitor(g->fs_want_mon);
                xdg_toplevel_set_fullscreen(ww->top, m ? (struct wl_output *)m->output : NULL);
            } else xdg_toplevel_unset_fullscreen(ww->top);
            g->fs_sent = ww->fullscreen; g->fs_sent_mon = g->fs_want_mon;
        }
        bool want_max = ww->maximized && !ww->fullscreen;
        if (want_max != g->max_sent) {
            if (want_max) { size_limits(ww); xdg_toplevel_set_maximized(ww->top); }
            else xdg_toplevel_unset_maximized(ww->top);
            g->max_sent = want_max;
        }
    }
    if (ww->win && ww->win->minimized && wl.ok) {
        wl_state_guard &mg = state_guard(ww);
        mg.min_wait = true; mg.min_req = 0; mg.min_req_ns = mono_ns();
    }
}
static void state_after_commit(struct tt_wl_window *ww)
{
    wl_state_guard *g = wl.ok ? state_guard_find(ww) : NULL;
    if (!g) return;
    if (ww->fs_req && (int32_t)(g->fs_done - ww->fs_req) < 0) {
        ww->fs_req_ns = mono_ns();
        g->fs_wait_seq = ww->fs_req;
        sync_listen_default_locked(&fs_sync_listener, (void *)(uintptr_t)ww->fs_req);
    }
    if (ww->max_req && (int32_t)(g->max_done - ww->max_req) < 0) {
        ww->max_req_ns = mono_ns();
        g->max_wait_seq = ww->max_req;
        sync_listen_default_locked(&max_sync_listener, (void *)(uintptr_t)ww->max_req);
    }
}
/* under the lock: called from xdg_configure after ack+commit and ww->configured = true */
void tt_wl::state_on_configure(struct tt_wl_window *ww, bool pending_fs, bool pending_max, bool fs_done_now, bool max_done_now)
{
    wl_state_guard *g = state_guard_find(ww);
    if (!g) return;
    if (g->fs_wait) {
        bool sync_hit = g->fs_wait_seq && (int32_t)(g->fs_done - g->fs_wait_seq) >= 0;
        if ((pending_fs == g->fs_sent && g->fs_sent != g->fs_prev_cfg) || sync_hit) {
            g->fs_wait = false; g->fs_due_ns = 0;
        }
    }
    if (!g->fs_wait) {
        if (!ww->fs_req || fs_done_now) g->fs_sent = ww->cfg_fullscreen;
        else fs_send_locked(ww);
    }
    if (g->max_wait) {
        bool sync_hit = g->max_wait_seq && (int32_t)(g->max_done - g->max_wait_seq) >= 0;
        if ((pending_max == g->max_sent && g->max_sent != g->max_prev_cfg) || sync_hit) {
            g->max_wait = false; g->max_due_ns = 0;
        }
    }
    if (!g->max_wait) {
        if (!ww->max_req || max_done_now) g->max_sent = ww->cfg_maximized;
        else max_send_locked(ww);
    }
}
/* SC_MOVE / SC_SIZE (WM_NCLBUTTONDOWN on a caption or border, or an application dragging its
 * borderless window): the compositor moves or resizes the toplevel, started with the serial of the
 * button press that is still held. edges: 0 move, else an xdg_toplevel resize edge. false: no button
 * is held (keyboard SC_MOVE, a click already over), nothing happens. */
bool tt_wl_begin_grab(struct tt_wl_window *ww, int edges)
{
    if (!ww || !wl.ok) return false;
    tt_wl_lock();
    bool test = wl.test_serial == wl.button_serial && wl.test_serial;   /* an injected press (test hooks) */
    bool ok = ww->top && ww->configured && ww->shown && wl.buttons_down > 0 && wl.button_serial && (wl.seat || test);
    if (ok) {
        wl.grab_ww = ww; wl.grab_left = false; wl.grab_edges = edges; wl.grab_resizing = false;
        wl.test_edges = edges; wl.test_grabs++;
        if (wl.seat && !test) {
            if (edges) xdg_toplevel_resize(ww->top, wl.seat, wl.button_serial, (uint32_t)edges);
            else xdg_toplevel_move(ww->top, wl.seat, wl.button_serial);
        }
    }
    tt_wl_unlock();
    if (ok) flush();
    return ok;
}
bool tt_wl_grab_active(struct tt_wl_window *ww)
{
    if (!ww) return false;
    tt_wl_lock();
    bool a = wl.grab_ww == ww;
    tt_wl_unlock();
    return a;
}
/* test hooks: a pointer button as the compositor would send it (serial given), and the last grab */
void tt_wl_test_button(struct tt_wl_window *ww, uint32_t button, bool down, uint32_t serial)
{
    if (!ww) return;
    tt_wl_lock();
    wl.test_serial = serial;
    if (down && !wl.pointer_focus) wl.pointer_focus = ww;
    tt_wl_unlock();
    ptr_button(NULL, NULL, serial, 0, button, down ? WL_POINTER_BUTTON_STATE_PRESSED : WL_POINTER_BUTTON_STATE_RELEASED);
}
/* test hooks: the compositor's move ends as it does on KWin: the pointer left when it started, comes
 * back now, and the release went to the compositor */
/* test hooks: a configure with (true) or without (false) the resizing state */
void tt_wl_test_resizing(struct tt_wl_window *ww, bool resizing) { if (ww) grab_resize_state(ww, resizing); }
void tt_wl_test_reenter(struct tt_wl_window *ww)
{
    (void)ww;
    tt_wl_lock();
    wl.buttons_down = 0;
    bool end = wl.grab_ww != NULL;
    if (end) wl.grab_left = true;
    tt_wl_unlock();
    if (end) grab_end();
}
int tt_wl_test_grab(uint32_t *serial, int *edges) { tt_wl_lock(); *serial = wl.button_serial; *edges = wl.test_edges; int r = wl.test_grabs; tt_wl_unlock(); return r; }
static uint32_t min_seq;
static void min_sync_done(void *d, struct wl_callback *cb, uint32_t t)
{
    (void)t;
    wl_callback_destroy(cb);
    uint32_t seq = (uint32_t)((uintptr_t)d & 0xFFFFFFFFu);
    tt_wl_lock();
    for (struct tt_wl_window *ww = state_guards_head; ww; ww = ww->sg_next) {
        if (ww->sg.min_req == seq) { ww->sg.min_done = seq; ww->sg.min_wait = false; }
    }
    tt_wl_unlock();
}
static const struct wl_callback_listener min_sync_listener = { min_sync_done };
void tt_wl::send_minimized_locked(struct tt_wl_window *ww)
{
    if (!ww || !ww->top) return;
    ww->minimized = true;
    sync_shown_state_locked(ww);
    ww->passive = false;
    unmap_child_popups(ww, true, true);
    xdg_toplevel_set_minimized(ww->top);
    if (!wl.ok) return;
    wl_state_guard &g = state_guard(ww);
    g.min_wait = true;
    g.min_req_ns = mono_ns();
    if (ww->configured && ww->shown) {
        if (!++min_seq) min_seq = 1;
        g.min_req = min_seq;
        sync_listen_default_locked(&min_sync_listener, (void *)(uintptr_t)min_seq);
    } else {
        g.min_req = 0;   /* compositor ignores set_minimized before map; activate_mapped re-sends + syncs */
    }
}
void tt_wl::clear_minimize_wait_locked(struct tt_wl_window *ww)
{
    if (wl_state_guard *g = state_guard_find(ww)) {
        g->min_wait = false;
        g->min_req = 0;
    }
}
bool tt_wl_minimize_pending(struct tt_wl_window *ww)
{
    if (!ww || !wl.ok) return false;
    tt_wl_lock();
    wl_state_guard *g = state_guard_find(ww);
    bool pending = false;
    if (g && g->min_wait) {
        if (!ww->configured) pending = mono_ns() - g->min_req_ns <= 500000000;
        else if (!g->min_req) pending = false;
        else pending = (int32_t)(g->min_done - g->min_req) < 0 && mono_ns() - g->min_req_ns <= 500000000;
        if (!pending) g->min_wait = false;
    }
    tt_wl_unlock();
    return pending;
}
bool tt_wl::minimize_sync_in_flight_locked(struct tt_wl_window *ww)
{
    wl_state_guard *g = state_guard_find(ww);
    return g && g->min_wait && g->min_req && (int32_t)(g->min_done - g->min_req) < 0 && mono_ns() - g->min_req_ns <= 500000000;
}
void tt_wl_set_minimized(struct tt_wl_window *ww, bool minimized)
{
    if (!ww) return;
    int lost = 0;
    tt_wl_lock();
    if (!ww->win) { tt_wl_unlock(); return; }
    ww->minimized = minimized;
    sync_shown_state_locked(ww);
    bool sent = false;
    if (minimized) {
        ww->passive = false;
        sent = unmap_child_popups(ww, true, true, &lost);   /* a shadow that stays shown minimizes with its owner */
        if (ww->top) { send_minimized_locked(ww); sent = true; }
        else if (wl.ok) { wl_state_guard &g = state_guard(ww); g.min_wait = true; g.min_req = 0; g.min_req_ns = mono_ns(); }
    } else {
        clear_minimize_wait_locked(ww);
        ww->deactivated = false;
        if (ww->shown && ww->configured) {
            sent = reposition_child_popups_locked(ww);   /* shadows kept their place while the owner was at (-32000, -32000) */
            sent |= map_child_popups(ww);
        }
    }
    tt_window *w = ww->win;
    tt_wl_unlock();
    if (sent) flush();
    if (w && (lost & 1)) { tt_user_on_pointer_enter(w, false); tt_user_on_pointer_buttons_lost(); }
}
/* A new title bar mode is asked for only when the last one is answered: KWin 6.8.4 ends when a mode is taken back and asked for
 * again before that. A wish meanwhile waits for the answer (xdg_configure), the last one counts. For a compositor that never
 * answers it goes out 500 ms after a wl_display.sync came back: a compositor that only stands still does not answer that either. */
static uint32_t deco_seq;
int64_t tt_wl::deco_next_due(void) { return __atomic_load_n(&deco_due, __ATOMIC_ACQUIRE); }
static void deco_sync_done(void *d, struct wl_callback *cb, uint32_t t)
{
    (void)t;
    wl_callback_destroy(cb);
    tt_wl_lock();
    for (struct tt_wl_window *ww : wl.toplevels)
        if (ww->deco_sync == (uint32_t)((uintptr_t)d & 0xFFFFFFFFu))
            state_arm_due(ww->deco_due_ns);
    tt_wl_unlock();
}
static const struct wl_callback_listener deco_sync_listener = { deco_sync_done };
/* under the lock; true: something was sent */
bool tt_wl::deco_send(struct tt_wl_window *ww)
{
    if (!ww->deco || ww->decorated == ww->deco_sent || (ww->shown && !ww->configured)) return false;   /* (the first configure answers create_roles) */
    if (ww->deco_wait) {
        if (ww->deco_sync) return false;
        if (!++deco_seq) deco_seq = 1;
        if (!sync_listen(&deco_sync_listener, (void *)(uintptr_t)deco_seq)) return false;
        ww->deco_sync = deco_seq;
        return true;
    }
    zxdg_toplevel_decoration_v1_set_mode(ww->deco, ww->decorated ? ZXDG_TOPLEVEL_DECORATION_V1_MODE_SERVER_SIDE : ZXDG_TOPLEVEL_DECORATION_V1_MODE_CLIENT_SIDE);
    ww->deco_sent = ww->decorated;
    ww->deco_wait = ww->shown;   /* hidden: nothing answers, create_roles' commit comes with the show */
    ww->deco_answer = false; ww->deco_sync = 0; ww->deco_due_ns = 0;
    if (ww->shown && ww->surface) wl_surface_commit(ww->surface);
    return true;
}
/* event thread: the wishes a silent compositor left waiting (decoration, fullscreen, maximize) */
void tt_wl::deco_run_due(void)
{
    int64_t due = deco_next_due(), now, next = 0;
    if (!due || (now = mono_ns()) < due) return;
    tt_wl_lock();
    for (struct tt_wl_window *ww : wl.toplevels) {
        if (!ww->deco_due_ns) continue;
        if (now >= ww->deco_due_ns) { ww->deco_due_ns = 0; ww->deco_sync = 0; ww->deco_wait = false; deco_send(ww); }
        else if (!next || ww->deco_due_ns < next) next = ww->deco_due_ns;
    }
    for (struct tt_wl_window *ww = state_guards_head, *sg_next; ww; ww = sg_next) {
        sg_next = ww->sg_next;
        wl_state_guard &g = ww->sg;
        if (g.fs_due_ns) {
            if (now >= g.fs_due_ns) { g.fs_due_ns = 0; g.fs_wait = false; fs_send_locked(ww); }
            else if (!next || g.fs_due_ns < next) next = g.fs_due_ns;
        }
        if (g.max_due_ns) {
            if (now >= g.max_due_ns) { g.max_due_ns = 0; g.max_wait = false; max_send_locked(ww); }
            else if (!next || g.max_due_ns < next) next = g.max_due_ns;
        }
    }
    __atomic_store_n(&deco_due, next, __ATOMIC_RELEASE);
    tt_wl_unlock();
    wl_mark_flush();
}
void tt_wl_set_decorated(struct tt_wl_window *ww, bool deco)
{
    if (!ww) return;
    tt_wl_lock();
    ww->decorated = deco;
    bool sent = deco_send(ww);
    tt_wl_unlock();
    if (sent) flush();
}

/* the content subsurface (Vulkan swapchains, frames from other processes); under the lock */
void tt_wl::ensure_vk_surface(struct tt_wl_window *ww)
{
    if (!ww || !ww->win) return;
    if (!ww->is_popup) {
        create_surfaces(ww);
    } else if (!ww->surface && wl.ok) {
        ensure_popup_surface(ww);
    }
    if (!ww->surface) return;
    if (!ww->vk_surface && wl.compositor && wl.subcompositor) {
        struct wl_surface *vs = wl_compositor_create_surface(wl.compositor);
        if (!vs) return;
        struct wl_subsurface *vsub = wl_subcompositor_get_subsurface(wl.subcompositor, vs, ww->surface);
        if (!vsub) { wl_surface_destroy(vs); return; }
        ww->vk_surface = vs;
        ww->vk_sub = vsub;
        ww->vk_z = ++ww->vk_z_next;
        ww->vk_opaque_state = -1;
        ww->vk_presented = false;
        wl_surface_set_user_data(ww->vk_surface, ww);
        wl_subsurface_set_position(ww->vk_sub, 0, 0);
        wl_subsurface_set_desync(ww->vk_sub);
        restack_gl_children_above_locked(ww, top_vk_content(ww));
        restack_child_subsurfaces_locked(ww);
        if (ww->is_popup) apply_popup_input_region(ww);   /* empty region (click-through / tooltip) goes onto vs too */
        else if (ww->in_on) send_input_region(ww);
        update_vk_viewport(ww);
        if (ww->configured && ww->shown) wl_surface_commit(ww->surface);
        pres_request(ww, true);
    }
}
static bool set_surface_tearing_locked(struct wl_surface *s, struct wp_tearing_control_v1 **slot, bool *cur_async, bool async)
{
    if (!s || !wl.tearing_mgr) return false;
    bool want = async && wl.allow_tearing;
    if (want) {
        if (!*slot) *slot = wp_tearing_control_manager_v1_get_tearing_control(wl.tearing_mgr, s);
        if (*slot && !*cur_async) {
            wp_tearing_control_v1_set_presentation_hint(*slot, WP_TEARING_CONTROL_V1_PRESENTATION_HINT_ASYNC);
            *cur_async = true;
            return true;
        }
    } else if (*slot && *cur_async) {
        wp_tearing_control_v1_set_presentation_hint(*slot, WP_TEARING_CONTROL_V1_PRESENTATION_HINT_VSYNC);
        *cur_async = false;
        return true;
    }
    return false;
}
/* TITANIA_ALLOW_TEARING: async presentation for what Titania presents itself on the content surface
 * (frames from other processes, or OpenGL when interval == 0 / late adaptive tear). A Vulkan WSI owns
 * the hint on its surface (Mesa creates a wp_tearing_control for IMMEDIATE) and a second one is a
 * protocol error that killed the connection, so a Vulkan surface drops ours. Under the lock. */
void tt_wl::own_tearing(struct tt_wl_window *ww, bool mine)
{
    /* not while a Vulkan surface is on it either: frames of another process (wayland_foreign.cpp)
     * on a window whose own swapchain is IMMEDIATE would add the second object (bug 266) */
    if (mine && !ww->wsi_surfaces && ww->vk_surface) {
        if (set_surface_tearing_locked(ww->vk_surface, &ww->tearing, &ww->tearing_async, true))
            TT_TRACE("wayland: wp_tearing_control_v1@%u (async) on content surface wl_surface@%u\n", wl_proxy_get_id((struct wl_proxy *)ww->tearing), wl_proxy_get_id((struct wl_proxy *)ww->vk_surface));
    } else if (!mine && ww->tearing) {
        TT_TRACE("wayland: wp_tearing_control_v1@%u on wl_surface@%u destroyed: a Vulkan WSI owns the surface\n", wl_proxy_get_id((struct wl_proxy *)ww->tearing), wl_proxy_get_id((struct wl_proxy *)ww->vk_surface));
        wp_tearing_control_v1_destroy(ww->tearing);   /* the hint reverts to vsync until the WSI sets its own */
        ww->tearing = NULL;
        ww->tearing_async = false;
    }
}
void tt_wl_content_set_tearing(struct tt_wl_window *ww, void *wls, bool async)
{
    if (!ww || !wls || !__atomic_load_n(&wl.ok, __ATOMIC_ACQUIRE)) return;
    if (!wl.allow_tearing || !wl.tearing_mgr) return;
    tt_wl_lock();
    bool sent = false;
    if (wls == ww->vk_surface) {
        if (!ww->wsi_surfaces) sent = set_surface_tearing_locked(ww->vk_surface, &ww->tearing, &ww->tearing_async, async);
    } else {
        bool found = false;
        for (auto *x = ww->vk_extras; x; x = x->next) {
            if (x->s == wls) {
                found = true;
                if (!x->wsi) sent = set_surface_tearing_locked(x->s, &x->tearing, &x->tearing_async, async);
                break;
            }
        }
        if (!found) {
            for (auto *c = ww->gl_children; c; c = c->next) {
                if (c->s == wls) {
                    if (!c->wsi) sent = set_surface_tearing_locked(c->s, &c->tearing, &c->tearing_async, async);
                    break;
                }
            }
        }
    }
    tt_wl_unlock();
    if (sent) flush();
}
/* ------------------------------------------------------------------ content-type-v1
 *
 * A window that presents through a swapchain (a Vulkan surface: DXVK, VKD3D-Proton, native Vulkan;
 * or an OpenGL window surface) is a game to the compositor: KWin's adaptive-sync policy and HDMI ALLM
 * key off the "game" content type. GDI-only windows keep the default (no object). The type goes on
 * both the toplevel's own surface and the scanned-out content subsurface (KWin's
 * SurfaceItemWayland::contentType() reads from the subsurface; Mesa WSI/EGL does not bind
 * wp_content_type_v1). TITANIA_CONTENT_TYPE=none|game|video|photo replaces "game" (none: no hint). */
struct tt_wl_ct_t tt_wl::ct;
static int content_type_wanted(void)
{
    if (!ct.parsed) {
        const char *e = getenv("TITANIA_CONTENT_TYPE");
        ct.type = WP_CONTENT_TYPE_V1_TYPE_GAME;
        if (e && !strcmp(e, "none")) ct.type = WP_CONTENT_TYPE_V1_TYPE_NONE;
        else if (e && !strcmp(e, "video")) ct.type = WP_CONTENT_TYPE_V1_TYPE_VIDEO;
        else if (e && !strcmp(e, "photo")) ct.type = WP_CONTENT_TYPE_V1_TYPE_PHOTO;
        else if (e && *e && strcmp(e, "game")) tt_log("TITANIA_CONTENT_TYPE=%s: not none, game, video or photo; using game\n", e);
        ct.parsed = true;
    }
    return ct.type;
}
/* under the lock: attach wp_content_type_v1 to surface s if not already present (caller commits if owned) */
static bool apply_content_type(struct wl_surface *s, struct wp_content_type_v1 **slot)
{
    int t = content_type_wanted();
    if (!ct.mgr || !s || *slot || t == WP_CONTENT_TYPE_V1_TYPE_NONE) return false;
    *slot = wp_content_type_manager_v1_get_surface_content_type(ct.mgr, s);
    if (!*slot) return false;
    wp_content_type_v1_set_content_type(*slot, (uint32_t)t);
    return true;
}
/* under the lock: ww got a swapchain */
static void content_type_swapchain(struct tt_wl_window *ww)
{
    int t = content_type_wanted();
    if (!ct.mgr || t == WP_CONTENT_TYPE_V1_TYPE_NONE) return;
    if (apply_content_type(ww->surface, &ww->ctype)) {
        ww->ctype_value = t;
        if (ww->configured && ww->shown) wl_surface_commit(ww->surface);   /* double-buffered */
    }
    /* Set on vk_surface without committing it (Mesa WSI/EGL owns vk_surface commits and picks up
     * the double-buffered content type on its next frame commit). */
    if (ww->vk_surface) apply_content_type(ww->vk_surface, &ww->vk_ctype);
}
/* test hooks: the content type sent for ww (0 none/no object) */
int tt_wl_test_content_type(struct tt_wl_window *ww)
{
    if (!ww) return 0;
    tt_wl_lock();
    int r = ww->ctype ? ww->ctype_value : 0;
    tt_wl_unlock();
    return r;
}

/* Further Vulkan surfaces on a window (bug 282, BattleBit: Unity's second D3D11 swapchain while the
 * first one is still referenced). Mesa's Wayland WSI keeps a wp_fifo_v1, wp_commit_timer_v1, tearing
 * control and syncobj object per wl_surface (some versions per VkSurfaceKHR until it is destroyed), so
 * two VkSurfaceKHRs never share one: the second presents into a sibling of vk_surface with the same
 * placement and no input (pointer events stay on vk_surface below). Windows' blt model shows the
 * latest Present of either swapchain; here the subsurface that presents is raised above the others. */
int tt_wl_wsi_extras;   /* live siblings in the process: vulkan.cpp's present path asks nothing while 0 */
/* under the lock: whether ww has any active content surface (main, extra, or mapped child) */
bool tt_wl::has_content_surface(const struct tt_wl_window *ww)
{
    if (!ww) return false;
    if (ww->vk_surface || ww->vk_extras) return true;
    for (auto *c = ww->gl_children; c; c = c->next) if (c->sub && c->s) return true;
    return false;
}
/* under the lock: highest primary/extra Vulkan/GL content surface (excludes gl_children) */
struct wl_surface *tt_wl::top_vk_content(struct tt_wl_window *ww)
{
    bool use_vk = ww->vk_surface && (!ww->vk_extras || vk_primary_active(ww) || ww->remote_content || ww->vk_stale);
    struct wl_surface *top = use_vk ? ww->vk_surface : NULL;
    uint32_t z = use_vk ? ww->vk_z : 0;
    for (auto *x = ww->vk_extras; x; x = x->next) if (!top || x->z > z) { z = x->z; top = x->s; }
    return top;
}
/* under the lock: the content surface stacked highest (includes active gl_children when none above) */
struct wl_surface *tt_wl::top_content(struct tt_wl_window *ww)
{
    bool has_gl = false;
    for (auto *c = ww->gl_children; c; c = c->next) if (c->sub && c->s) { has_gl = true; break; }
    bool use_vk = ww->vk_surface && (vk_primary_active(ww) || ww->remote_content || (!ww->vk_extras && !has_gl));
    struct wl_surface *top = use_vk ? ww->vk_surface : NULL;
    uint32_t z = use_vk ? ww->vk_z : 0;
    for (auto *x = ww->vk_extras; x; x = x->next) if (!top || x->z > z) { z = x->z; top = x->s; }
    for (auto *c = ww->gl_children; c; c = c->next) if (c->sub && c->s && (!top || c->z > z)) { z = c->z; top = c->s; }
    return top;
}
/* under the lock: drop fb_content targeting removed surface s and re-arm on remaining content surface */
static bool content_surface_removed_locked(struct tt_wl_window *ww, struct wl_surface *s)
{
    if (!ww) return false;
    bool had_fb = (ww->fb_content && (!s || ww->fb_content->s == s));
    if (had_fb) ww->fb_content = NULL;
    if (!has_content_surface(ww)) {
        pres_defer_remove(ww);
        ww->pres_anchored = false;
        return false;
    }
    if (had_fb && ww->win && ww->shown) {
        pres_request(ww, true);
        return ww->fb_content != NULL;
    }
    return false;
}
/* under the lock: x's subsurface role on the toplevel's surface, above the other content surfaces */
void tt_wl::attach_extra(struct tt_wl_window *ww, struct tt_wl_window::vk_extra *x)
{
    if (!ww->surface || !wl.subcompositor) return;   /* replace_surface attaches it to the next one */
    x->sub = wl_subcompositor_get_subsurface(wl.subcompositor, x->s, ww->surface);
    if (!x->sub) return;
    wl_subsurface_set_desync(x->sub);
    wl_subsurface_set_position(x->sub, ww->vk_x, ww->vk_y);
}
static struct wl_surface *create_extra(struct tt_wl_window *ww, bool wsi)
{
    if (!wl.compositor || (ww->surface && !wl.subcompositor)) return NULL;
    struct wl_surface *s = wl_compositor_create_surface(wl.compositor);
    if (!s) return NULL;
    struct wl_subsurface *sub = NULL;
    if (ww->surface) {
        sub = wl_subcompositor_get_subsurface(wl.subcompositor, s, ww->surface);
        if (!sub) { wl_surface_destroy(s); return NULL; }
    }
    struct wl_surface *below = top_vk_content(ww);
    auto *x = new (std::nothrow) tt_wl_window::vk_extra{ s, sub, NULL, NULL, NULL, ++ww->vk_z_next, -1, false, wsi, false, ww->vk_extras };
    if (!x) {
        if (sub) wl_subsurface_destroy(sub);
        wl_surface_destroy(s);
        return NULL;
    }
    ww->vk_extras = x;
    wl_surface_set_user_data(x->s, ww);
    if (struct wl_region *none = wl_compositor_create_region(wl.compositor)) {
        wl_surface_set_input_region(x->s, none);
        wl_region_destroy(none);
    }
    apply_content_type(x->s, &x->ctype);
    if (x->sub) {
        wl_subsurface_set_desync(x->sub);
        wl_subsurface_set_position(x->sub, ww->vk_x, ww->vk_y);
        if (below) wl_subsurface_place_above(x->sub, below);   /* under frames of other processes' child windows */
        restack_gl_children_above_locked(ww, x->s);
        restack_child_subsurfaces_locked(ww);
    }
    update_vk_viewport(ww);
    ww->fb_content = NULL;   /* x is on top: the vblank feedback goes with it (see tt_wl_vulkan_presented) */
    pres_request(ww, true);
    if (ww->configured && ww->shown && ww->surface) wl_surface_commit(ww->surface);
    ww->local_presenters++;
    __atomic_add_fetch(&tt_wl_wsi_extras, 1, __ATOMIC_RELAXED);
    TT_TRACE("wayland: Vulkan surface %u on window %p: sibling content subsurface wl_surface@%u\n", ww->vk_z_next, ww->win ? ww->win->hwnd : NULL, wl_proxy_get_id((struct wl_proxy *)x->s));
    return x->s;
}
/* DestroyWindow under a live Vulkan swapchain: the window's WSI wl_surfaces lose every role and object
 * of ours but stay alive until vkDestroySurfaceKHR (tt_wl_vulkan_surface_release), since Mesa's swapchain
 * still names them (destroyed, its next commit was a protocol error that ended the process). Presents
 * to them report VK_ERROR_SURFACE_LOST_KHR, as Windows drivers do for a destroyed HWND. Under the lock. */
int tt_wl_wsi_dead;   /* kept surfaces in the process: vulkan.cpp's present path asks nothing while 0 */
unsigned tt_wl_wsi_dead_gen;   /* bumped after each one is kept: vulkan.cpp's "found alive since" cache */
unsigned tt_wl_child_reparent_gen;   /* bumped when a child subsurface changes owner: invalidates vulkan.cpp's wsi_top_sc */
static struct wsi_dead_node *wsi_dead_head;
static void keep_dead_wsi(struct wl_surface *s, struct wsi_dead_node *n, void *cleanup_ptr, void (*cleanup)(void *))
{
    wl_surface_set_user_data(s, NULL);   /* late events on it find no window */
    n->s = s;
    n->cleanup_ptr = cleanup_ptr;
    n->cleanup = cleanup;
    n->next = wsi_dead_head;
    wsi_dead_head = n;
    __atomic_add_fetch(&tt_wl_wsi_dead, 1, __ATOMIC_RELAXED);
    __atomic_add_fetch(&tt_wl_wsi_dead_gen, 1, __ATOMIC_RELEASE);
}
bool tt_wl_vulkan_surface_dead(void *wls)
{
    tt_wl_lock();
    bool r = false;
    for (struct wsi_dead_node *n = wsi_dead_head; n; n = n->next)
        if (n->s == (struct wl_surface *)wls) { r = true; break; }
    tt_wl_unlock();
    return r;
}
static bool reap_dead_wsi_locked(void *wls, bool destroy_surface = true)
{
    for (struct wsi_dead_node **p = &wsi_dead_head; *p; p = &(*p)->next) {
        if ((*p)->s == (struct wl_surface *)wls) {
            struct wsi_dead_node *n = *p;
            *p = n->next;
            n->s = NULL;
            n->next = NULL;
            void *cp = n->cleanup_ptr;
            void (*cfn)(void *) = n->cleanup;
            n->cleanup_ptr = NULL;
            n->cleanup = NULL;
            if (destroy_surface) wl_surface_destroy((struct wl_surface *)wls);
            __atomic_sub_fetch(&tt_wl_wsi_dead, 1, __ATOMIC_RELAXED);
            if (cfn) cfn(cp);
            return true;
        }
    }
    return false;
}
static void destroy_extra(struct tt_wl_window *ww, struct tt_wl_window::vk_extra *x, bool keep)
{
    for (auto **p = &ww->vk_extras; *p; p = &(*p)->next) if (*p == x) { *p = x->next; break; }
    if (ww->local_presenters > 0) ww->local_presenters--;
    content_surface_removed_locked(ww, x->s);
    if (x->tearing) wp_tearing_control_v1_destroy(x->tearing);
    if (x->ctype) wp_content_type_v1_destroy(x->ctype);
    if (x->vp) wp_viewport_destroy(x->vp);
    if (x->sub) wl_subsurface_destroy(x->sub);
    if (wl.confined && wl.confined_surface == x->s) { zwp_confined_pointer_v1_destroy(wl.confined); wl.confined = NULL; wl.confined_surface = NULL; }
    if (wl.idle_inhibitor && wl.inhibit_surface == x->s) { zwp_idle_inhibitor_v1_destroy(wl.idle_inhibitor); wl.idle_inhibitor = NULL; wl.inhibit_surface = NULL; }
    if (wl.locked && wl.locked_surface == x->s) { drop_lock(false); wl.locked_surface = NULL; }
    if (keep && x->wsi) {
        /* Vulkan WSI surfaces outlive DestroyWindow until vkDestroySurfaceKHR */
        keep_dead_wsi(x->s, &x->dead_node, x, [](void *p) { delete static_cast<tt_wl_window::vk_extra *>(p); });
    } else {
        wl_surface_destroy(x->s);
        delete x;
    }
    __atomic_sub_fetch(&tt_wl_wsi_extras, 1, __ATOMIC_RELAXED);
}

static void *content_surface(struct tt_wl_window *ww, void **display, bool wsi)
{
    if (!ww || !wl.ok) return NULL;
    tt_wl_lock();
    if (!ww->win) { tt_wl_unlock(); return NULL; }
    /* Whenever vk_surface already has a local presenter (Vulkan or EGL), give the new presenter
     * a sibling subsurface so WSI/EGL never collide on tearing_control or syncobj (fatal EPROTO). */
    if (ww->local_presenters && ww->vk_surface) {
        struct wl_surface *s = create_extra(ww, wsi);
        if (s && display) *display = tt_wl_display();
        tt_wl_unlock();
        if (s) flush();
        return s;
    }
    ensure_vk_surface(ww);
    if (!ww->vk_surface) { tt_wl_unlock(); return NULL; }
    ww->vk_stale = false;
    ww->vk_presented = false;
    if (wsi) {
        ww->wsi_surfaces++;   /* before own_tearing: the WSI owns fifo, commit timer and tearing control on it now */
        own_tearing(ww, false);
    } else if (ww->tearing && ww->tearing_async) {
        /* OpenGL starts at WGL default swap interval 1 (VSync): revert any prior remote ASYNC hint to VSYNC. */
        set_surface_tearing_locked(ww->vk_surface, &ww->tearing, &ww->tearing_async, false);
    }
    content_type_swapchain(ww);
    /* a presenter of our own on the content surface: the surface's one syncobj object is its to
     * create (Mesa's WSI does), and a commit of its buffer without points while ours exists would be
     * a protocol error. GL surfaces are never given back, so they count for good. */
    ww->local_presenters++;   /* the channels of other processes on the window see it (xwindow.cpp) */
    if (ww->syncobj) { wp_linux_drm_syncobj_surface_v1_destroy(ww->syncobj); ww->syncobj = NULL; }
    /* DGR-3: if a glass fullscreen window already attached an alpha GDI buffer under aspect-fit bars, replace it with opaque black now */
    if (ww->configured && ww->shown && ww->surface && ww->cfg_fullscreen &&
        (ww->surf_w - ww->vk_w > 1 || ww->surf_h - ww->vk_h > 1)) {
        attach_background(ww);
        wl_surface_commit(ww->surface);
    }
    update_constraint();   /* the pointer is on the content surface now: a lock or confinement goes there */
    *display = tt_wl_display();
    struct wl_surface *s = ww->vk_surface;
    tt_wl_unlock();
    flush();
    return s;
}
void *tt_wl_vulkan_surface(struct tt_wl_window *ww, void **display) { return content_surface(ww, display, true); }
void *tt_wl_content_surface(struct tt_wl_window *ww, void **display) { return content_surface(ww, display, false); }
/* the Vulkan surface made with tt_wl_vulkan_surface (wls: what that returned) is destroyed */
static bool vulkan_surface_gone_locked(struct tt_wl_window *ww, void *wls)
{
    if (!ww) return false;
    tt_wl_window::vk_extra *x = ww->vk_extras;
    while (x && x->s != wls) x = x->next;
    bool changed = x != NULL;
    if (x) {
        bool dc = (wl.confined && wl.confined_surface == x->s) || (wl.locked && wl.locked_surface == x->s);
        bool di = (wl.idle_inhibitor && wl.inhibit_surface == x->s);
        destroy_extra(ww, x);
        if (dc || (!ww->local_presenters && !ww->remote_content)) update_constraint();
        if (di) sync_idle_inhibit_locked();
        gdi_flush_deferred_locked(ww);
    } else if (ww->vk_surface == wls) {
        if (vk_primary_active(ww)) ww->local_presenters--;
        if (ww->wsi_surfaces > 0) ww->wsi_surfaces--;
        if (ww->wsi_surfaces == 0) {
            ww->vk_presented = false;
            if (ww->vk_opaque_state == 1) {
                wl_surface_set_opaque_region(ww->vk_surface, NULL);
                ww->vk_opaque_state = -1;
                changed = true;
            }
        }
        if (!vk_primary_active(ww) && !ww->remote_content) {
            if (ww->vk_extras) {
                /* Another content subsurface covers the window: unmap vk_surface immediately so two stacked
                 * fullscreen subsurfaces do not inhibit direct scanout. */
                wl_surface_attach(ww->vk_surface, NULL, 0, 0);
                wl_surface_commit(ww->vk_surface);
                ww->vk_stale = false;
                content_surface_removed_locked(ww, ww->vk_surface);
                gdi_flush_deferred_locked(ww);
            } else {
                ww->vk_stale = true;
                if (ww->fb_content && ww->fb_content->s == ww->vk_surface) {
                    struct wl_surface *top = top_content(ww);
                    if (top && top != ww->vk_surface) {
                        ww->fb_content = NULL;
                        if (ww->win && ww->shown) pres_request(ww, true);
                    }
                }
            }
            update_constraint();
            changed = true;
        }
    }
    return changed;
}
/* Atomic reap-or-gone under a single tt_wl_lock() so DestroyWindow cannot interleave between
 * checking wsi_dead and clearing ww's WSI state and strand wls in wsi_dead forever. */
void tt_wl_vulkan_surface_release(struct tt_wl_window *ww, void *wls)
{
    if (!wls) return;
    tt_wl_lock();
    bool changed = reap_dead_wsi_locked(wls) || vulkan_surface_gone_locked(ww, wls);
    tt_wl_unlock();
    if (changed) flush();
}
/* a swapchain on wls presents: its content surface goes above the others (only when it is not on top
 * already: nothing in the steady state) */
void tt_wl_vulkan_presented(struct tt_wl_window *ww, void *wls)
{
    if (!ww || !wls) return;
    tt_wl_lock();
    struct wl_surface *top = ww->vk_extras ? top_vk_content(ww) : (struct wl_surface *)wls;
    bool raised = false;
    if (top != wls && (ww->vk_surface || ww->vk_extras)) {   /* (not on a destroyed window) */
        struct wl_subsurface *sub = NULL;
        if (wls == ww->vk_surface) { sub = ww->vk_sub; if (sub) ww->vk_z = ++ww->vk_z_next; }
        else for (auto *x = ww->vk_extras; x; x = x->next) if (x->s == wls) { sub = x->sub; if (sub) x->z = ++ww->vk_z_next; break; }
        if (sub) {
            if (top) wl_subsurface_place_above(sub, top);
            restack_gl_children_above_locked(ww, (struct wl_surface *)wls);
            restack_child_subsurfaces_locked(ww);
            /* the vblank feedback follows the presenter: one pending on the surface below never fires (fb_finish ignores it) */
            if (ww->fb_content && ww->fb_content->s != wls) ww->fb_content = NULL;
            pres_request(ww, true);
            if (ww->configured && ww->shown && ww->surface) wl_surface_commit(ww->surface);
            TT_TRACE("wayland: window %p: content wl_surface@%u presents: raised\n", ww->win ? ww->win->hwnd : NULL, wl_proxy_get_id((struct wl_proxy *)wls));
            raised = true;
        }
    }
    tt_wl_unlock();
    if (raised) flush();
}
/* Declare/clear the opaque region on a Vulkan content subsurface (VK_COMPOSITE_ALPHA_OPAQUE_BIT_KHR)
 * without committing wls (Mesa WSI owns its commits and applies the double-buffered state on present). */
void tt_wl_vulkan_set_opaque(struct tt_wl_window *ww, void *wls, bool opaque)
{
    if (!ww || !wls || !wl.ok || !wl.compositor) return;
    int want = opaque ? 1 : 0;
    tt_wl_lock();
    int *state = NULL;
    if (wls == ww->vk_surface) state = &ww->vk_opaque_state;
    else for (auto *x = ww->vk_extras; x; x = x->next) if (x->s == wls) { state = &x->opaque_state; break; }
    if (!state) for (auto *c = ww->gl_children; c; c = c->next) if (c->s == wls) { state = &c->opaque_state; break; }
    bool sent = false;
    if (state && *state != want) {
        struct wl_surface *s = (struct wl_surface *)wls;
        if (opaque) {
            struct wl_region *r = wl_compositor_create_region(wl.compositor);
            if (r) {
                *state = want;
                wl_region_add(r, 0, 0, INT32_MAX, INT32_MAX);
                wl_surface_set_opaque_region(s, r);
                wl_region_destroy(r);
                sent = true;
            }
        } else {
            *state = want;
            wl_surface_set_opaque_region(s, NULL);
            gdi_flush_deferred_locked(ww);
            sent = true;
        }
    }
    tt_wl_unlock();
    if (sent) flush();
}
/* Track whether a Vulkan content subsurface currently holds a presented swapchain buffer.
 * Clearing on last-swapchain destruction resets opaque_state and flushes deferred GDI without
 * committing wls (Mesa WSI may still own wls until vkDestroyDevice finishes). */
void tt_wl_vulkan_set_presented(struct tt_wl_window *ww, void *wls, bool presented)
{
    if (!ww || !wls || !wl.ok) return;
    tt_wl_lock();
    bool *p = NULL;
    int *state = NULL;
    if (wls == ww->vk_surface) { p = &ww->vk_presented; state = &ww->vk_opaque_state; }
    else for (auto *x = ww->vk_extras; x; x = x->next) if (x->s == wls) { p = &x->presented; state = &x->opaque_state; break; }
    bool need_flush = false;
    if (p) {
        *p = presented;
        if (!presented) {
            if (state && *state == 1) {
                wl_surface_set_opaque_region((struct wl_surface *)wls, NULL);
                *state = -1;
                need_flush = true;
            }
            if (gdi_flush_deferred_locked(ww)) need_flush = true;
        }
    }
    tt_wl_unlock();
    if (need_flush) flush();
}
/* test hook: the content surface on top (NULL: none) */
void *tt_wl_test_top_content(struct tt_wl_window *ww)
{
    tt_wl_lock();
    void *s = has_content_surface(ww) ? top_content(ww) : NULL;
    tt_wl_unlock();
    return s;
}

int tt_wl_shown_state(struct tt_wl_window *ww)
{
    if (!ww || !__atomic_load_n(&wl.ok, __ATOMIC_ACQUIRE)) return 0;
    return (int)__atomic_load_n(&ww->shown_state, __ATOMIC_ACQUIRE);
}
bool tt_wl_can_egl_vsync(struct tt_wl_window *ww)
{
    if (!ww || !__atomic_load_n(&wl.ok, __ATOMIC_ACQUIRE)) return false;
    return (__atomic_load_n(&wl.pace_avail, __ATOMIC_ACQUIRE) & TT_PACE_FIFO) != 0 &&
           __atomic_load_n(&ww->shown_state, __ATOMIC_ACQUIRE) == 2 &&
           __atomic_load_n(&ww->vsync_paused, __ATOMIC_ACQUIRE) == 0;
}
bool tt_wl_is_shown(struct tt_wl_window *ww) { return tt_wl_shown_state(ww) == 2; }

/* Detach ww->vk_surface ownership before tt_wl_destroy when an OpenGL surface still has in-flight
 * references (e.g. concurrent SwapBuffers or another thread's current context). The subsurface role
 * and auxiliary objects are torn down immediately so it unmaps, while the underlying wl_surface
 * stays alive until opengl.cpp finishes eglDestroySurface + wl_egl_window_destroy. */
void *tt_wl_detach_content_surface(struct tt_wl_window *ww, void *wls)
{
    if (!ww || !wl.ok) return NULL;
    tt_wl_lock();
    struct wl_surface *s = NULL;
    bool had_sub = false;
    bool dropped_constraint = false, dropped_inhibit = false;
    if (wls) {
        for (auto **p = &ww->vk_extras; *p; p = &(*p)->next) {
            if ((*p)->s == wls) {
                tt_wl_window::vk_extra *x = *p;
                *p = x->next;
                if (ww->local_presenters > 0) ww->local_presenters--;
                s = x->s;
                had_sub = x->sub != NULL;
                if (x->tearing) wp_tearing_control_v1_destroy(x->tearing);
                if (x->ctype) wp_content_type_v1_destroy(x->ctype);
                if (x->vp) wp_viewport_destroy(x->vp);
                if (x->sub) wl_subsurface_destroy(x->sub);
                content_surface_removed_locked(ww, s);
                if (wl.confined && wl.confined_surface == s) { zwp_confined_pointer_v1_destroy(wl.confined); wl.confined = NULL; wl.confined_surface = NULL; dropped_constraint = true; }
                if (wl.idle_inhibitor && wl.inhibit_surface == s) { zwp_idle_inhibitor_v1_destroy(wl.idle_inhibitor); wl.idle_inhibitor = NULL; wl.inhibit_surface = NULL; dropped_inhibit = true; }
                if (wl.locked && wl.locked_surface == s) { drop_lock(false); wl.locked_surface = NULL; dropped_constraint = true; }
                wl_surface_set_user_data(s, NULL);
                delete x;
                __atomic_sub_fetch(&tt_wl_wsi_extras, 1, __ATOMIC_RELAXED);
                break;
            }
        }
    }
    if (!s && ww->vk_surface && (!wls || wls == ww->vk_surface)) {
        s = ww->vk_surface;
        had_sub = ww->vk_sub != NULL;
        dmabuf_fb_end(ww->content_fb);   /* its feedback names this surface (the struct stays: a new surface gets a new one) */
        if (ww->tearing) { wp_tearing_control_v1_destroy(ww->tearing); ww->tearing = NULL; ww->tearing_async = false; }
        if (ww->vk_ctype) { wp_content_type_v1_destroy(ww->vk_ctype); ww->vk_ctype = NULL; }
        if (ww->syncobj) { wp_linux_drm_syncobj_surface_v1_destroy(ww->syncobj); ww->syncobj = NULL; }
        if (ww->vk_viewport) { wp_viewport_destroy(ww->vk_viewport); ww->vk_viewport = NULL; }
        if (ww->vk_sub) { wl_subsurface_destroy(ww->vk_sub); ww->vk_sub = NULL; }
        if (wl.confined && wl.confined_surface == s) { zwp_confined_pointer_v1_destroy(wl.confined); wl.confined = NULL; wl.confined_surface = NULL; dropped_constraint = true; }
        if (wl.idle_inhibitor && wl.inhibit_surface == s) { zwp_idle_inhibitor_v1_destroy(wl.idle_inhibitor); wl.idle_inhibitor = NULL; wl.inhibit_surface = NULL; dropped_inhibit = true; }
        if (wl.locked && wl.locked_surface == s) { drop_lock(false); wl.locked_surface = NULL; dropped_constraint = true; }
        wl_surface_set_user_data(s, NULL);
        ww->vk_surface = NULL;
        ww->vk_opaque_state = -1;
        ww->vk_presented = false;
        ww->vk_stale = false;
        if (vk_primary_active(ww)) ww->local_presenters--;
        content_surface_removed_locked(ww, s);
    }
    bool flushed = gdi_flush_deferred_locked(ww);
    if (!flushed && had_sub && ww->configured && ww->shown && ww->surface) wl_surface_commit(ww->surface);   /* the subsurface's removal is the parent's state */
    if (s && (dropped_constraint || (!ww->local_presenters && !ww->remote_content))) update_constraint();   /* re-establish on remaining/window surface */
    if (dropped_inhibit) sync_idle_inhibit_locked();
    tt_wl_unlock();
    if (s) flush();
    return s;
}
void tt_wl_destroy_detached_surface(void *wls)
{
    if (!wls || !wl.ok) return;
    tt_wl_lock();
    wl_surface_destroy((struct wl_surface *)wls);
    tt_wl_unlock();
    flush();
}

/* OpenGL frame pacing: a frame callback on the content subsurface (or toplevel surface for
 * interval >= 2 extra vblanks). *seq is atomically incremented and futex-woken on callback.
 * `seq` must stay valid until then (opengl.cpp never frees its surface records). */
static void content_frame_done(void *data, struct wl_callback *cb, uint32_t t)
{
    (void)t;
    uint32_t *f = (uint32_t *)data;
    __atomic_add_fetch(f, 1, __ATOMIC_RELEASE);
    syscall(SYS_futex, f, FUTEX_WAKE_PRIVATE, INT_MAX, NULL, NULL, 0);
    wl_callback_destroy(cb);
}
static const struct wl_callback_listener content_frame_listener = { content_frame_done };
bool tt_wl_content_frame(struct tt_wl_window *ww, uint32_t *seq, void *wls)
{
    if (!ww || !wl.ok) return false;
    tt_wl_lock();
    struct wl_surface *target = NULL;
    if (ww->shown && ww->configured) {
        if (!wls || wls == ww->vk_surface) target = ww->vk_surface;
        else for (auto *x = ww->vk_extras; x; x = x->next) if (x->s == wls) { target = x->s; break; }
    }
    bool ok = false;
    if (target) {
        if (struct wl_callback *cb = __builtin_expect(tt_wl_h15a_fail_proxy, 0) ? NULL : wl_surface_frame(wl_cb_wrap(target))) {
            wl_callback_add_listener(cb, &content_frame_listener, seq);
            wl_mark_flush();
            ok = true;
        }
    }
    tt_wl_unlock();
    return ok;
}
bool tt_wl_toplevel_frame(struct tt_wl_window *ww, uint32_t *seq)
{
    if (!ww || !wl.ok) return false;
    tt_wl_lock();
    bool ok = false;
    if (ww->shown && ww->configured && ww->surface) {
        if (struct wl_callback *cb = __builtin_expect(tt_wl_h15a_fail_proxy, 0) ? NULL : wl_surface_frame(wl_cb_wrap(ww->surface))) {
            wl_callback_add_listener(cb, &content_frame_listener, seq);
            wl_surface_commit(ww->surface);
            ok = true;
        }
    }
    tt_wl_unlock();
    if (ok) flush();
    return ok;
}

/* ------------------------------------------------------------------ child OpenGL subsurfaces
 *
 * A WS_CHILD OpenGL window (e.g. BDO's Client_OsrWindow with WS_BORDER 1px inset, or a child GL
 * viewport placed inside a parent window) gets its own positioned desync wl_subsurface parented
 * to its ancestor toplevel's wl_surface, with an empty input region so pointer events pass through
 * to the toplevel and user32 hit-testing routes them to the child at exact client coordinates. */
static bool gl_child_shown(const tt_window *w, const tt_window *top)
{
    if (!w || w->destroyed || !top || top->destroyed) return false;
    for (int d = 0; w && d < 64; d++) {
        if (!w->visible || w->no_redraw) return false;
        if (w == top) return true;
        if (w->wl || !w->parent) return false;
        w = tt_window_get(w->parent);
    }
    return false;
}
static bool sync_gl_child_locked(struct tt_wl_window *ww, struct tt_wl_child *c, bool commit_parent)
{
    if (!ww || !c || !c->s || c->dead) return false;
    tt_window *w = c->hwnd ? tt_window_get(c->hwnd) : NULL;
    tt_window *top = ww->win;
    bool vis = w && top && ww->surface && gl_child_shown(w, top);
    if (!vis) {
        c->visible = false;
        if (c->sub) {
            wl_subsurface_destroy(c->sub);
            c->sub = NULL;
            c->px = c->py = INT_MIN;
            content_surface_removed_locked(ww, c->s);
            if (commit_parent && ww->configured && ww->shown && ww->surface) wl_surface_commit(ww->surface);
            return true;
        }
        return false;
    }
    RECT sr; tt_window_surface_rect(top, &sr);
    LONG ox = 0, oy = 0; tt_window_client_origin(w, &ox, &oy);
    int cx = (int)(ox - sr.left), cy = (int)(oy - sr.top);
    int cw = (int)(w->client.right - w->client.left), ch = (int)(w->client.bottom - w->client.top);
    if (cw < 1) cw = 1;
    if (ch < 1) ch = 1;
    int px = cx, py = cy, pw = -1, ph = -1;
    if ((ww->app_w != ww->surf_w || ww->app_h != ww->surf_h) && ww->app_w > 0 && ww->app_h > 0 && ww->surf_w > 0 && ww->surf_h > 0) {
        bool has_vk = ww->vk_w > 0 && ww->vk_h > 0;
        int vw = has_vk ? ww->vk_w : ww->surf_w, vh = has_vk ? ww->vk_h : ww->surf_h;
        int vx = has_vk ? ww->vk_x : 0, vy = has_vk ? ww->vk_y : 0;
        double sx = (double)vw / ww->app_w, sy = (double)vh / ww->app_h;
        px = vx + (int)lround(cx * sx); py = vy + (int)lround(cy * sy);
        pw = std::max(1, (int)lround(cw * sx)); ph = std::max(1, (int)lround(ch * sy));
    }
    bool parent_dirty = false;
    if (!c->sub) {
        c->sub = wl.subcompositor ? wl_subcompositor_get_subsurface(wl.subcompositor, c->s, ww->surface) : NULL;
        if (!c->sub) return false;
        wl_subsurface_set_desync(c->sub);
        struct wl_surface *above = top_vk_content(ww);
        if (!above) above = ww->surface;
        uint32_t max_z = 0;
        for (auto *o = ww->gl_children; o; o = o->next)
            if (o != c && o->sub && o->z < c->z && o->z >= max_z) { max_z = o->z; above = o->s; }
        wl_subsurface_place_above(c->sub, above);
        restack_child_subsurfaces_locked(ww);
        c->px = c->py = INT_MIN;
        parent_dirty = true;
        if (ww->win && ww->shown && !ww->fb_content && !ww->pres_queued)
            pres_request(ww, true);
    }
    if (px != c->px || py != c->py) {
        wl_subsurface_set_position(c->sub, px, py);
        c->px = px; c->py = py;
        parent_dirty = true;
    }
    if (pw > 0 && ph > 0) {
        if (!c->vp && wl.viewporter) {
            c->vp = wp_viewporter_get_viewport(wl.viewporter, c->s);
            c->pw = c->ph = -1;
        }
        if (c->vp && (pw != c->pw || ph != c->ph)) {
            wp_viewport_set_destination(c->vp, pw, ph);
            c->pw = pw; c->ph = ph;
        }
    } else if (c->vp) {
        wp_viewport_destroy(c->vp);
        c->vp = NULL;
        c->pw = c->ph = -1;
    }
    c->visible = true;
    if (parent_dirty && commit_parent && ww->configured && ww->shown && ww->surface) wl_surface_commit(ww->surface);
    return parent_dirty;
}
bool tt_wl::sync_gl_children(struct tt_wl_window *ww, bool commit_parent)
{
    if (!ww) return false;
    bool dirty = false;
    for (auto *c = ww->gl_children; c; c = c->next) dirty |= sync_gl_child_locked(ww, c, false);
    if (dirty && commit_parent && ww->configured && ww->shown && ww->surface) wl_surface_commit(ww->surface);
    return dirty;
}
static void gl_child_teardown_role_locked(struct tt_wl_child *c)
{
    if (c->tearing) { wp_tearing_control_v1_destroy(c->tearing); c->tearing = NULL; c->tearing_async = false; }
    if (c->ctype) { wp_content_type_v1_destroy(c->ctype); c->ctype = NULL; }
    if (c->vp) { wp_viewport_destroy(c->vp); c->vp = NULL; }
    c->pw = c->ph = -1;
    if (c->sub) { wl_subsurface_destroy(c->sub); c->sub = NULL; }
    c->px = c->py = INT_MIN;
    c->visible = false;
}
void tt_wl::detach_gl_children(struct tt_wl_window *ww)
{
    if (!ww) return;
    while (ww->gl_children) {
        struct tt_wl_child *c = ww->gl_children;
        ww->gl_children = c->next;
        c->next = NULL;
        gl_child_teardown_role_locked(c);
        if (ww->fb_content && ww->fb_content->s == c->s) ww->fb_content = NULL;
        if (c->wsi) {
            if (!c->dead && c->s) {
                c->dead = true;
                keep_dead_wsi(c->s, &c->dead_node);
            }
        } else if (c->s) {
            wl_surface_set_user_data(c->s, NULL);
        }
        c->owner = NULL;
    }
}
static void unlink_gl_child_locked(struct tt_wl_window *ww, struct tt_wl_child *c)
{
    if (!ww) return;
    for (struct tt_wl_child **p = &ww->gl_children; *p; p = &(*p)->next)
        if (*p == c) { *p = c->next; c->next = NULL; break; }
}
static bool gl_child_reparent_locked(struct tt_wl_child *c, struct tt_wl_window *new_ww)
{
    if (c->dead) return false;
    if (new_ww && !new_ww->win) new_ww = NULL;
    if (new_ww == c->owner) return false;
    bool flushed = false;
    struct tt_wl_window *old = c->owner;
    if (old) {
        unlink_gl_child_locked(old, c);
        if (c->sub) {
            wl_subsurface_destroy(c->sub);
            c->sub = NULL;
            c->px = c->py = INT_MIN;
            if (old->configured && old->shown && old->surface) wl_surface_commit(old->surface);
            flushed = true;
        }
        flushed |= content_surface_removed_locked(old, c->s);
    }
    c->owner = new_ww;
    if (c->wsi) __atomic_add_fetch(&tt_wl_child_reparent_gen, 1, __ATOMIC_RELEASE);
    if (new_ww) {
        if (!new_ww->is_popup) create_surfaces(new_ww);
        wl_surface_set_user_data(c->s, new_ww);
        if (!c->wsi && c->tearing_async && !c->tearing && wl.allow_tearing && wl.tearing_mgr) {
            c->tearing = wp_tearing_control_manager_v1_get_tearing_control(wl.tearing_mgr, c->s);
            if (c->tearing) wp_tearing_control_v1_set_presentation_hint(c->tearing, WP_TEARING_CONTROL_V1_PRESENTATION_HINT_ASYNC);
        }
        content_type_swapchain(new_ww);
        apply_content_type(c->s, &c->ctype);
        c->z = ++new_ww->vk_z_next;
        c->next = new_ww->gl_children;
        new_ww->gl_children = c;
    } else {
        wl_surface_set_user_data(c->s, NULL);
        c->visible = false;
    }
    return flushed;
}
static tt_window *gl_child_toplevel(tt_window *w)
{
    for (int d = 0; w && !__atomic_load_n(&w->wl, __ATOMIC_ACQUIRE) && w->parent && d < 64; d++) w = tt_window_get(w->parent);
    return w;
}
void tt_wl_sync_gl_children(struct tt_wl_window *ww)
{
    if (!ww || !wl.ok) return;
    tt_wl_lock();
    if (!ww->win || !ww->gl_children) { tt_wl_unlock(); return; }
    bool dirty = false, flushed = false;
    for (struct tt_wl_child *c = ww->gl_children, *next; c; c = next) {
        next = c->next;
        tt_window *cw = c->hwnd ? tt_window_get(c->hwnd) : NULL;
        tt_window *top = gl_child_toplevel(cw);
        struct tt_wl_window *twl = (cw && top) ? __atomic_load_n(&top->wl, __ATOMIC_ACQUIRE) : NULL;
        struct tt_wl_window *target = (twl && twl->win) ? twl : NULL;
        if (target != ww) {
            flushed |= gl_child_reparent_locked(c, target);
            if (c->owner) flushed |= sync_gl_child_locked(c->owner, c, true);
            continue;
        }
        dirty |= sync_gl_child_locked(ww, c, false);
    }
    if (dirty && ww->configured && ww->shown && ww->surface) {
        wl_surface_commit(ww->surface);
        flushed = true;
    }
    tt_wl_unlock();
    if (flushed) flush();
}
static struct tt_wl_child *child_create(struct tt_wl_window *ww, HWND hwnd, void **display, bool wsi)
{
    if (!ww || !wl.ok) return NULL;
    tt_wl_lock();
    if (!ww->win) { tt_wl_unlock(); return NULL; }
    if (!ww->is_popup) create_surfaces(ww);
    struct wl_surface *s = wl.compositor ? wl_compositor_create_surface(wl.compositor) : NULL;
    if (!s) { tt_wl_unlock(); return NULL; }
    struct tt_wl_child *c = new (std::nothrow) tt_wl_child{};
    if (!c) { wl_surface_destroy(s); tt_wl_unlock(); return NULL; }
    c->hwnd = hwnd;
    c->owner = ww;
    c->s = s;
    c->px = c->py = INT_MIN;
    c->pw = c->ph = -1;
    c->opaque_state = -1;
    c->wsi = wsi;
    c->z = ++ww->vk_z_next;
    wl_surface_set_user_data(c->s, ww);
    if (struct wl_region *none = wl_compositor_create_region(wl.compositor)) {
        wl_surface_set_input_region(c->s, none);
        wl_region_destroy(none);
    }
    content_type_swapchain(ww);
    apply_content_type(c->s, &c->ctype);
    c->next = ww->gl_children;
    ww->gl_children = c;
    if (wsi) __atomic_add_fetch(&tt_wl_wsi_extras, 1, __ATOMIC_RELAXED);
    bool bars = ww->configured && ww->shown && ww->surface && ww->cfg_fullscreen &&
        (ww->surf_w - ww->vk_w > 1 || ww->surf_h - ww->vk_h > 1);
    if (bars) attach_background(ww);
    if (!sync_gl_child_locked(ww, c, true) && bars) wl_surface_commit(ww->surface);
    if (c->sub && !ww->fb_content && !ww->pres_queued) pres_request(ww, true);
    if (display) *display = tt_wl_display();
    tt_wl_unlock();
    flush();
    return c;
}
struct tt_wl_child *tt_wl_child_create(struct tt_wl_window *ww, HWND hwnd, void **display) { return child_create(ww, hwnd, display, false); }
struct tt_wl_child *tt_wl_child_create_wsi(struct tt_wl_window *ww, HWND hwnd, void **display) { return child_create(ww, hwnd, display, true); }
void *tt_wl_child_surface(struct tt_wl_child *c) { return c ? c->s : NULL; }
bool tt_wl_child_sync(struct tt_wl_child *c, struct tt_wl_window *new_ww)
{
    if (!c || !wl.ok) return false;
    tt_wl_lock();
    bool flushed = gl_child_reparent_locked(c, new_ww);
    if (c->owner) flushed |= sync_gl_child_locked(c->owner, c, true);
    bool vis = c->visible;
    tt_wl_unlock();
    if (flushed) flush();
    return vis;
}
/* c goes on with another Vulkan surface (tt_vk_keep_child, vulkan.cpp) */
void tt_wl_child_reuse(struct tt_wl_child *c, struct tt_wl_window *ww, void **display) { *display = tt_wl_display(); tt_wl_child_sync(c, ww); }
void tt_wl_child_presented(struct tt_wl_child *c, struct tt_wl_window *ww)
{
    if (!c || !wl.ok) return;
    tt_wl_lock();
    if (c->dead || !c->s) { tt_wl_unlock(); return; }
    bool dirty = gl_child_reparent_locked(c, ww);
    bool pres = false;
    if (c->owner) {
        dirty |= sync_gl_child_locked(c->owner, c, false);
        if (c->sub) {
            struct tt_wl_child *top_sib = NULL;
            uint32_t max_z = c->z;
            for (auto *o = c->owner->gl_children; o; o = o->next)
                if (o != c && o->sub && o->z >= max_z) { max_z = o->z; top_sib = o; }
            if (top_sib) {
                wl_subsurface_place_above(c->sub, top_sib->s);
                c->z = ++c->owner->vk_z_next;
                dirty = true;
            }
            if (top_sib && c->owner->fb_content && c->owner->fb_content->s != c->s)
                c->owner->fb_content = NULL;
            if (!c->owner->fb_content && !c->owner->pres_queued) {
                pres_request(c->owner, true);
                pres = c->owner->fb_content != NULL;
            }
        }
        if (dirty && c->owner->configured && c->owner->shown && c->owner->surface)
            wl_surface_commit(c->owner->surface);
    }
    tt_wl_unlock();
    if (dirty || pres) flush();
}
bool tt_wl_child_kill_wsi(struct tt_wl_child *c)
{
    if (!c || !c->wsi) return false;
    tt_wl_lock();
    bool changed = false;
    struct tt_wl_window *ww = c->owner;
    if (ww) {
        unlink_gl_child_locked(ww, c);
        c->owner = NULL;
    }
    if (wl.ok) {
        bool had_sub = c->sub != NULL;
        gl_child_teardown_role_locked(c);
        if (ww) changed |= content_surface_removed_locked(ww, c->s);
        if (had_sub && ww && ww->configured && ww->shown && ww->surface) {
            wl_surface_commit(ww->surface);
            changed = true;
        }
        if (!c->dead && c->s) {
            c->dead = true;
            keep_dead_wsi(c->s, &c->dead_node);
            changed = true;
        }
    } else {
        c->visible = false;
        c->dead = true;
    }
    tt_wl_unlock();
    return changed;
}
void tt_wl_flush(void) { flush(); }
bool tt_wl_child_frame(struct tt_wl_child *c, uint32_t *seq)
{
    if (!c || !wl.ok) return false;
    tt_wl_lock();
    struct tt_wl_window *ww = c->owner;
    bool ok = false;
    if (ww && ww->shown && ww->configured && c->s && c->sub) {
        if (struct wl_callback *cb = wl_surface_frame(wl_cb_wrap(c->s))) {
            wl_callback_add_listener(cb, &content_frame_listener, seq);
            wl_mark_flush();
            ok = true;
        }
    }
    tt_wl_unlock();
    return ok;
}
void *tt_wl_child_detach(struct tt_wl_child *c)
{
    if (!c) return NULL;
    if (!wl.ok) {
        tt_wl_lock();
        if (c->owner) { unlink_gl_child_locked(c->owner, c); c->owner = NULL; }
        delete c;
        tt_wl_unlock();
        return NULL;
    }
    tt_wl_lock();
    struct tt_wl_window *ww = c->owner;
    if (ww) {
        unlink_gl_child_locked(ww, c);
        c->owner = NULL;
    }
    bool had_sub = c->sub != NULL;
    gl_child_teardown_role_locked(c);
    bool pres_rearmed = ww && content_surface_removed_locked(ww, c->s);
    bool flushed = ww && gdi_flush_deferred_locked(ww);
    if (!flushed && had_sub && ww && ww->configured && ww->shown && ww->surface) wl_surface_commit(ww->surface);
    struct wl_surface *s = c->s;
    if (s) wl_surface_set_user_data(s, NULL);
    delete c;
    tt_wl_unlock();
    if (s || had_sub || pres_rearmed) flush();
    return s;
}
struct tt_wl_detached_role {
    struct tt_wl_window *ww;
    struct tt_wl_child *child;
    struct wl_surface *s;
    struct wl_subsurface *sub;
    struct wp_viewport *vp;
    struct wp_tearing_control_v1 *tearing;
    struct wp_content_type_v1 *ctype;
    struct wp_linux_drm_syncobj_surface_v1 *syncobj;
};
/* Unlink content surface role objects from ww without destroying them or wl_surface so tt_wl_destroy(ww)
 * cannot race an active h_eglSwapBuffers(). Caller finishes teardown via tt_wl_finish_deferred_detach(). */
struct tt_wl_detached_role *tt_wl_defer_detach_content_surface(struct tt_wl_window *ww, void *wls)
{
    if (!ww || !wl.ok) return NULL;
    auto *r = new (std::nothrow) tt_wl_detached_role{};
    if (!r) return NULL;
    tt_wl_lock();
    bool dropped_constraint = false, dropped_inhibit = false, pres_rearmed = false;
    if (wls) {
        for (auto **p = &ww->vk_extras; *p; p = &(*p)->next) {
            if ((*p)->s == wls) {
                tt_wl_window::vk_extra *x = *p;
                *p = x->next;
                if (ww->local_presenters > 0) ww->local_presenters--;
                r->ww = ww;
                r->s = x->s;
                r->sub = x->sub;
                r->vp = x->vp;
                r->tearing = x->tearing;
                r->ctype = x->ctype;
                pres_rearmed |= content_surface_removed_locked(ww, r->s);
                if (wl.confined && wl.confined_surface == r->s) { zwp_confined_pointer_v1_destroy(wl.confined); wl.confined = NULL; wl.confined_surface = NULL; dropped_constraint = true; }
                if (wl.idle_inhibitor && wl.inhibit_surface == r->s) { zwp_idle_inhibitor_v1_destroy(wl.idle_inhibitor); wl.idle_inhibitor = NULL; wl.inhibit_surface = NULL; dropped_inhibit = true; }
                if (wl.locked && wl.locked_surface == r->s) { drop_lock(false); wl.locked_surface = NULL; dropped_constraint = true; }
                delete x;
                __atomic_sub_fetch(&tt_wl_wsi_extras, 1, __ATOMIC_RELAXED);
                break;
            }
        }
    }
    if (!r->s && ww->vk_surface && (!wls || wls == ww->vk_surface)) {
        r->ww = ww;
        r->s = ww->vk_surface;
        r->sub = ww->vk_sub;
        r->vp = ww->vk_viewport;
        r->tearing = ww->tearing;
        r->ctype = ww->vk_ctype;
        r->syncobj = ww->syncobj;
        ww->vk_surface = NULL;
        ww->vk_sub = NULL;
        ww->vk_viewport = NULL;
        ww->tearing = NULL;
        ww->tearing_async = false;
        ww->vk_ctype = NULL;
        ww->syncobj = NULL;
        ww->vk_opaque_state = -1;
        ww->vk_presented = false;
        ww->vk_stale = false;
        dmabuf_fb_end(ww->content_fb);
        if (wl.confined && wl.confined_surface == r->s) { zwp_confined_pointer_v1_destroy(wl.confined); wl.confined = NULL; wl.confined_surface = NULL; dropped_constraint = true; }
        if (wl.idle_inhibitor && wl.inhibit_surface == r->s) { zwp_idle_inhibitor_v1_destroy(wl.idle_inhibitor); wl.idle_inhibitor = NULL; wl.inhibit_surface = NULL; dropped_inhibit = true; }
        if (wl.locked && wl.locked_surface == r->s) { drop_lock(false); wl.locked_surface = NULL; dropped_constraint = true; }
        if (vk_primary_active(ww)) ww->local_presenters--;
        pres_rearmed |= content_surface_removed_locked(ww, r->s);
    }
    if (r->s && (dropped_constraint || (!ww->local_presenters && !ww->remote_content))) update_constraint();
    if (dropped_inhibit) sync_idle_inhibit_locked();
    tt_wl_unlock();
    if (!r->s) { delete r; return NULL; }
    if (dropped_constraint || dropped_inhibit || pres_rearmed) flush();
    return r;
}
struct tt_wl_detached_role *tt_wl_defer_detach_child(struct tt_wl_child *c)
{
    if (!c) return NULL;
    auto *r = new (std::nothrow) tt_wl_detached_role{};
    if (!r) return NULL;
    tt_wl_lock();
    r->ww = c->owner;
    r->child = c;
    bool pres_rearmed = false;
    if (c->owner) {
        unlink_gl_child_locked(c->owner, c);
        c->owner = NULL;
        pres_rearmed = content_surface_removed_locked(r->ww, c->s);
    }
    tt_wl_unlock();
    if (pres_rearmed) flush();
    return r;
}
void *tt_wl_finish_deferred_detach(struct tt_wl_detached_role *r)
{
    if (!r) return NULL;
    if (!wl.ok) {
        tt_wl_lock();
        delete r->child;
        delete r;
        tt_wl_unlock();
        return NULL;
    }
    tt_wl_lock();
    if (r->child) {
        struct tt_wl_child *c = r->child;
        struct tt_wl_window *ww = r->ww;
        bool had_sub = c->sub != NULL;
        gl_child_teardown_role_locked(c);
        bool flushed = ww && gdi_flush_deferred_locked(ww);
        if (!flushed && had_sub && ww && ww->configured && ww->shown && ww->surface) wl_surface_commit(ww->surface);
        struct wl_surface *s = c->s;
        if (s) wl_surface_set_user_data(s, NULL);
        delete c;
        delete r;
        tt_wl_unlock();
        if (s || had_sub) flush();
        return s;
    }
    struct wl_surface *s = r->s;
    struct tt_wl_window *ww = r->ww;
    bool had_sub = r->sub != NULL;
    bool dropped_constraint = false, dropped_inhibit = false;
    if (r->tearing) wp_tearing_control_v1_destroy(r->tearing);
    if (r->ctype) wp_content_type_v1_destroy(r->ctype);
    if (r->syncobj) wp_linux_drm_syncobj_surface_v1_destroy(r->syncobj);
    if (r->vp) wp_viewport_destroy(r->vp);
    if (r->sub) wl_subsurface_destroy(r->sub);
    if (s) {
        if (wl.confined && wl.confined_surface == s) { zwp_confined_pointer_v1_destroy(wl.confined); wl.confined = NULL; wl.confined_surface = NULL; dropped_constraint = true; }
        if (wl.idle_inhibitor && wl.inhibit_surface == s) { zwp_idle_inhibitor_v1_destroy(wl.idle_inhibitor); wl.idle_inhibitor = NULL; wl.inhibit_surface = NULL; dropped_inhibit = true; }
        if (wl.locked && wl.locked_surface == s) { drop_lock(false); wl.locked_surface = NULL; dropped_constraint = true; }
        wl_surface_set_user_data(s, NULL);
    }
    bool flushed = ww && gdi_flush_deferred_locked(ww);
    if (!flushed && had_sub && ww && ww->configured && ww->shown && ww->surface) wl_surface_commit(ww->surface);
    if (s && (dropped_constraint || (ww && !ww->local_presenters && !ww->remote_content))) update_constraint();
    if (dropped_inhibit) sync_idle_inhibit_locked();
    delete r;
    tt_wl_unlock();
    if (s || had_sub) flush();
    return s;
}
void tt_wl_child_destroy(struct tt_wl_child *c)
{
    if (!c) return;
    if (!wl.ok) {
        tt_wl_lock();
        if (c->owner) { unlink_gl_child_locked(c->owner, c); c->owner = NULL; }
        if (c->wsi) {
            if (c->dead && c->s) reap_dead_wsi_locked(c->s, false);
            __atomic_sub_fetch(&tt_wl_wsi_extras, 1, __ATOMIC_RELAXED);
        }
        delete c;
        tt_wl_unlock();
        return;
    }
    tt_wl_lock();
    struct tt_wl_window *ww = c->owner;
    if (ww) {
        unlink_gl_child_locked(ww, c);
        c->owner = NULL;
    }
    bool had_sub = c->sub != NULL;
    gl_child_teardown_role_locked(c);
    if (ww) content_surface_removed_locked(ww, c->s);
    if (c->s) {
        if (c->dead) {
            if (!reap_dead_wsi_locked(c->s)) {
                wl_surface_set_user_data(c->s, NULL);
                wl_surface_destroy(c->s);
            }
        } else {
            wl_surface_set_user_data(c->s, NULL);
            wl_surface_destroy(c->s);
        }
        c->s = NULL;
    }
    bool flushed = ww && gdi_flush_deferred_locked(ww);
    if (!flushed && had_sub && ww && ww->configured && ww->shown && ww->surface) wl_surface_commit(ww->surface);
    if (c->wsi) __atomic_sub_fetch(&tt_wl_wsi_extras, 1, __ATOMIC_RELAXED);
    delete c;
    tt_wl_unlock();
    flush();
}

bool tt_wl_has_tearing_control(void) { return wl.tearing_mgr != NULL; }

/* Test hook (TITANIA_TEST_HOOKS=1): H14A-9 own_tearing NULL vk_surface guard. */
int tt_wl_h14a_popup_test(HWND h)
{
    tt_window *w = tt_window_get(h);
    struct tt_wl_window *ww = w ? __atomic_load_n(&w->wl, __ATOMIC_ACQUIRE) : NULL;
    if (!ww) return 0;
    tt_wl_lock();
    struct wl_surface *saved_vk = ww->vk_surface;
    struct wp_tearing_control_v1 *saved_tear = ww->tearing;
    bool saved_allow = wl.allow_tearing;
    ww->vk_surface = NULL;
    ww->tearing = NULL;
    wl.allow_tearing = true;
    tt_wl::own_tearing(ww, true);
    int ok = (ww->tearing == NULL) ? 1 : 0;
    wl.allow_tearing = saved_allow;
    ww->vk_surface = saved_vk;
    ww->tearing = saved_tear;
    tt_wl_unlock();
    return ok;
}

/* Test hook (TITANIA_TEST_HOOKS=1): H15A-7 wayland_popup NULL proxy guards. */
int tt_wl_h15a_popup_test(HWND h)
{
    tt_window *w = tt_window_get(h);
    struct tt_wl_window *ww = w ? __atomic_load_n(&w->wl, __ATOMIC_ACQUIRE) : NULL;
    if (!ww) return 0;
    int ok = 1;
    uint32_t seq = 0;
    tt_wl_lock();
    tt_wl_h15a_fail_proxy = true;
    struct wl_compositor *saved_comp = wl.compositor;
    struct wl_subcompositor *saved_sub = wl.subcompositor;
    wl.compositor = NULL;
    wl.subcompositor = NULL;
    /* ensure_vk_surface, create_extra, child_create */
    struct wl_surface *saved_vk = ww->vk_surface;
    ww->vk_surface = NULL;
    ensure_vk_surface(ww);
    if (ww->vk_surface != NULL) ok = 0;
    ww->vk_surface = saved_vk;
    if (create_extra(ww, false) != NULL) ok = 0;
    /* H15A-7 review #2: live wl.compositor + NULL wl.subcompositor with ww->surface != NULL must fail create_extra cleanly */
    wl.compositor = saved_comp;
    if (wl.compositor && ww->surface) {
        auto *ex_before = ww->vk_extras;
        int lp_before = ww->local_presenters;
        int tot_before = __atomic_load_n(&tt_wl_wsi_extras, __ATOMIC_ACQUIRE);
        if (create_extra(ww, false) != NULL ||
            ww->vk_extras != ex_before ||
            ww->local_presenters != lp_before ||
            __atomic_load_n(&tt_wl_wsi_extras, __ATOMIC_ACQUIRE) != tot_before)
            ok = 0;
    }
    wl.compositor = NULL;
    /* deco_send sync guard: must not wedge deco_sync when sync_listen fails */
    {
        struct zxdg_toplevel_decoration_v1 *saved_deco = ww->deco;
        bool saved_dec = ww->decorated, saved_ds = ww->deco_sent, saved_dw = ww->deco_wait;
        uint32_t saved_sync = ww->deco_sync;
        if (!ww->deco) ww->deco = (struct zxdg_toplevel_decoration_v1 *)(uintptr_t)0x1;
        ww->decorated = !ww->deco_sent;
        ww->deco_wait = true;
        ww->deco_sync = 0;
        if (deco_send(ww) || ww->deco_sync != 0) ok = 0;
        ww->deco = saved_deco;
        ww->decorated = saved_dec; ww->deco_sent = saved_ds; ww->deco_wait = saved_dw; ww->deco_sync = saved_sync;
    }
    tt_wl_unlock();
    if (tt_wl_toplevel_frame(ww, &seq)) ok = 0;
    if (ww->vk_surface && tt_wl_content_frame(ww, &seq, ww->vk_surface)) ok = 0;
    if (tt_wl_child_create(ww, h, NULL) != NULL) ok = 0;
    tt_wl_lock();
    wl.compositor = saved_comp;
    wl.subcompositor = saved_sub;
    tt_wl_h15a_fail_proxy = false;
    tt_wl_unlock();
    return ok;
}
/* Test hook (TITANIA_TEST_HOOKS=1): H18A-3 detach_content_surface constraint/inhibit preservation + H18A-9 dynamic grab_stack/layer_stack (>16). */
int tt_wl_test_h18a_popup(tt_window *w)
{
    (void)w;
    int bits = 0;
    /* Bit 0x01: H18A-3 tt_wl_detach_content_surface with sibling presenter remaining */
    int sv[2] = { -1, -1 };
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) == 0) {
        struct wl_display *dpy = wl_display_connect_to_fd(sv[0]);
        if (dpy) {
            struct wl_registry *reg = wl_display_get_registry(dpy);
            auto *comp = (struct wl_compositor *)wl_registry_bind(reg, 1, &wl_compositor_interface, 4);
            auto *ptr  = (struct wl_pointer *)wl_registry_bind(reg, 2, &wl_pointer_interface, 1);
            auto *cons = (struct zwp_pointer_constraints_v1 *)wl_registry_bind(reg, 3, &zwp_pointer_constraints_v1_interface, 1);
            auto *imgr = (struct zwp_idle_inhibit_manager_v1 *)wl_registry_bind(reg, 4, &zwp_idle_inhibit_manager_v1_interface, 1);
            struct wl_surface *s_top = comp ? wl_compositor_create_surface(comp) : NULL;
            struct wl_surface *s_vk  = comp ? wl_compositor_create_surface(comp) : NULL;
            struct wl_surface *s_ex  = comp ? wl_compositor_create_surface(comp) : NULL;
            if (s_top && s_vk && s_ex && ptr && cons && imgr) {
                tt_wl_lock();
                bool saved_ok = wl.ok;
                auto *saved_dpy = wl.display;
                auto *saved_cb_dpy = wl.cb_display;
                auto *saved_cb_q = wl.cb_queue;
                auto *saved_ptr = wl.pointer;
                auto *saved_cons = wl.constraints;
                auto *saved_imgr = wl.idle_mgr;
                auto *saved_pf = wl.pointer_focus;
                auto *saved_kf = wl.keyboard_focus;
                auto *saved_cw = wl.confine_ww;
                bool saved_wl_lock = wl.want_lock;
                bool saved_chr = wl.confine_has_rect;
                bool saved_inh = wl.want_idle_inhibit;
                auto *saved_conf = wl.confined;
                auto *saved_cs = wl.confined_surface;
                auto *saved_inhi = wl.idle_inhibitor;
                auto *saved_is = wl.inhibit_surface;
                auto *saved_lk = wl.locked;
                auto *saved_ls = wl.locked_surface;
                wl.ok = true;
                wl.display = dpy;
                wl.cb_display = NULL;
                wl.cb_queue = NULL;
                wl.pointer = ptr;
                wl.constraints = cons;
                wl.idle_mgr = imgr;
                wl.confined = NULL; wl.confined_surface = NULL;
                wl.idle_inhibitor = NULL; wl.inhibit_surface = NULL;
                wl.locked = NULL; wl.locked_surface = NULL;
                wl.confine_has_rect = false;

                struct tt_wl_window tmp = {};
                tmp.surface = s_top;
                tmp.vk_surface = s_vk;
                tmp.shown = true;
                sync_shown_state_locked(&tmp);
                tmp.local_presenters = 2;
                auto *ex = new (std::nothrow) tt_wl_window::vk_extra{};
                bool ok_c = false, ok_l = false;
                if (ex) {
                    ex->s = s_ex;
                    tmp.vk_extras = ex;
                    __atomic_add_fetch(&tt_wl_wsi_extras, 1, __ATOMIC_RELAXED);
                    /* Case 1: detach primary vk_surface while vk_extra remains (local_presenters 2->1) */
                    wl.want_lock = false;
                    wl.confine_ww = &tmp;
                    wl.keyboard_focus = &tmp;
                    wl.pointer_focus = &tmp;
                    wl.want_idle_inhibit = true;
                    wl.confined = zwp_pointer_constraints_v1_confine_pointer(cons, s_vk, ptr, NULL, ZWP_POINTER_CONSTRAINTS_V1_LIFETIME_PERSISTENT);
                    wl.confined_surface = s_vk;
                    wl.idle_inhibitor = zwp_idle_inhibit_manager_v1_create_inhibitor(imgr, s_vk);
                    wl.inhibit_surface = s_vk;
                    tt_wl_unlock();
                    void *det1 = tt_wl_detach_content_surface(&tmp, s_vk);
                    tt_wl_lock();
                    ok_c = (det1 == s_vk) && (tmp.local_presenters == 1) &&
                           (wl.confined != NULL && wl.confined_surface == s_top) &&
                           (wl.idle_inhibitor != NULL && wl.inhibit_surface == s_top);
                    if (wl.confined) { zwp_confined_pointer_v1_destroy(wl.confined); wl.confined = NULL; wl.confined_surface = NULL; }
                    if (wl.idle_inhibitor) { zwp_idle_inhibitor_v1_destroy(wl.idle_inhibitor); wl.idle_inhibitor = NULL; wl.inhibit_surface = NULL; }

                    /* Case 2: detach vk_extra while primary vk_surface remains (local_presenters 2->1) with pointer lock */
                    tmp.vk_surface = s_vk;
                    tmp.local_presenters = 2;
                    wl.want_lock = true;
                    wl.confine_ww = NULL;
                    wl.want_idle_inhibit = false;
                    wl.locked = zwp_pointer_constraints_v1_lock_pointer(cons, s_ex, ptr, NULL, ZWP_POINTER_CONSTRAINTS_V1_LIFETIME_PERSISTENT);
                    wl.locked_surface = s_ex;
                    tt_wl_unlock();
                    void *det2 = tt_wl_detach_content_surface(&tmp, s_ex);
                    tt_wl_lock();
                    ok_l = (det2 == s_ex) && (tmp.local_presenters == 1) &&
                           (wl.locked != NULL && wl.locked_surface == s_vk);
                    if (wl.locked) drop_lock(false);
                }
                if (ok_c && ok_l) bits |= 0x01;

                wl.ok = saved_ok;
                wl.display = saved_dpy;
                wl.cb_display = saved_cb_dpy;
                wl.cb_queue = saved_cb_q;
                wl.pointer = saved_ptr;
                wl.constraints = saved_cons;
                wl.idle_mgr = saved_imgr;
                wl.pointer_focus = saved_pf;
                wl.keyboard_focus = saved_kf;
                wl.confine_ww = saved_cw;
                wl.want_lock = saved_wl_lock;
                wl.confine_has_rect = saved_chr;
                wl.want_idle_inhibit = saved_inh;
                wl.confined = saved_conf; wl.confined_surface = saved_cs;
                wl.idle_inhibitor = saved_inhi; wl.inhibit_surface = saved_is;
                wl.locked = saved_lk; wl.locked_surface = saved_ls;
                tt_wl_unlock();
            }
            if (s_ex) wl_surface_destroy(s_ex);
            if (s_vk) wl_surface_destroy(s_vk);
            if (s_top) wl_surface_destroy(s_top);
            if (imgr) zwp_idle_inhibit_manager_v1_destroy(imgr);
            if (cons) zwp_pointer_constraints_v1_destroy(cons);
            if (ptr) wl_pointer_destroy(ptr);
            if (comp) wl_compositor_destroy(comp);
            if (reg) wl_registry_destroy(reg);
            wl_display_disconnect(dpy);
        } else {
            close(sv[0]);
        }
        close(sv[1]);
    }
    /* Bit 0x04 & 0x08: H18A-9 grab_stack > 16 and layer_stack > 16 */
    tt_wl_lock();
    size_t g0 = grab_stack.size(), l0 = layer_stack.size();
    struct tt_wl_window dummies[20] = {};
    for (int i = 0; i < 20; i++) {
        if (tt::try_vec_grow(grab_stack, grab_stack.size() + 1u))
            grab_stack.push_back(&dummies[i]);
        ngrab = (int)grab_stack.size();
        layer_add(&dummies[i]);
    }
    if (grab_stack.size() == g0 + 20 && ngrab == (int)(g0 + 20)) bits |= 0x04;
    if (layer_stack.size() == l0 + 20) bits |= 0x08;
    for (int i = 0; i < 20; i++) {
        grab_remove(&dummies[i]);
        layer_remove(&dummies[i]);
    }
    tt_wl_unlock();
    return bits;
}

/* Test hook (TITANIA_TEST_HOOKS=1): Hunt 66 & 67 WSI / direct-scanout / VRR cadence fixes. */
extern int tt_vk_test_h67_wsi(HWND hwnd, void *wls, bool (*step_fn)(void *ctx, int step), void *ctx);
static int wl_test_wsi_common(tt_window *h67_win)
{
    struct wire_counts {
        int top_attach, top_damage, top_damage_full, top_commit;
        int vk_attach_null, vk_commit;
        int vp_set_dest, pace_ops;
    };
    auto drain_wire = [](int fd, struct wl_display *dpy, wire_counts *c,
                         uint32_t id_top, uint32_t id_vk, uint32_t id_vp_top,
                         uint32_t id_fifo, uint32_t id_timer) {
        if (c) memset(c, 0, sizeof *c);
        wl_display_flush(dpy);
        std::vector<uint8_t> raw;
        uint8_t buf[4096];
        char cbuf[CMSG_SPACE(sizeof(int) * 32)];
        for (;;) {
            struct iovec iov = { buf, sizeof buf };
            struct msghdr msg = {};
            msg.msg_iov = &iov;
            msg.msg_iovlen = 1;
            msg.msg_control = cbuf;
            msg.msg_controllen = sizeof cbuf;
            ssize_t r = recvmsg(fd, &msg, MSG_DONTWAIT);
            if (r <= 0) break;
            for (struct cmsghdr *cm = CMSG_FIRSTHDR(&msg); cm; cm = CMSG_NXTHDR(&msg, cm)) {
                if (cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_RIGHTS) {
                    size_t nfd = (cm->cmsg_len - CMSG_LEN(0)) / sizeof(int);
                    int *fds = (int *)CMSG_DATA(cm);
                    for (size_t i = 0; i < nfd; i++) if (fds[i] >= 0) close(fds[i]);
                }
            }
            raw.insert(raw.end(), buf, buf + r);
        }
        if (!c) return;
        size_t off = 0;
        while (off + 8 <= raw.size()) {
            uint32_t hdr[2];
            memcpy(hdr, raw.data() + off, 8);
            uint32_t obj = hdr[0];
            uint16_t op = (uint16_t)(hdr[1] & 0xFFFFu);
            uint16_t sz = (uint16_t)(hdr[1] >> 16);
            if (sz < 8 || (sz & 3) || off + sz > raw.size()) break;
            if (obj == id_top) {
                if (op == WL_SURFACE_ATTACH) c->top_attach++;
                else if (op == WL_SURFACE_DAMAGE || op == WL_SURFACE_DAMAGE_BUFFER) {
                    c->top_damage++;
                    if (sz >= 24) {
                        int32_t args[4];
                        memcpy(args, raw.data() + off + 8, 16);
                        if (args[2] == INT32_MAX || args[3] == INT32_MAX) c->top_damage_full++;
                    }
                } else if (op == WL_SURFACE_COMMIT) c->top_commit++;
            } else if (obj == id_vk) {
                if (op == WL_SURFACE_ATTACH && sz >= 12) {
                    uint32_t bid = 0;
                    memcpy(&bid, raw.data() + off + 8, 4);
                    if (bid == 0) c->vk_attach_null++;
                } else if (op == WL_SURFACE_COMMIT) c->vk_commit++;
            } else if (id_vp_top && obj == id_vp_top) {
                if (op == WP_VIEWPORT_SET_DESTINATION) c->vp_set_dest++;
            } else if ((id_fifo && obj == id_fifo) || (id_timer && obj == id_timer)) {
                c->pace_ops++;
            }
            off += sz;
        }
    };

    int bits = 0;
    int sv[2] = { -1, -1 };
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) != 0) return 0;
    struct wl_display *dpy = wl_display_connect_to_fd(sv[0]);
    if (!dpy) { close(sv[0]); close(sv[1]); return 0; }

    struct wl_registry *reg = wl_display_get_registry(dpy);
    auto *comp = (struct wl_compositor *)wl_registry_bind(reg, 1, &wl_compositor_interface, 4);
    auto *subc = (struct wl_subcompositor *)wl_registry_bind(reg, 2, &wl_subcompositor_interface, 1);
    auto *vp_mgr = (struct wp_viewporter *)wl_registry_bind(reg, 3, &wp_viewporter_interface, 1);
    auto *shm = (struct wl_shm *)wl_registry_bind(reg, 4, &wl_shm_interface, 1);
    auto *ptr = (struct wl_pointer *)wl_registry_bind(reg, 5, &wl_pointer_interface, 1);
    auto *cons = (struct zwp_pointer_constraints_v1 *)wl_registry_bind(reg, 6, &zwp_pointer_constraints_v1_interface, 1);
    auto *fmgr = (struct wp_fifo_manager_v1 *)wl_registry_bind(reg, 7, &wp_fifo_manager_v1_interface, 1);
    auto *tmgr = (struct wp_commit_timing_manager_v1 *)wl_registry_bind(reg, 8, &wp_commit_timing_manager_v1_interface, 1);
    auto *b_bg = (struct wl_buffer *)wl_registry_bind(reg, 9, &wl_buffer_interface, 1);
    auto *b_gdi = (struct wl_buffer *)wl_registry_bind(reg, 10, &wl_buffer_interface, 1);
    struct wl_surface *s_top = comp ? wl_compositor_create_surface(comp) : NULL;
    struct wl_surface *s_vk = comp ? wl_compositor_create_surface(comp) : NULL;
    struct wl_subsurface *vk_sub = (subc && s_top && s_vk) ? wl_subcompositor_get_subsurface(subc, s_vk, s_top) : NULL;
    struct wp_viewport *vp_top = (vp_mgr && s_top) ? wp_viewporter_get_viewport(vp_mgr, s_top) : NULL;
    struct wp_fifo_v1 *fifo = (fmgr && s_top) ? wp_fifo_manager_v1_get_fifo(fmgr, s_top) : NULL;
    struct wp_commit_timer_v1 *timer = (tmgr && s_top) ? wp_commit_timing_manager_v1_get_timer(tmgr, s_top) : NULL;

    if (comp && subc && vp_mgr && shm && ptr && cons && fmgr && tmgr && b_bg && b_gdi &&
        s_top && s_vk && vk_sub && vp_top && fifo && timer) {
        uint32_t id_top = wl_proxy_get_id((struct wl_proxy *)s_top);
        uint32_t id_vk = wl_proxy_get_id((struct wl_proxy *)s_vk);
        uint32_t id_vp_top = wl_proxy_get_id((struct wl_proxy *)vp_top);
        uint32_t id_fifo = wl_proxy_get_id((struct wl_proxy *)fifo);
        uint32_t id_timer = wl_proxy_get_id((struct wl_proxy *)timer);

        tt_wl_lock();
        bool saved_ok = wl.ok;
        auto *saved_dpy = wl.display;
        auto *saved_cb_dpy = wl.cb_display;
        auto *saved_cb_q = wl.cb_queue;
        auto *saved_comp = wl.compositor;
        auto *saved_subc = wl.subcompositor;
        auto *saved_vp = wl.viewporter;
        auto *saved_shm = wl.shm;
        auto *saved_ptr = wl.pointer;
        auto *saved_cons = wl.constraints;
        auto *saved_fmgr = wl.fifo_mgr;
        auto *saved_tmgr = wl.timing_mgr;
        auto *saved_pres = wl.presentation;
        unsigned saved_pmodes = wl.pace_modes;
        bool saved_ptrack = wl.pace_track;
        auto *saved_pf = wl.pointer_focus;
        auto *saved_kf = wl.keyboard_focus;
        auto *saved_cw = wl.confine_ww;
        bool saved_wl_lock = wl.want_lock;
        bool saved_chr = wl.confine_has_rect;
        auto *saved_conf = wl.confined;
        auto *saved_cs = wl.confined_surface;
        auto *saved_lk = wl.locked;
        auto *saved_ls = wl.locked_surface;

        wl.ok = true;
        wl.display = dpy;
        wl.cb_display = NULL;
        wl.cb_queue = NULL;
        wl.compositor = comp;
        wl.subcompositor = subc;
        wl.viewporter = vp_mgr;
        wl.shm = shm;
        wl.pointer = ptr;
        wl.constraints = cons;
        wl.fifo_mgr = fmgr;
        wl.timing_mgr = tmgr;
        wl.presentation = NULL;
        wl.pace_modes = TT_PACE_FIFO | TT_PACE_TIME;
        wl.pace_track = false;
        wl.confined = NULL; wl.confined_surface = NULL;
        wl.locked = NULL; wl.locked_surface = NULL;
        wl.confine_has_rect = false;
        wl.want_lock = false;
        wl.confine_ww = NULL;

        tt_window dummy_win = {};
        dummy_win.rect = { 0, 0, 1920, 1080 };
        dummy_win.client = { 0, 0, 1920, 1080 };

        struct tt_wl_window tmp = {};
        tmp.win = &dummy_win;
        tmp.surface = s_top;
        tmp.viewport = vp_top;
        tmp.fifo = fifo;
        tmp.timer = timer;
        tmp.vk_surface = s_vk;
        tmp.vk_sub = vk_sub;
        tmp.vk_z = 1;
        tmp.vk_z_next = 1;
        tmp.app_w = 1920; tmp.app_h = 1080;
        tmp.surf_w = 1920; tmp.surf_h = 1080;
        tmp.geom_w = 1920; tmp.geom_h = 1080;
        tmp.vk_x = 0; tmp.vk_y = 0; tmp.vk_w = 1920; tmp.vk_h = 1080;
        tmp.configured = true;
        tmp.shown = true;
        sync_shown_state_locked(&tmp);
        tmp.want_show = true;
        tmp.c_alpha = 255;
        tmp.amod_sent = UINT32_MAX;
        tmp.opaque_state = 1;
        tmp.vk_opaque_state = 1;
        tmp.vk_presented = true;
        tmp.probe_x = -1;
        tmp.local_presenters = 1;
        tmp.wsi_surfaces = 1;
        tmp.bg = new (std::nothrow) tt_wl_buf{ b_bg, 0, false };
        tmp.bg_fill = 0xFF000000u;
        tmp.attached_buf = b_bg;
        tmp.attached_surf_w = 1920;
        tmp.attached_surf_h = 1080;
        tmp.gdi_last = 0;
        tmp.gdi[0].b = b_gdi;
        tmp.gdi[0].w = 1920;
        tmp.gdi[0].h = 1080;
        tmp.gdi[0].valid = true;
        tmp.gdi[0].owner = &tmp;
        wl.pointer_focus = &tmp;
        wl.keyboard_focus = &tmp;

        wire_counts wc = {};
        RECT small_dmg = { 0, 0, 16, 16 };
        drain_wire(sv[1], dpy, NULL, id_top, id_vk, id_vp_top, id_fifo, id_timer);

        /* H66-WSI-01a: covered parent gdi_commit emits zero attach/damage/pace/commit and marks gdi_deferred */
        if (h67_win) {
            /* Hunt 67 (H67-WSI-01): pre-present GDI must render; presented opaque suppresses parent commits;
             * last-swapchain / device destruction on live VkSurfaceKHR flushes deferred GDI & restores paints. */
            tmp.vk_opaque_state = -1;
            tmp.vk_presented = false;
            tmp.gdi_deferred = false;
            tmp.gdi[0].busy = 0;

            /* 0x001: opaque set before first present -> gdi_commit commits normally */
            tt_wl_unlock();
            tt_wl_vulkan_set_opaque(&tmp, s_vk, true);
            tt_wl_lock();
            drain_wire(sv[1], dpy, NULL, id_top, id_vk, id_vp_top, id_fifo, id_timer);
            bool p1 = gdi_commit(&tmp, &tmp.gdi[0], &small_dmg);
            drain_wire(sv[1], dpy, &wc, id_top, id_vk, id_vp_top, id_fifo, id_timer);
            if (tmp.vk_opaque_state == 1 && !tmp.vk_presented && p1 && !tmp.gdi_deferred &&
                wc.top_attach == 1 && wc.top_commit == 1)
                bits |= 0x001;
            tmp.gdi[0].busy = 0;

            /* 0x002: after first present -> gdi_commit suppressed (0 parent commits) & marks gdi_deferred */
            tt_wl_unlock();
            tt_wl_vulkan_set_presented(&tmp, s_vk, true);
            tt_wl_lock();
            drain_wire(sv[1], dpy, NULL, id_top, id_vk, id_vp_top, id_fifo, id_timer);
            bool p2 = gdi_commit(&tmp, &tmp.gdi[0], &small_dmg);
            drain_wire(sv[1], dpy, &wc, id_top, id_vk, id_vp_top, id_fifo, id_timer);
            if (tmp.vk_presented && !p2 && tmp.gdi_deferred &&
                wc.top_attach == 0 && wc.top_damage == 0 && wc.top_commit == 0 && wc.pace_ops == 0)
                bits |= 0x002;

            /* 0x004: clearing presented on live VkSurfaceKHR flushes deferred GDI & allows subsequent GDI commits */
            drain_wire(sv[1], dpy, NULL, id_top, id_vk, id_vp_top, id_fifo, id_timer);
            tt_wl_unlock();
            tt_wl_vulkan_set_presented(&tmp, s_vk, false);
            tt_wl_lock();
            drain_wire(sv[1], dpy, &wc, id_top, id_vk, id_vp_top, id_fifo, id_timer);
            bool flushed_after = (!tmp.vk_presented && tmp.vk_opaque_state == -1 && !tmp.gdi_deferred &&
                                  tmp.local_presenters == 1 && wc.top_attach == 1 && wc.top_commit == 1);
            tmp.gdi[0].busy = 0;
            drain_wire(sv[1], dpy, NULL, id_top, id_vk, id_vp_top, id_fifo, id_timer);
            bool p3 = gdi_commit(&tmp, &tmp.gdi[0], &small_dmg);
            drain_wire(sv[1], dpy, &wc, id_top, id_vk, id_vp_top, id_fifo, id_timer);
            if (flushed_after && p3 && !tmp.gdi_deferred && wc.top_attach == 1 && wc.top_commit == 1)
                bits |= 0x004;
            tmp.gdi[0].busy = 0;

            /* 0x008: sibling vk_extra pre-present / presented / cleared lifecycle */
            void *dpy_out = NULL;
            tt_wl_unlock();
            void *s_ex = tt_wl_vulkan_surface(&tmp, &dpy_out);
            tt_wl_vulkan_set_opaque(&tmp, s_ex, true);
            tt_wl_lock();
            if (s_ex && tmp.vk_extras && tmp.vk_extras->s == s_ex) {
                drain_wire(sv[1], dpy, NULL, id_top, id_vk, id_vp_top, id_fifo, id_timer);
                bool e1 = gdi_commit(&tmp, &tmp.gdi[0], &small_dmg);
                drain_wire(sv[1], dpy, &wc, id_top, id_vk, id_vp_top, id_fifo, id_timer);
                bool ex_pre = (e1 && !tmp.gdi_deferred && wc.top_attach == 1 && wc.top_commit == 1);
                tmp.gdi[0].busy = 0;
                tt_wl_unlock();
                tt_wl_vulkan_set_presented(&tmp, s_ex, true);
                tt_wl_lock();
                drain_wire(sv[1], dpy, NULL, id_top, id_vk, id_vp_top, id_fifo, id_timer);
                bool e2 = gdi_commit(&tmp, &tmp.gdi[0], &small_dmg);
                drain_wire(sv[1], dpy, &wc, id_top, id_vk, id_vp_top, id_fifo, id_timer);
                bool ex_cov = (!e2 && tmp.gdi_deferred && wc.top_attach == 0 && wc.top_commit == 0);
                drain_wire(sv[1], dpy, NULL, id_top, id_vk, id_vp_top, id_fifo, id_timer);
                tt_wl_unlock();
                tt_wl_vulkan_set_presented(&tmp, s_ex, false);
                tt_wl_lock();
                drain_wire(sv[1], dpy, &wc, id_top, id_vk, id_vp_top, id_fifo, id_timer);
                bool ex_clr = (!tmp.gdi_deferred && wc.top_attach == 1 && wc.top_commit == 1);
                tmp.gdi[0].busy = 0;
                if (ex_pre && ex_cov && ex_clr) bits |= 0x008;
                tt_wl_unlock();
                tt_wl_vulkan_surface_release(&tmp, s_ex);
                tt_wl_lock();
            }

            /* 0x010..0x200: full vulkan.cpp wsi_create/present/oldSwapchain/destroy/device_destroyed integration */
            struct h67_ctx {
                struct tt_wl_window *ww;
                int sv_fd;
                struct wl_display *dpy;
                uint32_t id_top, id_vk, id_vp_top, id_fifo, id_timer;
                decltype(drain_wire) *drain;
                RECT dmg;
            } hctx = { &tmp, sv[1], dpy, id_top, id_vk, id_vp_top, id_fifo, id_timer, &drain_wire, small_dmg };
            auto step_fn = +[](void *vp, int step) -> bool {
                auto *c = (h67_ctx *)vp;
                wire_counts w = {};
                tt_wl_lock();
                bool ok = false;
                if (step == 0) {
                    (*c->drain)(c->sv_fd, c->dpy, NULL, c->id_top, c->id_vk, c->id_vp_top, c->id_fifo, c->id_timer);
                    bool gc = gdi_commit(c->ww, &c->ww->gdi[0], &c->dmg);
                    (*c->drain)(c->sv_fd, c->dpy, &w, c->id_top, c->id_vk, c->id_vp_top, c->id_fifo, c->id_timer);
                    ok = (c->ww->vk_opaque_state == 1 && !c->ww->vk_presented && gc && !c->ww->gdi_deferred && w.top_attach == 1 && w.top_commit == 1);
                    c->ww->gdi[0].busy = 0;
                } else if (step == 1) {
                    (*c->drain)(c->sv_fd, c->dpy, NULL, c->id_top, c->id_vk, c->id_vp_top, c->id_fifo, c->id_timer);
                    bool gc = gdi_commit(c->ww, &c->ww->gdi[0], &c->dmg);
                    (*c->drain)(c->sv_fd, c->dpy, &w, c->id_top, c->id_vk, c->id_vp_top, c->id_fifo, c->id_timer);
                    ok = (!c->ww->vk_presented && gc && !c->ww->gdi_deferred && w.top_attach == 1 && w.top_commit == 1);
                    c->ww->gdi[0].busy = 0;
                } else if (step == 2) {
                    (*c->drain)(c->sv_fd, c->dpy, NULL, c->id_top, c->id_vk, c->id_vp_top, c->id_fifo, c->id_timer);
                    bool gc = gdi_commit(c->ww, &c->ww->gdi[0], &c->dmg);
                    (*c->drain)(c->sv_fd, c->dpy, &w, c->id_top, c->id_vk, c->id_vp_top, c->id_fifo, c->id_timer);
                    ok = (c->ww->vk_presented && c->ww->vk_opaque_state == 1 && !gc && c->ww->gdi_deferred &&
                          w.top_attach == 0 && w.top_damage == 0 && w.top_commit == 0 && w.pace_ops == 0);
                } else if (step == 3) {
                    (*c->drain)(c->sv_fd, c->dpy, &w, c->id_top, c->id_vk, c->id_vp_top, c->id_fifo, c->id_timer);
                    ok = (c->ww->vk_presented && c->ww->vk_opaque_state == 1 && c->ww->gdi_deferred &&
                          w.top_attach == 0 && w.top_damage == 0 && w.top_commit == 0);
                } else if (step == 4) {
                    (*c->drain)(c->sv_fd, c->dpy, &w, c->id_top, c->id_vk, c->id_vp_top, c->id_fifo, c->id_timer);
                    bool fl = (!c->ww->vk_presented && c->ww->vk_opaque_state == -1 && !c->ww->gdi_deferred &&
                               c->ww->local_presenters == 1 && w.top_attach == 1 && w.top_commit == 1);
                    c->ww->gdi[0].busy = 0;
                    (*c->drain)(c->sv_fd, c->dpy, NULL, c->id_top, c->id_vk, c->id_vp_top, c->id_fifo, c->id_timer);
                    bool gc = gdi_commit(c->ww, &c->ww->gdi[0], &c->dmg);
                    (*c->drain)(c->sv_fd, c->dpy, &w, c->id_top, c->id_vk, c->id_vp_top, c->id_fifo, c->id_timer);
                    ok = fl && gc && !c->ww->gdi_deferred && w.top_attach == 1 && w.top_commit == 1;
                    c->ww->gdi[0].busy = 0;
                }
                tt_wl_unlock();
                return ok;
            };
            tmp.win = h67_win;
            struct tt_wl_window *saved_win_wl = __atomic_exchange_n(&h67_win->wl, &tmp, __ATOMIC_ACQ_REL);
            tt_wl_unlock();
            bits |= tt_vk_test_h67_wsi(h67_win->hwnd, s_vk, step_fn, &hctx);
            tt_wl_lock();
            __atomic_store_n(&h67_win->wl, saved_win_wl, __ATOMIC_RELEASE);
            tmp.win = &dummy_win;
        } else {
        /* H66-WSI-01a: covered parent gdi_commit emits zero attach/damage/pace/commit and marks gdi_deferred */
        bool c1 = gdi_commit(&tmp, &tmp.gdi[0], &small_dmg);
        drain_wire(sv[1], dpy, &wc, id_top, id_vk, id_vp_top, id_fifo, id_timer);
        if (!c1 && tmp.gdi_deferred && tmp.gdi[0].busy == 0 &&
            wc.top_attach == 0 && wc.top_damage == 0 && wc.top_commit == 0 && wc.pace_ops == 0)
            bits |= 0x001;

        /* H66-WSI-01b: release vk_surface (vk_stale=true) -> gdi_commit detaches vk_surface and flushes full damage */
        tt_wl_unlock();
        tt_wl_vulkan_surface_release(&tmp, s_vk);
        tt_wl_lock();
        bool stale_after_rel = tmp.vk_stale && tmp.local_presenters == 0 && tmp.wsi_surfaces == 0;
        drain_wire(sv[1], dpy, NULL, id_top, id_vk, id_vp_top, id_fifo, id_timer);
        bool c2 = gdi_commit(&tmp, &tmp.gdi[0], &small_dmg);
        drain_wire(sv[1], dpy, &wc, id_top, id_vk, id_vp_top, id_fifo, id_timer);
        if (stale_after_rel && c2 && !tmp.vk_stale && !tmp.gdi_deferred && tmp.gdi[0].busy == 1 &&
            wc.vk_attach_null == 1 && wc.vk_commit == 1 &&
            wc.top_attach == 1 && wc.top_damage_full >= 1 && wc.top_commit == 1)
            bits |= 0x002;
        tmp.gdi[0].busy = 0;

        /* H66-WSI-01c: sequential swapchain reuse clears vk_stale and re-enables covered gdi_commit suppression */
        tmp.vk_stale = true;
        void *dpy_out = NULL;
        tt_wl_unlock();
        void *reused = tt_wl_vulkan_surface(&tmp, &dpy_out);
        tt_wl_vulkan_set_opaque(&tmp, reused, true);
        tt_wl_vulkan_set_presented(&tmp, reused, true);
        tt_wl_lock();
        drain_wire(sv[1], dpy, NULL, id_top, id_vk, id_vp_top, id_fifo, id_timer);
        bool c3 = gdi_commit(&tmp, &tmp.gdi[0], &small_dmg);
        drain_wire(sv[1], dpy, &wc, id_top, id_vk, id_vp_top, id_fifo, id_timer);
        if (reused == s_vk && !tmp.vk_stale && tmp.vk_opaque_state == 1 &&
            !c3 && tmp.gdi_deferred && wc.top_attach == 0 && wc.top_damage == 0 && wc.top_commit == 0)
            bits |= 0x004;

        /* H66-WSI-01d: non-opaque flushes deferred GDI; partial/shrunk vk_w allows gdi_commit */
        drain_wire(sv[1], dpy, NULL, id_top, id_vk, id_vp_top, id_fifo, id_timer);
        tt_wl_unlock();
        tt_wl_vulkan_set_opaque(&tmp, s_vk, false);
        tt_wl_lock();
        drain_wire(sv[1], dpy, &wc, id_top, id_vk, id_vp_top, id_fifo, id_timer);
        bool uncov_flush = (!tmp.gdi_deferred && wc.top_attach == 1 && wc.top_commit == 1);
        tmp.gdi[0].busy = 0;
        tt_wl_unlock();
        tt_wl_vulkan_set_opaque(&tmp, s_vk, true);
        tt_wl_lock();
        tmp.vk_w = 1600;
        drain_wire(sv[1], dpy, NULL, id_top, id_vk, id_vp_top, id_fifo, id_timer);
        bool c4 = gdi_commit(&tmp, &tmp.gdi[0], &small_dmg);
        drain_wire(sv[1], dpy, &wc, id_top, id_vk, id_vp_top, id_fifo, id_timer);
        if (uncov_flush && c4 && wc.top_attach == 1 && wc.top_commit == 1)
            bits |= 0x008;
        tmp.gdi[0].busy = 0;
        tmp.vk_w = 1920;

        /* H66-WSI-02a: attach_background_buf with bg->busy == 0 (compositor released 1x1 SHM) emits zero attach/damage/vp */
        tmp.gdi_last = -1;
        tmp.attached_buf = b_bg;
        tmp.attached_surf_w = 1920; tmp.attached_surf_h = 1080;
        if (tmp.bg) tmp.bg->busy = 0;
        drain_wire(sv[1], dpy, NULL, id_top, id_vk, id_vp_top, id_fifo, id_timer);
        attach_background(&tmp);
        drain_wire(sv[1], dpy, &wc, id_top, id_vk, id_vp_top, id_fifo, id_timer);
        if (tmp.bg && tmp.bg->busy == 0 && wc.top_attach == 0 && wc.top_damage == 0 && wc.vp_set_dest == 0)
            bits |= 0x010;

        /* H66-WSI-02b: resize updates viewport destination without re-attach/damage; unchanged GDI reuse also skips attach/damage */
        tmp.surf_w = 1280; tmp.surf_h = 720;
        drain_wire(sv[1], dpy, NULL, id_top, id_vk, id_vp_top, id_fifo, id_timer);
        attach_background(&tmp);
        drain_wire(sv[1], dpy, &wc, id_top, id_vk, id_vp_top, id_fifo, id_timer);
        bool bg_resize_ok = (wc.top_attach == 0 && wc.top_damage == 0 && wc.vp_set_dest == 1 &&
                             tmp.attached_surf_w == 1280 && tmp.attached_surf_h == 720);
        tmp.surf_w = 1920; tmp.surf_h = 1080;
        tmp.attached_surf_w = 1920; tmp.attached_surf_h = 1080;
        tmp.gdi_last = 0;
        tmp.gdi_deferred = false;
        tmp.attached_buf = b_gdi;
        tmp.gdi[0].busy = 0;
        drain_wire(sv[1], dpy, NULL, id_top, id_vk, id_vp_top, id_fifo, id_timer);
        attach_background(&tmp);
        drain_wire(sv[1], dpy, &wc, id_top, id_vk, id_vp_top, id_fifo, id_timer);
        if (bg_resize_ok && wc.top_attach == 0 && wc.top_damage == 0 && wc.vp_set_dest == 0 && tmp.gdi[0].busy == 0)
            bits |= 0x020;

        /* H66-WSI-02c: repeated no-op tt_wl_set_app_size emits zero parent attach/damage/commit; real resize commits */
        tmp.gdi_last = -1;
        tmp.attached_buf = b_bg;
        tmp.attached_surf_w = 1920; tmp.attached_surf_h = 1080;
        tmp.geom_w = 1920; tmp.geom_h = 1080;
        tmp.app_w = 1920; tmp.app_h = 1080;
        tmp.surf_w = 1920; tmp.surf_h = 1080;
        tmp.resizable = false;
        if (tmp.bg) tmp.bg->busy = 0;
        drain_wire(sv[1], dpy, NULL, id_top, id_vk, id_vp_top, id_fifo, id_timer);
        tt_wl_unlock();
        for (int i = 0; i < 5; i++) tt_wl_set_app_size(&tmp, 1920, 1080, false);
        tt_wl_lock();
        drain_wire(sv[1], dpy, &wc, id_top, id_vk, id_vp_top, id_fifo, id_timer);
        bool noop_ok = (wc.top_attach == 0 && wc.top_damage == 0 && wc.top_commit == 0);
        tt_wl_unlock();
        tt_wl_set_app_size(&tmp, 1280, 720, false);
        tt_wl_lock();
        drain_wire(sv[1], dpy, &wc, id_top, id_vk, id_vp_top, id_fifo, id_timer);
        if (noop_ok && wc.top_commit == 1 && tmp.surf_w == 1280 && tmp.surf_h == 720 && wc.top_attach == 0 && wc.top_damage == 0)
            bits |= 0x040;

        /* Restore 1920x1080 for H66-WSI-03 */
        tmp.app_w = tmp.surf_w = tmp.attached_surf_w = tmp.geom_w = tmp.vk_w = 1920;
        tmp.app_h = tmp.surf_h = tmp.attached_surf_h = tmp.geom_h = tmp.vk_h = 1080;
        tmp.gdi_last = 0;
        tmp.gdi_deferred = false;
        tmp.gdi[0].busy = 0;

        /* H66-WSI-03a: release primary vk_surface while vk_extra is active -> unmaps vk_surface, updates top_content, migrates pointer lock */
        wl.want_lock = true;
        update_constraint();
        bool locked_vk_before = (wl.locked != NULL && wl.locked_surface == s_vk);
        tt_wl_unlock();
        void *s_ex = tt_wl_vulkan_surface(&tmp, &dpy_out);
        tt_wl_vulkan_set_opaque(&tmp, s_ex, true);
        tt_wl_vulkan_set_presented(&tmp, s_ex, true);
        tt_wl_lock();
        if (s_ex && tmp.vk_extras && tmp.vk_extras->s == s_ex) {
            /* Ensure primary vk_z > extra z before release to verify top_content skips detached vk_surface */
            tmp.vk_z = tmp.vk_extras->z + 1;
            tmp.vk_z_next = tmp.vk_z;
            drain_wire(sv[1], dpy, NULL, id_top, id_vk, id_vp_top, id_fifo, id_timer);
            tt_wl_unlock();
            tt_wl_vulkan_surface_release(&tmp, s_vk);
            tt_wl_lock();
            drain_wire(sv[1], dpy, &wc, id_top, id_vk, id_vp_top, id_fifo, id_timer);
            if (locked_vk_before && wc.vk_attach_null == 1 && wc.vk_commit == 1 &&
                !tmp.vk_stale && tmp.local_presenters == 1 && tmp.wsi_surfaces == 0 &&
                tmp.vk_opaque_state == -1 && top_content(&tmp) == s_ex &&
                wl.locked != NULL && wl.locked_surface == s_top)
                bits |= 0x080;

            /* H66-WSI-03b: confinement also targets live s_top (not dead s_vk); covered gdi_commit still suppressed by opaque s_ex */
            wl.want_lock = false;
            wl.confine_ww = &tmp;
            update_constraint();
            bool conf_top = (wl.locked == NULL && wl.confined != NULL && wl.confined_surface == s_top);
            drain_wire(sv[1], dpy, NULL, id_top, id_vk, id_vp_top, id_fifo, id_timer);
            bool c5 = gdi_commit(&tmp, &tmp.gdi[0], &small_dmg);
            drain_wire(sv[1], dpy, &wc, id_top, id_vk, id_vp_top, id_fifo, id_timer);
            if (conf_top && !c5 && tmp.gdi_deferred && wc.top_attach == 0 && wc.top_damage == 0 && wc.top_commit == 0)
                bits |= 0x100;

            /* H66-WSI-03c: releasing remaining s_ex drops local_presenters to 0 and flushes deferred GDI onto s_top */
            drain_wire(sv[1], dpy, NULL, id_top, id_vk, id_vp_top, id_fifo, id_timer);
            tt_wl_unlock();
            tt_wl_vulkan_surface_release(&tmp, s_ex);
            tt_wl_lock();
            drain_wire(sv[1], dpy, &wc, id_top, id_vk, id_vp_top, id_fifo, id_timer);
            if (tmp.local_presenters == 0 && tmp.vk_extras == NULL &&
                wl.confined != NULL && wl.confined_surface == s_top &&
                !tmp.gdi_deferred && wc.top_attach == 1 && wc.top_commit == 1)
                bits |= 0x200;
            tmp.gdi[0].busy = 0;

            /* H66-WSI-03d (review #1): releasing opaque primary vk_surface while a non-opaque vk_extra remains flushes deferred GDI */
            tt_wl_unlock();
            void *p2 = tt_wl_vulkan_surface(&tmp, &dpy_out);
            tt_wl_vulkan_set_opaque(&tmp, p2, true);
            tt_wl_vulkan_set_presented(&tmp, p2, true);
            void *ex_tr = tt_wl_vulkan_surface(&tmp, &dpy_out);
            tt_wl_vulkan_set_opaque(&tmp, ex_tr, false);
            tt_wl_lock();
            if (p2 == s_vk && ex_tr && tmp.vk_extras && tmp.vk_extras->s == ex_tr) {
                tmp.vk_z = tmp.vk_extras->z + 1;
                tmp.vk_z_next = tmp.vk_z;
                bool c6 = gdi_commit(&tmp, &tmp.gdi[0], &small_dmg);
                drain_wire(sv[1], dpy, NULL, id_top, id_vk, id_vp_top, id_fifo, id_timer);
                tt_wl_unlock();
                tt_wl_vulkan_surface_release(&tmp, s_vk);
                tt_wl_lock();
                drain_wire(sv[1], dpy, &wc, id_top, id_vk, id_vp_top, id_fifo, id_timer);
                if (!c6 && !tmp.gdi_deferred && !tmp.vk_stale && tmp.local_presenters == 1 &&
                    wc.vk_attach_null == 1 && wc.vk_commit == 1 &&
                    wc.top_attach == 1 && wc.top_commit == 1)
                    bits |= 0x400;
                tmp.gdi[0].busy = 0;

                /* H66-WSI-03e (review #2): primary detach after prior release does not undercount local_presenters and clears vk_stale */
                tmp.vk_stale = true;
                tt_wl_unlock();
                void *det = tt_wl_detach_content_surface(&tmp, s_vk);
                tt_wl_lock();
                if (det == s_vk && tmp.vk_surface == NULL && tmp.local_presenters == 1 && !tmp.vk_stale)
                    bits |= 0x800;
                vk_sub = NULL; /* destroyed by tt_wl_detach_content_surface */
            }
        }
        }

        if (wl.locked) drop_lock(false);
        if (wl.confined) { zwp_confined_pointer_v1_destroy(wl.confined); wl.confined = NULL; wl.confined_surface = NULL; }
        while (tmp.vk_extras) destroy_extra(&tmp, tmp.vk_extras, false);
        if (tmp.vk_viewport) { wp_viewport_destroy(tmp.vk_viewport); tmp.vk_viewport = NULL; }
        if (tmp.bg) { tmp.bg->busy = 0; buf_retire(tmp.bg); tmp.bg = NULL; b_bg = NULL; }

        wl.ok = saved_ok;
        wl.display = saved_dpy;
        wl.cb_display = saved_cb_dpy;
        wl.cb_queue = saved_cb_q;
        wl.compositor = saved_comp;
        wl.subcompositor = saved_subc;
        wl.viewporter = saved_vp;
        wl.shm = saved_shm;
        wl.pointer = saved_ptr;
        wl.constraints = saved_cons;
        wl.fifo_mgr = saved_fmgr;
        wl.timing_mgr = saved_tmgr;
        wl.presentation = saved_pres;
        wl.pace_modes = saved_pmodes;
        wl.pace_track = saved_ptrack;
        wl.pointer_focus = saved_pf;
        wl.keyboard_focus = saved_kf;
        wl.confine_ww = saved_cw;
        wl.want_lock = saved_wl_lock;
        wl.confine_has_rect = saved_chr;
        wl.confined = saved_conf; wl.confined_surface = saved_cs;
        wl.locked = saved_lk; wl.locked_surface = saved_ls;
        tt_wl_unlock();
    }

    if (timer) wp_commit_timer_v1_destroy(timer);
    if (fifo) wp_fifo_v1_destroy(fifo);
    if (vp_top) wp_viewport_destroy(vp_top);
    if (vk_sub) wl_subsurface_destroy(vk_sub);
    if (s_vk) wl_surface_destroy(s_vk);
    if (s_top) wl_surface_destroy(s_top);
    if (b_gdi) wl_buffer_destroy(b_gdi);
    if (b_bg) wl_buffer_destroy(b_bg);
    if (tmgr) wp_commit_timing_manager_v1_destroy(tmgr);
    if (fmgr) wp_fifo_manager_v1_destroy(fmgr);
    if (cons) zwp_pointer_constraints_v1_destroy(cons);
    if (ptr) wl_pointer_destroy(ptr);
    if (shm) wl_shm_destroy(shm);
    if (vp_mgr) wp_viewporter_destroy(vp_mgr);
    if (subc) wl_subcompositor_destroy(subc);
    if (comp) wl_compositor_destroy(comp);
    if (reg) wl_registry_destroy(reg);
    drain_wire(sv[1], dpy, NULL, 0, 0, 0, 0, 0);
    wl_display_disconnect(dpy);
    close(sv[1]);
    return bits;
}
int tt_wl_test_h66_wsi(void) { return wl_test_wsi_common(NULL); }
int tt_wl_test_h67_wsi(tt_window *w) { return w ? wl_test_wsi_common(w) : -1; }

/* Test hook (TITANIA_TEST_HOOKS=1): inspect live Wayland window opaque/presented/child state for SJ-WSI-02. */
int tt_wl_test_sj_inspect_window(tt_window *w)
{
    if (!w || !wl.ok) return -1;
    tt_wl_lock();
    struct tt_wl_window *ww = w->wl;
    int r = -1;
    if (ww) {
        r = 0;
        if (ww->vk_opaque_state == 1) r |= 1;
        if (ww->vk_presented) r |= 2;
        for (auto *c = ww->gl_children; c; c = c->next)
            if (c->opaque_state == 1) { r |= 4; break; }
    }
    tt_wl_unlock();
    return r;
}

/* Test hook (TITANIA_TEST_HOOKS=1): SJ-WSI-02/03/05/07/09 wire + concurrency + placement checks. */
int tt_wl_test_sj_wsi(tt_window *win_in)
{
    if (!win_in) return -1;
    int sv[2] = { -1, -1 };
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) < 0) return -1;
    struct wl_display *dpy = wl_display_connect_to_fd(sv[0]);
    if (!dpy) { close(sv[0]); close(sv[1]); return -1; }

    struct wl_registry *reg = wl_display_get_registry(dpy);
    struct wl_compositor *comp = reg ? (struct wl_compositor *)wl_registry_bind(reg, 1, &wl_compositor_interface, 4) : NULL;
    struct wl_subcompositor *subc = reg ? (struct wl_subcompositor *)wl_registry_bind(reg, 2, &wl_subcompositor_interface, 1) : NULL;
    struct wp_viewporter *vp_mgr = reg ? (struct wp_viewporter *)wl_registry_bind(reg, 3, &wp_viewporter_interface, 1) : NULL;
    struct wl_shm *shm = reg ? (struct wl_shm *)wl_registry_bind(reg, 4, &wl_shm_interface, 1) : NULL;
    struct wp_tearing_control_manager_v1 *tmgr = reg ? (struct wp_tearing_control_manager_v1 *)wl_registry_bind(reg, 5, &wp_tearing_control_manager_v1_interface, 1) : NULL;
    struct wl_surface *s_top = comp ? wl_compositor_create_surface(comp) : NULL;
    struct wl_surface *s_vk = comp ? wl_compositor_create_surface(comp) : NULL;
    struct wl_subsurface *vk_sub = (subc && s_vk && s_top) ? wl_subcompositor_get_subsurface(subc, s_vk, s_top) : NULL;
    struct wl_buffer *b_bg = NULL, *b_gdi = NULL;
    if (shm) {
        int fd = memfd_create("sj-wsi", MFD_CLOEXEC);
        if (fd >= 0) {
            if (tt_fd_fill(fd, 4096)) {
                struct wl_shm_pool *p = wl_shm_create_pool(shm, fd, 4096);
                if (p) {
                    b_bg = wl_shm_pool_create_buffer(p, 0, 1, 1, 4, WL_SHM_FORMAT_XRGB8888);
                    b_gdi = wl_shm_pool_create_buffer(p, 16, 1, 1, 4, WL_SHM_FORMAT_XRGB8888);
                    wl_shm_pool_destroy(p);
                }
            }
            close(fd);
        }
    }

    struct sj_wire { int top_attach, top_commit, vk_opaque_set, vk_opaque_null, tear_async, tear_vsync, cur_sets, cur_hx, cur_hy; };
    auto drain = [](int fd, struct wl_display *d, sj_wire *c, uint32_t id_top, uint32_t id_vk, uint32_t id_tear, uint32_t id_ptr = 0) {
        if (c) memset(c, 0, sizeof *c);
        wl_display_flush(d);
        std::vector<uint8_t> raw;
        uint8_t buf[4096];
        char cbuf[CMSG_SPACE(sizeof(int) * 32)];
        for (;;) {
            struct iovec iov = { buf, sizeof buf };
            struct msghdr msg = {};
            msg.msg_iov = &iov; msg.msg_iovlen = 1;
            msg.msg_control = cbuf; msg.msg_controllen = sizeof cbuf;
            ssize_t r = recvmsg(fd, &msg, MSG_DONTWAIT);
            if (r <= 0) break;
            for (struct cmsghdr *cm = CMSG_FIRSTHDR(&msg); cm; cm = CMSG_NXTHDR(&msg, cm)) {
                if (cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_RIGHTS) {
                    size_t nfd = (cm->cmsg_len - CMSG_LEN(0)) / sizeof(int);
                    int *fds = (int *)CMSG_DATA(cm);
                    for (size_t i = 0; i < nfd; i++) if (fds[i] >= 0) close(fds[i]);
                }
            }
            raw.insert(raw.end(), buf, buf + r);
        }
        if (!c) return;
        size_t off = 0;
        while (off + 8 <= raw.size()) {
            uint32_t hdr[2]; memcpy(hdr, raw.data() + off, 8);
            uint32_t obj = hdr[0];
            uint16_t op = (uint16_t)(hdr[1] & 0xFFFFu);
            uint16_t sz = (uint16_t)(hdr[1] >> 16);
            if (sz < 8 || (sz & 3) || off + sz > raw.size()) break;
            if (obj == id_top) {
                if (op == WL_SURFACE_ATTACH) c->top_attach++;
                else if (op == WL_SURFACE_COMMIT) c->top_commit++;
            } else if (obj == id_vk) {
                if (op == WL_SURFACE_SET_OPAQUE_REGION && sz >= 12) {
                    uint32_t rid = 0; memcpy(&rid, raw.data() + off + 8, 4);
                    if (rid) c->vk_opaque_set++; else c->vk_opaque_null++;
                }
            } else if (id_tear && obj == id_tear) {
                if (op == WP_TEARING_CONTROL_V1_SET_PRESENTATION_HINT && sz >= 12) {
                    uint32_t hint = 0; memcpy(&hint, raw.data() + off + 8, 4);
                    if (hint == WP_TEARING_CONTROL_V1_PRESENTATION_HINT_ASYNC) c->tear_async++;
                    else if (hint == WP_TEARING_CONTROL_V1_PRESENTATION_HINT_VSYNC) c->tear_vsync++;
                }
            } else if (id_ptr && obj == id_ptr && op == WL_POINTER_SET_CURSOR && sz >= 24) {
                int32_t hx = 0, hy = 0;
                memcpy(&hx, raw.data() + off + 16, 4);
                memcpy(&hy, raw.data() + off + 20, 4);
                c->cur_sets++;
                c->cur_hx = hx;
                c->cur_hy = hy;
            }
            off += sz;
        }
    };

    int bits = 0;
    if (comp && subc && vp_mgr && shm && tmgr && s_top && s_vk && vk_sub && b_bg && b_gdi) {
        uint32_t id_top = wl_proxy_get_id((struct wl_proxy *)s_top);
        uint32_t id_vk = wl_proxy_get_id((struct wl_proxy *)s_vk);
        tt_wl_lock();
        bool saved_ok = wl.ok;
        struct wl_display *saved_dpy = wl.display, *saved_cb_dpy = wl.cb_display;
        struct wl_event_queue *saved_cb_q = wl.cb_queue;
        struct wl_compositor *saved_comp = wl.compositor;
        struct wl_subcompositor *saved_subc = wl.subcompositor;
        struct wp_viewporter *saved_vp = wl.viewporter;
        struct wl_shm *saved_shm = wl.shm;
        struct wp_tearing_control_manager_v1 *saved_tmgr = wl.tearing_mgr;
        bool saved_allow_tear = wl.allow_tearing;
        unsigned saved_pace_avail = wl.pace_avail;

        wl.ok = true;
        wl.display = dpy; wl.cb_display = NULL; wl.cb_queue = NULL;
        wl.compositor = comp; wl.subcompositor = subc; wl.viewporter = vp_mgr;
        wl.shm = shm; wl.tearing_mgr = tmgr; wl.allow_tearing = true;
        wl.pace_avail = TT_PACE_FIFO;

        tt_window dummy_win = {};
        dummy_win.rect = { 0, 0, 1920, 1080 };
        dummy_win.client = { 0, 0, 1920, 1080 };
        struct tt_wl_window tmp = {};
        tmp.win = &dummy_win;
        tmp.surface = s_top;
        tmp.vk_surface = s_vk;
        tmp.vk_sub = vk_sub;
        tmp.vk_z = 1; tmp.vk_z_next = 1;
        tmp.app_w = 1920; tmp.app_h = 1080;
        tmp.surf_w = 1920; tmp.surf_h = 1080;
        tmp.geom_w = 1920; tmp.geom_h = 1080;
        tmp.vk_x = 0; tmp.vk_y = 0; tmp.vk_w = 1920; tmp.vk_h = 1080;
        tmp.configured = true; tmp.shown = true; tmp.want_show = true;
        sync_shown_state_locked(&tmp);
        tmp.c_alpha = 255; tmp.amod_sent = UINT32_MAX;
        tmp.opaque_state = 1; tmp.vk_opaque_state = -1; tmp.vk_presented = false;
        tmp.probe_x = -1;
        tmp.bg = new (std::nothrow) tt_wl_buf{ b_bg, 0, false };
        tmp.bg_fill = 0xFF000000u;
        tmp.attached_buf = b_bg;
        tmp.attached_surf_w = 1920; tmp.attached_surf_h = 1080;
        tmp.gdi_last = 0;
        tmp.gdi[0].b = b_gdi; tmp.gdi[0].w = 1920; tmp.gdi[0].h = 1080;
        tmp.gdi[0].valid = true; tmp.gdi[0].owner = &tmp;

        RECT small_dmg = { 0, 0, 16, 16 };
        sj_wire wc = {};

        /* Bit 0 (SJ-WSI-02 + SJ-WSI-03a): tt_wl_content_surface does NOT set ASYNC tearing (reverts prior ASYNC to VSYNC),
         * set_opaque + set_presented suppresses parent gdi_commit, and detach flushes deferred GDI. */
        own_tearing(&tmp, true);
        bool had_async = tmp.tearing && tmp.tearing_async;
        uint32_t id_tear = tmp.tearing ? wl_proxy_get_id((struct wl_proxy *)tmp.tearing) : 0;
        drain(sv[1], dpy, NULL, id_top, id_vk, id_tear);
        void *dpy_out = NULL;
        tt_wl_unlock();
        void *gl_s = tt_wl_content_surface(&tmp, &dpy_out);
        tt_wl_vulkan_set_opaque(&tmp, gl_s, true);
        tt_wl_lock();
        drain(sv[1], dpy, &wc, id_top, id_vk, id_tear);
        bool pre_ok = had_async && gl_s == s_vk && !tmp.tearing_async && wc.tear_vsync == 1 && wc.vk_opaque_set == 1;
        bool g_pre = gdi_commit(&tmp, &tmp.gdi[0], &small_dmg);
        drain(sv[1], dpy, &wc, id_top, id_vk, id_tear);
        bool pre_gdi = g_pre && !tmp.gdi_deferred && wc.top_attach == 1 && wc.top_commit == 1;
        tmp.gdi[0].busy = 0;
        tt_wl_unlock();
        tt_wl_vulkan_set_presented(&tmp, gl_s, true);
        tt_wl_lock();
        drain(sv[1], dpy, NULL, id_top, id_vk, id_tear);
        bool g_cov = gdi_commit(&tmp, &tmp.gdi[0], &small_dmg);
        drain(sv[1], dpy, &wc, id_top, id_vk, id_tear);
        if (pre_ok && pre_gdi && !g_cov && tmp.gdi_deferred && wc.top_attach == 0 && wc.top_commit == 0)
            bits |= 0x001;

        /* Bit 1 (SJ-WSI-03b): tt_wl_content_set_tearing toggles ASYNC <-> VSYNC and respects wsi_surfaces guard */
        drain(sv[1], dpy, NULL, id_top, id_vk, id_tear);
        tt_wl_unlock();
        tt_wl_content_set_tearing(&tmp, s_vk, true);
        tt_wl_lock();
        id_tear = tmp.tearing ? wl_proxy_get_id((struct wl_proxy *)tmp.tearing) : 0;
        drain(sv[1], dpy, &wc, id_top, id_vk, id_tear);
        bool t_async = tmp.tearing_async && wc.tear_async == 1 && wc.tear_vsync == 0;
        tt_wl_unlock();
        tt_wl_content_set_tearing(&tmp, s_vk, false);
        tt_wl_lock();
        drain(sv[1], dpy, &wc, id_top, id_vk, id_tear);
        bool t_vsync = !tmp.tearing_async && wc.tear_async == 0 && wc.tear_vsync == 1;
        /* WSI guard: when wsi_surfaces > 0, tt_wl_content_set_tearing must NOT touch tearing */
        tmp.wsi_surfaces = 1;
        tt_wl_unlock();
        tt_wl_content_set_tearing(&tmp, s_vk, true);
        tt_wl_lock();
        drain(sv[1], dpy, &wc, id_top, id_vk, id_tear);
        bool t_wsi_guard = !tmp.tearing_async && wc.tear_async == 0;
        tmp.wsi_surfaces = 0;
        if (t_async && t_vsync && t_wsi_guard) bits |= 0x002;

        /* Bit 2 (SJ-WSI-03c): tt_wl_can_egl_vsync tracks fifo, shown_state, minimized, cfg_suspended */
        bool v1 = tt_wl_can_egl_vsync(&tmp);
        tmp.minimized = true; sync_shown_state_locked(&tmp);
        bool v2 = tt_wl_can_egl_vsync(&tmp);
        tmp.minimized = false; tmp.cfg_suspended = true; sync_shown_state_locked(&tmp);
        bool v3 = tt_wl_can_egl_vsync(&tmp);
        tmp.cfg_suspended = false; tmp.configured = false; sync_shown_state_locked(&tmp);
        bool v4 = tt_wl_can_egl_vsync(&tmp);
        tmp.configured = true; sync_shown_state_locked(&tmp);
        wl.pace_avail = 0;
        bool v5 = tt_wl_can_egl_vsync(&tmp);
        wl.pace_avail = TT_PACE_FIFO;
        if (v1 && !v2 && !v3 && !v4 && !v5) bits |= 0x004;

        /* Bit 3 (SJ-WSI-05): tt_wl_shown_state & tt_wl_can_egl_vsync are 100% lock-free while tt_wl_lock() is held */
        struct lf_ctx { struct tt_wl_window *ww; int st; bool can; int done; } lfc = { &tmp, -1, false, 0 };
        pthread_t th = 0;
        auto lf_fn = +[](void *p) -> void * {
            auto *c = (lf_ctx *)p;
            c->st = tt_wl_shown_state(c->ww);
            c->can = tt_wl_can_egl_vsync(c->ww);
            __atomic_store_n(&c->done, 1, __ATOMIC_RELEASE);
            return NULL;
        };
        if (pthread_create(&th, NULL, lf_fn, &lfc) == 0) {
            /* Keep tt_wl_lock() HELD while waiting up to 200 ms for the child thread! If it tried to lock, this would deadlock/timeout. */
            int64_t t0 = mono_ns();
            while (!__atomic_load_n(&lfc.done, __ATOMIC_ACQUIRE) && (mono_ns() - t0) < 200000000LL)
                usleep(100);
            bool done_under_lock = __atomic_load_n(&lfc.done, __ATOMIC_ACQUIRE) == 1;
            tt_wl_unlock();
            pthread_join(th, NULL);
            tt_wl_lock();
            if (done_under_lock && lfc.st == 2 && lfc.can) bits |= 0x008;
        }

        /* Bit 4 (SJ-WSI-07): compute_placement 1:1 native_scaled snapping even when !proc_dpi_aware() */
        tmp.app_w = 1920; tmp.app_h = 1080;
        tmp.surf_w = 1670; tmp.surf_h = 939;
        tmp.attached_surf_w = 1670; tmp.attached_surf_h = 939;
        tmp.scale = 1.15;
        update_vk_viewport(&tmp);
        bool snap_115 = (tmp.vk_x == 0 && tmp.vk_y == 0 && tmp.vk_w == 1670 && tmp.vk_h == 939 && content_covers_parent_opaque(&tmp));
        tmp.app_w = 2560; tmp.app_h = 1440;
        tmp.surf_w = 1766; tmp.surf_h = 993;
        tmp.scale = 1.45;
        update_vk_viewport(&tmp);
        bool snap_145 = (tmp.vk_x == 0 && tmp.vk_y == 0 && tmp.vk_w == 1766 && tmp.vk_h == 993);
        /* Non-native 4:3 letterbox still preserves aspect ratio */
        tmp.app_w = 1024; tmp.app_h = 768;
        tmp.surf_w = 1280; tmp.surf_h = 720;
        tmp.scale = 1.5;
        update_vk_viewport(&tmp);
        bool lb_ok = (tmp.vk_x == 160 && tmp.vk_y == 0 && tmp.vk_w == 960 && tmp.vk_h == 720);
        if (snap_115 && snap_145 && lb_ok) bits |= 0x010;

        /* Bit 7 (H71-WSI-01): DPI-unaware fullscreen runs resize_for_scale on fscale_preferred + dpi_cb_after
         * AND on output_scale_changed_locked (surf_enter) without resizing non-fullscreen windows. */
        {
            bool sv_gdi_def = tmp.gdi_deferred;
            struct wl_buffer *sv_att = tmp.attached_buf;
            tmp.viewport = wp_viewporter_get_viewport(vp_mgr, s_top);
            tmp.cfg_fullscreen = true;
            tmp.app_w = 1920; tmp.app_h = 1080;
            tmp.surf_w = 1670; tmp.surf_h = 939;
            tmp.attached_surf_w = 1670; tmp.attached_surf_h = 939;
            tmp.scale = 1.0; tmp.scale120 = 120;
            update_vk_viewport(&tmp);
            bool pre_bar = (tmp.vk_w == 1669 && tmp.vk_h == 939 && !content_covers_parent_opaque(&tmp));
            test_fscale_preferred(&tmp, 138);
            tt_wl_unlock();
            dpi_cb_after();
            tt_wl_lock();
            bool post_fscale = (tmp.vk_x == 0 && tmp.vk_y == 0 && tmp.vk_w == 1670 && tmp.vk_h == 939 &&
                                content_covers_parent_opaque(&tmp));

            /* Output move (surf_enter -> output_scale_changed_locked) onto 145% monitor */
            tt_monitor m_b = {};
            m_b.id = 99;
            m_b.output = (struct wl_output *)(uintptr_t)0xBEEFu;
            m_b.scale = 1.45;
            m_b.scale120 = 174;
            bool post_enter = false;
            if (tt::try_vec_grow(wl.monitors, wl.monitors.size() + 1)) {
                wl.monitors.push_back(&m_b);
                wl.nmonitors = (int)wl.monitors.size();
                tmp.out_last = (struct wl_output *)(uintptr_t)0xAAAAu;
                test_fscale_preferred(&tmp, 120);
                tt_wl_unlock();
                dpi_cb_after();
                tt_wl_lock();
                tmp.app_w = 2560; tmp.app_h = 1440;
                tmp.surf_w = 1766; tmp.surf_h = 993;
                tmp.attached_surf_w = 1766; tmp.attached_surf_h = 993;
                update_vk_viewport(&tmp);
                bool enter_pre = (tmp.vk_w == 1765 && tmp.vk_h == 993 && !content_covers_parent_opaque(&tmp));
                surface_listener.enter(&tmp, tmp.surface, (struct wl_output *)m_b.output);
                post_enter = enter_pre && tmp.vk_x == 0 && tmp.vk_y == 0 && tmp.vk_w == 1766 && tmp.vk_h == 993 &&
                             content_covers_parent_opaque(&tmp);
                wl.monitors.pop_back();
                wl.nmonitors = (int)wl.monitors.size();
                tmp.out_last = NULL;
                tmp.nouts = 0;
            }

            /* DPI-unaware non-fullscreen must NOT resize surf_w on preferred_scale */
            tmp.cfg_fullscreen = false;
            tmp.app_w = 800; tmp.app_h = 600;
            tmp.surf_w = 800; tmp.surf_h = 600;
            tmp.scale = 1.0; tmp.scale120 = 120;
            test_fscale_preferred(&tmp, 180);
            tt_wl_unlock();
            dpi_cb_after();
            tt_wl_lock();
            bool win_unchanged = (tmp.surf_w == 800 && tmp.surf_h == 600);
            tmp.scale = 1.0; tmp.scale120 = 0;
            if (tmp.viewport) { wp_viewport_destroy(tmp.viewport); tmp.viewport = NULL; }
            tmp.gdi[0].busy = 0;
            tmp.gdi_deferred = sv_gdi_def;
            tmp.attached_buf = sv_att;
            if (pre_bar && post_fscale && post_enter && win_unchanged) bits |= 0x080;
        }

        /* Bit 8 (H72-WSI-06): custom cursor scaling falls back to output_scale_locked() without
         * wp_fractional_scale_v1 and updates on surf_enter/surf_leave via cursor_scale_changed(). */
        if (!saved_ok) {
            struct wl_seat *seat = (struct wl_seat *)wl_registry_bind(reg, 6, &wl_seat_interface, 1);
            struct wl_pointer *ptr = seat ? wl_seat_get_pointer(seat) : NULL;
            if (ptr) {
                uint32_t id_ptr = wl_proxy_get_id((struct wl_proxy *)ptr);
                struct wl_pointer *sv_ptr = wl.pointer;
                struct tt_wl_window *sv_pf = wl.pointer_focus;
                uint32_t sv_pser = wl.pointer_serial;
                int sv_idc = wl.cursor_idc;
                tt_monitor m_2x = {}, m_1x = {};
                m_2x.id = 97; m_2x.output = (struct wl_output *)(uintptr_t)0xC001u; m_2x.scale = 2.0;
                m_1x.id = 98; m_1x.output = (struct wl_output *)(uintptr_t)0xC002u; m_1x.scale = 1.0;
                if (tt::try_vec_grow(wl.monitors, wl.monitors.size() + 2u)) {
                    wl.monitors.push_back(&m_2x);
                    wl.monitors.push_back(&m_1x);
                    wl.nmonitors = (int)wl.monitors.size();
                    tmp.scale = 0.0; tmp.scale120 = 0;
                    tmp.out_last = (struct wl_output *)m_2x.output;
                    tmp.outs[0] = (struct wl_output *)m_2x.output;
                    tmp.nouts = 1;
                    wl.pointer = ptr;
                    wl.pointer_focus = &tmp;
                    wl.pointer_serial = 77;
                    drain(sv[1], dpy, NULL, id_top, id_vk, 0, id_ptr);
                    uint32_t cpx[32 * 32];
                    memset(cpx, 0xFF, sizeof cpx);
                    extern void tt_wl_set_cursor_image(const uint32_t *premul, int w, int h, int hx, int hy);
                    tt_wl_unlock();
                    tt_wl_set_cursor_image(cpx, 32, 32, 8, 8);
                    tt_wl_lock();
                    drain(sv[1], dpy, &wc, id_top, id_vk, 0, id_ptr);
                    bool s2 = wc.cur_sets >= 1 && wc.cur_hx == 4 && wc.cur_hy == 4;
                    surface_listener.enter(&tmp, tmp.surface, (struct wl_output *)m_1x.output);
                    drain(sv[1], dpy, &wc, id_top, id_vk, 0, id_ptr);
                    bool s1 = wc.cur_sets >= 1 && wc.cur_hx == 8 && wc.cur_hy == 8;
                    surface_listener.leave(&tmp, tmp.surface, (struct wl_output *)m_1x.output);
                    drain(sv[1], dpy, &wc, id_top, id_vk, 0, id_ptr);
                    bool s2_back = wc.cur_sets >= 1 && wc.cur_hx == 4 && wc.cur_hy == 4;
                    if (s2 && s1 && s2_back) bits |= 0x100;
                    clear_cursor_cache();
                    wl.monitors.pop_back();
                    wl.monitors.pop_back();
                    wl.nmonitors = (int)wl.monitors.size();
                    tmp.out_last = NULL;
                    tmp.nouts = 0;
                    tmp.scale = 1.0;
                }
                wl.pointer = sv_ptr;
                wl.pointer_focus = sv_pf;
                wl.pointer_serial = sv_pser;
                wl.cursor_idc = sv_idc;
                wl_pointer_destroy(ptr);
            }
            if (seat) wl_seat_destroy(seat);
        }

        /* Bit 5 (SJ-WSI-02 detach): detaching GL content surface resets opaque/presented and flushes deferred GDI */
        tmp.app_w = tmp.surf_w = tmp.attached_surf_w = tmp.vk_w = 1920;
        tmp.app_h = tmp.surf_h = tmp.attached_surf_h = tmp.vk_h = 1080;
        tmp.vk_x = tmp.vk_y = 0; tmp.scale = 1.0;
        drain(sv[1], dpy, NULL, id_top, id_vk, id_tear);
        tt_wl_unlock();
        void *det = tt_wl_detach_content_surface(&tmp, s_vk);
        tt_wl_lock();
        drain(sv[1], dpy, &wc, id_top, id_vk, id_tear);
        if (det == s_vk && tmp.vk_opaque_state == -1 && !tmp.vk_presented && !tmp.gdi_deferred &&
            wc.top_attach == 1 && wc.top_commit == 1)
            bits |= 0x020;
        tmp.gdi[0].busy = 0;
        vk_sub = NULL; /* destroyed by detach */

        /* Bit 6 (SJ-WSI-09): tt_wl_present_buffer sets opaque region + vk_opaque_state=1 -> suppresses parent GDI;
         * second opaque frame sends 0 redundant set_opaque_region; alpha frame clears opaque + flushes deferred GDI */
        struct wl_surface *s_vk2 = wl_compositor_create_surface(comp);
        struct wl_subsurface *vk_sub2 = s_vk2 ? wl_subcompositor_get_subsurface(subc, s_vk2, s_top) : NULL;
        int mfd = memfd_create("sj-wsi-rem", MFD_CLOEXEC);
        if (s_vk2 && vk_sub2 && mfd >= 0 && tt_fd_fill(mfd, 4096)) {
            tmp.vk_surface = s_vk2;
            tmp.vk_sub = vk_sub2;
            tmp.vk_opaque_state = -1;
            tmp.vk_presented = false;
            tmp.local_presenters = 0;
            tmp.remote_content = false;
            tmp.remote_opaque = false;
            tmp.gdi_deferred = false;
            uint32_t id_vk2 = wl_proxy_get_id((struct wl_proxy *)s_vk2);
            auto noop_rel = +[](void *) {};
            tt_wl_unlock();
            struct wl_buffer *b_op = tt_wl_shm_create(mfd, 16, 16, 64, WL_SHM_FORMAT_XRGB8888, noop_rel, NULL);
            struct wl_buffer *b_al = tt_wl_shm_create(mfd, 16, 16, 64, WL_SHM_FORMAT_ARGB8888, noop_rel, NULL);
            tt_wl_lock();
            if (b_op && b_al) {
                tmp.win = win_in;
                struct tt_wl_window *sv_wl = __atomic_exchange_n(&win_in->wl, &tmp, __ATOMIC_ACQ_REL);
                drain(sv[1], dpy, NULL, id_top, id_vk2, 0);
                tt_wl_unlock();
                bool p1 = tt_wl_present_buffer(win_in, b_op, 16, 16, NULL, NULL, NULL);
                tt_wl_lock();
                drain(sv[1], dpy, &wc, id_top, id_vk2, 0);
                bool op1 = p1 && tmp.remote_content && tmp.remote_opaque && tmp.vk_opaque_state == 1 && wc.vk_opaque_set == 1;
                bool g_rem = gdi_commit(&tmp, &tmp.gdi[0], &small_dmg);
                drain(sv[1], dpy, &wc, id_top, id_vk2, 0);
                bool rem_sup = !g_rem && tmp.gdi_deferred && wc.top_attach == 0 && wc.top_commit == 0;
                /* second opaque frame: no redundant set_opaque_region */
                tt_wl_unlock();
                bool p2 = tt_wl_present_buffer(win_in, b_op, 16, 16, NULL, NULL, NULL);
                tt_wl_lock();
                drain(sv[1], dpy, &wc, id_top, id_vk2, 0);
                bool op2 = p2 && wc.vk_opaque_set == 0 && wc.vk_opaque_null == 0;
                /* alpha frame: clears opaque + flushes deferred GDI */
                tt_wl_unlock();
                bool p3 = tt_wl_present_buffer(win_in, b_al, 16, 16, NULL, NULL, NULL);
                tt_wl_lock();
                drain(sv[1], dpy, &wc, id_top, id_vk2, 0);
                bool al_ok = p3 && !tmp.remote_opaque && tmp.vk_opaque_state == 0 && !tmp.gdi_deferred &&
                             wc.vk_opaque_null == 1 && wc.top_attach == 1 && wc.top_commit == 1;
                tmp.gdi[0].busy = 0;
                __atomic_store_n(&win_in->wl, sv_wl, __ATOMIC_RELEASE);
                tmp.win = &dummy_win;
                if (op1 && rem_sup && op2 && al_ok) bits |= 0x040;
            }
            if (b_op) { tt_wl_unlock(); tt_wl_buffer_destroy(b_op); tt_wl_lock(); }
            if (b_al) { tt_wl_unlock(); tt_wl_buffer_destroy(b_al); tt_wl_lock(); }
        }
        if (mfd >= 0) close(mfd);
        if (tmp.tearing) { wp_tearing_control_v1_destroy(tmp.tearing); tmp.tearing = NULL; }
        if (tmp.vk_viewport) { wp_viewport_destroy(tmp.vk_viewport); tmp.vk_viewport = NULL; }
        if (vk_sub2) wl_subsurface_destroy(vk_sub2);
        if (s_vk2) wl_surface_destroy(s_vk2);
        if (tmp.bg) { tmp.bg->busy = 0; buf_retire(tmp.bg); tmp.bg = NULL; b_bg = NULL; }

        wl.ok = saved_ok;
        wl.display = saved_dpy; wl.cb_display = saved_cb_dpy; wl.cb_queue = saved_cb_q;
        wl.compositor = saved_comp; wl.subcompositor = saved_subc; wl.viewporter = saved_vp;
        wl.shm = saved_shm; wl.tearing_mgr = saved_tmgr; wl.allow_tearing = saved_allow_tear;
        wl.pace_avail = saved_pace_avail;
        tt_wl_unlock();
    }

    if (vk_sub) wl_subsurface_destroy(vk_sub);
    if (s_vk) wl_surface_destroy(s_vk);
    if (s_top) wl_surface_destroy(s_top);
    if (b_gdi) wl_buffer_destroy(b_gdi);
    if (b_bg) wl_buffer_destroy(b_bg);
    if (tmgr) wp_tearing_control_manager_v1_destroy(tmgr);
    if (shm) wl_shm_destroy(shm);
    if (vp_mgr) wp_viewporter_destroy(vp_mgr);
    if (subc) wl_subcompositor_destroy(subc);
    if (comp) wl_compositor_destroy(comp);
    if (reg) wl_registry_destroy(reg);
    drain(sv[1], dpy, NULL, 0, 0, 0);
    wl_display_disconnect(dpy);
    close(sv[1]);
    return bits;
}


