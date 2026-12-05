/*
 * user32: resources (strings, accelerators) and smaller pieces. Menus are in menu.cpp, the clipboard
 * in clipboard.cpp.
 */
#include "user.h"
#include "kbdlayout.h"
#include <wctype.h>
#include <string>
#include <vector>

#ifndef IS_INTRESOURCE
#define IS_INTRESOURCE(p) (((ULONG_PTR)(p) >> 16) == 0)
#endif
#define WM_KEYDOWN_ 0x0100
#define WM_CHAR_ 0x0102
#define WM_SYSKEYDOWN_ 0x0104
#define WM_SYSCHAR_ 0x0106
#define WM_COMMAND_ 0x0111
#define WM_SYSCOMMAND_ 0x0112

template <class F> static F k32(const char *n) { return (F)tt_builtin_lookup("kernel32", n); }
template <class F> static F u32(const char *n) { return (F)tt_builtin_lookup("user32", n); }

/* ------------------------------------------------------------------ resources */

#define RT_MENU_ ((LPCWSTR)(ULONG_PTR)4)
#define RT_STRING_ ((LPCWSTR)(ULONG_PTR)6)
#define RT_ACCELERATOR_ ((LPCWSTR)(ULONG_PTR)9)
static const void *resource(HINSTANCE inst, LPCWSTR name, LPCWSTR type, DWORD *size)
{
    HANDLE r = k32<HANDLE (WINAPI *)(HMODULE, LPCWSTR, LPCWSTR)>("FindResourceW")((HMODULE)inst, name, type);
    if (!r) return nullptr;
    HANDLE g = k32<HANDLE (WINAPI *)(HMODULE, HANDLE)>("LoadResource")((HMODULE)inst, r);
    if (size) *size = k32<DWORD (WINAPI *)(HMODULE, HANDLE)>("SizeofResource")((HMODULE)inst, r);
    return g ? k32<void *(WINAPI *)(HANDLE)>("LockResource")(g) : nullptr;
}
/* a string table bundle holds 16 counted strings; string id n is entry n % 16 of bundle n / 16 + 1 */
static const WCHAR *find_string(HINSTANCE inst, UINT id, int *len)
{
    const WORD *p = (const WORD *)resource(inst, (LPCWSTR)(ULONG_PTR)((id >> 4) + 1), RT_STRING_, nullptr);
    if (!p) return nullptr;
    for (UINT i = 0; i < (id & 15); i++) p += 1 + *p;
    *len = *p;
    return (const WCHAR *)(p + 1);
}
static WINAPI int tt_LoadStringW(HINSTANCE inst, UINT id, LPWSTR buf, int n)
{
    int len = 0;
    const WCHAR *s = find_string(inst, id, &len);
    if (!buf) return 0;
    if (n == 0) { *(const WCHAR **)buf = s; return s ? len : 0; }   /* a read-only pointer into the resource */
    if (!s || !len) { buf[0] = 0; tt_set_last_error(1814 /* ERROR_RESOURCE_NAME_NOT_FOUND */); return 0; }
    if (len > n - 1) len = n - 1;
    memcpy(buf, s, (size_t)len * 2);
    buf[len] = 0;
    return len;
}
static WINAPI int tt_LoadStringA(HINSTANCE inst, UINT id, LPSTR buf, int n)
{
    int len = 0;
    const WCHAR *s = find_string(inst, id, &len);
    if (!buf || n <= 0) return 0;
    if (!s || !len) { buf[0] = 0; return 0; }
    std::u16string w((const char16_t *)s, (size_t)len);
    int r = tt_utf16_to_acp((const WCHAR *)w.c_str(), -1, buf, n);
    if (r <= 0) { buf[n - 1] = 0; return (int)strlen(buf); }
    return (int)strlen(buf);
}

/* ------------------------------------------------------------------ accelerators */

namespace {
typedef struct { BYTE fVirt; WORD key; WORD cmd; } ACCEL_;
struct accel_table { uint32_t magic = 0x41434345; std::vector<ACCEL_> e; };
pthread_mutex_t accel_lock = PTHREAD_MUTEX_INITIALIZER;
std::vector<accel_table *> accels;
accel_table *get_accel(HANDLE h) { tt::ScopedLock l(accel_lock); for (accel_table *a : accels) if ((HANDLE)a == h) return a; return nullptr; }
HANDLE new_accel(std::vector<ACCEL_> e) { accel_table *a = new accel_table(); a->e = std::move(e); tt::ScopedLock l(accel_lock); accels.push_back(a); return (HANDLE)a; }
}
static WINAPI HANDLE tt_LoadAcceleratorsW(HINSTANCE inst, LPCWSTR name)
{
    DWORD size = 0;
    const BYTE *p = (const BYTE *)resource(inst, name, RT_ACCELERATOR_, &size);
    if (!p) { tt_set_last_error(1814); return nullptr; }
    std::vector<ACCEL_> e;
    for (DWORD off = 0; off + 8 <= size; off += 8) {   /* { WORD fFlags, wAnsi, wId, pad } */
        WORD f, key, id; memcpy(&f, p + off, 2); memcpy(&key, p + off + 2, 2); memcpy(&id, p + off + 4, 2);
        e.push_back({ (BYTE)(f & 0x7F), key, id });
        if (f & 0x80) break;
    }
    return new_accel(e);
}
static WINAPI HANDLE tt_LoadAcceleratorsA(HINSTANCE inst, LPCSTR name)
{
    if (IS_INTRESOURCE(name)) return tt_LoadAcceleratorsW(inst, (LPCWSTR)name);
    tt::A16 w(name); return tt_LoadAcceleratorsW(inst, w.c_str());
}
static WINAPI HANDLE tt_CreateAcceleratorTableW(const ACCEL_ *a, int n)
{
    if (!a || n <= 0) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    return new_accel(std::vector<ACCEL_>(a, a + n));
}
static WINAPI BOOL tt_DestroyAcceleratorTable(HANDLE h)
{
    tt::ScopedLock l(accel_lock);
    for (size_t k = 0; k < accels.size(); k++) if ((HANDLE)accels[k] == h) { delete accels[k]; accels.erase(accels.begin() + (long)k); return TRUE; }
    return FALSE;
}
static WINAPI int tt_CopyAcceleratorTableW(HANDLE h, ACCEL_ *out, int n)
{
    accel_table *a = get_accel(h);
    if (!a) return 0;
    if (!out) return (int)a->e.size();
    int c = n < (int)a->e.size() ? n : (int)a->e.size();
    for (int i = 0; i < c; i++) out[i] = a->e[i];
    return c;
}
static WINAPI int tt_TranslateAcceleratorW(HWND h, HANDLE ha, MSG *m)
{
    accel_table *a = get_accel(ha);
    if (!a || !m || !h) return 0;
    bool key = m->message == WM_KEYDOWN_ || m->message == WM_SYSKEYDOWN_;
    bool chr = m->message == WM_CHAR_ || m->message == WM_SYSCHAR_;
    if (!key && !chr) return 0;
    typedef SHORT (WINAPI *gks_t)(int);
    static gks_t gks = u32<gks_t>("GetKeyState");
    BYTE mods = (BYTE)(((gks(0x10) & 0x8000) ? 0x04 : 0) | ((gks(0x11) & 0x8000) ? 0x08 : 0) | ((gks(0x12) & 0x8000) ? 0x10 : 0));   /* FSHIFT FCONTROL FALT */
    for (const ACCEL_ &e : a->e) {
        bool virt = e.fVirt & 0x01;   /* FVIRTKEY */
        if (virt && key && e.key == (WORD)m->wParam && (e.fVirt & 0x1C) == mods) {}
        else if (!virt && chr && e.key == (WORD)m->wParam && (!(e.fVirt & 0x10) || (mods & 0x10))) {}
        else continue;
        typedef LRESULT (WINAPI *sm_t)(HWND, UINT, WPARAM, LPARAM);
        static sm_t sm = u32<sm_t>("SendMessageW");
        sm(h, m->message == WM_SYSKEYDOWN_ || m->message == WM_SYSCHAR_ ? WM_SYSCOMMAND_ : WM_COMMAND_, (WPARAM)((DWORD)e.cmd | (1u << 16)), 0);
        return 1;
    }
    return 0;
}

/* ------------------------------------------------------------------ smaller pieces */

/* the active layout's KLID ("00000407" for German), from the xkb keymap */
static WINAPI BOOL tt_GetKeyboardLayoutNameW(LPWSTR buf) { if (!buf) { tt_set_last_error(ERROR_NOACCESS); return FALSE; } return tt_kbd_name(NULL, buf); }
static WINAPI BOOL tt_GetKeyboardLayoutNameA(LPSTR buf)
{
    if (!buf) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    WCHAR w[9]; tt_kbd_name(NULL, w);
    for (int i = 0; i < 9; i++) buf[i] = (char)w[i];
    return TRUE;
}
/* ------------------------------------------------------------------ layered windows, window regions */
/* A layered window (WS_EX_LAYERED) is either set up by SetLayeredWindowAttributes (constant alpha and/or a
 * colour key over what the program paints) or by UpdateLayeredWindow (the program hands over the whole
 * picture, with per-pixel alpha); one excludes the other until WS_EX_LAYERED is cleared (Wine's tests,
 * run on Windows). A window region (SetWindowRgn) clips what shows and where the pointer hits. On the
 * surface: wp_alpha_modifier_v1 for the constant alpha when the compositor offers it, else premultiplied
 * ARGB buffers; key and region make the pixels transparent; the region is the input region too.
 * (Bug: SetLayeredWindowAttributes and SetWindowRgn were stubs that returned success, GetLayeredWindowAttributes
 * made up 255.) */
#define WS_EX_LAYERED_ 0x80000u
#define LWA_COLORKEY_ 1
#define LWA_ALPHA_ 2
#define ULW_COLORKEY_ 1
#define ULW_ALPHA_ 2
#define ULW_OPAQUE_ 4
#define ULW_EX_NORESIZE_ 8
static void redraw_all(HWND h)
{
    typedef BOOL (WINAPI *rw_t)(HWND, const RECT *, HANDLE, UINT);
    u32<rw_t>("RedrawWindow")(h, nullptr, nullptr, 0x1 | 0x4 | 0x80 | 0x400 /* INVALIDATE | ERASE | ALLCHILDREN | FRAME */);
}
/* the window region in the surface buffer's pixels (the surface starts at the client-side frame inset) */
extern pthread_mutex_t tt_wrgn_lock;   /* user32.cpp: w->wrgn is read by other threads' hit tests */
static bool region_in_buffer(tt_window *w, pixman_region32_t *out)
{
    if (!w->wrgn) return false;
    RECT sr; tt_window_surface_rect(w, &sr);
    LONG ox, oy; tt_window_client_origin(w, &ox, &oy);
    ox -= w->client.left; oy -= w->client.top;   /* the window's origin on the screen */
    pixman_region32_init(out);
    pthread_mutex_lock(&tt_wrgn_lock);
    bool has = w->wrgn && pixman_region32_copy(out, w->wrgn);
    pthread_mutex_unlock(&tt_wrgn_lock);
    if (!has) { pixman_region32_fini(out); return false; }
    pixman_region32_translate(out, (int)(ox - sr.left), (int)(oy - sr.top));
    return true;
}
void tt_layered_compose(tt_window *w)
{
    if (!w || !w->wl) return;
    int a = 255; uint32_t key = ~0u; bool pa = false;
    if (w->exstyle & WS_EX_LAYERED_) {
        if (w->lw_state == 1) {
            if (w->lw_flags & LWA_ALPHA_) a = w->lw_alpha;
            if (w->lw_flags & LWA_COLORKEY_) key = w->lw_key & 0xFFFFFF;
        } else if (w->lw_state == 2) {
            if (w->ulw_flags & ULW_ALPHA_) { a = w->ulw_alpha; pa = w->ulw_pixel_alpha; }
            if (w->ulw_flags & ULW_COLORKEY_) key = w->ulw_key & 0xFFFFFF;
        }
    }
    pixman_region32_t clip;
    bool has = region_in_buffer(w, &clip);
    tt_wl_set_compose(w->wl, a, key, has ? &clip : nullptr, pa);
    if (has) pixman_region32_fini(&clip);
}
void tt_layered_exstyle(tt_window *w, DWORD old_ex)
{
    if (!((old_ex ^ w->exstyle) & WS_EX_LAYERED_)) return;
    if (!(w->exstyle & WS_EX_LAYERED_)) { w->lw_state = 0; w->lw_alpha = 0; w->lw_flags = 0; w->lw_key = 0; }   /* the attributes start over */
    tt_layered_compose(w);
}
static WINAPI BOOL tt_SetLayeredWindowAttributes(HWND h, DWORD key, BYTE alpha, DWORD flags)
{
    tt_window *w = tt_window_get(h);
    if (!w) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    if (!(w->exstyle & WS_EX_LAYERED_)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    /* only the constant alpha changes (a fade): the compositor applies it, nothing is repainted (review 99
     * L3: every call repainted the whole window, a fade animation each frame) */
    bool alpha_only = w->lw_state == 1 && (flags & (LWA_ALPHA_ | LWA_COLORKEY_)) == w->lw_flags && (!(flags & LWA_COLORKEY_) || key == w->lw_key);
    /* only what the flags name changes; both start at 0 (Windows since Vista) */
    if (flags & LWA_ALPHA_) w->lw_alpha = alpha;
    if (flags & LWA_COLORKEY_) w->lw_key = key;
    w->lw_flags = (uint8_t)(flags & (LWA_ALPHA_ | LWA_COLORKEY_));
    w->lw_state = 1;
    tt_layered_compose(w);
    if (alpha_only && w->wl && tt_wl_commit_alpha(w->wl)) return TRUE;
    redraw_all(h);
    return TRUE;
}
static WINAPI BOOL tt_GetLayeredWindowAttributes(HWND h, DWORD *key, BYTE *alpha, DWORD *flags)
{
    tt_window *w = tt_window_get(h);
    if (!w) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    /* not layered, not set up, or set up by UpdateLayeredWindow: nothing to tell */
    if (!(w->exstyle & WS_EX_LAYERED_) || w->lw_state != 1) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (key) *key = w->lw_key;
    if (alpha) *alpha = w->lw_alpha;
    if (flags) *flags = w->lw_flags;
    return TRUE;
}
/* UpdateLayeredWindow(Indirect): move/resize as asked, then the source bitmap becomes the window's content
 * (GTK 3 paints every window this way): ULW_ALPHA with AC_SRC_ALPHA premultiplied per-pixel alpha times the
 * constant alpha, ULW_COLORKEY a transparent colour, ULW_OPAQUE neither; dirty: only that part of the source */
static BOOL update_layered(HWND h, POINT *pt, SIZE *sz, HDC src, POINT *spt, DWORD key, const BYTE *bf, DWORD flags, const RECT *dirty, bool indirect)
{
    tt_window *w = tt_window_get(h);
    if (!w) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    if (!(w->exstyle & WS_EX_LAYERED_) || w->lw_state == 1 || (flags & ~(DWORD)(ULW_COLORKEY_ | ULW_ALPHA_ | ULW_OPAQUE_ | ULW_EX_NORESIZE_)) ||
        ((flags & ULW_EX_NORESIZE_) && !indirect)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    int cur_w = (int)(w->rect.right - w->rect.left), cur_h = (int)(w->rect.bottom - w->rect.top);
    if ((flags & ULW_EX_NORESIZE_) && sz && (sz->cx != cur_w || sz->cy != cur_h)) { tt_set_last_error(1462 /* ERROR_INCORRECT_SIZE */); return FALSE; }
    typedef BOOL (WINAPI *swp_t)(HWND, HWND, int, int, int, int, UINT);
    typedef HDC (WINAPI *gdc_t)(HWND);
    typedef int (WINAPI *rdc_t)(HWND, HDC);
    typedef BOOL (WINAPI *blt_t)(HDC, int, int, int, int, HDC, int, int, DWORD);
    bool resize = sz && !(flags & ULW_EX_NORESIZE_);
    if (pt || resize) {
        UINT f = 0x0004 /* SWP_NOZORDER */ | 0x0010 /* SWP_NOACTIVATE */ | (pt ? 0 : 0x0002 /* SWP_NOMOVE */) | (resize ? 0 : 0x0001 /* SWP_NOSIZE */);
        u32<swp_t>("SetWindowPos")(h, NULL, pt ? pt->x : 0, pt ? pt->y : 0, resize ? sz->cx : 0, resize ? sz->cy : 0, f);
    }
    w->lw_state = 2;
    w->ulw_flags = (uint8_t)(flags & (ULW_COLORKEY_ | ULW_ALPHA_ | ULW_OPAQUE_));
    w->ulw_key = key;
    w->ulw_alpha = (flags & ULW_ALPHA_) && bf ? bf[2] : 255;               /* BLENDFUNCTION.SourceConstantAlpha */
    w->ulw_pixel_alpha = (flags & ULW_ALPHA_) && bf && (bf[3] & 1);       /* AlphaFormat AC_SRC_ALPHA */
    tt_layered_compose(w);
    if (!src) return TRUE;   /* only moved */
    int cx = sz ? sz->cx : cur_w, cy = sz ? sz->cy : cur_h;
    RECT d = { 0, 0, cx, cy };
    if (dirty) { d.left = std::max(0L, (long)dirty->left); d.top = std::max(0L, (long)dirty->top); d.right = std::min((long)cx, (long)dirty->right); d.bottom = std::min((long)cy, (long)dirty->bottom); }
    if (d.right <= d.left || d.bottom <= d.top) return TRUE;
    w->ulw_drawing = true;   /* the only drawing that shows (gdi.cpp place_window_dc) */
    HDC wdc = u32<gdc_t>("GetWindowDC")(h);
    w->ulw_drawing = false;
    if (!wdc) return FALSE;
    BOOL r = ((blt_t)tt_builtin_lookup("gdi32", "BitBlt"))(wdc, d.left, d.top, d.right - d.left, d.bottom - d.top, src,
                                                          (spt ? spt->x : 0) + d.left, (spt ? spt->y : 0) + d.top, 0x00CC0020 /* SRCCOPY */);
    u32<rdc_t>("ReleaseDC")(h, wdc);   /* presents */
    return r;
}
static WINAPI BOOL tt_UpdateLayeredWindow(HWND h, HDC dst, POINT *pt, SIZE *sz, HDC src, POINT *spt, DWORD key, void *blend, DWORD flags)
{
    (void)dst;
    return update_layered(h, pt, sz, src, spt, key, (const BYTE *)blend, flags, nullptr, false);
}
static WINAPI BOOL tt_UpdateLayeredWindowIndirect(HWND h, const void *info)
{
    struct ulwi { DWORD cb; HDC dst; POINT *pt; SIZE *sz; HDC src; POINT *spt; DWORD key; void *blend; DWORD flags; RECT *dirty; };
    const ulwi *u = (const ulwi *)info;
    if (!u || u->cb != sizeof(ulwi)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return update_layered(h, u->pt, u->sz, u->src, u->spt, u->key, (const BYTE *)u->blend, u->flags, u->dirty, true);
}
/* SetWindowRgn: the window takes the region over (it is deleted), NULL removes it */
static WINAPI int tt_SetWindowRgn(HWND h, HANDLE rgn, BOOL redraw)
{
    tt_window *w = tt_window_get(h);
    if (!w) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return 0; }
    pixman_region32_t *r = nullptr;
    if (rgn) {
        r = (pixman_region32_t *)malloc(sizeof *r);
        if (!r) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
        pixman_region32_init(r);
        if (!tt_gdi_region_get(rgn, r)) { pixman_region32_fini(r); free(r); tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
        ((BOOL (WINAPI *)(HANDLE))tt_builtin_lookup("gdi32", "DeleteObject"))(rgn);
    }
    pthread_mutex_lock(&tt_wrgn_lock);   /* another thread's hit test may be reading the old one */
    pixman_region32_t *old = w->wrgn;
    w->wrgn = r;
    pthread_mutex_unlock(&tt_wrgn_lock);
    if (old) { pixman_region32_fini(old); free(old); }
    tt_layered_compose(w);
    if (w->wl) {
        pixman_region32_t in;
        bool has = region_in_buffer(w, &in);
        tt_wl_set_input_region(w->wl, has ? &in : nullptr);
        if (has) pixman_region32_fini(&in);
    }
    if (redraw) redraw_all(h);
    return 1;
}
static int region_kind(const pixman_region32_t *r)
{
    int n = pixman_region32_n_rects((pixman_region32_t *)r);
    return n == 0 ? 1 /* NULLREGION */ : n == 1 ? 2 /* SIMPLEREGION */ : 3 /* COMPLEXREGION */;
}
static WINAPI int tt_GetWindowRgn(HWND h, HANDLE rgn)
{
    tt_window *w = tt_window_get(h);
    if (!w) return 0;
    pthread_mutex_lock(&tt_wrgn_lock);
    int k = !w->wrgn ? 0 /* ERROR: no window region */ : tt_gdi_region_set(rgn, w->wrgn) ? region_kind(w->wrgn) : 0;
    pthread_mutex_unlock(&tt_wrgn_lock);
    return k;
}
static WINAPI int tt_GetWindowRgnBox(HWND h, RECT *r)
{
    tt_window *w = tt_window_get(h);
    if (!w || !r) return 0;
    pthread_mutex_lock(&tt_wrgn_lock);
    int k = 0;
    if (w->wrgn) { pixman_box32_t *e = pixman_region32_extents(w->wrgn); *r = { e->x1, e->y1, e->x2, e->y2 }; k = region_kind(w->wrgn); }
    pthread_mutex_unlock(&tt_wrgn_lock);
    return k;
}
/* Pointer, touch and gesture input. Titania delivers the mouse as window messages and maps no touch screen or pen
 * yet (wl_touch and tablet-v2 are not read), so no pointer device, pointer id, WM_TOUCH input handle or gesture
 * handle ever exists: every query of one fails as Windows does for an unknown one (ERROR_INVALID_PARAMETER for
 * pointer ids and devices, ERROR_INVALID_HANDLE for HTOUCHINPUT/HGESTUREINFO). RegisterTouchWindow's registration
 * is real (IsTouchWindow reads it back), as Windows keeps it without a digitizer too. */
static BOOL no_pointer() { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
static BOOL no_touch_handle() { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
static WINAPI BOOL tt_GetPointerDevices(UINT32 *count, void *devs) { (void)devs; if (!count) return no_pointer(); *count = 0; return TRUE; }
static WINAPI BOOL tt_GetPointerDevice(HANDLE, void *) { return no_pointer(); }
static WINAPI BOOL tt_GetPointerDeviceProperties(HANDLE, UINT32 *, void *) { return no_pointer(); }
static WINAPI BOOL tt_GetPointerDeviceRects(HANDLE, RECT *, RECT *) { return no_pointer(); }
/* pointer id 1 is always the mouse on Windows, so GetPointerType(1) succeeds even with no pointer message in flight */
static WINAPI BOOL tt_GetPointerType(UINT32 id, int *type)
{
    if (id != 1 || !type) return no_pointer();
    *type = 4; /* PT_MOUSE */
    return TRUE;
}
static WINAPI BOOL tt_GetPointerInfo(UINT32, void *) { return no_pointer(); }
static WINAPI BOOL tt_GetPointerTouchInfo(UINT32, void *) { return no_pointer(); }
static WINAPI BOOL tt_GetPointerPenInfo(UINT32, void *) { return no_pointer(); }
static WINAPI BOOL tt_GetPointerInfoHistory(UINT32, UINT32 *, void *) { return no_pointer(); }
static WINAPI BOOL tt_GetPointerTouchInfoHistory(UINT32, UINT32 *, void *) { return no_pointer(); }
static WINAPI BOOL tt_GetPointerPenInfoHistory(UINT32, UINT32 *, void *) { return no_pointer(); }
static WINAPI BOOL tt_GetPointerFrameInfo(UINT32, UINT32 *, void *) { return no_pointer(); }
static WINAPI BOOL tt_GetPointerFrameTouchInfo(UINT32, UINT32 *, void *) { return no_pointer(); }
static WINAPI BOOL tt_GetPointerFramePenInfo(UINT32, UINT32 *, void *) { return no_pointer(); }
static WINAPI BOOL tt_GetPointerFrameInfoHistory(UINT32, UINT32 *, UINT32 *, void *) { return no_pointer(); }
static WINAPI BOOL tt_GetPointerFrameTouchInfoHistory(UINT32, UINT32 *, UINT32 *, void *) { return no_pointer(); }
static WINAPI BOOL tt_GetPointerFramePenInfoHistory(UINT32, UINT32 *, UINT32 *, void *) { return no_pointer(); }
/* no pointer frames are queued (pointer IDs never exist), so there is nothing to skip */
static WINAPI BOOL tt_SkipPointerFrameMessages(UINT32) { return no_pointer(); }
static WINAPI BOOL tt_RegisterPointerDeviceNotifications(HWND h, BOOL all) { (void)all; return tt_window_get(h) != nullptr; }
static WINAPI BOOL tt_GetTouchInputInfo(HANDLE, UINT, void *, int) { return no_touch_handle(); }
static WINAPI BOOL tt_CloseTouchInputHandle(HANDLE) { return no_touch_handle(); }
static WINAPI BOOL tt_GetGestureInfo(HANDLE, void *) { return no_touch_handle(); }
static WINAPI BOOL tt_GetGestureExtraArgs(HANDLE, UINT, BYTE *) { return no_touch_handle(); }
static WINAPI BOOL tt_CloseGestureInfoHandle(HANDLE) { return no_touch_handle(); }
namespace {
struct GestureConfig_ { DWORD dwID, dwWant, dwBlock; };
static_assert(sizeof(GestureConfig_) == 12, "GESTURECONFIG size");
struct WndGesture { HWND hwnd; std::vector<GestureConfig_> items; };
pthread_mutex_t gesture_lock = PTHREAD_MUTEX_INITIALIZER;
std::vector<WndGesture> gesture_cfgs;
}   /* namespace */
static WINAPI BOOL tt_SetGestureConfig(HWND h, DWORD reserved, UINT count, const void *cfg, UINT cb)
{
    if (!tt_window_get(h)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    if (reserved || cb != sizeof(GestureConfig_) || !count || count > 256 || !cfg) {
        tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;
    }
    std::vector<GestureConfig_> incoming(count);
    bool has_zero = false, has_specific = false;
    for (UINT i = 0; i < count; i++) {
        memcpy(&incoming[i], (const uint8_t *)cfg + i * sizeof(GestureConfig_), sizeof(GestureConfig_));
        if (incoming[i].dwWant & incoming[i].dwBlock) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        if (incoming[i].dwID == 0) has_zero = true;
        else has_specific = true;
    }
    if (has_zero && has_specific) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    pthread_mutex_lock(&gesture_lock);
    /* prune destroyed windows opportunistically */
    for (size_t i = 0; i < gesture_cfgs.size(); ) {
        if (!tt_window_get(gesture_cfgs[i].hwnd)) gesture_cfgs.erase(gesture_cfgs.begin() + (ptrdiff_t)i);
        else i++;
    }
    WndGesture *wg = nullptr;
    for (auto &e : gesture_cfgs) if (e.hwnd == h) { wg = &e; break; }
    if (!wg && count) { gesture_cfgs.push_back({ h, {} }); wg = &gesture_cfgs.back(); }
    if (wg) {
        for (const auto &c : incoming) {
            bool updated = false;
            for (auto &dst : wg->items) if (dst.dwID == c.dwID) { dst = c; updated = true; break; }
            if (!updated) wg->items.push_back(c);
        }
    }
    pthread_mutex_unlock(&gesture_lock);
    return TRUE;
}
static WINAPI BOOL tt_GetGestureConfig(HWND h, DWORD reserved, DWORD flags, UINT *pcount, void *cfg, UINT cb)
{
    if (!tt_window_get(h)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    if (reserved || (flags & ~1u /* GCF_INCLUDE_ANCESTORS */) || cb != sizeof(GestureConfig_) || !pcount) {
        tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;
    }
    UINT count = 0;
    memcpy(&count, pcount, sizeof count);
    if (count > 256 || (count && !cfg)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    pthread_mutex_lock(&gesture_lock);
    for (UINT i = 0; i < count; i++) {
        GestureConfig_ g = {};
        memcpy(&g, (const uint8_t *)cfg + i * sizeof(GestureConfig_), sizeof(GestureConfig_));
        g.dwWant = 0; g.dwBlock = 0;
        for (HWND cur = h; cur; ) {
            bool found = false;
            for (const auto &e : gesture_cfgs) {
                if (e.hwnd == cur) {
                    for (const auto &it : e.items)
                        if (it.dwID == g.dwID) { g.dwWant = it.dwWant; g.dwBlock = it.dwBlock; found = true; break; }
                    break;
                }
            }
            if (found || !(flags & 1u)) break;
            tt_window *w = tt_window_get(cur);
            cur = w ? w->parent : nullptr;
        }
        memcpy((uint8_t *)cfg + i * sizeof(GestureConfig_), &g, sizeof(GestureConfig_));
    }
    pthread_mutex_unlock(&gesture_lock);
    return TRUE;
}
static constexpr uint8_t TOUCH_REGISTERED = 0x80;   /* tt_window.touch: registered, plus the TWF_* flags */
static WINAPI BOOL tt_RegisterTouchWindow(HWND h, ULONG flags)
{
    tt_window *w = tt_window_get(h);
    if (!w) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    if (flags & ~3u /* TWF_FINETOUCH | TWF_WANTPALM */) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    w->touch = (uint8_t)(TOUCH_REGISTERED | flags);
    return TRUE;
}
static WINAPI BOOL tt_UnregisterTouchWindow(HWND h)
{
    tt_window *w = tt_window_get(h);
    if (!w) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    w->touch = 0;
    return TRUE;
}
static WINAPI BOOL tt_IsTouchWindow(HWND h, ULONG *flags)
{
    tt_window *w = tt_window_get(h);
    uint8_t t = w ? w->touch : 0;
    if (flags) *flags = t & ~TOUCH_REGISTERED;
    return t != 0;
}
static WINAPI BOOL tt_GetWindowDisplayAffinity(HWND h, DWORD *a) { if (!tt_window_get(h) || !a) return FALSE; *a = 0; return TRUE; }
static WINAPI BOOL tt_SetWindowDisplayAffinity(HWND h, DWORD a) { (void)a; return tt_window_get(h) != nullptr; }
static WINAPI BOOL tt_IsWindowArranged(HWND h) { (void)h; return FALSE; }
/* Wayland has no global hotkeys */
/* OEM code page conversions: ASCII passes through, the rest becomes '?' (CP437 tables are not built in) */
/* DDE: no other DDE applications exist */
static WINAPI UINT tt_DdeInitializeW(DWORD *inst, void *cb, DWORD cmd, DWORD res) { (void)cb; (void)cmd; (void)res; if (!inst) return 0x4006; /* DMLERR_INVALIDPARAMETER */ *inst = 1; return 0; }
static WINAPI UINT tt_DdeInitializeA(DWORD *inst, void *cb, DWORD cmd, DWORD res) { return tt_DdeInitializeW(inst, cb, cmd, res); }
static WINAPI BOOL tt_DdeUninitialize(DWORD inst) { (void)inst; return TRUE; }
static WINAPI HANDLE tt_DdeConnect(DWORD inst, HANDLE svc, HANDLE topic, void *cc) { (void)inst; (void)svc; (void)topic; (void)cc; return nullptr; }
static WINAPI BOOL tt_DdeDisconnect(HANDLE c) { (void)c; return FALSE; }
static WINAPI UINT tt_DdeGetLastError(DWORD inst) { (void)inst; return 0x400A; /* DMLERR_NO_CONV_ESTABLISHED */ }
static WINAPI HANDLE tt_DdeCreateStringHandleW(DWORD inst, LPCWSTR s, int cp) { (void)inst; (void)cp; return (s && s[0]) ? (HANDLE)(uintptr_t)0xDDE1 : nullptr; }
static WINAPI HANDLE tt_DdeCreateStringHandleA(DWORD inst, LPCSTR s, int cp)
{
    if (!s || !s[0] || (cp && cp != 1004 /* CP_WINANSI */ && cp != 1200 /* CP_WINUNICODE */)) return nullptr;
    WCHAR *w = tt_acp2w(s, -1);
    if (!w) return nullptr;
    HANDLE h = tt_DdeCreateStringHandleW(inst, w, 1200 /* CP_WINUNICODE */);
    free(w);
    return h;
}
static WINAPI BOOL tt_DdeFreeStringHandle(DWORD inst, HANDLE h) { (void)inst; (void)h; return TRUE; }
static WINAPI HANDLE tt_DdeClientTransaction(void *data, DWORD n, HANDLE conv, HANDLE item, UINT fmt, UINT type, DWORD timeout, DWORD *result)
{ (void)data; (void)n; (void)conv; (void)item; (void)fmt; (void)type; (void)timeout; if (result) *result = 0; return nullptr; }
/* drawing helpers: they draw through gdi32, whose device contexts are still placeholders */
static WINAPI BOOL tt_PrintWindow(HWND h, HDC dc, UINT flags) { (void)dc; (void)flags; return tt_window_get(h) != nullptr; }

/* LockWindowUpdate: one window at a time; unlocking repaints it (painting is not suppressed while it
 * is locked: Titania's windows are double-buffered, the final state is what shows) */
static pthread_mutex_t lock_update_lock = PTHREAD_MUTEX_INITIALIZER;
static HWND locked_window;
static WINAPI BOOL tt_LockWindowUpdate(HWND h)
{
    auto set_error = k32<void (WINAPI *)(DWORD)>("SetLastError");
    pthread_mutex_lock(&lock_update_lock);
    if (!h) {
        HWND was = locked_window;
        locked_window = nullptr;
        pthread_mutex_unlock(&lock_update_lock);
        if (was && tt_window_get(was))
            u32<BOOL (WINAPI *)(HWND, const RECT *, void *, UINT)>("RedrawWindow")(was, nullptr, nullptr, 0x0001 | 0x0004 | 0x0080 | 0x0400);   /* INVALIDATE|ERASE|ALLCHILDREN|FRAME */
        return TRUE;
    }
    if (!tt_window_get(h)) { pthread_mutex_unlock(&lock_update_lock); set_error(1400 /* ERROR_INVALID_WINDOW_HANDLE */); return FALSE; }
    if (locked_window && tt_window_get(locked_window)) { pthread_mutex_unlock(&lock_update_lock); return FALSE; }   /* another window is locked */
    locked_window = h;
    pthread_mutex_unlock(&lock_update_lock);
    return TRUE;
}
/* Windows replaces a hung window with a "not responding" ghost unless the process opts out; Titania
 * never ghosts windows (the compositor decides how to show a hung client), so there is nothing to turn off */
static WINAPI void tt_DisableProcessWindowsGhosting(void) {}

TT_EXPORTS("user32", user32_ext,
    TT_X(LockWindowUpdate), TT_X(DisableProcessWindowsGhosting),
    TT_X(LoadStringW), TT_X(LoadStringA),
    TT_X(LoadAcceleratorsW), TT_X(LoadAcceleratorsA), TT_X(CreateAcceleratorTableW), TT_X(DestroyAcceleratorTable), TT_X(CopyAcceleratorTableW),
    TT_X(TranslateAcceleratorW), { "TranslateAccelerator", (void *)tt_TranslateAcceleratorW }, { "TranslateAcceleratorA", (void *)tt_TranslateAcceleratorW },
    TT_X(GetKeyboardLayoutNameW), TT_X(GetKeyboardLayoutNameA), TT_X(GetLayeredWindowAttributes), TT_X(SetLayeredWindowAttributes), TT_X(SetWindowRgn),
    TT_X(UpdateLayeredWindow), TT_X(UpdateLayeredWindowIndirect), TT_X(GetPointerDevices), TT_X(GetPointerDevice), TT_X(GetPointerType), TT_X(SkipPointerFrameMessages), TT_X(GetPointerPenInfo),
    TT_X(RegisterPointerDeviceNotifications), TT_X(CloseTouchInputHandle), TT_X(GetPointerDeviceProperties), TT_X(GetPointerDeviceRects),
    TT_X(GetPointerInfo), TT_X(GetPointerTouchInfo), TT_X(GetPointerInfoHistory), TT_X(GetPointerTouchInfoHistory), TT_X(GetPointerPenInfoHistory),
    TT_X(GetPointerFrameInfo), TT_X(GetPointerFrameTouchInfo), TT_X(GetPointerFramePenInfo), TT_X(GetPointerFrameInfoHistory),
    TT_X(GetPointerFrameTouchInfoHistory), TT_X(GetPointerFramePenInfoHistory), TT_X(GetTouchInputInfo), TT_X(GetGestureInfo),
    TT_X(GetGestureExtraArgs), TT_X(CloseGestureInfoHandle), TT_X(SetGestureConfig), TT_X(GetGestureConfig), TT_X(RegisterTouchWindow), TT_X(UnregisterTouchWindow), TT_X(IsTouchWindow), TT_X(GetWindowDisplayAffinity), TT_X(SetWindowDisplayAffinity),
    TT_X(GetWindowRgn), TT_X(GetWindowRgnBox), TT_X(IsWindowArranged),
    TT_X(DdeInitializeW), TT_X(DdeInitializeA), TT_X(DdeUninitialize), TT_X(DdeConnect), TT_X(DdeDisconnect), TT_X(DdeGetLastError),
    TT_X(DdeCreateStringHandleW), TT_X(DdeCreateStringHandleA),
    TT_X(DdeFreeStringHandle), TT_X(DdeClientTransaction), TT_X(PrintWindow))
