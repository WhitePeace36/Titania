/*
 * user32: resources (strings, accelerators) and smaller pieces. Menus are in menu.cpp, the clipboard
 * in clipboard.cpp.
 */
#include "user.h"
#include "xwindow.h"
#include "kbdlayout.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/try_alloc.h"
#include "util/sysv_lock.h"
#include <limits.h>
#include <wctype.h>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace tt_user32 { bool xproc_print_window(HWND h, HDC dc, UINT flags); std::vector<tt_window *> visible_children(tt_window *w); }

#ifndef IS_INTRESOURCE
#define IS_INTRESOURCE(p) (((ULONG_PTR)(p) >> 16) == 0)
#endif
#define WM_KEYDOWN_ 0x0100
#define WM_CHAR_ 0x0102
#define WM_SYSKEYDOWN_ 0x0104
#define WM_SYSCHAR_ 0x0106
#define WM_COMMAND_ 0x0111
#define WM_SYSCOMMAND_ 0x0112

#define K32_API(name) ({ static void *tt_slot_ = nullptr; tt_cached_builtin(&tt_slot_, "kernel32", "" name); })
#define U32_API(name) ({ static void *tt_slot_ = nullptr; tt_cached_builtin(&tt_slot_, "user32", "" name); })
#define GDI_API(name) ({ static void *tt_slot_ = nullptr; tt_cached_builtin(&tt_slot_, "gdi32", "" name); })

/* ------------------------------------------------------------------ resources */

#define RT_MENU_ ((LPCWSTR)(ULONG_PTR)4)
#define RT_STRING_ ((LPCWSTR)(ULONG_PTR)6)
#define RT_ACCELERATOR_ ((LPCWSTR)(ULONG_PTR)9)
static const void *resource(HINSTANCE inst, LPCWSTR name, LPCWSTR type, DWORD *size)
{
    HANDLE r = ((HANDLE (WINAPI *)(HMODULE, LPCWSTR, LPCWSTR))K32_API("FindResourceW"))((HMODULE)inst, name, type);
    if (!r) return nullptr;
    HANDLE g = ((HANDLE (WINAPI *)(HMODULE, HANDLE))K32_API("LoadResource"))((HMODULE)inst, r);
    if (size) *size = ((DWORD (WINAPI *)(HMODULE, HANDLE))K32_API("SizeofResource"))((HMODULE)inst, r);
    return g ? ((void *(WINAPI *)(HANDLE))K32_API("LockResource"))(g) : nullptr;
}
/* a string table bundle holds 16 counted strings; string id n is entry n % 16 of bundle n / 16 + 1 */
static const WCHAR *find_string(HINSTANCE inst, UINT id, int *len)
{
    DWORD size = 0;
    const WORD *p = (const WORD *)resource(inst, (LPCWSTR)(ULONG_PTR)(((id & 0xFFFFu) >> 4) + 1), RT_STRING_, &size);
    if (!p) return nullptr;
    size_t left = size / 2;   /* WORDs: a truncated or crafted bundle must not walk past the resource */
    for (UINT i = 0; i <= (id & 15); i++) {
        if (!left || (size_t)*p >= left) return nullptr;
        if (i == (id & 15)) break;
        left -= 1 + (size_t)*p;
        p += 1 + *p;
    }
    *len = *p;
    return (const WCHAR *)(p + 1);
}
static WINAPI int tt_LoadStringW(HINSTANCE inst, UINT id, LPWSTR buf, int n)
{
    int len = 0;
    const WCHAR *s = find_string(inst, id, &len);
    if (!buf || n < 0) return 0;
    if (n == 0) {
        if (s && !tt_poke_copy(buf, &s, sizeof s)) { tt_set_last_error(ERROR_NOACCESS); return 0; }
        return s ? len : 0;   /* a read-only pointer into the resource */
    }
    if (!s || !len) {
        WCHAR nul = 0;
        if (!tt_mem_writable(buf, sizeof(WCHAR)) || !tt_poke_copy(buf, &nul, sizeof(nul))) { tt_set_last_error(ERROR_NOACCESS); return 0; }
        if (s) tt_set_last_error(1814 /* ERROR_RESOURCE_NAME_NOT_FOUND */);
        return 0;
    }
    if (len > n - 1) len = n - 1;
    WCHAR nul = 0;
    if (!tt_mem_writable(buf, ((size_t)len + 1) * sizeof(WCHAR)) ||
        (len && !tt_poke_copy(buf, s, (size_t)len * 2)) ||
        !tt_poke_copy(buf + len, &nul, sizeof(nul))) {
        tt_set_last_error(ERROR_NOACCESS);
        return 0;
    }
    return len;
}
static WINAPI int tt_LoadStringA(HINSTANCE inst, UINT id, LPSTR buf, int n)
{
    int len = 0;
    const WCHAR *s = find_string(inst, id, &len);
    if (!buf || n < 0) return 0;
    if (!s || !len) {
        if (n > 0) {
            char nul = 0;
            if (!tt_mem_writable(buf, 1) || !tt_poke_copy(buf, &nul, 1)) { tt_set_last_error(ERROR_NOACCESS); return 0; }
        }
        if (s) tt_set_last_error(1814 /* ERROR_RESOURCE_NAME_NOT_FOUND */);
        return 0;
    }
    if (n == 0) return -1;
    std::u16string w((const char16_t *)s, (size_t)len);
    size_t cap = std::min<size_t>((size_t)n, (size_t)len * 4 + 1);
    std::vector<char> tmp(cap, 0);
    int r = tt_utf16_to_acp((const WCHAR *)w.c_str(), -1, tmp.data(), (int)cap);
    if (r <= 0) tmp[cap - 1] = 0;
    size_t out_len = strnlen(tmp.data(), cap - 1);
    char nul = 0;
    if (!tt_mem_writable(buf, out_len + 1) ||
        (out_len && !tt_poke_copy(buf, tmp.data(), out_len)) ||
        !tt_poke_copy(buf + out_len, &nul, 1)) {
        tt_set_last_error(ERROR_NOACCESS);
        return 0;
    }
    return (int)out_len;
}

/* ------------------------------------------------------------------ accelerators */

namespace {
typedef struct { BYTE fVirt; WORD key; WORD cmd; } ACCEL_;
struct accel_table { uint32_t magic = 0x41434345; std::vector<ACCEL_> e; };
constexpr uint32_t ACCEL_HANDLE_TAG = 0x00B00000u;
constexpr size_t MAX_ACCEL_HANDLES = 65536;
struct accel_slot { accel_table *a = nullptr; uint8_t gen = 0; HANDLE handle = nullptr; };
pthread_mutex_t accel_lock = PTHREAD_MUTEX_INITIALIZER;
std::vector<accel_slot> accel_slots;
std::vector<uint32_t> accel_free;
/* accel_lock held: DestroyAcceleratorTable on another thread frees the table */
accel_table *get_accel_locked(HANDLE h)
{
    uintptr_t raw = (uintptr_t)h;
    if (!raw || raw > 0x7FFFFFFFu) return nullptr;
    uint32_t v = (uint32_t)raw;
    if ((v & 0x00F00003u) != ACCEL_HANDLE_TAG) return nullptr;
    size_t idx = (v >> 2) & 0xFFFFu;
    if (idx >= accel_slots.size()) return nullptr;
    return (accel_slots[idx].a && accel_slots[idx].handle == h) ? accel_slots[idx].a : nullptr;
}
HANDLE new_accel(std::vector<ACCEL_> e)
{
    accel_table *a = new (std::nothrow) accel_table();
    if (!a) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    a->e = std::move(e);
    tt::SysvScopedLock l(accel_lock);
    size_t idx = 0;
    if (!accel_free.empty()) {
        idx = accel_free.back();
        accel_free.pop_back();
    } else {
        if (accel_slots.size() >= MAX_ACCEL_HANDLES || !tt::try_vec_grow(accel_slots, accel_slots.size() + 1)) {
            delete a;
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return nullptr;
        }
        idx = accel_slots.size();
        accel_slots.push_back({});
    }
    uint8_t gen = (uint8_t)((accel_slots[idx].gen + 1u) & 0x7Fu);
    if (!gen) gen = 1;
    HANDLE h = (HANDLE)(uintptr_t)(ACCEL_HANDLE_TAG | ((uint32_t)gen << 24) | ((uint32_t)idx << 2));
    accel_slots[idx].a = a;
    accel_slots[idx].gen = gen;
    accel_slots[idx].handle = h;
    return h;
}
}
static WINAPI HANDLE tt_LoadAcceleratorsW(HINSTANCE inst, LPCWSTR name)
{
    DWORD size = 0;
    const BYTE *p = (const BYTE *)resource(inst, name, RT_ACCELERATOR_, &size);
    if (!p) return nullptr;
    std::vector<ACCEL_> e;
    for (DWORD off = 0; size - off >= 8; off += 8) {   /* { WORD fFlags, wAnsi, wId, pad } */
        WORD rec[4] = {};
        if (!tt_peek_copy(rec, p + off, sizeof(rec))) { tt_set_last_error(ERROR_NOACCESS); return nullptr; }
        if (!tt::try_vec_grow(e, e.size() + 1)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
        e.push_back({ (BYTE)(rec[0] & 0x7F), rec[1], rec[2] });
        if (rec[0] & 0x80) break;
    }
    return new_accel(std::move(e));
}
static WINAPI HANDLE tt_LoadAcceleratorsA(HINSTANCE inst, LPCSTR name)
{
    if (IS_INTRESOURCE(name)) return tt_LoadAcceleratorsW(inst, (LPCWSTR)name);
    std::string a;
    bool oom = false;
    if (!tt_peek_guest_astr(name, a, false, &oom)) { tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_NOACCESS); return nullptr; }
    if (a.size() > (size_t)INT_MAX) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    tt::A16 w(a.data(), (int)a.size());
    if (!w.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    return tt_LoadAcceleratorsW(inst, w.c_str());
}
static WINAPI HANDLE tt_CreateAcceleratorTableW(const ACCEL_ *a, int n)
{
    if (n <= 0 || n > 32767) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    if (!a) return nullptr;   /* Win11: NULL with a valid count fails without an error code */
    size_t bytes = (size_t)n * sizeof(ACCEL_);
    if (!tt_mem_readable(a, bytes)) { tt_set_last_error(ERROR_NOACCESS); return nullptr; }
    std::vector<ACCEL_> v;
    if (!tt::try_vec_grow(v, (size_t)n)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    v.resize((size_t)n);
    if (!tt_peek_copy(v.data(), a, bytes)) { tt_set_last_error(ERROR_NOACCESS); return nullptr; }
    for (ACCEL_ &e : v) e.fVirt &= 0x7Fu;
    return new_accel(std::move(v));
}
static WINAPI BOOL tt_DestroyAcceleratorTable(HANDLE h)
{
    uintptr_t raw = (uintptr_t)h;
    if (!raw || raw > 0x7FFFFFFFu) { tt_set_last_error(1403 /* ERROR_INVALID_ACCEL_HANDLE */); return FALSE; }
    uint32_t v = (uint32_t)raw;
    if ((v & 0x00F00003u) != ACCEL_HANDLE_TAG) { tt_set_last_error(1403 /* ERROR_INVALID_ACCEL_HANDLE */); return FALSE; }
    size_t idx = (v >> 2) & 0xFFFFu;
    tt::SysvScopedLock l(accel_lock);
    if (idx >= accel_slots.size() || !accel_slots[idx].a || accel_slots[idx].handle != h) { tt_set_last_error(1403 /* ERROR_INVALID_ACCEL_HANDLE */); return FALSE; }
    delete accel_slots[idx].a;
    accel_slots[idx].a = nullptr;
    accel_slots[idx].handle = nullptr;
    if (tt::try_vec_grow(accel_free, accel_free.size() + 1))
        accel_free.push_back((uint32_t)idx);
    return TRUE;
}
static WINAPI int tt_CopyAcceleratorTableW(HANDLE h, ACCEL_ *out, int n)
{
    std::vector<ACCEL_> e;
    {
        tt::SysvScopedLock l(accel_lock);
        accel_table *a = get_accel_locked(h);
        if (!a) { tt_set_last_error(1403 /* ERROR_INVALID_ACCEL_HANDLE */); return 0; }
        if (!out) return (int)a->e.size();
        size_t take = n < (int)a->e.size() ? (size_t)(n > 0 ? n : 0) : a->e.size();
        if (take) {
            if (!tt::try_vec_grow(e, take)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
            e.assign(a->e.begin(), a->e.begin() + (ptrdiff_t)take);
        }
    }
    if (!e.empty()) {
        if (!tt_probe_write_array(out, e.size(), sizeof(ACCEL_)) ||
            !tt_poke_copy(out, e.data(), e.size() * sizeof(ACCEL_))) {   /* (outside the lock: out is the caller's memory) */
            tt_set_last_error(ERROR_NOACCESS);
            return 0;
        }
    }
    return (int)e.size();
}
static int translate_accel(HWND h, HANDLE ha, MSG *m, bool ansi)
{
    if (!m || !h) return 0;
    MSG mv = {};
    if (!tt_peek_copy(&mv, m, sizeof mv)) { tt_set_last_error(ERROR_NOACCESS); return 0; }
    UINT msg = mv.message;
    bool key = msg == WM_KEYDOWN_ || msg == WM_SYSKEYDOWN_;
    bool chr = msg == WM_CHAR_ || msg == WM_SYSCHAR_;
    if (!key && !chr) return 0;
    WORD wp = (WORD)mv.wParam;
    if (chr && ansi && wp >= 0x80u) {
        char mb[2];
        int mlen = 1;
        if (wp > 0xFFu) { mb[0] = (char)(wp >> 8); mb[1] = (char)(wp & 0xFFu); mlen = 2; }
        else { mb[0] = (char)(BYTE)wp; }
        WCHAR wc[2] = {};
        if (tt_acp_to_utf16(mb, mlen, wc, 2) == 1) wp = (WORD)wc[0];
        else if (wp > 0xFFu) return 0;
    }
    typedef SHORT (WINAPI *gks_t)(int);
    gks_t gks = (gks_t)U32_API("GetKeyState");
    BYTE mods = (BYTE)(((gks(0x10) & 0x8000) ? 0x04 : 0) | ((gks(0x11) & 0x8000) ? 0x08 : 0) | ((gks(0x12) & 0x8000) ? 0x10 : 0));   /* FSHIFT FCONTROL FALT */
    int cmd = -1;
    {   /* the command is picked under the lock, sent without it */
        tt::SysvScopedLock l(accel_lock);
        accel_table *a = get_accel_locked(ha);
        if (!a) return 0;
        for (const ACCEL_ &e : a->e) {
            bool virt = e.fVirt & 0x01;   /* FVIRTKEY */
            if ((virt && key && e.key == wp && (e.fVirt & 0x1C) == mods) ||
                (!virt && chr && e.key == wp && (((e.fVirt & 0x10) != 0) == (msg == WM_SYSCHAR_)))) { cmd = e.cmd; break; }
        }
    }
    if (cmd < 0) return 0;
    typedef LRESULT (WINAPI *sm_t)(HWND, UINT, WPARAM, LPARAM);
    sm_t sm = (sm_t)U32_API("SendMessageW");
    if ((cmd & 0xFFF0) >= 0xF000) sm(h, WM_SYSCOMMAND_, (WPARAM)(DWORD)cmd, 0);
    else sm(h, WM_COMMAND_, (WPARAM)((DWORD)cmd | (1u << 16)), 0);
    return 1;
}
static WINAPI int tt_TranslateAcceleratorW(HWND h, HANDLE ha, MSG *m) { return translate_accel(h, ha, m, false); }
static WINAPI int tt_TranslateAcceleratorA(HWND h, HANDLE ha, MSG *m) { return translate_accel(h, ha, m, true); }

/* ------------------------------------------------------------------ smaller pieces */

/* the active layout's KLID ("00000407" for German), from the xkb keymap */
static WINAPI BOOL tt_GetKeyboardLayoutNameW(LPWSTR buf)
{
    if (!buf || !tt_mem_writable(buf, 9 * sizeof(WCHAR))) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    WCHAR w[9];
    if (!tt_kbd_name(tt_user_thread_hkl(), w)) return FALSE;
    if (!tt_poke_copy(buf, w, sizeof(w))) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    return TRUE;
}
static WINAPI BOOL tt_GetKeyboardLayoutNameA(LPSTR buf)
{
    if (!buf || !tt_mem_writable(buf, 9)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    WCHAR w[9]; tt_kbd_name(tt_user_thread_hkl(), w);
    char a[9];
    for (int i = 0; i < 9; i++) a[i] = (char)w[i];
    if (!tt_poke_copy(buf, a, sizeof(a))) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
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
#define WS_EX_TRANSPARENT_ 0x20u
#define WS_EX_LAYERED_ 0x80000u
#define LWA_COLORKEY_ 1
#define LWA_ALPHA_ 2
#define ULW_COLORKEY_ 1
#define ULW_ALPHA_ 2
#define ULW_OPAQUE_ 4
#define ULW_EX_NORESIZE_ 8
/* Bits of tt_window::ulw_flags above the ULW_* flags */
enum : uint8_t { ULW_F_DRAWN = 0x10 /* UpdateLayeredWindow has drawn */, W_F_LATE = 0x20 /* WS_EX_LAYERED came after creation */,
                 W_F_SHEET = 0x40 /* DwmExtendFrameIntoClientArea non-zero margins */,
                 W_F_BLUR = 0x80 /* DwmEnableBlurBehindWindow; both: gdi_region.cpp collect_surface_locked knows them too */ };
/* Which windows have a bitmap to draw into, and whether the screen shows it: as recorded on Windows 11 26100 (sweep121,
 * rows q1440.top.* and q1440.child.aware.*). A top-level and a layered window have one of their own, other children use
 * their parent's. WS_EX_NOREDIRECTIONBITMAP (0x200000) takes it away from a window with one of its own, except from
 * UpdateLayeredWindow (bug: a launcher's white class brush covered its swapchain); on other children it means nothing.
 * Created layered, a window has none before its first SetLayeredWindowAttributes or UpdateLayeredWindow. */
static bool shows(const tt_window *w, bool parent_none)
{
    bool none = (w->exstyle & 0x00200000u) != 0, child = tt_is_child(w);
    if (w->exstyle & WS_EX_LAYERED_) {
        uint8_t st = __atomic_load_n(&w->lw_state, __ATOMIC_ACQUIRE);
        if (st == 2) return !child || !parent_none || none;
        if (st == 1) return !none;
        if (!(__atomic_load_n(&w->ulw_flags, __ATOMIC_ACQUIRE) & W_F_LATE)) return false;
    }
    return child ? !parent_none : !none;
}
static void layers_below(tt_window *root, bool root_none, pixman_region32_t *out)
{
    if (!root) return;
    struct Frame { tt_window *w; bool none; };
    std::vector<Frame> stack;
    std::unordered_set<tt_window *> visited;
    if (!tt::try_vec_grow(stack, 1) || !tt::try_hash_insert_probe(visited)) return;
    visited.insert(root);
    stack.push_back({ root, root_none });
    while (!stack.empty()) {
        Frame cur = stack.back();
        stack.pop_back();
        auto kids = tt_user32::visible_children(cur.w);
        size_t need = 0;
        if (!kids.empty() && (!tt::checked_add(stack.size(), kids.size(), &need) || !tt::try_vec_grow(stack, need)))
            continue;
        for (size_t i = kids.size(); i-- > 0;) {
            tt_window *c = kids[i];
            if (!c || visited.count(c) || !tt::try_hash_insert_probe(visited)) continue;
            visited.insert(c);
            bool layered = (c->exstyle & WS_EX_LAYERED_) && __atomic_load_n(&c->lw_state, __ATOMIC_ACQUIRE);
            if (layered && shows(c, cur.none)) {
                pixman_region32_t r;
                tt_window_visible_region(c, true, false, (c->style & 0x04000000 /* WS_CLIPSIBLINGS */) != 0, &r);
                pixman_region32_union(out, out, &r);
                pixman_region32_fini(&r);
            }
            stack.push_back({ c, layered ? (c->exstyle & 0x00200000u) != 0 : cur.none });
        }
    }
}
/* w (a surface's root; parent_none: the window above it, another process's, has no bitmap) does not show itself; layers:
 * the parts of its surface that show all the same, its layered children with a bitmap of their own.
 * shortcut: their pixels live in w's surface, so where w or another child draws over one that shows, one that goes away
 * without any drawing stays until the next frame, and its alpha is not applied (as below a window that shows); upgrade:
 * subsurfaces for layered children. */
bool tt_window_hidden_layer(tt_window *w, bool parent_none, pixman_region32_t *layers)
{
    if (shows(w, parent_none)) return false;
    if (layers) { pixman_region32_init(layers); layers_below(w, true, layers); }
    return true;
}
/* What is drawn into w is lost (gdi_region.cpp place_window_dc; xwindow.cpp: what children of other processes draw) */
bool tt_window_draws_nowhere(tt_window *w)
{
    tt_window *slow = w;
    bool step = false;
    while (tt_is_child(w) && !(w->exstyle & WS_EX_LAYERED_)) {
        tt_window *p = tt_window_get(w->parent);
        if (!p) break;
        w = p;
        if (step) slow = (slow && tt_is_child(slow)) ? tt_window_get(slow->parent) : nullptr;
        step = !step;
        if (w == slow) break;
    }
    bool nrb = (w->exstyle & 0x00200000u /* WS_EX_NOREDIRECTIONBITMAP */) != 0;
    if (!(w->exstyle & WS_EX_LAYERED_)) return !tt_is_child(w) && nrb;
    uint8_t st = __atomic_load_n(&w->lw_state, __ATOMIC_ACQUIRE);
    if (st == 2) return true;   /* (but for UpdateLayeredWindow's own DC) */
    if (st == 1) return nrb;
    return nrb || !(__atomic_load_n(&w->ulw_flags, __ATOMIC_ACQUIRE) & W_F_LATE);
}
extern "C" void tt_gdi_lock_update_changed(HWND hwnd);   /* places the DCs in use of a window and its children again */
static void redraw_all(HWND h)
{
    typedef BOOL (WINAPI *rw_t)(HWND, const RECT *, HANDLE, UINT);
    ((rw_t)U32_API("RedrawWindow"))(h, nullptr, nullptr, 0x1 | 0x4 | 0x80 | 0x400 /* INVALIDATE | ERASE | ALLCHILDREN | FRAME */);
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
void tt_layered_sync_input_region(tt_window *w)
{
    if (!w) return;
    struct tt_wl_window *wl = __atomic_load_n(&w->wl, __ATOMIC_ACQUIRE);
    if (!wl) return;
    if (tt_window_is_click_through(w)) {
        pixman_region32_t empty;
        pixman_region32_init(&empty);
        tt_wl_set_input_region(wl, &empty);
        pixman_region32_fini(&empty);
        return;
    }
    pixman_region32_t in;
    bool has = region_in_buffer(w, &in);
    tt_wl_set_input_region(wl, has ? &in : nullptr);
    if (has) pixman_region32_fini(&in);
}
/* Per-window DWM glass margins and frame attributes (Windows 11 26100, run 30 sweep467, rows q1440.{margins,frames,layered}.*):
 *   0: opaque; 1: see-through (what is behind shows, premultiplied); 2: composited over frame_rgb (surface stays opaque).
 *   - Blur behind (any region/frame, also together with ExtendFrame): always 1 (behind).
 *   - Non-zero margins (negative = whole client area; positive/one-sided = edges only, interior added to c_solid):
 *     backdrop 2/3/4 -> 2 (F3F3F3/D3D3D3/E8E8E8, even on frameless popups); else WS_THICKFRAME or WS_CAPTION (regardless of
 *     WM_NCCALCSIZE), overridden by DWMWA_NCRENDERING_POLICY -> 2 (caption colour, dark mode black, or white); else 1 (behind).
 *   - Layered top-level: LWA_ALPHA works with glass; LWA_COLORKEY ignores pixel alpha (key reveals frame_rgb when 2, else behind);
 *     UpdateLayeredWindow (lw_state == 2) uses its own ULW_ALPHA / ULW_COLORKEY. Non-client areas (scrollbars) stay in c_solid. */
struct dwm_glass_state {
    int32_t m[4] = {};        /* MARGINS: left, right, top, bottom */
    uint32_t caption_rgb = 0; /* 0x00RRGGBB when has_caption_rgb */
    uint8_t ncrp = 0;         /* DWMWA_NCRENDERING_POLICY: 0 style, 1 disabled, 2 enabled */
    uint8_t backdrop = 0;     /* DWMWA_SYSTEMBACKDROP_TYPE: 0..4 */
    bool has_caption_rgb = false, dark = false, mica = false;
    bool operator==(const dwm_glass_state &) const = default;
};
static pthread_mutex_t glass_lock = PTHREAD_MUTEX_INITIALIZER;
__attribute__((constructor)) static void glass_lock_region(void) { tt_mutex_region(&glass_lock); }
static std::unordered_map<HWND, dwm_glass_state> glass_map;
static uint32_t glass_map_count;
extern "C" {
void tt_window_glass_destroyed(HWND h)
{
    if (!__atomic_load_n(&glass_map_count, __ATOMIC_ACQUIRE)) return;
    tt::SysvScopedLock lk(glass_lock);
    if (glass_map.erase(h)) __atomic_sub_fetch(&glass_map_count, 1u, __ATOMIC_RELEASE);
}
}
uint32_t tt_window_glass_map_count(void) { return __atomic_load_n(&glass_map_count, __ATOMIC_ACQUIRE); }
int tt_window_glass_info(const tt_window *w, uint32_t *frame_rgb_out)
{
    uint8_t f = __atomic_load_n(&w->ulw_flags, __ATOMIC_ACQUIRE);
    if (!(f & (W_F_SHEET | W_F_BLUR)) || tt_is_child(w)) return 0;
    if ((w->exstyle & WS_EX_LAYERED_) && __atomic_load_n(&w->lw_state, __ATOMIC_ACQUIRE) == 2) return 0;
    if (f & W_F_BLUR) return 1;
    dwm_glass_state st;
    if (__atomic_load_n(&glass_map_count, __ATOMIC_ACQUIRE)) {
        tt::SysvScopedLock lk(glass_lock);
        if (auto it = glass_map.find(w->hwnd); it != glass_map.end()) st = it->second;
    }
    if (st.backdrop >= 2 && st.backdrop <= 4) {
        static const uint32_t bd_rgb[3] = { 0xF3F3F3u, 0xD3D3D3u, 0xE8E8E8u };
        if (frame_rgb_out) *frame_rgb_out = bd_rgb[st.backdrop - 2];
        return 2;
    }
    bool style_frame = (w->style & 0x00040000u /* WS_THICKFRAME */) != 0 ||
                       (w->style & 0x00C00000u /* WS_CAPTION */) == 0x00C00000u;
    bool has_frame = st.ncrp == 1 ? false : st.ncrp == 2 ? true : style_frame;
    if (!has_frame) return 1;
    if (frame_rgb_out) *frame_rgb_out = st.has_caption_rgb ? st.caption_rgb : st.dark ? 0x000000u : st.mica ? 0xF3F3F3u : 0xFFFFFFu;
    return 2;
}
int tt_window_glass(const tt_window *w) { return tt_window_glass_info(w, nullptr); }
void tt_gdi_window_glass(HWND h, bool see_through);   /* gdi_region.cpp */
void tt_wl_set_glass(struct tt_wl_window *ww, const pixman_region32_t *solid);   /* wayland_surface.cpp */
static void glass_apply(tt_window *w)
{
    int now = tt_window_glass(w);
    if (!now) tt_wl_set_glass(__atomic_load_n(&w->wl, __ATOMIC_ACQUIRE), nullptr);
    tt_layered_compose(w);
    tt_gdi_window_glass(w->hwnd, now == 1);
}
void tt_window_set_glass_margins(tt_window *w, const int32_t mg[4])
{
    bool any = (mg[0] | mg[1] | mg[2] | mg[3]) != 0, changed = false;
    {
        tt::SysvScopedLock lk(glass_lock);
        if (__atomic_load_n(&w->destroyed, __ATOMIC_ACQUIRE)) return;
        auto it = glass_map.find(w->hwnd);
        if (it == glass_map.end()) {
            if (!any && !(__atomic_load_n(&w->ulw_flags, __ATOMIC_ACQUIRE) & W_F_SHEET)) return;
            if (!tt::try_hash_insert_probe(glass_map)) return;
            dwm_glass_state st; memcpy(st.m, mg, 16);
            glass_map.emplace(w->hwnd, st);
            __atomic_add_fetch(&glass_map_count, 1u, __ATOMIC_RELEASE);
            changed = true;
        } else {
            if (memcmp(it->second.m, mg, 16) != 0) { memcpy(it->second.m, mg, 16); changed = true; }
        }
        uint8_t old = any ? __atomic_fetch_or(&w->ulw_flags, W_F_SHEET, __ATOMIC_ACQ_REL)
                          : __atomic_fetch_and(&w->ulw_flags, (uint8_t)~W_F_SHEET, __ATOMIC_ACQ_REL);
        if (!any && (old & W_F_SHEET)) changed = true;
    }
    if (changed) glass_apply(w);
}
void tt_window_set_glass_blur(tt_window *w, bool on)
{
    if (__atomic_load_n(&w->destroyed, __ATOMIC_ACQUIRE)) return;
    uint8_t old = on ? __atomic_fetch_or(&w->ulw_flags, W_F_BLUR, __ATOMIC_ACQ_REL)
                     : __atomic_fetch_and(&w->ulw_flags, (uint8_t)~W_F_BLUR, __ATOMIC_ACQ_REL);
    if (((old & W_F_BLUR) != 0) != on) glass_apply(w);
}
void tt_window_set_glass_attr(tt_window *w, DWORD a, DWORD val)
{
    bool changed = false;
    {
        tt::SysvScopedLock lk(glass_lock);
        if (__atomic_load_n(&w->destroyed, __ATOMIC_ACQUIRE)) return;
        auto it = glass_map.find(w->hwnd);
        dwm_glass_state st = it != glass_map.end() ? it->second : dwm_glass_state{};
        dwm_glass_state before = st;
        if (a == 2 /* DWMWA_NCRENDERING_POLICY */ && val <= 2) st.ncrp = (uint8_t)val;
        else if (a == 20 /* DWMWA_USE_IMMERSIVE_DARK_MODE */) st.dark = val != 0;
        else if (a == 35 /* DWMWA_CAPTION_COLOR */) {
            if (val == 0xFFFFFFFFu || val == 0xFFFFFFFEu) { st.has_caption_rgb = false; st.caption_rgb = 0; }
            else { st.has_caption_rgb = true; st.caption_rgb = ((val & 0xFFu) << 16) | (val & 0xFF00u) | ((val >> 16) & 0xFFu); }
        } else if (a == 38 /* DWMWA_SYSTEMBACKDROP_TYPE */ && val <= 4) st.backdrop = (uint8_t)val;
        else if (a == 1029 /* DWMWA_MICA_EFFECT */) st.mica = val != 0;
        if (!(st == before)) {
            if (it == glass_map.end()) {
                if (!tt::try_hash_insert_probe(glass_map)) return;
                glass_map.emplace(w->hwnd, st);
                __atomic_add_fetch(&glass_map_count, 1u, __ATOMIC_RELEASE);
            } else it->second = st;
            changed = true;
        }
    }
    if (changed && (__atomic_load_n(&w->ulw_flags, __ATOMIC_ACQUIRE) & (W_F_SHEET | W_F_BLUR))) glass_apply(w);
}
int tt_glass_test_off;   /* test hook (user32_msg.cpp TitaniaTestMsg 3) */
void tt_layered_compose(tt_window *w)
{
    if (!w) return;
    struct tt_wl_window *wl = __atomic_load_n(&w->wl, __ATOMIC_ACQUIRE);
    if (!wl) return;
    int a = 255; uint32_t key = ~0u; bool pa = false;
    if (w->exstyle & WS_EX_LAYERED_) {
        uint8_t lws = __atomic_load_n(&w->lw_state, __ATOMIC_ACQUIRE);
        if (lws == 1) {
            uint8_t lwf = __atomic_load_n(&w->lw_flags, __ATOMIC_ACQUIRE);
            if (lwf & LWA_ALPHA_) a = __atomic_load_n(&w->lw_alpha, __ATOMIC_RELAXED);
            if (lwf & LWA_COLORKEY_) key = w->lw_key & 0xFFFFFF;
        } else if (lws == 2) {
            if (w->ulw_flags & ULW_ALPHA_) { a = w->ulw_alpha; pa = w->ulw_pixel_alpha; }
            if (w->ulw_flags & ULW_COLORKEY_) key = w->ulw_key & 0xFFFFFF;
        }
    }
    uint8_t uf = __atomic_load_n(&w->ulw_flags, __ATOMIC_ACQUIRE);
    if (uf & (W_F_SHEET | W_F_BLUR)) {
        pixman_region32_t solid;   /* layered children, non-client area (scrollbars), and non-margin interior stay opaque */
        pixman_region32_init(&solid);
        layers_below(w, false, &solid);
        RECT sr; tt_window_surface_rect(w, &sr);
        int sw = (int)(sr.right - sr.left), sh = (int)(sr.bottom - sr.top);
        LONG cx, cy; tt_window_client_origin(w, &cx, &cy);
        RECT cr = tt_rect_load(&w->client);
        int cw = std::max<int>(0, (int)(cr.right - cr.left)), ch = std::max<int>(0, (int)(cr.bottom - cr.top));
        int cl = (int)(cx - sr.left), ct = (int)(cy - sr.top);
        if (sw > 0 && sh > 0 && (cl > 0 || ct > 0 || cl + cw < sw || ct + ch < sh)) {
            pixman_region32_t nc, cli;
            pixman_region32_init_rect(&nc, 0, 0, (unsigned)sw, (unsigned)sh);
            pixman_region32_init_rect(&cli, cl, ct, (unsigned)cw, (unsigned)ch);
            pixman_region32_subtract(&nc, &nc, &cli);
            pixman_region32_union(&solid, &solid, &nc);
            pixman_region32_fini(&nc);
            pixman_region32_fini(&cli);
        }
        if (!(uf & W_F_BLUR) && (uf & W_F_SHEET)) {
            int32_t m[4] = {};
            if (__atomic_load_n(&glass_map_count, __ATOMIC_ACQUIRE)) {
                tt::SysvScopedLock lk(glass_lock);
                if (auto it = glass_map.find(w->hwnd); it != glass_map.end()) memcpy(m, it->second.m, sizeof m);
            }
            if ((m[0] | m[1] | m[2] | m[3]) >= 0) {
                int64_t ix1 = (int64_t)cl + m[0], iy1 = (int64_t)ct + m[2];
                int64_t ix2 = (int64_t)cl + cw - m[1], iy2 = (int64_t)ct + ch - m[3];
                if (ix1 < ix2 && iy1 < iy2)
                    pixman_region32_union_rect(&solid, &solid, (int)ix1, (int)iy1, (unsigned)(ix2 - ix1), (unsigned)(iy2 - iy1));
            }
        }
        if (__builtin_expect(tt_glass_test_off, 0)) { tt_glass_test_off = 0; static const int32_t z[4] = {}; tt_window_set_glass_margins(w, z); }
        tt_wl_set_glass(wl, &solid);
        pixman_region32_fini(&solid);
    }
    pixman_region32_t clip;
    bool has = region_in_buffer(w, &clip);
    pixman_region32_t layers;
    if (tt_window_hidden_layer(w, false, &layers)) {
        if (has) { pixman_region32_intersect(&layers, &layers, &clip); pixman_region32_fini(&clip); }
        clip = layers; has = true;
    }
    tt_wl_set_compose(wl, a, key, has ? &clip : nullptr, pa);
    if (has) pixman_region32_fini(&clip);
    tt_layered_sync_input_region(w);
}
static tt_window *layered_toplevel(tt_window *w)
{
    for (int d = 0; d < 64 && w && tt_is_child(w); d++) {
        tt_window *p = tt_window_get(w->parent);
        if (!p) break;
        w = p;
    }
    return w;
}
/* Commit a compose-only change on an already-drawn layered window off-lock: use wp_alpha_modifier_v1
 * when only constant alpha changed, otherwise re-present the existing GDI surface backing. */
static void layered_commit_compose(tt_window *w, bool alpha_only)
{
    tt_window *top = layered_toplevel(w);
    if (!top) return;
    struct tt_wl_window *wl = __atomic_load_n(&top->wl, __ATOMIC_ACQUIRE);
    if (alpha_only && top == w && wl && tt_wl_commit_alpha(wl)) return;
    tt_gdi_window_glass(top->hwnd, tt_window_glass(top) == 1);
}
void tt_layered_exstyle(tt_window *w, DWORD old_ex)
{
    DWORD cur_ex = w->exstyle;
    DWORD diff = old_ex ^ cur_ex;
    if (!(diff & WS_EX_LAYERED_)) {
        if ((diff & WS_EX_TRANSPARENT_) && (cur_ex & WS_EX_LAYERED_))
            tt_layered_sync_input_region(w);
        return;
    }
    bool px_chg = false, ca_chg = false;
    if (!(cur_ex & WS_EX_LAYERED_)) {
        uint8_t lws = __atomic_load_n(&w->lw_state, __ATOMIC_ACQUIRE);
        uint8_t lwf = __atomic_load_n(&w->lw_flags, __ATOMIC_ACQUIRE);
        uint8_t lwa = __atomic_load_n(&w->lw_alpha, __ATOMIC_RELAXED);
        if (tt_is_child(w)) {
            px_chg = lws != 0;
        } else if (lws == 1) {
            px_chg = (lwf & LWA_COLORKEY_) != 0;
            ca_chg = (lwf & LWA_ALPHA_) && lwa < 255;
        } else if (lws == 2) {
            uint8_t uf = __atomic_load_n(&w->ulw_flags, __ATOMIC_ACQUIRE);
            px_chg = ((uf & ULW_ALPHA_) && w->ulw_pixel_alpha) ||
                     (uf & (ULW_COLORKEY_ | W_F_SHEET | W_F_BLUR)) ||
                     (cur_ex & 0x00200000u /* WS_EX_NOREDIRECTIONBITMAP */);
            ca_chg = (uf & ULW_ALPHA_) && w->ulw_alpha < 255;
        } else if (!(__atomic_load_n(&w->ulw_flags, __ATOMIC_ACQUIRE) & W_F_LATE)) {
            px_chg = true;
        }
        /* Win11: removing WS_EX_LAYERED resets attributes (GetLayeredWindowAttributes fails),
         * while alpha==0 click-through persists until SetWindowPos/SWP_FRAMECHANGED (input.c:4579). */
        bool zero_alpha = lws == 1 && (lwf & LWA_ALPHA_) && lwa == 0;
        __atomic_store_n(&w->lw_flags, zero_alpha ? (uint8_t)0x80u : (uint8_t)0u, __ATOMIC_RELEASE);
        __atomic_store_n(&w->lw_state, 0, __ATOMIC_RELEASE);
        __atomic_store_n(&w->lw_alpha, 0, __ATOMIC_RELAXED);
        w->lw_key = 0;
    } else {
        __atomic_and_fetch(&w->lw_flags, (uint8_t)(LWA_ALPHA_ | LWA_COLORKEY_), __ATOMIC_RELEASE);
        __atomic_or_fetch(&w->ulw_flags, W_F_LATE, __ATOMIC_RELEASE);
    }
    tt_gdi_lock_update_changed(w->hwnd);
    tt_xembed_relayout();   /* children of other processes: whether what they draw shows */
    tt_layered_compose(w);
    if (tt_is_child(w)) {
        if (tt_window *top = layered_toplevel(w); top && top != w) tt_layered_compose(top);
    }
    if (px_chg || ca_chg) layered_commit_compose(w, !px_chg);
}
static WINAPI BOOL tt_SetLayeredWindowAttributes(HWND h, DWORD key, BYTE alpha, DWORD flags)
{
    tt_window *w = tt_window_get(h);
    if (!w) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    if (!(w->exstyle & WS_EX_LAYERED_)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    /* only the constant alpha changes (a fade): the compositor applies it, nothing is repainted (review 99
     * L3: every call repainted the whole window, a fade animation each frame) */
    bool alpha_only = __atomic_load_n(&w->lw_state, __ATOMIC_ACQUIRE) == 1 && (flags & (LWA_ALPHA_ | LWA_COLORKEY_)) == w->lw_flags && (!(flags & LWA_COLORKEY_) || key == w->lw_key);
    bool first = __atomic_load_n(&w->lw_state, __ATOMIC_ACQUIRE) != 1;
    /* only what the flags name changes; both start at 0 (Windows since Vista) */
    if (flags & LWA_ALPHA_) __atomic_store_n(&w->lw_alpha, alpha, __ATOMIC_RELAXED);
    if (flags & LWA_COLORKEY_) w->lw_key = key;
    __atomic_store_n(&w->lw_flags, (uint8_t)(flags & (LWA_ALPHA_ | LWA_COLORKEY_)), __ATOMIC_RELEASE);
    __atomic_store_n(&w->lw_state, 1, __ATOMIC_RELEASE);
    if (first) { tt_gdi_lock_update_changed(h); tt_xembed_relayout(); }
    tt_layered_compose(w);
    if (alpha_only && w->wl && tt_wl_commit_alpha(w->wl)) return TRUE;
    redraw_all(h);
    return TRUE;
}
static WINAPI BOOL tt_GetLayeredWindowAttributes(HWND h, DWORD *key, BYTE *alpha, DWORD *flags)
{
    tt_window *w = tt_window_get(h);
    if (!w) { tt_set_last_error(tt_xwin_owner(h, NULL) ? ERROR_INVALID_PARAMETER : ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    /* not layered, not set up, or set up by UpdateLayeredWindow: nothing to tell */
    if (!(w->exstyle & WS_EX_LAYERED_) || __atomic_load_n(&w->lw_state, __ATOMIC_ACQUIRE) != 1) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if ((key && !tt_mem_writable(key, sizeof *key)) ||
        (alpha && !tt_mem_writable(alpha, sizeof *alpha)) ||
        (flags && !tt_mem_writable(flags, sizeof *flags))) {
        tt_set_last_error(ERROR_NOACCESS); return FALSE;
    }
    if (key) *key = w->lw_key;
    if (alpha) *alpha = w->lw_alpha;
    if (flags) *flags = w->lw_flags & (LWA_ALPHA_ | LWA_COLORKEY_);
    return TRUE;
}
/* UpdateLayeredWindow(Indirect): move/resize as asked, then the source bitmap becomes the window's content
 * (GTK 3 paints every window this way): ULW_ALPHA with AC_SRC_ALPHA premultiplied per-pixel alpha times the
 * constant alpha, ULW_COLORKEY a transparent colour, ULW_OPAQUE neither; dirty: only that part of the source */
HDC tt_gdi_ulw_dc(HWND h, bool size);   /* gdi_region.cpp */
extern "C" { void tt_gdi_window_resized(HWND hwnd); void tt_set_window_pos_rgn(HWND h, bool redraw); }
static BOOL update_layered(HWND h, POINT *pt, SIZE *sz, HDC src, POINT *spt, DWORD key, const BYTE *bf, DWORD flags, const RECT *dirty, bool indirect)
{
    tt_window *w = tt_window_get(h);
    if (!w) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    if (!(w->exstyle & WS_EX_LAYERED_) || __atomic_load_n(&w->lw_state, __ATOMIC_ACQUIRE) == 1 || (flags & ~(DWORD)(ULW_COLORKEY_ | ULW_ALPHA_ | ULW_OPAQUE_ | ULW_EX_NORESIZE_)) ||
        ((flags & ULW_EX_NORESIZE_) && !indirect)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if ((flags & ULW_ALPHA_) && !bf) { tt_set_last_error(31 /* ERROR_GEN_FAILURE */); return FALSE; }
    POINT pt_v = {}, spt_v = {};
    SIZE sz_v = {};
    BYTE bf_v[4] = {};
    RECT dirty_v = {};
    if ((pt && !tt_peek_copy(&pt_v, pt, sizeof pt_v)) ||
        (sz && !tt_peek_copy(&sz_v, sz, sizeof sz_v)) ||
        ((flags & ULW_ALPHA_) && !tt_peek_copy(bf_v, bf, sizeof bf_v)) ||
        (src && spt && !tt_peek_copy(&spt_v, spt, sizeof spt_v)) ||
        (src && dirty && !tt_peek_copy(&dirty_v, dirty, sizeof dirty_v))) {
        tt_set_last_error(ERROR_NOACCESS); return FALSE;
    }
    RECT wr = tt_rect_load(&w->rect);
    int cur_w = (int)(wr.right - wr.left), cur_h = (int)(wr.bottom - wr.top);
    if (sz && (sz_v.cx <= 0 || sz_v.cy <= 0)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if ((flags & ULW_EX_NORESIZE_) && sz && (sz_v.cx != cur_w || sz_v.cy != cur_h)) { tt_set_last_error(1462 /* ERROR_INCORRECT_SIZE */); return FALSE; }
    typedef int (WINAPI *rdc_t)(HWND, HDC);
    typedef BOOL (WINAPI *blt_t)(HDC, int, int, int, int, HDC, int, int, DWORD);
    bool resize = sz && !(flags & ULW_EX_NORESIZE_);
    if (pt || resize) {
        /* UpdateLayeredWindow moves/resizes silently without WM_WINDOWPOSCHANGING/CHANGED or invalidation (Win11). */
        int nx = pt ? pt_v.x : (int)wr.left;
        int ny = pt ? pt_v.y : (int)wr.top;
        int ncx = resize ? sz_v.cx : cur_w;
        int ncy = resize ? sz_v.cy : cur_h;
        int dw = ncx - cur_w, dh = ncy - cur_h;
        tt_rect_store(&w->rect, RECT{ nx, ny, nx + ncx, ny + ncy });
        if (dw || dh) {
            RECT nc = tt_rect_load(&w->client);
            nc.right = std::max(nc.left, nc.right + dw);
            nc.bottom = std::max(nc.top, nc.bottom + dh);
            tt_rect_store(&w->client, nc);
            tt_gdi_window_resized(h);
        }
        if (struct tt_wl_window *wl = __atomic_load_n(&w->wl, __ATOMIC_ACQUIRE); wl && !tt_is_child(w) && !w->wl_parked) {
            if (w->wl_popup) tt_wl_popup_update(wl);
            else if (!tt_wl_layer_update(wl) && !w->minimized) {
                if (dw || dh) {
                    RECT sr; tt_window_surface_rect(w, &sr);
                    tt_wl_set_app_size(wl, (int)(sr.right - sr.left), (int)(sr.bottom - sr.top),
                                       (w->style & 0x00040000u /* WS_THICKFRAME */) || w->fullscreen);
                } else {
                    tt_wl_popup_reposition_children(wl);
                }
            }
        }
    }
    bool drawn = __atomic_load_n(&w->lw_state, __ATOMIC_ACQUIRE) == 2;
    uint8_t old_uf = __atomic_load_n(&w->ulw_flags, __ATOMIC_ACQUIRE);
    bool has_drawn = drawn && (old_uf & ULW_F_DRAWN) != 0;
    int old_ca = (drawn && (old_uf & ULW_ALPHA_)) ? w->ulw_alpha : 255;
    bool old_pa = drawn && (old_uf & ULW_ALPHA_) && w->ulw_pixel_alpha;
    uint32_t old_key = (drawn && (old_uf & ULW_COLORKEY_)) ? (w->ulw_key & 0xFFFFFFu) : ~0u;
    DWORD mode = flags & (ULW_COLORKEY_ | ULW_ALPHA_ | ULW_OPAQUE_);
    if (!drawn || mode) {
        __atomic_and_fetch(&w->ulw_flags, (uint8_t)(W_F_LATE | W_F_SHEET | W_F_BLUR | (drawn ? ULW_F_DRAWN : 0)), __ATOMIC_ACQ_REL);
        __atomic_or_fetch(&w->ulw_flags, (uint8_t)mode, __ATOMIC_RELEASE);
        w->ulw_key = key;
        w->ulw_alpha = (flags & ULW_ALPHA_) ? bf_v[2] : 255;                   /* BLENDFUNCTION.SourceConstantAlpha */
        w->ulw_pixel_alpha = (flags & ULW_ALPHA_) && (bf_v[3] & 1);            /* AlphaFormat AC_SRC_ALPHA */
    }
    __atomic_store_n(&w->lw_state, 2, __ATOMIC_RELEASE);
    if (!drawn) tt_xembed_relayout();
    tt_layered_compose(w);
    uint8_t new_uf = __atomic_load_n(&w->ulw_flags, __ATOMIC_ACQUIRE);
    int new_ca = (new_uf & ULW_ALPHA_) ? w->ulw_alpha : 255;
    bool new_pa = (new_uf & ULW_ALPHA_) && w->ulw_pixel_alpha;
    uint32_t new_key = (new_uf & ULW_COLORKEY_) ? (w->ulw_key & 0xFFFFFFu) : ~0u;
    bool px_same = (new_pa == old_pa && new_key == old_key);
    bool compose_chg = !px_same || (new_ca != old_ca);
    /* only moved, or no size before the first picture (recorded, sweep121 q1440.top.UpdateLayeredWindow.first_no_size) */
    if (!src || (!sz && !has_drawn)) {
        if (has_drawn && compose_chg) layered_commit_compose(w, px_same);
        return TRUE;
    }
    int cx = sz ? sz_v.cx : cur_w, cy = sz ? sz_v.cy : cur_h;
    RECT d = { 0, 0, cx, cy };
    if (dirty) { d.left = std::max(0L, (long)dirty_v.left); d.top = std::max(0L, (long)dirty_v.top); d.right = std::min((long)cx, (long)dirty_v.right); d.bottom = std::min((long)cy, (long)dirty_v.bottom); }
    if (d.right <= d.left || d.bottom <= d.top) {
        if (has_drawn && compose_chg) layered_commit_compose(w, px_same);
        return TRUE;
    }
    HDC wdc = tt_gdi_ulw_dc(h, sz != nullptr);
    if (!wdc) return FALSE;
    /* the first picture: what GDI left in the window's surface has no alpha (bug: a new surface's 0x00FFFFFF, outside
     * the dirty rectangle or a smaller source, added white to everything below the window). Not a child's: its pixels
     * live in the parent's surface (bug: a black block over the parent) */
    if (!(__atomic_fetch_or(&w->ulw_flags, ULW_F_DRAWN, __ATOMIC_ACQ_REL) & ULW_F_DRAWN) && w->ulw_pixel_alpha && !tt_is_child(w)) ((BOOL (WINAPI *)(HDC, int, int, int, int, DWORD))GDI_API("PatBlt"))(wdc, 0, 0, cx, cy, 0x42 /* BLACKNESS */);
    BOOL r = ((blt_t)GDI_API("BitBlt"))(wdc, d.left, d.top, d.right - d.left, d.bottom - d.top, src,
                                        (spt ? spt_v.x : 0) + d.left, (spt ? spt_v.y : 0) + d.top, 0x00CC0020 /* SRCCOPY */);
    ((rdc_t)U32_API("ReleaseDC"))(h, wdc);   /* presents */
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
    if (!info) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    ulwi u = {};
    if (!tt_peek_copy(&u.cb, info, sizeof u.cb)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    if (u.cb != sizeof(ulwi)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!tt_peek_copy(&u, info, sizeof u)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    return update_layered(h, u.pt, u.sz, u.src, u.spt, u.key, (const BYTE *)u.blend, u.flags, u.dirty, true);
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
        if (!tt_gdi_region_get(rgn, r)) { pixman_region32_fini(r); free(r); return 0; }
        ((BOOL (WINAPI *)(HANDLE))GDI_API("DeleteObject"))(rgn);
    }
    pthread_mutex_lock(&tt_wrgn_lock);   /* another thread's hit test may be reading the old one */
    pixman_region32_t *old = w->wrgn;
    w->wrgn = r;
    pthread_mutex_unlock(&tt_wrgn_lock);
    if (old) { pixman_region32_fini(old); free(old); }
    tt_layered_compose(w);
    tt_set_window_pos_rgn(h, redraw != FALSE);
    return 1;
}
static int region_kind(const pixman_region32_t *r)
{
    int n = pixman_region32_n_rects((pixman_region32_t *)r);
    return n == 0 ? 1 /* NULLREGION */ : n == 1 ? 2 /* SIMPLEREGION */ : 3 /* COMPLEXREGION */;
}
static WINAPI int tt_GetWindowRgn(HWND h, HANDLE rgn)
{
    if (!rgn) return 0;
    tt_window *w = tt_window_get(h);
    if (!w) { if (!tt_xwin_owner(h, NULL)) tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return 0; }
    /* a copy, set into rgn after tt_wrgn_lock is dropped: tt_gdi_region_set takes the GDI lock (lock order, as region_in_buffer) */
    pixman_region32_t copy; pixman_region32_init(&copy);
    pthread_mutex_lock(&tt_wrgn_lock);
    bool has = w->wrgn && pixman_region32_copy(&copy, w->wrgn);
    pthread_mutex_unlock(&tt_wrgn_lock);
    int k = has && tt_gdi_region_set(rgn, &copy) ? region_kind(&copy) : 0;   /* 0: ERROR (no window region) */
    pixman_region32_fini(&copy);
    return k;
}
static WINAPI int tt_GetWindowRgnBox(HWND h, RECT *r)
{
    if (!r) return 0;
    tt_window *w = tt_window_get(h);
    if (!w) { if (!tt_xwin_owner(h, NULL)) tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return 0; }
    pthread_mutex_lock(&tt_wrgn_lock);
    int k = 0;
    RECT box;
    if (w->wrgn) { pixman_box32_t *e = pixman_region32_extents(w->wrgn); box = { e->x1, e->y1, e->x2, e->y2 }; k = region_kind(w->wrgn); }
    pthread_mutex_unlock(&tt_wrgn_lock);
    if (k && !tt_poke_copy(r, &box, sizeof box)) { tt_set_last_error(ERROR_NOACCESS); return 0; }
    return k;
}
static WINAPI BOOL tt_GetWindowDisplayAffinity(HWND h, DWORD *a)
{
    auto gdw = (HWND (WINAPI *)(void))U32_API("GetDesktopWindow");
    if (gdw && h == gdw()) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    tt_window *w = tt_window_get(h);
    if (!w && !tt_xwin_owner(h, NULL)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    if (!a || !tt_mem_writable(a, sizeof *a)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    *a = w ? __atomic_load_n(&w->display_affinity, __ATOMIC_ACQUIRE) : 0u;
    return TRUE;
}
static WINAPI BOOL tt_SetWindowDisplayAffinity(HWND h, DWORD a)
{
    auto gdw = (HWND (WINAPI *)(void))U32_API("GetDesktopWindow");
    if (gdw && h == gdw()) { tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }
    tt_window *w = tt_window_get(h);
    if (!w) {
        tt_set_last_error(tt_xwin_owner(h, NULL) ? ERROR_ACCESS_DENIED : ERROR_INVALID_WINDOW_HANDLE);
        return FALSE;
    }
    if (tt_is_child(w)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (a != 0u /* WDA_NONE */ && a != 1u /* WDA_MONITOR */ && a != 0x11u /* WDA_EXCLUDEFROMCAPTURE */) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    __atomic_store_n(&w->display_affinity, a, __ATOMIC_RELEASE);
    return TRUE;
}
static WINAPI BOOL tt_IsWindowArranged(HWND h)
{
    tt_window *w = tt_window_get(h);
    if (!w) { if (!tt_xwin_owner(h, NULL)) tt_set_last_error(1400 /* ERROR_INVALID_WINDOW_HANDLE */); return FALSE; }
    if (!w->visible || w->minimized || w->maximized || w->fullscreen || tt_is_child(w)) return FALSE;
    return __atomic_load_n(&w->tiled, __ATOMIC_RELAXED) ? TRUE : FALSE;
}
static bool foreign_parent_nrb(tt_window *w)
{
    HWND cur = (tt_is_child(w) && !(w->exstyle & WS_EX_LAYERED_)) ? w->parent : nullptr;
    for (int d = 0; cur && d < 64; d++) {
        if (tt_window *p = tt_window_get(cur)) {
            if (!tt_is_child(p) || (p->exstyle & WS_EX_LAYERED_)) return tt_window_draws_nowhere(p);
            cur = p->parent;
        } else {
            tt_xwin_info i;
            if (!tt_xwin_query(cur, &i)) return false;
            bool is_child = tt_is_child_style(i.style) || ((i.style & 0x40000000u /* WS_CHILD */) && i.parent);
            if (!is_child || (i.exstyle & WS_EX_LAYERED_))
                return (i.exstyle & 0x00200000u /* WS_EX_NOREDIRECTIONBITMAP */) != 0;
            cur = (HWND)(uintptr_t)i.parent;
        }
    }
    return false;
}
/* drawing helpers: they draw through gdi32, whose device contexts are still placeholders */
static WINAPI BOOL tt_PrintWindow(HWND h, HDC dc, UINT flags)
{
    if (!h) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    tt_window *w = tt_window_get(h);
    if (!w && !tt_xwin_owner(h, NULL)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    if (flags & ~3u /* ~(PW_CLIENTONLY | PW_RENDERFULLCONTENT) */) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!dc) return TRUE;
    typedef DWORD (WINAPI *got_t)(HANDLE);
    typedef BOOL (WINAPI *pb_t)(HDC, int, int, int, int, DWORD);
    typedef BOOL (WINAPI *bb_t)(HDC, int, int, int, int, HDC, int, int, DWORD);
    typedef HDC (WINAPI *gdc_t)(HWND);
    typedef int (WINAPI *rdc_t)(HWND, HDC);
    typedef BOOL (WINAPI *isvis_t)(HWND);
    typedef BOOL (WINAPI *rdw_t)(HWND, const RECT *, void *, UINT);
    typedef LRESULT (WINAPI *sm_t)(HWND, UINT, WPARAM, LPARAM);
    typedef HBRUSH (WINAPI *gscb_t)(int);
    typedef int (WINAPI *fr_t)(HDC, const RECT *, HBRUSH);
    auto pGot = (got_t)GDI_API("GetObjectType");
    DWORD dctype = pGot ? pGot((HANDLE)dc) : 0;
    if ((flags & 2u /* PW_RENDERFULLCONTENT */) && (dctype == 4 /* OBJ_METADC */ || dctype == 12 /* OBJ_ENHMETADC */))
        return FALSE;
    if (!w) {
        if (!tt_xwin_owner(h, NULL)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
        return tt_user32::xproc_print_window(h, dc, flags) ? TRUE : FALSE;
    }
    bool client_only = (flags & 1u /* PW_CLIENTONLY */) != 0;
    bool vis = ((isvis_t)U32_API("IsWindowVisible"))(h) != 0;
    RECT pr = client_only ? tt_rect_load(&w->client) : tt_rect_load(&w->rect);
    int rw = pr.right - pr.left;
    int rh = pr.bottom - pr.top;
    if (rw < 0) rw = 0;
    if (rh < 0) rh = 0;
    if (w->minimized) {
        if (flags == 3u /* PW_CLIENTONLY | PW_RENDERFULLCONTENT */) return FALSE;
        ((rdw_t)U32_API("RedrawWindow"))(h, nullptr, nullptr, 0x0001 | 0x0400 /* RDW_INVALIDATE | RDW_FRAME */);
        ((sm_t)U32_API("SendMessageW"))(h, 0x000F /* WM_PAINT */, 0, 0);
        if (!client_only && rw > 0 && rh > 0) {
            RECT r = { 0, 0, rw, rh };
            HBRUSH br = ((gscb_t)U32_API("GetSysColorBrush"))(15 /* COLOR_BTNFACE */);
            if (br) ((fr_t)U32_API("FillRect"))(dc, &r, br);
        }
        return TRUE;
    }
    if (!vis) {
        tt_window_clear_erase(w);
        ((rdw_t)U32_API("RedrawWindow"))(h, nullptr, nullptr, 0x0001 | 0x0020 | 0x0400 /* RDW_INVALIDATE | RDW_NOERASE | RDW_FRAME */);
        ((sm_t)U32_API("SendMessageW"))(h, 0x000F /* WM_PAINT */, 0, 0);
        auto pPb = (pb_t)GDI_API("PatBlt");
        if (rw > 0 && rh > 0 && pPb) pPb(dc, 0, 0, rw, rh, 0x00000042 /* BLACKNESS */);
        return TRUE;
    }
    ((rdw_t)U32_API("RedrawWindow"))(h, nullptr, nullptr, 0x0001 | 0x0004 | 0x0400 /* RDW_INVALIDATE | RDW_ERASE | RDW_FRAME */);
    ((sm_t)U32_API("SendMessageW"))(h, 0x000F /* WM_PAINT */, 0, 0);
    w = tt_window_get(h);
    if (w && dctype != 4 && dctype != 12 && rw > 0 && rh > 0) {
        bool ulw_drawn = (w->exstyle & WS_EX_LAYERED_) &&
                         __atomic_load_n(&w->lw_state, __ATOMIC_ACQUIRE) == 2 &&
                         (__atomic_load_n(&w->ulw_flags, __ATOMIC_ACQUIRE) & ULW_F_DRAWN) != 0;
        bool no_redir = tt_window_draws_nowhere(w) || foreign_parent_nrb(w);
        if (no_redir && !((flags & 2u /* PW_RENDERFULLCONTENT */) && ulw_drawn)) {
            auto pPb = (pb_t)GDI_API("PatBlt");
            if (pPb) pPb(dc, 0, 0, rw, rh, 0x00000042 /* BLACKNESS */);
        } else if (ulw_drawn) {
            HDC src = tt_gdi_ulw_dc(h, false);
            if (src) {
                auto pBb = (bb_t)GDI_API("BitBlt");
                if (pBb) {
                    RECT wc = tt_rect_load(&w->client);
                    pBb(dc, 0, 0, rw, rh, src, client_only ? wc.left : 0, client_only ? wc.top : 0, 0x00CC0020 /* SRCCOPY */);
                }
                ((rdc_t)U32_API("ReleaseDC"))(h, src);
            }
        } else {
            HDC src = client_only ? ((gdc_t)U32_API("GetDC"))(h) : ((gdc_t)U32_API("GetWindowDC"))(h);
            if (src) {
                if (!client_only) {
                    /* Fill NC border in target DC before blitting if headless GetWindowDC leaves frame blank */
                    RECT r = { 0, 0, rw, rh };
                    HBRUSH br = ((gscb_t)U32_API("GetSysColorBrush"))(15 /* COLOR_BTNFACE */);
                    if (br) ((fr_t)U32_API("FillRect"))(dc, &r, br);
                }
                auto pBb = (bb_t)GDI_API("BitBlt");
                if (pBb) {
                    if (client_only) pBb(dc, 0, 0, rw, rh, src, 0, 0, 0x00CC0020 /* SRCCOPY */);
                    else {
                        /* Blit full window DC (or client area into its NC offset) */
                        HDC cdc = ((gdc_t)U32_API("GetDC"))(h);
                        if (cdc) {
                            RECT wc = tt_rect_load(&w->client);
                            int cw = wc.right - wc.left, ch = wc.bottom - wc.top;
                            if (cw > 0 && ch > 0) pBb(dc, wc.left, wc.top, cw, ch, cdc, 0, 0, 0x00CC0020 /* SRCCOPY */);
                            ((rdc_t)U32_API("ReleaseDC"))(h, cdc);
                        }
                    }
                }
                ((rdc_t)U32_API("ReleaseDC"))(h, src);
            }
        }
    }
    return TRUE;
}

/* LockWindowUpdate: one window at a time; unlocking repaints it (painting is not suppressed while it
 * is locked: Titania's windows are double-buffered, the final state is what shows) */
static pthread_mutex_t lock_update_lock = PTHREAD_MUTEX_INITIALIZER;
static HWND locked_window;
extern "C" void tt_gdi_lock_update_changed(HWND h);
extern "C" bool tt_is_window_update_locked(HWND h)
{
    HWND lw = __atomic_load_n(&locked_window, __ATOMIC_ACQUIRE);
    if (!lw || !h) return false;
    for (int d = 0; h && d < 64; d++) {
        if (h == lw) return true;
        tt_window *w = tt_window_get(h);
        if (!w) break;
        h = w->parent;
    }
    return false;
}
static WINAPI BOOL tt_LockWindowUpdate(HWND h)
{
    auto set_error = (void (WINAPI *)(DWORD))K32_API("SetLastError");
    pthread_mutex_lock(&lock_update_lock);
    if (!h) {
        HWND was = locked_window;
        __atomic_store_n(&locked_window, nullptr, __ATOMIC_RELEASE);
        pthread_mutex_unlock(&lock_update_lock);
        tt_window *ww = was ? tt_window_get(was) : nullptr;
        if (!ww) { set_error(87 /* ERROR_INVALID_PARAMETER */); return FALSE; }
        tt_gdi_lock_update_changed(was);
        if (!tt_window_is_unredirected_layered(ww))
            ((BOOL (WINAPI *)(HWND, const RECT *, void *, UINT))U32_API("RedrawWindow"))(was, nullptr, nullptr, 0x0001 | 0x0004 | 0x0080 | 0x0400);   /* INVALIDATE|ERASE|ALLCHILDREN|FRAME */
        return TRUE;
    }
    if (!tt_window_get(h)) { pthread_mutex_unlock(&lock_update_lock); set_error(1400 /* ERROR_INVALID_WINDOW_HANDLE */); return FALSE; }
    if (locked_window && tt_window_get(locked_window)) { pthread_mutex_unlock(&lock_update_lock); return FALSE; }   /* another window is locked */
    __atomic_store_n(&locked_window, h, __ATOMIC_RELEASE);
    pthread_mutex_unlock(&lock_update_lock);
    tt_gdi_lock_update_changed(h);
    return TRUE;
}
/* Windows replaces a hung window with a "not responding" ghost unless the process opts out; Titania
 * never ghosts windows (the compositor decides how to show a hung client), so there is nothing to turn off */
static WINAPI void tt_DisableProcessWindowsGhosting(void) {}

TT_EXPORTS("user32", user32_ext,
    TT_X(LockWindowUpdate), TT_X(DisableProcessWindowsGhosting),
    TT_X(LoadStringW), TT_X(LoadStringA),
    TT_X(LoadAcceleratorsW), TT_X(LoadAcceleratorsA), TT_X(CreateAcceleratorTableW), TT_X(DestroyAcceleratorTable), TT_X(CopyAcceleratorTableW),
    TT_X(TranslateAcceleratorW), { "TranslateAccelerator", (void *)tt_TranslateAcceleratorA }, TT_X(TranslateAcceleratorA),
    TT_X(GetKeyboardLayoutNameW), TT_X(GetKeyboardLayoutNameA), TT_X(GetLayeredWindowAttributes), TT_X(SetLayeredWindowAttributes), TT_X(SetWindowRgn),
    TT_X(UpdateLayeredWindow), TT_X(UpdateLayeredWindowIndirect),
    TT_X(GetWindowDisplayAffinity), TT_X(SetWindowDisplayAffinity),
    TT_X(GetWindowRgn), TT_X(GetWindowRgnBox), TT_X(IsWindowArranged), TT_X(PrintWindow))
