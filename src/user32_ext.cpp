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
    int r = tt_utf16_to_utf8((const WCHAR *)w.c_str(), -1, buf, n);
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
    tt::U16 w(name); return tt_LoadAcceleratorsW(inst, w.c_str());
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

static WINAPI DWORD tt_GetGuiResources(HANDLE p, DWORD flags) { (void)p; (void)flags; return 0; }
/* the active layout's KLID ("00000407" for German), from the xkb keymap */
static WINAPI BOOL tt_GetKeyboardLayoutNameW(LPWSTR buf) { if (!buf) { tt_set_last_error(ERROR_NOACCESS); return FALSE; } return tt_kbd_name(NULL, buf); }
static WINAPI BOOL tt_GetKeyboardLayoutNameA(LPSTR buf)
{
    if (!buf) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    WCHAR w[9]; tt_kbd_name(NULL, w);
    for (int i = 0; i < 9; i++) buf[i] = (char)w[i];
    return TRUE;
}
static WINAPI BOOL tt_GetLayeredWindowAttributes(HWND h, DWORD *key, BYTE *alpha, DWORD *flags)
{
    tt_window *w = tt_window_get(h);
    if (!w || !(w->exstyle & 0x80000 /* WS_EX_LAYERED */)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (key) *key = 0; if (alpha) *alpha = 255; if (flags) *flags = 2 /* LWA_ALPHA */;
    return TRUE;
}
/* UpdateLayeredWindow: move/resize as asked, then the source bitmap becomes the window's content (GTK 3
 * paints every window this way). With ULW_ALPHA the premultiplied BGRA pixels go to the compositor as
 * ARGB8888, so shadows and rounded corners are transparent. */
static WINAPI BOOL tt_UpdateLayeredWindow(HWND h, HDC dst, POINT *pt, SIZE *sz, HDC src, POINT *spt, DWORD key, void *blend, DWORD flags)
{
    (void)dst; (void)key; (void)blend; (void)flags;
    tt_window *w = tt_window_get(h);
    if (!w) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    typedef BOOL (WINAPI *swp_t)(HWND, HWND, int, int, int, int, UINT);
    typedef HDC (WINAPI *gdc_t)(HWND);
    typedef int (WINAPI *rdc_t)(HWND, HDC);
    typedef BOOL (WINAPI *blt_t)(HDC, int, int, int, int, HDC, int, int, DWORD);
    if (pt || sz) {
        UINT f = 0x0004 /* SWP_NOZORDER */ | 0x0010 /* SWP_NOACTIVATE */ | (pt ? 0 : 0x0002 /* SWP_NOMOVE */) | (sz ? 0 : 0x0001 /* SWP_NOSIZE */);
        ((swp_t)tt_builtin_lookup("user32", "SetWindowPos"))(h, NULL, pt ? pt->x : 0, pt ? pt->y : 0, sz ? sz->cx : 0, sz ? sz->cy : 0, f);
    }
    if (!src) return TRUE;   /* only moved */
    /* ULW_ALPHA with AC_SRC_ALPHA: premultiplied per-pixel alpha, presented as ARGB */
    const BYTE *bf = (const BYTE *)blend;   /* BLENDFUNCTION { BlendOp, BlendFlags, SourceConstantAlpha, AlphaFormat } */
    if (w->wl) tt_wl_set_alpha(w->wl, (flags & 2) && bf && (bf[3] & 1));
    int cx = sz ? sz->cx : (int)(w->rect.right - w->rect.left), cy = sz ? sz->cy : (int)(w->rect.bottom - w->rect.top);
    HDC wdc = ((gdc_t)tt_builtin_lookup("user32", "GetWindowDC"))(h);
    if (!wdc) return FALSE;
    BOOL r = ((blt_t)tt_builtin_lookup("gdi32", "BitBlt"))(wdc, 0, 0, cx, cy, src, spt ? spt->x : 0, spt ? spt->y : 0, 0x00CC0020 /* SRCCOPY */);
    ((rdc_t)tt_builtin_lookup("user32", "ReleaseDC"))(h, wdc);   /* presents */
    return r;
}
/* UpdateLayeredWindowIndirect: the same with the arguments in a structure */
static WINAPI BOOL tt_UpdateLayeredWindowIndirect(HWND h, const void *info)
{
    struct ulwi { DWORD cb; HDC dst; POINT *pt; SIZE *sz; HDC src; POINT *spt; DWORD key; void *blend; DWORD flags; RECT *dirty; };
    const ulwi *u = (const ulwi *)info;
    if (!u) return FALSE;
    return tt_UpdateLayeredWindow(h, u->dst, u->pt, u->sz, u->src, u->spt, u->key, u->blend, u->flags);
}
/* pointer input: Titania delivers mouse and touch as window messages, not as pointer devices */
static WINAPI BOOL tt_GetPointerDevices(UINT32 *count, void *devs) { (void)devs; if (!count) return FALSE; *count = 0; return TRUE; }
static WINAPI BOOL tt_GetPointerDevice(HANDLE dev, void *info) { (void)dev; (void)info; tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
static WINAPI BOOL tt_GetPointerType(UINT32 id, int *type) { if (!type) return FALSE; *type = 4; /* PT_MOUSE */ (void)id; return TRUE; }
/* no pointer frames are queued (pointer IDs never exist), so there is nothing to skip */
static WINAPI BOOL tt_SkipPointerFrameMessages(UINT32 id) { (void)id; tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
static WINAPI BOOL tt_GetPointerPenInfo(UINT32 id, void *info) { (void)id; (void)info; tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
static WINAPI BOOL tt_RegisterPointerDeviceNotifications(HWND h, BOOL all) { (void)all; return tt_window_get(h) != nullptr; }
static WINAPI BOOL tt_CloseTouchInputHandle(HANDLE h) { (void)h; return TRUE; }
static WINAPI BOOL tt_GetWindowDisplayAffinity(HWND h, DWORD *a) { if (!tt_window_get(h) || !a) return FALSE; *a = 0; return TRUE; }
static WINAPI BOOL tt_SetWindowDisplayAffinity(HWND h, DWORD a) { (void)a; return tt_window_get(h) != nullptr; }
static WINAPI int tt_GetWindowRgn(HWND h, HANDLE r) { (void)h; (void)r; return 0; /* ERROR: no window region */ }
static WINAPI int tt_GetWindowRgnBox(HWND h, RECT *r) { (void)h; (void)r; return 0; }
static WINAPI BOOL tt_IsWindowArranged(HWND h) { (void)h; return FALSE; }
static WINAPI void tt_NotifyWinEvent(DWORD ev, HWND h, LONG obj, LONG child) { (void)ev; (void)h; (void)obj; (void)child; }
/* Wayland has no global hotkeys */
static WINAPI BOOL tt_RegisterHotKey(HWND h, int id, UINT mods, UINT vk) { (void)h; (void)id; (void)mods; (void)vk; tt_set_last_error(1409 /* ERROR_HOTKEY_ALREADY_REGISTERED */); return FALSE; }
static WINAPI BOOL tt_UnregisterHotKey(HWND h, int id) { (void)h; (void)id; tt_set_last_error(1419 /* ERROR_HOTKEY_NOT_REGISTERED */); return FALSE; }
/* OEM code page conversions: ASCII passes through, the rest becomes '?' (CP437 tables are not built in) */
static WINAPI BOOL tt_OemToCharBuffA(LPCSTR s, LPSTR d, DWORD n) { if (!s || !d) return FALSE; for (DWORD i = 0; i < n; i++) d[i] = (signed char)s[i] < 0 ? '?' : s[i]; return TRUE; }
static WINAPI BOOL tt_OemToCharA(LPCSTR s, LPSTR d) { if (!s || !d) return FALSE; return tt_OemToCharBuffA(s, d, (DWORD)strlen(s) + 1); }
static WINAPI BOOL tt_CharToOemBuffW(LPCWSTR s, LPSTR d, DWORD n) { if (!s || !d) return FALSE; for (DWORD i = 0; i < n; i++) d[i] = s[i] < 0x80 ? (char)s[i] : '?'; return TRUE; }
static WINAPI BOOL tt_CharToOemW(LPCWSTR s, LPSTR d) { if (!s || !d) return FALSE; return tt_CharToOemBuffW(s, d, (DWORD)tt_wcslen(s) + 1); }
/* DDE: no other DDE applications exist */
static WINAPI UINT tt_DdeInitializeW(DWORD *inst, void *cb, DWORD cmd, DWORD res) { (void)cb; (void)cmd; (void)res; if (!inst) return 0x4006; /* DMLERR_INVALIDPARAMETER */ *inst = 1; return 0; }
static WINAPI BOOL tt_DdeUninitialize(DWORD inst) { (void)inst; return TRUE; }
static WINAPI HANDLE tt_DdeConnect(DWORD inst, HANDLE svc, HANDLE topic, void *cc) { (void)inst; (void)svc; (void)topic; (void)cc; return nullptr; }
static WINAPI BOOL tt_DdeDisconnect(HANDLE c) { (void)c; return FALSE; }
static WINAPI UINT tt_DdeGetLastError(DWORD inst) { (void)inst; return 0x400A; /* DMLERR_NO_CONV_ESTABLISHED */ }
static WINAPI HANDLE tt_DdeCreateStringHandleW(DWORD inst, LPCWSTR s, int cp) { (void)inst; (void)cp; return s ? (HANDLE)(uintptr_t)0xDDE1 : nullptr; }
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
    TT_X(GetGuiResources), TT_X(GetKeyboardLayoutNameW), TT_X(GetKeyboardLayoutNameA), TT_X(GetLayeredWindowAttributes),
    TT_X(UpdateLayeredWindow), TT_X(UpdateLayeredWindowIndirect), TT_X(GetPointerDevices), TT_X(GetPointerDevice), TT_X(GetPointerType), TT_X(SkipPointerFrameMessages), TT_X(GetPointerPenInfo),
    TT_X(RegisterPointerDeviceNotifications), TT_X(CloseTouchInputHandle), TT_X(GetWindowDisplayAffinity), TT_X(SetWindowDisplayAffinity),
    TT_X(GetWindowRgn), TT_X(GetWindowRgnBox), TT_X(IsWindowArranged), TT_X(NotifyWinEvent), TT_X(RegisterHotKey), TT_X(UnregisterHotKey),
    TT_X(OemToCharBuffA), TT_X(OemToCharA), TT_X(CharToOemBuffW), TT_X(CharToOemW),
    TT_X(DdeInitializeW), TT_X(DdeUninitialize), TT_X(DdeConnect), TT_X(DdeDisconnect), TT_X(DdeGetLastError), TT_X(DdeCreateStringHandleW),
    TT_X(DdeFreeStringHandle), TT_X(DdeClientTransaction), TT_X(PrintWindow))
