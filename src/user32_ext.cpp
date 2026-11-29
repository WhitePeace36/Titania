/*
 * user32: resources (strings, accelerators), the clipboard and smaller pieces. Menus are in menu.cpp.
 *
 * The clipboard is process-local for now: data set with SetClipboardData is there for
 * GetClipboardData (CF_TEXT and CF_UNICODETEXT convert into each other), listeners get
 * WM_CLIPBOARDUPDATE. Exchange with other Wayland clients is still to come.
 */
#include "user.h"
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

/* ------------------------------------------------------------------ clipboard */

namespace {
struct clip_entry { UINT fmt; HANDLE data; };
pthread_mutex_t clip_lock = PTHREAD_MUTEX_INITIALIZER;
std::vector<clip_entry> clip;
std::vector<HWND> clip_listeners;
std::vector<std::u16string> clip_names;   /* registered formats, 0xC000 + index */
HWND clip_owner, clip_open_wnd;
DWORD clip_open_tid;
DWORD clip_seq = 1;
}
#define CF_TEXT_ 1
#define CF_UNICODETEXT_ 13
#define CF_LOCALE_ 16
static void global_free(HANDLE h) { if (h) k32<HANDLE (WINAPI *)(HANDLE)>("GlobalFree")(h); }
static WINAPI BOOL tt_OpenClipboard(HWND h)
{
    DWORD me = k32<DWORD (WINAPI *)(void)>("GetCurrentThreadId")();
    tt::ScopedLock l(clip_lock);
    if (clip_open_tid && clip_open_tid != me) { tt_set_last_error(5 /* ERROR_ACCESS_DENIED */); return FALSE; }
    clip_open_tid = me; clip_open_wnd = h;
    return TRUE;
}
static HWND clip_viewer;                          /* the clipboard viewer chain (SetClipboardViewer) */
static void notify_listeners()
{
    std::vector<HWND> l;
    { tt::ScopedLock lk(clip_lock); l = clip_listeners; }
    typedef BOOL (WINAPI *pm_t)(HWND, UINT, WPARAM, LPARAM);
    for (HWND h : l) u32<pm_t>("PostMessageW")(h, 0x031D /* WM_CLIPBOARDUPDATE */, 0, 0);
    HWND viewer;
    { tt::ScopedLock lk(clip_lock); viewer = clip_viewer; }
    if (viewer && tt_window_get(viewer)) u32<pm_t>("PostMessageW")(viewer, 0x0308 /* WM_DRAWCLIPBOARD */, 0, 0);
}
static bool clip_changed;
static WINAPI BOOL tt_CloseClipboard(void)
{
    bool changed;
    {
        tt::ScopedLock l(clip_lock);
        if (!clip_open_tid) { tt_set_last_error(1418 /* ERROR_CLIPBOARD_NOT_OPEN */); return FALSE; }
        clip_open_tid = 0; clip_open_wnd = nullptr;
        changed = clip_changed; clip_changed = false;
    }
    if (changed) notify_listeners();
    return TRUE;
}
static WINAPI BOOL tt_EmptyClipboard(void)
{
    std::vector<clip_entry> old;
    {
        tt::ScopedLock l(clip_lock);
        if (!clip_open_tid) { tt_set_last_error(1418); return FALSE; }
        old.swap(clip);
        clip_owner = clip_open_wnd; clip_seq++; clip_changed = true;
    }
    for (clip_entry &e : old) global_free(e.data);
    return TRUE;
}
static WINAPI HANDLE tt_SetClipboardData(UINT fmt, HANDLE h)
{
    HANDLE old = nullptr;
    {
        tt::ScopedLock l(clip_lock);
        if (!clip_open_tid) { tt_set_last_error(1418); return nullptr; }
        for (clip_entry &e : clip) if (e.fmt == fmt) { old = e.data; e.data = h; goto done; }
        clip.push_back({ fmt, h });
    done:
        clip_seq++; clip_changed = true;
    }
    if (old && old != h) global_free(old);
    return h;
}
static HANDLE clip_find(UINT fmt) { for (clip_entry &e : clip) if (e.fmt == fmt) return e.data; return nullptr; }
/* CF_TEXT from CF_UNICODETEXT and back: converted once and kept */
static HANDLE synthesize(UINT want)
{
    UINT from = want == CF_TEXT_ ? CF_UNICODETEXT_ : want == CF_UNICODETEXT_ ? CF_TEXT_ : 0;
    HANDLE src = from ? clip_find(from) : nullptr;
    if (!src) return nullptr;
    typedef void *(WINAPI *gl_t)(HANDLE); typedef BOOL (WINAPI *gu_t)(HANDLE); typedef HANDLE (WINAPI *ga_t)(UINT, SIZE_T);
    void *p = k32<gl_t>("GlobalLock")(src);
    if (!p) return nullptr;
    HANDLE out;
    if (want == CF_TEXT_) {
        tt::U8 s((const WCHAR *)p); size_t n = strlen(s.c_str()) + 1;
        out = k32<ga_t>("GlobalAlloc")(2 /* GMEM_MOVEABLE */, n);
        void *d = k32<gl_t>("GlobalLock")(out); memcpy(d, s.c_str(), n); k32<gu_t>("GlobalUnlock")(out);
    } else {
        tt::U16 s((const char *)p); size_t n = (tt_wcslen(s.c_str()) + 1) * 2;
        out = k32<ga_t>("GlobalAlloc")(2, n);
        void *d = k32<gl_t>("GlobalLock")(out); memcpy(d, s.c_str(), n); k32<gu_t>("GlobalUnlock")(out);
    }
    k32<gu_t>("GlobalUnlock")(src);
    clip.push_back({ want, out });
    return out;
}
static WINAPI HANDLE tt_GetClipboardData(UINT fmt)
{
    tt::ScopedLock l(clip_lock);
    if (!clip_open_tid) { tt_set_last_error(1418); return nullptr; }
    HANDLE h = clip_find(fmt);
    return h ? h : synthesize(fmt);
}
static WINAPI BOOL tt_IsClipboardFormatAvailable(UINT fmt)
{
    tt::ScopedLock l(clip_lock);
    if (clip_find(fmt)) return TRUE;
    return (fmt == CF_TEXT_ && clip_find(CF_UNICODETEXT_)) || (fmt == CF_UNICODETEXT_ && clip_find(CF_TEXT_));
}
static WINAPI int tt_CountClipboardFormats(void) { tt::ScopedLock l(clip_lock); return (int)clip.size(); }
static WINAPI UINT tt_EnumClipboardFormats(UINT fmt)
{
    tt::ScopedLock l(clip_lock);
    tt_set_last_error(0);
    if (!clip_open_tid) { tt_set_last_error(1418); return 0; }
    if (!fmt) return clip.empty() ? 0 : clip[0].fmt;
    for (size_t k = 0; k + 1 < clip.size(); k++) if (clip[k].fmt == fmt) return clip[k + 1].fmt;
    return 0;
}
static WINAPI UINT tt_RegisterClipboardFormatW(LPCWSTR name)
{
    if (!name || !*name) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    std::u16string n = (const char16_t *)name;
    tt::ScopedLock l(clip_lock);
    for (size_t k = 0; k < clip_names.size(); k++) {
        const std::u16string &c = clip_names[k];
        if (c.size() == n.size() && std::equal(c.begin(), c.end(), n.begin(), [](char16_t a, char16_t b) { return towlower(a) == towlower(b); })) return (UINT)(0xC000 + k);
    }
    clip_names.push_back(n);
    return (UINT)(0xC000 + clip_names.size() - 1);
}
static WINAPI UINT tt_RegisterClipboardFormatA(LPCSTR name) { tt::U16 w(name); return tt_RegisterClipboardFormatW(w.c_str()); }
static WINAPI int tt_GetClipboardFormatNameW(UINT fmt, LPWSTR buf, int n)
{
    tt::ScopedLock l(clip_lock);
    if (fmt < 0xC000 || fmt - 0xC000 >= clip_names.size() || !buf || n <= 0) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    const std::u16string &s = clip_names[fmt - 0xC000];
    int len = (int)s.size() < n - 1 ? (int)s.size() : n - 1;
    memcpy(buf, s.data(), (size_t)len * 2); buf[len] = 0;
    return len;
}
static WINAPI int tt_GetClipboardFormatNameA(UINT fmt, LPSTR buf, int n)
{
    WCHAR w[256];
    if (!tt_GetClipboardFormatNameW(fmt, w, 256) || !buf || n <= 0) return 0;
    tt_utf16_to_utf8(w, -1, buf, n);
    return (int)strlen(buf);
}
static WINAPI DWORD tt_GetClipboardSequenceNumber(void) { tt::ScopedLock l(clip_lock); return clip_seq; }
static WINAPI HWND tt_GetClipboardOwner(void) { tt::ScopedLock l(clip_lock); return clip_owner; }
static WINAPI HWND tt_GetOpenClipboardWindow(void) { tt::ScopedLock l(clip_lock); return clip_open_wnd; }
static WINAPI BOOL tt_AddClipboardFormatListener(HWND h)
{
    if (!tt_window_get(h)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    tt::ScopedLock l(clip_lock);
    clip_listeners.push_back(h);
    return TRUE;
}
static WINAPI BOOL tt_RemoveClipboardFormatListener(HWND h)
{
    tt::ScopedLock l(clip_lock);
    for (size_t k = 0; k < clip_listeners.size(); k++) if (clip_listeners[k] == h) { clip_listeners.erase(clip_listeners.begin() + (long)k); return TRUE; }
    return FALSE;
}
/* the clipboard viewer chain (pre-Vista API): the first viewer gets WM_DRAWCLIPBOARD and passes it on */
static WINAPI HWND tt_SetClipboardViewer(HWND h)
{
    if (!tt_window_get(h)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return nullptr; }
    HWND prev;
    { tt::ScopedLock l(clip_lock); prev = clip_viewer; clip_viewer = h; }
    typedef LRESULT (WINAPI *sm_t)(HWND, UINT, WPARAM, LPARAM);
    u32<sm_t>("SendMessageW")(h, 0x0308 /* WM_DRAWCLIPBOARD */, 0, 0);
    return prev;
}
static WINAPI HWND tt_GetClipboardViewer(void) { tt::ScopedLock l(clip_lock); return clip_viewer; }
static WINAPI BOOL tt_ChangeClipboardChain(HWND remove, HWND next)
{
    HWND first;
    {
        tt::ScopedLock l(clip_lock);
        first = clip_viewer;
        if (remove == clip_viewer) clip_viewer = next;
    }
    if (!first || !tt_window_get(first) || first == remove) return FALSE;
    typedef LRESULT (WINAPI *sm_t)(HWND, UINT, WPARAM, LPARAM);
    return (BOOL)u32<sm_t>("SendMessageW")(first, 0x030D /* WM_CHANGECBCHAIN */, (WPARAM)remove, (LPARAM)next);
}

/* ------------------------------------------------------------------ smaller pieces */

static WINAPI DWORD tt_GetGuiResources(HANDLE p, DWORD flags) { (void)p; (void)flags; return 0; }
static WINAPI BOOL tt_GetKeyboardLayoutNameW(LPWSTR buf) { if (!buf) return FALSE; memcpy(buf, u"00000409", 18); return TRUE; }
static WINAPI BOOL tt_GetKeyboardLayoutNameA(LPSTR buf) { if (!buf) return FALSE; memcpy(buf, "00000409", 9); return TRUE; }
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

TT_EXPORTS("user32", user32_ext,
    TT_X(LoadStringW), TT_X(LoadStringA),
    TT_X(LoadAcceleratorsW), TT_X(LoadAcceleratorsA), TT_X(CreateAcceleratorTableW), TT_X(DestroyAcceleratorTable), TT_X(CopyAcceleratorTableW),
    TT_X(TranslateAcceleratorW), { "TranslateAccelerator", (void *)tt_TranslateAcceleratorW }, { "TranslateAcceleratorA", (void *)tt_TranslateAcceleratorW },
    TT_X(OpenClipboard), TT_X(CloseClipboard), TT_X(EmptyClipboard), TT_X(SetClipboardData), TT_X(GetClipboardData),
    TT_X(IsClipboardFormatAvailable), TT_X(CountClipboardFormats), TT_X(EnumClipboardFormats), TT_X(RegisterClipboardFormatW),
    TT_X(RegisterClipboardFormatA), TT_X(GetClipboardFormatNameW), TT_X(GetClipboardFormatNameA), TT_X(GetClipboardSequenceNumber),
    TT_X(GetClipboardOwner), TT_X(GetOpenClipboardWindow), TT_X(AddClipboardFormatListener), TT_X(GetClipboardViewer), TT_X(RemoveClipboardFormatListener),
    TT_X(SetClipboardViewer), TT_X(ChangeClipboardChain),
    TT_X(GetGuiResources), TT_X(GetKeyboardLayoutNameW), TT_X(GetKeyboardLayoutNameA), TT_X(GetLayeredWindowAttributes),
    TT_X(UpdateLayeredWindow), TT_X(UpdateLayeredWindowIndirect), TT_X(GetPointerDevices), TT_X(GetPointerDevice), TT_X(GetPointerType), TT_X(SkipPointerFrameMessages), TT_X(GetPointerPenInfo),
    TT_X(RegisterPointerDeviceNotifications), TT_X(CloseTouchInputHandle), TT_X(GetWindowDisplayAffinity), TT_X(SetWindowDisplayAffinity),
    TT_X(GetWindowRgn), TT_X(GetWindowRgnBox), TT_X(IsWindowArranged), TT_X(NotifyWinEvent), TT_X(RegisterHotKey), TT_X(UnregisterHotKey),
    TT_X(OemToCharBuffA), TT_X(OemToCharA), TT_X(CharToOemBuffW), TT_X(CharToOemW),
    TT_X(DdeInitializeW), TT_X(DdeUninitialize), TT_X(DdeConnect), TT_X(DdeDisconnect), TT_X(DdeGetLastError), TT_X(DdeCreateStringHandleW),
    TT_X(DdeFreeStringHandle), TT_X(DdeClientTransaction), TT_X(PrintWindow))
