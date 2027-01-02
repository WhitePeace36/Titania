/*
 * user32 calls real programs import that were unresolved (gen/import_census.py, docs/IMPORT_GAPS.md):
 * CloseWindow, DragDetect, SetDoubleClickTime, SetLastErrorEx, EnumDesktopWindows, OpenDesktopA and the
 * shutdown block reasons. They are built on the exported user32 calls.
 */
#include "user.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/sysv_lock.h"
#include "util/take_msg.h"
#include "util/try_alloc.h"
#include <map>
#include <strings.h>
#include <string>
#include <vector>
#include <new>

#define K32_API(name) ({ static void *tt_slot_ = nullptr; tt_cached_builtin(&tt_slot_, "kernel32", "" name); })
#define U32_API(name) ({ static void *tt_slot_ = nullptr; tt_cached_builtin(&tt_slot_, "user32", "" name); })
static void set_error(DWORD e) { ((void (WINAPI *)(DWORD))K32_API("SetLastError"))(e); }
constexpr DWORD ERROR_INVALID_WINDOW_HANDLE_ = 1400, ERROR_ACCESS_DENIED_ = 5;

/* CloseWindow minimizes (it never destroys) */
static WINAPI BOOL tt_CloseWindow(HWND h)
{
    if (!((BOOL (WINAPI *)(HWND))U32_API("IsWindow"))(h)) { set_error(ERROR_INVALID_WINDOW_HANDLE_); return FALSE; }
    if (!tt_window_get(h)) { set_error(ERROR_ACCESS_DENIED_); return FALSE; }   /* another process' window */
    ((BOOL (WINAPI *)(HWND, int))U32_API("ShowWindow"))(h, 6 /* SW_MINIMIZE */);
    return TRUE;
}

/* DragDetect: with the mouse captured, TRUE once the pointer leaves the SM_CXDRAG x SM_CYDRAG box around
 * pt, FALSE when the left button comes up first, is not held, or capture is lost. Windows compares raw
 * WM_MOUSEMOVE lParam coordinates directly against pt (verified by Wine user32:win test_DragDetect). */
static WINAPI BOOL tt_DragDetect(HWND h, POINT pt)
{
    if (!tt_window_get(h)) { set_error(ERROR_INVALID_WINDOW_HANDLE_); return FALSE; }
    auto metric = (int (WINAPI *)(int))U32_API("GetSystemMetrics");
    int dx = metric(68 /* SM_CXDRAG */), dy = metric(69 /* SM_CYDRAG */);
    auto peek = (BOOL (WINAPI *)(MSG *, HWND, UINT, UINT, UINT))U32_API("PeekMessageW");
    auto get_capture = (HWND (WINAPI *)(void))U32_API("GetCapture");
    auto get_ks = (SHORT (WINAPI *)(int))U32_API("GetKeyState");
    auto get_aks = (SHORT (WINAPI *)(int))U32_API("GetAsyncKeyState");
    auto lbutton_down = [&]() { return ((get_ks(0x01 /* VK_LBUTTON */) | get_aks(0x01)) & 0x8000) != 0; };
    if (!lbutton_down()) return FALSE;   /* Win11: DragDetect returns FALSE immediately if VK_LBUTTON is not down (win.c:13687) */
    ((HWND (WINAPI *)(HWND))U32_API("SetCapture"))(h);
    BOOL result = FALSE;
    for (bool done = false; !done; ) {
        MSG m;
        while (tt_user_take_msg(&m, nullptr, 0x0200, 0x020E /* WM_MOUSEFIRST..WM_MOUSELAST */)) {
            if (m.message == 0x0202 /* WM_LBUTTONUP */ || m.message == 0x0205 /* WM_RBUTTONUP */) { done = true; break; }
            if (m.message == 0x0200 /* WM_MOUSEMOVE */) {
                POINT p = { (short)(m.lParam & 0xFFFF), (short)((m.lParam >> 16) & 0xFFFF) };
                if (p.x <= pt.x - dx || p.x >= pt.x + dx || p.y <= pt.y - dy || p.y >= pt.y + dy) { result = TRUE; done = true; break; }
            }
        }
        if (done || get_capture() != h || !lbutton_down() || tt_user_quit_pending() || peek(&m, nullptr, 0x0012, 0x0012 /* WM_QUIT */, 0 /* PM_NOREMOVE */))
            break;
        ((BOOL (WINAPI *)(void))U32_API("WaitMessage"))();
    }
    if (get_capture() == h) ((BOOL (WINAPI *)(void))U32_API("ReleaseCapture"))();
    return result;
}

/* SetDoubleClickTime: 0 restores the default (500 ms), more than 5000 ms is 5000 */
extern UINT tt_double_click_time;
static WINAPI BOOL tt_SetDoubleClickTime(UINT ms)
{
    if (!ms) ms = 500;
    if (ms > 5000) ms = 5000;
    __atomic_store_n(&tt_double_click_time, ms, __ATOMIC_RELAXED);
    return TRUE;
}

/* SetLastErrorEx: the type (SLE_ERROR, SLE_MINORERROR, SLE_WARNING) is ignored, as on Windows */
static WINAPI __attribute__((no_stack_protector)) void tt_SetLastErrorEx(DWORD err, DWORD type) { (void)type; tt_set_last_error(err); }

static WINAPI HANDLE tt_OpenDesktopA(LPCSTR name, DWORD flags, BOOL inherit, DWORD access)
{
    WCHAR *w = nullptr;
    if (name) {
        std::string aname;
        bool oom = false;
        if (!tt_peek_guest_astr(name, aname, false, &oom)) {
            set_error(oom ? ERROR_NOT_ENOUGH_MEMORY : 998 /* ERROR_NOACCESS */);
            return nullptr;
        }
        if (aname.size() > (size_t)INT32_MAX) { set_error(ERROR_INVALID_PARAMETER); return nullptr; }
        w = tt_acp2w(aname.c_str(), (int)aname.size());   /* the ANSI code page (bug: UTF-8) */
        if (!w) { set_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    }
    HANDLE h = ((HANDLE (WINAPI *)(const WCHAR *, DWORD, BOOL, DWORD))U32_API("OpenDesktopW"))(w, flags, inherit, access);
    free(w);
    return h;
}

/* EnumDesktopWindows: the top-level windows of a desktop; all of Titania's windows are on the default
 * desktop (NULL is the calling thread's) */
typedef BOOL (WINAPI *wndenum_t)(HWND, LPARAM);
static bool desktop_name(HANDLE d, WCHAR *buf, DWORD len)
{
    DWORD need = 0;
    auto info = (BOOL (WINAPI *)(HANDLE, int, void *, DWORD, DWORD *))U32_API("GetUserObjectInformationW");
    WCHAR type[32];
    if (!info(d, 3 /* UOI_TYPE */, type, sizeof type, &need) || std::u16string((const char16_t *)type) != u"Desktop") return false;
    return info(d, 2 /* UOI_NAME */, buf, len, &need);
}
static WINAPI BOOL tt_EnumDesktopWindows(HANDLE desk, wndenum_t fn, LPARAM lp)
{
    bool other_desk = false;
    if (desk) {
        WCHAR name[64], mine[64];
        if (!desktop_name(desk, name, sizeof name)) { set_error(ERROR_INVALID_HANDLE); return FALSE; }
        HANDLE cur = ((HANDLE (WINAPI *)(DWORD))U32_API("GetThreadDesktop"))(((DWORD (WINAPI *)(void))K32_API("GetCurrentThreadId"))());
        if (!desktop_name(cur, mine, sizeof mine)) {
            other_desk = true;
        } else {
            tt::U8 nu(name), mu(mine);
            if (!nu.c_str() || !mu.c_str()) { set_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
            if (strcasecmp(nu.c_str(), mu.c_str())) other_desk = true;
        }
    }
    if (!fn) { set_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (other_desk) return TRUE;   /* no windows on it */
    return ((BOOL (WINAPI *)(wndenum_t, LPARAM))U32_API("EnumWindows"))(fn, lp);
}

/* ShutdownBlockReasonCreate/Destroy/Query: a reason string per window of this process, shown by Windows
 * when the session ends while the program blocks it (Titania gets no such request; the reasons are kept) */
static pthread_mutex_t sbr_lock = PTHREAD_MUTEX_INITIALIZER;
static std::map<HWND, std::u16string> *sbr;
static uint32_t sbr_live = 0;

extern "C" void tt_user32_more_window_destroyed(HWND h)
{
    if (!h || !__atomic_load_n(&sbr_live, __ATOMIC_ACQUIRE)) return;
    tt::SysvScopedLock l(sbr_lock);
    if (sbr) {
        sbr->erase(h);
        __atomic_store_n(&sbr_live, sbr->empty() ? 0u : 1u, __ATOMIC_RELEASE);
    }
}
static WINAPI BOOL tt_ShutdownBlockReasonCreate(HWND h, const WCHAR *reason)
{
    if (!((BOOL (WINAPI *)(HWND))U32_API("IsWindow"))(h)) { set_error(ERROR_INVALID_WINDOW_HANDLE_); return FALSE; }
    if (!tt_window_get(h)) { set_error(ERROR_ACCESS_DENIED_); return FALSE; }
    if (!reason) { set_error(ERROR_INVALID_PARAMETER); return FALSE; }
    std::u16string text;
    bool oom = false;
    if (!tt_peek_guest_wstr(reason, text, false, &oom)) {
        set_error(oom ? ERROR_NOT_ENOUGH_MEMORY : 998 /* ERROR_NOACCESS */);
        return FALSE;
    }
    tt::SysvScopedLock l(sbr_lock);
    if (!sbr) {
        sbr = new (std::nothrow) std::map<HWND, std::u16string>;
        if (!sbr) { set_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    }
    auto it = sbr->find(h);
    if (it != sbr->end()) {
        it->second = std::move(text);
    } else {
        if (!tt::try_alloc_probe(sizeof(std::pair<const HWND, std::u16string>) + 64u)) {
            set_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        sbr->emplace(h, std::move(text));
    }
    __atomic_store_n(&sbr_live, 1u, __ATOMIC_RELEASE);
    return TRUE;
}
static WINAPI BOOL tt_ShutdownBlockReasonDestroy(HWND h)
{
    if (!((BOOL (WINAPI *)(HWND))U32_API("IsWindow"))(h)) { set_error(ERROR_INVALID_WINDOW_HANDLE_); return FALSE; }
    if (!tt_window_get(h)) { set_error(ERROR_ACCESS_DENIED_); return FALSE; }
    tt::SysvScopedLock l(sbr_lock);
    BOOL ok = sbr && sbr->erase(h) ? TRUE : FALSE;
    __atomic_store_n(&sbr_live, (sbr && !sbr->empty()) ? 1u : 0u, __ATOMIC_RELEASE);
    return ok;
}
/* buf NULL: *len gets the length with the terminator; too small: ERROR_INSUFFICIENT_BUFFER and the length */
static WINAPI BOOL tt_ShutdownBlockReasonQuery(HWND h, WCHAR *buf, DWORD *len)
{
    if (!((BOOL (WINAPI *)(HWND))U32_API("IsWindow"))(h)) { set_error(ERROR_INVALID_WINDOW_HANDLE_); return FALSE; }
    if (!len) { set_error(ERROR_INVALID_PARAMETER); return FALSE; }
    DWORD cap = 0;
    if (!tt_peek_copy(&cap, len, sizeof(DWORD)) || !tt_mem_writable(len, sizeof(DWORD))) {
        set_error(998 /* ERROR_NOACCESS */);
        return FALSE;
    }
    std::u16string text;
    {
        tt::SysvScopedLock l(sbr_lock);
        auto it = sbr ? sbr->find(h) : decltype(sbr->end())();
        if (!sbr || it == sbr->end()) return FALSE;
        if (!tt::try_str_reserve(text, it->second.size())) {
            set_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        text.assign(it->second);
    }
    if (text.size() >= (size_t)UINT32_MAX) { set_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    DWORD need = (DWORD)(text.size() + 1u);
    if (!buf) {
        if (!tt_poke(len, need)) { set_error(998 /* ERROR_NOACCESS */); return FALSE; }
        return TRUE;
    }
    if (cap < need) {
        if (!tt_poke(len, need)) { set_error(998 /* ERROR_NOACCESS */); return FALSE; }
        set_error(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    size_t bytes = 0;
    if (!tt::checked_mul((size_t)need, sizeof(WCHAR), &bytes) ||
        !tt_mem_writable(buf, bytes) ||
        !tt_poke_copy(buf, text.c_str(), bytes) ||
        !tt_poke(len, need)) {
        set_error(998 /* ERROR_NOACCESS */);
        return FALSE;
    }
    return TRUE;
}

TT_EXPORTS("user32", user32_more,
    TT_X(CloseWindow), TT_X(DragDetect), TT_X(SetDoubleClickTime), TT_X(SetLastErrorEx), TT_X(OpenDesktopA), TT_X(EnumDesktopWindows),
    TT_X(ShutdownBlockReasonCreate), TT_X(ShutdownBlockReasonDestroy), TT_X(ShutdownBlockReasonQuery))
