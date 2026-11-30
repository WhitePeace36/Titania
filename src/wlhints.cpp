/*
 * user32's side of the optional Wayland window hints (wayland.cpp has the protocol objects):
 * test hooks (TITANIA_TEST_HOOKS=1) for the pointer warp and the hints a toplevel carries.
 */
#include "user.h"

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
 * inhibitor (0 none, 1 inactive, 2 active); -1 without hooks or
 * for a window without a Wayland toplevel */
static WINAPI int tt_TitaniaWlTestHints(HWND h, int what)
{
    tt_window *w = hooks_on() ? tt_window_get(h) : nullptr;
    if (!w || !w->wl) return -1;
    switch (what) {
    case 0: return tt_wl_test_content_type(w->wl);
    case 1: return tt_wl_test_inhibit(w->wl);
    }
    return -1;
}

TT_EXPORTS("user32", user32_wlhints, TT_X(TitaniaWlTestFakePointer), TT_X(TitaniaWlTestWarps), TT_X(TitaniaWlTestHints))
