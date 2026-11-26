/* user32/gdi32 shared definitions (Win32 window manager on Wayland) */
#pragma once
#include "hc.h"

typedef uint16_t ATOM;
typedef struct { LONG left, top, right, bottom; } RECT;
typedef struct { LONG x, y; } POINT;
typedef struct { LONG cx, cy; } SIZE;
typedef struct { HWND hwnd; UINT message; WPARAM wParam; LPARAM lParam; DWORD time; POINT pt; DWORD lPrivate; } MSG;
typedef LRESULT (WINAPI *WNDPROC)(HWND, UINT, WPARAM, LPARAM);

typedef struct hc_class {
    WCHAR name[128];
    ATOM atom;
    WNDPROC proc;
    UINT style;
    int cls_extra, wnd_extra;
    HINSTANCE inst;
    HICON icon, icon_sm;
    HCURSOR cursor;
    HBRUSH background;
    bool unicode;
    uint8_t *extra;
    struct hc_class *next;
} hc_class;

struct hc_wl_window;

typedef struct hc_window {
    HWND hwnd;
    hc_class *cls;
    WNDPROC proc;
    DWORD style, exstyle;
    HWND parent, owner;
    WCHAR *title;
    RECT rect;                 /* window rect, screen coordinates (virtual: Wayland has no global positions) */
    RECT client;               /* client rect relative to window rect origin */
    hc_thread *thread;
    LONG_PTR userdata, id;
    HINSTANCE inst;
    uint8_t *extra;
    HMENU menu;
    bool visible, destroyed, minimized, maximized, fullscreen, needs_paint, unicode, enabled, in_create;
    int fs_monitor;            /* monitor index when fullscreen */
    struct hc_wl_window *wl;   /* Wayland backend state (NULL for child/message-only windows) */
} hc_window;

/* monitors as seen by the application (after mode emulation / DPI policy) */
typedef struct {
    char name[64];             /* wl_output name, e.g. "DP-1" */
    WCHAR device[32];          /* "\\.\DISPLAY1" */
    int x, y;                  /* virtual-desktop position (logical) */
    int logical_w, logical_h;  /* compositor logical size */
    int native_w, native_h;    /* physical mode */
    int refresh_mhz;
    double scale;              /* fractional scale */
    int emu_w, emu_h;          /* emulated mode requested by ChangeDisplaySettings (0 = native) */
    bool primary;
    void *output;              /* struct wl_output* */
} hc_monitor;

/* backend (wayland.c) */
bool  hc_wl_available(void);
int   hc_wl_monitor_count(void);
hc_monitor *hc_wl_monitor(int i);
void  hc_wl_lock(void);
void  hc_wl_unlock(void);
struct hc_wl_window *hc_wl_create_toplevel(hc_window *w);
void  hc_wl_destroy(struct hc_wl_window *ww);
void  hc_wl_show(struct hc_wl_window *ww, bool show);
void  hc_wl_set_title(struct hc_wl_window *ww, const char *title);
void  hc_wl_set_app_size(struct hc_wl_window *ww, int w, int h, bool resizable);
void  hc_wl_set_fullscreen(struct hc_wl_window *ww, bool fs, int monitor);
void  hc_wl_set_maximized(struct hc_wl_window *ww, bool max);
void  hc_wl_set_minimized(struct hc_wl_window *ww);
void  hc_wl_set_decorated(struct hc_wl_window *ww, bool deco);
void *hc_wl_vulkan_surface(struct hc_wl_window *ww, void **display);   /* returns wl_surface* for VK_KHR_wayland_surface */
void  hc_wl_set_cursor_shape(int idc);          /* IDC_* id, 0 = hidden */
void  hc_wl_pointer_lock(bool lock);            /* relative mode for mouse-look */
void  hc_wl_pointer_confine(hc_window *w, bool on);
void  hc_wl_activate(struct hc_wl_window *ww);
void  hc_wl_get_client_size(struct hc_wl_window *ww, int *w, int *h);
bool  hc_wl_has_tearing_control(void);

/* backend -> user32 events (called on the Wayland thread) */
void hc_user_on_configure(hc_window *w, int width, int height, bool fullscreen, bool maximized, bool activated);
void hc_user_on_close(hc_window *w);
void hc_user_on_focus(hc_window *w, bool focused);
void hc_user_on_key(hc_window *w, uint32_t evdev, bool down, uint32_t keysym_lower, uint32_t utf32, bool repeat);
void hc_user_on_pointer_motion(hc_window *w, double sx, double sy);
void hc_user_on_pointer_relative(double dx, double dy, double dx_unaccel, double dy_unaccel);
void hc_user_on_pointer_button(hc_window *w, uint32_t button, bool down);
void hc_user_on_pointer_axis(hc_window *w, bool horizontal, int value120);
void hc_user_on_pointer_enter(hc_window *w, bool entered);
void hc_user_on_monitors_changed(void);

hc_window *hc_window_get(HWND h);   /* no reference counting: windows are freed lazily */
