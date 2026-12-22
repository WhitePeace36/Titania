/*
 * xdg-desktop-portal FileChooser (src/portal.cpp): the Wayland way to show file dialogs. libdbus is
 * loaded at run time; without it, a session bus or a portal the request reports "unavailable".
 */
#pragma once
#include "titania.h"
#include <string>
#include <vector>

struct tt_portal_filter { std::string name; std::vector<std::string> patterns; };   /* glob patterns ("*.txt") */

struct tt_portal_request {
    enum Kind { OPEN, SAVE, FOLDER } kind = OPEN;
    std::string title, accept_label;
    std::string current_folder;   /* Unix path, "" for the portal's choice */
    std::string current_name;     /* SAVE: the suggested file name */
    bool multiple = false;
    std::vector<tt_portal_filter> filters;
    int current_filter = -1;      /* index into filters */
    HWND owner = nullptr;         /* disabled while the dialog is up; its messages keep flowing */
};

enum { TT_PORTAL_OK, TT_PORTAL_CANCELLED, TT_PORTAL_UNAVAILABLE };
/* blocks (pumping the thread's messages) until the user answers; paths are Unix paths */
int tt_portal_choose(const tt_portal_request &req, std::vector<std::string> *paths, int *chosen_filter);

/* non-blocking xdg-desktop-portal GlobalShortcuts bridge (skipped with zero delay when headless/unavailable) */
struct tt_portal_shortcut {
    uint64_t key;   /* unique token matching Activated callback */
    UINT mods;      /* MOD_ALT(1) | MOD_CONTROL(2) | MOD_SHIFT(4) | MOD_WIN(8) */
    UINT vk;        /* Win32 virtual key */
};
using tt_portal_shortcut_cb = void (*)(uint64_t key);
void tt_portal_shortcuts_sync(uint64_t gen, const std::vector<tt_portal_shortcut> &list, tt_portal_shortcut_cb cb);

/* non-blocking D-Bus idle/sleep inhibition (org.freedesktop.portal.Inhibit / org.freedesktop.ScreenSaver) */
void tt_portal_idle_inhibit(bool display, bool system);

/* xdg-desktop-portal ScreenCast session (returns TT_PORTAL_UNAVAILABLE in 0ms when headless/no D-Bus) */
int tt_portal_screencast_start(int *pw_fd, uint32_t *node_id, int *width, int *height, std::string *session_path);
void tt_portal_screencast_close(const std::string &session_path);
