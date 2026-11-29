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
