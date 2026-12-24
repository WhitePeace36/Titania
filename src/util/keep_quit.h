/* PeekMessage(PM_REMOVE) with a window or a range, for a loop of Titania's own on the program's thread: it gets the WM_QUIT of
 * PostQuitMessage whatever it asks for (as on Windows), and the program must still find it, or it waits for ever instead of ending. */
#pragma once
#include "titania.h"

namespace tt {

class KeepQuit {
    bool held_ = false;
    int code_ = 0;
public:
    /* the next message of the window and the range; the WM_QUIT is set aside until the end of the scope (put back at once, a wait
     * for new messages would return for it for ever) */
    template <class M> bool peek(M *m, HWND h, UINT first, UINT last)
    {
        static void *slot;
        auto f = (BOOL (WINAPI *)(M *, HWND, UINT, UINT, UINT))tt_cached_builtin(&slot, "user32", "PeekMessageW");
        while (f && f(m, h, first, last, 1 /* PM_REMOVE */)) {
            if (m->message != 0x0012 /* WM_QUIT */ || m->hwnd) return true;
            held_ = true; code_ = (int)m->wParam;
        }
        return false;
    }
    bool held() const { return held_; }
    void give_back()
    {
        static void *slot;
        auto f = (void (WINAPI *)(int))tt_cached_builtin(&slot, "user32", "PostQuitMessage");
        if (held_ && f) f(code_);
        held_ = false;
    }
    KeepQuit() = default;
    ~KeepQuit() { give_back(); }
    KeepQuit(const KeepQuit &) = delete;
    KeepQuit &operator=(const KeepQuit &) = delete;
};

}
