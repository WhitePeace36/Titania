/* What user32 and the Wayland backend tell each other about activation and the keyboard (not in include/user.h: that is
 * included nearly everywhere). */
#pragma once
/* user32_events.cpp, on the compositor's thread */
void tt_user_on_focus_keys(tt_window *w, const uint32_t *evdev, size_t n);   /* keys held at wl_keyboard.enter */
void tt_user_on_focus_gone(tt_window *w);           /* the keyboard left w for no window of ours */
bool tt_user_on_focus_unasked(tt_window *w);        /* w got the keyboard though it was shown without activation; false: activate it */
void tt_user_on_keys_lost(tt_window *w, const uint32_t *held = nullptr, size_t n = 0);   /* the keys held go to another window of ours (held: its enter's), or w ended */
/* wayland_popup.cpp */
void tt_wl_set_passive(struct tt_wl_window *ww, bool passive);
void tt_wl_note_activated(struct tt_wl_window *ww, bool click);
int tt_wl_test_keyboard_dead(struct tt_wl_window *ww);   /* wayland_input.cpp */
int tt_wl_test_keyboard_move(struct tt_wl_window *ww, uint32_t key);   /* wayland_input.cpp */
namespace tt_user32 { int monitor_from_rect(const RECT *r, bool *on_screen); }   /* user32_display.cpp */
