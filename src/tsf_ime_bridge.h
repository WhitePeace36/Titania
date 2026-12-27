/* src/tsf_ime_bridge.h: minimal internal bridge between msctf.cpp, imm.cpp, wayland_input.cpp, and xwindow.cpp. */
#pragma once
#include "user.h"

void tt_imm_sync_text_input(HWND h);
void tt_wl_test_text_input_leave(void);
bool tt_msctf_has_focus_doc(HWND h);
void tt_msctf_focus_changed(HWND old_focus, HWND new_focus);
bool tt_msctf_on_text_input(HWND h, const char16_t *preedit, int cbegin, int cend,
                            const char16_t *commit, unsigned del_before, unsigned del_after);
bool tt_msctf_get_cursor_rect(HWND h, RECT *screen_rc);
bool tt_imm_xproc_handle(pid_t peer, HWND h, uint32_t sub, const uint8_t *data, size_t len);
void tt_imm_xembed_focus_changed(HWND top_hwnd, HWND child_focus);
bool tt_xwin_send_ime(pid_t pid, HWND h, uint32_t sub, const void *data, size_t len, bool wait_reply);
HWND tt_xembed_focus_top(HWND focus);
