/* PeekMessage(m, h, first, last, PM_REMOVE) for a loop of Titania's own on the program's thread: the WM_QUIT of PostQuitMessage, which
 * comes for every window and range, stays in the queue, for the program and for a loop inside a message handled meanwhile. */
#pragma once
#include "titania.h"

bool tt_user_take_msg(void *msg, HWND h, UINT first, UINT last);   /* user32_msg.cpp */
bool tt_user_quit_pending(void);   /* PostQuitMessage was called; also while a posted message keeps its WM_QUIT back */
