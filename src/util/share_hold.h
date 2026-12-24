#pragma once
/* The share state of files from CreateProcess until the new process has registered it itself (src/share.cpp; src/spawn.cpp passes it) */
#include <sys/stat.h>
#include <vector>
enum { TT_HOLD_FILES = 1, TT_HOLD_IMAGE = 2 };
struct tt_share_hold { dev_t dev; ino_t ino; int fd; uint32_t what; };   /* ino: the program file's, if it is in there */
void tt_share_hand_over(std::vector<tt_share_hold> &v, const struct stat &st, uint8_t acc, uint8_t deny, bool image, bool mapped = false);   /* the parent; mapped: a section of the file */
void tt_share_hold_take(const tt_share_hold &h);   /* the child, after its handles are registered; takes the descriptor */
