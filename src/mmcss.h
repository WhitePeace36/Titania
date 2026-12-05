/*
 * MMCSS thread characteristics for Titania's own audio threads (src/avrt.cpp): the same Linux
 * scheduling an application thread gets from AvSetMmThreadCharacteristics(task), without a TEB, so
 * native period threads may call it. task is a builtin MMCSS task name ("Pro Audio", "Audio", ...).
 * The token goes back to tt_mmcss_end on the same thread before it exits (nullptr is accepted).
 */
#pragma once
#include <stdint.h>

void *tt_mmcss_begin(const char *task);
void *tt_mmcss_begin_w(const uint16_t *task, int avprio);
void tt_mmcss_end(void *token);

/* for the length of a thread function */
struct tt_mmcss_scope {
    void *token;
    explicit tt_mmcss_scope(const char *task) : token(tt_mmcss_begin(task)) {}
    ~tt_mmcss_scope() { tt_mmcss_end(token); }
    tt_mmcss_scope(const tt_mmcss_scope &) = delete;
    tt_mmcss_scope &operator=(const tt_mmcss_scope &) = delete;
};
