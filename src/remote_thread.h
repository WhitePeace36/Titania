/*
 * A thread of another Titania process (tt_thread_obj_remote: no tt_thread here). What Titania keeps per thread lives in
 * the thread's own process; that process's handle broker reads and changes it (hbroker.cpp HB_TTHREAD).
 */
#pragma once
#include "titania.h"
#include <string>

/* HB_TTHREAD calls beside include/titania.h's TT_MT_*; the numbers are part of the protocol between processes */
enum { TTX_THREAD_GET = 110, TTX_THREAD_SET = 111 };
/* which value: the THREADINFOCLASS that names it; data: the value, one layout for 32 and 64 bits */
enum : uint32_t {
    TT_RT_NAME = 38,             /* UTF-16 without a terminator */
    TT_RT_ENDED = 0x80000000u,   /* flag: the thread has ended (another may have its ID by now) */
};
constexpr size_t TT_RT_MAX = 0xFFFE;   /* bytes: what a UNICODE_STRING holds */

/* asks the process of t, whose handle's rights the caller has checked (spawn.cpp); 0 or an NTSTATUS. No long wait for a
 * process that is stopped as a whole: STATUS_ACCESS_DENIED at once, as for one that does not answer */
LONG tt_rthread_value(tt_object *t, bool set, uint32_t what, std::string &data);
LONG tt_hbroker_thread_value(pid_t pid, DWORD tid, bool set, uint32_t what, std::string &data);   /* hbroker.cpp */
/* the answer in that process (process_thread.cpp), on its broker's thread: no TEB */
LONG tt_thread_value_serve(DWORD tid, bool set, uint32_t what, std::string &data);
