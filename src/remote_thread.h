/*
 * A thread of another Titania process (tt_thread_obj_remote: no tt_thread here). What Titania keeps per thread lives in
 * the thread's own process; that process's handle broker reads and changes it (hbroker.cpp HB_TTHREAD).
 */
#pragma once
#include "titania.h"
#include <string>

/* HB_TTHREAD calls beside include/titania.h's TT_MT_*; the numbers are part of the protocol between processes */
enum { TTX_THREAD_GET = 110, TTX_THREAD_SET = 111 };
/* HB_DEBUG's calls (debugapi.cpp) */
enum { HD_ATTACH = 1, HD_CREATED, HD_QUERY, HD_BREAK };
enum : uint32_t { HD_CREATED_TELL = 2 };   /* flag of HD_CREATED: a debugger that did not create it gets the port, say there who did */
/* which value: the THREADINFOCLASS that names it; data: the value, one layout for 32 and 64 bits */
enum : uint32_t {
    TT_RT_NAME = 38,             /* UTF-16 without a terminator */
    TT_RT_ENDED = 0x80000000u,   /* flag: the thread has ended (another may have its ID by now) */
};
constexpr size_t TT_RT_MAX = 0xFFFE;   /* bytes: what a UNICODE_STRING holds */

/* A thread's context between processes (TT_MT_GETCTX, TT_MT_SETCTX): behind one whose ContextFlags have CONTEXT_XSTATE are the YMM
 * upper halves. C: CONTEXT, or the 32-bit one of spawn.cpp */
template <class C> struct tt_ctx_ymm { alignas(16) C c; tt_ymm y; };
static_assert(sizeof(tt_ymm) == 272 && sizeof(tt_ctx_ymm<CONTEXT>) == (TT_64 ? 1504 : 992), "one layout for 32 and 64 bits");
constexpr DWORD TT_CTX_XSTATE = 0x40;
template <class C> tt_ymm *tt_ctx_ymm_of(C *c) { return c->ContextFlags & TT_CTX_XSTATE ? &reinterpret_cast<tt_ctx_ymm<C> *>(c)->y : nullptr; }
template <class C> uint32_t tt_ctx_len(const C *c) { return c->ContextFlags & TT_CTX_XSTATE ? sizeof(tt_ctx_ymm<C>) : sizeof(C); }

HANDLE tt_rthread_open_listed(DWORD pid, DWORD tid);   /* tt_rthread_open, but the process is not asked about a thread that it lists */
/* asks the process of t, whose handle's rights the caller has checked (spawn.cpp); 0 or an NTSTATUS. No long wait for a
 * process that is stopped as a whole: STATUS_ACCESS_DENIED at once, as for one that does not answer */
LONG tt_rthread_value(tt_object *t, bool set, uint32_t what, std::string &data);
LONG tt_hbroker_thread_value(pid_t pid, DWORD tid, bool set, uint32_t what, std::string &data);   /* hbroker.cpp */
/* the answer in that process (process_thread.cpp), on its broker's thread: no TEB */
LONG tt_thread_value_serve(DWORD tid, bool set, uint32_t what, std::string &data);
