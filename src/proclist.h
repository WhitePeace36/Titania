/*
 * The processes and threads a program can see (proclist.cpp). One set for every API: an enumeration lists exactly
 * tt_visible_processes, and a call that takes a process or thread id goes by tt_process_scope / tt_thread_scope.
 */
#pragma once
#include "titania.h"
#include "util/exit_code.h"
#include "util/win_id.h"
#include <string>
#include <vector>
struct tt_handle_table;   /* handle_table.h */

struct tt_procinfo {
    DWORD pid, ppid;
    std::string image, cmd;   /* UTF-8: the Windows path, the command line */
    uint64_t peb = 0;         /* 0: still starting, or a host process */
    DWORD session = 1;
    DWORD main_tid = 0;       /* a process that is still starting: its first thread */
    uint8_t wow64 = 0;        /* as the process object's: 0 not known, 1 64-bit, 2 32-bit */
    bool host = false;        /* TT_SCOPE_HOST */
    bool kernel = false;      /* Windows' Idle (0) or System (TT_SYSTEM_ID): no host process behind it (proclist.cpp) */
    uint64_t create_time = 0; /* FILETIME, fixed for the process's life (0: not known) */
};
enum tt_scope {
    TT_SCOPE_NONE,     /* no process: ERROR_INVALID_PARAMETER, STATUS_INVALID_CID */
    TT_SCOPE_PREFIX,   /* a Windows process: one of this prefix's Titania processes */
    TT_SCOPE_HOST,     /* a host process shown on purpose: it is listed and answers queries, nothing can change it */
};
/* what a handle to a TT_SCOPE_HOST process grants at most (Windows: a protected process's) */
constexpr DWORD TT_HOST_PROCESS_RIGHTS = 0x00100000 /* SYNCHRONIZE */ | 0x00020000 /* READ_CONTROL */ | 0x0400 /* PROCESS_QUERY_INFORMATION */ | 0x1000 /* PROCESS_QUERY_LIMITED_INFORMATION */;

/* no broker call, no lock that is held for long: these never wait for another process */
tt_scope tt_process_scope(DWORD pid);
tt_scope tt_thread_scope(DWORD tid, pid_t *owner);          /* of a thread id; *owner: its process (0: none) */
bool tt_thread_foreign(DWORD tid);                          /* the id of a thread of another process that can be seen: ERROR_ACCESS_DENIED, not "no thread" */

std::vector<tt_procinfo> tt_visible_processes(void);        /* Idle, System, then the oldest first, as on Windows; ids are Linux' (util/win_id.h) */
std::vector<DWORD> tt_visible_pids(void);                   /* the same ids in the same order */
bool tt_system_process(DWORD pid);                          /* Windows' System (TT_SYSTEM_ID): no host process behind it */
std::vector<tt_procinfo> tt_proclist(void);                 /* the registered Titania processes of the prefix only */
/* the Windows thread ids of a listed process (never empty) and its handle count: of one that is starting what it has now, or
 * with until (tt_monotonic_100ns) the first complete count by then */
std::vector<DWORD> tt_process_threads(const tt_procinfo &p, DWORD *handles, uint64_t until = 0);
/* another process of the prefix (its start time in *start): how many handles it has open now, where its table lies (t may be
 * NULL). One that is starting is waited for, no longer than until (tt_monotonic_100ns), until it has those it inherited.
 * false: it has ended, or has none yet */
bool tt_process_handle_table(DWORD pid, uint64_t *start, tt_handle_table *t, DWORD *open, uint64_t until = 0);
/* the same for the lists of all processes: one that never gets a table is waited for once */
bool tt_listed_handle_table(const tt_procinfo &p, uint64_t *start, tt_handle_table *t, DWORD *open, uint64_t until);
void tt_visible_totals(DWORD *processes, DWORD *threads, DWORD *handles);

bool tt_procinfo_of(DWORD pid, tt_procinfo &out, tt_exit_ref *exit = nullptr);   /* a Titania process of the prefix; exit: its exit code, to keep */
WCHAR *tt_process_image_path(DWORD pid);                    /* of a process that can be seen: malloc'd, or NULL */
std::string tt_process_image_name(DWORD pid);               /* its last component, "" */
/* The descriptor (security_objects.cpp) of a process of the prefix (tid 0) or of a thread of it, where every process sees it:
 * behind its page (page, start: the object's; page NULL: our own process, pid and start are not looked at). No message,
 * no wait for the process: its file is read. get: false: it has none of its own there. put: 0, or -1: it could not be kept; there is no page or no such thread: 0 */
bool tt_proclist_sd_get(const tt_exit_ref &page, DWORD pid, uint64_t start, DWORD tid, std::vector<uint8_t> *out);
int tt_proclist_sd_put(const tt_exit_ref &page, DWORD pid, uint64_t start, DWORD tid, const std::vector<uint8_t> &sd);
uint64_t tt_process_peb(DWORD pid);                         /* 0: not known */
DWORD tt_process_session(DWORD pid);                        /* its Windows session; the console session's 1 when not known */

/* what a process writes about itself */
void tt_proclist_register(void);
void tt_proclist_register_child(pid_t pid, DWORD tid, const char *unix_exe, const WCHAR *cmdline, bool session0, DWORD parent = 0);   /* parent 0: us */
void tt_proclist_unregister(void);
void tt_proclist_thread_add(DWORD tid);
void tt_proclist_thread_remove(DWORD tid);
void tt_proclist_thread_ended(DWORD tid, DWORD code);
void tt_proclist_handles_ready(void);                       /* its inherited handles have their values */
bool tt_proclist_own_handle_table(tt_handle_table *out);    /* own published handle table (lock-free, no syscall) */

/* spawn.cpp. access: tt_process_rights'; max: MAXIMUM_ALLOWED (a host process grants what it has) */
HANDLE tt_spawn_open_access(DWORD pid, DWORD access, bool max = false);
bool tt_spawn_is_relative(DWORD pid);                       /* a running child of ours, or the process whose CreateProcess made us */
bool tt_spawn_signal_child(DWORD pid, int sig);             /* false: it is none, or ended */
uint32_t tt_host_parent_pid(uint64_t *start);               /* a top-level process's parent, as it was at our start; 0: none */
/* steam.cpp: the Linux Steam client a Steam game is shown as STEAM_EXE (0: none); only_if: 0, or the only pid wanted */
DWORD tt_steam_presented_pid(DWORD only_if);
#define TT_STEAM_EXE "C:\\Program Files (x86)\\Steam\\steam.exe"
