#pragma once
#include "titania.h"
#include <stddef.h>
#include <stdint.h>
#include <termios.h>
#include <string>

/* Shared-memory console session + ConDrv custom object kinds.
 * Shared via memfd across inherited CUI children, AttachConsole(pid), and DuplicateHandle. */
static constexpr int TT_CSB_KIND        = 0x43534231;   /* "CSB1": screen buffer */
static constexpr int TT_CIB_KIND        = 0x43494231;   /* "CIB1": console input buffer */
static constexpr int TT_CONDRV_IN_KIND  = 0x43444931;   /* "CDI1": \Device\ConDrv\Input */
static constexpr int TT_CONDRV_OUT_KIND = 0x43444F31;   /* "CDO1": \Device\ConDrv\Output */
static constexpr int TT_CONDRV_SRV_KIND = 0x43445331;   /* "CDS1": \Device\ConDrv\Server */

static constexpr uint32_t TT_CONSOLE_SHM_MAGIC = 0x434F4E54u; /* "CONT" */
static constexpr size_t TT_CONSOLE_SHM_CELLS   = 65536u;
static constexpr size_t TT_CONSOLE_SHM_MAXPIDS = 64u;
static constexpr size_t TT_CONSOLE_SHM_INQ_CAP = 8192u;

struct tt_console_cell { WCHAR ch; WORD attr; };
static_assert(sizeof(tt_console_cell) == 4, "console cell");

struct tt_console_in_rec { uint16_t EventType; uint16_t pad; uint8_t raw[16]; };
static_assert(sizeof(tt_console_in_rec) == 20, "console input record");

struct tt_console_inq {
    uint32_t lock;             /* atomic: owner pid */
    uint32_t head;             /* index of oldest slot (0..CAP-1) */
    uint32_t count;            /* atomic: queued record count (0..CAP) */
    uint32_t seq;              /* atomic: bumped on every queue change (cross-process futex) */
    uint32_t waiters;          /* atomic: processes waiting on seq */
    uint32_t _pad;
    tt_console_in_rec recs[TT_CONSOLE_SHM_INQ_CAP];
};
static_assert(offsetof(tt_console_inq, recs) == 24, "console inq layout");

/* the terminal on stdin, which the console's processes share (console_tty.cpp) */
struct tt_console_tty {
    alignas(8) uint64_t claims[TT_CONSOLE_SHM_MAXPIDS];   /* atomic: pid << 32 | TT_TTY_* of a process that uses it */
    uint32_t lock;             /* atomic: pid of the process that changes the rest */
    uint32_t ours;             /* it has a mode of the console, not the user's */
    /* atomic: bytes it held just after it went to raw mode, before it left that, and that came while it left: what was typed
     * in raw mode is neither shown nor edited yet */
    uint32_t edited, typed, late;
    struct termios user;       /* its mode before the first change */
    uint32_t creator;          /* pid: the console's first process, which the shell waits for */
    uint32_t others;           /* atomic: TT_TTY_ALONE... */
    uint32_t over;             /* the creator was the shell's job and ended: the terminal is the shell's. 2: never, it writes into a pipe */
    uint32_t looked;           /* atomic: CLOCK_MONOTONIC ms, the last look that changed the mode for a moment */
    uint32_t owed, asked;      /* atomic: answers to ESC[6n that did not come yet, and the time of the last question */
};
/* the strongest one sets the mode. WATCH waits for input and leaves it there, WATCH_KEYS too, in a program that
 * asked for keys; ASK waits for the terminal's own answer: none up to it reads a program's input */
enum : uint32_t { TT_TTY_NONE, TT_TTY_WATCH, TT_TTY_WATCH_KEYS, TT_TTY_ASK, TT_TTY_KEYS, TT_TTY_LINE };
/* do other programs use the terminal meanwhile? PIPE: those that the output goes to (PROGRAM | less); then a read changes its mode,
 * and a wait of a program that asked for keys. LEFT: a script that goes on because the console's first process left it; only a read */
enum : uint32_t { TT_TTY_ALONE, TT_TTY_PIPE, TT_TTY_LEFT };

struct tt_console_shm {
    uint32_t magic;
    uint32_t orphaned;         /* atomic: 1 once owner allocates a new console (old handles signaled) */
    uint32_t input_count;      /* atomic: queued input events on this console */
    uint32_t has_window;       /* 1 unless CREATE_NO_WINDOW */
    uint32_t dims;             /* atomic: low 16 = w, high 16 = h (both 1..32767) */
    uint32_t _dims_pad;
    int32_t  cx, cy;           /* primary cursor position */
    int32_t  top;              /* primary scroll ring top */
    int16_t  win_l, win_t, win_r, win_b;
    uint16_t attr, popup;
    uint32_t out_mode, in_mode;
    uint32_t in_cp, out_cp;
    uint32_t colors[16];
    uint32_t pids[TT_CONSOLE_SHM_MAXPIDS];
    tt_console_tty tty;
    tt_console_inq inq;
    tt_console_cell cells[TT_CONSOLE_SHM_CELLS];   /* (last: console_tty.cpp maps what is before them) */
};
static_assert(sizeof(tt_console_tty) == 616, "console tty layout");
static_assert(offsetof(tt_console_shm, tty) == 384, "console shm tty offset");
static_assert(offsetof(tt_console_shm, inq) == 1000, "console shm inq offset");
static_assert(offsetof(tt_console_shm, cells) == 164864, "console shm cells offset");
static_assert(sizeof(tt_console_shm) == 427008, "console shm size");

struct tt_console_sess {
    int fd;
    tt_console_shm *shm;
    int refs;
};

/* Session lifecycle & accessors (implemented in console_output.cpp) */
tt_console_sess *tt_console_sess_current(void);           /* returns ref'd current session (creates if attached) */
tt_console_sess *tt_console_sess_peek(void);              /* leaf-locked ref'd current session (NULL if detached/uninit) */
uint32_t tt_console_sess_peek_input_count(void);          /* leaf-locked atomic input_count read */
void tt_console_sess_release(tt_console_sess *s);
int tt_console_current_shm_fd(void);                      /* dup'd fd of current session, or -1 if not attached */
bool tt_console_sess_attach_fd(int fd);                   /* adopts fd (takes ownership), joins pids[], binds primary_buf */
void tt_console_sess_alloc_new(int w, int h, bool has_window);
void tt_console_sess_detach(void);
void tt_console_sess_set_input_count(uint32_t n);
DWORD tt_console_sess_get_pids(DWORD *out, DWORD max_n);
bool tt_console_sess_has_window(void);
bool tt_console_input_mode_io(DWORD *get, const DWORD *set);
bool WINAPI tt_console_cp_io(bool output, UINT *get, const UINT *set);

/* console_tty.cpp */
void tt_tty_bind(int fd);
bool tt_tty_bound(void);
bool tt_tty_pid_alive(uint32_t pid);
bool tt_tty_fg(void);
void tt_tty_signals(void);
bool tt_tty_claim(uint32_t what);
bool tt_tty_others(void);
bool tt_tty_look(void);
void tt_tty_asked(void);
bool tt_tty_owes(void);
size_t tt_tty_answer(std::string &s, int *x, int *y);
bool tt_tty_edits(bool keys);
size_t tt_tty_took(const char *bytes, size_t n, bool line);
void tt_tty_mode_changed(void);
void tt_console_exit(void);

/* ConDrv + cross-process handle export/import (implemented in console_output.cpp) */
HANDLE tt_console_open_condrv(int kind, bool inherit, DWORD access);
int tt_console_obj_export_fd(const tt_object *o);         /* dup'd shm fd or -1 */
tt_object *tt_console_obj_import(uint32_t kind, int fd);  /* takes ownership of fd */
int tt_console_raw_kind(HANDLE h);                        /* 'i'/'o' even when detached (GetFileType) */
bool tt_console_is_any_handle(HANDLE h);                  /* true for CIB/CSB/CONDRV_* or tty */
/* the number a console call reports: its work is done when a bad pointer raises (sweep119 concount); a call that failed
 * only clears it. No lock held. Returns ok */
BOOL tt_console_report(DWORD *count, DWORD v, BOOL ok);
extern "C" WINAPI bool tt_console_obj_signaled(const tt_object *o);
bool tt_console_input_ready(void);                        /* the terminal holds input that nobody reads */
bool tt_console_is_object(const tt_object *o);            /* an input or screen buffer without a terminal */

/* Helpers in console_input.cpp / kernel32.cpp / kernel32_more.cpp / hbroker.cpp / spawn.cpp */
void tt_console_input_clear(void);
void tt_console_ensure_winch(void);
void tt_console_output_winch(void);
bool tt_console_tty_claim(bool take);                     /* the one reader of the terminal on stdin; false: another one is */
void tt_ctrl_handlers_reset(void);
int tt_hbroker_console_fd(pid_t pid, DWORD *err_out);
bool tt_spawn_console_info(uint32_t *flags_out, int *pcon_w, int *pcon_h);
bool tt_pseudoconsole_dims(void *hpcon, SHORT *cols, SHORT *rows);
bool tt_pseudoconsole_export_fds(void *hpcon, SHORT *cols, SHORT *rows, int *in_fd_out, int *out_fd_out);
int tt_pcon_in_fd(void);
int tt_pcon_out_fd(void);
void tt_console_echo(const WCHAR *s, size_t n);           /* the console shows what a line read collects */

/* tt_spawn_console_info flags */
static constexpr uint32_t TT_SCON_NO_WINDOW      = 1u;
static constexpr uint32_t TT_SCON_OWN_CONSOLE    = 2u;
static constexpr uint32_t TT_SCON_INHERIT_CON    = 4u;
static constexpr uint32_t TT_SCON_PSEUDOCONSOLE  = 8u;
