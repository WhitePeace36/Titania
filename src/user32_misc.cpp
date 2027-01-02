/* user32_misc.cpp: message box policy, atoms, window stations, properties, hit-testing, children embedded across processes, character functions, DeferWindowPos and thread info (split from user32.cpp) */
#include "user32_internal.h"
#include "util/sysv_lock.h"
#include "user_focus.h"
#include "nls.h"
#include "proclist.h"
#include "security_internal.h"
#include "util/sa_copy.h"
#include "util/byte_lock.h"
#include "util/fd_io.h"
#include "util/fnv1a.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/code_ptr.h"
#include "util/unflocked_mmap.h"
#include "util/handle_rights.h"
#include "util/host_clock.h"
#include "util/muldiv64.h"
#include "util/open_eintr.h"
#include "util/poll_eintr.h"
#include "util/run_dir.h"
#include "util/rwlock.h"
#include "util/try_alloc.h"
#include "util/unwind_undo.h"
#include "util/box_vec.h"
#include "util/win_id.h"
#include <memory>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <math.h>
#include <poll.h>
#include <signal.h>
#include <sys/inotify.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <unistd.h>
#include <new>
#include <unordered_map>
#include <unordered_set>
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif
extern "C" WINAPI bool tt_thread_has_teb_ms(void);
#define U32M_CACHED_BUILTIN(dll, name) ({ static void *tt_cb_slot_ = nullptr; tt_cached_builtin(&tt_cb_slot_, "" dll, "" name); })

/* ------------------------------------------------------------------ misc user32 */

/* The message box policy, one switch for every box (MessageBox, SHMessageBoxCheck, ...):
 * TITANIA_MSGBOX=auto (the process environment or the host's) answers without showing anything (the box is logged; the test runner sets it),
 * TITANIA_MSGBOX=dialog shows it; unset: auto when there is no compositor (headless windows nobody
 * could click), a real box otherwise. */
bool tt_msgbox_auto(void)
{
    /* the process environment (a program or test may set it for its children), else the host's: the block has no
     * TITANIA_* host setting (process.cpp) */
    char *k = tt_env_get("TITANIA_MSGBOX");
    if (!k) if (const char *h = getenv("TITANIA_MSGBOX")) k = strdup(h);
    int v = !k ? -1 : !strcmp(k, "auto") ? 1 : !strcmp(k, "dialog") ? 0 : -1;
    free(k);
    return (v >= 0 ? v == 1 : !tt_wl_available()) && !hooked(WH_CBT_);
}
static WINAPI BOOL tt_MessageBeep(UINT uType)
{
    const char *alias = nullptr;
    if (uType == 0xFFFFFFFFu) {
        alias = "SimpleBeep";
    } else {
        switch (uType & 0x000000F0u /* MB_ICONMASK */) {
        case 0x00000000u: alias = "SystemDefault"; break;       /* MB_OK */
        case 0x00000010u: alias = "SystemHand"; break;          /* MB_ICONHAND / MB_ICONERROR */
        case 0x00000020u: alias = "SystemQuestion"; break;      /* MB_ICONQUESTION */
        case 0x00000030u: alias = "SystemExclamation"; break;   /* MB_ICONEXCLAMATION / MB_ICONWARNING */
        case 0x00000040u: alias = "SystemAsterisk"; break;      /* MB_ICONASTERISK / MB_ICONINFORMATION */
        default:          alias = "SystemDefault"; break;
        }
    }
    if (!tt_user_get_beep()) {
        tt_set_last_error(0);
        return TRUE;
    }
    TT_TRACE("MessageBeep(%#x -> %s)\n", uType, alias);
    tt_set_last_error(0);
    return TRUE;
}
/* the session's user atom table (atom.cpp): the same value in every process, shared with
 * RegisterClipboardFormat, separate from the global atom table */
static WINAPI UINT tt_RegisterWindowMessageW(LPCWSTR n)
{
    if (!n) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    if ((uintptr_t)n < 0x10000) return tt_user_atom_add(n);
    WCHAR first = 0;
    if (!tt_peek_u16(n, &first)) { tt_set_last_error(ERROR_NOACCESS); return 0; }
    if (!first) return 0;   /* Windows sets no error for "" */
    size_t len = 0;
    if (!tt_safe_wcsnlen(n, 256, &len)) { tt_set_last_error(ERROR_NOACCESS); return 0; }
    /* a name past the 255 characters an atom holds does not fit win32k's capture buffer: ERROR_MORE_DATA */
    if (len > 255) { tt_set_last_error(ERROR_MORE_DATA); return 0; }
    WCHAR snap[256];
    if (!tt_peek_copy(snap, n, len * sizeof(WCHAR))) { tt_set_last_error(ERROR_NOACCESS); return 0; }
    snap[len] = 0;
    return tt_user_atom_add(snap);
}
static WINAPI UINT tt_RegisterWindowMessageA(LPCSTR n)
{
    if (!n) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    if ((uintptr_t)n < 0x10000) return tt_user_atom_add((LPCWSTR)n);
    char first = 0;
    if (!tt_peek_u8(n, (uint8_t *)&first)) { tt_set_last_error(ERROR_NOACCESS); return 0; }
    if (!first) return 0;   /* Windows sets no error for "" */
    size_t len = 0;
    if (!tt_safe_strnlen(n, 1, 1025, &len)) { tt_set_last_error(ERROR_NOACCESS); return 0; }
    if (len >= 1025) { tt_set_last_error(ERROR_MORE_DATA); return 0; }
    char snap[1025];
    if (!tt_peek_copy(snap, n, len)) { tt_set_last_error(ERROR_NOACCESS); return 0; }
    snap[len] = '\0';
    WCHAR *w = tt_acp2w(snap, (int)len);
    if (!w) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
    UINT r = tt_RegisterWindowMessageW(w);
    free(w);
    return r;
}
/* Cross-process AllowSetForegroundWindow / LockSetForegroundWindow shared state (NH-31). */
static uint64_t read_proc_starttime(pid_t pid, bool require_live = false);
namespace {
struct alignas(8) fg_ctrl_shm {
    uint32_t magic;
    uint32_t asfw_pid;         /* 0 = none, 0xFFFFFFFF = ASFW_ANY, else Linux PID */
    uint32_t asfw_grantor;     /* Linux PID that granted asfw_pid */
    uint32_t lsfw_owner_pid;   /* 0 = unlocked, else Linux PID holding LSFW_LOCK */
    uint64_t asfw_start_time;  /* /proc/<asfw_pid>/stat starttime (0 for ASFW_ANY) */
    uint64_t lsfw_start_time;  /* /proc/<lsfw_owner_pid>/stat starttime */
    uint32_t token_seq;        /* seqlock: odd while writing token */
    uint32_t token_pid;        /* target Linux PID (or 0xFFFFFFFF) for token[] */
    char token[512];           /* optional Wayland xdg_activation token */
};
static_assert(sizeof(fg_ctrl_shm) == 552 && offsetof(fg_ctrl_shm, asfw_start_time) == 16 &&
              offsetof(fg_ctrl_shm, lsfw_start_time) == 24 && offsetof(fg_ctrl_shm, token) == 40,
              "32/64 shared fg_ctrl_shm layout");
constexpr uint32_t FG_CTRL_MAGIC = 0x46474354u; /* 'FGCT' */
pthread_mutex_t fg_ctrl_init_lock = PTHREAD_MUTEX_INITIALIZER;
pthread_mutex_t fg_ctrl_write_lock = PTHREAD_MUTEX_INITIALIZER;
fg_ctrl_shm *fg_ctrl_ptr = nullptr;
int fg_ctrl_fd = -1;
uint64_t fg_self_start_time = 0;

/* Serializes intra-process threads (mutex) and cross-process writers (suspend-safe OFD byte lock). */
struct FgCtrlWriteGuard {
    int fd = -1;
    FgCtrlWriteGuard()
    {
        pthread_mutex_lock(&fg_ctrl_write_lock);
        tt_nosuspend_enter();
        fd = __atomic_load_n(&fg_ctrl_fd, __ATOMIC_ACQUIRE);
        if (fd >= 0) tt_byte_lock_wait(fd, 4096, F_WRLCK);
    }
    ~FgCtrlWriteGuard()
    {
        if (fd >= 0) tt_byte_lock_wait(fd, 4096, F_UNLCK);
        tt_nosuspend_leave();
        pthread_mutex_unlock(&fg_ctrl_write_lock);
    }
    FgCtrlWriteGuard(const FgCtrlWriteGuard &) = delete;
    FgCtrlWriteGuard &operator=(const FgCtrlWriteGuard &) = delete;
};

/* Must be called while holding FgCtrlWriteGuard. */
void fg_ctrl_write_asfw_locked(fg_ctrl_shm *s, uint32_t target, uint32_t grantor, uint64_t target_st, const char *tok)
{
    uint32_t seq = __atomic_load_n(&s->token_seq, __ATOMIC_RELAXED);
    if (seq & 1u) seq++;
    __atomic_store_n(&s->token_seq, seq + 1u, __ATOMIC_RELEASE);
    __atomic_store_n(&s->asfw_pid, target, __ATOMIC_RELAXED);
    __atomic_store_n(&s->asfw_grantor, grantor, __ATOMIC_RELAXED);
    __atomic_store_n(&s->asfw_start_time, target_st, __ATOMIC_RELAXED);
    __atomic_store_n(&s->token_pid, (tok && tok[0]) ? target : 0u, __ATOMIC_RELAXED);
    if (tok && tok[0]) memcpy(s->token, tok, sizeof s->token);
    else s->token[0] = '\0';
    __atomic_store_n(&s->token_seq, seq + 2u, __ATOMIC_RELEASE);
}

struct FgAsfwSnap {
    uint32_t apid, grantor, tpid;
    uint64_t ast;
    char tok[512];
};

bool fg_ctrl_read_asfw_snap(fg_ctrl_shm *s, FgAsfwSnap *out, bool want_tok)
{
    for (int tries = 0; tries < 8; tries++) {
        uint32_t seq1 = __atomic_load_n(&s->token_seq, __ATOMIC_ACQUIRE);
        if (seq1 & 1u) continue;
        out->apid = __atomic_load_n(&s->asfw_pid, __ATOMIC_RELAXED);
        out->grantor = __atomic_load_n(&s->asfw_grantor, __ATOMIC_RELAXED);
        out->ast = __atomic_load_n(&s->asfw_start_time, __ATOMIC_RELAXED);
        out->tpid = __atomic_load_n(&s->token_pid, __ATOMIC_RELAXED);
        if (want_tok && out->tpid && out->tpid == out->apid) memcpy(out->tok, s->token, sizeof out->tok);
        else out->tok[0] = '\0';
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        uint32_t seq2 = __atomic_load_n(&s->token_seq, __ATOMIC_ACQUIRE);
        if (seq1 == seq2) {
            out->tok[sizeof(out->tok) - 1] = '\0';
            return true;
        }
    }
    return false;
}

uint64_t fg_my_start_time(void)
{
    uint64_t st = __atomic_load_n(&fg_self_start_time, __ATOMIC_ACQUIRE);
    if (!st) {
        st = read_proc_starttime((pid_t)tt_self_pid(), false);
        if (st) __atomic_store_n(&fg_self_start_time, st, __ATOMIC_RELEASE);
    }
    return st;
}

fg_ctrl_shm *fg_ctrl_map(void)
{
    fg_ctrl_shm *p = __atomic_load_n(&fg_ctrl_ptr, __ATOMIC_ACQUIRE);
    if (__builtin_expect(p != nullptr, 1)) return p;
    tt::SysvScopedLock lk(fg_ctrl_init_lock);
    if (fg_ctrl_ptr) return fg_ctrl_ptr;
    char name[96];
    void *m = MAP_FAILED;
    int fd = tt_session_shm_name(name, sizeof name, "fgctrl", nullptr) ? tt_session_shm_open(name) : -1;
    if (fd >= 0) {
        struct stat st;
        if (!fstat(fd, &st) && st.st_uid == getuid() && !(st.st_mode & 077) && tt_fd_fill(fd, 4096))
            m = tt::mmap_unflocked(fd, 4096, PROT_READ | PROT_WRITE);
        if (m == MAP_FAILED) { close(fd); fd = -1; }
    }
    if (m != MAP_FAILED) {
        fg_ctrl_shm *s = (fg_ctrl_shm *)m;
        uint32_t zero = 0;
        if (!__atomic_compare_exchange_n(&s->magic, &zero, FG_CTRL_MAGIC, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE) &&
            zero != FG_CTRL_MAGIC) {
            munmap(m, 4096);
            if (fd >= 0) { close(fd); fd = -1; }
            m = MAP_FAILED;
        }
    }
    if (m == MAP_FAILED) {
        m = mmap(nullptr, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (m == MAP_FAILED) return nullptr;
        tt_vm_hide_range(m, 4096);
        ((fg_ctrl_shm *)m)->magic = FG_CTRL_MAGIC;
    }
    __atomic_store_n(&fg_ctrl_fd, fd, __ATOMIC_RELEASE);
    fg_ctrl_shm *s = (fg_ctrl_shm *)m;
    __atomic_store_n(&fg_ctrl_ptr, s, __ATOMIC_RELEASE);
    return s;
}

bool fg_pid_alive(uint32_t pid, uint64_t expected_st)
{
    if (!pid) return false;
    uint64_t st = read_proc_starttime((pid_t)pid, true);
    return st != 0 && (!expected_st || st == expected_st);
}
}   // namespace

namespace tt_user32 {
bool fg_locked_by_other(void)
{
    fg_ctrl_shm *s = fg_ctrl_map();
    if (!s) return false;
    uint32_t owner = __atomic_load_n(&s->lsfw_owner_pid, __ATOMIC_ACQUIRE);
    if (!owner || owner == tt_self_pid()) return false;
    uint64_t st = __atomic_load_n(&s->lsfw_start_time, __ATOMIC_ACQUIRE);
    if (fg_pid_alive(owner, st)) return true;
    FgCtrlWriteGuard wg;
    uint32_t cur = __atomic_load_n(&s->lsfw_owner_pid, __ATOMIC_ACQUIRE);
    uint64_t cst = __atomic_load_n(&s->lsfw_start_time, __ATOMIC_ACQUIRE);
    if (cur == owner && cst == st && !fg_pid_alive(cur, cst)) {
        __atomic_store_n(&s->lsfw_owner_pid, 0u, __ATOMIC_RELEASE);
        __atomic_store_n(&s->lsfw_start_time, 0ull, __ATOMIC_RELEASE);
    }
    return false;
}

/* Returns 1 if ASFW explicitly grants this process permission, 0 if no grant applies,
 * or -1 if the current foreground process explicitly granted ASFW to a different live PID. */
int fg_asfw_check(bool consume, char *tok_out, size_t tok_cap)
{
    if (tok_out && tok_cap) tok_out[0] = '\0';
    fg_ctrl_shm *s = fg_ctrl_map();
    if (!s) return 0;
    if (!__atomic_load_n(&s->asfw_pid, __ATOMIC_ACQUIRE)) return 0;
    FgAsfwSnap snap = {};
    if (!fg_ctrl_read_asfw_snap(s, &snap, tok_out && tok_cap > 1)) {
        FgCtrlWriteGuard wg;
        if (!fg_ctrl_read_asfw_snap(s, &snap, tok_out && tok_cap > 1)) return 0;
    }
    if (!snap.apid) return 0;
    uint32_t me = tt_self_pid();
    if (snap.apid == me || snap.apid == 0xFFFFFFFFu) {
        if (snap.apid == me && snap.ast && snap.ast != fg_my_start_time()) {
            FgCtrlWriteGuard wg;
            if (__atomic_load_n(&s->asfw_pid, __ATOMIC_RELAXED) == snap.apid &&
                __atomic_load_n(&s->asfw_start_time, __ATOMIC_RELAXED) == snap.ast)
                fg_ctrl_write_asfw_locked(s, 0u, 0u, 0ull, nullptr);
            return 0;
        }
        if (consume) {
            FgCtrlWriteGuard wg;
            FgAsfwSnap cur = {};
            if (!fg_ctrl_read_asfw_snap(s, &cur, tok_out && tok_cap > 1)) return 0;
            if (cur.apid != me && cur.apid != 0xFFFFFFFFu) return 0;
            if (cur.apid == me && cur.ast && cur.ast != fg_my_start_time()) {
                fg_ctrl_write_asfw_locked(s, 0u, 0u, 0ull, nullptr);
                return 0;
            }
            if (tok_out && tok_cap > 1 && cur.tok[0]) {
                size_t n = strlen(cur.tok);
                if (n >= tok_cap) n = tok_cap - 1;
                memcpy(tok_out, cur.tok, n);
                tok_out[n] = '\0';
            }
            fg_ctrl_write_asfw_locked(s, 0u, 0u, 0ull, nullptr);
            return 1;
        }
        if (tok_out && tok_cap > 1 && snap.tok[0]) {
            size_t n = strlen(snap.tok);
            if (n >= tok_cap) n = tok_cap - 1;
            memcpy(tok_out, snap.tok, n);
            tok_out[n] = '\0';
        }
        return 1;
    }
    if (snap.grantor == me) return 0;
    if (!fg_pid_alive(snap.apid, snap.ast)) {
        FgCtrlWriteGuard wg;
        if (__atomic_load_n(&s->asfw_pid, __ATOMIC_RELAXED) == snap.apid &&
            __atomic_load_n(&s->asfw_start_time, __ATOMIC_RELAXED) == snap.ast)
            fg_ctrl_write_asfw_locked(s, 0u, 0u, 0ull, nullptr);
        return 0;
    }
    if (tt_wl_available()) return tt_wl_may_activate() ? 0 : -1;
    pid_t fgp = 0;
    if (!xproc_other_fg_active(nullptr, &fgp) || (uint32_t)fgp != snap.grantor) {
        FgCtrlWriteGuard wg;
        if (__atomic_load_n(&s->asfw_pid, __ATOMIC_RELAXED) == snap.apid &&
            __atomic_load_n(&s->asfw_grantor, __ATOMIC_RELAXED) == snap.grantor)
            fg_ctrl_write_asfw_locked(s, 0u, 0u, 0ull, nullptr);
        return 0;
    }
    return -1;
}

void fg_on_foreground_taken(bool clear_own)
{
    fg_ctrl_shm *s = fg_ctrl_map();
    if (!s) return;
    uint32_t apid = __atomic_load_n(&s->asfw_pid, __ATOMIC_ACQUIRE);
    if (!apid) return;
    if (!clear_own && __atomic_load_n(&s->asfw_grantor, __ATOMIC_ACQUIRE) == tt_self_pid()) return;
    FgCtrlWriteGuard wg;
    uint32_t cur = __atomic_load_n(&s->asfw_pid, __ATOMIC_RELAXED);
    if (cur && (clear_own || __atomic_load_n(&s->asfw_grantor, __ATOMIC_RELAXED) != tt_self_pid()))
        fg_ctrl_write_asfw_locked(s, 0u, 0u, 0ull, nullptr);
}
}   // namespace tt_user32

static WINAPI BOOL tt_AllowSetForegroundWindow(DWORD pid)
{
    pid_t lpid = 0;
    if (pid != (DWORD)-1 /* ASFW_ANY */) {
        lpid = tt_linux_id(pid);
        if (lpid <= 0 || !tt_process_scope(lpid)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
    }
    if (fg_locked_by_other()) { tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }
    bool wl = tt_wl_available();
    bool has_right = wl ? tt_wl_may_activate() : !xproc_other_fg_active(nullptr, nullptr);
    char inherited_tok[512] = "";
    if (!has_right && fg_asfw_check(false, inherited_tok, sizeof inherited_tok) != 1) {
        tt_set_last_error(ERROR_ACCESS_DENIED);
        return FALSE;
    }
    fg_ctrl_shm *s = fg_ctrl_map();
    if (!s) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    uint32_t target = (pid == (DWORD)-1) ? 0xFFFFFFFFu : (uint32_t)lpid;
    uint64_t target_st = (pid == (DWORD)-1) ? 0ull : read_proc_starttime(lpid, true);
    if (pid != (DWORD)-1 && !target_st) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    char tok[512] = "";
    if (wl) {
        void *ct = tt_wl_child_token_begin();
        tt_wl_child_token_end(ct, tok, sizeof tok);
        if (!tok[0] && inherited_tok[0]) memcpy(tok, inherited_tok, sizeof tok);
    }
    FgCtrlWriteGuard wg;
    fg_ctrl_write_asfw_locked(s, target, tt_self_pid(), target_st, tok);
    return TRUE;
}
/* LSFW_LOCK / LSFW_UNLOCK: blocks other processes from taking foreground with SetForegroundWindow until unlocked
 * (or until the locking process exits). */
static WINAPI BOOL tt_LockSetForegroundWindow(UINT code)
{
    if (code != 1 /* LSFW_LOCK */ && code != 2 /* LSFW_UNLOCK */) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    fg_ctrl_shm *s = fg_ctrl_map();
    if (!s) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    if (fg_locked_by_other()) { tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }
    uint32_t me = tt_self_pid();
    bool wl = tt_wl_available();
    bool has_right = wl ? tt_wl_may_activate() : !xproc_other_fg_active(nullptr, nullptr);
    bool asfw_ok = has_right ? false : (fg_asfw_check(false, nullptr, 0) == 1);
    FgCtrlWriteGuard wg;
    uint32_t cur_owner = __atomic_load_n(&s->lsfw_owner_pid, __ATOMIC_ACQUIRE);
    if (cur_owner && cur_owner != me) {
        uint64_t cst = __atomic_load_n(&s->lsfw_start_time, __ATOMIC_ACQUIRE);
        if (fg_pid_alive(cur_owner, cst)) { tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }
        __atomic_store_n(&s->lsfw_owner_pid, 0u, __ATOMIC_RELEASE);
        __atomic_store_n(&s->lsfw_start_time, 0ull, __ATOMIC_RELEASE);
        cur_owner = 0;
    }
    if (code == 2 /* LSFW_UNLOCK */) {
        if (cur_owner == me) {
            __atomic_store_n(&s->lsfw_owner_pid, 0u, __ATOMIC_RELEASE);
            __atomic_store_n(&s->lsfw_start_time, 0ull, __ATOMIC_RELEASE);
            return TRUE;
        }
        if (!has_right && !asfw_ok) {
            tt_set_last_error(ERROR_ACCESS_DENIED);
            return FALSE;
        }
        return TRUE;
    }
    if (!has_right && cur_owner != me && !asfw_ok) {
        tt_set_last_error(ERROR_ACCESS_DENIED);
        return FALSE;
    }
    __atomic_store_n(&s->lsfw_start_time, fg_my_start_time(), __ATOMIC_RELAXED);
    __atomic_store_n(&s->lsfw_owner_pid, me, __ATOMIC_RELEASE);
    return TRUE;
}
/* Window stations and desktops: separate underlying objects from per-open handles.
 * Slots 0..63 map to 0x4E00..0x4E3F (reserved in sync.cpp); slots >= 64 map to 0x4E000000 + (slot - 64)
 * (disjoint from tt_object handles < 0x04000000 and HKEY >= 0x80000000; recognized by sync.cpp & security_objects.cpp). */
namespace {
constexpr uint32_t USER_HANDLE_LEGACY_BASE = 0x4E00u;
constexpr uint32_t USER_HANDLE_LEGACY_COUNT = 64u;
constexpr uint32_t USER_HANDLE_EXT_BASE = 0x4E000000u;
constexpr uint32_t USER_HANDLE_EXT_LIMIT = 0x50000000u;
constexpr size_t USER_HANDLE_MAX_SLOTS = (size_t)USER_HANDLE_LEGACY_COUNT + (size_t)(USER_HANDLE_EXT_LIMIT - USER_HANDLE_EXT_BASE);
struct user_object { char name[128]; bool desktop; bool used; bool builtin; bool interactive; int winsta_id; int refs; };
struct user_handle { bool used; int obj; uint8_t flags; DWORD access; uint64_t gen; uint32_t desk_bind_refs; };
std::vector<user_object> user_objects = {
    { "WinSta0", false, true, true, true, -1, 1 },
    { "Default", true, true, true, false, 0, 1 },
};
std::vector<std::vector<BYTE>> user_object_sds(2);
static const GENERIC_MAPPING_ winsta_mapping = { 0x00020303u, 0x0002001Cu, 0x00020060u, 0x000F037Fu };
static const GENERIC_MAPPING_ desktop_mapping = { 0x00020041u, 0x000200BEu, 0x00020100u, 0x000F01FFu };
std::vector<user_handle> user_handles = {
    { true, 0, 0, 0x000F037Fu, 1, 0 },
    { true, 1, 0, 0x000F01FFu, 2, 0 },
};
std::vector<uint32_t> user_object_free_slots;
std::vector<uint32_t> user_handle_free_slots;
uint64_t user_handle_gen_seq = 2;
tt::FastRwLock user_objects_lock;
pthread_once_t user_objects_once = PTHREAD_ONCE_INIT;
bool user_objects_inited = false;
HANDLE process_winsta = (HANDLE)(uintptr_t)0x4E00;   /* cannot be closed: its object stays */
bool process_winsta_interactive;   /* atomic: that object's, for every question about a monitor (is_interactive_winsta) */
HANDLE input_desktop_handle = (HANDLE)(uintptr_t)0x4E01;
int input_desktop_obj = 1;
std::unordered_map<uint64_t, HANDLE> thread_desktops;
uint32_t thread_desktop_count = 0;
std::unordered_map<HWND, int> window_desktops;
bool has_extra_window_desktops = false;
}
bool tt_user32::has_custom_desktop = false;
namespace {

void service_winsta_name(char *out, size_t n);
void user_objects_init_once(void)
{
    DWORD saved_le = tt_get_last_error();
    if (tt_session0) {   /* a service's process: its non-interactive window station (services:service:100) */
        char ws[64];
        service_winsta_name(ws, sizeof ws);
        tt::ScopedFastWrLock l(user_objects_lock);
        snprintf(user_objects[0].name, sizeof user_objects[0].name, "%s", ws);
        user_objects[0].interactive = false;
    }
    typedef void (WINAPI *gsi_t)(void *);
    if (auto gsi = (gsi_t)U32M_CACHED_BUILTIN("kernel32", "GetStartupInfoW")) {
        struct si_w {
            DWORD cb; WCHAR *reserved, *desktop, *title;
            DWORD x, y, xs, ys, xc, yc, fill, flags;
            WORD show, cb2; BYTE *res2; HANDLE in, out, err;
        } si = {};
        gsi(&si);
        if (si.desktop && si.desktop[0]) {
            if (char *u = tt_w2u(si.desktop, -1)) {
                tt::ScopedFastWrLock l(user_objects_lock);
                if (char *bs = strchr(u, '\\')) {
                    *bs = 0;
                    if (u[0] && !(tt_session0 && !strcasecmp(u, "WinSta0"))) {
                        snprintf(user_objects[0].name, sizeof user_objects[0].name, "%s", u);
                        user_objects[0].interactive = !tt_session0 && !strcasecmp(u, "WinSta0");
                    }
                    if (bs[1]) snprintf(user_objects[1].name, sizeof user_objects[1].name, "%s", bs + 1);
                } else {
                    snprintf(user_objects[1].name, sizeof user_objects[1].name, "%s", u);
                }
                free(u);
            }
        }
    }
    process_winsta_interactive = user_objects[0].interactive;
    __atomic_store_n(&user_objects_inited, true, __ATOMIC_RELEASE);
    tt_set_last_error(saved_le);
}
static WINAPI __attribute__((noinline, cold)) void ensure_user_objects_init_slow_ms(void)
{
    pthread_once(&user_objects_once, user_objects_init_once);
}
static inline __attribute__((always_inline)) void ensure_user_objects_init(void)
{
    if (__builtin_expect(!__atomic_load_n(&user_objects_inited, __ATOMIC_ACQUIRE), 0))
        ensure_user_objects_init_slow_ms();
}

void service_winsta_name(char *out, size_t n)
{
    DWORD saved_le = tt_get_last_error();
    DWORD low = 0x13e7u;
    LONG high = 0;
    typedef BOOL (WINAPI *gti_t)(HANDLE, DWORD, void *, DWORD, DWORD *);
    if (auto gti = (gti_t)U32M_CACHED_BUILTIN("advapi32", "GetTokenInformation")) {
        BYTE ts[64] = {};
        DWORD rl = 0;
        if (gti((HANDLE)(LONG_PTR)-4, 10 /* TokenStatistics */, ts, sizeof ts, &rl) && rl >= 16) {
            memcpy(&low, ts + 8, 4);
            memcpy(&high, ts + 12, 4);
        }
    }
    snprintf(out, n, "Service-0x%lx-%lx$", (unsigned long)(uint32_t)high, (unsigned long)low);
    tt_set_last_error(saved_le);
}
DWORD map_winsta_access(DWORD a)
{
    DWORD r = a & 0x000F037Fu;
    if (a & 0x80000000u) r |= 0x00020303u;   /* GENERIC_READ */
    if (a & 0x40000000u) r |= 0x0002001Cu;   /* GENERIC_WRITE */
    if (a & 0x20000000u) r |= 0x00020060u;   /* GENERIC_EXECUTE */
    if (a & 0x12000000u) r |= 0x000F037Fu;   /* GENERIC_ALL / MAXIMUM_ALLOWED */
    return r;
}
DWORD map_desktop_access(DWORD a)
{
    DWORD r = a & 0x000F01FFu;
    if (a & 0x80000000u) r |= 0x00020041u;   /* GENERIC_READ */
    if (a & 0x40000000u) r |= 0x000200BEu;   /* GENERIC_WRITE */
    if (a & 0x20000000u) r |= 0x00020100u;   /* GENERIC_EXECUTE */
    if (a & 0x12000000u) r |= 0x000F01FFu;   /* GENERIC_ALL / MAXIMUM_ALLOWED */
    return r;
}
static inline HANDLE user_handle_from_slot(size_t i)
{
    if (i < USER_HANDLE_LEGACY_COUNT) return (HANDLE)(uintptr_t)(USER_HANDLE_LEGACY_BASE + i);
    return (HANDLE)(uintptr_t)(USER_HANDLE_EXT_BASE + (i - USER_HANDLE_LEGACY_COUNT));
}
static inline bool user_handle_to_slot(HANDLE h, size_t *slot_out)
{
    uintptr_t v = (uintptr_t)h;
    if (v >= USER_HANDLE_LEGACY_BASE && v - USER_HANDLE_LEGACY_BASE < USER_HANDLE_LEGACY_COUNT) {
        *slot_out = (size_t)(v - USER_HANDLE_LEGACY_BASE);
        return true;
    }
    if (v >= USER_HANDLE_EXT_BASE && v < USER_HANDLE_EXT_LIMIT) {
        *slot_out = (size_t)USER_HANDLE_LEGACY_COUNT + (size_t)(v - USER_HANDLE_EXT_BASE);
        return true;
    }
    return false;
}
static inline bool user_obj_valid_locked(int oi)
{
    return oi >= 0 && (size_t)oi < user_objects.size() && user_objects[(size_t)oi].used;
}
void free_user_object_slot_locked(int oi)
{
    if (oi < 0 || (size_t)oi >= user_objects.size() || !user_objects[(size_t)oi].used) return;
    user_objects[(size_t)oi].used = false;
    user_object_sds[(size_t)oi].clear();
    if (tt::try_vec_grow(user_object_free_slots, user_object_free_slots.size() + 1))
        user_object_free_slots.push_back((uint32_t)oi);
}
void push_free_user_handle_slot_locked(size_t slot)
{
    if (slot <= (size_t)UINT32_MAX && tt::try_vec_grow(user_handle_free_slots, user_handle_free_slots.size() + 1))
        user_handle_free_slots.push_back((uint32_t)slot);
}
int alloc_user_object_locked(void)
{
    while (!user_object_free_slots.empty()) {
        uint32_t i = user_object_free_slots.back();
        user_object_free_slots.pop_back();
        if (i < user_objects.size() && !user_objects[i].used) return (int)i;
    }
    size_t n = user_objects.size();
    if (n >= (size_t)INT_MAX) return -1;
    if (!tt::try_vec_grow(user_objects, n + 1) || !tt::try_vec_grow(user_object_sds, n + 1)) return -1;
    user_objects.push_back({});
    user_object_sds.emplace_back();
    return (int)n;
}
user_handle *user_handle_locked(HANDLE h)
{
    size_t i = 0;
    if (!user_handle_to_slot(h, &i) || i >= user_handles.size() || !user_handles[i].used) return NULL;
    if (!user_obj_valid_locked(user_handles[i].obj)) return NULL;
    return &user_handles[i];
}
user_object *user_obj_locked(HANDLE h)
{
    user_handle *uh = user_handle_locked(h);
    return uh ? &user_objects[uh->obj] : NULL;
}
HANDLE alloc_user_handle_locked(int obj_idx, uint8_t flags, DWORD access, uint64_t *gen_out = nullptr)
{
    size_t slot = user_handles.size();
    while (!user_handle_free_slots.empty()) {
        uint32_t i = user_handle_free_slots.back();
        user_handle_free_slots.pop_back();
        if (i < user_handles.size() && !user_handles[i].used) { slot = i; break; }
    }
    if (slot == user_handles.size()) {
        if (slot >= USER_HANDLE_MAX_SLOTS || !tt::try_vec_grow(user_handles, slot + 1)) return NULL;
        user_handles.push_back({});
    }
    user_handles[slot].used = true;
    user_handles[slot].obj = obj_idx;
    user_handles[slot].flags = (uint8_t)(flags & 3u);
    user_handles[slot].access = access;
    user_handles[slot].gen = ++user_handle_gen_seq;
    user_handles[slot].desk_bind_refs = 0;
    if (gen_out) *gen_out = user_handles[slot].gen;
    user_objects[obj_idx].refs++;
    return user_handle_from_slot(slot);
}
uint64_t find_live_thread_serial_desk(DWORD tid)
{
    if (tid == 0) return 0;
    if (tt_thread *me = tt_thread_has_teb_ms() ? tt_current() : nullptr;
        me && me->tid == tt_linux_id(tid) && !me->finished)
        return me->serial;
    uint64_t ser = 0;
    tt::ScopedRdLock rlk(tt_threads_lock);
    for (tt_thread *t = tt_threads; t; t = t->next) {
        if (t->tid == tt_linux_id(tid) && !t->finished) { ser = t->serial; break; }
    }
    return ser;
}
HANDLE thread_desktop_locked(uint64_t ser)
{
    auto it = thread_desktops.find(ser);
    if (it != thread_desktops.end()) {
        user_object *o = user_obj_locked(it->second);
        if (o && o->desktop) return it->second;
    }
    return (HANDLE)(uintptr_t)0x4E01;
}
struct SA_ { DWORD len; void *sd; BOOL inherit; };
static const GENERIC_MAPPING_ *user_obj_mapping(bool desktop) { return desktop ? &desktop_mapping : &winsta_mapping; }
static std::vector<BYTE> user_obj_query_sd(const std::vector<BYTE> &stored, bool desktop, DWORD what)
{
    sid_buf own = user_sid(), grp = none_group_sid();
    eff_dacl dd = default_dacl(user_obj_mapping(desktop));
    sd_view v = {};
    v.part[0] = own.b;
    v.part[1] = grp.b;
    v.part[3] = dd.null ? NULL : dd.acl.data();
    v.ctrl = (WORD)(0x0004 | dd.ctrl);
    if (!stored.empty()) {
        sd_view sv = {};
        if (view_sd((const SD_ *)stored.data(), stored.size(), sv)) {
            if (sv.part[0]) { v.part[0] = sv.part[0]; v.ctrl = (WORD)((v.ctrl & ~part_ctrl[0]) | (sv.ctrl & part_ctrl[0])); }
            if (sv.part[1]) { v.part[1] = sv.part[1]; v.ctrl = (WORD)((v.ctrl & ~part_ctrl[1]) | (sv.ctrl & part_ctrl[1])); }
            if (sv.ctrl & 0x10) { v.part[2] = sv.part[2]; v.ctrl = (WORD)((v.ctrl & ~part_ctrl[2]) | (sv.ctrl & part_ctrl[2])); }
            if (sv.ctrl & 0x04) { v.part[3] = sv.part[3]; v.ctrl = (WORD)((v.ctrl & ~part_ctrl[3]) | (sv.ctrl & part_ctrl[3])); }
        }
    }
    return finish_sd(v, what & 0x1F, nullptr);
}
static std::vector<BYTE> user_obj_merge_sacl_part(const ACL_ *stored_sacl, const ACL_ *given_sacl, bool replace_labels)
{
    std::vector<BYTE> aces;
    WORD n = 0;
    for (int pass = 0; pass < 2; pass++) {
        const ACL_ *a = pass ? stored_sacl : given_sacl;
        if (!a) continue;
        const BYTE *p = (const BYTE *)(a + 1);
        for (WORD i = 0; i < a->AceCount; i++, p += tt_rd16_le(p + 2)) {
            bool is_label = p[0] == 0x11 /* SYSTEM_MANDATORY_LABEL_ACE_TYPE */;
            if ((is_label == replace_labels) == !pass) ace_put(aces, n, p, p[1], tt_rd32_le(p + 4), nullptr);
        }
    }
    return make_acl(aces, n, given_sacl ? acl_rev(given_sacl) : stored_sacl ? acl_rev(stored_sacl) : 2);
}
static DWORD user_obj_merge_sd_blob(std::vector<BYTE> &stored, bool desktop, DWORD what, const std::vector<BYTE> &in_blob)
{
    sd_view in = {};
    if (!view_sd((const SD_ *)in_blob.data(), in_blob.size(), in)) return ERROR_INVALID_SECURITY_DESCR;
    if ((what & 1) && !in.part[0]) return ERROR_INVALID_OWNER;
    if ((what & 2) && !in.part[1]) return ERROR_INVALID_PRIMARY_GROUP;
    std::vector<BYTE> base = user_obj_query_sd(stored, desktop, 0xF);
    sd_view v = {};
    if (!view_sd((const SD_ *)base.data(), base.size(), v)) return ERROR_INVALID_SECURITY_DESCR;
    std::vector<BYTE> mapped_dacl, merged_sacl;
    if (what & 1) { v.part[0] = in.part[0]; v.ctrl = (WORD)((v.ctrl & ~part_ctrl[0]) | (in.ctrl & part_ctrl[0])); }
    if (what & 2) { v.part[1] = in.part[1]; v.ctrl = (WORD)((v.ctrl & ~part_ctrl[1]) | (in.ctrl & part_ctrl[1])); }
    if ((what & 0x18) == 0x18) {
        v.part[2] = (in.ctrl & 0x10) ? in.part[2] : NULL;
        v.ctrl = (WORD)((v.ctrl & ~part_ctrl[2]) | (in.ctrl & part_ctrl[2]) | 0x10);
    } else if (what & 0x10) {
        /* LABEL_SECURITY_INFORMATION only: replace mandatory label ACEs while keeping audit ACEs. */
        acl_overflow = false;
        merged_sacl = user_obj_merge_sacl_part((v.ctrl & 0x10) ? (const ACL_ *)v.part[2] : NULL,
                                               (in.ctrl & 0x10) ? (const ACL_ *)in.part[2] : NULL, true);
        if (acl_overflow) return ERROR_INVALID_ACL;
        v.part[2] = merged_sacl.data();
        v.ctrl |= 0x10;
    } else if (what & 0x08) {
        /* SACL_SECURITY_INFORMATION only: replace audit ACEs while preserving mandatory label ACEs. */
        acl_overflow = false;
        const ACL_ *old_sacl = (v.ctrl & 0x10) ? (const ACL_ *)v.part[2] : NULL;
        const ACL_ *new_sacl = (in.ctrl & 0x10) ? (const ACL_ *)in.part[2] : NULL;
        merged_sacl = user_obj_merge_sacl_part(old_sacl, new_sacl, false);
        if (acl_overflow) return ERROR_INVALID_ACL;
        const ACL_ *res_acl = (const ACL_ *)merged_sacl.data();
        v.part[2] = (!new_sacl && (!res_acl || res_acl->AceCount == 0)) ? NULL : merged_sacl.data();
        v.ctrl = (WORD)((v.ctrl & ~part_ctrl[2]) | (in.ctrl & part_ctrl[2]) | 0x10);
    }
    if (what & 4) {
        if ((in.ctrl & 4) && in.part[3]) {
            mapped_dacl = mapped_acl((const ACL_ *)in.part[3], user_obj_mapping(desktop));
            v.part[3] = mapped_dacl.data();
        } else {
            v.part[3] = NULL;
        }
        v.ctrl = (WORD)((v.ctrl & ~part_ctrl[3]) | (in.ctrl & part_ctrl[3]) | 0x4);
    }
    stored = build_sd(v, 0xF);
    return 0;
}
static DWORD user_obj_init_sd(const std::vector<BYTE> &in_blob, bool desktop, std::vector<BYTE> *out)
{
    out->clear();
    if (in_blob.empty()) return 0;
    sd_view in = {};
    if (!view_sd((const SD_ *)in_blob.data(), in_blob.size(), in)) return ERROR_INVALID_SECURITY_DESCR;
    DWORD what = 0;
    if (in.part[0]) what |= 1;
    if (in.part[1]) what |= 2;
    if (in.ctrl & 0x10) what |= 0x18;
    if (in.ctrl & 0x04) what |= 4;
    if (!what) return 0;
    return user_obj_merge_sd_blob(*out, desktop, what, in_blob);
}
static DWORD user_obj_check_access(const std::vector<BYTE> &stored, bool desktop, DWORD desired, DWORD default_mapped, DWORD *granted_out)
{
    const GENERIC_MAPPING_ *m = user_obj_mapping(desktop);
    if (desired & ~0xF31FFFFFu) return ERROR_ACCESS_DENIED;
    const DWORD sacl_bit = desired & 0x01000000u;
    const bool max = (desired & 0x02000000u) != 0;
    const DWORD req = map_generic(desired & ~0x03000000u, m);
    if (req & ~m->GenericAll) return ERROR_ACCESS_DENIED;
    if (!max && !req && !sacl_bit) return ERROR_ACCESS_DENIED;
    if (stored.empty()) {
        TokRef tok((HANDLE)(LONG_PTR)-6);
        if (!tok) return ERROR_ACCESS_DENIED;
        if (token_type_imp(tok.t) && (tok.t->kind & 0xFFu) < 2u /* SecurityImpersonation */)
            return ERROR_ACCESS_DENIED;
        if (sacl_bit && ((tok.t->kind & IMP_ANONYMOUS) || !token_priv_enabled(tok.t, 8 /* SeSecurityPrivilege */)))
            return ERROR_PRIVILEGE_NOT_HELD;
        bool need_dacl = false;
        DWORD level = 0;
        {
            tt::SysvScopedLock l(tok->lock);
            need_dacl = tok->appcontainer || tok->nrestrict > 0 || (tok->kind & IMP_ANONYMOUS) != 0;
            level = (tok->kind & IMP_ANONYMOUS) ? 0u : token_effective_il_locked(tok.t);
        }
        if (need_dacl) {
            sid_buf own = user_sid(), grp = none_group_sid();
            std::vector<BYTE> dd = token_default_dacl(process_token());
            std::vector<BYTE> md = dd.empty() ? std::vector<BYTE>{} : mapped_acl((const ACL_ *)dd.data(), m);
            sd_view v = {};
            v.part[0] = own.b;
            v.part[1] = grp.b;
            v.part[3] = md.empty() ? NULL : md.data();
            v.ctrl = 0x0004;
            DWORD g = 0;
            DWORD e = object_access_tok(v, desired, m, &g, -6);
            if (e) return e;
            *granted_out = g;
            return 0;
        }
        DWORD g = max ? (m->GenericAll | req | sacl_bit) : ((default_mapped & m->GenericAll) | sacl_bit);
        if (8192u /* Medium IL */ > level) {
            g &= ~tt_mic_denied(1u /* NO_WRITE_UP */, m->GenericRead, m->GenericWrite, m->GenericExecute);
            if (((req | sacl_bit) & ~g) || (max && !g))
                return ERROR_ACCESS_DENIED;
        }
        *granted_out = g;
        return 0;
    }
    DWORD g = 0;
    DWORD e = object_access((const SD_ *)stored.data(), desired, m, &g);
    if (e) return e;
    *granted_out = g;
    return 0;
}
HANDLE user_obj_open(const WCHAR *wname, bool desktop, bool create, BOOL inherit, DWORD access, const void *sa = nullptr)
{
    ensure_user_objects_init();
    tt_sa_copy sa_own = {};
    const void *sa_p = sa;
    DWORD refused = 0;
    if (sa_p) {
        refused = sa_own.check(sa_p);
        if (refused && !tt_sa_refuses_new(refused, sa_p)) { tt_set_last_error(refused); return NULL; }
        if (sa_own.own.inherit) inherit = TRUE;
    }
    if (desktop) {
        if (!wname || !*wname) { tt_set_last_error(ERROR_INVALID_HANDLE); return NULL; }
        for (const WCHAR *p = wname; *p; p++) {
            if (*p == '\\') { tt_set_last_error(161 /* ERROR_BAD_PATHNAME */); return NULL; }
        }
    } else if (wname) {
        for (const WCHAR *p = wname; *p; p++) {
            if (*p == '\\') { tt_set_last_error(3 /* ERROR_PATH_NOT_FOUND */); return NULL; }
        }
    }
    DWORD mapped = desktop ? map_desktop_access(access) : map_winsta_access(access);
    bool desk_bad_access = false;
    if (desktop) {
        /* Win11 26100 (wave_1342:135, :139): unknown desktop specific bits (0xFE00) are rejected even with valid bits;
         * creating a new desktop with non-zero invalid access fails ERROR_NOT_ENOUGH_MEMORY (8). */
        desk_bad_access = (access & ~0xF30F01FFu) != 0 || ((create || access != 0) && !mapped && !(access & 0x01000000u));
        if (!create && desk_bad_access) { tt_set_last_error(ERROR_ACCESS_DENIED); return NULL; }
        if (!create) mapped |= 0x0081u;   /* DESKTOP_READOBJECTS | DESKTOP_WRITEOBJECTS */
    } else {
        if ((access & ~0xF30F037Fu) != 0 || (!mapped && !(access & 0x01000000u))) { tt_set_last_error(ERROR_ACCESS_DENIED); return NULL; }
    }
    if (!desk_bad_access && (access & 0x01000000u /* ACCESS_SYSTEM_SECURITY */) && !priv_enabled(8 /* SeSecurityPrivilege */)) {
        tt_set_last_error(ERROR_PRIVILEGE_NOT_HELD);
        return NULL;
    }
    char def_ws[64];
    char *n = nullptr;
    if (!desktop && (!wname || !*wname)) {
        service_winsta_name(def_ws, sizeof def_ws);
        n = strdup(def_ws);
    } else {
        n = tt_w2u(wname, -1);
    }
    if (!n) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    std::vector<BYTE> init_sd;
    if (create && !sa_own.sd.empty() && !refused) {
        if (DWORD e = user_obj_init_sd(sa_own.sd, desktop, &init_sd)) {
            free(n);
            tt_set_last_error(e);
            return NULL;
        }
    }
    tt::ScopedFastWrLock l(user_objects_lock);
    user_handle *pws = user_handle_locked(process_winsta);
    int cur_ws = (pws && !user_objects[pws->obj].desktop) ? pws->obj : 0;
    for (size_t i = 0; i < user_objects.size(); i++) {
        if (user_objects[i].used && user_objects[i].desktop == desktop &&
            (desktop || user_objects[i].refs > 0 || user_objects[i].builtin) &&
            (!desktop || user_objects[i].winsta_id == cur_ws) &&
            !strcasecmp(user_objects[i].name, n)) {
            if (desk_bad_access) { free(n); tt_set_last_error(ERROR_ACCESS_DENIED); return NULL; }
            std::vector<BYTE> sd_copy = user_object_sds[i];
            DWORD check_req = (desktop && !create && access == 0) ? 0x0081u : access;
            DWORD granted = mapped | (access & 0x01000000u);
            DWORD e = user_obj_check_access(sd_copy, desktop, check_req, mapped, &granted);
            if (e) { free(n); tt_set_last_error(e); return NULL; }
            HANDLE h = alloc_user_handle_locked((int)i, (uint8_t)(inherit ? 1u : 0u), granted);
            free(n);
            if (!h) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
            return h;
        }
    }
    if (refused) { free(n); tt_set_last_error(refused); return NULL; }
    if (desk_bad_access) { free(n); tt_set_last_error(access == 0 ? ERROR_ACCESS_DENIED : ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    if (!create) { free(n); tt_set_last_error(2 /* ERROR_FILE_NOT_FOUND */); return NULL; }
    int free_obj = alloc_user_object_locked();
    if (free_obj < 0) { free(n); tt_set_last_error(8 /* ERROR_NOT_ENOUGH_MEMORY */); return NULL; }
    snprintf(user_objects[free_obj].name, sizeof user_objects[free_obj].name, "%s", n);
    user_objects[free_obj].desktop = desktop;
    user_objects[free_obj].used = true;
    user_objects[free_obj].builtin = false;
    user_objects[free_obj].interactive = !desktop && !strcasecmp(n, "WinSta0");
    user_objects[free_obj].winsta_id = desktop ? cur_ws : -1;
    user_objects[free_obj].refs = 0;
    user_object_sds[free_obj] = std::move(init_sd);
    free(n);
    HANDLE h = alloc_user_handle_locked(free_obj, (uint8_t)(inherit ? 1u : 0u), mapped | (access & 0x01000000u));
    if (!h) { free_user_object_slot_locked(free_obj); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    if (desktop && free_obj != 1) __atomic_store_n(&has_custom_desktop, true, __ATOMIC_RELEASE);
    if (!desktop) tt_set_last_error(0);   /* sweep182, q1440.sacl.CreateWindowStationW.*; CreateDesktopW keeps it */
    return h;
}
}
bool tt_user_object_name(HANDLE h, bool *desktop, char *name, size_t n, DWORD *access, int *refs)
{
    ensure_user_objects_init();
    tt::ScopedFastRdLock l(user_objects_lock);
    user_handle *uh = user_handle_locked(h);
    if (!uh) return false;
    user_object *o = &user_objects[uh->obj];
    *desktop = o->desktop; *access = uh->access; *refs = o->refs;
    snprintf(name, n, "%s", o->name);
    return true;
}
static WINAPI TT_NOSP HANDLE tt_GetProcessWindowStation(void)
{
    ensure_user_objects_init();
    return __atomic_load_n(&process_winsta, __ATOMIC_ACQUIRE);
}
static WINAPI BOOL tt_SetProcessWindowStation(HANDLE h)
{
    ensure_user_objects_init();
    tt::ScopedFastWrLock l(user_objects_lock);
    user_object *o = user_obj_locked(h);
    if (!o || o->desktop) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    __atomic_store_n(&process_winsta, h, __ATOMIC_RELEASE);
    __atomic_store_n(&process_winsta_interactive, o->interactive, __ATOMIC_RELEASE);
    return TRUE;
}
WINAPI TT_NOSP bool tt_user32::is_interactive_winsta(void)
{
    ensure_user_objects_init();
    return __atomic_load_n(&process_winsta_interactive, __ATOMIC_ACQUIRE);
}
static WINAPI __attribute__((noinline, cold)) HANDLE get_thread_desktop_slow_ms(uint64_t ser)
{
    tt::ScopedFastRdLock l(user_objects_lock);
    return thread_desktop_locked(ser);
}
static WINAPI TT_NOSP HANDLE tt_GetThreadDesktop(DWORD t)
{
    ensure_user_objects_init();
    uint64_t ser = find_live_thread_serial_desk(t);
    if (!ser) { tt_set_last_error(ERROR_INVALID_PARAMETER); return NULL; }
    if (__builtin_expect(__atomic_load_n(&thread_desktop_count, __ATOMIC_ACQUIRE) == 0, 1))
        return (HANDLE)(uintptr_t)0x4E01;
    return get_thread_desktop_slow_ms(ser);
}
void tt_user32::desktop_thread_exit(tt_thread *t)
{
    if (!t || !__atomic_load_n(&thread_desktop_count, __ATOMIC_ACQUIRE)) return;
    uint64_t ser = t->serial;
    tt::ScopedFastWrLock l(user_objects_lock);
    auto it = thread_desktops.find(ser);
    if (it != thread_desktops.end()) {
        if (user_handle *old_uh = user_handle_locked(it->second); old_uh && old_uh->desk_bind_refs > 0)
            old_uh->desk_bind_refs--;
        thread_desktops.erase(it);
        __atomic_store_n(&thread_desktop_count, (uint32_t)thread_desktops.size(), __ATOMIC_RELEASE);
    }
}
int tt_user32::get_input_desktop_obj(void)
{
    if (__builtin_expect(!__atomic_load_n(&has_custom_desktop, __ATOMIC_ACQUIRE), 1)) return 1;
    ensure_user_objects_init();
    tt::ScopedFastRdLock l(user_objects_lock);
    if (!user_obj_valid_locked(input_desktop_obj) || !user_objects[input_desktop_obj].desktop)
        return 1;
    return input_desktop_obj;
}
WINAPI int tt_user32::get_thread_desktop_obj(tt_thread *t)
{
    if (__builtin_expect(!__atomic_load_n(&has_custom_desktop, __ATOMIC_ACQUIRE), 1)) return 1;
    ensure_user_objects_init();
    if (!t) return 1;
    uint64_t ser = t->serial;
    tt::ScopedFastRdLock l(user_objects_lock);
    HANDLE h = thread_desktop_locked(ser);
    user_handle *uh = user_handle_locked(h);
    return uh ? uh->obj : 1;
}
bool tt_user32::thread_on_input_desktop(void)
{
    if (__builtin_expect(!__atomic_load_n(&has_custom_desktop, __ATOMIC_ACQUIRE), 1)) return true;
    ensure_user_objects_init();
    uint64_t ser = tt_ensure_thread()->serial;
    tt::ScopedFastRdLock l(user_objects_lock);
    HANDLE h = thread_desktop_locked(ser);
    user_handle *uh = user_handle_locked(h);
    int cur = uh ? uh->obj : 1;
    int inp = (!user_obj_valid_locked(input_desktop_obj) || !user_objects[input_desktop_obj].desktop) ? 1 : input_desktop_obj;
    return cur == inp;
}
void tt_user32::desktop_window_created(HWND h, tt_thread *t)
{
    if (!h || !t) return;
    int obj = get_thread_desktop_obj(t);
    if (obj == 1 && !__atomic_load_n(&has_extra_window_desktops, __ATOMIC_ACQUIRE)) return;
    tt::ScopedFastWrLock l(user_objects_lock);
    if (obj != 1) {
        auto it = window_desktops.find(h);
        if (it != window_desktops.end()) {
            it->second = obj;
            __atomic_store_n(&has_extra_window_desktops, true, __ATOMIC_RELEASE);
        } else if (tt::try_hash_insert_probe(window_desktops)) {
            window_desktops.emplace(h, obj);
            __atomic_store_n(&has_extra_window_desktops, true, __ATOMIC_RELEASE);
        }
    } else {
        window_desktops.erase(h);
    }
}
void tt_user32::desktop_window_destroyed(HWND h)
{
    if (!h || !__atomic_load_n(&has_extra_window_desktops, __ATOMIC_ACQUIRE)) return;
    tt::ScopedFastWrLock l(user_objects_lock);
    window_desktops.erase(h);
}
int tt_user32::desktop_window_obj(HWND h)
{
    if (!h || !__atomic_load_n(&has_extra_window_desktops, __ATOMIC_ACQUIRE)) return 1;
    tt::ScopedFastRdLock l(user_objects_lock);
    auto it = window_desktops.find(h);
    return it != window_desktops.end() ? it->second : 1;
}
static uint32_t desktop_obj_hash_locked(int obj)
{
    if (!user_obj_valid_locked(obj) || !user_objects[obj].desktop) obj = 1;
    int ws = user_objects[obj].winsta_id;
    if (!user_obj_valid_locked(ws) || user_objects[ws].desktop) ws = 0;
    uint32_t h = TT_FNV1A_32_OFFSET;
    auto mix = [&](unsigned char c) {
        if (c >= 'A' && c <= 'Z') c = (unsigned char)(c + ('a' - 'A'));
        h ^= c;
        h *= TT_FNV1A_32_PRIME;
    };
    for (const char *p = user_objects[ws].name; *p; ++p) mix((unsigned char)*p);
    mix('\\');
    for (const char *p = user_objects[obj].name; *p; ++p) mix((unsigned char)*p);
    return h ? h : 1u;
}
void tt_user32::desktop_init_for_rawinput(void)
{
    ensure_user_objects_init();
}
uint32_t tt_user32::get_thread_desktop_hash(tt_thread *t)
{
    ensure_user_objects_init();
    tt::ScopedFastRdLock l(user_objects_lock);
    int obj = 1;
    if (t && __atomic_load_n(&has_custom_desktop, __ATOMIC_ACQUIRE)) {
        HANDLE dh = thread_desktop_locked(t->serial);
        if (user_handle *uh = user_handle_locked(dh)) obj = uh->obj;
    }
    return desktop_obj_hash_locked(obj);
}
uint32_t tt_user32::desktop_window_hash(HWND h)
{
    /* Called on TEB-less tt-xmsg thread: must NOT call ensure_user_objects_init(). */
    tt::ScopedFastRdLock l(user_objects_lock);
    int obj = 1;
    if (h && __atomic_load_n(&has_extra_window_desktops, __ATOMIC_ACQUIRE)) {
        auto it = window_desktops.find(h);
        if (it != window_desktops.end()) obj = it->second;
    }
    return desktop_obj_hash_locked(obj);
}
static WINAPI BOOL tt_SetThreadDesktop(HANDLE h)
{
    ensure_user_objects_init();
    tt_thread *me = tt_ensure_thread();
    uint64_t ser = me->serial;
    bool has_wnd = false;
    pthread_mutex_lock(&win_lock);
    FOR_WINDOWS(w) {
        if (!w->destroyed && w->thread == me) { has_wnd = true; break; }
    }
    pthread_mutex_unlock(&win_lock);
    tt::ScopedFastWrLock l(user_objects_lock);
    user_handle *uh = user_handle_locked(h);
    user_object *o = uh ? &user_objects[uh->obj] : NULL;
    if (!o || !o->desktop) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    HANDLE cur_desk = thread_desktop_locked(ser);
    if (has_wnd && cur_desk != h) { tt_set_last_error(170 /* ERROR_BUSY */); return FALSE; }
    if ((uh->access & 0x0081u) != 0x0081u /* DESKTOP_READOBJECTS | DESKTOP_WRITEOBJECTS */) {
        tt_set_last_error(ERROR_ACCESS_DENIED);
        return FALSE;
    }
    auto it = thread_desktops.find(ser);
    if (it != thread_desktops.end()) {
        if (uh->obj != 1) __atomic_store_n(&has_custom_desktop, true, __ATOMIC_RELEASE);
        if (it->second == h) return TRUE;
        if (user_handle *old_uh = user_handle_locked(it->second); old_uh && old_uh->desk_bind_refs > 0)
            old_uh->desk_bind_refs--;
        it->second = h;
        uh->desk_bind_refs++;
        return TRUE;
    }
    if (!tt::try_hash_insert_probe(thread_desktops)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    if (uh->obj != 1) __atomic_store_n(&has_custom_desktop, true, __ATOMIC_RELEASE);
    thread_desktops.emplace(ser, h);
    uh->desk_bind_refs++;
    __atomic_store_n(&thread_desktop_count, (uint32_t)thread_desktops.size(), __ATOMIC_RELEASE);
    return TRUE;
}
static bool peek_acp2w(const char *s, WCHAR **out)
{
    *out = NULL;
    if (!s) return true;
    std::string tmp;
    bool oom = false;
    if (!tt_peek_guest_astr(s, tmp, false, &oom)) {
        tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : 998 /* ERROR_NOACCESS */);
        return false;
    }
    if (tmp.size() > (size_t)INT32_MAX) { tt_set_last_error(ERROR_INVALID_PARAMETER); return false; }
    WCHAR *w = tt_acp2w(tmp.c_str(), (int)tmp.size());
    if (!w) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return false; }
    *out = w;
    return true;
}
static WINAPI HANDLE tt_CreateWindowStationW(const WCHAR *name, DWORD flags, DWORD access, void *sa) { (void)flags; return user_obj_open(name, false, true, FALSE, access, sa); }
static WINAPI HANDLE tt_CreateWindowStationA(const char *name, DWORD flags, DWORD access, void *sa)
{
    WCHAR *w = NULL;
    if (!peek_acp2w(name, &w)) return NULL;
    HANDLE h = tt_CreateWindowStationW(w, flags, access, sa);
    free(w);
    return h;
}
static WINAPI HANDLE tt_OpenWindowStationW(const WCHAR *name, BOOL inherit, DWORD access)
{
    if (!name) { tt_set_last_error(2 /* ERROR_FILE_NOT_FOUND */); return NULL; }   /* no default station, as Windows */
    return user_obj_open(name, false, false, inherit, access);
}
static WINAPI HANDLE tt_OpenWindowStationA(const char *name, BOOL inherit, DWORD access)
{
    WCHAR *w = NULL;
    if (!peek_acp2w(name, &w)) return NULL;
    HANDLE h = tt_OpenWindowStationW(w, inherit, access);
    free(w);
    return h;
}
static WINAPI HANDLE tt_CreateDesktopW(const WCHAR *name, const WCHAR *dev, void *mode, DWORD flags, DWORD access, void *sa) { (void)dev; (void)mode; (void)flags; return user_obj_open(name, true, true, FALSE, access, sa); }
static WINAPI HANDLE tt_CreateDesktopA(const char *name, const char *dev, void *mode, DWORD flags, DWORD access, void *sa)
{
    WCHAR *wn = NULL, *wd = NULL;
    if (!peek_acp2w(name, &wn) || !peek_acp2w(dev, &wd)) { free(wn); free(wd); return NULL; }
    HANDLE h = tt_CreateDesktopW(wn, wd, mode, flags, access, sa);
    free(wn); free(wd);
    return h;
}
/* CreateDesktopEx: the desktop heap size (KB) has no meaning here, the last argument is reserved */
static WINAPI HANDLE tt_CreateDesktopExW(const WCHAR *name, const WCHAR *dev, void *mode, DWORD flags, DWORD access, void *sa, ULONG heap_kb, void *reserved)
{
    (void)heap_kb;
    if (reserved) { tt_set_last_error(ERROR_INVALID_PARAMETER); return NULL; }
    return tt_CreateDesktopW(name, dev, mode, flags, access, sa);
}
static WINAPI HANDLE tt_CreateDesktopExA(const char *name, const char *dev, void *mode, DWORD flags, DWORD access, void *sa, ULONG heap_kb, void *reserved)
{
    (void)heap_kb;
    if (reserved) { tt_set_last_error(ERROR_INVALID_PARAMETER); return NULL; }
    return tt_CreateDesktopA(name, dev, mode, flags, access, sa);
}
static WINAPI HANDLE tt_OpenDesktopW(const WCHAR *name, DWORD flags, BOOL inherit, DWORD access)
{
    (void)flags;   /* Windows 11 ignores unknown flags here */
    return user_obj_open(name, true, false, inherit, access);
}
static WINAPI HANDLE tt_OpenInputDesktop(DWORD flags, BOOL inherit, DWORD access)
{
    ensure_user_objects_init();
    if (flags & ~1u /* DF_ALLOWOTHERACCOUNTHOOK */) { tt_set_last_error(1004 /* ERROR_INVALID_FLAGS */); return NULL; }
    DWORD mapped = map_desktop_access(access);
    if (access != 0 && ((access & ~0xF30F01FFu) || (!mapped && !(access & 0x01000000u)))) { tt_set_last_error(ERROR_ACCESS_DENIED); return NULL; }
    if ((access & 0x01000000u /* ACCESS_SYSTEM_SECURITY */) && !priv_enabled(8 /* SeSecurityPrivilege */)) {
        tt_set_last_error(ERROR_PRIVILEGE_NOT_HELD);
        return NULL;
    }
    mapped |= 0x0081u;   /* DESKTOP_READOBJECTS | DESKTOP_WRITEOBJECTS */
    tt::ScopedFastWrLock l(user_objects_lock);
    user_object *pws = user_obj_locked(process_winsta);
    if (!pws || pws->desktop || !pws->interactive) { tt_set_last_error(ERROR_INVALID_FUNCTION); return NULL; }
    if (!user_obj_valid_locked(input_desktop_obj) || !user_objects[input_desktop_obj].desktop)
        input_desktop_obj = 1;
    DWORD granted = mapped | (access & 0x01000000u);
    DWORD check_req = access == 0 ? 0x0081u : access;
    DWORD e = user_obj_check_access(user_object_sds[input_desktop_obj], true, check_req, mapped, &granted);
    if (e) { tt_set_last_error(e); return NULL; }
    HANDLE h = alloc_user_handle_locked(input_desktop_obj, (uint8_t)(inherit ? 1u : 0u), granted);
    if (!h) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    return h;
}
static WINAPI BOOL tt_SwitchDesktop(HANDLE h)
{
    ensure_user_objects_init();
    int prev_obj = 0, new_obj = 0;
    {
        tt::ScopedFastWrLock l(user_objects_lock);
        user_handle *uh = user_handle_locked(h);
        if (!uh || !user_objects[uh->obj].desktop) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
        if (!(uh->access & 0x0100u /* DESKTOP_SWITCHDESKTOP */)) {
            tt_set_last_error(ERROR_ACCESS_DENIED);
            return FALSE;
        }
        int ws = user_objects[uh->obj].winsta_id;
        if (!user_obj_valid_locked(ws) || !user_objects[ws].interactive) {
            tt_set_last_error(ERROR_ACCESS_DENIED);
            return FALSE;
        }
        prev_obj = input_desktop_obj;
        new_obj = uh->obj;
        input_desktop_obj = new_obj;
        input_desktop_handle = h;
        if (new_obj != 1) __atomic_store_n(&has_custom_desktop, true, __ATOMIC_RELEASE);
    }
    if (new_obj != prev_obj) clip_cursor_reset(); /* Win11: switching input desktop resets cursor clipping */
    return TRUE;
}
HANDLE tt_user32::get_input_desktop(void)
{
    ensure_user_objects_init();
    tt::ScopedFastRdLock l(user_objects_lock);
    user_handle *uh = user_handle_locked(input_desktop_handle);
    if (uh && uh->obj == input_desktop_obj) return input_desktop_handle;
    return (HANDLE)(uintptr_t)0x4E01;
}
static bool winsta_has_desktops_locked(int ws)
{
    for (size_t i = 0; i < user_objects.size(); i++) {
        if (user_objects[i].used && user_objects[i].desktop && user_objects[i].winsta_id == ws) return true;
    }
    return false;
}
/* Release a validated user handle slot; returns 0 on success, 1 if busy, 2 if protected from close. */
int release_user_handle_locked(HANDLE h, user_handle *uh, bool honor_protect)
{
    int oi = uh->obj;
    bool desk = user_objects[oi].desktop;
    if (honor_protect && (uh->flags & 2u)) return 2;
    if (desk) {
        if (h == (HANDLE)(uintptr_t)0x4E01 || uh->desk_bind_refs > 0) return 1;
    } else if (h == process_winsta) {
        return 1;
    }
    size_t slot = (size_t)(uh - user_handles.data());
    uh->used = false;
    uh->flags = 0;
    uh->desk_bind_refs = 0;
    push_free_user_handle_slot_locked(slot);
    if (user_objects[oi].refs > 0) user_objects[oi].refs--;
    if (desk) {
        if (user_objects[oi].refs == 0 && !user_objects[oi].builtin) {
            int ws = user_objects[oi].winsta_id;
            free_user_object_slot_locked(oi);
            if (input_desktop_obj == oi) { input_desktop_obj = 1; input_desktop_handle = (HANDLE)(uintptr_t)0x4E01; }
            if (user_obj_valid_locked(ws) && !user_objects[ws].desktop &&
                !user_objects[ws].builtin && user_objects[ws].refs == 0 && !winsta_has_desktops_locked(ws)) {
                free_user_object_slot_locked(ws);
            }
        }
        if (input_desktop_handle == h) input_desktop_handle = (HANDLE)(uintptr_t)0x4E01;
    } else if (user_objects[oi].refs == 0 && !user_objects[oi].builtin && !winsta_has_desktops_locked(oi)) {
        free_user_object_slot_locked(oi);
    }
    return 0;
}
static WINAPI BOOL tt_CloseWindowStation(HANDLE h)
{
    ensure_user_objects_init();
    tt::ScopedFastWrLock l(user_objects_lock);
    user_handle *uh = user_handle_locked(h);
    if (!uh || user_objects[uh->obj].desktop) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (release_user_handle_locked(h, uh, false) == 1) { tt_set_last_error(170 /* ERROR_BUSY */); return FALSE; }
    return TRUE;
}
static WINAPI BOOL tt_CloseDesktop(HANDLE h)
{
    ensure_user_objects_init();
    tt::ScopedFastWrLock l(user_objects_lock);
    user_handle *uh = user_handle_locked(h);
    if (!uh || !user_objects[uh->obj].desktop) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (release_user_handle_locked(h, uh, false) == 1) { tt_set_last_error(170 /* ERROR_BUSY */); return FALSE; }
    return TRUE;
}
typedef BOOL (WINAPI *name_enum_w)(WCHAR *, LPARAM);
static void undo_free_buf(void *p) { free(p); }
static BOOL enum_user_objects(bool desktop, int winsta_obj, name_enum_w cb, LPARAM lp)
{
    ensure_user_objects_init();
    BOOL ret = !desktop;   /* a window station without desktops: FALSE, the last error untouched (own-tests export_parity:542, 546) */
    for (size_t i = 0; ; i++) {
        user_object o;
        {
            tt::ScopedFastRdLock l(user_objects_lock);
            if (i >= user_objects.size()) break;
            o = user_objects[i];
        }
        if (!o.used || o.desktop != desktop) continue;
        if (!desktop && o.refs == 0 && !o.builtin) continue;
        if (desktop && winsta_obj >= 0 && o.winsta_id != winsta_obj) continue;
        if (!cb) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        if (!tt_code_callable((const void *)cb)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
        WCHAR *w = tt_u2w(o.name, -1);
        if (!w) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        {
            tt::UnwindUndo undo(w, undo_free_buf);
            tt::AppCall app;
            ret = cb(w, lp);
        }
        free(w);
        if (!ret) return FALSE;
    }
    return ret;
}
static WINAPI BOOL tt_EnumWindowStationsW(name_enum_w cb, LPARAM lp) { return cb ? enum_user_objects(false, -1, cb, lp) : FALSE; }
static WINAPI BOOL tt_EnumDesktopsW(HANDLE ws, name_enum_w cb, LPARAM lp)
{
    ensure_user_objects_init();
    int ws_obj = -1;
    {
        tt::ScopedFastRdLock l(user_objects_lock);
        HANDLE target = ws ? ws : process_winsta;
        user_handle *uh = user_handle_locked(target);
        if (!uh || user_objects[uh->obj].desktop) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
        ws_obj = uh->obj;
    }
    return enum_user_objects(true, ws_obj, cb, lp);
}
typedef BOOL (WINAPI *name_enum_a)(char *, LPARAM);
static BOOL enum_user_objects_a(bool desktop, int winsta_obj, name_enum_a cb, LPARAM lp)
{
    ensure_user_objects_init();
    BOOL ret = !desktop;   /* a window station without desktops: FALSE, the last error untouched (own-tests export_parity:542, 546) */
    for (size_t i = 0; ; i++) {
        user_object o;
        {
            tt::ScopedFastRdLock l(user_objects_lock);
            if (i >= user_objects.size()) break;
            o = user_objects[i];
        }
        if (!o.used || o.desktop != desktop) continue;
        if (!desktop && o.refs == 0 && !o.builtin) continue;
        if (desktop && winsta_obj >= 0 && o.winsta_id != winsta_obj) continue;
        if (!cb) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        if (!tt_code_callable((const void *)cb)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
        WCHAR *w = tt_u2w(o.name, -1);
        char *a = w ? tt_w2acp(w, -1) : NULL;
        free(w);
        if (!a) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        {
            tt::UnwindUndo undo(a, undo_free_buf);
            tt::AppCall app;
            ret = cb(a, lp);
        }
        free(a);
        if (!ret) return FALSE;
    }
    return ret;
}
static WINAPI BOOL tt_EnumWindowStationsA(name_enum_a cb, LPARAM lp)
{
    if (!cb) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return enum_user_objects_a(false, -1, cb, lp);
}
static WINAPI BOOL tt_EnumDesktopsA(HANDLE ws, name_enum_a cb, LPARAM lp)
{
    ensure_user_objects_init();
    int ws_obj = -1;
    {
        tt::ScopedFastRdLock l(user_objects_lock);
        HANDLE target = ws ? ws : process_winsta;
        user_handle *uh = user_handle_locked(target);
        if (!uh || user_objects[uh->obj].desktop) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
        ws_obj = uh->obj;
    }
    return enum_user_objects_a(true, ws_obj, cb, lp);
}
/* UOI_FLAGS 1, UOI_NAME 2, UOI_TYPE 3, UOI_USER_SID 4, UOI_HEAPSIZE 5, UOI_IO 6 */
static WINAPI BOOL tt_GetUserObjectInformationW(HANDLE h, int index, void *buf, DWORD len, DWORD *needed)
{
    ensure_user_objects_init();
    user_object copy;
    BOOL h_inherit = FALSE;
    int obj_idx = -1, cur_input = 1;
    {
        tt::ScopedFastRdLock l(user_objects_lock);
        user_handle *uh = user_handle_locked(h);
        if (!uh) return FALSE;   /* Windows 11: last error and *needed untouched */
        obj_idx = uh->obj;
        h_inherit = (uh->flags & 1u) != 0;
        copy = user_objects[obj_idx];
        cur_input = input_desktop_obj;
    }
    if (!TT_64 && (index < 1 || index > 6)) return FALSE;   /* WoW64 thunk rejects unknown indices before touching last error or *needed */
    if (needed && !tt_mem_writable(needed, sizeof *needed)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    BYTE tmp[256]; DWORD n = 0;
    auto zero_needed = [&]() { DWORD z = 0; if (needed) (void)tt_poke(needed, z); };
    switch (index) {
    case 1: { DWORD f[3] = { (DWORD)h_inherit, FALSE, copy.desktop ? 0u : (copy.interactive ? 1u /* WSF_VISIBLE */ : 0u) }; memcpy(tmp, f, 12); n = 12; break; }
    case 2: case 3: {
        const char *s = index == 2 ? copy.name : copy.desktop ? "Desktop" : "WindowStation";
        WCHAR *w = tt_u2w(s, -1);
        if (!w) { zero_needed(); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        n = (DWORD)(tt_wcslen(w) + 1) * 2;
        if (n > sizeof tmp) n = sizeof tmp;
        memcpy(tmp, w, n);
        free(w);
        break;
    }
    case 4: {   /* the logon SID of the session */
        group_def g[MAX_GROUPS];
        for (int i = 0, k = token_groups(g); i < k; i++)
            if ((g[i].attrs & 0xC0000000) == 0xC0000000 /* SE_GROUP_LOGON_ID */) { n = sid_len(&g[i].sid); memcpy(tmp, &g[i].sid, n); }
        break;
    }
    case 5: case 6:   /* UOI_HEAPSIZE, UOI_IO: desktops only */
        if (!copy.desktop) { zero_needed(); tt_set_last_error(ERROR_INVALID_FUNCTION); return FALSE; }
        *(DWORD *)tmp = index == 5 ? 3072 : (obj_idx == cur_input); n = 4;
        break;
    default: zero_needed(); tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;
    }
    if (len < n || (n && !buf)) {
        if (needed && !tt_poke(needed, n)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    if (n && !tt_mem_writable(buf, n)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    if (n && !tt_poke_copy(buf, tmp, n)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    if (needed && !tt_poke(needed, n)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    return TRUE;
}
static WINAPI BOOL tt_GetUserObjectInformationA(HANDLE h, int index, void *buf, DWORD len, DWORD *needed)
{
    if (index != 2 && index != 3) return tt_GetUserObjectInformationW(h, index, buf, len, needed);
    WCHAR wstack[128];
    std::vector<WCHAR> wheap;
    const WCHAR *wp = wstack;
    DWORD wn = 0;
    if (!tt_GetUserObjectInformationW(h, index, wstack, sizeof wstack, &wn)) {
        if (tt_get_last_error() != ERROR_INSUFFICIENT_BUFFER || wn <= sizeof wstack) return FALSE;
        size_t wchars = ((size_t)wn + 1u) / 2u;
        if (!tt::try_vec_grow(wheap, wchars)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        wheap.resize(wchars);
        if (!tt_GetUserObjectInformationW(h, index, wheap.data(), (DWORD)(wheap.size() * sizeof(WCHAR)), &wn)) return FALSE;
        wp = wheap.data();
    }
    char *a = tt_w2acp(wp, -1);
    if (!a) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    DWORD n = (DWORD)strlen(a) + 1;
    if (needed && !tt_mem_writable(needed, sizeof *needed)) { free(a); tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    BOOL ok = buf && len >= n;
    if (ok) {
        if (!tt_mem_writable(buf, n) || !tt_poke_copy(buf, a, n)) {
            free(a); tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE;
        }
        if (needed && !tt_poke(needed, n)) { free(a); tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    } else {
        if (needed && !tt_poke(needed, wn)) { free(a); tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
    }
    free(a);
    return ok;
}
static WINAPI TT_NOSP BOOL tt_SetUserObjectInformationW(HANDLE h, int index, void *buf, DWORD len)
{
    ensure_user_objects_init();
    DWORD f[3] = {};
    bool have_flags = false;
    if (index == 1 /* UOI_FLAGS */ && buf && len >= 12)
        have_flags = tt_peek_copy(f, buf, sizeof f);
    tt::ScopedFastWrLock l(user_objects_lock);
    user_handle *uh = user_handle_locked(h);
    if (!uh) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (have_flags)
        uh->flags = (uint8_t)((uh->flags & ~1u) | (f[0] ? 1u : 0u));
    return TRUE;
}
/* Direct sync.cpp / ntdll.cpp bridges for 0x4E00..0x4E3F user object handles (zero name round-trips). */
bool tt_user_object_get_flags(HANDLE h, DWORD *flags_out)
{
    ensure_user_objects_init();
    tt::ScopedFastRdLock l(user_objects_lock);
    user_handle *uh = user_handle_locked(h);
    if (!uh) return false;
    *flags_out = uh->flags & 3u;
    return true;
}
bool tt_user_object_set_flags(HANDLE h, uint8_t mask, uint8_t value)
{
    ensure_user_objects_init();
    tt::ScopedFastWrLock l(user_objects_lock);
    user_handle *uh = user_handle_locked(h);
    if (!uh) return false;
    mask &= 3u;
    uh->flags = (uint8_t)((uh->flags & ~mask) | (value & mask));
    return true;
}
NTSTATUS tt_user_object_close_handle(HANDLE h)
{
    /* May run on TEB-less tt-hbroker thread via HB_CLOSE: only init from Win32 threads. */
    if (tt_thread_has_teb()) ensure_user_objects_init();
    tt::ScopedFastWrLock l(user_objects_lock);
    user_handle *uh = user_handle_locked(h);
    if (!uh) return (NTSTATUS)0xC0000008;
    int r = release_user_handle_locked(h, uh, true);
    if (r == 2) return (NTSTATUS)0xC0000235;   /* STATUS_HANDLE_NOT_CLOSABLE */
    return r == 0 ? 0 : (NTSTATUS)0xC0000008;
}
NTSTATUS tt_user_object_close_handle_force(HANDLE h)
{
    if (tt_thread_has_teb()) ensure_user_objects_init();
    tt::ScopedFastWrLock l(user_objects_lock);
    user_handle *uh = user_handle_locked(h);
    if (!uh) return (NTSTATUS)0xC0000008;
    int r = release_user_handle_locked(h, uh, false);
    return r == 0 ? 0 : (NTSTATUS)0xC0000008;
}
extern bool tt_hbroker_userobj_put(pid_t pid, uint32_t access, uint32_t hflags, const void *wire, size_t wire_len,
                                   int sd_fd, uint32_t *out_handle, DWORD *err);
extern bool tt_hbroker_userobj_get(pid_t pid, uint32_t handle, bool close_source, void *wire_out, size_t wire_cap,
                                   int *sd_fd_out, uint32_t *out_access, uint32_t *out_hflags, DWORD *err);
extern bool tt_hbroker_close(pid_t pid, uint32_t handle, DWORD *err);
extern bool tt_hbroker_close_force(pid_t pid, uint32_t handle, DWORD *err);

namespace {
struct userobj_wire {
    uint32_t kind;     /* bit 0: desktop, bit 1: interactive, bit 2: winsta_interactive, bit 3: sd in fd */
    uint32_t sd_len;
    char name[128];
    char winsta[128];
};
static_assert(sizeof(userobj_wire) == 264 && sizeof(userobj_wire) <= 1024, "32/64 fixed wire layout");

DWORD userobj_pack(const userobj_wire &hdr, const std::vector<BYTE> &sd, void *buf, size_t cap, size_t *len_out, int *fd_out)
{
    *len_out = 0;
    *fd_out = -1;
    if (cap < sizeof(userobj_wire)) return ERROR_INVALID_PARAMETER;
    userobj_wire w = hdr;
    w.sd_len = (uint32_t)sd.size();
    if (sd.size() > (size_t)UINT32_MAX) return ERROR_NOT_ENOUGH_MEMORY;
    const size_t inline_cap = cap - sizeof(userobj_wire);
    if (sd.empty()) {
        w.kind &= ~8u;
        memcpy(buf, &w, sizeof w);
        *len_out = sizeof w;
        return 0;
    }
    if (sd.size() <= inline_cap) {
        w.kind &= ~8u;
        memcpy(buf, &w, sizeof w);
        memcpy((uint8_t *)buf + sizeof w, sd.data(), sd.size());
        *len_out = sizeof w + sd.size();
        return 0;
    }
    int fd = (int)syscall(SYS_memfd_create, "tt-uosd", MFD_CLOEXEC);
    if (fd < 0) return ERROR_NOT_ENOUGH_MEMORY;
    if (!tt_fd_fill(fd, sd.size()) || !tt_pwrite_all(fd, sd.data(), sd.size(), 0)) {
        close(fd);
        return ERROR_NOT_ENOUGH_MEMORY;
    }
    w.kind |= 8u;
    memcpy(buf, &w, sizeof w);
    *len_out = sizeof w;
    *fd_out = fd;
    return 0;
}

DWORD userobj_unpack(const void *buf, size_t len, int in_fd, userobj_wire *hdr_out, std::vector<BYTE> *sd_out)
{
    sd_out->clear();
    if (len < sizeof(userobj_wire)) return ERROR_INVALID_HANDLE;
    userobj_wire w = {};
    memcpy(&w, buf, sizeof w);
    w.name[sizeof(w.name) - 1] = 0;
    w.winsta[sizeof(w.winsta) - 1] = 0;
    if (!w.name[0]) return ERROR_INVALID_HANDLE;
    if (w.sd_len) {
        if (w.kind & 8u) {
            struct stat st = {};
            if (in_fd < 0 || fstat(in_fd, &st) != 0 || st.st_size < 0 || (uint64_t)w.sd_len > (uint64_t)st.st_size)
                return ERROR_INVALID_HANDLE;
            if (!tt::try_vec_grow(*sd_out, w.sd_len)) return ERROR_NOT_ENOUGH_MEMORY;
            sd_out->resize(w.sd_len);
            if (!tt_pread_all(in_fd, sd_out->data(), w.sd_len, 0)) { sd_out->clear(); return ERROR_INVALID_HANDLE; }
        } else {
            if (w.sd_len > len - sizeof(userobj_wire)) return ERROR_INVALID_HANDLE;
            if (!tt::try_vec_grow(*sd_out, w.sd_len)) return ERROR_NOT_ENOUGH_MEMORY;
            sd_out->assign((const BYTE *)buf + sizeof(userobj_wire), (const BYTE *)buf + sizeof(userobj_wire) + w.sd_len);
        }
    }
    *hdr_out = w;
    return 0;
}

DWORD user_obj_dup_access(bool desk, DWORD src_acc, const std::vector<BYTE> &sd, DWORD access, DWORD opts, DWORD *want_out)
{
    DWORD want_acc = src_acc;
    if (!(opts & 2 /* DUPLICATE_SAME_ACCESS */)) {
        const GENERIC_MAPPING_ *m = user_obj_mapping(desk);
        if (access & ~0xF31FFFFFu) return ERROR_ACCESS_DENIED;
        DWORD sacl_bit = access & 0x01000000u /* ACCESS_SYSTEM_SECURITY */;
        bool need_sacl = sacl_bit && !(src_acc & sacl_bit);
        if (need_sacl && !priv_enabled(8 /* SeSecurityPrivilege */))
            return ERROR_PRIVILEGE_NOT_HELD;
        DWORD mapped = desk ? map_desktop_access(access) : map_winsta_access(access);
        if (access != 0 && !mapped && !sacl_bit)
            return ERROR_ACCESS_DENIED;
        DWORD valid_access = access & (0xF2000000u | m->GenericAll);
        if (access & 0x02000000u /* MAXIMUM_ALLOWED */) {
            DWORD explicit_req = desk ? map_desktop_access(access & ~0x02000000u) : map_winsta_access(access & ~0x02000000u);
            DWORD granted_sd = 0;
            DWORD e = user_obj_check_access(sd, desk, valid_access | (need_sacl ? sacl_bit : 0u), mapped, &granted_sd);
            if (!e) want_acc = granted_sd | src_acc | sacl_bit;
            else if (!need_sacl && !(explicit_req & ~src_acc) && src_acc) want_acc = src_acc | sacl_bit;
            else return e;
        } else {
            want_acc = mapped | sacl_bit;
            if ((mapped & ~src_acc) || need_sacl) {
                DWORD granted_sd = 0;
                DWORD check_acc = (mapped & ~src_acc) ? (valid_access | (need_sacl ? sacl_bit : 0u)) : sacl_bit;
                DWORD e = user_obj_check_access(sd, desk, check_acc, mapped, &granted_sd);
                if (e) return e;
                want_acc = granted_sd | (mapped & src_acc) | (sacl_bit & src_acc);
            }
        }
    }
    *want_out = want_acc;
    return 0;
}

void user_obj_snapshot_locked(const user_handle *uh, userobj_wire *hdr, std::vector<BYTE> *sd)
{
    int oi = uh->obj;
    const user_object &o = user_objects[oi];
    memset(hdr, 0, sizeof *hdr);
    if (o.desktop) hdr->kind |= 1u;
    if (o.interactive) hdr->kind |= 2u;
    snprintf(hdr->name, sizeof hdr->name, "%s", o.name);
    if (o.desktop) {
        int ws = o.winsta_id;
        if (!user_obj_valid_locked(ws) || user_objects[ws].desktop) ws = 0;
        snprintf(hdr->winsta, sizeof hdr->winsta, "%s", user_objects[ws].name);
        if (user_objects[ws].interactive) hdr->kind |= 4u;
    }
    *sd = user_object_sds[oi];
}

int user_obj_closable_locked(HANDLE h, const user_handle *uh)
{
    int oi = uh->obj;
    if (uh->flags & 2u) return 2;
    if (user_objects[oi].desktop) {
        if (h == (HANDLE)(uintptr_t)0x4E01 || uh->desk_bind_refs > 0) return 1;
    } else if (h == process_winsta) {
        return 1;
    }
    return 0;
}

HANDLE user_obj_install_locked(const userobj_wire &w, const std::vector<BYTE> &sd, uint8_t fl, DWORD access,
                               uint64_t *gen_out = nullptr, int preferred_slot = -1)
{
    bool desk = (w.kind & 1u) != 0;
    int ws_idx = -1;
    bool made_ws = false;
    if (desk) {
        char wn_buf[128];
        snprintf(wn_buf, sizeof wn_buf, "%s", w.winsta[0] ? w.winsta : user_objects[0].name);
        for (size_t i = 0; i < user_objects.size(); i++) {
            if (user_objects[i].used && !user_objects[i].desktop && !strcasecmp(user_objects[i].name, wn_buf)) {
                ws_idx = (int)i;
                break;
            }
        }
        if (ws_idx < 0) {
            ws_idx = alloc_user_object_locked();
            if (ws_idx < 0) return NULL;
            snprintf(user_objects[ws_idx].name, sizeof user_objects[ws_idx].name, "%s", wn_buf);
            user_objects[ws_idx].desktop = false;
            user_objects[ws_idx].used = true;
            user_objects[ws_idx].builtin = false;
            user_objects[ws_idx].interactive = (w.kind & 4u) != 0;
            user_objects[ws_idx].winsta_id = -1;
            user_objects[ws_idx].refs = 0;
            user_object_sds[ws_idx].clear();
            made_ws = true;
        }
    }
    int oi = -1;
    for (size_t i = 0; i < user_objects.size(); i++) {
        if (user_objects[i].used && user_objects[i].desktop == desk &&
            (!desk || user_objects[i].winsta_id == ws_idx) &&
            !strcasecmp(user_objects[i].name, w.name)) {
            oi = (int)i;
            break;
        }
    }
    bool made_obj = false;
    if (oi < 0) {
        oi = alloc_user_object_locked();
        if (oi < 0) {
            if (made_ws) free_user_object_slot_locked(ws_idx);
            return NULL;
        }
        snprintf(user_objects[oi].name, sizeof user_objects[oi].name, "%s", w.name);
        user_objects[oi].desktop = desk;
        user_objects[oi].used = true;
        user_objects[oi].builtin = false;
        user_objects[oi].interactive = !desk && ((w.kind & 2u) != 0);
        user_objects[oi].winsta_id = desk ? ws_idx : -1;
        user_objects[oi].refs = 0;
        user_object_sds[oi] = sd;
        made_obj = true;
    } else if (user_object_sds[oi].empty() && !sd.empty()) {
        user_object_sds[oi] = sd;
    }
    HANDLE nh = NULL;
    if (preferred_slot >= 0) {
        size_t ps = (size_t)preferred_slot;
        if (ps < USER_HANDLE_MAX_SLOTS) {
            if (ps >= user_handles.size()) {
                size_t old_n = user_handles.size();
                if (tt::try_vec_grow(user_handles, ps + 1)) {
                    user_handles.resize(ps + 1);
                    for (size_t k = old_n; k < ps; k++) push_free_user_handle_slot_locked(k);
                }
            }
            if (ps < user_handles.size() && !user_handles[ps].used) {
                user_handles[ps].used = true;
                user_handles[ps].obj = oi;
                user_handles[ps].flags = (uint8_t)(fl & 3u);
                user_handles[ps].access = access;
                user_handles[ps].gen = ++user_handle_gen_seq;
                user_handles[ps].desk_bind_refs = 0;
                if (gen_out) *gen_out = user_handles[ps].gen;
                user_objects[oi].refs++;
                nh = user_handle_from_slot(ps);
            }
        }
    } else {
        nh = alloc_user_handle_locked(oi, (uint8_t)(fl & 3u), access, gen_out);
    }
    if (!nh) {
        if (made_obj) free_user_object_slot_locked(oi);
        if (made_ws) free_user_object_slot_locked(ws_idx);
        return NULL;
    }
    if (desk && oi != 1) __atomic_store_n(&has_custom_desktop, true, __ATOMIC_RELEASE);
    return nh;
}
} // namespace

/* Runs on TEB-less tt-hbroker thread: must NOT call ensure_user_objects_init() or touch TEB/LastError. */
DWORD tt_user_object_hb_serve(uint32_t flags, uint32_t handle, uint32_t access, const void *in_buf, size_t in_len,
                              int in_fd, void *out_buf, size_t out_cap, int *out_fd, uint32_t *out_handle,
                              uint32_t *out_access, uint32_t *out_flags, uint64_t *out_gen)
{
    *out_fd = -1;
    *out_handle = 0;
    *out_access = 0;
    *out_flags = 0;
    if (out_gen) *out_gen = 0;
    if (flags & 1u) {   /* UO_GET */
        bool close_src = (flags & 2u) != 0;
        userobj_wire hdr = {};
        std::vector<BYTE> sd;
        DWORD src_acc = 0;
        uint8_t src_fl = 0;
        uint64_t src_gen = 0;
        {
            tt::ScopedFastRdLock l(user_objects_lock);
            HANDLE h = (HANDLE)(uintptr_t)handle;
            user_handle *uh = user_handle_locked(h);
            if (!uh) return ERROR_INVALID_HANDLE;
            if (close_src) {
                int c = user_obj_closable_locked(h, uh);
                if (c == 2) return 0xC0000235u;   /* STATUS_HANDLE_NOT_CLOSABLE */
                if (c != 0) return ERROR_INVALID_HANDLE;
            }
            src_acc = uh->access;
            src_fl = uh->flags & 3u;
            src_gen = uh->gen;
            user_obj_snapshot_locked(uh, &hdr, &sd);
        }
        size_t wlen = 0;
        DWORD pe = userobj_pack(hdr, sd, out_buf, out_cap, &wlen, out_fd);
        if (pe) return pe;
        if (close_src) {
            tt::ScopedFastWrLock l(user_objects_lock);
            HANDLE h = (HANDLE)(uintptr_t)handle;
            user_handle *uh = user_handle_locked(h);
            int c = (!uh || uh->gen != src_gen) ? -1 : user_obj_closable_locked(h, uh);
            if (c != 0) {
                if (*out_fd >= 0) { close(*out_fd); *out_fd = -1; }
                return c == 2 ? 0xC0000235u : ERROR_INVALID_HANDLE;
            }
            release_user_handle_locked(h, uh, true);
        }
        *out_access = src_acc;
        *out_flags = src_fl;
        return 0;
    }
    /* UO_PUT */
    userobj_wire hdr = {};
    std::vector<BYTE> sd;
    if (DWORD ue = userobj_unpack(in_buf, in_len, in_fd, &hdr, &sd)) return ue;
    tt::ScopedFastWrLock l(user_objects_lock);
    uint64_t gen = 0;
    HANDLE nh = user_obj_install_locked(hdr, sd, (uint8_t)((flags >> 1) & 3u), access, &gen);
    if (!nh) return ERROR_NOT_ENOUGH_MEMORY;
    *out_handle = (uint32_t)(uintptr_t)nh;
    if (out_gen) *out_gen = gen;
    return 0;
}

void tt_user_object_hb_undo_put(uint32_t handle, uint64_t expected_gen)
{
    tt::ScopedFastWrLock l(user_objects_lock);
    HANDLE h = (HANDLE)(uintptr_t)handle;
    user_handle *uh = user_handle_locked(h);
    if (uh && uh->gen == expected_gen) release_user_handle_locked(h, uh, false);
}

void tt_user_object_hb_undo_get(uint32_t handle, uint32_t access, uint32_t hflags, const void *buf, size_t len, int in_fd)
{
    size_t slot = 0;
    if (!user_handle_to_slot((HANDLE)(uintptr_t)handle, &slot) || slot > (size_t)INT_MAX) return;
    userobj_wire hdr = {};
    std::vector<BYTE> sd;
    if (userobj_unpack(buf, len, in_fd, &hdr, &sd) != 0) return;
    tt::ScopedFastWrLock l(user_objects_lock);
    (void)user_obj_install_locked(hdr, sd, (uint8_t)(hflags & 3u), access, nullptr, (int)slot);
}

bool tt_user_object_dup_handle(pid_t spid, HANDLE src, pid_t tpid, HANDLE *dst, DWORD access, BOOL inherit, DWORD opts, pid_t *dead_pid_out)
{
    extern __thread bool tt_hb_peer_dead;
    if (dead_pid_out) *dead_pid_out = 0;
    ensure_user_objects_init();
    pid_t me = (pid_t)tt_self_pid();
    bool close_src = (opts & 1 /* DUPLICATE_CLOSE_SOURCE */) != 0;

    if (spid == me && (!tpid || tpid == me)) {
        tt::ScopedFastWrLock l(user_objects_lock);
        user_handle *uh = user_handle_locked(src);
        if (!uh) { tt_set_last_error(ERROR_INVALID_HANDLE); return false; }
        auto fail = [&](DWORD err) -> bool {
            user_handle *suh = user_handle_locked(src);
            if (close_src && suh && release_user_handle_locked(src, suh, true) == 2) {
                tt_set_last_nt_error((NTSTATUS)0xC0000235 /* STATUS_HANDLE_NOT_CLOSABLE */);
                return false;
            }
            tt_set_last_error(err);
            return false;
        };
        if (!tpid) {
            if (close_src) {
                int r = release_user_handle_locked(src, uh, true);
                if (r == 2) { tt_set_last_nt_error((NTSTATUS)0xC0000235); return false; }
                if (r != 0) { tt_set_last_error(ERROR_INVALID_HANDLE); return false; }
            }
            return true;
        }
        HANDLE nh = NULL;
        if (dst) {
            int oi = uh->obj;
            DWORD want_acc = 0;
            if (DWORD e = user_obj_dup_access(user_objects[oi].desktop, uh->access, user_object_sds[oi], access, opts, &want_acc))
                return fail(e);
            uint8_t fl = (opts & 4 /* DUPLICATE_SAME_ATTRIBUTES */) ? (uint8_t)(uh->flags & 3u) : (uint8_t)(inherit ? 1u : 0u);
            nh = alloc_user_handle_locked(oi, fl, want_acc);   /* may reallocate user_handles, invalidating uh */
            if (!nh) return fail(ERROR_NOT_ENOUGH_MEMORY);
            if (!tt_poke_copy(dst, &nh, sizeof nh)) {
                if (user_handle *nuh = user_handle_locked(nh)) release_user_handle_locked(nh, nuh, false);
                return fail(ERROR_NOACCESS);
            }
        }
        if (close_src) {
            uh = user_handle_locked(src);
            int r = uh ? release_user_handle_locked(src, uh, true) : -1;
            if (r != 0) {
                if (nh) {
                    if (user_handle *nuh = user_handle_locked(nh)) release_user_handle_locked(nh, nuh, false);
                    HANDLE zero = NULL;
                    (void)tt_poke_copy(dst, &zero, sizeof zero);
                }
                if (r == 2) tt_set_last_nt_error((NTSTATUS)0xC0000235);
                else tt_set_last_error(ERROR_INVALID_HANDLE);
                return false;
            }
        }
        return true;
    }

    /* Cross-process duplication via hbroker (me -> peer, peer -> me, peerA -> peerB). */
    userobj_wire hdr = {};
    std::vector<BYTE> sd;
    uint8_t wire_buf[1024];
    DWORD src_acc = 0;
    uint8_t src_fl = 0;
    uint64_t src_gen = 0;
    bool local_src = (spid == me);
    auto close_local_on_fail = [&](DWORD err) -> bool {
        if (local_src && close_src) {
            tt::ScopedFastWrLock l(user_objects_lock);
            user_handle *uh = user_handle_locked(src);
            if (uh && uh->gen == src_gen && release_user_handle_locked(src, uh, true) == 2) {
                tt_set_last_nt_error((NTSTATUS)0xC0000235);
                return false;
            }
        }
        tt_set_last_error(err);
        return false;
    };

    if (local_src) {
        tt::ScopedFastRdLock l(user_objects_lock);
        user_handle *uh = user_handle_locked(src);
        if (!uh) { tt_set_last_error(ERROR_INVALID_HANDLE); return false; }
        src_acc = uh->access;
        src_fl = uh->flags & 3u;
        src_gen = uh->gen;
        user_obj_snapshot_locked(uh, &hdr, &sd);
    } else {
        int sd_fd = -1;
        uint32_t r_acc = 0, r_fl = 0;
        DWORD err = 0;
        bool ok = tt_hbroker_userobj_get(spid, (uint32_t)(uintptr_t)src, close_src, wire_buf, sizeof wire_buf, &sd_fd, &r_acc, &r_fl, &err);
        if (!ok) {
            if (tt_hb_peer_dead && dead_pid_out) *dead_pid_out = spid;
            if (err == 0xC0000235u) { tt_set_last_nt_error((NTSTATUS)0xC0000235); return false; }
            tt_set_last_error(err);
            return false;
        }
        DWORD ue = userobj_unpack(wire_buf, sizeof wire_buf, sd_fd, &hdr, &sd);
        if (sd_fd >= 0) close(sd_fd);
        if (ue) { tt_set_last_error(ue); return false; }
        src_acc = r_acc;
        src_fl = (uint8_t)(r_fl & 3u);
    }

    DWORD want_acc = 0;
    if (DWORD e = user_obj_dup_access((hdr.kind & 1u) != 0, src_acc, sd, access, opts, &want_acc))
        return close_local_on_fail(e);
    uint8_t fl = (opts & 4 /* DUPLICATE_SAME_ATTRIBUTES */) ? src_fl : (uint8_t)(inherit ? 1u : 0u);

    if (tpid == me) {
        if (dst) {
            tt::ScopedFastWrLock l(user_objects_lock);
            HANDLE nh = user_obj_install_locked(hdr, sd, fl, want_acc);
            if (!nh) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return false; }
            if (!tt_poke_copy(dst, &nh, sizeof nh)) {
                if (user_handle *nuh = user_handle_locked(nh)) release_user_handle_locked(nh, nuh, false);
                tt_set_last_error(ERROR_NOACCESS);
                return false;
            }
        }
        return true;
    }

    if (local_src && close_src) {
        tt::ScopedFastRdLock l(user_objects_lock);
        user_handle *uh = user_handle_locked(src);
        if (!uh || uh->gen != src_gen) { tt_set_last_error(ERROR_INVALID_HANDLE); return false; }
        int c = user_obj_closable_locked(src, uh);
        if (c == 2) { tt_set_last_nt_error((NTSTATUS)0xC0000235); return false; }
        if (c != 0) { tt_set_last_error(ERROR_INVALID_HANDLE); return false; }
    }

    size_t wlen = 0;
    int sd_fd = -1;
    if (DWORD pe = userobj_pack(hdr, sd, wire_buf, sizeof wire_buf, &wlen, &sd_fd))
        return close_local_on_fail(pe);
    uint32_t out_h = 0;
    DWORD err = 0;
    bool pok = tt_hbroker_userobj_put(tpid, want_acc, fl, wire_buf, wlen, sd_fd, &out_h, &err);
    if (sd_fd >= 0) close(sd_fd);
    if (!pok) {
        if (tt_hb_peer_dead && dead_pid_out) *dead_pid_out = tpid;
        return close_local_on_fail(err);
    }

    if (local_src && close_src) {
        tt::ScopedFastWrLock l(user_objects_lock);
        user_handle *uh = user_handle_locked(src);
        int r = (uh && uh->gen == src_gen) ? release_user_handle_locked(src, uh, true) : -1;
        if (r != 0) {
            l.unlock();
            bool saved_dead = tt_hb_peer_dead;
            DWORD cerr = 0;
            tt_hbroker_close_force(tpid, out_h, &cerr);
            tt_hb_peer_dead = saved_dead;
            if (r == 2) tt_set_last_nt_error((NTSTATUS)0xC0000235);
            else tt_set_last_error(ERROR_INVALID_HANDLE);
            return false;
        }
    }
    if (dst) {
        HANDLE nh = (HANDLE)(uintptr_t)out_h;
        if (!tt_poke_copy(dst, &nh, sizeof nh)) {
            bool saved_dead = tt_hb_peer_dead;
            DWORD cerr = 0;
            tt_hbroker_close_force(tpid, out_h, &cerr);
            tt_hb_peer_dead = saved_dead;
            tt_set_last_error(ERROR_NOACCESS);
            return false;
        }
    }
    return true;
}
static WINAPI TT_NOSP BOOL tt_SetUserObjectInformationA(HANDLE h, int index, void *buf, DWORD len) { return tt_SetUserObjectInformationW(h, index, buf, len); }
static WINAPI BOOL tt_GetUserObjectSecurity(HANDLE h, DWORD *what, void *sd, DWORD len, DWORD *needed)
{
    ensure_user_objects_init();
    NTSTATUS pst = 0;
    DWORD w = 0;
    if (!what) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!tt_probe_read_val(what, &w, &pst)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    if (!needed) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!tt_probe_write_range(needed, sizeof *needed, &pst)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    if (sd && len && !tt_probe_write_range(sd, len, &pst)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    std::vector<BYTE> stored;
    bool desktop = false;
    DWORD granted = 0;
    {
        tt::ScopedFastRdLock l(user_objects_lock);
        user_handle *uh = user_handle_locked(h);
        if (!uh) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
        granted = uh->access;
        desktop = user_objects[uh->obj].desktop;
        stored = user_object_sds[uh->obj];
    }
    if (((w & 0x17u) && !(granted & 0x00020000u /* READ_CONTROL */)) ||
        ((w & 0x08u) && !(granted & 0x01000000u /* ACCESS_SYSTEM_SECURITY */))) {
        tt_set_last_error(ERROR_ACCESS_DENIED);
        return FALSE;
    }
    std::vector<BYTE> out = user_obj_query_sd(stored, desktop, w);
    DWORD out_sz = (DWORD)out.size();
    if (!tt_poke_copy(needed, &out_sz, sizeof out_sz)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    if (!sd || len < out_sz) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    if (!tt_poke_copy(sd, out.data(), out.size())) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    return TRUE;
}
static WINAPI BOOL tt_SetUserObjectSecurity(HANDLE h, DWORD *what, void *sd)
{
    ensure_user_objects_init();
    NTSTATUS pst = 0;
    DWORD w = 0;
    if (!what) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!tt_probe_read_val(what, &w, &pst)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    if (!sd) { tt_set_last_error(ERROR_INVALID_SECURITY_DESCR); return FALSE; }
    std::vector<BYTE> in_blob;
    DWORD sd_err = 0;
    {
        sd_snap in;
        bool bad_acl = false;
        if (sd_copy(in, (const SD_ *)sd, &pst, &bad_acl)) in_blob = build_sd(in, 0xF);
        else if (pst) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
        else sd_err = bad_acl ? ERROR_INVALID_ACL : ERROR_INVALID_SECURITY_DESCR;
    }
    tt::ScopedFastWrLock l(user_objects_lock);
    user_handle *uh = user_handle_locked(h);
    if (!uh) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    DWORD granted = uh->access;
    if (((w & 0x13u) && !(granted & 0x00080000u /* WRITE_OWNER */)) ||
        ((w & 0x04u) && !(granted & 0x00040000u /* WRITE_DAC */)) ||
        ((w & 0x08u) && !(granted & 0x01000000u /* ACCESS_SYSTEM_SECURITY */))) {
        tt_set_last_error(ERROR_ACCESS_DENIED);
        return FALSE;
    }
    if (sd_err) { tt_set_last_error(sd_err); return FALSE; }
    DWORD e = user_obj_merge_sd_blob(user_object_sds[uh->obj], user_objects[uh->obj].desktop, w, in_blob);
    if (e) { tt_set_last_error(e); return FALSE; }
    return TRUE;
}
TT_EXPORTS("user32", user32_winsta,
    TT_X(SetProcessWindowStation), TT_X(SetThreadDesktop), TT_X(CreateWindowStationW), TT_X(CreateWindowStationA),
    TT_X(OpenWindowStationW), TT_X(OpenWindowStationA), TT_X(CreateDesktopW), TT_X(CreateDesktopA), TT_X(CreateDesktopExW), TT_X(CreateDesktopExA),
    TT_X(OpenDesktopW), TT_X(OpenInputDesktop), TT_X(SwitchDesktop), TT_X(CloseWindowStation), TT_X(CloseDesktop),
    TT_X(EnumWindowStationsW), TT_X(EnumWindowStationsA), TT_X(EnumDesktopsW), TT_X(EnumDesktopsA),
    TT_X(GetUserObjectInformationA), TT_X(SetUserObjectInformationW), TT_X(SetUserObjectInformationA),
    TT_X(GetUserObjectSecurity), TT_X(SetUserObjectSecurity))
static WINAPI BOOL tt_IsHungAppWindow(HWND h)
{
    if (!h) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    if (h == tt_GetDesktopWindow()) return FALSE;
    tt_window *w = tt_window_get(h);
    if (!w) {
        if (tt_xwin_owner(h, NULL)) return FALSE;
        tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE);
        return FALSE;
    }
    tt_thread *t = w->thread;
    if (!t || t->finished) return FALSE;
    if (thread_hung(t)) return TRUE;
    if (__atomic_load_n(&t->msg_waiting, __ATOMIC_ACQUIRE) > 0) return FALSE;
    queue_ref ref(t);
    struct tt_msgq *q = ref.q;
    if (q == &dead_queue) return FALSE;
    uint64_t last = __atomic_load_n(&q->last_pump_100ns, __ATOMIC_ACQUIRE);
    uint64_t now = tt_awake_fast_100ns();
    return last && now > last && (now - last) >= 50000000ull;   /* Windows' 5-second hung-app threshold */
}
static WINAPI UINT tt_GetCurrentMonitorTopologyId(void)
{
    UINT id = __atomic_load_n(&monitor_topology_id, __ATOMIC_ACQUIRE);
    return id ? id : 1;
}
static bool process_handle_ok(HANDLE p) { return p == (HANDLE)(LONG_PTR)-1 || tt::handle(p, TT_OBJ_PROCESS); }
static bool image_is_console_pe(const char *win_path)
{
    if (!win_path || !win_path[0]) return false;
    char *up = tt_win_to_unix(win_path);
    if (!up) return false;
    int fd = tt_open_eintr(up, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    free(up);
    if (fd < 0) return false;
    struct stat st = {};
    bool is_cui = false;
    uint8_t dos[64];
    if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_size >= 160 &&
        tt_pread_all(fd, dos, sizeof dos, 0) && dos[0] == 'M' && dos[1] == 'Z') {
        uint32_t lfanew = 0;
        memcpy(&lfanew, dos + 60, 4);
        uint8_t pe[24 + 70];
        if ((uint64_t)lfanew <= (uint64_t)st.st_size && (uint64_t)st.st_size - (uint64_t)lfanew >= sizeof pe &&
            tt_pread_all(fd, pe, sizeof pe, (uint64_t)lfanew) &&
            pe[0] == 'P' && pe[1] == 'E' && pe[2] == 0 && pe[3] == 0) {
            uint16_t opt_sz = 0, magic = 0, subsys = 0;
            memcpy(&opt_sz, pe + 20, 2);
            memcpy(&magic, pe + 24, 2);
            memcpy(&subsys, pe + 24 + 68, 2);
            if (opt_sz >= 70 && (magic == 0x10bu || magic == 0x20bu) && subsys == 3 /* IMAGE_SUBSYSTEM_WINDOWS_CUI */)
                is_cui = true;
        }
    }
    close(fd);
    return is_cui;
}
static bool read_remote_u32(pid_t pid, uint64_t addr, uint32_t *out)
{
#if !TT_64
    if (addr > 0xFFFFFFFFull - sizeof(*out)) {
        char path[32];
        snprintf(path, sizeof path, "/proc/%d/mem", (int)pid);
        int fd = tt_open_eintr(path, O_RDONLY | O_CLOEXEC);
        if (fd < 0) return false;
        ssize_t r;
        do { r = pread64(fd, out, sizeof *out, (off64_t)addr); } while (r < 0 && errno == EINTR);
        close(fd);
        return r == (ssize_t)sizeof *out;
    }
#endif
    struct iovec lv = { out, sizeof *out };
    struct iovec rv = { (void *)(uintptr_t)addr, sizeof *out };
    return process_vm_readv(pid, &lv, 1, &rv, 1, 0) == (ssize_t)sizeof *out;
}
static bool proc_is_console_image(HANDLE p, tt_object *o)
{
    if (!o) return false;
    /* Read the target's creation-time PEB.ImageSubsystem (written by tt_load_exe before publishing PEB)
     * so swapping/truncating/deleting the .exe on disk after launch cannot flip CUI <-> GUI. */
    if (!o->u.process.host && o->u.process.pid > 0) {
        extern uint64_t tt_spawn_peb(HANDLE h, DWORD pid);
        extern uint64_t tt_process_peb(DWORD pid);
        extern int tt_process_is_32bit(HANDLE h);
        extern bool tt_spawn_ended(HANDLE h);
        DWORD pid = (DWORD)o->u.process.pid;
        uint64_t peb = tt_proc_stopped(o->u.process.pid) ? 0 : tt_spawn_peb(p, pid);
        if (!peb && !tt_spawn_ended(p)) peb = tt_process_peb(pid);
        int is32 = peb ? tt_process_is_32bit(p) : -1;
        uint32_t subsys = 0;
        if (peb && is32 >= 0 && !tt_spawn_ended(p) &&
            read_remote_u32(o->u.process.pid, peb + (is32 > 0 ? 0x0B4ull : 0x128ull), &subsys) &&
            !tt_spawn_ended(p) && subsys != 0)
            return subsys == 3 /* IMAGE_SUBSYSTEM_WINDOWS_CUI */;
    }
    if (o->u.process.image && o->u.process.image[0]) return image_is_console_pe(o->u.process.image);
    for (const auto &pi : tt_proclist())
        if (pi.pid == (DWORD)o->u.process.pid && !pi.image.empty()) return image_is_console_pe(pi.image.c_str());
    return false;
}

/* Cross-process GUI input-idle state (ENG-1, Win11 26100 sweep343): a small per-PID shared file under
 * tt_shared_run_dir("idle") records active message-loop waiters and recent empty PeekMessage(PM_REMOVE)
 * polls, tagged with /proc/<pid>/stat starttime to guard PID reuse. Transitions into idle pwrite 4 bytes
 * so WaitForInputIdle wakes immediately via inotify + pidfd without polling. */
struct alignas(8) tt_idle_shm {
    uint32_t magic;
    uint32_t pid;
    uint32_t waiters;
    uint32_t pad;
    uint64_t start_time;
    uint64_t last_peek_100ns;
};
static_assert(sizeof(tt_idle_shm) == 32 && offsetof(tt_idle_shm, start_time) == 16 &&
              offsetof(tt_idle_shm, last_peek_100ns) == 24, "32/64 shared idle layout");
static constexpr uint32_t TT_IDLE_MAGIC = 0x49444C45u;
static constexpr uint64_t TT_IDLE_PEEK_WINDOW_100NS = 1500000ull; /* 150 ms */

static uint64_t read_proc_starttime(pid_t pid, bool require_live)
{
    char path[64], buf[512];
    snprintf(path, sizeof path, "/proc/%d/stat", (int)pid);
    int fd = tt_open_eintr(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return 0;
    ssize_t n = tt_read_some_fd(fd, buf, sizeof buf - 1);
    close(fd);
    if (n <= 0) return 0;
    buf[n] = 0;
    const char *rp = strrchr(buf, ')');
    if (!rp || rp[1] != ' ') return 0;
    if (require_live && (rp[2] == 'Z' || rp[2] == 'X' || rp[2] == 'x')) return 0;
    const char *p = rp + 2;
    /* field 3 is state; skip 19 space-separated fields to reach field 22 (starttime) */
    for (int f = 3; f < 22; f++) {
        p = strchr(p, ' ');
        if (!p) return 0;
        p++;
    }
    return strtoull(p, nullptr, 10);
}

static bool idle_dir_path(std::string &out)
{
    std::unique_ptr<char[]> base(new (std::nothrow) char[PATH_MAX]);
    if (!base || !tt_shared_run_dir("idle", base.get(), PATH_MAX)) return false;
    out.assign(base.get());
    return true;
}

static pthread_mutex_t idle_init_lock = PTHREAD_MUTEX_INITIALIZER;
static tt_idle_shm *idle_shm_ptr = nullptr;
static uint32_t *idle_watchers_ptr = nullptr;
static int idle_shm_fd = -1;
static char idle_shm_path[PATH_MAX];
static uint32_t idle_tmp_seq = 0;
uint32_t tt_user32::idle_peek_notified = 0;
uint64_t tt_user32::idle_peek_fast_100ns = 0;

static void idle_shm_cleanup(void)
{
    if (idle_shm_path[0]) unlink(idle_shm_path);
}

static uint32_t *idle_watchers_open_locked(const std::string &dir)
{
    if (idle_watchers_ptr) return idle_watchers_ptr;
    std::string path = dir + "/.watchers";
    int fd = tt_open_eintr(path.c_str(), O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) return nullptr;
    struct stat st = {};
    void *m = MAP_FAILED;
    if (!fstat(fd, &st) && S_ISREG(st.st_mode) && st.st_uid == getuid() && !(st.st_mode & 077) && tt_fd_fill(fd, 4096))
        m = mmap(nullptr, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    close(fd);
    if (m == MAP_FAILED) return nullptr;
    auto *w = (uint32_t *)m;
    __atomic_store_n(&idle_watchers_ptr, w, __ATOMIC_RELEASE);
    return w;
}

static uint32_t *idle_watchers_ensure(const std::string &dir)
{
    uint32_t *w = __atomic_load_n(&idle_watchers_ptr, __ATOMIC_ACQUIRE);
    if (__builtin_expect(w != nullptr, 1)) return w;
    tt::SysvScopedLock lk(idle_init_lock);
    return idle_watchers_open_locked(dir);
}

static void idle_watcher_leave(void *p)
{
    if (p) __atomic_sub_fetch((uint32_t *)p, 1, __ATOMIC_SEQ_CST);
}

static WINAPI __attribute__((noinline, cold)) tt_idle_shm *idle_shm_ensure_slow(void)
{
    tt::SysvScopedLock lk(idle_init_lock);
    if (idle_shm_ptr) return idle_shm_ptr;
    std::string dir;
    if (!idle_dir_path(dir)) return nullptr;
    (void)idle_watchers_open_locked(dir);
    pid_t me = (pid_t)tt_self_pid();
    std::string path = dir + "/" + std::to_string((int)me);
    std::string tmp = dir + "/.tmp." + std::to_string((int)me) + "." + std::to_string(++idle_tmp_seq);
    if (path.size() >= sizeof idle_shm_path || tmp.size() >= PATH_MAX) return nullptr;
    unlink(tmp.c_str());
    int fd = tt_open_eintr(tmp.c_str(), O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) return nullptr;
    tt_idle_shm init_s = {};
    init_s.magic = TT_IDLE_MAGIC;
    init_s.pid = (uint32_t)me;
    init_s.start_time = read_proc_starttime(me);
    if (!tt_fd_fill(fd, 4096) || !tt_pwrite_all(fd, &init_s, sizeof init_s, 0)) { close(fd); unlink(tmp.c_str()); return nullptr; }
    void *m = mmap(nullptr, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (m == MAP_FAILED) { close(fd); unlink(tmp.c_str()); return nullptr; }
    if (rename(tmp.c_str(), path.c_str()) != 0) { munmap(m, 4096); close(fd); unlink(tmp.c_str()); return nullptr; }
    auto *s = (tt_idle_shm *)m;
    __atomic_store_n(&idle_shm_fd, fd, __ATOMIC_RELEASE);
    snprintf(idle_shm_path, sizeof idle_shm_path, "%s", path.c_str());
    atexit(idle_shm_cleanup);
    __atomic_store_n(&idle_shm_ptr, s, __ATOMIC_RELEASE);
    return s;
}

static inline tt_idle_shm *idle_shm_ensure(void)
{
    tt_idle_shm *p = __atomic_load_n(&idle_shm_ptr, __ATOMIC_ACQUIRE);
    return __builtin_expect(p != nullptr, 1) ? p : idle_shm_ensure_slow();
}

static WINAPI __attribute__((noinline, cold)) void idle_poke_slow(void)
{
    int fd = __atomic_load_n(&idle_shm_fd, __ATOMIC_ACQUIRE);
    if (fd >= 0) {
        uint32_t m = TT_IDLE_MAGIC;
        (void)tt_pwrite_all(fd, &m, sizeof m, 0);
    }
}

static inline void idle_poke_if_watched(void)
{
    uint32_t *w = __atomic_load_n(&idle_watchers_ptr, __ATOMIC_ACQUIRE);
    if (__builtin_expect(!w || __atomic_load_n(w, __ATOMIC_SEQ_CST) > 0, 0))
        idle_poke_slow();
}

void *tt_user32::idle_enter(void)
{
    tt_idle_shm *s = idle_shm_ensure();
    if (!s) return nullptr;
    uint32_t prev = __atomic_fetch_add(&s->waiters, 1, __ATOMIC_SEQ_CST);
    if (prev == 0) {
        __atomic_store_n(&idle_peek_notified, 0, __ATOMIC_RELAXED);
        idle_poke_if_watched();
    }
    return s;
}

void tt_user32::idle_leave(void *shm)
{
    auto *s = (tt_idle_shm *)shm;
    if (!s) return;
    if (__atomic_sub_fetch(&s->waiters, 1, __ATOMIC_ACQ_REL) == 0) {
        __atomic_store_n(&s->last_peek_100ns, 0, __ATOMIC_RELEASE);
        __atomic_store_n(&idle_peek_notified, 0, __ATOMIC_RELAXED);
        __atomic_store_n(&idle_peek_fast_100ns, 0, __ATOMIC_RELEASE);
    }
}

WINAPI TT_NOSP __attribute__((noinline)) void tt_user32::idle_peek_empty(uint64_t awake100)
{
    tt_idle_shm *s = idle_shm_ensure();
    if (__builtin_expect(!s, 0)) return;
    uint64_t now = awake100 ? awake100 : 1ull;
    __atomic_store_n(&idle_peek_fast_100ns, now, __ATOMIC_RELAXED);
    if (__atomic_load_n(&s->waiters, __ATOMIC_RELAXED) > 0) return;
    uint64_t prev = __atomic_exchange_n(&s->last_peek_100ns, now, __ATOMIC_SEQ_CST);
    if (!__atomic_exchange_n(&idle_peek_notified, 1, __ATOMIC_ACQ_REL) ||
        !prev || (now > prev && (now - prev) >= TT_IDLE_PEEK_WINDOW_100NS / 2))
        idle_poke_if_watched();
}

WINAPI TT_NOSP __attribute__((noinline)) void tt_user32::idle_peek_got_msg(void)
{
    __atomic_store_n(&idle_peek_notified, 0, __ATOMIC_RELAXED);
    __atomic_store_n(&idle_peek_fast_100ns, 0, __ATOMIC_RELAXED);
    tt_idle_shm *s = __atomic_load_n(&idle_shm_ptr, __ATOMIC_ACQUIRE);
    if (s) __atomic_store_n(&s->last_peek_100ns, 0, __ATOMIC_RELEASE);
}

static bool target_is_idle(const std::string &dir, pid_t pid, uint64_t start_time)
{
    std::string path = dir + "/" + std::to_string((int)pid);
    int fd = tt_open_eintr(path.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return false;
    tt_idle_shm s = {};
    bool ok = tt_pread_all(fd, &s, sizeof s, 0);
    close(fd);
    if (!ok || s.magic != TT_IDLE_MAGIC || s.pid != (uint32_t)pid || s.start_time != start_time) return false;
    if (s.waiters > 0) return true;
    if (s.last_peek_100ns) {
        uint64_t now = tt_host_monotonic_100ns();
        if (now < s.last_peek_100ns || (now - s.last_peek_100ns) < TT_IDLE_PEEK_WINDOW_100NS) return true;
    }
    return false;
}

static WINAPI DWORD tt_WaitForInputIdle(HANDLE p, DWORD ms)
{
    if (p == (HANDLE)(LONG_PTR)-2) { tt_set_last_error(ERROR_INVALID_PARAMETER); return WAIT_FAILED; }
    if (p == (HANDLE)(LONG_PTR)-1) { tt_set_last_error(1471 /* ERROR_NOT_GUI_PROCESS */); return WAIT_FAILED; }
    DWORD rights = 0;
    auto o = tt_ref_rights(p, TT_OBJ_PROCESS, &rights);
    if (!o || !tt_rights_any(rights, 0x1400 /* PROCESS_QUERY_(LIMITED_)INFORMATION */)) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return WAIT_FAILED;
    }
    if (o->u.process.pid == (pid_t)tt_self_pid()) {
        tt_set_last_error(1471 /* ERROR_NOT_GUI_PROCESS */);
        return WAIT_FAILED;
    }
    extern bool tt_spawn_obj_ended(tt_object *o);
    if (tt_spawn_obj_ended(o.get())) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return WAIT_FAILED;
    }
    if (proc_is_console_image(p, o.get())) {
        tt_set_last_error(1471 /* ERROR_NOT_GUI_PROCESS */);
        return WAIT_FAILED;
    }
    pid_t pid = o->u.process.pid;
    uint64_t start_time = read_proc_starttime(pid);
    if (!start_time) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return WAIT_FAILED;
    }
    std::string dir;
    if (!idle_dir_path(dir)) return WAIT_TIMEOUT;
    if (target_is_idle(dir, pid, start_time)) return 0;
    if (ms == 0) return WAIT_TIMEOUT;

    int ifd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
    int wd = ifd >= 0 ? inotify_add_watch(ifd, dir.c_str(), IN_CREATE | IN_MODIFY | IN_MOVED_TO) : -1;
    int pfd = o->u.process.pidfd;
    bool own_pfd = false;
    if (pfd < 0) {
        pfd = (int)syscall(SYS_pidfd_open, pid, 0);
        if (pfd >= 0) own_pfd = true;
        else if (errno == ESRCH) {
            if (wd >= 0 && ifd >= 0) inotify_rm_watch(ifd, wd);
            if (ifd >= 0) close(ifd);
            return 0; /* child exited while waited for */
        }
    }
    uint32_t *watchers = idle_watchers_ensure(dir);
    tt::UnwindUndo on_watch((void *)nullptr, idle_watcher_leave, true);
    if (watchers) {
        tt_nosuspend_enter();
        __atomic_add_fetch(watchers, 1, __ATOMIC_SEQ_CST);
        on_watch.held(watchers);
        tt_nosuspend_leave();
    }
    auto cleanup = [&] {
        if (watchers) {
            tt_nosuspend_enter();
            on_watch.end();
            idle_watcher_leave(watchers);
            tt_nosuspend_leave();
        }
        if (wd >= 0 && ifd >= 0) inotify_rm_watch(ifd, wd);
        if (ifd >= 0) close(ifd);
        if (own_pfd && pfd >= 0) close(pfd);
    };
    if (target_is_idle(dir, pid, start_time) || tt_spawn_obj_ended(o.get())) { cleanup(); return 0; }

    const uint64_t deadline = (ms == INFINITE) ? UINT64_MAX : tt_host_monotonic_100ns() + (uint64_t)ms * 10000ull;
    for (;;) {
        uint64_t now = tt_host_monotonic_100ns();
        if (now >= deadline) { cleanup(); return WAIT_TIMEOUT; }
        int rem_ms = -1;
        if (deadline != UINT64_MAX) {
            uint64_t rem = (deadline - now + 9999ull) / 10000ull;
            rem_ms = rem > (uint64_t)INT_MAX ? INT_MAX : (int)rem;
        }
        struct pollfd pfds[2];
        int nfds = 0, pfd_idx = -1, ifd_idx = -1;
        if (pfd >= 0) { pfd_idx = nfds; pfds[nfds++] = { pfd, POLLIN, 0 }; }
        if (ifd >= 0 && wd >= 0) { ifd_idx = nfds; pfds[nfds++] = { ifd, POLLIN, 0 }; }
        if (nfds == 0) { cleanup(); return WAIT_TIMEOUT; }
        int pr = tt_poll_eintr(pfds, nfds, rem_ms);
        if (pr < 0) { cleanup(); return WAIT_TIMEOUT; }
        if (pfd_idx >= 0 && (pfds[pfd_idx].revents & (POLLIN | POLLHUP | POLLERR))) { cleanup(); return 0; }
        if (ifd_idx >= 0 && (pfds[ifd_idx].revents & POLLIN)) {
            char evbuf[512];
            while (tt_read_some_fd(ifd, evbuf, sizeof evbuf) > 0) {}
        }
        if (target_is_idle(dir, pid, start_time) || tt_spawn_obj_ended(o.get())) { cleanup(); return 0; }
        if (pr == 0) { cleanup(); return WAIT_TIMEOUT; }
    }
}
/* IsImmersiveProcess: no process here is a UWP (immersive) app. Like Windows it needs a process handle with query
 * access, and clears the last error on the answer FALSE so callers can tell it from a failure. */
static WINAPI TT_NOSP BOOL tt_IsImmersiveProcess(HANDLE p)
{
    if (p != (HANDLE)(LONG_PTR)-1) {
        DWORD rights = 0;
        if (!tt_ref_rights(p, TT_OBJ_PROCESS, &rights)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
        if (!tt_rights_any(rights, 0x1400 /* PROCESS_QUERY_(LIMITED_)INFORMATION */)) { tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }
    }
    tt_set_last_error(0);
    return FALSE;
}
/* GDI and USER objects of this process (audit 5.5: was always 0): GR_GDIOBJECTS 0, GR_USEROBJECTS 1, their peaks 2 and
 * 4. The USER count is the windows (Titania's only USER objects in a table); peak = current. Another process: 0 */
extern DWORD gdi_object_count(bool peak);
static WINAPI DWORD tt_GetGuiResources(HANDLE p, DWORD flags)
{
    if (flags > 4) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    if (p != (HANDLE)(LONG_PTR)-2 /* GR_GLOBAL */ && !process_handle_ok(p)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    if (flags == 3) return 0;   /* Win11 accepts flag 3 on a valid handle and returns 0 with LastError unchanged */
    if (p != (HANDLE)(LONG_PTR)-1 && p != (HANDLE)(LONG_PTR)-2) {
        typedef DWORD (WINAPI *pid_fn)(HANDLE);
        static void *slot;
        pid_fn pid = (pid_fn)tt_cached_builtin(&slot, "kernel32", "GetProcessId");
        if (pid(p) != pid((HANDLE)(LONG_PTR)-1)) return 0;   /* another process: its objects are not known here */
    }
    if (!(flags & 1) && !(flags & 4)) return gdi_object_count(flags == 2);
    return __atomic_load_n(flags == 4 ? &win_peak_count : &win_live_count, __ATOMIC_ACQUIRE);
}
/* LASTINPUTINFO { cbSize, dwTime }; bug: dwTime was the time of the call. A NULL pointer fails here (Windows faults) */
static volatile uint64_t *cached_last_input;
static WINAPI __attribute__((noinline, cold)) volatile uint64_t *last_input_word_slow(void)
{
    volatile uint64_t *w = last_input_word();
    __atomic_store_n(&cached_last_input, w, __ATOMIC_RELEASE);
    return w;
}
static WINAPI __attribute__((noinline, cold)) BOOL get_last_input_info_inval(void)
{
    tt_set_last_error(ERROR_INVALID_PARAMETER);
    return FALSE;
}
static WINAPI TT_NOSP BOOL tt_GetLastInputInfo(DWORD *li)
{
    if (__builtin_expect(!li || li[0] != 8, 0)) return get_last_input_info_inval();
    volatile uint64_t *w = __atomic_load_n(&cached_last_input, __ATOMIC_ACQUIRE);
    if (__builtin_expect(!w, 0)) w = last_input_word_slow();
    uint64_t last = __atomic_load_n(w, __ATOMIC_RELAXED);   /* on GetTickCount's clock: */
    uint32_t rem;
    uint64_t t100 = last * 10000ull + tt_tick_offset_100ns +
        (uint64_t)((int64_t)__atomic_load_n(&tt_suspend_test_ms, __ATOMIC_RELAXED) * 10000ll);
    li[1] = (DWORD)tt_div64_32(t100, 10000u, &rem);
    return TRUE;
}
/* MSGFLT_ADD 1 / MSGFLT_REMOVE 2: no UIPI between Titania processes, so nothing is filtered either way */
static WINAPI BOOL tt_ChangeWindowMessageFilter(UINT m, DWORD f) { (void)m; if (f != 1 && f != 2) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; } return TRUE; }
/* CHANGEFILTERSTRUCT { cbSize, ExtStatus } is optional; when given its cbSize must be 8.
 * Actions: MSGFLT_RESET 0 (requires m == 0), MSGFLT_ALLOW 1, MSGFLT_DISALLOW 2. */
static pthread_mutex_t wnd_msg_filter_lock = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_map<tt_window *, std::unordered_map<UINT, uint8_t>> wnd_msg_filters;
static uint32_t wnd_msg_filters_count = 0;
static uint32_t wnd_msg_filter_writers = 0;
static WINAPI BOOL tt_ChangeWindowMessageFilterEx(HWND h, UINT m, DWORD a, void *s)
{
    tt_window *w = tt_window_get(h);
    if (!w) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    DWORD cb = 0;
    if (s) {
        if (!tt_mem_writable(s, 8) || !tt_peek_copy(&cb, s, 4)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    }
    if (a > 2 || (a == 0 && m != 0) || (s && cb != 8)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    DWORD ext = 0;
    bool dead = false, oom = false;
    __atomic_add_fetch(&wnd_msg_filter_writers, 1u, __ATOMIC_SEQ_CST);
    {
        tt::SysvScopedLock l(wnd_msg_filter_lock);
        if (__atomic_load_n(&w->destroyed, __ATOMIC_ACQUIRE)) {
            dead = true;
        } else if (a == 0) {
            wnd_msg_filters.erase(w);
            __atomic_store_n(&wnd_msg_filters_count, (uint32_t)wnd_msg_filters.size(), __ATOMIC_RELEASE);
        } else {
            auto wit = wnd_msg_filters.find(w);
            if (wit == wnd_msg_filters.end()) {
                if (!tt::try_hash_insert_probe(wnd_msg_filters)) {
                    oom = true;
                } else {
                    wit = wnd_msg_filters.emplace(w, std::unordered_map<UINT, uint8_t>{}).first;
                }
            }
            if (!oom) {
                auto &map = wit->second;
                uint8_t want = (uint8_t)a;
                auto it = map.find(m);
                if (it != map.end() && it->second == want) {
                    ext = want;   /* ALREADYALLOWED_FORWND (1) / ALREADYDISALLOWED_FORWND (2) */
                } else if (it != map.end()) {
                    it->second = want;
                } else if (!tt::try_hash_insert_probe(map)) {
                    if (map.empty()) wnd_msg_filters.erase(wit);
                    oom = true;
                } else {
                    map.emplace(m, want);
                }
                __atomic_store_n(&wnd_msg_filters_count, (uint32_t)wnd_msg_filters.size(), __ATOMIC_RELEASE);
            }
        }
    }
    __atomic_sub_fetch(&wnd_msg_filter_writers, 1u, __ATOMIC_RELEASE);
    if (dead) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    if (oom) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    if (s && !tt_poke_copy((char *)s + 4, &ext, 4)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return TRUE;
}
/* Window properties. A name is a string (compared case-insensitively, like the atom table) or an
 * atom from MAKEINTATOM (a "pointer" below 0x10000). UI toolkits keep per-window state here:
 * AccessKit (Godot's accessibility layer) finds its subclass data with GetPropW. */
struct tt_prop { tt_prop *next, *prev; uintptr_t atom; WCHAR *name; HANDLE data; uint32_t atom_refs; };
struct prop_index {
    uint32_t count = 0;
    tt_prop *tail = nullptr;
    std::unordered_map<uint32_t, tt_prop *> map;
};
static constexpr size_t PROP_STRIPES = 32;
struct alignas(64) PropStripe {
    tt::FastRwLock lock;
    uint32_t active_setters = 0;
    uint32_t deferred_count = 0;
    std::unordered_map<tt_window *, std::vector<ATOM>> deferred_atoms;
    std::unordered_map<tt_window *, prop_index> indices;
};
static PropStripe prop_stripes[PROP_STRIPES];
static inline PropStripe &prop_stripe_for(tt_window *w)
{
    uintptr_t h = (uintptr_t)w;
    h = (h >> 4) ^ (h >> 11) ^ (h >> 19);
    return prop_stripes[h & (PROP_STRIPES - 1)];
}
static inline uint32_t prop_key(uintptr_t atom) { return (uint32_t)(atom & 0xFFFFu); }
static inline ATOM (WINAPI *prop_del_atom_fn())(ATOM)
{
    return (ATOM (WINAPI *)(ATOM))U32M_CACHED_BUILTIN("kernel32", "GlobalDeleteAtom");
}
static WINAPI TT_NOSP __attribute__((noinline)) void prop_delete_atom(ATOM a)
{
    if (!a) return;
    auto del = prop_del_atom_fn();
    if (del) { DWORD e = tt_get_last_error(); del(a); tt_set_last_error(e); }
}
static inline ATOM (WINAPI *prop_add_atom_fn())(LPCWSTR)
{
    return (ATOM (WINAPI *)(LPCWSTR))U32M_CACHED_BUILTIN("kernel32", "GlobalAddAtomW");
}
static WINAPI TT_NOSP __attribute__((noinline)) ATOM prop_add_global_atom(LPCWSTR n, bool *failed)
{
    auto add = prop_add_atom_fn();
    if (!add) return 0;
    DWORD e = tt_get_last_error();
    ATOM a = add(n);
    if (!a) { *failed = true; return 0; }
    tt_set_last_error(e);
    return a;
}
static bool prop_is_atom(LPCWSTR n) { return (uintptr_t)n < 0x10000; }
static inline ATOM (WINAPI *prop_find_atom_fn())(LPCWSTR)
{
    return (ATOM (WINAPI *)(LPCWSTR))U32M_CACHED_BUILTIN("kernel32", "GlobalFindAtomW");
}
static WINAPI __attribute__((noinline, cold)) ATOM prop_find_global_atom(LPCWSTR n, bool *have_fn)
{
    auto find = prop_find_atom_fn();
    if (!find) { *have_fn = false; return 0; }
    *have_fn = true;
    DWORD e = tt_get_last_error();
    ATOM a = find(n);
    if (a) tt_set_last_error(e);
    return a;
}
static WINAPI __attribute__((noinline, cold)) bool prop_name_eq_cold(const WCHAR *a, const WCHAR *b)
{
    return !wcscmp_ci(a, b);
}
static bool prop_match(const tt_prop *p, LPCWSTR n, ATOM str_atom)
{
    if (prop_is_atom(n)) return p->atom == (uintptr_t)n;
    if (str_atom) return p->atom == (uintptr_t)str_atom;
    return p->name && prop_name_eq_cold(p->name, n);
}
static WINAPI __attribute__((noinline, cold)) WCHAR *prop_wcopy_alloc_long(LPCWSTR n, size_t *len_out)
{
    size_t len = 128 + tt_wcslen(n + 128);
    WCHAR *dst = (WCHAR *)malloc((len + 1) * sizeof(WCHAR));
    if (!dst) return nullptr;
    memcpy(dst, n, len * sizeof(WCHAR));
    dst[len] = 0;
    *len_out = len;
    return dst;
}
static WINAPI __attribute__((noinline, cold)) void prop_wcopy_free(WCHAR *p) { free(p); }
/* Copies a guest string property name into host storage before prop_lock is taken so neither a bad pointer nor a
 * concurrent unmap can ever fault inside prop_lock. Atoms (< 0x10000) pass through unchanged. */
struct prop_wcopy {
    WCHAR buf[128];
    WCHAR *heap = nullptr;
    LPCWSTR p;
    size_t len = 0;
    bool oom = false;
    explicit prop_wcopy(LPCWSTR n) : p(n)
    {
        if (!n || prop_is_atom(n)) return;
        for (size_t i = 0; i < 128; i++) {
            WCHAR c = n[i];
            buf[i] = c;
            if (!c) { len = i; p = buf; return; }
        }
        heap = prop_wcopy_alloc_long(n, &len);
        if (!heap) { oom = true; p = nullptr; return; }
        p = heap;
    }
    ~prop_wcopy() { if (__builtin_expect(heap != nullptr, 0)) prop_wcopy_free(heap); }
    prop_wcopy(const prop_wcopy &) = delete;
    prop_wcopy &operator=(const prop_wcopy &) = delete;
};
static void prop_name_touch(LPCWSTR n)
{
    if (prop_is_atom(n)) return;
    size_t len = tt_wcslen(n);
    __asm__ volatile("" : : "r"(len));
}
static WINAPI TT_NOSP tt_prop *prop_find_locked(PropStripe &st, tt_window *w, LPCWSTR n, ATOM str_atom, tt_prop **tail_out = nullptr, uint32_t *cnt_out = nullptr)
{
    uintptr_t key_atom = prop_is_atom(n) ? (uintptr_t)n : (uintptr_t)str_atom;
    if (key_atom && !st.indices.empty()) {
        if (auto it = st.indices.find(w); it != st.indices.end()) {
            if (tail_out) *tail_out = it->second.tail;
            if (cnt_out) *cnt_out = it->second.count;
            auto mit = it->second.map.find(prop_key(key_atom));
            return mit != it->second.map.end() ? mit->second : nullptr;
        }
    }
    uint32_t cnt = 0;
    tt_prop *tail = nullptr, *found = nullptr;
    for (tt_prop *p = w->props; p; p = p->next) {
        if (!found && prop_match(p, n, str_atom)) {
            found = p;
            if (!tail_out && !cnt_out) return found;
        }
        tail = p;
        cnt++;
    }
    if (tail_out) *tail_out = tail;
    if (cnt_out) *cnt_out = cnt;
    return found;
}
static WINAPI __attribute__((noinline)) bool prop_insert_locked(
    PropStripe &st, tt_window *w, tt_prop *tail, uint32_t cnt,
    LPCWSTR kp, size_t klen, WCHAR **kheap, bool is_str, ATOM str_atom, HANDLE d)
{
    bool store_name = is_str && (!str_atom || str_atom >= 0xC000u);
    tt_prop *p = (tt_prop *)calloc(1, sizeof *p);
    WCHAR *copy = nullptr;
    if (p && store_name) {
        if (kheap && *kheap) {
            copy = *kheap;
            *kheap = nullptr;
        } else {
            copy = (WCHAR *)malloc((klen + 1) * sizeof(WCHAR));
            if (copy) memcpy(copy, kp, (klen + 1) * sizeof(WCHAR));
        }
    }
    if (!p || (store_name && !copy)) {
        free(copy); free(p);
        return false;
    }
    p->atom = is_str ? (uintptr_t)str_atom : (uintptr_t)kp;
    p->name = copy;
    p->atom_refs = str_atom >= 0xC000u ? 1u : 0u;
    p->prev = tail;
    if (tail) tail->next = p; else __atomic_store_n(&w->props, p, __ATOMIC_RELEASE);   /* at the end: EnumProps goes oldest first (Win11 26100) */
    p->data = d;
    uint32_t new_cnt = cnt + 1;
    if (auto it = st.indices.find(w); it != st.indices.end()) {
        it->second.tail = p;
        it->second.count = new_cnt;
        if (p->atom) {
            uint32_t pk = prop_key(p->atom);
            auto mit = it->second.map.find(pk);
            if (mit != it->second.map.end()) mit->second = p;
            else if (tt::try_hash_insert_probe(it->second.map)) it->second.map.emplace(pk, p);
            else st.indices.erase(it);
        }
    } else if (new_cnt > 8) {
        if (tt::try_hash_insert_probe(st.indices)) {
            auto iit = st.indices.emplace(w, prop_index{}).first;
            prop_index &idx = iit->second;
            idx.count = new_cnt;
            idx.tail = p;
            bool idx_ok = true;
            for (tt_prop *q = w->props; q; q = q->next) {
                if (!q->atom) continue;
                uint32_t pk = prop_key(q->atom);
                auto qit = idx.map.find(pk);
                if (qit != idx.map.end()) qit->second = q;
                else if (tt::try_hash_insert_probe(idx.map)) idx.map.emplace(pk, q);
                else { idx_ok = false; break; }
            }
            if (!idx_ok) st.indices.erase(iit);
        }
    }
    return true;
}
static WINAPI TT_NOSP __attribute__((noinline)) BOOL prop_set_w(HWND h, LPCWSTR n, HANDLE d, bool already_copied, WCHAR **steal_heap, size_t copied_len)
{
    tt_window *w = tt_window_get(h);
    if (__builtin_expect(!w || !n, 0)) { tt_set_last_error(w ? ERROR_INVALID_PARAMETER : ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    prop_wcopy key(already_copied ? nullptr : n);
    if (__builtin_expect(!already_copied && key.oom, 0)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    LPCWSTR kp = already_copied ? n : key.p;
    size_t klen = already_copied ? copied_len : key.len;
    WCHAR **kheap = already_copied ? steal_heap : &key.heap;
    bool is_str = !prop_is_atom(kp);
    ATOM str_atom = 0;
    if (is_str) {
        /* Windows registers string property names in the global atom table (outside prop_lock) */
        bool failed = false;
        str_atom = prop_add_global_atom(kp, &failed);
        if (__builtin_expect(failed, 0)) return FALSE;
    }
    bool oom = false, dead = false;
    ATOM extra_del = 0;
    {
        PropStripe &st = prop_stripe_for(w);
        __atomic_add_fetch(&st.active_setters, 1u, __ATOMIC_SEQ_CST);
        {
            tt::ScopedFastWrLock l(st.lock);
            if (__builtin_expect(__atomic_load_n(&w->destroyed, __ATOMIC_ACQUIRE), 0)) {
                dead = true;
            } else {
                tt_prop *tail = nullptr;
                uint32_t cnt = 0;
                tt_prop *existing = prop_find_locked(st, w, kp, str_atom, &tail, &cnt);
                if (!existing) {
                    if (!prop_insert_locked(st, w, tail, cnt, kp, klen, kheap, is_str, str_atom, d))
                        oom = true;
                } else {
                    if (str_atom >= 0xC000u) {
                        existing->atom = (uintptr_t)str_atom;
                        if (existing->atom_refs < 2) existing->atom_refs++;
                        else extra_del = str_atom;
                    }
                    existing->data = d;
                }
            }
        }
        __atomic_sub_fetch(&st.active_setters, 1u, __ATOMIC_RELEASE);
    }
    if (__builtin_expect(dead, 0)) {
        if (str_atom >= 0xC000u) prop_delete_atom(str_atom);
        tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE);
        return FALSE;
    }
    if (__builtin_expect(oom, 0)) {
        if (str_atom >= 0xC000u) prop_delete_atom(str_atom);
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    if (__builtin_expect(extra_del != 0, 0)) prop_delete_atom(extra_del);
    return TRUE;
}
static WINAPI TT_NOSP BOOL tt_SetPropW(HWND h, LPCWSTR n, HANDLE d) { return prop_set_w(h, n, d, false, nullptr, 0); }
/* a property that is not there: Windows looks its name up as a global atom first, the error is that lookup's (2 for an
 * unknown name, ERROR_INVALID_NAME for ""); false when the lookup failed */
static WINAPI __attribute__((noinline, cold)) bool prop_missing(LPCWSTR n)
{
    if (prop_is_atom(n)) return true;
    auto find = prop_find_atom_fn();
    DWORD e = tt_get_last_error();
    if (!find) { tt_set_last_error(2 /* ERROR_FILE_NOT_FOUND */); return false; }
    if (!find(n)) return false;
    tt_set_last_error(e);
    return true;
}
static WINAPI __attribute__((noinline, cold)) void prop_get_no_window(HWND h, LPCWSTR n, bool already_copied)
{
    if (tt_xwin_owner(h, NULL)) {
        if (n) { if (!already_copied) prop_name_touch(n); prop_missing(n); }
        return;
    }
    tt_set_last_error(1400 /* ERROR_INVALID_WINDOW_HANDLE */);
}
static WINAPI TT_NOSP __attribute__((noinline)) HANDLE prop_get_w(HWND h, LPCWSTR n, bool already_copied)
{
    tt_window *w = tt_window_get(h);
    if (__builtin_expect(!w, 0)) {
        prop_get_no_window(h, n, already_copied);
        return NULL;
    }
    if (!n) return NULL;
    prop_wcopy key(already_copied ? nullptr : n);
    if (!already_copied && key.oom) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    LPCWSTR kp = already_copied ? n : key.p;
    ATOM str_atom = 0;
    bool have_find = false;
    if (!prop_is_atom(kp)) {
        str_atom = prop_find_global_atom(kp, &have_find);
        if (have_find && !str_atom) return NULL;   /* not in global atom table: cannot be on w; LastError already set */
    }
    HANDLE d = NULL;
    bool miss;
    {
        PropStripe &st = prop_stripe_for(w);
        tt::ScopedFastRdLock l(st.lock);
        tt_prop *p = prop_find_locked(st, w, kp, str_atom);
        miss = !p;
        if (p) d = p->data;
    }
    if (miss && !have_find) prop_missing(kp);
    return d;
}
static WINAPI TT_NOSP HANDLE tt_GetPropW(HWND h, LPCWSTR n) { return prop_get_w(h, n, false); }
static WINAPI __attribute__((noinline, cold)) void prop_remove_no_window(LPCWSTR n, bool already_copied)
{
    if (n && !already_copied) prop_name_touch(n);
    if (!n || prop_missing(n)) tt_set_last_error(1400 /* ERROR_INVALID_WINDOW_HANDLE */);
}
static WINAPI __attribute__((noinline)) void prop_unlink_locked(
    PropStripe &st, tt_window *w, tt_prop *p, ATOM *del_atom, uint32_t *del_count)
{
    if (p->atom >= 0xC000u && p->atom_refs) {
        *del_atom = (ATOM)p->atom;
        *del_count = 1;
        /* keep at most 1 deferred overwrite ref per atom until DestroyWindow so repeat RemovePropW matches Win11 without leaking */
        if (p->atom_refs > 1) {
            auto it = st.deferred_atoms.find(w);
            if (it != st.deferred_atoms.end()) {
                auto &def = it->second;
                if (std::find(def.begin(), def.end(), *del_atom) != def.end()) *del_count = p->atom_refs;
                else if (tt::try_vec_grow(def, def.size() + 1u)) {
                    def.push_back(*del_atom);
                    __atomic_store_n(&st.deferred_count, (uint32_t)st.deferred_atoms.size(), __ATOMIC_RELEASE);
                } else *del_count = p->atom_refs;
            } else if (tt::try_hash_insert_probe(st.deferred_atoms, sizeof(ATOM) + 32u)) {
                auto &def = st.deferred_atoms[w];
                if (tt::try_vec_grow(def, def.size() + 1u)) {
                    def.push_back(*del_atom);
                    __atomic_store_n(&st.deferred_count, (uint32_t)st.deferred_atoms.size(), __ATOMIC_RELEASE);
                } else { st.deferred_atoms.erase(w); *del_count = p->atom_refs; }
            } else {
                *del_count = p->atom_refs;
            }
        }
    }
    if (p->prev) p->prev->next = p->next; else __atomic_store_n(&w->props, p->next, __ATOMIC_RELEASE);
    if (p->next) p->next->prev = p->prev;
    if (!st.indices.empty()) {
        if (auto it = st.indices.find(w); it != st.indices.end()) {
            if (p->atom) it->second.map.erase(prop_key(p->atom));
            if (it->second.tail == p) it->second.tail = p->prev;
            if (it->second.count > 0) it->second.count--;
            if (it->second.count == 0) st.indices.erase(it);
        }
    }
    free(p->name); free(p);
}
static WINAPI TT_NOSP __attribute__((noinline)) HANDLE prop_remove_w(HWND h, LPCWSTR n, bool already_copied)
{
    tt_window *w = tt_window_get(h);
    if (__builtin_expect(!w, 0)) {   /* Win11 26100: the name's atom lookup comes first, then the window */
        prop_remove_no_window(n, already_copied);
        return NULL;
    }
    if (!n) return NULL;
    prop_wcopy key(already_copied ? nullptr : n);
    if (__builtin_expect(!already_copied && key.oom, 0)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    LPCWSTR kp = already_copied ? n : key.p;
    ATOM str_atom = 0;
    bool have_find = false;
    if (!prop_is_atom(kp)) {
        str_atom = prop_find_global_atom(kp, &have_find);
        if (have_find && !str_atom) return NULL;
    }
    HANDLE d = NULL;
    bool found = false;
    ATOM del_atom = 0;
    uint32_t del_count = 0;
    {
        PropStripe &st = prop_stripe_for(w);
        tt::ScopedFastWrLock l(st.lock);
        tt_prop *p = prop_find_locked(st, w, kp, str_atom);
        if (p) {
            d = p->data;
            found = true;
            prop_unlink_locked(st, w, p, &del_atom, &del_count);
        }
    }
    if (found) { while (del_count--) prop_delete_atom(del_atom); return d; }
    if (!have_find) prop_missing(kp);
    return NULL;
}
static WINAPI TT_NOSP HANDLE tt_RemovePropW(HWND h, LPCWSTR n) { return prop_remove_w(h, n, false); }
void tt_user32::props_free(tt_window *w)
{
    if (__builtin_expect(__atomic_load_n(&wnd_msg_filters_count, __ATOMIC_ACQUIRE) != 0 ||
                         __atomic_load_n(&wnd_msg_filter_writers, __ATOMIC_SEQ_CST) != 0, 0)) {
        tt::SysvScopedLock fl(wnd_msg_filter_lock);
        if (wnd_msg_filters.erase(w))
            __atomic_store_n(&wnd_msg_filters_count, (uint32_t)wnd_msg_filters.size(), __ATOMIC_RELEASE);
    }
    PropStripe &st = prop_stripe_for(w);
    if (__builtin_expect(__atomic_load_n(&w->props, __ATOMIC_ACQUIRE) == NULL &&
                         __atomic_load_n(&st.deferred_count, __ATOMIC_ACQUIRE) == 0 &&
                         __atomic_load_n(&st.active_setters, __ATOMIC_SEQ_CST) == 0, 1))
        return;
    tt_prop *head = NULL;
    std::vector<ATOM> def_atoms;
    {
        tt::ScopedFastWrLock l(st.lock);
        head = w->props;
        __atomic_store_n(&w->props, (tt_prop *)NULL, __ATOMIC_RELEASE);
        st.indices.erase(w);
        auto it = st.deferred_atoms.find(w);
        if (it != st.deferred_atoms.end()) {
            def_atoms = std::move(it->second);
            st.deferred_atoms.erase(it);
            __atomic_store_n(&st.deferred_count, (uint32_t)st.deferred_atoms.size(), __ATOMIC_RELEASE);
        }
    }
    for (tt_prop *p = head, *n; p; p = n) {
        n = p->next;
        if (p->atom >= 0xC000u && p->atom_refs)
            for (uint32_t k = 0; k < p->atom_refs; k++) prop_delete_atom((ATOM)p->atom);
        free(p->name); free(p);
    }
    for (ATOM a : def_atoms) prop_delete_atom(a);
}
struct prop_wname {
    WCHAR buf[128];
    WCHAR *heap = nullptr;
    LPCWSTR ptr = nullptr;
    size_t len = 0;
    explicit prop_wname(LPCSTR n)
    {
        if (!n || (uintptr_t)n < 0x10000) { ptr = (LPCWSTR)n; return; }
        if (__builtin_expect(tt_acp_ascii, 1)) {
            for (size_t i = 0; i < 127; i++) {
                unsigned char c = (unsigned char)n[i];
                if (c >= 0x80) goto convert;
                buf[i] = c;
                if (!c) { len = i; ptr = buf; return; }
            }
            if (!n[127]) { buf[127] = 0; len = 127; ptr = buf; return; }
        }
    convert:
        int n16 = tt_acp_to_utf16(n, -1, buf, 128);
        if (n16 > 0) { len = (size_t)(n16 - 1); ptr = buf; }
        else { heap = tt_acp2w(n, -1); ptr = heap; len = heap ? tt_wcslen(heap) : 0; }
    }
    ~prop_wname() { free(heap); }
};
static WINAPI __attribute__((noinline, cold)) BOOL prop_set_a_slow(HWND h, LPCSTR n, HANDLE d)
{
    prop_wname w(n);
    return prop_set_w(h, w.ptr, d, true, &w.heap, w.len);
}
static WINAPI __attribute__((noinline, cold)) HANDLE prop_get_a_slow(HWND h, LPCSTR n)
{
    prop_wname w(n);
    return prop_get_w(h, w.ptr, true);
}
static WINAPI TT_NOSP BOOL tt_SetPropA(HWND h, LPCSTR n, HANDLE d)
{
    if (!n || (uintptr_t)n < 0x10000) return prop_set_w(h, (LPCWSTR)n, d, true, nullptr, 0);
    if (__builtin_expect(tt_acp_ascii, 1)) {
        WCHAR buf[128];
        for (size_t i = 0; i < 127; i++) {
            unsigned char c = (unsigned char)n[i];
            if (__builtin_expect(c >= 0x80, 0)) return prop_set_a_slow(h, n, d);
            buf[i] = c;
            if (!c) return prop_set_w(h, buf, d, true, nullptr, i);
        }
        if (!n[127]) { buf[127] = 0; return prop_set_w(h, buf, d, true, nullptr, 127); }
    }
    return prop_set_a_slow(h, n, d);
}
static WINAPI TT_NOSP HANDLE tt_GetPropA(HWND h, LPCSTR n)
{
    if (!n || (uintptr_t)n < 0x10000) return prop_get_w(h, (LPCWSTR)n, true);
    if (__builtin_expect(tt_acp_ascii, 1)) {
        WCHAR buf[128];
        for (size_t i = 0; i < 127; i++) {
            unsigned char c = (unsigned char)n[i];
            if (__builtin_expect(c >= 0x80, 0)) return prop_get_a_slow(h, n);
            buf[i] = c;
            if (!c) return prop_get_w(h, buf, true);
        }
        if (!n[127]) { buf[127] = 0; return prop_get_w(h, buf, true); }
    }
    return prop_get_a_slow(h, n);
}
static WINAPI HANDLE tt_RemovePropA(HWND h, LPCSTR n)
{
    prop_wname w(n);
    return prop_remove_w(h, w.ptr, true);
}
struct prop_snap { uintptr_t atom; std::u16string name; HANDLE data; };
struct prop_snap_list {
    std::vector<prop_snap> items;
    void *cur_key = nullptr;
    ~prop_snap_list() { if (cur_key && !tt_unwind_ending) tt_heap_free(cur_key); }
};
static void undo_prop_snap(void *p)
{
    if (tt_unwind_ending) return;
    delete (prop_snap_list *)p;
}
static void *stage_prop_key_w(const std::u16string &name)
{
    size_t bytes = (name.size() + 1u) * sizeof(WCHAR);
    void *p = tt_heap_alloc(bytes, false);
    if (p) memcpy(p, name.c_str(), bytes);
    return p;
}
static void *stage_prop_key_a(const std::u16string &name)
{
    char *tmp = tt_w2acp((const WCHAR *)name.c_str(), -1);
    if (!tmp) return nullptr;
    size_t bytes = strlen(tmp) + 1u;
    void *p = tt_heap_alloc(bytes, false);
    if (p) memcpy(p, tmp, bytes);
    free(tmp);
    return p;
}
static bool props_snapshot(HWND h, std::vector<prop_snap> &out)
{
    tt_window *w = tt_window_get(h);
    if (!w) {
        if (tt_xwin_owner(h, NULL)) return true;
        tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE);
        return false;
    }
    bool oom = false;
    {
        PropStripe &st = prop_stripe_for(w);
        tt::ScopedFastRdLock l(st.lock);
        for (tt_prop *p = w->props; p; p = p->next) {
            std::u16string nm;
            if (p->name) {
                size_t nlen = tt_wcslen(p->name);
                if (!tt::try_str_reserve(nm, nlen)) { oom = true; break; }
                nm.assign((const char16_t *)p->name, nlen);
            }
            if (!tt::try_vec_grow(out, out.size() + 1)) { oom = true; break; }
            out.push_back({ p->name ? 0 : p->atom, std::move(nm), p->data });
        }
    }
    if (oom) {
        out.clear();
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return false;
    }
    /* Win11 26100 resolves global string atoms (>= 0xC000) to their string names in EnumProps* */
    auto ggan = (UINT (WINAPI *)(WORD, WCHAR *, int))U32M_CACHED_BUILTIN("kernel32", "GlobalGetAtomNameW");
    if (ggan) {
        DWORD saved_err = tt_get_last_error();
        for (auto &s : out) {
            if (s.name.empty() && s.atom >= 0xC000u && s.atom <= 0xFFFFu) {
                WCHAR buf[256];
                UINT n = ggan((WORD)s.atom, buf, 256);
                if (n > 0 && n < 256) {
                    s.name.assign((const char16_t *)buf, n);
                    s.atom = 0;
                }
            }
        }
        tt_set_last_error(saved_err);
    }
    return true;
}
static prop_snap_list *props_snapshot_alloc(HWND h)
{
    auto *snap = new (std::nothrow) prop_snap_list();
    if (!snap) return nullptr;
    if (!props_snapshot(h, snap->items) || snap->items.empty()) {
        delete snap;
        return nullptr;
    }
    return snap;
}
typedef BOOL (WINAPI *PROPENUMPROCW_)(HWND, LPCWSTR, HANDLE);
typedef BOOL (WINAPI *PROPENUMPROCA_)(HWND, LPCSTR, HANDLE);
typedef BOOL (WINAPI *PROPENUMPROCEXW_)(HWND, LPWSTR, HANDLE, ULONG_PTR);
typedef BOOL (WINAPI *PROPENUMPROCEXA_)(HWND, LPSTR, HANDLE, ULONG_PTR);
static WINAPI int tt_EnumPropsExW(HWND h, PROPENUMPROCEXW_ cb, LPARAM lp)
{
    if (!cb || !tt_code_callable((const void *)cb)) return -1;
    prop_snap_list *snap = props_snapshot_alloc(h);
    if (!snap) return -1;
    std::unique_ptr<prop_snap_list> guard(snap);
    tt::UnwindUndo undo(snap, undo_prop_snap);
    int ret = -1;
    for (const auto &s : snap->items) {
        if (!s.atom) {
            snap->cur_key = stage_prop_key_w(s.name);
            if (!snap->cur_key) continue;
        }
        LPWSTR key = s.atom ? (LPWSTR)s.atom : (LPWSTR)snap->cur_key;
        { tt::AppCall app; ret = cb(h, key, s.data, (ULONG_PTR)lp); }
        if (void *k = snap->cur_key) { snap->cur_key = nullptr; tt_heap_free(k); }
        if (!ret) break;
    }
    return ret;
}
static WINAPI int tt_EnumPropsExA(HWND h, PROPENUMPROCEXA_ cb, LPARAM lp)
{
    if (!cb || !tt_code_callable((const void *)cb)) return -1;
    prop_snap_list *snap = props_snapshot_alloc(h);
    if (!snap) return -1;
    std::unique_ptr<prop_snap_list> guard(snap);
    tt::UnwindUndo undo(snap, undo_prop_snap);
    int ret = -1;
    for (const auto &s : snap->items) {
        if (!s.atom) {
            snap->cur_key = stage_prop_key_a(s.name);
            if (!snap->cur_key) continue;
        }
        LPSTR key = s.atom ? (LPSTR)s.atom : (LPSTR)snap->cur_key;
        { tt::AppCall app; ret = cb(h, key, s.data, (ULONG_PTR)lp); }
        if (void *k = snap->cur_key) { snap->cur_key = nullptr; tt_heap_free(k); }
        if (!ret) break;
    }
    return ret;
}
static WINAPI int tt_EnumPropsW(HWND h, PROPENUMPROCW_ cb)
{
    if (!cb || !tt_code_callable((const void *)cb)) return -1;
    prop_snap_list *snap = props_snapshot_alloc(h);
    if (!snap) return -1;
    std::unique_ptr<prop_snap_list> guard(snap);
    tt::UnwindUndo undo(snap, undo_prop_snap);
    int ret = -1;
    for (const auto &s : snap->items) {
        if (!s.atom) {
            snap->cur_key = stage_prop_key_w(s.name);
            if (!snap->cur_key) continue;
        }
        LPCWSTR key = s.atom ? (LPCWSTR)s.atom : (LPCWSTR)snap->cur_key;
        { tt::AppCall app; ret = cb(h, key, s.data); }
        if (void *k = snap->cur_key) { snap->cur_key = nullptr; tt_heap_free(k); }
        if (!ret) break;
    }
    return ret;
}
static WINAPI int tt_EnumPropsA(HWND h, PROPENUMPROCA_ cb)
{
    if (!cb || !tt_code_callable((const void *)cb)) return -1;
    prop_snap_list *snap = props_snapshot_alloc(h);
    if (!snap) return -1;
    std::unique_ptr<prop_snap_list> guard(snap);
    tt::UnwindUndo undo(snap, undo_prop_snap);
    int ret = -1;
    for (const auto &s : snap->items) {
        if (!s.atom) {
            snap->cur_key = stage_prop_key_a(s.name);
            if (!snap->cur_key) continue;
        }
        LPCSTR key = s.atom ? (LPCSTR)s.atom : (LPCSTR)snap->cur_key;
        { tt::AppCall app; ret = cb(h, key, s.data); }
        if (void *k = snap->cur_key) { snap->cur_key = nullptr; tt_heap_free(k); }
        if (!ret) break;
    }
    return ret;
}
/* WINDOWINFO (60 bytes): Windows ignores cbSize (Wine's win tests: 0, half the size and UINT_MAX give the same data)
 * and fills every field, rectangles in screen coordinates. Bug: cxWindowBorders, cyWindowBorders, atomWindowType and
 * wCreatorVersion were never written (caller garbage), a child's rcWindow was parent-relative, and an invalid
 * handle set no error */
static WINAPI BOOL tt_GetWindowInfo(HWND h, void *wi)
{
    tt_window *w = tt_window_get(h);
    bool is_desk = !w && h == tt_GetDesktopWindow();
    tt_xwin_info xi = {};
    if (!w && !is_desk && !foreign(h, &xi)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    if (!wi) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    DWORD in_cb = 0;
    if (!tt_mem_writable(wi, 60) || !tt_peek_copy(&in_cb, wi, 4)) { tt_set_last_error(ERROR_NOACCESS_); return FALSE; }
    uint8_t *b = ((uint8_t*)wi);
    RECT wr, cr;
    DWORD style, exstyle, status;
    WORD atom;
    if (w) {
        LONG ox, oy; client_origin(w, &ox, &oy);
        const LONG ww = w->rect.right - w->rect.left, wh = w->rect.bottom - w->rect.top;
        wr = { ox - w->client.left, oy - w->client.top, ox - w->client.left + ww, oy - w->client.top + wh };
        cr = { ox, oy, ox + w->client.right - w->client.left, oy + w->client.bottom - w->client.top };
        style = w->style; exstyle = w->exstyle;
        bool is_act = __atomic_load_n(&active_hwnd, __ATOMIC_ACQUIRE) == h;
        if (!is_act && w->thread) {
            struct tt_msgq *tq = __atomic_load_n(&w->thread->msgq, __ATOMIC_ACQUIRE);
            if (tq && tq != &dead_queue && __atomic_load_n(&tq->active_hwnd, __ATOMIC_ACQUIRE) == h)
                is_act = true;
        }
        status = is_act ? 1u : 0u;
        atom = w->cls ? w->cls->atom : 0;
    } else if (is_desk) {
        wr = cr = monitor_rect(0);
        style = 0x96000000u /* WS_POPUP | WS_VISIBLE | WS_CLIPSIBLINGS | WS_CLIPCHILDREN */;
        exstyle = 0; status = 0; atom = 0x8001 /* #32769 */;
    } else {
        wr = xi.window; cr = xi.client;
        style = xi.style; exstyle = xi.exstyle; status = 0; atom = 0;
    }
    struct WINDOWINFO_ {
        DWORD cbSize;
        RECT wr, cr;
        DWORD style, exstyle, status;
        UINT cxWindowBorders, cyWindowBorders;
        WORD atomWindowType, wCreatorVersion;
    } info = {
        60u, wr, cr, style, exstyle, status,
        (UINT)(cr.left - wr.left), (UINT)(wr.bottom - cr.bottom),
        atom, 0x0400u
    };
    static_assert(sizeof(WINDOWINFO_) == 60, "WINDOWINFO size");
    if (!tt_poke_copy(b + 4, (const uint8_t *)&info + 4, sizeof(info) - 4)) { tt_set_last_error(ERROR_NOACCESS_); return FALSE; }
    if (in_cb != 60u) tt_set_last_error(ERROR_INVALID_PARAMETER);
    return TRUE;
}
/* TITLEBARINFO (44 bytes): cbSize must be exactly that (Wine; ERROR_INVALID_PARAMETER), nothing written otherwise */
static WINAPI BOOL tt_GetTitleBarInfo(HWND h, void *ti)
{
    if (!tt_window_get(h) && !tt_xwin_owner(h, NULL)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    uint32_t cb = 0;
    if (!ti || !tt_mem_writable(ti, 44) || !tt_peek_u32(ti, &cb)) { tt_set_last_error(ERROR_NOACCESS_); return FALSE; }
    if (cb != 44) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!tt_poke_zero((uint8_t *)ti + 4, 40)) { tt_set_last_error(ERROR_NOACCESS_); return FALSE; }
    return TRUE;
}
/* hit-testing: window rects are screen coordinates for top-level windows and parent-client ones for children */
bool tt_user32::pt_in(const RECT &r, POINT p) { return p.x >= r.left && p.x < r.right && p.y >= r.top && p.y < r.bottom; }
/* p (in the coordinates of c's rect) is on window c: inside its rect and its window region (SetWindowRgn) */
pthread_mutex_t tt_wrgn_lock = PTHREAD_MUTEX_INITIALIZER;   /* w->wrgn: replaced by SetWindowRgn while other threads hit-test */
bool tt_user32::on_window(tt_window *c, POINT p)
{
    if (!pt_in(c->rect, p)) return false;
    if (!__atomic_load_n(&c->wrgn, __ATOMIC_RELAXED)) return true;
    pthread_mutex_lock(&tt_wrgn_lock);
    bool in = !c->wrgn || pixman_region32_contains_point(c->wrgn, p.x - c->rect.left, p.y - c->rect.top, nullptr);
    pthread_mutex_unlock(&tt_wrgn_lock);
    return in;
}
static bool is_groupbox(tt_window *w)
{
    static const WCHAR button[] = { 'B', 'u', 't', 't', 'o', 'n', 0 };
    return w->cls && !wcscmp_ci(w->cls->name, button) && (w->style & 0xF) == 7 /* BS_GROUPBOX */;
}
static WINAPI HWND child_from_point(HWND parent, POINT pt, UINT flags, bool real)
{
    tt_window *p = tt_window_get(parent);
    RECT cr;
    if (p) {
        cr = { 0, 0, p->client.right - p->client.left, p->client.bottom - p->client.top };
    } else {
        tt_xwin_info xi;
        if (!foreign(parent, &xi)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return NULL; }
        cr = { 0, 0, xi.client.right - xi.client.left, xi.client.bottom - xi.client.top };
    }
    if (!pt_in(cr, pt)) return NULL;
    auto match = [&](tt_window *c) {
        if ((flags & 1 /* CWP_SKIPINVISIBLE */) && !c->visible) return false;
        if ((flags & 2 /* CWP_SKIPDISABLED */) && !c->enabled) return false;
        if ((flags & 4 /* CWP_SKIPTRANSPARENT */) && (c->exstyle & 0x20 /* WS_EX_TRANSPARENT */)) return false;
        return on_window(c, pt);
    };
    if (p) {
        if (!__atomic_load_n(&p->first_child, __ATOMIC_ACQUIRE)) return parent;
        HWND hit = NULL, groupbox = NULL;
        pthread_mutex_lock(&win_lock);
        for (tt_window *c = p->first_child; c; c = c->next_sib) {
            if (!c->destroyed && c->parent == parent && match(c)) {
                if (real && is_groupbox(c)) { groupbox = c->hwnd; continue; }
                hit = c->hwnd;
                break;
            }
        }
        pthread_mutex_unlock(&win_lock);
        return hit ? hit : (groupbox ? groupbox : parent);
    }
    std::vector<HWND> kids;
    pthread_mutex_lock(&win_lock); sorted_children(parent, kids); pthread_mutex_unlock(&win_lock);
    HWND groupbox = NULL;
    for (HWND k : kids) {
        tt_window *c = tt_window_get(k);
        if (c && match(c)) {
            if (real && is_groupbox(c)) { groupbox = k; continue; }
            return k;
        }
    }
    return groupbox ? groupbox : parent;
}
static WINAPI HWND window_from_point_impl(POINT pt, bool send_hittest, bool caller_dpi = false)
{
    tt_thread *me = tt_thread_has_teb() ? tt_current() : NULL;
    LPARAM ht_lp = (LPARAM)(((WORD)(short)pt.x) | ((DWORD)(WORD)(short)pt.y << 16));
    auto top_matches = [&](tt_window *c) {
        POINT cpt = caller_dpi ? window_dpi_point_for(c, pt) : pt;
        if (!c->visible || c->minimized || !on_window(c, cpt)) return false;
        if (tt_window_is_click_through(c)) return false;
        /* Win11 26100 (sweep147 hit/hit2): WS_EX_TRANSPARENT alone skips only same-thread windows */
        if (c->exstyle & 0x20 /* WS_EX_TRANSPARENT */) {
            if (me && c->thread == me) return false;
        }
        return true;
    };
    if (!send_hittest && !caller_dpi) {
        /* Geometry-only fast path (WM_MOUSEMOVE hit_test_mouse, TrackMouseEvent): single win_lock
         * hold across top-level Z-order + full child descent with zero heap allocations. */
        HWND cur_hwnd = NULL;
        bool check_xchildren = false;
        pthread_mutex_lock(&win_lock);
        tt_window *best = NULL;
        for (tt_window *c = zlist_first_locked(NULL); c; c = c->next_sib) {
            if (__atomic_load_n(&c->destroyed, __ATOMIC_ACQUIRE) ||
                c->parent || tt_is_child(c) || c->message_only) continue;
            if ((!best || z_above(c, best)) && top_matches(c)) {
                best = c;
                if (c->exstyle & WS_EX_TOPMOST) break;
            }
        }
        if (best) {
            tt_window *cur = best;
            cur_hwnd = cur->hwnd;
            LONG ox = cur->rect.left + cur->client.left;
            LONG oy = cur->rect.top + cur->client.top;
            tt_window *seen_sbo[64];
            size_t seen_n = 0;
            std::vector<tt_window *> seen_ov;
            auto visit = [&](tt_window *x) -> bool {
                for (size_t i = 0; i < seen_n; i++) if (seen_sbo[i] == x) return false;
                for (tt_window *s : seen_ov) if (s == x) return false;
                if (seen_n < 64) { seen_sbo[seen_n++] = x; return true; }
                if (!tt::try_vec_grow(seen_ov, seen_ov.size() + 1u)) return false;
                seen_ov.push_back(x);
                return true;
            };
            while (visit(cur)) {
                if (__atomic_load_n(&cur->destroyed, __ATOMIC_ACQUIRE)) break;
                if (!cur->first_child) { check_xchildren = true; break; }
                POINT cp = { pt.x - ox, pt.y - oy };
                tt_window *next = nullptr;
                for (tt_window *c = cur->first_child; c; c = c->next_sib) {
                    if (!__atomic_load_n(&c->destroyed, __ATOMIC_ACQUIRE) && c->parent == cur_hwnd && c->visible && on_window(c, cp)) {
                        next = c;
                        break;
                    }
                }
                if (!next) { check_xchildren = true; break; }
                if (!next->enabled) break;
                cur = next;
                cur_hwnd = cur->hwnd;
                ox += cur->rect.left + cur->client.left;
                oy += cur->rect.top + cur->client.top;
            }
        }
        pthread_mutex_unlock(&win_lock);
        if (cur_hwnd) {
            if (check_xchildren) {
                std::vector<HWND> xs;
                xchildren_of(cur_hwnd, xs);
                for (HWND xh : xs) {
                    tt_xwin_info xi;
                    if (!foreign(xh, &xi) || !xi.visible || !pt_in(xi.window, pt)) continue;
                    if (!xi.enabled) break;
                    cur_hwnd = xh;
                    break;
                }
            }
            return cur_hwnd;
        }
    }
    tt_window *w = (!send_hittest && !caller_dpi) ? NULL : topmost_child(NULL, top_matches);
    if (!w) {
        if (__builtin_expect(__atomic_load_n(&foreign_parent_child_count, __ATOMIC_ACQUIRE) == 0, 1))
            return NULL;
        /* Local children embedded under another process's top-level window */
        tt::BoxVec<HWND> fparents;
        if (fparents.v) {
            pthread_mutex_lock(&win_lock);
            FOR_WINDOWS(c) {
                if (!c->destroyed && c->visible && tt_is_child(c) && c->parent && c->parent != HWND_MESSAGE && !tt_window_get(c->parent)) {
                    if (std::find(fparents.v->begin(), fparents.v->end(), c->parent) == fparents.v->end()) {
                        if (!tt::try_vec_grow(*fparents.v, fparents.v->size() + 1)) break;
                        fparents.v->push_back(c->parent);
                    }
                }
            }
            pthread_mutex_unlock(&win_lock);
            for (HWND fp : *fparents.v) {
                tt_xwin_info xi;
                if (!foreign(fp, &xi) || !xi.visible || !pt_in(xi.window, pt)) continue;
                POINT cp = { pt.x - xi.client.left, pt.y - xi.client.top };
                tt::BoxVec<HWND> kids;
                if (kids.v) {
                    pthread_mutex_lock(&win_lock);
                    sorted_children(fp, *kids.v);
                    pthread_mutex_unlock(&win_lock);
                    for (HWND ch : *kids.v) {
                        tt_window *c = tt_window_get(ch);
                        if (!c || c->destroyed || !c->visible || !on_window(c, cp)) continue;
                        if (send_hittest && me && c->thread == me) {
                            if (tt_SendMessageW(ch, 0x0084 /* WM_NCHITTEST */, 0, ht_lp) == -1 /* HTTRANSPARENT */) continue;
                            c = tt_window_get(ch);
                            if (!c || c->destroyed || !c->visible) continue;
                        }
                        if (!c->enabled) return fp;
                        w = c;
                        break;
                    }
                }
                if (w) break;
                return fp;
            }
        }
        if (!w) return NULL;
    }
    if (caller_dpi && w) {
        pt = window_dpi_point_for(w, pt);
        ht_lp = (LPARAM)(((WORD)(short)pt.x) | ((DWORD)(WORD)(short)pt.y << 16));
    }
    HWND cur_hwnd = w->hwnd;
    HWND seen_sbo[64];
    size_t seen_n = 0;
    std::vector<HWND> *seen_ov = nullptr;
    tt::UnwindUndo seen_undo(nullptr, [](void *p) { delete static_cast<std::vector<HWND> *>(p); });
    auto visit_hwnd = [&](HWND x) -> bool {
        for (size_t i = 0; i < seen_n; i++) if (seen_sbo[i] == x) return false;
        if (seen_ov) for (HWND s : *seen_ov) if (s == x) return false;
        if (seen_n < 64) { seen_sbo[seen_n++] = x; return true; }
        if (!seen_ov) {
            seen_ov = new (std::nothrow) std::vector<HWND>();
            if (!seen_ov) return false;
            seen_undo.held(seen_ov);
        }
        if (!tt::try_vec_grow(*seen_ov, seen_ov->size() + 1u)) return false;
        seen_ov->push_back(x);
        return true;
    };
    while (visit_hwnd(cur_hwnd)) {                         /* the deepest visible, enabled child under the point */
        w = tt_window_get(cur_hwnd);
        if (!w || w->destroyed) break;
        HWND next_hwnd = NULL;
        bool next_enabled = false;
        if (__atomic_load_n(&w->first_child, __ATOMIC_ACQUIRE)) {
            LONG ox, oy; client_origin(w, &ox, &oy);
            POINT cp = { pt.x - ox, pt.y - oy };
            if (!send_hittest) {
                pthread_mutex_lock(&win_lock);
                for (tt_window *c = w->first_child; c; c = c->next_sib) {
                    if (!c->destroyed && c->parent == cur_hwnd && c->visible && on_window(c, cp)) {
                        next_hwnd = c->hwnd;
                        next_enabled = c->enabled;
                        break;
                    }
                }
                pthread_mutex_unlock(&win_lock);
            } else {
                HWND sbo[16];
                size_t n_sbo = 0;
                std::vector<HWND> *overflow = nullptr;
                tt::UnwindUndo ov_undo(nullptr, [](void *p) { delete static_cast<std::vector<HWND> *>(p); });
                pthread_mutex_lock(&win_lock);
                for (tt_window *c = w->first_child; c; c = c->next_sib) {
                    if (!c->destroyed && c->parent == cur_hwnd && c->visible && on_window(c, cp)) {
                        if (n_sbo < 16) sbo[n_sbo++] = c->hwnd;
                        else {
                            if (!overflow) {
                                overflow = new (std::nothrow) std::vector<HWND>();
                                if (overflow) ov_undo.held(overflow);
                            }
                            if (overflow && tt::try_vec_grow(*overflow, overflow->size() + 1u))
                                overflow->push_back(c->hwnd);
                        }
                    }
                }
                pthread_mutex_unlock(&win_lock);
                auto test_cand = [&](HWND ch) -> bool {
                    tt_window *c = tt_window_get(ch);
                    if (!c || c->destroyed || !c->visible) return false;
                    if (me && c->thread == me) {
                        if (tt_SendMessageW(ch, 0x0084 /* WM_NCHITTEST */, 0, ht_lp) == -1 /* HTTRANSPARENT */) return false;
                        c = tt_window_get(ch);
                        if (!c || c->destroyed || !c->visible) return false;
                    }
                    next_hwnd = c->hwnd;
                    next_enabled = c->enabled;
                    return true;
                };
                for (size_t i = 0; i < n_sbo && !test_cand(sbo[i]); i++) {}
                if (!next_hwnd && overflow) for (HWND ch : *overflow) if (test_cand(ch)) break;
                ov_undo.end();
                delete overflow;
            }
        }
        if (!next_hwnd) {
            /* Cross-process children embedded under our local parent (win.c:10852,10862):
             * Win11 WindowFromPoint does not send WM_NCHITTEST across processes. */
            std::vector<HWND> xs;
            xchildren_of(cur_hwnd, xs);
            for (HWND xh : xs) {
                tt_xwin_info xi;
                if (!foreign(xh, &xi) || !xi.visible || !pt_in(xi.window, pt)) continue;
                if (!xi.enabled) break;
                cur_hwnd = xh;
                break;
            }
            break;
        }
        if (!next_enabled) break;
        cur_hwnd = next_hwnd;
    }
    seen_undo.end();
    delete seen_ov;
    return cur_hwnd;
}
HWND tt_user32::window_from_point(POINT pt) { return window_from_point_impl(pt, true); }
HWND tt_user32::window_from_point_geom(POINT pt) { return window_from_point_impl(pt, false); }
static WINAPI HWND tt_WindowFromPoint(POINT p) { return window_from_point_impl(p, true, true); }
/* the deepest visible, enabled descendant of w (or w) whose client area holds pt (screen coordinates) */
static inline __attribute__((always_inline)) tt_window *deepest_child_or(tt_window *w, POINT pt, bool *disabled)
{
    tt_window *cur = w;
    if (!__atomic_load_n(&cur->first_child, __ATOMIC_ACQUIRE)) return cur;
    LONG ox, oy; client_origin(cur, &ox, &oy);
    tt_window *seen_sbo[64];
    size_t seen_n = 0;
    std::vector<tt_window *> seen_ov;
    auto visit = [&](tt_window *x) -> bool {
        for (size_t i = 0; i < seen_n; i++) if (seen_sbo[i] == x) return false;
        for (tt_window *s : seen_ov) if (s == x) return false;
        if (seen_n < 64) { seen_sbo[seen_n++] = x; return true; }
        if (!tt::try_vec_grow(seen_ov, seen_ov.size() + 1u)) return false;
        seen_ov.push_back(x);
        return true;
    };
    pthread_mutex_lock(&win_lock);
    while (visit(cur)) {
        if (__atomic_load_n(&cur->destroyed, __ATOMIC_ACQUIRE) || !cur->first_child) break;
        POINT cp = { pt.x - ox, pt.y - oy };
        if (cp.x < 0 || cp.y < 0 || cp.x >= cur->client.right - cur->client.left || cp.y >= cur->client.bottom - cur->client.top) break;
        tt_window *next = nullptr;
        for (tt_window *c = cur->first_child; c; c = c->next_sib) {
            if (!__atomic_load_n(&c->destroyed, __ATOMIC_ACQUIRE) && c->parent == cur->hwnd && c->visible && on_window(c, cp)) {
                next = c;
                break;
            }
        }
        if (!next || !next->enabled) { *disabled = next != NULL; break; }
        cur = next;
        ox += cur->rect.left + cur->client.left;
        oy += cur->rect.top + cur->client.top;
    }
    pthread_mutex_unlock(&win_lock);
    return cur;
}
tt_window *tt_user32::deepest_child(tt_window *w, POINT pt) { bool disabled; return deepest_child_or(w, pt, &disabled); }
/* Who gets the wheel: the window under the pointer, in w (NULL: none of ours is there). Bug: always the focus window, so that no list
 * scrolled beside it. *under: hit_test_input finishes it. While the mouse is captured or over a disabled window: the focus window (not
 * recorded, probe-wheel-routing.c) */
tt_window *tt_user32::wheel_target(tt_window *w, POINT pt, tt_window *focus, bool *under)
{
    bool disabled = false;
    tt_window *t = w && w->enabled && !tt_window_get(capture_hwnd) ? deepest_child_or(w, pt, &disabled) : NULL;
    *under = t && !disabled;
    return *under ? t : focus;
}
/* the window under a surface point of top that takes dropped files: the deepest window there, or
 * the nearest ancestor with WS_EX_ACCEPTFILES (DragAcceptFiles) */
HWND tt_user_drop_target(tt_window *top, double sx, double sy)
{
    if (!top) return NULL;
    RECT sr; tt_window_surface_rect(top, &sr);
    POINT pt = { sr.left + (LONG)sx, sr.top + (LONG)sy };
    for (tt_window *w = deepest_child(top, pt); w; w = (tt_is_child(w)) ? tt_window_get(w->parent) : NULL)
        if (w->exstyle & 0x10 /* WS_EX_ACCEPTFILES */) return w->hwnd;
    return NULL;
}
/* the deepest window at a surface point of top (OLE drop targets) */
HWND tt_user_window_at(tt_window *top, double sx, double sy, POINT *screen)
{
    if (!top) return NULL;
    RECT sr; tt_window_surface_rect(top, &sr);
    POINT pt = { sr.left + (LONG)sx, sr.top + (LONG)sy };
    if (screen) *screen = pt;
    tt_window *w = deepest_child(top, pt);
    return w ? w->hwnd : top->hwnd;
}
/* ------------------------------------------------------------------ children embedded across processes (xembed.cpp, xwindow.cpp) */
/* the window under which w sits in another process's window: its topmost local ancestor whose parent is
 * another process's (w itself possibly), NULL when w is not embedded */
HWND tt_user32::embed_root(tt_window *w)
{
    for (int d = 0; w && d < 64; d++) {
        if (!tt_is_child(w) || !w->parent) return NULL;
        tt_window *p = tt_window_get(w->parent);
        if (!p) return w->parent != HWND_MESSAGE && tt_xembed_host(w->hwnd) ? w->hwnd : NULL;
        w = p;
    }
    return NULL;
}
/* the child's side: its place relative to the parent's client area and its visibility go to the
 * parent's process (a parent of our own or none: the channel closes) */
void tt_user32::embed_sync(tt_window *w)
{
    if (!w) return;
    bool foreign_parent = tt_is_child(w) && w->parent && w->parent != HWND_MESSAGE && !w->destroyed && !tt_window_get(w->parent) && tt_xwin_owner(w->parent, NULL);
    if (!foreign_parent && !tt_xembed_host(w->hwnd)) return;
    bool accepts_input = w->enabled && !(w->style & WS_DISABLED) && !(w->exstyle & 0x20 /* WS_EX_TRANSPARENT */);
    tt_xembed_update(w->hwnd, foreign_parent ? w->parent : NULL, w->rect, w->visible && !w->no_redraw, accepts_input);
}
HWND tt_user_embed_root(HWND h)
{
    tt::SysvScopedLock l(win_lock);
    tt_window *w = tt_window_get(h);
    return w && !w->destroyed ? embed_root(w) : NULL;
}
/* E's process (topic 107): where h's client area is inside root (our embedded window), for the process
 * that composes root and children of other processes under h */
bool tt_user_sub_geometry(HWND h, HWND root, RECT *client, RECT *clip, bool *visible)
{
    tt::SysvScopedLock l(win_lock);
    tt_window *w = tt_window_get(h), *r = tt_window_get(root);
    if (!w || !r || w->destroyed || r->destroyed || embed_root(w) != root) return false;
    LONG rx, ry; client_origin(r, &rx, &ry);
    rx -= r->client.left; ry -= r->client.top;   /* root's window origin */
    LONG cx, cy; client_origin(w, &cx, &cy);
    *client = { cx - rx, cy - ry, cx - rx + (LONG)client_w(w), cy - ry + (LONG)client_h(w) };
    *clip = *client;
    *visible = true;
    for (tt_window *a = w; a; a = a == r ? NULL : tt_window_get(a->parent)) {
        if (a != r && (!a->visible || a->no_redraw)) *visible = false;
        LONG ax, ay; client_origin(a, &ax, &ay);
        ax -= rx; ay -= ry;
        clip->left = std::max(clip->left, ax); clip->top = std::max(clip->top, ay);
        clip->right = std::min(clip->right, ax + (LONG)client_w(a)); clip->bottom = std::min(clip->bottom, ay + (LONG)client_h(a));
    }
    if (clip->right < clip->left) clip->right = clip->left;
    if (clip->bottom < clip->top) clip->bottom = clip->top;
    return true;
}
/* A window that becomes a child of another process's window (SetParent or a WS_CHILD style across
 * processes: Chromium makes its browser window a top-level one and re-parents it into the WebView2 host)
 * has no surface of its own any more: it is composed by the parent's process (embed_sync). Bug: it kept
 * its xdg_toplevel; ShowWindow mapped it as a window of its own (a black rectangle over the host) and its
 * GDI frames went there instead of to the host. Made a top-level window again, it gets a surface again.
 * The surface goes as in destroy_window (review 107 M4): its EGL surface first (the pixel format stays), the
 * pointer's window. A Vulkan surface made on it uses the Wayland surface: then it stays, unmapped (the
 * swapchain on it presents to nothing; a swapchain made after the re-parent goes to the host). */
void tt_user32::sync_toplevel(tt_window *w)
{
    if (!w || w->destroyed || w->in_create || w->overlay || w->wl_popup) return;
    bool foreign = !w->message_only && w->parent && w->parent != HWND_MESSAGE && !tt_window_get(w->parent) && tt_xwin_owner(w->parent, NULL);
    bool embedded = tt_is_child(w) && foreign;
    bool drop_wl = w->message_only || (w->parent && !foreign) || embedded;
    if (drop_wl && w->wl) {
        if (tt_vk_window_has_wayland_surface(w->hwnd)) {
            TT_TRACE("window %p: reparented off desktop, its surface (a Vulkan surface's) unmapped\n", w->hwnd);
            tt_wl_show(w->wl, false);
            w->wl_parked = true;   /* and stays unmapped across ShowWindow (review 107 R-L4: the black toplevel came back) */
            return;
        }
        TT_TRACE("window %p: reparented off desktop, its own surface goes\n", w->hwnd);
        struct tt_wl_window *old_wl = __atomic_exchange_n(&w->wl, (struct tt_wl_window *)NULL, __ATOMIC_ACQ_REL);
        { tt_gl_window_destroyed(w->hwnd, true); }
        tt_wlhints_destroyed(w);
        if (old_wl) tt_wl_destroy(old_wl);
        w->wl_parked = false;   /* (a surface made later is shown and hidden again: review 107 R2-L3) */
        w->fullscreen = false; w->fs_pending = false; w->fs_req = 0;
        raw_focus_clear(w->hwnd);
        pthread_mutex_lock(&input_state_lock);
        if (pointer_window == w) pointer_window = NULL;   /* no leave event comes for the surface that went */
        pthread_mutex_unlock(&input_state_lock);
    } else if (!drop_wl && w->wl && w->wl_parked) {   /* a top-level window again: its kept surface maps again */
        w->wl_parked = false;
        if (w->visible) { sync_backend(w); tt_wlhints_before_show(w); tt_wl_show(w->wl, true); }
    } else if (!drop_wl && !w->wl && tt_wl_available()) {
        /* review 107 L1: a top-level window again, also with WS_CHILD left set (SetParent(h, NULL): the desktop's
         * child), or a non-child window under another process's window */
        struct tt_wl_window *new_wl = tt_wl_create_toplevel(w);
        __atomic_store_n(&w->wl, new_wl, __ATOMIC_RELEASE);
        if (new_wl) {
            tt_layered_compose(w);
            if (w->visible) {
                sync_backend(w);
                if (!w->destroyed && w->wl == new_wl && w->visible && !w->wl_parked) {
                    if (w->maximized && !w->fullscreen && !w->minimized) tt_wl_set_maximized(new_wl, true);
                    if (w->minimized) tt_wl_set_minimized(new_wl);
                    tt_wlhints_before_show(w);
                    tt_wl_show(new_wl, true);
                }
            } else {
                if (w->maximized && !w->minimized && !rect_covers_monitor(w, &w->rect)) tt_wl_set_maximized(new_wl, true);
                if (w->minimized) tt_wl_set_minimized(new_wl);
            }
        }
    }
}
/* the parent's side (any thread): where the embedded child goes on the toplevel's surface */
bool tt_user_embed_geometry(HWND parent, RECT rel, bool visible, HWND *top, RECT *pos, RECT *vis, POINT *origin, bool *input, bool *shown)
{
    tt::SysvScopedLock l(win_lock);
    tt_window *p = tt_window_get(parent);
    if (!p || p->destroyed) return false;
    *shown = shown_on_screen(p);
    /* input over it only while P and its ancestors are enabled (review 104b L6: the child stayed clickable
     * under our modal dialog) */
    *input = true;
    for (tt_window *a = p; a; a = tt_is_child(a) ? tt_window_get(a->parent) : NULL) if (!a->enabled) { *input = false; break; }
    LONG cx, cy; client_origin(p, &cx, &cy);
    *origin = { cx, cy };
    tt_window *t = p;
    for (int d = 0; d < 64 && tt_is_child(t) && tt_window_get(t->parent); d++) t = tt_window_get(t->parent);
    *top = t->hwnd;
    RECT sr; tt_window_surface_rect(t, &sr);
    RECT win = { cx + rel.left, cy + rel.top, cx + rel.right, cy + rel.bottom };
    RECT clip = { std::max(sr.left, win.left), std::max(sr.top, win.top), std::min(sr.right, win.right), std::min(sr.bottom, win.bottom) };
    /* inside the client area of the parent and of every ancestor up to the toplevel, as a local child is */
    for (tt_window *a = p; a; a = tt_is_child(a) ? tt_window_get(a->parent) : NULL) {
        LONG ax, ay; client_origin(a, &ax, &ay);
        clip.left = std::max(clip.left, ax); clip.top = std::max(clip.top, ay);
        clip.right = std::min(clip.right, ax + (LONG)client_w(a)); clip.bottom = std::min(clip.bottom, ay + (LONG)client_h(a));
        if (!tt_is_child(a)) break;
    }
    *pos = { win.left - sr.left, win.top - sr.top, win.right - sr.left, win.bottom - sr.top };
    if (!visible || !*shown || clip.right <= clip.left || clip.bottom <= clip.top) *vis = {};
    else *vis = { clip.left - win.left, clip.top - win.top, clip.right - win.left, clip.bottom - win.top };
    return true;
}
/* the child's side, on the embed channel's native thread: input the parent's process routed to E */
void tt_user_xembed_input(HWND eh, const tt_xp_msg *m)
{
    tt_window *e = tt_window_get(eh);
    if (!e || e->destroyed) return;
    note_input();
    if (m->op == XE_LEAVE) { track_pointer_left(); return; }
    if (m->op == XE_KEY) {
        UINT msg = m->id;
        if (msg < 0x0100 || msg > 0x0109) return;   /* key messages only */
        WPARAM wp = (WPARAM)m->modifier; LPARAM lp = (LPARAM)(int64_t)m->point;
        tt_window *f = tt_window_get(focus_hwnd);
        if (!f || embed_root(f) != eh) f = e;   /* the focus under E, else E */
        uint8_t vk = (uint8_t)wp;
        if (msg == WM_KEYDOWN || msg == WM_SYSKEYDOWN) set_key_state(vk, true);
        else if (msg == WM_KEYUP || msg == WM_SYSKEYUP) set_key_state(vk, false);
        queue_input(f->thread, f->hwnd, msg, wp, lp, false, m->stamp);
        return;
    }
    UINT msg = m->id;
    if (msg < WM_MOUSEMOVE || msg > 0x020E) return;
    WPARAM wp = (WPARAM)m->flags;
    static const struct { WPARAM mk; uint8_t vk; } bt[] = { { 1, 1 }, { 2, 2 }, { 0x10, 4 }, { 0x20, 5 }, { 0x40, 6 } };
    for (auto &b : bt) {
        if (wp & b.mk) { if (!(__atomic_fetch_or(&key_state[b.vk], 0x80, __ATOMIC_RELAXED) & 0x80)) __atomic_store_n(&key_pressed_async[b.vk], 1, __ATOMIC_RELAXED); }
        else __atomic_and_fetch(&key_state[b.vk], (uint8_t)~0x80, __ATOMIC_RELAXED);
        __atomic_add_fetch(&key_async_seq[b.vk], 1, __ATOMIC_RELEASE);
    }
    bool wheel = msg == WM_MOUSEWHEEL || msg == WM_MOUSEHWHEEL;
    LONG ox, oy; client_origin(e, &ox, &oy);
    ox -= e->client.left; oy -= e->client.top;   /* E's window origin on the screen */
    POINT pt = wheel ? POINT{ (int32_t)m->offset, (int32_t)m->stride } : POINT{ ox + (int32_t)m->offset, oy + (int32_t)m->stride };
    pthread_mutex_lock(&input_state_lock);
    cursor_pos_store(pt.x, pt.y); vcur_x = pt.x; vcur_y = pt.y;
    pthread_mutex_unlock(&input_state_lock);
    if (wheel) {
        bool under;
        tt_window *f = tt_window_get(focus_hwnd), *t = wheel_target(e, pt, embed_root(f) == eh ? f : NULL, &under);
        if (!t) t = deepest_child(e, pt);
        queue_input(t->thread, t->hwnd, msg, wp, (LPARAM)(((pt.y & 0xFFFF) << 16) | (pt.x & 0xFFFF)), under);
        return;
    }
    tt_window *t = tt_window_get(capture_hwnd);
    if (!t) {
        /* Multiple local siblings can be embedded under the same foreign parent: deliver to the
         * topmost visible sibling covering pt so hit_test_input can walk HTTRANSPARENT siblings (win.c:10785). */
        tt_window *top_sib = e;
        if (e->parent && !tt_window_get(e->parent)) {
            LONG pox = ox - e->rect.left, poy = oy - e->rect.top;
            POINT pcp = { pt.x - pox, pt.y - poy };
            if (tt_window *best = topmost_child(e->parent, [&](tt_window *c) { return c->visible && on_window(c, pcp); }); best && best->enabled)
                top_sib = best;
        }
        t = deepest_child(top_sib, pt);
    }
    LONG cx, cy; client_origin(t, &cx, &cy);
    queue_input(t->thread, t->hwnd, msg, wp, (LPARAM)((((pt.y - cy) & 0xFFFF) << 16) | ((pt.x - cx) & 0xFFFF)), true);
    if (msg == WM_MOUSEMOVE) track_motion();
}
/* E's process: the parent is on screen again, so E and what is under it paint, as the children of its own process do */
void tt_user_xembed_parent_shown(HWND eh)
{
    tt_window *e = tt_window_get(eh);
    if (e && !e->destroyed && e->visible && !tt_window_is_unredirected_layered(e)) redraw_tree(e);
}
/* the parent's process took the keyboard focus back: the focus under E goes (on its thread) */
struct xembed_kill { HWND o, f; };   /* o loses the focus to f */
static void xembed_killfocus_run(void *arg)
{
    xembed_kill k = *(xembed_kill *)arg;
    delete (xembed_kill *)arg;
    if (embed_root(tt_window_get(focus_hwnd)) == k.o) drop_focus(k.f);
}
void tt_user_xembed_killfocus(HWND eh, HWND to)
{
    tt_window *f = tt_window_get(focus_hwnd);
    if (!f || embed_root(f) != eh) return;
    xembed_kill *k = new (std::nothrow) xembed_kill{ eh, to };
    if (!k) return;
    if (!tt_post_thread_call(f->thread, xembed_killfocus_run, k)) delete k;
}
/* the parent's side: a window under an embedded child took the focus (GetFocus returns it, as with the
 * input queues Windows attaches for parent and child threads), or gave it up. Taken only while the
 * parent's toplevel is the active window and the parent and its ancestors are visible and enabled
 * (review 104b M1). The focus window changes at once (keys typed now go to the child, H2); the window of
 * ours that had it gets WM_KILLFOCUS on its thread. */
static void xembed_kill_run(void *arg)
{
    xembed_kill *k = (xembed_kill *)arg;
    if (tt_window_get(k->o)) send_notify(k->o, WM_KILLFOCUS, (WPARAM)k->f, 0);
    delete k;
}
int tt_user_xembed_focus_changed(HWND parent, HWND focus)
{
    if (!focus) {
        HWND o = focus_hwnd;
        if (o && !tt_window_get(o)) __atomic_compare_exchange_n(&focus_hwnd, &o, (HWND)NULL, false, __ATOMIC_RELAXED, __ATOMIC_RELAXED);
        return 1;
    }
    tt_window *top = NULL;
    {
        tt::SysvScopedLock l(win_lock);
        tt_window *p = tt_window_get(parent);
        for (int d = 0; p && d < 64; d++) {
            if (p->destroyed || !p->visible || !p->enabled) return 0;
            if (!tt_is_child(p)) { top = p; break; }
            p = tt_window_get(p->parent);
        }
    }
    if (!top) return 0;
    if (top->hwnd != active_hwnd) return -1;
    HWND o = focus_hwnd;
    if (o == focus) return 1;
    focus_hwnd = focus;
    tt_window *ow = tt_window_get(o);
    if (ow) {
        if (xembed_kill *k = new (std::nothrow) xembed_kill{ o, focus }) {
            if (!tt_post_thread_call(ow->thread, xembed_kill_run, k)) delete k;
        }
    }
    return 1;
}
/* the child's side: XE_FOCUSIN, the parent's toplevel was activated again: the window under E that had
 * the focus gets it back (on its thread; still under E, visible and enabled) */
struct xembed_in { HWND e, f; };
static void xembed_focusin_run(void *arg)
{
    xembed_in *a = (xembed_in *)arg;
    tt_window *f = tt_window_get(a->f);
    if (f && !f->destroyed && f->visible && f->enabled && embed_root(f) == a->e) tt_SetFocus(a->f);
    delete a;
}
void tt_user_xembed_focusin(HWND eh, HWND fh)
{
    tt_window *f = tt_window_get(fh);
    if (!f || embed_root(f) != eh) return;
    xembed_in *a = new (std::nothrow) xembed_in{ eh, fh };
    if (!a) return;
    if (!tt_post_thread_call(f->thread, xembed_focusin_run, a)) delete a;
}
static void retarget(MSG *m, tt_window *w)
{
    LONG ox, oy; client_origin(w, &ox, &oy);
    m->hwnd = w->hwnd;
    m->lParam = (LPARAM)((((m->pt.y - oy) & 0xFFFF) << 16) | ((m->pt.x - ox) & 0xFFFF));
}
/* WM_PARENTNOTIFY for a button press: up the WS_CHILD chain (also through other processes) until WS_EX_NOPARENTNOTIFY,
 * the point in each parent's client coordinates */
static void send_parent_notify(tt_window *w, UINT event, POINT spt)
{
    HWND seen_sbo[64];
    size_t seen_n = 0;
    std::vector<HWND> *seen_ov = nullptr;
    tt::UnwindUndo seen_undo(nullptr, [](void *p) { delete static_cast<std::vector<HWND> *>(p); });
    auto visit = [&](HWND x) -> bool {
        for (size_t i = 0; i < seen_n; i++) if (seen_sbo[i] == x) return false;
        if (seen_ov) for (HWND s : *seen_ov) if (s == x) return false;
        if (seen_n < 64) { seen_sbo[seen_n++] = x; return true; }
        if (!seen_ov) {
            seen_ov = new (std::nothrow) std::vector<HWND>();
            if (!seen_ov) return false;
            seen_undo.held(seen_ov);
        }
        if (!tt::try_vec_grow(*seen_ov, seen_ov->size() + 1u)) return false;
        seen_ov->push_back(x);
        return true;
    };
    while (w && visit(w->hwnd)) {
        if (!(tt_is_child(w)) || (w->exstyle & 0x4 /* WS_EX_NOPARENTNOTIFY */)) break;
        auto tell = [&](HWND p, LONG ox, LONG oy) { send_notify(p, 0x0210 /* WM_PARENTNOTIFY */, (WPARAM)event, (LPARAM)((((spt.y - oy) & 0xFFFF) << 16) | ((spt.x - ox) & 0xFFFF))); };
        tt_window *p = tt_window_get(w->parent);
        if (!p) {
            tt_xwin_info xi;
            for (HWND h = w->parent; h && visit(h) && foreign(h, &xi); h = (HWND)(uintptr_t)xi.parent) {
                tell(h, xi.client.left, xi.client.top);
                if (!(xi.style & WS_CHILD) || (xi.exstyle & 0x4)) break;
            }
            break;
        }
        LONG ox, oy; client_origin(p, &ox, &oy);
        tell(p->hwnd, ox, oy);
        w = p;
    }
    seen_undo.end();
    delete seen_ov;
}
/* MA_ACTIVATE on a click into an inactive toplevel: it becomes the active window (WM_NCACTIVATE,
 * WM_ACTIVATE with WA_CLICKACTIVE); the compositor's focus event that follows finds it active */
static bool mouse_activate(tt_window *top)   /* false: a WH_CBT hook refused it */
{
    if (!top || !tt_can_activate_window(top)) return true;
    HWND th = top->hwnd;
    if (__atomic_load_n(&active_hwnd, __ATOMIC_ACQUIRE) == th) return true;
    if (hooked(WH_CBT_) && (cbt_refuses_activation(th, true) || top->destroyed)) return false;
    tt_wl_note_activated(top->wl, true);
    activate_change(top, true);
    if (tt_window *t2 = tt_window_get(th); t2 && !t2->destroyed && t2->wl) tt_wl_activate(t2->wl);
    return true;
}
/* the last button press of this thread, for double clicks */
static __thread struct { UINT msg; HWND hwnd; DWORD time; POINT pt; WPARAM x; } last_click;
/* Mouse input is hit-tested on the receiving thread, as Windows does: WM_NCHITTEST picks client or
 * non-client messages (WM_NCLBUTTONDOWN with the hit code and screen coordinates), HTTRANSPARENT
 * passes the input to the parent. When the message is removed (and the mouse is not captured) a
 * press becomes a double click for CS_DBLCLKS windows and non-client areas, sends WM_PARENTNOTIFY
 * and WM_MOUSEACTIVATE (MA_* decides about activation and whether the click is eaten), and every
 * message is preceded by WM_SETCURSOR(hwnd, MAKELONG(hit, message)). HTNOWHERE and HTERROR only get
 * WM_SETCURSOR. False: the input is dropped.
 * wheel: it only passes the windows that answer HTTRANSPARENT (a group box over a list) and stays the same message, with its
 * screen coordinates, wherever it is on the window. */
template <bool wheel> static bool hit_test_mouse(MSG *m, bool remove, uint16_t input_src, LPARAM extra, const MSG *orig, bool *queued)
{
    UINT msg = m->message;
    tt_window *w = tt_window_get(m->hwnd);
    if (!w) return false;
    auto mouse_hook_eats_src = [&](MSG *mm, LRESULT htr) -> bool {
        input_src_scope sg(input_src);
        return mouse_hook_eats(mm, htr, remove, extra, orig, queued);
    };
    bool press = msg == WM_LBUTTONDOWN || msg == WM_RBUTTONDOWN || msg == WM_MBUTTONDOWN || msg == WM_XBUTTONDOWN;
    if (tt_window *c = wheel ? NULL : tt_window_get(__atomic_load_n(&capture_hwnd, __ATOMIC_ACQUIRE))) {   /* captured since it was queued */
        if (remove) track_motion();
        retarget(m, c);
        if (press) {
            bool update = remove;
            if (c->cls->style & 0x8 /* CS_DBLCLKS */) {
                UINT dt = tt_GetDoubleClickTime();
                int cx = tt_GetSystemMetrics(36 /* SM_CXDOUBLECLK */) / 2, cy = tt_GetSystemMetrics(37 /* SM_CYDOUBLECLK */) / 2;
                if (last_click.msg == msg && last_click.hwnd == c->hwnd && m->time - last_click.time < dt && abs(m->pt.x - last_click.pt.x) < cx
                    && abs(m->pt.y - last_click.pt.y) < cy && (msg != WM_XBUTTONDOWN || (last_click.x >> 16) == (m->wParam >> 16))) {
                    m->message = msg + 2;   /* WM_xBUTTONDBLCLK */
                    if (update) { last_click.msg = 0; update = false; }
                }
            }
            if (update) { last_click.msg = msg; last_click.hwnd = c->hwnd; last_click.time = m->time; last_click.pt = m->pt; last_click.x = m->wParam; }
        }
        return !(hooked(WH_MOUSE_) && mouse_hook_eats_src(m, 1 /* HTCLIENT */));
    }
    /* Re-resolve target window against current visibility/Z-order when retrieved (Windows: hiding or
     * showing a window before PeekMessage redirects or drops queued hardware mouse input). Never bounce
     * a still-visible window's mouse input back to a different thread's covering HTTRANSPARENT window. */
    if (!wheel && !embed_root(w)) {
        bool w_gone = !w->visible || w->minimized || !shown_on_screen(w) || tt_window_is_click_through(w);
        HWND cur_at = window_from_point_geom(m->pt);
        if (!cur_at) return false;
        if (cur_at != w->hwnd) {
            tt_window *tw = tt_window_get(cur_at);
            if (!tw || tw->destroyed) { if (w_gone) return false; }
            else if (tw->thread == w->thread) {
                w = tw;
                retarget(m, w);
            } else if (w_gone) {
                if (tw->thread) {
                    retarget(m, tw);
                    queue_input(tw->thread, tw->hwnd, msg, m->wParam, m->lParam, true, 0, input_src);
                }
                return false;
            }
        }
    }
    LPARAM spt = (LPARAM)(((m->pt.y & 0xFFFF) << 16) | (m->pt.x & 0xFFFF));
    LRESULT ht = 0;
    struct HitSeen {
        HWND fast[16];
        int nfast = 0;
        std::unordered_set<HWND> *ov = nullptr;
        tt::UnwindUndo u;
        static void drop(void *p) { delete static_cast<std::unordered_set<HWND> *>(p); }
        [[gnu::always_inline]] HitSeen() : u(nullptr, drop) {}
        [[gnu::always_inline]] ~HitSeen() { u.end(); delete ov; }
        bool visit(HWND h) {
            if (!ov) {
                for (int i = 0; i < nfast; i++) if (fast[i] == h) return false;
                if (nfast < 16) { fast[nfast++] = h; return true; }
                ov = new (std::nothrow) std::unordered_set<HWND>();
                if (!ov) return false;
                u.held(ov);
                for (int i = 0; i < nfast; i++) {
                    if (!tt::try_hash_insert_probe(*ov)) return false;
                    ov->insert(fast[i]);
                }
            }
            if (ov->count(h) || !tt::try_hash_insert_probe(*ov)) return false;
            ov->insert(h);
            return true;
        }
    } hit_seen;
    for (;;) {
        if (!hit_seen.visit(w->hwnd)) { if (wheel) break; return false; }
        ht = send_message(w->hwnd, WM_NCHITTEST, 0, spt);
        if (ht == -1 /* HTTRANSPARENT */) {
            if (tt_is_child(w)) {
                /* Check lower visible siblings under the same parent before falling back to parent (win.c:10785). */
                LONG pox = 0, poy = 0;
                bool have_po = false, sib_disabled = false;
                tt_window *p = tt_window_get(w->parent);
                if (p) { client_origin(p, &pox, &poy); have_po = true; }
                else if (w->parent) {
                    LONG wox, woy; client_origin(w, &wox, &woy);
                    pox = wox - w->client.left - w->rect.left;
                    poy = woy - w->client.top - w->rect.top;
                    have_po = true;
                }
                if (have_po && w->parent) {
                    POINT pcp = { m->pt.x - pox, m->pt.y - poy };
                    tt_window *sib = topmost_child(w->parent, [&](tt_window *c) {
                        return c != w && c->visible && z_above(w, c) && on_window(c, pcp);
                    });
                    sib_disabled = sib && !sib->enabled;
                    if (sib && sib->enabled) {
                        tt_window *tgt = deepest_child(sib, m->pt);
                        if (tgt->thread && w->thread && tgt->thread != w->thread) {
                            retarget(m, tgt);
                            queue_input(tgt->thread, tgt->hwnd, m->message, m->wParam, m->lParam, true, 0, input_src);
                            return false;
                        }
                        w = tgt;
                        retarget(m, w);
                        continue;
                    }
                }
                if (wheel && sib_disabled) break;
                if (!p) { if (wheel) break; return false; }
                if (wheel && p->thread != w->thread) {   /* bug: this thread retrieved it for the parent, and DispatchMessage dropped it */
                    queue_input(p->thread, p->hwnd, msg, m->wParam, spt, true, 0, input_src);
                    return false;
                }
                w = p;
                continue;
            }
            /* Top-level HTTRANSPARENT passes through to a visible window behind it on the same or attached input queue. */
            tt_window *next = topmost_child(NULL, [&](tt_window *c) {
                if (c == w || !c->visible || c->minimized || !z_above(w, c) || !on_window(c, m->pt)) return false;
                if (tt_window_is_click_through(c)) return false;
                return c->thread && w->thread && same_input_queue((DWORD)w->thread->tid, (DWORD)c->thread->tid);
            });
            if (wheel && (!next || !next->enabled)) break;
            if (!next) return false;
            tt_window *tgt = deepest_child(next, m->pt);
            if (tgt->thread && tgt->thread != w->thread) {
                retarget(m, tgt);
                queue_input(tgt->thread, tgt->hwnd, m->message, m->wParam, m->lParam, true, 0, input_src);
                return false;
            }
            w = tgt;
            retarget(m, w);
            continue;
        }
        break;
    }
    if (wheel) {
        if (ht == -1) {   /* nobody under the pointer takes it: the focus window, in an embedded child of another process the one below that */
            tt_window *f = tt_window_get(__atomic_load_n(&focus_hwnd, __ATOMIC_ACQUIRE));
            HWND er = embed_root(w);
            if (f && (!er || embed_root(f) == er)) w = f;
            if (w->thread != tt_ensure_thread()) {
                queue_input(w->thread, w->hwnd, msg, m->wParam, spt, false, 0, input_src);
                return false;
            }
            ht = 1;
        }
        m->hwnd = w->hwnd; m->lParam = spt;
        return !(hooked(WH_MOUSE_) && mouse_hook_eats_src(m, ht));
    }
    if (ht == -2 /* HTERROR */ || ht == 0 /* HTNOWHERE */) {
        m->hwnd = w->hwnd;
        if (hooked(WH_MOUSE_) && mouse_hook_eats_src(m, ht)) return false;
        send_message(w->hwnd, WM_SETCURSOR, (WPARAM)w->hwnd, (LPARAM)(((DWORD)msg << 16) | (WORD)ht));
        return false;
    }
    UINT out = msg;   /* the message delivered: double clicks, then the client or non-client form */
    if (press) {
        bool update = remove;
        if ((w->cls->style & 0x8 /* CS_DBLCLKS */) || ht != 1) {
            UINT dt = tt_GetDoubleClickTime();
            int cx = tt_GetSystemMetrics(36 /* SM_CXDOUBLECLK */) / 2, cy = tt_GetSystemMetrics(37 /* SM_CYDOUBLECLK */) / 2;
            if (last_click.msg == msg && last_click.hwnd == w->hwnd && m->time - last_click.time < dt && abs(m->pt.x - last_click.pt.x) < cx
                && abs(m->pt.y - last_click.pt.y) < cy && (msg != WM_XBUTTONDOWN || (last_click.x >> 16) == (m->wParam >> 16))) {
                out = msg + 2;   /* WM_xBUTTONDBLCLK */
                if (update) { last_click.msg = 0; update = false; }
            }
        }
        if (update) { last_click.msg = msg; last_click.hwnd = w->hwnd; last_click.time = m->time; last_click.pt = m->pt; last_click.x = m->wParam; }
    }
    if (ht == 1 /* HTCLIENT */) { retarget(m, w); m->message = out; }
    else {
        m->hwnd = w->hwnd;
        m->message = out - WM_MOUSEMOVE + 0x00A0;   /* WM_NCMOUSEMOVE ... WM_NCXBUTTONDBLCLK */
        m->wParam = (WPARAM)(UINT)ht | (msg >= WM_XBUTTONDOWN ? (m->wParam & 0xFFFF0000) : 0);
        m->lParam = spt;
    }
    if (hooked(WH_MOUSE_) && mouse_hook_eats_src(m, ht)) return false;
    if (!remove) {
        /* Win11: once PeekMessage(PM_NOREMOVE) exposes WM_MOUSEMOVE, mark it peeked so RIDEV_NOLEGACY
         * won't drop it while subsequent mouse moves still coalesce into it (msg.c:14724, input.c:6750). */
        if (msg == WM_MOUSEMOVE) {
            struct tt_msgq *q = my_queue();
            if (q && q != &dead_queue) {
                msgq_lock(q);
                if (q->coalesce_mm_idx >= 0 &&
                    q->e[q->coalesce_mm_idx].msg.message == WM_MOUSEMOVE) {
                    q->coalesce_mm_peeked = true;
                    __atomic_or_fetch(&q->changed, (uint32_t)QS_MOUSEMOVE_, __ATOMIC_RELEASE);
                }
                msgq_unlock(q);
            }
        }
        return true;
    }
    bool eat = false;
    if (press) {
        send_parent_notify(w, msg | (msg == WM_XBUTTONDOWN ? (UINT)(m->wParam & 0xFFFF0000) : 0), m->pt);
        if (!(w = tt_window_get(w->hwnd))) return false;
        HWND wh = w->hwnd;
        tt_window *top = w;
        for (int d = 0; d < 64 && tt_is_child(top) && tt_window_get(top->parent); d++) top = tt_window_get(top->parent);
        HWND top_h = top->hwnd;
        if (wh != __atomic_load_n(&active_hwnd, __ATOMIC_ACQUIRE) && (top->style & (WS_POPUP | WS_CHILD)) != WS_CHILD) {
            LRESULT ma = 0;
            if (w->thread == tt_ensure_thread()) ma = send_message(wh, 0x0021 /* WM_MOUSEACTIVATE */, (WPARAM)top_h, (LPARAM)(((DWORD)msg << 16) | (WORD)ht));
            else send_message_ex(wh, 0x0021 /* WM_MOUSEACTIVATE */, (WPARAM)top_h, (LPARAM)(((DWORD)msg << 16) | (WORD)ht), 2, 0x0002 /* SMTO_ABORTIFHUNG */, 500, &ma);
            top = tt_window_get(top_h);
            switch (ma) {
            case 4: eat = true; break;                      /* MA_NOACTIVATEANDEAT */
            case 3: break;                                  /* MA_NOACTIVATE */
            case 2: eat = true; mouse_activate(top); break; /* MA_ACTIVATEANDEAT */
            default: eat = !mouse_activate(top); break;     /* MA_ACTIVATE, 0 */
            }
        }
        if (!(w = tt_window_get(wh))) return false;
    }
    if (!tt_window_get(w->hwnd)) return false;
    /* the raw message, even for non-client input */
    send_message(w->hwnd, WM_SETCURSOR, (WPARAM)w->hwnd, (LPARAM)(((DWORD)msg << 16) | (WORD)ht));
    return !eat;
}
bool tt_user32::hit_test_input(MSG *m, bool remove, uint16_t input_src, LPARAM extra, const MSG *orig, bool *queued)
{
    UINT msg = m->message;
    if (msg < WM_MOUSEMOVE || msg > 0x020D || msg == WM_MOUSEWHEEL)
        return (msg != WM_MOUSEWHEEL && msg != WM_MOUSEHWHEEL) || hit_test_mouse<true>(m, remove, input_src, extra, orig, queued);
    return hit_test_mouse<false>(m, remove, input_src, extra, orig, queued);
}
static WINAPI HWND tt_ChildWindowFromPoint(HWND h, POINT p) { return child_from_point(h, p, 0, false); }
static WINAPI HWND tt_ChildWindowFromPointEx(HWND h, POINT p, UINT f) { return child_from_point(h, p, f, false); }
static WINAPI HWND tt_RealChildWindowFromPoint(HWND h, POINT p) { return child_from_point(h, p, 1, true); }
/* the rectangle functions answer a NULL rectangle with FALSE (an empty one for IsRectEmpty), as on Windows (bug: they faulted) */
static WINAPI TT_NOSP BOOL tt_OffsetRect(RECT *r, int dx, int dy) { if (!r) return FALSE; r->left += dx; r->right += dx; r->top += dy; r->bottom += dy; return TRUE; }
static WINAPI BOOL tt_SetRect(RECT *r, int a, int b, int c, int d) { if (!r) return FALSE; *r = (RECT){ a, b, c, d }; return TRUE; }
static WINAPI BOOL tt_SetRectEmpty(RECT *r) { if (!r) return FALSE; memset(r, 0, sizeof *r); return TRUE; }
static WINAPI BOOL tt_IsRectEmpty(const RECT *r) { return !r || r->left >= r->right || r->top >= r->bottom; }
static WINAPI BOOL tt_CopyRect(RECT *d, const RECT *s) { if (!d || !s) return FALSE; *d = *s; return TRUE; }
static WINAPI BOOL tt_EqualRect(const RECT *a, const RECT *b) { return a && b && !memcmp(a, b, sizeof *a); }
static WINAPI BOOL tt_PtInRect(const RECT *r, POINT p) { return r && p.x >= r->left && p.x < r->right && p.y >= r->top && p.y < r->bottom; }
static WINAPI BOOL tt_InflateRect(RECT *r, int dx, int dy) { if (!r) return FALSE; r->left -= dx; r->right += dx; r->top -= dy; r->bottom += dy; return TRUE; }
static WINAPI BOOL tt_IntersectRect(RECT *d, const RECT *a, const RECT *b)
{
    if (!d || !a || !b) return FALSE;
    d->left = a->left > b->left ? a->left : b->left; d->top = a->top > b->top ? a->top : b->top;
    d->right = a->right < b->right ? a->right : b->right; d->bottom = a->bottom < b->bottom ? a->bottom : b->bottom;
    if (d->left >= d->right || d->top >= d->bottom) { memset(d, 0, sizeof *d); return FALSE; }
    return TRUE;
}
static WINAPI BOOL tt_UnionRect(RECT *d, const RECT *a, const RECT *b)
{
    if (!d || !a || !b) return FALSE;
    bool ea = tt_IsRectEmpty(a), eb = tt_IsRectEmpty(b);
    if (ea && eb) { memset(d, 0, sizeof *d); return FALSE; }
    if (ea) { if (d != b) *d = *b; return TRUE; }
    if (eb) { if (d != a) *d = *a; return TRUE; }
    d->left = a->left < b->left ? a->left : b->left; d->top = a->top < b->top ? a->top : b->top;
    d->right = a->right > b->right ? a->right : b->right; d->bottom = a->bottom > b->bottom ? a->bottom : b->bottom;
    return TRUE;
}
static WINAPI DWORD tt_CharLowerBuffW(LPWSTR s, DWORD n) { if (!s) return 0; for (DWORD i = 0; i < n; i++) s[i] = tt_downcase16_hot(s[i]); return n; }
static WINAPI DWORD tt_CharUpperBuffW(LPWSTR s, DWORD n) { if (!s) return 0; for (DWORD i = 0; i < n; i++) s[i] = tt_upcase16_hot(s[i]); return n; }
static WINAPI LPWSTR tt_CharNextW(LPCWSTR s) { return (LPWSTR)(s && *s ? s + 1 : s); }
extern WINAPI WORD tt_ctype1_ms(WCHAR c);
static WINAPI BOOL tt_IsCharAlphaW(WCHAR c)
{
    if (__builtin_expect(c < 0x80, 1)) return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
    return (tt_ctype1_ms(c) & 0x100 /* C1_ALPHA */) != 0;
}
static WINAPI BOOL tt_IsCharAlphaNumericW(WCHAR c)
{
    if (__builtin_expect(c < 0x80, 1)) return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9');
    return (tt_ctype1_ms(c) & 0x104 /* C1_ALPHA | C1_DIGIT */) != 0;
}
static WINAPI BOOL tt_IsCharUpperW(WCHAR c)
{
    if (__builtin_expect(c < 0x80, 1)) return c >= 'A' && c <= 'Z';
    return (tt_ctype1_ms(c) & 1 /* C1_UPPER */) != 0;
}
static WINAPI BOOL tt_IsCharLowerW(WCHAR c)
{
    if (__builtin_expect(c < 0x80, 1)) return c >= 'a' && c <= 'z';
    return (tt_ctype1_ms(c) & 2 /* C1_LOWER */) != 0;
}

/* ------------------------------------------------------------------ DeferWindowPos, thread info and small helpers */

namespace tt_user32 {
struct dwp_entry { HWND h, after; int x, y, cx, cy; UINT flags; };
BOOL end_defer_window_pos_batch(dwp_entry *entries, size_t count);
}
using defer_entry = tt_user32::dwp_entry;
struct defer_set {
    DWORD magic;
    std::vector<defer_entry> v;
    std::unordered_map<HWND, size_t> index; /* promoted past 8 entries for O(1) duplicate lookup */
};
#define ERROR_INVALID_DWP_HANDLE 1405
static std::unordered_set<defer_set *> dwp_live;             /* valid HDWPs (win_lock): never dereference a bad one */
static defer_set *dwp_take_locked(HANDLE d)
{
    auto it = dwp_live.find((defer_set *)d);
    if (it == dwp_live.end()) return nullptr;
    defer_set *s = *it;
    dwp_live.erase(it);
    return s;
}
static WINAPI HANDLE tt_BeginDeferWindowPos(int n)
{
    if (n < 0) { tt_set_last_error(ERROR_INVALID_PARAMETER); return NULL; }
    size_t need_bytes = 0;
    if (n > 0 && (!tt::checked_mul((size_t)n, sizeof(defer_entry), &need_bytes) ||
                  need_bytes > UINT32_MAX || !tt::try_alloc_probe(need_bytes))) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return NULL;
    }
    defer_set *s = new (std::nothrow) defer_set();
    if (!s) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    s->magic = 0x50574420;
    size_t init_cap = std::min<size_t>((size_t)n, 4096u);
    if (init_cap && !tt::try_vec_grow(s->v, init_cap)) {
        delete s;
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return NULL;
    }
    bool inserted = false;
    pthread_mutex_lock(&win_lock);
    if (tt::try_hash_insert_probe(dwp_live)) {
        dwp_live.insert(s);
        inserted = true;
    }
    pthread_mutex_unlock(&win_lock);
    if (!inserted) {
        delete s;
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return NULL;
    }
    return (HANDLE)s;
}
static WINAPI HANDLE tt_DeferWindowPos(HANDLE d, HWND h, HWND after, int x, int y, int cx, int cy, UINT flags)
{
    bool found = false, bad_win = false, oom = false;
    pthread_mutex_lock(&win_lock);
    auto dit = dwp_live.find((defer_set *)d);
    if (dit != dwp_live.end()) {
        defer_set *s = *dit;
        found = true;
        if (!tt_window_get(h)) {                                /* Win11 leaves hdwp valid on bad hwnd */
            bad_win = true;
        } else {
            defer_entry *existing = nullptr;
            if (!s->index.empty()) {
                auto it = s->index.find(h);
                if (it != s->index.end()) existing = &s->v[it->second];
            } else {
                for (auto &e : s->v) if (e.h == h) { existing = &e; break; }
            }
            if (existing) {                                     /* the same window again: the new values win */
                if (!(flags & 0x0001 /* SWP_NOSIZE */)) { existing->cx = cx; existing->cy = cy; existing->flags &= ~0x0001u; }
                if (!(flags & 0x0002 /* SWP_NOMOVE */)) { existing->x = x; existing->y = y; existing->flags &= ~0x0002u; }
                if (!(flags & 0x0004 /* SWP_NOZORDER */)) { existing->after = after; existing->flags &= ~0x0004u; }
                existing->flags |= flags & ~0x0007u;
            } else if (!tt::try_vec_grow(s->v, s->v.size() + 1u)) {
                oom = true;
            } else {
                size_t pos = s->v.size();
                s->v.push_back({ h, after, x, y, cx, cy, flags });
                if (!s->index.empty()) {
                    if (tt::try_hash_insert_probe(s->index)) s->index.emplace(h, pos);
                    else s->index.clear();
                } else if (s->v.size() > 8u) {
                    for (size_t i = 0; i < s->v.size(); i++) {
                        if (!tt::try_hash_insert_probe(s->index)) { s->index.clear(); break; }
                        s->index.emplace(s->v[i].h, i);
                    }
                }
            }
        }
    }
    pthread_mutex_unlock(&win_lock);
    if (!found) { tt_set_last_error(ERROR_INVALID_DWP_HANDLE); return NULL; }
    if (bad_win) {
        if (h != tt_GetDesktopWindow()) tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE);
        return NULL;
    }
    if (oom) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    return d;
}
static WINAPI BOOL tt_EndDeferWindowPos(HANDLE d)
{
    std::vector<defer_entry> v;
    pthread_mutex_lock(&win_lock);
    defer_set *s = dwp_take_locked(d);
    if (s) v.swap(s->v);
    pthread_mutex_unlock(&win_lock);
    if (!s) { tt_set_last_error(ERROR_INVALID_DWP_HANDLE); return FALSE; }
    delete s;                                                   /* freed first: a window procedure may defer again */
    BOOL ok = TRUE;
    /* Windows requires all deferred windows in one batch to share the same parent; mixed parents do nothing and return TRUE. */
    if (v.size() > 1) {
        tt_window *first = nullptr;
        for (auto &e : v) {
            tt_window *w = tt_window_get(e.h);
            if (!w) continue;
            if (!first) { first = w; continue; }
            if (w->parent != first->parent || (!w->parent && w->message_only != first->message_only))
                return TRUE;
        }
    }
    if (v.empty()) return TRUE;
    if (v.size() == 1) {
        auto &e = v[0];
        if (tt_window_get(e.h) && !tt_SetWindowPos(e.h, e.after, e.x, e.y, e.cx, e.cy, e.flags)) ok = FALSE;
        return ok;
    }
    return tt_user32::end_defer_window_pos_batch(v.data(), v.size());
}

bool tt_caret_info(HWND *h, RECT *r, bool *visible);   /* stdctrls.cpp */
struct GUITHREADINFO_ { DWORD cbSize, flags; HWND hwndActive, hwndFocus, hwndCapture, hwndMenuOwner, hwndMoveSize, hwndCaret; RECT rcCaret; };
static bool thread_exists(DWORD tid)
{
    if (!tid) return false;
    tt::SysvScopedRdLock rlk(tt_threads_lock);
    bool found = false;
    for (tt_thread *t = tt_threads; t && !found; t = t->next) {
        found = (DWORD)__atomic_load_n(&t->tid, __ATOMIC_ACQUIRE) == tid
                && !__atomic_load_n(&t->finished, __ATOMIC_ACQUIRE)
                && __atomic_load_n(&t->msgq, __ATOMIC_ACQUIRE) != &dead_queue;
    }
    return found;
}
static WINAPI BOOL tt_GetGUIThreadInfo(DWORD tid, GUITHREADINFO_ *gi)
{
    tid = tt_linux_id(tid);
    NTSTATUS pst = 0;
    if (!gi) { tt_set_last_error(tid ? ERROR_INVALID_PARAMETER : ERROR_NOACCESS_); return FALSE; }
    DWORD in_cb = 0;
    if (!tt_peek_copy(&in_cb, gi, sizeof(DWORD))) { tt_set_last_error(tid && !thread_exists(tid) ? ERROR_INVALID_PARAMETER : ERROR_NOACCESS_); return FALSE; }
    if (in_cb != sizeof *gi) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!tt_probe_write_range(gi, sizeof *gi, &pst)) { tt_set_last_error(ERROR_NOACCESS_); return FALSE; }
    HWND act_h = __atomic_load_n(&active_hwnd, __ATOMIC_ACQUIRE);
    tt_window *act = tt_window_get(act_h);
    if (!tid) tid = act && act->thread ? (DWORD)act->thread->tid : 0;   /* 0: the foreground thread */
    if (!tid || !thread_exists(tid)) {
        if (!(__atomic_load_n(&has_custom_desktop, __ATOMIC_ACQUIRE) && !thread_on_input_desktop())) {
            extern HWND tt_wnf_foreground_window(pid_t *out_pid, uint32_t *out_tid);
            extern uint32_t tt_hbroker_window_focus(pid_t pid, uint32_t hwnd);
            pid_t fg_pid = 0;
            uint32_t fg_tid = 0;
            HWND fg = tt_wnf_foreground_window(&fg_pid, &fg_tid);
            if (fg && fg_pid && (!tid || fg_tid == tid)) {
                GUITHREADINFO_ out{};
                out.cbSize = in_cb;
                out.hwndActive = fg;
                out.hwndFocus = (HWND)(uintptr_t)tt_hbroker_window_focus(fg_pid, (uint32_t)(uintptr_t)fg);
                if (!tt_poke_copy((char *)gi + sizeof(DWORD), (const char *)&out + sizeof(DWORD), sizeof out - sizeof(DWORD))) {
                    tt_set_last_error(ERROR_NOACCESS_);
                    return FALSE;
                }
                return TRUE;
            }
        }
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    auto mine = [&](HWND h) -> HWND { tt_window *w = tt_window_get(h); return w && w->thread && same_input_queue(tid, (DWORD)w->thread->tid) ? h : NULL; };
    GUITHREADINFO_ out{};
    out.cbSize = in_cb;
    out.hwndActive = mine(act_h);
    out.hwndFocus = mine(__atomic_load_n(&focus_hwnd, __ATOMIC_ACQUIRE));
    out.hwndCapture = mine(__atomic_load_n(&capture_hwnd, __ATOMIC_ACQUIRE));
    extern DWORD tt_menu_gui_flags(DWORD tid);
    out.flags |= tt_menu_gui_flags(tid);
    HWND ch; RECT cr; bool vis;
    if (tid == (DWORD)tt_current()->tid && tt_caret_info(&ch, &cr, &vis)) {
        out.hwndCaret = ch; out.rcCaret = cr;
        if (vis) out.flags |= 0x1 /* GUI_CARETBLINKING */;
    }
    if (!tt_poke_copy((char *)gi + sizeof(DWORD), (const char *)&out + sizeof(DWORD), sizeof out - sizeof(DWORD))) {
        tt_set_last_error(ERROR_NOACCESS_);
        return FALSE;
    }
    return TRUE;
}
static pthread_mutex_t attach_lock = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_map<DWORD, std::unordered_map<DWORD, uint32_t>> attach_adj;
static uint32_t attach_count;
static size_t attached_queue_bfs_locked(DWORD tid, DWORD *sbo, size_t cap,
                                        std::vector<DWORD> *overflow, DWORD target = 0,
                                        bool *found = nullptr)
{
    if (found) *found = false;
    if (!tid) return 0;
    size_t n = 0;
    std::vector<DWORD> htab;
    bool htab_oom = false;
    auto hput = [](std::vector<DWORD> &t, DWORD x) {
        size_t mask = t.size() - 1;
        size_t idx = (size_t)(x * 2654435761u) & mask;
        while (t[idx] && t[idx] != x) idx = (idx + 1) & mask;
        t[idx] = x;
    };
    auto htab_rehash = [&](size_t need) {
        if (htab_oom) return;
        size_t nc = htab.empty() ? 128u : htab.size();
        while (nc < need * 2u) {
            if (nc > (SIZE_MAX / 2u)) { htab.clear(); htab_oom = true; return; }
            nc *= 2u;
        }
        std::vector<DWORD> next;
        if (!tt::try_vec_grow(next, nc)) { htab.clear(); htab_oom = true; return; }
        next.assign(nc, 0);
        const DWORD *arr = (overflow && !overflow->empty()) ? overflow->data() : sbo;
        for (size_t i = 0; i < n; i++) if (arr[i]) hput(next, arr[i]);
        htab.swap(next);
    };
    auto push = [&](DWORD x) -> bool {
        if (n < cap) {
            sbo[n++] = x;
            return true;
        }
        if (!overflow) return false;
        if (overflow->empty()) {
            if (!tt::try_vec_grow(*overflow, n + 1)) return false;
            overflow->assign(sbo, sbo + n);
        } else if (overflow->size() == overflow->capacity()) {
            if (!tt::try_vec_grow(*overflow, overflow->size() + 1)) return false;
        }
        overflow->push_back(x);
        n++;
        if (x && !htab_oom) {
            if (htab.empty() || n * 2u > htab.size()) htab_rehash(n + 16u);
            else hput(htab, x);
        }
        return true;
    };
    auto contains = [&](DWORD x) -> bool {
        if (!htab.empty() && x) {
            size_t mask = htab.size() - 1;
            size_t idx = (size_t)(x * 2654435761u) & mask;
            while (htab[idx]) {
                if (htab[idx] == x) return true;
                idx = (idx + 1) & mask;
            }
            return false;
        }
        const DWORD *arr = (overflow && !overflow->empty()) ? overflow->data() : sbo;
        for (size_t i = 0; i < n; i++) if (arr[i] == x) return true;
        return false;
    };
    auto at = [&](size_t idx) -> DWORD {
        return (overflow && !overflow->empty()) ? (*overflow)[idx] : sbo[idx];
    };
    if (!push(tid)) return 0;
    if (attach_adj.empty() || attach_adj.find(tid) == attach_adj.end()) return n;
    size_t head = 0;
    while (head < n) {
        DWORD cur = at(head++);
        auto it = attach_adj.find(cur);
        if (it == attach_adj.end()) continue;
        for (const auto &kv : it->second) {
            DWORD nxt = kv.first;
            if (target && nxt == target) { if (found) *found = true; return n; }
            if (!contains(nxt)) {
                if (!push(nxt)) return n;
            }
        }
    }
    return n;
}
WINAPI bool tt_user32::same_input_queue(DWORD a, DWORD b)
{
    if (!a || !b) return false;
    if (a == b) return true;
    if (__atomic_load_n(&attach_count, __ATOMIC_ACQUIRE) == 0) return false;
    DWORD sbo[64];
    std::vector<DWORD> ov;
    bool found = false;
    pthread_mutex_lock(&attach_lock);
    attached_queue_bfs_locked(a, sbo, 64, &ov, b, &found);
    pthread_mutex_unlock(&attach_lock);
    return found;
}
namespace tt_user32 {
size_t attached_queue_tids_sbo(DWORD tid, DWORD *sbo, size_t cap, std::vector<DWORD> *overflow)
{
    if (!tid) return 0;
    if (__atomic_load_n(&attach_count, __ATOMIC_ACQUIRE) == 0) {
        if (cap > 0) { sbo[0] = tid; return 1; }
        if (overflow && tt::try_vec_grow(*overflow, overflow->size() + 1u)) { overflow->push_back(tid); return 1; }
        return 0;
    }
    pthread_mutex_lock(&attach_lock);
    size_t n = attached_queue_bfs_locked(tid, sbo, cap, overflow);
    pthread_mutex_unlock(&attach_lock);
    return n;
}
}
void tt_user32::attached_queue_tids(DWORD tid, std::vector<DWORD> &out)
{
    out.clear();
    if (!tid) return;
    if (__atomic_load_n(&attach_count, __ATOMIC_ACQUIRE) == 0) {
        if (tt::try_vec_grow(out, 1)) out.push_back(tid);
        return;
    }
    DWORD sbo[64];
    pthread_mutex_lock(&attach_lock);
    size_t n = attached_queue_bfs_locked(tid, sbo, 64, &out);
    pthread_mutex_unlock(&attach_lock);
    if (out.empty() && n > 0 && tt::try_vec_grow(out, n)) out.assign(sbo, sbo + n);
}
extern "C" void tt_user32_focus_thread_exit(DWORD tid);
void tt_user32::attach_thread_exit(DWORD tid)
{
    cursor_thread_exit(tid);
    tt_user32_focus_thread_exit(tid);
    if (__atomic_load_n(&attach_count, __ATOMIC_ACQUIRE) == 0) return;
    pthread_mutex_lock(&attach_lock);
    auto it = attach_adj.find(tid);
    if (it != attach_adj.end()) {
        uint32_t removed = 0;
        for (const auto &kv : it->second) {
            removed += kv.second;
            auto nit = attach_adj.find(kv.first);
            if (nit != attach_adj.end()) {
                nit->second.erase(tid);
                if (nit->second.empty()) attach_adj.erase(nit);
            }
        }
        attach_adj.erase(it);
        if (removed) __atomic_sub_fetch(&attach_count, removed, __ATOMIC_RELEASE);
    }
    pthread_mutex_unlock(&attach_lock);
}
void tt_user_attach_thread_exit(DWORD tid) { tt_user32::attach_thread_exit(tid); }
static bool thread_has_queue(DWORD tid)
{
    if (!tid) return false;
    tt::SysvScopedRdLock rlk(tt_threads_lock);
    bool found = false;
    for (tt_thread *t = tt_threads; t && !found; t = t->next) {
        if ((DWORD)__atomic_load_n(&t->tid, __ATOMIC_ACQUIRE) == tid &&
            !__atomic_load_n(&t->finished, __ATOMIC_ACQUIRE)) {
            struct tt_msgq *q = __atomic_load_n(&t->msgq, __ATOMIC_ACQUIRE);
            found = (q != nullptr && q != &dead_queue);
        }
    }
    return found;
}
extern "C" void tt_user32_on_attach_input(DWORD from, DWORD to, bool attach);
namespace tt_user32 { void cursor_on_detach(void); }
static WINAPI BOOL tt_AttachThreadInput(DWORD from, DWORD to, BOOL attach);
BOOL tt_user32::attach_thread_input_internal(DWORD from, DWORD to, BOOL attach)
{
    return tt_AttachThreadInput(tt_win_id(from), tt_win_id(to), attach);
}
static WINAPI BOOL tt_AttachThreadInput(DWORD from, DWORD to, BOOL attach)
{
    from = tt_linux_id(from); to = tt_linux_id(to);
    if (!from || !to || from == to) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    (void)my_queue();   /* Win11: calling thread gets a message queue on any win32k call */
    pthread_mutex_lock(&attach_lock);
    if (!thread_has_queue(from) || !thread_has_queue(to)) {
        pthread_mutex_unlock(&attach_lock);
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (attach) {
        DWORD from_sbo[64], to_sbo[64];
        std::vector<DWORD> from_ov, to_ov;
        size_t n_from = attached_queue_bfs_locked(from, from_sbo, 64, &from_ov);
        size_t n_to = attached_queue_bfs_locked(to, to_sbo, 64, &to_ov);
        const DWORD *from_tids = from_ov.empty() ? from_sbo : from_ov.data();
        const DWORD *to_tids = to_ov.empty() ? to_sbo : to_ov.data();
        bool already = false;
        for (size_t i = 0; i < n_to; i++) if (to_tids[i] == from) { already = true; break; }
        uint32_t ec = ++attach_adj[from][to];
        attach_adj[to][from] = ec;
        __atomic_add_fetch(&attach_count, 1, __ATOMIC_RELEASE);
        pthread_mutex_unlock(&attach_lock);
        cursor_on_attach(from, to);
        if (!already) {
            for (size_t i = 0; i < n_to; i++) if (to_tids[i] != to) tt_user32_on_attach_input(to, to_tids[i], true);
        }
        tt_user32_on_attach_input(from, to, true);
        if (!already) {
            for (size_t i = 0; i < n_from; i++) if (from_tids[i] != from) tt_user32_on_attach_input(from_tids[i], to, true);
        }
        return TRUE;
    }
    auto it = attach_adj.find(from);
    if (it != attach_adj.end()) {
        auto eit = it->second.find(to);
        if (eit != it->second.end()) {
            DWORD comp_sbo[64];
            std::vector<DWORD> comp_ov;
            size_t n_comp = 0;
            bool dropped = (--eit->second == 0);
            if (dropped) {
                n_comp = attached_queue_bfs_locked(from, comp_sbo, 64, &comp_ov);
                it->second.erase(eit);
                if (it->second.empty()) attach_adj.erase(it);
                auto rit = attach_adj.find(to);
                if (rit != attach_adj.end()) {
                    rit->second.erase(from);
                    if (rit->second.empty()) attach_adj.erase(rit);
                }
            } else {
                attach_adj[to][from] = eit->second;
            }
            const DWORD *comp_tids = comp_ov.empty() ? comp_sbo : comp_ov.data();
            __atomic_sub_fetch(&attach_count, 1, __ATOMIC_RELEASE);
            pthread_mutex_unlock(&attach_lock);
            if (dropped) tt_user32::cursor_on_detach();
            tt_user32_on_attach_input(from, to, false);
            if (dropped) for (size_t j = 0; j < n_comp; j++) if (comp_tids[j] != from && comp_tids[j] != to) tt_user32_on_attach_input(comp_tids[j], comp_tids[j], false);
            return TRUE;
        }
    }
    pthread_mutex_unlock(&attach_lock);
    tt_set_last_error(ERROR_INVALID_PARAMETER);
    return FALSE;
}
static WINAPI BOOL tt_InvalidateRgn(HWND h, HANDLE rgn, BOOL erase)
{
    if (!h || !tt_window_get(h)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    return tt_RedrawWindow(h, NULL, rgn, RDW_INVALIDATE_ | (erase ? RDW_ERASE_ : 0));
}
static WINAPI BOOL tt_ValidateRgn(HWND h, HANDLE rgn)
{
    if (!h || !tt_window_get(h)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    return tt_RedrawWindow(h, NULL, rgn, RDW_VALIDATE_);
}
/* SubtractRect: a minus b when the rest is still a rectangle, else a itself */
static WINAPI BOOL tt_SubtractRect(RECT *d, const RECT *a, const RECT *b)
{
    if (!d || !a || !b) return FALSE;
    RECT r = *a;
    if (a->left >= a->right || a->top >= a->bottom) { *d = (RECT){ 0, 0, 0, 0 }; return FALSE; }
    RECT i = { a->left > b->left ? a->left : b->left, a->top > b->top ? a->top : b->top,
               a->right < b->right ? a->right : b->right, a->bottom < b->bottom ? a->bottom : b->bottom };
    if (i.left < i.right && i.top < i.bottom) {
        if (i.left == a->left && i.right == a->right) {             /* a horizontal band */
            if (i.top == a->top) r.top = i.bottom;
            else if (i.bottom == a->bottom) r.bottom = i.top;
        } else if (i.top == a->top && i.bottom == a->bottom) {      /* a vertical band */
            if (i.left == a->left) r.left = i.right;
            else if (i.right == a->right) r.right = i.left;
        }
    }
    if (r.left >= r.right || r.top >= r.bottom) { *d = (RECT){ 0, 0, 0, 0 }; return FALSE; }
    *d = r;
    return TRUE;
}
static WINAPI int tt_GetKeyboardType(int what)
{
    switch (what) { case 0: return 4; /* IBM enhanced 101/102-key */ case 1: return 0; case 2: return 12; /* function keys */ }
    return 0;
}
static tt::FastRwLock g_real_cls_lock;
static std::unordered_map<HWND, const char *> g_real_cls_map;
static uint32_t g_real_cls_count = 0;

extern "C" void tt_set_real_class(HWND h, const char *cls)
{
    if (!h || !cls) return;
    tt::ScopedFastWrLock l(g_real_cls_lock);
    if (g_real_cls_map.find(h) != g_real_cls_map.end()) return;
    if (!tt::try_hash_insert_probe(g_real_cls_map)) return;
    if (g_real_cls_map.emplace(h, cls).second)
        __atomic_add_fetch(&g_real_cls_count, 1, __ATOMIC_RELEASE);
}

extern "C" void tt_clear_real_class(HWND h)
{
    if (!h || !__atomic_load_n(&g_real_cls_count, __ATOMIC_ACQUIRE)) return;
    tt::ScopedFastWrLock l(g_real_cls_lock);
    if (g_real_cls_map.erase(h))
        __atomic_sub_fetch(&g_real_cls_count, 1, __ATOMIC_RELEASE);
}

extern "C" const char *tt_lookup_real_class(HWND h)
{
    if (!h || !__atomic_load_n(&g_real_cls_count, __ATOMIC_ACQUIRE)) return nullptr;
    tt::ScopedFastRdLock l(g_real_cls_lock);
    auto it = g_real_cls_map.find(h);
    return (it != g_real_cls_map.end()) ? it->second : nullptr;
}
extern "C" bool tt_xproc_real_class(HWND h, char *out, size_t cap);

static UINT real_get_window_class_w_sysv(HWND h, LPWSTR buf, UINT n, bool host_buf)
{
    tt_window *w = tt_window_get(h);
    if (!w && !tt_xwin_owner(h, NULL) && h != tt_GetDesktopWindow() && h != HWND_FROM_INDEX(MESSAGE_INDEX)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return 0; }
    if (!n) { if (buf) tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return 0; }
    if (!buf) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    if (n == 1) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return 0; }
    WCHAR tmp[257] = {};
    const WCHAR *src = tmp;
    int len = 0;
    char xrc[257] = {};
    const char *rc = w ? tt_lookup_real_class(h)
                   : ((h != tt_GetDesktopWindow() && h != HWND_FROM_INDEX(MESSAGE_INDEX) && tt_xproc_real_class(h, xrc, sizeof xrc) && xrc[0]) ? xrc : nullptr);
    if (rc) {
        for (; rc[len] && len < 256; len++) tmp[len] = (WCHAR)(unsigned char)rc[len];
        tmp[len] = 0;
    } else {
        if (w && w->cls) {
            for (; w->cls->name[len] && len < 256; len++) tmp[len] = w->cls->name[len];
            tmp[len] = 0;
        } else {
            len = tt_GetClassNameW(h, tmp, 257);
            if (len <= 0) return 0;
        }
        static const WCHAR kListBox[] = { 'L','i','s','t','B','o','x',0 };
        if (len == 9) {
            static const char clb[] = "combolbox";
            bool match = true;
            for (int k = 0; k < 9; k++) if ((tmp[k] | 0x20) != (WCHAR)clb[k]) { match = false; break; }
            if (match) { src = kListBox; len = 7; }
        }
    }
    UINT cp = (UINT)len < n - 1 ? (UINT)len : n - 1;
    if (host_buf) {
        memcpy(buf, src, cp * sizeof(WCHAR));
        buf[cp] = 0;
    } else {
        WCHAR nul = 0;
        if (!tt_mem_writable(buf, (size_t)(cp + 1) * sizeof(WCHAR)) ||
            (cp && !tt_poke_copy(buf, src, cp * sizeof(WCHAR))) ||
            !tt_poke_copy(buf + cp, &nul, sizeof(WCHAR))) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
    }
    return cp;
}

static WINAPI [[gnu::noinline, gnu::cold]] UINT real_get_window_class_w_slow(HWND h, LPWSTR buf, UINT n)
{
    return real_get_window_class_w_sysv(h, buf, n, false);
}

static WINAPI TT_NOSP UINT tt_RealGetWindowClassW(HWND h, LPWSTR buf, UINT n)
{
    tt_window *w = tt_window_get(h);
    if (__builtin_expect(!w || !w->cls || __atomic_load_n(&g_real_cls_count, __ATOMIC_ACQUIRE) != 0, 0))
        return real_get_window_class_w_slow(h, buf, n);
    if (__builtin_expect(!n, 0)) { if (buf) tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return 0; }
    if (__builtin_expect(!buf, 0)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    if (__builtin_expect(n == 1, 0)) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return 0; }
    const WCHAR *src = w->cls->name;
    UINT len = 0;
    while (len < 256 && src[len]) len++;
    if (__builtin_expect(len == 9, 0)) {
        static const WCHAR kListBox[] = { 'L','i','s','t','B','o','x',0 };
        static const char clb[] = "combolbox";
        bool match = true;
        for (UINT k = 0; k < 9; k++) if ((src[k] | 0x20) != (WCHAR)clb[k]) { match = false; break; }
        if (match) { src = kListBox; len = 7; }
    }
    UINT cp = len < n - 1 ? len : n - 1;
    NTSTATUS pst = 0;
    if (__builtin_expect(!tt_probe_write_range(buf, (size_t)(cp + 1) * sizeof(WCHAR), &pst), 0)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    if (__builtin_expect(src[cp] == 0, 1)) {
        if (__builtin_expect(!tt_poke_copy(buf, src, (size_t)(cp + 1) * sizeof(WCHAR)), 0)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
    } else {
        if (__builtin_expect((cp && !tt_poke_copy(buf, src, (size_t)cp * sizeof(WCHAR))) ||
                             !tt_poke_zero(buf + cp, sizeof(WCHAR)), 0)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
    }
    return cp;
}

static WINAPI [[gnu::noinline, gnu::cold]] UINT real_get_window_class_a_slow(HWND h, LPSTR buf, UINT n)
{
    if (!tt_window_get(h) && !tt_xwin_owner(h, NULL) && h != tt_GetDesktopWindow() && h != HWND_FROM_INDEX(MESSAGE_INDEX)) {
        tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE);
        return 0;
    }
    if (!n) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return 0; }
    if (!buf) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    if (n == 1) {
        if (!tt_poke_zero(buf, 1)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return 0;
    }
    WCHAR w[257] = {};
    UINT wl = real_get_window_class_w_sysv(h, w, 257, true);
    if (!wl) return 0;
    char *s = tt_w2acp(w, -1);
    if (!s) return 0;
    size_t l = strlen(s);
    UINT cp = l < (size_t)(n - 1) ? (UINT)l : n - 1;
    NTSTATUS pst = 0;
    bool ok = tt_probe_write_range(buf, (size_t)cp + 1, &pst) &&
              (!cp || tt_poke_copy(buf, s, cp)) &&
              tt_poke_zero(buf + cp, 1);
    free(s);
    if (!ok) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    return cp;
}

static WINAPI TT_NOSP UINT tt_RealGetWindowClassA(HWND h, LPSTR buf, UINT n)
{
    tt_window *w = tt_window_get(h);
    if (__builtin_expect(!w || !w->cls || __atomic_load_n(&g_real_cls_count, __ATOMIC_ACQUIRE) != 0, 0))
        return real_get_window_class_a_slow(h, buf, n);
    if (__builtin_expect(!n, 0)) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return 0; }
    if (__builtin_expect(!buf, 0)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    if (__builtin_expect(n == 1, 0)) {
        if (__builtin_expect(!tt_poke_zero(buf, 1), 0)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return 0;
    }
    if (__builtin_expect(tt_acp_ascii, 1)) {
        char tmp[257];
        const WCHAR *name = w->cls->name;
        UINT len = 0;
        bool ascii = true;
        for (; len < 256 && name[len]; len++) {
            WCHAR ch = name[len];
            if (__builtin_expect(ch >= 0x80u, 0)) { ascii = false; break; }
            tmp[len] = (char)ch;
        }
        if (__builtin_expect(ascii, 1)) {
            if (__builtin_expect(!len, 0)) return 0;
            if (__builtin_expect(len == 9, 0)) {
                static const char clb[] = "combolbox";
                bool match = true;
                for (UINT k = 0; k < 9; k++) if ((tmp[k] | 0x20) != clb[k]) { match = false; break; }
                if (match) {
                    static const char lb[] = "ListBox";
                    for (UINT k = 0; k < 7; k++) tmp[k] = lb[k];
                    len = 7;
                }
            }
            UINT cp = len < n - 1 ? len : n - 1;
            tmp[cp] = 0;
            NTSTATUS pst = 0;
            if (__builtin_expect(!tt_probe_write_range(buf, (size_t)cp + 1, &pst) ||
                                 !tt_poke_copy(buf, tmp, (size_t)cp + 1), 0)) {
                tt_set_last_error(ERROR_INVALID_PARAMETER);
                return 0;
            }
            return cp;
        }
    }
    return real_get_window_class_a_slow(h, buf, n);
}
/* ToAscii: the characters ToUnicode makes, in the ANSI code page (one byte each when they fit) */
static WINAPI int tt_ToAsciiEx(UINT vk, UINT scan, const BYTE *state, WORD *out, UINT flags, HANDLE layout)
{
    if (!out || !tt_mem_writable(out, sizeof(WORD))) { tt_set_last_error(ERROR_NOACCESS); return 0; }
    BYTE state_snap[256];
    if (!state || !tt_peek_copy(state_snap, state, sizeof state_snap)) { tt_set_last_error(ERROR_NOACCESS); return 0; }
    WCHAR w[4];
    int n = to_unicode_ex_impl(vk, scan, state_snap, w, 4, flags, layout);
    if (n < 0) {
        WORD v = w[0] < 0x80 ? w[0] : 0;
        if (!tt_poke_copy(out, &v, sizeof v)) { tt_set_last_error(ERROR_NOACCESS); return 0; }
        return n;
    }   /* a dead key */
    if (n == 0) return 0;
    typedef int (WINAPI *w2m_t)(UINT, DWORD, const WCHAR *, int, char *, int, const char *, BOOL *);
    int got = 0; BYTE b[2] = { 0, 0 };
    for (int i = 0; i < n && got < 2; i++) {
        if (w[i] < 0x80) b[got++] = (BYTE)w[i];
        else {
            char tmp[8]; BOOL lossy = FALSE;
            w2m_t w2m = (w2m_t)U32M_CACHED_BUILTIN("kernel32", "WideCharToMultiByte");
            int k = w2m ? w2m(0 /* CP_ACP */, 0, &w[i], 1, tmp, sizeof tmp, NULL, &lossy) : 0;
            if (k == 1 && !lossy) b[got++] = (BYTE)tmp[0];
        }
    }
    WORD v = (WORD)(b[0] | (b[1] << 8));
    if (!tt_poke_copy(out, &v, sizeof v)) { tt_set_last_error(ERROR_NOACCESS); return 0; }
    return got;
}
static WINAPI int tt_ToAscii(UINT vk, UINT scan, const BYTE *state, WORD *out, UINT flags) { return tt_ToAsciiEx(vk, scan, state, out, flags, NULL); }

TT_EXPORTS("user32", user32_more,
    TT_X(BeginDeferWindowPos), TT_X(DeferWindowPos), TT_X(EndDeferWindowPos), TT_X(GetGUIThreadInfo), TT_X(AttachThreadInput),
    TT_X(InvalidateRgn), TT_X(ValidateRgn), TT_X(SubtractRect), TT_X(GetKeyboardType), TT_X(RealGetWindowClassW), TT_X(RealGetWindowClassA),
    TT_X(ToAscii), TT_X(ToAsciiEx))

/* ------------------------------------------------------------------ Touch Hit Testing APIs */

enum {
    TOUCH_HIT_TESTING_DEFAULT_ = 0x0,
    TOUCH_HIT_TESTING_CLIENT_  = 0x1,
    TOUCH_HIT_TESTING_NONE_    = 0x2,
    TOUCH_HIT_TESTING_PROXIMITY_CLOSEST_  = 0x0,
    TOUCH_HIT_TESTING_PROXIMITY_FARTHEST_ = 0xFFF,
};

struct TOUCH_HIT_TESTING_INPUT_ {
    uint32_t pointerId;
    POINT point;
    RECT boundingBox;
    RECT nonOccludedBoundingBox;
    uint32_t orientation;
};
static_assert(sizeof(TOUCH_HIT_TESTING_INPUT_) == 48, "TOUCH_HIT_TESTING_INPUT ABI size");

struct TOUCH_HIT_TESTING_PROXIMITY_EVALUATION_ {
    uint16_t score;
    POINT adjustedPoint;
};
static_assert(sizeof(TOUCH_HIT_TESTING_PROXIMITY_EVALUATION_) == 12 &&
              offsetof(TOUCH_HIT_TESTING_PROXIMITY_EVALUATION_, adjustedPoint) == 4,
              "TOUCH_HIT_TESTING_PROXIMITY_EVALUATION ABI size");

static WINAPI BOOL tt_RegisterTouchHitTestingWindow(HWND hwnd, ULONG value)
{
    tt_window *w = tt_window_get(hwnd);
    if (!w) {
        tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE);
        return FALSE;
    }
    if (value != TOUCH_HIT_TESTING_DEFAULT_ && value != TOUCH_HIT_TESTING_CLIENT_ && value != TOUCH_HIT_TESTING_NONE_) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    __atomic_store_n(&w->touch_hit_testing, (uint8_t)value, __ATOMIC_RELEASE);
    return TRUE;
}

/* 1 (next to the touch point) .. FARTHEST - 1: the distance relative to the contact box's half diagonal */
static uint16_t proximity_score(double dist, const RECT &tb)
{
    double rx = (double)((int64_t)tb.right - (int64_t)tb.left) * 0.5;
    double ry = (double)((int64_t)tb.bottom - (int64_t)tb.top) * 0.5;
    double radius = sqrt(rx * rx + ry * ry);
    int score = TOUCH_HIT_TESTING_PROXIMITY_FARTHEST_ - 1;
    if (radius > 0.0) {
        double frac = dist / radius;
        if (frac > 1.0) frac = 1.0;
        score = (int)(frac * (double)(TOUCH_HIT_TESTING_PROXIMITY_FARTHEST_ - 1) + 0.5);
        if (score < 1) score = 1;
        if (score >= TOUCH_HIT_TESTING_PROXIMITY_FARTHEST_) score = TOUCH_HIT_TESTING_PROXIMITY_FARTHEST_ - 1;
    }
    return (uint16_t)score;
}

static WINAPI TT_NOSP BOOL tt_EvaluateProximityToRect(const RECT *controlBoundingBox,
                                              const TOUCH_HIT_TESTING_INPUT_ *pHitTestingInput,
                                              TOUCH_HIT_TESTING_PROXIMITY_EVALUATION_ *pProximityEvaluation)
{
    if (!controlBoundingBox || !pHitTestingInput || !pProximityEvaluation) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    RECT box = {};
    TOUCH_HIT_TESTING_INPUT_ inp = {};
    if (!tt_peek_copy(&box, controlBoundingBox, sizeof box) ||
        !tt_peek_copy(&inp, pHitTestingInput, sizeof inp) ||
        !tt_mem_writable(pProximityEvaluation, sizeof *pProximityEvaluation)) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    if (box.left > box.right || box.top > box.bottom) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    POINT pt = inp.point;
    TOUCH_HIT_TESTING_PROXIMITY_EVALUATION_ eval = {};
    auto commit_eval = [&]() -> BOOL {
        if (!tt_poke_copy(pProximityEvaluation, &eval, sizeof eval)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
        return TRUE;
    };
    if (box.left == box.right || box.top == box.bottom) {
        eval.score = TOUCH_HIT_TESTING_PROXIMITY_FARTHEST_;
        eval.adjustedPoint = pt;
        return commit_eval();
    }
    if (pt.x >= box.left && pt.x < box.right &&
        pt.y >= box.top && pt.y < box.bottom) {
        eval.score = TOUCH_HIT_TESTING_PROXIMITY_CLOSEST_;
        eval.adjustedPoint = pt;
        return commit_eval();
    }
    RECT tb = inp.nonOccludedBoundingBox;
    if (tb.left >= tb.right || tb.top >= tb.bottom) tb = inp.boundingBox;
    if (tb.left >= tb.right || tb.top >= tb.bottom) {
        eval.score = TOUCH_HIT_TESTING_PROXIMITY_FARTHEST_;
        eval.adjustedPoint = pt;
        return commit_eval();
    }
    LONG ix0 = tb.left > box.left ? tb.left : box.left;
    LONG iy0 = tb.top > box.top ? tb.top : box.top;
    LONG ix1 = tb.right < box.right ? tb.right : box.right;
    LONG iy1 = tb.bottom < box.bottom ? tb.bottom : box.bottom;
    if (ix0 >= ix1 || iy0 >= iy1) {
        eval.score = TOUCH_HIT_TESTING_PROXIMITY_FARTHEST_;
        eval.adjustedPoint = pt;
        return commit_eval();
    }
    POINT adj = {
        pt.x < ix0 ? ix0 : (pt.x >= ix1 ? ix1 - 1 : pt.x),
        pt.y < iy0 ? iy0 : (pt.y >= iy1 ? iy1 - 1 : pt.y),
    };
    double dx = (double)((int64_t)adj.x - (int64_t)pt.x);
    double dy = (double)((int64_t)adj.y - (int64_t)pt.y);
    eval.score = proximity_score(sqrt(dx * dx + dy * dy), tb);
    eval.adjustedPoint = adj;
    return commit_eval();
}

static bool point_in_polygon(double x, double y, const POINT *v, UINT32 n)   /* even-odd rule */
{
    bool in = false;
    for (UINT32 i = 0, j = n - 1; i < n; j = i++) {
        double xi = v[i].x, yi = v[i].y, xj = v[j].x, yj = v[j].y;
        if ((yi > y) != (yj > y) && x < (xj - xi) * (y - yi) / (yj - yi) + xi) in = !in;
    }
    return in;
}
/* the part of the segment a + t * d, t in [t0, t1], with lo <= coordinate <= hi (one axis of a Liang-Barsky clip) */
static bool clip_axis(double a, double d, double lo, double hi, double *t0, double *t1)
{
    if (d == 0.0) return a >= lo && a <= hi;
    double u = (lo - a) / d, w = (hi - a) / d;
    if (u > w) { double s = u; u = w; w = s; }
    if (u > *t0) *t0 = u;
    if (w < *t1) *t1 = w;
    return *t0 <= *t1;
}
/* As EvaluateProximityToRect for a polygon: a touch point inside it stays (closest), else the polygon's nearest point
 * inside the contact box, else farthest. */
static WINAPI BOOL tt_EvaluateProximityToPolygon(UINT32 n, const POINT *poly, const TOUCH_HIT_TESTING_INPUT_ *in,
                                                 TOUCH_HIT_TESTING_PROXIMITY_EVALUATION_ *out)
{
    if (n < 3 || !poly || !in || !out) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    size_t poly_bytes = 0;
    if (!tt::checked_mul((size_t)n, sizeof(POINT), &poly_bytes)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    TOUCH_HIT_TESTING_INPUT_ inp = {};
    if (!tt_peek_copy(&inp, in, sizeof inp) ||
        !tt_mem_readable(poly, poly_bytes) ||
        !tt_mem_writable(out, sizeof *out)) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    if (!tt::try_alloc_probe(poly_bytes)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    std::vector<POINT> pts(n);
    if (!tt_peek_copy(pts.data(), poly, poly_bytes)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    const POINT *pv = pts.data();
    const POINT pt = inp.point;
    RECT tb = inp.nonOccludedBoundingBox;
    if (tb.left >= tb.right || tb.top >= tb.bottom) tb = inp.boundingBox;
    TOUCH_HIT_TESTING_PROXIMITY_EVALUATION_ eval = {};
    eval.adjustedPoint = pt;
    if (point_in_polygon(pt.x, pt.y, pv, n)) {
        eval.score = TOUCH_HIT_TESTING_PROXIMITY_CLOSEST_;
        if (!tt_poke_copy(out, &eval, sizeof eval)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
        return TRUE;
    }
    eval.score = TOUCH_HIT_TESTING_PROXIMITY_FARTHEST_;
    if (tb.left >= tb.right || tb.top >= tb.bottom) {
        if (!tt_poke_copy(out, &eval, sizeof eval)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
        return TRUE;
    }
    const double l = tb.left, t = tb.top, r = (double)tb.right - 1, b = (double)tb.bottom - 1;
    /* start from the contact box's point next to the touch point: the box may lie wholly inside the polygon */
    const double qx = pt.x < l ? l : pt.x > r ? r : pt.x, qy = pt.y < t ? t : pt.y > b ? b : pt.y;
    double bx = qx, by = qy, best = point_in_polygon(qx, qy, pv, n) ? 0.0 : -1.0;
    for (UINT32 i = 0, j = n - 1; best != 0.0 && i < n; j = i++) {
        double ax = pv[j].x, ay = pv[j].y, dx = pv[i].x - ax, dy = pv[i].y - ay, t0 = 0.0, t1 = 1.0;
        if (!clip_axis(ax, dx, l, r, &t0, &t1) || !clip_axis(ay, dy, t, b, &t0, &t1)) continue;
        double len2 = dx * dx + dy * dy, u = len2 > 0.0 ? ((qx - ax) * dx + (qy - ay) * dy) / len2 : 0.0;
        u = u < t0 ? t0 : u > t1 ? t1 : u;
        double px = ax + u * dx, py = ay + u * dy, d2 = (px - qx) * (px - qx) + (py - qy) * (py - qy);
        if (best < 0.0 || d2 < best) { best = d2; bx = px; by = py; }
    }
    if (best < 0.0) {
        if (!tt_poke_copy(out, &eval, sizeof eval)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
        return TRUE;   /* the contact does not touch the polygon */
    }
    eval.adjustedPoint.x = (LONG)floor(bx + 0.5);
    eval.adjustedPoint.y = (LONG)floor(by + 0.5);
    eval.score = proximity_score(sqrt((bx - pt.x) * (bx - pt.x) + (by - pt.y) * (by - pt.y)), tb);
    if (!tt_poke_copy(out, &eval, sizeof eval)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    return TRUE;
}

/* CalculatePopupWindowPosition: TrackPopupMenuEx's placement for any popup. Aligned to the anchor, flipped to its other
 * side or moved to stay on the anchor's monitor, then beside `exclude` (TPM_VERTICAL: above or below it first). The work
 * area is the whole monitor here (GetMonitorInfo), so TPM_WORKAREA changes nothing. */
static int64_t popup_axis(int64_t at, int64_t size, bool far_align, bool center, int64_t lo, int64_t hi)
{
    int64_t p = far_align ? at - size : center ? at - size / 2 : at;
    if ((far_align || !center) && (p < lo || p + size > hi)) {
        int64_t flipped = far_align ? at : at - size;
        if (flipped >= lo && flipped + size <= hi) return flipped;
    }
    if (p + size > hi) p = hi - size;
    return p < lo ? lo : p;
}
static bool popup_beside(int64_t *p, int64_t size, bool before_first, int64_t ex_lo, int64_t ex_hi, int64_t lo, int64_t hi)
{
    for (int k = 0; k < 2; k++) {
        int64_t c = before_first == (k == 0) ? ex_lo - size : ex_hi;
        if (c >= lo && c + size <= hi) { *p = c; return true; }
    }
    return false;
}
static WINAPI BOOL tt_CalculatePopupWindowPosition(const POINT *anchor, const SIZE *size, UINT flags, const RECT *exclude, RECT *out)
{
    if (!anchor || !size || !out) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    POINT anc = {};
    SIZE sz = {};
    RECT exc = {};
    if (!tt_peek_copy(&anc, anchor, sizeof anc) ||
        !tt_peek_copy(&sz, size, sizeof sz) ||
        (exclude && !tt_peek_copy(&exc, exclude, sizeof exc)) ||
        !tt_mem_writable(out, sizeof *out)) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    if (sz.cx < 0 || sz.cy < 0) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    const bool right = flags & 0x8 /* TPM_RIGHTALIGN */, bottom = flags & 0x20 /* TPM_BOTTOMALIGN */;
    const int64_t w = sz.cx, h = sz.cy;
    const RECT at = { anc.x, anc.y, anc.x, anc.y };
    const RECT m = monitor_rect(monitor_from_rect(&at));
    int64_t x = popup_axis(anc.x, w, right, flags & 0x4 /* TPM_CENTERALIGN */, m.left, m.right);
    int64_t y = popup_axis(anc.y, h, bottom, flags & 0x10 /* TPM_VCENTERALIGN */, m.top, m.bottom);
    if (exclude && exc.left < exc.right && exc.top < exc.bottom &&
        x < exc.right && x + w > exc.left && y < exc.bottom && y + h > exc.top) {
        const bool vert = flags & 0x40 /* TPM_VERTICAL */;
        for (int k = 0; k < 2; k++) {
            if (vert == (k == 0) ? popup_beside(&y, h, bottom, exc.top, exc.bottom, m.top, m.bottom)
                                 : popup_beside(&x, w, right, exc.left, exc.right, m.left, m.right)) break;
        }
    }
    RECT res = { (LONG)x, (LONG)y, (LONG)(x + w < INT_MAX ? x + w : INT_MAX), (LONG)(y + h < INT_MAX ? y + h : INT_MAX) };   /* larger than the desktop */
    if (!tt_poke_copy(out, &res, sizeof res)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    return TRUE;
}
/* SoundSentry shows its visual signal only while SPI_GETSOUNDSENTRY is on; Win11 26100 (S145-RP-14) fails ERROR_NOT_SUPPORTED. */
static WINAPI BOOL tt_SoundSentry(void)
{
    tt_set_last_error(ERROR_NOT_SUPPORTED);
    return FALSE;
}
/* Per-process restriction exemption (Windows 10+ Developer Mode gated policy state). */
extern bool tt_kernelbase_developer_mode_enabled(void); /* src/kernelbase_win10_sec.cpp */
static uint32_t g_proc_restriction_exemption = 0;
bool tt_user32_restriction_exemption_enabled(void)
{
    return __atomic_load_n(&g_proc_restriction_exemption, __ATOMIC_ACQUIRE) != 0;
}
static WINAPI BOOL tt_SetProcessRestrictionExemption(BOOL enable)
{
    if (!tt_kernelbase_developer_mode_enabled()) {
        tt_set_last_error(ERROR_ACCESS_DENIED);
        return FALSE;
    }
    __atomic_store_n(&g_proc_restriction_exemption, enable ? 1u : 0u, __ATOMIC_RELEASE);
    return TRUE;
}

static WINAPI TT_NOSP LRESULT tt_PackTouchHitTestingProximityEvaluation(const TOUCH_HIT_TESTING_INPUT_ *pHitTestingInput,
                                                                const TOUCH_HIT_TESTING_PROXIMITY_EVALUATION_ *pProximityEvaluation)
{
    if (!pHitTestingInput || !pProximityEvaluation) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    TOUCH_HIT_TESTING_INPUT_ inp = {};
    TOUCH_HIT_TESTING_PROXIMITY_EVALUATION_ ev = {};
    if (!tt_peek_copy(&inp, pHitTestingInput, sizeof inp) ||
        !tt_peek_copy(&ev, pProximityEvaluation, sizeof ev)) {
        tt_set_last_error(ERROR_NOACCESS);
        return 0;
    }
    uint32_t score = ev.score;
    if (score > TOUCH_HIT_TESTING_PROXIMITY_FARTHEST_) score = TOUCH_HIT_TESTING_PROXIMITY_FARTHEST_;
    int64_t dx64 = (int64_t)ev.adjustedPoint.x - (int64_t)inp.point.x;
    int64_t dy64 = (int64_t)ev.adjustedPoint.y - (int64_t)inp.point.y;
    if (dx64 < -512) dx64 = -512;
    else if (dx64 > 511) dx64 = 511;
    if (dy64 < -512) dy64 = -512;
    else if (dy64 > 511) dy64 = 511;
    uint32_t packed = (score & 0xFFFu) | (((uint32_t)(int32_t)dx64 & 0x3FFu) << 12) | (((uint32_t)(int32_t)dy64 & 0x3FFu) << 22);
    return (LRESULT)(ULONG_PTR)packed;
}

TT_EXPORTS("user32", user32_misc, TT_X(EvaluateProximityToPolygon), TT_X(CalculatePopupWindowPosition), TT_X(SoundSentry),
    TT_X(SetProcessRestrictionExemption), TT_X(MessageBeep), TT_X(RegisterWindowMessageW), TT_X(RegisterWindowMessageA),
    TT_X(AllowSetForegroundWindow),
    TT_X(LockSetForegroundWindow), TT_X(GetUserObjectInformationW), TT_X(GetProcessWindowStation), TT_X(GetThreadDesktop), TT_X(IsHungAppWindow), TT_X(GetCurrentMonitorTopologyId),
    TT_X(WaitForInputIdle), TT_X(IsImmersiveProcess), TT_X(GetGuiResources), TT_X(GetLastInputInfo), TT_X(ChangeWindowMessageFilter), TT_X(ChangeWindowMessageFilterEx), TT_X(SetPropW),
    TT_X(GetPropW), TT_X(RemovePropW), TT_X(SetPropA), TT_X(GetPropA), TT_X(RemovePropA),
    TT_X(EnumPropsA), TT_X(EnumPropsW), TT_X(EnumPropsExA), TT_X(EnumPropsExW),
    TT_X(GetWindowInfo), TT_X(GetTitleBarInfo),
    TT_X(WindowFromPoint), TT_X(ChildWindowFromPoint), TT_X(ChildWindowFromPointEx), TT_X(RealChildWindowFromPoint), TT_X(OffsetRect), TT_X(SetRect),
    TT_X(SetRectEmpty), TT_X(IsRectEmpty), TT_X(CopyRect), TT_X(EqualRect), TT_X(PtInRect), TT_X(InflateRect), TT_X(IntersectRect), TT_X(UnionRect),
    TT_X(CharLowerBuffW), TT_X(CharUpperBuffW), TT_X(CharNextW), TT_X(IsCharAlphaW), TT_X(IsCharAlphaNumericW), TT_X(IsCharUpperW),
    TT_X(IsCharLowerW), TT_X(RegisterTouchHitTestingWindow), TT_X(EvaluateProximityToRect), TT_X(PackTouchHitTestingProximityEvaluation))
