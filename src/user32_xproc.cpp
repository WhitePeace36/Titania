/* user32_xproc.cpp: messages to other processes' windows, the watcher of other processes, their windows in the window tree (split from user32.cpp) */
#include "user32_internal.h"

#define XPROC_BUILTIN(dll, name) ({ \
    static void *tt_cached_slot_ = nullptr; \
    tt_cached_builtin(&tt_cached_slot_, "" dll, "" name); \
})
#include "util/box_vec.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/k32_alloc.h"
#include "util/poll_eintr.h"
#include "util/try_alloc.h"
#include "util/unwind_lock.h"
#include <limits.h>

extern void tt_xm_release_plain(int fd);   /* xwindow.cpp */

/* ------------------------------------------------------------------ messages to other processes' windows
 * Windows marshals the parameters of the system messages that point at memory between processes; the
 * kinds below are copied into the receiver's process (strings as UTF-16: the receiver gets a W message and
 * its own A/W translation runs there), and what the receiver writes comes back. The receiver checks every
 * request itself (a client may write packets of its own): a marshaled kind with a parameter set comes with
 * a well-formed payload or is refused, and lParam / wParam there are the receiver's own copies. */
enum { MK_RAW, MK_STR_IN, MK_STR_OPT, MK_TEXT_OUT, MK_LBTEXT_OUT, MK_EMLINE, MK_COPYDATA, MK_WINDOWPOS, MK_FIXED,
       MK_NCCALC, MK_GETSEL, MK_ARRAY_IN, MK_ARRAY_OUT, MK_MSG_IN, MK_DEVBCAST, MK_MDICREATE, MK_REFUSE };
/* MK_FIXED: a structure of the same layout for 32- and 64-bit processes; its size, | XF_OUT when the
 * receiver's changes go back (never into a structure the sender passed as input: it may be read-only) */
enum { XF_OUT = 0x10000 };
static int xm_kind(UINT m, WPARAM wp, uint32_t *fixed)
{
    *fixed = 0;
    switch (m) {
    case 0x000C:                                       /* WM_SETTEXT */
    case 0x00C2:                                       /* EM_REPLACESEL */
    case 0x0143: case 0x0145: case 0x014A: case 0x014C: case 0x014D: case 0x0158:   /* CB_ADDSTRING, DIR, INSERTSTRING, FINDSTRING, SELECTSTRING, FINDSTRINGEXACT */
    case 0x0180: case 0x0181: case 0x018C: case 0x018D: case 0x018F: case 0x0196: case 0x01A2:   /* LB_ADDSTRING, INSERTSTRING, SELECTSTRING, DIR, FINDSTRING, ADDFILE, FINDSTRINGEXACT */
        return MK_STR_IN;
    case 0x001A: case 0x001B: return MK_STR_OPT;       /* WM_SETTINGCHANGE, WM_DEVMODECHANGE */
    case 0x000D: case 0x030C: return MK_TEXT_OUT;      /* WM_GETTEXT, WM_ASKCBFORMATNAME: wParam = the buffer's size */
    case 0x0189: case 0x0148: return MK_LBTEXT_OUT;    /* LB_GETTEXT, CB_GETLBTEXT */
    case 0x00C4: return MK_EMLINE;                     /* EM_GETLINE */
    case 0x004A: return MK_COPYDATA;
    case 0x0046: case 0x0047: return MK_WINDOWPOS;     /* WM_WINDOWPOSCHANGING/ED */
    case 0x0024: *fixed = 40 | XF_OUT; return MK_FIXED;   /* WM_GETMINMAXINFO */
    case 0x007C: *fixed = 8 | XF_OUT; return MK_FIXED;    /* WM_STYLECHANGING */
    case 0x007D: *fixed = 8; return MK_FIXED;             /* WM_STYLECHANGED */
    case 0x00B3: case 0x00B4: *fixed = 16; return MK_FIXED;   /* EM_SETRECT, EM_SETRECTNP */
    case 0x00B2: case 0x0198: case 0x0152: case 0x0214: case 0x0216: *fixed = 16 | XF_OUT; return MK_FIXED;   /* EM_GETRECT, LB_GETITEMRECT, CB_GETDROPPEDCONTROLRECT, WM_SIZING, WM_MOVING */
    case 0x00E9: *fixed = 28; return MK_FIXED;            /* SBM_SETSCROLLINFO */
    case 0x00EA: *fixed = 28 | XF_OUT; return MK_FIXED;   /* SBM_GETSCROLLINFO (cbSize and fMask in) */
    case 0x00EB: *fixed = 60 | XF_OUT; return MK_FIXED;   /* SBM_GETSCROLLBARINFO */
    case 0x0083: return MK_NCCALC;
    case 0x00B0: case 0x0140: case 0x00E3: case 0x0229: return MK_GETSEL;   /* EM_GETSEL, CB_GETEDITSEL, SBM_GETRANGE, WM_MDIGETACTIVE (lParam only): two optional DWORDs out */
    case 0x00CB: case 0x0192: return MK_ARRAY_IN;      /* EM_SETTABSTOPS, LB_SETTABSTOPS: wParam INTs */
    case 0x0191: return MK_ARRAY_OUT;                  /* LB_GETSELITEMS: up to wParam INTs back */
    case 0x0087: return MK_MSG_IN;                     /* WM_GETDLGCODE: a MSG or NULL */
    case 0x0219: return (wp & 0x8000) ? MK_DEVBCAST : MK_RAW;   /* WM_DEVICECHANGE: a DEV_BROADCAST_HDR (dbch_size bytes) */
    /* structures with pointer-sized members or pointers inside (creation, owner-drawn items, help, MDI
     * creation, menus, drag and drop of the 16-bit days): refused instead of handing the receiver an
     * address of ours */
    case 0x0220: return MK_MDICREATE;                  /* WM_MDICREATE */
    case 0x0001: case 0x0081: case 0x002B: case 0x002C: case 0x002D: case 0x0039: case 0x0053:
    case 0x0213: case 0x022A: case 0x022B: case 0x022D: case 0x022E: case 0x022F:
        return MK_REFUSE;
    }
    return MK_RAW;
}
#define XM_MAX_CHARS 0x7FFFFFFEu           /* Win32 int text length ceiling (no artificial 64 MiB cap) */
#define XMF_ITEMDATA (1u << 29)            /* reply of LB_GETTEXT / CB_GETLBTEXT: the item data (8 bytes), not text */
struct xm_msgw { uint32_t hwnd, message; uint64_t wp, lp; uint32_t time; int32_t x, y, pad; };   /* MSG, one layout for 32/64 */
static_assert(sizeof(xm_msgw) == 40 && offsetof(xm_msgw, wp) == 8 && offsetof(xm_msgw, time) == 24, "one layout for 32- and 64-bit processes");
struct MDICREATESTRUCTW_ { const void *szClass, *szTitle; HANDLE hOwner; int x, y, cx, cy; DWORD style; LPARAM lParam; };
struct xm_mdicreate { uint64_t hOwner, lParam; int32_t x, y, cx, cy; uint32_t style, cls_bytes, title_bytes, cls_atom; };
static_assert(sizeof(xm_mdicreate) == 48, "one layout for 32- and 64-bit processes");
/* list and combo boxes that keep no strings take item data in the string messages (owner-drawn
 * without LBS_/CBS_HASSTRINGS): the value goes as it is */
static bool xm_item_data(HWND h, UINT m)
{
    bool lb = (m >= 0x0180 && m <= 0x01A2), cb = (m >= 0x0143 && m <= 0x0158);
    if ((!lb && !cb) || m == 0x018D || m == 0x0145 || m == 0x0196) return false;   /* LB_DIR, CB_DIR, LB_ADDFILE always take a path */
    tt_xwin_info xi;
    if (!tt_xwin_query(h, &xi)) return false;
    DWORD od = 0x30 /* OWNERDRAWFIXED | OWNERDRAWVARIABLE */, has = lb ? 0x40 : 0x200;
    return (xi.style & od) && !(xi.style & has);
}
struct xm_wpos { uint32_t hwnd, after; int32_t x, y, cx, cy; uint32_t flags; };   /* WINDOWPOS, one layout for 32/64 */
static_assert(sizeof(xm_wpos) == 28, "one layout for 32- and 64-bit processes");
static void wpos_out(const WINDOWPOS *p, xm_wpos *o) { *o = { (uint32_t)(uintptr_t)p->hwnd, (uint32_t)(uintptr_t)p->hwndInsertAfter, p->x, p->y, p->cx, p->cy, p->flags }; }
static void wpos_in(const xm_wpos *o, WINDOWPOS *p)
{
    memset(p, 0, sizeof *p);
    p->hwnd = (HWND)(uintptr_t)o->hwnd; p->hwndInsertAfter = (HWND)(intptr_t)(int32_t)o->after;   /* HWND_TOPMOST etc. are negative */
    p->x = o->x; p->y = o->y; p->cx = o->cx; p->cy = o->cy; p->flags = o->flags;
}
void tt_user32::put(std::vector<uint8_t> &v, const void *p, size_t n) { v.insert(v.end(), (const uint8_t *)p, (const uint8_t *)p + n); }
static bool put_wstr_probed(std::vector<uint8_t> &v, const void *str, bool ansi)
{
    if (ansi) {
        std::string a;
        tt_probe_str_status st = tt_peek_cstr_u8((const char *)str, a, XM_MAX_CHARS, false);
        if (st != TT_PROBE_STR_OK) {
            tt_set_last_error(st == TT_PROBE_STR_OOM ? ERROR_NOT_ENOUGH_MEMORY : ERROR_NOACCESS_);
            return false;
        }
        WCHAR *t = tt_acp2w(a.c_str(), (int)a.size());
        if (!t) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return false; }
        size_t bytes = (tt_wcslen(t) + 1u) * sizeof(WCHAR);
        size_t total = 0;
        if (!tt::checked_add(v.size(), bytes, &total) || !tt::try_vec_grow(v, total)) {
            free(t);
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return false;
        }
        put(v, t, bytes);
        free(t);
    } else {
        std::u16string w;
        tt_probe_str_status st = tt_peek_cstr_u16((const WCHAR *)str, w, XM_MAX_CHARS, false);
        if (st != TT_PROBE_STR_OK) {
            tt_set_last_error(st == TT_PROBE_STR_OOM ? ERROR_NOT_ENOUGH_MEMORY : ERROR_NOACCESS_);
            return false;
        }
        size_t bytes = 0, total = 0;
        if (!tt::checked_mul(w.size() + 1u, sizeof(WCHAR), &bytes) ||
            !tt::checked_add(v.size(), bytes, &total) || !tt::try_vec_grow(v, total)) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return false;
        }
        put(v, w.c_str(), bytes);
    }
    return true;
}
/* text of n UTF-16 units into the caller's buffer of `cap` units (W) or bytes (A), terminated when
 * `term`; returns the units / bytes written (without the terminator) */
int tt_user32::text_back(const WCHAR *src, int n, void *buf, int cap, bool ansi, bool term)
{
    if (cap <= 0 || !buf) return 0;
    if (n < 0) n = 0;
    int room = term ? cap - 1 : cap;
    if (!ansi) {
        if (n > room) n = room;
        size_t units = (size_t)n + (term ? 1u : 0u);
        size_t wbytes = 0;
        if (!tt::checked_mul(units, sizeof(WCHAR), &wbytes) || wbytes > (size_t)INT_MAX) { tt_set_last_error(ERROR_NOACCESS_); return 0; }
        if (wbytes && !tt_mem_writable(buf, wbytes)) { tt_set_last_error(ERROR_NOACCESS_); return 0; }
        if (n > 0 && !tt_poke_copy(buf, src, (size_t)n * sizeof(WCHAR))) { tt_set_last_error(ERROR_NOACCESS_); return 0; }
        if (term) {
            WCHAR nul = 0;
            if (!tt_poke_copy((WCHAR *)buf + n, &nul, sizeof nul)) { tt_set_last_error(ERROR_NOACCESS_); return 0; }
        }
        return n;
    }
    int k = n < room ? n : room;   /* every unit takes a byte at least */
    while (k > 0 && tt_utf16_to_acp(src, k, NULL, 0) > room) k--;   /* never half a double-byte character */
    char *a = tt_w2acp(src, k);
    if (!a) return 0;
    int l = (int)strlen(a);
    if (l > room) l = room;
    if (term) a[l] = 0;
    size_t abytes = (size_t)l + (term ? 1u : 0u);
    if (abytes && !tt_poke_copy(buf, a, abytes)) { free(a); tt_set_last_error(ERROR_NOACCESS_); return 0; }
    free(a);
    return l;
}
/* sender's wait for one reply on fd: incoming sent messages are handled meanwhile (unless SMTO_BLOCK),
 * as Windows does for any synchronous send. false: timeout (ERROR_TIMEOUT) or a broken connection. */
static bool xm_wait_reply_poll(int fd, struct tt_msgq *mq, UINT timeout, tt_xm_hdr *rep, tt::TryBuf *out)
{
    uint64_t start = timeout != XM_NO_TIMEOUT ? awake_ms() : 0;
    for (;;) {
        if (mq && __atomic_load_n(&mq->sent, __ATOMIC_ACQUIRE)) { process_sent(mq); continue; }
        int to = -1;
        if (timeout != XM_NO_TIMEOUT) {
            uint64_t el = awake_ms() - start;
            if (el >= timeout) { tt_set_last_error(1460 /* ERROR_TIMEOUT */); return false; }
            uint64_t rem = (uint64_t)timeout - el;
            to = rem > (uint64_t)INT_MAX ? INT_MAX : (int)rem;
        }
        pollfd p[2] = { { fd, POLLIN, 0 }, { mq ? mq->xwait_fd1 - 1 : -1, POLLIN, 0 } };
        int k = poll(p, mq ? 2 : 1, to);
        if (k < 0 && errno != EINTR) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return false; }
        if (k > 0 && (p[1].revents & POLLIN)) { uint64_t v; ssize_t r; do { r = read(mq->xwait_fd1 - 1, &v, sizeof v); } while (r < 0 && errno == EINTR); (void)r; }
        if (k > 0 && p[0].revents) {
            bool ok = tt_xm_read(fd, rep, out);
            if (!ok) tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE);   /* the owner ended meanwhile */
            return ok;
        }
    }
}
static __attribute__((noinline)) bool xm_wait_reply(int fd, UINT flags, UINT timeout, tt_xm_hdr *rep, tt::TryBuf *out)
{
    struct tt_msgq *mq = NULL;
    if (!(flags & SMTO_BLOCK_) && tt_thread_has_teb()) {
        mq = queue_of(tt_ensure_thread());
        if (mq == &dead_queue) mq = NULL;
        else if (!__atomic_load_n(&mq->xwait_fd1, __ATOMIC_ACQUIRE)) {
            int e = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
            int z = 0;
            if (e >= 0 && !__atomic_compare_exchange_n(&mq->xwait_fd1, &z, e + 1, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) close(e);
            if (e < 0) mq = NULL;
        }
    }
    if (!mq) return xm_wait_reply_poll(fd, NULL, timeout, rep, out);
    tt::UnwindUndo on_xwait((void *)nullptr, [](void *p) { if (p) __atomic_sub_fetch((int *)p, 1, __ATOMIC_SEQ_CST); }, /*at_end=*/true);
    { tt::NoStop ns; __atomic_add_fetch(&mq->xwaiting, 1, __ATOMIC_SEQ_CST); on_xwait.held(&mq->xwaiting); }
    bool ok = xm_wait_reply_poll(fd, mq, timeout, rep, out);
    { tt::NoStop ns; on_xwait.end(); __atomic_sub_fetch(&mq->xwaiting, 1, __ATOMIC_SEQ_CST); }
    return ok;
}
static bool trybuf_to_vec(const tt::TryBuf &tb, std::vector<uint8_t> *out)
{
    std::vector<uint8_t>().swap(*out);
    if (!tb.size()) return true;
    if (tb.size() > out->max_size() || !tt::try_alloc_probe(tb.size())) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return false;
    }
    const uint8_t *p = (const uint8_t *)tb.data();
    out->assign(p, p + tb.size());
    return true;
}
static bool xm_wait_reply(int fd, UINT flags, UINT timeout, tt_xm_hdr *rep, std::vector<uint8_t> *out)
{
    tt::Box<tt::TryBuf> tb_box;
    if (!tb_box.p) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return false; }
    std::vector<uint8_t>().swap(*out);
    if (!xm_wait_reply(fd, flags, timeout, rep, tb_box.p)) return false;
    return trybuf_to_vec(*tb_box.p, out);
}
/* Cross-process WM_DDE_EXECUTE allocates a receiver-local HGLOBAL copy (g); map g -> sender's
 * original HGLOBAL so WM_DDE_ACK restores the exact handle the client expects. */
struct dde_exec_entry { uint64_t local, orig; };
static pthread_mutex_t dde_exec_lock = PTHREAD_MUTEX_INITIALIZER;
static std::vector<dde_exec_entry> *dde_exec_map;

static bool dde_exec_put(void *local, uint64_t orig)
{
    if (!local || !orig) return true;
    uint64_t key = (uint64_t)(uintptr_t)local;
    pthread_mutex_lock(&dde_exec_lock);
    if (!dde_exec_map) {
        dde_exec_map = new (std::nothrow) std::vector<dde_exec_entry>();
        if (!dde_exec_map) { pthread_mutex_unlock(&dde_exec_lock); return false; }
    }
    for (auto &e : *dde_exec_map) {
        if (e.local == key) { e.orig = orig; pthread_mutex_unlock(&dde_exec_lock); return true; }
    }
    if (!tt::try_vec_grow(*dde_exec_map, dde_exec_map->size() + 1)) {
        pthread_mutex_unlock(&dde_exec_lock);
        return false;
    }
    dde_exec_map->push_back({ key, orig });
    pthread_mutex_unlock(&dde_exec_lock);
    return true;
}
static bool dde_exec_lookup(uint64_t local, uint64_t *orig_out)
{
    if (!local) return false;
    bool found = false;
    pthread_mutex_lock(&dde_exec_lock);
    if (dde_exec_map) {
        for (const auto &e : *dde_exec_map) {
            if (e.local == local) { *orig_out = e.orig; found = true; break; }
        }
    }
    pthread_mutex_unlock(&dde_exec_lock);
    return found;
}
static bool dde_exec_erase(void *local)
{
    if (!local) return false;
    uint64_t key = (uint64_t)(uintptr_t)local;
    bool erased = false;
    pthread_mutex_lock(&dde_exec_lock);
    if (dde_exec_map) {
        for (size_t i = 0; i < dde_exec_map->size(); ++i) {
            if ((*dde_exec_map)[i].local == key) {
                (*dde_exec_map)[i] = dde_exec_map->back();
                dde_exec_map->pop_back();
                erased = true;
                break;
            }
        }
    }
    pthread_mutex_unlock(&dde_exec_lock);
    return erased;
}

/* one request to the owner of h and its reply; false with the error set */
static bool xm_call_try(HWND h, tt_xm_hdr *req, const void *data, size_t n, tt_xm_hdr *rep, tt::TryBuf *out, UINT flags, UINT timeout)
{
    pid_t pid = tt_xwin_owner(h, NULL);
    if (!pid) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return false; }
    uint64_t dde_ack_pair[2];
    void *dde_exec_local = nullptr;
    if (req->op == XM_POST && req->msg == 0x03E4 /* WM_DDE_ACK */ && data && n == 16) {
        memcpy(dde_ack_pair, data, 16);
        uint64_t orig = 0;
        if (dde_exec_lookup(dde_ack_pair[1], &orig)) {
            dde_exec_local = (void *)(uintptr_t)dde_ack_pair[1];
            dde_ack_pair[1] = orig;
            data = dde_ack_pair;
        }
    }
    req->hwnd = (uint32_t)(uintptr_t)h;
    req->flags = flags & ~(XMF_MEMFD | XMF_TEXTLEN);
    req->timeout = timeout;
    /* A window that is there is waited for, as Windows waits (R1: a busy broker or a loaded host gave
     * ERROR_INVALID_WINDOW_HANDLE for a live window): the connection is tried again while the window exists,
     * within the caller's timeout; only an owner that cannot be reached at all (no broker) fails at once */
    auto run_xm = [&](tt::UnwindUndo *on_fd) -> bool {
        int fd = -1, broken = 0;
        uint64_t t0 = awake_ms();
        uint32_t delay_us = 250;
        for (;;) {
            int err;
            fd = tt_xm_acquire(pid, false, &err, on_fd);
            if (fd >= 0) {
                if (tt_xm_write(fd, req, data, n)) break;
                {
                    tt::NoStop ns;
                    if (on_fd) on_fd->held(nullptr);
                    tt_xm_release(fd, false);
                    fd = -1;   /* a kept connection whose owner went: a new one */
                }
                if (++broken > 2) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return false; }
                continue;
            }
            if ((err != 1460 && err != 1816) || tt_xwin_owner(h, NULL) != pid) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return false; }
            uint64_t el = timeout != XM_NO_TIMEOUT ? awake_ms() - t0 : 0;
            if (timeout != XM_NO_TIMEOUT && el >= timeout) { tt_set_last_error(1460 /* ERROR_TIMEOUT */); return false; }
            uint32_t sleep_us = delay_us;
            if (timeout != XM_NO_TIMEOUT) {
                uint64_t rem_us = ((uint64_t)timeout - el) * 1000ull;
                if (rem_us < sleep_us) sleep_us = (uint32_t)rem_us;
            }
            struct timespec ts = { (time_t)(sleep_us / 1000000u), (long)((sleep_us % 1000000u) * 1000u) };
            nanosleep(&ts, NULL);
            if (delay_us < 16000) delay_us = delay_us * 2 > 16000 ? 16000 : delay_us * 2;
        }
        bool ok = xm_wait_reply(fd, flags, timeout, rep, out);
        {
            tt::NoStop ns;
            if (on_fd) on_fd->end();
            tt_xm_release(fd, ok);   /* after a timeout the reply would come late: the connection goes */
        }
        return ok;
    };
    bool ok;
    if (tt_thread_has_teb()) {
        tt::UnwindUndo on_fd((void *)nullptr, [](void *p) { if (p) tt_xm_release_plain((int)(intptr_t)p - 1); }, true);
        ok = run_xm(&on_fd);
    } else {
        ok = run_xm(nullptr);
    }
    if (ok && rep->status) { tt_set_last_error(rep->status); return false; }
    if (ok && dde_exec_local && dde_exec_erase(dde_exec_local))
        tt_GlobalFree(dde_exec_local);
    return ok;
}
bool tt_user32::xm_call(HWND h, tt_xm_hdr *req, const void *data, size_t n, tt_xm_hdr *rep, std::vector<uint8_t> *out, UINT flags, UINT timeout)
{
    tt::Box<tt::TryBuf> tb_box;
    if (!tb_box.p) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return false; }
    std::vector<uint8_t>().swap(*out);
    if (!xm_call_try(h, req, data, n, rep, tb_box.p, flags, timeout)) return false;
    return trybuf_to_vec(*tb_box.p, out);
}
/* SendMessage(Timeout) to another process's window */
bool tt_user32::xproc_send(HWND h, UINT m, WPARAM wp, LPARAM lp, uint8_t from, UINT flags, UINT timeout, LRESULT *res)
{
    bool ansi = from == 1;
    uint32_t fixed;
    int kind = xm_kind(m, wp, &fixed);
    if (kind == MK_REFUSE) { tt_set_last_error(1159 /* ERROR_MESSAGE_SYNC_ONLY */); return false; }
    if (kind == MK_STR_IN && xm_item_data(h, m)) kind = MK_RAW;   /* the receiver checks its style itself, too */
    if (m == 0x0229) wp = 0;   /* WM_MDIGETACTIVE: wParam is not used */
    if (kind != MK_RAW && kind != MK_GETSEL && !lp) kind = MK_RAW;   /* nothing to copy */
    if (kind == MK_GETSEL && !wp && !lp) kind = MK_RAW;
    tt_xm_hdr req = {}, rep = {};
    req.op = XM_SEND; req.msg = m; req.from = kind == MK_RAW || kind == MK_GETSEL ? (from ? from : 2) : 2;
    req.wp = (uint64_t)wp; req.lp = (uint64_t)(int64_t)lp;
    tt::Box<std::vector<uint8_t>> data_box;
    tt::Box<tt::TryBuf> out_box;
    if (!data_box.p || !out_box.p) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return false; }
    std::vector<uint8_t> &data = *data_box.p;
    tt::TryBuf &out = *out_box.p;
    const void *send_ptr = nullptr;
    size_t send_len = 0;
    bool direct_send = false;
    switch (kind) {
    case MK_STR_IN: case MK_STR_OPT:
        if (!put_wstr_probed(data, (const void *)lp, ansi)) return false;
        break;
    case MK_TEXT_OUT: if ((int)wp <= 0) { *res = 0; return true; } req.arg[0] = (uint32_t)wp; break;
    case MK_LBTEXT_OUT: break;   /* the receiver asks the length itself, on the window's thread (H2) */
    case MK_EMLINE: {
        uint16_t em_cap = 0;
        if (!tt_peek_copy(&em_cap, (const void *)lp, sizeof em_cap)) { tt_set_last_error(ERROR_NOACCESS_); return false; }
        req.arg[0] = em_cap;
        break;   /* the buffer's size, in its first word */
    }
    case MK_COPYDATA: {
        COPYDATASTRUCT_ cds;
        if (!tt_peek_copy(&cds, (const void *)lp, sizeof cds)) { tt_set_last_error(ERROR_NOACCESS); return false; }
        uint32_t cb = cds.lpData ? cds.cbData : 0;
        if (cb && !tt_mem_readable(cds.lpData, cb)) { tt_set_last_error(ERROR_NOACCESS); return false; }
        req.arg[0] = (uint64_t)cds.dwData;
        req.arg[1] = (1ull << 32) | (uint64_t)cb;
        send_ptr = cb ? cds.lpData : nullptr;
        send_len = cb;
        direct_send = true;
        break;
    }
    case MK_WINDOWPOS: {
        WINDOWPOS wp_local;
        if (!tt_peek_copy(&wp_local, (const void *)lp, sizeof wp_local)) { tt_set_last_error(ERROR_NOACCESS_); return false; }
        xm_wpos o; wpos_out(&wp_local, &o);
        if (!tt::try_vec_grow(data, data.size() + sizeof o)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return false; }
        put(data, &o, sizeof o);
        break;
    }
    case MK_FIXED: {
        size_t fsz = fixed & 0xFFFFu;
        if (fsz) {
            if (!tt::try_vec_grow(data, data.size() + fsz)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return false; }
            size_t base = data.size();
            data.resize(base + fsz);
            if (!tt_peek_copy(data.data() + base, (const void *)lp, fsz)) { tt_set_last_error(ERROR_NOACCESS_); return false; }
        }
        break;
    }
    case MK_NCCALC:
        if (wp) {
            NCCALCSIZE_PARAMS_ ncp;
            if (!tt_peek_copy(&ncp, (const void *)lp, sizeof ncp)) { tt_set_last_error(ERROR_NOACCESS_); return false; }
            xm_wpos o = {};
            if (ncp.lppos_) {
                WINDOWPOS wp_local;
                if (!tt_peek_copy(&wp_local, (const void *)ncp.lppos_, sizeof wp_local)) { tt_set_last_error(ERROR_NOACCESS_); return false; }
                wpos_out(&wp_local, &o);
            }
            if (!tt::try_vec_grow(data, data.size() + 48u + sizeof o)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return false; }
            put(data, ncp.rgrc, 48);
            put(data, &o, sizeof o);
        } else {
            uint8_t rc[16];
            if (!tt_peek_copy(rc, (const void *)lp, sizeof rc)) { tt_set_last_error(ERROR_NOACCESS_); return false; }
            if (!tt::try_vec_grow(data, data.size() + sizeof rc)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return false; }
            put(data, rc, sizeof rc);
        }
        break;
    case MK_ARRAY_IN: {
        size_t abytes = 0;
        if (!tt::checked_mul((size_t)(UINT)wp, (size_t)4u, &abytes) || abytes > UINT32_MAX) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return false; }
        if (abytes && !tt_mem_readable((const void *)lp, abytes)) { tt_set_last_error(ERROR_NOACCESS_); return false; }
        send_ptr = abytes ? (const void *)lp : nullptr;
        send_len = abytes;
        direct_send = true;
        break;
    }
    case MK_ARRAY_OUT: break;
    case MK_MSG_IN: {
        MSG g;
        if (!tt_peek_copy(&g, (const void *)lp, sizeof g)) { tt_set_last_error(ERROR_NOACCESS_); return false; }
        xm_msgw x = { (uint32_t)(uintptr_t)g.hwnd, g.message, (uint64_t)g.wParam, (uint64_t)(int64_t)g.lParam, g.time, g.pt.x, g.pt.y, 0 };
        if (!tt::try_vec_grow(data, data.size() + sizeof x)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return false; }
        put(data, &x, sizeof x);
        break;
    }
    case MK_DEVBCAST: {
        uint32_t size = 0;
        if (!tt_peek_u32((const void *)lp, &size)) { tt_set_last_error(ERROR_NOACCESS_); return false; }
        if (size < 12) { tt_set_last_error(ERROR_INVALID_PARAMETER); return false; }
        if (!tt_mem_readable((const void *)lp, size)) { tt_set_last_error(ERROR_NOACCESS_); return false; }
        if (!tt::try_alloc_probe(size)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return false; }
        data.resize(size);
        if (!tt_peek_copy(data.data(), (const void *)lp, size)) { tt_set_last_error(ERROR_NOACCESS_); return false; }
        memcpy(data.data(), &size, 4);   /* keep snapshotted dbch_size consistent */
        break;
    }
    case MK_MDICREATE: {
        MDICREATESTRUCTW_ mc;
        if (!tt_peek_copy(&mc, (const void *)lp, sizeof mc)) { tt_set_last_error(ERROR_NOACCESS_); return false; }
        std::vector<uint8_t> cls_buf, title_buf;
        xm_mdicreate hdr = { (uint64_t)(uintptr_t)mc.hOwner, (uint64_t)(int64_t)mc.lParam, mc.x, mc.y, mc.cx, mc.cy, mc.style, 0, 0, 0 };
        if (mc.szClass) {
            if (((uintptr_t)mc.szClass >> 16) == 0) {
                hdr.cls_bytes = 0xFFFFFFFFu;
                hdr.cls_atom = (uint16_t)(uintptr_t)mc.szClass;
            } else {
                if (!put_wstr_probed(cls_buf, mc.szClass, ansi)) return false;
                hdr.cls_bytes = (uint32_t)cls_buf.size();
            }
        }
        if (mc.szTitle) {
            if (!put_wstr_probed(title_buf, mc.szTitle, ansi)) return false;
            hdr.title_bytes = (uint32_t)title_buf.size();
        }
        size_t total = 0;
        if (!tt::checked_add(sizeof hdr, cls_buf.size(), &total) ||
            !tt::checked_add(total, title_buf.size(), &total) ||
            !tt::checked_add(data.size(), total, &total) ||
            !tt::try_vec_grow(data, total)) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return false;
        }
        put(data, &hdr, sizeof hdr);
        if (!cls_buf.empty()) put(data, cls_buf.data(), cls_buf.size());
        if (!title_buf.empty()) put(data, title_buf.data(), title_buf.size());
        break;
    }
    }
    if (kind == MK_RAW) req.from = from ? from : 2;
    if (!direct_send) { send_ptr = data.data(); send_len = data.size(); }
    if (!xm_call_try(h, &req, send_ptr, send_len, &rep, &out, flags, timeout)) return false;
    LRESULT r = (LRESULT)rep.result;
    const WCHAR *txt = (const WCHAR *)out.data();
    size_t raw_nt = out.size() / 2;
    int nt = raw_nt > (size_t)INT_MAX ? INT_MAX : (int)raw_nt;
    switch (kind) {
    case MK_TEXT_OUT: r = text_back(txt, nt, (void *)lp, (int)wp, ansi, true); break;
    case MK_LBTEXT_OUT: {
        if (r < 0) break;
        if (rep.flags & XMF_ITEMDATA) {   /* a box without strings: its item data, as wide as our pointers */
            if (out.size() != 8) { r = -1; break; }
            uint64_t v; memcpy(&v, out.data(), 8);
            ULONG_PTR pv = (ULONG_PTR)v;
            if (!tt_poke_copy((void *)lp, &pv, sizeof pv)) { tt_set_last_error(ERROR_NOACCESS_); return false; }
            r = (LRESULT)sizeof(ULONG_PTR);
            break;
        }
        /* never more than the receiver said it wrote: the buffer holds the item (GETTEXTLEN + 1, the caller's
         * part of the contract), not whatever another process sends */
        if ((size_t)nt > (size_t)r) nt = (int)r;
        int cap = ansi ? (nt > (INT_MAX - 1) / 3 ? INT_MAX : nt * 3 + 1)
                       : (nt >= INT_MAX ? INT_MAX : nt + 1);
        r = text_back(txt, nt, (void *)lp, cap, ansi, true);
        break;
    }
    case MK_EMLINE: r = text_back(txt, nt, (void *)lp, (int)req.arg[0], ansi, false); break;
    case MK_WINDOWPOS:
        if (out.size() == sizeof(xm_wpos)) {
            WINDOWPOS wp_out = {};
            wpos_in((const xm_wpos *)out.data(), &wp_out);
            if (!tt_poke_copy((void *)lp, &wp_out, sizeof wp_out)) { tt_set_last_error(ERROR_NOACCESS_); return false; }
        }
        break;
    case MK_FIXED:
        if ((fixed & XF_OUT) && out.size() == (fixed & 0xFFFF)) {
            size_t fsz = fixed & 0xFFFFu;
            if (fsz && !tt_poke_copy((void *)lp, out.data(), fsz)) { tt_set_last_error(ERROR_NOACCESS_); return false; }
        }
        break;
    case MK_NCCALC:
        if (wp && out.size() == 48 + sizeof(xm_wpos)) {
            NCCALCSIZE_PARAMS_ ncp;
            if (!tt_peek_copy(&ncp, (const void *)lp, sizeof ncp)) { tt_set_last_error(ERROR_NOACCESS_); return false; }
            /* Probe both rgrc and lppos_ before writing either so an unwritable lppos_ never clobbers rgrc. */
            if (!tt_mem_writable((void *)lp, 48u) ||
                (ncp.lppos_ && !tt_mem_writable((void *)ncp.lppos_, sizeof(WINDOWPOS)))) {
                tt_set_last_error(ERROR_NOACCESS_);
                return false;
            }
            if (!tt_poke_copy((void *)lp, out.data(), 48u)) { tt_set_last_error(ERROR_NOACCESS_); return false; }
            if (ncp.lppos_) {
                WINDOWPOS wp_out = {};
                wpos_in((const xm_wpos *)(out.data() + 48), &wp_out);
                if (!tt_poke_copy((void *)ncp.lppos_, &wp_out, sizeof wp_out)) { tt_set_last_error(ERROR_NOACCESS_); return false; }
            }
        } else if (!wp && out.size() == 16) {
            if (!tt_poke_copy((void *)lp, out.data(), 16u)) { tt_set_last_error(ERROR_NOACCESS_); return false; }
        }
        break;
    case MK_GETSEL:
        if (out.size() == 8) {
            if ((wp && !tt_mem_writable((void *)wp, 4u)) || (lp && !tt_mem_writable((void *)lp, 4u))) {
                tt_set_last_error(ERROR_NOACCESS_);
                return false;
            }
            if (wp && !tt_poke_copy((void *)wp, out.data(), 4u)) { tt_set_last_error(ERROR_NOACCESS_); return false; }
            if (lp && !tt_poke_copy((void *)lp, out.data() + 4, 4u)) { tt_set_last_error(ERROR_NOACCESS_); return false; }
        }
        break;
    case MK_ARRAY_OUT:
        if (r > 0 && out.size() % 4 == 0) {
            size_t k = out.size() / 4;
            if (k > (size_t)(UINT)wp) k = (UINT)wp;
            if (k > (size_t)r) k = (size_t)r;
            if (k && !tt_poke_copy((void *)lp, out.data(), k * 4)) { tt_set_last_error(ERROR_NOACCESS_); return false; }
        }
        break;
    }
    *res = r;
    return true;
}

/* the receiver's side: the marshaled parameters rebuilt in the allocation of the sent message. false:
 * refused (*err): the request does not fit the message (H1: such requests had lParam dereferenced as the
 * sender's raw address, and WM_SETTEXT with any address read our memory into the title) */
struct xm_built { tt_sent *s; int kind; size_t cap; };
static LRESULT lbtext_run(tt_sent *s);
static bool item_data_box(tt_window *w, UINT m)
{
    bool lb = (m >= 0x0180 && m <= 0x01A2), cb = (m >= 0x0140 && m <= 0x0158);
    if ((!lb && !cb) || m == 0x018D || m == 0x0145 || m == 0x0196) return false;   /* LB_DIR, CB_DIR, LB_ADDFILE always take a path */
    return (w->style & 0x30 /* OWNERDRAWFIXED | OWNERDRAWVARIABLE */) && !(w->style & (lb ? 0x40u : 0x200u) /* HASSTRINGS */);
}
static bool xm_build(const tt_xm_hdr *q, const uint8_t *d, size_t n, tt_window *w, xm_built *b, DWORD *err)
{
    uint32_t fixed = 0;
    int kind = xm_kind(q->msg, (WPARAM)q->wp, &fixed);
    *err = ERROR_INVALID_PARAMETER;
    if (kind == MK_REFUSE) { *err = 1159 /* ERROR_MESSAGE_SYNC_ONLY */; return false; }
    if (q->msg == 0x0229 && q->wp) return false;   /* WM_MDIGETACTIVE: wParam unused, never an address */
    bool set = kind == MK_GETSEL ? (q->wp || q->lp) : q->lp != 0;
    if (kind == MK_STR_IN && !n && q->lp && item_data_box(w, q->msg)) { kind = MK_RAW; }   /* item data: a value, decided by our own style */
    else if (kind != MK_RAW && !set) { if (n) return false; kind = MK_RAW; }   /* no parameter: nothing to rebuild (lParam 0) */
    size_t extra = 0, cap = 0;
    switch (kind) {
    case MK_RAW: if (n) return false; break;
    case MK_STR_IN: case MK_STR_OPT: if (!n || n % 2 || ((const WCHAR *)d)[n / 2 - 1]) return false; extra = n; break;
    case MK_TEXT_OUT: case MK_EMLINE:
        if (n) return false;
        cap = (size_t)q->arg[0];
        if (kind == MK_EMLINE && cap > 0xFFFFu) cap = 0xFFFFu;
        else if (cap > XM_MAX_CHARS) cap = XM_MAX_CHARS;
        if (kind == MK_TEXT_OUT && cap > 65536u) {
            /* Bound huge caller buffer claims (e.g. wParam=0x7FFFFFFF) via actual length on window thread */
            break;
        }
        if (!tt::checked_add(cap, (size_t)2u, &extra) || !tt::checked_mul(extra, (size_t)2u, &extra)) { *err = ERROR_NOT_ENOUGH_MEMORY; return false; }
        break;
    case MK_LBTEXT_OUT: if (n) return false; break;   /* the buffer is made on the window's thread (lbtext_run) */
    case MK_COPYDATA:
        if (!(q->arg[1] & (1ull << 32)) || n != (size_t)(uint32_t)q->arg[1]) return false;
        if (!tt::checked_add(sizeof(COPYDATASTRUCT_), n, &extra)) { *err = ERROR_NOT_ENOUGH_MEMORY; return false; }
        break;
    case MK_WINDOWPOS: if (n != sizeof(xm_wpos)) return false; extra = sizeof(WINDOWPOS); break;
    case MK_FIXED: if (n != (fixed & 0xFFFF)) return false; extra = n; break;
    /* NCCALCSIZE_PARAMS when wParam is set, a RECT when not: the payload says the same (H1: a RECT handed over as
     * NCCALCSIZE_PARAMS was read and written past its end, and the reply followed a garbage lppos) */
    case MK_NCCALC:
        if (q->wp ? n != 48 + sizeof(xm_wpos) : n != 16) return false;
        extra = q->wp ? sizeof(NCCALCSIZE_PARAMS_) + sizeof(WINDOWPOS) : 16; break;
    case MK_GETSEL: if (n) return false; extra = 8; break;
    /* the count in full width (R4: (UINT)wp * 4 wrapped in a 32-bit receiver, and a 64-bit one kept the high half
     * in wParam): the procedure gets exactly the count the payload holds */
    case MK_ARRAY_IN: {
        size_t abytes = 0;
        if (q->wp > UINT32_MAX / 4u || !tt::checked_mul((size_t)q->wp, (size_t)4u, &abytes) || n != abytes) return false;
        cap = (size_t)q->wp; extra = n; break;
    }
    case MK_ARRAY_OUT: {
        if (n) return false;
        cap = q->wp > UINT32_MAX / 4u - 1u ? (size_t)(UINT32_MAX / 4u - 1u) : (size_t)q->wp;
        if (cap > 65536u) break;   /* sized dynamically via LB_GETSELCOUNT on window thread */
        if (!tt::checked_add(cap, (size_t)1u, &extra) || !tt::checked_mul(extra, (size_t)4u, &extra)) { *err = ERROR_NOT_ENOUGH_MEMORY; return false; }
        break;
    }
    case MK_MSG_IN: if (n != sizeof(xm_msgw)) return false; extra = sizeof(MSG); break;
    case MK_DEVBCAST: { uint32_t sz; if (n < 12 || n > UINT32_MAX) return false; memcpy(&sz, d, 4); if (sz != n) return false; extra = n; break; }
    case MK_MDICREATE: {
        if (n < sizeof(xm_mdicreate)) return false;
        xm_mdicreate hdr; memcpy(&hdr, d, sizeof hdr);
        if (hdr.cls_bytes == 0xFFFFFFFFu && hdr.cls_atom > 0xFFFFu) return false;
        size_t cb = (hdr.cls_bytes == 0xFFFFFFFFu) ? 0u : (size_t)hdr.cls_bytes;
        size_t tb = (size_t)hdr.title_bytes;
        if (cb > n - sizeof hdr || tb > n - sizeof hdr - cb || sizeof hdr + cb + tb != n) return false;
        if (cb) {
            if (cb % 2) return false;
            WCHAR nul = 1; memcpy(&nul, d + sizeof hdr + cb - sizeof nul, sizeof nul);
            if (nul) return false;
        }
        if (tb) {
            if (tb % 2) return false;
            WCHAR nul = 1; memcpy(&nul, d + sizeof hdr + cb + tb - sizeof nul, sizeof nul);
            if (nul) return false;
        }
        extra = sizeof(MDICREATESTRUCTW_) + cb + tb;
        break;
    }
    }
    size_t alloc_sz = 0;
    if (!tt::checked_add(sizeof(tt_sent) + 16u, extra, &alloc_sz)) { *err = ERROR_NOT_ENOUGH_MEMORY; return false; }
    tt_sent *s = (tt_sent *)calloc(1, alloc_sz);
    if (!s) { *err = ERROR_NOT_ENOUGH_MEMORY; return false; }
    uint8_t *x = (uint8_t *)(s + 1);
    x += (16 - ((uintptr_t)x & 15)) & 15;
    s->hwnd = (HWND)(uintptr_t)q->hwnd; s->msg = q->msg; s->from = (uint8_t)(q->from == 1 ? 1 : 2);
    s->w = (WPARAM)q->wp; s->l = kind == MK_RAW ? (LPARAM)(intptr_t)(int64_t)q->lp : 0;   /* never the sender's address for a marshaled kind */
    switch (kind) {
    case MK_STR_IN: case MK_STR_OPT: memcpy(x, d, n); s->l = (LPARAM)x; break;
    case MK_TEXT_OUT:
        if (cap > 65536u) {
            s->w = (WPARAM)cap;
            s->run = [](tt_sent *ts) -> LRESULT {
                tt_window *tw = tt_window_get(ts->hwnd);
                if (!tw) return 0;
                size_t want = (size_t)ts->w;
                size_t alloc_cap = 0;
                if (ts->msg == 0x000D /* WM_GETTEXT */) {
                    LRESULT len = call_wndproc_from(tw, 0x000E /* WM_GETTEXTLENGTH */, 0, 0, true, MAP_SEND);
                    if (len > 0) alloc_cap = std::min<size_t>(want, (size_t)len + 1u);
                }
                WCHAR *buf = nullptr;
                auto try_alloc = [&](size_t c) -> bool {
                    size_t bytes = 0;
                    if (!tt::checked_add(c, (size_t)2u, &bytes) || !tt::checked_mul(bytes, sizeof(WCHAR), &bytes)) return false;
                    buf = (WCHAR *)calloc(1, bytes);
                    if (!buf) return false;
                    alloc_cap = c;
                    return true;
                };
                if (alloc_cap > 0) {
                    if (!try_alloc(alloc_cap)) return 0;
                } else {
                    /* Custom WndProc without WM_GETTEXTLENGTH (or WM_ASKCBFORMATNAME): honor explicit bounded want,
                     * falling back to 65536 only for huge sentinel claims (e.g. wParam=0x7FFFFFFF) or OOM. */
                    size_t direct = want <= (32u << 20) ? want : 65536u;
                    if (!try_alloc(direct) && (direct <= 65536u || !try_alloc(65536u))) return 0;
                }
                tt::UnwindUndo free_buf(buf, [](void *p) { free(p); });
                LRESULT r = call_wndproc_from(tw, ts->msg, (WPARAM)alloc_cap, (LPARAM)buf, true, MAP_SEND);
                free_buf.end();
                ts->xbuf = buf;
                ts->arg[0] = alloc_cap;
                return r;
            };
        } else {
            s->l = (LPARAM)x; s->w = (WPARAM)cap;
        }
        break;
    case MK_LBTEXT_OUT: s->run = lbtext_run; break;
    case MK_EMLINE: { uint16_t c = cap > 0xFFFF ? 0xFFFF : (uint16_t)cap; memcpy(x, &c, 2); s->l = (LPARAM)x; break; }
    case MK_COPYDATA: {
        COPYDATASTRUCT_ *c = (COPYDATASTRUCT_ *)x;
        uint32_t cb = (uint32_t)n;
        c->dwData = (ULONG_PTR)q->arg[0]; c->cbData = cb; c->lpData = cb ? x + sizeof *c : NULL;
        if (cb) memcpy(x + sizeof *c, d, cb);
        s->l = (LPARAM)c;
        break;
    }
    case MK_WINDOWPOS: wpos_in((const xm_wpos *)d, (WINDOWPOS *)x); s->l = (LPARAM)x; break;
    case MK_FIXED: case MK_DEVBCAST: memcpy(x, d, n); s->l = (LPARAM)x; break;
    case MK_ARRAY_IN: if (n) memcpy(x, d, n); s->w = (WPARAM)cap; s->l = (LPARAM)x; break;
    case MK_NCCALC:
        if (!q->wp) { memcpy(x, d, 16); s->l = (LPARAM)x; }
        else { NCCALCSIZE_PARAMS_ *p = (NCCALCSIZE_PARAMS_ *)x; memcpy(p->rgrc, d, 48); p->lppos_ = (WINDOWPOS *)(x + sizeof *p); wpos_in((const xm_wpos *)(d + 48), ((WINDOWPOS *)p->lppos_)); s->l = (LPARAM)p; }
        break;
    case MK_GETSEL: s->w = q->wp ? (WPARAM)x : 0; s->l = q->lp ? (LPARAM)(x + 4) : 0; break;
    case MK_ARRAY_OUT:
        if (cap > 65536u) {
            s->w = (WPARAM)cap;
            s->run = [](tt_sent *ts) -> LRESULT {
                tt_window *tw = tt_window_get(ts->hwnd);
                if (!tw) return -1;
                size_t want = (size_t)ts->w;
                LRESULT sc = call_wndproc_from(tw, 0x0190 /* LB_GETSELCOUNT */, 0, 0, true, MAP_SEND);
                if (sc < 0) return sc;
                size_t alloc_cap = (size_t)sc < want ? (size_t)sc : want;
                size_t bytes = 0;
                if (!tt::checked_add(alloc_cap, (size_t)1u, &bytes) || !tt::checked_mul(bytes, (size_t)4u, &bytes)) return -1;
                void *buf = calloc(1, bytes);
                if (!buf) return -1;
                tt::UnwindUndo free_buf(buf, [](void *p) { free(p); });
                LRESULT r = call_wndproc_from(tw, ts->msg, (WPARAM)alloc_cap, (LPARAM)buf, true, MAP_SEND);
                free_buf.end();
                ts->xbuf = buf;
                ts->arg[0] = alloc_cap;
                return r;
            };
        } else {
            s->w = (WPARAM)cap; s->l = (LPARAM)x;
        }
        break;
    case MK_MSG_IN: {
        xm_msgw g; memcpy(&g, d, sizeof g);
        MSG *m = (MSG *)x;
        m->hwnd = (HWND)(uintptr_t)g.hwnd; m->message = g.message; m->wParam = (WPARAM)g.wp; m->lParam = (LPARAM)(intptr_t)(int64_t)g.lp;
        m->time = g.time; m->pt.x = g.x; m->pt.y = g.y;
        s->l = (LPARAM)m;
        break;
    }
    case MK_MDICREATE: {
        xm_mdicreate hdr; memcpy(&hdr, d, sizeof hdr);
        size_t cb = (hdr.cls_bytes == 0xFFFFFFFFu) ? 0u : (size_t)hdr.cls_bytes;
        size_t tb = (size_t)hdr.title_bytes;
        MDICREATESTRUCTW_ *mc = (MDICREATESTRUCTW_ *)x;
        uint8_t *strp = x + sizeof *mc;
        if (hdr.cls_bytes == 0xFFFFFFFFu) {
            mc->szClass = (const void *)(uintptr_t)hdr.cls_atom;
        } else if (cb) {
            memcpy(strp, d + sizeof hdr, cb);
            mc->szClass = strp;
            strp += cb;
        } else {
            mc->szClass = NULL;
        }
        if (tb) {
            memcpy(strp, d + sizeof hdr + cb, tb);
            mc->szTitle = strp;
        } else {
            mc->szTitle = NULL;
        }
        mc->hOwner = (HANDLE)(uintptr_t)hdr.hOwner;
        mc->x = hdr.x; mc->y = hdr.y; mc->cx = hdr.cx; mc->cy = hdr.cy;
        mc->style = hdr.style;
        mc->lParam = (LPARAM)(intptr_t)(int64_t)hdr.lParam;
        s->l = (LPARAM)mc;
        break;
    }
    }
    b->s = s; b->kind = kind; b->cap = kind == MK_FIXED ? fixed : cap;
    return true;
}
static void xm_reply_data(const tt_sent *s, int kind, size_t cap, tt::TryBuf *out, uint32_t *flags)
{
    switch (kind) {
    case MK_TEXT_OUT: case MK_EMLINE: {
        const WCHAR *t = (kind == MK_TEXT_OUT && s->xbuf) ? (const WCHAR *)s->xbuf : (const WCHAR *)s->l;
        size_t tcap = (kind == MK_TEXT_OUT && s->xbuf) ? (size_t)s->arg[0] : cap;
        if (!t || (intptr_t)s->result < 0) break;
        size_t k = (size_t)s->result;
        if (kind != MK_EMLINE) { size_t z = 0; while (z < tcap + 1 && t[z]) z++; if (k > z) k = z; }   /* what is really there */
        if (k > tcap) k = tcap;
        out->append(t, k * 2);
        break;
    }
    case MK_LBTEXT_OUT:   /* lbtext_run's: the item data, or the text (xcap units) */
        if ((intptr_t)s->result < 0 || !s->xbuf) break;
        if (s->arg[1]) { *flags |= XMF_ITEMDATA; out->append(s->xbuf, 8); }
        else out->append(s->xbuf, (size_t)s->arg[0] * 2);
        break;
    case MK_WINDOWPOS: { xm_wpos o; wpos_out((const WINDOWPOS *)s->l, &o); out->append(&o, sizeof o); break; }
    case MK_FIXED: if (cap & XF_OUT) out->append((const void *)s->l, cap & 0xFFFF); break;
    case MK_NCCALC:
        if (s->w) { const NCCALCSIZE_PARAMS_ *p = (const NCCALCSIZE_PARAMS_ *)s->l; out->append(p->rgrc, 48); xm_wpos o; wpos_out((const WINDOWPOS *)p->lppos_, &o); out->append(&o, sizeof o); }
        else out->append((const void *)s->l, 16);
        break;
    case MK_GETSEL: { uint8_t z[8] = {}; if (s->w) memcpy(z, (const void *)s->w, 4); if (s->l) memcpy(z + 4, (const void *)s->l, 4); out->append(z, 8); break; }
    case MK_ARRAY_OUT: {
        const void *arr = s->xbuf ? s->xbuf : (const void *)s->l;
        size_t acap = s->xbuf ? (size_t)s->arg[0] : cap;
        if (arr && (intptr_t)s->result > 0) { size_t k = (size_t)s->result; if (k > acap) k = acap; out->append(arr, k * 4); }
        break;
    }
    }
}
/* LB_GETTEXT / CB_GETLBTEXT of another process, on the window's thread: the length asked here, the buffer
 * made to fit it, both in one go (H2: the sender asked the length in a round trip of its own and the
 * receiver trusted the size it then claimed: a heap overflow with a crafted size, or with an item that grew
 * in between). A box that keeps no strings gives its item data, as on Windows. xbuf: the text or the data;
 * arg[0]: its length in units; arg[1]: 1 for item data */
static LRESULT lbtext_run(tt_sent *s)
{
    tt_window *w = tt_window_get(s->hwnd);
    if (!w) return -1;
    bool lb = s->msg == 0x0189;
    if (item_data_box(w, lb ? 0x0180 : 0x0143)) {
        uint64_t *v = (uint64_t *)calloc(1, 16);
        if (!v) return -1;
        tt::UnwindUndo free_v(v, [](void *p) { free(p); });
        LRESULT r = call_wndproc_from(w, s->msg, s->w, (LPARAM)v, true, MAP_SEND);
        free_v.end();
        if (r >= 0) { s->xbuf = v; s->arg[1] = 1; }   /* (zero-extended: calloc) */
        else free(v);
        return r;
    }
    tt::ItemText t([&](UINT m, WPARAM wp, LPARAM lp) { return call_wndproc_from(w, m, wp, lp, true, MAP_SEND); }, s->msg, s->w, true, XM_MAX_CHARS);
    if (!t.data) return t.len < 0 ? t.len : -1;
    if (t.r < 0) return t.r;
    size_t k = std::min<size_t>(tt_wcslen((const WCHAR *)t.data), (size_t)t.r);   /* what is really there */
    if (!(s->xbuf = malloc(k * 2 + 1))) return -1;
    memcpy(s->xbuf, t.data, k * 2);
    s->arg[0] = k;
    return t.r;
}
/* the answer to another process's SEND / CALL, on the thread that ran it. It never waits for a sender that
 * does not read (M3: a full socket blocked the window's thread for good): the reply then goes to the
 * connection's thread, which sends it */
enum { XC_SCROLL_SET = 100, XC_SCROLL_SHOW = 101, XC_SCROLL_ENABLE = 102, XC_PRINTWINDOW = 103 };
static LRESULT xc_run(tt_sent *s);
void tt_user32::xm_answer(tt_sent *s, DWORD status)
{
    tt_xm_hdr r = {};
    r.op = s->run == xc_run ? XM_CALL : XM_SEND; r.hwnd = (uint32_t)(uintptr_t)s->hwnd; r.msg = s->msg;
    r.result = (uint64_t)(int64_t)s->result; r.status = status;
    tt::TryBuf out;
    const void *send_p = nullptr;
    size_t send_n = 0;
    if (status) { }
    else if (s->run != xc_run) { xm_reply_data(s, s->xkind, s->xcap, &out, &r.flags); send_p = out.data(); send_n = out.size(); }
    else if (s->msg == XC_PRINTWINDOW && s->xbuf && s->arg[0]) { send_p = s->xbuf; send_n = (size_t)s->arg[0]; }
    int sent = tt_xm_send(s->xsock - 1, &r, send_p, send_n, true);
    if (sent >= 0) { free(s->xbuf); s->xbuf = NULL; return; }   /* sent, or a sender that is gone: nothing to tell */
    size_t pend_sz = 0;
    uint8_t *p = tt::checked_add(sizeof r, send_n, &pend_sz) ? (uint8_t *)malloc(pend_sz) : nullptr;
    if (p) {
        memcpy(p, &r, sizeof r);
        if (send_n) memcpy(p + sizeof r, send_p, send_n);
        s->xpend = p; s->xpend_n = pend_sz;
    }
    free(s->xbuf); s->xbuf = NULL;
}
/* queue s to w's thread and wait for it (a native thread); false: the window or its
 * thread went away, or the sender closed the connection (gave up): s is abandoned (or freed) then */
static bool xm_run_wait(tt_window *w, tt_sent *s, int sock, uint32_t timeout)
{
    s->kind = SENT_WAIT; s->sender = NULL; s->xsock = sock + 1;
    __atomic_store_n(&s->xrefs, 2u, __ATOMIC_RELEASE);   /* 1 for xm_run_wait/tt_user_xm_serve, 1 for the receiving thread (process_sent, sent_drop) */
    tt_thread *const receiver = w->thread;
    if (!queue_sent(receiver, s)) { free(s); return false; }
    /* The receiving thread sends the reply itself, also when the window or the thread goes (sent_drop); this thread has to hear of that
     * and of a sender that hangs up (it gave up or was killed). No single wait sees both, so: until the sender's time is up, at most a
     * second, for the answer; after that on the socket, where the sender's next request or its end arrives (bug: a look every
     * 20 ms). The slow look once a second there is for a message that took longer and has no next one: its memory is
     * freed, and a reply that found the socket full is sent. */
    bool on_socket = false;
    for (;;) {
        int d = __atomic_load_n(&s->done, __ATOMIC_ACQUIRE);
        if (d == 1) return true;
        if (d == 3) { tt_futex_wait((uint32_t *)&s->done, 3, NULL); continue; }   /* being answered */
        /* they may have gone before the message was queued. A window its own handler destroys still answers (M5) */
        bool gone = (tt_window_get(s->hwnd) != w && !__atomic_load_n(&s->started, __ATOMIC_ACQUIRE)) || __atomic_load_n(&receiver->finished, __ATOMIC_ACQUIRE);
        if (!gone && !on_socket) {
            uint32_t ms = std::min(timeout, 1000u);
            struct timespec ts = { (time_t)(ms / 1000), (long)(ms % 1000) * 1000000L };
            tt_futex_wait((uint32_t *)&s->done, 0, &ts);
            on_socket = true;
            continue;
        }
        if (!gone) {
            pollfd p = { sock, POLLIN | POLLRDHUP, 0 };
            if (tt_poll_eintr(&p, 1, 1000) <= 0) continue;
            gone = (p.revents & (POLLRDHUP | POLLHUP | POLLERR)) != 0;
            if (!gone) {   /* the next request: this one is answered; or a peer that does not wait for its answer */
                struct timespec ts = { 1, 0 };
                tt_futex_wait((uint32_t *)&s->done, 0, &ts);
                continue;
            }
        }
        if (sent_abandon(s)) { sent_xunref(s); return false; }
    }
}
extern "C" bool tt_scrollbar_xquery(HWND h, uint32_t kind, uint32_t bar_or_obj, uint32_t fmask, void *out_buf, size_t *out_len, DWORD *err);
extern "C" LRESULT tt_scrollbar_xcall(HWND h, uint32_t op, uint32_t wp, uint32_t lp, uint64_t a0, uint64_t a1);
extern "C" const char *tt_lookup_real_class(HWND h);
struct xm_print_hdr { int32_t w, h; };
static_assert(sizeof(xm_print_hdr) == 8, "xm_print_hdr layout");

bool tt_user32::xproc_print_window(HWND h, HDC dc, UINT flags)
{
    tt_xm_hdr req = {}, rep = {};
    req.op = XM_CALL; req.msg = XC_PRINTWINDOW; req.wp = flags;
    tt::Box<tt::TryBuf> buf_box;
    if (!buf_box.p) return false;
    tt::TryBuf &buf = *buf_box.p;
    if (!xm_call_try(h, &req, NULL, 0, &rep, &buf, 0, XM_NO_TIMEOUT)) return false;
    if (!rep.result) return false;
    if (buf.size() >= sizeof(xm_print_hdr)) {
        xm_print_hdr hdr = {};
        memcpy(&hdr, buf.data(), sizeof hdr);
        if (hdr.w > 0 && hdr.h > 0) {
            uint64_t bytes = (uint64_t)(uint32_t)hdr.w * (uint32_t)hdr.h * 4u;
            if (bytes <= buf.size() - sizeof hdr) {
                struct { DWORD sz; LONG w, h; WORD planes, bpp; DWORD comp, img; LONG xppm, yppm; DWORD used, imp; } bmi = {
                    40u, hdr.w, -hdr.h, 1, 32, 0, (DWORD)bytes, 0, 0, 0, 0
                };
                typedef int (WINAPI *sditd_t)(HDC, int, int, DWORD, DWORD, int, int, UINT, UINT, const void *, const void *, UINT);
                if (auto pSditd = (sditd_t)XPROC_BUILTIN("gdi32", "SetDIBitsToDevice"))
                    pSditd(dc, 0, 0, (DWORD)hdr.w, (DWORD)hdr.h, 0, 0, 0, (UINT)hdr.h, (const uint8_t *)buf.data() + sizeof hdr, &bmi, 0 /* DIB_RGB_COLORS */);
            }
        }
    }
    return true;
}

bool tt_user32::xproc_get_placement(HWND h, xm_placement *out)
{
    if (!out) return false;
    tt_xm_hdr req = {}, rep = {};
    req.op = XM_QUERY; req.msg = 4;
    tt::Box<std::vector<uint8_t>> buf_box;
    if (!buf_box.p) return false;
    if (!xm_call(h, &req, NULL, 0, &rep, buf_box.p, 0, XM_NO_TIMEOUT)) return false;
    if (buf_box.p->size() < sizeof *out) return false;
    memcpy(out, buf_box.p->data(), sizeof *out);
    return true;
}

extern "C" bool tt_xproc_real_class(HWND h, char *out, size_t cap)
{
    if (!out || cap < 2) return false;
    tt_xm_hdr req = {}, rep = {};
    req.op = XM_QUERY; req.msg = 3;
    tt::Box<std::vector<uint8_t>> buf_box;
    if (!buf_box.p) return false;
    if (!xm_call(h, &req, NULL, 0, &rep, buf_box.p, 0, XM_NO_TIMEOUT)) return false;
    size_t n = buf_box.p->size();
    if (n >= cap) n = cap - 1;
    if (n) memcpy(out, buf_box.p->data(), n);
    out[n] = 0;
    return true;
}

extern "C" bool tt_xproc_scroll_query(HWND h, uint32_t kind, uint32_t bar_or_obj, uint32_t fmask, void *out_buf, size_t out_cap)
{
    tt_xm_hdr req = {}, rep = {};
    req.op = XM_QUERY; req.msg = kind; req.wp = bar_or_obj; req.lp = fmask;
    tt::Box<std::vector<uint8_t>> out_box;
    if (!out_box.p) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return false; }
    if (!xm_call(h, &req, NULL, 0, &rep, out_box.p, 0, XM_NO_TIMEOUT)) return false;
    if (out_box.p->size() < out_cap) { tt_set_last_error(ERROR_INVALID_PARAMETER); return false; }
    memcpy(out_buf, out_box.p->data(), out_cap);
    return true;
}

extern "C" bool tt_xproc_scroll_call(HWND h, uint32_t op, uint32_t wp, uint32_t lp, uint64_t a0, uint64_t a1, LRESULT *res)
{
    return xcall(h, XC_SCROLL_SET + (op - 1), wp, lp, a0, a1, res, false);
}

/* XM_CALL operations, on the window's thread */
static int xc_setlong_size(uint64_t arg) { return arg == sizeof(LONG) ? (int)sizeof(LONG) : (int)sizeof(LONG_PTR); }   /* 4: SetWindowLong, else SetWindowLongPtr */
static LRESULT xc_run(tt_sent *s)
{
    switch (s->msg) {
    /* HWNDs are 32-bit values: sign-extended, so HWND_MESSAGE (-3) of a 32-bit sender is -3 here too (L4:
     * it arrived as 0xFFFFFFFD in a 64-bit process, and SetParent failed) */
    case XC_SETPARENT: return (LRESULT)tt_SetParent(s->hwnd, (HWND)(intptr_t)(int32_t)s->w);
    case XC_SETWINDOWPOS: return tt_SetWindowPos(s->hwnd, (HWND)(intptr_t)(int32_t)s->w, (int32_t)s->arg[0], (int32_t)(s->arg[0] >> 32), (int32_t)s->arg[1], (int32_t)(s->arg[1] >> 32), (UINT)s->l);
    case XC_SHOWWINDOW: return tt_ShowWindow(s->hwnd, (int)s->w);
    case XC_ENABLE: return tt_EnableWindow(s->hwnd, (BOOL)s->w);
    case XC_SETLONG: return set_window_long(s->hwnd, (int)(int32_t)s->w, (LONG_PTR)s->l, true, (unsigned)xc_setlong_size(s->arg[0]));
    case XC_DESTROY: { tt_window *w = tt_window_get(s->hwnd); return w ? destroy_window(w, s->l ? DESTROY_WITH_PARENT : s->w && !w->first_child ? DESTROY_QUIET : DESTROY_CALL) : 0; }
    case XC_SETFOCUS: return (LRESULT)tt_SetFocus(s->hwnd);
    case XC_SCROLL_SET: case XC_SCROLL_SHOW: case XC_SCROLL_ENABLE:
        return tt_scrollbar_xcall(s->hwnd, (uint32_t)(s->msg - XC_SCROLL_SET + 1), (uint32_t)s->w, (uint32_t)s->l, s->arg[0], s->arg[1]);
    case XC_PRINTWINDOW: {
        tt_window *w = tt_window_get(s->hwnd);
        if (!w || w->destroyed) return FALSE;
        UINT flags = (UINT)s->w;
        bool client_only = (flags & 1u /* PW_CLIENTONLY */) != 0;
        int rw = client_only ? (w->client.right - w->client.left) : (w->rect.right - w->rect.left);
        int rh = client_only ? (w->client.bottom - w->client.top) : (w->rect.bottom - w->rect.top);
        if (rw < 0) rw = 0;
        if (rh < 0) rh = 0;
        uint64_t pix_bytes = (uint64_t)(uint32_t)rw * (uint32_t)rh * 4u;
        if (pix_bytes > (uint64_t)(UINT32_MAX - sizeof(xm_print_hdr))) return FALSE;
        typedef HDC (WINAPI *ccdc_t)(HDC);
        typedef BOOL (WINAPI *ddc_t)(HDC);
        typedef HANDLE (WINAPI *cdibs_t)(HDC, const void *, UINT, void **, HANDLE, DWORD);
        typedef HANDLE (WINAPI *so_t)(HDC, HANDLE);
        typedef BOOL (WINAPI *do_t)(HANDLE);
        typedef BOOL (WINAPI *pw_t)(HWND, HDC, UINT);
        auto pCcdc = (ccdc_t)XPROC_BUILTIN("gdi32", "CreateCompatibleDC");
        auto pDdc = (ddc_t)XPROC_BUILTIN("gdi32", "DeleteDC");
        auto pCdibs = (cdibs_t)XPROC_BUILTIN("gdi32", "CreateDIBSection");
        auto pSo = (so_t)XPROC_BUILTIN("gdi32", "SelectObject");
        auto pDo = (do_t)XPROC_BUILTIN("gdi32", "DeleteObject");
        auto pPw = (pw_t)XPROC_BUILTIN("user32", "PrintWindow");
        if (!pCcdc || !pDdc || !pCdibs || !pSo || !pDo || !pPw) return FALSE;
        HDC mdc = pCcdc(NULL);
        if (!mdc) return FALSE;
        int bw = rw > 0 ? rw : 1, bh = rh > 0 ? rh : 1;
        struct { DWORD sz; LONG w, h; WORD planes, bpp; DWORD comp, img; LONG xppm, yppm; DWORD used, imp; } bmi = {
            40u, bw, -bh, 1, 32, 0, (DWORD)((uint64_t)bw * (uint64_t)bh * 4u), 0, 0, 0, 0
        };
        void *bits = nullptr;
        HANDLE bmp = pCdibs(mdc, &bmi, 0 /* DIB_RGB_COLORS */, &bits, NULL, 0);
        if (!bmp || !bits) { if (bmp) pDo(bmp); pDdc(mdc); return FALSE; }
        HANDLE old = pSo(mdc, bmp);
        struct pw_gdi { HDC mdc; HANDLE bmp, old; so_t pSo; do_t pDo; ddc_t pDdc; };
        auto *gdi = new (std::nothrow) pw_gdi{ mdc, bmp, old, pSo, pDo, pDdc };
        if (!gdi) { pSo(mdc, old); pDo(bmp); pDdc(mdc); return FALSE; }
        auto pw_cleanup = [](void *p) {
            auto *g = (pw_gdi *)p;
            g->pSo(g->mdc, g->old);
            g->pDo(g->bmp);
            g->pDdc(g->mdc);
            delete g;
        };
        tt::UnwindUndo gdi_guard(gdi, pw_cleanup);   /* at_end=false: GDI cleanup must run on owning thread */
        BOOL ok = pPw(s->hwnd, mdc, flags);
        if (ok && rw > 0 && rh > 0) {
            size_t total = sizeof(xm_print_hdr) + (size_t)pix_bytes;
            uint8_t *buf = (uint8_t *)malloc(total);
            if (buf) {
                xm_print_hdr hdr = { rw, rh };
                memcpy(buf, &hdr, sizeof hdr);
                memcpy(buf + sizeof hdr, bits, (size_t)pix_bytes);
                s->xbuf = buf;
                s->arg[0] = total;
            } else {
                ok = FALSE;
            }
        }
        gdi_guard.end();
        pw_cleanup(gdi);
        return ok;
    }
    }
    return 0;
}
/* the window indexes another process may not set: addresses of this process (Windows: ERROR_ACCESS_DENIED).
 * Checked here, not only by the sender (H1: a client writing its own packets set any window procedure) */
static bool xc_setlong_denied(tt_window *w, int idx, int size)
{
    if (idx == GWL_WNDPROC || idx == GWLP_HINSTANCE) return true;
    /* DWLP_DLGPROC of any dialog: a window whose class has the dialog's extra bytes (DLGWINDOWEXTRA), custom
     * dialog classes too, not only the stock one */
    return idx > (int)sizeof(LRESULT) - size /* stored bytes may start before it */ && idx < 2 * (int)sizeof(LRESULT) /* DWLP_DLGPROC */ && w->cls->wnd_extra >= 30 /* DLGWINDOWEXTRA */;
}
/* another process's request about our windows (xwindow.cpp, on the connection's native thread); peer: its
 * pid (SO_PEERCRED) */
static void xm_list(HWND parent, uint32_t qflags, std::vector<uint8_t> *out);
enum : uint32_t {
    /* 10 and 11 are xwindow.cpp's XM_SETFG and XM_IME (bug: XM_U32_RAWKBD was 11 too, so every key went to XM_IME's handler) */
    XM_U32_RAWKBD = 16,
    XM_U32_LL_KEY = 12,
    XM_U32_LL_MOUSE = 13,
    XM_U32_HOTKEY = 14,
    XM_U32_SENDINPUT = 15,
};
struct xm_sendinput_mouse {
    int32_t dx, dy, tx, ty;
    uint32_t data, flags, time_ms, require_hit;
    alignas(8) uint64_t extra;
};
static_assert(sizeof(xm_sendinput_mouse) == 40, "fixed 32/64-bit xm_sendinput_mouse layout");

extern "C" {
void tt_shm_fg_publish(uint32_t pid, uint32_t hwnd);
uint64_t tt_shm_fg_read(void);
void tt_shm_fg_clear_if(uint64_t expected);
int tt_shm_watch_peers(int kind, pid_t *out, int cap, bool *overflow_out);
bool tt_user_remote_raw_mouse_ex(LONG dx, LONG dy, USHORT usFlags, USHORT usButtonFlags, USHORT usButtonData,
                                 bool injected, ULONG extra, bool fg_consumed, uint32_t sender_desk_hash);
bool tt_user_remote_raw_key(uint8_t scan, bool ext, uint8_t vk, bool down, bool injected, ULONG extra, bool fg_consumed, uint32_t sender_desk_hash);
bool tt_user_remote_ll_key(UINT msg, DWORD vk, DWORD scan, DWORD flags, DWORD time_ms, uint64_t extra);
bool tt_user_remote_ll_mouse(UINT msg, LONG x, LONG y, DWORD mouse_data, DWORD flags, DWORD time_ms, uint64_t extra);
bool tt_user_remote_hotkey(uint8_t vk, UINT mods, bool repeat);
bool tt_user_remote_send_input_key(HWND target, WORD vk, WORD scan, DWORD flags, DWORD time_ms, uint64_t extra);
bool tt_user_remote_send_input_mouse(HWND target, LONG dx, LONG dy, DWORD data, DWORD flags, DWORD time_ms,
                                     uint64_t extra, LONG tx, LONG ty, bool require_hit);
}

alignas(8) uint64_t tt_user32::xproc_fg = 0;

void tt_user32::xproc_fg_clear(void)
{
    __atomic_store_n(&xproc_fg, 0ull, __ATOMIC_RELEASE);
    uint64_t sv = tt_shm_fg_read();
    if (sv && (uint32_t)(sv >> 32) != tt_self_pid()) tt_shm_fg_clear_if(sv);
}

static inline uint64_t pack_xproc_fg(pid_t p, HWND h)
{
    return ((uint64_t)(uint32_t)p << 32) | (uint32_t)(uintptr_t)h;
}

bool tt_user32::xproc_other_fg_active(HWND *out_hwnd, pid_t *out_pid)
{
    uint64_t sv = tt_shm_fg_read();
    pid_t sp = (pid_t)(uint32_t)(sv >> 32);
    HWND sh = (HWND)(uintptr_t)(uint32_t)sv;
    if (sp > 0 && sh) {
        if ((uint32_t)sp == tt_self_pid()) {
            if (tt_window_get(sh)) return false;
            tt_shm_fg_clear_if(sv);
        } else if (tt_xwin_owner(sh, NULL) == sp) {
            if (out_hwnd) *out_hwnd = sh;
            if (out_pid) *out_pid = sp;
            return true;
        } else {
            tt_shm_fg_clear_if(sv);
        }
    }
    uint64_t v = __atomic_load_n(&xproc_fg, __ATOMIC_ACQUIRE);
    pid_t p = (pid_t)(uint32_t)(v >> 32);
    HWND h = (HWND)(uintptr_t)(uint32_t)v;
    if (p > 0 && h) {
        if (tt_xwin_owner(h, NULL) == p) {
            if (out_hwnd) *out_hwnd = h;
            if (out_pid) *out_pid = p;
            return true;
        }
        __atomic_compare_exchange_n(&xproc_fg, &v, 0ull, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED);
    }
    return false;
}

static pthread_mutex_t xpeer_skip_lock = PTHREAD_MUTEX_INITIALIZER;
static struct { pid_t pid; uint64_t until_ns; } xpeer_skip[8];
static uint32_t xpeer_skip_next;
static uint32_t xpeer_skip_count;
static __thread pid_t xpeer_warm[8];
static __thread uint32_t xpeer_warm_next;

static bool xpeer_is_warm(pid_t pid)
{
    for (pid_t p : xpeer_warm) if (p == pid) return true;
    return false;
}
static void xpeer_set_warm(pid_t pid, bool on)
{
    for (pid_t &p : xpeer_warm) {
        if (p == pid) { if (!on) p = 0; return; }
    }
    if (!on) return;
    for (pid_t &p : xpeer_warm) if (!p) { p = pid; return; }
    xpeer_warm[xpeer_warm_next++ % 8] = pid;
}
static uint64_t xpeer_mono_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}
static bool xpeer_is_skipped(pid_t pid)
{
    if (!__atomic_load_n(&xpeer_skip_count, __ATOMIC_ACQUIRE)) return false;
    uint64_t now = xpeer_mono_ns();
    pthread_mutex_lock(&xpeer_skip_lock);
    bool skip = false;
    uint32_t live = 0;
    for (auto &e : xpeer_skip) {
        if (!e.pid) continue;
        if (now >= e.until_ns) { e.pid = 0; continue; }
        live++;
        if (e.pid == pid) skip = true;
    }
    __atomic_store_n(&xpeer_skip_count, live, __ATOMIC_RELEASE);
    pthread_mutex_unlock(&xpeer_skip_lock);
    return skip;
}
static void xpeer_mark_skipped(pid_t pid)
{
    uint64_t until = xpeer_mono_ns() + 3000000000ull;
    pthread_mutex_lock(&xpeer_skip_lock);
    bool placed = false;
    for (auto &e : xpeer_skip) {
        if (e.pid == pid || !e.pid) { e.pid = pid; e.until_ns = until; placed = true; break; }
    }
    if (!placed) xpeer_skip[xpeer_skip_next++ % 8] = { pid, until };
    uint32_t live = 0;
    for (const auto &e : xpeer_skip) if (e.pid) live++;
    __atomic_store_n(&xpeer_skip_count, live, __ATOMIC_RELEASE);
    pthread_mutex_unlock(&xpeer_skip_lock);
}

static bool xm_send_one_peer(pid_t pid, const tt_xm_hdr &req, const void *payload, size_t plen,
                             uint64_t *rep_wp, bool keep_conn = true, int timeout_ms = 200)
{
    if (keep_conn && xpeer_is_skipped(pid)) return false;
    auto run_peer = [&](tt::UnwindUndo *on_fd) -> bool {
        for (int attempt = 0; attempt < (keep_conn ? 2 : 1); attempt++) {
            if (keep_conn && !xpeer_is_warm(pid) && tt_proc_stopped(pid)) {
                xpeer_mark_skipped(pid);
                return false;
            }
            int err = 0;
            int fd = tt_xm_acquire(pid, !keep_conn, &err, on_fd);
            if (fd < 0) { if (keep_conn && err != 1816) xpeer_mark_skipped(pid); return false; }
            bool wrote = tt_xm_write(fd, &req, payload, plen);
            tt_xm_hdr rep = {};
            bool ok = false;
            bool stale_eof = false;
            if (wrote) {
                tt::Box<tt::TryBuf> dummy_box;
                if (!dummy_box.p) {
                    stale_eof = true;
                } else if (on_fd) {
                    /* Pump mq->sent while waiting so a peer calling back into our LL hook never deadlocks 300 ms */
                    bool prev_in = false;
                    ULONG_PTR prev_ex = 0;
                    tt::UnwindUndo on_in([&] { return (void *)(uintptr_t)(prev_in = in_send_input); }, [](void *p) { in_send_input = p != nullptr; });
                    tt::UnwindUndo on_ex([&] { return (void *)(prev_ex = injected_extra); }, [](void *p) { injected_extra = (ULONG_PTR)p; });
                    in_send_input = false;
                    injected_extra = 0;
                    tt_set_last_error(0);
                    bool rd = xm_wait_reply(fd, 0, (UINT)timeout_ms, &rep, dummy_box.p);
                    DWORD werr = tt_get_last_error();
                    in_send_input = prev_in;
                    injected_extra = prev_ex;
                    ok = rd && rep.op == req.op;
                    if (!ok && werr != 1460 /* ERROR_TIMEOUT */) stale_eof = true;
                } else {
                    pollfd p = { fd, POLLIN, 0 };
                    int pr = tt_poll_eintr(&p, 1, timeout_ms);
                    if (pr > 0) {
                        ok = tt_xm_read(fd, &rep, dummy_box.p) && rep.op == req.op;
                        if (!ok) stale_eof = true;
                    }
                }
            } else {
                stale_eof = true;
            }
            {
                tt::NoStop ns;
                if (on_fd) on_fd->held(nullptr);
                tt_xm_release(fd, ok);
            }
            if (ok) {
                if (keep_conn) xpeer_set_warm(pid, true);
                if (rep_wp) *rep_wp = rep.wp;
                return true;
            }
            if (keep_conn) xpeer_set_warm(pid, false);
            if (keep_conn && stale_eof && attempt == 0) continue;   /* retry once on stale cached socket */
            if (keep_conn) xpeer_mark_skipped(pid);
            else tt_xm_unreachable(pid);
            return false;
        }
        return false;
    };
    if (tt_thread_has_teb()) {
        tt::UnwindUndo on_fd((void *)nullptr, [](void *p) { if (p) tt_xm_release_plain((int)(intptr_t)p - 1); }, true);
        return run_peer(&on_fd);
    }
    return run_peer(nullptr);
}

static void collect_watch_peers(int kind, std::vector<pid_t> *out)
{
    pid_t buf[64];
    bool overflow = false;
    int n = tt_shm_watch_peers(kind, buf, 64, &overflow);
    if (overflow) {
        tt_xwin_pids(out);
        return;
    }
    if (n > 0) out->assign(buf, buf + n);
}

void tt_user32::xproc_notify_foreground(HWND h)
{
    xproc_fg_clear();
    if (!h) return;
    tt_shm_fg_publish(tt_self_pid(), (uint32_t)(uintptr_t)h);
    tt::Box<std::vector<pid_t>> pids_box;
    if (!pids_box.p) return;
    tt_xwin_pids(pids_box.p);
    if (pids_box.p->empty()) return;
    tt_xm_hdr req = {};
    req.op = XM_U32_FG;
    req.hwnd = (uint32_t)(uintptr_t)h;
    DWORD saved_err = tt_thread_has_teb() ? tt_get_last_error() : 0;
    for (pid_t pid : *pids_box.p) xm_send_one_peer(pid, req, nullptr, 0, nullptr, false, 200);
    if (tt_thread_has_teb()) tt_set_last_error(saved_err);
}

/* TEB-less safe cross-process PostMessage / SendNotifyMessage (used by Wayland / bridge clipboard threads). */
extern "C" bool tt_xproc_post_native(HWND h, UINT msg, WPARAM wp, LPARAM lp, bool notify)
{
    pid_t pid = tt_xwin_owner(h, NULL);
    if (!pid) return false;
    tt_xm_hdr req = {};
    req.op = notify ? XM_NOTIFY : XM_POST;
    req.hwnd = (uint32_t)(uintptr_t)h;
    req.msg = msg;
    req.wp = (uint64_t)wp;
    req.lp = (uint64_t)(int64_t)(intptr_t)lp;
    req.from = 2; /* W */
    DWORD saved_err = tt_thread_has_teb() ? tt_get_last_error() : 0;
    bool ok = xm_send_one_peer(pid, req, nullptr, 0, nullptr, false, 200);
    if (tt_thread_has_teb()) tt_set_last_error(saved_err);
    return ok;
}

/* raw input to the watching peers, the foreign foreground one first so its consumption (*consumed set in word) keeps it from the
 * others' RIDEV_EXINPUTSINK; true: a peer had it in front */
static bool broadcast_raw_fg_first(const std::vector<pid_t> &pids, tt_xm_hdr &req, uint64_t &word, uint64_t consumed, bool fg_consumed)
{
    DWORD saved_err = tt_thread_has_teb() ? tt_get_last_error() : 0;
    bool remote_fg = false;
    auto send = [&](pid_t pid) {
        uint64_t wp_rep = 0;
        if (xm_send_one_peer(pid, req, nullptr, 0, &wp_rep, true, 200) && wp_rep) { remote_fg = true; word |= consumed; }
    };
    pid_t fg_pid = 0;
    if (!fg_consumed && xproc_other_fg_active(nullptr, &fg_pid) && fg_pid > 0 && std::find(pids.begin(), pids.end(), fg_pid) != pids.end()) send(fg_pid);
    else fg_pid = 0;
    for (pid_t pid : pids) if (pid != fg_pid) send(pid);
    if (tt_thread_has_teb()) tt_set_last_error(saved_err);
    return remote_fg;
}
static bool broadcast_raw_mouse_impl(LONG dx, LONG dy, USHORT usFlags, USHORT btn_flags, USHORT btn_data,
                                     bool injected, ULONG extra, bool fg_consumed, uint32_t sender_desk_hash)
{
    tt::Box<std::vector<pid_t>> pids_box;
    if (!pids_box.p) return false;
    collect_watch_peers(0 /* RAW_MOUSE */, pids_box.p);
    if (pids_box.p->empty()) return false;
    tt_xm_hdr req = {};
    req.op = XM_U32_RAWMOUSE;
    req.wp = (uint64_t)(uint32_t)dx | ((uint64_t)(uint32_t)dy << 32);
    req.lp = (uint64_t)(uint16_t)usFlags | (injected ? (1ull << 16) : 0ull) | (fg_consumed ? (1ull << 17) : 0ull)
           | ((uint64_t)sender_desk_hash << 32);
    req.arg[0] = (uint64_t)extra;
    req.arg[1] = (uint64_t)btn_flags | ((uint64_t)btn_data << 16);
    return broadcast_raw_fg_first(*pids_box.p, req, req.lp, 1ull << 17, fg_consumed);
}

bool tt_user32::xproc_broadcast_raw_mouse(LONG dx, LONG dy, USHORT usFlags, bool injected, ULONG extra, bool fg_consumed, uint32_t sender_desk_hash)
{
    return broadcast_raw_mouse_impl(dx, dy, usFlags, 0, 0, injected, extra, fg_consumed, sender_desk_hash);
}

extern "C" void tt_xproc_broadcast_raw_mouse_btn(USHORT btn_flags, USHORT btn_data, bool injected, ULONG extra, bool fg_consumed, uint32_t sender_desk_hash)
{
    broadcast_raw_mouse_impl(0, 0, 0, btn_flags, btn_data, injected, extra, fg_consumed, sender_desk_hash);
}

extern "C" bool tt_xproc_broadcast_raw_kbd(uint8_t scan, bool ext, uint8_t vk, bool down, bool injected, ULONG extra, bool fg_consumed, uint32_t sender_desk_hash)
{
    tt::Box<std::vector<pid_t>> pids_box;
    if (!pids_box.p) return false;
    collect_watch_peers(1 /* RAW_KBD */, pids_box.p);
    if (pids_box.p->empty()) return false;
    tt_xm_hdr req = {};
    req.op = XM_U32_RAWKBD;
    req.wp = (uint64_t)scan | ((uint64_t)vk << 16) | (ext ? (1ull << 32) : 0ull) | (down ? (1ull << 33) : 0ull) |
             (injected ? (1ull << 34) : 0ull) | (fg_consumed ? (1ull << 35) : 0ull);
    req.lp = (uint64_t)sender_desk_hash;
    req.arg[0] = (uint64_t)extra;
    return broadcast_raw_fg_first(*pids_box.p, req, req.wp, 1ull << 35, fg_consumed);
}

extern "C" bool tt_xproc_ll_key_eaten(uint8_t vk, DWORD scan, bool ext, bool down, bool sys, bool alt, bool injected, uint64_t extra)
{
    tt::Box<std::vector<pid_t>> pids_box;
    if (!pids_box.p) return false;
    collect_watch_peers(2 /* LL_KBD */, pids_box.p);
    if (pids_box.p->empty()) return false;
    tt_xm_hdr req = {};
    req.op = XM_U32_LL_KEY;
    req.msg = down ? (sys ? WM_SYSKEYDOWN : WM_KEYDOWN) : (sys ? WM_SYSKEYUP : WM_KEYUP);
    req.wp = (uint64_t)vk | ((uint64_t)scan << 32);
    DWORD flags = (ext ? 0x1u : 0u) | (injected ? 0x10u : 0u) | (alt ? 0x20u : 0u) | (down ? 0u : 0x80u);
    req.lp = (uint64_t)flags;
    req.arg[0] = extra;
    req.arg[1] = (uint64_t)msg_time();
    DWORD saved_err = tt_thread_has_teb() ? tt_get_last_error() : 0;
    bool eaten = false;
    for (pid_t pid : *pids_box.p) {
        uint64_t wp_rep = 0;
        if (xm_send_one_peer(pid, req, nullptr, 0, &wp_rep, true, 350) && wp_rep) {
            eaten = true;
            break;
        }
    }
    if (tt_thread_has_teb()) tt_set_last_error(saved_err);
    return eaten;
}

extern "C" bool tt_xproc_ll_mouse_eaten(UINT msg, LONG x, LONG y, DWORD mouse_data, bool injected, uint64_t extra)
{
    tt::Box<std::vector<pid_t>> pids_box;
    if (!pids_box.p) return false;
    collect_watch_peers(3 /* LL_MOUSE */, pids_box.p);
    if (pids_box.p->empty()) return false;
    tt_xm_hdr req = {};
    req.op = XM_U32_LL_MOUSE;
    req.msg = msg;
    req.wp = (uint64_t)(uint32_t)x | ((uint64_t)(uint32_t)y << 32);
    req.lp = (uint64_t)mouse_data | ((uint64_t)(injected ? 1u : 0u) << 32);
    req.arg[0] = extra;
    req.arg[1] = (uint64_t)msg_time();
    DWORD saved_err = tt_thread_has_teb() ? tt_get_last_error() : 0;
    bool eaten = false;
    for (pid_t pid : *pids_box.p) {
        uint64_t wp_rep = 0;
        if (xm_send_one_peer(pid, req, nullptr, 0, &wp_rep, true, 350) && wp_rep) {
            eaten = true;
            break;
        }
    }
    if (tt_thread_has_teb()) tt_set_last_error(saved_err);
    return eaten;
}

extern "C" bool tt_xproc_hotkey_pressed(uint8_t vk, UINT mods, bool repeat)
{
    tt::Box<std::vector<pid_t>> pids_box;
    if (!pids_box.p) return false;
    collect_watch_peers(4 /* HOTKEY */, pids_box.p);
    if (pids_box.p->empty()) return false;
    tt_xm_hdr req = {};
    req.op = XM_U32_HOTKEY;
    req.wp = (uint64_t)vk | ((uint64_t)(mods & 0xFu) << 16) | (repeat ? (1ull << 32) : 0ull);
    DWORD saved_err = tt_thread_has_teb() ? tt_get_last_error() : 0;
    bool hit = false;
    for (pid_t pid : *pids_box.p) {
        uint64_t wp_rep = 0;
        if (xm_send_one_peer(pid, req, nullptr, 0, &wp_rep, true, 200) && wp_rep) {
            hit = true;
            break;
        }
    }
    if (tt_thread_has_teb()) tt_set_last_error(saved_err);
    return hit;
}

extern "C" bool tt_xproc_send_input_key(pid_t pid, HWND hwnd, WORD vk, WORD scan, DWORD flags, DWORD time_ms, uint64_t extra)
{
    if (pid <= 0) return false;
    tt_xm_hdr req = {};
    req.op = XM_U32_SENDINPUT;
    req.hwnd = (uint32_t)(uintptr_t)hwnd;
    req.msg = 1 /* INPUT_KEYBOARD */;
    req.wp = (uint64_t)vk | ((uint64_t)scan << 16) | ((uint64_t)flags << 32);
    req.lp = (uint64_t)time_ms;
    req.arg[0] = extra;
    DWORD saved_err = tt_thread_has_teb() ? tt_get_last_error() : 0;
    uint64_t wp_rep = 0;
    bool ok = xm_send_one_peer(pid, req, nullptr, 0, &wp_rep, true, 500) && wp_rep != 0;
    if (tt_thread_has_teb()) tt_set_last_error(saved_err);
    return ok;
}

extern "C" bool tt_xproc_send_input_mouse(pid_t pid, HWND hwnd, LONG dx, LONG dy, DWORD data, DWORD flags, DWORD time_ms,
                                          uint64_t extra, LONG tx, LONG ty, bool require_hit)
{
    if (pid <= 0) return false;
    tt_xm_hdr req = {};
    req.op = XM_U32_SENDINPUT;
    req.hwnd = (uint32_t)(uintptr_t)hwnd;
    req.msg = 0 /* INPUT_MOUSE */;
    xm_sendinput_mouse mi = { (int32_t)dx, (int32_t)dy, (int32_t)tx, (int32_t)ty, (uint32_t)data, (uint32_t)flags, (uint32_t)time_ms, require_hit ? 1u : 0u, extra };
    DWORD saved_err = tt_thread_has_teb() ? tt_get_last_error() : 0;
    uint64_t wp_rep = 0;
    bool ok = xm_send_one_peer(pid, req, &mi, sizeof mi, &wp_rep, true, 500) && wp_rep != 0;
    if (tt_thread_has_teb()) tt_set_last_error(saved_err);
    return ok;
}

extern "C" bool tt_xproc_send_input_mouse_any(pid_t skip_pid, LONG dx, LONG dy, DWORD data, DWORD flags, DWORD time_ms,
                                              uint64_t extra, LONG tx, LONG ty)
{
    tt::Box<std::vector<pid_t>> pids_box;
    if (!pids_box.p) return false;
    tt_xwin_pids(pids_box.p);
    for (pid_t p : *pids_box.p) {
        if (p == skip_pid) continue;
        if (tt_xproc_send_input_mouse(p, NULL, dx, dy, data, flags, time_ms, extra, tx, ty, true))
            return true;
    }
    return false;
}

/* test hook: 1: the next post waits (2) between the lookup of the window and its queue until the window's thread has ended; the state */
static int late_post;
int tt_xm_test_late_post(bool arm) { if (arm) __atomic_store_n(&late_post, 1, __ATOMIC_RELEASE); return __atomic_load_n(&late_post, __ATOMIC_ACQUIRE); }
static __attribute__((noinline, cold)) void late_post_wait(tt_thread *t)
{
    __atomic_store_n(&late_post, 2, __ATOMIC_RELEASE);
    for (int i = 0; i < 3000 && __atomic_load_n(&t->msgq, __ATOMIC_ACQUIRE) != &dead_queue; i++) usleep(1000);
    __atomic_store_n(&late_post, 0, __ATOMIC_RELEASE);
}
static uint64_t prefix_key(void);
void tt_user_xm_serve(const tt_xm_hdr *q, const uint8_t *d, size_t n, tt_xm_hdr *r, std::vector<uint8_t> *out, int sock, pid_t peer)
{
    HWND h = (HWND)(uintptr_t)q->hwnd;
    if (q->op == XM_U32_FG) {
        if (!n && peer > 0 && h) {
            __atomic_store_n(&xproc_fg, pack_xproc_fg(peer, h), __ATOMIC_RELEASE);
            xproc_focus_lost();
        }
        return;
    }
    if (q->op == XM_U32_RAWMOUSE) {
        if (!n && peer > 0) {
            LONG dx = (LONG)(int32_t)(uint32_t)(q->wp & 0xFFFFFFFFu);
            LONG dy = (LONG)(int32_t)(uint32_t)(q->wp >> 32);
            USHORT usFlags = (USHORT)(q->lp & 0xFFFFu);
            USHORT btn_flags = (USHORT)(q->arg[1] & 0xFFFFu);
            USHORT btn_data = (USHORT)((q->arg[1] >> 16) & 0xFFFFu);
            bool injected = (q->lp & (1ull << 16)) != 0;
            bool fg_consumed = (q->lp & (1ull << 17)) != 0;
            uint32_t sender_desk_hash = (uint32_t)(q->lp >> 32);
            if (tt_user_remote_raw_mouse_ex(dx, dy, usFlags, btn_flags, btn_data, injected, (ULONG)q->arg[0], fg_consumed, sender_desk_hash))
                r->wp = 1;
        }
        return;
    }
    if (q->op == XM_U32_RAWKBD) {
        if (!n && peer > 0) {
            uint8_t scan = (uint8_t)(q->wp & 0xFFu);
            uint8_t vk = (uint8_t)((q->wp >> 16) & 0xFFu);
            bool ext = (q->wp & (1ull << 32)) != 0;
            bool down = (q->wp & (1ull << 33)) != 0;
            bool injected = (q->wp & (1ull << 34)) != 0;
            bool fg_consumed = (q->wp & (1ull << 35)) != 0;
            uint32_t sender_desk_hash = (uint32_t)q->lp;
            if (tt_user_remote_raw_key(scan, ext, vk, down, injected, (ULONG)q->arg[0], fg_consumed, sender_desk_hash))
                r->wp = 1;
        }
        return;
    }
    if (q->op == XM_U32_LL_KEY) {
        if (!n && peer > 0) {
            DWORD vk = (DWORD)(q->wp & 0xFFFFFFFFu);
            DWORD scan = (DWORD)(q->wp >> 32);
            DWORD flags = (DWORD)(q->lp & 0xFFFFFFFFu);
            if (tt_user_remote_ll_key(q->msg, vk, scan, flags, (DWORD)q->arg[1], q->arg[0]))
                r->wp = 1;
        }
        return;
    }
    if (q->op == XM_U32_LL_MOUSE) {
        if (!n && peer > 0) {
            LONG x = (LONG)(int32_t)(uint32_t)(q->wp & 0xFFFFFFFFu);
            LONG y = (LONG)(int32_t)(uint32_t)(q->wp >> 32);
            DWORD mdata = (DWORD)(q->lp & 0xFFFFFFFFu);
            DWORD flags = (DWORD)(q->lp >> 32);
            if (tt_user_remote_ll_mouse(q->msg, x, y, mdata, flags, (DWORD)q->arg[1], q->arg[0]))
                r->wp = 1;
        }
        return;
    }
    if (q->op == XM_U32_HOTKEY) {
        if (!n && peer > 0) {
            uint8_t vk = (uint8_t)(q->wp & 0xFFu);
            UINT mods = (UINT)((q->wp >> 16) & 0xFu);
            bool repeat = (q->wp & (1ull << 32)) != 0;
            if (tt_user_remote_hotkey(vk, mods, repeat))
                r->wp = 1;
        }
        return;
    }
    if (q->op == XM_U32_SENDINPUT) {
        if (peer > 0) {
            if (q->msg == 1 && !n) {
                WORD vk = (WORD)(q->wp & 0xFFFFu);
                WORD scan = (WORD)((q->wp >> 16) & 0xFFFFu);
                DWORD flags = (DWORD)(q->wp >> 32);
                if (tt_user_remote_send_input_key(h, vk, scan, flags, (DWORD)q->lp, q->arg[0]))
                    r->wp = 1;
            } else if (q->msg == 0 && n == sizeof(xm_sendinput_mouse)) {
                xm_sendinput_mouse mi;
                memcpy(&mi, d, sizeof mi);
                if (tt_user_remote_send_input_mouse(h, (LONG)mi.dx, (LONG)mi.dy, (DWORD)mi.data, (DWORD)mi.flags,
                                                    (DWORD)mi.time_ms, mi.extra, (LONG)mi.tx, (LONG)mi.ty, mi.require_hit != 0))
                    r->wp = 1;
            }
        }
        return;
    }
    if (q->op == XM_LIST) { if (n) { r->status = ERROR_INVALID_PARAMETER; return; } r->arg[0] = prefix_key(); xm_list(h, q->flags, out); return; }
    if (q->op == XM_WINEVENT) {   /* an event of the peer's (its window, or anything NotifyWinEvent named) for our hooks */
        if (n || peer <= 0) { r->status = ERROR_INVALID_PARAMETER; return; }
        wev_local(q->msg, h, (LONG)(int32_t)q->wp, (LONG)(int32_t)q->lp, (DWORD)q->arg[0], (DWORD)q->arg[1], true, (uint32_t)peer, NULL);
        return;
    }
    tt_window *w = tt_window_get(h);
    if (!w || w->destroyed) { r->status = ERROR_INVALID_WINDOW_HANDLE; return; }
    switch (q->op) {
    case XM_QUERY: {   /* the stored class name and text, or read-only scroll state without asking the window */
        if (n) break;
        if (q->msg == 1 || q->msg == 2) {
            uint8_t sbuf[64];
            size_t slen = 0;
            DWORD serr = 0;
            if (!tt_scrollbar_xquery(h, q->msg, (uint32_t)q->wp, (uint32_t)q->lp, sbuf, &slen, &serr)) {
                r->status = serr ? serr : ERROR_INVALID_PARAMETER;
                return;
            }
            put(*out, sbuf, slen);
            return;
        }
        if (q->msg == 3) {
            if (const char *rc = tt_lookup_real_class(h)) put(*out, rc, strlen(rc));
            return;
        }
        if (q->msg == 4) {
            xm_placement xp = {};
            if (!placement_local_query(h, &xp)) { r->status = ERROR_INVALID_WINDOW_HANDLE; return; }
            put(*out, &xp, sizeof xp);
            return;
        }
        pthread_mutex_lock(&win_lock);
        if ((w = tt_window_get(h))) {
            static const WCHAR none[1] = { 0 };
            const WCHAR *t = w->title ? w->title : none;
            size_t cls_bytes = (tt_wcslen(w->cls->name) + 1u) * sizeof(WCHAR);
            size_t title_bytes = (tt_wcslen(t) + 1u) * sizeof(WCHAR);
            size_t need = 0, total = 0;
            if (!tt::checked_add(cls_bytes, title_bytes, &need) ||
                !tt::checked_add(out->size(), need, &total) ||
                !tt::try_vec_grow(*out, total)) {
                r->status = ERROR_NOT_ENOUGH_MEMORY;
            } else {
                put(*out, w->cls->name, cls_bytes);
                put(*out, t, title_bytes);
            }
        } else r->status = ERROR_INVALID_WINDOW_HANDLE;
        pthread_mutex_unlock(&win_lock);
        return;
    }
    case XM_POST: {
        LPARAM post_lp = (LPARAM)(intptr_t)(int64_t)q->lp;
        void *alloc_g = nullptr;
        bool alloc_packed = false;
        auto cleanup_dde = [&]() {
            if (alloc_packed && post_lp) {
                typedef BOOL (WINAPI *flp_t)(UINT, LPARAM);
                if (auto flp = (flp_t)XPROC_BUILTIN("user32", "FreeDDElParam")) flp(q->msg, post_lp);
            }
            if (alloc_g) {
                if (q->msg == 0x03E8 /* WM_DDE_EXECUTE */) dde_exec_erase(alloc_g);
                tt_GlobalFree(alloc_g);
            }
        };
        if (n) {
            typedef LPARAM (WINAPI *pack_t)(UINT, UINT_PTR, UINT_PTR);
            auto pack = (pack_t)XPROC_BUILTIN("user32", "PackDDElParam");
            if (q->msg == 0x03E4 /* WM_DDE_ACK */ && n == 16 && pack) {
                uint64_t pair[2]; memcpy(pair, d, 16);
                post_lp = pack(q->msg, (UINT_PTR)pair[0], (UINT_PTR)pair[1]);
                if (!post_lp) { r->status = ERROR_NOT_ENOUGH_MEMORY; return; }
                alloc_packed = true;
            } else if ((q->msg == 0x03E2 || q->msg == 0x03E5 || q->msg == 0x03E7) && n >= 24 && pack) {
                uint64_t hdr[3]; memcpy(hdr, d, 24);
                UINT_PTR new_lo = (UINT_PTR)hdr[2];
                if (hdr[1] == 1) {
                    size_t sz = n - 24;
                    void *g = tt_GlobalAlloc(0 /* GMEM_FIXED: safe on host xm_thread without TEB */, sz);
                    if (!g) { r->status = ERROR_NOT_ENOUGH_MEMORY; return; }
                    if (sz > 0) memcpy(g, d + 24, sz);
                    alloc_g = g;
                    new_lo = (UINT_PTR)g;
                }
                post_lp = pack(q->msg, new_lo, (UINT_PTR)hdr[0]);
                if (!post_lp) { cleanup_dde(); r->status = ERROR_NOT_ENOUGH_MEMORY; return; }
                alloc_packed = true;
            } else if (q->msg == 0x03E8 /* WM_DDE_EXECUTE */ && n >= 8) {
                uint64_t orig = 0;
                memcpy(&orig, d, 8);
                size_t sz = n - 8;
                void *g = tt_GlobalAlloc(0 /* GMEM_FIXED: safe on host xm_thread without TEB */, sz);
                if (!g) { r->status = ERROR_NOT_ENOUGH_MEMORY; return; }
                if (sz > 0) memcpy(g, d + 8, sz);
                alloc_g = g;
                post_lp = (LPARAM)g;
                if (!dde_exec_put(g, orig)) { cleanup_dde(); r->status = ERROR_NOT_ENOUGH_MEMORY; return; }
            } else break;
        }
        /* parameters that point at memory: refused here, too (H1: they arrived with the sender's address) */
        if (pointer_message(q->msg, (WPARAM)q->wp, post_lp)) { cleanup_dde(); r->status = 1159 /* ERROR_MESSAGE_SYNC_ONLY */; return; }
        /* a timer procedure from another process is never called: the message is dropped (Windows ignores it) */
        if ((q->msg == WM_TIMER || q->msg == 0x0118 /* WM_SYSTIMER */) && post_lp) { cleanup_dde(); return; }
        if (__builtin_expect(late_post, 0)) late_post_wait(w->thread);
        if (!queue_post_program(w->thread, h, q->msg, (WPARAM)q->wp, post_lp)) {   /* its queue is full, or the thread ended meanwhile, and its windows with it */
            cleanup_dde();
            r->status = tt_window_get(h) == w ? 1816 /* ERROR_NOT_ENOUGH_QUOTA */ : ERROR_INVALID_WINDOW_HANDLE;
        }
        return;
    }
    case XM_NOTIFY: {
        if (n || pointer_message(q->msg, (WPARAM)q->wp, (LPARAM)(intptr_t)(int64_t)q->lp)) { r->status = 1159 /* ERROR_MESSAGE_SYNC_ONLY */; return; }
        tt_sent *s = (tt_sent *)calloc(1, sizeof *s);
        if (!s) { r->status = ERROR_NOT_ENOUGH_MEMORY; return; }
        s->hwnd = h; s->msg = q->msg; s->from = (uint8_t)(q->from == 1 ? 1 : 2); s->w = (WPARAM)q->wp; s->l = (LPARAM)(intptr_t)(int64_t)q->lp;
        s->kind = SENT_NOTIFY;
        if (!queue_sent(w->thread, s)) r->status = ERROR_INVALID_WINDOW_HANDLE;
        return;
    }
    case XM_SEND: case XM_CALL: {
        if ((q->flags & SMTO_ABORTIFHUNG_) && thread_hung(w->thread)) { r->status = 1460 /* ERROR_TIMEOUT */; return; }
        xm_built b = {};
        if (q->op == XM_CALL) {
            if (n) break;
            if (q->msg == XC_CHILD_ADD || q->msg == XC_CHILD_REMOVE) { xchild_note(h, (HWND)(uintptr_t)q->wp, q->msg == XC_CHILD_ADD); return; }
            if ((q->msg < XC_SETPARENT || q->msg > XC_SETLONG) && q->msg != XC_SETFOCUS &&
                (q->msg < XC_SCROLL_SET || q->msg > XC_PRINTWINDOW)) break;
            /* SetFocus on our window only from the process it is embedded in (their input is shared) */
            if (q->msg == XC_SETFOCUS) {
                HWND root = embed_root(w);
                if (!root || !peer || tt_xembed_host(root) != peer || !w->visible || !w->enabled) { r->status = ERROR_ACCESS_DENIED; return; }
            }
            if (q->msg == XC_SETLONG && xc_setlong_denied(w, (int)(int32_t)q->wp, xc_setlong_size(q->arg[0]))) { r->status = ERROR_ACCESS_DENIED; return; }
            /* DestroyWindow refuses another process's window; the one exception is a parent's process
             * destroying its children in this one (destroy_window): only that process may ask */
            if (q->msg == XC_DESTROY) {
                HWND par = w->parent;
                if (!par || tt_window_get(par) || !peer || tt_xwin_owner(par, NULL) != peer) { r->status = ERROR_ACCESS_DENIED; return; }
            }
            b.s = (tt_sent *)calloc(1, sizeof *b.s);
            if (!b.s) { r->status = ERROR_NOT_ENOUGH_MEMORY; return; }
            b.s->hwnd = h; b.s->msg = q->msg; b.s->w = (WPARAM)q->wp; b.s->l = (LPARAM)(intptr_t)(int64_t)q->lp;
            b.s->arg[0] = q->arg[0]; b.s->arg[1] = q->arg[1]; b.s->run = xc_run;
            if (q->flags & 0x10000 /* asynchronous (ShowWindowAsync, SWP_ASYNCWINDOWPOS) */) {
                b.s->kind = SENT_NOTIFY;
                if (!queue_sent(w->thread, b.s)) r->status = ERROR_INVALID_WINDOW_HANDLE;
                return;
            }
        } else {
            DWORD err;
            if (!xm_build(q, d, n, w, &b, &err)) { r->status = err; return; }
        }
        b.s->xkind = (uint8_t)b.kind; b.s->xcap = (uint32_t)b.cap;
        if (!xm_run_wait(w, b.s, sock, q->timeout)) { r->status = ERROR_INVALID_WINDOW_HANDLE; return; }
        if (b.s->xpend) {   /* the window's thread found the socket full */
            tt_xm_hdr rh; memcpy(&rh, b.s->xpend, sizeof rh);
            if (!tt_xm_write(sock, &rh, (const uint8_t *)b.s->xpend + sizeof rh, b.s->xpend_n - sizeof rh)) shutdown(sock, SHUT_RDWR);
            free(b.s->xpend);
            b.s->xpend = NULL;
        }
        sent_xunref(b.s);
        r->op = 0;   /* answered by the window's thread (xm_answer) */
        return;
    }
    }
    r->status = ERROR_INVALID_PARAMETER;
}

/* ------------------------------------------------------------------ the watcher of other processes
 * One native thread ("tt-xwatch") waits for
 *   - the replies to SendMessageCallback on other processes' windows: the call returns at once, as on
 *     Windows (M6: it waited for the receiver, for good if it hung); the result goes to the sending
 *     thread as a SENT_REPLY, whose callback runs when that thread next retrieves messages;
 *   - the end of processes whose windows are parents of ours (a pidfd): Windows destroys the children
 *     with their parent, also when its process crashes or is killed (L6: they stayed, with a dangling
 *     parent). */
struct xwatch { int fd; tt_sent *reply; pid_t pid; };
static std::vector<xwatch> *xwatches;
static pthread_mutex_t xwatch_lock = PTHREAD_MUTEX_INITIALIZER;
static int xwatch_efd = -1;
bool tt_user32::xc_notify(tt_thread *t, HWND h, UINT op, WPARAM w, LPARAM l, uint64_t a0, uint64_t a1)
{
    if (!t) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return false; }
    tt_sent *s = (tt_sent *)calloc(1, sizeof *s);
    if (!s) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return false; }
    s->hwnd = h; s->msg = op; s->w = w; s->l = l; s->arg[0] = a0; s->arg[1] = a1;
    s->kind = SENT_NOTIFY; s->run = xc_run;   /* as a parent's process asks */
    if (!queue_sent(t, s)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return false; }
    return true;
}
void tt_user32::destroy_on_thread(tt_thread *t, HWND h, bool quiet) { xc_notify(t, h, XC_DESTROY, quiet, 0); }
static void xparents_check(void)
{
    std::vector<std::pair<tt_thread *, HWND>> orphans;
    pthread_mutex_lock(&win_lock);
    for (tt_window *w = win_first; w; w = w->lnext) {
        if (w->destroyed || !w->parent || w->parent == HWND_MESSAGE || tt_window_get(w->parent)) continue;
        if (!tt_xwin_owner(w->parent, NULL)) {
            if (!tt::try_vec_grow(orphans, orphans.size() + 1)) break;
            orphans.push_back({ w->thread, w->hwnd });
        }
    }
    pthread_mutex_unlock(&win_lock);
    for (auto &o : orphans) destroy_on_thread(o.first, o.second);
}
static void *xwatch_thread(void *)
{
    pthread_setname_np(pthread_self(), "tt-xwatch");
    std::vector<xwatch> snap;
    std::vector<pollfd> p;
    for (;;) {
        snap.clear();
        pthread_mutex_lock(&xwatch_lock);
        if (xwatches && tt::try_vec_grow(snap, xwatches->size()))
            snap.assign(xwatches->begin(), xwatches->end());
        pthread_mutex_unlock(&xwatch_lock);
        p.clear();
        if (!tt::try_vec_grow(p, snap.size() + 1)) {
            struct timespec ts = { 0, 10000000 };
            nanosleep(&ts, NULL);
            continue;
        }
        p.push_back(pollfd{ xwatch_efd, POLLIN, 0 });
        for (const xwatch &x : snap) p.push_back(pollfd{ x.fd, POLLIN, 0 });
        int k = poll(p.data(), (nfds_t)p.size(), -1);
        if (k < 0) { if (errno == EINTR) continue; return NULL; }
        if (p[0].revents) { uint64_t v; ssize_t r; do { r = read(xwatch_efd, &v, sizeof v); } while (r < 0 && errno == EINTR); (void)r; }
        bool parents = false;
        for (size_t i = 1; i < p.size(); i++) {
            if (!p[i].revents) continue;
            const xwatch &x = snap[i - 1];
            if (x.reply) {
                tt_xm_hdr h; std::vector<uint8_t> in;
                bool ok = false;
                if (x.reply->cb) {
                    errno = 0;
                    ok = tt_xm_read(x.fd, &h, &in);
                    if (!ok && (errno == EAGAIN || errno == EWOULDBLOCK) && !(p[i].revents & (POLLHUP | POLLERR | POLLNVAL)))
                        continue;
                }
                pthread_mutex_lock(&xwatch_lock);
                for (size_t j = 0; j < xwatches->size(); j++) {
                    if ((*xwatches)[j].fd == x.fd) {
                        (*xwatches)[j] = xwatches->back();
                        xwatches->pop_back();
                        break;
                    }
                }
                pthread_mutex_unlock(&xwatch_lock);
                if (ok && !h.status && h.op == XM_SEND) { x.reply->result = (LRESULT)(int64_t)h.result; queue_sent(x.reply->sender, x.reply); }
                else free(x.reply);   /* the receiver went (or NULL callback): no callback (as on Windows) */
            } else {
                pthread_mutex_lock(&xwatch_lock);
                for (size_t j = 0; j < xwatches->size(); j++) {
                    if ((*xwatches)[j].fd == x.fd) {
                        (*xwatches)[j] = xwatches->back();
                        xwatches->pop_back();
                        break;
                    }
                }
                pthread_mutex_unlock(&xwatch_lock);
                parents = true;
            }
            close(x.fd);
        }
        if (parents) xparents_check();
    }
}
static bool xwatch_add(int fd, tt_sent *reply, pid_t pid)
{
    if (reply) {
        int fl = fcntl(fd, F_GETFL, 0);
        if (fl >= 0) fcntl(fd, F_SETFL, fl | O_NONBLOCK);
        timeval tv = { 0, 50000 };
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    }
    pthread_mutex_lock(&xwatch_lock);
    if (!xwatches) {
        xwatches = new (std::nothrow) std::vector<xwatch>();
        if (!xwatches) { pthread_mutex_unlock(&xwatch_lock); return false; }
        xwatch_efd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
        pthread_t t; pthread_attr_t at; pthread_attr_init(&at);
        pthread_attr_setdetachstate(&at, PTHREAD_CREATE_DETACHED); pthread_attr_setstacksize(&at, 256 << 10);
        bool ok = xwatch_efd >= 0 && pthread_create(&t, &at, xwatch_thread, NULL) == 0;
        pthread_attr_destroy(&at);
        if (!ok) {
            if (xwatch_efd >= 0) close(xwatch_efd);
            xwatch_efd = -1;
            delete xwatches; xwatches = nullptr;
            pthread_mutex_unlock(&xwatch_lock);
            return false;
        }
    }
    bool dup = false;
    if (!reply) for (const xwatch &x : *xwatches) if (!x.reply && x.pid == pid) dup = true;
    if (!dup) {
        if (!tt::try_vec_grow(*xwatches, xwatches->size() + 1)) {
            pthread_mutex_unlock(&xwatch_lock);
            return false;
        }
        if (reply && reply->cb) tt_thread_pin(reply->sender);   /* pin only after watcher exists and slot is reserved */
        xwatches->push_back({ fd, reply, pid });
    }
    pthread_mutex_unlock(&xwatch_lock);
    if (dup) close(fd);
    uint64_t one = 1; ssize_t r;
    do r = write(xwatch_efd, &one, sizeof one); while (r < 0 && errno == EINTR);
    return true;
}
/* a window of ours got a parent in process pid: its end destroys ours */
void tt_user32::xwatch_parent(pid_t pid)
{
#ifdef SYS_pidfd_open
    pthread_mutex_lock(&xwatch_lock);
    bool have = false;
    if (xwatches) for (const xwatch &x : *xwatches) if (!x.reply && x.pid == pid) have = true;
    pthread_mutex_unlock(&xwatch_lock);
    if (have) return;
    int fd = (int)syscall(SYS_pidfd_open, pid, 0);
    if (fd < 0) { if (errno == ESRCH) xparents_check(); return; }   /* it ended already */
    fcntl(fd, F_SETFD, FD_CLOEXEC);
    if (!xwatch_add(fd, NULL, pid)) close(fd);   /* (one that ended already is readable at once) */
#else
    (void)pid;
#endif
}
/* SendMessageCallback to another process's window: sent on a connection of its own, not waited for */
extern int tt_hbroker_window_messages(pid_t pid, bool enumerate, int *err);
BOOL tt_user32::xproc_callback(HWND h, UINT m, WPARAM wp, LPARAM lp, uint8_t from, SENDASYNCPROC_ cb, ULONG_PTR data)
{
    pid_t pid = tt_xwin_owner(h, NULL);
    int fd = pid ? tt_hbroker_window_messages(pid, false, NULL) : -1;
    if (fd < 0) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    tt_xm_hdr req = {};
    req.op = XM_SEND; req.hwnd = (uint32_t)(uintptr_t)h; req.msg = m; req.from = from ? from : 2;
    req.wp = (uint64_t)wp; req.lp = (uint64_t)(int64_t)lp; req.timeout = XM_NO_TIMEOUT;
    tt_sent *s = (tt_sent *)calloc(1, sizeof *s);
    if (!s || !tt_xm_write(fd, &req, NULL, 0)) { free(s); close(fd); tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    s->hwnd = h; s->msg = m; s->kind = SENT_REPLY; s->cb = cb; s->cb_data = data; s->sender = tt_ensure_thread();
    if (!xwatch_add(fd, s, 0)) { free(s); close(fd); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    return TRUE;
}

/* Windows of other processes in lists: XM_LIST entries (top-level windows from top to bottom, or a
 * window's descendants depth-first) */
struct xm_entry { uint32_t hwnd, tid, style, parent; uint16_t ncls, ntext; };
static_assert(sizeof(xm_entry) == 20, "one layout for 32- and 64-bit processes");
/* which prefix this process runs in: lists of windows (EnumWindows, FindWindow) show only the windows of
 * processes of the same prefix, a machine of its own (an application's second instance in another prefix
 * must not hand its command line to the first one); a known HWND works across prefixes */
static uint64_t prefix_key(void)
{
    static uint64_t key;
    uint64_t k = __atomic_load_n(&key, __ATOMIC_RELAXED);
    if (k) return k;
    struct stat st;
    k = tt_prefix && !stat(tt_prefix, &st) ? ((uint64_t)st.st_dev << 40) ^ (uint64_t)st.st_ino ^ 1 : 1;
    __atomic_store_n(&key, k, __ATOMIC_RELAXED);
    return k;
}
static constexpr uint32_t XMQ_BOTH_ = 4u;
static void xm_list_emit(const std::vector<HWND> &list, std::vector<uint8_t> *out)
{
    for (HWND h : list) {
        tt_window *w = tt_window_get(h);
        if (!w) continue;
        static const WCHAR none[1] = { 0 };
        const WCHAR *t = w->title ? w->title : none;
        xm_entry e = { (uint32_t)(uintptr_t)h, (uint32_t)w->thread->tid, w->style, (uint32_t)(uintptr_t)w->parent, (uint16_t)tt_wcslen(w->cls->name), 0 };
        size_t tl = tt_wcslen(t); e.ntext = tl > 0xFFFF ? 0xFFFF : (uint16_t)tl;
        size_t need = sizeof e + (size_t)e.ncls * 2u + (size_t)e.ntext * 2u;
        size_t total = 0;
        if (!tt::checked_add(out->size(), need, &total) || !tt::try_vec_grow(*out, total)) break;
        put(*out, &e, sizeof e); put(*out, w->cls->name, e.ncls * 2u); put(*out, t, e.ntext * 2u);
    }
}
static void xm_list(HWND parent, uint32_t qflags, std::vector<uint8_t> *out)
{
    std::vector<HWND> list;
    pthread_mutex_lock(&win_lock);
    if (!parent && (qflags & XMQ_BOTH_)) {
        sorted_children(NULL, list, false);
        xm_list_emit(list, out);
        xm_entry sep = {};
        size_t total = 0;
        if (tt::checked_add(out->size(), sizeof sep, &total) && tt::try_vec_grow(*out, total)) {
            put(*out, &sep, sizeof sep);
            list.clear();
            sorted_children(NULL, list, true);
            xm_list_emit(list, out);
        }
        pthread_mutex_unlock(&win_lock);
        return;
    }
    if (!parent) sorted_children(NULL, list, (qflags & XMQ_MESSAGE_ONLY) != 0);
    else if (tt_window_get(parent)) { if (qflags & XMQ_RECURSIVE) descendants(parent, list); else sorted_children(parent, list); }
    xm_list_emit(list, out);
    pthread_mutex_unlock(&win_lock);
}
static bool xm_parse(const std::vector<uint8_t> &in, std::vector<xm_win> &out, std::vector<xm_win> *msg_out = nullptr)
{
    std::vector<xm_win> *dst = &out;
    size_t o = 0;
    while (o + sizeof(xm_entry) <= in.size()) {
        xm_entry e; memcpy(&e, in.data() + o, sizeof e); o += sizeof e;
        if (o + (e.ncls + (size_t)e.ntext) * 2 > in.size()) return false;
        if (!e.hwnd && !e.ncls && !e.ntext) {
            if (msg_out) dst = msg_out;
            continue;
        }
        xm_win w; w.hwnd = (HWND)(uintptr_t)e.hwnd; w.tid = e.tid; w.style = e.style; w.parent = (HWND)(uintptr_t)e.parent;
        w.cls.assign((const WCHAR *)(in.data() + o), (const WCHAR *)(in.data() + o) + e.ncls); w.cls.push_back(0); o += e.ncls * 2u;
        w.text.assign((const WCHAR *)(in.data() + o), (const WCHAR *)(in.data() + o) + e.ntext); w.text.push_back(0); o += e.ntext * 2u;
        dst->push_back(std::move(w));
    }
    return true;
}
/* the windows of process pid (parent 0: its top-level ones), or of parent's owner */
static void xm_windows(pid_t pid, HWND parent, uint32_t qflags, std::vector<xm_win> &out, std::vector<xm_win> *msg_out = nullptr)
{
    tt_xm_hdr req = {}, rep = {};
    req.op = XM_LIST;
    std::vector<uint8_t> data;
    int err, fd = tt_xm_acquire(pid, true, &err);
    if (fd < 0) return;
    req.hwnd = (uint32_t)(uintptr_t)parent; req.flags = qflags;
    /* answered by the owner's connection thread, not a window's: a process that takes long is stopped or stuck,
     * and is skipped for a while (M4: every FindWindow / EnumWindows / broadcast waited 5 s for it) */
    bool ok = tt_xm_write(fd, &req, NULL, 0) && xm_wait_reply(fd, SMTO_BLOCK_, 1000, &rep, &data);
    tt_xm_release(fd, ok);
    if (!ok) tt_xm_unreachable(pid);
    if (ok && !rep.status && (parent || rep.arg[0] == prefix_key())) xm_parse(data, out, msg_out);   /* the top-level windows of this prefix only */
}
void tt_user32::foreign_toplevels_ex(std::vector<xm_win> &out, bool msg_only)
{
    std::vector<pid_t> pids;
    tt_xwin_pids(&pids);
    for (pid_t p : pids) xm_windows(p, NULL, msg_only ? XMQ_MESSAGE_ONLY : 0, out);
}
void tt_user32::foreign_toplevels_both(std::vector<xm_win> &top_out, std::vector<xm_win> &msg_out)
{
    std::vector<pid_t> pids;
    tt_xwin_pids(&pids);
    for (pid_t p : pids) xm_windows(p, NULL, XMQ_BOTH_, top_out, &msg_out);
}
void tt_user32::foreign_toplevels(std::vector<HWND> &out)
{
    std::vector<xm_win> v;
    foreign_toplevels_ex(v, false);
    for (const xm_win &w : v) out.push_back(w.hwnd);
}
/* descendants of a window of another process, depth-first */
void tt_user32::foreign_descendants(HWND parent, std::vector<xm_win> &out)
{
    pid_t pid = tt_xwin_owner(parent, NULL);
    if (pid) xm_windows(pid, parent, XMQ_RECURSIVE, out);
}
/* the direct children of parent that belong to other processes: all of a foreign parent's, or the
 * windows of other processes our window was made the parent of */
void tt_user32::foreign_children(HWND parent, std::vector<xm_win> &out)
{
    if (pid_t pid = tt_xwin_owner(parent, NULL)) { xm_windows(pid, parent, 0, out); return; }
    std::vector<HWND> xs; xchildren_of(parent, xs);
    for (HWND x : xs) {
        xm_win w; w.hwnd = x; w.parent = parent;
        w.tid = (uint32_t)0; tt_xwin_owner(x, &w.tid);
        tt_xwin_info xi; w.style = tt_xwin_query(x, &xi) ? xi.style : 0;
        if (foreign_strings(x, &w.cls, &w.text)) out.push_back(std::move(w));
    }
}
void tt_user32::foreign_thread_toplevels(DWORD tid, std::vector<HWND> &out)
{
    std::vector<pid_t> pids;
    tt_xwin_pids(&pids);
    for (pid_t p : pids) {
        std::vector<xm_win> v;
        xm_windows(p, NULL, XMQ_BOTH_, v);
        for (const xm_win &w : v) if (w.tid == tid) out.push_back(w.hwnd);
        if (!out.empty()) return;   /* a thread lives in one process */
    }
}
bool tt_user32::foreign_match(const xm_win &w, const void *cls, const void *title, bool unicode)
{
    if (cls) {
        WCHAR n[257] = {};
        if ((uintptr_t)cls < 0x10000) {   /* an atom: ours names the class (the system classes' are the same everywhere) */
            tt_class copy;
            if (!find_class_of(cls, NULL, unicode, &copy)) return false;
            memcpy(n, copy.name, sizeof n);
        } else if (unicode) {
            size_t clen = 0;
            if (!tt_safe_cwcsnlen((const WCHAR *)cls, 4096, &clen) || clen > 256) return false;
            if (clen && !tt_peek_copy(n, cls, clen * sizeof(WCHAR))) return false;
            n[clen] = 0;
        } else {
            size_t clen = 0;
            if (!tt_safe_cstrnlen((const char *)cls, 4096, &clen) || clen > 1024) return false;
            char ca[1025];
            if (clen && !tt_peek_copy(ca, cls, clen)) return false;
            ca[clen] = 0;
            int wn = !clen ? 0 : tt_acp_to_utf16(ca, (int)clen, nullptr, 0);
            if (wn < 0 || wn > 256) return false;
            if (wn > 0) tt_acp_to_utf16(ca, (int)clen, n, wn);
            n[wn] = 0;
        }
        if (wcscmp_ci(n, w.cls.data())) return false;
    }
    if (title) {
        if (unicode) {
            size_t tlen = 0;
            if (!tt_safe_cwcsnlen((const WCHAR *)title, 0x100000, &tlen)) return false;
            std::vector<WCHAR> tw;
            if (!tt::try_vec_grow(tw, tlen + 1u)) return false;
            tw.resize(tlen + 1u);
            if (tlen && !tt_peek_copy(tw.data(), title, tlen * sizeof(WCHAR))) return false;
            tw[tlen] = 0;
            if (wcscmp_ci(w.text.data(), tw.data())) return false;
        } else {
            size_t alen = 0;
            if (!tt_safe_cstrnlen((const char *)title, 0x100000, &alen)) return false;
            std::string at;
            if (!tt::try_str_reset_resize(at, alen)) return false;
            if (alen && !tt_peek_copy(&at[0], title, alen)) return false;
            WCHAR *t = tt_acp2w(at.c_str(), -1);
            if (!t) return false;
            bool eq = !wcscmp_ci(w.text.data(), t);
            free(t);
            if (!eq) return false;
        }
    }
    return true;
}
/* our windows' children in other processes (SetParent across processes): parent -> child, under win_lock */
struct xchild { HWND parent, child; };
static std::vector<xchild> *xchildren;
static size_t xchildren_count;
void tt_user32::xchild_note(HWND parent, HWND child, bool add)
{
    pthread_mutex_lock(&win_lock);
    if (!xchildren) {
        xchildren = new (std::nothrow) std::vector<xchild>();
        if (!xchildren) { pthread_mutex_unlock(&win_lock); return; }
    }
    for (size_t i = 0; i < xchildren->size(); i++) if ((*xchildren)[i].child == child) { xchildren->erase(xchildren->begin() + (long)i); break; }
    if (add && tt_window_get(parent) && tt::try_vec_grow(*xchildren, xchildren->size() + 1)) xchildren->push_back({ parent, child });
    __atomic_store_n(&xchildren_count, xchildren->size(), __ATOMIC_RELEASE);
    pthread_mutex_unlock(&win_lock);
}
/* the other processes' windows that are children of our window parent (live ones) */
void tt_user32::xchildren_of(HWND parent, std::vector<HWND> &out)
{
    if (!__atomic_load_n(&xchildren_count, __ATOMIC_ACQUIRE)) return;
    std::vector<HWND> v;
    pthread_mutex_lock(&win_lock);
    if (xchildren) {
        for (const xchild &c : *xchildren) {
            if (c.parent == parent) {
                if (!tt::try_vec_grow(v, v.size() + 1)) break;
                v.push_back(c.child);
            }
        }
    }
    pthread_mutex_unlock(&win_lock);
    for (HWND c : v) {
        if (tt_xwin_owner(c, NULL)) {
            if (!tt::try_vec_grow(out, out.size() + 1)) break;
            out.push_back(c);
        }
    }
}
/* GetWindowText / GetClassName of another process's window: the stored strings, as Windows reads them
 * without asking the window */
bool tt_user32::foreign_strings(HWND h, std::vector<WCHAR> *cls, std::vector<WCHAR> *text)
{
    tt_xm_hdr req = {}, rep = {};
    req.op = XM_QUERY;
    std::vector<uint8_t> out;
    if (!xm_call(h, &req, NULL, 0, &rep, &out, SMTO_BLOCK_, 5000)) return false;
    const WCHAR *p = (const WCHAR *)out.data(); size_t n = out.size() / 2, i = 0;
    while (i < n && p[i]) i++;
    if (i >= n) return false;
    if (cls) cls->assign(p, p + i + 1);
    size_t j = i + 1;
    while (j < n && p[j]) j++;
    if (j >= n) return false;
    if (text) text->assign(p + i + 1, p + j + 1);
    return true;
}
