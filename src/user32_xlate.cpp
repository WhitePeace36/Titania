/* user32_xlate.cpp: A/W message translation, window procedures, SendMessage to other threads (split from user32.cpp) */
#include "user32_internal.h"

/* ------------------------------------------------------------------ A/W message translation */
/* Windows translates the parameters of character and text messages whenever the API that hands a message
 * over (SendMessageA/W & co., DispatchMessageA/W, CallWindowProcA/W, CreateWindowExA/W) and the procedure
 * that gets it are not of the same kind (Wine: winproc.c WINPROC_CallProcAtoW / WtoA, message.c
 * map_wparam_AtoW / WtoA). Posted characters are queued in UTF-16; GetMessageA/PeekMessageA give them in
 * the ANSI code page, a double-byte character as two WM_CHARs. Same kinds, and every other message, go
 * through untouched (the fast path is one bit test). A UTF-8 ANSI code page keeps characters as UTF-16
 * codes (topic 67), text is still converted. The procedure's kind: the API that installed it
 * (w->proc_unicode); Titania's own control procedures take characters as UTF-16 whatever their kind,
 * text in the kind of the window (w->unicode, which their code reads). */
static __thread uint8_t map_lead[MAP_N];      /* per path: a DBCS lead byte waiting for its trail byte */
static __thread MSG get_trail;                /* GetMessageA/PeekMessageA: the trail byte of a double-byte WM_CHAR (message 0: none) */
bool tt_user32::value_char_msg(UINT m) { return is_char_msg(m) || m == 0x0286 || m == 0x002F || m == 0x0120 || m == 0x00CC; }
/* does procedure p of kind `unicode` take message m in UTF-16 when it runs for window w (may be NULL)?
 * An application procedure: its kind. Titania's own: the A/W default procedures take their own kind;
 * the control procedures take characters as UTF-16 and text in the window's kind (w->unicode, which
 * their code reads), whatever kind a caller takes them to be (review 99 M3: a raw control procedure
 * from GetClassLongPtr/GetClassInfo, or one set back by SetWindowLongPtrA, got text of the caller's
 * kind; DefDlgProcA/DefMDIChildProcA as class procedures got UTF-16 characters for ANSI code) */
tt_user32::base_defprocs_t tt_user32::base_defprocs;
static pthread_mutex_t defprocs_lock = PTHREAD_MUTEX_INITIALIZER;
/* GetProcAddress and IAT imports for base DLLs (ntdll, user32) can resolve to in-image .text thunks
 * rather than raw host ELF pointers inside [__executable_start, etext). Cache those thunk addresses
 * once per module so runtime_proc() and runtime_takes_unicode() recognize DefWindowProc/DefDlgProc/
 * DefMDIChildProc and NtdllDefWindowProc/NtdllDialogWndProc A/W identically to Windows on both x64 and i386. */
__attribute__((noinline)) void tt_user32::base_defprocs_init(void)
{
    pthread_mutex_lock(&defprocs_lock);
    if (base_defprocs.state >= 2) { pthread_mutex_unlock(&defprocs_lock); return; }
    if (!base_defprocs.nt_size) {
        if (tt_module *nt = tt_find_module_by_name("ntdll.dll")) {
            base_defprocs.ansi[3] = tt_get_proc_address(nt, "NtdllDefWindowProc_A", 0);
            base_defprocs.ansi[4] = tt_get_proc_address(nt, "NtdllDialogWndProc_A", 0);
            base_defprocs.wide[3] = tt_get_proc_address(nt, "NtdllDefWindowProc_W", 0);
            base_defprocs.wide[4] = tt_get_proc_address(nt, "NtdllDialogWndProc_W", 0);
            base_defprocs.nt_lo = (uintptr_t)nt->base;
            __atomic_store_n(&base_defprocs.nt_size, nt->size, __ATOMIC_RELEASE);
        }
    }
    if (!base_defprocs.u32_size) {
        if (tt_module *u32 = tt_find_module_by_name("user32.dll")) {
            base_defprocs.ansi[0] = tt_get_proc_address(u32, "DefWindowProcA", 0);
            base_defprocs.ansi[1] = tt_get_proc_address(u32, "DefDlgProcA", 0);
            base_defprocs.ansi[2] = tt_get_proc_address(u32, "DefMDIChildProcA", 0);
            base_defprocs.wide[0] = tt_get_proc_address(u32, "DefWindowProcW", 0);
            base_defprocs.wide[1] = tt_get_proc_address(u32, "DefDlgProcW", 0);
            base_defprocs.wide[2] = tt_get_proc_address(u32, "DefMDIChildProcW", 0);
            base_defprocs.u32_lo = (uintptr_t)u32->base;
            __atomic_store_n(&base_defprocs.u32_size, u32->size, __ATOMIC_RELEASE);
        }
    }
    if (base_defprocs.nt_size && base_defprocs.u32_size)
        __atomic_store_n(&base_defprocs.state, 2, __ATOMIC_RELEASE);
    else if (base_defprocs.nt_size || base_defprocs.u32_size)
        __atomic_store_n(&base_defprocs.state, 1, __ATOMIC_RELEASE);
    pthread_mutex_unlock(&defprocs_lock);
}
__attribute__((noinline)) bool tt_user32::runtime_takes_unicode(const tt_window *w, const void *p, bool unicode, UINT m)
{
    if (p == (const void *)tt_DefWindowProcA || p == tt_defdlgproc_a || p == tt_defmdichildproc_a) return false;
    if (p == (const void *)tt_DefWindowProcW || p == tt_defdlgproc_w || p == tt_defmdichildproc_w) return true;
    if (!runtime_proc_elf(p)) {
        if (__atomic_load_n(&base_defprocs.u32_size, __ATOMIC_ACQUIRE)) {
            for (int i = 0; i < 3; i++) {
                if (base_defprocs.ansi[i] && p == base_defprocs.ansi[i]) return false;
                if (base_defprocs.wide[i] && p == base_defprocs.wide[i]) return true;
            }
        }
        if (__atomic_load_n(&base_defprocs.nt_size, __ATOMIC_ACQUIRE)) {
            for (int i = 3; i < 5; i++) {
                if (base_defprocs.ansi[i] && p == base_defprocs.ansi[i]) return false;
                if (base_defprocs.wide[i] && p == base_defprocs.wide[i]) return true;
            }
        }
        return unicode;
    }
    return value_char_msg(m) || m == 0x0087 /* WM_GETDLGCODE: the MSG's character */ || (w ? w->unicode : unicode);
}
static WCHAR acp_char(const char *b, int n)
{
    WCHAR c[2] = { 0, 0 };
    return tt_acp_to_utf16(b, n, c, 2) >= 1 ? c[0] : 0;
}
int tt_user32::char_acp(WCHAR c, unsigned char out[2])   /* 1 or 2 bytes */
{
    char b[8];
    int n = tt_utf16_to_acp(&c, 1, b, (int)sizeof b);
    if (n <= 0) { out[0] = '?'; return 1; }
    out[0] = (unsigned char)b[0]; out[1] = n > 1 ? (unsigned char)b[1] : 0;
    return n > 1 ? 2 : 1;
}
/* an ANSI character message's wParam in UTF-16 (map_wparam_AtoW). false: a WM_CHAR lead byte, kept for
 * the trail byte of the next one on the same path; nothing is delivered */
bool tt_user32::char_atow(UINT m, WPARAM *wp, int slot)
{
    if (tt_cp_is_utf8(tt_acp)) return true;
    char ch[2];
    unsigned char lo = (unsigned char)*wp, hi = (unsigned char)(*wp >> 8);
    WCHAR c;
    if (m == WM_CHAR) {
        if (hi) { ch[0] = (char)lo; ch[1] = (char)hi; c = acp_char(ch, 2); map_lead[slot] = 0; }   /* both bytes at once: lead in the low byte */
        else if (map_lead[slot]) { ch[0] = (char)map_lead[slot]; ch[1] = (char)lo; c = acp_char(ch, 2); map_lead[slot] = 0; }
        else if (!tt_acp_lead(lo)) { ch[0] = (char)lo; c = acp_char(ch, 1); }
        else { map_lead[slot] = lo; return false; }
        *wp = c;
        return true;
    }
    if (m == 0x0286) {   /* WM_IME_CHAR: lead byte in the high byte */
        if (hi) { ch[0] = (char)hi; ch[1] = (char)lo; c = acp_char(ch, 2); } else { ch[0] = (char)lo; c = acp_char(ch, 1); }
    } else if (hi && tt_acp_lead(lo)) { ch[0] = (char)lo; ch[1] = (char)hi; c = acp_char(ch, 2); }
    else { ch[0] = (char)lo; c = acp_char(ch, 1); }
    *wp = (*wp & ~(WPARAM)0xFFFF) | c;
    return true;
}
/* a UTF-16 character message's wParam in the ANSI code page for a procedure (not WM_CHAR: that one is
 * called once per byte) */
WPARAM tt_user32::char_wtoa(WPARAM wp)
{
    if (tt_cp_is_utf8(tt_acp)) return wp;
    unsigned char b[2];
    int n = char_acp((WCHAR)wp, b);
    return (wp & ~(WPARAM)0xFFFF) | (n == 2 ? (WPARAM)((b[0] << 8) | b[1]) : b[0]);
}
/* GetMessageA / PeekMessageA: a retrieved UTF-16 character in the ANSI code page; a double-byte WM_CHAR
 * gives its lead byte now and its trail byte on the next retrieval (when it was removed) */
void tt_user32::msg_wtoa(MSG *m, bool remove)
{
    if (!value_char_msg(m->message) || tt_cp_is_utf8(tt_acp)) return;
    unsigned char b[2];
    if (m->message == WM_CHAR && !(m->wParam >> 16)) {
        int n = char_acp((WCHAR)m->wParam, b);
        if (n == 2 && remove) { get_trail = *m; get_trail.wParam = b[1]; }
        m->wParam = b[0];
        return;
    }
    if (m->message == 0x0286) { m->wParam = char_wtoa(m->wParam); return; }
    int n = char_acp((WCHAR)m->wParam, b);
    m->wParam = (m->wParam & ~(WPARAM)0xFFFF) | b[0] | (n == 2 ? (WPARAM)b[1] << 8 : 0);
}
/* the kept trail byte, when the call's filters let a WM_CHAR of its window through (review 99 L5: the
 * hWnd filter was ignored) */
bool tt_user32::get_trail_take(MSG *m, HWND h, UINT first, UINT last, bool remove)
{
    if (!get_trail.message || !m) return false;
    if ((first || last) && (first > WM_CHAR || last < WM_CHAR)) return false;
    if (!hwnd_matches(h, get_trail.hwnd)) return false;
    *m = get_trail;
    if (remove) get_trail.message = 0;
    return true;
}
/* LB_/CB_ string messages carry strings only for list boxes with strings (else item data) */
bool tt_user32::lb_strings(tt_window *w, UINT m)
{
    DWORD s = w ? w->style : 0;
    if (m < 0x0180) return !(s & 0x30 /* CBS_OWNERDRAWFIXED | VARIABLE */) || (s & 0x200 /* CBS_HASSTRINGS */);
    return !(s & 0x30 /* LBS_OWNERDRAWFIXED | VARIABLE */) || (s & 0x40 /* LBS_HASSTRINGS */);
}
/* whole characters of the n-character UTF-16 string s into out (cap bytes, no NUL) */
int tt_user32::w2a_cut(const WCHAR *s, int n, char *out, int cap)
{
    if (n <= 0 || cap <= 0) return 0;
    char *a = tt_w2acp(s, n);
    if (!a) return 0;
    int k = 0, len = (int)strlen(a);
    while (k < len) { int step = (int)(tt_cp_next_char(tt_acp, a + k) - (a + k)); if (step <= 0) step = 1; if (k + step > cap) break; k += step; }
    memcpy(out, a, (size_t)k); free(a);
    return k;
}
int tt_user32::a2w_cut(const char *s, int n, WCHAR *out, int cap)
{
    if (n <= 0 || cap <= 0) return 0;
    WCHAR *w = tt_acp2w(s, n);
    if (!w) return 0;
    int k = (int)tt_wcslen(w); if (k > cap) k = cap;
    memcpy(out, w, (size_t)k * 2); free(w);
    return k;
}
/* one string of a create structure in the other kind (an atom or NULL stays); 0xFFFF + id (a resource
 * name) becomes 0xFF + id in ANSI */
void *tt_user32::xl_str(const void *s, bool to_uni)
{
    if ((uintptr_t)s < 0x10000) return nullptr;
    if (to_uni) return tt_acp2w((const char *)s, -1);   /* no 0xFF form here: 1251's 0xFF is a letter (Wine: the same) */
    const WCHAR *w = (const WCHAR *)s;
    if (w[0] == 0xFFFF) { char *a = (char *)calloc(4, 1); if (a) { a[0] = (char)0xFF; a[1] = (char)w[1]; a[2] = (char)(w[1] >> 8); } return a; }
    return tt_w2acp(w, -1);
}
/* window procedure handles: GetWindowLongPtrA/W(GWLP_WNDPROC) of a procedure of the other kind gives
 * 0xFFFF0000 | index instead of the procedure (Windows and Wine do the same), and CallWindowProcA/W
 * translate through it */
#define PROC_SLOTS 4096
static struct { WNDPROC proc; bool unicode; } proc_slot[PROC_SLOTS];
static int proc_slots;
static pthread_mutex_t proc_lock = PTHREAD_MUTEX_INITIALIZER;
bool tt_user32::proc_from_handle(const void *h, WNDPROC *p, bool *unicode)
{
    unsigned i = (unsigned)((uintptr_t)h & 0xFFFF);
    if (i >= (unsigned)__atomic_load_n(&proc_slots, __ATOMIC_ACQUIRE)) return false;
    *p = proc_slot[i].proc; *unicode = proc_slot[i].unicode;
    return true;
}
/* procedure p of kind `unicode` as a caller of kind want_unicode sees it */
WNDPROC tt_user32::proc_for(WNDPROC p, bool unicode, bool want_unicode)
{
    if (!p || unicode == want_unicode) return p;
    pthread_mutex_lock(&proc_lock);
    int i = 0;
    while (i < proc_slots && !(proc_slot[i].proc == p && proc_slot[i].unicode == unicode)) i++;
    if (i == proc_slots) {
        if (i == PROC_SLOTS) { pthread_mutex_unlock(&proc_lock); return p; }   /* full (Wine: the same): the procedure itself */
        proc_slot[i].proc = p; proc_slot[i].unicode = unicode;
        __atomic_store_n(&proc_slots, i + 1, __ATOMIC_RELEASE);
    }
    pthread_mutex_unlock(&proc_lock);
    return (WNDPROC)(uintptr_t)(0xFFFF0000u | (unsigned)i);
}
/* calls window w's procedure with a message handed over by an API of kind from_unicode; the translation
 * is out of line so that the common case stays a bit test and a call */
__attribute__((noinline)) LRESULT tt_user32::call_wndproc_xlate(tt_window *w, WNDPROC p, UINT m, WPARAM wp, LPARAM lp, bool to, int slot)
{
    return translate(w, m, wp, lp, to, slot, [&](UINT m2, WPARAM a, LPARAM b) { return call_proc_in_ctx(w, p, w->hwnd, m2, a, b); });
}

/* sent messages are handled in the order they were sent (bug: the list was a stack, so two
 * SendNotifyMessage calls arrived reversed) */
enum { WEV_QUEUE_MAX = 1024 };
bool tt_user32::queue_sent(tt_thread *t, tt_sent *s)
{
    queue_ref ref(t);
    struct tt_msgq *q = ref.q;
    if (q == &dead_queue) { if (s->kind != SENT_WAIT) sent_free_unwaited(s); return false; }   /* the thread ended (a waiting sender sees it finished and stops) */
    s->next = NULL;
    s->queued_ms = tt_tick_ms();
    tt_sent *drop = NULL;
    pthread_mutex_lock(&q->lock);
    if (s->kind == SENT_WINEVENT) {
        /* a window's LOCATIONCHANGEs for one hook while the hooking thread does not pump: the newest replaces the
         * one still waiting, if nothing was queued after it. A thread with WEV_QUEUE_MAX events waiting loses the
         * oldest (a hook thread that never pumps, e.g. one whose in-context hook hears other processes,
         * must not make the queue grow without end; Windows drops events for hung hook threads, too). */
        tt_sent *l = q->wev_loc;
        if (s->msg == 0x800B && l && l == q->sent_tail && l->hwnd == s->hwnd && l->w == s->w && l->l == s->l && l->cb_data == s->cb_data) {
            l->arg[1] = s->arg[1];
            pthread_mutex_unlock(&q->lock);
            sent_free_unwaited(s);
            return true;
        }
        if (q->wev_n >= WEV_QUEUE_MAX) {
            tt_sent **p = &q->sent;
            while (*p && (*p)->kind != SENT_WINEVENT) p = &(*p)->next;
            if (*p) {
                drop = *p; *p = drop->next;
                if (q->sent_tail == drop) { q->sent_tail = NULL; for (tt_sent *x = q->sent; x; x = x->next) q->sent_tail = x; }
                if (q->wev_loc == drop) q->wev_loc = NULL;
                q->wev_n--;
            }
        }
        q->wev_n++;
        q->wev_loc = s->msg == 0x800B ? s : NULL;
    } else q->wev_loc = NULL;
    if (q->sent_tail) q->sent_tail->next = s; else q->sent = s;
    q->sent_tail = s;
    pthread_mutex_unlock(&q->lock);
    if (drop) sent_free_unwaited(drop);
    __atomic_or_fetch(&q->changed, (uint32_t)QS_SENDMESSAGE_, __ATOMIC_RELEASE);
    tt_thread_wake_msg(t);
    if (__atomic_load_n(&q->xwaiting, __ATOMIC_SEQ_CST)) { uint64_t one = 1; ssize_t k = write(q->xwait_fd1 - 1, &one, sizeof one); (void)k; }   /* it waits for another process */
    return true;
}
/* the receiving thread is hung (SMTO_ABORTIFHUNG, IsHungAppWindow): a message sent to it has waited 5 s */
bool tt_user32::thread_hung(tt_thread *t)
{
    queue_ref ref(t);
    struct tt_msgq *q = ref.q;
    if (q == &dead_queue) return false;
    pthread_mutex_lock(&q->lock);
    bool hung = q->sent && tt_tick_ms() - q->sent->queued_ms >= 5000;
    pthread_mutex_unlock(&q->lock);
    return hung;
}
/* a SENT_WAIT handled (receiver) or given up (sender): the second one frees it. Another process's
 * message is answered right here, on the receiving thread (one thread switch less on the round trip
 * than through the connection's thread): done goes 0 -> 3 (answering: the connection thread neither
 * gives up nor closes the socket meanwhile) -> 1. */
static void sent_finish(tt_sent *s)
{
    int z = 0;
    if (!s->sender && s->xsock) {
        if (!__atomic_compare_exchange_n(&s->done, &z, 3, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) { free(s->xbuf); free(s); return; }   /* abandoned */
        xm_answer(s);
        __atomic_store_n(&s->done, 1, __ATOMIC_RELEASE);
        tt_futex_wake((uint32_t *)&s->done, 1);
        return;
    }
    if (__atomic_compare_exchange_n(&s->done, &z, 1, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        if (s->sender) tt_thread_wake(s->sender);
        else tt_futex_wake((uint32_t *)&s->done, 1);   /* another process's: its connection thread waits on done */
    } else free(s);   /* abandoned */
}
bool tt_user32::sent_abandon(tt_sent *s)   /* false: it was handled meanwhile (the result is valid; the caller frees it) */
{
    int z = 0;
    return __atomic_compare_exchange_n(&s->done, &z, 2, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
}
/* SendMessage(Timeout). from: 0 Titania's own callers (no translation), 1 an A function, 2 a W function
 * (A/W translation for the receiving procedure, on the receiver's thread). Another thread's window: the
 * message is queued to the owner and the sender waits, handling the messages sent to itself meanwhile
 * (Windows: two threads that send to each other do not deadlock; bug: the wait only slept). false:
 * timeout (ERROR_TIMEOUT), hung receiver, or the window or its thread went away. */
bool tt_user32::send_message_ex(HWND h, UINT m, WPARAM wp, LPARAM lp, uint8_t from, UINT flags, UINT timeout, LRESULT *res)
{
    *res = 0;
    tt_window *w = tt_window_get(h);
    if (!w) {
        if (tt_xwin_owner(h, NULL)) return xproc_send(h, m, wp, lp, from, flags, timeout, res);
        if (from) tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE);
        return false;
    }
    tt_thread *me = tt_ensure_thread();
    if (w->thread == me) {
        if (from && __builtin_expect(xlate_msg(m), 0)) *res = call_wndproc_from(w, m, wp, lp, from == 2, MAP_SEND);
        else *res = call_wndproc(w, m, wp, lp);
        return true;
    }
    if ((flags & SMTO_ABORTIFHUNG_) && thread_hung(w->thread)) { tt_set_last_error(1460 /* ERROR_TIMEOUT */); return false; }
    tt_sent *s = ((tt_sent*)calloc(1, sizeof *s));
    s->hwnd = h; s->msg = m; s->w = wp; s->l = lp; s->sender = me; s->kind = SENT_WAIT; s->from = from;
    if (!queue_sent(w->thread, s)) { free(s); tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return false; }
    uint64_t start = timeout != XM_NO_TIMEOUT ? tt_tick_ms() : 0;
    int gave_up = 0;   /* 1 timeout, 2 the receiver went away */
    int d;
    bool pump_sent_msg = !(flags & SMTO_BLOCK_);
    if (pump_sent_msg) __atomic_add_fetch(&me->msg_waiting, 1, __ATOMIC_SEQ_CST);
    while (!(d = __atomic_load_n(&s->done, __ATOMIC_ACQUIRE))) {
        uint32_t seq = __atomic_load_n(&me->wake_seq, __ATOMIC_ACQUIRE);
        struct tt_msgq *mq = pump_sent_msg ? __atomic_load_n(&me->msgq, __ATOMIC_ACQUIRE) : NULL;   /* made by whoever sends to us first */
        if (mq && mq != &dead_queue && __atomic_load_n(&mq->sent, __ATOMIC_ACQUIRE)) { process_sent(mq); continue; }
        if (__atomic_load_n(&s->done, __ATOMIC_ACQUIRE)) break;
        long wait_ns = 5000000;
        if (timeout != XM_NO_TIMEOUT) {
            uint64_t el = tt_tick_ms() - start;
            if (el >= timeout && !((flags & SMTO_NOTIMEOUTIFNOTHUNG_) && !thread_hung(w->thread))) { gave_up = 1; break; }
            /* in milliseconds first: (long)(ms * 1000000) overflowed a 32-bit long from 2148 ms on (L1), and a
             * negative wait made the sender spin on a core until about 2 s before the timeout */
            if (el < timeout && timeout - el < 5) wait_ns = (long)(timeout - el) * 1000000L;
        }
        struct timespec ts = { 0, wait_ns };
        __atomic_exchange_n(&me->wake_sleeping, 1, __ATOMIC_SEQ_CST);
        if (!__atomic_load_n(&s->done, __ATOMIC_ACQUIRE) && __atomic_load_n(&me->wake_seq, __ATOMIC_ACQUIRE) == seq)
            tt_futex_wait(&me->wake_seq, seq, &ts);
        __atomic_store_n(&me->wake_sleeping, 0, __ATOMIC_RELAXED);
        /* a handler that destroys its own window and goes on (WM_CLOSE, a "quit" message) still answers: only
         * a message not started yet is given up with its window (M5: the result was lost) */
        if ((w->destroyed && !__atomic_load_n(&s->started, __ATOMIC_ACQUIRE)) || w->thread->finished) { gave_up = 2; break; }
    }
    if (pump_sent_msg) __atomic_sub_fetch(&me->msg_waiting, 1, __ATOMIC_RELEASE);
    if (d == 4 || (gave_up && __atomic_load_n(&s->done, __ATOMIC_ACQUIRE) == 4)) {   /* dropped with the receiving thread's queue */
        free(s);
        tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE);
        return false;
    }
    if (gave_up && sent_abandon(s)) {   /* the receiver frees it when (if ever) it gets to it */
        tt_set_last_error(gave_up == 1 ? 1460 /* ERROR_TIMEOUT */ : ERROR_INVALID_WINDOW_HANDLE);
        return false;
    }
    *res = s->result;
    free(s);
    return true;
}
LRESULT tt_user32::send_message_from(HWND h, UINT m, WPARAM wp, LPARAM lp, uint8_t from)
{
    tt_window *w = tt_window_get(h);
    if (__builtin_expect(w && w->thread == tt_ensure_thread(), 1)) {   /* the fast path: no change since the translation came */
        if (from && __builtin_expect(xlate_msg(m), 0)) return call_wndproc_from(w, m, wp, lp, from == 2, MAP_SEND);
        return call_wndproc(w, m, wp, lp);
    }
    /* cross-thread or another process: queued to the owner, waited for (our own sent messages handled meanwhile).
     * (no pin: the receiver only stores into s and wakes me; a sender that gave up leaves s to it, and a late
     * wake lands on type-stable tt_thread memory) */
    LRESULT r;
    send_message_ex(h, m, wp, lp, from, 0, XM_NO_TIMEOUT, &r);
    return r;
}
LRESULT tt_user32::send_message(HWND h, UINT m, WPARAM wp, LPARAM lp) { return send_message_from(h, m, wp, lp, 0); }

void tt_user32::process_sent(struct tt_msgq *q)
{
    if (!__atomic_load_n(&q->sent, __ATOMIC_ACQUIRE)) return;   /* fast path: PeekMessage polls this */
    for (;;) {
        pthread_mutex_lock(&q->lock);
        tt_sent *s = q->sent;
        if (s) {
            q->sent = s->next;
            if (!q->sent) q->sent_tail = NULL;
            if (q->wev_loc == s) q->wev_loc = NULL;
            if (s->kind == SENT_WINEVENT) q->wev_n--;
        }
        pthread_mutex_unlock(&q->lock);
        if (!s) return;
        if (s->kind == SENT_REPLY) { s->cb(s->hwnd, s->msg, s->cb_data, s->result); free(s); continue; }
        if (s->kind == SENT_WINEVENT) { wev_run(s); sent_free_unwaited(s); continue; }   /* (its window may be gone: EVENT_OBJECT_DESTROY) */
        /* a sender that gave up (timeout): Windows still runs the message. Not one of this process
         * whose parameters point at memory: the sender's buffers may be gone (another process's are
         * copies in s) */
        if (s->kind == SENT_WAIT && s->sender && __atomic_load_n(&s->done, __ATOMIC_ACQUIRE) == 2 && pointer_message(s->msg, s->w, s->l)) { free(s); continue; }
        tt_window *sw = tt_window_get(s->hwnd);
        __atomic_store_n(&s->started, 1, __ATOMIC_RELEASE);
        if (s->run) s->result = sw ? s->run(s) : 0;
        else if (!sw) s->result = 0;   /* destroyed meanwhile */
        else s->result = s->from ? call_wndproc_from(sw, s->msg, s->w, s->l, s->from == 2, MAP_SEND) : call_wndproc(sw, s->msg, s->w, s->l);
        if (s->kind == SENT_NOTIFY) { free(s); continue; }
        if (s->kind == SENT_CALLBACK) { s->kind = SENT_REPLY; queue_sent(s->sender, s); continue; }
        sent_finish(s);
    }
}

