/* Text asked from a window by messages: first its length, then the text. The window may be the program's own or
 * subclassed, so neither answer is a size to rely on; only what was allocated here is. */
#pragma once
#include "titania.h"
#include "guest_scratch.h"
#include "try_alloc.h"
#include "unwind_undo.h"
#include <limits.h>
#include <pthread.h>
#include <stdint.h>
#include <string>

namespace tt {

/* The text of a list or combo box item. LB_GETTEXT and CB_GETLBTEXT carry no buffer size: a procedure can write more
 * than the length it gave. The block is therefore in the program's heap, as on Windows, never in the host's or on the
 * stack, has at least 2048 bytes, and is read only up to `room` characters. */
struct ItemBlockTls {
    void *p;
    bool armed;
};
inline thread_local ItemBlockTls t_item_block;   /* the last small block of this thread: no heap call per message */
inline pthread_once_t g_item_block_once = PTHREAD_ONCE_INIT;
inline pthread_key_t g_item_block_key;
inline bool g_item_block_key_ok = false;

inline void item_block_tls_dtor(void *arg)
{
    auto *slot = static_cast<ItemBlockTls *>(arg);
    void *p = slot->p;
    slot->p = nullptr;
    slot->armed = false;
    if (p) tt_heap_free(p);
}
inline void item_block_key_init()
{
    g_item_block_key_ok = (pthread_key_create(&g_item_block_key, item_block_tls_dtor) == 0);
}
inline WINAPI __attribute__((noinline, cold)) bool item_block_arm_tls(ItemBlockTls *slot)
{
    pthread_once(&g_item_block_once, item_block_key_init);
    if (!g_item_block_key_ok || pthread_setspecific(g_item_block_key, slot) != 0) return false;
    slot->armed = true;
    return true;
}
struct ItemText {
    static constexpr size_t SMALL = 2048;
    const LRESULT len;      /* the length message's answer */
    const size_t room;      /* the same, or more: the text ends there at the latest */
    void *data = nullptr;   /* room + 1 characters of either kind, zeroed; null: len < 0, or no memory */
    LRESULT r = -1;         /* the text message's answer */
    UnwindUndo u;

    /* the block alone, for a caller that sends the text message itself */
    __attribute__((always_inline)) explicit ItemText(LRESULT n, bool more = false)
        : len(n), room(n < 0 ? 0 : more ? more_room((size_t)n) : (size_t)n),
          data(alloc_block(n, room)), u(data, free_block, false) {}
    /* send(message, wParam, lParam); text_msg: 0x0189 LB_GETTEXT or 0x0148 CB_GETLBTEXT. A length above max_len is taken
     * as -1. The text message is not sent when data is null. more: more_room() characters instead of the length */
    template <class Send>
    __attribute__((always_inline))
    ItemText(Send &&send, UINT text_msg, WPARAM item, bool wide, LRESULT max_len = INTPTR_MAX, bool more = false)
        : len(checked_len((LRESULT)send(text_msg == 0x0148 ? 0x0149u : 0x018Au, item, (LPARAM)0), max_len)),
          room(len < 0 ? 0 : more ? more_room((size_t)len) : (size_t)len),
          data(alloc_block(len, room)), u(data, free_block, false)
    {
        if (!data) return;
        r = (LRESULT)send(text_msg, item, (LPARAM)data);
        end(wide);
    }
    __attribute__((always_inline)) ~ItemText()
    {
        u.end();
        if (data && (room + 1) * 2 <= SMALL && !t_item_block.p &&
            (__builtin_expect(t_item_block.armed, 1) || item_block_arm_tls(&t_item_block)))
            t_item_block.p = data;
        else tt_heap_free(data);
    }
    ItemText(const ItemText &) = delete;
    ItemText &operator=(const ItemText &) = delete;

    void end(bool wide) { if (wide) ((WCHAR *)data)[room] = 0; else ((char *)data)[room] = 0; }
    /* What SendMessage hands between ANSI and Unicode for an item with this length: a window that said too little loses
     * nothing of a short text (Windows 11, sweep173 text.*) */
    static size_t more_room(size_t n) { return n >= SIZE_MAX / 8 ? n : n < 4 ? 8 : 2 * n + 1; }

private:
    static LRESULT checked_len(LRESULT n, LRESULT max_len) { return n > max_len ? -1 : n; }
    static void *alloc_block(LRESULT n, size_t r_chars)
    {
        if (n < 0 || r_chars >= SIZE_MAX / 2 - 1) return nullptr;
        size_t need = (r_chars + 1) * 2;
        if (need > SMALL) return tt_heap_alloc(need, true);
        void *p = t_item_block.p;
        t_item_block.p = nullptr;   /* a procedure that asks for a text itself gets another block */
        if (p || (p = tt_heap_alloc(SMALL, false))) memset(p, 0, need);   /* the rest is never read */
        return p;
    }
    static void free_block(void *p) { tt_heap_free(p); }
};

/* a window's text (GetWindowTextLengthW, GetWindowTextW); empty when the length is no size one can allocate */
static inline std::u16string window_text(HWND h)
{
    static void *len_slot, *text_slot;
    auto get_len = (int (WINAPI *)(HWND))tt_cached_builtin(&len_slot, "user32", "GetWindowTextLengthW");
    auto get_text = (int (WINAPI *)(HWND, WCHAR *, int))tt_cached_builtin(&text_slot, "user32", "GetWindowTextW");
    int n = get_len(h);
    if (n <= 0) return {};
    size_t bytes = 0;
    if (!tt::checked_mul((size_t)n + 2u, sizeof(WCHAR), &bytes)) return {};
    GuestScratchBuf buf(bytes);
    if (!buf) return {};
    WCHAR *b = reinterpret_cast<WCHAR *>(buf.get());
    get_text(h, b, n < INT_MAX ? n + 1 : n);
    b[(size_t)n + 1u] = 0;
    size_t len = tt_wcslen(b);
    std::u16string s;
    if (!tt::try_str_reserve(s, len)) return {};
    s.assign(reinterpret_cast<const char16_t *>(b), len);
    return s;
}

}
