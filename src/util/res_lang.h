/*
 * The language of a resource a lookup gets, as recorded on Windows 11 26100 (run 23, sweep360): the one rule for every
 * walk of a resource directory.
 */
#pragma once
#include "titania.h"

/* The calling thread's preferred UI languages, the thread's own first, then those of the process, the user and the system, each
 * followed by its neutral parent (kernel32_ext.cpp). Kept per thread and made anew after a change; never empty. */
int tt_ui_languages(const WORD **list);
extern "C" DWORD tt_nls_user_lcid(void);   /* nls.cpp */

namespace tt {
/* the entry for lang among the n (at least one) language entries e of a resource, or nullptr: ERROR_RESOURCE_LANG_NOT_FOUND */
template <class ENTRY> const ENTRY *res_pick_language(const ENTRY *e, uint32_t n, WORD lang)
{
    auto exact = [&](WORD l) -> const ENTRY * {
        for (uint32_t i = 0; i < n; i++) if (!(e[i].Name & 0x80000000u) && (WORD)e[i].Name == l) return &e[i];
        return nullptr;
    };
    if (lang & 0x3FF) {   /* a given one: itself, its neutral form, then 0000 */
        const ENTRY *h = exact(lang);
        if (!h) h = exact(lang & 0x3FF);
        return h ? h : exact(0);
    }
    if (n == 1) return e;
    if (const ENTRY *h = exact(lang)) return h;   /* 0000 before every wish of the thread; 0400, 0800...: that very number */
    const WORD *ui;
    int k = tt_ui_languages(&ui);
    for (int i = 0; i < k; i++) if (const ENTRY *h = exact(ui[i])) return h;
    if (tt_thread_has_teb())   /* the thread's locale: TEB.CurrentLocale, as GetThreadLocale */
        if (const ENTRY *h = exact((WORD)*(const volatile ULONG *)(tt_teb() + (TT_64 ? 0x108 : 0xC4)))) return h;
    if (const ENTRY *h = exact((WORD)tt_nls_user_lcid())) return h;
    /* Then Windows takes the first entry. Recorded only where en-US was the system's language and so in the list: on a PC in another
     * language US English still goes first, as Titania always had it. */
    if (const ENTRY *h = exact(0x0409)) return h;
    return e;
}
}
