#pragma once
/* The object of a handle together with the rights of the same handle. Two separate look-ups are an ABA race: a
 * handle closed in between gives rights 0, which means all of them, and one opened again under the same value gives those of
 * another object (bug: a file was cut through a handle that may only append, tests/test_nt_files_1440.c rights). */
#include "titania.h"

extern WINAPI tt_object *tt_handle_get_ms(HANDLE h, int type, DWORD *access_out);   /* sync.cpp */
/* Cold single-lock lookup returning object, granted rights, and handle flags (INHERIT/PROTECT_FROM_CLOSE) atomically. */
extern tt_object *tt_handle_get_rights_flags(HANDLE h, int type, DWORD *access_out, uint8_t *flags_out);   /* sync.cpp */

/* as tt_nt_ref; *rights: those of h, 0 for a pseudo handle (all rights) */
static inline __attribute__((always_inline)) NTSTATUS tt_nt_ref_rights(HANDLE h, int want_type, tt::Ref &out, DWORD *rights)
{
    *rights = 0;
    if (tt_is_pseudo_handle(h)) return tt_nt_ref(h, want_type, out);
    out = tt::Ref(tt_handle_get_ms(h, 0, rights));
    if (!out) return (NTSTATUS)0xC0000008;
    if (want_type && out->type != want_type) { out = tt::Ref(); return (NTSTATUS)0xC0000024; }
    return 0;
}
/* as tt::handle; *rights as above */
static inline __attribute__((always_inline)) tt::Ref tt_ref_rights(HANDLE h, int type, DWORD *rights)
{
    *rights = 0;
    return tt::Ref(tt_handle_get_ms(h, type, rights));
}
/* rights 0: unrestricted */
static inline bool tt_rights_all(DWORD rights, DWORD want) { return !rights || (rights & want) == want; }
static inline bool tt_rights_any(DWORD rights, DWORD any_of) { return !rights || (rights & any_of); }
