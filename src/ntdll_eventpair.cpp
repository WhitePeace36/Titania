/*
 * NT EventPair syscalls (ntdll.dll Wave 4, Topic 533):
 *   NtCreateEventPair, NtOpenEventPair,
 *   NtSetHighEventPair, NtSetLowEventPair,
 *   NtWaitHighEventPair, NtWaitLowEventPair,
 *   NtSetHighWaitLowEventPair, NtSetLowWaitHighEventPair
 *   (+ paired Zw* exports).
 *
 * Windows 11 26100 makes no event pairs any more: NtCreateEventPair answers STATUS_NOT_IMPLEMENTED with every descriptor and
 * access recorded, with and without a name (sweep190 ntmore.NtCreateEventPair.*, own-tests wave_1340 and wave_1381). Not recorded,
 * and the answers Titania always gave: a bad name (C000000D, C0000024, C000003A, C000003B), and the other seven calls (C0000008,
 * C0000024, C0000034): no name leads to a pair and no handle is one.
 */
#include "titania.h"
#include <string>

extern NTSTATUS tt_nt_object_name(const void *oa, std::u16string &out, bool need_name);
extern NTSTATUS tt_obj_resolve_name(const void *oa_ptr, std::u16string &out, bool need_name, ULONG *attrs_out);

namespace {

constexpr NTSTATUS ST_NOT_IMPLEMENTED      = (NTSTATUS)0xC0000002;
constexpr NTSTATUS ST_INVALID_HANDLE       = (NTSTATUS)0xC0000008;
constexpr NTSTATUS ST_NO_MEMORY            = (NTSTATUS)0xC0000017;
constexpr NTSTATUS ST_OBJECT_TYPE_MISMATCH = (NTSTATUS)0xC0000024;
constexpr NTSTATUS ST_OBJECT_NAME_NOT_FOUND= (NTSTATUS)0xC0000034;
constexpr NTSTATUS ST_OBJECT_PATH_NOT_FOUND= (NTSTATUS)0xC000003A;

constexpr DWORD SYNCHRONIZE_            = 0x00100000u;
constexpr DWORD STANDARD_RIGHTS_READ_   = 0x00020000u;
constexpr DWORD STANDARD_RIGHTS_WRITE_  = 0x00020000u;
constexpr DWORD STANDARD_RIGHTS_EXECUTE_= 0x00020000u;
constexpr DWORD EVENT_PAIR_ALL_ACCESS_  = 0x001F0000u; /* STANDARD_RIGHTS_REQUIRED | SYNCHRONIZE */

DWORD map_eventpair_access(DWORD access)
{
    DWORD r = access & EVENT_PAIR_ALL_ACCESS_;
    if (access & 0x10000000u /* GENERIC_ALL */)     r |= EVENT_PAIR_ALL_ACCESS_;
    if (access & 0x80000000u /* GENERIC_READ */)    r |= STANDARD_RIGHTS_READ_;
    if (access & 0x40000000u /* GENERIC_WRITE */)   r |= STANDARD_RIGHTS_WRITE_;
    if (access & 0x20000000u /* GENERIC_EXECUTE */) r |= STANDARD_RIGHTS_EXECUTE_ | SYNCHRONIZE_;
    if (access & 0x02000000u /* MAXIMUM_ALLOWED */) r |= EVENT_PAIR_ALL_ACCESS_;
    return r ? r : 0x00800000u; /* TT_ACCESS_NONE */
}

NTSTATUS no_event_pair(HANDLE h) { return tt_is_pseudo_handle(h) || tt::handle(h, 0) ? ST_OBJECT_TYPE_MISMATCH : ST_INVALID_HANDLE; }

} // namespace

DWORD tt_eventpair_rights(DWORD access) { return map_eventpair_access(access); }

static WINAPI NTSTATUS tt_NtCreateEventPair(HANDLE *out, DWORD access, const void *oa)
{
    (void)access;
    NTSTATUS st = 0;
    if (!tt_probe_write_range(out, sizeof(HANDLE), &st)) return st;
    std::u16string name;
    /* WoW64 reads the descriptor before the call: C0000005 for one it cannot read, on x86 only (ntmore.*.descriptor_unreadable) */
    st = TT_64 ? tt_nt_object_name(oa, name, false) : tt_obj_resolve_name(oa, name, false, nullptr);
    return st ? st : ST_NOT_IMPLEMENTED;
}

static WINAPI NTSTATUS tt_NtOpenEventPair(HANDLE *out, DWORD access, const void *oa)
{
    (void)access;
    NTSTATUS st = 0;
    if (!tt_probe_write_range(out, sizeof(HANDLE), &st)) return st;
    std::u16string name;
    if ((st = tt_obj_resolve_name(oa, name, true, nullptr))) return st;
    tt::U8 u8((const WCHAR *)name.c_str(), (int)name.size());
    if (!u8.c_str()) return ST_NO_MEMORY;
    DWORD err = 0;
    char *cn = tt_pns_translate(u8, &err);
    if (err) return ST_OBJECT_PATH_NOT_FOUND;
    tt_object *o = tt_named_lookup(cn ? cn : u8.c_str());
    free(cn);
    if (!o) return ST_OBJECT_NAME_NOT_FOUND;
    tt_object_release(o);
    return ST_OBJECT_TYPE_MISMATCH;
}

static WINAPI NTSTATUS tt_NtSetHighEventPair(HANDLE h) { return no_event_pair(h); }
static WINAPI NTSTATUS tt_NtSetLowEventPair(HANDLE h) { return no_event_pair(h); }
static WINAPI NTSTATUS tt_NtWaitHighEventPair(HANDLE h) { return no_event_pair(h); }
static WINAPI NTSTATUS tt_NtWaitLowEventPair(HANDLE h) { return no_event_pair(h); }
static WINAPI NTSTATUS tt_NtSetHighWaitLowEventPair(HANDLE h) { return no_event_pair(h); }
static WINAPI NTSTATUS tt_NtSetLowWaitHighEventPair(HANDLE h) { return no_event_pair(h); }

#define TT_NTZW(name) TT_X(Nt##name), { "Zw" #name, (void *)tt_Nt##name }

TT_EXPORTS("ntdll", ntdll_eventpair,
    TT_NTZW(CreateEventPair),
    TT_NTZW(OpenEventPair),
    TT_NTZW(SetHighEventPair),
    TT_NTZW(SetLowEventPair),
    TT_NTZW(WaitHighEventPair),
    TT_NTZW(WaitLowEventPair),
    TT_NTZW(SetHighWaitLowEventPair),
    TT_NTZW(SetLowWaitHighEventPair))
