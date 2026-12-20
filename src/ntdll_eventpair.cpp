/*
 * NT EventPair synchronization syscalls (ntdll.dll Wave 4, Topic 533):
 *   NtCreateEventPair, NtOpenEventPair,
 *   NtSetHighEventPair, NtSetLowEventPair,
 *   NtWaitHighEventPair, NtWaitLowEventPair,
 *   NtSetHighWaitLowEventPair, NtSetLowWaitHighEventPair
 *   (+ paired Zw* exports).
 *
 * Backed by a real TT_OBJ_CUSTOM ('EVPR') two-event auto-reset synchronization
 * object with process-wide NT namespace registration (tt_named_insert/lookup)
 * and full handle access-right enforcement.
 */
#include "titania.h"
#include <cstring>
#include <pthread.h>
#include <string>
#include <new>

struct SD_;
namespace tt_sec { bool probe_sd_read(const SD_ *sd, NTSTATUS *status); }
extern NTSTATUS tt_obj_resolve_name(const void *oa_ptr, std::u16string &out, bool need_name, ULONG *attrs_out);

namespace {

constexpr NTSTATUS ST_OK                   = 0;
constexpr NTSTATUS ST_OBJECT_NAME_EXISTS   = 0x40000000;
constexpr NTSTATUS ST_ACCESS_VIOLATION     = (NTSTATUS)0xC0000005;
constexpr NTSTATUS ST_INVALID_HANDLE       = (NTSTATUS)0xC0000008;
constexpr NTSTATUS ST_INVALID_PARAMETER    = (NTSTATUS)0xC000000D;
constexpr NTSTATUS ST_NO_MEMORY            = (NTSTATUS)0xC0000017;
constexpr NTSTATUS ST_ACCESS_DENIED        = (NTSTATUS)0xC0000022;
constexpr NTSTATUS ST_OBJECT_TYPE_MISMATCH = (NTSTATUS)0xC0000024;
constexpr NTSTATUS ST_OBJECT_NAME_INVALID  = (NTSTATUS)0xC0000033;
constexpr NTSTATUS ST_OBJECT_NAME_NOT_FOUND= (NTSTATUS)0xC0000034;
constexpr NTSTATUS ST_OBJECT_NAME_COLLISION= (NTSTATUS)0xC0000035;
constexpr NTSTATUS ST_OBJECT_PATH_NOT_FOUND= (NTSTATUS)0xC000003A;

constexpr int EVENTPAIR_KIND = 0x45565052; /* 'EVPR' */
constexpr int DIR_KIND_      = 0x4E544449; /* 'NTDI' (matches ntdll_obj.cpp) */

constexpr ULONG OBJ_INHERIT_  = 0x00000002u;
constexpr ULONG OBJ_OPENIF_   = 0x00000080u;

constexpr DWORD SYNCHRONIZE_            = 0x00100000u;
constexpr DWORD STANDARD_RIGHTS_READ_   = 0x00020000u;
constexpr DWORD STANDARD_RIGHTS_WRITE_  = 0x00020000u;
constexpr DWORD STANDARD_RIGHTS_EXECUTE_= 0x00020000u;
constexpr DWORD EVENT_PAIR_ALL_ACCESS_  = 0x001F0000u; /* STANDARD_RIGHTS_REQUIRED | SYNCHRONIZE */

struct OA_ {
    ULONG Length;
    HANDLE RootDirectory;
    UNICODE_STRING *ObjectName;
    ULONG Attributes;
    void *SecurityDescriptor;
    void *SecurityQualityOfService;
};
static_assert(sizeof(OA_) == (sizeof(void *) == 8 ? 48 : 24), "OBJECT_ATTRIBUTES size");

inline bool is_pseudo_handle(HANDLE h)
{
    LONG_PTR v = (LONG_PTR)h;
    return v == -1 || v == -2 || v == -4 || v == -5 || v == -6;
}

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

struct EventPairObj {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t cv_high = PTHREAD_COND_INITIALIZER;
    pthread_cond_t cv_low = PTHREAD_COND_INITIALIZER;
    bool high_signaled = false;
    bool low_signaled = false;

    ~EventPairObj()
    {
        pthread_cond_destroy(&cv_low);
        pthread_cond_destroy(&cv_high);
        pthread_mutex_destroy(&mu);
    }
};

void eventpair_destroy(void *p)
{
    delete (EventPairObj *)p;
}

NTSTATUS ref_eventpair(HANDLE h, DWORD req_right, tt::Ref &ref_out, EventPairObj **ep_out)
{
    if (is_pseudo_handle(h)) return ST_OBJECT_TYPE_MISMATCH;
    ref_out = tt::handle(h, 0);
    if (!ref_out) return ST_INVALID_HANDLE;
    if (ref_out->type != TT_OBJ_CUSTOM || ref_out->u.custom.kind != EVENTPAIR_KIND || !ref_out->u.custom.data)
        return ST_OBJECT_TYPE_MISMATCH;
    if (req_right) {
        DWORD granted = tt_handle_access(h);
        if (granted && (granted & req_right) != req_right) return ST_ACCESS_DENIED;
    }
    *ep_out = (EventPairObj *)ref_out->u.custom.data;
    return ST_OK;
}

} // namespace

DWORD tt_eventpair_rights(DWORD access) { return map_eventpair_access(access); }

static WINAPI NTSTATUS tt_NtCreateEventPair(HANDLE *out, DWORD access, const OA_ *oa)
{
    NTSTATUS pst = 0;
    if (!tt_probe_write_range(out, sizeof(HANDLE), &pst)) return pst;
    std::u16string name_u16;
    ULONG oa_attrs = 0;
    if (NTSTATUS st = tt_obj_resolve_name(oa, name_u16, false, &oa_attrs)) return st;
    void *sd = nullptr;
    if (oa && tt_peek_ptr(&oa->SecurityDescriptor, &sd) && sd) {
        if (!tt_sec::probe_sd_read((const SD_ *)sd, &pst)) return pst;
        struct { DWORD len; void *sd; BOOL inh; } sa_ = { sizeof(sa_), sd, FALSE };
        if (DWORD se = tt_sa_check(&sa_)) {
            if (se == 1305) return (NTSTATUS)0xC0000058; /* STATUS_UNKNOWN_REVISION */
            if (se == 1307) return (NTSTATUS)0xC000005A; /* STATUS_INVALID_OWNER */
            if (se == 1336) return (NTSTATUS)0xC0000077; /* STATUS_INVALID_ACL */
            if (se == 1338) return (NTSTATUS)0xC0000079; /* STATUS_INVALID_SECURITY_DESCR */
            return ST_INVALID_PARAMETER;
        }
    }
    extern bool tt_privilege_enabled(DWORD luid);
    if ((access & 0x01000000u /* ACCESS_SYSTEM_SECURITY */) && !tt_privilege_enabled(8 /* SeSecurityPrivilege */))
        return (NTSTATUS)0xC0000061; /* STATUS_PRIVILEGE_NOT_HELD */

    DWORD rights = map_eventpair_access(access) | (access & 0x01000000u);
    tt::U8 u8(name_u16.empty() ? nullptr : (const WCHAR *)name_u16.c_str(), (int)name_u16.size());
    char *cn = nullptr;
    const char *name = nullptr;
    if (u8) {
        DWORD err = 0;
        cn = tt_pns_translate(u8, &err);
        if (err) return ST_OBJECT_PATH_NOT_FOUND;
        name = cn ? cn : u8.c_str();
    }

    auto *ep = new (std::nothrow) EventPairObj();
    if (!ep) { free(cn); return ST_NO_MEMORY; }
    tt_object *o = tt_object_new(TT_OBJ_CUSTOM);
    if (!o) { delete ep; free(cn); return ST_NO_MEMORY; }
    o->u.custom.kind = EVENTPAIR_KIND;
    o->u.custom.data = ep;
    o->u.custom.destroy = eventpair_destroy;
    if (sd) {
        struct { DWORD len; void *sd; BOOL inh; } sa_ = { sizeof(sa_), sd, FALSE };
        tt_object_created(o, &sa_);
    }

    if (name && name[0]) {
        o->name = cn ? cn : strdup(name);
        cn = nullptr;
        if (tt_object *ex = tt_named_insert(o)) {
            tt_object_release(o);
            bool same = (ex->type == TT_OBJ_CUSTOM && ex->u.custom.kind == EVENTPAIR_KIND);
            if (!same) { tt_object_release(ex); return ST_OBJECT_TYPE_MISMATCH; }
            if (!(oa_attrs & OBJ_OPENIF_)) { tt_object_release(ex); return ST_OBJECT_NAME_COLLISION; }
            DWORD req = map_eventpair_access(access) & ~0x00800000u;
            if (!req && !(access & 0x01000000u /* ACCESS_SYSTEM_SECURITY */)) { tt_object_release(ex); return ST_ACCESS_DENIED; }
            extern DWORD tt_object_access_check(tt_object *o, DWORD desired, bool thread_only, DWORD *granted_out);
            DWORD check_mask = (access & 0x02000000u) ? access : (req | (access & 0x0DE00000u) | (access & ~EVENT_PAIR_ALL_ACCESS_ & 0x00FFFFFFu));
            DWORD granted_sd = 0;
            if (DWORD se = tt_object_access_check(ex, check_mask, false, &granted_sd)) {
                tt_object_release(ex);
                return se == 1314 /* ERROR_PRIVILEGE_NOT_HELD */ ? (NTSTATUS)0xC0000061 : ST_ACCESS_DENIED;
            }
            DWORD ex_rights = ((access & 0x02000000u) && granted_sd) ? (granted_sd | 0x00800000u) : rights;
            HANDLE h = tt_handle_alloc_access(ex, ex_rights);
            if (!h) { tt_object_release(ex); return ST_NO_MEMORY; }
            if (oa_attrs & OBJ_INHERIT_) tt_handle_set_flags(h, 1, 1);
            memcpy(out, &h, sizeof h);
            return ST_OBJECT_NAME_EXISTS;
        }
    }
    free(cn);

    HANDLE h = tt_handle_alloc_access(o, rights);
    if (!h) { tt_object_release(o); return ST_NO_MEMORY; }
    if (oa_attrs & OBJ_INHERIT_) tt_handle_set_flags(h, 1, 1);
    memcpy(out, &h, sizeof h);
    return ST_OK;
}

static WINAPI NTSTATUS tt_NtOpenEventPair(HANDLE *out, DWORD access, const OA_ *oa)
{
    NTSTATUS pst = 0;
    if (!tt_probe_write_range(out, sizeof(HANDLE), &pst)) return pst;
    std::u16string name_u16;
    ULONG oa_attrs = 0;
    if (NTSTATUS st = tt_obj_resolve_name(oa, name_u16, true, &oa_attrs)) return st;

    tt::U8 u8((const WCHAR *)name_u16.c_str(), (int)name_u16.size());
    DWORD err = 0;
    char *cn = tt_pns_translate(u8, &err);
    if (err) return ST_OBJECT_PATH_NOT_FOUND;
    tt_object *o = tt_named_lookup(cn ? cn : u8.c_str());
    free(cn);
    if (!o) return ST_OBJECT_NAME_NOT_FOUND;
    if (o->type != TT_OBJ_CUSTOM || o->u.custom.kind != EVENTPAIR_KIND) {
        tt_object_release(o);
        return ST_OBJECT_TYPE_MISMATCH;
    }
    DWORD mapped = map_eventpair_access(access) | (access & 0x01000000u);
    DWORD req = mapped & ~0x01800000u;
    if (!req && !(access & 0x01000000u /* ACCESS_SYSTEM_SECURITY */)) {
        tt_object_release(o);
        return ST_ACCESS_DENIED;
    }
    extern DWORD tt_object_access_check(tt_object *o, DWORD desired, bool thread_only, DWORD *granted_out);
    DWORD check_mask = (access & 0x02000000u) ? access : (req | (access & 0x0DE00000u) | (access & ~EVENT_PAIR_ALL_ACCESS_ & 0x00FFFFFFu));
    DWORD granted_sd = 0;
    if (DWORD se = tt_object_access_check(o, check_mask, false, &granted_sd)) {
        tt_object_release(o);
        return se == 1314 /* ERROR_PRIVILEGE_NOT_HELD */ ? (NTSTATUS)0xC0000061 : ST_ACCESS_DENIED;
    }
    if ((access & 0x02000000u) && granted_sd) mapped = granted_sd | 0x00800000u;
    HANDLE h = tt_handle_alloc_access(o, mapped);
    if (!h) { tt_object_release(o); return ST_NO_MEMORY; }
    if (oa_attrs & OBJ_INHERIT_) tt_handle_set_flags(h, 1, 1);
    memcpy(out, &h, sizeof h);
    return ST_OK;
}

static WINAPI NTSTATUS tt_NtSetHighEventPair(HANDLE h)
{
    tt::Ref r;
    EventPairObj *ep = nullptr;
    if (NTSTATUS st = ref_eventpair(h, SYNCHRONIZE_, r, &ep)) return st;
    pthread_mutex_lock(&ep->mu);
    ep->high_signaled = true;
    pthread_cond_signal(&ep->cv_high);
    pthread_mutex_unlock(&ep->mu);
    return ST_OK;
}

static WINAPI NTSTATUS tt_NtSetLowEventPair(HANDLE h)
{
    tt::Ref r;
    EventPairObj *ep = nullptr;
    if (NTSTATUS st = ref_eventpair(h, SYNCHRONIZE_, r, &ep)) return st;
    pthread_mutex_lock(&ep->mu);
    ep->low_signaled = true;
    pthread_cond_signal(&ep->cv_low);
    pthread_mutex_unlock(&ep->mu);
    return ST_OK;
}

static WINAPI NTSTATUS tt_NtWaitHighEventPair(HANDLE h)
{
    tt::Ref r;
    EventPairObj *ep = nullptr;
    if (NTSTATUS st = ref_eventpair(h, SYNCHRONIZE_, r, &ep)) return st;
    pthread_mutex_lock(&ep->mu);
    while (!ep->high_signaled) pthread_cond_wait(&ep->cv_high, &ep->mu);
    ep->high_signaled = false;
    pthread_mutex_unlock(&ep->mu);
    return ST_OK;
}

static WINAPI NTSTATUS tt_NtWaitLowEventPair(HANDLE h)
{
    tt::Ref r;
    EventPairObj *ep = nullptr;
    if (NTSTATUS st = ref_eventpair(h, SYNCHRONIZE_, r, &ep)) return st;
    pthread_mutex_lock(&ep->mu);
    while (!ep->low_signaled) pthread_cond_wait(&ep->cv_low, &ep->mu);
    ep->low_signaled = false;
    pthread_mutex_unlock(&ep->mu);
    return ST_OK;
}

static WINAPI NTSTATUS tt_NtSetHighWaitLowEventPair(HANDLE h)
{
    tt::Ref r;
    EventPairObj *ep = nullptr;
    if (NTSTATUS st = ref_eventpair(h, SYNCHRONIZE_, r, &ep)) return st;
    pthread_mutex_lock(&ep->mu);
    ep->high_signaled = true;
    pthread_cond_signal(&ep->cv_high);
    while (!ep->low_signaled) pthread_cond_wait(&ep->cv_low, &ep->mu);
    ep->low_signaled = false;
    pthread_mutex_unlock(&ep->mu);
    return ST_OK;
}

static WINAPI NTSTATUS tt_NtSetLowWaitHighEventPair(HANDLE h)
{
    tt::Ref r;
    EventPairObj *ep = nullptr;
    if (NTSTATUS st = ref_eventpair(h, SYNCHRONIZE_, r, &ep)) return st;
    pthread_mutex_lock(&ep->mu);
    ep->low_signaled = true;
    pthread_cond_signal(&ep->cv_low);
    while (!ep->high_signaled) pthread_cond_wait(&ep->cv_high, &ep->mu);
    ep->high_signaled = false;
    pthread_mutex_unlock(&ep->mu);
    return ST_OK;
}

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
