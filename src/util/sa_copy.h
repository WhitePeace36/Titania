/*
 * The SECURITY_ATTRIBUTES of a creation call, read once. check() copies the descriptor, checks the copy and makes the
 * caller's pointer name it, so everything the call makes afterwards gets exactly what was checked, two objects from one
 * descriptor (both ends of a pipe, a process and its thread) too. After tt_sa_check alone the program's memory is read
 * again: what no longer passes then becomes an empty DACL.
 */
#ifndef TT_SA_COPY_H
#define TT_SA_COPY_H

#include "titania.h"
#include <vector>

struct tt_sa_copy {
    struct { DWORD len; const void *sd; BOOL inherit; } own;
    std::vector<BYTE> sd;
    bool sacl = false;   /* check() found a SACL with more than mandatory labels, or a NULL one, privilege or not */
    /* 0 (NULL stays NULL) or the error, as tt_sa_check (security_objects.cpp). empty_sacl: for a thread, process, job,
     * token or console buffer, which Windows makes with an empty SACL without SeSecurityPrivilege (sweep182,
     * q1440.sacl.*); the copy then has none. null_sacl: the same for a NULL one. skip_relabel: strip a mandatory
     * label requiring SeRelabelPrivilege (CreateConsoleScreenBuffer, tt_sa_refuses_new) */
    DWORD check(const void *&sa, bool empty_sacl = false, bool null_sacl = false, bool skip_relabel = false);
};
/* e, from check() or tt_sa_check, is about an empty SACL or a foreign owner: it refuses a new object, but one that
 * exists is opened (sweep190, q1440.exists.*; a NULL or audit SACL refuses both without SeSecurityPrivilege). */
extern bool tt_privilege_enabled(DWORD luid);
static inline bool tt_sa_refuses_new(DWORD e, const void *sa)
{
    if (e == 1307 /* ERROR_INVALID_OWNER */) {
        tt_sa_copy c;
        const void *p = sa;
        c.check(p);
        return !c.sacl || tt_privilege_enabled(8 /* SeSecurityPrivilege */);
    }
    return e == 1314 /* ERROR_PRIVILEGE_NOT_HELD */ && !tt_sa_copy().check(sa, true, false, true);
}
/* the status of the error check() or tt_sa_check gave; `other` for any other error */
static inline NTSTATUS tt_sa_status(DWORD err, NTSTATUS other)
{
    switch (err) {
    case 998 /* ERROR_NOACCESS */: return (NTSTATUS)0xC0000005;
    case 1305 /* ERROR_UNKNOWN_REVISION */: return (NTSTATUS)0xC0000058;
    case 1307 /* ERROR_INVALID_OWNER */: return (NTSTATUS)0xC000005A;
    case 1314 /* ERROR_PRIVILEGE_NOT_HELD */: return (NTSTATUS)0xC0000061;
    case 1336 /* ERROR_INVALID_ACL */: return (NTSTATUS)0xC0000077;
    case 1337 /* ERROR_INVALID_SID */: return (NTSTATUS)0xC0000078;
    case 1338 /* ERROR_INVALID_SECURITY_DESCR */: return (NTSTATUS)0xC0000079;
    default: return other;
    }
}

#endif
