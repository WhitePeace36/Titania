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
    /* 0 (NULL stays NULL) or the error, as tt_sa_check (security_objects.cpp). empty_sacl: for a thread, process, job,
     * token or console buffer, which Windows makes with an empty SACL without SeSecurityPrivilege (sweep182,
     * q1440.sacl.*); the copy then has none */
    DWORD check(const void *&sa, bool empty_sacl = false);
};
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
