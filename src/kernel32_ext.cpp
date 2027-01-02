/*
 * kernel32 / kernelbase / psapi functions programs commonly import, found by scanning real
 * software with `titania --imports` (Chromium, Electron, Unity, Godot, Python, Paint.NET, VLC, ...):
 * toolhelp snapshots, psapi, own-process memory access, stack limits, processor groups,
 * process-thread attribute lists, power requests, links, logical drives, SearchPath,
 * DLL directories, date/time formatting, locale enumeration, time-zone conversion, console input.
 *
 * Titania runs one Windows process, so process enumeration reports exactly that process.
 * Formatting uses the en-US conventions the rest of Titania reports (GetUserDefaultLCID).
 */
#include "titania.h"
#include "util/sysv_lock.h"
#include "util/loader_lock.h"
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif
#include "custom_kinds.h"
#include "util/rwlock.h"
#include "console_session.h"
#include "util/filetime.h"
#include "util/host_clock.h"
#include "util/time64.h"
#include "util/handle_rights.h"
#include "util/host_move.h"
#include "util/com_alloc.h"
#include "util/service_profile.h"
#include "util/acp_cut.h"
#include "util/code_ptr.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/guest_raise.h"
#include "util/try_alloc.h"
#include "util/try_shared.h"
#include "util/unwind_undo.h"
#include "util/dos_device.h"
#include "util/env_expand.h"
#include "util/ldr_walk.h"
#include "util/locked_copy.h"
#include "util/proc_numbers.h"
#include "util/res_lang.h"
#include "util/win_path.h"
#include "util/readlink_str.h"
#include "util/win_id.h"
#include "util/muldiv64.h"
#include "util/run_dir.h"
#include "util/fd_io.h"
#include "util/lru_map.h"
#include "util/nosuspend.h"
#include "util/wow64_redir.h"
#include "proclist.h"
#include "nt_internal.h"
#include "nt_hook_call.h"
#include "module_lookup.h"
#include "proc_page.h"
#include "fingerprint.h"
#include "util/volume.h"
#include "power_events.h"
#include <fcntl.h>
#include <poll.h>
#include "nls.h"
#include <string>
#include <vector>
#include <map>
#include <unordered_map>
#include <unordered_set>
#include <deque>
#include <algorithm>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <ifaddrs.h>
#include <memory>
#include <locale.h>
#include <wctype.h>
#include <dirent.h>
#include <sys/resource.h>
#include <sys/sysinfo.h>
#include <sys/uio.h>
extern "C" bool tt_lazy_export_dir(const void *addr, size_t len);   /* loader.cpp */
extern uint32_t tt_hbroker_put(pid_t pid, HANDLE h, DWORD access, bool inherit, DWORD *err);
extern tt_object *tt_hbroker_get(pid_t pid, uint32_t handle, bool close_source, DWORD *access, DWORD *err, uint8_t *hflags);
extern bool tt_hbroker_close(pid_t pid, uint32_t handle, DWORD *err);
extern uint64_t tt_proc_start(pid_t pid);
#include <sys/mman.h>
#include <time.h>
#include <wctype.h>
#include <errno.h>
#include <signal.h>
#include <unistd.h>
#include <memory>
#include <new>

namespace {

struct FILETIME_ { DWORD lo, hi; };
struct SYSTEMTIME_ { WORD wYear, wMonth, wDayOfWeek, wDay, wHour, wMinute, wSecond, wMilliseconds; };
struct TIME_ZONE_INFORMATION_ { LONG Bias; WCHAR StandardName[32]; SYSTEMTIME_ StandardDate; LONG StandardBias;
                                WCHAR DaylightName[32]; SYSTEMTIME_ DaylightDate; LONG DaylightBias; };

/* other builtin exports, called through their ms_abi entry points */
#define TT_BUILTIN_CACHED(dll, name) __extension__ ({ static void *tt_slot_ = nullptr; tt_cached_builtin(&tt_slot_, "" dll, "" name); })
#define K32(var, type, name) static void *var##_slot_ = nullptr; type const var = (type)tt_cached_builtin(&var##_slot_, "kernel32", "" name)

DWORD set_error_ret(DWORD e, DWORD ret) { tt_set_last_error(e); return ret; }

/* copy a UTF-16 result into (buf, len) Win32-style: len 0 = query, returns chars incl. NUL */
int put_wide(const WCHAR *s, size_t n, WCHAR *buf, int len)
{
    if (!len) return (int)n + 1;
    if ((size_t)len < n + 1) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return 0; }
    memcpy(buf, s, n * 2); buf[n] = 0;
    return (int)n + 1;
}

} // namespace

/* ------------------------------------------------------------------ small kernel32 functions */

/* (a*b)/c with rounding half away from zero; -1 on division by zero or overflow */
static WINAPI int tt_MulDiv(int a, int b, int c)
{
    if (!c) return -1;
#ifndef __x86_64__
    if (c == INT32_MIN) return -1;
#endif
    int64_t p = (int64_t)a * b;
    bool neg = (p < 0) != (c < 0);
    uint64_t up = p < 0 ? (uint64_t)-p : (uint64_t)p;
    uint32_t uc = c < 0 ? 0u - (uint32_t)c : (uint32_t)c;
    uint64_t num = up + (uc >> 1);
    if ((uint32_t)(num >> 32) >= uc) return -1;
    uint32_t rem;
    uint32_t q = (uint32_t)tt_div64_32(num, uc, &rem);
    if (q > (uint32_t)INT32_MAX) return -1;
    return neg ? (int)(0u - q) : (int)q;
}
static WINAPI __attribute__((noinline, cold)) void get_thread_stack_limits_slow(ULONG_PTR *low, ULONG_PTR *high)
{
    pthread_attr_t a; void *addr; size_t sz;
    if (!pthread_getattr_np(pthread_self(), &a) && !pthread_attr_getstack(&a, &addr, &sz)) {
        if (low) *low = (ULONG_PTR)addr;
        if (high) *high = (ULONG_PTR)addr + sz;
        pthread_attr_destroy(&a);
        return;
    }
    if (low) *low = 0;
    if (high) *high = 0;
}
static WINAPI __attribute__((no_stack_protector)) void tt_GetCurrentThreadStackLimits(ULONG_PTR *low, ULONG_PTR *high)
{
    /* Windows reads the TEB: DeallocationStack (the reservation's bottom, guard pages included) to StackBase, which
     * also follows a fiber switch */
    tt_thread *t = tt_current();
    if (__builtin_expect(t && t->teb && *(ULONG_PTR *)(t->teb + TEB_StackBase), 1)) {
        if (low) *low = *(ULONG_PTR *)(t->teb + TEB_DeallocationStack);
        if (high) *high = *(ULONG_PTR *)(t->teb + TEB_StackBase);
        return;
    }
    get_thread_stack_limits_slow(low, high);
}
extern "C" WINAPI void tt_RaiseException(DWORD, DWORD, DWORD, const ULONG_PTR *);
extern __thread uintptr_t tt_peek_fault_addr;   /* kernel32_heap.cpp / seh*.cpp */
static WINAPI __attribute__((noinline, cold)) void k32_raise_fault(bool write, NTSTATUS pst)
{
    const bool gp = tt_peek_fault_vm < 0;
    const ULONG_PTR fa = gp ? ~(ULONG_PTR)0 : (ULONG_PTR)tt_peek_fault_addr;
    const ULONG_PTR info[2] = { !gp && write, fa };
    tt_RaiseException(pst == (NTSTATUS)0x80000001 ? 0x80000001u : 0xC0000005u, 0, 2, info);
}
/* the stack kept for the handlers of an overflow (kernel32_vm.cpp stack_room): it only grows */
static WINAPI TT_NOSP BOOL tt_SetThreadStackGuarantee(ULONG *size)
{
    ULONG req = 0;
    for (;;) {
        NTSTATUS pst = 0;
        tt_peek_fault_vm = 0;
        tt_peek_fault_addr = (uintptr_t)size;
        if (tt_probe_read_val(size, &req, &pst)) break;
        k32_raise_fault(false, pst);
        if (pst != (NTSTATUS)0x80000001) return FALSE;
    }
    ULONG *guarantee = (ULONG *)(tt_teb() + TEB_GuaranteedStackBytes), old = *guarantee;
    uint64_t want = ((uint64_t)req + 0xFFF) & ~(uint64_t)0xFFF;
    if (TT_64 && want == 0x1000) want = 0x2000;   /* two pages at least */
    for (;;) {
        NTSTATUS pst = 0;
        tt_peek_fault_vm = 0;
        tt_peek_fault_addr = (uintptr_t)size;
        if (tt_probe_write_val(size, old, &pst)) break;
        k32_raise_fault(true, pst);
        if (pst != (NTSTATUS)0x80000001) return FALSE;
    }
    uintptr_t lo = *(uintptr_t *)(tt_teb() + TEB_DeallocationStack), hi = *(uintptr_t *)(tt_teb() + TEB_StackBase);
    uintptr_t span = hi > lo ? hi - lo : 0;
    if (want && (want >= span || want > 0xFFFFFFFFu))
        return set_error_ret(ERROR_INVALID_PARAMETER, FALSE);
    if (want > old) *guarantee = (ULONG)want;
    return TRUE;
}
struct GROUP_AFFINITY_ { ULONG_PTR Mask; WORD Group; WORD Reserved[3]; };
/* the groups as ProcessGroupInformation gives them (the handle checked: bug, any handle was taken); a count too small
 * fails with ERROR_INSUFFICIENT_BUFFER and the count needed */
static WINAPI BOOL tt_GetProcessGroupAffinity(HANDLE h, USHORT *count, USHORT *groups)
{
    if (!count) return set_error_ret(ERROR_INVALID_PARAMETER, FALSE);
    USHORT cap = 0;
    NTSTATUS pst = 0;
    if (!tt_probe_read_val(count, &cap, &pst)) return set_error_ret(ERROR_NOACCESS, FALSE);
    USHORT g[1] = {};
    ULONG got = 0;
    NTSTATUS st = tt_nt_query_info_process_internal(h, 47 /* ProcessGroupInformation */, g, cap ? sizeof g : 0, &got);
    if (st == (NTSTATUS)0xC0000023 /* STATUS_BUFFER_TOO_SMALL */) {
        USHORT need = (USHORT)(got / 2);
        if (!tt_probe_write_val(count, need, &pst)) return set_error_ret(ERROR_NOACCESS, FALSE);
        return set_error_ret(ERROR_INSUFFICIENT_BUFFER, FALSE);
    }
    if (st) { tt_set_last_nt_error(st); return FALSE; }
    if (!groups) return set_error_ret(ERROR_NOACCESS, FALSE);
    USHORT n = (USHORT)(got / 2);
    if (!tt_probe_write_range(groups, got, &pst) || !tt_probe_write_val(count, n, &pst) ||
        (got && !tt_probe_poke_copy(groups, g, got)))
        return set_error_ret(ERROR_NOACCESS, FALSE);
    return TRUE;
}
static WINAPI WORD tt_GetActiveProcessorGroupCount(void) { return 1; }
static WINAPI WORD tt_GetMaximumProcessorGroupCount(void) { return 1; }
extern "C" WINAPI int tt_ncpus_ms(void);   /* kernel32_sysinfo.cpp: 0-spill ms_abi cached topo_count */
/* group 0 or ALL_PROCESSOR_GROUPS; another: 0 and ERROR_INVALID_PARAMETER */
static WINAPI DWORD tt_GetActiveProcessorCount(WORD group) { return group == 0 || group == 0xFFFF ? (DWORD)tt_ncpus_ms() : set_error_ret(ERROR_INVALID_PARAMETER, 0); }
static WINAPI DWORD tt_GetMaximumProcessorCount(WORD group) { return group == 0 || group == 0xFFFF ? (DWORD)tt_ncpus_ms() : set_error_ret(ERROR_INVALID_PARAMETER, 0); }   /* = RelationGroup (bug: the CPUs Linux could have) */
struct PROCESSOR_NUMBER_ { WORD Group; BYTE Number, Reserved; };
extern "C" WINAPI DWORD tt_current_cpu_rdtscp_ms(void);   /* process_thread.cpp: 0-XMM rdtscp/sched_getcpu */
static WINAPI TT_NOSP __attribute__((noinline, cold)) bool proc_num_fault_ms(void *p, NTSTATUS st)
{
    /* x86 asks the system and drops its status: no exception, nothing written (q1440.procnum.*.null and .100, own-tests
     * test_hunt5_vm_sync:244/269 for a guard page). A read-only page is not recorded there: it raises as before */
    if (!TT_64 && (st != (NTSTATUS)0xC0000005 || !tt_mem_readable(p, sizeof(PROCESSOR_NUMBER_)))) return false;
    for (;;) {
        const bool gp = tt_peek_fault_vm < 0;
        ULONG_PTR info[2] = { !gp, gp ? ~(ULONG_PTR)0 : (ULONG_PTR)tt_peek_fault_addr };
        tt_RaiseException((DWORD)st, 0, 2, info);
        if (st != (NTSTATUS)0x80000001) return false;
        st = (NTSTATUS)0xC0000005;
        if (tt_probe_write_range(p, sizeof(PROCESSOR_NUMBER_), &st)) return true;
    }
}
static WINAPI __attribute__((no_stack_protector)) void tt_GetCurrentProcessorNumberEx(PROCESSOR_NUMBER_ *p)
{
    NTSTATUS pst = (NTSTATUS)0xC0000005;
    if (__builtin_expect(!tt_probe_write_range(p, sizeof *p, &pst), 0))
        if (!proc_num_fault_ms(p, pst)) return;
    DWORD cpu = tt_current_cpu_rdtscp_ms();
    static_assert(sizeof(PROCESSOR_NUMBER_) == 4 &&
                  offsetof(PROCESSOR_NUMBER_, Group) == 0 &&
                  offsetof(PROCESSOR_NUMBER_, Number) == 2 &&
                  offsetof(PROCESSOR_NUMBER_, Reserved) == 3, "PROCESSOR_NUMBER layout");
    uint32_t val = (uint32_t)(uint8_t)cpu << 16;
    while (__builtin_expect(!tt_poke(reinterpret_cast<uint32_t *>(p), val), 0)) {
        pst = tt_peek_fault_vm == 1 ? (NTSTATUS)0x80000001 : (NTSTATUS)0xC0000005;
        if (!proc_num_fault_ms(p, pst)) return;
    }
}

/* ProcThreadAttributeList: Win11 ABI layout (shared with spawn.cpp CreateProcess). */
struct proc_thread_attr_ { DWORD_PTR attr; SIZE_T size; void *value; };
struct attr_list { DWORD mask, size, count, pad; DWORD_PTR unk; proc_thread_attr_ a[1]; };
static WINAPI TT_NOSP BOOL tt_InitializeProcThreadAttributeList(attr_list *l, DWORD count, DWORD flags, SIZE_T *size)
{
    if (flags || !size || count > (SIZE_MAX - offsetof(attr_list, a)) / sizeof(proc_thread_attr_))
        return set_error_ret(ERROR_INVALID_PARAMETER, FALSE);
    SIZE_T cap = 0;
    NTSTATUS pst = 0;
    if (!tt_probe_read_val(size, &cap, &pst)) return set_error_ret(ERROR_NOACCESS, FALSE);
    SIZE_T need = offsetof(attr_list, a) + (SIZE_T)count * sizeof(proc_thread_attr_);
    if (!l || cap < need) {
        if (!tt_probe_write_val(size, need, &pst)) return set_error_ret(ERROR_NOACCESS, FALSE);
        return set_error_ret(ERROR_INSUFFICIENT_BUFFER, FALSE);
    }
    attr_list hdr{};
    hdr.size = count;
    if (!tt_probe_write_range(l, need, &pst) || !tt_probe_poke_copy(l, &hdr, offsetof(attr_list, a)))
        return set_error_ret(ERROR_NOACCESS, FALSE);
    return TRUE;
}
static WINAPI BOOL tt_UpdateProcThreadAttribute(attr_list *l, DWORD flags, DWORD_PTR attr, void *value, SIZE_T size, void *prev, SIZE_T *ret)
{
    if (!l || flags || prev || ret || !tt_mem_writable(l, offsetof(attr_list, a)))
        return set_error_ret(ERROR_INVALID_PARAMETER, FALSE);
    bool known = true, bad_len = false;
    switch (attr) {
    case 0x00020000u /* PARENT_PROCESS */:
    case 0x00020016u /* PSEUDOCONSOLE */:
        bad_len = (size != sizeof(HANDLE));
        break;
    case 0x00020002u /* HANDLE_LIST */:
    case 0x0002000Du /* JOB_LIST */:
        if (!size || (size % sizeof(HANDLE)) != 0) bad_len = true;
        else if (!value) return set_error_ret(ERROR_INVALID_PARAMETER, FALSE);
        break;
    case 0x00030003u /* GROUP_AFFINITY */:
        bad_len = (size != sizeof(GROUP_AFFINITY_));
        break;
    case 0x00020004u /* PREFERRED_NODE */:
    case 0x00020019u /* MACHINE_TYPE */:
        bad_len = (size != sizeof(WORD));
        break;
    case 0x00030005u /* IDEAL_PROCESSOR */:
        bad_len = (size != sizeof(PROCESSOR_NUMBER_));
        break;
    case 0x00060006u /* UMS_THREAD */:
        bad_len = (size != sizeof(void *));
        break;
    case 0x00020007u /* MITIGATION_POLICY */:
    case 0x00020018u /* MITIGATION_AUDIT_POLICY */:
        bad_len = (size != 4 && size != 8 && size != 16);
        break;
    case 0x00020009u /* SECURITY_CAPABILITIES */:
        bad_len = (size != 2 * sizeof(void *) + 2 * sizeof(DWORD));
        break;
    case 0x0002000Bu /* PROTECTION_LEVEL */:
    case 0x0002000Eu /* CHILD_PROCESS_POLICY */:
    case 0x0002000Fu /* ALL_APPLICATION_PACKAGES_POLICY */:
    case 0x00020012u /* DESKTOP_APP_POLICY */:
    case 0x0002001Au /* COMPONENT_FILTER */:
        bad_len = (size != sizeof(DWORD));
        break;
    case 0x00020010u /* WIN32K_FILTER */:
        bad_len = (size != sizeof(void *) * 2);
        break;
    case 0x0002001Bu /* ENABLE_OPTIONAL_XSTATE_FEATURES */:
        bad_len = (size != sizeof(ULONGLONG));
        break;
    default:
        known = false;
        break;
    }
    if (!known) return set_error_ret(ERROR_NOT_SUPPORTED, FALSE);
    if (bad_len) return set_error_ret(24 /* ERROR_BAD_LENGTH */, FALSE);
    if (l->count >= l->size) return set_error_ret(31 /* ERROR_GEN_FAILURE */, FALSE);
    DWORD bit = 1u << (attr & 0x1Fu);
    if (l->mask & bit) return set_error_ret(698 /* ERROR_OBJECT_NAME_EXISTS */, FALSE);
    if (!tt_mem_writable(&l->a[l->count], sizeof(proc_thread_attr_)))
        return set_error_ret(998 /* ERROR_NOACCESS */, FALSE);
    l->a[l->count].attr = attr; l->a[l->count].size = size; l->a[l->count].value = value;
    l->mask |= bit;
    l->count++;
    return TRUE;
}
static WINAPI void tt_DeleteProcThreadAttributeList(attr_list *l)
{
    if (!l || !tt_mem_writable(l, offsetof(attr_list, a))) return;
    l->mask = 0;
    l->count = 0;
}

/* power requests: a count per type (PowerRequestDisplayRequired, -SystemRequired, -AwayModeRequired, -ExecutionRequired);
 * while one is set the screen (display) or the PC (system, and execution, which implies it on PCs that sleep: documented) stays
 * awake (tt_power_hold, shared with SetThreadExecutionState). Closing the last handle ends the request's holds. */
constexpr int POWER_REQ_KIND = 0x50575251;   /* "PWRQ" */
struct power_req { LONG count[4]; };
extern void tt_power_hold(int display_delta, int system_delta);
static void power_type_hold(int type, int delta) { if (type != 2) tt_power_hold(type == 0 ? delta : 0, type == 0 ? 0 : delta); }
static void power_destroy(void *p)
{
    power_req *r = (power_req *)p;
    for (int t = 0; t < 4; t++) if (r->count[t] > 0) power_type_hold(t, -1);
    delete r;
}
static WINAPI HANDLE tt_PowerCreateRequest(void *ctx)
{
    ULONG v[2];   /* REASON_CONTEXT: Version (POWER_REQUEST_CONTEXT_VERSION 0), Flags (one kind of reason) */
    bool ok = ctx && tt_mem_readable(ctx, sizeof v);
    if (ok) memcpy(v, ctx, sizeof v);
    if (!ok || v[0] || (v[1] != 1 /* SIMPLE_STRING */ && v[1] != 2 /* DETAILED_STRING */ && v[1] != 0x80000000u /* NOT_SPECIFIED */)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return INVALID_HANDLE_VALUE;
    }
    power_req *r = new (std::nothrow) power_req{};
    if (!r) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return INVALID_HANDLE_VALUE; }
    tt_object *o = tt_object_new(TT_OBJ_CUSTOM);
    if (!o) { delete r; tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return INVALID_HANDLE_VALUE; }
    o->u.custom.kind = POWER_REQ_KIND;
    o->u.custom.data = r;
    o->u.custom.destroy = power_destroy;
    HANDLE h = tt_handle_alloc(o);
    if (!h) { tt_object_release(o); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return INVALID_HANDLE_VALUE; }
    return h;
}
/* the request's count of a type; ERROR_INVALID_HANDLE / ERROR_NOT_SUPPORTED (an unknown type) as on Windows */
static LONG *power_count(HANDLE h, int type, tt::Ref &r)
{
    r = tt::handle(h, TT_OBJ_CUSTOM);
    if (!r || r->u.custom.kind != POWER_REQ_KIND) { tt_set_last_error(ERROR_INVALID_HANDLE); return nullptr; }
    if (type < 0 || type > 3) { tt_set_last_error(ERROR_NOT_SUPPORTED); return nullptr; }
    return &((power_req *)r->u.custom.data)->count[type];
}
static WINAPI BOOL tt_PowerSetRequest(HANDLE h, int type)
{
    tt::Ref r;
    LONG *c = power_count(h, type, r);
    if (!c) return FALSE;
    if (__atomic_add_fetch(c, 1, __ATOMIC_ACQ_REL) == 1) power_type_hold(type, 1);
    return TRUE;
}
static WINAPI BOOL tt_PowerClearRequest(HANDLE h, int type)
{
    tt::Ref r;
    LONG *c = power_count(h, type, r);
    if (!c) return FALSE;
    LONG n = __atomic_load_n(c, __ATOMIC_ACQUIRE);
    do if (n <= 0) return set_error_ret(ERROR_NOT_SUPPORTED, FALSE);   /* not set */
    while (!__atomic_compare_exchange_n(c, &n, n - 1, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE));
    if (n == 1) power_type_hold(type, -1);
    return TRUE;
}

/* no list or no room is ERROR_INVALID_PARAMETER (Windows); returns 0 if no console, else live attached PIDs */
static WINAPI DWORD tt_GetConsoleProcessList(DWORD *list, DWORD n)
{
    if (!n || !list) return set_error_ret(ERROR_INVALID_PARAMETER, 0);
    size_t bytes = 0;
    if (!tt::checked_mul((size_t)n, sizeof(DWORD), &bytes) || !tt_mem_writable(list, bytes))
        return set_error_ret(ERROR_NOACCESS, 0);
    const DWORD count = tt_console_sess_get_pids(list, n);
    if (count <= n) for (DWORD i = 0; i < count; i++) list[i] = tt_win_id(list[i]);   /* (else none was written) */
    return count;
}

/* ------------------------------------------------------------------ links, drives, search path */

WCHAR *tt_rtl_full_alloc(const WCHAR *name, size_t *file_off, size_t *raw);   /* rtl_path.cpp */
static char *w2unix(const WCHAR *w) { char *u = tt_w2u(w, -1); char *x = tt_win_to_unix(u); free(u); return x; }
extern DWORD tt_ads_resolve_unix(const char *wpath, char **out_unix, char **out_base_unix, bool *is_ads);   /* file_path.cpp */
extern DWORD tt_path_error(const char *unix_path, int e);   /* file.cpp */
extern ULONG tt_link_mark_get(const char *path, const struct stat *ls, bool *dir);   /* file_path.cpp */
extern void tt_link_mark_set(const char *path, ULONG tag, bool dir);   /* file_path.cpp */
extern void tt_link_rtarget_set(const char *path, uint32_t flags, const std::string &sub, const std::string &print);   /* file_path.cpp */
extern void tt_ci_cache_invalidate_dir(const char *unix_path);   /* process_env.cpp */
static bool w_has_trailing_sep(const WCHAR *w) { size_t n = tt_wcslen(w); return n > 0 && (w[n - 1] == '\\' || w[n - 1] == '/'); }
extern void tt_share_two_names(const struct stat &st, const char *existing_path);   /* share.cpp */
static BOOL create_hard_link_w_impl(const WCHAR *link, const WCHAR *target)
{
    /* the existing file first: when it is missing, that is the error, whatever the new name (run17 sweep215 devname) */
    char *tu = tt_w2u(target, -1), *l = nullptr, *t = nullptr;
    if (!tu) return set_error_ret(ERROR_NOT_ENOUGH_MEMORY, FALSE);
    DWORD te = tt_ads_resolve_unix(tu, &t, nullptr, nullptr);
    free(tu);
    struct stat tst;
    if (!te && lstat(t, &tst)) te = tt_path_error(t, errno);
    if (te) { free(t); return set_error_ret(te, FALSE); }
    char *lu = tt_w2u(link, -1);
    if (!lu) { free(t); return set_error_ret(ERROR_NOT_ENOUGH_MEMORY, FALSE); }
    DWORD le = tt_device_error(lu, TT_DEV_LINK);
    if (!le) le = tt_new_name_resolve_unix(lu, &l, nullptr, t);
    free(lu);
    if (le) { free(l); free(t); return set_error_ret(le, FALSE); }
    for (size_t n = strlen(l); n > 1 && l[n - 1] == '/'; ) l[--n] = 0;   /* "D\new\" is the name new */
    bool t_dir = S_ISDIR(tst.st_mode);
    if (S_ISLNK(tst.st_mode)) {
        bool dm = false;
        if (tt_link_mark_get(t, &tst, &dm)) t_dir = dm;
        else { struct stat tgt; if (!stat(t, &tgt) && S_ISDIR(tgt.st_mode)) t_dir = true; }
    }
    if (t_dir) { free(l); free(t); return set_error_ret(ERROR_ACCESS_DENIED, FALSE); }
    if (w_has_trailing_sep(target)) { free(l); free(t); return set_error_ret(267 /* ERROR_DIRECTORY */, FALSE); }
    DWORD e = !::link(t, l) ? 0 : errno == EEXIST ? ERROR_ALREADY_EXISTS : errno == EPERM && tt_fat_name(t) ? ERROR_INVALID_FUNCTION : tt_path_error(l, errno);
    if (!e) { if (S_ISLNK(tst.st_mode)) { extern void tt_link_mark_copy(const char *from, const struct stat *ls, const char *to, bool move); tt_link_mark_copy(t, &tst, l, false); } tt_ci_cache_invalidate_dir(l); tt_share_two_names(tst, t); }
    free(l); free(t);
    return e ? set_error_ret(e, FALSE) : TRUE;
}
static __attribute__((noinline)) WINAPI BOOL create_hard_link_w_slow(const WCHAR *link, const WCHAR *target)
{
    std::u16string lsnap, tsnap;
    bool oom = false;
    if (!tt_peek_guest_wstr(link, lsnap, false, &oom) || !tt_peek_guest_wstr(target, tsnap, false, &oom))
        return set_error_ret(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_NOACCESS, FALSE);
    return create_hard_link_w_impl((const WCHAR *)lsnap.c_str(), (const WCHAR *)tsnap.c_str());
}
static WINAPI BOOL tt_CreateHardLinkW(const WCHAR *link, const WCHAR *target, void *sa)
{
    (void)sa;
    if (!link || !target) return set_error_ret(ERROR_INVALID_PARAMETER, FALSE);
    return create_hard_link_w_slow(link, target);
}
static WINAPI BOOL tt_CreateHardLinkA(const char *link, const char *target, void *sa)
{
    (void)sa;
    if (!link || !target) return set_error_ret(ERROR_INVALID_PARAMETER, FALSE);
    std::string lsnap, tsnap;
    bool oom = false;
    if (!tt_peek_guest_astr(link, lsnap, false, &oom) || !tt_peek_guest_astr(target, tsnap, false, &oom))
        return set_error_ret(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_NOACCESS, FALSE);
    WCHAR *l = tt_acp2w(lsnap.c_str(), -1), *t = tt_acp2w(tsnap.c_str(), -1);
    if (!l || !t) { free(l); free(t); return set_error_ret(ERROR_NOT_ENOUGH_MEMORY, FALSE); }
    BOOL r = create_hard_link_w_impl(l, t);
    free(l); free(t);
    return r;
}
/* relative targets stay relative (with '/' separators); absolute ones are translated */
static WINAPI BOOLEAN tt_CreateSymbolicLinkW(const WCHAR *link, const WCHAR *target, DWORD flags)
{
    /* SYMBOLIC_LINK_FLAG_DIRECTORY: the link is a directory symlink, also while its target is missing or a file (a mark
     * on its directory: POSIX symlinks are untyped); SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE: links need no
     * privilege here. Win11 26100 ignores unknown high flag bits (S131-WO-10). */
    if (!link || !target) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }   /* bug: a NULL target crashed */
    std::u16string link_snap, target_snap;
    bool oom = false;
    if (!tt_peek_guest_wstr(link, link_snap, false, &oom) || !tt_peek_guest_wstr(target, target_snap, false, &oom)) {
        tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_NOACCESS);
        return FALSE;
    }
    size_t link_n = link_snap.size(), target_n = target_snap.size();
    if (!target_n || !link_n) { tt_set_last_error(!link_n ? ERROR_PATH_NOT_FOUND : ERROR_INVALID_PARAMETER); return FALSE; }
    bool is_dir_link = (flags & 1u) != 0;
    if (w_has_trailing_sep((const WCHAR *)link_snap.c_str()) && !is_dir_link) { tt_set_last_error(267 /* ERROR_DIRECTORY */); return FALSE; }
    std::u16string link_clean;
    if (!tt::try_str_reserve(link_clean, link_n)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    link_clean.assign(link_snap);
    if (is_dir_link) {
        while (link_clean.size() > 1 && (link_clean.back() == u'\\' || link_clean.back() == u'/'))
            link_clean.pop_back();
    }
    char *lu = tt_w2u((const WCHAR *)link_clean.c_str(), -1), *tu = tt_w2u((const WCHAR *)target_snap.c_str(), -1), *l = nullptr, *t = nullptr;
    /* ("D\NUL\" is a folder's name, no device) */
    DWORD lerr = link_clean.size() == link_n ? tt_device_error(lu, TT_DEV_SYMLINK) : 0;
    if (!lerr) lerr = lu ? tt_new_name_resolve_unix(lu, &l) : ERROR_PATH_NOT_FOUND;
    free(lu);
    if (lerr || !l) { free(l); free(tu); tt_set_last_error(lerr ? lerr : ERROR_PATH_NOT_FOUND); return FALSE; }
    if (!tu) { free(l); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    size_t tu_len = strlen(tu);
    std::string orig_t;
    if (!tt::try_str_reserve(orig_t, tu_len)) { free(l); free(tu); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    orig_t.assign(tu, tu_len);
    bool rooted = (target_snap[0] == u'\\' || target_snap[0] == u'/') && (target_snap.size() < 2 || (target_snap[1] != u'\\' && target_snap[1] != u'/'));
    bool q_prefix = !strncmp(tu, "\\\\?\\", 4) || !strncmp(tu, "\\??\\", 4);
    bool save_rt = false;
    uint32_t rt_flags = 0;
    std::string rt_sub, rt_print;
    auto try_assign_str = [](std::string &dst, const char *p, size_t n) -> bool {
        if (!tt::try_str_reserve(dst, n)) return false;
        dst.assign(p, n);
        return true;
    };
    auto try_cat_str = [](std::string &dst, const char *a, size_t na, const char *b, size_t nb) -> bool {
        size_t tot = 0;
        if (!tt::checked_add(na, nb, &tot) || !tt::try_str_reserve(dst, tot)) return false;
        dst.assign(a, na);
        dst.append(b, nb);
        return true;
    };
    if (rooted) {   /* "\x": on the volume that holds the link (Windows, Go's os.Symlink), not the current drive; never the raw "\" (the host's /) */
        size_t fo;
        const WCHAR *l_raw = (const WCHAR *)link_snap.c_str();
        const WCHAR *ln = (link_snap.size() >= 4 && l_raw[0] == '\\' && l_raw[1] == '?' && l_raw[2] == '?' && l_raw[3] == '\\') ? l_raw + 4 : l_raw;   /* NT "\??\D:\x" */
        WCHAR *full = tt_rtl_full_alloc(ln, &fo, nullptr), *f = full;
        if (f && f[0] == '\\' && f[1] == '\\' && (f[2] == '?' || f[2] == '.') && f[3] == '\\') f += 4;   /* "\\?\D:\x" */
        bool drive = f && (unsigned)((f[0] | 0x20) - 'a') < 26u && f[1] == ':' && f[2] == '\\';
        char *d = drive ? (char *)malloc(strlen(tu) + 3) : nullptr;
        if (d) { d[0] = (char)f[0]; d[1] = ':'; strcpy(d + 2, tu); }
        free(tu);
        if (full && !drive) { free(full); free(l); tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }   /* UNC link: no drive for "\x" */
        free(full);
        tu = d;
        if (!tu) { free(l); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        save_rt = true; rt_flags = 1;
        if (!try_assign_str(rt_sub, orig_t.data(), orig_t.size())) {
            free(l); free(tu); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE;
        }
        for (char &ch : rt_sub) if (ch == '/') ch = '\\';
        if (!try_assign_str(rt_print, rt_sub.data(), rt_sub.size())) {
            free(l); free(tu); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE;
        }
    } else if (q_prefix) {
        const char *rest = tu + 4;
        size_t rest_len = strlen(rest);
        bool is_vol = !strncasecmp(rest, "Volume{", 7) && rest_len >= 44 && rest[43] == '}' && (rest[44] == '\\' || rest[44] == '/' || !rest[44]);
        bool is_drv = isalpha((unsigned char)rest[0]) && rest[1] == ':' && (rest[2] == '\\' || rest[2] == '/');
        if (is_vol || !is_drv) {
            save_rt = true; rt_flags = 0;
            if (!try_cat_str(rt_sub, "\\??\\", 4, rest, rest_len) ||
                !(tu[1] == '\\' ? try_assign_str(rt_print, orig_t.data(), orig_t.size()) : try_assign_str(rt_print, rest, rest_len))) {
                free(l); free(tu); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE;
            }
            if (!is_vol) {
                static constexpr char kNtTgt[] = ".tt-nt-target/";
                size_t tb = 0;
                if (!tt::checked_add(sizeof(kNtTgt), rest_len, &tb)) {
                    free(l); free(tu); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE;
                }
                t = (char *)malloc(tb);
                if (!t) { free(l); free(tu); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
                memcpy(t, kNtTgt, sizeof(kNtTgt) - 1u);
                memcpy(t + sizeof(kNtTgt) - 1u, rest, rest_len + 1u);
                free(tu); tu = nullptr;
            } else if (!rest[44]) {
                std::string vp;
                if (!try_cat_str(vp, tu, rest_len + 4u, "\\", 1)) {
                    free(l); free(tu); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE;
                }
                { tt::Wow64NoRedir nr; t = tt_win_to_unix(vp.c_str()); }
                free(tu); tu = nullptr;
            }
        }
    }
    if (!t && tu) {   /* (without tu: a volume that is not there; bug: read through NULL) */
        bool absolute = (tu[0] && tu[1] == ':') || tu[0] == '\\' || tu[0] == '/';
        if (absolute) {
            if (!save_rt && tu[0] && tu[1] == ':') {
                /* Preserve Windows SubstituteName ("\??\<normalized>") and caller PrintName (e.g. mixed slashes / trailing \). */
                size_t cap_sub = 0;
                if (!tt::checked_add(orig_t.size(), (size_t)4u, &cap_sub) ||
                    !tt::try_str_reserve(rt_sub, cap_sub) ||
                    !try_assign_str(rt_print, orig_t.data(), orig_t.size())) {
                    free(l); free(tu); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE;
                }
                rt_sub.assign("\\??\\", 4);
                bool prev_slash = false;
                for (size_t i = 0; i < orig_t.size(); i++) {
                    char ch = orig_t[i] == '/' ? '\\' : orig_t[i];
                    if (ch == '\\' && prev_slash) continue;
                    rt_sub.push_back(ch);
                    prev_slash = (ch == '\\');
                }
                save_rt = true; rt_flags = 0;
            }
            { tt::Wow64NoRedir nr; t = tt_win_to_unix(tu); }
            free(tu);
        } else {
            save_rt = true; rt_flags = 1;
            if (!try_assign_str(rt_sub, orig_t.data(), orig_t.size()) ||
                !try_assign_str(rt_print, orig_t.data(), orig_t.size())) {
                free(l); free(tu); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE;
            }
            t = tu; for (char *p = t; *p; p++) if (*p == '\\') *p = '/';
        }
    }
    if (!t) { free(l); tt_set_last_error(ERROR_PATH_NOT_FOUND); return FALSE; }
    const char *sl = strrchr(l, '/');   /* (none: a name in the current folder) */
    DWORD e = !symlink(t, l) ? 0 : errno == EEXIST ? ERROR_ALREADY_EXISTS : errno == EPERM && tt_fat_name(sl ? std::string(l, (size_t)(sl + 1 - l)).c_str() : ".") ? ERROR_INVALID_FUNCTION : tt_path_error(l, errno);
    if (!e) {
        tt_ci_cache_invalidate_dir(l);
        tt_link_mark_set(l, TT_REPARSE_TAG_SYMLINK, flags & 1);
        if (save_rt) tt_link_rtarget_set(l, rt_flags, rt_sub, rt_print);
    }
    free(l); free(t);
    tt_set_last_error(e);
    return !e;
}
static WINAPI BOOLEAN tt_CreateSymbolicLinkA(const char *link, const char *target, DWORD flags)
{
    if (!link || !target || (flags & ~3u)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    std::string link_a, target_a;
    bool oom = false;
    if (!tt_peek_guest_astr(link, link_a, false, &oom) || !tt_peek_guest_astr(target, target_a, false, &oom)) {
        tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_NOACCESS);
        return FALSE;
    }
    if (link_a.size() > (size_t)INT_MAX || target_a.size() > (size_t)INT_MAX) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    WCHAR *l = tt_acp2w(link_a.c_str(), (int)link_a.size()), *t = tt_acp2w(target_a.c_str(), (int)target_a.size());
    if (!l || !t) { free(l); free(t); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    BOOLEAN r = tt_CreateSymbolicLinkW(l, t, flags);
    free(l); free(t);
    return r;
}
/* "C:\\\0Z:\\\0\0" from the GetLogicalDrives mask */
static WINAPI DWORD tt_GetLogicalDriveStringsW(DWORD len, WCHAR *buf)
{
    typedef DWORD (WINAPI *gld_fn)(void);
    K32(gld, gld_fn, "GetLogicalDrives");
    DWORD mask = gld ? gld() : (1u << 2), need = 0;
    for (int i = 0; i < 26; i++) if (mask & (1u << i)) need += 4;
    if (len < need + 1) return need + 1;
    if (!buf || !tt_mem_writable(buf, (size_t)(need + 1) * sizeof(WCHAR))) return set_error_ret(ERROR_NOACCESS, 0);
    WCHAR tmp[26 * 4 + 1];
    DWORD o = 0;
    for (int i = 0; i < 26; i++) if (mask & (1u << i)) { tmp[o++] = (WCHAR)('A' + i); tmp[o++] = ':'; tmp[o++] = '\\'; tmp[o++] = 0; }
    tmp[o] = 0;
    if (!tt_poke_copy(buf, tmp, (size_t)(need + 1) * sizeof(WCHAR))) return set_error_ret(ERROR_NOACCESS, 0);
    return need;
}
static WINAPI DWORD tt_GetLogicalDriveStringsA(DWORD len, char *buf)
{
    WCHAR w[26 * 4 + 1]; DWORD n = tt_GetLogicalDriveStringsW(sizeof w / 2, w);
    if (len < n + 1) return n + 1;
    if (!buf || !tt_mem_writable(buf, n + 1)) return set_error_ret(ERROR_NOACCESS, 0);
    char a[26 * 4 + 1];
    for (DWORD i = 0; i <= n; i++) a[i] = (char)w[i];
    if (!tt_poke_copy(buf, a, n + 1)) return set_error_ret(ERROR_NOACCESS, 0);
    return n;
}

static WINAPI DWORD tt_SearchPathW(const WCHAR *path, const WCHAR *file, const WCHAR *ext, DWORD len, WCHAR *buf, WCHAR **part)
{
    typedef DWORD (WINAPI *gfa_fn)(const WCHAR *);
    typedef DWORD (WINAPI *gfpn_fn)(const WCHAR *, DWORD, WCHAR *, WCHAR **);
    typedef DWORD (WINAPI *gmfn_fn)(HMODULE, WCHAR *, DWORD);
    typedef UINT (WINAPI *gsd_fn)(WCHAR *, UINT);
    typedef DWORD (WINAPI *gev_fn)(const WCHAR *, WCHAR *, DWORD);
    K32(gfa, gfa_fn, "GetFileAttributesW"); K32(gfpn, gfpn_fn, "GetFullPathNameW"); K32(gmfn, gmfn_fn, "GetModuleFileNameW");
    K32(gsd, gsd_fn, "GetSystemDirectoryW"); K32(gwd, gsd_fn, "GetWindowsDirectoryW"); K32(gev, gev_fn, "GetEnvironmentVariableW");
    if (!file) return set_error_ret(ERROR_INVALID_PARAMETER, 0);
    bool oom = false;
    std::u16string file_s;
    if (!tt_peek_guest_wstr(file, file_s, false, &oom))
        return set_error_ret(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_NOACCESS, 0);
    size_t fl = file_s.size();
    if (!fl) return set_error_ret(ERROR_INVALID_PARAMETER, 0);
    bool all_space = true;
    for (size_t i = 0; i < fl; i++) if (file_s[i] != u' ') { all_space = false; break; }
    if (all_space) return set_error_ret(ERROR_INVALID_PARAMETER, 0);
    bool has_ext = false;
    for (size_t i = fl; i-- > 0 && file_s[i] != u'\\' && file_s[i] != u'/';) if (file_s[i] == u'.') { has_ext = true; break; }
    std::u16string ext_s;
    if (!has_ext && ext) {
        if (!tt_peek_guest_wstr(ext, ext_s, false, &oom))
            return set_error_ret(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_NOACCESS, 0);
    }
    size_t el = ext_s.size();
    std::u16string cand;
    DWORD err = tt_get_last_error();
    bool oom_hit = false;
    auto try_one = [&](const WCHAR *dir, size_t dl) -> DWORD {
        size_t need = 0;
        if (!tt::checked_add(dl, (size_t)1, &need) || !tt::checked_add(need, fl, &need) ||
            !tt::checked_add(need, el, &need) || !tt::try_str_reserve(cand, need)) {
            oom_hit = true;
            return 0;
        }
        cand.clear();
        if (dl) {
            cand.append((const char16_t *)dir, dl);
            if (cand.back() != u'\\' && cand.back() != u'/') cand.push_back(u'\\');
        }
        cand.append(file_s);
        if (el) cand.append(ext_s);
        DWORD a = gfa ? gfa((const WCHAR *)cand.c_str()) : (DWORD)-1;
        if (a == (DWORD)-1) return 0;
        tt_set_last_error(err);   /* (not that of a directory searched before) */
        return gfpn ? gfpn((const WCHAR *)cand.c_str(), len, buf, part) : 0;
    };
    /* Only rooted or drive-qualified names skip lpPath; relative subpaths like "drivers\etc\hosts" join with lpPath (Win11 26100). */
    bool qualified = file_s[0] == u'\\' || file_s[0] == u'/' || (fl >= 2 && file_s[1] == u':');
    if (qualified) {
        DWORD r = try_one(NULL, 0);
        return r ? r : set_error_ret(oom_hit ? ERROR_NOT_ENOUGH_MEMORY : ERROR_FILE_NOT_FOUND, 0);
    }
    auto try_list = [&](const WCHAR *list) -> DWORD {
        for (const WCHAR *p = list; p && *p;) {
            const WCHAR *e = p; while (*e && *e != ';') e++;
            if (e > p) { DWORD r = try_one(p, (size_t)(e - p)); if (r || oom_hit) return r; }
            p = *e ? e + 1 : e;
        }
        return 0;
    };
    if (path) {
        std::u16string path_s;
        if (!tt_peek_guest_wstr(path, path_s, false, &oom))
            return set_error_ret(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_NOACCESS, 0);
        DWORD r = try_list((const WCHAR *)path_s.c_str());
        return r ? r : set_error_ret(oom_hit ? ERROR_NOT_ENOUGH_MEMORY : ERROR_FILE_NOT_FOUND, 0);
    }
    bool has_sep = false;
    for (size_t i = 0; i < fl; i++) if (file_s[i] == u'\\' || file_s[i] == u'/' || file_s[i] == u':') { has_sep = true; break; }
    if (!has_sep) {
        extern NTSTATUS tt_rtl_find_actctx_section_string_internal(ULONG, const void *, ULONG, const void *, void *);
        struct k32_asm_meta { void *lpInformation, *lpSectionBase; ULONG ulSectionLength; void *lpGlobalBase; ULONG ulGlobalLength; };
        struct k32_keyed_data {
            ULONG cbSize, ulDataFormatVersion;
            void *lpData; ULONG ulLength;
            void *lpSectionGlobalData; ULONG ulSectionGlobalDataLength;
            void *lpSectionBase; ULONG ulSectionTotalLength;
            HANDLE hActCtx; ULONG ulAssemblyRosterIndex;
            ULONG ulFlags;
            k32_asm_meta AssemblyMetadata;
        };
        auto try_actctx = [&](const std::u16string &q) -> DWORD {
            if (q.empty() || q.size() > 32767) return 0;
            struct { USHORT Length, MaximumLength; WCHAR *Buffer; } qs = {
                (USHORT)(q.size() * 2), (USHORT)(q.size() * 2), (WCHAR *)q.c_str()
            };
            k32_keyed_data kd = {};
            kd.cbSize = sizeof(kd);
            if (tt_rtl_find_actctx_section_string_internal(4 /* RETURN_ASSEMBLY_METADATA */, nullptr, 2 /* DLL_REDIRECTION */, &qs, &kd) != 0)
                return 0;
            const uint8_t *base = (const uint8_t *)kd.AssemblyMetadata.lpSectionBase;
            const uint8_t *info = (const uint8_t *)kd.AssemblyMetadata.lpInformation;
            ULONG slen = kd.AssemblyMetadata.ulSectionLength;
            if (!base || !info || info < base || (size_t)(info - base) + 112 > slen) return 0;
            ULONG dir_len = 0, dir_off = 0, man_len = 0, man_off = 0;
            memcpy(&man_len, info + 20, 4); memcpy(&man_off, info + 24, 4);
            memcpy(&dir_len, info + 88, 4); memcpy(&dir_off, info + 92, 4);
            std::u16string rdir;
            if (dir_len >= 2 && !(dir_len & 1u) && dir_off <= slen && dir_len <= slen - dir_off) {
                if (!tt::try_str_reset_resize(rdir, dir_len / 2)) { oom_hit = true; return 0; }
                memcpy(&rdir[0], base + dir_off, dir_len);
            } else if (man_len >= 2 && !(man_len & 1u) && man_off <= slen && man_len <= slen - man_off) {
                std::u16string mp;
                if (!tt::try_str_reset_resize(mp, man_len / 2)) { oom_hit = true; return 0; }
                memcpy(&mp[0], base + man_off, man_len);
                size_t sl = mp.find_last_of(u"\\/");
                if (sl != std::u16string::npos) {
                    if (!tt::try_str_reset_resize(rdir, sl + 1)) { oom_hit = true; return 0; }
                    memcpy(&rdir[0], mp.data(), (sl + 1) * sizeof(char16_t));
                }
            }
            if (rdir.empty()) return 0;
            size_t need = 0;
            if (!tt::checked_add(rdir.size(), (size_t)1, &need) || !tt::checked_add(need, q.size(), &need) ||
                !tt::try_str_reserve(rdir, need)) { oom_hit = true; return 0; }
            if (rdir.back() != u'\\' && rdir.back() != u'/') rdir.push_back(u'\\');
            rdir += q;
            tt_set_last_error(err);
            return gfpn ? gfpn((const WCHAR *)rdir.c_str(), len, buf, part) : 0;
        };
        std::u16string q;
        size_t qneed = 0;
        if (!tt::checked_add(fl, el, &qneed) || !tt::checked_add(qneed, (size_t)4, &qneed) ||
            !tt::try_str_reserve(q, qneed))
            return set_error_ret(ERROR_NOT_ENOUGH_MEMORY, 0);
        q.assign(file_s);
        if (el) q.append(ext_s);
        if (DWORD r = try_actctx(q)) return r;
        if (oom_hit) return set_error_ret(ERROR_NOT_ENOUGH_MEMORY, 0);
        if (!has_ext && !ext) {
            q.append(u".dll");
            if (DWORD r = try_actctx(q)) return r;
            if (oom_hit) return set_error_ret(ERROR_NOT_ENOUGH_MEMORY, 0);
        }
    }
    std::vector<WCHAR> dir;
    if (!tt::try_vec_grow(dir, 1024)) return set_error_ret(ERROR_NOT_ENOUGH_MEMORY, 0);
    dir.resize(1024);
    DWORD n;
    if (gmfn) {
        for (;;) {
            n = gmfn(NULL, dir.data(), (DWORD)dir.size());
            if (!n || n < dir.size()) break;
            if (dir.size() >= (size_t)UINT32_MAX) { n = 0; break; }
            size_t next = dir.size() <= (size_t)UINT32_MAX / 2u ? dir.size() * 2u : (size_t)UINT32_MAX;
            if (!tt::try_vec_grow(dir, next)) return set_error_ret(ERROR_NOT_ENOUGH_MEMORY, 0);
            dir.resize(next);
        }
        if (n) { while (n && dir[n - 1] != '\\') n--; DWORD r = n ? try_one(dir.data(), n) : 0; if (r) return r; if (oom_hit) return set_error_ret(ERROR_NOT_ENOUGH_MEMORY, 0); }
    }
    extern bool tt_safe_search_mode(void);
    bool safe_mode = tt_safe_search_mode();
    if (!safe_mode) { WCHAR dot[] = { '.', 0 }; DWORD r = try_one(dot, 1); if (r) return r; if (oom_hit) return set_error_ret(ERROR_NOT_ENOUGH_MEMORY, 0); }
    if (gsd && (n = gsd(dir.data(), (DWORD)dir.size())) && n < dir.size()) { DWORD r = try_one(dir.data(), n); if (r) return r; if (oom_hit) return set_error_ret(ERROR_NOT_ENOUGH_MEMORY, 0); }
    if (gwd && (n = gwd(dir.data(), (DWORD)dir.size())) && n < dir.size()) { DWORD r = try_one(dir.data(), n); if (r) return r; if (oom_hit) return set_error_ret(ERROR_NOT_ENOUGH_MEMORY, 0); }
    if (safe_mode) { WCHAR dot[] = { '.', 0 }; DWORD r = try_one(dot, 1); if (r) return r; if (oom_hit) return set_error_ret(ERROR_NOT_ENOUGH_MEMORY, 0); }
    static const WCHAR name[] = { 'P', 'A', 'T', 'H', 0 };
    if (gev) {
        DWORD pn = gev(name, nullptr, 0);
        if (pn > 0) {
            std::vector<WCHAR> pathvar;
            if (!tt::try_vec_grow(pathvar, (size_t)pn + 1)) return set_error_ret(ERROR_NOT_ENOUGH_MEMORY, 0);
            pathvar.assign((size_t)pn + 1, 0);
            DWORD got = gev(name, pathvar.data(), pn + 1);
            if (got > 0 && got < pathvar.size()) { DWORD r = try_list(pathvar.data()); if (r) return r; if (oom_hit) return set_error_ret(ERROR_NOT_ENOUGH_MEMORY, 0); }
        }
    }
    return set_error_ret(ERROR_FILE_NOT_FOUND, 0);
}
static WINAPI DWORD tt_SearchPathA(const char *path, const char *file, const char *ext, DWORD len, char *buf, char **part)
{
    if (!file) return set_error_ret(ERROR_INVALID_PARAMETER, 0);
    bool oom = false;
    std::string file_a, path_a, ext_a;
    if (!tt_peek_guest_astr(file, file_a, false, &oom) ||
        (path && !tt_peek_guest_astr(path, path_a, false, &oom)) ||
        (ext && !tt_peek_guest_astr(ext, ext_a, false, &oom)))
        return set_error_ret(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_NOACCESS, 0);
    UINT cp = tt_file_cp();
    WCHAR *p = path ? tt_a2w(path_a.c_str(), -1, cp) : NULL;
    WCHAR *f = tt_a2w(file_a.c_str(), -1, cp);
    WCHAR *e = ext ? tt_a2w(ext_a.c_str(), -1, cp) : NULL;
    WCHAR *wp = NULL;
    if ((path && !p) || !f || (ext && !e)) {
        free(p); free(f); free(e);
        return set_error_ret(ERROR_NOT_ENOUGH_MEMORY, 0);
    }
    std::vector<WCHAR> w;
    if (!tt::try_vec_grow(w, 2048)) { free(p); free(f); free(e); return set_error_ret(ERROR_NOT_ENOUGH_MEMORY, 0); }
    w.resize(2048);
    DWORD n = tt_SearchPathW(p, f, e, (DWORD)w.size(), w.data(), &wp);
    if (n >= w.size()) {
        size_t need = 0;
        if (!tt::checked_add((size_t)n, (size_t)1u, &need) || need > (size_t)UINT32_MAX ||
            !tt::try_vec_grow(w, need)) {
            free(p); free(f); free(e);
            return set_error_ret(ERROR_NOT_ENOUGH_MEMORY, 0);
        }
        w.resize(need);
        n = tt_SearchPathW(p, f, e, (DWORD)w.size(), w.data(), &wp);
    }
    free(p); free(f); free(e);
    if (!n || n >= w.size()) return n;
    int need = tt_utf16_to_mb(cp, w.data(), (int)n + 1, NULL, 0);   /* bytes, with the 0 */
    if (need <= 0) return set_error_ret(1113 /* ERROR_NO_UNICODE_TRANSLATION */, 0);
    if (!buf || len < (DWORD)need) return (DWORD)need;
    if (part && !tt_mem_writable(part, sizeof(*part))) return set_error_ret(ERROR_NOACCESS, 0);
    std::vector<char> mb;
    if (!tt::try_vec_grow(mb, (size_t)need)) return set_error_ret(ERROR_NOT_ENOUGH_MEMORY, 0);
    mb.resize((size_t)need);
    tt_utf16_to_mb(cp, w.data(), (int)n + 1, mb.data(), need);
    if (!tt_probe_poke_copy(buf, mb.data(), (size_t)need)) return set_error_ret(ERROR_NOACCESS, 0);
    /* measured on the wide path: the second byte of a character can be a '\\' (932, 936) */
    if (part) {
        char *pout = wp ? buf + tt_utf16_to_mb(cp, w.data(), (int)(wp - w.data()), NULL, 0) : NULL;
        if (!tt_probe_poke_copy(part, &pout, sizeof(pout))) return set_error_ret(ERROR_NOACCESS, 0);
    }
    return (DWORD)need - 1;
}

/* NeedCurrentDirectoryForExePath: whether CreateProcess/SearchPath may look in the current directory
 * for this executable name: always for names with a backslash, otherwise unless the
 * NoDefaultCurrentDirectoryInExePath variable exists (Node's child_process asks) */
static WINAPI BOOL tt_NeedCurrentDirectoryForExePathW(const WCHAR *name)
{
    typedef DWORD (WINAPI *gev_fn)(const WCHAR *, WCHAR *, DWORD);
    K32(gev, gev_fn, "GetEnvironmentVariableW");
    if (name) for (const WCHAR *p = name; *p; p++) if (*p == '\\') return TRUE;
    static const WCHAR var[] = { 'N','o','D','e','f','a','u','l','t','C','u','r','r','e','n','t','D','i','r','e','c','t','o','r','y','I','n','E','x','e','P','a','t','h',0 };
    WCHAR one[1];
    DWORD saved_err = tt_get_last_error();
    BOOL need = !(gev && gev(var, one, 0));
    tt_set_last_error(saved_err);
    return need;
}
static WINAPI BOOL tt_NeedCurrentDirectoryForExePathA(const char *name)
{
    if (name && strchr(name, '\\')) return TRUE;
    return tt_NeedCurrentDirectoryForExePathW(nullptr);
}

extern void *tt_dll_dir_add(const char *unix_dir);
extern bool tt_dll_dir_remove(void *cookie);
static void *add_dll_dir(const WCHAR *dir)
{
    char *u = w2unix(dir);
    void *c = tt_dll_dir_add(u);
    free(u);
    if (!c) tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
    return c;
}
static WINAPI void *tt_AddDllDirectory(const WCHAR *dir)
{
    auto sep = [](WCHAR c) { return c == '\\' || c == '/'; };
    if (!dir || !(sep(dir[0]) || (dir[0] && dir[1] == ':' && sep(dir[2])))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return NULL; }   /* absolute only */
    /* the directory must exist (Windows opens it: ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND without its parent) */
    char *u = w2unix(dir);
    struct stat sb;
    if (u && stat(u, &sb)) {
        char *sl = strrchr(u, '/');
        if (sl && sl != u) *sl = 0;
        tt_set_last_error(sl && !stat(u, &sb) ? ERROR_FILE_NOT_FOUND : ERROR_PATH_NOT_FOUND);
        free(u);
        return NULL;
    }
    free(u);
    return add_dll_dir(dir);
}
static WINAPI BOOL tt_RemoveDllDirectory(void *cookie) { return tt_dll_dir_remove(cookie) ? TRUE : set_error_ret(ERROR_INVALID_PARAMETER, FALSE); }
/* LOAD_LIBRARY_SEARCH_APPLICATION_DIR | USER_DIRS | SYSTEM32 | DEFAULT_DIRS, at least one (bug: any
 * value was accepted). The search order itself stays Titania's (application dir, added dirs, system). */
static DWORD default_dll_dirs;
DWORD tt_default_dll_dirs(void) { return __atomic_load_n(&default_dll_dirs, __ATOMIC_ACQUIRE); }
static WINAPI BOOL tt_SetDefaultDllDirectories(DWORD flags)
{
    if (!flags || (flags & ~0x1E00u)) return set_error_ret(ERROR_INVALID_PARAMETER, FALSE);
    __atomic_store_n(&default_dll_dirs, flags, __ATOMIC_RELEASE);
    return TRUE;
}
extern void tt_dll_dir_set(const char *unix_dir);   /* loader.cpp: searched in the standard search too */
static std::u16string set_dll_dir;
static pthread_mutex_t set_dll_dir_lock = PTHREAD_MUTEX_INITIALIZER;   /* taken inside tt_loader_lock */
/* one directory: a list (';') or one exceeding UNICODE_STRING max (32767) is ERROR_INVALID_PARAMETER, and the previous one stays (Windows) */
static WINAPI BOOL tt_SetDllDirectoryW(const WCHAR *dir)
{
    std::u16string text;
    if (dir) {
        tt_probe_str_status st = tt_peek_cstr_u16(dir, text, 32768, false);
        if (st == TT_PROBE_STR_OOM) return set_error_ret(ERROR_NOT_ENOUGH_MEMORY, FALSE);
        if (st != TT_PROBE_STR_OK) return set_error_ret(ERROR_INVALID_PARAMETER, FALSE);
        for (char16_t ch : text) if (ch == u';') return set_error_ret(ERROR_INVALID_PARAMETER, FALSE);
    }
    char *u = !text.empty() ? w2unix((const WCHAR *)text.c_str()) : nullptr;
    {   /* one step (bug: GetDllDirectory in another thread gave a mixture of two folders, two setters left the loader with another one) */
        tt::LoaderScopedLock both;
        tt::SysvScopedLock l(set_dll_dir_lock);
        tt_dll_dir_set(dir ? (u ? u : "") : nullptr);
        set_dll_dir = std::move(text);
    }
    free(u);
    return TRUE;
}
static WINAPI BOOL tt_SetDllDirectoryA(const char *dir)
{
    if (!dir) return tt_SetDllDirectoryW(NULL);
    std::string a;
    bool oom = false;
    if (!tt_peek_guest_astr(dir, a, false, &oom))
        return set_error_ret(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER, FALSE);
    WCHAR *w = tt_acp2w(a.c_str(), -1);
    if (!w) return set_error_ret(ERROR_NOT_ENOUGH_MEMORY, FALSE);
    BOOL r = tt_SetDllDirectoryW(w);
    free(w);
    return r;
}
/* the length without the NUL; too small: the size needed with it, and an empty string in the buffer (Windows 7+; a
 * buffer of size 0 is left untouched: Wine's module tests mark clearing it as broken, XP/2003 only) */
static WINAPI DWORD tt_GetDllDirectoryW(DWORD len, WCHAR *buf)
{
    const std::u16string text = tt::locked_copy(set_dll_dir_lock, set_dll_dir);
    size_t n = text.size();
    tt_set_last_error(0);
    if (len < n + 1) {
        if (buf && len) {
            WCHAR z = 0;
            if (!tt_mem_writable(buf, sizeof z) || !tt_poke_copy(buf, &z, sizeof z))
                return set_error_ret(ERROR_NOACCESS, 0);
        }
        return (DWORD)(n + 1);
    }
    if (!buf || !tt_mem_writable(buf, (n + 1) * sizeof(WCHAR)) || !tt_poke_copy(buf, text.c_str(), (n + 1) * sizeof(WCHAR)))
        return set_error_ret(ERROR_NOACCESS, 0);
    return (DWORD)n;
}
/* the same in the ANSI code page: lengths in bytes */
static WINAPI DWORD tt_GetDllDirectoryA(DWORD len, char *buf)
{
    const std::u16string text = tt::locked_copy(set_dll_dir_lock, set_dll_dir);
    char *a = text.empty() ? NULL : tt_w2acp((const WCHAR *)text.c_str(), -1);
    if (!text.empty() && !a) return set_error_ret(ERROR_NOT_ENOUGH_MEMORY, 0);
    size_t n = a ? strlen(a) : 0;
    if (len < n + 1) {
        free(a);
        if (buf && len) {
            char z = 0;
            if (!tt_mem_writable(buf, 1) || !tt_poke_copy(buf, &z, 1))
                return set_error_ret(ERROR_NOACCESS, 0);
        }
        return (DWORD)(n + 1);
    }
    char z = 0;
    const char *src = a ? a : &z;
    if (!buf || !tt_mem_writable(buf, n + 1) || !tt_poke_copy(buf, src, n + 1)) {
        free(a);
        return set_error_ret(ERROR_NOACCESS, 0);
    }
    bool trail = n && a && a[n - 1] == '\\';
    free(a);
    /* the whole path is copied, but a trailing backslash is not counted (Win8 and later, Win11 26100; Wine's
     * kernel32 module.c 965 marks it broken). shortcut: seen for the exact-size buffer only, larger ones assumed alike */
    return (DWORD)(trail ? n - 1 : n);
}

/* ------------------------------------------------------------------ PSS walk markers
 * A walk marker holds a position in a snapshot walk (PssWalkSnapshot's cursor): created with the caller's
 * PSS_ALLOCATOR (NULL: the process heap), the position is opaque to the caller, 0 is the beginning. The calls return
 * Win32 error codes. */
struct pss_allocator { void *ctx; void *(WINAPI *alloc)(void *ctx, DWORD size); void (WINAPI *free)(void *ctx, void *p); };
struct pss_marker { ULONG_PTR pos; pss_allocator a; bool own; };
static pthread_mutex_t g_pss_marker_lock = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_set<pss_marker *> g_pss_own_markers;
static std::unordered_map<pss_marker *, pss_allocator> g_pss_custom_markers;
static WINAPI DWORD tt_PssWalkMarkerCreate(const pss_allocator *a, pss_marker **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return ERROR_INVALID_PARAMETER;
    pss_allocator a_copy = {};
    if (a) {
        if (!tt_mem_readable(a, sizeof(*a))) return ERROR_INVALID_PARAMETER;
        memcpy(&a_copy, a, sizeof(a_copy));
        if (!a_copy.alloc || !a_copy.free ||
            !tt_code_callable((const void *)a_copy.alloc) ||
            !tt_code_callable((const void *)a_copy.free))
            return ERROR_INVALID_PARAMETER;
    }
    pss_marker *z = nullptr;
    if (!tt_poke_copy(out, &z, sizeof z)) return ERROR_INVALID_PARAMETER;
    pss_marker *m = nullptr;
    if (a) {
        tt::AppCall app;
        m = (pss_marker *)a_copy.alloc(a_copy.ctx, sizeof *m);
    } else {
        m = (pss_marker *)tt_heap_alloc(sizeof *m, true);
    }
    if (!m) return ERROR_NOT_ENOUGH_MEMORY;
    if (a && !tt_mem_writable(m, sizeof *m)) return ERROR_INVALID_PARAMETER;
    pss_marker init = {};
    init.pos = 0; init.own = !a; init.a = a_copy;
    if (!tt_poke_copy(m, &init, sizeof init)) {
        if (!a) tt_heap_free(m);
        return ERROR_INVALID_PARAMETER;
    }
    bool inserted = false;
    {
        tt::SysvScopedLock l(g_pss_marker_lock);
        if (!a) {
            if (g_pss_own_markers.count(m) || tt::try_hash_insert_probe(g_pss_own_markers)) {
                g_pss_own_markers.insert(m);
                inserted = true;
            }
        } else if (g_pss_custom_markers.count(m) || tt::try_hash_insert_probe(g_pss_custom_markers)) {
            g_pss_custom_markers[m] = a_copy;
            inserted = true;
        }
    }
    if (!inserted) {
        if (!a) tt_heap_free(m);
        else if (tt_code_callable((const void *)a_copy.free)) {
            tt::AppCall app;
            a_copy.free(a_copy.ctx, m);
        }
        return ERROR_NOT_ENOUGH_MEMORY;
    }
    if (!tt_poke_copy(out, &m, sizeof m)) {
        bool owned = false;
        {
            tt::SysvScopedLock l(g_pss_marker_lock);
            owned = (!a ? g_pss_own_markers.erase(m) : g_pss_custom_markers.erase(m)) != 0;
        }
        if (owned) {
            if (!a) tt_heap_free(m);
            else if (tt_code_callable((const void *)a_copy.free)) {
                tt::AppCall app;
                a_copy.free(a_copy.ctx, m);
            }
        }
        return ERROR_INVALID_PARAMETER;
    }
    return ERROR_SUCCESS;
}
static WINAPI DWORD tt_PssWalkMarkerFree(pss_marker *m)
{
    if (!m) return ERROR_INVALID_HANDLE;
    bool own = false;
    pss_allocator a = {};
    {
        tt::SysvScopedLock l(g_pss_marker_lock);
        if (g_pss_own_markers.erase(m)) {
            own = true;
        } else {
            auto it = g_pss_custom_markers.find(m);
            if (it == g_pss_custom_markers.end()) return ERROR_INVALID_PARAMETER;
            a = it->second;
            g_pss_custom_markers.erase(it);
        }
    }
    if (own) {
        tt_heap_free(m);
    } else if (tt_code_callable((const void *)a.free)) {
        tt::AppCall app;
        a.free(a.ctx, m);
    }
    return ERROR_SUCCESS;
}
static WINAPI TT_NOSP DWORD tt_PssWalkMarkerGetPosition(pss_marker *m, ULONG_PTR *pos)
{
    if (!m || !pos || !tt_mem_readable(m, sizeof(*m)) || !tt_mem_writable(pos, sizeof(*pos)))
        return ERROR_INVALID_PARAMETER;
    ULONG_PTR v = 0;
    if (!tt_peek_copy(&v, &m->pos, sizeof(v)) || !tt_poke_copy(pos, &v, sizeof(v)))
        return ERROR_INVALID_PARAMETER;
    return ERROR_SUCCESS;
}
static WINAPI DWORD tt_PssWalkMarkerSetPosition(pss_marker *m, ULONG_PTR pos)
{
    if (!m || !tt_mem_writable(m, sizeof(*m)) || !tt_poke_copy(&m->pos, &pos, sizeof(pos)))
        return ERROR_INVALID_PARAMETER;
    return ERROR_SUCCESS;
}
static WINAPI TT_NOSP DWORD tt_PssWalkMarkerSeekToBeginning(pss_marker *m)
{
    ULONG_PTR z = 0;
    if (!m || !tt_mem_writable(m, sizeof(*m)) || !tt_poke_copy(&m->pos, &z, sizeof(z)))
        return ERROR_INVALID_PARAMETER;
    return ERROR_SUCCESS;
}

/* ------------------------------------------------------------------ Process Snapshotting (Pss*) */
namespace {
constexpr int PSS_SNAP_KIND = 0x50535353;
constexpr DWORD ERROR_NOT_FOUND_ = 1168;
constexpr DWORD PSS_CAPTURE_VA_CLONE_ = 0x00000001u, PSS_CAPTURE_HANDLES_ = 0x00000004u,
    PSS_CAPTURE_HANDLE_NAME_ = 0x00000008u, PSS_CAPTURE_HANDLE_BASIC_ = 0x00000010u,
    PSS_CAPTURE_HANDLE_TYPE_ = 0x00000020u, PSS_CAPTURE_HANDLE_TRACE_ = 0x00000040u,
    PSS_CAPTURE_THREADS_ = 0x00000080u, PSS_CAPTURE_THREAD_CTX_ = 0x00000100u,
    PSS_CAPTURE_VA_SPACE_ = 0x00000800u, PSS_CAPTURE_VA_SPACE_SEC_ = 0x00001000u,
    PSS_CREATE_MEASURE_PERF_ = 0x40000000u;
constexpr DWORD PSS_CAPTURE_RESERVED_MASK_ = 0x00000002u | 0x00000400u | 0x03FF8000u;

struct PSS_PROCESS_INFORMATION_ {
    DWORD ExitStatus;
    void *PebBaseAddress;
    ULONG_PTR AffinityMask;
    LONG BasePriority;
    DWORD ProcessId, ParentProcessId, Flags;
    FILETIME_ CreateTime, ExitTime, KernelTime, UserTime;
    DWORD PriorityClass;
    ULONG_PTR PeakVirtualSize, VirtualSize;
    DWORD PageFaultCount;
    ULONG_PTR PeakWorkingSetSize, WorkingSetSize;
    ULONG_PTR QuotaPeakPagedPoolUsage, QuotaPagedPoolUsage;
    ULONG_PTR QuotaPeakNonPagedPoolUsage, QuotaNonPagedPoolUsage;
    ULONG_PTR PagefileUsage, PeakPagefileUsage, PrivateUsage;
    DWORD ExecuteFlags;
    WCHAR ImageFileName[260];
};
struct PSS_VA_CLONE_INFORMATION_ { HANDLE VaCloneHandle; };
struct PSS_AUXILIARY_PAGES_INFORMATION_ { DWORD AuxPagesCaptured; };
struct PSS_VA_SPACE_INFORMATION_ { DWORD RegionCount; };
struct PSS_HANDLE_INFORMATION_ { DWORD HandlesCaptured; };
struct PSS_THREAD_INFORMATION_ { DWORD ThreadsCaptured, ContextLength; };
struct PSS_HANDLE_TRACE_INFORMATION_ { HANDLE SectionHandle; DWORD Size; };
struct PSS_PERFORMANCE_COUNTERS_ {
    alignas(8) uint64_t TotalCycleCount, TotalWallClockPeriod;
    alignas(8) uint64_t VaCloneCycleCount, VaCloneWallClockPeriod;
    alignas(8) uint64_t VaSpaceCycleCount, VaSpaceWallClockPeriod;
    alignas(8) uint64_t AuxPagesCycleCount, AuxPagesWallClockPeriod;
    alignas(8) uint64_t HandlesCycleCount, HandlesWallClockPeriod;
    alignas(8) uint64_t ThreadsCycleCount, ThreadsWallClockPeriod;
};
struct PSS_MBI_ {
    void *BaseAddress, *AllocationBase;
    DWORD AllocationProtect;
    TT_PAD64(pad0_)
    SIZE_T RegionSize;
    DWORD State, Protect, Type;
    TT_PAD64(pad1_)
};
struct PSS_AUXILIARY_PAGE_ENTRY_ { void *Address; PSS_MBI_ BasicInformation; FILETIME_ CaptureTime; void *PageContents; DWORD PageSize; };
struct PSS_VA_SPACE_ENTRY_ {
    void *BaseAddress, *AllocationBase;
    DWORD AllocationProtect;
    ULONG_PTR RegionSize;
    DWORD State, Protect, Type, TimeDateStamp, SizeOfImage;
    void *ImageBase;
    DWORD CheckSum;
    WORD MappedFileNameLength;
    const WCHAR *MappedFileName;
};
struct PSS_HANDLE_ENTRY_ {
    HANDLE Handle;
    DWORD Flags, ObjectType;
    FILETIME_ CaptureTime;
    DWORD Attributes, GrantedAccess, HandleCount, PointerCount, PagedPoolCharge, NonPagedPoolCharge;
    FILETIME_ CreationTime;
    WORD TypeNameLength;
    const WCHAR *TypeName;
    WORD ObjectNameLength;
    const WCHAR *ObjectName;
    union {
        struct { DWORD ExitStatus; void *PebBaseAddress; ULONG_PTR AffinityMask; LONG BasePriority; DWORD ProcessId, ParentProcessId, Flags; } Process;
        struct { DWORD ExitStatus; void *TebBaseAddress; DWORD ProcessId, ThreadId; ULONG_PTR AffinityMask; int Priority, BasePriority; void *Win32StartAddress; } Thread;
        struct { LONG CurrentCount; BOOL Abandoned; DWORD OwnerProcessId, OwnerThreadId; } Mutant;
        struct { BOOL ManualReset, Signaled; } Event;
        struct { void *BaseAddress; DWORD AllocationAttributes; alignas(8) int64_t MaximumSize; } Section;
        struct { LONG CurrentCount, MaximumCount; } Semaphore;
    } TypeSpecificInformation;
};
struct PSS_THREAD_ENTRY_ {
    DWORD ExitStatus;
    void *TebBaseAddress;
    DWORD ProcessId, ThreadId;
    ULONG_PTR AffinityMask;
    int Priority, BasePriority;
    void *LastSyscallFirstArgument;
    WORD LastSyscallNumber;
    FILETIME_ CreateTime, ExitTime, KernelTime, UserTime;
    void *Win32StartAddress;
    FILETIME_ CaptureTime;
    DWORD Flags;
    WORD SuspendCount, SizeOfContextRecord;
    CONTEXT *ContextRecord;
};

static_assert(sizeof(PSS_PROCESS_INFORMATION_) == (TT_64 ? 704 : 636), "PSS_PROCESS_INFORMATION");
static_assert(offsetof(PSS_PROCESS_INFORMATION_, ImageFileName) == (TT_64 ? 180 : 116), "PSS_PROCESS_INFORMATION.ImageFileName");
static_assert(sizeof(PSS_VA_CLONE_INFORMATION_) == (TT_64 ? 8 : 4), "PSS_VA_CLONE_INFORMATION");
static_assert(sizeof(PSS_AUXILIARY_PAGES_INFORMATION_) == 4, "PSS_AUXILIARY_PAGES_INFORMATION");
static_assert(sizeof(PSS_VA_SPACE_INFORMATION_) == 4, "PSS_VA_SPACE_INFORMATION");
static_assert(sizeof(PSS_HANDLE_INFORMATION_) == 4, "PSS_HANDLE_INFORMATION");
static_assert(sizeof(PSS_THREAD_INFORMATION_) == 8, "PSS_THREAD_INFORMATION");
static_assert(sizeof(PSS_HANDLE_TRACE_INFORMATION_) == (TT_64 ? 16 : 8), "PSS_HANDLE_TRACE_INFORMATION");
static_assert(sizeof(PSS_PERFORMANCE_COUNTERS_) == 96, "PSS_PERFORMANCE_COUNTERS");
static_assert(sizeof(PSS_AUXILIARY_PAGE_ENTRY_) == (TT_64 ? 80 : 48), "PSS_AUXILIARY_PAGE_ENTRY");
static_assert(sizeof(PSS_VA_SPACE_ENTRY_) == (TT_64 ? 80 : 52), "PSS_VA_SPACE_ENTRY");
static_assert(offsetof(PSS_VA_SPACE_ENTRY_, MappedFileName) == (TT_64 ? 72 : 48), "PSS_VA_SPACE_ENTRY.MappedFileName");
static_assert(sizeof(PSS_HANDLE_ENTRY_) == (TT_64 ? 136 : 104), "PSS_HANDLE_ENTRY");
static_assert(offsetof(PSS_HANDLE_ENTRY_, TypeSpecificInformation) == (TT_64 ? 88 : 72), "PSS_HANDLE_ENTRY.TypeSpecific");
static_assert(offsetof(PSS_HANDLE_ENTRY_, TypeSpecificInformation.Section.MaximumSize) == (TT_64 ? 104 : 80), "PSS_HANDLE_ENTRY.SectionMax");
static_assert(sizeof(PSS_THREAD_ENTRY_) == (TT_64 ? 120 : 92), "PSS_THREAD_ENTRY");
static_assert(offsetof(PSS_THREAD_ENTRY_, ContextRecord) == (TT_64 ? 112 : 88), "PSS_THREAD_ENTRY.ContextRecord");

struct PssGuestArena {
    std::vector<uint8_t *> chunks;
    uint8_t *cur = nullptr;
    size_t rem = 0;
    void *alloc(size_t n, size_t align = 16) {
        if (!n) n = 1;
        uintptr_t p = cur ? ((uintptr_t)cur + align - 1) & ~(align - 1) : 0;
        size_t pad = cur ? (size_t)(p - (uintptr_t)cur) : 0;
        if (!cur || rem < pad + n) {
            size_t csz = std::max<size_t>(16384, n + align);
            uint8_t *buf = (uint8_t *)tt_heap_alloc(csz, false);
            if (!buf) return nullptr;
            chunks.push_back(buf);
            cur = buf; rem = csz;
            p = ((uintptr_t)cur + align - 1) & ~(align - 1);
            pad = (size_t)(p - (uintptr_t)cur);
        }
        cur += pad + n; rem -= pad + n;
        return (void *)p;
    }
    CONTEXT *copy_context(const CONTEXT &c) {
        CONTEXT *out = (CONTEXT *)alloc(sizeof(CONTEXT), alignof(CONTEXT));
        if (out) memcpy(out, &c, sizeof c);
        return out;
    }
    const WCHAR *copy_wstr(const WCHAR *s, WORD *byte_len) {
        size_t n = s ? tt_wcslen(s) : 0;
        if (n > 0x7FFEu) n = 0x7FFEu;
        WCHAR *out = (WCHAR *)alloc((n + 1) * sizeof(WCHAR), sizeof(WCHAR));
        if (!out) { *byte_len = 0; return nullptr; }
        if (n) memcpy(out, s, n * sizeof(WCHAR));
        out[n] = 0;
        *byte_len = (WORD)(n * sizeof(WCHAR));
        return out;
    }
    ~PssGuestArena() { for (uint8_t *b : chunks) tt_heap_free(b); }
};

struct pss_snapshot {
    DWORD flags = 0;
    DWORD pid = 0;
    HANDLE va_clone = NULL;
    tt::Ref va_clone_obj;
    bool has_thread_ctx = false;
    PSS_PROCESS_INFORMATION_ proc = {};
    PSS_PERFORMANCE_COUNTERS_ perf = {};
    std::vector<PSS_THREAD_ENTRY_> threads;
    std::vector<PSS_HANDLE_ENTRY_> handles;
    std::vector<PSS_VA_SPACE_ENTRY_> va_regions;
    PssGuestArena arena;
};

static void pss_snapshot_destroy(void *p)
{
    pss_snapshot *s = (pss_snapshot *)p;
    if (!s) return;
    if (s->va_clone && s->va_clone != (HANDLE)(LONG_PTR)-1 && s->va_clone_obj) tt_handle_close_if(s->va_clone, s->va_clone_obj.get());
    delete s;
}

struct pss_wire_hdr {
    char magic[8];
    alignas(8) uint64_t snap_id;
    uint32_t ptr_bits, flags, pid, has_thread_ctx;
    uint32_t n_threads, n_handles, n_va;
    uint32_t va_clone_h;     /* remote/local process handle for PSS_CAPTURE_VA_CLONE */
    uint32_t va_clone_owner; /* 1: handle owned by wire-snapshot holder (close on free), 0: owned by source snapshot */
    uint32_t reserved;
};
constexpr char PSS_WIRE_MAGIC[8] = { 'T','T','P','S','S','0','2','\0' };
static_assert(sizeof(pss_wire_hdr) == 56, "pss_wire_hdr 32/64 ABI");

struct pss_wire_proc {
    uint32_t ExitStatus, BasePriority, ProcessId, ParentProcessId;
    uint32_t Flags, PriorityClass, PageFaultCount, ExecuteFlags;
    alignas(8) uint64_t PebBaseAddress, AffinityMask;
    uint32_t CreateTimeLo, CreateTimeHi, ExitTimeLo, ExitTimeHi;
    uint32_t KernelTimeLo, KernelTimeHi, UserTimeLo, UserTimeHi;
    alignas(8) uint64_t PeakVirtualSize, VirtualSize;
    alignas(8) uint64_t PeakWorkingSetSize, WorkingSetSize;
    alignas(8) uint64_t QuotaPeakPagedPoolUsage, QuotaPagedPoolUsage;
    alignas(8) uint64_t QuotaPeakNonPagedPoolUsage, QuotaNonPagedPoolUsage;
    alignas(8) uint64_t PagefileUsage, PeakPagefileUsage, PrivateUsage;
    uint16_t ImageFileName[260];
};
static_assert(sizeof(pss_wire_proc) == 688, "pss_wire_proc 32/64 ABI");

struct pss_wire_thread {
    uint32_t ExitStatus, ProcessId, ThreadId, Flags;
    int32_t Priority, BasePriority;
    uint16_t LastSyscallNumber, SuspendCount, SizeOfContextRecord, pad0;
    alignas(8) uint64_t TebBaseAddress, AffinityMask, LastSyscallFirstArgument, Win32StartAddress;
    uint32_t CreateTimeLo, CreateTimeHi, ExitTimeLo, ExitTimeHi;
    uint32_t KernelTimeLo, KernelTimeHi, UserTimeLo, UserTimeHi;
    uint32_t CaptureTimeLo, CaptureTimeHi;
    uint32_t ctx_machine, ctx_len;
};
static_assert(sizeof(pss_wire_thread) == 112, "pss_wire_thread 32/64 ABI");

struct pss_wire_handle {
    alignas(8) uint64_t Handle;
    uint32_t Flags, ObjectType;
    uint32_t CaptureTimeLo, CaptureTimeHi;
    uint32_t Attributes, GrantedAccess, HandleCount, PointerCount, PagedPoolCharge, NonPagedPoolCharge;
    uint32_t CreationTimeLo, CreationTimeHi;
    uint16_t TypeNameLength, ObjectNameLength;
    uint32_t pad0;
    alignas(8) uint64_t u_p0, u_p1, u_p2;
    alignas(8) int64_t u_i64;
    uint32_t u_d[8];
};
static_assert(sizeof(pss_wire_handle) == 128, "pss_wire_handle 32/64 ABI");

struct pss_wire_va {
    alignas(8) uint64_t BaseAddress, AllocationBase, RegionSize, ImageBase;
    uint32_t AllocationProtect, State, Protect, Type, TimeDateStamp, SizeOfImage, CheckSum;
    uint16_t MappedFileNameLength, pad0;
};
static_assert(sizeof(pss_wire_va) == 64, "pss_wire_va 32/64 ABI");

struct pss_ctx32_wire {
    uint32_t ContextFlags;
    uint32_t Dr0, Dr1, Dr2, Dr3, Dr6, Dr7;
    uint32_t ControlWord, StatusWord, TagWord, ErrorOffset, ErrorSelector, DataOffset, DataSelector;
    uint8_t RegisterArea[80];
    uint32_t Cr0NpxState;
    uint32_t SegGs, SegFs, SegEs, SegDs;
    uint32_t Edi, Esi, Ebx, Edx, Ecx, Eax;
    uint32_t Ebp, Eip, SegCs, EFlags, Esp, SegSs;
    uint8_t ExtendedRegisters[512];
};
static_assert(sizeof(pss_ctx32_wire) == 0x2CC, "pss_ctx32_wire ABI");

struct pss_ctx64_wire {
    alignas(8) uint64_t P1Home, P2Home, P3Home, P4Home, P5Home, P6Home;
    uint32_t ContextFlags, MxCsr;
    uint16_t SegCs, SegDs, SegEs, SegFs, SegGs, SegSs;
    uint32_t EFlags;
    alignas(8) uint64_t Dr0, Dr1, Dr2, Dr3, Dr6, Dr7;
    alignas(8) uint64_t Rax, Rcx, Rdx, Rbx, Rsp, Rbp, Rsi, Rdi;
    alignas(8) uint64_t R8, R9, R10, R11, R12, R13, R14, R15;
    alignas(8) uint64_t Rip;
    uint8_t FltSave[512];
    uint8_t VectorRegister[26 * 16];
    alignas(8) uint64_t VectorControl, DebugControl, LastBranchToRip, LastBranchFromRip, LastExceptionToRip, LastExceptionFromRip;
};
static_assert(sizeof(pss_ctx64_wire) == 0x4D0, "pss_ctx64_wire ABI");

static void pss_convert_ctx(uint32_t src_machine, const uint8_t *src, size_t src_len, CONTEXT *dst)
{
    memset(dst, 0, sizeof *dst);
    const uint32_t native_machine = TT_64 ? 0x8664u : 0x14Cu;
    if (src_machine == native_machine && src_len == sizeof(CONTEXT)) {
        memcpy(dst, src, sizeof(CONTEXT));
        return;
    }
#if TT_64
    if (src_machine == 0x14Cu && src_len == sizeof(pss_ctx32_wire)) {
        pss_ctx32_wire w = {};
        memcpy(&w, src, sizeof w);
        DWORD cf = 0x00100000u;
        if (w.ContextFlags & 0x01u) cf |= 0x01u;
        if (w.ContextFlags & 0x02u) cf |= 0x02u;
        if (w.ContextFlags & 0x04u) cf |= 0x04u;
        if (w.ContextFlags & 0x28u) cf |= 0x08u;
        if (w.ContextFlags & 0x10u) cf |= 0x10u;
        dst->ContextFlags = cf;
        dst->SegCs = (WORD)w.SegCs; dst->SegDs = (WORD)w.SegDs; dst->SegEs = (WORD)w.SegEs;
        dst->SegFs = (WORD)w.SegFs; dst->SegGs = (WORD)w.SegGs; dst->SegSs = (WORD)w.SegSs;
        dst->EFlags = w.EFlags;
        dst->Dr0 = w.Dr0; dst->Dr1 = w.Dr1; dst->Dr2 = w.Dr2; dst->Dr3 = w.Dr3; dst->Dr6 = w.Dr6; dst->Dr7 = w.Dr7;
        dst->Rax = w.Eax; dst->Rbx = w.Ebx; dst->Rcx = w.Ecx; dst->Rdx = w.Edx;
        dst->Rsi = w.Esi; dst->Rdi = w.Edi; dst->Rbp = w.Ebp; dst->Rsp = w.Esp; dst->Rip = w.Eip;
        memcpy(&dst->FltSave, w.ExtendedRegisters, 512);
        dst->MxCsr = dst->FltSave.MxCsr;
    }
#else
    if (src_machine == 0x8664u && src_len == sizeof(pss_ctx64_wire)) {
        pss_ctx64_wire w = {};
        memcpy(&w, src, sizeof w);
        DWORD cf = 0x00010000u;
        if (w.ContextFlags & 0x01u) cf |= 0x01u;
        if (w.ContextFlags & 0x02u) cf |= 0x02u;
        if (w.ContextFlags & 0x04u) cf |= 0x04u;
        if (w.ContextFlags & 0x08u) cf |= 0x28u;
        if (w.ContextFlags & 0x10u) cf |= 0x10u;
        dst->ContextFlags = cf;
        dst->SegCs = w.SegCs; dst->SegDs = w.SegDs; dst->SegEs = w.SegEs;
        dst->SegFs = w.SegFs; dst->SegGs = w.SegGs; dst->SegSs = w.SegSs;
        dst->EFlags = w.EFlags;
        dst->Dr0 = (DWORD)w.Dr0; dst->Dr1 = (DWORD)w.Dr1; dst->Dr2 = (DWORD)w.Dr2;
        dst->Dr3 = (DWORD)w.Dr3; dst->Dr6 = (DWORD)w.Dr6; dst->Dr7 = (DWORD)w.Dr7;
        dst->Eax = (DWORD)w.Rax; dst->Ebx = (DWORD)w.Rbx; dst->Ecx = (DWORD)w.Rcx; dst->Edx = (DWORD)w.Rdx;
        dst->Esi = (DWORD)w.Rsi; dst->Edi = (DWORD)w.Rdi; dst->Ebp = (DWORD)w.Rbp;
        dst->Esp = (DWORD)w.Rsp; dst->Eip = (DWORD)w.Rip;
        memcpy(dst->ExtendedRegisters, w.FltSave, 512);
    }
#endif
}

uint64_t pss_wire_seq;
struct pss_imp_key {
    uintptr_t obj;
    uint64_t snap_id;
    bool operator==(const pss_imp_key &o) const { return obj == o.obj && snap_id == o.snap_id; }
};
struct pss_imp_hash {
    size_t operator()(const pss_imp_key &k) const { return (size_t)((uint64_t)k.obj ^ (k.snap_id * 0x9E3779B97F4A7C15ULL)); }
};
pthread_mutex_t pss_imp_lock = PTHREAD_MUTEX_INITIALIZER;
std::unordered_map<pss_imp_key, std::shared_ptr<pss_snapshot>, pss_imp_hash> *pss_imp_map;

int pss_serialize_to_memfd(const pss_snapshot *s, uint32_t va_clone_h = 0, uint32_t va_clone_owner = 0)
{
    int fd = memfd_create("titania-pss", MFD_CLOEXEC);
    if (fd < 0) return -1;
    pss_wire_hdr h = {};
    memcpy(h.magic, PSS_WIRE_MAGIC, 8);
    uint64_t seq = __atomic_add_fetch(&pss_wire_seq, 1, __ATOMIC_RELAXED);
    h.snap_id = (((uint64_t)tt_self_pid() << 32) ^ (tt_monotonic_100ns() << 16) ^ seq) | 1ULL;
    h.ptr_bits = TT_64 ? 64u : 32u;
    h.flags = va_clone_h ? s->flags : (s->flags & ~PSS_CAPTURE_VA_CLONE_);
    h.pid = s->pid;
    h.has_thread_ctx = s->has_thread_ctx ? 1u : 0u;
    h.n_threads = (uint32_t)s->threads.size();
    h.n_handles = (uint32_t)s->handles.size();
    h.n_va = (uint32_t)s->va_regions.size();
    h.va_clone_h = va_clone_h;
    h.va_clone_owner = va_clone_h ? va_clone_owner : 0u;

    pss_wire_proc wp = {};
    wp.ExitStatus = s->proc.ExitStatus; wp.BasePriority = (uint32_t)s->proc.BasePriority;
    wp.ProcessId = s->proc.ProcessId; wp.ParentProcessId = s->proc.ParentProcessId;
    wp.Flags = s->proc.Flags; wp.PriorityClass = s->proc.PriorityClass;
    wp.PageFaultCount = s->proc.PageFaultCount; wp.ExecuteFlags = s->proc.ExecuteFlags;
    wp.PebBaseAddress = (uint64_t)(uintptr_t)s->proc.PebBaseAddress;
    wp.AffinityMask = (uint64_t)s->proc.AffinityMask;
    wp.CreateTimeLo = s->proc.CreateTime.lo; wp.CreateTimeHi = s->proc.CreateTime.hi;
    wp.ExitTimeLo = s->proc.ExitTime.lo; wp.ExitTimeHi = s->proc.ExitTime.hi;
    wp.KernelTimeLo = s->proc.KernelTime.lo; wp.KernelTimeHi = s->proc.KernelTime.hi;
    wp.UserTimeLo = s->proc.UserTime.lo; wp.UserTimeHi = s->proc.UserTime.hi;
    wp.PeakVirtualSize = (uint64_t)s->proc.PeakVirtualSize; wp.VirtualSize = (uint64_t)s->proc.VirtualSize;
    wp.PeakWorkingSetSize = (uint64_t)s->proc.PeakWorkingSetSize; wp.WorkingSetSize = (uint64_t)s->proc.WorkingSetSize;
    wp.QuotaPeakPagedPoolUsage = (uint64_t)s->proc.QuotaPeakPagedPoolUsage; wp.QuotaPagedPoolUsage = (uint64_t)s->proc.QuotaPagedPoolUsage;
    wp.QuotaPeakNonPagedPoolUsage = (uint64_t)s->proc.QuotaPeakNonPagedPoolUsage; wp.QuotaNonPagedPoolUsage = (uint64_t)s->proc.QuotaNonPagedPoolUsage;
    wp.PagefileUsage = (uint64_t)s->proc.PagefileUsage; wp.PeakPagefileUsage = (uint64_t)s->proc.PeakPagefileUsage;
    wp.PrivateUsage = (uint64_t)s->proc.PrivateUsage;
    memcpy(wp.ImageFileName, s->proc.ImageFileName, sizeof wp.ImageFileName);

    auto wr = [&](const void *buf, size_t n) -> bool { return !n || tt_write_all_fd(fd, buf, n); };
    if (!wr(&h, sizeof h) || !wr(&wp, sizeof wp) || !wr(&s->perf, sizeof s->perf)) { close(fd); return -1; }
    for (const auto &t : s->threads) {
        pss_wire_thread wt = {};
        wt.ExitStatus = t.ExitStatus; wt.ProcessId = t.ProcessId; wt.ThreadId = t.ThreadId; wt.Flags = t.Flags;
        wt.Priority = t.Priority; wt.BasePriority = t.BasePriority;
        wt.LastSyscallNumber = t.LastSyscallNumber; wt.SuspendCount = t.SuspendCount;
        wt.SizeOfContextRecord = t.SizeOfContextRecord;
        wt.TebBaseAddress = (uint64_t)(uintptr_t)t.TebBaseAddress;
        wt.AffinityMask = (uint64_t)t.AffinityMask;
        wt.LastSyscallFirstArgument = (uint64_t)(uintptr_t)t.LastSyscallFirstArgument;
        wt.Win32StartAddress = (uint64_t)(uintptr_t)t.Win32StartAddress;
        wt.CreateTimeLo = t.CreateTime.lo; wt.CreateTimeHi = t.CreateTime.hi;
        wt.ExitTimeLo = t.ExitTime.lo; wt.ExitTimeHi = t.ExitTime.hi;
        wt.KernelTimeLo = t.KernelTime.lo; wt.KernelTimeHi = t.KernelTime.hi;
        wt.UserTimeLo = t.UserTime.lo; wt.UserTimeHi = t.UserTime.hi;
        wt.CaptureTimeLo = t.CaptureTime.lo; wt.CaptureTimeHi = t.CaptureTime.hi;
        if (t.ContextRecord) {
            wt.ctx_machine = TT_64 ? 0x8664u : 0x14Cu;
            wt.ctx_len = (uint32_t)sizeof(CONTEXT);
        }
        if (!wr(&wt, sizeof wt) || (wt.ctx_len && !wr(t.ContextRecord, wt.ctx_len))) { close(fd); return -1; }
    }
    for (const auto &he : s->handles) {
        pss_wire_handle wh = {};
        wh.Handle = (uint64_t)(uintptr_t)he.Handle;
        wh.Flags = he.Flags; wh.ObjectType = he.ObjectType;
        wh.CaptureTimeLo = he.CaptureTime.lo; wh.CaptureTimeHi = he.CaptureTime.hi;
        wh.Attributes = he.Attributes; wh.GrantedAccess = he.GrantedAccess;
        wh.HandleCount = he.HandleCount; wh.PointerCount = he.PointerCount;
        wh.PagedPoolCharge = he.PagedPoolCharge; wh.NonPagedPoolCharge = he.NonPagedPoolCharge;
        wh.CreationTimeLo = he.CreationTime.lo; wh.CreationTimeHi = he.CreationTime.hi;
        wh.TypeNameLength = he.TypeName ? he.TypeNameLength : 0;
        wh.ObjectNameLength = he.ObjectName ? he.ObjectNameLength : 0;
        switch (he.ObjectType) {
        case 1: /* Process */
            wh.u_d[0] = he.TypeSpecificInformation.Process.ExitStatus;
            wh.u_p0 = (uint64_t)(uintptr_t)he.TypeSpecificInformation.Process.PebBaseAddress;
            wh.u_p1 = (uint64_t)he.TypeSpecificInformation.Process.AffinityMask;
            wh.u_d[1] = (uint32_t)he.TypeSpecificInformation.Process.BasePriority;
            wh.u_d[2] = he.TypeSpecificInformation.Process.ProcessId;
            wh.u_d[3] = he.TypeSpecificInformation.Process.ParentProcessId;
            wh.u_d[4] = he.TypeSpecificInformation.Process.Flags;
            break;
        case 2: /* Thread */
            wh.u_d[0] = he.TypeSpecificInformation.Thread.ExitStatus;
            wh.u_p0 = (uint64_t)(uintptr_t)he.TypeSpecificInformation.Thread.TebBaseAddress;
            wh.u_d[1] = he.TypeSpecificInformation.Thread.ProcessId;
            wh.u_d[2] = he.TypeSpecificInformation.Thread.ThreadId;
            wh.u_p1 = (uint64_t)he.TypeSpecificInformation.Thread.AffinityMask;
            wh.u_d[3] = (uint32_t)he.TypeSpecificInformation.Thread.Priority;
            wh.u_d[4] = (uint32_t)he.TypeSpecificInformation.Thread.BasePriority;
            wh.u_p2 = (uint64_t)(uintptr_t)he.TypeSpecificInformation.Thread.Win32StartAddress;
            break;
        case 3: /* Mutant */
            wh.u_d[0] = (uint32_t)he.TypeSpecificInformation.Mutant.CurrentCount;
            wh.u_d[1] = (uint32_t)he.TypeSpecificInformation.Mutant.Abandoned;
            wh.u_d[2] = he.TypeSpecificInformation.Mutant.OwnerProcessId;
            wh.u_d[3] = he.TypeSpecificInformation.Mutant.OwnerThreadId;
            break;
        case 4: /* Event */
            wh.u_d[0] = (uint32_t)he.TypeSpecificInformation.Event.ManualReset;
            wh.u_d[1] = (uint32_t)he.TypeSpecificInformation.Event.Signaled;
            break;
        case 5: /* Section */
            wh.u_p0 = (uint64_t)(uintptr_t)he.TypeSpecificInformation.Section.BaseAddress;
            wh.u_d[0] = he.TypeSpecificInformation.Section.AllocationAttributes;
            wh.u_i64 = he.TypeSpecificInformation.Section.MaximumSize;
            break;
        case 6: /* Semaphore */
            wh.u_d[0] = (uint32_t)he.TypeSpecificInformation.Semaphore.CurrentCount;
            wh.u_d[1] = (uint32_t)he.TypeSpecificInformation.Semaphore.MaximumCount;
            break;
        default: break;
        }
        if (!wr(&wh, sizeof wh) || (wh.TypeNameLength && !wr(he.TypeName, wh.TypeNameLength)) ||
            (wh.ObjectNameLength && !wr(he.ObjectName, wh.ObjectNameLength))) { close(fd); return -1; }
    }
    for (const auto &ve : s->va_regions) {
        pss_wire_va wv = {};
        wv.BaseAddress = (uint64_t)(uintptr_t)ve.BaseAddress;
        wv.AllocationBase = (uint64_t)(uintptr_t)ve.AllocationBase;
        wv.RegionSize = (uint64_t)ve.RegionSize;
        wv.ImageBase = (uint64_t)(uintptr_t)ve.ImageBase;
        wv.AllocationProtect = ve.AllocationProtect; wv.State = ve.State;
        wv.Protect = ve.Protect; wv.Type = ve.Type;
        wv.TimeDateStamp = ve.TimeDateStamp; wv.SizeOfImage = ve.SizeOfImage;
        wv.CheckSum = ve.CheckSum;
        wv.MappedFileNameLength = ve.MappedFileName ? ve.MappedFileNameLength : 0;
        if (!wr(&wv, sizeof wv) || (wv.MappedFileNameLength && !wr(ve.MappedFileName, wv.MappedFileNameLength))) { close(fd); return -1; }
    }
    return fd;
}

bool pss_is_wire_obj(const tt_object *o, uint64_t *out_snap_id = nullptr, pss_wire_hdr *out_hdr = nullptr)
{
    if (!o || o->type != TT_OBJ_FILE || o->u.file.fd < 0 ||
        o->u.file.pipe || o->u.file.sock || o->u.file.is_dir || o->u.file.path)
        return false;
    pss_wire_hdr h = {};
    if (!tt_pread_all(o->u.file.fd, &h, sizeof h, 0) ||
        memcmp(h.magic, PSS_WIRE_MAGIC, 8) != 0 || h.snap_id == 0)
        return false;
    if (out_snap_id) *out_snap_id = h.snap_id;
    if (out_hdr) *out_hdr = h;
    return true;
}

void pss_imp_evict_if_last(tt_object *o, uint64_t snap_id)
{
    if (!o || o->type != TT_OBJ_FILE || !snap_id) return;
    if (__atomic_load_n(&o->handles, __ATOMIC_ACQUIRE) != 0) return;
    tt::SysvScopedLock lk(pss_imp_lock);
    if (pss_imp_map) pss_imp_map->erase({ (uintptr_t)o, snap_id });
}

pss_snapshot *pss_deserialize_from_fd(int fd, HANDLE override_vc = NULL, bool *vc_used = nullptr)
{
    if (vc_used) *vc_used = false;
    off_t off = 0;
    auto rd = [&](void *buf, size_t n) -> bool {
        if (!n) return true;
        if (!tt_pread_all(fd, buf, n, off)) return false;
        if (!tt_fd_off_add(off, n, &off)) return false;
        return true;
    };
    pss_wire_hdr h = {};
    if (!rd(&h, sizeof h) || memcmp(h.magic, PSS_WIRE_MAGIC, 8) != 0 || h.snap_id == 0 ||
        (h.ptr_bits != 32u && h.ptr_bits != 64u)) return nullptr;
    pss_snapshot *s = new (std::nothrow) pss_snapshot();
    if (!s) return nullptr;
    s->flags = h.flags;
    s->pid = h.pid;
    s->has_thread_ctx = h.has_thread_ctx != 0;
    /* Defer attaching va_clone until deserialization succeeds so error-path destroy never double-closes override_vc. */
    HANDLE pending_vc = override_vc ? override_vc : ((h.va_clone_h && h.va_clone_owner) ? (HANDLE)(uintptr_t)h.va_clone_h : NULL);
    if (!pending_vc) s->flags &= ~PSS_CAPTURE_VA_CLONE_;

    pss_wire_proc wp = {};
    if (!rd(&wp, sizeof wp) || !rd(&s->perf, sizeof s->perf)) { pss_snapshot_destroy(s); return nullptr; }
    s->proc.ExitStatus = wp.ExitStatus; s->proc.BasePriority = (LONG)wp.BasePriority;
    s->proc.ProcessId = wp.ProcessId; s->proc.ParentProcessId = wp.ParentProcessId;
    s->proc.Flags = wp.Flags; s->proc.PriorityClass = wp.PriorityClass;
    s->proc.PageFaultCount = wp.PageFaultCount; s->proc.ExecuteFlags = wp.ExecuteFlags;
    s->proc.PebBaseAddress = (void *)(uintptr_t)wp.PebBaseAddress;
    s->proc.AffinityMask = (ULONG_PTR)wp.AffinityMask;
    s->proc.CreateTime = { wp.CreateTimeLo, wp.CreateTimeHi };
    s->proc.ExitTime = { wp.ExitTimeLo, wp.ExitTimeHi };
    s->proc.KernelTime = { wp.KernelTimeLo, wp.KernelTimeHi };
    s->proc.UserTime = { wp.UserTimeLo, wp.UserTimeHi };
    s->proc.PeakVirtualSize = (ULONG_PTR)wp.PeakVirtualSize; s->proc.VirtualSize = (ULONG_PTR)wp.VirtualSize;
    s->proc.PeakWorkingSetSize = (ULONG_PTR)wp.PeakWorkingSetSize; s->proc.WorkingSetSize = (ULONG_PTR)wp.WorkingSetSize;
    s->proc.QuotaPeakPagedPoolUsage = (ULONG_PTR)wp.QuotaPeakPagedPoolUsage; s->proc.QuotaPagedPoolUsage = (ULONG_PTR)wp.QuotaPagedPoolUsage;
    s->proc.QuotaPeakNonPagedPoolUsage = (ULONG_PTR)wp.QuotaPeakNonPagedPoolUsage; s->proc.QuotaNonPagedPoolUsage = (ULONG_PTR)wp.QuotaNonPagedPoolUsage;
    s->proc.PagefileUsage = (ULONG_PTR)wp.PagefileUsage; s->proc.PeakPagefileUsage = (ULONG_PTR)wp.PeakPagefileUsage;
    s->proc.PrivateUsage = (ULONG_PTR)wp.PrivateUsage;
    memcpy(s->proc.ImageFileName, wp.ImageFileName, sizeof s->proc.ImageFileName);

    auto read_wstr = [&](uint16_t blen, WORD *out_len) -> const WCHAR * {
        *out_len = 0;
        if (!blen || (blen & 1u)) return nullptr;
        WCHAR *p = (WCHAR *)s->arena.alloc((size_t)blen + sizeof(WCHAR), sizeof(WCHAR));
        if (!p || !rd(p, blen)) return nullptr;
        p[blen / sizeof(WCHAR)] = 0;
        *out_len = blen;
        return p;
    };
    if (h.n_threads) {
        if (!tt::try_vec_grow(s->threads, h.n_threads)) { pss_snapshot_destroy(s); return nullptr; }
        for (uint32_t i = 0; i < h.n_threads; i++) {
            pss_wire_thread wt = {};
            if (!rd(&wt, sizeof wt)) { pss_snapshot_destroy(s); return nullptr; }
            PSS_THREAD_ENTRY_ te = {};
            te.ExitStatus = wt.ExitStatus; te.ProcessId = wt.ProcessId; te.ThreadId = wt.ThreadId; te.Flags = wt.Flags;
            te.Priority = wt.Priority; te.BasePriority = wt.BasePriority;
            te.LastSyscallNumber = wt.LastSyscallNumber; te.SuspendCount = wt.SuspendCount;
            te.TebBaseAddress = (void *)(uintptr_t)wt.TebBaseAddress;
            te.AffinityMask = (ULONG_PTR)wt.AffinityMask;
            te.LastSyscallFirstArgument = (void *)(uintptr_t)wt.LastSyscallFirstArgument;
            te.Win32StartAddress = (void *)(uintptr_t)wt.Win32StartAddress;
            te.CreateTime = { wt.CreateTimeLo, wt.CreateTimeHi };
            te.ExitTime = { wt.ExitTimeLo, wt.ExitTimeHi };
            te.KernelTime = { wt.KernelTimeLo, wt.KernelTimeHi };
            te.UserTime = { wt.UserTimeLo, wt.UserTimeHi };
            te.CaptureTime = { wt.CaptureTimeLo, wt.CaptureTimeHi };
            if (wt.ctx_len) {
                if (wt.ctx_len > 4096u) { pss_snapshot_destroy(s); return nullptr; }
                std::unique_ptr<uint8_t[]> raw_ctx(new (std::nothrow) uint8_t[wt.ctx_len]);
                if (!raw_ctx || !rd(raw_ctx.get(), wt.ctx_len)) { pss_snapshot_destroy(s); return nullptr; }
                CONTEXT *cp = (CONTEXT *)s->arena.alloc(sizeof(CONTEXT), alignof(CONTEXT));
                if (!cp) { pss_snapshot_destroy(s); return nullptr; }
                pss_convert_ctx(wt.ctx_machine, raw_ctx.get(), wt.ctx_len, cp);
                te.ContextRecord = cp;
                te.SizeOfContextRecord = (WORD)sizeof(CONTEXT);
            }
            s->threads.push_back(te);
        }
    }
    if (h.n_handles) {
        if (!tt::try_vec_grow(s->handles, h.n_handles)) { pss_snapshot_destroy(s); return nullptr; }
        for (uint32_t i = 0; i < h.n_handles; i++) {
            pss_wire_handle wh = {};
            if (!rd(&wh, sizeof wh)) { pss_snapshot_destroy(s); return nullptr; }
            PSS_HANDLE_ENTRY_ he = {};
            he.Handle = (HANDLE)(uintptr_t)wh.Handle;
            he.Flags = wh.Flags; he.ObjectType = wh.ObjectType;
            he.CaptureTime = { wh.CaptureTimeLo, wh.CaptureTimeHi };
            he.Attributes = wh.Attributes; he.GrantedAccess = wh.GrantedAccess;
            he.HandleCount = wh.HandleCount; he.PointerCount = wh.PointerCount;
            he.PagedPoolCharge = wh.PagedPoolCharge; he.NonPagedPoolCharge = wh.NonPagedPoolCharge;
            he.CreationTime = { wh.CreationTimeLo, wh.CreationTimeHi };
            switch (he.ObjectType) {
            case 1:
                he.TypeSpecificInformation.Process.ExitStatus = wh.u_d[0];
                he.TypeSpecificInformation.Process.PebBaseAddress = (void *)(uintptr_t)wh.u_p0;
                he.TypeSpecificInformation.Process.AffinityMask = (ULONG_PTR)wh.u_p1;
                he.TypeSpecificInformation.Process.BasePriority = (LONG)wh.u_d[1];
                he.TypeSpecificInformation.Process.ProcessId = wh.u_d[2];
                he.TypeSpecificInformation.Process.ParentProcessId = wh.u_d[3];
                he.TypeSpecificInformation.Process.Flags = wh.u_d[4];
                break;
            case 2:
                he.TypeSpecificInformation.Thread.ExitStatus = wh.u_d[0];
                he.TypeSpecificInformation.Thread.TebBaseAddress = (void *)(uintptr_t)wh.u_p0;
                he.TypeSpecificInformation.Thread.ProcessId = wh.u_d[1];
                he.TypeSpecificInformation.Thread.ThreadId = wh.u_d[2];
                he.TypeSpecificInformation.Thread.AffinityMask = (ULONG_PTR)wh.u_p1;
                he.TypeSpecificInformation.Thread.Priority = (int)wh.u_d[3];
                he.TypeSpecificInformation.Thread.BasePriority = (int)wh.u_d[4];
                he.TypeSpecificInformation.Thread.Win32StartAddress = (void *)(uintptr_t)wh.u_p2;
                break;
            case 3:
                he.TypeSpecificInformation.Mutant.CurrentCount = (LONG)wh.u_d[0];
                he.TypeSpecificInformation.Mutant.Abandoned = (BOOL)wh.u_d[1];
                he.TypeSpecificInformation.Mutant.OwnerProcessId = wh.u_d[2];
                he.TypeSpecificInformation.Mutant.OwnerThreadId = wh.u_d[3];
                break;
            case 4:
                he.TypeSpecificInformation.Event.ManualReset = (BOOL)wh.u_d[0];
                he.TypeSpecificInformation.Event.Signaled = (BOOL)wh.u_d[1];
                break;
            case 5:
                he.TypeSpecificInformation.Section.BaseAddress = (void *)(uintptr_t)wh.u_p0;
                he.TypeSpecificInformation.Section.AllocationAttributes = wh.u_d[0];
                he.TypeSpecificInformation.Section.MaximumSize = wh.u_i64;
                break;
            case 6:
                he.TypeSpecificInformation.Semaphore.CurrentCount = (LONG)wh.u_d[0];
                he.TypeSpecificInformation.Semaphore.MaximumCount = (LONG)wh.u_d[1];
                break;
            default: break;
            }
            if (wh.TypeNameLength) { he.TypeName = read_wstr(wh.TypeNameLength, &he.TypeNameLength); if (!he.TypeName) { pss_snapshot_destroy(s); return nullptr; } }
            if (wh.ObjectNameLength) { he.ObjectName = read_wstr(wh.ObjectNameLength, &he.ObjectNameLength); if (!he.ObjectName) { pss_snapshot_destroy(s); return nullptr; } }
            s->handles.push_back(he);
        }
    }
    if (h.n_va) {
        if (!tt::try_vec_grow(s->va_regions, h.n_va)) { pss_snapshot_destroy(s); return nullptr; }
        for (uint32_t i = 0; i < h.n_va; i++) {
            pss_wire_va wv = {};
            if (!rd(&wv, sizeof wv)) { pss_snapshot_destroy(s); return nullptr; }
            PSS_VA_SPACE_ENTRY_ ve = {};
            ve.BaseAddress = (void *)(uintptr_t)wv.BaseAddress;
            ve.AllocationBase = (void *)(uintptr_t)wv.AllocationBase;
            ve.RegionSize = (ULONG_PTR)wv.RegionSize;
            ve.ImageBase = (void *)(uintptr_t)wv.ImageBase;
            ve.AllocationProtect = wv.AllocationProtect; ve.State = wv.State;
            ve.Protect = wv.Protect; ve.Type = wv.Type;
            ve.TimeDateStamp = wv.TimeDateStamp; ve.SizeOfImage = wv.SizeOfImage;
            ve.CheckSum = wv.CheckSum;
            if (wv.MappedFileNameLength) { ve.MappedFileName = read_wstr(wv.MappedFileNameLength, &ve.MappedFileNameLength); if (!ve.MappedFileName) { pss_snapshot_destroy(s); return nullptr; } }
            s->va_regions.push_back(ve);
        }
    }
    if (pending_vc) {
        s->va_clone = pending_vc;
        if (pending_vc != (HANDLE)(LONG_PTR)-1) s->va_clone_obj = tt::handle(pending_vc, TT_OBJ_PROCESS);
        if (override_vc && vc_used) *vc_used = true;
    }
    return s;
}

static int pss_clone_wire_memfd_with_vc(int src_fd, uint32_t new_vc_h, uint32_t new_vc_owner)
{
    struct stat st = {};
    if (fstat(src_fd, &st) != 0 || st.st_size < (off_t)sizeof(pss_wire_hdr)) return -1;
    pss_wire_hdr h = {};
    if (!tt_pread_all(src_fd, &h, sizeof h, 0) || memcmp(h.magic, PSS_WIRE_MAGIC, 8) != 0) return -1;
    uint64_t seq = __atomic_add_fetch(&pss_wire_seq, 1, __ATOMIC_RELAXED);
    h.snap_id = (((uint64_t)tt_self_pid() << 32) ^ (tt_monotonic_100ns() << 16) ^ seq) | 1ULL;
    h.va_clone_h = new_vc_h;
    h.va_clone_owner = new_vc_h ? new_vc_owner : 0u;
    if (!new_vc_h) h.flags &= ~PSS_CAPTURE_VA_CLONE_;
    int nfd = memfd_create("titania-pss", MFD_CLOEXEC);
    if (nfd < 0) return -1;
    if (!tt_write_all_fd(nfd, &h, sizeof h)) { close(nfd); return -1; }
    off_t off = (off_t)sizeof h;
    uint8_t buf[2048];
    while (off < st.st_size) {
        size_t chunk = (size_t)std::min<off_t>((off_t)sizeof buf, st.st_size - off);
        if (!tt_pread_all(src_fd, buf, chunk, off) || !tt_write_all_fd(nfd, buf, chunk)) { close(nfd); return -1; }
        off += (off_t)chunk;
    }
    return nfd;
}

static pss_snapshot *pss_snap(HANDLE h, tt::Ref &r, std::shared_ptr<pss_snapshot> &hold, uint64_t *out_snap_id = nullptr)
{
    if (out_snap_id) *out_snap_id = 0;
    r = tt::handle(h, TT_OBJ_CUSTOM);
    if (r && r->u.custom.kind == PSS_SNAP_KIND) return (pss_snapshot *)r->u.custom.data;
    r = tt::handle(h, TT_OBJ_FILE);
    uint64_t snap_id = 0;
    if (!pss_is_wire_obj(r.get(), &snap_id)) return nullptr;
    if (out_snap_id) *out_snap_id = snap_id;
    pss_imp_key key = { (uintptr_t)r.get(), snap_id };
    {
        tt::SysvScopedLock lk(pss_imp_lock);
        if (pss_imp_map) {
            auto it = pss_imp_map->find(key);
            if (it != pss_imp_map->end()) { hold = it->second; return hold.get(); }
        }
    }
    pss_snapshot *s = pss_deserialize_from_fd(r->u.file.fd);
    if (!s) return nullptr;
    auto sp = tt::try_wrap_shared<pss_snapshot>(s, pss_snapshot_destroy);
    if (!sp) return nullptr;
    tt::SysvScopedLock lk(pss_imp_lock);
    if (!pss_imp_map) pss_imp_map = new (std::nothrow) std::unordered_map<pss_imp_key, std::shared_ptr<pss_snapshot>, pss_imp_hash>;
    if (pss_imp_map) {
        auto existing = pss_imp_map->find(key);
        if (existing != pss_imp_map->end()) {
            /* Another thread published the winner first; clear va_clone so dropping sp does not close the winner's live handle. */
            s->va_clone = NULL;
            s->va_clone_obj = tt::Ref();
            hold = existing->second;
            return hold.get();
        }
        if (tt::try_hash_insert_probe(*pss_imp_map)) {
            auto [it, ins] = pss_imp_map->emplace(key, sp);
            if (!ins) { s->va_clone = NULL; s->va_clone_obj = tt::Ref(); }
            hold = it->second;
        } else {
            hold = sp;
        }
    } else {
        hold = sp;
    }
    return hold.get();
}

DWORD pss_validate_dup_proc(HANDLE hp, DWORD *out_pid, bool *out_self)
{
    if (hp == (HANDLE)(LONG_PTR)-1) { *out_pid = tt_self_pid(); *out_self = true; return ERROR_SUCCESS; }
    DWORD rights = 0;
    tt::Ref pr = tt_ref_rights(hp, TT_OBJ_PROCESS, &rights);
    if (!pr) return ERROR_INVALID_HANDLE;
    bool self = tt_process_is_self(pr.get());
    DWORD need = self ? (0x0040u | 0x0400u | 0x1000u) : 0x0040u /* PROCESS_DUP_HANDLE */;
    if (!tt_rights_any(rights, need) || (!self && pr->u.process.host)) return ERROR_ACCESS_DENIED;
    *out_pid = (DWORD)pr->u.process.pid;
    *out_self = self;
    return ERROR_SUCCESS;
}
static FILETIME_ pss_now_ft(void)
{
    uint64_t ft = tt_now_ft100();
    return { (DWORD)ft, (DWORD)(ft >> 32) };
}
static inline uint64_t pss_tsc(void)
{
    uint32_t lo, hi;
    __asm__ volatile("rdtsc" : "=a"(lo), "=d"(hi));
    return ((uint64_t)hi << 32) | lo;
}
static DWORD pss_validate_proc(HANDLE hp, DWORD *out_pid, bool *out_self, DWORD *out_rights = nullptr, tt::Ref *out_ref = nullptr)
{
    if (out_rights) *out_rights = 0;
    if (hp == (HANDLE)(LONG_PTR)-1) { *out_pid = tt_self_pid(); *out_self = true; return ERROR_SUCCESS; }
    DWORD rights = 0;
    tt::Ref pr = tt_ref_rights(hp, TT_OBJ_PROCESS, &rights);
    if (!pr) return ERROR_INVALID_HANDLE;
    if (!tt_rights_any(rights, 0x1400 /* PROCESS_QUERY_INFORMATION | PROCESS_QUERY_LIMITED_INFORMATION */)) return ERROR_ACCESS_DENIED;
    *out_pid = (DWORD)pr->u.process.pid;
    *out_self = tt_process_is_self(pr.get());
    if (out_rights) *out_rights = rights;
    if (out_ref) *out_ref = std::move(pr);
    return ERROR_SUCCESS;
}
}   /* namespace */

static WINAPI DWORD tt_PssCaptureSnapshot(HANDLE hp, DWORD flags, DWORD ctx_flags, HANDLE *out)
{
    if (!out || !tt_mem_writable(out, sizeof *out)) return ERROR_INVALID_PARAMETER;
    { HANDLE z = NULL; if (!tt_poke_copy(out, &z, sizeof z)) return ERROR_NOACCESS; }
    if (flags & PSS_CAPTURE_RESERVED_MASK_) return ERROR_INVALID_PARAMETER;
    DWORD pid = 0, proc_rights = 0; bool is_self = false; tt::Ref proc_ref;
    if (DWORD err = pss_validate_proc(hp, &pid, &is_self, &proc_rights, &proc_ref)) return err;

    uint64_t t0 = tt_monotonic_100ns(), c0 = pss_tsc();
    FILETIME_ now = pss_now_ft();
    pss_snapshot *s = new (std::nothrow) pss_snapshot();
    if (!s) return ERROR_NOT_ENOUGH_MEMORY;
    s->flags = flags;
    s->pid = pid;

    /* Process information (always captured) */
    s->proc.ExitStatus = 259; /* STILL_ACTIVE */
    s->proc.PebBaseAddress = is_self ? tt_peb : nullptr;
    s->proc.AffinityMask = 1;
    {
        ULONG_PTR pa = 0, sa = 0;
        typedef BOOL (WINAPI *gpa_t)(HANDLE, ULONG_PTR *, ULONG_PTR *);
        K32(gpa, gpa_t, "GetProcessAffinityMask");
        if (gpa && gpa(hp, &pa, &sa)) s->proc.AffinityMask = pa;
    }
    extern LONG tt_proc_page_base_priority(const tt_proc_page *p, DWORD *out_class);
    extern LONG tt_thread_get_nt_priority(tt_thread *t);
    s->proc.BasePriority = 8;
    s->proc.PriorityClass = 0x20; /* NORMAL_PRIORITY_CLASS */
    if (is_self) {
        s->proc.BasePriority = tt_proc_page_base_priority(tt_proc_page_self(), &s->proc.PriorityClass);
    }
    s->proc.ProcessId = tt_win_id(pid);
    s->proc.ParentProcessId = is_self ? tt_win_id(tt_parent_pid()) : 0;
    if (!is_self) {
        tt::Ref pr = tt::handle(hp, TT_OBJ_PROCESS);
        if (pr) {
            tt_spawn_sync_obj(pr.get());
            s->proc.ParentProcessId = tt_win_id(pr->u.process.ppid);
            if (__atomic_load_n(&pr->u.process.exited, __ATOMIC_ACQUIRE)) s->proc.ExitStatus = pr->u.process.status;
            else if (tt_proc_page *pg = tt_proc_page_of(pr.get(), (int)pid))
                s->proc.BasePriority = tt_proc_page_base_priority(pg, &s->proc.PriorityClass);
        }
    }
    {
        typedef BOOL (WINAPI *gpt_t)(HANDLE, FILETIME_ *, FILETIME_ *, FILETIME_ *, FILETIME_ *);
        K32(gpt, gpt_t, "GetProcessTimes");
        if (gpt) gpt(hp, &s->proc.CreateTime, &s->proc.ExitTime, &s->proc.KernelTime, &s->proc.UserTime);
    }
    if (is_self) {
        struct { DWORD cb, PageFaultCount; SIZE_T PeakWS, WS, QPP, QP, QPNP, QNP, PF, PeakPF, Priv; } pm = {};
        typedef BOOL (WINAPI *gpmi_t)(HANDLE, void *, DWORD);
        K32(gpmi, gpmi_t, "K32GetProcessMemoryInfo");
        if (gpmi && gpmi(hp, &pm, sizeof pm)) {
            s->proc.PageFaultCount = pm.PageFaultCount;
            s->proc.PeakWorkingSetSize = pm.PeakWS;
            s->proc.WorkingSetSize = pm.WS;
            s->proc.PagefileUsage = pm.PF;
            s->proc.PeakPagefileUsage = pm.PeakPF;
            s->proc.PrivateUsage = pm.Priv;
            s->proc.VirtualSize = pm.Priv + pm.WS;
            s->proc.PeakVirtualSize = pm.PeakPF > s->proc.VirtualSize ? pm.PeakPF : s->proc.VirtualSize;
        }
        if (tt_main_module && tt_main_module->win_path) {
            const WCHAR *bn = tt_main_module->win_path;
            for (const WCHAR *p = bn; *p; p++) if (*p == '\\' || *p == '/') bn = p + 1;
            size_t n = tt_wcslen(bn); if (n >= 260) n = 259;
            if (n) memcpy(s->proc.ImageFileName, bn, n * 2);
            s->proc.ImageFileName[n] = 0;
        }
    } else {
        extern WCHAR *tt_image_of_handle(HANDLE process, bool native, DWORD *err);
        WCHAR *img = tt_image_of_handle(hp, false, nullptr);
        if (img) {
            const WCHAR *bn = img;
            for (const WCHAR *p = bn; *p; p++) if (*p == '\\' || *p == '/') bn = p + 1;
            size_t n = tt_wcslen(bn); if (n >= 260) n = 259;
            if (n) memcpy(s->proc.ImageFileName, bn, n * 2);
            s->proc.ImageFileName[n] = 0;
            free(img);
        }
    }

    /* VA clone handle */
    if (flags & PSS_CAPTURE_VA_CLONE_) {
        uint64_t vt0 = tt_monotonic_100ns(), vc0 = pss_tsc();
        if (hp != (HANDLE)(LONG_PTR)-1) {
            extern bool tt_spawn_obj_ended(tt_object *o);
            if (!tt_rights_all(proc_rights, 0x0010 | 0x0040 /* PROCESS_VM_READ | PROCESS_DUP_HANDLE */) ||
                (!is_self && tt_spawn_obj_ended(proc_ref.get()))) {
                pss_snapshot_destroy(s);
                return ERROR_ACCESS_DENIED;
            }
        }
        DWORD req_access = hp == (HANDLE)(LONG_PTR)-1 ? 0x1F0FFFu /* PROCESS_ALL_ACCESS */ : (proc_rights & 0x1F0FFFu);
        if (!req_access) req_access = 0x0410u; /* PROCESS_QUERY_INFORMATION | PROCESS_VM_READ */
        HANDLE me_h = (HANDLE)(LONG_PTR)-1;
        if (!tt_duplicate_handle_internal(me_h, hp, me_h, &s->va_clone, req_access, FALSE, 0) || !s->va_clone) {
            DWORD err = tt_get_last_error();
            pss_snapshot_destroy(s);
            return err ? err : ERROR_ACCESS_DENIED;
        }
        s->va_clone_obj = tt::handle(s->va_clone, TT_OBJ_PROCESS);
        s->perf.VaCloneCycleCount = pss_tsc() - vc0;
        s->perf.VaCloneWallClockPeriod = (tt_monotonic_100ns() - vt0) / 10;
    }

    /* Threads */
    if (flags & PSS_CAPTURE_THREADS_) {
        uint64_t tt0 = tt_monotonic_100ns(), tc0 = pss_tsc();
        if (is_self) {
            struct th_snap { DWORD tid; void *teb, *start; ULONG_PTR aff; int base_prio; WORD susp; };
            std::vector<th_snap> list;
            {
                tt::SysvScopedRdLock rlk(tt_threads_lock);
                for (tt_thread *t = tt_threads; t; t = t->next) {
                    if (__atomic_load_n(&t->finished, __ATOMIC_ACQUIRE)) continue;
                    extern bool tt_is_main_thread(const tt_thread *t);
                    extern bool tt_spawn_main_is_suspended(void);
                    int sc = __atomic_load_n(&t->user_susp, __ATOMIC_ACQUIRE);
                    bool init_susp = __atomic_load_n(&t->suspended, __ATOMIC_RELAXED) || (tt_is_main_thread(t) && tt_spawn_main_is_suspended());
                    WORD total_susp = (WORD)((init_susp ? 1 : 0) + (sc > 0 ? sc : 0));
                    void *sa = __atomic_load_n(&t->win32_start, __ATOMIC_ACQUIRE);
                    if (!tt::try_vec_grow(list, list.size() + 1)) {
                        rlk.unlock();
                        pss_snapshot_destroy(s);
                        return ERROR_NOT_ENOUGH_MEMORY;
                    }
                    list.push_back({ tt_thread_id(t), t->teb, sa ? sa : (void *)t->start, t->affinity ? t->affinity : s->proc.AffinityMask, (int)tt_thread_get_nt_priority(t), total_susp });
                }
            }
            std::reverse(list.begin(), list.end());   /* tt_threads is LIFO: creation order, as PssWalkSnapshot's */

            DWORD my_tid = tt_thread_has_teb() ? tt_thread_id(tt_current()) : 0;
            typedef HANDLE (WINAPI *ot_t)(DWORD, BOOL, DWORD);
            K32(ot, ot_t, "OpenThread");
            for (const auto &ti : list) {
                PSS_THREAD_ENTRY_ e = {};
                e.ExitStatus = 259;
                e.TebBaseAddress = ti.teb;
                e.ProcessId = tt_win_id(pid);
                e.ThreadId = tt_win_id(ti.tid);
                e.AffinityMask = ti.aff;
                e.Priority = e.BasePriority = ti.base_prio;
                e.Win32StartAddress = ti.start;
                e.CaptureTime = now;
                e.SuspendCount = ti.susp;
                if (flags & PSS_CAPTURE_THREAD_CTX_) {
                    alignas(16) CONTEXT c;
                    memset(&c, 0, sizeof c);
                    c.ContextFlags = ctx_flags ? ctx_flags : (TT_64 ? 0x0010001Fu : 0x0001001Fu);
                    bool ctx_ok = false;
                    if (ti.tid == my_tid) {
                        tt_capture_context_self(&c);
                        ctx_ok = true;
                    } else if (ot) {
                        HANDLE ht = ot(0x0008 /* THREAD_GET_CONTEXT */, FALSE, tt_win_id(ti.tid));
                        if (ht) {
                            tt::Ref ht_obj = tt::handle(ht, TT_OBJ_THREAD);
                            ctx_ok = tt_nt_get_context_thread_internal(ht, &c) == 0;
                            if (ht_obj) tt_handle_close_if(ht, ht_obj.get());
                        }
                    }
                    if (ctx_ok) {
                        if (CONTEXT *gc = s->arena.copy_context(c)) {
                            e.SizeOfContextRecord = (WORD)sizeof(CONTEXT);
                            e.ContextRecord = gc;
                            s->has_thread_ctx = true;
                        }
                    }
                }
                s->threads.push_back(e);
            }
        } else {
            for (const tt_procinfo &p : tt_visible_processes()) {
                if (p.pid != pid) continue;
                DWORD handles;
                for (DWORD tid : tt_process_threads(p, &handles)) {
                    PSS_THREAD_ENTRY_ e = {};
                    e.ExitStatus = 259;
                    e.ProcessId = tt_win_id(pid);
                    e.ThreadId = tt_win_id(tid);
                    e.AffinityMask = s->proc.AffinityMask;
                    e.Priority = e.BasePriority = (int)s->proc.BasePriority;
                    e.CaptureTime = now;
                    s->threads.push_back(e);
                }
            }
        }
        s->perf.ThreadsCycleCount = pss_tsc() - tc0;
        s->perf.ThreadsWallClockPeriod = (tt_monotonic_100ns() - tt0) / 10;
    }

    /* Handles */
    if (flags & PSS_CAPTURE_HANDLES_) {
        uint64_t ht0 = tt_monotonic_100ns(), hc0 = pss_tsc();
        if (is_self) {
            extern int tt_handle_enum(HANDLE *out, int max, bool inheritable_only);
            int est = tt_handle_enum(NULL, 0, false);
            size_t cap = (size_t)(est > 0 ? est : 0) + 64;
            size_t rbytes = 0;
            if (!tt::checked_mul(cap, sizeof(HANDLE), &rbytes)) { pss_snapshot_destroy(s); return ERROR_NOT_ENOUGH_MEMORY; }
            std::unique_ptr<HANDLE, decltype(&free)> raw((HANDLE *)malloc(rbytes), free);
            if (!raw) { pss_snapshot_destroy(s); return ERROR_NOT_ENOUGH_MEMORY; }
            int n = tt_handle_enum(raw.get(), (int)std::min<size_t>(cap, (size_t)INT_MAX), false);
            for (int tries = 0; tries < 8 && n >= (int)cap && cap < (size_t)INT_MAX; tries++) {
                size_t next_cap = cap <= (size_t)INT_MAX / 2 ? cap * 2 : (size_t)INT_MAX;
                if (!tt::checked_mul(next_cap, sizeof(HANDLE), &rbytes)) break;
                HANDLE *grown = (HANDLE *)malloc(rbytes);
                if (!grown) break;
                raw.reset(grown);
                cap = next_cap;
                n = tt_handle_enum(raw.get(), (int)cap, false);
            }
            for (int i = 0; i < n; i++) {
                HANDLE h = raw.get()[i];
                DWORD granted; tt::Ref o = tt_ref_rights(h, 0, &granted);
                if (!o) continue;
                PSS_HANDLE_ENTRY_ e = {};
                e.Handle = h;
                e.Flags = 0x01 /* PSS_HANDLE_HAVE_TYPE */;
                if (flags & PSS_CAPTURE_HANDLE_BASIC_) e.Flags |= 0x04;
                e.CaptureTime = now;
                e.Attributes = tt_handle_flags(h);
                e.GrantedAccess = granted & ~0x00800000u;
                if (o->type == TT_OBJ_KEY) e.GrantedAccess &= ~0x08000000u;
                e.HandleCount = (DWORD)(o->handles > 0 ? o->handles : 1);
                e.PointerCount = (DWORD)(o->refs > 0 ? o->refs : 1);
                const char16_t *tname = u"Unknown";
                switch (o->type) {
                case TT_OBJ_PROCESS:   e.ObjectType = 1; tname = u"Process"; break;
                case TT_OBJ_THREAD:    e.ObjectType = 2; tname = u"Thread"; break;
                case TT_OBJ_MUTEX:     e.ObjectType = 3; tname = u"Mutant"; break;
                case TT_OBJ_EVENT:     e.ObjectType = 4; tname = u"Event"; break;
                case TT_OBJ_MAPPING:   e.ObjectType = 5; tname = u"Section"; break;
                case TT_OBJ_SEMAPHORE: e.ObjectType = 6; tname = u"Semaphore"; break;
                case TT_OBJ_FILE:      e.ObjectType = 0; tname = u"File"; break;
                case TT_OBJ_KEY:       e.ObjectType = 0; tname = u"Key"; break;
                case TT_OBJ_TIMER:     e.ObjectType = 0; tname = u"Timer"; break;
                case TT_OBJ_IOCP:      e.ObjectType = 0; tname = u"IoCompletion"; break;
                default:               e.ObjectType = 0; tname = u"Unknown"; break;
                }
                e.TypeName = s->arena.copy_wstr((const WCHAR *)tname, &e.TypeNameLength);
                if ((flags & PSS_CAPTURE_HANDLE_NAME_) && o->name && o->name[0]) {
                    WCHAR *wn = tt_u2w(o->name, -1);
                    if (wn) {
                        e.ObjectName = s->arena.copy_wstr(wn, &e.ObjectNameLength);
                        free(wn);
                        if (e.ObjectName) e.Flags |= 0x02 /* PSS_HANDLE_HAVE_NAME */;
                    }
                }
                if (flags & PSS_CAPTURE_HANDLE_TYPE_) {
                    switch (o->type) {
                    case TT_OBJ_PROCESS:
                        tt_spawn_sync_obj(o.get());
                        tt_obj_lock(o.get());
                        e.Flags |= 0x08;
                        e.TypeSpecificInformation.Process.ExitStatus = o->u.process.exited ? o->u.process.status : 259;
                        e.TypeSpecificInformation.Process.ProcessId = tt_win_id(o->u.process.pid);
                        e.TypeSpecificInformation.Process.ParentProcessId = tt_win_id(o->u.process.ppid);
                        {
                            bool ex = o->u.process.exited != 0;
                            pid_t opid = o->u.process.pid;
                            tt_obj_unlock(o.get());
                            tt_proc_page *pg = !ex && opid > 0 ? tt_proc_page_of(o.get(), (int)opid) : nullptr;
                            e.TypeSpecificInformation.Process.BasePriority = pg ? tt_proc_page_base_priority(pg, nullptr) : 8;
                        }
                        break;
                    case TT_OBJ_THREAD:
                        e.Flags |= 0x08;
                        if (tt_thread *lt = o->u.thread.t) {
                            bool fin = __atomic_load_n(&lt->finished, __ATOMIC_ACQUIRE) != 0;
                            e.TypeSpecificInformation.Thread.ExitStatus = fin ? lt->exit_code : 259;
                            e.TypeSpecificInformation.Thread.TebBaseAddress = fin ? nullptr : lt->teb;
                            e.TypeSpecificInformation.Thread.ProcessId = tt_win_id(pid);
                            e.TypeSpecificInformation.Thread.ThreadId = tt_win_id(tt_thread_id(lt));
                            e.TypeSpecificInformation.Thread.AffinityMask = lt->affinity ? lt->affinity : s->proc.AffinityMask;
                            e.TypeSpecificInformation.Thread.Priority = e.TypeSpecificInformation.Thread.BasePriority = (int)tt_thread_get_nt_priority(lt);
                            void *sa = __atomic_load_n(&lt->win32_start, __ATOMIC_ACQUIRE);
                            e.TypeSpecificInformation.Thread.Win32StartAddress = sa ? sa : (void *)lt->start;
                        } else {
                            DWORD ec = 259;
                            bool ended = tt_rthread_ended(o.get(), &ec);
                            e.TypeSpecificInformation.Thread.ExitStatus = ended ? ec : 259;
                            e.TypeSpecificInformation.Thread.TebBaseAddress = ended ? nullptr : tt_rthread_teb(o.get());
                            e.TypeSpecificInformation.Thread.ProcessId = o->u.thread.proc ? tt_win_id(o->u.thread.proc->u.process.pid) : 0;
                            e.TypeSpecificInformation.Thread.ThreadId = tt_win_id(tt_rthread_tid(o.get()));
                            tt_object *rp = o->u.thread.proc;
                            tt_proc_page *pg = !ended && rp && rp->u.process.pid > 0 ? tt_proc_page_of(rp, (int)rp->u.process.pid) : nullptr;
                            e.TypeSpecificInformation.Thread.Priority = e.TypeSpecificInformation.Thread.BasePriority = pg ? (int)tt_proc_page_base_priority(pg, nullptr) : 8;
                        }
                        break;
                    case TT_OBJ_MUTEX: {
                        tt_obj_lock(o.get()); tt_shobj_lock(o.get());
                        const tt_mutex_state *ms = tt_mxs(o.get());
                        e.Flags |= 0x08;
                        e.TypeSpecificInformation.Mutant.CurrentCount = ms->owner ? 1 - (LONG)ms->recursion : 1;
                        e.TypeSpecificInformation.Mutant.Abandoned = ms->abandoned ? TRUE : FALSE;
                        e.TypeSpecificInformation.Mutant.OwnerProcessId = ms->owner ? tt_win_id(pid) : 0;
                        e.TypeSpecificInformation.Mutant.OwnerThreadId = tt_win_id(ms->owner);
                        tt_shobj_unlock(o.get()); tt_obj_unlock(o.get());
                        break;
                    }
                    case TT_OBJ_EVENT: {
                        tt_obj_lock(o.get()); tt_shobj_lock(o.get());
                        const tt_event_state *es = tt_evs(o.get());
                        e.Flags |= 0x08;
                        e.TypeSpecificInformation.Event.ManualReset = es->manual ? TRUE : FALSE;
                        e.TypeSpecificInformation.Event.Signaled = es->signaled ? TRUE : FALSE;
                        tt_shobj_unlock(o.get()); tt_obj_unlock(o.get());
                        break;
                    }
                    case TT_OBJ_MAPPING:
                        e.Flags |= 0x08;
                        e.TypeSpecificInformation.Section.AllocationAttributes = o->u.mapping.prot;
                        e.TypeSpecificInformation.Section.MaximumSize = (int64_t)o->u.mapping.size;
                        break;
                    case TT_OBJ_SEMAPHORE: {
                        tt_obj_lock(o.get()); tt_shobj_lock(o.get());
                        const tt_sem_state *ss = tt_sms(o.get());
                        e.Flags |= 0x08;
                        e.TypeSpecificInformation.Semaphore.CurrentCount = ss->count;
                        e.TypeSpecificInformation.Semaphore.MaximumCount = ss->max;
                        tt_shobj_unlock(o.get()); tt_obj_unlock(o.get());
                        break;
                    }
                    }
                }
                s->handles.push_back(e);
            }
        }
        s->perf.HandlesCycleCount = pss_tsc() - hc0;
        s->perf.HandlesWallClockPeriod = (tt_monotonic_100ns() - ht0) / 10;
    }

    /* VA space */
    if (flags & PSS_CAPTURE_VA_SPACE_) {
        uint64_t vt0 = tt_monotonic_100ns(), vc0 = pss_tsc();
        uintptr_t addr = 0;
        const uintptr_t limit = TT_64 ? (uintptr_t)0x00007FFFFFFF0000ull : (uintptr_t)0xFFFF0000u;
        while (addr < limit) {
            PSS_MBI_ m = {};
            SIZE_T mret = 0;
            if (tt_nt_query_virtual_memory_internal(hp, (void *)addr, 0 /* MemoryBasicInformation */, &m, sizeof m, &mret) != 0 ||
                mret != sizeof m || !m.RegionSize) break;
            if (m.State != 0x10000 /* MEM_FREE */) {
                PSS_VA_SPACE_ENTRY_ e = {};
                e.BaseAddress = m.BaseAddress;
                e.AllocationBase = m.AllocationBase;
                e.AllocationProtect = m.AllocationProtect;
                e.RegionSize = m.RegionSize;
                e.State = m.State;
                e.Protect = m.Protect;
                e.Type = m.Type;
                if ((flags & PSS_CAPTURE_VA_SPACE_SEC_) && is_self && m.Type == 0x1000000 /* MEM_IMAGE */) {
                    std::u16string mpath;
                    tt::with_module_by_addr(m.BaseAddress, [&](tt_module *mod) {
                        if (!mod) return;
                        e.ImageBase = mod->base;
                        e.SizeOfImage = (DWORD)mod->size;
                        if (mod->win_path) mpath.assign((const char16_t *)mod->win_path);
                    });
                    if (!mpath.empty())
                        e.MappedFileName = s->arena.copy_wstr((const WCHAR *)mpath.c_str(), &e.MappedFileNameLength);
                }
                s->va_regions.push_back(e);
            }
            uintptr_t next = (uintptr_t)m.BaseAddress + m.RegionSize;
            if (next <= addr) break;
            addr = next;
        }
        s->perf.VaSpaceCycleCount = pss_tsc() - vc0;
        s->perf.VaSpaceWallClockPeriod = (tt_monotonic_100ns() - vt0) / 10;
    }

    s->perf.TotalCycleCount = pss_tsc() - c0;
    s->perf.TotalWallClockPeriod = (tt_monotonic_100ns() - t0) / 10;

    tt_object *o = tt_object_new(TT_OBJ_CUSTOM);
    if (!o) { pss_snapshot_destroy(s); return ERROR_NOT_ENOUGH_MEMORY; }
    o->u.custom.kind = PSS_SNAP_KIND;
    o->u.custom.data = s;
    o->u.custom.destroy = pss_snapshot_destroy;
    __atomic_add_fetch(&o->refs, 1, __ATOMIC_ACQ_REL);
    tt::Ref hold(o);
    HANDLE h = tt_handle_alloc(o);
    if (!h) { tt_object_release(o); return ERROR_NOT_ENOUGH_MEMORY; }
    if (!tt_poke_copy(out, &h, sizeof h)) {
        tt_handle_close_if(h, hold.get());
        return ERROR_NOACCESS;
    }
    return ERROR_SUCCESS;
}

static WINAPI DWORD tt_PssQuerySnapshot(HANDLE hsnap, DWORD info_class, void *buf, DWORD len)
{
    tt::Ref r;
    std::shared_ptr<pss_snapshot> hold;
    pss_snapshot *s = pss_snap(hsnap, r, hold);
    if (!s) return ERROR_INVALID_HANDLE;
    if (!buf) return ERROR_INVALID_PARAMETER;
    auto copy_out = [&](const void *src, DWORD need) -> DWORD {
        if (len != need) return ERROR_BAD_LENGTH;
        if (!tt_mem_writable(buf, need)) return ERROR_INVALID_PARAMETER;
        memcpy(buf, src, need);
        return ERROR_SUCCESS;
    };
    switch (info_class) {
    case 0: /* PSS_QUERY_PROCESS_INFORMATION */
        return copy_out(&s->proc, sizeof s->proc);
    case 1: /* PSS_QUERY_VA_CLONE_INFORMATION */
        if (len != sizeof(PSS_VA_CLONE_INFORMATION_)) return ERROR_BAD_LENGTH;
        if (!(s->flags & PSS_CAPTURE_VA_CLONE_)) return ERROR_NOT_FOUND_;
        { PSS_VA_CLONE_INFORMATION_ v = { s->va_clone }; return copy_out(&v, sizeof v); }
    case 2: /* PSS_QUERY_AUXILIARY_PAGES_INFORMATION */
        if (len != sizeof(PSS_AUXILIARY_PAGES_INFORMATION_)) return ERROR_BAD_LENGTH;
        if (!(s->flags & 0x00000002u /* PSS_CAPTURE_AUXILIARY_PAGES (reserved on Win11) */)) return ERROR_NOT_FOUND_;
        { PSS_AUXILIARY_PAGES_INFORMATION_ v = { 0 }; return copy_out(&v, sizeof v); }
    case 3: /* PSS_QUERY_VA_SPACE_INFORMATION */
        if (len != sizeof(PSS_VA_SPACE_INFORMATION_)) return ERROR_BAD_LENGTH;
        if (!(s->flags & PSS_CAPTURE_VA_SPACE_)) return ERROR_NOT_FOUND_;
        { PSS_VA_SPACE_INFORMATION_ v = { (DWORD)s->va_regions.size() }; return copy_out(&v, sizeof v); }
    case 4: /* PSS_QUERY_HANDLE_INFORMATION */
        if (len != sizeof(PSS_HANDLE_INFORMATION_)) return ERROR_BAD_LENGTH;
        if (!(s->flags & PSS_CAPTURE_HANDLES_)) return ERROR_NOT_FOUND_;
        { PSS_HANDLE_INFORMATION_ v = { (DWORD)s->handles.size() }; return copy_out(&v, sizeof v); }
    case 5: /* PSS_QUERY_THREAD_INFORMATION */
        if (len != sizeof(PSS_THREAD_INFORMATION_)) return ERROR_BAD_LENGTH;
        if (!(s->flags & PSS_CAPTURE_THREADS_)) return ERROR_NOT_FOUND_;
        { PSS_THREAD_INFORMATION_ v = { (DWORD)s->threads.size(), s->has_thread_ctx ? (DWORD)sizeof(CONTEXT) : 0u }; return copy_out(&v, sizeof v); }
    case 6: /* PSS_QUERY_HANDLE_TRACE_INFORMATION */
        if (len != sizeof(PSS_HANDLE_TRACE_INFORMATION_)) return ERROR_BAD_LENGTH;
        if (!(s->flags & PSS_CAPTURE_HANDLE_TRACE_)) return ERROR_NOT_FOUND_;
        { PSS_HANDLE_TRACE_INFORMATION_ v = { NULL, 0 }; return copy_out(&v, sizeof v); }
    case 7: /* PSS_QUERY_PERFORMANCE_COUNTERS */
        if (len != sizeof s->perf) return ERROR_BAD_LENGTH;
        if (!(s->flags & PSS_CREATE_MEASURE_PERF_)) return ERROR_NOT_FOUND_;
        return copy_out(&s->perf, sizeof s->perf);
    default:
        return ERROR_INVALID_PARAMETER;
    }
}

static WINAPI DWORD tt_PssWalkSnapshot(HANDLE hsnap, DWORD info_class, pss_marker *m, void *buf, DWORD len)
{
    tt::Ref r;
    std::shared_ptr<pss_snapshot> hold;
    pss_snapshot *s = pss_snap(hsnap, r, hold);
    if (!s) return ERROR_INVALID_HANDLE;
    if (!m || !buf || !tt_mem_writable(m, sizeof(*m))) return ERROR_INVALID_PARAMETER;
    ULONG_PTR pos = 0;
    if (!tt_peek_copy(&pos, &m->pos, sizeof(pos))) return ERROR_INVALID_PARAMETER;
    auto emit = [&](const void *entry, size_t esz) -> DWORD {
        if (!tt_mem_writable(buf, esz) || !tt_poke_copy(buf, entry, esz)) return ERROR_INVALID_PARAMETER;
        ULONG_PTR next = pos + 1;
        return tt_poke_copy(&m->pos, &next, sizeof(next)) ? ERROR_SUCCESS : ERROR_INVALID_PARAMETER;
    };
    switch (info_class) {
    case 0: /* PSS_WALK_AUXILIARY_PAGES */
        if (len < sizeof(PSS_AUXILIARY_PAGE_ENTRY_)) return ERROR_BAD_LENGTH;
        return ERROR_NO_MORE_ITEMS;
    case 1: /* PSS_WALK_VA_SPACE */
        if (!(s->flags & PSS_CAPTURE_VA_SPACE_)) return ERROR_NOT_FOUND_;
        if (len < sizeof(PSS_VA_SPACE_ENTRY_)) return ERROR_BAD_LENGTH;
        if (pos >= s->va_regions.size()) return ERROR_NO_MORE_ITEMS;
        return emit(&s->va_regions[pos], sizeof(PSS_VA_SPACE_ENTRY_));
    case 2: /* PSS_WALK_HANDLES */
        if (!(s->flags & PSS_CAPTURE_HANDLES_)) return ERROR_NOT_FOUND_;
        if (len < sizeof(PSS_HANDLE_ENTRY_)) return ERROR_BAD_LENGTH;
        if (pos >= s->handles.size()) return ERROR_NO_MORE_ITEMS;
        return emit(&s->handles[pos], sizeof(PSS_HANDLE_ENTRY_));
    case 3: /* PSS_WALK_THREADS */
        if (!(s->flags & PSS_CAPTURE_THREADS_)) return ERROR_NOT_FOUND_;
        if (len < sizeof(PSS_THREAD_ENTRY_)) return ERROR_BAD_LENGTH;
        if (pos >= s->threads.size()) return ERROR_NO_MORE_ITEMS;
        return emit(&s->threads[pos], sizeof(PSS_THREAD_ENTRY_));
    default:
        return ERROR_INVALID_PARAMETER;
    }
}

static WINAPI DWORD tt_PssDuplicateSnapshot(HANDLE src_proc, HANDLE hsnap, HANDLE dst_proc, HANDLE *dst_snap, DWORD flags)
{
    if (!dst_snap || !tt_mem_writable(dst_snap, sizeof *dst_snap)) return ERROR_INVALID_PARAMETER;
    { HANDLE z = NULL; if (!tt_poke_copy(dst_snap, &z, sizeof z)) return ERROR_NOACCESS; }
    DWORD spid = 0, dpid = 0; bool sself = false, dself = false;
    if (DWORD err = pss_validate_dup_proc(src_proc, &spid, &sself)) return err;
    if (DWORD err = pss_validate_dup_proc(dst_proc, &dpid, &dself)) return err;
    if (sself && dself) {
        tt::Ref r; std::shared_ptr<pss_snapshot> hold; uint64_t sid = 0;
        if (!pss_snap(hsnap, r, hold, &sid)) return ERROR_INVALID_HANDLE;
        __atomic_add_fetch(&r->refs, 1, __ATOMIC_ACQ_REL);
        HANDLE dup = tt_handle_alloc(r.get());
        if (!dup) { tt_object_release(r.get()); return ERROR_NOT_ENOUGH_MEMORY; }
        if (!tt_poke_copy(dst_snap, &dup, sizeof dup)) {
            tt_handle_close_if(dup, r.get());
            return ERROR_NOACCESS;
        }
        if (flags & 1u) { tt_handle_close_if(hsnap, r.get()); pss_imp_evict_if_last(r.get(), sid); }
        return ERROR_SUCCESS;
    }
    if (sself && !dself) {
        tt::Ref r; std::shared_ptr<pss_snapshot> hold; uint64_t sid = 0;
        pss_snapshot *s = pss_snap(hsnap, r, hold, &sid);
        if (!s) return ERROR_INVALID_HANDLE;
        DWORD err = 0;
        uint32_t rvc = 0;
        if (s->va_clone && s->va_clone != (HANDLE)(LONG_PTR)-1) {
            DWORD vc_err = 0;
            rvc = tt_hbroker_put((pid_t)dpid, s->va_clone, 0, false, &vc_err);
        }
        uint32_t rh = 0;
        if (r->type == TT_OBJ_FILE && !rvc && !s->va_clone) {
            rh = tt_hbroker_put((pid_t)dpid, hsnap, 0x001F01FFu, false, &err);
        } else {
            int mfd = r->type == TT_OBJ_FILE
                ? pss_clone_wire_memfd_with_vc(r->u.file.fd, rvc, rvc ? 1u : 0u)
                : pss_serialize_to_memfd(s, rvc, rvc ? 1u : 0u);
            if (mfd < 0) {
                if (rvc) { DWORD cerr = 0; tt_hbroker_close((pid_t)dpid, rvc, &cerr); }
                return ERROR_NOT_ENOUGH_MEMORY;
            }
            tt_object *fo = tt_object_new(TT_OBJ_FILE);
            if (!fo) {
                close(mfd);
                if (rvc) { DWORD cerr = 0; tt_hbroker_close((pid_t)dpid, rvc, &cerr); }
                return ERROR_NOT_ENOUGH_MEMORY;
            }
            fo->u.file.fd = mfd;
            fo->u.file.access = 0x001F01FFu;
            __atomic_add_fetch(&fo->refs, 1, __ATOMIC_ACQ_REL);
            HANDLE tmp = tt_handle_alloc(fo);
            if (!tmp) {
                tt_object_release(fo);
                tt_object_release(fo);
                if (rvc) { DWORD cerr = 0; tt_hbroker_close((pid_t)dpid, rvc, &cerr); }
                return ERROR_NOT_ENOUGH_MEMORY;
            }
            rh = tt_hbroker_put((pid_t)dpid, tmp, 0x001F01FFu, false, &err);
            tt_handle_close_if(tmp, fo);
            tt_object_release(fo);
        }
        if (!rh) {
            if (rvc) { DWORD cerr = 0; tt_hbroker_close((pid_t)dpid, rvc, &cerr); }
            return err ? err : ERROR_ACCESS_DENIED;
        }
        HANDLE out_h = (HANDLE)(uintptr_t)rh;
        if (!tt_poke_copy(dst_snap, &out_h, sizeof out_h)) {
            DWORD cerr = 0;
            tt_hbroker_close((pid_t)dpid, rh, &cerr);
            if (rvc) tt_hbroker_close((pid_t)dpid, rvc, &cerr);
            return ERROR_NOACCESS;
        }
        if (flags & 1u) { tt_handle_close_if(hsnap, r.get()); pss_imp_evict_if_last(r.get(), sid); }
        return ERROR_SUCCESS;
    }
    /* Source is a remote process: fetch without closing first so invalid handles or failures never destroy source. */
    DWORD acc = 0, err = 0; uint8_t hfl = 0;
    tt_object *o = tt_hbroker_get((pid_t)spid, (uint32_t)(uintptr_t)hsnap, false, &acc, &err, &hfl);
    if (!o) return err ? err : ERROR_INVALID_HANDLE;
    pss_wire_hdr wh = {};
    if (!pss_is_wire_obj(o, nullptr, &wh)) {
        tt_object_release(o);
        return ERROR_INVALID_HANDLE;
    }
    if (dself) {
        HANDLE local_vc = NULL;
        tt_object *local_vco = nullptr;
        if (wh.va_clone_h) {
            DWORD vc_acc = 0, vc_err = 0; uint8_t vc_fl = 0;
            if (tt_object *vco = tt_hbroker_get((pid_t)spid, wh.va_clone_h, false, &vc_acc, &vc_err, &vc_fl)) {
                __atomic_add_fetch(&vco->refs, 1, __ATOMIC_ACQ_REL);
                local_vc = tt_handle_alloc_access(vco, vc_acc);
                if (local_vc) local_vco = vco;
                else { tt_object_release(vco); tt_object_release(vco); }
            }
        }
        bool vc_used = false;
        pss_snapshot *s = pss_deserialize_from_fd(o->u.file.fd, local_vc, &vc_used);
        tt_object_release(o);
        if (!s) {
            if (local_vc) tt_handle_close_if(local_vc, local_vco);
            if (local_vco) tt_object_release(local_vco);
            return ERROR_INVALID_HANDLE;
        }
        if (local_vc && !vc_used) tt_handle_close_if(local_vc, local_vco);
        if (local_vco) tt_object_release(local_vco);
        tt_object *co = tt_object_new(TT_OBJ_CUSTOM);
        if (!co) { pss_snapshot_destroy(s); return ERROR_NOT_ENOUGH_MEMORY; }
        co->u.custom.kind = PSS_SNAP_KIND;
        co->u.custom.data = s;
        co->u.custom.destroy = pss_snapshot_destroy;
        __atomic_add_fetch(&co->refs, 1, __ATOMIC_ACQ_REL);
        tt::Ref hold(co);
        HANDLE dup = tt_handle_alloc(co);
        if (!dup) { tt_object_release(co); return ERROR_NOT_ENOUGH_MEMORY; }
        if (!tt_poke_copy(dst_snap, &dup, sizeof dup)) {
            tt_handle_close_if(dup, hold.get());
            return ERROR_NOACCESS;
        }
        if (flags & 1u) {
            DWORD cerr = 0;
            tt_hbroker_close((pid_t)spid, (uint32_t)(uintptr_t)hsnap, &cerr);
            if (wh.va_clone_h && wh.va_clone_owner) tt_hbroker_close((pid_t)spid, wh.va_clone_h, &cerr);
        }
        return ERROR_SUCCESS;
    }
    /* Remote -> remote: forward va_clone to dpid if present and push cloned wire memfd to dpid */
    uint32_t rvc = 0;
    if (wh.va_clone_h) {
        DWORD vc_acc = 0, vc_err = 0; uint8_t vc_fl = 0;
        if (tt_object *vco = tt_hbroker_get((pid_t)spid, wh.va_clone_h, false, &vc_acc, &vc_err, &vc_fl)) {
            __atomic_add_fetch(&vco->refs, 1, __ATOMIC_ACQ_REL);
            HANDLE vtmp = tt_handle_alloc_access(vco, vc_acc);
            if (vtmp) {
                rvc = tt_hbroker_put((pid_t)dpid, vtmp, 0, false, &vc_err);
                tt_handle_close_if(vtmp, vco);
                tt_object_release(vco);
            } else { tt_object_release(vco); tt_object_release(vco); }
        }
    }
    tt_object *send_o = o;
    if (wh.va_clone_h || rvc) {
        int cfd = pss_clone_wire_memfd_with_vc(o->u.file.fd, rvc, rvc ? 1u : 0u);
        tt_object_release(o);
        if (cfd < 0) {
            if (rvc) { DWORD cerr = 0; tt_hbroker_close((pid_t)dpid, rvc, &cerr); }
            return ERROR_NOT_ENOUGH_MEMORY;
        }
        send_o = tt_object_new(TT_OBJ_FILE);
        if (!send_o) {
            close(cfd);
            if (rvc) { DWORD cerr = 0; tt_hbroker_close((pid_t)dpid, rvc, &cerr); }
            return ERROR_NOT_ENOUGH_MEMORY;
        }
        send_o->u.file.fd = cfd;
        send_o->u.file.access = 0x001F01FFu;
    }
    __atomic_add_fetch(&send_o->refs, 1, __ATOMIC_ACQ_REL);
    HANDLE tmp = tt_handle_alloc(send_o);
    if (!tmp) {
        tt_object_release(send_o);
        tt_object_release(send_o);
        if (rvc) { DWORD cerr = 0; tt_hbroker_close((pid_t)dpid, rvc, &cerr); }
        return ERROR_NOT_ENOUGH_MEMORY;
    }
    uint32_t rh = tt_hbroker_put((pid_t)dpid, tmp, 0x001F01FFu, false, &err);
    tt_handle_close_if(tmp, send_o);
    tt_object_release(send_o);
    if (!rh) {
        if (rvc) { DWORD cerr = 0; tt_hbroker_close((pid_t)dpid, rvc, &cerr); }
        return err ? err : ERROR_ACCESS_DENIED;
    }
    HANDLE out_h = (HANDLE)(uintptr_t)rh;
    if (!tt_poke_copy(dst_snap, &out_h, sizeof out_h)) {
        DWORD cerr = 0;
        tt_hbroker_close((pid_t)dpid, rh, &cerr);
        if (rvc) tt_hbroker_close((pid_t)dpid, rvc, &cerr);
        return ERROR_NOACCESS;
    }
    if (flags & 1u) {
        DWORD cerr = 0;
        tt_hbroker_close((pid_t)spid, (uint32_t)(uintptr_t)hsnap, &cerr);
        if (wh.va_clone_h && wh.va_clone_owner) tt_hbroker_close((pid_t)spid, wh.va_clone_h, &cerr);
    }
    return ERROR_SUCCESS;
}

int tt_pss_export_fd(const tt_object *o)
{
    if (!o || o->type != TT_OBJ_CUSTOM || o->u.custom.kind != PSS_SNAP_KIND || !o->u.custom.data) return -1;
    const pss_snapshot *s = (const pss_snapshot *)o->u.custom.data;
    HANDLE vh = s->va_clone;
    uint32_t vc = (vh && vh != (HANDLE)(LONG_PTR)-1) ? (uint32_t)(uintptr_t)vh : 0u;
    return pss_serialize_to_memfd(s, vc, 0u);
}

static WINAPI DWORD tt_PssFreeSnapshot(HANDLE hp, HANDLE hsnap)
{
    DWORD pid = 0; bool is_self = false;
    if (DWORD err = pss_validate_dup_proc(hp, &pid, &is_self)) return err;
    if (!is_self) {
        if (!hsnap || hsnap == INVALID_HANDLE_VALUE) return ERROR_INVALID_HANDLE;
        DWORD acc = 0, err = 0; uint8_t hfl = 0;
        tt_object *o = tt_hbroker_get((pid_t)pid, (uint32_t)(uintptr_t)hsnap, false, &acc, &err, &hfl);
        if (!o) return err ? err : ERROR_INVALID_HANDLE;
        pss_wire_hdr wh = {};
        bool is_pss = pss_is_wire_obj(o, nullptr, &wh);
        tt_object_release(o);
        if (!is_pss) return ERROR_INVALID_HANDLE;
        if (!tt_hbroker_close((pid_t)pid, (uint32_t)(uintptr_t)hsnap, &err))
            return err == (DWORD)0xC0000235u ? ERROR_INVALID_HANDLE : (err ? err : ERROR_INVALID_HANDLE);
        if (wh.va_clone_h && wh.va_clone_owner) { DWORD cerr = 0; tt_hbroker_close((pid_t)pid, wh.va_clone_h, &cerr); }
        return ERROR_SUCCESS;
    }
    tt::Ref r; std::shared_ptr<pss_snapshot> hold; uint64_t sid = 0;
    if (!pss_snap(hsnap, r, hold, &sid)) return ERROR_INVALID_HANDLE;
    if (!tt_handle_close_if(hsnap, r.get())) return ERROR_INVALID_HANDLE;
    pss_imp_evict_if_last(r.get(), sid);
    return ERROR_SUCCESS;
}

/* ------------------------------------------------------------------ toolhelp32 */

struct PROCESSENTRY32W_ { DWORD dwSize, cntUsage, th32ProcessID; ULONG_PTR th32DefaultHeapID; DWORD th32ModuleID, cntThreads, th32ParentProcessID; LONG pcPriClassBase; DWORD dwFlags; WCHAR szExeFile[260]; };
struct PROCESSENTRY32_ { DWORD dwSize, cntUsage, th32ProcessID; ULONG_PTR th32DefaultHeapID; DWORD th32ModuleID, cntThreads, th32ParentProcessID; LONG pcPriClassBase; DWORD dwFlags; char szExeFile[260]; };
struct MODULEENTRY32W_ { DWORD dwSize, th32ModuleID, th32ProcessID, GlblcntUsage, ProccntUsage; BYTE *modBaseAddr; DWORD modBaseSize; HMODULE hModule; WCHAR szModule[256]; WCHAR szExePath[260]; };
struct MODULEENTRY32_ { DWORD dwSize, th32ModuleID, th32ProcessID, GlblcntUsage, ProccntUsage; BYTE *modBaseAddr; DWORD modBaseSize; HMODULE hModule; char szModule[256]; char szExePath[260]; };
struct THREADENTRY32_ { DWORD dwSize, cntUsage, th32ThreadID, th32OwnerProcessID; LONG tpBasePri, tpDeltaPri; DWORD dwFlags; };
struct HEAPLIST32_ { SIZE_T dwSize; DWORD th32ProcessID; ULONG_PTR th32HeapID; DWORD dwFlags; };
struct HEAPENTRY32_ { SIZE_T dwSize; HANDLE hHandle; ULONG_PTR dwAddress; SIZE_T dwBlockSize; DWORD dwFlags, dwLockCount, dwResvd, th32ProcessID; ULONG_PTR th32HeapID; };
TT_ASSERT64(sizeof(PROCESSENTRY32W_) == 568 && sizeof(MODULEENTRY32W_) == 1080 && sizeof(THREADENTRY32_) == 28);
static_assert(sizeof(HEAPLIST32_) == (TT_64 ? 32 : 16), "HEAPLIST32");
static_assert(sizeof(HEAPENTRY32_) == (TT_64 ? 56 : 36), "HEAPENTRY32");

struct snapshot {
    PROCESSENTRY32W_ *procs; int nprocs;
    MODULEENTRY32W_ *mods; int nmods;
    THREADENTRY32_ *threads; int nthreads;
    HEAPLIST32_ *heaps; int nheaps;
    int pi, mi, ti, hi;
};
static void snapshot_destroy(void *p) { snapshot *s = (snapshot *)p; free(s->procs); free(s->mods); free(s->threads); free(s->heaps); free(s); }
static void copy_wstr(WCHAR *dst, const WCHAR *src, size_t cap) { size_t n = src ? tt_wcslen(src) : 0; if (n >= cap) n = cap - 1; if (n) memcpy(dst, src, n * 2); dst[n] = 0; }
static bool peek_ldr_ustr(const UNICODE_STRING *us, std::u16string &out)
{
    out.clear();
    if (!us) return false;
    UNICODE_STRING u{};
    if (!tt_peek_copy(&u, us, sizeof u)) return false;
    if ((u.Length & 1u) || !u.Length || !u.Buffer) return false;
    size_t chars = u.Length / sizeof(WCHAR);
    if (!tt::try_str_reset_resize(out, chars)) return false;
    if (!tt_peek_copy(&out[0], u.Buffer, u.Length)) { out.clear(); return false; }
    return true;
}
static void *live_peb_image_base(void)
{
    uint8_t *peb = tt_current_peb();
    void *img = nullptr;
    return (peb && tt_peek_ptr(peb + PEB_ImageBaseAddress, &img) && img) ? img : nullptr;
}
static const WCHAR *base_name(const WCHAR *p) { const WCHAR *b = p; for (; p && *p; p++) if (*p == '\\' || *p == '/') b = p + 1; return b; }
static void wide_from_ascii(WCHAR *dst, const char *src, size_t cap) { size_t i = 0; for (; src[i] && i + 1 < cap; i++) dst[i] = (WCHAR)(unsigned char)src[i]; dst[i] = 0; }

struct remote_mod {
    MODULEENTRY32W_ me;
    void *entry_point;
};

static bool still_there(int pidfd);
extern NTSTATUS tt_vm_target_nt(HANDLE p, DWORD need, pid_t *pid);   /* kernel32_vm.cpp */
/* *moving: the process is there, but its list changed in every reading (tt_ldr_walk): false, out has the last one */
static bool collect_remote_modules_h(HANDLE hp, DWORD pid, std::vector<remote_mod> &out, DWORD *err_out, bool *moving = nullptr)
{
    typedef BOOL (WINAPI *rpm_t)(HANDLE, const void *, void *, SIZE_T, SIZE_T *);
    K32(pRPM, rpm_t, "ReadProcessMemory");
    if (!pRPM) { *err_out = ERROR_ACCESS_DENIED; return false; }
    extern int tt_process_is_32bit(HANDLE h);
    int is32 = tt_process_is_32bit(hp);
    if (!TT_64 && is32 == 0) { *err_out = 299 /* ERROR_PARTIAL_COPY */; return false; }
    auto rread = [&](uintptr_t addr, void *buf, size_t len) -> bool {
        SIZE_T got = 0;
        return addr && pRPM(hp, (const void *)addr, buf, len, &got) && got == len;
    };
    pid_t vpid = 0; int pidfd = -1;
    tt::Ref hold = tt::handle(hp, TT_OBJ_PROCESS);
    if (tt_vm_target_nt(hp, 0x10 /* PROCESS_VM_READ */, &vpid)) { *err_out = ERROR_PARTIAL_COPY; return false; }
    if (hold) pidfd = hold->u.process.pidfd;
    /* one system call for the pieces; one by one through ReadProcessMemory, which knows more kinds of memory, if that fails */
    std::unique_ptr<iovec[]> iov_buf(new (std::nothrow) iovec[2 * TT_LDR_PARTS]);
    auto gather = [&](const tt_ldr_part *part, int n) -> bool {
        size_t sum = 0;
        for (int i = 0; i < n; i++) {
            if (!part[i].at || part[i].at > ~(uintptr_t)0 - part[i].n) return false;
            sum += part[i].n;
        }
        if (vpid && iov_buf && n <= TT_LDR_PARTS) {
            iovec *l = iov_buf.get(), *r = l + TT_LDR_PARTS;
            for (int i = 0; i < n; i++) { l[i] = { part[i].to, part[i].n }; r[i] = { (void *)(uintptr_t)part[i].at, part[i].n }; }
            if (process_vm_readv(vpid, l, (unsigned long)n, r, (unsigned long)n, 0) == (ssize_t)sum) return true;
        }
        for (int i = 0; i < n; i++) if (!rread((uintptr_t)part[i].at, part[i].to, part[i].n)) return false;
        return true;
    };
    bool changes = false;
    auto finish = [&](bool ok, const std::vector<tt_ldr_mod> &found) -> bool {
        bool there = still_there(pidfd);   /* (ended: its pid, and what was read, may be another's) */
        if (moving) *moving = changes && there;
        if (!ok || !there) *err_out = ERROR_PARTIAL_COPY;
        if (!there || (!ok && !changes)) return false;
        out.reserve(found.size());
        for (const tt_ldr_mod &f : found) {
            remote_mod rm = {};
            MODULEENTRY32W_ &m = rm.me;
            m.dwSize = sizeof m;
            m.th32ModuleID = 1;
            m.th32ProcessID = tt_win_id(pid);
            m.GlblcntUsage = m.ProccntUsage = 0xFFFF;
            m.modBaseAddr = (BYTE *)(uintptr_t)f.base;
            m.modBaseSize = f.size;
            m.hModule = (HMODULE)(uintptr_t)f.base;
            rm.entry_point = (void *)(uintptr_t)f.entry;
            copy_wstr(m.szExePath, (const WCHAR *)f.full.c_str(), 260);
            copy_wstr(m.szModule, (const WCHAR *)f.name.c_str(), 256);
            if (!m.szExePath[0]) copy_wstr(m.szExePath, m.szModule, 260);
            if (!m.szModule[0]) copy_wstr(m.szModule, base_name(m.szExePath), 256);
            out.push_back(rm);
        }
        return ok;
    };
    std::vector<tt_ldr_mod> found;
    if (TT_64 && is32 > 0) {
        ULONG_PTR peb32 = 0;
        if (tt_nt_query_info_process_internal(hp, 26 /* ProcessWow64Information */, &peb32, sizeof peb32, nullptr) || !peb32) {
            *err_out = ERROR_PARTIAL_COPY;
            return false;
        }
        uint32_t ldr32 = 0;
        if (!rread((uintptr_t)peb32 + 0x0Cu /* PEB32.Ldr */, &ldr32, sizeof ldr32) || !ldr32) {
            *err_out = ERROR_PARTIAL_COPY;
            return false;
        }
        struct LE32 { uint32_t Flink, Blink; };
        struct US32 { USHORT Length, MaximumLength; uint32_t Buffer; };
        struct LDR32 {
            LE32 InLoadOrderLinks, InMem, InInit;
            uint32_t DllBase, EntryPoint, SizeOfImage;
            US32 FullDllName, BaseDllName;
        };
        static_assert(offsetof(LDR32, DllBase) == 0x18 && offsetof(LDR32, FullDllName) == 0x24 && offsetof(LDR32, BaseDllName) == 0x2C, "LDR32");
        uintptr_t head = (uintptr_t)ldr32 + 0x0Cu /* PEB_LDR_DATA32.InLoadOrderModuleList */;
        if (!finish(tt_ldr_walk<LDR32, LE32>(gather, head, found, &changes), found)) return false;
        /* Preserve caller-supplied path casing on the main module (Win11 GetFullPathName keeps input case). */
        uint32_t pp32 = 0;
        if (!out.empty() && out[0].me.szExePath[0] &&
            rread((uintptr_t)peb32 + 0x10u /* PEB32.ProcessParameters */, &pp32, sizeof pp32) && pp32) {
            uint32_t pp_flags = 0;
            US32 cmd32 = {};
            if (rread((uintptr_t)pp32 + 0x08u, &pp_flags, sizeof pp_flags) &&
                rread((uintptr_t)pp32 + 0x40u /* RTL_USER_PROCESS_PARAMETERS32.CommandLine */, &cmd32, sizeof cmd32) &&
                cmd32.Length >= 2 && cmd32.Buffer) {
                uintptr_t caddr = (pp_flags & 1u) ? (uintptr_t)cmd32.Buffer : (uintptr_t)pp32 + (uintptr_t)cmd32.Buffer;
                size_t cnt = std::min<size_t>(cmd32.Length / 2, 511);
                WCHAR cbuf[512] = {};
                if (rread(caddr, cbuf, cnt * 2)) {
                    cbuf[cnt] = 0;
                    const WCHAR *p = cbuf;
                    while (*p == ' ' || *p == '\t') p++;
                    bool quoted = (*p == '"');
                    if (quoted) p++;
                    const WCHAR *e = p;
                    while (*e && (quoted ? (*e != '"') : (*e != ' ' && *e != '\t'))) e++;
                    size_t tlen = (size_t)(e - p);
                    size_t elen = tt_wcslen(out[0].me.szExePath);
                    if (tlen == elen && tlen < 260) {
                        bool same = true;
                        for (size_t k = 0; k < tlen; k++) {
                            WCHAR a = p[k], b = out[0].me.szExePath[k];
                            if (a >= 'A' && a <= 'Z') a = (WCHAR)(a + 32);
                            if (b >= 'A' && b <= 'Z') b = (WCHAR)(b + 32);
                            if (a != b) { same = false; break; }
                        }
                        if (same) { memcpy(out[0].me.szExePath, p, tlen * 2); out[0].me.szExePath[tlen] = 0; }
                    }
                }
            }
        }
        return true;
    }
    struct PBI_ { LONG ExitStatus; void *PebBaseAddress; ULONG_PTR AffinityMask; LONG BasePriority; ULONG_PTR UniqueProcessId, InheritedFromUniqueProcessId; } pbi = {};
    if (tt_nt_query_info_process_internal(hp, 0, &pbi, sizeof pbi, nullptr) || !pbi.PebBaseAddress) { *err_out = ERROR_PARTIAL_COPY; return false; }
    ULONG_PTR ldr = 0;
    if (!rread((uintptr_t)pbi.PebBaseAddress + PEB_Ldr, &ldr, sizeof ldr) || !ldr) { *err_out = ERROR_PARTIAL_COPY; return false; }
    uintptr_t head = (uintptr_t)ldr + offsetof(PEB_LDR_DATA, InLoadOrderModuleList);
    return finish(tt_ldr_walk<LDR_DATA_TABLE_ENTRY, LIST_ENTRY>(gather, head, found, &changes), found);
}

extern "C" bool tt_k32_enum_remote_modules(HANDLE p, void (*cb)(void *ctx, DWORD64 base, DWORD size, const WCHAR *wpath), void *ctx, DWORD *err_out)
{
    DWORD rights = 0;
    tt::Ref pr = tt_ref_rights(p, TT_OBJ_PROCESS, &rights);
    if (!pr) {
        if (err_out) *err_out = 0xC000000Bu /* STATUS_INVALID_CID */;
        return false;
    }
    if (!tt_rights_any(rights, 0x1400 /* PROCESS_QUERY_(LIMITED_)INFORMATION */) ||
        !tt_rights_all(rights, 0x0010 /* PROCESS_VM_READ */)) {
        if (err_out) *err_out = ERROR_ACCESS_DENIED;
        return false;
    }
    DWORD pid = (DWORD)pr->u.process.pid;
    std::vector<remote_mod> raw;
    DWORD err = ERROR_PARTIAL_COPY;
    if (!collect_remote_modules_h(p, pid, raw, &err)) {
        if (err_out) *err_out = err;
        return false;
    }
    for (const auto &rm : raw) {
        if (!rm.me.modBaseAddr) continue;
        cb(ctx, (DWORD64)(uintptr_t)rm.me.modBaseAddr, rm.me.modBaseSize, rm.me.szExePath);
    }
    return true;
}

#ifdef __x86_64__
static void psapi_wow64_host_mods(DWORD pid, std::vector<remote_mod> &out, bool *ntdll_live_out = nullptr);
#endif
static bool collect_remote_modules(DWORD pid, DWORD flags, std::vector<MODULEENTRY32W_> &out, DWORD *err_out)
{
    int scope = tt_process_scope(pid);
    if (scope == TT_SCOPE_NONE) { *err_out = tt_system_process(pid) ? ERROR_ACCESS_DENIED : ERROR_INVALID_PARAMETER; return false; }   /* (System: as OpenProcess(4)) */
    if (scope == TT_SCOPE_HOST) { *err_out = ERROR_ACCESS_DENIED; return false; }
    typedef HANDLE (WINAPI *op_t)(DWORD, BOOL, DWORD);
    typedef BOOL (WINAPI *ch_t)(HANDLE);
    K32(pOP, op_t, "OpenProcess");
    K32(pCH, ch_t, "CloseHandle");
    if (!pOP || !pCH) { *err_out = ERROR_ACCESS_DENIED; return false; }
    HANDLE hp = pOP(0x0410u /* PROCESS_QUERY_INFORMATION | PROCESS_VM_READ */, FALSE, tt_win_id(pid));
    if (!hp) { *err_out = tt_get_last_error(); if (!*err_out) *err_out = ERROR_ACCESS_DENIED; return false; }
    extern int tt_process_is_32bit(HANDLE h);
    int is32 = tt_process_is_32bit(hp);
    std::vector<remote_mod> rmods;
    bool moving = false, ok = collect_remote_modules_h(hp, pid, rmods, err_out, &moving);
    if (!ok && moving) *err_out = ERROR_BAD_LENGTH;   /* (documented for TH32CS_SNAPMODULE: the caller tries again) */
    pCH(hp);
    if (ok) {
#ifdef __x86_64__
        if (is32 > 0) {
            /* Win11 x64 toolhelp on a 32-bit WoW64 process: TH32CS_SNAPMODULE yields the 64-bit host
             * view (main exe + wow64*.dll/ntdll.dll); TH32CS_SNAPMODULE32 appends the 32-bit module list. */
            std::vector<remote_mod> w64;
            psapi_wow64_host_mods(pid, w64);
            if (!rmods.empty()) out.push_back(rmods[0].me);
            for (const auto &rm : w64) out.push_back(rm.me);
            if (flags & 0x10u /* TH32CS_SNAPMODULE32 */) {
                static const char16_t sys32_pat[] = u"\\windows\\system32\\";
                static const char16_t wow64_rep[] = u"\\windows\\syswow64\\";
                for (const auto &rm : rmods) {
                    MODULEENTRY32W_ me = rm.me;
                    /* Win11 x64 TH32CS_SNAPMODULE32 on a 32-bit WoW64 process reports 32-bit system DLLs under SysWOW64. */
                    if (me.szExePath[0] && me.szExePath[1] == (WCHAR)':') {
                        bool match = true;
                        for (size_t k = 0; k < 18 && match; k++) {
                            WCHAR c = me.szExePath[2 + k];
                            if (c >= (WCHAR)'A' && c <= (WCHAR)'Z') c = (WCHAR)(c + 32);
                            if (c != (WCHAR)sys32_pat[k]) match = false;
                        }
                        if (match) memcpy(&me.szExePath[2], wow64_rep, 18 * sizeof(WCHAR));
                    }
                    out.push_back(me);
                }
            }
            return true;
        }
#else
        (void)flags; (void)is32;
#endif
        out.reserve(out.size() + rmods.size());
        for (const auto &rm : rmods) out.push_back(rm.me);
    }
    return ok;
}

static WINAPI HANDLE tt_CreateToolhelp32Snapshot(DWORD flags, DWORD pid)
{
    pid = tt_linux_id(pid);
    bool remote = pid && pid != tt_self_pid();
    if (remote && (flags & 0x1)) { tt_set_last_error(tt_process_scope(pid) ? ERROR_ACCESS_DENIED : ERROR_INVALID_PARAMETER); return (HANDLE)(LONG_PTR)-1; }
    std::vector<MODULEENTRY32W_> rmods;
    if (remote && (flags & 0x8)) {
        DWORD err = ERROR_ACCESS_DENIED;
        if (!collect_remote_modules(pid, flags, rmods, &err)) { tt_set_last_error(err); return (HANDLE)(LONG_PTR)-1; }
    }
    snapshot *s = (snapshot *)calloc(1, sizeof *s);
    if (!s) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return (HANDLE)(LONG_PTR)-1; }
    if (flags & 0x1) {   /* TH32CS_SNAPHEAPLIST: default process heap + private HeapCreate heaps */
        typedef DWORD (WINAPI *gph_t)(DWORD, HANDLE *);
        K32(gph, gph_t, "GetProcessHeaps");
        DWORD n = gph ? gph(0, NULL) : 0;
        if (n) {
            auto alloc_heaps = [](DWORD want, DWORD *out_cap) -> HANDLE * {
                DWORD c = want <= UINT32_MAX - 16u ? want + 16u : want;
                size_t bytes = 0;
                if (!tt::checked_mul((size_t)c, sizeof(HANDLE), &bytes)) return NULL;
                *out_cap = c;
                return (HANDLE *)tt_heap_alloc(bytes, false);
            };
            DWORD cap = 0;
            HANDLE *hs = alloc_heaps(n, &cap);
            DWORD got = hs ? gph(cap, hs) : 0;
            for (int tries = 0; tries < 8 && hs && got > cap; tries++) {
                tt_heap_free(hs);
                hs = alloc_heaps(got, &cap);
                got = hs ? gph(cap, hs) : 0;
            }
            if (!hs) {
                snapshot_destroy(s);
                tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                return (HANDLE)(LONG_PTR)-1;
            }
            if (got > cap) got = 0;
            if (got) {
                s->heaps = (HEAPLIST32_ *)calloc(got, sizeof *s->heaps);
                if (!s->heaps) {
                    tt_heap_free(hs);
                    snapshot_destroy(s);
                    tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                    return (HANDLE)(LONG_PTR)-1;
                }
                for (DWORD i = 0; i < got; i++) {
                    HEAPLIST32_ &e = s->heaps[s->nheaps++];
                    e.dwSize = sizeof e;
                    e.th32ProcessID = tt_win_id(tt_self_pid());
                    e.th32HeapID = (ULONG_PTR)hs[i];
                    e.dwFlags = i == 0 ? 1u /* HF32_DEFAULT */ : 0u;
                }
            }
            tt_heap_free(hs);
        }
    }
    extern LONG tt_proclist_base_priority(const tt_procinfo &p);
    extern LONG tt_thread_get_nt_priority(tt_thread *t);
    std::vector<tt_procinfo> others;
    std::vector<LONG> proc_bp;
    if (flags & (0x2 | 0x4)) {
        others = tt_visible_processes();   /* the one set every enumeration reports */
        if (!tt::try_vec_grow(proc_bp, others.size())) {
            snapshot_destroy(s);
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return (HANDLE)(LONG_PTR)-1;
        }
        proc_bp.resize(others.size(), 8);
        for (size_t i = 0; i < others.size(); i++) proc_bp[i] = tt_proclist_base_priority(others[i]);
    }
    if (flags & 0x2) {   /* TH32CS_SNAPPROCESS: in tt_visible_processes' order ([System Process], System, then the oldest first) */
        s->procs = (PROCESSENTRY32W_ *)calloc(others.size() + 1, sizeof *s->procs);
        if (!s->procs) {
            snapshot_destroy(s);
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return (HANDLE)(LONG_PTR)-1;
        }
        DWORD self_pid = tt_self_pid();
        for (size_t i = 0; i < others.size(); i++) {
            const tt_procinfo &o = others[i];
            PROCESSENTRY32W_ &q = s->procs[s->nprocs++];
            q.dwSize = sizeof q; q.th32ProcessID = tt_win_id(o.pid); q.th32ParentProcessID = tt_win_id(o.ppid); q.pcPriClassBase = proc_bp[i];
            if (o.pid == self_pid) {
                q.th32ParentProcessID = tt_win_id(tt_parent_pid());
                if (tt_main_module && tt_main_module->win_path) copy_wstr(q.szExeFile, base_name(tt_main_module->win_path), 260);
                {
                    tt::SysvScopedRdLock rlk(tt_threads_lock);
                    for (tt_thread *t = tt_threads; t; t = t->next) if (!t->finished) q.cntThreads++;
                }
                continue;
            }
            DWORD handles; q.cntThreads = (DWORD)tt_process_threads(o, &handles).size();
            if (o.kernel && !o.pid) { copy_wstr(q.szExeFile, (const WCHAR *)u"[System Process]", 260); continue; }   /* (Idle, as toolhelp names it) */
            WCHAR *w = tt_u2w(o.image.c_str(), -1);
            if (w) { copy_wstr(q.szExeFile, base_name(w), 260); free(w); }
        }
    }
    if (flags & 0x8) {   /* modules (TH32CS_SNAPMODULE; TH32CS_SNAPMODULE32 alone yields none) */
        if (remote) {
            s->mods = (MODULEENTRY32W_ *)calloc(rmods.empty() ? 1 : rmods.size(), sizeof *s->mods);
            if (!s->mods) {
                snapshot_destroy(s);
                tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                return (HANDLE)(LONG_PTR)-1;
            }
            for (const MODULEENTRY32W_ &e : rmods) s->mods[s->nmods++] = e;
        } else {
            bool mods_oom = false;
            {
                tt::ModListRead rd;   /* FreeLibrary frees no module while it is held; a load may add one: n bounds the copy */
                int n = 0; TT_FOR_EACH_MODULE(m) n++;
                s->mods = (MODULEENTRY32W_ *)calloc(n ? n : 1, sizeof *s->mods);
                if (!s->mods) {
                    mods_oom = true;
                } else {
                    for (tt_module *m = tt_modlist_first(); m && s->nmods < n; m = tt_modlist_next(m)) {
                        if (m->builtin && m->refcount <= 0) continue;   /* freed */
                        MODULEENTRY32W_ &e = s->mods[s->nmods++];
                        e.dwSize = sizeof e; e.th32ModuleID = 1; e.th32ProcessID = tt_win_id(tt_self_pid()); e.GlblcntUsage = e.ProccntUsage = 0xFFFF;
                        e.modBaseAddr = m->base; e.modBaseSize = tt_module_size(m); e.hModule = (HMODULE)m->base;
                        std::u16string ldr_full, ldr_base;
                        bool has_full = m->ldr && peek_ldr_ustr(&m->ldr->FullDllName, ldr_full);
                        bool has_base = m->ldr && peek_ldr_ustr(&m->ldr->BaseDllName, ldr_base);
                        if (has_full) {
                            copy_wstr(e.szExePath, (const WCHAR *)ldr_full.c_str(), 260);
                            copy_wstr(e.szModule, has_base ? (const WCHAR *)ldr_base.c_str() : base_name((const WCHAR *)ldr_full.c_str()), 256);
                        } else if (m->win_path) {
                            copy_wstr(e.szExePath, m->win_path, 260);
                            copy_wstr(e.szModule, has_base ? (const WCHAR *)ldr_base.c_str() : base_name(m->win_path), 256);
                        } else {
                            if (has_base) copy_wstr(e.szModule, (const WCHAR *)ldr_base.c_str(), 256);
                            else wide_from_ascii(e.szModule, m->name, 256);
                            wide_from_ascii(e.szExePath, m->name, 260);
                        }
                    }
                }
            }
            if (mods_oom) {
                snapshot_destroy(s);
                tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                return (HANDLE)(LONG_PTR)-1;
            }
        }
    }
    if (flags & 0x4) {   /* TH32CS_SNAPTHREAD: the threads of every process (bug: only this one's), whatever pid says */
        struct rth_ent { DWORD tid, pid; LONG bp; };
        std::vector<rth_ent> theirs;
        for (size_t i = 0; i < others.size(); i++) {
            const tt_procinfo &o = others[i];
            if (o.pid == tt_self_pid()) continue;
            DWORD handles;
            std::vector<DWORD> tids = tt_process_threads(o, &handles);
            size_t want = 0;
            if (!tt::checked_add(theirs.size(), tids.size(), &want) || !tt::try_vec_grow(theirs, want)) {
                snapshot_destroy(s);
                tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                return (HANDLE)(LONG_PTR)-1;
            }
            for (DWORD tid : tids) theirs.push_back({ tid, o.pid, proc_bp[i] });
        }
        {
            tt::SysvScopedRdLock rlk(tt_threads_lock);
            size_t n = theirs.size(); for (tt_thread *t = tt_threads; t; t = t->next) n++;
            s->threads = (THREADENTRY32_ *)calloc(n ? n : 1, sizeof *s->threads);
            if (!s->threads) {
                rlk.unlock();
                snapshot_destroy(s);
                tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                return (HANDLE)(LONG_PTR)-1;
            }
            for (tt_thread *t = tt_threads; t; t = t->next) {
                if (t->finished) continue;
                THREADENTRY32_ &e = s->threads[s->nthreads++];
                e.dwSize = sizeof e; e.th32ThreadID = tt_win_id(tt_thread_id(t)); e.th32OwnerProcessID = tt_win_id(tt_self_pid()); e.tpBasePri = tt_thread_get_nt_priority(t);
            }
        }
        std::reverse(s->threads, s->threads + s->nthreads);   /* tt_threads is LIFO; expose in creation order (main thread first) */
        for (auto &x : theirs) {
            THREADENTRY32_ &e = s->threads[s->nthreads++];
            e.dwSize = sizeof e; e.th32ThreadID = tt_win_id(x.tid); e.th32OwnerProcessID = tt_win_id(x.pid); e.tpBasePri = x.bp;   /* (Idle's: 0) */
        }
    }
    tt_object *o = tt_object_new(TT_OBJ_CUSTOM);
    if (!o) { snapshot_destroy(s); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return (HANDLE)(LONG_PTR)-1; }
    o->u.custom.data = s; o->u.custom.destroy = snapshot_destroy; o->u.custom.kind = TT_CK_TOOLHELP;
    HANDLE h = tt_handle_alloc(o);
    if (!h) { tt_object_release(o); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return (HANDLE)(LONG_PTR)-1; }   /* handle table full */
    return h;
}
static snapshot *snap(HANDLE h, tt::Ref &ref)
{
    ref = tt::handle(h, TT_OBJ_CUSTOM);
    return ref && ref->u.custom.kind == TT_CK_TOOLHELP && ref->u.custom.destroy == snapshot_destroy ? (snapshot *)ref->u.custom.data : NULL;
}
static WINAPI TT_NOSP BOOL tt_Process32NextW(HANDLE h, PROCESSENTRY32W_ *pe)
{
    tt::Ref r; snapshot *s = snap(h, r);
    if (!s) return set_error_ret(ERROR_INVALID_HANDLE, FALSE);
    if (!pe) return set_error_ret(ERROR_INVALID_PARAMETER, FALSE);
    DWORD sz = 0;
    NTSTATUS pst = 0;
    if (!tt_probe_read_val(&pe->dwSize, &sz, &pst)) return set_error_ret(ERROR_NOACCESS, FALSE);
    if (sz != sizeof *pe) return set_error_ret(ERROR_BAD_LENGTH, FALSE);   /* (Windows: 24, exact size) */
    if (s->pi >= s->nprocs) return set_error_ret(ERROR_NO_MORE_FILES, FALSE);
    if (!tt_probe_write_range(pe, sizeof *pe, &pst) || !tt_probe_poke_copy(pe, &s->procs[s->pi], sizeof *pe))
        return set_error_ret(ERROR_NOACCESS, FALSE);
    s->pi++;
    return TRUE;
}
static WINAPI BOOL tt_Process32FirstW(HANDLE h, PROCESSENTRY32W_ *pe) { tt::Ref r; snapshot *s = snap(h, r); if (s) s->pi = 0; return tt_Process32NextW(h, pe); }
static WINAPI BOOL tt_Process32Next(HANDLE h, PROCESSENTRY32_ *pe)
{
    tt::Ref r; snapshot *s = snap(h, r);
    if (!s) return set_error_ret(ERROR_INVALID_HANDLE, FALSE);
    if (!pe) return set_error_ret(ERROR_INVALID_PARAMETER, FALSE);
    DWORD sz = 0;
    NTSTATUS pst = 0;
    if (!tt_probe_read_val(&pe->dwSize, &sz, &pst)) return set_error_ret(ERROR_NOACCESS, FALSE);
    if (sz != sizeof *pe) return set_error_ret(ERROR_BAD_LENGTH, FALSE);
    if (s->pi >= s->nprocs) return set_error_ret(ERROR_NO_MORE_FILES, FALSE);
    PROCESSENTRY32_ out = {};
    const PROCESSENTRY32W_ &w = s->procs[s->pi];
    memcpy(&out, &w, offsetof(PROCESSENTRY32W_, szExeFile));
    out.dwSize = sizeof out;
    tt_utf16_to_acp_cut(w.szExeFile, tt_wcslen(w.szExeFile), out.szExeFile, sizeof out.szExeFile);
    if (!tt_probe_write_range(pe, sizeof *pe, &pst) || !tt_probe_poke_copy(pe, &out, sizeof out))
        return set_error_ret(ERROR_NOACCESS, FALSE);
    s->pi++;
    return TRUE;
}
static WINAPI BOOL tt_Process32First(HANDLE h, PROCESSENTRY32_ *pe) { tt::Ref r; snapshot *s = snap(h, r); if (s) s->pi = 0; return tt_Process32Next(h, pe); }
static WINAPI TT_NOSP BOOL tt_Module32NextW(HANDLE h, MODULEENTRY32W_ *me)
{
    tt::Ref r; snapshot *s = snap(h, r);
    if (!s) return set_error_ret(ERROR_INVALID_HANDLE, FALSE);
    if (!me) return set_error_ret(ERROR_INVALID_PARAMETER, FALSE);
    DWORD sz = 0;
    NTSTATUS pst = 0;
    if (!tt_probe_read_val(&me->dwSize, &sz, &pst)) return set_error_ret(ERROR_NOACCESS, FALSE);
    if (sz != sizeof *me) return set_error_ret(ERROR_BAD_LENGTH, FALSE);
    if (s->mi >= s->nmods) return set_error_ret(ERROR_NO_MORE_FILES, FALSE);
    if (!tt_probe_write_range(me, sizeof *me, &pst) || !tt_probe_poke_copy(me, &s->mods[s->mi], sizeof *me))
        return set_error_ret(ERROR_NOACCESS, FALSE);
    s->mi++;
    return TRUE;
}
static WINAPI BOOL tt_Module32FirstW(HANDLE h, MODULEENTRY32W_ *me) { tt::Ref r; snapshot *s = snap(h, r); if (s) s->mi = 0; return tt_Module32NextW(h, me); }
static WINAPI BOOL tt_Module32Next(HANDLE h, MODULEENTRY32_ *me)
{
    tt::Ref r; snapshot *s = snap(h, r);
    if (!s) return set_error_ret(ERROR_INVALID_HANDLE, FALSE);
    if (!me) return set_error_ret(ERROR_INVALID_PARAMETER, FALSE);
    DWORD sz = 0;
    NTSTATUS pst = 0;
    if (!tt_probe_read_val(&me->dwSize, &sz, &pst)) return set_error_ret(ERROR_NOACCESS, FALSE);
    if (sz != sizeof *me) return set_error_ret(ERROR_BAD_LENGTH, FALSE);
    if (s->mi >= s->nmods) return set_error_ret(ERROR_NO_MORE_FILES, FALSE);
    MODULEENTRY32_ out = {};
    const MODULEENTRY32W_ &w = s->mods[s->mi];
    memcpy(&out, &w, offsetof(MODULEENTRY32W_, szModule));
    out.dwSize = sizeof out;
    tt_utf16_to_acp_cut(w.szModule, tt_wcslen(w.szModule), out.szModule, sizeof out.szModule);
    tt_utf16_to_acp_cut(w.szExePath, tt_wcslen(w.szExePath), out.szExePath, sizeof out.szExePath);
    if (!tt_probe_write_range(me, sizeof *me, &pst) || !tt_probe_poke_copy(me, &out, sizeof out))
        return set_error_ret(ERROR_NOACCESS, FALSE);
    s->mi++;
    return TRUE;
}
static WINAPI BOOL tt_Module32First(HANDLE h, MODULEENTRY32_ *me) { tt::Ref r; snapshot *s = snap(h, r); if (s) s->mi = 0; return tt_Module32Next(h, me); }
static WINAPI TT_NOSP BOOL tt_Thread32Next(HANDLE h, THREADENTRY32_ *te)
{
    tt::Ref r; snapshot *s = snap(h, r);
    if (!s) return set_error_ret(ERROR_INVALID_HANDLE, FALSE);
    if (!te) return set_error_ret(ERROR_INVALID_PARAMETER, FALSE);
    DWORD sz = 0;
    NTSTATUS pst = 0;
    if (!tt_probe_read_val(&te->dwSize, &sz, &pst)) return set_error_ret(ERROR_NOACCESS, FALSE);
    if (sz != sizeof *te) return set_error_ret(ERROR_BAD_LENGTH, FALSE);
    if (s->ti >= s->nthreads) return set_error_ret(ERROR_NO_MORE_FILES, FALSE);
    if (!tt_probe_write_range(te, sizeof *te, &pst) || !tt_probe_poke_copy(te, &s->threads[s->ti], sizeof *te))
        return set_error_ret(ERROR_NOACCESS, FALSE);
    s->ti++;
    return TRUE;
}
static WINAPI BOOL tt_Thread32First(HANDLE h, THREADENTRY32_ *te) { tt::Ref r; snapshot *s = snap(h, r); if (s) s->ti = 0; return tt_Thread32Next(h, te); }

static WINAPI TT_NOSP BOOL tt_Heap32ListNext(HANDLE h, HEAPLIST32_ *hl)
{
    tt::Ref r; snapshot *s = snap(h, r);
    if (!s) return set_error_ret(ERROR_INVALID_HANDLE, FALSE);
    if (!hl) return set_error_ret(ERROR_INVALID_PARAMETER, FALSE);
    SIZE_T sz = 0;
    NTSTATUS pst = 0;
    if (!tt_probe_read_val(&hl->dwSize, &sz, &pst)) return set_error_ret(ERROR_NOACCESS, FALSE);
    if (sz != sizeof *hl) return set_error_ret(ERROR_BAD_LENGTH, FALSE);
    if (s->hi >= s->nheaps) return set_error_ret(ERROR_NO_MORE_FILES, FALSE);
    if (!tt_probe_write_range(hl, sizeof *hl, &pst) || !tt_probe_poke_copy(hl, &s->heaps[s->hi], sizeof *hl))
        return set_error_ret(ERROR_NOACCESS, FALSE);
    s->hi++;
    return TRUE;
}
static WINAPI BOOL tt_Heap32ListFirst(HANDLE h, HEAPLIST32_ *hl)
{
    tt::Ref r; snapshot *s = snap(h, r);
    if (s) s->hi = 0;
    return tt_Heap32ListNext(h, hl);
}
struct TH32_PHE_ {
    void *lpData; DWORD cbData; BYTE cbOverhead, iRegionIndex; WORD wFlags;
    union { struct { HANDLE hMem; DWORD dwReserved[3]; } Block; struct { DWORD dwCommittedSize, dwUnCommittedSize; void *lpFirstBlock, *lpLastBlock; } Region; };
};
extern "C" BOOL tt_heap_walk_internal(HANDLE heap, void *e);   /* kernel32_heap.cpp */
static BOOL heap32_step(HEAPENTRY32_ *he, DWORD pid, ULONG_PTR heap_id, bool first)
{
    if (!he) return set_error_ret(ERROR_INVALID_PARAMETER, FALSE);
    SIZE_T sz = 0;
    NTSTATUS pst = 0;
    if (!tt_probe_read_val(&he->dwSize, &sz, &pst)) return set_error_ret(ERROR_NOACCESS, FALSE);
    if (sz < sizeof *he) return set_error_ret(ERROR_INVALID_PARAMETER, FALSE);
    HEAPENTRY32_ in = {};
    if (!first && !tt_probe_read_val(he, &in, &pst)) return set_error_ret(ERROR_NOACCESS, FALSE);
    pid = tt_linux_id(pid);
    if (pid && pid != (DWORD)getpid()) return set_error_ret(tt_process_scope(pid) ? ERROR_ACCESS_DENIED : ERROR_INVALID_PARAMETER, FALSE);
    TH32_PHE_ pe = {};
    if (!first) {
        if (!in.dwAddress) return set_error_ret(ERROR_NO_MORE_FILES, FALSE);
        pe.lpData = (void *)in.dwAddress;
        pe.wFlags = in.dwFlags == 1 /* LF32_FIXED */ ? 4 /* PROCESS_HEAP_ENTRY_BUSY */ : 0;
    }
    while (tt_heap_walk_internal((HANDLE)heap_id, &pe)) {
        if (pe.wFlags & (1 /* PROCESS_HEAP_REGION */ | 2 /* PROCESS_HEAP_UNCOMMITTED_RANGE */)) continue;
        HEAPENTRY32_ out = {};
        out.dwSize = sizeof out;
        out.hHandle = (HANDLE)pe.lpData;
        out.dwAddress = (ULONG_PTR)pe.lpData;
        out.dwBlockSize = pe.cbData;
        out.dwFlags = (pe.wFlags & 4 /* PROCESS_HEAP_ENTRY_BUSY */) ? 1u /* LF32_FIXED */ : 2u /* LF32_FREE */;
        out.dwLockCount = 0;
        out.dwResvd = 0;
        out.th32ProcessID = tt_win_id(getpid());
        out.th32HeapID = heap_id;
        if (!tt_probe_write_range(he, sizeof *he, &pst) || !tt_probe_poke_copy(he, &out, sizeof out))
            return set_error_ret(ERROR_NOACCESS, FALSE);
        return TRUE;
    }
    if (tt_get_last_error() == ERROR_NO_MORE_ITEMS) tt_set_last_error(ERROR_NO_MORE_FILES);
    return FALSE;
}
static WINAPI BOOL tt_Heap32First(HEAPENTRY32_ *he, DWORD pid, ULONG_PTR heap_id)
{
    return heap32_step(he, pid, heap_id, true);
}
static WINAPI BOOL tt_Heap32Next(HEAPENTRY32_ *he)
{
    if (!he) return set_error_ret(ERROR_INVALID_PARAMETER, FALSE);
    HEAPENTRY32_ in = {};
    NTSTATUS pst = 0;
    if (!tt_probe_read_val(he, &in, &pst)) return set_error_ret(ERROR_NOACCESS, FALSE);
    if (in.dwSize < sizeof *he) return set_error_ret(ERROR_INVALID_PARAMETER, FALSE);
    return heap32_step(he, in.th32ProcessID, in.th32HeapID, false);
}
static WINAPI BOOL tt_Toolhelp32ReadProcessMemory(DWORD pid, const void *base, void *buf, SIZE_T size, SIZE_T *nread)
{
    typedef BOOL (WINAPI *rpm_t)(HANDLE, const void *, void *, SIZE_T, SIZE_T *);
    K32(rpm, rpm_t, "ReadProcessMemory");
    if (!rpm) return set_error_ret(ERROR_INVALID_FUNCTION, FALSE);
    if (!pid || (DWORD)tt_linux_id(pid) == tt_self_pid()) return rpm((HANDLE)(LONG_PTR)-1, base, buf, size, nread);
    typedef HANDLE (WINAPI *op_t)(DWORD, BOOL, DWORD);
    K32(op, op_t, "OpenProcess");
    HANDLE hp = op ? op(0x0010 /* PROCESS_VM_READ */, FALSE, pid) : NULL;
    if (!hp) return FALSE;
    tt::Ref hp_obj = tt::handle(hp, TT_OBJ_PROCESS);
    BOOL ok = rpm(hp, base, buf, size, nread);
    DWORD err = ok ? 0 : tt_get_last_error();
    if (hp_obj) tt_handle_close_if(hp, hp_obj.get());
    if (!ok) tt_set_last_error(err);
    return ok;
}

/* a thread handle's granted rights (util/handle_rights.h; 0: all) with the generic ones mapped as Windows' thread type */
DWORD tt_thread_rights(DWORD a)
{
    if (a & (0x10000000 /* GENERIC_ALL */ | 0x02000000 /* MAXIMUM_ALLOWED */) || (a & 0x1FFFFF) == 0x1FFFFF) return 0;
    DWORD r = a & 0x001FFFFF;
    if (a & 0x80000000) r |= 0x20048;    /* GENERIC_READ: READ_CONTROL, GET_CONTEXT, QUERY_INFORMATION */
    if (a & 0x40000000) r |= 0x20437;    /* GENERIC_WRITE: TERMINATE, SUSPEND_RESUME, ALERT, SET_CONTEXT, SET_(LIMITED_)INFORMATION */
    if (a & 0x20000000) r |= 0x121800;   /* GENERIC_EXECUTE: SYNCHRONIZE, QUERY_LIMITED_INFORMATION, RESUME */
    if (r & 0x40) r |= 0x800;
    if (r & 0x20) r |= 0x400;
    if (r & 0x2) r |= 0x1000;   /* THREAD_SUSPEND_RESUME implies THREAD_RESUME (RUN30 sweep474: 2 -> ok(1002)) */
    return r | TT_PROCESS_ACCESS_TRACKED;
}
/* OpenThread: a new handle to an existing thread (of this process, or of another Titania process: with the rights asked
 * for, which its suspend/context/terminate calls check; review 157 L4) */
static WINAPI HANDLE tt_OpenThread(DWORD access, BOOL inherit, DWORD tid)
{
    extern tt_object *tt_thread_object_by_id(DWORD tid);   /* process.cpp: running threads, and ended ones whose object still exists */
    extern DWORD tt_object_open_check(tt_object *o, DWORD desired, DWORD *granted_out);
    extern DWORD tt_rthread_open_check(HANDLE h, DWORD desired, DWORD *rights);
    extern bool tt_open_thread_mic(pid_t pid, DWORD *rights, bool max, DWORD explicit_rights);
    tid = tt_linux_id(tid);
    tt_object *obj = tt_thread_object_by_id(tid);
    if (!obj) {
        /* a thread of another Titania process (a debugger, a crash reporter's dump, an injector): the process its id
         * belongs to answers for it (hbroker HB_TTHREAD) */
        pid_t owner;
        tt_scope scope = tt_thread_scope(tid, &owner);
        if (scope == TT_SCOPE_HOST) { tt_set_last_nt_error((NTSTATUS)0xC0000022); return NULL; }
        if (scope == TT_SCOPE_NONE || owner == getpid()) { tt_set_last_nt_error((NTSTATUS)0xC000000B /* STATUS_INVALID_CID */); return NULL; }
        if ((access & 0x01000000u /* ACCESS_SYSTEM_SECURITY */) && !tt_privilege_enabled(8 /* SeSecurityPrivilege */)) {
            tt_set_last_nt_error((NTSTATUS)0xC0000061 /* STATUS_PRIVILEGE_NOT_HELD */);
            return NULL;
        }
        if (!access || (access & 0x0CE00000u)) { tt_set_last_nt_error((NTSTATUS)0xC0000022); return NULL; }
        DWORD rights = tt_thread_rights(access);
        if (access & 0x01000000u) rights = (rights ? rights : (0x001FFFFFu | TT_PROCESS_ACCESS_TRACKED)) | 0x01000000u;
        const bool max = (access & 0x02000000u /* MAXIMUM_ALLOWED */) != 0;
        DWORD exp_rights = 0;
        if (max) {
            DWORD non_max = access & ~0x02000000u;
            exp_rights = non_max & 0x011FFFFFu;
            if (non_max & 0x80000000u) exp_rights |= 0x00020048u;
            if (non_max & 0x40000000u) exp_rights |= 0x00020437u;
            if (non_max & 0x20000000u) exp_rights |= 0x00121800u;
            if (non_max & 0x10000000u) exp_rights |= 0x001FFFFFu;
        }
        if (tt_access_limited() && !tt_open_thread_mic(owner, &rights, max, exp_rights)) {
            tt_set_last_nt_error((NTSTATUS)0xC0000022);
            return NULL;
        }
        extern HANDLE tt_rthread_open_access(DWORD pid, DWORD tid, DWORD access, bool inherit = false, const void *sa = nullptr);
        HANDLE h = tt_rthread_open_access((DWORD)owner, tid, rights, inherit != 0, nullptr);
        if (!h) {
            const DWORD e = tt_get_last_error();
            tt_set_last_nt_error(e == ERROR_ACCESS_DENIED ? (NTSTATUS)0xC0000022 : e == ERROR_NOT_ENOUGH_MEMORY ? (NTSTATUS)0xC0000017
                                                                                 : (NTSTATUS)0xC000000B /* STATUS_INVALID_CID */);
            return NULL;
        }
        tt::Ref pinned = tt::handle(h, TT_OBJ_THREAD);
        const DWORD before = rights;
        if (DWORD e = tt_rthread_open_check(h, access, &rights)) {   /* bug: its descriptor was not asked */
            if (pinned) tt_handle_close_if(h, pinned.get());
            tt_set_last_nt_error(e == 1314 ? (NTSTATUS)0xC0000061 : (NTSTATUS)0xC0000022);
            return NULL;
        }
        if (rights != before) tt_handle_set_access(h, rights);
        return h;
    }
    if (!access) { tt_object_release(obj); tt_set_last_nt_error((NTSTATUS)0xC0000022); return NULL; }
    DWORD granted_sd = 0;
    if (DWORD se = tt_object_open_check(obj, access, &granted_sd)) {
        tt_object_release(obj);
        tt_set_last_nt_error(se == 1314 ? (NTSTATUS)0xC0000061 : (NTSTATUS)0xC0000022);
        return NULL;
    }
    DWORD rights = (access & 0x02000000u) && granted_sd
        ? (granted_sd == 0x001FFFFFu ? 0 : (granted_sd | TT_PROCESS_ACCESS_TRACKED))
        : tt_thread_rights(access);
    if (!(access & 0x02000000u)) {
        DWORD cur = rights ? (rights & 0x001FFFFFu) : 0x001FFFFFu;
        DWORD stripped = cur & 0x000C0000u & ~granted_sd;
        if (stripped) rights = (cur & ~stripped) | TT_PROCESS_ACCESS_TRACKED;
    }
    if (access & 0x01000000u) rights = (rights ? rights : (0x001FFFFFu | TT_PROCESS_ACCESS_TRACKED)) | 0x01000000u;
    extern HANDLE tt_handle_alloc_flags_access(tt_object *o, uint8_t flags, DWORD access);
    HANDLE h = tt_handle_alloc_flags_access(obj, inherit ? 1u : 0u, rights);
    if (!h) { tt_object_release(obj); tt_set_last_nt_error((NTSTATUS)0xC0000017); return NULL; }   /* the handle table is full (bug: the reference leaked) */
    return h;
}

/* ------------------------------------------------------------------ psapi (K32*) */

/* The rights Windows 11 26100 asks for (run17 sweep212 q1440.limited.*): one of `query`, and `read`. bug: PROCESS_QUERY_LIMITED_INFORMATION was never enough */
static WINAPI TT_NOSP bool psapi_check_proc(HANDLE p, DWORD query = 0x1400 /* PROCESS_QUERY_(LIMITED_)INFORMATION */, DWORD read = 0x10 /* PROCESS_VM_READ */)
{
    if (p == (HANDLE)(LONG_PTR)-1) return true;
    DWORD granted; tt::Ref o = tt_ref_rights(p, TT_OBJ_PROCESS, &granted);
    if (!o) { tt_set_last_nt_error((NTSTATUS)0xC0000008u /* STATUS_INVALID_HANDLE */); return false; }
    if (granted && (!(granted & query) || (granted & read) != read)) {
        tt_set_last_error(ERROR_ACCESS_DENIED);
        return false;
    }
    return true;
}
static bool psapi_is_remote(HANDLE p, DWORD *pid_out = nullptr)
{
    if (p == (HANDLE)(LONG_PTR)-1) return false;
    tt::Ref o = tt::handle(p, TT_OBJ_PROCESS);
    if (!o || tt_process_is_self(o.get())) return false;
    if (pid_out) *pid_out = (DWORD)o->u.process.pid;
    return true;
}
static const remote_mod *psapi_find_remote_mod(const std::vector<remote_mod> &rmods, HMODULE h)
{
    if (!h) return rmods.empty() ? nullptr : &rmods[0];
    for (const auto &rm : rmods) if (rm.me.hModule == h) return &rm;
    return nullptr;
}
#ifdef __x86_64__
/* Win11 26100 64-bit WoW64 host layer modules visible to 64-bit PSAPI callers inspecting a 32-bit process. */
static void psapi_wow64_host_mods(DWORD pid, std::vector<remote_mod> &out, bool *ntdll_live_out)
{
    static const char *const names[] = {
        "ntdll.dll", "wow64.dll", "wow64base.dll", "wow64win.dll", "wow64con.dll", "wow64cpu.dll"
    };
    uintptr_t nt_base = 0;
    DWORD nt_size = 0;
    void *nt_entry = nullptr;
    {
        tt::ModListRead rd;
        TT_FOR_EACH_MODULE(m) {
            if (!strcasecmp(m->name, "ntdll.dll") && (uintptr_t)m->base >= UINT64_C(0x100000000)) {
                nt_base = (uintptr_t)m->base;
                nt_size = (DWORD)m->size;
                nt_entry = m->entry;
                break;
            }
        }
    }
    if (ntdll_live_out) *ntdll_live_out = (nt_base != 0);
    const uintptr_t synth_base = UINT64_C(0x7FF000100000);
    for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        remote_mod rm = {};
        MODULEENTRY32W_ &m = rm.me;
        m.dwSize = sizeof m;
        m.th32ModuleID = 1;
        m.th32ProcessID = tt_win_id(pid);
        m.GlblcntUsage = m.ProccntUsage = 0xFFFF;
        uintptr_t base = (i == 0 && nt_base) ? nt_base : (synth_base + i * UINT64_C(0x100000));
        if (i > 0 && base == nt_base) base += UINT64_C(0x1000000);
        m.modBaseAddr = (BYTE *)base;
        m.modBaseSize = (i == 0 && nt_size) ? nt_size : 0x60000u;
        m.hModule = (HMODULE)base;
        rm.entry_point = (i == 0 && nt_entry) ? nt_entry : (void *)(base + 0x1000u);
        wide_from_ascii(m.szModule, names[i], 256);
        char full[260];
        snprintf(full, sizeof full, "C:\\windows\\system32\\%s", names[i]);
        wide_from_ascii(m.szExePath, full, 260);
        out.push_back(rm);
    }
}
extern "C" void tt_k32_enum_wow64_host_modules(DWORD pid, void (*cb)(void *ctx, DWORD64 base, DWORD size, const WCHAR *wpath), void *ctx)
{
    if (!cb) return;
    std::vector<remote_mod> w64;
    psapi_wow64_host_mods(pid, w64);
    for (const auto &rm : w64)
        cb(ctx, (DWORD64)(uintptr_t)rm.me.modBaseAddr, rm.me.modBaseSize, rm.me.szExePath);
}
static bool still_there(int pidfd);
bool tt_k32_wow64_host_mod_at(HANDLE p, pid_t pid, const void *addr,
                              uintptr_t *base_out, SIZE_T *size_out,
                              WCHAR *wpath_out, size_t wpath_cap,
                              void *mbi_out)
{
    extern int tt_process_is_32bit(HANDLE h);
    uintptr_t a = (uintptr_t)addr;
    if (a < UINT64_C(0x100000000) || tt_process_is_32bit(p) <= 0) return false;
    if (p != (HANDLE)(LONG_PTR)-1) {
        tt::Ref o = tt::handle(p, TT_OBJ_PROCESS);
        if (!o || !still_there(o->u.process.pidfd)) return false;
    }
    std::vector<remote_mod> w64;
    bool ntdll_live = false;
    psapi_wow64_host_mods((DWORD)pid, w64, &ntdll_live);
    for (size_t i = 0; i < w64.size(); i++) {
        uintptr_t base = (uintptr_t)w64[i].me.modBaseAddr;
        SIZE_T msz = (SIZE_T)w64[i].me.modBaseSize;
        if (a < base || a - base >= msz) continue;
        if (base_out) *base_out = base;
        if (size_out) *size_out = msz;
        if (wpath_out && wpath_cap) {
            size_t len = tt_wcslen(w64[i].me.szExePath);
            if (len >= wpath_cap) len = wpath_cap - 1;
            memcpy(wpath_out, w64[i].me.szExePath, len * sizeof(WCHAR));
            wpath_out[len] = 0;
        }
        if (mbi_out) {
            struct MBI_ { void *BaseAddress, *AllocationBase; DWORD AllocationProtect; TT_PAD64(pad0) SIZE_T RegionSize; DWORD State, Protect, Type; TT_PAD64(pad1) };
            DWORD vq_err = 0;
            if (!(i == 0 && ntdll_live && tt_virtual_query(addr, mbi_out, sizeof(MBI_), &vq_err))) {
                MBI_ m = {};
                uintptr_t pg = a & ~(uintptr_t)0xFFF;
                m.BaseAddress = (void *)pg;
                m.AllocationBase = (void *)base;
                m.AllocationProtect = 0x80 /* PAGE_EXECUTE_WRITECOPY */;
                m.State = 0x1000 /* MEM_COMMIT */;
                m.Type = 0x1000000 /* MEM_IMAGE */;
                if (pg < base + 0x1000u) {
                    m.RegionSize = msz < 0x1000u ? msz : 0x1000u;
                    m.Protect = 0x02 /* PAGE_READONLY */;
                } else {
                    m.RegionSize = (base + msz) - pg;
                    m.Protect = 0x20 /* PAGE_EXECUTE_READ */;
                }
                memcpy(mbi_out, &m, sizeof m);
            }
        }
        return true;
    }
    return false;
}
static void wow64_build_pe64_hdr(uint8_t hdr[0x1000], uint64_t image_base, uint32_t image_size)
{
    memset(hdr, 0, 0x1000);
    auto put16 = [&](size_t off, uint16_t v) { memcpy(hdr + off, &v, 2); };
    auto put32 = [&](size_t off, uint32_t v) { memcpy(hdr + off, &v, 4); };
    auto put64 = [&](size_t off, uint64_t v) { memcpy(hdr + off, &v, 8); };
    put16(0x00, 0x5A4Du);             /* MZ */
    put32(0x3C, 0x80u);               /* e_lfanew */
    memcpy(hdr + 0x80, "PE\0\0", 4);
    put16(0x84, 0x8664u);             /* IMAGE_FILE_MACHINE_AMD64 */
    put16(0x86, 1u);                  /* NumberOfSections */
    put32(0x88, 0x67000000u);         /* TimeDateStamp */
    put16(0x94, 0xF0u);               /* SizeOfOptionalHeader */
    put16(0x96, 0x2022u);             /* EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE | DLL */
    put16(0x98, 0x020Bu);             /* PE32+ Magic */
    put32(0xA8, 0x1000u);             /* AddressOfEntryPoint */
    put64(0xB0, image_base);          /* ImageBase */
    put32(0xB8, 0x1000u);             /* SectionAlignment */
    put32(0xBC, 0x200u);              /* FileAlignment */
    put16(0xC0, 10u);                 /* MajorOperatingSystemVersion */
    put16(0xC8, 10u);                 /* MajorSubsystemVersion */
    put32(0xD0, image_size);          /* SizeOfImage */
    put32(0xD4, 0x1000u);             /* SizeOfHeaders */
    put16(0xDC, 3u);                  /* Subsystem = CUI */
    put64(0xE0, 0x40000u);            /* SizeOfStackReserve */
    put64(0xE8, 0x1000u);             /* SizeOfStackCommit */
    put64(0xF0, 0x100000u);           /* SizeOfHeapReserve */
    put64(0xF8, 0x1000u);             /* SizeOfHeapCommit */
    put32(0x104, 16u);                /* NumberOfRvaAndSizes */
    memcpy(hdr + 0x188, ".text", 5);
    put32(0x190, image_size > 0x1000u ? image_size - 0x1000u : 0x1000u);
    put32(0x194, 0x1000u);            /* VirtualAddress */
    put32(0x198, 0x1000u);            /* SizeOfRawData */
    put32(0x19C, 0x1000u);            /* PointerToRawData */
    put32(0x1AC, 0x60000020u);        /* CODE | EXECUTE | READ */
}
static bool wow64_host_rpm(HANDLE p, pid_t pid, const void *addr, void *buf, SIZE_T n, ssize_t *got_out, int *err_out)
{
    extern int tt_process_is_32bit(HANDLE h);
    uintptr_t a = (uintptr_t)addr;
    if (a < UINT64_C(0x100000000) || n > ~(uintptr_t)0 - a || tt_process_is_32bit(p) <= 0) return false;
    std::vector<remote_mod> w64;
    bool ntdll_live = false;
    psapi_wow64_host_mods((DWORD)pid, w64, &ntdll_live);
    for (size_t i = 0; i < w64.size(); i++) {
        uintptr_t base = (uintptr_t)w64[i].me.modBaseAddr;
        size_t msz = (size_t)w64[i].me.modBaseSize;
        if (a < base || a - base >= msz) continue;
        size_t off = a - base;
        size_t avail = msz - off;
        size_t take = n <= avail ? n : avail;
        if (i == 0 && ntdll_live) {
            /* Live 64-bit ntdll.dll mapped in this x64 process shares the exact Win11 PE64 layout */
            struct iovec lv = { buf, take }, rv = { (void *)a, take };
            ssize_t r = process_vm_readv(getpid(), &lv, 1, &rv, 1, 0);
            *got_out = r;
            if (r < 0) *err_out = errno;
            return true;
        }
        /* Copy via process_vm_writev(getpid(), ...) so bad/PAGE_GUARD/concurrently-unmapped guest buf
         * never faults and never strips PAGE_GUARD before tt_ReadProcessMemory's single check. */
        constexpr size_t hdr_sz = 0x1000;
        std::unique_ptr<uint8_t[]> hdr;
        if (off < hdr_sz) {
            hdr.reset(new (std::nothrow) uint8_t[hdr_sz]);
            if (!hdr) { *got_out = -1; *err_out = ENOMEM; return true; }
            wow64_build_pe64_hdr(hdr.get(), base, (uint32_t)msz);
        }
        static const uint8_t zero_page[0x1000] = {};
        size_t done_b = 0;
        while (done_b < take) {
            size_t cur_off = off + done_b;
            const uint8_t *src = cur_off < hdr_sz ? (hdr.get() + cur_off) : zero_page;
            size_t chunk = cur_off < hdr_sz
                ? std::min<size_t>(take - done_b, hdr_sz - cur_off)
                : std::min<size_t>(take - done_b, sizeof zero_page);
            struct iovec li = { (void *)src, chunk }, ri = { (uint8_t *)buf + done_b, chunk };
            ssize_t w = process_vm_writev(getpid(), &li, 1, &ri, 1, 0);
            if (w <= 0) {
                if (!done_b) { *got_out = w; *err_out = errno; return true; }
                break;
            }
            done_b += (size_t)w;
            if ((size_t)w < chunk) break;
        }
        *got_out = (ssize_t)done_b;
        return true;
    }
    return false;
}
static void psapi_normalize_wow64_dll_path(WCHAR *path)
{
    /* In a Win11 WoW64 process, 32-bit DLLs loaded via FS redirection appear under system32, not SysWOW64. */
    static const char pfx[] = "c:\\windows\\syswow64\\";
    static const char16_t rep[] = u"C:\\windows\\system32\\";
    for (size_t i = 0; i < 20; i++) {
        WCHAR c = path[i];
        if (!c) return;
        if (c >= 'A' && c <= 'Z') c = (WCHAR)(c + 32);
        if (c != (WCHAR)(unsigned char)pfx[i]) return;
    }
    memcpy(path, rep, 20 * sizeof(WCHAR));
}
#endif
/* VirtualQueryEx's question to another process: 0 or the Win32 error. A 32-bit one goes on above its own end for a 64-bit
 * program (Win11 26100, RUN22 sweep346 other.*: reserved from there on, free behind the last module, the end at
 * 7FFFFFFF0000): up to its 64-bit modules one reserved region (that it ends at the first one is inferred), then free
 * regions between them. Bug: the walk ended at 7FFF0000, before the modules EnumProcessModulesEx lists */
DWORD tt_vm_query_other(pid_t pid, uintptr_t a, tt_vm_mbi *v)
{
    uint64_t beyond = 0;
    if (DWORD e = tt_hbroker_vm(pid, TT_VM_QUERY, a, 0, TT_64, 0, 0, &beyond, v)) return e;
#ifdef __x86_64__
    if (beyond != 2) return 0;
    std::vector<remote_mod> mods;
    psapi_wow64_host_mods((DWORD)pid, mods);
    uint64_t next = v->base + v->size;
    bool behind = false;
    for (const remote_mod &m : mods) {
        const uint64_t b = (uintptr_t)m.me.modBaseAddr;
        if (b <= v->base) behind = true; else if (b < next) next = b;
    }
    v->size = next - v->base;
    if (behind) { v->alloc_base = 0; v->alloc_prot = 0; v->state = 0x10000 /* MEM_FREE */; v->protect = 0x01; v->type = 0; }
#endif
    return 0;
}
static WINAPI DWORD tt_K32GetModuleBaseNameW(HANDLE p, HMODULE h, WCHAR *buf, DWORD len)
{
    if (!psapi_check_proc(p, h ? 0x400 /* (recorded only without a module) */ : 0x1400)) return 0;
    std::u16string name;
    DWORD rpid = 0;
    bool found = false;
    if (psapi_is_remote(p, &rpid)) {
        std::vector<remote_mod> rmods;
        DWORD err = ERROR_ACCESS_DENIED;
        if (!collect_remote_modules_h(p, rpid, rmods, &err) && !psapi_find_remote_mod(rmods, h)) return set_error_ret(err, 0);
        const remote_mod *rm = psapi_find_remote_mod(rmods, h);
#ifdef __x86_64__
        std::vector<remote_mod> w64;
        if (!rm && h) {
            extern int tt_process_is_32bit(HANDLE h);
            if (tt_process_is_32bit(p) > 0) {
                psapi_wow64_host_mods(rpid, w64);
                rm = psapi_find_remote_mod(w64, h);
            }
        }
#endif
        if (rm) {
            const WCHAR *bn = rm->me.szModule[0] ? rm->me.szModule : base_name(rm->me.szExePath);
            name.assign((const char16_t *)bn);
            found = true;
        }
    } else {
        auto copy_base = [&](tt_module *m) -> bool {
            if (!m) return false;
            std::u16string ldr_s;
            if (m->ldr && peek_ldr_ustr(&m->ldr->BaseDllName, ldr_s)) {
                name = std::move(ldr_s);
            } else if (m->ldr && peek_ldr_ustr(&m->ldr->FullDllName, ldr_s)) {
                name.assign((const char16_t *)base_name((const WCHAR *)ldr_s.c_str()));
            } else if (m->win_path) {
                name.assign((const char16_t *)base_name(m->win_path));
            } else {
                WCHAR tmp[256];
                wide_from_ascii(tmp, m->name, 256);
                name.assign((const char16_t *)tmp);
            }
            return true;
        };
        void *target = h ? (void *)h : live_peb_image_base();
        found = target ? tt::with_module_by_addr(target, copy_base) : copy_base(tt_main_module);
    }
    if (!found) return set_error_ret(ERROR_INVALID_HANDLE, 0);
    size_t l = name.size();
    if (!len) return 0;
    if (!buf) return set_error_ret(ERROR_INVALID_PARAMETER, 0);
    const size_t cp = l >= len ? (size_t)(len - 1) : l;
    size_t bytes = 0;
    if (!tt::checked_mul(cp + 1, sizeof(WCHAR), &bytes) || !tt_mem_writable(buf, bytes))
        return set_error_ret(ERROR_NOACCESS, 0);
    const WCHAR nul = 0;
    if ((cp && !tt_poke_copy(buf, name.c_str(), cp * sizeof(WCHAR))) ||
        !tt_poke_copy(buf + cp, &nul, sizeof(WCHAR)))
        return set_error_ret(ERROR_NOACCESS, 0);
    return l >= len ? len : (DWORD)l;
}
static WINAPI DWORD tt_K32GetModuleBaseNameA(HANDLE p, HMODULE h, char *buf, DWORD len)
{
    WCHAR w_sbo[256];
    std::unique_ptr<WCHAR[]> w_dyn;
    WCHAR *w = w_sbo;
    DWORD cap = 256;
    DWORD n = tt_K32GetModuleBaseNameW(p, h, w, cap);
    while (n >= cap && cap < UINT32_MAX) {
        DWORD next_cap = cap <= UINT32_MAX / 2u ? cap * 2u : UINT32_MAX;
        size_t bytes = 0;
        if (!tt::checked_mul((size_t)next_cap, sizeof(WCHAR), &bytes) || !tt::can_alloc_hw(bytes))
            return set_error_ret(ERROR_NOT_ENOUGH_MEMORY, 0);
        w_dyn.reset(new (std::nothrow) WCHAR[next_cap]);
        if (!w_dyn) return set_error_ret(ERROR_NOT_ENOUGH_MEMORY, 0);
        w = w_dyn.get();
        cap = next_cap;
        n = tt_K32GetModuleBaseNameW(p, h, w, cap);
    }
    if (!n) {
        if (!len && tt_get_last_error() == ERROR_INVALID_HANDLE)
            tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    if (!len) return set_error_ret(ERROR_INVALID_PARAMETER, 0);
    if (!buf) return set_error_ret(ERROR_INVALID_PARAMETER, 0);
    char *u = tt_w2acp(w, -1);
    if (!u) return set_error_ret(ERROR_NOT_ENOUGH_MEMORY, 0);
    const size_t l = strlen(u);
    const size_t cp = l >= len ? (size_t)(len - 1) : l;
    const char nul = 0;
    if (!tt_mem_writable(buf, cp + 1) ||
        (cp && !tt_poke_copy(buf, u, cp)) ||
        !tt_poke_copy(buf + cp, &nul, 1)) {
        free(u);
        return set_error_ret(ERROR_NOACCESS, 0);
    }
    free(u);
    return l >= len ? len : (DWORD)l;
}
static DWORD psapi_module_filename_w(HANDLE p, HMODULE h, WCHAR *buf, DWORD len)
{
    DWORD rpid = 0;
    if (psapi_is_remote(p, &rpid)) {
        if (!h) {   /* another process's main image (also called with PROCESS_QUERY_LIMITED_INFORMATION) */
            extern WCHAR *tt_image_of_handle(HANDLE process, bool native, DWORD *err);
            WCHAR *img = tt_image_of_handle(p, false, nullptr);
            if (img) {
                size_t n = tt_wcslen(img);
                if (!len) { free(img); return 0; }
                if (!buf) { free(img); return set_error_ret(ERROR_INVALID_PARAMETER, 0); }
                if (n >= len) n = len - 1;
                memcpy(buf, img, n * 2); buf[n] = 0; free(img);
                return (DWORD)n;
            }
        }
        std::vector<remote_mod> rmods;
        DWORD err = ERROR_ACCESS_DENIED;
        if (!collect_remote_modules_h(p, rpid, rmods, &err) && !psapi_find_remote_mod(rmods, h)) return set_error_ret(err, 0);
        const remote_mod *rm = psapi_find_remote_mod(rmods, h);
        bool is_non_main_32 = false;
#ifdef __x86_64__
        extern int tt_process_is_32bit(HANDLE h);
        int is32 = tt_process_is_32bit(p);
        std::vector<remote_mod> w64;
        if (rm && is32 > 0 && !rmods.empty() && rm != &rmods[0]) is_non_main_32 = true;
        if (!rm && h && is32 > 0) {
            psapi_wow64_host_mods(rpid, w64);
            rm = psapi_find_remote_mod(w64, h);
        }
#endif
        if (!rm || !rm->me.szExePath[0]) return set_error_ret(ERROR_INVALID_HANDLE, 0);
        WCHAR pbuf[260];
        copy_wstr(pbuf, rm->me.szExePath, 260);
#ifdef __x86_64__
        if (is_non_main_32) psapi_normalize_wow64_dll_path(pbuf);
#else
        (void)is_non_main_32;
#endif
        size_t n = tt_wcslen(pbuf);
        if (!len) return 0;
        if (!buf) return set_error_ret(ERROR_INVALID_PARAMETER, 0);
        if (n >= len) n = len - 1;
        memcpy(buf, pbuf, n * 2); buf[n] = 0;
        return (DWORD)n;
    }
    typedef DWORD (WINAPI *gmfn_fn)(HMODULE, WCHAR *, DWORD);
    K32(gmfn, gmfn_fn, "GetModuleFileNameW");
    DWORD n = gmfn ? gmfn(h, buf, len) : 0;
    /* psapi walks the target's loader list: a module that is not in it is a bad handle, not ERROR_MOD_NOT_FOUND */
    if (!n && tt_get_last_error() == ERROR_MOD_NOT_FOUND) tt_set_last_error(ERROR_INVALID_HANDLE);
    return n;
}
static WINAPI DWORD tt_K32GetModuleFileNameExW(HANDLE p, HMODULE h, WCHAR *buf, DWORD len)
{
    if (!len) { tt_set_last_nt_error((NTSTATUS)0xC0000023u /* STATUS_BUFFER_TOO_SMALL */); return 0; }
    if (!psapi_check_proc(p, h ? 0x400 : 0x1400, h ? 0x10 : 0)) return 0;
    DWORD saved = tt_get_last_error();
    WCHAR w_sbo[512];
    std::unique_ptr<WCHAR[]> w_dyn;
    WCHAR *w = w_sbo;
    DWORD cap = 512;
    DWORD n = psapi_module_filename_w(p, h, w, cap);
    while (n >= cap - 1 && cap <= len && cap < UINT32_MAX) {
        DWORD next_cap = cap <= UINT32_MAX / 2u ? cap * 2u : UINT32_MAX;
        if (len < UINT32_MAX && next_cap > len + 1u) next_cap = len + 1u;
        size_t bytes = 0;
        if (!tt::checked_mul((size_t)next_cap, sizeof(WCHAR), &bytes) || !tt::can_alloc_hw(bytes))
            return set_error_ret(ERROR_NOT_ENOUGH_MEMORY, 0);
        w_dyn.reset(new (std::nothrow) WCHAR[next_cap]);
        if (!w_dyn) return set_error_ret(ERROR_NOT_ENOUGH_MEMORY, 0);
        w = w_dyn.get();
        cap = next_cap;
        n = psapi_module_filename_w(p, h, w, cap);
    }
    if (!n) return 0;
    if (!buf || !tt_mem_writable(buf, (size_t)std::min<DWORD>(n + 1, len) * sizeof(WCHAR)))
        return set_error_ret(buf ? ERROR_NOACCESS : ERROR_INVALID_PARAMETER, 0);
    DWORD cp = n < len ? n : len - 1;
    if (cp) memcpy(buf, w, (size_t)cp * sizeof(WCHAR));
    buf[cp] = 0;
    tt_set_last_error(saved);
    return n < len ? n : len;
}
static WINAPI DWORD tt_K32GetModuleFileNameExA(HANDLE p, HMODULE h, char *buf, DWORD len)
{
    if (!len) { tt_set_last_nt_error((NTSTATUS)0xC0000023u /* STATUS_BUFFER_TOO_SMALL */); return 0; }
    if (!psapi_check_proc(p, h ? 0x400 : 0x1400, h ? 0x10 : 0)) return 0;
    DWORD saved = tt_get_last_error();
    WCHAR w_sbo[512];
    std::unique_ptr<WCHAR[]> w_dyn;
    WCHAR *w = w_sbo;
    DWORD cap = 512;
    DWORD n = psapi_module_filename_w(p, h, w, cap);
    while (n >= cap - 1 && cap < UINT32_MAX) {
        DWORD next_cap = cap <= UINT32_MAX / 2u ? cap * 2u : UINT32_MAX;
        size_t bytes = 0;
        if (!tt::checked_mul((size_t)next_cap, sizeof(WCHAR), &bytes) || !tt::can_alloc_hw(bytes))
            return set_error_ret(ERROR_NOT_ENOUGH_MEMORY, 0);
        w_dyn.reset(new (std::nothrow) WCHAR[next_cap]);
        if (!w_dyn) return set_error_ret(ERROR_NOT_ENOUGH_MEMORY, 0);
        w = w_dyn.get();
        cap = next_cap;
        n = psapi_module_filename_w(p, h, w, cap);
    }
    if (!n) return 0;
    if (!buf) return set_error_ret(ERROR_INVALID_PARAMETER, 0);
    char *u = tt_w2acp(w, -1);
    if (!u) return set_error_ret(ERROR_NOT_ENOUGH_MEMORY, 0);
    size_t l = strlen(u);
    size_t cp = l < (size_t)len ? l : (size_t)(len - 1);
    if (!tt_mem_writable(buf, cp + 1)) { free(u); return set_error_ret(ERROR_NOACCESS, 0); }
    if (cp) memcpy(buf, u, cp);
    buf[cp] = 0;
    free(u);
    tt_set_last_error(saved);
    return l < (size_t)len ? (DWORD)l : len;
}
/* GetProcessImageFileName: the NT name ("\Device\HarddiskVolumeN\..."), as NtQueryInformationProcess(ProcessImageFileName)
 * and QueryDosDevice name the drive (bug, review 136 F1: the DOS name); too small a buffer: 0, ERROR_INSUFFICIENT_BUFFER */
static __attribute__((noinline)) DWORD get_proc_image_filename_via_nt(void *fn, HANDLE p, WCHAR *buf, DWORD len)
{
    DWORD saved = tt_get_last_error();
    tt::GuestScratch<ULONG> ret_len;
    if (!ret_len) return set_error_ret(ERROR_NOT_ENOUGH_MEMORY, 0);
    ULONG cap = (ULONG)sizeof(UNICODE_STRING) + 1024u;
    uint8_t *qbuf = (uint8_t *)tt_heap_alloc(cap, true);
    if (!qbuf) return set_error_ret(ERROR_NOT_ENOUGH_MEMORY, 0);
    tt::UnwindUndo qbuf_undo(qbuf, tt_heap_free);
    *ret_len.get() = 0;
    NTSTATUS st = tt_hooked_nt(fn, p, 27 /* ProcessImageFileName */, qbuf, cap, ret_len.get());
    for (int tries = 0; tries < 4 && st == (NTSTATUS)0xC0000004 && *ret_len.get() > cap; tries++) {
        ULONG next_cap = *ret_len.get();
        uint8_t *nbuf = (uint8_t *)tt_heap_alloc(next_cap, true);
        if (!nbuf) { qbuf_undo.end(); tt_heap_free(qbuf); return set_error_ret(ERROR_NOT_ENOUGH_MEMORY, 0); }
        qbuf_undo.held(nbuf);
        tt_heap_free(qbuf);
        qbuf = nbuf;
        cap = next_cap;
        st = tt_hooked_nt(fn, p, 27 /* ProcessImageFileName */, qbuf, cap, ret_len.get());
    }
    qbuf_undo.end();
    if (st < 0) { tt_heap_free(qbuf); tt_set_last_nt_error(st); return 0; }
    UNICODE_STRING us = {};
    memcpy(&us, qbuf, sizeof us);
    size_t n = us.Length / 2u;
    if (!buf || n >= len) { tt_heap_free(qbuf); return set_error_ret(ERROR_INSUFFICIENT_BUFFER, 0); }
    if (!tt_mem_writable(buf, (n + 1) * sizeof(WCHAR))) { tt_heap_free(qbuf); return set_error_ret(ERROR_NOACCESS, 0); }
    std::u16string staged;
    if (n && us.Buffer && tt_mem_readable(us.Buffer, n * 2u)) {
        if (!tt::try_str_reset_resize(staged, n)) { tt_heap_free(qbuf); return set_error_ret(ERROR_NOT_ENOUGH_MEMORY, 0); }
        if (!tt_peek_copy(&staged[0], us.Buffer, n * 2u)) { staged.clear(); n = 0; }
    } else {
        n = 0;
    }
    if (!tt_poke_copy(buf, staged.c_str(), (n + 1) * sizeof(WCHAR))) { tt_heap_free(qbuf); return set_error_ret(ERROR_NOACCESS, 0); }
    tt_heap_free(qbuf);
    tt_set_last_error(saved);
    return (DWORD)n;
}
static WINAPI DWORD tt_K32GetProcessImageFileNameW(HANDLE p, WCHAR *buf, DWORD len)
{
    static void *s_qip;
    if (void *fn = tt_ntdll_hooked(&s_qip, "NtQueryInformationProcess"))
        return get_proc_image_filename_via_nt(fn, p, buf, len);
    if (!psapi_check_proc(p, 0x1400, 0)) return 0;
    DWORD saved = tt_get_last_error();
    WCHAR w_sbo[512];
    std::unique_ptr<WCHAR[]> w_dyn;
    WCHAR *w = w_sbo;
    DWORD cap = 512;
    DWORD n = psapi_module_filename_w(p, NULL, w, cap);
    while (n >= cap - 1 && cap < UINT32_MAX) {
        DWORD next_cap = cap <= UINT32_MAX / 2u ? cap * 2u : UINT32_MAX;
        size_t bytes = 0;
        if (!tt::checked_mul((size_t)next_cap, sizeof(WCHAR), &bytes) || !tt::can_alloc_hw(bytes))
            return set_error_ret(ERROR_NOT_ENOUGH_MEMORY, 0);
        w_dyn.reset(new (std::nothrow) WCHAR[next_cap]);
        if (!w_dyn) return set_error_ret(ERROR_NOT_ENOUGH_MEMORY, 0);
        w = w_dyn.get();
        cap = next_cap;
        n = psapi_module_filename_w(p, NULL, w, cap);
    }
    if (!n) return 0;
    std::u16string nt = tt_fp::nt_path(std::u16string((const char16_t *)w, n));
    if (!buf || nt.size() >= len) return set_error_ret(ERROR_INSUFFICIENT_BUFFER, 0);
    if (!tt_mem_writable(buf, (nt.size() + 1) * 2) || !tt_poke_copy(buf, nt.c_str(), (nt.size() + 1) * 2))
        return set_error_ret(ERROR_NOACCESS, 0);
    tt_set_last_error(saved);
    return (DWORD)nt.size();
}
static WINAPI DWORD tt_K32GetProcessImageFileNameA(HANDLE p, char *buf, DWORD len)
{
    WCHAR w_sbo[512];
    WCHAR *w_dyn = nullptr;
    tt::UnwindUndo w_undo(nullptr, free);
    WCHAR *w = w_sbo;
    DWORD cap = 512;
    DWORD n = tt_K32GetProcessImageFileNameW(p, w, cap);
    while (!n && tt_get_last_error() == ERROR_INSUFFICIENT_BUFFER && cap < UINT32_MAX) {
        DWORD next_cap = cap <= UINT32_MAX / 2u ? cap * 2u : UINT32_MAX;
        size_t bytes = 0;
        if (!tt::checked_mul((size_t)next_cap, sizeof(WCHAR), &bytes) || !tt::can_alloc_hw(bytes)) {
            w_undo.end(); free(w_dyn); return set_error_ret(ERROR_NOT_ENOUGH_MEMORY, 0);
        }
        WCHAR *nbuf = (WCHAR *)malloc(bytes);
        if (!nbuf) { w_undo.end(); free(w_dyn); return set_error_ret(ERROR_NOT_ENOUGH_MEMORY, 0); }
        w_undo.held(nbuf);
        free(w_dyn);
        w_dyn = nbuf;
        w = w_dyn;
        cap = next_cap;
        n = tt_K32GetProcessImageFileNameW(p, w, cap);
    }
    if (!n) { w_undo.end(); free(w_dyn); return 0; }
    char *u = tt_w2acp(w, -1);
    w_undo.end();
    free(w_dyn);
    if (!u) return set_error_ret(ERROR_NOT_ENOUGH_MEMORY, 0);
    size_t l = strlen(u);
    if (!buf || l >= len) { free(u); return set_error_ret(ERROR_INSUFFICIENT_BUFFER, 0); }
    if (!tt_mem_writable(buf, l + 1) || !tt_poke_copy(buf, u, l + 1)) { free(u); return set_error_ret(ERROR_NOACCESS, 0); }
    free(u);
    return (DWORD)l;
}
static WINAPI BOOL tt_K32EnumProcessModulesEx(HANDLE p, HMODULE *mods, DWORD cb, DWORD *needed, DWORD filter)
{
    /* (a 32-bit caller's filter goes unchecked: Win11 26100 WoW64 lists the modules for 0x10) */
    if (TT_64 && filter != 0 && (filter & 3u) == 0) return set_error_ret(ERROR_INVALID_PARAMETER, FALSE);
    if (!psapi_check_proc(p)) return FALSE;
    std::vector<HMODULE> list;
    const bool skip_64_only_32 = TT_64 && (filter & 3u) == 1u; /* LIST_MODULES_32BIT on a 64-bit process: 0 modules */
    DWORD rpid = 0;
    if (psapi_is_remote(p, &rpid)) {
        extern int tt_process_is_32bit(HANDLE h);
        int is32 = tt_process_is_32bit(p);
        if (!TT_64 && is32 == 0) return set_error_ret(ERROR_PARTIAL_COPY, FALSE);
        bool skip_list = (TT_64 && is32 == 0 && (filter & 3u) == 1u); /* LIST_MODULES_32BIT on a 64-bit process: 0 modules */
        if (!skip_list) {
            std::vector<remote_mod> rmods;
            DWORD err = ERROR_ACCESS_DENIED;
            if (!collect_remote_modules_h(p, rpid, rmods, &err)) return set_error_ret(err, FALSE);
#ifdef __x86_64__
            if (is32 > 0) {
                DWORD f2 = filter & 3u;
                std::vector<remote_mod> w64;
                if (f2 != 1u) psapi_wow64_host_mods(rpid, w64);
                if (f2 == 1u) {
                    /* LIST_MODULES_32BIT: 32-bit modules from PEB32.Ldr */
                    list.reserve(rmods.size());
                    for (const auto &rm : rmods) list.push_back(rm.me.hModule);
                } else if (f2 == 2u) {
                    /* LIST_MODULES_64BIT: 64-bit WoW64 host modules only (excludes 32-bit main exe) */
                    list.reserve(w64.size());
                    for (const auto &rm : w64) list.push_back(rm.me.hModule);
                } else if (f2 == 0u) {
                    /* LIST_MODULES_DEFAULT (and EnumProcessModules): 32-bit main exe + 64-bit WoW64 host modules */
                    list.reserve((rmods.empty() ? 0 : 1) + w64.size());
                    if (!rmods.empty()) list.push_back(rmods[0].me.hModule);
                    for (const auto &rm : w64) list.push_back(rm.me.hModule);
                } else {
                    /* LIST_MODULES_ALL: main exe + 64-bit WoW64 host modules + remaining 32-bit modules */
                    list.reserve(rmods.size() + w64.size());
                    if (!rmods.empty()) list.push_back(rmods[0].me.hModule);
                    for (const auto &rm : w64) list.push_back(rm.me.hModule);
                    for (size_t i = 1; i < rmods.size(); i++) list.push_back(rmods[i].me.hModule);
                }
            } else
#endif
            {
                list.reserve(rmods.size());
                for (const auto &rm : rmods) list.push_back(rm.me.hModule);
            }
        }
    } else if (!skip_64_only_32) {
        tt::ModListRead rd;   /* not the loader lock: that would wait for a DllMain on another thread */
        TT_FOR_EACH_MODULE(m) if (!m->builtin || m->refcount > 0) list.push_back((HMODULE)m->base);
    }
    DWORD fill = std::min<DWORD>(cb / (DWORD)sizeof(HMODULE), (DWORD)list.size()) * (DWORD)sizeof(HMODULE);
    if (fill) {
        if (!mods || !tt_mem_writable(mods, fill) || !tt_poke_copy(mods, list.data(), fill)) {
            tt_set_last_nt_error((NTSTATUS)0xC0000005u);
            return FALSE;
        }
    }
    DWORD need = (DWORD)(list.size() * sizeof(HMODULE));
    if (!needed || !tt_mem_writable(needed, sizeof *needed) || !tt_poke_copy(needed, &need, sizeof need)) {
        tt_set_last_nt_error((NTSTATUS)0xC0000005u);
        return FALSE;
    }
    return TRUE;
}
static WINAPI BOOL tt_K32EnumProcessModules(HANDLE p, HMODULE *mods, DWORD cb, DWORD *needed) { return tt_K32EnumProcessModulesEx(p, mods, cb, needed, 0); }
struct MODULEINFO_ { void *lpBaseOfDll; DWORD SizeOfImage; void *EntryPoint; };
static WINAPI BOOL tt_K32GetModuleInformation(HANDLE p, HMODULE h, MODULEINFO_ *mi, DWORD cb)
{
    if (cb < sizeof *mi) return set_error_ret(ERROR_INSUFFICIENT_BUFFER, FALSE);
    if (!psapi_check_proc(p, 0x400 /* (whether the limited right is enough is not recorded) */)) return FALSE;
    MODULEINFO_ info = {};
    DWORD rpid = 0;
    bool found = false;
    if (psapi_is_remote(p, &rpid)) {
        std::vector<remote_mod> rmods;
        DWORD err = ERROR_ACCESS_DENIED;
        if (!collect_remote_modules_h(p, rpid, rmods, &err) && !psapi_find_remote_mod(rmods, h)) return set_error_ret(err, FALSE);
        const remote_mod *rm = psapi_find_remote_mod(rmods, h);
#ifdef __x86_64__
        std::vector<remote_mod> w64;
        if (!rm && h) {
            extern int tt_process_is_32bit(HANDLE h);
            if (tt_process_is_32bit(p) > 0) {
                psapi_wow64_host_mods(rpid, w64);
                rm = psapi_find_remote_mod(w64, h);
            }
        }
#endif
        if (rm) {
            info.lpBaseOfDll = h ? rm->me.modBaseAddr : nullptr;   /* Win11 K32GetModuleInformation writes hModule directly */
            info.SizeOfImage = rm->me.modBaseSize;
            info.EntryPoint = rm->entry_point;
            found = true;
        }
    } else {
        auto copy_info = [&](tt_module *m) -> bool {
            if (!m) return false;
            info.lpBaseOfDll = h ? m->base : nullptr;   /* Win11 K32GetModuleInformation writes hModule directly */
            info.SizeOfImage = tt_module_size(m);
            info.EntryPoint = tt_module_entry(m);
            return true;
        };
        void *target = h ? (void *)h : live_peb_image_base();
        found = target ? tt::with_module_by_addr(target, copy_info) : copy_info(tt_main_module);
    }
    if (!found || !mi) return set_error_ret(found ? ERROR_INSUFFICIENT_BUFFER : ERROR_INVALID_HANDLE, FALSE);
    if (!tt_mem_writable(mi, sizeof *mi) || !tt_poke_copy(mi, &info, sizeof info)) return set_error_ret(ERROR_NOACCESS, FALSE);
    return TRUE;
}
static WINAPI BOOL tt_K32EnumProcesses(DWORD *pids, DWORD cb, DWORD *needed)
{
    /* the processes toolhelp and NtQuerySystemInformation report (bug, topic 581: only this process was listed).
     * Windows fills what fits and says how much it filled: a caller grows the array while *needed == cb */
    if (!needed || !tt_mem_writable(needed, sizeof *needed)) {
        tt_set_last_nt_error((NTSTATUS)0xC0000005u /* STATUS_ACCESS_VIOLATION */);
        return FALSE;
    }
    std::vector<DWORD> ids = tt_visible_pids();
    for (DWORD &id : ids) id = tt_win_id(id);
    DWORD n = std::min<DWORD>(cb / sizeof(DWORD), (DWORD)ids.size()), filled = n * (DWORD)sizeof(DWORD);
    if (filled && (!pids || !tt_mem_writable(pids, filled) || !tt_poke_copy(pids, ids.data(), filled))) {
        tt_set_last_nt_error((NTSTATUS)0xC0000005u /* STATUS_ACCESS_VIOLATION */);
        return FALSE;
    }
    if (!tt_poke_copy(needed, &filled, sizeof filled)) {
        tt_set_last_nt_error((NTSTATUS)0xC0000005u /* STATUS_ACCESS_VIOLATION */);
        return FALSE;
    }
    return TRUE;
}
struct PROCESS_MEMORY_COUNTERS_EX2_ {
    DWORD cb, PageFaultCount;
    SIZE_T PeakWorkingSetSize, WorkingSetSize, QuotaPeakPagedPoolUsage, QuotaPagedPoolUsage,
        QuotaPeakNonPagedPoolUsage, QuotaNonPagedPoolUsage, PagefileUsage, PeakPagefileUsage,
        PrivateUsage, PrivateWorkingSetSize;
    alignas(8) uint64_t SharedCommitUsage;
};
static_assert(offsetof(PROCESS_MEMORY_COUNTERS_EX2_, PrivateUsage) == (TT_64 ? 72 : 40));
static_assert(offsetof(PROCESS_MEMORY_COUNTERS_EX2_, PrivateWorkingSetSize) == (TT_64 ? 80 : 44));
static_assert(offsetof(PROCESS_MEMORY_COUNTERS_EX2_, SharedCommitUsage) == (TT_64 ? 88 : 48));
static_assert(sizeof(PROCESS_MEMORY_COUNTERS_EX2_) == (TT_64 ? 96 : 56));
/* the values (bytes) of n lines of /proc/<pid>/status (pid 0: this process), read once; a missing one: 0 */
alignas(8) static uint64_t self_status;   /* tt_proc_kept_fd's */
template <int n> static void status_kb_pid(pid_t pid, const std::string_view (&names)[n], SIZE_T (&out)[n])
{
    long long kb[n];
    if (!pid) tt_proc_numbers(tt_proc_kept_fd(&self_status, "/proc/self/status"), names, n, kb);
    else {
        char p[48];
        snprintf(p, sizeof p, "/proc/%d/status", (int)pid);
        int fd;
        do { fd = open(p, O_RDONLY | O_CLOEXEC); } while (fd < 0 && errno == EINTR);
        tt_proc_numbers(fd, names, n, kb);
        if (fd >= 0) close(fd);
    }
    for (int i = 0; i < n; i++) out[i] = kb[i] > 0 ? (SIZE_T)(kb[i] * 1024) : 0;
}
static DWORD proc_page_faults(pid_t pid)
{
    if (!pid) {
        struct rusage ru; getrusage(RUSAGE_SELF, &ru);
        return (DWORD)(ru.ru_minflt + ru.ru_majflt);
    }
    char p[48], buf[512];
    snprintf(p, sizeof p, "/proc/%d/stat", (int)pid);
    FILE *f = fopen(p, "re");
    if (!f) return 0;
    size_t n = fread(buf, 1, sizeof buf - 1, f);
    fclose(f);
    buf[n] = 0;
    const char *q = strrchr(buf, ')');
    if (!q || q[1] != ' ') return 0;
    q += 2;
    unsigned long long minflt = 0, majflt = 0;
    for (int fld = 3; fld <= 12 && q; fld++) {
        if (fld == 10) minflt = strtoull(q, NULL, 10);
        else if (fld == 12) majflt = strtoull(q, NULL, 10);
        q = strchr(q, ' ');
        if (q) q++;
    }
    return (DWORD)(minflt + majflt);
}
/* The peak of a process' private memory; this one's is never below one given before (bug: it went down again when a section
 * was touched, because the working set was nearer to its own peak then) */
static uint64_t private_peak(bool self, uint64_t peak)
{
    alignas(8) static uint64_t most;
    if (!self) return peak;
    uint64_t m = __atomic_load_n(&most, __ATOMIC_RELAXED);
    while (peak > m && !__atomic_compare_exchange_n(&most, &m, peak, false, __ATOMIC_RELAXED, __ATOMIC_RELAXED)) {}
    return peak > m ? peak : m;
}
extern bool tt_spawn_ended(HANDLE h);   /* spawn.cpp */
static WINAPI BOOL tt_K32GetProcessMemoryInfo(HANDLE p, PROCESS_MEMORY_COUNTERS_EX2_ *c, DWORD cb)
{
    constexpr DWORD sz_pmc = (DWORD)offsetof(PROCESS_MEMORY_COUNTERS_EX2_, PrivateUsage);
    constexpr DWORD sz_ex  = (DWORD)offsetof(PROCESS_MEMORY_COUNTERS_EX2_, PrivateWorkingSetSize);
    constexpr DWORD sz_ex2 = (DWORD)sizeof(PROCESS_MEMORY_COUNTERS_EX2_);
    if (!c) return set_error_ret(ERROR_INVALID_PARAMETER, FALSE);
    if (cb < sz_pmc) return set_error_ret(ERROR_INSUFFICIENT_BUFFER, FALSE);
    pid_t pid = 0;
    if (p != (HANDLE)(LONG_PTR)-1) {
        DWORD granted; tt::Ref o = tt_ref_rights(p, TT_OBJ_PROCESS, &granted);
        if (!o) { tt_set_last_nt_error((NTSTATUS)0xC0000008u /* STATUS_INVALID_HANDLE */); return FALSE; }
        if (granted && !(granted & (0x400 /* PROCESS_QUERY_INFORMATION */ | 0x1000 /* PROCESS_QUERY_LIMITED_INFORMATION */)))
            return set_error_ret(ERROR_ACCESS_DENIED, FALSE);
        if (!tt_process_is_self(o.get())) pid = tt_spawn_ended(p) ? 0x7FFFFFFF /* no process: its memory is gone, all 0 */ : o->u.process.pid;
    }
    PROCESS_MEMORY_COUNTERS_EX2_ m = {};
    m.cb = cb >= sz_ex2 ? sz_ex2 : (cb >= sz_ex ? sz_ex : sz_pmc);
    if (!tt_mem_writable(c, m.cb)) return set_error_ret(ERROR_NOACCESS, FALSE);
    if (!pid) { extern bool tt_vm_away_drain_sync(void); tt_vm_away_drain_sync(); }
    m.PageFaultCount = proc_page_faults(pid);
    static constexpr std::string_view names[] = { "VmHWM:", "VmRSS:", "RssAnon:", "RssShmem:", "VmSwap:" };
    SIZE_T v[5];
    status_kb_pid(pid, names, v);
    m.WorkingSetSize = v[1]; m.PeakWorkingSetSize = v[0];
    m.PagefileUsage = m.PrivateUsage = v[2] + v[4];
    /* the working set's peak was one of private memory: files do not come and go like that (bug: VmPeak, the address space:
     * 138 TB for every x64 program) */
    m.PeakPagefileUsage = (SIZE_T)private_peak(!pid, m.PagefileUsage + (v[0] > v[1] ? v[0] - v[1] : 0));
    m.PrivateWorkingSetSize = v[2];
    m.SharedCommitUsage = (uint64_t)v[3];
    if (!tt_poke_copy(c, &m, m.cb)) return set_error_ret(ERROR_NOACCESS, FALSE);
    return TRUE;
}
struct PERFORMANCE_INFORMATION_ { DWORD cb; SIZE_T CommitTotal, CommitLimit, CommitPeak, PhysicalTotal, PhysicalAvailable, SystemCache,
    KernelTotal, KernelPaged, KernelNonpaged, PageSize; DWORD HandleCount, ProcessCount, ThreadCount; };
/* Bug: ThreadCount was the process count (sysinfo's procs, which is Linux' task count, i.e. threads, in both:
 * Guild Wars 2 logged "ProcessCount: 1945 ThreadCount: 1945"), HandleCount a canned 1000, PhysicalAvailable
 * free + buffers while GlobalMemoryStatusEx and SystemPerformanceInformation say MemAvailable, the kernel
 * pools 0. Now: the processes a program can see with their threads and handles (the whole host's, hundreds, next to
 * process lists of three read as hidden processes), physical
 * memory and the cache from meminfo (MemAvailable; Cached + Buffers), kernel paged/nonpaged pools from the
 * reclaimable/unreclaimable slab. */
static WINAPI BOOL tt_K32GetPerformanceInfo(PERFORMANCE_INFORMATION_ *pi, DWORD cb)
{
    if (!pi || cb < sizeof *pi) { tt_set_last_nt_error((NTSTATUS)0xC0000004u /* STATUS_INFO_LENGTH_MISMATCH */); return FALSE; }
    if (!tt_mem_writable(pi, sizeof *pi)) return set_error_ret(ERROR_NOACCESS, FALSE);
    const SIZE_T pg = 4096;
    auto pages = [](long long kb) { return kb > 0 ? (SIZE_T)(kb / 4) : (SIZE_T)0; };
    PERFORMANCE_INFORMATION_ out = {};
    out.cb = sizeof out; out.PageSize = pg;
    tt_mem mem; tt_mem_snapshot(&mem);   /* one read of meminfo, the values GlobalMemoryStatusEx reports */
    out.PhysicalTotal = (SIZE_T)(mem.total / pg);
    out.PhysicalAvailable = (SIZE_T)(mem.avail / pg);
    out.SystemCache = pages((long long)mem.cache_kb);
    out.KernelPaged = pages((long long)mem.paged_kb); out.KernelNonpaged = pages((long long)mem.nonpaged_kb);
    out.KernelTotal = out.KernelPaged + out.KernelNonpaged;
    unsigned long long charge = mem.charge_kb, limit = mem.limit_kb;
    /* the same charge and limit as SystemPerformanceInformation (bug: RAM + swap from sysinfo next to
     * a charge of its own, the limit could stand below the charge) */
    out.CommitLimit = (SIZE_T)(limit * 1024 / pg);
    out.CommitTotal = out.CommitPeak = (SIZE_T)(charge * 1024 / pg);
    static pthread_mutex_t lk = PTHREAD_MUTEX_INITIALIZER;
    static DWORD p, t, h; static int64_t at;   /* lk; kept for a second: overlays and performance HUDs poll this */
    struct timespec ts; clock_gettime(CLOCK_MONOTONIC_COARSE, &ts);
    int64_t now = (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
    DWORD out_p = 0, out_t = 0, out_h = 0;
    {
        tt::SysvScopedLock l(lk);
        if (!p || now - at >= 1000) { tt_visible_totals(&p, &t, &h); at = now; }
        out_p = p; out_t = t; out_h = h;
    }
    out.ProcessCount = out_p; out.ThreadCount = out_t; out.HandleCount = out_h;
    if (!tt_poke_copy(pi, &out, sizeof out)) return set_error_ret(ERROR_NOACCESS, FALSE);
    return TRUE;
}
/* EmptyWorkingSet is SetProcessWorkingSetSizeEx(-1, -1): the same handle and PROCESS_SET_QUOTA checks (rtl.cpp) */
static WINAPI BOOL tt_K32EmptyWorkingSet(HANDLE p)
{
    if (p != (HANDLE)(LONG_PTR)-1 && !tt::handle(p, TT_OBJ_PROCESS)) {
        tt_set_last_nt_error((NTSTATUS)0xC0000008u /* STATUS_INVALID_HANDLE */);
        return FALSE;
    }
    static void *slot;
    BOOL (WINAPI *set)(HANDLE, SIZE_T, SIZE_T, DWORD) = (BOOL (WINAPI *)(HANDLE, SIZE_T, SIZE_T, DWORD))tt_cached_builtin(&slot, "kernel32", "SetProcessWorkingSetSizeEx");
    return set(p, (SIZE_T)-1, (SIZE_T)-1, 0);
}
bool tt_ws_watch_enabled = false;
static pthread_mutex_t g_ws_watch_lk = PTHREAD_MUTEX_INITIALIZER;
struct WsWatchEntry_ { void *pc, *va; ULONG_PTR tid; };
static std::vector<WsWatchEntry_> g_ws_watch_buf;
static size_t g_ws_watch_head = 0;

void tt_ws_watch_record_range(void *pc, void *base, size_t pages)
{
    if (!pages) return;
    ULONG_PTR tid = tt_thread_has_teb() ? (ULONG_PTR)tt_win_id(tt_thread_id(tt_current())) : 0;
    uintptr_t a = (uintptr_t)base;
    tt::SysvScopedLock l(g_ws_watch_lk);
    if (g_ws_watch_head == g_ws_watch_buf.size()) { g_ws_watch_buf.clear(); g_ws_watch_head = 0; }
    size_t want = 0;
    if (__builtin_add_overflow(g_ws_watch_buf.size(), pages, &want) || !tt::try_vec_grow(g_ws_watch_buf, want)) return;
    for (size_t i = 0; i < pages; i++) {
        g_ws_watch_buf.push_back(WsWatchEntry_{ pc, (void *)(a + (i << 12)), tid });
    }
}

static WINAPI TT_NOSP BOOL tt_K32InitializeProcessForWsWatch(HANDLE p)
{
    bool is_self = (p == (HANDLE)(LONG_PTR)-1);
    tt::Ref pr; DWORD rights = 0;
    if (!is_self) {
        pr = tt_ref_rights(p, TT_OBJ_PROCESS, &rights);
        if (!pr) { tt_set_last_nt_error((NTSTATUS)0xC0000008u); return FALSE; }
        is_self = tt_process_is_self(pr.get());
    }
    if (!tt_rights_any(rights, 0x200 /* PROCESS_SET_INFORMATION */)) return set_error_ret(ERROR_ACCESS_DENIED, FALSE);
    if (is_self) __atomic_store_n(&tt_ws_watch_enabled, true, __ATOMIC_RELEASE);
    return TRUE;
}
struct ENUM_PAGE_FILE_INFORMATION_ { DWORD cb, Reserved; SIZE_T TotalSize, TotalInUse, PeakUsage; };
struct PSAPI_WS_WATCH_INFORMATION_ { void *FaultingPc, *FaultingVa; };
struct PSAPI_WS_WATCH_INFORMATION_EX_ { PSAPI_WS_WATCH_INFORMATION_ BasicInfo; ULONG_PTR FaultingThreadId, Flags; };
static_assert(sizeof(ENUM_PAGE_FILE_INFORMATION_) == (TT_64 ? 32 : 20), "ENUM_PAGE_FILE_INFORMATION");
static_assert(sizeof(PSAPI_WS_WATCH_INFORMATION_) == (TT_64 ? 16 : 8), "PSAPI_WS_WATCH_INFORMATION");
static_assert(sizeof(PSAPI_WS_WATCH_INFORMATION_EX_) == (TT_64 ? 32 : 16), "PSAPI_WS_WATCH_INFORMATION_EX");

struct RTL_PROCESS_MODULE_INFO_PSAPI_ {
    HANDLE Section;
    void *MappedBase;
    void *ImageBase;
    ULONG ImageSize;
    ULONG Flags;
    USHORT LoadOrderIndex;
    USHORT InitOrderIndex;
    USHORT LoadCount;
    USHORT OffsetToFileName;
    char FullPathName[256];
};
struct RTL_PROCESS_MODULES_PSAPI_ {
    ULONG NumberOfModules;
    RTL_PROCESS_MODULE_INFO_PSAPI_ Modules[1];
};
static_assert(sizeof(RTL_PROCESS_MODULE_INFO_PSAPI_) == (TT_64 ? 296 : 284), "RTL_PROCESS_MODULE_INFO");

static bool query_sys_drivers(std::unique_ptr<uint8_t, decltype(&free)> &out_buf, ULONG &out_count)
{
    out_buf.reset();
    out_count = 0;
    ULONG need = 0;
    NTSTATUS st = tt_nt_query_system_info_internal(11 /* SystemModuleInformation */, nullptr, 0, &need);
    if (st != (NTSTATUS)0xC0000004u && st != 0) return false;
    const size_t hdr = offsetof(RTL_PROCESS_MODULES_PSAPI_, Modules);
    if (need < hdr) return false;
    for (int tries = 0; tries < 6; tries++) {
        uint8_t *raw = (uint8_t *)malloc(need);
        if (!raw) return false;
        ULONG got = 0;
        st = tt_nt_query_system_info_internal(11, raw, need, &got);
        if (st == 0) {
            ULONG count = 0;
            memcpy(&count, raw, sizeof count);
            size_t max_n = ((size_t)need - hdr) / sizeof(RTL_PROCESS_MODULE_INFO_PSAPI_);
            if (count > max_n) count = (ULONG)max_n;
            out_buf.reset(raw);
            out_count = count;
            return true;
        }
        free(raw);
        if (st != (NTSTATUS)0xC0000004u || got <= need) return false;
        need = got;
    }
    return false;
}
static WINAPI BOOL tt_K32EnumDeviceDrivers(void **bases, DWORD cb, DWORD *needed)
{
    if (!needed || !tt_mem_writable(needed, sizeof *needed)) { tt_set_last_nt_error((NTSTATUS)0xC0000005u); return FALSE; }
    std::unique_ptr<uint8_t, decltype(&free)> buf(nullptr, free);
    ULONG count = 0;
    if (!query_sys_drivers(buf, count)) { *needed = 0; return TRUE; }
    DWORD fill = std::min<DWORD>(cb / (DWORD)sizeof(void *), count);
    const size_t hdr = offsetof(RTL_PROCESS_MODULES_PSAPI_, Modules);
    if (fill) {
        if (!bases || !tt_mem_writable(bases, (size_t)fill * sizeof(void *))) {
            tt_set_last_nt_error((NTSTATUS)0xC0000005u);
            return FALSE;
        }
        for (DWORD i = 0; i < fill; i++) {
            RTL_PROCESS_MODULE_INFO_PSAPI_ m{};
            memcpy(&m, buf.get() + hdr + (size_t)i * sizeof m, sizeof m);
            bases[i] = m.ImageBase;
        }
    }
    *needed = (DWORD)((size_t)count * sizeof(void *));
    return TRUE;
}
static bool find_sys_driver_name(void *base, bool base_only, std::string &out)
{
    if (!base) return false;
    std::unique_ptr<uint8_t, decltype(&free)> buf(nullptr, free);
    ULONG count = 0;
    if (!query_sys_drivers(buf, count)) return false;
    const size_t hdr = offsetof(RTL_PROCESS_MODULES_PSAPI_, Modules);
    for (ULONG i = 0; i < count; i++) {
        RTL_PROCESS_MODULE_INFO_PSAPI_ m{};
        memcpy(&m, buf.get() + hdr + (size_t)i * sizeof m, sizeof m);
        if (m.ImageBase == base) {
            size_t plen = strnlen(m.FullPathName, sizeof m.FullPathName);
            size_t off = (base_only && m.OffsetToFileName < plen) ? m.OffsetToFileName : 0;
            out.assign(m.FullPathName + off, plen - off);
            return true;
        }
    }
    return false;
}
static DWORD device_driver_name_w(void *base, WCHAR *buf, DWORD len, bool base_only)
{
    std::string s;
    if (!find_sys_driver_name(base, base_only, s)) {
        if (buf && len && tt_mem_writable(buf, sizeof(WCHAR))) buf[0] = 0;
        return set_error_ret(ERROR_INVALID_HANDLE, 0);
    }
    if (!len) return 0;
    if (!buf || !tt_mem_writable(buf, (size_t)std::min<DWORD>((DWORD)s.size() + 1, len) * sizeof(WCHAR)))
        return set_error_ret(buf ? ERROR_NOACCESS : ERROR_INVALID_PARAMETER, 0);
    size_t cp = s.size() < (size_t)len ? s.size() : (size_t)(len - 1);
    for (size_t i = 0; i < cp; i++) buf[i] = (WCHAR)(unsigned char)s[i];
    buf[cp] = 0;
    return (DWORD)cp;
}
static DWORD device_driver_name_a(void *base, char *buf, DWORD len, bool base_only)
{
    std::string s;
    if (!find_sys_driver_name(base, base_only, s)) {
        if (buf && len && tt_mem_writable(buf, sizeof(char))) buf[0] = 0;
        return set_error_ret(ERROR_INVALID_HANDLE, 0);
    }
    if (!len) return 0;
    if (!buf || !tt_mem_writable(buf, (size_t)std::min<DWORD>((DWORD)s.size() + 1, len)))
        return set_error_ret(buf ? ERROR_NOACCESS : ERROR_INVALID_PARAMETER, 0);
    size_t cp = s.size() < (size_t)len ? s.size() : (size_t)(len - 1);
    if (cp) memcpy(buf, s.data(), cp);
    buf[cp] = 0;
    return (DWORD)cp;
}
static WINAPI DWORD tt_K32GetDeviceDriverBaseNameW(void *base, WCHAR *buf, DWORD len) { return device_driver_name_w(base, buf, len, true); }
static WINAPI DWORD tt_K32GetDeviceDriverBaseNameA(void *base, char *buf, DWORD len) { return device_driver_name_a(base, buf, len, true); }
static WINAPI DWORD tt_K32GetDeviceDriverFileNameW(void *base, WCHAR *buf, DWORD len) { return device_driver_name_w(base, buf, len, false); }
static WINAPI DWORD tt_K32GetDeviceDriverFileNameA(void *base, char *buf, DWORD len) { return device_driver_name_a(base, buf, len, false); }
static void undo_k32_guest_heap(void *p) { if (p) tt_heap_free(p); }
static WINAPI BOOL tt_K32EnumPageFilesW(BOOL (WINAPI *cb)(void *, ENUM_PAGE_FILE_INFORMATION_ *, const WCHAR *), void *ctx)
{
    if (!cb) return set_error_ret(ERROR_INVALID_PARAMETER, FALSE);
    if (!tt_code_callable((const void *)cb)) return set_error_ret(ERROR_NOACCESS, FALSE);
    struct sysinfo si;
    if (!sysinfo(&si) && si.totalswap > 0) {
        uint64_t unit = si.mem_unit ? si.mem_unit : 1;
        uint64_t total_pg = (uint64_t)si.totalswap * unit / 4096;
        uint64_t used_swap = si.totalswap > si.freeswap ? (uint64_t)(si.totalswap - si.freeswap) : 0;
        uint64_t used_pg = used_swap * unit / 4096;
        struct EpfScratchW { ENUM_PAGE_FILE_INFORMATION_ info; WCHAR pf[16]; };
        tt::GuestScratch<EpfScratchW> sc;
        if (!sc) return set_error_ret(ERROR_NOT_ENOUGH_MEMORY, FALSE);
        sc->info = { sizeof(ENUM_PAGE_FILE_INFORMATION_), 0, (SIZE_T)total_pg, (SIZE_T)used_pg, (SIZE_T)used_pg };
        static const WCHAR pf[16] = { 'C', ':', '\\', 'p', 'a', 'g', 'e', 'f', 'i', 'l', 'e', '.', 's', 'y', 's', 0 };
        memcpy(sc->pf, pf, sizeof pf);
        tt::UnwindUndo undo(sc.heap ? (void *)sc.get() : nullptr, undo_k32_guest_heap, false);
        BOOL ok;
        {
            tt::AppCall app;
            ok = cb(ctx, &sc->info, sc->pf) ? TRUE : FALSE;
        }
        undo.end();
        return ok;
    }
    return TRUE;
}
static WINAPI BOOL tt_K32EnumPageFilesA(BOOL (WINAPI *cb)(void *, ENUM_PAGE_FILE_INFORMATION_ *, const char *), void *ctx)
{
    if (!cb) return set_error_ret(ERROR_INVALID_PARAMETER, FALSE);
    if (!tt_code_callable((const void *)cb)) return set_error_ret(ERROR_NOACCESS, FALSE);
    struct sysinfo si;
    if (!sysinfo(&si) && si.totalswap > 0) {
        uint64_t unit = si.mem_unit ? si.mem_unit : 1;
        uint64_t total_pg = (uint64_t)si.totalswap * unit / 4096;
        uint64_t used_swap = si.totalswap > si.freeswap ? (uint64_t)(si.totalswap - si.freeswap) : 0;
        uint64_t used_pg = used_swap * unit / 4096;
        struct EpfScratchA { ENUM_PAGE_FILE_INFORMATION_ info; char pf[16]; };
        tt::GuestScratch<EpfScratchA> sc;
        if (!sc) return set_error_ret(ERROR_NOT_ENOUGH_MEMORY, FALSE);
        sc->info = { sizeof(ENUM_PAGE_FILE_INFORMATION_), 0, (SIZE_T)total_pg, (SIZE_T)used_pg, (SIZE_T)used_pg };
        memcpy(sc->pf, "C:\\pagefile.sys", 16);
        tt::UnwindUndo undo(sc.heap ? (void *)sc.get() : nullptr, undo_k32_guest_heap, false);
        BOOL ok;
        {
            tt::AppCall app;
            ok = cb(ctx, &sc->info, sc->pf) ? TRUE : FALSE;
        }
        undo.end();
        return ok;
    }
    return TRUE;
}
static WINAPI BOOL tt_K32GetWsChanges(HANDLE p, PSAPI_WS_WATCH_INFORMATION_ *info, DWORD cb)
{
    bool is_self = (p == (HANDLE)(LONG_PTR)-1);
    tt::Ref pr; DWORD rights = 0;
    if (!is_self) {
        pr = tt_ref_rights(p, TT_OBJ_PROCESS, &rights);
        if (!pr) { tt_set_last_nt_error((NTSTATUS)0xC0000008u); return FALSE; }
        is_self = tt_process_is_self(pr.get());
    }
    if (!tt_rights_any(rights, 0x0400 /* PROCESS_QUERY_INFORMATION */)) return set_error_ret(ERROR_ACCESS_DENIED, FALSE);
    if (!info || cb < sizeof *info) return set_error_ret(ERROR_INSUFFICIENT_BUFFER, FALSE);
    if (!tt_mem_writable(info, cb)) return set_error_ret(ERROR_NOACCESS, FALSE);
    if (!is_self) return set_error_ret(ERROR_NO_MORE_ITEMS, FALSE);
    std::vector<WsWatchEntry_> drained;
    {
        tt::SysvScopedLock l(g_ws_watch_lk);
        size_t avail = g_ws_watch_buf.size() - g_ws_watch_head;
        if (avail) {
            size_t cap = cb / sizeof *info;
            size_t take = std::min<size_t>(avail, cap > 1 ? cap - 1 : 0);
            if (!take) return set_error_ret(ERROR_INSUFFICIENT_BUFFER, FALSE);
            if (!tt::try_vec_grow(drained, take)) return set_error_ret(ERROR_NOT_ENOUGH_MEMORY, FALSE);
            drained.assign(g_ws_watch_buf.begin() + (ptrdiff_t)g_ws_watch_head,
                           g_ws_watch_buf.begin() + (ptrdiff_t)(g_ws_watch_head + take));
            g_ws_watch_head += take;
            if (g_ws_watch_head == g_ws_watch_buf.size()) {
                g_ws_watch_buf.clear();
                g_ws_watch_head = 0;
            } else if (g_ws_watch_head >= 1024 && g_ws_watch_head * 2 >= g_ws_watch_buf.size()) {
                g_ws_watch_buf.erase(g_ws_watch_buf.begin(), g_ws_watch_buf.begin() + (ptrdiff_t)g_ws_watch_head);
                g_ws_watch_head = 0;
            }
        }
    }
    if (drained.empty()) return set_error_ret(ERROR_NO_MORE_ITEMS, FALSE);
    for (size_t i = 0; i < drained.size(); i++) {
        info[i].FaultingPc = drained[i].pc;
        info[i].FaultingVa = drained[i].va;
    }
    info[drained.size()].FaultingPc = nullptr;
    info[drained.size()].FaultingVa = nullptr;
    return TRUE;
}
static WINAPI BOOL tt_K32GetWsChangesEx(HANDLE p, PSAPI_WS_WATCH_INFORMATION_EX_ *info, DWORD *cb)
{
    if (cb && tt_mem_readable(cb, sizeof *cb) &&
        *cb >= sizeof(PSAPI_WS_WATCH_INFORMATION_EX_) &&
        (*cb % sizeof(PSAPI_WS_WATCH_INFORMATION_EX_)) != 0) {
        tt_set_last_nt_error((NTSTATUS)0xC0000004u /* STATUS_INFO_LENGTH_MISMATCH */);
        return FALSE;
    }
    bool is_self = (p == (HANDLE)(LONG_PTR)-1);
    tt::Ref pr; DWORD rights = 0;
    if (!is_self) {
        pr = tt_ref_rights(p, TT_OBJ_PROCESS, &rights);
        if (!pr) { tt_set_last_nt_error((NTSTATUS)0xC0000008u); return FALSE; }
        is_self = tt_process_is_self(pr.get());
    }
    if (!tt_rights_any(rights, 0x0400 /* PROCESS_QUERY_INFORMATION */)) return set_error_ret(ERROR_ACCESS_DENIED, FALSE);
    if (!cb || !tt_mem_writable(cb, sizeof *cb)) return set_error_ret(ERROR_INVALID_PARAMETER, FALSE);
    DWORD buf_sz = *cb;
    if (!info || buf_sz < sizeof *info) { *cb = sizeof *info; return set_error_ret(ERROR_INSUFFICIENT_BUFFER, FALSE); }
    if (!tt_mem_writable(info, buf_sz)) return set_error_ret(ERROR_NOACCESS, FALSE);
    if (!is_self) return set_error_ret(ERROR_NO_MORE_ITEMS, FALSE);
    std::vector<WsWatchEntry_> drained;
    DWORD need_cb = 0;
    {
        tt::SysvScopedLock l(g_ws_watch_lk);
        size_t avail = g_ws_watch_buf.size() - g_ws_watch_head;
        if (avail) {
            size_t cap = buf_sz / sizeof *info;
            size_t take = std::min<size_t>(avail, cap > 1 ? cap - 1 : 0);
            if (!take) {
                size_t nb = 0;
                need_cb = (!tt::checked_mul(avail + 1u, sizeof *info, &nb) || nb > UINT32_MAX) ? UINT32_MAX : (DWORD)nb;
            } else {
                if (!tt::try_vec_grow(drained, take)) return set_error_ret(ERROR_NOT_ENOUGH_MEMORY, FALSE);
                drained.assign(g_ws_watch_buf.begin() + (ptrdiff_t)g_ws_watch_head,
                               g_ws_watch_buf.begin() + (ptrdiff_t)(g_ws_watch_head + take));
                g_ws_watch_head += take;
                if (g_ws_watch_head == g_ws_watch_buf.size()) {
                    g_ws_watch_buf.clear();
                    g_ws_watch_head = 0;
                } else if (g_ws_watch_head >= 1024 && g_ws_watch_head * 2 >= g_ws_watch_buf.size()) {
                    g_ws_watch_buf.erase(g_ws_watch_buf.begin(), g_ws_watch_buf.begin() + (ptrdiff_t)g_ws_watch_head);
                    g_ws_watch_head = 0;
                }
            }
        }
    }
    if (need_cb) {
        if (!tt_poke(cb, need_cb)) return set_error_ret(ERROR_NOACCESS, FALSE);
        return set_error_ret(ERROR_INSUFFICIENT_BUFFER, FALSE);
    }
    if (drained.empty()) return set_error_ret(ERROR_NO_MORE_ITEMS, FALSE);
    for (size_t i = 0; i < drained.size(); i++) {
        info[i].BasicInfo.FaultingPc = drained[i].pc;
        info[i].BasicInfo.FaultingVa = drained[i].va;
        info[i].FaultingThreadId = drained[i].tid;
        info[i].Flags = 0;
    }
    memset(&info[drained.size()], 0, sizeof info[drained.size()]);
    *cb = (DWORD)((drained.size() + 1) * sizeof *info);
    return TRUE;
}

/* process memory through process_vm_readv/writev: faults are reported instead of crashing, and
 * other Titania processes of the user are reachable (each allows it with PR_SET_PTRACER, see
 * process.cpp), as with PROCESS_VM_READ/WRITE on Windows */
/* the other process of a Read/WriteProcessMemory with the rights it needs (Windows: PROCESS_VM_READ; PROCESS_VM_WRITE
 * and PROCESS_VM_OPERATION; review 145 F3), 0 for ours; *pidfd: its pidfd (-1: none), to know the pid is still its */
static bool still_there(int pidfd) { pollfd x = { pidfd, POLLIN, 0 }; return pidfd < 0 || poll(&x, 1, 0) == 0; }   /* (readable: it ended, its pid may be another's) */
extern NTSTATUS tt_vm_target_nt(HANDLE p, DWORD need, pid_t *pid);   /* kernel32_vm.cpp */
extern uintptr_t tt_vm_hid_below2g, tt_vm_hid_above2g;   /* kernel32_vm.cpp */
extern bool tt_vm_hidden_first(uintptr_t qlo, uintptr_t qhi, uintptr_t *hit_lo_out);
static inline bool local_hidden_first(uintptr_t lo, size_t n, uintptr_t *hit_lo)
{
    if (!n) return false;
    uintptr_t hi = lo + n;
    if (hi <= lo) hi = ~(uintptr_t)0;
    if constexpr (TT_64) {
        if (__builtin_expect(lo >= 0x7FFF0000u && hi <= __atomic_load_n(&tt_vm_hid_above2g, __ATOMIC_ACQUIRE), 1))
            return false;
        if (__builtin_expect(hi <= __atomic_load_n(&tt_vm_hid_below2g, __ATOMIC_ACQUIRE), 1))
            return false;
    } else {
        if (__builtin_expect(hi <= __atomic_load_n(&tt_vm_hid_below2g, __ATOMIC_ACQUIRE), 1))
            return false;
        if (__builtin_expect(lo >= 0x7FFF0000u && hi <= __atomic_load_n(&tt_vm_hid_above2g, __ATOMIC_ACQUIRE), 1))
            return false;
    }
    return tt_vm_hidden_first(lo, hi, hit_lo);
}
struct tt_wpm_cache;
static tt_wpm_cache *wpm_cache(tt_object *o);
static bool remote_read_limits(tt_object *o, pid_t pid, uint64_t *tmax_out, uint64_t *slo_out, uint64_t *shi_out);
static bool remote_touch(HANDLE p, pid_t pid, uintptr_t a, size_t n);
struct vm_region { DWORD state, protect, type; uintptr_t end; };
static bool query_region(pid_t pid, uintptr_t a, vm_region &g);
static BOOL vm_read_impl(HANDLE p, const void *addr, void *buf, SIZE_T n, SIZE_T *done, bool probe_done, bool probe_buf)
{
    if (probe_done && done && (local_hidden_first((uintptr_t)done, sizeof(*done), nullptr) || !tt_mem_writable(done, sizeof(*done)))) {
        tt_set_last_nt_error((NTSTATUS)0xC0000005);
        return FALSE;
    }
    if (done) *done = 0;   /* also when the handle or its rights fail (NtReadVirtualMemory, Win11) */
    pid_t pid = 0; int pidfd = -1;
    NTSTATUS st = p == (HANDLE)(LONG_PTR)-1 ? 0 : tt_vm_target_nt(p, 0x10 /* PROCESS_VM_READ */, &pid);
    if (st == (NTSTATUS)0xC000010Au /* STATUS_PROCESS_IS_TERMINATING */) {
        if (done) *done = 0;
        if (!n) return TRUE;
        tt_set_last_nt_error((NTSTATUS)0x8000000D /* STATUS_PARTIAL_COPY */);
        return FALSE;
    }
    if (st) { tt_set_last_nt_error(st); return FALSE; }
    if (pid && p != (HANDLE)(LONG_PTR)-1) { tt::Ref o = tt::handle(p, TT_OBJ_PROCESS); if (o) pidfd = o->u.process.pidfd; }
    extern uintptr_t tt_max_app_address(void);
    const uintptr_t max = tt_max_app_address();
    auto past = [&](const void *at) { return (uintptr_t)at > max || n > max - (uintptr_t)at + 1; };
    /* Recorded on Windows 11 26100 (sweep111, q1440.vm.*.ReadProcessMemory.*): a 64-bit process gets ERROR_NOACCESS for a range beyond user
     * space, also for no bytes; everything else that cannot be read or written is ERROR_PARTIAL_COPY */
    if (TT_64 && !pid && (past(addr) || (probe_buf && past(buf)))) { tt_set_last_nt_error((NTSTATUS)0xC0000005); return FALSE; }
    if (!n) { if (done) *done = 0; return TRUE; }
    if (!buf || (TT_64 && n > ~(uintptr_t)0 - (uintptr_t)buf)) {
        if (done) *done = 0;
        tt_set_last_nt_error((NTSTATUS)0xC0000005);
        return FALSE;
    }
    /* from KUSER_SHARED_DATA over the end of its page: what is there (the same rows) */
    if (!pid && (uintptr_t)addr >= 0x7FFE0000u && (uintptr_t)addr < 0x7FFE1000u && n > 0x7FFE1000u - (uintptr_t)addr) {
        if (vm_read_impl(p, addr, buf, 0x7FFE1000u - (uintptr_t)addr, done, false, probe_buf)) tt_set_last_nt_error((NTSTATUS)0x8000000D);
        return FALSE;
    }
    if (n > ~(uintptr_t)0 - (uintptr_t)addr) {
        if (done) *done = 0;
        tt_set_last_nt_error((NTSTATUS)0x8000000D);
        return FALSE;
    }
    if (!TT_64 && probe_buf && __builtin_expect(past(buf), 0)) {   /* above a 32-bit program's limit lies the runtime's own memory, its stack too: as if nothing were there */
        if ((uintptr_t)buf > max) buf = nullptr;
        else {
            if (vm_read_impl(p, addr, buf, max - (uintptr_t)buf + 1, done, false, probe_buf)) tt_set_last_nt_error((NTSTATUS)0x8000000D);
            return FALSE;
        }
    }
    /* MLI-1: reject reads into local hidden runtime ranges (host [stack], SYSSTACK/ALTSTACK, internal slabs) */
    if (probe_buf && buf) {
        uintptr_t hlo = 0;
        if (__builtin_expect(local_hidden_first((uintptr_t)buf, n, &hlo), 0)) {
            if (hlo <= (uintptr_t)buf) { if (done) *done = 0; tt_set_last_nt_error((NTSTATUS)0x8000000D); return FALSE; }
            if (vm_read_impl(p, addr, buf, hlo - (uintptr_t)buf, done, false, false)) tt_set_last_nt_error((NTSTATUS)0x8000000D);
            return FALSE;
        }
    }
    /* KUSER_SHARED_DATA is one page for all processes on Windows. Here it is ours that is read: a service host's has no
     * running clock (kuser.cpp tt_kuser_stop) */
    if (pid && (uintptr_t)addr >= 0x7FFE0000u && (uintptr_t)addr + n <= 0x7FFE1000u && tt_kuser_page() && still_there(pidfd)) pid = 0;
    bool self = !pid;
    bool skip_pvm = false;
    if (self) {
        /* Win11 MmCopyVirtualMemory validates the entire source range before copying: a span crossing
         * into PAGE_NOACCESS / PAGE_GUARD / uncommitted memory returns ERROR_PARTIAL_COPY with *done = 0. */
        struct MBI_ { void *BaseAddress, *AllocationBase; DWORD AllocationProtect; TT_PAD64(pad0) SIZE_T RegionSize; DWORD State, Protect, Type; TT_PAD64(pad1) };
        uintptr_t a = (uintptr_t)addr & ~(uintptr_t)0xFFF;
        uintptr_t last = (uintptr_t)addr + n - 1;
        bool retried_lazy = false;
        for (uintptr_t cur = a; ; ) {
            MBI_ m;
            DWORD vq_err = 0;
            bool ok_q = tt_virtual_query((const void *)cur, &m, sizeof m, &vq_err) != 0;
            bool bad = !ok_q || !m.RegionSize || m.State != 0x1000 /* MEM_COMMIT */ ||
                       (m.Protect & 0x01 /* PAGE_NOACCESS */) || (m.Protect & 0x100 /* PAGE_GUARD */);
            if (bad) {
                if (!retried_lazy) {
                    retried_lazy = true;
                    if (tt_lazy_export_dir(addr, n)) continue;
                }
                if (done) *done = 0;
                tt_set_last_nt_error((NTSTATUS)0x8000000D);
                return FALSE;
            }
            uintptr_t next = (uintptr_t)m.BaseAddress + m.RegionSize;
            if (next <= cur || next - 1 >= last) break;
            cur = next;
        }
        pid = (pid_t)tt_self_pid();
    } else {
        if (!still_there(pidfd)) { if (done) *done = 0; tt_set_last_nt_error((NTSTATUS)0x8000000D); return FALSE; }
        /* MLI-2: clamp cross-process reads against target user limit and target hidden host ranges */
        tt::Ref proc_obj = p != (HANDLE)(LONG_PTR)-1 ? tt::handle(p, TT_OBJ_PROCESS) : tt::Ref();
        uint64_t tmax = 0, tslo = 0, tshi = 0;
        if (proc_obj && remote_read_limits(proc_obj.get(), pid, &tmax, &tslo, &tshi)) {
            uint64_t a64 = (uint64_t)(uintptr_t)addr, e64 = a64 + (uint64_t)n;
            if (tmax && a64 > tmax) {
#ifdef __x86_64__
                if (a64 >= UINT64_C(0x100000000) && tmax <= 0xFFFFFFFFull) {
                    skip_pvm = true;
                } else
#endif
                {
                    if (done) *done = 0;
                    tt_set_last_nt_error((NTSTATUS)0x8000000D);
                    return FALSE;
                }
            } else {
                if (tmax && e64 - 1 > tmax) {
                    if (vm_read_impl(p, addr, buf, (SIZE_T)(tmax - a64 + 1), done, false, probe_buf)) tt_set_last_nt_error((NTSTATUS)0x8000000D);
                    return FALSE;
                }
                if (tshi > tslo && a64 < tshi && e64 > tslo) {
                    if (a64 >= tslo) { if (done) *done = 0; tt_set_last_nt_error((NTSTATUS)0x8000000D); return FALSE; }
                    if (vm_read_impl(p, addr, buf, (SIZE_T)(tslo - a64), done, false, probe_buf)) tt_set_last_nt_error((NTSTATUS)0x8000000D);
                    return FALSE;
                }
#ifdef __x86_64__
                if (tmax > 0xFFFFFFFFull && a64 < UINT64_C(0x80000000000) && e64 > UINT64_C(0x60000000000)) {
                    uint64_t wlo = a64 > UINT64_C(0x60000000000) ? a64 : UINT64_C(0x60000000000);
                    uint64_t whi = e64 < UINT64_C(0x80000000000) ? e64 : UINT64_C(0x80000000000);
                    uint64_t cur = wlo & ~UINT64_C(0xFFF);
                    while (cur < whi) {
                        vm_region rg = {};
                        if (!query_region(pid, (uintptr_t)cur, rg) || rg.state != 0x1000 /* MEM_COMMIT */ || rg.end <= cur) {
                            if (cur <= a64) { if (done) *done = 0; tt_set_last_nt_error((NTSTATUS)0x8000000D); return FALSE; }
                            if (vm_read_impl(p, addr, buf, (SIZE_T)(cur - a64), done, false, probe_buf)) tt_set_last_nt_error((NTSTATUS)0x8000000D);
                            return FALSE;
                        }
                        cur = rg.end;
                    }
                }
#endif
            }
        }
    }
    ssize_t got = -1;
    if (skip_pvm) {
        errno = EFAULT;
    } else {
        struct iovec l = { buf, n }, r = { (void *)addr, n };
        got = process_vm_readv(pid, &l, 1, &r, 1, 0);
    }
    if (!skip_pvm && (got < 0 || (SIZE_T)got != n)) {
        int saved_errno = errno;
        extern bool tt_vm_ws_materialize(const void *addr, size_t len);   /* kernel32_vm.cpp */
        extern bool tt_vm_cow_materialize(void *addr, size_t len);        /* kernel32_vm.cpp */
        size_t off = got > 0 ? (size_t)got : 0;
        size_t rem = n - off;
        bool retry = self && (got >= 0 || saved_errno == EFAULT);   /* also when nothing is left to do here: another thread was faster */
        if (self) {
            if (tt_lazy_export_dir((const char *)addr + off, rem)) retry = true;
            if (tt_vm_ws_materialize((const char *)addr + off, rem)) retry = true;
        } else if (saved_errno != ESRCH && remote_touch(p, pid, (uintptr_t)addr + off, rem)) retry = true;
        if (tt_vm_ws_materialize((char *)buf + off, rem)) retry = true;
        if (tt_vm_cow_materialize((char *)buf + off, rem)) retry = true;
        if (retry) {
            struct iovec l2 = { (char *)buf + off, rem }, r2 = { (char *)addr + off, rem };
            ssize_t got2 = process_vm_readv(pid, &l2, 1, &r2, 1, 0);
            if (got2 > 0) got = (ssize_t)off + got2;
            else if (got <= 0) got = got2;
        } else {
            errno = saved_errno;
        }
    }
#ifdef __x86_64__
    if (!self && got <= 0 && (uintptr_t)addr >= UINT64_C(0x100000000)) {
        ssize_t sgot = 0;
        int serr = 0;
        if (wow64_host_rpm(p, pid, addr, buf, n, &sgot, &serr)) {
            if (sgot < 0 && serr == EFAULT) {
                extern bool tt_vm_ws_materialize(const void *addr, size_t len);
                extern bool tt_vm_cow_materialize(void *addr, size_t len);
                if (tt_vm_ws_materialize(buf, n) | tt_vm_cow_materialize(buf, n))
                    wow64_host_rpm(p, pid, addr, buf, n, &sgot, &serr);
            }
            got = sgot;
            if (sgot < 0) errno = serr;
        }
    }
#endif
    if (got < 0 && errno == EPERM) { if (done) *done = 0; tt_set_last_nt_error((NTSTATUS)0xC0000022); return FALSE; }
    if (!self && got < 0 && errno == EFAULT && !tt_mem_writable(buf, n)) { if (done) *done = 0; tt_set_last_nt_error((NTSTATUS)0xC0000005); return FALSE; }
    /* still there after the read: the pid was that process's all along (a pid is not reused before its process has
     * ended); ended meanwhile: what was read may be another process's (review 145 (d)) */
    if (!self && !still_there(pidfd)) { if (done) *done = 0; tt_set_last_nt_error((NTSTATUS)0x8000000D); return FALSE; }
    if (done) *done = got > 0 ? (SIZE_T)got : 0;
    if (got < 0 || (SIZE_T)got != n) { tt_set_last_nt_error((NTSTATUS)0x8000000D); return FALSE; }
    return TRUE;
}
BOOL tt_vm_read(HANDLE p, const void *addr, void *buf, SIZE_T n, SIZE_T *done, bool probe_buf)
{
    return vm_read_impl(p, addr, buf, n, done, false, probe_buf);
}
static WINAPI BOOL tt_ReadProcessMemory(HANDLE p, const void *addr, void *buf, SIZE_T n, SIZE_T *done)
{
    return vm_read_impl(p, addr, buf, n, done, true, true);
}
/* pages a write may put bytes into as they are: committed, PAGE_READWRITE, PAGE_WRITECOPY, PAGE_EXECUTE_READWRITE or
 * PAGE_EXECUTE_WRITECOPY, no guard page */
static bool writable_prot(DWORD state, DWORD prot)
{
    if (state != 0x1000 /* MEM_COMMIT */ || (prot & 0x100 /* PAGE_GUARD */)) return false;
    switch (prot & 0xFF) { case 0x04: case 0x08: case 0x40: case 0x80: return true; default: return false; }
}
/* how much of [a, a + n) in process pid lies in writable pages (writable_prot): what a write may put there, as
 * /proc/<pid>/mem would write through any protection (topic 179: PAGE_READONLY pages after writable ones were written).
 * *noanswer: the process's broker did not answer at all */
extern DWORD tt_hbroker_note_write(pid_t pid, uint64_t addr, uint64_t size);   /* hbroker.cpp */
static size_t remote_writable(pid_t pid, uintptr_t a, size_t n, bool *noanswer, uintptr_t *span_end, bool *is_image)
{
    uintptr_t at = a & ~(uintptr_t)0xFFF, end = a + n;
    *noanswer = false;
    *is_image = false;
    while (at < end) {
        tt_vm_mbi v;
        if (DWORD e = tt_hbroker_vm(pid, TT_VM_QUERY, at, 0, 0, 0, 0, NULL, &v)) { *noanswer = at == (a & ~(uintptr_t)0xFFF) && tt_hb_vm_noanswer; (void)e; break; }
        if (!v.size || !writable_prot(v.state, v.protect)) break;
        if (v.type == 0x1000000 /* MEM_IMAGE */) *is_image = true;
        at = (uintptr_t)(v.base + v.size);
    }
    *span_end = at;   /* the writable run found, from a's page (the cache keeps it whole) */
    return at <= a ? 0 : at >= end ? n : (size_t)(at - a);
}
/* the process write cache for one process object (review 168 M2: a write loop made one open of /proc/<pid>/mem, a
 * pidfd poll and a broker round trip per region per call): the mem descriptor, checked once against the pidfd after it
 * was opened (it holds that process's memory from then on, and is closed with the object), and the ranges the target
 * said were writable, valid while its VM generation page (TT_VM_GEN) shows the generation they were asked at */
struct tt_wpm_cache {
    pthread_mutex_t lock;
    int memfd;                 /* -1: not open */
    const uint64_t *gen;       /* the target's shared page (proc_page.h, the generation first), NULL: not known (no ranges kept) */
    DWORD gen_il;              /* our integrity level when we got it */
    uint64_t at_gen;
    struct { uintptr_t lo, hi; } r[8];
    int nr, next;
    uintptr_t none_lo, none_hi;   /* nothing to read there at generation none_gen: reads fail without asking (remote_touch) */
    uint64_t none_gen;
    uint64_t target_max;       /* cached target lpMaximumApplicationAddress (MLI-2) */
    uint64_t target_stack_lo, target_stack_hi;   /* cached target Linux [stack] range (MLI-2) */
    bool target_limits_done;
};
void tt_wpm_cache_free(tt_wpm_cache *c)
{
    if (c->memfd >= 0) close(c->memfd);
    if (c->gen) munmap((void *)c->gen, 4096);
    pthread_mutex_destroy(&c->lock);
    free(c);
}
static tt_wpm_cache *wpm_cache(tt_object *o)
{
    tt_wpm_cache *c = __atomic_load_n(&o->u.process.wpm, __ATOMIC_ACQUIRE);
    if (c) return c;
    c = (tt_wpm_cache *)calloc(1, sizeof *c);
    if (!c) return NULL;
    pthread_mutex_init(&c->lock, NULL);
    c->memfd = -1;
    tt_wpm_cache *none = NULL;
    if (!__atomic_compare_exchange_n(&o->u.process.wpm, &none, c, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) { tt_wpm_cache_free(c); return none; }
    return c;
}
static void wpm_cache_gen(tt_wpm_cache *c, pid_t pid)   /* (c->lock) */
{
    if (c->gen || tt_proc_stopped(pid)) return;
    c->gen = tt_hbroker_vm_gen(pid);
    if (c->gen) { c->at_gen = __atomic_load_n(c->gen, __ATOMIC_ACQUIRE); c->gen_il = tt_process_il(); }
}
tt_proc_page *tt_proc_page_of(tt_object *o, int pid)
{
    tt_wpm_cache *c = wpm_cache(o);
    if (!c) return NULL;
    tt::SysvScopedLock l(c->lock);
    wpm_cache_gen(c, pid);
    if (c->gen && tt_process_il() < c->gen_il) return NULL;   /* (we lowered ourselves since: its broker decides) */
    tt_proc_page *p = (tt_proc_page *)(uintptr_t)c->gen;
    return p && p->version == TT_PROC_PAGE_VERSION ? p : NULL;
}
static bool remote_read_limits(tt_object *o, pid_t pid, uint64_t *tmax_out, uint64_t *slo_out, uint64_t *shi_out)
{
    tt_wpm_cache *c = wpm_cache(o);
    if (!c) return false;
    if (__builtin_expect(__atomic_load_n(&c->target_limits_done, __ATOMIC_ACQUIRE), 1)) {
        *tmax_out = c->target_max; *slo_out = c->target_stack_lo; *shi_out = c->target_stack_hi;
        return true;
    }
    uint64_t tmax = 0, slo = 0, shi = 0;
    bool has_above_4g = false, has_high_seal = false;
    {
        char mp[48]; snprintf(mp, sizeof mp, "/proc/%d/maps", (int)pid);
        if (FILE *f = fopen(mp, "re")) {
            std::string line;
            while (tt_getline_str(f, line)) {
                unsigned long long lo, hi; char perms[5];
                if (sscanf(line.c_str(), "%llx-%llx %4s", &lo, &hi, perms) != 3) continue;
                if (hi > UINT64_C(0x100000000)) has_above_4g = true;
                if (lo <= 0x7FFF0000ull && hi > 0x7FFF0000ull && perms[0] == '-' && perms[1] == '-' && perms[2] == '-') has_high_seal = true;
                if (strstr(line.c_str(), "[stack]") && hi > lo) { slo = lo; shi = hi; }
            }
            fclose(f);
        }
    }
    tt_proc_page *pg = tt_proc_page_of(o, pid);
    if (pg && pg->bits == 64) {
        tmax = UINT64_C(0x7FFFFFFEFFFF);
    } else if (!tt_proc_stopped(pid)) {
        tt_vm_mbi v = {};
        DWORD e = tt_hbroker_vm(pid, TT_VM_QUERY, 0x7FFF0000u, 0, 0, 0, 0, NULL, &v);
        if (e == ERROR_INVALID_PARAMETER && !tt_hb_vm_noanswer) {
            tmax = 0x7FFEFFFFu;
        } else if (e == 0) {
            if (pg && pg->bits == 32) {
                tmax = 0xFFFEFFFFu;
            } else {
                tt_vm_mbi v64 = {};
                DWORD e64 = tt_hbroker_vm(pid, TT_VM_QUERY, UINT64_C(0x100000000), 0, 0, 0, 0, NULL, &v64);
                tmax = (e64 == 0) ? UINT64_C(0x7FFFFFFEFFFF) : 0xFFFEFFFFu;
            }
        }
    }
    if (!tmax) {
        if (has_above_4g) tmax = UINT64_C(0x7FFFFFFEFFFF);
        else tmax = has_high_seal ? 0x7FFEFFFFu : 0xFFFEFFFFu;
    }
    {
        tt::SysvScopedLock l(c->lock);
        if (!c->target_limits_done) {
            c->target_max = tmax;
            c->target_stack_lo = slo;
            c->target_stack_hi = shi;
            __atomic_store_n(&c->target_limits_done, true, __ATOMIC_RELEASE);
        } else {
            tmax = c->target_max; slo = c->target_stack_lo; shi = c->target_stack_hi;
        }
    }
    *tmax_out = tmax; *slo_out = slo; *shi_out = shi;
    return true;
}
/* A read of [a, a + n) in process pid failed at a: memory that Titania only fills or opens when the process touches it (a
 * builtin DLL's export directory, a page that was PAGE_NOACCESS) is there on Windows. true: it is now, read again. */
static bool remote_touch(HANDLE p, pid_t pid, uintptr_t a, size_t n)
{
    tt::Ref o = tt::handle(p, TT_OBJ_PROCESS);
    tt_wpm_cache *c = o ? wpm_cache(o.get()) : NULL;
    if (!c) return false;
    uint64_t g = 0;
    {
        tt::SysvScopedLock l(c->lock);
        wpm_cache_gen(c, pid);
        g = c->gen ? __atomic_load_n(c->gen, __ATOMIC_ACQUIRE) : 0;
        if (c->gen && g == c->none_gen && a >= c->none_lo && a < c->none_hi) return false;
    }
    tt_vm_mbi v; uint64_t touched = 0;
    if (DWORD e = tt_hbroker_vm(pid, TT_VM_QUERY, a, n, 0, 0, 0, NULL, &v, NULL, &touched)) {
        if (e != ERROR_INVALID_PARAMETER || !((uint64_t)a >> 32)) return false;
        v = {}; v.base = 1ull << 32; v.size = 0 - v.base;   /* a 32-bit process: nothing there, ever */
    }
    if (touched) return true;
    /* committed memory that may be read: another thread's question filled it meanwhile (bug: "not by me" was taken for "not
     * there"), or a DLL is just being set up: it is there in a moment, and nothing says so (bug: it was remembered, and a
     * debugger waiting for the DLL did not see it). The caller reads once more */
    const bool commit = v.state == 0x1000 /* MEM_COMMIT */;
    if (commit && !(v.protect & 0x100 /* PAGE_GUARD */) && (v.protect & 0xFF) != 0x01 /* PAGE_NOACCESS */) return true;
    tt::SysvScopedLock l(c->lock);
    /* committed, but not to be read: the pages asked for; else the whole region */
    if (commit) { v.base = a & ~(uintptr_t)0xFFF; v.size = (((uint64_t)a + n + 0xFFF) & ~0xFFFull) - v.base; }
    c->none_lo = (uintptr_t)v.base; c->none_hi = v.base + v.size > UINTPTR_MAX ? UINTPTR_MAX : (uintptr_t)(v.base + v.size); c->none_gen = g;
    return false;
}
extern bool tt_vm_guard_consume(const void *addr);   /* kernel32.cpp */
/* the region of process pid (0: ours) at a: its state, protection, type and end; false: none (beyond user space). Ours
 * through the runtime's own query, not the VirtualQuery export (on Windows kernelbase calls NtQueryVirtualMemory: a hook
 * on VirtualQuery never sees WriteProcessMemory; review 179 L3) */
static bool query_region(pid_t pid, uintptr_t a, vm_region &g)
{
    if (pid) {
        tt_vm_mbi v;
        if (tt_hbroker_vm(pid, TT_VM_QUERY, a, 0, 0, 0, 0, NULL, &v) || v.base > (uint64_t)UINTPTR_MAX) return false;
        uint64_t end = v.base + v.size;
        g = { v.state, v.protect, v.type, end > (uint64_t)UINTPTR_MAX || end < v.base ? UINTPTR_MAX : (uintptr_t)end };
        return true;
    }
    struct { void *b, *ab; DWORD ap; TT_PAD64(p0) SIZE_T size; DWORD state, prot, type; TT_PAD64(p1) } mbi;   /* MEMORY_BASIC_INFORMATION */
    DWORD err;
    if (!tt_virtual_query((const void *)a, &mbi, sizeof mbi, &err)) return false;
    uintptr_t end = (uintptr_t)mbi.b + mbi.size;
    g = { mbi.state, mbi.prot, mbi.type, end < (uintptr_t)mbi.b ? UINTPTR_MAX : end };
    return true;
}
static DWORD set_protect(pid_t pid, uintptr_t a, size_t n, DWORD prot, DWORD *old)
{
    if (pid) { uint64_t o = 0; DWORD e = tt_hbroker_vm(pid, TT_VM_PROTECT, a, n, 0, prot, 0, &o, NULL); *old = (DWORD)o; return e; }
    return tt_virtual_protect((void *)a, n, prot, old);   /* (not the hookable export, review 179 L3) */
}
/* the count of a short write: what was written, 0 when the source is not readable to its end (Windows checks the whole
 * source before it writes: Wine's kernel32 virtual tests; bug, review 179 L1: the bytes before the fault were reported) */
static bool buf_readable(const void *buf, size_t w, size_t n)
{
    if (w > n || n > ~(uintptr_t)0 - (uintptr_t)buf) return false;
    extern bool tt_vm_ws_materialize(const void *addr, size_t len);   /* kernel32_vm.cpp */
    for (uintptr_t p = (uintptr_t)buf + w, end = (uintptr_t)buf + n; p < end && p >= (uintptr_t)buf; ) {
        char one; struct iovec l = { &one, 1 }, r = { (void *)p, 1 };
        if (process_vm_readv(getpid(), &l, 1, &r, 1, 0) != 1) {
            tt_vm_ws_materialize((void *)p, 1);   /* (or another thread did) */
            if (process_vm_readv(getpid(), &l, 1, &r, 1, 0) != 1) return false;
        }
        if (p > ~(uintptr_t)0 - 0xFFF) break;
        p = (p | 0xFFF) + 1;
    }
    return true;
}
static size_t short_count(const void *buf, size_t w, size_t n)
{
    return buf_readable(buf, w, n) ? w : 0;
}
/* writes [addr, addr + n) of our process, the pages as their protection allows (process_vm_writev does not write
 * through it, nor trigger SIGSEGV COW on armed PAGE_WRITECOPY/PAGE_EXECUTE_WRITECOPY views) */
static DWORD vm_write(void *addr, const void *buf, SIZE_T n, SIZE_T *done)
{
    struct iovec l = { (void *)buf, n }, r = { addr, n };
    ssize_t w = n ? process_vm_writev((pid_t)tt_self_pid(), &l, 1, &r, 1, 0) : 0;
    if (w < 0) w = 0;
    if ((size_t)w < n) {
        if (!buf_readable(buf, (size_t)w, n)) {
            w = 0;
        } else {
            extern bool tt_vm_ws_materialize(const void *addr, size_t len);    /* kernel32_vm.cpp */
            extern bool tt_vm_cow_materialize(void *addr, size_t len);         /* kernel32_vm.cpp */
            tt_vm_ws_materialize((char *)addr + w, n - (size_t)w);
            tt_vm_cow_materialize((char *)addr + w, n - (size_t)w);
            /* also when both found nothing to do: another thread was faster */
            struct iovec l2 = { (char *)buf + w, n - (size_t)w }, r2 = { (char *)addr + w, n - (size_t)w };
            ssize_t w2 = process_vm_writev(getpid(), &l2, 1, &r2, 1, 0);
            if (w2 > 0) w += w2;
        }
    }
    if (done) *done = (SIZE_T)w;
    return w >= 0 && (SIZE_T)w == n ? 0 : ERROR_PARTIAL_COPY;
}
/* ok bytes of [a, a + n) written through /proc/<pid>/mem (which writes through any protection: ok is what may be written) */
static DWORD mem_write(int memfd, uintptr_t a, const void *buf, size_t ok, size_t n, SIZE_T *done)
{
    ssize_t w = 0;
    if (ok) {
        do { w = pwrite(memfd, buf, ok, (off_t)a); } while (w < 0 && errno == EINTR);
    }
    if (w < 0) {   /* a kernel that does not write through the protection for us (proc_mem.force_override), or the source */
        int err = errno;
        if (done) *done = 0;
        return err == EACCES || err == EPERM ? ERROR_ACCESS_DENIED : ERROR_PARTIAL_COPY;
    }
    if ((size_t)w < n) w = (ssize_t)short_count(buf, (size_t)w, n);
    if (done) *done = (SIZE_T)w;
    return (size_t)w == n ? 0 : ERROR_PARTIAL_COPY;
}
/* process pid is stopped as a whole (from Linux: SIGSTOP): its broker cannot answer until it continues.
 * Cache only running (stopped == false) results for 20 ms; stopped == true invalidates any cached slot
 * so a resumed (SIGCONT) process is never spuriously rejected. */
bool tt_proc_stopped(pid_t pid)
{
    static uint64_t cache[16];   /* [0..23]: pid (1..0xFFFFFF), [25..63]: mono_ms (39-bit); only stopped==false cached */
    uint64_t now_ms = 0;
    bool cacheable = pid > 0 && (uint32_t)pid <= 0xFFFFFFu;
    unsigned idx = 0;
    if (cacheable) {
        struct timespec ts;
        if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0) {
            now_ms = ((uint64_t)ts.tv_sec * 1000ull + (uint64_t)ts.tv_nsec / 1000000ull) & 0x7FFFFFFFFFull;
            idx = ((uint32_t)pid * 2654435761u) >> 28;
            uint64_t v = __atomic_load_n(&cache[idx], __ATOMIC_RELAXED);
            if ((v & 0xFFFFFFu) == (uint32_t)pid) {
                uint64_t age = (now_ms - (v >> 25)) & 0x7FFFFFFFFFull;
                if (age < 20u) return false;
            }
        } else {
            cacheable = false;
        }
    }
    char p[48]; snprintf(p, sizeof p, "/proc/%d/stat", (int)pid);
    int fd;
    do { fd = open(p, O_RDONLY | O_CLOEXEC); } while (fd < 0 && errno == EINTR);
    bool stopped = false;
    if (fd >= 0) {
        char b[512]; ssize_t k;
        do { k = read(fd, b, sizeof b - 1); } while (k < 0 && errno == EINTR);
        close(fd);
        if (k > 0) {
            b[k] = 0;
            const char *e = strrchr(b, ')');
            stopped = e && e[1] == ' ' && (e[2] == 'T' || e[2] == 't');
        }
    }
    if (cacheable) {
        if (stopped) {
            uint64_t cur = __atomic_load_n(&cache[idx], __ATOMIC_RELAXED);
            if ((cur & 0xFFFFFFu) == (uint32_t)pid)
                __atomic_store_n(&cache[idx], 0ull, __ATOMIC_RELAXED);
        } else {
            uint64_t entry = (uint64_t)(uint32_t)pid | (now_ms << 25);
            __atomic_store_n(&cache[idx], entry, __ATOMIC_RELAXED);
        }
    }
    return stopped;
}
/* a process whose broker does not answer (stopped from Linux, or not Titania): the Windows protection of a's page
 * from the Linux one the runtime gave it (win_to_prot: writable only for RW, WC, ERW, EWC; executable and not writable for
 * EXECUTE(_READ); guard pages and uncommitted memory have none) in /proc/<pid>/maps. 1: writable, *wr: how much of
 * [a, a + n) lies in writable mappings; 2: EXECUTE(_READ), *wr: how much lies in its mapping; 0: anything else */
static int maps_class(pid_t pid, uintptr_t a, size_t n, size_t *wr, uint64_t tmax = 0)
{
    *wr = 0;
    if (tmax && (uint64_t)a > tmax) return 0;
    char p[48]; snprintf(p, sizeof p, "/proc/%d/maps", (int)pid);
    FILE *f = fopen(p, "re");
    if (!f) return 0;
    std::string line;
    uintptr_t at = a, end = a + n < a ? UINTPTR_MAX : a + n;
    if (tmax && tmax < UINTPTR_MAX && end > (uintptr_t)(tmax + 1)) end = (uintptr_t)(tmax + 1);
    int cls = 0;
    while (tt_getline_str(f, line)) {
        unsigned long long lo, hi; char perms[5];
        if (sscanf(line.c_str(), "%llx-%llx %4s", &lo, &hi, perms) != 3 || lo > UINTPTR_MAX) continue;
        if (strstr(line.c_str(), "[stack]") || strstr(line.c_str(), "[heap]") || strstr(line.c_str(), "[vdso]") || strstr(line.c_str(), "[vvar")) continue;
        uintptr_t h = hi > UINTPTR_MAX ? UINTPTR_MAX : (uintptr_t)hi;
        if (!cls) {
            if (h <= a) continue;
            if (lo > a) break;
            if (perms[1] != 'w') { if (perms[2] == 'x') { cls = 2; at = h; } break; }
            cls = 1;
        } else if (lo != at || perms[1] != 'w') break;
        at = h;
        if (at >= end) break;
    }
    fclose(f);
    if (cls) *wr = at >= end ? (size_t)(end - a) : (size_t)(at - a);
    return cls;
}
/* the write to a process without an answering broker: through the cache's /proc/<pid>/mem, by maps_class. A PAGE_EXECUTE(_READ)
 * first page is written to the end of its mapping: the outcome of Windows' protect, write and restore (review 168 P1: a
 * suspend-patch-resume of code waited for the broker's timeout, then could not write it) */
static DWORD nobroker_write(pid_t pid, int pidfd, int memfd, uintptr_t a, const void *buf, size_t n, SIZE_T *done, bool unprotect, uint64_t tmax = 0)
{
    size_t wr = 0;
    int cls = maps_class(pid, a, n, &wr, tmax);
    if (!still_there(pidfd)) return ERROR_ACCESS_DENIED;   /* (the maps were that process's) */
    if (cls == 1 || (cls == 2 && unprotect)) return mem_write(memfd, a, buf, wr, n, done);
    if (unprotect) return ERROR_NOACCESS;
    if (done) *done = 0;
    return n ? ERROR_PARTIAL_COPY : 0;
}
/* another process's write through the cache's /proc/<pid>/mem, opened once and then checked against the pidfd: it holds that
 * process's memory from then on, which a pid named at each call would not (review 145 (d)). The writable ranges come from
 * and go to the cache: the common case, a writable range written before, takes no broker round trip */
static DWORD remote_write(tt_object *o, tt_wpm_cache *c, pid_t pid, int pidfd, uintptr_t a, const void *buf, size_t n, SIZE_T *done, bool unprotect)
{
    pthread_mutex_lock(&c->lock);
    if (c->memfd < 0) {
        char mp[48]; snprintf(mp, sizeof mp, "/proc/%d/mem", (int)pid);
        int fd;
        do { fd = open(mp, O_RDWR | O_CLOEXEC); } while (fd < 0 && errno == EINTR);
        if (fd < 0) { int e = errno; pthread_mutex_unlock(&c->lock); return e == EACCES || e == EPERM ? ERROR_ACCESS_DENIED : ERROR_PARTIAL_COPY; }
        if (!still_there(pidfd)) { close(fd); pthread_mutex_unlock(&c->lock); return ERROR_ACCESS_DENIED; }
        c->memfd = fd;
    }
    wpm_cache_gen(c, pid);
    uint64_t g = c->gen ? __atomic_load_n(c->gen, __ATOMIC_ACQUIRE) : 0;   /* (read before the query: a change during it shows) */
    if (c->gen && g != c->at_gen) { c->nr = 0; c->at_gen = g; }
    bool cached = false;
    if (c->gen && n) for (int i = 0; i < c->nr && !cached; i++) cached = c->r[i].lo <= a && a + n <= c->r[i].hi && a + n > a;
    int memfd = c->memfd;
    pthread_mutex_unlock(&c->lock);
    if (cached) return mem_write(memfd, a, buf, n, n, done);
    auto nb_write = [&]() {
        uint64_t tmax = 0, slo = 0, shi = 0;
        if (o) remote_read_limits(o, pid, &tmax, &slo, &shi);
        return nobroker_write(pid, pidfd, memfd, a, buf, n, done, unprotect, tmax);
    };
    if (tt_proc_stopped(pid)) return nb_write();
    bool noanswer = false, is_image = false;
    uintptr_t span = 0;
    size_t ok = remote_writable(pid, a, n, &noanswer, &span, &is_image);
    if (noanswer) return nb_write();
    if (ok) {
        if (is_image) {
            /* materialize any unbuilt lazy_dir and activate target hook chaining before the bytes land */
            tt_hbroker_note_write(pid, a, ok);
        } else if (c->gen) {
            pthread_mutex_lock(&c->lock);
            if (c->at_gen == g) { int i = c->nr < 8 ? c->nr++ : (c->next++ & 7); c->r[i].lo = a & ~(uintptr_t)0xFFF; c->r[i].hi = span; }
            pthread_mutex_unlock(&c->lock);
        }
        return mem_write(memfd, a, buf, ok, n, done);
    }
    if (!unprotect) { if (done) *done = 0; return n ? ERROR_PARTIAL_COPY : 0; }
    vm_region r;
    if (!query_region(pid, a, r)) return tt_hb_vm_noanswer ? nb_write() : ERROR_INVALID_PARAMETER;
    if (r.state != 0x1000 /* MEM_COMMIT */) return ERROR_NOACCESS;
    switch (r.protect & 0xFF) {
    case 0x04: case 0x08: case 0x40: case 0x80:   /* writable: 0 bytes, a guard page, or changed meanwhile */
        if ((r.protect & 0x100 /* PAGE_GUARD */) && n) {   /* the kernel's write uses the guard up and fails (review 179 L2) */
            DWORD old;
            set_protect(pid, a & ~(uintptr_t)0xFFF, 0x1000, r.protect & ~0x100u, &old);
            if (done) *done = 0;
            return ERROR_PARTIAL_COPY;
        }
        return mem_write(memfd, a, buf, 0, n, done);
    case 0x10: case 0x20: {   /* PAGE_EXECUTE, PAGE_EXECUTE_READ (a guard too: Wine's kernelbase masks it, the protection is restored) */
        if (!n) { if (done) *done = 0; return 0; }
        uintptr_t lo = a & ~(uintptr_t)0xFFF, hi = (a + n + 0xFFF) & ~(uintptr_t)0xFFF;
        if (hi > r.end || hi < lo) hi = r.end;
        DWORD old = 0, ignored;
        DWORD e = set_protect(pid, lo, hi - lo, r.type == 0x20000 /* MEM_PRIVATE */ ? 0x40 : 0x80, &old);
        if (e && r.type == 0x1000000 /* MEM_IMAGE */) e = set_protect(pid, lo, hi - lo, 0x40, &old);   /* (image pages are private copies anyway) */
        if (e) return e;
        e = mem_write(memfd, a, buf, hi - a >= n ? n : hi - a, n, done);
        set_protect(pid, lo, hi - lo, old, &ignored);
        return e;
    }
    default: return ERROR_NOACCESS;
    }
}
/* process memory writes: 0 or the Win32 error. unprotect false: NtWriteVirtualMemory (PROCESS_VM_WRITE; never changes a
 * protection; a page it cannot write: ERROR_PARTIAL_COPY with what was written). unprotect true: kernelbase's
 * WriteProcessMemory (also PROCESS_VM_OPERATION), where the protection of the first page decides (Wine's kernel32 virtual
 * tests, run on Windows): writable pages are written as they are; PAGE_EXECUTE and PAGE_EXECUTE_READ are made writable
 * (PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY for views and images) up to the end of their region for the write and
 * restored after it; anything else (PAGE_READONLY, PAGE_NOACCESS, free or reserved memory) is ERROR_NOACCESS with nothing
 * written and *done untouched. A guard bit does not count (Wine's kernelbase masks it): a writable guard page has its guard
 * used up by the write, which fails (ERROR_PARTIAL_COPY, 0 written). Bug (topic 179): every committed page was written
 * through its protection, and our own process's PAGE_NOACCESS pages too. */
static DWORD tt_vm_write_impl(HANDLE p, void *addr, const void *buf, SIZE_T n, SIZE_T *done, bool unprotect, NTSTATUS *nt_out)
{
    extern NTSTATUS tt_vm_target_nt_ex(HANDLE p, DWORD need, pid_t *pid, DWORD *granted_out, bool *can_query_out);
    pid_t pid = 0; int pidfd = -1;
    DWORD granted = 0;
    bool can_query = false;
    NTSTATUS st = p == (HANDLE)(LONG_PTR)-1 ? 0
        : (unprotect ? tt_vm_target_nt_ex(p, 0x20 | 0x8 /* PROCESS_VM_WRITE | PROCESS_VM_OPERATION */, &pid, &granted, &can_query)
                     : tt_vm_target_nt(p, 0x20, &pid));
    if (st) {
        /* Recorded on Windows 11 26100 (sweep427, q1440.write): kernelbase asks for the page first. Without a right to query it is
         * ERROR_ACCESS_DENIED. With one, but no VM right, a page that would not be written with all rights either is ERROR_NOACCESS,
         * a writable or executable one ERROR_ACCESS_DENIED, with the count 0 for the writable. A right to query and one VM right
         * other than PROCESS_VM_OPERATION are not recorded: ERROR_NOACCESS as before (tests/process.c). */
        if (unprotect && st == (NTSTATUS)0xC0000022 && (granted & 0x1400) && !(granted & 0x8 /* PROCESS_VM_OPERATION */)) {
            const bool no_vm = !(granted & 0x30 /* PROCESS_VM_READ | PROCESS_VM_WRITE */);
            vm_region rg = {};
            if (can_query) query_region(pid, (uintptr_t)addr, rg);
            const bool writable = writable_prot(rg.state, rg.protect) || (!pid && !n);
            if (!(writable ? !pid || no_vm : no_vm && (rg.protect & 0x30 /* PAGE_EXECUTE, PAGE_EXECUTE_READ */))) st = (NTSTATUS)0xC0000005;
            else if (writable && pid && done) *done = 0;
        }
        if (nt_out) *nt_out = st;
        return tt_ntstatus_to_dos_error(st);
    }
    uintptr_t a = (uintptr_t)addr;
    if (n && (n > ~(uintptr_t)0 - a || n > ~(uintptr_t)0 - (uintptr_t)buf)) {
        /* WriteProcessMemory asks for the page first: nothing at all there is ERROR_INVALID_PARAMETER, and what is not written because of it
         * leaves the count alone (sweep111, q1440.vm.*.WriteProcessMemory.*.{wrap,max}) */
        vm_region g = {};
        const bool ask = unprotect && !pid && n > ~(uintptr_t)0 - a, found = ask && query_region(0, a, g);
        if (ask && !found) return ERROR_INVALID_PARAMETER;
        if (done && !(ask && !writable_prot(g.state, g.protect) && !(g.protect & 0x30))) *done = 0;
        if (nt_out) *nt_out = (NTSTATUS)0xC0000005;
        return ERROR_NOACCESS;
    }
    if (n) {
        uintptr_t bhlo = 0;
        if (__builtin_expect(local_hidden_first((uintptr_t)buf, n, &bhlo), 0)) {
            if (pid) { if (done) *done = 0; return ERROR_PARTIAL_COPY; }
            buf = nullptr;   /* same as past(buf): fails cleanly with exact Win11 precedence */
        }
    }
    if (pid && p != (HANDLE)(LONG_PTR)-1) {
        tt::Ref o = tt::handle(p, TT_OBJ_PROCESS);
        if (o) pidfd = o->u.process.pidfd;
        tt_wpm_cache *c = o ? wpm_cache(o.get()) : NULL;
        if (!c) return ERROR_NOT_ENOUGH_MEMORY;
        return remote_write(o.get(), c, pid, pidfd, a, buf, n, done, unprotect);
    }
    if (!TT_64 && n) {   /* above a 32-bit program's limit lies the runtime's own memory, its stack too (sweep111, q1440.vm.*.WriteProcessMemory.*) */
        extern uintptr_t tt_max_app_address(void);
        const uintptr_t max = tt_max_app_address();
        if (__builtin_expect((uintptr_t)buf + n - 1 > max, 0)) buf = nullptr;   /* (as if nothing were there) */
        if (__builtin_expect(a + n - 1 > max, 0)) {
            if (a <= max) { DWORD e = tt_vm_write_impl(p, addr, buf, max - a + 1, done, unprotect, nt_out); return e ? e : ERROR_PARTIAL_COPY; }
            vm_region g;
            if (!unprotect) { if (done) *done = 0; return ERROR_PARTIAL_COPY; }
            return query_region(0, a, g) ? ERROR_NOACCESS : ERROR_INVALID_PARAMETER;
        }
    }
    if (n) {
        /* MLI-1: reject writes targeting local hidden runtime ranges (host [stack], SYSSTACK/ALTSTACK, internal slabs) */
        uintptr_t ahlo = 0;
        if (__builtin_expect(local_hidden_first(a, n, &ahlo), 0)) {
            if (ahlo > a) {
                DWORD e = tt_vm_write_impl(p, addr, buf, ahlo - a, done, unprotect, nt_out);
                return e ? e : ERROR_PARTIAL_COPY;
            }
            if (!unprotect) { if (done) *done = 0; return ERROR_PARTIAL_COPY; }
            return ERROR_NOACCESS;
        }
    }
    if (!unprotect && n >= 512 && (a >> 12) != ((a + n - 1) >> 12)) {
        /* Windows MiDoMappedCopy (>= POOL_COPY_BYTES=512): probes target pages before writing so a later
         * unwritable page returns STATUS_PARTIAL_COPY with writable prefix count without mutating page 0. */
        uintptr_t end_a = a + n;
        SIZE_T writable = 0;
        bool retried_lazy = false;
        for (uintptr_t cur = a; cur < end_a; ) {
            vm_region rg;
            bool ok_q = query_region(0, cur, rg);
            if (!ok_q || !writable_prot(rg.state, rg.protect)) {
                if (!retried_lazy && tt_lazy_export_dir((const void *)cur, end_a - cur)) {
                    retried_lazy = true;
                    continue;
                }
                if (writable > 0) {
                    if (done) *done = writable;
                    return ERROR_PARTIAL_COPY;
                }
                break;
            }
            if (rg.end <= cur) break;
            uintptr_t step = (rg.end < end_a ? rg.end : end_a) - cur;
            writable += step;
            cur += step;
        }
    }
    if (n || !unprotect) {
        /* one system call: a byte written means a page writable on Windows too (the runtime makes no page writable for a
         * protection that is not), and NtWriteVirtualMemory stops at the first one that is not either (review 179 M1: a
         * query first, a parse of /proc/self/maps for heap and stack memory, on every write) */
        SIZE_T got = 0;
        DWORD e = vm_write(addr, buf, n, &got);
        if (e && n && got < n && tt_lazy_export_dir((const char *)addr + got, n - got)) {
            SIZE_T more = 0;
            e = vm_write((char *)addr + got, (const char *)buf + got, n - got, &more);
            got += more;
        }
        if (got) tt_note_ntdll_write(addr, got);
        if (got || !unprotect) { if (done) *done = got; return e; }
    }
    vm_region g;
    if (!query_region(0, a, g)) return ERROR_INVALID_PARAMETER;
    if (g.state != 0x1000 /* MEM_COMMIT */) return ERROR_NOACCESS;
    switch (g.protect & 0xFF) {
    case 0x04: case 0x08: case 0x40: case 0x80:   /* PAGE_READWRITE, PAGE_WRITECOPY, PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY */
        if ((g.protect & 0x100 /* PAGE_GUARD */) && n) { tt_vm_guard_consume(addr); if (done) *done = 0; return ERROR_PARTIAL_COPY; }
        {
            SIZE_T got = 0;
            DWORD e = vm_write(addr, buf, n, &got);
            if (got) tt_note_ntdll_write(addr, got);
            if (done) *done = got;
            return e;
        }
    case 0x10: case 0x20: {   /* PAGE_EXECUTE, PAGE_EXECUTE_READ */
        if (!n) return vm_write(addr, buf, n, done);
        uintptr_t lo = a & ~(uintptr_t)0xFFF, hi = (a + n + 0xFFF) & ~(uintptr_t)0xFFF;
        if (hi > g.end || hi < lo) hi = g.end;
        DWORD old = 0, ignored;
        DWORD e = set_protect(0, lo, hi - lo, g.type == 0x20000 /* MEM_PRIVATE */ ? 0x40 : 0x80, &old);
        if (e && g.type == 0x1000000 /* MEM_IMAGE */) e = set_protect(0, lo, hi - lo, 0x40, &old);   /* (image pages are private copies anyway) */
        if (e) return e;
        e = vm_write(addr, buf, n, done);
        set_protect(0, lo, hi - lo, old, &ignored);
        if (!e) { tt_note_ntdll_write(addr, n); __builtin___clear_cache((char *)addr, (char *)addr + n); }
        return e;
    }
    default: return ERROR_NOACCESS;
    }
}
DWORD tt_vm_write(HANDLE p, void *addr, const void *buf, SIZE_T n, SIZE_T *done, bool unprotect)
{
    return tt_vm_write_impl(p, addr, buf, n, done, unprotect, nullptr);
}
static WINAPI BOOL tt_WriteProcessMemory(HANDLE p, void *addr, const void *buf, SIZE_T n, SIZE_T *done)
{
    if (done && (local_hidden_first((uintptr_t)done, sizeof(*done), nullptr) || !tt_mem_writable(done, sizeof(*done)))) { tt_set_last_nt_error((NTSTATUS)0xC0000005); return FALSE; }
    NTSTATUS st = 0;
    if (DWORD e = tt_vm_write_impl(p, addr, buf, n, done, true, &st)) {
        if (!st) {
            st = e == ERROR_NOACCESS ? (NTSTATUS)0xC0000005 :
                 e == ERROR_PARTIAL_COPY ? (NTSTATUS)0x8000000D :
                 e == ERROR_INVALID_HANDLE ? (NTSTATUS)0xC0000008 :
                 e == ERROR_NOT_ENOUGH_MEMORY ? (NTSTATUS)0xC0000017 :
                 e == ERROR_ACCESS_DENIED ? (p != (HANDLE)(LONG_PTR)-1 && tt_spawn_ended(p) ? (NTSTATUS)0xC000010A : (NTSTATUS)0xC0000022) :
                 (NTSTATUS)0xC000000D;
        }
        tt_set_last_nt_error(st);
        return FALSE;
    }
    return TRUE;
}

/* ------------------------------------------------------------------ console input */

/* ReadConsoleW lives in console_input.cpp */

/* ------------------------------------------------------------------ date and time formatting */

struct wbuf {
    WCHAR s[512];
    tt::TryBuf dyn;
    size_t n = 0;
    bool using_dyn = false;
    bool oom = false;
    const WCHAR *data() const { return using_dyn ? (const WCHAR *)dyn.data() : s; }
    void addw(WCHAR c)
    {
        if (oom) return;
        if (!using_dyn) {
            if (n < 511) { s[n++] = c; return; }
            if (!dyn.append(s, n * sizeof(WCHAR))) { oom = true; return; }
            using_dyn = true;
        }
        if (!dyn.append(&c, sizeof(WCHAR))) { oom = true; return; }
        n = dyn.size() / sizeof(WCHAR);
    }
    void add(const char *a) { while (*a) addw((WCHAR)(unsigned char)*a++); }
    void adds(const WCHAR *a, size_t max = 512) { for (size_t i = 0; a[i] && i < max; i++) addw(a[i]); }
    void num(int v, int width) { char b[16]; snprintf(b, sizeof b, "%0*d", width, v); add(b); }
    void finish()
    {
        if (oom) return;
        WCHAR z = 0;
        if (!using_dyn) { s[n++] = 0; }
        else if (!dyn.append(&z, sizeof(WCHAR))) { oom = true; }
        else { n = dyn.size() / sizeof(WCHAR); }
    }
};
static bool valid_date(const SYSTEMTIME_ &st)
{
    if (st.wYear < 1601 || st.wYear > 30827 || st.wMonth < 1 || st.wMonth > 12 || st.wDay < 1) return false;
    static const BYTE md[12] = { 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 };
    int maxd = md[st.wMonth - 1];
    if (st.wMonth == 2 && (st.wYear % 4 == 0 && (st.wYear % 100 != 0 || st.wYear % 400 == 0))) maxd = 29;
    return st.wDay <= maxd;
}
static int dow(int y, int m, int d) { static const int t[] = { 0, 3, 2, 5, 0, 3, 5, 1, 4, 6, 2, 4 }; if (m < 3) y--; return (y + y / 4 - y / 100 + y / 400 + t[m - 1] + d) % 7; }
static void now_local(SYSTEMTIME_ *st)
{
    extern void tt_zone_look(void);
    tt_zone_look();
    tt_host_time t = tt_host_clock(CLOCK_REALTIME);
    int64_t lsec = t.sec + (int64_t)tt_local_offset(t.sec);
    int64_t days = lsec >= 0 ? lsec / 86400 : (lsec - 86399) / 86400;
    int64_t sod = lsec - days * 86400;
    int64_t y = 0; int m = 0, d = 0;
    tt_civil_from_days(days, &y, &m, &d);
    st->wYear = (WORD)y; st->wMonth = (WORD)m; st->wDay = (WORD)d;
    st->wDayOfWeek = (WORD)(((days + 4) % 7 + 7) % 7);
    st->wHour = (WORD)(sod / 3600); st->wMinute = (WORD)((sod % 3600) / 60); st->wSecond = (WORD)(sod % 60);
    st->wMilliseconds = (WORD)(t.nsec / 1000000u);
}
/* Check whether the next date format token (skipping non-token literals and quoted strings) is a day number (d or dd). */
static bool next_tok_is_day_num(const WCHAR *p)
{
    while (*p) {
        if (*p == '\'') {
            for (p++; *p; p++) { if (*p == '\'') { if (p[1] == '\'') { p++; continue; } p++; break; } }
            continue;
        }
        WCHAR c = *p;
        int run = 0; while (p[run] == c) run++;
        if (c == 'd' || c == 'M' || c == 'y' || c == 'g') return c == 'd' && run <= 2;
        p += run;
    }
    return false;
}
/* picture strings: runs of the same letter, quoted literals with '' for a quote; names from the locale */
static void format_picture(const tt_nls_locale *loc, const WCHAR *fmt, const SYSTEMTIME_ &st, bool date, wbuf &out, DWORD no_ov = 0)
{
    bool prev_was_day_num = false;
    for (const WCHAR *p = fmt; *p;) {
        WCHAR c = *p;
        if (c == '\'') {
            for (p++; *p; p++) { if (*p == '\'') { if (p[1] == '\'') { out.addw('\''); p++; continue; } p++; break; } out.addw(*p); }
            continue;
        }
        int run = 0; while (p[run] == c) run++;
        if (date && c == 'd') {
            if (run == 1) out.num(st.wDay, 1); else if (run == 2) out.num(st.wDay, 2);
            else out.adds(tt_nls_day(loc, dow(st.wYear, st.wMonth, st.wDay), run == 3));
            prev_was_day_num = (run <= 2);
        } else if (date && c == 'M') {
            if (run == 1) out.num(st.wMonth, 1); else if (run == 2) out.num(st.wMonth, 2);
            else if (run == 3) out.adds(tt_nls_month(loc, st.wMonth - 1, true));
            else if (prev_was_day_num || next_tok_is_day_num(p + run)) { WCHAR g[80]; if (tt_nls_info(loc, 0x10000000 | (0x38 + st.wMonth - 1), g, 80)) out.adds(g); }
            else out.adds(tt_nls_month(loc, st.wMonth - 1, false));
            prev_was_day_num = false;
        } else if (date && c == 'y') {
            if (run == 1) out.num(st.wYear % 100, 1); else if (run == 2) out.num(st.wYear % 100, 2); else out.num(st.wYear, 4);
            prev_was_day_num = false;
        } else if (date && c == 'g') { out.add("A.D."); prev_was_day_num = false; }
        else if (!date && (c == 'h' || c == 'H')) { int h = c == 'h' ? (st.wHour % 12 ? st.wHour % 12 : 12) : st.wHour; out.num(h, run >= 2 ? 2 : 1); }
        else if (!date && c == 'm') out.num(st.wMinute, run >= 2 ? 2 : 1);
        else if (!date && c == 's') out.num(st.wSecond, run >= 2 ? 2 : 1);
        else if (!date && c == 't') {
            WCHAR ampm[64];
            DWORD lt = st.wHour < 12 ? 0x28u : 0x29u;
            const WCHAR *m = no_ov ? tt_nls_str(loc, lt) : (tt_nls_info(loc, lt, ampm, 64) > 0 ? ampm : tt_nls_str(loc, lt));
            out.adds(m, run == 1 ? 1 : 512);
        }
        else for (int i = 0; i < run; i++) out.addw(c);
        p += run;
    }
}

/* GetDateFormat flags: one picture kind, none with a picture; LOCALE_NOUSEROVERRIDE goes with neither a picture
 * nor DATE_MONTHDAY (Win11 26100: ERROR_INVALID_FLAGS, checked after the locale and before the date) */
static bool date_flags_bad(DWORD flags, bool fmt)
{
    DWORD df = flags & (0x1u | 0x2u | 0x8u | 0x80u);
    return (flags & ~0xC00000FFu) || (fmt && df) || (df & (df - 1)) || ((fmt || (df & 0x80)) && (flags & 0x80000000u));
}
static bool date_format_buf(const tt_nls_locale *loc, DWORD flags, const SYSTEMTIME_ *date, const WCHAR *fmt, wbuf &out, bool prechecked = false)
{
    if (!prechecked) {
        if (!loc) { tt_set_last_error(ERROR_INVALID_PARAMETER); return false; }
        if (date_flags_bad(flags, fmt)) { tt_set_last_error(ERROR_INVALID_FLAGS); return false; }
    }
    SYSTEMTIME_ st;
    if (date) {
        if (!tt_peek_copy(&st, date, sizeof st) || !valid_date(st)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return false; }
    } else now_local(&st);
    WCHAR ov_fmt[256];
    if (fmt) {
        uint16_t f0 = 0;
        if (!tt_peek_u16(fmt, &f0)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return false; }
    } else {
        DWORD lt = (flags & 0x2) ? 0x20u : (flags & 0x8) ? 0x1006u : (flags & 0x80) ? 0x78u : 0x1Fu;   /* LONGDATE / YEARMONTH / MONTHDAY / SHORTDATE */
        fmt = (flags & 0x80000000u) ? tt_nls_str(loc, lt) : (tt_nls_info(loc, lt, ov_fmt, 256) > 0 ? ov_fmt : tt_nls_str(loc, lt));
    }
    format_picture(loc, fmt, st, true, out, flags & 0x80000000u);
    if (out.oom) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return false; }
    return true;
}
static int date_format(const tt_nls_locale *loc, DWORD flags, const SYSTEMTIME_ *date, const WCHAR *fmt, WCHAR *buf, int len)
{
    if (!loc) return (int)set_error_ret(ERROR_INVALID_PARAMETER, 0);
    if (date_flags_bad(flags, fmt)) return (int)set_error_ret(ERROR_INVALID_FLAGS, 0);
    if (len < 0 || (len && !buf)) return (int)set_error_ret(ERROR_INVALID_PARAMETER, 0);
    wbuf out;
    if (!date_format_buf(loc, flags, date, fmt, out, true)) return 0;
    return put_wide(out.data(), out.n, buf, len);
}
static bool time_flags_bad(DWORD flags, bool fmt)
{
    return (flags & ~0x8000000Fu) || (fmt && (flags & 0x80000000u));
}
static bool time_format_buf(const tt_nls_locale *loc, DWORD flags, const SYSTEMTIME_ *time, const WCHAR *fmt, wbuf &out, bool prechecked = false)
{
    if (!prechecked) {
        if (!loc) { tt_set_last_error(ERROR_INVALID_PARAMETER); return false; }
        if (time_flags_bad(flags, fmt != nullptr)) { tt_set_last_error(ERROR_INVALID_FLAGS); return false; }
    }
    SYSTEMTIME_ st;
    if (time) {
        if (!tt_peek_copy(&st, time, sizeof st) || st.wHour > 23 || st.wMinute > 59 || st.wSecond > 60) {
            tt_set_last_error(ERROR_INVALID_PARAMETER); return false;
        }
    } else now_local(&st);
    WCHAR ov_fmt[256];
    if (fmt) {
        uint16_t f0 = 0;
        if (!tt_peek_u16(fmt, &f0)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return false; }
    } else {
        fmt = (flags & 0x80000000u) ? tt_nls_str(loc, 0x1003) : (tt_nls_info(loc, 0x1003u, ov_fmt, 256) > 0 ? ov_fmt : tt_nls_str(loc, 0x1003));    /* LOCALE_STIMEFORMAT */
    }
    WCHAR trimmed[256];
    if (flags & (0x1 | 0x2 | 0x4 | 0x8)) {
        auto is_tspec = [](WCHAR c) { return c == 'h' || c == 'H' || c == 'm' || c == 's' || c == 't'; };
        /* flags trim the picture: drop the element, any preceding separator/literal back to the last kept specifier,
         * and any immediately following non-space separator characters before the next specifier */
        size_t o = 0, last_spec_end = 0;
        for (const WCHAR *p = fmt; *p && o < 255; ) {
            if (*p == '\'') {
                trimmed[o++] = *p++;
                while (*p && o < 254) {
                    WCHAR c = *p++;
                    trimmed[o++] = c;
                    if (c == '\'') {
                        if (*p == '\'' && o < 254) { trimmed[o++] = *p++; continue; }
                        break;
                    }
                }
                continue;
            }
            WCHAR c = *p;
            bool drop = ((flags & 0x1) && (c == 'm' || c == 's')) || ((flags & 0x2) && c == 's') || ((flags & 0x4) && c == 't');
            if (drop) {
                o = last_spec_end;
                while (*p == c) p++;
                while (*p && !is_tspec(*p) && *p != ' ' && *p != '\'') p++;
                continue;
            }
            if (is_tspec(c)) {
                WCHAR outc = (flags & 0x8) && c == 'h' ? 'H' : c;
                while (*p == c && o < 255) { trimmed[o++] = outc; p++; }
                last_spec_end = o;
            } else {
                trimmed[o++] = *p++;
            }
        }
        while (o && (trimmed[o - 1] == ' ' || trimmed[o - 1] == ':')) o--;
        size_t start = 0; while (start < o && trimmed[start] == ' ') start++;
        memmove(trimmed, trimmed + start, (o - start) * sizeof(WCHAR)); o -= start;
        trimmed[o] = 0; fmt = trimmed;
    }
    format_picture(loc, fmt, st, false, out, flags & 0x80000000u);
    if (out.oom) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return false; }
    return true;
}
static int time_format(const tt_nls_locale *loc, DWORD flags, const SYSTEMTIME_ *time, const WCHAR *fmt, WCHAR *buf, int len)
{
    if (!loc) return (int)set_error_ret(ERROR_INVALID_PARAMETER, 0);
    if (time_flags_bad(flags, fmt != nullptr)) return (int)set_error_ret(ERROR_INVALID_FLAGS, 0);
    if (len < 0 || (len && !buf)) return (int)set_error_ret(ERROR_INVALID_PARAMETER, 0);
    wbuf out;
    if (!time_format_buf(loc, flags, time, fmt, out, true)) return 0;
    return put_wide(out.data(), out.n, buf, len);
}
static WINAPI int tt_GetDateFormatW(DWORD lcid, DWORD flags, const SYSTEMTIME_ *date, const WCHAR *fmt, WCHAR *buf, int len)
{ return date_format(tt_nls_from_lcid(lcid), flags, date, fmt, buf, len); }
static WINAPI int tt_GetTimeFormatW(DWORD lcid, DWORD flags, const SYSTEMTIME_ *time, const WCHAR *fmt, WCHAR *buf, int len)
{ return time_format(tt_nls_from_lcid(lcid), flags, time, fmt, buf, len); }
static WINAPI int tt_GetDateFormatEx(const WCHAR *loc, DWORD flags, const SYSTEMTIME_ *d, const WCHAR *fmt, WCHAR *buf, int len, const WCHAR *cal)
{
    if (cal) return (int)set_error_ret(ERROR_INVALID_PARAMETER, 0);
    if (loc && !tt_safe_cwcsnlen(loc, 100, nullptr)) return (int)set_error_ret(ERROR_INVALID_PARAMETER, 0);
    return date_format(tt_nls_from_name_any(loc), flags, d, fmt, buf, len);
}
static WINAPI int tt_GetTimeFormatEx(const WCHAR *loc, DWORD flags, const SYSTEMTIME_ *t, const WCHAR *fmt, WCHAR *buf, int len)
{
    if (loc && !tt_safe_cwcsnlen(loc, 100, nullptr)) return (int)set_error_ret(ERROR_INVALID_PARAMETER, 0);
    return time_format(tt_nls_from_name_any(loc), flags, t, fmt, buf, len);
}
static int fmt_wide_to_cp(unsigned cp, const WCHAR *w, int wn, char *buf, int len)
{
    bool ascii = true;
    for (int i = 0; i < wn; i++) if (w[i] >= 0x80u) { ascii = false; break; }
    if (ascii) {
        if (!len) return wn;
        if (!buf || len < wn) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return 0; }
        if ((size_t)wn > 4096u - ((uintptr_t)buf & 4095u) && !tt_mem_writable(buf, (size_t)wn)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER); return 0;
        }
        char chunk[512];
        for (int off = 0; off < wn; ) {
            int take = wn - off < (int)sizeof chunk ? wn - off : (int)sizeof chunk;
            for (int j = 0; j < take; j++) chunk[j] = (char)w[off + j];
            if (!tt_poke_copy(buf + off, chunk, (size_t)take)) {
                tt_set_last_error(ERROR_INVALID_PARAMETER); return 0;
            }
            off += take;
        }
        return wn;
    }
    char tmp[512];
    int an = tt_utf16_to_mb(cp, w, wn, tmp, (int)sizeof tmp);
    if (an > 0) {
        if (!len) return an;
        if (!buf || len < an) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return 0; }
        if (!tt_poke_copy(buf, tmp, (size_t)an)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
        return an;
    }
    an = tt_utf16_to_mb(cp, w, wn, nullptr, 0);
    if (an <= 0) return 0;
    if (!len) return an;
    if (!buf || len < an) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return 0; }
    if (!tt_mem_writable(buf, (size_t)an)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    return tt_utf16_to_mb(cp, w, wn, buf, len);
}
static bool fmt_a_to_wide(unsigned cp, const char *fmt, WCHAR (&wf)[512], std::vector<WCHAR> &wf_dyn, const WCHAR *&fp)
{
    uintptr_t ppage = ~(uintptr_t)0;
    int i = 0;
    bool ascii = true;
    for (; i < 512; i++) {
        uintptr_t addr = (uintptr_t)(fmt + i);
        uint8_t c = 0;
        if ((addr >> 12) != ppage) {
            if (!tt_peek_u8((const void *)addr, &c)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return false; }
            ppage = addr >> 12;
        } else {
            c = (uint8_t)fmt[i];
        }
        if (c >= 0x80u) { ascii = false; break; }
        wf[i] = (WCHAR)c;
        if (!c) { fp = wf; return true; }
    }
    (void)ascii;
    int need = tt_mb_to_utf16(cp, fmt, -1, nullptr, 0);
    if (need <= 0) { tt_set_last_error(ERROR_INVALID_PARAMETER); return false; }
    if (need <= 512) {
        if (tt_mb_to_utf16(cp, fmt, -1, wf, 512) <= 0) { tt_set_last_error(ERROR_INVALID_PARAMETER); return false; }
        fp = wf;
    } else {
        if (!tt::try_vec_grow(wf_dyn, (size_t)need)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return false; }
        wf_dyn.resize((size_t)need);
        if (tt_mb_to_utf16(cp, fmt, -1, wf_dyn.data(), need) <= 0) { tt_set_last_error(ERROR_INVALID_PARAMETER); return false; }
        fp = wf_dyn.data();
    }
    return true;
}
static WINAPI int tt_GetDateFormatA(DWORD lcid, DWORD flags, const SYSTEMTIME_ *d, const char *fmt, char *buf, int len)
{
    if (len < 0 || (len && !buf)) return (int)set_error_ret(ERROR_INVALID_PARAMETER, 0);
    uint8_t f0 = 0;
    if (fmt && !tt_peek_u8(fmt, &f0)) return (int)set_error_ret(ERROR_INVALID_PARAMETER, 0);
    const tt_nls_locale *loc = tt_nls_from_lcid(lcid);
    if (!loc) return (int)set_error_ret(ERROR_INVALID_PARAMETER, 0);
    extern unsigned tt_nls_ansi_cp(const tt_nls_locale *L, DWORD flags);
    unsigned cp = tt_nls_ansi_cp(loc, flags);
    WCHAR wf[512];
    std::vector<WCHAR> wf_dyn;
    const WCHAR *fp = nullptr;
    if (fmt && !fmt_a_to_wide(cp, fmt, wf, wf_dyn, fp)) return 0;
    wbuf out;
    if (!date_format_buf(loc, flags, d, fp, out)) return 0;
    out.finish();
    if (out.oom) return (int)set_error_ret(ERROR_NOT_ENOUGH_MEMORY, 0);
    return fmt_wide_to_cp(cp, out.data(), (int)out.n, buf, len);
}
static WINAPI int tt_GetTimeFormatA(DWORD lcid, DWORD flags, const SYSTEMTIME_ *t, const char *fmt, char *buf, int len)
{
    if (len < 0 || (len && !buf)) return (int)set_error_ret(ERROR_INVALID_PARAMETER, 0);
    uint8_t f0 = 0;
    if (fmt && !tt_peek_u8(fmt, &f0)) return (int)set_error_ret(ERROR_INVALID_PARAMETER, 0);
    const tt_nls_locale *loc = tt_nls_from_lcid(lcid);
    if (!loc) return (int)set_error_ret(ERROR_INVALID_PARAMETER, 0);
    extern unsigned tt_nls_ansi_cp(const tt_nls_locale *L, DWORD flags);
    unsigned cp = tt_nls_ansi_cp(loc, flags);
    WCHAR wf[512];
    std::vector<WCHAR> wf_dyn;
    const WCHAR *fp = nullptr;
    if (fmt && !fmt_a_to_wide(cp, fmt, wf, wf_dyn, fp)) return 0;
    wbuf out;
    if (!time_format_buf(loc, flags & ~0x40000000u, t, fp, out)) return 0;
    out.finish();
    if (out.oom) return (int)set_error_ret(ERROR_NOT_ENOUGH_MEMORY, 0);
    return fmt_wide_to_cp(cp, out.data(), (int)out.n, buf, len);
}

/* ------------------------------------------------------------------ time-zone conversion */

/* kernel32.cpp: validated SYSTEMTIME <-> 100 ns ticks since 1601 (false for an invalid SYSTEMTIME / negative time) */
bool tt_systemtime_to_ticks(const WORD *f, int64_t *t);
bool tt_ticks_to_systemtime(int64_t t, WORD *f);
static_assert(sizeof(SYSTEMTIME_) == 16 && offsetof(SYSTEMTIME_, wMilliseconds) == 14, "SYSTEMTIME_ is WORD[8]");
static bool st_to_ticks(const SYSTEMTIME_ &st, int64_t *t) { return tt_systemtime_to_ticks(&st.wYear, t); }
static bool ticks_to_st(int64_t t, SYSTEMTIME_ *st) { return tt_ticks_to_systemtime(t, &st->wYear); }
/* Win11 special Jan-1 00:00 DST rule (e.g. Bangladesh 2009): treated as literal Jan 1 of `year`, not 1st weekday. */
static bool is_special_dst_date(const SYSTEMTIME_ &st)
{
    return st.wMonth == 1 && st.wDay == 1 && !st.wHour && !st.wSecond;
}
/* the transition of a TIME_ZONE_INFORMATION rule in a given year (wDay = week 1..5, 5 = last) */
static bool transition(const SYSTEMTIME_ &rule, int year, int64_t *t)
{
    if (rule.wYear) return st_to_ticks(rule, t);   /* absolute date */
    if (is_special_dst_date(rule)) {
        SYSTEMTIME_ s = rule;
        s.wYear = (WORD)year;
        return st_to_ticks(s, t);
    }
    if (rule.wMonth < 1 || rule.wMonth > 12 || rule.wDay < 1 || rule.wDay > 5 || rule.wDayOfWeek > 6) return false;
    static const int mdays[12] = { 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 };
    int dim = mdays[rule.wMonth - 1] + (rule.wMonth == 2 && ((year % 4 == 0 && year % 100) || year % 400 == 0));
    int first = dow(year, rule.wMonth, 1), day = 1 + (rule.wDayOfWeek - first + 7) % 7 + (rule.wDay - 1) * 7;
    while (day > dim) day -= 7;
    SYSTEMTIME_ s = { (WORD)year, rule.wMonth, 0, (WORD)day, rule.wHour, rule.wMinute, rule.wSecond, rule.wMilliseconds };
    return st_to_ticks(s, t);
}
/* bias (minutes, UTC = local + bias) in effect at a local time. Windows gives DaylightDate in local standard time
 * and StandardDate in local daylight time (CET: 02:00 in March, 03:00 in October, both 01:00 UTC). utc: local_ticks
 * is the standard-time local instant of a UTC time, so the end rule moves to standard time (bug: it was compared as
 * given, DST ended an hour late, 02:00 UTC in CET); else local_ticks is a wall-clock time, compared with both rules
 * as given (the repeated fall-back hour counts as daylight time, its first pass). No DaylightDate: Bias alone (Windows
 * ignores StandardBias then, Wine's kernel32 time tests). */
static bool bias_at(const TIME_ZONE_INFORMATION_ &tz, int64_t local_ticks, int year, bool utc, int local_year, LONG *bias)
{
    if (!tz.DaylightDate.wMonth) { *bias = tz.Bias; return true; }
    if (!tz.StandardDate.wMonth) { *bias = tz.Bias + tz.StandardBias; return true; }
    int64_t dst_start, dst_end;
    /* a rule with no date in the year (month 13, week 9) fails the conversion: ERROR_INVALID_PARAMETER (Win11 26100) */
    if (!transition(tz.DaylightDate, year, &dst_start) || !transition(tz.StandardDate, year, &dst_end)) return false;
    bool dlt_lt_std = dst_start < dst_end;
    int64_t end_cmp = utc ? (dst_end + (int64_t)(tz.DaylightBias - tz.StandardBias) * 600000000LL) : dst_end;
    bool before_std = local_ticks < end_cmp;
    bool after_dlt = (local_ticks >= dst_start) || (utc && local_year != year && is_special_dst_date(tz.DaylightDate));
    bool in_dst = dlt_lt_std ? (before_std && after_dlt) : (before_std || after_dlt);
    *bias = tz.Bias + (in_dst ? tz.DaylightBias : tz.StandardBias);
    return true;
}
/* Shared with kernelbase_p3_ext.cpp (SystemTimeToTzSpecificLocalTimeEx year-boundary retry). */
bool tt_tz_utc_ticks_to_local_for_year(const void *tz_in, int64_t u, int year, WORD *local_out)
{
    const auto &tz = *(const TIME_ZONE_INFORMATION_ *)tz_in;
    int64_t std_local = u - (int64_t)(tz.Bias + tz.StandardBias) * 600000000LL;
    SYSTEMTIME_ ls{};
    int local_year = ticks_to_st(std_local, &ls) ? (int)ls.wYear : year;
    LONG b = 0;
    if (!bias_at(tz, std_local, year, true, local_year, &b)) return false;
    SYSTEMTIME_ r{};
    if (!ticks_to_st(u - (int64_t)b * 600000000LL, &r)) return false;
    memcpy(local_out, &r, sizeof r);
    return true;
}
static bool get_tz(const TIME_ZONE_INFORMATION_ *in, TIME_ZONE_INFORMATION_ *out)
{
    if (in) { *out = *in; return true; }
    typedef DWORD (WINAPI *gtzi_fn)(TIME_ZONE_INFORMATION_ *);
    K32(gtzi, gtzi_fn, "GetTimeZoneInformation");
    return gtzi && gtzi(out) != (DWORD)-1;
}
static WINAPI BOOL tt_SystemTimeToTzSpecificLocalTime(const TIME_ZONE_INFORMATION_ *tzin, const SYSTEMTIME_ *utc, SYSTEMTIME_ *local)
{
    TIME_ZONE_INFORMATION_ tz;
    SYSTEMTIME_ in;
    if (!utc || !local) return set_error_ret(ERROR_INVALID_PARAMETER, FALSE);
    if (tzin) {
        if (!tt_peek_copy(&tz, tzin, sizeof tz)) return set_error_ret(ERROR_NOACCESS, FALSE);
    } else if (!get_tz(nullptr, &tz)) {
        return set_error_ret(ERROR_INVALID_PARAMETER, FALSE);
    }
    if (!tt_peek_copy(&in, utc, sizeof in)) return set_error_ret(ERROR_NOACCESS, FALSE);
    int64_t u;
    if (!st_to_ticks(in, &u)) return set_error_ret(ERROR_INVALID_PARAMETER, FALSE);
    /* the DST rule is expressed in local time: evaluate it at the standard-time local instant */
    int64_t std_local = u - (int64_t)(tz.Bias + tz.StandardBias) * 600000000LL;
    SYSTEMTIME_ ls;   /* the rules of the local year (across New Year it is not the UTC one) */
    int ly = ticks_to_st(std_local, &ls) ? (int)ls.wYear : (int)in.wYear;
    LONG b;
    if (!bias_at(tz, std_local, ly, true, ly, &b)) return set_error_ret(ERROR_INVALID_PARAMETER, FALSE);
    SYSTEMTIME_ r;
    if (!ticks_to_st(u - (int64_t)b * 600000000LL, &r)) return set_error_ret(ERROR_INVALID_PARAMETER, FALSE);
    if (!tt_poke_copy(local, &r, sizeof r)) return set_error_ret(ERROR_NOACCESS, FALSE);
    return TRUE;
}
static WINAPI BOOL tt_TzSpecificLocalTimeToSystemTime(const TIME_ZONE_INFORMATION_ *tzin, const SYSTEMTIME_ *local, SYSTEMTIME_ *utc)
{
    TIME_ZONE_INFORMATION_ tz;
    SYSTEMTIME_ in;
    if (!utc || !local) return set_error_ret(ERROR_INVALID_PARAMETER, FALSE);
    if (tzin) {
        if (!tt_peek_copy(&tz, tzin, sizeof tz)) return set_error_ret(ERROR_NOACCESS, FALSE);
    } else if (!get_tz(nullptr, &tz)) {
        return set_error_ret(ERROR_INVALID_PARAMETER, FALSE);
    }
    if (!tt_peek_copy(&in, local, sizeof in)) return set_error_ret(ERROR_NOACCESS, FALSE);
    int64_t l;
    if (!st_to_ticks(in, &l)) return set_error_ret(ERROR_INVALID_PARAMETER, FALSE);
    LONG b;
    if (!bias_at(tz, l, in.wYear, false, in.wYear, &b)) return set_error_ret(ERROR_INVALID_PARAMETER, FALSE);
    SYSTEMTIME_ r;
    if (!ticks_to_st(l + (int64_t)b * 600000000LL, &r)) return set_error_ret(ERROR_INVALID_PARAMETER, FALSE);
    if (!tt_poke_copy(utc, &r, sizeof r)) return set_error_ret(ERROR_NOACCESS, FALSE);
    return TRUE;
}

/* ------------------------------------------------------------------ UI languages
 * The display language comes from the environment (tt_nls_ui: TITANIA_UI_LANGUAGE, LC_ALL, LC_MESSAGES,
 * LANG); it was en-US always. The preferred-language lists hold it, as a MULTI_SZ of names (MUI_LANGUAGE_NAME,
 * the default) or of four-digit hex LANGIDs (MUI_LANGUAGE_ID). */
static thread_local WORD thread_ui_lang;
static WORD ui_langid(void) { DWORD l = tt_nls_lcid(tt_nls_ui()); return l && l != 0x1000 ? (WORD)l : 0x409; }
static WINAPI WORD tt_GetUserDefaultUILanguage(void) { return ui_langid(); }
static WINAPI WORD tt_GetSystemDefaultUILanguage(void) { return ui_langid(); }
enum : DWORD { MUI_RESET_FILTERS = 0x1, MUI_LANGUAGE_ID = 0x4, MUI_LANGUAGE_NAME = 0x8, MUI_MERGE_SYSTEM_FALLBACK = 0x10,
               MUI_MERGE_USER_FALLBACK = 0x20, MUI_THREAD_LANGUAGES = 0x40, MUI_CONSOLE_FILTER = 0x100,
               MUI_COMPLEX_SCRIPT_FILTER = 0x200, MUI_MACHINE_LANGUAGE_SETTINGS = 0x400 };
/* a thread's preferred UI languages (SetThreadPreferredUILanguages): up to five LANGIDs */
static thread_local WORD thread_langs[5];
__thread int tt_thread_nlangs;   /* also threadpool.cpp */
constexpr int UI_LIST_MAX = 5 * 2 + 5 * 2 + 3;
static thread_local struct { WORD lang[UI_LIST_MAX]; int n; unsigned proc_gen; } ui_list;   /* n 0: to be made anew */
extern unsigned tt_proc_ui_gen;   /* ntdll.cpp */
int tt_proc_ui_languages(WORD out[5], unsigned *gen);
static bool ui_traditional(WORD l) { return l == 0x0404 || l == 0x0C04 || l == 0x1404; }
static WORD ui_neutral(WORD l) { return ui_traditional(l) ? 0x7C04 /* zh-Hant */ : l & 0x3FF; }
/* The display language that Windows has for a language of the PC which it does not come in (documented: "Available languages for
 * Windows"): a PC in Austria shows German (Germany). */
static WORD ui_display(WORD l)
{
    switch (l & 0x3FF) {
    case 0x04: return ui_traditional(l) ? 0x0404 : 0x0804;
    case 0x07: case 0x10: case 0x13: return 0x400 | (l & 0x3FF);
    case 0x09: return l == 0x0809 ? l : 0x0409;
    case 0x0A: return l == 0x040A || l == 0x0C0A ? 0x0C0A : 0x080A;
    case 0x0C: return l == 0x0C0C ? l : 0x040C;
    default: return l;
    }
}
/* the languages of the thread, the process, the user and the system (the last two are one here), each once; with fallback: as the
 * resource loader goes through them (recorded: de-CH,de,de-DE,en-US,en) */
static int make_ui_list(WORD *out, bool fallback, unsigned *proc_gen)
{
    int n = 0;
    auto one = [&](WORD l) { for (int k = 0; k < n; k++) if (out[k] == l) return; if (l) out[n++] = l; };
    auto add = [&](WORD l) { one(l); if (fallback) one(ui_neutral(l)); };
    if (thread_ui_lang && (!tt_thread_nlangs || thread_langs[0] != thread_ui_lang)) add(thread_ui_lang);   /* SetThreadUILanguage */
    else for (int k = 0; k < tt_thread_nlangs; k++) add(thread_langs[k]);
    WORD proc[5];
    int np = tt_proc_ui_languages(proc, proc_gen);
    for (int k = 0; k < np; k++) add(proc[k]);
    add(ui_langid());
    if (fallback) one(ui_display(ui_langid()));
    return n;
}
int tt_ui_languages(const WORD **list)
{
    if (__builtin_expect(!ui_list.n || ui_list.proc_gen != __atomic_load_n(&tt_proc_ui_gen, __ATOMIC_ACQUIRE), 0))
        ui_list.n = make_ui_list(ui_list.lang, true, &ui_list.proc_gen);
    *list = ui_list.lang;
    return ui_list.n;
}
static WINAPI WORD tt_GetThreadUILanguage(void) { const WORD *l; tt_ui_languages(&l); return l[0]; }
/* 0 asks for the current one without changing it (bug: it reset the thread to the default) */
static WINAPI WORD tt_SetThreadUILanguage(WORD lang) { if (lang) { thread_ui_lang = lang; ui_list.n = 0; } return tt_GetThreadUILanguage(); }
/* the list as MULTI_SZ of names or 4-digit LANGIDs. NTSTATUS-style: 0, STATUS_INVALID_PARAMETER or
 * STATUS_BUFFER_TOO_SMALL (*size set to what is needed) */
static WINAPI NTSTATUS ui_languages(DWORD flags, DWORD valid, ULONG *num, WCHAR *buf, ULONG *size, const WORD *langs, int n)
{
    if ((flags & ~valid) || (flags & MUI_LANGUAGE_ID && flags & MUI_LANGUAGE_NAME) || !num || !size || (!buf && *size))
        return (NTSTATUS)0xC000000D;
    WCHAR list[UI_LIST_MAX * 86 + 1]; ULONG len = 0;
    for (int k = 0; k < n; k++) {
        if (flags & MUI_LANGUAGE_ID) { static const char hex[] = "0123456789ABCDEF"; for (int i = 0; i < 4; i++) list[len++] = (WCHAR)hex[(langs[k] >> (12 - 4 * i)) & 15]; }
        else {
            const tt_nls_locale *l = tt_nls_from_lcid(langs[k]);
            const WCHAR *nm = tt_nls_name(l ? l : tt_nls_ui());
            for (size_t i = 0; nm[i] && i < 84; i++) list[len++] = nm[i];
        }
        list[len++] = 0;
    }
    if (!n) list[len++] = 0;   /* an empty list is two NULs */
    list[len++] = 0;
    *num = (ULONG)n;
    if (!buf) { *size = len; return 0; }
    if (*size < len) { *size = len; return (NTSTATUS)0xC0000023; }
    memcpy(buf, list, len * sizeof(WCHAR));
    *size = len;
    return 0;
}
static BOOL ui_result(NTSTATUS st) { if (!st) return TRUE; tt_set_last_error(st == (NTSTATUS)0xC0000023 ? ERROR_INSUFFICIENT_BUFFER : ERROR_INVALID_PARAMETER); return FALSE; }
static const DWORD THREAD_FLAGS = MUI_LANGUAGE_ID | MUI_LANGUAGE_NAME | MUI_MERGE_SYSTEM_FALLBACK | MUI_MERGE_USER_FALLBACK | MUI_THREAD_LANGUAGES;
static NTSTATUS thread_languages(DWORD f, ULONG *num, WCHAR *buf, ULONG *size)
{
    if (f & MUI_THREAD_LANGUAGES) return ui_languages(f, THREAD_FLAGS, num, buf, size, thread_langs, tt_thread_nlangs);
    if (f & MUI_MERGE_USER_FALLBACK) {   /* documented: all of them; with MUI_MERGE_SYSTEM_FALLBACK the resource loader's list */
        WORD all[UI_LIST_MAX]; unsigned gen;
        int n = make_ui_list(all, f & MUI_MERGE_SYSTEM_FALLBACK, &gen);
        return ui_languages(f, THREAD_FLAGS, num, buf, size, all, n);
    }
    if (tt_thread_nlangs) return ui_languages(f, THREAD_FLAGS, num, buf, size, thread_langs, tt_thread_nlangs);
    WORD l = tt_GetThreadUILanguage();
    return ui_languages(f, THREAD_FLAGS, num, buf, size, &l, 1);
}
static WINAPI BOOL tt_GetThreadPreferredUILanguages(DWORD f, ULONG *num, WCHAR *buf, ULONG *size)
{
    if (buf && size && !*size) { NTSTATUS st = thread_languages(f, num, nullptr, size); return ui_result(st ? st : (NTSTATUS)0xC0000023); }
    return ui_result(thread_languages(f, num, buf, size));
}
static WINAPI TT_NOSP BOOL tt_GetSystemPreferredUILanguages(DWORD f, ULONG *num, WCHAR *buf, ULONG *size) { WORD l = ui_langid(); return ui_result(ui_languages(f, MUI_LANGUAGE_ID | MUI_LANGUAGE_NAME | MUI_MACHINE_LANGUAGE_SETTINGS, num, buf, size, &l, 1)); }
static WINAPI TT_NOSP BOOL tt_GetUserPreferredUILanguages(DWORD f, ULONG *num, WCHAR *buf, ULONG *size) { WORD l = ui_langid(); return ui_result(ui_languages(f, MUI_LANGUAGE_ID | MUI_LANGUAGE_NAME, num, buf, size, &l, 1)); }
static BOOL ui_nt_result(NTSTATUS st)
{
    if (!st) return TRUE;
    tt_set_last_nt_error(st);
    return FALSE;
}
static WINAPI BOOL tt_GetProcessPreferredUILanguages(DWORD f, ULONG *num, WCHAR *buf, ULONG *size)
{
    typedef NTSTATUS (WINAPI *fn_t)(DWORD, ULONG *, WCHAR *, ULONG *);
    fn_t fn = (fn_t)TT_BUILTIN_CACHED("ntdll", "RtlGetProcessPreferredUILanguages");
    return fn ? ui_nt_result(fn(f, num, buf, size)) : FALSE;
}
static WINAPI TT_NOSP NTSTATUS tt_RtlGetSystemPreferredUILanguages(DWORD f, ULONG unk, ULONG *num, WCHAR *buf, ULONG *size) { (void)unk; WORD l = ui_langid(); return ui_languages(f, MUI_LANGUAGE_ID | MUI_LANGUAGE_NAME | MUI_MACHINE_LANGUAGE_SETTINGS, num, buf, size, &l, 1); }
static WINAPI TT_NOSP NTSTATUS tt_RtlGetUserPreferredUILanguages(DWORD f, ULONG unk, ULONG *num, WCHAR *buf, ULONG *size) { (void)unk; WORD l = ui_langid(); return ui_languages(f, MUI_LANGUAGE_ID | MUI_LANGUAGE_NAME, num, buf, size, &l, 1); }
static WINAPI NTSTATUS tt_RtlGetThreadPreferredUILanguages(DWORD f, ULONG *num, WCHAR *buf, ULONG *size)
{
    if (buf && size && !*size) { NTSTATUS st = thread_languages(f, num, nullptr, size); return st ? st : (NTSTATUS)0xC0000023; }
    return thread_languages(f, num, buf, size);
}
/* SetThreadPreferredUILanguages: the known languages of the list (names or LANGIDs), duplicates once, at
 * most five; the first becomes the thread's UI language. A list with none known fails
 * (ERROR_GEN_FAILURE); NULL or an empty list clears it. (It was a stub that kept nothing.) */
static DWORD set_thread_langs(DWORD f, const WCHAR *list, ULONG *num)   /* 0 or a Win32 error; no last error */
{
    if (f & ~(MUI_LANGUAGE_ID | MUI_LANGUAGE_NAME | MUI_RESET_FILTERS | MUI_CONSOLE_FILTER | MUI_COMPLEX_SCRIPT_FILTER) || (f & MUI_LANGUAGE_ID && f & MUI_LANGUAGE_NAME))
        return ERROR_INVALID_PARAMETER;
    /* the caller's MULTI_SZ is copied under probe first: unreadable memory is ERROR_NOACCESS, not a fault */
    std::vector<WCHAR> copy;
    for (size_t pos = 0; list; pos++) {
        WCHAR ch = 0;
        NTSTATUS st = 0;
        if (!tt_probe_read_val(list + pos, &ch, &st)) return ERROR_NOACCESS;
        if (copy.size() == copy.capacity()) {
            size_t next_cap = copy.capacity() ? copy.capacity() * 2 : 64;
            size_t bytes = 0;
            if (!tt::checked_mul(next_cap, sizeof(WCHAR), &bytes) || !tt::try_alloc_probe(bytes))
                return ERROR_NOT_ENOUGH_MEMORY;
            copy.reserve(next_cap);
        }
        copy.push_back(ch);
        if (!ch && (pos == 0 || !copy[pos - 1])) break;
    }
    if (!list || !copy[0]) { tt_thread_nlangs = 0; thread_ui_lang = 0; ui_list.n = 0; return 0; }
    WORD langs[5]; int n = 0;
    for (const WCHAR *p = copy.data(); *p && n < 5; ) {
        size_t len = 0; while (p[len]) len++;
        WORD id = 0;
        if (f & MUI_LANGUAGE_ID) {
            unsigned v = 0; bool ok = len == 4;
            for (size_t i = 0; ok && i < 4; i++) { WCHAR c = p[i]; int d = c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1; if (d < 0) ok = false; else v = v * 16 + (unsigned)d; }
            if (ok && tt_nls_from_lcid(v)) id = (WORD)v;
        } else {
            const tt_nls_locale *l = tt_nls_from_name(p);
            DWORD lc = l ? tt_nls_lcid(l) : 0;
            if (lc && lc != 0x1000 && lc != 0x7f) id = (WORD)lc;
        }
        bool dup = false; for (int k = 0; k < n; k++) if (langs[k] == id) dup = true;
        if (id && !dup) langs[n++] = id;
        p += len + 1;
    }
    if (!n) return 31 /* ERROR_GEN_FAILURE */;
    memcpy(thread_langs, langs, sizeof langs); tt_thread_nlangs = n;
    thread_ui_lang = langs[0]; ui_list.n = 0;
    if (num) *num = (ULONG)n;
    return 0;
}
static WINAPI BOOL tt_SetThreadPreferredUILanguages(DWORD f, const WCHAR *list, ULONG *num)
{
    DWORD e = set_thread_langs(f, list, num);
    return e ? set_error_ret(e, FALSE) : TRUE;
}
/* SetThreadPreferredUILanguages2 / RestoreThreadPreferredUILanguages and their Rtl forms: the thread's languages
 * before the change go into a snapshot (HSAVEDUILANGUAGES); restoring puts them back on the calling thread and
 * frees it. The handle is an opaque key into a locked table, never a pointer: a forged or twice-restored handle
 * is not found and ignored (no delete of caller memory, no double free across threads). */
struct ui_lang_snapshot { WORD ui; int n; WORD langs[5]; };
static pthread_mutex_t ui_snap_lock = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_map<uintptr_t, ui_lang_snapshot> ui_snaps;
static uintptr_t ui_snap_next = 0x10000;   /* keys never look like small integers or NULL */
static DWORD set_thread_langs2(DWORD f, const WCHAR *list, ULONG *num, void **snap)
{
    if (snap && !tt_mem_writable(snap, sizeof *snap)) return ERROR_INVALID_PARAMETER;
    if (num && !tt_mem_writable(num, sizeof *num)) return ERROR_INVALID_PARAMETER;
    if (snap && !tt_poke_zero(snap, sizeof *snap)) return ERROR_NOACCESS;
    ui_lang_snapshot s{ thread_ui_lang, tt_thread_nlangs, {} };
    memcpy(s.langs, thread_langs, sizeof s.langs);
    if (DWORD e = set_thread_langs(f, list, num)) return e;
    if (!snap) return 0;
    uintptr_t key = 0;
    pthread_mutex_lock(&ui_snap_lock);
    if (tt::try_hash_insert_probe(ui_snaps)) {
        do key = ++ui_snap_next; while (!key || ui_snaps.count(key));
        ui_snaps.emplace(key, s);
    }
    pthread_mutex_unlock(&ui_snap_lock);
    if (!key) {   /* no room: undo the change, as if it never happened */
        thread_ui_lang = s.ui; tt_thread_nlangs = s.n; memcpy(thread_langs, s.langs, sizeof thread_langs); ui_list.n = 0;
        return ERROR_NOT_ENOUGH_MEMORY;
    }
    void *out_key = (void *)key;
    if (!tt_poke_copy(snap, &out_key, sizeof out_key)) {
        pthread_mutex_lock(&ui_snap_lock);
        ui_snaps.erase(key);
        pthread_mutex_unlock(&ui_snap_lock);
        thread_ui_lang = s.ui; tt_thread_nlangs = s.n; memcpy(thread_langs, s.langs, sizeof thread_langs); ui_list.n = 0;
        return ERROR_NOACCESS;
    }
    return 0;
}
static void restore_thread_langs(void *snap)
{
    ui_lang_snapshot s;
    pthread_mutex_lock(&ui_snap_lock);
    auto it = ui_snaps.find((uintptr_t)snap);
    bool found = it != ui_snaps.end();
    if (found) { s = it->second; ui_snaps.erase(it); }
    pthread_mutex_unlock(&ui_snap_lock);
    if (!found) return;
    thread_ui_lang = s.ui;
    tt_thread_nlangs = s.n;
    memcpy(thread_langs, s.langs, sizeof thread_langs);
    ui_list.n = 0;
}
static WINAPI BOOL tt_SetThreadPreferredUILanguages2(DWORD f, const WCHAR *list, ULONG *num, void **snap)
{
    DWORD e = set_thread_langs2(f, list, num, snap);
    return e ? set_error_ret(e, FALSE) : TRUE;
}
static WINAPI void tt_RestoreThreadPreferredUILanguages(void *snap) { restore_thread_langs(snap); }
static WINAPI NTSTATUS tt_RtlSetThreadPreferredUILanguages2(DWORD f, const WCHAR *list, ULONG *num, void **snap)
{
    DWORD e = set_thread_langs2(f, list, num, snap);
    return !e ? 0 : e == ERROR_NOT_ENOUGH_MEMORY ? (NTSTATUS)0xC0000017 /* STATUS_NO_MEMORY */
                  : e == 31 ? (NTSTATUS)0xC0000001 /* STATUS_UNSUCCESSFUL */
                  : e == ERROR_NOACCESS ? (NTSTATUS)0xC0000005 /* STATUS_ACCESS_VIOLATION */ : (NTSTATUS)0xC000000D /* STATUS_INVALID_PARAMETER */;
}
static WINAPI NTSTATUS tt_RtlRestoreThreadPreferredUILanguages(void *snap) { restore_thread_langs(snap); return 0; }
static WINAPI BOOL tt_SetProcessPreferredUILanguages(DWORD f, const WCHAR *l, ULONG *num)
{
    typedef NTSTATUS (WINAPI *fn_t)(DWORD, const WCHAR *, ULONG *);
    fn_t fn = (fn_t)TT_BUILTIN_CACHED("ntdll", "RtlSetProcessPreferredUILanguages");
    return fn ? ui_nt_result(fn(f, l, num)) : FALSE;
}

/* ------------------------------------------------------------------ product and machine type */

/* Windows 10/11 Pro, matching the version RtlGetVersion reports */
static WINAPI BOOL tt_GetProductInfo(DWORD major, DWORD minor, DWORD spmaj, DWORD spmin, DWORD *type)
{
    (void)minor; (void)spmaj; (void)spmin;
    if (!type) return FALSE;
    DWORD v = major >= 6 ? 0x30 /* PRODUCT_PROFESSIONAL */ : 0 /* PRODUCT_UNDEFINED */;
    if (!tt_poke(type, v)) return set_error_ret(ERROR_NOACCESS, FALSE);
    return major >= 6;
}
static BOOL write_wow64_proc2_out(USHORT *proc_machine, USHORT *native_machine, USHORT pm)
{
    for (;;) {
        NTSTATUS pst = 0;
        tt_peek_fault_vm = 0;
        tt_peek_fault_addr = (uintptr_t)proc_machine;
        if (tt_probe_write_val(proc_machine, pm, &pst)) break;
        k32_raise_fault(true, pst);
        if (pst != (NTSTATUS)0x80000001) return FALSE;
    }
    if (native_machine) {
        USHORT nm = 0x8664;
        for (;;) {
            NTSTATUS pst = 0;
            tt_peek_fault_vm = 0;
            tt_peek_fault_addr = (uintptr_t)native_machine;
            if (tt_probe_write_val(native_machine, nm, &pst)) break;
            k32_raise_fault(true, pst);
            if (pst != (NTSTATUS)0x80000001) return FALSE;
        }
    }
    return TRUE;
}
/* the host is AMD64; a process of the 32-bit runtime is a WOW64 (i386) one, a 64-bit one has IMAGE_FILE_MACHINE_UNKNOWN */
static __attribute__((noinline)) BOOL is_wow64_proc2_via_nt(void *fn, HANDLE p, USHORT *proc_machine, USHORT *native_machine)
{
    ULONG_PTR peb = 0;
    {
        tt::GuestScratch<ULONG_PTR> peb32;
        if (!peb32) return set_error_ret(ERROR_NOT_ENOUGH_MEMORY, FALSE);
        tt::UnwindUndo sc_undo(peb32.heap ? (void *)peb32.get() : nullptr, [](void *x) { if (x) tt_heap_free(x); });
        NTSTATUS st = tt_hooked_nt(fn, p, 26 /* ProcessWow64Information */, peb32.get(), (ULONG)sizeof(ULONG_PTR), (ULONG *)NULL);
        sc_undo.end();
        if (st < 0) { tt_set_last_nt_error(st); return FALSE; }
        peb = *peb32.get();
    }
    return write_wow64_proc2_out(proc_machine, native_machine, peb ? 0x014C /* IMAGE_FILE_MACHINE_I386 */ : 0);
}
static WINAPI BOOL tt_IsWow64Process2(HANDLE p, USHORT *proc_machine, USHORT *native_machine)
{
    if (!p) {
        return write_wow64_proc2_out(proc_machine, native_machine, 0);   /* Win11 26100 (S129-WO-08): NULL handle succeeds with IMAGE_FILE_MACHINE_UNKNOWN */
    }
    static void *s_qip;
    if (void *fn = tt_ntdll_hooked(&s_qip, "NtQueryInformationProcess"))
        return is_wow64_proc2_via_nt(fn, p, proc_machine, native_machine);
    extern int tt_process_obj_is_32bit(tt_object *o);
    int r;
    if (p == (HANDLE)(LONG_PTR)-1) {
        r = TT_64 ? 0 : 1;
    } else {
        DWORD rights = 0;
        tt::Ref o = tt_ref_rights(p, TT_OBJ_PROCESS, &rights);
        if (!o) { tt_set_last_nt_error((NTSTATUS)0xC0000008); return FALSE; }
        if (!tt_rights_any(rights, 0x1400 /* PROCESS_QUERY_(LIMITED_)INFORMATION */)) { tt_set_last_nt_error((NTSTATUS)0xC0000022); return FALSE; }
        r = tt_process_obj_is_32bit(o.get());
        if (r < 0) { tt_set_last_nt_error((NTSTATUS)0xC0000008); return FALSE; }
    }
    return write_wow64_proc2_out(proc_machine, native_machine, r ? 0x014C /* IMAGE_FILE_MACHINE_I386 */ : 0 /* not a WOW64 process */);
}
/* i386 is the one WOW64 guest: its programs run when the 32-bit runtime is there (process.cpp hands them over to it);
 * a 32-bit process is one itself. Looked up once. */
bool tt_wow64_i386_supported(void)
{
    /* Win11 x64 always reports WOW64 i386 support (GetMachineTypeAttributes / IsWow64GuestMachineSupported),
     * even when invoked inside a sandbox where build32/ is not bind-mounted. */
    return true;
}
/* MACHINE_ATTRIBUTES: the native AMD64 UserEnabled | KernelEnabled, i386 UserEnabled | Wow64Container when it runs */
static int machine_attributes(USHORT machine)
{
    if (machine == 0x8664) return 1 | 2;
    return machine == 0x14C && tt_wow64_i386_supported() ? 1 | 4 : 0;
}
static WINAPI TT_NOSP LONG tt_IsWow64GuestMachineSupported(USHORT machine, BOOL *supported)
{
    if (!supported) return (LONG)0x80070057;   /* E_INVALIDARG */
    BOOL v = machine == 0x14C && tt_wow64_i386_supported();
    if (!tt_mem_writable(supported, sizeof *supported) || !tt_poke_copy(supported, &v, sizeof v)) return (LONG)0x80004003;   /* E_POINTER */
    return 0;   /* S_OK */
}
static WINAPI TT_NOSP LONG tt_GetMachineTypeAttributes(USHORT machine, int *attrs)
{
    if (!attrs) return (LONG)0x80070057;
    int v = machine_attributes(machine);
    if (!tt_mem_writable(attrs, sizeof *attrs) || !tt_poke_copy(attrs, &v, sizeof v)) return (LONG)0x80004003;   /* E_POINTER */
    return 0;   /* S_OK */
}

/* ------------------------------------------------------------------ NUMA: the nodes of GetLogicalProcessorInformation(Ex) */

extern WINAPI ULONG tt_numa_highest(void);                /* kernel32_sysinfo.cpp */
extern ULONGLONG tt_numa_mask(ULONG node), tt_numa_avail(ULONG node);
static UCHAR node_of_cpu(int cpu) { for (ULONG n = tt_numa_highest(); n; n--) if (tt_numa_mask(n) >> cpu & 1) return (UCHAR)n; return 0; }
static WINAPI BOOL tt_GetNumaHighestNodeNumber(ULONG *n)
{
    if (!n) return set_error_ret(ERROR_INVALID_PARAMETER, FALSE);
    ULONG v = tt_numa_highest();
    if (!tt_mem_writable(n, sizeof *n) || !tt_poke_copy(n, &v, sizeof v)) return set_error_ret(ERROR_NOACCESS, FALSE);
    return TRUE;
}
static WINAPI BOOL tt_GetNumaProcessorNode(UCHAR cpu, UCHAR *node)
{
    if (!node) return set_error_ret(ERROR_INVALID_PARAMETER, FALSE);
    if (!tt_mem_writable(node, sizeof *node)) return set_error_ret(ERROR_NOACCESS, FALSE);
    if (cpu >= tt_ncpus()) {
        UCHAR bad = 0xFF;
        if (!tt_poke_copy(node, &bad, sizeof bad)) return set_error_ret(ERROR_NOACCESS, FALSE);
        return set_error_ret(ERROR_INVALID_PARAMETER, FALSE);
    }
    UCHAR v = node_of_cpu(cpu);
    if (!tt_poke_copy(node, &v, sizeof v)) return set_error_ret(ERROR_NOACCESS, FALSE);
    return TRUE;
}
static WINAPI BOOL tt_GetNumaProcessorNodeEx(PROCESSOR_NUMBER_ *p, USHORT *node)
{
    if (!p || !node) return set_error_ret(ERROR_INVALID_PARAMETER, FALSE);
    PROCESSOR_NUMBER_ pn{};
    if (!tt_mem_readable(p, sizeof *p) || !tt_peek_copy(&pn, p, sizeof pn) || !tt_mem_writable(node, sizeof *node))
        return set_error_ret(ERROR_NOACCESS, FALSE);
    if (pn.Group || pn.Number >= tt_ncpus() || pn.Reserved) {
        USHORT bad = 0xFFFF;
        if (!tt_poke_copy(node, &bad, sizeof bad)) return set_error_ret(ERROR_NOACCESS, FALSE);
        return set_error_ret(ERROR_INVALID_PARAMETER, FALSE);
    }
    USHORT v = node_of_cpu(pn.Number);
    if (!tt_poke_copy(node, &v, sizeof v)) return set_error_ret(ERROR_NOACCESS, FALSE);
    return TRUE;
}
static WINAPI BOOL tt_GetNumaNodeProcessorMask(UCHAR node, ULONGLONG *mask)
{
    if (!mask || node > tt_numa_highest()) return set_error_ret(ERROR_INVALID_PARAMETER, FALSE);
    if (!tt_mem_writable(mask, sizeof *mask)) return set_error_ret(ERROR_NOACCESS, FALSE);
    ULONGLONG v = tt_numa_mask(node);
    if (!tt_poke_copy(mask, &v, sizeof v)) return set_error_ret(ERROR_NOACCESS, FALSE);
    return TRUE;
}
static WINAPI BOOL tt_GetNumaNodeProcessorMaskEx(USHORT node, GROUP_AFFINITY_ *ga)
{
    if (!ga || node > tt_numa_highest()) return set_error_ret(ERROR_INVALID_PARAMETER, FALSE);
    if (!tt_mem_writable(ga, sizeof *ga)) return set_error_ret(ERROR_NOACCESS, FALSE);
    GROUP_AFFINITY_ v = {};
    v.Mask = (ULONG_PTR)tt_numa_mask(node);
    if (!tt_poke_copy(ga, &v, sizeof v)) return set_error_ret(ERROR_NOACCESS, FALSE);
    return TRUE;
}
static WINAPI BOOL tt_GetNumaAvailableMemoryNodeEx(USHORT node, ULONGLONG *bytes)
{
    if (!bytes || node > tt_numa_highest()) return set_error_ret(ERROR_INVALID_PARAMETER, FALSE);
    if (!tt_mem_writable(bytes, sizeof *bytes)) return set_error_ret(ERROR_NOACCESS, FALSE);
    ULONGLONG v = tt_numa_avail(node);   /* the only node's: GlobalMemoryStatusEx's ullAvailPhys (bug: sysinfo's MemFree) */
    if (!tt_poke_copy(bytes, &v, sizeof v)) return set_error_ret(ERROR_NOACCESS, FALSE);
    return TRUE;
}
static WINAPI BOOL tt_GetNumaAvailableMemoryNode(UCHAR node, ULONGLONG *bytes) { return tt_GetNumaAvailableMemoryNodeEx(node, bytes); }
/* GetNumaProcessorMap / GetNumaAvailableMemory (Windows Server 2003): SYSTEM_NUMA_INFORMATION from
 * NtQuerySystemInformation 55 / 60, the same node, processors and memory as the functions above; the returned length
 * is 0 on failure. A buffer below a ULONG is ERROR_INSUFFICIENT_BUFFER, a NULL length ERROR_INVALID_PARAMETER. */
static BOOL numa_map(int cls, void *map, ULONG len, ULONG *ret)
{
    if (!ret) return set_error_ret(ERROR_INVALID_PARAMETER, FALSE);
    if (!tt_mem_writable(ret, sizeof *ret)) return set_error_ret(ERROR_NOACCESS, FALSE);
    ULONG zero = 0;
    if (!tt_poke_copy(ret, &zero, sizeof zero)) return set_error_ret(ERROR_NOACCESS, FALSE);
    if (len < sizeof(ULONG)) return set_error_ret(ERROR_INSUFFICIENT_BUFFER, FALSE);
    NTSTATUS pst = 0;
    if (!tt_probe_write_range(map, len, &pst)) return set_error_ret(ERROR_NOACCESS, FALSE);
    ULONG n = 0;
    LONG st = (LONG)tt_nt_query_system_info_internal(cls, map, len, &n);
    if (st) { tt_set_last_nt_error((NTSTATUS)st); return FALSE; }
    if (!tt_poke_copy(ret, &n, sizeof n)) return set_error_ret(ERROR_NOACCESS, FALSE);
    return TRUE;
}
static WINAPI BOOL tt_GetNumaProcessorMap(void *map, ULONG len, ULONG *ret) { return numa_map(55 /* SystemNumaProcessorMap */, map, len, ret); }
static WINAPI BOOL tt_GetNumaAvailableMemory(void *map, ULONG len, ULONG *ret) { return numa_map(60 /* SystemNumaAvailableMemory */, map, len, ret); }
static bool sysfs_read_numa_node(const char *path, USHORT *out)
{
    int fd;
    do { fd = open(path, O_RDONLY | O_CLOEXEC); } while (fd < 0 && errno == EINTR);
    if (fd < 0) return false;
    char buf[32] = {};
    ssize_t n = tt_read_some_fd(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) return false;
    buf[n] = 0;
    char *end = nullptr;
    long v = strtol(buf, &end, 10);
    if (end == buf || v < 0 || (ULONG)v > tt_numa_highest()) return false;
    *out = (USHORT)v;
    return true;
}
static WINAPI BOOL tt_GetNumaProximityNodeEx(ULONG prox, USHORT *node)
{
    if (!node || !tt_mem_writable(node, sizeof *node)) return set_error_ret(ERROR_INVALID_PARAMETER, FALSE);
    if (prox > tt_numa_highest()) { *node = 0; return set_error_ret(ERROR_INVALID_PARAMETER, FALSE); }
    *node = (USHORT)prox;
    return TRUE;
}
static WINAPI TT_NOSP BOOL tt_GetNumaProximityNode(ULONG prox, UCHAR *node)
{
    USHORT n = 0;
    if (!node || !tt_mem_writable(node, sizeof *node)) return set_error_ret(ERROR_INVALID_PARAMETER, FALSE);
    BOOL r = tt_GetNumaProximityNodeEx(prox, &n);
    *node = (UCHAR)n;
    return r;
}
struct NumaAddrKey {
    uint16_t family;
    uint8_t addr[16];
    bool operator==(const NumaAddrKey &o) const noexcept { return family == o.family && memcmp(addr, o.addr, sizeof addr) == 0; }
};
struct NumaAddrHash {
    size_t operator()(const NumaAddrKey &k) const noexcept {
        uint64_t a, b;
        memcpy(&a, k.addr, 8);
        memcpy(&b, k.addr + 8, 8);
        uint64_t h = (a ^ (b * 0x9E3779B97F4A7C15ULL) ^ ((uint64_t)k.family << 48)) * 0x9E3779B97F4A7C15ULL;
        return (size_t)(h ^ (h >> 32));
    }
};
struct NumaTtlVal { USHORT node; uint64_t ts_ms; };
static pthread_mutex_t g_numa_handle_mu = PTHREAD_MUTEX_INITIALIZER;
static tt::LruMap<uint64_t, USHORT> g_numa_dev_cache;
static tt::LruMap<std::string, NumaTtlVal> g_numa_if_cache;
static tt::LruMap<NumaAddrKey, NumaTtlVal, NumaAddrHash> g_numa_addr_cache;

static USHORT numa_node_for_ifname(const char *ifname, uint64_t now_ms)
{
    constexpr uint64_t kIfTtlMs = 5000ULL;
    std::string key(ifname);
    {
        tt::SysvScopedLock lk(g_numa_handle_mu);
        if (NumaTtlVal *e = g_numa_if_cache.find(key)) {
            if (now_ms - e->ts_ms < kIfTtlMs) return e->node;
        }
    }
    USHORT found = 0;
    char p[128];
    snprintf(p, sizeof p, "/sys/class/net/%s/device/numa_node", ifname);
    sysfs_read_numa_node(p, &found);
    {
        tt::SysvScopedLock lk(g_numa_handle_mu);
        g_numa_if_cache.try_put(key, NumaTtlVal{ found, now_ms }, 256, key.size() + 1u);
    }
    return found;
}

static WINAPI BOOL tt_GetNumaNodeNumberFromHandle(HANDLE h, USHORT *node)
{
    tt::Ref o = h && h != INVALID_HANDLE_VALUE ? tt::handle(h, 0) : tt::Ref();
    if (!o || (o->type != TT_OBJ_FILE && o->type != TT_OBJ_SOCKET)) return set_error_ret(ERROR_INVALID_HANDLE, FALSE);
    if (!node || !tt_mem_writable(node, sizeof *node)) return set_error_ret(ERROR_INVALID_PARAMETER, FALSE);
    if (!tt_numa_highest()) { *node = 0; return TRUE; }
    USHORT found = 0;
    bool is_sock = (o->type == TT_OBJ_SOCKET || (o->type == TT_OBJ_FILE && o->u.file.sock != nullptr));
    if (!is_sock && o->u.file.fd >= 0) {
        struct stat st = {};
        if (fstat(o->u.file.fd, &st) == 0) {
            dev_t d = (S_ISBLK(st.st_mode) || S_ISCHR(st.st_mode)) ? st.st_rdev : st.st_dev;
            uint64_t dk = (uint64_t)d;
            bool cached = false;
            {
                tt::SysvScopedLock lk(g_numa_handle_mu);
                if (USHORT *v = g_numa_dev_cache.find(dk)) { found = *v; cached = true; }
            }
            if (!cached) {
                unsigned maj = major(d), min = minor(d);
                char p[128];
                snprintf(p, sizeof p, "/sys/dev/block/%u:%u/device/numa_node", maj, min);
                if (!sysfs_read_numa_node(p, &found)) {
                    snprintf(p, sizeof p, "/sys/dev/block/%u:%u/../device/numa_node", maj, min);
                    if (!sysfs_read_numa_node(p, &found)) {
                        snprintf(p, sizeof p, "/sys/dev/char/%u:%u/device/numa_node", maj, min);
                        sysfs_read_numa_node(p, &found);
                    }
                }
                tt::SysvScopedLock lk(g_numa_handle_mu);
                g_numa_dev_cache.try_put(dk, found, 512);
            }
        }
    } else if (is_sock && o->u.file.fd >= 0) {
        uint64_t now_ms = tt_tick_ms();
        char ifname[64] = {};
        socklen_t iflen = sizeof(ifname) - 1;
        if (getsockopt(o->u.file.fd, SOL_SOCKET, SO_BINDTODEVICE, ifname, &iflen) == 0 && ifname[0]) {
            found = numa_node_for_ifname(ifname, now_ms);
        } else {
            struct sockaddr_storage ss = {};
            socklen_t slen = sizeof ss;
            if (getsockname(o->u.file.fd, (struct sockaddr *)&ss, &slen) == 0 &&
                (ss.ss_family == AF_INET || ss.ss_family == AF_INET6)) {
                NumaAddrKey ak{};
                ak.family = (uint16_t)ss.ss_family;
                if (ss.ss_family == AF_INET)
                    memcpy(ak.addr, &((struct sockaddr_in *)&ss)->sin_addr, 4);
                else
                    memcpy(ak.addr, &((struct sockaddr_in6 *)&ss)->sin6_addr, 16);
                constexpr uint64_t kAddrTtlMs = 2000ULL;
                bool cached = false;
                {
                    tt::SysvScopedLock lk(g_numa_handle_mu);
                    if (NumaTtlVal *e = g_numa_addr_cache.find(ak)) {
                        if (now_ms - e->ts_ms < kAddrTtlMs) { found = e->node; cached = true; }
                    }
                }
                if (!cached) {
                    struct ifaddrs *ifa = nullptr;
                    if (getifaddrs(&ifa) == 0) {
                        for (struct ifaddrs *it = ifa; it; it = it->ifa_next) {
                            if (!it->ifa_addr || !it->ifa_name || it->ifa_addr->sa_family != ss.ss_family) continue;
                            bool match = ss.ss_family == AF_INET
                                ? memcmp(&((struct sockaddr_in *)it->ifa_addr)->sin_addr, ak.addr, 4) == 0
                                : memcmp(&((struct sockaddr_in6 *)it->ifa_addr)->sin6_addr, ak.addr, 16) == 0;
                            if (match) {
                                found = numa_node_for_ifname(it->ifa_name, now_ms);
                                break;
                            }
                        }
                        freeifaddrs(ifa);
                    }
                    tt::SysvScopedLock lk(g_numa_handle_mu);
                    g_numa_addr_cache.try_put(ak, NumaTtlVal{ found, now_ms }, 256);
                }
            }
        }
    }
    *node = found;
    return TRUE;
}
static WINAPI void *tt_VirtualAllocExNuma(HANDLE p, void *a, SIZE_T n, DWORD type, DWORD prot, DWORD node)
{
    if (!tt_numa_node_ok(node)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    typedef void *(WINAPI *vae_t)(HANDLE, void *, SIZE_T, DWORD, DWORD);
    static void *vae_slot_; vae_t const vae = (vae_t)tt_cached_builtin(&vae_slot_, "kernel32", "VirtualAllocEx");
    return vae(p, a, n, type, prot);
}

/* ------------------------------------------------------------------ Windows Error Reporting (nothing is reported) */

/* What a crash report would carry: registered memory blocks and files (WER_MAX_REGISTERED_ENTRIES = 512 together),
 * runtime exception modules (at most 16) and the WerSetFlags flags. Titania makes no reports, but the registrations
 * are real: limits, duplicates and unregistering an unknown entry fail as on Windows, WerGetFlags reads the flags */
namespace {
struct wer_entry { void *block; DWORD size; std::u16string name; void *ctx; };   /* block: memory, ctx: module, else file */
pthread_mutex_t wer_lock = PTHREAD_MUTEX_INITIALIZER;
std::vector<wer_entry> *wer_regs, *wer_modules;
DWORD wer_flags;
constexpr LONG wer_invalidarg = (LONG)0x80070057, wer_not_found = (LONG)0x80070490 /* HRESULT_FROM_WIN32(ERROR_NOT_FOUND) */,
               wer_full = (LONG)0x8007007A /* (ERROR_INSUFFICIENT_BUFFER) */;
LONG wer_add(std::vector<wer_entry> *&list, size_t max, wer_entry e, bool (*same)(const wer_entry &, const wer_entry &))
{
    tt::SysvScopedLock l(wer_lock);
    if (!list) {
        list = new (std::nothrow) std::vector<wer_entry>;
        if (!list) return (LONG)0x8007000E /* E_OUTOFMEMORY */;
    }
    for (auto &x : *list) if (same(x, e)) return 0;   /* already registered: S_OK (Windows' error here is undocumented) */
    if (list->size() >= max) return wer_full;
    if (!tt::try_vec_grow(*list, list->size() + 1)) return (LONG)0x8007000E /* E_OUTOFMEMORY */;
    list->push_back(std::move(e));
    return 0;
}
LONG wer_remove(std::vector<wer_entry> *list, const wer_entry &e, bool (*same)(const wer_entry &, const wer_entry &))
{
    tt::SysvScopedLock l(wer_lock);
    if (list) for (size_t i = 0; i < list->size(); i++) if (same((*list)[i], e)) { list->erase(list->begin() + (long)i); return 0; }
    return wer_not_found;
}
bool wer_same_block(const wer_entry &a, const wer_entry &b) { return a.block && a.block == b.block; }
bool wer_same_name(const std::u16string &a, const std::u16string &b)   /* paths: case-insensitive */
{
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); i++) if (tt_upcase16(a[i]) != tt_upcase16(b[i])) return false;
    return true;
}
bool wer_same_file(const wer_entry &a, const wer_entry &b) { return !a.block && wer_same_name(a.name, b.name); }
bool wer_same_module(const wer_entry &a, const wer_entry &b) { return a.ctx == b.ctx && wer_same_name(a.name, b.name); }
}
static WINAPI LONG tt_WerRegisterRuntimeExceptionModule(const WCHAR *dll, void *ctx)
{
    bool oom = false;
    std::u16string name;
    if (!tt_peek_guest_wstr(dll, name, false, &oom)) return oom ? (LONG)0x8007000E : wer_invalidarg;
    return wer_add(wer_modules, 16 /* WER_MAX_REGISTERED_RUNTIME_EXCEPTION_MODULES */, { nullptr, 0, std::move(name), ctx }, wer_same_module);
}
static WINAPI LONG tt_WerUnregisterRuntimeExceptionModule(const WCHAR *dll, void *ctx)
{
    bool oom = false;
    std::u16string name;
    if (!tt_peek_guest_wstr(dll, name, false, &oom)) return oom ? (LONG)0x8007000E : wer_invalidarg;
    return wer_remove(wer_modules, { nullptr, 0, std::move(name), ctx }, wer_same_module);
}
struct wer_shared_rec { uint64_t start_time; uint32_t flags, pad; };
static bool wer_flags_file(pid_t pid, char *out, size_t n)
{
    char dir[256];
    if (!tt_shared_run_dir("titania-wer", dir, sizeof dir)) return false;
    int r = snprintf(out, n, "%s/%d.bin", dir, (int)pid);
    return r > 0 && (size_t)r < n;
}
static WINAPI LONG tt_WerSetFlags(DWORD f)
{
    tt::SysvScopedLock lk(wer_lock);
    __atomic_store_n(&wer_flags, f, __ATOMIC_RELAXED);
    char path[300];
    pid_t self = (pid_t)tt_self_pid();
    if (wer_flags_file(self, path, sizeof path)) {
        uint64_t st = tt_proc_start(self);
        if (st) {
            wer_shared_rec rec = { st, f, 0 };
            (void)tt_write_file_atomic(path, &rec, sizeof rec, 0600, false);
        }
    }
    return 0;
}
static WINAPI LONG tt_WerGetFlags(HANDLE p, DWORD *f)
{
    if (!p || !f || !tt_mem_writable(f, sizeof(*f))) return wer_invalidarg;
    if (p == (HANDLE)(LONG_PTR)-1) {
        *f = __atomic_load_n(&wer_flags, __ATOMIC_RELAXED);
        return 0;
    }
    DWORD rights = 0;
    tt::Ref pr = tt_ref_rights(p, TT_OBJ_PROCESS, &rights);
    if (!pr) return TT_64 ? (LONG)0x80070006 /* E_HANDLE */ : (LONG)0xD0000008 /* HRESULT_FROM_NT(STATUS_INVALID_HANDLE) */;
    if (tt_process_is_self(pr.get())) {
        if (!tt_rights_any(rights, 0x0010u | 0x0400u | 0x1000u)) return (LONG)0x80070005u /* E_ACCESSDENIED */;
        *f = __atomic_load_n(&wer_flags, __ATOMIC_RELAXED);
        return 0;
    }
    if (pr->u.process.host || !tt_rights_all(rights, 0x0010u /* PROCESS_VM_READ */))
        return (LONG)0x80070005u /* E_ACCESSDENIED */;
    DWORD out = 0;
    char path[300];
    pid_t pid = pr->u.process.pid;
    if (pid > 0 && wer_flags_file(pid, path, sizeof path)) {
        uint64_t st = tt_proc_start(pid);
        int fd;
        do { fd = open(path, O_RDONLY | O_CLOEXEC); } while (fd < 0 && errno == EINTR);
        if (fd >= 0) {
            wer_shared_rec rec = {};
            if (tt_pread_all(fd, &rec, sizeof rec, 0) && st && rec.start_time == st)
                out = rec.flags;
            close(fd);
        }
    }
    *f = out;
    return 0;
}
static WINAPI LONG tt_WerRegisterMemoryBlock(void *p, DWORD n)
{
    if (!p || !n || n > 64 * 1024 /* WER_MAX_MEM_BLOCK_SIZE */) return wer_invalidarg;
    return wer_add(wer_regs, 512, { p, n, {}, nullptr }, wer_same_block);
}
static WINAPI LONG tt_WerUnregisterMemoryBlock(void *p)
{
    if (!p) return wer_invalidarg;
    return wer_remove(wer_regs, { p, 0, {}, nullptr }, wer_same_block);
}
/* type: WerRegFileTypeUserDocument 1, WerRegFileTypeOther 2; flags: WER_FILE_DELETE_WHEN_DONE 1, ANONYMOUS_DATA 2, COMPRESSED 4 */
static WINAPI LONG tt_WerRegisterFile(const WCHAR *f, int t, DWORD fl)
{
    size_t len = 0;
    if (!f || t < 1 || t > 2 || (fl & ~7u) || !tt_safe_cwcsnlen(f, MAX_PATH, &len)) return wer_invalidarg;   /* "" is taken (Win11) */
    std::u16string name;
    if (!tt::try_str_reset_resize(name, len)) return (LONG)0x8007000E;
    if (len && !tt_probe_peek_copy(&name[0], f, len * sizeof(WCHAR))) return wer_invalidarg;
    return wer_add(wer_regs, 512, { nullptr, 0, std::move(name), nullptr }, wer_same_file);
}
static WINAPI LONG tt_WerUnregisterFile(const WCHAR *f)
{
    bool oom = false;
    std::u16string name;
    if (!tt_peek_guest_wstr(f, name, false, &oom)) return oom ? (LONG)0x8007000E : wer_invalidarg;
    return wer_remove(wer_regs, { nullptr, 0, std::move(name), nullptr }, wer_same_file);
}
/* WerRegisterCustomMetadata: key/value pairs a report would carry; kept (no report is ever made).
 * Keys are unique (a second registration replaces the value); removing an unknown key is ERROR_NOT_FOUND */
static pthread_mutex_t wer_meta_lock = PTHREAD_MUTEX_INITIALIZER;
static std::vector<std::pair<std::u16string, std::u16string>> *wer_meta;
static WINAPI LONG tt_WerRegisterCustomMetadata(const WCHAR *key, const WCHAR *value)
{
    if (!key || !value) return (LONG)0x80070057;   /* E_INVALIDARG */
    bool oom = false;
    std::u16string k, v;
    if (!tt_peek_guest_wstr(key, k, false, &oom)) return oom ? (LONG)0x8007000E : (LONG)0x80070057;
    if (k.empty()) return (LONG)0x80070057;
    if (!tt_peek_guest_wstr(value, v, false, &oom)) return oom ? (LONG)0x8007000E : (LONG)0x80070057;
    tt::SysvScopedLock l(wer_meta_lock);
    if (!wer_meta) {
        wer_meta = new (std::nothrow) std::vector<std::pair<std::u16string, std::u16string>>;
        if (!wer_meta) return (LONG)0x8007000E;
    }
    for (auto &e : *wer_meta) if (e.first == k) { e.second = std::move(v); return 0; }
    if (wer_meta->size() >= 8) return (LONG)0x8007000E;   /* E_OUTOFMEMORY: Windows keeps at most 8 pairs */
    if (!tt::try_vec_grow(*wer_meta, wer_meta->size() + 1)) return (LONG)0x8007000E;
    wer_meta->emplace_back(std::move(k), std::move(v));
    return 0;
}
static WINAPI LONG tt_WerUnregisterCustomMetadata(const WCHAR *key)
{
    bool oom = false;
    std::u16string k;
    if (!tt_peek_guest_wstr(key, k, false, &oom)) return oom ? (LONG)0x8007000E : (LONG)0x80070057;
    tt::SysvScopedLock l(wer_meta_lock);
    if (wer_meta) for (size_t i = 0; i < wer_meta->size(); i++) if ((*wer_meta)[i].first == k) { wer_meta->erase(wer_meta->begin() + (long)i); return 0; }
    return (LONG)0x80070490;   /* HRESULT_FROM_WIN32(ERROR_NOT_FOUND) */
}
/* QuirkIsEnabled: no app-compat quirk is on */
static WINAPI BOOL tt_QuirkIsEnabled(ULONG_PTR quirk) { (void)quirk; return FALSE; }

/* ------------------------------------------------------------------ memory resource notifications */

/* 0 low (Microsoft: about 32 MB for 4 GB, at most 64 MB), 1 high, -1 neither. High is documented as three times low; more than
 * half is what Titania's tests have pinned. Recorded with 16 GB (Win11 26100, RUN27 JH 7): high from 1300 MB on, not at 1200; other sizes
 * were not asked */
static int memory_state(void)
{
    tt_mem mem; tt_mem_snapshot(&mem);   /* GlobalMemoryStatusEx's figures */
    unsigned long long total = mem.total, avail = mem.avail;
    const bool much = total > 15ull << 30 && total <= 16ull << 30 ? avail >= 1300ull << 20 : avail * 2 > total;
    return avail < std::min(total / 128, 64ull << 20) ? 0 : much ? 1 : -1;
}
/* As on Windows one object for each kind and all handles, signaled while the condition holds. From the first handle to the last one's end a
 * native thread looks once a second. (Linux' pressure notification says neither how much is free nor when it is over.) */
static tt_object *mem_event[2];   /* atomic, stay */
static pthread_mutex_t mem_event_lock = PTHREAD_MUTEX_INITIALIZER;
static bool mem_watched;   /* (mem_event_lock) */
static void mem_events_update(void)
{
    const int now = memory_state();
    for (int t = 0; t < 2; t++) if (tt_object *o = mem_event[t]) { if (now == t) tt_event_set(o); else tt_event_reset(o); }
}
static void *mem_watch(void *)
{
    for (;;) {
        const struct timespec s = { 1, 0 };
        nanosleep(&s, nullptr);
        tt::SysvScopedLock l(mem_event_lock);
        bool used = false;   /* (one reference is mem_event's own; shared: another process may have a handle) */
        for (tt_object *o : mem_event) used |= o && (o->sh || __atomic_load_n(&o->refs, __ATOMIC_ACQUIRE) > 1);
        if (!used) { mem_watched = false; return nullptr; }
        mem_events_update();
    }
}
static tt_object *mem_event_get(int type)   /* with a reference; nullptr: no memory or no thread */
{
    tt::SysvScopedLock l(mem_event_lock);
    if (!mem_event[type]) {
        tt_object *o = tt_object_new(TT_OBJ_EVENT);
        if (!o) return nullptr;
        o->u.event.manual = true; o->u.event.signaled = memory_state() == type;
        __atomic_store_n(&mem_event[type], o, __ATOMIC_RELEASE);
    }
    if (!mem_watched) {
        mem_events_update();
        pthread_t th; pthread_attr_t a; sigset_t all, old;
        pthread_attr_init(&a); pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED); pthread_attr_setstacksize(&a, 256 << 10);
        sigfillset(&all); pthread_sigmask(SIG_SETMASK, &all, &old);   /* process-directed signals go to Windows threads */
        mem_watched = !pthread_create(&th, &a, mem_watch, nullptr);
        pthread_sigmask(SIG_SETMASK, &old, nullptr); pthread_attr_destroy(&a);
    }
    return mem_watched && tt_object_try_ref(mem_event[type]) ? mem_event[type] : nullptr;
}
static WINAPI HANDLE tt_CreateMemoryResourceNotification(int type)
{
    if (type != 0 && type != 1) { tt_set_last_error(ERROR_INVALID_PARAMETER); return NULL; }
    tt_object *o = mem_event_get(type);
    HANDLE h = NULL;
    /* SYNCHRONIZE | READ_CONTROL | EVENT_QUERY_STATE (no EVENT_MODIFY_STATE: SetEvent fails with ERROR_ACCESS_DENIED) */
    if (o && !(h = tt_handle_alloc_access(o, 0x00120001u | 0x00800000u))) tt_object_release(o);
    if (!h) tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
    return h;
}
static WINAPI BOOL tt_QueryMemoryResourceNotification(HANDLE h, BOOL *state)
{
    if (!h || h == INVALID_HANDLE_VALUE || !state) return set_error_ret(ERROR_INVALID_PARAMETER, FALSE);
    if (!tt_mem_writable(state, sizeof(*state))) return set_error_ret(ERROR_NOACCESS, FALSE);
    if (tt::Ref o = tt::handle(h, TT_OBJ_EVENT))
        for (int t = 0; t < 2; t++) if (o.get() == __atomic_load_n(&mem_event[t], __ATOMIC_ACQUIRE)) {
            BOOL v = memory_state() == t;
            return tt_poke_copy(state, &v, sizeof v) ? TRUE : set_error_ret(ERROR_NOACCESS, FALSE);
        }
    typedef DWORD (WINAPI *wfso_t)(HANDLE, DWORD);
    static void *w_slot_; wfso_t const w = (wfso_t)tt_cached_builtin(&w_slot_, "kernel32", "WaitForSingleObject");
    const DWORD r = w(h, 0);   /* (another process's object) */
    if (r == 0xFFFFFFFFu) return FALSE;
    BOOL v = r == 0;
    return tt_poke_copy(state, &v, sizeof v) ? TRUE : set_error_ret(ERROR_NOACCESS, FALSE);
}

/* ------------------------------------------------------------------ extended processor state (XState) */
/* InitializeContext and the rest of the XState layer: ntdll_rtl_ext.cpp */
#define CONTEXT_XSTATE_ (CONTEXT_ARCH | 0x40)
static void copy_context_fields(CONTEXT *d, const CONTEXT *s, DWORD f)
{
#ifdef __x86_64__
    if (f & 1) { d->SegCs = s->SegCs; d->SegSs = s->SegSs; d->EFlags = s->EFlags; d->Rsp = s->Rsp; d->Rip = s->Rip; }
    if (f & 2) {
        d->Rax = s->Rax; d->Rcx = s->Rcx; d->Rdx = s->Rdx; d->Rbx = s->Rbx; d->Rbp = s->Rbp; d->Rsi = s->Rsi; d->Rdi = s->Rdi;
        d->R8 = s->R8; d->R9 = s->R9; d->R10 = s->R10; d->R11 = s->R11; d->R12 = s->R12; d->R13 = s->R13; d->R14 = s->R14; d->R15 = s->R15;
    }
    if (f & 4) { d->SegDs = s->SegDs; d->SegEs = s->SegEs; d->SegFs = s->SegFs; d->SegGs = s->SegGs; }
    if (f & 8) { memcpy(&d->FltSave, &s->FltSave, sizeof d->FltSave); d->MxCsr = s->MxCsr; }
#else
    if (f & 1) { d->SegCs = s->SegCs; d->SegSs = s->SegSs; d->EFlags = s->EFlags; d->Esp = s->Esp; d->Eip = s->Eip; d->Ebp = s->Ebp; }
    if (f & 2) { d->Eax = s->Eax; d->Ecx = s->Ecx; d->Edx = s->Edx; d->Ebx = s->Ebx; d->Esi = s->Esi; d->Edi = s->Edi; }
    if (f & 4) { d->SegDs = s->SegDs; d->SegEs = s->SegEs; d->SegFs = s->SegFs; d->SegGs = s->SegGs; }
    if (f & 8) memcpy(&d->FloatSave, &s->FloatSave, sizeof d->FloatSave);
    if (f & 0x20) memcpy(d->ExtendedRegisters, s->ExtendedRegisters, sizeof d->ExtendedRegisters);
#endif
    if (f & 0x10) {
        d->Dr0 = s->Dr0; d->Dr1 = s->Dr1; d->Dr2 = s->Dr2; d->Dr3 = s->Dr3; d->Dr6 = s->Dr6; d->Dr7 = s->Dr7;
#ifdef __x86_64__
        /* (not DebugControl: recorded q1440.copy.*, and GetThreadContext leaves the caller's) */
        d->LastBranchToRip = s->LastBranchToRip;
        d->LastBranchFromRip = s->LastBranchFromRip;
        d->LastExceptionToRip = s->LastExceptionToRip;
        d->LastExceptionFromRip = s->LastExceptionFromRip;
#endif
    }
}
/* copies the parts named by flags (CONTROL 1, INTEGER 2, SEGMENTS 4, FLOATING_POINT 8, DEBUG 0x10) */
static WINAPI BOOL tt_CopyContext(CONTEXT *d, DWORD flags, const CONTEXT *s)
{
    if (!d || !s) return set_error_ret(ERROR_INVALID_PARAMETER, FALSE);
#ifdef __x86_64__
    constexpr DWORD valid_mask = 0x00100000u | 0xf800005fu;
#else
    constexpr DWORD valid_mask = 0x00010000u | 0xf800007fu;
#endif
    if ((flags & 0x001F0000u) != CONTEXT_ARCH || (flags & ~valid_mask))
        return set_error_ret(ERROR_INVALID_PARAMETER, FALSE);
    if ((flags & CONTEXT_XSTATE_) == CONTEXT_XSTATE_ && !(tt_xstate_flags() & TT_XS_AVX)) return set_error_ret(ERROR_NOT_SUPPORTED, FALSE);
    if ((s->ContextFlags & 0x001F0000u) != CONTEXT_ARCH) return set_error_ret(ERROR_INVALID_PARAMETER, FALSE);
    DWORD eff = flags & s->ContextFlags;
    if ((eff & CONTEXT_XSTATE_) == CONTEXT_XSTATE_) {   /* with the XSTATE behind both CONTEXT_EXs: ntdll's RtlCopyContext */
        extern NTSTATUS tt_xstate_copy_context(CONTEXT *dst, DWORD flags, CONTEXT *src);
        NTSTATUS st = tt_xstate_copy_context(d, flags, (CONTEXT *)s);
        return st ? set_error_ret(st == (NTSTATUS)0x80000005 ? ERROR_MORE_DATA : st == (NTSTATUS)0xC00000BB ? ERROR_NOT_SUPPORTED : ERROR_INVALID_PARAMETER, FALSE) : TRUE;
    }
    copy_context_fields(d, s, eff & ~(DWORD)CONTEXT_ARCH);
    d->ContextFlags |= eff;
    return TRUE;
}
/* Zero-syscall fault-safe read/write memory probes via tt_peek_table (tt_peek_u8 / tt_touch_write_byte).
 * Intentionally NOT clamped to tt_probe_user_max(): internal callers also probe host-stack/heap pointers
 * on non-LAA i386. On PAGE_GUARD, tt_vm_fault consumes the guard and returns false (Windows IsBad*Ptr parity);
 * on an unbuilt lazy builtin export directory, tt_lazy_export_dir builds it on SIGSEGV and retries. */
WINAPI __attribute__((no_stack_protector)) bool tt_mem_readable(const void *p, size_t n)
{
    if (!n) return true;
    uintptr_t a = (uintptr_t)p, last = a + n - 1;
    if (__builtin_expect(!a || last < a, 0)) { tt_set_probe_fault(a); return false; }   /* NULL or wraps around */
    for (;;) {
        uint8_t b;
        if (!tt_peek_u8((const void *)a, &b)) return false;
        if ((a | 4095u) >= last) return true;
        a = (a | 4095u) + 1;
    }
}
WINAPI __attribute__((no_stack_protector)) bool tt_mem_writable(void *p, size_t n)
{
    if (!n) return true;
    uintptr_t a = (uintptr_t)p, last = a + n - 1;
    if (__builtin_expect(!a || last < a, 0)) { tt_set_probe_fault(a); return false; }   /* NULL or wraps around */
    for (;;) {
        if (!tt_touch_write_byte((void *)a)) return false;
        if ((a | 4095u) >= last) return true;
        a = (a | 4095u) + 1;
    }
}
static WINAPI BOOL tt_IsBadReadPtr(const void *p, UINT_PTR n) { return !tt_mem_readable(p, n); }
static WINAPI BOOL tt_IsBadWritePtr(void *p, UINT_PTR n) { return !tt_mem_writable(p, n); }
static WINAPI BOOL tt_IsBadCodePtr(void *p) { return !tt_mem_readable(p, 1); }
static WINAPI BOOL tt_IsBadStringPtrA(const char *s, UINT_PTR max)
{
    if (!max) return FALSE;
    if (!s) return TRUE;
    uintptr_t a = (uintptr_t)s;
    for (UINT_PTR i = 0; i < max; i++) {
        uint8_t c;
        if (!tt_peek_u8((const void *)a, &c)) return TRUE;
        if (!c) return FALSE;
        if (i + 1 < max && a + 1 < a) return TRUE;
        a++;
    }
    return FALSE;
}
static WINAPI BOOL tt_IsBadStringPtrW(const WCHAR *s, UINT_PTR max)
{
    if (!max) return FALSE;
    if (!s) return TRUE;
    uintptr_t a = (uintptr_t)s;
    for (UINT_PTR i = 0; i < max; i++) {
        if (a + 1 < a) return TRUE;
        uint16_t c;
        if (!tt_peek_u16((const void *)a, &c)) return TRUE;
        if (!c) return FALSE;
        if (i + 1 < max && a + 2 < a) return TRUE;
        a += 2;
    }
    return FALSE;
}
#ifndef __x86_64__
/* 32-bit kernel32 exports the Interlocked functions (x64 code gets compiler intrinsics instead) */
static WINAPI LONG tt_InterlockedIncrement(volatile LONG *p) { return __atomic_add_fetch(p, 1, __ATOMIC_SEQ_CST); }
static WINAPI LONG tt_InterlockedDecrement(volatile LONG *p) { return __atomic_sub_fetch(p, 1, __ATOMIC_SEQ_CST); }
static WINAPI LONG tt_InterlockedExchange(volatile LONG *p, LONG v) { return __atomic_exchange_n(p, v, __ATOMIC_SEQ_CST); }
static WINAPI LONG tt_InterlockedExchangeAdd(volatile LONG *p, LONG v) { return __atomic_fetch_add(p, v, __ATOMIC_SEQ_CST); }
static WINAPI LONG tt_InterlockedCompareExchange(volatile LONG *p, LONG xchg, LONG cmp) { __atomic_compare_exchange_n(p, &cmp, xchg, false, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST); return cmp; }
static WINAPI LONGLONG tt_InterlockedCompareExchange64(volatile LONGLONG *p, LONGLONG xchg, LONGLONG cmp) { __atomic_compare_exchange_n(p, &cmp, xchg, false, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST); return cmp; }
TT_EXPORTS("kernel32", interlocked32, TT_X(InterlockedIncrement), TT_X(InterlockedDecrement), TT_X(InterlockedExchange),
    TT_X(InterlockedExchangeAdd), TT_X(InterlockedCompareExchange), TT_X(InterlockedCompareExchange64))
TT_EXPORTS("ntdll", interlocked32_nt, { "RtlInterlockedCompareExchange64", (void *)tt_InterlockedCompareExchange64 })
#endif
TT_EXPORTS("kernel32", isbad, TT_X(IsBadReadPtr), TT_X(IsBadWritePtr), TT_X(IsBadCodePtr), TT_X(IsBadStringPtrA), TT_X(IsBadStringPtrW))

/* SetThreadContext (process.cpp): the parts named by flags (never clobbers LastError on extra bits like 0xFFFFFFFF) */
void tt_context_copy(CONTEXT *d, const CONTEXT *s, DWORD flags)
{
    if (!d || !s || (flags & CONTEXT_ARCH) != CONTEXT_ARCH || (s->ContextFlags & CONTEXT_ARCH) != CONTEXT_ARCH) return;
    DWORD eff = flags & s->ContextFlags & (TT_64 ? 0x1Fu : 0x3Fu);
    copy_context_fields(d, s, eff);
#ifdef __x86_64__
    /* Sync FltSave.MxCsr with CONTEXT::MxCsr (Win11 x64 Set/GetThreadContext) and zero FXSAVE Reserved4 (464..511). */
    if (eff & 8) {
        memcpy((uint8_t *)&d->FltSave + 24, &d->MxCsr, 4);
        memset((uint8_t *)&d->FltSave + 464, 0, 48);
    }
#else
    if (eff & 0x20) memset(d->ExtendedRegisters + 464, 0, 48);
#endif
    d->ContextFlags |= eff | CONTEXT_ARCH;
}
TT_EXPORTS("kernel32", kernel32_runtime,
    TT_X(GetNumaHighestNodeNumber), TT_X(GetNumaProcessorNode), TT_X(GetNumaProcessorNodeEx), TT_X(GetNumaNodeProcessorMask),
    TT_X(GetNumaNodeProcessorMaskEx), TT_X(GetNumaAvailableMemoryNode), TT_X(GetNumaProcessorMap), TT_X(GetNumaAvailableMemory), TT_X(GetNumaAvailableMemoryNodeEx), TT_X(GetNumaProximityNodeEx), TT_X(GetNumaProximityNode), TT_X(GetNumaNodeNumberFromHandle),
    TT_X(VirtualAllocExNuma), TT_X(WerRegisterRuntimeExceptionModule), TT_X(WerUnregisterRuntimeExceptionModule), TT_X(WerSetFlags),
    TT_X(WerRegisterCustomMetadata), TT_X(WerUnregisterCustomMetadata), TT_X(QuirkIsEnabled),
    TT_X(WerRegisterMemoryBlock), TT_X(WerUnregisterMemoryBlock), TT_X(WerRegisterFile), TT_X(WerUnregisterFile), TT_X(WerGetFlags), TT_X(CreateMemoryResourceNotification),
    TT_X(QueryMemoryResourceNotification), TT_X(CopyContext))

/* ------------------------------------------------------------------ process/thread information classes */

/* Get/SetProcessInformation: ProcessMemoryPriority (0), ProcessPowerThrottling (4) and ProcessLeapSecondInfo (8)
 * go through NtQuery/NtSetInformationProcess (ProcessPagePriority 39, ProcessPowerThrottlingState 77,
 * ProcessLeapSecondInformation 97), so they read back what was set; ProcessProtectionLevelInfo (7) and
 * ProcessMachineTypeInfo (9) are queries. Sizes must match exactly (ERROR_BAD_LENGTH). */
static int process_info_class(int cls, DWORD *size)
{
    switch (cls) {
    case 0: *size = 4; return 39;
    case 4: *size = 12; return 77;
    case 8: *size = 8; return 97;
    }
    return -1;
}
static BOOL nt_process_info(bool set, HANDLE p, int cls, void *info, DWORD size)
{
    typedef LONG (WINAPI *qip_t)(HANDLE, int, void *, ULONG, ULONG *);
    typedef LONG (WINAPI *sip_t)(HANDLE, int, void *, ULONG);
    DWORD want;
    int nt = process_info_class(cls, &want);
    if (nt < 0) return set_error_ret(ERROR_INVALID_PARAMETER, FALSE);
    if (cls == 8 && !info) return set_error_ret(ERROR_INVALID_PARAMETER, FALSE);
    if (size != want) return set_error_ret(ERROR_BAD_LENGTH, FALSE);   /* STATUS_INFO_LENGTH_MISMATCH */
    if (!info) return set_error_ret(ERROR_INVALID_PARAMETER, FALSE);
    LONG st;
    static void *s_sip, *s_qip;
    if (void *fn = set ? tt_ntdll_hooked(&s_sip, "NtSetInformationProcess") : tt_ntdll_hooked(&s_qip, "NtQueryInformationProcess")) {
        st = set ? (LONG)tt_hooked_nt(fn, p, nt, info, (ULONG)size)
                 : (LONG)tt_hooked_nt(fn, p, nt, info, (ULONG)size, (ULONG *)NULL);
    } else {
        st = set ? ((sip_t)TT_BUILTIN_CACHED("ntdll", "NtSetInformationProcess"))(p, nt, info, size)
                 : ((qip_t)TT_BUILTIN_CACHED("ntdll", "NtQueryInformationProcess"))(p, nt, info, size, NULL);
    }
    if (st) { tt_set_last_nt_error((NTSTATUS)st); return FALSE; }
    return TRUE;
}
static WINAPI BOOL tt_GetProcessInformation(HANDLE p, int cls, void *info, DWORD size)
{
    if (cls == 2 /* ProcessAppMemoryInfo */) {
        struct APP_MEMORY_INFORMATION_ { uint64_t AvailableCommit, PrivateCommitUsage, PeakPrivateCommitUsage, TotalCommitUsage; };
        if (size != sizeof(APP_MEMORY_INFORMATION_)) { tt_set_last_nt_error((NTSTATUS)0xC0000004); return FALSE; }
        pid_t pid = 0;
        if (p != (HANDLE)(LONG_PTR)-1) {
            DWORD rights = 0;
            tt::Ref o = tt_ref_rights(p, TT_OBJ_PROCESS, &rights);
            if (!o) return set_error_ret(ERROR_INVALID_HANDLE, FALSE);
            if (!tt_rights_any(rights, 0x1400 /* PROCESS_QUERY_(LIMITED_)INFORMATION */))
                return set_error_ret(ERROR_ACCESS_DENIED, FALSE);
            extern bool tt_spawn_obj_ended(tt_object *o);
            if (!tt_process_is_self(o.get())) pid = tt_spawn_obj_ended(o.get()) ? 0x7FFFFFFF : o->u.process.pid;
        }
        if (!pid) { extern bool tt_vm_away_drain_sync(void); tt_vm_away_drain_sync(); }
        static constexpr std::string_view names[] = { "VmHWM:", "VmRSS:", "RssAnon:", "RssShmem:", "VmSwap:" };
        SIZE_T v[5];
        status_kb_pid(pid, names, v);
        uint64_t priv = (uint64_t)v[2] + v[4], tot = priv + v[3];   /* private, and with the shared sections (bug: the address space, 138 TB) */
        uint64_t peak = private_peak(!pid, priv + (v[0] > v[1] ? v[0] - v[1] : 0));   /* as GetProcessMemoryInfo's */
        struct sysinfo si;
        uint64_t avail = !sysinfo(&si) ? (uint64_t)si.freeram * (uint64_t)si.mem_unit : (1ull << 30);
        APP_MEMORY_INFORMATION_ ami = { avail, priv, peak, tot };
        if (!tt_poke_copy(info, &ami, sizeof ami)) {
            tt_raise_guest_fault(true);
            return FALSE;
        }
        return TRUE;
    }
    if (cls == 3 /* ProcessInPrivateInfo */) {
        if (size != 1u) return set_error_ret(ERROR_BAD_LENGTH, FALSE);
        if (!info) return set_error_ret(ERROR_INVALID_PARAMETER, FALSE);
        if (p != (HANDLE)(LONG_PTR)-1) {
            DWORD rights = 0;
            if (!tt_ref_rights(p, TT_OBJ_PROCESS, &rights)) return set_error_ret(ERROR_INVALID_HANDLE, FALSE);
            if (!tt_rights_any(rights, 0x1400 /* PROCESS_QUERY_(LIMITED_)INFORMATION */)) return set_error_ret(ERROR_ACCESS_DENIED, FALSE);
        }
        if (!tt_mem_writable(info, size)) return set_error_ret(ERROR_NOACCESS, FALSE);
        *(BYTE *)info = 0;
        return TRUE;
    }
    if (cls == 7 /* ProcessProtectionLevelInfo */) {
        if (!info) return set_error_ret(ERROR_INVALID_PARAMETER, FALSE);
        if (size != 4u) return set_error_ret(ERROR_BAD_LENGTH, FALSE);
        if (p != (HANDLE)(LONG_PTR)-1) {
            DWORD rights = 0;
            if (!tt_ref_rights(p, TT_OBJ_PROCESS, &rights)) return set_error_ret(ERROR_INVALID_HANDLE, FALSE);
            if (!tt_rights_any(rights, 0x1400 /* PROCESS_QUERY_(LIMITED_)INFORMATION */)) return set_error_ret(ERROR_ACCESS_DENIED, FALSE);
        }
        if (!tt_mem_writable(info, size)) return set_error_ret(ERROR_NOACCESS, FALSE);
        *(DWORD *)info = 0xFFFFFFFE;   /* PROTECTION_LEVEL_NONE */
        return TRUE;
    }
    if (cls == 9 /* ProcessMachineTypeInfo */) {
        if (size != 8u) return set_error_ret(ERROR_BAD_LENGTH, FALSE);
        if (!info) return set_error_ret(ERROR_INVALID_PARAMETER, FALSE);
        /* PROCESS_MACHINE_INFORMATION of the process the handle names (bug: always this runtime's) */
        extern int tt_process_obj_is_32bit(tt_object *o);
        int is32 = TT_64 ? 0 : 1;
        if (p != (HANDLE)(LONG_PTR)-1) {
            DWORD rights = 0;
            tt::Ref o = tt_ref_rights(p, TT_OBJ_PROCESS, &rights);
            if (!o) return set_error_ret(ERROR_INVALID_HANDLE, FALSE);
            if (!tt_rights_any(rights, 0x1400 /* PROCESS_QUERY_(LIMITED_)INFORMATION */)) return set_error_ret(ERROR_ACCESS_DENIED, FALSE);
            is32 = tt_process_obj_is_32bit(o.get());
        }
        if (is32 < 0) return set_error_ret(ERROR_INVALID_HANDLE, FALSE);
        if (!tt_mem_writable(info, size)) return set_error_ret(ERROR_NOACCESS, FALSE);
        USHORT m = is32 ? 0x14C : 0x8664;
        ((USHORT *)info)[0] = m; ((USHORT *)info)[1] = 0; ((DWORD *)info)[1] = (DWORD)machine_attributes(m);
        return TRUE;
    }
    if (cls == 11 /* ProcessMaxOverridePrefetchParameter */) {
        if (size != 4u) return set_error_ret(ERROR_BAD_LENGTH, FALSE);
        if (!TT_64 || !info) return set_error_ret(ERROR_INVALID_PARAMETER, FALSE);
        /* Win11 26100 x64 ignores hProcess for this system-wide parameter (wave_939.c:110). */
        if (!tt_mem_writable(info, size)) return set_error_ret(ERROR_NOACCESS, FALSE);
        *(DWORD *)info = 1u;
        return TRUE;
    }
    return nt_process_info(false, p, cls, info, size);
}
static WINAPI BOOL tt_SetProcessInformation(HANDLE p, int cls, void *info, DWORD size) { return nt_process_info(true, p, cls, info, size); }
/* Mitigation policies: thin wrappers over NtQuery/NtSetInformationProcess(ProcessMitigationPolicy, 52), which keeps
 * the one state (ntdll.cpp: recorded, not enforced, never cleared). DEP is always on and permanent
 * (SetProcessDEPPolicy): reported as such, and a 64-bit process cannot set it (ERROR_NOT_SUPPORTED), a 32-bit one
 * is refused (ERROR_ACCESS_DENIED for no flag, else ERROR_INVALID_PARAMETER). */
static __attribute__((noinline)) BOOL mitigation_via_nt(void *fn, bool set, HANDLE p, int policy, DWORD *flags)
{
    struct mit_t { DWORD policy, flags; };
    tt::GuestScratch<mit_t> sc;
    if (!sc) return set_error_ret(ERROR_NOT_ENOUGH_MEMORY, FALSE);
    sc->policy = (DWORD)policy;
    sc->flags = set ? *flags : 0;
    NTSTATUS st = set ? tt_hooked_nt(fn, p, 52 /* ProcessMitigationPolicy */, sc.get(), (ULONG)sizeof(mit_t))
                      : tt_hooked_nt(fn, p, 52 /* ProcessMitigationPolicy */, sc.get(), (ULONG)sizeof(mit_t), (ULONG *)NULL);
    if (st < 0) { tt_set_last_nt_error(st); return FALSE; }
    if (!set) *flags = sc->flags;
    return TRUE;
}
static BOOL mitigation_nt(bool set, HANDLE p, int policy, DWORD *flags)
{
    static void *s_sip, *s_qip;
    if (void *fn = set ? tt_ntdll_hooked(&s_sip, "NtSetInformationProcess") : tt_ntdll_hooked(&s_qip, "NtQueryInformationProcess"))
        return mitigation_via_nt(fn, set, p, policy, flags);
    DWORD info[2] = { (DWORD)policy, set ? *flags : 0 };
    LONG st = set ? (LONG)tt_nt_set_info_process_internal(p, 52, info, 8)
                  : (LONG)tt_nt_query_info_process_internal(p, 52, info, 8, NULL);
    if (st) { tt_set_last_nt_error((NTSTATUS)st); return FALSE; }
    if (!set) *flags = info[1];
    return TRUE;
}
static WINAPI BOOL tt_GetProcessMitigationPolicy(HANDLE p, int policy, void *buf, SIZE_T len)
{
    if (!buf || policy < 0 || policy > 18 || (policy == 5 ? len != 8 && len != 16 : len != (policy == 0 ? 8u : 4u))) return set_error_ret(ERROR_INVALID_PARAMETER, FALSE);
    if (policy == 5) {
        if (!tt_mem_writable(buf, len)) return set_error_ret(ERROR_NOACCESS, FALSE);
        static const uint64_t known[2] = { 0x3333333333333303ull, 0x0333333333333330ull };   /* (recorded, sweep240) */
        memcpy(buf, known, len);
        return TRUE;
    }         /* ProcessMitigationOptionsMask: system-wide, ignores handle */
    if (p != (HANDLE)(LONG_PTR)-1) {
        DWORD rights = 0;
        if (!tt_ref_rights(p, TT_OBJ_PROCESS, &rights)) return set_error_ret(ERROR_INVALID_HANDLE, FALSE);
        if (!tt_rights_any(rights, policy == 0 ? 0x400 : 0x1400 /* PROCESS_QUERY_(LIMITED_)INFORMATION; DEP: sweep212 q1440.limited.* */)) return set_error_ret(ERROR_ACCESS_DENIED, FALSE);
    }
    if (policy == 17) return set_error_ret(ERROR_NOT_SUPPORTED, FALSE);   /* ProcessUserPointerAuthPolicy: ARM64 only */
    if (!tt_mem_writable(buf, len)) return set_error_ret(ERROR_NOACCESS, FALSE);
    memset(buf, 0, len);
    /* DEP: Enable | DisableAtlThunkEmulation (Titania emulates no ATL thunks), Permanent */
    if (policy == 0) { ((DWORD *)buf)[0] = 1 | 2; ((BOOLEAN *)buf)[4] = TRUE; return TRUE; }
    DWORD f;
    if (!mitigation_nt(false, p, policy, &f)) return FALSE;
    if (policy == 18) f |= 1;   /* ProcessSEHOPPolicy: EnableSehop, the system default Windows reports (another process's too) */
    *(DWORD *)buf = f;
    return TRUE;
}
static WINAPI BOOL tt_SetProcessMitigationPolicy(int policy, void *buf, SIZE_T len)
{
    if (!buf || policy < 0 || policy == 5 || policy >= 17) return set_error_ret(ERROR_INVALID_PARAMETER, FALSE);
    if (policy == 0 && TT_64) return set_error_ret(ERROR_NOT_SUPPORTED, FALSE);   /* before the length (recorded, sweep240) */
    if (len != (policy == 0 ? 8u : 4u)) return set_error_ret(ERROR_INVALID_PARAMETER, FALSE);
    if (!tt_mem_readable(buf, len)) return set_error_ret(ERROR_NOACCESS, FALSE);
    DWORD f = 0;
    memcpy(&f, buf, sizeof f);
    if (policy == 0) return set_error_ret(f ? ERROR_INVALID_PARAMETER : ERROR_ACCESS_DENIED, FALSE);
    return mitigation_nt(true, (HANDLE)(LONG_PTR)-1, policy, &f);
}
static __attribute__((noinline)) BOOL get_handle_count_via_nt(void *fn, HANDLE p, DWORD *count)
{
    tt::GuestScratch<ULONG> sc;
    if (!sc) return set_error_ret(ERROR_NOT_ENOUGH_MEMORY, FALSE);
    LONG st = (LONG)tt_hooked_nt(fn, p, 20 /* ProcessHandleCount */, sc.get(), (ULONG)sizeof(ULONG), (ULONG *)NULL);
    if (st) return set_error_ret(st == (LONG)0xC0000008 ? ERROR_INVALID_HANDLE : st == (LONG)0xC0000022 ? ERROR_ACCESS_DENIED : st == (LONG)0xC0000024 ? ERROR_INVALID_HANDLE : ERROR_NOT_SUPPORTED, FALSE);
    if (!count) return set_error_ret(ERROR_INVALID_PARAMETER, FALSE);
    if (!tt_mem_writable(count, sizeof *count)) return set_error_ret(ERROR_NOACCESS, FALSE);
    *count = *sc.get();
    return TRUE;
}
static WINAPI BOOL tt_GetProcessHandleCount(HANDLE p, DWORD *count)
{
    static void *s_qip;
    if (void *fn = tt_ntdll_hooked(&s_qip, "NtQueryInformationProcess"))
        return get_handle_count_via_nt(fn, p, count);
    ULONG n = 0;   /* (bug: a static buffer that every caller wrote at once, and the process handle was ignored) */
    LONG st = (LONG)tt_nt_query_info_process_internal(p, 20 /* ProcessHandleCount */, &n, sizeof n, NULL);
    if (st) return set_error_ret(st == (LONG)0xC0000008 ? ERROR_INVALID_HANDLE : st == (LONG)0xC0000022 ? ERROR_ACCESS_DENIED : st == (LONG)0xC0000024 ? ERROR_INVALID_HANDLE : ERROR_NOT_SUPPORTED, FALSE);
    if (!count) return set_error_ret(ERROR_INVALID_PARAMETER, FALSE);
    if (!tt_mem_writable(count, sizeof *count)) return set_error_ret(ERROR_NOACCESS, FALSE);
    *count = n;
    return TRUE;
}
static DWORD shutdown_level = 0x280, shutdown_flags;
static WINAPI BOOL tt_SetProcessShutdownParameters(DWORD level, DWORD flags) { shutdown_level = level; shutdown_flags = flags; return TRUE; }
static WINAPI BOOL tt_GetProcessShutdownParameters(DWORD *level, DWORD *flags)
{
    if (!level || !flags || !tt_mem_writable(level, sizeof *level) || !tt_mem_writable(flags, sizeof *flags))
        return set_error_ret(ERROR_NOACCESS, FALSE);
    *level = shutdown_level;
    *flags = shutdown_flags;
    return TRUE;
}
struct WIN32_MEMORY_RANGE_ENTRY_ { void *VirtualAddress; SIZE_T NumberOfBytes; };
static WINAPI BOOL tt_PrefetchVirtualMemory(HANDLE p, ULONG_PTR n, WIN32_MEMORY_RANGE_ENTRY_ *r, ULONG flags)
{
    (void)flags;
    if (!n || !r) return set_error_ret(ERROR_INVALID_PARAMETER, FALSE);
    pid_t pid = 0;
    if (NTSTATUS st = tt_vm_target_nt(p, 0x8 /* PROCESS_VM_OPERATION */, &pid)) { tt_set_last_nt_error(st); return FALSE; }
    if (pid) return TRUE;   /* remote advisory hint: never madvise caller's own address space */
    for (ULONG_PTR i = 0; r && i < n; i++) {
        uintptr_t a = (uintptr_t)r[i].VirtualAddress & ~(uintptr_t)4095;
        madvise((void *)a, r[i].NumberOfBytes + ((uintptr_t)r[i].VirtualAddress - a), MADV_WILLNEED);
    }
    return TRUE;
}
/* MEMORY_REGION_INFORMATION.RegionType of the allocation at addr, MEMORY_BASIC_INFORMATION.Type its type: Private,
 * MappedImage, or a view of a file (MappedDataFile) or of a paging-file section (MappedPageFile; bug: MappedDataFile,
 * which anti-tamper code takes for a file mapped over its memory). TEB-free (the handle broker's thread). */
ULONG tt_vm_region_type(const void *addr, DWORD type)
{
    /* Windows 10/11 MemoryRegionInformation (class 3) leaves RegionType zero for standard allocations. */
    (void)addr; (void)type;
    return 0;
}
/* TEB-free local lookup for the NT path of the file mapped at an address (loaded modules, SEC_IMAGE views,
 * then /proc/self/maps). Used by NtQueryVirtualMemory(cls=2) and the hbroker listener thread (TT_VM_MAPPED_NAME). */
NTSTATUS tt_local_mapped_filename(const void *addr, std::u16string *out)
{
    struct { void *b, *ab; DWORD ap; TT_PAD64(p0) SIZE_T size; DWORD state, prot, type; TT_PAD64(p1) } mbi;
    DWORD vq_err = 0;
    if (!tt_virtual_query(addr, &mbi, sizeof mbi, &vq_err)) return (NTSTATUS)0xC000000D;   /* STATUS_INVALID_PARAMETER */
    if (mbi.state == 0x10000 /* MEM_FREE */ || mbi.type == 0x20000 /* MEM_PRIVATE */)
        return (NTSTATUS)0xC0000141;   /* STATUS_INVALID_ADDRESS */
    extern bool tt_image_view_win_path(const void *addr, std::u16string *out);   /* ntdll_vm.cpp */
    std::string unix_path;
    std::u16string win_path;
    tt::with_module_by_addr(addr, [&](tt_module *m) {
        if (!m) return;
        if (m->win_path && m->win_path[0]) {
            win_path.assign((const char16_t *)m->win_path);
#if !TT_64
            /* a 32-bit program's module is called System32\x.dll, its file is SysWOW64's (Win11 26100, RUN17 part X, load.*), but for
             * a file of the real System32: spool and the other folders that are not redirected, or redirection off */
            if (!(m->unix_path && strcasestr(m->unix_path, "/windows/system32/")) &&
                tt_win_path_prefix_ci(win_path.data(), win_path.size(), 0, "C:\\windows\\system32\\")) win_path.replace(11, 8, u"SysWOW64");
#endif
        } else if (m->unix_path) unix_path = m->unix_path;
    });
    if (unix_path.empty() && win_path.empty() && !tt_image_view_win_path(addr, &win_path)) {
        extern int tt_procmap_query_path(uintptr_t addr, char *out, size_t out_sz, uint64_t *ino_out);
        std::unique_ptr<char[]> path(new (std::nothrow) char[4096]);
        if (!path) return (NTSTATUS)0xC0000017;   /* STATUS_NO_MEMORY */
        path[0] = 0;
        int pr = tt_procmap_query_path((uintptr_t)addr, path.get(), 4096, nullptr);
        if (pr > 0) {
            if (path[0] == '/') unix_path = path.get();
        } else if (pr < 0) {
            FILE *f = fopen("/proc/self/maps", "re");
            std::string line;
            while (f && tt_getline_str(f, line)) {
                unsigned long lo, hi;
                path[0] = 0;
                if (sscanf(line.c_str(), "%lx-%lx %*s %*s %*s %*s %4095[^\n]", &lo, &hi, path.get()) >= 2 && (uintptr_t)addr >= lo && (uintptr_t)addr < hi) { if (path[0] == '/') unix_path = path.get(); break; }
            }
            if (f) fclose(f);
        }
        extern bool tt_shobj_host_path(const char *path);   /* shobj.cpp */
        if (!strncmp(unix_path.c_str(), "/memfd:", 7) || !strncmp(unix_path.c_str(), "/dev/", 5) || tt_shobj_host_path(unix_path.c_str())) unix_path.clear();   /* a mapping backed by the paging file (bug: named "\\memfd:titania-mapping (deleted)") */
    }
    std::u16string nt;
    if (!win_path.empty()) {
        nt = tt_fp::nt_path(win_path);
    } else if (!unix_path.empty()) {
        char *w = tt_unix_to_win(unix_path.c_str());
        if (!w) return (NTSTATUS)0xC0000098;   /* STATUS_FILE_INVALID */
        std::string nts = w[0] && w[1] == ':' ? tt_fp::nt_volume(w[0]) + (w + 2) : std::string(w);   /* bug: HarddiskVolume1 for every drive */
        free(w);
        WCHAR *ws = tt_u2w(nts.c_str(), -1);
        if (!ws) return (NTSTATUS)0xC0000098;   /* STATUS_FILE_INVALID */
        nt.assign((const char16_t *)ws);
        free(ws);
    } else {
        return (NTSTATUS)0xC0000098;   /* STATUS_FILE_INVALID */
    }
    if (nt.empty()) return (NTSTATUS)0xC0000098;
    if (out) *out = std::move(nt);
    return 0;
}
/* K32GetMappedFileNameW / psapi!GetMappedFileNameW: routes through NtQueryVirtualMemory(MemoryMappedFilenameInformation)
 * for exact Windows handle validation, access checks, and cross-process support. */
static WINAPI DWORD tt_K32GetMappedFileNameW(HANDLE p, void *addr, WCHAR *buf, DWORD size)
{
    if (!size) return set_error_ret(ERROR_INSUFFICIENT_BUFFER, 0);
    union { UNICODE_STRING us; char raw[sizeof(UNICODE_STRING) + 512 * sizeof(WCHAR)]; } q;
    SIZE_T ret = 0;
    NTSTATUS st = tt_nt_query_virtual_memory_internal(p, addr, 2 /* MemoryMappedFilenameInformation */, &q, sizeof q, &ret);
    std::unique_ptr<char[]> dyn;
    const UNICODE_STRING *us = &q.us;
    if (st == (NTSTATUS)0x80000005 /* STATUS_BUFFER_OVERFLOW */ && ret > sizeof q) {
        dyn.reset(new (std::nothrow) char[ret]);
        if (!dyn) return set_error_ret(ERROR_NOT_ENOUGH_MEMORY, 0);
        st = tt_nt_query_virtual_memory_internal(p, addr, 2, dyn.get(), ret, &ret);
        us = (const UNICODE_STRING *)dyn.get();
    }
    if (st) {
        tt_set_last_nt_error(st); return 0;
    }
    DWORD len = (DWORD)(us->Length / sizeof(WCHAR));
    if (!buf) return set_error_ret(ERROR_INVALID_PARAMETER, 0);
    DWORD write_chars = len >= size ? size : (len + 1);
    if (!tt_mem_writable(buf, (size_t)write_chars * sizeof(WCHAR)))
        return set_error_ret(ERROR_NOACCESS, 0);
    WCHAR z = 0;
    if (len >= size) {
        if ((size > 1 && !tt_poke_copy(buf, us->Buffer, (size - 1) * sizeof(WCHAR))) ||
            !tt_poke_copy(buf + (size - 1), &z, sizeof z))
            return set_error_ret(ERROR_NOACCESS, 0);
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return size;
    }
    if ((len && !tt_poke_copy(buf, us->Buffer, len * sizeof(WCHAR))) ||
        !tt_poke_copy(buf + len, &z, sizeof z))
        return set_error_ret(ERROR_NOACCESS, 0);
    tt_set_last_error(0);
    return len;
}
static WINAPI DWORD tt_K32GetMappedFileNameA(HANDLE p, void *addr, char *buf, DWORD size)
{
    if (!size) return set_error_ret(ERROR_INSUFFICIENT_BUFFER, 0);
    WCHAR w_sbo[512];
    std::unique_ptr<WCHAR[]> w_dyn;
    WCHAR *w = w_sbo;
    DWORD cap = 512;
    DWORD n = tt_K32GetMappedFileNameW(p, addr, w, cap);
    while (n == cap && tt_get_last_error() == ERROR_INSUFFICIENT_BUFFER && cap < UINT32_MAX) {
        DWORD next_cap = cap <= UINT32_MAX / 2u ? cap * 2u : UINT32_MAX;
        size_t bytes = 0;
        if (!tt::checked_mul((size_t)next_cap, sizeof(WCHAR), &bytes) || !tt::can_alloc_hw(bytes))
            return set_error_ret(ERROR_NOT_ENOUGH_MEMORY, 0);
        w_dyn.reset(new (std::nothrow) WCHAR[next_cap]);
        if (!w_dyn) return set_error_ret(ERROR_NOT_ENOUGH_MEMORY, 0);
        w = w_dyn.get();
        cap = next_cap;
        n = tt_K32GetMappedFileNameW(p, addr, w, cap);
    }
    if (!n) return 0;
    if (!buf) return set_error_ret(ERROR_INVALID_PARAMETER, 0);
    char *u = tt_w2acp(w, -1);
    if (!u) return set_error_ret(ERROR_NOT_ENOUGH_MEMORY, 0);
    DWORD l = (DWORD)strlen(u);
    DWORD write_bytes = l >= size ? size : (l + 1);
    if (!tt_mem_writable(buf, write_bytes)) { free(u); return set_error_ret(ERROR_NOACCESS, 0); }
    if (l >= size) {
        char za = 0;
        if ((size > 1 && !tt_poke_copy(buf, u, size - 1)) || !tt_poke_copy(buf + (size - 1), &za, 1)) {
            free(u);
            return set_error_ret(ERROR_NOACCESS, 0);
        }
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        free(u);
        return size;
    }
    if (!tt_poke_copy(buf, u, l + 1)) { free(u); return set_error_ret(ERROR_NOACCESS, 0); }
    free(u);
    return l;
}
/* PSAPI_WORKING_SET_EX_INFORMATION { VirtualAddress; VirtualAttributes }: bit 0 Valid (resident) */
static WINAPI BOOL tt_K32QueryWorkingSetEx(HANDLE p, void *buf, DWORD size)
{
    struct entry { void *va; ULONG_PTR attrs; };
    if (size < sizeof(entry)) { tt_set_last_nt_error((NTSTATUS)0xC0000004u /* STATUS_INFO_LENGTH_MISMATCH */); return FALSE; }
    if (!buf || !tt_mem_writable(buf, size)) { tt_set_last_nt_error((NTSTATUS)0xC0000005u /* STATUS_ACCESS_VIOLATION */); return FALSE; }
    pid_t pid = 0;
    if (NTSTATUS st = tt_vm_target_nt(p, 0x400 /* PROCESS_QUERY_INFORMATION */, &pid)) { tt_set_last_nt_error(st); return FALSE; }
    if (pid) {
        typedef NTSTATUS (WINAPI *qvm_t)(HANDLE, const void *, int, void *, SIZE_T, SIZE_T *);
        static void *qvm_slot_;
        qvm_t const qvm = (qvm_t)tt_cached_builtin(&qvm_slot_, "ntdll", "NtQueryVirtualMemory");
        NTSTATUS st = qvm(p, nullptr, 4 /* MemoryWorkingSetExInformation */, buf, size, nullptr);
        if (st) { tt_set_last_nt_error(st); return FALSE; }
        return TRUE;
    }
    DWORD keep_err = tt_get_last_error();
    entry *e = (entry *)buf;
    const DWORD n = (DWORD)(size / sizeof *e);
    struct { void *b, *ab; DWORD ap; TT_PAD64(p0) SIZE_T size; DWORD state, prot, type; TT_PAD64(p1) } mbi;
    /* one question for each region and for each run of neighbouring pages in the list (bug: two for each page) */
    uintptr_t rlo = 0, vlo = 0; SIZE_T rsize = 0, vsize = 0;   /* what mbi and vec are about */
    unsigned char vec[1024];
    for (DWORD i = 0; i < n; i++) {
        /* Valid, ShareCount 1 (only when Shared), Win32Protection (11 bits from bit 4), Shared for views and images.
         * A page that is not resident: all zero. */
        extern bool tt_vm_page_ws_evicted(const void *va);
        extern bool tt_vm_page_is_private(const void *va);
        const uintptr_t at = (uintptr_t)e[i].va & ~(uintptr_t)4095;
        void *page = (void *)at;
        if (at - rlo >= rsize) {
            vsize = 0; rlo = at;
            DWORD vq_err = 0;
            rsize = tt_virtual_query(page, &mbi, sizeof mbi, &vq_err) ? mbi.size : 0;
        }
        if (!rsize || mbi.state != 0x1000 /* MEM_COMMIT */) { e[i].attrs = 0; continue; }
        if (at - vlo >= vsize) {
            SIZE_T k = 1;
            while (k < sizeof vec && i + k < n && ((uintptr_t)e[i + k].va & ~(uintptr_t)4095) == at + k * 4096 && at + k * 4096 - rlo < rsize) k++;
            vlo = at; vsize = k * 4096;
            if (mincore(page, vsize, vec)) {
                /* One concurrently unmapped page fails the whole mincore slice with ENOMEM:
                 * sub-slice in 16-page chunks before single-page fallback. */
                if (errno != ENOMEM || k <= 1) {
                    memset(vec, 0, k);
                } else if (k <= 16) {
                    for (SIZE_T j = 0; j < k; j++)
                        if (mincore((char *)page + j * 4096, 4096, &vec[j])) vec[j] = 0;
                } else {
                    for (SIZE_T off = 0; off < k; ) {
                        SIZE_T sub = k - off < 16 ? k - off : 16;
                        char *a = (char *)page + off * 4096;
                        if (mincore(a, sub * 4096, &vec[off])) {
                            if (errno == ENOMEM && sub > 1) {
                                for (SIZE_T j = 0; j < sub; j++)
                                    if (mincore(a + j * 4096, 4096, &vec[off + j])) vec[off + j] = 0;
                            } else {
                                memset(&vec[off], 0, sub);
                            }
                        }
                        off += sub;
                    }
                }
            }
        }
        const bool resident = (vec[(at - vlo) / 4096] & 1) && !tt_vm_page_ws_evicted(page);
        const bool shared = mbi.type != 0x20000 /* MEM_PRIVATE */ && !tt_vm_page_is_private(page);
        if (resident && !(mbi.prot & 0x101) /* no access, guard */)
            e[i].attrs = 1u | ((ULONG_PTR)(mbi.prot & 0x7FFu) << 4) | (shared ? ((ULONG_PTR)1u << 1) | ((ULONG_PTR)1u << 15) : 0);
        else e[i].attrs = shared ? ((ULONG_PTR)1u << 15) : 0;
    }
    tt_set_last_error(keep_err);
    return TRUE;
}
/* Resolve ntdll!NtCreateThreadEx through the loaded in-image ntdll export table (cached once loaded,
 * since builtin ntdll is never unloaded) so hooks placed on NtCreateThreadEx observe CreateThread /
 * CreateRemoteThreadEx calls, matching Windows's call layering. Slow path is noinline ms_abi to avoid
 * XMM6-15 spills on CreateThread's hot path. */
static __attribute__((noinline)) WINAPI void *resolve_nt_create_thread_ex(void **slot)
{
    tt_module *nt = tt::with_module_by_name("ntdll", [](tt_module *m) { return m && m->builtin ? m : nullptr; });
    if (nt) {
        if (void *p = tt_get_proc_address(nt, "NtCreateThreadEx", 0)) {
            __atomic_store_n(slot, p, __ATOMIC_RELEASE);
            return p;
        }
    }
    return TT_BUILTIN_CACHED("ntdll", "NtCreateThreadEx");
}
/* Current or another same-architecture Titania process (via NtCreateThreadEx -> hbroker). */
static WINAPI HANDLE tt_CreateRemoteThreadEx(HANDLE p, void *sa, SIZE_T stack, void *start, void *param, DWORD flags, void *attrs, DWORD *tid)
{
    bool has_gaff = false;
    GROUP_AFFINITY_ gaff = {};
    if (attrs) {
        const attr_list *al = (const attr_list *)attrs;
        DWORD cnt = 0;
        if (!tt_mem_readable(al, offsetof(attr_list, a)) || !tt_peek_copy(&cnt, &al->count, sizeof cnt)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return NULL;
        }
        size_t abytes = 0;
        if (cnt && (!tt::checked_mul((size_t)cnt, sizeof(proc_thread_attr_), &abytes) || !tt_mem_readable(al->a, abytes))) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return NULL;
        }
        for (DWORD i = 0; i < cnt; i++) {
            proc_thread_attr_ ent = {};
            if (!tt_peek_copy(&ent, &al->a[i], sizeof ent)) {
                tt_set_last_error(ERROR_INVALID_PARAMETER);
                return NULL;
            }
            if (ent.attr == 0x00030003u /* PROC_THREAD_ATTRIBUTE_GROUP_AFFINITY */) {
                if (ent.size != sizeof(GROUP_AFFINITY_) || !ent.value ||
                    !tt_mem_readable(ent.value, sizeof(GROUP_AFFINITY_)) ||
                    !tt_peek_copy(&gaff, ent.value, sizeof gaff)) {
                    tt_set_last_error(ERROR_INVALID_PARAMETER);
                    return NULL;
                }
                int ncpu = tt_ncpus();
                ULONG_PTR smask = ncpu >= (int)(8 * sizeof(ULONG_PTR)) ? ~(ULONG_PTR)0 : (((ULONG_PTR)1 << ncpu) - 1);
                if (gaff.Group || gaff.Reserved[0] || gaff.Reserved[1] || gaff.Reserved[2] || (gaff.Mask & ~smask)) {
                    tt_set_last_error(ERROR_INVALID_PARAMETER);
                    return NULL;
                }
                has_gaff = true;
            }
        }
    }
    struct sec_attr_ { DWORD len; void *sd; BOOL inherit; };
    struct oa_ { ULONG len; HANDLE root; void *name; ULONG attrs; void *sd, *sqos; };
    struct cid_ { HANDLE proc, thr; };
    struct ps_attr_ { ULONG_PTR attr; SIZE_T size; void *val; SIZE_T *ret; };
    struct ps_list_ { SIZE_T total; ps_attr_ a[1]; };
    typedef NTSTATUS (WINAPI *nt_cte_t)(HANDLE *, DWORD, const oa_ *, HANDLE, void *, void *, ULONG, SIZE_T, SIZE_T, SIZE_T, ps_list_ *);
    static void *nt_cte_slot_;
    void *fn = __atomic_load_n(&nt_cte_slot_, __ATOMIC_ACQUIRE);
    if (__builtin_expect(!fn, 0)) fn = resolve_nt_create_thread_ex(&nt_cte_slot_);
    sec_attr_ sa_copy = {};
    bool has_sa = false;
    if (sa) {
        if (!tt_peek_copy(&sa_copy, sa, sizeof sa_copy)) {
            tt_set_last_error(ERROR_NOACCESS);
            return NULL;
        }
        has_sa = (sa_copy.inherit || sa_copy.sd);
    }
    if (tid) {
        NTSTATUS pst = 0;
        if (!tt_probe_write_range(tid, sizeof(*tid), &pst)) {
            tt_set_last_nt_error(pst);
            return NULL;
        }
    }
    struct scratch_ { HANDLE h; oa_ oa; cid_ cid; ps_list_ al; };
    scratch_ stack_sc = {};
    scratch_ *sc = &stack_sc;
    struct ScGuard {
        scratch_ *p = nullptr;
        ~ScGuard() { if (p) tt_heap_free(p); }
    } sc_guard;
    uintptr_t umax = tt_probe_user_max();
    if ((uintptr_t)sc > umax || umax - (uintptr_t)sc < sizeof(*sc) - 1u) {
        sc = (scratch_ *)tt_heap_alloc(sizeof(*sc), true);
        if (!sc) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
        sc_guard.p = sc;
    }
    const oa_ *oap = NULL;
    if (has_sa) {
        sc->oa.len = sizeof sc->oa;
        sc->oa.attrs = sa_copy.inherit ? 2 /* OBJ_INHERIT */ : 0;
        sc->oa.sd = sa_copy.sd;
        oap = &sc->oa;
    }
    ps_list_ *alp = NULL;
    if (tid) {
        sc->al.total = sizeof sc->al;
        sc->al.a[0].attr = 0x10003 /* PS_ATTRIBUTE_CLIENT_ID */;
        sc->al.a[0].size = sizeof sc->cid;
        sc->al.a[0].val = &sc->cid;
        sc->al.a[0].ret = NULL;
        alp = &sc->al;
    }
    bool need_resume = has_gaff && gaff.Mask && !(flags & 4u /* CREATE_SUSPENDED */);
    ULONG nt_flags = ((flags & 4u /* CREATE_SUSPENDED */) || need_resume) ? 1u : 0u;
    SIZE_T commit = (flags & 0x10000u /* STACK_SIZE_PARAM_IS_A_RESERVATION */) ? 0 : stack;
    SIZE_T reserve = (flags & 0x10000u) ? stack : 0;
    NTSTATUS st = ((nt_cte_t)fn)(&sc->h, 0x1FFFFFu /* THREAD_ALL_ACCESS */, oap, p, start, param, nt_flags, 0, commit, reserve, alp);
    HANDLE h = sc->h;
    HANDLE thr_id = sc->cid.thr;
    if (sc_guard.p) { tt_heap_free(sc_guard.p); sc_guard.p = nullptr; }
    if (__builtin_expect(st < 0, 0)) {
        tt_set_last_nt_error(st);
        return NULL;
    }
    if (tid) {
        tt::Ref h_hold = tt::handle(h, 0);
        DWORD tid_val = (DWORD)(ULONG_PTR)thr_id;
        if (!tt_poke_copy(tid, &tid_val, sizeof tid_val)) {
            if (h_hold) tt_handle_close_if(h, h_hold.get());
            tt_set_last_error(ERROR_NOACCESS);
            return NULL;
        }
    }
    if (has_gaff && gaff.Mask) {
        typedef BOOL (WINAPI *stga_t)(HANDLE, const GROUP_AFFINITY_ *, GROUP_AFFINITY_ *);
        typedef DWORD (WINAPI *res_t)(HANDLE);
        auto stga = (stga_t)TT_BUILTIN_CACHED("kernel32", "SetThreadGroupAffinity");
        if (stga) stga(h, &gaff, NULL);
        if (need_resume) {
            auto res = (res_t)TT_BUILTIN_CACHED("kernel32", "ResumeThread");
            if (res) res(h);
        }
    }
    return h;
}
static WINAPI HANDLE tt_CreateRemoteThread(HANDLE p, void *sa, SIZE_T stack, void *start, void *param, DWORD flags, DWORD *tid)
{ return tt_CreateRemoteThreadEx(p, sa, stack, start, param, flags, NULL, tid); }
/* Wow64Get/SetThreadContext: a 32-bit thread's WOW64_CONTEXT (the x86 CONTEXT). A 64-bit process has no 32-bit threads
 * of its own; a 32-bit Titania process's threads (a debugger's thread handles, OpenThread) are answered by that process.
 * In a 32-bit process they are GetThreadContext/SetThreadContext. */
static BOOL wow64_context(HANDLE h, void *c, bool set)
{
#ifdef __x86_64__
    DWORD rights = 0;
    tt::Ref o = tt_ref_rights(h, TT_OBJ_THREAD, &rights);
    if (!o) return set_error_ret(ERROR_INVALID_HANDLE, FALSE);
    if (!tt_thread_obj_remote(o.get())) return set_error_ret(ERROR_INVALID_PARAMETER, FALSE);   /* ours: no WOW64 threads (before the context: Windows) */
    if (!c) return set_error_ret(ERROR_NOACCESS, FALSE);
    NTSTATUS pst = 0;
    if (!(set ? tt_probe_read_aligned(c, 0x2CC /* sizeof(WOW64_CONTEXT) */, 4, &pst)
              : tt_probe_write_aligned(c, 0x2CC /* sizeof(WOW64_CONTEXT) */, 4, &pst)))
        return set_error_ret(ERROR_NOACCESS, FALSE);
    if (!tt_rights_any(rights, set ? 0x10 : 0x8 /* THREAD_SET/GET_CONTEXT */)) return set_error_ret(ERROR_ACCESS_DENIED, FALSE);
    uint8_t local_w32[0x2CC];
    memcpy(local_w32, c, sizeof local_w32);
    if (!tt_rthread_context_machine(o.get(), local_w32, sizeof local_w32, 0x14Cu, set)) return FALSE;
    if (set) {
        extern void tt_ntdll_sync_remote_wow64_cpu_area(tt_object *ro, void *teb32);
        tt_ntdll_sync_remote_wow64_cpu_area(o.get(), nullptr);
    } else {
        DWORD wf_out = 0;
        memcpy(&wf_out, local_w32, 4);
        if ((wf_out & 0x00010008u) == 0x00010008u) {   /* WOW64_CONTEXT_FLOATING_POINT: 16-bit FPU control word zero-extended */
            DWORD cw = 0;
            memcpy(&cw, local_w32 + 0x1C, 4);
            cw &= 0xFFFFu;
            memcpy(local_w32 + 0x1C, &cw, 4);
        }
        memcpy(c, local_w32, sizeof local_w32);
    }
    return TRUE;
#else
    if (!c) return set_error_ret(ERROR_NOACCESS, FALSE);
    NTSTATUS pst = 0;
    if (!(set ? tt_probe_read_aligned(c, sizeof(CONTEXT), 4, &pst)
              : tt_probe_write_aligned(c, sizeof(CONTEXT), 4, &pst)))
        return set_error_ret(ERROR_NOACCESS, FALSE);
    return tt_thread_context(h, (CONTEXT *)c, set);
#endif
}
static WINAPI BOOL tt_Wow64GetThreadContext(HANDLE t, void *c) { return wow64_context(t, c, false); }
static WINAPI BOOL tt_Wow64SetThreadContext(HANDLE t, const void *c) { return wow64_context(t, (void *)c, true); }

TT_NT_BRIDGE(GetProcessInformation)
TT_NT_BRIDGE(SetProcessInformation)
TT_NT_BRIDGE(GetProcessMitigationPolicy)
TT_NT_BRIDGE(SetProcessMitigationPolicy)
TT_NT_BRIDGE(GetProcessHandleCount)
TT_EXPORTS("kernel32", kernel32_info,
    TT_XNT(GetProcessInformation), TT_XNT(SetProcessInformation),
    TT_XNT(GetProcessMitigationPolicy), TT_XNT(SetProcessMitigationPolicy), TT_XNT(GetProcessHandleCount),
    TT_X(SetProcessShutdownParameters), TT_X(GetProcessShutdownParameters), TT_X(PrefetchVirtualMemory),
    TT_X(K32GetMappedFileNameW), TT_X(K32GetMappedFileNameA), TT_X(K32QueryWorkingSetEx), TT_X(CreateRemoteThread),
    TT_X(CreateRemoteThreadEx), TT_X(Wow64GetThreadContext), TT_X(Wow64SetThreadContext))
TT_EXPORTS("psapi", psapi_more, { "GetMappedFileNameW", (void *)tt_K32GetMappedFileNameW }, { "GetMappedFileNameA", (void *)tt_K32GetMappedFileNameA },
    { "QueryWorkingSetEx", (void *)tt_K32QueryWorkingSetEx })

/* ------------------------------------------------------------------ ordinal string search */

/* FIND_STARTSWITH 0x100000, FIND_ENDSWITH 0x200000, FIND_FROMSTART 0x400000, FIND_FROMEND 0x800000 */
static WINAPI int tt_FindStringOrdinal(DWORD flags, const WCHAR *src, int ns, const WCHAR *val, int nv, BOOL ci)
{
    if (!src || !val || ns < -1 || nv < -1)
        return set_error_ret(ERROR_INVALID_PARAMETER, -1);
    if (ns < 0) {
        size_t n = 0;
        if (!tt_safe_cwcsnlen(src, (size_t)INT_MAX, &n)) return set_error_ret(ERROR_INVALID_PARAMETER, -1);
        ns = (int)n;
    } else if (ns > 0 && !tt_mem_readable(src, (size_t)ns * sizeof(WCHAR))) {
        return set_error_ret(ERROR_INVALID_PARAMETER, -1);
    }
    if (nv < 0) {
        size_t n = 0;
        if (!tt_safe_cwcsnlen(val, (size_t)INT_MAX, &n)) return set_error_ret(ERROR_INVALID_PARAMETER, -1);
        nv = (int)n;
    } else if (nv > 0 && !tt_mem_readable(val, (size_t)nv * sizeof(WCHAR))) {
        return set_error_ret(ERROR_INVALID_PARAMETER, -1);
    }
    DWORD mode = flags & 0xF00000;
    if (flags & ~0xF00000u || (mode & (mode - 1))) return set_error_ret(ERROR_INVALID_FLAGS, -1);
    if (!mode) mode = 0x400000;
    tt_set_last_error(0);
    if (nv > ns) return -1;
    auto at = [&](int i) { for (int k = 0; k < nv; k++) { WCHAR a = src[i + k], b = val[k]; if (a != b && (!ci || tt_upcase16(a) != tt_upcase16(b))) return false; } return true; };
    switch (mode) {
    case 0x100000: return at(0) ? 0 : -1;
    case 0x200000: return at(ns - nv) ? ns - nv : -1;
    case 0x800000: for (int i = ns - nv; i >= 0; i--) if (at(i)) return i; return -1;
    default: for (int i = 0; i + nv <= ns; i++) if (at(i)) return i; return -1;
    }
}
TT_EXPORTS("kernel32", kernel32_findstr, TT_X(FindStringOrdinal))

/* ------------------------------------------------------------------ app model policies (a desktop app) */

static WINAPI LONG app_policy_ok(HANDLE tok, int *p, int val)
{
    if (!p || !tok) return 87; /* ERROR_INVALID_PARAMETER (Win11: NULL token fails without touching *p) */
    if (!tt_mem_writable(p, sizeof(*p))) return 998; /* ERROR_NOACCESS */
    if (tok == (HANDLE)(LONG_PTR)-5) {
        extern bool tt_token_pseudo_ref(HANDLE h, void **tok_out, DWORD *err);
        extern void tt_token_release(void *t);
        void *tk = nullptr;
        DWORD err = 0;
        if (!tt_token_pseudo_ref(tok, &tk, &err)) {
            int z = 0;
            (void)tt_probe_poke_copy(p, &z, sizeof z);
            return err ? (LONG)err : 1008L; /* ERROR_NO_TOKEN */
        }
        tt_token_release(tk);
    } else if (tok != (HANDLE)(LONG_PTR)-4 && tok != (HANDLE)(LONG_PTR)-6) {
        DWORD granted = 0;
        tt::Ref o = tt_ref_rights(tok, TT_OBJ_CUSTOM, &granted);
        if (!o || o->u.custom.kind != 'K') {
            int z = 0;
            (void)tt_probe_poke_copy(p, &z, sizeof z);
            return (LONG)0xD0000008u; /* HRESULT_FROM_NT(STATUS_INVALID_HANDLE) */
        }
        if (!tt_rights_all(granted, 0x0008u /* TOKEN_QUERY */)) {
            int z = 0;
            (void)tt_probe_poke_copy(p, &z, sizeof z);
            return ERROR_ACCESS_DENIED;
        }
    }
    if (!tt_probe_poke_copy(p, &val, sizeof val)) return 998;
    return 0;
}
static WINAPI LONG tt_AppPolicyGetProcessTerminationMethod(HANDLE tok, int *p) { return app_policy_ok(tok, p, 0); }
static WINAPI LONG tt_AppPolicyGetThreadInitializationType(HANDLE tok, int *p) { return app_policy_ok(tok, p, 0); }
static WINAPI LONG tt_AppPolicyGetShowDeveloperDiagnostic(HANDLE tok, int *p) { return app_policy_ok(tok, p, 1); }
static WINAPI LONG tt_AppPolicyGetWindowingModel(HANDLE tok, int *p) { return app_policy_ok(tok, p, 2); }
/* the CLR flavour a process may load: a desktop (unpackaged) app gets the classic .NET Framework; kernelbase only
 * (seen missing in a real game, topic 231) */
static WINAPI LONG tt_AppPolicyGetClrCompat(HANDLE tok, int *p) { return app_policy_ok(tok, p, 1); }
/* a desktop app may load any Media Foundation codec, open files with full access, and manages its own lifetime */
static WINAPI LONG tt_AppPolicyGetMediaFoundationCodecLoading(HANDLE tok, int *p) { return app_policy_ok(tok, p, 0); }
static WINAPI LONG tt_AppPolicyGetCreateFileAccess(HANDLE tok, int *p) { return app_policy_ok(tok, p, 0); }
static WINAPI LONG tt_AppPolicyGetLifecycleManagement(HANDLE tok, int *p) { return app_policy_ok(tok, p, 0); }

extern void tt_winrt_classes_ext_drain_retired(void);
/* WinRT initialisation is COM initialisation (no Windows Runtime classes are provided) */
static WINAPI LONG tt_RoInitialize(int type)
{
    tt_winrt_classes_ext_drain_retired();
    typedef LONG (WINAPI *coinit_t)(void *, DWORD);
    if (type != 0 && type != 1) return (LONG)0x80070057;   /* E_INVALIDARG: only RO_INIT_SINGLETHREADED / MULTITHREADED */
    static void *ci_slot_; coinit_t const ci = (coinit_t)tt_cached_builtin(&ci_slot_, "ole32", "CoInitializeEx");
    return ci ? ci(NULL, (type == 1 ? 0 /* COINIT_MULTITHREADED */ : 2 /* COINIT_APARTMENTTHREADED */) | 4 /* COINIT_DISABLE_OLE1DDE */) : 0;
}
static WINAPI void tt_RoUninitialize(void)
{
    tt_winrt_classes_ext_drain_retired();
    typedef void (WINAPI *couninit_t)(void);
    static void *cu_slot_; couninit_t const cu = (couninit_t)tt_cached_builtin(&cu_slot_, "ole32", "CoUninitialize");
    if (cu) cu();
}

/* dsrole: a standalone workstation in the workgroup "WORKGROUP"; buffers come from the process
 * heap and go back through DsRoleFreeMemory (netapi32 exports live in src/netapi32.cpp) */
/* DsRolePrimaryDomainInfoBasic (1): { MachineRole, Flags, DomainNameFlat, DomainNameDns, DomainForestName, DomainGuid } */
static WINAPI DWORD tt_DsRoleGetPrimaryDomainInformation(const WCHAR *server, int level, BYTE **buf)
{
    (void)server;
    if (!buf) return ERROR_INVALID_PARAMETER;
    if (!tt_mem_writable(buf, sizeof(*buf)) || !tt_poke(buf, (BYTE *)NULL)) return ERROR_NOACCESS;
    if (level == 2 || level == 3) {   /* DsRoleUpgradeStatus { OperationState, PreviousServerState } / DsRoleOperationState { OperationState }: idle, no upgrade */
        BYTE *b = (BYTE *)tt_heap_alloc(8, true);
        if (!b) return ERROR_NOT_ENOUGH_MEMORY;
        if (!tt_poke(buf, b)) { tt_heap_free(b); return ERROR_NOACCESS; }
        return 0;
    }
    if (level != 1) return ERROR_INVALID_PARAMETER;
    static const char16_t wg[] = u"WORKGROUP";
    BYTE *b = (BYTE *)tt_heap_alloc(48 + sizeof wg, true);
    if (!b) return ERROR_NOT_ENOUGH_MEMORY;
    *(DWORD *)b = 0;   /* DsRole_RoleStandaloneWorkstation */
    *(WCHAR **)(b + 8) = (WCHAR *)(b + 48);
    memcpy(b + 48, wg, sizeof wg);
    if (!tt_poke(buf, b)) { tt_heap_free(b); return ERROR_NOACCESS; }
    return 0;
}
static WINAPI void tt_DsRoleFreeMemory(void *p) { if (p) tt_heap_free(p); }

/* ------------------------------------------------------------------ userenv */

static WINAPI BOOL tt_GetProfileType(DWORD *flags)
{
    if (!flags) return set_error_ret(ERROR_INVALID_PARAMETER, FALSE);
    if (!tt_poke(flags, (DWORD)0)) return set_error_ret(ERROR_NOACCESS, FALSE);
    tt_set_last_error(0); /* a local profile */
    return TRUE;
}
/* the token a userenv call names: NULL is the caller's own user, anything else must be a token
 * (GetTokenInformation's error otherwise: a bogus handle is ERROR_INVALID_HANDLE, as on Windows) */
static bool userenv_token_ok(HANDLE token)
{
    if (!token) return true;
    typedef BOOL (WINAPI *gti_t)(HANDLE, int, void *, DWORD, DWORD *);
    static void *gti_slot_; gti_t const gti = (gti_t)tt_cached_builtin(&gti_slot_, "advapi32", "GetTokenInformation");
    DWORD type = 0, n = 0;
    if (gti && gti(token, 8 /* TokenType */, &type, sizeof type, &n)) return true;
    if (tt_get_last_error() == ERROR_INVALID_HANDLE)
        tt_set_last_nt_error((NTSTATUS)0xC0000008u /* STATUS_INVALID_HANDLE */);
    return false;
}
/* the current environment as a block (CREATE_UNICODE_ENVIRONMENT), freed by DestroyEnvironmentBlock; the system's own variables
 * are there too when the caller was started without them (Windows makes the block from the registry) */
std::vector<std::pair<const char *, std::string>> tt_system_environment(void);   /* process_env.cpp */
static WINAPI BOOL tt_CreateEnvironmentBlock(void **env, HANDLE token, BOOL inherit)
{
    if (!env || !tt_mem_writable(env, sizeof(*env))) return set_error_ret(ERROR_INVALID_PARAMETER, FALSE);
    if (!tt_poke_zero(env, sizeof(*env))) return set_error_ret(ERROR_NOACCESS, FALSE);
    if (!userenv_token_ok(token)) return FALSE;
    typedef WCHAR *(WINAPI *ges_t)(void);
    typedef BOOL (WINAPI *fes_t)(WCHAR *);
    static void *ges_slot_; ges_t const ges = (ges_t)tt_cached_builtin(&ges_slot_, "kernel32", "GetEnvironmentStringsW");
    static void *fes_slot_; fes_t const fes = (fes_t)tt_cached_builtin(&fes_slot_, "kernel32", "FreeEnvironmentStringsW");
    if (!ges || !fes) return set_error_ret(ERROR_NOT_ENOUGH_MEMORY, FALSE);

    auto upper_u16 = [](const std::u16string &s) {
        std::u16string r = s;
        for (char16_t &c : r) if (c >= u'a' && c <= u'z') c = (char16_t)(c - 32);
        return r;
    };
    static const char16_t *const kDefaultVars[] = {
        u"ALLUSERSPROFILE", u"APPDATA", u"CommonProgramFiles", u"CommonProgramFiles(x86)",
        u"CommonProgramW6432", u"COMPUTERNAME", u"ComSpec", u"HOMEDRIVE", u"HOMEPATH",
        u"LOCALAPPDATA", u"NUMBER_OF_PROCESSORS", u"OS", u"Path", u"PATHEXT",
        u"PROCESSOR_ARCHITECTURE", u"PROCESSOR_IDENTIFIER", u"PROCESSOR_LEVEL",
        u"PROCESSOR_REVISION", u"ProgramData", u"ProgramFiles", u"ProgramFiles(x86)",
        u"ProgramW6432", u"PUBLIC", u"SystemDrive", u"SystemRoot", u"TEMP", u"TMP",
        u"USERDOMAIN", u"USERNAME", u"USERPROFILE", u"windir",
    };
    std::map<std::u16string, std::pair<std::u16string, std::u16string>> vars;
    WCHAR *s = ges();
    if (s) {
        for (WCHAR *p = s; *p; p += tt_wcslen(p) + 1) {
            size_t len = tt_wcslen(p);
            const WCHAR *eq = nullptr;
            for (size_t i = 1; i < len; i++) if (p[i] == '=') { eq = p + i; break; }
            if (!eq) continue;
            std::u16string k((const char16_t *)p, (size_t)(eq - p));
            std::u16string uk = upper_u16(k);
            if (!inherit) {
                bool keep = false;
                for (const char16_t *d : kDefaultVars) {
                    if (uk == upper_u16(d)) { keep = true; break; }
                }
                if (!keep) continue;
            }
            vars[uk] = { k, std::u16string((const char16_t *)(eq + 1), len - (size_t)(eq - p) - 1) };
        }
        fes(s);
    }
    for (const auto &v : tt_system_environment()) {
        std::u16string k(v.first, v.first + strlen(v.first)), uk = upper_u16(k);
        if (inherit || uk != u"PROCESSOR_ARCHITEW6432") vars.try_emplace(uk, k, std::u16string(v.second.begin(), v.second.end()));
    }
    /* Windows CreateEnvironmentBlock always derives ProgramData from ALLUSERSPROFILE rather than
     * inheriting a caller-overridden ProgramData value (userenv.c:172,203). */
    auto it_au = vars.find(u"ALLUSERSPROFILE");
    std::u16string all_users = (it_au != vars.end() && !it_au->second.second.empty())
                                   ? it_au->second.second : std::u16string(u"C:\\ProgramData");
    vars[u"PROGRAMDATA"] = { u"ProgramData", all_users };
    /* SystemRoot is the system's too, not an overwritten one of the caller (Win11 26100; Wine's userenv.c 167) */
    typedef UINT (WINAPI *gswd_t)(WCHAR *, UINT);
    static void *gswd_slot_; gswd_t const gswd = (gswd_t)tt_cached_builtin(&gswd_slot_, "kernel32", "GetSystemWindowsDirectoryW");
    WCHAR windir[MAX_PATH];
    UINT wn = gswd ? gswd(windir, MAX_PATH) : 0;
    if (wn && wn < MAX_PATH) vars[u"SYSTEMROOT"] = { u"SystemRoot", std::u16string((const char16_t *)windir, wn) };
    std::u16string svc_prof;
    if (tt_service_profile_root_u16(token, &svc_prof)) {
        vars[u"USERPROFILE"]  = { u"USERPROFILE",  svc_prof };
        vars[u"APPDATA"]      = { u"APPDATA",      svc_prof + u"\\AppData\\Roaming" };
        vars[u"LOCALAPPDATA"] = { u"LOCALAPPDATA", svc_prof + u"\\AppData\\Local" };
    } else if (token && tt_session0) {
        extern const char *tt_user_name(void);
        if (WCHAR *uw = tt_u2w(tt_user_name(), -1)) {
            std::u16string uprof = std::u16string(u"C:\\users\\") + (const char16_t *)uw;
            free(uw);
            vars[u"USERPROFILE"]  = { u"USERPROFILE",  uprof };
            vars[u"APPDATA"]      = { u"APPDATA",      uprof + u"\\AppData\\Roaming" };
            vars[u"LOCALAPPDATA"] = { u"LOCALAPPDATA", uprof + u"\\AppData\\Local" };
        }
    }

    size_t total_chars = 1;
    for (const auto &kv : vars) {
        size_t add = 0;
        if (!tt::checked_add(kv.second.first.size(), kv.second.second.size(), &add) ||
            !tt::checked_add(add, (size_t)2, &add) ||
            !tt::checked_add(total_chars, add, &total_chars))
            return set_error_ret(ERROR_NOT_ENOUGH_MEMORY, FALSE);
    }
    size_t total_bytes = 0;
    if (!tt::checked_mul(total_chars, sizeof(WCHAR), &total_bytes))
        return set_error_ret(ERROR_NOT_ENOUGH_MEMORY, FALSE);
    WCHAR *b = (WCHAR *)tt_heap_alloc(total_bytes, false);
    if (!b) return set_error_ret(ERROR_NOT_ENOUGH_MEMORY, FALSE);
    WCHAR *dst = b;
    for (const auto &kv : vars) {
        const auto &k = kv.second.first;
        const auto &v = kv.second.second;
        memcpy(dst, k.data(), k.size() * sizeof(WCHAR)); dst += k.size();
        *dst++ = '=';
        memcpy(dst, v.data(), v.size() * sizeof(WCHAR)); dst += v.size();
        *dst++ = 0;
    }
    *dst = 0;
    if (!tt_poke_copy(env, &b, sizeof b)) {
        tt_heap_free(b);
        return set_error_ret(ERROR_NOACCESS, FALSE);
    }
    /* Win11 leaves ERROR_ENVVAR_NOT_FOUND from its internal variable lookups on success */
    return set_error_ret(203 /* ERROR_ENVVAR_NOT_FOUND */, TRUE);
}
static WINAPI BOOL tt_DestroyEnvironmentBlock(void *env)
{
    if (!env) return set_error_ret(ERROR_INVALID_PARAMETER, FALSE);
    tt_heap_free(env);
    return TRUE;
}
/* ExpandEnvironmentStringsForUser: %VAR% expanded against CreateEnvironmentBlock(token, FALSE)
 * (user/system block only — process-local vars stay literal and LastError stays ERROR_ENVVAR_NOT_FOUND). */
static int snapshot_guest_str(const void *src, size_t unit, tt::TryBuf &out)   /* 0=ok, 1=fault, 2=oom */
{
    constexpr size_t CHUNK_UNITS = 32768u;   /* <= 64 KiB heap chunk, zero artificial length cap */
    void *tmp = malloc(CHUNK_UNITS * unit);
    if (!tmp) return 2;
    size_t off = 0;
    int rc = 0;
    for (;;) {
        size_t n = 0;
        if (!tt_safe_strnlen((const char *)src + off * unit, unit, CHUNK_UNITS, &n)) { rc = 1; break; }
        bool ended = n < CHUNK_UNITS;
        if (n) {
            if (!tt_peek_copy(tmp, (const char *)src + off * unit, n * unit)) { rc = 1; break; }
            if (unit == 1) {
                if (const void *z = memchr(tmp, 0, n)) { n = (size_t)((const char *)z - (const char *)tmp); ended = true; }
            } else {
                const WCHAR *w = (const WCHAR *)tmp;
                for (size_t i = 0; i < n; i++) if (!w[i]) { n = i; ended = true; break; }
            }
            if (n && !out.append(tmp, n * unit)) { rc = 2; break; }
        }
        if (ended) break;
        off += n;
    }
    free(tmp);
    return rc;
}
static WINAPI BOOL tt_ExpandEnvironmentStringsForUserW(HANDLE token, const WCHAR *src, WCHAR *dst, DWORD size)
{
    if (!src || !dst) return set_error_ret(ERROR_INVALID_PARAMETER, FALSE);
    void *env = nullptr;
    if (!tt_CreateEnvironmentBlock(&env, token, FALSE)) return FALSE;
    tt::TryBuf in_buf, out_buf;
    int rc = snapshot_guest_str(src, sizeof(WCHAR), in_buf);
    if (rc) {
        tt_DestroyEnvironmentBlock(env);
        return set_error_ret(rc == 1 ? ERROR_NOACCESS : ERROR_NOT_ENOUGH_MEMORY, FALSE);
    }
    bool ok = tt_expand_env_block_w((const WCHAR *)env, (const WCHAR *)in_buf.data(), in_buf.size() / sizeof(WCHAR), out_buf);
    tt_DestroyEnvironmentBlock(env);
    if (!ok) return set_error_ret(ERROR_NOT_ENOUGH_MEMORY, FALSE);
    if (out_buf.size() / sizeof(WCHAR) > (size_t)size) return set_error_ret(ERROR_INSUFFICIENT_BUFFER, FALSE);
    if (!tt_poke_copy(dst, out_buf.data(), out_buf.size())) return set_error_ret(ERROR_NOACCESS, FALSE);
    return TRUE;
}
static WINAPI BOOL tt_ExpandEnvironmentStringsForUserA(HANDLE token, const char *src, char *dst, DWORD size)
{
    if (!src || !dst) return set_error_ret(ERROR_INVALID_PARAMETER, FALSE);
    void *env = nullptr;
    if (!tt_CreateEnvironmentBlock(&env, token, FALSE)) return FALSE;
    tt::TryBuf in_buf, out_buf;
    int rc = snapshot_guest_str(src, 1, in_buf);
    if (rc) {
        tt_DestroyEnvironmentBlock(env);
        return set_error_ret(rc == 1 ? ERROR_NOACCESS : ERROR_NOT_ENOUGH_MEMORY, FALSE);
    }
    static const char nul = 0;
    if (in_buf.size() > (size_t)INT_MAX || !in_buf.append(&nul, 1)) {
        tt_DestroyEnvironmentBlock(env);
        return set_error_ret(ERROR_NOT_ENOUGH_MEMORY, FALSE);
    }
    WCHAR *wsrc = tt_acp2w(in_buf.data(), (int)(in_buf.size() - 1));
    if (!wsrc) {
        tt_DestroyEnvironmentBlock(env);
        return set_error_ret(ERROR_NOT_ENOUGH_MEMORY, FALSE);
    }
    bool ok = tt_expand_env_block_w((const WCHAR *)env, wsrc, tt_wcslen(wsrc), out_buf);
    free(wsrc);
    tt_DestroyEnvironmentBlock(env);
    if (!ok) return set_error_ret(ERROR_NOT_ENOUGH_MEMORY, FALSE);
    size_t wchars = out_buf.size() / sizeof(WCHAR) - 1;
    if (wchars > (size_t)INT_MAX) return set_error_ret(ERROR_NOT_ENOUGH_MEMORY, FALSE);
    char *aout = tt_w2acp((const WCHAR *)out_buf.data(), (int)wchars);
    if (!aout) return set_error_ret(ERROR_NOT_ENOUGH_MEMORY, FALSE);
    size_t alen = strlen(aout);
    if (alen + 1 > (size_t)size) { free(aout); return set_error_ret(ERROR_INSUFFICIENT_BUFFER, FALSE); }
    bool copied = tt_poke_copy(dst, aout, alen + 1);
    free(aout);
    return copied ? TRUE : set_error_ret(ERROR_NOACCESS, FALSE);
}
/* userenv's policy functions are kernelbase's *Internal ones (kernelbase_state_ext.cpp), as on Windows: one critical
 * policy section per side (machine/user) that really excludes, one GPO list allocator, one force-sync state */
static WINAPI HANDLE tt_EnterCriticalPolicySection(BOOL machine)
{
    auto fn = TT_BUILTIN_FN("kernelbase", EnterCriticalPolicySectionInternal, HANDLE, BOOL);
    return fn ? fn(machine) : nullptr;
}
static WINAPI BOOL tt_LeaveCriticalPolicySection(HANDLE h)
{
    if (!h) return set_error_ret(ERROR_INVALID_PARAMETER, FALSE);
    auto fn = TT_BUILTIN_FN("kernelbase", LeaveCriticalPolicySectionInternal, BOOL, HANDLE);
    return fn ? fn(h) : FALSE;
}
static bool userenv_get_env_u16(const WCHAR *var, std::u16string *out)
{
    typedef DWORD (WINAPI *gev_t)(const WCHAR *, WCHAR *, DWORD);
    static void *gev_slot_; gev_t const gev = (gev_t)tt_cached_builtin(&gev_slot_, "kernel32", "GetEnvironmentVariableW");
    if (!gev) return false;
    WCHAR tmp[MAX_PATH];
    DWORD cap = MAX_PATH;
    DWORD n = gev(var, tmp, cap);
    if (!n) return false;
    if (n < cap) {
        if (!tt::try_str_reserve(*out, n)) return false;
        out->assign((const char16_t *)tmp, n);
        return true;
    }
    std::vector<WCHAR> dyn;
    while (n >= cap) {
        cap = n;
        if (!tt::try_vec_grow(dyn, cap)) return false;
        dyn.resize(cap);
        n = gev(var, dyn.data(), cap);
        if (!n) return false;
    }
    if (!tt::try_str_reserve(*out, n)) return false;
    out->assign((const char16_t *)dyn.data(), n);
    return true;
}
static BOOL userenv_get_user_profile_dir_w(WCHAR *buf, DWORD *size, HANDLE token = nullptr)
{
    DWORD req = 0;
    if (!size || !tt_peek_copy(&req, size, sizeof(req)) || !tt_mem_writable(size, sizeof(*size)))
        return set_error_ret(ERROR_INVALID_PARAMETER, FALSE);
    std::u16string prof;
    if (!tt_service_profile_root_u16(token, &prof)) {
        static const WCHAR up[] = { 'U','S','E','R','P','R','O','F','I','L','E',0 };
        if (!userenv_get_env_u16(up, &prof)) return set_error_ret(ERROR_FILE_NOT_FOUND, FALSE);
    }
    if (prof.size() >= (size_t)UINT32_MAX) return set_error_ret(ERROR_NOT_ENOUGH_MEMORY, FALSE);
    const WCHAR *src = (const WCHAR *)prof.c_str();
    DWORD need = (DWORD)prof.size() + 1u;
    if (!buf || req < need) {
        if (!tt_poke(size, need)) return set_error_ret(ERROR_NOACCESS, FALSE);
        return set_error_ret(ERROR_INSUFFICIENT_BUFFER, FALSE);
    }
    size_t bytes = 0;
    if (!tt::checked_mul((size_t)need, sizeof(WCHAR), &bytes) || !tt_poke_copy(buf, src, bytes))
        return set_error_ret(ERROR_INVALID_PARAMETER, FALSE);
    if (!tt_poke(size, need)) return set_error_ret(ERROR_NOACCESS, FALSE);
    tt_set_last_error(0);
    return TRUE;
}
static WINAPI BOOL tt_GetUserProfileDirectoryW(HANDLE token, WCHAR *buf, DWORD *size)
{
    if (!token) return set_error_ret(6 /* ERROR_INVALID_HANDLE */, FALSE);   /* (no NULL here: a token is required) */
    if (!userenv_token_ok(token)) return FALSE;
    return userenv_get_user_profile_dir_w(buf, size, token);
}
/* S-1-15-2-h1..h7: the first 28 bytes of SHA-256 over the lower-case name (Windows' derivation);
 * the caller frees the SID with FreeSid */
extern bool tt_sha256(const void *data, size_t n, uint8_t out[32]);
static WINAPI LONG tt_DeriveAppContainerSidFromAppContainerName(const WCHAR *name, void **sid)
{
    if (!name || !sid || !tt_mem_writable(sid, sizeof(*sid))) return (LONG)0x80070057;
    size_t n = 0;
    if (!tt_safe_cwcsnlen(name, 65, &n) || !n || n > 64) return (LONG)0x80070057;
    WCHAR lower[64];
    if (!tt_probe_peek_copy(lower, name, n * sizeof(WCHAR))) return (LONG)0x80070057;
    for (size_t i = 0; i < n; i++) if (lower[i] >= 0x41 && lower[i] <= 0x5A) lower[i] = (WCHAR)(lower[i] + 32);   /* app container names are ASCII */
    uint8_t h[32];
    if (!tt_sha256(lower, n * 2, h)) return (LONG)0x80004005;
    DWORD sub[8] = { 2 };
    memcpy(&sub[1], h, 28);
    typedef BOOL (WINAPI *aais_t)(const BYTE *, BYTE, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD, void **);
    typedef void *(WINAPI *fsid_t)(void *);
    static void *aais_slot_, *fsid_slot_;
    aais_t const aais = (aais_t)tt_cached_builtin(&aais_slot_, "advapi32", "AllocateAndInitializeSid");
    if (!aais) return (LONG)0x80004005;
    static const BYTE app_package_authority[6] = { 0, 0, 0, 0, 0, 15 };
    void *out_sid = nullptr;
    if (!aais(app_package_authority, 8, sub[0], sub[1], sub[2], sub[3], sub[4], sub[5], sub[6], sub[7], &out_sid))
        return (LONG)0x8007000E;
    if (!tt_probe_poke_copy(sid, &out_sid, sizeof(out_sid))) {
        fsid_t const fsid = (fsid_t)tt_cached_builtin(&fsid_slot_, "advapi32", "FreeSid");
        if (fsid) fsid(out_sid);
        return (LONG)0x80070057;
    }
    return 0;
}

static WINAPI bool userenv_copy_wdir(const WCHAR *src, WCHAR *dst, DWORD *size)
{
    uint32_t cap = 0;
    if (!size || !tt_mem_writable(size, sizeof(*size)) || !tt_peek_u32(size, &cap))
        return set_error_ret(ERROR_INVALID_PARAMETER, false);
    if (cap > 0x7FFF0000u) return set_error_ret(ERROR_INVALID_PARAMETER, false);
    DWORD need = (DWORD)tt_wcslen(src) + 1;
    if (!dst || cap < need) {
        if (!tt_poke(size, need)) return set_error_ret(ERROR_INVALID_PARAMETER, false);
        tt_set_last_nt_error((NTSTATUS)0);
        return set_error_ret(ERROR_INSUFFICIENT_BUFFER, false);
    }
    if (!tt_mem_writable(dst, need * sizeof(WCHAR))) return set_error_ret(ERROR_INVALID_PARAMETER, false);
    if (!tt_poke_copy(dst, src, need * sizeof(WCHAR)) || !tt_poke(size, need))
        return set_error_ret(ERROR_INVALID_PARAMETER, false);
    return true;
}

static WINAPI BOOL userenv_copy_adir(const WCHAR *src, char *dst, DWORD *size)
{
    uint32_t cap = 0;
    if (!size || !tt_mem_writable(size, sizeof(*size)) || !dst || !tt_peek_u32(size, &cap))
        return set_error_ret(ERROR_INVALID_PARAMETER, FALSE);
    if (cap > 0x7FFF0000u) return set_error_ret(ERROR_INVALID_PARAMETER, FALSE);
    int need = tt_utf16_to_acp(src, -1, nullptr, 0);
    if (need <= 0) return set_error_ret(ERROR_INVALID_DATA, FALSE);
    DWORD u_need = (DWORD)need;
    if (cap < u_need) {
        if (!tt_poke(size, u_need)) return set_error_ret(ERROR_INVALID_PARAMETER, FALSE);
        tt_set_last_nt_error((NTSTATUS)0);
        return set_error_ret(ERROR_INSUFFICIENT_BUFFER, FALSE);
    }
    if (!tt_mem_writable(dst, u_need)) return set_error_ret(ERROR_INVALID_PARAMETER, FALSE);
    char *tmp = static_cast<char *>(tt_heap_alloc(u_need, false));
    if (!tmp) return set_error_ret(ERROR_NOT_ENOUGH_MEMORY, FALSE);
    int wrote = tt_utf16_to_acp(src, -1, tmp, need);
    bool ok = wrote > 0 && wrote <= need && tt_poke_copy(dst, tmp, (size_t)wrote) && tt_poke(size, u_need);
    tt_heap_free(tmp);
    if (wrote <= 0 || wrote > need) return set_error_ret(ERROR_INVALID_DATA, FALSE);
    if (!ok) return set_error_ret(ERROR_INVALID_PARAMETER, FALSE);
    /* Win11 ANSI profile-directory APIs return the stored byte count (including NUL), not 1. */
    return (BOOL)need;
}

static std::u16string userenv_env_or(const WCHAR *var, const char16_t *fallback)
{
    std::u16string out;
    if (userenv_get_env_u16(var, &out)) return out;
    return std::u16string(fallback);
}

static WINAPI BOOL tt_GetUserProfileDirectoryA(HANDLE token, char *buf, DWORD *size)
{
    uint32_t cap = 0;
    if (!size || !tt_mem_writable(size, sizeof(*size)) || !buf || !tt_peek_u32(size, &cap))
        return set_error_ret(ERROR_INVALID_PARAMETER, FALSE);
    if (cap > 0x7FFF0000u) return set_error_ret(ERROR_INVALID_PARAMETER, FALSE);
    WCHAR tmp[MAX_PATH] = {};
    DWORD wlen = MAX_PATH;
    if (tt_GetUserProfileDirectoryW(token, tmp, &wlen)) return userenv_copy_adir(tmp, buf, size);
    if (tt_get_last_error() != ERROR_INSUFFICIENT_BUFFER || !wlen) return FALSE;
    std::vector<WCHAR> dyn;
    if (!tt::try_vec_grow(dyn, wlen)) return set_error_ret(ERROR_NOT_ENOUGH_MEMORY, FALSE);
    dyn.resize(wlen);
    if (!tt_GetUserProfileDirectoryW(token, dyn.data(), &wlen)) return FALSE;
    return userenv_copy_adir(dyn.data(), buf, size);
}

static WINAPI BOOL tt_GetAllUsersProfileDirectoryW(WCHAR *buf, DWORD *size)
{
    static const WCHAR var[] = { 'A','L','L','U','S','E','R','S','P','R','O','F','I','L','E',0 };
    std::u16string d = userenv_env_or(var, u"C:\\ProgramData");
    return userenv_copy_wdir((const WCHAR *)d.c_str(), buf, size) ? TRUE : FALSE;
}

static WINAPI BOOL tt_GetAllUsersProfileDirectoryA(char *buf, DWORD *size)
{
    static const WCHAR var[] = { 'A','L','L','U','S','E','R','S','P','R','O','F','I','L','E',0 };
    std::u16string d = userenv_env_or(var, u"C:\\ProgramData");
    return userenv_copy_adir((const WCHAR *)d.c_str(), buf, size);
}

static WINAPI BOOL tt_GetDefaultUserProfileDirectoryW(WCHAR *buf, DWORD *size)
{
    static const char16_t def[] = u"C:\\Users\\Default";
    return userenv_copy_wdir((const WCHAR *)def, buf, size) ? TRUE : FALSE;
}

static WINAPI BOOL tt_GetDefaultUserProfileDirectoryA(char *buf, DWORD *size)
{
    static const char16_t def[] = u"C:\\Users\\Default";
    return userenv_copy_adir((const WCHAR *)def, buf, size);
}

static std::u16string userenv_profiles_root()
{
    static const WCHAR up[] = { 'U','S','E','R','P','R','O','F','I','L','E',0 };
    std::u16string d = userenv_env_or(up, u"C:\\Users\\user");
    while (d.size() > 3 && (d.back() == u'\\' || d.back() == u'/')) d.pop_back();
    size_t pos = d.find_last_of(u"\\/");
    if (pos != std::u16string::npos && pos >= 2) return d.substr(0, pos);
    return u"C:\\Users";
}

static WINAPI BOOL tt_GetProfilesDirectoryW(WCHAR *buf, DWORD *size)
{
    std::u16string d = userenv_profiles_root();
    return userenv_copy_wdir((const WCHAR *)d.c_str(), buf, size) ? TRUE : FALSE;
}

static WINAPI BOOL tt_GetProfilesDirectoryA(char *buf, DWORD *size)
{
    std::u16string d = userenv_profiles_root();
    return userenv_copy_adir((const WCHAR *)d.c_str(), buf, size);
}

struct USERENV_PROFILEINFOW_ {
    DWORD  dwSize;
    DWORD  dwFlags;
    WCHAR *lpUserName;
    WCHAR *lpProfilePath;
    WCHAR *lpDefaultPath;
    WCHAR *lpServerName;
    WCHAR *lpPolicyPath;
    HANDLE hProfile;
};
struct USERENV_PROFILEINFOA_ {
    DWORD  dwSize;
    DWORD  dwFlags;
    char  *lpUserName;
    char  *lpProfilePath;
    char  *lpDefaultPath;
    char  *lpServerName;
    char  *lpPolicyPath;
    HANDLE hProfile;
};

static BOOL load_user_profile_open(HANDLE token, HANDLE *hkey_out)
{
    if (!userenv_token_ok(token)) return FALSE;
    typedef LONG (WINAPI *ro_t)(HANDLE, const WCHAR *, DWORD, DWORD, HANDLE *);
    static void *ro_slot_;
    ro_t const ro = (ro_t)tt_cached_builtin(&ro_slot_, "advapi32", "RegOpenKeyExW");
    HANDLE hkey = nullptr;
    static const WCHAR empty[] = { 0 };
    if (!ro || ro((HANDLE)(uintptr_t)0x80000001u /* HKEY_CURRENT_USER */, empty, 0, 0xF003Fu /* KEY_ALL_ACCESS */, &hkey) != 0)
        return set_error_ret(ERROR_ACCESS_DENIED, FALSE);
    *hkey_out = hkey;
    return TRUE;
}

static void close_user_profile_key(HANDLE hkey)
{
    typedef LONG (WINAPI *rc_t)(HANDLE);
    static void *rc_slot_;
    rc_t const rc = (rc_t)tt_cached_builtin(&rc_slot_, "advapi32", "RegCloseKey");
    if (rc && hkey) rc(hkey);
}

static WINAPI BOOL tt_LoadUserProfileW(HANDLE token, USERENV_PROFILEINFOW_ *info)
{
    if (!token) return set_error_ret(ERROR_INVALID_HANDLE, FALSE);
    USERENV_PROFILEINFOW_ snap = {};
    if (!info || !tt_peek_copy(&snap, info, sizeof(snap)) || !tt_mem_writable(info, sizeof(snap)) ||
        snap.dwSize != sizeof(snap) || !snap.lpUserName)
        return set_error_ret(ERROR_INVALID_PARAMETER, FALSE);
    std::u16string user;
    bool oom = false;
    if (!tt_peek_guest_wstr(snap.lpUserName, user, false, &oom))
        return set_error_ret(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER, FALSE);
    if (user.empty()) return set_error_ret(ERROR_INVALID_PARAMETER, FALSE);
    HANDLE hkey = nullptr;
    if (!load_user_profile_open(token, &hkey)) return FALSE;
    if (!tt_poke_copy(&info->hProfile, &hkey, sizeof(hkey))) {
        close_user_profile_key(hkey);
        return set_error_ret(ERROR_NOACCESS, FALSE);
    }
    return TRUE;
}

static WINAPI BOOL tt_LoadUserProfileA(HANDLE token, USERENV_PROFILEINFOA_ *info)
{
    if (!token) return set_error_ret(ERROR_INVALID_HANDLE, FALSE);
    USERENV_PROFILEINFOA_ snap = {};
    if (!info || !tt_peek_copy(&snap, info, sizeof(snap)) || !tt_mem_writable(info, sizeof(snap)) ||
        snap.dwSize != sizeof(snap) || !snap.lpUserName)
        return set_error_ret(ERROR_INVALID_PARAMETER, FALSE);
    std::string user;
    bool oom = false;
    if (!tt_peek_guest_astr(snap.lpUserName, user, false, &oom))
        return set_error_ret(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER, FALSE);
    if (user.empty()) return set_error_ret(ERROR_INVALID_PARAMETER, FALSE);
    HANDLE hkey = nullptr;
    if (!load_user_profile_open(token, &hkey)) return FALSE;
    if (!tt_poke_copy(&info->hProfile, &hkey, sizeof(hkey))) {
        close_user_profile_key(hkey);
        return set_error_ret(ERROR_NOACCESS, FALSE);
    }
    return TRUE;
}

static WINAPI BOOL tt_UnloadUserProfile(HANDLE token, HANDLE profile)
{
    if (!token || !profile) return set_error_ret(ERROR_INVALID_HANDLE, FALSE);
    typedef LONG (WINAPI *rc_t)(HANDLE);
    static void *rc_slot_;
    rc_t const rc = (rc_t)tt_cached_builtin(&rc_slot_, "advapi32", "RegCloseKey");
    if (!rc) { tt_set_last_nt_error((NTSTATUS)0xC0000008u); return FALSE; }
    LONG err = rc(profile);
    if (err == 0) return TRUE;
    if (err == ERROR_INVALID_HANDLE) { tt_set_last_nt_error((NTSTATUS)0xC0000008u); return FALSE; }
    return set_error_ret((DWORD)err, FALSE);
}

static WINAPI DWORD tt_GetAppliedGPOListW(DWORD flags, const WCHAR *machine, void *sid_user, const void *guid_ext, void **gpo_list)
{
    (void)flags; (void)machine;
    if (!guid_ext || !gpo_list || !tt_mem_writable(gpo_list, sizeof(*gpo_list)))
        return ERROR_INVALID_PARAMETER;
    if (sid_user) {
        if (!tt_mem_readable(sid_user, 8)) {
            tt_set_last_nt_error((NTSTATUS)0xC0000078u /* STATUS_INVALID_SID */);
            return 1337u /* ERROR_INVALID_SID */;
        }
        const BYTE *sb = (const BYTE *)sid_user;
        if (sb[0] != 1u || sb[1] == 0u || sb[1] > 15u) {
            tt_set_last_nt_error((NTSTATUS)0xC0000078u /* STATUS_INVALID_SID */);
            return 1337u /* ERROR_INVALID_SID */;
        }
    }
    *gpo_list = nullptr;
    return ERROR_SUCCESS;
}

static WINAPI BOOL tt_FreeGPOListW(void *gpo_list)
{
    auto fn = TT_BUILTIN_FN("kernelbase", FreeGPOListInternalW, BOOL, void *);
    return fn ? fn(gpo_list) : FALSE;
}

static pthread_mutex_t g_appcontainer_lock = PTHREAD_MUTEX_INITIALIZER;
static std::vector<std::string> g_appcontainers;

static LONG validate_appcontainer_name(const WCHAR *name)
{
    if (!name || !name[0]) return (LONG)0x80070057u;
    size_t len = 0;
    bool bad_char = false;
    for (; name[len]; len++) {
        WCHAR c = name[len];
        if (len > 255) return (LONG)0x80070057u;
        if (c <= 0x1Fu || c == '\\' || c == '/' || c == ':') bad_char = true;
    }
    if ((len == 1 && name[0] == '.') || (len == 2 && name[0] == '.' && name[1] == '.'))
        return (LONG)0x80070057u;
    for (size_t i = 0; i + 1 < len; i++) {
        if (name[i] == '.' && name[i + 1] == '.') return (LONG)0x80070057u;
    }
    if (bad_char) {
        tt_set_last_nt_error((NTSTATUS)0xC0000033u /* STATUS_OBJECT_NAME_INVALID */);
        return (LONG)0x8007007Bu; /* HRESULT_FROM_WIN32(ERROR_INVALID_NAME) */
    }
    return 0;
}

static WINAPI LONG tt_CreateAppContainerProfile(const WCHAR *name, const WCHAR *display_name, const WCHAR *desc,
                                                void *caps, DWORD cap_count, void **pp_sid)
{
    (void)desc;
    if (!name || !name[0] || !display_name || !display_name[0] || !pp_sid || !tt_mem_writable(pp_sid, sizeof(*pp_sid)))
        return (LONG)0x80070057u; /* E_INVALIDARG */
    if (LONG nerr = validate_appcontainer_name(name)) return nerr;
    if (cap_count && !caps) return (LONG)0x80070057u;
    *pp_sid = nullptr;
    tt::U8 u(name);
    if (!u.c_str()) return (LONG)0x8007000Eu; /* E_OUTOFMEMORY */
    std::string key = u.c_str();
    for (char &c : key) if (c >= 'A' && c <= 'Z') c = (char)(c + 32);
    std::string stored;
    if (!tt::try_str_reserve(stored, key.size())) return (LONG)0x8007000Eu; /* E_OUTOFMEMORY */
    stored = key;
    {
        tt::SysvScopedLock lk(g_appcontainer_lock);
        for (const auto &ex : g_appcontainers)
            if (ex == key) return (LONG)0x800700B7u; /* HRESULT_FROM_WIN32(ERROR_ALREADY_EXISTS) */
        if (!tt::try_vec_grow(g_appcontainers, g_appcontainers.size() + 1))
            return (LONG)0x8007000Eu; /* E_OUTOFMEMORY */
        g_appcontainers.push_back(std::move(stored));
    }
    LONG hr = tt_DeriveAppContainerSidFromAppContainerName(name, pp_sid);
    if (hr < 0) {
        tt::SysvScopedLock lk(g_appcontainer_lock);
        auto it = std::find(g_appcontainers.begin(), g_appcontainers.end(), key);
        if (it != g_appcontainers.end()) g_appcontainers.erase(it);
        return hr;
    }
    /* Ensure package profile folder exists under %LOCALAPPDATA%\Packages\<name> */
    static const WCHAR la[] = { 'L','O','C','A','L','A','P','P','D','A','T','A',0 };
    std::u16string base = userenv_env_or(la, u"C:\\Users\\user\\AppData\\Local");
    std::u16string dir = base + u"\\Packages\\" + (const char16_t *)name;
    tt::U8 ud((const WCHAR *)dir.c_str());
    char *up = ud.c_str() ? tt_win_to_unix(ud.c_str()) : nullptr;
    if (up) {
        for (char *c = up + 1; *c; c++) if (*c == '/') { *c = 0; mkdir(up, 0755); *c = '/'; }
        mkdir(up, 0755);
        free(up);
    }
    return 0; /* S_OK */
}

static WINAPI LONG tt_DeleteAppContainerProfile(const WCHAR *name)
{
    if (!name || !name[0]) return (LONG)0x80070057u;
    tt::U8 u(name);
    if (!u.c_str()) return (LONG)0x8007000Eu; /* E_OUTOFMEMORY */
    std::string key = u.c_str();
    for (char &c : key) if (c >= 'A' && c <= 'Z') c = (char)(c + 32);
    tt::SysvScopedLock lk(g_appcontainer_lock);
    auto it = std::find(g_appcontainers.begin(), g_appcontainers.end(), key);
    if (it != g_appcontainers.end()) g_appcontainers.erase(it);
    return 0;
}

/* ------------------------------------------------------------------ memory reuse hints, power status */

/* Offer/Reclaim/DiscardVirtualMemory: offered memory may be discarded on Windows; keeping it is always valid, so
 * Reclaim never reports loss (ERROR_BUSY). The range must be page-aligned, not empty, committed private memory,
 * and writable without PAGE_GUARD (validated atomically under mem_lock in tt_vm_reuse, alongside madvise for
 * Discard); Offer's priority is VmOfferPriorityVeryLow (1) to Normal (4), else ERROR_INVALID_PARAMETER. */
extern DWORD tt_vm_reuse(void *addr, SIZE_T size, bool need_rw, bool discard);   /* kernel32_vm.cpp */
static WINAPI DWORD tt_DiscardVirtualMemory(void *addr, SIZE_T size) { return tt_vm_reuse(addr, size, true, true); }
static WINAPI DWORD tt_OfferVirtualMemory(void *addr, SIZE_T size, int priority)
{
    return priority < 1 || priority > 4 ? ERROR_INVALID_PARAMETER : tt_vm_reuse(addr, size, true, false);
}
static WINAPI DWORD tt_ReclaimVirtualMemory(const void *addr, SIZE_T size) { return tt_vm_reuse((void *)addr, size, true, false); }
/* SYSTEM_POWER_STATUS bytes 0-3 from /sys/class/power_supply: AC line, battery level and charging state. Only
 * system supplies count: a "Device" scope supply is a peripheral's battery (headset, mouse, controller) whose HID
 * capacity read can block for seconds. Several batteries count by what they hold when full (bug: the last one read), a
 * USB supply that delivers is a line like Mains, and what charges or stays full has one (bug: "unknown" while charging by USB) */
static uint32_t power_status_read(tt_battery_state *more)
{
    BYTE st[4] = {};
    int ac = -1, batteries = 0, levels = 0; bool charging = false, full = false, weighed = true;
    if (more) *more = {};
    unsigned long long sum = 0, weighted = 0, weight = 0;
    const std::string dir = tt_fp::host_path("/sys/class/power_supply");
    DIR *d = opendir(dir.c_str());
    for (struct dirent *e; d && (e = readdir(d));) {
        if (e->d_name[0] == '.') continue;
        std::string base = dir + "/" + e->d_name + "/";
        auto rd = [&](const char *f) { std::string v; FILE *fp = fopen((base + f).c_str(), "re"); if (fp) { (void)tt_getline_str(fp, v); fclose(fp); } while (!v.empty() && (v.back() == '\n' || v.back() == ' ')) v.pop_back(); return v; };
        if (rd("scope") == "Device") continue;
        std::string type = rd("type");
        if (type == "Mains" || type == "USB") {
            const std::string o = rd("online");
            if (atoi(o.c_str()) > 0) ac = 1;
            else if (type == "Mains" && !o.empty() && ac < 0) ac = 0;   /* (an unused USB-C port says nothing, desktops have them) */
        }
        else if (type == "Battery") {
            batteries++;
            std::string c = rd("capacity"), s = rd("status"), f = rd("energy_full");
            const bool energy = !f.empty();
            if (!energy && (more || !c.empty())) f = rd("charge_full");
            charging |= s == "Charging"; full |= s == "Full";
            if (more) {   /* uWh and uW, or uAh and uA at the design voltage, else the present one, else 1 V: the levels are right to each other (and no 0) */
                auto num = [&](const char *name) { return llabs(strtoll(rd(name).c_str(), nullptr, 10)); };   /* (a rate has a sign with some drivers) */
                const long long design = energy ? 1000000 : num("voltage_min_design"), uv = design ? design : num("voltage_now");
                const double volt = uv ? (double)uv / 1e6 : 1;
                more->full_uwh += (uint64_t)((double)llabs(strtoll(f.c_str(), nullptr, 10)) * volt);
                more->now_uwh += (uint64_t)((double)num(energy ? "energy_now" : "charge_now") * volt);
                more->rate_uw += (uint64_t)((double)num(energy ? "power_now" : "current_now") * volt);
                more->discharging |= s == "Discharging";
            }
            if (c.empty()) continue;
            const unsigned long long pc = strtoull(c.c_str(), nullptr, 10), w = strtoull(f.c_str(), nullptr, 10);
            levels++; sum += pc; weighted += pc * w; weight += w; weighed &= w != 0;
        }
    }
    if (d) closedir(d);
    if (charging || (full && ac < 0)) ac = 1;
    const int percent = !levels ? -1 : (int)(weighed ? weighted / weight : sum / (unsigned)levels);
    st[0] = (BYTE)(ac < 0 ? (batteries ? 255 : 1) : ac);                    /* ACLineStatus: no supply info on a desktop: online */
    if (!batteries) st[1] = 128;                                            /* BatteryFlag: no battery */
    else st[1] = (BYTE)((percent >= 66 ? 1 : percent < 33 ? (percent < 5 ? 4 : 2) : 0) | (charging ? 8 : 0));
    st[2] = (BYTE)(percent >= 0 ? percent : 255);                           /* BatteryLifePercent */
    if (more) { more->ac = st[0] != 0; more->present = batteries > 0; more->charging = charging; }
    uint32_t v; memcpy(&v, st, 4);
    return v;
}
/* Games poll this per frame: the sysfs scan is cached for 1 s. Snapshot = refresh tick (ms, never 0) << 32 | bytes
 * 0-3; one thread refreshes, the others return the last snapshot instead of waiting (only the very first call waits) */
static std::atomic<uint64_t> power_snap{0};
static pthread_mutex_t power_refresh = PTHREAD_MUTEX_INITIALIZER;
uint32_t tt_power_status_refresh(tt_battery_state *more)
{
    tt::SysvScopedLock l(power_refresh);
    const uint32_t v = power_status_read(more);
    power_snap.store((uint64_t)((uint32_t)tt_tick_ms() | 1u) << 32 | v, std::memory_order_release);
    return v;
}
static WINAPI TT_NOSP BOOL tt_GetSystemPowerStatus(BYTE *st)
{
    if (!st) return set_error_ret(ERROR_INVALID_PARAMETER, FALSE);
    uint64_t s = power_snap.load(std::memory_order_acquire);
    uint32_t now = (uint32_t)tt_tick_ms() | 1u;
    if (!(s >> 32) || now - (uint32_t)(s >> 32) >= 1000u) {
        tt::NoSuspend ns;
        if (!(s >> 32) ? !pthread_mutex_lock(&power_refresh) : !pthread_mutex_trylock(&power_refresh)) {
            s = power_snap.load(std::memory_order_acquire);
            if (!(s >> 32) || now - (uint32_t)(s >> 32) >= 1000u) {
                s = (uint64_t)now << 32 | power_status_read(nullptr);
                power_snap.store(s, std::memory_order_release);
            }
            pthread_mutex_unlock(&power_refresh);
        }
    }
    uint32_t out[3] = { (uint32_t)s, 0xFFFFFFFFu, 0xFFFFFFFFu };           /* lifetimes unknown */
    if (!tt_poke_copy(st, out, sizeof out)) return set_error_ret(ERROR_NOACCESS, FALSE);
    return TRUE;
}

/* ------------------------------------------------------------------ user32 power notifications */

/* Registrations are real handles (HPOWERNOTIFY), unregistered once. Windows posts a window PBT_POWERSETTINGCHANGE with the setting's
 * current value (AC line, display and monitor on, user present, no away mode, no energy saver, battery level, the Balanced scheme) at
 * the registration; what changes later (sleep, mains, battery level) comes from power_events.cpp. The POWERBROADCAST_SETTING lives
 * in the registration's slot, which stays allocated */
namespace {
struct pguid { DWORD a; WORD b, c; BYTE d[8]; };
struct power_reg { bool used, ending, suspend; uint32_t listener; tt_power_setting *setting; };
power_reg *power_regs;
size_t power_regs_n, power_regs_cap;
pthread_mutex_t power_lock = PTHREAD_MUTEX_INITIALIZER;
constexpr uintptr_t power_base = 0x5D000;
const pguid balanced_scheme = { 0x381b4222, 0xf694, 0x41f0, { 0x96, 0x85, 0xff, 0x5b, 0xb2, 0x60, 0xdf, 0x2e } };
}
/* the setting's current value; false: none Windows reports at registration */
bool tt_power_setting_now(const void *guid, BYTE *data, DWORD *len)
{
    pguid g;
    memcpy(&g, guid, sizeof g);
    static const struct { pguid g; DWORD v; } dw[] = {
        { { 0x6fe69556, 0x704a, 0x47a0, { 0x8f, 0x24, 0xc2, 0x8d, 0x93, 0x6f, 0xda, 0x47 } }, 1 },   /* CONSOLE_DISPLAY_STATE: on */
        { { 0x02731015, 0x4510, 0x4526, { 0x99, 0xe6, 0xe5, 0xa1, 0x7e, 0xbd, 0x1a, 0xea } }, 1 },   /* MONITOR_POWER_ON */
        { { 0x2b84c20e, 0xad23, 0x4ddf, { 0x93, 0xdb, 0x05, 0xff, 0xbd, 0x7e, 0xfc, 0xa5 } }, 1 },   /* SESSION_DISPLAY_STATUS: on */
        { { 0x3c0f4548, 0xc03f, 0x4c4d, { 0xb9, 0xf2, 0x23, 0x7e, 0xde, 0x68, 0x63, 0x76 } }, 0 },   /* SESSION_USER_PRESENCE: present */
        { { 0x98a7f580, 0x01f7, 0x48aa, { 0x9c, 0x0f, 0x44, 0x35, 0x2c, 0x29, 0xe5, 0xc0 } }, 0 },   /* SYSTEM_AWAYMODE: off */
        { { 0xe00958c0, 0xc213, 0x4ace, { 0xac, 0x77, 0xfe, 0xcc, 0xed, 0x2e, 0xee, 0xa5 } }, 0 },   /* POWER_SAVING_STATUS: off (recorded) */
    };
    static const pguid acdc = { 0x5d3e9a59, 0xe9d5, 0x4b00, { 0xa6, 0xbd, 0xff, 0x34, 0xff, 0x51, 0x65, 0x48 } },
                       battery = { 0xa7ad8041, 0xb45a, 0x4cae, { 0x87, 0xa3, 0xee, 0xcb, 0xb4, 0x68, 0xa9, 0xe1 } },
                       personality = { 0x245d8541, 0x3943, 0x4422, { 0xb0, 0x25, 0x13, 0xa7, 0x84, 0xf6, 0x79, 0xb7 } },
                       active = { 0x31f9f286, 0x5084, 0x42fe, { 0xb7, 0x20, 0x2b, 0x02, 0x64, 0x99, 0x37, 0x63 } };
    for (auto &e : dw) if (!memcmp(&e.g, &g, sizeof g)) { memcpy(data, &e.v, 4); *len = 4; return true; }
    if (!memcmp(&g, &personality, sizeof g) || !memcmp(&g, &active, sizeof g)) { memcpy(data, &balanced_scheme, sizeof g); *len = sizeof g; return true; }
    bool is_acdc = !memcmp(&g, &acdc, sizeof g);
    if (!is_acdc && memcmp(&g, &battery, sizeof g)) return false;
    BYTE st[12];
    typedef BOOL (WINAPI *gsps_fn)(BYTE *);
    K32(gsps, gsps_fn, "GetSystemPowerStatus");
    if (!gsps(st)) return false;
    DWORD v = is_acdc ? (st[0] == 0 ? 1u /* PoDc */ : 0u /* PoAc */) : st[2];
    if (!is_acdc && (st[1] & 128)) return false;   /* no battery: nothing to report */
    memcpy(data, &v, 4); *len = 4;
    return true;
}
namespace {
/* `sub`: a callback instead of the window */
HANDLE power_register(const pguid *setting, HANDLE recipient, const tt_power_subscribe *sub, tt_power_setting **slot)
{
    tt_power_setting *fresh = nullptr;
    size_t i = 0;
    uint32_t id = 0;
    for (;;) {
        {
            tt::SysvScopedLock l(power_lock);
            i = 0;
            while (i < power_regs_n && power_regs[i].used) i++;
            if (i < power_regs_n && power_regs[i].setting) {
                power_regs[i].used = true; power_regs[i].suspend = !setting;
                id = power_regs[i].listener = recipient ? tt_power_new_id() : 0;
                *slot = power_regs[i].setting;
                break;
            }
            if (fresh) {
                if (i == power_regs_n) {
                    if (power_regs_n == power_regs_cap) {
                        size_t new_cap = power_regs_cap ? power_regs_cap * 2 : 16;
                        if (new_cap < power_regs_cap || new_cap > SIZE_MAX / sizeof(power_reg)) {
                            l.unlock();
                            tt_heap_free(fresh);
                            return nullptr;
                        }
                        power_reg *np = (power_reg *)realloc(power_regs, new_cap * sizeof(power_reg));
                        if (!np) {
                            l.unlock();
                            tt_heap_free(fresh);
                            return nullptr;
                        }
                        power_regs = np;
                        power_regs_cap = new_cap;
                    }
                    power_regs[power_regs_n++] = { true, false, !setting, 0, fresh };
                } else {
                    power_regs[i].used = true; power_regs[i].suspend = !setting; power_regs[i].setting = fresh;
                }
                id = power_regs[i].listener = recipient ? tt_power_new_id() : 0;
                *slot = fresh;
                fresh = nullptr;
                break;
            }
        }
        fresh = (tt_power_setting *)tt_heap_alloc(sizeof(tt_power_setting), true);
        if (!fresh) return nullptr;
    }
    if (fresh) tt_heap_free(fresh);
    if (id) tt_power_listen(id, setting, sub ? nullptr : (HWND)recipient, sub ? nullptr : *slot, sub);
    return (HANDLE)(power_base + (uintptr_t)i * 4);
}
BOOL power_unregister(HANDLE h, bool suspend)
{
    uintptr_t v = (uintptr_t)h - power_base;
    uint32_t listener;
    {
        tt::SysvScopedLock l(power_lock);
        if ((uintptr_t)h < power_base || (v & 3) || v / 4 >= power_regs_n || !power_regs[v / 4].used || power_regs[v / 4].ending || power_regs[v / 4].suspend != suspend)
            return set_error_ret(ERROR_INVALID_HANDLE, FALSE);
        listener = power_regs[v / 4].listener;
        power_regs[v / 4].ending = true;
    }
    tt_power_unlisten(listener);   /* (nothing writes into the slot any more: free for the next) */
    tt::SysvScopedLock l(power_lock);
    power_regs[v / 4].used = power_regs[v / 4].ending = false;
    return TRUE;
}
/* DEVICE_NOTIFY_CALLBACK's recipient */
bool power_subscribe_of(HANDLE recipient, tt_power_subscribe *sub)
{
    if (!tt_mem_readable(recipient, sizeof *sub)) return false;
    memcpy(sub, recipient, sizeof *sub);
    return sub->cb != nullptr;
}
}
/* flags: DEVICE_NOTIFY_WINDOW_HANDLE 0 (a window gets WM_POWERBROADCAST), DEVICE_NOTIFY_SERVICE_HANDLE 1 (a service's
 * HandlerEx gets SERVICE_CONTROL_POWEREVENT: not sent), DEVICE_NOTIFY_CALLBACK 2 */
static WINAPI HANDLE tt_RegisterPowerSettingNotification(HANDLE recipient, const pguid *g, DWORD flags)
{
    tt_power_subscribe sub;
    if (!g || flags > 2) return (HANDLE)(uintptr_t)set_error_ret(ERROR_INVALID_PARAMETER, 0);
    pguid guid_copy;
    if (!tt_peek_copy(&guid_copy, g, sizeof guid_copy)) return (HANDLE)(uintptr_t)set_error_ret(ERROR_NOACCESS, 0);
    if (flags == 2 && !power_subscribe_of(recipient, &sub)) return (HANDLE)(uintptr_t)set_error_ret(ERROR_INVALID_PARAMETER, 0);
    tt_power_setting *slot;
    HANDLE h = power_register(&guid_copy, flags == 1 ? nullptr : recipient, flags == 2 ? &sub : nullptr, &slot);
    if (!h) return (HANDLE)(uintptr_t)set_error_ret(ERROR_NOT_ENOUGH_MEMORY, 0);
    if (flags == 0 && tt_power_setting_now(&guid_copy, slot->data, &slot->len)) {
        memcpy(slot->guid, &guid_copy, sizeof guid_copy);
        typedef BOOL (WINAPI *post_fn)(HANDLE, UINT, WPARAM, LPARAM);
        static void *post_slot_; post_fn const post = (post_fn)tt_cached_builtin(&post_slot_, "user32", "PostMessageW");
        post(recipient, 0x0218 /* WM_POWERBROADCAST */, TT_PBT_SETTING_CHANGE, (LPARAM)slot);
    }
    return h;
}
static WINAPI BOOL tt_UnregisterPowerSettingNotification(HANDLE h) { return power_unregister(h, false); }
/* flags: DEVICE_NOTIFY_WINDOW_HANDLE 0, DEVICE_NOTIFY_CALLBACK 2 (recipient: DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS) */
static WINAPI HANDLE tt_RegisterSuspendResumeNotification(HANDLE recipient, DWORD flags)
{
    if ((flags != 0 && flags != 2) || (flags == 2 && !recipient)) return (HANDLE)(uintptr_t)set_error_ret(ERROR_INVALID_PARAMETER, 0);
    tt_power_subscribe sub;
    const bool ok = flags == 0 || power_subscribe_of(recipient, &sub);   /* (not recorded for bad memory: nobody is told) */
    tt_power_setting *slot;
    HANDLE h = power_register(nullptr, ok ? recipient : nullptr, flags == 2 ? &sub : nullptr, &slot);
    return h ? h : (HANDLE)(uintptr_t)set_error_ret(ERROR_NOT_ENOUGH_MEMORY, 0);
}
static WINAPI BOOL tt_UnregisterSuspendResumeNotification(HANDLE h) { return power_unregister(h, true); }

TT_EXPORTS("kernel32", kernel32_appmodel,
    TT_X(AppPolicyGetProcessTerminationMethod), TT_X(AppPolicyGetThreadInitializationType), TT_X(AppPolicyGetShowDeveloperDiagnostic),
    TT_X(AppPolicyGetWindowingModel), TT_X(AppPolicyGetClrCompat), TT_X(AppPolicyGetMediaFoundationCodecLoading), TT_X(AppPolicyGetCreateFileAccess), TT_X(AppPolicyGetLifecycleManagement), TT_X(RoInitialize), TT_X(RoUninitialize),
    TT_X(DsRoleGetPrimaryDomainInformation), TT_X(DsRoleFreeMemory))
TT_EXPORTS("netapi32", netapi32_dsrole,
    TT_X(DsRoleGetPrimaryDomainInformation), TT_X(DsRoleFreeMemory))
/* ================================================================== Win26100 USERENV Extensions (32) */

static WINAPI LONG tt_userenv_DllCanUnloadNow(void) { return 1 /* S_FALSE */; }
static WINAPI LONG tt_userenv_DllRegisterServer(void) { return 0 /* S_OK */; }
static WINAPI LONG tt_userenv_DllUnregisterServer(void) { return 0 /* S_OK */; }
static WINAPI LONG tt_userenv_DllGetClassObject(const void *rclsid, const void *riid, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(void *))) return (LONG)0x80004003u; /* E_POINTER */
    *ppv = nullptr;
    if (!rclsid || !riid || !tt_mem_readable(rclsid, 16) || !tt_mem_readable(riid, 16))
        return (LONG)0x80070057u; /* E_INVALIDARG */
    return (LONG)0x80040111u; /* CLASS_E_CLASSNOTAVAILABLE */
}
static WINAPI LONG tt_CreateProfile(const WCHAR *pszUserSid, const WCHAR *pszUserName, WCHAR *pszProfilePath, DWORD cchProfilePath)
{
    size_t bytes = 0;
    if (!pszUserSid || !pszUserName || !pszProfilePath || !cchProfilePath ||
        !tt::checked_mul((size_t)cchProfilePath, sizeof(WCHAR), &bytes) || !tt_mem_writable(pszProfilePath, bytes))
        return (LONG)0x80070057u;
    DWORD cch = cchProfilePath;
    if (!userenv_get_user_profile_dir_w(pszProfilePath, &cch))
        return (LONG)(0x80070000u | (tt_get_last_error() & 0xFFFFu));
    return 0;
}
static WINAPI BOOL tt_DeleteProfileW(const WCHAR *lpSidString, const WCHAR *lpProfilePath, const WCHAR *lpComputerName)
{
    (void)lpProfilePath; (void)lpComputerName;
    if (!lpSidString || !tt_mem_readable(lpSidString, sizeof(WCHAR))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return TRUE;
}
static WINAPI BOOL tt_DeleteProfileA(const char *lpSidString, const char *lpProfilePath, const char *lpComputerName)
{
    (void)lpProfilePath; (void)lpComputerName;
    if (!lpSidString || !tt_mem_readable(lpSidString, 1)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return TRUE;
}
static WINAPI LONG tt_DeriveRestrictedAppContainerSidFromAppContainerSidAndRestrictedName(void *psidAppContainerSid,
    const WCHAR *pszRestrictedAppContainerName, void **ppsidRestrictedAppContainerSid)
{
    if (!ppsidRestrictedAppContainerSid || !tt_mem_writable(ppsidRestrictedAppContainerSid, sizeof(void *)) ||
        !tt_poke_zero(ppsidRestrictedAppContainerSid, sizeof(void *)))
        return (LONG)0x80070057u;
    std::u16string rname;
    bool oom = false;
    if (!psidAppContainerSid || !tt_peek_guest_wstr(pszRestrictedAppContainerName, rname, false, &oom))
        return oom ? (LONG)0x8007000Eu : (LONG)0x80070057u;
    if (rname.empty()) return (LONG)0x80070057u;
    return tt_DeriveAppContainerSidFromAppContainerName((const WCHAR *)rname.c_str(), ppsidRestrictedAppContainerSid);
}
static WINAPI LONG tt_GetAppContainerFolderPath(const WCHAR *pszAppContainerSid, WCHAR **ppszPath)
{
    if (!ppszPath || !tt_mem_writable(ppszPath, sizeof(WCHAR *)) || !tt_poke_zero(ppszPath, sizeof(WCHAR *)))
        return (LONG)0x80070057u;
    std::u16string sid_s;
    bool oom = false;
    if (!tt_peek_guest_wstr(pszAppContainerSid, sid_s, false, &oom))
        return oom ? (LONG)0x8007000Eu : (LONG)0x80070057u;
    if (sid_s.empty()) return (LONG)0x80070057u;
    static const WCHAR la[] = { 'L','O','C','A','L','A','P','P','D','A','T','A',0 };
    std::u16string base = userenv_env_or(la, u"C:\\Users\\user\\AppData\\Local");
    static const char16_t pkg[] = u"\\Packages\\";
    constexpr size_t pkg_len = sizeof(pkg) / sizeof(pkg[0]) - 1u;
    size_t total_chars = 0, total_bytes = 0;
    if (!tt::checked_add(base.size(), pkg_len, &total_chars) ||
        !tt::checked_add(total_chars, sid_s.size(), &total_chars) ||
        !tt::checked_add(total_chars, (size_t)1u, &total_chars) ||
        !tt::checked_mul(total_chars, sizeof(WCHAR), &total_bytes))
        return (LONG)0x8007000Eu;
    WCHAR *out = (WCHAR *)tt_CoTaskMemAlloc(total_bytes);
    if (!out) return (LONG)0x8007000Eu;
    WCHAR *dst = out;
    memcpy(dst, base.data(), base.size() * sizeof(WCHAR)); dst += base.size();
    memcpy(dst, pkg, pkg_len * sizeof(WCHAR)); dst += pkg_len;
    memcpy(dst, sid_s.data(), sid_s.size() * sizeof(WCHAR)); dst += sid_s.size();
    *dst = 0;
    if (!tt_poke_copy(ppszPath, &out, sizeof out)) {
        tt_CoTaskMemFree(out);
        return (LONG)0x80070057u;
    }
    return 0;
}
static WINAPI LONG tt_GetAppContainerRegistryLocation(DWORD desiredAccess, HANDLE *phAppContainerKey)
{
    if (!phAppContainerKey || !tt_mem_writable(phAppContainerKey, sizeof(HANDLE))) return (LONG)0x80070057u;
    *phAppContainerKey = nullptr;
    auto rc = (LONG (WINAPI *)(HANDLE, const WCHAR *, DWORD, WCHAR *, DWORD, DWORD, void *, HANDLE *, DWORD *))
        TT_BUILTIN_CACHED("advapi32", "RegCreateKeyExW");
    if (!rc) return (LONG)0x80004001u;
    static const char16_t kPath[] = u"Software\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\CurrentVersion\\AppContainer\\Storage";
    LONG err = rc((HANDLE)(uintptr_t)0x80000001u /* HKCU */, (const WCHAR *)kPath, 0, nullptr, 0, desiredAccess ? desiredAccess : 0x20019u, nullptr, phAppContainerKey, nullptr);
    return err == 0 ? 0 : (LONG)(0x80070000u | (err & 0xFFFFu));
}
static WINAPI DWORD tt_GetAppliedGPOListA(DWORD flags, const char *machine, void *sid_user, const void *guid_ext, void **gpo_list)
{
    (void)flags; (void)machine; (void)sid_user;
    if (!guid_ext || !gpo_list || !tt_mem_writable(gpo_list, sizeof(*gpo_list))) return ERROR_INVALID_PARAMETER;
    *gpo_list = nullptr;
    return ERROR_SUCCESS;
}
static WINAPI BOOL tt_FreeGPOListA(void *gpo_list)
{
    auto fn = TT_BUILTIN_FN("kernelbase", FreeGPOListInternalA, BOOL, void *);
    return fn ? fn(gpo_list) : FALSE;
}
static WINAPI BOOL tt_GetGPOListW(HANDLE hToken, const WCHAR *lpName, const WCHAR *lpHostName, const WCHAR *lpComputerName, DWORD dwFlags, void **pGPOList)
{
    (void)hToken; (void)lpName; (void)lpHostName; (void)lpComputerName; (void)dwFlags;
    if (!pGPOList || !tt_mem_writable(pGPOList, sizeof(*pGPOList))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    *pGPOList = nullptr;
    tt_set_last_error(1355u /* ERROR_NO_SUCH_DOMAIN */);
    return FALSE;
}
static WINAPI BOOL tt_GetGPOListA(HANDLE hToken, const char *lpName, const char *lpHostName, const char *lpComputerName, DWORD dwFlags, void **pGPOList)
{
    (void)hToken; (void)lpName; (void)lpHostName; (void)lpComputerName; (void)dwFlags;
    if (!pGPOList || !tt_mem_writable(pGPOList, sizeof(*pGPOList))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    *pGPOList = nullptr;
    tt_set_last_error(1355u /* ERROR_NO_SUCH_DOMAIN */);
    return FALSE;
}
static WINAPI LONG tt_AreThereVisibleLogoffScripts(BOOL *pfVisible)
{
    if (pfVisible && tt_mem_writable(pfVisible, sizeof(BOOL))) *pfVisible = FALSE;
    return 0 /* S_OK */;
}
static WINAPI LONG tt_AreThereVisibleShutdownScripts(BOOL *pfVisible)
{
    if (pfVisible && tt_mem_writable(pfVisible, sizeof(BOOL))) *pfVisible = FALSE;
    return 0 /* S_OK */;
}
static WINAPI DWORD tt_ForceSyncFgPolicy(const WCHAR *szUserSid)
{
    auto fn = TT_BUILTIN_FN("kernelbase", ForceSyncFgPolicyInternal, DWORD, const WCHAR *);
    return fn ? fn(szUserSid) : ERROR_NOT_ENOUGH_MEMORY;
}
/* GenerateGPNotification: a management product tells that it changed policy; kernelbase sets the events programs
 * registered (RegisterGPNotification) */
static WINAPI DWORD tt_GenerateGPNotification(BOOL bMachine, const WCHAR *lpwszMgmtProduct, DWORD dwMgmtProductOptions)
{
    auto fn = TT_BUILTIN_FN("kernelbase", GenerateGPNotificationInternal, DWORD, BOOL, const WCHAR *, DWORD);
    return fn ? fn(bMachine, lpwszMgmtProduct, dwMgmtProductOptions) : ERROR_NOT_ENOUGH_MEMORY;
}
static WINAPI DWORD tt_GetNextFgPolicyRefreshInfo(const WCHAR *szUserSid, void *pNextInfo)
{
    (void)szUserSid;
    if (!pNextInfo || !tt_mem_writable(pNextInfo, 8)) return ERROR_INVALID_PARAMETER;
    memset(pNextInfo, 0, 8);
    return ERROR_SUCCESS;
}
static WINAPI DWORD tt_GetPreviousFgPolicyRefreshInfo(const WCHAR *szUserSid, void *pPrevInfo)
{
    return tt_GetNextFgPolicyRefreshInfo(szUserSid, pPrevInfo);
}
static WINAPI DWORD tt_HasPolicyForegroundProcessingCompleted(BOOL bMachine, HANDLE hUserToken,
    const WCHAR *pszUserSid, void *pFgPolicyRefreshInfo, BOOL *pbCompleted)
{
    (void)bMachine; (void)hUserToken; (void)pszUserSid; (void)pFgPolicyRefreshInfo;
    if (!pbCompleted || !tt_mem_writable(pbCompleted, sizeof(BOOL))) return ERROR_INVALID_PARAMETER;
    *pbCompleted = TRUE;
    return ERROR_SUCCESS;
}
static WINAPI DWORD tt_WaitForMachinePolicyForegroundProcessing(void) { return ERROR_SUCCESS; }
static WINAPI DWORD tt_WaitForUserPolicyForegroundProcessing(void) { return ERROR_SUCCESS; }
static WINAPI DWORD tt_ProcessGroupPolicyCompleted(const void *extensionId, ULONG_PTR pAsyncHandle, DWORD dwStatus)
{
    (void)pAsyncHandle; (void)dwStatus;
    return (extensionId && tt_mem_readable(extensionId, 16)) ? ERROR_SUCCESS : ERROR_INVALID_PARAMETER;
}
static WINAPI DWORD tt_ProcessGroupPolicyCompletedEx(const void *extensionId, ULONG_PTR pAsyncHandle, DWORD dwStatus, LONG RsopStatus)
{
    (void)RsopStatus;
    return tt_ProcessGroupPolicyCompleted(extensionId, pAsyncHandle, dwStatus);
}
static WINAPI LONG tt_LoadProfileExtender(void *)
{
    return (LONG)0x80004001u; /* E_NOTIMPL */
}
static WINAPI LONG tt_UnloadProfileExtender(void *) { return 0; }
static WINAPI LONG tt_RsopAccessCheckByType(void *pSecurityDescriptor, void *pPrincipalSelfSid, void *pRsopToken,
    DWORD dwDesiredAccessMask, void *pObjectTypeList, DWORD ObjectTypeListLength, void *pGenericMapping,
    void *pPrivilegeSet, DWORD *pdwPrivilegeSetLength, DWORD *pdwGrantedAccessMask, BOOL *pbAccessStatus)
{
    (void)pSecurityDescriptor; (void)pPrincipalSelfSid; (void)pRsopToken; (void)pObjectTypeList;
    (void)ObjectTypeListLength; (void)pGenericMapping; (void)pPrivilegeSet; (void)pdwPrivilegeSetLength;
    if (pdwGrantedAccessMask && tt_mem_writable(pdwGrantedAccessMask, sizeof(DWORD))) *pdwGrantedAccessMask = dwDesiredAccessMask;
    if (pbAccessStatus && tt_mem_writable(pbAccessStatus, sizeof(BOOL))) *pbAccessStatus = TRUE;
    return 0;
}
static WINAPI LONG tt_RsopFileAccessCheck(const WCHAR *pszFileName, void *pRsopToken, DWORD dwDesiredAccessMask,
    DWORD *pdwGrantedAccessMask, BOOL *pbAccessStatus)
{
    (void)pRsopToken;
    if (!pszFileName) return (LONG)0x80070057u;
    if (pdwGrantedAccessMask && tt_mem_writable(pdwGrantedAccessMask, sizeof(DWORD))) *pdwGrantedAccessMask = dwDesiredAccessMask;
    if (pbAccessStatus && tt_mem_writable(pbAccessStatus, sizeof(BOOL))) *pbAccessStatus = TRUE;
    return 0;
}
static WINAPI BOOL tt_RsopLoggingEnabled(void) { return FALSE; }
static WINAPI LONG tt_RsopResetPolicySettingStatus(DWORD dwFlags, void *pServices, void *pSettingInstance)
{
    (void)dwFlags; (void)pServices; (void)pSettingInstance;
    return 0;
}
static WINAPI LONG tt_RsopSetPolicySettingStatus(DWORD dwFlags, void *pServices, void *pSettingInstance, DWORD nInfo, void *pStatus)
{
    (void)dwFlags; (void)pServices; (void)pSettingInstance; (void)nInfo; (void)pStatus;
    return 0;
}

TT_EXPORTS("userenv", userenv_profile, TT_X(GetProfileType), TT_X(CreateEnvironmentBlock), TT_X(DestroyEnvironmentBlock),
    TT_X(ExpandEnvironmentStringsForUserW), TT_X(ExpandEnvironmentStringsForUserA),
    TT_X(EnterCriticalPolicySection), TT_X(LeaveCriticalPolicySection),
    TT_X(GetUserProfileDirectoryW), TT_X(GetUserProfileDirectoryA),
    TT_X(GetAllUsersProfileDirectoryW), TT_X(GetAllUsersProfileDirectoryA),
    TT_X(GetDefaultUserProfileDirectoryW), TT_X(GetDefaultUserProfileDirectoryA),
    TT_X(GetProfilesDirectoryW), TT_X(GetProfilesDirectoryA),
    TT_X(LoadUserProfileW), TT_X(LoadUserProfileA), TT_X(UnloadUserProfile),
    TT_X(GetAppliedGPOListW), TT_X(GetAppliedGPOListA), TT_X(FreeGPOListW), TT_X(FreeGPOListA),
    TT_X(GetGPOListW), TT_X(GetGPOListA),
    TT_X(DeriveAppContainerSidFromAppContainerName),
    TT_X(DeriveRestrictedAppContainerSidFromAppContainerSidAndRestrictedName),
    TT_X(CreateAppContainerProfile), TT_X(DeleteAppContainerProfile),
    TT_X(CreateProfile), TT_X(DeleteProfileA), TT_X(DeleteProfileW),
    TT_X(GetAppContainerFolderPath), TT_X(GetAppContainerRegistryLocation),
    { "DllCanUnloadNow",     (void *)tt_userenv_DllCanUnloadNow },
    { "DllGetClassObject",   (void *)tt_userenv_DllGetClassObject },
    { "DllRegisterServer",   (void *)tt_userenv_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_userenv_DllUnregisterServer },
    TT_X(AreThereVisibleLogoffScripts), TT_X(AreThereVisibleShutdownScripts),
    TT_X(ForceSyncFgPolicy), TT_X(GenerateGPNotification),
    TT_X(GetNextFgPolicyRefreshInfo), TT_X(GetPreviousFgPolicyRefreshInfo),
    TT_X(HasPolicyForegroundProcessingCompleted),
    TT_X(WaitForMachinePolicyForegroundProcessing), TT_X(WaitForUserPolicyForegroundProcessing),
    TT_X(ProcessGroupPolicyCompleted), TT_X(ProcessGroupPolicyCompletedEx),
    TT_X(LoadProfileExtender), TT_X(UnloadProfileExtender),
    TT_X(RsopAccessCheckByType), TT_X(RsopFileAccessCheck), TT_X(RsopLoggingEnabled),
    TT_X(RsopResetPolicySettingStatus), TT_X(RsopSetPolicySettingStatus))
TT_EXPORTS("kernel32", kernel32_memhints, TT_X(DiscardVirtualMemory), TT_X(OfferVirtualMemory), TT_X(ReclaimVirtualMemory), TT_X(GetSystemPowerStatus))
TT_EXPORTS("user32", user32_power, TT_X(RegisterSuspendResumeNotification), TT_X(UnregisterSuspendResumeNotification),
    TT_X(RegisterPowerSettingNotification), TT_X(UnregisterPowerSettingNotification))

TT_NT_BRIDGE(IsWow64Process2)
TT_EXPORTS("kernel32", kernel32_machine, TT_X(GetProductInfo), TT_XNT(IsWow64Process2), TT_X(IsWow64GuestMachineSupported),
    TT_X(GetMachineTypeAttributes))

TT_EXPORTS("kernel32", kernel32_lang, TT_X(GetThreadUILanguage), TT_X(SetThreadUILanguage), TT_X(GetThreadPreferredUILanguages),
    TT_X(GetUserDefaultUILanguage), TT_X(GetSystemDefaultUILanguage), TT_X(GetUserPreferredUILanguages), TT_X(RtlGetSystemPreferredUILanguages),
    TT_X(RtlGetUserPreferredUILanguages), TT_X(RtlGetThreadPreferredUILanguages),
    TT_X(GetSystemPreferredUILanguages), TT_X(GetProcessPreferredUILanguages), TT_X(SetThreadPreferredUILanguages),
    TT_X(SetProcessPreferredUILanguages))
TT_EXPORTS("kernelbase", kernelbase_lang_snapshot, TT_X(SetThreadPreferredUILanguages2), TT_X(RestoreThreadPreferredUILanguages))
TT_EXPORTS("ntdll", ntdll_lang_snapshot, TT_X(RtlSetThreadPreferredUILanguages2), TT_X(RtlRestoreThreadPreferredUILanguages))

TT_NT_BRIDGE(K32GetProcessImageFileNameW)
TT_NT_BRIDGE(K32GetProcessImageFileNameA)
TT_EXPORTS("kernel32", kernel32_ext,
    TT_X(MulDiv), TT_X(GetCurrentThreadStackLimits),
    TT_X(SetThreadStackGuarantee), TT_X(GetProcessGroupAffinity),
    TT_X(GetActiveProcessorGroupCount), TT_X(GetMaximumProcessorGroupCount), TT_X(GetActiveProcessorCount),
    TT_X(GetMaximumProcessorCount), 
    TT_X(GetCurrentProcessorNumberEx), TT_X(InitializeProcThreadAttributeList), TT_X(UpdateProcThreadAttribute),
    TT_X(DeleteProcThreadAttributeList), TT_X(PowerCreateRequest), TT_X(PowerSetRequest),
    TT_X(PowerClearRequest), TT_X(GetConsoleProcessList),
    TT_X(CreateHardLinkW), TT_X(CreateHardLinkA), TT_X(CreateSymbolicLinkW), TT_X(CreateSymbolicLinkA),
    TT_X(GetLogicalDriveStringsW), TT_X(GetLogicalDriveStringsA), TT_X(SearchPathW), TT_X(SearchPathA), TT_X(NeedCurrentDirectoryForExePathW), TT_X(NeedCurrentDirectoryForExePathA), TT_X(AddDllDirectory),
    TT_X(RemoveDllDirectory), TT_X(SetDefaultDllDirectories), TT_X(SetDllDirectoryW), TT_X(SetDllDirectoryA), TT_X(GetDllDirectoryW), TT_X(GetDllDirectoryA), TT_X(PssWalkMarkerCreate), TT_X(PssWalkMarkerFree),
    TT_X(PssWalkMarkerGetPosition), TT_X(PssWalkMarkerSetPosition), TT_X(PssWalkMarkerSeekToBeginning),
    TT_X(PssCaptureSnapshot), TT_X(PssQuerySnapshot), TT_X(PssWalkSnapshot), TT_X(PssDuplicateSnapshot), TT_X(PssFreeSnapshot),
    TT_X(CreateToolhelp32Snapshot), TT_X(Process32FirstW), TT_X(Process32NextW), TT_X(Process32First), TT_X(Process32Next),
    TT_X(Module32FirstW), TT_X(Module32NextW), TT_X(Module32First), TT_X(Module32Next), TT_X(Thread32First), TT_X(Thread32Next),
    TT_X(Heap32ListFirst), TT_X(Heap32ListNext), TT_X(Heap32First), TT_X(Heap32Next), TT_X(Toolhelp32ReadProcessMemory),
    TT_X(OpenThread), TT_X(K32GetModuleBaseNameW), TT_X(K32GetModuleBaseNameA), TT_X(K32GetModuleFileNameExW),
    TT_X(K32GetModuleFileNameExA), TT_XNT(K32GetProcessImageFileNameW), TT_XNT(K32GetProcessImageFileNameA), TT_X(K32EnumProcessModules),
    TT_X(K32EnumProcessModulesEx), TT_X(K32GetModuleInformation), TT_X(K32EnumProcesses), TT_X(K32GetProcessMemoryInfo),
    TT_X(K32GetPerformanceInfo), TT_X(K32EmptyWorkingSet), TT_X(K32InitializeProcessForWsWatch),
    TT_X(K32EnumDeviceDrivers), TT_X(K32EnumPageFilesA), TT_X(K32EnumPageFilesW),
    TT_X(K32GetDeviceDriverBaseNameA), TT_X(K32GetDeviceDriverBaseNameW),
    TT_X(K32GetDeviceDriverFileNameA), TT_X(K32GetDeviceDriverFileNameW),
    TT_X(K32GetWsChanges), TT_X(K32GetWsChangesEx), TT_X(ReadProcessMemory),
    TT_X(WriteProcessMemory), TT_X(GetDateFormatW), TT_X(GetTimeFormatW), TT_X(GetDateFormatEx),
    TT_X(GetTimeFormatEx), TT_X(GetDateFormatA), TT_X(GetTimeFormatA), 
    TT_X(SystemTimeToTzSpecificLocalTime), TT_X(TzSpecificLocalTimeToSystemTime))
/* psapi.dll exports the same functions without the K32 prefix */
TT_EXPORTS("psapi", psapi,
    { "GetModuleBaseNameW", (void *)tt_K32GetModuleBaseNameW }, { "GetModuleBaseNameA", (void *)tt_K32GetModuleBaseNameA },
    { "GetModuleFileNameExW", (void *)tt_K32GetModuleFileNameExW }, { "GetModuleFileNameExA", (void *)tt_K32GetModuleFileNameExA },
#ifdef __x86_64__
    { "GetProcessImageFileNameW", (void *)tt_ntb_K32GetProcessImageFileNameW }, { "GetProcessImageFileNameA", (void *)tt_ntb_K32GetProcessImageFileNameA },
#else
    { "GetProcessImageFileNameW", (void *)tt_K32GetProcessImageFileNameW }, { "GetProcessImageFileNameA", (void *)tt_K32GetProcessImageFileNameA },
#endif
    { "EnumProcessModules", (void *)tt_K32EnumProcessModules }, { "EnumProcessModulesEx", (void *)tt_K32EnumProcessModulesEx },
    { "GetModuleInformation", (void *)tt_K32GetModuleInformation }, { "EnumProcesses", (void *)tt_K32EnumProcesses },
    { "GetProcessMemoryInfo", (void *)tt_K32GetProcessMemoryInfo }, { "GetPerformanceInfo", (void *)tt_K32GetPerformanceInfo },
    { "EmptyWorkingSet", (void *)tt_K32EmptyWorkingSet }, { "InitializeProcessForWsWatch", (void *)tt_K32InitializeProcessForWsWatch },
    { "EnumDeviceDrivers", (void *)tt_K32EnumDeviceDrivers }, { "EnumPageFilesA", (void *)tt_K32EnumPageFilesA },
    { "EnumPageFilesW", (void *)tt_K32EnumPageFilesW }, { "GetDeviceDriverBaseNameA", (void *)tt_K32GetDeviceDriverBaseNameA },
    { "GetDeviceDriverBaseNameW", (void *)tt_K32GetDeviceDriverBaseNameW }, { "GetDeviceDriverFileNameA", (void *)tt_K32GetDeviceDriverFileNameA },
    { "GetDeviceDriverFileNameW", (void *)tt_K32GetDeviceDriverFileNameW }, { "GetWsChanges", (void *)tt_K32GetWsChanges },
    { "GetWsChangesEx", (void *)tt_K32GetWsChangesEx })

/* ---- GetBinaryType: kernelbase's logic on top of what NtCreateSection(SEC_IMAGE) decides ---- */
enum { SCS_32BIT_BINARY = 0, SCS_DOS_BINARY = 1, SCS_WOW_BINARY = 2, SCS_PIF_BINARY = 3, SCS_POSIX_BINARY = 4, SCS_OS216_BINARY = 5, SCS_64BIT_BINARY = 6 };
typedef HANDLE (WINAPI *gbt_createfile_fn)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE);
typedef BOOL (WINAPI *gbt_readfile_fn)(HANDLE, void *, DWORD, DWORD *, void *);
typedef BOOL (WINAPI *gbt_setfp_fn)(HANDLE, int64_t, int64_t *, DWORD);
typedef BOOL (WINAPI *gbt_getsize_fn)(HANDLE, int64_t *);
typedef BOOL (WINAPI *gbt_close_fn)(HANDLE);
static bool gbt_read(HANDLE h, uint64_t off, void *buf, DWORD n)
{
    static void *rf_slot_; gbt_readfile_fn const rf = (gbt_readfile_fn)tt_cached_builtin(&rf_slot_, "kernel32", "ReadFile");
    static void *sfp_slot_; gbt_setfp_fn const sfp = (gbt_setfp_fn)tt_cached_builtin(&sfp_slot_, "kernel32", "SetFilePointerEx");
    int64_t np; DWORD got = 0;
    return sfp(h, (int64_t)off, &np, 0) && rf(h, buf, n, &got, nullptr) && got == n;
}
static WINAPI BOOL tt_GetBinaryTypeW(const WCHAR *name, DWORD *type)
{
    if (!name || !type) { tt_set_last_error(87 /* ERROR_INVALID_PARAMETER */); return FALSE; }
    bool oom = false;
    std::u16string name_s;
    if (!tt_peek_guest_wstr(name, name_s, false, &oom)) {
        tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_NOACCESS);
        return FALSE;
    }
    static void *cf_slot_; gbt_createfile_fn const cf = (gbt_createfile_fn)tt_cached_builtin(&cf_slot_, "kernel32", "CreateFileW");
    static void *gs_slot_; gbt_getsize_fn const gs = (gbt_getsize_fn)tt_cached_builtin(&gs_slot_, "kernel32", "GetFileSizeEx");
    static void *cl_slot_; gbt_close_fn const cl = (gbt_close_fn)tt_cached_builtin(&cl_slot_, "kernel32", "CloseHandle");
    HANDLE h = cf((const WCHAR *)name_s.c_str(), 0x80000000 /* GENERIC_READ */, 1 | 2 | 4 /* share all */, nullptr, 3 /* OPEN_EXISTING */, 0, nullptr);
    if (h == (HANDLE)(intptr_t)-1) return FALSE;   /* CreateFile's error */
    int64_t size = 0;
    gs(h, &size);
    /* what the image section would report */
    enum { IMG_OK32, IMG_OK64, IMG_WIN16, IMG_DOS, IMG_NOT_MZ, IMG_BAD } kind = IMG_NOT_MZ;   /* (recorded, sweep419 q1440.kinds) */
    BYTE mz[64];
    if (!size) kind = IMG_BAD;
    else if (size >= 2 && gbt_read(h, 0, mz, size < 64 ? (DWORD)size : 64) && mz[0] == 'M' && mz[1] == 'Z') kind = IMG_DOS;
    if (kind == IMG_DOS && size >= 64) {
        uint32_t lfanew = mz[0x3c] | mz[0x3d] << 8 | mz[0x3e] << 16 | (uint32_t)mz[0x3f] << 24;
        BYTE nh[0x60];
        if (lfanew >= 0x40 && (uint64_t)lfanew + sizeof nh <= (uint64_t)size && gbt_read(h, lfanew, nh, sizeof nh)) {
            if (!memcmp(nh, "PE\0\0", 4)) {
                const uint16_t machine = nh[4] | nh[5] << 8, chars = nh[22] | nh[23] << 8;
                if (machine) kind = (chars & 0x2002) != 2 /* a DLL, or not IMAGE_FILE_EXECUTABLE_IMAGE */ ? IMG_BAD : machine == 0x14c ? IMG_OK32 : machine == 0x8664 ? IMG_OK64 : IMG_BAD;
            } else if (nh[0] == 'N' && nh[1] == 'E' && nh[0x36] > 1) kind = IMG_WIN16;   /* ne_exetyp 0 (none) and 1 (OS/2): as for DOS */
        }
    }
    cl(h);
    DWORD res = 0;
    switch (kind) {
    case IMG_OK32: res = SCS_32BIT_BINARY; break;
    case IMG_OK64: res = SCS_64BIT_BINARY; break;
    case IMG_WIN16: res = SCS_WOW_BINARY; break;
    case IMG_DOS: res = SCS_DOS_BINARY; break;
    case IMG_NOT_MZ: {
        const WCHAR *dot = nullptr;
        for (const WCHAR *p = (const WCHAR *)name_s.c_str(); *p; p++)
            if (*p == '.') dot = p; else if (*p == '\\' || *p == '/') dot = nullptr;
        auto is = [&](const char *ext) { if (!dot) return false; for (int i = 0; i < 4; i++) if (tt_downcase16_hot(dot[i]) != (WCHAR)(unsigned char)ext[i]) return false; return !dot[4]; };
        if (is(".com") || is(".exe")) { res = SCS_DOS_BINARY; break; }
        if (is(".pif")) { res = SCS_PIF_BINARY; break; }
        tt_set_last_error(193 /* ERROR_BAD_EXE_FORMAT */);
        return FALSE;
    }
    default: tt_set_last_error(193 /* ERROR_BAD_EXE_FORMAT */); return FALSE;
    }
    if (!tt_probe_poke_copy(type, &res, sizeof(res))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    return TRUE;
}
static WINAPI BOOL tt_GetBinaryTypeA(const char *name, DWORD *type)
{
    if (!name || !type) { tt_set_last_error(87); return FALSE; }
    bool oom = false;
    std::string name_a;
    if (!tt_peek_guest_astr(name, name_a, false, &oom)) {
        tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_NOACCESS);
        return FALSE;
    }
    WCHAR *w = tt_acp2w(name_a.c_str(), -1);
    if (!w) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    BOOL r = tt_GetBinaryTypeW(w, type);
    DWORD e = tt_get_last_error();
    free(w);
    tt_set_last_error(e);
    return r;
}
TT_EXPORTS("kernel32", kernel32_binarytype, TT_X(GetBinaryTypeW), TT_X(GetBinaryTypeA), { "GetBinaryType", (void *)tt_GetBinaryTypeA })

/* Beep: a square-ish sine tone of freq Hz through the default wave output, synchronous like the
 * Windows beep device (the call returns after duration ms); without an audio device it only waits.
 * Frequencies outside 37..32767 Hz fail with ERROR_INVALID_PARAMETER. */
namespace {
#pragma pack(push, 1)
struct WAVEFORMATEX_ { WORD wFormatTag, nChannels; DWORD nSamplesPerSec, nAvgBytesPerSec; WORD nBlockAlign, wBitsPerSample, cbSize; };
#pragma pack(pop)
static_assert(sizeof(WAVEFORMATEX_) == 18, "WAVEFORMATEX size");
static_assert(offsetof(WAVEFORMATEX_, nSamplesPerSec) == 4, "WAVEFORMATEX nSamplesPerSec offset");
static_assert(offsetof(WAVEFORMATEX_, cbSize) == 16, "WAVEFORMATEX cbSize offset");
struct WAVEHDR_ { char *lpData; DWORD dwBufferLength, dwBytesRecorded; DWORD_PTR dwUser; DWORD dwFlags, dwLoops; WAVEHDR_ *lpNext; DWORD_PTR reserved; };
}
static WINAPI BOOL tt_Beep(DWORD freq, DWORD duration)
{
    if (freq < 0x25 || freq > 0x7FFF) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    typedef UINT (WINAPI *open_t)(HANDLE *, UINT, const WAVEFORMATEX_ *, DWORD_PTR, DWORD_PTR, DWORD);
    typedef UINT (WINAPI *hdr_t)(HANDLE, WAVEHDR_ *, UINT);
    typedef UINT (WINAPI *h_t)(HANDLE);
    open_t wopen = (open_t)TT_BUILTIN_CACHED("winmm", "waveOutOpen");
    hdr_t prep = (hdr_t)TT_BUILTIN_CACHED("winmm", "waveOutPrepareHeader"), write = (hdr_t)TT_BUILTIN_CACHED("winmm", "waveOutWrite"),
          unprep = (hdr_t)TT_BUILTIN_CACHED("winmm", "waveOutUnprepareHeader");
    h_t reset = (h_t)TT_BUILTIN_CACHED("winmm", "waveOutReset"), wclose = (h_t)TT_BUILTIN_CACHED("winmm", "waveOutClose");
    const DWORD rate = 44100;
    uint64_t frames = (uint64_t)rate * duration / 1000;
    HANDLE wo = nullptr;
    WAVEFORMATEX_ fmt = { 1, 1, rate, rate * 2, 2, 16, 0 };
    std::vector<int16_t> pcm;
    WAVEHDR_ hdr = {};
    bool playing = false;
    if (frames && frames < (uint64_t)rate * 60 && wopen && wopen(&wo, 0xFFFFFFFF /* WAVE_MAPPER */, &fmt, 0, 0, 0) == 0) {
        pcm.resize(frames);
        double ph = 0, step = 2 * 3.14159265358979 * freq / rate;
        for (uint64_t i = 0; i < frames; i++, ph += step) {
            double v = __builtin_sin(ph);
            uint64_t edge = frames - i < 220 ? frames - i : i < 220 ? i : 220;      /* 5 ms ramps: no clicks */
            pcm[i] = (int16_t)(v * 9000 * (double)edge / 220);
        }
        hdr.lpData = (char *)pcm.data(); hdr.dwBufferLength = (DWORD)(frames * 2);
        playing = prep(wo, &hdr, sizeof hdr) == 0 && write(wo, &hdr, sizeof hdr) == 0;
    }
    struct timespec ts = { (time_t)(duration / 1000), (long)(duration % 1000) * 1000000 };
    while (nanosleep(&ts, &ts) && errno == EINTR) {}
    if (wo) {
        if (playing) { for (int i = 0; i < 50 && !(__atomic_load_n(&hdr.dwFlags, __ATOMIC_ACQUIRE) & 1 /* WHDR_DONE */); i++) { struct timespec s = { 0, 2000000 }; nanosleep(&s, nullptr); } }
        reset(wo);
        if (playing) unprep(wo, &hdr, sizeof hdr);
        wclose(wo);
    }
    return TRUE;
}
TT_EXPORTS("ntdll", kernel32_ext_nt, { "RtlGetCurrentProcessorNumberEx", (void *)tt_GetCurrentProcessorNumberEx })
TT_EXPORTS("kernel32", kernel32_beep, TT_X(Beep))
