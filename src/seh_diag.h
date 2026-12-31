/*
 * Fault-safe exception diagnostic decoders shared by src/seh.cpp (x64) and src/seh32.cpp (i386).
 *
 * Every read of program memory goes through process_vm_readv(getpid(), ...) into bounded stack
 * buffers with zero heap allocation, zero locks, zero STL, and zero side effects on PAGE_GUARD:
 * safe against forged, null, unmapped, misaligned, or page-boundary pointers in both dispatch
 * tracing (TITANIA_DEBUG) and fatal unhandled exception reporting.
 */
#pragma once
#include "util/sig_entry.h"
#include "titania.h"
#include "util/pe_view.h"
#include "util/unwind_lock.h"
#include <stddef.h>
#include <stdint.h>
#include <dlfcn.h>
#include <link.h>
#include <setjmp.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <ucontext.h>
#include <unistd.h>

#define TT_EXC_DELAYLOAD_MOD_NOT_FOUND  0xC06D007Eu   /* VcppException(ERROR_SEVERITY_ERROR, ERROR_MOD_NOT_FOUND) */
#define TT_EXC_DELAYLOAD_PROC_NOT_FOUND 0xC06D007Fu   /* VcppException(ERROR_SEVERITY_ERROR, ERROR_PROC_NOT_FOUND) */
#define TT_EXC_MSVC_CXX                 0xE06D7363u
#define TT_EXC_DELPHI                   0x0EEDFADEu

/* Windows DelayLoadProc / DelayLoadInfo (delayimp.h) and DELAYLOAD_INFO (delayloadhandler.h).
 * Identical layouts on Windows x64 (72 bytes) and i386 (36 bytes); no 64-bit integer fields. */
struct tt_delay_load_proc {
    DWORD fImportByName;
    union {
        uintptr_t szProcName;
        DWORD dwOrdinal;
    };
};
struct tt_delay_load_info {
    DWORD cb;
    uintptr_t pidd;
    uintptr_t ppfn;
    uintptr_t szDll;
    tt_delay_load_proc dlp;
    uintptr_t hmodCur;
    uintptr_t pfnCur;
    DWORD dwLastError;
};

#ifdef __x86_64__
static_assert(sizeof(tt_delay_load_proc) == 16, "DelayLoadProc x64 size");
static_assert(offsetof(tt_delay_load_proc, fImportByName) == 0, "DelayLoadProc x64 fImportByName");
static_assert(offsetof(tt_delay_load_proc, szProcName) == 8, "DelayLoadProc x64 szProcName");
static_assert(offsetof(tt_delay_load_proc, dwOrdinal) == 8, "DelayLoadProc x64 dwOrdinal");
static_assert(sizeof(tt_delay_load_info) == 72, "DelayLoadInfo x64 size");
static_assert(offsetof(tt_delay_load_info, cb) == 0, "DelayLoadInfo x64 cb");
static_assert(offsetof(tt_delay_load_info, pidd) == 8, "DelayLoadInfo x64 pidd");
static_assert(offsetof(tt_delay_load_info, ppfn) == 16, "DelayLoadInfo x64 ppfn");
static_assert(offsetof(tt_delay_load_info, szDll) == 24, "DelayLoadInfo x64 szDll");
static_assert(offsetof(tt_delay_load_info, dlp) == 32, "DelayLoadInfo x64 dlp");
static_assert(offsetof(tt_delay_load_info, hmodCur) == 48, "DelayLoadInfo x64 hmodCur");
static_assert(offsetof(tt_delay_load_info, pfnCur) == 56, "DelayLoadInfo x64 pfnCur");
static_assert(offsetof(tt_delay_load_info, dwLastError) == 64, "DelayLoadInfo x64 dwLastError");
#else
static_assert(sizeof(tt_delay_load_proc) == 8, "DelayLoadProc i386 size");
static_assert(offsetof(tt_delay_load_proc, fImportByName) == 0, "DelayLoadProc i386 fImportByName");
static_assert(offsetof(tt_delay_load_proc, szProcName) == 4, "DelayLoadProc i386 szProcName");
static_assert(offsetof(tt_delay_load_proc, dwOrdinal) == 4, "DelayLoadProc i386 dwOrdinal");
static_assert(sizeof(tt_delay_load_info) == 36, "DelayLoadInfo i386 size");
static_assert(offsetof(tt_delay_load_info, cb) == 0, "DelayLoadInfo i386 cb");
static_assert(offsetof(tt_delay_load_info, pidd) == 4, "DelayLoadInfo i386 pidd");
static_assert(offsetof(tt_delay_load_info, ppfn) == 8, "DelayLoadInfo i386 ppfn");
static_assert(offsetof(tt_delay_load_info, szDll) == 12, "DelayLoadInfo i386 szDll");
static_assert(offsetof(tt_delay_load_info, dlp) == 16, "DelayLoadInfo i386 dlp");
static_assert(offsetof(tt_delay_load_info, hmodCur) == 24, "DelayLoadInfo i386 hmodCur");
static_assert(offsetof(tt_delay_load_info, pfnCur) == 28, "DelayLoadInfo i386 pfnCur");
static_assert(offsetof(tt_delay_load_info, dwLastError) == 32, "DelayLoadInfo i386 dwLastError");
#endif

/* MSVC C++ EH descriptor headers (32-bit RVAs on x64 relative to ExceptionInformation[3],
 * 32-bit absolute pointers on i386). */
struct tt_cxx_throw_info { DWORD flags, dtor, compat, cta; };
struct tt_cxx_cta_head { DWORD count, first; };
struct tt_cxx_catchable_head { DWORD flags, type_info; };
static_assert(sizeof(tt_cxx_throw_info) == 16 && offsetof(tt_cxx_throw_info, cta) == 12, "ThrowInfo layout");
static_assert(sizeof(tt_cxx_cta_head) == 8 && offsetof(tt_cxx_cta_head, first) == 4, "CatchableTypeArray layout");
static_assert(sizeof(tt_cxx_catchable_head) == 8 && offsetof(tt_cxx_catchable_head, type_info) == 4, "CatchableType layout");

static inline bool tt_seh_safe_read(uintptr_t addr, void *dst, size_t n)
{
    if (!addr || !n || addr + n < addr) return false;
    struct iovec l = { dst, n }, r = { (void *)addr, n };
    return process_vm_readv(getpid(), &l, 1, &r, 1, 0) == (ssize_t)n;
}

/* Single-call (at most 2-call across a page boundary) fault-safe read into a stack buffer. */
static inline size_t tt_seh_safe_read_partial(uintptr_t addr, void *dst, size_t cap)
{
    if (!addr || !cap) return 0;
    if (addr + cap > addr && tt_seh_safe_read(addr, dst, cap)) return cap;
    size_t rem = 4096u - (size_t)(addr & 4095u);
    if (rem < cap && addr + rem > addr && tt_seh_safe_read(addr, dst, rem)) return rem;
    return 0;
}

/* Fault-safe, page-bounded NUL-terminated ASCII string read into a stack buffer.
 * Stops at page boundaries before crossing into an unmapped page if NUL was already seen;
 * sanitizes control/non-ASCII bytes so corrupt memory cannot inject raw bytes into logs. */
static inline bool tt_seh_safe_cstr(uintptr_t addr, char *out, size_t cap)
{
    if (!out || cap < 2) return false;
    out[0] = '\0';
    if (!addr) return false;
    size_t pos = 0, limit = cap - 1;
    while (pos < limit) {
        uintptr_t cur = addr + pos;
        if (cur < addr) { out[0] = '\0'; return false; }
        size_t page_rem = 4096u - (size_t)(cur & 4095u);
        size_t chunk = limit - pos;
        if (chunk > page_rem) chunk = page_rem;
        if (chunk > 64) chunk = 64;
        char tmp[64];
        if (!tt_seh_safe_read(cur, tmp, chunk)) { out[0] = '\0'; return false; }
        for (size_t i = 0; i < chunk; i++) {
            unsigned char ch = (unsigned char)tmp[i];
            if (ch == '\0') { out[pos] = '\0'; return true; }
            out[pos++] = (ch >= 0x20 && ch < 0x7f) ? (char)ch : '?';
        }
    }
    out[pos] = '\0';
    return true;
}

/* Fault-safe, page-bounded UTF-16LE -> UTF-8 read (stack only, zero allocation). */
static inline bool tt_seh_safe_wstr(uintptr_t addr, char *out, size_t cap)
{
    if (!out || cap < 2) return false;
    out[0] = '\0';
    if (!addr) return false;
    size_t pos = 0, limit = cap - 1;
    uintptr_t cur = addr;
    while (pos < limit) {
        if (cur < addr) { out[0] = '\0'; return false; }
        size_t page_rem = 4096u - (size_t)(cur & 4095u);
        size_t nchars = page_rem >= 2 ? page_rem / 2 : 1;
        if (nchars > 32) nchars = 32;
        if (nchars > limit - pos) nchars = limit - pos;
        uint16_t tmp[32];
        if (!tt_seh_safe_read(cur, tmp, nchars * 2)) { out[0] = '\0'; return false; }
        cur += nchars * 2;
        for (size_t i = 0; i < nchars; i++) {
            uint16_t w = tmp[i];
            if (w == 0) { out[pos] = '\0'; return true; }
            if (w >= 0x20 && w < 0x7f) {
                out[pos++] = (char)w;
            } else if (w >= 0xA0 && w < 0x800) {
                if (pos + 2 > limit) { out[pos] = '\0'; return true; }
                out[pos++] = (char)(0xC0 | (w >> 6));
                out[pos++] = (char)(0x80 | (w & 0x3F));
            } else if (w >= 0x800 && !(w >= 0xD800 && w <= 0xDFFF)) {
                if (pos + 3 > limit) { out[pos] = '\0'; return true; }
                out[pos++] = (char)(0xE0 | (w >> 12));
                out[pos++] = (char)(0x80 | ((w >> 6) & 0x3F));
                out[pos++] = (char)(0x80 | (w & 0x3F));
            } else {
                out[pos++] = '?';
            }
            if (pos >= limit) { out[pos] = '\0'; return true; }
        }
    }
    out[pos] = '\0';
    return true;
}

static inline const char *tt_seh_code_name(DWORD code)
{
    switch (code) {
    case 0xC0000005u: return "STATUS_ACCESS_VIOLATION";
    case 0xC0000008u: return "STATUS_INVALID_HANDLE";
    case 0xC000001Du: return "STATUS_ILLEGAL_INSTRUCTION";
    case 0xC0000025u: return "STATUS_NONCONTINUABLE_EXCEPTION";
    case 0xC0000026u: return "STATUS_INVALID_DISPOSITION";
    case 0xC0000028u: return "STATUS_BAD_STACK";
    case 0xC000008Cu: return "STATUS_ARRAY_BOUNDS_EXCEEDED";
    case 0xC000008Eu: return "STATUS_FLOAT_DIVIDE_BY_ZERO";
    case 0xC0000090u: return "STATUS_FLOAT_INVALID_OPERATION";
    case 0xC0000094u: return "STATUS_INTEGER_DIVIDE_BY_ZERO";
    case 0xC0000095u: return "STATUS_INTEGER_OVERFLOW";
    case 0xC0000096u: return "STATUS_PRIVILEGED_INSTRUCTION";
    case 0xC00000FDu: return "STATUS_STACK_OVERFLOW";
    case 0xC0000135u: return "STATUS_DLL_NOT_FOUND";
    case 0xC0000138u: return "STATUS_ORDINAL_NOT_FOUND";
    case 0xC0000139u: return "STATUS_ENTRYPOINT_NOT_FOUND";
    case 0xC0000374u: return "STATUS_HEAP_CORRUPTION";
    case 0xC0000409u: return "STATUS_STACK_BUFFER_OVERRUN";
    case TT_EXC_DELAYLOAD_MOD_NOT_FOUND:  return "VcppException(ERROR_MOD_NOT_FOUND)";
    case TT_EXC_DELAYLOAD_PROC_NOT_FOUND: return "VcppException(ERROR_PROC_NOT_FOUND)";
    case 0xE0434352u: return "CLR_EXCEPTION";
    case TT_EXC_MSVC_CXX: return "MSVC_CXX_EXCEPTION";
    case TT_EXC_DELPHI: return "DELPHI_EXCEPTION";
    case 0x80000003u: return "STATUS_BREAKPOINT";
    default: return nullptr;
    }
}

static inline void tt_seh_log_delayload(const EXCEPTION_RECORD *rec)
{
    const char *kind = rec->ExceptionCode == TT_EXC_DELAYLOAD_MOD_NOT_FOUND
                       ? "module not found" : "proc not found";
    if (rec->NumberParameters < 1) {
        tt_log("  delay-load failure (%s): <no DelayLoadInfo>\n", kind);
        return;
    }
    uintptr_t info_addr = (uintptr_t)rec->ExceptionInformation[0];
    if (!info_addr) {
        tt_log("  delay-load failure (%s): <null DelayLoadInfo>\n", kind);
        return;
    }
    DWORD cb = 0;
    if (!tt_seh_safe_read(info_addr, &cb, sizeof cb)) {
        tt_log("  delay-load failure (%s): <unreadable DelayLoadInfo>\n", kind);
        return;
    }
    if (cb < sizeof(tt_delay_load_info) || cb > 4096) {
        tt_log("  delay-load failure (%s): <invalid DelayLoadInfo cb=%u>\n", kind, (unsigned)cb);
        return;
    }
    tt_delay_load_info dli = {};
    if (!tt_seh_safe_read(info_addr, &dli, sizeof dli)) {
        tt_log("  delay-load failure (%s): <unreadable DelayLoadInfo>\n", kind);
        return;
    }
    char dll[256];
    const char *dll_s;
    if (!dli.szDll) dll_s = "<null>";
    else if (!tt_seh_safe_cstr(dli.szDll, dll, sizeof dll)) dll_s = "<unreadable>";
    else if (!dll[0]) dll_s = "<empty>";
    else dll_s = dll;

    char proc[256];
    const char *proc_s = nullptr;
    if (dli.dlp.fImportByName) {
        if (!dli.dlp.szProcName) proc_s = "<null>";
        else if (!tt_seh_safe_cstr(dli.dlp.szProcName, proc, sizeof proc)) proc_s = "<unreadable>";
        else if (!proc[0]) proc_s = "<empty>";
        else proc_s = proc;
    } else if (dli.dlp.dwOrdinal != 0 || rec->ExceptionCode == TT_EXC_DELAYLOAD_PROC_NOT_FOUND) {
        snprintf(proc, sizeof proc, "#%u", (unsigned)dli.dlp.dwOrdinal);
        proc_s = proc;
    }

    if (proc_s)
        tt_log("  delay-load failure (%s): %s!%s (err=%u)\n", kind, dll_s, proc_s, (unsigned)dli.dwLastError);
    else
        tt_log("  delay-load failure (%s): %s (err=%u)\n", kind, dll_s, (unsigned)dli.dwLastError);
}

static inline void tt_seh_log_msvc_cxx(const EXCEPTION_RECORD *rec)
{
#ifdef __x86_64__
    if (rec->NumberParameters < 4 || !rec->ExceptionInformation[2] || !rec->ExceptionInformation[3]) return;
    uintptr_t base = (uintptr_t)rec->ExceptionInformation[3];
#else
    if (rec->NumberParameters < 3 || !rec->ExceptionInformation[2]) return;
    uintptr_t base = 0;
#endif
    tt_cxx_throw_info ti = {};
    if (!tt_seh_safe_read((uintptr_t)rec->ExceptionInformation[2], &ti, sizeof ti)) return;
    char name[256] = "?";
    if (ti.cta) {
        uintptr_t cta_addr = base + (uintptr_t)ti.cta;
        tt_cxx_cta_head cta = {};
        if (cta_addr >= base && tt_seh_safe_read(cta_addr, &cta, sizeof cta) && cta.count > 0 && cta.first) {
            uintptr_t ct_addr = base + (uintptr_t)cta.first;
            tt_cxx_catchable_head ct = {};
            if (ct_addr >= base && tt_seh_safe_read(ct_addr, &ct, sizeof ct) && ct.type_info) {
                uintptr_t td_addr = base + (uintptr_t)ct.type_info;
                uintptr_t td_name = td_addr + 2 * sizeof(uintptr_t);
                if (td_addr >= base && td_name > td_addr) {
                    if (!tt_seh_safe_cstr(td_name, name, sizeof name) || !name[0]) {
                        name[0] = '?';
                        name[1] = '\0';
                    }
                }
            }
        }
    }
    char what[256] = "";
    uintptr_t obj = (uintptr_t)rec->ExceptionInformation[1];
    if (obj && strstr(name, "exception")) {
        uintptr_t what_ptr = 0;
        if (obj + sizeof(uintptr_t) > obj &&
            tt_seh_safe_read(obj + sizeof(uintptr_t), &what_ptr, sizeof what_ptr) && what_ptr) {
            tt_seh_safe_cstr(what_ptr, what, sizeof what);
        }
    }
    tt_log("  C++ exception %s%s%s\n", name, what[0] ? ": " : "", what);
}

static inline void tt_seh_log_delphi(const EXCEPTION_RECORD *rec)
{
    if (rec->NumberParameters < 2 || !rec->ExceptionInformation[1]) return;
    uintptr_t obj = (uintptr_t)rec->ExceptionInformation[1];
    uintptr_t msg_ptr = 0;
    if (obj + sizeof(uintptr_t) <= obj ||
        !tt_seh_safe_read(obj + sizeof(uintptr_t), &msg_ptr, sizeof msg_ptr) || !msg_ptr) return;
    char msg[256];
    if (tt_seh_safe_wstr(msg_ptr, msg, sizeof msg) && msg[0])
        tt_log("  Delphi exception: %s\n", msg);
}

/* A crash handler that retries the faulting code raises the same exception forever (191 MB of log), an anti-tamper
 * ring cycles through several #UD sites (aoe3de_s.exe: 9 sites, 95 MB in 16 s; RelicCardinal.exe: 3,075 sites,
 * 795 MB): per thread, the last TT_EXC_SLOTS exceptions (code and address) are counted, and each ExceptionCode is
 * also burst-capped at TT_EXC_CODE_SHOWN logs per quiet second across all sites. Each site is logged TT_EXC_SHOWN
 * times, then only as a count at powers of two, and in all once it goes quiet for a second or leaves the table (the
 * least recently seen goes); once a code hits TT_EXC_CODE_SHOWN in a second across multiple sites, further dispatches
 * of that code emit only power-of-two summaries and a flush total. The dispatch and unwind walk lines of a suppressed
 * repeat go too (tt_exc_suppressed; bug: 85 MB of "p1"/"p2" lines). */
enum { TT_EXC_SHOWN = 8, TT_EXC_SLOTS = 64, TT_EXC_CODE_SHOWN = 32, TT_EXC_CODE_SLOTS = 8 };
static constexpr uint64_t TT_EXC_QUIET_NS = 1000000000;
struct tt_exc_seen_t { DWORD code; void *addr; uint64_t repeats, last_ns; };       /* last_ns 0: free */
struct tt_exc_code_t { DWORD code; uint32_t unique_sites; uint64_t count, suppressed, last_ns; }; /* last_ns 0: free */
inline thread_local tt_exc_seen_t tt_exc_seen[TT_EXC_SLOTS];   /* (zero-initialised: no TLS init guard, signal-handler safe) */
inline thread_local tt_exc_code_t tt_exc_code[TT_EXC_CODE_SLOTS];
inline thread_local uint8_t tt_exc_seen_n;                     /* high-water mark of occupied tt_exc_seen slots */
inline thread_local uint8_t tt_exc_last_idx;                   /* MRU tt_exc_seen slot for O(1) burst suppression */
inline thread_local uint8_t tt_exc_last_code_idx;              /* MRU tt_exc_code slot for O(1) multi-site burst suppression */
inline uint64_t tt_exc_now_ns()
{
    timespec t; clock_gettime(CLOCK_MONOTONIC_COARSE, &t);
    return (uint64_t)t.tv_sec * 1000000000u + (uint64_t)t.tv_nsec + 1;
}
inline tt_exc_seen_t *tt_exc_find(const EXCEPTION_RECORD *rec)
{
    if (tt_exc_seen_n) {
        tt_exc_seen_t &mru = tt_exc_seen[tt_exc_last_idx];
        if (mru.last_ns && mru.code == rec->ExceptionCode && mru.addr == rec->ExceptionAddress) return &mru;
    }
    for (uint8_t i = 0; i < tt_exc_seen_n; i++) {
        tt_exc_seen_t &e = tt_exc_seen[i];
        if (e.last_ns && e.code == rec->ExceptionCode && e.addr == rec->ExceptionAddress) {
            tt_exc_last_idx = i;
            return &e;
        }
    }
    return nullptr;
}
inline tt_exc_code_t *tt_exc_find_code(DWORD code)
{
    for (tt_exc_code_t &c : tt_exc_code)
        if (c.last_ns && c.code == code) return &c;
    return nullptr;
}
static __attribute__((noinline, cold)) bool tt_exc_log_this_slow(const EXCEPTION_RECORD *rec)
{
    uint64_t now = tt_exc_now_ns();
    /* Fast path: once an ExceptionCode has hit burst-cap suppression across >= TT_EXC_CODE_SHOWN
     * distinct sites (e.g. Aion 2 INT3 / AoE4 #UD floods), suppress directly without scanning all 64
     * per-site tt_exc_seen slots. Small rings (<= 9 sites, e.g. AoE3 #UD) stay on the per-site path. */
    tt_exc_code_t *c = tt_exc_find_code(rec->ExceptionCode);
    if (__builtin_expect(c != nullptr && c->count >= TT_EXC_CODE_SHOWN &&
                         c->unique_sites >= TT_EXC_CODE_SHOWN && now - c->last_ns < TT_EXC_QUIET_NS, 0)) {
        tt_exc_last_code_idx = (uint8_t)(c - tt_exc_code);
        c->last_ns = now;
        uint64_t s = ++c->suppressed;
        if (__builtin_expect(!(s & (s - 1)), 0))
            tt_log("exception %#x repeated %llu times across multiple sites (suppressed)\n", c->code, (unsigned long long)s);
        return false;
    }
    tt_exc_seen_t *e = tt_exc_find(rec);
    bool new_site = (!e || now - e->last_ns >= TT_EXC_QUIET_NS);
    if (e && !new_site) {
        e->last_ns = now;
        uint64_t n = ++e->repeats;
        if (n >= TT_EXC_SHOWN) {
            if (!(n & (n - 1)))
                tt_log("exception %#x at %p repeated %llu times (identical lines suppressed)\n", e->code, e->addr, (unsigned long long)n);
            return false;
        }
    }
    if (c && now - c->last_ns < TT_EXC_QUIET_NS) {
        tt_exc_last_code_idx = (uint8_t)(c - tt_exc_code);
        c->last_ns = now;
        if (new_site && c->unique_sites < TT_EXC_CODE_SHOWN) c->unique_sites++;
        if (c->count >= TT_EXC_CODE_SHOWN) {
            uint64_t s = ++c->suppressed;
            if (!(s & (s - 1)))
                tt_log("exception %#x repeated %llu times across multiple sites (suppressed)\n", c->code, (unsigned long long)s);
            return false;
        }
        c->count++;
    } else {
        if (!c) {   /* a free slot, else the least recently seen */
            c = &tt_exc_code[0];
            for (tt_exc_code_t &x : tt_exc_code) if (x.last_ns < c->last_ns) c = &x;
        }
        if (c->suppressed)
            tt_log("exception %#x repeated %llu times across multiple sites in all\n", c->code, (unsigned long long)c->suppressed);
        *c = { rec->ExceptionCode, 1u, 1, 0, now };
        tt_exc_last_code_idx = (uint8_t)(c - tt_exc_code);
    }
    if (new_site) {
        if (!e) {   /* a free slot, else the least recently seen */
            if (tt_exc_seen_n < TT_EXC_SLOTS) {
                e = &tt_exc_seen[tt_exc_seen_n++];
            } else {
                e = &tt_exc_seen[0];
                for (tt_exc_seen_t &x : tt_exc_seen) if (x.last_ns < e->last_ns) e = &x;
            }
        }
        if (e->repeats >= TT_EXC_SHOWN)
            tt_log("exception %#x at %p repeated %llu times in all\n", e->code, e->addr, (unsigned long long)e->repeats);
        *e = { rec->ExceptionCode, rec->ExceptionAddress, 0, now };
        tt_exc_last_idx = (uint8_t)(e - tt_exc_seen);
    }
    return true;
}
inline bool tt_exc_log_this(const EXCEPTION_RECORD *rec)
{
    if (__builtin_expect(tt_exc_seen_n != 0, 1)) {
        tt_exc_seen_t &e = tt_exc_seen[tt_exc_last_idx];
        if (__builtin_expect(e.last_ns != 0 && e.code == rec->ExceptionCode &&
                             e.addr == rec->ExceptionAddress && e.repeats >= TT_EXC_SHOWN, 1)) {
            uint64_t n = e.repeats + 1;
            if (__builtin_expect((n & 63u) != 0, 1)) {
                e.repeats = n;
                if (__builtin_expect((n & (n - 1)) == 0, 0))
                    tt_log("exception %#x at %p repeated %llu times (identical lines suppressed)\n",
                           e.code, e.addr, (unsigned long long)n);
                return false;
            }
            uint64_t now = tt_exc_now_ns();
            if (__builtin_expect(now - e.last_ns < TT_EXC_QUIET_NS, 1)) {
                e.last_ns = now;
                e.repeats = n;
                if (__builtin_expect((n & (n - 1)) == 0, 0))
                    tt_log("exception %#x at %p repeated %llu times (identical lines suppressed)\n",
                           e.code, e.addr, (unsigned long long)n);
                return false;
            }
        }
        /* Multi-site burst-suppressed ExceptionCode fast path:
         * - Large floods (>= TT_EXC_CODE_SHOWN sites, e.g. AoE4 #UD): O(1) suppression on c.
         * - Small rings (< TT_EXC_CODE_SHOWN sites, e.g. Aion 2 7-PC INT3 / AoE3 9-PC #UD): once a site's
         *   repeats >= TT_EXC_SHOWN, suppress inline per-site with coarse clock refresh (preserving per-site
         *   power-of-two summaries while avoiding tt_exc_log_this_slow & 63/64 clock_gettime calls). */
        tt_exc_code_t &c = tt_exc_code[tt_exc_last_code_idx];
        if (__builtin_expect(c.last_ns != 0 && c.code == rec->ExceptionCode && c.count >= TT_EXC_CODE_SHOWN, 1)) {
            if (c.unique_sites >= TT_EXC_CODE_SHOWN) {
                uint64_t s = c.suppressed + 1;
                if (__builtin_expect((s & 63u) != 0, 1)) {
                    c.suppressed = s;
                    if (__builtin_expect((s & (s - 1)) == 0, 0))
                        tt_log("exception %#x repeated %llu times across multiple sites (suppressed)\n",
                               c.code, (unsigned long long)s);
                    return false;
                }
                uint64_t now = tt_exc_now_ns();
                if (__builtin_expect(now - c.last_ns < TT_EXC_QUIET_NS, 1)) {
                    c.last_ns = now;
                    c.suppressed = s;
                    if (__builtin_expect((s & (s - 1)) == 0, 0))
                        tt_log("exception %#x repeated %llu times across multiple sites (suppressed)\n",
                               c.code, (unsigned long long)s);
                    return false;
                }
            } else if (tt_exc_seen_t *se = tt_exc_find(rec); se && se->repeats >= TT_EXC_SHOWN) {
                uint64_t n = se->repeats + 1;
                if (__builtin_expect((n & 63u) != 0, 1)) {
                    se->repeats = n;
                    if (__builtin_expect((n & (n - 1)) == 0, 0))
                        tt_log("exception %#x at %p repeated %llu times (identical lines suppressed)\n",
                               se->code, se->addr, (unsigned long long)n);
                    return false;
                }
                uint64_t now = tt_exc_now_ns();
                if (__builtin_expect(now - se->last_ns < TT_EXC_QUIET_NS, 1)) {
                    se->last_ns = now;
                    c.last_ns = now;
                    se->repeats = n;
                    if (__builtin_expect((n & (n - 1)) == 0, 0))
                        tt_log("exception %#x at %p repeated %llu times (identical lines suppressed)\n",
                               se->code, se->addr, (unsigned long long)n);
                    return false;
                }
            }
        }
    }
    return tt_exc_log_this_slow(rec);
}
/* ahead = 1: asked before tt_exc_log_this counts this exception (a fault handler's own lines) */
inline bool tt_exc_suppressed(const EXCEPTION_RECORD *rec, unsigned ahead = 0)
{
    if (!rec) return false;
    uint64_t now = 0;
    if (const tt_exc_code_t *c = tt_exc_find_code(rec->ExceptionCode)) {
        if (c->count >= TT_EXC_CODE_SHOWN) {
            if (!ahead) { if (c->suppressed != 0) return true; }
            else {
                now = tt_exc_now_ns();
                if (now - c->last_ns < TT_EXC_QUIET_NS) return true;
            }
        }
    }
    if (const tt_exc_seen_t *e = tt_exc_find(rec)) {
        if (e->repeats + ahead >= TT_EXC_SHOWN) {
            if (!ahead) return true;
            if (!now) now = tt_exc_now_ns();
            if (now - e->last_ns < TT_EXC_QUIET_NS) return true;
        }
    }
    return false;
}
inline void tt_exc_flush(void)
{
    for (uint8_t i = 0; i < tt_exc_seen_n; i++) {
        tt_exc_seen_t &e = tt_exc_seen[i];
        if (e.last_ns && e.repeats >= TT_EXC_SHOWN)
            tt_log("exception %#x at %p repeated %llu times in all\n", e.code, e.addr, (unsigned long long)e.repeats);
        e.repeats = 0;
        e.last_ns = 0;
    }
    tt_exc_seen_n = 0;
    tt_exc_last_idx = 0;
    tt_exc_last_code_idx = 0;
    for (tt_exc_code_t &c : tt_exc_code) {
        if (c.last_ns && c.suppressed)
            tt_log("exception %#x repeated %llu times across multiple sites in all\n", c.code, (unsigned long long)c.suppressed);
        c.unique_sites = 0;
        c.count = 0;
        c.suppressed = 0;
        c.last_ns = 0;
    }
}

/* TITANIA_DEBUG=2: the bytes an illegal- or privileged-instruction fault stopped at, to tell a deliberate trap (ud2,
 * anti-tamper) from an instruction the host refuses that Windows would run. Bug: Black Ops 4's #UD sites were opaque.
 * Read without faulting (not tt_peek_u8: its fault path consumes a PAGE_GUARD the program set), up to the page end
 * when the next page is not readable */
static inline void tt_seh_log_code(const void *pc)
{
    uint8_t b[16];
    size_t n = sizeof b, rem = 4096 - ((uintptr_t)pc & 4095);
    if (!tt_seh_safe_read((uintptr_t)pc, b, n)) n = rem < n && tt_seh_safe_read((uintptr_t)pc, b, rem) ? rem : 0;
    char hx[sizeof b * 3 + 1] = "";
    for (size_t i = 0; i < n; i++) snprintf(hx + i * 3, 4, " %02x", b[i]);
    tt_log("  code:%s\n", n ? hx : " (unreadable)");
}

static inline void tt_seh_log_details(const EXCEPTION_RECORD *rec)
{
    if (!rec) return;
    if ((rec->ExceptionCode == 0xC000001Du /* STATUS_ILLEGAL_INSTRUCTION */ ||
         rec->ExceptionCode == 0xC0000096u /* STATUS_PRIVILEGED_INSTRUCTION */) && tt_debug >= 2)
        tt_seh_log_code(rec->ExceptionAddress);
    else if (rec->ExceptionCode == TT_EXC_DELAYLOAD_MOD_NOT_FOUND ||
        rec->ExceptionCode == TT_EXC_DELAYLOAD_PROC_NOT_FOUND)
        tt_seh_log_delayload(rec);
    else if (rec->ExceptionCode == TT_EXC_MSVC_CXX)
        tt_seh_log_msvc_cxx(rec);
    else if (rec->ExceptionCode == TT_EXC_DELPHI)
        tt_seh_log_delphi(rec);
}

/* SIGTRAP: a single step (EXCEPTION_SINGLE_STEP, reported after the instruction) or a breakpoint? By the trap, as
 * Windows: #DB is the trap flag, a debug register (perf's TRAP_PERF here) or ICEBP (F1), which Linux reports with
 * si_code TRAP_BRKPT and trap number 1 (bug: read as int3, STATUS_BREAKPOINT one byte back); #BP (int3) comes with
 * SI_KERNEL. The trap number alone does not do: a perf signal carries the thread's last one. */
static inline bool tt_trap_single_step(int si_code, long trapno)
{
    return si_code == 2 /* TRAP_TRACE */ || si_code == 4 /* TRAP_HWBKPT */ || si_code == 6 /* TRAP_PERF */
        || (si_code == 1 /* TRAP_BRKPT */ && trapno == 1);
}
/* The trap flag in the runtime's own code: it stays, so that the step is reported when the program's code is there again, behind the
 * call or in a callback (bug: it went off, and a program that traces itself saw nothing behind its first call of an API; Windows
 * reports the steps inside its DLLs, too). shortcut: at most 2^17 instructions, 0.7 s (measured, x64); a longer call ends the trace.
 * Not into a system call that blocks SIGTRAP: with that blocked, the next step ends the process. */
inline __thread unsigned tt_host_steps;
/* The handlers of a raised exception start without the trap flag, as those of a fault do; the CONTEXT keeps it */
static inline void tt_step_raise(void)
{
    if (__builtin_expect(tt_host_steps == 0, 1)) return;
    tt_host_steps = 0;
#ifdef __x86_64__
    __builtin_ia32_writeeflags_u64(__builtin_ia32_readeflags_u64() & ~0x100ull);
#else
    __builtin_ia32_writeeflags_u32(__builtin_ia32_readeflags_u32() & ~0x100u);
#endif
}
static inline bool tt_step_host(uintptr_t pc, const greg_t *g)
{
    uint16_t insn = 0;
    if (++tt_host_steps >= 1u << 17 || !tt_peek_u16((const void *)pc, &insn)) { tt_host_steps = 0; return false; }
    if (__builtin_expect(insn != 0x050F /* syscall */ && insn != 0x340F /* sysenter */ && insn != 0x80CD /* int 80h */, 1)) return true;
#ifdef __x86_64__
    const bool mask = g[REG_RAX] == SYS_rt_sigprocmask;
    const long how = (long)g[REG_RDI]; const uint32_t *const set = (const uint32_t *)g[REG_RSI];
#else
    const bool mask = g[REG_EAX] == SYS_rt_sigprocmask || g[REG_EAX] == SYS_sigprocmask;
    const long how = (long)g[REG_EBX]; const uint32_t *const set = (const uint32_t *)g[REG_ECX];
#endif
    if (mask && how != SIG_UNBLOCK && set && (*set >> (SIGTRAP - 1) & 1)) { tt_host_steps = 0; return false; }
    return true;
}
/* A data breakpoint of the program that the runtime's own code touches: nobody is told (the code runs on). With TITANIA_TEST_HOOKS=1
 * the program is, as for a system DLL on Windows, so that a test can change a value between two reads (test_locked_reads_1440) */
extern bool tt_test_hooks;   /* loader_builtin.cpp: read once at the start */
static inline bool tt_dr_hit_told(int si_code) { return tt_test_hooks && si_code == 6 /* TRAP_PERF */ && !tt_nosuspend; }
/* "int n" in the program's code that Windows gives a meaning (the #GP's error code names the gate: n << 3 | 2; values
 * as Wine's ntdll exception tests record them from Windows):
 *  - int 2c, an assertion: STATUS_ASSERTION_FAILURE at the instruction, no parameters;
 *  - int 2d, the debug service: STATUS_BREAKPOINT with one parameter, rax; the kernel skips the instruction and
 *    the byte after it (ExceptionAddress, 3 bytes on) and then backs the context up by one as for every breakpoint
 *    (2 bytes on: continuing runs that byte, with a debugger attached it would be skipped). In 64-bit code the
 *    print and symbol services (rax 1, 3, 4, 5) raise nothing and go on 3 bytes on; 32-bit code on 64-bit Windows
 *    gets the breakpoint for every value.
 * The offsets count from the instruction's CD byte: prefixes before it (66, F3 ...) are skipped by a fault-safe
 * scan from pc, the faulting instruction's start.
 * int 29 (__fastfail) and int 2e (a system call) are the handlers' own; any other n stays the access violation. */
struct tt_soft_int { DWORD code; DWORD nparams; int addr_off, ip_off; bool skip; };
static inline bool tt_soft_int_decode(unsigned long err, uint64_t ax, bool code64, const uint8_t *pc, tt_soft_int *o)
{
    if ((err & 7) != 2) return false;
    if (err >> 3 == 0x2C) *o = { 0xC0000420u /* STATUS_ASSERTION_FAILURE */, 0, 0, 0, false };
    else if (err >> 3 != 0x2D) return false;
    else if (code64 && (ax == 1 || ax == 3 || ax == 4 || ax == 5)) *o = { 0, 0, 0, 3, true };
    else *o = { 0x80000003u /* STATUS_BREAKPOINT */, 1, 3, 2, false };
    /* the instruction must be there: a SIGSEGV the kernel forces without a trap carries the thread's last trap
     * number and error code */
    uint8_t b, v;
    for (int n = 0; n < 14 && tt_peek_u8(pc + n, &b); n++)
        if (b == 0xCD) {
            if (!tt_peek_u8(pc + n + 1, &v) || v != (err >> 3)) return false;
            o->addr_off += n; o->ip_off += n;
            return true;
        }
    return false;
}
#ifdef __x86_64__
static constexpr uint8_t tt_insn_reg[16] = { REG_RAX, REG_RCX, REG_RDX, REG_RBX, REG_RSP, REG_RBP, REG_RSI, REG_RDI, REG_R8, REG_R9, REG_R10, REG_R11, REG_R12, REG_R13, REG_R14, REG_R15 };
#else
static constexpr uint8_t tt_insn_reg[8] = { REG_EAX, REG_ECX, REG_EDX, REG_EBX, REG_ESP, REG_EBP, REG_ESI, REG_EDI };
#endif
/* the memory operand of an instruction whose ModRM byte is at p: its address without a segment (after: of the next instruction),
 * the register it starts from (in gregs; -1: none) and how long its displacement is; p goes to that. false: a register */
static inline bool tt_insn_mem(const uint8_t *&p, uint8_t rex, const greg_t *g, uintptr_t after, uintptr_t *ea, int *base, unsigned *disp)
{
    const uint8_t m = *p++, mod = m >> 6, rm = m & 7;
    if (mod == 3) return false;
    *disp = mod == 1 ? 1 : mod == 2 ? 4 : 0;
    *base = tt_insn_reg[rm | ((rex & 1) << 3)];
    *ea = 0;
    if (rm == 4) {
        const uint8_t sib = *p++, x = ((sib >> 3) & 7) | ((rex & 2) << 2);
        if (x != 4) *ea = (uintptr_t)g[tt_insn_reg[x]] << (sib >> 6);
        *base = tt_insn_reg[(sib & 7) | ((rex & 1) << 3)];
        if (mod == 0 && (sib & 7) == 5) { *disp = 4; *base = -1; }
    } else if (mod == 0 && rm == 5) { *disp = 4; *base = -1; *ea = TT_64 ? after : 0; }
    if (*base >= 0) *ea += (uintptr_t)g[*base];
    int32_t d = 0;
    if (*disp == 1) d = (int8_t)*p; else if (*disp == 4) memcpy(&d, p, 4);
    *ea += (uintptr_t)(intptr_t)d;
    return true;
}
/* The host's instruction at pc faulted at an address computed from what the program had stored over the two copies of the thread
 * pointer (now; util/sig_entry.h): its register with the right one instead, and once more. From the first copy come the addresses
 * of thread-local variables, below it; the second is libc's own record of the thread, that and above. tp in now: not overwritten.
 * shortcut: this instruction's register only, at the first signal after the store, and a stored value that points at readable memory
 * does not fault. The watchpoint (x64) sees every store before host code runs; without one add a check if a program needs it. */
static inline bool tt_tls_address_back(const uint8_t *pc, greg_t *g, const uintptr_t now[2], uintptr_t tp)
{
    const uint8_t *p = pc;
    uint8_t rex = 0;
    while (*p == 0x66 || *p == 0x67 || *p == 0xF0 || *p == 0xF2 || *p == 0xF3 || *p == 0x3E || *p == 0x2E) p++;
    if (*p == 0x64 || *p == 0x65) return false;
    if (*p == 0xC5) { rex = (p[1] & 0x80) ? 0 : 4; p += 3; }
    else if (*p == 0xC4) { rex = (uint8_t)~p[1] >> 5; p += 4; }
    else {
        if (TT_64 && (*p & 0xF0) == 0x40) rex = *p++;
        if (*p++ == 0x0F && (*p++ & 0xFD) == 0x38) p++;
    }
    uintptr_t ea;
    int base;
    unsigned disp;
    if (!tt_insn_mem(p, rex, g, 0, &ea, &base, &disp) || base < 0) return false;
    const uintptr_t from = (uintptr_t)g[base];
    if (now[0] != tp && now[0] - ea - 1 < 0x10000 && now[0] - from < 0x10000) { g[base] += (greg_t)(tp - now[0]); return true; }
    if (now[1] != tp && ea - now[1] < 0x1000 && from - now[1] < 0x1000) { g[base] += (greg_t)(tp - now[1]); return true; }
    return false;
}
/* "mov fs, r/m16", "pop fs" with selector 53h, what Windows has in FS and any program may load (recorded:
 * q1440.fs.mov_53.*; GS too, and DS and ES in 64-bit code). Linux cannot: #GP, error code 50h (bug: an access violation). The
 * length of that instruction, and what it pops; 0: another one. The registers stay as they are, which is what Windows makes of
 * them (FS: base 0 in 64-bit code, where the program's next API call would lose the host's thread data for it; the TEB in
 * 32-bit code). Fault-safe. */
static inline unsigned tt_selector_53_insn(const uint8_t *pc, bool code64, unsigned *popped, unsigned *reg)
{
    uint8_t b = 0, m = 0, sib = 0;
    unsigned n = 0;
    bool op16 = false;
    for (;; n++) {
        if (n >= 14 || !tt_peek_u8(pc + n, &b)) return 0;
        op16 |= b == 0x66;
        if (b != 0x66 && (b != 0x67 || !code64) && b != 0x2E && b != 0x36 && b != 0x3E && b != 0x26 && b != 0x64 && b != 0x65 &&
            b != 0xF2 && b != 0xF3 && !(code64 && (b & 0xF0) == 0x40)) break;
    }
    if (!tt_peek_u8(pc + n + 1, &m)) return 0;
    *reg = (m >> 3) & 7;
    *popped = 0;
    n += 2;
    if (b == 0x0F && (m == 0xA1 || m == 0xA9)) { *popped = op16 ? 2 : code64 ? 8 : 4; return n; }   /* (their bits 3-5 are 4 and 5 too) */
    if (b != 0x8E || (*reg != 4 && *reg != 5 && (!code64 || (*reg != 0 && *reg != 3)))) return 0;
    unsigned mod = m >> 6, rm = m & 7;
    if (mod == 3) return n;
    if (rm == 4 && !tt_peek_u8(pc + n++, &sib)) return 0;
    return n + (mod == 1 ? 1 : mod == 2 || rm == 5 || (rm == 4 && (sib & 7) == 5) ? 4 : 0);
}
/* #OF and #BR, SIGSEGV with the trap number on Linux: Windows' code, or 0 when the instruction is not there (the
 * stale trap number of a forced signal, above). pc: after "into" / "int 4" (a trap), at "bound" (a fault; 32-bit
 * code only: in 64-bit code 62 is the EVEX prefix and nothing raises #BR). */
static inline DWORD tt_trap_of_br(long trapno, const uint8_t *pc)
{
    uint8_t a, b;
    if (trapno == 4 && tt_peek_u8(pc - 1, &b) && (b == 0xCE || (b == 0x04 && tt_peek_u8(pc - 2, &a) && a == 0xCD)))
        return 0xC0000095u;   /* STATUS_INTEGER_OVERFLOW */
    if (!TT_64 && trapno == 5 && tt_peek_u8(pc, &b) && b == 0x62) return 0xC000008Cu;   /* STATUS_ARRAY_BOUNDS_EXCEEDED */
    return 0;
}

/* A #GP with error code 0 at pc: is the instruction there one that only ring 0 may execute? Windows raises
 * STATUS_PRIVILEGED_INSTRUCTION (no parameters) for those, STATUS_ACCESS_VIOLATION { 0, ~0 } for the other causes (a
 * non-canonical address, a segment limit). Anti-tamper code executes "mov rax, dr0", "hlt", "in" on purpose and
 * waits for exactly that code. Fault-safe (tt_peek_u8) and async-signal-safe: called from the fault handlers. */
static inline bool tt_gp_privileged_insn(const uint8_t *pc)
{
    uint8_t b = 0, m = 0;
    int n = 0;
    for (;; n++) {   /* legacy prefixes and, x64, REX in any number and order (an instruction has at most 15 bytes) */
        if (n >= 14 || !tt_peek_u8(pc + n, &b)) return false;
#ifdef __x86_64__
        if ((b & 0xF0) == 0x40) continue;
#endif
        if (b != 0x66 && b != 0x67 && b != 0x2E && b != 0x36 && b != 0x3E && b != 0x26 && b != 0x64 && b != 0x65 &&
            b != 0xF0 && b != 0xF2 && b != 0xF3) break;
    }
    if (b == 0xF4 || b == 0xFA || b == 0xFB) return true;                 /* hlt, cli, sti */
    if ((b >= 0x6C && b <= 0x6F) || (b >= 0xE4 && b <= 0xE7) || (b >= 0xEC && b <= 0xEF)) return true;   /* ins/outs, in/out */
    if (b != 0x0F || !tt_peek_u8(pc + n + 1, &b)) return false;
    if (b == 0x06 || b == 0x07 || b == 0x08 || b == 0x09 || (b >= 0x20 && b <= 0x23) || b == 0x30 || b == 0x32 || b == 0x33 || b == 0x35)
        return true;   /* clts, sysret, invd, wbinvd, mov to/from CRn/DRn, wrmsr, rdmsr, rdpmc, sysexit */
    if (b != 0x00 && b != 0x01 && b != 0x38 && b != 0xC7) return false;
    if (!tt_peek_u8(pc + n + 2, &m)) return false;
    if (b == 0x38) return m == 0x82;                                      /* invpcid */
    unsigned reg = (m >> 3) & 7;
    if (b == 0xC7) return (m & 0xC0) != 0xC0 && (reg == 3 || reg == 5);   /* xrstors, xsaves */
    if (b == 0x00) return reg == 2 || reg == 3;                           /* lldt, ltr */
    if ((m & 0xC0) != 0xC0) return reg == 2 || reg == 3 || reg == 6 || reg == 7;   /* lgdt, lidt, lmsw, invlpg */
    /* lmsw reg, swapgs; AMD: vmrun, vmload, vmsave, stgi, clgi, skinit, invlpga (not vmmcall, D9), invlpgb/
     * rmpadjust/rmpupdate, tlbsync/psmash/pvalidate. (Not listed: xsetbv, D1, recorded as an access violation.) */
    return reg == 6 || m == 0xF8 || (m >= 0xD8 && m <= 0xDF && m != 0xD9) || m >= 0xFE;
}

/* A fault of host code that Windows has inside its DLLs, too, for the program's handlers: a memory fault, and a floating-point
 * exception, which only a program that unmasked it gets (bug: sqrt(-1) ended it). Not an integer division by zero: the runtime's bug. */
static inline bool tt_program_fault(int sig, const siginfo_t *si)
{
    return sig == SIGSEGV || sig == SIGBUS || (sig == SIGFPE && si->si_code >= FPE_FLTDIV && si->si_code <= FPE_FLTINV);
}
/* A page of a file view that the host cannot read or write (a disk error, a full disk, a file that became shorter): STATUS_IN_PAGE_ERROR, with
 * a third value, tt_in_page_status.
 * What the program has not committed there, or this thread's own lock of the memory table held: an access violation, as before */
extern "C" int tt_vm_program_prot(const void *addr);   /* kernel32_vm.cpp */
static inline bool tt_in_page_error(const siginfo_t *si) { return si->si_code == BUS_ADRERR && tt_vm_program_prot(si->si_addr) > 1 /* PAGE_NOACCESS */; }
/* Why, how: the record's first value. Recorded for reads and writes alike: C000007F (disk full) for a hole of a sparse file on a full volume, C000026E
 * (volume dismounted) for a volume that is gone. shortcut: the kernel does not say which; a full disk shows at a write only, so a write to a lost
 * disk says "full" too. Upgrade if a program is seen that needs the difference */
static inline ULONG_PTR tt_in_page_status(ULONG_PTR how) { return how == 1 ? 0xC000007Fu : 0xC000026Eu; }
/* How many of the no-suspend regions held at a fault an unwind of the runtime's call gives back: those with an entry of tt_unwind_locks in
 * that call's frames, which lie from sp up to slot (where the program called it; NULL: not found, none). An entry further out belongs to a
 * call around the program's code. A lock that is not known here counts as one that stays held. Async-signal-safe. */
extern "C" int tt_gdi_lock_depth(void);
void gdi_unlock_unwind(void *);   /* gdi.cpp */
extern tt::CallMutex tt_loader_cm;
extern "C" void tt_loader_unlock_unwind(void *);    /* loader.cpp */
extern "C" void tt_msx_misc_unlock_unwind(void *);  /* msxml.cpp */
extern "C" void tt_msx_doc_unlock_unwind(void *);   /* msxml.cpp */
namespace tt_gdi { void gdi_shared_leave_unwind(void *); }   /* gdi.cpp */
extern "C" void tt_call_mutex_ns_unlock_unwind(void *); /* process_suspend.cpp */
static inline int tt_regions_undone(uintptr_t sp, uintptr_t slot)
{
    int n = 0, gdi = 0;
    for (unsigned i = std::min<unsigned>(tt_unwind_locks.n, sizeof tt_unwind_locks.e / sizeof *tt_unwind_locks.e); i--;) {
        const tt_unwind_lock &l = tt_unwind_locks.e[i];
        const uintptr_t frame = l.frame & ~(uintptr_t)3;
        if (frame < sp || frame >= slot) break;
        if (l.drop == (void (*)(void *))tt::unlock_held)   /* (not a lock its call has let go for a moment: DirectDraw's waits) */
            n += l.obj && tt_mutex_is_region((pthread_mutex_t *)l.obj) && ((pthread_mutex_t *)l.obj)->__data.__owner == gettid();
        else if (l.drop == tt_loader_unlock_unwind)
            n += l.obj == &tt_loader_cm && tt_loader_cm.owned_by_self();
        else if (l.drop == tt_call_mutex_ns_unlock_unwind)
            n += l.obj != nullptr && static_cast<tt::CallMutex *>(l.obj)->owned_by_self();
        else if (l.drop == tt_msx_misc_unlock_unwind || l.drop == tt_msx_doc_unlock_unwind)
            n += l.obj != nullptr;
        else if (l.drop == gdi_unlock_unwind) gdi++;
        else if (l.drop == tt_gdi::gdi_shared_leave_unwind && (intptr_t)l.obj >= 0 && (intptr_t)l.obj < 64) n++;
    }
    const int depth = tt_gdi_lock_depth();   /* (one region, however deep) */
    return n + (depth > 0 && gdi >= depth);
}
/* Such a fault of host code on a program thread is the program's exception (a bad pointer handed to an API)
 * unless it can only be a bug of the runtime; then it stays fatal, with this reason in the log. sp: the stack pointer
 * at the fault. Async-signal-safe and lock-free (_dl_find_object is what the unwinder relies on).
 * - a no-suspend region: the host frames hold one of the runtime's locks (object, address bucket, module list,
 *   loader), which nothing releases when a handler unwinds or needs when it calls an API: a hang instead of a crash.
 *   Not when the unwind gives all of them back (bug: a drawing call on a bitmap whose memory was gone ended the process);
 * - the alternate signal stack: the fault is inside one of the runtime's own signal handlers;
 * - an address inside a host object (the runtime's or libc's data, bss, rodata): never a program's pointer. */
template <class Slot> static inline const char *tt_host_fault_fatal(const siginfo_t *si, uintptr_t sp, Slot slot)   /* slot(): the return address in the program */
{
    if (tt_nosuspend > 0 && (!tt_unwind_locks.n || tt_nosuspend > tt_regions_undone(sp, (uintptr_t)slot()))) return "the runtime holds a lock there (no-suspend region)";
    stack_t ss;
    if (sigaltstack(NULL, &ss) == 0 && !(ss.ss_flags & SS_DISABLE) && sp - (uintptr_t)ss.ss_sp < ss.ss_size)
        return "it is on the signal stack (inside a handler of the runtime)";
    struct dl_find_object o;
    if (si->si_signo != SIGFPE /* there: the instruction */ && (uintptr_t)si->si_addr >= 0x10000 && _dl_find_object(si->si_addr, &o) == 0)
        return "the address is the runtime's own memory (a host object)";
    return NULL;
}
/* A process-wide table of logged keys (never 0: 0 is a free slot): 0 the first time (log it), 1 once when the table is
 * full (say that no more follow), else 2. Lock-free (cmpxchg8b on i386), async-signal-safe. */
template <size_t N> static inline int tt_log_once_slot(uint64_t (&seen)[N], int &full, uint64_t key)
{
    for (uint64_t &s : seen) {
        uint64_t v = __atomic_load_n(&s, __ATOMIC_RELAXED);
        if (!v && __atomic_compare_exchange_n(&s, &v, key, false, __ATOMIC_RELAXED, __ATOMIC_RELAXED)) return 0;
        if (v == key) return 2;
    }
    if (__atomic_load_n(&full, __ATOMIC_RELAXED)) return 2;   /* (no shared write per fault once full) */
    return __atomic_exchange_n(&full, 1, __ATOMIC_RELAXED) ? 2 : 1;
}
/* Host faults that go to the program are logged at the default level, or a bug of the runtime vanishes in a program's
 * catch-all handler: once per site (the host pc, or the host call that landed in the program's memory), region and
 * signal, for the first TT_HOST_FAULT_SITES keys of a process (0: log it), then once that no more follow (1), else
 * nothing (2). region: the fault address >> 16 when site is a host pc (0 for a call), as a few memcpy/strlen pcs take
 * every bad pointer: an expected fault must not hide a later one elsewhere. Collisions only cost a line.
 * Bug: a count of 16 lines, used up by Denuvo's expected faults (_initterm calling encrypted pages, ARC Raiders), hid
 * the crash after them. Lock-free, async-signal-safe. */
enum { TT_HOST_FAULT_SITES = 64 };
static inline int tt_host_fault_log_slot(uintptr_t site, uintptr_t region, int sig)
{
    static uint64_t seen[TT_HOST_FAULT_SITES];
    static int full;
    return tt_log_once_slot(seen, full, ((uint64_t)site ^ (uint64_t)region << 24) << 8 | (uint8_t)sig);   /* (sig > 0) */
}
/* A walk of host frames faulted: out of the fault handler, back to the walk's guard. The interrupted code's signals are open again
 * first: the handler blocks SIG_SUSPEND (bug: it stayed blocked, and SuspendThread waited for ever for the thread and for every
 * thread it started). The guard goes before that: a SuspendThread that waited stops the thread right there, and a
 * SetThreadContext may take it away from the walk (bug: its next fault then jumped into the dead frame). The kernel entered the
 * handler with default MXCSR (0x1f80) and x87 control word (0x037f): restore both from the signal frame before jumping. */
[[noreturn]] static inline void tt_walk_fault_jump(const ucontext_t *uc, uint32_t mxcsr_mask)
{
    extern __thread sigjmp_buf *tt_unwind_guard;
    sigjmp_buf *guard = tt_unwind_guard;
    tt_unwind_guard = NULL;
    if (tt_sig_top *top = tt_sig_top_of(uc); top && (uintptr_t)guard - (uintptr_t)uc->uc_stack.ss_sp >= top->trap - (uintptr_t)uc->uc_stack.ss_sp) top->trap = 0;   /* (SIGTRAP's handler is left too) */
    if (uc->uc_mcontext.fpregs) {
#ifdef __x86_64__
        const uint16_t cwd = uc->uc_mcontext.fpregs->cwd;
        const uint32_t mxcsr = uc->uc_mcontext.fpregs->mxcsr & mxcsr_mask;
        __asm__ volatile("fldcw %0\n\tldmxcsr %1" : : "m"(cwd), "m"(mxcsr) : "memory");
#else
        const uint8_t *fp = (const uint8_t *)uc->uc_mcontext.fpregs;
        uint16_t cwd, magic;
        memcpy(&cwd, fp, 2);
        memcpy(&magic, fp + 110, 2);
        __asm__ volatile("fldcw %0" : : "m"(cwd) : "memory");
        if (magic != 0xffffu) {
            uint32_t mxcsr;
            memcpy(&mxcsr, fp + 112 + 24, 4);
            mxcsr &= mxcsr_mask;
            __asm__ volatile("ldmxcsr %0" : : "m"(mxcsr) : "memory");
        }
#endif
    }
    syscall(SYS_rt_sigprocmask, SIG_SETMASK, &uc->uc_sigmask, NULL, _NSIG / 8);
    tt_real_siglongjmp(*guard, 1);
}
/* TitaniaSehGuardTest(NULL, addr, 0x7E57000D) with TITANIA_TEST_HOOKS=1: read *addr under tt_unwind_guard
 * while SIG_SUSPEND is blocked (as in suspend_handler's walk); returns 1 if the walk jumped without lifting PAGE_GUARD. */
static inline DWORD tt_test_walk_in_suspend(const void *addr)
{
    extern __thread sigjmp_buf *tt_unwind_guard;
    sigset_t m, old;
    sigemptyset(&m);
    sigaddset(&m, SIG_SUSPEND);
    pthread_sigmask(SIG_BLOCK, &m, &old);
    sigjmp_buf jb, *outer = tt_unwind_guard;
    volatile DWORD jumped = 0;
    if (sigsetjmp(jb, 0) == 0) {
        tt_unwind_guard = &jb;
        volatile uint8_t v = *(const volatile uint8_t *)addr;
        (void)v;
    } else {
        jumped = 1;
    }
    tt_unwind_guard = outer;
    pthread_sigmask(SIG_SETMASK, &old, NULL);
    return jumped;
}
/* TitaniaSehGuardTest(NULL, bad, 0x7E570002) with TITANIA_TEST_HOOKS=1: a write to 'bad' with the stack pointer on the
 * alternate signal stack, as a fault inside one of the runtime's signal handlers has it */
static inline void tt_test_fault_on_signal_stack(void *bad)
{
    stack_t ss;
    if (sigaltstack(NULL, &ss) != 0 || (ss.ss_flags & SS_DISABLE)) return;
    void *sp = (char *)ss.ss_sp + ss.ss_size - 256;
#ifdef __x86_64__
    __asm__ volatile("mov %0, %%rsp\n\tmovb $0, (%1)\n\tud2" : : "r"(sp), "r"(bad) : "memory");
#else
    __asm__ volatile("mov %0, %%esp\n\tmovb $0, (%1)\n\tud2" : : "r"(sp), "r"(bad) : "memory");
#endif
}

#ifdef TT_SEH_ENABLE_RESOURCE_WRITE
/* Windows UnhandledExceptionFilter compatibility: a write access violation inside a loaded PE image's
 * IMAGE_DIRECTORY_ENTRY_RESOURCE (.rsrc) unprotects ONLY the faulting page (preserving execute bit,
 * rejecting PAGE_NOACCESS / PAGE_GUARD, without clobbering LastError) and continues execution. */
static inline bool tt_check_resource_write(const EXCEPTION_RECORD *rec,
                                           bool (*safe_read)(uintptr_t, void *, size_t))
{
    if (!rec || !safe_read || rec->ExceptionCode != 0xC0000005u ||
        rec->NumberParameters < 2 || rec->ExceptionInformation[0] != 1)
        return false;
    uintptr_t fault = (uintptr_t)rec->ExceptionInformation[1];
    tt::module_loc loc = tt::locate_module_by_addr((const void *)fault);
    if (!loc.found || !loc.base || loc.size < 0x100u) return false;
    uintptr_t base = (uintptr_t)loc.base;
    uint32_t rsrc_rva = 0, rsrc_sz = 0;
    if (!tt_pe_read_dir_at(loc.size,
            [&](uint64_t off, void *dst, size_t n) { return safe_read(base + (uintptr_t)off, dst, n); },
            2u /* IMAGE_DIRECTORY_ENTRY_RESOURCE */, &rsrc_rva, &rsrc_sz,
            nullptr, nullptr, nullptr, 0x40u, 0x100000u))
        return false;
    if (!rsrc_rva || !rsrc_sz) return false;
    if ((size_t)rsrc_rva >= loc.size || (size_t)rsrc_sz > loc.size - (size_t)rsrc_rva) return false;
    uintptr_t rsrc_start = base + rsrc_rva;
    if (rsrc_start < base || fault < rsrc_start || (fault - rsrc_start) >= (uintptr_t)rsrc_sz) return false;
    uintptr_t page = fault & ~(uintptr_t)0xFFFu;
    struct { void *base, *abase; DWORD aprot; SIZE_T size; DWORD state, prot, type; } mbi = {};
    DWORD qerr = 0;
    if (!tt_virtual_query((const void *)page, &mbi, sizeof mbi, &qerr)) return false;
    if (mbi.state != 0x1000u /* MEM_COMMIT */ || (mbi.prot & 0x100u /* PAGE_GUARD */)) return false;
    DWORD base_prot = mbi.prot & 0xFFu;
    if (base_prot != 0x02u /* PAGE_READONLY */ && base_prot != 0x20u /* PAGE_EXECUTE_READ */) return false;
    DWORD new_prot = (base_prot == 0x20u) ? 0x40u /* PAGE_EXECUTE_READWRITE */ : 0x04u /* PAGE_READWRITE */;
    DWORD old_prot = 0;
    return tt_virtual_protect((void *)page, 0x1000u, new_prot, &old_prot) == 0;
}
#endif
