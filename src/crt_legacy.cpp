/*
 * Legacy Windows C runtimes: crtdll.dll, msvcrtd.dll, msvcr70.dll, msvcr71.dll
 * and shared legacy msvcrt helpers (__p__amblksiz, _longjmpex, _getsystime/_setsystime,
 * _heapused, _ismbb*, _mbsncoll/_mbsnicoll, __p__fileinfo, i386 _chkesp & Pentium FDIV helpers).
 *
 * All debug-CRT heap functions (_malloc_dbg, _calloc_dbg, _realloc_dbg, _expand_dbg,
 * _free_dbg, _msize_dbg, _strdup_dbg, _wcsdup_dbg, debug operator new) allocate from
 * Titania's process heap (tt_heap_*) with a side-table for debug metadata so blocks
 * remain 100% interoperable with regular malloc/free/_msize/_expand.
 */
#include "msvcrt_internal.h"
#include "module_lookup.h"
#ifdef __x86_64__
#include "cxx_throw.h"
extern void tt_rt_throw(int what, const char *msg);   /* src/msvcrt_cxx.cpp */
#endif
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifndef __x86_64__
extern "C" void *tt_low_data_alloc(size_t size, size_t align);
#endif
#include "util/code_ptr.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/measured_copy.h"
#include "util/unwind_undo.h"

extern "C" unsigned char tt_crt_mbctype[257];

/* the halves of _baseversion_dll, which is msvcrt's _osver: tt_crt_told_version sets both */
unsigned int crtdll_basemajor = TT_WIN_BUILD >> 8;
unsigned int crtdll_baseminor = TT_WIN_BUILD & 0xffu;

namespace {

template <class F> F k32(const char *n) { return (F)tt_builtin_lookup("kernel32", n); }
template <class F> F ucrt_fn(const char *n) { return (F)tt_builtin_lookup("ucrtbase", n); }
template <class F> F msvcrt_fn(const char *n) { return (F)tt_builtin_lookup("msvcrt", n); }

/* ------------------------------------------------------------------ shared legacy globals & helpers */

unsigned int crt_amblksiz = 16;   /* Windows/Wine default heap allocation granularity */
int crt_fileinfo = 0;

/* _ismbb* byte classes: _mbctype bits (src/msvcrt_mbcs.cpp) + _pctype bits (src/msvcrt_str.cpp) */
constexpr unsigned char MB_MS = 0x01;   /* half-width katakana (CP932 0xA6..0xDF) */
constexpr unsigned char MB_MP = 0x02;   /* half-width kana punctuation (CP932 0xA1..0xA5) */
constexpr WORD CT_UPPER = 0x0001;
constexpr WORD CT_LOWER = 0x0002;
constexpr WORD CT_DIGIT = 0x0004;
constexpr WORD CT_PUNCT = 0x0010;
constexpr WORD CT_BLANK = 0x0040;
constexpr WORD CT_ALPHA = 0x0100;

inline bool mb_valid_byte(unsigned int c, unsigned char *out)
{
    if (c <= 0xFFu) { *out = (unsigned char)c; return true; }
    int sc = (int)c;
    if (sc >= -128 && sc < -1) { *out = (unsigned char)sc; return true; }
    return false;
}
inline unsigned char mb_flags(unsigned int c) { unsigned char b; return mb_valid_byte(c, &b) ? tt_crt_mbctype[b + 1] : 0; }
inline WORD ct_flags(unsigned int c) { unsigned char b; return mb_valid_byte(c, &b) ? crt_pctype_cur()[b] : 0; }   /* the thread's locale's */

struct ms_math_exception {
    int type;
    char *name;
    double arg1, arg2, retval;
};
static_assert(offsetof(ms_math_exception, arg1) == (TT_64 ? 16 : 8));

struct win_systemtime {
    WORD wYear, wMonth, wDayOfWeek, wDay, wHour, wMinute, wSecond, wMilliseconds;
};

struct win_phe_legacy {
    void *lpData;
    DWORD cbData;
    BYTE cbOverhead;
    BYTE iRegionIndex;
    WORD wFlags;
    union {
        struct { HANDLE hMem; DWORD dwReserved[3]; } Block;
        struct { DWORD dwCommittedSize, dwUnCommittedSize; void *lpFirstBlock, *lpLastBlock; } Region;
    };
};

int day_of_year(int year, int month1, int day1)
{
    static const int mdays[12] = { 0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334 };
    if (month1 < 1 || month1 > 12) return 0;
    int yday = mdays[month1 - 1] + (day1 - 1);
    if (month1 > 2 && is_leap(year)) yday++;
    return yday;
}

/* ------------------------------------------------------------------ crtdll-specific data */

unsigned int crtdll_baseversion = TT_WIN_BUILD;
unsigned int crtdll_cpumode = 1;
unsigned int crtdll_osmode = 1;

/* Fallback statics for TT_EXPORTS("crtdll") table entries; runtime lookups route through
 * tt_crtdll_data_lookup() to msvcrt's exact live globals so mutations stay in sync. */
double crtdll_huge_fallback = HUGE_VAL;
int crtdll_argc_fallback = 0;
char **crtdll_argv_fallback = nullptr;
int crtdll_mb_cur_max_fallback = 1;
char *crtdll_acmdln_fallback = nullptr;
void *crtdll_aexit_rtn_fallback = nullptr;
int crtdll_commode_fallback = 0;
char **crtdll_environ_fallback = nullptr;
int crtdll_fmode_fallback = 0;
unsigned int crtdll_winmajor_fallback = TT_WIN_MAJOR;
unsigned int crtdll_winminor_fallback = TT_WIN_MINOR;
unsigned int crtdll_winver_fallback = (TT_WIN_MAJOR << 8) | TT_WIN_MINOR;
unsigned int crtdll_osver_fallback = TT_WIN_BUILD;
char *crtdll_pgmptr_fallback = nullptr;
int crtdll_sys_nerr_fallback = 43;

/* ------------------------------------------------------------------ msvcrtd debug CRT state */

constexpr int DBG_FREE_BLOCK   = 0;
constexpr int DBG_NORMAL_BLOCK = 1;
constexpr int DBG_CRT_BLOCK    = 2;
constexpr int DBG_IGNORE_BLOCK = 3;
constexpr int DBG_CLIENT_BLOCK = 4;
constexpr int DBG_MAX_BLOCKS   = 5;

constexpr int DBG_HOOK_ALLOC   = 1;
constexpr int DBG_HOOK_REALLOC = 2;
constexpr int DBG_HOOK_FREE    = 3;

constexpr int DBG_FLAG_ALLOC_MEM_DF = 0x01;
constexpr int DBG_FLAG_REPORT       = -1;

constexpr int DBG_REPORT_WARN   = 0;
constexpr int DBG_REPORT_ERROR  = 1;
constexpr int DBG_REPORT_ASSERT = 2;
constexpr int DBG_REPORT_ERRCNT = 3;

constexpr int DBG_MODE_FILE   = 0x01;
constexpr int DBG_MODE_DEBUG  = 0x02;
constexpr int DBG_MODE_WNDW   = 0x04;
constexpr int DBG_MODE_REPORT = -1;

/* Standard Windows _CRTDBG_FILE_* sentinel handles */
constexpr intptr_t DBG_INVALID_HFILE = -1;
constexpr intptr_t DBG_HFILE_ERROR   = -2;
constexpr intptr_t DBG_FILE_STDERR   = -4;
constexpr intptr_t DBG_FILE_STDOUT   = -5;
constexpr intptr_t DBG_REPORT_FILE   = -6;

typedef int  (CDECL *crt_alloc_hook_t)(int allocType, void *userData, size_t size, int blockType,
                                       LONG requestNumber, const unsigned char *filename, int lineNumber);
typedef void (CDECL *crt_dump_client_t)(void *userPortion, size_t blockSize);
typedef int  (CDECL *crt_report_hook_t)(int reportType, char *message, int *returnValue);

struct crt_mem_state {
    void *pBlockHeader;
    size_t lCounts[DBG_MAX_BLOCKS];
    size_t lSizes[DBG_MAX_BLOCKS];
    size_t lHighWaterCount;
    size_t lTotalCount;
};

struct dbg_block_rec {
    size_t size;
    int block_type;
    LONG request_num;
    const char *filename;
    int line_number;
};

int crt_assert_busy = -1;
LONG crt_break_alloc = -1;
int crt_dbg_flag = DBG_FLAG_ALLOC_MEM_DF;

#ifndef __x86_64__
struct CrtDbgCells {
    int assert_busy;
    LONG break_alloc;
    int dbg_flag;
    unsigned int amblksiz;
    int fileinfo;
    unsigned int basemajor;
    unsigned int baseminor;
    unsigned int baseversion;
    unsigned int cpumode;
    unsigned int osmode;
    double huge_fb;
    int argc_fb;
    char **argv_fb;
    int mb_cur_max_fb;
    char *acmdln_fb;
    void *aexit_rtn_fb;
    int commode_fb;
    char **environ_fb;
    int fmode_fb;
    unsigned int winmajor_fb;
    unsigned int winminor_fb;
    unsigned int winver_fb;
    unsigned int osver_fb;
    char *pgmptr_fb;
    int sys_nerr_fb;
    int32_t daylight_fb;
    int32_t timezone_fb;
    WORD *pctype_fb;
    WORD *pwctype_fb;
    uint32_t seeded_mask;
};
CrtDbgCells *crt_dbg_cells_ptr = nullptr;
CrtDbgCells *crt_dbg_cells()
{
    CrtDbgCells *cur = __atomic_load_n(&crt_dbg_cells_ptr, __ATOMIC_ACQUIRE);
    if (__builtin_expect(cur != nullptr, 1)) return cur;
    auto *p = static_cast<CrtDbgCells *>(tt_low_data_alloc(sizeof(CrtDbgCells), alignof(CrtDbgCells)));
    if (!p) return nullptr;
    p->assert_busy = __atomic_load_n(&crt_assert_busy, __ATOMIC_RELAXED);
    p->break_alloc = __atomic_load_n(&crt_break_alloc, __ATOMIC_RELAXED);
    p->dbg_flag = __atomic_load_n(&crt_dbg_flag, __ATOMIC_RELAXED);
    p->amblksiz = crt_amblksiz;
    p->fileinfo = crt_fileinfo;
    p->basemajor = crtdll_basemajor;
    p->baseminor = crtdll_baseminor;
    p->baseversion = crtdll_baseversion;
    p->cpumode = crtdll_cpumode;
    p->osmode = crtdll_osmode;
    p->huge_fb = crtdll_huge_fallback;
    p->argc_fb = crtdll_argc_fallback;
    p->argv_fb = crtdll_argv_fallback;
    p->mb_cur_max_fb = crtdll_mb_cur_max_fallback;
    p->acmdln_fb = crtdll_acmdln_fallback;
    p->aexit_rtn_fb = crtdll_aexit_rtn_fallback;
    p->commode_fb = crtdll_commode_fallback;
    p->environ_fb = crtdll_environ_fallback;
    p->fmode_fb = crtdll_fmode_fallback;
    p->winmajor_fb = crtdll_winmajor_fallback;
    p->winminor_fb = crtdll_winminor_fallback;
    p->winver_fb = crtdll_winver_fallback;
    p->osver_fb = crtdll_osver_fallback;
    p->pgmptr_fb = crtdll_pgmptr_fallback;
    p->sys_nerr_fb = crtdll_sys_nerr_fallback;
    p->daylight_fb = crt_daylight;
    p->timezone_fb = crt_timezone;
    p->pctype_fb = ctype_ptr;
    p->pwctype_fb = pwctype_ptr;
    CrtDbgCells *expected = nullptr;
    if (!__atomic_compare_exchange_n(&crt_dbg_cells_ptr, &expected, p, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
        return expected;
    return p;
}
int *crt_dbg_flag_cell() { CrtDbgCells *c = crt_dbg_cells(); return c ? &c->dbg_flag : &crt_dbg_flag; }
LONG *crt_break_alloc_cell() { CrtDbgCells *c = crt_dbg_cells(); return c ? &c->break_alloc : &crt_break_alloc; }
#else
int *crt_dbg_flag_cell() { return &crt_dbg_flag; }
LONG *crt_break_alloc_cell() { return &crt_break_alloc; }
#endif

struct DbgBlockMap {
    struct Slot {
        void *key;
        uint8_t state; /* 0 = empty, 1 = occupied, 2 = tombstone */
        dbg_block_rec rec;
    };
    Slot *slots = nullptr;
    size_t cap = 0;
    size_t count = 0;
    size_t tombs = 0;

    static inline size_t hash_ptr(void *p)
    {
        uintptr_t x = (uintptr_t)p >> 4;
        x ^= x >> 16;
        x *= (sizeof(uintptr_t) == 8) ? (uintptr_t)0x9E3779B97F4A7C15ULL : (uintptr_t)0x9E3779B1u;
        return (size_t)(x ^ (x >> 16));
    }
    Slot *find(void *p) const
    {
        if (!cap || !p) return nullptr;
        size_t mask = cap - 1;
        size_t idx = hash_ptr(p) & mask;
        for (size_t step = 0; step < cap; step++) {
            Slot &s = slots[(idx + step) & mask];
            if (s.state == 0) return nullptr;
            if (s.state == 1 && s.key == p) return &s;
        }
        return nullptr;
    }
    void erase(Slot *s)
    {
        s->state = 2;
        s->key = nullptr;
        count--;
        tombs++;
    }
    bool rehash(size_t new_cap)
    {
        if (!new_cap || new_cap > SIZE_MAX / sizeof(Slot)) return false;
        Slot *ns = (Slot *)calloc(new_cap, sizeof(Slot));
        if (!ns) return false;
        size_t mask = new_cap - 1;
        for (size_t i = 0; i < cap; i++) {
            if (slots[i].state != 1) continue;
            size_t idx = hash_ptr(slots[i].key) & mask;
            while (ns[idx].state == 1) idx = (idx + 1) & mask;
            ns[idx] = slots[i];
        }
        free(slots);
        slots = ns;
        cap = new_cap;
        tombs = 0;
        return true;
    }
    bool set(void *p, const dbg_block_rec &r)
    {
        if (Slot *e = find(p)) { e->rec = r; return true; }
        if (!cap || (count + tombs + 1) * 10 >= cap * 7) {
            size_t next_cap = !cap ? 64 : ((count + 1) * 2 >= cap ? cap * 2 : cap);
            if (next_cap < cap || !rehash(next_cap)) return false;
        }
        size_t mask = cap - 1;
        size_t idx = hash_ptr(p) & mask;
        while (slots[idx].state == 1) idx = (idx + 1) & mask;
        if (slots[idx].state == 2) tombs--;
        slots[idx].key = p;
        slots[idx].state = 1;
        slots[idx].rec = r;
        count++;
        return true;
    }
};

pthread_mutex_t dbg_heap_lock = PTHREAD_MUTEX_INITIALIZER;
DbgBlockMap dbg_blocks;
LONG dbg_next_request = 1;
size_t dbg_live_bytes = 0;
size_t dbg_high_water = 0;
size_t dbg_total_bytes = 0;

crt_alloc_hook_t dbg_alloc_hook = nullptr;
crt_dump_client_t dbg_dump_client = nullptr;
crt_report_hook_t dbg_report_hook = nullptr;

pthread_mutex_t dbg_report_lock = PTHREAD_MUTEX_INITIALIZER;
int dbg_report_mode[DBG_REPORT_ERRCNT] = { DBG_MODE_DEBUG, DBG_MODE_DEBUG, DBG_MODE_DEBUG };
void *dbg_report_file[DBG_REPORT_ERRCNT] = {
    (void *)DBG_INVALID_HFILE, (void *)DBG_INVALID_HFILE, (void *)DBG_INVALID_HFILE
};

inline int dbg_block_bucket(int block_type)
{
    int base = block_type & 0xFFFF;
    return (base >= 0 && base < DBG_MAX_BLOCKS) ? base : DBG_NORMAL_BLOCK;
}

void dbg_trigger_break(void)
{
    auto db = k32<void (WINAPI *)(void)>("DebugBreak");
    if (db) db();
}

void dbg_report_output(int report_type, const char *msg)
{
    if (!msg) return;
    int mode = DBG_MODE_DEBUG;
    void *rfile = (void *)DBG_INVALID_HFILE;
    if (report_type >= 0 && report_type < DBG_REPORT_ERRCNT) {
        pthread_mutex_lock(&dbg_report_lock);
        mode = dbg_report_mode[report_type];
        rfile = dbg_report_file[report_type];
        pthread_mutex_unlock(&dbg_report_lock);
    }
    if (mode & DBG_MODE_DEBUG) {
        auto ods = k32<void (WINAPI *)(const char *)>("OutputDebugStringA");
        if (ods) ods(msg);
    }
    if (mode & DBG_MODE_FILE) {
        size_t len = strlen(msg);
        intptr_t hf = (intptr_t)rfile;
        if (hf == DBG_HFILE_ERROR) {
            /* explicitly invalid report file: skip file output */
        } else if (hf == DBG_FILE_STDOUT || hf == DBG_FILE_STDERR || hf == DBG_INVALID_HFILE || hf == 0) {
            DWORD std_id = (hf == DBG_FILE_STDOUT) ? (DWORD)-11 /* STD_OUTPUT_HANDLE */ : (DWORD)-12 /* STD_ERROR_HANDLE */;
            auto gsh = k32<HANDLE (WINAPI *)(DWORD)>("GetStdHandle");
            auto wf = k32<BOOL (WINAPI *)(HANDLE, const void *, DWORD, DWORD *, void *)>("WriteFile");
            HANDLE h = gsh ? gsh(std_id) : (HANDLE)(intptr_t)-1;
            if (wf && h && h != (HANDLE)(intptr_t)-1) {
                DWORD written = 0;
                wf(h, msg, (DWORD)len, &written, nullptr);
            } else {
                (void)write(hf == DBG_FILE_STDOUT ? STDOUT_FILENO : STDERR_FILENO, msg, len);
            }
        } else {
            auto wf = k32<BOOL (WINAPI *)(HANDLE, const void *, DWORD, DWORD *, void *)>("WriteFile");
            DWORD written = 0;
            if (wf) wf((HANDLE)rfile, msg, (DWORD)len, &written, nullptr);
        }
    }
    if (mode & DBG_MODE_WNDW) tt_log("msvcrtd report(%d): %s", report_type, msg);
}

bool call_alloc_hook(int alloc_type, void *user_data, size_t size, int block_type,
                     LONG req, const unsigned char *filename, int linenumber)
{
    crt_alloc_hook_t hook = __atomic_load_n(&dbg_alloc_hook, __ATOMIC_ACQUIRE);
    if (!hook || !tt_code_callable((const void *)hook)) return true;
    int ok = 1;
    { tt::AppCall app; ok = hook(alloc_type, user_data, size, block_type, req, filename, linenumber); }
    return ok != 0;
}

void dbg_report_emit(int report_type, const char *msg)
{
    if (!msg) return;
    crt_report_hook_t hook = __atomic_load_n(&dbg_report_hook, __ATOMIC_ACQUIRE);
    if (hook && tt_code_callable((const void *)hook)) {
        int retval = 0;
        int handled = 0;
        { tt::AppCall app; handled = hook(report_type, (char *)msg, &retval); }
        if (handled) return;
    }
    dbg_report_output(report_type, msg);
}

/* Remove entries that were freed directly through regular free()/HeapFree() rather than _free_dbg(). */
void dbg_prune_freed_locked(void)
{
    for (size_t i = 0; i < dbg_blocks.cap; i++) {
        DbgBlockMap::Slot &s = dbg_blocks.slots[i];
        if (s.state != 1) continue;
        if (tt_heap_size(s.key) == (size_t)-1) {
            if (dbg_live_bytes >= s.rec.size) dbg_live_bytes -= s.rec.size;
            else dbg_live_bytes = 0;
            dbg_blocks.erase(&s);
        }
    }
}

void dbg_record_remove(void *p)
{
    if (!p) return;
    pthread_mutex_lock(&dbg_heap_lock);
    if (DbgBlockMap::Slot *it = dbg_blocks.find(p)) {
        if (dbg_live_bytes >= it->rec.size) dbg_live_bytes -= it->rec.size;
        else dbg_live_bytes = 0;
        dbg_blocks.erase(it);
    }
    pthread_mutex_unlock(&dbg_heap_lock);
}

void dbg_record_alloc(void *p, size_t size, int block_type, LONG req, const char *filename, int linenumber)
{
    if (!p) return;
    if (!(__atomic_load_n(crt_dbg_flag_cell(), __ATOMIC_RELAXED) & DBG_FLAG_ALLOC_MEM_DF) ||
        dbg_block_bucket(block_type) == DBG_IGNORE_BLOCK) {
        /* Clear any stale record from an earlier _malloc_dbg -> regular free() at this reused address. */
        dbg_record_remove(p);
        return;
    }
    pthread_mutex_lock(&dbg_heap_lock);
    if (DbgBlockMap::Slot *prev = dbg_blocks.find(p)) {
        if (dbg_live_bytes >= prev->rec.size) dbg_live_bytes -= prev->rec.size;
        else dbg_live_bytes = 0;
    }
    if (dbg_blocks.set(p, { size, block_type, req, filename, linenumber })) {
        dbg_live_bytes += size;
        dbg_total_bytes += size;
        if (dbg_live_bytes > dbg_high_water) dbg_high_water = dbg_live_bytes;
    }
    pthread_mutex_unlock(&dbg_heap_lock);
}

void *dbg_malloc_impl(size_t size, int block_type, const char *filename, int linenumber)
{
    LONG req = __atomic_fetch_add(&dbg_next_request, 1, __ATOMIC_RELAXED);
    LONG brk = __atomic_load_n(crt_break_alloc_cell(), __ATOMIC_RELAXED);
    if (brk != -1 && req == brk) dbg_trigger_break();

    if (!call_alloc_hook(DBG_HOOK_ALLOC, nullptr, size, block_type, req, (const unsigned char *)filename, linenumber))
        return nullptr;

    void *p = tt_heap_alloc(size ? size : 1, false);
    if (!p) { errno = ENOMEM; return nullptr; }
    dbg_record_alloc(p, size, block_type, req, filename, linenumber);
    return p;
}

void *dbg_calloc_impl(size_t num, size_t size, int block_type, const char *filename, int linenumber)
{
    size_t total;
    if (__builtin_mul_overflow(num, size, &total)) { errno = ENOMEM; return nullptr; }
    LONG req = __atomic_fetch_add(&dbg_next_request, 1, __ATOMIC_RELAXED);
    LONG brk = __atomic_load_n(crt_break_alloc_cell(), __ATOMIC_RELAXED);
    if (brk != -1 && req == brk) dbg_trigger_break();

    if (!call_alloc_hook(DBG_HOOK_ALLOC, nullptr, total, block_type, req, (const unsigned char *)filename, linenumber))
        return nullptr;

    void *p = tt_heap_alloc(total ? total : 1, true);
    if (!p) { errno = ENOMEM; return nullptr; }
    dbg_record_alloc(p, total, block_type, req, filename, linenumber);
    return p;
}

void *dbg_realloc_impl(void *user_data, size_t new_size, int block_type, const char *filename, int linenumber)
{
    if (!user_data) return dbg_malloc_impl(new_size, block_type, filename, linenumber);
    if (new_size == 0) {
        if (!call_alloc_hook(DBG_HOOK_FREE, user_data, 0, block_type, 0, (const unsigned char *)filename, linenumber))
            return nullptr;
        dbg_record_remove(user_data);
        tt_heap_free(user_data);
        return nullptr;
    }
    LONG req = __atomic_fetch_add(&dbg_next_request, 1, __ATOMIC_RELAXED);
    LONG brk = __atomic_load_n(crt_break_alloc_cell(), __ATOMIC_RELAXED);
    if (brk != -1 && req == brk) dbg_trigger_break();

    if (!call_alloc_hook(DBG_HOOK_REALLOC, user_data, new_size, block_type, req, (const unsigned char *)filename, linenumber))
        return nullptr;

    /* Snapshot request_num before realloc so if user_data is relocated and reused by another thread
     * before we acquire dbg_heap_lock, we do not erase the other thread's live record (ABA guard). */
    bool had_old = false;
    LONG old_req = 0;
    pthread_mutex_lock(&dbg_heap_lock);
    if (DbgBlockMap::Slot *old_it = dbg_blocks.find(user_data)) {
        had_old = true;
        old_req = old_it->rec.request_num;
    }
    pthread_mutex_unlock(&dbg_heap_lock);

    void *q = tt_heap_realloc(user_data, new_size, false);
    if (!q) { errno = ENOMEM; return nullptr; }

    bool track = (__atomic_load_n(crt_dbg_flag_cell(), __ATOMIC_RELAXED) & DBG_FLAG_ALLOC_MEM_DF) &&
                 dbg_block_bucket(block_type) != DBG_IGNORE_BLOCK;
    pthread_mutex_lock(&dbg_heap_lock);
    if (q == user_data || had_old) {
        if (DbgBlockMap::Slot *it = dbg_blocks.find(user_data)) {
            if (q == user_data || it->rec.request_num == old_req) {
                if (dbg_live_bytes >= it->rec.size) dbg_live_bytes -= it->rec.size;
                else dbg_live_bytes = 0;
                dbg_blocks.erase(it);
            }
        }
    }
    if (DbgBlockMap::Slot *qit = dbg_blocks.find(q)) {
        if (dbg_live_bytes >= qit->rec.size) dbg_live_bytes -= qit->rec.size;
        else dbg_live_bytes = 0;
        dbg_blocks.erase(qit);
    }
    if (track && dbg_blocks.set(q, { new_size, block_type, req, filename, linenumber })) {
        dbg_live_bytes += new_size;
        dbg_total_bytes += new_size;
        if (dbg_live_bytes > dbg_high_water) dbg_high_water = dbg_live_bytes;
    }
    pthread_mutex_unlock(&dbg_heap_lock);
    return q;
}

void *dbg_expand_impl(void *user_data, size_t new_size, int block_type, const char *filename, int linenumber)
{
    if (!user_data) { tt_crt_invalid_parameter(); errno = EINVAL; return nullptr; }
    LONG req = __atomic_fetch_add(&dbg_next_request, 1, __ATOMIC_RELAXED);
    LONG brk = __atomic_load_n(crt_break_alloc_cell(), __ATOMIC_RELAXED);
    if (brk != -1 && req == brk) dbg_trigger_break();

    if (!call_alloc_hook(DBG_HOOK_REALLOC, user_data, new_size, block_type, req, (const unsigned char *)filename, linenumber))
        return nullptr;

    size_t alloc_sz = new_size ? new_size : 1;
    if (!tt_heap_resize_in_place(user_data, alloc_sz)) return nullptr;

    bool track = (__atomic_load_n(crt_dbg_flag_cell(), __ATOMIC_RELAXED) & DBG_FLAG_ALLOC_MEM_DF) &&
                 dbg_block_bucket(block_type) != DBG_IGNORE_BLOCK;
    pthread_mutex_lock(&dbg_heap_lock);
    DbgBlockMap::Slot *it = dbg_blocks.find(user_data);
    size_t old_size = 0;
    if (it) {
        old_size = it->rec.size;
        if (dbg_live_bytes >= old_size) dbg_live_bytes -= old_size;
        else dbg_live_bytes = 0;
        if (!track) dbg_blocks.erase(it);
    }
    if (track && dbg_blocks.set(user_data, { new_size, block_type, req, filename, linenumber })) {
        dbg_live_bytes += new_size;
        if (new_size > old_size) dbg_total_bytes += (new_size - old_size);
        if (dbg_live_bytes > dbg_high_water) dbg_high_water = dbg_live_bytes;
    }
    pthread_mutex_unlock(&dbg_heap_lock);
    return user_data;
}

void dbg_free_impl(void *user_data, int block_type)
{
    if (!user_data) return;
    if (!call_alloc_hook(DBG_HOOK_FREE, user_data, 0, block_type, 0, nullptr, 0)) return;
    dbg_record_remove(user_data);
    tt_heap_free(user_data);
}

size_t dbg_msize_impl(void *user_data, int block_type)
{
    (void)block_type;
    if (!user_data) { tt_crt_invalid_parameter(); errno = EINVAL; return (size_t)-1; }
    size_t hsz = tt_heap_size(user_data);
    if (hsz == (size_t)-1) {
        dbg_record_remove(user_data);
        return (size_t)-1;
    }
    pthread_mutex_lock(&dbg_heap_lock);
    if (DbgBlockMap::Slot *it = dbg_blocks.find(user_data)) {
        if (it->rec.size == hsz || (it->rec.size == 0 && hsz == 1)) {
            size_t sz = it->rec.size;
            pthread_mutex_unlock(&dbg_heap_lock);
            return sz;
        }
        /* Stale record after cross-free + regular malloc/realloc reuse at same address. */
        if (dbg_live_bytes >= it->rec.size) dbg_live_bytes -= it->rec.size;
        else dbg_live_bytes = 0;
        dbg_blocks.erase(it);
    }
    pthread_mutex_unlock(&dbg_heap_lock);
    return hsz;
}

/* ------------------------------------------------------------------ msvcr70/71 security & RTC state */

typedef void (CDECL *sec_err_handler_t)(int code, void *data);
sec_err_handler_t crt_sec_err_handler = nullptr;
int crt_rtc_init_count = 0;

} // namespace

/* ------------------------------------------------------------------ crtdll live data routing */

#ifndef __x86_64__
template <class T>
static void *crtdll_low_or_live(void *live, uint32_t bit, T *fb_cell, const T *direct_src = nullptr)
{
    if (live && (uintptr_t)live < 0x80000000u) return live;
    CrtDbgCells *c = crt_dbg_cells();
    if (!c) return nullptr;
    const T *src = live ? static_cast<const T *>(live) : direct_src;
    if (src && (__atomic_fetch_or(&c->seeded_mask, bit, __ATOMIC_ACQ_REL) & bit) == 0u)
        *fb_cell = *src;
    return (void *)fb_cell;
}
#endif

extern "C" void *tt_crtdll_data_lookup(const char *func)
{
    if (!func) return nullptr;
    /* Only intercept the msvcrt-shared *_dll globals; crtdll-only globals live in TT_EXPORTS("crtdll"). */
    size_t len = strlen(func);
    if (len < 5 || strcmp(func + len - 4, "_dll") != 0) return nullptr;

#ifdef __x86_64__
    /* For startup-initialized globals (argc/argv/acmdln/environ/pgmptr), call the UCRT's __p__* accessor (msvcrt.dll has them on i386 only)
     * once the main module is loaded so GetProcAddress sees initialized values even in UCRT/manual hosts. */
    if (!strcmp(func, "__argc_dll")) {
        if (tt_main_module) { auto f = ucrt_fn<int *(CDECL *)(void)>("__p___argc"); if (f) return f(); }
        return tt_builtin_lookup("msvcrt", "__argc");
    }
    if (!strcmp(func, "__argv_dll")) {
        if (tt_main_module) { auto f = ucrt_fn<char ***(CDECL *)(void)>("__p___argv"); if (f) return f(); }
        return tt_builtin_lookup("msvcrt", "__argv");
    }
    if (!strcmp(func, "_acmdln_dll")) {
        if (tt_main_module) { auto f = ucrt_fn<char **(CDECL *)(void)>("__p__acmdln"); if (f) return f(); }
        return tt_builtin_lookup("msvcrt", "_acmdln");
    }
    if (!strcmp(func, "_environ_dll")) {
        if (tt_main_module) { auto f = ucrt_fn<char ***(CDECL *)(void)>("__p__environ"); if (f) return f(); }
        return tt_builtin_lookup("msvcrt", "_environ");
    }
    if (!strcmp(func, "_pgmptr_dll")) {
        if (tt_main_module) { auto f = ucrt_fn<char **(CDECL *)(void)>("__p__pgmptr"); if (f) return f(); }
        return tt_builtin_lookup("msvcrt", "_pgmptr");
    }
    if (!strcmp(func, "_HUGE_dll"))         return tt_builtin_lookup("msvcrt", "_HUGE");
    if (!strcmp(func, "__mb_cur_max_dll"))  return tt_builtin_lookup("msvcrt", "__mb_cur_max");
    if (!strcmp(func, "_aexit_rtn_dll"))    return tt_builtin_lookup("msvcrt", "_aexit_rtn");
    if (!strcmp(func, "_baseversion_dll"))  return tt_builtin_lookup("msvcrt", "_osver");
    if (!strcmp(func, "_commode_dll"))      return tt_builtin_lookup("msvcrt", "_commode");
    if (!strcmp(func, "_fmode_dll"))        return tt_builtin_lookup("msvcrt", "_fmode");
    if (!strcmp(func, "_osmajor_dll"))      return tt_builtin_lookup("msvcrt", "_winmajor");
    if (!strcmp(func, "_osminor_dll"))      return tt_builtin_lookup("msvcrt", "_winminor");
    if (!strcmp(func, "_osver_dll"))        return tt_builtin_lookup("msvcrt", "_osver");
    if (!strcmp(func, "_osversion_dll"))    return tt_builtin_lookup("msvcrt", "_winver");
    if (!strcmp(func, "_sys_nerr_dll"))     return tt_builtin_lookup("msvcrt", "_sys_nerr");
    if (!strcmp(func, "_winmajor_dll"))     return tt_builtin_lookup("msvcrt", "_winmajor");
    if (!strcmp(func, "_winminor_dll"))     return tt_builtin_lookup("msvcrt", "_winminor");
    if (!strcmp(func, "_winver_dll"))       return tt_builtin_lookup("msvcrt", "_winver");
    return nullptr;
#else
    CrtDbgCells *c = crt_dbg_cells();
    if (!c) return nullptr;
    if (!strcmp(func, "__argc_dll")) {
        void *p = nullptr;
        if (tt_main_module) { auto f = ucrt_fn<int *(CDECL *)(void)>("__p___argc"); if (f) p = f(); }
        if (!p) p = tt_builtin_lookup("msvcrt", "__argc");
        return crtdll_low_or_live(p, 1u << 0, &c->argc_fb);
    }
    if (!strcmp(func, "__argv_dll")) {
        void *p = nullptr;
        if (tt_main_module) { auto f = ucrt_fn<char ***(CDECL *)(void)>("__p___argv"); if (f) p = f(); }
        if (!p) p = tt_builtin_lookup("msvcrt", "__argv");
        return crtdll_low_or_live(p, 1u << 1, &c->argv_fb);
    }
    if (!strcmp(func, "_acmdln_dll")) {
        void *p = nullptr;
        if (tt_main_module) { auto f = ucrt_fn<char **(CDECL *)(void)>("__p__acmdln"); if (f) p = f(); }
        if (!p) p = tt_builtin_lookup("msvcrt", "_acmdln");
        return crtdll_low_or_live(p, 1u << 2, &c->acmdln_fb);
    }
    if (!strcmp(func, "_environ_dll")) {
        void *p = nullptr;
        if (tt_main_module) { auto f = ucrt_fn<char ***(CDECL *)(void)>("__p__environ"); if (f) p = f(); }
        if (!p) p = tt_builtin_lookup("msvcrt", "_environ");
        return crtdll_low_or_live(p, 1u << 3, &c->environ_fb);
    }
    if (!strcmp(func, "_pgmptr_dll")) {
        void *p = nullptr;
        if (tt_main_module) { auto f = ucrt_fn<char **(CDECL *)(void)>("__p__pgmptr"); if (f) p = f(); }
        if (!p) p = tt_builtin_lookup("msvcrt", "_pgmptr");
        return crtdll_low_or_live(p, 1u << 4, &c->pgmptr_fb);
    }
    if (!strcmp(func, "_HUGE_dll"))        return crtdll_low_or_live(tt_builtin_lookup("msvcrt", "_HUGE"),        1u << 5,  &c->huge_fb);
    if (!strcmp(func, "__mb_cur_max_dll")) return crtdll_low_or_live(tt_builtin_lookup("msvcrt", "__mb_cur_max"), 1u << 6,  &c->mb_cur_max_fb);
    if (!strcmp(func, "_aexit_rtn_dll"))   return crtdll_low_or_live(tt_builtin_lookup("msvcrt", "_aexit_rtn"),   1u << 7,  &c->aexit_rtn_fb);
    if (!strcmp(func, "_commode_dll"))     return crtdll_low_or_live(tt_builtin_lookup("msvcrt", "_commode"),     1u << 8,  &c->commode_fb);
    if (!strcmp(func, "_fmode_dll"))       return crtdll_low_or_live(tt_builtin_lookup("msvcrt", "_fmode"),       1u << 9,  &c->fmode_fb);
    if (!strcmp(func, "_baseversion_dll") || !strcmp(func, "_osver_dll"))
        return crtdll_low_or_live(tt_builtin_lookup("msvcrt", "_osver"),    1u << 10, &c->osver_fb);
    if (!strcmp(func, "_osmajor_dll") || !strcmp(func, "_winmajor_dll"))
        return crtdll_low_or_live(tt_builtin_lookup("msvcrt", "_winmajor"), 1u << 11, &c->winmajor_fb);
    if (!strcmp(func, "_osminor_dll") || !strcmp(func, "_winminor_dll"))
        return crtdll_low_or_live(tt_builtin_lookup("msvcrt", "_winminor"), 1u << 12, &c->winminor_fb);
    if (!strcmp(func, "_osversion_dll") || !strcmp(func, "_winver_dll"))
        return crtdll_low_or_live(tt_builtin_lookup("msvcrt", "_winver"),   1u << 13, &c->winver_fb);
    if (!strcmp(func, "_sys_nerr_dll"))    return crtdll_low_or_live(tt_builtin_lookup("msvcrt", "_sys_nerr"),    1u << 14, &c->sys_nerr_fb);
    if (!strcmp(func, "_daylight_dll"))    return crtdll_low_or_live(tt_builtin_lookup("msvcrt", "_daylight"),    1u << 15, &c->daylight_fb, &crt_daylight);
    if (!strcmp(func, "_timezone_dll"))    return crtdll_low_or_live(tt_builtin_lookup("msvcrt", "_timezone"),    1u << 16, &c->timezone_fb, &crt_timezone);
    if (!strcmp(func, "_pctype_dll"))      return crtdll_low_or_live(tt_builtin_lookup("msvcrt", "_pctype"),      1u << 17, &c->pctype_fb,   &ctype_ptr);
    if (!strcmp(func, "_pwctype_dll"))     return crtdll_low_or_live(tt_builtin_lookup("msvcrt", "_pwctype"),     1u << 18, &c->pwctype_fb,  &pwctype_ptr);
    /* Seed _basemajor_dll/_baseminor_dll once after tt_main_module (tt_crt_told_version) without clobbering guest writes. */
    if (!strcmp(func, "_basemajor_dll"))   return crtdll_low_or_live(nullptr, 1u << 19, &c->basemajor, tt_main_module ? &crtdll_basemajor : nullptr);
    if (!strcmp(func, "_baseminor_dll"))   return crtdll_low_or_live(nullptr, 1u << 20, &c->baseminor, tt_main_module ? &crtdll_baseminor : nullptr);
    return nullptr;
#endif
}

/* ------------------------------------------------------------------ crtdll functions */

static CDECL void tt___GetMainArgs(int *argc, char ***argv, char ***envp, int expand_wildcards)
{
    int dummy_argc = 0;
    char **dummy_argv = nullptr, **dummy_env = nullptr;
    int si = 0;
    auto fn = msvcrt_fn<int (CDECL *)(int *, char ***, char ***, int, void *)>("__getmainargs");
    if (fn) fn(argc ? argc : &dummy_argc, argv ? argv : &dummy_argv, envp ? envp : &dummy_env, expand_wildcards, &si);
}

static CDECL int tt__matherr(ms_math_exception *e)
{
    /* Default crtdll _matherr reports unhandled (0) so the caller sets errno; probe e safely without faulting. */
    if (!e || !tt_mem_readable(e, sizeof(*e))) return 0;
    return 0;
}

static CDECL char *tt__strdec(const char *str1, const char *str2)
{
    if (!str2 || (str1 && str2 <= str1)) return nullptr;
    return (char *)(str2 - 1);
}

static CDECL char *tt__strinc(const char *str)
{
    return str ? (char *)(str + 1) : nullptr;
}

static CDECL size_t tt__strncnt(const char *str, size_t maxlen)
{
    if (!str) return 0;
    size_t n = 0;
    while (n < maxlen && str[n]) n++;
    return n;
}

static CDECL unsigned int tt__strnextc(const char *str)
{
    return str ? (unsigned int)(unsigned char)str[0] : 0;
}

static CDECL char *tt__strninc(const char *str, size_t count)
{
    return str ? (char *)(str + count) : nullptr;
}

static CDECL char *tt__strspnp(const char *str1, const char *str2)
{
    if (!str1) return nullptr;
    if (!str2) return *str1 ? (char *)str1 : nullptr;
    str1 += strspn(str1, str2);
    return *str1 ? (char *)str1 : nullptr;
}

/* ------------------------------------------------------------------ shared legacy msvcrt exports */

#ifndef __x86_64__
extern "C" CDECL unsigned int *tt___p__amblksiz(void) { CrtDbgCells *c = crt_dbg_cells(); return c ? &c->amblksiz : nullptr; }
static CDECL int *tt___p__fileinfo(void) { CrtDbgCells *c = crt_dbg_cells(); return c ? &c->fileinfo : nullptr; }
static CDECL int tt__get_fileinfo(int *out)
{
    if (!out || !tt_mem_writable(out, sizeof(int))) { tt_crt_invalid_parameter(); errno = EINVAL; return EINVAL; }
    CrtDbgCells *c = crt_dbg_cells();
    *out = c ? __atomic_load_n(&c->fileinfo, __ATOMIC_ACQUIRE) : __atomic_load_n(&crt_fileinfo, __ATOMIC_ACQUIRE);
    return 0;
}
static CDECL int tt__set_fileinfo(int v)
{
    CrtDbgCells *c = crt_dbg_cells();
    if (c) __atomic_store_n(&c->fileinfo, v, __ATOMIC_RELEASE);
    __atomic_store_n(&crt_fileinfo, v, __ATOMIC_RELEASE);
    return 0;
}
#else
extern "C" CDECL unsigned int *tt___p__amblksiz(void) { return &crt_amblksiz; }
static CDECL int *tt___p__fileinfo(void) { return &crt_fileinfo; }
static CDECL int tt__get_fileinfo(int *out)
{
    if (!out || !tt_mem_writable(out, sizeof(int))) { tt_crt_invalid_parameter(); errno = EINVAL; return EINVAL; }
    *out = __atomic_load_n(&crt_fileinfo, __ATOMIC_ACQUIRE);
    return 0;
}
static CDECL int tt__set_fileinfo(int v)
{
    __atomic_store_n(&crt_fileinfo, v, __ATOMIC_RELEASE);
    return 0;
}
#endif

static CDECL void __attribute__((noreturn)) tt__longjmpex(void *buf, int val)
{
    auto lj = msvcrt_fn<void (CDECL *)(void *, int)>("longjmp");
    lj(buf, val);
    __builtin_unreachable();
}

static CDECL unsigned int tt__getsystime(ms_tm *t)
{
    if (!t) { tt_crt_invalid_parameter(); errno = EINVAL; return 0; }
    win_systemtime st = {};
    auto glt = k32<void (WINAPI *)(win_systemtime *)>("GetLocalTime");
    if (glt) glt(&st);
    t->tm_sec   = st.wSecond;
    t->tm_min   = st.wMinute;
    t->tm_hour  = st.wHour;
    t->tm_mday  = st.wDay;
    t->tm_mon   = (int)st.wMonth - 1;
    t->tm_year  = (int)st.wYear - 1900;
    t->tm_wday  = st.wDayOfWeek;
    t->tm_yday  = day_of_year(st.wYear, st.wMonth, st.wDay);
    t->tm_isdst = -1;
    return st.wMilliseconds;
}

static CDECL unsigned int tt__setsystime(ms_tm *t, unsigned int ms)
{
    if (!t || ms > 999u) { tt_crt_invalid_parameter(); errno = EINVAL; return 87 /* ERROR_INVALID_PARAMETER */; }
    win_systemtime st = {};
    st.wYear         = (WORD)(t->tm_year + 1900);
    st.wMonth        = (WORD)(t->tm_mon + 1);
    st.wDayOfWeek    = (WORD)t->tm_wday;
    st.wDay          = (WORD)t->tm_mday;
    st.wHour         = (WORD)t->tm_hour;
    st.wMinute       = (WORD)t->tm_min;
    st.wSecond       = (WORD)t->tm_sec;
    st.wMilliseconds = (WORD)ms;
    auto slt = k32<BOOL (WINAPI *)(const win_systemtime *)>("SetLocalTime");
    if (slt && slt(&st)) return 0;
    auto gle = k32<DWORD (WINAPI *)(void)>("GetLastError");
    return gle ? (unsigned int)gle() : 1;
}

extern "C" BOOL tt_heap_walk_internal(HANDLE heap, void *e);   /* kernel32_heap.cpp */

static CDECL size_t tt__heapused(size_t *pUsed, size_t *pCommit)
{
    HANDLE heap = k32<HANDLE (WINAPI *)(void)>("GetProcessHeap")();
    auto hl = k32<BOOL (WINAPI *)(HANDLE)>("HeapLock");
    auto hu = k32<BOOL (WINAPI *)(HANDLE)>("HeapUnlock");
    size_t used = 0, commit = 0;
    if (heap) {
        bool locked = hl && hl(heap);
        win_phe_legacy phe = {};
        while (tt_heap_walk_internal(heap, &phe)) {
            if (phe.wFlags & 0x0001 /* PROCESS_HEAP_REGION */) {
                commit += phe.Region.dwCommittedSize;
            } else if (phe.wFlags & 0x0004 /* PROCESS_HEAP_ENTRY_BUSY */) {
                used += phe.cbData;
            }
        }
        if (locked && hu) hu(heap);
    }
    if (commit < used) commit = used;
    if (pUsed) *pUsed = used;
    if (pCommit) *pCommit = commit;
    return used;
}

static CDECL int tt__ismbbkalnum(unsigned int c) { return (mb_flags(c) & MB_MS) ? 1 : 0; }
static CDECL int tt__ismbbkpunct(unsigned int c) { return (mb_flags(c) & MB_MP) ? 1 : 0; }
static CDECL int tt__ismbbkprint(unsigned int c) { return (mb_flags(c) & (MB_MS | MB_MP)) ? 1 : 0; }
static CDECL int tt__ismbbalpha(unsigned int c)  { return ((ct_flags(c) & (CT_UPPER | CT_LOWER | CT_ALPHA)) || (mb_flags(c) & MB_MS)) ? 1 : 0; }
static CDECL int tt__ismbbalnum(unsigned int c)  { return ((ct_flags(c) & (CT_UPPER | CT_LOWER | CT_ALPHA | CT_DIGIT)) || (mb_flags(c) & MB_MS)) ? 1 : 0; }
static CDECL int tt__ismbbpunct(unsigned int c)  { return ((ct_flags(c) & CT_PUNCT) || (mb_flags(c) & MB_MP)) ? 1 : 0; }
static CDECL int tt__ismbbgraph(unsigned int c)  { return ((ct_flags(c) & (CT_UPPER | CT_LOWER | CT_ALPHA | CT_DIGIT | CT_PUNCT)) || (mb_flags(c) & (MB_MS | MB_MP))) ? 1 : 0; }
static CDECL int tt__ismbbprint(unsigned int c)  { return ((ct_flags(c) & (CT_UPPER | CT_LOWER | CT_ALPHA | CT_DIGIT | CT_PUNCT | CT_BLANK)) || (mb_flags(c) & (MB_MS | MB_MP))) ? 1 : 0; }

#ifndef __x86_64__
/* i386-only legacy MSVC helpers:
 *  - _chkesp: debug stack-pointer balance verification (called right after `cmp ebp, esp`; ZF=1 means balanced).
 *  - _adj_fdiv_* / _safe_fdiv*: Intel Pentium FDIV workaround helpers emitted by MSVC /QIfdiv. */
extern "C" {
void __attribute__((cdecl, used)) tt_chkesp_fail(void)
{
    tt_log("CRT _chkesp: stack pointer imbalance detected\n");
    dbg_trigger_break();
}

void tt__chkesp(void);
__asm__(".text\n"
        ".globl tt__chkesp\n"
        ".type tt__chkesp,@function\n"
        "tt__chkesp:\n\t"
        "jnz 1f\n\t"
        "ret\n"
        "1:\n\t"
        "pushl %ebp\n\t"
        "movl %esp, %ebp\n\t"
        "pushl %eax\n\t"
        "pushl %ecx\n\t"
        "pushl %edx\n\t"
        "andl $-16, %esp\n\t"
        "call tt_chkesp_fail\n\t"
        "leal -12(%ebp), %esp\n\t"
        "popl %edx\n\t"
        "popl %ecx\n\t"
        "popl %eax\n\t"
        "leave\n\t"
        "ret\n"
        ".size tt__chkesp,.-tt__chkesp\n");

#define FDIV_ASM(sym, body) \
    void sym(void); \
    __asm__(".text\n.globl " #sym "\n.type " #sym ",@function\n" #sym ":\n\t" body "\n.size " #sym ",.-" #sym "\n");

FDIV_ASM(tt__adj_fdiv_m16i,  "fidivs 4(%esp)\n\tret $4")
FDIV_ASM(tt__adj_fdiv_m32,   "fdivs 4(%esp)\n\tret $4")
FDIV_ASM(tt__adj_fdiv_m32i,  "fidivl 4(%esp)\n\tret $4")
FDIV_ASM(tt__adj_fdiv_m64,   "fdivl 4(%esp)\n\tret $8")
FDIV_ASM(tt__adj_fdivr_m16i, "fidivrs 4(%esp)\n\tret $4")
FDIV_ASM(tt__adj_fdivr_m32,  "fdivrs 4(%esp)\n\tret $4")
FDIV_ASM(tt__adj_fdivr_m32i, "fidivrl 4(%esp)\n\tret $4")
FDIV_ASM(tt__adj_fdivr_m64,  "fdivrl 4(%esp)\n\tret $8")
/* Explicit opcodes avoid GAS AT&T fdivp/fdivrp mnemonic inversion: DE F9 = fdivp st(1),st; DE F1 = fdivrp st(1),st */
FDIV_ASM(tt__adj_fdiv_r,     ".byte 0xde, 0xf9\n\tret")
FDIV_ASM(tt__safe_fdiv,      ".byte 0xde, 0xf9\n\tret")
FDIV_ASM(tt__safe_fdivr,     ".byte 0xde, 0xf1\n\tret")
FDIV_ASM(tt__adj_fpatan,     "fpatan\n\tret")
FDIV_ASM(tt__adj_fprem,      "fprem\n\tret")
FDIV_ASM(tt__adj_fprem1,     "fprem1\n\tret")
FDIV_ASM(tt__adj_fptan,      "fptan\n\tret")
FDIV_ASM(tt__safe_fprem,     "fprem\n\tret")
FDIV_ASM(tt__safe_fprem1,    "fprem1\n\tret")
#undef FDIV_ASM
}
#endif

#ifndef __x86_64__
/* conio.h port I/O (_inp/_outp & co., i386 msvcrt and the legacy CRTs): msvcrt runs in/out in user mode, which
 * Windows NT never allows (IOPL 0, no I/O permission bitmap), so each raises STATUS_PRIVILEGED_INSTRUCTION. Being
 * exported still matters: a Windows 9x program that imports them (and only calls them there) loads. A handler that
 * continues gets 0 from a read and the data back from a write, as from msvcrt's code. */
extern "C" WINAPI void tt_RaiseException(DWORD, DWORD, DWORD, const ULONG_PTR *);   /* src/seh.cpp */
static void port_io_fault(void) { tt_RaiseException(0xC0000096u /* STATUS_PRIVILEGED_INSTRUCTION */, 0, 0, nullptr); }
static CDECL int tt__inp(unsigned short port)                                { (void)port; port_io_fault(); return 0; }
static CDECL unsigned short tt__inpw(unsigned short port)                    { (void)port; port_io_fault(); return 0; }
static CDECL unsigned long tt__inpd(unsigned short port)                     { (void)port; port_io_fault(); return 0; }
static CDECL int tt__outp(unsigned short port, int data)                     { (void)port; port_io_fault(); return data; }
static CDECL unsigned short tt__outpw(unsigned short port, unsigned short d) { (void)port; port_io_fault(); return d; }
static CDECL unsigned long tt__outpd(unsigned short port, unsigned long d)   { (void)port; port_io_fault(); return d; }
#endif

/* ------------------------------------------------------------------ msvcrtd debug CRT exports */

#ifndef __x86_64__
static CDECL int *tt___p__crtAssertBusy(void) { CrtDbgCells *c = crt_dbg_cells(); return c ? &c->assert_busy : nullptr; }
static CDECL LONG *tt___p__crtBreakAlloc(void) { CrtDbgCells *c = crt_dbg_cells(); return c ? &c->break_alloc : nullptr; }
static CDECL int *tt___p__crtDbgFlag(void) { CrtDbgCells *c = crt_dbg_cells(); return c ? &c->dbg_flag : nullptr; }
#else
static CDECL int *tt___p__crtAssertBusy(void) { return &crt_assert_busy; }
static CDECL LONG *tt___p__crtBreakAlloc(void) { return &crt_break_alloc; }
static CDECL int *tt___p__crtDbgFlag(void) { return &crt_dbg_flag; }
#endif

/* Debug heap entry points: variadic trailing args match both full MSVC crtdbg.h signatures
 * (size, blockType, filename, linenumber) and Wine's shortened msvcrtd.spec cdecl forwarders. */
static CDECL void *tt__malloc_dbg(size_t size, ...)
{
    tt_va_list ap;
    tt_va_start(ap, size);
    int block_type = va_arg(ap, int);
    const char *filename = va_arg(ap, const char *);
    int linenumber = va_arg(ap, int);
    tt_va_end(ap);
    return dbg_malloc_impl(size, block_type, filename, linenumber);
}

static CDECL void *tt__calloc_dbg(size_t num, size_t size, ...)
{
    tt_va_list ap;
    tt_va_start(ap, size);
    int block_type = va_arg(ap, int);
    const char *filename = va_arg(ap, const char *);
    int linenumber = va_arg(ap, int);
    tt_va_end(ap);
    return dbg_calloc_impl(num, size, block_type, filename, linenumber);
}

static CDECL void *tt__realloc_dbg(void *user_data, size_t new_size, ...)
{
    tt_va_list ap;
    tt_va_start(ap, new_size);
    int block_type = va_arg(ap, int);
    const char *filename = va_arg(ap, const char *);
    int linenumber = va_arg(ap, int);
    tt_va_end(ap);
    return dbg_realloc_impl(user_data, new_size, block_type, filename, linenumber);
}

static CDECL void *tt__expand_dbg(void *user_data, size_t new_size, ...)
{
    tt_va_list ap;
    tt_va_start(ap, new_size);
    int block_type = va_arg(ap, int);
    const char *filename = va_arg(ap, const char *);
    int linenumber = va_arg(ap, int);
    tt_va_end(ap);
    return dbg_expand_impl(user_data, new_size, block_type, filename, linenumber);
}

static CDECL void tt__free_dbg(void *user_data, ...)
{
    tt_va_list ap;
    tt_va_start(ap, user_data);
    int block_type = va_arg(ap, int);
    tt_va_end(ap);
    dbg_free_impl(user_data, block_type);
}

static CDECL size_t tt__msize_dbg(void *user_data, ...)
{
    tt_va_list ap;
    tt_va_start(ap, user_data);
    int block_type = va_arg(ap, int);
    tt_va_end(ap);
    return dbg_msize_impl(user_data, block_type);
}

static CDECL char *tt__strdup_dbg(const char *str, int block_type, const char *filename, int linenumber)
{
    if (!str) return nullptr;
    size_t len = strlen(str);
    char *copy = (char *)dbg_malloc_impl(len + 1, block_type, filename, linenumber);
    if (copy) tt_copy_measured(copy, str, len);
    return copy;
}

static CDECL WCHAR *tt__wcsdup_dbg(const WCHAR *str, int block_type, const char *filename, int linenumber)
{
    if (!str) return nullptr;
    size_t len = tt_wcslen_impl(str);
    WCHAR *copy = (WCHAR *)dbg_malloc_impl((len + 1) * sizeof(WCHAR), block_type, filename, linenumber);
    if (copy) tt_copy_measured(copy, str, len);
    return copy;
}

static CDECL void *tt_msvcrtd_operator_new_dbg(size_t size, int block_type, const char *filename, int linenumber)
{
    return dbg_malloc_impl(size, block_type, filename, linenumber);
}

static CDECL int tt__CrtSetDbgFlag(int new_flag)
{
    int *cell = crt_dbg_flag_cell();
    if (new_flag == DBG_FLAG_REPORT) return __atomic_load_n(cell, __ATOMIC_ACQUIRE);
    int old = __atomic_exchange_n(cell, new_flag, __ATOMIC_ACQ_REL);
    if (cell != &crt_dbg_flag) __atomic_store_n(&crt_dbg_flag, new_flag, __ATOMIC_RELEASE);
    return old;
}

static CDECL LONG tt__CrtSetBreakAlloc(LONG new_break_alloc)
{
    LONG *cell = crt_break_alloc_cell();
    LONG old = __atomic_exchange_n(cell, new_break_alloc, __ATOMIC_ACQ_REL);
    if (cell != &crt_break_alloc) __atomic_store_n(&crt_break_alloc, new_break_alloc, __ATOMIC_RELEASE);
    return old;
}

static CDECL crt_alloc_hook_t tt__CrtSetAllocHook(crt_alloc_hook_t new_hook)
{
    return __atomic_exchange_n(&dbg_alloc_hook, new_hook, __ATOMIC_ACQ_REL);
}

static CDECL crt_dump_client_t tt__CrtSetDumpClient(crt_dump_client_t new_dump)
{
    return __atomic_exchange_n(&dbg_dump_client, new_dump, __ATOMIC_ACQ_REL);
}

static CDECL crt_report_hook_t tt__CrtSetReportHook(crt_report_hook_t new_hook)
{
    return __atomic_exchange_n(&dbg_report_hook, new_hook, __ATOMIC_ACQ_REL);
}

static CDECL int tt__CrtSetReportMode(int report_type, int report_mode)
{
    if (report_type < 0 || report_type >= DBG_REPORT_ERRCNT) {
        tt_crt_invalid_parameter();
        errno = EINVAL;
        return -1;
    }
    pthread_mutex_lock(&dbg_report_lock);
    int old = dbg_report_mode[report_type];
    if (report_mode != DBG_MODE_REPORT) {
        if (report_mode & ~(DBG_MODE_FILE | DBG_MODE_DEBUG | DBG_MODE_WNDW)) {
            pthread_mutex_unlock(&dbg_report_lock);
            tt_crt_invalid_parameter();
            errno = EINVAL;
            return -1;
        }
        dbg_report_mode[report_type] = report_mode;
    }
    pthread_mutex_unlock(&dbg_report_lock);
    return old;
}

static CDECL void *tt__CrtSetReportFile(int report_type, void *report_file)
{
    if (report_type < 0 || report_type >= DBG_REPORT_ERRCNT) {
        tt_crt_invalid_parameter();
        errno = EINVAL;
        return (void *)DBG_HFILE_ERROR;
    }
    pthread_mutex_lock(&dbg_report_lock);
    void *old = dbg_report_file[report_type];
    if ((intptr_t)report_file != DBG_REPORT_FILE) dbg_report_file[report_type] = report_file;
    pthread_mutex_unlock(&dbg_report_lock);
    return old;
}

[[gnu::noinline]] static void dbg_format_report(char *full, size_t full_sz, const char *filename,
                                                int linenumber, const char *module_name,
                                                const char *format, void *ap)
{
    char body[2048];
    body[0] = 0;
    if (format) {
        auto vsnp = msvcrt_fn<int (CDECL *)(char *, size_t, const char *, void *)>("_vsnprintf");
        if (vsnp) {
            int n = vsnp(body, sizeof(body) - 1, format, ap);
            body[(n >= 0 && (size_t)n < sizeof(body)) ? (size_t)n : (sizeof(body) - 1)] = 0;
        }
    }
    bool has_mod = module_name && *module_name;
    if (filename && *filename)
        snprintf(full, full_sz, "%s(%d) : %s%s%s", filename, linenumber,
                 has_mod ? module_name : "", has_mod ? ": " : "", body);
    else if (has_mod)
        snprintf(full, full_sz, "%s: %s", module_name, body);
    else
        snprintf(full, full_sz, "%s", body);
}

static CDECL int tt__CrtDbgReportV(int report_type, const char *filename, int linenumber,
                                   const char *module_name, const char *format, void *ap)
{
    if (report_type < 0 || report_type >= DBG_REPORT_ERRCNT) {
        tt_crt_invalid_parameter();
        errno = EINVAL;
        return -1;
    }
    char full[2560];
    dbg_format_report(full, sizeof(full), filename, linenumber, module_name, format, ap);

    crt_report_hook_t hook = __atomic_load_n(&dbg_report_hook, __ATOMIC_ACQUIRE);
    if (hook && tt_code_callable((const void *)hook)) {
        int retval = 0;
        int handled = 0;
        { tt::AppCall app; handled = hook(report_type, full, &retval); }
        if (handled) return retval;
    }
    dbg_report_output(report_type, full);
    return 0;
}

static CDECL int tt__CrtDbgReport(int report_type, const char *filename, int linenumber,
                                  const char *module_name, const char *format, ...)
{
    tt_va_list ap;
    tt_va_start(ap, format);
    int r = tt__CrtDbgReportV(report_type, filename, linenumber, module_name, format, (void *)ap);
    tt_va_end(ap);
    return r;
}

static CDECL void tt__CrtDbgBreak(void)
{
    dbg_trigger_break();
}

static CDECL int tt__CrtCheckMemory(void)
{
    HANDLE heap = k32<HANDLE (WINAPI *)(void)>("GetProcessHeap")();
    auto hv = k32<BOOL (WINAPI *)(HANDLE, DWORD, const void *)>("HeapValidate");
    if (heap && hv && !hv(heap, 0, nullptr)) return 0;
    pthread_mutex_lock(&dbg_heap_lock);
    dbg_prune_freed_locked();
    pthread_mutex_unlock(&dbg_heap_lock);
    return 1;
}

static CDECL int tt__CrtIsValidHeapPointer(const void *user_data)
{
    if (!user_data) return 0;
    return tt_heap_size((void *)user_data) != (size_t)-1 ? 1 : 0;
}

static CDECL int tt__CrtIsValidPointer(const void *p, unsigned int n_bytes, int read_write)
{
    if (!p) return 0;
    if (n_bytes == 0) return 1;
    return read_write ? (tt_mem_writable((void *)p, n_bytes) ? 1 : 0)
                      : (tt_mem_readable(p, n_bytes) ? 1 : 0);
}

static CDECL int tt__CrtIsMemoryBlock(const void *user_data, unsigned int n_bytes,
                                      LONG *req_num, char **filename, int *line_num)
{
    if (!user_data) return 0;
    size_t hsz = tt_heap_size((void *)user_data);
    if (hsz == (size_t)-1) {
        dbg_record_remove((void *)user_data);
        return 0;
    }
    bool found = false;
    dbg_block_rec rec = {};
    pthread_mutex_lock(&dbg_heap_lock);
    if (DbgBlockMap::Slot *it = dbg_blocks.find((void *)user_data)) {
        if (it->rec.size == hsz || (it->rec.size == 0 && hsz == 1)) {
            rec = it->rec;
            found = true;
        } else {
            /* Stale entry from cross-free + regular malloc/realloc reuse at the same address. */
            if (dbg_live_bytes >= it->rec.size) dbg_live_bytes -= it->rec.size;
            else dbg_live_bytes = 0;
            dbg_blocks.erase(it);
        }
    }
    pthread_mutex_unlock(&dbg_heap_lock);

    /* Probe & write guest out-pointers only after releasing dbg_heap_lock (no lock-held fault or host crash). */
    if ((req_num && !tt_mem_writable(req_num, sizeof(*req_num))) ||
        (filename && !tt_mem_writable(filename, sizeof(*filename))) ||
        (line_num && !tt_mem_writable(line_num, sizeof(*line_num)))) {
        errno = EINVAL;
        return 0;
    }
    if (found) {
        if (n_bytes != 0 && rec.size != n_bytes) return 0;
        if (req_num) *req_num = rec.request_num;
        if (filename) *filename = (char *)rec.filename;
        if (line_num) *line_num = rec.line_number;
        return 1;
    }
    if (n_bytes != 0 && hsz < n_bytes) return 0;
    if (req_num) *req_num = 0;
    if (filename) *filename = nullptr;
    if (line_num) *line_num = 0;
    return 1;
}

static CDECL void tt__CrtSetDbgBlockType(void *user_data, int block_type)
{
    if (!user_data) return;
    pthread_mutex_lock(&dbg_heap_lock);
    if (DbgBlockMap::Slot *it = dbg_blocks.find(user_data)) it->rec.block_type = block_type;
    pthread_mutex_unlock(&dbg_heap_lock);
}

static void dbg_free_clients(void *p) { free(p); }

static CDECL void tt__CrtDoForAllClientObjects(void (CDECL *pfn)(void *, void *), void *context)
{
    if (!pfn || !tt_code_callable((const void *)pfn)) return;
    void **clients = nullptr;
    size_t n = 0;
    pthread_mutex_lock(&dbg_heap_lock);
    dbg_prune_freed_locked();
    for (size_t i = 0; i < dbg_blocks.cap; i++)
        if (dbg_blocks.slots[i].state == 1 && dbg_block_bucket(dbg_blocks.slots[i].rec.block_type) == DBG_CLIENT_BLOCK) n++;
    if (n > 0 && n <= SIZE_MAX / sizeof(void *)) {
        clients = (void **)malloc(n * sizeof(void *));
        if (clients) {
            size_t k = 0;
            for (size_t i = 0; i < dbg_blocks.cap; i++)
                if (dbg_blocks.slots[i].state == 1 && dbg_block_bucket(dbg_blocks.slots[i].rec.block_type) == DBG_CLIENT_BLOCK)
                    clients[k++] = dbg_blocks.slots[i].key;
        } else {
            n = 0;
        }
    } else {
        n = 0;
    }
    pthread_mutex_unlock(&dbg_heap_lock);
    if (!clients) return;
    tt::UnwindUndo undo(clients, dbg_free_clients);
    {
        tt::AppCall app;
        for (size_t i = 0; i < n; i++) pfn(clients[i], context);
    }
    undo.end();
    free(clients);
}

static CDECL void tt__CrtMemCheckpoint(crt_mem_state *state)
{
    if (!state || !tt_mem_writable(state, sizeof(*state))) return;
    crt_mem_state tmp = {};
    pthread_mutex_lock(&dbg_heap_lock);
    dbg_prune_freed_locked();
    tmp.pBlockHeader = (void *)(uintptr_t)__atomic_load_n(&dbg_next_request, __ATOMIC_RELAXED);
    for (size_t i = 0; i < dbg_blocks.cap; i++) {
        if (dbg_blocks.slots[i].state != 1) continue;
        int b = dbg_block_bucket(dbg_blocks.slots[i].rec.block_type);
        tmp.lCounts[b]++;
        tmp.lSizes[b] += dbg_blocks.slots[i].rec.size;
    }
    tmp.lHighWaterCount = dbg_high_water;
    tmp.lTotalCount = dbg_total_bytes;
    pthread_mutex_unlock(&dbg_heap_lock);
    /* Write guest output only after releasing dbg_heap_lock. */
    *state = tmp;
}

static CDECL int tt__CrtMemDifference(crt_mem_state *diff, const crt_mem_state *old_state, const crt_mem_state *new_state)
{
    if (!diff || !old_state || !new_state ||
        !tt_mem_writable(diff, sizeof(*diff)) ||
        !tt_mem_readable(old_state, sizeof(*old_state)) ||
        !tt_mem_readable(new_state, sizeof(*new_state))) {
        tt_crt_invalid_parameter();
        errno = EINVAL;
        return 0;
    }
    memset(diff, 0, sizeof(*diff));
    bool changed = false;
    for (int i = 0; i < DBG_MAX_BLOCKS; i++) {
        diff->lCounts[i] = new_state->lCounts[i] - old_state->lCounts[i];
        diff->lSizes[i]  = new_state->lSizes[i]  - old_state->lSizes[i];
        if (i != DBG_IGNORE_BLOCK && i != DBG_FREE_BLOCK && (diff->lCounts[i] != 0 || diff->lSizes[i] != 0))
            changed = true;
    }
    diff->lHighWaterCount = new_state->lHighWaterCount > old_state->lHighWaterCount
                          ? new_state->lHighWaterCount : old_state->lHighWaterCount;
    diff->lTotalCount = new_state->lTotalCount - old_state->lTotalCount;
    diff->pBlockHeader = new_state->pBlockHeader;
    return changed ? 1 : 0;
}

static CDECL void tt__CrtMemDumpStatistics(const crt_mem_state *state)
{
    if (!state) return;
    char buf[512];
    snprintf(buf, sizeof(buf),
             "%zu bytes in %zu Free Blocks.\n"
             "%zu bytes in %zu Normal Blocks.\n"
             "%zu bytes in %zu CRT Blocks.\n"
             "%zu bytes in %zu Ignore Blocks.\n"
             "%zu bytes in %zu Client Blocks.\n"
             "Largest number used: %zu bytes.\n"
             "Total allocations: %zu bytes.\n",
             state->lSizes[DBG_FREE_BLOCK],   state->lCounts[DBG_FREE_BLOCK],
             state->lSizes[DBG_NORMAL_BLOCK], state->lCounts[DBG_NORMAL_BLOCK],
             state->lSizes[DBG_CRT_BLOCK],    state->lCounts[DBG_CRT_BLOCK],
             state->lSizes[DBG_IGNORE_BLOCK], state->lCounts[DBG_IGNORE_BLOCK],
             state->lSizes[DBG_CLIENT_BLOCK], state->lCounts[DBG_CLIENT_BLOCK],
             state->lHighWaterCount, state->lTotalCount);
    dbg_report_emit(DBG_REPORT_WARN, buf);
}

static CDECL void tt__CrtMemDumpAllObjectsSince(const crt_mem_state *state)
{
    LONG min_req = state ? (LONG)(uintptr_t)state->pBlockHeader : 0;
    struct dump_item { void *ptr; dbg_block_rec rec; };
    dump_item *items = nullptr;
    size_t n = 0;
    pthread_mutex_lock(&dbg_heap_lock);
    dbg_prune_freed_locked();
    for (size_t i = 0; i < dbg_blocks.cap; i++) {
        if (dbg_blocks.slots[i].state != 1) continue;
        int b = dbg_block_bucket(dbg_blocks.slots[i].rec.block_type);
        if (b == DBG_CRT_BLOCK || b == DBG_IGNORE_BLOCK || b == DBG_FREE_BLOCK) continue;
        if (dbg_blocks.slots[i].rec.request_num >= min_req) n++;
    }
    if (n > 0 && n <= SIZE_MAX / sizeof(dump_item)) {
        items = (dump_item *)malloc(n * sizeof(dump_item));
        if (items) {
            size_t k = 0;
            for (size_t i = 0; i < dbg_blocks.cap; i++) {
                if (dbg_blocks.slots[i].state != 1) continue;
                int b = dbg_block_bucket(dbg_blocks.slots[i].rec.block_type);
                if (b == DBG_CRT_BLOCK || b == DBG_IGNORE_BLOCK || b == DBG_FREE_BLOCK) continue;
                if (dbg_blocks.slots[i].rec.request_num >= min_req)
                    items[k++] = { dbg_blocks.slots[i].key, dbg_blocks.slots[i].rec };
            }
        } else {
            n = 0;
        }
    } else {
        n = 0;
    }
    pthread_mutex_unlock(&dbg_heap_lock);

    tt::UnwindUndo items_undo(items, free);
    crt_dump_client_t dump_fn = __atomic_load_n(&dbg_dump_client, __ATOMIC_ACQUIRE);
    for (size_t i = 0; i < n; i++) {
        const dump_item &it = items[i];
        char line[512];
        size_t flen = 0;
        if (it.rec.filename && tt_safe_strnlen(it.rec.filename, 1, 260, &flen) && flen > 0) {
            char fname[261];
            memcpy(fname, it.rec.filename, flen);
            fname[flen] = 0;
            snprintf(line, sizeof(line), "%s(%d) : {%ld} block at %p, %zu bytes long.\n",
                     fname, it.rec.line_number, (long)it.rec.request_num, it.ptr, it.rec.size);
        } else {
            snprintf(line, sizeof(line), "{%ld} block at %p, %zu bytes long.\n",
                     (long)it.rec.request_num, it.ptr, it.rec.size);
        }
        dbg_report_emit(DBG_REPORT_WARN, line);
        if (dump_fn && dbg_block_bucket(it.rec.block_type) == DBG_CLIENT_BLOCK &&
            tt_code_callable((const void *)dump_fn)) {
            tt::AppCall app;
            dump_fn(it.ptr, it.rec.size);
        }
    }
    items_undo.end();
    free(items);
}

static CDECL int tt__CrtDumpMemoryLeaks(void)
{
    bool has_leaks = false;
    pthread_mutex_lock(&dbg_heap_lock);
    dbg_prune_freed_locked();
    for (size_t i = 0; i < dbg_blocks.cap; i++) {
        if (dbg_blocks.slots[i].state != 1) continue;
        int b = dbg_block_bucket(dbg_blocks.slots[i].rec.block_type);
        if (b == DBG_NORMAL_BLOCK || b == DBG_CLIENT_BLOCK) { has_leaks = true; break; }
    }
    pthread_mutex_unlock(&dbg_heap_lock);
    if (!has_leaks) return 0;
    dbg_report_emit(DBG_REPORT_WARN, "Detected memory leaks!\nDumping objects ->\n");
    tt__CrtMemDumpAllObjectsSince(nullptr);
    dbg_report_emit(DBG_REPORT_WARN, "Object dump complete.\n");
    return 1;
}

static CDECL int tt__chvalidator_l(void *loc, int c, int mask)
{
    if (c == -1 || c < -128 || c > 255) return 0;
    return (int)((loc ? crt_pctype_of(loc) : crt_pctype_cur())[(unsigned char)c] & (WORD)mask);
}

static CDECL int tt__chvalidator(int c, int mask)
{
    return tt__chvalidator_l(nullptr, c, mask);
}

/* ------------------------------------------------------------------ msvcr70 / msvcr71 exports */

static CDECL void *tt__CRT_RTC_INIT(void *res0, void **res1, int res2, int res3, int res4)
{
    (void)res0; (void)res1; (void)res2; (void)res4;
    if (res3) __atomic_fetch_add(&crt_rtc_init_count, 1, __ATOMIC_RELAXED);
    return nullptr;
}

static CDECL sec_err_handler_t tt__set_security_error_handler(sec_err_handler_t handler)
{
    return __atomic_exchange_n(&crt_sec_err_handler, handler, __ATOMIC_ACQ_REL);
}

static CDECL void __attribute__((noreturn)) tt___security_error_handler(int code, void *data)
{
    sec_err_handler_t fn = __atomic_load_n(&crt_sec_err_handler, __ATOMIC_ACQUIRE);
    if (fn && tt_code_callable((const void *)fn)) {
        tt::AppCall app;
        fn(code, data);
    } else {
        tt_log("CRT security error handler invoked (code=%d, data=%p)\n", code, data);
    }
    auto exit_fn = msvcrt_fn<void (CDECL *)(int)>("_exit");
    if (exit_fn) exit_fn(3);
    tt_exit_process(3);
    __builtin_unreachable();
}

static CDECL sec_err_handler_t tt___set_buffer_overrun_handler(sec_err_handler_t handler)
{
    return tt__set_security_error_handler(handler);
}

static CDECL void __attribute__((noreturn)) tt___buffer_overrun(void)
{
    tt___security_error_handler(1 /* _SECERR_BUFFER_OVERRUN */, nullptr);
}

#ifdef __x86_64__
#define UNWIND_MEMBER WINAPI
#else
#define UNWIND_MEMBER __attribute__((thiscall))
#endif

static CDECL void tt___CxxCallUnwindDtor(void *pDtor, void *pThis)
{
    if (pDtor) ((void (UNWIND_MEMBER *)(void *))pDtor)(pThis);
}

static CDECL void tt___CxxCallUnwindVecDtor(void *pVecDtor, void *ptr, size_t size, int count, void *pDtor)
{
    if (pVecDtor) ((void (WINAPI *)(void *, size_t, int, void *))pVecDtor)(ptr, size, count, pDtor);
}

static CDECL WCHAR *tt__cgetws(WCHAR *str)
{
    if (!str || str[0] == 0) { tt_crt_invalid_parameter(); errno = EINVAL; return nullptr; }
    unsigned max_len = (unsigned)str[0];
    WCHAR *buf = str + 2;
    unsigned len = 0;
    auto getwch = msvcrt_fn<unsigned short (CDECL *)(void)>("_getwch");
    auto putwch = msvcrt_fn<unsigned short (CDECL *)(unsigned short)>("_putwch");
    if (!getwch) { str[1] = 0; buf[0] = 0; return nullptr; }
    while (len + 1 < max_len) {
        unsigned short c = getwch();
        if (c == 0xFFFFu /* WEOF */) {
            if (!len) { str[1] = 0; buf[0] = 0; return nullptr; }
            break;
        }
        if (c == '\r' || c == '\n') { if (putwch) { putwch('\r'); putwch('\n'); } break; }
        if (c == '\b' || c == 0x7F) {
            if (len > 0) { len--; if (putwch) { putwch('\b'); putwch(' '); putwch('\b'); } }
            continue;
        }
        buf[len++] = (WCHAR)c;
        if (putwch) putwch(c);
    }
    buf[len] = 0;
    str[1] = (WCHAR)len;
    return buf;
}

/* msvcr71 C++ counted swprintf / vswprintf overloads (both wchar_t and unsigned short manglings) */
static CDECL int tt_msvcr71_vswprintf(WCHAR *buf, size_t count, const WCHAR *fmt, void *args)
{
    auto fn = msvcrt_fn<int (CDECL *)(WCHAR *, size_t, const WCHAR *, void *)>("_vsnwprintf");
    return fn ? fn(buf, count, fmt, args) : -1;
}

static CDECL int tt_msvcr71_swprintf(WCHAR *buf, size_t count, const WCHAR *fmt, ...)
{
    tt_va_list ap;
    tt_va_start(ap, fmt);
    int r = tt_msvcr71_vswprintf(buf, count, fmt, (void *)ap);
    tt_va_end(ap);
    return r;
}

/* ---- Additional debug CRT (_Crt* / *_dbg) & __ExceptionPtr* / C++ RTTI exports on msvcrt ---- */
static CDECL int tt__CrtDbgReportWV(int report_type, const WCHAR *filename, int linenumber,
                                    const WCHAR *module_name, const WCHAR *format, void *ap)
{
    if (report_type < 0 || report_type >= DBG_REPORT_ERRCNT) {
        tt_crt_invalid_parameter();
        errno = EINVAL;
        return -1;
    }
    WCHAR wbody[1024];
    wbody[0] = 0;
    if (format) {
        auto vsnwp = msvcrt_fn<int (CDECL *)(WCHAR *, size_t, const WCHAR *, void *)>("_vsnwprintf");
        if (vsnwp) {
            int n = vsnwp(wbody, 1023, format, ap);
            wbody[(n >= 0 && n < 1024) ? n : 1023] = 0;
        }
    }
    char *ufile = filename ? tt_w2u(filename, -1) : nullptr;
    char *umod  = module_name ? tt_w2u(module_name, -1) : nullptr;
    char *ubody = tt_w2u(wbody, -1);
    int r = tt__CrtDbgReport(report_type, ufile, linenumber, umod, "%s", ubody ? ubody : "");
    free(ufile); free(umod); free(ubody);
    return r;
}
static CDECL int tt__CrtDbgReportW(int report_type, const WCHAR *filename, int linenumber,
                                   const WCHAR *module_name, const WCHAR *format, ...)
{
    tt_va_list ap; tt_va_start(ap, format);
    int r = tt__CrtDbgReportWV(report_type, filename, linenumber, module_name, format, (void *)ap);
    tt_va_end(ap);
    return r;
}
static CDECL int tt__CrtReportBlockType(const void *p)
{
    if (!p) return -1;
    pthread_mutex_lock(&dbg_heap_lock);
    DbgBlockMap::Slot *it = dbg_blocks.find((void *)p);
    int bt = it ? it->rec.block_type : 1 /* _NORMAL_BLOCK */;
    pthread_mutex_unlock(&dbg_heap_lock);
    return bt;
}
static CDECL int tt__CrtSetReportHook2(int mode, void *pfn)
{
    /* _CRT_RPTHOOK_INSTALL == 0, _CRT_RPTHOOK_REMOVE == 1 */
    if ((mode != 0 && mode != 1) || !pfn) { tt_crt_invalid_parameter(); errno = EINVAL; return -1; }
    auto h = (crt_report_hook_t)pfn;
    if (mode == 0) {
        tt__CrtSetReportHook(h);
        return 1;
    }
    if (__atomic_load_n(&dbg_report_hook, __ATOMIC_ACQUIRE) == h)
        tt__CrtSetReportHook(nullptr);
    return 0;
}

static CDECL void *tt__aligned_malloc_dbg(size_t sz, size_t align, const char *, int)
{ auto f = msvcrt_fn<void *(CDECL *)(size_t, size_t)>("_aligned_malloc"); return f ? f(sz, align) : nullptr; }
static CDECL void tt__aligned_free_dbg(void *p)
{ auto f = msvcrt_fn<void (CDECL *)(void *)>("_aligned_free"); if (f) f(p); }
static CDECL void *tt__aligned_realloc_dbg(void *p, size_t sz, size_t align, const char *, int)
{ auto f = msvcrt_fn<void *(CDECL *)(void *, size_t, size_t)>("_aligned_realloc"); return f ? f(p, sz, align) : nullptr; }
static CDECL void *tt__aligned_offset_malloc_dbg(size_t sz, size_t align, size_t off, const char *, int)
{ auto f = msvcrt_fn<void *(CDECL *)(size_t, size_t, size_t)>("_aligned_offset_malloc"); return f ? f(sz, align, off) : nullptr; }
static CDECL void *tt__aligned_offset_realloc_dbg(void *p, size_t sz, size_t align, size_t off, const char *, int)
{ auto f = msvcrt_fn<void *(CDECL *)(void *, size_t, size_t, size_t)>("_aligned_offset_realloc"); return f ? f(p, sz, align, off) : nullptr; }
static CDECL char *tt__fullpath_dbg(char *abs, const char *rel, size_t max_len, int, const char *, int)
{ auto f = msvcrt_fn<char *(CDECL *)(char *, const char *, size_t)>("_fullpath"); return f ? f(abs, rel, max_len) : nullptr; }
static CDECL WCHAR *tt__wfullpath_dbg(WCHAR *abs, const WCHAR *rel, size_t max_len, int, const char *, int)
{ auto f = msvcrt_fn<WCHAR *(CDECL *)(WCHAR *, const WCHAR *, size_t)>("_wfullpath"); return f ? f(abs, rel, max_len) : nullptr; }
static CDECL char *tt__tempnam_dbg(const char *dir, const char *pfx, int, const char *, int)
{ auto f = msvcrt_fn<char *(CDECL *)(const char *, const char *)>("_tempnam"); return f ? f(dir, pfx) : nullptr; }
static CDECL WCHAR *tt__wtempnam_dbg(const WCHAR *dir, const WCHAR *pfx, int, const char *, int)
{ auto f = msvcrt_fn<WCHAR *(CDECL *)(const WCHAR *, const WCHAR *)>("_wtempnam"); return f ? f(dir, pfx) : nullptr; }
static CDECL unsigned char *tt_mbsdup_dbg(const unsigned char *s, int bt, const char *file, int line)
{ return (unsigned char *)tt__strdup_dbg((const char *)s, bt, file, line); }

/* __ExceptionPtr* (refcounted Windows exception_ptr layout: { void *ptr; void *ctrl; }) */
namespace {
struct ExcPtrObj {
    int32_t refs = 1;
    DWORD code = 0xE06D7363u;
    DWORD flags = 1u;
    DWORD nparams = 0;
    ULONG_PTR params[4] = {};
    void *obj_copy = nullptr;
    size_t obj_size = 0;
    void *dtor_addr = nullptr;
    void *copy_addr = nullptr;
    bool copy_vb = false;
};
struct ExcPtrSlot {
    ExcPtrObj *ptr;
    void *ctrl;
};
static void ep_addref(ExcPtrObj *o) { if (o) __atomic_add_fetch(&o->refs, 1, __ATOMIC_RELAXED); }
static void ep_free_unconstructed(void *p)
{
    auto *o = (ExcPtrObj *)p;
    if (o->obj_copy) tt_heap_free(o->obj_copy);
    delete o;
}
#ifdef __x86_64__
static void ep_copy_obj(void *dst, const void *src, size_t sz, void *copy_addr, bool copy_vb)
{
    if (copy_addr && tt_code_callable(copy_addr)) {
        tt::AppCall app;
        if (copy_vb) ((void (WINAPI *)(void *, const void *, int))copy_addr)(dst, src, 1);
        else ((void (WINAPI *)(void *, const void *))copy_addr)(dst, src);
    } else {
        memcpy(dst, src, sz);
    }
}
#endif
static void ep_release(ExcPtrObj *o)
{
    if (!o) return;
    if (__atomic_sub_fetch(&o->refs, 1, __ATOMIC_ACQ_REL) == 0) {
        if (o->obj_copy) {
#ifdef __x86_64__
            if (o->dtor_addr && tt_code_callable(o->dtor_addr)) {
                tt::UnwindUndo undo(o, ep_free_unconstructed);
                { tt::AppCall app; ((void (WINAPI *)(void *))o->dtor_addr)(o->obj_copy); }
                undo.end();
            }
#endif
            tt_heap_free(o->obj_copy);
        }
        delete o;
    }
}
static void ep_release_undo(void *p) { ep_release((ExcPtrObj *)p); }
} // namespace

static CDECL void tt___ExceptionPtrCreate(void *p)
{
    if (!p || !tt_mem_writable(p, sizeof(ExcPtrSlot))) return;
    memset(p, 0, sizeof(ExcPtrSlot));
}
static CDECL void tt___ExceptionPtrDestroy(void *p)
{
    if (!p || !tt_mem_writable(p, sizeof(ExcPtrSlot))) return;
    auto *s = (ExcPtrSlot *)p;
    ExcPtrObj *o = s->ptr;
    s->ptr = nullptr; s->ctrl = nullptr;
    ep_release(o);
}
static CDECL void tt___ExceptionPtrCopy(void *dst, const void *src)
{
    if (!dst || !tt_mem_writable(dst, sizeof(ExcPtrSlot))) return;
    ExcPtrSlot s{};
    if (src && tt_mem_readable(src, sizeof(ExcPtrSlot))) memcpy(&s, src, sizeof s);
    ep_addref(s.ptr);
    memcpy(dst, &s, sizeof s);
}
static CDECL void tt___ExceptionPtrAssign(void *dst, const void *src)
{
    if (!dst || !tt_mem_writable(dst, sizeof(ExcPtrSlot))) return;
    ExcPtrSlot old_s{}, new_s{};
    memcpy(&old_s, dst, sizeof old_s);
    if (src && tt_mem_readable(src, sizeof(ExcPtrSlot))) memcpy(&new_s, src, sizeof new_s);
    if (old_s.ptr == new_s.ptr) return;
    ep_addref(new_s.ptr);
    memcpy(dst, &new_s, sizeof new_s);
    ep_release(old_s.ptr);
}
static CDECL bool tt___ExceptionPtrCompare(const void *a, const void *b)
{
    ExcPtrSlot sa{}, sb{};
    if (a && tt_mem_readable(a, sizeof sa)) memcpy(&sa, a, sizeof sa);
    if (b && tt_mem_readable(b, sizeof sb)) memcpy(&sb, b, sizeof sb);
    return sa.ptr == sb.ptr;
}
static CDECL bool tt___ExceptionPtrToBool(const void *p)
{
    ExcPtrSlot s{};
    if (p && tt_mem_readable(p, sizeof s)) memcpy(&s, p, sizeof s);
    return s.ptr != nullptr;
}
static CDECL void tt___ExceptionPtrSwap(void *a, void *b)
{
    if (!a || !b || !tt_mem_writable(a, sizeof(ExcPtrSlot)) || !tt_mem_writable(b, sizeof(ExcPtrSlot))) return;
    ExcPtrSlot sa{}, sb{};
    memcpy(&sa, a, sizeof sa);
    memcpy(&sb, b, sizeof sb);
    memcpy(a, &sb, sizeof sb);
    memcpy(b, &sa, sizeof sa);
}
static CDECL void tt___ExceptionPtrCurrentException(void *dst)
{
    tt___ExceptionPtrCreate(dst);
}
static CDECL void tt___ExceptionPtrCopyException(void *dst, const void *obj, const void *ti)
{
    if (!dst || !tt_mem_writable(dst, sizeof(ExcPtrSlot))) return;
    auto publish = [&](const ExcPtrSlot &ns, ExcPtrSlot *old_out) -> bool {
        if (!tt_mem_writable(dst, sizeof ns)) return false;
        if (!tt_peek_copy(old_out, dst, sizeof *old_out)) return false;
        return tt_probe_poke_copy(dst, &ns, sizeof ns);
    };
    auto *o = new (std::nothrow) ExcPtrObj();
    if (o) {
        tt::UnwindUndo undo(o, ep_free_unconstructed);
        o->code = 0xE06D7363u;
        o->flags = 1u;
#ifdef __x86_64__
        ULONG_PTR mod_base = ti ? tt::with_module_by_addr(ti, [](tt_module *m) -> ULONG_PTR {
            return m ? (ULONG_PTR)m->base : 0;
        }) : 0;
        o->nparams = 4u;
        o->params[3] = mod_base;
#else
        o->nparams = 3u;
#endif
        struct ep_ti_t { DWORD attr, dtor, fwd, cta; };
        struct ep_cta_t { DWORD count; DWORD info[1]; };
        struct ep_ct_t { DWORD prop, ptype; int mdisp, pdisp, vdisp, size; DWORD copy; };
        bool copy_failed = false;
        ep_ti_t tinfo{};
        if (obj && ti && tt_peek_copy(&tinfo, ti, sizeof tinfo)) {
            auto resolve = [&](DWORD v) -> const void * {
                if (!v) return nullptr;
#ifdef __x86_64__
                return mod_base ? (const void *)(mod_base + (uintptr_t)v) : nullptr;
#else
                return (const void *)(uintptr_t)v;
#endif
            };
            const void *cta_p = resolve(tinfo.cta);
            ep_cta_t cta{};
            if (cta_p && tt_peek_copy(&cta, cta_p, sizeof cta) && cta.count > 0) {
                const void *ct_p = resolve(cta.info[0]);
                ep_ct_t ct{};
                if (ct_p && tt_peek_copy(&ct, ct_p, sizeof ct) && ct.size > 0) {
                    const size_t sz = (size_t)ct.size;
                    if (!tt_mem_readable(obj, sz)) {
                        copy_failed = true;
                    } else {
                        o->obj_copy = tt_heap_alloc(sz, true);
                        if (!o->obj_copy) {
                            copy_failed = true;
                        } else {
                            o->obj_size = sz;
                            const void *dtor_p = resolve(tinfo.dtor);
                            o->dtor_addr = (dtor_p && tt_code_callable(dtor_p)) ? (void *)dtor_p : nullptr;
#ifdef __x86_64__
                            const void *copy_p = (!(ct.prop & 1u)) ? resolve(ct.copy) : nullptr;
                            if (copy_p && tt_code_callable(copy_p)) {
                                o->copy_addr = (void *)copy_p;
                                o->copy_vb = (ct.prop & 4u) != 0;
                                tt::AppCall app;
                                if (o->copy_vb) ((void (WINAPI *)(void *, const void *, int))copy_p)(o->obj_copy, obj, 1);
                                else ((void (WINAPI *)(void *, const void *))copy_p)(o->obj_copy, obj);
                            } else if (!tt_peek_copy(o->obj_copy, obj, o->obj_size)) {
                                copy_failed = true;
                            }
#else
                            if (!tt_peek_copy(o->obj_copy, obj, o->obj_size)) copy_failed = true;
#endif
                        }
                    }
                }
            }
        }
        if (copy_failed) {
            undo.end();
            ep_free_unconstructed(o);
            ExcPtrSlot old_s{}, ns{ nullptr, nullptr };
            if (publish(ns, &old_s)) ep_release(old_s.ptr);
        } else {
            o->params[0] = 0x19930520u;
            o->params[1] = (ULONG_PTR)(o->obj_copy ? o->obj_copy : obj);
            o->params[2] = (ULONG_PTR)ti;
            ExcPtrSlot old_s{}, ns{ o, o };
            bool ok = publish(ns, &old_s);
            undo.end();
            if (!ok) {
                ep_release(o);
                return;
            }
            ep_release(old_s.ptr);
        }
    } else {
        ExcPtrSlot old_s{}, ns{ nullptr, nullptr };
        if (publish(ns, &old_s)) ep_release(old_s.ptr);
    }
}
static void __attribute__((noinline, noclone)) ep_probe_stack(size_t need)
{
    volatile uint8_t pad[2048];
    pad[0] = 0;
    pad[sizeof pad - 1] = 0;
    if (need > sizeof pad) ep_probe_stack(need - sizeof pad);
    __asm__ volatile("" : "+m"(pad));
}
static void __attribute__((noinline, cold, noreturn))
ep_rethrow_large_stack(ExcPtrObj *obj, void (WINAPI *re)(DWORD, DWORD, DWORD, const ULONG_PTR *))
{
    DWORD code, flags, nparams;
    ULONG_PTR params[4];
    size_t sz = obj->obj_size;
    uintptr_t raw = (uintptr_t)__builtin_alloca(sz + 16u);
    void *dst = (void *)((raw + 15u) & ~(uintptr_t)15u);
    {
        tt::UnwindUndo undo(obj, ep_release_undo);
        code = obj->code;
        flags = obj->flags;
        nparams = obj->nparams;
        memcpy(params, obj->params, sizeof params);
        memset(dst, 0, sz);
#ifdef __x86_64__
        ep_copy_obj(dst, obj->obj_copy, sz, obj->copy_addr, obj->copy_vb);
#else
        memcpy(dst, obj->obj_copy, sz);
#endif
        params[1] = (ULONG_PTR)dst;
        undo.end();
    }
    ep_release(obj);
    re(code, flags, nparams, params);
    tt_exit_process(3);
}
static CDECL void __attribute__((noreturn)) tt___ExceptionPtrRethrow(const void *p)
{
    ExcPtrSlot s{};
    if (p && tt_mem_readable(p, sizeof s)) memcpy(&s, p, sizeof s);
    auto re = (void (WINAPI *)(DWORD, DWORD, DWORD, const ULONG_PTR *))tt_builtin_lookup("kernel32", "RaiseException");
    if (re && s.ptr) {
        ep_addref(s.ptr);
        if (s.ptr->obj_copy && s.ptr->obj_size > 512u && s.ptr->obj_size <= SIZE_MAX - 16384u) {
            bool can_stack = true;
            if (tt_thread_has_teb()) {
                const uintptr_t lo = TEB_FIELD(uintptr_t, TEB_DeallocationStack);
                const uintptr_t hi = TEB_FIELD(uintptr_t, TEB_StackBase);
                const uintptr_t here = (uintptr_t)__builtin_frame_address(0);
                if (lo && here >= lo && here < hi && here - lo < s.ptr->obj_size + 16384u)
                    can_stack = false;
            } else if (s.ptr->obj_size > 65536u) {
                can_stack = false;
            }
            if (can_stack) {
                ep_probe_stack(s.ptr->obj_size + 4096u);
                ep_rethrow_large_stack(s.ptr, re);
            }
        }
        DWORD code, flags, nparams;
        ULONG_PTR params[4];
        alignas(16) uint8_t rethrow_buf[512];
        bool need_obj_alive = false;
        {
            tt::UnwindUndo undo(s.ptr, ep_release_undo);
            code = s.ptr->code;
            flags = s.ptr->flags;
            nparams = s.ptr->nparams;
            memcpy(params, s.ptr->params, sizeof params);
            if (s.ptr->obj_copy && s.ptr->obj_size > 0) {
                if (s.ptr->obj_size <= sizeof rethrow_buf) {
                    memset(rethrow_buf, 0, s.ptr->obj_size);
#ifdef __x86_64__
                    ep_copy_obj(rethrow_buf, s.ptr->obj_copy, s.ptr->obj_size, s.ptr->copy_addr, s.ptr->copy_vb);
#else
                    memcpy(rethrow_buf, s.ptr->obj_copy, s.ptr->obj_size);
#endif
                    params[1] = (ULONG_PTR)rethrow_buf;
                } else {
                    need_obj_alive = true;
                }
            }
            undo.end();
        }
        if (need_obj_alive) {
            tt::UnwindUndo hold(s.ptr, ep_release_undo);
            re(code, flags, nparams, params);
            hold.end();
            ep_release(s.ptr);
        } else {
            ep_release(s.ptr);
            re(code, flags, nparams, params);
        }
    }
    if (re) re(0xE06D7363u, 1u, 0, nullptr);
    tt_exit_process(3);
}

/* Legacy msvcrt C++ exception/RTTI exports */
static CDECL void __attribute__((noreturn)) tt_cxx_inconsistency(void)
{
    auto term = msvcrt_fn<void (CDECL *)(void)>("?terminate@@YAXXZ");
    if (term) term();
    tt_exit_process(3);
}
#ifdef __x86_64__
static CDECL void *tt_bad_cast_ctor_alias(void *self, const char *const *msg)
{
    auto fn = msvcrt_fn<void *(CDECL *)(void *, const char *const *)>("??0bad_cast@@QEAA@AEBQEBD@Z");
    return fn ? fn(self, msg) : self;
}
extern "C" CDECL void tt_bad_cast_doraise_impl(const void *self)
{
    const char *msg = "bad cast";
    if (self && tt_mem_readable(self, sizeof(void *) * 2)) {
        const char *m = nullptr;
        memcpy(&m, (const uint8_t *)self + sizeof(void *), sizeof m);
        if (m) msg = m;
    }
    tt_rt_throw(1 /* RT_CAST */, msg);
}
extern "C" CDECL void tt_bad_typeid_doraise_impl(const void *self)
{
    const char *msg = "bad typeid";
    if (self && tt_mem_readable(self, sizeof(void *) * 2)) {
        const char *m = nullptr;
        memcpy(&m, (const uint8_t *)self + sizeof(void *), sizeof m);
        if (m) msg = m;
    }
    tt_rt_throw(0 /* RT_TYPEID */, msg);
}
CXX_GUARDED(tt_bad_cast_doraise, tt_bad_cast_doraise_impl)
CXX_GUARDED(tt_bad_typeid_doraise, tt_bad_typeid_doraise_impl)
static CDECL int tt_is_exception_typeof(const void *ti, const void *ep)
{
    auto fn = msvcrt_fn<int (CDECL *)(const void *, const void *)>("_is_exception_typeof");
    return fn ? fn(ti, ep) : 0;
}
static CDECL const char *tt_type_info_name_x64(const void *self, void *node)
{
    if (!self || !tt_mem_readable(self, sizeof(void *) * 2)) return "";
    auto fn = msvcrt_fn<const char *(CDECL *)(const void *, void *)>("__std_type_info_name");
    if (fn) return fn((const uint8_t *)self + sizeof(void *), node);
    auto fn2 = msvcrt_fn<const char *(CDECL *)(const void *)>("?name@type_info@@QEBAPEBDXZ");
    return fn2 ? fn2(self) : "";
}
#endif

/* ------------------------------------------------------------------ export tables */

TT_EXPORTS("msvcrt", crt_legacy_shared,
    TT_X(__p__amblksiz), TT_X(__p__fileinfo),
#ifdef __x86_64__
    { "_fileinfo", (void *)&crt_fileinfo },
#endif
    TT_X(_get_fileinfo), TT_X(_set_fileinfo),
    TT_X(_longjmpex), TT_X(_getsystime), TT_X(_setsystime), TT_X(_heapused),
    TT_X(_ismbbalnum), TT_X(_ismbbalpha), TT_X(_ismbbgraph), TT_X(_ismbbkalnum),
    TT_X(_ismbbkprint), TT_X(_ismbbkpunct), TT_X(_ismbbprint), TT_X(_ismbbpunct),
    TT_X(_cgetws),
#ifdef __x86_64__
    { "_crtAssertBusy", (void *)&crt_assert_busy },
    { "_crtBreakAlloc", (void *)&crt_break_alloc },
    { "_crtDbgFlag",    (void *)&crt_dbg_flag },
#endif
    TT_X(_malloc_dbg), TT_X(_calloc_dbg), TT_X(_realloc_dbg), TT_X(_expand_dbg),
    TT_X(_free_dbg), TT_X(_msize_dbg), TT_X(_strdup_dbg), TT_X(_wcsdup_dbg), TT_X(mbsdup_dbg),
    TT_X(_aligned_malloc_dbg), TT_X(_aligned_free_dbg), TT_X(_aligned_realloc_dbg),
    TT_X(_aligned_offset_malloc_dbg), TT_X(_aligned_offset_realloc_dbg),
    TT_X(_fullpath_dbg), TT_X(_wfullpath_dbg), TT_X(_tempnam_dbg), TT_X(_wtempnam_dbg),
    TT_X(_CrtSetDbgFlag), TT_X(_CrtSetBreakAlloc), TT_X(_CrtSetAllocHook),
    TT_X(_CrtSetDumpClient), TT_X(_CrtSetReportHook), TT_X(_CrtSetReportHook2),
    TT_X(_CrtSetReportMode), TT_X(_CrtSetReportFile),
    TT_X(_CrtDbgReport), TT_X(_CrtDbgReportV), TT_X(_CrtDbgReportW), TT_X(_CrtDbgReportWV), TT_X(_CrtDbgBreak),
    TT_X(_CrtCheckMemory), TT_X(_CrtIsValidHeapPointer), TT_X(_CrtIsValidPointer),
    TT_X(_CrtIsMemoryBlock), TT_X(_CrtReportBlockType), TT_X(_CrtSetDbgBlockType),
    TT_X(_CrtDoForAllClientObjects), TT_X(_CrtMemCheckpoint), TT_X(_CrtMemDifference),
    TT_X(_CrtMemDumpStatistics), TT_X(_CrtMemDumpAllObjectsSince), TT_X(_CrtDumpMemoryLeaks),
    TT_X(_chvalidator), TT_X(_chvalidator_l),
    TT_X(__ExceptionPtrCreate), TT_X(__ExceptionPtrDestroy), TT_X(__ExceptionPtrCopy),
    TT_X(__ExceptionPtrAssign), TT_X(__ExceptionPtrCompare), TT_X(__ExceptionPtrToBool),
    TT_X(__ExceptionPtrSwap), TT_X(__ExceptionPtrCurrentException),
    TT_X(__ExceptionPtrCopyException), TT_X(__ExceptionPtrRethrow),
    { "?_inconsistency@@YAXXZ", (void *)tt_cxx_inconsistency }
#ifdef __x86_64__
    , { "??0bad_cast@@AAE@PBQBD@Z", (void *)tt_bad_cast_ctor_alias },
    { "??0bad_cast@@QAE@ABQBD@Z", (void *)tt_bad_cast_ctor_alias },
    { "?_Doraise@bad_cast@@MEBAXXZ", (void *)tt_bad_cast_doraise },
    { "?_Doraise@bad_typeid@@MEBAXXZ", (void *)tt_bad_typeid_doraise },
    { "?_is_exception_typeof@@YAHAEBVtype_info@@PEAU_EXCEPTION_POINTERS@@@Z", (void *)tt_is_exception_typeof },
    { "?name@type_info@@QEBAPEBDPEAU__type_info_node@@@Z", (void *)tt_type_info_name_x64 }
#endif
)

#ifndef __x86_64__
TT_EXPORTS("msvcrt", crt_legacy_i386,
    TT_X(_chkesp),
    TT_X(_adj_fdiv_m16i), TT_X(_adj_fdiv_m32), TT_X(_adj_fdiv_m32i), TT_X(_adj_fdiv_m64),
    TT_X(_adj_fdiv_r), TT_X(_adj_fdivr_m16i), TT_X(_adj_fdivr_m32), TT_X(_adj_fdivr_m32i),
    TT_X(_adj_fdivr_m64), TT_X(_adj_fpatan), TT_X(_adj_fprem), TT_X(_adj_fprem1),
    TT_X(_adj_fptan), TT_X(_safe_fdiv), TT_X(_safe_fdivr), TT_X(_safe_fprem), TT_X(_safe_fprem1),
    TT_X(_inp), TT_X(_inpw), TT_X(_inpd), TT_X(_outp), TT_X(_outpw), TT_X(_outpd))
#endif

TT_EXPORTS("crtdll", crtdll_exports,
    TT_X(__GetMainArgs), TT_X(_matherr),
    TT_X(_strdec), TT_X(_strinc), TT_X(_strncnt), TT_X(_strnextc), TT_X(_strninc), TT_X(_strspnp)
#ifdef __x86_64__
    , { "_HUGE_dll",        (void *)&crtdll_huge_fallback },
    { "__argc_dll",       (void *)&crtdll_argc_fallback },
    { "__argv_dll",       (void *)&crtdll_argv_fallback },
    { "__mb_cur_max_dll", (void *)&crtdll_mb_cur_max_fallback },
    { "_acmdln_dll",      (void *)&crtdll_acmdln_fallback },
    { "_aexit_rtn_dll",   (void *)&crtdll_aexit_rtn_fallback },
    { "_basemajor_dll",   (void *)&crtdll_basemajor },
    { "_baseminor_dll",   (void *)&crtdll_baseminor },
    { "_baseversion_dll", (void *)&crtdll_baseversion },
    { "_commode_dll",     (void *)&crtdll_commode_fallback },
    { "_cpumode_dll",     (void *)&crtdll_cpumode },
    { "_daylight_dll",    (void *)&crt_daylight },
    { "_environ_dll",     (void *)&crtdll_environ_fallback },
    { "_fileinfo_dll",    (void *)&crt_fileinfo },
    { "_fmode_dll",       (void *)&crtdll_fmode_fallback },
    { "_osmajor_dll",     (void *)&crtdll_winmajor_fallback },
    { "_osminor_dll",     (void *)&crtdll_winminor_fallback },
    { "_osmode_dll",      (void *)&crtdll_osmode },
    { "_osver_dll",       (void *)&crtdll_osver_fallback },
    { "_osversion_dll",   (void *)&crtdll_winver_fallback },
    { "_pctype_dll",      (void *)&ctype_ptr },
    { "_pgmptr_dll",      (void *)&crtdll_pgmptr_fallback },
    { "_pwctype_dll",     (void *)&pwctype_ptr },
    { "_sys_nerr_dll",    (void *)&crtdll_sys_nerr_fallback },
    { "_timezone_dll",    (void *)&crt_timezone },
    { "_winmajor_dll",    (void *)&crtdll_winmajor_fallback },
    { "_winminor_dll",    (void *)&crtdll_winminor_fallback },
    { "_winver_dll",      (void *)&crtdll_winver_fallback }
#endif
)

#ifndef __x86_64__
/* Back direct _fileinfo / _crtAssertBusy / _crtBreakAlloc / _crtDbgFlag and crtdll *_dll data exports
 * on the exact same < 2 GiB CrtDbgCells slab returned by __p__* so non-LAA i386 never sees >= 2 GiB
 * host .bss or split-brain. */
static tt_export crt_dbg_data_exp[4];
static tt_export_table crt_dbg_data_tab = { "msvcrt", crt_dbg_data_exp, 4, NULL };
static tt_export crtdll_data_exp[28];
static tt_export_table crtdll_data_tab = { "crtdll", crtdll_data_exp, 28, NULL };
__attribute__((constructor)) static void crt_dbg_data_init(void)
{
    CrtDbgCells *c = crt_dbg_cells();
    if (!c) return;
    crt_dbg_data_exp[0] = { "_crtAssertBusy", (void *)&c->assert_busy };
    crt_dbg_data_exp[1] = { "_crtBreakAlloc", (void *)&c->break_alloc };
    crt_dbg_data_exp[2] = { "_crtDbgFlag",    (void *)&c->dbg_flag };
    crt_dbg_data_exp[3] = { "_fileinfo",      (void *)&c->fileinfo };
    tt_register_exports(&crt_dbg_data_tab);

    crtdll_data_exp[0]  = { "_HUGE_dll",        (void *)&c->huge_fb };
    crtdll_data_exp[1]  = { "__argc_dll",       (void *)&c->argc_fb };
    crtdll_data_exp[2]  = { "__argv_dll",       (void *)&c->argv_fb };
    crtdll_data_exp[3]  = { "__mb_cur_max_dll", (void *)&c->mb_cur_max_fb };
    crtdll_data_exp[4]  = { "_acmdln_dll",      (void *)&c->acmdln_fb };
    crtdll_data_exp[5]  = { "_aexit_rtn_dll",   (void *)&c->aexit_rtn_fb };
    crtdll_data_exp[6]  = { "_basemajor_dll",   (void *)&c->basemajor };
    crtdll_data_exp[7]  = { "_baseminor_dll",   (void *)&c->baseminor };
    crtdll_data_exp[8]  = { "_baseversion_dll", (void *)&c->osver_fb };
    crtdll_data_exp[9]  = { "_commode_dll",     (void *)&c->commode_fb };
    crtdll_data_exp[10] = { "_cpumode_dll",     (void *)&c->cpumode };
    crtdll_data_exp[11] = { "_daylight_dll",    (void *)&c->daylight_fb };
    crtdll_data_exp[12] = { "_environ_dll",     (void *)&c->environ_fb };
    crtdll_data_exp[13] = { "_fileinfo_dll",    (void *)&c->fileinfo };
    crtdll_data_exp[14] = { "_fmode_dll",       (void *)&c->fmode_fb };
    crtdll_data_exp[15] = { "_osmajor_dll",     (void *)&c->winmajor_fb };
    crtdll_data_exp[16] = { "_osminor_dll",     (void *)&c->winminor_fb };
    crtdll_data_exp[17] = { "_osmode_dll",      (void *)&c->osmode };
    crtdll_data_exp[18] = { "_osver_dll",       (void *)&c->osver_fb };
    crtdll_data_exp[19] = { "_osversion_dll",   (void *)&c->winver_fb };
    crtdll_data_exp[20] = { "_pctype_dll",      (void *)&c->pctype_fb };
    crtdll_data_exp[21] = { "_pgmptr_dll",      (void *)&c->pgmptr_fb };
    crtdll_data_exp[22] = { "_pwctype_dll",     (void *)&c->pwctype_fb };
    crtdll_data_exp[23] = { "_sys_nerr_dll",    (void *)&c->sys_nerr_fb };
    crtdll_data_exp[24] = { "_timezone_dll",    (void *)&c->timezone_fb };
    crtdll_data_exp[25] = { "_winmajor_dll",    (void *)&c->winmajor_fb };
    crtdll_data_exp[26] = { "_winminor_dll",    (void *)&c->winminor_fb };
    crtdll_data_exp[27] = { "_winver_dll",      (void *)&c->winver_fb };
    tt_register_exports(&crtdll_data_tab);
}
#endif

TT_EXPORTS("msvcrtd", msvcrtd_exports,
    TT_X(__p__crtAssertBusy), TT_X(__p__crtBreakAlloc), TT_X(__p__crtDbgFlag),
#ifdef __x86_64__
    { "??2@YAPEAX_KHPEBDH@Z",  (void *)tt_msvcrtd_operator_new_dbg },
    { "??_U@YAPEAX_KHPEBDH@Z", (void *)tt_msvcrtd_operator_new_dbg }
#else
    { "??2@YAPAXIHPBDH@Z",     (void *)tt_msvcrtd_operator_new_dbg },
    { "??_U@YAPAXIHPBDH@Z",    (void *)tt_msvcrtd_operator_new_dbg }
#endif
)

TT_EXPORTS("msvcr70", msvcr70_exports,
    TT_X(_CRT_RTC_INIT),
    TT_X(_set_security_error_handler), TT_X(__security_error_handler),
    TT_X(__set_buffer_overrun_handler), TT_X(__buffer_overrun),
    TT_X(__CxxCallUnwindDtor), TT_X(__CxxCallUnwindVecDtor))

TT_EXPORTS("msvcr71", msvcr71_exports,
    TT_X(_CRT_RTC_INIT),
    TT_X(_set_security_error_handler), TT_X(__security_error_handler),
    TT_X(__set_buffer_overrun_handler), TT_X(__buffer_overrun),
    TT_X(__CxxCallUnwindDtor), TT_X(__CxxCallUnwindVecDtor),
    { "?swprintf@@YAHPAGIPBGZZ",      (void *)tt_msvcr71_swprintf },
    { "?swprintf@@YAHPA_WIPB_WZZ",    (void *)tt_msvcr71_swprintf },
    { "?vswprintf@@YAHPAGIPBGPAD@Z",  (void *)tt_msvcr71_vswprintf },
    { "?vswprintf@@YAHPA_WIPB_WPAD@Z",(void *)tt_msvcr71_vswprintf })
