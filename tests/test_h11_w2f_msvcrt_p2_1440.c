/*
 * Regression test for Hunt-11 Wave 2F (H11C-9, H11C-10, H11C-15, H11C-16, H11C-17, H11C-18):
 *   - H11C-9:  i386 C++ EH processing_throw unwind/longjmp leak & tmark longjmp/nested clobber
 *   - H11C-10: __ExceptionPtrRethrow refcount hold & __ExceptionPtrCopyException copy-ctor throw leak
 *   - H11C-15: _lsearch rejects cmp==NULL, width==0, base==NULL without appending
 *   - H11C-16: _XcptFilter exact _FPE_* subcodes, atomic SIG_IGN, __fpecode & __pxcptinfoptrs
 *   - H11C-17: _o_bsearch & _o__wcsicmp validation, _o_bsearch(NULL, ...) pause, _o_bsearch_s(NULL, ...) _o_ refusal
 *   - H11C-18: scanf field-width overflow saturation (no wrap to 0 or small width)
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <stdarg.h>
#include <signal.h>
#include <errno.h>

static int g_pass, g_fail;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); } \
} while (0)

typedef void (__cdecl *iph_t)(const wchar_t *, const wchar_t *, const wchar_t *, unsigned, uintptr_t);

/* ================================================================== H11C-9 (i386 C++ EH) */
#ifndef __x86_64__
struct i386_type_info { const void *vtable; char *name; char mangled[16]; };
struct i386_this_off { int this_offset, vbase_descr, vbase_offset; };
struct i386_cxx_type { UINT flags; const struct i386_type_info *ti; struct i386_this_off off; UINT size; void *copy_ctor; };
struct i386_cxx_type_tbl { UINT count; const struct i386_cxx_type *info[1]; };
struct i386_cxx_exc_type { UINT flags; void *dtor; void *custom; const struct i386_cxx_type_tbl *tbl; };
struct i386_unwind_info { int prev; void *handler; };
struct i386_catchblock { UINT flags; const struct i386_type_info *ti; int offset; void *handler; };
struct i386_tryblock { int start_level, end_level, catch_level; UINT catchblock_count; const struct i386_catchblock *catchblock; };
struct i386_func_descr {
    UINT magic, unwind_count;
    const struct i386_unwind_info *unwind_table;
    UINT tryblock_count;
    const struct i386_tryblock *tryblock;
    UINT ipmap_count;
    const void *ipmap, *expect_list;
    UINT flags;
};
struct i386_cxx_frame_box {
    void *saved_esp;
    void *next;
    void *handler;
    int trylevel;
    DWORD ebp;
};
struct i386_seh_reg {
    void *next;
    void *handler;
};

static void *g_ms_cxx_fh3 __attribute__((used));
static const struct i386_func_descr *g_cur_descr_a __attribute__((used)), *g_cur_descr_b __attribute__((used));
static void (__cdecl *g_ms_longjmp)(void *, int);
static int (__cdecl *g_ms_setjmp)(void *);
static int (__cdecl *g_ms_uncaught_exceptions)(void);
static BOOL (__cdecl *g_ms_uncaught_exception)(void);
static void (__stdcall *g_ms_cxx_throw)(void *, const void *);

extern int __cdecl cxx_thunk_a(EXCEPTION_RECORD *r, void *f, CONTEXT *c, void *d);
extern int __cdecl cxx_thunk_b(EXCEPTION_RECORD *r, void *f, CONTEXT *c, void *d);
__asm__(
    ".text\n"
    "_cxx_thunk_a:\n"
    "    movl _g_cur_descr_a, %eax\n"
    "    jmp *_g_ms_cxx_fh3\n"
    "_cxx_thunk_b:\n"
    "    movl _g_cur_descr_b, %eax\n"
    "    jmp *_g_ms_cxx_fh3\n"
);

static inline void *fs0_get(void) { void *p; __asm__ volatile("movl %%fs:0, %0" : "=r"(p)); return p; }
static inline void fs0_set(void *p) { __asm__ volatile("movl %0, %%fs:0" : : "r"(p) : "memory"); }

static DWORD g_eh9_jb[16];
static volatile int g_eh9_dtor_uncaught, g_eh9_dtor_bool;

static void __cdecl dtor_raise_seh(void)
{
    g_eh9_dtor_uncaught = g_ms_uncaught_exceptions();
    g_eh9_dtor_bool = g_ms_uncaught_exception() ? 1 : 0;
    RaiseException(0xE0009001u, 0, 0, NULL);
}
static void __cdecl dtor_do_longjmp(void)
{
    g_eh9_dtor_uncaught = g_ms_uncaught_exceptions();
    g_eh9_dtor_bool = g_ms_uncaught_exception() ? 1 : 0;
    g_ms_longjmp(g_eh9_jb, 1);
}
static int __cdecl outer_seh_catch_9001(EXCEPTION_RECORD *r, void *f, CONTEXT *c, void *d)
{
    (void)c; (void)d;
    if ((r->ExceptionFlags & 6) == 0 && r->ExceptionCode == 0xE0009001u) {
        RtlUnwind(f, NULL, r, NULL);
        fs0_set(((struct i386_seh_reg *)f)->next);
        g_ms_longjmp(g_eh9_jb, 1);
    }
    return 1; /* ExceptionContinueSearch */
}
static __attribute__((noinline)) void run_unwind_child(void *target_rec, void *dtor_fn)
{
    struct i386_unwind_info uw = { -1, dtor_fn };
    struct i386_func_descr descr = { 0x19930522u, 1, &uw, 0, NULL, 0, NULL, NULL, 0 };
    g_cur_descr_a = &descr;
    struct i386_cxx_frame_box box;
    box.saved_esp = NULL;
    box.next = fs0_get();
    box.handler = (void *)cxx_thunk_a;
    box.trylevel = 0;
    box.ebp = 0;
    fs0_set(&box.next);
    RtlUnwind(target_rec, NULL, NULL, NULL);
    fs0_set(box.next);
}

static volatile int g_tmark_calls, g_tmark_term, g_tmark_inner_caught, g_tmark_reentered;
static DWORD g_tmark_jb[16];

static void __cdecl on_term_9(void)
{
    g_tmark_term++;
    g_ms_longjmp(g_tmark_jb, 99);
}
static void __cdecl trans_lj(unsigned code, EXCEPTION_POINTERS *ep)
{
    (void)ep;
    if (code == 0xE0009002u) {
        g_tmark_calls++;
        g_ms_longjmp(g_tmark_jb, g_tmark_calls);
    }
}

static const struct i386_type_info g_dummy_ti = { NULL, NULL, ".H" };
static const struct i386_cxx_type g_dummy_ct = { 1, &g_dummy_ti, { 0, -1, 0 }, sizeof(int), NULL };
static const struct i386_cxx_type_tbl g_dummy_tbl = { 1, { &g_dummy_ct } };
static const struct i386_cxx_exc_type g_dummy_exc = { 0, NULL, NULL, &g_dummy_tbl };

static DWORD g_inner_jb[16];

static void __cdecl inner_cont_trampoline(void)
{
    g_ms_longjmp(g_inner_jb, 1);
}
static void *__cdecl inner_catch_funclet(void)
{
    g_tmark_inner_caught++;
    return (void *)inner_cont_trampoline;
}

static __attribute__((noinline)) void run_inner_nested_catch(void)
{
    struct i386_catchblock cb = { 0, NULL, 0, (void *)inner_catch_funclet };
    struct i386_tryblock tb = { 0, 0, 1, 1, &cb };
    struct i386_func_descr descr = { 0x19930522u, 0, NULL, 1, &tb, 0, NULL, NULL, 0 };
    g_cur_descr_b = &descr;
    struct i386_cxx_frame_box box;
    void *old_fs0 = fs0_get();
    box.next = old_fs0;
    box.handler = (void *)cxx_thunk_b;
    box.trylevel = 0;
    box.ebp = 0;
    __asm__ volatile("movl %%esp, %0" : "=m"(box.saved_esp));
    fs0_set(&box.next);
    if (g_ms_setjmp(g_inner_jb) == 0) {
        RaiseException(0xE0009004u, 0, 0, NULL);
    }
    fs0_set(old_fs0);
}

static void __cdecl trans_nested(unsigned code, EXCEPTION_POINTERS *ep)
{
    (void)ep;
    if (code == 0xE0009003u) {
        run_inner_nested_catch();
        /* Inner catch finished; outer tmark MUST still be active when 0xE0009005 escapes to F_outer! */
        RaiseException(0xE0009005u, 0, 0, NULL);
    } else if (code == 0xE0009004u) {
        int val = 42;
        g_ms_cxx_throw(&val, &g_dummy_exc);
    } else if (code == 0xE0009005u) {
        /* Should NEVER reach here: F_outer's tmark should have called terminate()! */
        g_tmark_reentered++;
        g_ms_longjmp(g_tmark_jb, 88);
    }
}

static void test_h11c9_eh32(void)
{
    HMODULE ms = LoadLibraryA("msvcrt.dll");
    g_ms_cxx_fh3 = (void *)GetProcAddress(ms, "__CxxFrameHandler3");
    g_ms_longjmp = (void (__cdecl *)(void *, int))(void *)GetProcAddress(ms, "longjmp");
    g_ms_setjmp = (int (__cdecl *)(void *))(void *)GetProcAddress(ms, "_setjmp");
    g_ms_uncaught_exceptions = (int (__cdecl *)(void))(void *)GetProcAddress(ms, "__uncaught_exceptions");
    g_ms_uncaught_exception = (BOOL (__cdecl *)(void))(void *)GetProcAddress(ms, "__uncaught_exception");
    g_ms_cxx_throw = (void (__stdcall *)(void *, const void *))(void *)GetProcAddress(ms, "_CxxThrowException");
    typedef void (__cdecl *se_tr_t)(unsigned, EXCEPTION_POINTERS *);
    se_tr_t (__cdecl *set_se_tr)(se_tr_t) = (se_tr_t (__cdecl *)(se_tr_t))(void *)GetProcAddress(ms, "_set_se_translator");
    typedef void (__cdecl *term_t)(void);
    term_t (__cdecl *set_term)(term_t) = (term_t (__cdecl *)(term_t))(void *)GetProcAddress(ms, "set_terminate");
    CHECK(g_ms_cxx_fh3 && g_ms_longjmp && g_ms_setjmp && g_ms_uncaught_exceptions && g_ms_uncaught_exception &&
          g_ms_cxx_throw && set_se_tr && set_term, "H11C-9: msvcrt EH exports");
    if (!g_ms_cxx_fh3 || !g_ms_longjmp || !g_ms_setjmp || !g_ms_uncaught_exceptions || !set_se_tr || !set_term) return;

    /* 9a: processing_throw does not leak when destructor exits via SEH */
    {
        CHECK(g_ms_uncaught_exceptions() == 0, "H11C-9a: initial uncaught==0");
        g_eh9_dtor_uncaught = -1; g_eh9_dtor_bool = -1;
        struct i386_seh_reg outer;
        outer.next = fs0_get();
        outer.handler = (void *)outer_seh_catch_9001;
        fs0_set(&outer);
        if (g_ms_setjmp(g_eh9_jb) == 0) {
            run_unwind_child(&outer, (void *)dtor_raise_seh);
        }
        fs0_set(outer.next);
        CHECK(g_eh9_dtor_uncaught == 1 && g_eh9_dtor_bool == 1,
              "H11C-9a: dtor saw uncaught=%d bool=%d", g_eh9_dtor_uncaught, g_eh9_dtor_bool);
        CHECK(g_ms_uncaught_exceptions() == 0 && !g_ms_uncaught_exception(),
              "H11C-9a: processing_throw after dtor SEH=%d", g_ms_uncaught_exceptions());
    }

    /* 9b: processing_throw does not leak when destructor exits via longjmp */
    {
        g_eh9_dtor_uncaught = -1; g_eh9_dtor_bool = -1;
        void *saved_fs0 = fs0_get();
        struct i386_seh_reg target = { saved_fs0, (void *)outer_seh_catch_9001 };
        fs0_set(&target);
        if (g_ms_setjmp(g_eh9_jb) == 0) {
            run_unwind_child(&target, (void *)dtor_do_longjmp);
        }
        fs0_set(saved_fs0);
        CHECK(g_eh9_dtor_uncaught == 1 && g_eh9_dtor_bool == 1,
              "H11C-9b: dtor saw uncaught=%d bool=%d", g_eh9_dtor_uncaught, g_eh9_dtor_bool);
        CHECK(g_ms_uncaught_exceptions() == 0 && !g_ms_uncaught_exception(),
              "H11C-9b: processing_throw after dtor longjmp=%d", g_ms_uncaught_exceptions());
    }

    /* 9c: longjmp out of _set_se_translator clears tmark so subsequent SEH does not terminate */
    {
        g_tmark_calls = 0; g_tmark_term = 0;
        term_t old_term = set_term(on_term_9);
        se_tr_t old_tr = set_se_tr(trans_lj);
        struct i386_catchblock cb = { 0, NULL, 0, NULL };
        struct i386_tryblock tb = { 0, 0, 1, 1, &cb };
        struct i386_func_descr descr = { 0x19930522u, 0, NULL, 1, &tb, 0, NULL, NULL, 0 };
        g_cur_descr_a = &descr;
        void *saved_fs0 = fs0_get();
        struct i386_cxx_frame_box box = { NULL, saved_fs0, (void *)cxx_thunk_a, 0, 0 };
        fs0_set(&box.next);
        int stage = g_ms_setjmp(g_tmark_jb);
        if (stage == 0) {
            RaiseException(0xE0009002u, 0, 0, NULL);
        } else if (stage == 1) {
            /* Second SEH at the SAME cxx_frame after longjmp exited translator #1 */
            RaiseException(0xE0009002u, 0, 0, NULL);
        }
        fs0_set(saved_fs0);
        set_se_tr(old_tr);
        set_term(old_term);
        CHECK(g_tmark_calls == 2 && g_tmark_term == 0,
              "H11C-9c: longjmp out of translator: calls=%d term=%d", g_tmark_calls, g_tmark_term);
    }

    /* 9d: nested translator catch preserves outer tmark */
    {
        g_tmark_inner_caught = 0; g_tmark_term = 0; g_tmark_reentered = 0;
        term_t old_term = set_term(on_term_9);
        se_tr_t old_tr = set_se_tr(trans_nested);
        struct i386_catchblock cb = { 0, NULL, 0, NULL };
        struct i386_tryblock tb = { 0, 0, 1, 1, &cb };
        struct i386_func_descr descr = { 0x19930522u, 0, NULL, 1, &tb, 0, NULL, NULL, 0 };
        g_cur_descr_a = &descr;
        void *saved_fs0 = fs0_get();
        struct i386_cxx_frame_box box = { NULL, saved_fs0, (void *)cxx_thunk_a, 0, 0 };
        fs0_set(&box.next);
        if (g_ms_setjmp(g_tmark_jb) == 0) {
            RaiseException(0xE0009003u, 0, 0, NULL);
        }
        fs0_set(saved_fs0);
        set_se_tr(old_tr);
        set_term(old_term);
        CHECK(g_tmark_inner_caught == 1 && g_tmark_term == 1 && g_tmark_reentered == 0,
              "H11C-9d: nested translator: inner_caught=%d term=%d reentered=%d",
              g_tmark_inner_caught, g_tmark_term, g_tmark_reentered);
    }
}
#endif

/* ================================================================== H11C-10 (__ExceptionPtr*) */
struct ep_slot { void *ptr; void *ctrl; };
struct ep_ti_t { DWORD attr, dtor, fwd, cta; };
struct ep_cta_t { DWORD count; DWORD info[1]; };
struct ep_ct_t { DWORD prop, ptype; int mdisp, pdisp, vdisp, size; DWORD copy; };
struct ep_payload { DWORD magic; BYTE pad[60]; };
struct ep_big_payload { DWORD magic; BYTE pad[4996]; };

static __attribute__((aligned(16))) BYTE g_veh_jb[256];
static void (__cdecl *g_veh_longjmp)(void *, int);
#ifdef __x86_64__
static int (__cdecl *g_veh_setjmp)(void *, void *);
#define VEH_SETJMP(b) g_veh_setjmp((b), NULL)
#else
static int (__cdecl *g_veh_setjmp)(void *);
#define VEH_SETJMP(b) g_veh_setjmp((b))
#endif
static volatile DWORD g_veh_want_code;
static volatile DWORD g_veh_seen_code;
static volatile DWORD g_veh_seen_magic;

static LONG CALLBACK ep_veh(EXCEPTION_POINTERS *ep)
{
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (g_veh_want_code && code == g_veh_want_code) {
        g_veh_seen_code = code;
        if (code == 0xE06D7363u && ep->ExceptionRecord->NumberParameters >= 2 && ep->ExceptionRecord->ExceptionInformation[1]) {
            g_veh_seen_magic = *(const DWORD *)ep->ExceptionRecord->ExceptionInformation[1];
        }
        g_veh_want_code = 0;
        g_veh_longjmp(g_veh_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

#ifdef __x86_64__
static void (__cdecl *g_ep_destroy)(void *);
static struct ep_slot *g_ep_rethrow_target;
static volatile int g_ep_dtor_calls;
static volatile int g_ep_copy_calls;
static volatile int g_ep_dtor_during_copy;
static volatile int g_ep_copy_mode; /* 0: normal, 1: destroy target during copy, 2: destroy + throw, 3: throw during CopyException */
static void *volatile g_ep_last_alloc;

static void WINAPI ep_test_dtor(void *self)
{
    (void)self;
    g_ep_dtor_calls++;
}
static void WINAPI ep_test_copy(void *dst, const void *src)
{
    g_ep_copy_calls++;
    g_ep_last_alloc = dst;
    if (g_ep_copy_mode == 3) {
        RaiseException(0xE0009012u, 0, 0, NULL);
    }
    memcpy(dst, src, sizeof(struct ep_payload));
    if (g_ep_copy_mode == 1 || g_ep_copy_mode == 2) {
        int before = g_ep_dtor_calls;
        if (g_ep_rethrow_target) g_ep_destroy(g_ep_rethrow_target);
        if (g_ep_dtor_calls != before) g_ep_dtor_during_copy = 1;
        if (g_ep_copy_mode == 2) RaiseException(0xE0009011u, 0, 0, NULL);
    }
}

static struct ep_ti_t g_ep_ti;
static struct ep_cta_t g_ep_cta;
static struct ep_ct_t g_ep_ct;

static int heap_block_is_busy(void *ptr)
{
    HANDLE h = GetProcessHeap();
    PROCESS_HEAP_ENTRY e;
    memset(&e, 0, sizeof e);
    int found = 0;
    HeapLock(h);
    while (HeapWalk(h, &e)) {
        if (e.lpData == ptr && (e.wFlags & PROCESS_HEAP_ENTRY_BUSY)) {
            found = 1;
            break;
        }
    }
    HeapUnlock(h);
    return found;
}
#endif

static void test_h11c10_exception_ptr(void)
{
    HMODULE ms = LoadLibraryA("msvcrt.dll");
    void (__cdecl *ep_create)(void *) = (void (__cdecl *)(void *))(void *)GetProcAddress(ms, "__ExceptionPtrCreate");
    void (__cdecl *ep_destroy)(void *) = (void (__cdecl *)(void *))(void *)GetProcAddress(ms, "__ExceptionPtrDestroy");
    void (__cdecl *ep_copy_exc)(void *, const void *, const void *) =
        (void (__cdecl *)(void *, const void *, const void *))(void *)GetProcAddress(ms, "__ExceptionPtrCopyException");
    void (__cdecl *ep_rethrow)(const void *) = (void (__cdecl *)(const void *))(void *)GetProcAddress(ms, "__ExceptionPtrRethrow");
    BOOL (__cdecl *ep_to_bool)(const void *) = (BOOL (__cdecl *)(const void *))(void *)GetProcAddress(ms, "__ExceptionPtrToBool");
    g_veh_longjmp = (void (__cdecl *)(void *, int))(void *)GetProcAddress(ms, "longjmp");
#ifdef __x86_64__
    g_veh_setjmp = (int (__cdecl *)(void *, void *))(void *)GetProcAddress(ms, "_setjmp");
#else
    g_veh_setjmp = (int (__cdecl *)(void *))(void *)GetProcAddress(ms, "_setjmp");
#endif
    CHECK(ep_create && ep_destroy && ep_copy_exc && ep_rethrow && ep_to_bool && g_veh_setjmp && g_veh_longjmp, "H11C-10: __ExceptionPtr* exports");
    if (!ep_create || !ep_destroy || !ep_copy_exc || !ep_rethrow || !ep_to_bool || !g_veh_setjmp || !g_veh_longjmp) return;

    PVOID vh = AddVectoredExceptionHandler(1, ep_veh);

#ifdef __x86_64__
    g_ep_destroy = ep_destroy;
    uintptr_t base = (uintptr_t)GetModuleHandleA(NULL);
    g_ep_ct.prop = 0;
    g_ep_ct.ptype = 0;
    g_ep_ct.mdisp = 0; g_ep_ct.pdisp = -1; g_ep_ct.vdisp = 0;
    g_ep_ct.size = (int)sizeof(struct ep_payload);
    g_ep_ct.copy = (DWORD)((uintptr_t)&ep_test_copy - base);
    g_ep_cta.count = 1;
    g_ep_cta.info[0] = (DWORD)((uintptr_t)&g_ep_ct - base);
    g_ep_ti.attr = 0;
    g_ep_ti.dtor = (DWORD)((uintptr_t)&ep_test_dtor - base);
    g_ep_ti.fwd = 0;
    g_ep_ti.cta = (DWORD)((uintptr_t)&g_ep_cta - base);

    /* 10a: Rethrow holds refcount while copy_ctor destroys source slot */
    {
        struct ep_slot ep;
        struct ep_payload src = { 0x11223344u, { 0 } };
        ep_create(&ep);
        g_ep_dtor_calls = 0; g_ep_copy_calls = 0; g_ep_dtor_during_copy = 0; g_ep_copy_mode = 0;
        ep_copy_exc(&ep, &src, &g_ep_ti);
        CHECK(g_ep_copy_calls == 1 && g_ep_dtor_calls == 0 && ep_to_bool(&ep),
              "H11C-10a: initial copy_exc: copy=%d dtor=%d", g_ep_copy_calls, g_ep_dtor_calls);

        g_ep_rethrow_target = &ep;
        g_ep_copy_mode = 1;
        g_veh_seen_code = 0; g_veh_seen_magic = 0;
        if (!VEH_SETJMP(g_veh_jb)) {
            g_veh_want_code = 0xE06D7363u;
            ep_rethrow(&ep);
        }
        g_veh_want_code = 0;
        g_ep_rethrow_target = NULL;
        CHECK(g_ep_dtor_during_copy == 0, "H11C-10a: s.ptr stayed alive during copy_ctor (no UAF)");
        CHECK(g_ep_dtor_calls == 1, "H11C-10a: ep_release ran once before RaiseException (dtor=%d)", g_ep_dtor_calls);
        CHECK(g_veh_seen_code == 0xE06D7363u && g_veh_seen_magic == 0x11223344u,
              "H11C-10a: rethrown payload intact (code=%#lx magic=%#lx)",
              (unsigned long)g_veh_seen_code, (unsigned long)g_veh_seen_magic);
    }

    /* 10b: Rethrow UnwindUndo releases refcount if copy_ctor throws after slot destroy */
    {
        struct ep_slot ep;
        struct ep_payload src = { 0x55667788u, { 0 } };
        ep_create(&ep);
        g_ep_dtor_calls = 0; g_ep_dtor_during_copy = 0; g_ep_copy_mode = 0;
        ep_copy_exc(&ep, &src, &g_ep_ti);

        g_ep_rethrow_target = &ep;
        g_ep_copy_mode = 2;
        g_veh_seen_code = 0;
        if (!VEH_SETJMP(g_veh_jb)) {
            g_veh_want_code = 0xE0009011u;
            ep_rethrow(&ep);
        }
        g_veh_want_code = 0;
        g_ep_rethrow_target = NULL;
        CHECK(g_ep_dtor_during_copy == 0 && g_ep_dtor_calls == 1 && g_veh_seen_code == 0xE0009011u,
              "H11C-10b: throw during rethrow copy_ctor releases ref once (during=%d dtor=%d code=%#lx)",
              g_ep_dtor_during_copy, g_ep_dtor_calls, (unsigned long)g_veh_seen_code);
    }

    /* 10c: CopyException frees o & o->obj_copy on copy_ctor throw (no leak, old_s kept) */
    {
        struct ep_slot ep;
        struct ep_payload old_val = { 0xAABBCCDDu, { 0 } };
        struct ep_payload new_val = { 0xDEADBEEFu, { 0 } };
        ep_create(&ep);
        g_ep_dtor_calls = 0; g_ep_copy_mode = 0;
        ep_copy_exc(&ep, &old_val, &g_ep_ti);
        void *old_ptr = ep.ptr;

        g_ep_last_alloc = NULL;
        g_ep_copy_mode = 3;
        g_veh_seen_code = 0;
        if (!VEH_SETJMP(g_veh_jb)) {
            g_veh_want_code = 0xE0009012u;
            ep_copy_exc(&ep, &new_val, &g_ep_ti);
        }
        g_veh_want_code = 0;
        CHECK(g_veh_seen_code == 0xE0009012u && g_ep_last_alloc != NULL, "H11C-10c: copy_ctor threw");
        CHECK(g_ep_dtor_calls == 0, "H11C-10c: unconstructed obj dtor NOT called (dtor=%d)", g_ep_dtor_calls);
        CHECK(ep.ptr == old_ptr, "H11C-10c: dst preserved old_s on copy_ctor throw");
        CHECK(!heap_block_is_busy(g_ep_last_alloc), "H11C-10c: o->obj_copy freed on copy_ctor throw (no leak)");
        ep_destroy(&ep);
        CHECK(g_ep_dtor_calls == 1, "H11C-10c: old_s destroyed cleanly afterward (dtor=%d)", g_ep_dtor_calls);
    }
#endif

    /* 10d (dual-arch): POD copy + rethrow for both <=4096 and >4096 byte objects */
    {
        static struct ep_ti_t pod_ti;
        static struct ep_cta_t pod_cta;
        static struct ep_ct_t pod_ct;
#ifdef __x86_64__
        uintptr_t base2 = (uintptr_t)GetModuleHandleA(NULL);
        pod_ct.prop = 1; /* simple POD */
        pod_ct.size = (int)sizeof(struct ep_big_payload);
        pod_ct.copy = 0;
        pod_cta.count = 1;
        pod_cta.info[0] = (DWORD)((uintptr_t)&pod_ct - base2);
        pod_ti.attr = 0; pod_ti.dtor = 0; pod_ti.fwd = 0;
        pod_ti.cta = (DWORD)((uintptr_t)&pod_cta - base2);
#else
        pod_ct.prop = 1;
        pod_ct.size = (int)sizeof(struct ep_big_payload);
        pod_ct.copy = 0;
        pod_cta.count = 1;
        pod_cta.info[0] = (DWORD)(uintptr_t)&pod_ct;
        pod_ti.attr = 0; pod_ti.dtor = 0; pod_ti.fwd = 0;
        pod_ti.cta = (DWORD)(uintptr_t)&pod_cta;
#endif
        struct ep_slot ep;
        struct ep_big_payload big = { 0xCAFEBABEu, { 0 } };
        ep_create(&ep);
        ep_copy_exc(&ep, &big, &pod_ti);
        g_veh_seen_code = 0; g_veh_seen_magic = 0;
        if (!VEH_SETJMP(g_veh_jb)) {
            g_veh_want_code = 0xE06D7363u;
            ep_rethrow(&ep);
        }
        g_veh_want_code = 0;
        CHECK(g_veh_seen_code == 0xE06D7363u && g_veh_seen_magic == 0xCAFEBABEu,
              "H11C-10d: large (>4096B) POD rethrow (code=%#lx magic=%#lx)",
              (unsigned long)g_veh_seen_code, (unsigned long)g_veh_seen_magic);
        ep_destroy(&ep);
    }

    RemoveVectoredExceptionHandler(vh);
}

/* ================================================================== H11C-15 (_lsearch) */
static volatile int g_iph_hits;
static void __cdecl test_iph(const wchar_t *a, const wchar_t *b, const wchar_t *c, unsigned d, uintptr_t e)
{
    (void)a; (void)b; (void)c; (void)d; (void)e;
    g_iph_hits++;
}
static int __cdecl cmp_int(const void *a, const void *b)
{
    int x = *(const int *)a, y = *(const int *)b;
    return (x > y) - (x < y);
}

static void test_h11c15_lsearch(void)
{
    HMODULE ms = LoadLibraryA("msvcrt.dll");
    typedef void *(__cdecl *lsearch_t)(const void *, void *, unsigned *, unsigned, int (__cdecl *)(const void *, const void *));
    lsearch_t p_lsearch = (lsearch_t)(void *)GetProcAddress(ms, "_lsearch");
    int *(__cdecl *p_errno)(void) = (int *(__cdecl *)(void))(void *)GetProcAddress(ms, "_errno");
    iph_t (__cdecl *p_set_iph)(iph_t) = (iph_t (__cdecl *)(iph_t))(void *)GetProcAddress(ms, "_set_thread_local_invalid_parameter_handler");
    if (!p_set_iph) p_set_iph = (iph_t (__cdecl *)(iph_t))(void *)GetProcAddress(ms, "_set_invalid_parameter_handler");
    CHECK(p_lsearch && p_errno && p_set_iph, "H11C-15: msvcrt _lsearch exports");
    if (!p_lsearch || !p_errno || !p_set_iph) return;

    iph_t old_iph = p_set_iph(test_iph);
    int arr[4] = { 10, 20, 999, 888 };
    int key = 42;
    unsigned n = 2;

    /* cmp == NULL must return NULL, not append, not bump *num */
    g_iph_hits = 0; *p_errno() = 0;
    void *r1 = p_lsearch(&key, arr, &n, sizeof(int), NULL);
    CHECK(r1 == NULL && n == 2 && arr[2] == 999 && *p_errno() == EINVAL && g_iph_hits == 1,
          "H11C-15: _lsearch(cmp=NULL): r=%p n=%u arr[2]=%d err=%d iph=%d", r1, n, arr[2], *p_errno(), g_iph_hits);

    /* width == 0 must return NULL, not append, not bump *num */
    g_iph_hits = 0; *p_errno() = 0;
    void *r2 = p_lsearch(&key, arr, &n, 0, cmp_int);
    CHECK(r2 == NULL && n == 2 && arr[2] == 999 && *p_errno() == EINVAL && g_iph_hits == 1,
          "H11C-15: _lsearch(width=0): r=%p n=%u arr[2]=%d err=%d iph=%d", r2, n, arr[2], *p_errno(), g_iph_hits);

    /* base == NULL with *num == 0 must return NULL + EINVAL + iph */
    unsigned n0 = 0;
    g_iph_hits = 0; *p_errno() = 0;
    void *r3 = p_lsearch(&key, NULL, &n0, sizeof(int), cmp_int);
    CHECK(r3 == NULL && n0 == 0 && *p_errno() == EINVAL && g_iph_hits == 1,
          "H11C-15: _lsearch(base=NULL,n=0): r=%p n0=%u err=%d iph=%d", r3, n0, *p_errno(), g_iph_hits);

    /* Valid search + append still works */
    int k_exist = 20;
    void *r4 = p_lsearch(&k_exist, arr, &n, sizeof(int), cmp_int);
    CHECK(r4 == &arr[1] && n == 2, "H11C-15: valid find");
    void *r5 = p_lsearch(&key, arr, &n, sizeof(int), cmp_int);
    CHECK(r5 == &arr[2] && n == 3 && arr[2] == 42, "H11C-15: valid append");

    p_set_iph(old_iph);
}

/* ================================================================== H11C-16 (_XcptFilter) */
static int *(__cdecl *g_ms_fpecode)(void);
static void **(__cdecl *g_ms_pxcpt)(void);
static volatile int g_fpe_sig, g_fpe_sub, g_fpe_tls, g_fpe_calls;
static void *volatile g_xcpt_seen_ep;

static void __cdecl on_fpe_16(int sig, int sub)
{
    g_fpe_calls++;
    g_fpe_sig = sig;
    g_fpe_sub = sub;
    g_fpe_tls = g_ms_fpecode ? *g_ms_fpecode() : -1;
    g_xcpt_seen_ep = g_ms_pxcpt ? *g_ms_pxcpt() : NULL;
}
static void __cdecl on_sig_16(int sig)
{
    g_fpe_calls++;
    g_fpe_sig = sig;
    g_xcpt_seen_ep = g_ms_pxcpt ? *g_ms_pxcpt() : NULL;
}
static volatile int g_uef_calls;
static LONG WINAPI on_uef_16(EXCEPTION_POINTERS *ep)
{
    (void)ep;
    g_uef_calls++;
    return EXCEPTION_EXECUTE_HANDLER;
}

struct sigign_arg {
    int (__cdecl *xcpt)(DWORD, void *);
    volatile LONG fail_count;
};
static DWORD WINAPI sigign_worker(void *p)
{
    struct sigign_arg *a = (struct sigign_arg *)p;
    EXCEPTION_RECORD er; CONTEXT ctx;
    memset(&er, 0, sizeof er); memset(&ctx, 0, sizeof ctx);
    er.ExceptionCode = 0xC0000091u;
    EXCEPTION_POINTERS ep = { &er, &ctx };
    for (int i = 0; i < 40000; i++) {
        if (a->xcpt(0xC0000091u, &ep) != -1) InterlockedIncrement(&a->fail_count);
    }
    return 0;
}

static void test_h11c16_xcpt_filter(void)
{
    HMODULE ms = LoadLibraryA("msvcrt.dll");
    HMODULE ucrt = LoadLibraryA("ucrtbase.dll");
    int (__cdecl *p_xcpt)(DWORD, void *) = (int (__cdecl *)(DWORD, void *))(void *)GetProcAddress(ms, "_XcptFilter");
    int (__cdecl *p_sehf)(unsigned, void *) = (int (__cdecl *)(unsigned, void *))(void *)GetProcAddress(ucrt, "_seh_filter_exe");
    void *(__cdecl *p_signal)(int, void *) = (void *(__cdecl *)(int, void *))(void *)GetProcAddress(ms, "signal");
    g_ms_fpecode = (int *(__cdecl *)(void))(void *)GetProcAddress(ms, "__fpecode");
    g_ms_pxcpt = (void **(__cdecl *)(void))(void *)GetProcAddress(ms, "__pxcptinfoptrs");
    CHECK(p_xcpt && p_sehf && p_signal && g_ms_fpecode && g_ms_pxcpt, "H11C-16: msvcrt/ucrtbase exports");
    if (!p_xcpt || !p_sehf || !p_signal || !g_ms_fpecode || !g_ms_pxcpt) return;

    static const struct { DWORD code; int sub; const char *name; } fpe_cases[] = {
        { 0xC000008Du, 0x82, "DENORMAL" },
        { 0xC000008Eu, 0x83, "ZERODIVIDE" },
        { 0xC000008Fu, 0x86, "INEXACT" },
        { 0xC0000090u, 0x81, "INVALID" },
        { 0xC0000091u, 0x84, "OVERFLOW" },
        { 0xC0000092u, 0x8A, "STACKOVERFLOW" },
        { 0xC0000093u, 0x85, "UNDERFLOW" },
    };

    void *sentinel_ep = (void *)(uintptr_t)0x12345678u;
    *g_ms_fpecode() = 0x777;
    *g_ms_pxcpt() = sentinel_ep;

    for (size_t i = 0; i < sizeof fpe_cases / sizeof *fpe_cases; i++) {
        EXCEPTION_RECORD er; CONTEXT ctx;
        memset(&er, 0, sizeof er); memset(&ctx, 0, sizeof ctx);
        er.ExceptionCode = fpe_cases[i].code;
        EXCEPTION_POINTERS ep = { &er, &ctx };
        p_signal(SIGFPE, (void *)on_fpe_16);
        g_fpe_calls = 0; g_fpe_sig = 0; g_fpe_sub = 0; g_fpe_tls = 0; g_xcpt_seen_ep = NULL;
        int r = p_xcpt(fpe_cases[i].code, &ep);
        CHECK(r == -1 && g_fpe_calls == 1 && g_fpe_sig == SIGFPE &&
              g_fpe_sub == fpe_cases[i].sub && g_fpe_tls == fpe_cases[i].sub &&
              g_xcpt_seen_ep == &ep && *g_ms_fpecode() == 0x777 && *g_ms_pxcpt() == sentinel_ep,
              "H11C-16: %s: r=%d sub=%#x(want %#x) tls=%#x ep_ok=%d rest_fpe=%#x rest_ep=%p",
              fpe_cases[i].name, r, g_fpe_sub, fpe_cases[i].sub, g_fpe_tls,
              g_xcpt_seen_ep == &ep, *g_ms_fpecode(), *g_ms_pxcpt());
    }

    /* Win11 26100 (sweep365): 0xC00002B4/0xC00002B5 -> msvcrt _XcptFilter ignores SIGFPE (keeps handler, delegates to UEF);
     * ucrtbase _seh_filter_exe maps them to SIGFPE subcodes 0x8E (_FPE_MULTIPLE_FAULTS) / 0x8D (_FPE_MULTIPLE_TRAPS). */
    static const struct { DWORD code; int sub; const char *name; } multi_fpe[] = {
        { 0xC00002B4u, 0x8E, "MULTIPLE_FAULTS" },
        { 0xC00002B5u, 0x8D, "MULTIPLE_TRAPS" },
    };
    for (size_t i = 0; i < sizeof multi_fpe / sizeof *multi_fpe; i++) {
        EXCEPTION_RECORD er; CONTEXT ctx;
        memset(&er, 0, sizeof er); memset(&ctx, 0, sizeof ctx);
        er.ExceptionCode = multi_fpe[i].code;
        EXCEPTION_POINTERS ep = { &er, &ctx };
        p_signal(SIGFPE, (void *)on_fpe_16);
        LPTOP_LEVEL_EXCEPTION_FILTER old_uef = SetUnhandledExceptionFilter(on_uef_16);
        g_fpe_calls = 0; g_uef_calls = 0;
        int r_ms = p_xcpt(multi_fpe[i].code, &ep);
        SetUnhandledExceptionFilter(old_uef);
        void *still_installed = p_signal(SIGFPE, (void *)on_fpe_16);
        CHECK(r_ms == EXCEPTION_EXECUTE_HANDLER && g_fpe_calls == 0 && g_uef_calls == 1 && still_installed == (void *)on_fpe_16,
              "H11C-16: msvcrt %s skips SIGFPE: r=%d fpe=%d uef=%d kept=%d",
              multi_fpe[i].name, r_ms, g_fpe_calls, g_uef_calls, still_installed == (void *)on_fpe_16);

        g_fpe_calls = 0; g_fpe_sig = 0; g_fpe_sub = 0; g_fpe_tls = 0; g_xcpt_seen_ep = NULL;
        int r_u = p_sehf(multi_fpe[i].code, &ep);
        CHECK(r_u == -1 && g_fpe_calls == 1 && g_fpe_sig == SIGFPE &&
              g_fpe_sub == multi_fpe[i].sub && g_fpe_tls == multi_fpe[i].sub &&
              g_xcpt_seen_ep == &ep && *g_ms_fpecode() == 0x777 && *g_ms_pxcpt() == sentinel_ep,
              "H11C-16: ucrtbase %s: r=%d sub=%#x(want %#x) tls=%#x ep_ok=%d",
              multi_fpe[i].name, r_u, g_fpe_sub, multi_fpe[i].sub, g_fpe_tls, g_xcpt_seen_ep == &ep);
    }

    /* SIGSEGV updates and restores __pxcptinfoptrs */
    {
        EXCEPTION_RECORD er; CONTEXT ctx;
        memset(&er, 0, sizeof er); memset(&ctx, 0, sizeof ctx);
        er.ExceptionCode = EXCEPTION_ACCESS_VIOLATION;
        EXCEPTION_POINTERS ep = { &er, &ctx };
        p_signal(SIGSEGV, (void *)on_sig_16);
        g_fpe_calls = 0; g_fpe_sig = 0; g_xcpt_seen_ep = NULL;
        int r = p_xcpt(EXCEPTION_ACCESS_VIOLATION, &ep);
        CHECK(r == -1 && g_fpe_calls == 1 && g_fpe_sig == SIGSEGV &&
              g_xcpt_seen_ep == &ep && *g_ms_pxcpt() == sentinel_ep,
              "H11C-16: SIGSEGV pxcptinfoptrs");
    }

    *g_ms_fpecode() = 0;
    *g_ms_pxcpt() = NULL;

    /* Concurrent SIG_IGN must NEVER momentarily drop to SIG_DFL */
    {
        p_signal(SIGFPE, (void *)1 /* SIG_IGN */);
        struct sigign_arg arg = { p_xcpt, 0 };
        HANDLE t1 = CreateThread(NULL, 0, sigign_worker, &arg, 0, NULL);
        HANDLE t2 = CreateThread(NULL, 0, sigign_worker, &arg, 0, NULL);
        WaitForSingleObject(t1, 10000);
        WaitForSingleObject(t2, 10000);
        CloseHandle(t1); CloseHandle(t2);
        p_signal(SIGFPE, NULL);
        CHECK(arg.fail_count == 0, "H11C-16: SIG_IGN race failures=%ld", (long)arg.fail_count);
    }

    /* Non-signal code still delegates to UnhandledExceptionFilter */
    {
        EXCEPTION_RECORD er; CONTEXT ctx;
        memset(&er, 0, sizeof er); memset(&ctx, 0, sizeof ctx);
        er.ExceptionCode = 0xE0009099u;
        EXCEPTION_POINTERS ep = { &er, &ctx };
        LPTOP_LEVEL_EXCEPTION_FILTER old_uef = SetUnhandledExceptionFilter(on_uef_16);
        g_uef_calls = 0;
        int r = p_xcpt(0xE0009099u, &ep);
        SetUnhandledExceptionFilter(old_uef);
        CHECK(r == EXCEPTION_EXECUTE_HANDLER && g_uef_calls == 1,
              "H11C-16: unmapped code delegates to UEF (r=%d calls=%d)", r, g_uef_calls);
    }
}

/* ================================================================== H11C-17 (_o_bsearch / crt_o) */
static int *(__cdecl *g_u_errno)(void);
static int *(__cdecl *g_u_o_errno)(void);
static volatile int g_u_plain_iph, g_u_o_iph;
static volatile int g_cmp_seen_plain_e, g_cmp_seen_o_e, g_cmp_saw_null_key;

static void __cdecl u_plain_iph(const wchar_t *a, const wchar_t *b, const wchar_t *c, unsigned d, uintptr_t e)
{ (void)a; (void)b; (void)c; (void)d; (void)e; g_u_plain_iph++; }
static void __cdecl u_o_iph(const wchar_t *a, const wchar_t *b, const wchar_t *c, unsigned d, uintptr_t e)
{ (void)a; (void)b; (void)c; (void)d; (void)e; g_u_o_iph++; }

static int __cdecl cmp_null_key(const void *k, const void *elem)
{
    if (k == NULL) g_cmp_saw_null_key++;
    g_cmp_seen_plain_e = *g_u_errno();
    g_cmp_seen_o_e = *g_u_o_errno();
    int v = *(const int *)elem;
    return (20 > v) - (20 < v);
}
static int __cdecl cmp_s_dummy(void *ctx, const void *k, const void *elem)
{
    (void)ctx;
    int a = *(const int *)k, b = *(const int *)elem;
    return (a > b) - (a < b);
}

static void test_h11c17_crt_o(void)
{
    HMODULE u = LoadLibraryA("ucrtbase.dll");
    typedef void *(__cdecl *bsearch_t)(const void *, const void *, size_t, size_t, int (__cdecl *)(const void *, const void *));
    typedef void *(__cdecl *bsearch_s_t)(const void *, const void *, size_t, size_t,
                                         int (__cdecl *)(void *, const void *, const void *), void *);
    typedef int (__cdecl *wcsicmp_t)(const WCHAR *, const WCHAR *);
    bsearch_t p_o_bsearch = (bsearch_t)(void *)GetProcAddress(u, "_o_bsearch");
    bsearch_s_t p_o_bsearch_s = (bsearch_s_t)(void *)GetProcAddress(u, "_o_bsearch_s");
    wcsicmp_t p_o_wcsicmp = (wcsicmp_t)(void *)GetProcAddress(u, "_o__wcsicmp");
    g_u_errno = (int *(__cdecl *)(void))(void *)GetProcAddress(u, "_errno");
    g_u_o_errno = (int *(__cdecl *)(void))(void *)GetProcAddress(u, "_o__errno");
    iph_t (__cdecl *set_p_iph)(iph_t) = (iph_t (__cdecl *)(iph_t))(void *)GetProcAddress(u, "_set_thread_local_invalid_parameter_handler");
    iph_t (__cdecl *set_o_iph)(iph_t) = (iph_t (__cdecl *)(iph_t))(void *)GetProcAddress(u, "_o__set_thread_local_invalid_parameter_handler");
    CHECK(p_o_bsearch && p_o_bsearch_s && p_o_wcsicmp && g_u_errno && g_u_o_errno && set_p_iph && set_o_iph,
          "H11C-17: ucrtbase _o_ exports");
    if (!p_o_bsearch || !p_o_bsearch_s || !p_o_wcsicmp || !g_u_errno || !g_u_o_errno || !set_p_iph || !set_o_iph) return;

    iph_t old_p = set_p_iph(u_plain_iph);
    iph_t old_o = set_o_iph(u_o_iph);
    int arr[3] = { 10, 20, 30 };
    int key = 20;

    /* 17a: _o_bsearch validates base==NULL, cmp==NULL, sz==0 without crashing */
    *g_u_errno() = 77; *g_u_o_errno() = 0; g_u_plain_iph = g_u_o_iph = 0;
    void *r1 = p_o_bsearch(&key, NULL, 1, sizeof(int), cmp_int);
    CHECK(r1 == NULL && *g_u_errno() == 77 && *g_u_o_errno() == EINVAL && g_u_plain_iph == 0 && g_u_o_iph == 1,
          "H11C-17a: _o_bsearch(base=NULL): r=%p pe=%d oe=%d piph=%d oiph=%d",
          r1, *g_u_errno(), *g_u_o_errno(), g_u_plain_iph, g_u_o_iph);

    *g_u_errno() = 77; *g_u_o_errno() = 0; g_u_plain_iph = g_u_o_iph = 0;
    void *r2 = p_o_bsearch(&key, arr, 1, sizeof(int), NULL);
    CHECK(r2 == NULL && *g_u_errno() == 77 && *g_u_o_errno() == EINVAL && g_u_plain_iph == 0 && g_u_o_iph == 1,
          "H11C-17a: _o_bsearch(cmp=NULL): r=%p pe=%d oe=%d piph=%d oiph=%d",
          r2, *g_u_errno(), *g_u_o_errno(), g_u_plain_iph, g_u_o_iph);

    *g_u_errno() = 77; *g_u_o_errno() = 0; g_u_plain_iph = g_u_o_iph = 0;
    void *r3 = p_o_bsearch(&key, arr, 1, 0, cmp_int);
    CHECK(r3 == NULL && *g_u_errno() == 77 && *g_u_o_errno() == EINVAL && g_u_plain_iph == 0 && g_u_o_iph == 1,
          "H11C-17a: _o_bsearch(sz=0): r=%p pe=%d oe=%d piph=%d oiph=%d",
          r3, *g_u_errno(), *g_u_o_errno(), g_u_plain_iph, g_u_o_iph);

    /* 17b (sibling): _o__wcsicmp validates NULL arguments without crashing */
    *g_u_errno() = 77; *g_u_o_errno() = 0; g_u_plain_iph = g_u_o_iph = 0;
    int w1 = p_o_wcsicmp(NULL, L"a");
    CHECK(w1 == 0x7FFFFFFF && *g_u_errno() == 77 && *g_u_o_errno() == EINVAL && g_u_plain_iph == 0 && g_u_o_iph == 1,
          "H11C-17b: _o__wcsicmp(NULL, a): w=%d pe=%d oe=%d piph=%d oiph=%d",
          w1, *g_u_errno(), *g_u_o_errno(), g_u_plain_iph, g_u_o_iph);

    /* 17c: _o_bsearch(NULL, ...) pauses _o_ before invoking comparator */
    *g_u_errno() = 111; *g_u_o_errno() = 222;
    g_cmp_saw_null_key = 0; g_cmp_seen_plain_e = 0; g_cmp_seen_o_e = 0;
    void *r4 = p_o_bsearch(NULL, arr, 3, sizeof(int), cmp_null_key);
    CHECK(r4 == &arr[1] && g_cmp_saw_null_key > 0 && g_cmp_seen_plain_e == 111 && g_cmp_seen_o_e == 222 &&
          *g_u_errno() == 111 && *g_u_o_errno() == 222,
          "H11C-17c: _o_bsearch(NULL) pause: r=%p saw=%d cmp_pe=%d cmp_oe=%d end_pe=%d end_oe=%d",
          r4, g_cmp_saw_null_key, g_cmp_seen_plain_e, g_cmp_seen_o_e, *g_u_errno(), *g_u_o_errno());

    /* 17d: _o_bsearch_s(NULL, ...) keeps _o_ active so _o_ handler & _o__errno fire */
    *g_u_errno() = 77; *g_u_o_errno() = 0; g_u_plain_iph = g_u_o_iph = 0;
    void *r5 = p_o_bsearch_s(NULL, arr, 3, sizeof(int), cmp_s_dummy, NULL);
    CHECK(r5 == NULL && *g_u_errno() == 77 && *g_u_o_errno() == EINVAL && g_u_plain_iph == 0 && g_u_o_iph == 1,
          "H11C-17d: _o_bsearch_s(NULL) _o_ refusal: r=%p pe=%d oe=%d piph=%d oiph=%d",
          r5, *g_u_errno(), *g_u_o_errno(), g_u_plain_iph, g_u_o_iph);

    set_o_iph(old_o);
    set_p_iph(old_p);
}

/* ================================================================== H11C-18 (scanf width overflow) */
typedef int (__cdecl *vsscanf_common_t)(uint64_t, const char *, size_t, const char *, void *, va_list);
static vsscanf_common_t g_ucrt_vsscanf;
static int __cdecl ucrt_sscanf(const char *s, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    int r = g_ucrt_vsscanf(0, s, (size_t)-1, fmt, NULL, ap);
    va_end(ap);
    return r;
}

static void test_h11c18_scanf(void)
{
    HMODULE ms = LoadLibraryA("msvcrt.dll");
    HMODULE u = LoadLibraryA("ucrtbase.dll");
    int (__cdecl *ms_sscanf)(const char *, const char *, ...) =
        (int (__cdecl *)(const char *, const char *, ...))(void *)GetProcAddress(ms, "sscanf");
    g_ucrt_vsscanf = (vsscanf_common_t)(void *)GetProcAddress(u, "__stdio_common_vsscanf");
    CHECK(ms_sscanf && g_ucrt_vsscanf, "H11C-18: scanf exports");
    if (!ms_sscanf || !g_ucrt_vsscanf) return;

#ifdef __x86_64__
    const char *fmt_wrap2_d = "%18446744073709551618d";  /* 2^64 + 2 */
    const char *fmt_wrap0_c = "%18446744073709551616c";  /* 2^64 -> would wrap to 0 -> 1 */
#else
    const char *fmt_wrap2_d = "%4294967298d";            /* 2^32 + 2 */
    const char *fmt_wrap0_c = "%4294967296c";            /* 2^32 -> would wrap to 0 -> 1 */
#endif
    int v1 = 0, v2 = 0, v3 = 0;
    int r1 = ms_sscanf("123456", fmt_wrap2_d, &v1);
    int r2 = ucrt_sscanf("123456", fmt_wrap2_d, &v2);
    int r3 = ucrt_sscanf("987654", "%9999999999999999999999999d", &v3);
    CHECK(r1 == 1 && v1 == 123456, "H11C-18: msvcrt overflow width %%d: r=%d v=%d", r1, v1);
    CHECK(r2 == 1 && v2 == 123456, "H11C-18: ucrt overflow width %%d: r=%d v=%d", r2, v2);
    CHECK(r3 == 1 && v3 == 987654, "H11C-18: huge width %%d: r=%d v=%d", r3, v3);

    char c1[8], c2[8];
    memset(c1, 'X', sizeof c1); memset(c2, 'X', sizeof c2);
    int rc1 = ms_sscanf("abcdef", fmt_wrap0_c, c1);
    int rc2 = ucrt_sscanf("abcdef", fmt_wrap0_c, c2);
    CHECK(rc1 == 1 && memcmp(c1, "abcdefXX", 8) == 0, "H11C-18: msvcrt wrap-to-0 %%c: r=%d buf=%.8s", rc1, c1);
    CHECK(rc2 == 1 && memcmp(c2, "abcdefXX", 8) == 0, "H11C-18: ucrt wrap-to-0 %%c: r=%d buf=%.8s", rc2, c2);

    /* Short %5c on Windows UCRT/msvcrt reads available chars; empty "" returns EOF */
    char c3[8];
    memset(c3, 'Z', sizeof c3);
    int rc3 = ucrt_sscanf("abc", "%5c", c3);
    int rc4 = ucrt_sscanf("", "%5c", c3);
    CHECK(rc3 == 1 && memcmp(c3, "abcZZZZZ", 8) == 0 && rc4 == EOF,
          "H11C-18: short/empty %%5c: rc3=%d c3=%.5s rc4=%d", rc3, c3, rc4);
}

int main(void)
{
#ifndef __x86_64__
    test_h11c9_eh32();
#endif
    test_h11c10_exception_ptr();
    test_h11c15_lsearch();
    test_h11c16_xcpt_filter();
    test_h11c18_scanf();
    test_h11c17_crt_o();
    printf("test_h11_w2f_msvcrt_p2_1440: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) printf("TEST_H11_W2F_MSVCRT_P2_1440 OK\n");
    return g_fail ? 1 : 0;
}
