#ifdef __x86_64__
/*
 * A hardware fault in host code that the program called (an API handed a bad pointer, a NULL callback Titania
 * called): Windows raises the access violation inside the system DLL and its unwinder walks that DLL's frames back
 * into the program. Titania's frames have no .pdata, so the fault handler (seh.cpp) asks here for the context of the
 * innermost program frame above the fault: the host frames are stepped with their DWARF CFI, libgcc for the
 * integer registers, the FDEs read here for xmm6-xmm15 (non-volatile to the program, volatile to SysV code; an
 * ms_abi function's prologue saves them and says where, libgcc's unwinder does not track them).
 *
 * Runs in the signal handler: no allocation, no locks (_Unwind_Find_FDE is _dl_find_object, lock-free). The caller
 * holds tt_unwind_guard, so a wrong table costs the walk, not the process.
 */
#include "titania.h"
#include <unwind.h>

extern "C" bool tt_seh_program_code(DWORD64 ip);   /* seh.cpp */
extern "C" uintptr_t tt_real_return(uintptr_t ret, uintptr_t slot);   /* kernel32_vm.cpp */
extern "C" const char tt_eh_call_ret[], tt_cxx_call_funclet_ret[];   /* seh.cpp, cxx_eh64.cpp */
#include "host_walk.h"
/* libgcc's unwind-dw2-fde.h has no installed header: its declarations (stable ABI, GCC_3.0) */
struct dwarf_eh_bases { void *tbase, *dbase, *func; };
extern "C" const void *_Unwind_Find_FDE(void *pc, struct dwarf_eh_bases *bases);

namespace {

enum { XMM_FIRST = 23, XMM_N = 10 };   /* DWARF numbers of xmm6..xmm15 */
enum : uint8_t { AT_NONE, AT_RSP, AT_RBP, AT_CFA };
struct xmm_rule { uint8_t at; int64_t off; };
struct xmm_rules { xmm_rule r[XMM_N]; };

struct reader {
    const uint8_t *p, *end; bool bad;
    uint8_t u8() { if (p >= end) { bad = true; return 0; } return *p++; }
    uint64_t fixed(unsigned n) { uint64_t v = 0; if ((size_t)(end - p) < n) { bad = true; return 0; } memcpy(&v, p, n); p += n; return v; }
    uint64_t uleb() { uint64_t v = 0; for (unsigned s = 0; s < 64; s += 7) { uint8_t b = u8(); v |= (uint64_t)(b & 0x7f) << s; if (!(b & 0x80)) return v; } bad = true; return 0; }
    int64_t sleb() { uint64_t v = 0; unsigned s = 0; uint8_t b; do { b = u8(); v |= (uint64_t)(b & 0x7f) << s; s += 7; } while ((b & 0x80) && s < 64);
                     if (b & 0x80) bad = true; if (s < 64 && (b & 0x40)) v |= ~(uint64_t)0 << s; return (int64_t)v; }
    void skip(uint64_t n) { if ((uint64_t)(end - p) < n) bad = true; else p += n; }
    /* a DW_EH_PE encoded pointer: only its size matters here */
    void skip_encoded(uint8_t enc) {
        if (enc == 0xff) return;
        switch (enc & 0x0f) {
        case 0x00: case 0x04: case 0x0c: skip(8); break;
        case 0x01: uleb(); break;
        case 0x09: sleb(); break;
        case 0x02: case 0x0a: skip(2); break;
        case 0x03: case 0x0b: skip(4); break;
        default: bad = true;
        }
    }
};

/* the call frame instructions in [r.p, r.end) up to target; false: something this reader does not know */
bool run_cfa(reader r, uint64_t loc, uint64_t target, uint64_t code_align, int64_t data_align, xmm_rules *cur, const xmm_rules *initial)
{
    xmm_rules saved[4]; int depth = 0;
    auto xmm = [&](uint64_t reg) -> xmm_rule * { return reg >= XMM_FIRST && reg < XMM_FIRST + XMM_N ? &cur->r[reg - XMM_FIRST] : nullptr; };
    auto restore = [&](uint64_t reg) { if (xmm_rule *x = xmm(reg)) *x = initial ? initial->r[reg - XMM_FIRST] : xmm_rule{ AT_NONE, 0 }; };
    while (r.p < r.end && !r.bad) {
        uint8_t op = r.u8();
        uint64_t reg, n;
        switch (op >> 6) {
        case 1: loc += (op & 0x3f) * code_align; if (loc > target) return true; continue;
        case 2: reg = op & 0x3f; n = r.uleb(); if (xmm_rule *x = xmm(reg)) *x = { AT_CFA, (int64_t)n * data_align }; continue;
        case 3: restore(op & 0x3f); continue;
        }
        switch (op) {
        case 0x00: break;                                                              /* nop */
        case 0x02: loc += r.fixed(1) * code_align; if (loc > target) return true; break;   /* advance_loc1/2/4 */
        case 0x03: loc += r.fixed(2) * code_align; if (loc > target) return true; break;
        case 0x04: loc += r.fixed(4) * code_align; if (loc > target) return true; break;
        case 0x05: reg = r.uleb(); n = r.uleb(); if (xmm_rule *x = xmm(reg)) *x = { AT_CFA, (int64_t)n * data_align }; break;   /* offset_extended */
        case 0x11: { reg = r.uleb(); int64_t o = r.sleb(); if (xmm_rule *x = xmm(reg)) *x = { AT_CFA, o * data_align }; break; }   /* offset_extended_sf */
        case 0x06: restore(r.uleb()); break;                                           /* restore_extended */
        case 0x08: reg = r.uleb(); if (xmm_rule *x = xmm(reg)) *x = { AT_NONE, 0 }; break;   /* same_value */
        case 0x07: reg = r.uleb(); if (xmm(reg)) return false; break;                  /* undefined */
        case 0x09: reg = r.uleb(); r.uleb(); if (xmm(reg)) return false; break;        /* register */
        case 0x0a: if (depth >= 4) return false; saved[depth++] = *cur; break;         /* remember_state */
        case 0x0b: if (!depth) return false; *cur = saved[--depth]; break;             /* restore_state */
        case 0x0c: r.uleb(); r.uleb(); break;                                          /* def_cfa */
        case 0x0d: case 0x0e: case 0x2e: r.uleb(); break;                              /* def_cfa_register, def_cfa_offset, GNU_args_size */
        case 0x12: r.uleb(); r.sleb(); break;                                          /* def_cfa_sf */
        case 0x13: r.sleb(); break;                                                    /* def_cfa_offset_sf */
        case 0x0f: r.skip(r.uleb()); break;                                            /* def_cfa_expression */
        case 0x10: {                                                                   /* expression: where the register was saved */
            reg = r.uleb(); n = r.uleb();
            reader e = { r.p, r.p + n, false };
            r.skip(n);
            xmm_rule *x = xmm(reg);
            if (!x || r.bad) break;
            uint8_t base = e.u8(); int64_t o = e.sleb();   /* GCC: DW_OP_breg7 (rsp) or DW_OP_breg6 (rbp) and an offset */
            if (e.bad || e.p != e.end || (base != 0x77 && base != 0x76)) return false;
            *x = { (uint8_t)(base == 0x77 ? AT_RSP : AT_RBP), o };
            break;
        }
        case 0x14: reg = r.uleb(); r.uleb(); if (xmm(reg)) return false; break;        /* val_offset */
        case 0x15: reg = r.uleb(); r.sleb(); if (xmm(reg)) return false; break;        /* val_offset_sf */
        case 0x16: reg = r.uleb(); r.skip(r.uleb()); if (xmm(reg)) return false; break;   /* val_expression */
        default: return false;
        }
    }
    return !r.bad;
}

/* where the frame running at pc (rsp, rbp its registers there, cfa its canonical frame address) keeps the caller's
 * xmm6-xmm15: read into c. false: tables this reader cannot follow. No FDE: nothing saved that is known. */
#if defined(__SANITIZE_ADDRESS__)
/* DWARF unwind reads spilled XMM slots directly from caller stack frames (may overlap ASan stack redzones). */
static __attribute__((noinline, no_sanitize_address)) void unwind_copy_raw(void *d, const void *s, size_t n)
{
    uint8_t *dp = (uint8_t *)d;
    const volatile uint8_t *sp = (const volatile uint8_t *)s;
    for (size_t i = 0; i < n; i++) dp[i] = sp[i];
}
#endif

bool read_rules(uint64_t pc, xmm_rules *out)
{
    dwarf_eh_bases bases = {};
    const uint8_t *fde = (const uint8_t *)_Unwind_Find_FDE((void *)pc, &bases);
    if (!fde) { *out = {}; return true; }
    uint32_t len, cie_delta;
    memcpy(&len, fde, 4); memcpy(&cie_delta, fde + 4, 4);
    if (len == 0xffffffffu || len < 4 || !cie_delta) return false;
    const uint8_t *cie = fde + 4 - cie_delta;
    uint32_t cie_len; memcpy(&cie_len, cie, 4);
    if (cie_len == 0xffffffffu || cie_len < 8) return false;
    reader r = { cie + 8, cie + 4 + cie_len, false };
    uint8_t version = r.u8();
    const char *aug = (const char *)r.p;
    while (r.u8() && !r.bad) { }
    if (version != 1 && version != 3) return false;
    uint64_t code_align = r.uleb(); int64_t data_align = r.sleb();
    if (version == 1) r.u8(); else r.uleb();   /* the return address register */
    uint8_t fde_enc = 0; bool z = aug[0] == 'z';
    if (z) {
        uint64_t alen = r.uleb();
        reader a = { r.p, r.p + alen, false };
        r.skip(alen);
        if (r.bad) return false;
        for (const char *s = aug + 1; *s; s++) {
            if (*s == 'R') fde_enc = a.u8();
            else if (*s == 'P') a.skip_encoded(a.u8());
            else if (*s == 'L') a.u8();
            else if (*s != 'S') break;   /* unknown: the length skipped it, R comes before in what GCC and glibc emit */
        }
        if (a.bad) return false;
    } else if (aug[0]) return false;
    xmm_rules initial = {}, &cur = *out;
    if (r.bad || !run_cfa(r, 0, ~(uint64_t)0, code_align, data_align, &initial, nullptr)) return false;
    cur = initial;
    reader f = { fde + 8, fde + 4 + len, false };
    f.skip_encoded(fde_enc); f.skip_encoded(fde_enc & 0x0f);   /* pc_begin (bases.func has it), pc_range */
    if (z) f.skip(f.uleb());
    if (f.bad || !run_cfa(f, (uint64_t)(uintptr_t)bases.func, pc, code_align, data_align, &cur, &initial)) return false;
    return true;
}
/* The same few call sites are asked for again and again (a fifth of a walk). A slot is filled once and never
 * changes, so it is read without a lock; Titania's own code only, a library's may be unloaded. */
struct xmm_slot { uint64_t pc; xmm_rules rules; };   /* pc: 0 free, 1 being filled */
xmm_slot xmm_slots[256];
bool restore_xmm(uint64_t pc, uint64_t rsp, uint64_t rbp, uint64_t cfa, CONTEXT *c)
{
    xmm_rules cur;
    xmm_slot *s = &xmm_slots[(pc * 0x9E3779B97F4A7C15ull) >> 56];
    uint64_t have = __atomic_load_n(&s->pc, __ATOMIC_ACQUIRE);
    if (have == pc) cur = s->rules;
    else {
        if (!read_rules(pc, &cur)) return false;
        if (!have && tt_code_is_titania((const void *)pc) && __atomic_compare_exchange_n(&s->pc, &have, 1, false, __ATOMIC_RELAXED, __ATOMIC_RELAXED)) {
            s->rules = cur;
            __atomic_store_n(&s->pc, pc, __ATOMIC_RELEASE);
        }
    }
    for (int i = 0; i < XMM_N; i++) {
        const xmm_rule &x = cur.r[i];
        if (x.at == AT_NONE) continue;
        uint64_t base = x.at == AT_RSP ? rsp : x.at == AT_RBP ? rbp : cfa;
#if defined(__SANITIZE_ADDRESS__)
        unwind_copy_raw(&c->FltSave.XmmRegisters[6 + i], (const void *)(base + (uint64_t)x.off), sizeof(M128A));
#else
        memcpy(&c->FltSave.XmmRegisters[6 + i], (const void *)(base + (uint64_t)x.off), sizeof(M128A));
#endif
    }
    return true;
}

struct walk { CONTEXT *out; uint64_t pc, rsp, rbp; bool started, have, found, bad; int frames; tt_host_walk_note *note; };

_Unwind_Reason_Code frame(struct _Unwind_Context *uc, void *arg)
{
    walk *w = (walk *)arg;
    int exact = 0;
    uint64_t ip = (uint64_t)_Unwind_GetIPInfo(uc, &exact);
    if (!ip || ++w->frames > 65536) return _URC_END_OF_STACK;
    if (!exact) ip = tt_real_return(ip, (uintptr_t)_Unwind_GetCFA(uc) - 8);
    if (!w->started) {   /* the handler's own frames, up to the code the signal interrupted (its ip is not a return address) */
        if (!exact) return _URC_NO_REASON;
        w->started = true;
    }
    /* here: ip runs in this frame, the CFA is still the callee's, i.e. this frame's rsp once the callee has returned
     * (for the interrupted frame: its rsp at the fault) and the canonical frame address of the frame before */
    uint64_t cfa = (uint64_t)_Unwind_GetCFA(uc);
    if (w->note) {
        if (!w->note->eh_sp && (ip == (uint64_t)tt_eh_call_ret || ip == (uint64_t)tt_cxx_call_funclet_ret)) w->note->eh_sp = cfa;
        if (w->have && w->note->at >= w->rsp && w->note->at < cfa) w->note->at_ret = ip;
    }
    if (w->have && !restore_xmm(w->pc, w->rsp, w->rbp, cfa, w->out)) { w->bad = true; return _URC_END_OF_STACK; }
    w->have = false;
    if (tt_seh_program_code(ip)) {
        CONTEXT *c = w->out;
        c->Rip = ip; c->Rsp = cfa;
        c->Rbx = _Unwind_GetGR(uc, 3); c->Rsi = _Unwind_GetGR(uc, 4); c->Rdi = _Unwind_GetGR(uc, 5); c->Rbp = _Unwind_GetGR(uc, 6);
        c->R12 = _Unwind_GetGR(uc, 12); c->R13 = _Unwind_GetGR(uc, 13); c->R14 = _Unwind_GetGR(uc, 14); c->R15 = _Unwind_GetGR(uc, 15);
        w->found = true;
        return _URC_END_OF_STACK;
    }
    w->pc = exact ? ip : ip - 1; w->rsp = cfa; w->rbp = _Unwind_GetGR(uc, 6); w->have = true;
    return _URC_NO_REASON;
}

}   // namespace

/* out: the fault's context, changed into the one of the innermost program frame above the host code the signal
 * interrupted (as if the program's call had just returned: rip the return address, rsp above it, the non-volatile
 * registers as that frame had them). false: no such frame (a thread's own start), or host frames without usable
 * CFI; out is then not to be used. */
bool tt_host_fault_caller(CONTEXT *out)
{
    walk w = { out, 0, 0, 0, false, false, false, false, 0, nullptr };
    _Unwind_Backtrace(frame, &w);
    return w.found && !w.bad;
}
/* The same for an exception the runtime raises itself from a slow path under an API the program called
 * (seh.cpp's host_raise_caller): no signal frame, the walk starts with the caller's own frame. */
bool tt_host_call_caller(CONTEXT *out)
{
    walk w = { out, 0, 0, 0, true, false, false, false, 0, nullptr };
    _Unwind_Backtrace(frame, &w);
    return w.found && !w.bad;
}
/* Lazy host unwind starting from a previously captured live host CONTEXT (used by APC dispatch so
 * normal APCs pay zero _Unwind_Backtrace/sigsetjmp overhead unless an exception leaves the APC). */
static_assert(offsetof(CONTEXT, Rbx) == 0x90 && offsetof(CONTEXT, Rsp) == 0x98 &&
              offsetof(CONTEXT, Rbp) == 0xa0 && offsetof(CONTEXT, Rsi) == 0xa8 &&
              offsetof(CONTEXT, Rdi) == 0xb0 && offsetof(CONTEXT, R12) == 0xd8 &&
              offsetof(CONTEXT, R13) == 0xe0 && offsetof(CONTEXT, R14) == 0xe8 &&
              offsetof(CONTEXT, R15) == 0xf0 && offsetof(CONTEXT, Rip) == 0xf8,
              "tt_host_ctx_unwind_call CONTEXT offsets");
extern "C" bool tt_host_ctx_unwind_call(const CONTEXT *captured, CONTEXT *out, bool (*fn)(CONTEXT *, tt_host_walk_note *), tt_host_walk_note *note);
static bool host_ctx_walk(CONTEXT *out, tt_host_walk_note *note)
{
    walk w = { out, 0, 0, 0, false, false, false, false, 0, note };
    _Unwind_Backtrace(frame, &w);
    return w.found && !w.bad;
}
__asm__(".pushsection .text\n"
        ".globl tt_host_ctx_unwind_call\n.hidden tt_host_ctx_unwind_call\n.type tt_host_ctx_unwind_call,@function\n"
        "tt_host_ctx_unwind_call:\n"
        "    .cfi_startproc\n"
        "    .cfi_signal_frame\n"
        "    pushq %rbx\n"
        "    movq %rdi, %rbx\n"
        "    .cfi_escape 0x0f,0x04,0x73,0x98,0x01,0x06\n"   /* CFA: [rbx + 0x98] (Rsp) */
        "    .cfi_escape 0x10,0x10,0x03,0x73,0xf8,0x01\n"   /* rip */
        "    .cfi_escape 0x10,0x03,0x03,0x73,0x90,0x01\n"   /* rbx */
        "    .cfi_escape 0x10,0x06,0x03,0x73,0xa0,0x01\n"   /* rbp */
        "    .cfi_escape 0x10,0x04,0x03,0x73,0xa8,0x01\n"   /* rsi */
        "    .cfi_escape 0x10,0x05,0x03,0x73,0xb0,0x01\n"   /* rdi */
        "    .cfi_escape 0x10,0x0c,0x03,0x73,0xd8,0x01\n"   /* r12 */
        "    .cfi_escape 0x10,0x0d,0x03,0x73,0xe0,0x01\n"   /* r13 */
        "    .cfi_escape 0x10,0x0e,0x03,0x73,0xe8,0x01\n"   /* r14 */
        "    .cfi_escape 0x10,0x0f,0x03,0x73,0xf0,0x01\n"   /* r15 */
        "    movq %rsi, %rdi\n"
        "    movq %rcx, %rsi\n"
        "    call *%rdx\n"
        "    popq %rbx\n"
        "    ret\n"
        "    .cfi_endproc\n"
        ".size tt_host_ctx_unwind_call, .-tt_host_ctx_unwind_call\n"
        ".popsection\n");
bool tt_host_ctx_caller(const CONTEXT *captured, CONTEXT *out, tt_host_walk_note *note)
{
    return tt_host_ctx_unwind_call(captured, out, host_ctx_walk, note);
}
#endif
#include "titania.h"
#include "util/unwind_undo.h"
__thread tt_undo_list tt_undos;   /* tt::UnwindUndo, both arches */
__thread tt_pin_list tt_pins;
static void run_at_end(tt_undo_list &l) { while (l.top != l.e) if (auto e = *--l.top; e.at_end) e.undo(e.obj); }   /* the thread ended in a callback */
/* TerminateThread (ExitProcess does not come here): t stopped for good, or it is this thread and ends itself, by TerminateThread or as the main
 * thread or on a fiber's stack (bug: it stays parked, its thread_locals are never destroyed, and who waited for the end of its call waited for good). It stopped outside of every no-suspend region: it holds none
 * of the locks an undo takes, and its lists are whole. The undos drop its pins, not this thread's. */
void tt_undo_thread_ended(tt_thread *t)
{
    const bool self = pthread_equal(t->pthread, pthread_self());
    if (!self && __atomic_load_n(&t->susp_in, __ATOMIC_ACQUIRE) != 1) return;   /* (it could not be stopped) */
    const intptr_t there = self ? 0 : (intptr_t)t->pthread - (intptr_t)pthread_self();   /* (glibc: pthread_t is the thread pointer) */
    auto &undos = *(tt_undo_list *)((intptr_t)&tt_undos + there);
    auto &pins = *(tt_pin_list *)((intptr_t)&tt_pins + there);
    if (!undos.cap || undos.top == undos.e) return;
    tt_nosuspend_enter();
    if (!self) std::swap(tt_pins, pins);
    run_at_end(undos);
    if (!self) std::swap(tt_pins, pins);
    tt_nosuspend_leave();
}
static void free_at_thread_end()
{
    static thread_local struct at_end { ~at_end() {
        run_at_end(tt_undos);
        tt_undos.drop(); tt_undos = {}; free(tt_pins.e); tt_pins = {};
    } } at_end;
    (void)&at_end;
}
extern "C" void tt_undo_take(unsigned i, [[maybe_unused]] bool below)
{
    tt_undo_list::entry e = tt_undos.e[i];
    tt_nosuspend_enter();   /* (ended halfway, the thread would leave an entry twice, or none and what it holds) */
    memmove(&tt_undos.e[i], &tt_undos.e[i + 1], (tt_undos.n() - i - 1) * sizeof e);
    tt_undos.top--;
    if (!e.at_end) tt_nosuspend_leave();   /* (it may call the program) */
#if !TT_64
    tt_undo_unlink(&e, below);
#endif
    __atomic_signal_fence(__ATOMIC_SEQ_CST);
    e.undo(e.obj);
    if (e.at_end) tt_nosuspend_leave();
}
/* Runs the entries whose frame lies below sp, or below that of a newer entry, on this stack, the newest first (bug: the first
 * entry of a call further out ended the search), and with self those that this object made at the same frame: it is being made
 * again, so that call is over. Others of that frame may be of the call that asks. (limit: two objects for the same variable in
 * one frame go back in the wrong order.) true: one ran */
static bool undo_left(uintptr_t sp, uintptr_t self)
{
    const uint8_t *teb = (const uint8_t *)tt_teb();
    if (!teb) return false;
    uintptr_t lo = tt_stack_low(teb), hi = *(const uintptr_t *)(teb + TEB_StackBase);
    if (sp < lo || sp >= hi) return false;
    uintptr_t live = sp;
    bool ran = false;
    for (unsigned i = tt_undos.n(); i--;) {
        if (i >= tt_undos.n()) continue;   /* (an undo ended more) */
        const tt_undo_list::entry &e = tt_undos.e[i];
        if (e.frame < lo || e.frame >= hi) continue;   /* another stack's */
        if (e.frame > live) { live = e.frame; continue; }
        if (e.frame == live && !(self && e.self == self)) continue;
        tt_undo_take(i, e.frame != live);
        ran = true;
    }
    return ran;
}
extern "C" WINAPI __attribute__((noinline, cold)) void tt_undo_left_slow(uintptr_t sp) { undo_left(sp, 0); }
/* no list yet, but calls in progress whose entries were lost: ~UnwindUndo looks at the last one */
extern "C" void tt_undo_ready(void)
{
    static tt_undo_list::entry stop;
    if (!tt_undos.e) tt_undos.top = tt_undos.limit = tt_undos.e = &stop + 1;
}
extern "C" WINAPI __attribute__((noinline, cold)) void tt_undo_back(uintptr_t self, bool pop)
{
    auto place = [self] { unsigned i = tt_undos.n(); while (i && tt_undos.e[i - 1].self != self) i--; return i; };   /* + 1; 0: there was no memory for it */
    unsigned i = place();
    if (!i) return;
    const bool ran = undo_left(tt_undos.e[i - 1].frame, 0);
    if (!pop || !(i = place())) return;
    const tt_undo_list::entry e = tt_undos.e[i - 1];
    tt_nosuspend_enter();
    memmove(&tt_undos.e[i - 1], &tt_undos.e[i], (tt_undos.n() - i) * sizeof e);
    tt_undos.top--;
    tt_nosuspend_leave();
    if (ran && e.value) e.undo(e.obj);
}
extern "C" WINAPI __attribute__((noinline, cold)) tt_undo_list::entry *tt_undo_grow(uintptr_t frame, uintptr_t self)
{
    undo_left(frame, self);
    const unsigned n = tt_undos.n();
    if (n < tt_undos.cap) return tt_undos.top;
    free_at_thread_end();
    unsigned cap = tt_undos.cap ? tt_undos.cap * 2 : 32;
    tt_nosuspend_enter();
    auto *e = (tt_undo_list::entry *)realloc(tt_undos.cap ? tt_undos.e - 1 : nullptr, (cap + 1) * sizeof *tt_undos.e);
    if (!e) {
        tt_log("no memory: an exception out of this callback leaves the state of its call behind\n");
        tt_undo_ready();
        tt_nosuspend_leave();
        return nullptr;
    }
    *e++ = {};
    e[-1].frame = UINTPTR_MAX;
    tt_undos = { e + n, e + 24, e, cap };
    tt_nosuspend_leave();
    return tt_undos.top;
}
extern "C" bool tt_pin_grow(void)
{
    free_at_thread_end();
    unsigned cap = tt_pins.cap ? tt_pins.cap * 2 : 8;
    tt_nosuspend_enter();
    void **e = (void **)realloc(tt_pins.e, cap * sizeof *e);
    if (e) { tt_pins.e = e; tt_pins.cap = cap; }
    tt_nosuspend_leave();
    return e;
}
extern "C" void tt_pin_drop_older(void *what)
{
    for (unsigned i = tt_pins.n; i--;)
        if (tt_pins.e[i] == what) { tt_pins.e[i] = tt_pins.e[--tt_pins.n]; return; }
}
extern "C" unsigned tt_pin_count(const void *what)
{
    unsigned c = 0;
    for (unsigned i = 0; i < tt_pins.n; i++) c += tt_pins.e[i] == what;
    return c;
}
