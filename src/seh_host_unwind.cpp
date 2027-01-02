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
__thread unsigned tt_host_slow_walks;   /* tests/hostfault.c */
/* libgcc's unwind-dw2-fde.h has no installed header: its declarations (stable ABI, GCC_3.0) */
struct dwarf_eh_bases { void *tbase, *dbase, *func; };
extern "C" const void *_Unwind_Find_FDE(void *pc, struct dwarf_eh_bases *bases);

namespace {

enum { XMM_FIRST = 23, XMM_N = 10 };   /* DWARF numbers of xmm6..xmm15; rbx, rsi, rdi, rbp: 3..6, r12..r15: 12..15, the return address: 16 */
enum : uint8_t { AT_NONE, AT_RSP, AT_RBP, AT_R14, AT_CFA, AT_RBP_DEREF, AT_ODD };   /* AT_ODD: only libgcc knows (quick_walk) */
struct rule { uint8_t at; int32_t off; };
struct rules { rule cfa, r[XMM_FIRST + XMM_N - 3]; };
static inline rule *rule_of(rules *t, uint64_t reg)
{
    return (reg >= 3 && reg <= 6) || (reg >= 12 && reg <= 16) || (reg >= XMM_FIRST && reg < XMM_FIRST + XMM_N) ? &t->r[reg - 3] : nullptr;
}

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

/* the call frame instructions in [r.p, r.end) up to target; false: something about xmm6-xmm15 that this reader does not know */
bool run_cfa(reader r, uint64_t loc, uint64_t target, uint64_t code_align, int64_t data_align, rules *cur, const rules *initial)
{
    rules saved[4]; int depth = 0;
    auto set = [&](uint64_t reg, uint8_t at, int64_t off) { if (rule *x = rule_of(cur, reg)) *x = { at, (int32_t)off }; };
    auto restore = [&](uint64_t reg) { if (rule *x = rule_of(cur, reg)) *x = initial ? initial->r[reg - 3] : rule{ AT_NONE, 0 }; };
    auto odd = [&](uint64_t reg) { set(reg, AT_ODD, 0); return !(reg >= XMM_FIRST && reg < XMM_FIRST + XMM_N); };
    auto base = [](uint64_t reg) -> uint8_t { return reg == 7 ? AT_RSP : reg == 6 ? AT_RBP : AT_ODD; };
    while (r.p < r.end && !r.bad) {
        uint8_t op = r.u8();
        uint64_t reg, n;
        switch (op >> 6) {
        case 1: loc += (op & 0x3f) * code_align; if (loc > target) return true; continue;
        case 2: set(op & 0x3f, AT_CFA, (int64_t)r.uleb() * data_align); continue;
        case 3: restore(op & 0x3f); continue;
        }
        switch (op) {
        case 0x00: break;                                                              /* nop */
        case 0x02: loc += r.fixed(1) * code_align; if (loc > target) return true; break;   /* advance_loc1/2/4 */
        case 0x03: loc += r.fixed(2) * code_align; if (loc > target) return true; break;
        case 0x04: loc += r.fixed(4) * code_align; if (loc > target) return true; break;
        case 0x05: reg = r.uleb(); set(reg, AT_CFA, (int64_t)r.uleb() * data_align); break;   /* offset_extended */
        case 0x11: reg = r.uleb(); set(reg, AT_CFA, r.sleb() * data_align); break;     /* offset_extended_sf */
        case 0x06: restore(r.uleb()); break;                                           /* restore_extended */
        case 0x08: set(r.uleb(), AT_NONE, 0); break;                                   /* same_value */
        case 0x07: if (!odd(r.uleb())) return false; break;                            /* undefined */
        case 0x09: reg = r.uleb(); r.uleb(); if (!odd(reg)) return false; break;       /* register */
        case 0x0a: if (depth >= 4) return false; saved[depth++] = *cur; break;         /* remember_state */
        case 0x0b: if (!depth) return false; *cur = saved[--depth]; break;             /* restore_state */
        case 0x0c: reg = r.uleb(); cur->cfa = { base(reg), (int32_t)r.uleb() }; break;   /* def_cfa */
        case 0x0d: cur->cfa.at = base(r.uleb()); break;                                /* def_cfa_register */
        case 0x0e: cur->cfa.off = (int32_t)r.uleb(); break;                            /* def_cfa_offset */
        case 0x2e: r.uleb(); break;                                                    /* GNU_args_size */
        case 0x12: reg = r.uleb(); cur->cfa = { base(reg), (int32_t)(r.sleb() * data_align) }; break;   /* def_cfa_sf */
        case 0x13: cur->cfa.off = (int32_t)(r.sleb() * data_align); break;             /* def_cfa_offset_sf */
        case 0x0f: {                                                                   /* def_cfa_expression: a function that aligns its stack */
            n = r.uleb();
            reader e = { r.p, r.p + n, false };
            r.skip(n);
            if (r.bad) break;
            uint8_t b = e.u8(); int64_t o = e.sleb(); uint8_t deref = e.u8();   /* GCC: DW_OP_breg6 (rbp) and an offset, DW_OP_deref */
            cur->cfa = { (uint8_t)(!e.bad && e.p == e.end && b == 0x76 && deref == 0x06 ? AT_RBP_DEREF : AT_ODD), (int32_t)o };
            break;
        }
        case 0x10: {                                                                   /* expression: where the register was saved */
            reg = r.uleb(); n = r.uleb();
            reader e = { r.p, r.p + n, false };
            r.skip(n);
            if (!rule_of(cur, reg) || r.bad) break;
            uint8_t b = e.u8(); int64_t o = e.sleb();   /* GCC: DW_OP_breg7 (rsp) or DW_OP_breg6 (rbp); ntdll.so: DW_OP_breg14 (r14) */
            if (e.bad || e.p != e.end || (b != 0x77 && b != 0x76 && b != 0x7e)) { if (!odd(reg)) return false; break; }
            set(reg, b == 0x77 ? AT_RSP : b == 0x76 ? AT_RBP : AT_R14, o);
            break;
        }
        case 0x14: reg = r.uleb(); r.uleb(); if (!odd(reg)) return false; break;       /* val_offset */
        case 0x15: reg = r.uleb(); r.sleb(); if (!odd(reg)) return false; break;       /* val_offset_sf */
        case 0x16: reg = r.uleb(); r.skip(r.uleb()); if (!odd(reg)) return false; break;   /* val_expression */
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

bool read_rules(uint64_t pc, rules *out)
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
    uint8_t fde_enc = 0; bool sig = false, z = aug[0] == 'z';
    if (z) {
        uint64_t alen = r.uleb();
        reader a = { r.p, r.p + alen, false };
        r.skip(alen);
        if (r.bad) return false;
        for (const char *s = aug + 1; *s; s++) {
            if (*s == 'R') fde_enc = a.u8();
            else if (*s == 'P') a.skip_encoded(a.u8());
            else if (*s == 'L') a.u8();
            else if (*s == 'S') sig = true;
            else break;   /* unknown: the length skipped it, R comes before in what GCC and glibc emit */
        }
        if (a.bad) return false;
    } else if (aug[0]) return false;
    rules initial = {}, &cur = *out;
    if (r.bad || !run_cfa(r, 0, ~(uint64_t)0, code_align, data_align, &initial, nullptr)) return false;
    cur = initial;
    reader f = { fde + 8, fde + 4 + len, false };
    f.skip_encoded(fde_enc); f.skip_encoded(fde_enc & 0x0f);   /* pc_begin (bases.func has it), pc_range */
    if (z) f.skip(f.uleb());
    if (f.bad || !run_cfa(f, (uint64_t)(uintptr_t)bases.func, pc, code_align, data_align, &cur, &initial)) return false;
    if (sig) cur.cfa.at = AT_ODD;
    return true;
}
/* The same few call sites are asked for again and again (a fifth of a walk). A slot is filled once and never
 * changes, so it is read without a lock; Titania's own code only, a library's may be unloaded. */
struct rule_slot { uint64_t pc; rules t; };   /* pc: 0 free, 1 being filled */
rule_slot rule_slots[1024];
inline rule_slot *slot_of(uint64_t pc) { return &rule_slots[(pc * 0x9E3779B97F4A7C15ull) >> 54]; }
const rules *rules_at(uint64_t pc, rules *room)
{
    rule_slot *s = slot_of(pc);
    uint64_t have = __atomic_load_n(&s->pc, __ATOMIC_ACQUIRE);
    if (have == pc) return &s->t;
    if (!read_rules(pc, room)) return nullptr;
    if (!have && tt_code_is_titania((const void *)pc) && __atomic_compare_exchange_n(&s->pc, &have, 1, false, __ATOMIC_RELAXED, __ATOMIC_RELAXED)) {
        s->t = *room;
        __atomic_store_n(&s->pc, pc, __ATOMIC_RELEASE);
    }
    return room;
}
void restore_xmm(const rules *t, uint64_t rsp, uint64_t rbp, uint64_t r14, uint64_t cfa, CONTEXT *c)
{
    for (int i = 0; i < XMM_N; i++) {
        const rule &x = t->r[XMM_FIRST - 3 + i];
        if (x.at == AT_NONE) continue;
        uint64_t base = x.at == AT_RSP ? rsp : x.at == AT_RBP ? rbp : x.at == AT_R14 ? r14 : cfa;
#if defined(__SANITIZE_ADDRESS__)
        unwind_copy_raw(&c->FltSave.XmmRegisters[6 + i], (const void *)(base + (uint64_t)x.off), sizeof(M128A));
#else
        memcpy(&c->FltSave.XmmRegisters[6 + i], (const void *)(base + (uint64_t)x.off), sizeof(M128A));
#endif
    }
}

struct walk { CONTEXT *out; uint64_t pc, rsp, rbp, r14; bool started, have, found, bad; int frames; tt_host_walk_note *note; };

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
    if (w->have) {
        rules room;
        const rules *t = rules_at(w->pc, &room);
        if (!t) { w->bad = true; return _URC_END_OF_STACK; }
        restore_xmm(t, w->rsp, w->rbp, w->r14, cfa, w->out);
    }
    w->have = false;
    if (tt_seh_program_code(ip)) {
        CONTEXT *c = w->out;
        c->Rip = ip; c->Rsp = cfa;
        c->Rbx = _Unwind_GetGR(uc, 3); c->Rsi = _Unwind_GetGR(uc, 4); c->Rdi = _Unwind_GetGR(uc, 5); c->Rbp = _Unwind_GetGR(uc, 6);
        c->R12 = _Unwind_GetGR(uc, 12); c->R13 = _Unwind_GetGR(uc, 13); c->R14 = _Unwind_GetGR(uc, 14); c->R15 = _Unwind_GetGR(uc, 15);
        w->found = true;
        return _URC_END_OF_STACK;
    }
    w->pc = exact ? ip : ip - 1; w->rsp = cfa; w->rbp = _Unwind_GetGR(uc, 6); w->r14 = _Unwind_GetGR(uc, 14); w->have = true;
    return _URC_NO_REASON;
}
/* What frame() finds from a captured context, without libgcc: every exception that leaves a callback walks twice, and two thirds of
 * what it cost was _Unwind_Backtrace. false: a frame this cannot step (a signal's, an expression GCC does not make): ask libgcc. */
bool quick_walk(CONTEXT *c, tt_host_walk_note *note)
{
    uint64_t ip = c->Rip, sp = c->Rsp, below = 0;
    for (int frames = 0; frames < 65536; frames++) {
        if (note) {
            if (!note->eh_sp && (ip == (uint64_t)tt_eh_call_ret || ip == (uint64_t)tt_cxx_call_funclet_ret)) note->eh_sp = sp;
            if (frames && note->at >= below && note->at < sp) note->at_ret = ip;
        }
        const uint64_t pc = frames ? ip - 1 : ip;
        /* (a slot is Titania's code: no need to look for the program's modules) */
        if (__atomic_load_n(&slot_of(pc)->pc, __ATOMIC_ACQUIRE) != pc && tt_seh_program_code(ip)) { c->Rip = ip; c->Rsp = sp; return true; }
        rules room;
        const rules *t = rules_at(pc, &room);
        if (!t) return false;
        const uint64_t rbp = c->Rbp, r14 = c->R14;
        uint64_t cfa = (t->cfa.at == AT_RSP ? sp : rbp) + (int64_t)t->cfa.off;
        if (t->cfa.at == AT_RBP_DEREF) cfa = *(const volatile uint64_t *)cfa;
        else if (t->cfa.at != AT_RSP && t->cfa.at != AT_RBP) return false;
        if (cfa <= sp) return false;
        auto load = [&](unsigned reg, DWORD64 *v) {
            const rule &x = t->r[reg - 3];
            if (x.at == AT_NONE) return reg != 16;
            if (x.at == AT_ODD) return false;
            *v = *(const volatile uint64_t *)((x.at == AT_RSP ? sp : x.at == AT_RBP ? rbp : x.at == AT_R14 ? r14 : cfa) + (int64_t)x.off);
            return true;
        };
        DWORD64 ret = 0;
        if (!load(3, &c->Rbx) || !load(4, &c->Rsi) || !load(5, &c->Rdi) || !load(6, &c->Rbp) || !load(12, &c->R12) || !load(13, &c->R13) ||
            !load(14, &c->R14) || !load(15, &c->R15) || !load(16, &ret) || !ret) return false;
        restore_xmm(t, sp, rbp, r14, cfa, c);
        ip = tt_real_return(ret, cfa - 8);
        below = sp; sp = cfa;
    }
    return false;
}

}   // namespace

/* out: the fault's context, changed into the one of the innermost program frame above the host code the signal
 * interrupted (as if the program's call had just returned: rip the return address, rsp above it, the non-volatile
 * registers as that frame had them). false: no such frame (a thread's own start), or host frames without usable
 * CFI; out is then not to be used. */
bool tt_host_fault_caller(CONTEXT *out)
{
    walk w = { out, 0, 0, 0, 0, false, false, false, false, 0, nullptr };
    _Unwind_Backtrace(frame, &w);
    return w.found && !w.bad;
}
/* The same for an exception the runtime raises itself from a slow path under an API the program called
 * (seh.cpp's host_raise_caller): no signal frame, the walk starts with the caller's own frame. */
bool tt_host_call_caller(CONTEXT *out)
{
    walk w = { out, 0, 0, 0, 0, true, false, false, false, 0, nullptr };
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
    walk w = { out, 0, 0, 0, 0, false, false, false, false, 0, note };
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
    if (quick_walk(out, note)) return true;
    tt_host_slow_walks++;
    *out = *captured;
    if (note) note->at_ret = note->eh_sp = 0;
    return tt_host_ctx_unwind_call(captured, out, host_ctx_walk, note);
}
#endif
#include "titania.h"
#include "util/unwind_lock.h"
#include "util/unwind_undo.h"
#include "util/fiber_tls.h"
#include "stack_room.h"
#include <limits.h>
__thread tt_undo_list tt_undos;   /* tt::UnwindUndo, both arches */
__thread uint64_t tt_unwind_seq;  /* monotonic push order across tt_unwind_locks and tt_undos */
__thread tt_pin_list tt_pins;
__thread tt_fiber_tls *tt_cur_fiber_tls;
__thread uint64_t tt_cur_fiber_id;
static uint32_t g_fiber_tls_next_key;
static uint64_t g_next_fiber_id;
extern "C" WINAPI __attribute__((noinline, cold)) uint64_t tt_fiber_id_init_slow(void)
{
    uint64_t id = __atomic_add_fetch(&g_next_fiber_id, 1ull, __ATOMIC_RELAXED);
    tt_cur_fiber_id = id;
    return id;
}
static void run_at_end(tt_undo_list &l)
{
    const bool prev = tt_unwind_ending;
    const int saved_ns = tt_nosuspend;
    tt_unwind_ending = true;
    while (l.top != l.e) {
        if (auto e = *--l.top; e.at_end) {
            if (saved_ns > 0) {
                tt_nosuspend = saved_ns + 64;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
            }
            e.undo(e.obj);
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            tt_nosuspend = saved_ns;
        }
    }
    tt_unwind_ending = prev;
}   /* the thread ended in a callback */
static void swap_unwind_locks(tt_unwind_list &other)
{
    unsigned na = tt_unwind_locks.n, nb = other.n;
    if (!na && !nb) return;
    constexpr unsigned cap = (unsigned)(sizeof tt_unwind_locks.e / sizeof *tt_unwind_locks.e);
    if (na > cap) na = cap;
    if (nb > cap) nb = cap;
    if (!nb) memcpy(other.e, tt_unwind_locks.e, na * sizeof tt_unwind_locks.e[0]);
    else if (!na) memcpy(tt_unwind_locks.e, other.e, nb * sizeof tt_unwind_locks.e[0]);
    else {
        unsigned k = na > nb ? na : nb;
        for (unsigned i = 0; i < k; i++) std::swap(tt_unwind_locks.e[i], other.e[i]);
    }
    other.n = na;
    tt_unwind_locks.n = nb;
}
void tt_undo_run_at_end(tt_undo_list &l, tt_pin_list &pins, tt_unwind_list &locks)
{
    if (!locks.n && (!l.cap || l.top == l.e)) return;
    tt_nosuspend_enter();
    const int saved_ns = tt_nosuspend;
    const bool prev = tt_unwind_ending;
    tt_unwind_ending = true;
    if (locks.n) {
        swap_unwind_locks(locks);
        while (tt_unwind_locks.n) {
            const tt_unwind_lock &e = tt_unwind_locks.e[--tt_unwind_locks.n];
            tt_nosuspend = saved_ns + 64;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            e.drop(e.obj);
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            tt_nosuspend = saved_ns;
        }
        swap_unwind_locks(locks);
    }
    if (l.cap && l.top != l.e) {
        std::swap(tt_pins, pins);
        run_at_end(l);
        std::swap(tt_pins, pins);
    }
    tt_unwind_ending = prev;
    tt_nosuspend = saved_ns;
    tt_nosuspend_leave();
}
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
    auto &fiber_tls = *(tt_fiber_tls **)((intptr_t)&tt_cur_fiber_tls + there);
    auto &fiber_id = *(uint64_t *)((intptr_t)&tt_cur_fiber_id + there);
    if (!undos.cap || undos.top == undos.e) return;
    tt_nosuspend_enter();
    if (!self) {
        std::swap(tt_pins, pins);
        std::swap(tt_cur_fiber_tls, fiber_tls);
        std::swap(tt_cur_fiber_id, fiber_id);
    }
    run_at_end(undos);
    if (!self) {
        std::swap(tt_cur_fiber_id, fiber_id);
        std::swap(tt_cur_fiber_tls, fiber_tls);
        std::swap(tt_pins, pins);
    }
    tt_nosuspend_leave();
}
namespace tt_process { extern __thread bool ensure_dtor_armed; }
void tt_undo_tls_cleanup(void)
{
    run_at_end(tt_undos);
    tt_undos.drop(); tt_undos = {}; free(tt_pins.e); tt_pins = {};
    if (tt_fiber_tls *ft = tt_cur_fiber_tls) { tt_cur_fiber_tls = nullptr; tt_fiber_tls_free(ft); }
}
static void free_at_thread_end()
{
    static thread_local struct at_end { ~at_end() {
        if (tt_process::ensure_dtor_armed) return;   /* ensure_thread_dtor runs next and needs tt_cur_fiber_tls live until tt_fiber_thread_exiting */
        tt_undo_tls_cleanup();
    } } at_end;
    (void)&at_end;
}
extern "C" void tt_fiber_tls_free(void *raw)
{
    auto *t = static_cast<tt_fiber_tls *>(raw);
    if (!t) return;
    for (uint32_t i = 0; i < t->cap; i++) {
        if (t->slots[i].dtor && t->slots[i].val)
            t->slots[i].dtor((void *)t->slots[i].val);
    }
    free(t->slots);
    free(t);
}
extern "C" WINAPI __attribute__((noinline, cold)) uint32_t tt_fiber_tls_key_init(uint32_t *slot)
{
    uint32_t cur = __atomic_load_n(slot, __ATOMIC_ACQUIRE);
    if (cur) return cur - 1u;
    uint32_t fresh = __atomic_add_fetch(&g_fiber_tls_next_key, 1u, __ATOMIC_RELAXED);
    if (__atomic_compare_exchange_n(slot, &cur, fresh, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
        return fresh - 1u;
    return cur - 1u;
}
extern "C" WINAPI __attribute__((noinline, cold)) tt_fiber_tls *tt_fiber_tls_ensure(uint32_t key)
{
    free_at_thread_end();
    tt_fiber_tls *t = tt_cur_fiber_tls;
    if (t && key < t->cap) return t;
    uint32_t old_cap = t ? t->cap : 0;
    uint32_t new_cap = old_cap ? old_cap : 8u;
    while (new_cap <= key) {
        if (new_cap > UINT32_MAX / 2u) { new_cap = key + 1u; break; }
        new_cap *= 2u;
    }
    if (new_cap <= key) return nullptr;
    size_t bytes = 0;
    if (!tt::checked_mul((size_t)new_cap, sizeof(tt_fiber_tls_slot), &bytes)) return nullptr;
    tt_nosuspend_enter();
    tt_fiber_tls *nt = t ? t : (tt_fiber_tls *)calloc(1, sizeof *nt);
    if (!nt) { tt_nosuspend_leave(); return nullptr; }
    auto *ns = (tt_fiber_tls_slot *)realloc(nt->slots, bytes);
    if (!ns) {
        if (!t) free(nt);
        tt_nosuspend_leave();
        return nullptr;
    }
    memset(ns + old_cap, 0, (size_t)(new_cap - old_cap) * sizeof *ns);
    nt->slots = ns;
    nt->cap = new_cap;
    tt_cur_fiber_tls = nt;
    tt_nosuspend_leave();
    return nt;
}
extern "C" WINAPI __attribute__((noinline, cold)) void *tt_fiber_tls_get_or_init(
    uint32_t key, void *(*init)(void), void (*dtor)(void *))
{
    tt_fiber_tls *t = tt_fiber_tls_ensure(key);
    if (!t) return nullptr;
    if (t->slots[key].val) return (void *)t->slots[key].val;
    void *obj = init();
    if (!obj) return nullptr;
    tt_nosuspend_enter();
    t = tt_cur_fiber_tls;
    if (t && key < t->cap && !t->slots[key].val) {
        t->slots[key].dtor = dtor;
        t->slots[key].val = (uintptr_t)obj;
        tt_nosuspend_leave();
        return obj;
    }
    void *existing = (t && key < t->cap) ? (void *)t->slots[key].val : nullptr;
    tt_nosuspend_leave();
    if (dtor) dtor(obj);
    return existing;
}
extern "C" WINAPI __attribute__((noinline, cold)) uint64_t tt_fiber_id_slow(void)
{
    tt_fiber_tls *t = tt_cur_fiber_tls;
    if (!t) {
        free_at_thread_end();
        tt_nosuspend_enter();
        t = tt_cur_fiber_tls;
        if (!t) {
            t = (tt_fiber_tls *)calloc(1, sizeof *t);
            if (t) tt_cur_fiber_tls = t;
        }
        tt_nosuspend_leave();
        if (!t) return (1ull << 63) | (uint64_t)(uintptr_t)pthread_self();
    }
    if (!t->id) t->id = __atomic_add_fetch(&g_next_fiber_id, 1u, __ATOMIC_RELAXED);
    return t->id;
}
extern "C" void tt_undo_take(unsigned i, [[maybe_unused]] bool below)
{
    tt_undo_list::entry e = tt_undos.e[i];
    tt_nosuspend_enter();   /* (ended halfway, the thread would leave an entry twice, or none and what it holds) */
    memmove(&tt_undos.e[i], &tt_undos.e[i + 1], (tt_undos.n() - i - 1) * sizeof e);
    tt_undos.top--;
    if (!e.at_end) tt_nosuspend_leave();   /* (at_end entries are strictly host-only — see unwind_undo.h — so tt_nosuspend keeps pop+undo atomic w.r.t. TerminateThread) */
#if !TT_64
    tt_undo_unlink(&e, below);
#endif
    if (e.at_end) {
        const int saved_ns = tt_nosuspend;
        tt_nosuspend = saved_ns + 64;
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        e.undo(e.obj);
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        tt_nosuspend = saved_ns;
        tt_nosuspend_leave();
    } else {
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        e.undo(e.obj);
    }
}
/* Runs the entries whose frame lies below sp, or below that of a newer entry, on this stack, the newest first (bug: the first
 * entry of a call further out ended the search), and with self those that this object made at the same frame: it is being made
 * again, so that call is over. Others of that frame may be of the call that asks. (limit: two objects for the same variable in
 * one frame go back in the wrong order.) true: one ran */
static bool undo_left(uintptr_t sp, uintptr_t self)
{
    if (!tt_thread_has_teb()) return false;
    const uint8_t *teb = (const uint8_t *)tt_teb();
    if (!teb) return false;
    uintptr_t lo = tt_low_in_room(tt_stack_low(teb)), hi = *(const uintptr_t *)(teb + TEB_StackBase);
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
    if (n < tt_undos.cap) {
        const unsigned soft = tt_undos.cap - (tt_undos.cap >> 2);
        tt_undos.limit = tt_undos.e + (n < soft ? soft : tt_undos.cap);
        return tt_undos.top;
    }
    free_at_thread_end();
    unsigned cap = tt_undos.cap ? (tt_undos.cap <= UINT_MAX / 2 ? tt_undos.cap * 2u : 0u) : 32u;
    size_t slots = 0, bytes = 0;
    tt_nosuspend_enter();
    auto *e = (cap && tt::checked_add((size_t)cap, (size_t)1u, &slots) &&
               tt::checked_mul(slots, sizeof *tt_undos.e, &bytes))
            ? (tt_undo_list::entry *)realloc(tt_undos.cap ? tt_undos.e - 1 : nullptr, bytes)
            : nullptr;
    if (!e) {
        tt_log("no memory: an exception out of this callback leaves the state of its call behind\n");
        tt_undo_ready();
        tt_nosuspend_leave();
        return nullptr;
    }
    *e++ = {};
    e[-1].frame = UINTPTR_MAX;
    tt_undos = { e + n, e + cap - (cap >> 2), e, cap, 0 };
    tt_nosuspend_leave();
    return tt_undos.top;
}
extern "C" WINAPI __attribute__((noinline, cold, visibility("hidden"))) void *tt_guest_scratch_alloc_slow(size_t sz, uintptr_t frame, void *undo_slot)
{
    void *ptr = tt_heap_alloc(sz, true);
    if (!ptr) return nullptr;
    tt_undo_list::entry *t = tt_undos.top;
    if (__builtin_expect(t >= tt_undos.limit || t[-1].frame <= frame, 0))
        t = tt_undo_grow(frame, (uintptr_t)undo_slot);
#if !TT_64
    uintptr_t *rec = (uintptr_t *)undo_slot;
    uintptr_t next = __builtin_expect(tt_process::bound_thread != nullptr, 1) ? tt_undo_chain() : 0;
    rec[1] = (uintptr_t)tt_undo_record_handler;
    rec[2] = frame;
    if (__builtin_expect(next <= (uintptr_t)undo_slot, 0)) next = 0;
    rec[0] = next;
#endif
    if (__builtin_expect(t != nullptr, 1)) {
        *t = { frame, ptr, ::tt_heap_free, (uintptr_t)undo_slot, ++tt_unwind_seq, false, false
#if !TT_64
               , next, false
#endif
        };
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        tt_undos.top = t + 1;
    }
    __atomic_signal_fence(__ATOMIC_SEQ_CST);
#if !TT_64
    if (next) tt_undo_chain_set((uintptr_t)undo_slot);
#endif
    return ptr;
}
extern "C" WINAPI __attribute__((noinline, cold, visibility("hidden"))) void tt_guest_scratch_free_slow(void *ptr, void *undo_slot)
{
    __atomic_signal_fence(__ATOMIC_SEQ_CST);
#if !TT_64
    uintptr_t *rec = (uintptr_t *)undo_slot;
    if (rec[0]) tt_undo_chain_set(rec[0]);
#endif
    if (tt_undo_list::entry *t = tt_undos.top - 1; __builtin_expect(t->self == (uintptr_t)undo_slot, 1))
        tt_undos.top = t;
    else
        tt_undo_back((uintptr_t)undo_slot, true);
    if (ptr) tt_heap_free_ms(ptr);
}
extern "C" bool tt_pin_grow(void)
{
    free_at_thread_end();
    unsigned cap = tt_pins.cap ? (tt_pins.cap <= UINT_MAX / 2 ? tt_pins.cap * 2u : 0u) : 8u;
    size_t bytes = 0;
    if (!cap || !tt::checked_mul((size_t)cap, sizeof *tt_pins.e, &bytes)) return false;
    tt_nosuspend_enter();
    void **e = (void **)realloc(tt_pins.e, bytes);
    if (e) { tt_pins.e = e; tt_pins.cap = cap; }
    tt_nosuspend_leave();
    return e;
}
extern "C" void tt_pin_drop_older(void *what)
{
    tt_nosuspend_enter();
    for (unsigned i = tt_pins.n; i--;)
        if (tt_pins.e[i] == what) {
            tt_pins.e[i] = tt_pins.e[tt_pins.n - 1];
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            tt_pins.n--;
            break;
        }
    tt_nosuspend_leave();
}
extern "C" unsigned tt_pin_count(const void *what)
{
    unsigned c = 0;
    for (unsigned i = 0; i < tt_pins.n; i++) c += tt_pins.e[i] == what;
    return c;
}
