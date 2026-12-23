/*
 * sweep189_oracle.c - wave 1440: memory through the segment register a program does not own, thread profiling, NtQueryTimer.
 *
 * segmem, segstr (question 202): x64 with fs:, x86 (WOW64) with gs:. One instruction per case, in a code page of its
 *   own, with known values in all registers. The row tells the exception (code, parameters, address and instruction
 *   pointer relative to the instruction), which registers differ in the handler and after the handler has skipped the
 *   instruction, and without an exception which memory was reached: flat = the offset itself, teb64 or teb32 = that TEB
 *   plus the offset. Changed memory is put back at once, only segstay leaves it (x86) and then goes on.
 * profile (question 203): EnableThreadProfiling and its three companions.
 * timer (question 201): NtCreateTimer, set, fire, set again, cancel; NtQueryTimer after every step.
 */
#include "q1440.h"

#ifdef _WIN64
#define SEG 0x64
#define NREG 16
#define PCREG Rip
static const char *const rn[16] = { "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15" };
#define PAT ((ULONG_PTR)0x1122334455667788)
#else
#define SEG 0x65
#define NREG 8
#define PCREG Eip
static const char *const rn[8] = { "eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi" };
#define PAT ((ULONG_PTR)0x55667788)
#endif
#define FLAGS 0xAD7u            /* CF PF AF ZF SF IF OF */
typedef struct { ULONG_PTR r[17]; BYTE x[16]; } Regs;       /* r: in the order of the encoding, [16] the flags */
static BYTE *g_code, *g_buf, *g_na, *g_ro, *g_dst;
static int g_p, g_is, g_il;
static volatile int *volatile g_bad = (volatile int *)(ULONG_PTR)8;     /* an address that is never there */
static Regs g_in, g_out;
static ULONG_PTR g_base[3];
static const char *const g_bn[3] = { "flat", "teb64", "teb32" };
static struct { volatile int n; DWORD code, np, fl; ULONG_PTR p[3]; LONG_PTR addr, ip; ULONG_PTR r[17]; WORD fs, gs, live; } g_x;
#define S0 (*(ULONG_PTR *)(g_code + 0x800))
#define S1 (*(ULONG_PTR *)(g_code + 0x808))

static void b_(int n, ...) { va_list ap; va_start(ap, n); while (n--) g_code[g_p++] = (BYTE)va_arg(ap, int); va_end(ap); }
static void d_(DWORD v) { memcpy(g_code + g_p, &v, 4); g_p += 4; }
static WORD live(void) { return ((WORD (*)(void))(void *)(g_code + 0x900))(); }

/* the frame around one instruction */
static void build(const BYTE *ins, int n)
{
    int i;
    g_p = 0;
#ifdef _WIN64
#define SP_MOVE(op, slot) do { b_(3, 0x48, op, 0x25); d_((DWORD)((slot) - (g_p + 4))); } while (0)
    b_(13, 0x53, 0x55, 0x56, 0x57, 0x41, 0x54, 0x41, 0x55, 0x41, 0x56, 0x41, 0x57, 0x52);
    b_(1, 0x68); d_(0x5A5A5A5A);
    b_(3, 0x0F, 0x10, 0x81); d_(136); b_(2, 0xFF, 0xB1); d_(128); b_(1, 0x9D);
    for (i = 0; i < 16; i++) if (i != 1 && i != 4) { b_(3, i < 8 ? 0x48 : 0x4C, 0x8B, 0x81 | (i & 7) << 3); d_((DWORD)i * 8); }
    b_(3, 0x48, 0x8B, 0x89); d_(8);
#else
#define SP_MOVE(op, slot) do { b_(2, op, 0x25); d_((DWORD)(ULONG_PTR)(g_code + (slot))); } while (0)
    b_(13, 0x53, 0x55, 0x56, 0x57, 0x8B, 0x4C, 0x24, 0x14, 0x8B, 0x54, 0x24, 0x18, 0x52);
    b_(1, 0x68); d_(0x5A5A5A5A);
    b_(3, 0x0F, 0x10, 0x81); d_(68); b_(2, 0xFF, 0xB1); d_(64); b_(1, 0x9D);
    for (i = 0; i < 8; i++) if (i != 1 && i != 4) { b_(2, 0x8B, 0x81 | i << 3); d_((DWORD)i * 4); }
    b_(2, 0x8B, 0x89); d_(4);
#endif
    SP_MOVE(0x89, 0x800);
    g_is = g_p; g_il = n; memcpy(g_code + g_p, ins, (size_t)n); g_p += n;
    SP_MOVE(0x89, 0x808); SP_MOVE(0x8B, 0x800);
#ifdef _WIN64
    b_(5, 0x48, 0x8D, 0x64, 0x24, 8); b_(7, 0x9C, 0x50, 0x48, 0x8B, 0x44, 0x24, 0x10);
    for (i = 1; i < 16; i++) if (i != 4) { b_(3, i < 8 ? 0x48 : 0x4C, 0x89, 0x80 | (i & 7) << 3); d_((DWORD)i * 8); }
    b_(3, 0x0F, 0x11, 0x80); d_(136); b_(4, 0x8F, 0x00, 0x8F, 0x80); d_(128);
    b_(15, 0xFC, 0x5A, 0x41, 0x5F, 0x41, 0x5E, 0x41, 0x5D, 0x41, 0x5C, 0x5F, 0x5E, 0x5D, 0x5B, 0xC3);
#else
    b_(4, 0x8D, 0x64, 0x24, 4); b_(6, 0x9C, 0x50, 0x8B, 0x44, 0x24, 8);
    for (i = 1; i < 8; i++) if (i != 4) { b_(2, 0x89, 0x80 | i << 3); d_((DWORD)i * 4); }
    b_(3, 0x0F, 0x11, 0x80); d_(68); b_(4, 0x8F, 0x00, 0x8F, 0x80); d_(64);
    b_(7, 0xFC, 0x5A, 0x5F, 0x5E, 0x5D, 0x5B, 0xC3);
#endif
    FlushInstructionCache(GetCurrentProcess(), g_code, 4096);
}

static LONG CALLBACK veh(EXCEPTION_POINTERS *e)
{
    CONTEXT *c = e->ContextRecord; EXCEPTION_RECORD *r = e->ExceptionRecord; int i;
    ULONG_PTR ip = c->PCREG, at = (ULONG_PTR)(g_code + g_is);
    if (ip < (ULONG_PTR)g_code || ip >= (ULONG_PTR)g_code + 0x800 || g_x.n > 3) return EXCEPTION_CONTINUE_SEARCH;
    if (!g_x.n++) {
        g_x.live = live(); g_x.code = r->ExceptionCode; g_x.np = r->NumberParameters; g_x.fl = r->ExceptionFlags;
        for (i = 0; i < 3; i++) g_x.p[i] = (DWORD)i < r->NumberParameters ? r->ExceptionInformation[i] : 0;
        g_x.addr = (LONG_PTR)((ULONG_PTR)r->ExceptionAddress - at); g_x.ip = (LONG_PTR)(ip - at); g_x.fs = (WORD)c->SegFs; g_x.gs = (WORD)c->SegGs;
#ifdef _WIN64
        for (i = 0; i < 16; i++) g_x.r[i] = (&c->Rax)[i];
#else
        g_x.r[0] = c->Eax; g_x.r[1] = c->Ecx; g_x.r[2] = c->Edx; g_x.r[3] = c->Ebx; g_x.r[4] = c->Esp; g_x.r[5] = c->Ebp; g_x.r[6] = c->Esi; g_x.r[7] = c->Edi;
#endif
        g_x.r[16] = c->EFlags;
    }
    c->PCREG = at + (ULONG_PTR)g_il;
    return EXCEPTION_CONTINUE_EXECUTION;
}

static int readable(ULONG_PTR a, int *rw)
{
    MEMORY_BASIC_INFORMATION m;
    if (!VirtualQuery((void *)a, &m, sizeof m) || m.State != MEM_COMMIT || (m.Protect & (PAGE_NOACCESS | PAGE_GUARD))) return 0;
    *rw = (m.Protect & (PAGE_READWRITE | PAGE_EXECUTE_READWRITE)) != 0;
    return (ULONG_PTR)m.BaseAddress + m.RegionSize - a >= 32;
}
static void mem_init(void)
{
    static const BYTE rdseg[] = { 0x31, 0xC0, 0x8C, SEG == 0x64 ? 0xE0 : 0xE8, 0xC3 };
    ULONG_PTR teb = (ULONG_PTR)NtCurrentTeb(); DWORD old; int i;
    g_code = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE);
    memcpy(g_code + 0x900, rdseg, sizeof rdseg);
    g_dst = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
#ifdef _WIN64
    g_base[1] = teb; g_base[2] = 0;
    g_buf = guarded(4096, 4096, &g_na);
#else
    /* the buffer lies so that its address plus the TEB is ours too */
    g_base[1] = teb - 0x2000; g_base[2] = teb;
    g_buf = VirtualAlloc((void *)0x20000000, 0x20000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    g_na = g_buf + 0x10000; VirtualProtect(g_na, 0x10000, PAGE_NOACCESS, &old);
    VirtualAlloc((void *)((0x20000000 + g_base[1]) & ~(ULONG_PTR)0xFFFF), 0x20000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    VirtualAlloc((void *)((0x20000000 + g_base[2]) & ~(ULONG_PTR)0xFFFF), 0x20000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
#endif
    g_ro = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE); for (i = 0; i < 64; i++) g_ro[i] = (BYTE)(0xA0 + i);
    VirtualProtect(g_ro, 4096, PAGE_READONLY, &old);
    AddVectoredExceptionHandler(1, veh);
}
static int goes_on(void)
{
    HANDLE h = CreateEventW(NULL, TRUE, FALSE, NULL); int ok; DWORD x = g_exc; void *p = malloc(100);
    SetEvent(h); ok = h && WaitForSingleObject(h, 100) == 0 && CloseHandle(h) && p; free(p); Sleep(0);
    g_exc = 0; TRY *g_bad = 1; CATCH ok = ok && g_exc == 0xC0000005; g_exc = x;
    return ok;
}
static const char *val(ULONG_PTR v, ULONG_PTR ea, char *t)
{
    if (ea >= 0x10000 && v == ea) return "the_address";
    if (ea >= 0x10000 && v - ea < 0x1000) { sprintf(t, "the_address+%X", (unsigned)(v - ea)); return t; }
    if (v == (ULONG_PTR)-1) return "-1";
    if (g_base[1] && v - g_base[1] - ea < 0x20) { sprintf(t, "teb64+%s+%X", ea >= 0x10000 ? "the_address" : "the_offset", (unsigned)(v - g_base[1] - ea)); return t; }
    sprintf(t, "%llX", (unsigned long long)v); return t;
}

/* runs the instruction and writes the row; ea: the offset it uses, own: memory of this program, sz: bytes it touches */
static void go(const BYTE *ins, int n, ULONG_PTR ea, int own, int sz)
{
    static BYTE snap[3][32]; int k, i, have[3], rw[3], len = 0; static char d[1500]; char t[40]; WORD l0, l1; Regs in = g_in;
#define P_(...) len += snprintf(d + len, sizeof d - (size_t)len, __VA_ARGS__)
    build(ins, n);
    for (k = 0; k < 3; k++) { rw[k] = 0; have[k] = (k == 0 || g_base[k]) && readable(g_base[k] + ea, &rw[k]); if (have[k]) memcpy(snap[k], (void *)(g_base[k] + ea), 32); }
    memset(&g_x, 0, sizeof g_x); memset(&g_out, 0, sizeof g_out); l0 = live();
    ((void (*)(const Regs *, Regs *))(void *)g_code)(&g_in, &g_out);
    l1 = live();
    d[0] = 0;
    if (g_x.n) {
        P_("parameters=%lu(", (unsigned long)g_x.np); for (i = 0; i < 3 && i < (int)g_x.np; i++) P_("%s%s", i ? "," : "", i ? val(g_x.p[i], ea, t) : g_x.p[0] == 1 ? "1" : g_x.p[0] ? "8" : "0");
        P_(") address=+%d ip=+%d flags=%lX; in the handler:", (int)g_x.addr, (int)g_x.ip, (unsigned long)g_x.fl);
        for (i = k = 0; i < NREG; i++) if (g_x.r[i] != (i == 4 ? S0 : in.r[i])) { k++; if (i == 4) P_(" %s=%+d", rn[i], (int)(g_x.r[i] - S0)); else P_(" %s=%+lld", rn[i], (long long)(LONG_PTR)(g_x.r[i] - in.r[i])); }
        P_("%s eflags=%lX selector=%X; after the skip:", k ? "" : " registers unchanged", (unsigned long)g_x.r[16], g_x.live);
    } else P_("no exception:");
    for (i = k = 0; i < NREG; i++) {
        ULONG_PTR v = i == 4 ? S1 : g_out.r[i]; if (v == (i == 4 ? S0 : in.r[i])) continue; k++;
        if (i == 4) P_(" %s=%+d", rn[i], (int)(S1 - S0));
        else if (i) P_(" %s=%+lld", rn[i], (long long)(LONG_PTR)(v - in.r[i]));
        else if (own) P_(" %s=%llX", rn[i], (unsigned long long)v);
        else { P_(" %s=other", rn[i]); for (n = 0; n < 3; n++) if (have[n] && !memcmp(&v, snap[n], (size_t)(sz > (int)sizeof v ? (int)sizeof v : sz))) P_("(=%s)", g_bn[n]); }
    }
    if (memcmp(g_out.x, in.x, 16)) { k++; P_(" xmm0="); if (own) for (i = 0; i < 16; i++) P_("%02X", g_out.x[i]); else { P_("other"); for (n = 0; n < 3; n++) if (have[n] && !memcmp(g_out.x, snap[n], (size_t)(sz > 16 ? 16 : sz))) P_("(=%s)", g_bn[n]); } }
    P_("%s eflags=%lX;", k ? "" : " registers unchanged", (unsigned long)g_out.r[16]);
    for (i = k = 0; i < 3; i++) if (have[i] && memcmp(snap[i], (void *)(g_base[i] + ea), 32)) {
        const BYTE *m = (const BYTE *)(g_base[i] + ea); int a, z; k++;
        for (a = 0; m[a] == snap[i][a]; a++) {}
        for (z = 31; m[z] == snap[i][z]; z--) {}
        P_(" wrote %s+%d..%d", g_bn[i], a, z); if (own) { P_("="); for (n = 0; n <= z; n++) P_("%02X", m[n]); }
        if (rw[i]) memcpy((void *)(g_base[i] + ea), snap[i], 32);
    }
    if (!k) P_(" memory unchanged");
    for (i = 0; i < 32 && !g_dst[i]; i++) {}
    if (i < 32) { P_("; destination="); for (i = 0; i < (sz < 16 ? 16 : 32); i++) P_("%02X", g_dst[i]); }
    P_("; readable:"); for (i = k = 0; i < 3; i++) if (have[i]) { k++; P_(" %s", g_bn[i]); }
    i = goes_on(); P_("%s; selector=%X/%X goes_on=%d", k ? "" : " none", l0, l1, i);
    g_ret = 0; g_exc = g_x.n ? g_x.code : 0; g_err = SEED; ROWST("%s", d); g_exc = 0;
}
static void defaults(ULONG_PTR bx)
{
    int i, k, rw;
    for (i = 0; i < 16; i++) g_in.r[i] = (ULONG_PTR)0x01010101 * (ULONG_PTR)(i + 1);
    g_in.r[0] = PAT; g_in.r[3] = bx; g_in.r[16] = FLAGS;
    for (i = 0; i < 16; i++) g_in.x[i] = (BYTE)(0xE0 + i);
    memset(g_dst, 0, 64);
    for (k = 0; k < (sizeof(void *) == 4 ? 3 : 1); k++) {
        BYTE *p = (BYTE *)(g_base[k] + (ULONG_PTR)g_buf); rw = 0;
        if (readable((ULONG_PTR)p, &rw) && rw) for (i = 0; i < 32; i++) p[i] = (BYTE)((k ? 0x40 * k : 0xA0) + i);
    }
}

typedef struct { const char *name; BYTE sz, lead, w, nop, op[3], reg, nimm; DWORD imm; BYTE zero, more; } Op;  /* w: REX.W, x64 only (2: a VEX form); zero: rax = 0; more: 1 also at the special addresses, 2 not at a valid one */
static const Op ops[] = {
    { "load_1", 1, 0, 0, 1, { 0x8A }, 0, 0, 0, 0, 0 }, { "load_2", 2, 0x66, 0, 1, { 0x8B }, 0, 0, 0, 0, 0 }, { "load_4", 4, 0, 0, 1, { 0x8B }, 0, 0, 0, 0, 1 }, { "load_8", 8, 0, 1, 1, { 0x8B }, 0, 0, 0, 0, 1 },
    { "store_1", 1, 0, 0, 1, { 0x88 }, 0, 0, 0, 0, 0 }, { "store_2", 2, 0x66, 0, 1, { 0x89 }, 0, 0, 0, 0, 0 }, { "store_4", 4, 0, 0, 1, { 0x89 }, 0, 0, 0, 0, 1 }, { "store_8", 8, 0, 1, 1, { 0x89 }, 0, 0, 0, 0, 1 },
    { "store_zero_1", 1, 0, 0, 1, { 0x88 }, 0, 0, 0, 1, 0 }, { "store_zero_2", 2, 0x66, 0, 1, { 0x89 }, 0, 0, 0, 1, 0 }, { "store_zero_4", 4, 0, 0, 1, { 0x89 }, 0, 0, 0, 1, 0 }, { "store_zero_8", 8, 0, 1, 1, { 0x89 }, 0, 0, 0, 1, 0 },
    { "store_imm_1", 1, 0, 0, 1, { 0xC6 }, 0, 1, 7, 0, 0 }, { "store_imm_2", 2, 0x66, 0, 1, { 0xC7 }, 0, 2, 7, 0, 0 }, { "store_imm_4", 4, 0, 0, 1, { 0xC7 }, 0, 4, 7, 0, 1 }, { "store_imm_8", 8, 0, 1, 1, { 0xC7 }, 0, 4, 7, 0, 1 },
    { "store_imm_zero_4", 4, 0, 0, 1, { 0xC7 }, 0, 4, 0, 0, 0 }, { "store_imm_zero_8", 8, 0, 1, 1, { 0xC7 }, 0, 4, 0, 0, 0 },
    { "xchg_1", 1, 0, 0, 1, { 0x86 }, 0, 0, 0, 0, 0 }, { "xchg_2", 2, 0x66, 0, 1, { 0x87 }, 0, 0, 0, 0, 0 }, { "xchg_4", 4, 0, 0, 1, { 0x87 }, 0, 0, 0, 0, 1 }, { "xchg_8", 8, 0, 1, 1, { 0x87 }, 0, 0, 0, 0, 1 },
    { "lock_xchg_4", 4, 0xF0, 0, 1, { 0x87 }, 0, 0, 0, 0, 0 }, { "lock_xchg_8", 8, 0xF0, 1, 1, { 0x87 }, 0, 0, 0, 0, 0 },
    { "lock_cmpxchg_1", 1, 0xF0, 0, 2, { 0x0F, 0xB0 }, 1, 0, 0, 0, 0 }, { "lock_cmpxchg_4", 4, 0xF0, 0, 2, { 0x0F, 0xB1 }, 1, 0, 0, 0, 1 }, { "lock_cmpxchg_8", 8, 0xF0, 1, 2, { 0x0F, 0xB1 }, 1, 0, 0, 0, 1 }, { "lock_cmpxchg_zero_4", 4, 0xF0, 0, 2, { 0x0F, 0xB1 }, 1, 0, 0, 1, 0 },
    { "lock_xadd_4", 4, 0xF0, 0, 2, { 0x0F, 0xC1 }, 0, 0, 0, 0, 0 }, { "lock_xadd_8", 8, 0xF0, 1, 2, { 0x0F, 0xC1 }, 0, 0, 0, 0, 0 },
    { "lock_add_1", 1, 0xF0, 0, 1, { 0x00 }, 0, 0, 0, 0, 0 }, { "lock_add_4", 4, 0xF0, 0, 1, { 0x01 }, 0, 0, 0, 0, 1 }, { "lock_add_8", 8, 0xF0, 1, 1, { 0x01 }, 0, 0, 0, 0, 1 }, { "lock_add_imm_4", 4, 0xF0, 0, 1, { 0x83 }, 0, 1, 1, 0, 0 },
    { "lock_inc_4", 4, 0xF0, 0, 1, { 0xFF }, 0, 0, 0, 0, 0 }, { "lock_inc_8", 8, 0xF0, 1, 1, { 0xFF }, 0, 0, 0, 0, 0 }, { "lock_or_4", 4, 0xF0, 0, 1, { 0x09 }, 0, 0, 0, 0, 0 }, { "lock_bts_4", 4, 0xF0, 0, 2, { 0x0F, 0xBA }, 5, 1, 1, 0, 0 },
    { "lock_cmpxchg8b", 8, 0xF0, 0, 2, { 0x0F, 0xC7 }, 1, 0, 0, 0, 0 }, { "lock_cmpxchg16b", 16, 0xF0, 1, 2, { 0x0F, 0xC7 }, 1, 0, 0, 0, 0 },
    { "add_4", 4, 0, 0, 1, { 0x01 }, 0, 0, 0, 0, 0 }, { "inc_4", 4, 0, 0, 1, { 0xFF }, 0, 0, 0, 0, 0 }, { "cmp_4", 4, 0, 0, 1, { 0x39 }, 0, 0, 0, 0, 0 }, { "cmp_imm_4", 4, 0, 0, 1, { 0x83 }, 7, 1, 0, 0, 0 }, { "test_4", 4, 0, 0, 1, { 0x85 }, 0, 0, 0, 0, 0 },
    { "movzx_1", 1, 0, 0, 2, { 0x0F, 0xB6 }, 0, 0, 0, 0, 0 }, { "movzx_2", 2, 0, 0, 2, { 0x0F, 0xB7 }, 0, 0, 0, 0, 0 }, { "movsxd", 4, 0, 1, 1, { 0x63 }, 0, 0, 0, 0, 0 },
    { "push", sizeof(void *), 0, 0, 1, { 0xFF }, 6, 0, 0, 0, 1 }, { "pop", sizeof(void *), 0, 0, 1, { 0x8F }, 0, 0, 0, 0, 1 }, { "call", sizeof(void *), 0, 0, 1, { 0xFF }, 2, 0, 0, 0, 2 }, { "jmp", sizeof(void *), 0, 0, 1, { 0xFF }, 4, 0, 0, 0, 2 },
    { "movups_load", 16, 0, 0, 2, { 0x0F, 0x10 }, 0, 0, 0, 0, 1 }, { "movups_store", 16, 0, 0, 2, { 0x0F, 0x11 }, 0, 0, 0, 0, 1 }, { "movaps_load", 16, 0, 0, 2, { 0x0F, 0x28 }, 0, 0, 0, 0, 0 }, { "movaps_store", 16, 0, 0, 2, { 0x0F, 0x29 }, 0, 0, 0, 0, 0 },
    { "movdqa_load", 16, 0x66, 0, 2, { 0x0F, 0x6F }, 0, 0, 0, 0, 0 }, { "movq_store", 8, 0x66, 0, 2, { 0x0F, 0xD6 }, 0, 0, 0, 0, 0 }, { "movss_load", 4, 0xF3, 0, 2, { 0x0F, 0x10 }, 0, 0, 0, 0, 0 }, { "movsd_store", 8, 0xF2, 0, 2, { 0x0F, 0x11 }, 0, 0, 0, 0, 0 },
    { "movnti_4", 4, 0, 0, 2, { 0x0F, 0xC3 }, 0, 0, 0, 0, 0 }, { "stmxcsr", 4, 0, 0, 2, { 0x0F, 0xAE }, 3, 0, 0, 0, 0 }, { "vmovups_load_32", 32, 0, 2, 3, { 0xC5, 0xFC, 0x10 }, 0, 0, 0, 0, 0 }, { "vmovups_store_32", 32, 0, 2, 3, { 0xC5, 0xFC, 0x11 }, 0, 0, 0, 0, 0 },
    { "prefetcht0", 1, 0, 0, 2, { 0x0F, 0x18 }, 1, 0, 0, 0, 0 }, { "clflush", 1, 0, 0, 2, { 0x0F, 0xAE }, 7, 0, 0, 0, 0 }, { "lea", 4, 0, 0, 1, { 0x8D }, 0, 0, 0, 0, 0 },
};
static int enc(const Op *o, BYTE *b, int absolute, DWORD disp)
{
    int n = 0;
    b[n++] = SEG; if (o->lead) b[n++] = o->lead; if (o->w == 1) b[n++] = 0x48;
    memcpy(b + n, o->op, o->nop); n += o->nop;
    if (!absolute) b[n++] = (BYTE)(o->reg << 3 | 3);
    else {
        b[n++] = (BYTE)(o->reg << 3 | (sizeof(void *) == 8 ? 4 : 5)); if (sizeof(void *) == 8) b[n++] = 0x25;
        memcpy(b + n, &disp, 4); n += 4;
    }
    memcpy(b + n, &o->imm, o->nimm);
    return n + o->nimm;
}

typedef struct { const char *name; int kind; ULONG_PTR ea; } Where;     /* kind: 0 absolute, 1 through the base register, 2 like 1 and only for ops with more == 1 */
static int wheres(Where *w)
{
    int n = 0;
#define W_(a, b, c) do { w[n].name = a; w[n].kind = b; w[n++].ea = c; } while (0)
    W_("0", 0, 0); W_("10h", 0, 0x10); W_(sizeof(void *) == 8 ? "28h" : "14h", 0, sizeof(void *) == 8 ? 0x28 : 0x14); W_("1000h", 0, 0x1000);
    W_("valid", 1, (ULONG_PTR)g_buf); W_("0_in_a_register", 2, 0);
#ifdef _WIN64
    W_("read_only_page", 2, (ULONG_PTR)g_ro); W_("page_end_minus_2", 2, (ULONG_PTR)g_na - 2); W_("minus_8", 2, (ULONG_PTR)-8);
    W_("not_canonical", 2, (ULONG_PTR)1 << 48); W_("system_half", 2, (ULONG_PTR)0xFFFFF80000000000);
#else
    W_("valid_minus_teb64", 2, (ULONG_PTR)g_buf - g_base[1]);
#endif
    return n;
}
static void grp_mem(int arg)
{
    Where w[12]; int nw, i, k; (void)arg; mem_init(); nw = wheres(w);
    INFO("selector", "%s=%X; avx=%d", SEG == 0x64 ? "fs" : "gs", live(), IsProcessorFeaturePresent(39));
    for (i = 0; i < (int)(sizeof ops / sizeof *ops); i++) for (k = 0; k < nw; k++) {
        const Op *o = &ops[i]; BYTE b[24]; int n;
        if (sizeof(void *) == 4 && o->w == 1) continue;
        if ((w[k].kind == 2 && o->more != 1) || (w[k].kind == 1 && o->more == 2)) continue;
        if (!CASE("%s.at_%s", o->name, w[k].name)) continue;
        if (o->w == 2 && !IsProcessorFeaturePresent(39)) { SKIPROW("no_avx"); continue; }
        if (o->more == 2 && sizeof(void *) == 4) { SKIPROW("gs_0_is_readable"); continue; }
        defaults(w[k].kind ? w[k].ea : 0x04040404); if (o->zero) g_in.r[0] = 0;
        n = enc(o, b, w[k].kind == 0, (DWORD)w[k].ea); go(b, n, w[k].ea, w[k].kind == 1, o->sz);
    }
}
/* the short forms with rax/eax, and string instructions: the prefix counts for the source only */
static void grp_str(int arg)
{
    static const struct { const char *name; BYTE n, b[4], sz; } s[] = {
        { "lodsb", 2, { SEG, 0xAC }, 1 }, { "lodsd", 2, { SEG, 0xAD }, 4 }, { "movsb", 2, { SEG, 0xA4 }, 1 }, { "movsd", 2, { SEG, 0xA5 }, 4 },
#ifdef _WIN64
        { "movsq", 3, { SEG, 0x48, 0xA5 }, 8 }, { "rep_movsq", 4, { 0xF3, SEG, 0x48, 0xA5 }, 32 },
#endif
        { "rep_movsb", 3, { 0xF3, SEG, 0xA4 }, 4 }, { "rep_movsb.prefixes_swapped", 3, { SEG, 0xF3, 0xA4 }, 4 }, { "rep_movsd", 3, { 0xF3, SEG, 0xA5 }, 16 }, { "cmpsb", 2, { SEG, 0xA6 }, 1 }, { "repe_cmpsb", 3, { 0xF3, SEG, 0xA6 }, 4 },
        { "stosb", 2, { SEG, 0xAA }, 1 }, { "rep_stosb", 3, { 0xF3, SEG, 0xAA }, 4 }, { "scasb", 2, { SEG, 0xAE }, 1 },
    };
    static const char *const dn[] = { "", ".destination_0", ".count_0" }, *const mn[] = { "load_moffs_1", "load_moffs", "store_moffs_1", "store_moffs" };
    Where w[12]; int nw, i, k, j; (void)arg; mem_init(); nw = wheres(w);
    for (i = 0; i < 4; i++) for (k = 0; k < 5; k++) {       /* A0 to A3: the address is in the instruction */
        BYTE b[16]; int n = 0; ULONG_PTR ea = w[k].ea; if (!CASE("%s.at_%s", mn[i], w[k].name)) continue;
        defaults(0x04040404); b[n++] = SEG; if ((i & 1) && sizeof(void *) == 8) b[n++] = 0x48; b[n++] = (BYTE)(0xA0 + i); memcpy(b + n, &ea, sizeof ea); n += (int)sizeof ea; go(b, n, ea, w[k].kind == 1, i & 1 ? (int)sizeof ea : 1);
    }
    for (i = 0; i < (int)(sizeof s / sizeof *s); i++) for (j = 0; j < 3; j++) for (k = 0; k < nw; k++) {
        if (j && w[k].kind == 0 && w[k].ea) continue;
        if (!CASE("%s%s.source_%s", s[i].name, dn[j], w[k].name)) continue;
        defaults(0x04040404); g_in.r[1] = j == 2 ? 0 : 4; g_in.r[6] = w[k].ea; g_in.r[7] = j == 1 ? 0 : (ULONG_PTR)g_dst; go(s[i].b, s[i].n, w[k].ea, w[k].kind == 1, s[i].sz);
    }
}
static DWORD WINAPI nothing(void *p) { return (DWORD)(ULONG_PTR)p; }
static DWORD WINAPI waits(void *p) { (void)p; Sleep(300); return 0; }
#ifndef _WIN64
static DWORD WINAPI writes_and_exits(void *p) { ((void (*)(const Regs *, Regs *))(void *)g_code)(&g_in, &g_out); return (DWORD)(ULONG_PTR)p; }
static void grp_stay(int arg)       /* x86: what a write that stays does to the thread */
{
    static const DWORD off[] = { 0, 0x10, 0x14, 0x1000 }; static const char *const st[] = { "nothing", "Sleep", "exception", "CreateFileW", "CreateThread", "a_thread_that_ends" }; int i, v, k; (void)arg; mem_init();
    for (i = 0; i < 4; i++) for (v = 0; v < 2; v++) for (k = 0; k < 6; k++) {
        BYTE b[8] = { SEG, 0x89, 5 }; LONGLONG r = 0; WCHAR p[MAX_PATH]; if (!CASE("%lXh.%s.%s", (unsigned long)off[i], v ? "value" : "zero", st[k])) continue;
        defaults(0x04040404); if (!v) g_in.r[0] = 0; memcpy(b + 3, &off[i], 4); build(b, 7); memset(&g_x, 0, sizeof g_x);
        if (k == 5) { HANDLE h = CreateThread(NULL, 0, writes_and_exits, (void *)5, 0, NULL); DWORD c = 0; WaitForSingleObject(h, 3000); GetExitCodeThread(h, &c); r = c; }
        else ((void (*)(const Regs *, Regs *))(void *)g_code)(&g_in, &g_out);
        if (k == 1) { Sleep(30); r = 1; } else if (k == 2) { g_exc = 0; TRY *g_bad = 1; CATCH r = g_exc == 0xC0000005; g_exc = 0; }
        else if (k == 3) { HANDLE h = CreateFileW(path_in(p, L"stay"), GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); r = h != INVALID_HANDLE_VALUE; CloseHandle(h); }
        else if (k == 4) { HANDLE h = CreateThread(NULL, 0, nothing, (void *)5, 0, NULL); DWORD c = 0; WaitForSingleObject(h, 3000); GetExitCodeThread(h, &c); r = c; }
        g_ret = r; g_err = SEED; g_exc = 0; ROW("exceptions of the write=%d", g_x.n); NEXT_PROCESS();
    }
}
#endif

/* ---- question 203 ---- */
typedef struct { WORD Size; BYTE Version, HwCountersCount; DWORD ContextSwitchCount; DWORD64 WaitReasonBitMap, CycleTime; DWORD RetryCount, Reserved; struct { DWORD Type, Reserved; DWORD64 Value; } Hw[16]; } Perf;
static DWORD (WINAPI *p_enable)(HANDLE, DWORD, DWORD64, HANDLE *), (WINAPI *p_disable)(HANDLE), (WINAPI *p_query)(HANDLE, BOOLEAN *), (WINAPI *p_read)(HANDLE, DWORD, Perf *);
static char g_t[3000]; static int g_tl;
#define T_(...) g_tl += snprintf(g_t + g_tl, sizeof g_t - (size_t)g_tl, __VA_ARGS__)
static int g_rtl;      /* 1: the functions of ntdll, which give a status */
static void call_(const char *w) { if (g_exc) T_(" %s=EXC:%08lX", w, (unsigned long)g_exc); else if (g_rtl) T_(" %s=%08lX", w, (unsigned long)g_ret); else T_(" %s=%lld", w, (long long)g_ret); }
static void pq(HANDLE t, const char *when) { BOOLEAN b = 0xCC; CALL(p_query(t, &b)); T_(" [%s:", when); call_("query"); T_(",%X]", b); }
static void pread(HANDLE h, DWORD fl, int set)
{
    static Perf p; const BYTE *b = (const BYTE *)&p; int i, last = -1; memset(&p, 0xCC, sizeof p); if (set) { p.Size = sizeof p; p.Version = 1; } CALL(p_read(h, fl, &p));
    T_(" {flags_%lu%s:", (unsigned long)fl, set ? "" : ",Size_and_Version_not_set"); call_("read"); for (i = 0; i < (int)sizeof p; i++) if (b[i] != 0xCC && !(set && i < 3)) last = i;
    if (last < 0) { T_(" untouched}"); return; }
#define F_(n, m, f) if (p.m == (f)) T_(" " n "=untouched"); else T_(" " n "=%llX", (unsigned long long)p.m)
    F_("Size", Size, 0xCCCC); F_("Version", Version, 0xCC); F_("HwCountersCount", HwCountersCount, 0xCC); if (p.ContextSwitchCount != 0xCCCCCCCC && p.ContextSwitchCount > 1) T_(" ContextSwitchCount=more"); else F_("ContextSwitchCount", ContextSwitchCount, 0xCCCCCCCC);
    F_("WaitReasonBitMap", WaitReasonBitMap, 0xCCCCCCCCCCCCCCCC); if (p.CycleTime == 0xCCCCCCCCCCCCCCCC || !p.CycleTime) F_("CycleTime", CycleTime, 0xCCCCCCCCCCCCCCCC); else T_(" CycleTime=more"); F_("RetryCount", RetryCount, 0xCCCCCCCC); F_("Reserved", Reserved, 0xCCCCCCCC);
    F_("Hw0.Type", Hw[0].Type, 0xCCCCCCCC); if (p.Hw[0].Value == 0xCCCCCCCCCCCCCCCC || !p.Hw[0].Value) F_("Hw0.Value", Hw[0].Value, 0xCCCCCCCCCCCCCCCC); else T_(" Hw0.Value=more"); T_(" last_byte_written=%d}", last);
}
static void grp_profile(int arg)
{
    static const DWORD fl[] = { 0, 1, 2, 0xFFFFFFFF }; static const DWORD64 hc[] = { 0, 1, 0xF, 0xFFFF, 0x10000, 0x8000000000000000 };
    static const char *const tn[] = { "own_thread", "own_thread.real_handle", "another_thread", "another_thread.suspended", "another_thread.QUERY_LIMITED_handle", "thread_of_another_process", "NULL_thread", "event_as_thread" }; int t, f, c, twice; HMODULE k = GetModuleHandleW(arg ? L"ntdll.dll" : L"kernel32.dll"); g_rtl = arg;
    *(void **)&p_enable = GET(k, arg ? "RtlEnableThreadProfiling" : "EnableThreadProfiling"); *(void **)&p_disable = GET(k, arg ? "RtlDisableThreadProfiling" : "DisableThreadProfiling"); *(void **)&p_query = GET(k, arg ? "RtlQueryThreadProfiling" : "QueryThreadProfiling"); *(void **)&p_read = GET(k, arg ? "RtlReadThreadProfilingData" : "ReadThreadProfilingData");
    INFO("exports", "%d%d%d%d sizeof=%d", !!p_enable, !!p_disable, !!p_query, !!p_read, (int)sizeof(Perf));
    if (!p_enable || !p_disable || !p_query || !p_read) return;
    for (t = 0; t < 8; t++) for (f = 0; f < 4; f++) for (c = 0; c < 6; c++) for (twice = 0; twice < 2; twice++) {
        HANDLE th = NULL, own = NULL, ev = CreateEventW(NULL, TRUE, FALSE, NULL), h = SENT; PROCESS_INFORMATION pi; STARTUPINFOW si; int i;
        if (t && (f > 1 || c == 3 || c == 5)) continue;
        if (twice && c > 1) continue;
        if (!CASE("%s.flags_%lX.counters_%llX%s", tn[t], (unsigned long)fl[f], (unsigned long long)hc[c], twice ? ".disabled_twice" : "")) { CloseHandle(ev); continue; }
        memset(&pi, 0, sizeof pi); g_tl = 0; g_t[0] = 0;
        if (t == 0) th = GetCurrentThread(); else if (t == 1) { DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), &own, 0, FALSE, DUPLICATE_SAME_ACCESS); th = own; }
        else if (t >= 2 && t <= 4) { DWORD id; own = CreateThread(NULL, 0, t == 2 ? waits : nothing, NULL, CREATE_SUSPENDED, &id); th = own; if (t == 2) ResumeThread(own); if (t == 4) th = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, FALSE, id); }
        else if (t == 5) { WCHAR cmd[64]; wcscpy(cmd, L"cmd.exe /c exit"); memset(&si, 0, sizeof si); si.cb = sizeof si; CreateProcessW(NULL, cmd, NULL, NULL, FALSE, CREATE_SUSPENDED | CREATE_NO_WINDOW, NULL, NULL, &si, &pi); th = pi.hThread; }
        else if (t == 7) th = ev;
        pq(th, "before"); CALL(p_enable(th, fl[f], hc[c], &h)); { LONGLONG r = g_ret; DWORD x = g_exc;
        T_(" handle=%s;", h == SENT ? "untouched" : !h ? "NULL" : "written"); pq(th, "enabled");
        if (h != SENT && h) {
            HANDLE h2 = SENT; if (t < 2) Sleep(1); for (i = 0; i < 4; i++) pread(h, (DWORD)i, 1); pread(h, 3, 0); CALL(p_enable(th, fl[f], hc[c], &h2)); call_("enable_again"); T_(",handle=%s", h2 == SENT ? "untouched" : !h2 ? "NULL" : h2 == h ? "the_same" : "written");
            CALL(p_disable(h)); call_("disable"); pq(th, "disabled"); if (twice) { CALL(p_disable(h)); call_("disable_again"); pq(th, "disabled again"); }
        } else if (twice) { CALL(p_disable(NULL)); call_("disable_NULL"); pread(NULL, 1, 1); }
        g_ret = r; g_exc = x; } if (arg) ROWST("%s", g_t + 1); else ROW("%s", g_t + 1); g_exc = 0;
        if (own) { ResumeThread(own); WaitForSingleObject(own, 1000); CloseHandle(own); } if (t == 4) CloseHandle(th); if (pi.hProcess) { TerminateProcess(pi.hProcess, 0); CloseHandle(pi.hThread); CloseHandle(pi.hProcess); } CloseHandle(ev);
        if (twice) NEXT_PROCESS();
    }
}

/* ---- question 201 ---- */
typedef struct { LARGE_INTEGER Remaining; BOOLEAN State; } TBasic;
static NTS (WINAPI *t_create)(HANDLE *, ACCESS_MASK, OAttr *, ULONG);
static NTS (WINAPI *t_set)(HANDLE, LARGE_INTEGER *, void *, void *, BOOLEAN, LONG, BOOLEAN *);
static NTS (WINAPI *t_cancel)(HANDLE, BOOLEAN *);
static NTS (WINAPI *t_query)(HANDLE, ULONG, void *, ULONG, ULONG *);
static LONGLONG uptime(void) { LONG hi; DWORD lo; do { hi = *(volatile LONG *)(ULONG_PTR)0x7FFE000C; lo = *(volatile DWORD *)(ULONG_PTR)0x7FFE0008; } while (hi != *(volatile LONG *)(ULONG_PTR)0x7FFE0010); return ((LONGLONG)hi << 32) | lo; }
static void q_(HANDLE h, const char *when)
{
    TBasic b; ULONG got = 99; NTS s; LONGLONG up, v; memset(&b, 0xCC, sizeof b); s = t_query(h, 0, &b, sizeof b, &got); up = uptime(); v = b.Remaining.QuadPart;
    T_(" [%s: ", when); if (s) { T_("%08lX]", (unsigned long)s); return; }
    if (v > -up - 5000000 && v < -up + 5000000) T_("minus_the_uptime"); else if (!v) T_("0"); else if (v > -600000000000 && v < 600000000000) T_("about_%lld_ms", (v + (v < 0 ? -500000 : 500000)) / 1000000 * 100);
    else T_("%s", v < 0 ? "large_negative" : "large");
    T_(" state=%d]", b.State);
}
static void set_(HANDLE h, int absolute, LONGLONG ms, LONG period)
{
    LARGE_INTEGER d; BOOLEAN prev = 0xCC; NTS s; d.QuadPart = -ms * 10000; if (absolute) { FILETIME f; GetSystemTimePreciseAsFileTime(&f); d.QuadPart = (((LONGLONG)f.dwHighDateTime << 32) | f.dwLowDateTime) + ms * 10000; }
    s = t_set(h, &d, NULL, NULL, FALSE, period, &prev); T_(" set_%lld_ms=%lX,before=%X", (long long)ms, (unsigned long)s, prev);
}
static void cancel_(HANDLE h) { BOOLEAN c = 0xCC; NTS s = t_cancel(h, &c); T_(" cancel=%lX,state=%X", (unsigned long)s, c); }
static void grp_timer(int arg)
{
    static const char *const kn[] = { "NtCreateTimer_0", "NtCreateTimer_1", "CreateWaitableTimerExW_manual", "CreateWaitableTimerExW_high_resolution" }, *const fn[] = { "fires", "fires.nobody_waits", "never_fires", "never_set" }, *const vn[] = { "", ".absolute", ".period_100" }; int k, f, x; (void)arg;
    *(void **)&t_create = GET(g_nt, "NtCreateTimer"); *(void **)&t_set = GET(g_nt, "NtSetTimer"); *(void **)&t_cancel = GET(g_nt, "NtCancelTimer"); *(void **)&t_query = GET(g_nt, "NtQueryTimer");
    for (k = 0; k < 4; k++) for (f = 0; f < 4; f++) for (x = 0; x < (k < 2 && f < 3 ? 3 : 1); x++) {
        HANDLE h = NULL; int a = x == 1, p = x == 2; if (!CASE("%s.%s%s", kn[k], fn[f], vn[x])) continue;
        g_tl = 0; g_t[0] = 0;
        if (k < 2) CALL(t_create(&h, TIMER_ALL_ACCESS, NULL, (ULONG)k)); else { h = CreateWaitableTimerExW(NULL, NULL, k == 2 ? CREATE_WAITABLE_TIMER_MANUAL_RESET : 2, TIMER_ALL_ACCESS); CALL(h ? 0 : 1); }
        q_(h, "never set"); if (f == 3) { cancel_(h); q_(h, "cancelled"); ROWST("%s", g_t + 1); CloseHandle(h); continue; }
        if (f < 2) { set_(h, a, 50, p ? 100 : 0); q_(h, "set"); if (f == 0) T_(" wait=%lu", (unsigned long)WaitForSingleObject(h, 3000)); else Sleep(75); q_(h, f ? "75 ms later" : "after the wait"); Sleep(p ? 10 : 200); q_(h, p ? "10 ms later" : "200 ms later"); }
        set_(h, a, 10000, p ? 100 : 0); q_(h, "set again"); Sleep(200); q_(h, "200 ms later"); cancel_(h); q_(h, "cancelled"); Sleep(200); q_(h, "200 ms later"); cancel_(h); q_(h, "cancelled twice");
        set_(h, a, 50, 0); T_(" wait=%lu", (unsigned long)WaitForSingleObject(h, 3000)); q_(h, "fired"); cancel_(h); q_(h, "cancelled"); ROWST("%s", g_t + 1); CloseHandle(h);
    }
}
#ifndef Q_PART
static const Group groups[] = { { "segmem", grp_mem, 0, 0, 30000 }, { "segstr", grp_str, 0, 0, 20000 },
#ifndef _WIN64
    { "segstay", grp_stay, 0, 0, 20000 },
#endif
    { "profile", grp_profile, 0, 0, 20000 }, { "timer", grp_timer, 0, 0, 50000 } };
int main(int argc, char **argv) { return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440seg"); }
#endif
