/*
 * Regression tests for B10B-SEH-AVX512 + UNF-10:
 *   - EXC2-4: AVX-512 XState compacted offsets / RtlLocateExtendedFeature2 / fault preservation
 *   - TH-2:   PAGE_GUARD execute breakpoint on builtin export (i386 & x64)
 *   - W19-147: i386 guest int 80h raises C0000005 {0, 0xFFFFFFFF} (does not reach Linux kernel)
 *   - SE-6b:  x64 tt_seh_guard swallows exceptions across nested APIs (EnumResourceNamesW -> EnumSystemLocalesEx/qsort)
 *   - CRTN-14: PAGE_GUARD touched by CRT export (strlen/wcstod) raises STATUS_GUARD_PAGE_VIOLATION, while probes keep error return
 *   - LEFT-7: >64 nested consolidated-unwind / catch-in-catch exceptions (depth 80) do not terminate
 *   - UNF-10: VEH/VCH ordering, self-remove, ExitThread-in-VEH refcount, and UnhandledExceptionFilter parity
 */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <setjmp.h>
#include <math.h>

static int g_fails;
#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        g_fails++; \
        printf("FAIL line %d: ", __LINE__); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        fflush(stdout); \
    } \
} while (0)

/* ---- Portable SEH wrapper (x64 .seh_proc / i386 fs:[0]) ---- */
DWORD g_seh_code;
static int g_seh_filter_calls, g_seh_finally_calls;

#ifdef __x86_64__
/* Calls fn(arg) under a __C_specific_handler scope. */
extern int seh_call_catch(void (*fn)(void *), void *arg, DWORD *out_code);
extern void seh_call_decline_finally(void (*fn)(void *), void *arg);

int seh_decline_filter(EXCEPTION_POINTERS *ep, void *frame)
{
    (void)ep; (void)frame;
    g_seh_filter_calls++;
    return EXCEPTION_CONTINUE_SEARCH;
}
void seh_decline_fin(unsigned char abnormal, void *frame)
{
    (void)abnormal; (void)frame;
    g_seh_finally_calls++;
}
int seh_catch_filter(EXCEPTION_POINTERS *ep, void *frame)
{
    (void)frame;
    g_seh_code = ep->ExceptionRecord->ExceptionCode;
    return EXCEPTION_EXECUTE_HANDLER;
}

__asm__(
    ".text\n"
    ".globl seh_call_catch\n"
    ".def seh_call_catch; .scl 2; .type 32; .endef\n"
    ".seh_proc seh_call_catch\n"
    "seh_call_catch:\n"
    "  push %rbx\n  .seh_pushreg %rbx\n"
    "  sub $0x30, %rsp\n  .seh_stackalloc 0x30\n"
    "  .seh_endprologue\n"
    "  mov %r8, %rbx\n"
    "  mov %rcx, %rax\n"
    "  mov %rdx, %rcx\n"
    ".Lscc_begin:\n"
    "  call *%rax\n"
    "  nop\n"
    ".Lscc_end:\n"
    "  xor %eax, %eax\n"
    "  jmp .Lscc_done\n"
    ".Lscc_handler:\n"
    "  mov g_seh_code(%rip), %eax\n"
    "  test %rbx, %rbx\n"
    "  jz 1f\n"
    "  mov %eax, (%rbx)\n"
    "1:\n"
    "  mov $1, %eax\n"
    ".Lscc_done:\n"
    "  add $0x30, %rsp\n"
    "  pop %rbx\n"
    "  ret\n"
    "  .seh_handler __C_specific_handler, @except\n"
    "  .seh_handlerdata\n"
    "  .long 1\n"
    "  .rva .Lscc_begin, .Lscc_end, seh_catch_filter, .Lscc_handler\n"
    "  .text\n"
    ".seh_endproc\n"

    ".globl seh_call_decline_finally\n"
    ".def seh_call_decline_finally; .scl 2; .type 32; .endef\n"
    ".seh_proc seh_call_decline_finally\n"
    "seh_call_decline_finally:\n"
    "  sub $0x28, %rsp\n  .seh_stackalloc 0x28\n"
    "  .seh_endprologue\n"
    "  mov %rcx, %rax\n"
    "  mov %rdx, %rcx\n"
    ".Lsdf_begin:\n"
    "  call *%rax\n"
    "  nop\n"
    ".Lsdf_end:\n"
    "  add $0x28, %rsp\n"
    "  ret\n"
    "  .seh_handler __C_specific_handler, @except, @unwind\n"
    "  .seh_handlerdata\n"
    "  .long 2\n"
    "  .rva .Lsdf_begin, .Lsdf_end, seh_decline_filter, .Lsdf_end\n"
    "  .rva .Lsdf_begin, .Lsdf_end, seh_decline_fin\n"
    "  .long 0\n"
    "  .text\n"
    ".seh_endproc\n"
);
#else
struct seh32_frame {
    struct seh32_frame *prev;
    void *handler;
    jmp_buf *jb;
    DWORD *out_code;
    int decline_mode;
};
static EXCEPTION_DISPOSITION __cdecl seh32_handler(EXCEPTION_RECORD *rec, struct seh32_frame *f, CONTEXT *ctx, void *disp)
{
    (void)ctx; (void)disp;
    if (rec->ExceptionFlags & 6) {
        if (f->decline_mode) g_seh_finally_calls++;
        return ExceptionContinueSearch;
    }
    if (f->decline_mode) {
        g_seh_filter_calls++;
        return ExceptionContinueSearch;
    }
    if (f->out_code) *f->out_code = rec->ExceptionCode;
    longjmp(*f->jb, 1);
}
static int seh_call_catch(void (*fn)(void *), void *arg, DWORD *out_code)
{
    jmp_buf jb;
    volatile int caught = 0;
    struct seh32_frame f;
    f.prev = (struct seh32_frame *)__readfsdword(0);
    f.handler = seh32_handler;
    f.jb = &jb;
    f.out_code = out_code;
    f.decline_mode = 0;
    __writefsdword(0, (DWORD)&f);
    if (!setjmp(jb)) fn(arg);
    else caught = 1;
    __writefsdword(0, (DWORD)f.prev);
    return caught;
}
static void seh_call_decline_finally(void (*fn)(void *), void *arg)
{
    struct seh32_frame f;
    f.prev = (struct seh32_frame *)__readfsdword(0);
    f.handler = seh32_handler;
    f.jb = NULL;
    f.out_code = NULL;
    f.decline_mode = 1;
    __writefsdword(0, (DWORD)&f);
    fn(arg);
    __writefsdword(0, (DWORD)f.prev);
}
#endif

/* ================================================================== 1. EXC2-4: XState AVX-512 */
typedef struct { LONG Offset; ULONG Length; } MY_CONTEXT_CHUNK;
typedef struct {
    MY_CONTEXT_CHUNK All;
    MY_CONTEXT_CHUNK Legacy;
    MY_CONTEXT_CHUNK XState;
#ifdef __x86_64__
    ULONG64 Align;
#endif
} MY_CONTEXT_EX;
typedef struct { ULONG Offset; ULONG Size; } MY_XSTATE_FEATURE;
typedef struct {
    ULONG64 EnabledFeatures;
    ULONG64 EnabledVolatileFeatures;
    ULONG Size;
    ULONG ControlFlags;
    MY_XSTATE_FEATURE Features[64];
    ULONG64 EnabledSupervisorFeatures;
    ULONG64 AlignedFeatures;
    ULONG AllFeatureSize;
    ULONG AllFeatures[64];
    ULONG64 EnabledUserVisibleSupervisorFeatures;
} MY_XSTATE_CONFIG;
typedef struct {
    ULONG64 Mask;
    ULONG64 CompactionMask;
    ULONG64 Reserved[6];
} MY_XSAVE_HEADER;

static volatile int g_xst_veh_hits;
static volatile ULONG64 g_xst_fault_mask;
static volatile ULONG64 g_xst_fault_comp;
static volatile ULONG g_xst_fault_len;
static volatile int g_xst_veh_active;

static LONG CALLBACK xst_veh(EXCEPTION_POINTERS *ep)
{
    if (!g_xst_veh_active) return EXCEPTION_CONTINUE_SEARCH;
    if (ep->ExceptionRecord->ExceptionCode != EXCEPTION_ILLEGAL_INSTRUCTION) return EXCEPTION_CONTINUE_SEARCH;
    g_xst_veh_hits++;
    CONTEXT *c = ep->ContextRecord;
    MY_CONTEXT_EX *ex = (MY_CONTEXT_EX *)(c + 1);
    if (ex->XState.Length >= sizeof(MY_XSAVE_HEADER)) {
        MY_XSAVE_HEADER *hdr = (MY_XSAVE_HEADER *)((BYTE *)ex + ex->XState.Offset);
        g_xst_fault_mask = hdr->Mask;
        g_xst_fault_comp = hdr->CompactionMask;
        g_xst_fault_len = ex->XState.Length;
    }
#ifdef __x86_64__
    c->Rip += 2; /* skip ud2 (0F 0B) */
#else
    c->Eip += 2;
#endif
    return EXCEPTION_CONTINUE_EXECUTION;
}

static void test_exc2_4_xstate(void)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    void *(WINAPI *pLocate2)(MY_CONTEXT_EX *, ULONG, MY_XSTATE_CONFIG *, ULONG *) =
        (void *)GetProcAddress(ntdll, "RtlLocateExtendedFeature2");
    LONG (WINAPI *pCopyEx)(MY_CONTEXT_EX *, DWORD, MY_CONTEXT_EX *) =
        (void *)GetProcAddress(ntdll, "RtlCopyExtendedContext");
    ULONG64 (WINAPI *pGetEnabled)(void) =
        (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "GetEnabledXStateFeatures");
    CHECK(pLocate2 != NULL, "RtlLocateExtendedFeature2 missing");
    if (!pLocate2) return;

    /* Synthetic Win11 AVX-512 XSTATE_CONFIGURATION (matches RUN23 GE 7) */
    MY_XSTATE_CONFIG cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.EnabledFeatures = 0xE7ULL; /* x87|SSE|AVX|opmask|ZMM_Hi256|Hi16_ZMM */
    cfg.EnabledVolatileFeatures = 0xE7ULL;
    cfg.Size = 2432;
    cfg.ControlFlags = 3; /* XSAVEOPT | XSAVEC */
    cfg.Features[0].Offset = 0;    cfg.Features[0].Size = 160;
    cfg.Features[1].Offset = 160;  cfg.Features[1].Size = 256;
    cfg.Features[2].Offset = 576;  cfg.Features[2].Size = 256;
    cfg.Features[5].Offset = 1088; cfg.Features[5].Size = 64;
    cfg.Features[6].Offset = 1152; cfg.Features[6].Size = 512;
    cfg.Features[7].Offset = 1664; cfg.Features[7].Size = 1024;
    cfg.AllFeatureSize = 2432;
    cfg.AllFeatures[0] = 160; cfg.AllFeatures[1] = 256; cfg.AllFeatures[2] = 256;
    cfg.AllFeatures[5] = 64;  cfg.AllFeatures[6] = 512; cfg.AllFeatures[7] = 1024;

    /* Compacted buffer: CompactionMask = 0x80000000000000E4, XState.Length = 1920 */
    static BYTE raw_buf[4096];
    BYTE *base = (BYTE *)(((uintptr_t)raw_buf + 63u) & ~(uintptr_t)63u);
    MY_CONTEXT_EX *ex = (MY_CONTEXT_EX *)(base + sizeof(CONTEXT));
    BYTE *xs = (BYTE *)(((uintptr_t)(ex + 1) + 63u) & ~(uintptr_t)63u);
    memset(base, 0, 3584);
    ex->Legacy.Offset = -(LONG)sizeof(CONTEXT);
    ex->Legacy.Length = sizeof(CONTEXT);
    ex->XState.Offset = (LONG)(xs - (BYTE *)ex);
    ex->XState.Length = 1920; /* 64 + 256 + 64 + 512 + 1024 */
    ex->All.Offset = -(LONG)sizeof(CONTEXT);
    ex->All.Length = (ULONG)(sizeof(CONTEXT) + ex->XState.Offset + 1920);
    MY_XSAVE_HEADER *hdr = (MY_XSAVE_HEADER *)xs;
    hdr->Mask = 0xE4ULL;
    hdr->CompactionMask = (1ULL << 63) | 0xE4ULL;

    ULONG flen = 0;
    BYTE *p2 = (BYTE *)pLocate2(ex, 2, &cfg, &flen);
    CHECK(p2 == xs + 64 && flen == 256, "compacted AVX: p=%p (off %ld) len=%lu", p2, p2 ? (long)(p2 - xs) : -1L, flen);
    BYTE *p5 = (BYTE *)pLocate2(ex, 5, &cfg, &flen);
    CHECK(p5 == xs + 320 && flen == 64, "compacted opmask: p=%p (off %ld) len=%lu", p5, p5 ? (long)(p5 - xs) : -1L, flen);
    BYTE *p6 = (BYTE *)pLocate2(ex, 6, &cfg, &flen);
    CHECK(p6 == xs + 384 && flen == 512, "compacted ZMM_Hi256: p=%p (off %ld) len=%lu", p6, p6 ? (long)(p6 - xs) : -1L, flen);
    BYTE *p7 = (BYTE *)pLocate2(ex, 7, &cfg, &flen);
    CHECK(p7 == xs + 896 && flen == 1024, "compacted Hi16_ZMM: p=%p (off %ld) len=%lu", p7, p7 ? (long)(p7 - xs) : -1L, flen);

    /* Partial compacted buffer: CompactionMask = 0x80000000000000A0 (opmask + Hi16_ZMM only), len = 1152 */
    ex->XState.Length = 1152; /* 64 + 64 + 1024 */
    hdr->Mask = 0xA0ULL;
    hdr->CompactionMask = (1ULL << 63) | 0xA0ULL;
    CHECK(pLocate2(ex, 2, &cfg, &flen) == NULL, "partial compacted AVX must be NULL");
    CHECK(pLocate2(ex, 6, &cfg, &flen) == NULL, "partial compacted ZMM_Hi256 must be NULL");
    p5 = (BYTE *)pLocate2(ex, 5, &cfg, &flen);
    CHECK(p5 == xs + 64 && flen == 64, "partial compacted opmask: off %ld len=%lu", p5 ? (long)(p5 - xs) : -1L, flen);
    p7 = (BYTE *)pLocate2(ex, 7, &cfg, &flen);
    CHECK(p7 == xs + 128 && flen == 1024, "partial compacted Hi16_ZMM: off %ld len=%lu", p7 ? (long)(p7 - xs) : -1L, flen);

    /* Non-compacted buffer: CompactionMask = 0, len = 2176 */
    ex->XState.Length = 2176; /* 1664 - 512 + 1024 */
    hdr->Mask = 0xE4ULL;
    hdr->CompactionMask = 0;
    p5 = (BYTE *)pLocate2(ex, 5, &cfg, &flen);
    CHECK(p5 == xs + 576 && flen == 64, "standard opmask: off %ld len=%lu", p5 ? (long)(p5 - xs) : -1L, flen);
    p6 = (BYTE *)pLocate2(ex, 6, &cfg, &flen);
    CHECK(p6 == xs + 640 && flen == 512, "standard ZMM_Hi256: off %ld len=%lu", p6 ? (long)(p6 - xs) : -1L, flen);
    p7 = (BYTE *)pLocate2(ex, 7, &cfg, &flen);
    CHECK(p7 == xs + 1152 && flen == 1024, "standard Hi16_ZMM: off %ld len=%lu", p7 ? (long)(p7 - xs) : -1L, flen);

    /* 32-bit wraparound protection in xstate_feature_offset (review Finding 4b) */
    {
        ex->XState.Length = 1920;
        hdr->Mask = 0xE4ULL;
        hdr->CompactionMask = (1ULL << 63) | 0xE4ULL;
        MY_XSTATE_CONFIG wcfg = cfg;
        wcfg.AllFeatures[2] = 0xFFFFFFF0u;
        wcfg.AllFeatures[5] = 64u;
        ULONG wlen = 0;
        void *wp = pLocate2(ex, 6, &wcfg, &wlen);
        CHECK(wp == NULL, "wraparound AllFeatures must return NULL, got %p", wp);
    }

    /* Non-compacted RtlCopyExtendedContext (CompactionMask == 0 on both src & dst, review Finding 4a) */
    ULONG64 enabled = pGetEnabled ? pGetEnabled() : 0;
    if (pCopyEx && (enabled & 4ULL)) {
#ifdef __x86_64__
        const DWORD ctx_xstate = 0x00100040u;
#else
        const DWORD ctx_xstate = 0x00010040u;
#endif
        static BYTE nc_src_buf[4096] __attribute__((aligned(64)));
        static BYTE nc_dst_buf[4096] __attribute__((aligned(64)));
        memset(nc_src_buf, 0, sizeof nc_src_buf);
        memset(nc_dst_buf, 0, sizeof nc_dst_buf);
        CONTEXT *sc = (CONTEXT *)nc_src_buf;
        CONTEXT *dc = (CONTEXT *)nc_dst_buf;
        MY_CONTEXT_EX *sce = (MY_CONTEXT_EX *)(sc + 1);
        MY_CONTEXT_EX *dce = (MY_CONTEXT_EX *)(dc + 1);
        LONG xs_off = (LONG)((((uintptr_t)(sce + 1) + 63u) & ~(uintptr_t)63u) - (uintptr_t)sce);
        sc->ContextFlags = CONTEXT_FULL | ctx_xstate;
        dc->ContextFlags = CONTEXT_FULL | ctx_xstate;
        sce->Legacy.Offset = -(LONG)sizeof(CONTEXT); sce->Legacy.Length = sizeof(CONTEXT);
        sce->XState.Offset = xs_off; sce->XState.Length = 320;
        sce->All.Offset = -(LONG)sizeof(CONTEXT); sce->All.Length = (ULONG)sizeof(CONTEXT) + (ULONG)xs_off + 320u;
        dce->Legacy = sce->Legacy; dce->XState = sce->XState; dce->All = sce->All;
        MY_XSAVE_HEADER *sh = (MY_XSAVE_HEADER *)((BYTE *)sce + xs_off);
        MY_XSAVE_HEADER *dh = (MY_XSAVE_HEADER *)((BYTE *)dce + xs_off);
        sh->Mask = 4ULL; sh->CompactionMask = 0ULL;
        dh->Mask = 0ULL; dh->CompactionMask = 0ULL;
        BYTE *s_avx = (BYTE *)sh + 64;
        for (int j = 0; j < 256; j++) s_avx[j] = (BYTE)(0xA5u ^ j);
        LONG cst = pCopyEx(dce, CONTEXT_FULL | ctx_xstate, sce);
        CHECK(cst == 0, "non-compacted RtlCopyExtendedContext failed: %#lx", (unsigned long)cst);
        CHECK(dh->CompactionMask == 0ULL && (dh->Mask & 4ULL) == 4ULL,
              "non-compacted copy header: Mask=%#llx Comp=%#llx",
              (unsigned long long)dh->Mask, (unsigned long long)dh->CompactionMask);
        CHECK(memcmp((BYTE *)dh + 64, s_avx, 256) == 0, "non-compacted copy AVX payload mismatch");
    }

    /* Live AVX (and AVX-512 if CPU supports it) preservation across fault + CONTINUE_EXECUTION */
    if (enabled & 4ULL) {
        void *vh = AddVectoredExceptionHandler(1, xst_veh);
        g_xst_veh_hits = 0;
        g_xst_fault_mask = 0;
        g_xst_fault_comp = 0;
        g_xst_fault_len = 0;
        g_xst_veh_active = 1;
        /* Load YMM0 with distinctive upper 128-bit pattern, ud2, store back */
        static const uint32_t in_ymm[8] __attribute__((aligned(32))) = {
            0x11111111u, 0x22222222u, 0x33333333u, 0x44444444u,
            0xAABBCCDDu, 0x14401440u, 0xCAFEBABEu, 0xDEADBEEFu
        };
        uint32_t out_ymm[8] __attribute__((aligned(32)));
        memset(out_ymm, 0, sizeof out_ymm);
        __asm__ volatile(
            "vmovdqu (%0), %%ymm0\n\t"
            "ud2\n\t"
            "vmovdqu %%ymm0, (%1)\n\t"
            "vzeroupper\n\t"
            : : "r"(in_ymm), "r"(out_ymm) : "memory"
#ifdef __x86_64__
              , "xmm0"
#endif
        );
        g_xst_veh_active = 0;
        CHECK(g_xst_veh_hits == 1, "AVX ud2 hits=%d", g_xst_veh_hits);
        CHECK((g_xst_fault_mask & 4ULL) != 0, "AVX fault mask=%#llx", (unsigned long long)g_xst_fault_mask);
        CHECK(memcmp(in_ymm, out_ymm, sizeof in_ymm) == 0,
              "YMM0 corrupted across fault: hi=%08x %08x %08x %08x",
              out_ymm[4], out_ymm[5], out_ymm[6], out_ymm[7]);

        /* Live AVX-512 execution check if CPU reports AVX-512 in XState */
        if ((enabled & 0x60ULL) == 0x60ULL) {
            uint16_t k16_in = 0x1440u, k16_out = 0;
            uint32_t z3_in[16] __attribute__((aligned(64)));
            uint32_t z3_out[16] __attribute__((aligned(64)));
            for (int i = 0; i < 16; i++) z3_in[i] = 0x14400000u + (uint32_t)i;
            memset(z3_out, 0, sizeof z3_out);
            g_xst_veh_hits = 0;
            g_xst_fault_mask = 0;
            g_xst_fault_comp = 0;
            g_xst_veh_active = 1;
            /* Machine-code baseline AVX-512F instructions (no -mavx512f or AVX-512BW needed):
             * kmovw (%rsi/%esi), %k1:   C5 F8 90 0E
             * vmovdqu32 (%rdi/%edi), %zmm3:  62 F1 7E 48 6F 1F
             * vmovdqu32 (%r8), %zmm16:  62 C1 7E 48 6F 00  (x64 only, r8 pinned)
             * ud2: 0F 0B
             * vmovdqu32 %zmm3, (%rdx/%edx):  62 F1 7E 48 7F 1A
             * vmovdqu32 %zmm16, (%r9):  62 C1 7E 48 7F 01  (x64 only, r9 pinned)
             * kmovw %k1, (%rcx/%ecx):   C5 F8 91 09 */
#ifdef __x86_64__
            uint32_t z16_in[16] __attribute__((aligned(64)));
            uint32_t z16_out[16] __attribute__((aligned(64)));
            for (int i = 0; i < 16; i++) z16_in[i] = 0x51200000u + (uint32_t)i;
            memset(z16_out, 0, sizeof z16_out);
            register const void *r8_in __asm__("r8") = z16_in;
            register void *r9_out __asm__("r9") = z16_out;
            __asm__ volatile(
                /* kmovw (%rsi), %k1 */
                ".byte 0xC5, 0xF8, 0x90, 0x0E\n\t"
                /* vmovdqu32 (%rdi), %zmm3 */
                ".byte 0x62, 0xF1, 0x7E, 0x48, 0x6F, 0x1F\n\t"
                /* vmovdqu32 (%r8), %zmm16 */
                ".byte 0x62, 0xC1, 0x7E, 0x48, 0x6F, 0x00\n\t"
                "ud2\n\t"
                /* vmovdqu32 %zmm3, (%rdx) */
                ".byte 0x62, 0xF1, 0x7E, 0x48, 0x7F, 0x1A\n\t"
                /* vmovdqu32 %zmm16, (%r9) */
                ".byte 0x62, 0xC1, 0x7E, 0x48, 0x7F, 0x01\n\t"
                /* kmovw %k1, (%rcx) */
                ".byte 0xC5, 0xF8, 0x91, 0x09\n\t"
                "vzeroupper\n\t"
                : : "D"(z3_in), "S"(&k16_in), "d"(z3_out), "c"(&k16_out), "r"(r8_in), "r"(r9_out)
                : "memory", "xmm3"
            );
            CHECK(memcmp(z16_in, z16_out, sizeof z16_in) == 0, "ZMM16 corrupted across fault");
            CHECK((g_xst_fault_mask & 0xE0ULL) == 0xE0ULL, "AVX-512 x64 fault mask=%#llx", (unsigned long long)g_xst_fault_mask);
#else
            __asm__ volatile(
                /* kmovw (%esi), %k1 */
                ".byte 0xC5, 0xF8, 0x90, 0x0E\n\t"
                /* vmovdqu32 (%edi), %zmm3 */
                ".byte 0x62, 0xF1, 0x7E, 0x48, 0x6F, 0x1F\n\t"
                "ud2\n\t"
                /* vmovdqu32 %zmm3, (%edx) */
                ".byte 0x62, 0xF1, 0x7E, 0x48, 0x7F, 0x1A\n\t"
                /* kmovw %k1, (%ecx) */
                ".byte 0xC5, 0xF8, 0x91, 0x09\n\t"
                "vzeroupper\n\t"
                : : "D"(z3_in), "S"(&k16_in), "d"(z3_out), "c"(&k16_out)
                : "memory"
            );
            CHECK((g_xst_fault_mask & 0x60ULL) == 0x60ULL, "AVX-512 x86 fault mask=%#llx", (unsigned long long)g_xst_fault_mask);
#endif
            g_xst_veh_active = 0;
            CHECK(g_xst_veh_hits == 1, "AVX-512 ud2 hits=%d", g_xst_veh_hits);
            CHECK(k16_out == k16_in, "k1 corrupted across fault: got=%#x want=%#x", (unsigned)k16_out, (unsigned)k16_in);
            CHECK(memcmp(z3_in, z3_out, sizeof z3_in) == 0, "ZMM3 corrupted across fault");
        }
        RemoveVectoredExceptionHandler(vh);
    }
}

/* ================================================================== 2. TH-2: PAGE_GUARD on builtin export */
static volatile int g_th2_hits;
static volatile DWORD g_th2_code;
static volatile ULONG_PTR g_th2_info0, g_th2_info1, g_th2_addr;
static void *g_th2_target;

static LONG CALLBACK th2_veh(EXCEPTION_POINTERS *ep)
{
    if (!g_th2_target) return EXCEPTION_CONTINUE_SEARCH;
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (code == STATUS_GUARD_PAGE_VIOLATION) {
        g_th2_hits++;
        g_th2_code = code;
        g_th2_addr = (ULONG_PTR)ep->ExceptionRecord->ExceptionAddress;
        g_th2_info0 = ep->ExceptionRecord->NumberParameters >= 1 ? ep->ExceptionRecord->ExceptionInformation[0] : 99;
        g_th2_info1 = ep->ExceptionRecord->NumberParameters >= 2 ? ep->ExceptionRecord->ExceptionInformation[1] : 0;
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void test_th2_builtin_guard(void)
{
    typedef UINT (WINAPI *get_oem_cp_t)(void);
    get_oem_cp_t fn = (get_oem_cp_t)GetProcAddress(GetModuleHandleA("kernel32.dll"), "GetOEMCP");
    CHECK(fn != NULL, "GetOEMCP lookup failed");
    if (!fn) return;
    UINT baseline = fn();

    void *vh = AddVectoredExceptionHandler(1, th2_veh);
    g_th2_hits = 0;
    g_th2_code = 0;
    g_th2_addr = 0;
    g_th2_info0 = 99;
    g_th2_info1 = 0;
    g_th2_target = (void *)fn;

    DWORD oldp = 0;
    BOOL vp = VirtualProtect((void *)fn, 1, PAGE_EXECUTE_READ | PAGE_GUARD, &oldp);
    CHECK(vp, "VirtualProtect(GetOEMCP, PAGE_GUARD) failed err=%lu", GetLastError());
    if (vp) {
        UINT got = fn();
        CHECK(got == baseline, "GetOEMCP returned %u != %u", got, baseline);
        CHECK(g_th2_hits == 1, "TH-2 PAGE_GUARD on builtin export hits=%d (want 1)", g_th2_hits);
        CHECK(g_th2_code == STATUS_GUARD_PAGE_VIOLATION, "TH-2 code=%#lx", g_th2_code);
        CHECK(g_th2_info0 == 8, "TH-2 info[0]=%Iu (want 8 execute)", g_th2_info0);
        CHECK(g_th2_addr == (ULONG_PTR)fn, "TH-2 addr=%p want=%p", (void *)g_th2_addr, (void *)fn);
        /* Guard consumed: second call must not fault */
        got = fn();
        CHECK(got == baseline && g_th2_hits == 1, "TH-2 second call hits=%d", g_th2_hits);
    }
    g_th2_target = NULL;
    RemoveVectoredExceptionHandler(vh);
}

/* ================================================================== 3. W19-147: i386 guest int 80h */
#ifndef __x86_64__
static volatile int g_int80_hits;
static volatile DWORD g_int80_code;
static volatile ULONG g_int80_nparams;
static volatile ULONG_PTR g_int80_info0, g_int80_info1, g_int80_addr;
static volatile int g_int80_active;

static LONG CALLBACK int80_veh(EXCEPTION_POINTERS *ep)
{
    if (!g_int80_active) return EXCEPTION_CONTINUE_SEARCH;
    if (ep->ExceptionRecord->ExceptionCode != EXCEPTION_ACCESS_VIOLATION) return EXCEPTION_CONTINUE_SEARCH;
    g_int80_hits++;
    g_int80_code = ep->ExceptionRecord->ExceptionCode;
    g_int80_nparams = ep->ExceptionRecord->NumberParameters;
    g_int80_info0 = ep->ExceptionRecord->NumberParameters >= 1 ? ep->ExceptionRecord->ExceptionInformation[0] : 99;
    g_int80_info1 = ep->ExceptionRecord->NumberParameters >= 2 ? ep->ExceptionRecord->ExceptionInformation[1] : 0;
    g_int80_addr = (ULONG_PTR)ep->ExceptionRecord->ExceptionAddress;
    ep->ContextRecord->Eip += 2; /* skip CD 80 */
    return EXCEPTION_CONTINUE_EXECUTION;
}

static __attribute__((noinline)) DWORD run_int80(void **out_pc)
{
    DWORD eax = 20; /* Linux i386 SYS_getpid (harmless if leaked) */
    void *pc = NULL;
    __asm__ volatile(
        "call 1f\n\t"
        "1: popl %1\n\t"
        "addl $(2f - 1b), %1\n\t"
        "2: int $0x80\n\t"
        : "+a"(eax), "=&r"(pc) : : "memory"
    );
    if (out_pc) *out_pc = pc;
    return eax;
}

static DWORD WINAPI int80_worker(void *arg)
{
    (void)arg;
    void *pc = NULL;
    g_int80_hits = 0;
    g_int80_code = 0;
    g_int80_info0 = 99;
    g_int80_info1 = 0;
    g_int80_addr = 0;
    g_int80_active = 1;
    DWORD eax = run_int80(&pc);
    g_int80_active = 0;
    CHECK(g_int80_hits == 1, "W19-147 worker int 80h hits=%d (want 1)", g_int80_hits);
    CHECK(g_int80_code == EXCEPTION_ACCESS_VIOLATION && g_int80_nparams == 2 &&
          g_int80_info0 == 0 && g_int80_info1 == 0xFFFFFFFFu && g_int80_addr == (ULONG_PTR)pc,
          "W19-147 worker: code=%#lx n=%lu info={%Iu,%#Ix} addr=%p pc=%p",
          g_int80_code, g_int80_nparams, g_int80_info0, g_int80_info1, (void *)g_int80_addr, pc);
    CHECK(eax == 20, "W19-147 worker eax=%lu (leaked Linux getpid!)", eax);
    return 0;
}

static void test_w19_147_int80(void)
{
    void *vh = AddVectoredExceptionHandler(1, int80_veh);
    void *pc = NULL;
    g_int80_hits = 0;
    g_int80_code = 0;
    g_int80_nparams = 0;
    g_int80_info0 = 99;
    g_int80_info1 = 0;
    g_int80_addr = 0;
    g_int80_active = 1;
    DWORD eax = run_int80(&pc);
    g_int80_active = 0;
    CHECK(g_int80_hits == 1, "W19-147 main int 80h hits=%d (want 1)", g_int80_hits);
    CHECK(g_int80_code == EXCEPTION_ACCESS_VIOLATION && g_int80_nparams == 2 &&
          g_int80_info0 == 0 && g_int80_info1 == 0xFFFFFFFFu && g_int80_addr == (ULONG_PTR)pc,
          "W19-147 main: code=%#lx n=%lu info={%Iu,%#Ix} addr=%p pc=%p",
          g_int80_code, g_int80_nparams, g_int80_info0, g_int80_info1, (void *)g_int80_addr, pc);
    CHECK(eax == 20, "W19-147 main eax=%lu (leaked Linux getpid!)", eax);

    /* Ensure CreateThread works cleanly under i386 SUD and worker thread also traps int 80h */
    HANDLE th = CreateThread(NULL, 0, int80_worker, NULL, 0, NULL);
    CHECK(th != NULL, "W19-147 CreateThread failed err=%lu", GetLastError());
    if (th) {
        CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "W19-147 worker timed out");
        CloseHandle(th);
    }
    RemoveVectoredExceptionHandler(vh);
}
#endif

/* ================================================================== 4. SE-6b: nested API under tt_seh_guard */
static int g_se6b_mode; /* 0=raise via EnumSystemLocalesEx, 1=AV via EnumSystemLocalesEx, 2=raise via qsort, 3=decline+finally+EnumSystemLocalesEx */

static BOOL CALLBACK se6b_locale_cb(LPWSTR name, DWORD flags, LPARAM lp)
{
    (void)name; (void)flags; (void)lp;
    if (g_se6b_mode == 1) *(volatile int *)(uintptr_t)0x10 = 1;
    RaiseException(0xE0001234u, 0, 0, NULL);
    return TRUE;
}
static int __cdecl se6b_qsort_cmp(const void *a, const void *b)
{
    (void)a; (void)b;
    RaiseException(0xE0001235u, 0, 0, NULL);
    return 0;
}
static void se6b_call_enum_locales(void *arg)
{
    (void)arg;
    EnumSystemLocalesEx(se6b_locale_cb, LOCALE_ALL, 0, NULL);
}
static BOOL CALLBACK se6b_res_cb(HMODULE mod, LPCWSTR type, LPWSTR name, LONG_PTR lp)
{
    (void)mod; (void)type; (void)name; (void)lp;
    if (g_se6b_mode == 2) {
        int arr[2] = { 2, 1 };
        void (__cdecl *p_qsort)(void *, size_t, size_t, int (__cdecl *)(const void *, const void *)) =
            (void *)GetProcAddress(GetModuleHandleA("msvcrt.dll"), "qsort");
        if (p_qsort) p_qsort(arr, 2, sizeof(int), se6b_qsort_cmp);
    } else if (g_se6b_mode == 3) {
        seh_call_decline_finally(se6b_call_enum_locales, NULL);
    } else {
        EnumSystemLocalesEx(se6b_locale_cb, LOCALE_ALL, 0, NULL);
    }
    return TRUE;
}
struct se6b_arg { HMODULE mod; BOOL ret; DWORD err; };
static void se6b_run_enum(void *p)
{
    struct se6b_arg *a = (struct se6b_arg *)p;
    SetLastError(0x1111u);
    a->ret = EnumResourceNamesW(a->mod, (LPCWSTR)MAKEINTRESOURCEW(16), se6b_res_cb, 0);
    a->err = GetLastError();
}

static void test_se6b_nested_guard(void)
{
    HMODULE sh = LoadLibraryW(L"shell32.dll");
    CHECK(sh != NULL, "LoadLibrary(shell32) failed");
    if (!sh) return;

    struct se6b_arg a;
    DWORD outer_code = 0;

    /* 1. EnumResourceNamesW -> EnumSystemLocalesEx -> RaiseException(0xE0001234): swallowed, err=0xE0001234 */
    g_se6b_mode = 0; a.mod = sh; a.ret = TRUE; a.err = 0; outer_code = 0;
    int caught = seh_call_catch(se6b_run_enum, &a, &outer_code);
    CHECK(!caught && !a.ret && a.err == 0xE0001234u,
          "SE-6b EnumRes->EnumLocales raise: caught=%d code=%#lx ret=%d err=%#lx", caught, outer_code, a.ret, a.err);

    /* 2. EnumResourceNamesW -> EnumSystemLocalesEx -> AV: swallowed, err=998 (ERROR_NOACCESS) */
    g_se6b_mode = 1; a.mod = sh; a.ret = TRUE; a.err = 0; outer_code = 0;
    caught = seh_call_catch(se6b_run_enum, &a, &outer_code);
    CHECK(!caught && !a.ret && a.err == ERROR_NOACCESS,
          "SE-6b EnumRes->EnumLocales AV: caught=%d code=%#lx ret=%d err=%lu", caught, outer_code, a.ret, a.err);

    /* 3. EnumResourceNamesW -> qsort -> RaiseException(0xE0001235): swallowed, err=0xE0001235 */
    g_se6b_mode = 2; a.mod = sh; a.ret = TRUE; a.err = 0; outer_code = 0;
    caught = seh_call_catch(se6b_run_enum, &a, &outer_code);
    CHECK(!caught && !a.ret && a.err == 0xE0001235u,
          "SE-6b EnumRes->qsort raise: caught=%d code=%#lx ret=%d err=%#lx", caught, outer_code, a.ret, a.err);

    /* 4. EnumResourceNamesW -> inner __try(declines)+__finally -> EnumSystemLocalesEx -> raise:
     *    inner filter & finally run AND EnumResourceNamesW still swallows it! */
    g_se6b_mode = 3; g_seh_filter_calls = 0; g_seh_finally_calls = 0;
    a.mod = sh; a.ret = TRUE; a.err = 0; outer_code = 0;
    caught = seh_call_catch(se6b_run_enum, &a, &outer_code);
    CHECK(!caught && !a.ret && a.err == 0xE0001234u && g_seh_filter_calls == 1 && g_seh_finally_calls == 1,
          "SE-6b EnumRes->decline+finally->EnumLocales: caught=%d ret=%d err=%#lx filt=%d fin=%d",
          caught, a.ret, a.err, g_seh_filter_calls, g_seh_finally_calls);
}

/* ================================================================== 5. CRTN-14: CRT PAGE_GUARD */
static volatile int g_crtg_hits;
static volatile DWORD g_crtg_code;
static volatile ULONG_PTR g_crtg_info0, g_crtg_info1;
static volatile int g_crtg_mode; /* 0=off, 1=continue */

static LONG CALLBACK crtg_veh(EXCEPTION_POINTERS *ep)
{
    if (!g_crtg_mode) return EXCEPTION_CONTINUE_SEARCH;
    if (ep->ExceptionRecord->ExceptionCode != STATUS_GUARD_PAGE_VIOLATION) return EXCEPTION_CONTINUE_SEARCH;
    g_crtg_hits++;
    g_crtg_code = ep->ExceptionRecord->ExceptionCode;
    g_crtg_info0 = ep->ExceptionRecord->NumberParameters >= 1 ? ep->ExceptionRecord->ExceptionInformation[0] : 99;
    g_crtg_info1 = ep->ExceptionRecord->NumberParameters >= 2 ? ep->ExceptionRecord->ExceptionInformation[1] : 0;
    return EXCEPTION_CONTINUE_EXECUTION;
}

typedef size_t (__cdecl *strlen_t)(const char *);
typedef double (__cdecl *wcstod_t)(const wchar_t *, wchar_t **);
struct crtg_call { strlen_t fn; const char *s; size_t res; };
static void crtg_run_strlen(void *p) { struct crtg_call *c = (struct crtg_call *)p; c->res = c->fn(c->s); }

static void test_crtn14_crt_guard(void)
{
    HMODULE msvcrt = LoadLibraryA("msvcrt.dll");
    HMODULE ucrt = LoadLibraryA("ucrtbase.dll");
    strlen_t p_mstrlen = msvcrt ? (strlen_t)GetProcAddress(msvcrt, "strlen") : NULL;
    strlen_t p_ustrlen = ucrt ? (strlen_t)GetProcAddress(ucrt, "strlen") : NULL;
    wcstod_t p_uwcstod = ucrt ? (wcstod_t)GetProcAddress(ucrt, "wcstod") : NULL;
    CHECK(p_mstrlen && p_ustrlen && p_uwcstod, "CRT exports missing");
    if (!p_mstrlen || !p_ustrlen || !p_uwcstod) return;

    char *buf = (char *)VirtualAlloc(NULL, 0x2000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(buf != NULL, "VirtualAlloc failed");
    if (!buf) return;
    DWORD oldp = 0;

    void *vh = AddVectoredExceptionHandler(1, crtg_veh);

    /* 1. msvcrt!strlen hitting PAGE_GUARD -> VEH sees STATUS_GUARD_PAGE_VIOLATION, continues, gets length 5 */
    memcpy(buf + 0x1000 - 5, "hello", 5);
    buf[0x1000] = '\0';
    CHECK(VirtualProtect(buf + 0x1000, 0x1000, PAGE_READWRITE | PAGE_GUARD, &oldp), "arm guard 1");
    g_crtg_hits = 0; g_crtg_code = 0; g_crtg_info0 = 99; g_crtg_info1 = 0; g_crtg_mode = 1;
    size_t len = p_mstrlen(buf + 0x1000 - 5);
    g_crtg_mode = 0;
    CHECK(len == 5 && g_crtg_hits == 1 && g_crtg_code == STATUS_GUARD_PAGE_VIOLATION && g_crtg_info0 == 0 &&
          g_crtg_info1 >= (ULONG_PTR)(buf + 0x1000) && g_crtg_info1 < (ULONG_PTR)(buf + 0x2000),
          "CRTN-14 msvcrt!strlen: len=%Iu hits=%d code=%#lx info={%Iu,%p}",
          len, g_crtg_hits, g_crtg_code, g_crtg_info0, (void *)g_crtg_info1);
    /* Second call: guard already consumed, 0 faults */
    g_crtg_hits = 0; g_crtg_mode = 1;
    len = p_mstrlen(buf + 0x1000 - 5);
    g_crtg_mode = 0;
    CHECK(len == 5 && g_crtg_hits == 0, "CRTN-14 msvcrt!strlen repeat: len=%Iu hits=%d", len, g_crtg_hits);

    /* 2. ucrtbase!strlen hitting PAGE_GUARD */
    CHECK(VirtualProtect(buf + 0x1000, 0x1000, PAGE_READWRITE | PAGE_GUARD, &oldp), "arm guard 2");
    g_crtg_hits = 0; g_crtg_code = 0; g_crtg_mode = 1;
    len = p_ustrlen(buf + 0x1000 - 5);
    g_crtg_mode = 0;
    CHECK(len == 5 && g_crtg_hits == 1 && g_crtg_code == STATUS_GUARD_PAGE_VIOLATION,
          "CRTN-14 ucrtbase!strlen: len=%Iu hits=%d code=%#lx", len, g_crtg_hits, g_crtg_code);

    /* 3. ucrtbase!wcstod hitting PAGE_GUARD */
    wchar_t *ws = (wchar_t *)(buf + 0x1000 - 4 * sizeof(wchar_t));
    ws[0] = L'1'; ws[1] = L'2'; ws[2] = L'.'; ws[3] = L'5';
    ((wchar_t *)(buf + 0x1000))[0] = L'\0';
    CHECK(VirtualProtect(buf + 0x1000, 0x1000, PAGE_READWRITE | PAGE_GUARD, &oldp), "arm guard 3");
    g_crtg_hits = 0; g_crtg_code = 0; g_crtg_mode = 1;
    wchar_t *endp = NULL;
    double dv = p_uwcstod(ws, &endp);
    g_crtg_mode = 0;
    CHECK(fabs(dv - 12.5) < 1e-9 && g_crtg_hits == 1 && g_crtg_code == STATUS_GUARD_PAGE_VIOLATION,
          "CRTN-14 ucrtbase!wcstod: val=%f hits=%d code=%#lx", dv, g_crtg_hits, g_crtg_code);

    /* 4. Frame-based SEH catching STATUS_GUARD_PAGE_VIOLATION from msvcrt!strlen (VEH off) */
    memcpy(buf + 0x1000 - 5, "world", 5);
    buf[0x1000] = '\0';
    CHECK(VirtualProtect(buf + 0x1000, 0x1000, PAGE_READWRITE | PAGE_GUARD, &oldp), "arm guard 4");
    struct crtg_call cc = { p_mstrlen, buf + 0x1000 - 5, 999 };
    DWORD scode = 0;
    int caught = seh_call_catch(crtg_run_strlen, &cc, &scode);
    CHECK(caught == 1 && scode == STATUS_GUARD_PAGE_VIOLATION,
          "CRTN-14 SEH catch msvcrt!strlen: caught=%d code=%#lx", caught, scode);

    /* 5. Titania's own probes keep error return without raising guest exception */
    CHECK(VirtualProtect(buf + 0x1000, 0x1000, PAGE_READWRITE | PAGE_GUARD, &oldp), "arm guard 5");
    g_crtg_hits = 0; g_crtg_mode = 1;
    BOOL bad = IsBadReadPtr(buf + 0x1000, 16);
    g_crtg_mode = 0;
    CHECK(bad == TRUE && g_crtg_hits == 0, "CRTN-14 IsBadReadPtr: bad=%d hits=%d", bad, g_crtg_hits);

    RemoveVectoredExceptionHandler(vh);
    VirtualFree(buf, 0, MEM_RELEASE);
}

/* ================================================================== 6. LEFT-7: >64 nested consolidated unwinds (x64) */
#ifdef __x86_64__
#define STATUS_UNWIND_CONSOLIDATE_ 0x80000029u
typedef VOID (WINAPI *rtl_unwind_ex_t)(PVOID, PVOID, PEXCEPTION_RECORD, PVOID, PCONTEXT, PVOID);
static rtl_unwind_ex_t p_RtlUnwindEx;
static int g_left7_max_reached;
static int g_left7_caught_at_80;
static volatile int g_left7_raiser_p1[96];
static volatile int g_left7_raiser_u[96];

static int left7_level(int depth);

static PVOID WINAPI left7_consolidate_cb(PEXCEPTION_RECORD rec)
{
    int depth = (int)rec->ExceptionInformation[1];
    void *resume = (void *)rec->ExceptionInformation[2];
    if (depth > g_left7_max_reached) g_left7_max_reached = depth;
    if (depth < 80) {
        int r = left7_level(depth + 1);
        CHECK(r == depth + 1, "LEFT-7 inner depth %d returned %d", depth + 1, r);
    } else {
        /* At depth 80 (> MAX_NEST=64): raise 0xE0007778 from inside the consolidated callback.
         * With dynamic dstack, Phase-1/Phase-2 jump directly from left7_consolidate_cb to
         * left7_frame_asm(80), NEVER re-visiting the already-unwound left7_raiser_asm(80).
         * On golden (MAX_NEST=64), dstack drops entries >= 64 so host_stop walks back into
         * the already-unwound left7_raiser_asm(80) and invokes its handlers a second time! */
        RaiseException(0xE0007778u, 0, 0, NULL);
    }
    return resume;
}

EXCEPTION_DISPOSITION left7_raiser_handler(EXCEPTION_RECORD *rec, void *frame, CONTEXT *ctx, DISPATCHER_CONTEXT *dc)
{
    (void)ctx; (void)dc;
    int depth = (int)*(ULONG_PTR *)((BYTE *)frame + 0x20);
    if (depth >= 0 && depth < 96) {
        if (rec->ExceptionFlags & 6) g_left7_raiser_u[depth]++;
        else g_left7_raiser_p1[depth]++;
    }
    return ExceptionContinueSearch;
}

extern void left7_raiser_asm(int depth, void *resume);
__asm__(
    ".text\n"
    ".globl left7_raiser_asm\n"
    ".def left7_raiser_asm; .scl 2; .type 32; .endef\n"
    ".seh_proc left7_raiser_asm\n"
    "left7_raiser_asm:\n"
    "  sub $0x38, %rsp\n  .seh_stackalloc 0x38\n"
    "  .seh_endprologue\n"
    "  mov %rcx, 0x20(%rsp)\n"
    "  mov %rdx, 0x28(%rsp)\n"
    "  mov $0xE0007777, %ecx\n"
    "  xor %edx, %edx\n"
    "  mov $2, %r8d\n"
    "  lea 0x20(%rsp), %r9\n"
    "  call RaiseException\n"
    "  nop\n"
    "  add $0x38, %rsp\n"
    "  ret\n"
    "  .seh_handler left7_raiser_handler, @except, @unwind\n"
    "  .text\n"
    ".seh_endproc\n"
);

/* Build the STATUS_UNWIND_CONSOLIDATE record in a helper, then tail-jump to RtlUnwindEx
 * from left7_lang_handler (no guest frame left between RtlUnwindEx and dispatch_frames,
 * matching host __CxxFrameHandler3 in src/cxx_eh64.cpp). */
static EXCEPTION_RECORD g_left7_cr_pool[96];
static CONTEXT g_left7_ctx_pool[96];
static volatile LONG g_left7_pool_idx;

void *left7_prep_for_tail(EXCEPTION_RECORD *rec, void *frame, void **out_args)
{
    if (rec->ExceptionFlags & 6) return NULL;
    LONG idx = (InterlockedIncrement(&g_left7_pool_idx) - 1) % 96;
    void *resume = NULL;
    ULONG_PTR val = 0;
    if (rec->ExceptionCode == 0xE0007778u) {
        ULONG_PTR slot_depth = *(ULONG_PTR *)((BYTE *)frame + 0x20);
        void *r = *(void **)((BYTE *)frame + 0x28);
        if (slot_depth == 80) {
            g_left7_caught_at_80 = 1;
            g_left7_cr_pool[idx] = *rec;
            resume = r;
            val = 80;
        }
    } else if (rec->ExceptionCode == 0xE0007777u) {
        int depth = (int)rec->ExceptionInformation[0];
        void *r = (void *)rec->ExceptionInformation[1];
        memset(&g_left7_cr_pool[idx], 0, sizeof g_left7_cr_pool[idx]);
        g_left7_cr_pool[idx].ExceptionCode = STATUS_UNWIND_CONSOLIDATE_;
        g_left7_cr_pool[idx].ExceptionFlags = 0x20u;
        g_left7_cr_pool[idx].NumberParameters = 3;
        g_left7_cr_pool[idx].ExceptionInformation[0] = (ULONG_PTR)left7_consolidate_cb;
        g_left7_cr_pool[idx].ExceptionInformation[1] = (ULONG_PTR)depth;
        g_left7_cr_pool[idx].ExceptionInformation[2] = (ULONG_PTR)r;
        resume = r;
        val = (ULONG_PTR)depth;
    }
    if (!resume) return NULL;
    out_args[0] = frame;
    out_args[1] = resume;
    out_args[2] = &g_left7_cr_pool[idx];
    out_args[3] = (void *)val;
    out_args[4] = &g_left7_ctx_pool[idx];
    out_args[5] = NULL;
    return (void *)p_RtlUnwindEx;
}

extern EXCEPTION_DISPOSITION left7_lang_handler(EXCEPTION_RECORD *rec, void *frame, CONTEXT *ctx, DISPATCHER_CONTEXT *dc);
__asm__(
    ".text\n"
    ".globl left7_lang_handler\n"
    ".def left7_lang_handler; .scl 2; .type 32; .endef\n"
    ".seh_proc left7_lang_handler\n"
    "left7_lang_handler:\n"
    "  sub $0x58, %rsp\n  .seh_stackalloc 0x58\n"
    "  .seh_endprologue\n"
    "  lea 0x20(%rsp), %r8\n"
    "  call left7_prep_for_tail\n"
    "  test %rax, %rax\n"
    "  jz .Ll7h_cont\n"
    "  mov 0x20(%rsp), %rcx\n"
    "  mov 0x28(%rsp), %rdx\n"
    "  mov 0x30(%rsp), %r8\n"
    "  mov 0x38(%rsp), %r9\n"
    "  mov 0x40(%rsp), %r10\n"
    "  mov 0x48(%rsp), %r11\n"
    "  add $0x58, %rsp\n"
    "  mov %r10, 0x28(%rsp)\n"
    "  mov %r11, 0x30(%rsp)\n"
    "  jmp *%rax\n"
    ".Ll7h_cont:\n"
    "  mov $1, %eax\n"
    "  add $0x58, %rsp\n"
    "  ret\n"
    ".seh_endproc\n"
);

extern int left7_frame_asm(int depth);
__asm__(
    ".text\n"
    ".globl left7_frame_asm\n"
    ".def left7_frame_asm; .scl 2; .type 32; .endef\n"
    ".seh_proc left7_frame_asm\n"
    "left7_frame_asm:\n"
    "  push %rbx\n  .seh_pushreg %rbx\n"
    "  sub $0x40, %rsp\n  .seh_stackalloc 0x40\n"
    "  .seh_endprologue\n"
    "  mov %ecx, %ebx\n"
    "  mov %rcx, 0x20(%rsp)\n"             /* slot_depth */
    "  lea .Ll7_resume(%rip), %rdx\n"
    "  mov %rdx, 0x28(%rsp)\n"             /* resume */
    "  call left7_raiser_asm\n"
    "  xor %eax, %eax\n"
    "  jmp .Ll7_ret\n"
    ".Ll7_resume:\n"
    "  mov %ebx, %eax\n"
    ".Ll7_ret:\n"
    "  add $0x40, %rsp\n"
    "  pop %rbx\n"
    "  ret\n"
    "  .seh_handler left7_lang_handler, @except\n"
    "  .text\n"
    ".seh_endproc\n"
);

static int left7_level(int depth) { return left7_frame_asm(depth); }

static void test_left7_deep_nested(void)
{
    p_RtlUnwindEx = (rtl_unwind_ex_t)GetProcAddress(GetModuleHandleA("kernel32.dll"), "RtlUnwindEx");
    CHECK(p_RtlUnwindEx != NULL, "RtlUnwindEx missing");
    if (!p_RtlUnwindEx) return;
    g_left7_max_reached = 0;
    g_left7_caught_at_80 = 0;
    g_left7_pool_idx = 0;
    memset((void *)g_left7_raiser_p1, 0, sizeof g_left7_raiser_p1);
    memset((void *)g_left7_raiser_u, 0, sizeof g_left7_raiser_u);
    int r = left7_level(1);
    CHECK(r == 1 && g_left7_max_reached == 80 && g_left7_caught_at_80 == 1 &&
          g_left7_raiser_p1[80] == 1 && g_left7_raiser_u[80] == 1,
          "LEFT-7 80-deep consolidated unwind: r=%d max=%d caught80=%d raiser_p1=%d raiser_u=%d",
          r, g_left7_max_reached, g_left7_caught_at_80, g_left7_raiser_p1[80], g_left7_raiser_u[80]);
}
#endif

/* ================================================================== 7. UNF-10: VEH/VCH parity */
static char g_veh_order[16];
static int g_veh_pos;
static void *g_veh_self_handle;

static LONG CALLBACK veh_a(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != 0xE000A111u) return EXCEPTION_CONTINUE_SEARCH;
    if (g_veh_pos < 15) g_veh_order[g_veh_pos++] = 'A';
    return EXCEPTION_CONTINUE_SEARCH;
}
static LONG CALLBACK veh_b(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != 0xE000A111u) return EXCEPTION_CONTINUE_SEARCH;
    if (g_veh_pos < 15) g_veh_order[g_veh_pos++] = 'B';
    if (g_veh_self_handle) {
        ULONG r = RemoveVectoredExceptionHandler(g_veh_self_handle);
        CHECK(r == 1, "UNF-10 self-remove ret=%lu", r);
        g_veh_self_handle = NULL;
    }
    return EXCEPTION_CONTINUE_EXECUTION;
}
static LONG CALLBACK vch_c(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != 0xE000A111u) return EXCEPTION_CONTINUE_SEARCH;
    if (g_veh_pos < 15) g_veh_order[g_veh_pos++] = 'C';
    return EXCEPTION_CONTINUE_SEARCH;
}
static LONG CALLBACK veh_exit_thread(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode == 0xE000A222u) ExitThread(77);
    return EXCEPTION_CONTINUE_SEARCH;
}
static DWORD WINAPI veh_exit_worker(void *arg)
{
    (void)arg;
    RaiseException(0xE000A222u, 0, 0, NULL);
    return 1;
}

static void test_unf10_veh_parity(void)
{
    void *hb = AddVectoredExceptionHandler(0, veh_b);
    void *ha = AddVectoredExceptionHandler(1, veh_a); /* first=1 -> before B */
    void *hc = AddVectoredContinueHandler(1, vch_c);
    CHECK(ha && hb && hc, "UNF-10 add VEH/VCH failed");
    g_veh_self_handle = hb;
    g_veh_pos = 0;
    memset(g_veh_order, 0, sizeof g_veh_order);
    RaiseException(0xE000A111u, 0, 0, NULL);
    CHECK(strcmp(g_veh_order, "ABC") == 0, "UNF-10 order got '%s' want 'ABC'", g_veh_order);
    CHECK(RemoveVectoredExceptionHandler(hb) == 0, "UNF-10 double-remove must return 0");
    CHECK(RemoveVectoredExceptionHandler(ha) == 1, "UNF-10 remove A failed");
    CHECK(RemoveVectoredContinueHandler(hc) == 1, "UNF-10 remove VCH failed");

    /* ExitThread inside VEH: handle stays removable cleanly (v->leaked parity) */
    void *he = AddVectoredExceptionHandler(1, veh_exit_thread);
    CHECK(he != NULL, "UNF-10 add exit VEH failed");
    HANDLE th = CreateThread(NULL, 0, veh_exit_worker, NULL, 0, NULL);
    DWORD ec = 0;
    CHECK(th && WaitForSingleObject(th, 5000) == WAIT_OBJECT_0 && GetExitCodeThread(th, &ec) && ec == 77,
          "UNF-10 ExitThread in VEH ec=%lu", ec);
    if (th) CloseHandle(th);
    CHECK(RemoveVectoredExceptionHandler(he) == 1, "UNF-10 remove after ExitThread failed");
}

/* ================================================================== 8. FINALS-DENUVO-LOG-1: PAGE_NOACCESS callback */
static BYTE *g_denuvo_stub;
static volatile int g_denuvo_hits;
static LONG CALLBACK denuvo_cb_veh(EXCEPTION_POINTERS *ep)
{
    if (!g_denuvo_stub) return EXCEPTION_CONTINUE_SEARCH;
    const EXCEPTION_RECORD *r = ep->ExceptionRecord;
    if (r->ExceptionCode == EXCEPTION_ACCESS_VIOLATION && r->NumberParameters >= 2 &&
        r->ExceptionInformation[0] == 8 && r->ExceptionInformation[1] == (ULONG_PTR)g_denuvo_stub) {
        DWORD oldp = 0;
        g_denuvo_hits++;
        VirtualProtect(g_denuvo_stub, 0x1000, PAGE_EXECUTE_READ, &oldp);
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static int run_denuvo_cb_child(void)
{
    void (__cdecl *p_qsort)(void *, size_t, size_t, int (__cdecl *)(const void *, const void *)) =
        (void *)GetProcAddress(GetModuleHandleA("msvcrt.dll"), "qsort");
    if (!p_qsort) return 2;
    BYTE *stub = (BYTE *)VirtualAlloc(NULL, 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!stub) return 3;
    /* xor eax, eax; ret (valid on both x64 and i386 cdecl comparator) */
    stub[0] = 0x31; stub[1] = 0xC0; stub[2] = 0xC3;
    DWORD oldp = 0;
    if (!VirtualProtect(stub, 0x1000, PAGE_NOACCESS, &oldp)) return 4;
    g_denuvo_stub = stub;
    g_denuvo_hits = 0;
    void *vh = AddVectoredExceptionHandler(1, denuvo_cb_veh);
    int arr[2] = { 2, 1 };
    p_qsort(arr, 2, sizeof(int), (int (__cdecl *)(const void *, const void *))stub);
    RemoveVectoredExceptionHandler(vh);
    g_denuvo_stub = NULL;
    VirtualFree(stub, 0, MEM_RELEASE);
    return g_denuvo_hits == 1 ? 0 : 5;
}

static void test_finals_denuvo_noaccess_cb(void)
{
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    HANDLE rd = NULL, wr = NULL;
    CHECK(CreatePipe(&rd, &wr, &sa, 0), "FINALS-DENUVO-LOG-1 CreatePipe failed");
    if (!rd || !wr) return;
    SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);

    char exe[MAX_PATH], cmd[MAX_PATH + 32];
    GetModuleFileNameA(NULL, exe, sizeof exe);
    snprintf(cmd, sizeof cmd, "\"%s\" --denuvo-cb", exe);

    STARTUPINFOA si;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
    si.hStdOutput = GetStdHandle(STD_OUTPUT_HANDLE);
    si.hStdError = wr;
    PROCESS_INFORMATION pi;
    memset(&pi, 0, sizeof pi);
    BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);
    CloseHandle(wr);
    CHECK(ok, "FINALS-DENUVO-LOG-1 CreateProcess failed err=%lu", GetLastError());
    if (ok) {
        char errbuf[2048];
        DWORD total = 0, got = 0;
        while (total + 1 < sizeof errbuf && ReadFile(rd, errbuf + total, sizeof errbuf - 1 - total, &got, NULL) && got > 0)
            total += got;
        errbuf[total] = '\0';
        CHECK(WaitForSingleObject(pi.hProcess, 5000) == WAIT_OBJECT_0, "FINALS-DENUVO-LOG-1 child timed out");
        DWORD ec = 99;
        GetExitCodeProcess(pi.hProcess, &ec);
        CHECK(ec == 0, "FINALS-DENUVO-LOG-1 child exit=%lu", ec);
        CHECK(strstr(errbuf, "host fault:") == NULL,
              "FINALS-DENUVO-LOG-1 unexpected stderr spam: %s", errbuf);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    CloseHandle(rd);
}

int main(int argc, char **argv)
{
    if (argc > 1 && strcmp(argv[1], "--denuvo-cb") == 0)
        return run_denuvo_cb_child();

    test_exc2_4_xstate();
    test_th2_builtin_guard();
#ifndef __x86_64__
    test_w19_147_int80();
#endif
    test_se6b_nested_guard();
    test_crtn14_crt_guard();
#ifdef __x86_64__
    test_left7_deep_nested();
#endif
    test_unf10_veh_parity();
    test_finals_denuvo_noaccess_cb();

    if (g_fails) {
        printf("TEST_SEH_AVX512_1440 FAIL (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_SEH_AVX512_1440 OK\n");
    return 0;
}
