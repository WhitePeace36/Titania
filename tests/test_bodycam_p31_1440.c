/*
 * Dual-arch regression test for Bodycam Pass 31 (w1440-bodycam-p31):
 *  1. Dynamic TEB+0x328 (frame_size) stepping in __wine_unix_call_dispatcher and nested
 *     __wine_syscall_dispatcher calls: live TEB+0x378 delta equals *(uint32_t*)(teb + 0x328)
 *     (0x400 on AVX, 0x300 on non-AVX), zero overlap into [0x300, frame_size) of the outer
 *     syscall_frame, exact NTSTATUS return preservation, and live VEH/SEH unwind safety.
 *  2. Contiguous 128 KiB RW main TEB/PEB block [0x7FFC0000, 0x7FFE0000) in EOS mode
 *     (0x7FFC0000 TEB64, 0x7FFC2000..0x7FFDEFFF accessible RW without fault, 0x7FFDF000 PEB),
 *     with worker thread TEBs strictly below 0x7FFC0000 (never overlapping [0x7FFC0000, 0x7FFE0000)).
 *  3. syscall_frame XSAVE FPU defaults on main & worker threads (ControlWord == 0x037f,
 *     MxCsr == 0x1f80, MxCsr_Mask == 0xffff).
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

#ifdef _WIN64
typedef LONG (WINAPI *udisp_t)(uint64_t, unsigned int, void *);
typedef LONG (__attribute__((sysv_abi)) *sysv_ucall_t)(void *);

struct ucall_step_ctx {
    udisp_t disp;
    sysv_ucall_t *tbl;
    uintptr_t sframe0;
    uint32_t frame_sz;
    uintptr_t sframe1;
    uintptr_t sframe2;
    uintptr_t sp1;
    uintptr_t sp2;
    LONG inner_ret;
    LONG nt_ret;
    int nested_called;
};

__attribute__((sysv_abi, noinline))
static LONG p31_ucall_inner(void *arg)
{
    struct ucall_step_ctx *c = (struct ucall_step_ctx *)arg;
    uint8_t *teb = NULL;
    __asm__ volatile("movq %%gs:0x30, %0" : "=r"(teb));
    c->sframe2 = teb ? *(const uintptr_t *)(teb + 0x378) : 0;
    c->sp2 = (uintptr_t)&teb;
    c->nested_called = 1;
    return (LONG)0x14403132u;
}

__attribute__((sysv_abi, noinline))
static LONG p31_ucall_outer(void *arg)
{
    struct ucall_step_ctx *c = (struct ucall_step_ctx *)arg;
    uint8_t *teb = NULL;
    __asm__ volatile("movq %%gs:0x30, %0" : "=r"(teb));
    c->sframe1 = teb ? *(const uintptr_t *)(teb + 0x378) : 0;
    c->sp1 = (uintptr_t)&teb;
    /* Nested unixcall + nested NT syscall from inside unixcall (exercises both step paths). */
    c->inner_ret = c->disp((uint64_t)(uintptr_t)c->tbl, 1u, c);
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef LONG (WINAPI *nt_close_t)(HANDLE);
    nt_close_t pClose = nt ? (nt_close_t)(void *)GetProcAddress(nt, "NtClose") : NULL;
    c->nt_ret = pClose ? pClose((HANDLE)(uintptr_t)0xdead0u) : 0;
    return (LONG)0x14403131u;
}

static volatile LONG g_veh_hits = 0;
static LONG CALLBACK p31_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != EXCEPTION_BREAKPOINT) return EXCEPTION_CONTINUE_SEARCH;
    g_veh_hits++;
    ep->ContextRecord->Rip++;
    return EXCEPTION_CONTINUE_EXECUTION;
}

__attribute__((sysv_abi, noinline))
static LONG p31_ucall_veh(void *arg)
{
    (void)arg;
    __asm__ volatile("int3" ::: "memory");
    return (LONG)0x14403133u;
}

struct worker_p31_info {
    HANDLE ready_ev;
    HANDLE go_ev;
    uintptr_t teb;
    uint16_t fcw;
    uint32_t mxcsr;
    uint32_t mxmask;
};

static DWORD WINAPI worker_p31_proc(LPVOID arg)
{
    struct worker_p31_info *w = (struct worker_p31_info *)arg;
    uint8_t *teb = NULL;
    __asm__ volatile("movq %%gs:0x30, %0" : "=r"(teb));
    if (teb) {
        w->teb = (uintptr_t)teb;
        const uint8_t *wf = *(const uint8_t *const *)(teb + 0x378);
        if (wf) {
            memcpy(&w->fcw, wf + 0xc0, 2);
            memcpy(&w->mxcsr, wf + 0xd8, 4);
            memcpy(&w->mxmask, wf + 0xdc, 4);
        }
    }
    if (w->ready_ev) SetEvent(w->ready_ev);
    if (w->go_ev) WaitForSingleObject(w->go_ev, 10000);
    return 0;
}

static void check_x64_p31(HMODULE nt, int is_eos)
{
    uint8_t *teb = NULL;
    __asm__ volatile("movq %%gs:0x30, %0" : "=r"(teb));
    CHECK(teb != NULL, "TEB is NULL");
    if (!teb) return;

    /* 1. XSAVE FPU control words on main thread syscall_frame */
    uint8_t *sframe0 = *(uint8_t **)(teb + 0x378);
    uint32_t frame_sz = *(const uint32_t *)(teb + 0x328);
    CHECK(sframe0 != NULL && (frame_sz == 0x300u || frame_sz == 0x400u),
          "main syscall_frame=%p frame_sz=%#x invalid", (void *)sframe0, (unsigned)frame_sz);
    if (sframe0) {
        uint16_t fcw = 0;
        uint32_t mxcsr = 0, mxmask = 0;
        memcpy(&fcw, sframe0 + 0xc0, 2);
        memcpy(&mxcsr, sframe0 + 0xd8, 4);
        memcpy(&mxmask, sframe0 + 0xdc, 4);
        CHECK(fcw == 0x037fu && mxcsr == 0x1f80u && mxmask == 0xffffu,
              "main syscall_frame XSAVE defaults wrong: fcw=%#x mxcsr=%#x mxmask=%#x",
              (unsigned)fcw, (unsigned)mxcsr, (unsigned)mxmask);
    }

    /* 2. Dynamic TEB+0x328 stepping in __wine_unix_call_dispatcher + nested NT syscall + YMM canary + VEH */
    if (is_eos && sframe0) {
        udisp_t *p_ud = (udisp_t *)(void *)GetProcAddress(nt, "__wine_unix_call_dispatcher");
        CHECK(p_ud && *p_ud, "missing __wine_unix_call_dispatcher");
        if (p_ud && *p_ud) {
            uint8_t saved_tail[0x100];
            size_t tail_len = (frame_sz > 0x300u && frame_sz <= 0x400u) ? (size_t)(frame_sz - 0x300u) : 0u;
            if (tail_len) {
                memcpy(saved_tail, sframe0 + 0x300, tail_len);
                memset(sframe0 + 0x300, 0xA5, tail_len);
            }
            sysv_ucall_t tbl[3] = { p31_ucall_outer, p31_ucall_inner, p31_ucall_veh };
            struct ucall_step_ctx ctx;
            memset(&ctx, 0, sizeof ctx);
            ctx.disp = *p_ud;
            ctx.tbl = tbl;
            ctx.sframe0 = (uintptr_t)sframe0;
            ctx.frame_sz = frame_sz;
            LONG ret = (*p_ud)((uint64_t)(uintptr_t)tbl, 0u, &ctx);
            uintptr_t sframe_after = *(const uintptr_t *)(teb + 0x378);
            int canary_ok = 1;
            if (tail_len) {
                for (size_t i = 0; i < tail_len; i++) {
                    if (sframe0[0x300 + i] != 0xA5u) { canary_ok = 0; break; }
                }
                memcpy(sframe0 + 0x300, saved_tail, tail_len);
            }
            CHECK(ret == (LONG)0x14403131u, "outer unixcall NTSTATUS clobbered: got %#lx", (unsigned long)ret);
            CHECK(ctx.nested_called == 1 && ctx.inner_ret == (LONG)0x14403132u,
                  "inner unixcall NTSTATUS clobbered: called=%d got %#lx", ctx.nested_called, (unsigned long)ctx.inner_ret);
            CHECK(ctx.nt_ret == (LONG)0xC0000008u, "nested NtClose inside unixcall got %#lx", (unsigned long)ctx.nt_ret);
            CHECK(ctx.sframe1 == ctx.sframe0 - frame_sz,
                  "outer unixcall TEB+0x378=%p expected %p (delta=%#lx want %#x)",
                  (void *)ctx.sframe1, (void *)(ctx.sframe0 - frame_sz),
                  (unsigned long)(ctx.sframe0 - ctx.sframe1), (unsigned)frame_sz);
            CHECK(ctx.sframe2 == ctx.sframe1 - frame_sz,
                  "inner unixcall TEB+0x378=%p expected %p (delta=%#lx want %#x)",
                  (void *)ctx.sframe2, (void *)(ctx.sframe1 - frame_sz),
                  (unsigned long)(ctx.sframe1 - ctx.sframe2), (unsigned)frame_sz);
            CHECK(ctx.sp1 <= ctx.sframe1 && ctx.sp2 <= ctx.sframe2,
                  "unixcall live rsp overlapped outer frame: sp1=%p sf1=%p sp2=%p sf2=%p",
                  (void *)ctx.sp1, (void *)ctx.sframe1, (void *)ctx.sp2, (void *)ctx.sframe2);
            CHECK(sframe_after == ctx.sframe0, "TEB+0x378 not restored: %p vs %p", (void *)sframe_after, (void *)ctx.sframe0);
            CHECK(canary_ok == 1, "outer syscall_frame [0x300, %#x) YMM canary overwritten", (unsigned)frame_sz);

            /* VEH exception inside unixcall exercises dynamic frame step in seh.cpp + unixlib.cpp */
            void *vh = AddVectoredExceptionHandler(1, p31_veh);
            g_veh_hits = 0;
            LONG vret = (*p_ud)((uint64_t)(uintptr_t)tbl, 2u, NULL);
            RemoveVectoredExceptionHandler(vh);
            CHECK(g_veh_hits == 1 && vret == (LONG)0x14403133u && *(const uintptr_t *)(teb + 0x378) == ctx.sframe0,
                  "VEH inside unixcall failed: hits=%ld ret=%#lx sf=%p",
                  (long)g_veh_hits, (unsigned long)vret, *(void **)(teb + 0x378));

            /* Corrupt/unaligned/out-of-range TEB+0x328 values must safely fall back to 0x300 */
            static const uint32_t bad_fsz[] = { 0u, 0x100u, 0x301u, 0x2000u, 0x80000000u };
            for (size_t bi = 0; bi < sizeof(bad_fsz) / sizeof(bad_fsz[0]); bi++) {
                *(volatile uint32_t *)(teb + 0x328) = bad_fsz[bi];
                struct ucall_step_ctx bctx;
                memset(&bctx, 0, sizeof bctx);
                bctx.disp = *p_ud;
                bctx.tbl = tbl;
                bctx.sframe0 = (uintptr_t)sframe0;
                LONG bret = (*p_ud)((uint64_t)(uintptr_t)tbl, 0u, &bctx);
                *(volatile uint32_t *)(teb + 0x328) = frame_sz;
                CHECK(bret == (LONG)0x14403131u && bctx.inner_ret == (LONG)0x14403132u &&
                      bctx.nt_ret == (LONG)0xC0000008u &&
                      bctx.sframe1 == bctx.sframe0 - 0x300u && bctx.sframe2 == bctx.sframe1 - 0x300u &&
                      *(const uintptr_t *)(teb + 0x378) == bctx.sframe0,
                      "bad TEB+0x328=%#x fallback failed: ret=%#lx sf1=%p sf2=%p",
                      (unsigned)bad_fsz[bi], (unsigned long)bret, (void *)bctx.sframe1, (void *)bctx.sframe2);
            }
        }
    }

    /* 3. Contiguous 128 KiB RW [0x7FFC0000, 0x7FFE0000) in EOS mode + worker TEBs < 0x7FFC0000 */
    if (is_eos) {
        uint8_t *peb = *(uint8_t **)(teb + 0x60);
        CHECK((uintptr_t)teb == 0x7FFC0000ull && (uintptr_t)peb == 0x7FFDF000ull,
              "EOS main TEB=%p PEB=%p expected 0x7FFC0000 / 0x7FFDF000", (void *)teb, (void *)peb);
        MEMORY_BASIC_INFORMATION mbi;
        memset(&mbi, 0, sizeof mbi);
        SIZE_T q = VirtualQuery((void *)(uintptr_t)0x7FFC0000ull, &mbi, sizeof mbi);
        CHECK(q == sizeof mbi && mbi.State == MEM_COMMIT && (mbi.Protect & PAGE_READWRITE) != 0 &&
              (uintptr_t)mbi.BaseAddress <= 0x7FFC0000ull &&
              (uintptr_t)mbi.BaseAddress + mbi.RegionSize >= 0x7FFE0000ull,
              "128 KiB main TEB/PEB VQ failed: base=%p size=%#zx state=%#lx prot=%#lx",
              mbi.BaseAddress, (size_t)mbi.RegionSize, (unsigned long)mbi.State, (unsigned long)mbi.Protect);
        /* Touch every page across [0x7FFC2000, 0x7FFDF000) (previously 116 KiB PROT_NONE hole) */
        for (uintptr_t pg = 0x7FFC2000ull; pg < 0x7FFDF000ull; pg += 0x1000ull) {
            volatile uint32_t *cell = (volatile uint32_t *)pg;
            uint32_t orig = *cell;
            uint32_t pat = (uint32_t)(0x31000000u ^ (pg >> 12));
            *cell = pat;
            CHECK(*cell == pat, "page %p not writable in [0x7FFC0000, 0x7FFE0000)", (void *)pg);
            *cell = orig;
        }
    }

    /* Spawn 8 concurrent workers: verify worker XSAVE defaults and (in EOS) TEBs strictly < 0x7FFC0000 */
    {
        enum { NW = 8 };
        HANDLE th[NW] = {};
        HANDLE ready[NW] = {};
        HANDLE go = CreateEventA(NULL, TRUE, FALSE, NULL);
        struct worker_p31_info wi[NW];
        memset(wi, 0, sizeof wi);
        for (int i = 0; i < NW; i++) {
            ready[i] = CreateEventA(NULL, TRUE, FALSE, NULL);
            wi[i].ready_ev = ready[i];
            wi[i].go_ev = go;
            th[i] = CreateThread(NULL, 0, worker_p31_proc, &wi[i], 0, NULL);
            CHECK(th[i] != NULL, "CreateThread[%d] failed", i);
        }
        WaitForMultipleObjects(NW, ready, TRUE, 10000);
        if (go) SetEvent(go);
        for (int i = 0; i < NW; i++) {
            if (th[i]) { WaitForSingleObject(th[i], 10000); CloseHandle(th[i]); }
            if (ready[i]) CloseHandle(ready[i]);
            CHECK(wi[i].teb != 0 && wi[i].teb != (uintptr_t)teb, "worker[%d] teb=%p invalid", i, (void *)wi[i].teb);
            CHECK(wi[i].fcw == 0x037fu && wi[i].mxcsr == 0x1f80u && wi[i].mxmask == 0xffffu,
                  "worker[%d] XSAVE defaults wrong: fcw=%#x mxcsr=%#x mxmask=%#x",
                  i, (unsigned)wi[i].fcw, (unsigned)wi[i].mxcsr, (unsigned)wi[i].mxmask);
            if (is_eos) {
                CHECK(wi[i].teb < 0x7FFC0000ull || wi[i].teb >= 0x7FFE0000ull,
                      "worker[%d] teb=%p overlaps [0x7FFC0000, 0x7FFE0000)", i, (void *)wi[i].teb);
                CHECK(wi[i].teb >= 0x7FDE0000ull && wi[i].teb < 0x7FFC0000ull,
                      "worker[%d] teb=%p not in [0x7FDE0000, 0x7FFC0000)", i, (void *)wi[i].teb);
            }
            for (int j = 0; j < i; j++)
                CHECK(wi[i].teb != wi[j].teb, "worker[%d] and worker[%d] share TEB %p", i, j, (void *)wi[i].teb);
        }
        if (go) CloseHandle(go);
    }
}
#else
static void check_i386_p31(HMODULE nt)
{
    HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    typedef LONG (NTAPI *nt_close_t)(HANDLE);
    nt_close_t pClose = (nt_close_t)(void *)GetProcAddress(nt, "NtClose");
    CHECK(ev && pClose && pClose(ev) == 0, "i386 NtClose failed");
}
#endif

int main(int argc, char **argv)
{
    int is_eos = (argc > 1 && strcmp(argv[1], "--eos-p31") == 0);
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(nt != NULL, "GetModuleHandleA(ntdll.dll) failed");
    if (nt) {
#ifdef _WIN64
        check_x64_p31(nt, is_eos);
#else
        (void)is_eos;
        check_i386_p31(nt);
#endif
    }
    if (g_fail) {
        fprintf(stderr, "TEST_BODYCAM_P31_1440 FAILED (%d checks)\n", g_fail);
        return 1;
    }
    printf("TEST_BODYCAM_P31_1440 OK\n");
    return 0;
}
