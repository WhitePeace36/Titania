/*
 * Hunt 66 Perf Wave 2 (H66-PRF-05, H66-PRF-06) regression test:
 *   1. H66-PRF-05:
 *      - GetWriteWatch / NtGetWriteWatch / ResetWriteWatch (ww_bounds_may_overlap 0-spill)
 *      - RegEnumValueW / RegEnumValueA (out_ok<T> 0-spill)
 *      - RtlInsertEntryHashTable / RtlRemoveEntryHashTable / RtlLookupEntryHashTable (ht_list_insert_before 0-spill)
 *      - RtlValidRelativeSecurityDescriptor (rel_sd_check_acl / acl_snap_ok 0-spill)
 *   2. H66-PRF-06:
 *      - SetTimer / SetCoalescableTimer / KillTimer (tt_thread_has_teb_ms + WINAPI timer_{set,kill}_q 0-spill)
 *      - tt_user32::foreign / tt_xwin_query / tt_xwin_owner (IsWindowVisible/Enabled/Iconic/Zoomed on invalid & valid HWNDs)
 *      - DrawFocusRect / InvertRect / FrameRect / FillRgn / PaintRgn / InvertRgn / FrameRgn (shared-lock 0-spill + fallback)
 *   All calls verify x86_64 XMM6-15 callee-saved register preservation.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

static int g_fails;
#define CHECK(c, ...) do { if (!(c)) { g_fails++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } } while (0)

#ifdef __x86_64__
static __attribute__((noinline)) int run_check_xmm(void (*fn)(void *), void *ctx, uint64_t tag)
{
    uint64_t want[2] = { tag, ~tag ^ 0xA5A55A5AF00DFACEULL };
    uint64_t got[20];
    uint64_t *gp = got;
    const uint64_t *wp = want;
    void (*fp)(void *) = fn;
    void *cp = ctx;
    __asm__ volatile(
        "movdqu (%2), %%xmm6\n\t"
        "movdqu (%2), %%xmm7\n\t"
        "movdqu (%2), %%xmm8\n\t"
        "movdqu (%2), %%xmm9\n\t"
        "movdqu (%2), %%xmm10\n\t"
        "movdqu (%2), %%xmm11\n\t"
        "movdqu (%2), %%xmm12\n\t"
        "movdqu (%2), %%xmm13\n\t"
        "movdqu (%2), %%xmm14\n\t"
        "movdqu (%2), %%xmm15\n\t"
        "sub $32, %%rsp\n\t"
        "mov %1, %%rcx\n\t"
        "call *%0\n\t"
        "add $32, %%rsp\n\t"
        "movdqu %%xmm6,    0(%3)\n\t"
        "movdqu %%xmm7,   16(%3)\n\t"
        "movdqu %%xmm8,   32(%3)\n\t"
        "movdqu %%xmm9,   48(%3)\n\t"
        "movdqu %%xmm10,  64(%3)\n\t"
        "movdqu %%xmm11,  80(%3)\n\t"
        "movdqu %%xmm12,  96(%3)\n\t"
        "movdqu %%xmm13, 112(%3)\n\t"
        "movdqu %%xmm14, 128(%3)\n\t"
        "movdqu %%xmm15, 144(%3)\n\t"
        : "+r"(fp), "+r"(cp), "+r"(wp), "+r"(gp)
        :
        : "rax", "rcx", "rdx", "r8", "r9", "r10", "r11", "memory",
          "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5",
          "xmm6", "xmm7", "xmm8", "xmm9", "xmm10", "xmm11", "xmm12", "xmm13", "xmm14", "xmm15");
    for (int i = 0; i < 10; i++)
        if (got[2 * i] != want[0] || got[2 * i + 1] != want[1]) return 0;
    return 1;
}
#else
static int run_check_xmm(void (*fn)(void *), void *ctx, uint64_t tag)
{
    (void)tag;
    fn(ctx);
    return 1;
}
#endif

/* ---------------- 1. WriteWatch (GetWriteWatch / NtGetWriteWatch) ---------------- */
typedef LONG (WINAPI *pfn_NtGetWriteWatch)(HANDLE, ULONG, void *, SIZE_T, void **, ULONG_PTR *, ULONG *);

typedef struct WwCtx {
    pfn_NtGetWriteWatch nt_get;
    void *base;
    void *plain;
    UINT r1, r2, r3, r_bad;
    LONG nt_r;
    ULONG_PTR c1, c2, c3, c_nt, c_bad;
    ULONG g1, g2, g3, g_nt, g_bad;
    void *addrs1[8], *addrs2[8], *addrs3[8], *addrs_nt[8], *addrs_bad[4];
} WwCtx;

static void ww_call(void *p)
{
    WwCtx *c = (WwCtx *)p;
    c->c1 = 8; c->g1 = 0;
    c->r1 = GetWriteWatch(0, c->base, 8192, c->addrs1, &c->c1, &c->g1);
    c->c_nt = 8; c->g_nt = 0;
    c->nt_r = c->nt_get ? c->nt_get((HANDLE)(LONG_PTR)-1, 0, c->base, 8192, c->addrs_nt, &c->c_nt, &c->g_nt) : 0;
    c->c2 = 8; c->g2 = 0;
    c->r2 = GetWriteWatch(WRITE_WATCH_FLAG_RESET, c->base, 8192, c->addrs2, &c->c2, &c->g2);
    c->c3 = 8; c->g3 = 0;
    c->r3 = GetWriteWatch(0, c->base, 8192, c->addrs3, &c->c3, &c->g3);
    c->c_bad = 4; c->g_bad = 0;
    c->r_bad = GetWriteWatch(0, c->plain, 4096, c->addrs_bad, &c->c_bad, &c->g_bad);
}

static void test_writewatch(void)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    void *mem = VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT | MEM_WRITE_WATCH, PAGE_READWRITE);
    void *plain = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(mem != NULL && plain != NULL, "VirtualAlloc failed");
    if (!mem || !plain) {
        if (mem) VirtualFree(mem, 0, MEM_RELEASE);
        if (plain) VirtualFree(plain, 0, MEM_RELEASE);
        return;
    }
    ((volatile BYTE *)mem)[0] = 0x42;

    WwCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.nt_get = ntdll ? (pfn_NtGetWriteWatch)GetProcAddress(ntdll, "NtGetWriteWatch") : NULL;
    ctx.base = mem;
    ctx.plain = plain;
    CHECK(run_check_xmm(ww_call, &ctx, 0x1111222233334444ULL), "WriteWatch clobbered XMM6-15");
    CHECK(ctx.r1 == 0 && ctx.c1 == 1 && ctx.addrs1[0] == mem && ctx.g1 == 4096,
          "GetWriteWatch r=%u c=%lu g=%lu", ctx.r1, (unsigned long)ctx.c1, (unsigned long)ctx.g1);
    CHECK(ctx.nt_r == 0 && ctx.c_nt == 1 && ctx.addrs_nt[0] == mem && ctx.g_nt == 4096,
          "NtGetWriteWatch st=0x%lx c=%lu", (unsigned long)ctx.nt_r, (unsigned long)ctx.c_nt);
    CHECK(ctx.r2 == 0 && ctx.c2 == 1 && ctx.addrs2[0] == mem, "GetWriteWatch RESET failed");
    CHECK(ctx.r3 == 0 && ctx.c3 == 0, "GetWriteWatch after RESET c=%lu", (unsigned long)ctx.c3);
    CHECK(ctx.r_bad == (UINT)-1, "GetWriteWatch on non-WW memory unexpectedly succeeded");

    VirtualFree(plain, 0, MEM_RELEASE);
    VirtualFree(mem, 0, MEM_RELEASE);
}

/* ---------------- 2. RegEnumValueW / RegEnumValueA ---------------- */
typedef struct RegCtx {
    HKEY key;
    LONG rw0, rw1, rw2, rw_bad;
    LONG ra0, ra1, ra2, ra_null_opt;
    WCHAR wname0[64], wname1[64];
    char aname0[64], aname1[64];
    DWORD wt0, wt1, at0, at1;
} RegCtx;

static void reg_call(void *p)
{
    RegCtx *c = (RegCtx *)p;
    DWORD wn = 64, wl = 0, dummy = 1;
    BYTE buf[64];
    wl = sizeof(buf);
    c->rw0 = RegEnumValueW(c->key, 0, c->wname0, &wn, NULL, &c->wt0, buf, &wl);
    wn = 64; wl = sizeof(buf);
    c->rw1 = RegEnumValueW(c->key, 1, c->wname1, &wn, NULL, &c->wt1, buf, &wl);
    wn = 64;
    c->rw2 = RegEnumValueW(c->key, 2, c->wname1, &wn, NULL, NULL, NULL, NULL);
    wn = 64;
    c->rw_bad = RegEnumValueW(c->key, 0, c->wname0, &wn, &dummy, NULL, NULL, NULL);

    DWORD an = 64, al = sizeof(buf);
    c->ra0 = RegEnumValueA(c->key, 0, c->aname0, &an, NULL, &c->at0, buf, &al);
    an = 64; al = sizeof(buf);
    c->ra1 = RegEnumValueA(c->key, 1, c->aname1, &an, NULL, &c->at1, buf, &al);
    an = 64;
    c->ra2 = RegEnumValueA(c->key, 2, c->aname1, &an, NULL, NULL, NULL, NULL);
    an = 64;
    c->ra_null_opt = RegEnumValueA(c->key, 0, c->aname0, &an, NULL, NULL, NULL, NULL);
}

static void test_registry(void)
{
    const char *sub = "Software\\TitaniaTest_h66_p1_perf2_1440";
    HKEY k = NULL;
    DWORD disp = 0;
    LONG rc = RegCreateKeyExA(HKEY_CURRENT_USER, sub, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, &disp);
    CHECK(rc == ERROR_SUCCESS && k != NULL, "RegCreateKeyExA failed: %ld", rc);
    if (rc != ERROR_SUCCESS || !k) return;

    DWORD dv = 0x12345678u;
    const char *sv = "hello";
    CHECK(RegSetValueExA(k, "ValDword", 0, REG_DWORD, (const BYTE *)&dv, sizeof(dv)) == ERROR_SUCCESS, "SetVal1");
    CHECK(RegSetValueExA(k, "ValStr", 0, REG_SZ, (const BYTE *)sv, (DWORD)strlen(sv) + 1) == ERROR_SUCCESS, "SetVal2");

    RegCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.key = k;
    CHECK(run_check_xmm(reg_call, &ctx, 0x2222333344445555ULL), "RegEnumValueW/A clobbered XMM6-15");
    CHECK(ctx.rw0 == ERROR_SUCCESS && ctx.rw1 == ERROR_SUCCESS && ctx.rw2 == ERROR_NO_MORE_ITEMS,
          "RegEnumValueW rc=%ld,%ld,%ld", ctx.rw0, ctx.rw1, ctx.rw2);
    CHECK(ctx.rw_bad == ERROR_INVALID_PARAMETER, "RegEnumValueW reserved rc=%ld", ctx.rw_bad);
    CHECK(ctx.ra0 == ERROR_SUCCESS && ctx.ra1 == ERROR_SUCCESS && ctx.ra2 == ERROR_NO_MORE_ITEMS,
          "RegEnumValueA rc=%ld,%ld,%ld", ctx.ra0, ctx.ra1, ctx.ra2);
    CHECK(ctx.ra_null_opt == ERROR_SUCCESS, "RegEnumValueA opt-NULL rc=%ld", ctx.ra_null_opt);

    RegCloseKey(k);
    RegDeleteKeyA(HKEY_CURRENT_USER, sub);
}

/* ---------------- 3. RtlInsertEntryHashTable ---------------- */
typedef struct HT_ENTRY_T {
    LIST_ENTRY Linkage;
    ULONG_PTR Signature;
} HT_ENTRY_T;

typedef struct HT_CONTEXT_T {
    LIST_ENTRY *ChainHead;
    LIST_ENTRY *PrevLinkage;
    ULONG_PTR Signature;
} HT_CONTEXT_T;

typedef struct HT_TABLE_T {
    ULONG Flags;
    ULONG Shift;
    ULONG TableSize;
    ULONG Pivot;
    ULONG DivisorMask;
    ULONG NumEntries;
    ULONG NonEmptyBuckets;
    ULONG NumEnumerators;
    void *Directory;
} HT_TABLE_T;

typedef BOOLEAN (WINAPI *pfn_RtlCreateHashTable)(HT_TABLE_T **, ULONG, ULONG);
typedef void    (WINAPI *pfn_RtlDeleteHashTable)(HT_TABLE_T *);
typedef BOOLEAN (WINAPI *pfn_RtlInsertEntryHashTable)(HT_TABLE_T *, HT_ENTRY_T *, ULONG_PTR, HT_CONTEXT_T *);
typedef BOOLEAN (WINAPI *pfn_RtlRemoveEntryHashTable)(HT_TABLE_T *, HT_ENTRY_T *, HT_CONTEXT_T *);
typedef HT_ENTRY_T *(WINAPI *pfn_RtlLookupEntryHashTable)(HT_TABLE_T *, ULONG_PTR, HT_CONTEXT_T *);

typedef struct HtCtx {
    pfn_RtlInsertEntryHashTable ins;
    pfn_RtlRemoveEntryHashTable rem;
    pfn_RtlLookupEntryHashTable lkp;
    HT_TABLE_T *ht;
    HT_ENTRY_T e1, e2;
    BOOLEAN ok_i1, ok_i2, ok_null, ok_r1, ok_r2;
    HT_ENTRY_T *f1, *f2;
    ULONG n_after_ins, n_after_rem;
} HtCtx;

static void ht_call(void *p)
{
    HtCtx *c = (HtCtx *)p;
    c->ok_i1 = c->ins(c->ht, &c->e1, 0x101u, NULL);
    HT_CONTEXT_T hctx;
    memset(&hctx, 0, sizeof(hctx));
    (void)c->lkp(c->ht, 0x202u, &hctx);
    c->ok_i2 = c->ins(c->ht, &c->e2, 0x202u, &hctx);
    c->ok_null = c->ins(NULL, &c->e1, 0x303u, NULL);
    c->n_after_ins = c->ht->NumEntries;
    c->f1 = c->lkp(c->ht, 0x101u, NULL);
    c->f2 = c->lkp(c->ht, 0x202u, NULL);
    c->ok_r1 = c->rem(c->ht, &c->e1, NULL);
    c->ok_r2 = c->rem(c->ht, &c->e2, NULL);
    c->n_after_rem = c->ht->NumEntries;
}

static void test_hashtable(void)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    pfn_RtlCreateHashTable create_ht = (pfn_RtlCreateHashTable)GetProcAddress(ntdll, "RtlCreateHashTable");
    pfn_RtlDeleteHashTable delete_ht = (pfn_RtlDeleteHashTable)GetProcAddress(ntdll, "RtlDeleteHashTable");
    pfn_RtlInsertEntryHashTable ins_ht = (pfn_RtlInsertEntryHashTable)GetProcAddress(ntdll, "RtlInsertEntryHashTable");
    pfn_RtlRemoveEntryHashTable rem_ht = (pfn_RtlRemoveEntryHashTable)GetProcAddress(ntdll, "RtlRemoveEntryHashTable");
    pfn_RtlLookupEntryHashTable lkp_ht = (pfn_RtlLookupEntryHashTable)GetProcAddress(ntdll, "RtlLookupEntryHashTable");
    CHECK(create_ht && delete_ht && ins_ht && rem_ht && lkp_ht, "Rtl*HashTable exports missing");
    if (!create_ht || !delete_ht || !ins_ht || !rem_ht || !lkp_ht) return;

    HT_TABLE_T *ht = NULL;
    CHECK(create_ht(&ht, 0, 0) && ht != NULL, "RtlCreateHashTable failed");
    if (!ht) return;

    HtCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.ins = ins_ht;
    ctx.rem = rem_ht;
    ctx.lkp = lkp_ht;
    ctx.ht = ht;
    CHECK(run_check_xmm(ht_call, &ctx, 0x3333444455556666ULL), "RtlInsertEntryHashTable clobbered XMM6-15");
    CHECK(ctx.ok_i1 && ctx.ok_i2 && !ctx.ok_null, "insert results: %d,%d,%d", ctx.ok_i1, ctx.ok_i2, ctx.ok_null);
    CHECK(ctx.n_after_ins == 2 && ctx.f1 == &ctx.e1 && ctx.f2 == &ctx.e2, "lookup/count mismatch");
    CHECK(ctx.ok_r1 && ctx.ok_r2 && ctx.n_after_rem == 0, "remove mismatch");

    delete_ht(ht);
}

/* ---------------- 4. RtlValidRelativeSecurityDescriptor ---------------- */
typedef BOOLEAN (WINAPI *pfn_RtlValidRelativeSecurityDescriptor)(const void *, ULONG, DWORD);

typedef struct SdCtx {
    pfn_RtlValidRelativeSecurityDescriptor fn;
    const void *sd_full;
    ULONG sd_full_len;
    const void *sd_min;
    ULONG sd_min_len;
    const void *sd_bad_acl;
    ULONG sd_bad_acl_len;
    BOOLEAN r_full, r_min, r_need_owner, r_trunc, r_bad_acl;
} SdCtx;

static void sd_call(void *p)
{
    SdCtx *c = (SdCtx *)p;
    c->r_full = c->fn(c->sd_full, c->sd_full_len, OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION);
    c->r_min = c->fn(c->sd_min, c->sd_min_len, 0);
    c->r_need_owner = c->fn(c->sd_min, c->sd_min_len, OWNER_SECURITY_INFORMATION);
    c->r_trunc = c->fn(c->sd_full, 12, 0);
    c->r_bad_acl = c->fn(c->sd_bad_acl, c->sd_bad_acl_len, 0);
}

static void test_rel_sd(void)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    pfn_RtlValidRelativeSecurityDescriptor fn =
        (pfn_RtlValidRelativeSecurityDescriptor)GetProcAddress(ntdll, "RtlValidRelativeSecurityDescriptor");
    CHECK(fn != NULL, "RtlValidRelativeSecurityDescriptor missing");
    if (!fn) return;

    BYTE abs_buf[SECURITY_DESCRIPTOR_MIN_LENGTH];
    PSECURITY_DESCRIPTOR abs_sd = (PSECURITY_DESCRIPTOR)abs_buf;
    CHECK(InitializeSecurityDescriptor(abs_sd, SECURITY_DESCRIPTOR_REVISION), "InitSD");

    SID_IDENTIFIER_AUTHORITY world_auth = SECURITY_WORLD_SID_AUTHORITY;
    PSID world_sid = NULL;
    CHECK(AllocateAndInitializeSid(&world_auth, 1, SECURITY_WORLD_RID, 0, 0, 0, 0, 0, 0, 0, &world_sid), "AllocSid");

    BYTE acl_buf[128];
    PACL dacl = (PACL)acl_buf;
    CHECK(InitializeAcl(dacl, sizeof(acl_buf), ACL_REVISION), "InitAcl");
    CHECK(AddAccessAllowedAce(dacl, ACL_REVISION, GENERIC_ALL, world_sid), "AddAce");

    BYTE min_rel[128];
    DWORD min_len = sizeof(min_rel);
    CHECK(MakeSelfRelativeSD(abs_sd, min_rel, &min_len), "MakeSelfRelativeSD min");

    CHECK(SetSecurityDescriptorOwner(abs_sd, world_sid, FALSE), "SetOwner");
    CHECK(SetSecurityDescriptorGroup(abs_sd, world_sid, FALSE), "SetGroup");
    CHECK(SetSecurityDescriptorDacl(abs_sd, TRUE, dacl, FALSE), "SetDacl");

    BYTE full_rel[512];
    DWORD full_len = sizeof(full_rel);
    CHECK(MakeSelfRelativeSD(abs_sd, full_rel, &full_len), "MakeSelfRelativeSD full");

    BYTE bad_rel[512];
    memcpy(bad_rel, full_rel, full_len);
    /* Corrupt the DACL header AclRevision to 0 (invalid) at its offset */
    DWORD dacl_off = 0;
    memcpy(&dacl_off, bad_rel + 16, sizeof(DWORD));
    if (dacl_off && dacl_off < full_len) bad_rel[dacl_off] = 0;

    SdCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.fn = fn;
    ctx.sd_full = full_rel;
    ctx.sd_full_len = full_len;
    ctx.sd_min = min_rel;
    ctx.sd_min_len = min_len;
    ctx.sd_bad_acl = bad_rel;
    ctx.sd_bad_acl_len = full_len;
    CHECK(run_check_xmm(sd_call, &ctx, 0x4444555566667777ULL), "RtlValidRelativeSecurityDescriptor clobbered XMM6-15");
    CHECK(ctx.r_full == TRUE, "full relative SD should be valid");
    CHECK(ctx.r_min == TRUE, "minimal relative SD should be valid");
    CHECK(ctx.r_need_owner == FALSE, "missing owner with OWNER_SECURITY_INFORMATION must fail");
    CHECK(ctx.r_trunc == FALSE, "truncated relative SD must fail");
    CHECK(ctx.r_bad_acl == FALSE, "corrupt DACL relative SD must fail");

    if (world_sid) FreeSid(world_sid);
}

/* ---------------- 5. SetTimer / SetCoalescableTimer / KillTimer + foreign ---------------- */
typedef UINT_PTR (WINAPI *pfn_SetCoalescableTimer)(HWND, UINT_PTR, UINT, TIMERPROC, ULONG);

typedef struct TimerCtx {
    pfn_SetCoalescableTimer set_coal;
    HWND hwnd;
    UINT_PTR t_win, t_win_upd, t_thr, t_coal_ok, t_coal_bad;
    BOOL k_win1, k_win2, k_thr, k_coal;
    DWORD err_coal_bad;
    BOOL vis_bad, ena_bad, ico_bad, zoo_bad, vis_ok;
} TimerCtx;

static void timer_foreign_call(void *p)
{
    TimerCtx *c = (TimerCtx *)p;
    c->t_win = SetTimer(c->hwnd, 42, 50, NULL);
    c->t_win_upd = SetTimer(c->hwnd, 42, 100, NULL);
    c->k_win1 = KillTimer(c->hwnd, 42);
    c->k_win2 = KillTimer(c->hwnd, 42);

    c->t_thr = SetTimer(NULL, 0, 50, NULL);
    c->k_thr = c->t_thr ? KillTimer(NULL, c->t_thr) : FALSE;

    if (c->set_coal) {
        c->t_coal_ok = c->set_coal(c->hwnd, 77, 50, NULL, 10);
        c->k_coal = c->t_coal_ok ? KillTimer(c->hwnd, 77) : FALSE;
        SetLastError(0);
        c->t_coal_bad = c->set_coal(c->hwnd, 78, 50, NULL, 0x7FFFFFF6u);
        c->err_coal_bad = GetLastError();
    }

    HWND bogus = (HWND)(uintptr_t)0x0001BEEFu;
    c->vis_bad = IsWindowVisible(bogus);
    c->ena_bad = IsWindowEnabled(bogus);
    c->ico_bad = IsIconic(bogus);
    c->zoo_bad = IsZoomed(bogus);
    c->vis_ok = IsWindowEnabled(c->hwnd);
}

static void test_timers_and_foreign(void)
{
    HMODULE u32 = GetModuleHandleA("user32.dll");
    HWND hwnd = CreateWindowExA(0, "STATIC", "h66_timer", 0, 0, 0, 10, 10, HWND_MESSAGE, NULL, NULL, NULL);
    CHECK(hwnd != NULL, "CreateWindowExA HWND_MESSAGE failed: %lu", GetLastError());
    if (!hwnd) return;

    TimerCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.set_coal = u32 ? (pfn_SetCoalescableTimer)GetProcAddress(u32, "SetCoalescableTimer") : NULL;
    ctx.hwnd = hwnd;
    CHECK(run_check_xmm(timer_foreign_call, &ctx, 0x5555666677778888ULL), "SetTimer/KillTimer/foreign clobbered XMM6-15");
    CHECK(ctx.t_win == 42 && ctx.t_win_upd == 42 && ctx.k_win1 && !ctx.k_win2,
          "window timer: t=%lu/%lu k=%d/%d", (unsigned long)ctx.t_win, (unsigned long)ctx.t_win_upd, ctx.k_win1, ctx.k_win2);
    CHECK(ctx.t_thr != 0 && ctx.k_thr, "thread timer: t=%lu k=%d", (unsigned long)ctx.t_thr, ctx.k_thr);
    if (ctx.set_coal) {
        CHECK(ctx.t_coal_ok == 77 && ctx.k_coal, "SetCoalescableTimer ok failed");
        CHECK(ctx.t_coal_bad == 0 && ctx.err_coal_bad == ERROR_INVALID_PARAMETER,
              "SetCoalescableTimer bad tol: r=%lu err=%lu", (unsigned long)ctx.t_coal_bad, ctx.err_coal_bad);
    }
    CHECK(!ctx.vis_bad && !ctx.ena_bad && !ctx.ico_bad && !ctx.zoo_bad && ctx.vis_ok,
          "foreign/window checks failed: %d,%d,%d,%d,%d", ctx.vis_bad, ctx.ena_bad, ctx.ico_bad, ctx.zoo_bad, ctx.vis_ok);

    DestroyWindow(hwnd);
}

/* ---------------- 6. GDI Blit/Region 0-spill exports ---------------- */
typedef struct GdiCtx {
    HDC dc;
    HBRUSH br_red, br_blue, br_sys;
    HRGN rgn;
    int r_frame_ok, r_frame_inv, r_frame_sys;
    BOOL r_inv_rect, r_focus1, r_focus2;
    BOOL r_fill_rgn, r_paint_rgn, r_inv_rgn, r_frame_rgn, r_frame_rgn_bad;
    BOOL r_bad_dc_inv, r_bad_dc_focus, r_bad_dc_fillrgn;
} GdiCtx;

static void gdi_call(void *p)
{
    GdiCtx *c = (GdiCtx *)p;
    RECT r1 = { 2, 2, 14, 14 };
    RECT r_inv = { 10, 10, 4, 4 };
    RECT r_focus = { 16, 2, 28, 14 };
    RECT r_sys = { 16, 16, 28, 28 };

    c->r_frame_ok = FrameRect(c->dc, &r1, c->br_red);
    c->r_frame_inv = FrameRect(c->dc, &r_inv, c->br_red);
    c->r_frame_sys = FrameRect(c->dc, &r_sys, c->br_sys);
    c->r_inv_rect = InvertRect(c->dc, &r1);
    c->r_focus1 = DrawFocusRect(c->dc, &r_focus);
    c->r_focus2 = DrawFocusRect(c->dc, &r_focus);

    c->r_fill_rgn = FillRgn(c->dc, c->rgn, c->br_red);
    HGDIOBJ old = SelectObject(c->dc, c->br_blue);
    c->r_paint_rgn = PaintRgn(c->dc, c->rgn);
    SelectObject(c->dc, old);
    c->r_inv_rgn = InvertRgn(c->dc, c->rgn);
    c->r_frame_rgn = FrameRgn(c->dc, c->rgn, c->br_sys, 2, 2);
    c->r_frame_rgn_bad = FrameRgn(c->dc, c->rgn, c->br_red, 0, 2);

    HDC bad = (HDC)(uintptr_t)0x0001DEADu;
    c->r_bad_dc_inv = InvertRect(bad, &r1);
    c->r_bad_dc_focus = DrawFocusRect(bad, &r1);
    c->r_bad_dc_fillrgn = FillRgn(bad, c->rgn, c->br_red);
}

static void test_gdi_blit(void)
{
    HDC dc = CreateCompatibleDC(NULL);
    CHECK(dc != NULL, "CreateCompatibleDC failed");
    if (!dc) return;

    BITMAPINFO bmi;
    memset(&bmi, 0, sizeof(bmi));
    bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bmi.bmiHeader.biWidth = 32;
    bmi.bmiHeader.biHeight = -32; /* top-down */
    bmi.bmiHeader.biPlanes = 1;
    bmi.bmiHeader.biBitCount = 32;
    bmi.bmiHeader.biCompression = BI_RGB;

    uint32_t *bits = NULL;
    HBITMAP bmp = CreateDIBSection(dc, &bmi, DIB_RGB_COLORS, (void **)&bits, NULL, 0);
    CHECK(bmp != NULL && bits != NULL, "CreateDIBSection failed");
    if (!bmp || !bits) {
        DeleteDC(dc);
        return;
    }
    memset(bits, 0, 32 * 32 * 4);
    HGDIOBJ old_bmp = SelectObject(dc, bmp);

    HBRUSH br_red = CreateSolidBrush(RGB(255, 0, 0));
    HBRUSH br_blue = CreateSolidBrush(RGB(0, 0, 255));
    HRGN rgn = CreateRectRgn(2, 18, 12, 28);

    GdiCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.dc = dc;
    ctx.br_red = br_red;
    ctx.br_blue = br_blue;
    ctx.br_sys = (HBRUSH)(uintptr_t)(COLOR_WINDOW + 1);
    ctx.rgn = rgn;
    CHECK(run_check_xmm(gdi_call, &ctx, 0x6666777788889999ULL), "GDI blit/rgn calls clobbered XMM6-15");
    CHECK(ctx.r_frame_ok == 1 && ctx.r_frame_inv == 0 && ctx.r_frame_sys == 1,
          "FrameRect: ok=%d inv=%d sys=%d", ctx.r_frame_ok, ctx.r_frame_inv, ctx.r_frame_sys);
    CHECK(ctx.r_inv_rect && ctx.r_focus1 && ctx.r_focus2, "InvertRect/DrawFocusRect failed");
    CHECK(ctx.r_fill_rgn && ctx.r_paint_rgn && ctx.r_inv_rgn && ctx.r_frame_rgn && !ctx.r_frame_rgn_bad,
          "Rgn calls: fill=%d paint=%d inv=%d frame=%d bad=%d",
          ctx.r_fill_rgn, ctx.r_paint_rgn, ctx.r_inv_rgn, ctx.r_frame_rgn, ctx.r_frame_rgn_bad);
    CHECK(!ctx.r_bad_dc_inv && !ctx.r_bad_dc_focus && !ctx.r_bad_dc_fillrgn, "bad HDC calls should fail");

    /* Verify pixels:
     * (2,2) was FrameRect red (0x00FF0000 in 32bpp BGRX -> 0x00FF0000) then InvertRect -> 0x0000FFFF (mask 0xFFFFFF)
     * (6,6) interior of r1 was 0 then InvertRect -> 0x00FFFFFF
     * (16,2) DrawFocusRect twice -> back to 0
     * (6,22) interior of rgn (2..12,18..28): PaintRgn blue (0x000000FF) then InvertRgn -> 0x00FFFF00 (not touched by 2px FrameRgn)
     */
    CHECK((bits[2 * 32 + 2] & 0x00FFFFFFu) == 0x0000FFFFu, "pixel (2,2) = 0x%08x", bits[2 * 32 + 2]);
    CHECK((bits[6 * 32 + 6] & 0x00FFFFFFu) == 0x00FFFFFFu, "pixel (6,6) = 0x%08x", bits[6 * 32 + 6]);
    CHECK((bits[2 * 32 + 16] & 0x00FFFFFFu) == 0x00000000u, "pixel (16,2) = 0x%08x", bits[2 * 32 + 16]);
    CHECK((bits[22 * 32 + 6] & 0x00FFFFFFu) == 0x00FFFF00u, "pixel (6,22) = 0x%08x", bits[22 * 32 + 6]);

    DeleteObject(rgn);
    DeleteObject(br_blue);
    DeleteObject(br_red);
    SelectObject(dc, old_bmp);
    DeleteObject(bmp);
    DeleteDC(dc);
}

int main(void)
{
    test_writewatch();
    test_registry();
    test_hashtable();
    test_rel_sd();
    test_timers_and_foreign();
    test_gdi_blit();
    if (g_fails) {
        printf("TEST_H66_P1_PERF2_1440 FAILED (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_H66_P1_PERF2_1440 OK\n");
    return 0;
}
