/* Regression tests for H7-B12-SUSP-FUTEX-SEC-APPROVED:
 *   susp_futex   - SUSP-FUTEX-1 (P1): 3-thread pthread_mutex_lock + TerminateThread lost-wakeup deadlock
 *   sec_toctou   - SEC-TOCTOU-1 (P2): known_handle(h) tt::handle(h) fallback TOCTOU in Get/SetKernelObjectSecurity
 *   crtr12       - CRTR-12 (P3): _assert/_wassert writes to program stderr and invokes CRT abort() (SIGABRT + exit 3 / C0000409)
 *   clr42        - CLR-42 (P4): refuse mutating what an active stored block firewall rule covers (hnetcfg + netsh)
 *   log_cap      - log-cap (P3): per-thread 200-line WSASend log cap so a late thread is not blinded
 *   clr25_const2 - CLR-25 & CONST-2 (P2): FWPM_FILTER_FLAG_HAS_PROVIDER_CONTEXT=0x4 and built-in IPsec/SILENT_DROP callouts
 */
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0601
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <initguid.h>
#include <objbase.h>
#include <oleauto.h>
#include <netfw.h>
#include <fwpmu.h>
#include <aclapi.h>
#include <sddl.h>
#include <setjmp.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s (err=%lu)\n", __LINE__, #c, GetLastError()); fflush(stdout); fails++; } } while (0)

/* ---- Helper: run child process capturing stdout & stderr ---- */
static DWORD run_child(const char *cmd, const char *env_extra, char *out_buf, size_t out_cap, char *err_buf, size_t err_cap)
{
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    HANDLE out_r = NULL, out_w = NULL, err_r = NULL, err_w = NULL;
    if (!CreatePipe(&out_r, &out_w, &sa, 0)) return 0xFFFFFFFFu;
    if (!CreatePipe(&err_r, &err_w, &sa, 0)) { CloseHandle(out_r); CloseHandle(out_w); return 0xFFFFFFFFu; }
    SetHandleInformation(out_r, HANDLE_FLAG_INHERIT, 0);
    SetHandleInformation(err_r, HANDLE_FLAG_INHERIT, 0);

    STARTUPINFOA si;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
    si.hStdOutput = out_w;
    si.hStdError = err_w;

    char *env_blk = NULL;
    if (env_extra) {
        LPCH cur = GetEnvironmentStringsA();
        size_t len = 0;
        while (cur && (cur[len] || cur[len + 1])) len++;
        len += 1; /* include last NUL of existing strings */
        size_t extra_len = 0;
        while (env_extra[extra_len] || env_extra[extra_len + 1]) extra_len++;
        env_blk = (char *)malloc(len + extra_len + 2);
        if (env_blk && cur) {
            memcpy(env_blk, cur, len);
            memcpy(env_blk + len, env_extra, extra_len + 2);
        }
        if (cur) FreeEnvironmentStringsA(cur);
    }

    char cmd_mut[1024];
    snprintf(cmd_mut, sizeof cmd_mut, "%s", cmd);
    PROCESS_INFORMATION pi;
    memset(&pi, 0, sizeof pi);
    BOOL ok = CreateProcessA(NULL, cmd_mut, NULL, NULL, TRUE, 0, env_blk, NULL, &si, &pi);
    free(env_blk);
    CloseHandle(out_w);
    CloseHandle(err_w);
    if (!ok) { CloseHandle(out_r); CloseHandle(err_r); return 0xFFFFFFFFu; }

    size_t on = 0, en = 0;
    if (out_buf && out_cap) out_buf[0] = 0;
    if (err_buf && err_cap) err_buf[0] = 0;
    for (;;) {
        DWORD avail = 0, got = 0;
        int did = 0;
        if (PeekNamedPipe(out_r, NULL, 0, NULL, &avail, NULL) && avail) {
            char tmp[512];
            if (ReadFile(out_r, tmp, sizeof tmp, &got, NULL) && got) {
                did = 1;
                if (out_buf && on + 1 < out_cap) {
                    size_t take = got < out_cap - 1 - on ? got : out_cap - 1 - on;
                    memcpy(out_buf + on, tmp, take); on += take; out_buf[on] = 0;
                }
            }
        }
        if (PeekNamedPipe(err_r, NULL, 0, NULL, &avail, NULL) && avail) {
            char tmp[512];
            if (ReadFile(err_r, tmp, sizeof tmp, &got, NULL) && got) {
                did = 1;
                if (err_buf && en + 1 < err_cap) {
                    size_t take = got < err_cap - 1 - en ? got : err_cap - 1 - en;
                    memcpy(err_buf + en, tmp, take); en += take; err_buf[en] = 0;
                }
            }
        }
        if (WaitForSingleObject(pi.hProcess, did ? 0 : 10) == WAIT_OBJECT_0) {
            /* drain remaining pipe data */
            char tmp[512];
            while (ReadFile(out_r, tmp, sizeof tmp, &got, NULL) && got) {
                if (out_buf && on + 1 < out_cap) {
                    size_t take = got < out_cap - 1 - on ? got : out_cap - 1 - on;
                    memcpy(out_buf + on, tmp, take); on += take; out_buf[on] = 0;
                }
            }
            while (ReadFile(err_r, tmp, sizeof tmp, &got, NULL) && got) {
                if (err_buf && en + 1 < err_cap) {
                    size_t take = got < err_cap - 1 - en ? got : err_cap - 1 - en;
                    memcpy(err_buf + en, tmp, take); en += take; err_buf[en] = 0;
                }
            }
            break;
        }
    }
    DWORD ec = 0xFFFFFFFFu;
    GetExitCodeProcess(pi.hProcess, &ec);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    CloseHandle(out_r);
    CloseHandle(err_r);
    return ec;
}

/* ============================================================================
 * 1. SUSP-FUTEX-1 (P1): 3-thread pthread_mutex_lock + TerminateThread deadlock
 * ============================================================================ */
DEFINE_GUID(CLSID_NullRenderer_, 0xc1f400a4, 0x3f08, 0x11d3, 0x9f, 0x0b, 0x00, 0x60, 0x08, 0x03, 0x9e, 0x37);
DEFINE_GUID(IID_IBaseFilter_,    0x56a86895, 0x0ad4, 0x11ce, 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70);

typedef struct IBaseFilter_Mini IBaseFilter_Mini;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IBaseFilter_Mini *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IBaseFilter_Mini *);
    ULONG   (WINAPI *Release)(IBaseFilter_Mini *);
    HRESULT (WINAPI *GetClassID)(IBaseFilter_Mini *, CLSID *);
    HRESULT (WINAPI *Stop)(IBaseFilter_Mini *);
    HRESULT (WINAPI *Pause)(IBaseFilter_Mini *);
    HRESULT (WINAPI *Run)(IBaseFilter_Mini *, LONGLONG);
    HRESULT (WINAPI *GetState)(IBaseFilter_Mini *, DWORD, DWORD *);
    HRESULT (WINAPI *SetSyncSource)(IBaseFilter_Mini *, IUnknown *);
    HRESULT (WINAPI *GetSyncSource)(IBaseFilter_Mini *, IUnknown **);
} IBaseFilter_MiniVtbl;
struct IBaseFilter_Mini { const IBaseFilter_MiniVtbl *lpVtbl; };

typedef struct {
    IBaseFilter_Mini *flt;
    volatile LONG stop;
    volatile LONG iters;
    int mode; /* 0 = SetSyncSource (recursive ScopedLock), 1 = Stop (UnwindLock), 2 = SetEnvironmentVariable (region mutex) */
} ContendCtx;

static DWORD WINAPI contend_worker(LPVOID arg)
{
    ContendCtx *ctx = (ContendCtx *)arg;
    WCHAR val[4096];
    WCHAR big[4096];
    for (int i = 0; i < 4095; i++) big[i] = L'x';
    big[4095] = 0;
    while (!InterlockedCompareExchange(&ctx->stop, 0, 0)) {
        if (ctx->mode == 0) {
            ctx->flt->lpVtbl->SetSyncSource(ctx->flt, NULL);
        } else if (ctx->mode == 1) {
            ctx->flt->lpVtbl->Pause(ctx->flt);
            ctx->flt->lpVtbl->Stop(ctx->flt);
        } else {
            SetEnvironmentVariableW(L"TT_SUSP_FUTEX_TEST", big);
            GetEnvironmentVariableW(L"TT_SUSP_FUTEX_TEST", val, 4096);
        }
        InterlockedIncrement(&ctx->iters);
    }
    return 0;
}

static void run_contend_round(IBaseFilter_Mini *flt, int mode, int rounds, const char *label)
{
    ContendCtx ctx_a = { flt, 0, 0, mode };
    ContendCtx ctx_b = { flt, 0, 0, mode };
    ContendCtx ctx_c = { flt, 0, 0, mode };
    HANDLE ta = CreateThread(NULL, 0, contend_worker, &ctx_a, 0, NULL);
    HANDLE tc = CreateThread(NULL, 0, contend_worker, &ctx_c, 0, NULL);
    CHECK(ta && tc);
    if (!ta || !tc) return;

    int stalled = 0;
    for (int i = 0; i < rounds; i++) {
        HANDLE tb = CreateThread(NULL, 0, contend_worker, &ctx_b, 0, NULL);
        if (!tb) { fails++; break; }
        /* Let B enter contention briefly, then kill B while A & C contend on the same mutex */
        LONG b0 = InterlockedCompareExchange(&ctx_b.iters, 0, 0);
        for (int spin = 0; spin < 400 && InterlockedCompareExchange(&ctx_b.iters, 0, 0) == b0; spin++)
            SwitchToThread();
        TerminateThread(tb, 1);
        WaitForSingleObject(tb, 1000);
        CloseHandle(tb);

        if ((i & 15) == 15) {
            /* Verify C is NOT stranded in FUTEX_WAIT */
            LONG c0 = InterlockedCompareExchange(&ctx_c.iters, 0, 0);
            DWORD t0 = GetTickCount();
            while (InterlockedCompareExchange(&ctx_c.iters, 0, 0) == c0 && GetTickCount() - t0 < 500)
                Sleep(1);
            if (InterlockedCompareExchange(&ctx_c.iters, 0, 0) == c0) {
                printf("FAIL: SUSP-FUTEX-1 (%s) C stranded at round %d (c_iters=%ld, a_iters=%ld)\n",
                       label, i, (long)c0, (long)InterlockedCompareExchange(&ctx_a.iters, 0, 0));
                fflush(stdout);
                stalled = 1;
                fails++;
                break;
            }
        }
    }
    InterlockedExchange(&ctx_a.stop, 1);
    InterlockedExchange(&ctx_c.stop, 1);
    if (!stalled) {
        CHECK(WaitForSingleObject(ta, 1000) == WAIT_OBJECT_0);
        CHECK(WaitForSingleObject(tc, 1000) == WAIT_OBJECT_0);
    } else {
        TerminateThread(ta, 0);
        TerminateThread(tc, 0);
        WaitForSingleObject(ta, 500);
        WaitForSingleObject(tc, 500);
    }
    CloseHandle(ta);
    CloseHandle(tc);
}

static void test_susp_futex(void)
{
    CHECK(SUCCEEDED(CoInitializeEx(NULL, COINIT_MULTITHREADED)));
    IBaseFilter_Mini *flt = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_NullRenderer_, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter_, (void **)&flt);
    CHECK(SUCCEEDED(hr) && flt);
    if (flt) {
        run_contend_round(flt, 1, 200, "recursive_UnwindLock");
        flt->lpVtbl->Release(flt);
    }
    run_contend_round(NULL, 2, 200, "region_mutex");
    CoUninitialize();
}

/* ============================================================================
 * 2. SEC-TOCTOU-1 (P2): known_handle(h) tt::handle(h) fallback TOCTOU
 * ============================================================================ */
typedef struct {
    volatile LONG stop;
    volatile uintptr_t slot;
    volatile LONG seen_ok;
    volatile LONG seen_inv;
    volatile LONG bad_sd;
} SecRaceCtx;

static DWORD WINAPI sec_observer_worker(LPVOID arg)
{
    SecRaceCtx *ctx = (SecRaceCtx *)arg;
    BYTE buf[512];
    while (!InterlockedCompareExchange(&ctx->stop, 0, 0)) {
        HANDLE h = (HANDLE)ctx->slot;
        if (!h) continue;
        DWORD need = 0;
        if (GetKernelObjectSecurity(h, DACL_SECURITY_INFORMATION, buf, sizeof buf, &need)) {
            InterlockedIncrement(&ctx->seen_ok);
            BOOL p = FALSE, df = FALSE;
            PACL d = NULL;
            ACCESS_ALLOWED_ACE *ace = NULL;
            if (!GetSecurityDescriptorDacl(buf, &p, &d, &df) || !p || !d || d->AceCount != 1 ||
                !GetAce(d, 0, (void **)&ace) || !ace || ace->Mask != 0x001F0001u) {
                InterlockedIncrement(&ctx->bad_sd);
            }
        } else {
            InterlockedIncrement(&ctx->seen_inv);
        }
    }
    return 0;
}

typedef struct {
    volatile LONG stop;
    volatile uintptr_t slot;
    PSECURITY_DESCRIPTOR sd;
    volatile LONG cur_idx;
    volatile LONG set_ok[400];
} SecSetRaceCtx;

static DWORD WINAPI sec_setter_worker(LPVOID arg)
{
    SecSetRaceCtx *ctx = (SecSetRaceCtx *)arg;
    while (!InterlockedCompareExchange(&ctx->stop, 0, 0)) {
        LONG idx = InterlockedCompareExchange(&ctx->cur_idx, 0, 0);
        HANDLE h = (HANDLE)ctx->slot;
        if (!h || idx < 0 || idx >= 400) continue;
        if (SetKernelObjectSecurity(h, DACL_SECURITY_INFORMATION, ctx->sd)) {
            if ((HANDLE)ctx->slot == h) InterlockedExchange(&ctx->set_ok[idx], 1);
        }
    }
    return 0;
}

static void test_sec_toctou(void)
{
    /* Build a distinctive custom SD with a single ACE granting only 0x001F0001 (distinct from default 0x001F0003) */
    PSECURITY_DESCRIPTOR custom_sd = NULL;
    CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorA("D:(A;;0x001F0001;;;WD)", SDDL_REVISION_1, &custom_sd, NULL));
    CHECK(custom_sd != NULL);

    /* Probe what the custom SD's DACL looks like via a stable event */
    SECURITY_ATTRIBUTES sa = { sizeof sa, custom_sd, FALSE };
    HANDLE stable = CreateEventW(&sa, TRUE, FALSE, NULL);
    CHECK(stable != NULL);
    BYTE ref_buf[512];
    DWORD ref_need = 0;
    CHECK(GetKernelObjectSecurity(stable, DACL_SECURITY_INFORMATION, ref_buf, sizeof ref_buf, &ref_need));
    BOOL present = FALSE, defaulted = FALSE;
    PACL ref_dacl = NULL;
    CHECK(GetSecurityDescriptorDacl(ref_buf, &present, &ref_dacl, &defaulted) && present && ref_dacl && ref_dacl->AceCount == 1);
    CloseHandle(stable);

    /* Also check pseudo-handles, pseudo-tokens, real token, window station, and closed handle still behave properly */
    {
        BYTE buf[512];
        DWORD need = 0;
        CHECK(GetKernelObjectSecurity(GetCurrentProcess(), DACL_SECURITY_INFORMATION, buf, sizeof buf, &need));
        CHECK(GetKernelObjectSecurity(GetCurrentThread(), DACL_SECURITY_INFORMATION, buf, sizeof buf, &need));
        CHECK(GetKernelObjectSecurity((HANDLE)(LONG_PTR)-4, DACL_SECURITY_INFORMATION, buf, sizeof buf, &need));
        HANDLE tok = NULL;
        CHECK(OpenProcessToken(GetCurrentProcess(), READ_CONTROL, &tok) && tok);
        if (tok) {
            CHECK(GetKernelObjectSecurity(tok, DACL_SECURITY_INFORMATION, buf, sizeof buf, &need));
            CloseHandle(tok);
            SetLastError(0);
            CHECK(!GetKernelObjectSecurity(tok, DACL_SECURITY_INFORMATION, buf, sizeof buf, &need) && GetLastError() == ERROR_INVALID_HANDLE);
        }
        HWINSTA ws = GetProcessWindowStation();
        if (ws) CHECK(GetKernelObjectSecurity((HANDLE)ws, DACL_SECURITY_INFORMATION, buf, sizeof buf, &need));
        SetLastError(0);
        CHECK(!GetKernelObjectSecurity((HANDLE)(LONG_PTR)0x77774, DACL_SECURITY_INFORMATION, buf, sizeof buf, &need) && GetLastError() == ERROR_INVALID_HANDLE);
        SetLastError(0);
        CHECK(!SetKernelObjectSecurity((HANDLE)(LONG_PTR)0x77774, DACL_SECURITY_INFORMATION, custom_sd) && GetLastError() == ERROR_INVALID_HANDLE);
    }

    /* Race GetKernelObjectSecurity against handle publication on predicted stripe slots.
     * Every event created on these slots has a 1-ACE custom DACL (access 0x001F0001).
     * With SEC-TOCTOU-1 (known_handle re-calling tt::handle), when initial r==NULL and known_handle returns true,
     * kobj_sd(NULL, ...) returns a default SD instead of ERROR_INVALID_HANDLE! */
    SecRaceCtx ctx;
    memset(&ctx, 0, sizeof ctx);
    HANDLE obs = CreateThread(NULL, 0, sec_observer_worker, &ctx, 0, NULL);
    CHECK(obs != NULL);

    HANDLE w1 = CreateEventW(&sa, TRUE, FALSE, NULL);
    HANDLE w2 = CreateEventW(&sa, TRUE, FALSE, NULL);
    CHECK(w1 && w2);
    uintptr_t stride = (uintptr_t)w2 - (uintptr_t)w1;
    uintptr_t next_h = (uintptr_t)w2 + stride;
    CloseHandle(w1);
    CloseHandle(w2);

    enum { N_EV = 400 };
    HANDLE opened[N_EV];
    int n = 0;
    for (int i = 0; i < N_EV; i++) {
        while (next_h >= 0x4E00u && next_h < 0x4E40u) next_h += stride;
        ctx.slot = next_h;
        MemoryBarrier();
        HANDLE ev = CreateEventW(&sa, TRUE, FALSE, NULL);
        if (ev) {
            opened[n++] = ev;
            next_h = (uintptr_t)ev + stride;
        }
    }
    InterlockedExchange(&ctx.stop, 1);
    WaitForSingleObject(obs, 2000);
    CloseHandle(obs);
    for (int i = 0; i < n; i++) CloseHandle(opened[i]);

    /* Also race SetKernelObjectSecurity against publication: if SetKernelObjectSecurity returns TRUE on a predicted
     * slot, the created event MUST actually hold the written SD (0x001F0002), never silently dropped with r==NULL! */
    PSECURITY_DESCRIPTOR set_sd = NULL;
    CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorA("D:(A;;0x001F0002;;;WD)", SDDL_REVISION_1, &set_sd, NULL));
    if (set_sd) {
        SecSetRaceCtx sctx;
        memset(&sctx, 0, sizeof sctx);
        sctx.sd = set_sd;
        sctx.cur_idx = -1;
        HANDLE s_thr = CreateThread(NULL, 0, sec_setter_worker, &sctx, 0, NULL);
        CHECK(s_thr != NULL);
        HANDLE s_opened[400];
        int sn = 0;
        HANDLE sw1 = CreateEventW(&sa, TRUE, FALSE, NULL);
        HANDLE sw2 = CreateEventW(&sa, TRUE, FALSE, NULL);
        uintptr_t s_stride = (sw1 && sw2) ? (uintptr_t)sw2 - (uintptr_t)sw1 : 4;
        uintptr_t s_next = sw2 ? (uintptr_t)sw2 + s_stride : 0;
        if (sw1) CloseHandle(sw1);
        if (sw2) CloseHandle(sw2);
        for (int i = 0; i < 400 && s_next; i++) {
            while (s_next >= 0x4E00u && s_next < 0x4E40u) s_next += s_stride;
            sctx.cur_idx = i;
            sctx.slot = s_next;
            MemoryBarrier();
            HANDLE ev = CreateEventW(&sa, TRUE, FALSE, NULL);
            s_opened[sn++] = ev;
            if (ev) s_next = (uintptr_t)ev + s_stride;
        }
        InterlockedExchange(&sctx.stop, 1);
        if (s_thr) { WaitForSingleObject(s_thr, 2000); CloseHandle(s_thr); }
        int dropped = 0, verified = 0;
        for (int i = 0; i < sn; i++) {
            if (s_opened[i] && sctx.set_ok[i]) {
                BYTE b2[512]; DWORD n2 = 0;
                BOOL p2 = FALSE, d2 = FALSE; PACL a2 = NULL; ACCESS_ALLOWED_ACE *ace2 = NULL;
                if (!GetKernelObjectSecurity(s_opened[i], DACL_SECURITY_INFORMATION, b2, sizeof b2, &n2) ||
                    !GetSecurityDescriptorDacl(b2, &p2, &a2, &d2) || !p2 || !a2 || a2->AceCount != 1 ||
                    !GetAce(a2, 0, (void **)&ace2) || !ace2 || ace2->Mask != 0x001F0002u)
                    dropped++;
                else
                    verified++;
            }
            if (s_opened[i]) CloseHandle(s_opened[i]);
        }
        if (dropped) printf("FAIL: SEC-TOCTOU-1 SetKernelObjectSecurity silently dropped %d writes (verified=%d)\n", dropped, verified);
        CHECK(dropped == 0);
        LocalFree(set_sd);
    }
    LocalFree(custom_sd);

    if (ctx.bad_sd)
        printf("FAIL: SEC-TOCTOU-1 observed %ld default/wrong SDs (ok=%ld inv=%ld)\n",
               (long)ctx.bad_sd, (long)ctx.seen_ok, (long)ctx.seen_inv);
    CHECK(ctx.bad_sd == 0);
    CHECK(ctx.seen_ok > 0 && ctx.seen_inv > 0);
}

/* ============================================================================
 * 3. CRTR-12 (P3): _assert / _wassert -> program stderr + CRT abort() (SIGABRT)
 * ============================================================================ */
static jmp_buf g_abrt_jmp;
static volatile int g_abrt_sig;

static void __cdecl abrt_print_handler(int sig)
{
    printf("HANDLER:%d\n", sig);
    fflush(stdout);
}

static void __cdecl abrt_longjmp_handler(int sig)
{
    g_abrt_sig = sig;
    longjmp(g_abrt_jmp, 1);
}

static int run_crtr12_child(const char *mode)
{
    typedef void (__cdecl *assert_t)(const char *, const char *, unsigned);
    typedef void (__cdecl *wassert_t)(const wchar_t *, const wchar_t *, unsigned);
    typedef void (__cdecl *sig_fn_t)(int);
    typedef sig_fn_t (__cdecl *signal_t)(int, sig_fn_t);

    int is_ucrt = strstr(mode, "ucrt") != NULL;
    HMODULE crt = LoadLibraryA(is_ucrt ? "ucrtbase.dll" : "msvcrt.dll");
    if (!crt) return 91;
    signal_t p_signal = (signal_t)GetProcAddress(crt, "signal");
    assert_t p_assert = (assert_t)GetProcAddress(crt, "_assert");
    wassert_t p_wassert = (wassert_t)GetProcAddress(crt, "_wassert");
    if (!p_signal || !p_assert || !p_wassert) return 92;

    if (!strcmp(mode, "child_msvcrt_assert")) {
        p_signal(SIGABRT, abrt_print_handler);
        p_assert("a == b", "f.c", 1);
        return 93;
    }
    if (!strcmp(mode, "child_msvcrt_wassert")) {
        p_signal(SIGABRT, abrt_print_handler);
        p_wassert(L"x != y", L"w.c", 42);
        return 93;
    }
    if (!strcmp(mode, "child_msvcrt_nohandler")) {
        p_assert("z == 0", "nh.c", 9);
        return 93;
    }
    if (!strcmp(mode, "child_ucrt_assert")) {
        p_signal(SIGABRT, abrt_print_handler);
        p_assert("a == b", "f.c", 1);
        return 93;
    }
    if (!strcmp(mode, "child_ucrt_wassert")) {
        p_signal(SIGABRT, abrt_print_handler);
        p_wassert(L"u == v", L"u.c", 77);
        return 93;
    }
    if (!strcmp(mode, "child_msvcrt_longjmp")) {
        p_signal(SIGABRT, abrt_longjmp_handler);
        if (setjmp(g_abrt_jmp) == 0) {
            p_assert("lj == 1", "lj.c", 7);
            return 94;
        }
        printf("LONGJMP:%d\n", g_abrt_sig);
        fflush(stdout);
        return 0;
    }
    return 95;
}

static void test_crtr12(const char *exe)
{
    char cmd[1024], out[1024], err[1024];

    snprintf(cmd, sizeof cmd, "\"%s\" child_msvcrt_assert", exe);
    DWORD ec = run_child(cmd, NULL, out, sizeof out, err, sizeof err);
    CHECK(ec == 3u);
    CHECK(strstr(out, "HANDLER:22") != NULL);
    CHECK(strstr(err, "Assertion failed: a == b, file f.c, line 1") != NULL);

    snprintf(cmd, sizeof cmd, "\"%s\" child_msvcrt_wassert", exe);
    ec = run_child(cmd, NULL, out, sizeof out, err, sizeof err);
    CHECK(ec == 3u);
    CHECK(strstr(out, "HANDLER:22") != NULL);
    CHECK(strstr(err, "Assertion failed: x != y, file w.c, line 42") != NULL);

    snprintf(cmd, sizeof cmd, "\"%s\" child_msvcrt_nohandler", exe);
    ec = run_child(cmd, NULL, out, sizeof out, err, sizeof err);
    CHECK(ec == 3u);
    CHECK(strstr(err, "Assertion failed: z == 0, file nh.c, line 9") != NULL);

    snprintf(cmd, sizeof cmd, "\"%s\" child_ucrt_assert", exe);
    ec = run_child(cmd, NULL, out, sizeof out, err, sizeof err);
    CHECK(ec == 0xC0000409u);
    CHECK(strstr(out, "HANDLER:22") != NULL);
    CHECK(strstr(err, "Assertion failed: a == b, file f.c, line 1") != NULL);

    snprintf(cmd, sizeof cmd, "\"%s\" child_ucrt_wassert", exe);
    ec = run_child(cmd, NULL, out, sizeof out, err, sizeof err);
    CHECK(ec == 0xC0000409u);
    CHECK(strstr(out, "HANDLER:22") != NULL);
    CHECK(strstr(err, "Assertion failed: u == v, file u.c, line 77") != NULL);

    snprintf(cmd, sizeof cmd, "\"%s\" child_msvcrt_longjmp", exe);
    ec = run_child(cmd, NULL, out, sizeof out, err, sizeof err);
    CHECK(ec == 0u);
    CHECK(strstr(out, "LONGJMP:22") != NULL);
    CHECK(strstr(err, "Assertion failed: lj == 1, file lj.c, line 7") != NULL);
}

/* ============================================================================
 * 4. CLR-42 (P4): refuse mutating what an active stored block rule covers
 * ============================================================================ */
static void seed_fw_rule(const WCHAR *val_name, const WCHAR *data)
{
    HKEY k = NULL;
    DWORD disp = 0;
    LONG e = RegCreateKeyExW(HKEY_LOCAL_MACHINE,
                             L"SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\FirewallRules",
                             0, NULL, 0, KEY_WRITE, NULL, &k, &disp);
    CHECK(e == 0 && k);
    if (k) {
        CHECK(RegSetValueExW(k, val_name, 0, REG_SZ, (const BYTE *)data, (DWORD)((wcslen(data) + 1) * sizeof(WCHAR))) == 0);
        RegCloseKey(k);
    }
}

static void delete_fw_rule_val(const WCHAR *val_name)
{
    HKEY k = NULL;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
                      L"SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\FirewallRules",
                      0, KEY_WRITE, &k) == 0 && k) {
        RegDeleteValueW(k, val_name);
        RegCloseKey(k);
    }
}

static int run_clr42_hnetcfg_child(void)
{
    static const WCHAR rule_str[] =
        L"v2.30|Action=Block|Active=TRUE|Dir=In|Protocol=6|LPort=42001|App=C:\\old.exe|Name=Clr42Block|";
    seed_fw_rule(L"{CLR42-HNETCFG-TEST}", rule_str);

    CHECK(SUCCEEDED(CoInitializeEx(NULL, COINIT_MULTITHREADED)));
    INetFwPolicy2 *p2 = NULL;
    INetFwRules *rules = NULL;
    INetFwRule *r = NULL;
    const HRESULT refused = HRESULT_FROM_WIN32(ERROR_NOT_SUPPORTED);

    CHECK(CoCreateInstance(&CLSID_NetFwPolicy2, NULL, CLSCTX_INPROC_SERVER, &IID_INetFwPolicy2, (void **)&p2) == S_OK && p2);
    if (p2) CHECK(INetFwPolicy2_get_Rules(p2, &rules) == S_OK && rules);
    BSTR bname = SysAllocString(L"Clr42Block");
    if (rules) CHECK(INetFwRules_Item(rules, bname, &r) == S_OK && r);
    if (r) {
        NET_FW_ACTION act = NET_FW_ACTION_MAX;
        VARIANT_BOOL on = VARIANT_FALSE;
        BSTR s = NULL;
        CHECK(INetFwRule_get_Action(r, &act) == S_OK && act == NET_FW_ACTION_BLOCK);
        CHECK(INetFwRule_get_Enabled(r, &on) == S_OK && on == VARIANT_TRUE);

        /* Mutating what an active stored block rule covers MUST fail with 0x80070032 and change nothing */
        BSTR b_app = SysAllocString(L"C:\\new.exe");
        BSTR b_port = SysAllocString(L"42002");
        BSTR b_ip = SysAllocString(L"1.2.3.4");
        BSTR b_svc = SysAllocString(L"MySvc");
        BSTR b_if = SysAllocString(L"Lan");
        BSTR b_desc = SysAllocString(L"renamed desc");

        CHECK(INetFwRule_put_ApplicationName(r, b_app) == refused);
        CHECK(INetFwRule_put_ServiceName(r, b_svc) == refused);
        CHECK(INetFwRule_put_Protocol(r, NET_FW_IP_PROTOCOL_UDP) == refused);
        CHECK(INetFwRule_put_LocalPorts(r, b_port) == refused);
        CHECK(INetFwRule_put_RemotePorts(r, b_port) == refused);
        CHECK(INetFwRule_put_LocalAddresses(r, b_ip) == refused);
        CHECK(INetFwRule_put_RemoteAddresses(r, b_ip) == refused);
        CHECK(INetFwRule_put_Direction(r, NET_FW_RULE_DIR_OUT) == refused);
        CHECK(INetFwRule_put_Profiles(r, NET_FW_PROFILE2_PUBLIC) == refused);
        CHECK(INetFwRule_put_InterfaceTypes(r, b_if) == refused);
        CHECK(INetFwRule_put_EdgeTraversal(r, VARIANT_TRUE) == refused);

        /* Invalid arguments still return E_INVALIDARG first */
        CHECK(INetFwRule_put_Protocol(r, 999) == E_INVALIDARG);
        CHECK(INetFwRule_put_Profiles(r, 0) == E_INVALIDARG);
        CHECK(INetFwRule_put_Direction(r, (NET_FW_RULE_DIRECTION)99) == E_INVALIDARG);

        /* Original covered values remain untouched */
        CHECK(INetFwRule_get_ApplicationName(r, &s) == S_OK && s && !wcscmp(s, L"C:\\old.exe")); SysFreeString(s); s = NULL;
        CHECK(INetFwRule_get_LocalPorts(r, &s) == S_OK && s && !wcscmp(s, L"42001")); SysFreeString(s); s = NULL;

        /* Metadata, disabling, switching to allow, and deleting still work */
        CHECK(INetFwRule_put_Description(r, b_desc) == S_OK);
        CHECK(INetFwRule_put_Enabled(r, VARIANT_FALSE) == S_OK);
        CHECK(INetFwRule_get_Enabled(r, &on) == S_OK && on == VARIANT_FALSE);
        CHECK(INetFwRule_put_Enabled(r, VARIANT_TRUE) == refused);
        CHECK(INetFwRule_put_Action(r, NET_FW_ACTION_ALLOW) == S_OK);
        CHECK(INetFwRules_Remove(rules, bname) == S_OK);

        SysFreeString(b_app); SysFreeString(b_port); SysFreeString(b_ip);
        SysFreeString(b_svc); SysFreeString(b_if); SysFreeString(b_desc);
        INetFwRule_Release(r);
    }
    SysFreeString(bname);
    if (rules) INetFwRules_Release(rules);
    if (p2) INetFwPolicy2_Release(p2);
    delete_fw_rule_val(L"{CLR42-HNETCFG-TEST}");
    CoUninitialize();
    return fails ? 1 : 0;
}

static void test_clr42(const char *exe)
{
    /* Run hnetcfg part in a fresh subprocess so FwState::ensure_loaded reads our seeded active block rule */
    char cmd[1024], out[2048], err[512];
    snprintf(cmd, sizeof cmd, "\"%s\" child_clr42_hnetcfg", exe);
    DWORD ec = run_child(cmd, NULL, out, sizeof out, err, sizeof err);
    if (ec != 0) printf("child_clr42_hnetcfg output:\n%s\n", out);
    CHECK(ec == 0);

    /* netsh part: seed active block rule and verify coverage mutations are refused */
    static const WCHAR netsh_rule[] =
        L"v2.30|Action=Block|Active=TRUE|Dir=In|Protocol=6|LPort=42010|App=C:\\old2.exe|Name=Clr42Netsh|";
    seed_fw_rule(L"{CLR42-NETSH-TEST}", netsh_rule);

    static const char *const refused_cmds[] = {
        "C:\\windows\\system32\\netsh.exe advfirewall firewall set rule name=Clr42Netsh new localport=42011",
        "C:\\windows\\system32\\netsh.exe advfirewall firewall set rule name=Clr42Netsh new program=C:\\new2.exe",
        "C:\\windows\\system32\\netsh.exe advfirewall firewall set rule name=Clr42Netsh new remoteip=1.2.3.4",
        "C:\\windows\\system32\\netsh.exe advfirewall firewall set rule name=Clr42Netsh new profile=public",
        "C:\\windows\\system32\\netsh.exe advfirewall firewall set rule name=Clr42Netsh new dir=out",
        "C:\\windows\\system32\\netsh.exe advfirewall firewall set rule name=Clr42Netsh new protocol=udp",
    };
    for (size_t i = 0; i < sizeof refused_cmds / sizeof refused_cmds[0]; i++) {
        ec = run_child(refused_cmds[i], NULL, out, sizeof out, err, sizeof err);
        CHECK(ec == 1u && strstr(out, "The request is not supported.") != NULL);
    }
    /* Verify original rule untouched via show */
    ec = run_child("C:\\windows\\system32\\netsh.exe advfirewall firewall show rule name=Clr42Netsh verbose", NULL, out, sizeof out, err, sizeof err);
    CHECK(ec == 0u && strstr(out, "42010") != NULL && strstr(out, "C:\\old2.exe") != NULL);
    /* Description, disable, and delete still work */
    ec = run_child("C:\\windows\\system32\\netsh.exe advfirewall firewall set rule name=Clr42Netsh new description=safe", NULL, out, sizeof out, err, sizeof err);
    CHECK(ec == 0u);
    ec = run_child("C:\\windows\\system32\\netsh.exe advfirewall firewall set rule name=Clr42Netsh new enable=no", NULL, out, sizeof out, err, sizeof err);
    CHECK(ec == 0u);
    ec = run_child("C:\\windows\\system32\\netsh.exe advfirewall firewall delete rule name=Clr42Netsh", NULL, out, sizeof out, err, sizeof err);
    CHECK(ec == 0u);
    delete_fw_rule_val(L"{CLR42-NETSH-TEST}");
}

/* ============================================================================
 * 5. log-cap (P3): per-thread 200-line WSASend log cap
 * ============================================================================ */
typedef struct {
    SOCKET s;
    struct sockaddr_in dst;
    int count;
    DWORD payload_len;
} SendWorkerArg;

static DWORD WINAPI log_cap_sender(LPVOID arg)
{
    SendWorkerArg *a = (SendWorkerArg *)arg;
    char buf[32];
    memset(buf, 'A', sizeof buf);
    WSABUF wb = { a->payload_len, buf };
    for (int i = 0; i < a->count; i++) {
        DWORD sent = 0;
        WSASendTo(a->s, &wb, 1, &sent, 0, (struct sockaddr *)&a->dst, sizeof a->dst, NULL, NULL);
    }
    return 0;
}

static int run_log_cap_child(void)
{
    WSADATA wd;
    if (WSAStartup(MAKEWORD(2, 2), &wd) != 0) return 10;
    SOCKET s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (s == INVALID_SOCKET) return 11;
    struct sockaddr_in sin;
    memset(&sin, 0, sizeof sin);
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sin.sin_port = 0;
    if (bind(s, (struct sockaddr *)&sin, sizeof sin) != 0) return 12;
    int slen = sizeof sin;
    getsockname(s, (struct sockaddr *)&sin, &slen);

    /* Thread 1 burns past its 200-line WSASend cap (payload 11 bytes) */
    SendWorkerArg a1 = { s, sin, 225, 11 };
    HANDLE t1 = CreateThread(NULL, 0, log_cap_sender, &a1, 0, NULL);
    if (!t1) return 13;
    WaitForSingleObject(t1, 5000);
    CloseHandle(t1);

    /* Late Thread 2 sends 5 datagrams with distinct payload 17 bytes: MUST be logged! */
    SendWorkerArg a2 = { s, sin, 5, 17 };
    HANDLE t2 = CreateThread(NULL, 0, log_cap_sender, &a2, 0, NULL);
    if (!t2) return 14;
    WaitForSingleObject(t2, 5000);
    CloseHandle(t2);

    closesocket(s);
    WSACleanup();
    return 0;
}

/* ============================================================================
 * 6. CLR-25 & CONST-2 (P2): WFP provider-context flag 0x4 & built-in callouts
 * ============================================================================ */
static void test_clr25_const2(void)
{
    HMODULE mod = LoadLibraryA("fwpuclnt.dll");
    CHECK(mod != NULL);
    if (!mod) return;
#define LOAD_FWP(fn) __typeof__(fn) *p_##fn = (__typeof__(fn) *)GetProcAddress(mod, #fn); CHECK(p_##fn != NULL)
    LOAD_FWP(FwpmEngineOpen0);
    LOAD_FWP(FwpmEngineClose0);
    LOAD_FWP(FwpmCalloutAdd0);
    LOAD_FWP(FwpmCalloutDeleteByKey0);
    LOAD_FWP(FwpmProviderContextAdd0);
    LOAD_FWP(FwpmProviderContextDeleteByKey0);
    LOAD_FWP(FwpmFilterAdd0);
    LOAD_FWP(FwpmFilterDeleteByKey0);
#undef LOAD_FWP
    if (!p_FwpmEngineOpen0 || !p_FwpmFilterAdd0) { FreeLibrary(mod); return; }

    static const GUID kLayer = { 0xc38d57d1, 0x05a7, 0x4c33, { 0x90, 0x4f, 0x7f, 0xbc, 0xee, 0xe6, 0x0e, 0x82 } }; /* ALE_AUTH_CONNECT_V4 */
    static const GUID kPC    = { 0x1440c201, 0x0001, 0x4000, { 0x80, 0x00, 0, 0, 0, 0, 0, 1 } };
    static const GUID kBadPC = { 0x1440c202, 0x0001, 0x4000, { 0x80, 0x00, 0, 0, 0, 0, 0, 2 } };
    static const GUID kCo    = { 0x1440c203, 0x0001, 0x4000, { 0x80, 0x00, 0, 0, 0, 0, 0, 3 } };
    static const GUID kUnkCo = { 0x1440c204, 0x0001, 0x4000, { 0x80, 0x00, 0, 0, 0, 0, 0, 4 } };
    static const GUID kF1    = { 0x1440c210, 0x0001, 0x4000, { 0x80, 0x00, 0, 0, 0, 0, 0, 10 } };
    static const GUID kF2    = { 0x1440c211, 0x0001, 0x4000, { 0x80, 0x00, 0, 0, 0, 0, 0, 11 } };
    static const GUID kBadSL = { 0x1440c299, 0x0001, 0x4000, { 0x80, 0x00, 0, 0, 0, 0, 0, 99 } };

    /* Built-in IPsec & SILENT_DROP callouts from Win11 26100 (run18 sweep246) */
    static const GUID kBuiltinRefused[] = {
        { 0x5132900d, 0x5e84, 0x4b5f, { 0x80, 0xe4, 0x01, 0x74, 0x1e, 0x81, 0xff, 0x10 } }, /* IPSEC_INBOUND_TRANSPORT_V4 */
        { 0x4b46bf0a, 0x4523, 0x4e57, { 0xaa, 0x38, 0xa8, 0x79, 0x87, 0xc9, 0x10, 0xd9 } }, /* IPSEC_OUTBOUND_TRANSPORT_V4 */
        { 0x191a8a46, 0x0bf8, 0x46cf, { 0xb0, 0x45, 0x4b, 0x45, 0xdf, 0xa6, 0xa3, 0x24 } }, /* IPSEC_INBOUND_TUNNEL_V4 */
        { 0xf1835363, 0xa6a5, 0x4e62, { 0xb1, 0x80, 0x23, 0xdb, 0x78, 0x9d, 0x8d, 0xa6 } }, /* IPSEC_OUTBOUND_TUNNEL_V6 */
        { 0x6ac141fc, 0xf75d, 0x4203, { 0xb9, 0xc8, 0x48, 0xe6, 0x14, 0x9c, 0x27, 0x12 } }, /* IPSEC_ALE_CONNECT_V4 */
        { 0xeda08606, 0x2494, 0x4d78, { 0x89, 0xbc, 0x67, 0x83, 0x7c, 0x03, 0xb9, 0x69 } }, /* TRANSPORT_V4_SILENT_DROP */
        { 0x8693cc74, 0xa075, 0x4156, { 0xb4, 0x76, 0x92, 0x86, 0xee, 0xce, 0x81, 0x4e } }, /* TRANSPORT_V6_SILENT_DROP */
        { 0x5fbfc31d, 0xa51c, 0x44dc, { 0xac, 0xb6, 0x06, 0x24, 0xa0, 0x30, 0xa7, 0x00 } }, /* POLICY_SILENT_MODE_ALE_CONNECT_V4 */
    };

    FWPM_SESSION0 dyn = { 0 };
    dyn.flags = 1 /* FWPM_SESSION_FLAG_DYNAMIC */;
    HANDLE eng = NULL;
    CHECK(p_FwpmEngineOpen0(NULL, RPC_C_AUTHN_WINNT, NULL, &dyn, &eng) == ERROR_SUCCESS && eng);
    if (!eng) { FreeLibrary(mod); return; }

    /* CONST-2 (a): FWPM_FILTER_FLAG_HAS_PROVIDER_CONTEXT (0x4) with missing/zero key -> FWP_E_PROVIDER_CONTEXT_NOT_FOUND */
    FWPM_FILTER0 f = { 0 };
    UINT64 fid = 0;
    f.filterKey = kF1;
    f.displayData.name = (wchar_t *)L"Const2MissingPC";
    f.layerKey = kLayer;
    f.action.type = FWP_ACTION_PERMIT;
    f.flags = 0x00000004u; /* FWPM_FILTER_FLAG_HAS_PROVIDER_CONTEXT */
    CHECK(p_FwpmFilterAdd0(eng, &f, NULL, &fid) == (DWORD)FWP_E_PROVIDER_CONTEXT_NOT_FOUND);
    f.providerContextKey = kBadPC;
    CHECK(p_FwpmFilterAdd0(eng, &f, NULL, &fid) == (DWORD)FWP_E_PROVIDER_CONTEXT_NOT_FOUND);

    /* CONST-2 (b): valid provider context + 0x4 pins it (delete returns FWP_E_IN_USE until filter deleted) */
    FWPM_PROVIDER_CONTEXT0 pc = { 0 };
    FWP_BYTE_BLOB blob = { 4, (UINT8 *)"test" };
    pc.providerContextKey = kPC;
    pc.displayData.name = (wchar_t *)L"Const2PC";
    pc.type = FWPM_GENERAL_CONTEXT;
    pc.dataBuffer = &blob;
    CHECK(p_FwpmProviderContextAdd0(eng, &pc, NULL, NULL) == ERROR_SUCCESS);
    f.providerContextKey = kPC;
    CHECK(p_FwpmFilterAdd0(eng, &f, NULL, &fid) == ERROR_SUCCESS && fid != 0);
    CHECK(p_FwpmProviderContextDeleteByKey0(eng, &kPC) == (DWORD)FWP_E_IN_USE);
    CHECK(p_FwpmFilterDeleteByKey0(eng, &kF1) == ERROR_SUCCESS);
    CHECK(p_FwpmProviderContextDeleteByKey0(eng, &kPC) == ERROR_SUCCESS);

    /* CONST-2 (c): FWPM_FILTER_FLAG_PERMIT_IF_CALLOUT_UNREGISTERED (0x10) on registered callout does NOT look up provider context */
    FWPM_CALLOUT0 co = { 0 };
    co.calloutKey = kCo;
    co.displayData.name = (wchar_t *)L"Const2Callout";
    co.applicableLayer = kLayer;
    CHECK(p_FwpmCalloutAdd0(eng, &co, NULL, NULL) == ERROR_SUCCESS);
    memset(&f, 0, sizeof f);
    f.filterKey = kF2;
    f.displayData.name = (wchar_t *)L"Const2PermitUnreg";
    f.layerKey = kLayer;
    f.flags = 0x00000010u; /* FWPM_FILTER_FLAG_PERMIT_IF_CALLOUT_UNREGISTERED */
    f.action.type = FWP_ACTION_CALLOUT_TERMINATING;
    f.action.calloutKey = kCo;
    CHECK(p_FwpmFilterAdd0(eng, &f, NULL, &fid) == ERROR_SUCCESS && fid != 0);
    CHECK(p_FwpmFilterDeleteByKey0(eng, &kF2) == ERROR_SUCCESS);
    CHECK(p_FwpmCalloutDeleteByKey0(eng, &kCo) == ERROR_SUCCESS);

    /* CLR-25 (a): unknown non-builtin callout still returns FWP_E_CALLOUT_NOT_FOUND (0x80320001), even with 0x10 */
    static const UINT32 acts[3] = { 0x5003 /* TERMINATING */, 0x4005 /* UNKNOWN */, 0x6004 /* INSPECTION */ };
    for (int i = 0; i < 3; i++) {
        memset(&f, 0, sizeof f);
        f.filterKey = kF2;
        f.displayData.name = (wchar_t *)L"UnkCallout";
        f.layerKey = kLayer;
        f.action.type = acts[i];
        f.action.calloutKey = kUnkCo;
        CHECK(p_FwpmFilterAdd0(eng, &f, NULL, &fid) == (DWORD)FWP_E_CALLOUT_NOT_FOUND);
        f.flags = 0x00000010u;
        CHECK(p_FwpmFilterAdd0(eng, &f, NULL, &fid) == (DWORD)FWP_E_CALLOUT_NOT_FOUND);
    }

    /* CLR-25 (b): built-in IPsec & SILENT_DROP callouts MUST be refused with ERROR_NOT_SUPPORTED (50),
     * even with CALLOUT_INSPECTION or PERMIT_IF_CALLOUT_UNREGISTERED */
    for (size_t i = 0; i < sizeof kBuiltinRefused / sizeof kBuiltinRefused[0]; i++) {
        for (int a = 0; a < 3; a++) {
            memset(&f, 0, sizeof f);
            f.filterKey = kF2;
            f.displayData.name = (wchar_t *)L"BuiltinRefused";
            f.layerKey = kLayer;
            f.action.type = acts[a];
            f.action.calloutKey = kBuiltinRefused[i];
            CHECK(p_FwpmFilterAdd0(eng, &f, NULL, &fid) == ERROR_NOT_SUPPORTED);
            f.flags = 0x00000010u;
            CHECK(p_FwpmFilterAdd0(eng, &f, NULL, &fid) == ERROR_NOT_SUPPORTED);
        }
    }

    /* CLR-25 (c): Windows validation errors still precede ERROR_NOT_SUPPORTED */
    memset(&f, 0, sizeof f);
    f.filterKey = kF2;
    f.displayData.name = (wchar_t *)L"BuiltinBadSL";
    f.layerKey = kLayer;
    f.subLayerKey = kBadSL;
    f.action.type = FWP_ACTION_CALLOUT_TERMINATING;
    f.action.calloutKey = kBuiltinRefused[0];
    CHECK(p_FwpmFilterAdd0(eng, &f, NULL, &fid) == (DWORD)FWP_E_SUBLAYER_NOT_FOUND);
    f.displayData.name = NULL;
    CHECK(p_FwpmFilterAdd0(eng, &f, NULL, &fid) == (DWORD)FWP_E_NULL_DISPLAY_NAME);

    CHECK(p_FwpmEngineClose0(eng) == ERROR_SUCCESS);
    FreeLibrary(mod);
}

int main(int argc, char **argv)
{
    const char *mode = argc > 1 ? argv[1] : "all";
    if (!strncmp(mode, "child_msvcrt_", 13) || !strncmp(mode, "child_ucrt_", 11))
        return run_crtr12_child(mode);
    if (!strcmp(mode, "child_clr42_hnetcfg"))
        return run_clr42_hnetcfg_child();
    if (!strcmp(mode, "child_log_cap"))
        return run_log_cap_child();

    if (!strcmp(mode, "all") || !strcmp(mode, "susp_futex"))   test_susp_futex();
    if (!strcmp(mode, "all") || !strcmp(mode, "core") || !strcmp(mode, "sec_toctou"))   test_sec_toctou();
    if (!strcmp(mode, "all") || !strcmp(mode, "core") || !strcmp(mode, "crtr12"))       test_crtr12(argv[0]);
    if (!strcmp(mode, "all") || !strcmp(mode, "core") || !strcmp(mode, "clr42"))        test_clr42(argv[0]);
    if (!strcmp(mode, "all") || !strcmp(mode, "core") || !strcmp(mode, "clr25_const2")) test_clr25_const2();
    if (!strcmp(mode, "log_cap")) return run_log_cap_child();

    if (fails) {
        printf("TEST_H7_SUSP_SEC_MISC_1440 %s FAILED (%d failures)\n", mode, fails);
        return 1;
    }
    printf("TEST_H7_SUSP_SEC_MISC_1440 %s OK\n", mode);
    return 0;
}
