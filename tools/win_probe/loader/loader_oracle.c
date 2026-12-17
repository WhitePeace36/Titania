/*
 * loader_oracle.c - loader event-order oracle (DESIGN #3), oracle-TSV v2, suite=loader.
 *
 * Loads the scenario DLLs that gen.py writes (scen/) and records, per step, the return value, the error
 * code and the DllMain / TLS-callback / LdrRegisterDllNotification events that step caused (ldrtrace.h),
 * plus the three PEB->Ldr lists. Scenarios: static diamond, import cycle, DllMain FALSE, export forwarders,
 * TLS callbacks + static TLS in a LoadLibrary'd DLL, CreateThread in DllMain, DisableThreadLibraryCalls,
 * FreeLibrary refcount, GetModuleHandleEx flags, LoadLibraryEx flags and search dirs, DLL notifications,
 * delay load, activation-context redirection, pinning.
 *
 * Determinism: module names are lowercase basenames without ".dll" and only scenario DLLs (scen/mods.h)
 * are listed; threads are main/worker; THREAD_ATTACH/DETACH of threads this oracle did not create
 * (Windows' loader and thread-pool workers) are dropped; every scenario frees what it loaded and reports
 * leftovers. Handles and addresses are never printed. Every wait is bounded.
 * Build: scen/build_msvc.cmd or scen/build_mingw.sh; run loader_oracle.exe from the build dir tree.
 */
#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#include "ldrtrace.h"
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include "scen/mods.h"

#define SENT 0x0BADF00Du /* GLE sentinel: "UNCH" when an API left it untouched */
#define FN(t, p) ((t)(void (*)(void))(p))

typedef struct { USHORT len, max; WCHAR *buf; } ustr;
typedef struct { LIST_ENTRY links[3]; void *base, *entry; ULONG size; ustr full, name; } ldr_entry;
typedef struct { ULONG len; BOOLEAN init; void *ss; LIST_ENTRY lists[3]; } ldr_data;
typedef struct { ULONG flags; const ustr *full, *base; void *dllbase; ULONG size; } ntf_data;
typedef void(CALLBACK *ntf_fn)(ULONG, const ntf_data *, void *);
typedef LONG(NTAPI *ldr_reg_fn)(ULONG, ntf_fn, void *, void **);
typedef LONG(NTAPI *ldr_unreg_fn)(void *);

static char g_dir[MAX_PATH]; /* exe dir, trailing backslash */
static LONG g_cur;           /* next trace slot to print */
static char g_ev[4096];

static void cat(char *b, size_t cap, const char *fmt, ...)
{
    size_t n = strlen(b);
    va_list ap;
    if (n + 1 >= cap)
        return;
    va_start(ap, fmt);
    vsnprintf(b + n, cap - n, fmt, ap);
    va_end(ap);
}

static const char *gle_s(DWORD e)
{
    static char b[16];
    if (e == SENT)
        return "UNCH";
    snprintf(b, sizeof b, "%lu", (unsigned long)e);
    return b;
}

/* lowercase basename without ".dll", or 0 when it is not a scenario DLL */
static int our_name(const WCHAR *w, size_t chars, char *out, size_t cap)
{
    size_t s = 0, n = 0;
    if (!w || chars > 260)
        return 0;
    for (size_t i = 0; i < chars; i++)
        if (w[i] == L'\\' || w[i] == L'/')
            s = i + 1;
    for (size_t i = s; i < chars && n + 1 < cap; i++) {
        if (w[i] > 0x7f)
            return 0;
        out[n++] = (char)(w[i] >= 'A' && w[i] <= 'Z' ? w[i] + 32 : w[i]);
    }
    out[n] = 0;
    if (n > 4 && !strcmp(out + n - 4, ".dll"))
        out[n - 4] = 0;
    for (size_t i = 0; i < sizeof k_mods / sizeof *k_mods; i++)
        if (!strcmp(out, k_mods[i]))
            return 1;
    return 0;
}

static void drain(char *b, size_t cap)
{
    static const char *const roles[] = {"other", "main", "worker"};
    LONG n = ldr_log_count();
    b[0] = 0;
    for (; g_cur < n && g_cur < LDR_LOG_MAX; g_cur++) {
        const struct ldr_ev *e = ldr_log_get(g_cur);
        if (!e) /* claimed but not written yet: only a racing foreign thread can do this */
            break;
        cat(b, cap, "%s%s.%s%u%s@%s", b[0] ? " " : "", e->mod, e->ev, e->reason, e->reserved ? "r" : "",
            roles[e->role >= 0 && e->role <= 2 ? e->role : 0]);
    }
    if (n > LDR_LOG_MAX)
        cat(b, cap, " overflow");
}

/* key status ret err detail; detail = the step's events, then the printf-style extra */
static void row(const char *key, const char *status, const char *ret, const char *err, const char *fmt, ...)
{
    char x[512] = "";
    drain(g_ev, sizeof g_ev);
    if (fmt) {
        va_list ap;
        va_start(ap, fmt);
        vsnprintf(x, sizeof x, fmt, ap);
        va_end(ap);
    }
    printf("%s\t%s\t%s\t%s\t%s%s%s\n", key, status, ret, err, g_ev[0] ? g_ev : "-", x[0] ? " ; " : "", x);
}

/* bool-returning step: err only on failure */
static void brow(const char *key, int ok, DWORD gle, const char *fmt, ...)
{
    char x[512] = "";
    if (fmt) {
        va_list ap;
        va_start(ap, fmt);
        vsnprintf(x, sizeof x, fmt, ap);
        va_end(ap);
    }
    row(key, "OK", ok ? "1" : "0", ok ? "-" : gle_s(gle), x[0] ? "%s" : NULL, x);
}

static void irow(const char *key, long v)
{
    char r[24];
    snprintf(r, sizeof r, "%ld", v);
    row(key, "OK", r, "-", NULL);
}

static void strow(const char *key, LONG st)
{
    char r[16];
    snprintf(r, sizeof r, "0x%08lX", (unsigned long)st);
    row(key, "OK", r, "-", NULL);
}

static ldr_data *peb_ldr(void)
{
    char *peb = *(char **)((char *)NtCurrentTeb() + (sizeof(void *) == 8 ? 0x60 : 0x30));
    return peb ? ((ldr_data **)peb)[3] : NULL;
}

/* "L=a,b|M=..|I=..": scenario DLLs in load, memory and init order */
static void lists(const char *key)
{
    char d[1024] = "", n[64];
    ldr_data *ldr = peb_ldr();
    for (int k = 0; ldr && k < 3; k++) {
        LIST_ENTRY *head = &ldr->lists[k];
        int first = 1, guard = 0;
        cat(d, sizeof d, "%s%c=", k ? "|" : "", "LMI"[k]);
        for (LIST_ENTRY *e = head->Flink; e && e != head && guard++ < 1024; e = e->Flink) {
            ldr_entry *m = (ldr_entry *)(e - k);
            if (our_name(m->name.buf, m->name.len / 2, n, sizeof n)) {
                cat(d, sizeof d, "%s%s", first ? "" : ",", n);
                first = 0;
            }
        }
    }
    printf("%s\tOK\t-\t-\t%s\n", key, ldr ? d : "noldr");
}

static HMODULE first_loaded(char *n, size_t cap)
{
    ldr_data *ldr = peb_ldr();
    LIST_ENTRY *head = ldr ? &ldr->lists[0] : NULL;
    int guard = 0;
    for (LIST_ENTRY *e = head ? head->Flink : NULL; e && e != head && guard++ < 1024; e = e->Flink) {
        ldr_entry *m = (ldr_entry *)e;
        if (our_name(m->name.buf, m->name.len / 2, n, cap))
            return (HMODULE)m->base;
    }
    return NULL;
}

/* Frees every scenario DLL still loaded, so the next scenario starts clean; the row shows what leaked. */
static void cleanup(const char *key)
{
    char d[512] = "", n[64];
    HMODULE h;
    for (int i = 0; i < 64 && (h = first_loaded(n, sizeof n)) != NULL; i++) {
        int ok = FreeLibrary(h);
        cat(d, sizeof d, "%s%s%s", d[0] ? "," : "", n, ok ? "" : "!");
        if (!ok)
            break;
    }
    row(key, "OK", "-", "-", d[0] ? "freed=%s" : NULL, d);
}

static HMODULE ll(const char *name, DWORD flags, DWORD *gle)
{
    HMODULE h;
    SetLastError(SENT);
    h = LoadLibraryExA(name, NULL, flags);
    *gle = GetLastError();
    return h;
}

static FARPROC gpa(HMODULE h, const char *name, DWORD *gle)
{
    FARPROC p;
    SetLastError(SENT);
    p = h ? GetProcAddress(h, name) : NULL;
    *gle = GetLastError();
    return p;
}

static void free_row(const char *key, HMODULE h)
{
    BOOL ok;
    SetLastError(SENT);
    ok = FreeLibrary(h);
    brow(key, ok, GetLastError(), NULL);
}

static int loaded(const char *name) { return GetModuleHandleA(name) != NULL; }

/* lowercase basename of the module holding p */
static const char *owner(const void *p)
{
    static char b[MAX_PATH];
    HMODULE m;
    char *s;
    if (!p || !GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                                  (LPCSTR)p, &m) ||
        !GetModuleFileNameA(m, b, sizeof b))
        return "none";
    s = strrchr(b, '\\') ? strrchr(b, '\\') + 1 : b;
    for (char *c = s; *c; c++)
        if (*c >= 'A' && *c <= 'Z')
            *c += 32;
    return s;
}

/* path of h relative to the exe dir, lowercase */
static const char *rel_path(HMODULE h)
{
    static char b[MAX_PATH];
    size_t n = strlen(g_dir);
    if (!h || !GetModuleFileNameA(h, b, sizeof b))
        return "none";
    for (char *c = b; *c; c++)
        if (*c >= 'A' && *c <= 'Z')
            *c += 32;
    return _strnicmp(b, g_dir, n) ? "outside" : b + n;
}

/* Runs fn on a registered worker thread; 0 = joined (exit code in *code), else the wait result. */
static DWORD run_worker(LPTHREAD_START_ROUTINE fn, DWORD *code)
{
    DWORD tid = 0, w;
    HANDLE h = CreateThread(NULL, 0, fn, NULL, CREATE_SUSPENDED, &tid);
    if (!h)
        return WAIT_FAILED;
    ldr_log_role(tid, LDR_ROLE_WORKER);
    ResumeThread(h);
    w = WaitForSingleObject(h, 5000);
    if (w == WAIT_OBJECT_0) {
        GetExitCodeThread(h, code);
        ldr_log_role(tid, 0);
    }
    CloseHandle(h);
    return w;
}

static void worker_row(const char *key, DWORD w, DWORD code)
{
    char r[24];
    snprintf(r, sizeof r, w ? "wait=%lu" : "0x%lX", (unsigned long)(w ? w : code));
    row(key, w ? "TIMEOUT" : "OK", r, "-", NULL);
}

static void load_free(const char *scen, const char *dll, const char *sum)
{
    char k[64];
    DWORD e;
    HMODULE h = ll(dll, 0, &e);
    snprintf(k, sizeof k, "ldr.%s.load", scen);
    brow(k, h != NULL, e, NULL);
    snprintf(k, sizeof k, "ldr.%s.load.ldr", scen);
    lists(k);
    if (h) {
        int (*f)(void) = FN(int (*)(void), gpa(h, sum, &e));
        snprintf(k, sizeof k, "ldr.%s.call", scen);
        irow(k, f ? f() : -1);
        snprintf(k, sizeof k, "ldr.%s.free", scen);
        free_row(k, h);
    }
    snprintf(k, sizeof k, "ldr.%s.free.ldr", scen);
    lists(k);
    snprintf(k, sizeof k, "ldr.%s.cleanup", scen);
    cleanup(k);
}

static void sc_fail(void)
{
    DWORD e;
    HMODULE h = ll("fail_init.dll", 0, &e);
    brow("ldr.fail.direct", h != NULL, e, NULL);
    lists("ldr.fail.direct.ldr");
    if (h)
        FreeLibrary(h);
    h = ll("fail_par.dll", 0, &e);
    brow("ldr.fail.parent", h != NULL, e, NULL);
    lists("ldr.fail.parent.ldr");
    if (h)
        FreeLibrary(h);
    h = ll("lt_no_such.dll", 0, &e);
    brow("ldr.fail.missing", h != NULL, e, NULL);
    cleanup("ldr.fail.cleanup");
}

static void sc_fwd(void)
{
    static const char *const names[] = {"f_name", "f_ord", "f_chain"};
    char k[64], r[16];
    DWORD e;
    HMODULE s = ll("fwd_src.dll", 0, &e), u, d;
    FARPROC p;
    brow("ldr.fwd.load", s != NULL, e, NULL);
    for (int i = 0; i < 3; i++) {
        p = gpa(s, names[i], &e);
        snprintf(k, sizeof k, "ldr.fwd.gpa.%s", names[i]);
        snprintf(r, sizeof r, "%d", p ? FN(int (*)(void), p)() : 0);
        row(k, "OK", r, p ? "-" : gle_s(e), "owner=%s", owner((void *)p));
    }
    p = gpa(s, "f_sleep", &e);
    brow("ldr.fwd.gpa.f_sleep", p != NULL, e, "owner=%s", owner((void *)p));
    p = gpa(s, "f_none", &e);
    brow("ldr.fwd.gpa.missing", p != NULL, e, NULL);
    d = GetModuleHandleA("fwd_dst.dll");
    p = gpa(d, (LPCSTR)2, &e);
    snprintf(r, sizeof r, "%d", p ? FN(int (*)(void), p)() : 0);
    row("ldr.fwd.gpa.ordinal2", "OK", r, p ? "-" : gle_s(e), NULL);
    p = gpa(d, (LPCSTR)99, &e);
    brow("ldr.fwd.gpa.ordinal99", p != NULL, e, NULL);
    lists("ldr.fwd.gpa.ldr");

    u = ll("fwd_use.dll", 0, &e);
    brow("ldr.fwd.static.load", u != NULL, e, NULL);
    if (u) {
        int (*sum)(void) = FN(int (*)(void), gpa(u, "fwd_use_sum", &e));
        void *(*slp)(void) = FN(void *(*)(void), gpa(u, "fwd_use_sleep", &e));
        irow("ldr.fwd.static.sum", sum ? sum() : -1);
        p = gpa(s, "f_sleep", &e);
        irow("ldr.fwd.static.sleep_same", slp && p && slp() == (void *)p);
        free_row("ldr.fwd.static.free", u);
    }
    if (s)
        free_row("ldr.fwd.free", s);
    lists("ldr.fwd.free.ldr");
    cleanup("ldr.fwd.cleanup");
}

static int (*g_tls_get)(void);

static DWORD WINAPI tls_thread(LPVOID p)
{
    int a = g_tls_get(), b = g_tls_get();
    (void)p;
    return (DWORD)a | (b == a + 1 ? 0 : 0x80000000u); /* top bit: the copy is not per thread */
}

static void sc_tls(void)
{
    DWORD e, w, code = 0;
    HMODULE h = ll("tls_mod.dll", 0, &e);
    brow("ldr.tls.load", h != NULL, e, NULL);
    g_tls_get = h ? FN(int (*)(void), gpa(h, "tls_get", &e)) : NULL;
    if (g_tls_get) {
        irow("ldr.tls.main", g_tls_get());
        w = run_worker(tls_thread, &code);
        worker_row("ldr.tls.worker", w, code);
        irow("ldr.tls.main2", g_tls_get());
        if (w)
            return; /* the worker may still run tls_mod code: keep it loaded */
    }
    if (h)
        free_row("ldr.tls.free", h);
    cleanup("ldr.tls.cleanup");
}

static DWORD WINAPI nop_thread(LPVOID p)
{
    (void)p;
    return 7;
}

static void sc_thread(void)
{
    DWORD e, w, code = 0;
    HMODULE d = ll("thr_dis.dll", 0, &e), k;
    HANDLE th = NULL;
    brow("ldr.thread.dis_load", d != NULL, e, NULL);
    k = ll("thr_mk.dll", 0, &e);
    if (k) { /* gpa's error is never printed: brow only shows e when k is NULL */
        HANDLE (*get)(void) = FN(HANDLE (*)(void), gpa(k, "thr_mk_thread", &e));
        th = get ? get() : NULL;
    }
    /* join before printing: the DllMain thread runs once the loader lock drops, so its events
       would otherwise race into either row */
    w = th ? WaitForSingleObject(th, 5000) : WAIT_FAILED;
    brow("ldr.thread.mk_load", k != NULL, e, NULL);
    if (th) {
        if (w == WAIT_OBJECT_0)
            ldr_log_role(GetThreadId(th), 0);
        CloseHandle(th);
        worker_row("ldr.thread.mk_join", w, 0);
        if (w)
            return; /* the DllMain thread may still run thr_mk code: keep everything loaded */
    } else {
        row("ldr.thread.mk_join", "SKIP:nothread", "-", "-", NULL);
    }
    w = run_worker(nop_thread, &code);
    worker_row("ldr.thread.worker", w, code);
    if (w)
        return;
    if (k)
        free_row("ldr.thread.mk_free", k);
    if (d)
        free_row("ldr.thread.dis_free", d);
    cleanup("ldr.thread.cleanup");
}

static void sc_refcount(void)
{
    const DWORD fa = GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, un = GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT;
    DWORD e;
    HMODULE h = ll("rc.dll", 0, &e), h2, m;
    BOOL ok;
    int local = 0;
    brow("ldr.rc.load1", h != NULL, e, NULL);
    if (!h)
        return;
    h2 = ll("rc.dll", 0, &e);
    brow("ldr.rc.load2", h2 != NULL, e, "same=%d", h2 == h);
    if (h2)
        free_row("ldr.rc.free2", h2);
#define GMHEX(key, fl, name, out)                                           \
    do {                                                                    \
        m = (HMODULE)1;                                                     \
        SetLastError(SENT);                                                 \
        ok = GetModuleHandleExA(fl, name, out);                             \
        brow(key, ok, GetLastError(), "same=%d null=%d", m == h, m == NULL); \
    } while (0)
    GMHEX("ldr.rc.gmhex_ref", 0, "rc.dll", &m);
    if (ok)
        free_row("ldr.rc.free_ref", m);
    GMHEX("ldr.rc.gmhex_unch", un, "rc.dll", &m);
    GMHEX("ldr.rc.gmhex_addr", fa | un, (LPCSTR)gpa(h, "rc_fn", &e), &m);
    GMHEX("ldr.rc.gmhex_addr_stack", fa | un, (LPCSTR)&local, &m);
    GMHEX("ldr.rc.gmhex_pin_unch", GET_MODULE_HANDLE_EX_FLAG_PIN | un, "rc.dll", &m);
    GMHEX("ldr.rc.gmhex_badflag", 0x80, "rc.dll", &m);
    GMHEX("ldr.rc.gmhex_nullout", 0, "rc.dll", NULL);
    GMHEX("ldr.rc.gmhex_missing", 0, "lt_no_such.dll", &m);
#undef GMHEX
    free_row("ldr.rc.free_last", h);
    SetLastError(SENT);
    m = GetModuleHandleA("rc.dll");
    brow("ldr.rc.gmh_after", m != NULL, GetLastError(), NULL);
    free_row("ldr.rc.free_stale", h);
    cleanup("ldr.rc.cleanup");
}

static void sc_loadex(void)
{
    static const struct { const char *k; DWORD fl; } t[] = {
        {"datafile", LOAD_LIBRARY_AS_DATAFILE},
        {"datafile_excl", LOAD_LIBRARY_AS_DATAFILE_EXCLUSIVE},
        {"image_resource", LOAD_LIBRARY_AS_IMAGE_RESOURCE},
        {"image_resource_datafile", LOAD_LIBRARY_AS_IMAGE_RESOURCE | LOAD_LIBRARY_AS_DATAFILE},
        {"dont_resolve", DONT_RESOLVE_DLL_REFERENCES},
    };
    char k[96];
    DWORD e, ge;
    HMODULE h, h2;
    for (size_t i = 0; i < sizeof t / sizeof *t; i++) {
        h = ll("dx.dll", t[i].fl, &e);
        snprintf(k, sizeof k, "ldr.loadex.%s", t[i].k);
        int gp = gpa(h, "dx_fn", &ge) != NULL;
        brow(k, h != NULL, e, "low=%u gmh=%d gpa=%d/%s", (unsigned)((ULONG_PTR)h & 3), loaded("dx.dll"), gp,
             gp ? "-" : gle_s(ge));
        snprintf(k, sizeof k, "ldr.loadex.%s.ldr", t[i].k);
        lists(k);
        if (!h)
            continue;
        if (t[i].fl == DONT_RESOLVE_DLL_REFERENCES) {
            h2 = ll("dx.dll", 0, &e);
            brow("ldr.loadex.after_dont_resolve", h2 != NULL, e, "same=%d", h2 == h);
            lists("ldr.loadex.after_dont_resolve.ldr");
            if (h2)
                free_row("ldr.loadex.after_dont_resolve.free", h2);
        }
        snprintf(k, sizeof k, "ldr.loadex.%s.free", t[i].k);
        free_row(k, h);
    }
    SetLastError(SENT);
    h = LoadLibraryExA("dx.dll", (HANDLE)1, 0);
    e = GetLastError();
    brow("ldr.loadex.hfile", h != NULL, e, NULL);
    if (h)
        FreeLibrary(h);
    cleanup("ldr.loadex.cleanup");
}

static void sc_search(void)
{
    typedef void *(WINAPI * add_fn)(const WCHAR *);
    typedef BOOL(WINAPI * rem_fn)(void *);
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    add_fn add = FN(add_fn, GetProcAddress(k32, "AddDllDirectory"));
    rem_fn rem = FN(rem_fn, GetProcAddress(k32, "RemoveDllDirectory"));
    char p[MAX_PATH + 32]; /* g_dir + a short suffix */
    WCHAR wp[MAX_PATH + 32];
    DWORD e;
    HMODULE h;
    void *ck;
    snprintf(p, sizeof p, "%ssub\\sub_y.dll", g_dir);
    h = ll(p, 0, &e);
    brow("ldr.search.default", h != NULL, e, NULL);
    if (h)
        FreeLibrary(h);
    h = ll(p, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_DEFAULT_DIRS, &e);
    brow("ldr.search.dll_load_dir", h != NULL, e, "sub_x=%s", rel_path(GetModuleHandleA("sub_x.dll")));
    lists("ldr.search.dll_load_dir.ldr");
    if (h)
        free_row("ldr.search.dll_load_dir.free", h);
    h = ll("sub\\sub_y.dll", LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR, &e);
    brow("ldr.search.dll_load_dir_relative", h != NULL, e, NULL);
    if (h)
        FreeLibrary(h);
    if (!add || !rem) {
        row("ldr.search.add", "SKIP:noapi", "-", "-", NULL);
        cleanup("ldr.search.cleanup");
        return;
    }
    SetLastError(SENT);
    ck = add(L"sub");
    brow("ldr.search.add_relative", ck != NULL, GetLastError(), NULL);
    if (ck)
        rem(ck);
    snprintf(p, sizeof p, "%ssub", g_dir);
    MultiByteToWideChar(CP_ACP, 0, p, -1, wp, MAX_PATH + 32);
    SetLastError(SENT);
    ck = add(wp);
    brow("ldr.search.add", ck != NULL, GetLastError(), NULL);
    h = ll("sub_x.dll", LOAD_LIBRARY_SEARCH_USER_DIRS, &e);
    brow("ldr.search.user_dirs", h != NULL, e, "path=%s", rel_path(h));
    if (h)
        free_row("ldr.search.user_dirs.free", h);
    if (ck) {
        BOOL ok;
        SetLastError(SENT);
        ok = rem(ck);
        brow("ldr.search.remove", ok, GetLastError(), NULL);
    }
    h = ll("sub_x.dll", LOAD_LIBRARY_SEARCH_USER_DIRS, &e);
    brow("ldr.search.user_dirs_removed", h != NULL, e, NULL);
    if (h)
        FreeLibrary(h);
    cleanup("ldr.search.cleanup");
}

static void CALLBACK ntf_cb(ULONG reason, const ntf_data *d, void *ctx)
{
    char n[64];
    (void)ctx;
    if (d && d->base && our_name(d->base->buf, d->base->len / 2, n, sizeof n))
        ldr_log_event(n, "ntf", reason, 0);
}

static void sc_notify(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll"), h;
    ldr_reg_fn reg = FN(ldr_reg_fn, GetProcAddress(nt, "LdrRegisterDllNotification"));
    ldr_unreg_fn unreg = FN(ldr_unreg_fn, GetProcAddress(nt, "LdrUnregisterDllNotification"));
    void *ck = NULL, *ck2 = NULL;
    DWORD e;
    LONG st;
    if (!reg || !unreg) {
        row("ldr.notify.register", "SKIP:noapi", "-", "-", NULL);
        return;
    }
    st = reg(0, ntf_cb, NULL, &ck);
    strow("ldr.notify.register", st);
    h = ll("dia_a.dll", 0, &e);
    brow("ldr.notify.load", h != NULL, e, NULL);
    if (h)
        free_row("ldr.notify.free", h);
    if (st >= 0) {
        strow("ldr.notify.unregister", unreg(ck));
        strow("ldr.notify.unregister_again", unreg(ck));
    }
    st = reg(1, ntf_cb, NULL, &ck2);
    strow("ldr.notify.register_badflags", st);
    if (st >= 0)
        unreg(ck2);
    cleanup("ldr.notify.cleanup");
}

static void sc_delay(void)
{
    DWORD e;
    HMODULE h = ll("dl_user.dll", 0, &e);
    brow("ldr.delay.load", h != NULL, e, "tgt=%d", loaded("dl_tgt.dll"));
    if (h) {
        int (*call)(void) = FN(int (*)(void), gpa(h, "dl_user_call", &e));
        char r[16];
        snprintf(r, sizeof r, "%d", call ? call() : -1);
        row("ldr.delay.call", "OK", r, "-", "tgt=%d", loaded("dl_tgt.dll"));
        SetLastError(SENT);
        BOOL ok = FreeLibrary(h);
        brow("ldr.delay.free", ok, GetLastError(), "tgt=%d", loaded("dl_tgt.dll"));
    }
    cleanup("ldr.delay.cleanup");
}

static void sc_sxs(void)
{
    char p[MAX_PATH + 32]; /* g_dir + a short suffix */
    ACTCTXA ac;
    HANDLE c;
    ULONG_PTR ck = 0;
    DWORD e;
    BOOL ok;
    HMODULE h = ll("sxs_dll.dll", 0, &e), h2;
    brow("ldr.sxs.plain", h != NULL, e, NULL);
    if (h)
        FreeLibrary(h);
    snprintf(p, sizeof p, "%ssxs.manifest", g_dir);
    memset(&ac, 0, sizeof ac);
    ac.cbSize = sizeof ac;
    ac.lpSource = p;
    SetLastError(SENT);
    c = CreateActCtxA(&ac);
    brow("ldr.sxs.create", c != INVALID_HANDLE_VALUE, GetLastError(), NULL);
    if (c == INVALID_HANDLE_VALUE) {
        cleanup("ldr.sxs.cleanup");
        return;
    }
    SetLastError(SENT);
    ok = ActivateActCtx(c, &ck);
    brow("ldr.sxs.activate", ok, GetLastError(), NULL);
    h = ll("sxs_dll.dll", 0, &e);
    brow("ldr.sxs.load", h != NULL, e, "path=%s", rel_path(h));
    SetLastError(SENT);
    h2 = GetModuleHandleA("sxs_dll.dll");
    brow("ldr.sxs.gmh_inside", h2 != NULL, GetLastError(), "same=%d", h2 == h);
    if (ok) {
        SetLastError(SENT);
        BOOL dk = DeactivateActCtx(0, ck);
        brow("ldr.sxs.deactivate", dk, GetLastError(), NULL);
    }
    SetLastError(SENT);
    h2 = GetModuleHandleA("sxs_dll.dll");
    brow("ldr.sxs.gmh_outside", h2 != NULL, GetLastError(), "same=%d", h2 == h);
    h2 = ll("sxs_dll.dll", 0, &e);
    brow("ldr.sxs.load_outside", h2 != NULL, e, "same=%d", h2 == h);
    if (h2)
        FreeLibrary(h2);
    if (h)
        free_row("ldr.sxs.free", h);
    ReleaseActCtx(c);
    cleanup("ldr.sxs.cleanup");
}

/* last: a pinned DLL never leaves and would see every later thread */
static void sc_pin(void)
{
    DWORD e;
    HMODULE h = ll("pin.dll", 0, &e), m = NULL;
    BOOL ok;
    brow("ldr.pin.load", h != NULL, e, NULL);
    if (!h)
        return;
    SetLastError(SENT);
    ok = GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_PIN, "pin.dll", &m);
    brow("ldr.pin.gmhex_pin", ok, GetLastError(), "same=%d", m == h);
    free_row("ldr.pin.free1", h);
    free_row("ldr.pin.free2", h);
    free_row("ldr.pin.free3", h);
    brow("ldr.pin.gmh_after", loaded("pin.dll"), 0, NULL);
    lists("ldr.pin.ldr");
}

int main(void)
{
    typedef LONG(WINAPI * rtl_ver_fn)(OSVERSIONINFOEXW *);
    rtl_ver_fn ver = FN(rtl_ver_fn, GetProcAddress(GetModuleHandleA("ntdll.dll"), "RtlGetVersion"));
    OSVERSIONINFOEXW vi;
    BOOL wow = FALSE;
    char *s;
    setvbuf(stdout, NULL, _IONBF, 0);
    memset(&vi, 0, sizeof vi);
    vi.dwOSVersionInfoSize = sizeof vi;
    if (ver)
        ver(&vi);
    IsWow64Process(GetCurrentProcess(), &wow);
    printf("#oracle v2 suite=loader arch=%s flavor=%s os=%lu.%lu.%lu product=%u wow64=%d seed=0\n",
           sizeof(void *) == 8 ? "x64" : "x86",
#if defined(__MINGW32__) || defined(_DLL) /* MinGW always links the CRT DLL */
           "md",
#else
           "mt",
#endif
           vi.dwMajorVersion, vi.dwMinorVersion, vi.dwBuildNumber, vi.wProductType, wow != 0);

    if (!GetModuleFileNameA(NULL, g_dir, sizeof g_dir) || !(s = strrchr(g_dir, '\\'))) {
        printf("ldr.start\tSKIP:nopath\t-\t-\t-\n");
        return 1;
    }
    s[1] = 0;
    SetCurrentDirectoryA(g_dir); /* relative names below are relative to the scenario tree */
    ldr_log_role(GetCurrentThreadId(), LDR_ROLE_MAIN);
    g_cur = ldr_log_count();
    lists("ldr.start.ldr");

    load_free("diamond", "dia_a.dll", "dia_a_sum");
    load_free("cycle", "cyc_a.dll", "cyc_a_sum");
    sc_fail();
    sc_fwd();
    sc_tls();
    sc_thread();
    sc_refcount();
    sc_loadex();
    sc_search();
    sc_notify();
    sc_delay();
    sc_sxs();
    sc_pin();
    return 0;
}
