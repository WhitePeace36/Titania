/* Regression test for Hunt 56:
 *   H56-PRF-05: CRT SysV helpers converted to WINAPI (locale, env, argv, pgmptr,
 *               doserrno, errno, strerror, einval) + XMM6-15 preservation on x64
 *   H56-PRF-06: Subsystem SysV dispatchers converted to WINAPI (utildll, msctf)
 *   H56-PRF-08: Locked vector O(1) swap-and-pop / single-pass compaction
 *               (wnf, session LSA/WTS, combase disconnect cookies, advapi32
 *               safer/wct/lsa_priv_data, audio IMMDeviceEnumerator callbacks)
 */
#define COBJMACROS
#include <windows.h>
#include <ole2.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int g_pass = 0, g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); } \
} while (0)

#ifdef __x86_64__
typedef struct { uint64_t lo, hi; } xmm128_t;

static __attribute__((noinline)) void load_xmm6_15(const xmm128_t pat[10])
{
    __asm__ __volatile__(
        "movdqu   0(%0), %%xmm6\n\t"
        "movdqu  16(%0), %%xmm7\n\t"
        "movdqu  32(%0), %%xmm8\n\t"
        "movdqu  48(%0), %%xmm9\n\t"
        "movdqu  64(%0), %%xmm10\n\t"
        "movdqu  80(%0), %%xmm11\n\t"
        "movdqu  96(%0), %%xmm12\n\t"
        "movdqu 112(%0), %%xmm13\n\t"
        "movdqu 128(%0), %%xmm14\n\t"
        "movdqu 144(%0), %%xmm15\n\t"
        : : "r"(pat) : "memory"
    );
}

static __attribute__((noinline)) void save_xmm6_15(xmm128_t out[10])
{
    __asm__ __volatile__(
        "movdqu %%xmm6,    0(%0)\n\t"
        "movdqu %%xmm7,   16(%0)\n\t"
        "movdqu %%xmm8,   32(%0)\n\t"
        "movdqu %%xmm9,   48(%0)\n\t"
        "movdqu %%xmm10,  64(%0)\n\t"
        "movdqu %%xmm11,  80(%0)\n\t"
        "movdqu %%xmm12,  96(%0)\n\t"
        "movdqu %%xmm13, 112(%0)\n\t"
        "movdqu %%xmm14, 128(%0)\n\t"
        "movdqu %%xmm15, 144(%0)\n\t"
        : : "r"(out) : "memory"
    );
}

static int check_xmm_eq(const xmm128_t a[10], const xmm128_t b[10])
{
    for (int i = 0; i < 10; i++)
        if (a[i].lo != b[i].lo || a[i].hi != b[i].hi) return 0;
    return 1;
}
#endif

/* ================================================================== H56-PRF-05: CRT */
static void test_crt_winapi(void)
{
    HMODULE ms = LoadLibraryA("msvcrt.dll");
    HMODULE uc = LoadLibraryA("ucrtbase.dll");
    CHECK(ms != NULL, "LoadLibraryA(msvcrt.dll)");
    CHECK(uc != NULL, "LoadLibraryA(ucrtbase.dll)");
    if (!ms || !uc) return;

    typedef char *(__cdecl *setlocale_fn)(int, const char *);
    typedef int (__cdecl *cfg_tl_fn)(int);
    typedef int (__cdecl *lconv_init_fn)(void);
    typedef int (__cdecl *get_pgmptr_fn)(char **);
    typedef int (__cdecl *get_wpgmptr_fn)(WCHAR **);
    typedef int *(__cdecl *p_argc_fn)(void);
    typedef char ***(__cdecl *p_argv_fn)(void);
    typedef char ***(__cdecl *p_env_fn)(void);
    typedef int (__cdecl *init_env_fn)(void);
    typedef char *(__cdecl *strerror_fn)(int);
    typedef WCHAR *(__cdecl *wcserror_fn)(int);
    typedef unsigned long *(__cdecl *doserrno_fn)(void);
    typedef int (__cdecl *set_doserrno_fn)(unsigned long);
    typedef int (__cdecl *get_doserrno_fn)(unsigned long *);
    typedef int *(__cdecl *errno_fn)(void);

    setlocale_fn ms_setlocale = (setlocale_fn)GetProcAddress(ms, "setlocale");
    cfg_tl_fn ms_cfgtl = (cfg_tl_fn)GetProcAddress(ms, "_configthreadlocale");
    lconv_init_fn ms_lconv_init = (lconv_init_fn)GetProcAddress(ms, "__lconv_init");
    get_pgmptr_fn ms_get_pgm = (get_pgmptr_fn)GetProcAddress(ms, "_get_pgmptr");
    get_wpgmptr_fn ms_get_wpgm = (get_wpgmptr_fn)GetProcAddress(ms, "_get_wpgmptr");
    typedef int (__cdecl *getmainargs_fn)(int *, char ***, char ***, int, void *);
    getmainargs_fn ms_gma = (getmainargs_fn)GetProcAddress(ms, "__getmainargs");
    p_env_fn uc_env = (p_env_fn)GetProcAddress(uc, "__p__environ");
    strerror_fn ms_strerror = (strerror_fn)GetProcAddress(ms, "strerror");
    wcserror_fn ms_wcserror = (wcserror_fn)GetProcAddress(ms, "_wcserror");
    doserrno_fn ms_doserrno = (doserrno_fn)GetProcAddress(ms, "__doserrno");
    set_doserrno_fn ms_set_dos = (set_doserrno_fn)GetProcAddress(ms, "_set_doserrno");
    get_doserrno_fn ms_get_dos = (get_doserrno_fn)GetProcAddress(ms, "_get_doserrno");
    errno_fn ms_errno = (errno_fn)GetProcAddress(ms, "_errno");

    setlocale_fn uc_setlocale = (setlocale_fn)GetProcAddress(uc, "setlocale");
    p_argc_fn uc_argc = (p_argc_fn)GetProcAddress(uc, "__p___argc");
    p_argv_fn uc_argv = (p_argv_fn)GetProcAddress(uc, "__p___argv");
    init_env_fn uc_init_env = (init_env_fn)GetProcAddress(uc, "_initialize_narrow_environment");
    init_env_fn uc_init_wenv = (init_env_fn)GetProcAddress(uc, "_initialize_wide_environment");
    strerror_fn uc_strerror = (strerror_fn)GetProcAddress(uc, "strerror");

#ifdef __x86_64__
    xmm128_t pat[10], after[10];
    for (int i = 0; i < 10; i++) {
        pat[i].lo = 0x1122334455667700ULL + (uint64_t)i;
        pat[i].hi = 0xAABBCCDDEEFF0010ULL + (uint64_t)i;
    }
    load_xmm6_15(pat);
#endif

    const char *loc = ms_setlocale ? ms_setlocale(0 /* LC_ALL */, "C") : NULL;
    const char *uloc = uc_setlocale ? uc_setlocale(0, "C") : NULL;
    int old_tl = ms_cfgtl ? ms_cfgtl(1 /* _ENABLE_PER_THREAD_LOCALE */) : -1;
    if (ms_cfgtl) ms_cfgtl(2 /* _DISABLE_PER_THREAD_LOCALE */);
    int lci = ms_lconv_init ? ms_lconv_init() : -1;

    char *pgm = NULL; WCHAR *wpgm = NULL;
    int r_pgm = ms_get_pgm ? ms_get_pgm(&pgm) : -1;
    int r_wpgm = ms_get_wpgm ? ms_get_wpgm(&wpgm) : -1;
    int gma_argc = 0; char **gma_argv = NULL, **gma_env = NULL;
    int si = 0;
    int r_gma = ms_gma ? ms_gma(&gma_argc, &gma_argv, &gma_env, 0, &si) : -1;

    int *upargc = uc_argc ? uc_argc() : NULL;
    char ***upargv = uc_argv ? uc_argv() : NULL;
    char ***upenv = uc_env ? uc_env() : NULL;
    int r_uenv = uc_init_env ? uc_init_env() : -1;
    int r_uwenv = uc_init_wenv ? uc_init_wenv() : -1;

    if (ms_set_dos) ms_set_dos(42u);
    unsigned long dos_val = 0;
    int r_gdos = ms_get_dos ? ms_get_dos(&dos_val) : -1;
    unsigned long *pdos = ms_doserrno ? ms_doserrno() : NULL;
    int *perr = ms_errno ? ms_errno() : NULL;
    if (perr) *perr = 22;

    const char *es = ms_strerror ? ms_strerror(22) : NULL;
    const char *ues = uc_strerror ? uc_strerror(138) : NULL;
    const WCHAR *wes = ms_wcserror ? ms_wcserror(22) : NULL;

#ifdef __x86_64__
    save_xmm6_15(after);
    CHECK(check_xmm_eq(pat, after), "XMM6-15 preserved across CRT WINAPI helper calls");
#endif

    CHECK(loc && strcmp(loc, "C") == 0, "msvcrt setlocale(C)");
    CHECK(uloc && strcmp(uloc, "C") == 0, "ucrtbase setlocale(C)");
    CHECK(old_tl >= 0, "_configthreadlocale returned %d", old_tl);
    CHECK(lci == 0, "__lconv_init returned %d", lci);
    CHECK(r_pgm == 0 && pgm && pgm[0] != 0, "_get_pgmptr");
    CHECK(r_wpgm == 0 && wpgm && wpgm[0] != 0, "_get_wpgmptr");
    CHECK(r_gma == 0 && gma_argc >= 1 && gma_argv && gma_argv[0] && gma_env, "msvcrt __getmainargs");
    CHECK(upargc && *upargc >= 1 && upargv && *upargv && (*upargv)[0] && upenv && *upenv, "ucrtbase __p___argc/__p___argv/__p__environ");
    CHECK(r_uenv == 0 && r_uwenv == 0, "ucrtbase _initialize_{narrow,wide}_environment");
    CHECK(r_gdos == 0 && dos_val == 42u && pdos && *pdos == 42u, "_doserrno roundtrip");
    CHECK(es && es[0] != 0, "msvcrt strerror(EINVAL)");
    CHECK(ues && strstr(ues, "timed out") != NULL, "ucrtbase strerror(138)='%s'", ues ? ues : "(null)");
    CHECK(wes && wes[0] != 0, "msvcrt _wcserror(EINVAL)");
}

/* ================================================================== H56-PRF-06: utildll & msctf */
typedef struct DummyUnk {
    const struct DummyUnkVtbl *lpVtbl;
    LONG refs;
} DummyUnk;

typedef struct DummyUnkVtbl {
    HRESULT (WINAPI *QueryInterface)(DummyUnk *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(DummyUnk *);
    ULONG   (WINAPI *Release)(DummyUnk *);
} DummyUnkVtbl;

static HRESULT WINAPI dummy_qi(DummyUnk *self, REFIID riid, void **out)
{
    (void)riid;
    if (!out) return E_POINTER;
    *out = self;
    InterlockedIncrement(&self->refs);
    return S_OK;
}
static ULONG WINAPI dummy_addref(DummyUnk *self) { return (ULONG)InterlockedIncrement(&self->refs); }
static ULONG WINAPI dummy_release(DummyUnk *self) { return (ULONG)InterlockedDecrement(&self->refs); }
static const DummyUnkVtbl g_dummy_vtbl = { dummy_qi, dummy_addref, dummy_release };

static void test_subsys_winapi(void)
{
    HMODULE ut = LoadLibraryA("utildll.dll");
    CHECK(ut != NULL, "LoadLibraryA(utildll.dll)");
    if (ut) {
        typedef const WCHAR *(WINAPI *str_cs_fn)(ULONG, BOOL);
        typedef const WCHAR *(WINAPI *get_unk_fn)(void);
        str_cs_fn f_cs = (str_cs_fn)GetProcAddress(ut, "StrConnectState");
        get_unk_fn f_unk = (get_unk_fn)GetProcAddress(ut, "GetUnknownString");
        CHECK(f_cs != NULL && f_unk != NULL, "utildll exports");
        if (f_cs && f_unk) {
#ifdef __x86_64__
            xmm128_t pat[10], after[10];
            for (int i = 0; i < 10; i++) { pat[i].lo = 0x5500ULL + i; pat[i].hi = 0xAA00ULL + i; }
            load_xmm6_15(pat);
#endif
            const WCHAR *s1 = f_cs(1, FALSE);
            const WCHAR *s2 = f_cs(1, TRUE);
            const WCHAR *su = f_unk();
#ifdef __x86_64__
            save_xmm6_15(after);
            CHECK(check_xmm_eq(pat, after), "XMM6-15 preserved across utildll util_guest_wstr");
#endif
            CHECK(s1 && wcscmp(s1, L"Connected") == 0, "StrConnectState(1,FALSE)");
            CHECK(s2 && wcscmp(s2, L"Conn") == 0, "StrConnectState(1,TRUE)");
            CHECK(su && wcscmp(su, L"Unknown") == 0, "GetUnknownString()");
        }
    }

    HMODULE ctf = LoadLibraryA("msctf.dll");
    if (ctf) {
        typedef HRESULT (WINAPI *tf_create_fn)(void **);
        tf_create_fn create_tm = (tf_create_fn)GetProcAddress(ctf, "TF_CreateThreadMgr");
        if (create_tm) {
            IUnknown *tm = NULL;
            HRESULT hr = create_tm((void **)&tm);
            CHECK(hr == S_OK && tm != NULL, "TF_CreateThreadMgr hr=0x%08lx", (unsigned long)hr);
            if (hr == S_OK && tm) {
                /* IID_ITfSource = {4ea48a35-60ae-446f-8fd6-e6a8d82459f7} */
                static const GUID IID_ITfSource_ = { 0x4ea48a35, 0x60ae, 0x446f, { 0x8f, 0xd6, 0xe6, 0xa8, 0xd8, 0x24, 0x59, 0xf7 } };
                /* IID_ITfThreadMgrEventSink = {aa80e80e-2021-11d2-93e0-0060b067b86e} */
                static const GUID IID_ITfThreadMgrEventSink_ = { 0xaa80e80e, 0x2021, 0x11d2, { 0x93, 0xe0, 0x00, 0x60, 0xb0, 0x67, 0xb8, 0x6e } };
                typedef struct ITfSourceVtbl_ {
                    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
                    ULONG   (WINAPI *AddRef)(void *);
                    ULONG   (WINAPI *Release)(void *);
                    HRESULT (WINAPI *AdviseSink)(void *, REFIID, IUnknown *, DWORD *);
                    HRESULT (WINAPI *UnadviseSink)(void *, DWORD);
                } ITfSourceVtbl_;
                typedef struct { const ITfSourceVtbl_ *lpVtbl; } ITfSource_;
                ITfSource_ *src = NULL;
                hr = IUnknown_QueryInterface(tm, &IID_ITfSource_, (void **)&src);
                CHECK(hr == S_OK && src != NULL, "QI ITfSource hr=0x%08lx", (unsigned long)hr);
                if (hr == S_OK && src) {
                    DummyUnk s1 = { &g_dummy_vtbl, 1 }, s2 = { &g_dummy_vtbl, 1 };
                    DWORD c1 = 0, c2 = 0;
                    CHECK(src->lpVtbl->AdviseSink(src, &IID_ITfThreadMgrEventSink_, (IUnknown *)&s1, &c1) == S_OK, "AdviseSink 1");
                    CHECK(src->lpVtbl->AdviseSink(src, &IID_ITfThreadMgrEventSink_, (IUnknown *)&s2, &c2) == S_OK, "AdviseSink 2");
                    CHECK(src->lpVtbl->UnadviseSink(src, c1) == S_OK, "UnadviseSink 1");
                    CHECK(src->lpVtbl->UnadviseSink(src, c1) == (HRESULT)0x80040200u, "UnadviseSink 1 twice -> NOCONNECTION");
                    CHECK(src->lpVtbl->UnadviseSink(src, c2) == S_OK, "UnadviseSink 2");
                    src->lpVtbl->Release(src);
                }
                IUnknown_Release(tm);
            }
        }
    }
}

/* ================================================================== H56-PRF-08: locked vectors */
static void test_wnf_vec(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef LONG (WINAPI *create_fn)(uint64_t *, ULONG, ULONG, BOOLEAN, const void *, ULONG, const void *);
    typedef LONG (WINAPI *sub_fn)(const uint64_t *, ULONG, ULONG, uint64_t *);
    typedef LONG (WINAPI *unsub_fn)(const uint64_t *);
    typedef LONG (WINAPI *del_fn)(const uint64_t *);
    typedef LONG (WINAPI *upd_fn)(const uint64_t *, const void *, ULONG, const void *, const void *, ULONG, BOOLEAN);
    typedef LONG (WINAPI *comp_fn)(const uint64_t *, const uint64_t *, ULONG, ULONG, void *, ULONG);

    create_fn f_create = (create_fn)GetProcAddress(nt, "NtCreateWnfStateName");
    sub_fn f_sub = (sub_fn)GetProcAddress(nt, "NtSubscribeWnfStateChange");
    unsub_fn f_unsub = (unsub_fn)GetProcAddress(nt, "NtUnsubscribeWnfStateChange");
    del_fn f_del = (del_fn)GetProcAddress(nt, "NtDeleteWnfStateName");
    upd_fn f_upd = (upd_fn)GetProcAddress(nt, "NtUpdateWnfStateData");
    comp_fn f_comp = (comp_fn)GetProcAddress(nt, "NtGetCompleteWnfStateSubscription");
    if (!f_create || !f_sub || !f_unsub || !f_del || !f_upd || !f_comp) return;

    SECURITY_DESCRIPTOR sd;
    InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION);
    uint64_t s[3] = { 0, 0, 0 }, subid[3] = { 0, 0, 0 };
    for (int i = 0; i < 3; i++) {
        LONG st = f_create(&s[i], 3 /* Temporary */, 2 /* User */, FALSE, NULL, 64, &sd);
        CHECK(st == 0 && s[i] != 0, "NtCreateWnfStateName[%d] st=0x%08lx", i, (unsigned long)st);
        st = f_sub(&s[i], 0, 1, &subid[i]);
        CHECK(st == 0, "NtSubscribeWnfStateChange[%d] st=0x%08lx", i, (unsigned long)st);
    }
    /* Unsubscribe middle (1), delete head (0), update tail (2) */
    CHECK(f_unsub(&s[1]) == 0, "NtUnsubscribeWnfStateChange(mid)");
    CHECK(f_unsub(&s[1]) == (LONG)0xC0000034u, "NtUnsubscribeWnfStateChange(mid) twice -> NOT_FOUND");
    CHECK(f_del(&s[0]) == 0, "NtDeleteWnfStateName(head)");
    DWORD payload = 0xCAFEBABEu;
    CHECK(f_upd(&s[2], &payload, sizeof(payload), NULL, NULL, 0, FALSE) == 0, "NtUpdateWnfStateData(tail)");

    BYTE dbuf[128];
    memset(dbuf, 0, sizeof(dbuf));
    LONG cst = f_comp(NULL, NULL, 0, 0, dbuf, sizeof(dbuf));
    CHECK(cst == 0, "NtGetCompleteWnfStateSubscription(tail) st=0x%08lx", (unsigned long)cst);
    CHECK(f_unsub(&s[2]) == 0, "NtUnsubscribeWnfStateChange(tail)");
    CHECK(f_del(&s[1]) == 0, "NtDeleteWnfStateName(mid)");
    CHECK(f_del(&s[2]) == 0, "NtDeleteWnfStateName(tail)");
}

static void test_session_vec(void)
{
    HMODULE adv = LoadLibraryA("advapi32.dll");
    if (adv) {
        typedef LONG (WINAPI *reg_fn)(int, HANDLE);
        typedef LONG (WINAPI *unreg_fn)(int, HANDLE);
        reg_fn f_reg = (reg_fn)GetProcAddress(adv, "LsaRegisterPolicyChangeNotification");
        unreg_fn f_unreg = (unreg_fn)GetProcAddress(adv, "LsaUnregisterPolicyChangeNotification");
        if (f_reg && f_unreg) {
            HANDLE e1 = CreateEventA(NULL, TRUE, FALSE, NULL);
            HANDLE e2 = CreateEventA(NULL, TRUE, FALSE, NULL);
            HANDLE e3 = CreateEventA(NULL, TRUE, FALSE, NULL);
            HANDLE e4 = CreateEventA(NULL, TRUE, FALSE, NULL);
            CHECK(f_reg(1, e1) == 0 && f_reg(1, e2) == 0 && f_reg(1, e3) == 0, "LsaRegisterPolicyChangeNotification x3");
            CloseHandle(e1);
            /* Registering e4 triggers stale prune of closed e1 via std::erase_if */
            CHECK(f_reg(1, e4) == 0, "LsaRegisterPolicyChangeNotification(e4 after close e1)");
            /* Unregister middle (e2), tail (e3), remaining (e4), closed (e1) */
            CHECK(f_unreg(1, e2) == 0, "LsaUnregister(e2 mid)");
            CHECK(f_unreg(1, e2) != 0, "LsaUnregister(e2 twice)");
            CHECK(f_unreg(1, e3) == 0, "LsaUnregister(e3)");
            CHECK(f_unreg(1, e4) == 0, "LsaUnregister(e4)");
            CHECK(f_unreg(1, e1) == (LONG)0xC0000008u, "LsaUnregister(closed e1) -> INVALID_HANDLE");
            CloseHandle(e2); CloseHandle(e3); CloseHandle(e4);
        }
    }

    HMODULE wts = LoadLibraryA("wtsapi32.dll");
    if (wts) {
        typedef BOOL (WINAPI *wreg_fn)(HWND, DWORD);
        typedef BOOL (WINAPI *wunreg_fn)(HWND);
        wreg_fn f_wreg = (wreg_fn)GetProcAddress(wts, "WTSRegisterSessionNotification");
        wunreg_fn f_wunreg = (wunreg_fn)GetProcAddress(wts, "WTSUnRegisterSessionNotification");
        if (f_wreg && f_wunreg) {
            HWND w[3];
            for (int i = 0; i < 3; i++)
                w[i] = CreateWindowExA(0, "STATIC", "wts", 0, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
            if (w[0] && w[1] && w[2]) {
                CHECK(f_wreg(w[0], 0) && f_wreg(w[1], 0) && f_wreg(w[1], 0) && f_wreg(w[2], 0), "WTSRegisterSessionNotification x3+dup");
                CHECK(f_wunreg(w[1]), "WTSUnRegister(w1 #1)");
                CHECK(f_wunreg(w[1]), "WTSUnRegister(w1 #2 swap-pop)");
                CHECK(f_wunreg(w[0]), "WTSUnRegister(w0 head)");
                CHECK(f_wunreg(w[2]), "WTSUnRegister(w2 tail)");
            }
            for (int i = 0; i < 3; i++) if (w[i]) DestroyWindow(w[i]);
        }
    }
}

static void test_advapi32_vec(void)
{
    HMODULE adv = LoadLibraryA("advapi32.dll");
    if (!adv) return;

    /* SaferCreateLevel / SaferGetLevelInformation / SaferCloseLevel */
    typedef BOOL (WINAPI *s_create_fn)(DWORD, DWORD, DWORD, HANDLE *, void *);
    typedef BOOL (WINAPI *s_get_fn)(HANDLE, DWORD, void *, DWORD, DWORD *);
    typedef BOOL (WINAPI *s_close_fn)(HANDLE);
    s_create_fn f_sc = (s_create_fn)GetProcAddress(adv, "SaferCreateLevel");
    s_get_fn f_sg = (s_get_fn)GetProcAddress(adv, "SaferGetLevelInformation");
    s_close_fn f_scl = (s_close_fn)GetProcAddress(adv, "SaferCloseLevel");
    if (f_sc && f_sg && f_scl) {
        HANDLE lv[3] = { NULL, NULL, NULL };
        for (int i = 0; i < 3; i++)
            CHECK(f_sc(1, 0x40000, 1, &lv[i], NULL) && lv[i] != NULL, "SaferCreateLevel[%d]", i);
        CHECK(f_scl(lv[1]), "SaferCloseLevel(mid)");
        DWORD lvl_id = 0, out_sz = 0;
        CHECK(f_sg(lv[0], 1, &lvl_id, sizeof(lvl_id), &out_sz) && lvl_id == 0x40000, "SaferGetLevel(head) intact");
        lvl_id = 0;
        CHECK(f_sg(lv[2], 1, &lvl_id, sizeof(lvl_id), &out_sz) && lvl_id == 0x40000, "SaferGetLevel(tail) intact");
        CHECK(f_scl(lv[0]), "SaferCloseLevel(head)");
        CHECK(f_scl(lv[2]), "SaferCloseLevel(tail)");
        SetLastError(0);
        CHECK(!f_scl(lv[1]) && GetLastError() == ERROR_INVALID_HANDLE, "SaferCloseLevel(mid twice)");
    }

    /* OpenThreadWaitChainSession / CloseThreadWaitChainSession */
    typedef HANDLE (WINAPI *wct_open_fn)(DWORD, void *);
    typedef void (WINAPI *wct_close_fn)(HANDLE);
    wct_open_fn f_wo = (wct_open_fn)GetProcAddress(adv, "OpenThreadWaitChainSession");
    wct_close_fn f_wc = (wct_close_fn)GetProcAddress(adv, "CloseThreadWaitChainSession");
    if (f_wo && f_wc) {
        HANDLE ws[3] = { f_wo(0, NULL), f_wo(0, NULL), f_wo(0, NULL) };
        CHECK(ws[0] && ws[1] && ws[2], "OpenThreadWaitChainSession x3");
        f_wc(ws[1]); f_wc(ws[0]); f_wc(ws[2]);
    }

    /* LsaStorePrivateData / LsaRetrievePrivateData */
    typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } LSA_US;
    typedef struct { ULONG Length; HANDLE RootDirectory; void *ObjectName; ULONG Attributes; void *SecurityDescriptor; void *SecurityQualityOfService; } LSA_OA;
    typedef LONG (WINAPI *lsa_open_fn)(LSA_US *, LSA_OA *, DWORD, HANDLE *);
    typedef LONG (WINAPI *lsa_store_fn)(HANDLE, LSA_US *, LSA_US *);
    typedef LONG (WINAPI *lsa_retr_fn)(HANDLE, LSA_US *, LSA_US **);
    typedef LONG (WINAPI *lsa_free_fn)(void *);
    typedef LONG (WINAPI *lsa_close_fn)(HANDLE);
    lsa_open_fn f_lo = (lsa_open_fn)GetProcAddress(adv, "LsaOpenPolicy");
    lsa_store_fn f_ls = (lsa_store_fn)GetProcAddress(adv, "LsaStorePrivateData");
    lsa_retr_fn f_lr = (lsa_retr_fn)GetProcAddress(adv, "LsaRetrievePrivateData");
    lsa_free_fn f_lf = (lsa_free_fn)GetProcAddress(adv, "LsaFreeMemory");
    lsa_close_fn f_lc = (lsa_close_fn)GetProcAddress(adv, "LsaClose");
    if (f_lo && f_ls && f_lr && f_lf && f_lc) {
        LSA_OA oa;
        memset(&oa, 0, sizeof(oa));
        oa.Length = sizeof(oa);
        HANDLE pol = NULL;
        LONG st = f_lo(NULL, &oa, 0x00000024u /* POLICY_CREATE_SECRET | POLICY_GET_PRIVATE_INFORMATION */, &pol);
        if (st == 0 && pol) {
            WCHAR k1[] = L"H56Key1", k2[] = L"H56Key2", k3[] = L"H56Key3";
            WCHAR v1[] = L"ValOne",  v2[] = L"ValTwo",  v3[] = L"ValThree";
            LSA_US uk[3] = {
                { (USHORT)(wcslen(k1)*2), (USHORT)(wcslen(k1)*2), k1 },
                { (USHORT)(wcslen(k2)*2), (USHORT)(wcslen(k2)*2), k2 },
                { (USHORT)(wcslen(k3)*2), (USHORT)(wcslen(k3)*2), k3 },
            };
            LSA_US uv[3] = {
                { (USHORT)(wcslen(v1)*2), (USHORT)(wcslen(v1)*2), v1 },
                { (USHORT)(wcslen(v2)*2), (USHORT)(wcslen(v2)*2), v2 },
                { (USHORT)(wcslen(v3)*2), (USHORT)(wcslen(v3)*2), v3 },
            };
            CHECK(f_ls(pol, &uk[0], &uv[0]) == 0 && f_ls(pol, &uk[1], &uv[1]) == 0 && f_ls(pol, &uk[2], &uv[2]) == 0, "LsaStorePrivateData x3");
            /* Delete middle key (swap-and-pop + explicit_bzero) */
            CHECK(f_ls(pol, &uk[1], NULL) == 0, "LsaStorePrivateData delete mid");
            LSA_US *out = NULL;
            CHECK(f_lr(pol, &uk[1], &out) == (LONG)0xC0000034u, "LsaRetrieve(mid) -> NOT_FOUND");
            CHECK(f_lr(pol, &uk[0], &out) == 0 && out && out->Length == uv[0].Length && memcmp(out->Buffer, v1, out->Length) == 0, "LsaRetrieve(head) intact");
            if (out) { f_lf(out); out = NULL; }
            CHECK(f_lr(pol, &uk[2], &out) == 0 && out && out->Length == uv[2].Length && memcmp(out->Buffer, v3, out->Length) == 0, "LsaRetrieve(tail) intact");
            if (out) { f_lf(out); out = NULL; }
            CHECK(f_ls(pol, &uk[0], NULL) == 0 && f_ls(pol, &uk[2], NULL) == 0, "LsaStorePrivateData cleanup");
            f_lc(pol);
        }
    }
}

static HRESULT WINAPI notif_noop(void *self, ...) { (void)self; return S_OK; }
typedef struct DummyNotifVtbl {
    HRESULT (WINAPI *QueryInterface)(DummyUnk *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(DummyUnk *);
    ULONG   (WINAPI *Release)(DummyUnk *);
    void *m3, *m4, *m5, *m6, *m7;
} DummyNotifVtbl;
static const DummyNotifVtbl g_notif_vtbl = {
    dummy_qi, dummy_addref, dummy_release,
    (void *)notif_noop, (void *)notif_noop, (void *)notif_noop, (void *)notif_noop, (void *)notif_noop
};

static void WINAPI dummy_disconnect_cb(void *ctx) { (void)ctx; }

static void test_combase_and_audio_vec(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);

    HMODULE cb = LoadLibraryA("combase.dll");
    if (cb) {
        typedef HRESULT (WINAPI *reg_dc_fn)(const GUID *, DWORD, IUnknown *, void *, void **);
        typedef HRESULT (WINAPI *unreg_dc_fn)(void *);
        reg_dc_fn f_reg = (reg_dc_fn)GetProcAddress(cb, "InternalCoRegisterDisconnectCallback");
        unreg_dc_fn f_unreg = (unreg_dc_fn)GetProcAddress(cb, "InternalCoUnregisterDisconnectCallback");
        if (f_reg && f_unreg) {
            DummyUnk u = { &g_dummy_vtbl, 1 };
            void *c[3] = { NULL, NULL, NULL };
            for (int i = 0; i < 3; i++)
                CHECK(f_reg(&IID_IUnknown, 0, (IUnknown *)&u, (void *)dummy_disconnect_cb, &c[i]) == S_OK && c[i] != NULL, "CoRegisterDisconnectCallback[%d]", i);
            CHECK(f_unreg(c[1]) == S_OK, "CoUnregisterDisconnectCallback(mid)");
            CHECK(f_unreg(c[1]) == E_INVALIDARG, "CoUnregisterDisconnectCallback(mid twice)");
            CHECK(f_unreg(c[0]) == S_OK, "CoUnregisterDisconnectCallback(head)");
            CHECK(f_unreg(c[2]) == S_OK, "CoUnregisterDisconnectCallback(tail)");
            CHECK(u.refs == 1, "disconnect callback refcount back to 1 (got %ld)", (long)u.refs);
        }
    }

    /* IMMDeviceEnumerator::RegisterEndpointNotificationCallback / UnregisterEndpointNotificationCallback */
    static const GUID CLSID_MMDeviceEnumerator_ = { 0xbcde0395, 0xe52f, 0x467c, { 0x8e, 0x3d, 0xc4, 0x57, 0x92, 0x91, 0x69, 0x2e } };
    static const GUID IID_IMMDeviceEnumerator_  = { 0xa95664d2, 0x9614, 0x4f35, { 0xa7, 0x46, 0xde, 0x8d, 0xb6, 0x36, 0x17, 0xe6 } };
    typedef struct IMMDevEnumVtbl_ {
        HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
        ULONG   (WINAPI *AddRef)(void *);
        ULONG   (WINAPI *Release)(void *);
        HRESULT (WINAPI *EnumAudioEndpoints)(void *, int, DWORD, void **);
        HRESULT (WINAPI *GetDefaultAudioEndpoint)(void *, int, int, void **);
        HRESULT (WINAPI *GetDevice)(void *, LPCWSTR, void **);
        HRESULT (WINAPI *RegisterEndpointNotificationCallback)(void *, void *);
        HRESULT (WINAPI *UnregisterEndpointNotificationCallback)(void *, void *);
    } IMMDevEnumVtbl_;
    typedef struct { const IMMDevEnumVtbl_ *lpVtbl; } IMMDevEnum_;
    IMMDevEnum_ *en = NULL;
    hr = CoCreateInstance(&CLSID_MMDeviceEnumerator_, NULL, CLSCTX_ALL, &IID_IMMDeviceEnumerator_, (void **)&en);
    if (SUCCEEDED(hr) && en) {
        struct { const DummyNotifVtbl *lpVtbl; LONG refs; } n[3] = {
            { &g_notif_vtbl, 1 }, { &g_notif_vtbl, 1 }, { &g_notif_vtbl, 1 }
        };
        for (int i = 0; i < 3; i++)
            CHECK(en->lpVtbl->RegisterEndpointNotificationCallback(en, &n[i]) == S_OK, "RegisterEndpointNotif[%d]", i);
        CHECK(en->lpVtbl->UnregisterEndpointNotificationCallback(en, &n[1]) == S_OK, "UnregisterEndpointNotif(mid)");
        CHECK(en->lpVtbl->UnregisterEndpointNotificationCallback(en, &n[1]) == (HRESULT)0x80070490u, "UnregisterEndpointNotif(mid twice)");
        CHECK(en->lpVtbl->UnregisterEndpointNotificationCallback(en, &n[0]) == S_OK, "UnregisterEndpointNotif(head)");
        CHECK(en->lpVtbl->UnregisterEndpointNotificationCallback(en, &n[2]) == S_OK, "UnregisterEndpointNotif(tail)");
        en->lpVtbl->Release(en);
    }

    CoUninitialize();
}

int main(void)
{
    test_crt_winapi();
    test_subsys_winapi();
    test_wnf_vec();
    test_session_vec();
    test_advapi32_vec();
    test_combase_and_audio_vec();

    if (g_fail != 0) {
        fprintf(stderr, "TEST_H56_P1_PRF5_CRT_VEC_1440 FAILED (%d passed, %d failed)\n", g_pass, g_fail);
        return 1;
    }
    printf("TEST_H56_P1_PRF5_CRT_VEC_1440 OK (%d passed)\n", g_pass);
    return 0;
}
