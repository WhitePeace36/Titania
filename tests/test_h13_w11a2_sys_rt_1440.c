/*
 * Hunt-13 Wave 11A-2 regression test:
 *   H13T-4  (src/atom.cpp):    local_table TOCTOU UAF vs RtlDestroyAtomTable, OOB tt_wcslen after tt_safe_wcsnlen
 *   H13T-20 (src/atom.cpp):    NtQueryInformationAtom(AtomTableInformation) lock-held guest write
 *   H13T-5  (src/dbgeng.cpp):  IDebugClient::Get*Callbacks UAF race vs Set*Callbacks
 *   H13T-22 (src/dbgeng.cpp):  IDebugDataSpaces / IDebugSymbols / IDebugSystemObjects lock-held guest I/O
 *   H13T-6  (src/comm.cpp):    permanent write() errors (EFAULT/EIO) spinning engine forever; sync read AV error mapping
 *   H13T-9  (src/rtl_ext.cpp): RtlDuplicateUnicodeString NULL deref/leak; RtlInitUnicodeStringEx unbounded tt_wcslen
 *   H13T-10 (src/perflib.cpp): unprobed tmpl / huge NumCounters, unprobed consumer APIs, lock-held guest-mutable instance
 *   H13T-11 (src/icu.cpp):     x86_64 UCNV callback AppCall; SortGetHandle spurious AV on >=128-WCHAR readable locale
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <setjmp.h>

static int g_fails;
#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        g_fails++; \
        printf("FAIL line %d: ", __LINE__); \
        printf(__VA_ARGS__); \
        printf(" (gle=%lu)\n", (unsigned long)GetLastError()); \
        fflush(stdout); \
    } \
} while (0)

static jmp_buf g_jb;
static volatile int g_arm = 0;

static LONG CALLBACK test_veh(EXCEPTION_POINTERS *ep)
{
    if (g_arm && ep && ep->ExceptionRecord &&
        ep->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION) {
        g_arm = 0;
        longjmp(g_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static char *alloc_guarded_rw(size_t rw_pages, char **out_end)
{
    size_t rw_sz = rw_pages * 4096;
    char *p = (char *)VirtualAlloc(NULL, rw_sz + 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!p) return NULL;
    DWORD old = 0;
    if (!VirtualProtect(p + rw_sz, 4096, PAGE_NOACCESS, &old)) {
        VirtualFree(p, 0, MEM_RELEASE);
        return NULL;
    }
    *out_end = p + rw_sz;
    return p;
}

/* ================================================================== H13T-4 & H13T-20 (atom.cpp) */

typedef LONG (WINAPI *fn_RtlCreateAtomTable)(ULONG, void **);
typedef LONG (WINAPI *fn_RtlDestroyAtomTable)(void *);
typedef LONG (WINAPI *fn_RtlEmptyAtomTable)(void *, BOOLEAN);
typedef LONG (WINAPI *fn_RtlAddAtomToAtomTable)(void *, const WCHAR *, WORD *);
typedef LONG (WINAPI *fn_RtlLookupAtomInAtomTable)(void *, const WCHAR *, WORD *);
typedef LONG (WINAPI *fn_RtlQueryAtomInAtomTable)(void *, WORD, ULONG *, ULONG *, WCHAR *, ULONG *);
typedef LONG (WINAPI *fn_RtlPinAtomInAtomTable)(void *, WORD);
typedef LONG (WINAPI *fn_NtQueryInformationAtom)(WORD, int, void *, ULONG, ULONG *);

static fn_RtlAddAtomToAtomTable g_at_add;
static fn_RtlLookupAtomInAtomTable g_at_lkp;
static fn_RtlQueryAtomInAtomTable g_at_qry;
static fn_RtlPinAtomInAtomTable g_at_pin;
static fn_RtlEmptyAtomTable g_at_emp;

struct atom_race_ctx {
    void *volatile tbl;
    volatile LONG stop;
    volatile LONG ops;
};

static DWORD WINAPI atom_race_worker(LPVOID arg)
{
    struct atom_race_ctx *c = (struct atom_race_ctx *)arg;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        void *t = c->tbl;
        if (!t) { SwitchToThread(); continue; }
        WORD a = 0;
        LONG st = g_at_add(t, L"H13T4RaceAtom", &a);
        if (st == 0) {
            WORD b = 0;
            g_at_lkp(t, L"H13T4RaceAtom", &b);
            g_at_pin(t, a);
            WCHAR nb[32];
            ULONG nlen = sizeof(nb);
            g_at_qry(t, a, NULL, NULL, nb, &nlen);
            g_at_emp(t, TRUE);
        }
        InterlockedIncrement(&c->ops);
    }
    return 0;
}

struct atom_mut_ctx {
    char *buf;
    volatile LONG stop;
    volatile LONG flips;
};

static DWORD WINAPI atom_mut_worker(LPVOID arg)
{
    struct atom_mut_ctx *c = (struct atom_mut_ctx *)arg;
    int f = 0;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        c->buf[8] = (f++ & 1) ? '\0' : 'A';
        InterlockedIncrement(&c->flips);
    }
    return 0;
}

static void test_h13t4_atom(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    fn_RtlCreateAtomTable pCreate = (fn_RtlCreateAtomTable)(void *)GetProcAddress(nt, "RtlCreateAtomTable");
    fn_RtlDestroyAtomTable pDestroy = (fn_RtlDestroyAtomTable)(void *)GetProcAddress(nt, "RtlDestroyAtomTable");
    g_at_add = (fn_RtlAddAtomToAtomTable)(void *)GetProcAddress(nt, "RtlAddAtomToAtomTable");
    g_at_lkp = (fn_RtlLookupAtomInAtomTable)(void *)GetProcAddress(nt, "RtlLookupAtomInAtomTable");
    g_at_qry = (fn_RtlQueryAtomInAtomTable)(void *)GetProcAddress(nt, "RtlQueryAtomInAtomTable");
    g_at_pin = (fn_RtlPinAtomInAtomTable)(void *)GetProcAddress(nt, "RtlPinAtomInAtomTable");
    g_at_emp = (fn_RtlEmptyAtomTable)(void *)GetProcAddress(nt, "RtlEmptyAtomTable");
    CHECK(pCreate && pDestroy && g_at_add && g_at_lkp && g_at_qry && g_at_pin && g_at_emp, "ntdll atom exports");
    if (!pCreate || !pDestroy || !g_at_add || !g_at_lkp) return;

    /* (a) 260-WCHAR non-NUL-terminated buffer abutting PAGE_NOACCESS must not fault */
    char *end = NULL;
    char *base = alloc_guarded_rw(1, &end);
    CHECK(base != NULL, "alloc_guarded_rw");
    if (!base) return;

    void *tbl = NULL;
    CHECK(pCreate(37, &tbl) == 0 && tbl != NULL, "RtlCreateAtomTable");
    if (tbl) {
        WCHAR *s260 = (WCHAR *)(end - 260 * sizeof(WCHAR));
        for (int i = 0; i < 260; i++) s260[i] = L'A';

        WORD a = 0;
        g_arm = 1;
        if (setjmp(g_jb) == 0) {
            LONG st = g_at_add(tbl, s260, &a);
            g_arm = 0;
            CHECK((DWORD)st == 0xC000000Du, "RtlAddAtom(260 non-NUL)=%#lx", (unsigned long)st);
        } else {
            CHECK(0, "RtlAddAtom(260 non-NUL) faulted on guard page");
        }

        g_arm = 1;
        if (setjmp(g_jb) == 0) {
            LONG st = g_at_lkp(tbl, s260, &a);
            g_arm = 0;
            CHECK((DWORD)st == 0xC0000034u, "RtlLookupAtom(260 non-NUL)=%#lx", (unsigned long)st);
        } else {
            CHECK(0, "RtlLookupAtom(260 non-NUL) faulted on guard page");
        }

        /* 260-WCHAR "#111..." non-NUL-terminated must not falsely match as integer atom */
        s260[0] = L'#';
        for (int i = 1; i < 260; i++) s260[i] = L'1';
        g_arm = 1;
        if (setjmp(g_jb) == 0) {
            LONG st = g_at_add(tbl, s260, &a);
            g_arm = 0;
            CHECK((DWORD)st == 0xC000000Du, "RtlAddAtom(#260 digits)=%#lx", (unsigned long)st);
        } else {
            CHECK(0, "RtlAddAtom(#260 digits) faulted on guard page");
        }

        /* Boundary: 255 WCHARs + NUL abutting PAGE_NOACCESS succeeds */
        WCHAR *s255 = (WCHAR *)(end - 256 * sizeof(WCHAR));
        for (int i = 0; i < 255; i++) s255[i] = L'B';
        s255[255] = 0;
        a = 0;
        CHECK(g_at_add(tbl, s255, &a) == 0 && a >= 0xC000, "RtlAddAtom(255+NUL)");
        WORD b = 0;
        CHECK(g_at_lkp(tbl, s255, &b) == 0 && b == a, "RtlLookupAtom(255+NUL)");

        pDestroy(tbl);
    }
    VirtualFree(base, 0, MEM_RELEASE);

    /* (b) Concurrent RtlDestroyAtomTable vs add/lookup/query/pin/empty */
    struct atom_race_ctx ctx;
    memset(&ctx, 0, sizeof(ctx));
    HANDLE th[2];
    th[0] = CreateThread(NULL, 0, atom_race_worker, &ctx, 0, NULL);
    th[1] = CreateThread(NULL, 0, atom_race_worker, &ctx, 0, NULL);
    for (int i = 0; i < 150; i++) {
        void *t = NULL;
        if (pCreate(37, &t) == 0 && t) {
            ctx.tbl = t;
            SwitchToThread();
            ctx.tbl = NULL;
            pDestroy(t);
        }
    }
    InterlockedExchange(&ctx.stop, 1);
    WaitForMultipleObjects(2, th, TRUE, 5000);
    CloseHandle(th[0]);
    CloseHandle(th[1]);
    CHECK(ctx.ops > 0, "atom race ran ops=%ld", (long)ctx.ops);

    /* (c) SIB-BA-30 (src/atom.cpp from_ansi): guard-page OOB strlen + concurrent src mutation uninit stack */
    {
        char *gend = NULL;
        char *gbase = alloc_guarded_rw(1, &gend);
        CHECK(gbase != NULL, "alloc_guarded_rw global atom A");
        if (gbase) {
            char *u2000 = gend - 2000;
            memset(u2000, 'G', 2000);
            g_arm = 1;
            if (setjmp(g_jb) == 0) {
                SetLastError(0);
                ATOM ga = GlobalAddAtomA(u2000);
                DWORD gle = GetLastError();
                g_arm = 0;
                CHECK(ga == 0 && gle == ERROR_INVALID_PARAMETER,
                      "GlobalAddAtomA(2000 non-NUL) ga=%u gle=%lu", (unsigned)ga, (unsigned long)gle);
            } else {
                CHECK(0, "GlobalAddAtomA(2000 non-NUL) faulted on guard page");
            }

            g_arm = 1;
            if (setjmp(g_jb) == 0) {
                SetLastError(0);
                ATOM ga = GlobalFindAtomA(u2000);
                DWORD gle = GetLastError();
                g_arm = 0;
                CHECK(ga == 0 && gle == ERROR_INVALID_PARAMETER,
                      "GlobalFindAtomA(2000 non-NUL) ga=%u gle=%lu", (unsigned)ga, (unsigned long)gle);
            } else {
                CHECK(0, "GlobalFindAtomA(2000 non-NUL) faulted on guard page");
            }

            /* Boundary: 255 ASCII chars + NUL abutting PAGE_NOACCESS succeeds */
            char *v255 = gend - 256;
            memset(v255, 'V', 255);
            v255[255] = '\0';
            ATOM va = GlobalAddAtomA(v255);
            CHECK(va >= 0xC000, "GlobalAddAtomA(255+NUL) va=%u", (unsigned)va);
            if (va >= 0xC000) {
                CHECK(GlobalFindAtomA(v255) == va, "GlobalFindAtomA(255+NUL)");
                GlobalDeleteAtom(va);
            }
            VirtualFree(gbase, 0, MEM_RELEASE);
        }

        /* Concurrent guest src mutation: atom name stored must never contain uninitialized stack bytes */
        char mut_buf[64];
        memcpy(mut_buf, "AtomMut_", 8);
        memset(mut_buf + 8, 'A', 40);
        mut_buf[48] = '\0';
        struct atom_mut_ctx mc = { mut_buf, 0, 0 };
        HANDLE mth = CreateThread(NULL, 0, atom_mut_worker, &mc, 0, NULL);
        int bad_chars = 0;
        int added = 0;
        for (int i = 0; i < 1500; i++) {
            ATOM ga = GlobalAddAtomA(mut_buf);
            if (ga >= 0xC000) {
                added++;
                WCHAR out[256];
                memset(out, 0xCC, sizeof(out));
                UINT got = GlobalGetAtomNameW(ga, out, 256);
                if (got != 8 && got != 48) {
                    bad_chars++;
                } else {
                    const WCHAR pfx[8] = { L'A', L't', L'o', L'm', L'M', L'u', L't', L'_' };
                    if (memcmp(out, pfx, sizeof(pfx)) != 0) bad_chars++;
                    for (UINT k = 8; k < got; k++) {
                        if (out[k] != L'A') { bad_chars++; break; }
                    }
                }
                GlobalDeleteAtom(ga);
            }
        }
        InterlockedExchange(&mc.stop, 1);
        WaitForSingleObject(mth, 5000);
        CloseHandle(mth);
        CHECK(mc.flips > 0 && added > 0 && bad_chars == 0,
              "GlobalAddAtomA concurrent mutation flips=%ld added=%d bad=%d",
              (long)mc.flips, added, bad_chars);
    }
}

struct prot_toggle_ctx {
    void *page;
    volatile LONG stop;
    volatile LONG toggles;
};

static DWORD WINAPI prot_toggle_worker(LPVOID arg)
{
    struct prot_toggle_ctx *c = (struct prot_toggle_ctx *)arg;
    DWORD old = 0;
    int flip = 0;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        VirtualProtect(c->page, 4096, (flip++ & 1) ? PAGE_READONLY : PAGE_READWRITE, &old);
        InterlockedIncrement(&c->toggles);
    }
    VirtualProtect(c->page, 4096, PAGE_READWRITE, &old);
    return 0;
}

static void test_h13t20_nt_query_atom(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    fn_NtQueryInformationAtom pQry = (fn_NtQueryInformationAtom)(void *)GetProcAddress(nt, "NtQueryInformationAtom");
    CHECK(pQry != NULL, "NtQueryInformationAtom export");
    if (!pQry) return;

    void *buf = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(buf != NULL, "VirtualAlloc atom buf");
    if (!buf) return;

    struct prot_toggle_ctx tc = { buf, 0, 0 };
    HANDLE th = CreateThread(NULL, 0, prot_toggle_worker, &tc, 0, NULL);
    int av_seen = 0, ok_seen = 0;
    for (int i = 0; i < 2000; i++) {
        ULONG ret = 0;
        LONG st = pQry(0, 1 /* AtomTableInformation */, buf, 4096, &ret);
        if (st == 0 || (DWORD)st == 0xC0000023u) ok_seen++;
        else if ((DWORD)st == 0xC0000005u) av_seen++;
        else CHECK(0, "NtQueryInformationAtom unexpected st=%#lx", (unsigned long)st);
    }
    InterlockedExchange(&tc.stop, 1);
    WaitForSingleObject(th, 5000);
    CloseHandle(th);
    CHECK(ok_seen > 0 && tc.toggles > 0, "NtQueryInformationAtom stress ok=%d av=%d toggles=%ld",
          ok_seen, av_seen, (long)tc.toggles);

    /* Global atom table lock must still be healthy afterwards */
    ATOM ga = GlobalAddAtomW(L"H13T20PostCheck");
    CHECK(ga >= 0xC000, "GlobalAddAtomW post-stress");
    if (ga >= 0xC000) GlobalDeleteAtom(ga);
    VirtualFree(buf, 0, MEM_RELEASE);
}

/* ================================================================== H13T-5 & H13T-22 (dbgeng.cpp) */

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
} MockUnkVtbl;

typedef struct {
    const MockUnkVtbl *lpVtbl;
    volatile LONG ref;
    volatile LONG magic;
    volatile LONG uaf_hits;
} MockCb;

#define MOCK_CB_ALIVE 0x51A2B3C4

static HRESULT WINAPI mock_qi(void *s, const GUID *riid, void **out)
{
    (void)riid;
    MockCb *m = (MockCb *)s;
    if (m->magic != MOCK_CB_ALIVE) InterlockedIncrement(&m->uaf_hits);
    *out = s;
    InterlockedIncrement(&m->ref);
    return S_OK;
}
static ULONG WINAPI mock_addref(void *s)
{
    MockCb *m = (MockCb *)s;
    LONG prev = InterlockedIncrement(&m->ref) - 1;
    if (m->magic != MOCK_CB_ALIVE || prev <= 0) InterlockedIncrement(&m->uaf_hits);
    return (ULONG)(prev + 1);
}
static ULONG WINAPI mock_release(void *s)
{
    MockCb *m = (MockCb *)s;
    LONG r = InterlockedDecrement(&m->ref);
    if (r < 0) InterlockedIncrement(&m->uaf_hits);
    if (r == 0) {
        InterlockedExchange(&m->magic, 0xDEADDEAD);
    }
    return (ULONG)r;
}
static const MockUnkVtbl g_mock_vtbl = { mock_qi, mock_addref, mock_release };

typedef HRESULT (WINAPI *fn_DebugCreate)(const GUID *, void **);

struct dbg_cb_race_ctx {
    void *client;
    int get_slot;
    int set_slot;
    volatile LONG stop;
    volatile LONG uaf_total;
    volatile LONG gets_ok;
};

static DWORD WINAPI dbg_cb_getter(LPVOID arg)
{
    struct dbg_cb_race_ctx *c = (struct dbg_cb_race_ctx *)arg;
    const void *const *vtbl = *(const void *const **)c->client;
    typedef HRESULT (WINAPI *get_fn)(void *, void **);
    get_fn pGet = (get_fn)vtbl[c->get_slot];
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        void *cb = NULL;
        if (pGet(c->client, &cb) == S_OK && cb) {
            MockCb *m = (MockCb *)cb;
            if (m->magic != MOCK_CB_ALIVE) InterlockedIncrement(&c->uaf_total);
            m->lpVtbl->Release(m);
            InterlockedIncrement(&c->gets_ok);
        }
    }
    return 0;
}

static void test_h13t5_and_h13t22_dbgeng(void)
{
    static const GUID IID_IDebugClient7 = { 0x13586be3, 0x542e, 0x481e, { 0xb1,0xf2,0x84,0x97,0xba,0x74,0xf9,0xa9 } };
    static const GUID IID_IDebugDataSpaces = { 0x88f7dfab, 0x3ea7, 0x4c3a, { 0xae,0xfb,0xc4,0xe8,0x10,0x61,0x73,0xaa } };
    static const GUID IID_IDebugSymbols3 = { 0xf02fbecc, 0x50ac, 0x4f36, { 0x9a,0xd9,0xc9,0x75,0xe8,0xf3,0x2f,0xf8 } };
    static const GUID IID_IDebugControl4 = { 0x94e60ce9, 0x9b41, 0x4b19, { 0x9f,0xc0,0x6d,0x9e,0xb3,0x52,0x72,0xb3 } };
    static const GUID IID_IDebugSystemObjects = { 0x6b86fe2c, 0x2c4f, 0x4f0c, { 0x9d,0xa2,0x17,0x43,0x11,0xac,0xc3,0x27 } };

    HMODULE hDbg = LoadLibraryA("dbgeng.dll");
    CHECK(hDbg != NULL, "LoadLibrary(dbgeng.dll)");
    if (!hDbg) return;
    fn_DebugCreate pCreate = (fn_DebugCreate)(void *)GetProcAddress(hDbg, "DebugCreate");
    CHECK(pCreate != NULL, "DebugCreate export");
    if (!pCreate) return;

    void *client = NULL;
    CHECK(pCreate(&IID_IDebugClient7, &client) == S_OK && client != NULL, "DebugCreate(IDebugClient7)");
    if (!client) return;

    const void *const *cvtbl = *(const void *const **)client;
    typedef HRESULT (WINAPI *qi_fn)(void *, const GUID *, void **);
    typedef ULONG   (WINAPI *rel_fn)(void *);
    typedef HRESULT (WINAPI *set_cb_fn)(void *, void *);
    typedef HRESULT (WINAPI *attach_fn)(void *, uint64_t, ULONG, ULONG);

    /* H13T-5: Race all 5 Get*Callbacks vs Set*Callbacks slots */
    static const int get_slots[5] = { 31, 33, 45, 73, 79 };
    static const int set_slots[5] = { 32, 34, 46, 74, 80 };
    for (int s = 0; s < 5; s++) {
        struct dbg_cb_race_ctx rc = { client, get_slots[s], set_slots[s], 0, 0, 0 };
        set_cb_fn pSet = (set_cb_fn)cvtbl[set_slots[s]];
        HANDLE th = CreateThread(NULL, 0, dbg_cb_getter, &rc, 0, NULL);
        MockCb pool[64];
        memset(pool, 0, sizeof(pool));
        for (int i = 0; i < 400; i++) {
            MockCb *m = &pool[i & 63];
            /* Wait until previous occupant of this pool slot is fully released before reuse */
            while (InterlockedCompareExchange(&m->ref, 0, 0) != 0) SwitchToThread();
            m->lpVtbl = &g_mock_vtbl;
            m->ref = 1;
            m->magic = MOCK_CB_ALIVE;
            m->uaf_hits = 0;
            pSet(client, m);
            /* Drop our own ref so DebugClient holds the SOLE ref */
            m->lpVtbl->Release(m);
            /* Immediately swap to NULL: races getter's AddRef */
            pSet(client, NULL);
            if (m->uaf_hits) InterlockedAdd(&rc.uaf_total, m->uaf_hits);
        }
        InterlockedExchange(&rc.stop, 1);
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
        for (int k = 0; k < 64; k++) {
            CHECK(pool[k].ref == 0 && pool[k].uaf_hits == 0,
                  "H13T-5 slot=%d pool[%d] ref=%ld uaf=%ld", s, k, (long)pool[k].ref, (long)pool[k].uaf_hits);
        }
        CHECK(rc.uaf_total == 0, "H13T-5 slot=%d uaf_total=%ld", s, (long)rc.uaf_total);
    }

    /* H13T-22: Concurrent VirtualProtect toggling on guest output buffers while calling dbgeng methods */
    void *ds = NULL, *sym = NULL, *ctl = NULL, *so = NULL;
    qi_fn pQI = (qi_fn)cvtbl[0];
    CHECK(pQI(client, &IID_IDebugDataSpaces, &ds) == S_OK && ds, "QI DataSpaces");
    CHECK(pQI(client, &IID_IDebugSymbols3, &sym) == S_OK && sym, "QI Symbols3");
    CHECK(pQI(client, &IID_IDebugControl4, &ctl) == S_OK && ctl, "QI Control4");
    CHECK(pQI(client, &IID_IDebugSystemObjects, &so) == S_OK && so, "QI SystemObjects");
    if (ds && sym && ctl && so) {
        attach_fn pAttach = (attach_fn)cvtbl[12];
        const void *const *ctvtbl = *(const void *const **)ctl;
        typedef HRESULT (WINAPI *wfe_fn)(void *, ULONG, ULONG);
        CHECK(pAttach(client, 0, GetCurrentProcessId(), 0) == S_OK, "AttachProcess(self)");
        CHECK(((wfe_fn)ctvtbl[93])(ctl, 0, 0) == S_OK, "WaitForEvent");

        const void *const *svtbl = *(const void *const **)sym;
        const void *const *dsvtbl = *(const void *const **)ds;
        const void *const *sovtbl = *(const void *const **)so;
        typedef HRESULT (WINAPI *set_path_fn)(void *, const char *);
        typedef HRESULT (WINAPI *get_path_fn)(void *, char *, ULONG, ULONG *);
        typedef HRESULT (WINAPI *get_path_w_fn)(void *, WCHAR *, ULONG, ULONG *);
        typedef HRESULT (WINAPI *get_mod_params_fn)(void *, ULONG, uint64_t *, ULONG, void *);
        typedef HRESULT (WINAPI *read_virt_fn)(void *, uint64_t, void *, ULONG, ULONG *);
        typedef HRESULT (WINAPI *get_exe_fn)(void *, char *, ULONG, ULONG *);

        ((set_path_fn)svtbl[41])(sym, "C:\\symbols\\test");
        ((set_path_fn)svtbl[44])(sym, "C:\\images\\test");
        ((set_path_fn)svtbl[48])(sym, "C:\\sources\\test");

        void *buf = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(buf != NULL, "VirtualAlloc dbgeng buf");
        if (buf) {
            uint64_t sample = 0x1122334455667788ull;
            struct prot_toggle_ctx tc = { buf, 0, 0 };
            HANDLE th = CreateThread(NULL, 0, prot_toggle_worker, &tc, 0, NULL);
            for (int i = 0; i < 600; i++) {
                ULONG need = 0;
                ((get_path_fn)svtbl[40])(sym, (char *)buf, 256, &need);
                ((get_path_w_fn)svtbl[76])(sym, (WCHAR *)buf, 256, &need);
                ((get_mod_params_fn)svtbl[17])(sym, 1, NULL, 0, buf);
                ((read_virt_fn)dsvtbl[3])(ds, (uint64_t)(uintptr_t)&sample, buf, sizeof(sample), &need);
                ((get_exe_fn)sovtbl[31])(so, (char *)buf, 256, &need);
            }
            InterlockedExchange(&tc.stop, 1);
            WaitForSingleObject(th, 5000);
            CloseHandle(th);
            CHECK(tc.toggles > 0, "dbgeng prot toggle ran toggles=%ld", (long)tc.toggles);

            /* Verify object lock is still healthy after stress */
            char path_out[64] = { 0 };
            ULONG need = 0;
            CHECK(((get_path_fn)svtbl[40])(sym, path_out, sizeof(path_out), &need) == S_OK &&
                  strcmp(path_out, "C:\\symbols\\test") == 0, "post-stress GetSymbolPath");
            VirtualFree(buf, 0, MEM_RELEASE);
        }

        /* SIB-BA-17 (src/dbgeng.cpp ds_SearchVirtual + pointer R/W on non-LAA i386 & x64) */
        typedef HRESULT (WINAPI *search_virt_fn)(void *, uint64_t, uint64_t, void *, ULONG, ULONG, uint64_t *);
        typedef HRESULT (WINAPI *rd_ptrs_fn)(void *, ULONG, uint64_t, uint64_t *);
        typedef HRESULT (WINAPI *wr_ptrs_fn)(void *, ULONG, uint64_t, uint64_t *);
        {
            const SIZE_T span = 32u * 1024u * 1024u;
            char *rsv = (char *)VirtualAlloc(NULL, span, MEM_RESERVE, PAGE_NOACCESS);
            CHECK(rsv != NULL, "VirtualAlloc 32MiB reserve for SearchVirtual");
            if (rsv) {
                char *tail = (char *)VirtualAlloc(rsv + span - 4096, 4096, MEM_COMMIT, PAGE_READWRITE);
                CHECK(tail != NULL, "VirtualAlloc commit tail page");
                if (tail) {
                    const char pat[8] = { 'D', 'B', 'G', 'S', 'R', 'C', 'H', '!' };
                    memcpy(tail + 4096 - 256, pat, sizeof(pat));
                    uint64_t expected = (uint64_t)(uintptr_t)(tail + 4096 - 256);
                    uint64_t match = 0;
                    DWORD t0 = GetTickCount();
                    HRESULT hr_sv = ((search_virt_fn)dsvtbl[5])(ds, (uint64_t)(uintptr_t)rsv, span,
                                                                 (void *)pat, (ULONG)sizeof(pat), 1, &match);
                    DWORD dt = GetTickCount() - t0;
                    CHECK(hr_sv == S_OK && match == expected && dt < 1000,
                          "SearchVirtual(32MiB reserved+tail) hr=%#lx match=%#llx exp=%#llx dt=%lums",
                          (unsigned long)hr_sv, (unsigned long long)match,
                          (unsigned long long)expected, (unsigned long)dt);

                    /* Also verify ReadPointersVirtual / WritePointersVirtual (count >= 2) via GuestScratch
                     * and that WriteVirtual cleanly rejects an unreadable guest buf. */
                    uintptr_t slots[2] = { 0, 0 };
                    uint64_t wvals[2] = {
                        (sizeof(void *) == 8) ? 0x0123456789ABCDEFull : 0x12345678ull,
                        (sizeof(void *) == 8) ? 0xFEDCBA9876543210ull : 0x9ABCDEF0ull
                    };
                    uint64_t rvals[2] = { 0, 0 };
                    HRESULT hr_wp = ((wr_ptrs_fn)dsvtbl[9])(ds, 2, (uint64_t)(uintptr_t)slots, wvals);
                    HRESULT hr_rp = ((rd_ptrs_fn)dsvtbl[8])(ds, 2, (uint64_t)(uintptr_t)slots, rvals);
                    CHECK(hr_wp == S_OK && hr_rp == S_OK &&
                          rvals[0] == wvals[0] && rvals[1] == wvals[1] &&
                          (uint64_t)slots[0] == wvals[0] && (uint64_t)slots[1] == wvals[1],
                          "Write/ReadPointersVirtual(2) hr_w=%#lx hr_r=%#lx r0=%#llx r1=%#llx",
                          (unsigned long)hr_wp, (unsigned long)hr_rp,
                          (unsigned long long)rvals[0], (unsigned long long)rvals[1]);

                    typedef HRESULT (WINAPI *write_virt_fn)(void *, uint64_t, void *, ULONG, ULONG *);
                    ULONG wgot = 99;
                    HRESULT hr_wv_bad = ((write_virt_fn)dsvtbl[4])(ds, (uint64_t)(uintptr_t)tail, rsv, 16, &wgot);
                    CHECK(hr_wv_bad == E_INVALIDARG,
                          "WriteVirtual(unreadable buf) expected E_INVALIDARG, got %#lx", (unsigned long)hr_wv_bad);
                }
                VirtualFree(rsv, 0, MEM_RELEASE);
            }
        }

        /* R1 review regression: remote (!self_target) IDebugDataSpaces::ReadVirtual & SearchVirtual on both x64 and non-LAA i386 */
        {
            char exe[MAX_PATH] = { 0 };
            DWORD pid = GetCurrentProcessId();
            char rdy_name[64], stp_name[64], cmd[MAX_PATH + 160];
            snprintf(rdy_name, sizeof(rdy_name), "Local\\H13W11A2Rdy_%lu", (unsigned long)pid);
            snprintf(stp_name, sizeof(stp_name), "Local\\H13W11A2Stp_%lu", (unsigned long)pid);
            HANDLE rdy_ev = CreateEventA(NULL, TRUE, FALSE, rdy_name);
            HANDLE stp_ev = CreateEventA(NULL, TRUE, FALSE, stp_name);
            if (GetModuleFileNameA(NULL, exe, MAX_PATH) && rdy_ev && stp_ev) {
                snprintf(cmd, sizeof(cmd), "\"%s\" child_wait %s %s", exe, rdy_name, stp_name);
                STARTUPINFOA si;
                PROCESS_INFORMATION pi;
                memset(&si, 0, sizeof(si));
                memset(&pi, 0, sizeof(pi));
                si.cb = sizeof(si);
                BOOL spawned = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
                CHECK(spawned, "spawn remote dbgeng child");
                if (spawned) {
                    CHECK(WaitForSingleObject(rdy_ev, 3000) == WAIT_OBJECT_0, "remote child ready");
                    typedef HRESULT (WINAPI *get_mod_idx_fn)(void *, ULONG, uint64_t *);
                    HRESULT hr_att = pAttach(client, 0, pi.dwProcessId, 0);
                    CHECK(hr_att == S_OK, "AttachProcess(remote) hr=%#lx", (unsigned long)hr_att);
                    if (hr_att == S_OK) {
                        CHECK(((wfe_fn)ctvtbl[93])(ctl, 0, 0) == S_OK, "WaitForEvent(remote)");
                        uint64_t mod_base = 0;
                        HRESULT hr_mb = ((get_mod_idx_fn)svtbl[13])(sym, 0, &mod_base);
                        CHECK(hr_mb == S_OK && mod_base != 0, "remote GetModuleByIndex(0) hr=%#lx base=%#llx",
                              (unsigned long)hr_mb, (unsigned long long)mod_base);
                        if (hr_mb == S_OK && mod_base) {
                            char mz[2] = { 0, 0 };
                            ULONG got = 0;
                            HRESULT hr_rv = ((read_virt_fn)dsvtbl[3])(ds, mod_base, mz, 2, &got);
                            CHECK(hr_rv == S_OK && got == 2 && mz[0] == 'M' && mz[1] == 'Z',
                                  "remote ReadVirtual(MZ) hr=%#lx got=%lu mz=%02x%02x",
                                  (unsigned long)hr_rv, (unsigned long)got, (unsigned char)mz[0], (unsigned char)mz[1]);
                            uint64_t rmatch = 0;
                            char mz_pat[2] = { 'M', 'Z' };
                            HRESULT hr_rsv = ((search_virt_fn)dsvtbl[5])(ds, mod_base, 64, mz_pat, 2, 1, &rmatch);
                            CHECK(hr_rsv == S_OK && rmatch == mod_base,
                                  "remote SearchVirtual(MZ) hr=%#lx match=%#llx base=%#llx",
                                  (unsigned long)hr_rsv, (unsigned long long)rmatch, (unsigned long long)mod_base);
                        }
                    }
                    SetEvent(stp_ev);
                    WaitForSingleObject(pi.hProcess, 3000);
                    CloseHandle(pi.hThread);
                    CloseHandle(pi.hProcess);
                }
            }
            if (rdy_ev) CloseHandle(rdy_ev);
            if (stp_ev) CloseHandle(stp_ev);
        }
    }
    if (so) ((rel_fn)(*(const void *const **)so)[2])(so);
    if (ctl) ((rel_fn)(*(const void *const **)ctl)[2])(ctl);
    if (sym) ((rel_fn)(*(const void *const **)sym)[2])(sym);
    if (ds) ((rel_fn)(*(const void *const **)ds)[2])(ds);
    ((rel_fn)cvtbl[2])(client);
}

/* ================================================================== H13T-6 (comm.cpp) */

struct comm_read_ctx {
    HANDLE h;
    void *buf;
    BOOL ok;
    DWORD gle;
    DWORD rd;
};

static DWORD WINAPI comm_sync_reader(LPVOID arg)
{
    struct comm_read_ctx *c = (struct comm_read_ctx *)arg;
    c->ok = ReadFile(c->h, c->buf, 16, &c->rd, NULL);
    c->gle = GetLastError();
    return 0;
}

struct comm_cancel_ctx {
    HANDLE target_thread;
    HANDLE done_ev;
};

static DWORD WINAPI comm_watchdog(LPVOID arg)
{
    struct comm_cancel_ctx *c = (struct comm_cancel_ctx *)arg;
    if (WaitForSingleObject(c->done_ev, 500) == WAIT_TIMEOUT) {
        CancelSynchronousIo(c->target_thread);
    }
    return 0;
}

static void test_h13t6_comm(void)
{
    /* (a) Synchronous ReadFile fault into PAGE_READONLY must report ERROR_NOACCESS (not ERROR_OPERATION_ABORTED) */
    HANDLE h = CreateFileA("COM7", GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "CreateFile(COM7 sync)");
    if (h == INVALID_HANDLE_VALUE) return;

    COMMTIMEOUTS to = { 0, 0, 2000, 0, 0 };
    CHECK(SetCommTimeouts(h, &to), "SetCommTimeouts");
    PurgeComm(h, PURGE_RXCLEAR | PURGE_TXCLEAR);

    void *rbuf = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(rbuf != NULL, "VirtualAlloc rbuf");
    if (rbuf) {
        struct comm_read_ctx rc = { h, rbuf, TRUE, 0, 0 };
        HANDLE rth = CreateThread(NULL, 0, comm_sync_reader, &rc, 0, NULL);
        Sleep(40);
        DWORD old = 0;
        CHECK(VirtualProtect(rbuf, 4096, PAGE_READONLY, &old), "VirtualProtect rbuf RO");
        DWORD wr = 0;
        CHECK(WriteFile(h, "hello", 5, &wr, NULL) && wr == 5, "WriteFile echo trigger");
        CHECK(WaitForSingleObject(rth, 3000) == WAIT_OBJECT_0, "sync reader finished");
        CloseHandle(rth);
        CHECK(!rc.ok && rc.gle == ERROR_NOACCESS,
              "sync ReadFile fault expected ERROR_NOACCESS(998), got ok=%d gle=%lu", rc.ok, (unsigned long)rc.gle);
        VirtualFree(rbuf, 0, MEM_RELEASE);
    }
    CloseHandle(h);

    /* (b) Overlapped WriteFile hitting EFAULT on a pending write must complete with ERROR_NOACCESS, not spin */
    HANDLE ho = CreateFileA("COM7", GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    CHECK(ho != INVALID_HANDLE_VALUE, "CreateFile(COM7 overlapped)");
    if (ho != INVALID_HANDLE_VALUE) {
        COMMTIMEOUTS no_to = { 0, 0, 0, 0, 0 };
        SetCommTimeouts(ho, &no_to);
        PurgeComm(ho, PURGE_RXCLEAR | PURGE_TXCLEAR);
        size_t wsz = 512 * 1024;
        char *wbuf = (char *)VirtualAlloc(NULL, wsz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(wbuf != NULL, "VirtualAlloc wbuf");
        if (wbuf) {
            memset(wbuf, 'Z', wsz);
            OVERLAPPED ov;
            memset(&ov, 0, sizeof(ov));
            ov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
            DWORD wr = 0;
            BOOL wok = WriteFile(ho, wbuf, (DWORD)wsz, &wr, &ov);
            DWORD wgle = GetLastError();
            if (!wok && wgle == ERROR_IO_PENDING) {
                DWORD old = 0;
                CHECK(VirtualProtect(wbuf, wsz, PAGE_NOACCESS, &old), "VirtualProtect wbuf NOACCESS");
                /* Drain slave PTY RX while waiting so serial_loop.py's os.write(master, data)
                 * never blocks on a full 4 KiB PTY RX buffer and POLLOUT fires promptly. */
                DWORD w = WAIT_TIMEOUT;
                for (int i = 0; i < 100; i++) {
                    PurgeComm(ho, PURGE_RXCLEAR);
                    w = WaitForSingleObject(ov.hEvent, 10);
                    if (w != WAIT_TIMEOUT) break;
                }
                if (w == WAIT_TIMEOUT) {
                    CancelIoEx(ho, &ov);
                    WaitForSingleObject(ov.hEvent, 1000);
                    CHECK(0, "WriteFile EFAULT hung/spun comm engine");
                } else {
                    DWORD tr = 0;
                    BOOL gr = GetOverlappedResult(ho, &ov, &tr, FALSE);
                    DWORD ggle = GetLastError();
                    /* Either completed with ERROR_NOACCESS (EFAULT) or finished writing before VirtualProtect */
                    CHECK(!gr ? (ggle == ERROR_NOACCESS) : (tr == wsz),
                          "WriteFile EFAULT got gr=%d gle=%lu tr=%lu", gr, (unsigned long)ggle, (unsigned long)tr);
                }
            }
            PurgeComm(ho, PURGE_RXCLEAR);
            CloseHandle(ov.hEvent);
            VirtualFree(wbuf, 0, MEM_RELEASE);
        }
        CloseHandle(ho);
    }

    /* (c) Permanent write() error (EIO after master PTY hangup) must fail immediately with ERROR_IO_DEVICE */
    HANDLE hh = CreateFileA("COM7", GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(hh != INVALID_HANDLE_VALUE, "CreateFile(COM7 hangup)");
    if (hh != INVALID_HANDLE_VALUE) {
        /* Barrier: flush any leftover 'Z' bytes from step (b) through serial_loop.py by echoing a
         * unique 8-byte sentinel back, guaranteeing serial_loop.py is unblocked at select() and
         * reads "\0HANG UP\0" cleanly as a single 9-byte chunk. */
        COMMTIMEOUTS sync_to = { MAXDWORD, MAXDWORD, 100, 0, 100 };
        SetCommTimeouts(hh, &sync_to);
        const char sentinel[8] = { '!', 'S', 'Y', 'N', 'C', 'E', 'D', '!' };
        char ring[8] = { 0 };
        int matched = 0;
        DWORD sent = 0;
        for (int tries = 0; tries < 50 && sent < sizeof(sentinel); tries++) {
            if (sent == 0) {
                PurgeComm(hh, PURGE_RXCLEAR);
            } else {
                char dbuf[4096];
                DWORD dr = 0;
                if (ReadFile(hh, dbuf, sizeof(dbuf), &dr, NULL) && dr > 0) {
                    for (DWORD i = 0; i < dr && !matched; i++) {
                        memmove(ring, ring + 1, 7);
                        ring[7] = dbuf[i];
                        if (memcmp(ring, sentinel, sizeof(sentinel)) == 0) matched = 1;
                    }
                }
            }
            DWORD w = 0;
            if (WriteFile(hh, sentinel + sent, (DWORD)(sizeof(sentinel) - sent), &w, NULL) && w > 0)
                sent += w;
        }
        CHECK(sent == sizeof(sentinel), "WriteFile COM7 sync sentinel sent=%lu", (unsigned long)sent);
        for (int tries = 0; tries < 50 && !matched; tries++) {
            char dbuf[4096];
            DWORD dr = 0;
            if (ReadFile(hh, dbuf, sizeof(dbuf), &dr, NULL) && dr > 0) {
                for (DWORD i = 0; i < dr; i++) {
                    memmove(ring, ring + 1, 7);
                    ring[7] = dbuf[i];
                    if (memcmp(ring, sentinel, sizeof(sentinel)) == 0) { matched = 1; break; }
                }
            }
        }
        CHECK(matched, "COM7 sync sentinel echoed back");

        COMMTIMEOUTS no_to = { 0, 0, 0, 0, 0 };
        SetCommTimeouts(hh, &no_to);
        DWORD wr = 0;
        CHECK(WriteFile(hh, "\0HANG UP\0", 9, &wr, NULL) && wr == 9, "WriteFile HANG UP");
        Sleep(120); /* let serial_loop.py close master PTY */

        HANDLE self_th = NULL;
        DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), &self_th, 0, FALSE, DUPLICATE_SAME_ACCESS);
        HANDLE done_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
        struct comm_cancel_ctx cc = { self_th, done_ev };
        HANDLE wth = CreateThread(NULL, 0, comm_watchdog, &cc, 0, NULL);

        SetLastError(0);
        BOOL ok2 = WriteFile(hh, "X", 1, &wr, NULL);
        DWORD gle2 = GetLastError();
        SetEvent(done_ev);
        WaitForSingleObject(wth, 2000);
        CloseHandle(wth);
        CloseHandle(done_ev);
        CloseHandle(self_th);
        CHECK(!ok2 && gle2 == ERROR_IO_DEVICE,
              "WriteFile after PTY hangup expected ERROR_IO_DEVICE(1117), got ok=%d gle=%lu", ok2, (unsigned long)gle2);
        CloseHandle(hh);
    }
}

/* ================================================================== H13T-9 (rtl_ext.cpp) */

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    WCHAR *Buffer;
} USTR_t;

typedef LONG (WINAPI *fn_RtlInitUnicodeStringEx)(USTR_t *, const WCHAR *);
typedef LONG (WINAPI *fn_RtlDuplicateUnicodeString)(ULONG, const USTR_t *, USTR_t *);
typedef void (WINAPI *fn_RtlFreeUnicodeString)(USTR_t *);

static void test_h13t9_rtl_ext(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    fn_RtlInitUnicodeStringEx pInitEx = (fn_RtlInitUnicodeStringEx)(void *)GetProcAddress(nt, "RtlInitUnicodeStringEx");
    fn_RtlDuplicateUnicodeString pDup = (fn_RtlDuplicateUnicodeString)(void *)GetProcAddress(nt, "RtlDuplicateUnicodeString");
    fn_RtlFreeUnicodeString pFree = (fn_RtlFreeUnicodeString)(void *)GetProcAddress(nt, "RtlFreeUnicodeString");
    CHECK(pInitEx && pDup && pFree, "ntdll rtl_ext exports");
    if (!pInitEx || !pDup || !pFree) return;

    /* (a) RtlDuplicateUnicodeString with {Length=8, MaximumLength=8, Buffer=NULL} -> STATUS_INVALID_PARAMETER */
    USTR_t bad = { 8, 8, NULL };
    USTR_t dst = { 0x1234, 0x5678, (WCHAR *)(uintptr_t)0x1234 };
    g_arm = 1;
    if (setjmp(g_jb) == 0) {
        LONG st = pDup(0, &bad, &dst);
        g_arm = 0;
        CHECK((DWORD)st == 0xC000000Du, "RtlDuplicateUnicodeString(NULL buf)=%#lx", (unsigned long)st);
    } else {
        CHECK(0, "RtlDuplicateUnicodeString(NULL buf) crashed with AV");
    }

    /* (b) RtlDuplicateUnicodeString with PAGE_NOACCESS Buffer -> STATUS_ACCESS_VIOLATION, no heap leak */
    void *na = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(na != NULL, "VirtualAlloc na");
    if (na) {
        USTR_t bad2 = { 8, 8, (WCHAR *)na };
        g_arm = 1;
        if (setjmp(g_jb) == 0) {
            LONG st = pDup(1, &bad2, &dst);
            g_arm = 0;
            CHECK((DWORD)st == 0xC0000005u, "RtlDuplicateUnicodeString(NOACCESS buf)=%#lx", (unsigned long)st);
        } else {
            CHECK(0, "RtlDuplicateUnicodeString(NOACCESS buf) crashed with AV");
        }
        VirtualFree(na, 0, MEM_RELEASE);
    }

    /* (c) RtlInitUnicodeStringEx on 32768 non-NUL WCHARs abutting PAGE_NOACCESS -> STATUS_NAME_TOO_LONG */
    char *end = NULL;
    char *base = alloc_guarded_rw(16, &end); /* 64 KiB RW + 4 KiB NOACCESS */
    CHECK(base != NULL, "alloc_guarded_rw 64KiB");
    if (base) {
        WCHAR *w32768 = (WCHAR *)base;
        for (int i = 0; i < 32768; i++) w32768[i] = L'X';
        USTR_t u = { 99, 99, NULL };
        g_arm = 1;
        if (setjmp(g_jb) == 0) {
            LONG st = pInitEx(&u, w32768);
            g_arm = 0;
            CHECK((DWORD)st == 0xC0000106u && u.Length == 0 && u.MaximumLength == 0,
                  "RtlInitUnicodeStringEx(32768 non-NUL)=%#lx len=%u max=%u",
                  (unsigned long)st, u.Length, u.MaximumLength);
        } else {
            CHECK(0, "RtlInitUnicodeStringEx(32768 non-NUL) faulted on guard page");
        }

        /* Boundary: 32767 non-NUL WCHARs abutting guard page -> STATUS_NAME_TOO_LONG */
        WCHAR *w32767 = (WCHAR *)(end - 32767 * sizeof(WCHAR));
        g_arm = 1;
        if (setjmp(g_jb) == 0) {
            LONG st = pInitEx(&u, w32767);
            g_arm = 0;
            CHECK((DWORD)st == 0xC0000106u, "RtlInitUnicodeStringEx(32767 non-NUL)=%#lx", (unsigned long)st);
        } else {
            CHECK(0, "RtlInitUnicodeStringEx(32767 non-NUL) faulted on guard page");
        }

        /* Boundary: 32766 WCHARs + NUL abutting guard page -> STATUS_SUCCESS */
        WCHAR *w32766 = (WCHAR *)(end - 32767 * sizeof(WCHAR));
        w32766[32766] = 0;
        CHECK(pInitEx(&u, w32766) == 0 && u.Length == 0xFFFC && u.MaximumLength == 0xFFFE,
              "RtlInitUnicodeStringEx(32766+NUL) len=%u max=%u", u.Length, u.MaximumLength);

        VirtualFree(base, 0, MEM_RELEASE);
    }
}

/* ================================================================== H13T-10 (perflib.cpp) */

typedef struct {
    GUID CounterSetGuid;
    GUID ProviderGuid;
    ULONG NumCounters;
    ULONG InstanceType;
} PERF_CS_INFO;

typedef struct {
    ULONG CounterId;
    ULONG Type;
    ULONGLONG Attrib;
    ULONG Size;
    ULONG DetailLevel;
    LONG Scale;
    ULONG Offset;
} PERF_C_INFO;

typedef struct {
    GUID CounterSetGuid;
    ULONG dwSize;
    ULONG InstanceId;
    ULONG InstanceNameOffset;
    ULONG InstanceNameSize;
} PERF_CS_INST;

typedef struct {
    GUID CounterSetGuid;
    ULONG Status;
    ULONG Size;
    ULONG CounterId;
    ULONG InstanceId;
    ULONG Index;
    ULONG Reserved;
} PERF_CID;

static void test_h13t10_perflib(void)
{
    HMODULE adv = LoadLibraryA("advapi32.dll");
    CHECK(adv != NULL, "LoadLibrary(advapi32)");
    if (!adv) return;

    typedef ULONG (WINAPI *fn_Start)(GUID *, void *, HANDLE *);
    typedef ULONG (WINAPI *fn_Stop)(HANDLE);
    typedef ULONG (WINAPI *fn_SetInfo)(HANDLE, void *, ULONG);
    typedef PERF_CS_INST *(WINAPI *fn_CreateInst)(HANDLE, const GUID *, const WCHAR *, ULONG);
    typedef PERF_CS_INST *(WINAPI *fn_QueryInst)(HANDLE, const GUID *, const WCHAR *, ULONG);
    typedef ULONG (WINAPI *fn_SetUL)(HANDLE, PERF_CS_INST *, ULONG, ULONG);
    typedef ULONG (WINAPI *fn_OpenQ)(const WCHAR *, HANDLE *);
    typedef ULONG (WINAPI *fn_CloseQ)(HANDLE);
    typedef ULONG (WINAPI *fn_AddC)(HANDLE, PERF_CID *, DWORD);
    typedef ULONG (WINAPI *fn_QInfo)(HANDLE, PERF_CID *, DWORD, DWORD *);
    typedef ULONG (WINAPI *fn_QData)(HANDLE, void *, DWORD, DWORD *);
    typedef ULONG (WINAPI *fn_EnumCS)(const WCHAR *, GUID *, DWORD, DWORD *);
    typedef ULONG (WINAPI *fn_EnumInst)(const WCHAR *, const GUID *, void *, DWORD, DWORD *);
    typedef ULONG (WINAPI *fn_QReg)(const WCHAR *, const GUID *, ULONG, DWORD, BYTE *, DWORD, DWORD *);

    fn_Start pStart = (fn_Start)(void *)GetProcAddress(adv, "PerfStartProvider");
    fn_Stop pStop = (fn_Stop)(void *)GetProcAddress(adv, "PerfStopProvider");
    fn_SetInfo pSetInfo = (fn_SetInfo)(void *)GetProcAddress(adv, "PerfSetCounterSetInfo");
    fn_CreateInst pCreateInst = (fn_CreateInst)(void *)GetProcAddress(adv, "PerfCreateInstance");
    fn_QueryInst pQueryInst = (fn_QueryInst)(void *)GetProcAddress(adv, "PerfQueryInstance");
    fn_SetUL pSetUL = (fn_SetUL)(void *)GetProcAddress(adv, "PerfSetULongCounterValue");
    fn_OpenQ pOpenQ = (fn_OpenQ)(void *)GetProcAddress(adv, "PerfOpenQueryHandle");
    fn_CloseQ pCloseQ = (fn_CloseQ)(void *)GetProcAddress(adv, "PerfCloseQueryHandle");
    fn_AddC pAddC = (fn_AddC)(void *)GetProcAddress(adv, "PerfAddCounters");
    fn_QInfo pQInfo = (fn_QInfo)(void *)GetProcAddress(adv, "PerfQueryCounterInfo");
    fn_QData pQData = (fn_QData)(void *)GetProcAddress(adv, "PerfQueryCounterData");
    fn_EnumCS pEnumCS = (fn_EnumCS)(void *)GetProcAddress(adv, "PerfEnumerateCounterSet");
    fn_EnumInst pEnumInst = (fn_EnumInst)(void *)GetProcAddress(adv, "PerfEnumerateCounterSetInstances");
    fn_QReg pQReg = (fn_QReg)(void *)GetProcAddress(adv, "PerfQueryCounterSetRegistrationInfo");
    CHECK(pStart && pStop && pSetInfo && pCreateInst && pQueryInst && pSetUL &&
          pOpenQ && pCloseQ && pAddC && pQInfo && pQData && pEnumCS && pEnumInst && pQReg, "perflib exports");
    if (!pStart || !pSetInfo || !pOpenQ || !pQData) return;

    void *na = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(na != NULL, "VirtualAlloc na");
    if (!na) return;

    GUID prov_g = { 0x14401001, 0x1111, 0x2222, { 1,2,3,4,5,6,7,8 } };
    GUID set_g  = { 0x14401002, 0x1111, 0x2222, { 1,2,3,4,5,6,7,9 } };
    HANDLE prov = NULL;
    CHECK(pStart(&prov_g, NULL, &prov) == 0 && prov != NULL, "PerfStartProvider");

    /* (a) Unprobed tmpl & huge/overflowing NumCounters */
    g_arm = 1;
    if (setjmp(g_jb) == 0) {
        ULONG r = pSetInfo(prov, na, 128);
        g_arm = 0;
        CHECK(r == ERROR_NOACCESS || r == ERROR_INVALID_PARAMETER, "PerfSetCounterSetInfo(na)=%lu", (unsigned long)r);
    } else {
        CHECK(0, "PerfSetCounterSetInfo(na) crashed with AV");
    }

    PERF_CS_INFO bad_cs;
    memset(&bad_cs, 0, sizeof(bad_cs));
    bad_cs.CounterSetGuid = set_g;
    bad_cs.ProviderGuid = prov_g;
    bad_cs.NumCounters = 0x10000001u;
    CHECK(pSetInfo(prov, &bad_cs, sizeof(bad_cs)) == ERROR_INVALID_PARAMETER, "PerfSetCounterSetInfo(ovf)");
    bad_cs.NumCounters = 50000000u;
    CHECK(pSetInfo(prov, &bad_cs, 0xFFFFFFFFu) == ERROR_NOACCESS, "PerfSetCounterSetInfo(unreadable huge)");

    /* Register valid multi-instance counterset */
    struct {
        PERF_CS_INFO hdr;
        PERF_C_INFO c0;
    } tmpl;
    memset(&tmpl, 0, sizeof(tmpl));
    tmpl.hdr.CounterSetGuid = set_g;
    tmpl.hdr.ProviderGuid = prov_g;
    tmpl.hdr.NumCounters = 1;
    tmpl.hdr.InstanceType = 2; /* PERF_COUNTERSET_MULTI_INSTANCES */
    tmpl.c0.CounterId = 1;
    tmpl.c0.Type = 0x00010000u; /* PERF_COUNTER_RAWCOUNT */
    tmpl.c0.Size = 4;
    CHECK(pSetInfo(prov, &tmpl, sizeof(tmpl)) == 0, "PerfSetCounterSetInfo(valid)");

    PERF_CS_INST *inst = pCreateInst(prov, &set_g, L"InstAlpha", 7);
    CHECK(inst != NULL, "PerfCreateInstance");
    if (inst) CHECK(pSetUL(prov, inst, 1, 42) == 0, "PerfSetULongCounterValue");

    /* (b) Unprobed szMachine & consumer APIs with PAGE_NOACCESS */
    HANDLE hq = NULL;
    DWORD actual = 0;
    g_arm = 1;
    if (setjmp(g_jb) == 0) {
        ULONG r1 = pOpenQ((const WCHAR *)na, &hq);
        ULONG r2 = pEnumCS((const WCHAR *)na, NULL, 0, &actual);
        ULONG r5 = pEnumInst((const WCHAR *)na, &set_g, NULL, 0, &actual);
        ULONG r8 = pQReg((const WCHAR *)na, &set_g, 1, 0, NULL, 0, &actual);
        g_arm = 0;
        CHECK(r1 == ERROR_NOACCESS && r2 == ERROR_NOACCESS && r5 == ERROR_NOACCESS && r8 == ERROR_NOACCESS,
              "consumer szMachine(na) r=%lu,%lu,%lu,%lu",
              (unsigned long)r1, (unsigned long)r2, (unsigned long)r5, (unsigned long)r8);
    } else {
        CHECK(0, "consumer szMachine(na) crashed with AV");
    }

    CHECK(pOpenQ(NULL, &hq) == 0 && hq != NULL, "PerfOpenQueryHandle");
    if (hq) {
        struct {
            PERF_CID id;
            WCHAR name[16];
        } req;
        memset(&req, 0, sizeof(req));
        req.id.CounterSetGuid = set_g;
        req.id.Size = (ULONG)((sizeof(PERF_CID) + 10 * sizeof(WCHAR) + 7) & ~7u);
        req.id.CounterId = 1;
        req.id.InstanceId = 7;
        memcpy(req.name, L"InstAlpha", 10 * sizeof(WCHAR));
        CHECK(pAddC(hq, &req.id, req.id.Size) == 0 && req.id.Status == 0, "PerfAddCounters");

        /* Consumer output writes to PAGE_NOACCESS raise clean AV outside perf_lock (no host crash/leak) */
        for (int which = 0; which < 6; which++) {
            int caught = 0;
            g_arm = 1;
            if (setjmp(g_jb) == 0) {
                if (which == 0) pQInfo(hq, (PERF_CID *)na, 4096, &actual);
                else if (which == 1) pQData(hq, na, 4096, &actual);
                else if (which == 2) pEnumCS(NULL, (GUID *)na, 16, &actual);
                else if (which == 3) pEnumInst(NULL, &set_g, na, 4096, &actual);
                else if (which == 4) pQReg(NULL, &set_g, 1, 0, (BYTE *)na, 4096, &actual);
                else pQData(hq, NULL, 0, (DWORD *)na);
                g_arm = 0;
            } else {
                caught = 1;
            }
            CHECK(caught == 1, "consumer #%d(na out) expected clean AV", which);
        }

        /* (c) Corrupt guest-visible PerfCountersetInstance header fields and query safely */
        if (inst) {
            inst->InstanceNameOffset = 0x7FFFFFFFu;
            inst->InstanceNameSize = 0x7FFFFFFFu;
            inst->InstanceId = 0xDEADu;
            memset(&inst->CounterSetGuid, 0xCC, sizeof(GUID));

            BYTE qbuf[512];
            actual = 0;
            CHECK(pQData(hq, qbuf, sizeof(qbuf), &actual) == 0 && actual > 0, "PerfQueryCounterData after guest corrupt");
            CHECK(pEnumInst(NULL, &set_g, qbuf, sizeof(qbuf), &actual) == 0 && actual > 0, "PerfEnumerateInstances after guest corrupt");
            CHECK(pQueryInst(prov, &set_g, L"InstAlpha", 7) == inst, "PerfQueryInstance after guest corrupt");
            CHECK(pCreateInst(prov, &set_g, L"InstAlpha", 7) == NULL && GetLastError() == ERROR_ALREADY_EXISTS,
                  "PerfCreateInstance dup after guest corrupt");
            CHECK(pSetUL(prov, inst, 1, 99) == 0, "PerfSetULongCounterValue after guest corrupt");
        }
        pCloseQ(hq);
    }
    pStop(prov);
    VirtualFree(na, 0, MEM_RELEASE);
}

/* ================================================================== H13T-11 (icu.cpp) */

typedef void (__cdecl *ucnv_cb_from_u_write_bytes_t)(void *, const char *, int32_t, int32_t, int *);
typedef void (__cdecl *ucnv_cb_to_u_write_uchars_t)(void *, const WCHAR *, int32_t, int32_t, int *);
typedef void (__cdecl *ucnv_from_u_cb_t)(const void *, void *, const WCHAR *, int32_t, int32_t, int, int *);
typedef void (__cdecl *ucnv_to_u_cb_t)(const void *, void *, const char *, int32_t, int, int *);

static ucnv_cb_from_u_write_bytes_t g_cb_write_bytes;
static ucnv_cb_to_u_write_uchars_t g_cb_write_uchars;
static volatile LONG g_from_cb_calls;
static volatile LONG g_to_cb_calls;

static void __cdecl my_from_u_cb(const void *ctx, void *args, const WCHAR *units, int32_t len, int32_t cp, int reason, int *err)
{
    (void)units; (void)len; (void)cp;
    if (reason == 0 /* UCNV_UNASSIGNED */ || reason == 1 /* UCNV_ILLEGAL */) {
        /* Invoke Win32 APIs and ICU callback helper from inside guest callback (tests AppCall on x64) */
        DWORD tid = GetCurrentThreadId();
        MEMORY_BASIC_INFORMATION mbi;
        VirtualQuery((LPCVOID)(uintptr_t)&my_from_u_cb, &mbi, sizeof(mbi));
        SetLastError(0x1440u);
        if (tid != 0 && GetLastError() == 0x1440u && ctx == (const void *)(uintptr_t)0xCAFE) {
            InterlockedIncrement(&g_from_cb_calls);
        }
        *err = 0;
        g_cb_write_bytes(args, "?", 1, 0, err);
    }
}

static void __cdecl my_to_u_cb(const void *ctx, void *args, const char *units, int32_t len, int reason, int *err)
{
    (void)units; (void)len;
    if (reason == 0 || reason == 1) {
        DWORD tid = GetCurrentThreadId();
        SetLastError(0x1441u);
        if (tid != 0 && GetLastError() == 0x1441u && ctx == (const void *)(uintptr_t)0xBEEF) {
            InterlockedIncrement(&g_to_cb_calls);
        }
        *err = 0;
        WCHAR sub = L'!';
        g_cb_write_uchars(args, &sub, 1, 0, err);
    }
}

static void test_h13t11_icu(void)
{
    HMODULE hIcu = LoadLibraryA("icu.dll");
    CHECK(hIcu != NULL, "LoadLibrary(icu.dll)");
    if (!hIcu) return;

    /* (a) SortGetHandle & GetDefaultICUGroupingLetters with >=128-WCHAR readable locale must return ERROR_INVALID_PARAMETER, NOT AV */
    typedef HANDLE (WINAPI *fn_SortGetHandle)(const WCHAR *, DWORD, void *);
    typedef HANDLE (WINAPI *fn_GetGroup)(const WCHAR *);
    fn_SortGetHandle pSortGet = (fn_SortGetHandle)(void *)GetProcAddress(hIcu, "SortGetHandle");
    fn_GetGroup pGetGroup = (fn_GetGroup)(void *)GetProcAddress(hIcu, "GetDefaultICUGroupingLetters");
    CHECK(pSortGet && pGetGroup, "SortGetHandle / GetDefaultICUGroupingLetters exports");
    if (pSortGet && pGetGroup) {
        WCHAR long_loc[140];
        for (int i = 0; i < 130; i++) long_loc[i] = L'a';
        long_loc[130] = 0;

        g_arm = 1;
        if (setjmp(g_jb) == 0) {
            SetLastError(0);
            HANDLE hs = pSortGet(long_loc, 0, NULL);
            g_arm = 0;
            CHECK(hs == NULL && GetLastError() == ERROR_INVALID_PARAMETER,
                  "SortGetHandle(130-WCHAR) hs=%p gle=%lu", hs, (unsigned long)GetLastError());
        } else {
            CHECK(0, "SortGetHandle(130-WCHAR readable) raised spurious AV");
        }

        SetLastError(0);
        HANDLE hg = pGetGroup(long_loc);
        CHECK(hg == NULL && GetLastError() == ERROR_INVALID_PARAMETER,
              "GetDefaultICUGroupingLetters(130-WCHAR) hg=%p gle=%lu", hg, (unsigned long)GetLastError());

        /* Unreadable pointer to SortGetHandle must still raise AV */
        void *na = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
        if (na) {
            int caught_av = 0;
            g_arm = 1;
            if (setjmp(g_jb) == 0) {
                pSortGet((const WCHAR *)na, 0, NULL);
                g_arm = 0;
            } else {
                caught_av = 1;
            }
            CHECK(caught_av == 1, "SortGetHandle(PAGE_NOACCESS) must raise AV");
            VirtualFree(na, 0, MEM_RELEASE);
        }
    }

    /* (b) Custom UCNV FromU / ToU callbacks calling Win32 APIs and ucnv_cb*Write* */
    typedef void *(__cdecl *fn_ucnv_open)(const char *, int *);
    typedef void (__cdecl *fn_ucnv_close)(void *);
    typedef void (__cdecl *fn_ucnv_setFrom)(void *, ucnv_from_u_cb_t, const void *, ucnv_from_u_cb_t *, const void **, int *);
    typedef void (__cdecl *fn_ucnv_setTo)(void *, ucnv_to_u_cb_t, const void *, ucnv_to_u_cb_t *, const void **, int *);
    typedef void (__cdecl *fn_ucnv_fromU)(void *, char **, const char *, const WCHAR **, const WCHAR *, int32_t *, signed char, int *);
    typedef void (__cdecl *fn_ucnv_toU)(void *, WCHAR **, const WCHAR *, const char **, const char *, int32_t *, signed char, int *);

    fn_ucnv_open pOpen = (fn_ucnv_open)(void *)GetProcAddress(hIcu, "ucnv_open");
    fn_ucnv_close pClose = (fn_ucnv_close)(void *)GetProcAddress(hIcu, "ucnv_close");
    fn_ucnv_setFrom pSetFrom = (fn_ucnv_setFrom)(void *)GetProcAddress(hIcu, "ucnv_setFromUCallBack");
    fn_ucnv_setTo pSetTo = (fn_ucnv_setTo)(void *)GetProcAddress(hIcu, "ucnv_setToUCallBack");
    fn_ucnv_fromU pFromU = (fn_ucnv_fromU)(void *)GetProcAddress(hIcu, "ucnv_fromUnicode");
    fn_ucnv_toU pToU = (fn_ucnv_toU)(void *)GetProcAddress(hIcu, "ucnv_toUnicode");
    g_cb_write_bytes = (ucnv_cb_from_u_write_bytes_t)(void *)GetProcAddress(hIcu, "ucnv_cbFromUWriteBytes");
    g_cb_write_uchars = (ucnv_cb_to_u_write_uchars_t)(void *)GetProcAddress(hIcu, "ucnv_cbToUWriteUChars");
    CHECK(pOpen && pClose && pSetFrom && pSetTo && pFromU && pToU && g_cb_write_bytes && g_cb_write_uchars, "ucnv exports");
    if (pOpen && pClose && pSetFrom && pSetTo && pFromU && pToU && g_cb_write_bytes && g_cb_write_uchars) {
        int err = 0;
        void *cnv = pOpen("US-ASCII", &err);
        CHECK(cnv != NULL && err <= 0, "ucnv_open(US-ASCII) err=%d", err);
        if (cnv) {
            ucnv_from_u_cb_t old_f = NULL;
            const void *old_fc = NULL;
            pSetFrom(cnv, my_from_u_cb, (const void *)(uintptr_t)0xCAFE, &old_f, &old_fc, &err);
            CHECK(err <= 0, "ucnv_setFromUCallBack err=%d", err);

            WCHAR src[3] = { L'A', 0x00E9, L'B' };
            const WCHAR *sp = src;
            char dst[16] = { 0 };
            char *dp = dst;
            pFromU(cnv, &dp, dst + sizeof(dst), &sp, src + 3, NULL, 1, &err);
            CHECK(err <= 0 && (dp - dst) == 3 && memcmp(dst, "A?B", 3) == 0 && g_from_cb_calls == 1,
                  "ucnv_fromUnicode custom cb err=%d out='%.3s' calls=%ld", err, dst, (long)g_from_cb_calls);

            ucnv_to_u_cb_t old_t = NULL;
            const void *old_tc = NULL;
            err = 0;
            pSetTo(cnv, my_to_u_cb, (const void *)(uintptr_t)0xBEEF, &old_t, &old_tc, &err);
            CHECK(err <= 0, "ucnv_setToUCallBack err=%d", err);

            char bsrc[3] = { 'X', (char)0xFF, 'Y' };
            const char *bsp = bsrc;
            WCHAR wdst[16] = { 0 };
            WCHAR *wdp = wdst;
            pToU(cnv, &wdp, wdst + 16, &bsp, bsrc + 3, NULL, 1, &err);
            CHECK(err <= 0 && (wdp - wdst) == 3 && wdst[0] == L'X' && wdst[1] == L'!' && wdst[2] == L'Y' && g_to_cb_calls == 1,
                  "ucnv_toUnicode custom cb err=%d calls=%ld", err, (long)g_to_cb_calls);

            pClose(cnv);
        }
    }
}

int main(int argc, char **argv)
{
    if (argc >= 4 && !strcmp(argv[1], "child_wait")) {
        HANDLE rdy = OpenEventA(EVENT_MODIFY_STATE, FALSE, argv[2]);
        HANDLE stp = OpenEventA(SYNCHRONIZE, FALSE, argv[3]);
        if (rdy) { SetEvent(rdy); CloseHandle(rdy); }
        if (stp) { WaitForSingleObject(stp, 4000); CloseHandle(stp); }
        return 0;
    }
    const char *only = (argc > 1) ? argv[1] : NULL;
    PVOID vh = AddVectoredExceptionHandler(1, test_veh);
    if (!only || !strcmp(only, "atom"))    test_h13t4_atom();
    if (!only || !strcmp(only, "ntatom"))  test_h13t20_nt_query_atom();
    if (!only || !strcmp(only, "dbgeng"))  test_h13t5_and_h13t22_dbgeng();
    if (!only || !strcmp(only, "comm"))    test_h13t6_comm();
    if (!only || !strcmp(only, "rtlext"))  test_h13t9_rtl_ext();
    if (!only || !strcmp(only, "perflib")) test_h13t10_perflib();
    if (!only || !strcmp(only, "icu"))     test_h13t11_icu();
    if (vh) RemoveVectoredExceptionHandler(vh);
    if (g_fails) {
        printf("TEST_H13_W11A2_SYS_RT_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H13_W11A2_SYS_RT_1440 OK\n");
    return 0;
}
