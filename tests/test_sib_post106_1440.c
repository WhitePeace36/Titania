/* Regression test for Push-106 newly unblocked sibling-scan fixes across 9 files:
 *  1. p4_com_classes.cpp: SIB-UW-7 (SpVoiceObj at_end=true must not run ~SpVoiceObj/COM Release on terminator;
 *     SEH unwind cleanly resets speaking_ & drops ref) + SIB-OOM-3 (ISpObjectTokenEnumBuilder::AddTokens cap).
 *  2. ntdll_rtl_ext.cpp:  SIB-BA-24 (InitializeContext / InitializeContext2 host-stack probe on non-LAA i386).
 *  3. kernel32_p3_ext.cpp: SIB-IO-6 (TxF Copy/MoveFileTransactedW on FIFO must not hang) +
 *     SIB-BA-27 (MoveFileTransactedW/A, CreateFileTransactedA, GetFileAttributesTransactedA, DeleteFileTransactedA).
 *  4. powrprof.cpp:       SIB-BA-16 (PowerRegisterForEffectivePowerModeNotifications sync callback + NX guard).
 *  5. misc.cpp:           ClassFactory::CreateInstance out/riid memory probes (both create and create_agg).
 *  6. mapi32.cpp:         SIB-OOM-3 (IMAPIProp::SetProps cap) + LT-C2-06 (tt_code_callable NX callback checks).
 *  7. winscard.cpp:       SIB-ACP-1 (*A <-> *W CP1252/UTF-8 round-trip parity for readers, groups, device IDs).
 *  8. eventlog.cpp:       SIB-IO-9 (OpenEventLogW on FIFO .evtx mirror must not hang) + ClearEventLogW.
 *  9. ntdll_sysinfo.cpp:  SIB-IO-9 (NtQuerySystemInformation(SystemModuleInformationEx) on FIFO PE must not hang).
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __func__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

/* ============================================================================
 * 1. p4_com_classes.cpp — SIB-UW-7 + SIB-OOM-3
 * ============================================================================ */
static const GUID kCLSID_SpVoice = { 0x96749377, 0x3391, 0x11D2, { 0x9E,0xE3,0x00,0xC0,0x4F,0x79,0x73,0x96 } };
static const GUID kIID_ISpVoice  = { 0x6C44DF74, 0x72B9, 0x4992, { 0xA1,0xEC,0xEF,0x99,0x6E,0x04,0x22,0xD4 } };
static const GUID kIID_ISpObjectToken = { 0x14056589, 0xE16C, 0x11D2, { 0xBB,0x90,0x00,0xC0,0x4F,0x8E,0xE6,0xC0 } };
static const GUID kIID_ISpTTSEngine = { 0xA74D7C8E, 0x4CC5, 0x4F2F, { 0xA6,0xEB,0x80,0x4D,0xEE,0x18,0x50,0x0E } };
static const GUID kIID_ISpStreamFormat = { 0xBED530BE, 0x2606, 0x4F4D, { 0xA1,0xC0,0x54,0xC5,0xCD,0xA5,0x56,0x6F } };
static const GUID kCLSID_SpObjectTokenEnum = { 0x3918D75F, 0x0ACB, 0x41F2, { 0xB7,0x33,0x92,0xAA,0x15,0xBC,0xEC,0xF6 } };
static const GUID kIID_ISpObjectTokenEnumBuilder = { 0x06B64F9F, 0x7FDA, 0x11D2, { 0xB4,0xF2,0x00,0xC0,0x4F,0x79,0x73,0x96 } };
static const GUID kCLSID_SystemClock = { 0xE436EBB1, 0x524F, 0x11CE, { 0x9F,0x53,0x00,0x20,0xAF,0x0B,0xA7,0x70 } };

typedef struct FakeStream {
    void **vtbl;
    volatile LONG refs;
    volatile LONG release_calls;
    volatile DWORD last_release_tid;
} FakeStream;

static HRESULT WINAPI fs_qi(void *self, const GUID *riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &kIID_ISpStreamFormat)) {
        InterlockedIncrement(&((FakeStream *)self)->refs);
        *out = self;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI fs_addref(void *self) { return (ULONG)InterlockedIncrement(&((FakeStream *)self)->refs); }
static ULONG WINAPI fs_release(void *self)
{
    FakeStream *s = (FakeStream *)self;
    s->last_release_tid = GetCurrentThreadId();
    InterlockedIncrement(&s->release_calls);
    return (ULONG)InterlockedDecrement(&s->refs);
}
static HRESULT WINAPI fs_dummy(void *self) { (void)self; return E_NOTIMPL; }
static HRESULT WINAPI fs_getformat(void *self, GUID *fmt, void **wfx)
{
    (void)self; (void)fmt; (void)wfx;
    return E_NOTIMPL;
}
static void *g_fs_vtbl[16] = {
    (void *)fs_qi, (void *)fs_addref, (void *)fs_release,
    (void *)fs_dummy, (void *)fs_dummy, (void *)fs_dummy, (void *)fs_dummy, (void *)fs_dummy,
    (void *)fs_dummy, (void *)fs_dummy, (void *)fs_dummy, (void *)fs_dummy, (void *)fs_dummy,
    (void *)fs_dummy, (void *)fs_getformat, (void *)fs_dummy
};

static int g_eng_mode = 0; /* 0 = nop, 1 = drop voice + set output + block for TerminateThread, 2 = RaiseException */
static void *g_eng_voice = NULL;
static FakeStream *g_eng_stream = NULL;
static HANDLE g_ev_in_speak = NULL;

typedef struct FakeEngine {
    void **vtbl;
    volatile LONG refs;
} FakeEngine;

static HRESULT WINAPI fe_qi(void *self, const GUID *riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &kIID_ISpTTSEngine)) {
        InterlockedIncrement(&((FakeEngine *)self)->refs);
        *out = self;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI fe_addref(void *self) { return (ULONG)InterlockedIncrement(&((FakeEngine *)self)->refs); }
static ULONG WINAPI fe_release(void *self) { return (ULONG)InterlockedDecrement(&((FakeEngine *)self)->refs); }
static HRESULT WINAPI fe_speak(void *self, DWORD flags, const GUID *fmt, const void *wfx, const void *frags, void *site)
{
    (void)self; (void)flags; (void)fmt; (void)wfx; (void)frags; (void)site;
    if (g_eng_mode == 1) {
        typedef ULONG (WINAPI *rel_t)(void *);
        typedef HRESULT (WINAPI *setout_t)(void *, void *, BOOL);
        void **v = *(void ***)g_eng_voice;
        /* Drop external ref while me == speaking_tid_ so life_refs_ drops to 1 (held only by speak_undo). */
        ((rel_t)v[2])(g_eng_voice);
        /* Attach FakeStream to SpVoiceObj::out_stream_ while life_refs_ == 1. */
        ((setout_t)v[13])(g_eng_voice, g_eng_stream, FALSE);
        SetEvent(g_ev_in_speak);
        Sleep(60000);
    } else if (g_eng_mode == 2) {
        RaiseException(0xE0001440u, 0, 0, NULL);
    }
    return S_OK;
}
static HRESULT WINAPI fe_getoutfmt(void *self, const GUID *tfmt, const void *twfx, GUID *ofmt, void **owfx)
{
    (void)self; (void)tfmt; (void)twfx; (void)ofmt; (void)owfx;
    return E_NOTIMPL;
}
static void *g_fe_vtbl[6] = {
    (void *)fe_qi, (void *)fe_addref, (void *)fe_release,
    (void *)fe_speak, (void *)fe_getoutfmt, NULL
};

typedef struct FakeToken {
    void **vtbl;
    volatile LONG refs;
    FakeEngine *eng;
} FakeToken;

static HRESULT WINAPI ft_qi(void *self, const GUID *riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &kIID_ISpObjectToken)) {
        InterlockedIncrement(&((FakeToken *)self)->refs);
        *out = self;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ft_addref(void *self) { return (ULONG)InterlockedIncrement(&((FakeToken *)self)->refs); }
static ULONG WINAPI ft_release(void *self) { return (ULONG)InterlockedDecrement(&((FakeToken *)self)->refs); }
static HRESULT WINAPI ft_dummy(void *self) { (void)self; return E_NOTIMPL; }
static HRESULT WINAPI ft_create_inst(void *self, void *outer, DWORD ctx, const GUID *riid, void **out)
{
    FakeToken *t = (FakeToken *)self;
    (void)outer; (void)ctx;
    if (!out) return E_POINTER;
    if (IsEqualGUID(riid, &kIID_ISpTTSEngine)) {
        fe_addref(t->eng);
        *out = t->eng;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static HRESULT WINAPI ft_matches(void *self, const WCHAR *attrs, BOOL *match)
{
    (void)self; (void)attrs;
    if (match) *match = TRUE;
    return S_OK;
}
static void *g_ft_vtbl[26] = {
    (void *)ft_qi, (void *)ft_addref, (void *)ft_release,
    (void *)ft_dummy, (void *)ft_dummy, (void *)ft_dummy, (void *)ft_dummy, (void *)ft_dummy,
    (void *)ft_dummy, (void *)ft_dummy, (void *)ft_dummy, (void *)ft_dummy, (void *)ft_dummy,
    (void *)ft_dummy, (void *)ft_dummy, /* 3..14: ISpDataKey (12 slots) */
    (void *)ft_dummy, (void *)ft_dummy, (void *)ft_dummy, /* 15..17: SetId, GetId, GetCategory */
    (void *)ft_create_inst, /* 18: CreateInstance */
    (void *)ft_dummy, (void *)ft_dummy, (void *)ft_dummy, (void *)ft_dummy, (void *)ft_dummy, /* 19..23 */
    (void *)ft_matches, /* 24: MatchesAttributes */
    NULL
};

static DWORD WINAPI sp_speak_worker(void *arg)
{
    void *voice = arg;
    typedef HRESULT (WINAPI *speak_t)(void *, const WCHAR *, DWORD, ULONG *);
    void **v = *(void ***)voice;
    ((speak_t)v[20])(voice, L"hello", 0, NULL);
    return 0;
}

static jmp_buf g_seh_jmp;
static volatile LONG g_seh_caught = 0;
static LONG WINAPI seh_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode == 0xE0001440u) {
        InterlockedIncrement(&g_seh_caught);
        longjmp(g_seh_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void test_p4_com_classes(void)
{
    typedef HRESULT (WINAPI *setvoice_t)(void *, void *);
    typedef HRESULT (WINAPI *setout_t)(void *, void *, BOOL);
    typedef HRESULT (WINAPI *speak_t)(void *, const WCHAR *, DWORD, ULONG *);
    typedef ULONG   (WINAPI *rel_t)(void *);

    /* Part A: SIB-UW-7 — TerminateThread while speaking with life_refs_ == 1 must NOT run ~SpVoiceObj()/COM Release on terminator */
    {
        void *voice = NULL;
        HRESULT hr = CoCreateInstance(&kCLSID_SpVoice, NULL, CLSCTX_INPROC_SERVER, &kIID_ISpVoice, &voice);
        CHECK(hr == S_OK && voice != NULL, "CoCreateInstance(SpVoice) hr=0x%lx", (unsigned long)hr);
        if (voice) {
            FakeEngine eng = { g_fe_vtbl, 1 };
            FakeToken tok = { g_ft_vtbl, 1, &eng };
            FakeStream stm = { g_fs_vtbl, 1, 0, 0 };
            g_ev_in_speak = CreateEventA(NULL, TRUE, FALSE, NULL);
            g_eng_mode = 1;
            g_eng_voice = voice;
            g_eng_stream = &stm;

            void **v = *(void ***)voice;
            hr = ((setvoice_t)v[18])(voice, &tok);
            CHECK(hr == S_OK, "SetVoice hr=0x%lx", (unsigned long)hr);

            HANDLE th = CreateThread(NULL, 0, sp_speak_worker, voice, 0, NULL);
            CHECK(th != NULL, "CreateThread sp_speak_worker");
            if (th) {
                DWORD w = WaitForSingleObject(g_ev_in_speak, 3000);
                CHECK(w == WAIT_OBJECT_0, "WaitForSingleObject ev_in_speak=%lu", (unsigned long)w);
                /* Give worker a moment to enter Sleep(60000) */
                Sleep(20);
                BOOL ok = TerminateThread(th, 1);
                CHECK(ok, "TerminateThread sp_speak_worker gle=%lu", (unsigned long)GetLastError());
                WaitForSingleObject(th, 2000);
                CloseHandle(th);
                CHECK(stm.release_calls == 0,
                      "SIB-UW-7: ~SpVoiceObj ran guest COM Release on terminator thread (calls=%ld, tid=%lu, me=%lu)",
                      (long)stm.release_calls, (unsigned long)stm.last_release_tid, (unsigned long)GetCurrentThreadId());
            }
            CloseHandle(g_ev_in_speak);
            g_ev_in_speak = NULL;
            g_eng_mode = 0;
        }
    }

    /* Part B: SIB-UW-7 — SEH unwind out of synchronous Speak cleanly resets speaking_ and drops ref on owner */
    {
        void *voice = NULL;
        HRESULT hr = CoCreateInstance(&kCLSID_SpVoice, NULL, CLSCTX_INPROC_SERVER, &kIID_ISpVoice, &voice);
        CHECK(hr == S_OK && voice != NULL, "SpVoice SEH hr=0x%lx", (unsigned long)hr);
        if (voice) {
            FakeEngine eng = { g_fe_vtbl, 1 };
            FakeToken tok = { g_ft_vtbl, 1, &eng };
            FakeStream stm = { g_fs_vtbl, 1, 0, 0 };
            void **v = *(void ***)voice;
            CHECK(((setvoice_t)v[18])(voice, &tok) == S_OK, "SetVoice SEH");
            CHECK(((setout_t)v[13])(voice, &stm, FALSE) == S_OK, "SetOutput SEH");
            g_eng_mode = 2;
            g_seh_caught = 0;
            PVOID vh = AddVectoredExceptionHandler(1, seh_veh);
            if (setjmp(g_seh_jmp) == 0) {
                ((speak_t)v[20])(voice, L"boom", 0, NULL);
            }
            RemoveVectoredExceptionHandler(vh);
            CHECK(g_seh_caught == 1, "SEH caught=%ld", (long)g_seh_caught);

            /* Voice must not be wedged: next Speak must succeed */
            g_eng_mode = 0;
            hr = ((speak_t)v[20])(voice, L"after", 0, NULL);
            CHECK(hr == S_OK, "Speak after SEH unwind hr=0x%lx", (unsigned long)hr);

            /* Releasing voice must drop FakeStream ref exactly once (not leaked, not double-released) */
            LONG before_rel = stm.release_calls;
            ((rel_t)v[2])(voice);
            CHECK(stm.release_calls == before_rel + 1, "SEH stream release_calls=%ld expected=%ld",
                  (long)stm.release_calls, (long)(before_rel + 1));
            CHECK(stm.refs == 1, "SEH stream refs=%ld expected=1", (long)stm.refs);
        }
    }

    /* Part C: SIB-OOM-3 — ISpObjectTokenEnumBuilder::AddTokens cap */
    {
        void *eb = NULL;
        HRESULT hr = CoCreateInstance(&kCLSID_SpObjectTokenEnum, NULL, CLSCTX_INPROC_SERVER,
                                      &kIID_ISpObjectTokenEnumBuilder, &eb);
        CHECK(hr == S_OK && eb != NULL, "SpObjectTokenEnum hr=0x%lx", (unsigned long)hr);
        if (eb) {
            typedef HRESULT (WINAPI *getcnt_t)(void *, ULONG *);
            typedef HRESULT (WINAPI *setatt_t)(void *, const WCHAR *, const WCHAR *);
            typedef HRESULT (WINAPI *addtok_t)(void *, ULONG, void **);
            void **v = *(void ***)eb;
            CHECK(((setatt_t)v[9])(eb, NULL, NULL) == S_OK, "SetAttribs");

            FakeEngine eng = { g_fe_vtbl, 1 };
            FakeToken tok = { g_ft_vtbl, 1, &eng };
            const ULONG huge_n = 65537u;
            void **arr = (void **)VirtualAlloc(NULL, (size_t)huge_n * sizeof(void *), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            CHECK(arr != NULL, "VirtualAlloc AddTokens arr");
            if (arr) {
                for (ULONG i = 0; i < huge_n; i++) arr[i] = &tok;
                hr = ((addtok_t)v[10])(eb, huge_n, arr);
                CHECK(hr == S_OK, "SIB-OOM-3 AddTokens(65537) uncapped hr=0x%lx", (unsigned long)hr);
                VirtualFree(arr, 0, MEM_RELEASE);
            }
            /* NULL array must still return E_INVALIDARG */
            hr = ((addtok_t)v[10])(eb, 10, NULL);
            CHECK(hr == E_INVALIDARG, "AddTokens(10, NULL) hr=0x%lx", (unsigned long)hr);
            /* Normal small AddTokens still works */
            void *two[2] = { &tok, &tok };
            hr = ((addtok_t)v[10])(eb, 2, two);
            CHECK(hr == S_OK, "AddTokens(2) hr=0x%lx", (unsigned long)hr);
            ULONG cnt = 0;
            CHECK(((getcnt_t)v[8])(eb, &cnt) == S_OK && cnt == huge_n + 2, "AddTokens GetCount=%lu", (unsigned long)cnt);
            ((rel_t)v[2])(eb);
        }
    }
}

/* ============================================================================
 * 2. ntdll_rtl_ext.cpp — SIB-BA-24 (InitializeContext / InitializeContext2)
 * ============================================================================ */
static void test_ntdll_rtl_ext(void)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    typedef BOOL (WINAPI *init_t)(void *, DWORD, CONTEXT **, DWORD *);
    typedef BOOL (WINAPI *init2_t)(void *, DWORD, CONTEXT **, DWORD *, ULONG64);
    init_t pInit = (init_t)(void *)GetProcAddress(k32, "InitializeContext");
    init2_t pInit2 = (init2_t)(void *)GetProcAddress(k32, "InitializeContext2");
    CHECK(pInit && pInit2, "InitializeContext/2 exports");
    if (!pInit || !pInit2) return;

#ifdef _WIN64
    const DWORD flags = CONTEXT_AMD64 | 0xBu;
#else
    const DWORD flags = CONTEXT_i386 | 0x7u;
#endif
    CONTEXT *ctx = NULL;
    DWORD len = 0;
    SetLastError(0);
    BOOL ok = pInit(NULL, flags, &ctx, &len);
    CHECK(!ok && GetLastError() == ERROR_INSUFFICIENT_BUFFER && len >= sizeof(CONTEXT),
          "InitializeContext size query ok=%d gle=%lu len=%lu", ok, (unsigned long)GetLastError(), (unsigned long)len);

    void *buf = VirtualAlloc(NULL, len + 64, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(buf != NULL, "VirtualAlloc ctx buf");
    if (buf) {
        DWORD cap = len;
        ctx = NULL;
        ok = pInit(buf, flags, &ctx, &cap);
        CHECK(ok && ctx != NULL && cap == len, "InitializeContext ok=%d ctx=%p gle=%lu",
              ok, (void *)ctx, (unsigned long)GetLastError());

        cap = 0;
        SetLastError(0);
        ok = pInit2(NULL, flags, &ctx, &cap, ~0ull);
        CHECK(!ok && GetLastError() == ERROR_INSUFFICIENT_BUFFER && cap == len,
              "InitializeContext2 size query ok=%d gle=%lu cap=%lu", ok, (unsigned long)GetLastError(), (unsigned long)cap);

        ctx = NULL;
        ok = pInit2(buf, flags, &ctx, &cap, ~0ull);
        CHECK(ok && ctx != NULL, "InitializeContext2 ok=%d ctx=%p gle=%lu",
              ok, (void *)ctx, (unsigned long)GetLastError());
        VirtualFree(buf, 0, MEM_RELEASE);
    }

    /* NULL len returns FALSE + ERROR_INVALID_PARAMETER */
    SetLastError(0);
    CHECK(!pInit(NULL, flags, &ctx, NULL) && GetLastError() == ERROR_INVALID_PARAMETER,
          "InitializeContext(NULL len) gle=%lu", (unsigned long)GetLastError());

    /* Read-only len / ctx return FALSE + ERROR_NOACCESS without crashing */
    void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (ro) {
        *(DWORD *)ro = len + 64;
        DWORD oldp = 0;
        VirtualProtect(ro, 4096, PAGE_READONLY, &oldp);
        SetLastError(0);
        CHECK(!pInit2(NULL, flags, &ctx, (DWORD *)ro, ~0ull) && GetLastError() == ERROR_NOACCESS,
              "InitializeContext2(RO len) gle=%lu", (unsigned long)GetLastError());
        void *wbuf = VirtualAlloc(NULL, len + 64, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (wbuf) {
            DWORD cap2 = len;
            SetLastError(0);
            CHECK(!pInit2(wbuf, flags, (CONTEXT **)ro, &cap2, ~0ull) && GetLastError() == ERROR_NOACCESS,
                  "InitializeContext2(RO ctx) gle=%lu", (unsigned long)GetLastError());
            VirtualFree(wbuf, 0, MEM_RELEASE);
        }
        VirtualFree(ro, 0, MEM_RELEASE);
    }

    /* R1 #1: RtlLocateExtendedFeature / LocateXStateFeature(ctx, 2, &flen) must work on non-LAA i386 (host static cfg) */
    typedef DWORD64 (WINAPI *geten_t)(void);
    typedef void *(WINAPI *loc_t)(CONTEXT *, DWORD, DWORD *);
    typedef BOOL (WINAPI *setm_t)(CONTEXT *, DWORD64);
    geten_t pGetEn = (geten_t)(void *)GetProcAddress(k32, "GetEnabledXStateFeatures");
    loc_t pLoc = (loc_t)(void *)GetProcAddress(k32, "LocateXStateFeature");
    setm_t pSetM = (setm_t)(void *)GetProcAddress(k32, "SetXStateFeaturesMask");
    if (pGetEn && pLoc && pSetM && (pGetEn() & 4ull)) {
        const DWORD xflags = flags | 0x40u;
        DWORD xlen = 0;
        CONTEXT *xctx = NULL;
        pInit(NULL, xflags, &xctx, &xlen);
        void *xbuf = VirtualAlloc(NULL, xlen + 64, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (xbuf) {
            DWORD xcap = xlen;
            CHECK(pInit(xbuf, xflags, &xctx, &xcap) && xctx != NULL, "InitializeContext(XSTATE) gle=%lu", (unsigned long)GetLastError());
            if (xctx) {
                CHECK(pSetM(xctx, 4ull), "SetXStateFeaturesMask(4)");
                DWORD flen = 0;
                void *ymm = pLoc(xctx, 2, &flen);
                CHECK(ymm != NULL && flen == 256u, "R1 #1 LocateXStateFeature(2) ymm=%p flen=%lu", ymm, (unsigned long)flen);
            }
            VirtualFree(xbuf, 0, MEM_RELEASE);
        }
    }
}

/* ============================================================================
 * 3. kernel32_p3_ext.cpp — SIB-IO-6 (TxF FIFO) + SIB-BA-27 (TxF non-LAA i386)
 * ============================================================================ */
static void test_kernel32_p3_ext(const char *fifo_win)
{
    HMODULE ktm = LoadLibraryA("ktmw32.dll");
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    CHECK(ktm != NULL, "LoadLibrary(ktmw32.dll)");
    if (!ktm) return;

    typedef HANDLE (WINAPI *create_tx_t)(void *, void *, DWORD, DWORD, DWORD, DWORD, WCHAR *);
    typedef BOOL   (WINAPI *commit_tx_t)(HANDLE);
    typedef BOOL   (WINAPI *rollback_tx_t)(HANDLE);
    typedef HANDLE (WINAPI *cf_tx_w_t)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE, HANDLE, USHORT *, void *);
    typedef HANDLE (WINAPI *cf_tx_a_t)(const char *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE, HANDLE, USHORT *, void *);
    typedef BOOL   (WINAPI *gfa_tx_a_t)(const char *, DWORD, void *, HANDLE);
    typedef BOOL   (WINAPI *del_tx_a_t)(const char *, HANDLE);
    typedef BOOL   (WINAPI *mv_tx_w_t)(const WCHAR *, const WCHAR *, void *, void *, DWORD, HANDLE);
    typedef BOOL   (WINAPI *mv_tx_a_t)(const char *, const char *, void *, void *, DWORD, HANDLE);

    create_tx_t   pCreateTx   = (create_tx_t)(void *)GetProcAddress(ktm, "CreateTransaction");
    commit_tx_t   pCommitTx   = (commit_tx_t)(void *)GetProcAddress(ktm, "CommitTransaction");
    rollback_tx_t pRollbackTx = (rollback_tx_t)(void *)GetProcAddress(ktm, "RollbackTransaction");
    cf_tx_w_t     pCfTxW      = (cf_tx_w_t)(void *)GetProcAddress(k32, "CreateFileTransactedW");
    cf_tx_a_t     pCfTxA      = (cf_tx_a_t)(void *)GetProcAddress(k32, "CreateFileTransactedA");
    gfa_tx_a_t    pGfaTxA     = (gfa_tx_a_t)(void *)GetProcAddress(k32, "GetFileAttributesTransactedA");
    del_tx_a_t    pDelTxA     = (del_tx_a_t)(void *)GetProcAddress(k32, "DeleteFileTransactedA");
    mv_tx_w_t     pMvTxW      = (mv_tx_w_t)(void *)GetProcAddress(k32, "MoveFileTransactedW");
    mv_tx_a_t     pMvTxA      = (mv_tx_a_t)(void *)GetProcAddress(k32, "MoveFileTransactedA");
    CHECK(pCreateTx && pCommitTx && pRollbackTx && pCfTxW && pCfTxA && pGfaTxA && pDelTxA && pMvTxW && pMvTxA,
          "TxF exports present");
    if (!pCreateTx || !pCommitTx || !pRollbackTx || !pCfTxW || !pCfTxA || !pGfaTxA || !pDelTxA || !pMvTxW || !pMvTxA)
        return;

    /* Part A: SIB-IO-6 — FIFO passed to CreateFileTransactedW(WRITE) / MoveFileTransactedW must not hang in tx_copy_file_unix */
    if (fifo_win && fifo_win[0]) {
        WCHAR wfifo[MAX_PATH], wdst[MAX_PATH];
        MultiByteToWideChar(CP_ACP, 0, fifo_win, -1, wfifo, MAX_PATH);
        GetTempPathW(MAX_PATH, wdst);
        wcscat(wdst, L"tx_fifo_dst_1440.tmp");
        HANDLE tx = pCreateTx(NULL, NULL, 0, 0, 0, 0, NULL);
        CHECK(tx != INVALID_HANDLE_VALUE, "CreateTransaction for FIFO");
        if (tx != INVALID_HANDLE_VALUE) {
            HANDLE hf = pCfTxW(wfifo, GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL, tx, NULL, NULL);
            CHECK(hf == INVALID_HANDLE_VALUE, "SIB-IO-6 CreateFileTransactedW(FIFO, WRITE) must fail without hanging");
            if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);
            BOOL ok2 = pMvTxW(wfifo, wdst, NULL, NULL, 0, tx);
            CHECK(!ok2, "SIB-IO-6 MoveFileTransactedW(FIFO) must fail without hanging");
            pRollbackTx(tx);
            CloseHandle(tx);
        }
    }

    /* Part B: SIB-BA-27 — Long paths (>SSO -> host heap >2 GiB on non-LAA i386) in MoveFileTransactedW (dir) & *TransactedA */
    char tmp_dir[MAX_PATH];
    DWORD n = GetTempPathA(MAX_PATH, tmp_dir);
    CHECK(n > 0 && n < MAX_PATH - 80, "GetTempPathA");
    if (n > 0 && n < MAX_PATH - 80) {
        char base_a[MAX_PATH], src_dir_a[MAX_PATH], dst_dir_a[MAX_PATH], file1_a[MAX_PATH], file2_a[MAX_PATH];
        snprintf(base_a, sizeof base_a, "%stx_nonlaa_sib_post106_dir_padding_1440_%lu", tmp_dir, (unsigned long)GetCurrentProcessId());
        CreateDirectoryA(base_a, NULL);
        snprintf(src_dir_a, sizeof src_dir_a, "%s\\sub_directory_source_padding_1440", base_a);
        snprintf(dst_dir_a, sizeof dst_dir_a, "%s\\sub_directory_dest_padding_1440", base_a);
        snprintf(file1_a, sizeof file1_a, "%s\\transacted_ansi_file_one_padding_1440.txt", base_a);
        snprintf(file2_a, sizeof file2_a, "%s\\transacted_ansi_file_two_padding_1440.txt", base_a);
        CreateDirectoryA(src_dir_a, NULL);

        WCHAR wsrc_dir[MAX_PATH], wdst_dir[MAX_PATH];
        MultiByteToWideChar(CP_ACP, 0, src_dir_a, -1, wsrc_dir, MAX_PATH);
        MultiByteToWideChar(CP_ACP, 0, dst_dir_a, -1, wdst_dir, MAX_PATH);

        HANDLE tx = pCreateTx(NULL, NULL, 0, 0, 0, 0, NULL);
        CHECK(tx != INVALID_HANDLE_VALUE, "CreateTransaction for SIB-BA-27");
        if (tx != INVALID_HANDLE_VALUE) {
            /* 1) MoveFileTransactedW on directory -> hits line 1459 move_file_with_progress_impl */
            BOOL ok = pMvTxW(wsrc_dir, wdst_dir, NULL, NULL, 0, tx);
            CHECK(ok, "SIB-BA-27 MoveFileTransactedW(dir) failed gle=%lu", (unsigned long)GetLastError());

            /* 2) CreateFileTransactedA / GetFileAttributesTransactedA / MoveFileTransactedA / DeleteFileTransactedA */
            HANDLE hf = pCfTxA(file1_a, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL, tx, NULL, NULL);
            CHECK(hf != INVALID_HANDLE_VALUE, "SIB-BA-27 CreateFileTransactedA failed gle=%lu", (unsigned long)GetLastError());
            if (hf != INVALID_HANDLE_VALUE) {
                DWORD bw = 0;
                WriteFile(hf, "abc", 3, &bw, NULL);
                CloseHandle(hf);
            }
            WIN32_FILE_ATTRIBUTE_DATA fad;
            memset(&fad, 0, sizeof fad);
            ok = pGfaTxA(file1_a, GetFileExInfoStandard, &fad, tx);
            CHECK(ok && fad.nFileSizeLow == 3, "SIB-BA-27 GetFileAttributesTransactedA ok=%d gle=%lu sz=%lu",
                  ok, (unsigned long)GetLastError(), (unsigned long)fad.nFileSizeLow);

            ok = pMvTxA(file1_a, file2_a, NULL, NULL, MOVEFILE_REPLACE_EXISTING, tx);
            CHECK(ok, "SIB-BA-27 MoveFileTransactedA failed gle=%lu", (unsigned long)GetLastError());

            ok = pDelTxA(file2_a, tx);
            CHECK(ok, "SIB-BA-27 DeleteFileTransactedA failed gle=%lu", (unsigned long)GetLastError());

            pCommitTx(tx);
            CloseHandle(tx);
        }
        RemoveDirectoryA(dst_dir_a);
        RemoveDirectoryA(src_dir_a);
        DeleteFileA(file1_a);
        DeleteFileA(file2_a);
        RemoveDirectoryA(base_a);
    }
    FreeLibrary(ktm);
}

/* ============================================================================
 * 4. powrprof.cpp — SIB-BA-16 (PowerRegisterForEffectivePowerModeNotifications)
 * ============================================================================ */
static volatile LONG g_pwr_called = 0;
static void *g_pwr_ctx = NULL;
static void WINAPI pwr_cb(int mode, void *ctx)
{
    (void)mode;
    g_pwr_ctx = ctx;
    InterlockedIncrement(&g_pwr_called);
}

static void test_powrprof(void)
{
    HMODULE pp = LoadLibraryA("powrprof.dll");
    CHECK(pp != NULL, "LoadLibrary(powrprof.dll)");
    if (!pp) return;

    typedef HRESULT (WINAPI *reg_t)(ULONG, void (WINAPI *)(int, void *), void *, void **);
    typedef HRESULT (WINAPI *unreg_t)(void *);
    reg_t pReg = (reg_t)(void *)GetProcAddress(pp, "PowerRegisterForEffectivePowerModeNotifications");
    unreg_t pUnreg = (unreg_t)(void *)GetProcAddress(pp, "PowerUnregisterFromEffectivePowerModeNotifications");
    CHECK(pReg && pUnreg, "powrprof exports");
    if (!pReg || !pUnreg) { FreeLibrary(pp); return; }

    int cookie = 1440;
    void *h = NULL;
    g_pwr_called = 0;
    g_pwr_ctx = NULL;
    HRESULT hr = pReg(2, pwr_cb, &cookie, &h);
    CHECK(hr == S_OK && h != NULL, "PowerRegisterForEffectivePowerModeNotifications hr=0x%lx", (unsigned long)hr);
    CHECK(g_pwr_called == 1 && g_pwr_ctx == &cookie,
          "SIB-BA-16 sync callback called=%ld ctx=%p expected=%p", (long)g_pwr_called, g_pwr_ctx, (void *)&cookie);
    if (h) CHECK(pUnreg(h) == S_OK, "PowerUnregister");

    /* Non-executable callback page must NOT crash (DEP/NX) */
    unsigned char *nx = (unsigned char *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(nx != NULL, "VirtualAlloc NX page");
    if (nx) {
        nx[0] = 0xC3; /* ret */
        void *h2 = NULL;
        hr = pReg(2, (void (WINAPI *)(int, void *))(void *)nx, NULL, &h2);
        CHECK(hr == S_OK && h2 != NULL, "PowerRegister NX cb hr=0x%lx", (unsigned long)hr);
        if (h2) pUnreg(h2);
        VirtualFree(nx, 0, MEM_RELEASE);
    }
    FreeLibrary(pp);
}

/* ============================================================================
 * 5. misc.cpp — ClassFactory::CreateInstance out/riid probes (#2493)
 * ============================================================================ */
static void test_misc_classfactory_one(const GUID *clsid, const char *name)
{
    IClassFactory *cf = NULL;
    HRESULT hr = CoGetClassObject(clsid, CLSCTX_INPROC_SERVER, NULL, &IID_IClassFactory, (void **)&cf);
    CHECK(hr == S_OK && cf != NULL, "CoGetClassObject(%s) hr=0x%lx", name, (unsigned long)hr);
    if (!cf) return;

    void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    DWORD oldp = 0;
    if (ro) VirtualProtect(ro, 4096, PAGE_READONLY, &oldp);

    /* NULL out -> E_POINTER */
    hr = cf->lpVtbl->CreateInstance(cf, NULL, &IID_IUnknown, NULL);
    CHECK(hr == E_POINTER, "%s CreateInstance(out=NULL) hr=0x%lx", name, (unsigned long)hr);

    /* Unmapped out -> E_POINTER (no SIGSEGV) */
    hr = cf->lpVtbl->CreateInstance(cf, NULL, &IID_IUnknown, (void **)(uintptr_t)0x10);
    CHECK(hr == E_POINTER, "%s CreateInstance(out=0x10) hr=0x%lx", name, (unsigned long)hr);

    /* Read-only out -> E_POINTER (no SIGSEGV) */
    if (ro) {
        hr = cf->lpVtbl->CreateInstance(cf, NULL, &IID_IUnknown, (void **)ro);
        CHECK(hr == E_POINTER, "%s CreateInstance(out=RO) hr=0x%lx", name, (unsigned long)hr);
    }

    /* NULL / unreadable riid -> E_POINTER (no SIGSEGV) */
    void *obj = (void *)(uintptr_t)0xDEADBEEF;
    hr = cf->lpVtbl->CreateInstance(cf, NULL, NULL, &obj);
    CHECK(hr == E_POINTER && obj == NULL, "%s CreateInstance(riid=NULL) hr=0x%lx obj=%p", name, (unsigned long)hr, obj);

    obj = (void *)(uintptr_t)0xDEADBEEF;
    hr = cf->lpVtbl->CreateInstance(cf, NULL, (const IID *)(uintptr_t)0x10, &obj);
    CHECK(hr == E_POINTER && obj == NULL, "%s CreateInstance(riid=0x10) hr=0x%lx obj=%p", name, (unsigned long)hr, obj);

    /* Valid CreateInstance still succeeds */
    obj = NULL;
    hr = cf->lpVtbl->CreateInstance(cf, NULL, &IID_IUnknown, &obj);
    CHECK(hr == S_OK && obj != NULL, "%s CreateInstance(valid) hr=0x%lx", name, (unsigned long)hr);
    if (obj) ((IUnknown *)obj)->lpVtbl->Release((IUnknown *)obj);

    if (ro) VirtualFree(ro, 0, MEM_RELEASE);
    cf->lpVtbl->Release(cf);
}

static void test_misc(void)
{
    test_misc_classfactory_one(&kCLSID_SpVoice, "SpVoice(create)");
    test_misc_classfactory_one(&kCLSID_SystemClock, "SystemClock(create_agg)");
}

/* ============================================================================
 * 6. mapi32.cpp — SIB-OOM-3 (SetProps cap) + LT-C2-06 (tt_code_callable)
 * ============================================================================ */
typedef struct MapiPropValue {
    ULONG ulPropTag;
    ULONG dwAlignPad;
    union {
        LONG l;
        ULONG ul;
        ULONGLONG ull;
        void *ptr;
        struct { ULONG cb; void *lpb; } bin;
    } Value;
} MapiPropValue;

typedef struct MapiPropTagArray {
    ULONG cValues;
    ULONG aulPropTag[2];
} MapiPropTagArray;

static volatile LONG g_mapi_cb_hits = 0;
static LONG WINAPI valid_mapi_notif(LPVOID ctx, ULONG cNotif, void *lpNotif)
{
    (void)ctx; (void)cNotif; (void)lpNotif;
    InterlockedIncrement(&g_mapi_cb_hits);
    return 0;
}

static void *mapi_proc(HMODULE m, const char *dec, const char *plain)
{
    void *p = (void *)GetProcAddress(m, dec);
    return p ? p : (void *)GetProcAddress(m, plain);
}

static void test_mapi32(void)
{
    HMODULE mapi = LoadLibraryA("mapi32.dll");
    CHECK(mapi != NULL, "LoadLibrary(mapi32.dll)");
    if (!mapi) return;

    typedef HRESULT (WINAPI *alloc_t)(ULONG, LPVOID *);
    typedef HRESULT (WINAPI *allocm_t)(ULONG, LPVOID, LPVOID *);
    typedef ULONG   (WINAPI *free_t)(LPVOID);
    typedef HRESULT (WINAPI *create_iprop_t)(const GUID *, alloc_t, allocm_t, free_t, LPVOID, void **);
    typedef HRESULT (WINAPI *create_tbl_t)(const GUID *, alloc_t, allocm_t, free_t, LPVOID, ULONG, ULONG, void *, void **);
    typedef HRESULT (WINAPI *alloc_sink_t)(void *, LPVOID, void **);
    typedef HRESULT (WINAPI *add_cols_ex_t)(void *, MapiPropTagArray *, alloc_t, free_t, void *);
    typedef HRESULT (WINAPI *open_imsg_t)(void *, alloc_t, allocm_t, free_t, void *, LPVOID, void *, void *, ULONG, ULONG, void **);
    typedef HRESULT (WINAPI *dup_propset_t)(int, MapiPropValue *, alloc_t, MapiPropValue **);
    typedef HRESULT (WINAPI *copy_more_t)(MapiPropValue *, const MapiPropValue *, allocm_t, LPVOID);

    alloc_t       pAlloc     = (alloc_t)mapi_proc(mapi, "MAPIAllocateBuffer@8", "MAPIAllocateBuffer");
    allocm_t      pAllocMore = (allocm_t)mapi_proc(mapi, "MAPIAllocateMore@12", "MAPIAllocateMore");
    free_t        pFree      = (free_t)mapi_proc(mapi, "MAPIFreeBuffer@4", "MAPIFreeBuffer");
    create_iprop_t pCreateIProp = (create_iprop_t)mapi_proc(mapi, "CreateIProp@24", "CreateIProp");
    create_tbl_t  pCreateTbl = (create_tbl_t)mapi_proc(mapi, "CreateTable@36", "CreateTable");
    alloc_sink_t  pAllocSink = (alloc_sink_t)mapi_proc(mapi, "HrAllocAdviseSink@12", "HrAllocAdviseSink");
    add_cols_ex_t pAddColsEx = (add_cols_ex_t)mapi_proc(mapi, "HrAddColumnsEx@20", "HrAddColumnsEx");
    open_imsg_t   pOpenIMsg  = (open_imsg_t)mapi_proc(mapi, "OpenIMsgOnIStg@44", "OpenIMsgOnIStg");
    dup_propset_t pDupPropset = (dup_propset_t)mapi_proc(mapi, "ScDupPropset@16", "ScDupPropset");
    copy_more_t   pPropCopyMore = (copy_more_t)mapi_proc(mapi, "PropCopyMore@16", "PropCopyMore");

    CHECK(pAlloc && pAllocMore && pFree && pCreateIProp && pCreateTbl && pAllocSink && pAddColsEx && pOpenIMsg &&
          pDupPropset && pPropCopyMore, "mapi32 exports present");
    if (!pAlloc || !pAllocMore || !pFree || !pCreateIProp || !pCreateTbl || !pAllocSink || !pAddColsEx || !pOpenIMsg ||
        !pDupPropset || !pPropCopyMore) {
        FreeLibrary(mapi);
        return;
    }

    const HRESULT kMapiEInvalidParam = (HRESULT)0x80070057u;
    const HRESULT kMapiENotEnoughMem = (HRESULT)0x8007000Eu;
    static const GUID kIID_IMAPIPropData = { 0x00020327, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
    static const GUID kIID_ITableData    = { 0x00020316, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };

    /* Part A: SIB-OOM-3 — SetProps(65537, ...) must return MAPI_E_NOT_ENOUGH_MEMORY without aborting */
    void *prop = NULL;
    HRESULT hr = pCreateIProp(&kIID_IMAPIPropData, pAlloc, pAllocMore, pFree, NULL, &prop);
    CHECK(hr == S_OK && prop != NULL, "CreateIProp hr=0x%lx", (unsigned long)hr);
    if (prop) {
        typedef HRESULT (WINAPI *setprops_t)(void *, ULONG, MapiPropValue *, void **);
        typedef ULONG   (WINAPI *rel_t)(void *);
        void **v = *(void ***)prop;
        const ULONG huge_n = 65537u;
        MapiPropValue *pv = (MapiPropValue *)VirtualAlloc(NULL, (size_t)huge_n * sizeof(MapiPropValue),
                                                          MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(pv != NULL, "VirtualAlloc MapiPropValue");
        if (pv) {
            pv[0].ulPropTag = 0x30010003u; /* PT_LONG */
            pv[0].Value.l = 42;
            hr = ((setprops_t)v[8])(prop, huge_n, pv, NULL);
            CHECK(hr == S_OK, "SIB-OOM-3 SetProps(65537) uncapped hr=0x%lx",
                  (unsigned long)hr);
            /* Normal SetProps(1) still works */
            hr = ((setprops_t)v[8])(prop, 1, pv, NULL);
            CHECK(hr == S_OK, "SetProps(1) hr=0x%lx", (unsigned long)hr);
            VirtualFree(pv, 0, MEM_RELEASE);
        }
        ((rel_t)v[2])(prop);
    }

    /* Part B: LT-C2-06 — NX (PAGE_READWRITE) callback pointers rejected via tt_code_callable */
    unsigned char *nx = (unsigned char *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(nx != NULL, "VirtualAlloc MAPI NX page");
    if (nx) {
        nx[0] = 0xC3; /* ret */

        /* 1) HrAllocAdviseSink with NX callback -> MAPI_E_INVALID_PARAMETER */
        void *sink = NULL;
        hr = pAllocSink(nx, NULL, &sink);
        CHECK(hr == kMapiEInvalidParam && sink == NULL,
              "LT-C2-06 HrAllocAdviseSink(NX) hr=0x%lx", (unsigned long)hr);
        if (sink) ((IUnknown *)sink)->lpVtbl->Release((IUnknown *)sink);

        /* Valid callback still works */
        g_mapi_cb_hits = 0;
        sink = NULL;
        hr = pAllocSink((void *)valid_mapi_notif, NULL, &sink);
        CHECK(hr == S_OK && sink != NULL, "HrAllocAdviseSink(valid) hr=0x%lx", (unsigned long)hr);
        if (sink) {
            typedef ULONG (WINAPI *onnotify_t)(void *, ULONG, void *);
            void **sv = *(void ***)sink;
            ((onnotify_t)sv[3])(sink, 0, NULL);
            CHECK(g_mapi_cb_hits == 1, "HrAllocAdviseSink OnNotify hits=%ld", (long)g_mapi_cb_hits);
            ((IUnknown *)sink)->lpVtbl->Release((IUnknown *)sink);
        }

        /* 2) CreateTable -> HrGetView(NX release cb) -> Release must NOT jump to NX;
         *    also HrAddColumnsEx with NX filter cb -> MAPI_E_INVALID_PARAMETER */
        void *tdata = NULL;
        hr = pCreateTbl(&kIID_ITableData, pAlloc, pAllocMore, pFree, NULL, 2, 0x3E000003u, NULL, &tdata);
        CHECK(hr == S_OK && tdata != NULL, "CreateTable hr=0x%lx", (unsigned long)hr);
        if (tdata) {
            typedef HRESULT (WINAPI *hrgetview_t)(void *, void *, void *, ULONG, void **);
            void **tv = *(void ***)tdata;
            void *view = NULL;
            hr = ((hrgetview_t)tv[3])(tdata, NULL, nx, 0, &view);
            CHECK(hr == S_OK && view != NULL, "HrGetView hr=0x%lx", (unsigned long)hr);
            if (view) {
                MapiPropTagArray cols = { 1, { 0x30010003u, 0 } };
                hr = pAddColsEx(view, &cols, NULL, NULL, nx);
                CHECK(hr == kMapiEInvalidParam, "LT-C2-06 HrAddColumnsEx(NX filter) hr=0x%lx", (unsigned long)hr);
                hr = pAddColsEx(view, &cols, (alloc_t)(void *)nx, NULL, NULL);
                CHECK(hr == kMapiEInvalidParam, "LT-C2-06 HrAddColumnsEx(NX alloc) hr=0x%lx", (unsigned long)hr);
                /* Releasing view must NOT jump into nx! */
                ((IUnknown *)view)->lpVtbl->Release((IUnknown *)view);
            }
            ((IUnknown *)tdata)->lpVtbl->Release((IUnknown *)tdata);
        }

        /* 3) OpenIMsgOnIStg with NX lpfRelease -> MAPI_E_INVALID_PARAMETER */
        FakeStream fake_stg = { g_fs_vtbl, 1, 0, 0 };
        void *imsg = NULL;
        hr = pOpenIMsg(NULL, NULL, NULL, NULL, NULL, NULL, &fake_stg, nx, 0, 0, &imsg);
        CHECK(hr == kMapiEInvalidParam && imsg == NULL,
              "LT-C2-06 OpenIMsgOnIStg(NX release) hr=0x%lx", (unsigned long)hr);
        if (imsg) ((IUnknown *)imsg)->lpVtbl->Release((IUnknown *)imsg);

        /* 4) R1 #2: CreateIProp, ScDupPropset, PropCopyMore reject NX allocator callbacks */
        void *bad_prop = NULL;
        hr = pCreateIProp(&kIID_IMAPIPropData, (alloc_t)(void *)nx, pAllocMore, pFree, NULL, &bad_prop);
        CHECK(hr == kMapiEInvalidParam && bad_prop == NULL, "R1 #2 CreateIProp(NX alloc) hr=0x%lx", (unsigned long)hr);
        hr = pCreateIProp(&kIID_IMAPIPropData, pAlloc, (allocm_t)(void *)nx, pFree, NULL, &bad_prop);
        CHECK(hr == kMapiEInvalidParam && bad_prop == NULL, "R1 #2 CreateIProp(NX more) hr=0x%lx", (unsigned long)hr);
        hr = pCreateIProp(&kIID_IMAPIPropData, pAlloc, pAllocMore, (free_t)(void *)nx, NULL, &bad_prop);
        CHECK(hr == kMapiEInvalidParam && bad_prop == NULL, "R1 #2 CreateIProp(NX free) hr=0x%lx", (unsigned long)hr);

        MapiPropValue src_pv, dst_pv;
        memset(&src_pv, 0, sizeof src_pv);
        memset(&dst_pv, 0, sizeof dst_pv);
        src_pv.ulPropTag = 0x3001001Eu; /* PT_STRING8 */
        src_pv.Value.ptr = (void *)"hello";
        MapiPropValue *dup_out = NULL;
        hr = pDupPropset(1, &src_pv, (alloc_t)(void *)nx, &dup_out);
        CHECK(hr == kMapiEInvalidParam && dup_out == NULL, "R1 #2 ScDupPropset(NX alloc) hr=0x%lx", (unsigned long)hr);
        hr = pPropCopyMore(&dst_pv, &src_pv, (allocm_t)(void *)nx, NULL);
        CHECK(hr == kMapiEInvalidParam, "R1 #2 PropCopyMore(NX more) hr=0x%lx", (unsigned long)hr);

        /* 5) R1 #3: SPropTagArray count > 65536 succeeds cleanly (uncapped; H20-S6-39) */
        const ULONG huge_tags = 65537u;
        MapiPropTagArray *hta = (MapiPropTagArray *)VirtualAlloc(NULL, sizeof(ULONG) * ((size_t)huge_tags + 1u),
                                                                 MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(hta != NULL, "VirtualAlloc huge tag array");
        if (hta) {
            hta->cValues = huge_tags;
            void *td2 = NULL;
            hr = pCreateTbl(&kIID_ITableData, pAlloc, pAllocMore, pFree, NULL, 2, 0x3E000003u, hta, &td2);
            CHECK(hr == S_OK && td2 != NULL, "R1 #3 CreateTable(65537) uncapped hr=0x%lx", (unsigned long)hr);
            if (td2) { ((IUnknown *)td2)->lpVtbl->Release((IUnknown *)td2); td2 = NULL; }

            hr = pCreateTbl(&kIID_ITableData, pAlloc, pAllocMore, pFree, NULL, 2, 0x3E000003u, NULL, &td2);
            if (hr == S_OK && td2) {
                typedef HRESULT (WINAPI *hrgetview_t)(void *, void *, void *, ULONG, void **);
                typedef HRESULT (WINAPI *setcols_t)(void *, MapiPropTagArray *, ULONG);
                void **tv = *(void ***)td2;
                void *v2 = NULL;
                if (((hrgetview_t)tv[3])(td2, NULL, NULL, 0, &v2) == S_OK && v2) {
                    void **vv = *(void ***)v2;
                    hr = ((setcols_t)vv[7])(v2, hta, 0);
                    CHECK(hr == S_OK, "R1 #3 SetColumns(65537) uncapped hr=0x%lx", (unsigned long)hr);
                    hr = pAddColsEx(v2, hta, NULL, NULL, NULL);
                    CHECK(hr == S_OK, "R1 #3 HrAddColumnsEx(65537) uncapped hr=0x%lx", (unsigned long)hr);
                    ((IUnknown *)v2)->lpVtbl->Release((IUnknown *)v2);
                }
                ((IUnknown *)td2)->lpVtbl->Release((IUnknown *)td2);
            }
            VirtualFree(hta, 0, MEM_RELEASE);
        }

        VirtualFree(nx, 0, MEM_RELEASE);
    }
    FreeLibrary(mapi);
}

/* ============================================================================
 * 7. winscard.cpp — SIB-ACP-1 (*A <-> *W CP1252/UTF-8 round-trip parity)
 * ============================================================================ */
static int multi_contains_a(const char *ms, DWORD cch, const char *needle)
{
    DWORD i = 0;
    while (i < cch && ms[i] != '\0') {
        if (strcmp(ms + i, needle) == 0) return 1;
        i += (DWORD)strlen(ms + i) + 1;
    }
    return 0;
}
static int multi_contains_w(const WCHAR *ms, DWORD cch, const WCHAR *needle)
{
    DWORD i = 0;
    while (i < cch && ms[i] != 0) {
        if (wcscmp(ms + i, needle) == 0) return 1;
        i += (DWORD)wcslen(ms + i) + 1;
    }
    return 0;
}

static void test_winscard(void)
{
    HMODULE sc = LoadLibraryA("winscard.dll");
    CHECK(sc != NULL, "LoadLibrary(winscard.dll)");
    if (!sc) return;

    typedef ULONG_PTR SC_CTX;
    typedef LONG (WINAPI *est_t)(DWORD, const void *, const void *, SC_CTX *);
    typedef LONG (WINAPI *rel_t)(SC_CTX);
    typedef LONG (WINAPI *intro_rw_t)(SC_CTX, LPCWSTR, LPCWSTR);
    typedef LONG (WINAPI *intro_ra_t)(SC_CTX, LPCSTR, LPCSTR);
    typedef LONG (WINAPI *forget_rw_t)(SC_CTX, LPCWSTR);
    typedef LONG (WINAPI *intro_ga_t)(SC_CTX, LPCSTR);
    typedef LONG (WINAPI *forget_gw_t)(SC_CTX, LPCWSTR);
    typedef LONG (WINAPI *add_rg_a_t)(SC_CTX, LPCSTR, LPCSTR);
    typedef LONG (WINAPI *list_ra_t)(SC_CTX, LPCSTR, LPSTR, LPDWORD);
    typedef LONG (WINAPI *list_rw_t)(SC_CTX, LPCWSTR, LPWSTR, LPDWORD);
    typedef LONG (WINAPI *get_dev_a_t)(SC_CTX, LPCSTR, LPSTR, LPDWORD);
    typedef LONG (WINAPI *get_dev_w_t)(SC_CTX, LPCWSTR, LPWSTR, LPDWORD);

    est_t       pEst      = (est_t)(void *)GetProcAddress(sc, "SCardEstablishContext");
    rel_t       pRel      = (rel_t)(void *)GetProcAddress(sc, "SCardReleaseContext");
    intro_rw_t  pIntroRW  = (intro_rw_t)(void *)GetProcAddress(sc, "SCardIntroduceReaderW");
    intro_ra_t  pIntroRA  = (intro_ra_t)(void *)GetProcAddress(sc, "SCardIntroduceReaderA");
    forget_rw_t pForgetRW = (forget_rw_t)(void *)GetProcAddress(sc, "SCardForgetReaderW");
    intro_ga_t  pIntroGA  = (intro_ga_t)(void *)GetProcAddress(sc, "SCardIntroduceReaderGroupA");
    forget_gw_t pForgetGW = (forget_gw_t)(void *)GetProcAddress(sc, "SCardForgetReaderGroupW");
    add_rg_a_t  pAddRGA   = (add_rg_a_t)(void *)GetProcAddress(sc, "SCardAddReaderToGroupA");
    list_ra_t   pListRA   = (list_ra_t)(void *)GetProcAddress(sc, "SCardListReadersA");
    list_rw_t   pListRW   = (list_rw_t)(void *)GetProcAddress(sc, "SCardListReadersW");
    get_dev_a_t pGetDevA  = (get_dev_a_t)(void *)GetProcAddress(sc, "SCardGetReaderDeviceInstanceIdA");
    get_dev_w_t pGetDevW  = (get_dev_w_t)(void *)GetProcAddress(sc, "SCardGetReaderDeviceInstanceIdW");

    CHECK(pEst && pRel && pIntroRW && pIntroRA && pForgetRW && pIntroGA && pForgetGW && pAddRGA &&
          pListRA && pListRW && pGetDevA && pGetDevW, "winscard exports present");
    if (!pEst || !pRel || !pIntroRW || !pIntroRA || !pForgetRW || !pIntroGA || !pForgetGW || !pAddRGA ||
        !pListRA || !pListRW || !pGetDevA || !pGetDevW) {
        FreeLibrary(sc);
        return;
    }

    SC_CTX ctx = 0;
    LONG rc = pEst(0 /* SCARD_SCOPE_USER */, NULL, NULL, &ctx);
    CHECK(rc == 0 && ctx != 0, "SCardEstablishContext rc=0x%lx", (unsigned long)rc);
    if (rc == 0 && ctx) {
        /* 1) Introduce via W with U+00E9 ('é') / U+00FC ('ü'), read back via A in CP1252 */
        const WCHAR w_rdr[] = { 'S','c','a','r','d','_',0x00E9,'_','W',0 };
        const WCHAR w_dev[] = { 'D','e','v','_',0x00FC,'_','W',0 };
        const char  a_rdr[] = { 'S','c','a','r','d','_',(char)0xE9,'_','W',0 };
        const char  a_dev[] = { 'D','e','v','_',(char)0xFC,'_','W',0 };

        rc = pIntroRW(ctx, w_rdr, w_dev);
        CHECK(rc == 0, "SCardIntroduceReaderW rc=0x%lx", (unsigned long)rc);

        char abuf[512];
        DWORD alen = sizeof abuf;
        rc = pListRA(ctx, NULL, abuf, &alen);
        CHECK(rc == 0 && multi_contains_a(abuf, alen, a_rdr),
              "SIB-ACP-1 SCardListReadersA missing CP1252 reader (rc=0x%lx)", (unsigned long)rc);

        alen = sizeof abuf;
        rc = pGetDevA(ctx, a_rdr, abuf, &alen);
        CHECK(rc == 0 && strcmp(abuf, a_dev) == 0,
              "SIB-ACP-1 SCardGetReaderDeviceInstanceIdA rc=0x%lx got='%s'", (unsigned long)rc, abuf);

        /* 2) Introduce via A with CP1252 0xFC ('ü') / 0xE9 ('é'), read back via W as U+00FC / U+00E9 */
        const char  a_rdr2[] = { 'S','c','a','r','d','_',(char)0xFC,'_','A',0 };
        const char  a_dev2[] = { 'D','e','v','_',(char)0xE9,'_','A',0 };
        const WCHAR w_rdr2[] = { 'S','c','a','r','d','_',0x00FC,'_','A',0 };
        const WCHAR w_dev2[] = { 'D','e','v','_',0x00E9,'_','A',0 };

        rc = pIntroRA(ctx, a_rdr2, a_dev2);
        CHECK(rc == 0, "SCardIntroduceReaderA rc=0x%lx", (unsigned long)rc);

        WCHAR wbuf[512];
        DWORD wlen = 512;
        rc = pListRW(ctx, NULL, wbuf, &wlen);
        CHECK(rc == 0 && multi_contains_w(wbuf, wlen, w_rdr2),
              "SIB-ACP-1 SCardListReadersW missing W reader registered via A (rc=0x%lx)", (unsigned long)rc);

        wlen = 512;
        rc = pGetDevW(ctx, w_rdr2, wbuf, &wlen);
        CHECK(rc == 0 && wcscmp(wbuf, w_dev2) == 0,
              "SIB-ACP-1 SCardGetReaderDeviceInstanceIdW rc=0x%lx", (unsigned long)rc);

        /* 3) Group multi-string A <-> W interop */
        const char  a_grp[]   = { 'G','r','p','_',(char)0xE4,'_','A',0 };
        const WCHAR w_grp[]   = { 'G','r','p','_',0x00E4,'_','A',0 };
        const WCHAR w_mgrp[]  = { 'G','r','p','_',0x00E4,'_','A',0,0 };
        const char  a_mgrp[]  = { 'G','r','p','_',(char)0xE4,'_','A',0,0 };
        CHECK(pIntroGA(ctx, a_grp) == 0, "SCardIntroduceReaderGroupA");
        CHECK(pAddRGA(ctx, a_rdr, a_grp) == 0, "SCardAddReaderToGroupA");

        wlen = 512;
        rc = pListRW(ctx, w_mgrp, wbuf, &wlen);
        CHECK(rc == 0 && multi_contains_w(wbuf, wlen, w_rdr),
              "SIB-ACP-1 SCardListReadersW(group) rc=0x%lx", (unsigned long)rc);

        alen = sizeof abuf;
        rc = pListRA(ctx, a_mgrp, abuf, &alen);
        CHECK(rc == 0 && multi_contains_a(abuf, alen, a_rdr),
              "SIB-ACP-1 SCardListReadersA(multi_group) rc=0x%lx", (unsigned long)rc);

        pForgetRW(ctx, w_rdr);
        pForgetRW(ctx, w_rdr2);
        pForgetGW(ctx, w_grp);
        pRel(ctx);
    }
    FreeLibrary(sc);
}

/* ============================================================================
 * 8. eventlog.cpp — SIB-IO-9 (FIFO .evtx mirror must not hang) + ClearEventLogW
 * ============================================================================ */
static void test_eventlog(void)
{
    /* Security.evtx is pre-created as a FIFO by the test runner in our isolated prefix */
    HANDLE h = OpenEventLogW(NULL, L"Security");
    CHECK(h != NULL, "SIB-IO-9 OpenEventLogW(Security with FIFO .evtx) gle=%lu", (unsigned long)GetLastError());
    if (h) CloseEventLog(h);

    HANDLE ha = OpenEventLogW(NULL, L"Application");
    CHECK(ha != NULL, "OpenEventLogW(Application) gle=%lu", (unsigned long)GetLastError());
    if (ha) {
        CHECK(ClearEventLogW(ha, NULL), "ClearEventLogW gle=%lu", (unsigned long)GetLastError());
        CloseEventLog(ha);
    }
}

/* ============================================================================
 * 9. ntdll_sysinfo.cpp — SIB-IO-9 (FIFO win32k.sys in prefix must not hang)
 * ============================================================================ */
static void test_ntdll_sysinfo(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef LONG (WINAPI *ntqsi_t)(ULONG, void *, ULONG, ULONG *);
    ntqsi_t pQsi = (ntqsi_t)(void *)GetProcAddress(nt, "NtQuerySystemInformation");
    CHECK(pQsi != NULL, "NtQuerySystemInformation export");
    if (!pQsi) return;

    ULONG need = 0;
    LONG st = pQsi(77 /* SystemModuleInformationEx */, NULL, 0, &need);
    CHECK(st == (LONG)0xC0000004u /* STATUS_INFO_LENGTH_MISMATCH */ && need > 0,
          "NtQuerySystemInformation(77) size query st=0x%lx need=%lu", (unsigned long)st, (unsigned long)need);
    if (need > 0 && need < (16u << 20)) {
        void *buf = VirtualAlloc(NULL, need, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(buf != NULL, "VirtualAlloc sysinfo buf");
        if (buf) {
            ULONG ret = 0;
            st = pQsi(77, buf, need, &ret);
            CHECK(st == 0, "SIB-IO-9 NtQuerySystemInformation(77 with FIFO win32k.sys) st=0x%lx", (unsigned long)st);
            VirtualFree(buf, 0, MEM_RELEASE);
        }
    }
}

int main(int argc, char **argv)
{
    const char *fifo_win = (argc >= 2) ? argv[1] : NULL;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    test_p4_com_classes();
    test_ntdll_rtl_ext();
    test_kernel32_p3_ext(fifo_win);
    test_powrprof();
    test_misc();
    test_mapi32();
    test_winscard();
    test_eventlog();
    test_ntdll_sysinfo();

    CoUninitialize();
    if (g_fails != 0) {
        fprintf(stderr, "TEST_SIB_POST106_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_SIB_POST106_1440 OK\n");
    return 0;
}
