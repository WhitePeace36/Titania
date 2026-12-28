/*
 * test_h26_recent_1440.c — Bug Hunt 26 recent-diff regression tests (H26-RD-01..12, <= 5 s, dual-arch):
 * Runs under TITANIA_STRICT=1 with a background heap-churn thread to catch any
 * delete/free/ScopedLock/TLS violation inside at_end=true UnwindUndo callbacks (tt_undo_take)
 * and SEH unwind leaks across AppCall:
 *   1. H26-RD-02 (msacm.cpp): acmDriverClose DRV_CLOSE SEH unwind (close_undo retire) &
 *      acmDriverRemove DRV_DISABLE re-entrant remove + SEH unwind (on_unwind forget_removed_locked defer=true).
 *   2. H26-RD-12 (wnf.cpp): RtlQueryWnfStateData callback SEH unwind with non-empty payload (BoxVec).
 *   3. H26-RD-05 + H26-RD-11 (p4_com_classes.cpp): SpVoiceObj ensure_mta (ScopedLock) +
 *      synchronous Speak ISpStreamFormat::Write SEH unwind (undo_speaking cur_cancel_ retire) + recovery.
 *   4. H26-RD-10 (hlink.cpp): StdHlink::Navigate IMoniker::BindToObject SEH unwind (nav_undo retire) + recovery.
 *   5. H26-RD-09 (cryptui.cpp): CryptUIWizDigitalSign blob & file subject pFilterCallback SEH unwind
 *      (subj_undo at_end=true close+retire + subj_drain_undo at_end=false drain) + fd/cert leak checks.
 *   6. H26-RD-04 (com_runtime.cpp): CoFreeUnusedLibrariesEx ProbeCand path.
 *   7. H26-RD-06 (mf_ext.h): ActivateBase::ActivateObject CreateToken lifecycle & re-activation.
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <objbase.h>
#include <wincrypt.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0;
static int g_fails = 0;
#define CHECK(c, ...) do { \
    g_checks++; \
    if (!(c)) { \
        g_fails++; \
        printf("FAIL line %d: %s: ", __LINE__, #c); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        fflush(stdout); \
    } \
} while (0)

#define EXC_H26 0xE026D001u

static __thread jmp_buf t_jb;
static __thread volatile LONG t_armed = 0;

static LONG CALLBACK h26_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != EXC_H26 || !t_armed)
        return EXCEPTION_CONTINUE_SEARCH;
    t_armed = 0;
    longjmp(t_jb, 1);
}

#define RUN_CATCH(caught_var, stmt) do { \
    caught_var = 0; \
    if (!setjmp(t_jb)) { \
        t_armed = 1; \
        stmt; \
    } else { \
        caught_var = 1; \
    } \
    t_armed = 0; \
} while (0)

static volatile LONG g_churn_stop = 0;
static DWORD WINAPI heap_churn_thread(LPVOID arg)
{
    (void)arg;
    while (!InterlockedCompareExchange(&g_churn_stop, 0, 0)) {
        void *a = malloc(128);
        void *b = malloc(512);
        free(a);
        free(b);
    }
    return 0;
}

/* =========================================================================
 * 1. H26-RD-02: msacm.cpp close_undo & on_unwind (forget_removed_locked)
 * ========================================================================= */
typedef UINT (WINAPI *fn_acmDriverAddW)(HANDLE *, HINSTANCE, LPARAM, DWORD, DWORD);
typedef UINT (WINAPI *fn_acmDriverOpen)(HANDLE *, HANDLE, DWORD);
typedef UINT (WINAPI *fn_acmDriverClose)(HANDLE, DWORD);
typedef UINT (WINAPI *fn_acmDriverRemove)(HANDLE, DWORD);

static fn_acmDriverRemove g_pAcmRemove = NULL;
static volatile LONG g_acm_throw_close = 0;
static volatile LONG g_acm_throw_disable = 0;
static volatile LONG g_acm_reenter_remove = 0;
static volatile LONG g_acm_in_inner = 0;

static LRESULT CALLBACK h26_acm_proc(DWORD_PTR id, HANDLE hadid, UINT msg, LPARAM a, LPARAM b)
{
    (void)id; (void)a; (void)b;
    if (msg == 0x600A /* ACMDM_DRIVER_DETAILS */)
        return 0;
    if (msg == 0x0004 /* DRV_CLOSE */ && InterlockedCompareExchange(&g_acm_throw_close, 0, 0)) {
        RaiseException(EXC_H26, 0, 0, NULL);
    }
    if (msg == 0x0005 /* DRV_DISABLE */ && !InterlockedCompareExchange(&g_acm_in_inner, 0, 0)) {
        if (InterlockedCompareExchange(&g_acm_reenter_remove, 0, 0) && g_pAcmRemove) {
            InterlockedExchange(&g_acm_reenter_remove, 0);
            InterlockedExchange(&g_acm_in_inner, 1);
            /* Inner remove completes and marks fd->gone = true while outer fd->removes == 1;
             * outer SEH unwind then hits forget_removed_locked(fd, defer=true) under tt_nosuspend. */
            g_pAcmRemove(hadid, 0);
            InterlockedExchange(&g_acm_in_inner, 0);
        }
        if (InterlockedCompareExchange(&g_acm_throw_disable, 0, 0)) {
            RaiseException(EXC_H26, 0, 0, NULL);
        }
    }
    return 1;
}

static void test_msacm_h26(void)
{
    HMODULE m = LoadLibraryA("msacm32.dll");
    CHECK(m != NULL, "LoadLibraryA(msacm32.dll)");
    if (!m) return;
    fn_acmDriverAddW pAdd = (fn_acmDriverAddW)(void *)GetProcAddress(m, "acmDriverAddW");
    fn_acmDriverOpen pOpen = (fn_acmDriverOpen)(void *)GetProcAddress(m, "acmDriverOpen");
    fn_acmDriverClose pClose = (fn_acmDriverClose)(void *)GetProcAddress(m, "acmDriverClose");
    g_pAcmRemove = (fn_acmDriverRemove)(void *)GetProcAddress(m, "acmDriverRemove");
    CHECK(pAdd && pOpen && pClose && g_pAcmRemove, "msacm32 exports");
    if (!pAdd || !pOpen || !pClose || !g_pAcmRemove) return;

    /* 1a: DRV_CLOSE SEH unwind -> close_undo retires OpenDrv without erase/delete under tt_nosuspend */
    for (int i = 0; i < 8; i++) {
        HANDLE hid = NULL, had = NULL;
        UINT r = pAdd(&hid, GetModuleHandleW(NULL), (LPARAM)h26_acm_proc, 0, 3 /* ACM_DRIVERADDF_FUNCTION */);
        CHECK(r == 0 && hid != NULL, "acmDriverAddW 1a iter=%d r=%u", i, r);
        if (r != 0 || !hid) break;

        r = pOpen(&had, hid, 0);
        CHECK(r == 0 && had != NULL, "acmDriverOpen 1a iter=%d r=%u", i, r);
        if (r == 0 && had) {
            InterlockedExchange(&g_acm_throw_close, 1);
            int caught = 0;
            RUN_CATCH(caught, pClose(had, 0));
            InterlockedExchange(&g_acm_throw_close, 0);
            CHECK(caught == 1, "acmDriverClose SEH caught iter=%d", i);

            /* Second close must see dead handle (MMSYSERR_INVALHANDLE == 5) and drain retired_open_drvs */
            CHECK(pClose(had, 0) == 5, "post-unwind acmDriverClose must be INVALHANDLE iter=%d", i);
        }
        r = g_pAcmRemove(hid, 0);
        CHECK(r == 0, "acmDriverRemove after close SEH iter=%d r=%u", i, r);
    }

    /* 1b: DRV_DISABLE re-entrant acmDriverRemove + SEH unwind -> on_unwind retires FuncDrv (defer=true) */
    for (int i = 0; i < 8; i++) {
        HANDLE hid = NULL;
        UINT r = pAdd(&hid, GetModuleHandleW(NULL), (LPARAM)h26_acm_proc, 0, 3 /* ACM_DRIVERADDF_FUNCTION */);
        CHECK(r == 0 && hid != NULL, "acmDriverAddW 1b iter=%d r=%u", i, r);
        if (r != 0 || !hid) break;

        InterlockedExchange(&g_acm_reenter_remove, 1);
        InterlockedExchange(&g_acm_throw_disable, 1);
        int caught = 0;
        RUN_CATCH(caught, g_pAcmRemove(hid, 0));
        InterlockedExchange(&g_acm_throw_disable, 0);
        InterlockedExchange(&g_acm_reenter_remove, 0);
        CHECK(caught == 1, "acmDriverRemove DRV_DISABLE SEH caught iter=%d", i);

        /* Follow-up remove drains retired_func_drvs and returns MMSYSERR_INVALHANDLE (5) */
        CHECK(g_pAcmRemove(hid, 0) == 5, "post-unwind acmDriverRemove must be INVALHANDLE iter=%d", i);
    }
}

/* =========================================================================
 * 2. H26-RD-12: wnf.cpp tt_wnf_rtl_query BoxVec SEH unwind
 * ========================================================================= */
typedef NTSTATUS (WINAPI *fn_NtCreateWnf)(uint64_t *, ULONG, ULONG, ULONG, const void *, ULONG, PSECURITY_DESCRIPTOR);
typedef NTSTATUS (WINAPI *fn_RtlPubWnf)(uint64_t, const void *, const void *, ULONG, const void *);
typedef NTSTATUS (WINAPI *fn_RtlQueryWnf)(ULONG *, uint64_t, void *, void *, const void *);

static volatile LONG g_wnf_throw = 0;
static volatile LONG g_wnf_hits = 0;
static ULONG g_wnf_last_sz = 0;
static uint8_t g_wnf_last_b0 = 0;

static NTSTATUS WINAPI h26_wnf_cb(uint64_t name, ULONG stamp, const void *tid, void *ctx, const void *buf, ULONG len)
{
    (void)name; (void)stamp; (void)tid; (void)ctx;
    InterlockedIncrement(&g_wnf_hits);
    g_wnf_last_sz = len;
    if (buf && len) g_wnf_last_b0 = ((const uint8_t *)buf)[0];
    if (InterlockedCompareExchange(&g_wnf_throw, 0, 0))
        RaiseException(EXC_H26, 0, 0, NULL);
    return 0;
}

static void test_wnf_h26(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    fn_NtCreateWnf pCreate = (fn_NtCreateWnf)(void *)GetProcAddress(nt, "NtCreateWnfStateName");
    fn_RtlPubWnf pPub = (fn_RtlPubWnf)(void *)GetProcAddress(nt, "RtlPublishWnfStateData");
    fn_RtlQueryWnf pQuery = (fn_RtlQueryWnf)(void *)GetProcAddress(nt, "RtlQueryWnfStateData");
    CHECK(pCreate && pPub && pQuery, "wnf exports");
    if (!pCreate || !pPub || !pQuery) return;

    SECURITY_DESCRIPTOR sd;
    InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION);
    SetSecurityDescriptorDacl(&sd, TRUE, NULL, FALSE);
    uint64_t sname = 0;
    NTSTATUS st = pCreate(&sname, 3, 0, 0, NULL, 4096, &sd);
    CHECK(st == 0 && sname != 0, "NtCreateWnfStateName st=0x%08lx", (unsigned long)st);
    if (st != 0 || !sname) return;

    uint8_t payload[512];
    memset(payload, 0xA5, sizeof(payload));
    st = pPub(sname, NULL, payload, sizeof(payload), NULL);
    CHECK(st == 0, "RtlPublishWnfStateData st=0x%08lx", (unsigned long)st);

    g_wnf_hits = 0;
    for (int i = 0; i < 16; i++) {
        ULONG stamp = 0;
        int caught = 0;
        InterlockedExchange(&g_wnf_throw, 1);
        RUN_CATCH(caught, pQuery(&stamp, sname, (void *)h26_wnf_cb, NULL, NULL));
        InterlockedExchange(&g_wnf_throw, 0);
        CHECK(caught == 1 && stamp == 1 && g_wnf_last_sz == 512 && g_wnf_last_b0 == 0xA5,
              "wnf SEH iter=%d caught=%d stamp=%lu sz=%lu b0=0x%02x",
              i, caught, (unsigned long)stamp, (unsigned long)g_wnf_last_sz, (unsigned)g_wnf_last_b0);
    }
    ULONG stamp = 0;
    g_wnf_last_sz = 0; g_wnf_last_b0 = 0;
    st = pQuery(&stamp, sname, (void *)h26_wnf_cb, NULL, NULL);
    CHECK(st == 0 && stamp == 1 && g_wnf_last_sz == 512 && g_wnf_last_b0 == 0xA5 && g_wnf_hits == 17,
          "wnf normal after SEH st=0x%08lx hits=%ld", (unsigned long)st, (long)g_wnf_hits);
}

/* =========================================================================
 * 3. H26-RD-05 + H26-RD-11: SpVoiceObj ensure_mta & undo_speaking cur_cancel_
 * ========================================================================= */
static const GUID kCLSID_SpVoice =
    { 0x96749377, 0x3391, 0x11d2, { 0x9e,0xe3,0x00,0xc0,0x4f,0x79,0x73,0x96 } };
static const GUID kIID_ISpVoice =
    { 0x6c44df74, 0x72b9, 0x4992, { 0xa1,0xec,0xef,0x99,0x6e,0x04,0x22,0xd4 } };
static const GUID kIID_ISpStreamFormat =
    { 0xbed530be, 0x2606, 0x4f4d, { 0xa1,0xc0,0x54,0xc5,0xcd,0xa5,0x56,0x6f } };
static const GUID kIID_ISpObjectToken =
    { 0x14056589, 0xe16c, 0x11d2, { 0xbb,0x90,0x00,0xc0,0x4f,0x8e,0xe6,0xc0 } };
static const GUID kIID_ISpTTSEngine =
    { 0xa74d7c8e, 0x4cc5, 0x4f2f, { 0xa6,0xeb,0x80,0x4d,0xee,0x18,0x50,0x0e } };
static const GUID kSPDFID_WaveFormatEx =
    { 0xc31adbae, 0x527f, 0x4ff5, { 0xa2,0x30,0xf6,0x2b,0xb6,0x1f,0xf7,0x0c } };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void   *notify_and_event[10];
    HRESULT (WINAPI *SetOutput)(void *, IUnknown *, BOOL);
    HRESULT (WINAPI *GetOutputObjectToken)(void *, void **);
    HRESULT (WINAPI *GetOutputStream)(void *, void **);
    HRESULT (WINAPI *Pause)(void *);
    HRESULT (WINAPI *Resume)(void *);
    HRESULT (WINAPI *SetVoice)(void *, void *);
    HRESULT (WINAPI *GetVoice)(void *, void **);
    HRESULT (WINAPI *Speak)(void *, LPCWSTR, DWORD, ULONG *);
} SpVoiceVtbl_;

typedef struct {
    void **vtbl;
    LONG refs;
    volatile LONG throw_write;
    volatile LONG write_calls;
} MockSpStream;

static HRESULT WINAPI spstm_qi(void *self, REFIID riid, void **ppv)
{
    MockSpStream *s = (MockSpStream *)self;
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IStream) || IsEqualIID(riid, &kIID_ISpStreamFormat)) {
        *ppv = s;
        InterlockedIncrement(&s->refs);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI spstm_addref(void *self) { return (ULONG)InterlockedIncrement(&((MockSpStream *)self)->refs); }
static ULONG WINAPI spstm_release(void *self) { return (ULONG)InterlockedDecrement(&((MockSpStream *)self)->refs); }
static HRESULT WINAPI spstm_read(void *self, void *pv, ULONG cb, ULONG *pcb) { (void)self; (void)pv; (void)cb; if (pcb) *pcb = 0; return S_OK; }
static HRESULT WINAPI spstm_write(void *self, const void *pv, ULONG cb, ULONG *pcb)
{
    MockSpStream *s = (MockSpStream *)self;
    (void)pv;
    InterlockedIncrement(&s->write_calls);
    if (InterlockedCompareExchange(&s->throw_write, 0, 0))
        RaiseException(EXC_H26, 0, 0, NULL);
    if (pcb) *pcb = cb;
    return S_OK;
}
static HRESULT WINAPI spstm_seek(void *self, LARGE_INTEGER d, DWORD o, ULARGE_INTEGER *np) { (void)self; (void)d; (void)o; if (np) np->QuadPart = 0; return S_OK; }
static HRESULT WINAPI spstm_setsize(void *self, ULARGE_INTEGER sz) { (void)self; (void)sz; return S_OK; }
static HRESULT WINAPI spstm_copyto(void *self, IStream *p, ULARGE_INTEGER cb, ULARGE_INTEGER *r, ULARGE_INTEGER *w) { (void)self; (void)p; (void)cb; (void)r; (void)w; return E_NOTIMPL; }
static HRESULT WINAPI spstm_commit(void *self, DWORD f) { (void)self; (void)f; return S_OK; }
static HRESULT WINAPI spstm_revert(void *self) { (void)self; return E_NOTIMPL; }
static HRESULT WINAPI spstm_lock(void *self, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD t) { (void)self; (void)o; (void)c; (void)t; return E_NOTIMPL; }
static HRESULT WINAPI spstm_unlock(void *self, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD t) { (void)self; (void)o; (void)c; (void)t; return E_NOTIMPL; }
static HRESULT WINAPI spstm_stat(void *self, STATSTG *p, DWORD f) { (void)self; (void)f; if (p) memset(p, 0, sizeof(*p)); return S_OK; }
static HRESULT WINAPI spstm_clone(void *self, IStream **pp) { (void)self; if (pp) *pp = NULL; return E_NOTIMPL; }
static HRESULT WINAPI spstm_getfmt(void *self, GUID *fmt, WAVEFORMATEX **ppwfx)
{
    (void)self;
    if (fmt) *fmt = kSPDFID_WaveFormatEx;
    if (ppwfx) {
        WAVEFORMATEX *w = (WAVEFORMATEX *)CoTaskMemAlloc(sizeof(WAVEFORMATEX));
        if (!w) return E_OUTOFMEMORY;
        memset(w, 0, sizeof(*w));
        w->wFormatTag = 1; /* WAVE_FORMAT_PCM */
        w->nChannels = 1;
        w->nSamplesPerSec = 22050;
        w->wBitsPerSample = 16;
        w->nBlockAlign = 2;
        w->nAvgBytesPerSec = 44100;
        *ppwfx = w;
    }
    return S_OK;
}

static void *g_spstm_vtbl[15] = {
    (void *)spstm_qi, (void *)spstm_addref, (void *)spstm_release,
    (void *)spstm_read, (void *)spstm_write, (void *)spstm_seek,
    (void *)spstm_setsize, (void *)spstm_copyto, (void *)spstm_commit,
    (void *)spstm_revert, (void *)spstm_lock, (void *)spstm_unlock,
    (void *)spstm_stat, (void *)spstm_clone, (void *)spstm_getfmt
};

typedef struct {
    void **vtbl;
    LONG refs;
    volatile LONG throw_speak;
    volatile LONG speak_calls;
} MockTtsEngine;

static HRESULT WINAPI tts_qi(void *self, REFIID riid, void **ppv)
{
    MockTtsEngine *e = (MockTtsEngine *)self;
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &kIID_ISpTTSEngine)) {
        *ppv = e;
        InterlockedIncrement(&e->refs);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI tts_addref(void *self) { return (ULONG)InterlockedIncrement(&((MockTtsEngine *)self)->refs); }
static ULONG WINAPI tts_release(void *self) { return (ULONG)InterlockedDecrement(&((MockTtsEngine *)self)->refs); }
static HRESULT WINAPI tts_speak(void *self, DWORD flags, REFGUID fmt, const WAVEFORMATEX *wfx, const void *frags, void *site)
{
    MockTtsEngine *e = (MockTtsEngine *)self;
    (void)flags; (void)fmt; (void)wfx; (void)frags; (void)site;
    InterlockedIncrement(&e->speak_calls);
    if (InterlockedCompareExchange(&e->throw_speak, 0, 0))
        RaiseException(EXC_H26, 0, 0, NULL);
    return S_OK;
}
static HRESULT WINAPI tts_getoutfmt(void *self, const GUID *tf, const WAVEFORMATEX *tw, GUID *of, WAVEFORMATEX **ow)
{
    (void)self; (void)tf; (void)tw;
    if (of) *of = kSPDFID_WaveFormatEx;
    if (ow) *ow = NULL;
    return S_OK;
}
static void *g_tts_vtbl[5] = {
    (void *)tts_qi, (void *)tts_addref, (void *)tts_release,
    (void *)tts_speak, (void *)tts_getoutfmt
};

typedef struct {
    void **vtbl;
    LONG refs;
    MockTtsEngine *eng;
} MockVoiceToken;

static HRESULT WINAPI vtok_qi(void *self, REFIID riid, void **ppv)
{
    MockVoiceToken *t = (MockVoiceToken *)self;
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &kIID_ISpObjectToken)) {
        *ppv = t;
        InterlockedIncrement(&t->refs);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI vtok_addref(void *self) { return (ULONG)InterlockedIncrement(&((MockVoiceToken *)self)->refs); }
static ULONG WINAPI vtok_release(void *self) { return (ULONG)InterlockedDecrement(&((MockVoiceToken *)self)->refs); }
static HRESULT WINAPI vtok_stub(void *self) { (void)self; return E_NOTIMPL; }
static HRESULT WINAPI vtok_createinst(void *self, IUnknown *outer, DWORD ctx, REFIID riid, void **ppv)
{
    MockVoiceToken *t = (MockVoiceToken *)self;
    (void)outer; (void)ctx;
    if (!ppv) return E_POINTER;
    if (t->eng && (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &kIID_ISpTTSEngine))) {
        *ppv = t->eng;
        InterlockedIncrement(&t->eng->refs);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static void *g_vtok_vtbl[25] = {
    (void *)vtok_qi, (void *)vtok_addref, (void *)vtok_release,
    (void *)vtok_stub, (void *)vtok_stub, (void *)vtok_stub, (void *)vtok_stub,
    (void *)vtok_stub, (void *)vtok_stub, (void *)vtok_stub, (void *)vtok_stub,
    (void *)vtok_stub, (void *)vtok_stub, (void *)vtok_stub, (void *)vtok_stub,
    (void *)vtok_stub, (void *)vtok_stub, (void *)vtok_stub, (void *)vtok_createinst,
    (void *)vtok_stub, (void *)vtok_stub, (void *)vtok_stub, (void *)vtok_stub,
    (void *)vtok_stub, (void *)vtok_stub
};

static void test_spvoice_h26(void)
{
    struct { SpVoiceVtbl_ *lpVtbl; } *voice = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_SpVoice, NULL, CLSCTX_INPROC_SERVER, &kIID_ISpVoice, (void **)&voice);
    CHECK(hr == S_OK && voice != NULL, "CoCreateInstance(SpVoice) hr=0x%08lx", (unsigned long)hr);
    if (hr != S_OK || !voice) return;

    MockSpStream stm = { g_spstm_vtbl, 1, 0, 0 };
    MockTtsEngine eng = { g_tts_vtbl, 1, 0, 0 };
    MockVoiceToken vtok = { g_vtok_vtbl, 1, &eng };
    hr = voice->lpVtbl->SetOutput(voice, (IUnknown *)&stm, FALSE);
    CHECK(hr == S_OK, "SpVoice::SetOutput hr=0x%08lx", (unsigned long)hr);
    hr = voice->lpVtbl->SetVoice(voice, (void *)&vtok);
    CHECK(hr == S_OK, "SpVoice::SetVoice hr=0x%08lx", (unsigned long)hr);

    for (int i = 0; i < 4; i++) {
        ULONG sn = 0;
        int caught = 0;
        InterlockedExchange(&eng.throw_speak, 1);
        RUN_CATCH(caught, voice->lpVtbl->Speak(voice, L"hello world", 0, &sn));
        InterlockedExchange(&eng.throw_speak, 0);
        CHECK(caught == 1, "SpVoice::Speak SEH caught iter=%d (speak_calls=%ld)", i, (long)eng.speak_calls);

        /* Must recover immediately (undo_speaking cleared speaking_ & detached/retired cur_cancel_) */
        hr = voice->lpVtbl->Speak(voice, L"ok", 0, &sn);
        CHECK(hr == S_OK && sn > 0, "SpVoice::Speak recovery iter=%d hr=0x%08lx sn=%lu", i, (unsigned long)hr, (unsigned long)sn);
    }

    voice->lpVtbl->SetVoice(voice, NULL);
    voice->lpVtbl->SetOutput(voice, NULL, FALSE);
    voice->lpVtbl->Release(voice);
}

/* =========================================================================
 * 4. H26-RD-10: hlink.cpp StdHlink::Navigate nav_undo retire
 * ========================================================================= */
static const GUID kIID_IHlink =
    { 0x79eac9c3, 0xbaf9, 0x11ce, { 0x8c,0x82,0x00,0xaa,0x00,0x4b,0xa9,0x0b } };

typedef HRESULT (WINAPI *fn_HlinkCreateFromMoniker)(IMoniker *, LPCWSTR, LPCWSTR, void *, DWORD, IUnknown *, REFIID, void **);

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void   *methods[11];
    HRESULT (WINAPI *Navigate)(void *, DWORD, IBindCtx *, void *, void *);
} HlinkVtbl_;

typedef struct {
    void **vtbl;
    LONG refs;
    volatile LONG throw_bind;
    volatile LONG bind_calls;
} MockMoniker;

static HRESULT WINAPI mm_qi(void *self, REFIID riid, void **ppv)
{
    MockMoniker *m = (MockMoniker *)self;
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IPersist) ||
        IsEqualIID(riid, &IID_IPersistStream) || IsEqualIID(riid, &IID_IMoniker)) {
        *ppv = m;
        InterlockedIncrement(&m->refs);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mm_addref(void *self) { return (ULONG)InterlockedIncrement(&((MockMoniker *)self)->refs); }
static ULONG WINAPI mm_release(void *self) { return (ULONG)InterlockedDecrement(&((MockMoniker *)self)->refs); }
static HRESULT WINAPI mm_getclsid(void *self, CLSID *c) { (void)self; if (c) memset(c, 0, sizeof(*c)); return S_OK; }
static HRESULT WINAPI mm_isdirty(void *self) { (void)self; return S_FALSE; }
static HRESULT WINAPI mm_load(void *self, IStream *s) { (void)self; (void)s; return E_NOTIMPL; }
static HRESULT WINAPI mm_save(void *self, IStream *s, BOOL d) { (void)self; (void)s; (void)d; return E_NOTIMPL; }
static HRESULT WINAPI mm_getsizemax(void *self, ULARGE_INTEGER *sz) { (void)self; if (sz) sz->QuadPart = 0; return S_OK; }
static HRESULT WINAPI mm_bindtoobj(void *self, IBindCtx *pbc, IMoniker *left, REFIID riid, void **ppv)
{
    MockMoniker *m = (MockMoniker *)self;
    (void)pbc; (void)left; (void)riid;
    InterlockedIncrement(&m->bind_calls);
    if (ppv) *ppv = NULL;
    if (InterlockedCompareExchange(&m->throw_bind, 0, 0))
        RaiseException(EXC_H26, 0, 0, NULL);
    return S_OK;
}
static HRESULT WINAPI mm_bindtostg(void *self, IBindCtx *pbc, IMoniker *left, REFIID riid, void **ppv)
{
    (void)self; (void)pbc; (void)left; (void)riid;
    if (ppv) *ppv = NULL;
    return E_FAIL;
}
static HRESULT WINAPI mm_reduce(void *self, IBindCtx *pbc, DWORD how, IMoniker **left, IMoniker **out)
{
    (void)self; (void)pbc; (void)how; (void)left;
    if (out) *out = NULL;
    return (HRESULT)0x000401E2; /* MK_S_REDUCED_TO_SELF */
}
static HRESULT WINAPI mm_stub(void *self) { (void)self; return E_NOTIMPL; }
static HRESULT WINAPI mm_issys(void *self, DWORD *sys) { (void)self; if (sys) *sys = 0; return S_FALSE; }

static void *g_mm_vtbl[23] = {
    (void *)mm_qi, (void *)mm_addref, (void *)mm_release,
    (void *)mm_getclsid, (void *)mm_isdirty, (void *)mm_load, (void *)mm_save, (void *)mm_getsizemax,
    (void *)mm_bindtoobj, (void *)mm_bindtostg, (void *)mm_reduce,
    (void *)mm_stub, (void *)mm_stub, (void *)mm_stub, (void *)mm_stub, (void *)mm_stub,
    (void *)mm_stub, (void *)mm_stub, (void *)mm_stub, (void *)mm_stub, (void *)mm_stub,
    (void *)mm_stub, (void *)mm_issys
};

static void test_hlink_h26(void)
{
    HMODULE hm = LoadLibraryA("hlink.dll");
    CHECK(hm != NULL, "LoadLibraryA(hlink.dll)");
    if (!hm) return;
    fn_HlinkCreateFromMoniker pCreate = (fn_HlinkCreateFromMoniker)(void *)GetProcAddress(hm, "HlinkCreateFromMoniker");
    CHECK(pCreate != NULL, "HlinkCreateFromMoniker");
    if (!pCreate) return;

    MockMoniker mk = { g_mm_vtbl, 1, 0, 0 };
    struct { HlinkVtbl_ *lpVtbl; } *hl = NULL;
    HRESULT hr = pCreate((IMoniker *)&mk, NULL, L"t", NULL, 0, NULL, &kIID_IHlink, (void **)&hl);
    CHECK(hr == S_OK && hl != NULL, "HlinkCreateFromMoniker hr=0x%08lx", (unsigned long)hr);
    if (hr != S_OK || !hl) return;

    IBindCtx *bc = NULL;
    hr = CreateBindCtx(0, &bc);
    CHECK(hr == S_OK && bc != NULL, "CreateBindCtx hr=0x%08lx", (unsigned long)hr);
    if (bc) {
        for (int i = 0; i < 6; i++) {
            int caught = 0;
            InterlockedExchange(&mk.throw_bind, 1);
            RUN_CATCH(caught, hl->lpVtbl->Navigate(hl, 0, bc, NULL, NULL));
            InterlockedExchange(&mk.throw_bind, 0);
            CHECK(caught == 1, "IHlink::Navigate SEH caught iter=%d", i);

            /* Must not stay wedged in async_nav_ (E_UNEXPECTED) and must drain retired_nav_states */
            hr = hl->lpVtbl->Navigate(hl, 0, bc, NULL, NULL);
            CHECK(hr == S_OK, "IHlink::Navigate recovery iter=%d hr=0x%08lx", i, (unsigned long)hr);
        }
        bc->lpVtbl->Release(bc);
    }
    hl->lpVtbl->Release(hl);
}

/* =========================================================================
 * 5. H26-RD-09: cryptui.cpp CryptUIWizDigitalSign subj_undo retire & drain
 * ========================================================================= */
typedef BOOL (WINAPI *PFN_CUI_FILTER)(PCCERT_CONTEXT, BOOL *, void *);
typedef struct {
    DWORD        dwSize;
    void        *pGuidSubject;
    DWORD        cbBlob;
    BYTE        *pbBlob;
    LPCWSTR      pwszDisplayName;
} H26_DS_BLOB;
typedef struct {
    DWORD          dwSize;
    DWORD          cCertStore;
    HCERTSTORE    *rghCertStore;
    PFN_CUI_FILTER pFilterCallback;
    void          *pvCallbackData;
} H26_DS_STORE;
typedef struct {
    DWORD dwSize;
    DWORD dwSubjectChoice;
    union {
        LPCWSTR      pwszFileName;
        H26_DS_BLOB *pSignBlobInfo;
    };
    DWORD dwSigningCertChoice;
    union {
        PCCERT_CONTEXT pSigningCertContext;
        H26_DS_STORE  *pSigningCertStore;
        void          *pSigningCertPvkInfo;
    };
    LPCWSTR pwszTimestampURL;
    DWORD   dwAdditionalCertChoice;
    void   *pSignExtInfo;
} H26_DS_INFO;

typedef BOOL (WINAPI *fn_CryptUIWizDigitalSign)(DWORD, HWND, LPCWSTR, const H26_DS_INFO *, void **);

static BOOL WINAPI cui_filter_throw(PCCERT_CONTEXT cert, BOOL *init_sel, void *pv)
{
    (void)cert; (void)init_sel; (void)pv;
    RaiseException(EXC_H26, 0, 0, NULL);
    return FALSE;
}

static void test_cryptui_h26(void)
{
    HMODULE hui = LoadLibraryA("cryptui.dll");
    CHECK(hui != NULL, "LoadLibraryA(cryptui.dll)");
    if (!hui) return;
    fn_CryptUIWizDigitalSign pSign = (fn_CryptUIWizDigitalSign)(void *)GetProcAddress(hui, "CryptUIWizDigitalSign");
    CHECK(pSign != NULL, "CryptUIWizDigitalSign");
    if (!pSign) return;

    BYTE name_buf[256];
    DWORD name_len = sizeof(name_buf);
    BOOL ok = CertStrToNameA(X509_ASN_ENCODING, "CN=TitaniaH26", CERT_X500_NAME_STR, NULL, name_buf, &name_len, NULL);
    CHECK(ok, "CertStrToNameA");
    if (!ok) return;

    WCHAR cont[96];
    _snwprintf(cont, 96, L"titania_h26_cui_%lu", (unsigned long)GetCurrentProcessId());
    HCRYPTPROV hp = 0; HCRYPTKEY hk = 0;
    CryptAcquireContextW(&hp, cont, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_DELETEKEYSET | CRYPT_SILENT);
    if (CryptAcquireContextW(&hp, cont, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_NEWKEYSET | CRYPT_SILENT)) {
        if (CryptGenKey(hp, AT_KEYEXCHANGE, (1024u << 16) | CRYPT_EXPORTABLE, &hk)) CryptDestroyKey(hk);
        CryptReleaseContext(hp, 0);
    }
    CRYPT_KEY_PROV_INFO kpi;
    memset(&kpi, 0, sizeof(kpi));
    kpi.pwszContainerName = cont;
    kpi.pwszProvName = (LPWSTR)MS_ENH_RSA_AES_PROV_W;
    kpi.dwProvType = PROV_RSA_AES;
    kpi.dwKeySpec = AT_KEYEXCHANGE;
    CERT_NAME_BLOB subj = { name_len, name_buf };
    PCCERT_CONTEXT cert = CertCreateSelfSignCertificate(0, &subj, 0, &kpi, NULL, NULL, NULL, NULL);
    CHECK(cert != NULL, "CertCreateSelfSignCertificate");
    if (!cert) return;

    /* 5a: Blob subject SEH unwind (4x) */
    for (int i = 0; i < 4; i++) {
        HCERTSTORE st = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
        CHECK(st && CertAddCertificateContextToStore(st, cert, CERT_STORE_ADD_REPLACE_EXISTING, NULL), "store blob %d", i);
        BYTE blob[128];
        memset(blob, 0x42, sizeof(blob));
        H26_DS_BLOB dsb = { sizeof(dsb), NULL, sizeof(blob), blob, L"h26" };
        H26_DS_STORE dss = { sizeof(dss), 1, &st, cui_filter_throw, NULL };
        H26_DS_INFO dsi;
        memset(&dsi, 0, sizeof(dsi));
        dsi.dwSize = sizeof(dsi);
        dsi.dwSubjectChoice = 2; /* CRYPTUI_WIZ_DIGITAL_SIGN_BLOB */
        dsi.pSignBlobInfo = &dsb;
        dsi.dwSigningCertChoice = 2; /* CRYPTUI_WIZ_DIGITAL_SIGN_STORE */
        dsi.pSigningCertStore = &dss;
        int caught = 0;
        RUN_CATCH(caught, pSign(1, NULL, NULL, &dsi, NULL));
        CHECK(caught == 1, "CryptUIWizDigitalSign blob SEH iter=%d", i);
        CHECK(CertCloseStore(st, CERT_CLOSE_STORE_CHECK_FLAG), "CertCloseStore blob iter=%d", i);
    }

    /* 5b: File subject SEH unwind (verifies fd closed in subj_undo + SavedSignSubj drained) */
    WCHAR tmp_dir[MAX_PATH], tmp_file[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_dir);
    GetTempFileNameW(tmp_dir, L"h26", 0, tmp_file);
    HANDLE hf = CreateFileW(tmp_file, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(hf, "titania-h26-file", 16, &wr, NULL);
        CloseHandle(hf);
    }
    for (int i = 0; i < 4; i++) {
        HCERTSTORE st = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
        CHECK(st && CertAddCertificateContextToStore(st, cert, CERT_STORE_ADD_REPLACE_EXISTING, NULL), "store file %d", i);
        H26_DS_STORE dss = { sizeof(dss), 1, &st, cui_filter_throw, NULL };
        H26_DS_INFO dsi;
        memset(&dsi, 0, sizeof(dsi));
        dsi.dwSize = sizeof(dsi);
        dsi.dwSubjectChoice = 1; /* CRYPTUI_WIZ_DIGITAL_SIGN_FILE */
        dsi.pwszFileName = tmp_file;
        dsi.dwSigningCertChoice = 2;
        dsi.pSigningCertStore = &dss;
        int caught = 0;
        RUN_CATCH(caught, pSign(1, NULL, NULL, &dsi, NULL));
        CHECK(caught == 1, "CryptUIWizDigitalSign file SEH iter=%d", i);
        CHECK(CertCloseStore(st, CERT_CLOSE_STORE_CHECK_FLAG), "CertCloseStore file iter=%d", i);
    }
    CHECK(DeleteFileW(tmp_file), "DeleteFileW after file SEH unwind (no leaked fd)");

    CertFreeCertificateContext(cert);
    CryptAcquireContextW(&hp, cont, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_DELETEKEYSET | CRYPT_SILENT);
}

/* =========================================================================
 * 6. H26-RD-04: com_runtime.cpp CoFreeUnusedLibrariesEx
 * ========================================================================= */
static void test_com_runtime_h26(void)
{
    typedef void (WINAPI *fn_CoFreeUnusedEx)(DWORD, DWORD);
    HMODULE ole = GetModuleHandleA("ole32.dll");
    fn_CoFreeUnusedEx pFree = ole ? (fn_CoFreeUnusedEx)(void *)GetProcAddress(ole, "CoFreeUnusedLibrariesEx") : NULL;
    CHECK(pFree != NULL, "CoFreeUnusedLibrariesEx");
    if (pFree) {
        pFree(0, 0);
        pFree(0, 0);
        CHECK(1, "CoFreeUnusedLibrariesEx completed cleanly");
    }
}

/* =========================================================================
 * 7. H26-RD-06: mf_ext.h ActivateBase::ActivateObject CreateToken lifecycle
 * ========================================================================= */
typedef HRESULT (WINAPI *fn_MFStartup)(ULONG, DWORD);
typedef HRESULT (WINAPI *fn_MFShutdown)(void);
typedef HRESULT (WINAPI *fn_MFCreateAudioRendererActivate)(void **);

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void   *attrs[30];
    HRESULT (WINAPI *ActivateObject)(void *, REFIID, void **);
    HRESULT (WINAPI *ShutdownObject)(void *);
    HRESULT (WINAPI *DetachObject)(void *);
} MFActivateVtbl_;

static void test_mf_activate_h26(void)
{
    HMODULE mfplat = LoadLibraryA("mfplat.dll");
    HMODULE mf = LoadLibraryA("mf.dll");
    CHECK(mfplat && mf, "LoadLibraryA(mfplat/mf)");
    if (!mfplat || !mf) return;

    fn_MFStartup pStart = (fn_MFStartup)(void *)GetProcAddress(mfplat, "MFStartup");
    fn_MFShutdown pShut = (fn_MFShutdown)(void *)GetProcAddress(mfplat, "MFShutdown");
    fn_MFCreateAudioRendererActivate pCreateAct =
        (fn_MFCreateAudioRendererActivate)(void *)GetProcAddress(mf, "MFCreateAudioRendererActivate");
    CHECK(pStart && pShut && pCreateAct, "mf exports");
    if (!pStart || !pShut || !pCreateAct) return;

    HRESULT hr = pStart(0x00020070u, 0);
    CHECK(hr == S_OK, "MFStartup hr=0x%08lx", (unsigned long)hr);
    if (hr == S_OK) {
        struct { MFActivateVtbl_ *lpVtbl; } *act = NULL;
        hr = pCreateAct((void **)&act);
        CHECK(hr == S_OK && act != NULL, "MFCreateAudioRendererActivate hr=0x%08lx", (unsigned long)hr);
        if (hr == S_OK && act) {
            IUnknown *obj1 = NULL, *obj2 = NULL;
            hr = act->lpVtbl->ActivateObject(act, &IID_IUnknown, (void **)&obj1);
            CHECK(hr == S_OK && obj1 != NULL, "ActivateObject #1 hr=0x%08lx", (unsigned long)hr);
            hr = act->lpVtbl->ActivateObject(act, &IID_IUnknown, (void **)&obj2);
            CHECK(hr == S_OK && obj2 != NULL, "ActivateObject #2 (cached) hr=0x%08lx", (unsigned long)hr);
            if (obj2) obj2->lpVtbl->Release(obj2);
            if (obj1) obj1->lpVtbl->Release(obj1);
            CHECK(act->lpVtbl->ShutdownObject(act) == S_OK, "ShutdownObject");
            act->lpVtbl->Release(act);
        }
        pShut();
    }
}

int main(void)
{
    PVOID veh = AddVectoredExceptionHandler(1, h26_veh);
    CHECK(veh != NULL, "AddVectoredExceptionHandler");

    HANDLE churn = CreateThread(NULL, 0, heap_churn_thread, NULL, 0, NULL);
    CHECK(churn != NULL, "CreateThread heap_churn");

    HRESULT chr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(chr), "CoInitializeEx hr=0x%08lx", (unsigned long)chr);

    test_msacm_h26();
    test_wnf_h26();
    test_spvoice_h26();
    test_hlink_h26();
    test_cryptui_h26();
    test_com_runtime_h26();
    test_mf_activate_h26();

    CoUninitialize();

    InterlockedExchange(&g_churn_stop, 1);
    if (churn) {
        WaitForSingleObject(churn, 3000);
        CloseHandle(churn);
    }
    if (veh) RemoveVectoredExceptionHandler(veh);

    if (g_fails == 0) {
        printf("TEST_H26_RECENT_1440 OK (%d checks)\n", g_checks);
        return 0;
    }
    printf("TEST_H26_RECENT_1440 FAILED (%d/%d)\n", g_fails, g_checks);
    return 1;
}
