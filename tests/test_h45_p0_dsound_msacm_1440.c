/*
 * Dual-arch regression test for Hunt 45 P0/P1 DirectSound + MSACM batch:
 *   - H45-MA-01 (src/dsound.cpp): Buffer::SetFX allocates fxdata in <2 GiB tt_heap_alloc
 *     (never host glibc calloc >2 GiB passed into guest IMediaObjectInPlace::Process on i386)
 *     and frees via tt_heap_free everywhere.
 *   - H45-MA-06 (src/dsound.cpp): Buffer::SetFX keeps FxBuild UnwindUndo armed across
 *     slot drain and fxdata allocation (chained-SEH re-arming + !tt_unwind_ending), with
 *     tt::try_vec_grow(st->slots, count) OOM guard and zero leaked COM refs across nested SEH.
 *   - H45-MA-01 (src/dsound_capture.cpp): PrivateProps DESCRIPTION_A/W & ENUMERATE_1/A/W
 *     stage structs and strings in <2 GiB tt_heap_alloc, plus CaptureBuffer::Lock <2 GiB.
 *   - H45-MA-10 (src/msacm.cpp): fault-safe tt_probe_peek_copy / tt_probe_poke_copy in
 *     acmStreamConvert, acmFormatSuggest, acmMetrics, and OOM-guarded insert-before-publish
 *     with clean rollback on fault in acmDriverAdd (NOTIFYHWND & FUNCTION).
 */
#define COBJMACROS
#define CINTERFACE
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <mmreg.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

static int ptr_low_ok(const void *p, size_t n)
{
    if (!p) return 0;
#if !defined(__x86_64__)
    uintptr_t a = (uintptr_t)p;
    if (a >= 0x80000000u) return 0;
    if (n && (a + n < a || a + n > 0x80000000u)) return 0;
#else
    (void)n;
#endif
    return 1;
}

/* ---- Dual-arch SEH unwind helper ---- */
#define EXC_H45_DSOUND 0xE0004501u
struct seh_node {
    volatile LONG asked;
    volatile DWORD code;
};
#ifdef __x86_64__
int seh_call(void (*fn)(void *), void *arg, struct seh_node *n);
extern char seh_call_land[];
__asm__(
    ".text\n.globl seh_call\n.def seh_call; .scl 2; .type 32; .endef\n.seh_proc seh_call\nseh_call:\n"
    "\tsubq $56, %rsp\n\t.seh_stackalloc 56\n\t.seh_endprologue\n\t.seh_handler seh_call_handler, @except, @unwind\n"
    "\tmovq %r8, 32(%rsp)\n\tmovq %rcx, %rax\n\tmovq %rdx, %rcx\n\tcall *%rax\n\txorl %eax, %eax\n"
    ".globl seh_call_land\nseh_call_land:\n\taddq $56, %rsp\n\tretq\n.seh_endproc\n");
__attribute__((used)) EXCEPTION_DISPOSITION seh_call_handler(EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    struct seh_node *n = *(struct seh_node **)((char *)frame + 32);
    if (r->ExceptionFlags & 0x66) return ExceptionContinueSearch;
    InterlockedIncrement(&n->asked);
    n->code = r->ExceptionCode;
    RtlUnwindEx(frame, seh_call_land, r, (void *)1, c, d->HistoryTable);
    return ExceptionContinueSearch;
}
#else
struct seh_frame { struct seh_frame *prev; void *handler; struct seh_node *n; jmp_buf jb; };
static EXCEPTION_DISPOSITION __cdecl seh_call_handler(EXCEPTION_RECORD *r, struct seh_frame *f, CONTEXT *c, void *d)
{
    (void)c; (void)d;
    if (r->ExceptionFlags & 6) return ExceptionContinueSearch;
    InterlockedIncrement(&f->n->asked);
    f->n->code = r->ExceptionCode;
    RtlUnwind(f, NULL, r, 0);
    longjmp(f->jb, 1);
}
static __attribute__((noinline)) int seh_call(void (*fn)(void *), void *arg, struct seh_node *n)
{
    volatile int caught = 0;
    volatile struct seh_frame f;
    f.prev = (struct seh_frame *)__readfsdword(0);
    f.handler = seh_call_handler;
    f.n = n;
    __writefsdword(0, (DWORD)&f);
    if (!setjmp(*(jmp_buf *)&f.jb)) fn(arg); else caught = 1;
    __writefsdword(0, (DWORD)f.prev);
    return caught;
}
#endif

/* ---- Minimal DirectSound / DMO / PrivateProps ABI ---- */
#define DS_OK_T                ((HRESULT)0)
#define DSERR_INVALIDPARAM_T   ((HRESULT)0x80070057L)
#define DSSCL_PRIORITY_T       2u
#define DSBCAPS_CTRLFX_T       0x00000200u
#define DSBPLAY_LOOPING_T      0x00000001u
#define DSCBLOCK_ENTIREBUFFER_T 0x00000002u

static const GUID T_IID_IDirectSound8      = { 0xC50A7E93, 0xF395, 0x4834, { 0x9E, 0xF6, 0x7F, 0xA9, 0x9D, 0xE5, 0x09, 0x66 } };
static const GUID T_IID_IDirectSoundBuffer8 = { 0x6825A449, 0x7524, 0x4D82, { 0x92, 0x0F, 0x50, 0xE3, 0x6A, 0xB3, 0xAB, 0x1E } };
static const GUID T_IID_IMediaObject       = { 0xD8AD0F58, 0x5494, 0x4102, { 0x97, 0xC5, 0xEC, 0x79, 0x8E, 0x59, 0xBC, 0xF4 } };
static const GUID T_IID_IMediaObjectInPlace = { 0x651B9AD0, 0x0FC7, 0x4AA9, { 0x95, 0x38, 0xD8, 0x99, 0x31, 0x01, 0x07, 0x41 } };
static const GUID T_CLSID_DirectSoundPrivate = { 0x11AB3EC0, 0x25EC, 0x11D1, { 0xA4, 0xD8, 0x00, 0xC0, 0x4F, 0xC2, 0x8A, 0xCA } };
static const GUID T_DSPROPSETID_DSDevice   = { 0x84624F82, 0x25EC, 0x11D1, { 0xA4, 0xD8, 0x00, 0xC0, 0x4F, 0xC2, 0x8A, 0xCA } };
static const GUID T_IID_IKsPropertySet     = { 0x31EFAC30, 0x515C, 0x11D0, { 0xA9, 0xAA, 0x00, 0xAA, 0x00, 0x61, 0xBE, 0x93 } };
static const GUID T_CLSID_DirectSoundCapture8 = { 0xE4BCAC13, 0x7F99, 0x4908, { 0x9A, 0x8E, 0x74, 0xE3, 0xBF, 0x24, 0xB6, 0xE1 } };
static const GUID T_IID_IDirectSoundCapture = { 0xB0210781, 0x89CD, 0x11D0, { 0xAF, 0x08, 0x00, 0xA0, 0xC9, 0x25, 0xCD, 0x16 } };
static const GUID T_CLSID_H45_ProcessDmo   = { 0x45450001, 0x1440, 0x4501, { 0xAA, 0xBB, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06 } };
static const GUID T_CLSID_H45_SehDmo       = { 0x45450002, 0x1440, 0x4502, { 0xAA, 0xBB, 0x01, 0x02, 0x03, 0x04, 0x05, 0x07 } };
static const GUID T_CLSID_H45_BogusDmo     = { 0x45450099, 0x1440, 0x4599, { 0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 0x03, 0x04 } };

typedef struct {
    DWORD dwSize, dwFlags, dwBufferBytes, dwReserved;
    WAVEFORMATEX *lpwfxFormat;
    GUID guid3DAlgorithm;
} DSBUFFERDESC_T;

typedef struct {
    DWORD dwSize, dwFlags;
    GUID guidDSFXClass;
    DWORD_PTR dwReserved1, dwReserved2;
} DSEFFECTDESC_T;

typedef struct IDirectSoundBuffer8_T IDirectSoundBuffer8_T;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IDirectSoundBuffer8_T *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IDirectSoundBuffer8_T *);
    ULONG   (WINAPI *Release)(IDirectSoundBuffer8_T *);
    HRESULT (WINAPI *GetCaps)(IDirectSoundBuffer8_T *, void *);
    HRESULT (WINAPI *GetCurrentPosition)(IDirectSoundBuffer8_T *, DWORD *, DWORD *);
    HRESULT (WINAPI *GetFormat)(IDirectSoundBuffer8_T *, WAVEFORMATEX *, DWORD, DWORD *);
    HRESULT (WINAPI *GetVolume)(IDirectSoundBuffer8_T *, LONG *);
    HRESULT (WINAPI *GetPan)(IDirectSoundBuffer8_T *, LONG *);
    HRESULT (WINAPI *GetFrequency)(IDirectSoundBuffer8_T *, DWORD *);
    HRESULT (WINAPI *GetStatus)(IDirectSoundBuffer8_T *, DWORD *);
    HRESULT (WINAPI *Initialize)(IDirectSoundBuffer8_T *, void *, const DSBUFFERDESC_T *);
    HRESULT (WINAPI *Lock)(IDirectSoundBuffer8_T *, DWORD, DWORD, void **, DWORD *, void **, DWORD *, DWORD);
    HRESULT (WINAPI *Play)(IDirectSoundBuffer8_T *, DWORD, DWORD, DWORD);
    HRESULT (WINAPI *SetCurrentPosition)(IDirectSoundBuffer8_T *, DWORD);
    HRESULT (WINAPI *SetFormat)(IDirectSoundBuffer8_T *, const WAVEFORMATEX *);
    HRESULT (WINAPI *SetVolume)(IDirectSoundBuffer8_T *, LONG);
    HRESULT (WINAPI *SetPan)(IDirectSoundBuffer8_T *, LONG);
    HRESULT (WINAPI *SetFrequency)(IDirectSoundBuffer8_T *, DWORD);
    HRESULT (WINAPI *Stop)(IDirectSoundBuffer8_T *);
    HRESULT (WINAPI *Unlock)(IDirectSoundBuffer8_T *, void *, DWORD, void *, DWORD);
    HRESULT (WINAPI *Restore)(IDirectSoundBuffer8_T *);
    HRESULT (WINAPI *SetFX)(IDirectSoundBuffer8_T *, DWORD, DSEFFECTDESC_T *, DWORD *);
    HRESULT (WINAPI *AcquireResources)(IDirectSoundBuffer8_T *, DWORD, DWORD, DWORD *);
    HRESULT (WINAPI *GetObjectInPath)(IDirectSoundBuffer8_T *, REFGUID, DWORD, REFIID, void **);
} IDirectSoundBuffer8_Vtbl;
struct IDirectSoundBuffer8_T { const IDirectSoundBuffer8_Vtbl *lpVtbl; };

typedef struct IDirectSound8_T IDirectSound8_T;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IDirectSound8_T *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IDirectSound8_T *);
    ULONG   (WINAPI *Release)(IDirectSound8_T *);
    HRESULT (WINAPI *CreateSoundBuffer)(IDirectSound8_T *, const DSBUFFERDESC_T *, IDirectSoundBuffer8_T **, IUnknown *);
    HRESULT (WINAPI *GetCaps)(IDirectSound8_T *, void *);
    HRESULT (WINAPI *DuplicateSoundBuffer)(IDirectSound8_T *, IDirectSoundBuffer8_T *, IDirectSoundBuffer8_T **);
    HRESULT (WINAPI *SetCooperativeLevel)(IDirectSound8_T *, HWND, DWORD);
    HRESULT (WINAPI *Compact)(IDirectSound8_T *);
    HRESULT (WINAPI *GetSpeakerConfig)(IDirectSound8_T *, DWORD *);
    HRESULT (WINAPI *SetSpeakerConfig)(IDirectSound8_T *, DWORD);
    HRESULT (WINAPI *Initialize)(IDirectSound8_T *, const GUID *);
    HRESULT (WINAPI *VerifyCertification)(IDirectSound8_T *, DWORD *);
} IDirectSound8_Vtbl;
struct IDirectSound8_T { const IDirectSound8_Vtbl *lpVtbl; };

/* ---- Custom DMO #1: checks <2 GiB fxdata in IMediaObjectInPlace::Process ---- */
static HANDLE g_proc_ev = NULL;
static volatile LONG g_proc_calls = 0;
static volatile LONG g_proc_low_ok = 0;
static volatile uintptr_t g_proc_ptr = 0;

static HRESULT WINAPI pdmo_ok(void) { return S_OK; }
static ULONG WINAPI pdmo_ref(void *p) { (void)p; return 2; }
static HRESULT WINAPI pdmo_process(void *p, ULONG n, BYTE *d, LONGLONG t, DWORD f)
{
    (void)p; (void)t; (void)f;
    g_proc_ptr = (uintptr_t)d;
    int ok = (n > 0 && ptr_low_ok(d, n));
    if (ok) {
        volatile BYTE b0 = d[0];
        volatile BYTE b1 = d[n - 1];
        d[0] = (BYTE)(b0 ^ 0x5Au);
        d[n - 1] = (BYTE)(b1 ^ 0xA5u);
        InterlockedExchange(&g_proc_low_ok, 1);
    }
    InterlockedIncrement(&g_proc_calls);
    if (g_proc_ev) SetEvent(g_proc_ev);
    return S_OK;
}
static HRESULT WINAPI pdmo_qi(void *p, REFIID iid, void **out);
static HRESULT WINAPI pdmo_create(void *p, IUnknown *o, REFIID iid, void **out) { (void)o; return pdmo_qi(p, iid, out); }
static void *const g_pdmo_mo[24] = {
    [0] = (void *)pdmo_qi, (void *)pdmo_ref, (void *)pdmo_ref,
    [8] = (void *)pdmo_ok, (void *)pdmo_ok, [17] = (void *)pdmo_ok
};
static void *const g_pdmo_ip[6] = {
    [0] = (void *)pdmo_qi, (void *)pdmo_ref, (void *)pdmo_ref, (void *)pdmo_process
};
static void *const g_pdmo_cf[5] = {
    [0] = (void *)pdmo_qi, (void *)pdmo_ref, (void *)pdmo_ref, (void *)pdmo_create, (void *)pdmo_ok
};
static struct { void *const *mo; void *const *ip; void *const *cf; } g_pdmo = { g_pdmo_mo, g_pdmo_ip, g_pdmo_cf };
static HRESULT WINAPI pdmo_qi(void *p, REFIID iid, void **out)
{
    (void)p;
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &T_IID_IMediaObjectInPlace)) *out = (void *)&g_pdmo.ip;
    else if (IsEqualGUID(iid, &IID_IClassFactory)) *out = (void *)&g_pdmo.cf;
    else *out = (void *)&g_pdmo.mo;
    return S_OK;
}

/* ---- Custom DMO #2: per-instance refcounting + chained SEH on Release ---- */
typedef struct SehDmo {
    void *const *mo_vtbl;
    void *const *ip_vtbl;
    volatile LONG refs;
    volatile LONG rel_calls;
    volatile LONG raise_on_rel;
} SehDmo;

#define MAX_SEH_DMOS 8
static SehDmo g_sdmos[MAX_SEH_DMOS];
static volatile LONG g_sdmo_next = 0;

static SehDmo *sdmo_from_mo(void *p) { return (SehDmo *)p; }
static SehDmo *sdmo_from_ip(void *p) { return (SehDmo *)((char *)p - offsetof(SehDmo, ip_vtbl)); }

static HRESULT WINAPI sdmo_ok(void) { return S_OK; }
static HRESULT WINAPI sdmo_process(void *p, ULONG n, BYTE *d, LONGLONG t, DWORD f)
{
    (void)p; (void)n; (void)d; (void)t; (void)f;
    return S_OK;
}
static ULONG WINAPI sdmo_mo_addref(void *p) { return (ULONG)InterlockedIncrement(&sdmo_from_mo(p)->refs); }
static ULONG WINAPI sdmo_ip_addref(void *p) { return (ULONG)InterlockedIncrement(&sdmo_from_ip(p)->refs); }
static ULONG sdmo_release_common(SehDmo *m)
{
    InterlockedIncrement(&m->rel_calls);
    LONG r = InterlockedDecrement(&m->refs);
    if (InterlockedExchange(&m->raise_on_rel, 0))
        RaiseException(EXC_H45_DSOUND, 0, 0, NULL);
    return (ULONG)(r > 0 ? r : 0);
}
static ULONG WINAPI sdmo_mo_release(void *p) { return sdmo_release_common(sdmo_from_mo(p)); }
static ULONG WINAPI sdmo_ip_release(void *p) { return sdmo_release_common(sdmo_from_ip(p)); }
static HRESULT WINAPI sdmo_qi_common(SehDmo *m, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &T_IID_IMediaObjectInPlace)) {
        InterlockedIncrement(&m->refs);
        *out = (void *)&m->ip_vtbl;
        return S_OK;
    }
    if (IsEqualGUID(iid, &T_IID_IMediaObject) || IsEqualGUID(iid, &IID_IUnknown)) {
        InterlockedIncrement(&m->refs);
        *out = (void *)&m->mo_vtbl;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static HRESULT WINAPI sdmo_mo_qi(void *p, REFIID iid, void **out) { return sdmo_qi_common(sdmo_from_mo(p), iid, out); }
static HRESULT WINAPI sdmo_ip_qi(void *p, REFIID iid, void **out) { return sdmo_qi_common(sdmo_from_ip(p), iid, out); }

static void *const g_sdmo_mo_vtbl[24] = {
    [0] = (void *)sdmo_mo_qi, (void *)sdmo_mo_addref, (void *)sdmo_mo_release,
    [8] = (void *)sdmo_ok, (void *)sdmo_ok, [17] = (void *)sdmo_ok
};
static void *const g_sdmo_ip_vtbl[6] = {
    [0] = (void *)sdmo_ip_qi, (void *)sdmo_ip_addref, (void *)sdmo_ip_release, (void *)sdmo_process
};
static HRESULT WINAPI sdmo_cf_qi(void *p, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &IID_IClassFactory) || IsEqualGUID(iid, &IID_IUnknown)) { *out = p; return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI sdmo_cf_ref(void *p) { (void)p; return 2; }
static HRESULT WINAPI sdmo_cf_create(void *p, IUnknown *outer, REFIID iid, void **out)
{
    (void)p;
    if (outer) return CLASS_E_NOAGGREGATION;
    LONG idx = InterlockedIncrement(&g_sdmo_next) - 1;
    if (idx < 0 || idx >= MAX_SEH_DMOS) return E_OUTOFMEMORY;
    SehDmo *m = &g_sdmos[idx];
    m->mo_vtbl = g_sdmo_mo_vtbl;
    m->ip_vtbl = g_sdmo_ip_vtbl;
    m->refs = 0;
    m->rel_calls = 0;
    return sdmo_qi_common(m, iid, out);
}
static void *const g_sdmo_cf_vtbl[5] = {
    (void *)sdmo_cf_qi, (void *)sdmo_cf_ref, (void *)sdmo_cf_ref, (void *)sdmo_cf_create, (void *)sdmo_ok
};
static struct { void *const *vtbl; } g_sdmo_cf = { g_sdmo_cf_vtbl };

typedef struct {
    IDirectSoundBuffer8_T *b8;
    DWORD count;
    DSEFFECTDESC_T *descs;
    DWORD *res;
    HRESULT hr;
} SetFxCall;

static void call_setfx_seh(void *arg)
{
    SetFxCall *c = (SetFxCall *)arg;
    c->hr = c->b8->lpVtbl->SetFX(c->b8, c->count, c->descs, c->res);
}

static void test_dsound_setfx(void *noacc, void *ro)
{
    HMODULE hds = LoadLibraryA("dsound.dll");
    CHECK(hds != NULL, "LoadLibrary(dsound.dll)");
    if (!hds) return;
    typedef HRESULT (WINAPI *ds8_create_t)(const GUID *, IDirectSound8_T **, IUnknown *);
    ds8_create_t pCreate8 = (ds8_create_t)GetProcAddress(hds, "DirectSoundCreate8");
    CHECK(pCreate8 != NULL, "GetProcAddress(DirectSoundCreate8)");
    if (!pCreate8) return;

    DWORD c1 = 0, c2 = 0;
    CHECK(CoRegisterClassObject(&T_CLSID_H45_ProcessDmo, (IUnknown *)&g_pdmo.cf,
          CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &c1) == S_OK, "CoRegisterClassObject ProcessDmo");
    CHECK(CoRegisterClassObject(&T_CLSID_H45_SehDmo, (IUnknown *)&g_sdmo_cf,
          CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &c2) == S_OK, "CoRegisterClassObject SehDmo");

    IDirectSound8_T *ds = NULL;
    HRESULT hr = pCreate8(NULL, &ds, NULL);
    CHECK(hr == DS_OK_T && ds != NULL, "DirectSoundCreate8 hr=0x%08lx", (unsigned long)hr);
    if (hr == DS_OK_T && ds) {
        CHECK(ds->lpVtbl->SetCooperativeLevel(ds, GetDesktopWindow(), DSSCL_PRIORITY_T) == DS_OK_T, "SetCooperativeLevel");
        WAVEFORMATEX wfx = { WAVE_FORMAT_PCM, 2, 48000, 192000, 4, 16, 0 };
        DSBUFFERDESC_T bd = { 0 };
        bd.dwSize = sizeof(bd);
        bd.dwFlags = DSBCAPS_CTRLFX_T;
        bd.dwBufferBytes = 48000 * 4;
        bd.lpwfxFormat = &wfx;

        IDirectSoundBuffer8_T *b = NULL, *b8 = NULL;
        hr = ds->lpVtbl->CreateSoundBuffer(ds, &bd, &b, NULL);
        CHECK(hr == DS_OK_T && b != NULL, "CreateSoundBuffer CTRLFX hr=0x%08lx", (unsigned long)hr);
        if (hr == DS_OK_T && b) {
            hr = b->lpVtbl->QueryInterface(b, &T_IID_IDirectSoundBuffer8, (void **)&b8);
            CHECK(hr == DS_OK_T && b8 != NULL, "QI IDirectSoundBuffer8 hr=0x%08lx", (unsigned long)hr);
        }
        if (b8) {
            /* 1) H45-MA-01: fxdata passed to custom DMO IMediaObjectInPlace::Process must be <2 GiB on i386 */
            g_proc_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
            g_proc_calls = 0;
            g_proc_low_ok = 0;
            DSEFFECTDESC_T e = { sizeof(e), 0, T_CLSID_H45_ProcessDmo, 0, 0 };
            DWORD r = 0;
            hr = b8->lpVtbl->SetFX(b8, 1, &e, &r);
            CHECK(hr == DS_OK_T, "SetFX(ProcessDmo) hr=0x%08lx", (unsigned long)hr);
            if (hr == DS_OK_T) {
                CHECK(b8->lpVtbl->Play(b8, 0, 0, DSBPLAY_LOOPING_T) == DS_OK_T, "Play with ProcessDmo");
                CHECK(WaitForSingleObject(g_proc_ev, 3000) == WAIT_OBJECT_0, "ProcessDmo invoked");
                CHECK(g_proc_calls > 0 && g_proc_low_ok == 1,
                      "ProcessDmo fxdata <2GiB check calls=%ld ok=%ld ptr=%p",
                      (long)g_proc_calls, (long)g_proc_low_ok, (void *)g_proc_ptr);
                CHECK(b8->lpVtbl->Stop(b8) == DS_OK_T, "Stop");
                CHECK(b8->lpVtbl->SetFX(b8, 0, NULL, NULL) == DS_OK_T, "SetFX clear");
            }
            CloseHandle(g_proc_ev);
            g_proc_ev = NULL;

            /* 2) RO / NOACCESS results pointer must fail cleanly without crashing */
            CHECK(b8->lpVtbl->SetFX(b8, 1, &e, (DWORD *)ro) == DSERR_INVALIDPARAM_T, "SetFX RO results");
            CHECK(b8->lpVtbl->SetFX(b8, 1, &e, (DWORD *)noacc) == DSERR_INVALIDPARAM_T, "SetFX NOACCESS results");

            /* 3) H45-MA-06 Case A: hr != DS_OK_ drain with chained SEH in DMO Release -> 0 leaked refs */
            memset(g_sdmos, 0, sizeof(g_sdmos));
            g_sdmo_next = 0;
            g_sdmos[2].raise_on_rel = 1;
            g_sdmos[1].raise_on_rel = 1;
            DSEFFECTDESC_T d4[4] = {
                { sizeof(DSEFFECTDESC_T), 0, T_CLSID_H45_SehDmo, 0, 0 },
                { sizeof(DSEFFECTDESC_T), 0, T_CLSID_H45_SehDmo, 0, 0 },
                { sizeof(DSEFFECTDESC_T), 0, T_CLSID_H45_SehDmo, 0, 0 },
                { sizeof(DSEFFECTDESC_T), 0, T_CLSID_H45_BogusDmo, 0, 0 },
            };
            DWORD res4[4] = { 0 };
            SetFxCall sc = { b8, 4, d4, res4, S_OK };
            struct seh_node sn = { 0, 0 };
            int caught = seh_call(call_setfx_seh, &sc, &sn);
            CHECK(caught == 1 && sn.code == EXC_H45_DSOUND,
                  "SetFX failed-build chained SEH caught=%d code=0x%08lx", caught, (unsigned long)sn.code);
            CHECK(g_sdmo_next == 3, "SetFX created 3 SehDMOs got=%ld", (long)g_sdmo_next);
            for (int i = 0; i < 3; i++) {
                CHECK(g_sdmos[i].refs == 0 && g_sdmos[i].rel_calls >= 2,
                      "SetFX failed-build SehDmo[%d] leaked refs=%ld rels=%ld",
                      i, (long)g_sdmos[i].refs, (long)g_sdmos[i].rel_calls);
            }

            /* 4) H45-MA-06 Case B: replacing existing DMOs with chained SEH in old DMO Release -> 0 leaks */
            memset(g_sdmos, 0, sizeof(g_sdmos));
            g_sdmo_next = 0;
            DSEFFECTDESC_T d3[3] = {
                { sizeof(DSEFFECTDESC_T), 0, T_CLSID_H45_SehDmo, 0, 0 },
                { sizeof(DSEFFECTDESC_T), 0, T_CLSID_H45_SehDmo, 0, 0 },
                { sizeof(DSEFFECTDESC_T), 0, T_CLSID_H45_SehDmo, 0, 0 },
            };
            DWORD res3[3] = { 0 };
            hr = b8->lpVtbl->SetFX(b8, 3, d3, res3);
            CHECK(hr == DS_OK_T && g_sdmo_next == 3, "SetFX(3 SehDmo) hr=0x%08lx next=%ld",
                  (unsigned long)hr, (long)g_sdmo_next);
            if (hr == DS_OK_T) {
                g_sdmos[2].raise_on_rel = 1;
                g_sdmos[1].raise_on_rel = 1;
                SetFxCall clr = { b8, 0, NULL, NULL, S_OK };
                struct seh_node sn2 = { 0, 0 };
                int caught2 = seh_call(call_setfx_seh, &clr, &sn2);
                CHECK(caught2 == 1 && sn2.code == EXC_H45_DSOUND,
                      "SetFX replace chained SEH caught=%d code=0x%08lx", caught2, (unsigned long)sn2.code);
                for (int i = 0; i < 3; i++) {
                    CHECK(g_sdmos[i].refs == 0 && g_sdmos[i].rel_calls >= 2,
                          "SetFX replace SehDmo[%d] leaked refs=%ld rels=%ld",
                          i, (long)g_sdmos[i].refs, (long)g_sdmos[i].rel_calls);
                }
                /* Buffer locks must remain unwedged after SEH unwind */
                CHECK(b8->lpVtbl->SetFX(b8, 0, NULL, NULL) == DS_OK_T, "SetFX post-SEH clear");
            }
            b8->lpVtbl->Release(b8);
        }
        if (b) b->lpVtbl->Release(b);
        ds->lpVtbl->Release(ds);
    }
    CoRevokeClassObject(c2);
    CoRevokeClassObject(c1);
}

/* ---- DirectSoundPrivate & CaptureBuffer <2 GiB tests (H45-MA-01) ---- */
typedef struct IKsPropertySet_T IKsPropertySet_T;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IKsPropertySet_T *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IKsPropertySet_T *);
    ULONG   (WINAPI *Release)(IKsPropertySet_T *);
    HRESULT (WINAPI *Get)(IKsPropertySet_T *, REFGUID, ULONG, void *, ULONG, void *, ULONG, ULONG *);
    HRESULT (WINAPI *Set)(IKsPropertySet_T *, REFGUID, ULONG, void *, ULONG, void *, ULONG);
    HRESULT (WINAPI *QuerySupport)(IKsPropertySet_T *, REFGUID, ULONG, ULONG *);
} IKsPropertySet_Vtbl;
struct IKsPropertySet_T { const IKsPropertySet_Vtbl *lpVtbl; };

typedef struct {
    GUID DeviceId;
    char DescriptionA[0x100];
    WCHAR DescriptionW[0x100];
    char ModuleA[260];
    WCHAR ModuleW[260];
    int Type, DataFlow;
    ULONG WaveDeviceId, Devnode;
} DS_DESC1;

typedef struct {
    int Type, DataFlow;
    GUID DeviceId;
    char *Description, *Module, *Interface;
    ULONG WaveDeviceId;
} DS_DESCA;

typedef struct {
    int Type, DataFlow;
    GUID DeviceId;
    WCHAR *Description, *Module, *Interface;
    ULONG WaveDeviceId;
} DS_DESCW;

typedef struct { void *Callback; void *Context; } DS_ENUMDATA;

typedef struct {
    int count;
    int all_low;
    int have_guid;
    GUID first_guid;
} EnumCheck;

static BOOL WINAPI enum1_cb(DS_DESC1 *d, void *ctx)
{
    EnumCheck *ec = (EnumCheck *)ctx;
    ec->count++;
    if (!ptr_low_ok(d, sizeof(*d))) ec->all_low = 0;
    else if (!ec->have_guid) { ec->first_guid = d->DeviceId; ec->have_guid = 1; }
    return TRUE;
}
static BOOL WINAPI enuma_cb(DS_DESCA *d, void *ctx)
{
    EnumCheck *ec = (EnumCheck *)ctx;
    ec->count++;
    if (!ptr_low_ok(d, sizeof(*d)) ||
        !ptr_low_ok(d->Description, 1) ||
        !ptr_low_ok(d->Module, 1) ||
        !ptr_low_ok(d->Interface, 1)) {
        ec->all_low = 0;
    } else {
        (void)strlen(d->Description);
        (void)strlen(d->Module);
        (void)strlen(d->Interface);
        if (!ec->have_guid) { ec->first_guid = d->DeviceId; ec->have_guid = 1; }
    }
    return TRUE;
}
static BOOL WINAPI enumw_cb(DS_DESCW *d, void *ctx)
{
    EnumCheck *ec = (EnumCheck *)ctx;
    ec->count++;
    if (!ptr_low_ok(d, sizeof(*d)) ||
        !ptr_low_ok(d->Description, sizeof(WCHAR)) ||
        !ptr_low_ok(d->Module, sizeof(WCHAR)) ||
        !ptr_low_ok(d->Interface, sizeof(WCHAR))) {
        ec->all_low = 0;
    } else {
        (void)wcslen(d->Description);
        (void)wcslen(d->Module);
        (void)wcslen(d->Interface);
        if (!ec->have_guid) { ec->first_guid = d->DeviceId; ec->have_guid = 1; }
    }
    return TRUE;
}

typedef struct {
    DWORD dwSize, dwFlags, dwBufferBytes, dwReserved;
    WAVEFORMATEX *lpwfxFormat;
    DWORD dwFXCount;
    void *lpDSCFXDesc;
} DSCBUFFERDESC_T;

typedef struct IDirectSoundCaptureBuffer_T IDirectSoundCaptureBuffer_T;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IDirectSoundCaptureBuffer_T *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IDirectSoundCaptureBuffer_T *);
    ULONG   (WINAPI *Release)(IDirectSoundCaptureBuffer_T *);
    HRESULT (WINAPI *GetCaps)(IDirectSoundCaptureBuffer_T *, void *);
    HRESULT (WINAPI *GetCurrentPosition)(IDirectSoundCaptureBuffer_T *, DWORD *, DWORD *);
    HRESULT (WINAPI *GetFormat)(IDirectSoundCaptureBuffer_T *, WAVEFORMATEX *, DWORD, DWORD *);
    HRESULT (WINAPI *GetStatus)(IDirectSoundCaptureBuffer_T *, DWORD *);
    HRESULT (WINAPI *Initialize)(IDirectSoundCaptureBuffer_T *, void *, const DSCBUFFERDESC_T *);
    HRESULT (WINAPI *Lock)(IDirectSoundCaptureBuffer_T *, DWORD, DWORD, void **, DWORD *, void **, DWORD *, DWORD);
    HRESULT (WINAPI *Start)(IDirectSoundCaptureBuffer_T *, DWORD);
    HRESULT (WINAPI *Stop)(IDirectSoundCaptureBuffer_T *);
    HRESULT (WINAPI *Unlock)(IDirectSoundCaptureBuffer_T *, void *, DWORD, void *, DWORD);
} IDirectSoundCaptureBuffer_Vtbl;
struct IDirectSoundCaptureBuffer_T { const IDirectSoundCaptureBuffer_Vtbl *lpVtbl; };

typedef struct IDirectSoundCapture_T IDirectSoundCapture_T;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IDirectSoundCapture_T *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IDirectSoundCapture_T *);
    ULONG   (WINAPI *Release)(IDirectSoundCapture_T *);
    HRESULT (WINAPI *CreateCaptureBuffer)(IDirectSoundCapture_T *, const DSCBUFFERDESC_T *, IDirectSoundCaptureBuffer_T **, IUnknown *);
    HRESULT (WINAPI *GetCaps)(IDirectSoundCapture_T *, void *);
    HRESULT (WINAPI *Initialize)(IDirectSoundCapture_T *, const GUID *);
} IDirectSoundCapture_Vtbl;
struct IDirectSoundCapture_T { const IDirectSoundCapture_Vtbl *lpVtbl; };

static void test_dsound_private_props(void *noacc, void *ro)
{
    HMODULE hds = LoadLibraryA("dsound.dll");
    CHECK(hds != NULL, "LoadLibrary(dsound.dll)");
    if (!hds) return;
    typedef HRESULT (WINAPI *dgco_t)(REFCLSID, REFIID, void **);
    dgco_t pDgco = (dgco_t)GetProcAddress(hds, "DllGetClassObject");
    CHECK(pDgco != NULL, "dsound!DllGetClassObject");
    if (!pDgco) return;

    IClassFactory *cf = NULL;
    HRESULT hr = pDgco(&T_CLSID_DirectSoundPrivate, &IID_IClassFactory, (void **)&cf);
    CHECK(hr == S_OK && cf != NULL, "DllGetClassObject(DirectSoundPrivate) hr=0x%08lx", (unsigned long)hr);
    if (hr == S_OK && cf) {
        IKsPropertySet_T *ps = NULL;
        hr = IClassFactory_CreateInstance(cf, NULL, &T_IID_IKsPropertySet, (void **)&ps);
        CHECK(hr == S_OK && ps != NULL, "CreateInstance(IKsPropertySet) hr=0x%08lx", (unsigned long)hr);
        if (hr == S_OK && ps) {
            EnumCheck ec1 = { 0, 1, 0, { 0 } };
            DS_ENUMDATA ed1 = { (void *)enum1_cb, &ec1 };
            ULONG ret = 0;
            hr = ps->lpVtbl->Get(ps, &T_DSPROPSETID_DSDevice, 3 /* ENUMERATE_1 */, NULL, 0, &ed1, sizeof(ed1), &ret);
            CHECK(hr == S_OK && ec1.all_low, "ENUMERATE_1 hr=0x%08lx count=%d low=%d", (unsigned long)hr, ec1.count, ec1.all_low);

            EnumCheck eca = { 0, 1, 0, { 0 } };
            DS_ENUMDATA eda = { (void *)enuma_cb, &eca };
            hr = ps->lpVtbl->Get(ps, &T_DSPROPSETID_DSDevice, 7 /* ENUMERATE_A */, NULL, 0, &eda, sizeof(eda), &ret);
            CHECK(hr == S_OK && eca.all_low, "ENUMERATE_A hr=0x%08lx count=%d low=%d", (unsigned long)hr, eca.count, eca.all_low);

            EnumCheck ecw = { 0, 1, 0, { 0 } };
            DS_ENUMDATA edw = { (void *)enumw_cb, &ecw };
            hr = ps->lpVtbl->Get(ps, &T_DSPROPSETID_DSDevice, 8 /* ENUMERATE_W */, NULL, 0, &edw, sizeof(edw), &ret);
            CHECK(hr == S_OK && ecw.all_low, "ENUMERATE_W hr=0x%08lx count=%d low=%d", (unsigned long)hr, ecw.count, ecw.all_low);

            if (eca.have_guid) {
                DS_DESCA da = { 0 };
                da.DeviceId = eca.first_guid;
                hr = ps->lpVtbl->Get(ps, &T_DSPROPSETID_DSDevice, 5 /* DESCRIPTION_A */, NULL, 0, &da, sizeof(da), &ret);
                CHECK(hr == S_OK, "DESCRIPTION_A hr=0x%08lx", (unsigned long)hr);
                if (hr == S_OK) {
                    CHECK(ptr_low_ok(da.Description, 1) && ptr_low_ok(da.Module, 1) && ptr_low_ok(da.Interface, 1),
                          "DESCRIPTION_A ptrs <2GiB desc=%p mod=%p ifc=%p",
                          (void *)da.Description, (void *)da.Module, (void *)da.Interface);
                    (void)strlen(da.Description);
                    (void)strlen(da.Module);
                    (void)strlen(da.Interface);
                }
                DS_DESCW dw = { 0 };
                dw.DeviceId = eca.first_guid;
                hr = ps->lpVtbl->Get(ps, &T_DSPROPSETID_DSDevice, 6 /* DESCRIPTION_W */, NULL, 0, &dw, sizeof(dw), &ret);
                CHECK(hr == S_OK, "DESCRIPTION_W hr=0x%08lx", (unsigned long)hr);
                if (hr == S_OK) {
                    CHECK(ptr_low_ok(dw.Description, sizeof(WCHAR)) && ptr_low_ok(dw.Module, sizeof(WCHAR)) && ptr_low_ok(dw.Interface, sizeof(WCHAR)),
                          "DESCRIPTION_W ptrs <2GiB desc=%p mod=%p ifc=%p",
                          (void *)dw.Description, (void *)dw.Module, (void *)dw.Interface);
                    (void)wcslen(dw.Description);
                    (void)wcslen(dw.Module);
                    (void)wcslen(dw.Interface);
                }
            }
            /* RO / NOACCESS probe safety */
            DS_DESCA da_dummy = { 0 };
            CHECK(ps->lpVtbl->Get(ps, &T_DSPROPSETID_DSDevice, 5, NULL, 0, &da_dummy, sizeof(da_dummy), (ULONG *)ro) == E_POINTER,
                  "PrivateProps Get RO ret");
            CHECK(ps->lpVtbl->Get(ps, &T_DSPROPSETID_DSDevice, 5, NULL, 0, ro, sizeof(DS_DESCA), &ret) == E_INVALIDARG,
                  "PrivateProps Get RO data");
            CHECK(ps->lpVtbl->Get(ps, &T_DSPROPSETID_DSDevice, 5, NULL, 0, noacc, sizeof(DS_DESCA), &ret) == E_INVALIDARG,
                  "PrivateProps Get NOACCESS data");
            ps->lpVtbl->Release(ps);
        }
        IClassFactory_Release(cf);
    }

    /* CaptureBuffer::Lock pointer <2 GiB */
    IDirectSoundCapture_T *dsc = NULL;
    hr = CoCreateInstance(&T_CLSID_DirectSoundCapture8, NULL, CLSCTX_INPROC_SERVER, &T_IID_IDirectSoundCapture, (void **)&dsc);
    if (hr == S_OK && dsc) {
        if (SUCCEEDED(dsc->lpVtbl->Initialize(dsc, NULL))) {
            WAVEFORMATEX wfx = { WAVE_FORMAT_PCM, 1, 44100, 88200, 2, 16, 0 };
            DSCBUFFERDESC_T desc = { 0 };
            desc.dwSize = sizeof(desc);
            desc.dwBufferBytes = 8820;
            desc.lpwfxFormat = &wfx;
            IDirectSoundCaptureBuffer_T *cb = NULL;
            hr = dsc->lpVtbl->CreateCaptureBuffer(dsc, &desc, &cb, NULL);
            if (hr == S_OK && cb) {
                void *p1 = NULL, *p2 = NULL;
                DWORD n1 = 0, n2 = 0;
                hr = cb->lpVtbl->Lock(cb, 0, 0, &p1, &n1, &p2, &n2, DSCBLOCK_ENTIREBUFFER_T);
                CHECK(hr == S_OK && ptr_low_ok(p1, n1), "CaptureBuffer::Lock <2GiB hr=0x%08lx p1=%p n1=%lu",
                      (unsigned long)hr, p1, (unsigned long)n1);
                if (hr == S_OK) cb->lpVtbl->Unlock(cb, p1, n1, p2, n2);
                cb->lpVtbl->Release(cb);
            }
        }
        dsc->lpVtbl->Release(dsc);
    }
}

/* ---- MSACM H45-MA-10 tests ---- */
typedef HANDLE HACMSTREAM_T;
typedef HANDLE HACMDRIVERID_T;
typedef DWORD  MMRESULT_T;
#define MMSYSERR_NOERROR_T    0u
#define MMSYSERR_INVALHANDLE_T 5u
#define MMSYSERR_INVALPARAM_T 11u
#define ACMERR_NOTPOSSIBLE_T  512u
#define ACMSTREAMHEADER_STATUSF_DONE_T 0x00010000u
#define ACM_DRIVERADDF_FUNCTION_T   3u
#define ACM_DRIVERADDF_NOTIFYHWND_T 4u

#pragma pack(push, 1)
typedef struct {
    DWORD cbStruct;
    DWORD fdwStatus;
    DWORD_PTR dwUser;
    BYTE *pbSrc;
    DWORD cbSrcLength;
    DWORD cbSrcLengthUsed;
    DWORD_PTR dwSrcUser;
    BYTE *pbDst;
    DWORD cbDstLength;
    DWORD cbDstLengthUsed;
    DWORD_PTR dwDstUser;
    DWORD dwReservedDriver[sizeof(void *) == 8 ? 15 : 10];
} ACMSTREAMHEADER_T;
#pragma pack(pop)

typedef struct {
    void *page;
    volatile LONG stop;
} ProtFlipCtx;

static DWORD WINAPI prot_flip_thread(void *arg)
{
    ProtFlipCtx *c = (ProtFlipCtx *)arg;
    DWORD old = 0;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        VirtualProtect(c->page, 4096, PAGE_READONLY, &old);
        SwitchToThread();
        VirtualProtect(c->page, 4096, PAGE_READWRITE, &old);
        SwitchToThread();
    }
    VirtualProtect(c->page, 4096, PAGE_READWRITE, &old);
    return 0;
}

/* Custom ACM function driver for deterministic RO-flip rollback + publication race */
static void *g_acm_ro_page = NULL;
static volatile LONG g_acm_close_cnt = 0;
static volatile LONG g_acm_disable_cnt = 0;
static volatile LONG g_acm_free_cnt = 0;

static LRESULT WINAPI test_acm_drv_proc(DWORD_PTR id, HANDLE hadid, UINT msg, LPARAM l1, LPARAM l2)
{
    (void)id; (void)hadid; (void)l2;
    switch (msg) {
    case 0x0001: /* DRV_LOAD */ return 1;
    case 0x0002: /* DRV_ENABLE */ return 1;
    case 0x0003: /* DRV_OPEN */ return 0x1234;
    case 0x0004: /* DRV_CLOSE */ InterlockedIncrement(&g_acm_close_cnt); return 1;
    case 0x0005: /* DRV_DISABLE */ InterlockedIncrement(&g_acm_disable_cnt); return 1;
    case 0x0006: /* DRV_FREE */ InterlockedIncrement(&g_acm_free_cnt); return 1;
    case 0x0008: /* DRV_QUERYCONFIGURE */ return 0;
    case 0x600A: /* ACMDM_DRIVER_DETAILS */
        return 0;
    case 0x600B: /* ACMDM_DRIVER_ABOUT */
        if (g_acm_ro_page) {
            DWORD old = 0;
            VirtualProtect(g_acm_ro_page, 4096, PAGE_READONLY, &old);
        }
        return 0;
    default:
        return 0;
    }
}

#pragma pack(push, 1)
typedef struct {
    DWORD cbStruct, fccType, fccComp;
    WORD wMid, wPid;
    DWORD vdwACM, vdwDriver, fdwSupport, cFormatTags, cFilterTags;
    HANDLE hicon;
    WCHAR szShortName[32], szLongName[128], szCopyright[80], szLicensing[128], szFeatures[512];
} ACMDRIVERDETAILSW_T;
#pragma pack(pop)

typedef MMRESULT_T (WINAPI *acmDriverDetailsW_t)(HACMDRIVERID_T, ACMDRIVERDETAILSW_T *, DWORD);
typedef struct {
    acmDriverDetailsW_t pDetailsW;
    HANDLE *volatile phadid_slot;
    volatile LONG stop;
    volatile LONG removing;
    volatile LONG busy;
    volatile LONG checked;
    volatile LONG bad_invalhandle;
} PubRaceCtx;

static DWORD WINAPI acm_pub_race_reader(void *arg)
{
    PubRaceCtx *c = (PubRaceCtx *)arg;
    ACMDRIVERDETAILSW_T dd;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        if (InterlockedCompareExchange(&c->removing, 0, 0)) {
            SwitchToThread();
            continue;
        }
        InterlockedExchange(&c->busy, 1);
        if (!InterlockedCompareExchange(&c->removing, 0, 0)) {
            HANDLE h = InterlockedCompareExchangePointer(c->phadid_slot, NULL, NULL);
            if (h) {
                memset(&dd, 0, sizeof(dd));
                dd.cbStruct = sizeof(dd);
                MMRESULT_T r = c->pDetailsW(h, &dd, 0);
                InterlockedIncrement(&c->checked);
                if (r == MMSYSERR_INVALHANDLE_T) InterlockedIncrement(&c->bad_invalhandle);
            }
        }
        InterlockedExchange(&c->busy, 0);
    }
    return 0;
}

static BOOL WINAPI enum_count_cb(HACMDRIVERID_T hadid, DWORD_PTR inst, DWORD sup)
{
    (void)hadid; (void)sup;
    LONG *cnt = (LONG *)(uintptr_t)inst;
    (*cnt)++;
    return TRUE;
}

static void test_msacm(void *noacc, void *ro)
{
    HMODULE hacm = LoadLibraryA("msacm32.dll");
    CHECK(hacm != NULL, "LoadLibrary(msacm32.dll)");
    if (!hacm) return;

    typedef MMRESULT_T (WINAPI *acmStreamOpen_t)(HACMSTREAM_T *, HANDLE, const WAVEFORMATEX *, const WAVEFORMATEX *, void *, DWORD_PTR, DWORD_PTR, DWORD);
    typedef MMRESULT_T (WINAPI *acmStreamClose_t)(HACMSTREAM_T, DWORD);
    typedef MMRESULT_T (WINAPI *acmStreamPrepareHeader_t)(HACMSTREAM_T, ACMSTREAMHEADER_T *, DWORD);
    typedef MMRESULT_T (WINAPI *acmStreamUnprepareHeader_t)(HACMSTREAM_T, ACMSTREAMHEADER_T *, DWORD);
    typedef MMRESULT_T (WINAPI *acmStreamConvert_t)(HACMSTREAM_T, ACMSTREAMHEADER_T *, DWORD);
    typedef MMRESULT_T (WINAPI *acmFormatSuggest_t)(HANDLE, const WAVEFORMATEX *, WAVEFORMATEX *, DWORD, DWORD);
    typedef MMRESULT_T (WINAPI *acmMetrics_t)(HANDLE, UINT, void *);
    typedef MMRESULT_T (WINAPI *acmDriverAddW_t)(HACMDRIVERID_T *, HINSTANCE, LPARAM, DWORD, DWORD);
    typedef MMRESULT_T (WINAPI *acmDriverRemove_t)(HACMDRIVERID_T, DWORD);
    typedef MMRESULT_T (WINAPI *acmDriverEnum_t)(BOOL (WINAPI *)(HACMDRIVERID_T, DWORD_PTR, DWORD), DWORD_PTR, DWORD);

    acmStreamOpen_t pOpen = (acmStreamOpen_t)GetProcAddress(hacm, "acmStreamOpen");
    acmStreamClose_t pClose = (acmStreamClose_t)GetProcAddress(hacm, "acmStreamClose");
    acmStreamPrepareHeader_t pPrep = (acmStreamPrepareHeader_t)GetProcAddress(hacm, "acmStreamPrepareHeader");
    acmStreamUnprepareHeader_t pUnprep = (acmStreamUnprepareHeader_t)GetProcAddress(hacm, "acmStreamUnprepareHeader");
    acmStreamConvert_t pConvert = (acmStreamConvert_t)GetProcAddress(hacm, "acmStreamConvert");
    acmFormatSuggest_t pSuggest = (acmFormatSuggest_t)GetProcAddress(hacm, "acmFormatSuggest");
    acmMetrics_t pMetrics = (acmMetrics_t)GetProcAddress(hacm, "acmMetrics");
    acmDriverAddW_t pAddW = (acmDriverAddW_t)GetProcAddress(hacm, "acmDriverAddW");
    acmDriverRemove_t pRemove = (acmDriverRemove_t)GetProcAddress(hacm, "acmDriverRemove");
    acmDriverEnum_t pEnum = (acmDriverEnum_t)GetProcAddress(hacm, "acmDriverEnum");
    acmDriverDetailsW_t pDetailsW = (acmDriverDetailsW_t)GetProcAddress(hacm, "acmDriverDetailsW");
    CHECK(pOpen && pClose && pPrep && pUnprep && pConvert && pSuggest && pMetrics && pAddW && pRemove && pEnum && pDetailsW,
          "msacm32 exports");
    if (!pOpen || !pClose || !pPrep || !pUnprep || !pConvert || !pSuggest || !pMetrics || !pAddW || !pRemove || !pEnum || !pDetailsW)
        return;

    /* 1) acmMetrics valid + RO/NOACCESS + concurrent RO flip */
    DWORD mv = 0;
    CHECK(pMetrics(NULL, 1 /* COUNT_DRIVERS */, &mv) == MMSYSERR_NOERROR_T && mv >= 4, "acmMetrics valid mv=%lu", (unsigned long)mv);
    mv = 99;
    CHECK(pMetrics(NULL, 51 /* MAX_SIZE_FILTER */, &mv) == ACMERR_NOTPOSSIBLE_T && mv == 0, "acmMetrics filter mv=%lu", (unsigned long)mv);
    CHECK(pMetrics(NULL, 1, ro) == MMSYSERR_INVALPARAM_T, "acmMetrics RO");
    CHECK(pMetrics(NULL, 1, noacc) == MMSYSERR_INVALPARAM_T, "acmMetrics NOACCESS");

    /* 2) acmFormatSuggest valid + RO/NOACCESS */
    WAVEFORMATEX src = { WAVE_FORMAT_PCM, 2, 44100, 176400, 4, 16, 0 };
    WAVEFORMATEX dst = { 0 };
    CHECK(pSuggest(NULL, &src, &dst, sizeof(dst), 0) == MMSYSERR_NOERROR_T && dst.wFormatTag == WAVE_FORMAT_PCM,
          "acmFormatSuggest valid");
    CHECK(pSuggest(NULL, &src, (WAVEFORMATEX *)ro, sizeof(dst), 0) == MMSYSERR_INVALPARAM_T, "acmFormatSuggest RO dst");
    CHECK(pSuggest(NULL, (const WAVEFORMATEX *)noacc, &dst, sizeof(dst), 0) == MMSYSERR_INVALPARAM_T, "acmFormatSuggest NOACCESS src");
    CHECK(pSuggest(NULL, &src, (WAVEFORMATEX *)noacc, sizeof(dst), 0) == MMSYSERR_INVALPARAM_T, "acmFormatSuggest NOACCESS dst");

    /* 3) acmStreamConvert valid + RO/NOACCESS + concurrent RW<->RO page-flip stress */
    WAVEFORMATEX d2 = { WAVE_FORMAT_PCM, 1, 22050, 44100, 2, 16, 0 };
    HACMSTREAM_T has = NULL;
    CHECK(pOpen(&has, NULL, &src, &d2, NULL, 0, 0, 0) == MMSYSERR_NOERROR_T && has != NULL, "acmStreamOpen");
    if (has) {
        BYTE src_buf[1024], dst_buf[1024];
        memset(src_buf, 0x11, sizeof(src_buf));
        memset(dst_buf, 0, sizeof(dst_buf));

        void *flip_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(flip_page != NULL, "VirtualAlloc flip_page");
        if (flip_page) {
            ACMSTREAMHEADER_T *hdr = (ACMSTREAMHEADER_T *)flip_page;
            memset(hdr, 0, sizeof(*hdr));
            hdr->cbStruct = sizeof(*hdr);
            hdr->pbSrc = src_buf;
            hdr->cbSrcLength = sizeof(src_buf);
            hdr->pbDst = dst_buf;
            hdr->cbDstLength = sizeof(dst_buf);
            CHECK(pPrep(has, hdr, 0) == MMSYSERR_NOERROR_T, "acmStreamPrepareHeader");
            CHECK(pConvert(has, hdr, 0) == MMSYSERR_NOERROR_T &&
                  hdr->cbSrcLengthUsed > 0 && hdr->cbDstLengthUsed > 0 &&
                  (hdr->fdwStatus & ACMSTREAMHEADER_STATUSF_DONE_T),
                  "acmStreamConvert valid src=%lu dst=%lu st=0x%lx",
                  (unsigned long)hdr->cbSrcLengthUsed, (unsigned long)hdr->cbDstLengthUsed, (unsigned long)hdr->fdwStatus);
            CHECK(pConvert(has, (ACMSTREAMHEADER_T *)ro, 0) == MMSYSERR_INVALPARAM_T, "acmStreamConvert RO");
            CHECK(pConvert(has, (ACMSTREAMHEADER_T *)noacc, 0) == MMSYSERR_INVALPARAM_T, "acmStreamConvert NOACCESS");

            /* Concurrent RW<->RO flip during acmStreamConvert, acmFormatSuggest, acmMetrics */
            ProtFlipCtx fc = { flip_page, 0 };
            HANDLE ft = CreateThread(NULL, 0, prot_flip_thread, &fc, 0, NULL);
            CHECK(ft != NULL, "CreateThread prot_flip");
            if (ft) {
                for (int i = 0; i < 300; i++) {
                    MMRESULT_T r1 = pConvert(has, hdr, 0);
                    CHECK(r1 == MMSYSERR_NOERROR_T || r1 == MMSYSERR_INVALPARAM_T, "convert flip r=%lu", (unsigned long)r1);
                    MMRESULT_T r2 = pSuggest(NULL, &src, (WAVEFORMATEX *)((BYTE *)flip_page + 512), sizeof(WAVEFORMATEX), 0);
                    CHECK(r2 == MMSYSERR_NOERROR_T || r2 == MMSYSERR_INVALPARAM_T, "suggest flip r=%lu", (unsigned long)r2);
                    MMRESULT_T r3 = pMetrics(NULL, 1, (BYTE *)flip_page + 1024);
                    CHECK(r3 == MMSYSERR_NOERROR_T || r3 == MMSYSERR_INVALPARAM_T, "metrics flip r=%lu", (unsigned long)r3);
                }
                InterlockedExchange(&fc.stop, 1);
                WaitForSingleObject(ft, 5000);
                CloseHandle(ft);
            }
            CHECK(pUnprep(has, hdr, 0) == MMSYSERR_NOERROR_T, "acmStreamUnprepareHeader");
            VirtualFree(flip_page, 0, MEM_RELEASE);
        }
        CHECK(pClose(has, 0) == MMSYSERR_NOERROR_T, "acmStreamClose");
    }

    /* 4) acmDriverAddW NOTIFYHWND RO/NOACCESS & valid */
    WNDCLASSA wc = { 0 };
    wc.lpfnWndProc = DefWindowProcA;
    wc.hInstance = GetModuleHandleA(NULL);
    wc.lpszClassName = "H45AcmNotifyCls";
    RegisterClassA(&wc);
    HWND hw = CreateWindowExA(0, "H45AcmNotifyCls", "n", WS_OVERLAPPEDWINDOW, 0, 0, 50, 50, NULL, NULL, wc.hInstance, NULL);
    CHECK(hw != NULL, "CreateWindowExA for NOTIFYHWND");
    if (hw) {
        CHECK(pAddW((HACMDRIVERID_T *)ro, NULL, (LPARAM)hw, WM_USER + 1, ACM_DRIVERADDF_NOTIFYHWND_T) == MMSYSERR_INVALPARAM_T,
              "acmDriverAddW NOTIFYHWND RO");
        CHECK(pAddW((HACMDRIVERID_T *)noacc, NULL, (LPARAM)hw, WM_USER + 1, ACM_DRIVERADDF_NOTIFYHWND_T) == MMSYSERR_INVALPARAM_T,
              "acmDriverAddW NOTIFYHWND NOACCESS");
        HACMDRIVERID_T nid = NULL;
        CHECK(pAddW(&nid, NULL, (LPARAM)hw, WM_USER + 1, ACM_DRIVERADDF_NOTIFYHWND_T) == MMSYSERR_NOERROR_T && nid != NULL,
              "acmDriverAddW NOTIFYHWND valid");
        if (nid) CHECK(pRemove(nid, 0) == MMSYSERR_NOERROR_T, "acmDriverRemove NOTIFYHWND");
        DestroyWindow(hw);
    }

    /* 5) acmDriverAddW FUNCTION deterministic RO-flip rollback */
    LONG before_cnt = 0, after_cnt = 0;
    pEnum(enum_count_cb, (DWORD_PTR)&before_cnt, 0);
    void *drv_out_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(drv_out_page != NULL, "VirtualAlloc drv_out_page");
    if (drv_out_page) {
        g_acm_close_cnt = 0;
        g_acm_disable_cnt = 0;
        g_acm_free_cnt = 0;
        g_acm_ro_page = drv_out_page;
        MMRESULT_T r = pAddW((HACMDRIVERID_T *)drv_out_page, GetModuleHandleA(NULL),
                             (LPARAM)(uintptr_t)test_acm_drv_proc, 0, ACM_DRIVERADDF_FUNCTION_T);
        g_acm_ro_page = NULL;
        DWORD old = 0;
        VirtualProtect(drv_out_page, 4096, PAGE_READWRITE, &old);
        pEnum(enum_count_cb, (DWORD_PTR)&after_cnt, 0);
        CHECK(r == MMSYSERR_INVALPARAM_T, "acmDriverAddW FUNCTION RO-flip r=%lu", (unsigned long)r);
        CHECK(g_acm_close_cnt == 1 && g_acm_disable_cnt == 1 && g_acm_free_cnt == 1,
              "acmDriverAddW RO-flip rollback close=%ld disable=%ld free=%ld",
              (long)g_acm_close_cnt, (long)g_acm_disable_cnt, (long)g_acm_free_cnt);
        CHECK(after_cnt == before_cnt, "acmDriverAddW RO-flip driver count before=%ld after=%ld",
              (long)before_cnt, (long)after_cnt);
        VirtualFree(drv_out_page, 0, MEM_RELEASE);
    }

    /* 6) acmDriverAddW FUNCTION insert-before-publish race test (never MMSYSERR_INVALHANDLE) */
    HANDLE slot = NULL;
    PubRaceCtx rc = { pDetailsW, &slot, 0, 0, 0, 0, 0 };
    HANDLE rt = CreateThread(NULL, 0, acm_pub_race_reader, &rc, 0, NULL);
    CHECK(rt != NULL, "CreateThread acm_pub_race_reader");
    if (rt) {
        for (int i = 0; i < 40; i++) {
            InterlockedExchangePointer(&slot, NULL);
            InterlockedExchange(&rc.removing, 0);
            MMRESULT_T r = pAddW((HACMDRIVERID_T *)&slot, GetModuleHandleA(NULL),
                                 (LPARAM)(uintptr_t)test_acm_drv_proc, 0, ACM_DRIVERADDF_FUNCTION_T);
            CHECK(r == MMSYSERR_NOERROR_T && slot != NULL, "acmDriverAddW race iter=%d r=%lu", i, (unsigned long)r);
            Sleep(0);
            InterlockedExchange(&rc.removing, 1);
            while (InterlockedCompareExchange(&rc.busy, 0, 0)) SwitchToThread();
            HANDLE h = InterlockedExchangePointer(&slot, NULL);
            if (h) {
                MMRESULT_T rr = pRemove(h, 0);
                CHECK(rr == MMSYSERR_NOERROR_T, "acmDriverRemove race iter=%d r=%lu", i, (unsigned long)rr);
            }
        }
        InterlockedExchange(&rc.stop, 1);
        WaitForSingleObject(rt, 5000);
        CloseHandle(rt);
        CHECK(rc.bad_invalhandle == 0, "acmDriverAddW publish race saw INVALHANDLE=%ld (checked=%ld)",
              (long)rc.bad_invalhandle, (long)rc.checked);
    }
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    void *noacc = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    DWORD oldp = 0;
    CHECK(noacc != NULL && ro != NULL && VirtualProtect(ro, 4096, PAGE_READONLY, &oldp), "probe pages");

    test_dsound_setfx(noacc, ro);
    test_dsound_private_props(noacc, ro);
    test_msacm(noacc, ro);

    if (noacc) VirtualFree(noacc, 0, MEM_RELEASE);
    if (ro) VirtualFree(ro, 0, MEM_RELEASE);
    CoUninitialize();

    if (g_fail) {
        fprintf(stderr, "TEST_H45_P0_DSOUND_MSACM_1440 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_H45_P0_DSOUND_MSACM_1440 OK\n");
    return 0;
}
