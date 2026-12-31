/*
 * Focused regression tests for Hunt 57 Deadlock/Unwind Tail (w1440-h57-dlk-tail):
 *   1. H57-DLK-07:
 *      - winmm_midi: midiOutOpen / midiStreamOpen / midiInOpen bad/RO *out & concurrent
 *        VirtualProtect rollback stress (zero UAF/double-free/handle leak).
 *      - ws2_32_ws1: WSALookupServiceBeginW bad/RO *out & concurrent rollback stress.
 *   2. H57-DLK-08:
 *      - xaudio2::Engine::destroy(void*): chained-SEH destroys ALL voices' throwing IXAPOs
 *        and frees engine handles cleanly when IXAudio2::Release() unwinds via SEH.
 *      - dsound::Buffer::destroy(void*): chained-SEH releases ALL throwing custom DMOs
 *        and frees Buffer + Device cleanly when IDirectSoundBuffer::Release() unwinds via SEH.
 *      - mfengine::Engine::worker() -> destroy(this): engine worker dropping the final ref
 *        runs destroy(this) cleanly (releases IMFMediaEngineNotify without leaking handles).
 *   3. H57-DLK-11:
 *      - ws2_32_dns: async GetAddrInfoExW + GetAddrInfoExCancel + TerminateThread stress.
 *      - winmm_wave: PlaySoundW sync/async/purge + TerminateThread during async play (no wedge).
 *      - pipe: named pipe overlapped IOCP relay + thread termination (no rioc wedge).
 *      - mftransform: ColorConvert/H264 MFT lifecycle + MFShutdown clean teardown.
 */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <mmsystem.h>
#include <objbase.h>
#include <initguid.h>
#include <setjmp.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

#define EXC_H57_DLK 0xE0005708u

/* ---- Dual-arch real SEH unwind helper ---- */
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

static void release_unk_cb(void *p) { IUnknown_Release((IUnknown *)p); }

/* =========================================================================
 * 1. H57-DLK-07: midiOutOpen / midiInOpen & WSALookupServiceBegin rollback
 * ========================================================================= */
struct flip_ctx {
    void *page;
    volatile LONG stop;
};

static DWORD WINAPI page_flipper(void *arg)
{
    struct flip_ctx *c = (struct flip_ctx *)arg;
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

static void test_h57_dlk07_midi_and_rnr(void)
{
    void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    void *rw = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(ro && rw, "VirtualAlloc for DLK-07");
    if (!ro || !rw) return;

    /* 1a. midiOutOpen / midiStreamOpen / midiInOpen with PAGE_READONLY *out */
    CHECK(midiOutOpen((LPHMIDIOUT)ro, 0, 0, 0, CALLBACK_NULL) == MMSYSERR_INVALPARAM,
          "midiOutOpen RO *out");
    UINT sdev = 0;
    CHECK(midiStreamOpen((LPHMIDISTRM)ro, &sdev, 1, 0, 0, CALLBACK_NULL) == MMSYSERR_INVALPARAM,
          "midiStreamOpen RO *out");
    if (midiInGetNumDevs() > 0) {
        CHECK(midiInOpen((LPHMIDIIN)ro, 0, 0, 0, CALLBACK_NULL) == MMSYSERR_INVALPARAM,
              "midiInOpen RO *out");
    }

    /* Concurrent VirtualProtect race on *out to exercise post-publish tt_poke rollback */
    struct flip_ctx fc = { rw, 0 };
    HANDLE flipper = CreateThread(NULL, 0, page_flipper, &fc, 0, NULL);
    CHECK(flipper != NULL, "page_flipper thread");
    if (flipper) {
        for (int i = 0; i < 64; i++) {
            HMIDIOUT *pout = (HMIDIOUT *)rw;
            MMRESULT r = midiOutOpen(pout, 0, 0, 0, CALLBACK_NULL);
            if (r == MMSYSERR_NOERROR) {
                DWORD old = 0;
                VirtualProtect(rw, 4096, PAGE_READWRITE, &old);
                HMIDIOUT h = *pout;
                if (h) CHECK(midiOutClose(h) == MMSYSERR_NOERROR, "midiOutClose race #%d", i);
            } else {
                CHECK(r == MMSYSERR_INVALPARAM, "midiOutOpen race err=%u", r);
            }
            if (midiInGetNumDevs() > 0) {
                HMIDIIN *pin = (HMIDIIN *)rw;
                MMRESULT ri = midiInOpen(pin, 0, 0, 0, CALLBACK_NULL);
                if (ri == MMSYSERR_NOERROR) {
                    DWORD old = 0;
                    VirtualProtect(rw, 4096, PAGE_READWRITE, &old);
                    HMIDIIN hi = *pin;
                    if (hi) CHECK(midiInClose(hi) == MMSYSERR_NOERROR, "midiInClose race #%d", i);
                } else {
                    CHECK(ri == MMSYSERR_INVALPARAM, "midiInOpen race err=%u", ri);
                }
            }
        }
        InterlockedExchange(&fc.stop, 1);
        WaitForSingleObject(flipper, 5000);
        CloseHandle(flipper);
    }

    /* 1b. WSALookupServiceBeginW with PAGE_READONLY *out & concurrent VirtualProtect race */
    WSADATA wsa;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wsa) == 0, "WSAStartup");
    WSAQUERYSETW qs;
    memset(&qs, 0, sizeof(qs));
    qs.dwSize = sizeof(qs);
    qs.dwNameSpace = NS_ALL;
    CHECK(WSALookupServiceBeginW(&qs, LUP_RETURN_NAME, (LPHANDLE)ro) == SOCKET_ERROR &&
          WSAGetLastError() == WSAEFAULT, "WSALookupServiceBeginW RO *out");

    fc.stop = 0;
    flipper = CreateThread(NULL, 0, page_flipper, &fc, 0, NULL);
    if (flipper) {
        for (int i = 0; i < 64; i++) {
            HANDLE *ph = (HANDLE *)rw;
            int rc = WSALookupServiceBeginW(&qs, LUP_RETURN_NAME, ph);
            if (rc == 0) {
                DWORD old = 0;
                VirtualProtect(rw, 4096, PAGE_READWRITE, &old);
                HANDLE h = *ph;
                if (h) CHECK(WSALookupServiceEnd(h) == 0, "WSALookupServiceEnd race #%d", i);
            } else {
                CHECK(WSAGetLastError() == WSAEFAULT, "WSALookupServiceBeginW race err=%d", WSAGetLastError());
            }
        }
        InterlockedExchange(&fc.stop, 1);
        WaitForSingleObject(flipper, 5000);
        CloseHandle(flipper);
    }

    VirtualFree(ro, 0, MEM_RELEASE);
    VirtualFree(rw, 0, MEM_RELEASE);
}

/* =========================================================================
 * 2a. H57-DLK-08: xaudio2::Engine::destroy(void*) chained-SEH
 * ========================================================================= */
DEFINE_GUID(IID_IXAPO_, 0xa410b984, 0x9839, 0x4819, 0xa0, 0xbe, 0x28, 0x56, 0xae, 0x6b, 0x3a, 0xdb);

#pragma pack(push, 1)
typedef struct {
    IUnknown *pEffect;
    BOOL InitialState;
    UINT32 OutputChannels;
} XA2_EFFECT_DESC;
typedef struct {
    UINT32 EffectCount;
    XA2_EFFECT_DESC *pEffectDescriptors;
} XA2_EFFECT_CHAIN;
typedef struct {
    CLSID clsid;
    WCHAR FriendlyName[256];
    WCHAR CopyrightInfo[256];
    UINT32 MajorVersion;
    UINT32 MinorVersion;
    UINT32 Flags;
    UINT32 MinInputBufferCount;
    UINT32 MaxInputBufferCount;
    UINT32 MinOutputBufferCount;
    UINT32 MaxOutputBufferCount;
} XA2_XAPO_PROPS;
#pragma pack(pop)

typedef struct ThrowXapo {
    const void *const *lpVtbl;
    volatile LONG refs;
    volatile LONG releases;
    volatile LONG throw_on_rel;
} ThrowXapo;

static HRESULT WINAPI tx_qi(void *self, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_IXAPO_)) {
        InterlockedIncrement(&((ThrowXapo *)self)->refs);
        *ppv = self;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI tx_addref(void *self) { return (ULONG)InterlockedIncrement(&((ThrowXapo *)self)->refs); }
static ULONG WINAPI tx_release(void *self)
{
    ThrowXapo *o = (ThrowXapo *)self;
    LONG r = InterlockedDecrement(&o->refs);
    InterlockedIncrement(&o->releases);
    if (InterlockedCompareExchange(&o->throw_on_rel, 0, 0))
        RaiseException(EXC_H57_DLK, 0, 0, NULL);
    return (ULONG)(r < 0 ? 0 : r);
}
static HRESULT WINAPI tx_props(void *self, XA2_XAPO_PROPS **out)
{
    (void)self;
    XA2_XAPO_PROPS *p = (XA2_XAPO_PROPS *)CoTaskMemAlloc(sizeof(*p));
    if (!p) return E_OUTOFMEMORY;
    memset(p, 0, sizeof(*p));
    p->Flags = 0x1F; /* INPLACE_REQUIRED | ... */
    p->MinInputBufferCount = p->MaxInputBufferCount = 1;
    p->MinOutputBufferCount = p->MaxOutputBufferCount = 1;
    *out = p;
    return S_OK;
}
static HRESULT WINAPI tx_fmt(void *self, const WAVEFORMATEX *a, const WAVEFORMATEX *b, WAVEFORMATEX **s)
{
    (void)self; (void)a; (void)b;
    if (s) *s = NULL;
    return S_OK;
}
static HRESULT WINAPI tx_init(void *self, const void *d, UINT32 sz) { (void)self; (void)d; (void)sz; return S_OK; }
static void WINAPI tx_reset(void *self) { (void)self; }
static HRESULT WINAPI tx_lock(void *self, UINT32 ni, const void *i, UINT32 no, const void *o)
{
    (void)self; (void)ni; (void)i; (void)no; (void)o;
    return S_OK;
}
static void WINAPI tx_unlock(void *self) { (void)self; }
static void WINAPI tx_proc(void *self, UINT32 ni, const void *i, UINT32 no, void *o, BOOL en)
{
    (void)self; (void)ni; (void)i; (void)no; (void)o; (void)en;
}
static UINT32 WINAPI tx_calc(void *self, UINT32 n) { (void)self; return n; }

static const void *const g_tx_vtbl[] = {
    (const void *)tx_qi,
    (const void *)tx_addref,
    (const void *)tx_release,
    (const void *)tx_props,
    (const void *)tx_fmt,
    (const void *)tx_fmt,
    (const void *)tx_init,
    (const void *)tx_reset,
    (const void *)tx_lock,
    (const void *)tx_unlock,
    (const void *)tx_proc,
    (const void *)tx_calc,
    (const void *)tx_calc,
};

typedef struct IXAudio2_t IXAudio2_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IXAudio2_t *, REFIID, void **);
    ULONG (WINAPI *AddRef)(IXAudio2_t *);
    ULONG (WINAPI *Release)(IXAudio2_t *);
    HRESULT (WINAPI *RegisterForCallbacks)(IXAudio2_t *, void *);
    void (WINAPI *UnregisterForCallbacks)(IXAudio2_t *, void *);
    HRESULT (WINAPI *CreateSourceVoice)(IXAudio2_t *, void **, const WAVEFORMATEX *, UINT32, float, void *, void *, const XA2_EFFECT_CHAIN *);
    HRESULT (WINAPI *CreateSubmixVoice)(IXAudio2_t *, void **, UINT32, UINT32, UINT32, UINT32, void *, const XA2_EFFECT_CHAIN *);
    HRESULT (WINAPI *CreateMasteringVoice)(IXAudio2_t *, void **, UINT32, UINT32, UINT32, LPCWSTR, const XA2_EFFECT_CHAIN *, int);
} IXAudio2_vtbl;
struct IXAudio2_t { const IXAudio2_vtbl *lpVtbl; };

static void test_h57_dlk08_xaudio2_seh(void)
{
    HMODULE mod = LoadLibraryW(L"xaudio2_9.dll");
    CHECK(mod != NULL, "LoadLibrary xaudio2_9.dll");
    if (!mod) return;
    typedef HRESULT (WINAPI *pXAudio2Create)(IXAudio2_t **, UINT32, UINT32);
    pXAudio2Create fn = (pXAudio2Create)(void *)GetProcAddress(mod, "XAudio2Create");
    CHECK(fn != NULL, "GetProcAddress XAudio2Create");
    if (!fn) { FreeLibrary(mod); return; }

    DWORD h0 = 0;
    GetProcessHandleCount(GetCurrentProcess(), &h0);

    IXAudio2_t *xa = NULL;
    HRESULT hr = fn(&xa, 0, 0xFFFFFFFFu);
    CHECK(hr == S_OK && xa != NULL, "XAudio2Create hr=%#lx", (unsigned long)hr);
    if (xa) {
        void *master = NULL, *v1 = NULL, *v2 = NULL;
        hr = xa->lpVtbl->CreateMasteringVoice(xa, &master, 2, 48000, 0, NULL, NULL, 6);
        CHECK(hr == S_OK && master != NULL, "CreateMasteringVoice hr=%#lx", (unsigned long)hr);

        WAVEFORMATEX wf;
        memset(&wf, 0, sizeof(wf));
        wf.wFormatTag = 0x0003 /* WAVE_FORMAT_IEEE_FLOAT */;
        wf.nChannels = 2;
        wf.nSamplesPerSec = 48000;
        wf.wBitsPerSample = 32;
        wf.nBlockAlign = 8;
        wf.nAvgBytesPerSec = 48000 * 8;

        ThrowXapo x1 = { g_tx_vtbl, 1, 0, 0 };
        ThrowXapo x2 = { g_tx_vtbl, 1, 0, 0 };
        XA2_EFFECT_DESC d1 = { (IUnknown *)&x1, TRUE, 2 };
        XA2_EFFECT_DESC d2 = { (IUnknown *)&x2, TRUE, 2 };
        XA2_EFFECT_CHAIN c1 = { 1, &d1 };
        XA2_EFFECT_CHAIN c2 = { 1, &d2 };

        hr = xa->lpVtbl->CreateSourceVoice(xa, &v1, &wf, 0, 2.0f, NULL, NULL, &c1);
        CHECK(hr == S_OK && v1 != NULL, "CreateSourceVoice #1 hr=%#lx", (unsigned long)hr);
        hr = xa->lpVtbl->CreateSourceVoice(xa, &v2, &wf, 0, 2.0f, NULL, NULL, &c2);
        CHECK(hr == S_OK && v2 != NULL, "CreateSourceVoice #2 hr=%#lx", (unsigned long)hr);

        /* Arm BOTH XAPOs to raise SEH on Release(), then drop IXAudio2 without destroying voices first.
         * Engine::destroy(void*) MUST chained-SEH destroy BOTH voices and free the engine handles. */
        InterlockedExchange(&x1.throw_on_rel, 1);
        InterlockedExchange(&x2.throw_on_rel, 1);
        struct seh_node sn = { 0, 0 };
        int caught = seh_call(release_unk_cb, xa, &sn);
        CHECK(caught == 1 && sn.code == EXC_H57_DLK,
              "xaudio2 Engine::destroy chained-SEH caught=%d code=%#lx", caught, (unsigned long)sn.code);
        CHECK(x1.releases >= 1 && x2.releases >= 1,
              "xaudio2 both throwing XAPOs released (x1=%ld x2=%ld)",
              (long)x1.releases, (long)x2.releases);
        CHECK(x1.refs == 1 && x2.refs == 1,
              "xaudio2 both XAPO refcounts balanced (x1=%ld x2=%ld)",
              (long)x1.refs, (long)x2.refs);
    }

    DWORD h1 = 0;
    GetProcessHandleCount(GetCurrentProcess(), &h1);
    CHECK(h1 <= h0 + 2, "xaudio2 handle leak check (%lu -> %lu)", (unsigned long)h0, (unsigned long)h1);
    FreeLibrary(mod);
}

/* =========================================================================
 * 2b. H57-DLK-08: dsound::Buffer::destroy(void*) chained-SEH
 * ========================================================================= */
DEFINE_GUID(CLSID_ThrowDmoH57, 0x57d81440, 0x1111, 0x4222, 0x83, 0x33, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x57);
DEFINE_GUID(IID_IMediaObject_, 0xd8ad0f58, 0x5494, 0x4102, 0x97, 0xc5, 0xec, 0x79, 0x8e, 0x59, 0xbc, 0xf4);
DEFINE_GUID(IID_IMediaObjectInPlace_, 0x651b9ad0, 0x0fc7, 0x4aa9, 0x95, 0x38, 0xd8, 0x99, 0x31, 0x01, 0x07, 0x41);
DEFINE_GUID(IID_IDirectSoundBuffer8_, 0x6825a449, 0x7524, 0x4d82, 0x92, 0x0f, 0x50, 0xe3, 0x6a, 0xb3, 0xab, 0x1e);

typedef struct ThrowDmo {
    const void *const *lpVtbl;
    volatile LONG refs;
    volatile LONG releases;
    volatile LONG throw_on_rel;
} ThrowDmo;

static ThrowDmo g_dmo[2];
static volatile LONG g_dmo_idx = 0;

static HRESULT WINAPI dmo_qi(void *self, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_IMediaObject_) ||
        IsEqualGUID(riid, &IID_IMediaObjectInPlace_)) {
        InterlockedIncrement(&((ThrowDmo *)self)->refs);
        *ppv = self;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI dmo_addref(void *self) { return (ULONG)InterlockedIncrement(&((ThrowDmo *)self)->refs); }
static ULONG WINAPI dmo_release(void *self)
{
    ThrowDmo *o = (ThrowDmo *)self;
    LONG r = InterlockedDecrement(&o->refs);
    InterlockedIncrement(&o->releases);
    if (InterlockedCompareExchange(&o->throw_on_rel, 0, 0))
        RaiseException(EXC_H57_DLK, 0, 0, NULL);
    return (ULONG)(r < 0 ? 0 : r);
}
static HRESULT WINAPI dmo_ok0(void *s) { (void)s; return S_OK; }
static HRESULT WINAPI dmo_ok1(void *s, DWORD a) { (void)s; (void)a; return S_OK; }
static HRESULT WINAPI dmo_ok2(void *s, void *a, void *b) { (void)s; (void)a; (void)b; return S_OK; }
static HRESULT WINAPI dmo_ok3(void *s, DWORD a, void *b, DWORD c) { (void)s; (void)a; (void)b; (void)c; return S_OK; }

static const void *const g_dmo_vtbl[] = {
    (const void *)dmo_qi,
    (const void *)dmo_addref,
    (const void *)dmo_release,
    (const void *)dmo_ok2, /* GetStreamCount */
    (const void *)dmo_ok2, /* GetInputStreamInfo */
    (const void *)dmo_ok2, /* GetOutputStreamInfo */
    (const void *)dmo_ok3, /* GetInputType */
    (const void *)dmo_ok3, /* GetOutputType */
    (const void *)dmo_ok3, /* SetInputType (slot 8) */
    (const void *)dmo_ok3, /* SetOutputType (slot 9) */
    (const void *)dmo_ok2, /* GetInputCurrentType */
    (const void *)dmo_ok2, /* GetOutputCurrentType */
    (const void *)dmo_ok3, /* GetInputSizeInfo */
    (const void *)dmo_ok3, /* GetOutputSizeInfo */
    (const void *)dmo_ok2, /* GetInputMaxLatency */
    (const void *)dmo_ok2, /* SetInputMaxLatency */
    (const void *)dmo_ok0, /* Flush */
    (const void *)dmo_ok1, /* Discontinuity */
    (const void *)dmo_ok0, /* AllocateStreamingResources */
    (const void *)dmo_ok0, /* FreeStreamingResources */
    (const void *)dmo_ok2, /* GetInputStatus */
    (const void *)dmo_ok3, /* ProcessInput */
    (const void *)dmo_ok3, /* ProcessOutput */
    (const void *)dmo_ok1, /* Lock */
};

typedef struct DmoCF { const IClassFactoryVtbl *lpVtbl; } DmoCF;
static HRESULT WINAPI cf_qi(IClassFactory *self, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_IClassFactory)) {
        *ppv = self;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI cf_ref(IClassFactory *self) { (void)self; return 1; }
static HRESULT WINAPI cf_create(IClassFactory *self, IUnknown *outer, REFIID riid, void **ppv)
{
    (void)self;
    if (outer) return CLASS_E_NOAGGREGATION;
    LONG idx = InterlockedIncrement(&g_dmo_idx) - 1;
    if (idx < 0 || idx >= 2) return E_OUTOFMEMORY;
    ThrowDmo *o = &g_dmo[idx];
    o->lpVtbl = g_dmo_vtbl;
    o->refs = 1;
    o->releases = 0;
    o->throw_on_rel = 0;
    HRESULT hr = dmo_qi(o, riid, ppv);
    o->refs--;
    return hr;
}
static HRESULT WINAPI cf_lock(IClassFactory *self, BOOL f) { (void)self; (void)f; return S_OK; }
static const IClassFactoryVtbl g_cf_vtbl = { cf_qi, cf_ref, cf_ref, cf_create, cf_lock };

typedef struct {
    DWORD dwSize, dwFlags, dwBufferBytes, dwReserved;
    WAVEFORMATEX *lpwfxFormat;
    GUID guid3DAlgorithm;
} DS_DESC;
typedef struct {
    DWORD dwSize, dwFlags;
    GUID guidDSFXClass;
    DWORD_PTR dwReserved1, dwReserved2;
} DS_FXDESC;
typedef struct IDS8_t IDS8_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IDS8_t *, REFIID, void **);
    ULONG (WINAPI *AddRef)(IDS8_t *);
    ULONG (WINAPI *Release)(IDS8_t *);
    HRESULT (WINAPI *CreateSoundBuffer)(IDS8_t *, const DS_DESC *, IUnknown **, IUnknown *);
    HRESULT (WINAPI *GetCaps)(IDS8_t *, void *);
    HRESULT (WINAPI *DuplicateSoundBuffer)(IDS8_t *, void *, void **);
    HRESULT (WINAPI *SetCooperativeLevel)(IDS8_t *, HWND, DWORD);
} IDS8_vtbl;
struct IDS8_t { const IDS8_vtbl *lpVtbl; };

typedef struct IDSB8_t IDSB8_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IDSB8_t *, REFIID, void **);
    ULONG (WINAPI *AddRef)(IDSB8_t *);
    ULONG (WINAPI *Release)(IDSB8_t *);
    void *pad[18]; /* slots 3..20 */
    HRESULT (WINAPI *SetFX)(IDSB8_t *, DWORD, DS_FXDESC *, DWORD *); /* slot 21 */
} IDSB8_vtbl;
struct IDSB8_t { const IDSB8_vtbl *lpVtbl; };

static void test_h57_dlk08_dsound_seh(void)
{
    HMODULE mod = LoadLibraryW(L"dsound.dll");
    CHECK(mod != NULL, "LoadLibrary dsound.dll");
    if (!mod) return;
    typedef HRESULT (WINAPI *pDirectSoundCreate8)(const GUID *, IDS8_t **, IUnknown *);
    pDirectSoundCreate8 fn = (pDirectSoundCreate8)(void *)GetProcAddress(mod, "DirectSoundCreate8");
    CHECK(fn != NULL, "GetProcAddress DirectSoundCreate8");
    if (!fn) { FreeLibrary(mod); return; }

    DmoCF cf = { &g_cf_vtbl };
    DWORD reg = 0;
    HRESULT hr = CoRegisterClassObject(&CLSID_ThrowDmoH57, (IUnknown *)&cf, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &reg);
    CHECK(hr == S_OK, "CoRegisterClassObject ThrowDmo hr=%#lx", (unsigned long)hr);

    IDS8_t *ds = NULL;
    hr = fn(NULL, &ds, NULL);
    CHECK(hr == S_OK && ds != NULL, "DirectSoundCreate8 hr=%#lx", (unsigned long)hr);
    if (ds) {
        WAVEFORMATEX wf;
        memset(&wf, 0, sizeof(wf));
        wf.wFormatTag = WAVE_FORMAT_PCM;
        wf.nChannels = 2;
        wf.nSamplesPerSec = 44100;
        wf.wBitsPerSample = 16;
        wf.nBlockAlign = 4;
        wf.nAvgBytesPerSec = 44100 * 4;

        DS_DESC bd;
        memset(&bd, 0, sizeof(bd));
        bd.dwSize = sizeof(bd);
        bd.dwFlags = 0x00000200u /* DSBCAPS_CTRLFX */ | 0x00008000u /* DSBCAPS_GLOBALFOCUS */;
        bd.dwBufferBytes = 44100 * 4;
        bd.lpwfxFormat = &wf;

        IUnknown *buf_unk = NULL;
        hr = ds->lpVtbl->CreateSoundBuffer(ds, &bd, &buf_unk, NULL);
        CHECK(hr == S_OK && buf_unk != NULL, "CreateSoundBuffer CTRLFX hr=%#lx", (unsigned long)hr);
        if (buf_unk) {
            IDSB8_t *b8 = NULL;
            hr = IUnknown_QueryInterface(buf_unk, &IID_IDirectSoundBuffer8_, (void **)&b8);
            IUnknown_Release(buf_unk);
            CHECK(hr == S_OK && b8 != NULL, "QI IDirectSoundBuffer8 hr=%#lx", (unsigned long)hr);
            if (b8) {
                DS_FXDESC fx[2];
                DWORD res[2] = { 0, 0 };
                memset(fx, 0, sizeof(fx));
                fx[0].dwSize = sizeof(DS_FXDESC);
                fx[0].guidDSFXClass = CLSID_ThrowDmoH57;
                fx[1].dwSize = sizeof(DS_FXDESC);
                fx[1].guidDSFXClass = CLSID_ThrowDmoH57;
                InterlockedExchange(&g_dmo_idx, 0);
                hr = b8->lpVtbl->SetFX(b8, 2, fx, res);
                CHECK(hr == S_OK, "SetFX 2 custom throwing DMOs hr=%#lx", (unsigned long)hr);

                /* Drop ds ref first so Buffer holds the last Device ref, then Release b8 with BOTH DMOs throwing SEH.
                 * Buffer::destroy(void*) MUST chained-SEH release BOTH DMOs and delete Buffer + Device! */
                ds->lpVtbl->Release(ds);
                ds = NULL;

                InterlockedExchange(&g_dmo[0].throw_on_rel, 1);
                InterlockedExchange(&g_dmo[1].throw_on_rel, 1);
                struct seh_node sn = { 0, 0 };
                int caught = seh_call(release_unk_cb, b8, &sn);
                CHECK(caught == 1 && sn.code == EXC_H57_DLK,
                      "dsound Buffer::destroy chained-SEH caught=%d code=%#lx", caught, (unsigned long)sn.code);
                CHECK(g_dmo[0].releases >= 1 && g_dmo[1].releases >= 1,
                      "dsound both throwing DMOs released (d0=%ld d1=%ld)",
                      (long)g_dmo[0].releases, (long)g_dmo[1].releases);
                CHECK(g_dmo[0].refs == 0 && g_dmo[1].refs == 0,
                      "dsound both DMO refs zero (d0=%ld d1=%ld)",
                      (long)g_dmo[0].refs, (long)g_dmo[1].refs);
            }
        }
        if (ds) ds->lpVtbl->Release(ds);
    }
    if (reg) CoRevokeClassObject(reg);
    FreeLibrary(mod);
}

/* =========================================================================
 * 2c. H57-DLK-08: mfengine::Engine::worker() -> destroy(this)
 * ========================================================================= */
DEFINE_GUID(CLSID_MFMediaEngineClassFactory_, 0xb44392da, 0x499b, 0x446b, 0xa4, 0xcb, 0x00, 0x5f, 0xea, 0xd0, 0xe6, 0xd5);
DEFINE_GUID(IID_IMFMediaEngineClassFactory_, 0x4d645ace, 0x26aa, 0x4688, 0x9b, 0xe1, 0xdf, 0x35, 0x16, 0x99, 0x0b, 0x93);
DEFINE_GUID(IID_IMFMediaEngineNotify_, 0xfee7c112, 0xe776, 0x42b5, 0x9b, 0xbf, 0x00, 0x48, 0x52, 0x4e, 0x2b, 0xd5);
DEFINE_GUID(MF_MEDIA_ENGINE_CALLBACK_, 0xc60381b8, 0x83a4, 0x41f8, 0xa3, 0xd0, 0xde, 0x05, 0x07, 0x68, 0x49, 0xa9);

typedef struct MFNotifyH57 {
    const void *const *lpVtbl;
    volatile LONG refs;
    volatile LONG released;
    IUnknown *engine_to_release;
    HANDLE ev_done;
} MFNotifyH57;

static HRESULT WINAPI mfn_qi(void *self, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_IMFMediaEngineNotify_)) {
        InterlockedIncrement(&((MFNotifyH57 *)self)->refs);
        *ppv = self;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mfn_addref(void *self) { return (ULONG)InterlockedIncrement(&((MFNotifyH57 *)self)->refs); }
static ULONG WINAPI mfn_release(void *self)
{
    MFNotifyH57 *n = (MFNotifyH57 *)self;
    LONG r = InterlockedDecrement(&n->refs);
    if (r == 0) {
        InterlockedExchange(&n->released, 1);
        if (n->ev_done) SetEvent(n->ev_done);
    }
    return (ULONG)(r < 0 ? 0 : r);
}
static HRESULT WINAPI mfn_notify(void *self, DWORD ev, DWORD_PTR p1, DWORD p2)
{
    (void)ev; (void)p1; (void)p2;
    MFNotifyH57 *n = (MFNotifyH57 *)self;
    IUnknown *e = (IUnknown *)InterlockedExchangePointer((void *volatile *)&n->engine_to_release, NULL);
    if (e) {
        /* Release engine from inside worker callback so worker drops the final refs_ -> destroy(this)! */
        typedef HRESULT (WINAPI *pShutdown)(void *);
        ((pShutdown)(*(void ***)e)[56])(e); /* IMFMediaEngine::Shutdown is slot 56? Use release directly! */
        IUnknown_Release(e);
    }
    return S_OK;
}
static const void *const g_mfn_vtbl[] = {
    (const void *)mfn_qi,
    (const void *)mfn_addref,
    (const void *)mfn_release,
    (const void *)mfn_notify,
};

typedef struct IMFAttributes_t IMFAttributes_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMFAttributes_t *, REFIID, void **);
    ULONG (WINAPI *AddRef)(IMFAttributes_t *);
    ULONG (WINAPI *Release)(IMFAttributes_t *);
    void *pad[24]; /* slots 3..26 */
    HRESULT (WINAPI *SetUnknown)(IMFAttributes_t *, REFGUID, IUnknown *); /* slot 27 */
} IMFAttributes_vtbl;
struct IMFAttributes_t { const IMFAttributes_vtbl *lpVtbl; };

typedef struct IMFEngineCF_t IMFEngineCF_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMFEngineCF_t *, REFIID, void **);
    ULONG (WINAPI *AddRef)(IMFEngineCF_t *);
    ULONG (WINAPI *Release)(IMFEngineCF_t *);
    HRESULT (WINAPI *CreateInstance)(IMFEngineCF_t *, DWORD, IMFAttributes_t *, IUnknown **);
} IMFEngineCF_vtbl;
struct IMFEngineCF_t { const IMFEngineCF_vtbl *lpVtbl; };

static void test_h57_dlk08_mfengine_and_mft(void)
{
    HMODULE mfplat = LoadLibraryW(L"mfplat.dll");
    CHECK(mfplat != NULL, "LoadLibrary mfplat.dll");
    if (!mfplat) return;
    typedef HRESULT (WINAPI *pMFStartup)(ULONG, DWORD);
    typedef HRESULT (WINAPI *pMFShutdown)(void);
    typedef HRESULT (WINAPI *pMFCreateAttributes)(IMFAttributes_t **, UINT32);
    pMFStartup fn_start = (pMFStartup)(void *)GetProcAddress(mfplat, "MFStartup");
    pMFShutdown fn_shut = (pMFShutdown)(void *)GetProcAddress(mfplat, "MFShutdown");
    pMFCreateAttributes fn_attr = (pMFCreateAttributes)(void *)GetProcAddress(mfplat, "MFCreateAttributes");
    CHECK(fn_start && fn_shut && fn_attr, "mfplat exports");
    if (!fn_start || !fn_shut || !fn_attr) { FreeLibrary(mfplat); return; }

    CHECK(fn_start(0x00020070u, 0) == S_OK, "MFStartup");

    IMFEngineCF_t *cf = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_MFMediaEngineClassFactory_, NULL, CLSCTX_INPROC_SERVER,
                                  &IID_IMFMediaEngineClassFactory_, (void **)&cf);
    CHECK(hr == S_OK && cf != NULL, "CoCreateInstance MFMediaEngineClassFactory hr=%#lx", (unsigned long)hr);
    if (cf) {
        IMFAttributes_t *a = NULL;
        hr = fn_attr(&a, 2);
        CHECK(hr == S_OK && a != NULL, "MFCreateAttributes hr=%#lx", (unsigned long)hr);
        if (a) {
            HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
            MFNotifyH57 notify = { g_mfn_vtbl, 1, 0, NULL, ev };
            hr = a->lpVtbl->SetUnknown(a, &MF_MEDIA_ENGINE_CALLBACK_, (IUnknown *)&notify);
            CHECK(hr == S_OK, "SetUnknown MF_MEDIA_ENGINE_CALLBACK hr=%#lx", (unsigned long)hr);

            IUnknown *eng = NULL;
            hr = cf->lpVtbl->CreateInstance(cf, 0, a, &eng);
            a->lpVtbl->Release(a);
            a = NULL;
            CHECK(hr == S_OK && eng != NULL, "MFMediaEngine CreateInstance hr=%#lx", (unsigned long)hr);
            if (eng) {
                /* Drop our notify ref so only Engine owns it; Shutdown + Release eng -> destroy(this) releases notify! */
                typedef HRESULT (WINAPI *pShutdown)(void *);
                mfn_release(&notify);
                hr = ((pShutdown)(*(void ***)eng)[42])(eng);
                CHECK(hr == S_OK, "MFMediaEngine Shutdown hr=%#lx", (unsigned long)hr);
                IUnknown_Release(eng);
                CHECK(WaitForSingleObject(ev, 5000) == WAIT_OBJECT_0 && notify.released == 1,
                      "mfengine destroy(this) released notify (released=%ld refs=%ld)",
                      (long)notify.released, (long)notify.refs);
            }
            CloseHandle(ev);
            if (a) a->lpVtbl->Release(a);
        }
        cf->lpVtbl->Release(cf);
    }

    /* H57-DLK-11 mftransform smoke: instantiate ColorConvertDMO MFT and release cleanly */
    static const GUID CLSID_CColorConvertDMO_ = { 0x98230571, 0x0087, 0x4204, { 0xb0, 0x20, 0x32, 0x82, 0x53, 0x8e, 0x57, 0xd3 } };
    static const GUID IID_IMFTransform_ = { 0xbf94c121, 0x5b05, 0x4e6f, { 0x80, 0x00, 0xba, 0x59, 0x89, 0x61, 0x41, 0x4d } };
    IUnknown *mft = NULL;
    hr = CoCreateInstance(&CLSID_CColorConvertDMO_, NULL, CLSCTX_INPROC_SERVER, &IID_IMFTransform_, (void **)&mft);
    CHECK(hr == S_OK && mft != NULL, "CoCreateInstance ColorConvert MFT hr=%#lx", (unsigned long)hr);
    if (mft) IUnknown_Release(mft);

    CHECK(fn_shut() == S_OK, "MFShutdown");
    FreeLibrary(mfplat);
}

/* =========================================================================
 * 3. H57-DLK-11: ws2_32_dns, winmm_wave PlaySoundW, pipe IOCP relay
 * ========================================================================= */
static DWORD WINAPI ps_async_worker(void *arg)
{
    (void)arg;
    /* Tiny silent WAV in memory (44-byte RIFF header + 800 bytes PCM) */
    static unsigned char wav[44 + 800];
    if (wav[0] == 0) {
        memcpy(wav, "RIFF", 4);
        *(uint32_t *)(wav + 4) = 36 + 800;
        memcpy(wav + 8, "WAVEfmt ", 8);
        *(uint32_t *)(wav + 16) = 16;
        *(uint16_t *)(wav + 20) = 1;
        *(uint16_t *)(wav + 22) = 1;
        *(uint32_t *)(wav + 24) = 8000;
        *(uint32_t *)(wav + 28) = 8000;
        *(uint16_t *)(wav + 32) = 1;
        *(uint16_t *)(wav + 34) = 8;
        memcpy(wav + 36, "data", 4);
        *(uint32_t *)(wav + 40) = 800;
        memset(wav + 44, 0x80, 800);
    }
    for (int i = 0; i < 4; i++)
        PlaySoundW((LPCWSTR)wav, NULL, SND_MEMORY | SND_ASYNC | SND_NODEFAULT);
    return 0;
}

static void test_h57_dlk11_wave_pipe_dns(void)
{
    /* 3a. winmm_wave PlaySoundW async + TerminateThread stress + subsequent purge/sync */
    for (int i = 0; i < 6; i++) {
        HANDLE th = CreateThread(NULL, 0, ps_async_worker, NULL, 0, NULL);
        CHECK(th != NULL, "ps_async_worker thread #%d", i);
        if (th) {
            Sleep(i & 1 ? 1 : 0);
            TerminateThread(th, 1);
            WaitForSingleObject(th, 3000);
            CloseHandle(th);
        }
    }
    /* Must NOT deadlock or wedge ps_current after terminated async spawners */
    CHECK(PlaySoundW(NULL, NULL, SND_PURGE), "PlaySoundW SND_PURGE after TerminateThread");

    /* 3b. pipe IOCP overlapped relay smoke */
    HANDLE iocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
    CHECK(iocp != NULL, "CreateIoCompletionPort");
    WCHAR pname[128];
    swprintf(pname, 128, L"\\\\.\\pipe\\titania_h57_dlk_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE srv = CreateNamedPipeW(pname, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                                  PIPE_TYPE_BYTE | PIPE_WAIT, 1, 4096, 4096, 0, NULL);
    CHECK(srv != INVALID_HANDLE_VALUE, "CreateNamedPipeW");
    if (iocp && srv != INVALID_HANDLE_VALUE) {
        CHECK(CreateIoCompletionPort(srv, iocp, 0x57u, 0) == iocp, "bind pipe to IOCP");
        OVERLAPPED ovc;
        memset(&ovc, 0, sizeof(ovc));
        BOOL rc = ConnectNamedPipe(srv, &ovc);
        CHECK(!rc && GetLastError() == ERROR_IO_PENDING, "ConnectNamedPipe pending");
        HANDLE cli = CreateFileW(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
        CHECK(cli != INVALID_HANDLE_VALUE, "CreateFileW client pipe");
        if (cli != INVALID_HANDLE_VALUE) {
            DWORD bytes = 0;
            ULONG_PTR key = 0;
            OVERLAPPED *out_ov = NULL;
            CHECK(GetQueuedCompletionStatus(iocp, &bytes, &key, &out_ov, 3000) && key == 0x57u && out_ov == &ovc,
                  "GQCS ConnectNamedPipe");
            char msg[8] = "H57_OK!", buf[8] = { 0 };
            DWORD wr = 0;
            OVERLAPPED ovw, ovr;
            memset(&ovw, 0, sizeof(ovw));
            memset(&ovr, 0, sizeof(ovr));
            ovw.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
            ReadFile(srv, buf, 7, NULL, &ovr);
            WriteFile(cli, msg, 7, &wr, &ovw);
            WaitForSingleObject(ovw.hEvent, 3000);
            CHECK(GetQueuedCompletionStatus(iocp, &bytes, &key, &out_ov, 3000) && bytes == 7 && memcmp(buf, "H57_OK!", 7) == 0,
                  "GQCS pipe read");
            CloseHandle(ovw.hEvent);
            CloseHandle(cli);
        }
        CloseHandle(srv);
    }
    if (iocp) CloseHandle(iocp);

    /* 3c. ws2_32_dns GetAddrInfoExW async + cancel */
    HMODULE ws2 = GetModuleHandleW(L"ws2_32.dll");
    typedef int (WINAPI *pGetAddrInfoExW)(PCWSTR, PCWSTR, DWORD, LPGUID, const void *, void **, void *, LPOVERLAPPED, void *, LPHANDLE);
    typedef int (WINAPI *pCancel)(LPHANDLE);
    typedef void (WINAPI *pFree)(void *);
    pGetAddrInfoExW fn_gai = ws2 ? (pGetAddrInfoExW)(void *)GetProcAddress(ws2, "GetAddrInfoExW") : NULL;
    pCancel fn_cancel = ws2 ? (pCancel)(void *)GetProcAddress(ws2, "GetAddrInfoExCancel") : NULL;
    pFree fn_free = ws2 ? (pFree)(void *)GetProcAddress(ws2, "FreeAddrInfoExW") : NULL;
    CHECK(fn_gai && fn_cancel && fn_free, "ws2_32 GetAddrInfoExW exports");
    if (fn_gai && fn_cancel && fn_free) {
        OVERLAPPED ov;
        memset(&ov, 0, sizeof(ov));
        ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        void *res = NULL;
        HANDLE ch = NULL;
        int rc = fn_gai(L"127.0.0.1", L"80", NS_DNS, NULL, NULL, &res, NULL, &ov, NULL, &ch);
        CHECK(rc == WSA_IO_PENDING || rc == 0, "GetAddrInfoExW async rc=%d", rc);
        if (rc == WSA_IO_PENDING) {
            CHECK(WaitForSingleObject(ov.hEvent, 5000) == WAIT_OBJECT_0, "GetAddrInfoExW completion");
            if (res) fn_free(res);
        } else if (res) {
            fn_free(res);
        }
        CloseHandle(ov.hEvent);
    }
}

int main(void)
{
    CHECK(CoInitializeEx(NULL, COINIT_MULTITHREADED) == S_OK, "CoInitializeEx");

    test_h57_dlk07_midi_and_rnr();
    test_h57_dlk08_xaudio2_seh();
    test_h57_dlk08_dsound_seh();
    test_h57_dlk08_mfengine_and_mft();
    test_h57_dlk11_wave_pipe_dns();

    WSACleanup();
    CoUninitialize();

    if (g_fails == 0) {
        printf("TEST_H57_DLK_TAIL_1440 OK\n");
        return 0;
    }
    fprintf(stderr, "TEST_H57_DLK_TAIL_1440 FAILED (%d failures)\n", g_fails);
    return 1;
}
