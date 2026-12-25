/*
 * Hunt-12/13 out-of-scope sibling pack 1 regression tests:
 *   1. H13C-3-SIB  (src/ws2_32_afd.cpp:503):            tt_afd_open sock_new null check & \Device\Afd poll sanity
 *   2. H13E-4-SIB  (src/kernelbase_internal_ext.cpp):   kernelbase!__dllonexit3 _EXIT_LOCK1 serialization + fault-safe probes/bounds
 *   3. H12M-2-SIB1 (src/mfreader.cpp:1215):             create_reader CallRefs across SourceReader::open SEH unwind
 *   4. H13U-3-SIB  (src/d2d1_internal.h:731,1047):      Factory::unlock_release_faces & Device::atlas_reset com_release_safe
 */
#define CINTERFACE
#define COBJMACROS
#define _WIN32_WINNT 0x0A00
#include <winsock2.h>
#include <windows.h>
#include <initguid.h>
#include <objbase.h>
#include <d3d11.h>
#include <dxgi.h>
#include <wincodec.h>
#include <dwrite.h>
#include <d2d1.h>
#include <d2d1_1.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); fflush(stderr); } \
} while (0)

#define REL(o) do { if (o) { IUnknown_Release((IUnknown *)(o)); (o) = NULL; } } while (0)
#define SLOT(o, i) ((*(void ***)(o))[i])
#define BAD_PTR ((void *)(uintptr_t)0x10)
#define TEST_SEH_CODE 0xE0001441u

DEFINE_GUID(IID_ID2D1Factory1_L,    0xbb12d362, 0xdaee, 0x4b9a, 0xaa, 0x1d, 0x14, 0xba, 0x40, 0x1c, 0xfa, 0x1f);
DEFINE_GUID(IID_ID2D1Multithread_L, 0x31e6e7bc, 0xe0ff, 0x4d46, 0x8c, 0x64, 0xa0, 0xa8, 0xc4, 0x1c, 0x15, 0xd3);

/* ---- VEH + setjmp helper for SEH unwind tests ---- */
static DWORD g_veh_tid = 0;
static volatile LONG g_veh_armed = 0;
static volatile DWORD g_veh_code = 0;
static jmp_buf g_veh_jmp;

static LONG CALLBACK test_veh(PEXCEPTION_POINTERS ep)
{
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (g_veh_armed && GetCurrentThreadId() == g_veh_tid && code == TEST_SEH_CODE) {
        g_veh_code = code;
        g_veh_armed = 0;
        longjmp(g_veh_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

/* =========================================================================
 * 1. H13C-3-SIB: \Device\Afd open + IOCTL_AFD_POLL sanity
 * ========================================================================= */
typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } USTR_L;
typedef struct {
    ULONG Length; HANDLE RootDirectory; USTR_L *ObjectName;
    ULONG Attributes; PVOID SecurityDescriptor, SecurityQualityOfService;
} OATTR_L;
typedef struct { union { LONG Status; PVOID Pointer; }; ULONG_PTR Information; } IOSB_L;
typedef LONG (NTAPI *PFN_NtCreateFile)(HANDLE *, ULONG, OATTR_L *, IOSB_L *, LARGE_INTEGER *,
                                       ULONG, ULONG, ULONG, ULONG, PVOID, ULONG);
typedef LONG (NTAPI *PFN_NtDeviceIoControlFile)(HANDLE, HANDLE, PVOID, PVOID, IOSB_L *,
                                                ULONG, PVOID, ULONG, PVOID, ULONG);

#pragma pack(push, 4)
typedef struct { ULONG_PTR socket; int flags, status; } AFD_POLL_HANDLE_INFO_L;
typedef struct { INT64 timeout; ULONG count; BYTE exclusive, pad[3]; AFD_POLL_HANDLE_INFO_L h[1]; } AFD_POLL_INFO_L;
#pragma pack(pop)

static void test_h13c3_sib(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    PFN_NtCreateFile pNtCreateFile = (PFN_NtCreateFile)(void *)GetProcAddress(nt, "NtCreateFile");
    PFN_NtDeviceIoControlFile pNtIoctl = (PFN_NtDeviceIoControlFile)(void *)GetProcAddress(nt, "NtDeviceIoControlFile");
    CHECK(pNtCreateFile && pNtIoctl, "H13C-3-SIB ntdll entry points");
    if (!pNtCreateFile || !pNtIoctl) return;

    WCHAR name[] = L"\\Device\\Afd\\H13C3Sib";
    USTR_L us = { (USHORT)(sizeof(name) - sizeof(WCHAR)), (USHORT)sizeof(name), name };
    OATTR_L oa = { sizeof(oa), NULL, &us, 0x42 /* OBJ_CASE_INSENSITIVE | OBJ_INHERIT */, NULL, NULL };
    IOSB_L iosb = {};
    HANDLE hafd = NULL;
    LONG st = pNtCreateFile(&hafd, GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE, &oa, &iosb,
                            NULL, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, 1 /* FILE_OPEN */, 0, NULL, 0);
    CHECK(st == 0 && hafd != NULL, "H13C-3-SIB NtCreateFile(\\Device\\Afd): st=%#lx h=%p", (unsigned long)st, hafd);

    WSADATA wd;
    if (hafd && WSAStartup(MAKEWORD(2, 2), &wd) == 0) {
        SOCKET s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        if (s != INVALID_SOCKET) {
            AFD_POLL_INFO_L in = {}, out = {};
            in.timeout = 0;
            in.count = 1;
            in.h[0].socket = (ULONG_PTR)s;
            in.h[0].flags = 4 /* AFD_POLL_SEND */;
            IOSB_L io2 = {};
            LONG pst = pNtIoctl(hafd, NULL, NULL, NULL, &io2, 0x00012024 /* IOCTL_AFD_POLL */,
                                &in, (ULONG)sizeof(in), &out, (ULONG)sizeof(out));
            CHECK(pst == 0 && out.count == 1 && (out.h[0].flags & 4),
                  "H13C-3-SIB IOCTL_AFD_POLL via \\Device\\Afd: st=%#lx cnt=%lu fl=%#x",
                  (unsigned long)pst, (unsigned long)out.count, out.h[0].flags);
            closesocket(s);
        }
        WSACleanup();
    }
    if (hafd) CloseHandle(hafd);
}

/* =========================================================================
 * 2. H13E-4-SIB: kernelbase!__dllonexit3 locking & fault-safe probes/bounds
 * ========================================================================= */
typedef void (__cdecl *ONEXIT_FN)(void);
typedef ONEXIT_FN (__cdecl *PFN_DllOnExit3)(ONEXIT_FN, ONEXIT_FN **, ONEXIT_FN **);

#define ONEXIT_THREADS 8
#define ONEXIT_PER_THREAD 300
#define ONEXIT_TOTAL (ONEXIT_THREADS * ONEXIT_PER_THREAD)

static PFN_DllOnExit3 g_pOnExit3 = NULL;
static HANDLE g_onexit_start = NULL;
static ONEXIT_FN *g_oe_beg = NULL;
static ONEXIT_FN *g_oe_end = NULL;
static volatile LONG g_oe_ok = 0;

static DWORD WINAPI onexit3_worker(LPVOID arg)
{
    int tid = (int)(intptr_t)arg;
    WaitForSingleObject(g_onexit_start, 5000);
    for (int i = 0; i < ONEXIT_PER_THREAD; i++) {
        uintptr_t tag = 0x10000u + (uintptr_t)(tid * ONEXIT_PER_THREAD + i) * 16u;
        ONEXIT_FN fn = (ONEXIT_FN)tag;
        if (g_pOnExit3(fn, &g_oe_beg, &g_oe_end) == fn)
            InterlockedIncrement(&g_oe_ok);
    }
    return 0;
}

static void test_h13e4_sib(void)
{
    HMODULE kb = GetModuleHandleA("kernelbase.dll");
    if (!kb) kb = LoadLibraryA("kernelbase.dll");
    g_pOnExit3 = kb ? (PFN_DllOnExit3)(void *)GetProcAddress(kb, "__dllonexit3") : NULL;
    CHECK(g_pOnExit3 != NULL, "H13E-4-SIB GetProcAddress(kernelbase, __dllonexit3)");
    if (!g_pOnExit3) return;

    /* 2a. Concurrent registration race (fails on unlocked golden via lost slots or heap corruption) */
    g_oe_beg = NULL;
    g_oe_end = NULL;
    g_oe_ok = 0;
    g_onexit_start = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE ths[ONEXIT_THREADS];
    for (int i = 0; i < ONEXIT_THREADS; i++)
        ths[i] = CreateThread(NULL, 0, onexit3_worker, (LPVOID)(intptr_t)i, 0, NULL);
    SetEvent(g_onexit_start);
    DWORD w = WaitForMultipleObjects(ONEXIT_THREADS, ths, TRUE, 5000);
    for (int i = 0; i < ONEXIT_THREADS; i++) CloseHandle(ths[i]);
    CloseHandle(g_onexit_start);

    size_t got_n = (g_oe_beg && g_oe_end >= g_oe_beg) ? (size_t)(g_oe_end - g_oe_beg) : 0;
    CHECK(w == WAIT_OBJECT_0 && g_oe_ok == ONEXIT_TOTAL && got_n == ONEXIT_TOTAL,
          "H13E-4-SIB concurrent __dllonexit3: w=%lu ok=%ld/%d got_n=%lu",
          (unsigned long)w, (long)g_oe_ok, ONEXIT_TOTAL, (unsigned long)got_n);

    if (got_n == ONEXIT_TOTAL && g_oe_beg) {
        BYTE *seen = (BYTE *)calloc(ONEXIT_TOTAL, 1);
        int uniq = 0, bad = 0;
        for (size_t i = 0; i < got_n; i++) {
            uintptr_t v = (uintptr_t)g_oe_beg[i];
            if (v >= 0x10000u && ((v - 0x10000u) % 16u) == 0) {
                size_t idx = (v - 0x10000u) / 16u;
                if (idx < ONEXIT_TOTAL && !seen[idx]) { seen[idx] = 1; uniq++; continue; }
            }
            bad++;
        }
        CHECK(uniq == ONEXIT_TOTAL && bad == 0, "H13E-4-SIB unique slots: uniq=%d bad=%d", uniq, bad);
        free(seen);
    }
    if (g_oe_beg) HeapFree(GetProcessHeap(), 0, g_oe_beg);
    g_oe_beg = g_oe_end = NULL;

    /* 2b. Fault-safe probes, LastError preservation, and bounds/alignment validation */
    const DWORD LE = 0x12345678u;
    ONEXIT_FN dummy = (ONEXIT_FN)(uintptr_t)0x20000u;

    /* Read-only page for begin/end */
    void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(ro != NULL, "VirtualAlloc ro");
    if (ro) {
        DWORD old = 0;
        VirtualProtect(ro, 4096, PAGE_READONLY, &old);
        ONEXIT_FN **ro_beg = (ONEXIT_FN **)ro;
        ONEXIT_FN **ro_end = (ONEXIT_FN **)((char *)ro + sizeof(void *));
        SetLastError(LE);
        CHECK(g_pOnExit3(dummy, ro_beg, ro_end) == NULL && GetLastError() == LE,
              "H13E-4-SIB PAGE_READONLY begin/end -> NULL, LE preserved");
        VirtualFree(ro, 0, MEM_RELEASE);
    }

    /* Unmapped / NULL / half-NULL / inverted / misaligned begin/end */
    ONEXIT_FN *b = NULL, *e = NULL;
    SetLastError(LE);
    CHECK(g_pOnExit3(dummy, (ONEXIT_FN **)BAD_PTR, &e) == NULL && GetLastError() == LE,
          "H13E-4-SIB BAD_PTR begin -> NULL");
    CHECK(g_pOnExit3(dummy, &b, (ONEXIT_FN **)BAD_PTR) == NULL && GetLastError() == LE,
          "H13E-4-SIB BAD_PTR end -> NULL");
    CHECK(g_pOnExit3(NULL, &b, &e) == NULL, "H13E-4-SIB NULL fn -> NULL");

    b = NULL; e = (ONEXIT_FN *)(uintptr_t)0x1000u;
    CHECK(g_pOnExit3(dummy, &b, &e) == NULL, "H13E-4-SIB b==NULL,e!=NULL -> NULL");

    b = (ONEXIT_FN *)(uintptr_t)0x2000u; e = (ONEXIT_FN *)(uintptr_t)0x1000u;
    CHECK(g_pOnExit3(dummy, &b, &e) == NULL, "H13E-4-SIB end<begin -> NULL");

    b = (ONEXIT_FN *)(uintptr_t)0x2000u; e = (ONEXIT_FN *)((char *)b + 1);
    CHECK(g_pOnExit3(dummy, &b, &e) == NULL, "H13E-4-SIB misaligned end-begin -> NULL");
}

/* =========================================================================
 * 3. H12M-2-SIB1: mfreader create_reader CallRefs across SourceReader::open SEH unwind
 * ========================================================================= */
typedef struct {
    void **vtbl;
    LONG refs;
    LONG addref_calls;
    LONG rel_calls;
    LONG read_calls;
    int throw_on_addref;
    int throw_on_caps;
    int throw_on_read;
    const BYTE *data;
    ULONG data_len;
    ULONG pos;
} TestByteStream;

static HRESULT STDMETHODCALLTYPE tbs_qi(TestByteStream *s, REFIID iid, void **out)
{
    (void)s; (void)iid;
    if (out) *out = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE tbs_addref(TestByteStream *s)
{
    InterlockedIncrement(&s->addref_calls);
    if (s->throw_on_addref) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return (ULONG)InterlockedIncrement(&s->refs);
}
static ULONG STDMETHODCALLTYPE tbs_release(TestByteStream *s)
{
    InterlockedIncrement(&s->rel_calls);
    return (ULONG)InterlockedDecrement(&s->refs);
}
static HRESULT STDMETHODCALLTYPE tbs_get_caps(TestByteStream *s, DWORD *caps)
{
    if (s->throw_on_caps) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    if (caps) *caps = 5; /* READABLE | SEEKABLE */
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE tbs_get_len(TestByteStream *s, ULONGLONG *len)
{
    if (len) *len = s->data ? (ULONGLONG)s->data_len : 4096u;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE tbs_set_len(TestByteStream *s, ULONGLONG len) { (void)s; (void)len; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE tbs_get_pos(TestByteStream *s, ULONGLONG *pos) { if (pos) *pos = s->pos; return S_OK; }
static HRESULT STDMETHODCALLTYPE tbs_set_pos(TestByteStream *s, ULONGLONG pos) { s->pos = (ULONG)pos; return S_OK; }
static HRESULT STDMETHODCALLTYPE tbs_is_eos(TestByteStream *s, BOOL *eos)
{
    if (eos) *eos = (s->data && s->pos >= s->data_len) ? TRUE : FALSE;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE tbs_read(TestByteStream *s, BYTE *buf, ULONG cb, ULONG *got)
{
    InterlockedIncrement(&s->read_calls);
    if (s->throw_on_read) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    if (s->data) {
        ULONG rem = s->pos < s->data_len ? s->data_len - s->pos : 0;
        ULONG n = cb < rem ? cb : rem;
        if (n && buf) memcpy(buf, s->data + s->pos, n);
        s->pos += n;
        if (got) *got = n;
        return S_OK;
    }
    if (got) *got = 0;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE tbs_stub(void) { return E_NOTIMPL; }

static void *g_tbs_vtbl[18] = {
    (void *)tbs_qi, (void *)tbs_addref, (void *)tbs_release,
    (void *)tbs_get_caps, (void *)tbs_get_len, (void *)tbs_set_len,
    (void *)tbs_get_pos, (void *)tbs_set_pos, (void *)tbs_is_eos,
    (void *)tbs_read,
    (void *)tbs_stub, (void *)tbs_stub, (void *)tbs_stub, (void *)tbs_stub,
    (void *)tbs_stub, (void *)tbs_stub, (void *)tbs_stub, (void *)tbs_stub
};

typedef struct {
    void **vtbl;
    LONG refs;
    LONG addref_calls;
    LONG rel_calls;
    int throw_on_getunknown;
} TestAttrs;

static HRESULT STDMETHODCALLTYPE ta_qi(TestAttrs *a, REFIID iid, void **out) { (void)a; (void)iid; if (out) *out = NULL; return E_NOINTERFACE; }
static ULONG STDMETHODCALLTYPE ta_addref(TestAttrs *a) { InterlockedIncrement(&a->addref_calls); return (ULONG)InterlockedIncrement(&a->refs); }
static ULONG STDMETHODCALLTYPE ta_release(TestAttrs *a) { InterlockedIncrement(&a->rel_calls); return (ULONG)InterlockedDecrement(&a->refs); }
static HRESULT STDMETHODCALLTYPE ta_notfound(void) { return (HRESULT)0xC00D36E6u /* MF_E_ATTRIBUTENOTFOUND */; }
static HRESULT STDMETHODCALLTYPE ta_get_uint32(TestAttrs *a, REFGUID key, UINT32 *val)
{
    (void)a; (void)key; (void)val;
    return (HRESULT)0xC00D36E6u /* MF_E_ATTRIBUTENOTFOUND */;
}
static HRESULT STDMETHODCALLTYPE ta_get_unknown(TestAttrs *a, REFGUID key, REFIID riid, void **out)
{
    (void)key; (void)riid;
    if (out) *out = NULL;
    if (a->throw_on_getunknown) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return (HRESULT)0xC00D36E6u;
}
/* IMFAttributes: 0..2 IUnknown, 3..6 GetItem..Compare, 7 GetUINT32, 8..16 GetUINT64..GetAllocatedBlob, 17 GetUnknown, 18..32 */
static void *g_ta_vtbl[33] = {
    (void *)ta_qi, (void *)ta_addref, (void *)ta_release,
    (void *)ta_notfound, (void *)ta_notfound, (void *)ta_notfound, (void *)ta_notfound,
    (void *)ta_get_uint32,
    (void *)ta_notfound, (void *)ta_notfound, (void *)ta_notfound, (void *)ta_notfound,
    (void *)ta_notfound, (void *)ta_notfound, (void *)ta_notfound, (void *)ta_notfound,
    (void *)ta_notfound,
    (void *)ta_get_unknown,
    (void *)ta_notfound, (void *)ta_notfound, (void *)ta_notfound, (void *)ta_notfound,
    (void *)ta_notfound, (void *)ta_notfound, (void *)ta_notfound, (void *)ta_notfound,
    (void *)ta_notfound, (void *)ta_notfound, (void *)ta_notfound, (void *)ta_notfound,
    (void *)ta_notfound, (void *)ta_notfound, (void *)ta_notfound
};

typedef HRESULT (WINAPI *PFN_MFStartup)(ULONG, DWORD);
typedef HRESULT (WINAPI *PFN_MFShutdown)(void);
typedef HRESULT (WINAPI *PFN_MFCreateSRFromBS)(void *, void *, void **);
typedef HRESULT (WINAPI *PFN_MFCreateSRFromMS)(void *, void *, void **);
typedef HRESULT (WINAPI *PFN_MFCreateSourceResolver)(void **);
typedef HRESULT (WINAPI *PFN_SRCreateObjFromBS)(void *, void *, LPCWSTR, DWORD, void *, DWORD *, IUnknown **);

/* Minimal valid 48-byte 16-bit mono 8kHz PCM WAV (4 bytes of silence) */
static const BYTE g_min_wav[48] = {
    'R','I','F','F', 40,0,0,0, 'W','A','V','E',
    'f','m','t',' ', 16,0,0,0, 1,0, 1,0, 0x40,0x1f,0,0, 0x80,0x3e,0,0, 2,0, 16,0,
    'd','a','t','a', 4,0,0,0, 0,0,0,0
};

static void test_h12m2_wav_child(void)
{
    HMODULE mfp = LoadLibraryA("mfplat.dll");
    HMODULE mfrw = LoadLibraryA("mfreadwrite.dll");
    PFN_MFStartup pStartup = mfp ? (PFN_MFStartup)(void *)GetProcAddress(mfp, "MFStartup") : NULL;
    PFN_MFShutdown pShutdown = mfp ? (PFN_MFShutdown)(void *)GetProcAddress(mfp, "MFShutdown") : NULL;
    PFN_MFCreateSRFromBS pCreateBS = mfrw ? (PFN_MFCreateSRFromBS)(void *)GetProcAddress(mfrw, "MFCreateSourceReaderFromByteStream") : NULL;
    CHECK(pStartup && pShutdown && pCreateBS, "H12M-2-SIB1 wav-child MF entry points");
    if (!pStartup || !pShutdown || !pCreateBS) return;
    if (FAILED(pStartup(0x00020070u, 0))) { CHECK(0, "wav-child MFStartup"); return; }

    /* 3e. WavSourceReader::open bs->AddRef() SEH unwind under TITANIA_FFMPEG=0:
     * WavSourceReader reads the WAV BEFORE calling bs->AddRef(), so read_calls > 0 proves we
     * hit WavSourceReader::open (not FFmpeg SourceReader::open) and must NOT double-Release bs. */
    TestByteStream bs = { g_tbs_vtbl, 1, 0, 0, 0, 1, 0, 0, g_min_wav, (ULONG)sizeof(g_min_wav), 0 };
    void *reader = NULL;
    g_veh_code = 0;
    g_veh_armed = 1;
    if (setjmp(g_veh_jmp) == 0) {
        pCreateBS(&bs, NULL, &reader);
    }
    g_veh_armed = 0;
    CHECK(g_veh_code == TEST_SEH_CODE && bs.read_calls > 0 && bs.addref_calls == 1 &&
          bs.rel_calls == 0 && bs.refs == 1 && reader == NULL,
          "H12M-2-SIB1 WavSourceReader::open unwind in bs->AddRef: code=%#lx rd=%ld ar=%ld rel=%ld refs=%ld",
          (unsigned long)g_veh_code, (long)bs.read_calls, (long)bs.addref_calls, (long)bs.rel_calls, (long)bs.refs);

    pShutdown();
}

static void test_h12m2_sib1(void)
{
    HMODULE mfp = LoadLibraryA("mfplat.dll");
    HMODULE mfrw = LoadLibraryA("mfreadwrite.dll");
    PFN_MFStartup pStartup = mfp ? (PFN_MFStartup)(void *)GetProcAddress(mfp, "MFStartup") : NULL;
    PFN_MFShutdown pShutdown = mfp ? (PFN_MFShutdown)(void *)GetProcAddress(mfp, "MFShutdown") : NULL;
    PFN_MFCreateSRFromBS pCreateBS = mfrw ? (PFN_MFCreateSRFromBS)(void *)GetProcAddress(mfrw, "MFCreateSourceReaderFromByteStream") : NULL;
    PFN_MFCreateSRFromMS pCreateMS = mfrw ? (PFN_MFCreateSRFromMS)(void *)GetProcAddress(mfrw, "MFCreateSourceReaderFromMediaSource") : NULL;
    PFN_MFCreateSourceResolver pCreateRes = mfp ? (PFN_MFCreateSourceResolver)(void *)GetProcAddress(mfp, "MFCreateSourceResolver") : NULL;
    CHECK(pStartup && pShutdown && pCreateBS && pCreateMS && pCreateRes, "H12M-2-SIB1 MF entry points");
    if (!pStartup || !pShutdown || !pCreateBS || !pCreateMS || !pCreateRes) return;

    HRESULT hr = pStartup(0x00020070u, 0);
    CHECK(SUCCEEDED(hr), "H12M-2-SIB1 MFStartup: hr=%#lx", (unsigned long)hr);
    if (FAILED(hr)) return;

    /* 3a. SEH unwind inside bs->GetCapabilities / tt_av_open -> SourceReader & bs/attrs refs must not leak */
    {
        TestByteStream bs = { g_tbs_vtbl, 1, 0, 0, 0, 0, 1, 0, NULL, 0, 0 };
        TestAttrs ta = { g_ta_vtbl, 1, 0, 0, 0 };
        void *reader = NULL;
        g_veh_code = 0;
        g_veh_armed = 1;
        if (setjmp(g_veh_jmp) == 0) {
            pCreateBS(&bs, &ta, &reader);
        }
        g_veh_armed = 0;
        CHECK(g_veh_code == TEST_SEH_CODE && bs.addref_calls == 1 && bs.refs == 1 &&
              ta.addref_calls == 1 && ta.refs == 1 && reader == NULL,
              "H12M-2-SIB1 unwind in bs->GetCapabilities: code=%#lx bs(ar=%ld,rel=%ld,refs=%ld) ta(ar=%ld,rel=%ld,refs=%ld)",
              (unsigned long)g_veh_code, (long)bs.addref_calls, (long)bs.rel_calls, (long)bs.refs,
              (long)ta.addref_calls, (long)ta.rel_calls, (long)ta.refs);
    }

    /* 3b. SEH unwind inside bs->Read (deeper in avformat_open_input) */
    {
        TestByteStream bs = { g_tbs_vtbl, 1, 0, 0, 0, 0, 0, 1, NULL, 0, 0 };
        TestAttrs ta = { g_ta_vtbl, 1, 0, 0, 0 };
        void *reader = NULL;
        g_veh_code = 0;
        g_veh_armed = 1;
        if (setjmp(g_veh_jmp) == 0) {
            pCreateBS(&bs, &ta, &reader);
        }
        g_veh_armed = 0;
        CHECK(g_veh_code == TEST_SEH_CODE && bs.addref_calls == 1 && bs.refs == 1 &&
              ta.addref_calls == 1 && ta.refs == 1 && reader == NULL,
              "H12M-2-SIB1 unwind in bs->Read: code=%#lx bs(ar=%ld,rel=%ld,refs=%ld) ta(ar=%ld,rel=%ld,refs=%ld)",
              (unsigned long)g_veh_code, (long)bs.addref_calls, (long)bs.rel_calls, (long)bs.refs,
              (long)ta.addref_calls, (long)ta.rel_calls, (long)ta.refs);
    }

    /* 3c. SEH unwind inside bs->AddRef itself: must NOT double-Release bs, MUST release attrs */
    {
        TestByteStream bs = { g_tbs_vtbl, 1, 0, 0, 0, 1, 0, 0, NULL, 0, 0 };
        TestAttrs ta = { g_ta_vtbl, 1, 0, 0, 0 };
        void *reader = NULL;
        g_veh_code = 0;
        g_veh_armed = 1;
        if (setjmp(g_veh_jmp) == 0) {
            pCreateBS(&bs, &ta, &reader);
        }
        g_veh_armed = 0;
        CHECK(g_veh_code == TEST_SEH_CODE && bs.refs == 1 && bs.rel_calls == 0 &&
              ta.addref_calls == 1 && ta.refs == 1,
              "H12M-2-SIB1 unwind in bs->AddRef: code=%#lx bs(rel=%ld,refs=%ld) ta(refs=%ld)",
              (unsigned long)g_veh_code, (long)bs.rel_calls, (long)bs.refs, (long)ta.refs);
    }

    /* 3d. SEH unwind inside attrs->GetUnknown: attrs must not leak */
    {
        TestByteStream bs = { g_tbs_vtbl, 1, 0, 0, 0, 0, 0, 0, NULL, 0, 0 };
        TestAttrs ta = { g_ta_vtbl, 1, 0, 0, 1 };
        void *reader = NULL;
        g_veh_code = 0;
        g_veh_armed = 1;
        if (setjmp(g_veh_jmp) == 0) {
            pCreateBS(&bs, &ta, &reader);
        }
        g_veh_armed = 0;
        CHECK(g_veh_code == TEST_SEH_CODE && ta.addref_calls == 1 && ta.refs == 1 && bs.refs == 1,
              "H12M-2-SIB1 unwind in attrs->GetUnknown: code=%#lx ta(rel=%ld,refs=%ld) bs(refs=%ld)",
              (unsigned long)g_veh_code, (long)ta.rel_calls, (long)ta.refs, (long)bs.refs);
    }

    /* 3f. MFCreateSourceReaderFromMediaSource on Titania media source: url & bs must not leak on attrs SEH unwind */
    {
        void *sr = NULL;
        HRESULT rhr = pCreateRes(&sr);
        CHECK(SUCCEEDED(rhr) && sr != NULL, "H12M-2-SIB1 MFCreateSourceResolver: hr=%#lx", (unsigned long)rhr);
        if (sr) {
            TestByteStream bs = { g_tbs_vtbl, 1, 0, 0, 0, 0, 0, 0, g_min_wav, (ULONG)sizeof(g_min_wav), 0 };
            DWORD obj_type = 0;
            IUnknown *ms = NULL;
            PFN_SRCreateObjFromBS pFromBS = (PFN_SRCreateObjFromBS)SLOT(sr, 4);
            rhr = pFromBS(sr, &bs, L"test.wav", 1 /* MF_RESOLUTION_MEDIASOURCE */, NULL, &obj_type, &ms);
            CHECK(SUCCEEDED(rhr) && ms != NULL, "H12M-2-SIB1 CreateObjectFromByteStream(wav): hr=%#lx", (unsigned long)rhr);
            if (ms) {
                LONG refs_before = bs.refs;
                TestAttrs ta = { g_ta_vtbl, 1, 0, 0, 1 };
                void *reader = NULL;
                g_veh_code = 0;
                g_veh_armed = 1;
                if (setjmp(g_veh_jmp) == 0) {
                    pCreateMS(ms, &ta, &reader);
                }
                g_veh_armed = 0;
                CHECK(g_veh_code == TEST_SEH_CODE && bs.refs == refs_before && ta.addref_calls == 1 && ta.refs == 1 && reader == NULL,
                      "H12M-2-SIB1 MFCreateSourceReaderFromMediaSource unwind: code=%#lx bs_refs=%ld/%ld ta(ar=%ld,refs=%ld)",
                      (unsigned long)g_veh_code, (long)bs.refs, (long)refs_before, (long)ta.addref_calls, (long)ta.refs);
                REL(ms);
            }
            REL(sr);
            CHECK(bs.refs == 1, "H12M-2-SIB1 wav bs final refs=%ld", (long)bs.refs);
        }
    }

    pShutdown();
}

/* =========================================================================
 * 4. H13U-3-SIB: Factory::unlock_release_faces() & Device::atlas_reset() com_release_safe
 * ========================================================================= */
typedef struct {
    void **vtbl;
    LONG refs;
    LONG addref_calls;
    LONG rel_calls;
} CustomFontFace;

static HRESULT STDMETHODCALLTYPE cff_qi(CustomFontFace *f, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown)) { *out = f; InterlockedIncrement(&f->refs); return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE cff_addref(CustomFontFace *f)
{
    InterlockedIncrement(&f->addref_calls);
    return (ULONG)InterlockedIncrement(&f->refs);
}
static ULONG STDMETHODCALLTYPE cff_release(CustomFontFace *f)
{
    InterlockedIncrement(&f->rel_calls);
    return (ULONG)InterlockedDecrement(&f->refs);
}
static HRESULT STDMETHODCALLTYPE cff_stub(void) { return E_NOTIMPL; }
static void STDMETHODCALLTYPE cff_metrics(CustomFontFace *f, DWRITE_FONT_METRICS *m)
{
    (void)f;
    memset(m, 0, sizeof(*m));
    m->designUnitsPerEm = 1000;
    m->ascent = 800;
    m->descent = 200;
}
static HRESULT STDMETHODCALLTYPE cff_dgm(CustomFontFace *f, const UINT16 *g, UINT32 n, DWRITE_GLYPH_METRICS *m, BOOL sw)
{
    (void)f; (void)g; (void)sw;
    for (UINT32 i = 0; i < n; i++) {
        memset(&m[i], 0, sizeof(m[i]));
        m[i].advanceWidth = 500;
    }
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE cff_outline(CustomFontFace *f, FLOAT em, const UINT16 *g, const FLOAT *adv,
                                             const DWRITE_GLYPH_OFFSET *off, UINT32 n, BOOL sw, BOOL rtl,
                                             ID2D1SimplifiedGeometrySink *sink)
{
    (void)f; (void)em; (void)g; (void)adv; (void)off; (void)n; (void)sw; (void)rtl;
    if (sink) {
        D2D1_POINT_2F p0 = { 0.0f, 0.0f };
        D2D1_POINT_2F pts[2] = { { 10.0f, 0.0f }, { 10.0f, 10.0f } };
        ID2D1SimplifiedGeometrySink_BeginFigure(sink, p0, D2D1_FIGURE_BEGIN_FILLED);
        ID2D1SimplifiedGeometrySink_AddLines(sink, pts, 2);
        ID2D1SimplifiedGeometrySink_EndFigure(sink, D2D1_FIGURE_END_CLOSED);
    }
    return S_OK;
}
static void *g_cff_vtbl[18] = {
    (void *)cff_qi, (void *)cff_addref, (void *)cff_release,
    (void *)cff_stub, (void *)cff_stub, (void *)cff_stub, (void *)cff_stub, (void *)cff_stub,
    (void *)cff_metrics, (void *)cff_stub, (void *)cff_dgm,
    (void *)cff_stub, (void *)cff_stub, (void *)cff_stub, (void *)cff_outline,
    (void *)cff_stub, (void *)cff_stub, (void *)cff_stub
};

typedef void (WINAPI *pMtEnter)(void *);
typedef void (WINAPI *pMtLeave)(void *);
static DWORD WINAPI mt_probe_worker(LPVOID arg)
{
    void *mt = arg;
    ((pMtEnter)SLOT(mt, 4))(mt);
    ((pMtLeave)SLOT(mt, 5))(mt);
    return 1;
}
static int check_mt_unlocked(void *mt)
{
    HANDLE th = CreateThread(NULL, 0, mt_probe_worker, mt, 0, NULL);
    if (!th) return 0;
    DWORD w = WaitForSingleObject(th, 1500);
    DWORD code = 0;
    if (w == WAIT_OBJECT_0) GetExitCodeThread(th, &code);
    else TerminateThread(th, 0);
    CloseHandle(th);
    return w == WAIT_OBJECT_0 && code == 1;
}

typedef HRESULT (WINAPI *PFN_D2D1CreateFactory)(D2D1_FACTORY_TYPE, REFIID, const D2D1_FACTORY_OPTIONS *, void **);

static void test_h13u3_one_factory(PFN_D2D1CreateFactory pCreateFactory, D2D1_FACTORY_TYPE ftype, const char *label)
{
    ID2D1Factory1 *f1 = NULL;
    D2D1_FACTORY_OPTIONS opts = { D2D1_DEBUG_LEVEL_NONE };
    HRESULT hr = pCreateFactory(ftype, &IID_ID2D1Factory1_L, &opts, (void **)&f1);
    CHECK(SUCCEEDED(hr) && f1 != NULL, "H13U-3-SIB %s D2D1CreateFactory: hr=%#lx", label, (unsigned long)hr);
    if (!f1) return;

    void *mt = NULL;
    if (ftype == D2D1_FACTORY_TYPE_MULTI_THREADED)
        IUnknown_QueryInterface((IUnknown *)f1, &IID_ID2D1Multithread_L, &mt);

    ID3D11Device *d3d = NULL;
    ID3D11DeviceContext *d3dctx = NULL;
    IDXGIDevice *dxgi = NULL;
    HMODULE md3d = LoadLibraryA("d3d11.dll");
    typedef HRESULT (WINAPI *PFN_D3D11CreateDevice)(IDXGIAdapter *, D3D_DRIVER_TYPE, HMODULE, UINT,
                                                    const D3D_FEATURE_LEVEL *, UINT, UINT,
                                                    ID3D11Device **, D3D_FEATURE_LEVEL *, ID3D11DeviceContext **);
    PFN_D3D11CreateDevice pD3D11Create = md3d ? (PFN_D3D11CreateDevice)(void *)GetProcAddress(md3d, "D3D11CreateDevice") : NULL;
    D3D_FEATURE_LEVEL fl = D3D_FEATURE_LEVEL_11_0;
    hr = pD3D11Create ? pD3D11Create(NULL, D3D_DRIVER_TYPE_HARDWARE, NULL, D3D11_CREATE_DEVICE_BGRA_SUPPORT,
                                     &fl, 1, D3D11_SDK_VERSION, &d3d, NULL, &d3dctx) : E_FAIL;
    if (SUCCEEDED(hr) && d3d)
        hr = IUnknown_QueryInterface((IUnknown *)d3d, &IID_IDXGIDevice, (void **)&dxgi);
    CHECK(SUCCEEDED(hr) && dxgi != NULL, "H13U-3-SIB %s D3D11/DXGI setup: hr=%#lx", label, (unsigned long)hr);
    if (!dxgi) { REL(d3dctx); REL(d3d); REL(mt); REL(f1); return; }

    ID2D1Device *d2dev = NULL;
    ID2D1DeviceContext *dc = NULL;
    ID2D1Bitmap1 *bmp = NULL;
    ID2D1SolidColorBrush *brush = NULL;
    if (SUCCEEDED(ID2D1Factory1_CreateDevice(f1, dxgi, &d2dev)) && d2dev &&
        SUCCEEDED(ID2D1Device_CreateDeviceContext(d2dev, D2D1_DEVICE_CONTEXT_OPTIONS_NONE, &dc)) && dc) {
        D2D1_BITMAP_PROPERTIES1 bp = {};
        bp.pixelFormat.format = DXGI_FORMAT_B8G8R8A8_UNORM;
        bp.pixelFormat.alphaMode = D2D1_ALPHA_MODE_PREMULTIPLIED;
        bp.dpiX = 96.0f; bp.dpiY = 96.0f;
        bp.bitmapOptions = D2D1_BITMAP_OPTIONS_TARGET;
        D2D1_SIZE_U bsz = { 64, 64 };
        dc->lpVtbl->CreateBitmap(dc, bsz, NULL, 0, &bp, &bmp);
        D2D1_COLOR_F col = { 1.0f, 0.0f, 0.0f, 1.0f };
        ID2D1RenderTarget_CreateSolidColorBrush((ID2D1RenderTarget *)dc, &col, NULL, &brush);
    }
    CHECK(dc && bmp && brush, "H13U-3-SIB %s D2D1 DC setup", label);
    if (!dc || !bmp || !brush) {
        REL(brush); REL(bmp); REL(dc); REL(d2dev); REL(dxgi); REL(d3dctx); REL(d3d); REL(mt); REL(f1);
        return;
    }

    /* Two custom faces cached in Device::faces: one stays valid, one has its vtable clobbered before Device release */
    CustomFontFace ff_bad = { g_cff_vtbl, 1, 0, 0 };
    CustomFontFace ff_ok  = { g_cff_vtbl, 1, 0, 0 };
    UINT16 gi[1] = { 1 };
    D2D1_POINT_2F org = { 10.0f, 20.0f };
    DWRITE_GLYPH_RUN run_bad = { (IDWriteFontFace *)&ff_bad, 16.0f, 1, gi, NULL, NULL, FALSE, 0 };
    DWRITE_GLYPH_RUN run_ok  = { (IDWriteFontFace *)&ff_ok,  16.0f, 1, gi, NULL, NULL, FALSE, 0 };

    ID2D1DeviceContext_SetTarget(dc, (ID2D1Image *)bmp);
    ID2D1RenderTarget_BeginDraw((ID2D1RenderTarget *)dc);
    ID2D1RenderTarget_DrawGlyphRun((ID2D1RenderTarget *)dc, org, &run_bad, (ID2D1Brush *)brush, DWRITE_MEASURING_MODE_NATURAL);
    ID2D1RenderTarget_DrawGlyphRun((ID2D1RenderTarget *)dc, org, &run_ok,  (ID2D1Brush *)brush, DWRITE_MEASURING_MODE_NATURAL);
    hr = ID2D1RenderTarget_EndDraw((ID2D1RenderTarget *)dc, NULL, NULL);
    CHECK(hr == S_OK && ff_bad.refs >= 2 && ff_ok.refs >= 2,
          "H13U-3-SIB %s DrawGlyphRun cached faces: hr=%#lx bad_refs=%ld ok_refs=%ld",
          label, (unsigned long)hr, (long)ff_bad.refs, (long)ff_ok.refs);

    /* Clobber ff_bad's vtable to BAD_PTR before releasing Device ->
     * MT hits Factory::unlock_release_faces() (d2d1_internal.h:731),
     * ST hits Device::atlas_reset() (d2d1_internal.h:1047).
     * Golden bare p->Release() crashes with tt_host_fault_fatal; fixed com_release_safe skips safely. */
    ff_bad.vtbl = (void **)BAD_PTR;

    REL(brush);
    REL(bmp);
    REL(dc);
    REL(d2dev);

    CHECK(ff_ok.rel_calls >= 1 && ff_ok.refs == 1,
          "H13U-3-SIB %s valid face released cleanly after bad face skipped: rel=%ld refs=%ld",
          label, (long)ff_ok.rel_calls, (long)ff_ok.refs);
    if (mt) CHECK(check_mt_unlocked(mt), "H13U-3-SIB %s FLock unlocked after unlock_release_faces", label);

    REL(dxgi);
    REL(d3dctx);
    REL(d3d);
    REL(mt);
    REL(f1);
}

static void test_h13u3_sib(void)
{
    HMODULE d2d = LoadLibraryA("d2d1.dll");
    PFN_D2D1CreateFactory pCreate = d2d ? (PFN_D2D1CreateFactory)(void *)GetProcAddress(d2d, "D2D1CreateFactory") : NULL;
    CHECK(pCreate != NULL, "H13U-3-SIB D2D1CreateFactory lookup");
    if (!pCreate) return;
    test_h13u3_one_factory(pCreate, D2D1_FACTORY_TYPE_MULTI_THREADED, "MT");
    test_h13u3_one_factory(pCreate, D2D1_FACTORY_TYPE_SINGLE_THREADED, "ST");
}

int main(int argc, char **argv)
{
    const char *only = argc > 1 ? argv[1] : NULL;
    g_veh_tid = GetCurrentThreadId();
    PVOID vh = AddVectoredExceptionHandler(1, test_veh);

    if (only && !strcmp(only, "wav")) {
        test_h12m2_wav_child();
    } else {
        if (!only || !strcmp(only, "h13c3")) test_h13c3_sib();
        if (!only || !strcmp(only, "h13e4")) test_h13e4_sib();
        if (!only || !strcmp(only, "h12m2")) test_h12m2_sib1();
        if (!only || !strcmp(only, "h13u3")) test_h13u3_sib();
    }

    if (vh) RemoveVectoredExceptionHandler(vh);
    if (g_fail) {
        fprintf(stderr, "TEST_H13_SIB_PACK1_1440 FAILED (%d/%d failed)\n", g_fail, g_pass + g_fail);
        return 1;
    }
    printf("TEST_H13_SIB_PACK1_1440 OK (%d checks)\n", g_pass);
    return 0;
}
