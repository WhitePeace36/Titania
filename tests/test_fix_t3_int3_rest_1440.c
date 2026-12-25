/* Regression test for Tier 3 #8 (x64 DRAP epilogue suspend / test_int3_way_1440 raise),
 * H9A-12-REST (0-spill NtWait/ReleaseKeyedEvent, __C_specific_handler, RtlEncode/DecodeRemotePointer,
 * GetHandleInformation, CancelWaitableTimer), and H9G-2-P4-BLOBPART (D3DGetBlobPart/D3DSetBlobPart
 * guest pointer probing & *out untouched on failure). */
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { \
    int ok_ = !!(c); \
    if (!ok_) { printf("FAIL(%d): ", __LINE__); printf(__VA_ARGS__); printf("\n"); fails++; } \
} while (0)

#ifndef STATUS_SUCCESS
#define STATUS_SUCCESS ((NTSTATUS)0x00000000L)
#endif
#ifndef STATUS_TIMEOUT
#define STATUS_TIMEOUT ((NTSTATUS)0x00000102L)
#endif
#ifndef STATUS_DATATYPE_MISALIGNMENT
#define STATUS_DATATYPE_MISALIGNMENT ((NTSTATUS)0x80000002L)
#endif
#ifndef STATUS_ACCESS_VIOLATION
#define STATUS_ACCESS_VIOLATION ((NTSTATUS)0xC0000005L)
#endif
#ifndef STATUS_INVALID_HANDLE
#define STATUS_INVALID_HANDLE ((NTSTATUS)0xC0000008L)
#endif
#ifndef STATUS_ACCESS_DENIED
#define STATUS_ACCESS_DENIED ((NTSTATUS)0xC0000022L)
#endif
#ifndef STATUS_OBJECT_TYPE_MISMATCH
#define STATUS_OBJECT_TYPE_MISMATCH ((NTSTATUS)0xC0000024L)
#endif
#ifndef STATUS_INVALID_PARAMETER_1
#define STATUS_INVALID_PARAMETER_1 ((NTSTATUS)0xC00000EFL)
#endif

/* ================================================================
 * 1. H9G-2-P4-BLOBPART: D3DGetBlobPart / D3DSetBlobPart probes
 * ================================================================ */
typedef struct ID3DBlobVtbl_ {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void *  (WINAPI *GetBufferPointer)(void *);
    SIZE_T  (WINAPI *GetBufferSize)(void *);
} ID3DBlobVtbl_;
typedef struct { ID3DBlobVtbl_ *lpVtbl; } ID3DBlob_;

typedef HRESULT (WINAPI *D3DGetBlobPart_t)(const void *, SIZE_T, UINT, UINT, ID3DBlob_ **);
typedef HRESULT (WINAPI *D3DSetBlobPart_t)(const void *, SIZE_T, UINT, UINT, const void *, SIZE_T, ID3DBlob_ **);

static void wr32_le(unsigned char *p, uint32_t v)
{
    p[0] = (unsigned char)(v & 0xFFu);
    p[1] = (unsigned char)((v >> 8) & 0xFFu);
    p[2] = (unsigned char)((v >> 16) & 0xFFu);
    p[3] = (unsigned char)((v >> 24) & 0xFFu);
}

static size_t make_dxbc(unsigned char *buf, int with_shdr)
{
    uint32_t count = with_shdr ? 1u : 0u;
    uint32_t total = with_shdr ? (32u + 4u + 8u + 4u) : 32u;
    memset(buf, 0, total);
    wr32_le(buf + 0, 0x43425844u);  /* "DXBC" */
    wr32_le(buf + 20, 1u);          /* version 1 */
    wr32_le(buf + 24, total);
    wr32_le(buf + 28, count);
    if (with_shdr) {
        wr32_le(buf + 32, 36u);         /* chunk 0 offset */
        wr32_le(buf + 36, 0x52444853u); /* "SHDR" */
        wr32_le(buf + 40, 4u);          /* size 4 */
        wr32_le(buf + 44, 0u);
    }
    return total;
}

static void test_d3d_blob_part(void)
{
    HMODULE mod = LoadLibraryA("d3dcompiler_47.dll");
    CHECK(mod != NULL, "LoadLibraryA(d3dcompiler_47.dll) failed gle=%lu", GetLastError());
    if (!mod) return;
    D3DGetBlobPart_t get_part = (D3DGetBlobPart_t)(void *)GetProcAddress(mod, "D3DGetBlobPart");
    D3DSetBlobPart_t set_part = (D3DSetBlobPart_t)(void *)GetProcAddress(mod, "D3DSetBlobPart");
    CHECK(get_part != NULL && set_part != NULL, "D3DGetBlobPart/D3DSetBlobPart exports missing");
    if (!get_part || !set_part) { FreeLibrary(mod); return; }

    /* Reserve 2 pages: page 0 committed RW, page 1 PAGE_NOACCESS. */
    unsigned char *pages = (unsigned char *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(pages != NULL, "VirtualAlloc failed");
    if (!pages) { FreeLibrary(mod); return; }
    DWORD oldp = 0;
    CHECK(VirtualProtect(pages + 4096, 4096, PAGE_NOACCESS, &oldp), "VirtualProtect PAGE_NOACCESS failed");
    void *noacc = pages + 4096;

    const HRESULT HR_INVALIDCALL = (HRESULT)0x8876086CL;
    const UINT BLOB_PRIV = 10u;
    ID3DBlob_ *sentinel = (ID3DBlob_ *)(uintptr_t)0xDEADBEEFu;
    ID3DBlob_ *out = sentinel;

    /* 1. D3DGetBlobPart with unmapped/PAGE_NOACCESS d -> D3DERR_INVALIDCALL, *out untouched */
    HRESULT hr = get_part(noacc, 64, BLOB_PRIV, 0, &out);
    CHECK(hr == HR_INVALIDCALL && out == sentinel,
          "D3DGetBlobPart(noacc) hr=0x%08lx out=%p", (unsigned long)hr, (void *)out);

    /* 2. D3DGetBlobPart with valid 32-byte header at end of readable page claiming total=4096 crossing into noacc */
    unsigned char *tail_hdr = pages + 4096 - 32;
    memset(tail_hdr, 0, 32);
    wr32_le(tail_hdr + 0, 0x43425844u);
    wr32_le(tail_hdr + 20, 1u);
    wr32_le(tail_hdr + 24, 4096u);
    wr32_le(tail_hdr + 28, 1u);
    out = sentinel;
    hr = get_part(tail_hdr, 4096, BLOB_PRIV, 0, &out);
    CHECK(hr == HR_INVALIDCALL && out == sentinel,
          "D3DGetBlobPart(straddling noacc) hr=0x%08lx out=%p", (unsigned long)hr, (void *)out);

    /* 3. D3DGetBlobPart with PAGE_NOACCESS out -> D3DERR_INVALIDCALL */
    unsigned char dxbc[64];
    size_t dxbc_n = make_dxbc(dxbc, 1);
    hr = get_part(dxbc, dxbc_n, BLOB_PRIV, 0, (ID3DBlob_ **)noacc);
    CHECK(hr == HR_INVALIDCALL, "D3DGetBlobPart(noacc out) hr=0x%08lx", (unsigned long)hr);

    /* 4. D3DGetBlobPart with 0-chunk DXBC -> E_FAIL even with bad flags, *out untouched */
    unsigned char empty_dxbc[32];
    size_t empty_n = make_dxbc(empty_dxbc, 0);
    out = sentinel;
    hr = get_part(empty_dxbc, empty_n, 999, 1, &out);
    CHECK(hr == E_FAIL && out == sentinel,
          "D3DGetBlobPart(0-chunk) hr=0x%08lx out=%p", (unsigned long)hr, (void *)out);

    /* 5. D3DGetBlobPart on valid DXBC without PRIV -> E_FAIL, *out untouched */
    out = sentinel;
    hr = get_part(dxbc, dxbc_n, BLOB_PRIV, 0, &out);
    CHECK(hr == E_FAIL && out == sentinel,
          "D3DGetBlobPart(no PRIV) hr=0x%08lx out=%p", (unsigned long)hr, (void *)out);

    /* 6. D3DSetBlobPart with PAGE_NOACCESS d -> E_INVALIDARG, *out = NULL */
    out = sentinel;
    hr = set_part(noacc, 64, BLOB_PRIV, 0, "abc", 3, &out);
    CHECK(hr == E_INVALIDARG && out == NULL,
          "D3DSetBlobPart(noacc d) hr=0x%08lx out=%p", (unsigned long)hr, (void *)out);

    /* 7. D3DSetBlobPart with valid d, PAGE_NOACCESS data -> E_INVALIDARG, *out = NULL */
    out = sentinel;
    hr = set_part(dxbc, dxbc_n, BLOB_PRIV, 0, noacc, 32, &out);
    CHECK(hr == E_INVALIDARG && out == NULL,
          "D3DSetBlobPart(noacc data) hr=0x%08lx out=%p", (unsigned long)hr, (void *)out);

    /* 8. D3DSetBlobPart with PAGE_NOACCESS out -> E_INVALIDARG */
    hr = set_part(dxbc, dxbc_n, BLOB_PRIV, 0, "abc", 3, (ID3DBlob_ **)noacc);
    CHECK(hr == E_INVALIDARG, "D3DSetBlobPart(noacc out) hr=0x%08lx", (unsigned long)hr);

    /* 9. Round-trip D3DSetBlobPart -> D3DGetBlobPart -> replace with 0-byte PRIV */
    const char payload[] = "TitaniaPrivData!";
    ID3DBlob_ *with_priv = NULL;
    hr = set_part(dxbc, dxbc_n, BLOB_PRIV, 0, payload, sizeof(payload), &with_priv);
    CHECK(hr == S_OK && with_priv != NULL, "D3DSetBlobPart valid failed hr=0x%08lx", (unsigned long)hr);
    if (with_priv) {
        ID3DBlob_ *got = NULL;
        hr = get_part(with_priv->lpVtbl->GetBufferPointer(with_priv),
                      with_priv->lpVtbl->GetBufferSize(with_priv),
                      BLOB_PRIV, 0, &got);
        CHECK(hr == S_OK && got != NULL &&
              got->lpVtbl->GetBufferSize(got) == sizeof(payload) &&
              memcmp(got->lpVtbl->GetBufferPointer(got), payload, sizeof(payload)) == 0,
              "D3DGetBlobPart round-trip mismatch hr=0x%08lx", (unsigned long)hr);
        if (got) got->lpVtbl->Release(got);

        ID3DBlob_ *zero_priv = NULL;
        hr = set_part(with_priv->lpVtbl->GetBufferPointer(with_priv),
                      with_priv->lpVtbl->GetBufferSize(with_priv),
                      BLOB_PRIV, 0, NULL, 0, &zero_priv);
        CHECK(hr == S_OK && zero_priv != NULL, "D3DSetBlobPart empty PRIV failed hr=0x%08lx", (unsigned long)hr);
        if (zero_priv) {
            ID3DBlob_ *got0 = NULL;
            hr = get_part(zero_priv->lpVtbl->GetBufferPointer(zero_priv),
                          zero_priv->lpVtbl->GetBufferSize(zero_priv),
                          BLOB_PRIV, 0, &got0);
            CHECK(hr == S_OK && got0 != NULL && got0->lpVtbl->GetBufferSize(got0) == 0,
                  "D3DGetBlobPart empty PRIV failed hr=0x%08lx", (unsigned long)hr);
            if (got0) got0->lpVtbl->Release(got0);
            zero_priv->lpVtbl->Release(zero_priv);
        }
        with_priv->lpVtbl->Release(with_priv);
    }

    VirtualFree(pages, 0, MEM_RELEASE);
    FreeLibrary(mod);
}

/* ================================================================
 * 2. H9A-12-REST: NtWaitForKeyedEvent / NtReleaseKeyedEvent
 * ================================================================ */
typedef NTSTATUS (WINAPI *NtCreateKeyedEvent_t)(HANDLE *, ACCESS_MASK, void *, ULONG);
typedef NTSTATUS (WINAPI *NtWaitForKeyedEvent_t)(HANDLE, const void *, BOOLEAN, const LARGE_INTEGER *);
typedef NTSTATUS (WINAPI *NtReleaseKeyedEvent_t)(HANDLE, const void *, BOOLEAN, const LARGE_INTEGER *);

static NtWaitForKeyedEvent_t pNtWaitForKeyedEvent;
static NtReleaseKeyedEvent_t pNtReleaseKeyedEvent;

struct keyed_ctx {
    HANDLE h;
    const void *key;
    int iters;
    int releaser;
    LONG err;
};

static DWORD WINAPI keyed_worker(void *arg)
{
    struct keyed_ctx *c = (struct keyed_ctx *)arg;
    for (int i = 0; i < c->iters; i++) {
        NTSTATUS st = c->releaser
            ? pNtReleaseKeyedEvent(c->h, c->key, FALSE, NULL)
            : pNtWaitForKeyedEvent(c->h, c->key, FALSE, NULL);
        if (st != STATUS_SUCCESS) { InterlockedIncrement(&c->err); break; }
    }
    return 0;
}

static void test_keyed_event(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    NtCreateKeyedEvent_t pCreate = (NtCreateKeyedEvent_t)(void *)GetProcAddress(nt, "NtCreateKeyedEvent");
    pNtWaitForKeyedEvent = (NtWaitForKeyedEvent_t)(void *)GetProcAddress(nt, "NtWaitForKeyedEvent");
    pNtReleaseKeyedEvent = (NtReleaseKeyedEvent_t)(void *)GetProcAddress(nt, "NtReleaseKeyedEvent");
    CHECK(pCreate && pNtWaitForKeyedEvent && pNtReleaseKeyedEvent, "KeyedEvent exports missing");
    if (!pCreate || !pNtWaitForKeyedEvent || !pNtReleaseKeyedEvent) return;

    HANDLE ke = NULL;
    NTSTATUS st = pCreate(&ke, 0x001F0003u, NULL, 0);
    CHECK(st == STATUS_SUCCESS && ke != NULL, "NtCreateKeyedEvent st=0x%08lx", (unsigned long)st);

    /* Odd key precedence -> STATUS_INVALID_PARAMETER_1 */
    st = pNtWaitForKeyedEvent(ke, (const void *)(uintptr_t)0x11, FALSE, NULL);
    CHECK(st == STATUS_INVALID_PARAMETER_1, "odd key wait st=0x%08lx", (unsigned long)st);
    st = pNtReleaseKeyedEvent(ke, (const void *)(uintptr_t)0x13, FALSE, NULL);
    CHECK(st == STATUS_INVALID_PARAMETER_1, "odd key release st=0x%08lx", (unsigned long)st);

    /* Bad / misaligned timeout probe */
    void *noacc = VirtualAlloc(NULL, 4096, MEM_RESERVE, PAGE_NOACCESS);
    st = pNtWaitForKeyedEvent(ke, (const void *)(uintptr_t)0x100, FALSE, (const LARGE_INTEGER *)noacc);
    CHECK(st == STATUS_ACCESS_VIOLATION, "bad timeout st=0x%08lx", (unsigned long)st);
    char align_buf[16] = { 0 };
    st = pNtWaitForKeyedEvent(ke, (const void *)(uintptr_t)0x100, FALSE, (const LARGE_INTEGER *)(align_buf + 1));
    CHECK(st == STATUS_DATATYPE_MISALIGNMENT, "misaligned timeout st=0x%08lx", (unsigned long)st);
    VirtualFree(noacc, 0, MEM_RELEASE);

    /* Zero timeout with no peer -> STATUS_TIMEOUT */
    LARGE_INTEGER z = { { 0, 0 } };
    st = pNtWaitForKeyedEvent(ke, (const void *)(uintptr_t)0x200, FALSE, &z);
    CHECK(st == STATUS_TIMEOUT, "zero timeout wait st=0x%08lx", (unsigned long)st);
    st = pNtReleaseKeyedEvent(ke, (const void *)(uintptr_t)0x200, FALSE, &z);
    CHECK(st == STATUS_TIMEOUT, "zero timeout release st=0x%08lx", (unsigned long)st);

    /* Invalid handle & wrong object type & access denied */
    st = pNtWaitForKeyedEvent((HANDLE)(uintptr_t)0x123456, (const void *)(uintptr_t)0x200, FALSE, &z);
    CHECK(st == STATUS_INVALID_HANDLE, "invalid handle st=0x%08lx", (unsigned long)st);
    HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    st = pNtWaitForKeyedEvent(ev, (const void *)(uintptr_t)0x200, FALSE, &z);
    CHECK(st == STATUS_OBJECT_TYPE_MISMATCH, "event handle st=0x%08lx", (unsigned long)st);
    CloseHandle(ev);

    HANDLE ke_wait_only = NULL, ke_wake_only = NULL;
    CHECK(pCreate(&ke_wait_only, 1u /* KEYEDEVENT_WAIT */, NULL, 0) == STATUS_SUCCESS, "create wait_only");
    CHECK(pCreate(&ke_wake_only, 2u /* KEYEDEVENT_WAKE */, NULL, 0) == STATUS_SUCCESS, "create wake_only");
    st = pNtReleaseKeyedEvent(ke_wait_only, (const void *)(uintptr_t)0x200, FALSE, &z);
    CHECK(st == STATUS_ACCESS_DENIED, "wait_only release st=0x%08lx", (unsigned long)st);
    st = pNtWaitForKeyedEvent(ke_wake_only, (const void *)(uintptr_t)0x200, FALSE, &z);
    CHECK(st == STATUS_ACCESS_DENIED, "wake_only wait st=0x%08lx", (unsigned long)st);
    CloseHandle(ke_wait_only);
    CloseHandle(ke_wake_only);

    /* Multi-thread same-shard contention stress (4 pairs = 8 threads, explicit handle + global NULL handle) */
    for (int mode = 0; mode < 2; mode++) {
        HANDLE h = mode == 0 ? ke : NULL;
        HANDLE th[8];
        struct keyed_ctx ctx[8];
        for (int p = 0; p < 4; p++) {
            const void *k = (const void *)(uintptr_t)(0x4000u + (uintptr_t)p * (64u * 8u));
            ctx[2 * p]     = (struct keyed_ctx){ h, k, 200, 0, 0 };
            ctx[2 * p + 1] = (struct keyed_ctx){ h, k, 200, 1, 0 };
            th[2 * p]     = CreateThread(NULL, 0, keyed_worker, &ctx[2 * p], 0, NULL);
            th[2 * p + 1] = CreateThread(NULL, 0, keyed_worker, &ctx[2 * p + 1], 0, NULL);
        }
        DWORD w = WaitForMultipleObjects(8, th, TRUE, 3000);
        CHECK(w == WAIT_OBJECT_0, "keyed stress mode=%d wait=0x%lx", mode, (unsigned long)w);
        LONG errs = 0;
        for (int i = 0; i < 8; i++) { errs += ctx[i].err; CloseHandle(th[i]); }
        CHECK(errs == 0, "keyed stress mode=%d errs=%ld", mode, (long)errs);
    }

    CloseHandle(ke);
}

/* ================================================================
 * 3. H9A-12-REST: RtlEncodeRemotePointer / RtlDecodeRemotePointer
 * ================================================================ */
typedef HRESULT (WINAPI *RtlEncodeRemotePointer_t)(HANDLE, void *, void **);
typedef HRESULT (WINAPI *RtlDecodeRemotePointer_t)(HANDLE, void *, void **);

static void test_remote_pointer(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    RtlEncodeRemotePointer_t enc = (RtlEncodeRemotePointer_t)(void *)GetProcAddress(nt, "RtlEncodeRemotePointer");
    RtlDecodeRemotePointer_t dec = (RtlDecodeRemotePointer_t)(void *)GetProcAddress(nt, "RtlDecodeRemotePointer");
    CHECK(enc && dec, "RtlEncodeRemotePointer/RtlDecodeRemotePointer missing");
    if (!enc || !dec) return;

    void *samples[] = { NULL, (void *)(uintptr_t)0x12345678u, (void *)&samples, (void *)(uintptr_t)~(uintptr_t)0xFu };
    HANDLE real_self = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, GetCurrentProcessId());
    CHECK(real_self != NULL, "OpenProcess(self) failed gle=%lu", GetLastError());

    for (size_t i = 0; i < sizeof(samples) / sizeof(samples[0]); i++) {
        void *e1 = NULL, *e2 = NULL, *d1 = NULL, *d2 = NULL;
        void *e_ref = EncodePointer(samples[i]);
        HRESULT hr1 = enc(GetCurrentProcess(), samples[i], &e1);
        HRESULT hr2 = enc(real_self, samples[i], &e2);
        CHECK(hr1 == S_OK && hr2 == S_OK && e1 == e_ref && e2 == e_ref,
              "encode[%zu] hr1=0x%lx hr2=0x%lx e1=%p e2=%p ref=%p", i, (unsigned long)hr1, (unsigned long)hr2, e1, e2, e_ref);

        HRESULT hr3 = dec(GetCurrentProcess(), e1, &d1);
        HRESULT hr4 = dec(real_self, e2, &d2);
        CHECK(hr3 == S_OK && hr4 == S_OK && d1 == samples[i] && d2 == samples[i],
              "decode[%zu] hr3=0x%lx hr4=0x%lx d1=%p d2=%p want=%p", i, (unsigned long)hr3, (unsigned long)hr4, d1, d2, samples[i]);
    }
    CloseHandle(real_self);

    void *out = (void *)(uintptr_t)0xCAFEu;
    HRESULT hbad = enc((HANDLE)(uintptr_t)0x123456, (void *)0x42, &out);
    CHECK(hbad == (HRESULT)0xD0000008L, "bad handle enc hr=0x%08lx", (unsigned long)hbad);
    hbad = dec((HANDLE)(uintptr_t)0x123456, (void *)0x42, &out);
    CHECK(hbad == (HRESULT)0xD0000008L, "bad handle dec hr=0x%08lx", (unsigned long)hbad);
}

/* ================================================================
 * 4. H9A-12-REST: GetHandleInformation & CancelWaitableTimer
 * ================================================================ */
static volatile LONG apc_fired;
static VOID CALLBACK timer_apc_cb(LPVOID arg, DWORD lo, DWORD hi)
{
    (void)arg; (void)lo; (void)hi;
    InterlockedIncrement(&apc_fired);
}

static void test_handle_info_and_timer(void)
{
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(ev != NULL, "CreateEventW failed");
    DWORD fl = 0xDEADu;
    CHECK(GetHandleInformation(ev, &fl) && fl == 0, "default flags=%lu", (unsigned long)fl);
    CHECK(SetHandleInformation(ev, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT), "set INHERIT");
    CHECK(GetHandleInformation(ev, &fl) && fl == HANDLE_FLAG_INHERIT, "INHERIT flags=%lu", (unsigned long)fl);
    CHECK(SetHandleInformation(ev, HANDLE_FLAG_PROTECT_FROM_CLOSE, HANDLE_FLAG_PROTECT_FROM_CLOSE), "set PROTECT");
    CHECK(GetHandleInformation(ev, &fl) && fl == (HANDLE_FLAG_INHERIT | HANDLE_FLAG_PROTECT_FROM_CLOSE), "both flags=%lu", (unsigned long)fl);
    CHECK(SetHandleInformation(ev, HANDLE_FLAG_INHERIT | HANDLE_FLAG_PROTECT_FROM_CLOSE, 0), "clear flags");
    CHECK(GetHandleInformation(ev, &fl) && fl == 0, "cleared flags=%lu", (unsigned long)fl);

    /* Pseudo-handles -1/-2 -> TRUE & 0; token pseudo-handles -4..-6 -> FALSE + ERROR_INVALID_HANDLE */
    fl = 0xDEADu;
    CHECK(GetHandleInformation(GetCurrentProcess(), &fl) && fl == 0, "pseudo -1");
    fl = 0xDEADu;
    CHECK(GetHandleInformation(GetCurrentThread(), &fl) && fl == 0, "pseudo -2");
    SetLastError(0);
    CHECK(!GetHandleInformation((HANDLE)(LONG_PTR)-4, &fl) && GetLastError() == ERROR_INVALID_HANDLE, "pseudo -4 gle=%lu", GetLastError());
    SetLastError(0);
    CHECK(!GetHandleInformation(ev, NULL) && GetLastError() == ERROR_INVALID_HANDLE, "NULL out gle=%lu", GetLastError());
    SetLastError(0);
    CHECK(!GetHandleInformation((HANDLE)(uintptr_t)0x123456, &fl) && GetLastError() == ERROR_INVALID_HANDLE, "invalid h gle=%lu", GetLastError());

    /* CancelWaitableTimer: unlisted local timer */
    HANDLE tm = CreateWaitableTimerW(NULL, TRUE, NULL);
    CHECK(tm != NULL, "CreateWaitableTimerW failed");
    LARGE_INTEGER due;
    due.QuadPart = -50000000LL; /* 5s */
    CHECK(SetWaitableTimer(tm, &due, 0, NULL, NULL, FALSE), "SetWaitableTimer unlisted");
    CHECK(CancelWaitableTimer(tm), "CancelWaitableTimer unlisted");
    CHECK(WaitForSingleObject(tm, 0) == WAIT_TIMEOUT, "cancelled timer signaled");

    /* CancelWaitableTimer: listed timer (with APC) */
    apc_fired = 0;
    due.QuadPart = -500000LL; /* 50ms */
    CHECK(SetWaitableTimer(tm, &due, 0, timer_apc_cb, NULL, FALSE), "SetWaitableTimer APC");
    CHECK(CancelWaitableTimer(tm), "CancelWaitableTimer APC");
    CHECK(SleepEx(10, TRUE) == 0 && apc_fired == 0, "cancelled timer APC fired=%ld", (long)apc_fired);

    /* Restricted handle -> ERROR_ACCESS_DENIED; wrong type -> ERROR_INVALID_HANDLE */
    HANDLE tm_ro = NULL;
    CHECK(DuplicateHandle(GetCurrentProcess(), tm, GetCurrentProcess(), &tm_ro, SYNCHRONIZE, FALSE, 0), "DuplicateHandle SYNCHRONIZE");
    SetLastError(0);
    CHECK(!CancelWaitableTimer(tm_ro) && GetLastError() == ERROR_ACCESS_DENIED, "restricted timer gle=%lu", GetLastError());
    SetLastError(0);
    CHECK(!CancelWaitableTimer(ev) && GetLastError() == ERROR_INVALID_HANDLE, "event as timer gle=%lu", GetLastError());
    SetLastError(0);
    CHECK(!CancelWaitableTimer((HANDLE)(uintptr_t)0x123456) && GetLastError() == ERROR_INVALID_HANDLE, "invalid timer gle=%lu", GetLastError());

    CloseHandle(tm_ro);
    CloseHandle(tm);
    CloseHandle(ev);
}

/* ================================================================
 * 5. H9A-12-REST: __C_specific_handler (x64) XMM6-15 preservation & unwind
 * ================================================================ */
#ifdef _WIN64
static volatile int g_finally_ran;
static volatile int g_filter_ran;

__attribute__((used)) void seh_finally_cb(BOOLEAN abnormal, void *frame)
{
    (void)frame;
    if (abnormal) g_finally_ran++;
}

__attribute__((used)) LONG seh_filter_cb(EXCEPTION_POINTERS *ep, void *frame)
{
    (void)frame;
    g_filter_ran++;
    return ep->ExceptionRecord->ExceptionCode == 0xE0005678u ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH;
}

extern int seh_try_raise_xmm(const uint8_t *in_xmm, uint8_t *out_xmm);
__asm__(
    ".text\n"
    ".globl seh_try_raise_xmm\n"
    ".seh_proc seh_try_raise_xmm\n"
    "seh_try_raise_xmm:\n"
    "    push %rbp\n"
    "    .seh_pushreg %rbp\n"
    "    mov %rsp, %rbp\n"
    "    .seh_setframe %rbp, 0\n"
    "    sub $0x120, %rsp\n"
    "    .seh_stackalloc 0x120\n"
    "    .seh_handler __C_specific_handler, @except, @unwind\n"
    "    .seh_endprologue\n"
    "    mov %rdx, -0x10(%rbp)\n"
    "    .irp n,6,7,8,9,10,11,12,13,14,15\n"
    "    movups %xmm\\n, -0xb0+(\\n-6)*16(%rbp)\n"
    "    .endr\n"
    "    .irp n,6,7,8,9,10,11,12,13,14,15\n"
    "    movups (\\n-6)*16(%rcx), %xmm\\n\n"
    "    .endr\n"
    ".Lseh_try_beg:\n"
    "    mov $0xE0005678, %ecx\n"
    "    xor %edx, %edx\n"
    "    xor %r8d, %r8d\n"
    "    xor %r9d, %r9d\n"
    "    call RaiseException\n"
    "    nop\n"
    ".Lseh_try_end:\n"
    "    mov $0, %eax\n"
    "    jmp .Lseh_done\n"
    ".Lseh_catch:\n"
    "    mov -0x10(%rbp), %rdx\n"
    "    .irp n,6,7,8,9,10,11,12,13,14,15\n"
    "    movups %xmm\\n, (\\n-6)*16(%rdx)\n"
    "    .endr\n"
    "    mov $1, %eax\n"
    ".Lseh_done:\n"
    "    .irp n,6,7,8,9,10,11,12,13,14,15\n"
    "    movups -0xb0+(\\n-6)*16(%rbp), %xmm\\n\n"
    "    .endr\n"
    "    lea 0(%rbp), %rsp\n"
    "    pop %rbp\n"
    "    ret\n"
    "    .seh_handlerdata\n"
    "    .long 2\n"
    "    .rva .Lseh_try_beg, .Lseh_try_end, seh_finally_cb\n"
    "    .long 0\n"
    "    .rva .Lseh_try_beg, .Lseh_try_end, seh_filter_cb, .Lseh_catch\n"
    "    .text\n"
    "    .seh_endproc\n"
);

static void test_seh_specific_handler(void)
{
    uint8_t in_x[160], out_x[160];
    for (int i = 0; i < 160; i++) in_x[i] = (uint8_t)(0xA5u ^ (i * 13));
    memset(out_x, 0, sizeof(out_x));
    g_finally_ran = 0;
    g_filter_ran = 0;
    int caught = seh_try_raise_xmm(in_x, out_x);
    CHECK(caught == 1 && g_filter_ran == 1 && g_finally_ran == 1,
          "__C_specific_handler caught=%d filter=%d finally=%d", caught, g_filter_ran, g_finally_ran);
    CHECK(memcmp(in_x, out_x, sizeof(in_x)) == 0, "__C_specific_handler corrupted XMM6-15");
}
#endif

/* ================================================================
 * 6. Tier 3 #8: RaiseException + SuspendThread DRAP epilogue stop
 * ================================================================ */
static volatile LONG g_raise_stop, g_raise_hits;
static LONG CALLBACK raise_veh(EXCEPTION_POINTERS *e)
{
    if (e->ExceptionRecord->ExceptionCode == 0xE0004321u) {
        InterlockedIncrement(&g_raise_hits);
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}
static LONG CALLBACK idle_vch(EXCEPTION_POINTERS *e) { (void)e; return EXCEPTION_CONTINUE_SEARCH; }

static DWORD WINAPI raise_worker(void *arg)
{
    (void)arg;
    while (!g_raise_stop) RaiseException(0xE0004321u, 0, 0, NULL);
    return 0;
}

static void test_raise_suspend_drap(void)
{
    void *vh = AddVectoredExceptionHandler(1, raise_veh);
    for (int phase = 0; phase < 2; phase++) {
        void *ch = phase ? AddVectoredContinueHandler(1, idle_vch) : NULL;
        g_raise_stop = 0;
        g_raise_hits = 0;
        HANDLE t = CreateThread(NULL, 0, raise_worker, NULL, 0, NULL);
        while (g_raise_hits < 10) Sleep(0);
        LONG stops = 0, at_start = 0, failed = 0;
        ULONGLONG t0 = GetTickCount64();
        while (GetTickCount64() - t0 < 200) {
            CONTEXT c;
            memset(&c, 0, sizeof(c));
            c.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER;
            if (SuspendThread(t) != 0) failed++;
            if (!GetThreadContext(t, &c)) failed++;
#ifdef _WIN64
            if (c.Rip == (ULONG_PTR)raise_worker) at_start++;
#else
            if (c.Eip == (ULONG_PTR)raise_worker) at_start++;
#endif
            if (ResumeThread(t) != 1) failed++;
            stops++;
            for (int k = stops % 53; k > 0; k--) YieldProcessor();
        }
        g_raise_stop = 1;
        CHECK(WaitForSingleObject(t, 3000) == WAIT_OBJECT_0, "raise_worker exit phase=%d", phase);
        CloseHandle(t);
        if (ch) RemoveVectoredContinueHandler(ch);
        CHECK(stops > 50 && failed == 0 && at_start == 0,
              "raise suspend phase=%d stops=%ld failed=%ld at_start=%ld", phase, (long)stops, (long)failed, (long)at_start);
    }
    RemoveVectoredExceptionHandler(vh);
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    test_d3d_blob_part();
    test_keyed_event();
    test_remote_pointer();
    test_handle_info_and_timer();
#ifdef _WIN64
    test_seh_specific_handler();
#endif
    test_raise_suspend_drap();
    if (!fails) printf("TEST_FIX_T3_INT3_REST_1440 OK\n");
    return fails != 0;
}
