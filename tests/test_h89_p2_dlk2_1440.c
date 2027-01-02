/*
 * Focused dual-arch regression test for Bug Hunt 89 P2+P3 SEH-Unwind Container-Leak Batch:
 *   1. H89-DLK-10 (src/ntdll_rtl_ext.cpp): RtlQueryRegistryValues default-value QueryRoutine
 *      SEH unwind (REG_SZ, REG_EXPAND_SZ, REG_MULTI_SZ + long value name + RTL_QUERY_REGISTRY_DELETE).
 *   2. H89-DLK-08 (src/p4_com_classes.cpp): SpStreamObj::SetBaseStream throwing guest IStream::AddRef()
 *      with heap WAVEFORMATEX blob + recovery.
 *   3. H89-DLK-11 (src/p2_web_script_classes.cpp): ActiveScriptEngineObj::SetScriptState(INITIALIZED)
 *      throwing OnStateChange + throwing named-item IUnknown::Release().
 *   4. H89-DLK-09 (src/msxml.cpp): XSLT extension function (msx_com_ext_func) with long method name
 *      and multiple args across throwing IDispatch::GetIDsOfNames and Invoke.
 *   5. H89-DLK-07 (src/mfsession.cpp): IMFTopoLoader::Load throwing in MFT::GetInputAvailableType
 *      with mft_ins BoxVec + zero COM ref leak.
 *   6. H89-DLK-13 (src/ddraw.cpp): DirectDrawSurface7 destruction with throwing SetPrivateData
 *      IUnknown::Release() draining all remaining COM refs cleanly.
 */
#define CINTERFACE
#define COBJMACROS
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <initguid.h>
#include <objbase.h>
#include <oleauto.h>
#include <activscp.h>
#include <msxml6.h>
#include <ddraw.h>
#include <mmsystem.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_checks = 0;
static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __func__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
    } \
} while (0)

#ifdef __x86_64__
typedef struct { uint64_t lo, hi; } xmm128_t;
static const xmm128_t k_xmm_canary[10] = {
    { 0x1111111111111106ULL, 0xaaaaaaa000000006ULL },
    { 0x2222222222222207ULL, 0xbbbbbbb000000007ULL },
    { 0x3333333333333308ULL, 0xccccccc000000008ULL },
    { 0x4444444444444409ULL, 0xddddddd000000009ULL },
    { 0x555555555555550aULL, 0xeeeeeee00000000aULL },
    { 0x666666666666660bULL, 0xfffffff00000000bULL },
    { 0x777777777777770cULL, 0x123456700000000cULL },
    { 0x888888888888880dULL, 0x234567800000000dULL },
    { 0x999999999999990eULL, 0x345678900000000eULL },
    { 0x0a0a0a0a0a0a0a0fULL, 0x456789a00000000fULL },
};
static __attribute__((noinline)) void load_xmm_canary(xmm128_t *saved)
{
    __asm__ __volatile__(
        "movdqu %%xmm6,  0x00(%0)\n\t" "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t" "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t" "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t" "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t" "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"  "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"  "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t" "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t" "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t" "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(saved), "r"(k_xmm_canary) : "memory");
}
static __attribute__((noinline)) int check_and_restore_xmm(const xmm128_t *saved)
{
    xmm128_t cur[10];
    __asm__ __volatile__(
        "movdqu %%xmm6,  0x00(%0)\n\t" "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t" "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t" "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t" "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t" "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"  "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"  "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t" "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t" "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t" "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(cur), "r"(saved) : "memory");
    return memcmp(cur, k_xmm_canary, sizeof(cur)) == 0;
}
#define XMM_GUARD_BEGIN() do { xmm128_t _xmm_s[10]; load_xmm_canary(_xmm_s)
#define XMM_GUARD_END(tag) CHECK(check_and_restore_xmm(_xmm_s), "XMM6-15 clobbered in %s", tag); } while (0)
#else
#define XMM_GUARD_BEGIN() do {
#define XMM_GUARD_END(tag) } while (0)
#endif

#define EXC_H89_SEH 0xE0890002u
static jmp_buf g_seh_jb;
static volatile LONG g_seh_armed = 0;
static DWORD g_seh_tid = 0;

static LONG CALLBACK h89_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != EXC_H89_SEH) return EXCEPTION_CONTINUE_SEARCH;
    if (GetCurrentThreadId() != g_seh_tid) return EXCEPTION_CONTINUE_SEARCH;
    if (!InterlockedCompareExchange(&g_seh_armed, 0, 0)) return EXCEPTION_CONTINUE_SEARCH;
    longjmp(g_seh_jb, 1);
}

#define RUN_CATCH(caught_var, stmt) do { \
    caught_var = 0; \
    g_seh_tid = GetCurrentThreadId(); \
    if (!setjmp(g_seh_jb)) { \
        InterlockedExchange(&g_seh_armed, 1); \
        stmt; \
    } else { \
        caught_var = 1; \
    } \
    InterlockedExchange(&g_seh_armed, 0); \
} while (0)

static ULONG peek_refcount(IUnknown *u)
{
    u->lpVtbl->AddRef(u);
    return u->lpVtbl->Release(u);
}

/* =========================================================================
 * 1. H89-DLK-10: ntdll RtlQueryRegistryValues default-value QueryRoutine SEH
 * ========================================================================= */
typedef LONG NTSTATUS_T;
typedef NTSTATUS_T (WINAPI *pfn_RtlQueryRegistryRoutine)(
    const WCHAR *ValueName, ULONG ValueType, void *ValueData,
    ULONG ValueLength, void *Context, void *EntryContext);

typedef struct {
    pfn_RtlQueryRegistryRoutine QueryRoutine;
    ULONG Flags;
    const WCHAR *Name;
    void *EntryContext;
    ULONG DefaultType;
    void *DefaultData;
    ULONG DefaultLength;
} RTL_QREG_ENTRY;

typedef NTSTATUS_T (WINAPI *pfn_RtlQueryRegistryValues)(
    ULONG RelativeTo, const WCHAR *Path, RTL_QREG_ENTRY *QueryTable,
    void *Context, void *Environment);

#define RTL_REG_HANDLE_F   0x40000000u
#define RTL_QREG_NOEXPAND_F 0x00000010u
#define RTL_QREG_DELETE_F   0x00000040u

static int g_rtl_cb_hits = 0;
static int g_rtl_cb_throw = 0;

static NTSTATUS_T WINAPI rtl_qreg_cb(const WCHAR *name, ULONG type, void *data,
                                     ULONG len, void *ctx, void *ectx)
{
    (void)name; (void)type; (void)data; (void)len; (void)ctx; (void)ectx;
    g_rtl_cb_hits++;
    if (g_rtl_cb_throw)
        RaiseException(EXC_H89_SEH, 0, 0, NULL);
    return 0;
}

static void test_rtl_query_registry_seh(void)
{
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    pfn_RtlQueryRegistryValues pQuery = ntdll ? (pfn_RtlQueryRegistryValues)(void *)GetProcAddress(ntdll, "RtlQueryRegistryValues") : NULL;
    CHECK(pQuery != NULL, "RtlQueryRegistryValues resolved");
    if (!pQuery) return;

    HKEY hk = NULL;
    LONG rc = RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaTest_H89_DLK2",
                              0, NULL, REG_OPTION_VOLATILE, KEY_ALL_ACCESS, NULL, &hk, NULL);
    CHECK(rc == ERROR_SUCCESS && hk != NULL, "RegCreateKeyExW rc=%ld", rc);
    if (!hk) return;

    static const WCHAR kLongMissingName[] = L"MissingValueNameLongEnoughToForceHeapAllocation";
    static const WCHAR kDefSz[] = L"DefaultRegSzStringLongEnoughToExceedSsoBufferCapacity1234567890";
    static const WCHAR kDefExpandSz[] = L"%SYSTEMROOT%\\DefaultExpandSzStringLongEnoughToForceHeapAlloc1234567890";
    static const WCHAR kDefMultiSz[] =
        L"FirstMultiSzDefaultEntryLongEnoughForHeap\0"
        L"SecondMultiSzDefaultEntryLongEnoughForHeap\0"
        L"ThirdMultiSzDefaultEntryLongEnoughForHeap\0";

    for (int iter = 0; iter < 16; iter++) {
        int caught = 0;
        g_rtl_cb_throw = 1;

        /* REG_SZ default (DefaultLength=0 -> heap def_w + heap vname) */
        RTL_QREG_ENTRY tbl_sz[2];
        memset(tbl_sz, 0, sizeof(tbl_sz));
        tbl_sz[0].QueryRoutine = rtl_qreg_cb;
        tbl_sz[0].Name = kLongMissingName;
        tbl_sz[0].DefaultType = REG_SZ;
        tbl_sz[0].DefaultData = (void *)kDefSz;
        tbl_sz[0].DefaultLength = 0;
        RUN_CATCH(caught, pQuery(RTL_REG_HANDLE_F, (const WCHAR *)hk, tbl_sz, NULL, NULL));
        CHECK(caught == 1, "RtlQueryRegistryValues REG_SZ default SEH iter=%d", iter);

        /* REG_EXPAND_SZ default (DefaultLength=0 -> heap def_w + expand_reg_str + QueryRoutine) */
        RTL_QREG_ENTRY tbl_exp[2];
        memset(tbl_exp, 0, sizeof(tbl_exp));
        tbl_exp[0].QueryRoutine = rtl_qreg_cb;
        tbl_exp[0].Name = kLongMissingName;
        tbl_exp[0].DefaultType = REG_EXPAND_SZ;
        tbl_exp[0].DefaultData = (void *)kDefExpandSz;
        tbl_exp[0].DefaultLength = 0;
        RUN_CATCH(caught, pQuery(RTL_REG_HANDLE_F, (const WCHAR *)hk, tbl_exp, NULL, NULL));
        CHECK(caught == 1, "RtlQueryRegistryValues REG_EXPAND_SZ default SEH iter=%d", iter);

        /* REG_MULTI_SZ default expanded (DefaultLength=0 -> heap def_msz + multi-cb loop) */
        RTL_QREG_ENTRY tbl_msz[2];
        memset(tbl_msz, 0, sizeof(tbl_msz));
        tbl_msz[0].QueryRoutine = rtl_qreg_cb;
        tbl_msz[0].Name = kLongMissingName;
        tbl_msz[0].DefaultType = REG_MULTI_SZ;
        tbl_msz[0].DefaultData = (void *)kDefMultiSz;
        tbl_msz[0].DefaultLength = 0;
        RUN_CATCH(caught, pQuery(RTL_REG_HANDLE_F, (const WCHAR *)hk, tbl_msz, NULL, NULL));
        CHECK(caught == 1, "RtlQueryRegistryValues REG_MULTI_SZ expanded SEH iter=%d", iter);

        /* REG_MULTI_SZ default NOEXPAND */
        tbl_msz[0].Flags = RTL_QREG_NOEXPAND_F;
        RUN_CATCH(caught, pQuery(RTL_REG_HANDLE_F, (const WCHAR *)hk, tbl_msz, NULL, NULL));
        CHECK(caught == 1, "RtlQueryRegistryValues REG_MULTI_SZ NOEXPAND SEH iter=%d", iter);
    }

    /* Verify normal query + RTL_QUERY_REGISTRY_DELETE still works after scoping vname */
    static const WCHAR kDelValName[] = L"LongValueNameToDeleteViaRtlQueryRegistryValues";
    DWORD dw = 0x12345678u;
    rc = RegSetValueExW(hk, kDelValName, 0, REG_DWORD, (const BYTE *)&dw, sizeof(dw));
    CHECK(rc == ERROR_SUCCESS, "RegSetValueExW rc=%ld", rc);

    g_rtl_cb_throw = 0;
    g_rtl_cb_hits = 0;
    RTL_QREG_ENTRY tbl_del[2];
    memset(tbl_del, 0, sizeof(tbl_del));
    tbl_del[0].QueryRoutine = rtl_qreg_cb;
    tbl_del[0].Flags = RTL_QREG_DELETE_F;
    tbl_del[0].Name = kDelValName;
    NTSTATUS_T st = 0;
    XMM_GUARD_BEGIN();
    st = pQuery(RTL_REG_HANDLE_F, (const WCHAR *)hk, tbl_del, NULL, NULL);
    XMM_GUARD_END("RtlQueryRegistryValues DELETE");
    CHECK(st == 0 && g_rtl_cb_hits == 1, "RtlQueryRegistryValues DELETE st=0x%08lx hits=%d", (unsigned long)st, g_rtl_cb_hits);

    DWORD type = 0, out_dw = 0, cb = sizeof(out_dw);
    rc = RegQueryValueExW(hk, kDelValName, NULL, &type, (BYTE *)&out_dw, &cb);
    CHECK(rc == ERROR_FILE_NOT_FOUND, "deleted value gone rc=%ld", rc);

    RegCloseKey(hk);
    RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\TitaniaTest_H89_DLK2");
}

/* =========================================================================
 * 2. H89-DLK-08: SpStreamObj::SetBaseStream throwing guest IStream::AddRef()
 * ========================================================================= */
static const GUID kCLSID_SpStream = { 0x715D9C59, 0x4442, 0x11D2, { 0x96,0x05,0x00,0xC0,0x4F,0x8E,0xE6,0x28 } };
static const GUID kIID_ISpStream  = { 0x12E3CCA9, 0x7518, 0x44C5, { 0xA5,0xE7,0xBA,0x5A,0x79,0xCB,0x92,0x9E } };
static const GUID kSPDFID_WaveFormatEx = { 0xC31ADBAE, 0x527F, 0x4FF5, { 0xA2,0x30,0xF6,0x2B,0xB6,0x1F,0xF7,0x0C } };

typedef struct ISpStream_Min ISpStream_Min;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(ISpStream_Min *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(ISpStream_Min *);
    ULONG   (WINAPI *Release)(ISpStream_Min *);
    /* ISequentialStream + IStream (11 methods) */
    HRESULT (WINAPI *Read)(ISpStream_Min *, void *, ULONG, ULONG *);
    HRESULT (WINAPI *Write)(ISpStream_Min *, const void *, ULONG, ULONG *);
    HRESULT (WINAPI *Seek)(ISpStream_Min *, LARGE_INTEGER, DWORD, ULARGE_INTEGER *);
    HRESULT (WINAPI *SetSize)(ISpStream_Min *, ULARGE_INTEGER);
    HRESULT (WINAPI *CopyTo)(ISpStream_Min *, IStream *, ULARGE_INTEGER, ULARGE_INTEGER *, ULARGE_INTEGER *);
    HRESULT (WINAPI *Commit)(ISpStream_Min *, DWORD);
    HRESULT (WINAPI *Revert)(ISpStream_Min *);
    HRESULT (WINAPI *LockRegion)(ISpStream_Min *, ULARGE_INTEGER, ULARGE_INTEGER, DWORD);
    HRESULT (WINAPI *UnlockRegion)(ISpStream_Min *, ULARGE_INTEGER, ULARGE_INTEGER, DWORD);
    HRESULT (WINAPI *Stat)(ISpStream_Min *, STATSTG *, DWORD);
    HRESULT (WINAPI *Clone)(ISpStream_Min *, IStream **);
    /* ISpStreamFormat */
    HRESULT (WINAPI *GetFormat)(ISpStream_Min *, GUID *, WAVEFORMATEX **);
    /* ISpStream */
    HRESULT (WINAPI *SetBaseStream)(ISpStream_Min *, IStream *, const GUID *, const WAVEFORMATEX *);
    HRESULT (WINAPI *GetBaseStream)(ISpStream_Min *, IStream **);
    HRESULT (WINAPI *BindToFile)(ISpStream_Min *, const WCHAR *, DWORD, const GUID *, const WAVEFORMATEX *, ULONGLONG);
    HRESULT (WINAPI *Close)(ISpStream_Min *);
} ISpStream_MinVtbl;
struct ISpStream_Min { const ISpStream_MinVtbl *lpVtbl; };

typedef struct {
    IStream iface;
    LONG refs;
    int throw_on_addref;
} ThrowStream;

static HRESULT WINAPI ts_qi(IStream *s, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_ISequentialStream) || IsEqualIID(iid, &IID_IStream)) {
        *out = s;
        s->lpVtbl->AddRef(s);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ts_addref(IStream *s)
{
    ThrowStream *self = (ThrowStream *)s;
    if (self->throw_on_addref)
        RaiseException(EXC_H89_SEH, 0, 0, NULL);
    return (ULONG)InterlockedIncrement(&self->refs);
}
static ULONG WINAPI ts_release(IStream *s)
{
    ThrowStream *self = (ThrowStream *)s;
    return (ULONG)InterlockedDecrement(&self->refs);
}
static HRESULT WINAPI ts_read(IStream *s, void *pv, ULONG cb, ULONG *r) { (void)s; (void)pv; (void)cb; if (r) *r = 0; return S_FALSE; }
static HRESULT WINAPI ts_write(IStream *s, const void *pv, ULONG cb, ULONG *w) { (void)s; (void)pv; if (w) *w = cb; return S_OK; }
static HRESULT WINAPI ts_seek(IStream *s, LARGE_INTEGER d, DWORD o, ULARGE_INTEGER *n) { (void)s; (void)d; (void)o; if (n) n->QuadPart = 0; return S_OK; }
static HRESULT WINAPI ts_setsize(IStream *s, ULARGE_INTEGER sz) { (void)s; (void)sz; return S_OK; }
static HRESULT WINAPI ts_copyto(IStream *s, IStream *dst, ULARGE_INTEGER cb, ULARGE_INTEGER *r, ULARGE_INTEGER *w) { (void)s; (void)dst; (void)cb; (void)r; (void)w; return S_OK; }
static HRESULT WINAPI ts_commit(IStream *s, DWORD f) { (void)s; (void)f; return S_OK; }
static HRESULT WINAPI ts_revert(IStream *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI ts_lock(IStream *s, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD t) { (void)s; (void)o; (void)c; (void)t; return E_NOTIMPL; }
static HRESULT WINAPI ts_unlock(IStream *s, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD t) { (void)s; (void)o; (void)c; (void)t; return E_NOTIMPL; }
static HRESULT WINAPI ts_stat(IStream *s, STATSTG *st, DWORD f) { (void)s; (void)f; if (st) memset(st, 0, sizeof(*st)); return S_OK; }
static HRESULT WINAPI ts_clone(IStream *s, IStream **pp) { (void)s; if (pp) *pp = NULL; return E_NOTIMPL; }

static IStreamVtbl k_ts_vtbl = {
    ts_qi, ts_addref, ts_release,
    ts_read, ts_write, ts_seek, ts_setsize, ts_copyto,
    ts_commit, ts_revert, ts_lock, ts_unlock, ts_stat, ts_clone
};

static void test_spstream_setbasestream_seh(void)
{
    ISpStream_Min *sp = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_SpStream, NULL, CLSCTX_INPROC_SERVER, &kIID_ISpStream, (void **)&sp);
    CHECK(hr == S_OK && sp != NULL, "CoCreateInstance SpStream hr=0x%08lx", (unsigned long)hr);
    if (!sp) return;

    struct { WAVEFORMATEX wfx; BYTE extra[64]; } fmt;
    memset(&fmt, 0, sizeof(fmt));
    fmt.wfx.wFormatTag = WAVE_FORMAT_PCM;
    fmt.wfx.nChannels = 2;
    fmt.wfx.nSamplesPerSec = 44100;
    fmt.wfx.wBitsPerSample = 16;
    fmt.wfx.nBlockAlign = 4;
    fmt.wfx.nAvgBytesPerSec = 176400;
    fmt.wfx.cbSize = 64;
    for (int i = 0; i < 64; i++) fmt.extra[i] = (BYTE)(i + 1);

    ThrowStream ts;
    ts.iface.lpVtbl = &k_ts_vtbl;
    ts.refs = 1;
    ts.throw_on_addref = 1;

    for (int iter = 0; iter < 32; iter++) {
        int caught = 0;
        RUN_CATCH(caught, sp->lpVtbl->SetBaseStream(sp, &ts.iface, &kSPDFID_WaveFormatEx, &fmt.wfx));
        CHECK(caught == 1, "SpStream::SetBaseStream SEH caught iter=%d", iter);
    }
    CHECK(ts.refs == 1, "ThrowStream refs untouched after throwing AddRef: %ld", ts.refs);

    /* Disarm and verify SpStream is still cleanly uninitialized and usable */
    ts.throw_on_addref = 0;
    XMM_GUARD_BEGIN();
    hr = sp->lpVtbl->SetBaseStream(sp, &ts.iface, &kSPDFID_WaveFormatEx, &fmt.wfx);
    XMM_GUARD_END("SpStream::SetBaseStream");
    CHECK(hr == S_OK, "SpStream::SetBaseStream recovery hr=0x%08lx", (unsigned long)hr);
    CHECK(ts.refs == 2, "ThrowStream refs==2 after SetBaseStream: %ld", ts.refs);

    GUID got_fmt;
    WAVEFORMATEX *got_wfx = NULL;
    hr = sp->lpVtbl->GetFormat(sp, &got_fmt, &got_wfx);
    CHECK(hr == S_OK && got_wfx != NULL && got_wfx->cbSize == 64, "SpStream::GetFormat hr=0x%08lx", (unsigned long)hr);
    if (got_wfx) CoTaskMemFree(got_wfx);

    IStream *base = NULL;
    hr = sp->lpVtbl->GetBaseStream(sp, &base);
    CHECK(hr == S_OK && base == &ts.iface, "SpStream::GetBaseStream hr=0x%08lx", (unsigned long)hr);
    if (base) IStream_Release(base);

    sp->lpVtbl->Release(sp);
    CHECK(ts.refs == 1, "ThrowStream refs==1 after SpStream::Release: %ld", ts.refs);
}

/* =========================================================================
 * 3. H89-DLK-11: ActiveScript SetScriptState(INITIALIZED) SEH unwind
 * ========================================================================= */
static const GUID kCLSID_JScript = { 0xF414C260, 0x6AC0, 0x11CF, { 0xB6,0xD1,0x00,0xAA,0x00,0xBB,0xBB,0x58 } };

typedef struct {
    IDispatch iface;
    LONG refs;
    int throw_on_release;
} NamedItemObj;

static HRESULT WINAPI ni_qi(IDispatch *u, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IDispatch)) {
        *out = u; u->lpVtbl->AddRef(u); return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ni_addref(IDispatch *u) { return (ULONG)InterlockedIncrement(&((NamedItemObj *)u)->refs); }
static ULONG WINAPI ni_release(IDispatch *u)
{
    NamedItemObj *self = (NamedItemObj *)u;
    LONG r = InterlockedDecrement(&self->refs);
    if (self->throw_on_release) {
        self->throw_on_release = 0;
        RaiseException(EXC_H89_SEH, 0, 0, NULL);
    }
    return (ULONG)r;
}
static HRESULT WINAPI ni_gtic(IDispatch *d, UINT *c) { (void)d; if (c) *c = 0; return S_OK; }
static HRESULT WINAPI ni_gti(IDispatch *d, UINT i, LCID l, ITypeInfo **t) { (void)d; (void)i; (void)l; if (t) *t = NULL; return E_NOTIMPL; }
static HRESULT WINAPI ni_gidon(IDispatch *d, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *ids) { (void)d; (void)r; (void)n; (void)c; (void)l; (void)ids; return DISP_E_UNKNOWNNAME; }
static HRESULT WINAPI ni_invoke(IDispatch *d, DISPID id, REFIID r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *ae) { (void)d; (void)id; (void)r; (void)l; (void)f; (void)dp; (void)res; (void)ei; (void)ae; return DISP_E_MEMBERNOTFOUND; }
static IDispatchVtbl k_ni_vtbl = { ni_qi, ni_addref, ni_release, ni_gtic, ni_gti, ni_gidon, ni_invoke };

typedef struct {
    IActiveScriptSite iface;
    LONG refs;
    int throw_on_init_state;
    NamedItemObj *item1;
    NamedItemObj *item2;
    NamedItemObj *item_pers;
} ScriptSiteObj;

static HRESULT WINAPI ss_qi(IActiveScriptSite *s, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IActiveScriptSite)) {
        *out = s; s->lpVtbl->AddRef(s); return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ss_addref(IActiveScriptSite *s) { return (ULONG)InterlockedIncrement(&((ScriptSiteObj *)s)->refs); }
static ULONG WINAPI ss_release(IActiveScriptSite *s) { return (ULONG)InterlockedDecrement(&((ScriptSiteObj *)s)->refs); }
static HRESULT WINAPI ss_getlcid(IActiveScriptSite *s, LCID *l) { (void)s; if (l) *l = 0x0409; return S_OK; }
static HRESULT WINAPI ss_getiteminfo(IActiveScriptSite *s, LPCOLESTR name, DWORD mask, IUnknown **punk, ITypeInfo **pti)
{
    ScriptSiteObj *self = (ScriptSiteObj *)s;
    if (punk) *punk = NULL;
    if (pti) *pti = NULL;
    if (!(mask & SCRIPTINFO_IUNKNOWN) || !punk || !name) return TYPE_E_ELEMENTNOTFOUND;
    NamedItemObj *pick = NULL;
    if (wcscmp(name, L"item1") == 0) pick = self->item1;
    else if (wcscmp(name, L"item2") == 0) pick = self->item2;
    else if (wcscmp(name, L"itemP") == 0) pick = self->item_pers;
    if (!pick) return TYPE_E_ELEMENTNOTFOUND;
    pick->iface.lpVtbl->AddRef(&pick->iface);
    *punk = (IUnknown *)&pick->iface;
    return S_OK;
}
static HRESULT WINAPI ss_getdocver(IActiveScriptSite *s, BSTR *v) { (void)s; if (v) *v = NULL; return E_NOTIMPL; }
static HRESULT WINAPI ss_onterm(IActiveScriptSite *s, const VARIANT *r, const EXCEPINFO *e) { (void)s; (void)r; (void)e; return S_OK; }
static HRESULT WINAPI ss_onstate(IActiveScriptSite *s, SCRIPTSTATE st)
{
    ScriptSiteObj *self = (ScriptSiteObj *)s;
    if (self->throw_on_init_state && st == SCRIPTSTATE_INITIALIZED)
        RaiseException(EXC_H89_SEH, 0, 0, NULL);
    return S_OK;
}
static HRESULT WINAPI ss_onerr(IActiveScriptSite *s, IActiveScriptError *e) { (void)s; (void)e; return S_OK; }
static HRESULT WINAPI ss_onenter(IActiveScriptSite *s) { (void)s; return S_OK; }
static HRESULT WINAPI ss_onleave(IActiveScriptSite *s) { (void)s; return S_OK; }

static IActiveScriptSiteVtbl k_ss_vtbl = {
    ss_qi, ss_addref, ss_release,
    ss_getlcid, ss_getiteminfo, ss_getdocver,
    ss_onterm, ss_onstate, ss_onerr, ss_onenter, ss_onleave
};

static void test_activescript_setstate_seh(void)
{
    IActiveScript *as = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_JScript, NULL, CLSCTX_INPROC_SERVER, &IID_IActiveScript, (void **)&as);
    CHECK(hr == S_OK && as != NULL, "CoCreateInstance JScript hr=0x%08lx", (unsigned long)hr);
    if (!as) return;

    IActiveScriptParse *asp = NULL;
    hr = IActiveScript_QueryInterface(as, &IID_IActiveScriptParse, (void **)&asp);
    CHECK(hr == S_OK && asp != NULL, "QI IActiveScriptParse hr=0x%08lx", (unsigned long)hr);
    if (!asp) { IActiveScript_Release(as); return; }

    NamedItemObj n1 = { { &k_ni_vtbl }, 1, 0 };
    NamedItemObj n2 = { { &k_ni_vtbl }, 1, 0 };
    NamedItemObj np = { { &k_ni_vtbl }, 1, 0 };
    ScriptSiteObj site = { { &k_ss_vtbl }, 1, 0, &n1, &n2, &np };

    CHECK(IActiveScript_SetScriptSite(as, &site.iface) == S_OK, "SetScriptSite");
    CHECK(asp->lpVtbl->InitNew(asp) == S_OK, "InitNew");
    CHECK(IActiveScript_AddNamedItem(as, L"itemP", SCRIPTITEM_ISVISIBLE | SCRIPTITEM_ISPERSISTENT) == S_OK, "AddNamedItem itemP");

    /* Part A: OnStateChange(INITIALIZED) raises SEH across 16 cycles */
    for (int iter = 0; iter < 16; iter++) {
        CHECK(IActiveScript_AddNamedItem(as, L"item1", SCRIPTITEM_ISVISIBLE) == S_OK, "AddNamedItem item1");
        CHECK(IActiveScript_AddNamedItem(as, L"item2", SCRIPTITEM_ISVISIBLE) == S_OK, "AddNamedItem item2");
        CHECK(IActiveScript_SetScriptState(as, SCRIPTSTATE_CONNECTED) == S_OK, "SetScriptState CONNECTED");
        CHECK(asp->lpVtbl->ParseScriptText(asp, L"var _h89_a = item1, _h89_b = item2;", NULL, NULL, NULL, 0, 0, 0, NULL, NULL) == S_OK, "bind items");

        int caught = 0;
        site.throw_on_init_state = 1;
        RUN_CATCH(caught, IActiveScript_SetScriptState(as, SCRIPTSTATE_INITIALIZED));
        site.throw_on_init_state = 0;
        CHECK(caught == 1, "SetScriptState(INITIALIZED) OnStateChange SEH iter=%d", iter);
        CHECK(n1.refs == 1 && n2.refs == 1, "non-persistent named items released iter=%d (%ld,%ld)", iter, n1.refs, n2.refs);
    }

    /* Part B: throwing Release() on one dropped named item still releases the other via drop_refs */
    CHECK(IActiveScript_AddNamedItem(as, L"item1", SCRIPTITEM_ISVISIBLE) == S_OK, "AddNamedItem item1 B");
    CHECK(IActiveScript_AddNamedItem(as, L"item2", SCRIPTITEM_ISVISIBLE) == S_OK, "AddNamedItem item2 B");
    CHECK(IActiveScript_SetScriptState(as, SCRIPTSTATE_CONNECTED) == S_OK, "SetScriptState CONNECTED B");
    CHECK(asp->lpVtbl->ParseScriptText(asp, L"var _h89_c = item1, _h89_d = item2;", NULL, NULL, NULL, 0, 0, 0, NULL, NULL) == S_OK, "bind items B");
    CHECK(n1.refs >= 2 && n2.refs >= 2, "items bound before drop (%ld,%ld)", n1.refs, n2.refs);
    n1.throw_on_release = 1;
    n2.throw_on_release = 1;
    {
        int caught = 0;
        RUN_CATCH(caught, IActiveScript_SetScriptState(as, SCRIPTSTATE_INITIALIZED));
        CHECK(caught == 1, "SetScriptState(INITIALIZED) item Release SEH");
        CHECK(n1.refs == 1 && n2.refs == 1, "both dropped items released despite SEH (%ld,%ld)", n1.refs, n2.refs);
    }

    CHECK(IActiveScript_Close(as) == S_OK, "Close");
    asp->lpVtbl->Release(asp);
    IActiveScript_Release(as);
    CHECK(site.refs == 1 && np.refs == 1, "site/persistent item released (%ld,%ld)", site.refs, np.refs);
}

/* =========================================================================
 * 4. H89-DLK-09: MSXML XSLT extension function (msx_com_ext_func) SEH
 * ========================================================================= */
typedef struct {
    IDispatch iface;
    LONG refs;
    int mode; /* 0 = normal, 1 = throw GetIDsOfNames, 2 = throw Invoke */
} XsltExtDisp;

static HRESULT WINAPI xd_qi(IDispatch *d, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IDispatch)) {
        *out = d; d->lpVtbl->AddRef(d); return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI xd_addref(IDispatch *d) { return (ULONG)InterlockedIncrement(&((XsltExtDisp *)d)->refs); }
static ULONG WINAPI xd_release(IDispatch *d) { return (ULONG)InterlockedDecrement(&((XsltExtDisp *)d)->refs); }
static HRESULT WINAPI xd_gtic(IDispatch *d, UINT *c) { (void)d; if (c) *c = 0; return S_OK; }
static HRESULT WINAPI xd_gti(IDispatch *d, UINT i, LCID l, ITypeInfo **t) { (void)d; (void)i; (void)l; if (t) *t = NULL; return E_NOTIMPL; }
static HRESULT WINAPI xd_gidon(IDispatch *d, REFIID riid, LPOLESTR *names, UINT cnames, LCID lcid, DISPID *ids)
{
    XsltExtDisp *self = (XsltExtDisp *)d;
    (void)riid; (void)names; (void)cnames; (void)lcid;
    if (self->mode == 1) RaiseException(EXC_H89_SEH, 0, 0, NULL);
    if (ids && cnames > 0) ids[0] = 42;
    return S_OK;
}
static HRESULT WINAPI xd_invoke(IDispatch *d, DISPID id, REFIID riid, LCID lcid, WORD flags,
                                DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *ae)
{
    XsltExtDisp *self = (XsltExtDisp *)d;
    (void)id; (void)riid; (void)lcid; (void)flags; (void)dp; (void)ei; (void)ae;
    if (self->mode == 2) RaiseException(EXC_H89_SEH, 0, 0, NULL);
    if (res) {
        VariantInit(res);
        res->vt = VT_BSTR;
        res->bstrVal = SysAllocString(L"EXT_OK");
    }
    return S_OK;
}
static IDispatchVtbl k_xd_vtbl = { xd_qi, xd_addref, xd_release, xd_gtic, xd_gti, xd_gidon, xd_invoke };

static void test_msxml_xslt_ext_seh(void)
{
    IXMLDOMDocument2 *xml = NULL, *xsl = NULL;
    IXSLTemplate *tpl = NULL;
    IXSLProcessor *proc = NULL;
    if (CoCreateInstance(&CLSID_DOMDocument60, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLDOMDocument2, (void **)&xml) != S_OK ||
        CoCreateInstance(&CLSID_FreeThreadedDOMDocument60, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLDOMDocument2, (void **)&xsl) != S_OK ||
        CoCreateInstance(&CLSID_XSLTemplate60, NULL, CLSCTX_INPROC_SERVER, &IID_IXSLTemplate, (void **)&tpl) != S_OK) {
        CHECK(0, "MSXML6 CoCreateInstance failed");
        goto done;
    }

    VARIANT_BOOL ok = VARIANT_FALSE;
    BSTR bxml = SysAllocString(L"<root><v>hello</v></root>");
    CHECK(IXMLDOMDocument2_loadXML(xml, bxml, &ok) == S_OK && ok == VARIANT_TRUE, "load xml");
    SysFreeString(bxml);

    BSTR bxsl = SysAllocString(
        L"<xsl:stylesheet version='1.0' xmlns:xsl='http://www.w3.org/1999/XSL/Transform' xmlns:ext='urn:h89-ext'>"
        L"<xsl:output omit-xml-declaration='yes'/>"
        L"<xsl:template match='/'><out>"
        L"<xsl:value-of select=\"ext:veryLongCustomExtensionMethodNameForHeapAlloc(/root/v, 123, true())\"/>"
        L"</out></xsl:template></xsl:stylesheet>");
    CHECK(IXMLDOMDocument2_loadXML(xsl, bxsl, &ok) == S_OK && ok == VARIANT_TRUE, "load xsl");
    SysFreeString(bxsl);

    HRESULT shr = IXSLTemplate_putref_stylesheet(tpl, (IXMLDOMNode *)xsl);
#ifndef __x86_64__
    if (shr == E_NOTIMPL) goto done; /* no 32-bit libxslt on i386 */
#endif
    CHECK(shr == S_OK, "putref_stylesheet hr=0x%08lx", (unsigned long)shr);
    CHECK(IXSLTemplate_createProcessor(tpl, &proc) == S_OK && proc != NULL, "createProcessor");
    if (!proc) goto done;

    XsltExtDisp disp = { { &k_xd_vtbl }, 1, 0 };
    BSTR uri = SysAllocString(L"urn:h89-ext");
    CHECK(IXSLProcessor_addObject(proc, &disp.iface, uri) == S_OK, "addObject");
    SysFreeString(uri);

    VARIANT iv;
    VariantInit(&iv);
    iv.vt = VT_UNKNOWN;
    iv.punkVal = (IUnknown *)xml;
    CHECK(IXSLProcessor_put_input(proc, iv) == S_OK, "put_input");

    for (int iter = 0; iter < 16; iter++) {
        int caught = 0;
        VARIANT_BOOL tok = VARIANT_FALSE;
        disp.mode = 1;
        RUN_CATCH(caught, IXSLProcessor_transform(proc, &tok));
        CHECK(caught == 1, "xslt ext GetIDsOfNames SEH iter=%d", iter);

        disp.mode = 2;
        RUN_CATCH(caught, IXSLProcessor_transform(proc, &tok));
        CHECK(caught == 1, "xslt ext Invoke SEH iter=%d", iter);
    }

    /* Normal transform succeeds cleanly */
    disp.mode = 0;
    VARIANT_BOOL tok = VARIANT_FALSE;
    CHECK(IXSLProcessor_transform(proc, &tok) == S_OK && tok == VARIANT_TRUE, "xslt ext normal transform");
    VARIANT outv;
    VariantInit(&outv);
    CHECK(IXSLProcessor_get_output(proc, &outv) == S_OK && outv.vt == VT_BSTR &&
          outv.bstrVal && wcsstr(outv.bstrVal, L"EXT_OK") != NULL, "xslt ext output");
    VariantClear(&outv);

    IXSLProcessor_Release(proc);
    proc = NULL;
    CHECK(disp.refs == 1, "XsltExtDisp refs==1 after proc release: %ld", disp.refs);

done:
    if (proc) IXSLProcessor_Release(proc);
    if (tpl) IXSLTemplate_Release(tpl);
    if (xsl) IXMLDOMDocument2_Release(xsl);
    if (xml) IXMLDOMDocument2_Release(xml);
}

/* =========================================================================
 * 5. H89-DLK-07: mfsession TopoLoader::Load MFT GetInputAvailableType SEH
 * ========================================================================= */
static const GUID kIID_IMFTransform = { 0xBF94C121, 0x5B05, 0x4E6F, { 0x80,0x00,0xBA,0x59,0x89,0x61,0x41,0x4D } };
static const GUID kMF_MT_MAJOR_TYPE = { 0x48EBA18E, 0xF8C9, 0x4687, { 0xBF,0x11,0x0A,0x74,0xC9,0xF9,0x6A,0x8F } };
static const GUID kMF_MT_SUBTYPE    = { 0xF7E34C9A, 0x42E8, 0x4714, { 0xB7,0x4B,0xCB,0x29,0xD7,0x2C,0x35,0xE5 } };
static const GUID kMFMediaType_Video = { 0x73646976, 0x0000, 0x0010, { 0x80,0x00,0x00,0xAA,0x00,0x38,0x9B,0x71 } };
static const GUID kMFVideoFormat_RGB32 = { 22, 0x0000, 0x0010, { 0x80,0x00,0x00,0xAA,0x00,0x38,0x9B,0x71 } };
static const GUID kMF_TOPONODE_PRESENTATION_DESCRIPTOR = { 0x835C58ED, 0xE075, 0x4BC7, { 0xBC,0xBA,0x4D,0xE0,0x00,0xDF,0x9A,0xE6 } };
static const GUID kMF_TOPONODE_STREAM_DESCRIPTOR       = { 0x835C58EE, 0xE075, 0x4BC7, { 0xBC,0xBA,0x4D,0xE0,0x00,0xDF,0x9A,0xE6 } };

typedef struct MftMin MftMin;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(MftMin *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(MftMin *);
    ULONG   (WINAPI *Release)(MftMin *);
    HRESULT (WINAPI *GetStreamLimits)(MftMin *, DWORD *, DWORD *, DWORD *, DWORD *);
    HRESULT (WINAPI *GetStreamCount)(MftMin *, DWORD *, DWORD *);
    HRESULT (WINAPI *GetStreamIDs)(MftMin *, DWORD, DWORD *, DWORD, DWORD *);
    HRESULT (WINAPI *GetInputStreamInfo)(MftMin *, DWORD, void *);
    HRESULT (WINAPI *GetOutputStreamInfo)(MftMin *, DWORD, void *);
    HRESULT (WINAPI *GetAttributes)(MftMin *, void **);
    HRESULT (WINAPI *GetInputStreamAttributes)(MftMin *, DWORD, void **);
    HRESULT (WINAPI *GetOutputStreamAttributes)(MftMin *, DWORD, void **);
    HRESULT (WINAPI *DeleteInputStream)(MftMin *, DWORD);
    HRESULT (WINAPI *AddInputStreams)(MftMin *, DWORD, DWORD *);
    HRESULT (WINAPI *GetInputAvailableType)(MftMin *, DWORD, DWORD, IUnknown **);
    HRESULT (WINAPI *GetOutputAvailableType)(MftMin *, DWORD, DWORD, IUnknown **);
    HRESULT (WINAPI *SetInputType)(MftMin *, DWORD, IUnknown *, DWORD);
    HRESULT (WINAPI *SetOutputType)(MftMin *, DWORD, IUnknown *, DWORD);
    HRESULT (WINAPI *GetInputCurrentType)(MftMin *, DWORD, IUnknown **);
    HRESULT (WINAPI *GetOutputCurrentType)(MftMin *, DWORD, IUnknown **);
    HRESULT (WINAPI *GetInputStatus)(MftMin *, DWORD, DWORD *);
    HRESULT (WINAPI *GetOutputStatus)(MftMin *, DWORD *);
    HRESULT (WINAPI *SetOutputBounds)(MftMin *, LONGLONG, LONGLONG);
    HRESULT (WINAPI *ProcessEvent)(MftMin *, DWORD, IUnknown *);
    HRESULT (WINAPI *ProcessMessage)(MftMin *, DWORD, ULONG_PTR);
    HRESULT (WINAPI *ProcessInput)(MftMin *, DWORD, IUnknown *, DWORD);
    HRESULT (WINAPI *ProcessOutput)(MftMin *, DWORD, DWORD, void *, DWORD *);
} MftMinVtbl;
struct MftMin { const MftMinVtbl *lpVtbl; LONG refs; IUnknown *avail_mt; };

static HRESULT WINAPI mft_qi(MftMin *m, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &kIID_IMFTransform)) {
        *out = m; m->lpVtbl->AddRef(m); return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mft_addref(MftMin *m) { return (ULONG)InterlockedIncrement(&m->refs); }
static ULONG WINAPI mft_release(MftMin *m) { return (ULONG)InterlockedDecrement(&m->refs); }
static HRESULT WINAPI mft_gsl(MftMin *m, DWORD *a, DWORD *b, DWORD *c, DWORD *d) { (void)m; *a = 1; *b = 1; *c = 1; *d = 1; return S_OK; }
static HRESULT WINAPI mft_gsc(MftMin *m, DWORD *i, DWORD *o) { (void)m; *i = 1; *o = 1; return S_OK; }
static HRESULT WINAPI mft_gsi(MftMin *m, DWORD a, DWORD *b, DWORD c, DWORD *d) { (void)m; (void)a; (void)b; (void)c; (void)d; return E_NOTIMPL; }
static HRESULT WINAPI mft_gisi(MftMin *m, DWORD id, void *info) { (void)m; (void)id; (void)info; return E_NOTIMPL; }
static HRESULT WINAPI mft_gosi(MftMin *m, DWORD id, void *info) { (void)m; (void)id; (void)info; return E_NOTIMPL; }
static HRESULT WINAPI mft_ga(MftMin *m, void **pp) { (void)m; if (pp) *pp = NULL; return E_NOTIMPL; }
static HRESULT WINAPI mft_gisa(MftMin *m, DWORD id, void **pp) { (void)m; (void)id; if (pp) *pp = NULL; return E_NOTIMPL; }
static HRESULT WINAPI mft_gosa(MftMin *m, DWORD id, void **pp) { (void)m; (void)id; if (pp) *pp = NULL; return E_NOTIMPL; }
static HRESULT WINAPI mft_dis(MftMin *m, DWORD id) { (void)m; (void)id; return E_NOTIMPL; }
static HRESULT WINAPI mft_ais(MftMin *m, DWORD c, DWORD *ids) { (void)m; (void)c; (void)ids; return E_NOTIMPL; }
static HRESULT WINAPI mft_giat(MftMin *m, DWORD id, DWORD idx, IUnknown **pp)
{
    (void)id;
    if (idx < 2 && m->avail_mt && pp) {
        m->avail_mt->lpVtbl->AddRef(m->avail_mt);
        *pp = m->avail_mt;
        return S_OK;
    }
    RaiseException(EXC_H89_SEH, 0, 0, NULL);
    return E_FAIL;
}
static HRESULT WINAPI mft_goat(MftMin *m, DWORD id, DWORD idx, IUnknown **pp) { (void)m; (void)id; (void)idx; if (pp) *pp = NULL; return E_NOTIMPL; }
static HRESULT WINAPI mft_sit(MftMin *m, DWORD id, IUnknown *mt, DWORD fl) { (void)m; (void)id; (void)mt; (void)fl; return (HRESULT)0xC00D36B4u; /* MF_E_INVALIDMEDIATYPE */ }
static HRESULT WINAPI mft_sot(MftMin *m, DWORD id, IUnknown *mt, DWORD fl) { (void)m; (void)id; (void)mt; (void)fl; return E_NOTIMPL; }
static HRESULT WINAPI mft_gict(MftMin *m, DWORD id, IUnknown **pp) { (void)m; (void)id; if (pp) *pp = NULL; return (HRESULT)0xC00D6D60u; }
static HRESULT WINAPI mft_goct(MftMin *m, DWORD id, IUnknown **pp) { (void)m; (void)id; if (pp) *pp = NULL; return (HRESULT)0xC00D6D60u; }
static HRESULT WINAPI mft_gis(MftMin *m, DWORD id, DWORD *fl) { (void)m; (void)id; if (fl) *fl = 0; return S_OK; }
static HRESULT WINAPI mft_gos(MftMin *m, DWORD *fl) { (void)m; if (fl) *fl = 0; return S_OK; }
static HRESULT WINAPI mft_sob(MftMin *m, LONGLONG a, LONGLONG b) { (void)m; (void)a; (void)b; return S_OK; }
static HRESULT WINAPI mft_pe(MftMin *m, DWORD id, IUnknown *ev) { (void)m; (void)id; (void)ev; return S_OK; }
static HRESULT WINAPI mft_pm(MftMin *m, DWORD msg, ULONG_PTR p) { (void)m; (void)msg; (void)p; return S_OK; }
static HRESULT WINAPI mft_pi(MftMin *m, DWORD id, IUnknown *s, DWORD fl) { (void)m; (void)id; (void)s; (void)fl; return S_OK; }
static HRESULT WINAPI mft_po(MftMin *m, DWORD fl, DWORD c, void *b, DWORD *st) { (void)m; (void)fl; (void)c; (void)b; (void)st; return S_OK; }

static const MftMinVtbl k_mft_vtbl = {
    mft_qi, mft_addref, mft_release,
    mft_gsl, mft_gsc, mft_gsi, mft_gisi, mft_gosi,
    mft_ga, mft_gisa, mft_gosa, mft_dis, mft_ais,
    mft_giat, mft_goat, mft_sit, mft_sot, mft_gict, mft_goct,
    mft_gis, mft_gos, mft_sob, mft_pe, mft_pm, mft_pi, mft_po
};

/* Minimal COM vtable dispatch helpers for IMFAttributes / IMFTopologyNode / IMFTopology / IMFTopoLoader */
typedef HRESULT (WINAPI *pfn_MFStartup)(ULONG, DWORD);
typedef HRESULT (WINAPI *pfn_MFShutdown)(void);
typedef HRESULT (WINAPI *pfn_MFCreateMediaType)(IUnknown **);
typedef HRESULT (WINAPI *pfn_MFCreateStreamDescriptor)(DWORD, DWORD, IUnknown **, IUnknown **);
typedef HRESULT (WINAPI *pfn_MFCreatePresentationDescriptor)(DWORD, IUnknown **, IUnknown **);
typedef HRESULT (WINAPI *pfn_MFCreateTopology)(IUnknown **);
typedef HRESULT (WINAPI *pfn_MFCreateTopologyNode)(DWORD, IUnknown **);
typedef HRESULT (WINAPI *pfn_MFCreateTopoLoader)(IUnknown **);

static HRESULT attr_set_guid(IUnknown *obj, const GUID *key, const GUID *val)
{
    typedef HRESULT (WINAPI *fn_t)(IUnknown *, const GUID *, const GUID *);
    void **vt = *(void ***)obj;
    return ((fn_t)vt[24])(obj, key, val); /* IMFAttributes::SetGUID = slot 24 */
}
static HRESULT attr_set_unk(IUnknown *obj, const GUID *key, IUnknown *val)
{
    typedef HRESULT (WINAPI *fn_t)(IUnknown *, const GUID *, IUnknown *);
    void **vt = *(void ***)obj;
    return ((fn_t)vt[27])(obj, key, val); /* IMFAttributes::SetUnknown = slot 27 */
}
static HRESULT node_set_object(IUnknown *node, IUnknown *obj)
{
    typedef HRESULT (WINAPI *fn_t)(IUnknown *, IUnknown *);
    void **vt = *(void ***)node;
    return ((fn_t)vt[33])(node, obj); /* IMFTopologyNode::SetObject = slot 33 */
}
static HRESULT node_connect_output(IUnknown *node, DWORD out_idx, IUnknown *down, DWORD in_idx)
{
    typedef HRESULT (WINAPI *fn_t)(IUnknown *, DWORD, IUnknown *, DWORD);
    void **vt = *(void ***)node;
    return ((fn_t)vt[40])(node, out_idx, down, in_idx); /* IMFTopologyNode::ConnectOutput = slot 40 */
}
static HRESULT topo_add_node(IUnknown *topo, IUnknown *node)
{
    typedef HRESULT (WINAPI *fn_t)(IUnknown *, IUnknown *);
    void **vt = *(void ***)topo;
    return ((fn_t)vt[34])(topo, node); /* IMFTopology::AddNode = slot 34 */
}
static HRESULT topoloader_load(IUnknown *loader, IUnknown *in_topo, IUnknown **out_topo, IUnknown *cur)
{
    typedef HRESULT (WINAPI *fn_t)(IUnknown *, IUnknown *, IUnknown **, IUnknown *);
    void **vt = *(void ***)loader;
    return ((fn_t)vt[3])(loader, in_topo, out_topo, cur); /* IMFTopoLoader::Load = slot 3 */
}

static void test_mfsession_mft_ins_seh(void)
{
    HMODULE hmfplat = LoadLibraryW(L"mfplat.dll");
    HMODULE hmf = LoadLibraryW(L"mf.dll");
    pfn_MFStartup pStartup = hmfplat ? (pfn_MFStartup)(void *)GetProcAddress(hmfplat, "MFStartup") : NULL;
    pfn_MFShutdown pShutdown = hmfplat ? (pfn_MFShutdown)(void *)GetProcAddress(hmfplat, "MFShutdown") : NULL;
    pfn_MFCreateMediaType pCreateMT = hmfplat ? (pfn_MFCreateMediaType)(void *)GetProcAddress(hmfplat, "MFCreateMediaType") : NULL;
    pfn_MFCreateStreamDescriptor pCreateSD = hmfplat ? (pfn_MFCreateStreamDescriptor)(void *)GetProcAddress(hmfplat, "MFCreateStreamDescriptor") : NULL;
    pfn_MFCreatePresentationDescriptor pCreatePD = hmfplat ? (pfn_MFCreatePresentationDescriptor)(void *)GetProcAddress(hmfplat, "MFCreatePresentationDescriptor") : NULL;
    pfn_MFCreateTopology pCreateTopo = hmf ? (pfn_MFCreateTopology)(void *)GetProcAddress(hmf, "MFCreateTopology") : NULL;
    pfn_MFCreateTopologyNode pCreateNode = hmf ? (pfn_MFCreateTopologyNode)(void *)GetProcAddress(hmf, "MFCreateTopologyNode") : NULL;
    pfn_MFCreateTopoLoader pCreateLoader = hmf ? (pfn_MFCreateTopoLoader)(void *)GetProcAddress(hmf, "MFCreateTopoLoader") : NULL;
    CHECK(pStartup && pShutdown && pCreateMT && pCreateSD && pCreatePD && pCreateTopo && pCreateNode && pCreateLoader, "MF exports resolved");
    if (!pStartup || !pShutdown || !pCreateMT || !pCreateSD || !pCreatePD || !pCreateTopo || !pCreateNode || !pCreateLoader) return;

    CHECK(pStartup(0x00020070u, 0) == S_OK, "MFStartup");

    IUnknown *mt = NULL, *avail_mt = NULL, *sd = NULL, *pd = NULL, *topo = NULL, *src_n = NULL, *xf_n = NULL, *loader = NULL;
    CHECK(pCreateMT(&mt) == S_OK && mt != NULL, "MFCreateMediaType src");
    CHECK(pCreateMT(&avail_mt) == S_OK && avail_mt != NULL, "MFCreateMediaType avail");
    if (!mt || !avail_mt) goto done;

    attr_set_guid(mt, &kMF_MT_MAJOR_TYPE, &kMFMediaType_Video);
    attr_set_guid(mt, &kMF_MT_SUBTYPE, &kMFVideoFormat_RGB32);
    attr_set_guid(avail_mt, &kMF_MT_MAJOR_TYPE, &kMFMediaType_Video);
    attr_set_guid(avail_mt, &kMF_MT_SUBTYPE, &kMFVideoFormat_RGB32);

    CHECK(pCreateSD(0, 1, &mt, &sd) == S_OK && sd != NULL, "MFCreateStreamDescriptor");
    CHECK(pCreatePD(1, &sd, &pd) == S_OK && pd != NULL, "MFCreatePresentationDescriptor");
    CHECK(pCreateTopo(&topo) == S_OK && topo != NULL, "MFCreateTopology");
    CHECK(pCreateNode(1 /* MF_TOPOLOGY_SOURCESTREAM_NODE */, &src_n) == S_OK && src_n != NULL, "MFCreateTopologyNode src");
    CHECK(pCreateNode(2 /* MF_TOPOLOGY_TRANSFORM_NODE */, &xf_n) == S_OK && xf_n != NULL, "MFCreateTopologyNode xf");
    CHECK(pCreateLoader(&loader) == S_OK && loader != NULL, "MFCreateTopoLoader");
    if (!sd || !pd || !topo || !src_n || !xf_n || !loader) goto done;

    MftMin mft = { &k_mft_vtbl, 1, avail_mt };
    CHECK(attr_set_unk(src_n, &kMF_TOPONODE_PRESENTATION_DESCRIPTOR, pd) == S_OK, "set pres desc");
    CHECK(attr_set_unk(src_n, &kMF_TOPONODE_STREAM_DESCRIPTOR, sd) == S_OK, "set stream desc");
    CHECK(node_set_object(xf_n, (IUnknown *)&mft) == S_OK, "set transform obj");
    CHECK(node_connect_output(src_n, 0, xf_n, 0) == S_OK, "connect src->xf");
    CHECK(topo_add_node(topo, src_n) == S_OK, "add src node");
    CHECK(topo_add_node(topo, xf_n) == S_OK, "add xf node");

    ULONG avail_base = peek_refcount(avail_mt);
    LONG mft_base = mft.refs;
    for (int iter = 0; iter < 16; iter++) {
        IUnknown *full = NULL;
        int caught = 0;
        RUN_CATCH(caught, topoloader_load(loader, topo, &full, NULL));
        CHECK(caught == 1, "TopoLoader::Load MFT GetInputAvailableType SEH iter=%d", iter);
        CHECK(full == NULL, "full topology not leaked iter=%d", iter);
        CHECK(peek_refcount(avail_mt) == avail_base, "avail_mt refcount clean iter=%d (%lu != %lu)",
              iter, (unsigned long)peek_refcount(avail_mt), (unsigned long)avail_base);
        CHECK(mft.refs == mft_base, "mft refcount clean iter=%d (%ld != %ld)", iter, mft.refs, mft_base);
    }

done:
    if (loader) IUnknown_Release(loader);
    if (xf_n) IUnknown_Release(xf_n);
    if (src_n) IUnknown_Release(src_n);
    if (topo) IUnknown_Release(topo);
    if (pd) IUnknown_Release(pd);
    if (sd) IUnknown_Release(sd);
    if (avail_mt) IUnknown_Release(avail_mt);
    if (mt) IUnknown_Release(mt);
    pShutdown();
}

/* =========================================================================
 * 6. H89-DLK-13: DirectDraw7 surface destruction throwing PrivateData Release
 * ========================================================================= */
typedef HRESULT (WINAPI *pfn_DirectDrawCreateEx)(GUID *, void **, REFIID, IUnknown *);

static const GUID kPrivTag1 = { 0x89000001, 0x1440, 0x4000, { 0x80,0x00,0x00,0x00,0x00,0x00,0x00,0x01 } };
static const GUID kPrivTag2 = { 0x89000002, 0x1440, 0x4000, { 0x80,0x00,0x00,0x00,0x00,0x00,0x00,0x02 } };

static void test_ddraw_privdata_seh(void)
{
    HMODULE hdd = LoadLibraryW(L"ddraw.dll");
    pfn_DirectDrawCreateEx pDDEx = hdd ? (pfn_DirectDrawCreateEx)(void *)GetProcAddress(hdd, "DirectDrawCreateEx") : NULL;
    CHECK(pDDEx != NULL, "DirectDrawCreateEx resolved");
    if (!pDDEx) return;

    IDirectDraw7 *dd = NULL;
    HRESULT hr = pDDEx(NULL, (void **)&dd, &IID_IDirectDraw7, NULL);
    CHECK(hr == DD_OK && dd != NULL, "DirectDrawCreateEx hr=0x%08lx", (unsigned long)hr);
    if (!dd) return;

    CHECK(IDirectDraw7_SetCooperativeLevel(dd, NULL, DDSCL_NORMAL) == DD_OK, "SetCooperativeLevel");

    DDSURFACEDESC2 sd;
    memset(&sd, 0, sizeof(sd));
    sd.dwSize = sizeof(sd);
    sd.dwFlags = DDSD_CAPS | DDSD_WIDTH | DDSD_HEIGHT;
    sd.ddsCaps.dwCaps = DDSCAPS_OFFSCREENPLAIN | DDSCAPS_SYSTEMMEMORY;
    sd.dwWidth = 32;
    sd.dwHeight = 32;

    IDirectDrawSurface7 *surf = NULL;
    hr = IDirectDraw7_CreateSurface(dd, &sd, &surf, NULL);
    CHECK(hr == DD_OK && surf != NULL, "CreateSurface hr=0x%08lx", (unsigned long)hr);
    if (!surf) { IDirectDraw7_Release(dd); return; }

    NamedItemObj u1 = { { &k_ni_vtbl }, 1, 0 };
    NamedItemObj u2 = { { &k_ni_vtbl }, 1, 0 };
    CHECK(IDirectDrawSurface7_SetPrivateData(surf, &kPrivTag1, &u1.iface, sizeof(void *), DDSPD_IUNKNOWNPOINTER) == DD_OK, "SetPrivateData 1");
    CHECK(IDirectDrawSurface7_SetPrivateData(surf, &kPrivTag2, &u2.iface, sizeof(void *), DDSPD_IUNKNOWNPOINTER) == DD_OK, "SetPrivateData 2");
    CHECK(u1.refs == 2 && u2.refs == 2, "privdata refs==2 (%ld,%ld)", u1.refs, u2.refs);

    /* Throw in whichever guest Release runs first; the second must STILL be released by re-arming drain */
    u1.throw_on_release = 1;
    u2.throw_on_release = 1;
    int caught = 0;
    RUN_CATCH(caught, IDirectDrawSurface7_Release(surf));
    CHECK(caught == 1, "ddraw surface release privdata SEH caught");
    CHECK(u1.refs == 1 && u2.refs == 1, "both privdata COM refs released despite SEH (%ld,%ld)", u1.refs, u2.refs);

    IDirectDraw7_Release(dd);
}

int main(void)
{
    PVOID veh = AddVectoredExceptionHandler(1, h89_veh);
    CHECK(veh != NULL, "AddVectoredExceptionHandler");

    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);

    test_rtl_query_registry_seh();
    test_spstream_setbasestream_seh();
    test_activescript_setstate_seh();
    test_msxml_xslt_ext_seh();
    test_mfsession_mft_ins_seh();
    test_ddraw_privdata_seh();

    CoUninitialize();
    if (veh) RemoveVectoredExceptionHandler(veh);

    if (g_fails == 0) {
        printf("TEST_H89_P2_DLK2_1440 OK (%d checks)\n", g_checks);
        return 0;
    }
    fprintf(stderr, "TEST_H89_P2_DLK2_1440 FAILED (%d/%d)\n", g_fails, g_checks);
    return 1;
}
