/*
 * Focused dual-arch regression test for Bug Hunt 87 P2 DLK2 + H84-AV-12 Part 15:
 *   1. src/ieframe_webbrowser.cpp (H87-DLK-13):
 *      IOleObject::Close() SEH unwind inside IAdviseSink::OnClose() must release
 *      all advise sinks and cancel/reset fetch state with zero leaks across cycles.
 *   2. src/mapi32.cpp (H84-AV-12 Part 15 + SysvScopedLock):
 *      Fault-safe out-param clears/publishes (NULL/PAGE_READONLY/PAGE_NOACCESS),
 *      multi-out non-clobber (GetStatus, QueryPosition, CreateAttach, HrEntryIDFromSz,
 *      WrapStoreEntryID, HrComposeEID, HrDecomposeEID, ScCreateConversationIndex,
 *      PRProviderInit, cmc_look_up), and zero refcount/memory leaks.
 *   3. src/opcservices.cpp (H84-AV-12 Part 15 + SysvScopedLock):
 *      Fault-safe out-param clears/publishes, CreatePart rollback on RO out-param,
 *      multi-out non-clobber on IOpcDigitalSignature (GetNamespaces, GetSignatureValue,
 *      GetSignatureXml), enumerator non-advance on RO MoveNext, and PartContentStream/OpcFileStream.
 *   4. src/shcore_ext.cpp (H84-AV-12 Part 15):
 *      Fault-safe out-param clears/publishes across WinRT stream interop,
 *      StreamOverRas QI zero-leak, IStream_ReadStr, scale/container/taskpool/factory exports.
 *   5. x64 XMM6-15 preservation across all 4 subsystems.
 */
#define CINTERFACE
#define COBJMACROS
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <ole2.h>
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

static void *g_ro_page = NULL;
static void *g_na_page = NULL;

#define EXC_H87_SEH 0xE0870013u
static jmp_buf g_seh_jb;
static volatile LONG g_seh_armed = 0;
static DWORD g_seh_tid = 0;

static LONG CALLBACK h87_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != EXC_H87_SEH) return EXCEPTION_CONTINUE_SEARCH;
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

static void check_qi_fault_safe(const char *tag, IUnknown *u, const GUID *iid)
{
    ULONG base = peek_refcount(u);
    void *rw = (void *)(uintptr_t)0xDEADBEEFu;
    HRESULT hr;

    XMM_GUARD_BEGIN();
    hr = u->lpVtbl->QueryInterface(u, iid, NULL);
    XMM_GUARD_END(tag);
    CHECK(hr == E_POINTER, "%s QI(NULL) hr=0x%08lx", tag, (unsigned long)hr);
    CHECK(peek_refcount(u) == base, "%s QI(NULL) ref leak %lu != %lu", tag, (unsigned long)peek_refcount(u), (unsigned long)base);

    XMM_GUARD_BEGIN();
    hr = u->lpVtbl->QueryInterface(u, iid, (void **)g_ro_page);
    XMM_GUARD_END(tag);
    CHECK(hr == E_POINTER, "%s QI(RO) hr=0x%08lx", tag, (unsigned long)hr);
    CHECK(peek_refcount(u) == base, "%s QI(RO) ref leak %lu != %lu", tag, (unsigned long)peek_refcount(u), (unsigned long)base);

    XMM_GUARD_BEGIN();
    hr = u->lpVtbl->QueryInterface(u, iid, (void **)g_na_page);
    XMM_GUARD_END(tag);
    CHECK(hr == E_POINTER, "%s QI(NA) hr=0x%08lx", tag, (unsigned long)hr);
    CHECK(peek_refcount(u) == base, "%s QI(NA) ref leak %lu != %lu", tag, (unsigned long)peek_refcount(u), (unsigned long)base);

    XMM_GUARD_BEGIN();
    hr = u->lpVtbl->QueryInterface(u, iid, &rw);
    XMM_GUARD_END(tag);
    CHECK(hr == S_OK && rw != NULL, "%s QI(RW) hr=0x%08lx ptr=%p", tag, (unsigned long)hr, rw);
    if (SUCCEEDED(hr) && rw) ((IUnknown *)rw)->lpVtbl->Release((IUnknown *)rw);
    CHECK(peek_refcount(u) == base, "%s QI(RW)+Release ref %lu != %lu", tag, (unsigned long)peek_refcount(u), (unsigned long)base);
}

#define DEF_GUID(name, a, b, c, d0, d1, d2, d3, d4, d5, d6, d7) \
    static const GUID name = { a, b, c, { d0, d1, d2, d3, d4, d5, d6, d7 } }

DEF_GUID(kIID_IUnknown,            0x00000000, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
DEF_GUID(kIID_IClassFactory,       0x00000001, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
DEF_GUID(kIID_IStream,             0x0000000c, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
DEF_GUID(kIID_IOleObject,          0x00000112, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
DEF_GUID(kIID_IAdviseSink,         0x0000010f, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
DEF_GUID(kCLSID_WebBrowser,        0x8856F961, 0x340A, 0x11D0, 0xA9, 0x6B, 0x00, 0xC0, 0x4F, 0xD7, 0x05, 0xA2);

/* ============================================================================
 * 1. H87-DLK-13: ieframe_webbrowser IOleObject::Close() SEH unwind in OnClose
 * ============================================================================ */
typedef struct TestAdviseSink TestAdviseSink;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(TestAdviseSink *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(TestAdviseSink *);
    ULONG   (WINAPI *Release)(TestAdviseSink *);
    void    (WINAPI *OnDataChange)(TestAdviseSink *, void *, void *);
    void    (WINAPI *OnViewChange)(TestAdviseSink *, DWORD, LONG);
    void    (WINAPI *OnRename)(TestAdviseSink *, void *);
    void    (WINAPI *OnSave)(TestAdviseSink *);
    void    (WINAPI *OnClose)(TestAdviseSink *);
} TestAdviseSinkVtbl;

struct TestAdviseSink {
    const TestAdviseSinkVtbl *lpVtbl;
    volatile LONG refs;
    volatile LONG on_close_calls;
    int throw_on_close;
};

static HRESULT WINAPI tas_qi(TestAdviseSink *s, REFIID r, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (memcmp(r, &kIID_IUnknown, sizeof(GUID)) == 0 || memcmp(r, &kIID_IAdviseSink, sizeof(GUID)) == 0) {
        s->lpVtbl->AddRef(s);
        *out = s;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI tas_addref(TestAdviseSink *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI tas_release(TestAdviseSink *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static void WINAPI tas_ondata(TestAdviseSink *s, void *a, void *b) { (void)s; (void)a; (void)b; }
static void WINAPI tas_onview(TestAdviseSink *s, DWORD a, LONG b) { (void)s; (void)a; (void)b; }
static void WINAPI tas_onrename(TestAdviseSink *s, void *a) { (void)s; (void)a; }
static void WINAPI tas_onsave(TestAdviseSink *s) { (void)s; }
static void WINAPI tas_onclose(TestAdviseSink *s)
{
    InterlockedIncrement(&s->on_close_calls);
    if (s->throw_on_close) {
        s->throw_on_close = 0;
        RaiseException(EXC_H87_SEH, 0, 0, NULL);
    }
}
static const TestAdviseSinkVtbl g_tas_vtbl = {
    tas_qi, tas_addref, tas_release,
    tas_ondata, tas_onview, tas_onrename, tas_onsave, tas_onclose
};

static void test_ieframe_close_seh_unwind(void)
{
    for (int iter = 0; iter < 8; iter++) {
        IOleObject *ole = NULL;
        HRESULT hr;
        XMM_GUARD_BEGIN();
        hr = CoCreateInstance(&kCLSID_WebBrowser, NULL, CLSCTX_INPROC_SERVER, &kIID_IOleObject, (void **)&ole);
        XMM_GUARD_END("WebBrowser CoCreateInstance");
        CHECK(SUCCEEDED(hr) && ole != NULL, "iter=%d CoCreateInstance(WebBrowser) hr=0x%08lx", iter, (unsigned long)hr);
        if (!ole) return;

        TestAdviseSink adv1 = { &g_tas_vtbl, 1, 0, 1 };
        TestAdviseSink adv2 = { &g_tas_vtbl, 1, 0, 0 };
        DWORD c1 = 0, c2 = 0;

        /* Fault-safe Advise out-param checks on iter 0 */
        if (iter == 0) {
            CHECK(IOleObject_Advise(ole, (IAdviseSink *)&adv1, NULL) == E_INVALIDARG, "Advise(NULL)");
            CHECK(IOleObject_Advise(ole, (IAdviseSink *)&adv1, (DWORD *)g_ro_page) == E_POINTER, "Advise(RO)");
            CHECK(IOleObject_Advise(ole, (IAdviseSink *)&adv1, (DWORD *)g_na_page) == E_POINTER, "Advise(NA)");
            CHECK(adv1.refs == 1, "Advise failed out-param leaked ref (%ld)", (long)adv1.refs);
        }

        CHECK(SUCCEEDED(IOleObject_Advise(ole, (IAdviseSink *)&adv1, &c1)), "iter=%d Advise 1", iter);
        CHECK(SUCCEEDED(IOleObject_Advise(ole, (IAdviseSink *)&adv2, &c2)), "iter=%d Advise 2", iter);
        CHECK(adv1.refs == 2 && adv2.refs == 2, "iter=%d Advise refs (%ld, %ld)", iter, (long)adv1.refs, (long)adv2.refs);

        int caught = 0;
        RUN_CATCH(caught, IOleObject_Close(ole, OLECLOSE_NOSAVE));
        CHECK(caught == 1, "iter=%d IOleObject::Close SEH caught", iter);
        CHECK(adv1.on_close_calls == 1, "iter=%d adv1 OnClose called (%ld)", iter, (long)adv1.on_close_calls);
        /* Close snapshots ole_advises_ (refs 2->3) and must release snapshot refs back to 2 on SEH unwind */
        CHECK(adv1.refs == 2, "iter=%d adv1 snapshot leaked after SEH unwind in Close (refs=%ld)", iter, (long)adv1.refs);
        CHECK(adv2.refs == 2, "iter=%d adv2 snapshot leaked after SEH unwind in Close (refs=%ld)", iter, (long)adv2.refs);

        ULONG rem = 1;
        XMM_GUARD_BEGIN();
        rem = IOleObject_Release(ole);
        XMM_GUARD_END("WebBrowser Release");
        CHECK(rem == 0, "iter=%d WebBrowser final Release=%lu", iter, (unsigned long)rem);
        CHECK(adv1.refs == 1 && adv2.refs == 1, "iter=%d advises leaked after WebBrowser Release (%ld, %ld)", iter, (long)adv1.refs, (long)adv2.refs);
    }
}

/* ============================================================================
 * 2. mapi32.cpp: H84-AV-12 Part 15 + SysvScopedLock
 * ============================================================================ */
#define MAPI_E_INVALID_PARAMETER_ ((HRESULT)0x80070057L)
#define CMC_E_INVALID_PARAM_      16u

static FARPROC get_mapi_fn(HMODULE h, const char *plain, const char *dec)
{
    FARPROC p = GetProcAddress(h, plain);
    if (!p && dec) p = GetProcAddress(h, dec);
    return p;
}

typedef struct {
    ULONG ulPropTag;
    ULONG dwAlignPad;
    union {
        LONG l;
        ULONG ul;
        LPSTR lpszA;
        LPWSTR lpszW;
        struct { ULONG cb; BYTE *lpb; } bin;
        UINT64 u64;
    } Value;
} SPropValue_;

typedef struct {
    ULONG cValues;
    ULONG aulPropTag[1];
} SPropTagArray_;

typedef struct MapiPropData_ MapiPropData_;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(MapiPropData_ *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(MapiPropData_ *);
    ULONG   (WINAPI *Release)(MapiPropData_ *);
    HRESULT (WINAPI *GetLastError)(MapiPropData_ *, HRESULT, ULONG, void **);
    HRESULT (WINAPI *SaveChanges)(MapiPropData_ *, ULONG);
    HRESULT (WINAPI *GetProps)(MapiPropData_ *, SPropTagArray_ *, ULONG, ULONG *, SPropValue_ **);
    HRESULT (WINAPI *GetPropList)(MapiPropData_ *, ULONG, SPropTagArray_ **);
    HRESULT (WINAPI *OpenProperty)(MapiPropData_ *, ULONG, REFIID, ULONG, ULONG, IUnknown **);
    HRESULT (WINAPI *SetProps)(MapiPropData_ *, ULONG, SPropValue_ *, void **);
    HRESULT (WINAPI *DeleteProps)(MapiPropData_ *, SPropTagArray_ *, void **);
    HRESULT (WINAPI *CopyTo)(MapiPropData_ *, ULONG, const GUID *, SPropTagArray_ *, ULONG_PTR, void *, REFIID, void *, ULONG, void **);
    HRESULT (WINAPI *CopyProps)(MapiPropData_ *, SPropTagArray_ *, ULONG_PTR, void *, REFIID, void *, ULONG, void **);
    HRESULT (WINAPI *GetNamesFromIDs)(MapiPropData_ *, SPropTagArray_ **, const GUID *, ULONG, ULONG *, void ***);
    HRESULT (WINAPI *GetIDsFromNames)(MapiPropData_ *, ULONG, void **, ULONG, SPropTagArray_ **);
    HRESULT (WINAPI *HrSetObjAccess)(MapiPropData_ *, ULONG);
    HRESULT (WINAPI *HrSetPropAccess)(MapiPropData_ *, SPropTagArray_ *, ULONG *);
    HRESULT (WINAPI *HrGetPropAccess)(MapiPropData_ *, SPropTagArray_ **, ULONG **);
    HRESULT (WINAPI *HrAddObjProps)(MapiPropData_ *, SPropTagArray_ *, void **);
} MapiPropDataVtbl_;
struct MapiPropData_ { const MapiPropDataVtbl_ *lpVtbl; };

typedef struct MapiTable_ MapiTable_;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(MapiTable_ *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(MapiTable_ *);
    ULONG   (WINAPI *Release)(MapiTable_ *);
    HRESULT (WINAPI *GetLastError)(MapiTable_ *, HRESULT, ULONG, void **);
    HRESULT (WINAPI *Advise)(MapiTable_ *, ULONG, void *, ULONG_PTR *);
    HRESULT (WINAPI *Unadvise)(MapiTable_ *, ULONG_PTR);
    HRESULT (WINAPI *GetStatus)(MapiTable_ *, ULONG *, ULONG *);
    HRESULT (WINAPI *SetColumns)(MapiTable_ *, SPropTagArray_ *, ULONG);
    HRESULT (WINAPI *QueryColumns)(MapiTable_ *, ULONG, SPropTagArray_ **);
    HRESULT (WINAPI *GetRowCount)(MapiTable_ *, ULONG, ULONG *);
    HRESULT (WINAPI *SeekRow)(MapiTable_ *, ULONG, LONG, LONG *);
    HRESULT (WINAPI *SeekRowApprox)(MapiTable_ *, ULONG, ULONG);
    HRESULT (WINAPI *QueryPosition)(MapiTable_ *, ULONG *, ULONG *, ULONG *);
    HRESULT (WINAPI *FindRow)(MapiTable_ *, void *, ULONG, ULONG);
    HRESULT (WINAPI *Restrict)(MapiTable_ *, void *, ULONG);
    HRESULT (WINAPI *CreateBookmark)(MapiTable_ *, ULONG *);
    HRESULT (WINAPI *FreeBookmark)(MapiTable_ *, ULONG);
    HRESULT (WINAPI *SortTable)(MapiTable_ *, void *, ULONG);
    HRESULT (WINAPI *QuerySortOrder)(MapiTable_ *, void **);
    HRESULT (WINAPI *QueryRows)(MapiTable_ *, LONG, ULONG, void **);
} MapiTableVtbl_;
struct MapiTable_ { const MapiTableVtbl_ *lpVtbl; };

typedef struct MapiTableData_ MapiTableData_;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(MapiTableData_ *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(MapiTableData_ *);
    ULONG   (WINAPI *Release)(MapiTableData_ *);
    HRESULT (WINAPI *HrGetView)(MapiTableData_ *, void *, void *, ULONG, MapiTable_ **);
    HRESULT (WINAPI *HrModifyRow)(MapiTableData_ *, void *);
    HRESULT (WINAPI *HrDeleteRow)(MapiTableData_ *, SPropValue_ *);
    HRESULT (WINAPI *HrQueryRow)(MapiTableData_ *, SPropValue_ *, void **, ULONG *);
    HRESULT (WINAPI *HrEnumRow)(MapiTableData_ *, ULONG, void **);
} MapiTableDataVtbl_;
struct MapiTableData_ { const MapiTableDataVtbl_ *lpVtbl; };

typedef struct MapiMessage_ MapiMessage_;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(MapiMessage_ *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(MapiMessage_ *);
    ULONG   (WINAPI *Release)(MapiMessage_ *);
    HRESULT (WINAPI *GetLastError)(MapiMessage_ *, HRESULT, ULONG, void **);
    HRESULT (WINAPI *SaveChanges)(MapiMessage_ *, ULONG);
    HRESULT (WINAPI *GetProps)(MapiMessage_ *, SPropTagArray_ *, ULONG, ULONG *, SPropValue_ **);
    HRESULT (WINAPI *GetPropList)(MapiMessage_ *, ULONG, SPropTagArray_ **);
    HRESULT (WINAPI *OpenProperty)(MapiMessage_ *, ULONG, REFIID, ULONG, ULONG, IUnknown **);
    HRESULT (WINAPI *SetProps)(MapiMessage_ *, ULONG, SPropValue_ *, void **);
    HRESULT (WINAPI *DeleteProps)(MapiMessage_ *, SPropTagArray_ *, void **);
    HRESULT (WINAPI *CopyTo)(MapiMessage_ *, ULONG, const GUID *, SPropTagArray_ *, ULONG_PTR, void *, REFIID, void *, ULONG, void **);
    HRESULT (WINAPI *CopyProps)(MapiMessage_ *, SPropTagArray_ *, ULONG_PTR, void *, REFIID, void *, ULONG, void **);
    HRESULT (WINAPI *GetNamesFromIDs)(MapiMessage_ *, SPropTagArray_ **, const GUID *, ULONG, ULONG *, void ***);
    HRESULT (WINAPI *GetIDsFromNames)(MapiMessage_ *, ULONG, void **, ULONG, SPropTagArray_ **);
    HRESULT (WINAPI *GetAttachmentTable)(MapiMessage_ *, ULONG, void **);
    HRESULT (WINAPI *OpenAttach)(MapiMessage_ *, ULONG, REFIID, ULONG, void **);
    HRESULT (WINAPI *CreateAttach)(MapiMessage_ *, REFIID, ULONG, ULONG *, void **);
    HRESULT (WINAPI *DeleteAttach)(MapiMessage_ *, ULONG, ULONG_PTR, void *, ULONG);
} MapiMessageVtbl_;
struct MapiMessage_ { const MapiMessageVtbl_ *lpVtbl; };

typedef struct MapiTnef_ MapiTnef_;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(MapiTnef_ *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(MapiTnef_ *);
    ULONG   (WINAPI *Release)(MapiTnef_ *);
    HRESULT (WINAPI *AddProps)(MapiTnef_ *, ULONG, ULONG, LPVOID, SPropTagArray_ *);
    HRESULT (WINAPI *ExtractProps)(MapiTnef_ *, ULONG, SPropTagArray_ *, void **);
    HRESULT (WINAPI *Finish)(MapiTnef_ *, ULONG, WORD *, void **);
    HRESULT (WINAPI *OpenTaggedBody)(MapiTnef_ *, void *, ULONG, void **);
} MapiTnefVtbl_;
struct MapiTnef_ { const MapiTnefVtbl_ *lpVtbl; };

static void test_mapi32(void)
{
    HMODULE h = LoadLibraryA("mapi32.dll");
    CHECK(h != NULL, "LoadLibraryA(mapi32.dll)");
    if (!h) return;

    typedef HRESULT (WINAPI *pAllocBuf)(ULONG, LPVOID *);
    typedef HRESULT (WINAPI *pAllocMore)(ULONG, LPVOID, LPVOID *);
    typedef ULONG   (WINAPI *pFreeBuf)(LPVOID);
    typedef HRESULT (WINAPI *pCreateIProp)(const GUID *, pAllocBuf, pAllocMore, pFreeBuf, LPVOID, MapiPropData_ **);
    typedef HRESULT (WINAPI *pCreateTable)(const GUID *, pAllocBuf, pAllocMore, pFreeBuf, LPVOID, ULONG, ULONG, SPropTagArray_ *, MapiTableData_ **);
    typedef HRESULT (WINAPI *pOpenIMsgSess)(void *, ULONG, void **);
    typedef void    (WINAPI *pCloseIMsgSess)(void *);
    typedef HRESULT (WINAPI *pOpenIMsgOnIStg)(void *, pAllocBuf, pAllocMore, pFreeBuf, void *, void *, IStorage *, void *, ULONG, ULONG, MapiMessage_ **);
    typedef HRESULT (WINAPI *pOpenTnef)(void *, IStream *, LPSTR, ULONG, void *, WORD, MapiTnef_ **);
    typedef HRESULT (WINAPI *pHrEntryIDFromSz)(LPSTR, ULONG *, BYTE **);
    typedef HRESULT (WINAPI *pWrapStoreEID)(ULONG, LPSTR, ULONG, BYTE *, ULONG *, BYTE **);
    typedef HRESULT (WINAPI *pScConvIdx)(ULONG, BYTE *, ULONG *, BYTE **);
    typedef HRESULT (WINAPI *pPRProviderInit)(HINSTANCE, void *, pAllocBuf, pAllocMore, pFreeBuf, ULONG, ULONG, ULONG *, void **);
    typedef HRESULT (WINAPI *pUnkCoAlloc)(LPVOID, ULONG, LPVOID *);
    typedef HRESULT (WINAPI *pUnkCoRealloc)(LPVOID, ULONG, LPVOID *);
    typedef void    (WINAPI *pUnkCoFree)(LPVOID, LPVOID);
    typedef uint64_t (WINAPI *pFtAdcFt)(uint64_t, uint64_t, WORD *);
    typedef HRESULT (WINAPI *pAdminProf)(ULONG, void **);
    typedef HRESULT (WINAPI *pOpenLocalForm)(void **);
    typedef HRESULT (WINAPI *pScMAPIXFromSMAPI)(ULONG_PTR, ULONG, const GUID *, void **);
    typedef ULONG   (WINAPI *pCmcLogon)(LPSTR, LPSTR, LPSTR, LPSTR, ULONG, ULONG, ULONG, ULONG *, void *);
    typedef ULONG   (WINAPI *pCmcLogoff)(ULONG, ULONG, ULONG, void *);
    typedef ULONG   (WINAPI *pCmcList)(ULONG, LPSTR, ULONG, void *, ULONG *, ULONG, void **, void *);
    typedef ULONG   (WINAPI *pCmcLookUp)(ULONG, void *, ULONG, ULONG, ULONG *, void **, void *);

    pAllocBuf        fnAlloc     = (pAllocBuf)get_mapi_fn(h, "MAPIAllocateBuffer", "MAPIAllocateBuffer@8");
    pAllocMore       fnMore      = (pAllocMore)get_mapi_fn(h, "MAPIAllocateMore", "MAPIAllocateMore@12");
    pFreeBuf         fnFree      = (pFreeBuf)get_mapi_fn(h, "MAPIFreeBuffer", "MAPIFreeBuffer@4");
    pCreateIProp     fnCreateIPr = (pCreateIProp)get_mapi_fn(h, "CreateIProp", "CreateIProp@24");
    pCreateTable     fnCreateTbl = (pCreateTable)get_mapi_fn(h, "CreateTable", "CreateTable@36");
    pOpenIMsgSess    fnOpenSess  = (pOpenIMsgSess)get_mapi_fn(h, "OpenIMsgSession", "OpenIMsgSession@12");
    pCloseIMsgSess   fnCloseSess = (pCloseIMsgSess)get_mapi_fn(h, "CloseIMsgSession", "CloseIMsgSession@4");
    pOpenIMsgOnIStg  fnOpenMsg   = (pOpenIMsgOnIStg)get_mapi_fn(h, "OpenIMsgOnIStg", "OpenIMsgOnIStg@44");
    pOpenTnef        fnOpenTnef  = (pOpenTnef)get_mapi_fn(h, "OpenTnefStream", "OpenTnefStream@28");
    pHrEntryIDFromSz fnEidFromSz = (pHrEntryIDFromSz)get_mapi_fn(h, "HrEntryIDFromSz", "HrEntryIDFromSz@12");
    pWrapStoreEID    fnWrapEid   = (pWrapStoreEID)get_mapi_fn(h, "WrapStoreEntryID", "WrapStoreEntryID@24");
    pScConvIdx       fnConvIdx   = (pScConvIdx)get_mapi_fn(h, "ScCreateConversationIndex", "ScCreateConversationIndex@16");
    pPRProviderInit  fnPrInit    = (pPRProviderInit)get_mapi_fn(h, "PRProviderInit", "PRProviderInit@36");
    pUnkCoAlloc      fnUnkAlloc  = (pUnkCoAlloc)get_mapi_fn(h, "UNKOBJ_ScCOAllocate", "UNKOBJ_ScCOAllocate@12");
    pUnkCoRealloc    fnUnkReall  = (pUnkCoRealloc)get_mapi_fn(h, "UNKOBJ_ScCOReallocate", "UNKOBJ_ScCOReallocate@12");
    pUnkCoFree       fnUnkFree   = (pUnkCoFree)get_mapi_fn(h, "UNKOBJ_COFree", "UNKOBJ_COFree@8");
    pFtAdcFt         fnFtAdc     = (pFtAdcFt)get_mapi_fn(h, "FtAdcFt", "FtAdcFt@20");
    pAdminProf       fnAdminProf = (pAdminProf)get_mapi_fn(h, "MAPIAdminProfiles", "MAPIAdminProfiles@8");
    pOpenLocalForm   fnLocalForm = (pOpenLocalForm)get_mapi_fn(h, "MAPIOpenLocalFormContainer", "MAPIOpenLocalFormContainer@4");
    pScMAPIXFromSMAPI fnMapixSm  = (pScMAPIXFromSMAPI)get_mapi_fn(h, "ScMAPIXFromSMAPI", "ScMAPIXFromSMAPI@16");
    pCmcLogon        fnCmcLogon  = (pCmcLogon)get_mapi_fn(h, "cmc_logon", NULL);
    pCmcLogoff       fnCmcLogoff = (pCmcLogoff)get_mapi_fn(h, "cmc_logoff", NULL);
    pCmcList         fnCmcList   = (pCmcList)get_mapi_fn(h, "cmc_list", NULL);
    pCmcLookUp       fnCmcLookUp = (pCmcLookUp)get_mapi_fn(h, "cmc_look_up", NULL);

    CHECK(fnAlloc && fnMore && fnFree && fnCreateIPr && fnCreateTbl, "core MAPI exports");
    if (!fnAlloc || !fnMore || !fnFree) return;

    /* 2a. MAPIAllocateBuffer / More fault-safe */
    XMM_GUARD_BEGIN();
    CHECK(fnAlloc(32, NULL) == MAPI_E_INVALID_PARAMETER_, "MAPIAllocateBuffer(NULL)");
    CHECK(fnAlloc(32, (LPVOID *)g_ro_page) == MAPI_E_INVALID_PARAMETER_, "MAPIAllocateBuffer(RO)");
    CHECK(fnAlloc(32, (LPVOID *)g_na_page) == MAPI_E_INVALID_PARAMETER_, "MAPIAllocateBuffer(NA)");
    void *buf = NULL;
    CHECK(fnAlloc(32, &buf) == S_OK && buf != NULL, "MAPIAllocateBuffer(RW)");
    if (buf) {
        CHECK(fnMore(16, buf, NULL) == MAPI_E_INVALID_PARAMETER_, "MAPIAllocateMore(NULL)");
        CHECK(fnMore(16, buf, (LPVOID *)g_ro_page) == MAPI_E_INVALID_PARAMETER_, "MAPIAllocateMore(RO)");
        CHECK(fnMore(16, buf, (LPVOID *)g_na_page) == MAPI_E_INVALID_PARAMETER_, "MAPIAllocateMore(NA)");
        fnFree(buf);
    }
    XMM_GUARD_END("MAPI alloc/more");

    /* 2b. IPropData (SysvScopedLock in GetProps/GetPropList/HrGetPropAccess + fault-safe) */
    if (fnCreateIPr) {
        CHECK(fnCreateIPr(NULL, fnAlloc, fnMore, fnFree, NULL, NULL) == MAPI_E_INVALID_PARAMETER_, "CreateIProp(NULL)");
        CHECK(fnCreateIPr(NULL, fnAlloc, fnMore, fnFree, NULL, (MapiPropData_ **)g_ro_page) == MAPI_E_INVALID_PARAMETER_, "CreateIProp(RO)");
        CHECK(fnCreateIPr(NULL, fnAlloc, fnMore, fnFree, NULL, (MapiPropData_ **)g_na_page) == MAPI_E_INVALID_PARAMETER_, "CreateIProp(NA)");
        MapiPropData_ *ip = NULL;
        HRESULT hr = E_FAIL;
        XMM_GUARD_BEGIN();
        hr = fnCreateIPr(NULL, fnAlloc, fnMore, fnFree, NULL, &ip);
        XMM_GUARD_END("CreateIProp");
        CHECK(hr == S_OK && ip != NULL, "CreateIProp(RW) hr=0x%08lx", (unsigned long)hr);
        if (ip) {
            check_qi_fault_safe("IPropData", (IUnknown *)ip, &kIID_IUnknown);
            SPropValue_ pv;
            memset(&pv, 0, sizeof(pv));
            pv.ulPropTag = 0x3001001Eu;
            pv.Value.lpszA = (char *)"Hello";
            CHECK(ip->lpVtbl->SetProps(ip, 1, &pv, NULL) == S_OK, "IPropData::SetProps");

            ULONG cnt_sent = 0x77777777u;
            SPropValue_ *out_sent = (SPropValue_ *)(uintptr_t)0xDEADBEEFu;
            XMM_GUARD_BEGIN();
            CHECK(ip->lpVtbl->GetProps(ip, NULL, 0, &cnt_sent, (SPropValue_ **)g_ro_page) == MAPI_E_INVALID_PARAMETER_, "GetProps(RW, RO)");
            CHECK(cnt_sent == 0x77777777u, "GetProps clobbered lpcValues on RO lppPropArray (0x%lx)", (unsigned long)cnt_sent);
            CHECK(ip->lpVtbl->GetProps(ip, NULL, 0, (ULONG *)g_ro_page, &out_sent) == MAPI_E_INVALID_PARAMETER_, "GetProps(RO, RW)");
            CHECK(out_sent == (SPropValue_ *)(uintptr_t)0xDEADBEEFu, "GetProps clobbered lppPropArray on RO lpcValues");
            ULONG got_c = 0; SPropValue_ *got_p = NULL;
            CHECK(ip->lpVtbl->GetProps(ip, NULL, 0, &got_c, &got_p) == S_OK && got_c == 1 && got_p != NULL, "GetProps(RW, RW)");
            if (got_p) fnFree(got_p);

            CHECK(ip->lpVtbl->GetPropList(ip, 0, (SPropTagArray_ **)g_ro_page) == MAPI_E_INVALID_PARAMETER_, "GetPropList(RO)");
            SPropTagArray_ *tags = NULL;
            CHECK(ip->lpVtbl->GetPropList(ip, 0, &tags) == S_OK && tags && tags->cValues == 1, "GetPropList(RW)");
            if (tags) fnFree(tags);

            SPropTagArray_ *pa_sent = (SPropTagArray_ *)(uintptr_t)0x12345678u;
            ULONG *acc_sent = (ULONG *)(uintptr_t)0x87654321u;
            CHECK(ip->lpVtbl->HrGetPropAccess(ip, &pa_sent, (ULONG **)g_ro_page) == MAPI_E_INVALID_PARAMETER_, "HrGetPropAccess(RW, RO)");
            CHECK(pa_sent == (SPropTagArray_ *)(uintptr_t)0x12345678u, "HrGetPropAccess clobbered pa on RO acc");
            CHECK(ip->lpVtbl->HrGetPropAccess(ip, (SPropTagArray_ **)g_ro_page, &acc_sent) == MAPI_E_INVALID_PARAMETER_, "HrGetPropAccess(RO, RW)");
            CHECK(acc_sent == (ULONG *)(uintptr_t)0x87654321u, "HrGetPropAccess clobbered acc on RO pa");
            SPropTagArray_ *pa_ok = NULL; ULONG *acc_ok = NULL;
            CHECK(ip->lpVtbl->HrGetPropAccess(ip, &pa_ok, &acc_ok) == S_OK && pa_ok && acc_ok, "HrGetPropAccess(RW, RW)");
            if (pa_ok) fnFree(pa_ok);
            if (acc_ok) fnFree(acc_ok);
            XMM_GUARD_END("IPropData ops");
            ip->lpVtbl->Release(ip);
        }
    }

    /* 2c. CreateTable + IMAPITable multi-out non-clobber */
    if (fnCreateTbl) {
        SPropTagArray_ cols = { 1, { 0x3001001Eu } };
        CHECK(fnCreateTbl(NULL, fnAlloc, fnMore, fnFree, NULL, 0, 0x3001001Eu, &cols, (MapiTableData_ **)g_ro_page) == MAPI_E_INVALID_PARAMETER_, "CreateTable(RO)");
        MapiTableData_ *td = NULL;
        CHECK(fnCreateTbl(NULL, fnAlloc, fnMore, fnFree, NULL, 0, 0x3001001Eu, &cols, &td) == S_OK && td != NULL, "CreateTable(RW)");
        if (td) {
            CHECK(td->lpVtbl->HrGetView(td, NULL, NULL, 0, (MapiTable_ **)g_ro_page) == MAPI_E_INVALID_PARAMETER_, "HrGetView(RO)");
            MapiTable_ *tv = NULL;
            CHECK(td->lpVtbl->HrGetView(td, NULL, NULL, 0, &tv) == S_OK && tv != NULL, "HrGetView(RW)");
            if (tv) {
                check_qi_fault_safe("IMAPITable", (IUnknown *)tv, &kIID_IUnknown);
                ULONG s1 = 0x11111111u, s2 = 0x22222222u, s3 = 0x33333333u;
                XMM_GUARD_BEGIN();
                CHECK(tv->lpVtbl->GetStatus(tv, &s1, (ULONG *)g_ro_page) == MAPI_E_INVALID_PARAMETER_, "GetStatus(RW, RO)");
                CHECK(s1 == 0x11111111u, "GetStatus clobbered status on RO type");
                CHECK(tv->lpVtbl->GetStatus(tv, (ULONG *)g_ro_page, &s2) == MAPI_E_INVALID_PARAMETER_, "GetStatus(RO, RW)");
                CHECK(s2 == 0x22222222u, "GetStatus clobbered type on RO status");
                CHECK(tv->lpVtbl->GetStatus(tv, &s1, &s2) == S_OK, "GetStatus(RW, RW)");

                s1 = 0x11111111u; s2 = 0x22222222u; s3 = 0x33333333u;
                CHECK(tv->lpVtbl->QueryPosition(tv, &s1, (ULONG *)g_ro_page, &s3) == MAPI_E_INVALID_PARAMETER_, "QueryPosition(RW, RO, RW)");
                CHECK(s1 == 0x11111111u && s3 == 0x33333333u, "QueryPosition clobbered on RO num");
                CHECK(tv->lpVtbl->QueryPosition(tv, &s1, &s2, (ULONG *)g_ro_page) == MAPI_E_INVALID_PARAMETER_, "QueryPosition(RW, RW, RO)");
                CHECK(s1 == 0x11111111u && s2 == 0x22222222u, "QueryPosition clobbered on RO den");
                CHECK(tv->lpVtbl->QueryPosition(tv, &s1, &s2, &s3) == S_OK, "QueryPosition(RW, RW, RW)");

                CHECK(tv->lpVtbl->QueryColumns(tv, 0, (SPropTagArray_ **)g_ro_page) == MAPI_E_INVALID_PARAMETER_, "QueryColumns(RO)");
                CHECK(tv->lpVtbl->CreateBookmark(tv, (ULONG *)g_ro_page) == MAPI_E_INVALID_PARAMETER_, "CreateBookmark(RO)");
                CHECK(tv->lpVtbl->QuerySortOrder(tv, (void **)g_ro_page) == MAPI_E_INVALID_PARAMETER_, "QuerySortOrder(RO)");
                CHECK(tv->lpVtbl->QueryRows(tv, 1, 0, (void **)g_ro_page) == MAPI_E_INVALID_PARAMETER_, "QueryRows(RO)");
                XMM_GUARD_END("IMAPITable ops");
                tv->lpVtbl->Release(tv);
            }
            td->lpVtbl->Release(td);
        }
    }

    /* 2d. OpenIMsgSession / OpenIMsgOnIStg / IMessage::CreateAttach non-clobber + rollback */
    if (fnOpenSess && fnCloseSess && fnOpenMsg) {
        CHECK(fnOpenSess(NULL, 0, (void **)g_ro_page) == MAPI_E_INVALID_PARAMETER_, "OpenIMsgSession(RO)");
        void *sess = NULL;
        XMM_GUARD_BEGIN();
        CHECK(fnOpenSess(NULL, 0, &sess) == S_OK && sess != NULL, "OpenIMsgSession(RW)");
        XMM_GUARD_END("OpenIMsgSession");
        if (sess) {
            IStorage *stg = NULL;
            ILockBytes *lb = NULL;
            if (CreateILockBytesOnHGlobal(NULL, TRUE, &lb) == S_OK && lb) {
                if (StgCreateDocfileOnILockBytes(lb, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &stg) == S_OK && stg) {
                    MapiMessage_ *msg = NULL;
                    CHECK(fnOpenMsg(sess, fnAlloc, fnMore, fnFree, NULL, NULL, stg, NULL, 0, 0, (MapiMessage_ **)g_ro_page) == MAPI_E_INVALID_PARAMETER_, "OpenIMsgOnIStg(RO)");
                    CHECK(fnOpenMsg(sess, fnAlloc, fnMore, fnFree, NULL, NULL, stg, NULL, 0, 0, &msg) == S_OK && msg != NULL, "OpenIMsgOnIStg(RW)");
                    if (msg) {
                        ULONG num_sent = 0x55555555u;
                        void *att_sent = (void *)(uintptr_t)0xCAFEBABEu;
                        CHECK(msg->lpVtbl->CreateAttach(msg, NULL, 0, &num_sent, (void **)g_ro_page) == MAPI_E_INVALID_PARAMETER_, "CreateAttach(RW, RO)");
                        CHECK(num_sent == 0x55555555u, "CreateAttach clobbered attNum on RO lppAttach");
                        CHECK(msg->lpVtbl->CreateAttach(msg, NULL, 0, (ULONG *)g_ro_page, &att_sent) == MAPI_E_INVALID_PARAMETER_, "CreateAttach(RO, RW)");
                        CHECK(att_sent == (void *)(uintptr_t)0xCAFEBABEu, "CreateAttach clobbered lppAttach on RO attNum");

                        ULONG att_num = 999u;
                        IUnknown *att = NULL;
                        CHECK(msg->lpVtbl->CreateAttach(msg, NULL, 0, &att_num, (void **)&att) == S_OK && att != NULL, "CreateAttach(RW, RW)");
                        CHECK(att_num == 0u, "CreateAttach rollback check: first valid att_num=%lu (expected 0)", (unsigned long)att_num);
                        if (att) att->lpVtbl->Release(att);
                        CHECK(msg->lpVtbl->OpenAttach(msg, att_num, NULL, 0, (void **)g_ro_page) == MAPI_E_INVALID_PARAMETER_, "OpenAttach(RO)");
                        msg->lpVtbl->Release(msg);
                    }
                    IStorage_Release(stg);
                }
                ILockBytes_Release(lb);
            }
            fnCloseSess(sess);
        }
    }

    /* 2e. OpenTnefStream / ITnef */
    if (fnOpenTnef) {
        IStream *stm = NULL;
        if (CreateStreamOnHGlobal(NULL, TRUE, &stm) == S_OK && stm) {
            CHECK(fnOpenTnef(NULL, stm, (LPSTR)"winmail.dat", 0, NULL, 1, (MapiTnef_ **)g_ro_page) == MAPI_E_INVALID_PARAMETER_, "OpenTnefStream(RO)");
            MapiTnef_ *tnef = NULL;
            CHECK(fnOpenTnef(NULL, stm, (LPSTR)"winmail.dat", 0, NULL, 1, &tnef) == S_OK && tnef != NULL, "OpenTnefStream(RW)");
            if (tnef) {
                XMM_GUARD_BEGIN();
                CHECK(tnef->lpVtbl->OpenTaggedBody(tnef, NULL, 0, NULL) == MAPI_E_INVALID_PARAMETER_, "OpenTaggedBody(NULL)");
                CHECK(tnef->lpVtbl->OpenTaggedBody(tnef, NULL, 0, (void **)g_ro_page) == MAPI_E_INVALID_PARAMETER_, "OpenTaggedBody(RO)");
                IUnknown *body = NULL;
                CHECK(tnef->lpVtbl->OpenTaggedBody(tnef, NULL, 0, (void **)&body) == S_OK && body != NULL, "OpenTaggedBody(RW)");
                if (body) body->lpVtbl->Release(body);
                XMM_GUARD_END("ITnef::OpenTaggedBody");
                tnef->lpVtbl->Release(tnef);
            }
            IStream_Release(stm);
        }
    }

    /* 2f. Multi-out non-clobber on HrEntryIDFromSz, WrapStoreEntryID, ScCreateConversationIndex, PRProviderInit */
    if (fnEidFromSz) {
        ULONG cb_s = 0x11111111u; BYTE *p_s = (BYTE *)(uintptr_t)0xDEADBEEFu;
        CHECK(fnEidFromSz((LPSTR)"DEADBEEF", &cb_s, (BYTE **)g_ro_page) == MAPI_E_INVALID_PARAMETER_, "HrEntryIDFromSz(RW, RO)");
        CHECK(cb_s == 0x11111111u, "HrEntryIDFromSz clobbered cb on RO ptr");
        CHECK(fnEidFromSz((LPSTR)"DEADBEEF", (ULONG *)g_ro_page, &p_s) == MAPI_E_INVALID_PARAMETER_, "HrEntryIDFromSz(RO, RW)");
        CHECK(p_s == (BYTE *)(uintptr_t)0xDEADBEEFu, "HrEntryIDFromSz clobbered ptr on RO cb");
        ULONG cb = 0; BYTE *eid = NULL;
        CHECK(fnEidFromSz((LPSTR)"DEADBEEF", &cb, &eid) == S_OK && cb == 4 && eid != NULL, "HrEntryIDFromSz(RW, RW)");
        if (eid) fnFree(eid);
    }
    if (fnWrapEid) {
        BYTE raw[4] = { 1, 2, 3, 4 };
        ULONG cb_s = 0x22222222u; BYTE *p_s = (BYTE *)(uintptr_t)0xCAFEBABEu;
        CHECK(fnWrapEid(0, (LPSTR)"prov.dll", 4, raw, &cb_s, (BYTE **)g_ro_page) == MAPI_E_INVALID_PARAMETER_, "WrapStoreEntryID(RW, RO)");
        CHECK(cb_s == 0x22222222u, "WrapStoreEntryID clobbered cb on RO ptr");
        CHECK(fnWrapEid(0, (LPSTR)"prov.dll", 4, raw, (ULONG *)g_ro_page, &p_s) == MAPI_E_INVALID_PARAMETER_, "WrapStoreEntryID(RO, RW)");
        CHECK(p_s == (BYTE *)(uintptr_t)0xCAFEBABEu, "WrapStoreEntryID clobbered ptr on RO cb");
    }
    if (fnConvIdx) {
        ULONG cb_s = 0x33333333u; BYTE *p_s = (BYTE *)(uintptr_t)0xFEEDFACEu;
        CHECK(fnConvIdx(0, NULL, &cb_s, (BYTE **)g_ro_page) == MAPI_E_INVALID_PARAMETER_, "ScCreateConversationIndex(RW, RO)");
        CHECK(cb_s == 0x33333333u, "ScCreateConversationIndex clobbered cb on RO ptr");
        CHECK(fnConvIdx(0, NULL, (ULONG *)g_ro_page, &p_s) == MAPI_E_INVALID_PARAMETER_, "ScCreateConversationIndex(RO, RW)");
        CHECK(p_s == (BYTE *)(uintptr_t)0xFEEDFACEu, "ScCreateConversationIndex clobbered ptr on RO cb");
    }
    if (fnPrInit) {
        ULONG ver_s = 0x44444444u; void *obj_s = (void *)(uintptr_t)0xBAD0F00Du;
        CHECK(fnPrInit(NULL, NULL, fnAlloc, fnMore, fnFree, 0, 0, &ver_s, (void **)g_ro_page) == MAPI_E_INVALID_PARAMETER_, "PRProviderInit(RW, RO)");
        CHECK(ver_s == 0x44444444u, "PRProviderInit clobbered ver on RO obj");
        CHECK(fnPrInit(NULL, NULL, fnAlloc, fnMore, fnFree, 0, 0, (ULONG *)g_ro_page, &obj_s) == MAPI_E_INVALID_PARAMETER_, "PRProviderInit(RO, RW)");
        CHECK(obj_s == (void *)(uintptr_t)0xBAD0F00Du, "PRProviderInit clobbered obj on RO ver");
    }

    /* 2g. UNKOBJ_ScCOAllocate / ScCOReallocate / FtAdcFt / MAPIAdminProfiles / MAPIOpenLocalFormContainer / ScMAPIXFromSMAPI */
    if (fnUnkAlloc && fnUnkReall && fnUnkFree) {
        XMM_GUARD_BEGIN();
        CHECK(fnUnkAlloc(NULL, 32, (LPVOID *)g_ro_page) == MAPI_E_INVALID_PARAMETER_, "UNKOBJ_ScCOAllocate(RO)");
        CHECK(fnUnkReall(NULL, 64, (LPVOID *)g_ro_page) == MAPI_E_INVALID_PARAMETER_, "UNKOBJ_ScCOReallocate(RO)");
        CHECK(fnUnkReall(NULL, 64, (LPVOID *)g_na_page) == MAPI_E_INVALID_PARAMETER_, "UNKOBJ_ScCOReallocate(NA)");
        LPVOID mem = NULL;
        CHECK(fnUnkAlloc(NULL, 32, &mem) == S_OK && mem != NULL, "UNKOBJ_ScCOAllocate(RW)");
        if (mem) {
            CHECK(fnUnkReall(NULL, 64, &mem) == S_OK && mem != NULL, "UNKOBJ_ScCOReallocate(RW)");
            fnUnkFree(NULL, mem);
        }
        XMM_GUARD_END("UNKOBJ alloc/realloc");
    }
    if (fnFtAdc) {
        XMM_GUARD_BEGIN();
        WORD c = 1;
        uint64_t r1 = fnFtAdc(UINT64_MAX, 1, &c);
        CHECK(r1 == 1 && c == 1, "FtAdcFt(RW) r=%llu c=%u", (unsigned long long)r1, (unsigned)c);
        uint64_t r2 = fnFtAdc(10, 20, (WORD *)g_ro_page);
        CHECK(r2 == 31, "FtAdcFt(RO, 0xCCCC carry-in) r=%llu", (unsigned long long)r2);
        uint64_t r3 = fnFtAdc(10, 20, (WORD *)g_na_page);
        CHECK(r3 == 30, "FtAdcFt(NA) r=%llu", (unsigned long long)r3);
        XMM_GUARD_END("FtAdcFt");
    }
    if (fnAdminProf) {
        XMM_GUARD_BEGIN();
        CHECK(fnAdminProf(0, NULL) == MAPI_E_INVALID_PARAMETER_, "MAPIAdminProfiles(NULL)");
        CHECK(fnAdminProf(0, (void **)g_ro_page) == MAPI_E_INVALID_PARAMETER_, "MAPIAdminProfiles(RO)");
        XMM_GUARD_END("MAPIAdminProfiles");
    }
    if (fnLocalForm) {
        XMM_GUARD_BEGIN();
        CHECK(fnLocalForm(NULL) == MAPI_E_INVALID_PARAMETER_, "MAPIOpenLocalFormContainer(NULL)");
        CHECK(fnLocalForm((void **)g_ro_page) == MAPI_E_INVALID_PARAMETER_, "MAPIOpenLocalFormContainer(RO)");
        XMM_GUARD_END("MAPIOpenLocalFormContainer");
    }
    if (fnMapixSm) {
        XMM_GUARD_BEGIN();
        CHECK(fnMapixSm(0, 0, NULL, NULL) == MAPI_E_INVALID_PARAMETER_, "ScMAPIXFromSMAPI(NULL)");
        CHECK(fnMapixSm(0, 0, NULL, (void **)g_ro_page) == MAPI_E_INVALID_PARAMETER_, "ScMAPIXFromSMAPI(RO)");
        XMM_GUARD_END("ScMAPIXFromSMAPI");
    }

    /* 2h. CMC fault-safe + cmc_look_up non-clobber */
    if (fnCmcLogon && fnCmcLogoff && fnCmcList && fnCmcLookUp) {
        CHECK(fnCmcLogon(NULL, NULL, NULL, NULL, 0, 100, 0, (ULONG *)g_ro_page, NULL) == CMC_E_INVALID_PARAM_, "cmc_logon(RO)");
        ULONG cs = 0;
        CHECK(fnCmcLogon(NULL, NULL, NULL, NULL, 0, 100, 0, &cs, NULL) == 0 && cs != 0, "cmc_logon(RW)");
        if (cs) {
            XMM_GUARD_BEGIN();
            CHECK(fnCmcList(cs, NULL, 0, NULL, (ULONG *)g_ro_page, 0, NULL, NULL) == CMC_E_INVALID_PARAM_, "cmc_list(RO count)");
            ULONG lcnt = 0;
            CHECK(fnCmcList(cs, NULL, 0, NULL, &lcnt, 0, (void **)g_ro_page, NULL) == CMC_E_INVALID_PARAM_, "cmc_list(RO result)");
            ULONG lk_cnt = 0x66666666u;
            CHECK(fnCmcLookUp(cs, NULL, 0, 0, &lk_cnt, (void **)g_ro_page, NULL) == CMC_E_INVALID_PARAM_, "cmc_look_up(RW, RO)");
            CHECK(lk_cnt == 0x66666666u, "cmc_look_up clobbered count on RO result");
            XMM_GUARD_END("CMC list/look_up");
            fnCmcLogoff(cs, 0, 0, NULL);
        }
    }
    FreeLibrary(h);
}

/* ============================================================================
 * 3. opcservices.cpp: H84-AV-12 Part 15 + SysvScopedLock
 * ============================================================================ */
DEF_GUID(kCLSID_OpcFactory, 0x6B2D6BA0, 0x9F3E, 0x4F27, 0x92, 0x0B, 0x31, 0x3C, 0xC4, 0x26, 0xA3, 0x9E);
DEF_GUID(kIID_IOpcFactory,  0x6D0B4446, 0xCD73, 0x4AB3, 0x94, 0xF4, 0x8C, 0xCD, 0xF6, 0x11, 0x61, 0x54);

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *CreatePackageRootUri)(void *, void **);
    HRESULT (WINAPI *CreatePartUri)(void *, LPCWSTR, void **);
    HRESULT (WINAPI *CreateStreamOnFile)(void *, LPCWSTR, DWORD, void *, DWORD, IStream **);
    HRESULT (WINAPI *CreatePackage)(void *, void **);
    HRESULT (WINAPI *ReadPackageFromStream)(void *, IStream *, DWORD, void **);
    HRESULT (WINAPI *WritePackageToStream)(void *, void *, DWORD, IStream *);
    HRESULT (WINAPI *CreateDigitalSignatureManager)(void *, void *, void **);
} OpcFactoryVtbl_;
typedef struct { const OpcFactoryVtbl_ *lpVtbl; } OpcFactory_;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetPartSet)(void *, void **);
    HRESULT (WINAPI *GetRelationshipSet)(void *, void **);
} OpcPkgVtbl_;
typedef struct { const OpcPkgVtbl_ *lpVtbl; } OpcPkg_;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetPart)(void *, void *, void **);
    HRESULT (WINAPI *CreatePart)(void *, void *, LPCWSTR, INT32, void **);
    HRESULT (WINAPI *DeletePart)(void *, void *);
    HRESULT (WINAPI *PartExists)(void *, void *, BOOL *);
    HRESULT (WINAPI *GetEnumerator)(void *, void **);
} OpcPartSetVtbl_;
typedef struct { const OpcPartSetVtbl_ *lpVtbl; } OpcPartSet_;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetRelationshipSet)(void *, void **);
    HRESULT (WINAPI *GetContentStream)(void *, IStream **);
    HRESULT (WINAPI *GetName)(void *, void **);
    HRESULT (WINAPI *GetContentType)(void *, LPWSTR *);
    HRESULT (WINAPI *GetCompressionOptions)(void *, INT32 *);
} OpcPartVtbl_;
typedef struct { const OpcPartVtbl_ *lpVtbl; } OpcPart_;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *MoveNext)(void *, BOOL *);
    HRESULT (WINAPI *MovePrevious)(void *, BOOL *);
    HRESULT (WINAPI *GetCurrent)(void *, void **);
    HRESULT (WINAPI *Clone)(void *, void **);
} OpcPartEnumVtbl_;
typedef struct { const OpcPartEnumVtbl_ *lpVtbl; } OpcPartEnum_;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetSignatureId)(void *, LPWSTR *);
    HRESULT (WINAPI *SetSignatureId)(void *, LPCWSTR);
    HRESULT (WINAPI *GetSignatureMethod)(void *, LPWSTR *);
    HRESULT (WINAPI *SetSignatureMethod)(void *, LPCWSTR);
    HRESULT (WINAPI *GetDefaultDigestMethod)(void *, LPWSTR *);
    HRESULT (WINAPI *SetDefaultDigestMethod)(void *, LPCWSTR);
} OpcSignOptsVtbl_;
typedef struct { const OpcSignOptsVtbl_ *lpVtbl; } OpcSignOpts_;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetNamespaces)(void *, LPWSTR **, LPWSTR **, uint32_t *);
    HRESULT (WINAPI *GetSignatureId)(void *, LPWSTR *);
    HRESULT (WINAPI *GetSignaturePartName)(void *, void **);
    HRESULT (WINAPI *GetSignatureMethod)(void *, LPWSTR *);
    HRESULT (WINAPI *GetCanonicalizationMethod)(void *, DWORD *);
    HRESULT (WINAPI *GetSignatureValue)(void *, uint8_t **, uint32_t *);
    HRESULT (WINAPI *GetSignaturePartReferenceEnumerator)(void *, void **);
    HRESULT (WINAPI *GetSignatureRelationshipReferenceEnumerator)(void *, void **);
    HRESULT (WINAPI *GetSigningTime)(void *, LPWSTR *);
    HRESULT (WINAPI *GetTimeFormat)(void *, DWORD *);
    HRESULT (WINAPI *GetPackageObjectReference)(void *, void **);
    HRESULT (WINAPI *GetCertificateEnumerator)(void *, void **);
    HRESULT (WINAPI *GetCustomReferenceEnumerator)(void *, void **);
    HRESULT (WINAPI *GetCustomObjectEnumerator)(void *, void **);
    HRESULT (WINAPI *GetSignatureXml)(void *, uint8_t **, uint32_t *);
} OpcDigSigVtbl_;
typedef struct { const OpcDigSigVtbl_ *lpVtbl; } OpcDigSig_;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetSignatureOriginPartName)(void *, void **);
    HRESULT (WINAPI *SetSignatureOriginPartName)(void *, void *);
    HRESULT (WINAPI *GetSignatureEnumerator)(void *, void **);
    HRESULT (WINAPI *RemoveSignature)(void *, void *);
    HRESULT (WINAPI *CreateSigningOptions)(void *, void **);
    HRESULT (WINAPI *Validate)(void *, void *, const void *, DWORD *);
    HRESULT (WINAPI *Sign)(void *, const void *, void *, OpcDigSig_ **);
    HRESULT (WINAPI *ReplaceSignatureXml)(void *, void *, const uint8_t *, uint32_t, OpcDigSig_ **);
} OpcSigMgrVtbl_;
typedef struct { const OpcSigMgrVtbl_ *lpVtbl; } OpcSigMgr_;

static void test_opcservices(void)
{
    HMODULE h = LoadLibraryA("opcservices.dll");
    CHECK(h != NULL, "LoadLibraryA(opcservices.dll)");
    if (h) {
        typedef HRESULT (WINAPI *pDGCO)(REFCLSID, REFIID, void **);
        pDGCO dgco = (pDGCO)(void *)GetProcAddress(h, "DllGetClassObject");
        CHECK(dgco != NULL, "opcservices!DllGetClassObject");
        if (dgco) {
            CHECK(dgco(&kCLSID_OpcFactory, &kIID_IClassFactory, NULL) == E_POINTER, "opc DGCO(NULL)");
            CHECK(dgco(&kCLSID_OpcFactory, &kIID_IClassFactory, (void **)g_ro_page) == E_POINTER, "opc DGCO(RO)");
            CHECK(dgco(&kCLSID_OpcFactory, &kIID_IClassFactory, (void **)g_na_page) == E_POINTER, "opc DGCO(NA)");
        }
        FreeLibrary(h);
    }

    OpcFactory_ *fac = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_OpcFactory, NULL, CLSCTX_INPROC_SERVER, &kIID_IOpcFactory, (void **)&fac);
    CHECK(SUCCEEDED(hr) && fac != NULL, "CoCreateInstance(OpcFactory) hr=0x%08lx", (unsigned long)hr);
    if (!fac) return;
    check_qi_fault_safe("OpcFactory", (IUnknown *)fac, &kIID_IOpcFactory);

    CHECK(fac->lpVtbl->CreatePackageRootUri(fac, (void **)g_ro_page) == E_POINTER, "CreatePackageRootUri(RO)");
    CHECK(fac->lpVtbl->CreatePartUri(fac, L"/a/b.txt", (void **)g_ro_page) == E_POINTER, "CreatePartUri(RO)");
    CHECK(fac->lpVtbl->CreatePackage(fac, (void **)g_ro_page) == E_POINTER, "CreatePackage(RO)");

    OpcPkg_ *pkg = NULL;
    void *uri_rb = NULL, *uri_ok = NULL;
    CHECK(SUCCEEDED(fac->lpVtbl->CreatePackage(fac, (void **)&pkg)) && pkg, "CreatePackage(RW)");
    CHECK(SUCCEEDED(fac->lpVtbl->CreatePartUri(fac, L"/rollback/part.txt", &uri_rb)) && uri_rb, "CreatePartUri(rb)");
    CHECK(SUCCEEDED(fac->lpVtbl->CreatePartUri(fac, L"/ok/part.txt", &uri_ok)) && uri_ok, "CreatePartUri(ok)");

    if (pkg && uri_rb && uri_ok) {
        check_qi_fault_safe("OpcPartUri", (IUnknown *)uri_ok, &kIID_IUnknown);
        OpcPartSet_ *pset = NULL;
        CHECK(pkg->lpVtbl->GetPartSet(pkg, (void **)g_ro_page) == E_POINTER, "GetPartSet(RO)");
        CHECK(SUCCEEDED(pkg->lpVtbl->GetPartSet(pkg, (void **)&pset)) && pset, "GetPartSet(RW)");
        if (pset) {
            /* CreatePart rollback when out-param is RO */
            XMM_GUARD_BEGIN();
            CHECK(pset->lpVtbl->CreatePart(pset, uri_rb, L"text/plain", 0, (void **)g_ro_page) == E_POINTER, "CreatePart(RO)");
            BOOL exists = TRUE;
            CHECK(SUCCEEDED(pset->lpVtbl->PartExists(pset, uri_rb, &exists)) && exists == FALSE,
                  "CreatePart(RO) failed rollback: part still exists (%d)!", (int)exists);
            CHECK(pset->lpVtbl->PartExists(pset, uri_ok, (BOOL *)g_ro_page) == E_POINTER, "PartExists(RO)");
            XMM_GUARD_END("OpcPartSet rollback");

            OpcPart_ *part = NULL;
            CHECK(SUCCEEDED(pset->lpVtbl->CreatePart(pset, uri_ok, L"text/plain", 0, (void **)&part)) && part, "CreatePart(RW)");
            if (part) {
                check_qi_fault_safe("OpcPart", (IUnknown *)part, &kIID_IUnknown);
                CHECK(part->lpVtbl->GetName(part, (void **)g_ro_page) == E_POINTER, "Part::GetName(RO)");
                CHECK(part->lpVtbl->GetContentType(part, (LPWSTR *)g_ro_page) == E_POINTER, "Part::GetContentType(RO)");
                CHECK(part->lpVtbl->GetCompressionOptions(part, (INT32 *)g_ro_page) == E_POINTER, "Part::GetCompressionOptions(RO)");
                CHECK(part->lpVtbl->GetContentStream(part, (IStream **)g_ro_page) == E_POINTER, "Part::GetContentStream(RO)");

                LPWSTR ctype = NULL;
                CHECK(SUCCEEDED(part->lpVtbl->GetContentType(part, &ctype)) && ctype && wcscmp(ctype, L"text/plain") == 0, "Part::GetContentType(RW)");
                if (ctype) CoTaskMemFree(ctype);

                IStream *stm = NULL;
                CHECK(SUCCEEDED(part->lpVtbl->GetContentStream(part, &stm)) && stm, "Part::GetContentStream(RW)");
                if (stm) {
                    check_qi_fault_safe("PartContentStream", (IUnknown *)stm, &kIID_IStream);
                    static const char payload[] = "h87-opc-stream";
                    ULONG wr = 0, rd = 0;
                    XMM_GUARD_BEGIN();
                    CHECK(IStream_Write(stm, payload, (ULONG)(sizeof(payload) - 1), (ULONG *)g_ro_page) == E_POINTER, "PCS::Write(RO pcb)");
                    CHECK(SUCCEEDED(IStream_Write(stm, payload, (ULONG)(sizeof(payload) - 1), &wr)) && wr == sizeof(payload) - 1, "PCS::Write(RW)");
                    LARGE_INTEGER zero = {{0, 0}};
                    ULARGE_INTEGER np = {{0, 0}};
                    CHECK(IStream_Seek(stm, zero, STREAM_SEEK_SET, (ULARGE_INTEGER *)g_ro_page) == E_POINTER, "PCS::Seek(RO)");
                    CHECK(SUCCEEDED(IStream_Seek(stm, zero, STREAM_SEEK_SET, &np)) && np.QuadPart == 0, "PCS::Seek(RW)");
                    CHECK(IStream_Read(stm, g_ro_page, 8, &rd) == E_POINTER, "PCS::Read(RO pv)");
                    CHECK(IStream_Read(stm, (void *)&rd, 4, (ULONG *)g_ro_page) == E_POINTER, "PCS::Read(RO pcb)");
                    char rbuf[32] = {0};
                    CHECK(SUCCEEDED(IStream_Read(stm, rbuf, sizeof(rbuf), &rd)) && rd == sizeof(payload) - 1 && memcmp(rbuf, payload, rd) == 0,
                          "PCS::Read(RW) rd=%lu", (unsigned long)rd);
                    XMM_GUARD_END("PartContentStream ops");
                    IStream_Release(stm);
                }
                part->lpVtbl->Release(part);
            }

            /* Enumerator non-advance on RO MoveNext */
            OpcPartEnum_ *en = NULL;
            CHECK(SUCCEEDED(pset->lpVtbl->GetEnumerator(pset, (void **)&en)) && en, "GetEnumerator(RW)");
            if (en) {
                CHECK(en->lpVtbl->MoveNext(en, (BOOL *)g_ro_page) == E_POINTER, "PartEnum::MoveNext(RO)");
                BOOL has = FALSE;
                CHECK(SUCCEEDED(en->lpVtbl->MoveNext(en, &has)) && has == TRUE, "PartEnum::MoveNext(RW) after RO");
                CHECK(en->lpVtbl->GetCurrent(en, (void **)g_ro_page) == E_POINTER, "PartEnum::GetCurrent(RO)");
                CHECK(en->lpVtbl->Clone(en, (void **)g_ro_page) == E_POINTER, "PartEnum::Clone(RO)");
                en->lpVtbl->Release(en);
            }
            pset->lpVtbl->Release(pset);
        }

        /* Digital signature manager + multi-out non-clobber on GetNamespaces / GetSignatureValue / GetSignatureXml */
        OpcSigMgr_ *sm = NULL;
        CHECK(fac->lpVtbl->CreateDigitalSignatureManager(fac, pkg, (void **)g_ro_page) == E_POINTER, "CreateDigSigMgr(RO)");
        CHECK(SUCCEEDED(fac->lpVtbl->CreateDigitalSignatureManager(fac, pkg, (void **)&sm)) && sm, "CreateDigSigMgr(RW)");
        if (sm) {
            OpcSignOpts_ *opts = NULL;
            CHECK(sm->lpVtbl->CreateSigningOptions(sm, (void **)g_ro_page) == E_POINTER, "CreateSigningOptions(RO)");
            CHECK(SUCCEEDED(sm->lpVtbl->CreateSigningOptions(sm, (void **)&opts)) && opts, "CreateSigningOptions(RW)");
            if (opts) {
                CHECK(SUCCEEDED(opts->lpVtbl->SetSignatureMethod(opts, L"http://www.w3.org/2001/04/xmldsig-more#rsa-sha256")), "SetSignatureMethod");
                CHECK(SUCCEEDED(opts->lpVtbl->SetDefaultDigestMethod(opts, L"http://www.w3.org/2001/04/xmlenc#sha256")), "SetDefaultDigestMethod");
                OpcDigSig_ *sig = NULL;
                DWORD dummy_cert[4] = { 1, 2, 3, 4 };
                CHECK(sm->lpVtbl->Sign(sm, dummy_cert, opts, (OpcDigSig_ **)g_ro_page) == E_POINTER, "Sign(RO)");
                hr = sm->lpVtbl->Sign(sm, dummy_cert, opts, &sig);
                CHECK(SUCCEEDED(hr) && sig != NULL, "Sign(RW) hr=0x%08lx", (unsigned long)hr);
                if (sig) {
                    void *sig_part_uri = NULL;
                    if (SUCCEEDED(sig->lpVtbl->GetSignaturePartName(sig, &sig_part_uri)) && sig_part_uri) {
                        static const char dummy_xml[] = "<Signature xmlns=\"http://www.w3.org/2000/09/xmldsig#\"><SignatureValue>QUJD</SignatureValue></Signature>";
                        CHECK(sm->lpVtbl->ReplaceSignatureXml(sm, sig_part_uri, (const uint8_t *)dummy_xml, (uint32_t)(sizeof(dummy_xml) - 1), (OpcDigSig_ **)g_ro_page) == E_POINTER, "ReplaceSigXml(RO)");
                        OpcDigSig_ *sig2 = NULL;
                        hr = sm->lpVtbl->ReplaceSignatureXml(sm, sig_part_uri, (const uint8_t *)dummy_xml, (uint32_t)(sizeof(dummy_xml) - 1), &sig2);
                        CHECK(SUCCEEDED(hr) && sig2 != NULL, "ReplaceSignatureXml(RW) hr=0x%08lx", (unsigned long)hr);
                        if (sig2) {
                            sig->lpVtbl->Release(sig);
                            sig = sig2;
                        }
                        ((IUnknown *)sig_part_uri)->lpVtbl->Release((IUnknown *)sig_part_uri);
                    }
                    LPWSTR *pfx_s = (LPWSTR *)(uintptr_t)0x11111111u;
                    LPWSTR *ns_s  = (LPWSTR *)(uintptr_t)0x22222222u;
                    uint32_t cnt_s = 0x33333333u;
                    uint8_t *val_s = (uint8_t *)(uintptr_t)0x44444444u;
                    XMM_GUARD_BEGIN();
                    CHECK(sig->lpVtbl->GetNamespaces(sig, &pfx_s, &ns_s, (uint32_t *)g_ro_page) == E_POINTER, "GetNamespaces(RW, RW, RO)");
                    CHECK(pfx_s == (LPWSTR *)(uintptr_t)0x11111111u && ns_s == (LPWSTR *)(uintptr_t)0x22222222u, "GetNamespaces clobbered on RO count");
                    CHECK(sig->lpVtbl->GetNamespaces(sig, &pfx_s, (LPWSTR **)g_ro_page, &cnt_s) == E_POINTER, "GetNamespaces(RW, RO, RW)");
                    CHECK(pfx_s == (LPWSTR *)(uintptr_t)0x11111111u && cnt_s == 0x33333333u, "GetNamespaces clobbered on RO ns");

                    CHECK(sig->lpVtbl->GetSignatureValue(sig, &val_s, (uint32_t *)g_ro_page) == E_POINTER, "GetSignatureValue(RW, RO)");
                    CHECK(val_s == (uint8_t *)(uintptr_t)0x44444444u, "GetSignatureValue clobbered val on RO count");
                    CHECK(sig->lpVtbl->GetSignatureValue(sig, (uint8_t **)g_ro_page, &cnt_s) == E_POINTER, "GetSignatureValue(RO, RW)");
                    CHECK(cnt_s == 0x33333333u, "GetSignatureValue clobbered count on RO val");

                    CHECK(sig->lpVtbl->GetSignatureXml(sig, &val_s, (uint32_t *)g_ro_page) == E_POINTER, "GetSignatureXml(RW, RO)");
                    CHECK(val_s == (uint8_t *)(uintptr_t)0x44444444u, "GetSignatureXml clobbered xml on RO count");
                    CHECK(sig->lpVtbl->GetSignatureXml(sig, (uint8_t **)g_ro_page, &cnt_s) == E_POINTER, "GetSignatureXml(RO, RW)");
                    CHECK(cnt_s == 0x33333333u, "GetSignatureXml clobbered count on RO xml");

                    uint8_t *xml_ok = NULL; uint32_t xml_cnt = 0;
                    CHECK(SUCCEEDED(sig->lpVtbl->GetSignatureXml(sig, &xml_ok, &xml_cnt)) && xml_ok && xml_cnt > 0,
                          "GetSignatureXml(RW, RW) cnt=%u", xml_cnt);
                    if (xml_ok) CoTaskMemFree(xml_ok);
                    uint8_t *val_ok = NULL; uint32_t val_cnt = 0;
                    CHECK(SUCCEEDED(sig->lpVtbl->GetSignatureValue(sig, &val_ok, &val_cnt)) && val_ok && val_cnt == 3,
                          "GetSignatureValue(RW, RW) cnt=%u", val_cnt);
                    if (val_ok) CoTaskMemFree(val_ok);
                    XMM_GUARD_END("OpcDigitalSignature multi-out");
                    sig->lpVtbl->Release(sig);
                }
                ((IUnknown *)opts)->lpVtbl->Release((IUnknown *)opts);
            }
            sm->lpVtbl->Release(sm);
        }
    }
    if (uri_rb) ((IUnknown *)uri_rb)->lpVtbl->Release((IUnknown *)uri_rb);
    if (uri_ok) ((IUnknown *)uri_ok)->lpVtbl->Release((IUnknown *)uri_ok);
    if (pkg) pkg->lpVtbl->Release(pkg);
    fac->lpVtbl->Release(fac);
}

/* ============================================================================
 * 4. shcore_ext.cpp: H84-AV-12 Part 15
 * ============================================================================ */
DEF_GUID(kIID_IRandomAccessStream, 0x905A0FE1, 0xBC53, 0x11DF, 0x8C, 0x49, 0x00, 0x1E, 0x4F, 0xC6, 0x86, 0xDA);

typedef struct IRas_ IRas_;
typedef struct {
    HRESULT (WINAPI *QI)(IRas_ *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IRas_ *);
    ULONG   (WINAPI *Release)(IRas_ *);
    HRESULT (WINAPI *GetIids)(IRas_ *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(IRas_ *, void **);
    HRESULT (WINAPI *GetTrustLevel)(IRas_ *, int *);
    HRESULT (WINAPI *get_Size)(IRas_ *, uint64_t *);
    HRESULT (WINAPI *put_Size)(IRas_ *, uint64_t);
    HRESULT (WINAPI *GetInputStreamAt)(IRas_ *, uint64_t, void **);
    HRESULT (WINAPI *GetOutputStreamAt)(IRas_ *, uint64_t, void **);
    HRESULT (WINAPI *get_Position)(IRas_ *, uint64_t *);
    HRESULT (WINAPI *Seek)(IRas_ *, uint64_t);
    HRESULT (WINAPI *CloneStream)(IRas_ *, IRas_ **);
    HRESULT (WINAPI *get_CanRead)(IRas_ *, uint8_t *);
    HRESULT (WINAPI *get_CanWrite)(IRas_ *, uint8_t *);
} IRasVtbl_;
struct IRas_ { const IRasVtbl_ *lpVtbl; };

static DWORD WINAPI dummy_thread_proc(void *p) { (void)p; return 42u; }

static void test_shcore_ext(void)
{
    HMODULE h = LoadLibraryA("shcore.dll");
    CHECK(h != NULL, "LoadLibraryA(shcore.dll)");
    if (!h) return;

    typedef HRESULT (WINAPI *pDGCO)(REFCLSID, REFIID, void **);
    typedef HRESULT (WINAPI *pDGAF)(void *, void **);
    typedef HRESULT (WINAPI *pIso)(BOOL *);
    typedef HRESULT (WINAPI *pWdag)(void *, BOOL *);
    typedef HRESULT (WINAPI *pTpLife)(DWORD *);
    typedef HRESULT (WINAPI *pRegScaleEvt)(HANDLE, DWORD_PTR *);
    typedef HRESULT (WINAPI *pUnregScaleEvt)(DWORD_PTR);
    typedef HRESULT (WINAPI *pCreateRasOverStm)(IStream *, int, REFIID, void **);
    typedef HRESULT (WINAPI *pCreateStmOverRas)(IUnknown *, REFIID, void **);
    typedef HRESULT (WINAPI *pWriteStr)(IStream *, LPCWSTR);
    typedef HRESULT (WINAPI *pReadStr)(IStream *, LPWSTR *);
    typedef BOOL    (WINAPI *pCreateThr)(DWORD (WINAPI *)(void *), void *, DWORD, DWORD (WINAPI *)(void *), HANDLE *);

    pDGCO            fnDgco   = (pDGCO)(void *)GetProcAddress(h, "DllGetClassObject");
    pDGAF            fnDgaf   = (pDGAF)(void *)GetProcAddress(h, "DllGetActivationFactory");
    pIso             fnIso    = (pIso)(void *)GetProcAddress(h, "IsProcessInIsolatedContainer");
    pWdag            fnWdag   = (pWdag)(void *)GetProcAddress(h, "IsProcessInWDAGContainer");
    pTpLife          fnTpLife = (pTpLife)(void *)GetProcAddress(h, "SHTaskPoolGetCurrentThreadLifetime");
    pRegScaleEvt     fnRegEvt = (pRegScaleEvt)(void *)GetProcAddress(h, "RegisterScaleChangeEvent");
    pUnregScaleEvt   fnUnrEvt = (pUnregScaleEvt)(void *)GetProcAddress(h, "UnregisterScaleChangeEvent");
    pCreateRasOverStm fnRas   = (pCreateRasOverStm)(void *)GetProcAddress(h, "CreateRandomAccessStreamOverStream");
    pCreateStmOverRas fnStm   = (pCreateStmOverRas)(void *)GetProcAddress(h, "CreateStreamOverRandomAccessStream");
    pWriteStr        fnWrStr  = (pWriteStr)(void *)GetProcAddress(h, "IStream_WriteStr");
    pReadStr         fnRdStr  = (pReadStr)(void *)GetProcAddress(h, "IStream_ReadStr");
    pCreateThr       fnCThr   = (pCreateThr)(void *)GetProcAddress(h, "SHCreateThreadWithHandle");

    XMM_GUARD_BEGIN();
    if (fnDgco) {
        CHECK(fnDgco(&kCLSID_WebBrowser, &kIID_IClassFactory, NULL) == E_POINTER, "shcore DGCO(NULL)");
        CHECK(fnDgco(&kCLSID_WebBrowser, &kIID_IClassFactory, (void **)g_ro_page) == E_POINTER, "shcore DGCO(RO)");
        CHECK(fnDgco(&kCLSID_WebBrowser, &kIID_IClassFactory, (void **)g_na_page) == E_POINTER, "shcore DGCO(NA)");
    }
    if (fnDgaf) {
        CHECK(fnDgaf(NULL, NULL) == E_POINTER, "shcore DGAF(NULL)");
        CHECK(fnDgaf(NULL, (void **)g_ro_page) == E_POINTER, "shcore DGAF(RO)");
    }
    if (fnIso) {
        CHECK(fnIso(NULL) == (HRESULT)ERROR_INVALID_PARAMETER, "IsProcessInIsolatedContainer(NULL)");
        CHECK(fnIso((BOOL *)g_ro_page) == (HRESULT)ERROR_INVALID_PARAMETER, "IsProcessInIsolatedContainer(RO)");
        BOOL b = TRUE;
        CHECK(fnIso(&b) == E_NOTIMPL && b == FALSE, "IsProcessInIsolatedContainer(RW)");
    }
    if (fnWdag) {
        CHECK(fnWdag(NULL, (BOOL *)g_ro_page) == (HRESULT)ERROR_INVALID_PARAMETER, "IsProcessInWDAGContainer(RO)");
        BOOL b = TRUE;
        CHECK(fnWdag(NULL, &b) == E_NOTIMPL && b == FALSE, "IsProcessInWDAGContainer(RW)");
    }
    if (fnTpLife) {
        CHECK(FAILED(fnTpLife((DWORD *)g_ro_page)), "SHTaskPoolGetCurrentThreadLifetime(RO)");
        DWORD lt = 99;
        CHECK(SUCCEEDED(fnTpLife(&lt)), "SHTaskPoolGetCurrentThreadLifetime(RW)");
    }
    if (fnRegEvt && fnUnrEvt) {
        HANDLE ev = CreateEventA(NULL, FALSE, FALSE, NULL);
        if (ev) {
            CHECK(FAILED(fnRegEvt(ev, NULL)), "RegisterScaleChangeEvent(NULL)");
            CHECK(FAILED(fnRegEvt(ev, (DWORD_PTR *)g_ro_page)), "RegisterScaleChangeEvent(RO)");
            DWORD_PTR ck = 0;
            CHECK(SUCCEEDED(fnRegEvt(ev, &ck)) && ck != 0, "RegisterScaleChangeEvent(RW)");
            if (ck) CHECK(SUCCEEDED(fnUnrEvt(ck)), "UnregisterScaleChangeEvent");
            CloseHandle(ev);
        }
    }
    if (fnCThr) {
        CHECK(!fnCThr(dummy_thread_proc, NULL, 0, NULL, (HANDLE *)g_ro_page), "SHCreateThreadWithHandle(RO)");
        HANDLE th = NULL;
        CHECK(fnCThr(dummy_thread_proc, NULL, 0, NULL, &th) && th != NULL, "SHCreateThreadWithHandle(RW)");
        if (th) {
            WaitForSingleObject(th, 5000);
            CloseHandle(th);
        }
    }
    XMM_GUARD_END("shcore flat exports");

    /* IStream_WriteStr / IStream_ReadStr + CreateRandomAccessStreamOverStream / CreateStreamOverRandomAccessStream */
    IStream *base_stm = NULL;
    CHECK(CreateStreamOnHGlobal(NULL, TRUE, &base_stm) == S_OK && base_stm != NULL, "CreateStreamOnHGlobal");
    if (base_stm) {
        if (fnWrStr && fnRdStr) {
            CHECK(SUCCEEDED(fnWrStr(base_stm, L"h87-shcore-str")), "IStream_WriteStr");
            LARGE_INTEGER z = {{0, 0}};
            IStream_Seek(base_stm, z, STREAM_SEEK_SET, NULL);
            CHECK(fnRdStr(base_stm, (LPWSTR *)g_ro_page) == E_POINTER, "IStream_ReadStr(RO)");
            IStream_Seek(base_stm, z, STREAM_SEEK_SET, NULL);
            LPWSTR out_s = NULL;
            CHECK(SUCCEEDED(fnRdStr(base_stm, &out_s)) && out_s && wcscmp(out_s, L"h87-shcore-str") == 0, "IStream_ReadStr(RW)");
            if (out_s) CoTaskMemFree(out_s);
        }
        if (fnRas && fnStm) {
            CHECK(fnRas(base_stm, 0, &kIID_IRandomAccessStream, (void **)g_ro_page) == E_POINTER, "CreateRasOverStm(RO)");
            IRas_ *ras = NULL;
            HRESULT hr = E_FAIL;
            XMM_GUARD_BEGIN();
            hr = fnRas(base_stm, 0, &kIID_IRandomAccessStream, (void **)&ras);
            XMM_GUARD_END("CreateRandomAccessStreamOverStream");
            CHECK(SUCCEEDED(hr) && ras != NULL, "CreateRasOverStm(RW) hr=0x%08lx", (unsigned long)hr);
            if (ras) {
                check_qi_fault_safe("RandomAccessStream", (IUnknown *)ras, &kIID_IRandomAccessStream);
                uint64_t sz = 0, pos = 99; uint8_t cr = 0, cw = 0;
                XMM_GUARD_BEGIN();
                CHECK(ras->lpVtbl->GetTrustLevel(ras, (int *)g_ro_page) == E_POINTER, "RAS::GetTrustLevel(RO)");
                CHECK(ras->lpVtbl->get_Size(ras, (uint64_t *)g_ro_page) == E_POINTER, "RAS::get_Size(RO)");
                CHECK(ras->lpVtbl->get_Position(ras, (uint64_t *)g_ro_page) == E_POINTER, "RAS::get_Position(RO)");
                CHECK(ras->lpVtbl->get_CanRead(ras, (uint8_t *)g_ro_page) == E_POINTER, "RAS::get_CanRead(RO)");
                CHECK(ras->lpVtbl->get_CanWrite(ras, (uint8_t *)g_ro_page) == E_POINTER, "RAS::get_CanWrite(RO)");
                CHECK(ras->lpVtbl->GetInputStreamAt(ras, 0, (void **)g_ro_page) == E_POINTER, "RAS::GetInputStreamAt(RO)");
                CHECK(ras->lpVtbl->GetOutputStreamAt(ras, 0, (void **)g_ro_page) == E_POINTER, "RAS::GetOutputStreamAt(RO)");
                CHECK(ras->lpVtbl->CloneStream(ras, (IRas_ **)g_ro_page) == E_POINTER, "RAS::CloneStream(RO)");
                CHECK(SUCCEEDED(ras->lpVtbl->get_Size(ras, &sz)) && sz > 0, "RAS::get_Size(RW)");
                CHECK(SUCCEEDED(ras->lpVtbl->get_Position(ras, &pos)), "RAS::get_Position(RW)");
                CHECK(SUCCEEDED(ras->lpVtbl->get_CanRead(ras, &cr)) && cr == 1, "RAS::get_CanRead(RW)");
                CHECK(SUCCEEDED(ras->lpVtbl->get_CanWrite(ras, &cw)) && cw == 1, "RAS::get_CanWrite(RW)");
                XMM_GUARD_END("RandomAccessStream ops");

                ras->lpVtbl->Release(ras);
            }
        }
        IStream_Release(base_stm);
    }

    /* File-backed RandomAccessStream -> StreamOverRas adapter: QI zero-spill & zero-leak + IStream fault-safe */
    typedef HRESULT (WINAPI *pCreateRasOnFile)(LPCWSTR, DWORD, REFIID, void **);
    pCreateRasOnFile fnRasFile = (pCreateRasOnFile)(void *)GetProcAddress(h, "CreateRandomAccessStreamOnFile");
    if (fnRasFile && fnStm) {
        WCHAR tmp_dir[MAX_PATH], tmp_file[MAX_PATH];
        if (GetTempPathW(MAX_PATH, tmp_dir) > 0 && GetTempFileNameW(tmp_dir, L"h87", 0, tmp_file) != 0) {
            HANDLE fh = CreateFileW(tmp_file, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            if (fh != INVALID_HANDLE_VALUE) {
                DWORD wr = 0;
                WriteFile(fh, "h87-sor-data", 12, &wr, NULL);
                CloseHandle(fh);
            }
            CHECK(fnRasFile(tmp_file, 0, &kIID_IRandomAccessStream, (void **)g_ro_page) == E_POINTER, "CreateRasOnFile(RO)");
            IRas_ *fras = NULL;
            if (SUCCEEDED(fnRasFile(tmp_file, 0, &kIID_IRandomAccessStream, (void **)&fras)) && fras) {
                CHECK(fnStm((IUnknown *)fras, &kIID_IStream, (void **)g_ro_page) == E_POINTER, "CreateStmOverRas(file RO)");
                IStream *sor = NULL;
                CHECK(SUCCEEDED(fnStm((IUnknown *)fras, &kIID_IStream, (void **)&sor)) && sor != NULL, "CreateStmOverRas(file RW)");
                if (sor) {
                    check_qi_fault_safe("StreamOverRas", (IUnknown *)sor, &kIID_IStream);
                    XMM_GUARD_BEGIN();
                    CHECK(FAILED(IStream_Stat(sor, (STATSTG *)g_ro_page, STATFLAG_NONAME)), "StreamOverRas::Stat(RO)");
                    CHECK(IStream_Clone(sor, (IStream **)g_ro_page) == STG_E_INVALIDPOINTER, "StreamOverRas::Clone(RO)");
                    STATSTG st; memset(&st, 0, sizeof(st));
                    CHECK(SUCCEEDED(IStream_Stat(sor, &st, STATFLAG_NONAME)) && st.cbSize.QuadPart == 12, "StreamOverRas::Stat(RW)");
                    XMM_GUARD_END("StreamOverRas ops");
                    IStream_Release(sor);
                }
                fras->lpVtbl->Release(fras);
            }
            DeleteFileW(tmp_file);
        }
    }
    FreeLibrary(h);
}

int main(void)
{
    g_ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    g_na_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    DWORD oldp = 0;
    if (g_ro_page) {
        memset(g_ro_page, 0xCC, 4096);
        VirtualProtect(g_ro_page, 4096, PAGE_READONLY, &oldp);
    }
    CHECK(g_ro_page != NULL && g_na_page != NULL, "guard pages allocated");
    if (!g_ro_page || !g_na_page) return 1;

    PVOID veh = AddVectoredExceptionHandler(1, h87_veh);
    CHECK(veh != NULL, "AddVectoredExceptionHandler");
    CHECK(SUCCEEDED(CoInitializeEx(NULL, COINIT_APARTMENTTHREADED)), "CoInitializeEx");

    test_ieframe_close_seh_unwind();
    test_mapi32();
    test_opcservices();
    test_shcore_ext();

    CoUninitialize();
    if (veh) RemoveVectoredExceptionHandler(veh);
    VirtualFree(g_ro_page, 0, MEM_RELEASE);
    VirtualFree(g_na_page, 0, MEM_RELEASE);

    if (g_fails) {
        fprintf(stderr, "TEST_H87_P2_DLK2_1440 FAIL: %d/%d checks failed\n", g_fails, g_checks);
        return 1;
    }
    printf("TEST_H87_P2_DLK2_1440 OK (%d checks)\n", g_checks);
    return 0;
}
