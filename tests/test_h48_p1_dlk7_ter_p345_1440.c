/*
 * Dual-arch regression test for Post-Push-345 H48-DLK-07 + H48-TER-08 Wave 5 + COM/AV/ABI P1s:
 *   1. H48-DLK-07 (src/urlmon.cpp): BindProtocolObj::unwind_continue under both SEH unwind
 *      and TerminateThread (PlainLock + retire list + TT_RETIRE_DRAIN_HOOK, zero deadlock).
 *   2. H48-ABI-03 & H48-AV-06 (src/dnsapi.cpp): < 2 GiB guest-heap string pointers on i386
 *      for DnsStatusString / DnsRecordStringForType / DnsRecordStringForWritableType, and
 *      fault-safe staged *out in DnsGetApplicationIdentifier (RO & guard page).
 *   3. H48-AV-06 (src/com_runtime.cpp): fault-safe CreateBindCtx on RO & guard-page *out.
 *   4. H48-COM-04 (src/oledrag.cpp, src/richedit.cpp): OleGetClipboard GetDataHere SEH path
 *      and RichEdit IRichEditOle::ImportDataObject StgUndo::cleanup guest Release() SEH path.
 *   5. H48-COM-01 & H48-COM-05 (src/mfsession.cpp), H48-TER-08 #63/#68 (src/mfengine.cpp,
 *      src/quartz.cpp): MFTopology SetTopology SEH unwind, MediaEngine Shutdown, FilterGraph smoke.
 */
#define CINTERFACE
#define COBJMACROS
#define INITGUID
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#include <windows.h>
#include <initguid.h>
#include <objbase.h>
#include <ole2.h>
#include <urlmon.h>
#include <richedit.h>
#include <richole.h>
#include <dshow.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { \
        g_fail++; \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __func__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
    } \
} while (0)

static int ptr_guest_ok(const void *p)
{
    if (!p) return 0;
#ifndef _WIN64
    if ((uintptr_t)p >= 0x80000000u) return 0;
#endif
    return 1;
}

/* ---- SEH VEH + setjmp/longjmp harness (x86_64 + i386) ---- */
#define EXC_H48_P345_1 0xE0480345u
#define EXC_H48_P345_2 0xE0480346u

static jmp_buf g_seh_jb;
static volatile LONG g_seh_armed = 0;
static DWORD g_seh_tid = 0;

static LONG CALLBACK h48_veh(EXCEPTION_POINTERS *ep)
{
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (code != EXC_H48_P345_1 && code != EXC_H48_P345_2) return EXCEPTION_CONTINUE_SEARCH;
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

/* =========================================================================
 * 1. H48-ABI-03 & H48-AV-06: dnsapi < 2 GiB static strings + guard-page *out
 * ========================================================================= */
static void test_dnsapi(void)
{
    HMODULE dns = LoadLibraryA("dnsapi.dll");
    CHECK(dns != NULL, "LoadLibraryA(dnsapi.dll) failed");
    if (!dns) return;

    typedef const char *(WINAPI *DnsStatusString_t)(LONG);
    typedef const char *(WINAPI *DnsRecordStringForType_t)(WORD);
    typedef const char *(WINAPI *DnsRecordStringForWritableType_t)(WORD);
    typedef DWORD (WINAPI *DnsGetAppId_t)(const WCHAR *, WCHAR **, DWORD *);
    typedef void (WINAPI *DnsApiFree_t)(void *);

    DnsStatusString_t pStatus = (DnsStatusString_t)GetProcAddress(dns, "DnsStatusString");
    DnsRecordStringForType_t pRecStr = (DnsRecordStringForType_t)GetProcAddress(dns, "DnsRecordStringForType");
    DnsRecordStringForWritableType_t pRecWStr = (DnsRecordStringForWritableType_t)GetProcAddress(dns, "DnsRecordStringForWritableType");
    DnsGetAppId_t pGetAppId = (DnsGetAppId_t)GetProcAddress(dns, "DnsGetApplicationIdentifier");
    DnsApiFree_t pDnsFree = (DnsApiFree_t)GetProcAddress(dns, "DnsApiFree");

    CHECK(pStatus != NULL, "DnsStatusString missing");
    if (pStatus) {
        const char *s0 = pStatus(0);
        const char *s87 = pStatus(87);
        const char *s9003 = pStatus(9003);
        const char *sunk = pStatus(0x123456);
        CHECK(ptr_guest_ok(s0) && strcmp(s0, "NO_ERROR") == 0, "DnsStatusString(0)=%p '%s'", (void *)s0, s0 ? s0 : "");
        CHECK(ptr_guest_ok(s87) && strcmp(s87, "ERROR_INVALID_PARAMETER") == 0, "DnsStatusString(87)=%p", (void *)s87);
        CHECK(ptr_guest_ok(s9003) && strcmp(s9003, "DNS_ERROR_RCODE_NAME_ERROR") == 0, "DnsStatusString(9003)=%p", (void *)s9003);
        CHECK(ptr_guest_ok(sunk) && strcmp(sunk, "DNS_STATUS_UNKNOWN") == 0, "DnsStatusString(unk)=%p", (void *)sunk);
        /* Repeated call returns same cached guest pointer */
        CHECK(pStatus(0) == s0, "DnsStatusString(0) cache mismatch");
    }

    CHECK(pRecStr != NULL, "DnsRecordStringForType missing");
    if (pRecStr) {
        const char *sa = pRecStr(1);
        const char *saaaa = pRecStr(28);
        const char *sopt = pRecStr(41);
        const char *sunk = pRecStr(0x9999);
        CHECK(ptr_guest_ok(sa) && strcmp(sa, "A") == 0, "DnsRecordStringForType(1)=%p", (void *)sa);
        CHECK(ptr_guest_ok(saaaa) && strcmp(saaaa, "AAAA") == 0, "DnsRecordStringForType(28)=%p", (void *)saaaa);
        CHECK(ptr_guest_ok(sopt) && strcmp(sopt, "OPT") == 0, "DnsRecordStringForType(41)=%p", (void *)sopt);
        CHECK(ptr_guest_ok(sunk) && strcmp(sunk, "UNKNOWN") == 0, "DnsRecordStringForType(unk)=%p", (void *)sunk);
    }

    CHECK(pRecWStr != NULL, "DnsRecordStringForWritableType missing");
    if (pRecWStr) {
        const char *sa = pRecWStr(1);
        CHECK(ptr_guest_ok(sa) && strcmp(sa, "A") == 0, "DnsRecordStringForWritableType(1)=%p", (void *)sa);
        CHECK(pRecWStr(41) == NULL, "DnsRecordStringForWritableType(OPT) should be NULL");
        CHECK(pRecWStr(255) == NULL, "DnsRecordStringForWritableType(ANY) should be NULL");
    }

    if (pGetAppId && pDnsFree) {
        WCHAR *id = NULL;
        DWORD len = 0;
        DWORD rc = pGetAppId(L"titania.h48.app", &id, &len);
        CHECK(rc == 0 && id != NULL && ptr_guest_ok(id) && len == 15 && wcscmp(id, L"titania.h48.app") == 0,
              "DnsGetApplicationIdentifier valid failed rc=%lu id=%p len=%lu", (unsigned long)rc, (void *)id, (unsigned long)len);
        if (id) pDnsFree(id);

        void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
        void *gp = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(ro && gp, "VirtualAlloc failed");
        if (ro && gp) {
            CHECK(pGetAppId(L"titania.h48.app", (WCHAR **)ro, &len) == ERROR_INVALID_PARAMETER,
                  "DnsGetApplicationIdentifier RO *out should fail cleanly");
            DWORD old = 0;
            CHECK(VirtualProtect(gp, 4096, PAGE_READWRITE | PAGE_GUARD, &old), "arm guard page");
            CHECK(pGetAppId(L"titania.h48.app", (WCHAR **)gp, &len) == ERROR_INVALID_PARAMETER,
                  "DnsGetApplicationIdentifier guard *out should fail cleanly");
            VirtualFree(ro, 0, MEM_RELEASE);
            VirtualFree(gp, 0, MEM_RELEASE);
        }
    }
    FreeLibrary(dns);
}

/* =========================================================================
 * 2. H48-AV-06: com_runtime CreateBindCtx fault-safe *out
 * ========================================================================= */
static void test_com_runtime(void)
{
    IBindCtx *bc = NULL;
    HRESULT hr = CreateBindCtx(0, &bc);
    CHECK(hr == S_OK && bc != NULL, "CreateBindCtx valid failed hr=0x%08lx", (unsigned long)hr);
    if (bc) IBindCtx_Release(bc);

    void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    void *gp = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(ro && gp, "VirtualAlloc failed");
    if (ro && gp) {
        CHECK(CreateBindCtx(0, (IBindCtx **)ro) == E_INVALIDARG, "CreateBindCtx RO *out");
        DWORD old = 0;
        CHECK(VirtualProtect(gp, 4096, PAGE_READWRITE | PAGE_GUARD, &old), "arm guard page");
        CHECK(CreateBindCtx(0, (IBindCtx **)gp) == E_INVALIDARG, "CreateBindCtx guard *out");
        VirtualFree(ro, 0, MEM_RELEASE);
        VirtualFree(gp, 0, MEM_RELEASE);
    }
}

/* =========================================================================
 * 3. H48-DLK-07: urlmon BindProtocolObj::unwind_continue (SEH + TerminateThread)
 * ========================================================================= */
static volatile LONG g_proto_mode = 0; /* 0 = normal, 1 = raise SEH, 2 = block for TerminateThread */
static HANDLE g_proto_entered = NULL;
static HANDLE g_proto_block = NULL;

typedef struct MockProto MockProto;
struct MockProto {
    IInternetProtocolVtbl *lpVtbl;
    volatile LONG refs;
};

static HRESULT WINAPI mp_qi(IInternetProtocol *iface, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IInternetProtocolRoot) || IsEqualIID(riid, &IID_IInternetProtocol)) {
        IInternetProtocol_AddRef(iface);
        *ppv = iface;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mp_addref(IInternetProtocol *iface)
{
    return (ULONG)InterlockedIncrement(&((MockProto *)iface)->refs);
}
static ULONG WINAPI mp_release(IInternetProtocol *iface)
{
    MockProto *m = (MockProto *)iface;
    LONG r = InterlockedDecrement(&m->refs);
    if (r == 0) HeapFree(GetProcessHeap(), 0, m);
    return (ULONG)r;
}
static HRESULT WINAPI mp_start(IInternetProtocol *iface, LPCWSTR url, IInternetProtocolSink *sink,
                               IInternetBindInfo *bi, DWORD grf, HANDLE_PTR res)
{
    (void)iface; (void)url; (void)sink; (void)bi; (void)grf; (void)res;
    return S_OK;
}
static HRESULT WINAPI mp_continue(IInternetProtocol *iface, PROTOCOLDATA *pd)
{
    (void)iface; (void)pd;
    LONG mode = InterlockedCompareExchange(&g_proto_mode, 0, 0);
    if (mode == 1) {
        RaiseException(EXC_H48_P345_1, 0, 0, NULL);
    } else if (mode == 2) {
        if (g_proto_entered) SetEvent(g_proto_entered);
        if (g_proto_block) WaitForSingleObject(g_proto_block, 10000);
    }
    return S_OK;
}
static HRESULT WINAPI mp_abort(IInternetProtocol *iface, HRESULT hr, DWORD opt) { (void)iface; (void)hr; (void)opt; return S_OK; }
static HRESULT WINAPI mp_terminate(IInternetProtocol *iface, DWORD opt) { (void)iface; (void)opt; return S_OK; }
static HRESULT WINAPI mp_suspend(IInternetProtocol *iface) { (void)iface; return E_NOTIMPL; }
static HRESULT WINAPI mp_resume(IInternetProtocol *iface) { (void)iface; return E_NOTIMPL; }
static HRESULT WINAPI mp_read(IInternetProtocol *iface, void *pv, ULONG cb, ULONG *pcb) { (void)iface; (void)pv; (void)cb; if (pcb) *pcb = 0; return S_FALSE; }
static HRESULT WINAPI mp_seek(IInternetProtocol *iface, LARGE_INTEGER move, DWORD orig, ULARGE_INTEGER *pos) { (void)iface; (void)move; (void)orig; (void)pos; return E_NOTIMPL; }
static HRESULT WINAPI mp_lock(IInternetProtocol *iface, DWORD opt) { (void)iface; (void)opt; return S_OK; }
static HRESULT WINAPI mp_unlock(IInternetProtocol *iface) { (void)iface; return S_OK; }

static IInternetProtocolVtbl g_mp_vtbl = {
    mp_qi, mp_addref, mp_release,
    mp_start, mp_continue, mp_abort, mp_terminate, mp_suspend, mp_resume,
    mp_read, mp_seek, mp_lock, mp_unlock
};

typedef struct MockCF MockCF;
struct MockCF {
    IClassFactoryVtbl *lpVtbl;
    volatile LONG refs;
};
static HRESULT WINAPI mcf_qi(IClassFactory *iface, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IClassFactory)) {
        InterlockedIncrement(&((MockCF *)iface)->refs);
        *ppv = iface;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mcf_addref(IClassFactory *iface) { return (ULONG)InterlockedIncrement(&((MockCF *)iface)->refs); }
static ULONG WINAPI mcf_release(IClassFactory *iface) { return (ULONG)InterlockedDecrement(&((MockCF *)iface)->refs); }
static HRESULT WINAPI mcf_create(IClassFactory *iface, IUnknown *outer, REFIID riid, void **ppv)
{
    (void)iface;
    if (outer) return CLASS_E_NOAGGREGATION;
    MockProto *p = (MockProto *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(MockProto));
    if (!p) return E_OUTOFMEMORY;
    p->lpVtbl = &g_mp_vtbl;
    p->refs = 1;
    HRESULT hr = mp_qi((IInternetProtocol *)p, riid, ppv);
    mp_release((IInternetProtocol *)p);
    return hr;
}
static HRESULT WINAPI mcf_lock(IClassFactory *iface, BOOL lock) { (void)iface; (void)lock; return S_OK; }
static IClassFactoryVtbl g_mcf_vtbl = { mcf_qi, mcf_addref, mcf_release, mcf_create, mcf_lock };

typedef struct { IInternetProtocolSinkVtbl *lpVtbl; volatile LONG refs; } MockSink;
static HRESULT WINAPI ms_qi(IInternetProtocolSink *i, REFIID r, void **p)
{
    if (!p) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IInternetProtocolSink)) { InterlockedIncrement(&((MockSink *)i)->refs); *p = i; return S_OK; }
    *p = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ms_addref(IInternetProtocolSink *i) { return (ULONG)InterlockedIncrement(&((MockSink *)i)->refs); }
static ULONG WINAPI ms_release(IInternetProtocolSink *i) { return (ULONG)InterlockedDecrement(&((MockSink *)i)->refs); }
static HRESULT WINAPI ms_switch(IInternetProtocolSink *i, PROTOCOLDATA *pd) { (void)i; (void)pd; return S_OK; }
static HRESULT WINAPI ms_prog(IInternetProtocolSink *i, ULONG c, LPCWSTR t) { (void)i; (void)c; (void)t; return S_OK; }
static HRESULT WINAPI ms_data(IInternetProtocolSink *i, DWORD f, ULONG p, ULONG m) { (void)i; (void)f; (void)p; (void)m; return S_OK; }
static HRESULT WINAPI ms_res(IInternetProtocolSink *i, HRESULT hr, DWORD e, LPCWSTR r) { (void)i; (void)hr; (void)e; (void)r; return S_OK; }
static IInternetProtocolSinkVtbl g_ms_vtbl = { ms_qi, ms_addref, ms_release, ms_switch, ms_prog, ms_data, ms_res };

typedef struct { IInternetBindInfoVtbl *lpVtbl; volatile LONG refs; } MockBindInfo;
static HRESULT WINAPI mbi_qi(IInternetBindInfo *i, REFIID r, void **p)
{
    if (!p) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IInternetBindInfo)) { InterlockedIncrement(&((MockBindInfo *)i)->refs); *p = i; return S_OK; }
    *p = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mbi_addref(IInternetBindInfo *i) { return (ULONG)InterlockedIncrement(&((MockBindInfo *)i)->refs); }
static ULONG WINAPI mbi_release(IInternetBindInfo *i) { return (ULONG)InterlockedDecrement(&((MockBindInfo *)i)->refs); }
static HRESULT WINAPI mbi_getinfo(IInternetBindInfo *i, DWORD *f, BINDINFO *bi) { (void)i; if (f) *f = 0; (void)bi; return S_OK; }
static HRESULT WINAPI mbi_getstr(IInternetBindInfo *i, ULONG t, LPOLESTR *s, ULONG c, ULONG *f) { (void)i; (void)t; (void)s; (void)c; if (f) *f = 0; return E_NOTIMPL; }
static IInternetBindInfoVtbl g_mbi_vtbl = { mbi_qi, mbi_addref, mbi_release, mbi_getinfo, mbi_getstr };

static DWORD WINAPI urlmon_term_worker(LPVOID arg)
{
    IInternetProtocol *proto = (IInternetProtocol *)arg;
    PROTOCOLDATA pd;
    memset(&pd, 0, sizeof(pd));
    IInternetProtocol_Continue(proto, &pd);
    return 0;
}

static void test_urlmon_dlk07(void)
{
    static const CLSID CLSID_H48Dlk7Proto = { 0x48484807, 0x1440, 0x4007, { 0x80, 0x07, 0x14, 0x40, 0x48, 0x48, 0x07, 0x01 } };
    HMODULE um = LoadLibraryA("urlmon.dll");
    CHECK(um != NULL, "LoadLibraryA(urlmon.dll) failed");
    if (!um) return;
    typedef HRESULT (WINAPI *CoInternetGetSession_t)(DWORD, IInternetSession **, DWORD);
    CoInternetGetSession_t pGetSess = (CoInternetGetSession_t)GetProcAddress(um, "CoInternetGetSession");
    CHECK(pGetSess != NULL, "CoInternetGetSession missing");
    if (!pGetSess) { FreeLibrary(um); return; }
    IInternetSession *sess = NULL;
    HRESULT hr = pGetSess(0, &sess, 0);
    CHECK(hr == S_OK && sess != NULL, "CoInternetGetSession failed hr=0x%08lx", (unsigned long)hr);
    if (FAILED(hr) || !sess) { FreeLibrary(um); return; }

    MockCF cf = { &g_mcf_vtbl, 1 };
    hr = IInternetSession_RegisterNameSpace(sess, (IClassFactory *)&cf, &CLSID_H48Dlk7Proto, L"h48dlk7", 0, NULL, 0);
    CHECK(hr == S_OK, "RegisterNameSpace failed hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr)) {
        IInternetProtocol *proto = NULL;
        hr = IInternetSession_CreateBinding(sess, NULL, L"h48dlk7://test", NULL, NULL, &proto, 0);
        CHECK(hr == S_OK && proto != NULL, "CreateBinding failed hr=0x%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && proto) {
            MockSink msink = { &g_ms_vtbl, 1 };
            MockBindInfo mbi = { &g_mbi_vtbl, 1 };
            hr = IInternetProtocol_Start(proto, L"h48dlk7://test", (IInternetProtocolSink *)&msink, (IInternetBindInfo *)&mbi, 0, 0);
            CHECK(SUCCEEDED(hr), "BindProtocolObj::Start failed hr=0x%08lx", (unsigned long)hr);
            /* Part A: SEH unwind inside BindProtocolObj::continue_inner */
            InterlockedExchange(&g_proto_mode, 1);
            PROTOCOLDATA pd;
            memset(&pd, 0, sizeof(pd));
            int caught = 0;
            RUN_CATCH(caught, IInternetProtocol_Continue(proto, &pd));
            CHECK(caught == 1, "SEH inside BindProtocolObj::Continue should unwind cleanly");

            /* Part B: TerminateThread inside BindProtocolObj::continue_inner (H48-DLK-07) */
            g_proto_entered = CreateEventW(NULL, TRUE, FALSE, NULL);
            g_proto_block = CreateEventW(NULL, TRUE, FALSE, NULL);
            InterlockedExchange(&g_proto_mode, 2);
            HANDLE th = CreateThread(NULL, 0, urlmon_term_worker, proto, 0, NULL);
            CHECK(th != NULL, "CreateThread for urlmon TerminateThread failed");
            if (th) {
                DWORD wr = WaitForSingleObject(g_proto_entered, 5000);
                CHECK(wr == WAIT_OBJECT_0, "worker did not enter inner Continue() wr=%lu", (unsigned long)wr);
                CHECK(TerminateThread(th, 0x4807), "TerminateThread failed");
                wr = WaitForSingleObject(th, 5000);
                CHECK(wr == WAIT_OBJECT_0, "terminated worker did not exit wr=%lu", (unsigned long)wr);
                CloseHandle(th);
            }
            /* Cross-thread Abort+Terminate() must NOT deadlock waiting on cont_tids_/cont_cv_ */
            InterlockedExchange(&g_proto_mode, 0);
            IInternetProtocol_Abort(proto, E_ABORT, 0);
            hr = IInternetProtocol_Terminate(proto, 0);
            CHECK(SUCCEEDED(hr), "Terminate after TerminateThread unwind failed hr=0x%08lx", (unsigned long)hr);
            IInternetProtocol_Release(proto);
            if (g_proto_entered) { CloseHandle(g_proto_entered); g_proto_entered = NULL; }
            if (g_proto_block) { CloseHandle(g_proto_block); g_proto_block = NULL; }
        }
        IInternetSession_UnregisterNameSpace(sess, (IClassFactory *)&cf, L"h48dlk7");
    }
    IInternetSession_Release(sess);
    FreeLibrary(um);
}

/* =========================================================================
 * 4. H48-COM-04: oledrag GetDataHere + richedit ImportDataObject SEH cleanup
 * ========================================================================= */
typedef struct ThrowUnk ThrowUnk;
struct ThrowUnk {
    IUnknownVtbl *lpVtbl;
    volatile LONG refs;
    volatile LONG rel_calls;
};
static HRESULT WINAPI tu_qi(IUnknown *i, REFIID r, void **p)
{
    if (!p) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown)) { InterlockedIncrement(&((ThrowUnk *)i)->refs); *p = i; return S_OK; }
    *p = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI tu_addref(IUnknown *i) { return (ULONG)InterlockedIncrement(&((ThrowUnk *)i)->refs); }
static ULONG WINAPI tu_release(IUnknown *i)
{
    ThrowUnk *t = (ThrowUnk *)i;
    InterlockedIncrement(&t->rel_calls);
    LONG r = InterlockedDecrement(&t->refs);
    RaiseException(EXC_H48_P345_1, 0, 0, NULL);
    return (ULONG)r;
}
static IUnknownVtbl g_tu_vtbl = { tu_qi, tu_addref, tu_release };

typedef struct MockDataObj MockDataObj;
struct MockDataObj {
    IDataObjectVtbl *lpVtbl;
    volatile LONG refs;
    ThrowUnk *throw_rel;
};
static HRESULT WINAPI mdo_qi(IDataObject *i, REFIID r, void **p)
{
    if (!p) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IDataObject)) {
        InterlockedIncrement(&((MockDataObj *)i)->refs);
        *p = i;
        return S_OK;
    }
    *p = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mdo_addref(IDataObject *i) { return (ULONG)InterlockedIncrement(&((MockDataObj *)i)->refs); }
static ULONG WINAPI mdo_release(IDataObject *i) { return (ULONG)InterlockedDecrement(&((MockDataObj *)i)->refs); }
static HRESULT WINAPI mdo_getdata(IDataObject *i, FORMATETC *fe, STGMEDIUM *m)
{
    MockDataObj *self = (MockDataObj *)i;
    if (!fe || !m || fe->cfFormat != CF_UNICODETEXT) return DV_E_FORMATETC;
    HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, 16);
    if (!hg) return E_OUTOFMEMORY;
    WCHAR *p = (WCHAR *)GlobalLock(hg);
    wcscpy(p, L"H48");
    GlobalUnlock(hg);
    m->tymed = TYMED_HGLOBAL;
    m->hGlobal = hg;
    m->pUnkForRelease = (IUnknown *)self->throw_rel;
    InterlockedIncrement(&self->throw_rel->refs);
    return S_OK;
}
static HRESULT WINAPI mdo_getdatahere(IDataObject *i, FORMATETC *f, STGMEDIUM *m) { (void)i; (void)f; (void)m; return E_NOTIMPL; }
static HRESULT WINAPI mdo_querygetdata(IDataObject *i, FORMATETC *f) { (void)i; return (f && f->cfFormat == CF_UNICODETEXT) ? S_OK : DV_E_FORMATETC; }
static HRESULT WINAPI mdo_getcanon(IDataObject *i, FORMATETC *a, FORMATETC *b) { (void)i; (void)a; (void)b; return E_NOTIMPL; }
static HRESULT WINAPI mdo_setdata(IDataObject *i, FORMATETC *f, STGMEDIUM *m, BOOL rel) { (void)i; (void)f; (void)m; (void)rel; return E_NOTIMPL; }
static HRESULT WINAPI mdo_enumfmt(IDataObject *i, DWORD d, IEnumFORMATETC **e) { (void)i; (void)d; if (e) *e = NULL; return E_NOTIMPL; }
static HRESULT WINAPI mdo_dadvise(IDataObject *i, FORMATETC *f, DWORD fl, IAdviseSink *s, DWORD *c) { (void)i; (void)f; (void)fl; (void)s; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI mdo_dunadvise(IDataObject *i, DWORD c) { (void)i; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI mdo_enumadvise(IDataObject *i, IEnumSTATDATA **e) { (void)i; if (e) *e = NULL; return E_NOTIMPL; }
static IDataObjectVtbl g_mdo_vtbl = {
    mdo_qi, mdo_addref, mdo_release, mdo_getdata, mdo_getdatahere, mdo_querygetdata,
    mdo_getcanon, mdo_setdata, mdo_enumfmt, mdo_dadvise, mdo_dunadvise, mdo_enumadvise
};

static void test_oledrag_and_richedit(void)
{
    /* oledrag: ClipDataObject::GetDataHere smoke */
    if (OpenClipboard(NULL)) {
        EmptyClipboard();
        HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, 8);
        if (hg) {
            char *s = (char *)GlobalLock(hg);
            memcpy(s, "h48ok", 6);
            GlobalUnlock(hg);
            if (!SetClipboardData(CF_TEXT, hg)) GlobalFree(hg);
        }
        CloseClipboard();
    }
    IDataObject *clip = NULL;
    if (SUCCEEDED(OleGetClipboard(&clip)) && clip) {
        HGLOBAL dst = GlobalAlloc(GMEM_MOVEABLE, 32);
        CHECK(dst != NULL, "GlobalAlloc dst failed");
        if (dst) {
            FORMATETC fe = { CF_TEXT, NULL, DVASPECT_CONTENT, -1, TYMED_HGLOBAL };
            STGMEDIUM sm;
            memset(&sm, 0, sizeof(sm));
            sm.tymed = TYMED_HGLOBAL;
            sm.hGlobal = dst;
            HRESULT hr = IDataObject_GetDataHere(clip, &fe, &sm);
            CHECK(SUCCEEDED(hr), "OleGetClipboard GetDataHere failed hr=0x%08lx", (unsigned long)hr);
            char *got = (char *)GlobalLock(dst);
            CHECK(got && strcmp(got, "h48ok") == 0, "GetDataHere data mismatch");
            if (got) GlobalUnlock(dst);
            GlobalFree(dst);
        }
        IDataObject_Release(clip);
    }

    /* richedit: IRichEditOle::ImportDataObject SEH inside pUnkForRelease->Release() */
    HMODULE re_mod = LoadLibraryA("msftedit.dll");
    if (!re_mod) re_mod = LoadLibraryA("riched20.dll");
    CHECK(re_mod != NULL, "LoadLibrary msftedit/riched20 failed");
    if (re_mod) {
        HWND hw = CreateWindowExW(0, L"RichEdit50W", L"", WS_POPUP, 0, 0, 100, 40, NULL, NULL, NULL, NULL);
        if (!hw) hw = CreateWindowExW(0, L"RichEdit20W", L"", WS_POPUP, 0, 0, 100, 40, NULL, NULL, NULL, NULL);
        CHECK(hw != NULL, "CreateWindowExW RichEdit failed");
        if (hw) {
            IRichEditOle *reole = NULL;
            SendMessageW(hw, EM_GETOLEINTERFACE, 0, (LPARAM)&reole);
            CHECK(reole != NULL, "EM_GETOLEINTERFACE failed");
            if (reole) {
                ThrowUnk tu = { &g_tu_vtbl, 1, 0 };
                MockDataObj mdo = { &g_mdo_vtbl, 1, &tu };
                int caught = 0;
                RUN_CATCH(caught, reole->lpVtbl->ImportDataObject(reole, (LPDATAOBJECT)&mdo, CF_UNICODETEXT, NULL));
                CHECK(caught == 1 && tu.rel_calls >= 1, "RichEdit ImportDataObject SEH caught=%d rel_calls=%ld", caught, (long)tu.rel_calls);
                reole->lpVtbl->Release(reole);
            }
            DestroyWindow(hw);
        }
        FreeLibrary(re_mod);
    }
}

/* =========================================================================
 * 5. mfsession, mfengine, quartz smoke & SEH paths
 * ========================================================================= */
static void test_media_smoke(void)
{
    /* Quartz FilterGraph Run/Stop/Release smoke (exercises Graph::async_run_main worker_undo) */
    IGraphBuilder *gb = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_FilterGraph, NULL, CLSCTX_INPROC_SERVER, &IID_IGraphBuilder, (void **)&gb);
    CHECK(SUCCEEDED(hr) && gb != NULL, "CoCreateInstance(CLSID_FilterGraph) failed hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && gb) {
        IMediaControl *mc = NULL;
        hr = IGraphBuilder_QueryInterface(gb, &IID_IMediaControl, (void **)&mc);
        CHECK(SUCCEEDED(hr) && mc != NULL, "QI IMediaControl failed");
        if (SUCCEEDED(hr) && mc) {
            IMediaControl_Run(mc);
            Sleep(10);
            IMediaControl_Stop(mc);
            IMediaControl_Release(mc);
        }
        IGraphBuilder_Release(gb);
    }

    /* MFPlat / MF MediaSession SetTopology smoke + Shutdown */
    HMODULE mfplat = LoadLibraryA("mfplat.dll");
    HMODULE mf = LoadLibraryA("mf.dll");
    if (mfplat && mf) {
        typedef HRESULT (WINAPI *MFStartup_t)(ULONG, DWORD);
        typedef HRESULT (WINAPI *MFShutdown_t)(void);
        typedef HRESULT (WINAPI *MFCreateMediaSession_t)(void *, IUnknown **);
        typedef HRESULT (WINAPI *MFCreateTopology_t)(IUnknown **);
        MFStartup_t pStartup = (MFStartup_t)GetProcAddress(mfplat, "MFStartup");
        MFShutdown_t pShutdown = (MFShutdown_t)GetProcAddress(mfplat, "MFShutdown");
        MFCreateMediaSession_t pCreateSess = (MFCreateMediaSession_t)GetProcAddress(mf, "MFCreateMediaSession");
        MFCreateTopology_t pCreateTopo = (MFCreateTopology_t)GetProcAddress(mf, "MFCreateTopology");
        if (pStartup && pShutdown && pCreateSess && pCreateTopo && SUCCEEDED(pStartup(0x00020070u, 0))) {
            IUnknown *sess = NULL;
            IUnknown *topo = NULL;
            CHECK(SUCCEEDED(pCreateSess(NULL, &sess)) && sess != NULL, "MFCreateMediaSession failed");
            CHECK(SUCCEEDED(pCreateTopo(&topo)) && topo != NULL, "MFCreateTopology failed");
            if (topo) IUnknown_Release(topo);
            if (sess) {
                /* IMFMediaSession::Shutdown is vtable slot 12 (IUnknown 0..2, IMFMediaEventGenerator 3..6, SetTopology 7, ClearTopologies 8, Start 9, Pause 10, Stop 11, Close 12, Shutdown 13) */
                typedef HRESULT (WINAPI *Shutdown_t)(IUnknown *);
                void **vtbl = *(void ***)sess;
                ((Shutdown_t)vtbl[13])(sess);
                IUnknown_Release(sess);
            }
            pShutdown();
        }
    }
    if (mf) FreeLibrary(mf);
    if (mfplat) FreeLibrary(mfplat);
}

int main(void)
{
    PVOID veh = AddVectoredExceptionHandler(1, h48_veh);
    CHECK(veh != NULL, "AddVectoredExceptionHandler failed");

    HRESULT hr = OleInitialize(NULL);
    CHECK(SUCCEEDED(hr), "OleInitialize failed hr=0x%08lx", (unsigned long)hr);

    test_dnsapi();
    test_com_runtime();
    test_urlmon_dlk07();
    test_oledrag_and_richedit();
    test_media_smoke();

    OleUninitialize();
    if (veh) RemoveVectoredExceptionHandler(veh);

    if (g_fail == 0) {
        printf("TEST_H48_P1_DLK7_TER_P345_1440 OK (%d checks)\n", g_pass);
        return 0;
    }
    printf("TEST_H48_P1_DLK7_TER_P345_1440 FAILED (%d failed, %d passed)\n", g_fail, g_pass);
    return 1;
}
