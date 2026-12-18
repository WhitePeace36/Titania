/*
 * Wave 1183: rtworkq AsyncResult lifetime + final sibling fixes.
 *   - RtwqCreateAsyncResult + RtwqPutWorkItem racing the caller's Release and RtwqShutdown: every result
 *     releases its callback exactly once (src/rtworkq.cpp ~AsyncResult, the mfengine addr=0x10 AV)
 *   - DeleteFiber of a forged FIBER_MAGIC stack buffer: ignored (never host free()), buffer untouched;
 *     ConvertFiberToThread on a plain thread; normal create/switch/delete
 *   - CertFindChainInStore with an unmapped pfnFindCallback: CRYPT_E_NOT_FOUND, no fault
 *   - DirectPlay8ThreadPool with an unmapped message handler: SetThreadCount/Close don't call it
 */
#define COBJMACROS
#define INITGUID
#define __WINESRC__   /* mingw's rtworkq.h uses C++ inheritance for RTWQASYNCRESULT without this */
#include <stdio.h>
#include <string.h>
#include <windows.h>
#include <wincrypt.h>
#include <rtworkq.h>
#include <mfobjects.h>
#include "crypt32_fixtures.h"

static int g_fails;
#define CHECK(cond, msg) do { \
    if (!(cond)) { printf("FAIL line %d: %s (err=%lu)\n", __LINE__, msg, (unsigned long)GetLastError()); g_fails++; } \
} while (0)

#define BAD_FN ((void *)(ULONG_PTR)0x1000)

/* ---- rtworkq ---- */
static HRESULT (WINAPI *pRtwqStartup)(void);
static HRESULT (WINAPI *pRtwqShutdown)(void);
static HRESULT (WINAPI *pRtwqCreateAsyncResult)(IUnknown *, IRtwqAsyncCallback *, IUnknown *, IRtwqAsyncResult **);
static HRESULT (WINAPI *pRtwqPutWorkItem)(DWORD, LONG, IRtwqAsyncResult *);

typedef struct { IRtwqAsyncCallback iface; volatile LONG ref, invoked; } StressCb;
static HRESULT WINAPI st_qi(IRtwqAsyncCallback *t, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IRtwqAsyncCallback)) { *out = t; IRtwqAsyncCallback_AddRef(t); return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI st_addref(IRtwqAsyncCallback *t) { return InterlockedIncrement(&((StressCb *)t)->ref); }
static ULONG WINAPI st_release(IRtwqAsyncCallback *t) { return InterlockedDecrement(&((StressCb *)t)->ref); }
static HRESULT WINAPI st_params(IRtwqAsyncCallback *t, DWORD *f, DWORD *q) { (void)t; (void)f; (void)q; return E_NOTIMPL; }
static HRESULT WINAPI st_invoke(IRtwqAsyncCallback *t, IRtwqAsyncResult *r) { (void)r; InterlockedIncrement(&((StressCb *)t)->invoked); return S_OK; }
static IRtwqAsyncCallbackVtbl st_vtbl = { st_qi, st_addref, st_release, st_params, st_invoke };
static StressCb g_cb = { { &st_vtbl }, 1, 0 };

#define STRESS_THREADS 4
#define STRESS_ITEMS 400
static volatile LONG g_put_ok;
static DWORD WINAPI stress_thread(void *p)
{
    DWORD queue = (DWORD)(ULONG_PTR)p;
    for (int i = 0; i < STRESS_ITEMS; i++) {
        IRtwqAsyncResult *r = NULL;
        if (pRtwqCreateAsyncResult(NULL, &g_cb.iface, NULL, &r) != S_OK || !r) continue;
        if (pRtwqPutWorkItem(queue, 0, r) == S_OK) InterlockedIncrement(&g_put_ok);
        IRtwqAsyncResult_Release(r);   /* races the worker's Invoke + final Release */
    }
    return 0;
}
static BOOL settle(LONG want_invoked)
{
    for (int i = 0; i < 10000; i++) {
        if (InterlockedCompareExchange(&g_cb.ref, 0, 0) == 1 && (want_invoked < 0 || g_cb.invoked >= want_invoked)) return TRUE;
        Sleep(1);
    }
    return FALSE;
}
static void test_rtworkq(void)
{
    HMODULE m = LoadLibraryW(L"rtworkq.dll");
    CHECK(m != NULL, "rtworkq.dll");
    if (!m) return;
    pRtwqStartup = (void *)GetProcAddress(m, "RtwqStartup");
    pRtwqShutdown = (void *)GetProcAddress(m, "RtwqShutdown");
    pRtwqCreateAsyncResult = (void *)GetProcAddress(m, "RtwqCreateAsyncResult");
    pRtwqPutWorkItem = (void *)GetProcAddress(m, "RtwqPutWorkItem");
    CHECK(pRtwqStartup && pRtwqShutdown && pRtwqCreateAsyncResult && pRtwqPutWorkItem, "rtworkq exports");
    if (!pRtwqStartup || !pRtwqShutdown || !pRtwqCreateAsyncResult || !pRtwqPutWorkItem) return;

    for (int round = 0; round < 3; round++) {
        CHECK(pRtwqStartup() == S_OK, "RtwqStartup");
        g_put_ok = 0; g_cb.invoked = 0;
        HANDLE th[STRESS_THREADS];
        for (int i = 0; i < STRESS_THREADS; i++)   /* RTWQ_CALLBACK_QUEUE_STANDARD (1) / MULTITHREADED (5) */
            th[i] = CreateThread(NULL, 0, stress_thread, (void *)(ULONG_PTR)(i & 1 ? 5 : 1), 0, NULL);
        if (round == 2) { Sleep(1); CHECK(pRtwqShutdown() == S_OK, "RtwqShutdown mid-flight"); }
        WaitForMultipleObjects(STRESS_THREADS, th, TRUE, 30000);
        for (int i = 0; i < STRESS_THREADS; i++) CloseHandle(th[i]);
        if (round < 2) {
            CHECK(settle(g_put_ok), "every queued item invoked once and released its callback once");
            CHECK(g_put_ok == STRESS_THREADS * STRESS_ITEMS, "all puts accepted while started");
            CHECK(pRtwqShutdown() == S_OK, "RtwqShutdown");
        } else {
            CHECK(settle(-1), "shutdown race: every result (run or dropped) released its callback once");
        }
        CHECK(g_cb.ref == 1, "callback refcount balanced");
    }
}

/* ---- fibers ---- */
static void *g_main_fiber;
static volatile int g_fiber_ran;
static void WINAPI fiber_proc(void *p) { g_fiber_ran = (int)(ULONG_PTR)p; SwitchToFiber(g_main_fiber); }
static void test_fibers(void)
{
    /* a stack buffer that carries "FIBR" everywhere a tt_fiber's magic could be */
    DWORD forged[1024];
    for (int i = 0; i < 1024; i++) forged[i] = 0x52424946;
    DeleteFiber(forged);
    BOOL intact = TRUE;
    for (int i = 0; i < 1024; i++) if (forged[i] != 0x52424946) intact = FALSE;
    CHECK(intact, "DeleteFiber(forged) left the buffer alone");

    SetLastError(0);
    CHECK(!ConvertFiberToThread() && GetLastError() == 1281 /* ERROR_ALREADY_THREAD */, "ConvertFiberToThread on a thread");

    g_main_fiber = ConvertThreadToFiber(NULL);
    CHECK(g_main_fiber != NULL, "ConvertThreadToFiber");
    if (!g_main_fiber) return;
    void *f = CreateFiber(0, fiber_proc, (void *)(ULONG_PTR)42);
    CHECK(f != NULL, "CreateFiber");
    if (f) {
        SwitchToFiber(f);
        CHECK(g_fiber_ran == 42, "fiber ran");
        DeleteFiber(f);
    }
    DeleteFiber(forged);   /* still ignored while a fiber */
    CHECK(ConvertFiberToThread(), "ConvertFiberToThread");
    CHECK(!IsThreadAFiber(), "not a fiber anymore");
}

/* ---- CertFindChainInStore ---- */
static BOOL WINAPI accept_all(PCCERT_CONTEXT c, void *arg) { (void)c; (*(int *)arg)++; return TRUE; }
static void test_find_chain(void)
{
    HCERTSTORE s = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
    CHECK(s && CertAddEncodedCertificateToStore(s, X509_ASN_ENCODING, fx_root_der, sizeof fx_root_der, CERT_STORE_ADD_NEW, NULL), "store");
    CERT_CHAIN_FIND_BY_ISSUER_PARA fp; memset(&fp, 0, sizeof fp);
    fp.cbSize = sizeof fp;
    DWORD flags = CERT_CHAIN_FIND_BY_ISSUER_NO_KEY_FLAG | CERT_CHAIN_FIND_BY_ISSUER_CACHE_ONLY_FLAG;
    int calls = 0; fp.pfnFindCallback = accept_all; fp.pvFindArg = &calls;
    PCCERT_CHAIN_CONTEXT ch = CertFindChainInStore(s, X509_ASN_ENCODING, flags, CERT_CHAIN_FIND_BY_ISSUER, &fp, NULL);
    CHECK(ch && calls == 1, "valid callback reached and accepts");
    if (ch) CertFreeCertificateChain(ch);
    fp.pfnFindCallback = (PFN_CERT_CHAIN_FIND_BY_ISSUER_CALLBACK)BAD_FN;
    SetLastError(0);
    ch = CertFindChainInStore(s, X509_ASN_ENCODING, flags, CERT_CHAIN_FIND_BY_ISSUER, &fp, NULL);
    CHECK(!ch && GetLastError() == (DWORD)CRYPT_E_NOT_FOUND, "unmapped callback rejects cleanly");
    if (ch) CertFreeCertificateChain(ch);
    CertCloseStore(s, 0);
}

/* ---- DirectPlay8ThreadPool ---- */
static const GUID MY_CLSID_DirectPlay8ThreadPool = {0xFC47060E,0x6153,0x4B34,{0xB9,0x75,0x8E,0x41,0x21,0xEB,0x7F,0x3C}};
static const GUID MY_IID_IDirectPlay8ThreadPool  = {0x0D22EE73,0x4A46,0x4A0D,{0x89,0xB2,0x04,0x5B,0x4D,0x66,0x64,0x25}};
typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Initialize)(void *, void *, void *, DWORD);
    HRESULT (WINAPI *Close)(void *, DWORD);
    HRESULT (WINAPI *GetThreadCount)(void *, DWORD, DWORD *, DWORD);
    HRESULT (WINAPI *SetThreadCount)(void *, DWORD, DWORD, DWORD);
    HRESULT (WINAPI *DoWork)(void *, DWORD, DWORD);
} MyTpVtbl;
static volatile LONG g_dp_msgs;
static HRESULT WINAPI dp_handler(void *ctx, DWORD msg, void *data) { (void)ctx; (void)msg; (void)data; InterlockedIncrement(&g_dp_msgs); return S_OK; }
static void test_dp8_threadpool(void)
{
    void *tp = NULL;
    HRESULT hr = CoCreateInstance(&MY_CLSID_DirectPlay8ThreadPool, NULL, CLSCTX_INPROC_SERVER, &MY_IID_IDirectPlay8ThreadPool, &tp);
    CHECK(hr == S_OK && tp, "CoCreateInstance(DirectPlay8ThreadPool)");
    if (!tp) return;
    MyTpVtbl *vt = *(MyTpVtbl **)tp;
    /* valid handler: 2 CREATE_THREAD on SetThreadCount, 2 DESTROY_THREAD on Close */
    CHECK(vt->Initialize(tp, NULL, (void *)dp_handler, 0) == S_OK, "Initialize(valid)");
    CHECK(vt->SetThreadCount(tp, (DWORD)-1, 2, 0) == S_OK, "SetThreadCount(valid)");
    CHECK(vt->Close(tp, 0) == S_OK, "Close(valid)");
    CHECK(g_dp_msgs == 4, "valid handler got create+destroy messages");
    /* unmapped handler: never called */
    CHECK(vt->Initialize(tp, NULL, BAD_FN, 0) == S_OK, "Initialize(unmapped)");
    CHECK(vt->SetThreadCount(tp, (DWORD)-1, 2, 0) == S_OK, "SetThreadCount(unmapped)");
    CHECK(vt->SetThreadCount(tp, (DWORD)-1, 1, 0) == S_OK, "SetThreadCount shrink(unmapped)");
    CHECK(vt->Close(tp, 0) == S_OK, "Close(unmapped)");
    vt->Release(tp);
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    test_rtworkq();
    test_fibers();
    test_find_chain();
    test_dp8_threadpool();
    CoUninitialize();
    if (g_fails) { printf("WAVE_1183 FAIL (%d)\n", g_fails); return 1; }
    printf("WAVE_1183 OK\n");
    return 0;
}
