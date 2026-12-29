/*
 * Hunt-14 P6A regression test (shcore, explorer, shlwapi, shreg, urlmon, shdocvw, qmgr, ieframe, jsproxy):
 *   - H14P6A-1  (shcore_ext.cpp): WinRT Completed*Op vtable probing + AppCall + CallRefs SEH unwind refcount parity
 *   - H14P6A-4  (explorer.cpp): explorer.exe -Embedding message pump on i386 non-LAA (GuestScratch<MSG>)
 *   - H14P6A-16 (shlwapi_com.cpp): probe *out writable + CallRefs/UnwindUndo across guest COM calls
 *   - H14P6A-17 (shlwapi_assoc/ui/reg, shreg): probe guest input/output pointers without SIGSEGV
 *   - H14P6A-18 (urlmon.cpp): RegisterMediaTypeClass CallRefs SEH unwind refcount parity
 *   - H14P6A-19 (shdocvw.cpp): FolderShortcutObj IShellFolder forwarding + probing
 *   - H14P6A-20 (qmgr, urlmon, ieframe_webbrowser): nothrow allocations smoke
 *   - H14P6A-22 (shlwapi_ext.cpp): SHPropertyBag_ReadStrAlloc VariantChangeType SEH unwind + NUL copy
 *   - H14P6A-23 (jsproxy.cpp): read_pac_file EINTR-safe open smoke
 */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <objidl.h>
#include <oaidl.h>
#include <oleauto.h>
#include <shlwapi.h>
#include <shlobj.h>
#include <urlmon.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt " (err=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
        g_fails++; \
    } \
} while (0)

#define SEH_TEST_CODE 0xE0144099u

static jmp_buf g_seh_jmp;
static volatile DWORD g_seh_tid = 0;
static volatile DWORD g_seh_want = 0;
static volatile LONG g_seh_caught = 0;

static LONG CALLBACK seh_veh(PEXCEPTION_POINTERS ep)
{
    if (GetCurrentThreadId() == g_seh_tid &&
        g_seh_want != 0 &&
        ep->ExceptionRecord->ExceptionCode == g_seh_want) {
        g_seh_want = 0;
        InterlockedIncrement(&g_seh_caught);
        longjmp(g_seh_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void *g_noaccess = NULL;
static void *g_ro_page = NULL;

/* ================================================================== H14P6A-1: shcore Completed*Op */
static const GUID IID_IRandomAccessStream_t =
    { 0x905a0fe1, 0xbc53, 0x11df, { 0x8c, 0x49, 0x00, 0x1e, 0x4f, 0xc6, 0x86, 0xda } };
static const GUID IID_IInputStream_t =
    { 0x905a0fe2, 0xbc53, 0x11df, { 0x8c, 0x49, 0x00, 0x1e, 0x4f, 0xc6, 0x86, 0xda } };
static const GUID IID_IOutputStream_t =
    { 0x905a0fe6, 0xbc53, 0x11df, { 0x8c, 0x49, 0x00, 0x1e, 0x4f, 0xc6, 0x86, 0xda } };
static const GUID IID_IAsyncInfo_t =
    { 0x00000036, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID IID_IBuffer_t =
    { 0x905a0fe0, 0xbc53, 0x11df, { 0x8c, 0x49, 0x00, 0x1e, 0x4f, 0xc6, 0x86, 0xda } };
static const GUID IID_IBufferByteAccess_t =
    { 0x905a0fef, 0xbc53, 0x11df, { 0x8c, 0x49, 0x00, 0x1e, 0x4f, 0xc6, 0x86, 0xda } };

typedef struct ComRaw { void **vtbl; } ComRaw;

typedef struct TestBuf {
    void **vtbl;
    void **ba_vtbl;
    LONG refs;
    uint32_t cap;
    uint32_t len;
    BYTE data[32];
} TestBuf;

static HRESULT WINAPI tb_QI(void *s, REFIID riid, void **out)
{
    TestBuf *b = (TestBuf *)s;
    *out = NULL;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IBuffer_t)) {
        InterlockedIncrement(&b->refs); *out = b; return S_OK;
    }
    if (IsEqualIID(riid, &IID_IBufferByteAccess_t)) {
        InterlockedIncrement(&b->refs); *out = &b->ba_vtbl; return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI tb_AddRef(void *s) { return (ULONG)InterlockedIncrement(&((TestBuf *)s)->refs); }
static ULONG WINAPI tb_Release(void *s) { return (ULONG)InterlockedDecrement(&((TestBuf *)s)->refs); }
static HRESULT WINAPI tb_GetIids(void *s, ULONG *c, GUID **i) { (void)s; *c = 0; *i = NULL; return S_OK; }
static HRESULT WINAPI tb_GetClass(void *s, void **n) { (void)s; *n = NULL; return S_OK; }
static HRESULT WINAPI tb_GetTrust(void *s, int *l) { (void)s; *l = 0; return S_OK; }
static HRESULT WINAPI tb_GetCap(void *s, uint32_t *v) { *v = ((TestBuf *)s)->cap; return S_OK; }
static HRESULT WINAPI tb_GetLen(void *s, uint32_t *v) { *v = ((TestBuf *)s)->len; return S_OK; }
static HRESULT WINAPI tb_PutLen(void *s, uint32_t v) { ((TestBuf *)s)->len = v; return S_OK; }

static TestBuf *tb_from_ba(void *s) { return (TestBuf *)((BYTE *)s - offsetof(TestBuf, ba_vtbl)); }
static HRESULT WINAPI tb_ba_QI(void *s, REFIID riid, void **out) { return tb_QI(tb_from_ba(s), riid, out); }
static ULONG WINAPI tb_ba_AddRef(void *s) { return tb_AddRef(tb_from_ba(s)); }
static ULONG WINAPI tb_ba_Release(void *s) { return tb_Release(tb_from_ba(s)); }
static HRESULT WINAPI tb_ba_Buffer(void *s, BYTE **v) { *v = tb_from_ba(s)->data; return S_OK; }

static void *g_tb_vtbl[] = {
    (void *)tb_QI, (void *)tb_AddRef, (void *)tb_Release,
    (void *)tb_GetIids, (void *)tb_GetClass, (void *)tb_GetTrust,
    (void *)tb_GetCap, (void *)tb_GetLen, (void *)tb_PutLen
};
static void *g_tb_ba_vtbl[] = {
    (void *)tb_ba_QI, (void *)tb_ba_AddRef, (void *)tb_ba_Release, (void *)tb_ba_Buffer
};

typedef struct TestHandler {
    void **vtbl;
    LONG refs;
    int throw_on_invoke;
    int invoked;
} TestHandler;

static HRESULT WINAPI th_QI(void *s, REFIID riid, void **out)
{
    (void)riid;
    InterlockedIncrement(&((TestHandler *)s)->refs);
    *out = s;
    return S_OK;
}
static ULONG WINAPI th_AddRef(void *s) { return (ULONG)InterlockedIncrement(&((TestHandler *)s)->refs); }
static ULONG WINAPI th_Release(void *s) { return (ULONG)InterlockedDecrement(&((TestHandler *)s)->refs); }
static HRESULT WINAPI th_Invoke(void *s, void *info, int status)
{
    (void)info; (void)status;
    TestHandler *h = (TestHandler *)s;
    h->invoked++;
    if (h->throw_on_invoke) RaiseException(SEH_TEST_CODE, 0, 0, NULL);
    return S_OK;
}
static void *g_th_vtbl[] = { (void *)th_QI, (void *)th_AddRef, (void *)th_Release, (void *)th_Invoke };

/* Guest IStream whose Clone() returns an invalid-vtable stream (review finding #3 regression test) */
typedef struct BadCloneStream {
    IStreamVtbl *vtbl;
    LONG refs;
    void *bad_clone;
} BadCloneStream;

static HRESULT WINAPI bcs_QI(IStream *s, REFIID riid, void **out)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IStream) || IsEqualIID(riid, &IID_ISequentialStream)) {
        InterlockedIncrement(&((BadCloneStream *)s)->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI bcs_AddRef(IStream *s) { return (ULONG)InterlockedIncrement(&((BadCloneStream *)s)->refs); }
static ULONG WINAPI bcs_Release(IStream *s) { return (ULONG)InterlockedDecrement(&((BadCloneStream *)s)->refs); }
static HRESULT WINAPI bcs_Read(IStream *s, void *pv, ULONG cb, ULONG *pcb) { (void)s; (void)pv; (void)cb; if (pcb) *pcb = 0; return S_OK; }
static HRESULT WINAPI bcs_Write(IStream *s, const void *pv, ULONG cb, ULONG *pcb) { (void)s; (void)pv; (void)cb; if (pcb) *pcb = 0; return S_OK; }
static HRESULT WINAPI bcs_Seek(IStream *s, LARGE_INTEGER m, DWORD o, ULARGE_INTEGER *np) { (void)s; (void)m; (void)o; if (np) np->QuadPart = 0; return S_OK; }
static HRESULT WINAPI bcs_SetSize(IStream *s, ULARGE_INTEGER sz) { (void)s; (void)sz; return S_OK; }
static HRESULT WINAPI bcs_CopyTo(IStream *s, IStream *p, ULARGE_INTEGER cb, ULARGE_INTEGER *r, ULARGE_INTEGER *w) { (void)s; (void)p; (void)cb; (void)r; (void)w; return E_NOTIMPL; }
static HRESULT WINAPI bcs_Commit(IStream *s, DWORD f) { (void)s; (void)f; return S_OK; }
static HRESULT WINAPI bcs_Revert(IStream *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI bcs_Lock(IStream *s, ULARGE_INTEGER o, ULARGE_INTEGER cb, DWORD t) { (void)s; (void)o; (void)cb; (void)t; return E_NOTIMPL; }
static HRESULT WINAPI bcs_Unlock(IStream *s, ULARGE_INTEGER o, ULARGE_INTEGER cb, DWORD t) { (void)s; (void)o; (void)cb; (void)t; return E_NOTIMPL; }
static HRESULT WINAPI bcs_Stat(IStream *s, STATSTG *st, DWORD f)
{
    (void)s; (void)f;
    memset(st, 0, sizeof *st);
    st->type = STGTY_STREAM;
    st->grfMode = STGM_READWRITE;
    return S_OK;
}
static HRESULT WINAPI bcs_Clone(IStream *s, IStream **pp)
{
    *pp = (IStream *)((BadCloneStream *)s)->bad_clone;
    return S_OK;
}
static IStreamVtbl g_bcs_vtbl = {
    bcs_QI, bcs_AddRef, bcs_Release, bcs_Read, bcs_Write, bcs_Seek, bcs_SetSize,
    bcs_CopyTo, bcs_Commit, bcs_Revert, bcs_Lock, bcs_Unlock, bcs_Stat, bcs_Clone
};

static void test_h14p6a_1_shcore(void)
{
    HMODULE shc = LoadLibraryA("shcore.dll");
    CHECK(shc != NULL, "LoadLibrary(shcore.dll) failed");
    if (!shc) return;
    typedef HRESULT (WINAPI *pCreateRas_t)(IStream *, DWORD, REFIID, void **);
    pCreateRas_t pCreateRas = (pCreateRas_t)GetProcAddress(shc, "CreateRandomAccessStreamOverStream");
    CHECK(pCreateRas != NULL, "CreateRandomAccessStreamOverStream missing");
    if (!pCreateRas) return;

    IStream *stm = NULL;
    HRESULT hr = CreateStreamOnHGlobal(NULL, TRUE, &stm);
    CHECK(SUCCEEDED(hr) && stm, "CreateStreamOnHGlobal failed: 0x%08lx", (unsigned long)hr);
    if (FAILED(hr) || !stm) return;

    ComRaw *ras = NULL;
    hr = pCreateRas(stm, 0 /* BSOS_DEFAULT */, &IID_IRandomAccessStream_t, (void **)&ras);
    CHECK(SUCCEEDED(hr) && ras, "CreateRandomAccessStreamOverStream failed: 0x%08lx", (unsigned long)hr);
    if (FAILED(hr) || !ras) { IStream_Release(stm); return; }

    ComRaw *out_stm = NULL, *in_stm = NULL;
    typedef HRESULT (WINAPI *pQI_t)(void *, REFIID, void **);
    typedef ULONG (WINAPI *pAR_t)(void *);
    typedef HRESULT (WINAPI *pFlushAsync_t)(void *, ComRaw **);
    typedef HRESULT (WINAPI *pWriteAsync_t)(void *, void *, ComRaw **);
    typedef HRESULT (WINAPI *pReadAsync_t)(void *, void *, uint32_t, uint32_t, ComRaw **);
    typedef HRESULT (WINAPI *pPutComp_t)(void *, void *);
    typedef HRESULT (WINAPI *pGetComp_t)(void *, void **);
    typedef HRESULT (WINAPI *pClose_t)(void *);

    hr = ((pQI_t)ras->vtbl[0])(ras, &IID_IOutputStream_t, (void **)&out_stm);
    CHECK(SUCCEEDED(hr) && out_stm, "QI IOutputStream failed");
    hr = ((pQI_t)ras->vtbl[0])(ras, &IID_IInputStream_t, (void **)&in_stm);
    CHECK(SUCCEEDED(hr) && in_stm, "QI IInputStream failed");

    /* Fake COM object with unmapped vtable pointer (H14P6A-1: unprobed vtable) */
    ComRaw bad_vtbl_obj = { (void **)g_noaccess };
    /* Fake COM object with non-executable code pointer in Invoke slot */
    void *nx_vtbl[4] = { (void *)th_QI, (void *)th_AddRef, (void *)th_Release, g_ro_page };
    ComRaw nx_slot_obj = { nx_vtbl };

    /* 1a. CompletedBoolOp (FlushAsync): bad vtable & NX slot rejected; SEH unwind leaks 0 refs */
    if (out_stm) {
        ComRaw *bop = NULL;
        hr = ((pFlushAsync_t)out_stm->vtbl[7])(out_stm, &bop);
        CHECK(SUCCEEDED(hr) && bop, "FlushAsync failed: 0x%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && bop) {
            hr = ((pPutComp_t)bop->vtbl[6])(bop, &bad_vtbl_obj);
            CHECK(hr == E_INVALIDARG, "CompletedBoolOp::put_Completed(bad_vtbl) expected E_INVALIDARG, got 0x%08lx", (unsigned long)hr);
            hr = ((pPutComp_t)bop->vtbl[6])(bop, &nx_slot_obj);
            CHECK(hr == E_INVALIDARG, "CompletedBoolOp::put_Completed(nx_slot) expected E_INVALIDARG, got 0x%08lx", (unsigned long)hr);

            TestHandler th = { g_th_vtbl, 1, 1, 0 };
            g_seh_caught = 0;
            g_seh_tid = GetCurrentThreadId();
            g_seh_want = SEH_TEST_CODE;
            if (setjmp(g_seh_jmp) == 0) {
                ((pPutComp_t)bop->vtbl[6])(bop, &th);
            }
            g_seh_want = 0;
            g_seh_tid = 0;
            CHECK(g_seh_caught == 1 && th.invoked == 1, "CompletedBoolOp Invoke SEH not caught (caught=%ld invoked=%d)", (long)g_seh_caught, th.invoked);

            /* Close op to release stored completed handler, then check bop refcount + th refcount */
            ComRaw *ai = NULL;
            if (SUCCEEDED(((pQI_t)bop->vtbl[0])(bop, &IID_IAsyncInfo_t, (void **)&ai)) && ai) {
                ((pClose_t)ai->vtbl[10])(ai);
                ((pAR_t)ai->vtbl[2])(ai);
            }
            ULONG rem = ((pAR_t)bop->vtbl[2])(bop);
            CHECK(rem == 0, "CompletedBoolOp leaked ref on Invoke SEH unwind: remaining refs=%lu", (unsigned long)rem);
            CHECK(th.refs == 1, "CompletedBoolOp leaked handler ref on Invoke SEH unwind: refs=%ld", (long)th.refs);
        }

        /* 1b. CompletedU32Op (WriteAsync): put_Progress(bad_vtbl) + put_Completed SEH unwind */
        TestBuf tb = { g_tb_vtbl, g_tb_ba_vtbl, 1, 32, 4, { 't', 'e', 's', 't' } };
        ComRaw *uop = NULL;
        hr = ((pWriteAsync_t)out_stm->vtbl[6])(out_stm, &tb, &uop);
        CHECK(SUCCEEDED(hr) && uop, "WriteAsync failed: 0x%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && uop) {
            hr = ((pPutComp_t)uop->vtbl[6])(uop, &bad_vtbl_obj); /* put_Progress */
            CHECK(hr == E_INVALIDARG, "CompletedU32Op::put_Progress(bad_vtbl) expected E_INVALIDARG, got 0x%08lx", (unsigned long)hr);
            hr = ((pPutComp_t)uop->vtbl[8])(uop, &bad_vtbl_obj); /* put_Completed */
            CHECK(hr == E_INVALIDARG, "CompletedU32Op::put_Completed(bad_vtbl) expected E_INVALIDARG, got 0x%08lx", (unsigned long)hr);

            TestHandler th = { g_th_vtbl, 1, 1, 0 };
            g_seh_caught = 0;
            g_seh_tid = GetCurrentThreadId();
            g_seh_want = SEH_TEST_CODE;
            if (setjmp(g_seh_jmp) == 0) {
                ((pPutComp_t)uop->vtbl[8])(uop, &th);
            }
            g_seh_want = 0;
            g_seh_tid = 0;
            CHECK(g_seh_caught == 1, "CompletedU32Op Invoke SEH not caught");
            ComRaw *ai = NULL;
            if (SUCCEEDED(((pQI_t)uop->vtbl[0])(uop, &IID_IAsyncInfo_t, (void **)&ai)) && ai) {
                ((pClose_t)ai->vtbl[10])(ai);
                ((pAR_t)ai->vtbl[2])(ai);
            }
            ULONG rem = ((pAR_t)uop->vtbl[2])(uop);
            CHECK(rem == 0, "CompletedU32Op leaked ref on Invoke SEH unwind: remaining=%lu", (unsigned long)rem);
            CHECK(th.refs == 1, "CompletedU32Op leaked handler ref on Invoke SEH unwind: refs=%ld", (long)th.refs);
        }
    }

    /* 1c. CompletedBufOp (ReadAsync): put_Progress(bad_vtbl) + put_Completed SEH unwind */
    if (in_stm) {
        TestBuf tb = { g_tb_vtbl, g_tb_ba_vtbl, 1, 32, 0, {0} };
        ComRaw *rop = NULL;
        hr = ((pReadAsync_t)in_stm->vtbl[6])(in_stm, &tb, 4, 0, &rop);
        CHECK(SUCCEEDED(hr) && rop, "ReadAsync failed: 0x%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && rop) {
            hr = ((pPutComp_t)rop->vtbl[6])(rop, &bad_vtbl_obj); /* put_Progress */
            CHECK(hr == E_INVALIDARG, "CompletedBufOp::put_Progress(bad_vtbl) expected E_INVALIDARG, got 0x%08lx", (unsigned long)hr);
            hr = ((pPutComp_t)rop->vtbl[8])(rop, &bad_vtbl_obj); /* put_Completed */
            CHECK(hr == E_INVALIDARG, "CompletedBufOp::put_Completed(bad_vtbl) expected E_INVALIDARG, got 0x%08lx", (unsigned long)hr);

            TestHandler th = { g_th_vtbl, 1, 1, 0 };
            g_seh_caught = 0;
            g_seh_tid = GetCurrentThreadId();
            g_seh_want = SEH_TEST_CODE;
            if (setjmp(g_seh_jmp) == 0) {
                ((pPutComp_t)rop->vtbl[8])(rop, &th);
            }
            g_seh_want = 0;
            g_seh_tid = 0;
            CHECK(g_seh_caught == 1, "CompletedBufOp Invoke SEH not caught");
            /* Also test get_Completed works while open */
            void *got_h = NULL;
            hr = ((pGetComp_t)rop->vtbl[9])(rop, &got_h);
            CHECK(SUCCEEDED(hr) && got_h == &th, "CompletedBufOp::get_Completed failed: 0x%08lx", (unsigned long)hr);
            if (got_h) th_Release(got_h);

            ComRaw *ai = NULL;
            if (SUCCEEDED(((pQI_t)rop->vtbl[0])(rop, &IID_IAsyncInfo_t, (void **)&ai)) && ai) {
                ((pClose_t)ai->vtbl[10])(ai);
                ((pAR_t)ai->vtbl[2])(ai);
            }
            ULONG rem = ((pAR_t)rop->vtbl[2])(rop);
            CHECK(rem == 0, "CompletedBufOp leaked ref on Invoke SEH unwind: remaining=%lu", (unsigned long)rem);
            CHECK(th.refs == 1, "CompletedBufOp leaked handler ref on Invoke SEH unwind: refs=%ld", (long)th.refs);
        }
    }

    if (in_stm) ((pAR_t)in_stm->vtbl[2])(in_stm);
    if (out_stm) ((pAR_t)out_stm->vtbl[2])(out_stm);
    ((pAR_t)ras->vtbl[2])(ras);
    IStream_Release(stm);

    /* 1d (R1 review #3): GetInputStreamAt/GetOutputStreamAt must fail (not return S_OK with empty stm)
     * when Clone() returns a stream whose vtable cannot be retained. */
    {
        BadCloneStream bcs = { &g_bcs_vtbl, 1, &bad_vtbl_obj };
        ComRaw *ras2 = NULL;
        hr = pCreateRas((IStream *)&bcs, 0, &IID_IRandomAccessStream_t, (void **)&ras2);
        CHECK(SUCCEEDED(hr) && ras2, "CreateRandomAccessStreamOverStream(BadCloneStream) failed: 0x%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && ras2) {
            typedef HRESULT (WINAPI *pGetAt_t)(void *, uint64_t, ComRaw **);
            ComRaw *pi = (ComRaw *)(uintptr_t)0xdeadbeef;
            ComRaw *po = (ComRaw *)(uintptr_t)0xdeadbeef;
            hr = ((pGetAt_t)ras2->vtbl[8])(ras2, 0, &pi);
            CHECK(FAILED(hr) && pi == NULL, "GetInputStreamAt(bad clone) expected failure + NULL, got hr=0x%08lx pi=%p", (unsigned long)hr, (void *)pi);
            hr = ((pGetAt_t)ras2->vtbl[9])(ras2, 0, &po);
            CHECK(FAILED(hr) && po == NULL, "GetOutputStreamAt(bad clone) expected failure + NULL, got hr=0x%08lx po=%p", (unsigned long)hr, (void *)po);
            ((pAR_t)ras2->vtbl[2])(ras2);
        }
        CHECK(bcs.refs == 1, "BadCloneStream refcount unbalanced: refs=%ld", (long)bcs.refs);
    }
}

/* ================================================================== H14P6A-16 & H14P6A-22: shlwapi_com & shlwapi_ext */
typedef struct ThrowComObj {
    void **vtbl;
    LONG refs;
    LONG releases;
    int mode; /* 0 = OleWindow, 1 = IPropertyBag ReadStream/ReadStrAlloc, 2 = IUnknown throw QI, 3 = IDispatch throw Invoke */
    struct ThrowComObj *child;
} ThrowComObj;

static const GUID IID_IOleWindow_t =
    { 0x00000114, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID IID_IServiceProvider_t =
    { 0x6d5140c1, 0x7436, 0x11ce, { 0x80, 0x34, 0x00, 0xaa, 0x00, 0x60, 0x09, 0xfa } };
static const GUID IID_IOleCommandTarget_t =
    { 0xb722bccb, 0x4e68, 0x101b, { 0xa2, 0xbc, 0x00, 0xaa, 0x00, 0x40, 0x47, 0x70 } };

static HRESULT WINAPI tc_QI(void *s, REFIID riid, void **out)
{
    ThrowComObj *o = (ThrowComObj *)s;
    *out = NULL;
    if (o->mode == 2) RaiseException(SEH_TEST_CODE, 0, 0, NULL);
    if (o->mode == 0 && (IsEqualIID(riid, &IID_IOleWindow_t) || IsEqualIID(riid, &IID_IServiceProvider_t))) {
        InterlockedIncrement(&o->refs);
        *out = o;
        return S_OK;
    }
    if (o->mode == 3 && (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IDispatch))) {
        InterlockedIncrement(&o->refs);
        *out = o;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI tc_AddRef(void *s) { return (ULONG)InterlockedIncrement(&((ThrowComObj *)s)->refs); }
static ULONG WINAPI tc_Release(void *s)
{
    ThrowComObj *o = (ThrowComObj *)s;
    InterlockedIncrement(&o->releases);
    return (ULONG)InterlockedDecrement(&o->refs);
}
static HRESULT WINAPI tc_GetWindow(void *s, HWND *phwnd)
{
    ThrowComObj *o = (ThrowComObj *)s;
    (void)phwnd;
    if (o->mode == 0) RaiseException(SEH_TEST_CODE, 0, 0, NULL);
    return E_FAIL;
}
static HRESULT WINAPI tc_QS(void *s, REFGUID sid, REFIID iid, void **out)
{
    ThrowComObj *o = (ThrowComObj *)s;
    (void)sid;
    if (IsEqualIID(iid, &IID_IOleCommandTarget_t) && o->child) {
        InterlockedIncrement(&o->child->refs);
        *out = o->child;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static HRESULT WINAPI tc_QueryStatus(void *s, const GUID *g, ULONG n, void *c, void *t)
{ (void)s; (void)g; (void)n; (void)c; (void)t; return S_OK; }
static HRESULT WINAPI tc_Exec(void *s, const GUID *g, DWORD id, DWORD opt, VARIANT *in, VARIANT *out)
{ (void)s; (void)g; (void)id; (void)opt; (void)in; (void)out; RaiseException(SEH_TEST_CODE, 0, 0, NULL); return E_FAIL; }

/* IDispatch throwing on Invoke */
static HRESULT WINAPI td_GetTypeInfoCount(void *s, UINT *c) { (void)s; *c = 0; return S_OK; }
static HRESULT WINAPI td_GetTypeInfo(void *s, UINT i, LCID l, ITypeInfo **t) { (void)s; (void)i; (void)l; *t = NULL; return E_NOTIMPL; }
static HRESULT WINAPI td_GetIDs(void *s, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *d)
{ (void)s; (void)r; (void)n; (void)c; (void)l; (void)d; return E_NOTIMPL; }
static HRESULT WINAPI td_Invoke(void *s, DISPID id, REFIID r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *ae)
{
    (void)s; (void)id; (void)r; (void)l; (void)f; (void)dp; (void)res; (void)ei; (void)ae;
    RaiseException(SEH_TEST_CODE, 0, 0, NULL);
    return E_FAIL;
}

/* IPropertyBag */
static HRESULT WINAPI bag_Read(void *s, LPCOLESTR name, VARIANT *v, void *errlog)
{
    ThrowComObj *o = (ThrowComObj *)s;
    (void)errlog;
    if (lstrcmpiW(name, L"throw_read") == 0) {
        RaiseException(SEH_TEST_CODE, 0, 0, NULL);
    }
    if (lstrcmpiW(name, L"stream") == 0 && o->child) {
        v->vt = VT_UNKNOWN;
        v->punkVal = (IUnknown *)o->child;
        InterlockedIncrement(&o->child->refs);
        return S_OK;
    }
    if (lstrcmpiW(name, L"disp") == 0 && o->child) {
        v->vt = VT_DISPATCH;
        v->pdispVal = (IDispatch *)o->child;
        InterlockedIncrement(&o->child->refs);
        return S_OK;
    }
    if (lstrcmpiW(name, L"hello") == 0) {
        v->vt = VT_BSTR;
        v->bstrVal = SysAllocString(L"world1440");
        return S_OK;
    }
    return E_INVALIDARG;
}
static HRESULT WINAPI bag_Write(void *s, LPCOLESTR name, VARIANT *v)
{
    (void)s; (void)name; (void)v;
    RaiseException(SEH_TEST_CODE, 0, 0, NULL);
    return S_OK;
}

static void *g_win_vtbl[] = { (void *)tc_QI, (void *)tc_AddRef, (void *)tc_Release, (void *)tc_GetWindow };
static void *g_sp_vtbl[]  = { (void *)tc_QI, (void *)tc_AddRef, (void *)tc_Release, (void *)tc_QS };
static void *g_ct_vtbl[]  = { (void *)tc_QI, (void *)tc_AddRef, (void *)tc_Release, (void *)tc_QueryStatus, (void *)tc_Exec };
static void *g_unk_vtbl[] = { (void *)tc_QI, (void *)tc_AddRef, (void *)tc_Release };
static void *g_bag_vtbl[] = { (void *)tc_QI, (void *)tc_AddRef, (void *)tc_Release, (void *)bag_Read, (void *)bag_Write };
static void *g_disp_vtbl[] = {
    (void *)tc_QI, (void *)tc_AddRef, (void *)tc_Release,
    (void *)td_GetTypeInfoCount, (void *)td_GetTypeInfo, (void *)td_GetIDs, (void *)td_Invoke
};

static void test_h14p6a_16_and_22_shlwapi_com(void)
{
    HMODULE shl = LoadLibraryA("shlwapi.dll");
    CHECK(shl != NULL, "LoadLibrary(shlwapi.dll) failed");
    if (!shl) return;

    typedef HRESULT (WINAPI *pGetSite_t)(IUnknown *, REFIID, void **);
    typedef HRESULT (WINAPI *pQueryService_t)(IUnknown *, REFGUID, REFIID, void **);
    typedef HRESULT (WINAPI *pQueryServiceExec_t)(IUnknown *, REFGUID, const GUID *, DWORD, DWORD, VARIANT *, VARIANT *);
    typedef HRESULT (WINAPI *pGetWindow_t)(IUnknown *, HWND *);
    typedef HRESULT (WINAPI *pReadStream_t)(IUnknown *, LPCWSTR, void **);
    typedef HRESULT (WINAPI *pWriteStr_t)(IUnknown *, LPCWSTR, LPCWSTR);
    typedef HRESULT (WINAPI *pReadStrAlloc_t)(IUnknown *, LPCWSTR, LPWSTR *);
    typedef HRESULT (WINAPI *pReadGUID_t)(IUnknown *, LPCWSTR, GUID *);

    pGetSite_t pGetSite = (pGetSite_t)GetProcAddress(shl, "IUnknown_GetSite");
    pQueryService_t pQS = (pQueryService_t)GetProcAddress(shl, "IUnknown_QueryService");
    pQueryServiceExec_t pQSE = (pQueryServiceExec_t)GetProcAddress(shl, "IUnknown_QueryServiceExec");
    pGetWindow_t pGW = (pGetWindow_t)GetProcAddress(shl, "IUnknown_GetWindow");
    pReadStream_t pReadStm = (pReadStream_t)GetProcAddress(shl, "SHPropertyBag_ReadStream");
    if (!pReadStm) pReadStm = (pReadStream_t)GetProcAddress(shl, (LPCSTR)531);
    pWriteStr_t pWriteStr = (pWriteStr_t)GetProcAddress(shl, "SHPropertyBag_WriteStr");
    if (!pWriteStr) pWriteStr = (pWriteStr_t)GetProcAddress(shl, (LPCSTR)495);
    pReadStrAlloc_t pReadStrAlloc = (pReadStrAlloc_t)GetProcAddress(shl, "SHPropertyBag_ReadStrAlloc");
    pReadGUID_t pReadGUID = (pReadGUID_t)GetProcAddress(shl, "SHPropertyBag_ReadGUID");
    if (!pReadGUID) pReadGUID = (pReadGUID_t)GetProcAddress(shl, (LPCSTR)505);

    /* 16a: unwritable *out must not fault */
    if (pGetSite) {
        HRESULT hr = pGetSite(NULL, &IID_IUnknown, (void **)g_ro_page);
        CHECK(FAILED(hr), "IUnknown_GetSite(ro_page) expected failure, got 0x%08lx", (unsigned long)hr);
    }
    if (pQS) {
        HRESULT hr = pQS(NULL, &IID_IUnknown, &IID_IUnknown, (void **)g_ro_page);
        CHECK(FAILED(hr), "IUnknown_QueryService(ro_page) expected failure, got 0x%08lx", (unsigned long)hr);
    }

    /* 16b: IUnknown_GetWindow SEH unwind must not leak IOleWindow ref */
    if (pGW) {
        ThrowComObj win = { g_win_vtbl, 1, 0, 0, NULL };
        HWND hw = NULL;
        g_seh_caught = 0; g_seh_tid = GetCurrentThreadId(); g_seh_want = SEH_TEST_CODE;
        if (setjmp(g_seh_jmp) == 0) pGW((IUnknown *)&win, &hw);
        g_seh_want = 0; g_seh_tid = 0;
        CHECK(g_seh_caught == 1, "IUnknown_GetWindow SEH not caught");
        CHECK(win.refs == 1, "IUnknown_GetWindow leaked IOleWindow ref on SEH unwind: refs=%ld", (long)win.refs);
    }

    /* 16c: IUnknown_QueryServiceExec SEH unwind must not leak IOleCommandTarget ref */
    if (pQSE) {
        ThrowComObj ct = { g_ct_vtbl, 1, 0, 0, NULL };
        ThrowComObj sp = { g_sp_vtbl, 1, 0, 0, &ct };
        g_seh_caught = 0; g_seh_tid = GetCurrentThreadId(); g_seh_want = SEH_TEST_CODE;
        if (setjmp(g_seh_jmp) == 0) pQSE((IUnknown *)&sp, &IID_IOleCommandTarget_t, NULL, 1, 0, NULL, NULL);
        g_seh_want = 0; g_seh_tid = 0;
        CHECK(g_seh_caught == 1, "IUnknown_QueryServiceExec SEH not caught");
        CHECK(ct.refs == 1, "IUnknown_QueryServiceExec leaked IOleCommandTarget ref: refs=%ld", (long)ct.refs);
        CHECK(sp.refs == 1, "IUnknown_QueryServiceExec leaked IServiceProvider ref: refs=%ld", (long)sp.refs);
    }

    /* 16d: SHPropertyBag_ReadStream SEH unwind in punkVal->QI must not leak punkVal */
    if (pReadStm) {
        ThrowComObj unk = { g_unk_vtbl, 1, 0, 2, NULL };
        ThrowComObj bag = { g_bag_vtbl, 1, 0, 1, &unk };
        void *stm_out = NULL;
        g_seh_caught = 0; g_seh_tid = GetCurrentThreadId(); g_seh_want = SEH_TEST_CODE;
        if (setjmp(g_seh_jmp) == 0) pReadStm((IUnknown *)&bag, L"stream", &stm_out);
        g_seh_want = 0; g_seh_tid = 0;
        CHECK(g_seh_caught == 1, "SHPropertyBag_ReadStream SEH not caught");
        CHECK(unk.refs == 1, "SHPropertyBag_ReadStream leaked punkVal ref on SEH unwind: refs=%ld", (long)unk.refs);
    }

    /* 16e: SHPropertyBag_WriteStr SEH unwind must not crash */
    if (pWriteStr) {
        ThrowComObj bag = { g_bag_vtbl, 1, 0, 1, NULL };
        g_seh_caught = 0; g_seh_tid = GetCurrentThreadId(); g_seh_want = SEH_TEST_CODE;
        if (setjmp(g_seh_jmp) == 0) pWriteStr((IUnknown *)&bag, L"k", L"val");
        g_seh_want = 0; g_seh_tid = 0;
        CHECK(g_seh_caught == 1, "SHPropertyBag_WriteStr SEH not caught");
    }

    /* 16f (R1 review #2): SHPropertyBag_ReadGUID SEH unwind inside bag->Read must not leak heap VARIANT */
    if (pReadGUID) {
        ThrowComObj bag = { g_bag_vtbl, 1, 0, 1, NULL };
        GUID g = {0};
        g_seh_caught = 0; g_seh_tid = GetCurrentThreadId(); g_seh_want = SEH_TEST_CODE;
        if (setjmp(g_seh_jmp) == 0) pReadGUID((IUnknown *)&bag, L"throw_read", &g);
        g_seh_want = 0; g_seh_tid = 0;
        CHECK(g_seh_caught == 1, "SHPropertyBag_ReadGUID bag->Read SEH not caught");
    }

    /* 22: SHPropertyBag_ReadStrAlloc SEH unwind in VariantChangeType (VT_DISPATCH) and bag->Read (R1 review #1) */
    if (pReadStrAlloc) {
        ThrowComObj disp = { g_disp_vtbl, 1, 0, 3, NULL };
        ThrowComObj bag = { g_bag_vtbl, 1, 0, 1, &disp };
        LPWSTR out_s = NULL;
        g_seh_caught = 0; g_seh_tid = GetCurrentThreadId(); g_seh_want = SEH_TEST_CODE;
        if (setjmp(g_seh_jmp) == 0) pReadStrAlloc((IUnknown *)&bag, L"throw_read", &out_s);
        g_seh_want = 0; g_seh_tid = 0;
        CHECK(g_seh_caught == 1, "SHPropertyBag_ReadStrAlloc bag->Read SEH not caught");

        g_seh_caught = 0; g_seh_tid = GetCurrentThreadId(); g_seh_want = SEH_TEST_CODE;
        if (setjmp(g_seh_jmp) == 0) pReadStrAlloc((IUnknown *)&bag, L"disp", &out_s);
        g_seh_want = 0; g_seh_tid = 0;
        CHECK(g_seh_caught == 1, "SHPropertyBag_ReadStrAlloc VariantChangeType SEH not caught");
        CHECK(disp.releases >= 1, "SHPropertyBag_ReadStrAlloc leaked var IDispatch ref on SEH unwind: releases=%ld refs=%ld",
              (long)disp.releases, (long)disp.refs);

        /* Normal ReadStrAlloc parity */
        out_s = NULL;
        HRESULT hr = pReadStrAlloc((IUnknown *)&bag, L"hello", &out_s);
        CHECK(hr == S_OK && out_s && lstrcmpW(out_s, L"world1440") == 0,
              "SHPropertyBag_ReadStrAlloc normal read failed: hr=0x%08lx", (unsigned long)hr);
        if (out_s) CoTaskMemFree(out_s);
    }
}

/* ================================================================== H14P6A-17: shlwapi assoc/ui/reg & shreg */
static void test_h14p6a_17_shlwapi_probes(void)
{
    HMODULE shl = LoadLibraryA("shlwapi.dll");
    if (!shl) return;

    /* shlwapi_assoc.cpp */
    {
        HRESULT hr = AssocCreate(CLSID_QueryAssociations, &IID_IQueryAssociations, (void **)g_ro_page);
        CHECK(FAILED(hr), "AssocCreate(ro_page) expected failure, got 0x%08lx", (unsigned long)hr);
        DWORD len = 32;
        hr = AssocQueryStringW(0, ASSOCSTR_COMMAND, (LPCWSTR)g_noaccess, NULL, NULL, &len);
        CHECK(FAILED(hr), "AssocQueryStringW(noaccess assoc) expected failure");
        hr = AssocQueryStringW(0, ASSOCSTR_COMMAND, L".txt", NULL, NULL, (DWORD *)g_ro_page);
        CHECK(FAILED(hr), "AssocQueryStringW(ro_page len) expected failure");
        hr = AssocQueryStringA(0, ASSOCSTR_COMMAND, (LPCSTR)g_noaccess, NULL, NULL, &len);
        CHECK(FAILED(hr), "AssocQueryStringA(noaccess assoc) expected failure");
        hr = AssocQueryStringA(0, ASSOCSTR_COMMAND, ".txt", NULL, NULL, (DWORD *)g_ro_page);
        CHECK(FAILED(hr), "AssocQueryStringA(ro_page len) expected failure");
        hr = AssocQueryKeyW(0, ASSOCKEY_CLASS, L".txt", NULL, (HKEY *)g_ro_page);
        CHECK(FAILED(hr), "AssocQueryKeyW(ro_page out) expected failure");
        hr = AssocQueryKeyA(0, ASSOCKEY_CLASS, (LPCSTR)g_noaccess, NULL, (HKEY *)g_ro_page);
        CHECK(FAILED(hr), "AssocQueryKeyA(noaccess/ro_page) expected failure");
        BOOL dng = AssocIsDangerous((LPCWSTR)g_noaccess);
        CHECK(dng == FALSE, "AssocIsDangerous(noaccess) expected FALSE, got %d", dng);
        PERCEIVED pt = 0; PERCEIVEDFLAG pf = 0;
        hr = AssocGetPerceivedType((LPCWSTR)g_noaccess, &pt, &pf, NULL);
        CHECK(FAILED(hr), "AssocGetPerceivedType(noaccess ext) expected failure");
        hr = AssocGetPerceivedType(L".txt", (PERCEIVED *)g_ro_page, &pf, NULL);
        CHECK(FAILED(hr), "AssocGetPerceivedType(ro_page type) expected failure");
    }

    /* shlwapi_ui.cpp */
    {
        typedef DWORD (WINAPI *pSHGetRestriction_t)(LPCWSTR, LPCWSTR, LPCWSTR);
        typedef DWORD (WINAPI *pSHRestrictionLookup_t)(DWORD, LPCWSTR, const void *, DWORD *, ULONG_PTR, ULONG_PTR);
        pSHGetRestriction_t pGR = (pSHGetRestriction_t)GetProcAddress(shl, "SHGetRestriction");
        if (!pGR) pGR = (pSHGetRestriction_t)GetProcAddress(shl, (LPCSTR)271);
        pSHRestrictionLookup_t pRL = (pSHRestrictionLookup_t)GetProcAddress(shl, "SHRestrictionLookup");
        if (!pRL) pRL = (pSHRestrictionLookup_t)GetProcAddress(shl, (LPCSTR)266);
        if (pGR) {
            DWORD r = pGR((LPCWSTR)g_noaccess, (LPCWSTR)g_noaccess, L"Test");
            CHECK(r == 0, "SHGetRestriction(noaccess) expected 0, got %lu", (unsigned long)r);
        }
        if (pRL) {
            DWORD cache[2] = { ~0u, ~0u };
            DWORD r = pRL(1, NULL, g_noaccess, cache, 0, 0);
            CHECK(r == 0, "SHRestrictionLookup(noaccess table) expected 0, got %lu", (unsigned long)r);
            struct { DWORD p; LPCWSTR a; LPCWSTR k; } tbl[2] = { { 1, L"Explorer", L"Test" }, { 0, NULL, NULL } };
            r = pRL(1, NULL, tbl, (DWORD *)g_ro_page, 0, 0);
            CHECK(r == 0, "SHRestrictionLookup(ro_page cache) expected 0, got %lu", (unsigned long)r);
        }
    }

    /* shlwapi_reg.cpp */
    {
        LONG rc = SHSetValueA(HKEY_CURRENT_USER, "Software\\TitaniaTest1440_Probe", "V", REG_SZ, g_noaccess, 16);
        CHECK(rc != ERROR_SUCCESS, "SHSetValueA(noaccess data) expected error, got %ld", rc);
        rc = SHSetValueA(HKEY_CURRENT_USER, (LPCSTR)g_noaccess, "V", REG_SZ, "ok", 3);
        CHECK(rc != ERROR_SUCCESS, "SHSetValueA(noaccess sub) expected error, got %ld", rc);

        /* Create a temp key to test SHEnumValueA on unreadable/unwritable outputs */
        HKEY hk = NULL;
        if (RegCreateKeyExA(HKEY_CURRENT_USER, "Software\\TitaniaTest1440_Probe", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, NULL) == ERROR_SUCCESS) {
            const char *val = "abc";
            RegSetValueExA(hk, "TestVal", 0, REG_SZ, (const BYTE *)val, 4);
            DWORD nlen = 64, dlen = 64;
            rc = SHEnumValueA(hk, 0, (LPSTR)g_ro_page, &nlen, NULL, NULL, NULL);
            CHECK(rc != ERROR_SUCCESS, "SHEnumValueA(ro_page name) expected error, got %ld", rc);
            char nb[64]; nlen = 64;
            rc = SHEnumValueA(hk, 0, nb, &nlen, (DWORD *)g_ro_page, NULL, NULL);
            CHECK(rc != ERROR_SUCCESS, "SHEnumValueA(ro_page type) expected error, got %ld", rc);
            nlen = 64; dlen = 64;
            rc = SHEnumValueA(hk, 0, nb, &nlen, NULL, g_ro_page, &dlen);
            CHECK(rc != ERROR_SUCCESS, "SHEnumValueA(ro_page data) expected error, got %ld", rc);
            RegCloseKey(hk);
            SHDeleteKeyA(HKEY_CURRENT_USER, "Software\\TitaniaTest1440_Probe");
        }

        typedef HRESULT (WINAPI *pSKAlloc_t)(DWORD, LPCWSTR, LPCWSTR, DWORD *, void **, DWORD *);
        pSKAlloc_t pSK = (pSKAlloc_t)GetProcAddress(shl, "SKAllocValueW");
        if (pSK) {
            HRESULT hr = pSK(1, NULL, L"V", NULL, (void **)g_ro_page, NULL);
            CHECK(FAILED(hr), "SKAllocValueW(ro_page d) expected failure");
        }

        typedef BOOL (WINAPI *pGetMimeW_t)(LPCWSTR, LPWSTR, DWORD);
        typedef BOOL (WINAPI *pGetMimeA_t)(LPCSTR, LPSTR, DWORD);
        typedef BOOL (WINAPI *pMimeExtW_t)(LPCWSTR, LPWSTR, int);
        pGetMimeW_t pGMW = (pGetMimeW_t)GetProcAddress(shl, "GetMIMETypeSubKeyW");
        pGetMimeA_t pGMA = (pGetMimeA_t)GetProcAddress(shl, "GetMIMETypeSubKeyA");
        pMimeExtW_t pMEW = (pMimeExtW_t)GetProcAddress(shl, "MIME_GetExtensionW");
        WCHAR wbuf[64]; char abuf[64];
        if (pGMW) {
            CHECK(pGMW((LPCWSTR)g_noaccess, wbuf, 64) == FALSE, "GetMIMETypeSubKeyW(noaccess) expected FALSE");
            CHECK(pGMW(L"text/plain", (LPWSTR)g_ro_page, 64) == FALSE, "GetMIMETypeSubKeyW(ro_page) expected FALSE");
        }
        if (pGMA) {
            CHECK(pGMA((LPCSTR)g_noaccess, abuf, 64) == FALSE, "GetMIMETypeSubKeyA(noaccess) expected FALSE");
            CHECK(pGMA("text/plain", (LPSTR)g_ro_page, 64) == FALSE, "GetMIMETypeSubKeyA(ro_page) expected FALSE");
        }
        if (pMEW) {
            CHECK(pMEW((LPCWSTR)g_noaccess, wbuf, 64) == FALSE, "MIME_GetExtensionW(noaccess) expected FALSE");
            CHECK(pMEW(L"text/plain", (LPWSTR)g_ro_page, 64) == FALSE, "MIME_GetExtensionW(ro_page) expected FALSE");
        }
    }

    /* shreg.cpp */
    {
        HUSKEY hus = NULL;
        LONG rc = SHRegCreateUSKeyA("Software\\TitaniaTest1440_US", KEY_ALL_ACCESS, NULL, &hus, SHREGSET_FORCE_HKCU);
        CHECK(rc == ERROR_SUCCESS && hus != NULL, "SHRegCreateUSKeyA setup failed: %ld", rc);
        if (rc == ERROR_SUCCESS && hus) {
            SHRegWriteUSValueA(hus, "K", REG_SZ, "val", 4, SHREGSET_FORCE_HKCU);
            DWORD t = 0, n = 32; char buf[32];
            rc = SHRegQueryUSValueA(hus, (LPCSTR)g_noaccess, &t, buf, &n, FALSE, NULL, 0);
            CHECK(rc != ERROR_SUCCESS, "SHRegQueryUSValueA(noaccess value) expected error, got %ld", rc);
            rc = SHRegQueryUSValueA(hus, "K", (DWORD *)g_ro_page, buf, &n, FALSE, NULL, 0);
            CHECK(rc != ERROR_SUCCESS, "SHRegQueryUSValueA(ro_page type) expected error, got %ld", rc);
            n = 32;
            rc = SHRegQueryUSValueA(hus, "K", &t, g_ro_page, &n, FALSE, NULL, 0);
            CHECK(rc != ERROR_SUCCESS, "SHRegQueryUSValueA(ro_page data) expected error, got %ld", rc);
            rc = SHRegQueryUSValueA(hus, "K", &t, buf, (DWORD *)g_ro_page, FALSE, NULL, 0);
            CHECK(rc != ERROR_SUCCESS, "SHRegQueryUSValueA(ro_page len) expected error, got %ld", rc);
            SHRegCloseUSKey(hus);
            SHDeleteKeyA(HKEY_CURRENT_USER, "Software\\TitaniaTest1440_US");
        }
        DWORD t = 0, n = 32; char buf[32];
        rc = SHRegGetUSValueA((LPCSTR)g_noaccess, "K", &t, buf, &n, FALSE, NULL, 0);
        CHECK(rc != ERROR_SUCCESS, "SHRegGetUSValueA(noaccess sub) expected error, got %ld", rc);
        rc = SHRegSetUSValueA((LPCSTR)g_noaccess, "K", REG_SZ, "v", 2, SHREGSET_FORCE_HKCU);
        CHECK(rc != ERROR_SUCCESS, "SHRegSetUSValueA(noaccess sub) expected error, got %ld", rc);
    }
}

/* ================================================================== H14P6A-18: urlmon RegisterMediaTypeClass */
typedef struct TestBindCtx {
    void **vtbl;
    LONG refs;
    ThrowComObj *unk;
} TestBindCtx;

static HRESULT WINAPI bc_QI(void *s, REFIID riid, void **out)
{ (void)riid; InterlockedIncrement(&((TestBindCtx *)s)->refs); *out = s; return S_OK; }
static ULONG WINAPI bc_AddRef(void *s) { return (ULONG)InterlockedIncrement(&((TestBindCtx *)s)->refs); }
static ULONG WINAPI bc_Release(void *s) { return (ULONG)InterlockedDecrement(&((TestBindCtx *)s)->refs); }
static HRESULT WINAPI bc_Stub(void *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI bc_GetObjectParam(void *s, LPOLESTR key, IUnknown **ppunk)
{
    TestBindCtx *bc = (TestBindCtx *)s;
    (void)key;
    InterlockedIncrement(&bc->unk->refs);
    *ppunk = (IUnknown *)bc->unk;
    return S_OK;
}
static void *g_bc_vtbl[] = {
    (void *)bc_QI, (void *)bc_AddRef, (void *)bc_Release,
    (void *)bc_Stub, (void *)bc_Stub, (void *)bc_Stub, (void *)bc_Stub,
    (void *)bc_Stub, (void *)bc_Stub, (void *)bc_Stub, (void *)bc_GetObjectParam,
    (void *)bc_Stub, (void *)bc_Stub
};

static void test_h14p6a_18_urlmon(void)
{
    HMODULE um = LoadLibraryA("urlmon.dll");
    CHECK(um != NULL, "LoadLibrary(urlmon.dll) failed");
    if (!um) return;
    typedef HRESULT (WINAPI *pRegMTC_t)(IBindCtx *, UINT, const LPCSTR *, CLSID *, DWORD);
    pRegMTC_t pReg = (pRegMTC_t)GetProcAddress(um, "RegisterMediaTypeClass");
    CHECK(pReg != NULL, "RegisterMediaTypeClass missing");
    if (!pReg) return;

    ThrowComObj unk = { g_unk_vtbl, 1, 0, 2, NULL }; /* throws SEH on QueryInterface */
    TestBindCtx bc = { g_bc_vtbl, 1, &unk };
    LPCSTR mime = "text/x-titania1440";
    CLSID clsid = IID_IUnknown;

    g_seh_caught = 0; g_seh_tid = GetCurrentThreadId(); g_seh_want = SEH_TEST_CODE;
    if (setjmp(g_seh_jmp) == 0) {
        pReg((IBindCtx *)&bc, 1, &mime, &clsid, 0);
    }
    g_seh_want = 0; g_seh_tid = 0;
    CHECK(g_seh_caught == 1, "RegisterMediaTypeClass SEH not caught");
    CHECK(unk.refs == 1, "RegisterMediaTypeClass leaked unk ref on SEH unwind: refs=%ld", (long)unk.refs);
}

/* ================================================================== H14P6A-19, 20, 23, 4 smoke */
static const GUID CLSID_FolderShortcut_t =
    { 0x0afaced1, 0xe828, 0x11d1, { 0x91, 0x87, 0xb5, 0x32, 0xf1, 0xe9, 0x57, 0x5d } };
static const GUID CLSID_BackgroundCopyManager_t =
    { 0x4991d34b, 0x80a1, 0x4291, { 0x83, 0xb6, 0x33, 0x28, 0x36, 0x6b, 0x90, 0x97 } };
static const GUID IID_IBackgroundCopyManager_t =
    { 0x5ce34c0d, 0x0dc9, 0x4c1f, { 0x89, 0x7c, 0xda, 0xa1, 0xb7, 0x8c, 0xee, 0x7c } };
static const GUID CLSID_ShellWindows_t =
    { 0x9ba05972, 0xf6a8, 0x11cf, { 0xa4, 0x42, 0x00, 0xa0, 0xc9, 0x0a, 0x8f, 0x39 } };

static void test_h14p6a_smoke_shdocvw_qmgr_jsproxy_explorer(void)
{
    /* H14P6A-19: shdocvw FolderShortcut */
    {
        IShellFolder *sf = NULL;
        HRESULT hr = CoCreateInstance(&CLSID_FolderShortcut_t, NULL, CLSCTX_INPROC_SERVER, &IID_IShellFolder, (void **)&sf);
        CHECK(SUCCEEDED(hr) && sf, "CLSID_FolderShortcut creation failed: 0x%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && sf) {
            IPersistFolder *pf = NULL;
            hr = IShellFolder_QueryInterface(sf, &IID_IPersistFolder, (void **)&pf);
            CHECK(SUCCEEDED(hr) && pf, "FolderShortcut QI IPersistFolder failed");
            if (SUCCEEDED(hr) && pf) {
                WORD desktop_pidl = 0;
                hr = IPersistFolder_Initialize(pf, (LPCITEMIDLIST)&desktop_pidl);
                CHECK(SUCCEEDED(hr), "FolderShortcut Initialize failed: 0x%08lx", (unsigned long)hr);
                IPersistFolder_Release(pf);
            }
            IEnumIDList *en = NULL;
            hr = IShellFolder_EnumObjects(sf, NULL, SHCONTF_FOLDERS, &en);
            CHECK(SUCCEEDED(hr) || hr == S_FALSE, "FolderShortcut EnumObjects failed: 0x%08lx", (unsigned long)hr);
            if (en) IEnumIDList_Release(en);
            IShellFolder_Release(sf);
        }
    }

    /* H14P6A-20: qmgr nothrow CreateJob + AddFile + Cancel */
    {
        ComRaw *bcm = NULL;
        HRESULT hr = CoCreateInstance(&CLSID_BackgroundCopyManager_t, NULL, CLSCTX_LOCAL_SERVER | CLSCTX_INPROC_SERVER,
                                      &IID_IBackgroundCopyManager_t, (void **)&bcm);
        if (SUCCEEDED(hr) && bcm) {
            typedef HRESULT (WINAPI *pCreateJob_t)(void *, LPCWSTR, DWORD, GUID *, ComRaw **);
            typedef HRESULT (WINAPI *pAddFile_t)(void *, LPCWSTR, LPCWSTR);
            typedef HRESULT (WINAPI *pCancel_t)(void *);
            typedef ULONG (WINAPI *pRel_t)(void *);
            GUID jid = {0};
            ComRaw *job = NULL;
            hr = ((pCreateJob_t)bcm->vtbl[3])(bcm, L"h14_test_job", 0, &jid, &job);
            CHECK(SUCCEEDED(hr) && job, "BITS CreateJob failed: 0x%08lx", (unsigned long)hr);
            if (SUCCEEDED(hr) && job) {
                hr = ((pAddFile_t)job->vtbl[4])(job, L"http://127.0.0.1/test", L"C:\\titania_bits_1440.tmp");
                CHECK(SUCCEEDED(hr), "BITS AddFile failed: 0x%08lx", (unsigned long)hr);
                ((pCancel_t)job->vtbl[8])(job);
                ((pRel_t)job->vtbl[2])(job);
            }
            ((pRel_t)bcm->vtbl[2])(bcm);
        }
    }

    /* H14P6A-23: jsproxy read_pac_file */
    {
        HMODULE jsp = LoadLibraryA("jsproxy.dll");
        if (jsp) {
            typedef BOOL (WINAPI *pInit_t)(DWORD, LPSTR, LPSTR, void *, void *);
            typedef BOOL (WINAPI *pDeInit_t)(LPSTR, DWORD);
            typedef BOOL (WINAPI *pGetProxy_t)(LPCSTR, DWORD, LPCSTR, DWORD, LPSTR *, LPDWORD);
            pInit_t pInit = (pInit_t)GetProcAddress(jsp, "InternetInitializeAutoProxyDllEx");
            pDeInit_t pDeInit = (pDeInit_t)GetProcAddress(jsp, "InternetDeInitializeAutoProxyDllEx");
            pGetProxy_t pGP = (pGetProxy_t)GetProcAddress(jsp, "InternetGetProxyInfoEx");
            if (pInit && pGP) {
                char tmpdir[MAX_PATH], pacfile[MAX_PATH];
                if (GetTempPathA(MAX_PATH, tmpdir) && GetTempFileNameA(tmpdir, "pac", 0, pacfile)) {
                    HANDLE hf = CreateFileA(pacfile, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
                    if (hf != INVALID_HANDLE_VALUE) {
                        const char *js = "function FindProxyForURL(u, h) { return \"DIRECT\"; }\n";
                        DWORD w = 0;
                        WriteFile(hf, js, (DWORD)strlen(js), &w, NULL);
                        CloseHandle(hf);
                        BOOL ok = pInit(0, pacfile, NULL, NULL, NULL);
                        CHECK(ok, "jsproxy InternetInitializeAutoProxyDll(pacfile) failed");
                        if (ok) {
                            LPSTR res = NULL; DWORD rlen = 0;
                            ok = pGP("http://example.com/", 19, "example.com", 11, &res, &rlen);
                            CHECK(ok && res && strstr(res, "DIRECT") != NULL, "jsproxy InternetGetProxyInfo failed");
                            if (res) GlobalFree(res);
                            if (pDeInit) pDeInit(NULL, 0);
                        }
                    }
                    DeleteFileA(pacfile);
                }
            }
        }
    }

    /* H14P6A-4: explorer.exe -Embedding COM local server activation (pumps WM via DispatchMessageW) */
    {
        IDispatch *sw = NULL;
        HRESULT hr = CoCreateInstance(&CLSID_ShellWindows_t, NULL, CLSCTX_LOCAL_SERVER, &IID_IDispatch, (void **)&sw);
        CHECK(SUCCEEDED(hr) && sw != NULL, "CLSID_ShellWindows local server activation failed: 0x%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && sw) {
            IDispatch_Release(sw);
        }
    }
}

int main(void)
{
    g_noaccess = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    g_ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!g_noaccess || !g_ro_page) {
        fprintf(stderr, "VirtualAlloc setup failed\n");
        return 2;
    }
    DWORD oldp = 0;
    VirtualProtect(g_ro_page, 4096, PAGE_READONLY, &oldp);

    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    PVOID vh = AddVectoredExceptionHandler(1, seh_veh);

    test_h14p6a_1_shcore();
    test_h14p6a_16_and_22_shlwapi_com();
    test_h14p6a_17_shlwapi_probes();
    test_h14p6a_18_urlmon();
    test_h14p6a_smoke_shdocvw_qmgr_jsproxy_explorer();

    RemoveVectoredExceptionHandler(vh);
    CoUninitialize();
    VirtualFree(g_noaccess, 0, MEM_RELEASE);
    VirtualFree(g_ro_page, 0, MEM_RELEASE);

    if (g_fails != 0) {
        fprintf(stderr, "TEST_H14_P6A_SHURL_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H14_P6A_SHURL_1440 OK\n");
    return 0;
}
