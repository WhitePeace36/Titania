/*
 * Regression tests for Bug Hunt 23 Slice 4 remaining P1/P2 findings:
 *   1. P1-3 + P2-1 (winrt_classes_ext.cpp): JsonObjectImpl TerminateThread reader
 *      cleanup (at_end=true + plain lock so retired_ drains afterward) & SEH unwind
 *      safety in JsonObjectImpl::GetNamedValue / Stringify / SetNamedValue.
 *   2. P2-1 (shell32_pidl.cpp): tt_SHResolveLibrary Pass 2 O(N) incremental scanner
 *      across chunk boundaries + large non-closing XML + <= 2 KiB stack chunk.
 *   3. P2-1 + P2-2 (urlmon.cpp): CoInternetParseIUri / CoInternetGetSecurityUrlEx /
 *      FindMediaTypeClass / URLOpenBlockingStreamA SEH unwind + local file:// streaming.
 *   4. P2-2 (actctx.cpp): CreateActCtxW manifest file parsing after removing 64/16 MiB caps.
 *   5. P2-1 (ole32_moniker.cpp): MkParseDisplayName SEH unwind across GetRunningObjectTable.
 *   6. P2-1 + P2-2 (windows_storage.cpp): CreateSortColumnArray > 64 columns (128) +
 *      StorageItemAccessList::Add / AddOrReplace SEH unwind across IStorageItem::get_Path.
 *   7. P1-2 (opcservices.cpp): OpcDigitalSignatureManager probes returned guest
 *      IOpcRelationshipSet / IOpcPartSet interfaces safely on truncated vtables.
 */
#define COBJMACROS
#define CINTERFACE
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <initguid.h>
#include <objbase.h>
#include <oleauto.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_checks = 0, g_fails = 0;

#define CHECK(cond, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        fprintf(stderr, "FAIL line %d: ", __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        fflush(stderr); \
    } \
} while (0)

#define H23_SEH_CODE 0xE0001441u

static DWORD g_veh_tid = 0;
static volatile LONG g_veh_armed = 0;
static jmp_buf g_veh_jmp;

static LONG CALLBACK h23_veh(PEXCEPTION_POINTERS ep)
{
    if (g_veh_armed && GetCurrentThreadId() == g_veh_tid &&
        ep->ExceptionRecord->ExceptionCode == H23_SEH_CODE) {
        g_veh_armed = 0;
        longjmp(g_veh_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void raise_seh(void)
{
    RaiseException(H23_SEH_CODE, 0, 0, NULL);
}

static int run_expect_unwind(void (*fn)(void *), void *ctx)
{
    g_veh_tid = GetCurrentThreadId();
    g_veh_armed = 1;
    if (setjmp(g_veh_jmp) == 0) {
        fn(ctx);
        g_veh_armed = 0;
        return 0;
    }
    return 1;
}

typedef void *HSTRING_;

static const GUID kIID_IJsonValue_             = { 0xa3219ecb, 0xf0b3, 0x4dcd, { 0xbe,0xee,0x19,0xd4,0x8c,0xd3,0xed,0x1e } };
static const GUID kIID_IJsonObject_            = { 0x064e24dd, 0x29c2, 0x4f83, { 0x9a,0xc1,0x9e,0xe1,0x15,0x78,0xbe,0xb3 } };
static const GUID kIID_ISortColumnArray_       = { 0x6dfc60fb, 0xf2e9, 0x459b, { 0xbe,0xb5,0x28,0x8f,0x1a,0x7c,0x7d,0x54 } };
static const GUID kIID_IStorageItemAccessList_ = { 0x2caff6ad, 0xde90, 0x47f5, { 0xb2,0xc3,0xdd,0x36,0xc9,0xfd,0xd4,0x53 } };
static const GUID kCLSID_OpcFactory_           = { 0x6B2D6BA0, 0x9F3E, 0x4F27, { 0x92,0x0B,0x31,0x3C,0xC4,0x26,0xA3,0x9E } };
static const GUID kIID_IOpcFactory_            = { 0x6D0B4446, 0xCD73, 0x4AB3, { 0x94,0xF4,0x8C,0xCD,0xF6,0x11,0x61,0x54 } };
static const GUID kIID_IShellItem_             = { 0x43826d1e, 0xe718, 0x42ee, { 0xbc,0x55,0xa1,0xe2,0x61,0xc3,0x7b,0xfe } };

static HRESULT (WINAPI *pRoActivateInstance)(HSTRING_, IUnknown **);
static HRESULT (WINAPI *pWindowsCreateString)(LPCWSTR, UINT32, HSTRING_ *);
static HRESULT (WINAPI *pWindowsDeleteString)(HSTRING_);
static HRESULT (WINAPI *pCoInitializeEx)(LPVOID, DWORD);
static void    (WINAPI *pCoUninitialize)(void);
static HRESULT (WINAPI *pCoCreateInstance)(REFCLSID, LPUNKNOWN, DWORD, REFIID, LPVOID *);

static HSTRING_ mk_hstr(const WCHAR *s)
{
    HSTRING_ h = NULL;
    if (pWindowsCreateString) pWindowsCreateString(s, (UINT32)wcslen(s), &h);
    return h;
}

/* =========================================================================
 * Test 1: winrt_classes_ext.cpp — JsonObjectImpl TerminateThread + SEH unwind
 * ========================================================================= */
typedef struct IJsonValueC IJsonValueC;
typedef struct IJsonValueCVtbl {
    HRESULT (STDMETHODCALLTYPE *QI)(IJsonValueC *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(IJsonValueC *);
    ULONG   (STDMETHODCALLTYPE *Release)(IJsonValueC *);
    HRESULT (STDMETHODCALLTYPE *GetIids)(IJsonValueC *, ULONG *, GUID **);
    HRESULT (STDMETHODCALLTYPE *GetRuntimeClassName)(IJsonValueC *, HSTRING_ *);
    HRESULT (STDMETHODCALLTYPE *GetTrustLevel)(IJsonValueC *, int *);
    HRESULT (STDMETHODCALLTYPE *get_ValueType)(IJsonValueC *, int32_t *);
    HRESULT (STDMETHODCALLTYPE *Stringify)(IJsonValueC *, HSTRING_ *);
    HRESULT (STDMETHODCALLTYPE *GetString)(IJsonValueC *, HSTRING_ *);
    HRESULT (STDMETHODCALLTYPE *GetNumber)(IJsonValueC *, double *);
    HRESULT (STDMETHODCALLTYPE *GetBoolean)(IJsonValueC *, uint8_t *);
    HRESULT (STDMETHODCALLTYPE *GetArray)(IJsonValueC *, void **);
    HRESULT (STDMETHODCALLTYPE *GetObject)(IJsonValueC *, void **);
} IJsonValueCVtbl;
struct IJsonValueC {
    const IJsonValueCVtbl *lpVtbl;
};

typedef struct IJsonObjectC IJsonObjectC;
struct IJsonObjectC {
    const struct {
        HRESULT (STDMETHODCALLTYPE *QI)(IJsonObjectC *, REFIID, void **);
        ULONG   (STDMETHODCALLTYPE *AddRef)(IJsonObjectC *);
        ULONG   (STDMETHODCALLTYPE *Release)(IJsonObjectC *);
        HRESULT (STDMETHODCALLTYPE *GetIids)(IJsonObjectC *, ULONG *, GUID **);
        HRESULT (STDMETHODCALLTYPE *GetRuntimeClassName)(IJsonObjectC *, HSTRING_ *);
        HRESULT (STDMETHODCALLTYPE *GetTrustLevel)(IJsonObjectC *, int *);
        HRESULT (STDMETHODCALLTYPE *GetNamedValue)(IJsonObjectC *, HSTRING_, IJsonValueC **);
        HRESULT (STDMETHODCALLTYPE *SetNamedValue)(IJsonObjectC *, HSTRING_, IJsonValueC *);
        HRESULT (STDMETHODCALLTYPE *GetNamedObject)(IJsonObjectC *, HSTRING_, void **);
        HRESULT (STDMETHODCALLTYPE *GetNamedArray)(IJsonObjectC *, HSTRING_, void **);
        HRESULT (STDMETHODCALLTYPE *GetNamedString)(IJsonObjectC *, HSTRING_, HSTRING_ *);
        HRESULT (STDMETHODCALLTYPE *GetNamedNumber)(IJsonObjectC *, HSTRING_, double *);
        HRESULT (STDMETHODCALLTYPE *GetNamedBoolean)(IJsonObjectC *, HSTRING_, uint8_t *);
    } *lpVtbl;
};

typedef struct MockJsonVal {
    IJsonValueC iface;
    volatile LONG refs;
    volatile LONG release_calls;
    int block_on_addref;
    int raise_on_addref;
    int raise_on_stringify;
    int raise_on_release;
    HANDLE h_entered;
    HANDLE h_never;
} MockJsonVal;

static HRESULT STDMETHODCALLTYPE mjv_qi(IJsonValueC *s, REFIID riid, void **ppv)
{
    (void)riid;
    *ppv = s;
    s->lpVtbl->AddRef(s);
    return S_OK;
}
static ULONG STDMETHODCALLTYPE mjv_addref(IJsonValueC *s)
{
    MockJsonVal *m = (MockJsonVal *)s;
    if (m->raise_on_addref) raise_seh();
    if (m->block_on_addref) {
        SetEvent(m->h_entered);
        WaitForSingleObject(m->h_never, INFINITE);
    }
    return (ULONG)InterlockedIncrement(&m->refs);
}
static ULONG STDMETHODCALLTYPE mjv_release(IJsonValueC *s)
{
    MockJsonVal *m = (MockJsonVal *)s;
    InterlockedIncrement(&m->release_calls);
    LONG r = InterlockedDecrement(&m->refs);
    if (m->raise_on_release) raise_seh();
    return (ULONG)r;
}
static HRESULT STDMETHODCALLTYPE mjv_getiids(IJsonValueC *s, ULONG *c, GUID **g) { (void)s; *c = 0; *g = NULL; return S_OK; }
static HRESULT STDMETHODCALLTYPE mjv_getrcn(IJsonValueC *s, HSTRING_ *n) { (void)s; *n = NULL; return S_OK; }
static HRESULT STDMETHODCALLTYPE mjv_gettl(IJsonValueC *s, int *l) { (void)s; *l = 0; return S_OK; }
static HRESULT STDMETHODCALLTYPE mjv_vtype(IJsonValueC *s, int32_t *v) { (void)s; *v = 3; return S_OK; }
static HRESULT STDMETHODCALLTYPE mjv_stringify(IJsonValueC *s, HSTRING_ *v)
{
    MockJsonVal *m = (MockJsonVal *)s;
    if (m->raise_on_stringify) raise_seh();
    *v = mk_hstr(L"\"ok\"");
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE mjv_getstr(IJsonValueC *s, HSTRING_ *v) { (void)s; *v = mk_hstr(L"ok"); return S_OK; }
static HRESULT STDMETHODCALLTYPE mjv_getnum(IJsonValueC *s, double *v) { (void)s; *v = 1.0; return S_OK; }
static HRESULT STDMETHODCALLTYPE mjv_getbool(IJsonValueC *s, uint8_t *v) { (void)s; *v = 1; return S_OK; }
static HRESULT STDMETHODCALLTYPE mjv_getarr(IJsonValueC *s, void **v) { (void)s; *v = NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mjv_getobj(IJsonValueC *s, void **v) { (void)s; *v = NULL; return E_NOTIMPL; }

static const IJsonValueCVtbl kMjvVtbl = {
    mjv_qi, mjv_addref, mjv_release, mjv_getiids, mjv_getrcn, mjv_gettl,
    mjv_vtype, mjv_stringify, mjv_getstr, mjv_getnum, mjv_getbool, mjv_getarr, mjv_getobj
};

typedef struct JsonWorkerCtx {
    IJsonObjectC *obj;
    HSTRING_ key;
} JsonWorkerCtx;

static DWORD WINAPI json_reader_worker(LPVOID arg)
{
    JsonWorkerCtx *ctx = (JsonWorkerCtx *)arg;
    IJsonValueC *out = NULL;
    ctx->obj->lpVtbl->GetNamedValue(ctx->obj, ctx->key, &out);
    if (out) out->lpVtbl->Release(out);
    return 0;
}

static void json_stringify_call(void *arg)
{
    IJsonValueC *jv = (IJsonValueC *)arg;
    HSTRING_ s = NULL;
    jv->lpVtbl->Stringify(jv, &s);
    if (s && pWindowsDeleteString) pWindowsDeleteString(s);
}

static void json_get_call(void *arg)
{
    JsonWorkerCtx *ctx = (JsonWorkerCtx *)arg;
    IJsonValueC *out = NULL;
    ctx->obj->lpVtbl->GetNamedValue(ctx->obj, ctx->key, &out);
    if (out) out->lpVtbl->Release(out);
}

static void test_json_object_term_and_seh(void)
{
    HSTRING_ cls = mk_hstr(L"Windows.Data.Json.JsonObject");
    IUnknown *unk = NULL;
    HRESULT hr = pRoActivateInstance ? pRoActivateInstance(cls, &unk) : E_FAIL;
    pWindowsDeleteString(cls);
    CHECK(SUCCEEDED(hr) && unk != NULL, "RoActivateInstance JsonObject hr=0x%lx", (unsigned long)hr);
    if (FAILED(hr) || !unk) return;

    IJsonObjectC *jo = NULL;
    IJsonValueC *jv = NULL;
    hr = IUnknown_QueryInterface(unk, &kIID_IJsonObject_, (void **)&jo);
    CHECK(SUCCEEDED(hr) && jo != NULL, "QI IJsonObject hr=0x%lx", (unsigned long)hr);
    hr = IUnknown_QueryInterface(unk, &kIID_IJsonValue_, (void **)&jv);
    CHECK(SUCCEEDED(hr) && jv != NULL, "QI IJsonValue hr=0x%lx", (unsigned long)hr);
    IUnknown_Release(unk);
    if (!jo || !jv) { if (jo) jo->lpVtbl->Release(jo); if (jv) jv->lpVtbl->Release(jv); return; }

    /* Part A: TerminateThread while worker holds readers_ inside found->AddRef() */
    MockJsonVal v_old = { { &kMjvVtbl }, 1, 0, 0, 0, 0, 0, CreateEventW(NULL, TRUE, FALSE, NULL), CreateEventW(NULL, TRUE, FALSE, NULL) };
    MockJsonVal v_new = { { &kMjvVtbl }, 1, 0, 0, 0, 0, 0, NULL, NULL };
    HSTRING_ key = mk_hstr(L"long_key_name_exceeding_sso_buffer_threshold_1234567890");
    hr = jo->lpVtbl->SetNamedValue(jo, key, &v_old.iface);
    CHECK(hr == S_OK && v_old.refs == 2, "SetNamedValue initial hr=0x%lx refs=%ld", (unsigned long)hr, (long)v_old.refs);

    v_old.block_on_addref = 1;
    JsonWorkerCtx wctx = { jo, key };
    HANDLE hthr = CreateThread(NULL, 0, json_reader_worker, &wctx, 0, NULL);
    CHECK(hthr != NULL, "CreateThread json_reader_worker");
    if (hthr) {
        DWORD w = WaitForSingleObject(v_old.h_entered, 3000);
        CHECK(w == WAIT_OBJECT_0, "worker entered AddRef wait=%lu", (unsigned long)w);

        /* Replace key while worker holds readers_ == 1: v_old must be deferred to retired_, NOT released yet */
        hr = jo->lpVtbl->SetNamedValue(jo, key, &v_new.iface);
        CHECK(hr == S_OK, "SetNamedValue while reader active hr=0x%lx", (unsigned long)hr);
        CHECK(v_old.release_calls == 0, "v_old deferred while reader active (releases=%ld)", (long)v_old.release_calls);

        /* Terminate worker thread: at_end=true must decrement readers_ back to 0 */
        CHECK(TerminateThread(hthr, 1) != 0, "TerminateThread json worker");
        w = WaitForSingleObject(hthr, 3000);
        CHECK(w == WAIT_OBJECT_0, "WaitForSingleObject terminated json worker=%lu", (unsigned long)w);
        CloseHandle(hthr);

        /* Next read finishes with readers_ == 0 and drains retired_; make v_old->Release() raise SEH
         * to verify BOTH that retired_ drains AND that newly-AddRef'd v_new is released on SEH unwind! */
        v_old.raise_on_release = 1;
        LONG v_new_refs_before = v_new.refs;
        CHECK(run_expect_unwind(json_get_call, &wctx) == 1, "GetNamedValue drain SEH unwind");
        v_old.raise_on_release = 0;
        CHECK(v_old.release_calls == 1 && v_old.refs == 1,
              "retired_ drained after TerminateThread (releases=%ld refs=%ld)",
              (long)v_old.release_calls, (long)v_old.refs);
        CHECK(v_new.refs == v_new_refs_before,
              "newly-AddRef'd v_new released on drain SEH unwind (%ld vs %ld)",
              (long)v_new.refs, (long)v_new_refs_before);

        /* Subsequent normal read returns v_new cleanly */
        IJsonValueC *got = NULL;
        hr = jo->lpVtbl->GetNamedValue(jo, key, &got);
        CHECK(hr == S_OK && got == &v_new.iface, "GetNamedValue after drain unwind hr=0x%lx", (unsigned long)hr);
        if (got) got->lpVtbl->Release(got);
    }
    CloseHandle(v_old.h_entered);
    CloseHandle(v_old.h_never);

    /* Part B: SEH unwind during Stringify and GetNamedValue (no reader leak, balanced refcounts) */
    MockJsonVal v_ok  = { { &kMjvVtbl }, 1, 0, 0, 0, 0, 0, NULL, NULL };
    MockJsonVal v_seh = { { &kMjvVtbl }, 1, 0, 0, 0, 1, 0, NULL, NULL };
    HSTRING_ k1 = mk_hstr(L"alpha_long_key_exceeding_sso_buffer_threshold_1111111111");
    HSTRING_ k2 = mk_hstr(L"beta_long_key_exceeding_sso_buffer_threshold_2222222222");
    CHECK(jo->lpVtbl->SetNamedValue(jo, k1, &v_ok.iface) == S_OK, "SetNamedValue k1");
    CHECK(jo->lpVtbl->SetNamedValue(jo, k2, &v_seh.iface) == S_OK, "SetNamedValue k2");

    LONG ok_refs_before = v_ok.refs;
    for (int i = 0; i < 16; i++) {
        CHECK(run_expect_unwind(json_stringify_call, jv) == 1, "JsonObject Stringify SEH unwind #%d", i);
    }
    CHECK(v_ok.refs == ok_refs_before, "JsonObject Stringify SEH unwind balanced refs (%ld vs %ld)",
          (long)v_ok.refs, (long)ok_refs_before);

    v_seh.raise_on_addref = 1;
    JsonWorkerCtx gctx = { jo, k2 };
    for (int i = 0; i < 8; i++) {
        CHECK(run_expect_unwind(json_get_call, &gctx) == 1, "JsonObject GetNamedValue SEH unwind #%d", i);
    }
    v_seh.raise_on_addref = 0;
    v_seh.raise_on_stringify = 0;

    /* Verify JsonObject still functions cleanly after all SEH unwinds */
    HSTRING_ s_out = NULL;
    hr = jv->lpVtbl->Stringify(jv, &s_out);
    CHECK(hr == S_OK && s_out != NULL, "JsonObject Stringify after unwinds hr=0x%lx", (unsigned long)hr);
    if (s_out) pWindowsDeleteString(s_out);

    pWindowsDeleteString(key);
    pWindowsDeleteString(k1);
    pWindowsDeleteString(k2);
    jv->lpVtbl->Release(jv);
    jo->lpVtbl->Release(jo);
}

/* =========================================================================
 * Test 2: shell32_pidl.cpp — SHResolveLibrary Pass 2 O(N) + chunk boundaries
 * ========================================================================= */
static void test_shell32_resolve_library(void)
{
    HMODULE hsh = LoadLibraryW(L"shell32.dll");
    typedef HRESULT (WINAPI *sh_create_item_fn)(LPCWSTR, void *, REFIID, void **);
    typedef HRESULT (WINAPI *sh_resolve_lib_fn)(IUnknown *);
    sh_create_item_fn pSHCreateItemFromParsingName = hsh ? (sh_create_item_fn)GetProcAddress(hsh, "SHCreateItemFromParsingName") : NULL;
    sh_resolve_lib_fn pSHResolveLibrary = hsh ? (sh_resolve_lib_fn)GetProcAddress(hsh, "SHResolveLibrary") : NULL;
    CHECK(pSHCreateItemFromParsingName && pSHResolveLibrary, "resolve shell32 library APIs");
    if (!pSHCreateItemFromParsingName || !pSHResolveLibrary) return;

    WCHAR tmpdir[MAX_PATH] = {0}, path1[MAX_PATH] = {0}, path2[MAX_PATH] = {0};
    GetTempPathW(MAX_PATH, tmpdir);
    wsprintfW(path1, L"%sh23_s4_valid_%lu.library-ms", tmpdir, (unsigned long)GetCurrentProcessId());
    wsprintfW(path2, L"%sh23_s4_unclosed_%lu.library-ms", tmpdir, (unsigned long)GetCurrentProcessId());

    /* File 1: valid libraryDescription with comment + close tag straddling 2048-byte chunk boundaries
     * + trailing invalid UTF-8 bytes so Pass 1 returns MX_E_ENCODING and Pass 2 incremental scanner runs. */
    {
        HANDLE f = CreateFileW(path1, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(f != INVALID_HANDLE_VALUE, "create valid library-ms");
        if (f != INVALID_HANDLE_VALUE) {
            const char *hdr = "<?xml version=\"1.0\" encoding=\"UTF-8\"?><libraryDescription xmlns=\"http://schemas.microsoft.com/windows/2009/library\">";
            DWORD wr = 0;
            WriteFile(f, hdr, (DWORD)strlen(hdr), &wr, NULL);
            /* Pad so "<!--" straddles offset 2048 (write spaces up to 2046, then "<!--") */
            size_t cur = strlen(hdr);
            char sp[2048];
            memset(sp, ' ', sizeof(sp));
            while (cur < 2046) {
                DWORD n = (DWORD)((2046 - cur) < sizeof(sp) ? (2046 - cur) : sizeof(sp));
                WriteFile(f, sp, n, &wr, NULL);
                cur += n;
            }
            const char *copen = "<!--";
            WriteFile(f, copen, 4, &wr, NULL);
            /* Put a fake </libraryDescription> inside the comment and pad to straddle 4096 with "-->" */
            const char *fake = "</libraryDescription>";
            WriteFile(f, fake, (DWORD)strlen(fake), &wr, NULL);
            cur = 2050 + strlen(fake);
            while (cur < 4095) {
                DWORD n = (DWORD)((4095 - cur) < sizeof(sp) ? (4095 - cur) : sizeof(sp));
                WriteFile(f, sp, n, &wr, NULL);
                cur += n;
            }
            WriteFile(f, "-->", 3, &wr, NULL);
            cur += 3;
            /* Now place real "</libraryDescription  >" straddling 6144 */
            while (cur < 6140) {
                DWORD n = (DWORD)((6140 - cur) < sizeof(sp) ? (6140 - cur) : sizeof(sp));
                WriteFile(f, sp, n, &wr, NULL);
                cur += n;
            }
            const char *close_tag = "</libraryDescription  >";
            WriteFile(f, close_tag, (DWORD)strlen(close_tag), &wr, NULL);
            /* Trailing invalid UTF-8 junk forces Pass 1 MX_E_ENCODING -> Pass 2 slice */
            const unsigned char junk[8] = { 0xFF, 0xFE, 0x80, 0x81, 0xC0, 0xC1, 0xF5, 0xFF };
            WriteFile(f, junk, sizeof(junk), &wr, NULL);
            CloseHandle(f);

            IUnknown *si = NULL;
            HRESULT hr = pSHCreateItemFromParsingName(path1, NULL, &kIID_IShellItem_, (void **)&si);
            CHECK(SUCCEEDED(hr) && si != NULL, "SHCreateItemFromParsingName valid hr=0x%lx", (unsigned long)hr);
            if (si) {
                hr = pSHResolveLibrary(si);
                CHECK(hr == S_OK, "SHResolveLibrary chunk-straddling Pass 2 hr=0x%lx", (unsigned long)hr);
                IUnknown_Release(si);
            }
            DeleteFileW(path1);
        }
    }

    /* File 2: 2 MiB file starting with '<' and NO </libraryDescription>, with invalid UTF-8 near start.
     * O(N^2) rescan per 2 KiB chunk would scan ~1 GB; O(N) scans 2 MiB in a few milliseconds. */
    {
        HANDLE f = CreateFileW(path2, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(f != INVALID_HANDLE_VALUE, "create unclosed library-ms");
        if (f != INVALID_HANDLE_VALUE) {
            char *big = (char *)malloc(2 * 1024 * 1024);
            if (big) {
                memset(big, 'a', 2 * 1024 * 1024);
                memcpy(big, "<libraryDescription>", 20);
                big[20] = (char)0xFF; /* triggers Pass 1 MX_E_ENCODING -> Pass 2 full scan */
                big[21] = (char)0xFE;
                DWORD wr = 0;
                WriteFile(f, big, 2 * 1024 * 1024, &wr, NULL);
                free(big);
            }
            CloseHandle(f);

            IUnknown *si = NULL;
            HRESULT hr = pSHCreateItemFromParsingName(path2, NULL, &kIID_IShellItem_, (void **)&si);
            if (SUCCEEDED(hr) && si) {
                ULONGLONG t0 = GetTickCount64();
                hr = pSHResolveLibrary(si);
                ULONGLONG dt = GetTickCount64() - t0;
                CHECK(FAILED(hr), "SHResolveLibrary unclosed must fail (hr=0x%lx)", (unsigned long)hr);
                CHECK(dt < 1500, "SHResolveLibrary 2 MiB Pass 2 must be O(N) (took %llu ms)", (unsigned long long)dt);
                IUnknown_Release(si);
            }
            DeleteFileW(path2);
        }
    }
}

/* =========================================================================
 * Test 3: urlmon.cpp — SEH unwind across IUri / IBindCtx / BSC + file:// stream
 * ========================================================================= */
typedef struct MockUriC {
    const struct {
        HRESULT (STDMETHODCALLTYPE *QI)(void *, REFIID, void **);
        ULONG   (STDMETHODCALLTYPE *AddRef)(void *);
        ULONG   (STDMETHODCALLTYPE *Release)(void *);
        HRESULT (STDMETHODCALLTYPE *GetPropertyBSTR)(void *, DWORD, BSTR *, DWORD);
        void   *pad[20];
        HRESULT (STDMETHODCALLTYPE *GetScheme)(void *, DWORD *);
        void   *pad2[3];
    } *lpVtbl;
    volatile LONG refs;
    int calls;
    int throw_on_call;
} MockUriC;

static HRESULT STDMETHODCALLTYPE muri_qi(void *s, REFIID r, void **o) { (void)r; *o = s; return S_OK; }
static ULONG   STDMETHODCALLTYPE muri_ar(void *s) { return (ULONG)InterlockedIncrement(&((MockUriC *)s)->refs); }
static ULONG   STDMETHODCALLTYPE muri_rl(void *s) { return (ULONG)InterlockedDecrement(&((MockUriC *)s)->refs); }
static HRESULT STDMETHODCALLTYPE muri_getbstr(void *s, DWORD prop, BSTR *out, DWORD flags)
{
    MockUriC *m = (MockUriC *)s;
    (void)prop; (void)flags;
    m->calls++;
    if (m->calls >= m->throw_on_call) raise_seh();
    *out = SysAllocString(L"http://example-long-host-name-exceeding-sso-buffer.invalid/path/query?x=1234567890");
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE muri_getscheme(void *s, DWORD *out)
{
    (void)s;
    *out = 2; /* URL_SCHEME_HTTP */
    raise_seh();
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE muri_dummy(void *s, ...) { (void)s; return E_NOTIMPL; }

static HRESULT (WINAPI *pCoInternetParseIUri)(void *, DWORD, DWORD, LPWSTR, DWORD, DWORD *, ULONG_PTR);
static HRESULT (WINAPI *pCoInternetGetSecurityUrlEx)(void *, void **, DWORD, ULONG_PTR);
static HRESULT (WINAPI *pFindMediaTypeClass)(void *, LPCSTR, CLSID *, DWORD);
static HRESULT (WINAPI *pURLOpenBlockingStreamW)(IUnknown *, LPCWSTR, IStream **, DWORD, void *);
static HRESULT (WINAPI *pURLOpenBlockingStreamA)(IUnknown *, LPCSTR, IStream **, DWORD, void *);

static void call_parse_iuri(void *arg)
{
    WCHAR buf[256];
    DWORD got = 0;
    pCoInternetParseIUri(arg, 4 /* PARSE_ROOTDOCUMENT */, 0, buf, 256, &got, 0);
}
static void call_sec_url_ex(void *arg)
{
    void *out = NULL;
    pCoInternetGetSecurityUrlEx(arg, &out, 1 /* PSU_DEFAULT */, 0);
    if (out) IUnknown_Release((IUnknown *)out);
}

typedef struct MockBscCVtbl {
    HRESULT (STDMETHODCALLTYPE *QI)(void *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(void *);
    ULONG   (STDMETHODCALLTYPE *Release)(void *);
    HRESULT (STDMETHODCALLTYPE *OnStartBinding)(void *, DWORD, void *);
    HRESULT (STDMETHODCALLTYPE *GetPriority)(void *, LONG *);
    HRESULT (STDMETHODCALLTYPE *OnLowResource)(void *, DWORD);
    HRESULT (STDMETHODCALLTYPE *OnProgress)(void *, ULONG, ULONG, ULONG, LPCWSTR);
    HRESULT (STDMETHODCALLTYPE *OnStopBinding)(void *, HRESULT, LPCWSTR);
    HRESULT (STDMETHODCALLTYPE *GetBindInfo)(void *, DWORD *, void *);
    HRESULT (STDMETHODCALLTYPE *OnDataAvailable)(void *, DWORD, DWORD, void *, void *);
    HRESULT (STDMETHODCALLTYPE *OnObjectAvailable)(void *, REFIID, IUnknown *);
} MockBscCVtbl;

typedef struct MockBscC {
    const MockBscCVtbl *lpVtbl;
    volatile LONG refs;
} MockBscC;

static HRESULT STDMETHODCALLTYPE mbsc_qi(void *s, REFIID r, void **o) { (void)r; *o = s; InterlockedIncrement(&((MockBscC *)s)->refs); return S_OK; }
static ULONG   STDMETHODCALLTYPE mbsc_ar(void *s) { return (ULONG)InterlockedIncrement(&((MockBscC *)s)->refs); }
static ULONG   STDMETHODCALLTYPE mbsc_rl(void *s) { return (ULONG)InterlockedDecrement(&((MockBscC *)s)->refs); }
static HRESULT STDMETHODCALLTYPE mbsc_start(void *s, DWORD r, void *b) { (void)s; (void)r; (void)b; raise_seh(); return S_OK; }
static HRESULT STDMETHODCALLTYPE mbsc_prio(void *s, LONG *p) { (void)s; if (p) *p = 0; return S_OK; }
static HRESULT STDMETHODCALLTYPE mbsc_low(void *s, DWORD r) { (void)s; (void)r; return S_OK; }
static HRESULT STDMETHODCALLTYPE mbsc_prog(void *s, ULONG a, ULONG b, ULONG c, LPCWSTR t) { (void)s; (void)a; (void)b; (void)c; (void)t; return S_OK; }
static HRESULT STDMETHODCALLTYPE mbsc_stop(void *s, HRESULT h, LPCWSTR t) { (void)s; (void)h; (void)t; return S_OK; }
static HRESULT STDMETHODCALLTYPE mbsc_bi(void *s, DWORD *f, void *bi) { (void)s; (void)f; (void)bi; return S_OK; }
static HRESULT STDMETHODCALLTYPE mbsc_data(void *s, DWORD a, DWORD b, void *c, void *d) { (void)s; (void)a; (void)b; (void)c; (void)d; return S_OK; }
static HRESULT STDMETHODCALLTYPE mbsc_obj(void *s, REFIID r, IUnknown *u) { (void)s; (void)r; (void)u; return S_OK; }

typedef struct UrlOpenCtx {
    const char *url_a;
    MockBscC *bsc;
} UrlOpenCtx;

static void call_url_open_a(void *arg)
{
    UrlOpenCtx *c = (UrlOpenCtx *)arg;
    IStream *stm = NULL;
    pURLOpenBlockingStreamA(NULL, c->url_a, &stm, 0, c->bsc);
    if (stm) IStream_Release(stm);
}

/* Mock IBindCtx that throws in GetRunningObjectTable (slot 8) and GetObjectParam (slot 10) */
typedef struct MockBcCVtbl {
    HRESULT (STDMETHODCALLTYPE *QI)(void *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(void *);
    ULONG   (STDMETHODCALLTYPE *Release)(void *);
    HRESULT (STDMETHODCALLTYPE *RegisterObjectBound)(void *, IUnknown *);
    HRESULT (STDMETHODCALLTYPE *RevokeObjectBound)(void *, IUnknown *);
    HRESULT (STDMETHODCALLTYPE *ReleaseBoundObjects)(void *);
    HRESULT (STDMETHODCALLTYPE *SetBindOptions)(void *, void *);
    HRESULT (STDMETHODCALLTYPE *GetBindOptions)(void *, void *);
    HRESULT (STDMETHODCALLTYPE *GetRunningObjectTable)(void *, void **);
    HRESULT (STDMETHODCALLTYPE *RegisterObjectParam)(void *, LPOLESTR, IUnknown *);
    HRESULT (STDMETHODCALLTYPE *GetObjectParam)(void *, LPOLESTR, IUnknown **);
    HRESULT (STDMETHODCALLTYPE *EnumObjectParam)(void *, void **);
    HRESULT (STDMETHODCALLTYPE *RevokeObjectParam)(void *, LPOLESTR);
} MockBcCVtbl;

typedef struct MockBcC {
    const MockBcCVtbl *lpVtbl;
    volatile LONG refs;
} MockBcC;

static HRESULT STDMETHODCALLTYPE mbc_qi(void *s, REFIID r, void **o) { (void)r; *o = s; InterlockedIncrement(&((MockBcC *)s)->refs); return S_OK; }
static ULONG   STDMETHODCALLTYPE mbc_ar(void *s) { return (ULONG)InterlockedIncrement(&((MockBcC *)s)->refs); }
static ULONG   STDMETHODCALLTYPE mbc_rl(void *s) { return (ULONG)InterlockedDecrement(&((MockBcC *)s)->refs); }
static HRESULT STDMETHODCALLTYPE mbc_ok(void *s, ...) { (void)s; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mbc_getrot(void *s, void **o) { (void)s; (void)o; raise_seh(); return E_FAIL; }
static HRESULT STDMETHODCALLTYPE mbc_getparam(void *s, LPOLESTR k, IUnknown **o) { (void)s; (void)k; (void)o; raise_seh(); return E_FAIL; }

static void call_find_media(void *arg)
{
    CLSID clsid = {0};
    pFindMediaTypeClass(arg, "application/x-very-long-media-type-name-exceeding-sso-buffer-1234567890", &clsid, 0);
}

static void test_urlmon_and_moniker(void)
{
    HMODULE hum = LoadLibraryW(L"urlmon.dll");
    pCoInternetParseIUri        = hum ? (void *)GetProcAddress(hum, "CoInternetParseIUri") : NULL;
    pCoInternetGetSecurityUrlEx = hum ? (void *)GetProcAddress(hum, "CoInternetGetSecurityUrlEx") : NULL;
    pFindMediaTypeClass         = hum ? (void *)GetProcAddress(hum, "FindMediaTypeClass") : NULL;
    pURLOpenBlockingStreamW     = hum ? (void *)GetProcAddress(hum, "URLOpenBlockingStreamW") : NULL;
    pURLOpenBlockingStreamA     = hum ? (void *)GetProcAddress(hum, "URLOpenBlockingStreamA") : NULL;
    CHECK(pCoInternetParseIUri && pCoInternetGetSecurityUrlEx && pFindMediaTypeClass &&
          pURLOpenBlockingStreamW && pURLOpenBlockingStreamA, "resolve urlmon exports");
    if (!pCoInternetParseIUri) return;

    static struct {
        HRESULT (STDMETHODCALLTYPE *QI)(void *, REFIID, void **);
        ULONG   (STDMETHODCALLTYPE *AddRef)(void *);
        ULONG   (STDMETHODCALLTYPE *Release)(void *);
        HRESULT (STDMETHODCALLTYPE *GetPropertyBSTR)(void *, DWORD, BSTR *, DWORD);
        void   *pad[20];
        HRESULT (STDMETHODCALLTYPE *GetScheme)(void *, DWORD *);
        void   *pad2[3];
    } uri_vtbl;
    uri_vtbl.QI = muri_qi;
    uri_vtbl.AddRef = muri_ar;
    uri_vtbl.Release = muri_rl;
    uri_vtbl.GetPropertyBSTR = muri_getbstr;
    for (int i = 0; i < 20; i++) uri_vtbl.pad[i] = (void *)muri_dummy;
    uri_vtbl.GetScheme = muri_getscheme;
    for (int i = 0; i < 3; i++) uri_vtbl.pad2[i] = (void *)muri_dummy;

    MockUriC mu = { (void *)&uri_vtbl, 1, 0, 3 };
    CHECK(run_expect_unwind(call_parse_iuri, &mu) == 1, "CoInternetParseIUri SEH unwind");
    mu.calls = 0;
    mu.throw_on_call = 4;
    CHECK(run_expect_unwind(call_sec_url_ex, &mu) == 1, "CoInternetGetSecurityUrlEx SEH unwind");

    static const MockBcCVtbl bc_vtbl = {
        mbc_qi, mbc_ar, mbc_rl, (void *)mbc_ok, (void *)mbc_ok, (void *)mbc_ok,
        (void *)mbc_ok, (void *)mbc_ok, mbc_getrot, (void *)mbc_ok, mbc_getparam,
        (void *)mbc_ok, (void *)mbc_ok
    };
    MockBcC bc = { &bc_vtbl, 1 };
    CHECK(run_expect_unwind(call_find_media, &bc) == 1, "FindMediaTypeClass SEH unwind");

    /* file:// streaming via URLOpenBlockingStreamW + SEH unwind via URLOpenBlockingStreamA */
    WCHAR tmpdir[MAX_PATH] = {0}, fpath[MAX_PATH] = {0}, furl[MAX_PATH + 32] = {0};
    GetTempPathW(MAX_PATH, tmpdir);
    wsprintfW(fpath, L"%sh23_s4_file_%lu.txt", tmpdir, (unsigned long)GetCurrentProcessId());
    HANDLE fh = CreateFileW(fpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(fh != INVALID_HANDLE_VALUE, "create urlmon file:// target");
    if (fh != INVALID_HANDLE_VALUE) {
        const char payload[] = "hello streamed file urlmon payload 0123456789";
        DWORD wr = 0;
        WriteFile(fh, payload, sizeof(payload) - 1, &wr, NULL);
        CloseHandle(fh);

        wsprintfW(furl, L"file:///%s", fpath);
        for (WCHAR *q = furl; *q; q++) if (*q == L'\\') *q = L'/';

        IStream *stm = NULL;
        HRESULT hr = pURLOpenBlockingStreamW(NULL, furl, &stm, 0, NULL);
        CHECK(hr == S_OK && stm != NULL, "URLOpenBlockingStreamW file:// hr=0x%lx", (unsigned long)hr);
        if (stm) {
            char rbuf[64] = {0};
            ULONG rd = 0;
            hr = IStream_Read(stm, rbuf, sizeof(rbuf) - 1, &rd);
            CHECK(SUCCEEDED(hr) && rd == sizeof(payload) - 1 && memcmp(rbuf, payload, rd) == 0,
                  "file:// stream read rd=%lu", (unsigned long)rd);
            IStream_Release(stm);
        }

        char furl_a[MAX_PATH + 32] = {0};
        WideCharToMultiByte(CP_ACP, 0, furl, -1, furl_a, sizeof(furl_a), NULL, NULL);
        static const MockBscCVtbl bsc_vtbl = {
            mbsc_qi, mbsc_ar, mbsc_rl, mbsc_start, mbsc_prio, mbsc_low,
            mbsc_prog, mbsc_stop, mbsc_bi, mbsc_data, mbsc_obj
        };
        MockBscC bsc = { &bsc_vtbl, 1 };
        UrlOpenCtx uctx = { furl_a, &bsc };
        CHECK(run_expect_unwind(call_url_open_a, &uctx) == 1, "URLOpenBlockingStreamA SEH unwind");
        CHECK(bsc.refs == 1, "URLOpenBlockingStreamA SEH balanced bsc refs=%ld", (long)bsc.refs);
        DeleteFileW(fpath);
    }
}

static HRESULT (WINAPI *g_pMkParseDisplayName)(void *, LPCOLESTR, ULONG *, IUnknown **);
static void call_mk_parse(void *arg)
{
    ULONG eaten = 0;
    IUnknown *mk = NULL;
    g_pMkParseDisplayName(arg, L"C:\\long_nonexistent_moniker_path_exceeding_sso_buffer_1234567890!item1", &eaten, &mk);
    if (mk) IUnknown_Release(mk);
}

static void test_ole32_moniker_seh(void)
{
    HMODULE hole = LoadLibraryW(L"ole32.dll");
    g_pMkParseDisplayName = hole ? (void *)GetProcAddress(hole, "MkParseDisplayName") : NULL;
    CHECK(g_pMkParseDisplayName != NULL, "resolve MkParseDisplayName");
    if (!g_pMkParseDisplayName) return;
    static const MockBcCVtbl bc_vtbl = {
        mbc_qi, mbc_ar, mbc_rl, (void *)mbc_ok, (void *)mbc_ok, (void *)mbc_ok,
        (void *)mbc_ok, (void *)mbc_ok, mbc_getrot, (void *)mbc_ok, mbc_getparam,
        (void *)mbc_ok, (void *)mbc_ok
    };
    MockBcC bc = { &bc_vtbl, 1 };
    for (int i = 0; i < 8; i++) {
        CHECK(run_expect_unwind(call_mk_parse, &bc) == 1, "MkParseDisplayName SEH unwind #%d", i);
    }
    CHECK(bc.refs == 1, "MkParseDisplayName balanced bc refs=%ld", (long)bc.refs);
}

/* =========================================================================
 * Test 4: actctx.cpp — manifest file sanity check
 * ========================================================================= */
static void test_actctx_manifest(void)
{
    WCHAR tmpdir[MAX_PATH] = {0}, mpath[MAX_PATH] = {0};
    GetTempPathW(MAX_PATH, tmpdir);
    wsprintfW(mpath, L"%sh23_s4_%lu.manifest", tmpdir, (unsigned long)GetCurrentProcessId());
    HANDLE f = CreateFileW(mpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(f != INVALID_HANDLE_VALUE, "create temp manifest");
    if (f == INVALID_HANDLE_VALUE) return;
    const char *xml =
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>"
        "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">"
        "<assemblyIdentity type=\"win32\" name=\"H23.S4.Test\" version=\"1.0.0.0\"/>"
        "</assembly>";
    DWORD wr = 0;
    WriteFile(f, xml, (DWORD)strlen(xml), &wr, NULL);
    CloseHandle(f);

    ACTCTXW ac;
    memset(&ac, 0, sizeof(ac));
    ac.cbSize = sizeof(ac);
    ac.lpSource = mpath;
    HANDLE h = CreateActCtxW(&ac);
    CHECK(h != INVALID_HANDLE_VALUE, "CreateActCtxW valid manifest err=%lu", (unsigned long)GetLastError());
    if (h != INVALID_HANDLE_VALUE) ReleaseActCtx(h);
    DeleteFileW(mpath);
}

/* =========================================================================
 * Test 5: windows_storage.cpp — > 64 sort columns + StorageItemAccessList SEH
 * ========================================================================= */
typedef struct SORTCOLUMN_T {
    GUID fmtid;
    DWORD pid;
    int direction;
} SORTCOLUMN_T;

typedef struct ISortColumnArrayC ISortColumnArrayC;
struct ISortColumnArrayC {
    const struct {
        HRESULT (STDMETHODCALLTYPE *QI)(ISortColumnArrayC *, REFIID, void **);
        ULONG   (STDMETHODCALLTYPE *AddRef)(ISortColumnArrayC *);
        ULONG   (STDMETHODCALLTYPE *Release)(ISortColumnArrayC *);
        HRESULT (STDMETHODCALLTYPE *GetCount)(ISortColumnArrayC *, UINT *);
        HRESULT (STDMETHODCALLTYPE *GetAt)(ISortColumnArrayC *, UINT, SORTCOLUMN_T *);
        HRESULT (STDMETHODCALLTYPE *GetSortType)(ISortColumnArrayC *, int *);
    } *lpVtbl;
};

typedef struct IStorageItemAccessListC IStorageItemAccessListC;
struct IStorageItemAccessListC {
    const struct {
        HRESULT (STDMETHODCALLTYPE *QI)(IStorageItemAccessListC *, REFIID, void **);
        ULONG   (STDMETHODCALLTYPE *AddRef)(IStorageItemAccessListC *);
        ULONG   (STDMETHODCALLTYPE *Release)(IStorageItemAccessListC *);
        HRESULT (STDMETHODCALLTYPE *GetIids)(IStorageItemAccessListC *, ULONG *, GUID **);
        HRESULT (STDMETHODCALLTYPE *GetRuntimeClassName)(IStorageItemAccessListC *, HSTRING_ *);
        HRESULT (STDMETHODCALLTYPE *GetTrustLevel)(IStorageItemAccessListC *, int *);
        HRESULT (STDMETHODCALLTYPE *AddOverloadDefaultMetadata)(IStorageItemAccessListC *, void *, HSTRING_ *);
        HRESULT (STDMETHODCALLTYPE *Add)(IStorageItemAccessListC *, void *, HSTRING_, HSTRING_ *);
        HRESULT (STDMETHODCALLTYPE *AddOrReplaceOverloadDefaultMetadata)(IStorageItemAccessListC *, HSTRING_, void *);
        HRESULT (STDMETHODCALLTYPE *AddOrReplace)(IStorageItemAccessListC *, HSTRING_, void *, HSTRING_);
    } *lpVtbl;
};

typedef struct MockStorageItemC {
    const struct {
        HRESULT (STDMETHODCALLTYPE *QI)(void *, REFIID, void **);
        ULONG   (STDMETHODCALLTYPE *AddRef)(void *);
        ULONG   (STDMETHODCALLTYPE *Release)(void *);
        HRESULT (STDMETHODCALLTYPE *GetIids)(void *, ULONG *, GUID **);
        HRESULT (STDMETHODCALLTYPE *GetRuntimeClassName)(void *, HSTRING_ *);
        HRESULT (STDMETHODCALLTYPE *GetTrustLevel)(void *, int *);
        void   *slots[6]; /* slots 6..11 */
        HRESULT (STDMETHODCALLTYPE *get_Path)(void *, HSTRING_ *); /* slot 12 */
    } *lpVtbl;
    volatile LONG refs;
    int raise_flag;
    IStorageItemAccessListC *release_target;
} MockStorageItemC;

static HRESULT STDMETHODCALLTYPE msi_qi(void *s, REFIID r, void **o) { (void)r; *o = s; return S_OK; }
static ULONG   STDMETHODCALLTYPE msi_ar(void *s) { return (ULONG)InterlockedIncrement(&((MockStorageItemC *)s)->refs); }
static ULONG   STDMETHODCALLTYPE msi_rl(void *s) { return (ULONG)InterlockedDecrement(&((MockStorageItemC *)s)->refs); }
static HRESULT STDMETHODCALLTYPE msi_noop(void *s, ...) { (void)s; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE msi_get_path(void *s, HSTRING_ *out)
{
    MockStorageItemC *m = (MockStorageItemC *)s;
    if (m->release_target) {
        IStorageItemAccessListC *t = m->release_target;
        m->release_target = NULL;
        t->lpVtbl->Release(t);
    }
    if (m->raise_flag) raise_seh();
    *out = mk_hstr(L"C:\\temp\\self_release_safe.txt");
    return S_OK;
}

typedef struct WsAccessCtx {
    IStorageItemAccessListC *al;
    HSTRING_ tok;
    HSTRING_ meta;
    void *item;
} WsAccessCtx;

static void call_ws_add_or_replace(void *arg)
{
    WsAccessCtx *c = (WsAccessCtx *)arg;
    c->al->lpVtbl->AddOrReplace(c->al, c->tok, c->item, c->meta);
}

static void test_windows_storage(void)
{
    HMODULE hws = LoadLibraryW(L"windows.storage.dll");
    typedef HRESULT (WINAPI *create_sca_fn)(int, const SORTCOLUMN_T *, UINT, REFIID, void **);
    typedef HRESULT (WINAPI *get_al_fn)(REFIID, void **);
    create_sca_fn pCreateSortColumnArray = hws ? (create_sca_fn)GetProcAddress(hws, "CreateSortColumnArray") : NULL;
    get_al_fn pGetSystemPersistedStorageItemList = hws ? (get_al_fn)GetProcAddress(hws, "GetSystemPersistedStorageItemList") : NULL;
    CHECK(pCreateSortColumnArray && pGetSystemPersistedStorageItemList, "resolve windows.storage exports");
    if (!pCreateSortColumnArray) return;

    /* > 64 sort columns (128) must succeed now */
    SORTCOLUMN_T cols[128];
    for (UINT i = 0; i < 128; i++) {
        memset(&cols[i], 0, sizeof(cols[i]));
        cols[i].fmtid.Data1 = 0x1000u + i;
        cols[i].pid = i + 1;
        cols[i].direction = (i & 1) ? -1 : 1;
    }
    ISortColumnArrayC *sca = NULL;
    HRESULT hr = pCreateSortColumnArray(0, cols, 128, &kIID_ISortColumnArray_, (void **)&sca);
    CHECK(hr == S_OK && sca != NULL, "CreateSortColumnArray(128) hr=0x%lx", (unsigned long)hr);
    if (sca) {
        UINT cnt = 0;
        CHECK(sca->lpVtbl->GetCount(sca, &cnt) == S_OK && cnt == 128, "SortColumnArray count=%u", cnt);
        SORTCOLUMN_T last = {0};
        CHECK(sca->lpVtbl->GetAt(sca, 127, &last) == S_OK && last.fmtid.Data1 == 0x107Fu && last.pid == 128 && last.direction == -1,
              "SortColumnArray GetAt(127) pid=%lu dir=%d", (unsigned long)last.pid, last.direction);
        sca->lpVtbl->Release(sca);
    }

    if (pGetSystemPersistedStorageItemList) {
        IStorageItemAccessListC *al = NULL;
        hr = pGetSystemPersistedStorageItemList(&kIID_IStorageItemAccessList_, (void **)&al);
        CHECK(hr == S_OK && al != NULL, "GetSystemPersistedStorageItemList hr=0x%lx", (unsigned long)hr);
        if (al) {
            static struct {
                HRESULT (STDMETHODCALLTYPE *QI)(void *, REFIID, void **);
                ULONG   (STDMETHODCALLTYPE *AddRef)(void *);
                ULONG   (STDMETHODCALLTYPE *Release)(void *);
                HRESULT (STDMETHODCALLTYPE *GetIids)(void *, ULONG *, GUID **);
                HRESULT (STDMETHODCALLTYPE *GetRuntimeClassName)(void *, HSTRING_ *);
                HRESULT (STDMETHODCALLTYPE *GetTrustLevel)(void *, int *);
                void   *slots[6];
                HRESULT (STDMETHODCALLTYPE *get_Path)(void *, HSTRING_ *);
            } si_vtbl;
            si_vtbl.QI = msi_qi;
            si_vtbl.AddRef = msi_ar;
            si_vtbl.Release = msi_rl;
            si_vtbl.GetIids = (void *)msi_noop;
            si_vtbl.GetRuntimeClassName = (void *)msi_noop;
            si_vtbl.GetTrustLevel = (void *)msi_noop;
            for (int i = 0; i < 6; i++) si_vtbl.slots[i] = (void *)msi_noop;
            si_vtbl.get_Path = msi_get_path;

            MockStorageItemC msi = { (void *)&si_vtbl, 1, 1, NULL };
            HSTRING_ tok  = mk_hstr(L"long_access_token_exceeding_sso_buffer_threshold_1234567890");
            HSTRING_ meta = mk_hstr(L"long_access_metadata_exceeding_sso_buffer_threshold_0987654321");
            WsAccessCtx wctx = { al, tok, meta, &msi };
            for (int i = 0; i < 8; i++) {
                CHECK(run_expect_unwind(call_ws_add_or_replace, &wctx) == 1, "StorageItemAccessList AddOrReplace SEH #%d", i);
            }
            /* Re-entrant final Release of al inside get_Path must stay pinned (no UAF) */
            msi.raise_flag = 0;
            msi.release_target = al;
            hr = al->lpVtbl->AddOrReplace(al, tok, &msi, meta);
            CHECK(hr == S_OK && msi.release_target == NULL,
                  "StorageItemAccessList AddOrReplace self-release pin hr=0x%lx", (unsigned long)hr);
            pWindowsDeleteString(tok);
            pWindowsDeleteString(meta);
        }
    }
}

/* =========================================================================
 * Test 6: opcservices.cpp — truncated guest COM vtable probing
 * ========================================================================= */
typedef struct OpcFacC OpcFacC;
struct OpcFacC {
    const struct {
        HRESULT (STDMETHODCALLTYPE *QI)(OpcFacC *, REFIID, void **);
        ULONG   (STDMETHODCALLTYPE *AddRef)(OpcFacC *);
        ULONG   (STDMETHODCALLTYPE *Release)(OpcFacC *);
        HRESULT (STDMETHODCALLTYPE *CreatePackageRootUri)(OpcFacC *, void **);
        HRESULT (STDMETHODCALLTYPE *CreatePartUri)(OpcFacC *, LPCWSTR, IUnknown **);
        HRESULT (STDMETHODCALLTYPE *CreateStreamOnFile)(OpcFacC *, LPCWSTR, DWORD, void *, DWORD, IStream **);
        HRESULT (STDMETHODCALLTYPE *CreatePackage)(OpcFacC *, void **);
        HRESULT (STDMETHODCALLTYPE *ReadPackageFromStream)(OpcFacC *, IStream *, DWORD, void **);
        HRESULT (STDMETHODCALLTYPE *WritePackageToStream)(OpcFacC *, void *, DWORD, IStream *);
        HRESULT (STDMETHODCALLTYPE *CreateDigitalSignatureManager)(OpcFacC *, void *, void **);
    } *lpVtbl;
};

typedef struct OpcDsmC OpcDsmC;
struct OpcDsmC {
    const struct {
        HRESULT (STDMETHODCALLTYPE *QI)(OpcDsmC *, REFIID, void **);
        ULONG   (STDMETHODCALLTYPE *AddRef)(OpcDsmC *);
        ULONG   (STDMETHODCALLTYPE *Release)(OpcDsmC *);
        HRESULT (STDMETHODCALLTYPE *GetSignatureOriginPartName)(OpcDsmC *, IUnknown **);
        HRESULT (STDMETHODCALLTYPE *SetSignatureOriginPartName)(OpcDsmC *, IUnknown *);
        HRESULT (STDMETHODCALLTYPE *GetSignatureEnumerator)(OpcDsmC *, IUnknown **);
        HRESULT (STDMETHODCALLTYPE *RemoveSignature)(OpcDsmC *, IUnknown *);
        HRESULT (STDMETHODCALLTYPE *CreateSigningOptions)(OpcDsmC *, IUnknown **);
        HRESULT (STDMETHODCALLTYPE *Validate)(OpcDsmC *, IUnknown *, const void *, DWORD *);
        HRESULT (STDMETHODCALLTYPE *Sign)(OpcDsmC *, const void *, IUnknown *, IUnknown **);
        HRESULT (STDMETHODCALLTYPE *ReplaceSignatureXml)(OpcDsmC *, IUnknown *, const uint8_t *, uint32_t, IUnknown **);
    } *lpVtbl;
};

typedef struct TruncObj {
    void **lpVtbl;
    volatile LONG refs;
} TruncObj;

static HRESULT STDMETHODCALLTYPE trunc_qi(void *s, REFIID r, void **o) { (void)s; (void)r; *o = NULL; return E_NOINTERFACE; }
static ULONG   STDMETHODCALLTYPE trunc_ar(void *s) { return (ULONG)InterlockedIncrement(&((TruncObj *)s)->refs); }
static ULONG   STDMETHODCALLTYPE trunc_rl(void *s) { return (ULONG)InterlockedDecrement(&((TruncObj *)s)->refs); }

typedef struct BadOpcPkgVtbl {
    HRESULT (STDMETHODCALLTYPE *QI)(void *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(void *);
    ULONG   (STDMETHODCALLTYPE *Release)(void *);
    HRESULT (STDMETHODCALLTYPE *GetPartSet)(void *, void **);
    HRESULT (STDMETHODCALLTYPE *GetRelationshipSet)(void *, void **);
} BadOpcPkgVtbl;

typedef struct BadOpcPkg {
    const BadOpcPkgVtbl *lpVtbl;
    volatile LONG refs;
    TruncObj *trunc_rels;
} BadOpcPkg;

static HRESULT STDMETHODCALLTYPE bpkg_qi(void *s, REFIID r, void **o) { (void)r; *o = s; InterlockedIncrement(&((BadOpcPkg *)s)->refs); return S_OK; }
static ULONG   STDMETHODCALLTYPE bpkg_ar(void *s) { return (ULONG)InterlockedIncrement(&((BadOpcPkg *)s)->refs); }
static ULONG   STDMETHODCALLTYPE bpkg_rl(void *s) { return (ULONG)InterlockedDecrement(&((BadOpcPkg *)s)->refs); }
static HRESULT STDMETHODCALLTYPE bpkg_getps(void *s, void **o)
{
    BadOpcPkg *p = (BadOpcPkg *)s;
    InterlockedIncrement(&p->trunc_rels->refs);
    *o = p->trunc_rels;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE bpkg_getrels(void *s, void **o)
{
    BadOpcPkg *p = (BadOpcPkg *)s;
    InterlockedIncrement(&p->trunc_rels->refs);
    *o = p->trunc_rels;
    return S_OK;
}

static void test_opcservices_truncated_vtable(void)
{
    OpcFacC *fac = NULL;
    HRESULT hr = pCoCreateInstance(&kCLSID_OpcFactory_, NULL, CLSCTX_INPROC_SERVER, &kIID_IOpcFactory_, (void **)&fac);
    CHECK(SUCCEEDED(hr) && fac != NULL, "CoCreateInstance OpcFactory hr=0x%lx", (unsigned long)hr);
    if (!fac) return;

    /* Allocate 2 pages: page 0 RW, page 1 NOACCESS; place 3-slot vtable right at the end of page 0
     * so slot 3+ falls directly into PAGE_NOACCESS! */
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    DWORD ps = si.dwPageSize;
    BYTE *mem = (BYTE *)VirtualAlloc(NULL, ps * 2, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(mem != NULL, "VirtualAlloc guard page");
    if (!mem) { fac->lpVtbl->Release(fac); return; }
    DWORD oldp = 0;
    VirtualProtect(mem + ps, ps, PAGE_NOACCESS, &oldp);
    void **trunc_vtbl = (void **)(mem + ps - 3 * sizeof(void *));
    trunc_vtbl[0] = (void *)trunc_qi;
    trunc_vtbl[1] = (void *)trunc_ar;
    trunc_vtbl[2] = (void *)trunc_rl;

    TruncObj trunc_obj = { trunc_vtbl, 1 };
    static const BadOpcPkgVtbl pkg_vtbl = { bpkg_qi, bpkg_ar, bpkg_rl, bpkg_getps, bpkg_getrels };
    BadOpcPkg pkg = { &pkg_vtbl, 1, &trunc_obj };

    OpcDsmC *dsm = NULL;
    hr = fac->lpVtbl->CreateDigitalSignatureManager(fac, &pkg, (void **)&dsm);
    CHECK(hr == S_OK && dsm != NULL, "CreateDigitalSignatureManager hr=0x%lx", (unsigned long)hr);
    if (dsm) {
        IUnknown *part_uri = NULL;
        CHECK(fac->lpVtbl->CreatePartUri(fac, L"/package/sig1.xml", &part_uri) == S_OK && part_uri != NULL, "CreatePartUri");

        IUnknown *out = NULL;
        hr = dsm->lpVtbl->GetSignatureOriginPartName(dsm, &out);
        CHECK(FAILED(hr), "GetSignatureOriginPartName on truncated rels must fail cleanly (hr=0x%lx)", (unsigned long)hr);

        hr = dsm->lpVtbl->GetSignatureEnumerator(dsm, &out);
        CHECK(FAILED(hr), "GetSignatureEnumerator on truncated rels must fail cleanly (hr=0x%lx)", (unsigned long)hr);

        if (part_uri) {
            hr = dsm->lpVtbl->RemoveSignature(dsm, part_uri);
            CHECK(FAILED(hr), "RemoveSignature on truncated rels must fail cleanly (hr=0x%lx)", (unsigned long)hr);

            const uint8_t dummy_xml[] = "<Signature/>";
            hr = dsm->lpVtbl->ReplaceSignatureXml(dsm, part_uri, dummy_xml, sizeof(dummy_xml) - 1, &out);
            CHECK(FAILED(hr), "ReplaceSignatureXml on truncated rels must fail cleanly (hr=0x%lx)", (unsigned long)hr);
            IUnknown_Release(part_uri);
        }

        CHECK(trunc_obj.refs == 1, "truncated rels balanced refs=%ld", (long)trunc_obj.refs);
        dsm->lpVtbl->Release(dsm);
    }
    CHECK(pkg.refs == 1, "BadOpcPkg balanced refs=%ld", (long)pkg.refs);
    VirtualFree(mem, 0, MEM_RELEASE);
    fac->lpVtbl->Release(fac);
}

int main(void)
{
    PVOID veh = AddVectoredExceptionHandler(1, h23_veh);
    HMODULE hcb = LoadLibraryW(L"combase.dll");
    HMODULE hole = LoadLibraryW(L"ole32.dll");
    pRoActivateInstance  = hcb ? (void *)GetProcAddress(hcb, "RoActivateInstance") : NULL;
    pWindowsCreateString = hcb ? (void *)GetProcAddress(hcb, "WindowsCreateString") : NULL;
    pWindowsDeleteString = hcb ? (void *)GetProcAddress(hcb, "WindowsDeleteString") : NULL;
    pCoInitializeEx      = hole ? (void *)GetProcAddress(hole, "CoInitializeEx") : NULL;
    pCoUninitialize      = hole ? (void *)GetProcAddress(hole, "CoUninitialize") : NULL;
    pCoCreateInstance    = hole ? (void *)GetProcAddress(hole, "CoCreateInstance") : NULL;

    if (pCoInitializeEx) pCoInitializeEx(NULL, COINIT_MULTITHREADED);

    test_json_object_term_and_seh();
    test_shell32_resolve_library();
    test_urlmon_and_moniker();
    test_ole32_moniker_seh();
    test_actctx_manifest();
    test_windows_storage();
    test_opcservices_truncated_vtable();

    if (pCoUninitialize) pCoUninitialize();
    if (veh) RemoveVectoredExceptionHandler(veh);

    if (g_fails == 0) {
        printf("TEST_H23_S4_REM_1440 OK (%d checks)\n", g_checks);
        return 0;
    }
    fprintf(stderr, "TEST_H23_S4_REM_1440 FAILED (%d/%d)\n", g_fails, g_checks);
    return 1;
}
