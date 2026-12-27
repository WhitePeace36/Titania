/*
 * Regression test for Bug Hunt 20 Slice 4 Final P2 (H20-S4-16 PointerMoniker + H20-S4-23..28):
 *  - H20-S4-16: ole32_moniker PointerMoniker bad guest pointers -> E_POINTER (no host crash)
 *  - H20-S4-23: atl IRegistrar::FileRegister/FileUnregister > 16 MiB RGS file (no artificial cap)
 *  - H20-S4-24: fusion IAssemblyName::SetProperty/GetProperty > 16 MiB blob (no artificial cap)
 *  - H20-S4-25: hlink > 0x20000-char string & > 64 KiB .url shortcut + <4 KiB stack frame
 *  - H20-S4-26..28: mlang, urlmon, oleaut32_typelib, shdocvw, taskschd, gameux (p4_com_classes)
 *    stack-safe execution on 4 KiB-commit & 64 KiB-reserve guest stacks
 */
#define COBJMACROS
#include <windows.h>
#include <ole2.h>
#include <oleauto.h>
#include <urlmon.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int fails;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        printf("FAIL line %d: %s: ", __LINE__, #c); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        fflush(stdout); \
        fails++; \
    } \
} while (0)

/* ---- Small-stack helper (4 KiB commit + 64 KiB reserve) ---- */
static SIZE_T stack_committed_bytes(void)
{
    NT_TIB *tib = (NT_TIB *)NtCurrentTeb();
    return (SIZE_T)((ULONG_PTR)tib->StackBase - (ULONG_PTR)tib->StackLimit);
}

struct small_wrap {
    LPTHREAD_START_ROUTINE fn;
    void *arg;
    SIZE_T before_bytes;
    SIZE_T after_bytes;
};

static DWORD WINAPI wrap_thread(void *p)
{
    struct small_wrap *w = (struct small_wrap *)p;
    w->before_bytes = stack_committed_bytes();
    DWORD r = w->fn(w->arg);
    w->after_bytes = stack_committed_bytes();
    return r;
}

static void run_on_small_stack(const char *label, LPTHREAD_START_ROUTINE fn, void *arg)
{
    struct small_wrap w4 = { fn, arg, 0, 0 };
    HANDLE th = CreateThread(NULL, 4096, wrap_thread, &w4, 0, NULL);
    CHECK(th != NULL, "%s: CreateThread(4096) failed: %lu", label, GetLastError());
    if (th) {
        DWORD wr = WaitForSingleObject(th, 15000);
        DWORD rc = 99;
        GetExitCodeThread(th, &rc);
        CloseHandle(th);
        CHECK(wr == WAIT_OBJECT_0 && rc == 0, "%s (4K commit): wait=%lu rc=0x%lx", label, wr, rc);
    }

    struct small_wrap w64 = { fn, arg, 0, 0 };
    th = CreateThread(NULL, 65536, wrap_thread, &w64, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
    CHECK(th != NULL, "%s: CreateThread(64K reserve) failed: %lu", label, GetLastError());
    if (th) {
        DWORD wr = WaitForSingleObject(th, 15000);
        DWORD rc = 99;
        GetExitCodeThread(th, &rc);
        CloseHandle(th);
        CHECK(wr == WAIT_OBJECT_0 && rc == 0, "%s (64K reserve): wait=%lu rc=0x%lx", label, wr, rc);
    }
}

/* ---- 1. H20-S4-23: atl.cpp read_rgs_file > 16 MiB ---- */
static const GUID kCLSID_Registrar = { 0x44EC053A, 0x400F, 0x11D0, { 0x9D, 0xCD, 0x00, 0xA0, 0xC9, 0x03, 0x91, 0xD3 } };
static const GUID kIID_IRegistrar  = { 0x44EC053B, 0x400F, 0x11D0, { 0x9D, 0xCD, 0x00, 0xA0, 0xC9, 0x03, 0x91, 0xD3 } };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *AddReplacement)(void *, LPCOLESTR, LPCOLESTR);
    HRESULT (WINAPI *ClearReplacements)(void *);
    HRESULT (WINAPI *ResourceRegisterSz)(void *, LPCOLESTR, LPCOLESTR, LPCOLESTR);
    HRESULT (WINAPI *ResourceUnregisterSz)(void *, LPCOLESTR, LPCOLESTR, LPCOLESTR);
    HRESULT (WINAPI *FileRegister)(void *, LPCOLESTR);
    HRESULT (WINAPI *FileUnregister)(void *, LPCOLESTR);
    HRESULT (WINAPI *StringRegister)(void *, LPCOLESTR);
    HRESULT (WINAPI *StringUnregister)(void *, LPCOLESTR);
} IRegVtbl_;
typedef struct { IRegVtbl_ *lpVtbl; } IRegObj_;

static void test_atl_rgs_over_16m(void)
{
    WCHAR tmpdir[MAX_PATH], path[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, tmpdir);
    CHECK(n > 0 && n < MAX_PATH, "GetTempPathW");
    if (!n) return;
    _snwprintf(path, MAX_PATH, L"%sh20_s4_p2b_big.rgs", tmpdir);

    HANDLE hf = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW big.rgs err=%lu", GetLastError());
    if (hf == INVALID_HANDLE_VALUE) return;

    /* Write 16 MiB of leading spaces + valid RGS payload (> kMaxRgsBytes = 16 MiB). */
    char *pad = (char *)malloc(65536);
    CHECK(pad != NULL, "malloc pad");
    if (pad) {
        memset(pad, ' ', 65536);
        for (int i = 0; i < 256; i++) {
            DWORD w = 0;
            WriteFile(hf, pad, 65536, &w, NULL);
        }
        free(pad);
    }
    const char *script = "HKCU { NoRemove Software { ForceRemove TitaniaH20S4P2b { val BigOk = s 'yes16m' } } }\r\n";
    DWORD w = 0;
    WriteFile(hf, script, (DWORD)strlen(script), &w, NULL);
    CloseHandle(hf);

    IRegObj_ *reg = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_Registrar, NULL, CLSCTX_INPROC_SERVER, &kIID_IRegistrar, (void **)&reg);
    CHECK(hr == S_OK && reg != NULL, "H20-S4-23: CoCreateInstance(CLSID_Registrar) hr=0x%lx", (unsigned long)hr);
    if (reg) {
        hr = reg->lpVtbl->FileRegister(reg, path);
        CHECK(hr == S_OK, "H20-S4-23: FileRegister(>16 MiB RGS) hr=0x%lx", (unsigned long)hr);
        HKEY hk = NULL;
        LONG r = RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaH20S4P2b", 0, KEY_READ, &hk);
        CHECK(r == 0, "H20-S4-23: RGS key created r=%ld", r);
        if (hk) {
            WCHAR val[32] = {0};
            DWORD sz = sizeof(val);
            r = RegQueryValueExW(hk, L"BigOk", NULL, NULL, (BYTE *)val, &sz);
            CHECK(r == 0 && wcscmp(val, L"yes16m") == 0, "H20-S4-23: RGS value matches");
            RegCloseKey(hk);
        }
        hr = reg->lpVtbl->FileUnregister(reg, path);
        CHECK(hr == S_OK, "H20-S4-23: FileUnregister(>16 MiB RGS) hr=0x%lx", (unsigned long)hr);
        reg->lpVtbl->Release(reg);
    }
    DeleteFileW(path);
}

/* ---- 2. H20-S4-24: fusion.cpp > 16 MiB property blob ---- */
typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *SetProperty)(void *, DWORD, void *, DWORD);
    HRESULT (WINAPI *GetProperty)(void *, DWORD, void *, DWORD *);
    HRESULT (WINAPI *Finalize)(void *);
} IAssemblyNameVtbl_;
typedef struct { IAssemblyNameVtbl_ *lpVtbl; } IAssemblyNameObj_;

typedef HRESULT (WINAPI *pCreateAssemblyNameObject)(IAssemblyNameObj_ **, LPCWSTR, DWORD, void *);

static void test_fusion_blob_over_16m(void)
{
    HMODULE hm = LoadLibraryA("fusion.dll");
    CHECK(hm != NULL, "H20-S4-24: LoadLibraryA(fusion.dll)");
    if (!hm) return;
    pCreateAssemblyNameObject fn = (pCreateAssemblyNameObject)GetProcAddress(hm, "CreateAssemblyNameObject");
    CHECK(fn != NULL, "H20-S4-24: GetProcAddress(CreateAssemblyNameObject)");
    if (!fn) { FreeLibrary(hm); return; }

    IAssemblyNameObj_ *an = NULL;
    HRESULT hr = fn(&an, L"TestAsm", 0, NULL);
    CHECK(hr == S_OK && an != NULL, "H20-S4-24: CreateAssemblyNameObject hr=0x%lx", (unsigned long)hr);
    if (an) {
        const DWORD big_sz = 16u * 1024u * 1024u + 64u;
        BYTE *blob = (BYTE *)VirtualAlloc(NULL, big_sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(blob != NULL, "H20-S4-24: VirtualAlloc 16M+64");
        if (blob) {
            blob[0] = 0xA5;
            blob[1] = 0x5A;
            blob[big_sz - 2] = 0xDE;
            blob[big_sz - 1] = 0xAD;
            /* ASM_NAME_CUSTOM = 17 */
            hr = an->lpVtbl->SetProperty(an, 17, blob, big_sz);
            CHECK(hr == S_OK, "H20-S4-24: SetProperty(16M+64) hr=0x%lx", (unsigned long)hr);
            if (hr == S_OK) {
                DWORD cb = 0;
                hr = an->lpVtbl->GetProperty(an, 17, NULL, &cb);
                CHECK(cb == big_sz, "H20-S4-24: GetProperty size query cb=%lu expected=%lu",
                      (unsigned long)cb, (unsigned long)big_sz);
                BYTE *out = (BYTE *)VirtualAlloc(NULL, big_sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
                if (out) {
                    cb = big_sz;
                    hr = an->lpVtbl->GetProperty(an, 17, out, &cb);
                    CHECK(hr == S_OK && cb == big_sz &&
                          out[0] == 0xA5 && out[1] == 0x5A &&
                          out[big_sz - 2] == 0xDE && out[big_sz - 1] == 0xAD,
                          "H20-S4-24: GetProperty(16M+64) roundtrip hr=0x%lx cb=%lu",
                          (unsigned long)hr, (unsigned long)cb);
                    VirtualFree(out, 0, MEM_RELEASE);
                }
            }
            VirtualFree(blob, 0, MEM_RELEASE);
        }
        an->lpVtbl->Release(an);
    }
    FreeLibrary(hm);
}

/* ---- 3. H20-S4-25: hlink.cpp > 0x20000 string + shortcut stack safety ---- */
static const GUID kIID_IHlink = { 0x79EAC9C3, 0xBAF9, 0x11CE, { 0x8C, 0x82, 0x00, 0xAA, 0x00, 0x4B, 0xA9, 0x0B } };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *SetHlinkSite)(void *, void *, DWORD);
    HRESULT (WINAPI *GetHlinkSite)(void *, void **, DWORD *);
    HRESULT (WINAPI *SetMonikerReference)(void *, DWORD, IMoniker *, LPCWSTR);
    HRESULT (WINAPI *GetMonikerReference)(void *, DWORD, IMoniker **, LPWSTR *);
    HRESULT (WINAPI *SetStringReference)(void *, DWORD, LPCWSTR, LPCWSTR);
    HRESULT (WINAPI *GetStringReference)(void *, DWORD, LPWSTR *, LPWSTR *);
} IHlinkVtbl_;
typedef struct { IHlinkVtbl_ *lpVtbl; } IHlinkObj_;

typedef HRESULT (WINAPI *pHlinkCreateFromString)(LPCWSTR, LPCWSTR, LPCWSTR, void *, DWORD, IUnknown *, const GUID *, void **);
typedef HRESULT (WINAPI *pHlinkIsShortcut)(LPCWSTR);
typedef HRESULT (WINAPI *pHlinkCreateShortcutFromString)(DWORD, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, LPWSTR *, DWORD);
typedef HRESULT (WINAPI *pHlinkResolveShortcutToString)(LPCWSTR, LPWSTR *, LPWSTR *);

struct hlink_ctx {
    pHlinkResolveShortcutToString resolve_fn;
    WCHAR url_file[MAX_PATH];
    size_t expect_len;
};

static DWORD WINAPI thr_hlink_resolve(void *arg)
{
    struct hlink_ctx *c = (struct hlink_ctx *)arg;
    LPWSTR tgt = NULL;
    HRESULT hr = c->resolve_fn(c->url_file, &tgt, NULL);
    if (hr != S_OK || !tgt || wcslen(tgt) != c->expect_len) {
        printf("FAIL thr_hlink_resolve: hr=0x%lx len=%lu expect=%lu\n",
               (unsigned long)hr, tgt ? (unsigned long)wcslen(tgt) : 0ul, (unsigned long)c->expect_len);
        if (tgt) CoTaskMemFree(tgt);
        return 1;
    }
    CoTaskMemFree(tgt);
    return 0;
}

static void test_hlink_unbounded_and_stack(void)
{
    HMODULE hm = LoadLibraryA("hlink.dll");
    CHECK(hm != NULL, "H20-S4-25: LoadLibraryA(hlink.dll)");
    if (!hm) return;

    pHlinkCreateFromString fn_create = (pHlinkCreateFromString)GetProcAddress(hm, "HlinkCreateFromString");
    pHlinkIsShortcut fn_is = (pHlinkIsShortcut)GetProcAddress(hm, "HlinkIsShortcut");
    pHlinkCreateShortcutFromString fn_mksc = (pHlinkCreateShortcutFromString)GetProcAddress(hm, "HlinkCreateShortcutFromString");
    pHlinkResolveShortcutToString fn_res = (pHlinkResolveShortcutToString)GetProcAddress(hm, "HlinkResolveShortcutToString");
    CHECK(fn_create && fn_is && fn_mksc && fn_res, "H20-S4-25: hlink exports present");
    if (!fn_create || !fn_is || !fn_mksc || !fn_res) { FreeLibrary(hm); return; }

    /* String longer than old MAX_HL_STR = 0x20000 (131072) */
    const size_t big_len = 0x20010;
    WCHAR *big = (WCHAR *)malloc((big_len + 1) * sizeof(WCHAR));
    CHECK(big != NULL, "malloc big url");
    if (big) {
        const WCHAR *pfx = L"https://example.com/";
        size_t pfx_n = wcslen(pfx);
        memcpy(big, pfx, pfx_n * sizeof(WCHAR));
        for (size_t i = pfx_n; i < big_len - 4; i++) big[i] = L'a';
        memcpy(big + big_len - 4, L".url", 4 * sizeof(WCHAR));
        big[big_len] = 0;

        CHECK(fn_is(big) == S_OK, "H20-S4-25: HlinkIsShortcut(>0x20000) == S_OK");

        IHlinkObj_ *hl = NULL;
        HRESULT hr = fn_create(big, NULL, L"big", NULL, 0, NULL, &kIID_IHlink, (void **)&hl);
        CHECK(hr == S_OK && hl != NULL, "H20-S4-25: HlinkCreateFromString(>0x20000) hr=0x%lx", (unsigned long)hr);
        if (hl) {
            LPWSTR out_tgt = NULL;
            hr = hl->lpVtbl->GetStringReference(hl, 0 /* HLINKGETREF_DEFAULT */, &out_tgt, NULL);
            CHECK(hr == S_OK && out_tgt != NULL && wcslen(out_tgt) == big_len,
                  "H20-S4-25: GetStringReference(>0x20000) hr=0x%lx len=%lu",
                  (unsigned long)hr, out_tgt ? (unsigned long)wcslen(out_tgt) : 0ul);
            if (out_tgt) CoTaskMemFree(out_tgt);
            hl->lpVtbl->Release(hl);
        }

        /* Shortcut roundtrip with >64 KiB URL on small stack */
        WCHAR tmpdir[MAX_PATH];
        GetTempPathW(MAX_PATH, tmpdir);
        struct hlink_ctx ctx;
        memset(&ctx, 0, sizeof(ctx));
        ctx.resolve_fn = fn_res;
        ctx.expect_len = 70000;
        _snwprintf(ctx.url_file, MAX_PATH, L"%sh20_s4_p2b_sc.url", tmpdir);
        HANDLE hf = CreateFileW(ctx.url_file, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) {
            const char *hdr = "[InternetShortcut]\r\nURL=https://example.com/";
            DWORD w = 0;
            WriteFile(hf, hdr, (DWORD)strlen(hdr), &w, NULL);
            size_t rem = ctx.expect_len - strlen("https://example.com/");
            char fill[1024];
            memset(fill, 'x', sizeof(fill));
            while (rem > 0) {
                DWORD chunk = (DWORD)(rem > sizeof(fill) ? sizeof(fill) : rem);
                WriteFile(hf, fill, chunk, &w, NULL);
                rem -= chunk;
            }
            WriteFile(hf, "\r\n", 2, &w, NULL);
            CloseHandle(hf);
            run_on_small_stack("hlink_resolve", thr_hlink_resolve, &ctx);
            DeleteFileW(ctx.url_file);
        }
        free(big);
    }
    FreeLibrary(hm);
}

/* ---- 4. H20-S4-26..28: small-stack checks across mlang, typelib, taskschd, gameux, shdocvw, urlmon ---- */
static const GUID kCLSID_CMultiLanguage   = { 0x275c23e2, 0x3747, 0x11d0, { 0x9f, 0xea, 0x00, 0xaa, 0x00, 0x3f, 0x86, 0x46 } };
static const GUID kIID_IMultiLanguage3    = { 0x4E5868AB, 0xB157, 0x4623, { 0x9A, 0xCC, 0x6A, 0x1D, 0x9C, 0xAE, 0xBE, 0x04 } };
static const GUID kCLSID_TaskScheduler    = { 0x0f87369f, 0xa4e5, 0x4cfc, { 0xbd, 0x3e, 0x73, 0xe6, 0x15, 0x45, 0x72, 0xdd } };
static const GUID kIID_ITaskService       = { 0x2faba4c7, 0x4da9, 0x4013, { 0x96, 0x97, 0x20, 0xcc, 0x3f, 0xd4, 0x0f, 0x85 } };
static const GUID kCLSID_GameStatistics   = { 0xDBC85A2C, 0xC0DC, 0x4961, { 0xB6, 0xE2, 0xD2, 0x8B, 0x62, 0xC1, 0x1A, 0xD4 } };
static const GUID kIID_IGameStatisticsMgr = { 0xAFF3EA11, 0xE70E, 0x407D, { 0x95, 0xDD, 0x35, 0xE6, 0x12, 0xC4, 0x1C, 0xE2 } };
static const GUID kCLSID_InternetShortcut = { 0xfbf23b40, 0xe3f0, 0x101b, { 0x84, 0x88, 0x00, 0xaa, 0x00, 0x3e, 0x56, 0xf8 } };

typedef struct {
    UINT nLangID;
    UINT nCodePage;
    INT nDocPercent;
    INT nConfidence;
} DetectEncodingInfo_t;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void *pad[15]; /* slots 3..17 */
    HRESULT (WINAPI *ConvertStringInIStream)(void *, DWORD *, DWORD, WCHAR *, DWORD, DWORD, IStream *, IStream *);
    void *pad2[2]; /* slots 19..20 */
    HRESULT (WINAPI *DetectCodepageInIStream)(void *, DWORD, DWORD, IStream *, DetectEncodingInfo_t *, int *);
    void *pad3[8]; /* slots 22..29 */
    void *DetectOutboundCodePage; /* slot 30 */
    HRESULT (WINAPI *DetectOutboundCodePageInIStream)(void *, DWORD, IStream *, UINT *, UINT, UINT *, UINT *, WCHAR *);
} IML3Vtbl_;
typedef struct { IML3Vtbl_ *lpVtbl; } IML3Obj_;

static DWORD WINAPI thr_mlang_streams(void *arg)
{
    (void)arg;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    IML3Obj_ *ml = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_CMultiLanguage, NULL, CLSCTX_INPROC_SERVER, &kIID_IMultiLanguage3, (void **)&ml);
    if (hr != S_OK || !ml) { CoUninitialize(); return 1; }

    IStream *in = NULL, *out = NULL;
    CreateStreamOnHGlobal(NULL, TRUE, &in);
    CreateStreamOnHGlobal(NULL, TRUE, &out);
    if (!in || !out) { ml->lpVtbl->Release(ml); CoUninitialize(); return 2; }

    const char *txt = "Hello MLang 64K stack!";
    ULONG wr = 0;
    LARGE_INTEGER z; z.QuadPart = 0;
    IStream_Write(in, txt, (ULONG)strlen(txt), &wr);
    IStream_Seek(in, z, STREAM_SEEK_SET, NULL);

    DWORD mode = 0;
    hr = ml->lpVtbl->ConvertStringInIStream(ml, &mode, 0, NULL, 65001, 1252, in, out);
    if (hr != S_OK) { printf("FAIL mlang ConvertStringInIStream hr=0x%lx\n", (unsigned long)hr); return 3; }

    IStream_Seek(in, z, STREAM_SEEK_SET, NULL);
    DetectEncodingInfo_t dei;
    int scores = 1;
    hr = ml->lpVtbl->DetectCodepageInIStream(ml, 0, 65001, in, &dei, &scores);
    if (hr != S_OK || scores < 1) { printf("FAIL mlang DetectCodepageInIStream hr=0x%lx\n", (unsigned long)hr); return 4; }

    IStream *win = NULL;
    CreateStreamOnHGlobal(NULL, TRUE, &win);
    const WCHAR *wtxt = L"Hello UTF-16";
    IStream_Write(win, wtxt, (ULONG)(wcslen(wtxt) * sizeof(WCHAR)), &wr);
    IStream_Seek(win, z, STREAM_SEEK_SET, NULL);
    UINT cps[4] = {0}, ncp = 4;
    hr = ml->lpVtbl->DetectOutboundCodePageInIStream(ml, 0, win, NULL, 0, cps, &ncp, NULL);
    if (hr != S_OK || ncp < 1) { printf("FAIL mlang DetectOutboundCodePageInIStream hr=0x%lx\n", (unsigned long)hr); return 5; }

    IStream_Release(win);
    IStream_Release(in);
    IStream_Release(out);
    ml->lpVtbl->Release(ml);
    CoUninitialize();
    return 0;
}

static DWORD WINAPI thr_typelib_load(void *arg)
{
    const WCHAR *path = (const WCHAR *)arg;
    ITypeLib *tl = NULL;
    HRESULT hr = LoadTypeLibEx(path, REGKIND_NONE, &tl);
    if (tl) ITypeLib_Release(tl);
    /* Expect TYPE_E_CANTLOADLIBRARY (not a real TLB, exercises tt_load_typelib + read_file) */
    if (hr == S_OK) return 1;
    return 0;
}

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void *pad_disp[4]; /* IDispatch 3..6 */
    HRESULT (WINAPI *GetFolder)(void *, BSTR, void **);
    void *GetRunningTasks;
    void *NewTask;
    HRESULT (WINAPI *Connect)(void *, VARIANT, VARIANT, VARIANT, VARIANT);
} ITaskServiceVtbl_;
typedef struct { ITaskServiceVtbl_ *lpVtbl; } ITaskServiceObj_;

static DWORD WINAPI thr_taskschd(void *arg)
{
    (void)arg;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    ITaskServiceObj_ *svc = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_TaskScheduler, NULL, CLSCTX_INPROC_SERVER, &kIID_ITaskService, (void **)&svc);
    if (hr != S_OK || !svc) { CoUninitialize(); return 1; }
    VARIANT empty;
    VariantInit(&empty);
    hr = svc->lpVtbl->Connect(svc, empty, empty, empty, empty);
    if (hr != S_OK) { svc->lpVtbl->Release(svc); CoUninitialize(); return 2; }
    BSTR root = SysAllocString(L"\\");
    IUnknown *fld = NULL;
    hr = svc->lpVtbl->GetFolder(svc, root, (void **)&fld);
    SysFreeString(root);
    if (fld) IUnknown_Release(fld);
    svc->lpVtbl->Release(svc);
    CoUninitialize();
    return hr == S_OK ? 0 : 3;
}

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetMaxCategoryLength)(void *, UINT *);
    HRESULT (WINAPI *GetMaxNameLength)(void *, UINT *);
    HRESULT (WINAPI *GetMaxValueLength)(void *, UINT *);
    HRESULT (WINAPI *GetMaxCategories)(void *, WORD *);
    HRESULT (WINAPI *GetMaxStatsPerCategory)(void *, WORD *);
    HRESULT (WINAPI *SetCategoryTitle)(void *, WORD, LPCWSTR);
    HRESULT (WINAPI *GetCategoryTitle)(void *, WORD, LPWSTR *);
    HRESULT (WINAPI *GetStatistic)(void *, WORD, WORD, LPWSTR *, LPWSTR *);
    HRESULT (WINAPI *SetStatistic)(void *, WORD, WORD, LPCWSTR, LPCWSTR);
    HRESULT (WINAPI *Save)(void *, BOOL);
} IGameStatsVtbl_;
typedef struct { IGameStatsVtbl_ *lpVtbl; } IGameStatsObj_;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetGameStatistics)(void *, LPCWSTR, DWORD, DWORD *, IGameStatsObj_ **);
    HRESULT (WINAPI *RemoveGameStatistics)(void *, LPCWSTR);
} IGameStatsMgrVtbl_;
typedef struct { IGameStatsMgrVtbl_ *lpVtbl; } IGameStatsMgrObj_;

static DWORD WINAPI thr_gameux_stats(void *arg)
{
    (void)arg;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    IGameStatsMgrObj_ *mgr = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_GameStatistics, NULL, CLSCTX_INPROC_SERVER, &kIID_IGameStatisticsMgr, (void **)&mgr);
    if (hr != S_OK || !mgr) { CoUninitialize(); return 1; }
    IGameStatsObj_ *st = NULL;
    DWORD open_res = 0;
    hr = mgr->lpVtbl->GetGameStatistics(mgr, L"C:\\Games\\H20S4P2b.exe", 0, &open_res, &st);
    if (hr != S_OK || !st) { mgr->lpVtbl->Release(mgr); CoUninitialize(); return 2; }
    st->lpVtbl->SetCategoryTitle(st, 0, L"Solo");
    st->lpVtbl->SetStatistic(st, 0, 0, L"Wins", L"7");
    hr = st->lpVtbl->Save(st, TRUE);
    st->lpVtbl->Release(st);
    mgr->lpVtbl->RemoveGameStatistics(mgr, L"C:\\Games\\H20S4P2b.exe");
    mgr->lpVtbl->Release(mgr);
    CoUninitialize();
    return hr == S_OK ? 0 : 3;
}

static DWORD WINAPI thr_shdocvw_and_urlmon(void *arg)
{
    const WCHAR *url_path = (const WCHAR *)arg;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    /* shdocvw: CLSID_InternetShortcut IPersistFile::Load hits read_win_file */
    IPersistFile *pf = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_InternetShortcut, NULL, CLSCTX_INPROC_SERVER, &IID_IPersistFile, (void **)&pf);
    if (hr == S_OK && pf) {
        hr = IPersistFile_Load(pf, url_path, STGM_READ);
        IPersistFile_Release(pf);
        if (FAILED(hr)) { CoUninitialize(); return 1; }
    } else {
        CoUninitialize();
        return 2;
    }

    /* urlmon: URL moniker BindToStorage on file:// URL hits NsBindSink::exec_data */
    WCHAR file_url[MAX_PATH + 32];
    _snwprintf(file_url, MAX_PATH + 32, L"file:///%s", url_path);
    for (WCHAR *p = file_url; *p; p++) if (*p == L'\\') *p = L'/';
    IMoniker *mk = NULL;
    hr = CreateURLMonikerEx(NULL, file_url, &mk, URL_MK_UNIFORM);
    if (hr == S_OK && mk) {
        IBindCtx *bc = NULL;
        CreateBindCtx(0, &bc);
        if (bc) {
            IStream *stm = NULL;
            hr = IMoniker_BindToStorage(mk, bc, NULL, &IID_IStream, (void **)&stm);
            if (stm) IStream_Release(stm);
            IBindCtx_Release(bc);
        }
        IMoniker_Release(mk);
    }

    CoUninitialize();
    return 0;
}

static void test_small_stack_64k(void)
{
    WCHAR tmpdir[MAX_PATH], tlb_path[MAX_PATH], url_path[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpdir);
    _snwprintf(tlb_path, MAX_PATH, L"%sh20_s4_p2b_dummy.tlb", tmpdir);
    _snwprintf(url_path, MAX_PATH, L"%sh20_s4_p2b_test.url", tmpdir);

    HANDLE hf = CreateFileW(tlb_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD w = 0;
        WriteFile(hf, "NOT_A_TYPELIB_DATA", 18, &w, NULL);
        CloseHandle(hf);
    }
    hf = CreateFileW(url_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) {
        const char *u = "[InternetShortcut]\r\nURL=https://example.com/ok\r\n";
        DWORD w = 0;
        WriteFile(hf, u, (DWORD)strlen(u), &w, NULL);
        CloseHandle(hf);
    }

    run_on_small_stack("mlang_streams", thr_mlang_streams, NULL);
    run_on_small_stack("typelib_load", thr_typelib_load, tlb_path);
    run_on_small_stack("taskschd", thr_taskschd, NULL);
    run_on_small_stack("gameux_stats", thr_gameux_stats, NULL);
    run_on_small_stack("shdocvw_urlmon", thr_shdocvw_and_urlmon, url_path);

    DeleteFileW(tlb_path);
    DeleteFileW(url_path);
}

/* ---- 5. H20-S4-16: PointerMoniker bad guest pointers -> E_POINTER (no host crash) ---- */
typedef struct {
    IUnknownVtbl *lpVtbl;
    LONG refs;
} SimpleUnk;

static HRESULT WINAPI simple_qi(IUnknown *iface, REFIID riid, void **out)
{
    SimpleUnk *s = (SimpleUnk *)iface;
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualIID(riid, &IID_IUnknown)) {
        InterlockedIncrement(&s->refs);
        *out = iface;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI simple_addref(IUnknown *iface)
{
    SimpleUnk *s = (SimpleUnk *)iface;
    return (ULONG)InterlockedIncrement(&s->refs);
}
static ULONG WINAPI simple_release(IUnknown *iface)
{
    SimpleUnk *s = (SimpleUnk *)iface;
    return (ULONG)InterlockedDecrement(&s->refs);
}
static IUnknownVtbl g_simple_vtbl = { simple_qi, simple_addref, simple_release };

static void test_pointer_moniker_probes(void)
{
    BYTE *noacc = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(noacc != NULL, "VirtualAlloc PAGE_NOACCESS");
    if (!noacc) return;

    SimpleUnk obj = { &g_simple_vtbl, 1 };
    IMoniker *pm = NULL;
    HRESULT hr = CreatePointerMoniker((IUnknown *)&obj, &pm);
    CHECK(hr == S_OK && pm != NULL, "H20-S4-16: CreatePointerMoniker hr=0x%lx", (unsigned long)hr);
    if (pm) {
        /* 5a. IMarshal::GetUnmarshalClass with unmapped cid -> E_POINTER (no host crash) */
        IMarshal *im = NULL;
        hr = IMoniker_QueryInterface(pm, &IID_IMarshal, (void **)&im);
        CHECK(hr == S_OK && im != NULL, "H20-S4-16: QI(IID_IMarshal) hr=0x%lx", (unsigned long)hr);
        if (im) {
            hr = IMarshal_GetUnmarshalClass(im, &IID_IUnknown, NULL, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL, (CLSID *)noacc);
            CHECK(hr == E_POINTER, "H20-S4-16: GetUnmarshalClass(bad cid) expected E_POINTER got 0x%lx", (unsigned long)hr);

            IStream *stm = NULL;
            CreateStreamOnHGlobal(NULL, TRUE, &stm);
            void *out_unm = (void *)0x1234;
            hr = IMarshal_UnmarshalInterface(im, stm, (REFIID)noacc, &out_unm);
            CHECK(hr == E_POINTER && out_unm == NULL,
                  "H20-S4-16: UnmarshalInterface(bad iid) expected E_POINTER got 0x%lx out=%p",
                  (unsigned long)hr, out_unm);
            if (stm) IStream_Release(stm);
            IMarshal_Release(im);
        }

        /* 5b. BindToObject / BindToStorage with bad REFIID -> E_POINTER */
        void *out_obj = (void *)0x1234;
        hr = IMoniker_BindToObject(pm, NULL, NULL, (REFIID)noacc, &out_obj);
        CHECK(hr == E_POINTER && out_obj == NULL,
              "H20-S4-16: BindToObject(bad iid) expected E_POINTER got 0x%lx", (unsigned long)hr);

        out_obj = (void *)0x1234;
        hr = IMoniker_BindToStorage(pm, NULL, NULL, (REFIID)noacc, &out_obj);
        CHECK(hr == E_POINTER && out_obj == NULL,
              "H20-S4-16: BindToStorage(bad iid) expected E_POINTER got 0x%lx", (unsigned long)hr);

        /* 5c. QueryInterface with bad REFIID or bad out -> E_POINTER */
        out_obj = (void *)0x1234;
        hr = IMoniker_QueryInterface(pm, (REFIID)noacc, &out_obj);
        CHECK(hr == E_POINTER && out_obj == NULL,
              "H20-S4-16: QI(bad iid) expected E_POINTER got 0x%lx", (unsigned long)hr);
        hr = IMoniker_QueryInterface(pm, &IID_IUnknown, (void **)noacc);
        CHECK(hr == E_POINTER,
              "H20-S4-16: QI(bad out) expected E_POINTER got 0x%lx", (unsigned long)hr);

        /* 5d. ComposeWith with bad right IMoniker -> E_POINTER */
        IMoniker *comp = (IMoniker *)0x1234;
        hr = IMoniker_ComposeWith(pm, (IMoniker *)noacc, FALSE, &comp);
        CHECK(hr == E_POINTER && comp == NULL,
              "H20-S4-16: ComposeWith(bad right) expected E_POINTER got 0x%lx", (unsigned long)hr);

        IMoniker_Release(pm);
        CHECK(obj.refs == 1, "H20-S4-16: balanced obj refs=%ld", (long)obj.refs);
    }

    /* 5e. obj_ whose vtable page becomes PAGE_NOACCESS after CreatePointerMoniker */
    BYTE *vpage = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (vpage) {
        IUnknownVtbl *vt = (IUnknownVtbl *)vpage;
        *vt = g_simple_vtbl;
        SimpleUnk dyn_obj = { vt, 1 };
        IMoniker *pm2 = NULL;
        hr = CreatePointerMoniker((IUnknown *)&dyn_obj, &pm2);
        CHECK(hr == S_OK && pm2 != NULL, "H20-S4-16: CreatePointerMoniker dyn_obj");
        if (pm2) {
            DWORD oldp = 0;
            VirtualProtect(vpage, 4096, PAGE_NOACCESS, &oldp);
            void *out_obj = (void *)0x1234;
            hr = IMoniker_BindToObject(pm2, NULL, NULL, &IID_IUnknown, &out_obj);
            CHECK(hr == E_POINTER && out_obj == NULL,
                  "H20-S4-16: BindToObject(unmapped obj vtable) expected E_POINTER got 0x%lx", (unsigned long)hr);
            /* Releasing pm2 with unmapped obj_ vtable must also not crash host */
            IMoniker_Release(pm2);
            VirtualProtect(vpage, 4096, PAGE_READWRITE, &oldp);
        }
        VirtualFree(vpage, 0, MEM_RELEASE);
    }

    VirtualFree(noacc, 0, MEM_RELEASE);
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    test_atl_rgs_over_16m();
    test_fusion_blob_over_16m();
    test_hlink_unbounded_and_stack();
    test_small_stack_64k();
    test_pointer_moniker_probes();

    CoUninitialize();

    if (fails) {
        printf("TEST_H20_S4_P2B_1440 FAILED (%d failures)\n", fails);
        return 1;
    }
    printf("TEST_H20_S4_P2B_1440 OK\n");
    return 0;
}
