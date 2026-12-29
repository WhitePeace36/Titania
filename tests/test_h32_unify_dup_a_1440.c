/* Bug Hunt 32 Wave w1440-h32-unify-dup-a regression test:
 *  1. H32-AV-05: steam_input_filter.h COMDAT-free tt_si_source::read_env (GetRawInputDeviceList + XInputGetState)
 *  2. H32-UNIFY-13 #1: src/util/env_expand.h (userenv!ExpandEnvironmentStringsForUserW/A == shlwapi!SHExpandEnvironmentStringsForUserW/A)
 *  3. H32-UNIFY-13 #2: p4_satellites & p4_tail_w4 direct tt_probe_com_slots (sparse mocks, non-callable slot, NOACCESS)
 *  4. H32-UNIFY-13 #4: wic_meta OOM guard (tt::checked_mul + tt::can_alloc_hw + tt::try_alloc_probe on huge GetCount)
 *  5. H32-UNIFY-13 #5: src/util/str_conv.h tt_u16_to_utf8_trybuf surrogate pair straddling 512-WCHAR boundary
 *                      (advapi32!OpenEncryptedFileRawW, msisip!MsiSIPIsMyTypeOfFile, advapi32!OpenTraceW)
 *  6. H32-UNIFY-13 #10a: kernelbase_p3_ext tt_pe_rva_to_off_raw_sections (BeginUpdateResourceW round-trip + GetFileMUIInfo)
 *  7. H32-UNIFY-13 #10b: taskschd_engine tt_guid_parse_a / tt_guid_format_a (Run, InstanceGuid, GetInstances, EnginePID, Stop)
 */
#define COBJMACROS
#include <initguid.h>
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <wincodec.h>
#include <wincodecsdk.h>
#include <taskschd.h>
#include <xinput.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

static void rm_tree_w(const WCHAR *path)
{
    size_t plen = wcslen(path);
    WCHAR *pat = (WCHAR *)malloc((plen + 16) * sizeof(WCHAR));
    if (!pat) return;
    if (wcsncmp(path, L"\\\\?\\", 4) == 0) _snwprintf(pat, plen + 16, L"%ls\\*", path);
    else _snwprintf(pat, plen + 16, L"\\\\?\\%ls\\*", path);

    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW(pat, &fd);
    if (h != INVALID_HANDLE_VALUE) {
        do {
            if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
            size_t clen = plen + wcslen(fd.cFileName) + 16;
            WCHAR *child = (WCHAR *)malloc(clen * sizeof(WCHAR));
            if (!child) continue;
            if (wcsncmp(path, L"\\\\?\\", 4) == 0) _snwprintf(child, clen, L"%ls\\%ls", path, fd.cFileName);
            else _snwprintf(child, clen, L"\\\\?\\%ls\\%ls", path, fd.cFileName);
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) rm_tree_w(child);
            else DeleteFileW(child);
            free(child);
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }
    if (wcsncmp(path, L"\\\\?\\", 4) == 0) RemoveDirectoryW(path);
    else {
        _snwprintf(pat, plen + 16, L"\\\\?\\%ls", path);
        RemoveDirectoryW(pat);
    }
    free(pat);
}

/* ---- 1. H32-AV-05: steam_input_filter.h tt_si_source::read_env ---- */
static void test_steam_input_filter(void)
{
    UINT n = 0;
    UINT r1 = GetRawInputDeviceList(NULL, &n, sizeof(RAWINPUTDEVICELIST));
    CHECK(r1 != (UINT)-1, "GetRawInputDeviceList(count) failed gle=%lu", (unsigned long)GetLastError());

    XINPUT_STATE xs;
    memset(&xs, 0, sizeof(xs));
    DWORD xr1 = XInputGetState(0, &xs);
    CHECK(xr1 == ERROR_SUCCESS || xr1 == ERROR_DEVICE_NOT_CONNECTED, "XInputGetState(1) rc=%lu", (unsigned long)xr1);

    /* Mutate environment to bump PEB EnvironmentVersion and re-exercise tt_si_source::same/now. */
    SetEnvironmentVariableA("SDL_GAMECONTROLLER_IGNORE_DEVICES", "0x1234/0x5678");
    UINT r2 = GetRawInputDeviceList(NULL, &n, sizeof(RAWINPUTDEVICELIST));
    CHECK(r2 != (UINT)-1, "GetRawInputDeviceList(after env change) failed gle=%lu", (unsigned long)GetLastError());
    DWORD xr2 = XInputGetState(0, &xs);
    CHECK(xr2 == ERROR_SUCCESS || xr2 == ERROR_DEVICE_NOT_CONNECTED, "XInputGetState(2) rc=%lu", (unsigned long)xr2);
    SetEnvironmentVariableA("SDL_GAMECONTROLLER_IGNORE_DEVICES", NULL);
}

/* ---- 2. H32-UNIFY-13 #1: env_expand.h (userenv & shlwapi parity) ---- */
static void test_env_expand(void)
{
    HMODULE h_userenv = LoadLibraryA("userenv.dll");
    HMODULE h_shlwapi = LoadLibraryA("shlwapi.dll");
    CHECK(h_userenv && h_shlwapi, "LoadLibrary(userenv/shlwapi) failed");
    if (!h_userenv || !h_shlwapi) return;

    typedef BOOL  (WINAPI *pExpandW)(HANDLE, LPCWSTR, LPWSTR, DWORD);
    typedef BOOL  (WINAPI *pExpandA)(HANDLE, LPCSTR, LPSTR, DWORD);
    typedef DWORD (WINAPI *pSHExpandW)(HANDLE, LPCWSTR, LPWSTR, DWORD);
    typedef DWORD (WINAPI *pSHExpandA)(HANDLE, LPCSTR, LPSTR, DWORD);

    pExpandW   fn_ue_w = (pExpandW)GetProcAddress(h_userenv, "ExpandEnvironmentStringsForUserW");
    pExpandA   fn_ue_a = (pExpandA)GetProcAddress(h_userenv, "ExpandEnvironmentStringsForUserA");
    pSHExpandW fn_sh_w = (pSHExpandW)GetProcAddress(h_shlwapi, "SHExpandEnvironmentStringsForUserW");
    pSHExpandA fn_sh_a = (pSHExpandA)GetProcAddress(h_shlwapi, "SHExpandEnvironmentStringsForUserA");
    CHECK(fn_ue_w && fn_ue_a && fn_sh_w && fn_sh_a, "env expand exports missing");
    if (!fn_ue_w || !fn_ue_a || !fn_sh_w || !fn_sh_a) return;

    HANDLE tok = NULL;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok) && tok != NULL,
          "OpenProcessToken failed gle=%lu", (unsigned long)GetLastError());
    if (!tok) return;

    static const WCHAR *cases[] = {
        L"%SystemRoot%\\sys",
        L"%systemroot%\\case",
        L"%SystemRoot%%WINDIR%",
        L"%H32_NO_SUCH_VAR%%SystemRoot%",
        L"%%SystemRoot%%",
        L"prefix%UNCLOSED",
        L"plain_no_percent"
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        WCHAR ue_buf[512] = {0}, sh_buf[512] = {0};
        BOOL ok_ue = fn_ue_w(tok, cases[i], ue_buf, 512);
        DWORD need = fn_sh_w(tok, cases[i], NULL, 0);
        DWORD got  = fn_sh_w(tok, cases[i], sh_buf, 512);
        CHECK(ok_ue, "ExpandEnvironmentStringsForUserW[%zu] failed gle=%lu", i, (unsigned long)GetLastError());
        CHECK(need > 0 && got == need && got == wcslen(sh_buf) + 1,
              "SHExpandEnvironmentStringsForUserW[%zu] need=%lu got=%lu", i, (unsigned long)need, (unsigned long)got);
        CHECK(wcscmp(ue_buf, sh_buf) == 0,
              "env_expand W mismatch[%zu]: ue='%ls' sh='%ls'", i, ue_buf, sh_buf);
        if (i == 0 || i == 1) {
            CHECK(wcsstr(ue_buf, L"%") == NULL && wcsstr(ue_buf, L":\\") != NULL,
                  "expected SystemRoot expansion[%zu]: '%ls'", i, ue_buf);
        }
        if (i == 3) {
            /* Unmatched %H32_NO_SUCH_VAR% leaves "%H32_NO_SUCH_VAR" and the closing % opens %SystemRoot%! */
            CHECK(wcsncmp(ue_buf, L"%H32_NO_SUCH_VAR", 16) == 0 && wcsstr(ue_buf + 16, L":\\") != NULL,
                  "unexpected closing-percent handling: '%ls'", ue_buf);
        }
        if (i == 5) {
            CHECK(wcscmp(ue_buf, L"prefix%UNCLOSED") == 0, "unclosed %% altered: '%ls'", ue_buf);
        }
    }

    /* Insufficient buffer error check on userenv */
    WCHAR tiny[2] = {0};
    SetLastError(0);
    CHECK(!fn_ue_w(tok, L"%SystemRoot%\\system32", tiny, 2) && GetLastError() == ERROR_INSUFFICIENT_BUFFER,
          "expected ERROR_INSUFFICIENT_BUFFER, got gle=%lu", (unsigned long)GetLastError());

    /* ANSI parity check */
    char ue_a[512] = {0}, sh_a[512] = {0};
    CHECK(fn_ue_a(tok, "%H32_NO_SUCH%%SystemRoot%", ue_a, sizeof(ue_a)), "ExpandEnvironmentStringsForUserA failed");
    DWORD got_a = fn_sh_a(tok, "%H32_NO_SUCH%%SystemRoot%", sh_a, sizeof(sh_a));
    CHECK(got_a == strlen(sh_a) + 1 && strcmp(ue_a, sh_a) == 0,
          "env_expand A mismatch: ue='%s' sh='%s'", ue_a, sh_a);

    CloseHandle(tok);
}

/* ---- 3. H32-UNIFY-13 #2: p4_satellites & p4_tail_w4 tt_probe_com_slots ---- */
static volatile int g_slot4_called = 0;
static volatile int g_slot21_called = 0;

static HRESULT STDMETHODCALLTYPE mock_wmi_get(void *self, LPCWSTR name, LONG flags, VARIANT *val, LONG *vt, LONG *fl)
{
    (void)self; (void)name; (void)flags; (void)val; (void)vt; (void)fl;
    g_slot4_called++;
    return (HRESULT)0x00001440;
}
static HRESULT STDMETHODCALLTYPE mock_wmi_del_method(void *self, LPCWSTR name)
{
    (void)self; (void)name;
    g_slot21_called++;
    return (HRESULT)0x00001441;
}

static void test_com_slots_unify(void)
{
    HMODULE h_wmi = LoadLibraryA("wminet_utils.dll");
    CHECK(h_wmi != NULL, "LoadLibrary(wminet_utils.dll) failed");
    if (!h_wmi) return;

    typedef HRESULT (WINAPI *pGet)(int, void *, LPCWSTR, LONG, VARIANT *, LONG *, LONG *);
    typedef HRESULT (WINAPI *pDelMethod)(int, void *, LPCWSTR);
    pGet       fn_get = (pGet)GetProcAddress(h_wmi, "Get");
    pDelMethod fn_del = (pDelMethod)GetProcAddress(h_wmi, "DeleteMethod");
    CHECK(fn_get && fn_del, "wminet_utils Get/DeleteMethod missing");
    if (!fn_get || !fn_del) return;

    /* Sparse vtable: IUnknown slots 0..2 are NULL; only slot 4 / slot 21 populated -> must SUCCEED (check_iunk=false). */
    void *vtbl_sparse[24];
    memset(vtbl_sparse, 0, sizeof(vtbl_sparse));
    vtbl_sparse[4] = (void *)mock_wmi_get;
    vtbl_sparse[21] = (void *)mock_wmi_del_method;
    struct { void **lpVtbl; } sparse_obj = { vtbl_sparse };

    g_slot4_called = 0;
    g_slot21_called = 0;
    CHECK(fn_get(0, &sparse_obj, L"Prop", 0, NULL, NULL, NULL) == (HRESULT)0x00001440 && g_slot4_called == 1,
          "p4_satellites sparse COM slot 4 failed");
    CHECK(fn_del(0, &sparse_obj, L"Meth") == (HRESULT)0x00001441 && g_slot21_called == 1,
          "p4_tail_w4 sparse COM slot 21 failed");

    /* Non-executable data pointer in slot -> tt_probe_com_slots must reject with E_INVALIDARG. */
    static unsigned char non_exec_data[64] = { 0xC3 };
    void *vtbl_bad[24];
    memset(vtbl_bad, 0, sizeof(vtbl_bad));
    vtbl_bad[4] = non_exec_data;
    vtbl_bad[21] = non_exec_data;
    struct { void **lpVtbl; } bad_obj = { vtbl_bad };

    CHECK(fn_get(0, &bad_obj, L"Prop", 0, NULL, NULL, NULL) == E_INVALIDARG,
          "p4_satellites non-exec slot 4 not rejected");
    CHECK(fn_del(0, &bad_obj, L"Meth") == E_INVALIDARG,
          "p4_tail_w4 non-exec slot 21 not rejected");

    /* Unmapped PAGE_NOACCESS object pointer -> E_INVALIDARG cleanly. */
    void *noacc = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(noacc != NULL, "VirtualAlloc(PAGE_NOACCESS) failed");
    if (noacc) {
        CHECK(fn_get(0, noacc, L"Prop", 0, NULL, NULL, NULL) == E_INVALIDARG, "NOACCESS obj in Get");
        CHECK(fn_del(0, noacc, L"Meth") == E_INVALIDARG, "NOACCESS obj in DeleteMethod");
        VirtualFree(noacc, 0, MEM_RELEASE);
    }
}

/* ---- 4. H32-UNIFY-13 #4: wic_meta OOM guard ---- */
typedef struct HugeMetaReader {
    IWICMetadataReader iface;
    LONG refs;
    UINT fake_count;
    UINT getval_calls;
} HugeMetaReader;

static HRESULT STDMETHODCALLTYPE hmr_qi(IWICMetadataReader *s, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IWICMetadataReader)) {
        IWICMetadataReader_AddRef(s); *out = s; return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG   STDMETHODCALLTYPE hmr_ar(IWICMetadataReader *s) { return (ULONG)InterlockedIncrement(&((HugeMetaReader *)s)->refs); }
static ULONG   STDMETHODCALLTYPE hmr_rel(IWICMetadataReader *s) { return (ULONG)InterlockedDecrement(&((HugeMetaReader *)s)->refs); }
static HRESULT STDMETHODCALLTYPE hmr_fmt(IWICMetadataReader *s, GUID *g) { (void)s; *g = GUID_MetadataFormatUnknown; return S_OK; }
static HRESULT STDMETHODCALLTYPE hmr_info(IWICMetadataReader *s, IWICMetadataHandlerInfo **i) { (void)s; if (i) *i = NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE hmr_cnt(IWICMetadataReader *s, UINT *n) { *n = ((HugeMetaReader *)s)->fake_count; return S_OK; }
static HRESULT STDMETHODCALLTYPE hmr_byidx(IWICMetadataReader *s, UINT i, PROPVARIANT *sc, PROPVARIANT *id, PROPVARIANT *v)
{
    (void)i; (void)sc; (void)id; (void)v;
    ((HugeMetaReader *)s)->getval_calls++;
    return E_FAIL;
}
static HRESULT STDMETHODCALLTYPE hmr_val(IWICMetadataReader *s, const PROPVARIANT *sc, const PROPVARIANT *id, PROPVARIANT *v)
{ (void)s; (void)sc; (void)id; (void)v; return WINCODEC_ERR_PROPERTYNOTFOUND; }
static HRESULT STDMETHODCALLTYPE hmr_enum(IWICMetadataReader *s, IWICEnumMetadataItem **e) { (void)s; if (e) *e = NULL; return E_NOTIMPL; }

static IWICMetadataReaderVtbl g_hmr_vtbl = {
    hmr_qi, hmr_ar, hmr_rel, hmr_fmt, hmr_info, hmr_cnt, hmr_byidx, hmr_val, hmr_enum
};

typedef struct HugeBlockReader {
    IWICMetadataBlockReader iface;
    LONG refs;
    UINT fake_count;
    UINT getr_calls;
} HugeBlockReader;

static HRESULT STDMETHODCALLTYPE hbr_qi(IWICMetadataBlockReader *s, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IWICMetadataBlockReader)) {
        IWICMetadataBlockReader_AddRef(s); *out = s; return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG   STDMETHODCALLTYPE hbr_ar(IWICMetadataBlockReader *s) { return (ULONG)InterlockedIncrement(&((HugeBlockReader *)s)->refs); }
static ULONG   STDMETHODCALLTYPE hbr_rel(IWICMetadataBlockReader *s) { return (ULONG)InterlockedDecrement(&((HugeBlockReader *)s)->refs); }
static HRESULT STDMETHODCALLTYPE hbr_cfmt(IWICMetadataBlockReader *s, GUID *g) { (void)s; *g = GUID_ContainerFormatPng; return S_OK; }
static HRESULT STDMETHODCALLTYPE hbr_cnt(IWICMetadataBlockReader *s, UINT *n) { *n = ((HugeBlockReader *)s)->fake_count; return S_OK; }
static HRESULT STDMETHODCALLTYPE hbr_getr(IWICMetadataBlockReader *s, UINT i, IWICMetadataReader **r)
{ (void)i; ((HugeBlockReader *)s)->getr_calls++; if (r) *r = NULL; return E_FAIL; }
static HRESULT STDMETHODCALLTYPE hbr_enum(IWICMetadataBlockReader *s, IEnumUnknown **e) { (void)s; if (e) *e = NULL; return E_NOTIMPL; }

static IWICMetadataBlockReaderVtbl g_hbr_vtbl = {
    hbr_qi, hbr_ar, hbr_rel, hbr_cfmt, hbr_cnt, hbr_getr, hbr_enum
};

static void test_wic_meta_oom_guard(void)
{
    IWICComponentFactory *cf = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_WICImagingFactory, NULL, CLSCTX_INPROC_SERVER, &IID_IWICComponentFactory, (void **)&cf);
    CHECK(SUCCEEDED(hr) && cf != NULL, "CoCreateInstance(WICImagingFactory) hr=0x%lx", (unsigned long)hr);
    if (!cf) return;

    /* 1. Huge block count (0xFFFFFFFF): QueryReader::GetEnumerator must not loop 4B times */
    HugeBlockReader hbr = { { &g_hbr_vtbl }, 1, 0xFFFFFFFFu, 0 };
    IWICMetadataQueryReader *qr = NULL;
    hr = IWICComponentFactory_CreateQueryReaderFromBlockReader(cf, &hbr.iface, &qr);
    CHECK(SUCCEEDED(hr) && qr != NULL, "CreateQueryReaderFromBlockReader hr=0x%lx", (unsigned long)hr);
    if (qr) {
        IEnumString *es = NULL;
        hr = IWICMetadataQueryReader_GetEnumerator(qr, &es);
        CHECK(SUCCEEDED(hr) && es != NULL, "QueryReader::GetEnumerator hr=0x%lx", (unsigned long)hr);
        CHECK(hbr.getr_calls == 0, "expected 0 GetReaderByIndex calls on huge count, got %u", hbr.getr_calls);
        if (es) IEnumString_Release(es);
        IWICMetadataQueryReader_Release(qr);
    }

    /* 2. Huge reader item count (0xFFFFFFFF): CreateMetadataWriterFromReader must reject with E_OUTOFMEMORY */
    HugeMetaReader hmr = { { &g_hmr_vtbl }, 1, 0xFFFFFFFFu, 0 };
    IWICMetadataWriter *mw = NULL;
    hr = IWICComponentFactory_CreateMetadataWriterFromReader(cf, &hmr.iface, NULL, &mw);
    CHECK(hr == E_OUTOFMEMORY && mw == NULL && hmr.getval_calls == 0,
          "CreateMetadataWriterFromReader(0xFFFFFFFF) hr=0x%lx calls=%u", (unsigned long)hr, hmr.getval_calls);

    IWICComponentFactory_Release(cf);
}

/* ---- 5. H32-UNIFY-13 #5: tt_u16_to_utf8_trybuf surrogate pair across 512-WCHAR chunk boundary ---- */
typedef struct MinimalEventTraceLogfileW {
    LPWSTR LogFileName;
    LPWSTR LoggerName;
    LONGLONG CurrentTime;
    ULONG BuffersRead;
    ULONG ProcessTraceMode;
    BYTE pad[512];
} MinimalEventTraceLogfileW;

static void test_u16_to_utf8_trybuf_surrogate(void)
{
    WCHAR tmp[512];
    DWORD tn = GetTempPathW(512, tmp);
    CHECK(tn > 0 && tn < 512, "GetTempPathW failed");
    if (!tn || tn >= 512) return;
    while (tn > 0 && (tmp[tn - 1] == L'\\' || tmp[tn - 1] == L'/')) tmp[--tn] = 0;

    WCHAR root[600];
    _snwprintf(root, 600, L"%ls\\tt_h32_u16_%lu", tmp, (unsigned long)GetCurrentProcessId());
    WCHAR cur[2048];
    _snwprintf(cur, 2048, L"\\\\?\\%ls", root);
    CreateDirectoryW(cur, NULL);

    /* Grow directory depth so plain path length reaches ~495..505, then pad filename so
     * surrogate pair (U+1F600 = 0xD83D 0xDE00) sits right at indices 511 and 512 of the plain path! */
    const WCHAR *seg = L"\\seg_0123456789abcdef0123456789abcdef";
    while (wcslen(cur + 4) < 470) {
        wcscat(cur, seg);
        CreateDirectoryW(cur, NULL);
    }
    wcscat(cur, L"\\");
    size_t plain_len = wcslen(cur + 4);
    CHECK(plain_len < 511, "unexpected initial path len %zu", plain_len);
    size_t pad_a = (plain_len < 511) ? (511 - plain_len) : 0;
    size_t cur_len = wcslen(cur);
    for (size_t i = 0; i < pad_a; i++) cur[cur_len++] = L'a';
    /* Place U+1F600 surrogate pair at plain[511] and plain[512]! */
    cur[cur_len++] = (WCHAR)0xD83D;
    cur[cur_len++] = (WCHAR)0xDE00;
    wcscpy(cur + cur_len, L"_tail.dat");

    const WCHAR *plain = cur + 4;
    CHECK(plain[511] == (WCHAR)0xD83D && plain[512] == (WCHAR)0xDE00,
          "surrogate not aligned on 511/512 boundary");

    HANDLE hf = CreateFileW(cur, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW(surrogate 511/512) failed gle=%lu", (unsigned long)GetLastError());
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(hf, "H32SURROGATE", 12, &wr, NULL);
        CloseHandle(hf);
    }

    /* 5a. advapi32_ext.cpp: OpenEncryptedFileRawW calls tt_u16_to_utf8_trybuf */
    HMODULE h_adv = LoadLibraryA("advapi32.dll");
    typedef DWORD (WINAPI *pOpenEfs)(LPCWSTR, ULONG, PVOID *);
    typedef void  (WINAPI *pCloseEfs)(PVOID);
    pOpenEfs  fn_open_efs  = h_adv ? (pOpenEfs)GetProcAddress(h_adv, "OpenEncryptedFileRawW") : NULL;
    pCloseEfs fn_close_efs = h_adv ? (pCloseEfs)GetProcAddress(h_adv, "CloseEncryptedFileRaw") : NULL;
    CHECK(fn_open_efs && fn_close_efs, "OpenEncryptedFileRawW/CloseEncryptedFileRaw missing");
    if (fn_open_efs && fn_close_efs && hf != INVALID_HANDLE_VALUE) {
        PVOID ctx = NULL;
        DWORD rc = fn_open_efs(plain, 0 /* export/read existing */, &ctx);
        CHECK(rc == ERROR_SUCCESS && ctx != NULL,
              "OpenEncryptedFileRawW(surrogate@511/512) rc=%lu", (unsigned long)rc);
        if (ctx) fn_close_efs(ctx);
    }

    /* 5b. msisip.cpp: MsiSIPIsMyTypeOfFile calls tt_u16_to_utf8_trybuf */
    HMODULE h_msisip = LoadLibraryA("msisip.dll");
    typedef BOOL (WINAPI *pMsiSipIsMy)(WCHAR *, GUID *);
    pMsiSipIsMy fn_msisip = h_msisip ? (pMsiSipIsMy)GetProcAddress(h_msisip, "MsiSIPIsMyTypeOfFile") : NULL;
    CHECK(fn_msisip != NULL, "MsiSIPIsMyTypeOfFile missing");
    if (fn_msisip && hf != INVALID_HANDLE_VALUE) {
        GUID subj;
        memset(&subj, 0, sizeof(subj));
        /* Non-CFB file returns FALSE cleanly (no crash, opens exact surrogate path). */
        BOOL ok = fn_msisip((WCHAR *)plain, &subj);
        CHECK(!ok, "MsiSIPIsMyTypeOfFile unexpectedly returned TRUE on plain text");
    }

    /* 5c. advapi32_etw_elf_reg.cpp: WmiOpenTraceWithCursor calls open_etl_file_if_present -> tt_u16_to_utf8_trybuf */
    typedef ULONG64 (WINAPI *pOpenTraceCur)(void *);
    typedef ULONG   (WINAPI *pCloseTraceCur)(ULONG64);
    pOpenTraceCur  fn_open_trace  = h_adv ? (pOpenTraceCur)GetProcAddress(h_adv, "WmiOpenTraceWithCursor") : NULL;
    pCloseTraceCur fn_close_trace = h_adv ? (pCloseTraceCur)GetProcAddress(h_adv, "WmiCloseTraceWithCursor") : NULL;
    CHECK(fn_open_trace && fn_close_trace, "WmiOpenTraceWithCursor/WmiCloseTraceWithCursor missing");
    if (fn_open_trace && fn_close_trace && hf != INVALID_HANDLE_VALUE) {
        MinimalEventTraceLogfileW lf;
        memset(&lf, 0, sizeof(lf));
        lf.LogFileName = (LPWSTR)plain;
        ULONG64 th = fn_open_trace(&lf);
        CHECK(th != 0 && th != ~(ULONG64)0, "WmiOpenTraceWithCursor(surrogate@511/512) failed gle=%lu", (unsigned long)GetLastError());
        if (th != 0 && th != ~(ULONG64)0) fn_close_trace(th);
    }

    /* 5d. Lone high surrogate at chunk boundary doesn't hang or crash */
    WCHAR lone_path[530];
    wcsncpy(lone_path, plain, 511);
    lone_path[511] = (WCHAR)0xD83D;
    lone_path[512] = L'X';
    lone_path[513] = 0;
    if (fn_open_efs) {
        PVOID ctx = NULL;
        DWORD rc = fn_open_efs(lone_path, 0, &ctx);
        CHECK(rc != ERROR_SUCCESS, "lone surrogate bogus path unexpectedly succeeded");
        if (ctx) fn_close_efs(ctx);
    }

    rm_tree_w(root);
}

/* ---- 6. H32-UNIFY-13 #10a: kernelbase_p3_ext tt_pe_rva_to_off_raw_sections ---- */
static void test_kernelbase_pe_rva(void)
{
    WCHAR self[MAX_PATH], tmp[MAX_PATH], pe_copy[MAX_PATH];
    CHECK(GetModuleFileNameW(NULL, self, MAX_PATH) > 0, "GetModuleFileNameW failed");
    DWORD tn = GetTempPathW(MAX_PATH, tmp);
    CHECK(tn > 0 && tn < MAX_PATH, "GetTempPathW failed");
    while (tn > 0 && (tmp[tn - 1] == L'\\' || tmp[tn - 1] == L'/')) tmp[--tn] = 0;
    _snwprintf(pe_copy, MAX_PATH, L"%ls\\tt_h32_pe_%lu.exe", tmp, (unsigned long)GetCurrentProcessId());
    CHECK(CopyFileW(self, pe_copy, FALSE), "CopyFileW failed gle=%lu", (unsigned long)GetLastError());

    static const char payload1[] = "H32_RES_PAYLOAD_ONE";
    static const char payload2[] = "H32_RES_PAYLOAD_TWO";
    /* Minimal 132-byte MUI RC_CONFIG header (signature 0xFECDFECD, size 132, version 0x10000, file_type=1 -> LN_MAIN) */
    DWORD mui_hdr[33];
    memset(mui_hdr, 0, sizeof(mui_hdr));
    mui_hdr[0] = 0xFECDFECDu;
    mui_hdr[1] = sizeof(mui_hdr);
    mui_hdr[2] = 0x00010000u;
    mui_hdr[4] = 1u; /* MUI_FILETYPE_LANGUAGE_NEUTRAL_MAIN */

    /* Pass 1: create initial .rsrc with MAKEINTRESOURCEW(10) #101 + MUI #1 */
    HANDLE h1 = BeginUpdateResourceW(pe_copy, FALSE);
    CHECK(h1 != NULL, "BeginUpdateResourceW(1) failed gle=%lu", (unsigned long)GetLastError());
    if (h1) {
        CHECK(UpdateResourceW(h1, MAKEINTRESOURCEW(10), MAKEINTRESOURCEW(101), 0x0409, (LPVOID)payload1, sizeof(payload1)),
              "UpdateResourceW(101) failed");
        CHECK(UpdateResourceW(h1, L"MUI", MAKEINTRESOURCEW(1), 0x0409, mui_hdr, sizeof(mui_hdr)),
              "UpdateResourceW(MUI) failed");
        CHECK(EndUpdateResourceW(h1, FALSE), "EndUpdateResourceW(1) failed gle=%lu", (unsigned long)GetLastError());
    }

    /* Pass 2: incremental update reads existing .rsrc via tt_pe_rva_to_off_raw_sections! */
    HANDLE h2 = BeginUpdateResourceW(pe_copy, FALSE);
    CHECK(h2 != NULL, "BeginUpdateResourceW(2) failed gle=%lu", (unsigned long)GetLastError());
    if (h2) {
        CHECK(UpdateResourceW(h2, MAKEINTRESOURCEW(10), MAKEINTRESOURCEW(102), 0x0409, (LPVOID)payload2, sizeof(payload2)),
              "UpdateResourceW(102) failed");
        CHECK(EndUpdateResourceW(h2, FALSE), "EndUpdateResourceW(2) failed gle=%lu", (unsigned long)GetLastError());
    }

    /* Verify BOTH #101 (preserved via parse_existing_rsrc_fd) and #102 exist intact */
    HMODULE hm = LoadLibraryExW(pe_copy, NULL, LOAD_LIBRARY_AS_DATAFILE);
    CHECK(hm != NULL, "LoadLibraryExW(pe_copy) failed gle=%lu", (unsigned long)GetLastError());
    if (hm) {
        HRSRC r1 = FindResourceW(hm, MAKEINTRESOURCEW(101), MAKEINTRESOURCEW(10));
        HRSRC r2 = FindResourceW(hm, MAKEINTRESOURCEW(102), MAKEINTRESOURCEW(10));
        CHECK(r1 != NULL && r2 != NULL, "FindResourceW 101=%p 102=%p", (void *)r1, (void *)r2);
        if (r1) {
            HGLOBAL g1 = LoadResource(hm, r1);
            const char *p1 = g1 ? (const char *)LockResource(g1) : NULL;
            DWORD sz1 = SizeofResource(hm, r1);
            CHECK(p1 && sz1 == sizeof(payload1) && memcmp(p1, payload1, sizeof(payload1)) == 0,
                  "resource 101 corrupted sz=%lu", (unsigned long)sz1);
        }
        if (r2) {
            HGLOBAL g2 = LoadResource(hm, r2);
            const char *p2 = g2 ? (const char *)LockResource(g2) : NULL;
            DWORD sz2 = SizeofResource(hm, r2);
            CHECK(p2 && sz2 == sizeof(payload2) && memcmp(p2, payload2, sizeof(payload2)) == 0,
                  "resource 102 corrupted sz=%lu", (unsigned long)sz2);
        }
        FreeLibrary(hm);
    }

    /* Verify GetFileMUIInfo exercises read_mui_resource_fd -> tt_pe_rva_to_off_raw_sections */
    typedef BOOL (WINAPI *pGetFileMUIInfo)(DWORD, PCWSTR, PFILEMUIINFO, DWORD *);
    HMODULE hk32 = GetModuleHandleA("kernel32.dll");
    pGetFileMUIInfo fn_mui = hk32 ? (pGetFileMUIInfo)GetProcAddress(hk32, "GetFileMUIInfo") : NULL;
    CHECK(fn_mui != NULL, "GetFileMUIInfo missing");
    if (fn_mui) {
        FILEMUIINFO fmi;
        memset(&fmi, 0, sizeof(fmi));
        fmi.dwSize = sizeof(fmi);
        fmi.dwVersion = 0x001u; /* MUI_FILEINFO_VERSION */
        DWORD fsz = sizeof(fmi);
        CHECK(fn_mui(MUI_QUERY_TYPE, pe_copy, &fmi, &fsz),
              "GetFileMUIInfo failed gle=%lu", (unsigned long)GetLastError());
        CHECK(fmi.dwFileType == 2u /* MUI_FILETYPE_LANGUAGE_NEUTRAL_MAIN */,
              "GetFileMUIInfo dwFileType=%lu (want 2)", (unsigned long)fmi.dwFileType);

        /* BSS-tail (delta >= SizeOfRawData) RVA regression check on tt_pe_rva_to_off_raw_sections:
         * Craft a 2048-byte PE32 with 1 section (VA=0x1000, VirtualSize=0x2000, RawPtr=0x200)
         * and Resource DataDir RVA=0x1200 pointing to a valid MUI resource tree at file offset 0x400.
         * With SizeOfRawData=0x200 (delta=0x200 >= rawsize), tt_pe_rva_to_off_raw_sections MUST reject it
         * (dwFileType=1). With SizeOfRawData=0x600 (delta < rawsize), the exact same tree yields dwFileType=2. */
        BYTE pe[2048];
        memset(pe, 0, sizeof(pe));
        pe[0] = 'M'; pe[1] = 'Z';
        *(uint32_t *)(pe + 0x3C) = 0x80u;
        memcpy(pe + 0x80, "PE\0\0", 4);
        *(uint16_t *)(pe + 0x84) = 0x014Cu; /* IMAGE_FILE_MACHINE_I386 */
        *(uint16_t *)(pe + 0x86) = 1u;      /* NumberOfSections */
        *(uint16_t *)(pe + 0x94) = 224u;    /* SizeOfOptionalHeader (PE32) */
        *(uint16_t *)(pe + 0x96) = 0x0102u; /* EXECUTABLE_IMAGE | 32BIT_MACHINE */
        *(uint16_t *)(pe + 0x98) = 0x010Bu; /* PE32 magic */
        *(uint32_t *)(pe + 0x98 + 32) = 0x1000u; /* SectionAlignment */
        *(uint32_t *)(pe + 0x98 + 36) = 0x200u;  /* FileAlignment */
        *(uint32_t *)(pe + 0x98 + 56) = 0x3000u; /* SizeOfImage */
        *(uint32_t *)(pe + 0x98 + 60) = 0x200u;  /* SizeOfHeaders */
        *(uint32_t *)(pe + 0x98 + 92) = 16u;     /* NumberOfRvaAndSizes */
        *(uint32_t *)(pe + 0x98 + 96 + 2 * 8)     = 0x1200u; /* Resource Dir RVA (delta=0x200) */
        *(uint32_t *)(pe + 0x98 + 96 + 2 * 8 + 4) = 0x200u;  /* Resource Dir Size */
        /* Section header at 0x80 + 24 + 224 = 0x178 */
        BYTE *sh = pe + 0x178;
        memcpy(sh, ".rsrc\0\0\0", 8);
        *(uint32_t *)(sh + 8)  = 0x2000u; /* VirtualSize */
        *(uint32_t *)(sh + 12) = 0x1000u; /* VirtualAddress */
        *(uint32_t *)(sh + 16) = 0x200u;  /* SizeOfRawData (delta 0x200 >= rawsize -> unbacked tail!) */
        *(uint32_t *)(sh + 20) = 0x200u;  /* PointerToRawData */
        /* Valid .rsrc tree at file offset 0x400 (rsrc_base = 0x400, RVA = 0x1200):
         *  +0x00: root dir (1 named entry -> "MUI" at +0x60, subdir at +0x18)
         *  +0x18: type dir (1 id entry -> id=1, subdir at +0x30)
         *  +0x30: name dir (1 id entry -> lang=0x0409, data entry at +0x48)
         *  +0x48: data entry (data_rva = 0x1200 + 0x80 = 0x1280 -> file off 0x480, size = 132)
         *  +0x60: UTF-16 string len=3 "MUI"
         *  +0x80: 132-byte MUI RC_CONFIG header */
        BYTE *rs = pe + 0x400;
        *(uint16_t *)(rs + 0x00 + 12) = 1u; /* NumberOfNamedEntries */
        *(uint32_t *)(rs + 0x00 + 16) = 0x80000000u | 0x60u;
        *(uint32_t *)(rs + 0x00 + 20) = 0x80000000u | 0x18u;
        *(uint16_t *)(rs + 0x18 + 14) = 1u; /* NumberOfIdEntries */
        *(uint32_t *)(rs + 0x18 + 16) = 1u;
        *(uint32_t *)(rs + 0x18 + 20) = 0x80000000u | 0x30u;
        *(uint16_t *)(rs + 0x30 + 14) = 1u; /* NumberOfIdEntries */
        *(uint32_t *)(rs + 0x30 + 16) = 0x0409u;
        *(uint32_t *)(rs + 0x30 + 20) = 0x48u;
        *(uint32_t *)(rs + 0x48 + 0)  = 0x1280u; /* data_rva -> file off 0x480 */
        *(uint32_t *)(rs + 0x48 + 4)  = sizeof(mui_hdr);
        *(uint16_t *)(rs + 0x60 + 0)  = 3u;
        *(uint16_t *)(rs + 0x60 + 2)  = L'M';
        *(uint16_t *)(rs + 0x60 + 4)  = L'U';
        *(uint16_t *)(rs + 0x60 + 6)  = L'I';
        memcpy(rs + 0x80, mui_hdr, sizeof(mui_hdr));

        WCHAR bss_pe[MAX_PATH];
        _snwprintf(bss_pe, MAX_PATH, L"%ls\\tt_h32_bss_%lu.exe", tmp, (unsigned long)GetCurrentProcessId());
        for (int pass = 0; pass < 2; pass++) {
            *(uint32_t *)(sh + 16) = (pass == 0) ? 0x200u : 0x600u;
            HANDLE hf = CreateFileW(bss_pe, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW(bss_pe pass=%d) failed", pass);
            if (hf != INVALID_HANDLE_VALUE) {
                DWORD wr = 0;
                WriteFile(hf, pe, sizeof(pe), &wr, NULL);
                CloseHandle(hf);
                memset(&fmi, 0, sizeof(fmi));
                fmi.dwSize = sizeof(fmi);
                fmi.dwVersion = 0x001u;
                fsz = sizeof(fmi);
                CHECK(fn_mui(MUI_QUERY_TYPE, bss_pe, &fmi, &fsz),
                      "GetFileMUIInfo(bss_pe pass=%d) failed gle=%lu", pass, (unsigned long)GetLastError());
                DWORD want_ft = (pass == 0) ? 1u /* NOT_LANGUAGE_NEUTRAL */ : 2u /* LANGUAGE_NEUTRAL_MAIN */;
                CHECK(fmi.dwFileType == want_ft,
                      "GetFileMUIInfo(bss_pe pass=%d) dwFileType=%lu (want %lu)",
                      pass, (unsigned long)fmi.dwFileType, (unsigned long)want_ft);
            }
        }
        DeleteFileW(bss_pe);
    }

    DeleteFileW(pe_copy);
}

/* ---- 7. H32-UNIFY-13 #10b: taskschd_engine tt_guid_parse_a / tt_guid_format_a ---- */
static int is_braced_upper_guid(const WCHAR *s)
{
    if (!s || wcslen(s) != 38 || s[0] != L'{' || s[37] != L'}') return 0;
    if (s[9] != L'-' || s[14] != L'-' || s[19] != L'-' || s[24] != L'-') return 0;
    for (int i = 1; i < 37; i++) {
        if (i == 9 || i == 14 || i == 19 || i == 24) continue;
        WCHAR c = s[i];
        if (!((c >= L'0' && c <= L'9') || (c >= L'A' && c <= L'F'))) return 0;
    }
    return 1;
}

static void test_taskschd_guid(void)
{
    ITaskService *svc = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_TaskScheduler, NULL, CLSCTX_INPROC_SERVER, &IID_ITaskService, (void **)&svc);
    CHECK(SUCCEEDED(hr) && svc != NULL, "CoCreateInstance(TaskScheduler) hr=0x%lx", (unsigned long)hr);
    if (!svc) return;

    VARIANT vnull;
    VariantInit(&vnull);
    hr = ITaskService_Connect(svc, vnull, vnull, vnull, vnull);
    CHECK(SUCCEEDED(hr), "ITaskService::Connect hr=0x%lx", (unsigned long)hr);
    if (FAILED(hr)) { ITaskService_Release(svc); return; }

    ITaskFolder *root = NULL;
    BSTR b_root = SysAllocString(L"\\");
    hr = ITaskService_GetFolder(svc, b_root, &root);
    SysFreeString(b_root);
    CHECK(SUCCEEDED(hr) && root != NULL, "GetFolder(\\) hr=0x%lx", (unsigned long)hr);
    if (!root) { ITaskService_Release(svc); return; }

    WCHAR self[MAX_PATH], xml[2048];
    GetModuleFileNameW(NULL, self, MAX_PATH);
    _snwprintf(xml, 2048,
        L"<?xml version=\"1.0\" encoding=\"UTF-16\"?>"
        L"<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">"
        L"<Settings><ExecutionTimeLimit>PT1M</ExecutionTimeLimit></Settings>"
        L"<Actions Context=\"Author\"><Exec><Command>%ls</Command><Arguments>child</Arguments></Exec></Actions>"
        L"</Task>", self);

    BSTR b_name = SysAllocString(L"H32UnifyDupA");
    BSTR b_xml = SysAllocString(xml);
    IRegisteredTask *task = NULL;
    hr = ITaskFolder_RegisterTask(root, b_name, b_xml, TASK_CREATE_OR_UPDATE, vnull, vnull,
                                  TASK_LOGON_INTERACTIVE_TOKEN, vnull, &task);
    SysFreeString(b_xml);
    CHECK(SUCCEEDED(hr) && task != NULL, "RegisterTask hr=0x%lx", (unsigned long)hr);

    if (task) {
        IRunningTask *rt = NULL;
        hr = IRegisteredTask_Run(task, vnull, &rt);
        CHECK(SUCCEEDED(hr) && rt != NULL, "IRegisteredTask::Run hr=0x%lx", (unsigned long)hr);
        if (rt) {
            /* Check braced uppercase GUID returned from SchRpcRun (tt_guid_parse_a) */
            BSTR guid_str = NULL;
            hr = IRunningTask_get_InstanceGuid(rt, &guid_str);
            CHECK(SUCCEEDED(hr) && is_braced_upper_guid(guid_str),
                  "InstanceGuid invalid: hr=0x%lx '%ls'", (unsigned long)hr, guid_str ? guid_str : L"(null)");
            if (guid_str) SysFreeString(guid_str);

            /* Enumerate instances (exercises rpc_SchRpcEnumInstances -> tt_guid_parse_a) */
            IRunningTaskCollection *coll = NULL;
            hr = IRegisteredTask_GetInstances(task, 0, &coll);
            CHECK(SUCCEEDED(hr) && coll != NULL, "GetInstances hr=0x%lx", (unsigned long)hr);
            if (coll) {
                LONG cnt = 0;
                hr = IRunningTaskCollection_get_Count(coll, &cnt);
                CHECK(SUCCEEDED(hr) && cnt == 1, "GetInstances count=%ld hr=0x%lx", (long)cnt, (unsigned long)hr);
                IRunningTaskCollection_Release(coll);
            }

            /* Query running instance PID (exercises rpc_SchRpcGetInstanceInfo -> tt_guid_format_a) */
            DWORD pid = 0;
            hr = IRunningTask_get_EnginePID(rt, &pid);
            CHECK(SUCCEEDED(hr) && pid != 0 && pid != GetCurrentProcessId(),
                  "get_EnginePID hr=0x%lx pid=%lu", (unsigned long)hr, (unsigned long)pid);

            /* Stop running instance (exercises rpc_SchRpcStopInstance -> tt_guid_format_a) */
            hr = IRunningTask_Stop(rt);
            CHECK(SUCCEEDED(hr), "IRunningTask::Stop hr=0x%lx", (unsigned long)hr);

            IRunningTask_Release(rt);
        }
        IRegisteredTask_Release(task);
        ITaskFolder_DeleteTask(root, b_name, 0);
    }

    SysFreeString(b_name);
    ITaskFolder_Release(root);
    ITaskService_Release(svc);
}

int main(int argc, char **argv)
{
    if (argc > 1 && strcmp(argv[1], "child") == 0) {
        Sleep(15000);
        return 0;
    }

    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%lx", (unsigned long)hr);

    test_steam_input_filter();
    test_env_expand();
    test_com_slots_unify();
    test_wic_meta_oom_guard();
    test_u16_to_utf8_trybuf_surrogate();
    test_kernelbase_pe_rva();
    test_taskschd_guid();

    CoUninitialize();

    if (g_fail) {
        fprintf(stderr, "TEST_H32_UNIFY_DUP_A_1440 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_H32_UNIFY_DUP_A_1440 OK\n");
    return 0;
}
