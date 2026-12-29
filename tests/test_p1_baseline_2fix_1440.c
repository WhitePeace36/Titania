/*
 * Regression tests for Push 297 baseline 2-fix:
 *  1. dwrite_text.cpp: IDWriteTextAnalyzer::AnalyzeBidi pure-LTR SBO (len<=256)
 *     and heap (len>256) fast paths normalize S_FALSE sink returns to S_OK while
 *     still propagating FAILED(hr) (matching Win11 & full paths).
 *  2. p2_web_ifaces.cpp (tt_file_url_to_win_path) -> shell_ext.cpp (ShellExecuteExW):
 *     5+ slash file://///C|/... and file://///C:/... URLs map to \\C|\... / \\C:\...
 *     (matching PathCreateFromUrlW) and fail with SE_ERR_FNF (2), while 4-slash
 *     file:////C:/..., file:////?/C:/..., and file:///\\?\C:\... still resolve.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <shellapi.h>
#include <stdio.h>
#include <string.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

#define SLOT(obj, idx) (((void ***)(obj))[0][(idx)])

static const GUID L_IID_IDWriteFactory = {
    0xb859ee5a, 0xd838, 0x4b5b, { 0xa2, 0xe8, 0x1a, 0xdc, 0x7d, 0x93, 0xdb, 0x48 }
};

typedef struct MockTaSrc {
    void **vtbl;
    LONG refs;
    int para_dir;
    const WCHAR *text;
    UINT32 text_len;
} MockTaSrc;

static HRESULT WINAPI mtas_qi(void *s, const GUID *r, void **o)
{ (void)s; (void)r; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI mtas_ar(void *s)
{ return (ULONG)InterlockedIncrement(&((MockTaSrc *)s)->refs); }
static ULONG WINAPI mtas_rel(void *s)
{ return (ULONG)InterlockedDecrement(&((MockTaSrc *)s)->refs); }
static HRESULT WINAPI mtas_text_at(void *s, UINT32 pos, const WCHAR **p, UINT32 *n)
{
    MockTaSrc *m = (MockTaSrc *)s;
    if (pos >= m->text_len) { *p = NULL; *n = 0; return S_OK; }
    *p = m->text + pos;
    *n = m->text_len - pos;
    return S_OK;
}
static HRESULT WINAPI mtas_text_before(void *s, UINT32 pos, const WCHAR **p, UINT32 *n)
{ (void)s; (void)pos; *p = NULL; *n = 0; return S_OK; }
static int WINAPI mtas_para(void *s)
{ return ((MockTaSrc *)s)->para_dir; }
static HRESULT WINAPI mtas_loc(void *s, UINT32 pos, UINT32 *n, const WCHAR **l)
{ (void)pos; *n = ((MockTaSrc *)s)->text_len; *l = L"en-US"; return S_OK; }
static HRESULT WINAPI mtas_ns(void *s, UINT32 pos, UINT32 *n, void **ns)
{ (void)pos; *n = ((MockTaSrc *)s)->text_len; *ns = NULL; return S_OK; }

static void *g_mtas_vtbl[8] = {
    (void *)mtas_qi, (void *)mtas_ar, (void *)mtas_rel,
    (void *)mtas_text_at, (void *)mtas_text_before, (void *)mtas_para, (void *)mtas_loc, (void *)mtas_ns
};

typedef struct MockTaSink {
    void **vtbl;
    LONG refs;
    HRESULT ret_hr;
    int calls;
    UINT8 last_expl;
    UINT8 last_res;
} MockTaSink;

static HRESULT WINAPI mtak_qi(void *s, const GUID *r, void **o)
{ (void)s; (void)r; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI mtak_ar(void *s)
{ return (ULONG)InterlockedIncrement(&((MockTaSink *)s)->refs); }
static ULONG WINAPI mtak_rel(void *s)
{ return (ULONG)InterlockedDecrement(&((MockTaSink *)s)->refs); }
static HRESULT WINAPI mtak_script(void *s, UINT32 p, UINT32 n, const void *sa)
{ (void)p; (void)n; (void)sa; return ((MockTaSink *)s)->ret_hr; }
static HRESULT WINAPI mtak_bp(void *s, UINT32 p, UINT32 n, const void *bp)
{ (void)p; (void)n; (void)bp; return ((MockTaSink *)s)->ret_hr; }
static HRESULT WINAPI mtak_bidi(void *s, UINT32 p, UINT32 n, UINT8 ex, UINT8 res)
{
    MockTaSink *m = (MockTaSink *)s;
    (void)p; (void)n;
    m->calls++;
    m->last_expl = ex;
    m->last_res = res;
    return m->ret_hr;
}
static HRESULT WINAPI mtak_ns(void *s, UINT32 p, UINT32 n, void *ns)
{ (void)p; (void)n; (void)ns; return ((MockTaSink *)s)->ret_hr; }

static void *g_mtak_vtbl[7] = {
    (void *)mtak_qi, (void *)mtak_ar, (void *)mtak_rel,
    (void *)mtak_script, (void *)mtak_bp, (void *)mtak_bidi, (void *)mtak_ns
};

static void test_dwrite_analyze_bidi_hr(void)
{
    HMODULE hdw = LoadLibraryW(L"dwrite.dll");
    CHECK(hdw != NULL, "LoadLibraryW(dwrite.dll)");
    if (!hdw) return;
    typedef HRESULT (WINAPI *pDWriteCreateFactory)(int, const GUID *, void **);
    pDWriteCreateFactory pCreate = (pDWriteCreateFactory)GetProcAddress(hdw, "DWriteCreateFactory");
    CHECK(pCreate != NULL, "GetProcAddress(DWriteCreateFactory)");
    if (!pCreate) return;

    void *fac = NULL;
    HRESULT hr = pCreate(0 /* SHARED */, &L_IID_IDWriteFactory, &fac);
    CHECK(hr == S_OK && fac != NULL, "DWriteCreateFactory hr=0x%08lx", (unsigned long)hr);
    if (!fac) return;

    typedef HRESULT (WINAPI *pCreateTA)(void *, void **);
    typedef HRESULT (WINAPI *pAnalyzeBidi)(void *, void *, UINT32, UINT32, void *);
    void *ta = NULL;
    hr = ((pCreateTA)SLOT(fac, 21))(fac, &ta);
    CHECK(hr == S_OK && ta != NULL, "CreateTextAnalyzer hr=0x%08lx", (unsigned long)hr);
    if (ta) {
        static const WCHAR short_ltr[] = L"Hello 12345 world!";
        WCHAR long_ltr[300];
        for (int i = 0; i < 300; i++) long_ltr[i] = (WCHAR)(L'A' + (i % 26));
        static const WCHAR hebrew[] = { 0x05D0, 0x05D1, 0x05D2, L' ', L'a', L'b' };

        MockTaSrc src = { g_mtas_vtbl, 1, 0, short_ltr, (UINT32)(sizeof(short_ltr) / sizeof(WCHAR) - 1) };
        MockTaSink sink = { g_mtak_vtbl, 1, S_FALSE, 0, 99, 99 };

        /* 1. SBO pure-LTR fast path (len <= 256): S_FALSE -> S_OK, E_ABORT -> E_ABORT */
        hr = ((pAnalyzeBidi)SLOT(ta, 4))(ta, &src, 0, src.text_len, &sink);
        CHECK(hr == S_OK && sink.calls == 1 && sink.last_expl == 0 && sink.last_res == 0,
              "SBO pure-LTR S_FALSE -> S_OK (hr=0x%08lx calls=%d)", (unsigned long)hr, sink.calls);

        sink.ret_hr = E_ABORT;
        sink.calls = 0;
        hr = ((pAnalyzeBidi)SLOT(ta, 4))(ta, &src, 0, src.text_len, &sink);
        CHECK(hr == E_ABORT && sink.calls == 1,
              "SBO pure-LTR E_ABORT -> E_ABORT (hr=0x%08lx calls=%d)", (unsigned long)hr, sink.calls);

        /* 2. Heap pure-LTR fast path (len > 256): S_FALSE -> S_OK, E_ABORT -> E_ABORT */
        src.text = long_ltr;
        src.text_len = 300;
        sink.ret_hr = S_FALSE;
        sink.calls = 0;
        hr = ((pAnalyzeBidi)SLOT(ta, 4))(ta, &src, 0, 300, &sink);
        CHECK(hr == S_OK && sink.calls == 1 && sink.last_expl == 0 && sink.last_res == 0,
              "Heap pure-LTR S_FALSE -> S_OK (hr=0x%08lx calls=%d)", (unsigned long)hr, sink.calls);

        sink.ret_hr = E_ABORT;
        sink.calls = 0;
        hr = ((pAnalyzeBidi)SLOT(ta, 4))(ta, &src, 0, 300, &sink);
        CHECK(hr == E_ABORT && sink.calls == 1,
              "Heap pure-LTR E_ABORT -> E_ABORT (hr=0x%08lx calls=%d)", (unsigned long)hr, sink.calls);

        /* 3. Non-LTR full path (Hebrew): S_FALSE -> S_OK, E_ABORT -> E_ABORT */
        src.text = hebrew;
        src.text_len = (UINT32)(sizeof(hebrew) / sizeof(WCHAR));
        sink.ret_hr = S_FALSE;
        sink.calls = 0;
        hr = ((pAnalyzeBidi)SLOT(ta, 4))(ta, &src, 0, src.text_len, &sink);
        CHECK(hr == S_OK && sink.calls >= 1,
              "Hebrew S_FALSE -> S_OK (hr=0x%08lx calls=%d)", (unsigned long)hr, sink.calls);

        sink.ret_hr = E_ABORT;
        sink.calls = 0;
        hr = ((pAnalyzeBidi)SLOT(ta, 4))(ta, &src, 0, src.text_len, &sink);
        CHECK(hr == E_ABORT && sink.calls == 1,
              "Hebrew E_ABORT -> E_ABORT (hr=0x%08lx calls=%d)", (unsigned long)hr, sink.calls);

        /* 4. RTL paragraph direction with ASCII text: bypasses pure-LTR fast path */
        src.para_dir = 1;
        src.text = short_ltr;
        src.text_len = (UINT32)(sizeof(short_ltr) / sizeof(WCHAR) - 1);
        sink.ret_hr = S_FALSE;
        sink.calls = 0;
        hr = ((pAnalyzeBidi)SLOT(ta, 4))(ta, &src, 0, src.text_len, &sink);
        CHECK(hr == S_OK && sink.calls >= 1 && sink.last_expl == 1,
              "RTL para S_FALSE -> S_OK (hr=0x%08lx expl=%u)", (unsigned long)hr, (unsigned)sink.last_expl);

        ((ULONG (WINAPI *)(void *))SLOT(ta, 2))(ta);
    }
    ((ULONG (WINAPI *)(void *))SLOT(fac, 2))(fac);
}

static void test_shellexec_five_slash_urls(void)
{
    HMODULE hsh = LoadLibraryW(L"shell32.dll");
    HMODULE hlw = LoadLibraryW(L"shlwapi.dll");
    CHECK(hsh != NULL && hlw != NULL, "LoadLibrary shell32/shlwapi");
    if (!hsh || !hlw) return;

    typedef BOOL (WINAPI *pShellExecuteExW)(SHELLEXECUTEINFOW *);
    typedef HRESULT (WINAPI *pPathCreateFromUrlW)(LPCWSTR, LPWSTR, DWORD *, DWORD);
    pShellExecuteExW pSE = (pShellExecuteExW)GetProcAddress(hsh, "ShellExecuteExW");
    pPathCreateFromUrlW pPCFU = (pPathCreateFromUrlW)GetProcAddress(hlw, "PathCreateFromUrlW");
    CHECK(pSE != NULL && pPCFU != NULL, "GetProcAddress ShellExecuteExW/PathCreateFromUrlW");
    if (!pSE || !pPCFU) return;

    WCHAR tmp[MAX_PATH], fpath[MAX_PATH];
    DWORD tn = GetTempPathW(MAX_PATH, tmp);
    CHECK(tn > 0 && tn < MAX_PATH - 64, "GetTempPathW");
    if (!tn) return;

    swprintf(fpath, MAX_PATH, L"%sp1_b2fix_%lu.txt", tmp, (unsigned long)GetCurrentProcessId());
    HANDLE hf = CreateFileW(fpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "create temp txt");
    if (hf == INVALID_HANDLE_VALUE) return;
    CloseHandle(hf);

    WCHAR url5_pipe[MAX_PATH + 32], url5_colon[MAX_PATH + 32], url6_pipe[MAX_PATH + 32];
    WCHAR url4_drive[MAX_PATH + 32], url_ext_bs[MAX_PATH + 32], url_ext_fs[MAX_PATH + 32];
    swprintf(url5_pipe, MAX_PATH + 32, L"file://///%s", fpath);
    swprintf(url5_colon, MAX_PATH + 32, L"file://///%s", fpath);
    swprintf(url6_pipe, MAX_PATH + 32, L"file://////%s", fpath);
    swprintf(url4_drive, MAX_PATH + 32, L"file:////%s", fpath);
    swprintf(url_ext_bs, MAX_PATH + 32, L"file:///\\\\?\\%s", fpath);
    swprintf(url_ext_fs, MAX_PATH + 32, L"file:////?/%s", fpath);
    for (WCHAR *p = url5_pipe + 10; *p; p++) { if (*p == L':') *p = L'|'; else if (*p == L'\\') *p = L'/'; }
    for (WCHAR *p = url5_colon + 10; *p; p++) { if (*p == L'\\') *p = L'/'; }
    for (WCHAR *p = url6_pipe + 11; *p; p++) { if (*p == L':') *p = L'|'; else if (*p == L'\\') *p = L'/'; }
    for (WCHAR *p = url4_drive + 9; *p; p++) { if (*p == L'\\') *p = L'/'; }
    for (WCHAR *p = url_ext_fs + 11; *p; p++) { if (*p == L'\\') *p = L'/'; }

    WCHAR pbuf[MAX_PATH];
    DWORD plen = MAX_PATH;
    HRESULT hr = pPCFU(url5_pipe, pbuf, &plen, 0);
    CHECK(hr == S_OK && pbuf[0] == L'\\' && pbuf[1] == L'\\' && pbuf[3] == L'|',
          "PathCreateFromUrlW 5-slash pipe hr=0x%08lx p=%ls", (unsigned long)hr, pbuf);

    /* 5-slash pipe, 5-slash colon, 6-slash pipe must all fail with SE_ERR_FNF (2), never launch opener */
    const WCHAR *bad_urls[3] = { url5_pipe, url5_colon, url6_pipe };
    for (int i = 0; i < 3; i++) {
        SHELLEXECUTEINFOW sei;
        memset(&sei, 0, sizeof(sei));
        sei.cbSize = sizeof(sei);
        sei.fMask = SEE_MASK_FLAG_NO_UI;
        sei.lpFile = bad_urls[i];
        sei.nShow = SW_HIDE;
        SetLastError(0);
        BOOL ok = pSE(&sei);
        DWORD err = GetLastError();
        CHECK(!ok && (UINT_PTR)sei.hInstApp == 2 && err == ERROR_FILE_NOT_FOUND,
              "bad_url[%d] expected SE_ERR_FNF(2), got ok=%d inst=%lu err=%lu",
              i, (int)ok, (unsigned long)(UINT_PTR)sei.hInstApp, (unsigned long)err);
    }

    /* 4-slash drive and extended \\?\ file URLs must still resolve (SE_ERR_NOASSOC=31 on bogus verb) */
    const WCHAR *good_urls[3] = { url4_drive, url_ext_bs, url_ext_fs };
    for (int i = 0; i < 3; i++) {
        SHELLEXECUTEINFOW sei;
        memset(&sei, 0, sizeof(sei));
        sei.cbSize = sizeof(sei);
        sei.fMask = SEE_MASK_FLAG_NO_UI;
        sei.lpVerb = L"p1_b2fix_no_such_verb";
        sei.lpFile = good_urls[i];
        sei.nShow = SW_HIDE;
        BOOL ok = pSE(&sei);
        CHECK(!ok && (UINT_PTR)sei.hInstApp == 31,
              "good_url[%d] expected SE_ERR_NOASSOC(31), got ok=%d inst=%lu err=%lu",
              i, (int)ok, (unsigned long)(UINT_PTR)sei.hInstApp, (unsigned long)GetLastError());
    }

    DeleteFileW(fpath);
}

int main(void)
{
    test_dwrite_analyze_bidi_hr();
    test_shellexec_five_slash_urls();
    if (g_fail) {
        fprintf(stderr, "TEST_P1_BASELINE_2FIX_1440 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_P1_BASELINE_2FIX_1440 OK\n");
    return 0;
}
