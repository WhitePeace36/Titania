/* Bug Hunt 47/46 P1: H47-UNI-06 (uncapped DPA/user32/mapi32/listview strings),
 * H46-NLS-10 (DWrite AnalyzeLineBreakpoints & locale/ICU fast paths),
 * H46-SEC-07 (fault-safe tt_peek_copy snapshots in advapi32_sec_audit_ext & ntmarta).
 */
#define COBJMACROS
#include <initguid.h>
#include <windows.h>
#include <commctrl.h>
#include <accctrl.h>
#include <dwrite_3.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        fprintf(stderr, "FAIL line %d: %s: ", __LINE__, #c); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        fflush(stderr); \
        g_fail++; \
    } \
} while (0)

/* ---- Part 1: H47-UNI-06 uncapped guest string lengths ---- */

typedef struct {
    ULONG ulPropTag;
    ULONG dwAlignPad;
    union {
        LPSTR lpszA;
        LPWSTR lpszW;
        uint64_t raw;
    } Value;
} MAPI_SPropValue;

static void test_h47_uni06(void)
{
    /* 1. comctl32 Str_SetPtrA/W + Str_GetPtrA/W beyond former 16M (0x1000000) cap */
    HMODULE hComctl = LoadLibraryA("comctl32.dll");
    CHECK(hComctl != NULL, "LoadLibrary comctl32 failed");
    if (hComctl) {
        typedef BOOL (WINAPI *setptrA_t)(char **, const char *);
        typedef BOOL (WINAPI *setptrW_t)(WCHAR **, const WCHAR *);
        typedef int  (WINAPI *getptrA_t)(const char *, char *, int);
        typedef int  (WINAPI *getptrW_t)(const WCHAR *, WCHAR *, int);
        setptrA_t pSetA = (setptrA_t)GetProcAddress(hComctl, "Str_SetPtrA");
        setptrW_t pSetW = (setptrW_t)GetProcAddress(hComctl, "Str_SetPtrW");
        getptrA_t pGetA = (getptrA_t)GetProcAddress(hComctl, "Str_GetPtrA");
        getptrW_t pGetW = (getptrW_t)GetProcAddress(hComctl, "Str_GetPtrW");
        CHECK(pSetA && pSetW && pGetA && pGetW, "missing comctl32 Str_*Ptr exports");
        if (pSetA && pSetW && pGetA && pGetW) {
            const size_t nA = (1u << 24) + 64u; /* > 16M bytes */
            char *bigA = (char *)VirtualAlloc(NULL, nA + 1, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            CHECK(bigA != NULL, "VirtualAlloc 16M+64 ANSI failed");
            if (bigA) {
                memset(bigA, 'A', nA);
                bigA[nA - 1] = 'Z';
                bigA[nA] = '\0';
                int needA = pGetA(bigA, NULL, 0);
                CHECK(needA == (int)(nA + 1), "Str_GetPtrA returned %d, expected %d", needA, (int)(nA + 1));
                char *copyA = NULL;
                BOOL okA = pSetA(&copyA, bigA);
                CHECK(okA && copyA != NULL, "Str_SetPtrA failed on >16M string");
                if (copyA) {
                    CHECK(copyA[0] == 'A' && copyA[nA - 1] == 'Z' && copyA[nA] == '\0', "Str_SetPtrA copy corrupted");
                    pSetA(&copyA, NULL);
                    CHECK(copyA == NULL, "Str_SetPtrA(NULL) did not clear ptr");
                }
                VirtualFree(bigA, 0, MEM_RELEASE);
            }

            const size_t nW = (1u << 24) + 16u; /* > 16M WCHARs */
            WCHAR *bigW = (WCHAR *)VirtualAlloc(NULL, (nW + 1) * sizeof(WCHAR), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            CHECK(bigW != NULL, "VirtualAlloc 16M+16 WCHAR failed");
            if (bigW) {
                for (size_t i = 0; i < nW; i++) bigW[i] = L'W';
                bigW[nW - 1] = L'Q';
                bigW[nW] = 0;
                int needW = pGetW(bigW, NULL, 0);
                CHECK(needW == (int)(nW + 1), "Str_GetPtrW returned %d, expected %d", needW, (int)(nW + 1));
                WCHAR *copyW = NULL;
                BOOL okW = pSetW(&copyW, bigW);
                CHECK(okW && copyW != NULL, "Str_SetPtrW failed on >16M WCHAR string");
                if (copyW) {
                    CHECK(copyW[0] == L'W' && copyW[nW - 1] == L'Q' && copyW[nW] == 0, "Str_SetPtrW copy corrupted");
                    pSetW(&copyW, NULL);
                }
                VirtualFree(bigW, 0, MEM_RELEASE);
            }

            /* In-place Str_GetPtrW/A(buf, buf, cap) must not zero dst[0]/dst[n-1] before copy */
            WCHAR inplaceW[16] = L"hello";
            int gotW = pGetW(inplaceW, inplaceW, 16);
            CHECK(gotW == 6 && wcscmp(inplaceW, L"hello") == 0,
                  "in-place Str_GetPtrW corrupted buffer: got=%d '%ls'", gotW, inplaceW);
            int truncW = pGetW(inplaceW, inplaceW, 4);
            CHECK(truncW == 4 && wcscmp(inplaceW, L"hel") == 0,
                  "in-place trunc Str_GetPtrW failed: got=%d '%ls'", truncW, inplaceW);

            char inplaceA[16] = "hello";
            int gotA = pGetA(inplaceA, inplaceA, 16);
            CHECK(gotA == 6 && strcmp(inplaceA, "hello") == 0,
                  "in-place Str_GetPtrA corrupted buffer: got=%d '%s'", gotA, inplaceA);
            int truncA = pGetA(inplaceA, inplaceA, 4);
            CHECK(truncA == 4 && strcmp(inplaceA, "hel") == 0,
                  "in-place trunc Str_GetPtrA failed: got=%d '%s'", truncA, inplaceA);
        }
    }

    /* 2. mapi32 SzFindCh / SzFindLastCh / SzFindSz / UlPropSize / MNLS_lstrlenW beyond former 1M/16M caps */
    HMODULE hMapi = LoadLibraryA("mapi32.dll");
    CHECK(hMapi != NULL, "LoadLibrary mapi32 failed");
    if (hMapi) {
        typedef LPSTR (WINAPI *szfindch_t)(LPCSTR, USHORT);
        typedef LPSTR (WINAPI *szfindsz_t)(LPCSTR, LPCSTR);
        typedef ULONG (WINAPI *ulpropsz_t)(const MAPI_SPropValue *);
        typedef ULONG (WINAPI *mlstrlen_t)(LPCWSTR);
        szfindch_t pFindCh = (szfindch_t)GetProcAddress(hMapi, "SzFindCh@8");
        szfindch_t pFindLastCh = (szfindch_t)GetProcAddress(hMapi, "SzFindLastCh@8");
        szfindsz_t pFindSz = (szfindsz_t)GetProcAddress(hMapi, "SzFindSz@8");
        ulpropsz_t pPropSz = (ulpropsz_t)GetProcAddress(hMapi, "UlPropSize@4");
        mlstrlen_t pStrlenW = (mlstrlen_t)GetProcAddress(hMapi, "MNLS_lstrlenW@4");
        CHECK(pFindCh && pFindLastCh && pFindSz && pPropSz && pStrlenW, "missing mapi32 exports");
        if (pFindCh && pFindLastCh && pFindSz && pPropSz && pStrlenW) {
            const size_t nM = (1u << 24) + 64u;
            char *s = (char *)VirtualAlloc(NULL, nM + 1, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            CHECK(s != NULL, "VirtualAlloc mapi32 ANSI failed");
            if (s) {
                memset(s, 'a', nM);
                s[nM - 4] = 'X'; s[nM - 3] = 'Y'; s[nM - 2] = 'Z'; s[nM - 1] = '!';
                s[nM] = '\0';
                CHECK(pFindCh(s, '!') == s + nM - 1, "SzFindCh failed beyond 16M");
                CHECK(pFindCh(s, 0) == s + nM, "SzFindCh(NUL) failed beyond 16M");
                CHECK(pFindLastCh(s, '!') == s + nM - 1, "SzFindLastCh failed beyond 16M");
                CHECK(pFindSz(s, "XYZ!") == s + nM - 4, "SzFindSz failed beyond 16M");
                MAPI_SPropValue pv;
                memset(&pv, 0, sizeof pv);
                pv.ulPropTag = 0x001E; /* PT_STRING8 */
                pv.Value.lpszA = s;
                CHECK(pPropSz(&pv) == (ULONG)(nM + 1), "UlPropSize(PT_STRING8) got %lu expected %lu",
                      (unsigned long)pPropSz(&pv), (unsigned long)(nM + 1));
                VirtualFree(s, 0, MEM_RELEASE);
            }
            const size_t nMW = (1u << 24) + 32u;
            WCHAR *ws = (WCHAR *)VirtualAlloc(NULL, (nMW + 1) * sizeof(WCHAR), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            if (ws) {
                for (size_t i = 0; i < nMW; i++) ws[i] = L'b';
                ws[nMW] = 0;
                CHECK(pStrlenW(ws) == (ULONG)nMW, "MNLS_lstrlenW got %lu expected %lu",
                      (unsigned long)pStrlenW(ws), (unsigned long)nMW);
                VirtualFree(ws, 0, MEM_RELEASE);
            }
        }
    }

    /* 3. user32 CreateWindowExW, MBToWCSEx, WCSToMBEx, GetTabbedTextExtentA, DrawStateA, ListView > 1M chars */
    const size_t n1M = (1u << 20) + 64u;
    WCHAR *w1m = (WCHAR *)VirtualAlloc(NULL, (n1M + 1) * sizeof(WCHAR), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    char *a1m = (char *)VirtualAlloc(NULL, n1M + 1, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(w1m && a1m, "VirtualAlloc 1M+64 failed");
    if (w1m && a1m) {
        for (size_t i = 0; i < n1M; i++) { w1m[i] = L'M'; a1m[i] = 'M'; }
        w1m[n1M - 1] = L'E'; a1m[n1M - 1] = 'E';
        w1m[n1M] = 0; a1m[n1M] = '\0';

        HWND hw = CreateWindowExW(0, L"STATIC", w1m, WS_POPUP, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
        CHECK(hw != NULL, "CreateWindowExW failed on >1M title (err=%lu)", (unsigned long)GetLastError());
        if (hw) {
            int tl = GetWindowTextLengthW(hw);
            CHECK(tl == (int)n1M, "GetWindowTextLengthW=%d expected %d", tl, (int)n1M);
            DestroyWindow(hw);
        }

        HMODULE hU32 = GetModuleHandleA("user32.dll");
        typedef int (WINAPI *m2w_ex_t)(WORD, LPCSTR, int, LPWSTR *, int, BOOL);
        typedef int (WINAPI *w2m_ex_t)(WORD, LPCWSTR, int, LPSTR *, int, BOOL);
        m2w_ex_t pM2W = hU32 ? (m2w_ex_t)GetProcAddress(hU32, "MBToWCSEx") : NULL;
        w2m_ex_t pW2M = hU32 ? (w2m_ex_t)GetProcAddress(hU32, "WCSToMBEx") : NULL;
        if (pM2W && pW2M) {
            int reqW = pM2W(0, a1m, -1, NULL, 0, FALSE);
            CHECK(reqW == (int)(n1M + 1), "MBToWCSEx(-1) got %d expected %d", reqW, (int)(n1M + 1));
            int reqA = pW2M(0, w1m, -1, NULL, 0, FALSE);
            CHECK(reqA == (int)(n1M + 1), "WCSToMBEx(-1) got %d expected %d", reqA, (int)(n1M + 1));
        }

        HDC dc = CreateCompatibleDC(NULL);
        HBITMAP bm = dc ? CreateCompatibleBitmap(dc, 16, 16) : NULL;
        if (dc && bm) {
            HGDIOBJ old = SelectObject(dc, bm);
            DWORD ext = GetTabbedTextExtentA(dc, a1m, -1, 0, NULL);
            CHECK(ext != 0, "GetTabbedTextExtentA failed on >1M string");
            BOOL ds = DrawStateA(dc, NULL, NULL, (LPARAM)a1m, 0, 0, 0, 16, 16, DST_TEXT);
            CHECK(ds != FALSE, "DrawStateA failed on >1M string");
            SelectObject(dc, old);
        }
        if (bm) DeleteObject(bm);
        if (dc) DeleteDC(dc);

        HWND lv = CreateWindowExW(0, L"SysListView32", L"", WS_POPUP | LVS_REPORT, 0, 0, 100, 100, NULL, NULL, NULL, NULL);
        if (lv) {
            LVITEMW it;
            memset(&it, 0, sizeof it);
            it.mask = LVIF_TEXT;
            it.iItem = 0;
            it.pszText = w1m;
            LRESULT idx = SendMessageW(lv, LVM_INSERTITEMW, 0, (LPARAM)&it);
            CHECK(idx == 0, "LVM_INSERTITEMW failed on >1M string");
            WCHAR tail[8] = {0};
            LVITEMW q;
            memset(&q, 0, sizeof q);
            q.mask = LVIF_TEXT;
            q.iItem = 0;
            q.pszText = tail;
            q.cchTextMax = 4;
            LRESULT got = SendMessageW(lv, LVM_GETITEMTEXTW, 0, (LPARAM)&q);
            CHECK(got == 3 && tail[0] == L'M' && tail[1] == L'M' && tail[2] == L'M',
                  "LVM_GETITEMTEXTW on >1M item returned %ld '%ls'", (long)got, tail);
            DestroyWindow(lv);
        }
    }
    if (w1m) VirtualFree(w1m, 0, MEM_RELEASE);
    if (a1m) VirtualFree(a1m, 0, MEM_RELEASE);
}

/* ---- Part 2: H46-NLS-10 DirectWrite AnalyzeLineBreakpoints & locale memo parity ---- */

typedef struct {
    IDWriteTextAnalysisSource iface;
    const WCHAR *text;
    UINT32 len;
    const WCHAR *locale;
} SimpleSource;

static HRESULT STDMETHODCALLTYPE src_qi(IDWriteTextAnalysisSource *s, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IDWriteTextAnalysisSource)) { *o = s; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE src_ref(IDWriteTextAnalysisSource *s) { (void)s; return 1; }
static HRESULT STDMETHODCALLTYPE src_text_at(IDWriteTextAnalysisSource *s, UINT32 pos, const WCHAR **t, UINT32 *n)
{
    SimpleSource *ss = (SimpleSource *)s;
    if (pos >= ss->len) { *t = NULL; *n = 0; return S_OK; }
    *t = ss->text + pos;
    *n = ss->len - pos;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE src_text_before(IDWriteTextAnalysisSource *s, UINT32 pos, const WCHAR **t, UINT32 *n)
{
    SimpleSource *ss = (SimpleSource *)s;
    if (!pos || pos > ss->len) { *t = NULL; *n = 0; return S_OK; }
    *t = ss->text;
    *n = pos;
    return S_OK;
}
static DWRITE_READING_DIRECTION STDMETHODCALLTYPE src_dir(IDWriteTextAnalysisSource *s)
{
    (void)s; return DWRITE_READING_DIRECTION_LEFT_TO_RIGHT;
}
static HRESULT STDMETHODCALLTYPE src_loc(IDWriteTextAnalysisSource *s, UINT32 pos, UINT32 *n, const WCHAR **l)
{
    SimpleSource *ss = (SimpleSource *)s;
    *n = pos < ss->len ? ss->len - pos : 0;
    *l = ss->locale;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE src_numsub(IDWriteTextAnalysisSource *s, UINT32 pos, UINT32 *n, IDWriteNumberSubstitution **sub)
{
    SimpleSource *ss = (SimpleSource *)s;
    *n = pos < ss->len ? ss->len - pos : 0;
    *sub = NULL;
    return S_OK;
}
static IDWriteTextAnalysisSourceVtbl g_src_vtbl = {
    src_qi, src_ref, src_ref, src_text_at, src_text_before, src_dir, src_loc, src_numsub
};

typedef struct {
    IDWriteTextAnalysisSink iface;
    DWRITE_LINE_BREAKPOINT *bp;
    UINT32 cap;
    UINT32 got_pos;
    UINT32 got_len;
} SimpleSink;

static HRESULT STDMETHODCALLTYPE sink_qi(IDWriteTextAnalysisSink *s, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IDWriteTextAnalysisSink)) { *o = s; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE sink_ref(IDWriteTextAnalysisSink *s) { (void)s; return 1; }
static HRESULT STDMETHODCALLTYPE sink_script(IDWriteTextAnalysisSink *s, UINT32 p, UINT32 l, const DWRITE_SCRIPT_ANALYSIS *a)
{ (void)s; (void)p; (void)l; (void)a; return S_OK; }
static HRESULT STDMETHODCALLTYPE sink_bp(IDWriteTextAnalysisSink *s, UINT32 p, UINT32 l, const DWRITE_LINE_BREAKPOINT *bp)
{
    SimpleSink *sk = (SimpleSink *)s;
    sk->got_pos = p;
    sk->got_len = l;
    if (l <= sk->cap) memcpy(sk->bp, bp, l * sizeof(*bp));
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE sink_bidi(IDWriteTextAnalysisSink *s, UINT32 p, UINT32 l, UINT8 e, UINT8 r)
{ (void)s; (void)p; (void)l; (void)e; (void)r; return S_OK; }
static HRESULT STDMETHODCALLTYPE sink_num(IDWriteTextAnalysisSink *s, UINT32 p, UINT32 l, IDWriteNumberSubstitution *sub)
{ (void)s; (void)p; (void)l; (void)sub; return S_OK; }
static IDWriteTextAnalysisSinkVtbl g_sink_vtbl = {
    sink_qi, sink_ref, sink_ref, sink_script, sink_bp, sink_bidi, sink_num
};

static void test_h46_nls10(void)
{
    HMODULE hDw = LoadLibraryA("dwrite.dll");
    CHECK(hDw != NULL, "LoadLibrary dwrite.dll failed");
    if (!hDw) return;
    typedef HRESULT (WINAPI *dwcf_t)(DWRITE_FACTORY_TYPE, REFIID, IUnknown **);
    dwcf_t pCreate = (dwcf_t)GetProcAddress(hDw, "DWriteCreateFactory");
    CHECK(pCreate != NULL, "DWriteCreateFactory missing");
    if (!pCreate) return;

    IDWriteFactory *fac = NULL;
    HRESULT hr = pCreate(DWRITE_FACTORY_TYPE_SHARED, &IID_IDWriteFactory, (IUnknown **)&fac);
    CHECK(SUCCEEDED(hr) && fac != NULL, "DWriteCreateFactory failed hr=0x%lx", (unsigned long)hr);
    if (!fac) return;

    IDWriteTextAnalyzer *ta = NULL;
    hr = IDWriteFactory_CreateTextAnalyzer(fac, &ta);
    CHECK(SUCCEEDED(hr) && ta != NULL, "CreateTextAnalyzer failed hr=0x%lx", (unsigned long)hr);
    if (ta) {
        DWRITE_LINE_BREAKPOINT bp[512];
        SimpleSource src = { { &g_src_vtbl }, NULL, 0, L"en-US" };
        SimpleSink sink = { { &g_sink_vtbl }, bp, 512, 0, 0 };

        /* A. Pure ASCII words fast path across >4 locales (tests both fast path and slot handling) */
        static const WCHAR *const locales[] = { L"en-US", L"de-DE", L"fr-FR", L"ja-JP", L"zh-CN", L"" };
        const WCHAR *ascii_s = L"Hello world  123";
        UINT32 ascii_n = (UINT32)wcslen(ascii_s);
        for (int li = 0; li < 6; li++) {
            src.text = ascii_s; src.len = ascii_n; src.locale = locales[li];
            hr = IDWriteTextAnalyzer_AnalyzeLineBreakpoints(ta, &src.iface, 0, ascii_n, &sink.iface);
            CHECK(SUCCEEDED(hr) && sink.got_len == ascii_n, "ASCII AnalyzeLineBreakpoints loc %d hr=0x%lx", li, (unsigned long)hr);
            CHECK(bp[0].breakConditionBefore == DWRITE_BREAK_CONDITION_MAY_NOT_BREAK, "start MAY_NOT");
            CHECK(bp[4].breakConditionAfter == DWRITE_BREAK_CONDITION_MAY_NOT_BREAK, "'o' x ' '");
            CHECK(bp[5].isWhitespace == 1 && bp[5].breakConditionAfter == DWRITE_BREAK_CONDITION_CAN_BREAK, "' ' ÷ 'w'");
            CHECK(bp[6].breakConditionBefore == DWRITE_BREAK_CONDITION_CAN_BREAK, "'w' before CAN");
            CHECK(bp[11].isWhitespace == 1 && bp[11].breakConditionAfter == DWRITE_BREAK_CONDITION_MAY_NOT_BREAK, "' ' x ' '");
            CHECK(bp[12].isWhitespace == 1 && bp[12].breakConditionAfter == DWRITE_BREAK_CONDITION_CAN_BREAK, "' ' ÷ '1'");
            CHECK(bp[13].breakConditionBefore == DWRITE_BREAK_CONDITION_CAN_BREAK, "'1' before CAN");
            CHECK(bp[ascii_n - 1].breakConditionAfter == DWRITE_BREAK_CONDITION_CAN_BREAK, "end CAN");
        }

        /* B. Punctuation, CR+LF MUST breaks, NBSP, soft hyphen, LB30 (AL x OP incl. U+300C), >4 locales cache eviction */
        const WCHAR *mix_s = L"foo(bar) abc\x300C" L"def\r\nhello\x00A0world\x00ADtest";
        UINT32 mix_n = (UINT32)wcslen(mix_s);
        for (int li = 0; li < 6; li++) {
            src.text = mix_s; src.len = mix_n; src.locale = locales[li];
            hr = IDWriteTextAnalyzer_AnalyzeLineBreakpoints(ta, &src.iface, 0, mix_n, &sink.iface);
            CHECK(SUCCEEDED(hr) && sink.got_len == mix_n, "mix AnalyzeLineBreakpoints loc %d hr=0x%lx", li, (unsigned long)hr);
            /* LB30: 'o' (2) x '(' (3) */
            CHECK(bp[2].breakConditionAfter == DWRITE_BREAK_CONDITION_MAY_NOT_BREAK &&
                  bp[3].breakConditionBefore == DWRITE_BREAK_CONDITION_MAY_NOT_BREAK, "LB30 foo(bar)");
            /* LB30 East Asian OP: 'c' (11) x U+300C (12) */
            CHECK(bp[11].breakConditionAfter == DWRITE_BREAK_CONDITION_MAY_NOT_BREAK &&
                  bp[12].breakConditionBefore == DWRITE_BREAK_CONDITION_MAY_NOT_BREAK, "LB30 abc+U+300C");
            /* CR(16) LF(17): MUST break after LF */
            CHECK(bp[16].isWhitespace == 1 && bp[17].isWhitespace == 1, "CR/LF whitespace");
            CHECK(bp[17].breakConditionAfter == DWRITE_BREAK_CONDITION_MUST_BREAK &&
                  bp[18].breakConditionBefore == DWRITE_BREAK_CONDITION_MUST_BREAK, "LF MUST break");
            /* NBSP at index 23: whitespace, no break */
            CHECK(bp[23].isWhitespace == 1 && bp[23].breakConditionAfter == DWRITE_BREAK_CONDITION_MAY_NOT_BREAK, "NBSP");
            /* Soft hyphen at index 29: isSoftHyphen=1 */
            CHECK(bp[29].isSoftHyphen == 1, "soft hyphen");
        }

        /* C. Subrange edges are NEUTRAL */
        src.text = L"alpha beta gamma"; src.len = 16; src.locale = L"en-US";
        hr = IDWriteTextAnalyzer_AnalyzeLineBreakpoints(ta, &src.iface, 6, 4, &sink.iface);
        CHECK(SUCCEEDED(hr) && sink.got_pos == 6 && sink.got_len == 4, "subrange failed");
        CHECK(bp[0].breakConditionBefore == DWRITE_BREAK_CONDITION_NEUTRAL &&
              bp[3].breakConditionAfter == DWRITE_BREAK_CONDITION_NEUTRAL, "subrange edges NEUTRAL");

        /* D. Heap path (>256 chars) */
        WCHAR long_t[320];
        for (int i = 0; i < 319; i++) long_t[i] = (i % 8 == 7) ? L' ' : L'a';
        long_t[319] = 0;
        src.text = long_t; src.len = 319; src.locale = L"en-US";
        hr = IDWriteTextAnalyzer_AnalyzeLineBreakpoints(ta, &src.iface, 0, 319, &sink.iface);
        CHECK(SUCCEEDED(hr) && sink.got_len == 319, "heap-path AnalyzeLineBreakpoints failed");
        CHECK(bp[7].breakConditionAfter == DWRITE_BREAK_CONDITION_CAN_BREAK &&
              bp[8].breakConditionBefore == DWRITE_BREAK_CONDITION_CAN_BREAK, "heap-path break at 7/8");

        /* E. Cached IsValidLocaleName in CreateNumberSubstitution */
        IDWriteNumberSubstitution *ns = NULL;
        hr = IDWriteFactory_CreateNumberSubstitution(fac, DWRITE_NUMBER_SUBSTITUTION_METHOD_CONTEXTUAL, L"en-US", FALSE, &ns);
        CHECK(SUCCEEDED(hr) && ns != NULL, "CreateNumberSubstitution(en-US) failed");
        if (ns) IDWriteNumberSubstitution_Release(ns);
        ns = NULL;
        hr = IDWriteFactory_CreateNumberSubstitution(fac, DWRITE_NUMBER_SUBSTITUTION_METHOD_CONTEXTUAL, L"invalid_locale_999!!!", FALSE, &ns);
        CHECK(hr == E_INVALIDARG && ns == NULL, "CreateNumberSubstitution(bad) returned 0x%lx", (unsigned long)hr);

        /* F. IDWriteTextAnalyzer1::GetBaseline repeated calls with >4 locales (exercises LangTagMemo) */
        IDWriteTextAnalyzer1 *ta1 = NULL;
        IDWriteFontCollection *fc = NULL;
        if (SUCCEEDED(IDWriteTextAnalyzer_QueryInterface(ta, &IID_IDWriteTextAnalyzer1, (void **)&ta1)) &&
            SUCCEEDED(IDWriteFactory_GetSystemFontCollection(fac, &fc, FALSE)) && fc) {
            UINT32 fcnt = IDWriteFontCollection_GetFontFamilyCount(fc);
            if (fcnt > 0) {
                IDWriteFontFamily *fam = NULL;
                IDWriteFont *fnt = NULL;
                IDWriteFontFace *face = NULL;
                if (SUCCEEDED(IDWriteFontCollection_GetFontFamily(fc, 0, &fam)) && fam &&
                    SUCCEEDED(IDWriteFontFamily_GetFirstMatchingFont(fam, DWRITE_FONT_WEIGHT_REGULAR,
                                                                     DWRITE_FONT_STRETCH_NORMAL,
                                                                     DWRITE_FONT_STYLE_NORMAL, &fnt)) && fnt &&
                    SUCCEEDED(IDWriteFont_CreateFontFace(fnt, &face)) && face) {
                    DWRITE_SCRIPT_ANALYSIS sa = { 25 /* Latin */, DWRITE_SCRIPT_SHAPES_DEFAULT };
                    for (int rep = 0; rep < 3; rep++) {
                        for (int li = 0; li < 6; li++) {
                            INT32 adj = 0;
                            BOOL exists = FALSE;
                            hr = IDWriteTextAnalyzer1_GetBaseline(ta1, face, DWRITE_BASELINE_ROMAN, FALSE, FALSE, sa, locales[li], &adj, &exists);
                            CHECK(SUCCEEDED(hr), "GetBaseline loc %d rep %d hr=0x%lx", li, rep, (unsigned long)hr);
                        }
                    }
                    IDWriteFontFace_Release(face);
                }
                if (fnt) IDWriteFont_Release(fnt);
                if (fam) IDWriteFontFamily_Release(fam);
            }
            IDWriteFontCollection_Release(fc);
        }
        if (ta1) IDWriteTextAnalyzer1_Release(ta1);
        IDWriteTextAnalyzer_Release(ta);
    }
    IDWriteFactory_Release(fac);
}

/* ---- Part 3: H46-SEC-07 faulting guest ACL/SID/SD pointers in advapi32_sec_audit_ext & ntmarta ---- */

static void test_h46_sec07(void)
{
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    const size_t ps = si.dwPageSize ? (size_t)si.dwPageSize : 4096u;
    BYTE *pages = (BYTE *)VirtualAlloc(NULL, ps * 2, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(pages != NULL, "VirtualAlloc 2 pages failed");
    if (!pages) return;
    DWORD oldp = 0;
    BOOL vp = VirtualProtect(pages + ps, ps, PAGE_NOACCESS, &oldp);
    CHECK(vp != FALSE, "VirtualProtect PAGE_NOACCESS failed");
    BYTE *noacc = pages + ps;

    /* Valid self-relative SD with empty DACL for pairing with faulting SIDs */
    BYTE sd_buf[64];
    memset(sd_buf, 0, sizeof sd_buf);
    SECURITY_DESCRIPTOR *sd = (SECURITY_DESCRIPTOR *)sd_buf;
    CHECK(InitializeSecurityDescriptor(sd, SECURITY_DESCRIPTOR_REVISION), "InitSD failed");
    BYTE acl_buf[32];
    ACL *valid_acl = (ACL *)acl_buf;
    CHECK(InitializeAcl(valid_acl, sizeof acl_buf, ACL_REVISION), "InitAcl failed");
    CHECK(SetSecurityDescriptorDacl(sd, TRUE, valid_acl, FALSE), "SetSDDacl failed");

    /* Separate 2-page region for straddling ACL + straddling SD so strad_sid is not overwritten */
    BYTE *pages2 = (BYTE *)VirtualAlloc(NULL, ps * 2, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    BYTE *pages3 = (BYTE *)VirtualAlloc(NULL, ps * 2, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(pages2 != NULL && pages3 != NULL, "VirtualAlloc extra guard pages failed");
    if (!pages2 || !pages3) {
        if (pages2) VirtualFree(pages2, 0, MEM_RELEASE);
        if (pages3) VirtualFree(pages3, 0, MEM_RELEASE);
        VirtualFree(pages, 0, MEM_RELEASE);
        return;
    }
    CHECK(VirtualProtect(pages2 + ps, ps, PAGE_NOACCESS, &oldp) != FALSE, "VirtualProtect pages2 failed");
    CHECK(VirtualProtect(pages3 + ps, ps, PAGE_NOACCESS, &oldp) != FALSE, "VirtualProtect pages3 failed");

    /* Straddling SID: valid 8-byte header with SubAuthorityCount=4 (24 bytes total) placed 8 bytes before PAGE_NOACCESS */
    BYTE *strad_sid = noacc - 8;
    memset(strad_sid, 0, 8);
    strad_sid[0] = 1; /* Revision */
    strad_sid[1] = 4; /* SubAuthorityCount = 4 -> 24 bytes -> straddles into noacc */
    strad_sid[7] = 5; /* NT Authority */

    /* Straddling ACL: valid 8-byte header with AclSize=32 placed 8 bytes before PAGE_NOACCESS */
    BYTE *strad_acl = (pages2 + ps) - 8;
    memset(strad_acl, 0, 8);
    strad_acl[0] = 2; /* AclRevision */
    strad_acl[2] = 32; /* AclSize = 32 */

    /* Straddling self-relative SD: header valid, DACL offset points into PAGE_NOACCESS */
    BYTE *strad_sd = (pages3 + ps) - 20;
    memset(strad_sd, 0, 20);
    strad_sd[0] = 1; /* Revision */
    strad_sd[2] = 0x04; strad_sd[3] = 0x80; /* SE_DACL_PRESENT | SE_SELF_RELATIVE */
    DWORD dacl_off = 20;
    memcpy(strad_sd + 16, &dacl_off, 4);

    HMODULE hAdv = GetModuleHandleA("advapi32.dll");
    if (!hAdv) hAdv = LoadLibraryA("advapi32.dll");
    CHECK(hAdv != NULL, "advapi32 missing");
    if (hAdv) {
        /* 1. ConvertSDToStringSDDomainW / ConvertSDToStringSDRootDomainA with faulting SID & SD */
        typedef BOOL (WINAPI *csdsd_w_t)(const void *, const void *, const void *, DWORD, DWORD, WCHAR **, ULONG *);
        typedef BOOL (WINAPI *csdsd_a_t)(const void *, const void *, DWORD, DWORD, char **, ULONG *);
        csdsd_w_t pCsdW = (csdsd_w_t)GetProcAddress(hAdv, "ConvertSDToStringSDDomainW");
        csdsd_a_t pCsdA = (csdsd_a_t)GetProcAddress(hAdv, "ConvertSDToStringSDRootDomainA");
        if (pCsdW) {
            WCHAR *out_s = NULL;
            SetLastError(0);
            CHECK(!pCsdW(noacc, NULL, sd, 1, DACL_SECURITY_INFORMATION, &out_s, NULL) && GetLastError() == ERROR_NOACCESS,
                  "ConvertSDToStringSDDomainW(noacc dom_sid) err=%lu", (unsigned long)GetLastError());
            SetLastError(0);
            CHECK(!pCsdW(strad_sid, NULL, sd, 1, DACL_SECURITY_INFORMATION, &out_s, NULL) && GetLastError() == ERROR_NOACCESS,
                  "ConvertSDToStringSDDomainW(strad_sid) err=%lu", (unsigned long)GetLastError());
            SetLastError(0);
            CHECK(!pCsdW(NULL, NULL, strad_sd, 1, DACL_SECURITY_INFORMATION, &out_s, NULL) && GetLastError() == ERROR_NOACCESS,
                  "ConvertSDToStringSDDomainW(strad_sd) err=%lu", (unsigned long)GetLastError());
        }
        if (pCsdA) {
            char *out_a = NULL;
            SetLastError(0);
            CHECK(!pCsdA(strad_sid, sd, 1, DACL_SECURITY_INFORMATION, &out_a, NULL) && GetLastError() == ERROR_NOACCESS,
                  "ConvertSDToStringSDRootDomainA(strad_sid) err=%lu", (unsigned long)GetLastError());
        }

        /* 2. AccessCheckByTypeAndAuditAlarmW & AccessCheckByTypeResultListAndAuditAlarmW with faulting self_sid/sd */
        HANDLE hProcTok = NULL, hImpTok = NULL;
        if (OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY, &hProcTok) &&
            DuplicateToken(hProcTok, SecurityImpersonation, &hImpTok) &&
            SetThreadToken(NULL, hImpTok)) {
            GENERIC_MAPPING gm = { 1, 2, 4, 7 };
            OBJECT_TYPE_LIST otl = { 0, 0, NULL };
            DWORD granted = 0, st_list = 0;
            BOOL acc = FALSE, gen = FALSE;

            SetLastError(0);
            BOOL r1 = AccessCheckByTypeAndAuditAlarmW(L"Sub", NULL, L"Type", L"Obj", sd, strad_sid, 1,
                                                      AuditEventObjectAccess, AUDIT_ALLOW_NO_PRIVILEGE,
                                                      &otl, 1, &gm, FALSE, &granted, &acc, &gen);
            CHECK(!r1 && GetLastError() == ERROR_NOACCESS,
                  "AccessCheckByTypeAndAuditAlarmW(strad_sid) r=%d err=%lu", r1, (unsigned long)GetLastError());

            SetLastError(0);
            BOOL r2 = AccessCheckByTypeAndAuditAlarmW(L"Sub", NULL, L"Type", L"Obj", (PSECURITY_DESCRIPTOR)strad_sd,
                                                      NULL, 1, AuditEventObjectAccess, AUDIT_ALLOW_NO_PRIVILEGE,
                                                      &otl, 1, &gm, FALSE, &granted, &acc, &gen);
            CHECK(!r2 && GetLastError() == ERROR_NOACCESS,
                  "AccessCheckByTypeAndAuditAlarmW(strad_sd) r=%d err=%lu", r2, (unsigned long)GetLastError());

            SetLastError(0);
            BOOL r3 = AccessCheckByTypeResultListAndAuditAlarmW(L"Sub", NULL, L"Type", L"Obj", sd, strad_sid, 1,
                                                                AuditEventObjectAccess, AUDIT_ALLOW_NO_PRIVILEGE,
                                                                &otl, 1, &gm, FALSE, &granted, &st_list, &gen);
            CHECK(!r3 && GetLastError() == ERROR_NOACCESS,
                  "AccessCheckByTypeResultListAndAuditAlarmW(strad_sid) r=%d err=%lu", r3, (unsigned long)GetLastError());

            SetThreadToken(NULL, NULL);
        }
        if (hImpTok) CloseHandle(hImpTok);
        if (hProcTok) CloseHandle(hProcTok);

        /* 3. GetInheritanceSourceW with faulting ACL and faulting class_guids */
        typedef DWORD (WINAPI *gis_w_t)(LPWSTR, SE_OBJECT_TYPE, SECURITY_INFORMATION, BOOL, GUID **, DWORD, PACL, void *, PGENERIC_MAPPING, void *);
        gis_w_t pGisW = (gis_w_t)GetProcAddress(hAdv, "GetInheritanceSourceW");
        if (pGisW) {
            GENERIC_MAPPING gm = { 1, 2, 4, 7 };
            INHERITED_FROMW out_inh[2];
            WCHAR obj_path[] = L"C:\\Windows\\Temp";
            DWORD e1 = pGisW(obj_path, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, TRUE, NULL, 0,
                             (PACL)strad_acl, NULL, &gm, out_inh);
            CHECK(e1 == ERROR_NOACCESS || e1 == ERROR_INVALID_ACL, "GetInheritanceSourceW(strad_acl) err=%lu", (unsigned long)e1);

            GUID *bad_guid_arr[1] = { (GUID *)noacc };
            DWORD e2 = pGisW(obj_path, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, TRUE, bad_guid_arr, 1,
                             valid_acl, NULL, &gm, out_inh);
            CHECK(e2 == ERROR_INVALID_PARAMETER, "GetInheritanceSourceW(bad guid elem) err=%lu", (unsigned long)e2);

            DWORD e3 = pGisW(obj_path, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, TRUE, (GUID **)noacc, 1,
                             valid_acl, NULL, &gm, out_inh);
            CHECK(e3 == ERROR_INVALID_PARAMETER, "GetInheritanceSourceW(noacc guid arr) err=%lu", (unsigned long)e3);

            /* Valid call exercises ancestor DACL snapshot via peek_acl_snap */
            DWORD e4 = pGisW(obj_path, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, TRUE, NULL, 0,
                             valid_acl, NULL, &gm, out_inh);
            CHECK(e4 == ERROR_SUCCESS, "GetInheritanceSourceW(valid empty acl) err=%lu", (unsigned long)e4);
        }

        /* 3b. GetMangledSiteSid with straddling SID returns ERROR_NOACCESS */
        typedef DWORD (WINAPI *gmss_t)(const void *, ULONG, WCHAR *);
        gmss_t pGmss = (gmss_t)GetProcAddress(hAdv, "GetMangledSiteSid");
        if (pGmss) {
            WCHAR mbuf[64] = {0};
            DWORD eg = pGmss(strad_sid, 64, mbuf);
            CHECK(eg == ERROR_NOACCESS, "GetMangledSiteSid(strad_sid) err=%lu", (unsigned long)eg);
        }
    }

    /* 4. ntmarta AccGetAccessForTrustee with faulting TRUSTEE / straddling SID */
    HMODULE hMarta = LoadLibraryA("ntmarta.dll");
    CHECK(hMarta != NULL, "LoadLibrary ntmarta.dll failed");
    if (hMarta) {
        typedef DWORD (WINAPI *agft_t)(void *, void *, void *, void *, DWORD *, DWORD *);
        agft_t pAgft = (agft_t)GetProcAddress(hMarta, "AccGetAccessForTrustee");
        if (pAgft) {
            ACTRL_ACCESSW al;
            memset(&al, 0, sizeof al);
            TRUSTEE_W tr;
            memset(&tr, 0, sizeof tr);
            tr.TrusteeForm = TRUSTEE_IS_SID;
            tr.ptstrName = (LPWSTR)strad_sid;
            DWORD allow = 0, deny = 0;
            DWORD em1 = pAgft(&al, &tr, NULL, NULL, &allow, &deny);
            CHECK(em1 != 0, "AccGetAccessForTrustee(strad_sid) unexpectedly succeeded");
            DWORD em2 = pAgft(&al, noacc, NULL, NULL, &allow, &deny);
            CHECK(em2 != 0, "AccGetAccessForTrustee(noacc trustee) unexpectedly succeeded");
        }
    }

    VirtualFree(pages3, 0, MEM_RELEASE);
    VirtualFree(pages2, 0, MEM_RELEASE);
    VirtualFree(pages, 0, MEM_RELEASE);
}

int main(void)
{
    test_h47_uni06();
    test_h46_nls10();
    test_h46_sec07();
    if (g_fail) {
        fprintf(stderr, "TEST_H47_P1_UNI06_DPA_DW_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H47_P1_UNI06_DPA_DW_1440 OK\n");
    fflush(stdout);
    return 0;
}
