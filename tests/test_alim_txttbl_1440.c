/* Regression tests for SIB-ALIM-18 / SIB-ALIM-19 / SIB-ALIM-20:
 * Remove artificial caps in icu, normaliz, stdctrls, gdi_text, mlang, usp10,
 * dirwatch, nvcuda, etw, and pdh.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <evntprov.h>
#include <evntrace.h>
#include <evntcons.h>
#ifndef PROCESS_TRACE_MODE_REAL_TIME
#define PROCESS_TRACE_MODE_REAL_TIME 0x00000100
#endif
#ifndef PROCESS_TRACE_MODE_EVENT_RECORD
#define PROCESS_TRACE_MODE_EVENT_RECORD 0x10000000
#endif
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

/* ---- 1. ICU (icu.cpp) ---- */
static void test_icu(void)
{
    HMODULE hIcu = LoadLibraryA("icu.dll");
    CHECK(hIcu != NULL, "LoadLibrary(icu.dll)");
    if (!hIcu) return;

    typedef HANDLE (WINAPI *pSortGetHandle)(LPCWSTR, DWORD, void *);
    typedef BOOL   (WINAPI *pSortCloseHandle)(HANDLE);
    typedef int    (WINAPI *pSortGetSearchKey)(HANDLE, DWORD, LPCWSTR, int, BYTE *, int);
    typedef HANDLE (WINAPI *pGetDefaultICUGroupingLetters)(LPCWSTR);
    typedef BOOL   (WINAPI *pCloseDefaultICUGroupingLetters)(HANDLE);
    typedef int    (WINAPI *pGetICUGroupingLetter)(HANDLE, LPCWSTR, int, WCHAR *, int);
    typedef int32_t (__cdecl *pu_formatMessage)(const char *, const WCHAR *, int32_t, WCHAR *, int32_t, int32_t *, ...);

    pSortGetHandle fnSortGet = (pSortGetHandle)(void *)GetProcAddress(hIcu, "SortGetHandle");
    pSortCloseHandle fnSortClose = (pSortCloseHandle)(void *)GetProcAddress(hIcu, "SortCloseHandle");
    pSortGetSearchKey fnSortKey = (pSortGetSearchKey)(void *)GetProcAddress(hIcu, "SortGetSearchKey");
    pGetDefaultICUGroupingLetters fnGrpGet = (pGetDefaultICUGroupingLetters)(void *)GetProcAddress(hIcu, "GetDefaultICUGroupingLetters");
    pCloseDefaultICUGroupingLetters fnGrpClose = (pCloseDefaultICUGroupingLetters)(void *)GetProcAddress(hIcu, "CloseDefaultICUGroupingLetters");
    pGetICUGroupingLetter fnGrpLetter = (pGetICUGroupingLetter)(void *)GetProcAddress(hIcu, "GetICUGroupingLetter");
    pu_formatMessage fnFmtMsg = (pu_formatMessage)(void *)GetProcAddress(hIcu, "u_formatMessage");

    CHECK(fnSortGet && fnSortClose && fnSortKey && fnGrpGet && fnGrpClose && fnGrpLetter && fnFmtMsg,
          "icu exports resolved");
    if (!fnSortGet || !fnSortClose || !fnSortKey || !fnGrpGet || !fnGrpClose || !fnGrpLetter || !fnFmtMsg) return;

    /* 1A: > 1024 simultaneous SortGetHandle handles */
    enum { N_HANDLES = 1050 };
    HANDLE *sh = (HANDLE *)calloc(N_HANDLES, sizeof(HANDLE));
    int ok_cnt = 0;
    for (int i = 0; i < N_HANDLES; i++) {
        sh[i] = fnSortGet(L"en-US", 0, NULL);
        if (sh[i]) ok_cnt++;
    }
    CHECK(ok_cnt == N_HANDLES, "SortGetHandle >1024: got %d/%d", ok_cnt, N_HANDLES);

    /* 1B: SortGetSearchKey with cchSrc=-1 and >65536-char string */
    if (sh[0]) {
        const size_t n = 70000;
        WCHAR *big = (WCHAR *)malloc((n + 1) * sizeof(WCHAR));
        for (size_t i = 0; i < n; i++) big[i] = L'a';
        big[n] = 0;
        int need = fnSortKey(sh[0], 0x00000400u /* LCMAP_SORTKEY */, big, -1, NULL, 0);
        CHECK(need > 0, "SortGetSearchKey(70000, -1) need=%d gle=%lu", need, GetLastError());
        free(big);
    }
    for (int i = 0; i < N_HANDLES; i++) {
        if (sh[i]) CHECK(fnSortClose(sh[i]), "SortCloseHandle[%d]", i);
    }
    free(sh);

    /* 1C: > 1024 simultaneous GetDefaultICUGroupingLetters handles + >4096-char cchSrc=-1 */
    HANDLE *gh = (HANDLE *)calloc(N_HANDLES, sizeof(HANDLE));
    ok_cnt = 0;
    for (int i = 0; i < N_HANDLES; i++) {
        gh[i] = fnGrpGet(L"en-US");
        if (gh[i]) ok_cnt++;
    }
    CHECK(ok_cnt == N_HANDLES, "GetDefaultICUGroupingLetters >1024: got %d/%d", ok_cnt, N_HANDLES);
    if (gh[0]) {
        const size_t n = 5000;
        WCHAR *s = (WCHAR *)malloc((n + 1) * sizeof(WCHAR));
        s[0] = L'A';
        for (size_t i = 1; i < n; i++) s[i] = L'b';
        s[n] = 0;
        WCHAR out[4] = { 0 };
        int r = fnGrpLetter(gh[0], s, -1, out, 4);
        CHECK(r == 2 && out[0] == L'A', "GetICUGroupingLetter(5000, -1) r=%d out=%u gle=%lu", r, (unsigned)out[0], GetLastError());
        free(s);
    }
    for (int i = 0; i < N_HANDLES; i++) {
        if (gh[i]) CHECK(fnGrpClose(gh[i]), "CloseDefaultICUGroupingLetters[%d]", i);
    }
    free(gh);

    /* 1D: u_formatMessage with >65536-char NUL-terminated pattern */
    {
        const size_t n = 70000;
        WCHAR *pat = (WCHAR *)malloc((n + 1) * sizeof(WCHAR));
        WCHAR *out = (WCHAR *)malloc((n + 16) * sizeof(WCHAR));
        for (size_t i = 0; i < n; i++) pat[i] = L'X';
        pat[n] = 0;
        int32_t status = 0;
        int32_t r = fnFmtMsg("en_US", pat, -1, out, (int32_t)(n + 16), &status);
        CHECK(status <= 0 && r == (int32_t)n, "u_formatMessage(70000, -1) r=%d status=%d", (int)r, (int)status);
        free(pat);
        free(out);
    }
}

/* ---- 2. Normaliz (normaliz.cpp) ---- */
static void test_normaliz(void)
{
    HMODULE hNorm = LoadLibraryA("normaliz.dll");
    HMODULE hNt = GetModuleHandleA("ntdll.dll");
    typedef int (WINAPI *pIdn)(DWORD, LPCWSTR, int, LPWSTR, int);
    typedef LONG (WINAPI *pRtlIdn)(DWORD, LPCWSTR, int, LPWSTR, int *);
    pIdn fnToAscii = (pIdn)(void *)GetProcAddress(hNorm, "IdnToAscii");
    pIdn fnToUni = (pIdn)(void *)GetProcAddress(hNorm, "IdnToUnicode");
    pIdn fnToPrep = (pIdn)(void *)GetProcAddress(hNorm, "IdnToNameprepUnicode");
    pRtlIdn fnRtlIdn = (pRtlIdn)(void *)GetProcAddress(hNt, "RtlIdnToAscii");
    CHECK(fnToAscii && fnToUni && fnToPrep && fnRtlIdn, "normaliz exports resolved");
    if (!fnToAscii || !fnToUni || !fnToPrep || !fnRtlIdn) return;

    /* 2A: Idn* with dstlen > 65536 */
    const int big_cap = 70000;
    WCHAR *dst = (WCHAR *)malloc((size_t)big_cap * sizeof(WCHAR));
    int r1 = fnToAscii(0, L"example.com", -1, dst, big_cap);
    CHECK(r1 == 12 && wcscmp(dst, L"example.com") == 0, "IdnToAscii dstlen=70000 r=%d gle=%lu", r1, GetLastError());
    int r2 = fnToUni(0, L"example.com", -1, dst, big_cap);
    CHECK(r2 == 12 && wcscmp(dst, L"example.com") == 0, "IdnToUnicode dstlen=70000 r=%d gle=%lu", r2, GetLastError());
    int r3 = fnToPrep(0, L"example.com", -1, dst, big_cap);
    CHECK(r3 == 12 && wcscmp(dst, L"example.com") == 0, "IdnToNameprepUnicode dstlen=70000 r=%d gle=%lu", r3, GetLastError());
    int rcap = big_cap;
    LONG st = fnRtlIdn(0, L"example.com", -1, dst, &rcap);
    CHECK(st == 0 && rcap == 12, "RtlIdnToAscii dstlen=70000 st=0x%lx rcap=%d", (unsigned long)st, rcap);
    free(dst);

    /* 2B: FoldStringW and FoldStringA with srclen > 1M ((1<<20) + 16) */
    const int n = (1 << 20) + 16;
    WCHAR *ws = (WCHAR *)malloc((size_t)(n + 1) * sizeof(WCHAR));
    WCHAR *wd = (WCHAR *)malloc((size_t)(n + 1) * sizeof(WCHAR));
    for (int i = 0; i < n; i++) ws[i] = L'A';
    ws[n] = 0;
    int fw = FoldStringW(MAP_FOLDDIGITS, ws, n, wd, n);
    CHECK(fw == n && wd[0] == L'A' && wd[n - 1] == L'A', "FoldStringW(1M+16) r=%d gle=%lu", fw, GetLastError());
    int fw_nul = FoldStringW(MAP_FOLDDIGITS, ws, -1, NULL, 0);
    CHECK(fw_nul == n + 1, "FoldStringW(1M+16, -1) r=%d gle=%lu", fw_nul, GetLastError());
    free(ws);
    free(wd);

    char *as = (char *)malloc((size_t)(n + 1));
    char *ad = (char *)malloc((size_t)(n + 1));
    memset(as, 'B', (size_t)n);
    as[n] = 0;
    int fa = FoldStringA(MAP_FOLDDIGITS, as, n, ad, n);
    CHECK(fa == n && ad[0] == 'B' && ad[n - 1] == 'B', "FoldStringA(1M+16) r=%d gle=%lu", fa, GetLastError());
    free(as);
    free(ad);
}

/* ---- 3. StdCtrls (stdctrls.cpp) ---- */
static void test_stdctrls(void)
{
    /* 3A: CommandLink BCM_SETNOTE > 65536 chars */
    HWND btn = CreateWindowExW(0, L"BUTTON", L"Cmd", 0x0000000E /* BS_COMMANDLINK */,
                               0, 0, 100, 30, NULL, NULL, NULL, NULL);
    CHECK(btn != NULL, "CreateWindowExW(BUTTON BS_COMMANDLINK)");
    if (btn) {
        const size_t n = 70000;
        WCHAR *note = (WCHAR *)malloc((n + 1) * sizeof(WCHAR));
        for (size_t i = 0; i < n; i++) note[i] = L'N';
        note[n] = 0;
        LRESULT sr = SendMessageW(btn, 0x1609 /* BCM_SETNOTE */, 0, (LPARAM)note);
        LRESULT gl = SendMessageW(btn, 0x160B /* BCM_GETNOTELENGTH */, 0, 0);
        CHECK(sr != 0 && gl == (LRESULT)n, "BCM_SETNOTE(70000) sr=%ld len=%ld", (long)sr, (long)gl);
        free(note);
        DestroyWindow(btn);
    }

    /* 3B: EDIT WM_SETTEXT > 16M chars */
    HWND ed = CreateWindowExW(0, L"EDIT", L"", ES_MULTILINE, 0, 0, 100, 30, NULL, NULL, NULL, NULL);
    CHECK(ed != NULL, "CreateWindowExW(EDIT)");
    if (ed) {
        SendMessageW(ed, 0x00C5 /* EM_SETLIMITTEXT */, 0, 0);
        const size_t n = (16u << 20) + 16u;
        WCHAR *txt = (WCHAR *)VirtualAlloc(NULL, (n + 1) * sizeof(WCHAR), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(txt != NULL, "VirtualAlloc edit text");
        if (txt) {
            for (size_t i = 0; i < n; i++) txt[i] = L'e';
            txt[n] = 0;
            SendMessageW(ed, WM_SETTEXT, 0, (LPARAM)txt);
            LRESULT len = SendMessageW(ed, WM_GETTEXTLENGTH, 0, 0);
            CHECK((size_t)len == n, "EDIT WM_SETTEXT(16M+16) got len=%ld", (long)len);
            VirtualFree(txt, 0, MEM_RELEASE);
        }
        DestroyWindow(ed);
    }
}

/* ---- 4. GDI Text (gdi_text.cpp) ---- */
static void test_gdi_text(void)
{
    HDC dc = CreateCompatibleDC(NULL);
    CHECK(dc != NULL, "CreateCompatibleDC");
    if (!dc) return;

    /* 4A: GetCharWidthI & GetCharABCWidthsI with n = 65537 (> 65536) */
    const UINT n = 65537;
    WORD *gis = (WORD *)calloc(n, sizeof(WORD));
    int *w = (int *)calloc(n, sizeof(int));
    ABC *abc = (ABC *)calloc(n, sizeof(ABC));
    BOOL bw = GetCharWidthI(dc, 0, n, gis, w);
    CHECK(bw != FALSE, "GetCharWidthI(65537) gle=%lu", GetLastError());
    BOOL ba = GetCharABCWidthsI(dc, 0, n, gis, abc);
    CHECK(ba != FALSE, "GetCharABCWidthsI(65537) gle=%lu", GetLastError());
    free(gis);
    free(w);
    free(abc);

    /* 4B: AddFontResourceExW with > 4096-char path sets ERROR_FILE_NOT_FOUND (not silent 0) */
    {
        const size_t plen = 5000;
        WCHAR *p = (WCHAR *)malloc((plen + 16) * sizeof(WCHAR));
        wcscpy(p, L"C:\\nonexistent\\");
        size_t pos = wcslen(p);
        while (pos < plen) p[pos++] = L'a';
        wcscpy(p + pos, L".ttf");
        SetLastError(0x1234);
        int r = AddFontResourceExW(p, FR_PRIVATE, NULL);
        DWORD gle = GetLastError();
        CHECK(r == 0 && gle == ERROR_FILE_NOT_FOUND, "AddFontResourceExW(5000) r=%d gle=%lu", r, gle);
        free(p);
    }

    /* 4C: GetTabbedTextExtentW with ntabs > 16M? Too big; test DrawTextW(n = 16M+16) or GetTextExtentPoint32W */
    {
        const int nch = (16 << 20) + 16;
        WCHAR *s = (WCHAR *)VirtualAlloc(NULL, (size_t)nch * sizeof(WCHAR), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(s != NULL, "VirtualAlloc gdi_text 16M+16");
        if (s) {
            for (int i = 0; i < nch; i++) s[i] = L'A';
            SIZE sz = { 0, 0 };
            BOOL ok = GetTextExtentPoint32W(dc, s, nch, &sz);
            CHECK(ok && sz.cx > 0 && sz.cy > 0, "GetTextExtentPoint32W(16M+16) ok=%d cx=%ld cy=%ld gle=%lu",
                  ok, (long)sz.cx, (long)sz.cy, GetLastError());
            VirtualFree(s, 0, MEM_RELEASE);
        }
    }

    /* 4C: GetGlyphIndicesW huge n probes before allocating and preserves LastError (R1 #2) */
    {
        WCHAR small_w[4] = L"AB";
        WORD gi_out[4] = { 0 };
        SetLastError(0x1234u);
        DWORD gn = GetGlyphIndicesW(dc, small_w, 0x7FFFFFFF, gi_out, 0);
        CHECK(gn == GDI_ERROR && GetLastError() == 0x1234u,
              "GetGlyphIndicesW(0x7FFFFFFF) gn=0x%lx gle=0x%lx", (unsigned long)gn, GetLastError());
    }

    DeleteDC(dc);
}

/* ---- 5. MLang (mlang.cpp) ---- */
static void test_mlang(void)
{
    HMODULE hMl = LoadLibraryA("mlang.dll");
    CHECK(hMl != NULL, "LoadLibrary(mlang.dll)");
    if (!hMl) return;
    typedef HRESULT (WINAPI *pMb2U)(DWORD *, DWORD, const char *, int *, WCHAR *, int *);
    typedef HRESULT (WINAPI *pU2Mb)(DWORD *, DWORD, const WCHAR *, int *, char *, int *);
    pMb2U fnMb2U = (pMb2U)(void *)GetProcAddress(hMl, "ConvertINetMultiByteToUnicode");
    pU2Mb fnU2Mb = (pU2Mb)(void *)GetProcAddress(hMl, "ConvertINetUnicodeToMultiByte");
    CHECK(fnMb2U && fnU2Mb, "mlang exports resolved");
    if (!fnMb2U || !fnU2Mb) return;

    /* 5A: > 64 MiB UTF-16LE bytes -> Unicode */
    const int nbytes = (64 << 20) + 32;
    char *src = (char *)VirtualAlloc(NULL, (size_t)nbytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(src != NULL, "VirtualAlloc mlang 64M+32");
    if (src) {
        DWORD mode = 0;
        int slen = nbytes, dlen = 0;
        HRESULT hr = fnMb2U(&mode, 1200 /* UTF-16LE */, src, &slen, NULL, &dlen);
        CHECK(hr == S_OK && dlen == nbytes / 2, "ConvertINetMultiByteToUnicode(64M+32) hr=0x%lx dlen=%d",
              (unsigned long)hr, dlen);

        /* 5B: > 32M WCHARs (> 64 MiB bytes) Unicode -> UTF-16LE */
        int wlen = nbytes / 2, obytes = 0;
        hr = fnU2Mb(&mode, 1200, (const WCHAR *)src, &wlen, NULL, &obytes);
        CHECK(hr == S_OK && obytes == nbytes, "ConvertINetUnicodeToMultiByte(32M+16) hr=0x%lx obytes=%d",
              (unsigned long)hr, obytes);
        VirtualFree(src, 0, MEM_RELEASE);
    }
}

/* ---- 6. Uniscribe (usp10.cpp) ---- */
typedef struct { WORD eScript : 10, fRTL : 1, fLayoutRTL : 1, fLinkBefore : 1, fLinkAfter : 1, fLogicalOrder : 1, fNoGlyphIndex : 1; WORD s; } SA_;
typedef struct { int iCharPos; SA_ a; } SI_;
typedef struct { WORD uJust : 4, fClusterStart : 1, fDiacritic : 1, fZeroWidth : 1, fReserved : 1, fShapeReserved : 8; } SVA_;

static void test_usp10(void)
{
    HMODULE hUsp = LoadLibraryA("usp10.dll");
    CHECK(hUsp != NULL, "LoadLibrary(usp10.dll)");
    if (!hUsp) return;
    typedef HRESULT (WINAPI *pScriptItemize)(const WCHAR *, int, int, const void *, const void *, SI_ *, int *);
    typedef HRESULT (WINAPI *pScriptLayout)(int, const BYTE *, int *, int *);
    typedef HRESULT (WINAPI *pScriptJustify)(const SVA_ *, const int *, int, int, int, int *);
    typedef HRESULT (WINAPI *pUspAlloc)(int, void **);
    typedef HRESULT (WINAPI *pUspFree)(void *);
    pScriptItemize fnItem = (pScriptItemize)(void *)GetProcAddress(hUsp, "ScriptItemize");
    pScriptLayout fnLayout = (pScriptLayout)(void *)GetProcAddress(hUsp, "ScriptLayout");
    pScriptJustify fnJust = (pScriptJustify)(void *)GetProcAddress(hUsp, "ScriptJustify");
    pUspAlloc fnAllocC = (pUspAlloc)(void *)GetProcAddress(hUsp, "UspAllocCache");
    pUspAlloc fnAllocT = (pUspAlloc)(void *)GetProcAddress(hUsp, "UspAllocTemp");
    pUspFree fnFree = (pUspFree)(void *)GetProcAddress(hUsp, "UspFreeMem");
    CHECK(fnItem && fnLayout && fnJust && fnAllocC && fnAllocT && fnFree, "usp10 exports resolved");
    if (!fnItem || !fnLayout || !fnJust || !fnAllocC || !fnAllocT || !fnFree) return;

    const int n = (1 << 20) + 16;
    /* 6A: ScriptItemize > 1M chars */
    WCHAR *ws = (WCHAR *)malloc((size_t)n * sizeof(WCHAR));
    for (int i = 0; i < n; i++) ws[i] = L'a';
    SI_ items[4];
    int cnt = 0;
    HRESULT hr = fnItem(ws, n, 4, NULL, NULL, items, &cnt);
    CHECK(hr == S_OK && cnt == 1 && items[1].iCharPos == n, "ScriptItemize(1M+16) hr=0x%lx cnt=%d", (unsigned long)hr, cnt);
    free(ws);

    /* 6B: ScriptLayout > 1M runs */
    BYTE *lv = (BYTE *)calloc((size_t)n, 1);
    int *v2l = (int *)malloc((size_t)n * sizeof(int));
    hr = fnLayout(n, lv, v2l, NULL);
    CHECK(hr == S_OK && v2l[0] == 0 && v2l[n - 1] == n - 1, "ScriptLayout(1M+16) hr=0x%lx", (unsigned long)hr);
    free(lv);
    free(v2l);

    /* 6C: ScriptJustify > 1M glyphs */
    SVA_ *va = (SVA_ *)calloc((size_t)n, sizeof(SVA_));
    int *adv = (int *)calloc((size_t)n, sizeof(int));
    int *jdx = (int *)calloc((size_t)n, sizeof(int));
    for (int i = 0; i < n; i++) { va[i].uJust = 2; adv[i] = 1; }
    hr = fnJust(va, adv, n, n, 0, jdx);
    CHECK(hr == S_OK && jdx[n - 1] == 1, "ScriptJustify(1M+16) hr=0x%lx", (unsigned long)hr);
    free(va);
    free(adv);
    free(jdx);

    /* 6D: UspAllocCache & UspAllocTemp > 64 MiB */
    void *p1 = NULL, *p2 = NULL;
    hr = fnAllocC((64 << 20) + 4096, &p1);
    CHECK(hr == S_OK && p1 != NULL, "UspAllocCache(64M+4K) hr=0x%lx", (unsigned long)hr);
    if (p1) CHECK(fnFree(p1) == S_OK, "UspFreeMem(cache)");
    hr = fnAllocT((64 << 20) + 4096, &p2);
    CHECK(hr == S_OK && p2 != NULL, "UspAllocTemp(64M+4K) hr=0x%lx", (unsigned long)hr);
    if (p2) CHECK(fnFree(p2) == S_OK, "UspFreeMem(temp)");
}

/* ---- 7. DirWatch (dirwatch.cpp) ---- */
static void rm_tree_w(const WCHAR *root)
{
    WCHAR pat[MAX_PATH * 4];
    swprintf(pat, sizeof(pat) / sizeof(pat[0]), L"%ls\\*", root);
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW(pat, &fd);
    if (h != INVALID_HANDLE_VALUE) {
        do {
            if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
            WCHAR sub[MAX_PATH * 4];
            swprintf(sub, sizeof(sub) / sizeof(sub[0]), L"%ls\\%ls", root, fd.cFileName);
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) rm_tree_w(sub);
            else DeleteFileW(sub);
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }
    RemoveDirectoryW(root);
}

static void test_dirwatch(void)
{
    WCHAR tmp[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    WCHAR root[MAX_PATH * 2];
    swprintf(root, sizeof(root) / sizeof(root[0]), L"%lsdw_alim_%lu", tmp, GetCurrentProcessId());
    CreateDirectoryW(root, NULL);

    /* Create 8,250 subdirs (> 8192 MAX_SUBDIRS) plus a 68-level deep chain (> 64 depth) */
    WCHAR path[MAX_PATH * 4];
    for (int g = 0; g < 83; g++) {
        swprintf(path, sizeof(path) / sizeof(path[0]), L"%ls\\g%02d", root, g);
        CreateDirectoryW(path, NULL);
        for (int i = 0; i < 100; i++) {
            swprintf(path, sizeof(path) / sizeof(path[0]), L"%ls\\g%02d\\d%02d", root, g, i);
            CreateDirectoryW(path, NULL);
        }
    }
    /* Deep chain: 68 levels below root */
    WCHAR deep[MAX_PATH * 4];
    wcscpy(deep, root);
    for (int d = 0; d < 68; d++) {
        wcscat(deep, L"\\x");
        CreateDirectoryW(deep, NULL);
    }

    HANDLE hDir = CreateFileW(root, FILE_LIST_DIRECTORY, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                              NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED, NULL);
    CHECK(hDir != INVALID_HANDLE_VALUE, "CreateFileW(dirwatch root)");
    if (hDir != INVALID_HANDLE_VALUE) {
        BYTE buf[4096];
        OVERLAPPED ov;
        memset(&ov, 0, sizeof(ov));
        ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        DWORD br = 0;
        BOOL ok = ReadDirectoryChangesW(hDir, buf, sizeof(buf), TRUE, FILE_NOTIFY_CHANGE_FILE_NAME, &br, &ov, NULL);
        CHECK(ok || GetLastError() == ERROR_IO_PENDING, "ReadDirectoryChangesW start");

        /* Create file in subdir #8299 (past old 8192 cap) -> must deliver immediately via inotify */
        swprintf(path, sizeof(path) / sizeof(path[0]), L"%ls\\g82\\d99\\ping.txt", root);
        HANDLE hf = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);
        DWORD w = WaitForSingleObject(ov.hEvent, 400);
        DWORD got_bytes = 0;
        BOOL ov_ok = (w == WAIT_OBJECT_0) && GetOverlappedResult(hDir, &ov, &got_bytes, FALSE);
        CHECK(ov_ok && got_bytes > 0, "dirwatch >8192 subdir event delivered immediately (wait=%lu bytes=%lu)", w, got_bytes);

        /* Re-arm and create file at depth 68 (past old depth 64 cap) */
        ResetEvent(ov.hEvent);
        ok = ReadDirectoryChangesW(hDir, buf, sizeof(buf), TRUE, FILE_NOTIFY_CHANGE_FILE_NAME, &br, &ov, NULL);
        CHECK(ok || GetLastError() == ERROR_IO_PENDING, "ReadDirectoryChangesW re-arm");
        WCHAR dfile[MAX_PATH * 4];
        swprintf(dfile, sizeof(dfile) / sizeof(dfile[0]), L"%ls\\deep.txt", deep);
        hf = CreateFileW(dfile, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);
        w = WaitForSingleObject(ov.hEvent, 400);
        got_bytes = 0;
        ov_ok = (w == WAIT_OBJECT_0) && GetOverlappedResult(hDir, &ov, &got_bytes, FALSE);
        CHECK(ov_ok && got_bytes > 0, "dirwatch depth-68 subdir event delivered immediately (wait=%lu bytes=%lu)", w, got_bytes);

        CancelIo(hDir);
        CloseHandle(ov.hEvent);
        CloseHandle(hDir);
    }

    rm_tree_w(root);
}

/* ---- 8. nvcuda (nvcuda.cpp) ---- */
static void test_nvcuda(void)
{
    HMODULE hCu = LoadLibraryA("nvcuda.dll");
    CHECK(hCu != NULL, "LoadLibrary(nvcuda.dll)");
    if (!hCu) return;
    typedef int (WINAPI *pGetProcV2)(const char *, void **, int, unsigned long long, int *);
    typedef int (WINAPI *pModGetFn)(void **, void *, const char *);
    typedef int (WINAPI *pModGetGlob)(void *, size_t *, void *, const char *);
    typedef int (WINAPI *pModLoadEx)(void **, const void *, unsigned int, int *, void **);
    pGetProcV2 fnProc = (pGetProcV2)(void *)GetProcAddress(hCu, "cuGetProcAddress_v2");
    pModGetFn fnModFn = (pModGetFn)(void *)GetProcAddress(hCu, "cuModuleGetFunction");
    pModGetGlob fnModGl = (pModGetGlob)(void *)GetProcAddress(hCu, "cuModuleGetGlobal_v2");
    pModLoadEx fnModEx = (pModLoadEx)(void *)GetProcAddress(hCu, "cuModuleLoadDataEx");
    CHECK(fnProc && fnModFn && fnModGl && fnModEx, "nvcuda exports resolved");
    if (!fnProc || !fnModFn || !fnModGl || !fnModEx) return;

    /* 8A: cuGetProcAddress_v2 with 300-char symbol (> 256) -> CUDA_SUCCESS + NOT_FOUND (not INVALID_VALUE) */
    char sym300[301];
    memset(sym300, 'k', 300);
    sym300[300] = 0;
    void *pfn = NULL;
    int sym_st = -1;
    int r = fnProc(sym300, &pfn, 12000, 0, &sym_st);
    CHECK(r == 0 && sym_st == 1 /* CU_GET_PROC_ADDRESS_SYMBOL_NOT_FOUND */,
          "cuGetProcAddress_v2(300 chars) r=%d status=%d", r, sym_st);

    /* 8B: cuModuleGetFunction & cuModuleGetGlobal_v2 with 5000-char name (> 4096) and NULL hmod -> INVALID_HANDLE (400), not INVALID_VALUE (1) */
    char sym5k[5001];
    memset(sym5k, 'f', 5000);
    sym5k[5000] = 0;
    void *hf = NULL;
    r = fnModFn(&hf, NULL, sym5k);
    CHECK(r == 400 /* CUDA_ERROR_INVALID_HANDLE */, "cuModuleGetFunction(5000 chars) r=%d", r);
    unsigned long long dptr = 0;
    size_t gsz = 0;
    r = fnModGl(&dptr, &gsz, NULL, sym5k);
    CHECK(r == 400 /* CUDA_ERROR_INVALID_HANDLE */, "cuModuleGetGlobal_v2(5000 chars) r=%d", r);

    /* 8C: cuModuleLoadDataEx with numOptions = 1025 (> 1024) */
    int opts[1025];
    void *vals[1025];
    for (int i = 0; i < 1025; i++) { opts[i] = 2 /* CU_JIT_WALL_TIME */; vals[i] = NULL; }
    void *mod = NULL;
    DWORD fake_img = 0x464C457Fu;
    r = fnModEx(&mod, &fake_img, 1025, opts, vals);
    CHECK(r != 1 /* CUDA_ERROR_INVALID_VALUE */, "cuModuleLoadDataEx(1025 opts) r=%d", r);
}

/* ---- 9. ETW & WMI blocks (etw.cpp) ---- */
static LONG g_etw_ev_count = 0;
static void WINAPI etw_ev_cb(PEVENT_RECORD rec)
{
    (void)rec;
    InterlockedIncrement(&g_etw_ev_count);
}

static void test_etw(void)
{
    /* 9A: > 64 simultaneous OpenTraceW consumers + > 4096 buffered events
     * (Note: EventRegister's 2048 per-process cap is a genuine Win11 limit, pinned by tests/etw.c:88.) */
    struct {
        EVENT_TRACE_PROPERTIES p;
        WCHAR name[64];
    } props;
    memset(&props, 0, sizeof(props));
    props.p.Wnode.BufferSize = sizeof(props);
    props.p.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
    props.p.LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
    props.p.LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);
    WCHAR sess_name[64];
    swprintf(sess_name, 64, L"AlimEtwSess_%lu", GetCurrentProcessId());
    TRACEHANDLE sh = 0;
    ULONG rc = StartTraceW(&sh, sess_name, &props.p);
    CHECK(rc == ERROR_SUCCESS && sh != 0, "StartTraceW rc=%lu", rc);
    if (rc == ERROR_SUCCESS) {
        enum { N_CONS = 70 };
        TRACEHANDLE chs[N_CONS];
        int ok_c = 0;
        for (int i = 0; i < N_CONS; i++) {
            EVENT_TRACE_LOGFILEW lf;
            memset(&lf, 0, sizeof(lf));
            lf.LoggerName = sess_name;
            lf.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
            lf.EventRecordCallback = etw_ev_cb;
            chs[i] = OpenTraceW(&lf);
            if (chs[i] != INVALID_PROCESSTRACE_HANDLE) ok_c++;
        }
        CHECK(ok_c == N_CONS, "OpenTraceW >64: got %d/%d", ok_c, N_CONS);
        for (int i = 1; i < N_CONS; i++) {
            if (chs[i] != INVALID_PROCESSTRACE_HANDLE) CloseTrace(chs[i]);
        }

        /* Write 5,000 events (> 4096 MAX_BUFFERED_EVENTS), stop session, process on consumer 0 */
        GUID pg = { 0x1440BEEFu, 0xABCD, 0x4321, { 9, 8, 7, 6, 5, 4, 3, 2 } };
        REGHANDLE rh = 0;
        CHECK(EventRegister(&pg, NULL, NULL, &rh) == ERROR_SUCCESS, "EventRegister for burst");
        CHECK(EnableTraceEx2(sh, &pg, EVENT_CONTROL_CODE_ENABLE_PROVIDER, TRACE_LEVEL_VERBOSE, 0, 0, 0, NULL) == ERROR_SUCCESS,
              "EnableTraceEx2");
        for (int i = 0; i < 5000; i++) {
            EventWriteString(rh, TRACE_LEVEL_INFORMATION, 0, L"hi");
        }
        memset(&props, 0, sizeof(props));
        props.p.Wnode.BufferSize = sizeof(props);
        props.p.LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);
        rc = StopTraceW(sh, NULL, &props.p);
        CHECK(rc == ERROR_SUCCESS && props.p.EventsLost == 0, "StopTraceW rc=%lu EventsLost=%lu", rc, props.p.EventsLost);
        g_etw_ev_count = 0;
        if (chs[0] != INVALID_PROCESSTRACE_HANDLE) {
            rc = ProcessTrace(&chs[0], 1, NULL, NULL);
            CHECK(rc == ERROR_SUCCESS && g_etw_ev_count == 5000, "ProcessTrace(5000) rc=%lu got=%ld", rc, g_etw_ev_count);
            CloseTrace(chs[0]);
        }
        EventUnregister(rh);
    }

    /* 9C: > 512 simultaneous WmiOpenBlock handles */
    HMODULE hAdv = GetModuleHandleA("advapi32.dll");
    typedef ULONG (WINAPI *pWmiOpen)(GUID *, ULONG, HANDLE *);
    typedef ULONG (WINAPI *pWmiClose)(HANDLE);
    pWmiOpen fnWmiOpen = (pWmiOpen)(void *)GetProcAddress(hAdv, "WmiOpenBlock");
    pWmiClose fnWmiClose = (pWmiClose)(void *)GetProcAddress(hAdv, "WmiCloseBlock");
    CHECK(fnWmiOpen && fnWmiClose, "WmiOpenBlock/WmiCloseBlock resolved");
    if (fnWmiOpen && fnWmiClose) {
        enum { N_WMI = 520 };
        HANDLE wh[N_WMI];
        memset(wh, 0, sizeof(wh));
        GUID g = { 0x11223344u, 0x5566, 0x7788, { 1, 1, 2, 2, 3, 3, 4, 4 } };
        int ok_w = 0;
        for (int i = 0; i < N_WMI; i++) {
            if (fnWmiOpen(&g, 0, &wh[i]) == ERROR_SUCCESS && wh[i]) ok_w++;
        }
        CHECK(ok_w == N_WMI, "WmiOpenBlock >512: got %d/%d", ok_w, N_WMI);
        for (int i = 0; i < N_WMI; i++) {
            if (wh[i]) CHECK(fnWmiClose(wh[i]) == ERROR_SUCCESS, "WmiCloseBlock[%d]", i);
        }
    }

    /* 9D: NtTraceControl WMI_LOGGER_INFORMATION LogFileName > 4096 bytes (R1 #5) */
    {
        HMODULE hNtdll = GetModuleHandleA("ntdll.dll");
        typedef LONG (WINAPI *pNtTraceControl)(ULONG, PVOID, ULONG, PVOID, ULONG, PULONG);
        pNtTraceControl fnNtc = (pNtTraceControl)(void *)GetProcAddress(hNtdll, "NtTraceControl");
        CHECK(fnNtc != NULL, "NtTraceControl resolved");
        if (fnNtc) {
            typedef struct {
                ULONG BufferSize; ULONG ProviderId; ULONG64 HistoricalContext;
                LARGE_INTEGER TimeStamp; GUID Guid; ULONG ClientContext; ULONG Flags;
            } WNODE_HDR_;
            typedef struct { USHORT Length; USHORT MaximumLength; ULONG Pad; ULONG64 Buffer64; } USTR64_;
            typedef struct {
                WNODE_HDR_ Wnode;
                ULONG BufferSize, MinimumBuffers, MaximumBuffers, MaximumFileSize;
                ULONG LogFileMode, FlushTimer, EnableFlags;
                LONG AgeLimit;
                ULONG Wow, Pad0;
                ULONG64 LogFileHandle64;
                ULONG NumberOfBuffers, FreeBuffers, EventsLost, BuffersWritten, LogBuffersLost, RealTimeBuffersLost;
                ULONG64 LoggerThreadId64;
                USTR64_ LogFileName;
                USTR64_ LoggerName;
            } WLI_;
            WLI_ wli;
            memset(&wli, 0, sizeof(wli));
            wli.Wnode.BufferSize = sizeof(wli);
            wli.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
            WCHAR long_log[2101];
            for (int i = 0; i < 2100; i++) long_log[i] = L'L';
            long_log[2100] = 0;
            WCHAR no_sess[] = L"AlimNoSuchWliSess";
            wli.LogFileName.Length = 4200;
            wli.LogFileName.MaximumLength = 4202;
            wli.LogFileName.Buffer64 = (ULONG64)(uintptr_t)long_log;
            wli.LoggerName.Length = (USHORT)(wcslen(no_sess) * sizeof(WCHAR));
            wli.LoggerName.MaximumLength = (USHORT)(wli.LoggerName.Length + 2);
            wli.LoggerName.Buffer64 = (ULONG64)(uintptr_t)no_sess;
            ULONG ret_len = 0;
            LONG st = fnNtc(3 /* EtwQueryLoggerCode */, &wli, sizeof(wli), &wli, sizeof(wli), &ret_len);
            CHECK((ULONG)st == 0xC0000296u /* STATUS_WMI_INSTANCE_NOT_FOUND */,
                  "NtTraceControl(LogFileName 4200B) st=0x%08lx", (unsigned long)st);
        }
    }
}

/* ---- 10. PDH (pdh.cpp) ---- */
static void test_pdh(void)
{
    HMODULE hPdh = LoadLibraryA("pdh.dll");
    CHECK(hPdh != NULL, "LoadLibrary(pdh.dll)");
    if (!hPdh) return;
    typedef LONG (WINAPI *pPlaCreate)(LPCWSTR, LPCWSTR, void *);
    typedef LONG (WINAPI *pPlaDelete)(LPCWSTR, LPCWSTR);
    typedef LONG (WINAPI *pPlaAddItem)(LPCWSTR, LPCWSTR, DWORD, void *);
    typedef LONG (WINAPI *pPlaRemAll)(LPCWSTR, LPCWSTR);
    pPlaCreate fnCreate = (pPlaCreate)(void *)GetProcAddress(hPdh, "PdhPlaCreateW");
    pPlaDelete fnDelete = (pPlaDelete)(void *)GetProcAddress(hPdh, "PdhPlaDeleteW");
    pPlaAddItem fnAdd = (pPlaAddItem)(void *)GetProcAddress(hPdh, "PdhPlaAddItemW");
    pPlaRemAll fnRemAll = (pPlaRemAll)(void *)GetProcAddress(hPdh, "PdhPlaRemoveAllItemsW");
    CHECK(fnCreate && fnDelete && fnAdd && fnRemAll, "pdh PLA exports resolved");
    if (!fnCreate || !fnDelete || !fnAdd || !fnRemAll) return;

    /* 10A: > 1024 PLA collections */
    enum { N_COL = 1030 };
    int ok_c = 0;
    WCHAR nm[64];
    for (int i = 0; i < N_COL; i++) {
        swprintf(nm, 64, L"alim_col_%d", i);
        if (fnCreate(nm, NULL, NULL) == 0) ok_c++;
    }
    CHECK(ok_c == N_COL, "PdhPlaCreateW >1024: got %d/%d", ok_c, N_COL);

    /* 10B: > 4096 PLA items + > 4096-char item string */
    int ok_it = 0;
    for (int i = 0; i < 4100; i++) {
        WCHAR item[64];
        swprintf(item, 64, L"\\Processor(_Total)\\%% Processor Time #%d", i);
        if (fnAdd(L"alim_col_0", NULL, 1, item) == 0) ok_it++;
    }
    CHECK(ok_it == 4100, "PdhPlaAddItemW >4096: got %d/4100", ok_it);

    WCHAR *long_item = (WCHAR *)malloc(5010 * sizeof(WCHAR));
    for (int i = 0; i < 5000; i++) long_item[i] = L'x';
    long_item[5000] = 0;
    LONG lr = fnAdd(L"alim_col_0", NULL, 1, long_item);
    CHECK(lr == 0, "PdhPlaAddItemW(5000-char item) rc=0x%lx", (unsigned long)lr);
    free(long_item);

    /* 10C: PdhPlaSetItemListW > 4096 entries & PdhiPlaFormatBlanksW > 4096 + unterminated guard (R1 #4) */
    typedef LONG (WINAPI *pPlaSetList)(LPCWSTR, LPCWSTR, void *);
    typedef LONG (WINAPI *pPlaFmtBlanksW)(LPCWSTR, LPWSTR);
    pPlaSetList fnSetList = (pPlaSetList)(void *)GetProcAddress(hPdh, "PdhPlaSetItemListW");
    pPlaFmtBlanksW fnFmtBlanksW = (pPlaFmtBlanksW)(void *)GetProcAddress(hPdh, "PdhiPlaFormatBlanksW");
    CHECK(fnSetList && fnFmtBlanksW, "PdhPlaSetItemListW/PdhiPlaFormatBlanksW resolved");
    if (fnSetList) {
        size_t list_sz = sizeof(void *) + 4097u * sizeof(void *);
        void *list_buf = calloc(1, list_sz);
        if (list_buf) {
            *(DWORD *)list_buf = 4097u;
            LONG slr = fnSetList(L"alim_col_0", NULL, list_buf);
            CHECK(slr == 0, "PdhPlaSetItemListW(4097) rc=0x%lx", (unsigned long)slr);
            free(list_buf);
        }
    }
    if (fnFmtBlanksW) {
        WCHAR *fb = (WCHAR *)malloc(5010 * sizeof(WCHAR));
        if (fb) {
            fb[0] = L' '; fb[1] = L'\t';
            for (int i = 0; i < 5000; i++) fb[2 + i] = L'Q';
            fb[5002] = L' '; fb[5003] = 0;
            LONG fr = fnFmtBlanksW(NULL, fb);
            CHECK(fr == 0 && wcslen(fb) == 5000 && fb[0] == L'Q' && fb[4999] == L'Q',
                  "PdhiPlaFormatBlanksW(5000) rc=0x%lx len=%lu", (unsigned long)fr, (unsigned long)wcslen(fb));
            free(fb);
        }
        BYTE *pg = (BYTE *)VirtualAlloc(NULL, 0x2000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        if (pg) {
            DWORD oldp = 0;
            VirtualProtect(pg + 0x1000, 0x1000, PAGE_NOACCESS, &oldp);
            WCHAR *unterm = (WCHAR *)(pg + 0x1000 - 16);
            for (int i = 0; i < 8; i++) unterm[i] = L'A';
            LONG ur = fnFmtBlanksW(NULL, unterm);
            CHECK((ULONG)ur == 0xC0000BBDu /* PDH_INVALID_ARGUMENT */,
                  "PdhiPlaFormatBlanksW(unterminated) rc=0x%lx", (unsigned long)ur);
            VirtualFree(pg, 0, MEM_RELEASE);
        }
    }

    fnRemAll(L"alim_col_0", NULL);
    for (int i = 0; i < N_COL; i++) {
        swprintf(nm, 64, L"alim_col_%d", i);
        fnDelete(nm, NULL);
    }
}

int main(void)
{
    test_icu();
    test_normaliz();
    test_stdctrls();
    test_gdi_text();
    test_mlang();
    test_usp10();
    test_dirwatch();
    test_nvcuda();
    test_etw();
    test_pdh();

    if (g_fail) {
        fprintf(stderr, "TEST_ALIM_TXTTBL_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_ALIM_TXTTBL_1440 OK\n");
    return 0;
}
