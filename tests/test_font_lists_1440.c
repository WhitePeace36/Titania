/* Wave 1440: the list of installed fonts, East Asian font names, line breaks of East Asian text and bad pointers in text calls.
 *
 * "enum", "charset": the first enumeration read every font under the GDI lock, and other threads' GDI calls waited for all of
 * them (AddFontResourceEx: for one). The runtime calls the hook before it opens a font file; another thread's GDI calls must
 * come through then. "cache": the next process takes what it needs of a font from the prefix's cache file, whatever happened
 * to the fonts and to the file in between. "names", "drawtext", "pointers": recorded on Windows 11 10.0.26100 (win-26100-q1440:
 * sweep112, 144, 170, 212) where a check says so, else inferred.
 *
 * Without arguments all of it; with arguments only the named parts. The parts with fonts run in child processes. The host's
 * fonts are copies of Arial with other names, written to the empty folder "fonts" that run_tests.sh makes, and Titania's own;
 * the prefix (TITANIA_PREFIX, next to that folder) belongs to this test alone. */
#define UNICODE
#define _UNICODE
#define COBJMACROS
#include <initguid.h>
#include <windows.h>
#include <dwrite_3.h>
#include <gdiplus.h>
#include <setjmp.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static volatile LONG fails;
#define CHECK(c) do { if (!(c)) { if (InterlockedIncrement(&fails) <= 60) printf("FAIL line %d: %s (last error %lu)\n", __LINE__, #c, GetLastError()); } } while (0)
#define EQ(a, b) do { long long a_ = (long long)(a), b_ = (long long)(b); if (a_ != b_ && InterlockedIncrement(&fails) <= 60) \
    printf("FAIL line %d: %s: %lld, not %lld\n", __LINE__, #a, a_, b_); } while (0)
#define KEPT 0xdead
#define ANSWER(value, error, e) do { SetLastError(KEPT); long long got_ = (long long)(e); DWORD le_ = GetLastError(); \
    if ((got_ != (long long)(value) || le_ != (DWORD)(error)) && InterlockedIncrement(&fails) <= 60) \
        printf("FAIL line %d: %s: %lld/%lu, not %lld/%lu\n", __LINE__, #e, got_, le_, (long long)(value), (DWORD)(error)); } while (0)
static jmp_buf jb;
static volatile DWORD armed;
static LONG CALLBACK veh(EXCEPTION_POINTERS *e)
{
    if (e->ExceptionRecord->ExceptionCode != EXCEPTION_ACCESS_VIOLATION || armed != GetCurrentThreadId()) return EXCEPTION_CONTINUE_SEARCH;
    armed = 0;
    longjmp(jb, 1);
}
#define RAISES(e) do { volatile int hit = 0; if (!setjmp(jb)) { armed = GetCurrentThreadId(); (void)(e); armed = 0; } else hit = 1; \
    if (!hit && InterlockedIncrement(&fails) <= 60) printf("FAIL line %d: %s raises no access violation\n", __LINE__, #e); } while (0)

static HDC dib_dc(int w, int h, DWORD **px)
{
    BITMAPINFO bi = { { sizeof(BITMAPINFOHEADER), w, -h, 1, 32, BI_RGB } };
    HDC dc = CreateCompatibleDC(NULL);
    HBITMAP b = CreateDIBSection(dc, &bi, DIB_RGB_COLORS, (void **)px, NULL, 0);
    CHECK(dc && b && SelectObject(dc, b));
    return dc;
}
static HFONT face_font(const WCHAR *face, BYTE charset) { return CreateFontW(-24, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, charset, 0, 0, 0, 0, face); }

/* ------------------------------------------------------------------ fonts made from Arial */
static WORD be16(const BYTE *p) { return (WORD)(p[0] << 8 | p[1]); }
static DWORD be32(const BYTE *p) { return (DWORD)be16(p) << 16 | be16(p + 2); }
static void put16(BYTE *p, unsigned v) { p[0] = (BYTE)(v >> 8); p[1] = (BYTE)v; }
static void put32(BYTE *p, DWORD v) { put16(p, v >> 16); put16(p + 2, v & 0xFFFF); }
static BYTE *arial; static DWORD arial_size;
static char dir[MAX_PATH], cache_file[MAX_PATH];   /* dir: with fonts\ */
static BYTE *table_entry(BYTE *f, const char *tag)
{
    for (int i = 0; i < be16(f + 4); i++) if (!memcmp(f + 12 + 16 * i, tag, 4)) return f + 12 + 16 * i;
    return NULL;
}
static int cell_height(void) { BYTE *os2 = arial + be32(table_entry(arial, "OS/2") + 8); return be16(os2 + 74) + be16(os2 + 76); }
/* dir\file: Arial with these names, its ascent 'higher' units more; the size does not depend on that */
struct name { WORD lang, id; const WCHAR *s; };
static void font_named(const char *file, const struct name *rec, int k, int higher)
{
    BYTE *f = calloc(1, arial_size + 1024), *n = f + arial_size;
    memcpy(f, arial, arial_size);
    DWORD at = 0;
    put16(n + 2, k); put16(n + 4, 6 + 12 * k);
    for (int i = 0; i < k; i++) {
        BYTE *r = n + 6 + 12 * i; int len = lstrlenW(rec[i].s);
        put16(r, 3); put16(r + 2, 1); put16(r + 4, rec[i].lang); put16(r + 6, rec[i].id); put16(r + 8, len * 2); put16(r + 10, at);
        for (int c = 0; c < len; c++, at += 2) put16(n + 6 + 12 * k + at, rec[i].s[c]);
    }
    BYTE *e = table_entry(f, "name"), *os2 = f + be32(table_entry(f, "OS/2") + 8);
    put32(e + 8, arial_size); put32(e + 12, 6 + 12 * k + at);
    put16(os2 + 74, be16(os2 + 74) + higher);
    char path[MAX_PATH + 32]; DWORD done = 0;
    snprintf(path, sizeof path, "\\\\?\\%s\\%s", dir, file);
    HANDLE h = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE && WriteFile(h, f, arial_size + 1024, &done, NULL) && done == arial_size + 1024);
    CloseHandle(h);
    free(f);
    /* fontconfig looks at a folder again when the seconds of its time have changed */
    static ULONGLONG t;
    FILETIME ft;
    if (!t) { GetSystemTimeAsFileTime(&ft); t = (ULONGLONG)ft.dwHighDateTime << 32 | ft.dwLowDateTime; }
    t -= 100 * 10000000ULL; ft.dwHighDateTime = (DWORD)(t >> 32); ft.dwLowDateTime = (DWORD)t;
    snprintf(path, sizeof path, "%s\\fonts", dir);
    h = CreateFileA(path, FILE_WRITE_ATTRIBUTES, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    CHECK(h != INVALID_HANDLE_VALUE && SetFileTime(h, NULL, NULL, &ft));
    CloseHandle(h);
}
/* as "english" and/or "own" (its name in the language lang) */
static void font(const char *file, const WCHAR *english, WORD lang, const WCHAR *own, int higher)
{
    struct name rec[6]; int k = 0;
    if (english) { rec[k++] = (struct name){ 0x409, 1, english }; rec[k++] = (struct name){ 0x409, 2, L"Regular" }; rec[k++] = (struct name){ 0x409, 4, english }; }
    if (own) { rec[k++] = (struct name){ lang, 1, own }; rec[k++] = (struct name){ lang, 2, L"Regular" }; rec[k++] = (struct name){ lang, 4, own }; }
    font_named(file, rec, k, higher);
}
static void fonts_dir(void)
{
    char prefix[MAX_PATH] = "";
    if (dir[0]) return;
    CHECK(GetEnvironmentVariableA("TITANIA_PREFIX", prefix, sizeof prefix) && strrchr(prefix, '/'));
    snprintf(cache_file, sizeof cache_file, "Z:%s/.titania-cache/fonts", prefix);
    *strrchr(prefix, '/') = 0;
    snprintf(dir, sizeof dir, "Z:%s", prefix);
    for (char *c = dir; *c; c++) if (*c == '/') *c = '\\';
    HDC dc = CreateCompatibleDC(NULL); HFONT f = face_font(L"Arial", DEFAULT_CHARSET); SelectObject(dc, f);
    arial_size = GetFontData(dc, 0, 0, NULL, 0);
    CHECK(arial_size != GDI_ERROR && (arial = malloc((arial_size + 3) & ~3u)) && GetFontData(dc, 0, 0, arial, arial_size) == arial_size);
    arial_size = (arial_size + 3) & ~3u;
    DeleteDC(dc); DeleteObject(f);
}
/* ------------------------------------------------------------------ child processes */
#define FAILED_CHILD 0x10000
static HANDLE start(const char *fmt, ...)
{
    char self[MAX_PATH], cmd[1024]; va_list ap;
    GetModuleFileNameA(NULL, self, sizeof self);
    int n = snprintf(cmd, sizeof cmd, "\"%s\" ", self);
    va_start(ap, fmt); vsnprintf(cmd + n, sizeof cmd - (size_t)n, fmt, ap); va_end(ap);
    STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi;
    fflush(stdout);
    if (!CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi)) { CHECK(!"CreateProcess"); return NULL; }
    CloseHandle(pi.hThread);
    return pi.hProcess;
}
static DWORD finish(HANDLE p)
{
    DWORD code = FAILED_CHILD;
    CHECK(WaitForSingleObject(p, 30000) == WAIT_OBJECT_0 && GetExitCodeProcess(p, &code) && code < FAILED_CHILD);
    CloseHandle(p);
    return code;
}
static BOOL (WINAPI *read_hook)(void (WINAPI *)(void));
static volatile LONG reads;
static void WINAPI count_read(void) { InterlockedIncrement(&reads); }
static struct listed { WCHAR name[32]; int height; } list[4096];
static int listed;
static int CALLBACK on_font(const LOGFONTW *lf, const TEXTMETRICW *tm, DWORD type, LPARAM l)
{
    if (listed < 4096 && !(type & RASTER_FONTTYPE)) { lstrcpyW(list[listed].name, lf->lfFaceName); list[listed++].height = (int)((const NEWTEXTMETRICW *)tm)->ntmCellHeight; }
    return 1;
}
static int enumerate(const WCHAR *face)
{
    LOGFONTW lf = { 0 }; lf.lfCharSet = DEFAULT_CHARSET;
    if (face) lstrcpyW(lf.lfFaceName, face);
    HDC dc = CreateCompatibleDC(NULL);
    listed = 0;
    EnumFontFamiliesExW(dc, &lf, on_font, 0, 0);
    DeleteDC(dc);
    return listed;
}
static int height_of(const WCHAR *name)   /* the cell height listed for a family; -1: it is not in the list */
{
    for (int i = 0; i < listed; i++) if (!lstrcmpW(list[i].name, name)) return list[i].height;
    return -1;
}
/* "child-list [add] NAME=HEIGHT...": the fonts in the list; the exit code is the number of font files opened for it */
static DWORD child_list(int n, char **a)
{
    CHECK(read_hook(count_read));
    for (int i = 0; i < n; i++) {
        WCHAR w[MAX_PATH];
        MultiByteToWideChar(CP_ACP, 0, a[i], -1, w, MAX_PATH);
        WCHAR *eq = wcschr(w, '=');
        if (!eq) { CHECK(AddFontResourceExW(w, 0, NULL) == 1); continue; }
        if (!listed) CHECK(enumerate(NULL) > 0);
        *eq = 0;
        int got = height_of(w);
        if (got != _wtoi(eq + 1)) { printf("FAIL: %s: listed with %d\n", a[i], got); InterlockedIncrement(&fails); }
    }
    return (DWORD)reads;
}

/* ------------------------------------------------------------------ the cache file */
static DWORD cache_size(void)
{
    WIN32_FILE_ATTRIBUTE_DATA d;
    return GetFileAttributesExA(cache_file, GetFileExInfoStandard, &d) ? d.nFileSizeLow : 0;
}
static void part_cache(void)
{
    fonts_dir();
    const int h = cell_height();
    char added[MAX_PATH], two[MAX_PATH];
    snprintf(added, sizeof added, "%s\\added.ttf", dir); snprintf(two, sizeof two, "%s\\fonts\\two.ttf", dir);
    font("fonts\\one.ttf", L"TTOne", 0, NULL, 0); font("fonts\\two.ttf", L"TTTwo", 0, NULL, 0); font("added.ttf", L"TTAdded", 0, NULL, 0);
    DeleteFileA(cache_file);
    const DWORD all = finish(start("child-list TTOne=%d TTTwo=%d TTAdded=-1", h, h)), size = cache_size();
    CHECK(all >= 3 && size > 0);   /* Titania's own fonts too */
    /* two processes that read and write at once (the later one may find some already), then one that finds everything */
    DeleteFileA(cache_file);
    HANDLE a = start("child-list TTOne=%d TTTwo=%d", h, h), b = start("child-list TTOne=%d TTTwo=%d", h, h);
    const DWORD ra = finish(a), rb = finish(b);
    CHECK(ra <= all && rb <= all && ra + rb >= all);
    EQ(cache_size(), size);
    EQ(finish(start("child-list TTOne=%d TTTwo=%d", h, h)), 0);
    /* one replaced (same name and size), one removed, one new; the program's own font is read, but not kept for others */
    CHECK(DeleteFileA(two)); font("fonts\\one.ttf", L"TTOne", 0, NULL, 500); font("fonts\\three.ttf", L"TTThree", 0, NULL, 0);
    EQ(finish(start("child-list \"%s\" TTOne=%d TTTwo=-1 TTThree=%d TTAdded=%d", added, h + 500, h, h)), 3);
    EQ(cache_size(), size);
    EQ(finish(start("child-list TTOne=%d TTTwo=-1 TTThree=%d TTAdded=-1", h + 500, h)), 0);
    /* a damaged file and a cut one are made again */
    for (int cut = 0; cut < 2; cut++) {
        HANDLE f = CreateFileA(cache_file, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
        BYTE c = 0; DWORD n;
        SetFilePointer(f, (LONG)(size / 2), NULL, FILE_BEGIN);
        if (cut) CHECK(SetEndOfFile(f));
        else { CHECK(ReadFile(f, &c, 1, &n, NULL)); c ^= 0x10; SetFilePointer(f, -1, NULL, FILE_CURRENT); CHECK(WriteFile(f, &c, 1, &n, NULL)); }
        CloseHandle(f);
        EQ(finish(start("child-list TTOne=%d TTThree=%d", h + 500, h)), all);
        EQ(cache_size(), size);
    }
}

/* ------------------------------------------------------------------ other threads while fonts are read */
static HANDLE go, done;
static volatile LONG asking, passed, stuck;
static WCHAR late_font[MAX_PATH];
static DWORD WINAPI other_thread(void *p)
{
    while (WaitForSingleObject(go, 60000) == WAIT_OBJECT_0 && asking >= 0) {
        HDC dc = CreateCompatibleDC(NULL); SIZE s = { 0 };
        CHECK(GetTextExtentPoint32W(dc, L"abc", 3, &s) && s.cx > 0 && DeleteDC(dc));
        if (late_font[0]) { CHECK(AddFontResourceExW(late_font, 0, NULL) == 1); late_font[0] = 0; }
        SetEvent(done);
    }
    return 0;
}
static __thread BOOL inside;
static DWORD reader;
static void WINAPI let_through(void)
{
    InterlockedIncrement(&reads);
    if (GetCurrentThreadId() != reader || asking <= 0) return;
    InterlockedDecrement(&asking);
    SetEvent(go);
    if (WaitForSingleObject(done, 3000) == WAIT_OBJECT_0) InterlockedIncrement(&passed);
    else { InterlockedIncrement(&stuck); asking = 0; WaitForSingleObject(done, 0); }
}
/* during e the other thread's GDI calls end, before the reader goes on */
#define LETS_THROUGH(e) do { asking = 3; passed = 0; stuck = 0; CHECK(e); if (!passed || stuck) { InterlockedIncrement(&fails); \
    printf("FAIL line %d: %s: other threads' GDI calls %s\n", __LINE__, #e, stuck ? "wait for the font files" : "were not tried"); } } while (0)
static DWORD child_lock(int n, char **a)
{
    CHECK(read_hook(let_through));
    reader = GetCurrentThreadId();
    go = CreateEventW(NULL, FALSE, FALSE, NULL); done = CreateEventW(NULL, FALSE, FALSE, NULL);
    HANDLE t = CreateThread(NULL, 0, other_thread, NULL, 0, NULL);
    HDC dc = CreateCompatibleDC(NULL); SIZE s;
    if (!strcmp(a[0], "charset")) {
        /* no font has this script: all are looked at */
        HFONT f = face_font(L"", THAI_CHARSET); SelectObject(dc, f);
        LETS_THROUGH(GetTextExtentPoint32W(dc, L"abc", 3, &s) && s.cx > 0);
        asking = 0; SelectObject(dc, GetStockObject(SYSTEM_FONT)); DeleteObject(f);
    } else {
        WCHAR added[MAX_PATH]; DWORD count = 0; HANDLE mem;
        MultiByteToWideChar(CP_ACP, 0, a[1], -1, added, MAX_PATH);
        /* a font that another thread adds during the enumeration is in the list */
        lstrcpyW(late_font, added);
        LETS_THROUGH(enumerate(NULL) > 0 && height_of(L"TTAdded") > 0 && height_of(L"TTOne") > 0);
        LETS_THROUGH(AddFontResourceExW(added, 0, NULL) == 1);
        HANDLE f = CreateFileW(added, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        DWORD size = GetFileSize(f, NULL), got; BYTE *data = malloc(size);
        CHECK(ReadFile(f, data, size, &got, NULL) && got == size); CloseHandle(f);
        LETS_THROUGH((mem = AddFontMemResourceEx(data, size, NULL, &count)) != NULL && count == 1);
        free(data);
        /* added three times: gone after as many removals; no font at all adds nothing */
        CHECK(RemoveFontMemResourceEx(mem) && !RemoveFontMemResourceEx(mem));
        CHECK(RemoveFontResourceExW(added, 0, NULL) && RemoveFontResourceExW(added, 0, NULL) && !RemoveFontResourceExW(added, 0, NULL));
        CHECK(enumerate(NULL) > 0 && height_of(L"TTAdded") == -1);
        CHECK(!AddFontMemResourceEx("no font at all", 14, NULL, &count));
    }
    asking = -1; SetEvent(go);
    CHECK(WaitForSingleObject(t, 10000) == WAIT_OBJECT_0);
    DeleteDC(dc);
    return (DWORD)reads;
}
static void part_lock(const char *which)
{
    fonts_dir();
    font("fonts\\one.ttf", L"TTOne", 0, NULL, 0); font("added.ttf", L"TTAdded", 0, NULL, 0);
    DeleteFileA(cache_file);
    CHECK(finish(start("child-lock %s \"%s\\added.ttf\"", which, dir)) > 0);
}

/* ------------------------------------------------------------------ East Asian names, host paths (recorded: lang.*) */
static const struct { const WCHAR *own, *english, *host; } ea[] = {
    { L"\uFF2D\uFF33 \u30B4\u30B7\u30C3\u30AF", L"MS Gothic", L"Noto Sans CJK JP" }, { L"\uFF2D\uFF33 \uFF30\u30B4\u30B7\u30C3\u30AF", L"MS PGothic", L"Noto Sans CJK JP" },
    { L"\u30E1\u30A4\u30EA\u30AA", L"Meiryo", L"Noto Sans CJK JP" }, { L"\u6E38\u30B4\u30B7\u30C3\u30AF", L"Yu Gothic", L"Noto Sans CJK JP" },
    { L"\uFF2D\uFF33 \u660E\u671D", L"MS Mincho", L"MS Mincho" /* installed */ }, { L"\u6E38\u660E\u671D", L"Yu Mincho", L"Noto Sans CJK JP" },
    { L"\u5B8B\u4F53", L"SimSun", L"Noto Sans CJK SC" }, { L"\u9ED1\u4F53", L"SimHei", L"Noto Sans CJK SC" }, { L"\u5FAE\u8F6F\u96C5\u9ED1", L"Microsoft YaHei", L"Noto Sans CJK SC" },
    { L"\u6977\u4F53", L"KaiTi", L"Noto Sans CJK SC" }, { L"\u4EFF\u5B8B", L"FangSong", L"Noto Sans CJK SC" },
    { L"\u65B0\u7D30\u660E\u9AD4", L"PMingLiU", L"Noto Sans CJK TC" }, { L"\u5FAE\u8EDF\u6B63\u9ED1\u9AD4", L"Microsoft JhengHei", L"Noto Sans CJK TC" },
    { L"\u6A19\u6977\u9AD4", L"DFKai-SB", L"Noto Sans CJK TC" },
    { L"\uB9D1\uC740 \uACE0\uB515", L"Malgun Gothic", L"Noto Sans CJK KR" }, { L"\uAD74\uB9BC", L"Gulim", L"Noto Sans CJK KR" }, { L"\uB3CB\uC6C0", L"Dotum", L"Noto Sans CJK KR" },
    { L"\uBC14\uD0D5", L"Batang", L"Noto Sans CJK KR" },
};
#define EA (int)(sizeof ea / sizeof *ea)
/* the first family name in the file of the font that 'face' gives (GetFontData); text: GetTextFaceW */
static void font_of(const WCHAR *face, WCHAR *family, WCHAR *text)
{
    HDC dc = CreateCompatibleDC(NULL); HFONT f = face_font(face, DEFAULT_CHARSET); LOGFONTW lf;
    SelectObject(dc, f);
    BYTE t[1024] = { 0 }; int n;
    CHECK(GetFontData(dc, 0x656D616E /* name */, 0, t, sizeof t) != GDI_ERROR && be16(t + 6 + 6) == 1);
    const BYTE *s = t + be16(t + 4) + be16(t + 6 + 10);
    for (n = 0; n < be16(t + 6 + 8) / 2 && n < 31; n++) family[n] = be16(s + 2 * n);
    family[n] = 0;
    CHECK(GetTextFaceW(dc, 32, text) > 0);
    CHECK(GetObjectW(f, sizeof lf, &lf) && !lstrcmpW(lf.lfFaceName, face));   /* the name that was asked for */
    DeleteDC(dc); DeleteObject(f);
}
static const char *shown(const WCHAR *s)   /* a name as \\uXXXX */
{
    static char b[6][32 * 6 + 1]; static int k;
    char *o = b[k = (k + 1) % 6], *p = o;
    for (; *s && p < o + 31 * 6; s++) p += *s < 0x80 ? sprintf(p, "%c", *s) : sprintf(p, "\\u%04X", *s);
    *p = 0;
    return o;
}
#define NAMES(face, fam, text) do { WCHAR a_[32], b_[32]; font_of(face, a_, b_); if (lstrcmpW(a_, fam) || lstrcmpW(b_, text)) { InterlockedIncrement(&fails); \
    printf("FAIL line %d: %s: font %s, shown as %s, not %s, %s\n", __LINE__, shown(face), shown(a_), shown(b_), shown(fam), shown(text)); } } while (0)
/* host fonts that no table has: with a name of their own, with two of them, and one of a larger family */
#define MINCHO L"\uFF2D\uFF33 \u660E\u671D"
#define NANUM L"\uB098\uB214\uACE0\uB515"
#define MICRO_TW L"\u6587\u6CC9\u9A5B"
#define MICRO_CN L"\u6587\u6CC9\u9A7F"
#define HAN L"\u6E90\u30CE\u89D2"
#define DUP_JA L"\u53CC\u5B50"
#define DUP_KO L"\uC30D\uB465\uC774"
#define CAIYUN L"\u534E\u6587\u5F69\u4E91"   /* not installed, in no table */
static int gp_family(const WCHAR *name)
{
    GpFontFamily *f = NULL; int st = GdipCreateFontFamilyFromName(name, NULL, &f);
    CHECK((st == Ok) == (f != NULL));
    if (f) GdipDeleteFontFamily(f);
    return st;
}
static BOOL gp_font_is(const WCHAR *asked, const WCHAR *name, const WCHAR *or_name)   /* the family of the GDI+ font for a LOGFONT */
{
    LOGFONTW lf = { 0 }; lf.lfHeight = -16; lf.lfWeight = FW_NORMAL; lf.lfCharSet = DEFAULT_CHARSET; lstrcpyW(lf.lfFaceName, asked);
    HDC dc = CreateCompatibleDC(NULL); GpFont *f = NULL; GpFontFamily *fam = NULL; WCHAR got[LF_FACESIZE] = L"";
    CHECK(GdipCreateFontFromLogfontW(dc, &lf, &f) == Ok && GdipGetFamily(f, &fam) == Ok && GdipGetFamilyName(fam, got, LANG_NEUTRAL) == Ok);
    GdipDeleteFontFamily(fam); GdipDeleteFont(f); DeleteDC(dc);
    if (!lstrcmpW(got, name) || !lstrcmpW(got, or_name)) return TRUE;
    printf("GDI+ gives %s for %s\n", shown(got), shown(asked));
    return FALSE;
}
static void own_names(void)
{
    static const struct { const WCHAR *own, *english; } host[] = { { NANUM, L"TTNanum" }, { MICRO_TW, L"TTMicro" }, { MICRO_CN, L"TTMicro" }, { HAN L" Heavy", L"TTHan Heavy" },
        { DUP_JA, L"TTDup" }, { DUP_KO, L"TTDup" } /* two files with the same family and style */ };
    for (int i = 0; i < 6; i++) {
        CHECK(enumerate(host[i].own) > 0 && height_of(host[i].english) > 0 && height_of(host[i].own) == -1);
        CHECK(enumerate(host[i].english) > 0 && height_of(host[i].english) > 0);
    }
    CHECK(enumerate(L"TTHan") == 0);   /* the larger family's name is none for GDI */
    CHECK(enumerate(HAN) > 0 && height_of(L"TTHan Heavy") > 0);   /* golden's answer until FONT-17 is recorded */
    CHECK(enumerate(CAIYUN) == 0);
    /* a Windows font that is not installed is not listed, by neither name */
    for (int i = 0; i < EA; i++) if (lstrcmpW(ea[i].host, ea[i].english)) CHECK(enumerate(ea[i].own) == 0 && enumerate(ea[i].english) == 0);
    /* GDI+ */
    ULONG_PTR token; GdiplusStartupInput in = { 1 };
    CHECK(GdiplusStartup(&token, &in, NULL) == Ok);
    EQ(gp_family(MINCHO), Ok); EQ(gp_family(L"MS Mincho"), Ok); EQ(gp_family(NANUM), Ok); EQ(gp_family(L"TTNanum"), Ok);
    EQ(gp_family(L"\u9ED1\u4F53"), gp_family(L"SimHei"));   /* not installed: the same answer for both names */
    EQ(gp_family(CAIYUN), FontFamilyNotFound);
    CHECK(gp_font_is(MINCHO, MINCHO, L"MS Mincho")); CHECK(gp_font_is(NANUM, NANUM, L"TTNanum")); CHECK(gp_font_is(CAIYUN, L"Arial", L"Arial"));
    GdiplusShutdown(token);
}
static DWORD child_names(int argc, char **argv)
{
    WCHAR w[MAX_PATH];
    for (int i = 0; i < EA; i++) { NAMES(ea[i].own, ea[i].host, ea[i].english); NAMES(ea[i].english, ea[i].host, ea[i].english); }
    NAMES(L"@\uFF2D\uFF33 \u30B4\u30B7\u30C3\u30AF", L"Noto Sans CJK JP", L"@MS Gothic");   /* inferred */
    NAMES(L"@" MINCHO, L"MS Mincho", L"@MS Mincho"); NAMES(L"@MS Mincho", L"MS Mincho", L"@MS Mincho");
    { WCHAR a[32], b[32]; font_of(L"\u534E\u6587\u5F69\u4E91", a, b); CHECK(!lstrcmpW(b, L"Arial")); }   /* a font that is not installed */
    /* an installed font is listed by its English name, asked for by either */
    CHECK(enumerate(L"\uFF2D\uFF33 \u660E\u671D") > 0 && height_of(L"MS Mincho") > 0 && height_of(L"\uFF2D\uFF33 \u660E\u671D") == -1);
    CHECK(enumerate(L"MS Mincho") > 0 && height_of(L"MS Mincho") > 0);
    CHECK(enumerate(NULL) > 0 && height_of(L"MS Mincho") > 0 && height_of(L"\uFF2D\uFF33 \u660E\u671D") == -1);
    own_names();
    /* a program's font with nothing but the Chinese name is found by it (inferred) */
    MultiByteToWideChar(CP_ACP, 0, argv[0], -1, w, MAX_PATH);
    CHECK(AddFontResourceExW(w, FR_PRIVATE, NULL) == 1);
    NAMES(L"\u9ED1\u4F53", L"\u9ED1\u4F53", L"\u9ED1\u4F53");
    CHECK(RemoveFontResourceExW(w, FR_PRIVATE, NULL));
    NAMES(L"\u9ED1\u4F53", L"Noto Sans CJK SC", L"SimHei");

    /* DirectWrite */
    IDWriteFactory3 *dw = NULL; IDWriteFontCollection *c = NULL; IDWriteFontSet *set = NULL, *m = NULL;
    CHECK(DWriteCreateFactory(DWRITE_FACTORY_TYPE_SHARED, &IID_IDWriteFactory3, (IUnknown **)&dw) == S_OK);
    CHECK(IDWriteFactory_GetSystemFontCollection((IDWriteFactory *)dw, &c, FALSE) == S_OK);
    for (int i = 0; i < EA; i++) {
        UINT32 x = 1, y = 2; BOOL there = FALSE;
        CHECK(IDWriteFontCollection_FindFamilyName(c, ea[i].english, &x, &there) == S_OK && there);
        there = FALSE;
        CHECK(IDWriteFontCollection_FindFamilyName(c, ea[i].own, &y, &there) == S_OK && there && x == y);
    }
    CHECK(IDWriteFactory3_GetSystemFontSet(dw, &set) == S_OK);
    CHECK(IDWriteFontSet_GetMatchingFonts_(set, L"\uFF2D\uFF33 \u660E\u671D", DWRITE_FONT_WEIGHT_NORMAL, DWRITE_FONT_STRETCH_NORMAL, DWRITE_FONT_STYLE_NORMAL, &m) == S_OK && m &&
          IDWriteFontSet_GetFontCount(m) == 1);
    if (m) IDWriteFontSet_Release(m);
    IDWriteFontSet_Release(set);
    /* the font in the host's folder "R.E.M.", a name that Windows has no path for: its key opens it all the same */
    UINT32 at = 0, n = 1, size = 0; BOOL there = FALSE;
    IDWriteFontFamily *fam = NULL; IDWriteFont *ft = NULL; IDWriteFontFace *face = NULL; IDWriteFontFile *file = NULL, *again = NULL;
    IDWriteFontFileLoader *loader = NULL; IDWriteFontFileStream *st = NULL; const void *key = NULL; UINT64 bytes = 0, want;
    CHECK(IDWriteFontCollection_FindFamilyName(c, L"TTRem", &at, &there) == S_OK && there);
    if (there) {
        CHECK(IDWriteFontCollection_GetFontFamily(c, at, &fam) == S_OK && IDWriteFontFamily_GetFont(fam, 0, &ft) == S_OK && IDWriteFont_CreateFontFace(ft, &face) == S_OK);
        CHECK(IDWriteFontFace_GetFiles(face, &n, &file) == S_OK && file);
        CHECK(IDWriteFontFile_GetReferenceKey(file, &key, &size) == S_OK && IDWriteFontFile_GetLoader(file, &loader) == S_OK);
        EQ(IDWriteFontFileLoader_CreateStreamFromKey(loader, key, size, &st), S_OK);
        want = (UINT64)_strtoui64(argv[1], NULL, 10);
        if (st) { CHECK(IDWriteFontFileStream_GetFileSize(st, &bytes) == S_OK && bytes == want); IDWriteFontFileStream_Release(st); }
        EQ(IDWriteFactory_CreateCustomFontFileReference((IDWriteFactory *)dw, key, size, loader, &again), S_OK);
        if (again) IDWriteFontFile_Release(again);
        IDWriteFontFileLoader_Release(loader); IDWriteFontFile_Release(file); IDWriteFontFace_Release(face); IDWriteFont_Release(ft); IDWriteFontFamily_Release(fam);
    }
    IDWriteFontCollection_Release(c); IDWriteFactory_Release((IDWriteFactory *)dw);
    return 0;
}
static void part_names(void)
{
    char rem[MAX_PATH + 16];
    fonts_dir();
    font("fonts\\jp.ttf", L"Noto Sans CJK JP", 0, NULL, 0); font("fonts\\sc.ttf", L"Noto Sans CJK SC", 0, NULL, 0);
    font("fonts\\tc.ttf", L"Noto Sans CJK TC", 0, NULL, 0); font("fonts\\kr.ttf", L"Noto Sans CJK KR", 0, NULL, 0);
    font("fonts\\mincho.ttf", L"MS Mincho", 0x411, L"\uFF2D\uFF33 \u660E\u671D", 0);
    font("own.ttf", NULL, 0x804, L"\u9ED1\u4F53", 0);
    font("fonts\\nanum.ttf", L"TTNanum", 0x412, NANUM, 0);
    font("fonts\\dup1.ttf", L"TTDup", 0x411, DUP_JA, 0); font("fonts\\dup2.ttf", L"TTDup", 0x412, DUP_KO, 0);
    static const struct name micro[] = { { 0x409, 1, L"TTMicro" }, { 0x409, 2, L"Regular" }, { 0x409, 4, L"TTMicro" }, { 0x404, 1, MICRO_TW }, { 0x804, 1, MICRO_CN } };
    static const struct name han[] = { { 0x409, 1, L"TTHan Heavy" }, { 0x409, 2, L"Regular" }, { 0x409, 4, L"TTHan Heavy" }, { 0x409, 16, L"TTHan" }, { 0x409, 17, L"Heavy" },
                                       { 0x411, 1, HAN L" Heavy" }, { 0x411, 2, L"Regular" }, { 0x411, 4, HAN L" Heavy" }, { 0x411, 16, HAN }, { 0x411, 17, L"Heavy" } };
    font_named("fonts\\micro.ttf", micro, 5, 0); font_named("fonts\\han.ttf", han, 10, 0);
    snprintf(rem, sizeof rem, "\\\\?\\%s\\fonts\\R.E.M.", dir);
    CHECK(CreateDirectoryA(rem, NULL));
    font("fonts\\R.E.M.\\rem.ttf", L"TTRem", 0, NULL, 0);
    finish(start("child-names \"%s\\own.ttf\" %lu", dir, arial_size + 1024));
    snprintf(rem, sizeof rem, "\\\\?\\%s\\fonts\\R.E.M.\\rem.ttf", dir); CHECK(DeleteFileA(rem));
    snprintf(rem, sizeof rem, "\\\\?\\%s\\fonts\\R.E.M.", dir); CHECK(RemoveDirectoryA(rem));
}

/* ------------------------------------------------------------------ DrawText between Chinese and Japanese characters */
#define KANJI L"\u6F22"
static void part_drawtext(void)
{
    DWORD *px; HDC dc = dib_dc(400, 100, &px); HFONT f = CreateFontW(-16, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET, 0, 0, 0, 0, L"Arial");
    HGDIOBJ old = SelectObject(dc, f);
    TEXTMETRICW tm; SIZE one, s; RECT r;
    CHECK(GetTextMetricsW(dc, &tm) && GetTextExtentPoint32W(dc, KANJI, 1, &one) && one.cx > 4);
    const int lh = tm.tmHeight, w = one.cx;
#define CALC(text, width, flags, lines, right_) do { SetRect(&r, 0, 0, (width), 0); EQ(DrawTextW(dc, text, -1, &r, DT_CALCRECT | DT_WORDBREAK | (flags)), (lines) * lh); EQ(r.right, right_); } while (0)
    /* documented (DT_NOFULLWIDTHCHARBREAK): without the flag a line can end between any two of them */
    CALC(KANJI KANJI KANJI KANJI KANJI KANJI KANJI KANJI KANJI KANJI, 4 * w + w / 2, 0, 3, 4 * w);
    CALC(KANJI KANJI KANJI KANJI KANJI KANJI KANJI KANJI KANJI KANJI, 4 * w + w / 2, DT_NOFULLWIDTHCHARBREAK, 1, 10 * w);
    CALC(KANJI KANJI KANJI, 1, 0, 3, w);   /* too narrow for one: each on its line */
    /* behind a space and between words */
    GetTextExtentPoint32W(dc, L"ab " KANJI KANJI, 5, &s);
    CALC(L"ab " KANJI KANJI KANJI KANJI, s.cx + w / 2, 0, 2, s.cx);
    CALC(L"ab " KANJI KANJI KANJI KANJI, s.cx + w / 2, DT_NOFULLWIDTHCHARBREAK, 2, 4 * w);
    GetTextExtentPoint32W(dc, L"hello", 5, &s);
    CALC(L"hello" KANJI L"world", s.cx + 1, 0, 3, s.cx > w ? (GetTextExtentPoint32W(dc, L"world", 5, &one), max(s.cx, one.cx)) : w);
    CALC(L"hello world", s.cx + 1, 0, 2, max(s.cx, one.cx));   /* words as before */
    /* the underlined character stays with its mark */
    CALC(KANJI KANJI L"&" KANJI KANJI, 2 * w + w / 2, 0, 2, 2 * w);
    /* inferred: no line begins with a closing mark */
    CALC(KANJI KANJI KANJI L"\u3002", 3 * w + w / 2, 0, 2, (GetTextExtentPoint32W(dc, KANJI L"\u3002", 2, &s), max(2 * w, s.cx)));
    /* drawn: two lines, and the length of what an edit control shows of them */
    DRAWTEXTPARAMS p = { sizeof p };
    memset(px, 0, 400 * 100 * 4); SetTextColor(dc, RGB(255, 255, 255)); SetBkMode(dc, TRANSPARENT);
    SetRect(&r, 0, 0, 2 * w + w / 2, 100);
    EQ(DrawTextW(dc, KANJI KANJI KANJI, 3, &r, DT_WORDBREAK), 2 * lh);
    int lit[3] = { 0 };
    for (int y = 0; y < 100; y++) for (int x = 0; x < 400; x++) if (px[y * 400 + x]) lit[y < lh ? (x < 2 * w + 2 ? 0 : 2) : 1]++;
    CHECK(lit[0] && lit[1] && !lit[2]);
    SetRect(&r, 0, 0, 2 * w + w / 2, lh);
    EQ(DrawTextExW(dc, (WCHAR[]){ 0x6F22, 0x6F22, 0x6F22, 0 }, 3, &r, DT_WORDBREAK | DT_EDITCONTROL, &p), 2 * lh);
    EQ(p.uiLengthDrawn, 2);
    HGDIOBJ b = GetCurrentObject(dc, OBJ_BITMAP);
    SelectObject(dc, old); DeleteObject(f); DeleteDC(dc); DeleteObject(b);
}

/* ------------------------------------------------------------------ bad pointers (recorded: ptr.*, misc.*, eto.*) */
static void part_pointers(void)
{
    BYTE *pages = VirtualAlloc(NULL, 0x3000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE), *bad = pages + 0x1000, *ro = pages + 0x2000; DWORD old;
    DWORD *px; HDC dib = dib_dc(16, 16, &px);
    CHECK(VirtualProtect(bad, 0x1000, PAGE_NOACCESS, &old));
    *(DRAWTEXTPARAMS *)ro = (DRAWTEXTPARAMS){ sizeof(DRAWTEXTPARAMS), 0, 0, 0, 0 };
    CHECK(VirtualProtect(ro, 0x1000, PAGE_READONLY, &old));
    RECT r = { 0, 0, 16, 16 }; WCHAR text[8] = L"abc";
    /* DrawText */
    ANSWER(0, KEPT, DrawTextW(dib, NULL, 3, &r, 0)); ANSWER(0, KEPT, DrawTextW(dib, NULL, -1, &r, 0));
    ANSWER(0, KEPT, DrawTextA(dib, NULL, 3, &r, 0)); ANSWER(1, KEPT, DrawTextA(dib, NULL, -1, &r, 0));
    RAISES(DrawTextW(dib, (WCHAR *)bad, 3, &r, 0)); RAISES(DrawTextW(dib, (WCHAR *)bad, -1, &r, 0)); RAISES(DrawTextA(dib, (char *)bad, 3, &r, 0)); RAISES(DrawTextA(dib, (char *)bad, -1, &r, 0));
    RECT *rects[] = { NULL, (RECT *)bad, (RECT *)(bad - 8) };
    for (int i = 0; i < 3; i++) for (UINT fmt = 0; fmt <= DT_CALCRECT; fmt += DT_CALCRECT) { RAISES(DrawTextW(dib, text, 3, rects[i], fmt)); RAISES(DrawTextA(dib, "abc", 3, rects[i], fmt)); }
    RAISES(DrawTextW(dib, text, 3, (RECT *)ro, DT_CALCRECT)); RAISES(DrawTextA(dib, "abc", 3, (RECT *)ro, DT_CALCRECT));
    CHECK(DrawTextW(dib, text, 3, (RECT *)ro, 0) > 0 && DrawTextExW(dib, text, 3, &r, 0, NULL) > 0);
    RAISES(DrawTextExW(dib, text, 3, &r, 0, (DRAWTEXTPARAMS *)bad)); RAISES(DrawTextExW(dib, text, 3, &r, 0, (DRAWTEXTPARAMS *)ro));
    memcpy(bad - 8, ro, 8);
    RAISES(DrawTextExW(dib, text, 3, &r, 0, (DRAWTEXTPARAMS *)(bad - 8)));
    DRAWTEXTPARAMS wrong = { 4, 0, 0, 0, 0 };
    ANSWER(0, ERROR_INVALID_PARAMETER, DrawTextExW(dib, text, 3, &r, 0, &wrong));
    /* GetTextMetrics */
    ANSWER(0, KEPT, GetTextMetricsW(dib, NULL));
    RAISES(GetTextMetricsW(dib, (TEXTMETRICW *)bad)); RAISES(GetTextMetricsW(dib, (TEXTMETRICW *)ro));
    RAISES(GetTextMetricsA(dib, NULL)); RAISES(GetTextMetricsA(dib, (TEXTMETRICA *)bad)); RAISES(GetTextMetricsA(dib, (TEXTMETRICA *)ro));
    /* GetCharacterPlacement with no places */
    for (int k = 0; k < 3; k++) {
        GCP_RESULTSW g = { sizeof g }; WCHAR gl[8] = { 0x5555 }; int dx[8] = { 0x5555 };
        if (k == 1) g.lpGlyphs = gl;
        if (k == 2) g.lpDx = dx;
        g.nMaxFit = 7;
        ANSWER(0, 0, GetCharacterPlacementW(dib, L"abc", 3, 0, &g, 0));
        CHECK(!g.nGlyphs && !g.nMaxFit && gl[0] == 0x5555 && dx[0] == 0x5555);
    }
    /* ExtTextOut's rectangle: an access violation, but not on a DIB section */
    HDC empty = CreateCompatibleDC(NULL), ddb = CreateCompatibleDC(NULL), screen = GetDC(NULL), emf = CreateEnhMetaFileW(NULL, NULL, NULL, NULL);
    HBITMAP bm = CreateBitmap(16, 16, 1, 32, NULL);
    SelectObject(ddb, bm);
    rects[0] = (RECT *)8;
    memset(px, 0, 16 * 16 * 4);
    for (int i = 0; i < 3; i++) {
        for (UINT opts = ETO_OPAQUE; opts <= (ETO_OPAQUE | ETO_CLIPPED); opts += ETO_OPAQUE) {
            ANSWER(0, 0, ExtTextOutW(dib, 0, 0, opts, rects[i], L"abc", 3, NULL)); ANSWER(0, 0, ExtTextOutA(dib, 0, 0, opts, rects[i], "abc", 3, NULL));
            HDC others[] = { empty, ddb, screen, emf };
            for (int k = 0; k < 4; k++) { RAISES(ExtTextOutW(others[k], 0, 0, opts, rects[i], L"abc", 3, NULL)); RAISES(ExtTextOutA(others[k], 0, 0, opts, rects[i], "abc", 3, NULL)); }
            if (opts & ETO_OPAQUE) {
                ANSWER(0, KEPT, ExtTextOutW(dib, 0, 0, opts, rects[i], L"", 0, NULL));
                for (int k = 0; k < 4; k++) RAISES(ExtTextOutW(others[k], 0, 0, opts, rects[i], L"", 0, NULL));
            } else {   /* clipping nothing: the rectangle is not looked at, but recorded in a metafile */
                ANSWER(1, KEPT, ExtTextOutW(dib, 0, 0, opts, rects[i], L"", 0, NULL));
                for (int k = 0; k < 3; k++) ANSWER(1, KEPT, ExtTextOutW(others[k], 0, 0, opts, rects[i], L"", 0, NULL));
                RAISES(ExtTextOutW(emf, 0, 0, opts, rects[i], L"", 0, NULL));
            }
        }
    }
    for (int i = 0; i < 256; i++) if (px[i]) { CHECK(!"drawn"); break; }
    CHECK(ExtTextOutW(ddb, 0, 0, 0, (RECT *)bad, L"abc", 3, NULL));   /* neither flag: not used */
    DeleteEnhMetaFile(CloseEnhMetaFile(emf)); ReleaseDC(NULL, screen); DeleteDC(empty); DeleteDC(ddb); DeleteObject(bm);
    HGDIOBJ b = GetCurrentObject(dib, OBJ_BITMAP); DeleteDC(dib); DeleteObject(b);
    VirtualFree(pages, 0, MEM_RELEASE);
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    AddVectoredExceptionHandler(1, veh);
    read_hook = (void *)GetProcAddress(GetModuleHandleA("gdi32.dll"), "TitaniaFontReadTest");
    if (argc > 1 && !strncmp(argv[1], "child-", 6)) {
        if (!read_hook && strcmp(argv[1], "child-names")) { printf("FAIL: no TitaniaFontReadTest (TITANIA_TEST_HOOKS=1 is missing)\n"); return FAILED_CHILD; }
        DWORD n = !strcmp(argv[1], "child-list") ? child_list(argc - 2, argv + 2) : !strcmp(argv[1], "child-lock") ? child_lock(argc - 2, argv + 2) : child_names(argc - 2, argv + 2);
        if (read_hook) read_hook(NULL);
        return (int)(fails ? n | FAILED_CHILD : n);
    }
#define PART(name, call) do { BOOL run = argc < 2; for (int i = 1; i < argc; i++) run |= !strcmp(argv[i], name); if (run) { DWORD t0 = GetTickCount(); call; printf("%s: %lu ms\n", name, GetTickCount() - t0); } } while (0)
    PART("enum", part_lock("enum"));
    PART("charset", part_lock("charset"));
    PART("cache", part_cache());
    PART("names", part_names());
    PART("drawtext", part_drawtext());
    PART("pointers", part_pointers());
    if (fails) { printf("TEST_FONT_LISTS_1440: %ld failures\n", fails); return 1; }
    printf("TEST_FONT_LISTS_1440 OK\n");
    return 0;
}
