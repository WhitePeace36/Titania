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
/* dir\file: Arial as "english" and/or "own" (its name in the language lang), its ascent 'higher' units more; the size does not depend on that */
static void font(const char *file, const WCHAR *english, WORD lang, const WCHAR *own, int higher)
{
    BYTE *f = calloc(1, arial_size + 1024), *n = f + arial_size;
    memcpy(f, arial, arial_size);
    struct { WORD lang, id; const WCHAR *s; } rec[6]; int k = 0;
    if (english) { rec[k].lang = 0x409; rec[k].id = 1; rec[k++].s = english; rec[k].lang = 0x409; rec[k].id = 2; rec[k++].s = L"Regular"; rec[k].lang = 0x409; rec[k].id = 4; rec[k++].s = english; }
    if (own) { rec[k].lang = lang; rec[k].id = 1; rec[k++].s = own; rec[k].lang = lang; rec[k].id = 2; rec[k++].s = L"Regular"; rec[k].lang = lang; rec[k].id = 4; rec[k++].s = own; }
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

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    AddVectoredExceptionHandler(1, veh);
    read_hook = (void *)GetProcAddress(GetModuleHandleA("gdi32.dll"), "TitaniaFontReadTest");
    if (argc > 1 && !strncmp(argv[1], "child-", 6)) {
        if (!read_hook && strcmp(argv[1], "child-names")) { printf("FAIL: no TitaniaFontReadTest (TITANIA_TEST_HOOKS=1 is missing)\n"); return FAILED_CHILD; }
        DWORD n = !strcmp(argv[1], "child-list") ? child_list(argc - 2, argv + 2) : !strcmp(argv[1], "child-lock") ? child_lock(argc - 2, argv + 2) : 0;
        if (read_hook) read_hook(NULL);
        return (int)(fails ? n | FAILED_CHILD : n);
    }
#define PART(name, call) do { BOOL run = argc < 2; for (int i = 1; i < argc; i++) run |= !strcmp(argv[i], name); if (run) { DWORD t0 = GetTickCount(); call; printf("%s: %lu ms\n", name, GetTickCount() - t0); } } while (0)
    PART("enum", part_lock("enum"));
    PART("charset", part_lock("charset"));
    PART("cache", part_cache());
    if (fails) { printf("TEST_FONT_LISTS_1440: %ld failures\n", fails); return 1; }
    printf("TEST_FONT_LISTS_1440 OK\n");
    return 0;
}
