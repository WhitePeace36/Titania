/* wave_1053_clip_shm_bridge: the clipboard between processes that have no Wayland seat (/dev/shm only), as
 * BDO's CoherentUI_Host and other window-less children see it (src/clipboard.cpp):
 *   - the parent copies, a child sees CF_UNICODETEXT and the synthesized CF_TEXT; a child copies, the parent
 *     sees it (and GetClipboardSequenceNumber moves); EmptyClipboard in one empties it for the other
 *   - churn: three processes copying and reading at once all finish (no deadlock) and agree at the end
 *   - misuse: GetClipboardData / EmptyClipboard / CloseClipboard without OpenClipboard fail with
 *     ERROR_CLIPBOARD_NOT_OPEN
 *   - "expect FILE" / "expect none": for tests/clipnative.sh, a window-less process sees a native Wayland
 *     program's text through the bridge (mirrored by the Titania process that has the focus), or no text
 *     once the selection has none */
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

static int failures, checks;
#define ok(c, ...) do { checks++; if (!(c)) { failures++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } } while (0)

static const WCHAR T1[] = L"parent 1053 \x00fc\r\nline2", T2[] = L"child 1053 \x00e9", TF[] = L"final 1053";

static BOOL open_clip(void)
{
    for (int i = 0; i < 500; i++) {   /* another thread of ours may hold it for a moment */
        if (OpenClipboard(NULL)) return TRUE;
        Sleep(10);
    }
    return FALSE;
}
static BOOL put_text(const WCHAR *s)
{
    size_t n = (lstrlenW(s) + 1) * sizeof(WCHAR);
    HGLOBAL g = GlobalAlloc(GMEM_MOVEABLE, n);
    if (!g) return FALSE;
    memcpy(GlobalLock(g), s, n);
    GlobalUnlock(g);
    if (!open_clip()) { GlobalFree(g); return FALSE; }
    BOOL r = EmptyClipboard() && SetClipboardData(CF_UNICODETEXT, g) != NULL;
    if (!r) GlobalFree(g);
    return CloseClipboard() && r;
}
static BOOL empty_clip(void)
{
    if (!open_clip()) return FALSE;
    BOOL r = EmptyClipboard();
    return CloseClipboard() && r;
}
/* the text on the clipboard (FALSE: none) */
static BOOL get_text(WCHAR *out, size_t n)
{
    out[0] = 0;
    if (!open_clip()) return FALSE;
    HANDLE h = GetClipboardData(CF_UNICODETEXT);
    const WCHAR *p = h ? (const WCHAR *)GlobalLock(h) : NULL;
    if (p) { lstrcpynW(out, p, (int)n); GlobalUnlock(h); }
    CloseClipboard();
    return p != NULL;
}
/* wait up to ms for the clipboard to hold want (NULL: no text) */
static BOOL wait_text(const WCHAR *want, DWORD ms)
{
    WCHAR got[512];
    DWORD start = GetTickCount();
    do {
        BOOL have = get_text(got, 512);
        if (want ? have && !lstrcmpW(got, want) : !have && !IsClipboardFormatAvailable(CF_UNICODETEXT)) return TRUE;
        Sleep(20);
    } while (GetTickCount() - start < ms);
    printf("clipboard: '%ls' (%s)\n", got, want ? "want text" : "want none");
    return FALSE;
}
static HANDLE spawn(const char *args)
{
    char exe[MAX_PATH], cmd[MAX_PATH + 64];
    GetModuleFileNameA(NULL, exe, MAX_PATH);
    snprintf(cmd, sizeof cmd, "\"%s\" %s", exe, args);
    STARTUPINFOA si;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    PROCESS_INFORMATION pi;
    if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) return NULL;
    CloseHandle(pi.hThread);
    return pi.hProcess;
}
static DWORD finish(HANDLE p, DWORD ms)
{
    DWORD code = 0xdead;
    if (!p) return code;
    if (WaitForSingleObject(p, ms) != WAIT_OBJECT_0) TerminateProcess(p, 0xbad);
    else GetExitCodeProcess(p, &code);
    CloseHandle(p);
    return code;
}
static DWORD run_child(const char *args) { return finish(spawn(args), 30000); }

static int churn(int id, int rounds)
{
    WCHAR mine[64], got[512];
    int before = failures;
    for (int i = 0; i < rounds; i++) {
        wsprintfW(mine, L"churn %d %d", id, i);
        ok(put_text(mine), "churn %d: copy %d failed (%lu)", id, i, GetLastError());
        /* someone's copy, never a torn or empty one (nobody empties during the churn) */
        ok(get_text(got, 512) && !wcsncmp(got, L"churn ", 6), "churn %d: read %d '%ls'", id, i, got);
        if (failures != before) break;
    }
    return failures != before;
}

/* tests/clipnative.sh: the bridged text (a UTF-8 file, CRLF line ends) or none */
static int expect(const char *what)
{
    WCHAR want[512];
    if (strcmp(what, "none")) {
        char buf[512] = "";
        FILE *f = fopen(what, "rb");
        size_t n = f ? fread(buf, 1, sizeof buf - 1, f) : 0;
        if (f) fclose(f);
        buf[n] = 0;
        ok(f && MultiByteToWideChar(CP_UTF8, 0, buf, -1, want, 512) > 0, "expect: cannot read %s", what);
    }
    ok(wait_text(strcmp(what, "none") ? want : NULL, 10000), "expect %s: the bridged clipboard does not match", what);
    if (!failures) printf("EXPECT OK\n");
    return failures != 0;
}

static void test_misuse(void)
{
    SetLastError(0xdead);
    ok(GetClipboardData(CF_UNICODETEXT) == NULL && GetLastError() == ERROR_CLIPBOARD_NOT_OPEN, "GetClipboardData not open: %lu", GetLastError());
    SetLastError(0xdead);
    ok(!EmptyClipboard() && GetLastError() == ERROR_CLIPBOARD_NOT_OPEN, "EmptyClipboard not open: %lu", GetLastError());
    SetLastError(0xdead);
    ok(!CloseClipboard() && GetLastError() == ERROR_CLIPBOARD_NOT_OPEN, "CloseClipboard not open: %lu", GetLastError());
}

static void test_cross_process(void)
{
    WCHAR got[512];
    ok(put_text(T1), "parent copy failed (%lu)", GetLastError());
    ok(run_child("read1") == 0, "a child does not see the parent's copy");
    DWORD seq = GetClipboardSequenceNumber();
    ok(run_child("copy2") == 0, "child copy failed");
    ok(get_text(got, 512) && !lstrcmpW(got, T2), "the parent does not see the child's copy: '%ls'", got);
    ok(GetClipboardSequenceNumber() != seq, "GetClipboardSequenceNumber did not move with the child's copy");
    ok(empty_clip(), "parent EmptyClipboard failed (%lu)", GetLastError());
    ok(run_child("none") == 0, "a child still sees text after the parent's EmptyClipboard");
    ok(run_child("copy2") == 0 && run_child("empty") == 0, "child copy/empty failed");
    ok(wait_text(NULL, 5000), "the parent still sees text after the child's EmptyClipboard");
}

static void test_churn(void)
{
    HANDLE a = spawn("churn 1"), b = spawn("churn 2");
    ok(a && b, "spawn churn children failed (%lu)", GetLastError());
    churn(0, 150);
    ok(finish(a, 60000) == 0, "churn child 1 failed or hung");
    ok(finish(b, 60000) == 0, "churn child 2 failed or hung");
    ok(put_text(TF), "final copy failed");
    ok(run_child("readf") == 0, "after the churn a child does not see the last copy");
}

int main(int argc, char **argv)
{
    if (argc > 1) {
        if (!strcmp(argv[1], "read1")) {
            ok(wait_text(T1, 5000), "child: no parent text");
            if (open_clip()) {   /* CF_TEXT is synthesized from the imported CF_UNICODETEXT */
                HANDLE h = GetClipboardData(CF_TEXT);
                const char *p = h ? (const char *)GlobalLock(h) : NULL;
                ok(p && !strncmp(p, "parent 1053 ", 12), "child: CF_TEXT '%s'", p ? p : "(null)");
                if (p) GlobalUnlock(h);
                CloseClipboard();
            }
            return failures != 0;
        }
        if (!strcmp(argv[1], "copy2")) return !put_text(T2);
        if (!strcmp(argv[1], "empty")) return !empty_clip();
        if (!strcmp(argv[1], "none")) return !wait_text(NULL, 5000);
        if (!strcmp(argv[1], "readf")) return !wait_text(TF, 5000);
        if (!strcmp(argv[1], "churn") && argc > 2) return churn(atoi(argv[2]), 150);
        if (!strcmp(argv[1], "expect") && argc > 2) return expect(argv[2]);
        printf("unknown mode %s\n", argv[1]);
        return 2;
    }
    test_misuse();
    test_cross_process();
    test_churn();
    if (failures) { printf("%d of %d checks failed\n", failures, checks); return 1; }
    printf("WAVE_1053 OK (%d checks)\n", checks);
    return 0;
}
