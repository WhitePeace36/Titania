/* wave_1116_bdo_clip_kbd: BDO pastes in some text boxes, not in others (src/clipboard.cpp), and GetKeyNameText
 * (src/user32_input.cpp):
 *   - text synthesis as on Windows: CF_UNICODETEXT, CF_TEXT and CF_OEMTEXT each give the other two and CF_LOCALE, in
 *     Windows' enumeration order; IsClipboardFormatAvailable, CountClipboardFormats, GetPriorityClipboardFormat;
 *     GlobalLock/GlobalSize of what GetClipboardData returns (NUL-terminated, the same handle twice); reading does not
 *     move GetClipboardSequenceNumber
 *   - across processes without a Wayland seat (/dev/shm, as BDO and its CoherentUI_Host): a child's CF_TEXT copy is
 *     CF_UNICODETEXT here, the parent's CF_UNICODETEXT is CF_TEXT / CF_OEMTEXT there. The selection a compositor
 *     re-sends with every focus not replacing such a copy needs a native peer: tests/clipnative.sh
 *   - misuse: EnumClipboardFormats without OpenClipboard is ERROR_CLIPBOARD_NOT_OPEN
 *   - GetKeyNameTextW/A (US layout) as Windows 11 26100 answered (sweep 73): scan 0x7F is "F16" (bug: the old
 *     keyboard test wanted no name), scan 0 has none, extended keys, "don't care", truncation, no buffer */
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

static int failures, checks;
#define ok(c, ...) do { checks++; if (!(c)) { failures++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } } while (0)

static const WCHAR UT[] = L"bdo 1116 chat \x00e9!";
static const char CHILD[] = "child 1116 ansi";

static BOOL open_clip(void)
{
    for (int i = 0; i < 500; i++) {
        if (OpenClipboard(NULL)) return TRUE;
        Sleep(10);
    }
    return FALSE;
}
static BOOL put(UINT fmt, const void *data, size_t n)
{
    HGLOBAL g = GlobalAlloc(GMEM_MOVEABLE, n);
    if (!g) return FALSE;
    memcpy(GlobalLock(g), data, n);
    GlobalUnlock(g);
    if (!open_clip()) { GlobalFree(g); return FALSE; }
    BOOL r = EmptyClipboard() && SetClipboardData(fmt, g) == g;
    if (!r) GlobalFree(g);
    return CloseClipboard() && r;
}
/* the open clipboard lists exactly these formats, in this order */
static BOOL formats_are(const UINT *want, int n)
{
    UINT f = 0;
    for (int i = 0; i < n; i++) {
        f = EnumClipboardFormats(f);
        if (f != want[i]) { printf("format %d: %u, want %u\n", i, f, want[i]); return FALSE; }
    }
    SetLastError(0xdead);
    return EnumClipboardFormats(f) == 0 && GetLastError() == ERROR_SUCCESS;
}
/* GetClipboardData(fmt) holds this string (bytes, NUL included): a lockable handle no smaller than it */
static BOOL data_is(UINT fmt, const void *want, size_t n)
{
    HANDLE h = GetClipboardData(fmt);
    const void *p = h ? GlobalLock(h) : NULL;
    BOOL r = p && GlobalSize(h) >= n && !memcmp(p, want, n);
    if (p) GlobalUnlock(h);
    if (!r) printf("fmt %u: handle %p size %lu\n", fmt, h, h ? (unsigned long)GlobalSize(h) : 0);
    return r && GetClipboardData(fmt) == h;   /* a synthesized format is made once */
}
static void ansi_of(const WCHAR *w, UINT cp, char *out, int n) { WideCharToMultiByte(cp, 0, w, -1, out, n, NULL, NULL); }

static void test_synthesis(void)
{
    char a[64], o[64];
    ansi_of(UT, CP_ACP, a, sizeof a);
    ansi_of(UT, CP_OEMCP, o, sizeof o);
    DWORD s0 = GetClipboardSequenceNumber();
    ok(put(CF_UNICODETEXT, UT, sizeof UT), "copy CF_UNICODETEXT (%lu)", GetLastError());
    DWORD s1 = GetClipboardSequenceNumber();
    ok((int)(s1 - s0) > 0, "sequence number did not move: %lu -> %lu", s0, s1);
    ok(IsClipboardFormatAvailable(CF_UNICODETEXT) && IsClipboardFormatAvailable(CF_TEXT) && IsClipboardFormatAvailable(CF_OEMTEXT) &&
       IsClipboardFormatAvailable(CF_LOCALE), "text formats not all available");
    ok(!IsClipboardFormatAvailable(CF_DIB) && !IsClipboardFormatAvailable(CF_HDROP), "image/files available from text");
    ok(CountClipboardFormats() == 4, "CountClipboardFormats %d", CountClipboardFormats());
    UINT pri[] = { CF_DIB, CF_TEXT, CF_UNICODETEXT }, none[] = { CF_DIB, CF_HDROP };
    ok(GetPriorityClipboardFormat(pri, 3) == CF_TEXT, "GetPriorityClipboardFormat %d", GetPriorityClipboardFormat(pri, 3));
    ok(GetPriorityClipboardFormat(none, 2) == -1, "GetPriorityClipboardFormat of absent formats %d", GetPriorityClipboardFormat(none, 2));
    ok(open_clip(), "OpenClipboard");
    static const UINT ord_u[] = { CF_UNICODETEXT, CF_LOCALE, CF_TEXT, CF_OEMTEXT };
    ok(formats_are(ord_u, 4), "CF_UNICODETEXT enumeration");
    ok(data_is(CF_UNICODETEXT, UT, sizeof UT), "CF_UNICODETEXT");
    ok(data_is(CF_TEXT, a, strlen(a) + 1), "CF_TEXT from CF_UNICODETEXT");
    ok(data_is(CF_OEMTEXT, o, strlen(o) + 1), "CF_OEMTEXT from CF_UNICODETEXT");
    HANDLE l = GetClipboardData(CF_LOCALE);
    const LCID *lc = l ? (const LCID *)GlobalLock(l) : NULL;
    ok(lc && GlobalSize(l) >= sizeof(LCID) && *lc, "CF_LOCALE");
    if (lc) GlobalUnlock(l);
    ok(GetClipboardSequenceNumber() == s1, "reading moved the sequence number");
    ok(CloseClipboard(), "CloseClipboard");

    /* CF_TEXT and CF_OEMTEXT the other way */
    WCHAR back[64];
    MultiByteToWideChar(CP_ACP, 0, a, -1, back, 64);
    ok(put(CF_TEXT, a, strlen(a) + 1), "copy CF_TEXT");
    ok(open_clip(), "OpenClipboard");
    static const UINT ord_a[] = { CF_TEXT, CF_LOCALE, CF_OEMTEXT, CF_UNICODETEXT };
    ok(formats_are(ord_a, 4), "CF_TEXT enumeration");
    ok(data_is(CF_UNICODETEXT, back, (wcslen(back) + 1) * sizeof(WCHAR)), "CF_UNICODETEXT from CF_TEXT");
    ok(CloseClipboard(), "CloseClipboard");
    MultiByteToWideChar(CP_OEMCP, 0, o, -1, back, 64);
    ok(put(CF_OEMTEXT, o, strlen(o) + 1), "copy CF_OEMTEXT");
    ok(open_clip(), "OpenClipboard");
    static const UINT ord_o[] = { CF_OEMTEXT, CF_LOCALE, CF_TEXT, CF_UNICODETEXT };
    ok(formats_are(ord_o, 4), "CF_OEMTEXT enumeration");
    ok(data_is(CF_UNICODETEXT, back, (wcslen(back) + 1) * sizeof(WCHAR)), "CF_UNICODETEXT from CF_OEMTEXT");
    ok(CloseClipboard(), "CloseClipboard");

    SetLastError(0xdead);
    ok(EnumClipboardFormats(0) == 0 && GetLastError() == ERROR_CLIPBOARD_NOT_OPEN, "EnumClipboardFormats not open: %lu", GetLastError());
}

static DWORD run_child(const char *args)
{
    char exe[MAX_PATH], cmd[MAX_PATH + 64];
    GetModuleFileNameA(NULL, exe, MAX_PATH);
    snprintf(cmd, sizeof cmd, "\"%s\" %s", exe, args);
    STARTUPINFOA si;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    PROCESS_INFORMATION pi;
    if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) return 0xdead;
    DWORD code = 0xbad;
    if (WaitForSingleObject(pi.hProcess, 30000) != WAIT_OBJECT_0) TerminateProcess(pi.hProcess, 0xbad);
    else GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return code;
}
/* child: the parent's CF_UNICODETEXT as CF_TEXT and CF_OEMTEXT */
static int child_read(void)
{
    char a[64], o[64];
    ansi_of(UT, CP_ACP, a, sizeof a);
    ansi_of(UT, CP_OEMCP, o, sizeof o);
    ok(open_clip(), "child: OpenClipboard");
    ok(data_is(CF_TEXT, a, strlen(a) + 1), "child: CF_TEXT of the parent's copy");
    ok(data_is(CF_OEMTEXT, o, strlen(o) + 1), "child: CF_OEMTEXT of the parent's copy");
    CloseClipboard();
    return failures != 0;
}

static void test_cross_process(void)
{
    DWORD s0 = GetClipboardSequenceNumber();
    ok(run_child("copya") == 0, "child copy failed");
    ok((int)(GetClipboardSequenceNumber() - s0) > 0, "the child's copy did not move the sequence number");
    ok(IsClipboardFormatAvailable(CF_UNICODETEXT), "the child's CF_TEXT gives no CF_UNICODETEXT");
    ok(open_clip(), "OpenClipboard");
    static const UINT ord_a[] = { CF_TEXT, CF_LOCALE, CF_OEMTEXT, CF_UNICODETEXT };
    ok(formats_are(ord_a, 4), "the child's copy: enumeration");
    WCHAR w[64];
    MultiByteToWideChar(CP_ACP, 0, CHILD, -1, w, 64);
    ok(data_is(CF_UNICODETEXT, w, (wcslen(w) + 1) * sizeof(WCHAR)), "CF_UNICODETEXT of the child's CF_TEXT");
    ok(data_is(CF_TEXT, CHILD, sizeof CHILD), "the child's CF_TEXT");
    ok(CloseClipboard(), "CloseClipboard");
    ok(put(CF_UNICODETEXT, UT, sizeof UT), "copy");
    ok(run_child("reada") == 0, "the child does not see the parent's text as CF_TEXT / CF_OEMTEXT");
}

/* lParam of scan code sc (0x1xx: extended), dc: left and right do not matter */
static LONG key(UINT sc, BOOL dc) { return (LONG)((sc & 0xFF) << 16 | (sc & 0x100 ? 1u << 24 : 0) | (dc ? 1u << 25 : 0)); }
static BOOL name_is(UINT sc, BOOL dc, int cch, int want_ret, const WCHAR *want)
{
    WCHAR b[64];
    wmemset(b, L'#', 64);
    int r = GetKeyNameTextW(key(sc, dc), b, cch);
    if (r == want_ret && (!r || !wcsncmp(b, want, (size_t)r + 1))) return TRUE;
    printf("scan %#x cch %d: %d '%.*ls'\n", sc, cch, r, r > 0 && r < 64 ? r : 0, b);
    return FALSE;
}
static void test_key_names(void)
{
    HKL old = GetKeyboardLayout(0), us = LoadKeyboardLayoutW(L"00000409", KLF_ACTIVATE);
    ok(us && GetKeyboardLayout(0) == us, "US layout");
    ok(name_is(0x7F, FALSE, 64, 3, L"F16"), "scan 0x7F");
    ok(name_is(0x7F, FALSE, 2, 1, L"F"), "scan 0x7F truncated");
    ok(name_is(0x7F, TRUE, 1, 0, L""), "scan 0x7F, one WCHAR: only the terminator");
    ok(name_is(0x00, FALSE, 2, 0, L""), "scan 0: no key");
    ok(name_is(0x01, FALSE, 64, 3, L"Esc"), "Esc");
    ok(name_is(0x3B, FALSE, 4, 2, L"F1"), "F1");
    ok(name_is(0x1E, TRUE, 2, 1, L"A"), "A");
    ok(name_is(0x2A, FALSE, 2, 1, L"S"), "Shift truncated");
    ok(name_is(0x1C, FALSE, 4, 3, L"Ent"), "Enter truncated");
    ok(name_is(0x11C, FALSE, 4, 3, L"Num"), "extended Enter truncated");
    ok(name_is(0x15B, FALSE, 2, 1, L"L"), "extended 0x5B (Left Windows) truncated");
    ok(name_is(0x45, TRUE, 2, 1, L"P"), "Pause");
    ok(name_is(0x45, TRUE, 1, 0, L""), "Pause, one WCHAR");
    ok(GetKeyNameTextW(key(0x15B, TRUE), NULL, 0) == 0, "no buffer");
    char a[16];
    memset(a, '#', sizeof a);
    ok(GetKeyNameTextA(key(0x7F, FALSE), a, 16) == 3 && !strcmp(a, "F16"), "GetKeyNameTextA scan 0x7F: '%.15s'", a);
    if (us && old != us) { ActivateKeyboardLayout(old, 0); UnloadKeyboardLayout(us); }
}

int main(int argc, char **argv)
{
    if (argc > 1) {
        if (!strcmp(argv[1], "copya")) return !put(CF_TEXT, CHILD, sizeof CHILD);
        if (!strcmp(argv[1], "reada")) return child_read();
        printf("unknown mode %s\n", argv[1]);
        return 2;
    }
    test_synthesis();
    test_cross_process();
    test_key_names();
    if (failures) { printf("%d of %d checks failed\n", failures, checks); return 1; }
    printf("WAVE_1116 OK (%d checks)\n", checks);
    return 0;
}
