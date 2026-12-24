/* Which language of a resource a program gets (NLS2-1, W19-155, W19-156, NLS2-5). The rows come from Windows 11 26100
 * (test_ui_language_1440.inc); tests/run_tests.sh sets the languages of the PC.
 *   rows          LC_ALL=en_US.UTF-8: thread, process and locale changes
 *   user de-DE    LANG=en_US.UTF-8 LC_TIME=de_DE.UTF-8: another user locale, the same display language
 *   pc de         LC_ALL=de_DE.UTF-8, and other PCs
 *   cost WHAT N   N lookups, for counting instructions */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "test_ui_language_1440.inc"
#define COUNT(a) (sizeof(a) / sizeof *(a))
static int fails;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); } } while (0)

typedef struct { ULONG_PTR type, name, lang; } res_path;
static LONG (WINAPI *ldr_find)(HMODULE, const res_path *, ULONG, void **);
static LONG (WINAPI *ldr_find_ex)(ULONG, HMODULE, const res_path *, ULONG, void **);
static BOOL (WINAPI *set_process)(DWORD, const WCHAR *, ULONG *);
static HMODULE mods[3];   /* the program, a DLL, the DLL as a data file */
static const char *mod_name[] = { "exe", "dll", "datafile" };

static WORD entry(HMODULE m, HRSRC r)
{
    const WORD *p = r ? LockResource(LoadResource(m, r)) : NULL;
    return p ? *p : GetLastError() == ERROR_RESOURCE_LANG_NOT_FOUND ? 0xFFFF : 0xEEEE;
}
static WORD given(HMODULE m, int name, WORD lang) { SetLastError(0); return entry(m, FindResourceExW(m, (LPCWSTR)RT_RCDATA, MAKEINTRESOURCEW(name), lang)); }
static WORD string(HMODULE m, int name) { char s[8] = "zz"; LoadStringA(m, (UINT)name * 16, s, sizeof s); return (WORD)strtoul(s, NULL, 16); }
static WORD message(HMODULE m, DWORD lang)
{
    char s[8] = "zz";
    FormatMessageA(FORMAT_MESSAGE_FROM_HMODULE | FORMAT_MESSAGE_IGNORE_INSERTS, m, 5, lang, s, sizeof s, NULL);
    return (WORD)strtoul(s, NULL, 16);
}
static WORD version(void)
{
    static BYTE b[2048];
    WCHAR me[MAX_PATH];
    VS_FIXEDFILEINFO *f = NULL;
    UINT n = 0;
    GetModuleFileNameW(NULL, me, MAX_PATH);
    return GetFileVersionInfoW(me, 0, sizeof b, b) && VerQueryValueW(b, L"\\", (void **)&f, &n) && f ? LOWORD(f->dwFileVersionLS) : 0xEEEE;
}
static WORD menu(HMODULE m, int name)
{
    char s[8] = "zz";
    HMENU h = LoadMenuA(m, MAKEINTRESOURCEA(name));
    GetMenuStringA(h, 0, s, sizeof s, MF_BYPOSITION);
    DestroyMenu(h);
    return (WORD)strtoul(s, NULL, 16);
}
static WORD keys(HMODULE m, int name)
{
    ACCEL a = { 0, 0, 0xEEEE };
    HACCEL h = LoadAcceleratorsA(m, MAKEINTRESOURCEA(name));
    CopyAcceleratorTableA(h, &a, 1);
    DestroyAcceleratorTable(h);
    return a.cmd;
}
static INT_PTR CALLBACK dialog_proc(HWND w, UINT m, WPARAM wp, LPARAM lp) { (void)w; (void)m; (void)wp; (void)lp; return FALSE; }
static WORD dialog(HMODULE m, int name)
{
    char s[8] = "zz";
    HWND w = CreateDialogParamA(m, MAKEINTRESOURCEA(name), NULL, dialog_proc, 0);
    GetWindowTextA(w, s, sizeof s);
    DestroyWindow(w);
    return (WORD)strtoul(s, NULL, 16);
}
/* every way to resource NAME without a language leads to WANT */
static void all_ways(const char *what, int name, WORD want)
{
    for (int i = 0; i < 3; i++) {
        HMODULE m = mods[i];
        res_path p = { (ULONG_PTR)RT_RCDATA, (ULONG_PTR)name, 0 };
        void *r = NULL;
        WORD g;
        g = given(m, name, 0); CHECK(g == want, "%s, %s, resource %d: FindResourceEx(0) %04X, not %04X", what, mod_name[i], name, g, want);
        g = entry(m, FindResourceW(m, MAKEINTRESOURCEW(name), (LPCWSTR)RT_RCDATA)); CHECK(g == want, "%s, %s, resource %d: FindResourceW %04X, not %04X", what, mod_name[i], name, g, want);
        g = entry(m, FindResourceA(m, MAKEINTRESOURCEA(name), (LPCSTR)RT_RCDATA)); CHECK(g == want, "%s, %s, resource %d: FindResourceA %04X, not %04X", what, mod_name[i], name, g, want);
        g = string(m, name); CHECK(g == want, "%s, %s, resource %d: LoadString %04X, not %04X", what, mod_name[i], name, g, want);
        if (i == 2) continue;
        HMODULE b = m ? m : GetModuleHandleW(NULL);
        g = ldr_find(b, &p, 3, &r) ? 0xEEEE : entry(m, r); CHECK(g == want, "%s, %s, resource %d: LdrFindResource_U %04X, not %04X", what, mod_name[i], name, g, want);
        g = ldr_find_ex(0, b, &p, 3, &r) ? 0xEEEE : entry(m, r); CHECK(g == want, "%s, %s, resource %d: LdrFindResourceEx_U %04X, not %04X", what, mod_name[i], name, g, want);
    }
}
static void other_kinds(const char *what, WORD want)   /* resource 8, and what a module has once in the same three languages */
{
    for (int i = 0; i < 2; i++) {
        WORD g;
        g = menu(mods[i], 8); CHECK(g == want, "%s, %s: LoadMenu %04X, not %04X", what, mod_name[i], g, want);
        g = keys(mods[i], 8); CHECK(g == want, "%s, %s: LoadAccelerators %04X, not %04X", what, mod_name[i], g, want);
        g = dialog(mods[i], 8); CHECK(g == want, "%s, %s: CreateDialogParam %04X, not %04X", what, mod_name[i], g, want);
        g = message(mods[i], 0); CHECK(g == want, "%s, %s: FormatMessage %04X, not %04X", what, mod_name[i], g, want);
        g = message(mods[i], 0x0400); CHECK(g == want, "%s, %s: FormatMessage(0400) %04X, not %04X", what, mod_name[i], g, want);
    }
    WORD g = version(); CHECK(g == want, "%s: GetFileVersionInfo %04X, not %04X", what, g, want);
}
static DWORD zz(const char *names, WCHAR *out)   /* "de-DE,fr-FR" as a MULTI_SZ; how many */
{
    DWORD n = 1;
    for (; *names; names++) { *out++ = *names == ',' ? 0 : (WCHAR)*names; n += *names == ','; }
    out[0] = out[1] = 0;
    return n;
}
static void step(const char *s)
{
    WCHAR w[64];
    ULONG n = 0;
    const char *p;
    CHECK(SetThreadPreferredUILanguages(0, NULL, NULL) && SetThreadLocale(LOCALE_USER_DEFAULT), "the state before %s", s);
    if ((p = strstr(s, "SetThreadLocale("))) CHECK(SetThreadLocale(strtoul(p + 16, NULL, 16)), "%s", s);
    if ((p = strstr(s, "SetThreadUILanguage("))) {
        WORD l = (WORD)strtoul(p + 20, NULL, 16);
        CHECK(SetThreadUILanguage(l) == l, "%s", s);
        if (strstr(p, "then_0")) CHECK(SetThreadUILanguage(0) == l, "%s", s);
    }
    if (!strncmp(s, "Preferred(", 10)) {
        char list[64];
        BOOL id = !strncmp(s + 10, "id_", 3);
        snprintf(list, sizeof list, "%s", s + (id ? 13 : 10));
        *strchr(list, ')') = 0;
        DWORD want = zz(list, w);
        CHECK(SetThreadPreferredUILanguages(id ? MUI_LANGUAGE_ID : MUI_LANGUAGE_NAME, w, &n) && n == want, "%s: %lu languages", s, n);
    }
}
static void lists(const char *what, WORD ui, const char *want)
{
    WCHAR w[512];
    char s[512], ids[8];
    ULONG n = 0, len = 512;
    CHECK(GetThreadUILanguage() == ui, "%s: GetThreadUILanguage %04X, not %04X", what, GetThreadUILanguage(), ui);
    CHECK(GetThreadPreferredUILanguages(MUI_LANGUAGE_NAME | MUI_MERGE_USER_FALLBACK | MUI_MERGE_SYSTEM_FALLBACK, &n, w, &len), "%s: the list", what);
    int at = snprintf(s, sizeof s, "%lu:", n);
    for (ULONG i = 0; i < len; i++) s[at++] = w[i] ? (char)w[i] : ',';
    s[at] = 0;
    CHECK(!strcmp(s, want), "%s: list %s, not %s", what, s, want);
    len = 512;
    snprintf(ids, sizeof ids, "%04X", ui);
    CHECK(GetThreadPreferredUILanguages(MUI_LANGUAGE_ID | MUI_MERGE_USER_FALLBACK | MUI_MERGE_SYSTEM_FALLBACK, &n, w, &len) && w[0] == ids[0] && w[1] == ids[1] && w[2] == ids[2] && w[3] == ids[3] && !w[4],
          "%s: the list as numbers", what);
}
static void check_rows(const char *group, const char *who)
{
    static const WORD langs[] = { 0x0407, 0x0807, 0x0007, 0x0009, 0x0411 }, neutral[] = { 0x0800, 0x0C00, 0x1000, 0x1400 };
    int done = 0;
    for (size_t r = 0; r < COUNT(rows); r++) {
        if (strcmp(rows[r].group, group) || (who && strcmp(rows[r].who, who))) continue;
        char what[128];
        snprintf(what, sizeof what, "%s %s %s", group, rows[r].who, rows[r].step);
        if (!strcmp(group, "process")) {
            WCHAR w[64];
            ULONG n = 0;
            DWORD want = zz(rows[r].who, w);
            CHECK(set_process(MUI_LANGUAGE_NAME, w, &n) && n == want, "%s: the process list", what);
        }
        step(rows[r].step);
        lists(what, rows[r].ui, rows[r].list);
        for (size_t s = 0; s < COUNT(sets); s++) {
            if (rows[r].found[s].zero == 1) continue;
            done++;
            all_ways(what, (int)s + 1, rows[r].found[s].zero);
            for (int i = 0; i < 3; i++) {
                WORD g = given(mods[i], (int)s + 1, 0x0400);
                CHECK(g == rows[r].found[s].x0400, "%s, %s, %s: 0400 gives %04X, not %04X", what, mod_name[i], sets[s].langs, g, rows[r].found[s].x0400);
                for (size_t k = 0; k < COUNT(neutral); k++) {
                    g = given(mods[i], (int)s + 1, neutral[k]);
                    CHECK(g == rows[r].found[s].x0800, "%s, %s, %s: %04X gives %04X, not %04X", what, mod_name[i], sets[s].langs, neutral[k], g, rows[r].found[s].x0800);
                }
                for (size_t k = 0; k < COUNT(langs); k++) {
                    g = given(mods[i], (int)s + 1, langs[k]);
                    CHECK(g == sets[s].given[k], "%s, %s, %s: %04X gives %04X, not %04X", what, mod_name[i], sets[s].langs, langs[k], g, sets[s].given[k]);
                }
            }
        }
        if (rows[r].found[7].zero != 1) other_kinds(what, rows[r].found[7].zero);
    }
    CHECK(done, "no rows for %s %s", group, who ? who : "");
    set_process(0, NULL, NULL);
    step("start");
}
/* a thread's languages are its own; those of the process hold for a thread that has looked something up before */
static HANDLE go, looked;
static DWORD WINAPI other_thread(void *arg)
{
    (void)arg;
    WORD first = given(NULL, 8, 0);
    SetEvent(looked);
    WaitForSingleObject(go, INFINITE);
    return MAKELONG(first, given(NULL, 8, 0));
}
static void threads(void)
{
    DWORD got = 0;
    SetThreadUILanguage(0x0411);
    CHECK(given(NULL, 8, 0) == 0x0411, "the thread's own language");
    go = CreateEventW(NULL, FALSE, FALSE, NULL); looked = CreateEventW(NULL, FALSE, FALSE, NULL);
    HANDLE t = CreateThread(NULL, 0, other_thread, NULL, 0, NULL);
    WaitForSingleObject(looked, INFINITE);
    set_process(MUI_LANGUAGE_NAME, L"de-DE\0", NULL);
    SetEvent(go);
    WaitForSingleObject(t, INFINITE);
    GetExitCodeThread(t, &got);
    CHECK(LOWORD(got) == 0x0409 && HIWORD(got) == 0x0407, "the other thread got %04X, then %04X", LOWORD(got), HIWORD(got));
    CHECK(given(NULL, 8, 0) == 0x0411, "the thread's own language comes first");
    set_process(0, NULL, NULL);
    step("start");
}
/* PCs in other languages, by the recorded order. {0404,0409} on a PC with neither is not recorded: English, as Titania always gave. */
static const struct { const char *pc; WORD ui; WORD want[14]; } pcs[] = {
    { "en", 0x0409, { 0, 0x0407, 0, 0x0411, 0x0407, 0x0400, 0x0411, 0x0409, 0, 0x0407, 0x0409, 0x0009, 0x0409, 0x0409 } },
    { "de", 0x0407, { 0, 0x0407, 0, 0x0411, 0x0407, 0x0407, 0x0411, 0x0407, 0, 0x0407, 0x0007, 0x0407, 0x0407, 0x0409 } },
    { "at", 0x0C07, { 0, 0x0407, 0, 0x0C07, 0x0407, 0x0407, 0x0411, 0x0407, 0, 0x0407, 0x0007, 0x0407, 0x0C07, 0x0409 } },
    { "ja", 0x0411, { 0, 0x0411, 0, 0x0411, 0x0407, 0x0411, 0x0411, 0x0411, 0, 0x0407, 0x0409, 0x0411, 0x0409, 0x0409 } },
    { "hk", 0x0C04, { 0, 0x0407, 0, 0x0411, 0x0407, 0x0400, 0x0C04, 0x0409, 0, 0x0407, 0x0409, 0x0009, 0x0409, 0x0404 } },
};
static void check_pc(const char *pc)
{
    size_t i = 0;
    while (i < COUNT(pcs) && strcmp(pcs[i].pc, pc)) i++;
    if (i == COUNT(pcs)) { CHECK(0, "no PC %s", pc); return; }
    WORD ui = pcs[i].ui;
    CHECK(GetUserDefaultUILanguage() == ui && GetThreadUILanguage() == ui, "PC %s: UI language %04X", pc, GetUserDefaultUILanguage());
    for (int n = 1; n <= 14; n++) all_ways(pc, n, pcs[i].want[n - 1]);
    other_kinds(pc, pcs[i].want[7]);
    /* the texts of the system are there in the language the PC reports */
    char s[128];
    const DWORD flags = FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS;
    const WORD ok[] = { 0, 0x0400, ui };
    for (size_t k = 0; k < COUNT(ok); k++) {
        DWORD n = FormatMessageA(flags, NULL, ERROR_ACCESS_DENIED, ok[k], s, sizeof s, NULL);
        CHECK(n == 19 && !strcmp(s, "Access is denied.\r\n"), "PC %s: the system's text for language %04X: %lu, error %lu", pc, ok[k], n, GetLastError());
    }
    SetLastError(0);
    CHECK(!FormatMessageA(flags, NULL, ERROR_ACCESS_DENIED, 0x0435, s, sizeof s, NULL) && GetLastError() == ERROR_MUI_FILE_NOT_FOUND, "PC %s: Zulu: error %lu", pc, GetLastError());
    if (ui == 0x0407) {   /* not in a sister language of the display language (NLR-1) */
        SetLastError(0);
        DWORD n = FormatMessageA(flags, NULL, ERROR_ACCESS_DENIED, 0x0807, s, sizeof s, NULL);
        CHECK(!n && GetLastError() == ERROR_MUI_FILE_NOT_FOUND, "PC %s: Swiss German: %lu, error %lu", pc, n, GetLastError());
    }
}
static void check_nt(void)   /* ntdll names the same UI languages as kernel32 */
{
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    LONG (WINAPI *user)(LANGID *) = (void *)GetProcAddress(nt, "NtQueryDefaultUILanguage");
    LONG (WINAPI *install)(LANGID *) = (void *)GetProcAddress(nt, "NtQueryInstallUILanguage");
    LONG (WINAPI *either)(LANGID *, BOOLEAN) = (void *)GetProcAddress(nt, "RtlpQueryDefaultUILanguage");
    LANGID l = 0;
    CHECK(!user(&l) && l == GetUserDefaultUILanguage(), "NtQueryDefaultUILanguage %04X", l);
    CHECK(!install(&l) && l == GetSystemDefaultUILanguage(), "NtQueryInstallUILanguage %04X", l);
    if (either) CHECK(!either(&l, TRUE) && l == GetSystemDefaultUILanguage(), "RtlpQueryDefaultUILanguage %04X", l);
}
static int cost(const char *what, int n)
{
    WCHAR s[16];
    if (!strcmp(what, "one")) while (n-- > 0) FindResourceW(NULL, MAKEINTRESOURCEW(10), (LPCWSTR)RT_RCDATA);
    else if (!strcmp(what, "three")) while (n-- > 0) FindResourceW(NULL, MAKEINTRESOURCEW(8), (LPCWSTR)RT_RCDATA);
    else if (!strcmp(what, "string")) while (n-- > 0) LoadStringW(NULL, 160, s, 16);
    else while (n-- > 0) GetThreadUILanguage();
    return 0;
}
int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc > 3) return cost(argv[2], atoi(argv[3]));
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    ldr_find = (void *)GetProcAddress(nt, "LdrFindResource_U");
    ldr_find_ex = (void *)GetProcAddress(nt, "LdrFindResourceEx_U");
    set_process = (void *)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "SetProcessPreferredUILanguages");
    mods[2] = LoadLibraryExW(L"test_ui_language_1440_dll.dll", NULL, LOAD_LIBRARY_AS_DATAFILE);
    mods[1] = LoadLibraryW(L"test_ui_language_1440_dll.dll");
    CHECK(mods[1] && mods[2] && ((ULONG_PTR)mods[2] & 3), "the DLL: %p %p, error %lu", mods[1], mods[2], GetLastError());
    if (fails) return 1;
    if (argc == 2 && !strcmp(argv[1], "rows")) { check_rows("sets", NULL); check_rows("process", NULL); threads(); }
    else if (argc == 3 && !strcmp(argv[1], "user")) { check_rows("user", argv[2]); check_nt(); }
    else if (argc == 3 && !strcmp(argv[1], "pc")) check_pc(argv[2]);
    else { printf("rows, user NAME, pc NAME, cost WHAT N\n"); return 2; }
    if (fails) { printf("UI LANGUAGE: %d failures\n", fails); return 1; }
    printf("UI LANGUAGE OK\n");
    return 0;
}
