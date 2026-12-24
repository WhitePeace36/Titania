/* What the start of a small program does not do any more (R2), and that nothing a program sees changed by it. tests/start_cost_1440.sh
 * runs it. start: only a start. hold: one that stays. locale: the user's locale as this process has it. locales: the same line for each usual locale by its name.
 * sqlite: winsqlite3's data export sqlite3_version, read before any function of the DLL was called. */
#include <windows.h>
#include <stdio.h>
#include <string.h>

static const char *const names[] = { "en-US", "en-GB", "en-CA", "en-AU", "de-DE", "de-AT", "de-CH", "fr-FR", "fr-CA", "fr-BE", "fr-CH", "es-ES", "es-MX",
    "es-AR", "it-IT", "pt-BR", "pt-PT", "nl-NL", "nl-BE", "pl-PL", "ru-RU", "uk-UA", "cs-CZ", "sk-SK", "hu-HU", "ro-RO", "bg-BG", "el-GR", "tr-TR",
    "sv-SE", "da-DK", "fi-FI", "nb-NO", "ja-JP", "ko-KR", "zh-CN", "zh-TW", "th-TH", "vi-VN", "id-ID" };

static void line(const WCHAR *name, const WCHAR *ask, LCID lcid)
{
    static const LCTYPE types[] = { LOCALE_SENGLISHLANGUAGENAME, LOCALE_SENGLISHCOUNTRYNAME, LOCALE_SNATIVELANGNAME, LOCALE_SSHORTDATE, LOCALE_SDECIMAL,
        LOCALE_SCURRENCY, LOCALE_IDEFAULTANSICODEPAGE, LOCALE_ILANGUAGE, LOCALE_SPARENT, LOCALE_SSORTNAME };
    printf("%ls %04lx", name, lcid);
    for (int i = 0; i < (int)(sizeof types / sizeof *types); i++) {
        WCHAR b[128] = { 0 };
        if (!GetLocaleInfoEx(ask, types[i], b, 128)) printf(" error=%lu", GetLastError());
        printf(" ");
        for (WCHAR *p = b; *p; p++) printf(*p > 32 && *p < 127 ? "%c" : "<%x>", *p);
    }
    puts("");
}

int main(int argc, char **argv)
{
    const char *mode = argc > 1 ? argv[1] : "start";
    if (!strcmp(mode, "locale")) {
        WCHAR n[LOCALE_NAME_MAX_LENGTH] = { 0 };
        if (!GetUserDefaultLocaleName(n, LOCALE_NAME_MAX_LENGTH)) return 1;
        if (GetThreadLocale() != GetUserDefaultLCID() || LocaleNameToLCID(n, 0) != GetUserDefaultLCID()) { puts("FAIL: LCIDs of one locale differ"); return 1; }
        line(n, LOCALE_NAME_USER_DEFAULT, GetUserDefaultLCID());
    } else if (!strcmp(mode, "locales")) {
        for (int i = 0; i < (int)(sizeof names / sizeof *names); i++) {
            WCHAR n[16]; MultiByteToWideChar(CP_ACP, 0, names[i], -1, n, 16);
            line(n, n, LocaleNameToLCID(n, 0));
        }
    } else if (!strcmp(mode, "sqlite")) {
        HMODULE h = LoadLibraryA("winsqlite3.dll");
        const char *data = (const char *)(void *)GetProcAddress(h, "sqlite3_version");
        char before[64] = "";
        if (data) lstrcpynA(before, data, sizeof before);
        const char *(WINAPI *version)(void) = (const char *(WINAPI *)(void))(void *)GetProcAddress(h, "sqlite3_libversion");
        const char *v = version ? version() : NULL;
        printf("sqlite3_version %s, sqlite3_libversion %s\n", before, v ? v : "-");
        if (!v || !*before || strcmp(before, v)) { puts("FAIL: sqlite3_version is not the library's"); return 1; }
        puts("START COST 1440 OK");
    } else if (!strcmp(mode, "hold")) Sleep(20000);
    else puts("START COST started");
    return 0;
}
