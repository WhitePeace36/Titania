/*
 * Topic 549: kernelbase.dll Wave KB-4 — 56 NLS, Locale, MUI, TimeZone, String,
 * Console & Shlwapi exports regression test (18 shared kernel32 + 38 kb-only).
 */
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <wchar.h>
#include "k32_names.h"

static int fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL %s:%d: " fmt " (le=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
        fails++; \
    } \
} while (0)

#ifndef STATUS_SUCCESS
#define STATUS_SUCCESS ((LONG)0x00000000L)
#endif
#ifndef STATUS_ACCESS_VIOLATION
#define STATUS_ACCESS_VIOLATION ((LONG)0xC0000005L)
#endif
#ifndef STATUS_INVALID_HANDLE
#define STATUS_INVALID_HANDLE ((LONG)0xC0000008L)
#endif
#ifndef STATUS_INVALID_PARAMETER
#define STATUS_INVALID_PARAMETER ((LONG)0xC000000DL)
#endif

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    char *Buffer;
} T_ANSI_STRING;

typedef struct {
    ULONGLONG Ptr;
    ULONG Size;
    union {
        ULONG Reserved;
        struct {
            BYTE Type;
            BYTE Reserved1;
            USHORT Reserved2;
        };
    };
} T_EVENT_DATA_DESC;

static const char *const kShared18[] = {
    /* Documented shared (5) */
    "GetDurationFormatEx",
    "GetStringScripts",
    "GetUILanguageInfo",
    "SetDynamicTimeZoneInformation",
    "VerifyScripts",
    /* Console shared (5) */
    "GetConsoleAliasExesA",
    "GetConsoleAliasExesW",
    "GetConsoleAliasesA",
    "GetConsoleAliasesW",
    "SetLastConsoleEventActive",
    /* Undocumented shared (8) */
    "GetEraNameCountedString",
    "LoadStringBaseExW",
    "NlsCheckPolicy",
    "NlsEventDataDescCreate",
    "NlsGetCacheUpdateCount",
    "NlsUpdateLocale",
    "NlsUpdateSystemLocale",
    "NlsWriteEtwEvent",
};

static const char *const kKbOnly38[] = {
    /* Documented kb-only (2) */
    "LoadStringByReference",
    "StrChrNIW",
    /* Undocumented kb-only (36; the first 3: recorded, q1440_exports_x64/x86.tsv) */
    "GetCPFileNameFromRegistry",
    "IsTimeZoneRedirectionEnabled",
    "SetClientTimeZoneInformation",
    "CloseGlobalizationUserSettingsKey",
    "GetCPHashNode",
    "GetCalendar",
    "GetEightBitStringToUnicodeSizeRoutine",
    "GetEightBitStringToUnicodeStringRoutine",
    "GetFallbackDisplayName",
    "GetLocaleInfoHelper",
    "GetNamedLocaleHashNode",
    "GetPtrCalData",
    "GetPtrCalDataArray",
    "GetStringTableEntry",
    "GetUnicodeStringToEightBitSizeRoutine",
    "GetUnicodeStringToEightBitStringRoutine",
    "GetUserInfo",
    "GetUserInfoWord",
    "GetUserOverrideString",
    "GetUserOverrideWord",
    "InternalLcidToName",
    "Internal_EnumSystemLocales",
    "InvalidateTzSpecificCache",
    "IsGlobalizationUserSettingsKeyRedirected",
    "NlsDispatchAnsiEnumProc",
    "NlsGetACPFromLocale",
    "NlsIsUserDefaultLocale",
    "NotifyRedirectedStringChange",
    "OpenGlobalizationUserSettingsKey",
    "SHLoadIndirectStringInternal",
    "SetClientDynamicTimeZoneInformation",
    "SpecialMBToWC",
    "StrChrA_MB",
    "_AddMUIStringToCache",
    "_GetMUIStringFromCache",
    "_OpenMuiStringCache",
};

static void *get_kb(const char *name)
{
    HMODULE kb = GetModuleHandleA("kernelbase.dll");
    return kb ? (void *)GetProcAddress(kb, name) : NULL;
}

static void *get_k32(const char *name)
{
    return (void *)k32_fn(name);
}

static void test_resolution_and_hygiene(void)
{
    printf("1. Resolution & kernelbase/kernel32 hygiene (18 shared + 38 kb-only = 56)\n");
    HMODULE kb  = GetModuleHandleA("kernelbase.dll");
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    CHECK(kb != NULL, "kernelbase.dll loaded");
    CHECK(k32 != NULL, "kernel32.dll loaded");
    CHECK(sizeof(kShared18) / sizeof(kShared18[0]) == 18, "shared count == 18");
    CHECK(sizeof(kKbOnly38) / sizeof(kKbOnly38[0]) == 38, "kb-only count == 38");

    for (size_t i = 0; i < sizeof(kShared18) / sizeof(kShared18[0]); i++) {
        void *pkb  = (void *)GetProcAddress(kb, kShared18[i]);
        void *pk32 = (void *)GetProcAddress(k32, kShared18[i]);
        CHECK(pkb != NULL, "shared %s missing on kernelbase", kShared18[i]);
        CHECK((pk32 != NULL) == k32_recorded(kShared18[i]), "shared %s on kernel32: %p", kShared18[i], pk32);
    }
    for (size_t i = 0; i < sizeof(kKbOnly38) / sizeof(kKbOnly38[0]); i++) {
        void *pkb  = (void *)GetProcAddress(kb, kKbOnly38[i]);
        void *pk32 = (void *)GetProcAddress(k32, kKbOnly38[i]);
        CHECK(pkb != NULL, "kb-only %s missing on kernelbase", kKbOnly38[i]);
        CHECK(pk32 == NULL, "kb-only %s leaked onto kernel32", kKbOnly38[i]);
    }
}

static void test_duration_format(void)
{
    printf("2. GetDurationFormatEx (100ns ticks, SYSTEMTIME, rollover, quotes, i386 64-bit arg)\n");
    typedef int (WINAPI *fn_t)(const WCHAR *, DWORD, const SYSTEMTIME *, ULONGLONG, const WCHAR *, WCHAR *, int);
    fn_t fn = (fn_t)get_k32("GetDurationFormatEx");
    CHECK(fn != NULL, "GetDurationFormatEx resolved");
    if (!fn) return;

    WCHAR buf[128];
    /* 1h 1m 1s + 250ms = 3661.25s = 36612500000 100ns ticks */
    ULONGLONG ticks = 36612500000ULL;
    int n = fn(L"en-US", 0, NULL, ticks, L"hh:mm:ss.ff", buf, 128);
    CHECK(n == 12 && wcscmp(buf, L"01:01:01.25") == 0, "hh:mm:ss.ff got '%ls' (%d)", buf, n);

    /* Rollover into minutes when hours omitted */
    n = fn(L"en-US", 0, NULL, ticks, L"m:ss", buf, 128);
    CHECK(n == 6 && wcscmp(buf, L"61:01") == 0, "rollover m:ss got '%ls' (%d)", buf, n);

    /* Rollover into seconds when hours/minutes omitted */
    n = fn(NULL, 0, NULL, 1250000000ULL, L"s 'sec'", buf, 128);
    CHECK(n == 8 && wcscmp(buf, L"125 sec") == 0, "rollover s 'sec' got '%ls' (%d)", buf, n);

    /* Quoted literals & escaped single quote */
    n = fn(L"", 0, NULL, 900610000000ULL, L"d'd''s' hh:mm:ss", buf, 128);
    CHECK(n > 0 && wcscmp(buf, L"1d's 01:01:01") == 0, "quoted literal got '%ls' (%d)", buf, n);

    /* SYSTEMTIME input */
    SYSTEMTIME st;
    memset(&st, 0, sizeof(st));
    st.wDay = 2; st.wHour = 3; st.wMinute = 4; st.wSecond = 5; st.wMilliseconds = 678;
    n = fn(L"en-US", 0, &st, 0, L"d'd' hh:mm:ss.fff", buf, 128);
    CHECK(n > 0 && wcscmp(buf, L"2d 03:04:05.678") == 0, "SYSTEMTIME got '%ls' (%d)", buf, n);

    /* Size query & insufficient buffer */
    int need = fn(L"en-US", 0, &st, 0, L"hh:mm:ss", NULL, 0);
    CHECK(need == 9, "size query need=%d (expected 9)", need);
    SetLastError(0);
    n = fn(L"en-US", 0, &st, 0, L"hh:mm:ss", buf, 4);
    CHECK(n == 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER, "small buf failed properly");

    /* Precedence: when both lpDuration and ullDuration are non-zero, lpDuration takes precedence (MSDN) */
    n = fn(L"en-US", 0, &st, 99999999999ULL, L"d'd' hh:mm:ss.fff", buf, 128);
    CHECK(n > 0 && wcscmp(buf, L"2d 03:04:05.678") == 0, "lpDuration takes precedence over ullDuration: '%ls' (%d)", buf, n);

    /* Non-zero dwFlags with custom lpFormat rejected with ERROR_INVALID_FLAGS (MSDN) */
    SetLastError(0);
    n = fn(L"en-US", LOCALE_NOUSEROVERRIDE, NULL, 0, L"hh:mm:ss", buf, 128);
    CHECK(n == 0 && GetLastError() == ERROR_INVALID_FLAGS, "dwFlags != 0 with lpFormat rejected");

    /* Invalid flags */
    SetLastError(0);
    n = fn(L"en-US", 0x1234, NULL, 0, NULL, buf, 128);
    CHECK(n == 0 && GetLastError() == ERROR_INVALID_FLAGS, "invalid flags rejected");

    /* Bad pointer */
    SetLastError(0);
    n = fn(L"en-US", 0, (const SYSTEMTIME *)(uintptr_t)0x10, 0, L"hh:mm:ss", buf, 128);
    CHECK(n == 0 && GetLastError() == ERROR_NOACCESS, "bad lpDuration probed");
}

static void test_scripts(void)
{
    printf("3. GetStringScripts & VerifyScripts\n");
    typedef int  (WINAPI *gss_t)(DWORD, const WCHAR *, int, WCHAR *, int);
    typedef BOOL (WINAPI *vs_t)(DWORD, const WCHAR *, int, const WCHAR *, int);
    gss_t pGSS = (gss_t)get_k32("GetStringScripts");
    vs_t  pVS  = (vs_t)get_k32("VerifyScripts");
    CHECK(pGSS && pVS, "GetStringScripts & VerifyScripts resolved");
    if (!pGSS || !pVS) return;

    WCHAR out[128];
    int n = pGSS(0, L"Hello 123!", -1, out, 128);
    CHECK(n == 6 && wcscmp(out, L"Latn;") == 0, "ASCII Latin got '%ls' (%d)", out, n);

    /* GSS_ALLOW_INHERITED_COMMON (1) includes Zyyy */
    n = pGSS(1, L"Hello 123!", -1, out, 128);
    CHECK(n == 11 && wcscmp(out, L"Latn;Zyyy;") == 0, "Latin+Common got '%ls' (%d)", out, n);

    /* Mixed Cyrillic + Greek + Latin */
    const WCHAR mixed[] = { 'A', ' ', 0x041F, 0x0440, ' ', 0x03A9, 0 }; /* A Пр Ω */
    n = pGSS(0, mixed, -1, out, 128);
    CHECK(n == 16 && wcscmp(out, L"Cyrl;Grek;Latn;") == 0, "Mixed got '%ls' (%d)", out, n);

    /* Japanese Han + Hiragana + Katakana */
    const WCHAR jp[] = { 0x65E5, 0x3042, 0x30A2, 0 }; /* 日 あ ア */
    n = pGSS(0, jp, -1, out, 128);
    CHECK(wcscmp(out, L"Hani;Hira;Kana;") == 0, "JP got '%ls' (%d)", out, n);

    /* Hangul + Arabic + Hebrew + Devanagari */
    const WCHAR multi[] = { 0xAC00, 0x0627, 0x05D0, 0x0905, 0 };
    n = pGSS(0, multi, -1, out, 128);
    CHECK(wcscmp(out, L"Arab;Deva;Hang;Hebr;") == 0, "Multi got '%ls' (%d)", out, n);

    /* Size query & insufficient buffer */
    int need = pGSS(0, mixed, -1, NULL, 0);
    CHECK(need == 16, "GSS size query need=%d", need);
    SetLastError(0);
    n = pGSS(0, mixed, -1, out, 5);
    CHECK(n == 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER, "GSS small buf");

    /* VerifyScripts */
    SetLastError(0x1234);
    CHECK(pVS(0, L"Cyrl;Latn;", -1, L"Latn;", -1) == TRUE && GetLastError() == 0, "VS subset match");
    SetLastError(0x1234);
    CHECK(pVS(0, L"Cyrl;", -1, L"Latn;", -1) == FALSE && GetLastError() == ERROR_SUCCESS, "VS mismatch sets LE=0");
    CHECK(pVS(1 /* VS_ALLOW_LATIN */, L"Cyrl;", -1, L"Latn;", -1) == TRUE, "VS_ALLOW_LATIN allows Latn");
    SetLastError(0);
    CHECK(pVS(0, L"Bad", -1, L"Latn;", -1) == FALSE && GetLastError() == ERROR_INVALID_PARAMETER, "VS rejects malformed");
    SetLastError(0);
    CHECK(pVS(0, (const WCHAR *)(uintptr_t)0x10, -1, L"Latn;", -1) == FALSE && GetLastError() == ERROR_NOACCESS, "VS probes bad ptr");
}

static void test_ui_lang_and_indirect_strings(void)
{
    printf("4. GetUILanguageInfo, LoadStringByReference, SHLoadIndirectStringInternal, LoadStringBaseExW\n");
    typedef BOOL    (WINAPI *guil_t)(DWORD, const WCHAR *, WCHAR *, DWORD *, DWORD *);
    typedef BOOL    (WINAPI *lsbr_t)(DWORD, const WCHAR *, const WCHAR *, WCHAR *, ULONG, const WCHAR *, ULONG *);
    typedef HRESULT (WINAPI *shli_t)(const WCHAR *, WCHAR *, UINT, void **);
    typedef int     (WINAPI *lsbe_t)(HMODULE, UINT, WCHAR *, int, WORD);

    guil_t pGUIL = (guil_t)get_k32("GetUILanguageInfo");
    lsbr_t pLSBR = (lsbr_t)get_kb("LoadStringByReference");
    shli_t pSHLI = (shli_t)get_kb("SHLoadIndirectStringInternal");
    lsbe_t pLSBE = (lsbe_t)get_k32("LoadStringBaseExW");
    CHECK(pGUIL && pLSBR && pSHLI && pLSBE, "MUI/indirect string APIs resolved");
    if (!pGUIL || !pLSBR || !pSHLI || !pLSBE) return;

    DWORD attrs = 0, cch = 0;
    WCHAR fb[64];
    /* Query en-US */
    CHECK(pGUIL(0x8 /* MUI_LANGUAGE_NAME */, L"en-US\0", NULL, &cch, &attrs) == TRUE, "GetUILanguageInfo en-US query");
    CHECK((attrs & 0x61u) == 0x61u, "en-US attrs=0x%lx", (unsigned long)attrs);
    CHECK(cch >= 1, "en-US fallback cch=%lu", (unsigned long)cch);

    /* Query de-DE -> fallback en-US */
    cch = 0; attrs = 0;
    CHECK(pGUIL(0x8, L"de-DE\0", NULL, &cch, &attrs) == TRUE && cch >= 7, "de-DE fallback query cch=%lu", (unsigned long)cch);
    DWORD small_cch = 2;
    SetLastError(0);
    CHECK(pGUIL(0x8, L"de-DE\0", fb, &small_cch, &attrs) == FALSE && GetLastError() == ERROR_INSUFFICIENT_BUFFER, "de-DE small buf");
    cch = 64;
    CHECK(pGUIL(0x8, L"de-DE\0", fb, &cch, &attrs) == TRUE && wcscmp(fb, L"en-US") == 0, "de-DE fallback '%ls'", fb);

    /* Query by MUI_LANGUAGE_ID */
    cch = 64; attrs = 0;
    CHECK(pGUIL(0x4 /* MUI_LANGUAGE_ID */, L"0407\0", fb, &cch, &attrs) == TRUE && wcscmp(fb, L"0409") == 0, "0407 fallback '%ls'", fb);

    /* Invalid flags */
    SetLastError(0);
    CHECK(pGUIL(0xC, L"en-US\0", NULL, NULL, &attrs) == FALSE && GetLastError() == ERROR_INVALID_FLAGS, "GUIL invalid flags");

    /* LoadStringByReference plain string + size query */
    ULONG out_cch = 0;
    WCHAR sbuf[128];
    CHECK(pLSBR(0x8, L"en-US", L"Hello Plain Reference", NULL, 0, NULL, &out_cch) == TRUE && out_cch == 22, "LSBR size query=%lu", (unsigned long)out_cch);
    CHECK(pLSBR(0x8, L"en-US", L"Hello Plain Reference", sbuf, 128, NULL, &out_cch) == TRUE && wcscmp(sbuf, L"Hello Plain Reference") == 0, "LSBR plain copy");
    SetLastError(0);
    CHECK(pLSBR(0x8, L"en-US", L"@nonexistent_kb4_missing_999.dll,-42", sbuf, 128, NULL, NULL) == FALSE && GetLastError() != 0, "LSBR missing dll fails");
    /* Positive ID rejected per Win32 indirect string syntax (@dll,-id) */
    SetLastError(0);
    CHECK(pLSBR(0x8, L"en-US", L"@nonexistent_kb4_missing_999.dll,42", sbuf, 128, NULL, NULL) == FALSE && GetLastError() == ERROR_INVALID_PARAMETER,
          "LSBR positive id rejected");
    /* Output pointer not mutated when Buffer probe fails */
    out_cch = 0xCAFE;
    SetLastError(0);
    CHECK(pLSBR(0x8, L"en-US", L"Plain", (WCHAR *)(uintptr_t)0x10, 16, NULL, &out_cch) == FALSE &&
          GetLastError() == ERROR_NOACCESS && out_cch == 0xCAFE,
          "LSBR bad Buffer leaves pcchBufferOut untouched");

    /* Real @<pe>,-101 indirect resource string test via BeginUpdateResourceW/UpdateResourceW */
    WCHAR self_path[MAX_PATH], tmp_dir[MAX_PATH], tmp_pe[MAX_PATH];
    if (GetModuleFileNameW(NULL, self_path, MAX_PATH) > 0 &&
        GetTempPathW(MAX_PATH, tmp_dir) > 0 &&
        GetTempFileNameW(tmp_dir, L"kb4", 0, tmp_pe) > 0 &&
        CopyFileW(self_path, tmp_pe, FALSE)) {
        /* Build RT_STRING bundle for ID 101: bundle = (101>>4)+1 = 7, slot = 101&15 = 5 */
        const WCHAR res_txt[] = L"KB4 Indirect Resource OK";
        WORD txt_len = (WORD)wcslen(res_txt);
        WORD bundle[64];
        memset(bundle, 0, sizeof(bundle));
        /* slots 0..4 are length 0 (1 WORD each), slot 5 has length + chars */
        bundle[5] = txt_len;
        memcpy(&bundle[6], res_txt, txt_len * sizeof(WCHAR));
        DWORD bundle_bytes = (DWORD)((6 + txt_len + 10) * sizeof(WCHAR));
        HANDLE hUpd = BeginUpdateResourceW(tmp_pe, FALSE);
        if (hUpd) {
            BOOL ok_upd = UpdateResourceW(hUpd, MAKEINTRESOURCEW(6), MAKEINTRESOURCEW(7), 0x0409, bundle, bundle_bytes);
            BOOL ok_end = EndUpdateResourceW(hUpd, !ok_upd);
            if (ok_upd && ok_end) {
                WCHAR ref_str[MAX_PATH + 32];
                swprintf(ref_str, MAX_PATH + 32, L"@%ls,-101", tmp_pe);
                memset(sbuf, 0, sizeof(sbuf));
                out_cch = 0;
                CHECK(pLSBR(0x8, L"en-US", ref_str, sbuf, 128, NULL, &out_cch) == TRUE &&
                      wcscmp(sbuf, res_txt) == 0 && out_cch == (ULONG)(txt_len + 1),
                      "LSBR real @pe,-101 got '%ls' (%lu)", sbuf, (unsigned long)out_cch);

                memset(sbuf, 0, sizeof(sbuf));
                SetLastError(0x55BB);
                HRESULT hr_res = pSHLI(ref_str, sbuf, 128, NULL);
                CHECK(hr_res == S_OK && wcscmp(sbuf, res_txt) == 0 && GetLastError() == 0x55BB,
                      "SHLoadIndirectStringInternal real @pe,-101 got '%ls' hr=0x%lx", sbuf, (unsigned long)hr_res);

                HMODULE hResMod = LoadLibraryExW(tmp_pe, NULL, LOAD_LIBRARY_AS_DATAFILE);
                CHECK(hResMod != NULL, "LoadLibraryExW temp PE");
                if (hResMod) {
                    memset(sbuf, 0, sizeof(sbuf));
                    int n1 = pLSBE(hResMod, 101, sbuf, 128, 0x0409);
                    CHECK(n1 == (int)txt_len && wcscmp(sbuf, res_txt) == 0, "LoadStringBaseExW real id=101 got '%ls' (%d)", sbuf, n1);
                    const WCHAR *ro_ptr = NULL;
                    int n0 = pLSBE(hResMod, 101, (WCHAR *)&ro_ptr, 0, 0x0409);
                    CHECK(n0 == (int)txt_len && ro_ptr != NULL && wcsncmp(ro_ptr, res_txt, txt_len) == 0,
                          "LoadStringBaseExW cch=0 read-only ptr (%d)", n0);
                    FreeLibrary(hResMod);
                }
            }
        }
        DeleteFileW(tmp_pe);
    }

    /* SHLoadIndirectStringInternal plain + LastError preservation */
    SetLastError(0x55AA);
    HRESULT hr = pSHLI(L"Direct String", sbuf, 128, NULL);
    CHECK(hr == S_OK && wcscmp(sbuf, L"Direct String") == 0 && GetLastError() == 0x55AA, "SHLoadIndirectStringInternal plain & LE preserved");
    hr = pSHLI(L"TooLongString", sbuf, 4, NULL);
    CHECK(hr == HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER) && wcscmp(sbuf, L"Too") == 0 && GetLastError() == 0x55AA, "SHLoadIndirectStringInternal small buf & LE preserved");
    hr = pSHLI(NULL, sbuf, 128, NULL);
    CHECK(hr == E_INVALIDARG && GetLastError() == 0x55AA, "SHLoadIndirectStringInternal NULL");

    /* LoadStringBaseExW missing resource, out-of-range uID (>= 0x10000) & bad pointer */
    SetLastError(0);
    int r = pLSBE(GetModuleHandleW(NULL), 65000, sbuf, 64, 0x0409);
    CHECK(r == 0 && GetLastError() == ERROR_RESOURCE_NAME_NOT_FOUND, "LoadStringBaseExW missing id");
    SetLastError(0);
    r = pLSBE(GetModuleHandleW(NULL), 0x100000u, sbuf, 64, 0);
    CHECK(r == 0 && GetLastError() == ERROR_RESOURCE_NAME_NOT_FOUND, "LoadStringBaseExW uID=0x100000 safely rejected");
    SetLastError(0);
    r = pLSBE(GetModuleHandleW(NULL), 1, (WCHAR *)(uintptr_t)0x10, 16, 0);
    CHECK(r == 0 && GetLastError() == ERROR_NOACCESS, "LoadStringBaseExW bad ptr");
}

static void test_timezones(void)
{
    printf("5. SetDynamicTimeZoneInformation, SetClient[Dynamic]TimeZoneInformation, IsTimeZoneRedirectionEnabled, InvalidateTzSpecificCache\n");
    typedef BOOL (WINAPI *sdtz_t)(const DYNAMIC_TIME_ZONE_INFORMATION *);
    typedef BOOL (WINAPI *sctz_t)(const TIME_ZONE_INFORMATION *);
    typedef BOOL (WINAPI *itzr_t)(void);
    typedef void (WINAPI *itzc_t)(void);

    sdtz_t pSDTZ  = (sdtz_t)get_k32("SetDynamicTimeZoneInformation");
    sdtz_t pSCDTZ = (sdtz_t)get_kb("SetClientDynamicTimeZoneInformation");
    sctz_t pSCTZ  = (sctz_t)get_kb("SetClientTimeZoneInformation");
    itzr_t pITZR  = (itzr_t)get_kb("IsTimeZoneRedirectionEnabled");
    itzc_t pITZC  = (itzc_t)get_kb("InvalidateTzSpecificCache");
    CHECK(pSDTZ && pSCDTZ && pSCTZ && pITZR && pITZC, "TZ APIs resolved");
    if (!pSDTZ || !pSCDTZ || !pSCTZ || !pITZR || !pITZC) return;

    DYNAMIC_TIME_ZONE_INFORMATION orig_dtz;
    memset(&orig_dtz, 0, sizeof(orig_dtz));
    GetDynamicTimeZoneInformation(&orig_dtz);

    SetLastError(0x7711);
    CHECK(pITZR() == FALSE && GetLastError() == 0x7711, "IsTimeZoneRedirectionEnabled initially FALSE & LE preserved");

    /* SetDynamicTimeZoneInformation -> reflected by GetDynamicTimeZoneInformation AND GetTimeZoneInformation */
    DYNAMIC_TIME_ZONE_INFORMATION custom;
    memset(&custom, 0, sizeof(custom));
    custom.Bias = -120;
    wcscpy(custom.StandardName, L"KB4 Std Time");
    wcscpy(custom.DaylightName, L"KB4 Dst Time");
    wcscpy(custom.TimeZoneKeyName, L"KB4 Custom Zone");
    custom.DynamicDaylightTimeDisabled = TRUE;

    CHECK(pSDTZ(&custom) == TRUE, "SetDynamicTimeZoneInformation succeeded");

    DYNAMIC_TIME_ZONE_INFORMATION got_dtz;
    memset(&got_dtz, 0, sizeof(got_dtz));
    DWORD zid = GetDynamicTimeZoneInformation(&got_dtz);
    CHECK(zid != (DWORD)-1 && got_dtz.Bias == -120 && wcscmp(got_dtz.TimeZoneKeyName, L"KB4 Custom Zone") == 0,
          "GetDynamicTimeZoneInformation reflects override (bias=%ld key='%ls')", (long)got_dtz.Bias, got_dtz.TimeZoneKeyName);

    TIME_ZONE_INFORMATION got_tz;
    memset(&got_tz, 0, sizeof(got_tz));
    CHECK(GetTimeZoneInformation(&got_tz) != (DWORD)-1 && got_tz.Bias == -120 && wcscmp(got_tz.StandardName, L"KB4 Std Time") == 0,
          "GetTimeZoneInformation reflects DTZ override");

    /* SetClientTimeZoneInformation enables redirection */
    TIME_ZONE_INFORMATION ctz;
    memset(&ctz, 0, sizeof(ctz));
    ctz.Bias = 300;
    wcscpy(ctz.StandardName, L"Client Std");
    CHECK(pSCTZ(&ctz) == TRUE, "SetClientTimeZoneInformation succeeded");
    CHECK(pITZR() == TRUE, "IsTimeZoneRedirectionEnabled now TRUE");
    memset(&got_tz, 0, sizeof(got_tz));
    CHECK(GetTimeZoneInformation(&got_tz) != (DWORD)-1 && got_tz.Bias == 300, "GetTimeZoneInformation reflects client TZ");

    /* SetClientDynamicTimeZoneInformation */
    custom.Bias = -540;
    wcscpy(custom.TimeZoneKeyName, L"Tokyo Standard Time");
    CHECK(pSCDTZ(&custom) == TRUE, "SetClientDynamicTimeZoneInformation succeeded");
    memset(&got_dtz, 0, sizeof(got_dtz));
    CHECK(GetDynamicTimeZoneInformation(&got_dtz) != (DWORD)-1 && got_dtz.Bias == -540 && wcscmp(got_dtz.TimeZoneKeyName, L"Tokyo Standard Time") == 0,
          "GetDynamicTimeZoneInformation reflects client DTZ");

    /* InvalidateTzSpecificCache preserves LastError */
    SetLastError(0x8822);
    pITZC();
    CHECK(GetLastError() == 0x8822, "InvalidateTzSpecificCache preserved LE");

    /* Bad pointers */
    SetLastError(0);
    CHECK(pSDTZ(NULL) == FALSE && GetLastError() == ERROR_INVALID_PARAMETER, "SDTZ NULL");
    SetLastError(0);
    CHECK(pSDTZ((const DYNAMIC_TIME_ZONE_INFORMATION *)(uintptr_t)0x10) == FALSE && GetLastError() == ERROR_NOACCESS, "SDTZ bad ptr");

    /* Restore original TZ */
    pSDTZ(&orig_dtz);
}

static void test_console_aliases_and_event(void)
{
    printf("6. GetConsoleAliasesA/W, GetConsoleAliasExesA/W, SetLastConsoleEventActive\n");
    typedef BOOL  (WINAPI *addw_t)(const WCHAR *, const WCHAR *, const WCHAR *);
    typedef DWORD (WINAPI *gexesw_t)(WCHAR *, DWORD);
    typedef DWORD (WINAPI *gexesa_t)(char *, DWORD);
    typedef DWORD (WINAPI *galiw_t)(WCHAR *, DWORD, const WCHAR *);
    typedef DWORD (WINAPI *galia_t)(char *, DWORD, const char *);
    typedef DWORD (WINAPI *galiw_len_t)(const WCHAR *);
    typedef DWORD (WINAPI *gexesw_len_t)(void);
    typedef void  (WINAPI *slcea_t)(void);

    addw_t       pAddW     = (addw_t)get_k32("AddConsoleAliasW");
    gexesw_t     pExesW    = (gexesw_t)get_k32("GetConsoleAliasExesW");
    gexesa_t     pExesA    = (gexesa_t)get_k32("GetConsoleAliasExesA");
    galiw_t      pAliasesW = (galiw_t)get_k32("GetConsoleAliasesW");
    galia_t      pAliasesA = (galia_t)get_k32("GetConsoleAliasesA");
    galiw_len_t  pAliLenW  = (galiw_len_t)get_k32("GetConsoleAliasesLengthW");
    gexesw_len_t pExeLenW  = (gexesw_len_t)get_k32("GetConsoleAliasExesLengthW");
    slcea_t      pSLCEA    = (slcea_t)get_k32("SetLastConsoleEventActive");
    CHECK(pAddW && pExesW && pExesA && pAliasesW && pAliasesA && pAliLenW && pExeLenW && pSLCEA, "Console alias APIs resolved");
    if (!pAddW || !pExesW || !pExesA || !pAliasesW || !pAliasesA || !pAliLenW || !pExeLenW || !pSLCEA) return;

    CHECK(pAddW(L"ll", L"dir /w", L"kb4tool.exe") == TRUE, "AddConsoleAliasW ll");
    CHECK(pAddW(L"cls2", L"cls", L"kb4tool.exe") == TRUE, "AddConsoleAliasW cls2");

    DWORD exe_len_w = pExeLenW();
    CHECK(exe_len_w >= (DWORD)((wcslen(L"kb4tool.exe") + 1) * sizeof(WCHAR)), "GetConsoleAliasExesLengthW=%lu", (unsigned long)exe_len_w);

    WCHAR wbuf[256];
    DWORD got = pExesW(wbuf, sizeof(wbuf));
    CHECK(got == exe_len_w && wcsstr(wbuf, L"kb4tool.exe") != NULL, "GetConsoleAliasExesW got=%lu '%ls'", (unsigned long)got, wbuf);

    char abuf[256];
    DWORD got_a = pExesA(abuf, sizeof(abuf));
    CHECK(got_a > 0 && strstr(abuf, "kb4tool.exe") != NULL, "GetConsoleAliasExesA got=%lu '%s'", (unsigned long)got_a, abuf);

    DWORD ali_len_w = pAliLenW(L"kb4tool.exe");
    CHECK(ali_len_w > 0, "GetConsoleAliasesLengthW=%lu", (unsigned long)ali_len_w);
    got = pAliasesW(wbuf, sizeof(wbuf), L"kb4tool.exe");
    CHECK(got == ali_len_w, "GetConsoleAliasesW bytes=%lu (expected %lu)", (unsigned long)got, (unsigned long)ali_len_w);

    got_a = pAliasesA(abuf, sizeof(abuf), "kb4tool.exe");
    CHECK(got_a > 0, "GetConsoleAliasesA bytes=%lu", (unsigned long)got_a);
    /* Verify "cls2=cls" and "ll=dir /w" present in NUL-separated list */
    int found_ll = 0, found_cls2 = 0;
    for (DWORD pos = 0; pos < got_a; ) {
        if (strcmp(abuf + pos, "ll=dir /w") == 0) found_ll = 1;
        if (strcmp(abuf + pos, "cls2=cls") == 0) found_cls2 = 1;
        pos += (DWORD)strlen(abuf + pos) + 1;
    }
    CHECK(found_ll && found_cls2, "GetConsoleAliasesA contains both aliases");

    /* Small buffer fails with ERROR_INSUFFICIENT_BUFFER */
    SetLastError(0);
    CHECK(pAliasesW(wbuf, 4, L"kb4tool.exe") == 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER, "GetConsoleAliasesW small buf");
    SetLastError(0);
    CHECK(pAliasesW((WCHAR *)(uintptr_t)0x10, 64, L"kb4tool.exe") == 0 && GetLastError() == ERROR_NOACCESS, "GetConsoleAliasesW bad ptr");

    /* Clean up aliases */
    pAddW(L"ll", NULL, L"kb4tool.exe");
    pAddW(L"cls2", NULL, L"kb4tool.exe");

    /* SetLastConsoleEventActive preserves LastError */
    SetLastError(0x9933);
    pSLCEA();
    CHECK(GetLastError() == 0x9933, "SetLastConsoleEventActive preserved LE");
}

static void test_eight_bit_routines(void)
{
    printf("7. GetEightBitString*/GetUnicodeString* guest-callable PE routine getters\n");
    typedef void *(WINAPI *getter_t)(void);
    typedef DWORD (WINAPI *size_fn_t)(const T_ANSI_STRING *);

    getter_t p8ToUSz  = (getter_t)get_kb("GetEightBitStringToUnicodeSizeRoutine");
    getter_t p8ToUStr = (getter_t)get_kb("GetEightBitStringToUnicodeStringRoutine");
    getter_t pUTo8Sz  = (getter_t)get_kb("GetUnicodeStringToEightBitSizeRoutine");
    getter_t pUTo8Str = (getter_t)get_kb("GetUnicodeStringToEightBitStringRoutine");
    CHECK(p8ToUSz && p8ToUStr && pUTo8Sz && pUTo8Str, "4 routine getters resolved");
    if (!p8ToUSz || !p8ToUStr || !pUTo8Sz || !pUTo8Str) return;

    HMODULE hNt = GetModuleHandleA("ntdll.dll");
    SetFileApisToANSI();
    SetLastError(0x4242);
    void *fn1 = p8ToUSz();
    void *fn2 = p8ToUStr();
    void *fn3 = pUTo8Sz();
    void *fn4 = pUTo8Str();
    CHECK(GetLastError() == 0x4242, "routine getters preserved LE");
    CHECK(fn1 == (void *)GetProcAddress(hNt, "RtlAnsiStringToUnicodeSize"), "ANSI 8->U size matches ntdll");
    CHECK(fn2 == (void *)GetProcAddress(hNt, "RtlAnsiStringToUnicodeString"), "ANSI 8->U str matches ntdll");
    CHECK(fn3 == (void *)GetProcAddress(hNt, "RtlUnicodeStringToAnsiSize"), "ANSI U->8 size matches ntdll");
    CHECK(fn4 == (void *)GetProcAddress(hNt, "RtlUnicodeStringToAnsiString"), "ANSI U->8 str matches ntdll");

    /* Actually invoke returned guest function pointer! */
    char hello[] = "Hello";
    T_ANSI_STRING as = { 5, 6, hello };
    DWORD usz = ((size_fn_t)fn1)(&as);
    CHECK(usz == 12, "calling returned RtlAnsiStringToUnicodeSize('Hello') == %lu (expected 12)", (unsigned long)usz);

    /* Switch to OEM and verify pointers update to RtlOem* */
    SetFileApisToOEM();
    CHECK(p8ToUSz() == (void *)GetProcAddress(hNt, "RtlOemStringToUnicodeSize"), "OEM 8->U size matches ntdll");
    CHECK(p8ToUStr() == (void *)GetProcAddress(hNt, "RtlOemStringToUnicodeString"), "OEM 8->U str matches ntdll");
    CHECK(pUTo8Sz() == (void *)GetProcAddress(hNt, "RtlUnicodeStringToOemSize"), "OEM U->8 size matches ntdll");
    CHECK(pUTo8Str() == (void *)GetProcAddress(hNt, "RtlUnicodeStringToOemString"), "OEM U->8 str matches ntdll");
    SetFileApisToANSI();
}

static void test_strchr_and_codepage(void)
{
    printf("8. StrChrNIW, StrChrA_MB, GetCPFileNameFromRegistry, GetCPHashNode, SpecialMBToWC\n");
    typedef WCHAR *(WINAPI *strchrniw_t)(const WCHAR *, WCHAR, UINT);
    typedef char  *(WINAPI *strchra_mb_t)(const char *, WORD, DWORD);
    typedef BOOL   (WINAPI *gcpfn_t)(UINT, WCHAR *, ULONG);
    typedef void  *(WINAPI *gcphn_t)(UINT);
    typedef int    (WINAPI *smb2wc_t)(void *, DWORD, const char *, int, WCHAR *, int);

    strchrniw_t pNIW = (strchrniw_t)get_kb("StrChrNIW");
    strchra_mb_t pMB = (strchra_mb_t)get_kb("StrChrA_MB");
    gcpfn_t pCPFN    = (gcpfn_t)get_kb("GetCPFileNameFromRegistry");
    gcphn_t pCPHN    = (gcphn_t)get_kb("GetCPHashNode");
    smb2wc_t pSMB    = (smb2wc_t)get_kb("SpecialMBToWC");
    CHECK(pNIW && pMB && pCPFN && pCPHN && pSMB, "String/CP APIs resolved");
    if (!pNIW || !pMB || !pCPFN || !pCPHN || !pSMB) return;

    /* StrChrNIW */
    const WCHAR *ws = L"Hello World";
    SetLastError(0x3131);
    CHECK(pNIW(ws, L'w', 11) == ws + 6, "StrChrNIW case-insensitive match");
    CHECK(pNIW(ws, L'w', 6) == NULL, "StrChrNIW bounded miss");
    CHECK(pNIW(ws, L'\0', 20) == NULL, "StrChrNIW NUL returns NULL");
    CHECK(pNIW((const WCHAR *)(uintptr_t)0x10, L'a', 5) == NULL, "StrChrNIW bad ptr safe");
    CHECK(GetLastError() == 0x3131, "StrChrNIW preserved LE");

    /* StrChrA_MB (single-byte, sign-extended high byte, and DBCS little-endian if CP 932) */
    const char *as = "Alpha Beta";
    SetLastError(0x3232);
    CHECK(pMB(as, 'B', 0) == as + 6, "StrChrA_MB match");
    CHECK(pMB(as, (WORD)(0xFF00u | (unsigned char)'B'), 0) == as + 6, "StrChrA_MB ignores high byte on non-lead char");
    CHECK(pMB(as, 'Z', 0) == NULL, "StrChrA_MB miss");
    CHECK(pMB((const char *)(uintptr_t)0x10, 'A', 0) == NULL, "StrChrA_MB bad ptr safe");
    if (GetACP() == 932) {
        /* Shift-JIS "SO" = 0x83 0x5C followed by literal '\\' (0x5C) */
        const char sjis[]      = { (char)0x83, (char)0x5C, '\\', 0 };
        const char sjis_only[] = { (char)0x83, (char)0x5C, 'A', 0 };
        CHECK(pMB(sjis, '\\', 0) == sjis + 2, "StrChrA_MB CP932 skips 0x5C trail byte");
        CHECK(pMB(sjis, (WORD)(0xFF00u | '\\'), 0) == sjis + 2, "StrChrA_MB CP932 masks high byte on non-lead char");
        CHECK(pMB(sjis_only, (WORD)(0x83u | (0x5Cu << 8)), 0) == sjis_only, "StrChrA_MB CP932 matches little-endian DBCS WORD");
        CHECK(pMB(sjis_only, (WORD)(0x5Cu | (0x83u << 8)), 0) == NULL, "StrChrA_MB CP932 rejects reversed DBCS WORD");
    }
    CHECK(GetLastError() == 0x3232, "StrChrA_MB preserved LE");

    /* GetCPFileNameFromRegistry */
    WCHAR cfn[64];
    CHECK(pCPFN(1252, cfn, 64) == TRUE && wcslen(cfn) > 0, "GetCPFileNameFromRegistry(1252)='%ls'", cfn);
    CHECK(pCPFN(65001, cfn, 64) == TRUE && wcslen(cfn) > 0, "GetCPFileNameFromRegistry(65001)='%ls'", cfn);
    SetLastError(0);
    CHECK(pCPFN(99999, cfn, 64) == FALSE && GetLastError() == ERROR_FILE_NOT_FOUND, "GetCPFileNameFromRegistry unknown");
    SetLastError(0);
    CHECK(pCPFN(1252, cfn, 2) == FALSE && GetLastError() == ERROR_INSUFFICIENT_BUFFER, "GetCPFileNameFromRegistry small buf");

    /* GetCPHashNode & SpecialMBToWC */
    void *cpnode = pCPHN(1252);
    CHECK(cpnode != NULL, "GetCPHashNode(1252) non-NULL");
    CHECK(pCPHN(99999) == NULL, "GetCPHashNode(99999) NULL");
    WCHAR wout[32];
    int wn = pSMB(cpnode, 0, "Hello", -1, wout, 32);
    CHECK(wn == 6 && wcscmp(wout, L"Hello") == 0, "SpecialMBToWC got '%ls' (%d)", wout, wn);
}

static int g_enum_loc_count = 0;
static BOOL CALLBACK enum_loc_w_cb(LPWSTR name)
{
    if (name && name[0]) g_enum_loc_count++;
    return g_enum_loc_count < 3;
}

static int g_ansi_dispatch_called = 0;
static BOOL CALLBACK ansi_dispatch_cb(LPSTR s, LPARAM lp)
{
    if (s && strcmp(s, "HelloANSI") == 0 && lp == 0x1357) g_ansi_dispatch_called++;
    return TRUE;
}

static void test_nls_locale_cal_etw_mui_internals(void)
{
    printf("9. GlobalizationKey, Locale/Calendar/UserOverride, NLS Policy/ETW/Cache/Dispatch & MUI Cache\n");
    typedef LONG   (WINAPI *ogk_t)(DWORD, HANDLE, HKEY *);
    typedef LONG   (WINAPI *cgk_t)(HKEY);
    typedef BOOL   (WINAPI *igkr_t)(const WCHAR *);
    typedef void  *(WINAPI *gnlhn_t)(const WCHAR *, DWORD);
    typedef int    (WINAPI *glih_t)(void *, DWORD, WCHAR *, int);
    typedef int    (WINAPI *il2n_t)(DWORD, WCHAR *, int, DWORD);
    typedef BOOL   (WINAPI *iesl_t)(void *, DWORD, LPARAM, BOOL, BOOL, void *);
    typedef void  *(WINAPI *gcal_t)(void *, DWORD);
    typedef const WCHAR *(WINAPI *gpcd_t)(void *, DWORD, DWORD, DWORD);
    typedef const WCHAR *(WINAPI *gpcda_t)(void *, DWORD, DWORD);
    typedef BOOL   (WINAPI *gera_t)(DWORD, DWORD, WCHAR *, DWORD);
    typedef int    (WINAPI *gui_t)(void *, DWORD, WCHAR *, int, BOOL);
    typedef WORD   (WINAPI *guiw_t)(void *, DWORD, DWORD);
    typedef BOOL   (WINAPI *guos_t)(void *, DWORD, WCHAR *, int, DWORD, void *);
    typedef BOOL   (WINAPI *guow_t)(void *, DWORD, WORD *, DWORD);
    typedef const WCHAR *(WINAPI *gfdn_t)(const void *);
    typedef int    (WINAPI *gste_t)(UINT, WCHAR *, int, DWORD);
    typedef BOOL   (WINAPI *ngacp_t)(DWORD, UINT *);
    typedef BOOL   (WINAPI *ncp_t)(const WCHAR *, ULONG);
    typedef BOOL   (WINAPI *ndaep_t)(DWORD, void *, DWORD, const WCHAR *, const WCHAR *, DWORD, DWORD, LPARAM, DWORD);
    typedef void   (WINAPI *neddc_t)(T_EVENT_DATA_DESC *, const void *, ULONG, BYTE);
    typedef ULONG  (WINAPI *ngcuc_t)(void);
    typedef BOOL   (WINAPI *niudl_t)(void *);
    typedef DWORD  (WINAPI *nul_t)(DWORD, DWORD);
    typedef ULONG  (WINAPI *nwee_t)(ULONGLONG, const void *, ULONG, const void *);
    typedef void   (WINAPI *nrsc_t)(DWORD);
    typedef HANDLE (WINAPI *omsc_t)(DWORD, void *, void *, void *, void *, void *);
    typedef BOOL   (WINAPI *amsc_t)(HANDLE, const WCHAR *, const WCHAR *, DWORD);
    typedef BOOL   (WINAPI *gmsc_t)(HANDLE, const WCHAR *, WCHAR *, DWORD *, DWORD, void *);

    ogk_t   pOGK   = (ogk_t)get_kb("OpenGlobalizationUserSettingsKey");
    cgk_t   pCGK   = (cgk_t)get_kb("CloseGlobalizationUserSettingsKey");
    igkr_t  pIGKR  = (igkr_t)get_kb("IsGlobalizationUserSettingsKeyRedirected");
    gnlhn_t pGNLHN = (gnlhn_t)get_kb("GetNamedLocaleHashNode");
    glih_t  pGLIH  = (glih_t)get_kb("GetLocaleInfoHelper");
    il2n_t  pIL2N  = (il2n_t)get_kb("InternalLcidToName");
    iesl_t  pIESL  = (iesl_t)get_kb("Internal_EnumSystemLocales");
    gcal_t  pGCal  = (gcal_t)get_kb("GetCalendar");
    gpcd_t  pGPCD  = (gpcd_t)get_kb("GetPtrCalData");
    gpcda_t pGPCDA = (gpcda_t)get_kb("GetPtrCalDataArray");
    gera_t  pGEra  = (gera_t)get_k32("GetEraNameCountedString");
    gui_t   pGUI   = (gui_t)get_kb("GetUserInfo");
    guiw_t  pGUIW  = (guiw_t)get_kb("GetUserInfoWord");
    guos_t  pGUOS  = (guos_t)get_kb("GetUserOverrideString");
    guow_t  pGUOW  = (guow_t)get_kb("GetUserOverrideWord");
    gfdn_t  pGFDN  = (gfdn_t)get_kb("GetFallbackDisplayName");
    gste_t  pGSTE  = (gste_t)get_kb("GetStringTableEntry");
    ngacp_t pNGACP = (ngacp_t)get_kb("NlsGetACPFromLocale");
    ncp_t   pNCP   = (ncp_t)get_k32("NlsCheckPolicy");
    ndaep_t pNDAEP = (ndaep_t)get_kb("NlsDispatchAnsiEnumProc");
    neddc_t pNEDDC = (neddc_t)get_k32("NlsEventDataDescCreate");
    ngcuc_t pNGCUC = (ngcuc_t)get_k32("NlsGetCacheUpdateCount");
    niudl_t pNIUDL = (niudl_t)get_kb("NlsIsUserDefaultLocale");
    nul_t   pNUL   = (nul_t)get_k32("NlsUpdateLocale");
    nul_t   pNUSL  = (nul_t)get_k32("NlsUpdateSystemLocale");
    nwee_t  pNWEE  = (nwee_t)get_k32("NlsWriteEtwEvent");
    nrsc_t  pNRSC  = (nrsc_t)get_kb("NotifyRedirectedStringChange");
    omsc_t  pOMSC  = (omsc_t)get_kb("_OpenMuiStringCache");
    amsc_t  pAMSC  = (amsc_t)get_kb("_AddMUIStringToCache");
    gmsc_t  pGMSC  = (gmsc_t)get_kb("_GetMUIStringFromCache");

    CHECK(pOGK && pCGK && pIGKR && pGNLHN && pGLIH && pIL2N && pIESL && pGCal && pGPCD && pGPCDA &&
          pGEra && pGUI && pGUIW && pGUOS && pGUOW && pGFDN && pGSTE && pNGACP && pNCP && pNDAEP &&
          pNEDDC && pNGCUC && pNIUDL && pNUL && pNUSL && pNWEE && pNRSC && pOMSC && pAMSC && pGMSC,
          "all 30 internal exports resolved");

    /* GlobalizationUserSettingsKey */
    HKEY hIntl = NULL;
    SetLastError(0x1122);
    CHECK(pOGK(0, NULL, &hIntl) == STATUS_SUCCESS && hIntl != NULL && GetLastError() == 0x1122, "OpenGlobalizationUserSettingsKey");
    CHECK(pCGK(hIntl) == STATUS_SUCCESS && GetLastError() == 0x1122, "CloseGlobalizationUserSettingsKey");
    CHECK(pOGK(0, NULL, NULL) == STATUS_INVALID_PARAMETER, "OpenGlobalizationUserSettingsKey NULL");
    CHECK(pOGK(0, NULL, (HKEY *)(uintptr_t)0x10) == STATUS_ACCESS_VIOLATION, "OpenGlobalizationUserSettingsKey bad ptr");
    CHECK(pIGKR(NULL) == FALSE && GetLastError() == 0x1122, "IsGlobalizationUserSettingsKeyRedirected");

    /* Locale Hash Node, GetLocaleInfoHelper, InternalLcidToName, Internal_EnumSystemLocales */
    void *locNode = pGNLHN(L"en-US", 0);
    CHECK(locNode != NULL, "GetNamedLocaleHashNode(en-US)");
    WCHAR buf[128];
    int r = pGLIH(locNode, LOCALE_SISO639LANGNAME, buf, 128);
    CHECK(r > 0 && wcscmp(buf, L"en") == 0, "GetLocaleInfoHelper lang='%ls'", buf);

    r = pIL2N(0x0409, buf, 128, 0);
    CHECK(r == 6 && wcscmp(buf, L"en-US") == 0, "InternalLcidToName(0x0409)='%ls'", buf);

    g_enum_loc_count = 0;
    CHECK(pIESL((void *)enum_loc_w_cb, LCID_INSTALLED, 0, TRUE, FALSE, NULL) == TRUE && g_enum_loc_count > 0,
          "Internal_EnumSystemLocales invoked callback (%d)", g_enum_loc_count);

    /* Calendar internals */
    void *cal = pGCal(locNode, 1);
    CHECK(cal != NULL, "GetCalendar(en-US, 1)");
    const WCHAR *calStr = pGPCD(locNode, 1, 1, 0);
    CHECK(calStr != NULL && wcscmp(calStr, L"A.D.") == 0, "GetPtrCalData era='%ls'", calStr ? calStr : L"(null)");
    const WCHAR *mon0 = pGPCDA(locNode, 1, 2);
    CHECK(mon0 != NULL && wcslen(mon0) > 0, "GetPtrCalDataArray month[0]='%ls'", mon0 ? mon0 : L"(null)");
    CHECK(pGEra(1, 1, buf, 64) == TRUE && wcscmp(buf, L"A.D.") == 0, "GetEraNameCountedString Gregorian='%ls'", buf);
    CHECK(pGEra(3, 5, buf, 64) == TRUE && wcscmp(buf, L"Reiwa") == 0, "GetEraNameCountedString Japanese='%ls'", buf);

    /* UserInfo / UserOverride / FallbackDisplayName / StringTableEntry / NlsGetACPFromLocale */
    r = pGUI(locNode, LOCALE_SDECIMAL, buf, 64, FALSE);
    CHECK(r > 0 && buf[0] != 0, "GetUserInfo SDECIMAL='%ls'", buf);
    SetLastError(0x4455);
    WORD cpWord = pGUIW(locNode, LOCALE_IDEFAULTANSICODEPAGE, 0);
    CHECK(cpWord == 1252 && GetLastError() == 0x4455, "GetUserInfoWord(en-US, ACP)=%u & LE preserved", (unsigned)cpWord);

    /* Write temporary override under HKCU\Control Panel\International (save & restore cleanly) */
    HKEY hk = NULL;
    if (RegCreateKeyExW(HKEY_CURRENT_USER, L"Control Panel\\International", 0, NULL, 0, KEY_WRITE | KEY_READ, NULL, &hk, NULL) == ERROR_SUCCESS) {
        WCHAR old_dec[32], old_dig[32];
        DWORD cb_dec = sizeof(old_dec), cb_dig = sizeof(old_dig);
        BOOL had_dec = (RegQueryValueExW(hk, L"sDecimal", NULL, NULL, (BYTE *)old_dec, &cb_dec) == ERROR_SUCCESS);
        BOOL had_dig = (RegQueryValueExW(hk, L"iDigits", NULL, NULL, (BYTE *)old_dig, &cb_dig) == ERROR_SUCCESS);
        const WCHAR *ov_dec = L",";
        const WCHAR *ov_dig = L"3";
        RegSetValueExW(hk, L"sDecimal", 0, REG_SZ, (const BYTE *)ov_dec, (DWORD)((wcslen(ov_dec) + 1) * sizeof(WCHAR)));
        RegSetValueExW(hk, L"iDigits", 0, REG_SZ, (const BYTE *)ov_dig, (DWORD)((wcslen(ov_dig) + 1) * sizeof(WCHAR)));
        CHECK(pGUOS(locNode, LOCALE_SDECIMAL, buf, 64, 0, NULL) == TRUE && wcscmp(buf, L",") == 0, "GetUserOverrideString got '%ls'", buf);
        WORD ov_w = 0;
        CHECK(pGUOW(locNode, LOCALE_IDIGITS, &ov_w, 0) == TRUE && ov_w == 3, "GetUserOverrideWord got %u", (unsigned)ov_w);
        DWORD ov_num = 0;
        CHECK(pGUI(locNode, LOCALE_IDIGITS | LOCALE_RETURN_NUMBER, (WCHAR *)&ov_num, 2, TRUE) == 2 && ov_num == 3,
              "GetUserInfo LOCALE_RETURN_NUMBER override got %lu", (unsigned long)ov_num);
        if (had_dec) RegSetValueExW(hk, L"sDecimal", 0, REG_SZ, (const BYTE *)old_dec, cb_dec);
        else RegDeleteValueW(hk, L"sDecimal");
        if (had_dig) RegSetValueExW(hk, L"iDigits", 0, REG_SZ, (const BYTE *)old_dig, cb_dig);
        else RegDeleteValueW(hk, L"iDigits");
        RegCloseKey(hk);
    }

    const WCHAR *fdn = pGFDN(L"en-US");
    CHECK(fdn != NULL && wcslen(fdn) > 0, "GetFallbackDisplayName='%ls'", fdn ? fdn : L"(null)");
    SetLastError(0);
    CHECK(pGSTE(65001, buf, 64, 0) == 0 && GetLastError() == ERROR_RESOURCE_NAME_NOT_FOUND, "GetStringTableEntry missing id");

    UINT acp = 0;
    CHECK(pNGACP(0x0409, &acp) == TRUE && acp == 1252, "NlsGetACPFromLocale(0x0409)=%u", acp);

    /* NLS Policy, Dispatch, ETW, Cache Update Count */
    CHECK(pNCP(L"NonExistentKB4Policy", 0) == FALSE, "NlsCheckPolicy absent policy");
    g_ansi_dispatch_called = 0;
    CHECK(pNDAEP(0x0409, (void *)ansi_dispatch_cb, 0, L"HelloANSI", NULL, 0, 0, 0x1357, 2) == TRUE && g_ansi_dispatch_called == 1,
          "NlsDispatchAnsiEnumProc dispatched");

    T_EVENT_DATA_DESC desc;
    memset(&desc, 0, sizeof(desc));
    DWORD payload = 0xDEADBEEF;
    SetLastError(0x6677);
    pNEDDC(&desc, &payload, sizeof(payload), 2);
    CHECK(desc.Ptr == (ULONGLONG)(uintptr_t)&payload && desc.Size == 4 && desc.Type == 2 && GetLastError() == 0x6677,
          "NlsEventDataDescCreate & LE preserved");

    ULONG c0 = pNGCUC();
    CHECK(c0 >= 1 && GetLastError() == 0x6677, "NlsGetCacheUpdateCount=%lu", (unsigned long)c0);
    CHECK(pNUL(0x0409, 0) == ERROR_SUCCESS && pNGCUC() == c0 + 1 && GetLastError() == 0x6677, "NlsUpdateLocale increments count");
    CHECK(pNUSL(0x0409, 0) == ERROR_SUCCESS && pNGCUC() == c0 + 2 && GetLastError() == 0x6677, "NlsUpdateSystemLocale increments count");
    CHECK(pNWEE(0x1122334455667788ULL, NULL, 1, &desc) == ERROR_SUCCESS && GetLastError() == 0x6677, "NlsWriteEtwEvent & LE preserved");
    CHECK(pNIUDL(NULL) == TRUE && GetLastError() == 0x6677, "NlsIsUserDefaultLocale(NULL) == TRUE");

    /* MUI String Cache + NotifyRedirectedStringChange invalidation */
    HANDLE hCache = pOMSC(0, NULL, NULL, NULL, NULL, NULL);
    CHECK(hCache != NULL, "_OpenMuiStringCache returned opaque handle");
    CHECK(pAMSC(hCache, L"@shell32.dll,-1", L"Desktop", 0) == TRUE, "_AddMUIStringToCache");
    DWORD mcch = 64;
    CHECK(pGMSC(hCache, L"@shell32.dll,-1", buf, &mcch, 0, NULL) == TRUE && wcscmp(buf, L"Desktop") == 0 && mcch == 8,
          "_GetMUIStringFromCache hit '%ls' (%lu)", buf, (unsigned long)mcch);
    DWORD small_mcch = 2;
    SetLastError(0);
    CHECK(pGMSC(hCache, L"@shell32.dll,-1", buf, &small_mcch, 0, NULL) == FALSE && GetLastError() == ERROR_INSUFFICIENT_BUFFER && small_mcch == 8,
          "_GetMUIStringFromCache small buf");

    ULONG c_before = pNGCUC();
    SetLastError(0x7788);
    pNRSC(0);
    CHECK(pNGCUC() == c_before + 1 && GetLastError() == 0x7788, "NotifyRedirectedStringChange bumps count & preserves LE");
    mcch = 64;
    SetLastError(0);
    CHECK(pGMSC(hCache, L"@shell32.dll,-1", buf, &mcch, 0, NULL) == FALSE && GetLastError() == ERROR_FILE_NOT_FOUND,
          "NotifyRedirectedStringChange cleared MUI cache");
}

#ifdef __i386__
static void test_i386_stdcall_stack(void)
{
    printf("10. i386 stdcall ESP-pop verification\n");
    void *pDur  = get_k32("GetDurationFormatEx");
    void *pEtw  = get_k32("NlsWriteEtwEvent");
    void *pDesc = get_k32("NlsEventDataDescCreate");
    void *pSLCE = get_k32("SetLastConsoleEventActive");
    CHECK(pDur && pEtw && pDesc && pSLCE, "i386 stdcall targets resolved");

    uint32_t esp_before = 0, esp_after = 0;
    /* GetDurationFormatEx@32: 7 args with ULONGLONG = 32 bytes */
    __asm__ __volatile__(
        "movl %%esp, %0\n\t"
        "pushl $0\n\t"        /* cchDuration */
        "pushl $0\n\t"        /* lpDurationStr */
        "pushl $0\n\t"        /* lpFormat */
        "pushl $0\n\t"        /* ullDuration high */
        "pushl $10000000\n\t" /* ullDuration low */
        "pushl $0\n\t"        /* lpDuration */
        "pushl $0\n\t"        /* dwFlags */
        "pushl $0\n\t"        /* lpLocaleName */
        "call *%2\n\t"
        "movl %%esp, %1\n\t"
        : "=&r"(esp_before), "=&r"(esp_after)
        : "r"(pDur)
        : "eax", "ecx", "edx", "memory"
    );
    CHECK(esp_before == esp_after, "GetDurationFormatEx@32 ESP balanced (%u vs %u)", esp_before, esp_after);

    /* NlsWriteEtwEvent@20: ULONGLONG(8) + 3*4 = 20 bytes */
    __asm__ __volatile__(
        "movl %%esp, %0\n\t"
        "pushl $0\n\t" /* UserData */
        "pushl $0\n\t" /* UserDataCount */
        "pushl $0\n\t" /* EventDescriptor */
        "pushl $0\n\t" /* EventId high */
        "pushl $1\n\t" /* EventId low */
        "call *%2\n\t"
        "movl %%esp, %1\n\t"
        : "=&r"(esp_before), "=&r"(esp_after)
        : "r"(pEtw)
        : "eax", "ecx", "edx", "memory"
    );
    CHECK(esp_before == esp_after, "NlsWriteEtwEvent@20 ESP balanced (%u vs %u)", esp_before, esp_after);

    /* SetLastConsoleEventActive@0 */
    __asm__ __volatile__(
        "movl %%esp, %0\n\t"
        "call *%2\n\t"
        "movl %%esp, %1\n\t"
        : "=&r"(esp_before), "=&r"(esp_after)
        : "r"(pSLCE)
        : "eax", "ecx", "edx", "memory"
    );
    CHECK(esp_before == esp_after, "SetLastConsoleEventActive@0 ESP balanced (%u vs %u)", esp_before, esp_after);
}
#endif

int main(void)
{
    test_resolution_and_hygiene();
    test_duration_format();
    test_scripts();
    test_ui_lang_and_indirect_strings();
    test_timezones();
    test_console_aliases_and_event();
    test_eight_bit_routines();
    test_strchr_and_codepage();
    test_nls_locale_cal_etw_mui_internals();
#ifdef __i386__
    test_i386_stdcall_stack();
#endif
    if (fails) {
        printf("KERNELBASE_NLS_549 FAILED (%d failures)\n", fails);
        return 1;
    }
    printf("KERNELBASE_NLS_549 OK\n");
    return 0;
}
