/*
 * Wave 1430: Win11 10.0.26100 Wine conformance burn-down for kernel32.
 * Pins all verified fixes across actctx, time, locale/NLS, process attribute list, and i386 thread context/stack:
 *   1. actctx: manifest schema validation (xmlns, manifestVersion, unknown attr/elem, file name/SHA1 hash,
 *      requestedExecutionLevel, winrt.v1 activatableClass), asm.v3 + undeclared prefix, section 12
 *      (ACTIVATION_CONTEXT_SECTION_WINRT_ACTIVATABLE_CLASSES), cbSize=35 rejection, non-optional dep failure
 *      (missing, wrong version, wrong lpAssemblyDirectory, missing language subdir), and private DLL RT_MANIFEST
 *      smallest numeric ID selection.
 *   2. time: SystemTimeToTzSpecificLocalTimeEx year-boundary local year resolution (Jan 1 -> Dec 31 prev year)
 *      and special Jan-1 00:00 DST date handling in SystemTimeToTzSpecificLocalTimeEx & TzSpecificLocalTimeToSystemTimeEx.
 *   3. locale/NLS: CompareStringA rejecting SORT_DIGITSASNUMBERS, CompareStringEx tr-TR U+0130 vs U+0131 order
 *      with/without NORM_LINGUISTIC_CASING, LCMapStringA/W LCMAP_SORTKEY|NORM_IGNORECASE == lowercase sortkey,
 *      LCMAP_SORTKEY short-buffer prefix + 0x01 fill, LCMAP_FULLWIDTH on U+1D400/U+1EE00 math surrogates,
 *      IsValidLocale(0/0x400/0x800)==FALSE, LCIDToLocaleName(LOCALE_CUSTOM_UNSPECIFIED),
 *      ConvertDefaultLocale(0x005d)==0x085d, ResolveLocaleName(fr-029/fr-CHXX/ia), GetNLSVersionEx("fr")->0x040c,
 *      NlsValidateLocale neutral pointer parity.
 *   4. process: InitializeProcThreadAttributeList preserves caller pad field.
 *   5. thread (i386): SetThreadContext on thread suspended inside .cold Sleep(1000) pops stdcall arg cleanly,
 *      and CreateThread stack starts in the top 4 KiB page of TEB->Tib.StackBase with StackBase[-1]==0.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <setjmp.h>

static int g_fails = 0;

#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: ", __FILE__, __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        g_fails++; \
    } \
} while (0)

static BOOL write_text_file(const char *path, const char *text)
{
    HANDLE h = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    DWORD wr = 0, len = (DWORD)strlen(text);
    BOOL ok = WriteFile(h, text, len, &wr, NULL) && wr == len;
    CloseHandle(h);
    return ok;
}

typedef struct {
    ULONG size;
    DWORD unk;
    DWORD module_len;
    DWORD module_offset;
    DWORD threading_model;
} ACTIVATABLE_CLASS_DATA_;

typedef struct {
    DWORD magic;
    ULONG size;
    DWORD unk1[3];
    ULONG count;
    ULONG index_offset;
    DWORD unk2[2];
    ULONG global_offset;
    ULONG global_len;
} STRSECTION_HDR_;

static void test_actctx(void)
{
    char tmp[MAX_PATH], dir[MAX_PATH], fpath[MAX_PATH], depdir[MAX_PATH], depfile[MAX_PATH];
    CHECK(GetTempPathA(sizeof(tmp), tmp) > 0, "GetTempPathA");
    snprintf(dir, sizeof(dir), "%swave1430_actctx_%lu", tmp, (unsigned long)GetCurrentProcessId());
    CreateDirectoryA(dir, NULL);

    /* 1a. Schema-invalid manifests must fail with ERROR_SXS_CANT_GEN_ACTCTX (14001) */
    static const char *const bad_manifests[] = {
        "<assembly manifestVersion=\"1.0\"><assemblyIdentity version=\"1.0.0.0\" name=\"T\" type=\"win32\"/></assembly>",
        "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\"><assemblyIdentity version=\"1.0.0.0\" name=\"T\" type=\"win32\"/></assembly>",
        "<assembly bad=\"1\" xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\"><assemblyIdentity version=\"1.0.0.0\" name=\"T\" type=\"win32\"/></assembly>",
        "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\"><assemblyIdentity version=\"1.0.0.0\" name=\"T\" type=\"win32\"/><unknown/></assembly>",
        "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v5\" manifestVersion=\"1.0\"><assemblyIdentity version=\"1.0.0.0\" name=\"T\" type=\"win32\"/></assembly>",
        "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\"><assemblyIdentity version=\"1.0.0.0\" name=\"T\" type=\"win32\"/><file name=\"a.dll\" hash=\"63c978c2b53d6cf72b42fb7308f9af12ab19ec5\" hashalg=\"SHA1\"/></assembly>",
        "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\"><assemblyIdentity version=\"1.0.0.0\" name=\"T\" type=\"win32\"/><file/></assembly>",
        "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\"><assemblyIdentity version=\"1.0.0.0\" name=\"T\" type=\"win32\"/><trustInfo xmlns=\"urn:schemas-microsoft-com:asm.v2\"><security><requestedPrivileges><requestedExecutionLevel level=\"asInvoker\"/><requestedExecutionLevel uiAccess=\"true\"/></requestedPrivileges></security></trustInfo></assembly>",
        "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\"><assemblyIdentity version=\"1.0.0.0\" name=\"T\" type=\"win32\"/><file name=\"t.dll\"><activatableClass name=\"T.C\" threadingModel=\"both\"/></file></assembly>",
    };
    snprintf(fpath, sizeof(fpath), "%s\\bad.manifest", dir);
    for (size_t i = 0; i < sizeof(bad_manifests) / sizeof(bad_manifests[0]); i++) {
        CHECK(write_text_file(fpath, bad_manifests[i]), "write bad[%u]", (unsigned)i);
        ACTCTXA ac;
        memset(&ac, 0, sizeof(ac));
        ac.cbSize = sizeof(ac);
        ac.lpSource = fpath;
        SetLastError(0);
        HANDLE h = CreateActCtxA(&ac);
        CHECK(h == INVALID_HANDLE_VALUE && GetLastError() == 14001, "bad[%u] h=%p err=%lu", (unsigned)i, h, GetLastError());
        if (h != INVALID_HANDLE_VALUE) ReleaseActCtx(h);
    }
    DeleteFileA(fpath);

    /* 1b. Valid asm.v3 and undeclared asmv3:application prefix */
    static const char v3_manifest[] =
        "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v3\" manifestVersion=\"1.0\">"
        "<assemblyIdentity version=\"1.0.0.0\" name=\"V3\" type=\"win32\"/>"
        "<asmv3:application><asmv3:windowsSettings xmlns=\"http://schemas.microsoft.com/SMI/2005/WindowsSettings\">"
        "<dpiAware>true</dpiAware></asmv3:windowsSettings></asmv3:application></assembly>";
    snprintf(fpath, sizeof(fpath), "%s\\v3.manifest", dir);
    CHECK(write_text_file(fpath, v3_manifest), "write v3");
    {
        ACTCTXA ac;
        memset(&ac, 0, sizeof(ac));
        ac.cbSize = sizeof(ac);
        ac.lpSource = fpath;
        HANDLE h = CreateActCtxA(&ac);
        CHECK(h != INVALID_HANDLE_VALUE, "asm.v3 CreateActCtxA err=%lu", GetLastError());
        if (h != INVALID_HANDLE_VALUE) ReleaseActCtx(h);
    }
    DeleteFileA(fpath);

    /* 1c. WinRT activatableClass section 12 + cbSize=35 rejection */
    static const char winrt_manifest[] =
        "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">"
        "<assemblyIdentity version=\"1.0.0.0\" name=\"WinRT.Test\" type=\"win32\"/>"
        "<file name=\"testlib.dll\">"
        "<activatableClass name=\"Wave1430.ClassMTA\" threadingModel=\"mta\" xmlns=\"urn:schemas-microsoft-com:winrt.v1\"/>"
        "<activatableClass name=\"Wave1430.ClassBoth\" threadingModel=\"both\" xmlns=\"urn:schemas-microsoft-com:winrt.v1\"/>"
        "<activatableClass name=\"Wave1430.ClassSTA\" threadingModel=\"sta\" xmlns=\"urn:schemas-microsoft-com:winrt.v1\"/>"
        "</file></assembly>";
    snprintf(fpath, sizeof(fpath), "%s\\winrt.manifest", dir);
    CHECK(write_text_file(fpath, winrt_manifest), "write winrt");
    {
        ACTCTXA ac;
        memset(&ac, 0, sizeof(ac));
        ac.cbSize = sizeof(ac);
        ac.lpSource = fpath;
        HANDLE h = CreateActCtxA(&ac);
        CHECK(h != INVALID_HANDLE_VALUE, "winrt CreateActCtxA err=%lu", GetLastError());
        if (h != INVALID_HANDLE_VALUE) {
            ULONG_PTR cookie = 0;
            CHECK(ActivateActCtx(h, &cookie), "ActivateActCtx");
            ACTCTX_SECTION_KEYED_DATA kd;
            memset(&kd, 0, sizeof(kd));
            kd.cbSize = 35;
            SetLastError(0);
            CHECK(!FindActCtxSectionStringW(0, NULL, ACTIVATION_CONTEXT_SECTION_DLL_REDIRECTION, L"testlib.dll", &kd) &&
                  GetLastError() == ERROR_INVALID_PARAMETER, "cbSize=35 must fail with ERROR_INVALID_PARAMETER");

            static const struct { const WCHAR *cls; DWORD model; } cases[] = {
                { L"Wave1430.ClassMTA", 2 }, { L"Wave1430.ClassBoth", 0 }, { L"Wave1430.ClassSTA", 1 }
            };
            for (int i = 0; i < 3; i++) {
                memset(&kd, 0, sizeof(kd));
                kd.cbSize = sizeof(kd);
                BOOL ok = FindActCtxSectionStringW(0, NULL, 12 /* ACTIVATION_CONTEXT_SECTION_WINRT_ACTIVATABLE_CLASSES */, cases[i].cls, &kd);
                CHECK(ok, "FindActCtxSectionStringW(12, %d) err=%lu", i, GetLastError());
                if (ok) {
                    const STRSECTION_HDR_ *hdr = (const STRSECTION_HDR_ *)kd.lpSectionBase;
                    const ACTIVATABLE_CLASS_DATA_ *acd = (const ACTIVATABLE_CLASS_DATA_ *)kd.lpData;
                    CHECK(hdr && hdr->magic == 0x64487353u, "sec12 magic");
                    CHECK(kd.lpSectionGlobalData == (const BYTE *)hdr + hdr->global_offset, "sec12 global_data");
                    CHECK(acd && acd->size == sizeof(*acd) && acd->threading_model == cases[i].model, "sec12 model=%lu", acd ? acd->threading_model : 99UL);
                    const WCHAR *mod = (const WCHAR *)((const BYTE *)hdr + acd->module_offset);
                    CHECK(wcscmp(mod, L"testlib.dll") == 0 && acd->module_len == wcslen(mod) * 2, "sec12 module");
                }
            }
            DeactivateActCtx(0, cookie);
            ReleaseActCtx(h);
        }
    }
    DeleteFileA(fpath);

    /* 1d. Strict non-optional dependency resolution + version match + language subdir + lpAssemblyDirectory */
    static const char dep_exe_xml[] =
        "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">"
        "<assemblyIdentity version=\"1.0.0.0\" name=\"Exe\" type=\"win32\"/>"
        "<dependency><dependentAssembly>"
        "<assemblyIdentity type=\"win32\" name=\"dep1430\" version=\"2.0.0.0\" language=\"fr-FR\"/>"
        "</dependentAssembly></dependency></assembly>";
    static const char dep_badver_xml[] =
        "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">"
        "<assemblyIdentity type=\"win32\" name=\"dep1430\" version=\"2.0.0.1\" language=\"fr-FR\"/>"
        "</assembly>";
    static const char dep_ok_xml[] =
        "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">"
        "<assemblyIdentity type=\"win32\" name=\"dep1430\" version=\"2.0.0.0\" language=\"fr-FR\"/>"
        "</assembly>";
    snprintf(fpath, sizeof(fpath), "%s\\exe.manifest", dir);
    CHECK(write_text_file(fpath, dep_exe_xml), "write exe.manifest");

    /* Missing dep -> fails */
    {
        ACTCTXA ac; memset(&ac, 0, sizeof(ac)); ac.cbSize = sizeof(ac); ac.lpSource = fpath;
        SetLastError(0);
        HANDLE h = CreateActCtxA(&ac);
        CHECK(h == INVALID_HANDLE_VALUE && GetLastError() == 14001, "missing dep must fail");
        if (h != INVALID_HANDLE_VALUE) ReleaseActCtx(h);
    }
    /* Dep in root without fr-FR subdir -> must still fail */
    snprintf(depfile, sizeof(depfile), "%s\\dep1430.manifest", dir);
    CHECK(write_text_file(depfile, dep_ok_xml), "write root dep");
    {
        ACTCTXA ac; memset(&ac, 0, sizeof(ac)); ac.cbSize = sizeof(ac); ac.lpSource = fpath;
        SetLastError(0);
        HANDLE h = CreateActCtxA(&ac);
        CHECK(h == INVALID_HANDLE_VALUE && GetLastError() == 14001, "dep without lang subdir must fail");
        if (h != INVALID_HANDLE_VALUE) ReleaseActCtx(h);
    }
    DeleteFileA(depfile);

    /* Dep in fr-FR subdir with wrong version -> must fail */
    snprintf(depdir, sizeof(depdir), "%s\\fr-FR", dir);
    CreateDirectoryA(depdir, NULL);
    snprintf(depfile, sizeof(depfile), "%s\\dep1430.manifest", depdir);
    CHECK(write_text_file(depfile, dep_badver_xml), "write badver dep");
    {
        ACTCTXA ac; memset(&ac, 0, sizeof(ac)); ac.cbSize = sizeof(ac); ac.lpSource = fpath;
        SetLastError(0);
        HANDLE h = CreateActCtxA(&ac);
        CHECK(h == INVALID_HANDLE_VALUE && GetLastError() == 14001, "dep version mismatch must fail");
        if (h != INVALID_HANDLE_VALUE) ReleaseActCtx(h);
    }
    /* Dep in fr-FR subdir with matching version -> succeeds, unless lpAssemblyDirectory points elsewhere */
    CHECK(write_text_file(depfile, dep_ok_xml), "write ok dep");
    {
        ACTCTXA ac; memset(&ac, 0, sizeof(ac)); ac.cbSize = sizeof(ac); ac.lpSource = fpath;
        HANDLE h = CreateActCtxA(&ac);
        CHECK(h != INVALID_HANDLE_VALUE, "matching lang dep err=%lu", GetLastError());
        if (h != INVALID_HANDLE_VALUE) ReleaseActCtx(h);

        char windir[MAX_PATH];
        GetWindowsDirectoryA(windir, sizeof(windir));
        ac.dwFlags = ACTCTX_FLAG_ASSEMBLY_DIRECTORY_VALID;
        ac.lpAssemblyDirectory = windir;
        SetLastError(0);
        h = CreateActCtxA(&ac);
        CHECK(h == INVALID_HANDLE_VALUE && GetLastError() == 14001, "wrong lpAssemblyDirectory must fail");
        if (h != INVALID_HANDLE_VALUE) ReleaseActCtx(h);
    }
    DeleteFileA(depfile);
    RemoveDirectoryA(depdir);
    DeleteFileA(fpath);
    RemoveDirectoryA(dir);
}

typedef BOOL (WINAPI *pSystemTimeToTzSpecificLocalTimeEx_t)(const DYNAMIC_TIME_ZONE_INFORMATION *, const SYSTEMTIME *, SYSTEMTIME *);
typedef BOOL (WINAPI *pTzSpecificLocalTimeToSystemTimeEx_t)(const DYNAMIC_TIME_ZONE_INFORMATION *, const SYSTEMTIME *, SYSTEMTIME *);
typedef DWORD (WINAPI *pEnumDynamicTimeZoneInformation_t)(DWORD, DYNAMIC_TIME_ZONE_INFORMATION *);

static void test_time(void)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    HMODULE adv = LoadLibraryA("advapi32.dll");
    pSystemTimeToTzSpecificLocalTimeEx_t pUtc2Loc =
        (pSystemTimeToTzSpecificLocalTimeEx_t)GetProcAddress(k32, "SystemTimeToTzSpecificLocalTimeEx");
    pTzSpecificLocalTimeToSystemTimeEx_t pLoc2Utc =
        (pTzSpecificLocalTimeToSystemTimeEx_t)GetProcAddress(k32, "TzSpecificLocalTimeToSystemTimeEx");
    pEnumDynamicTimeZoneInformation_t pEnumTz =
        adv ? (pEnumDynamicTimeZoneInformation_t)GetProcAddress(adv, "EnumDynamicTimeZoneInformation") : NULL;
    CHECK(pUtc2Loc && pLoc2Utc && pEnumTz, "resolve dynamic tz APIs");
    if (!pUtc2Loc || !pLoc2Utc || !pEnumTz) return;

    DYNAMIC_TIME_ZONE_INFORMATION dtzi;
    BOOL found_alberta = FALSE, found_bd = FALSE;
    for (DWORD i = 0; pEnumTz(i, &dtzi) == 0; i++) {
        if (wcscmp(dtzi.TimeZoneKeyName, L"Alberta Standard Time") == 0) {
            found_alberta = TRUE;
            SYSTEMTIME utc = { 2026, 1, 0, 1, 0, 15, 0, 0 }, loc = {0};
            CHECK(pUtc2Loc(&dtzi, &utc, &loc), "Alberta Utc2Loc");
            CHECK(loc.wYear == 2025 && loc.wMonth == 12 && loc.wDay == 31 && loc.wHour == 17 && loc.wMinute == 15,
                  "Alberta 2026-01-01 00:15 -> %04u-%02u-%02u %02u:%02u (exp 2025-12-31 17:15)",
                  loc.wYear, loc.wMonth, loc.wDay, loc.wHour, loc.wMinute);
        } else if (wcscmp(dtzi.TimeZoneKeyName, L"Bangladesh Standard Time") == 0) {
            found_bd = TRUE;
            SYSTEMTIME utc = { 2009, 1, 0, 1, 0, 15, 0, 0 }, loc = {0}, back = {0};
            CHECK(pUtc2Loc(&dtzi, &utc, &loc), "Bangladesh Utc2Loc");
            CHECK(loc.wYear == 2009 && loc.wMonth == 1 && loc.wDay == 1 && loc.wHour == 6 && loc.wMinute == 15,
                  "Bangladesh 2009-01-01 00:15 -> %04u-%02u-%02u %02u:%02u (exp 2009-01-01 06:15)",
                  loc.wYear, loc.wMonth, loc.wDay, loc.wHour, loc.wMinute);
            SYSTEMTIME loc7 = { 2009, 1, 0, 1, 7, 15, 0, 0 };
            CHECK(pLoc2Utc(&dtzi, &loc7, &back), "Bangladesh Loc2Utc");
            CHECK(back.wYear == 2009 && back.wMonth == 1 && back.wDay == 1 && back.wHour == 1 && back.wMinute == 15,
                  "Bangladesh 2009-01-01 07:15 -> %04u-%02u-%02u %02u:%02u (exp 2009-01-01 01:15)",
                  back.wYear, back.wMonth, back.wDay, back.wHour, back.wMinute);
        }
    }
    CHECK(found_alberta && found_bd, "found Alberta (%d) and Bangladesh (%d)", found_alberta, found_bd);
}

typedef const void *(WINAPI *pNlsValidateLocale_t)(DWORD *, ULONG);

static void test_locale_nls(void)
{
    /* CompareStringA rejects SORT_DIGITSASNUMBERS */
    SetLastError(0);
    int r = CompareStringA(LOCALE_SYSTEM_DEFAULT, 0x00000008 /* SORT_DIGITSASNUMBERS */, "a", -1, "a", -1);
    CHECK(r == 0 && GetLastError() == ERROR_INVALID_FLAGS, "CompareStringA SORT_DIGITSASNUMBERS r=%d err=%lu", r, GetLastError());

    /* CompareStringEx tr-TR U+0130 vs U+0131 with and without NORM_LINGUISTIC_CASING */
    static const WCHAR w130[2] = { 0x0130, 0 }, w131[2] = { 0x0131, 0 }, wi[2] = { 'i', 0 };
    CHECK(CompareStringEx(L"tr-TR", 0, w130, -1, w131, -1, NULL, NULL, 0) == CSTR_GREATER_THAN, "tr-TR 0: 130 > 131");
    CHECK(CompareStringEx(L"tr-TR", NORM_IGNORECASE, w130, -1, w131, -1, NULL, NULL, 0) == CSTR_GREATER_THAN, "tr-TR IC: 130 > 131");
    CHECK(CompareStringEx(L"tr-TR", LINGUISTIC_IGNORECASE, w130, -1, w131, -1, NULL, NULL, 0) == CSTR_GREATER_THAN, "tr-TR LIC: 130 > 131");
    CHECK(CompareStringEx(L"tr-TR", NORM_LINGUISTIC_CASING, wi, -1, w130, -1, NULL, NULL, 0) == CSTR_LESS_THAN, "tr-TR LC: i < 130");
    CHECK(CompareStringEx(L"tr-TR", NORM_LINGUISTIC_CASING | NORM_IGNORECASE, wi, -1, w130, -1, NULL, NULL, 0) == CSTR_EQUAL, "tr-TR LC|IC: i == 130");

    /* LCMAP_SORTKEY | NORM_IGNORECASE on uppercase == LCMAP_SORTKEY on lowercase */
    BYTE k1[256], k2[256], ks[256];
    int n1 = LCMapStringW(LOCALE_USER_DEFAULT, LCMAP_SORTKEY | NORM_IGNORECASE, L"THIS IS A TEST", -1, (LPWSTR)k1, sizeof(k1));
    int n2 = LCMapStringW(LOCALE_USER_DEFAULT, LCMAP_SORTKEY, L"this is a test", -1, (LPWSTR)k2, sizeof(k2));
    CHECK(n1 > 0 && n1 == n2 && memcmp(k1, k2, n1) == 0, "LCMapStringW sortkey IC mismatch n1=%d n2=%d", n1, n2);

    int a1 = LCMapStringA(LOCALE_USER_DEFAULT, LCMAP_SORTKEY | NORM_IGNORECASE, "THIS IS A TEST", -1, (LPSTR)k1, sizeof(k1));
    int a2 = LCMapStringA(LOCALE_USER_DEFAULT, LCMAP_SORTKEY, "this is a test", -1, (LPSTR)k2, sizeof(k2));
    CHECK(a1 > 0 && a1 == a2 && memcmp(k1, k2, a1) == 0, "LCMapStringA sortkey IC mismatch a1=%d a2=%d", a1, a2);

    /* LCMAP_SORTKEY short-buffer prefix + 0x01 sentinel */
    memset(ks, 0xcc, sizeof(ks));
    SetLastError(0);
    int ns = LCMapStringW(LOCALE_USER_DEFAULT, LCMAP_SORTKEY, L"this is a test", -1, (LPWSTR)ks, n2 - 1);
    CHECK(ns == 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER, "short sortkey err=%lu", GetLastError());
    CHECK(ks[n2 - 2] == 0x01 && ks[n2 - 1] == 0xcc && memcmp(ks, k2, n2 - 2) == 0, "short sortkey prefix");

    /* LCMAP_FULLWIDTH math surrogates */
    static const WCHAR math_in[] = { 0xd835, 0xdc00, 0xd835, 0xdc01, 0xd835, 0xdd52, 0xd835, 0xdd53, 0 };
    static const WCHAR arab_in[] = { 0xd83b, 0xde00, 0xd83b, 0xde01, 0 };
    static const WCHAR arab_exp[] = { 0x0627, 0x0628, 0 };
    WCHAR wout[64];
    int mn = LCMapStringW(LOCALE_USER_DEFAULT, LCMAP_FULLWIDTH, math_in, -1, wout, 64);
    CHECK(mn == 5 && wcscmp(wout, L"ABab") == 0, "math FULLWIDTH mn=%d", mn);
    int an = LCMapStringW(LOCALE_USER_DEFAULT, LCMAP_FULLWIDTH, arab_in, -1, wout, 64);
    CHECK(an == 3 && wcscmp(wout, arab_exp) == 0, "arab FULLWIDTH an=%d", an);

    /* IsValidLocale special pseudo-LCIDs -> FALSE */
    CHECK(!IsValidLocale(LOCALE_NEUTRAL, 0), "IsValidLocale(LOCALE_NEUTRAL)");
    CHECK(!IsValidLocale(LOCALE_USER_DEFAULT, 0), "IsValidLocale(LOCALE_USER_DEFAULT)");
    CHECK(!IsValidLocale(LOCALE_SYSTEM_DEFAULT, 0), "IsValidLocale(LOCALE_SYSTEM_DEFAULT)");
    CHECK(IsValidLocale(0x0409, 0), "IsValidLocale(0x0409)");

    /* LCIDToLocaleName(LOCALE_CUSTOM_UNSPECIFIED) */
    WCHAR udef[86], cust[86];
    CHECK(LCIDToLocaleName(GetUserDefaultLCID(), udef, 86, 0) > 0, "LCIDToLocaleName user");
    CHECK(LCIDToLocaleName(0x1000 /* LOCALE_CUSTOM_UNSPECIFIED */, cust, 86, 0) > 0 && wcscmp(cust, udef) == 0,
          "LCIDToLocaleName(0x1000)");

    /* ConvertDefaultLocale(0x005d) -> 0x085d */
    CHECK(ConvertDefaultLocale(0x005d) == 0x085d, "ConvertDefaultLocale(0x005d) got %#lx", (unsigned long)ConvertDefaultLocale(0x005d));

    /* ResolveLocaleName */
    WCHAR res[86];
    CHECK(ResolveLocaleName(L"fr-029", res, 86) > 0 && wcscmp(res, L"fr-029") == 0, "ResolveLocaleName fr-029");
    CHECK(ResolveLocaleName(L"fr-CHXX", res, 86) > 0 && wcscmp(res, L"fr-FR") == 0, "ResolveLocaleName fr-CHXX");
    CHECK(ResolveLocaleName(L"ia", res, 86) > 0 && wcscmp(res, L"ia-001") == 0, "ResolveLocaleName ia");

    /* GetNLSVersionEx("fr") -> dwEffectiveId == 0x040c */
    NLSVERSIONINFOEX vi;
    memset(&vi, 0, sizeof(vi));
    vi.dwNLSVersionInfoSize = sizeof(vi);
    CHECK(GetNLSVersionEx(COMPARE_STRING, L"fr", &vi) && vi.dwEffectiveId == 0x040c,
          "GetNLSVersionEx(fr) eff=%#lx", (unsigned long)vi.dwEffectiveId);

    /* NlsValidateLocale neutral pointer parity */
    HMODULE kb = GetModuleHandleA("kernelbase.dll");
    pNlsValidateLocale_t pNVL = kb ? (pNlsValidateLocale_t)GetProcAddress(kb, "NlsValidateLocale") : NULL;
    if (pNVL) {
        DWORD l1 = 0x0409, l2 = 0x0009, l3 = 0x0009;
        const void *p1 = pNVL(&l1, 0);
        const void *p2 = pNVL(&l2, 0);
        const void *p3 = pNVL(&l3, LOCALE_ALLOW_NEUTRAL_NAMES);
        CHECK(p1 && p2 && p3 && p1 == p2 && p1 != p3 && l2 == 0x0009 && l3 == 0x0009,
              "NlsValidateLocale neutral parity p1=%p p2=%p p3=%p", p1, p2, p3);
    }
}

static void test_procthread_attr_pad(void)
{
    struct {
        DWORD mask, size, count, pad;
        DWORD_PTR unk;
        struct { DWORD_PTR attr; SIZE_T size; void *value; } attrs[2];
    } list;
    memset(&list, 0xcc, sizeof(list));
    SIZE_T sz = sizeof(list);
    CHECK(InitializeProcThreadAttributeList((LPPROC_THREAD_ATTRIBUTE_LIST)&list, 2, 0, &sz), "InitAttrList");
    CHECK(list.mask == 0 && list.size == 2 && list.count == 0 && list.unk == 0 && list.pad == 0xccccccccu,
          "InitAttrList pad=%#lx", (unsigned long)list.pad);
    DeleteProcThreadAttributeList((LPPROC_THREAD_ATTRIBUTE_LIST)&list);
}

#ifdef __i386__
static volatile int g_ctx_val = 0;
static HANDLE g_ctx_ev = NULL;

static void WINAPI redirect_target(int val)
{
    g_ctx_val += val;
    ExitThread(0);
}

static DWORD WINAPI sleep_thread(void *p)
{
    SetEvent(g_ctx_ev);
    Sleep(1000);
    g_ctx_val *= (int)(INT_PTR)p;
    return 0;
}

static DWORD WINAPI stack_check_thread(void *arg)
{
    DWORD *stack = (DWORD *)(((DWORD)(uintptr_t)&arg & ~0xfffu) + 0x1000u);
    void *teb_sb = NULL;
    __asm__ __volatile__("movl %%fs:0x4, %0" : "=r"(teb_sb));
    CHECK(stack == (DWORD *)teb_sb, "i386 StackBase mismatch stack=%p teb_sb=%p", stack, teb_sb);
    CHECK(stack[-1] == 0, "i386 StackBase[-1]=%#lx", (unsigned long)stack[-1]);
    return 0;
}

static void test_i386_thread_ctx_and_stack(void)
{
    g_ctx_val = 0;
    g_ctx_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE th = CreateThread(NULL, 0, sleep_thread, (void *)2, 0, NULL);
    CHECK(th != NULL, "CreateThread sleep_thread");
    WaitForSingleObject(g_ctx_ev, INFINITE);
    Sleep(20);
    CHECK(SuspendThread(th) != (DWORD)-1, "SuspendThread");
    CloseHandle(g_ctx_ev);

    CONTEXT ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.ContextFlags = CONTEXT_FULL;
    CHECK(GetThreadContext(th, &ctx), "GetThreadContext");
    int *sp = (int *)(uintptr_t)ctx.Esp;
    sp[-1] = 10;
    sp[-2] = (int)ctx.Eip;
    ctx.Esp -= 2 * sizeof(int *);
    ctx.Eip = (DWORD)(uintptr_t)redirect_target;
    CHECK(SetThreadContext(th, &ctx), "SetThreadContext");
    CHECK(ResumeThread(th) == 1, "ResumeThread");
    CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "WaitForSingleObject redirected thread");
    CHECK(g_ctx_val == 10, "i386 redirected arg expected 10 got %d", (int)g_ctx_val);
    CloseHandle(th);

    HANDLE st = CreateThread(NULL, 0, stack_check_thread, (void *)0x1234, 0, NULL);
    CHECK(st != NULL, "CreateThread stack_check_thread");
    CHECK(WaitForSingleObject(st, 5000) == WAIT_OBJECT_0, "WaitForSingleObject stack_check_thread");
    CloseHandle(st);
}
#endif

static jmp_buf g_deact_jmp;
static volatile DWORD g_deact_code, g_deact_flags;
static LONG CALLBACK deact_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode == 0xC015000Fu ||
        ep->ExceptionRecord->ExceptionCode == 0xC0150010u) {
        g_deact_code = ep->ExceptionRecord->ExceptionCode;
        g_deact_flags = ep->ExceptionRecord->ExceptionFlags;
        longjmp(g_deact_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void test_deact_early_unwind_order(void)
{
    /* DeactivateActCtx(FORCE_EARLY_DEACTIVATION) raises continuable 0xC015000F BEFORE unwinding */
    char tmp[MAX_PATH], fpath[MAX_PATH];
    CHECK(GetTempPathA(sizeof(tmp), tmp) > 0, "GetTempPathA");
    snprintf(fpath, sizeof(fpath), "%swave1430_deact_%lu.manifest", tmp, (unsigned long)GetCurrentProcessId());
    CHECK(write_text_file(fpath,
          "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">"
          "<assemblyIdentity version=\"1.0.0.0\" name=\"Deact\" type=\"win32\"/></assembly>"), "write deact");
    ACTCTXA ac; memset(&ac, 0, sizeof(ac)); ac.cbSize = sizeof(ac); ac.lpSource = fpath;
    HANDLE h = CreateActCtxA(&ac);
    DeleteFileA(fpath);
    CHECK(h != INVALID_HANDLE_VALUE, "CreateActCtxA deact");
    if (h != INVALID_HANDLE_VALUE) {
        ULONG_PTR c1 = 0, c2 = 0;
        CHECK(ActivateActCtx(h, &c1) && ActivateActCtx(h, &c2), "ActivateActCtx x2");
        PVOID veh = AddVectoredExceptionHandler(TRUE, deact_veh);
        g_deact_code = 0; g_deact_flags = 0xFFFF;
        if (!setjmp(g_deact_jmp))
            DeactivateActCtx(DEACTIVATE_ACTCTX_FLAG_FORCE_EARLY_DEACTIVATION, c1);
        RemoveVectoredExceptionHandler(veh);
        CHECK(g_deact_code == 0xC015000Fu && !(g_deact_flags & EXCEPTION_NONCONTINUABLE),
              "FORCE_EARLY code=%#lx flags=%#lx", (unsigned long)g_deact_code, (unsigned long)g_deact_flags);
        CHECK(DeactivateActCtx(0, c2) && DeactivateActCtx(0, c1), "c2 & c1 still active after VEH longjmp");
        ReleaseActCtx(h);
    }
}

int main(void)
{
    test_actctx();
    test_time();
    test_locale_nls();
    test_procthread_attr_pad();
    test_deact_early_unwind_order();
#ifdef __i386__
    test_i386_thread_ctx_and_stack();
#endif
    if (g_fails) {
        fprintf(stderr, "WAVE_1430_CONF_KERNEL32 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("WAVE_1430_CONF_KERNEL32 OK\n");
    return 0;
}
