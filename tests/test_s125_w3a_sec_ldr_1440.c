/* Regression test for Sweep-125 Wave 3A:
 *   - S125-OPEN-1 (src/security_sd.cpp): SDDL ACE error split (1804 unknown ACE type, 87 bad ';' count / non-callback 6th ';', 1336 preserved)
 *   - S125-OPEN-12 (src/loader_api.cpp, src/kernelbase_p3_ext.cpp): EnumResource{Languages,Names,Types}Ex{W,A} ignore LangId for LN-only, keep MUI-only filtering
 *   - S125-OPEN-13-SIB-A (src/profile.cpp): GetVolumeInformationA fl==0 / nl==0 -> ERROR_MORE_DATA (234), >0 short -> ERROR_BAD_LENGTH (24)
 */
#include <windows.h>
#include <sddl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#ifndef ERROR_INVALID_DATATYPE
#define ERROR_INVALID_DATATYPE 1804
#endif
#ifndef RESOURCE_ENUM_LN
#define RESOURCE_ENUM_LN 0x0001
#endif
#ifndef RESOURCE_ENUM_MUI
#define RESOURCE_ENUM_MUI 0x0002
#endif
#ifndef RESOURCE_ENUM_VALIDATE
#define RESOURCE_ENUM_VALIDATE 0x0008
#endif

static int g_fails;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

/* ---- 1. S125-OPEN-1: SDDL ACE error split (1804 vs 87 vs 1336) ---- */
static void test_sddl_error_split(void)
{
    static const struct { const char *a; const WCHAR *w; DWORD want_err; } bad_cases[] = {
        /* Unknown ACE type with 5 ';' -> ERROR_INVALID_DATATYPE (1804) */
        { "D:(Q;;GA;;;WD)", L"D:(Q;;GA;;;WD)", ERROR_INVALID_DATATYPE },
        { "D:(AX;;GA;;;WD)", L"D:(AX;;GA;;;WD)", ERROR_INVALID_DATATYPE },
        { "D:(;;GA;;;WD)", L"D:(;;GA;;;WD)", ERROR_INVALID_DATATYPE },
        { "D:(A;;GA;;;WD)(Q;;GA;;;WD)", L"D:(A;;GA;;;WD)(Q;;GA;;;WD)", ERROR_INVALID_DATATYPE },
        /* Wrong ';' count (3, 4, 6 on non-callback, 7 on callback) -> ERROR_INVALID_PARAMETER (87) */
        { "D:(A;;GA;;WD)", L"D:(A;;GA;;WD)", ERROR_INVALID_PARAMETER },
        { "D:(BAD;;;WD)", L"D:(BAD;;;WD)", ERROR_INVALID_PARAMETER },
        { "D:(A;;GA;;;WD;extra)", L"D:(A;;GA;;;WD;extra)", ERROR_INVALID_PARAMETER },
        { "D:(A;;GA;;;;WD)", L"D:(A;;GA;;;;WD)", ERROR_INVALID_PARAMETER },
        { "D:(A;;FA;;;WD;(Member_of {SID(BA)}))", L"D:(A;;FA;;;WD;(Member_of {SID(BA)}))", ERROR_INVALID_PARAMETER },
        { "D:(XA;;FA;;;WD;(Member_of {SID(BA)});extra)", L"D:(XA;;FA;;;WD;(Member_of {SID(BA)});extra)", ERROR_INVALID_PARAMETER },
        { "D:(A;;GA;;;WD)(A;;GA;;WD)", L"D:(A;;GA;;;WD)(A;;GA;;WD)", ERROR_INVALID_PARAMETER },
        { "d:(a;;ga;;;wd)", L"d:(a;;ga;;;wd)", ERROR_INVALID_PARAMETER },
        /* Win11-verified ERROR_INVALID_ACL (1336) cases preserved */
        { "D:(D ;;GA;;;WD)", L"D:(D ;;GA;;;WD)", ERROR_INVALID_ACL },
        { "D:(A;;GA;;;WD", L"D:(A;;GA;;;WD", ERROR_INVALID_ACL },
        { "D:(A;XX;GA;;;WD)", L"D:(A;XX;GA;;;WD)", ERROR_INVALID_ACL },
        { "D:(A;;ROB;;;WD)", L"D:(A;;ROB;;;WD)", ERROR_INVALID_ACL },
        { "D:(D;;GA;;;WDANDSUCH)", L"D:(D;;GA;;;WDANDSUCH)", ERROR_INVALID_ACL },
        { "D:(XA;;FA;;;WD;(@User.x ==))", L"D:(XA;;FA;;;WD;(@User.x ==))", ERROR_INVALID_ACL },
        { "D:(XA;;FA;;;;WD)", L"D:(XA;;FA;;;;WD)", ERROR_INVALID_ACL },
        { "D:Q(A;;GA;;;WD)", L"D:Q(A;;GA;;;WD)", ERROR_INVALID_ACL },
    };
    for (int i = 0; i < (int)(sizeof bad_cases / sizeof *bad_cases); i++) {
        PSECURITY_DESCRIPTOR sd = NULL;
        ULONG len = 0;
        SetLastError(0x13572468u);
        BOOL ra = ConvertStringSecurityDescriptorToSecurityDescriptorA(bad_cases[i].a, SDDL_REVISION_1, &sd, &len);
        DWORD ea = GetLastError();
        CHECK(!ra && ea == bad_cases[i].want_err && sd == NULL,
              "SDDL A '%s': ret=%d err=%lu want=%lu", bad_cases[i].a, ra, (unsigned long)ea, (unsigned long)bad_cases[i].want_err);
        if (sd) LocalFree(sd);

        sd = NULL;
        len = 0;
        SetLastError(0x13572468u);
        BOOL rw = ConvertStringSecurityDescriptorToSecurityDescriptorW(bad_cases[i].w, SDDL_REVISION_1, &sd, &len);
        DWORD ew = GetLastError();
        CHECK(!rw && ew == bad_cases[i].want_err && sd == NULL,
              "SDDL W '%s': ret=%d err=%lu want=%lu", bad_cases[i].a, rw, (unsigned long)ew, (unsigned long)bad_cases[i].want_err);
        if (sd) LocalFree(sd);
    }

    /* Valid cases preserved, including empty D:/D:P and callback ACE with quoted ';' and ')' in condition */
    static const struct { const char *a; ULONG exact_len; } ok_cases[] = {
        { "D:", 28 },
        { "D:P", 28 },
        { "D:(XA;;FA;;;WD)", 0 },
        { "D:(XA;;FA;;;WD;(Member_of {SID(BA)}))", 0 },
        { "D:(XA;;FA;;;WD;(@User.Title == \"a;b)\"))", 0 },
        { "D:(A;;GA;;;WD)junk", 0 }, /* Win11 26100 stops at first non-'(' after >=1 parsed ACE */
    };
    for (int i = 0; i < (int)(sizeof ok_cases / sizeof *ok_cases); i++) {
        PSECURITY_DESCRIPTOR sd = NULL;
        ULONG len = 0;
        SetLastError(0x13572468u);
        BOOL r = ConvertStringSecurityDescriptorToSecurityDescriptorA(ok_cases[i].a, SDDL_REVISION_1, &sd, &len);
        DWORD e = GetLastError();
        CHECK(r && sd != NULL && e == 0 && (ok_cases[i].exact_len == 0 || len == ok_cases[i].exact_len),
              "SDDL ok '%s': ret=%d err=%lu len=%lu", ok_cases[i].a, r, (unsigned long)e, (unsigned long)len);
        if (sd) LocalFree(sd);
    }
}

/* ---- 2. S125-OPEN-12: EnumResource{Languages,Names,Types}Ex{W,A} ---- */
typedef struct {
    int count;
    WORD last_lang;
} EnumSt;

static BOOL CALLBACK enum_lang_w(HMODULE h, LPCWSTR t, LPCWSTR n, WORD lang, LONG_PTR lp)
{
    EnumSt *st = (EnumSt *)lp;
    (void)h; (void)t; (void)n;
    st->count++;
    st->last_lang = lang;
    return TRUE;
}
static BOOL CALLBACK enum_lang_a(HMODULE h, LPCSTR t, LPCSTR n, WORD lang, LONG_PTR lp)
{
    EnumSt *st = (EnumSt *)lp;
    (void)h; (void)t; (void)n;
    st->count++;
    st->last_lang = lang;
    return TRUE;
}
static BOOL CALLBACK enum_name_w(HMODULE h, LPCWSTR t, LPWSTR n, LONG_PTR lp)
{
    EnumSt *st = (EnumSt *)lp;
    (void)h; (void)t; (void)n;
    st->count++;
    return TRUE;
}
static BOOL CALLBACK enum_name_a(HMODULE h, LPCSTR t, LPSTR n, LONG_PTR lp)
{
    EnumSt *st = (EnumSt *)lp;
    (void)h; (void)t; (void)n;
    st->count++;
    return TRUE;
}
static BOOL CALLBACK enum_type_w(HMODULE h, LPWSTR t, LONG_PTR lp)
{
    EnumSt *st = (EnumSt *)lp;
    (void)h; (void)t;
    st->count++;
    return TRUE;
}
static BOOL CALLBACK enum_type_a(HMODULE h, LPSTR t, LONG_PTR lp)
{
    EnumSt *st = (EnumSt *)lp;
    (void)h; (void)t;
    st->count++;
    return TRUE;
}

static void test_enum_resources_ex_lang(void)
{
    typedef BOOL (WINAPI *fn_elw)(HMODULE, LPCWSTR, LPCWSTR, ENUMRESLANGPROCW, LONG_PTR, DWORD, LANGID);
    typedef BOOL (WINAPI *fn_ela)(HMODULE, LPCSTR, LPCSTR, ENUMRESLANGPROCA, LONG_PTR, DWORD, LANGID);
    typedef BOOL (WINAPI *fn_enw)(HMODULE, LPCWSTR, ENUMRESNAMEPROCW, LONG_PTR, DWORD, LANGID);
    typedef BOOL (WINAPI *fn_ena)(HMODULE, LPCSTR, ENUMRESNAMEPROCA, LONG_PTR, DWORD, LANGID);
    typedef BOOL (WINAPI *fn_etw)(HMODULE, ENUMRESTYPEPROCW, LONG_PTR, DWORD, LANGID);
    typedef BOOL (WINAPI *fn_eta)(HMODULE, ENUMRESTYPEPROCA, LONG_PTR, DWORD, LANGID);

    HMODULE hk = GetModuleHandleW(L"kernel32.dll");
    CHECK(hk != NULL, "GetModuleHandleW(kernel32)");
    if (!hk) return;

    fn_elw elw = (fn_elw)(void *)GetProcAddress(hk, "EnumResourceLanguagesExW");
    fn_ela ela = (fn_ela)(void *)GetProcAddress(hk, "EnumResourceLanguagesExA");
    fn_enw enw = (fn_enw)(void *)GetProcAddress(hk, "EnumResourceNamesExW");
    fn_ena ena = (fn_ena)(void *)GetProcAddress(hk, "EnumResourceNamesExA");
    fn_etw etw = (fn_etw)(void *)GetProcAddress(hk, "EnumResourceTypesExW");
    fn_eta eta = (fn_eta)(void *)GetProcAddress(hk, "EnumResourceTypesExA");
    CHECK(elw && ela && enw && ena && etw && eta, "all 6 EnumResource*Ex exports present");
    if (!elw || !ela || !enw || !ena || !etw || !eta) return;

    /* Discover actual language of RT_VERSION/#1 on kernel32.dll */
    EnumSt st = { 0, 0 };
    CHECK(elw(hk, MAKEINTRESOURCEW(16), MAKEINTRESOURCEW(1), enum_lang_w, (LONG_PTR)&st, RESOURCE_ENUM_LN, 0) && st.count >= 1,
          "EnumResourceLanguagesExW LN lang=0 count=%d", st.count);
    WORD actual_lang = st.last_lang;
    WORD other_lang = (WORD)(actual_lang == 0x0407u ? 0x040Cu : 0x0407u);

    /* LN-only, LN|VALIDATE, default(0), and LN|MUI MUST ignore LangId (S125-WO-29 Win11 26100) */
    static const DWORD ln_flags[] = {
        RESOURCE_ENUM_LN,
        RESOURCE_ENUM_LN | RESOURCE_ENUM_VALIDATE,
        0,
        RESOURCE_ENUM_LN | RESOURCE_ENUM_MUI
    };
    for (int i = 0; i < (int)(sizeof ln_flags / sizeof *ln_flags); i++) {
        st.count = 0;
        SetLastError(0x13572468u);
        BOOL ok = elw(hk, MAKEINTRESOURCEW(16), MAKEINTRESOURCEW(1), enum_lang_w, (LONG_PTR)&st, ln_flags[i], other_lang);
        CHECK(ok && GetLastError() == 0 && st.count >= 1,
              "EnumResourceLanguagesExW flags=0x%lx other_lang ok=%d err=%lu cnt=%d",
              (unsigned long)ln_flags[i], ok, (unsigned long)GetLastError(), st.count);

        st.count = 0;
        SetLastError(0x13572468u);
        ok = ela(hk, MAKEINTRESOURCEA(16), MAKEINTRESOURCEA(1), enum_lang_a, (LONG_PTR)&st, ln_flags[i], other_lang);
        CHECK(ok && GetLastError() == 0 && st.count >= 1,
              "EnumResourceLanguagesExA flags=0x%lx other_lang ok=%d err=%lu cnt=%d",
              (unsigned long)ln_flags[i], ok, (unsigned long)GetLastError(), st.count);

        st.count = 0;
        ok = enw(hk, MAKEINTRESOURCEW(16), enum_name_w, (LONG_PTR)&st, ln_flags[i], other_lang);
        CHECK(ok && st.count >= 1, "EnumResourceNamesExW flags=0x%lx other_lang ok=%d cnt=%d",
              (unsigned long)ln_flags[i], ok, st.count);

        st.count = 0;
        ok = ena(hk, MAKEINTRESOURCEA(16), enum_name_a, (LONG_PTR)&st, ln_flags[i], other_lang);
        CHECK(ok && st.count >= 1, "EnumResourceNamesExA flags=0x%lx other_lang ok=%d cnt=%d",
              (unsigned long)ln_flags[i], ok, st.count);

        st.count = 0;
        ok = etw(hk, enum_type_w, (LONG_PTR)&st, ln_flags[i], other_lang);
        CHECK(ok && st.count >= 1, "EnumResourceTypesExW flags=0x%lx other_lang ok=%d cnt=%d",
              (unsigned long)ln_flags[i], ok, st.count);

        st.count = 0;
        ok = eta(hk, enum_type_a, (LONG_PTR)&st, ln_flags[i], other_lang);
        CHECK(ok && st.count >= 1, "EnumResourceTypesExA flags=0x%lx other_lang ok=%d cnt=%d",
              (unsigned long)ln_flags[i], ok, st.count);
    }

    /* MUI-only on builtin still filters by LangId when non-zero, and matches actual_lang */
    st.count = 0;
    CHECK(elw(hk, MAKEINTRESOURCEW(16), MAKEINTRESOURCEW(1), enum_lang_w, (LONG_PTR)&st, RESOURCE_ENUM_MUI, other_lang) && st.count == 0,
          "EnumResourceLanguagesExW MUI other_lang cnt=%d", st.count);
    st.count = 0;
    CHECK(ela(hk, MAKEINTRESOURCEA(16), MAKEINTRESOURCEA(1), enum_lang_a, (LONG_PTR)&st, RESOURCE_ENUM_MUI, other_lang) && st.count == 0,
          "EnumResourceLanguagesExA MUI other_lang cnt=%d", st.count);
    st.count = 0;
    CHECK(elw(hk, MAKEINTRESOURCEW(16), MAKEINTRESOURCEW(1), enum_lang_w, (LONG_PTR)&st, RESOURCE_ENUM_MUI, actual_lang) && st.count >= 1,
          "EnumResourceLanguagesExW MUI actual_lang cnt=%d", st.count);

    st.count = 0;
    CHECK(enw(hk, MAKEINTRESOURCEW(16), enum_name_w, (LONG_PTR)&st, RESOURCE_ENUM_MUI, other_lang) && st.count == 0,
          "EnumResourceNamesExW MUI other_lang cnt=%d", st.count);
    st.count = 0;
    CHECK(ena(hk, MAKEINTRESOURCEA(16), enum_name_a, (LONG_PTR)&st, RESOURCE_ENUM_MUI, other_lang) && st.count == 0,
          "EnumResourceNamesExA MUI other_lang cnt=%d", st.count);
    st.count = 0;
    CHECK(enw(hk, MAKEINTRESOURCEW(16), enum_name_w, (LONG_PTR)&st, RESOURCE_ENUM_MUI, actual_lang) && st.count >= 1,
          "EnumResourceNamesExW MUI actual_lang cnt=%d", st.count);

    st.count = 0;
    CHECK(etw(hk, enum_type_w, (LONG_PTR)&st, RESOURCE_ENUM_MUI, other_lang) && st.count == 0,
          "EnumResourceTypesExW MUI other_lang cnt=%d", st.count);
    st.count = 0;
    CHECK(eta(hk, enum_type_a, (LONG_PTR)&st, RESOURCE_ENUM_MUI, other_lang) && st.count == 0,
          "EnumResourceTypesExA MUI other_lang cnt=%d", st.count);
    st.count = 0;
    CHECK(etw(hk, enum_type_w, (LONG_PTR)&st, RESOURCE_ENUM_MUI, actual_lang) && st.count >= 1,
          "EnumResourceTypesExW MUI actual_lang cnt=%d", st.count);

    /* Invalid flags still fail ERROR_INVALID_PARAMETER (87) */
    SetLastError(0x13572468u);
    CHECK(!elw(hk, MAKEINTRESOURCEW(16), MAKEINTRESOURCEW(1), enum_lang_w, (LONG_PTR)&st, 0x100u, 0) && GetLastError() == ERROR_INVALID_PARAMETER,
          "EnumResourceLanguagesExW bad flags");
    SetLastError(0x13572468u);
    CHECK(!enw(hk, MAKEINTRESOURCEW(16), enum_name_w, (LONG_PTR)&st, 0x100u, 0) && GetLastError() == ERROR_INVALID_PARAMETER,
          "EnumResourceNamesExW bad flags");
    SetLastError(0x13572468u);
    CHECK(!etw(hk, enum_type_w, (LONG_PTR)&st, 0x100u, 0) && GetLastError() == ERROR_INVALID_PARAMETER,
          "EnumResourceTypesExW bad flags");
}

/* ---- 3. S125-OPEN-13-SIB-A: GetVolumeInformationA fl==0 / nl==0 -> 234 (ERROR_MORE_DATA) ---- */
static void test_volinfo_a_zero_len(void)
{
    char fs[32], vol[64];
    DWORD ser = 0x11223344u, mc = 0x55667788u, flg = 0x99AABBCCu;

    /* Non-NULL fs with fl==0 -> ERROR_MORE_DATA (234), outputs untouched */
    memset(fs, 'Z', sizeof fs);
    SetLastError(0x13572468u);
    CHECK(!GetVolumeInformationA("C:\\", NULL, 0, &ser, &mc, &flg, fs, 0) && GetLastError() == ERROR_MORE_DATA,
          "GetVolumeInformationA fs fl=0 want 234 got %lu", (unsigned long)GetLastError());
    CHECK(ser == 0x11223344u && mc == 0x55667788u && flg == 0x99AABBCCu && fs[0] == 'Z',
          "GetVolumeInformationA fs fl=0 preserved outputs");

    /* Non-NULL fs with fl==4 (too short for "NTFS\0") -> ERROR_BAD_LENGTH (24), outputs untouched */
    SetLastError(0x13572468u);
    CHECK(!GetVolumeInformationA("C:\\", NULL, 0, &ser, &mc, &flg, fs, 4) && GetLastError() == ERROR_BAD_LENGTH,
          "GetVolumeInformationA fs fl=4 want 24 got %lu", (unsigned long)GetLastError());
    CHECK(ser == 0x11223344u && mc == 0x55667788u && flg == 0x99AABBCCu && fs[0] == 'Z',
          "GetVolumeInformationA fs fl=4 preserved outputs");

    /* Non-NULL volume name buffer with nl==0 -> ERROR_MORE_DATA (234), outputs untouched */
    memset(vol, 'Q', sizeof vol);
    SetLastError(0x13572468u);
    CHECK(!GetVolumeInformationA("C:\\", vol, 0, &ser, &mc, &flg, NULL, 0) && GetLastError() == ERROR_MORE_DATA,
          "GetVolumeInformationA name nl=0 want 234 got %lu", (unsigned long)GetLastError());
    CHECK(ser == 0x11223344u && mc == 0x55667788u && flg == 0x99AABBCCu && vol[0] == 'Q',
          "GetVolumeInformationA name nl=0 preserved outputs");

    /* Both non-NULL with 0 lengths -> ERROR_MORE_DATA (234) */
    SetLastError(0x13572468u);
    CHECK(!GetVolumeInformationA("C:\\", vol, 0, NULL, NULL, NULL, fs, 0) && GetLastError() == ERROR_MORE_DATA,
          "GetVolumeInformationA both 0 want 234 got %lu", (unsigned long)GetLastError());

    /* Valid calls still succeed */
    memset(fs, 0, sizeof fs);
    memset(vol, 0, sizeof vol);
    CHECK(GetVolumeInformationA("C:\\", vol, (DWORD)sizeof vol, &ser, &mc, &flg, fs, (DWORD)sizeof fs) &&
          mc == 255 && fs[0] != '\0',
          "GetVolumeInformationA valid call fs='%s' mc=%lu", fs, (unsigned long)mc);
}

int main(void)
{
    test_sddl_error_split();
    test_enum_resources_ex_lang();
    test_volinfo_a_zero_len();
    if (g_fails) {
        printf("TEST_S125_W3A_SEC_LDR_1440 FAILED (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_S125_W3A_SEC_LDR_1440 OK\n");
    return 0;
}
