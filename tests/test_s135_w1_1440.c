/*
 * Regression tests for Win11 26100 Oracle Sweep 135 Wave 1 (S135-OPEN-4, 8, 9, 10, 12):
 *  1. kernel32/ntdll: VerifyVersionInfoW / RtlVerifyVersionInfo short-circuits VER_SUITENAME when wSuiteMask == 0
 *     before validating condition mask (while non-zero wSuiteMask still rejects non-VER_AND/VER_OR).
 *  2. user32: GetMenuDefaultItem honors GMDI_USEDISABLED and GMDI_GOINTOPOPUPS (recursive + fallback + cycle-safe).
 *  3. ole32: IBindCtx::SetBindOptions accepts cbStruct >= sizeof(DWORD) (cbStruct == 4 -> S_OK, partial update).
 *  4. propsys: InitPropVariantFromStringAsVector(L"", &pv) / whitespace-only produces empty VT_VECTOR|VT_LPWSTR (cElems=0).
 *  5. crypt32: CryptStringToBinaryW/A enforces CRYPT_STRING_STRICT (0x20000000) rejecting invalid Base64 chars.
 */
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <wincrypt.h>
#include <propidl.h>
#include <stdio.h>
#include <string.h>

#ifndef CRYPT_STRING_STRICT
#define CRYPT_STRING_STRICT 0x20000000u
#endif
#ifndef GMDI_USEDISABLED
#define GMDI_USEDISABLED 0x0001u
#endif
#ifndef GMDI_GOINTOPOPUPS
#define GMDI_GOINTOPOPUPS 0x0002u
#endif

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

static void test_verify_version_suite(void)
{
    typedef LONG (WINAPI *fn_rtl_vvi)(OSVERSIONINFOEXW *, DWORD, ULONGLONG);
    fn_rtl_vvi pRtlVVI = (fn_rtl_vvi)(void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "RtlVerifyVersionInfo");
    CHECK(pRtlVVI != NULL, "RtlVerifyVersionInfo missing");

    OSVERSIONINFOEXW vi;
    ULONGLONG cm;
    const DWORD SENT = 0x13504u;

    /* wSuiteMask == 0 with invalid op VER_GREATER -> TRUE, LastError preserved (S135-WO-04) */
    memset(&vi, 0, sizeof vi);
    vi.dwOSVersionInfoSize = sizeof vi;
    vi.wSuiteMask = 0;
    cm = VerSetConditionMask(0, VER_SUITENAME, VER_GREATER);
    SetLastError(SENT);
    CHECK(VerifyVersionInfoW(&vi, VER_SUITENAME, cm) == TRUE && GetLastError() == SENT,
          "VerifyVersionInfoW(suite=0, VER_GREATER) err=%lu", (unsigned long)GetLastError());

    /* wSuiteMask == 0 with VER_EQUAL -> TRUE, LastError preserved */
    cm = VerSetConditionMask(0, VER_SUITENAME, VER_EQUAL);
    SetLastError(SENT);
    CHECK(VerifyVersionInfoW(&vi, VER_SUITENAME, cm) == TRUE && GetLastError() == SENT,
          "VerifyVersionInfoW(suite=0, VER_EQUAL) err=%lu", (unsigned long)GetLastError());

    if (pRtlVVI) {
        cm = VerSetConditionMask(0, VER_SUITENAME, VER_GREATER);
        LONG st = pRtlVVI(&vi, VER_SUITENAME, cm);
        CHECK(st == 0, "RtlVerifyVersionInfo(suite=0, VER_GREATER) st=0x%08lx", (unsigned long)st);
    }

    /* Combined with failing VER_MAJORVERSION: suite=0 short-circuits, major version still fails with 1150 */
    vi.dwMajorVersion = 99;
    vi.wSuiteMask = 0;
    cm = VerSetConditionMask(VerSetConditionMask(0, VER_SUITENAME, VER_GREATER), VER_MAJORVERSION, VER_GREATER_EQUAL);
    SetLastError(SENT);
    CHECK(!VerifyVersionInfoW(&vi, VER_SUITENAME | VER_MAJORVERSION, cm) && GetLastError() == ERROR_OLD_WIN_VERSION,
          "VerifyVersionInfoW(suite=0 + major>=99) err=%lu", (unsigned long)GetLastError());

    /* Non-zero wSuiteMask with invalid op still fails with ERROR_BAD_ARGUMENTS / STATUS_INVALID_PARAMETER */
    memset(&vi, 0, sizeof vi);
    vi.dwOSVersionInfoSize = sizeof vi;
    vi.wSuiteMask = VER_SUITE_SINGLEUSERTS;
    cm = VerSetConditionMask(0, VER_SUITENAME, VER_GREATER);
    SetLastError(SENT);
    CHECK(!VerifyVersionInfoW(&vi, VER_SUITENAME, cm) && GetLastError() == ERROR_BAD_ARGUMENTS,
          "VerifyVersionInfoW(suite!=0, VER_GREATER) err=%lu", (unsigned long)GetLastError());
    if (pRtlVVI) {
        LONG st = pRtlVVI(&vi, VER_SUITENAME, cm);
        CHECK(st == (LONG)0xC000000D, "RtlVerifyVersionInfo(suite!=0, VER_GREATER) st=0x%08lx", (unsigned long)st);
    }

    /* Non-zero wSuiteMask with valid VER_AND / VER_OR still works */
    cm = VerSetConditionMask(0, VER_SUITENAME, VER_AND);
    CHECK(VerifyVersionInfoW(&vi, VER_SUITENAME, cm) == TRUE, "suite SINGLEUSERTS VER_AND");
    vi.wSuiteMask = VER_SUITE_ENTERPRISE;
    SetLastError(SENT);
    CHECK(!VerifyVersionInfoW(&vi, VER_SUITENAME, cm) && GetLastError() == ERROR_OLD_WIN_VERSION,
          "suite ENTERPRISE VER_AND err=%lu", (unsigned long)GetLastError());
}

static void test_menu_default_item(void)
{
    HMENU hm = CreatePopupMenu();
    HMENU sub1 = CreatePopupMenu();
    HMENU sub2 = CreatePopupMenu();
    HMENU sub_empty = CreatePopupMenu();
    HMENU sub_dis = CreatePopupMenu();
    CHECK(hm && sub1 && sub2 && sub_empty && sub_dis, "CreatePopupMenu");

    /* Disabled default item (S135-WO-42) */
    MENUITEMINFOW mii;
    memset(&mii, 0, sizeof mii);
    mii.cbSize = sizeof mii;
    mii.fMask = MIIM_ID | MIIM_STRING | MIIM_STATE;
    mii.wID = 101;
    mii.fState = MFS_DISABLED;
    mii.dwTypeData = (LPWSTR)L"Disabled";
    CHECK(InsertMenuItemW(hm, 0, TRUE, &mii), "InsertMenuItemW disabled");
    CHECK(SetMenuDefaultItem(hm, 101, FALSE), "SetMenuDefaultItem(101)");
    CHECK(GetMenuDefaultItem(hm, FALSE, 0) == (UINT)-1,
          "GetMenuDefaultItem(disabled, flags=0) got %u", GetMenuDefaultItem(hm, FALSE, 0));
    CHECK(GetMenuDefaultItem(hm, TRUE, 0) == (UINT)-1,
          "GetMenuDefaultItem(disabled, bypos, flags=0) got %u", GetMenuDefaultItem(hm, TRUE, 0));
    CHECK(GetMenuDefaultItem(hm, FALSE, GMDI_USEDISABLED) == 101,
          "GetMenuDefaultItem(disabled, USEDISABLED) got %u", GetMenuDefaultItem(hm, FALSE, GMDI_USEDISABLED));
    CHECK(GetMenuDefaultItem(hm, TRUE, GMDI_USEDISABLED) == 0,
          "GetMenuDefaultItem(disabled, bypos, USEDISABLED) got %u", GetMenuDefaultItem(hm, TRUE, GMDI_USEDISABLED));

    /* Grayed default item */
    CHECK(AppendMenuW(hm, MF_STRING | MF_GRAYED, 102, L"Grayed"), "AppendMenuW grayed");
    CHECK(SetMenuDefaultItem(hm, 102, FALSE), "SetMenuDefaultItem(102)");
    CHECK(GetMenuDefaultItem(hm, FALSE, 0) == (UINT)-1, "grayed skipped without USEDISABLED");
    CHECK(GetMenuDefaultItem(hm, FALSE, GMDI_USEDISABLED) == 102, "grayed returned with USEDISABLED");

    /* Popup submenu recursion (GMDI_GOINTOPOPUPS): 2 levels deep */
    CHECK(AppendMenuW(sub2, MF_STRING, 600, L"L2-0"), "sub2 600");
    CHECK(AppendMenuW(sub2, MF_STRING, 601, L"L2-Def"), "sub2 601");
    CHECK(SetMenuDefaultItem(sub2, 601, FALSE), "SetMenuDefaultItem(sub2, 601)");

    CHECK(AppendMenuW(sub1, MF_STRING, 500, L"L1-0"), "sub1 500");
    memset(&mii, 0, sizeof mii);
    mii.cbSize = sizeof mii;
    mii.fMask = MIIM_ID | MIIM_SUBMENU | MIIM_STRING;
    mii.wID = 550;
    mii.hSubMenu = sub2;
    mii.dwTypeData = (LPWSTR)L"Sub2";
    CHECK(InsertMenuItemW(sub1, 1, TRUE, &mii), "insert sub2 into sub1");
    CHECK(SetMenuDefaultItem(sub1, 1, TRUE), "SetMenuDefaultItem(sub1, pos=1)");

    memset(&mii, 0, sizeof mii);
    mii.cbSize = sizeof mii;
    mii.fMask = MIIM_ID | MIIM_SUBMENU | MIIM_STRING;
    mii.wID = 200;
    mii.hSubMenu = sub1;
    mii.dwTypeData = (LPWSTR)L"Sub1";
    CHECK(InsertMenuItemW(hm, 2, TRUE, &mii), "insert sub1 into hm");
    CHECK(SetMenuDefaultItem(hm, 2, TRUE), "SetMenuDefaultItem(hm, pos=2)");

    CHECK(GetMenuDefaultItem(hm, FALSE, 0) == 200, "popup without GOINTOPOPUPS -> 200, got %u", GetMenuDefaultItem(hm, FALSE, 0));
    CHECK(GetMenuDefaultItem(hm, TRUE, 0) == 2, "popup bypos without GOINTOPOPUPS -> 2");
    CHECK(GetMenuDefaultItem(hm, FALSE, GMDI_GOINTOPOPUPS) == 601,
          "popup 2-level GOINTOPOPUPS -> 601, got %u", GetMenuDefaultItem(hm, FALSE, GMDI_GOINTOPOPUPS));
    CHECK(GetMenuDefaultItem(hm, TRUE, GMDI_GOINTOPOPUPS) == 1,
          "popup 2-level bypos GOINTOPOPUPS -> 1, got %u", GetMenuDefaultItem(hm, TRUE, GMDI_GOINTOPOPUPS));

    /* Disabled popup item must NOT be descended into without GMDI_USEDISABLED */
    CHECK(EnableMenuItem(hm, 2, MF_BYPOSITION | MF_GRAYED) != -1, "disable popup item");
    CHECK(GetMenuDefaultItem(hm, FALSE, GMDI_GOINTOPOPUPS) == (UINT)-1,
          "disabled popup skipped without USEDISABLED, got %u", GetMenuDefaultItem(hm, FALSE, GMDI_GOINTOPOPUPS));
    CHECK(GetMenuDefaultItem(hm, FALSE, GMDI_GOINTOPOPUPS | GMDI_USEDISABLED) == 601,
          "disabled popup descended with USEDISABLED, got %u", GetMenuDefaultItem(hm, FALSE, GMDI_GOINTOPOPUPS | GMDI_USEDISABLED));

    /* Popup with NO default item falls back to parent popup item */
    CHECK(AppendMenuW(sub_empty, MF_STRING, 700, L"NoDef"), "sub_empty 700");
    memset(&mii, 0, sizeof mii);
    mii.cbSize = sizeof mii;
    mii.fMask = MIIM_ID | MIIM_SUBMENU | MIIM_STRING;
    mii.wID = 210;
    mii.hSubMenu = sub_empty;
    mii.dwTypeData = (LPWSTR)L"SubEmpty";
    CHECK(InsertMenuItemW(hm, 3, TRUE, &mii), "insert sub_empty");
    CHECK(SetMenuDefaultItem(hm, 3, TRUE), "SetMenuDefaultItem(hm, pos=3)");
    CHECK(GetMenuDefaultItem(hm, FALSE, GMDI_GOINTOPOPUPS) == 210,
          "empty-def popup fallback -> 210, got %u", GetMenuDefaultItem(hm, FALSE, GMDI_GOINTOPOPUPS));
    CHECK(GetMenuDefaultItem(hm, TRUE, GMDI_GOINTOPOPUPS) == 3,
          "empty-def popup fallback bypos -> 3, got %u", GetMenuDefaultItem(hm, TRUE, GMDI_GOINTOPOPUPS));

    /* Popup whose submenu default is disabled: falls back without USEDISABLED, returns leaf with USEDISABLED */
    CHECK(AppendMenuW(sub_dis, MF_STRING | MF_DISABLED, 710, L"LeafDis"), "sub_dis 710");
    CHECK(SetMenuDefaultItem(sub_dis, 710, FALSE), "SetMenuDefaultItem(sub_dis, 710)");
    memset(&mii, 0, sizeof mii);
    mii.cbSize = sizeof mii;
    mii.fMask = MIIM_ID | MIIM_SUBMENU | MIIM_STRING;
    mii.wID = 220;
    mii.hSubMenu = sub_dis;
    mii.dwTypeData = (LPWSTR)L"SubDis";
    CHECK(InsertMenuItemW(hm, 4, TRUE, &mii), "insert sub_dis");
    CHECK(SetMenuDefaultItem(hm, 4, TRUE), "SetMenuDefaultItem(hm, pos=4)");
    CHECK(GetMenuDefaultItem(hm, FALSE, GMDI_GOINTOPOPUPS) == 220,
          "disabled-leaf popup fallback -> 220, got %u", GetMenuDefaultItem(hm, FALSE, GMDI_GOINTOPOPUPS));
    CHECK(GetMenuDefaultItem(hm, FALSE, GMDI_GOINTOPOPUPS | GMDI_USEDISABLED) == 710,
          "disabled-leaf popup with USEDISABLED -> 710, got %u", GetMenuDefaultItem(hm, FALSE, GMDI_GOINTOPOPUPS | GMDI_USEDISABLED));

    /* Clear default */
    CHECK(SetMenuDefaultItem(hm, (UINT)-1, FALSE), "clear default");
    CHECK(GetMenuDefaultItem(hm, FALSE, GMDI_USEDISABLED | GMDI_GOINTOPOPUPS) == (UINT)-1, "cleared -> -1");

    DestroyMenu(hm);
}

static void test_bindctx_set_options(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);

    IBindCtx *bc = NULL;
    hr = CreateBindCtx(0, &bc);
    CHECK(hr == S_OK && bc != NULL, "CreateBindCtx hr=0x%08lx", (unsigned long)hr);
    if (!bc) return;

    BIND_OPTS bo;
    memset(&bo, 0, sizeof bo);
    bo.cbStruct = sizeof(BIND_OPTS);
    bo.grfFlags = 1;
    bo.grfMode = STGM_READ;
    bo.dwTickCountDeadline = 1234;
    CHECK(IBindCtx_SetBindOptions(bc, &bo) == S_OK, "SetBindOptions(16)");

    /* cbStruct == 4 -> S_OK, leaves existing fields untouched (S135-WO-53) */
    BIND_OPTS bo4;
    memset(&bo4, 0, sizeof bo4);
    bo4.cbStruct = 4;
    bo4.grfFlags = 99;
    bo4.grfMode = 99;
    bo4.dwTickCountDeadline = 99;
    hr = IBindCtx_SetBindOptions(bc, &bo4);
    CHECK(hr == S_OK, "SetBindOptions(cb=4) hr=0x%08lx", (unsigned long)hr);

    BIND_OPTS got;
    memset(&got, 0, sizeof got);
    got.cbStruct = sizeof(BIND_OPTS);
    CHECK(IBindCtx_GetBindOptions(bc, &got) == S_OK &&
          got.grfFlags == 1 && got.grfMode == STGM_READ && got.dwTickCountDeadline == 1234,
          "after cb=4: flags=%lu mode=%lu dl=%lu",
          (unsigned long)got.grfFlags, (unsigned long)got.grfMode, (unsigned long)got.dwTickCountDeadline);

    /* cbStruct == 8 -> S_OK, updates grfFlags only */
    BIND_OPTS bo8;
    memset(&bo8, 0, sizeof bo8);
    bo8.cbStruct = 8;
    bo8.grfFlags = 2;
    bo8.grfMode = 77;
    hr = IBindCtx_SetBindOptions(bc, &bo8);
    CHECK(hr == S_OK, "SetBindOptions(cb=8) hr=0x%08lx", (unsigned long)hr);
    memset(&got, 0, sizeof got);
    got.cbStruct = sizeof(BIND_OPTS);
    CHECK(IBindCtx_GetBindOptions(bc, &got) == S_OK &&
          got.grfFlags == 2 && got.grfMode == STGM_READ && got.dwTickCountDeadline == 1234,
          "after cb=8: flags=%lu mode=%lu dl=%lu",
          (unsigned long)got.grfFlags, (unsigned long)got.grfMode, (unsigned long)got.dwTickCountDeadline);

    /* cbStruct < 4 or > sizeof(BIND_OPTS3) -> E_INVALIDARG; NULL -> E_POINTER */
    bo.cbStruct = 0;
    CHECK(IBindCtx_SetBindOptions(bc, &bo) == E_INVALIDARG, "SetBindOptions(cb=0)");
    bo.cbStruct = 3;
    CHECK(IBindCtx_SetBindOptions(bc, &bo) == E_INVALIDARG, "SetBindOptions(cb=3)");
    BYTE big[sizeof(BIND_OPTS3) + 16];
    memset(big, 0, sizeof big);
    *(DWORD *)big = (DWORD)sizeof big;
    CHECK(IBindCtx_SetBindOptions(bc, (BIND_OPTS *)big) == E_INVALIDARG, "SetBindOptions(oversize)");
    CHECK(IBindCtx_SetBindOptions(bc, NULL) == E_POINTER, "SetBindOptions(NULL)");

    IBindCtx_Release(bc);
    CoUninitialize();
}

static void test_propsys_string_as_vector(void)
{
    typedef HRESULT (WINAPI *fn_init)(LPCWSTR, PROPVARIANT *);
    HMODULE hps = LoadLibraryW(L"propsys.dll");
    CHECK(hps != NULL, "LoadLibrary(propsys.dll)");
    fn_init pInit = hps ? (fn_init)(void *)GetProcAddress(hps, "InitPropVariantFromStringAsVector") : NULL;
    CHECK(pInit != NULL, "GetProcAddress(InitPropVariantFromStringAsVector)");
    if (!pInit) { if (hps) FreeLibrary(hps); return; }

    PROPVARIANT pv, copy;
    HRESULT hr;

    /* Empty string L"" -> S_OK, VT_VECTOR | VT_LPWSTR (0x101F), cElems == 0, pElems == NULL (S135-WO-58) */
    memset(&pv, 0xCC, sizeof pv);
    hr = pInit(L"", &pv);
    CHECK(hr == S_OK && pv.vt == (VT_VECTOR | VT_LPWSTR) && pv.calpwstr.cElems == 0 && pv.calpwstr.pElems == NULL,
          "Init(L\"\") hr=0x%08lx vt=0x%04x c=%lu p=%p",
          (unsigned long)hr, (unsigned)pv.vt, (unsigned long)pv.calpwstr.cElems, (void *)pv.calpwstr.pElems);
    memset(&copy, 0, sizeof copy);
    CHECK(PropVariantCopy(&copy, &pv) == S_OK && copy.vt == (VT_VECTOR | VT_LPWSTR) && copy.calpwstr.cElems == 0,
          "PropVariantCopy empty vector");
    CHECK(PropVariantClear(&copy) == S_OK && PropVariantClear(&pv) == S_OK, "PropVariantClear empty vector");

    /* Whitespace / semicolons only -> S_OK, VT_VECTOR | VT_LPWSTR, cElems == 0, pElems == NULL */
    memset(&pv, 0xCC, sizeof pv);
    hr = pInit(L" ; \t ; ", &pv);
    CHECK(hr == S_OK && pv.vt == (VT_VECTOR | VT_LPWSTR) && pv.calpwstr.cElems == 0 && pv.calpwstr.pElems == NULL,
          "Init(ws/semi) hr=0x%08lx vt=0x%04x c=%lu", (unsigned long)hr, (unsigned)pv.vt, (unsigned long)pv.calpwstr.cElems);
    CHECK(PropVariantClear(&pv) == S_OK, "PropVariantClear ws vector");

    /* NULL -> S_OK, VT_EMPTY */
    memset(&pv, 0xCC, sizeof pv);
    hr = pInit(NULL, &pv);
    CHECK(hr == S_OK && pv.vt == VT_EMPTY, "Init(NULL) hr=0x%08lx vt=0x%04x", (unsigned long)hr, (unsigned)pv.vt);

    /* Non-empty string -> 3 elements */
    memset(&pv, 0, sizeof pv);
    hr = pInit(L"alpha; beta; gamma", &pv);
    CHECK(hr == S_OK && pv.vt == (VT_VECTOR | VT_LPWSTR) && pv.calpwstr.cElems == 3 &&
          wcscmp(pv.calpwstr.pElems[0], L"alpha") == 0 &&
          wcscmp(pv.calpwstr.pElems[1], L"beta") == 0 &&
          wcscmp(pv.calpwstr.pElems[2], L"gamma") == 0,
          "Init(alpha;beta;gamma) hr=0x%08lx vt=0x%04x c=%lu", (unsigned long)hr, (unsigned)pv.vt, (unsigned long)pv.calpwstr.cElems);
    CHECK(PropVariantClear(&pv) == S_OK, "PropVariantClear 3-elem");

    /* NULL out -> E_POINTER */
    CHECK(pInit(L"", NULL) == E_POINTER, "Init(L\"\", NULL)");

    FreeLibrary(hps);
}

static void test_crypt_string_strict(void)
{
    const BYTE want[4] = { 0xDE, 0xAD, 0xBE, 0xEF };
    BYTE out[16];
    DWORD cb;

    /* CRYPT_STRING_BASE64 | CRYPT_STRING_STRICT rejects invalid char '!' (S135-WO-72) */
    cb = sizeof out;
    SetLastError(0x13572u);
    CHECK(!CryptStringToBinaryW(L"3q2+!w==", 0, CRYPT_STRING_BASE64 | CRYPT_STRING_STRICT, out, &cb, NULL, NULL) &&
          GetLastError() == ERROR_INVALID_DATA,
          "CryptStringToBinaryW strict bad err=%lu cb=%lu", (unsigned long)GetLastError(), (unsigned long)cb);

    cb = sizeof out;
    SetLastError(0x13572u);
    CHECK(!CryptStringToBinaryA("3q2+!w==", 0, CRYPT_STRING_BASE64 | CRYPT_STRING_STRICT, out, &cb, NULL, NULL) &&
          GetLastError() == ERROR_INVALID_DATA,
          "CryptStringToBinaryA strict bad err=%lu cb=%lu", (unsigned long)GetLastError(), (unsigned long)cb);

    /* Size query under STRICT on invalid Base64 -> FALSE, *pcb == 0, ERROR_INVALID_DATA */
    cb = 99;
    SetLastError(0x13572u);
    CHECK(!CryptStringToBinaryW(L"3q2+!w==", 0, CRYPT_STRING_BASE64 | CRYPT_STRING_STRICT, NULL, &cb, NULL, NULL) &&
          cb == 0 && GetLastError() == ERROR_INVALID_DATA,
          "CryptStringToBinaryW strict size query cb=%lu err=%lu", (unsigned long)cb, (unsigned long)GetLastError());

    /* Valid Base64 under STRICT succeeds (W and A, with whitespace) */
    cb = sizeof out;
    memset(out, 0, sizeof out);
    CHECK(CryptStringToBinaryW(L"3q2+7w== \r\n", 0, CRYPT_STRING_BASE64 | CRYPT_STRING_STRICT, out, &cb, NULL, NULL) &&
          cb == 4 && memcmp(out, want, 4) == 0,
          "CryptStringToBinaryW strict valid cb=%lu", (unsigned long)cb);

    cb = sizeof out;
    memset(out, 0, sizeof out);
    CHECK(CryptStringToBinaryA("3q2+7w==", 0, CRYPT_STRING_BASE64 | CRYPT_STRING_STRICT, out, &cb, NULL, NULL) &&
          cb == 4 && memcmp(out, want, 4) == 0,
          "CryptStringToBinaryA strict valid cb=%lu", (unsigned long)cb);

    /* Trailing junk / extra data / >3 '=' after padding rejected under CRYPT_STRING_STRICT */
    {
        static const LPCWSTR bad_strict[] = {
            L"3q2+7w==!junk",
            L"3q2+7w==AAAA",
            L"3q2+=!junk",
            L"3q2+====",
            L"3q2+7w===",
        };
        for (size_t i = 0; i < sizeof(bad_strict) / sizeof(bad_strict[0]); i++) {
            cb = sizeof out;
            SetLastError(0x13572u);
            CHECK(!CryptStringToBinaryW(bad_strict[i], 0, CRYPT_STRING_BASE64 | CRYPT_STRING_STRICT, out, &cb, NULL, NULL) &&
                  GetLastError() == ERROR_INVALID_DATA,
                  "strict trailing bad[%zu] err=%lu", i, (unsigned long)GetLastError());
        }
        /* Also enforced under CRYPT_STRING_BASE64HEADER | CRYPT_STRING_STRICT */
        cb = sizeof out;
        SetLastError(0x13572u);
        CHECK(!CryptStringToBinaryW(L"-----BEGIN CERTIFICATE-----\r\n3q2+7w==!junk\r\n-----END CERTIFICATE-----\r\n",
                                    0, CRYPT_STRING_BASE64HEADER | CRYPT_STRING_STRICT, out, &cb, NULL, NULL) &&
              GetLastError() == ERROR_INVALID_DATA,
              "strict PEM trailing bad err=%lu", (unsigned long)GetLastError());
        cb = sizeof out;
        memset(out, 0, sizeof out);
        CHECK(CryptStringToBinaryW(L"-----BEGIN CERTIFICATE-----\r\n3q2+7w== \r\n-----END CERTIFICATE-----\r\n",
                                   0, CRYPT_STRING_BASE64HEADER | CRYPT_STRING_STRICT, out, &cb, NULL, NULL) &&
              cb == 4 && memcmp(out, want, 4) == 0,
              "strict PEM valid cb=%lu", (unsigned long)cb);
    }

    /* Without CRYPT_STRING_STRICT, Base64 still stops at junk after a complete 4-char group */
    cb = sizeof out;
    memset(out, 0, sizeof out);
    CHECK(CryptStringToBinaryW(L"3q2+!w==", 0, CRYPT_STRING_BASE64, out, &cb, NULL, NULL) &&
          cb == 3 && memcmp(out, want, 3) == 0,
          "CryptStringToBinaryW non-strict junk cb=%lu", (unsigned long)cb);
}

int main(void)
{
    test_verify_version_suite();
    test_menu_default_item();
    test_bindctx_set_options();
    test_propsys_string_as_vector();
    test_crypt_string_strict();
    if (g_fail) {
        fprintf(stderr, "TEST_S135_W1_1440 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_S135_W1_1440 OK\n");
    return 0;
}
