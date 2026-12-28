/*
 * Pass-1 Wave F31 Win11 10.0.26100 parity regression tests (#118-#121, p8s6):
 *   #118 rasapi32!RasEnumEntriesW .pbk parser (double-NUL EOF, single-NUL header, MEDIA/Port/DEVICE validation)
 *   #119 urlmon & iertutil!GetPropertyFromName BOOL return contract (TRUE=1 / FALSE=0)
 *   #120 FreeThreadedXMLHTTP60::Send before Open returns 0xC00C023E (matching XMLHTTP60)
 *   #121 IMarkupServices::InsertElement / InsertText / Remove / Copy / Move reject unpositioned IMarkupPointers
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <ole2.h>
#include <oleauto.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fails = 0;

#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        printf("FAIL [%s:%d]: ", __FILE__, __LINE__); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        g_fails++; \
    } \
} while (0)

#define VSLOT(obj, idx, fn_t) ((fn_t)(*(void ***)(obj))[(idx)])

/* =========================================================================
 * #118: rasapi32!RasEnumEntriesW .pbk parser parity
 * ========================================================================= */
#pragma pack(push, 4)
typedef struct {
    DWORD dwSize;
    WCHAR szEntryName[257];
    DWORD dwFlags;
    WCHAR szPhonebookPath[261];
} F31_RASENTRYNAMEW;
#pragma pack(pop)

static int write_bytes(const WCHAR *path, const void *data, size_t len)
{
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    DWORD wr = 0;
    BOOL ok = (len == 0) ? TRUE : WriteFile(h, data, (DWORD)len, &wr, NULL);
    CloseHandle(h);
    return ok && wr == (DWORD)len;
}

static void test_ras_pbk(void)
{
    HMODULE hras = LoadLibraryW(L"rasapi32.dll");
    CHECK(hras != NULL, "LoadLibraryW(rasapi32.dll)");
    if (!hras) return;

    typedef DWORD (WINAPI *fn_enum_w)(LPCWSTR, LPCWSTR, F31_RASENTRYNAMEW *, LPDWORD, LPDWORD);
    fn_enum_w pEnumW = (fn_enum_w)(void *)GetProcAddress(hras, "RasEnumEntriesW");
    CHECK(pEnumW != NULL, "GetProcAddress(RasEnumEntriesW)");
    if (!pEnumW) { FreeLibrary(hras); return; }

    WCHAR tmp[MAX_PATH], dir[MAX_PATH], pbk[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, tmp);
    CHECK(n > 0 && n < MAX_PATH - 40, "GetTempPathW");
    _snwprintf(dir, MAX_PATH, L"%lsf31_ras_%lu", tmp, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(dir, NULL);
    _snwprintf(pbk, MAX_PATH, L"%ls\\t.pbk", dir);

#define F31_LIT(s) s, sizeof(s) - 1
    struct {
        const char *tag;
        const char *data;
        size_t len;
        DWORD want_cnt;
        const WCHAR *want_name; /* NULL = don't check */
    } cases[] = {
        { "valid_minimal",
          F31_LIT("[FuzzEntry]\r\nMEDIA=rastapi\r\nPort=VPN1-0\r\nDEVICE=vpn\r\n"),
          1, L"FuzzEntry" },
        { "valid_no_trailing_lf",
          F31_LIT("[NoLF]\r\nMEDIA=rastapi\r\nPort=COM1\r\nDEVICE=modem"),
          1, L"NoLF" },
        { "valid_empty_device_type",
          F31_LIT("[EmptyDev]\r\nMEDIA=rastapi\r\nPort=\r\nDEVICE=\r\n"),
          1, L"EmptyDev" },
        { "single_nul_in_header_s1_3004",
          F31_LIT("[\x00" "uzzEntry]\r\nEncoding=1\r\nType=2\r\nMEDIA=rastapi\r\nPort=VPN1-0\r\nDevice=WAN Miniport (IKEv2)\r\nDEVICE=vpn\r\nPhoneNumber=10.1.2.3\r\n"),
          1, L"" },
        { "double_nul_in_header_s4_3007",
          F31_LIT("[\x00\x00" "zzEntry]\r\nEncoding=1\r\nType=2\r\nMEDIA=rastapi\r\nPort=VPN1-0\r\nDevice=WAN Miniport (IKEv2)\r\nDEVICE=vpn\r\nPhoneNumber=10.1.2.3\r\n"),
          0, NULL },
        { "double_nul_before_media_s2_3010",
          F31_LIT("[FuzzEntry]\r\nEncod\x00\x00\x00\x80" "1\r\nType=2\r\nMEDIA=rastapi\r\nPort=VPN1-0\r\nDEVICE=vpn\r\n"),
          0, NULL },
        { "double_nul_in_port_s14_3010",
          F31_LIT("[FuzzEntry]\r\nMEDIA=rastapi\r\nPort=VP\x00\x00-0\r\nDEVICE=vpn\r\n"),
          0, NULL },
        { "double_nul_after_device_s12_3010",
          F31_LIT("[FuzzEntry]\r\nMEDIA=rastapi\r\nPort=VPN1-0\r\nDEVICE=vpn\r\nPh\x00\x00\x00\x00umber=10.1.2.3\r\n"),
          1, L"FuzzEntry" },
        { "missing_media",
          F31_LIT("[FuzzEntry]\r\nEncoding=1\r\nType=2\r\nPort=VPN1-0\r\nDEVICE=vpn\r\n"),
          0, NULL },
        { "missing_port_s10_3007",
          F31_LIT("[FuzzEntry]\r\nMEDIA=rastapi\r\n\x80ort=VPN1-0\r\nDevice=WAN\r\nDEVICE=vpn\r\n"),
          0, NULL },
        { "missing_device",
          F31_LIT("[FuzzEntry]\r\nMEDIA=rastapi\r\nPort=VPN1-0\r\nPhoneNumber=10.1.2.3\r\n"),
          0, NULL },
        { "invalid_device_vp_s5_3001",
          F31_LIT("[FuzzEntry]\r\nMEDIA=rastapi\r\nPort=VPN1-0\r\nDEVICE=vp"),
          0, NULL },
        { "invalid_device_backtick_s8_3001",
          F31_LIT("[FuzzEntry]\r\nMEDIA=rastapi\r\nPort=VPN1-0\r\nDEVICE=v`n\r\n"),
          0, NULL },
        { "invalid_device_highbyte_s16_3010",
          F31_LIT("[FuzzEntry]\r\nMEDIA=rastapi\r\nPort=VPN1-0\r\nDEVICE=v\xffn\r\n"),
          0, NULL },
        { "corrupted_device_key_nul_s8_3007",
          F31_LIT("[FuzzEntry]\r\nMEDIA=rastapi\r\nPort=VPN1-0\r\nDE\x00ICE=vpn\r\n"),
          0, NULL },
        { "split_media_blocks_bad",
          F31_LIT("[SplitBad]\r\nMEDIA=rastapi\r\nPort=VPN1-0\r\nMEDIA=rastapi\r\nDEVICE=vpn\r\n"),
          0, NULL },
        { "second_media_block_valid",
          F31_LIT("[SecondGood]\r\nMEDIA=rastapi\r\nPort=VPN1-0\r\nMEDIA=rastapi\r\nPort=COM1\r\nDEVICE=modem\r\n"),
          1, L"SecondGood" },
        { "truncated_header",
          F31_LIT("[FuzzEn"), 0, NULL },
        { "empty_header",
          F31_LIT("[]\r\nMEDIA=rastapi\r\nPort=VPN1-0\r\nDEVICE=vpn\r\n"),
          0, NULL },
    };
#undef F31_LIT

    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        CHECK(write_bytes(pbk, cases[i].data, cases[i].len), "write %s", cases[i].tag);
        F31_RASENTRYNAMEW en[4];
        memset(en, 0, sizeof(en));
        en[0].dwSize = sizeof(en[0]);
        DWORD cb = sizeof(en), cnt = 99;
        DWORD rc = pEnumW(NULL, pbk, en, &cb, &cnt);
        CHECK(rc == 0 && cnt == cases[i].want_cnt,
              "ras %s: rc=%lu cnt=%lu want=%lu", cases[i].tag,
              (unsigned long)rc, (unsigned long)cnt, (unsigned long)cases[i].want_cnt);
        if (rc == 0 && cnt == 1 && cases[i].want_name) {
            CHECK(wcscmp(en[0].szEntryName, cases[i].want_name) == 0,
                  "ras %s name='%ls' want='%ls'", cases[i].tag, en[0].szEntryName, cases[i].want_name);
        }
    }

    DeleteFileW(pbk);
    RemoveDirectoryW(dir);
    FreeLibrary(hras);
}

/* =========================================================================
 * #119: urlmon & iertutil!GetPropertyFromName returns BOOL (TRUE=1 / FALSE=0)
 * ========================================================================= */
static void test_get_property_from_name(void)
{
    const WCHAR *dlls[2] = { L"urlmon.dll", L"iertutil.dll" };
    for (int d = 0; d < 2; d++) {
        HMODULE h = LoadLibraryW(dlls[d]);
        CHECK(h != NULL, "LoadLibraryW(%ls)", dlls[d]);
        if (!h) continue;

        typedef const WCHAR *(WINAPI *fn_gpn)(DWORD);
        typedef BOOL (WINAPI *fn_gpfn)(const WCHAR *, DWORD *);
        fn_gpn pGpn = (fn_gpn)(void *)GetProcAddress(h, "GetPropertyName");
        fn_gpfn pGpfn = (fn_gpfn)(void *)GetProcAddress(h, "GetPropertyFromName");
        CHECK(pGpn != NULL && pGpfn != NULL, "%ls GetPropertyName/FromName", dlls[d]);
        if (pGpn && pGpfn) {
            for (DWORD i = 0; i < 19u; i++) {
                const WCHAR *nm = pGpn(i);
                CHECK(nm != NULL && nm[0] != 0, "%ls GetPropertyName(%lu)", dlls[d], (unsigned long)i);
                DWORD pid = 999;
                BOOL ok = pGpfn(nm, &pid);
                CHECK(ok == TRUE && pid == i, "%ls GetPropertyFromName(%ls) ok=%d pid=%lu want=%lu",
                      dlls[d], nm ? nm : L"(null)", ok, (unsigned long)pid, (unsigned long)i);
            }
            CHECK(pGpn(19) == NULL && pGpn(99) == NULL, "%ls GetPropertyName(oob)==NULL", dlls[d]);

            DWORD pid = 999;
            CHECK(pGpfn(L"host", &pid) == TRUE && pid == 6, "%ls lowercase host", dlls[d]);
            pid = 999;
            CHECK(pGpfn(L"NoSuchProp1440", &pid) == FALSE && pid == 0, "%ls unknown prop", dlls[d]);
            pid = 999;
            CHECK(pGpfn(L"", &pid) == FALSE && pid == 0, "%ls empty prop", dlls[d]);
            pid = 999;
            CHECK(pGpfn(NULL, &pid) == FALSE && pid == 0, "%ls NULL name", dlls[d]);
            CHECK(pGpfn(L"HOST", NULL) == FALSE, "%ls NULL out", dlls[d]);
        }
        FreeLibrary(h);
    }
}

/* =========================================================================
 * #120: FreeThreadedXMLHTTP60::Send before Open returns 0xC00C023E
 * ========================================================================= */
static const GUID CLSID_FTXHR60_F31 = { 0x88D96A09, 0xF192, 0x11D4, { 0xA6,0x5F,0x00,0x40,0x96,0x32,0x51,0xE5 } };
static const GUID IID_IXHR3_F31     = { 0xA1C9FEEE, 0x0617, 0x4F23, { 0x9D,0x58,0x89,0x61,0xEA,0x43,0x56,0x7C } };
static const GUID CLSID_XHR60_F31   = { 0x88D96A0A, 0xF192, 0x11D4, { 0xA6,0x5F,0x00,0x40,0x96,0x32,0x51,0xE5 } };
static const GUID IID_IXHR_F31      = { 0xED8C108D, 0x4349, 0x11D2, { 0x91,0xA4,0x00,0xC0,0x4F,0x79,0x69,0xE8 } };

static void test_xhr60_send_before_open(void)
{
    void *xhr = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_FTXHR60_F31, NULL, CLSCTX_INPROC_SERVER, &IID_IXHR3_F31, &xhr);
    CHECK(hr == S_OK && xhr != NULL, "CoCreateInstance(FreeThreadedXMLHTTP60) hr=0x%08lx", (unsigned long)hr);
    if (xhr) {
        HRESULT hs0 = VSLOT(xhr, 4, HRESULT (WINAPI *)(void *, ISequentialStream *, ULONGLONG))(xhr, NULL, 0);
        CHECK(hs0 == (HRESULT)0xC00C023Eu, "FTXHR60::Send(NULL,0) fresh hr=0x%08lx want=0xC00C023E", (unsigned long)hs0);

        /* Invalid Open must leave state unopened; Send still returns 0xC00C023E */
        HRESULT ho = VSLOT(xhr, 3, HRESULT (WINAPI *)(void *, const WCHAR *, const WCHAR *, IUnknown *, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *))(
                         xhr, NULL, NULL, NULL, NULL, NULL, NULL, NULL);
        CHECK(ho == E_INVALIDARG, "FTXHR60::Open(NULL,NULL) hr=0x%08lx", (unsigned long)ho);

        HRESULT hs1 = VSLOT(xhr, 4, HRESULT (WINAPI *)(void *, ISequentialStream *, ULONGLONG))(xhr, NULL, 0);
        CHECK(hs1 == (HRESULT)0xC00C023Eu, "FTXHR60::Send after bad Open hr=0x%08lx want=0xC00C023E", (unsigned long)hs1);

        /* Unopened Send must fail before touching pBody */
        HRESULT hs2 = VSLOT(xhr, 4, HRESULT (WINAPI *)(void *, ISequentialStream *, ULONGLONG))(
                          xhr, (ISequentialStream *)(uintptr_t)0x1000, 16);
        CHECK(hs2 == (HRESULT)0xC00C023Eu, "FTXHR60::Send(bad ptr) before Open hr=0x%08lx want=0xC00C023E", (unsigned long)hs2);

        ((IUnknown *)xhr)->lpVtbl->Release((IUnknown *)xhr);
    }

    /* Sibling check: XMLHTTP60 IXMLHTTPRequest::send before open also returns 0xC00C023E */
    void *xhr1 = NULL;
    hr = CoCreateInstance(&CLSID_XHR60_F31, NULL, CLSCTX_INPROC_SERVER, &IID_IXHR_F31, &xhr1);
    CHECK(hr == S_OK && xhr1 != NULL, "CoCreateInstance(XMLHTTP60) hr=0x%08lx", (unsigned long)hr);
    if (xhr1) {
        VARIANT ve;
        VariantInit(&ve);
        /* IXMLHTTPRequest: IDispatch(0..6), open(7), setRequestHeader(8), getResponseHeader(9), getAllResponseHeaders(10), send(11) */
        HRESULT hs = VSLOT(xhr1, 11, HRESULT (WINAPI *)(void *, VARIANT))(xhr1, ve);
        CHECK(hs == (HRESULT)0xC00C023Eu, "XMLHTTP60::send before open hr=0x%08lx want=0xC00C023E", (unsigned long)hs);
        ((IUnknown *)xhr1)->lpVtbl->Release((IUnknown *)xhr1);
    }
}

/* =========================================================================
 * #121: IMarkupServices rejects unpositioned IMarkupPointers
 * ========================================================================= */
static const GUID CLSID_HTMLDoc_F31  = { 0x25336920, 0x03F9, 0x11CF, { 0x8F,0xD0,0x00,0xAA,0x00,0x68,0x6F,0x13 } };
static const GUID IID_IHTMLDoc2_F31  = { 0x332C4425, 0x26CB, 0x11D0, { 0xB4,0x83,0x00,0xC0,0x4F,0xD9,0x01,0x19 } };
static const GUID IID_IMarkupSvc_F31 = { 0x3050F4A0, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const GUID IID_IMarkupCtr_F31 = { 0x3050F5F9, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };

static void test_markup_services_unpositioned(void)
{
    void *doc = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_HTMLDoc_F31, NULL, CLSCTX_INPROC_SERVER, &IID_IHTMLDoc2_F31, &doc);
    CHECK(hr == S_OK && doc != NULL, "CoCreateInstance(HTMLDocument) hr=0x%08lx", (unsigned long)hr);
    if (!doc) return;

    void *ms = NULL, *mc = NULL;
    CHECK(((IUnknown *)doc)->lpVtbl->QueryInterface((IUnknown *)doc, &IID_IMarkupSvc_F31, &ms) == S_OK && ms != NULL,
          "QI IMarkupServices");
    CHECK(((IUnknown *)doc)->lpVtbl->QueryInterface((IUnknown *)doc, &IID_IMarkupCtr_F31, &mc) == S_OK && mc != NULL,
          "QI IMarkupContainer");

    if (ms && mc) {
        void *mp1 = NULL, *mp2 = NULL, *el = NULL;
        CHECK(VSLOT(ms, 3, HRESULT (WINAPI *)(void *, void **))(ms, &mp1) == S_OK && mp1 != NULL, "CreateMarkupPointer 1");
        CHECK(VSLOT(ms, 3, HRESULT (WINAPI *)(void *, void **))(ms, &mp2) == S_OK && mp2 != NULL, "CreateMarkupPointer 2");
        CHECK(VSLOT(ms, 5, HRESULT (WINAPI *)(void *, DWORD, WCHAR *, void **))(ms, 86, NULL, &el) == S_OK && el != NULL,
              "CreateElement(TAGID_P)");

        if (mp1 && mp2 && el) {
            BOOL pos = TRUE;
            CHECK(VSLOT(mp1, 9, HRESULT (WINAPI *)(void *, BOOL *))(mp1, &pos) == S_OK && pos == FALSE,
                  "fresh mp1 IsPositioned==FALSE");
            pos = TRUE;
            CHECK(VSLOT(mp2, 9, HRESULT (WINAPI *)(void *, BOOL *))(mp2, &pos) == S_OK && pos == FALSE,
                  "fresh mp2 IsPositioned==FALSE");

            /* Unpositioned pointers must be rejected with E_INVALIDARG */
            CHECK(VSLOT(ms, 7, HRESULT (WINAPI *)(void *, void *, void *, void *))(ms, el, mp1, mp2) == E_INVALIDARG,
                  "InsertElement(unpositioned, unpositioned)");
            CHECK(VSLOT(ms, 7, HRESULT (WINAPI *)(void *, void *, void *, void *))(ms, el, NULL, NULL) == E_INVALIDARG,
                  "InsertElement(NULL, NULL)");
            WCHAR txt[] = L"F31";
            CHECK(VSLOT(ms, 12, HRESULT (WINAPI *)(void *, WCHAR *, LONG, void *))(ms, txt, 3, mp1) == E_INVALIDARG,
                  "InsertText(unpositioned)");
            CHECK(VSLOT(ms, 12, HRESULT (WINAPI *)(void *, WCHAR *, LONG, void *))(ms, txt, 3, NULL) == E_INVALIDARG,
                  "InsertText(NULL)");
            CHECK(VSLOT(ms, 9, HRESULT (WINAPI *)(void *, void *, void *))(ms, mp1, mp2) == E_INVALIDARG,
                  "Remove(unpositioned)");
            CHECK(VSLOT(ms, 10, HRESULT (WINAPI *)(void *, void *, void *, void *))(ms, mp1, mp2, mp1) == E_INVALIDARG,
                  "Copy(unpositioned)");
            CHECK(VSLOT(ms, 11, HRESULT (WINAPI *)(void *, void *, void *, void *))(ms, mp1, mp2, mp1) == E_INVALIDARG,
                  "Move(unpositioned)");

            /* Position mp1 only: mp2 still unpositioned -> reject; NULL pFinish -> point-insert succeeds */
            CHECK(VSLOT(mp1, 13, HRESULT (WINAPI *)(void *, void *, BOOL))(mp1, mc, TRUE) == S_OK, "mp1 MoveToContainer");
            pos = FALSE;
            CHECK(VSLOT(mp1, 9, HRESULT (WINAPI *)(void *, BOOL *))(mp1, &pos) == S_OK && pos == TRUE,
                  "positioned mp1 IsPositioned==TRUE");
            CHECK(VSLOT(ms, 7, HRESULT (WINAPI *)(void *, void *, void *, void *))(ms, el, mp1, mp2) == E_INVALIDARG,
                  "InsertElement(positioned, unpositioned)");
            CHECK(VSLOT(ms, 7, HRESULT (WINAPI *)(void *, void *, void *, void *))(ms, el, mp1, NULL) == S_OK,
                  "InsertElement(positioned, NULL)");
            CHECK(VSLOT(ms, 12, HRESULT (WINAPI *)(void *, WCHAR *, LONG, void *))(ms, txt, 3, mp1) == S_OK,
                  "InsertText(positioned)");
            CHECK(VSLOT(ms, 8, HRESULT (WINAPI *)(void *, void *))(ms, el) == S_OK, "RemoveElement");

            /* Position mp2 as well: ranged InsertElement / Remove / Copy / Move succeed */
            CHECK(VSLOT(mp2, 13, HRESULT (WINAPI *)(void *, void *, BOOL))(mp2, mc, FALSE) == S_OK, "mp2 MoveToContainer");
            CHECK(VSLOT(ms, 7, HRESULT (WINAPI *)(void *, void *, void *, void *))(ms, el, mp1, mp2) == S_OK,
                  "InsertElement(positioned, positioned)");
            CHECK(VSLOT(ms, 9, HRESULT (WINAPI *)(void *, void *, void *))(ms, mp1, mp2) == S_OK, "Remove(positioned)");
            CHECK(VSLOT(ms, 10, HRESULT (WINAPI *)(void *, void *, void *, void *))(ms, mp1, mp2, mp1) == S_OK, "Copy(positioned)");
            CHECK(VSLOT(ms, 11, HRESULT (WINAPI *)(void *, void *, void *, void *))(ms, mp1, mp2, mp1) == S_OK, "Move(positioned)");
            CHECK(VSLOT(ms, 8, HRESULT (WINAPI *)(void *, void *))(ms, el) == S_OK, "RemoveElement 2");

            /* UnPosition restores rejection */
            CHECK(VSLOT(mp1, 8, HRESULT (WINAPI *)(void *))(mp1) == S_OK, "mp1 UnPosition");
            CHECK(VSLOT(ms, 7, HRESULT (WINAPI *)(void *, void *, void *, void *))(ms, el, mp1, mp2) == E_INVALIDARG,
                  "InsertElement after UnPosition");
            CHECK(VSLOT(ms, 12, HRESULT (WINAPI *)(void *, WCHAR *, LONG, void *))(ms, txt, 3, mp1) == E_INVALIDARG,
                  "InsertText after UnPosition");
        }

        if (el) ((IUnknown *)el)->lpVtbl->Release((IUnknown *)el);
        if (mp2) ((IUnknown *)mp2)->lpVtbl->Release((IUnknown *)mp2);
        if (mp1) ((IUnknown *)mp1)->lpVtbl->Release((IUnknown *)mp1);
    }

    if (mc) ((IUnknown *)mc)->lpVtbl->Release((IUnknown *)mc);
    if (ms) ((IUnknown *)ms)->lpVtbl->Release((IUnknown *)ms);
    ((IUnknown *)doc)->lpVtbl->Release((IUnknown *)doc);
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);

    test_ras_pbk();
    test_get_property_from_name();
    test_xhr60_send_before_open();
    test_markup_services_unpositioned();

    CoUninitialize();

    if (g_fails) {
        printf("TEST_FUZZ_F31_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_FUZZ_F31_1440 OK\n");
    return 0;
}
