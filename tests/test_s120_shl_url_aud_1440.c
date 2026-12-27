/* Regression test for Sweep-120 Wave C Win11 26100 oracle parity fixes:
 *   S120-OPEN-6:  XAudio2Create flags 0x2000 (STOP_ENGINE_WHEN_IDLE) / 0x8000 (1024_QUANTUM) accepted, 0x10000 rejected
 *   S120-OPEN-17: CoInternetParseUrl(PARSE_DOMAIN) preserves original host case
 *   S120-OPEN-18: AssocQueryString* pcchOut==NULL -> E_INVALIDARG; ASSOCSTR_EXECUTABLE missing exe -> CO_E_APPNOTFOUND
 *   S120-OPEN-19: SHOpenRegStreamW/A DummyStream::Stat -> E_NOTIMPL without writing st->type
 *   S120-OPEN-20: ActivateAudioInterfaceAsync NULL path/handler -> E_INVALIDARG
 *   S120-OPEN-21: xaudio2_9!CreateFX handles only the 4 XAPOFX CLSIDs and returns E_OUTOFMEMORY otherwise */
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <objbase.h>
#include <shlwapi.h>
#include <stdio.h>
#include <string.h>

static int g_fail;
#define CHECK(c, fmt, ...) do { \
    if (!(c)) { \
        printf("FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

#ifndef CO_E_APPNOTFOUND
#define CO_E_APPNOTFOUND ((HRESULT)0x800401F5L)
#endif
#ifndef XAUDIO2_E_INVALID_CALL
#define XAUDIO2_E_INVALID_CALL ((HRESULT)0x88960001L)
#endif
#ifndef E_ILLEGAL_METHOD_CALL_
#define E_ILLEGAL_METHOD_CALL_ ((HRESULT)0x8000000EL)
#endif

static const GUID kCLSID_FXEQ               = { 0xF5E01117, 0xD6C4, 0x485A, { 0xA3, 0xF5, 0x69, 0x51, 0x96, 0xF3, 0xDB, 0xFA } };
static const GUID kCLSID_FXEcho             = { 0x5039D740, 0xF736, 0x449A, { 0x84, 0xD3, 0xA5, 0x62, 0x02, 0x55, 0x7B, 0x87 } };
static const GUID kCLSID_FXMasteringLimiter = { 0xC4137916, 0x2BE1, 0x46FD, { 0x85, 0x99, 0x44, 0x15, 0x36, 0xF4, 0x98, 0x56 } };
static const GUID kCLSID_FXReverb           = { 0x7D9ACA56, 0xCB68, 0x4807, { 0xB6, 0x32, 0xB1, 0x37, 0x35, 0x2E, 0x85, 0x96 } };
static const GUID kCLSID_AudioVolumeMeter29 = { 0x4FC3B166, 0x972A, 0x40CF, { 0xBC, 0x37, 0x7D, 0xB0, 0x3D, 0xB2, 0xFB, 0xA3 } };
static const GUID kCLSID_AudioReverb29      = { 0xC2633B16, 0x471B, 0x4498, { 0xB8, 0xC5, 0x4F, 0x09, 0x59, 0xE2, 0xEC, 0x09 } };
static const GUID kCLSID_Bogus              = { 0x11223344, 0x5566, 0x7788, { 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01 } };
static const GUID kIID_IAudioClient         = { 0x1CB9AD4C, 0xDBFA, 0x4C32, { 0xB1, 0x78, 0xC2, 0xF5, 0x68, 0xA7, 0x03, 0xB2 } };
static const GUID kCLSID_QueryAssociations  = { 0xA07034FD, 0x6CAA, 0x4954, { 0xAC, 0x3F, 0x97, 0xA2, 0x72, 0x16, 0xF9, 0x8A } };
static const GUID kIID_IQueryAssociations   = { 0xC46CA590, 0x3C3F, 0x11D2, { 0xBE, 0xE6, 0x00, 0x00, 0xF8, 0x05, 0xCA, 0x57 } };

typedef HRESULT (WINAPI *pfn_CoGetApartmentType)(int *, int *);
typedef HRESULT (WINAPI *pfn_CoInternetParseUrl)(LPCWSTR, DWORD, DWORD, LPWSTR, DWORD, DWORD *, DWORD);
typedef HRESULT (WINAPI *pfn_XAudio2Create)(IUnknown **, UINT32, UINT32);
typedef HRESULT (WINAPI *pfn_XAudio2CreateWithVersionInfo)(IUnknown **, UINT32, UINT32, DWORD);
typedef HRESULT (WINAPI *pfn_CreateAudioEffect)(IUnknown **);
typedef HRESULT (__cdecl *pfn_CreateFX)(const GUID *, IUnknown **, const void *, UINT32);
typedef HRESULT (WINAPI *pfn_ActivateAudioInterfaceAsync)(LPCWSTR, const GUID *, void *, void *, IUnknown **);

/* Minimal IActivateAudioInterfaceCompletionHandler stub */
typedef struct DummyHandler {
    const void *vtbl;
    LONG refs;
} DummyHandler;
static HRESULT WINAPI dh_qi(void *self, const GUID *riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(riid, &IID_IUnknown)) {
        InterlockedIncrement(&((DummyHandler *)self)->refs);
        *out = self;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI dh_addref(void *self) { return (ULONG)InterlockedIncrement(&((DummyHandler *)self)->refs); }
static ULONG WINAPI dh_release(void *self) { return (ULONG)InterlockedDecrement(&((DummyHandler *)self)->refs); }
static HRESULT WINAPI dh_completed(void *self, void *op) { (void)self; (void)op; return S_OK; }
static const void *const kDummyHandlerVtbl[4] = {
    (const void *)dh_qi, (const void *)dh_addref, (const void *)dh_release, (const void *)dh_completed
};

/* Minimal IQueryAssociations vtable for GetString */
typedef struct IQA_Vtbl {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Init)(void *, DWORD, LPCWSTR, HKEY, HWND);
    HRESULT (WINAPI *GetString)(void *, DWORD, DWORD, LPCWSTR, LPWSTR, DWORD *);
} IQA_Vtbl;
typedef struct IQA_Obj { const IQA_Vtbl *lpVtbl; } IQA_Obj;

static pfn_CoGetApartmentType g_CoGetApartmentType;

static DWORD WINAPI test_urlmon_parse_domain_thread(void *arg)
{
    (void)arg;
    HMODULE urlmon = LoadLibraryA("urlmon.dll");
    pfn_CoInternetParseUrl pParse = urlmon ? (pfn_CoInternetParseUrl)GetProcAddress(urlmon, "CoInternetParseUrl") : NULL;
    CHECK(pParse != NULL, "CoInternetParseUrl export");
    if (!pParse) { if (urlmon) FreeLibrary(urlmon); return 0; }

    WCHAR buf[128];
    DWORD out = 0;
    HRESULT hr = pParse(L"https://Example.COM:443/a/../b", 13 /* PARSE_SCHEMA */, 0, buf, 128, &out, 0);
    CHECK(hr == S_OK && wcscmp(buf, L"https") == 0, "PARSE_SCHEMA hr=0x%08lx '%ls'", (unsigned long)hr, buf);

    buf[0] = 0; out = 0;
    hr = pParse(L"https://Example.COM:443/a/../b", 15 /* PARSE_DOMAIN */, 0, buf, 128, &out, 0);
    CHECK(hr == S_OK && wcscmp(buf, L"Example.COM") == 0 && out == 11,
          "S120-OPEN-17 PARSE_DOMAIN mixed case hr=0x%08lx '%ls' len=%lu", (unsigned long)hr, buf, (unsigned long)out);

    buf[0] = 0; out = 0;
    hr = pParse(L"http://user:pw@Sub.MyHost.ORG:8080/x?y=1", 15 /* PARSE_DOMAIN */, 0, buf, 128, &out, 0);
    CHECK(hr == S_OK && wcscmp(buf, L"Sub.MyHost.ORG") == 0,
          "S120-OPEN-17 PARSE_DOMAIN userinfo+port hr=0x%08lx '%ls'", (unsigned long)hr, buf);

    /* R1 review regression: backslash-terminated HTTP/HTTPS/FTP hosts stay accepted when dwFlags == 0 */
    buf[0] = 0; out = 0;
    hr = pParse(L"http://Example.COM\\path", 15 /* PARSE_DOMAIN */, 0, buf, 128, &out, 0);
    CHECK(hr == S_OK && wcscmp(buf, L"Example.COM") == 0,
          "S120-OPEN-17 PARSE_DOMAIN http backslash hr=0x%08lx '%ls'", (unsigned long)hr, buf);

    buf[0] = 0; out = 0;
    hr = pParse(L"https://Example.COM:443\\dir", 15 /* PARSE_DOMAIN */, 0, buf, 128, &out, 0);
    CHECK(hr == S_OK && wcscmp(buf, L"Example.COM") == 0,
          "S120-OPEN-17 PARSE_DOMAIN https port+backslash hr=0x%08lx '%ls'", (unsigned long)hr, buf);

    buf[0] = 0; out = 0;
    hr = pParse(L"ftp://Example.COM\\f", 15 /* PARSE_DOMAIN */, 0, buf, 128, &out, 0);
    CHECK(hr == S_OK && wcscmp(buf, L"Example.COM") == 0,
          "S120-OPEN-17 PARSE_DOMAIN ftp backslash hr=0x%08lx '%ls'", (unsigned long)hr, buf);

    buf[0] = 0; out = 0;
    hr = pParse(L"http://[::1]:8080/v6", 15 /* PARSE_DOMAIN */, 0, buf, 128, &out, 0);
    CHECK(hr == S_OK && wcscmp(buf, L"::1") == 0,
          "S120-OPEN-17 PARSE_DOMAIN IPv6 hr=0x%08lx '%ls'", (unsigned long)hr, buf);

    buf[0] = L'Z'; out = 99;
    hr = pParse(L"file:///C:/dir/f.txt", 15 /* PARSE_DOMAIN */, 0, buf, 128, &out, 0);
    CHECK(hr == S_OK && out == 0 && buf[0] == 0,
          "S120-OPEN-17 PARSE_DOMAIN file empty hr=0x%08lx len=%lu", (unsigned long)hr, (unsigned long)out);

    hr = pParse(L"not-a-url", 15 /* PARSE_DOMAIN */, 0, buf, 128, &out, 0);
    CHECK(hr == E_FAIL, "S120-OPEN-17 PARSE_DOMAIN relative hr=0x%08lx", (unsigned long)hr);

    if (g_CoGetApartmentType) {
        int apt = -1, qual = 0;
        hr = g_CoGetApartmentType(&apt, &qual);
        CHECK(hr == CO_E_NOTINITIALIZED, "PARSE_DOMAIN no implicit COM init hr=0x%08lx", (unsigned long)hr);
    }

    FreeLibrary(urlmon);
    return 0;
}

static void test_shlwapi_assoc_query(void)
{
    const WCHAR *ext_key = L"Software\\Classes\\.s120t1440";
    const WCHAR *prog_key = L"Software\\Classes\\TitaniaS120_1440";
    const WCHAR *cmd_key = L"Software\\Classes\\TitaniaS120_1440\\shell\\open\\command";
    RegDeleteTreeW(HKEY_CURRENT_USER, ext_key);
    RegDeleteTreeW(HKEY_CURRENT_USER, prog_key);

    HKEY k = NULL;
    CHECK(RegCreateKeyExW(HKEY_CURRENT_USER, ext_key, 0, NULL, 0, KEY_WRITE, NULL, &k, NULL) == 0, "create ext");
    if (k) {
        const WCHAR v[] = L"TitaniaS120_1440";
        RegSetValueExW(k, NULL, 0, REG_SZ, (const BYTE *)v, sizeof v);
        RegCloseKey(k);
    }
    k = NULL;
    CHECK(RegCreateKeyExW(HKEY_CURRENT_USER, cmd_key, 0, NULL, 0, KEY_WRITE, NULL, &k, NULL) == 0, "create cmd");
    if (k) {
        const WCHAR v[] = L"\"C:\\s120_no_such_target_1440.exe\" \"%1\"";
        RegSetValueExW(k, NULL, 0, REG_SZ, (const BYTE *)v, sizeof v);
        RegCloseKey(k);
    }

    WCHAR buf[260];
    DWORD n = 0;
    HRESULT hr = AssocQueryStringW(0, ASSOCSTR_EXECUTABLE, L".s120t1440", L"open", NULL, &n);
    CHECK(hr == CO_E_APPNOTFOUND && n == 0, "S120-OPEN-18 sz hr=0x%08lx n=%lu", (unsigned long)hr, (unsigned long)n);

    n = 0;
    hr = AssocQueryStringW(0, ASSOCSTR_EXECUTABLE, L".s120t1440", L"open", buf, &n);
    CHECK(hr == CO_E_APPNOTFOUND && n == 0, "S120-OPEN-18 z hr=0x%08lx n=%lu", (unsigned long)hr, (unsigned long)n);

    n = 3; buf[0] = L'X'; buf[1] = L'Y'; buf[2] = 0;
    hr = AssocQueryStringW(0, ASSOCSTR_EXECUTABLE, L".s120t1440", L"open", buf, &n);
    CHECK(hr == CO_E_APPNOTFOUND && buf[0] == 0 && n == 3,
          "S120-OPEN-18 tr hr=0x%08lx ch=%u n=%lu", (unsigned long)hr, (unsigned)buf[0], (unsigned long)n);

    n = 3; buf[0] = L'X'; buf[1] = L'Y'; buf[2] = 0;
    hr = AssocQueryStringW(ASSOCF_VERIFY, ASSOCSTR_EXECUTABLE, L".s120t1440", L"open", buf, &n);
    CHECK(hr == CO_E_APPNOTFOUND && buf[0] == 0 && n == 3,
          "S120-OPEN-18 verify hr=0x%08lx ch=%u n=%lu", (unsigned long)hr, (unsigned)buf[0], (unsigned long)n);

    hr = AssocQueryStringW(0, ASSOCSTR_EXECUTABLE, L".s120t1440", L"open", NULL, NULL);
    CHECK(hr == E_INVALIDARG, "S120-OPEN-18 W(NULL,NULL) hr=0x%08lx", (unsigned long)hr);
    hr = AssocQueryStringW(0, ASSOCSTR_EXECUTABLE, L".s120t1440", L"open", buf, NULL);
    CHECK(hr == E_INVALIDARG, "S120-OPEN-18 W(buf,NULL) hr=0x%08lx", (unsigned long)hr);

    char abuf[64];
    hr = AssocQueryStringA(0, ASSOCSTR_EXECUTABLE, ".s120t1440", "open", NULL, NULL);
    CHECK(hr == E_INVALIDARG, "S120-OPEN-18 A(NULL,NULL) hr=0x%08lx", (unsigned long)hr);
    hr = AssocQueryStringA(0, ASSOCSTR_EXECUTABLE, ".s120t1440", "open", abuf, NULL);
    CHECK(hr == E_INVALIDARG, "S120-OPEN-18 A(buf,NULL) hr=0x%08lx", (unsigned long)hr);

    k = NULL;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, prog_key, 0, KEY_READ, &k) == 0 && k) {
        hr = AssocQueryStringByKeyW(0, ASSOCSTR_EXECUTABLE, k, L"open", NULL, NULL);
        CHECK(hr == E_INVALIDARG, "S120-OPEN-18 ByKeyW(NULL,NULL) hr=0x%08lx", (unsigned long)hr);
        hr = AssocQueryStringByKeyA(0, ASSOCSTR_EXECUTABLE, k, "open", NULL, NULL);
        CHECK(hr == E_INVALIDARG, "S120-OPEN-18 ByKeyA(NULL,NULL) hr=0x%08lx", (unsigned long)hr);
        RegCloseKey(k);
    }

    HMODULE shl = GetModuleHandleA("shlwapi.dll");
    HRESULT (WINAPI *pAssocCreate)(CLSID, REFIID, void **) =
        shl ? (HRESULT (WINAPI *)(CLSID, REFIID, void **))GetProcAddress(shl, "AssocCreate") : NULL;
    if (pAssocCreate) {
        IQA_Obj *qa = NULL;
        hr = pAssocCreate(kCLSID_QueryAssociations, &kIID_IQueryAssociations, (void **)&qa);
        if (hr == S_OK && qa) {
            CHECK(qa->lpVtbl->Init(qa, 0, L".s120t1440", NULL, NULL) == S_OK, "IQA::Init");
            hr = qa->lpVtbl->GetString(qa, 0, ASSOCSTR_EXECUTABLE, L"open", NULL, NULL);
            CHECK(hr == E_INVALIDARG, "S120-OPEN-18 IQA::GetString(NULL,NULL) hr=0x%08lx", (unsigned long)hr);
            qa->lpVtbl->Release(qa);
        }
    }

    /* .exe ("%1" %*) still returns "%1" */
    n = 260; buf[0] = 0;
    hr = AssocQueryStringW(0, ASSOCSTR_EXECUTABLE, L".exe", NULL, buf, &n);
    CHECK(hr == S_OK && wcscmp(buf, L"%1") == 0, "S120-OPEN-18 .exe hr=0x%08lx '%ls'", (unsigned long)hr, buf);

    /* Existing executable still resolves to full path */
    WCHAR selfw[MAX_PATH], selfcmd[MAX_PATH + 16];
    GetModuleFileNameW(NULL, selfw, MAX_PATH);
    _snwprintf(selfcmd, MAX_PATH + 16, L"\"%ls\" \"%%1\"", selfw);
    k = NULL;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, cmd_key, 0, KEY_WRITE, &k) == 0 && k) {
        RegSetValueExW(k, NULL, 0, REG_SZ, (const BYTE *)selfcmd, (DWORD)((wcslen(selfcmd) + 1) * sizeof(WCHAR)));
        RegCloseKey(k);
    }
    n = 260; buf[0] = 0;
    hr = AssocQueryStringW(0, ASSOCSTR_EXECUTABLE, L".s120t1440", L"open", buf, &n);
    CHECK(hr == S_OK && lstrcmpiW(buf, selfw) == 0, "S120-OPEN-18 existing exe hr=0x%08lx '%ls'", (unsigned long)hr, buf);

    RegDeleteTreeW(HKEY_CURRENT_USER, ext_key);
    RegDeleteTreeW(HKEY_CURRENT_USER, prog_key);
}

static void test_shlwapi_dummy_reg_stream(void)
{
    HMODULE shl = LoadLibraryA("shlwapi.dll");
    IStream *(WINAPI *pOpen2W)(HKEY, LPCWSTR, LPCWSTR, DWORD) =
        shl ? (IStream *(WINAPI *)(HKEY, LPCWSTR, LPCWSTR, DWORD))GetProcAddress(shl, "SHOpenRegStream2W") : NULL;
    IStream *(WINAPI *pOpenW)(HKEY, LPCWSTR, LPCWSTR, DWORD) =
        shl ? (IStream *(WINAPI *)(HKEY, LPCWSTR, LPCWSTR, DWORD))GetProcAddress(shl, "SHOpenRegStreamW") : NULL;
    IStream *(WINAPI *pOpenA)(HKEY, LPCSTR, LPCSTR, DWORD) =
        shl ? (IStream *(WINAPI *)(HKEY, LPCSTR, LPCSTR, DWORD))GetProcAddress(shl, "SHOpenRegStreamA") : NULL;
    CHECK(pOpen2W && pOpenW && pOpenA, "SHOpenRegStream exports");
    if (!pOpen2W || !pOpenW || !pOpenA) { if (shl) FreeLibrary(shl); return; }

    const WCHAR *missing = L"Software\\Titania_S120_NoSuchKey_1440";
    CHECK(pOpen2W(HKEY_CURRENT_USER, missing, L"Val", STGM_READ) == NULL, "SHOpenRegStream2W missing -> NULL");

    IStream *s = pOpenW(HKEY_CURRENT_USER, missing, L"Val", STGM_READ);
    CHECK(s != NULL, "SHOpenRegStreamW missing -> dummy");
    if (s) {
        BYTE b[4]; ULONG got = 99;
        HRESULT hr = IStream_Read(s, b, 4, &got);
        CHECK(hr == E_NOTIMPL && got == 0, "DummyStream::Read hr=0x%08lx got=%lu", (unsigned long)hr, (unsigned long)got);

        STATSTG st;
        memset(&st, 0, sizeof st);
        hr = IStream_Stat(s, &st, STATFLAG_NONAME);
        CHECK(hr == E_NOTIMPL && st.type == 0, "S120-OPEN-19 DummyStream::Stat zeroed hr=0x%08lx type=%lu",
              (unsigned long)hr, (unsigned long)st.type);

        st.type = 0x55;
        hr = IStream_Stat(s, &st, STATFLAG_NONAME);
        CHECK(hr == E_NOTIMPL && st.type == 0x55, "S120-OPEN-19 DummyStream::Stat leaves st untouched hr=0x%08lx type=%lu",
              (unsigned long)hr, (unsigned long)st.type);

        hr = IStream_Stat(s, NULL, STATFLAG_NONAME);
        CHECK(hr == E_NOTIMPL, "S120-OPEN-19 DummyStream::Stat(NULL) hr=0x%08lx", (unsigned long)hr);
        IStream_Release(s);
    }

    IStream *sa = pOpenA(HKEY_CURRENT_USER, "Software\\Titania_S120_NoSuchKey_1440", "Val", STGM_READ);
    CHECK(sa != NULL, "SHOpenRegStreamA missing -> dummy");
    if (sa) {
        STATSTG st;
        memset(&st, 0, sizeof st);
        CHECK(IStream_Stat(sa, &st, STATFLAG_NONAME) == E_NOTIMPL && st.type == 0, "S120-OPEN-19 A DummyStream::Stat");
        IStream_Release(sa);
    }
    FreeLibrary(shl);
}

static DWORD WINAPI test_xaudio2_uninit_thread(void *arg)
{
    (void)arg;
    HMODULE xa = LoadLibraryA("xaudio2_9.dll");
    CHECK(xa != NULL, "LoadLibrary xaudio2_9.dll");
    if (!xa) return 0;

    pfn_XAudio2Create pCreate = (pfn_XAudio2Create)GetProcAddress(xa, "XAudio2Create");
    pfn_XAudio2CreateWithVersionInfo pCreateVer = (pfn_XAudio2CreateWithVersionInfo)GetProcAddress(xa, "XAudio2CreateWithVersionInfo");
    pfn_CreateAudioEffect pVM = (pfn_CreateAudioEffect)GetProcAddress(xa, "CreateAudioVolumeMeter");
    pfn_CreateAudioEffect pRev = (pfn_CreateAudioEffect)GetProcAddress(xa, "CreateAudioReverb");
    pfn_CreateFX pFX = (pfn_CreateFX)GetProcAddress(xa, "CreateFX");
    CHECK(pCreate && pCreateVer && pVM && pRev && pFX, "xaudio2_9 exports");
    if (!pCreate || !pCreateVer || !pVM || !pRev || !pFX) { FreeLibrary(xa); return 0; }

    /* S120-OPEN-6: XAudio2Create flags */
    CHECK(pCreate(NULL, 0, 0) == XAUDIO2_E_INVALID_CALL, "S120-OPEN-6 NULL out");
    static const UINT32 ok_flags[] = { 0u, 0x1u, 0x2000u, 0x8000u, 0x2000u | 0x8000u, 0x1u | 0x2000u | 0x8000u };
    for (size_t i = 0; i < sizeof(ok_flags) / sizeof(ok_flags[0]); i++) {
        IUnknown *x = NULL;
        HRESULT hr = pCreate(&x, ok_flags[i], 0);
        CHECK(hr == S_OK && x != NULL, "S120-OPEN-6 flags=0x%x hr=0x%08lx", ok_flags[i], (unsigned long)hr);
        if (x) IUnknown_Release(x);
    }
    static const UINT32 bad_flags[] = { 0x10000u, 0x00400000u, 0x2000u | 0x10000u, 0x80u };
    for (size_t i = 0; i < sizeof(bad_flags) / sizeof(bad_flags[0]); i++) {
        IUnknown *x = (IUnknown *)1;
        HRESULT hr = pCreate(&x, bad_flags[i], 0);
        CHECK(hr == XAUDIO2_E_INVALID_CALL && x == NULL, "S120-OPEN-6 bad flags=0x%x hr=0x%08lx", bad_flags[i], (unsigned long)hr);
    }
    {
        IUnknown *x = NULL;
        CHECK(pCreateVer(&x, 0x2000u | 0x8000u, 0, 0x0A000000u) == S_OK && x != NULL, "S120-OPEN-6 CreateWithVersionInfo ok");
        if (x) IUnknown_Release(x);
        x = (IUnknown *)1;
        CHECK(pCreateVer(&x, 0x10000u, 0, 0x0A000000u) == XAUDIO2_E_INVALID_CALL && x == NULL, "S120-OPEN-6 CreateWithVersionInfo novac");
    }

    /* S120-OPEN-21: CreateAudioVolumeMeter / CreateAudioReverb vs CreateFX */
    IUnknown *u = NULL;
    CHECK(pVM(&u) == S_OK && u != NULL, "CreateAudioVolumeMeter");
    if (u) { IUnknown_Release(u); u = NULL; }
    CHECK(pRev(&u) == S_OK && u != NULL, "CreateAudioReverb");
    if (u) { IUnknown_Release(u); u = NULL; }
    CHECK(pVM(NULL) == E_POINTER, "CreateAudioVolumeMeter(NULL)");

    static const GUID *const good_fx[4] = { &kCLSID_FXEQ, &kCLSID_FXEcho, &kCLSID_FXMasteringLimiter, &kCLSID_FXReverb };
    for (int i = 0; i < 4; i++) {
        u = NULL;
        HRESULT hr = pFX(good_fx[i], &u, NULL, 0);
        CHECK(hr == S_OK && u != NULL, "S120-OPEN-21 CreateFX good[%d] hr=0x%08lx", i, (unsigned long)hr);
        if (u) IUnknown_Release(u);
    }

    static const GUID *const bad_fx[3] = { &kCLSID_AudioVolumeMeter29, &kCLSID_AudioReverb29, &kCLSID_Bogus };
    for (int i = 0; i < 3; i++) {
        u = (IUnknown *)1;
        HRESULT hr = pFX(bad_fx[i], &u, NULL, 0);
        CHECK(hr == E_OUTOFMEMORY && u == NULL, "S120-OPEN-21 CreateFX rejected[%d] hr=0x%08lx", i, (unsigned long)hr);
    }

    if (g_CoGetApartmentType) {
        int apt = -1, qual = 0;
        CHECK(g_CoGetApartmentType(&apt, &qual) == CO_E_NOTINITIALIZED, "S120-OPEN-21 no implicit COM init");
    }

    FreeLibrary(xa);
    return 0;
}

typedef struct MmdevThreadArg {
    pfn_ActivateAudioInterfaceAsync fn;
    int mode; /* 0 = uninit, 1 = implicit MTA, 2 = explicit MTA arg checks */
} MmdevThreadArg;

static DWORD WINAPI test_mmdev_thread(void *p)
{
    MmdevThreadArg *a = (MmdevThreadArg *)p;
    DummyHandler dh = { kDummyHandlerVtbl, 1 };
    IUnknown *op = (IUnknown *)1;
    if (a->mode == 0) {
        HRESULT hr = a->fn(L"bad", &kIID_IAudioClient, NULL, &dh, &op);
        CHECK(hr == CO_E_NOTINITIALIZED && op == NULL, "S120-OPEN-20 uninit hr=0x%08lx", (unsigned long)hr);
    } else if (a->mode == 1) {
        HRESULT hr = a->fn(L"bad", &kIID_IAudioClient, NULL, &dh, &op);
        CHECK(hr == E_ILLEGAL_METHOD_CALL_ && op == NULL, "S120-OPEN-20 implicit MTA hr=0x%08lx", (unsigned long)hr);
    } else {
        CHECK(CoInitializeEx(NULL, COINIT_MULTITHREADED) == S_OK, "CoInitializeEx MTA");
        op = (IUnknown *)1;
        HRESULT hr = a->fn(NULL, &kIID_IAudioClient, NULL, &dh, &op);
        CHECK(hr == E_INVALIDARG && op == NULL, "S120-OPEN-20 NULL path hr=0x%08lx", (unsigned long)hr);
        op = (IUnknown *)1;
        hr = a->fn(L"bad", &kIID_IAudioClient, NULL, NULL, &op);
        CHECK(hr == E_INVALIDARG && op == NULL, "S120-OPEN-20 NULL handler hr=0x%08lx", (unsigned long)hr);
        op = (IUnknown *)1;
        hr = a->fn(L"bad", NULL, NULL, &dh, &op);
        CHECK(hr == E_POINTER && op == NULL, "S120-OPEN-20 NULL iid hr=0x%08lx", (unsigned long)hr);
        hr = a->fn(L"bad", &kIID_IAudioClient, NULL, &dh, NULL);
        CHECK(hr == E_POINTER, "S120-OPEN-20 NULL op_out hr=0x%08lx", (unsigned long)hr);
        CHECK(dh.refs == 1, "S120-OPEN-20 handler refs=%ld", dh.refs);
        CoUninitialize();
    }
    return 0;
}

static void run_worker(LPTHREAD_START_ROUTINE fn, void *arg)
{
    HANDLE th = CreateThread(NULL, 0, fn, arg, 0, NULL);
    CHECK(th != NULL, "CreateThread");
    if (th) {
        CHECK(WaitForSingleObject(th, 10000) == WAIT_OBJECT_0, "WaitForSingleObject");
        CloseHandle(th);
    }
}

static void test_mmdev_activate_async(void)
{
    HMODULE mm = LoadLibraryA("mmdevapi.dll");
    pfn_ActivateAudioInterfaceAsync fn = mm ? (pfn_ActivateAudioInterfaceAsync)GetProcAddress(mm, "ActivateAudioInterfaceAsync") : NULL;
    CHECK(fn != NULL, "ActivateAudioInterfaceAsync export");
    if (!fn) { if (mm) FreeLibrary(mm); return; }

    MmdevThreadArg a = { fn, 0 };
    run_worker(test_mmdev_thread, &a);

    CHECK(CoInitializeEx(NULL, COINIT_MULTITHREADED) == S_OK, "main MTA");
    a.mode = 1;
    run_worker(test_mmdev_thread, &a);
    CoUninitialize();

    a.mode = 2;
    run_worker(test_mmdev_thread, &a);

    FreeLibrary(mm);
}

int main(void)
{
    HMODULE ole = LoadLibraryA("ole32.dll");
    if (ole) g_CoGetApartmentType = (pfn_CoGetApartmentType)GetProcAddress(ole, "CoGetApartmentType");

    /* Run uninit-COM tests BEFORE any thread initializes MTA */
    run_worker(test_urlmon_parse_domain_thread, NULL);
    run_worker(test_xaudio2_uninit_thread, NULL);
    test_mmdev_activate_async();
    test_shlwapi_assoc_query();
    test_shlwapi_dummy_reg_stream();

    if (ole) FreeLibrary(ole);
    if (g_fail) {
        printf("TEST_S120_SHL_URL_AUD_1440 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_S120_SHL_URL_AUD_1440 OK\n");
    return 0;
}
