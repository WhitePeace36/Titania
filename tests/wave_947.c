/* Wave 947: Win11 10.0.26100 sweep 10 parity (COM / SafeArray / VarMath / Dates / MemStream / CrackUrl / Shlwapi). */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <ole2.h>
#include <oleauto.h>
#include <stdio.h>
#include <string.h>

static int fails;
#define CHECK(c, fmt, ...) do { if (!(c)) { fprintf(stderr, "FAIL line %d: " fmt, __LINE__, ##__VA_ARGS__); fprintf(stderr, "\n"); fails++; } } while (0)

typedef struct _UCW_ {
    DWORD  dwStructSize;
    LPWSTR lpszScheme;
    DWORD  dwSchemeLength;
    int    nScheme;
    LPWSTR lpszHostName;
    DWORD  dwHostNameLength;
    WORD   nPort;
    LPWSTR lpszUserName;
    DWORD  dwUserNameLength;
    LPWSTR lpszPassword;
    DWORD  dwPasswordLength;
    LPWSTR lpszUrlPath;
    DWORD  dwUrlPathLength;
    LPWSTR lpszExtraInfo;
    DWORD  dwExtraInfoLength;
} UCW_;

static FARPROC gpa(const char *dll, const char *fn)
{
    HMODULE m = LoadLibraryA(dll);
    return m ? GetProcAddress(m, fn) : NULL;
}

static void test_varmath_and_dates(void)
{
    VARIANT cy, dec, nul, bstr_abc, bstr_10, ui4, i4, zero, empty, res;
    VariantInit(&cy);  V_VT(&cy)  = VT_CY;   V_CY(&cy).int64 = 50000LL; /* 5.0000 */
    VariantInit(&dec); memset(&V_DECIMAL(&dec), 0, sizeof(DECIMAL)); V_DECIMAL(&dec).Lo64 = 5ULL; V_VT(&dec) = VT_DECIMAL;
    VariantInit(&nul); V_VT(&nul) = VT_NULL;
    VariantInit(&bstr_abc); V_VT(&bstr_abc) = VT_BSTR; V_BSTR(&bstr_abc) = SysAllocString(L"abc");
    VariantInit(&bstr_10);  V_VT(&bstr_10)  = VT_BSTR; V_BSTR(&bstr_10)  = SysAllocString(L"10");
    VariantInit(&ui4);   V_VT(&ui4)   = VT_UI4; V_UI4(&ui4) = 4u;
    VariantInit(&i4);    V_VT(&i4)    = VT_I4;  V_I4(&i4)   = 10;
    VariantInit(&zero);  V_VT(&zero)  = VT_I4;  V_I4(&zero) = 0;
    VariantInit(&empty); V_VT(&empty) = VT_EMPTY;
    VariantInit(&res);

    /* VariantChangeTypeEx(VT_CY -> VT_DECIMAL) preserves scale=4 */
    CHECK(VariantChangeTypeEx(&res, &cy, 0x0409, 0, VT_DECIMAL) == S_OK &&
          V_VT(&res) == VT_DECIMAL && V_DECIMAL(&res).scale == 4 && V_DECIMAL(&res).Lo64 == 50000ULL,
          "CY->DECIMAL scale=%u lo=%llu", (unsigned)V_DECIMAL(&res).scale, (unsigned long long)V_DECIMAL(&res).Lo64);
    VariantClear(&res);

    /* VarAdd/VarSub/VarMul/VarDiv with CY and DECIMAL */
    CHECK(VarAdd(&cy, &dec, &res) == S_OK && V_VT(&res) == VT_DECIMAL &&
          V_DECIMAL(&res).scale == 4 && V_DECIMAL(&res).Lo64 == 100000ULL, "VarAdd CY+DEC");
    CHECK(VarMul(&cy, &dec, &res) == S_OK && V_VT(&res) == VT_DECIMAL &&
          V_DECIMAL(&res).scale == 4 && V_DECIMAL(&res).Lo64 == 250000ULL, "VarMul CY*DEC");
    CHECK(VarSub(&cy, &dec, &res) == S_OK && V_VT(&res) == VT_DECIMAL &&
          V_DECIMAL(&res).scale == 4 && V_DECIMAL(&res).Lo64 == 0 && (V_DECIMAL(&res).sign & 0x80) != 0,
          "VarSub CY-DEC=-0@4");
    CHECK(VarSub(&dec, &cy, &res) == S_OK && V_VT(&res) == VT_DECIMAL &&
          V_DECIMAL(&res).scale == 4 && V_DECIMAL(&res).Lo64 == 0 && V_DECIMAL(&res).sign == 0,
          "VarSub DEC-CY=+0@4");
#ifdef _WIN64
    CHECK(VarSub(&dec, &dec, &res) == S_OK && V_DECIMAL(&res).scale == 0 && V_DECIMAL(&res).sign == 0, "x64 VarSub DEC-DEC +0");
    CHECK(VarDiv(&cy, &dec, &res) == S_OK && V_DECIMAL(&res).scale == 0 && V_DECIMAL(&res).Lo64 == 1ULL, "x64 VarDiv CY/DEC 1@0");
#else
    CHECK(VarSub(&dec, &dec, &res) == S_OK && V_DECIMAL(&res).scale == 0 && (V_DECIMAL(&res).sign & 0x80) != 0, "x86 VarSub DEC-DEC -0");
    CHECK(VarDiv(&cy, &dec, &res) == S_OK && V_DECIMAL(&res).scale == 4 && V_DECIMAL(&res).Lo64 == 10000ULL, "x86 VarDiv CY/DEC 10000@4");
#endif

    /* NULL + non-numeric BSTR fails on VarSub/VarMul/VarDiv, succeeds on VarAdd */
    CHECK(VarAdd(&nul, &bstr_abc, &res) == S_OK && V_VT(&res) == VT_NULL, "VarAdd NULL+abc");
    CHECK(VarSub(&nul, &bstr_abc, &res) == DISP_E_TYPEMISMATCH, "VarSub NULL-abc");
    CHECK(VarSub(&bstr_abc, &nul, &res) == DISP_E_TYPEMISMATCH, "VarSub abc-NULL");
    CHECK(VarMul(&nul, &bstr_abc, &res) == DISP_E_TYPEMISMATCH, "VarMul NULL*abc");
    CHECK(VarMul(&bstr_abc, &nul, &res) == DISP_E_TYPEMISMATCH, "VarMul abc*NULL");
    CHECK(VarDiv(&nul, &bstr_abc, &res) == DISP_E_TYPEMISMATCH && V_VT(&res) == VT_EMPTY, "VarDiv NULL/abc");
    CHECK(VarDiv(&bstr_abc, &nul, &res) == DISP_E_TYPEMISMATCH && V_VT(&res) == VT_EMPTY, "VarDiv abc/NULL");
    CHECK(VarSub(&nul, &bstr_10, &res) == S_OK && V_VT(&res) == VT_NULL, "VarSub NULL-10");
    CHECK(VarDiv(&nul, &bstr_10, &res) == S_OK && V_VT(&res) == VT_NULL, "VarDiv NULL/10");

    /* VarDiv and VarCmp reject VT_UI4 with DISP_E_BADVARTYPE */
    CHECK(VarDiv(&i4, &ui4, &res) == DISP_E_BADVARTYPE && V_VT(&res) == VT_EMPTY, "VarDiv I4/UI4");
    CHECK(VarDiv(&ui4, &i4, &res) == DISP_E_BADVARTYPE && V_VT(&res) == VT_EMPTY, "VarDiv UI4/I4");
    CHECK(VarDiv(&nul, &ui4, &res) == DISP_E_BADVARTYPE && V_VT(&res) == VT_EMPTY, "VarDiv NULL/UI4");
    CHECK(VarDiv(&ui4, &empty, &res) == DISP_E_BADVARTYPE && V_VT(&res) == VT_EMPTY, "VarDiv UI4/EMPTY");
    CHECK(VarCmp(&i4, &ui4, 0x0409, 0) == DISP_E_BADVARTYPE, "VarCmp I4/UI4");
    CHECK(VarCmp(&ui4, &empty, 0x0409, 0) == DISP_E_BADVARTYPE, "VarCmp UI4/EMPTY");
    CHECK(VarCmp(&nul, &ui4, 0x0409, 0) == DISP_E_BADVARTYPE, "VarCmp NULL/UI4");

    /* VarDiv by 0: x64 DISP_E_DIVBYZERO, x86 DISP_E_OVERFLOW for float; DECIMAL/EMPTY always DISP_E_DIVBYZERO */
#ifdef _WIN64
    CHECK(VarDiv(&i4, &zero, &res) == DISP_E_DIVBYZERO, "x64 VarDiv 10/0");
    CHECK(VarDiv(&i4, &empty, &res) == DISP_E_DIVBYZERO, "x64 VarDiv 10/EMPTY");
#else
    CHECK(VarDiv(&i4, &zero, &res) == DISP_E_OVERFLOW, "x86 VarDiv 10/0");
    CHECK(VarDiv(&i4, &empty, &res) == DISP_E_OVERFLOW, "x86 VarDiv 10/EMPTY");
#endif
    CHECK(VarDiv(&zero, &zero, &res) == DISP_E_OVERFLOW, "VarDiv 0/0");
    CHECK(VarDiv(&dec, &empty, &res) == DISP_E_DIVBYZERO, "VarDiv DEC/EMPTY");

    /* SystemTimeToVariantTime with wMonth == 0 rolls back to Dec of year-1 */
    SYSTEMTIME st;
    memset(&st, 0, sizeof st);
    st.wYear = 2024; st.wMonth = 0; st.wDay = 1;
    DATE dt = 0.0;
    CHECK(SystemTimeToVariantTime(&st, &dt) && dt == 45261.0, "ST2VT 2024-00-01 got %.1f", dt);

    VariantClear(&bstr_abc);
    VariantClear(&bstr_10);
}

static void test_memstream(void)
{
    IStream *stm = NULL;
    CHECK(CreateStreamOnHGlobal(NULL, TRUE, &stm) == S_OK && stm != NULL, "CreateStreamOnHGlobal");
    if (!stm) return;
    ULONG wr = 0, rd = 0;
    CHECK(IStream_Write(stm, "Hello, Sweep10!", 15, &wr) == S_OK && wr == 15, "Write 15");
    /* Safer EXC->OK: Write(NULL, 5) returns STG_E_INVALIDPOINTER without growing stream */
    CHECK(IStream_Write(stm, NULL, 5, &wr) == STG_E_INVALIDPOINTER, "Write NULL");
    LARGE_INTEGER z = { { 0, 0 } };
    ULARGE_INTEGER pos = { { 0, 0 } };
    CHECK(IStream_Seek(stm, z, STREAM_SEEK_END, &pos) == S_OK && pos.QuadPart == 15, "size stays 15");
    /* Read(NULL, 5) returns E_INVALIDARG on HGLOBAL stream */
    CHECK(IStream_Read(stm, NULL, 5, &rd) == E_INVALIDARG, "Read NULL E_INVALIDARG");
    IStream_Release(stm);
}

static void test_crack_url(void)
{
    typedef BOOL (WINAPI *fn_CrackW)(LPCWSTR, DWORD, DWORD, UCW_ *);
    fn_CrackW pInet = (fn_CrackW)gpa("wininet.dll", "InternetCrackUrlW");
    fn_CrackW pHttp = (fn_CrackW)gpa("winhttp.dll", "WinHttpCrackUrl");
    CHECK(pInet && pHttp, "CrackUrl exports");
    if (!pInet || !pHttp) return;

    UCW_ uc;
    WCHAR sch[64], hst[64], pth[64], ext[64];

    /* file:// UNC and backslash drive in WinINet: empty host, full path after file:// */
    memset(&uc, 0, sizeof uc);
    uc.dwStructSize = sizeof uc;
    uc.dwSchemeLength = uc.dwHostNameLength = uc.dwUrlPathLength = 1;
    CHECK(pInet(L"file://server/share/doc.txt", 0, 0, &uc) &&
          uc.nScheme == 5 && uc.dwHostNameLength == 0 && uc.dwUrlPathLength == 20,
          "InternetCrackUrlW file_unc ptr: h=%lu p=%lu", (unsigned long)uc.dwHostNameLength, (unsigned long)uc.dwUrlPathLength);

    memset(&uc, 0, sizeof uc);
    uc.dwStructSize = sizeof uc;
    uc.lpszHostName = hst; uc.dwHostNameLength = 64;
    uc.lpszUrlPath = pth; uc.dwUrlPathLength = 64;
    CHECK(pInet(L"file://C:\\Windows\\notepad.exe", 0, 0, &uc) &&
          uc.nScheme == 5 && uc.dwHostNameLength == 0 && !wcscmp(pth, L"C:\\Windows\\notepad.exe"),
          "InternetCrackUrlW file_bslash_drive: ok=%lu p=%ls", (unsigned long)uc.dwUrlPathLength, pth);

    /* Bad port rejects in both WinINet and WinHTTP without mutating nScheme */
    for (int k = 0; k < 2; k++) {
        const WCHAR *u = k ? L"http://example.com:99999/path" : L"http://example.com:abc/path";
        memset(&uc, 0, sizeof uc);
        uc.dwStructSize = sizeof uc;
        uc.dwSchemeLength = uc.dwHostNameLength = uc.dwUrlPathLength = 1;
        CHECK(!pInet(u, 0, 0, &uc) && GetLastError() == 12005u && uc.nScheme == 0, "inet bad port %d", k);
        memset(&uc, 0, sizeof uc);
        uc.dwStructSize = sizeof uc;
        uc.dwSchemeLength = uc.dwHostNameLength = uc.dwUrlPathLength = 1;
        CHECK(!pHttp(u, 0, 0, &uc) && GetLastError() == 12005u && uc.nScheme == 0, "http bad port %d", k);
    }

    /* InternetCrackUrlW ICU_DECODE ASCII keeps pre-decode length 12 while decoding buffer */
    memset(&uc, 0, sizeof uc);
    uc.dwStructSize = sizeof uc;
    uc.lpszHostName = hst; uc.dwHostNameLength = 64;
    uc.lpszUrlPath = pth; uc.dwUrlPathLength = 64;
    uc.lpszExtraInfo = ext; uc.dwExtraInfoLength = 64;
    CHECK(pInet(L"http://example.com/a%20b/c%2Fd?q=x%20y", 0, 0x10000000u, &uc) &&
          uc.dwUrlPathLength == 12 && !wcscmp(pth, L"/a b/c/d"),
          "inet decode_full plen=%lu", (unsigned long)uc.dwUrlPathLength);

    /* InternetCrackUrlW short buffer leaves lengths & buffer untouched (flags=0 / ICU_DECODE) */
    memset(pth, 0xA5, sizeof pth);
    memset(&uc, 0, sizeof uc);
    uc.dwStructSize = sizeof uc;
    uc.lpszScheme = sch; uc.dwSchemeLength = 64;
    uc.lpszHostName = hst; uc.dwHostNameLength = 64;
    uc.lpszUrlPath = pth; uc.dwUrlPathLength = 3;
    CHECK(!pInet(L"http://example.com/long/path/here", 0, 0, &uc) && GetLastError() == ERROR_INSUFFICIENT_BUFFER &&
          uc.dwHostNameLength == 64 && uc.dwUrlPathLength == 3 && pth[0] == 0xA5A5,
          "inet path_short h=%lu p=%lu", (unsigned long)uc.dwHostNameLength, (unsigned long)uc.dwUrlPathLength);

    /* InternetCrackUrlW ICU_ESCAPE short buffer fills host, NULs path[0], keeps plen=3 */
    memset(pth, 0xA5, sizeof pth);
    memset(&uc, 0, sizeof uc);
    uc.dwStructSize = sizeof uc;
    uc.lpszHostName = hst; uc.dwHostNameLength = 64;
    uc.lpszUrlPath = pth; uc.dwUrlPathLength = 3;
    CHECK(!pInet(L"http://example.com/a b/c?q=x y", 0, 0x80000000u, &uc) && GetLastError() == ERROR_INSUFFICIENT_BUFFER &&
          uc.dwHostNameLength == 11 && uc.dwUrlPathLength == 3 && pth[0] == 0,
          "inet escape_short h=%lu p=%lu", (unsigned long)uc.dwHostNameLength, (unsigned long)uc.dwUrlPathLength);

    /* WinHttpCrackUrl short buffer NUL-terminates path[0], reports raw len+1 on ICU_DECODE, escaped len+1 on ICU_ESCAPE */
    memset(pth, 0xA5, sizeof pth);
    memset(&uc, 0, sizeof uc);
    uc.dwStructSize = sizeof uc;
    uc.lpszHostName = hst; uc.dwHostNameLength = 64;
    uc.lpszUrlPath = pth; uc.dwUrlPathLength = 3;
    uc.lpszExtraInfo = ext; uc.dwExtraInfoLength = 64;
    CHECK(!pHttp(L"http://example.com/a%20b/c%2Fd?q=x%20y", 0, 0x10000000u, &uc) && GetLastError() == ERROR_INSUFFICIENT_BUFFER &&
          uc.dwHostNameLength == 11 && uc.dwUrlPathLength == 13 && pth[0] == 0,
          "http decode_short plen=%lu", (unsigned long)uc.dwUrlPathLength);

    memset(pth, 0xA5, sizeof pth);
    memset(&uc, 0, sizeof uc);
    uc.dwStructSize = sizeof uc;
    uc.lpszHostName = hst; uc.dwHostNameLength = 64;
    uc.lpszUrlPath = pth; uc.dwUrlPathLength = 3;
    uc.lpszExtraInfo = ext; uc.dwExtraInfoLength = 64;
    CHECK(!pHttp(L"http://example.com/a b/c?q=x y", 0, 0x80000000u, &uc) && GetLastError() == ERROR_INSUFFICIENT_BUFFER &&
          uc.dwHostNameLength == 11 && uc.dwUrlPathLength == 9 && pth[0] == 0,
          "http escape_short plen=%lu", (unsigned long)uc.dwUrlPathLength);

    /* WinHttpCrackUrl ICU_ESCAPE with pointer-mode ExtraInfo + short UrlPath must not merge ?q=... into path */
    memset(pth, 0xA5, sizeof pth);
    memset(&uc, 0, sizeof uc);
    uc.dwStructSize = sizeof uc;
    uc.lpszHostName = hst; uc.dwHostNameLength = 64;
    uc.lpszUrlPath = pth; uc.dwUrlPathLength = 3;
    uc.lpszExtraInfo = NULL; uc.dwExtraInfoLength = 1;
    CHECK(!pHttp(L"http://example.com/a b/c?q=x y", 0, 0x80000000u, &uc) && GetLastError() == ERROR_INSUFFICIENT_BUFFER &&
          uc.dwUrlPathLength == 9 && pth[0] == 0,
          "http escape_short ptr-extra plen=%lu", (unsigned long)uc.dwUrlPathLength);

    /* WinHttpCrackUrl ICU_ESCAPE where raw path fits (cap=7) but escaped path (len 8) does not */
    memset(pth, 0xA5, sizeof pth);
    memset(&uc, 0, sizeof uc);
    uc.dwStructSize = sizeof uc;
    uc.lpszHostName = hst; uc.dwHostNameLength = 64;
    uc.lpszUrlPath = pth; uc.dwUrlPathLength = 7;
    uc.lpszExtraInfo = ext; uc.dwExtraInfoLength = 64;
    CHECK(!pHttp(L"http://example.com/a b/c?q=x y", 0, 0x80000000u, &uc) && GetLastError() == ERROR_INSUFFICIENT_BUFFER &&
          uc.dwUrlPathLength == 9 && pth[0] == 0,
          "http escape_mid plen=%lu", (unsigned long)uc.dwUrlPathLength);
}

static void test_shlwapi(void)
{
    typedef BOOL    (WINAPI *fn_UrlIsW)(LPCWSTR, int);
    typedef HRESULT (WINAPI *fn_UrlGetPartW)(LPCWSTR, LPWSTR, DWORD *, DWORD, DWORD);
    typedef BOOL    (WINAPI *fn_PathMatchSpecW)(LPCWSTR, LPCWSTR);
    typedef BOOL    (WINAPI *fn_StrToIntExW)(LPCWSTR, DWORD, int *);
    typedef BOOL    (WINAPI *fn_StrToInt64ExW)(LPCWSTR, DWORD, LONGLONG *);
    fn_UrlIsW        pUrlIs    = (fn_UrlIsW)gpa("shlwapi.dll", "UrlIsW");
    fn_UrlGetPartW   pGetPart  = (fn_UrlGetPartW)gpa("shlwapi.dll", "UrlGetPartW");
    fn_PathMatchSpecW pMatch   = (fn_PathMatchSpecW)gpa("shlwapi.dll", "PathMatchSpecW");
    fn_StrToIntExW   pStrInt   = (fn_StrToIntExW)gpa("shlwapi.dll", "StrToIntExW");
    fn_StrToInt64ExW pStrInt64 = (fn_StrToInt64ExW)gpa("shlwapi.dll", "StrToInt64ExW");
    CHECK(pUrlIs && pGetPart && pMatch && pStrInt && pStrInt64, "shlwapi exports");
    if (!pUrlIs || !pGetPart || !pMatch || !pStrInt || !pStrInt64) return;

    /* UrlIsW NOHISTORY & APPLIABLE */
    CHECK(!pUrlIs(L"mailto:a@b.com", 2 /* URLIS_NOHISTORY */), "mailto not nohistory");
    CHECK(pUrlIs(L"mailto:a@b.com", 1 /* URLIS_OPAQUE */), "mailto is opaque");
    CHECK(pUrlIs(L"javascript:void(0)", 2 /* URLIS_NOHISTORY */), "js is nohistory");
    CHECK(!pUrlIs(L"www.example.com", 4 /* URLIS_APPLIABLE */), "www not appliable");
    CHECK(!pUrlIs(L"C:\\foo\\bar", 4 /* URLIS_APPLIABLE */), "dos not appliable");

    /* UrlGetPartW invalid part -> E_UNEXPECTED, part 0 -> E_INVALIDARG */
    WCHAR out[64];
    DWORD cch = 64;
    CHECK(pGetPart(L"https://host/p", out, &cch, 0, 0) == E_INVALIDARG, "UrlGetPart NONE");
    cch = 64;
    CHECK(pGetPart(L"https://host/p", out, &cch, 99, 0) == E_UNEXPECTED, "UrlGetPart INVALID");

    /* PathMatchSpecW trailing '?' matches end-of-string on Win11 26100 (S134-WO-23, own-tests/classified.tsv) */
    CHECK(pMatch(L"a", L"a?"), "PathMatchSpecW a vs a?");
    CHECK(pMatch(L"ab", L"a?"), "PathMatchSpecW ab vs a?");
    CHECK(!pMatch(L"abc", L"a?"), "PathMatchSpecW abc vs a?");

    /* StrToIntExW zeroes output on failure/NULL; StrToInt64ExW only on failure (Win11 26100) */
    int iv = 0x55AA55AA;
    CHECK(!pStrInt(L"abc", 0, &iv) && iv == 0, "StrToIntExW alpha zeroes");
    iv = 0x55AA55AA;
    CHECK(!pStrInt(L"", 0, &iv) && iv == 0, "StrToIntExW empty zeroes");
    iv = 0x55AA55AA;
    CHECK(!pStrInt(NULL, 0, &iv) && iv == 0, "StrToIntExW NULL zeroes");
    iv = 0x55AA55AA;
    CHECK(!pStrInt(L"0x", 1 /* STIF_SUPPORT_HEX */, &iv) && iv == 0, "StrToIntExW 0x zeroes");
    LONGLONG ll = 0x123456789LL;
    CHECK(!pStrInt64(NULL, 0, &ll) && ll == 0x123456789LL, "StrToInt64ExW NULL leaves output (Win11 26100)");
}

int main(void)
{
    test_varmath_and_dates();
    test_memstream();
    test_crack_url();
    test_shlwapi();
    if (fails) {
        fprintf(stderr, "WAVE_947 FAIL (%d)\n", fails);
        return 1;
    }
    puts("WAVE_947 OK");
    return 0;
}
