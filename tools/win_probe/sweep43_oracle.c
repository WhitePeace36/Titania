/*
 * sweep43_oracle.c - Sweep Pack 43: Multi-Step Core Library Fuzzer #9
 *
 * Covers 5 next-tier core Windows library domains (200 steps x 5 = 1,000 stateful transitions):
 *   1. fuzz.shell  (200 steps): kernelbase PathCch* (CombineEx/CanonicalizeEx/RemoveFileSpec/
 *                               AddExtension/RenameExtension) + shell32 CommandLineToArgvW +
 *                               propsys PSCreateMemoryPropertyStore (Set/Get/Count/At/Commit)
 *   2. fuzz.http   (200 steps): winhttp (CrackUrl/CreateUrl + Open/Connect/OpenRequest/
 *                               AddRequestHeaders/QueryHeaders/SetOption/QueryOption) &
 *                               wininet (InternetCrackUrlW/InternetCombineUrlW/CanonicalizeUrlW)
 *   3. fuzz.net    (200 steps): rpcrt4 (UuidCreate/FromString/ToString/Compare/Equal/IsNil/Nil) +
 *                               dnsapi (DnsValidateName_W) + iphlpapi (ConvertLengthToIpv4Mask/
 *                               ConvertIpv4MaskToLength) + ws2_32 (InetPtonW/InetNtopW)
 *   4. fuzz.sys    (200 steps): dbghelp (UnDecorateSymbolName, CheckSumMappedFile, ImageNtHeader) +
 *                               version (VerLanguageNameW) + psapi (GetModuleInformation/BaseName)
 *   5. fuzz.mmio   (200 steps): winmm MMIO in-memory RIFF state machine (mmioOpenW MMIO_MEMORY,
 *                               mmioCreateChunk/Write/Ascend/Seek/Descend/Read/StringToFOURCCA)
 *
 * Static imports: ONLY kernel32.dll + CRT. All rng_u32() calls explicitly sequenced.
 */

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint64_t g_rng = 0x544954414E494143ULL;

static uint64_t rng_next(void)
{
    uint64_t x = g_rng;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    g_rng = x;
    return x * 0x2545F4914F6CDD1DULL;
}

static uint32_t rng_u32(uint32_t bound)
{
    return (uint32_t)(rng_next() % (uint64_t)bound);
}

static uint32_t crc32_buf(const void *data, size_t len)
{
    const uint8_t *p = (const uint8_t *)data;
    uint32_t c = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; i++) {
        c ^= p[i];
        for (int b = 0; b < 8; b++)
            c = (c >> 1) ^ (0xEDB88320u & (uint32_t)(-(int32_t)(c & 1u)));
    }
    return c ^ 0xFFFFFFFFu;
}

static void emit(const char *key, const char *val, const char *err, const char *extra)
{
    printf("%s\t%s\t%s\t%s\n", key, val, err, extra);
}

typedef struct { const void **vtbl; } COM_OBJ;
#define VCALL(o, idx, ty) ((ty)(((COM_OBJ *)(o))->vtbl[(idx)]))

/* =========================================================================
 * DOMAIN 1: Shell32 / PathCch / PropSys IPropertyStore (200 steps)
 * ========================================================================= */
typedef struct { GUID fmtid; DWORD pid; } SW_PROPERTYKEY;
typedef struct {
    WORD vt; WORD r1; WORD r2; WORD r3;
    union { LONG lVal; ULONG ulVal; LPWSTR pwszVal; ULONGLONG ullVal; uint64_t pad[2]; } u;
} SW_PROPVARIANT;

static const GUID SW_IID_IPropertyStore =
    { 0x886d8eeb, 0x8cf2, 0x4446, { 0x8d,0x02,0xcd,0xba,0x1d,0xbd,0xcf,0x99 } };
static const GUID SW_FMTID_TEST =
    { 0x12345678, 0x9abc, 0x4def, { 0x80,0x11,0x22,0x33,0x44,0x55,0x66,0x77 } };

static void fuzz_shell(void)
{
    typedef HRESULT (WINAPI *PFN_PathCchCombineEx)(PWSTR, size_t, PCWSTR, PCWSTR, ULONG);
    typedef HRESULT (WINAPI *PFN_PathCchCanonicalizeEx)(PWSTR, size_t, PCWSTR, ULONG);
    typedef HRESULT (WINAPI *PFN_PathCchRemoveFileSpec)(PWSTR, size_t);
    typedef HRESULT (WINAPI *PFN_PathCchAddExtension)(PWSTR, size_t, PCWSTR);
    typedef HRESULT (WINAPI *PFN_PathCchRenameExtension)(PWSTR, size_t, PCWSTR);
    typedef LPWSTR *(WINAPI *PFN_CommandLineToArgvW)(LPCWSTR, int *);
    typedef HRESULT (WINAPI *PFN_PSCreateMemoryPropertyStore)(const GUID *, void **);
    typedef HRESULT (WINAPI *PFN_PropVariantClear)(SW_PROPVARIANT *);
    typedef HRESULT (WINAPI *PFN_CoTaskMemFree)(void *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_PSGetCount)(void *, DWORD *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_PSGetAt)(void *, DWORD, SW_PROPERTYKEY *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_PSGetValue)(void *, const SW_PROPERTYKEY *, SW_PROPVARIANT *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_PSSetValue)(void *, const SW_PROPERTYKEY *, const SW_PROPVARIANT *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_PSCommit)(void *);
    typedef ULONG   (STDMETHODCALLTYPE *PFN_Release)(void *);

    HMODULE hkb = GetModuleHandleA("kernelbase.dll");
    if (!hkb) hkb = LoadLibraryA("api-ms-win-core-path-l1-1-0.dll");
    HMODULE hsh = LoadLibraryA("shell32.dll");
    HMODULE hps = LoadLibraryA("propsys.dll");
    HMODULE hol = LoadLibraryA("ole32.dll");

    PFN_PathCchCombineEx pComb = hkb ? (PFN_PathCchCombineEx)GetProcAddress(hkb, "PathCchCombineEx") : NULL;
    PFN_PathCchCanonicalizeEx pCan = hkb ? (PFN_PathCchCanonicalizeEx)GetProcAddress(hkb, "PathCchCanonicalizeEx") : NULL;
    PFN_PathCchRemoveFileSpec pRem = hkb ? (PFN_PathCchRemoveFileSpec)GetProcAddress(hkb, "PathCchRemoveFileSpec") : NULL;
    PFN_PathCchAddExtension pAddE = hkb ? (PFN_PathCchAddExtension)GetProcAddress(hkb, "PathCchAddExtension") : NULL;
    PFN_PathCchRenameExtension pRenE = hkb ? (PFN_PathCchRenameExtension)GetProcAddress(hkb, "PathCchRenameExtension") : NULL;
    PFN_CommandLineToArgvW pArgv = hsh ? (PFN_CommandLineToArgvW)GetProcAddress(hsh, "CommandLineToArgvW") : NULL;
    PFN_PSCreateMemoryPropertyStore pCreatePS = hps ? (PFN_PSCreateMemoryPropertyStore)GetProcAddress(hps, "PSCreateMemoryPropertyStore") : NULL;
    PFN_PropVariantClear pPVClear = hol ? (PFN_PropVariantClear)GetProcAddress(hol, "PropVariantClear") : NULL;
    PFN_CoTaskMemFree pCoFree = hol ? (PFN_CoTaskMemFree)GetProcAddress(hol, "CoTaskMemFree") : NULL;
    (void)pCoFree;

    void *ps = NULL;
    if (pCreatePS) pCreatePS(&SW_IID_IPropertyStore, &ps);

    WCHAR cur_path[260];
    wcscpy(cur_path, L"C:\\alpha\\beta\\file.txt");

    static const WCHAR *rel_parts[6] = {
        L"..\\gamma\\doc", L"sub\\item.dat", L"\\rooted\\x", L".", L"a\\..\\b\\c", L""
    };
    static const WCHAR *exts[4] = { L".bin", L"log", L".tmp", L"" };
    static const WCHAR *cmds[5] = {
        L"app.exe \"hello world\" a\\b",
        L"\"C:\\Program Files\\x.exe\" --flag=\"a\\\"b\" c",
        L"prog   one\ttwo   \"three four\"",
        L"single",
        L"a \"b\\\\\" c\\\\\\\""
    };

    for (int step = 0; step < 200; step++) {
        char key[32], val[64], err[32], extra[128];
        snprintf(key, sizeof(key), "fuzz.shell.%03d", step);
        uint32_t op = rng_u32(8);

        if (op == 0 && pComb) {
            uint32_t ri = rng_u32(6);
            WCHAR out[260]; memset(out, 0, sizeof(out));
            HRESULT hr = pComb(out, 260, cur_path, rel_parts[ri], 0);
            if (SUCCEEDED(hr) && out[0]) wcscpy(cur_path, out);
            uint32_t crc = SUCCEEDED(hr) ? crc32_buf(out, wcslen(out) * 2) : 0u;
            snprintf(val, sizeof(val), "comb:%u", ri);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)hr);
            snprintf(extra, sizeof(extra), "len=%u,crc=%08X", (unsigned)wcslen(out), crc);
        } else if (op == 1 && pCan) {
            WCHAR out[260]; memset(out, 0, sizeof(out));
            HRESULT hr = pCan(out, 260, cur_path, 0);
            if (SUCCEEDED(hr)) wcscpy(cur_path, out);
            uint32_t crc = SUCCEEDED(hr) ? crc32_buf(out, wcslen(out) * 2) : 0u;
            snprintf(val, sizeof(val), "can");
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)hr);
            snprintf(extra, sizeof(extra), "len=%u,crc=%08X", (unsigned)wcslen(out), crc);
        } else if (op == 2 && pRem) {
            HRESULT hr = pRem(cur_path, 260);
            uint32_t crc = crc32_buf(cur_path, wcslen(cur_path) * 2);
            snprintf(val, sizeof(val), "rem");
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)hr);
            snprintf(extra, sizeof(extra), "len=%u,crc=%08X", (unsigned)wcslen(cur_path), crc);
        } else if (op == 3 && pAddE && pRenE) {
            uint32_t ei = rng_u32(4);
            uint32_t ren = rng_u32(2);
            HRESULT hr = ren ? pRenE(cur_path, 260, exts[ei]) : pAddE(cur_path, 260, exts[ei]);
            uint32_t crc = crc32_buf(cur_path, wcslen(cur_path) * 2);
            snprintf(val, sizeof(val), "ext:%u:%u", ren, ei);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)hr);
            snprintf(extra, sizeof(extra), "len=%u,crc=%08X", (unsigned)wcslen(cur_path), crc);
        } else if (op == 4 && pArgv) {
            uint32_t ci = rng_u32(5);
            int argc = 0;
            LPWSTR *argv = pArgv(cmds[ci], &argc);
            uint32_t crc = 0;
            if (argv) {
                for (int i = 0; i < argc; i++)
                    crc ^= crc32_buf(argv[i], wcslen(argv[i]) * 2) + (uint32_t)(i * 31);
                LocalFree(argv);
            }
            snprintf(val, sizeof(val), "argv:%u", ci);
            snprintf(err, sizeof(err), "0x00000000");
            snprintf(extra, sizeof(extra), "c=%d,crc=%08X", argc, crc);
        } else if (op == 5 && ps) {
            /* IPropertyStore::SetValue (VT_UI4, VT_LPWSTR, or VT_EMPTY delete) */
            uint32_t pid = 2 + rng_u32(5);
            uint32_t kind = rng_u32(3);
            uint32_t num = rng_u32(10000);
            SW_PROPERTYKEY pk = { SW_FMTID_TEST, pid };
            SW_PROPVARIANT pv; memset(&pv, 0, sizeof(pv));
            WCHAR sbuf[32];
            if (kind == 0) {
                pv.vt = 19 /* VT_UI4 */;
                pv.u.ulVal = num;
            } else if (kind == 1) {
                _snwprintf(sbuf, 32, L"v%u", num);
                pv.vt = 31 /* VT_LPWSTR */;
                pv.u.pwszVal = sbuf;
            } else {
                pv.vt = 0 /* VT_EMPTY */;
            }
            HRESULT hr = VCALL(ps, 6, PFN_PSSetValue)(ps, &pk, &pv);
            snprintf(val, sizeof(val), "psset:%u:%u", pid, kind);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)hr);
            snprintf(extra, sizeof(extra), "ok=%d", SUCCEEDED(hr) ? 1 : 0);
        } else if (op == 6 && ps) {
            /* IPropertyStore::GetValue */
            uint32_t pid = 2 + rng_u32(5);
            SW_PROPERTYKEY pk = { SW_FMTID_TEST, pid };
            SW_PROPVARIANT pv; memset(&pv, 0, sizeof(pv));
            HRESULT hr = VCALL(ps, 5, PFN_PSGetValue)(ps, &pk, &pv);
            uint32_t hval = 0;
            if (SUCCEEDED(hr)) {
                if (pv.vt == 19) hval = pv.u.ulVal;
                else if (pv.vt == 31 && pv.u.pwszVal) hval = crc32_buf(pv.u.pwszVal, wcslen(pv.u.pwszVal) * 2);
            }
            WORD vt = pv.vt;
            if (pPVClear) pPVClear(&pv);
            snprintf(val, sizeof(val), "psget:%u", pid);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)hr);
            snprintf(extra, sizeof(extra), "vt=%u,v=%08X", (unsigned)vt, hval);
        } else if (ps) {
            /* IPropertyStore::GetCount + Commit */
            DWORD cnt = 0;
            HRESULT hr = VCALL(ps, 3, PFN_PSGetCount)(ps, &cnt);
            HRESULT hc = VCALL(ps, 7, PFN_PSCommit)(ps);
            snprintf(val, sizeof(val), "pscnt");
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)hr);
            snprintf(extra, sizeof(extra), "cnt=%lu,cm=0x%08lX", (unsigned long)cnt, (unsigned long)hc);
        } else {
            snprintf(val, sizeof(val), "skip");
            snprintf(err, sizeof(err), "0x00000000");
            snprintf(extra, sizeof(extra), "-");
        }
        emit(key, val, err, extra);
    }

    if (ps) VCALL(ps, 2, PFN_Release)(ps);
}

/* =========================================================================
 * DOMAIN 2: WinHTTP & WinINet Offline Stateful Engine (200 steps)
 * ========================================================================= */
typedef struct {
    DWORD  dwStructSize;
    LPWSTR lpszScheme;       DWORD dwSchemeLength;
    int    nScheme;
    LPWSTR lpszHostName;     DWORD dwHostNameLength;
    WORD   nPort;
    LPWSTR lpszUserName;     DWORD dwUserNameLength;
    LPWSTR lpszPassword;     DWORD dwPasswordLength;
    LPWSTR lpszUrlPath;      DWORD dwUrlPathLength;
    LPWSTR lpszExtraInfo;    DWORD dwExtraInfoLength;
} SW_URL_COMPONENTS;

static void fuzz_http(void)
{
    typedef BOOL   (WINAPI *PFN_WinHttpCrackUrl)(LPCWSTR, DWORD, DWORD, SW_URL_COMPONENTS *);
    typedef BOOL   (WINAPI *PFN_WinHttpCreateUrl)(SW_URL_COMPONENTS *, DWORD, LPWSTR, LPDWORD);
    typedef HANDLE (WINAPI *PFN_WinHttpOpen)(LPCWSTR, DWORD, LPCWSTR, LPCWSTR, DWORD);
    typedef HANDLE (WINAPI *PFN_WinHttpConnect)(HANDLE, LPCWSTR, WORD, DWORD);
    typedef HANDLE (WINAPI *PFN_WinHttpOpenRequest)(HANDLE, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR *, DWORD);
    typedef BOOL   (WINAPI *PFN_WinHttpAddRequestHeaders)(HANDLE, LPCWSTR, DWORD, DWORD);
    typedef BOOL   (WINAPI *PFN_WinHttpSetOption)(HANDLE, DWORD, LPVOID, DWORD);
    typedef BOOL   (WINAPI *PFN_WinHttpQueryOption)(HANDLE, DWORD, LPVOID, LPDWORD);
    typedef BOOL   (WINAPI *PFN_WinHttpCloseHandle)(HANDLE);
    typedef BOOL   (WINAPI *PFN_InternetCombineUrlW)(LPCWSTR, LPCWSTR, LPWSTR, LPDWORD, DWORD);
    typedef BOOL   (WINAPI *PFN_InternetCanonicalizeUrlW)(LPCWSTR, LPWSTR, LPDWORD, DWORD);
    typedef BOOL   (WINAPI *PFN_InternetCrackUrlW)(LPCWSTR, DWORD, DWORD, SW_URL_COMPONENTS *);

    HMODULE hwh = LoadLibraryA("winhttp.dll");
    HMODULE hwi = LoadLibraryA("wininet.dll");
    PFN_WinHttpCrackUrl pWHCrack = hwh ? (PFN_WinHttpCrackUrl)GetProcAddress(hwh, "WinHttpCrackUrl") : NULL;
    PFN_WinHttpCreateUrl pWHCreate = hwh ? (PFN_WinHttpCreateUrl)GetProcAddress(hwh, "WinHttpCreateUrl") : NULL;
    PFN_WinHttpOpen pWHOpen = hwh ? (PFN_WinHttpOpen)GetProcAddress(hwh, "WinHttpOpen") : NULL;
    PFN_WinHttpConnect pWHConn = hwh ? (PFN_WinHttpConnect)GetProcAddress(hwh, "WinHttpConnect") : NULL;
    PFN_WinHttpOpenRequest pWHReq = hwh ? (PFN_WinHttpOpenRequest)GetProcAddress(hwh, "WinHttpOpenRequest") : NULL;
    PFN_WinHttpAddRequestHeaders pWHAddH = hwh ? (PFN_WinHttpAddRequestHeaders)GetProcAddress(hwh, "WinHttpAddRequestHeaders") : NULL;
    PFN_WinHttpSetOption pWHSetO = hwh ? (PFN_WinHttpSetOption)GetProcAddress(hwh, "WinHttpSetOption") : NULL;
    PFN_WinHttpQueryOption pWHQryO = hwh ? (PFN_WinHttpQueryOption)GetProcAddress(hwh, "WinHttpQueryOption") : NULL;
    PFN_WinHttpCloseHandle pWHClose = hwh ? (PFN_WinHttpCloseHandle)GetProcAddress(hwh, "WinHttpCloseHandle") : NULL;
    PFN_InternetCombineUrlW pWIComb = hwi ? (PFN_InternetCombineUrlW)GetProcAddress(hwi, "InternetCombineUrlW") : NULL;
    PFN_InternetCanonicalizeUrlW pWICan = hwi ? (PFN_InternetCanonicalizeUrlW)GetProcAddress(hwi, "InternetCanonicalizeUrlW") : NULL;
    PFN_InternetCrackUrlW pWICrack = hwi ? (PFN_InternetCrackUrlW)GetProcAddress(hwi, "InternetCrackUrlW") : NULL;

    HANDLE sess = pWHOpen ? pWHOpen(L"TitaniaFuzz/1.0", 1 /* NO_PROXY */, NULL, NULL, 0) : NULL;
    HANDLE conn = (sess && pWHConn) ? pWHConn(sess, L"example.com", 443, 0) : NULL;
    HANDLE req = NULL;

    static const WCHAR *urls[5] = {
        L"https://user:pw@example.com:8443/a/b?k=1&m=2",
        L"http://example.org/path/page.html",
        L"http://127.0.0.1:8080/api/v1?x=y",
        L"https://sub.host.net/",
        L"invalid://no-http"
    };
    static const WCHAR *rels[4] = { L"../next.html", L"/root?a=1", L"sub/item", L"?q=2" };
    static const WCHAR *hdrs[4] = {
        L"X-Test: alpha\r\n", L"X-Test: beta\r\n", L"Accept: application/json\r\n", L"X-Empty:\r\n"
    };
    static const DWORD hflags[3] = {
        0x20000000u /* ADD */, 0x80000000u /* REPLACE */, 0xA0000000u /* ADD|REPLACE */
    };

    for (int step = 0; step < 200; step++) {
        char key[32], val[64], err[32], extra[128];
        snprintf(key, sizeof(key), "fuzz.http.%03d", step);
        uint32_t op = rng_u32(7);

        if (op == 0 && pWHCrack && pWHCreate) {
            uint32_t ui = rng_u32(5);
            WCHAR sch[32] = {0}, host[64] = {0}, path[128] = {0}, ex[64] = {0};
            SW_URL_COMPONENTS uc; memset(&uc, 0, sizeof(uc));
            uc.dwStructSize = sizeof(uc);
            uc.lpszScheme = sch; uc.dwSchemeLength = 32;
            uc.lpszHostName = host; uc.dwHostNameLength = 64;
            uc.lpszUrlPath = path; uc.dwUrlPathLength = 128;
            uc.lpszExtraInfo = ex; uc.dwExtraInfoLength = 64;
            SetLastError(0);
            BOOL ok = pWHCrack(urls[ui], 0, 0, &uc);
            DWORD gle = ok ? 0 : GetLastError();
            WCHAR rebuilt[256] = {0}; DWORD rlen = 256;
            BOOL rok = ok ? pWHCreate(&uc, 0, rebuilt, &rlen) : FALSE;
            uint32_t crc = rok ? crc32_buf(rebuilt, rlen * 2) : 0u;
            snprintf(val, sizeof(val), "whu:%u", ui);
            snprintf(err, sizeof(err), "%lu", (unsigned long)gle);
            snprintf(extra, sizeof(extra), "ok=%d,sc=%d,pt=%u,rok=%d,crc=%08X",
                     ok ? 1 : 0, ok ? uc.nScheme : 0, (unsigned)(ok ? uc.nPort : 0), rok ? 1 : 0, crc);
        } else if (op == 1 && pWHReq && pWHClose && conn) {
            if (req) { pWHClose(req); req = NULL; }
            uint32_t verb = rng_u32(2);
            uint32_t tls = rng_u32(2);
            req = pWHReq(conn, verb ? L"POST" : L"GET", L"/test/path", NULL, NULL, NULL,
                         tls ? 0x00800000u /* SECURE */ : 0);
            snprintf(val, sizeof(val), "req:%u:%u", verb, tls);
            snprintf(err, sizeof(err), "%lu", (unsigned long)(req ? 0 : GetLastError()));
            snprintf(extra, sizeof(extra), "h=%d", req != NULL);
        } else if (op == 2 && pWHAddH) {
            uint32_t hi = rng_u32(4);
            uint32_t fi = rng_u32(3);
            SetLastError(0);
            BOOL ok = req ? pWHAddH(req, hdrs[hi], (DWORD)-1L, hflags[fi]) : FALSE;
            snprintf(val, sizeof(val), "hdr:%u:%u", hi, fi);
            snprintf(err, sizeof(err), "%lu", (unsigned long)(ok ? 0 : (req ? GetLastError() : 6)));
            snprintf(extra, sizeof(extra), "ok=%d", ok ? 1 : 0);
        } else if (op == 3 && pWHSetO && pWHQryO && sess) {
            /* Set/Query WINHTTP_OPTION_CONNECT_TIMEOUT (3) or SEND_TIMEOUT (5) or RECEIVE_TIMEOUT (6) */
            static const DWORD opts[3] = { 3, 5, 6 };
            uint32_t oi = rng_u32(3);
            DWORD tv = 1000 + rng_u32(20000);
            HANDLE h = (rng_u32(2) && req) ? req : sess;
            SetLastError(0);
            BOOL sok = pWHSetO(h, opts[oi], &tv, sizeof(tv));
            DWORD qv = 0, qlen = sizeof(qv);
            BOOL qok = pWHQryO(h, opts[oi], &qv, &qlen);
            snprintf(val, sizeof(val), "opt:%u", oi);
            snprintf(err, sizeof(err), "%lu", (unsigned long)(sok ? 0 : GetLastError()));
            snprintf(extra, sizeof(extra), "s=%d,q=%d,eq=%d", sok ? 1 : 0, qok ? 1 : 0, qv == tv);
        } else if (op == 4 && pWIComb) {
            uint32_t ui = rng_u32(4);
            uint32_t ri = rng_u32(4);
            WCHAR out[256] = {0}; DWORD olen = 256;
            SetLastError(0);
            BOOL ok = pWIComb(urls[ui], rels[ri], out, &olen, 0);
            DWORD gle = ok ? 0 : GetLastError();
            uint32_t crc = ok ? crc32_buf(out, olen * 2) : 0u;
            snprintf(val, sizeof(val), "wic:%u:%u", ui, ri);
            snprintf(err, sizeof(err), "%lu", (unsigned long)gle);
            snprintf(extra, sizeof(extra), "ok=%d,len=%lu,crc=%08X", ok ? 1 : 0, (unsigned long)olen, crc);
        } else if (op == 5 && pWICan) {
            static const WCHAR *raws[4] = {
                L"http://example.com/a b/c/../d", L"https://host.org/x%20y/./z",
                L"http://a.b/1/2/../../3", L"http://a.b/plain"
            };
            uint32_t ri = rng_u32(4);
            WCHAR out[256] = {0}; DWORD olen = 256;
            SetLastError(0);
            BOOL ok = pWICan(raws[ri], out, &olen, 0);
            uint32_t crc = ok ? crc32_buf(out, olen * 2) : 0u;
            snprintf(val, sizeof(val), "wican:%u", ri);
            snprintf(err, sizeof(err), "%lu", (unsigned long)(ok ? 0 : GetLastError()));
            snprintf(extra, sizeof(extra), "ok=%d,len=%lu,crc=%08X", ok ? 1 : 0, (unsigned long)olen, crc);
        } else if (pWICrack) {
            uint32_t ui = rng_u32(4);
            WCHAR host[64] = {0}, path[128] = {0};
            SW_URL_COMPONENTS uc; memset(&uc, 0, sizeof(uc));
            uc.dwStructSize = sizeof(uc);
            uc.lpszHostName = host; uc.dwHostNameLength = 64;
            uc.lpszUrlPath = path; uc.dwUrlPathLength = 128;
            SetLastError(0);
            BOOL ok = pWICrack(urls[ui], 0, 0, &uc);
            uint32_t crc = ok ? crc32_buf(host, uc.dwHostNameLength * 2) ^ crc32_buf(path, uc.dwUrlPathLength * 2) : 0u;
            snprintf(val, sizeof(val), "wicrk:%u", ui);
            snprintf(err, sizeof(err), "%lu", (unsigned long)(ok ? 0 : GetLastError()));
            snprintf(extra, sizeof(extra), "ok=%d,pt=%u,crc=%08X", ok ? 1 : 0, (unsigned)uc.nPort, crc);
        } else {
            snprintf(val, sizeof(val), "skip");
            snprintf(err, sizeof(err), "0");
            snprintf(extra, sizeof(extra), "-");
        }
        emit(key, val, err, extra);
    }

    if (req && pWHClose) pWHClose(req);
    if (conn && pWHClose) pWHClose(conn);
    if (sess && pWHClose) pWHClose(sess);
}

/* =========================================================================
 * DOMAIN 3: RPCRT4 UUID + DNSAPI + IPHLPAPI + WS2 InetPton/Ntop (200 steps)
 * ========================================================================= */
static void fuzz_net(void)
{
    typedef LONG  (WINAPI *PFN_UuidFromStringW)(const WCHAR *, GUID *);
    typedef LONG  (WINAPI *PFN_UuidToStringW)(const GUID *, WCHAR **);
    typedef LONG  (WINAPI *PFN_RpcStringFreeW)(WCHAR **);
    typedef int   (WINAPI *PFN_UuidCompare)(GUID *, GUID *, LONG *);
    typedef int   (WINAPI *PFN_UuidEqual)(GUID *, GUID *, LONG *);
    typedef int   (WINAPI *PFN_UuidIsNil)(GUID *, LONG *);
    typedef LONG  (WINAPI *PFN_UuidCreateNil)(GUID *);
    typedef LONG  (WINAPI *PFN_DnsValidateName_W)(const WCHAR *, int);
    typedef DWORD (WINAPI *PFN_ConvertLengthToIpv4Mask)(ULONG, ULONG *);
    typedef DWORD (WINAPI *PFN_ConvertIpv4MaskToLength)(ULONG, PUINT8);
    typedef INT   (WINAPI *PFN_InetPtonW)(INT, PCWSTR, PVOID);
    typedef PCWSTR(WINAPI *PFN_InetNtopW)(INT, const void *, PWSTR, size_t);

    HMODULE hrpc = LoadLibraryA("rpcrt4.dll");
    HMODULE hdns = LoadLibraryA("dnsapi.dll");
    HMODULE hiph = LoadLibraryA("iphlpapi.dll");
    HMODULE hws2 = LoadLibraryA("ws2_32.dll");

    PFN_UuidFromStringW pUFrom = hrpc ? (PFN_UuidFromStringW)GetProcAddress(hrpc, "UuidFromStringW") : NULL;
    PFN_UuidToStringW pUTo = hrpc ? (PFN_UuidToStringW)GetProcAddress(hrpc, "UuidToStringW") : NULL;
    PFN_RpcStringFreeW pUFree = hrpc ? (PFN_RpcStringFreeW)GetProcAddress(hrpc, "RpcStringFreeW") : NULL;
    PFN_UuidCompare pUCmp = hrpc ? (PFN_UuidCompare)GetProcAddress(hrpc, "UuidCompare") : NULL;
    PFN_UuidEqual pUEq = hrpc ? (PFN_UuidEqual)GetProcAddress(hrpc, "UuidEqual") : NULL;
    PFN_UuidIsNil pUNil = hrpc ? (PFN_UuidIsNil)GetProcAddress(hrpc, "UuidIsNil") : NULL;
    PFN_UuidCreateNil pUMkNil = hrpc ? (PFN_UuidCreateNil)GetProcAddress(hrpc, "UuidCreateNil") : NULL;
    PFN_DnsValidateName_W pDnsVal = hdns ? (PFN_DnsValidateName_W)GetProcAddress(hdns, "DnsValidateName_W") : NULL;
    PFN_ConvertLengthToIpv4Mask pL2M = hiph ? (PFN_ConvertLengthToIpv4Mask)GetProcAddress(hiph, "ConvertLengthToIpv4Mask") : NULL;
    PFN_ConvertIpv4MaskToLength pM2L = hiph ? (PFN_ConvertIpv4MaskToLength)GetProcAddress(hiph, "ConvertIpv4MaskToLength") : NULL;
    PFN_InetPtonW pPton = hws2 ? (PFN_InetPtonW)GetProcAddress(hws2, "InetPtonW") : NULL;
    PFN_InetNtopW pNtop = hws2 ? (PFN_InetNtopW)GetProcAddress(hws2, "InetNtopW") : NULL;

    GUID u[4];
    memset(u, 0, sizeof(u));

    static const WCHAR *dns_names[8] = {
        L"example.com", L"sub-1.host_a.example.org", L"-bad.com", L"a..b.com",
        L"123.456.789.0", L"localhost", L"a.b.c.d.e", L""
    };
    static const WCHAR *ips[8] = {
        L"127.0.0.1", L"192.168.0.255", L"256.1.1.1", L"0.0.0.0",
        L"::1", L"2001:db8::1", L"fe80::abcd:1234", L"not::an::ip::addr"
    };

    for (int step = 0; step < 200; step++) {
        char key[32], val[64], err[32], extra[128];
        snprintf(key, sizeof(key), "fuzz.net.%03d", step);
        uint32_t op = rng_u32(6);

        if (op == 0 && pUFrom && pUTo && pUFree) {
            uint32_t sl = rng_u32(4);
            uint32_t d1 = rng_u32(0x100000);
            uint32_t d2 = rng_u32(0x10000);
            uint32_t bad = rng_u32(5) == 0;
            WCHAR s[64];
            if (bad) wcscpy(s, L"not-a-valid-uuid");
            else _snwprintf(s, 64, L"%08x-%04x-4000-8000-001122334455", d1, d2);
            LONG st = pUFrom(s, &u[sl]);
            WCHAR *out = NULL;
            LONG st2 = (st == 0) ? pUTo(&u[sl], &out) : -1;
            uint32_t crc = (st2 == 0 && out) ? crc32_buf(out, wcslen(out) * 2) : 0u;
            if (out) pUFree(&out);
            snprintf(val, sizeof(val), "ufr:%u:%u", sl, bad);
            snprintf(err, sizeof(err), "%ld", (long)st);
            snprintf(extra, sizeof(extra), "crc=%08X", crc);
        } else if (op == 1 && pUCmp && pUEq && pUNil) {
            uint32_t a = rng_u32(4);
            uint32_t b = rng_u32(4);
            LONG st1 = 0, st2 = 0, st3 = 0;
            int cmp = pUCmp(&u[a], &u[b], &st1);
            int eq = pUEq(&u[a], &u[b], &st2);
            int nil = pUNil(&u[a], &st3);
            snprintf(val, sizeof(val), "ucmp:%u:%u", a, b);
            snprintf(err, sizeof(err), "%ld", (long)st1);
            snprintf(extra, sizeof(extra), "c=%d,e=%d,n=%d", cmp, eq, nil);
        } else if (op == 2 && pUMkNil) {
            uint32_t sl = rng_u32(4);
            LONG st = pUMkNil(&u[sl]);
            snprintf(val, sizeof(val), "unil:%u", sl);
            snprintf(err, sizeof(err), "%ld", (long)st);
            snprintf(extra, sizeof(extra), "ok=%d", st == 0);
        } else if (op == 3 && pDnsVal) {
            uint32_t ni = rng_u32(8);
            uint32_t fmt = rng_u32(4); /* Domain=0, DomainLabel=1, HostnameFull=2, HostnameLabel=3 */
            LONG st = pDnsVal(dns_names[ni], (int)fmt);
            snprintf(val, sizeof(val), "dns:%u:%u", ni, fmt);
            snprintf(err, sizeof(err), "%ld", (long)st);
            snprintf(extra, sizeof(extra), "ok=%d", st == 0);
        } else if (op == 4 && pL2M && pM2L) {
            uint32_t ml = rng_u32(36); /* 0..35 (33..35 invalid!) */
            ULONG mask = 0xDEADBEEFu;
            DWORD r1 = pL2M(ml, &mask);
            UINT8 back = 255;
            DWORD r2 = (r1 == 0) ? pM2L(mask, &back) : 999;
            snprintf(val, sizeof(val), "msk:%u", ml);
            snprintf(err, sizeof(err), "%lu", (unsigned long)r1);
            snprintf(extra, sizeof(extra), "m=0x%08lX,r2=%lu,b=%u",
                     r1 == 0 ? (unsigned long)mask : 0UL, (unsigned long)r2, (unsigned)back);
        } else if (pPton && pNtop) {
            uint32_t ii = rng_u32(8);
            int af = (ii < 4) ? 2 /* AF_INET */ : 23 /* AF_INET6 */;
            uint8_t addr[16]; memset(addr, 0, sizeof(addr));
            int r = pPton(af, ips[ii], addr);
            WCHAR out[64] = {0};
            const WCHAR *p = (r == 1) ? pNtop(af, addr, out, 64) : NULL;
            uint32_t crc = p ? crc32_buf(out, wcslen(out) * 2) : 0u;
            snprintf(val, sizeof(val), "ip:%u", ii);
            snprintf(err, sizeof(err), "%d", r);
            snprintf(extra, sizeof(extra), "crc=%08X", crc);
        } else {
            snprintf(val, sizeof(val), "skip");
            snprintf(err, sizeof(err), "0");
            snprintf(extra, sizeof(extra), "-");
        }
        emit(key, val, err, extra);
    }
}

/* =========================================================================
 * DOMAIN 4: DbgHelp + Version + PSAPI (200 steps)
 * ========================================================================= */
typedef struct { LPVOID lpBaseOfDll; DWORD SizeOfImage; LPVOID EntryPoint; } SW_MODULEINFO;

static void fuzz_sys(void)
{
    typedef DWORD (WINAPI *PFN_UnDecorateSymbolName)(PCSTR, PSTR, DWORD, DWORD);
    typedef PIMAGE_NT_HEADERS (WINAPI *PFN_CheckSumMappedFile)(PVOID, DWORD, PDWORD, PDWORD);
    typedef PIMAGE_NT_HEADERS (WINAPI *PFN_ImageNtHeader)(PVOID);
    typedef DWORD (WINAPI *PFN_VerLanguageNameW)(DWORD, LPWSTR, DWORD);
    typedef BOOL  (WINAPI *PFN_GetModuleInformation)(HANDLE, HMODULE, SW_MODULEINFO *, DWORD);
    typedef DWORD (WINAPI *PFN_GetModuleBaseNameW)(HANDLE, HMODULE, LPWSTR, DWORD);

    HMODULE hdbg = LoadLibraryA("dbghelp.dll");
    HMODULE himg = LoadLibraryA("imagehlp.dll");
    HMODULE hver = LoadLibraryA("version.dll");
    HMODULE hpsa = LoadLibraryA("psapi.dll");

    PFN_UnDecorateSymbolName pUndec = hdbg ? (PFN_UnDecorateSymbolName)GetProcAddress(hdbg, "UnDecorateSymbolName") : NULL;
    PFN_CheckSumMappedFile pCsum = himg ? (PFN_CheckSumMappedFile)GetProcAddress(himg, "CheckSumMappedFile") : NULL;
    PFN_ImageNtHeader pNtHdr = hdbg ? (PFN_ImageNtHeader)GetProcAddress(hdbg, "ImageNtHeader") : NULL;
    PFN_VerLanguageNameW pVerLang = hver ? (PFN_VerLanguageNameW)GetProcAddress(hver, "VerLanguageNameW") : NULL;
    PFN_GetModuleInformation pModInfo = hpsa ? (PFN_GetModuleInformation)GetProcAddress(hpsa, "GetModuleInformation") : NULL;
    PFN_GetModuleBaseNameW pModBase = hpsa ? (PFN_GetModuleBaseNameW)GetProcAddress(hpsa, "GetModuleBaseNameW") : NULL;

    /* Synthetic valid PE32+ image buffer in memory for deterministic CheckSumMappedFile/ImageNtHeader */
    uint8_t pe[512];
    memset(pe, 0, sizeof(pe));
    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)pe;
    dos->e_magic = 0x5A4D;
    dos->e_lfanew = 0x40;
    IMAGE_NT_HEADERS64 *nt = (IMAGE_NT_HEADERS64 *)(pe + 0x40);
    nt->Signature = 0x00004550;
    nt->FileHeader.Machine = 0x8664;
    nt->FileHeader.SizeOfOptionalHeader = sizeof(IMAGE_OPTIONAL_HEADER64);
    nt->OptionalHeader.Magic = 0x020B;

    static const char *syms[6] = {
        "?foo@@YAHH@Z",
        "?bar@Ns@@QAE_NPAX@Z",
        "??0Widget@@QEAA@XZ",
        "??1Widget@@UEAA@XZ",
        "?add@@YANNN@Z",
        "plain_c_symbol"
    };
    static const DWORD lang_ids[6] = { 0x0409, 0x0407, 0x040C, 0x0411, 0x0809, 0x0000 };

    for (int step = 0; step < 200; step++) {
        char key[32], val[64], err[32], extra[128];
        snprintf(key, sizeof(key), "fuzz.sys.%03d", step);
        uint32_t op = rng_u32(5);

        if (op == 0 && pUndec) {
            uint32_t si = rng_u32(6);
            uint32_t fl = rng_u32(2) ? 0x1000u /* NAME_ONLY */ : 0u /* COMPLETE */;
            uint32_t cap = rng_u32(3) == 0 ? 8u : 128u;
            char out[128]; memset(out, 0, sizeof(out));
            DWORD n = pUndec(syms[si], out, cap, fl);
            uint32_t crc = n ? crc32_buf(out, n) : 0u;
            snprintf(val, sizeof(val), "und:%u:%u:%u", si, fl != 0, cap);
            snprintf(err, sizeof(err), "%lu", (unsigned long)n);
            snprintf(extra, sizeof(extra), "crc=%08X", crc);
        } else if (op == 1 && pCsum) {
            uint32_t off = 0x140 + rng_u32(160);
            uint8_t b = (uint8_t)rng_u32(256);
            pe[off] = b;
            DWORD hsum = 0, csum = 0;
            PIMAGE_NT_HEADERS r = pCsum(pe, sizeof(pe), &hsum, &csum);
            snprintf(val, sizeof(val), "csum:%u", off);
            snprintf(err, sizeof(err), "%d", r != NULL);
            snprintf(extra, sizeof(extra), "h=0x%08lX,c=0x%08lX", (unsigned long)hsum, (unsigned long)csum);
        } else if (op == 2 && pNtHdr) {
            uint32_t bad = rng_u32(3) == 0;
            dos->e_magic = bad ? 0x1234 : 0x5A4D;
            PIMAGE_NT_HEADERS r = pNtHdr(pe);
            dos->e_magic = 0x5A4D;
            snprintf(val, sizeof(val), "nth:%u", bad);
            snprintf(err, sizeof(err), "%d", r != NULL);
            snprintf(extra, sizeof(extra), "off=%ld", r ? (long)((uint8_t *)r - pe) : -1L);
        } else if (op == 3 && pVerLang) {
            uint32_t li = rng_u32(6);
            uint32_t cap = rng_u32(3) == 0 ? 6u : 64u;
            WCHAR out[64]; memset(out, 0, sizeof(out));
            DWORD n = pVerLang(lang_ids[li], out, cap);
            uint32_t crc = n ? crc32_buf(out, n * 2) : 0u;
            snprintf(val, sizeof(val), "vlang:%u:%u", li, cap);
            snprintf(err, sizeof(err), "%lu", (unsigned long)n);
            snprintf(extra, sizeof(extra), "crc=%08X", crc);
        } else if (pModInfo && pModBase) {
            uint32_t which = rng_u32(2);
            HMODULE hm = which ? GetModuleHandleA("kernel32.dll") : GetModuleHandleA("ntdll.dll");
            SW_MODULEINFO mi; memset(&mi, 0, sizeof(mi));
            BOOL ok = pModInfo(GetCurrentProcess(), hm, &mi, sizeof(mi));
            WCHAR bn[64]; memset(bn, 0, sizeof(bn));
            DWORD bl = pModBase(GetCurrentProcess(), hm, bn, 64);
            for (DWORD i = 0; i < bl; i++) if (bn[i] >= 'A' && bn[i] <= 'Z') bn[i] += 32;
            uint32_t crc = bl ? crc32_buf(bn, bl * 2) : 0u;
            snprintf(val, sizeof(val), "mod:%u", which);
            snprintf(err, sizeof(err), "%d", ok ? 1 : 0);
            snprintf(extra, sizeof(extra), "sz=%d,bl=%lu,crc=%08X", mi.SizeOfImage > 0, (unsigned long)bl, crc);
        } else {
            snprintf(val, sizeof(val), "skip");
            snprintf(err, sizeof(err), "0");
            snprintf(extra, sizeof(extra), "-");
        }
        emit(key, val, err, extra);
    }
}

/* =========================================================================
 * DOMAIN 5: WinMM MMIO In-Memory RIFF State Machine (200 steps)
 * ========================================================================= */
typedef DWORD FOURCC_T;
typedef struct {
    DWORD    dwFlags;
    FOURCC_T fccIOProc;
    void    *pIOProc;
    UINT     wErrorRet;
    HANDLE   htask;
    LONG     cchBuffer;
    char    *pchBuffer;
    char    *pchNext;
    char    *pchEndRead;
    char    *pchEndWrite;
    LONG     lBufOffset;
    LONG     lDiskOffset;
    DWORD    adwInfo[3];
    DWORD    dwReserved1;
    DWORD    dwReserved2;
    HANDLE   hmmio;
} SW_MMIOINFO;

typedef struct {
    FOURCC_T ckid;
    DWORD    cksize;
    FOURCC_T fccType;
    DWORD    dwDataOffset;
    DWORD    dwFlags;
} SW_MMCKINFO;

static void fuzz_mmio(void)
{
    typedef HANDLE   (WINAPI *PFN_mmioOpenW)(LPWSTR, SW_MMIOINFO *, DWORD);
    typedef UINT     (WINAPI *PFN_mmioClose)(HANDLE, UINT);
    typedef LONG     (WINAPI *PFN_mmioRead)(HANDLE, char *, LONG);
    typedef LONG     (WINAPI *PFN_mmioWrite)(HANDLE, const char *, LONG);
    typedef LONG     (WINAPI *PFN_mmioSeek)(HANDLE, LONG, int);
    typedef UINT     (WINAPI *PFN_mmioCreateChunk)(HANDLE, SW_MMCKINFO *, UINT);
    typedef UINT     (WINAPI *PFN_mmioAscend)(HANDLE, SW_MMCKINFO *, UINT);
    typedef UINT     (WINAPI *PFN_mmioDescend)(HANDLE, SW_MMCKINFO *, const SW_MMCKINFO *, UINT);
    typedef FOURCC_T (WINAPI *PFN_mmioStringToFOURCCA)(LPCSTR, UINT);

    HMODULE hmm = LoadLibraryA("winmm.dll");
    PFN_mmioOpenW pOpen = hmm ? (PFN_mmioOpenW)GetProcAddress(hmm, "mmioOpenW") : NULL;
    PFN_mmioClose pClose = hmm ? (PFN_mmioClose)GetProcAddress(hmm, "mmioClose") : NULL;
    PFN_mmioRead pRead = hmm ? (PFN_mmioRead)GetProcAddress(hmm, "mmioRead") : NULL;
    PFN_mmioWrite pWrite = hmm ? (PFN_mmioWrite)GetProcAddress(hmm, "mmioWrite") : NULL;
    PFN_mmioSeek pSeek = hmm ? (PFN_mmioSeek)GetProcAddress(hmm, "mmioSeek") : NULL;
    PFN_mmioCreateChunk pMkCk = hmm ? (PFN_mmioCreateChunk)GetProcAddress(hmm, "mmioCreateChunk") : NULL;
    PFN_mmioAscend pAsc = hmm ? (PFN_mmioAscend)GetProcAddress(hmm, "mmioAscend") : NULL;
    PFN_mmioDescend pDesc = hmm ? (PFN_mmioDescend)GetProcAddress(hmm, "mmioDescend") : NULL;
    PFN_mmioStringToFOURCCA pFour = hmm ? (PFN_mmioStringToFOURCCA)GetProcAddress(hmm, "mmioStringToFOURCCA") : NULL;

    char membuf[4096];
    memset(membuf, 0, sizeof(membuf));
    HANDLE hm = NULL;
    SW_MMCKINFO ck_riff; memset(&ck_riff, 0, sizeof(ck_riff));
    SW_MMCKINFO ck_sub; memset(&ck_sub, 0, sizeof(ck_sub));
    int in_riff = 0, in_sub = 0;

    static const char *fccs[4] = { "WAVE", "fmt ", "data", "LIST" };

    for (int step = 0; step < 200; step++) {
        char key[32], val[64], err[32], extra[128];
        snprintf(key, sizeof(key), "fuzz.mmio.%03d", step);
        uint32_t op = rng_u32(7);

        if (op == 0 && pOpen && pClose) {
            if (hm) { pClose(hm, 0); hm = NULL; in_riff = 0; in_sub = 0; }
            uint32_t clear = rng_u32(2);
            if (clear) memset(membuf, 0, sizeof(membuf));
            SW_MMIOINFO info; memset(&info, 0, sizeof(info));
            info.fccIOProc = pFour ? pFour("MEM ", 0) : 0x204D454Du;
            info.pchBuffer = membuf;
            info.cchBuffer = sizeof(membuf);
            hm = pOpen(NULL, &info, 2 /* MMIO_READWRITE */);
            snprintf(val, sizeof(val), "open:%u", clear);
            snprintf(err, sizeof(err), "%u", info.wErrorRet);
            snprintf(extra, sizeof(extra), "h=%d", hm != NULL);
        } else if (op == 1 && pMkCk && pFour && hm) {
            uint32_t make_riff = !in_riff;
            uint32_t fi = rng_u32(4);
            if (make_riff) {
                memset(&ck_riff, 0, sizeof(ck_riff));
                ck_riff.fccType = pFour("WAVE", 0);
                UINT r = pMkCk(hm, &ck_riff, 0x0020 /* MMIO_CREATERIFF */);
                if (r == 0) in_riff = 1;
                snprintf(val, sizeof(val), "mkriff");
                snprintf(err, sizeof(err), "%u", r);
                snprintf(extra, sizeof(extra), "off=%lu", (unsigned long)ck_riff.dwDataOffset);
            } else if (!in_sub) {
                memset(&ck_sub, 0, sizeof(ck_sub));
                ck_sub.ckid = pFour(fccs[fi], 0);
                UINT r = pMkCk(hm, &ck_sub, 0);
                if (r == 0) in_sub = 1;
                snprintf(val, sizeof(val), "mksub:%u", fi);
                snprintf(err, sizeof(err), "%u", r);
                snprintf(extra, sizeof(extra), "off=%lu", (unsigned long)ck_sub.dwDataOffset);
            } else {
                UINT r = pAsc ? pAsc(hm, &ck_sub, 0) : 1;
                if (r == 0) in_sub = 0;
                snprintf(val, sizeof(val), "ascsub");
                snprintf(err, sizeof(err), "%u", r);
                snprintf(extra, sizeof(extra), "sz=%lu", (unsigned long)ck_sub.cksize);
            }
        } else if (op == 2 && pWrite && hm) {
            uint32_t len = 1 + rng_u32(31);
            char buf[32];
            for (uint32_t i = 0; i < len; i++) buf[i] = (char)rng_u32(256);
            LONG w = pWrite(hm, buf, (LONG)len);
            snprintf(val, sizeof(val), "wr:%u", len);
            snprintf(err, sizeof(err), "%ld", (long)w);
            snprintf(extra, sizeof(extra), "ok=%d", w == (LONG)len);
        } else if (op == 3 && pRead && hm) {
            uint32_t len = 1 + rng_u32(31);
            char buf[32]; memset(buf, 0xAA, sizeof(buf));
            LONG r = pRead(hm, buf, (LONG)len);
            uint32_t crc = (r > 0 && r <= 32) ? crc32_buf(buf, (size_t)r) : 0u;
            snprintf(val, sizeof(val), "rd:%u", len);
            snprintf(err, sizeof(err), "%ld", (long)r);
            snprintf(extra, sizeof(extra), "crc=%08X", crc);
        } else if (op == 4 && pSeek && hm) {
            uint32_t pos = rng_u32(256);
            uint32_t wh = rng_u32(2); /* SEEK_SET=0 or SEEK_CUR=1 */
            LONG np = pSeek(hm, wh ? (LONG)(pos % 16) : (LONG)pos, (int)wh);
            snprintf(val, sizeof(val), "sk:%u:%u", wh, pos);
            snprintf(err, sizeof(err), "%ld", (long)np);
            snprintf(extra, sizeof(extra), "ok=%d", np >= 0);
        } else if (op == 5 && pAsc && pDesc && pSeek && hm) {
            if (in_sub) {
                UINT r = pAsc(hm, &ck_sub, 0);
                if (r == 0) in_sub = 0;
                snprintf(val, sizeof(val), "asc:sub");
                snprintf(err, sizeof(err), "%u", r);
                snprintf(extra, sizeof(extra), "sz=%lu", (unsigned long)ck_sub.cksize);
            } else if (in_riff) {
                UINT r = pAsc(hm, &ck_riff, 0);
                if (r == 0) in_riff = 0;
                snprintf(val, sizeof(val), "asc:riff");
                snprintf(err, sizeof(err), "%u", r);
                snprintf(extra, sizeof(extra), "sz=%lu", (unsigned long)ck_riff.cksize);
            } else {
                pSeek(hm, 0, 0);
                SW_MMCKINFO d; memset(&d, 0, sizeof(d));
                UINT r = pDesc(hm, &d, NULL, 0);
                snprintf(val, sizeof(val), "desc");
                snprintf(err, sizeof(err), "%u", r);
                snprintf(extra, sizeof(extra), "id=0x%08lX,sz=%lu",
                         r == 0 ? (unsigned long)d.ckid : 0UL, r == 0 ? (unsigned long)d.cksize : 0UL);
            }
        } else if (pFour) {
            uint32_t fi = rng_u32(4);
            uint32_t uc = rng_u32(2);
            FOURCC_T f = pFour(fccs[fi], uc ? 0x0010 /* MMIO_TOUPPER */ : 0);
            snprintf(val, sizeof(val), "fcc:%u:%u", fi, uc);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)f);
            snprintf(extra, sizeof(extra), "ok=1");
        } else {
            snprintf(val, sizeof(val), "skip");
            snprintf(err, sizeof(err), "0");
            snprintf(extra, sizeof(extra), "-");
        }
        emit(key, val, err, extra);
    }

    if (hm && pClose) pClose(hm, 0);
}

int main(void)
{
    typedef HRESULT (WINAPI *PFN_CoInitializeEx)(void *, DWORD);
    typedef void    (WINAPI *PFN_CoUninitialize)(void);
    HMODULE hol = LoadLibraryA("ole32.dll");
    PFN_CoInitializeEx pCI = hol ? (PFN_CoInitializeEx)GetProcAddress(hol, "CoInitializeEx") : NULL;
    PFN_CoUninitialize pCU = hol ? (PFN_CoUninitialize)GetProcAddress(hol, "CoUninitialize") : NULL;
    if (pCI) pCI(NULL, 2 /* COINIT_APARTMENTTHREADED */);

    fuzz_shell();
    g_rng = 0x544954414E494243ULL;
    fuzz_http();
    g_rng = 0x544954414E494343ULL;
    fuzz_net();
    g_rng = 0x544954414E494443ULL;
    fuzz_sys();
    g_rng = 0x544954414E494543ULL;
    fuzz_mmio();

    if (pCU) pCU();
    return 0;
}
