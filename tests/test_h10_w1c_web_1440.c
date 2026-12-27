/*
 * Regression tests for Hunt-10 Wave 1C (Web & Net):
 *   H10W-1: webservices_xml WS_REPEATING_ELEMENT_FIELD_MAPPING overflow/cap & slotSz==0 & maxItemCount
 *   H10W-2: webservices_xml resolve_dict_id length cap, index overflow & fault-safe copy
 *   H10W-3: winhttp WinHttpCreateUrl probes/cap & WinHttpAddRequestHeadersEx count/size cap
 *   H10W-5: wininet HttpWebSocket* & HttpDuplicateDependencyHandle off-lock guest access
 *   H10W-6: msxml_http SAFEARRAY upload cap & tt_http_write-before-start upload
 *   H10W-7: ws2_32_ext WahReferenceContextByHandle fault-safe atomic inc under wt->mu
 *   H10W-8: webservices Ws*ErrorProperty/String & urlmon GetSoftwareUpdateInfo off-lock access
 *   H10W-11: wininet InternetCreateUrlA/W embedded NULs & dw*Length==0 probes/cap
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>
#include <webservices.h>
#include <wininet.h>
#include <ole2.h>
#include <oleauto.h>
#include <msxml6.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

#ifndef WS_E_INVALID_FORMAT
#define WS_E_INVALID_FORMAT    ((HRESULT)0x803d0000L)
#define WS_E_INVALID_OPERATION ((HRESULT)0x803d0003L)
#define WS_E_QUOTA_EXCEEDED    ((HRESULT)0x803d0008L)
#endif

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

/* ---- Toggle-protect helper for off-lock / atomic fault-safety stress ---- */
typedef struct {
    void *page;
    DWORD prot_off;
    volatile LONG stop;
} ProtToggleCtx;

static DWORD WINAPI prot_toggle_thread(LPVOID arg)
{
    ProtToggleCtx *c = (ProtToggleCtx *)arg;
    DWORD oldp = 0;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        VirtualProtect(c->page, 4096, c->prot_off, &oldp);
        VirtualProtect(c->page, 4096, PAGE_READWRITE, &oldp);
    }
    VirtualProtect(c->page, 4096, PAGE_READWRITE, &oldp);
    return 0;
}

/* =========================================================================
 * H10W-1: WS_REPEATING_ELEMENT_FIELD_MAPPING overflow/cap, slotSz==0, maxItemCount
 * ========================================================================= */
typedef struct {
    ULONG count;
    void *items;
} TestRepeatStruct;

static HRESULT run_repeat_read(const char *xml, ULONG itemStructSize, const WS_ITEM_RANGE *range, ULONG *outCount)
{
    WS_HEAP *heap = NULL;
    WS_XML_READER *reader = NULL;
    HRESULT hr = WsCreateHeap(1024 * 1024, 0, NULL, 0, &heap, NULL);
    if (FAILED(hr)) return hr;
    hr = WsCreateReader(NULL, 0, &reader, NULL);
    if (FAILED(hr)) { WsFreeHeap(heap); return hr; }

    WS_XML_READER_TEXT_ENCODING enc;
    memset(&enc, 0, sizeof(enc));
    enc.encoding.encodingType = WS_XML_READER_ENCODING_TYPE_TEXT;
    enc.charSet = WS_CHARSET_UTF8;

    WS_XML_READER_BUFFER_INPUT inp;
    memset(&inp, 0, sizeof(inp));
    inp.input.inputType = WS_XML_READER_INPUT_TYPE_BUFFER;
    inp.encodedData = (void *)xml;
    inp.encodedDataSize = (ULONG)strlen(xml);

    hr = WsSetInput(reader, &enc.encoding, &inp.input, NULL, 0, NULL);
    if (SUCCEEDED(hr)) {
        WS_XML_STRING rootLoc = WS_XML_STRING_VALUE("root");
        WS_XML_STRING itemLoc = WS_XML_STRING_VALUE("item");
        WS_XML_STRING emptyNs = WS_XML_STRING_VALUE("");

        WS_STRUCT_DESCRIPTION itemDesc;
        memset(&itemDesc, 0, sizeof(itemDesc));
        itemDesc.size = itemStructSize;
        itemDesc.alignment = 1;
        itemDesc.fields = NULL;
        itemDesc.fieldCount = 0;

        WS_FIELD_DESCRIPTION f;
        memset(&f, 0, sizeof(f));
        f.mapping = WS_REPEATING_ELEMENT_FIELD_MAPPING;
        f.localName = NULL;
        f.ns = NULL;
        f.type = WS_STRUCT_TYPE;
        f.typeDescription = &itemDesc;
        f.offset = (ULONG)offsetof(TestRepeatStruct, items);
        f.options = 0;
        f.itemLocalName = &itemLoc;
        f.itemNs = &emptyNs;
        f.itemRange = (WS_ITEM_RANGE *)range;
        f.countOffset = (ULONG)offsetof(TestRepeatStruct, count);

        WS_FIELD_DESCRIPTION *fields[1] = { &f };
        WS_STRUCT_DESCRIPTION rootDesc;
        memset(&rootDesc, 0, sizeof(rootDesc));
        rootDesc.size = sizeof(TestRepeatStruct);
        rootDesc.alignment = sizeof(void *);
        rootDesc.fields = fields;
        rootDesc.fieldCount = 1;

        WS_ELEMENT_DESCRIPTION elemDesc;
        memset(&elemDesc, 0, sizeof(elemDesc));
        elemDesc.elementLocalName = &rootLoc;
        elemDesc.elementNs = &emptyNs;
        elemDesc.type = WS_STRUCT_TYPE;
        elemDesc.typeDescription = &rootDesc;

        TestRepeatStruct out;
        memset(&out, 0, sizeof(out));
        hr = WsReadElement(reader, &elemDesc, WS_READ_REQUIRED_VALUE, heap, &out, sizeof(out), NULL);
        if (SUCCEEDED(hr) && outCount) *outCount = out.count;
    }
    WsFreeReader(reader);
    WsFreeHeap(heap);
    return hr;
}

static void test_h10w1_repeating_element(void)
{
    ULONG cnt = 0;
    /* Normal repeating elements */
    WS_ITEM_RANGE r2 = { 0, 2 };
    HRESULT hr = run_repeat_read("<root><item/><item/></root>", 8, &r2, &cnt);
    CHECK(hr == S_OK && cnt == 2, "H10W-1 normal repeat failed: hr=0x%08lx cnt=%lu", (unsigned long)hr, (unsigned long)cnt);

    /* maxItemCount enforced inside loop */
    hr = run_repeat_read("<root><item/><item/><item/></root>", 8, &r2, &cnt);
    CHECK(hr == WS_E_INVALID_FORMAT, "H10W-1 maxItemCount exceeded: hr=0x%08lx", (unsigned long)hr);

    /* slotSz == 0 rejected */
    hr = run_repeat_read("<root><item/></root>", 0, NULL, &cnt);
    CHECK(hr == E_INVALIDARG, "H10W-1 slotSz==0 expected E_INVALIDARG, got 0x%08lx", (unsigned long)hr);

    /* Huge slotSz > kMaxXmlInputBytes (64 MiB) rejected cleanly (no 32-bit wrap or bad_alloc terminate) */
    hr = run_repeat_read("<root><item/><item/></root>", 0x05000000u, NULL, &cnt);
    CHECK(hr == WS_E_QUOTA_EXCEEDED, "H10W-1 80MiB slotSz expected WS_E_QUOTA_EXCEEDED, got 0x%08lx", (unsigned long)hr);

    /* i386 32-bit wraparound trigger: 0x80000008 * 2 wraps 32-bit size_t */
    hr = run_repeat_read("<root><item/><item/></root>", 0x80000008u, NULL, &cnt);
    CHECK(hr == WS_E_QUOTA_EXCEEDED, "H10W-1 0x80000008 slotSz expected WS_E_QUOTA_EXCEEDED, got 0x%08lx", (unsigned long)hr);
}

/* =========================================================================
 * H10W-2: resolve_dict_id length cap, index overflow & fault-safe copy
 * ========================================================================= */
static HRESULT read_bin_with_dict(const WS_XML_DICTIONARY *dict, const BYTE *bin, ULONG binLen)
{
    WS_XML_READER *reader = NULL;
    HRESULT hr = WsCreateReader(NULL, 0, &reader, NULL);
    if (FAILED(hr)) return hr;

    WS_XML_READER_BINARY_ENCODING enc;
    memset(&enc, 0, sizeof(enc));
    enc.encoding.encodingType = WS_XML_READER_ENCODING_TYPE_BINARY;
    enc.staticDictionary = (WS_XML_DICTIONARY *)dict;

    WS_XML_READER_BUFFER_INPUT inp;
    memset(&inp, 0, sizeof(inp));
    inp.input.inputType = WS_XML_READER_INPUT_TYPE_BUFFER;
    inp.encodedData = (void *)bin;
    inp.encodedDataSize = binLen;

    hr = WsSetInput(reader, &enc.encoding, &inp.input, NULL, 0, NULL);
    if (SUCCEEDED(hr)) {
        hr = WsReadNode(reader, NULL);
    }
    WsFreeReader(reader);
    return hr;
}

static void test_h10w2_dict_id(void)
{
    /* Valid binary XML ShortDictionaryElement (0x42, dictId=0 -> static idx 0), EndElement (0x01) */
    static const BYTE bin_id0[] = { 0x42, 0x00, 0x01 };
    WS_XML_STRING goodStr = { 4, (BYTE *)"root", NULL, 0 };
    WS_XML_DICTIONARY goodDict;
    memset(&goodDict, 0, sizeof(goodDict));
    goodDict.strings = &goodStr;
    goodDict.stringCount = 1;
    goodDict.isConst = TRUE;

    HRESULT hr = read_bin_with_dict(&goodDict, bin_id0, sizeof(bin_id0));
    CHECK(hr == S_OK, "H10W-2 valid custom dict failed: 0x%08lx", (unsigned long)hr);

    /* Oversized dict string length (> 64 MiB kMaxXmlInputBytes) with valid sparse VirtualAlloc */
    size_t bigSz = 65u * 1024u * 1024u;
    void *bigMem = VirtualAlloc(NULL, bigSz, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (bigMem) {
        WS_XML_STRING bigStr = { (ULONG)bigSz, (BYTE *)bigMem, NULL, 0 };
        WS_XML_DICTIONARY bigDict;
        memset(&bigDict, 0, sizeof(bigDict));
        bigDict.strings = &bigStr;
        bigDict.stringCount = 1;
        hr = read_bin_with_dict(&bigDict, bin_id0, sizeof(bin_id0));
        CHECK(FAILED(hr), "H10W-2 65MiB dict string must fail, got 0x%08lx", (unsigned long)hr);
        VirtualFree(bigMem, 0, MEM_RELEASE);
    }

    /* NULL bytes with non-zero length */
    WS_XML_STRING nullStr = { 16, NULL, NULL, 0 };
    WS_XML_DICTIONARY nullDict;
    memset(&nullDict, 0, sizeof(nullDict));
    nullDict.strings = &nullStr;
    nullDict.stringCount = 1;
    hr = read_bin_with_dict(&nullDict, bin_id0, sizeof(bin_id0));
    CHECK(FAILED(hr), "H10W-2 NULL bytes dict string must fail, got 0x%08lx", (unsigned long)hr);

    /* Unmapped bytes pointer */
    WS_XML_STRING badStr = { 16, (BYTE *)(uintptr_t)0x1000, NULL, 0 };
    WS_XML_DICTIONARY badDict;
    memset(&badDict, 0, sizeof(badDict));
    badDict.strings = &badStr;
    badDict.stringCount = 1;
    hr = read_bin_with_dict(&badDict, bin_id0, sizeof(bin_id0));
    CHECK(FAILED(hr), "H10W-2 unmapped bytes dict string must fail, got 0x%08lx", (unsigned long)hr);

    /* Huge idx overflowing idx * sizeof(WS_XML_STRING) on i386: mbint31 = 0x7FFFFFFE (rawId = 0x7FFFFFFE -> idx = 0x3FFFFFFF) */
    static const BYTE bin_huge_idx[] = { 0x42, 0xFE, 0xFF, 0xFF, 0xFF, 0x07, 0x01 };
    WS_XML_DICTIONARY hugeDict;
    memset(&hugeDict, 0, sizeof(hugeDict));
    hugeDict.strings = &goodStr;
    hugeDict.stringCount = 0x40000000u;
    hr = read_bin_with_dict(&hugeDict, bin_huge_idx, sizeof(bin_huge_idx));
    CHECK(FAILED(hr), "H10W-2 huge dict idx overflow must fail, got 0x%08lx", (unsigned long)hr);
}

/* =========================================================================
 * H10W-3: winhttp WinHttpCreateUrl probes/cap & WinHttpAddRequestHeadersEx cap
 * ========================================================================= */
typedef struct {
    DWORD dwStructSize;
    LPWSTR lpszScheme;
    DWORD dwSchemeLength;
    int nScheme;
    LPWSTR lpszHostName;
    DWORD dwHostNameLength;
    WORD nPort;
    LPWSTR lpszUserName;
    DWORD dwUserNameLength;
    LPWSTR lpszPassword;
    DWORD dwPasswordLength;
    LPWSTR lpszUrlPath;
    DWORD dwUrlPathLength;
    LPWSTR lpszExtraInfo;
    DWORD dwExtraInfoLength;
} WH_URL_COMPONENTSW;

typedef struct {
    const void *name;
    const void *value;
} WH_EXT_HEADER;

typedef BOOL  (WINAPI *PFN_WinHttpCreateUrl)(WH_URL_COMPONENTSW *, DWORD, LPWSTR, DWORD *);
typedef void *(WINAPI *PFN_WinHttpOpen)(LPCWSTR, DWORD, LPCWSTR, LPCWSTR, DWORD);
typedef void *(WINAPI *PFN_WinHttpConnect)(void *, LPCWSTR, WORD, DWORD);
typedef void *(WINAPI *PFN_WinHttpOpenRequest)(void *, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR *, DWORD);
typedef BOOL  (WINAPI *PFN_WinHttpCloseHandle)(void *);
typedef DWORD (WINAPI *PFN_WinHttpAddRequestHeadersEx)(void *, DWORD, ULONGLONG, ULONGLONG, DWORD, const WH_EXT_HEADER *);

static void test_h10w3_winhttp(void)
{
    HMODULE hm = LoadLibraryA("winhttp.dll");
    CHECK(hm != NULL, "LoadLibraryA(winhttp.dll) failed");
    if (!hm) return;

    PFN_WinHttpCreateUrl pCreateUrl = (PFN_WinHttpCreateUrl)GetProcAddress(hm, "WinHttpCreateUrl");
    PFN_WinHttpOpen pOpen = (PFN_WinHttpOpen)GetProcAddress(hm, "WinHttpOpen");
    PFN_WinHttpConnect pConnect = (PFN_WinHttpConnect)GetProcAddress(hm, "WinHttpConnect");
    PFN_WinHttpOpenRequest pOpenReq = (PFN_WinHttpOpenRequest)GetProcAddress(hm, "WinHttpOpenRequest");
    PFN_WinHttpCloseHandle pClose = (PFN_WinHttpCloseHandle)GetProcAddress(hm, "WinHttpCloseHandle");
    PFN_WinHttpAddRequestHeadersEx pAddEx = (PFN_WinHttpAddRequestHeadersEx)GetProcAddress(hm, "WinHttpAddRequestHeadersEx");
    CHECK(pCreateUrl && pOpen && pConnect && pOpenReq && pClose && pAddEx, "missing winhttp exports");
    if (!pCreateUrl || !pOpen || !pConnect || !pOpenReq || !pClose || !pAddEx) return;

    WCHAR out[128];
    DWORD len = 128;

    /* Unmapped uc / len / out pointers must fail cleanly with ERROR_INVALID_PARAMETER */
    SetLastError(0);
    CHECK(!pCreateUrl((WH_URL_COMPONENTSW *)(uintptr_t)0x1000, 0, out, &len) &&
          GetLastError() == ERROR_INVALID_PARAMETER,
          "H10W-3 unmapped uc GLE=%lu", (unsigned long)GetLastError());

    WH_URL_COMPONENTSW uc;
    memset(&uc, 0, sizeof(uc));
    uc.dwStructSize = sizeof(uc);
    uc.lpszHostName = (LPWSTR)L"example.com";
    SetLastError(0);
    CHECK(!pCreateUrl(&uc, 0, out, (DWORD *)(uintptr_t)0x1000) &&
          GetLastError() == ERROR_INVALID_PARAMETER,
          "H10W-3 unmapped len GLE=%lu", (unsigned long)GetLastError());

    len = 128;
    SetLastError(0);
    CHECK(!pCreateUrl(&uc, 0, (LPWSTR)(uintptr_t)0x1000, &len) &&
          GetLastError() == ERROR_INVALID_PARAMETER,
          "H10W-3 unmapped out GLE=%lu", (unsigned long)GetLastError());

    /* Uncapped huge dwHostNameLength (0x20000000 -> 1 GiB) rejected cleanly */
    memset(&uc, 0, sizeof(uc));
    uc.dwStructSize = sizeof(uc);
    uc.lpszHostName = (LPWSTR)L"a";
    uc.dwHostNameLength = 0x20000000u;
    len = 128;
    SetLastError(0);
    CHECK(!pCreateUrl(&uc, 0, out, &len) && GetLastError() == ERROR_INVALID_PARAMETER,
          "H10W-3 huge dwHostNameLength GLE=%lu", (unsigned long)GetLastError());

    /* Unmapped component pointer with dwLength == 0 */
    memset(&uc, 0, sizeof(uc));
    uc.dwStructSize = sizeof(uc);
    uc.lpszHostName = (LPWSTR)(uintptr_t)0x1000;
    uc.dwHostNameLength = 0;
    len = 128;
    SetLastError(0);
    CHECK(!pCreateUrl(&uc, 0, out, &len) && GetLastError() == ERROR_INVALID_PARAMETER,
          "H10W-3 unmapped host ptr GLE=%lu", (unsigned long)GetLastError());

    /* Valid non-NUL-terminated slice with explicit length */
    memset(&uc, 0, sizeof(uc));
    uc.dwStructSize = sizeof(uc);
    uc.nScheme = 1; /* HTTP */
    uc.lpszHostName = (LPWSTR)L"example.com/extra";
    uc.dwHostNameLength = 11;
    uc.nPort = 80;
    len = 128;
    CHECK(pCreateUrl(&uc, 0, out, &len) && wcscmp(out, L"http://example.com") == 0,
          "H10W-3 slice CreateUrl failed: '%ls' len=%lu", out, (unsigned long)len);

    /* WinHttpAddRequestHeadersEx: count > 65536 and combined > 16 MiB caps */
    void *hSess = pOpen(L"TestAgent", 0, NULL, NULL, 0);
    void *hConn = hSess ? pConnect(hSess, L"127.0.0.1", 80, 0) : NULL;
    void *hReq = hConn ? pOpenReq(hConn, L"GET", L"/", NULL, NULL, NULL, 0) : NULL;
    CHECK(hReq != NULL, "H10W-3 WinHttpOpenRequest failed");
    if (hReq) {
        /* Normal small header succeeds */
        WH_EXT_HEADER okHdr = { "X-Test", "hello" };
        DWORD r = pAddEx(hReq, 0x20000000u /* WINHTTP_ADDREQ_FLAG_ADD */, 0, 0, 1, &okHdr);
        CHECK(r == 0, "H10W-3 normal AddRequestHeadersEx failed: %lu", (unsigned long)r);

        /* count=70000 succeeds without artificial 65536 cap (H18D-10) */
        DWORD bigCnt = 70000u;
        WH_EXT_HEADER *arr = (WH_EXT_HEADER *)calloc(bigCnt, sizeof(WH_EXT_HEADER));
        if (arr) {
            for (DWORD i = 0; i < bigCnt; i++) { arr[i].name = "X-A"; arr[i].value = "1"; }
            r = pAddEx(hReq, 0x20000000u, 0, 0, bigCnt, arr);
            CHECK(r == 0, "H10W-3 count=70000 expected 0, got %lu", (unsigned long)r);
            free(arr);
        }

        /* Integer overflow count (0x40000000) still rejected cleanly with ERROR_INVALID_PARAMETER */
        r = pAddEx(hReq, 0x20000000u, 0, 0, 0x40000000u, &okHdr);
        CHECK(r == ERROR_INVALID_PARAMETER, "H10W-3 overflow count expected 87, got %lu", (unsigned long)r);

        /* 600 headers x 32000 bytes (~19.2 MiB) succeeds without artificial 16 MiB cap (H18D-10) */
        char *bigVal = (char *)malloc(32001);
        WH_EXT_HEADER *arr2 = (WH_EXT_HEADER *)calloc(600, sizeof(WH_EXT_HEADER));
        if (bigVal && arr2) {
            memset(bigVal, 'v', 32000);
            bigVal[32000] = '\0';
            for (int i = 0; i < 600; i++) { arr2[i].name = "X-Big"; arr2[i].value = bigVal; }
            r = pAddEx(hReq, 0x20000000u, 0, 0, 600, arr2);
            CHECK(r == 0, "H10W-3 19MiB combined expected 0, got %lu", (unsigned long)r);
        }
        free(arr2);
        free(bigVal);
        pClose(hReq);
    }
    if (hConn) pClose(hConn);
    if (hSess) pClose(hSess);
}

/* =========================================================================
 * H10W-5 (wininet half): HttpWebSocket* & HttpDuplicateDependencyHandle
 * ========================================================================= */
typedef DWORD (WINAPI *PFN_HttpOpenDependencyHandle)(HINTERNET, BOOL, HINTERNET *);
typedef DWORD (WINAPI *PFN_HttpDuplicateDependencyHandle)(HINTERNET, HINTERNET *);
typedef void  (WINAPI *PFN_HttpCloseDependencyHandle)(HINTERNET);
typedef DWORD (WINAPI *PFN_HttpWebSocketSend)(HINTERNET, DWORD, void *, DWORD);
typedef DWORD (WINAPI *PFN_HttpWebSocketReceive)(HINTERNET, void *, DWORD, DWORD *, DWORD *);
typedef DWORD (WINAPI *PFN_HttpWebSocketShutdown)(HINTERNET, USHORT, void *, DWORD);
typedef DWORD (WINAPI *PFN_HttpWebSocketClose)(HINTERNET, USHORT, void *, DWORD);

static void test_h10w5_wininet_ext(void)
{
    HMODULE hm = GetModuleHandleA("wininet.dll");
    if (!hm) hm = LoadLibraryA("wininet.dll");
    CHECK(hm != NULL, "LoadLibraryA(wininet.dll) failed");
    if (!hm) return;

    PFN_HttpOpenDependencyHandle pOpenDep = (PFN_HttpOpenDependencyHandle)GetProcAddress(hm, "HttpOpenDependencyHandle");
    PFN_HttpDuplicateDependencyHandle pDupDep = (PFN_HttpDuplicateDependencyHandle)GetProcAddress(hm, "HttpDuplicateDependencyHandle");
    PFN_HttpCloseDependencyHandle pCloseDep = (PFN_HttpCloseDependencyHandle)GetProcAddress(hm, "HttpCloseDependencyHandle");
    PFN_HttpWebSocketSend pWsSend = (PFN_HttpWebSocketSend)GetProcAddress(hm, "HttpWebSocketSend");
    PFN_HttpWebSocketReceive pWsRecv = (PFN_HttpWebSocketReceive)GetProcAddress(hm, "HttpWebSocketReceive");
    PFN_HttpWebSocketShutdown pWsShut = (PFN_HttpWebSocketShutdown)GetProcAddress(hm, "HttpWebSocketShutdown");
    PFN_HttpWebSocketClose pWsClose = (PFN_HttpWebSocketClose)GetProcAddress(hm, "HttpWebSocketClose");
    CHECK(pOpenDep && pDupDep && pCloseDep && pWsSend && pWsRecv && pWsShut && pWsClose, "missing wininet ext exports");
    if (!pOpenDep || !pDupDep || !pCloseDep || !pWsSend || !pWsRecv || !pWsShut || !pWsClose) return;

    HINTERNET hInet = InternetOpenA("Test", INTERNET_OPEN_TYPE_DIRECT, NULL, NULL, 0);
    HINTERNET hConn = hInet ? InternetConnectA(hInet, "127.0.0.1", 80, NULL, NULL, INTERNET_SERVICE_HTTP, 0, 0) : NULL;
    HINTERNET hReq = hConn ? HttpOpenRequestA(hConn, "GET", "/", NULL, NULL, NULL, 0, 0) : NULL;
    CHECK(hReq != NULL, "H10W-5 HttpOpenRequestA failed");

    if (hReq) {
        HINTERNET dep = NULL, dep2 = NULL;
        DWORD r = pOpenDep(hReq, FALSE, &dep);
        CHECK(r == 0 && dep != NULL, "H10W-5 HttpOpenDependencyHandle failed: %lu", (unsigned long)r);
        if (dep) {
            r = pDupDep(dep, &dep2);
            CHECK(r == 0 && dep2 != NULL && dep2 != dep, "H10W-5 HttpDuplicateDependencyHandle failed: %lu", (unsigned long)r);
            if (dep2) pCloseDep(dep2);

            /* Unmapped out_h rejected cleanly */
            r = pDupDep(dep, (HINTERNET *)(uintptr_t)0x1000);
            CHECK(r == ERROR_INVALID_PARAMETER, "H10W-5 unmapped out_h got %lu", (unsigned long)r);

            /* Concurrent PAGE_READONLY toggle stress on out_h: must never fault under g_inet_ext_mu */
            void *pg = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
            if (pg) {
                ProtToggleCtx tc = { pg, PAGE_READONLY, 0 };
                HANDLE th = CreateThread(NULL, 0, prot_toggle_thread, &tc, 0, NULL);
                DWORD t0 = GetTickCount();
                while (GetTickCount() - t0 < 40) {
                    HINTERNET *slot = (HINTERNET *)pg;
                    DWORD dr = pDupDep(dep, slot);
                    if (dr == 0) {
                        HINTERNET duped = *slot;
                        if (duped) pCloseDep(duped);
                    } else {
                        CHECK(dr == ERROR_INVALID_PARAMETER, "H10W-5 race dup unexpected err %lu", (unsigned long)dr);
                    }
                }
                InterlockedExchange(&tc.stop, 1);
                if (th) { WaitForSingleObject(th, 2000); CloseHandle(th); }
                VirtualFree(pg, 0, MEM_RELEASE);
            }
            pCloseDep(dep);
        }
        InternetCloseHandle(hReq);
    }
    if (hConn) InternetCloseHandle(hConn);
    if (hInet) InternetCloseHandle(hInet);

    /* HttpWebSocketSend/Receive/Shutdown/Close bad-buffer probes & off-lock snapshot */
    CHECK(pWsSend((HINTERNET)(uintptr_t)0x1234, 0, (void *)(uintptr_t)0x1000, 16) == ERROR_INVALID_PARAMETER,
          "H10W-5 WsSend unmapped buf");
    char okbuf[16] = "abc";
    CHECK(pWsSend((HINTERNET)(uintptr_t)0x1234, 0, okbuf, 3) == ERROR_INVALID_HANDLE,
          "H10W-5 WsSend invalid handle");
    DWORD got = 0, typ = 0;
    CHECK(pWsRecv((HINTERNET)(uintptr_t)0x1234, (void *)(uintptr_t)0x1000, 16, &got, &typ) == ERROR_INVALID_PARAMETER,
          "H10W-5 WsRecv unmapped buf");
    CHECK(pWsRecv((HINTERNET)(uintptr_t)0x1234, okbuf, 16, &got, &typ) == ERROR_INVALID_HANDLE,
          "H10W-5 WsRecv invalid handle");
    CHECK(pWsShut((HINTERNET)(uintptr_t)0x1234, 1000, (void *)(uintptr_t)0x1000, 4) == ERROR_INVALID_PARAMETER,
          "H10W-5 WsShutdown unmapped reason");
    CHECK(pWsShut((HINTERNET)(uintptr_t)0x1234, 1000, okbuf, 124) == ERROR_INVALID_PARAMETER,
          "H10W-5 WsShutdown len>123");
    CHECK(pWsShut((HINTERNET)(uintptr_t)0x1234, 1000, okbuf, 3) == ERROR_INVALID_HANDLE,
          "H10W-5 WsShutdown invalid handle");
    CHECK(pWsClose((HINTERNET)(uintptr_t)0x1234, 1000, (void *)(uintptr_t)0x1000, 4) == ERROR_INVALID_PARAMETER,
          "H10W-5 WsClose unmapped reason");
    CHECK(pWsClose((HINTERNET)(uintptr_t)0x1234, 1000, okbuf, 3) == ERROR_INVALID_HANDLE,
          "H10W-5 WsClose invalid handle");
}

/* =========================================================================
 * H10W-6: msxml_http SAFEARRAY cap & tt_http_write-before-start upload
 * ========================================================================= */
static const GUID CLSID_XMLHTTP60_LOCAL = { 0x88d96a0a, 0xf192, 0x11d4, { 0xa6, 0x5f, 0x00, 0x40, 0x96, 0x32, 0x51, 0xe5 } };
static const GUID IID_IXMLHTTPRequest_LOCAL = { 0xed8c108d, 0x4349, 0x11d2, { 0x91, 0xa4, 0x00, 0xc0, 0x4f, 0x79, 0x69, 0xe8 } };

typedef struct {
    SOCKET ls;
    char received[64];
    int received_len;
} MiniHttpCtx;

static DWORD WINAPI mini_http_server(LPVOID arg)
{
    MiniHttpCtx *ctx = (MiniHttpCtx *)arg;
    SOCKET cs = accept(ctx->ls, NULL, NULL);
    if (cs == INVALID_SOCKET) return 0;
    char buf[2048];
    int total = 0;
    int clen = -1;
    char *body = NULL;
    while (total < (int)sizeof(buf) - 1) {
        int r = recv(cs, buf + total, (int)sizeof(buf) - 1 - total, 0);
        if (r <= 0) break;
        total += r;
        buf[total] = '\0';
        if (!body) {
            char *hdr_end = strstr(buf, "\r\n\r\n");
            if (hdr_end) {
                body = hdr_end + 4;
                char *cl = strstr(buf, "Content-Length:");
                if (!cl) cl = strstr(buf, "content-length:");
                clen = cl ? atoi(cl + 15) : 0;
            }
        }
        if (body && (total - (int)(body - buf)) >= clen) break;
    }
    if (body && clen > 0) {
        int avail = total - (int)(body - buf);
        if (avail > clen) avail = clen;
        if (avail > (int)sizeof(ctx->received) - 1) avail = (int)sizeof(ctx->received) - 1;
        memcpy(ctx->received, body, avail);
        ctx->received[avail] = '\0';
        ctx->received_len = avail;
    }
    const char *resp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK";
    send(cs, resp, (int)strlen(resp), 0);
    closesocket(cs);
    return 0;
}

static void test_h10w6_msxml_http(void)
{
    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);

    SOCKET ls = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    CHECK(ls != INVALID_SOCKET && bind(ls, (struct sockaddr *)&sa, sizeof(sa)) == 0 && listen(ls, 4) == 0,
          "H10W-6 mini loopback listen failed");
    int salen = sizeof(sa);
    getsockname(ls, (struct sockaddr *)&sa, &salen);
    unsigned short port = ntohs(sa.sin_port);

    MiniHttpCtx srv;
    memset(&srv, 0, sizeof(srv));
    srv.ls = ls;
    HANDLE th = CreateThread(NULL, 0, mini_http_server, &srv, 0, NULL);

    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    IXMLHTTPRequest *req = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_XMLHTTP60_LOCAL, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLHTTPRequest_LOCAL, (void **)&req);
    CHECK(hr == S_OK && req != NULL, "H10W-6 CoCreateInstance XMLHTTP60 failed: 0x%08lx", (unsigned long)hr);
    if (req) {
        WCHAR url[128];
        swprintf(url, 128, L"http://127.0.0.1:%u/upload", (unsigned)port);
        BSTR bMethod = SysAllocString(L"POST");
        BSTR bUrl = SysAllocString(url);
        VARIANT vAsync, vEmpty;
        VariantInit(&vAsync); vAsync.vt = VT_BOOL; vAsync.boolVal = VARIANT_FALSE;
        VariantInit(&vEmpty);

        /* Oversized SAFEARRAY with unmapped tail past "x" must fail cleanly with E_INVALIDARG (no crash or artificial cap) */
        hr = IXMLHTTPRequest_open(req, bMethod, bUrl, vAsync, vEmpty, vEmpty);
        CHECK(hr == S_OK, "H10W-6 open(1) failed: 0x%08lx", (unsigned long)hr);
        SAFEARRAY fakeSa;
        memset(&fakeSa, 0, sizeof(fakeSa));
        fakeSa.cDims = 1;
        fakeSa.cbElements = 1;
        fakeSa.pvData = (void *)"x";
        fakeSa.rgsabound[0].cElements = 0x11000000u; /* 272 MiB > 256 MiB */
        VARIANT vBig;
        VariantInit(&vBig);
        vBig.vt = VT_ARRAY | VT_UI1;
        vBig.parray = &fakeSa;
        hr = IXMLHTTPRequest_send(req, vBig);
        CHECK(hr == E_INVALIDARG, "H10W-6 >256MiB unmapped SAFEARRAY expected E_INVALIDARG, got 0x%08lx", (unsigned long)hr);

        /* Valid small SAFEARRAY POST succeeds end-to-end via tt_http_write-before-start */
        hr = IXMLHTTPRequest_open(req, bMethod, bUrl, vAsync, vEmpty, vEmpty);
        CHECK(hr == S_OK, "H10W-6 open(2) failed: 0x%08lx", (unsigned long)hr);
        SAFEARRAYBOUND sb = { 9, 0 };
        SAFEARRAY *goodSa = SafeArrayCreate(VT_UI1, 1, &sb);
        CHECK(goodSa != NULL, "SafeArrayCreate failed");
        if (goodSa) {
            void *pv = NULL;
            SafeArrayAccessData(goodSa, &pv);
            memcpy(pv, "h10w6body", 9);
            SafeArrayUnaccessData(goodSa);
            VARIANT vBody;
            VariantInit(&vBody);
            vBody.vt = VT_ARRAY | VT_UI1;
            vBody.parray = goodSa;
            hr = IXMLHTTPRequest_send(req, vBody);
            LONG status = 0;
            if (SUCCEEDED(hr)) IXMLHTTPRequest_get_status(req, &status);
            CHECK(hr == S_OK && status == 200, "H10W-6 valid POST failed: hr=0x%08lx status=%ld", (unsigned long)hr, (long)status);
            SafeArrayDestroy(goodSa);
        }

        SysFreeString(bMethod);
        SysFreeString(bUrl);
        IXMLHTTPRequest_Release(req);
    }
    CoUninitialize();

    if (th) { WaitForSingleObject(th, 3000); CloseHandle(th); }
    closesocket(ls);
    CHECK(srv.received_len == 9 && memcmp(srv.received, "h10w6body", 9) == 0,
          "H10W-6 server received '%.*s' (len=%d)", srv.received_len, srv.received, srv.received_len);
    WSACleanup();
}

/* =========================================================================
 * H10W-7: ws2_32_ext WahReferenceContextByHandle fault-safe atomic inc under wt->mu
 * ========================================================================= */
typedef struct {
    HANDLE Handle;
    LONG RefCount;
} TEST_WAH_CTX;

typedef DWORD (WINAPI *PFN_WahCreateHandleContextTable)(void **);
typedef DWORD (WINAPI *PFN_WahDestroyHandleContextTable)(void *);
typedef TEST_WAH_CTX *(WINAPI *PFN_WahInsertHandleContext)(void *, TEST_WAH_CTX *);
typedef TEST_WAH_CTX *(WINAPI *PFN_WahReferenceContextByHandle)(void *, HANDLE);
typedef DWORD (WINAPI *PFN_WahRemoveHandleContext)(void *, TEST_WAH_CTX *);

static void test_h10w7_wah_ref(void)
{
    HMODULE hm = LoadLibraryA("ws2_32.dll");
    CHECK(hm != NULL, "LoadLibraryA(ws2_32.dll) failed");
    if (!hm) return;

    PFN_WahCreateHandleContextTable pCreate = (PFN_WahCreateHandleContextTable)GetProcAddress(hm, "WahCreateHandleContextTable");
    PFN_WahDestroyHandleContextTable pDestroy = (PFN_WahDestroyHandleContextTable)GetProcAddress(hm, "WahDestroyHandleContextTable");
    PFN_WahInsertHandleContext pInsert = (PFN_WahInsertHandleContext)GetProcAddress(hm, "WahInsertHandleContext");
    PFN_WahReferenceContextByHandle pRef = (PFN_WahReferenceContextByHandle)GetProcAddress(hm, "WahReferenceContextByHandle");
    PFN_WahRemoveHandleContext pRemove = (PFN_WahRemoveHandleContext)GetProcAddress(hm, "WahRemoveHandleContext");
    CHECK(pCreate && pDestroy && pInsert && pRef && pRemove, "missing Wah* exports");
    if (!pCreate || !pDestroy || !pInsert || !pRef || !pRemove) return;

    void *tbl = NULL;
    CHECK(pCreate(&tbl) == 0 && tbl != NULL, "H10W-7 WahCreateHandleContextTable failed");
    if (!tbl) return;

    TEST_WAH_CTX *ctx = (TEST_WAH_CTX *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(ctx != NULL, "H10W-7 VirtualAlloc failed");
    if (ctx) {
        ctx->Handle = (HANDLE)(uintptr_t)0x1234;
        ctx->RefCount = 1;
        CHECK(pInsert(tbl, ctx) == ctx, "H10W-7 WahInsertHandleContext failed");

        /* Normal ref increments RefCount */
        CHECK(pRef(tbl, ctx->Handle) == ctx && ctx->RefCount == 2,
              "H10W-7 normal ref failed: ref=%ld", (long)ctx->RefCount);

        /* PAGE_READONLY must return NULL and not increment or crash */
        DWORD oldp = 0;
        VirtualProtect(ctx, 4096, PAGE_READONLY, &oldp);
        CHECK(pRef(tbl, ctx->Handle) == NULL && ctx->RefCount == 2,
              "H10W-7 PAGE_READONLY expected NULL, ref=%ld", (long)ctx->RefCount);
        VirtualProtect(ctx, 4096, PAGE_READWRITE, &oldp);

        /* Concurrent VirtualProtect PAGE_READONLY <-> PAGE_READWRITE race stress */
        ctx->RefCount = 1;
        ProtToggleCtx tc = { ctx, PAGE_READONLY, 0 };
        HANDLE th = CreateThread(NULL, 0, prot_toggle_thread, &tc, 0, NULL);
        LONG hits = 0;
        DWORD t0 = GetTickCount();
        while (GetTickCount() - t0 < 60) {
            TEST_WAH_CTX *got = pRef(tbl, (HANDLE)(uintptr_t)0x1234);
            if (got) {
                CHECK(got == ctx, "H10W-7 race returned wrong ptr");
                hits++;
            }
        }
        InterlockedExchange(&tc.stop, 1);
        if (th) { WaitForSingleObject(th, 2000); CloseHandle(th); }
        CHECK(ctx->RefCount == 1 + hits, "H10W-7 RefCount mismatch after race: %ld vs %ld",
              (long)ctx->RefCount, (long)(1 + hits));

        pRemove(tbl, ctx);
        VirtualFree(ctx, 0, MEM_RELEASE);
    }
    pDestroy(tbl);
}

/* =========================================================================
 * H10W-8: webservices Ws*ErrorProperty/String & urlmon GetSoftwareUpdateInfo
 * ========================================================================= */
typedef struct {
    ULONG cbSize;
    DWORD dwFlags;
    DWORD dwAdState;
    LPWSTR szTitle;
    LPWSTR szAbstract;
    LPWSTR szHREF;
    DWORD dwInstalledVersionMS;
    DWORD dwInstalledVersionLS;
    DWORD dwUpdateVersionMS;
    DWORD dwUpdateVersionLS;
    DWORD dwAdvertisedVersionMS;
    DWORD dwAdvertisedVersionLS;
    DWORD dwReserved;
} TEST_SOFTDISTINFO;

typedef HRESULT (WINAPI *PFN_SetSoftDist)(LPCWSTR, DWORD, DWORD, DWORD);
typedef HRESULT (WINAPI *PFN_GetSoftDist)(LPCWSTR, TEST_SOFTDISTINFO *);

static void test_h10w8_offlock_guest(void)
{
    /* webservices.cpp: WsGetErrorProperty / WsSetErrorProperty / WsGetErrorString / WsGetFaultErrorProperty */
    WS_ERROR *err = NULL;
    CHECK(WsCreateError(NULL, 0, &err) == S_OK && err != NULL, "H10W-8 WsCreateError failed");
    if (err) {
        HRESULT codeIn = (HRESULT)0x80070057L, codeOut = 0;
        CHECK(WsSetErrorProperty(err, WS_ERROR_PROPERTY_ORIGINAL_ERROR_CODE, &codeIn, sizeof(codeIn)) == S_OK,
              "H10W-8 WsSetErrorProperty failed");
        CHECK(WsGetErrorProperty(err, WS_ERROR_PROPERTY_ORIGINAL_ERROR_CODE, &codeOut, sizeof(codeOut)) == S_OK && codeOut == codeIn,
              "H10W-8 WsGetErrorProperty orig code mismatch");

        WCHAR msg[] = L"hello err";
        WS_STRING wsMsg = WS_STRING_VALUE(msg);
        CHECK(WsAddErrorString(err, &wsMsg) == S_OK, "H10W-8 WsAddErrorString failed");

        ULONG strCnt = 0;
        CHECK(WsGetErrorProperty(err, WS_ERROR_PROPERTY_STRING_COUNT, &strCnt, sizeof(strCnt)) == S_OK && strCnt == 1,
              "H10W-8 WsGetErrorProperty string count mismatch: %lu", (unsigned long)strCnt);

        WS_STRING gotStr;
        memset(&gotStr, 0, sizeof(gotStr));
        CHECK(WsGetErrorString(err, 0, &gotStr) == S_OK && gotStr.length == 9 && wcsncmp(gotStr.chars, L"hello err", 9) == 0,
              "H10W-8 WsGetErrorString mismatch");

        WS_XML_STRING actIn = WS_XML_STRING_VALUE("urn:act");
        WS_XML_STRING actOut;
        memset(&actOut, 0, sizeof(actOut));
        CHECK(WsSetFaultErrorProperty(err, WS_FAULT_ERROR_PROPERTY_ACTION, &actIn, sizeof(actIn)) == S_OK,
              "H10W-8 WsSetFaultErrorProperty failed");
        CHECK(WsGetFaultErrorProperty(err, WS_FAULT_ERROR_PROPERTY_ACTION, &actOut, sizeof(actOut)) == S_OK &&
              actOut.length == 7 && memcmp(actOut.bytes, "urn:act", 7) == 0,
              "H10W-8 WsGetFaultErrorProperty action mismatch");

        /* Concurrent VirtualProtect PAGE_NOACCESS race on guest output/input buffers */
        void *pg = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        if (pg) {
            ProtToggleCtx tc = { pg, PAGE_NOACCESS, 0 };
            HANDLE th = CreateThread(NULL, 0, prot_toggle_thread, &tc, 0, NULL);
            DWORD t0 = GetTickCount();
            while (GetTickCount() - t0 < 40) {
                HRESULT r1 = WsGetErrorProperty(err, WS_ERROR_PROPERTY_STRING_COUNT, pg, sizeof(ULONG));
                HRESULT r2 = WsSetErrorProperty(err, WS_ERROR_PROPERTY_ORIGINAL_ERROR_CODE, pg, sizeof(HRESULT));
                HRESULT r3 = WsGetErrorString(err, 0, (WS_STRING *)pg);
                HRESULT r4 = WsGetFaultErrorProperty(err, WS_FAULT_ERROR_PROPERTY_ACTION, pg, sizeof(WS_XML_STRING));
                CHECK(r1 == S_OK || r1 == E_INVALIDARG, "H10W-8 r1=0x%08lx", (unsigned long)r1);
                CHECK(r2 == S_OK || r2 == E_INVALIDARG, "H10W-8 r2=0x%08lx", (unsigned long)r2);
                CHECK(r3 == S_OK || r3 == E_INVALIDARG, "H10W-8 r3=0x%08lx", (unsigned long)r3);
                CHECK(r4 == S_OK || r4 == E_INVALIDARG, "H10W-8 r4=0x%08lx", (unsigned long)r4);
            }
            InterlockedExchange(&tc.stop, 1);
            if (th) { WaitForSingleObject(th, 2000); CloseHandle(th); }
            VirtualFree(pg, 0, MEM_RELEASE);
        }
        WsFreeError(err);
    }

    /* urlmon.cpp: SetSoftwareUpdateAdvertisementState / GetSoftwareUpdateInfo */
    HMODULE hm = LoadLibraryA("urlmon.dll");
    CHECK(hm != NULL, "LoadLibraryA(urlmon.dll) failed");
    if (hm) {
        PFN_SetSoftDist pSet = (PFN_SetSoftDist)GetProcAddress(hm, "SetSoftwareUpdateAdvertisementState");
        PFN_GetSoftDist pGet = (PFN_GetSoftDist)GetProcAddress(hm, "GetSoftwareUpdateInfo");
        CHECK(pSet && pGet, "missing urlmon SoftDist exports");
        if (pSet && pGet) {
            CHECK(pSet(L"h10w8-unit", 2, 0x00010002u, 0x00030004u) == S_OK, "H10W-8 SetSoftwareUpdateAdvertisementState failed");
            TEST_SOFTDISTINFO sdi;
            memset(&sdi, 0, sizeof(sdi));
            sdi.cbSize = sizeof(sdi);
            CHECK(pGet(L"h10w8-unit", &sdi) == S_OK &&
                  sdi.dwAdState == 2 && sdi.dwAdvertisedVersionMS == 0x00010002u && sdi.dwAdvertisedVersionLS == 0x00030004u,
                  "H10W-8 GetSoftwareUpdateInfo mismatch: st=%lu ms=0x%lx ls=0x%lx",
                  (unsigned long)sdi.dwAdState, (unsigned long)sdi.dwAdvertisedVersionMS, (unsigned long)sdi.dwAdvertisedVersionLS);

            /* Unknown unit returns S_FALSE */
            CHECK(pGet(L"h10w8-unknown-unit", &sdi) == S_FALSE, "H10W-8 unknown unit expected S_FALSE");

            /* Unmapped psdi returns E_POINTER */
            CHECK(pGet(L"h10w8-unit", (TEST_SOFTDISTINFO *)(uintptr_t)0x1000) == E_POINTER,
                  "H10W-8 unmapped psdi expected E_POINTER");

            /* Concurrent PAGE_NOACCESS race on psdi: must never fault under g_urlmon_ext_lock */
            TEST_SOFTDISTINFO *pg = (TEST_SOFTDISTINFO *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
            if (pg) {
                pg->cbSize = sizeof(*pg);
                ProtToggleCtx tc = { pg, PAGE_READONLY, 0 };
                HANDLE th = CreateThread(NULL, 0, prot_toggle_thread, &tc, 0, NULL);
                DWORD t0 = GetTickCount();
                while (GetTickCount() - t0 < 40) {
                    HRESULT gr = pGet(L"h10w8-unit", pg);
                    CHECK(gr == S_OK || gr == E_POINTER || gr == E_INVALIDARG,
                          "H10W-8 urlmon race unexpected hr=0x%08lx", (unsigned long)gr);
                }
                InterlockedExchange(&tc.stop, 1);
                if (th) { WaitForSingleObject(th, 2000); CloseHandle(th); }
                VirtualFree(pg, 0, MEM_RELEASE);
            }
        }
    }
}

/* =========================================================================
 * H10W-11: wininet InternetCreateUrlA/W embedded NULs & dw*Length==0 probes
 * ========================================================================= */
static void test_h10w11_inet_create_url(void)
{
    /* Embedded NUL in ANSI components when dw*Length > strlen(s): must NOT embed NULs */
    {
        URL_COMPONENTSA uc;
        memset(&uc, 0, sizeof(uc));
        uc.dwStructSize = sizeof(uc);
        uc.nScheme = INTERNET_SCHEME_HTTP;
        char host[] = "abc\0def";
        char path[] = "/p\0junk";
        uc.lpszHostName = host;
        uc.dwHostNameLength = 7;
        uc.lpszUrlPath = path;
        uc.dwUrlPathLength = 7;
        uc.nPort = 80;
        char out[64];
        memset(out, 0x55, sizeof(out));
        DWORD len = sizeof(out);
        BOOL ok = InternetCreateUrlA(&uc, 0, out, &len);
        CHECK(ok && len == 12 && strcmp(out, "http://abc/p") == 0,
              "H10W-11 InternetCreateUrlA embedded NUL: ok=%d len=%lu out='%s'",
              ok, (unsigned long)len, out);
    }

    /* Embedded NUL in Unicode components when dw*Length > wcslen(s) */
    {
        URL_COMPONENTSW uc;
        memset(&uc, 0, sizeof(uc));
        uc.dwStructSize = sizeof(uc);
        uc.nScheme = INTERNET_SCHEME_HTTP;
        WCHAR host[] = L"abc\0def";
        WCHAR path[] = L"/p\0junk";
        uc.lpszHostName = host;
        uc.dwHostNameLength = 7;
        uc.lpszUrlPath = path;
        uc.dwUrlPathLength = 7;
        uc.nPort = 80;
        WCHAR out[64];
        memset(out, 0x55, sizeof(out));
        DWORD len = 64;
        BOOL ok = InternetCreateUrlW(&uc, 0, out, &len);
        CHECK(ok && len == 12 && wcscmp(out, L"http://abc/p") == 0,
              "H10W-11 InternetCreateUrlW embedded NUL: ok=%d len=%lu out='%ls'",
              ok, (unsigned long)len, out);
    }

    /* Non-NUL-terminated slice with explicit length still works */
    {
        URL_COMPONENTSA uc;
        memset(&uc, 0, sizeof(uc));
        uc.dwStructSize = sizeof(uc);
        uc.nScheme = INTERNET_SCHEME_HTTP;
        uc.lpszHostName = (char *)"example.com/rest";
        uc.dwHostNameLength = 11;
        uc.nPort = 80;
        char out[64];
        DWORD len = sizeof(out);
        CHECK(InternetCreateUrlA(&uc, 0, out, &len) && len == 18 && strcmp(out, "http://example.com") == 0,
              "H10W-11 ANSI slice failed: len=%lu out='%s'", (unsigned long)len, out);
    }

    /* Unmapped component pointer when dw*Length == 0 rejected cleanly (no crash) */
    {
        URL_COMPONENTSA uc;
        memset(&uc, 0, sizeof(uc));
        uc.dwStructSize = sizeof(uc);
        uc.nScheme = INTERNET_SCHEME_HTTP;
        uc.lpszHostName = (char *)(uintptr_t)0x1000;
        uc.dwHostNameLength = 0;
        char out[64];
        DWORD len = sizeof(out);
        SetLastError(0);
        CHECK(!InternetCreateUrlA(&uc, 0, out, &len) && GetLastError() == ERROR_INVALID_PARAMETER,
              "H10W-11 unmapped ANSI host GLE=%lu", (unsigned long)GetLastError());

        URL_COMPONENTSW ucw;
        memset(&ucw, 0, sizeof(ucw));
        ucw.dwStructSize = sizeof(ucw);
        ucw.nScheme = INTERNET_SCHEME_HTTP;
        ucw.lpszHostName = (LPWSTR)(uintptr_t)0x1000;
        ucw.dwHostNameLength = 0;
        WCHAR wout[64];
        len = 64;
        SetLastError(0);
        CHECK(!InternetCreateUrlW(&ucw, 0, wout, &len) && GetLastError() == ERROR_INVALID_PARAMETER,
              "H10W-11 unmapped W host GLE=%lu", (unsigned long)GetLastError());

        /* Unmapped uc / len / out pointers rejected cleanly */
        SetLastError(0);
        CHECK(!InternetCreateUrlA((URL_COMPONENTSA *)(uintptr_t)0x1000, 0, out, &len) &&
              GetLastError() == ERROR_INVALID_PARAMETER,
              "H10W-11 unmapped uc GLE=%lu", (unsigned long)GetLastError());
    }
}

int main(int argc, char **argv)
{
    const char *only = argc > 1 ? argv[1] : NULL;
    if (!only || strcmp(only, "h10w1") == 0)  test_h10w1_repeating_element();
    if (!only || strcmp(only, "h10w2") == 0)  test_h10w2_dict_id();
    if (!only || strcmp(only, "h10w3") == 0)  test_h10w3_winhttp();
    if (!only || strcmp(only, "h10w5") == 0)  test_h10w5_wininet_ext();
    if (!only || strcmp(only, "h10w6") == 0)  test_h10w6_msxml_http();
    if (!only || strcmp(only, "h10w7") == 0)  test_h10w7_wah_ref();
    if (!only || strcmp(only, "h10w8") == 0)  test_h10w8_offlock_guest();
    if (!only || strcmp(only, "h10w11") == 0) test_h10w11_inet_create_url();

    if (g_fails) {
        fprintf(stderr, "TEST_H10_W1C_WEB_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H10_W1C_WEB_1440 OK\n");
    return 0;
}
