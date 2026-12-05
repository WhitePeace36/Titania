/* urlmon (src/urlmon.cpp): FindMimeFromData, the MIME sniffer (topic 231: it was missing). Every known
 * signature, proposals (unknown, known, ambiguous), URL extensions from the registry, the 256-byte scan
 * limit, data that ends exactly at a page that cannot be read, and the argument failures. */
#define COBJMACROS
#include <initguid.h>
#include <stdio.h>
#include <string.h>
#include <windows.h>
#include <urlmon.h>

#ifndef FMFD_RESPECTTEXTPLAIN
#define FMFD_RESPECTTEXTPLAIN 0x10
#endif
#ifndef FMFD_RETURNUPDATEDIMGMIMES
#define FMFD_RETURNUPDATEDIMGMIMES 0x20
#endif

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

/* the sniffed type of (data, size) with an optional URL, proposal and flags; "" on failure, hr in *phr */
static const WCHAR *mime(const WCHAR *url, const void *data, DWORD size, const WCHAR *proposed, DWORD flags, HRESULT *phr)
{
    static WCHAR last[128];
    WCHAR *out = (WCHAR *)0xdeadbeef;
    HRESULT hr = FindMimeFromData(NULL, url, (void *)data, size, proposed, flags, &out, 0);
    if (phr) *phr = hr;
    last[0] = 0;
    if (SUCCEEDED(hr)) {
        if (out && out != (WCHAR *)0xdeadbeef) { lstrcpynW(last, out, 128); CoTaskMemFree(out); }
        else wcscpy(last, L"<bad out>");
    } else if (out != NULL) wcscpy(last, L"<out not cleared>");
    return last;
}
#define SNIFF(data, size) mime(NULL, data, size, NULL, 0, NULL)

static void test_args(void)
{
    WCHAR *out = (WCHAR *)0xdeadbeef;
    CHECK(FindMimeFromData(NULL, L"a.htm", (void *)"x", 1, NULL, 0, NULL, 0) == E_INVALIDARG);
    CHECK(FindMimeFromData(NULL, NULL, NULL, 0, NULL, 0, &out, 0) == E_INVALIDARG && out == NULL);
    out = (WCHAR *)0xdeadbeef;
    CHECK(FindMimeFromData(NULL, NULL, NULL, 16, L"text/html", 0, &out, 0) == E_INVALIDARG && out == NULL);   /* a size without a buffer */
    HRESULT hr;
    /* a buffer of 0 bytes: the proposal, else E_FAIL (out NULL); the URL is not looked at (Wine; review 231 L1, bug:
     * x.htm gave text/html) */
    CHECK(!wcscmp(mime(NULL, "GIF89a", 0, NULL, 0, &hr), L"") && hr == E_FAIL);
    CHECK(!wcscmp(mime(NULL, "GIF89a", 0, L"application/json", 0, &hr), L"application/json") && hr == S_OK);
    CHECK(!wcscmp(mime(L"x.htm", "GIF89a", 0, NULL, 0, &hr), L"") && hr == E_FAIL);
    CHECK(!wcscmp(mime(L"x.htm", "GIF89a", 0, L"image/png", 0, &hr), L"image/png") && hr == S_OK);
    /* no buffer: the proposal, else the URL's type, else E_FAIL */
    CHECK(!wcscmp(mime(L"x.htm", NULL, 0, NULL, 0, &hr), L"text/html") && hr == S_OK);
    CHECK(!wcscmp(mime(L"x.htm", NULL, 0, L"image/png", 0, &hr), L"image/png") && hr == S_OK);
    CHECK(!wcscmp(mime(L"x.nosuchext247", NULL, 0, NULL, 0, &hr), L"") && hr == E_FAIL);
    /* the proposal compares case-insensitively: a known type sniffed (the canonical name back), an ambiguous one
     * (text/plain, application/octet-stream) sniffed over (review 231 L2, bug: unknown, returned as it came) */
    CHECK(!wcscmp(mime(NULL, "GIF89a", 6, L"IMAGE/GIF", 0, &hr), L"image/gif") && hr == S_OK);
    CHECK(!wcscmp(mime(NULL, "<html><body>", 12, L"Text/HTML", 0, &hr), L"text/html") && hr == S_OK);
    CHECK(!wcscmp(mime(NULL, "GIF89a", 6, L"Text/Plain", 0, &hr), L"image/gif") && hr == S_OK);
    CHECK(!wcscmp(mime(NULL, "GIF89a", 6, L"APPLICATION/Octet-Stream", 0, &hr), L"image/gif") && hr == S_OK);
    CHECK(!wcscmp(mime(NULL, "GIF89a", 6, L"TEXT/PLAIN", FMFD_RESPECTTEXTPLAIN, &hr), L"TEXT/PLAIN") && hr == S_OK);
    CHECK(!wcscmp(mime(NULL, "GIF89a", 6, L"Image/GIFX", 0, &hr), L"Image/GIFX") && hr == S_OK);   /* not a prefix match */
    /* an empty proposal is no proposal */
    CHECK(!wcscmp(mime(NULL, "GIF89a", 0, L"", 0, &hr), L"") && hr == E_FAIL);
    CHECK(!wcscmp(mime(NULL, "GIF89a", 6, L"", 0, &hr), L"image/gif") && hr == S_OK);
    /* the reserved argument and unknown flags change nothing */
    out = NULL;
    CHECK(FindMimeFromData(NULL, NULL, (void *)"%PDF-1.4", 8, NULL, 0x80000000, &out, 0xffffffff) == S_OK && out && !wcscmp(out, L"application/pdf"));
    CoTaskMemFree(out);
    /* the bind context is not used */
    out = NULL;
    CHECK(FindMimeFromData((LPBC)0x1234, NULL, (void *)"%PDF", 4, NULL, 0, &out, 0) == S_OK && out && !wcscmp(out, L"application/pdf"));
    CoTaskMemFree(out);
}

static void test_signatures(void)
{
    static const struct { const char *data; DWORD size; const WCHAR *mime; } t[] = {
        { "GIF87a....", 10, L"image/gif" }, { "GIF89a", 6, L"image/gif" },
        { "\xFF\xD8\xFF\xE0", 4, L"image/pjpeg" },
        { "\x89PNG\r\n\x1A\n\0\0", 10, L"image/x-png" },
        { "II\x2A\0xxxx", 8, L"image/tiff" }, { "MM\0\x2Axxxx", 8, L"image/tiff" },
        { "BM\x36\0\0\0\0\0\0\0\x36", 11, L"image/bmp" },
        { "\xD7\xCD\xC6\x9A\0\0", 6, L"image/x-wmf" }, { "\x01\0\x09\0\0\x03\0\0", 8, L"image/x-wmf" },
        { "RIFF\0\0\0\0WAVEfmt ", 16, L"audio/wav" }, { "RIFF\0\0\0\0AVI LIST", 16, L"video/avi" },
        { "FORM\0\0\0\0AIFFCOMM", 16, L"audio/x-aiff" }, { ".snd\0\0\0\x18", 8, L"audio/basic" }, { "MThd\0\0\0\x06", 8, L"audio/mid" },
        { "\0\0\x01\xBA\x44", 5, L"video/mpeg" }, { "\0\0\x01\xB3\x44", 5, L"video/mpeg" },
        { "%!PS-Adobe-3.0", 14, L"application/postscript" }, { "%PDF-1.7", 8, L"application/pdf" },
        { "PK\x03\x04\x14\0", 6, L"application/x-zip-compressed" }, { "\x1F\x8B\x08\0", 4, L"application/x-gzip-compressed" },
        { "\x1F\x9D\x90", 3, L"application/x-compressed" }, { "\xCA\xFE\xBA\xBE\0\0", 6, L"application/java" },
        { "MZ\x90\0\x03\0", 6, L"application/x-msdownload" }, { "{\\rtf1\\ansi", 11, L"text/richtext" },
        { "<html><body>hi</body></html>", 28, L"text/html" }, { "<HTML>", 6, L"text/html" }, { "<!DOCTYPE html>\n<p>", 19, L"text/html" },
        { "plain words then <body>", 23, L"text/html" },   /* HTML anywhere in the scanned bytes */
        { "<a href=\"x\">", 12, L"text/html" }, { "<a hrefx", 8, L"text/plain" }, { "<html", 5, L"text/html" },   /* a tag at the very end */
        { "<preview>", 9, L"text/plain" },   /* "<pre" must end there */
        { "<?xml version=\"1.0\"?><r/>", 25, L"text/xml" },
        { "Hello, world!\r\n\tTabbed\f", 23, L"text/plain" },
        { "text\0with a NUL", 15, L"application/octet-stream" }, { "\x01\x02\x03", 3, L"application/octet-stream" },
        { "x", 1, L"text/plain" }, { "\0", 1, L"application/octet-stream" },
        /* cut-off signatures are not matched */
        { "GIF89", 5, L"text/plain" }, { "RIFF\0\0\0\0WAV", 11, L"application/octet-stream" }, { "BM\0\0\0\0\0\0\0", 9, L"application/octet-stream" },
        { "BM\x36\0\0\0\x01\0\0\0", 10, L"application/octet-stream" },   /* BM with non-zero reserved words */
    };
    for (unsigned i = 0; i < sizeof t / sizeof *t; i++) {
        const WCHAR *got = SNIFF(t[i].data, t[i].size);
        if (wcscmp(got, t[i].mime)) { printf("FAIL signature %u: %ls (expected %ls)\n", i, got, t[i].mime); fails++; }
    }
    /* an EMF header: type 1 and " EMF" at offset 40 */
    BYTE emf[88] = { 1, 0, 0, 0 };
    memcpy(emf + 40, " EMF", 4);
    CHECK(!wcscmp(SNIFF(emf, sizeof emf), L"image/x-emf"));
    CHECK(wcscmp(SNIFF(emf, 43), L"image/x-emf"));   /* ends inside " EMF" */
    /* FMFD_RETURNUPDATEDIMGMIMES: the current names of the JPEG and PNG types */
    CHECK(!wcscmp(mime(NULL, "\xFF\xD8\xFF\xE1", 4, NULL, FMFD_RETURNUPDATEDIMGMIMES, NULL), L"image/jpeg"));
    CHECK(!wcscmp(mime(NULL, "\x89PNG\r\n\x1A\n", 8, NULL, FMFD_RETURNUPDATEDIMGMIMES, NULL), L"image/png"));
    CHECK(!wcscmp(mime(NULL, "GIF89a", 6, NULL, FMFD_RETURNUPDATEDIMGMIMES, NULL), L"image/gif"));
}

static void test_scan_limit(void)
{
    char buf[1024];
    memset(buf, 'a', sizeof buf);
    memcpy(buf + 250, "<body>", 6);
    CHECK(!wcscmp(SNIFF(buf, sizeof buf), L"text/html"));   /* inside the first 256 bytes */
    memset(buf, 'a', sizeof buf);
    memcpy(buf + 256, "<body>", 6);
    CHECK(!wcscmp(SNIFF(buf, sizeof buf), L"text/plain"));   /* past them: not seen */
    memset(buf, 'a', sizeof buf);
    buf[300] = 0;
    CHECK(!wcscmp(SNIFF(buf, sizeof buf), L"text/plain"));   /* binary past 256 bytes is not seen either */
    memcpy(buf + 252, "<html", 5);
    CHECK(!wcscmp(SNIFF(buf, sizeof buf), L"text/plain"));   /* a tag cut by the scan limit */
}

/* data that ends exactly where an inaccessible page starts: no check reads past cbSize */
static void test_end_of_buffer(void)
{
    SYSTEM_INFO si; GetSystemInfo(&si);
    BYTE *mem = VirtualAlloc(NULL, si.dwPageSize * 2, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    DWORD old;
    CHECK(mem && VirtualProtect(mem + si.dwPageSize, si.dwPageSize, PAGE_NOACCESS, &old));
    if (!mem) return;
    BYTE *end = mem + si.dwPageSize;
    static const struct { const char *data; DWORD size; const WCHAR *mime; } t[] = {
        { "B", 1, L"text/plain" }, { "BM", 2, L"text/plain" }, { "RIFF", 4, L"text/plain" }, { "FORM", 4, L"text/plain" },
        { "\x01\0\0\0", 4, L"application/octet-stream" }, { "<", 1, L"text/plain" }, { "<htm", 4, L"text/plain" },
        { "<html", 5, L"text/html" }, { "<?xm", 4, L"text/plain" }, { "\xFF\xD8", 2, L"text/plain" },
        { "{\\rt", 4, L"text/plain" }, { "GIF89a", 6, L"image/gif" }, { "\x89PNG\r\n\x1A", 7, L"application/octet-stream" },
    };
    for (unsigned i = 0; i < sizeof t / sizeof *t; i++) {
        memcpy(end - t[i].size, t[i].data, t[i].size);
        const WCHAR *got = SNIFF(end - t[i].size, t[i].size);
        if (wcscmp(got, t[i].mime)) { printf("FAIL end of buffer %u: %ls (expected %ls)\n", i, got, t[i].mime); fails++; }
    }
    /* a whole page of text: only 256 bytes are scanned, the last ones at the page end are never touched */
    memset(mem, 'z', si.dwPageSize);
    CHECK(!wcscmp(SNIFF(mem, si.dwPageSize), L"text/plain"));
    CHECK(!wcscmp(SNIFF(end - 300, 300), L"text/plain"));
    CHECK(!wcscmp(SNIFF(end - 1, 1), L"text/plain"));
    /* the maximum size with a short readable region would be a caller bug; DWORD max with a 256-byte scan reads 256 bytes */
    CHECK(!wcscmp(SNIFF(end - 256, 0xffffffff), L"text/plain"));
    VirtualFree(mem, 0, MEM_RELEASE);
}

static void test_proposals(void)
{
    HRESULT hr;
    /* a proposal the sniffer does not know is returned unchanged, whatever the data */
    CHECK(!wcscmp(mime(NULL, "GIF89a", 6, L"image/jpeg", 0, &hr), L"image/jpeg") && hr == S_OK);
    CHECK(!wcscmp(mime(NULL, "<html>", 6, L"application/json", 0, &hr), L"application/json"));
    CHECK(!wcscmp(mime(NULL, "\0\1", 2, L"x-custom/thing; charset=utf-8", 0, &hr), L"x-custom/thing; charset=utf-8"));
    /* a known proposal the data confirms */
    CHECK(!wcscmp(mime(NULL, "GIF89a", 6, L"image/gif", 0, NULL), L"image/gif"));
    CHECK(!wcscmp(mime(NULL, "abc <body>", 10, L"text/html", 0, NULL), L"text/html"));
    /* a known proposal the data contradicts: the data's own type */
    CHECK(!wcscmp(mime(NULL, "\x89PNG\r\n\x1A\n", 8, L"image/gif", 0, NULL), L"image/x-png"));
    CHECK(!wcscmp(mime(NULL, "%PDF-1.4", 8, L"image/bmp", 0, NULL), L"application/pdf"));
    CHECK(!wcscmp(mime(NULL, "<?xml?>", 7, L"text/html", 0, NULL), L"text/xml"));
    /* native: HTML is not looked for when another known type was proposed */
    CHECK(!wcscmp(mime(NULL, "<html>", 6, L"image/gif", 0, NULL), L"text/plain"));
    /* text/plain and application/octet-stream are no proposal */
    CHECK(!wcscmp(mime(NULL, "GIF89a", 6, L"text/plain", 0, NULL), L"image/gif"));
    CHECK(!wcscmp(mime(NULL, "<html>", 6, L"application/octet-stream", 0, NULL), L"text/html"));
    CHECK(!wcscmp(mime(NULL, "\0\0", 2, L"text/plain", 0, NULL), L"application/octet-stream"));
    /* ... unless FMFD_RESPECTTEXTPLAIN keeps text/plain */
    CHECK(!wcscmp(mime(NULL, "GIF89a", 6, L"text/plain", FMFD_RESPECTTEXTPLAIN, NULL), L"text/plain"));
    CHECK(!wcscmp(mime(NULL, "GIF89a", 6, L"application/octet-stream", FMFD_RESPECTTEXTPLAIN, NULL), L"image/gif"));
}

static void test_urls(void)
{
    HRESULT hr;
    HKEY k;
    CHECK(!RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\Classes\\.ttmimetest", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL));
    CHECK(!RegSetValueExW(k, L"Content Type", 0, REG_SZ, (const BYTE *)L"application/x-tt-test", sizeof L"application/x-tt-test"));
    RegCloseKey(k);
    static const struct { const WCHAR *url; const WCHAR *mime; } t[] = {
        { L"http://www.example.com/dir/page.htm", L"text/html" }, { L"index.html", L"text/html" },
        { L"C:\\dir with spaces\\Picture.PNG", L"image/png" }, { L"file:///C:/a/b.ttmimetest", L"application/x-tt-test" },
        { L"http://x/page.htm?q=1.zzz#frag.zzz", L"text/html" }, { L"Z:\\", NULL }, { L"C:", NULL },
        { L"file:some%20file%2ejpg", NULL }, { L"http://www.example.com", NULL }, { L"about:blank", NULL },
        { L"http://x/a.htm/file", NULL }, { L"noextension", NULL }, { L"trailingdot.", NULL }, { L".", NULL }, { L"", NULL },
        { L"x.unregistered-extension", NULL },
        { L"x.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", NULL },   /* longer than any extension */
    };
    for (unsigned i = 0; i < sizeof t / sizeof *t; i++) {
        const WCHAR *got = mime(t[i].url, NULL, 0, NULL, 0, &hr);
        if (t[i].mime ? (hr != S_OK || wcscmp(got, t[i].mime)) : (hr != E_FAIL || got[0])) {
            printf("FAIL url %u (%ls): %ls hr %08lx\n", i, t[i].url, got, (unsigned long)hr); fails++;
        }
    }
    /* a URL and a proposal without data: the proposal */
    CHECK(!wcscmp(mime(L"x.htm", NULL, 0, L"image/gif", 0, &hr), L"image/gif") && hr == S_OK);
    /* data with a signature beats the extension; ambiguous data takes the registered type */
    CHECK(!wcscmp(mime(L"x.htm", "GIF89a", 6, NULL, 0, NULL), L"image/gif"));
    CHECK(!wcscmp(mime(L"x.png", "just text", 9, NULL, 0, NULL), L"image/png"));
    CHECK(!wcscmp(mime(L"x.ttmimetest", "\0\1\2", 3, NULL, 0, NULL), L"application/x-tt-test"));
    CHECK(!wcscmp(mime(L"x.unregistered", "just text", 9, NULL, 0, NULL), L"text/plain"));
    RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\Classes\\.ttmimetest");
    CHECK(!wcscmp(mime(L"x.ttmimetest", NULL, 0, NULL, 0, &hr), L"") && hr == E_FAIL);
}

/* M4 regression: site Release() re-entering SecurityManager::GetSecuritySite must not deadlock */
typedef struct {
    const IUnknownVtbl *lpVtbl;
    LONG refs;
    IInternetSecurityManager *sm;
    int reentered;
} ReentrantSite;
static HRESULT WINAPI rsite_qi(IUnknown *u, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown)) { *o = u; u->lpVtbl->AddRef(u); return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI rsite_addref(IUnknown *u) { return (ULONG)InterlockedIncrement(&((ReentrantSite *)u)->refs); }
static ULONG WINAPI rsite_release(IUnknown *u)
{
    ReentrantSite *r = (ReentrantSite *)u;
    LONG n = InterlockedDecrement(&r->refs);
    if (n == 1 && r->sm) {
        IInternetSecurityMgrSite *cur = (IInternetSecurityMgrSite *)1;
        if (IInternetSecurityManager_GetSecuritySite(r->sm, &cur) == S_OK && cur == NULL) r->reentered++;
    }
    return (ULONG)n;
}
static const IUnknownVtbl reentrant_site_vtbl = { rsite_qi, rsite_addref, rsite_release };

static void test_security_manager(void)
{
    IInternetSecurityManager *sm = (IInternetSecurityManager *)1;
    CHECK(CoInternetCreateSecurityManager(NULL, NULL, 0) == E_INVALIDARG);
    CHECK(CoInternetCreateSecurityManager(NULL, &sm, 1) == E_INVALIDARG && sm == NULL);
    CHECK(CoInternetCreateSecurityManager(NULL, &sm, 0) == S_OK && sm != NULL);

    /* Security site get/set + M4 re-entrant Release() */
    IInternetSecurityMgrSite *site = (IInternetSecurityMgrSite *)1;
    CHECK(IInternetSecurityManager_GetSecuritySite(sm, NULL) == E_POINTER);
    CHECK(IInternetSecurityManager_GetSecuritySite(sm, &site) == S_OK && site == NULL);
    ReentrantSite rs = { &reentrant_site_vtbl, 1, sm, 0 };
    CHECK(IInternetSecurityManager_SetSecuritySite(sm, (IInternetSecurityMgrSite *)&rs) == S_OK && rs.refs == 2);
    CHECK(IInternetSecurityManager_GetSecuritySite(sm, &site) == S_OK && site == (IInternetSecurityMgrSite *)&rs && rs.refs == 3);
    IUnknown_Release((IUnknown *)site);
    CHECK(IInternetSecurityManager_SetSecuritySite(sm, NULL) == S_OK && rs.refs == 1 && rs.reentered == 1);

    /* MapUrlToZone */
    DWORD zone = 99;
    CHECK(IInternetSecurityManager_MapUrlToZone(sm, L"https://example.com/", NULL, 0) == E_POINTER);
    CHECK(IInternetSecurityManager_MapUrlToZone(sm, NULL, &zone, 0) == E_INVALIDARG && zone == URLZONE_INVALID);
    CHECK(IInternetSecurityManager_MapUrlToZone(sm, L"not-a-url", &zone, 0) == E_INVALIDARG && zone == URLZONE_INVALID);
    CHECK(IInternetSecurityManager_MapUrlToZone(sm, L"C:\\Windows\\notepad.exe", &zone, 0) == S_OK && zone == URLZONE_LOCAL_MACHINE);
    CHECK(IInternetSecurityManager_MapUrlToZone(sm, L"file:///C:/test.html", &zone, 0) == S_OK && zone == URLZONE_LOCAL_MACHINE);
    CHECK(IInternetSecurityManager_MapUrlToZone(sm, L"http://localhost:8080/a", &zone, 0) == S_OK && zone == URLZONE_INTRANET);
    CHECK(IInternetSecurityManager_MapUrlToZone(sm, L"http://intranet/page", &zone, 0) == S_OK && zone == URLZONE_INTRANET);
    CHECK(IInternetSecurityManager_MapUrlToZone(sm, L"https://example.com/path", &zone, 0) == S_OK && zone == URLZONE_INTERNET);

    /* GetSecurityId */
    BYTE sid[64] = { 0 }; DWORD cb = 4;
    CHECK(IInternetSecurityManager_GetSecurityId(sm, NULL, sid, &cb, 0) == E_INVALIDARG);
    CHECK(IInternetSecurityManager_GetSecurityId(sm, L"https://Example.COM/foo", sid, &cb, 0) == HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER) && cb == 21);
    cb = sizeof sid;
    CHECK(IInternetSecurityManager_GetSecurityId(sm, L"https://Example.COM/foo", sid, &cb, 0) == S_OK && cb == 21);
    CHECK(!memcmp(sid, "https:example.com", 17));
    DWORD sid_zone = 0; memcpy(&sid_zone, sid + 17, 4);
    CHECK(sid_zone == URLZONE_INTERNET);

    /* SetZoneMapping + GetZoneMappings + ProcessUrlAction */
    CHECK(IInternetSecurityManager_SetZoneMapping(sm, URLZONE_UNTRUSTED, L"*.bad.test", SZM_CREATE) == S_OK);
    CHECK(IInternetSecurityManager_SetZoneMapping(sm, URLZONE_UNTRUSTED, L"*.worse.test", SZM_CREATE) == S_OK);
    CHECK(IInternetSecurityManager_MapUrlToZone(sm, L"https://sub.bad.test/x", &zone, 0) == S_OK && zone == URLZONE_UNTRUSTED);

    DWORD pol = 99;
    CHECK(IInternetSecurityManager_ProcessUrlAction(sm, L"https://example.com/", URLACTION_SCRIPT_RUN, (BYTE *)&pol, sizeof pol, NULL, 0, 0, 0) == S_OK && pol == URLPOLICY_ALLOW);
    CHECK(IInternetSecurityManager_ProcessUrlAction(sm, L"https://sub.bad.test/x", URLACTION_SCRIPT_RUN, (BYTE *)&pol, sizeof pol, NULL, 0, 0, 0) == S_FALSE && pol == URLPOLICY_DISALLOW);
    CHECK(IInternetSecurityManager_ProcessUrlAction(sm, L"https://example.com/", URLACTION_DOWNLOAD_UNSIGNED_ACTIVEX, (BYTE *)&pol, sizeof pol, NULL, 0, 0, 0) == S_FALSE && pol == URLPOLICY_DISALLOW);
    CHECK(IInternetSecurityManager_ProcessUrlAction(sm, L"https://example.com/", URLACTION_SCRIPT_RUN, (BYTE *)&pol, 2, NULL, 0, 0, 0) == E_INVALIDARG);

    /* IEnumString Next/Skip/Reset/Clone */
    IEnumString *en = NULL, *cl = NULL;
    CHECK(IInternetSecurityManager_GetZoneMappings(sm, URLZONE_UNTRUSTED, &en, 0) == S_OK && en != NULL);
    LPOLESTR pat = NULL; ULONG got = 0;
    CHECK(IEnumString_Skip(en, 1) == S_OK);
    CHECK(IEnumString_Clone(en, &cl) == S_OK && cl != NULL);
    CHECK(IEnumString_Next(cl, 1, &pat, &got) == S_OK && got == 1 && pat && !wcscmp(pat, L"*.worse.test"));
    CoTaskMemFree(pat); pat = NULL;
    CHECK(IEnumString_Skip(cl, 5) == S_FALSE);
    CHECK(IEnumString_Next(cl, 1, &pat, &got) == S_FALSE && got == 0);
    IEnumString_Release(cl);
    CHECK(IEnumString_Reset(en) == S_OK);
    CHECK(IEnumString_Next(en, 1, &pat, &got) == S_OK && got == 1 && pat && !wcscmp(pat, L"*.bad.test"));
    CoTaskMemFree(pat);
    IEnumString_Release(en);
    CHECK(IInternetSecurityManager_SetZoneMapping(sm, URLZONE_UNTRUSTED, L"*.bad.test", SZM_DELETE) == S_OK);
    CHECK(IInternetSecurityManager_SetZoneMapping(sm, URLZONE_UNTRUSTED, L"*.worse.test", SZM_DELETE) == S_OK);

    /* QueryCustomPolicy + QI for IInternetSecurityManagerEx */
    BYTE *cp = (BYTE *)1; DWORD cpcb = 99;
    CHECK(IInternetSecurityManager_QueryCustomPolicy(sm, L"https://example.com/", &IID_IUnknown, &cp, &cpcb, NULL, 0, 0) == HRESULT_FROM_WIN32(ERROR_NOT_FOUND) && !cp && !cpcb);
    IInternetSecurityManagerEx *smx = NULL;
    CHECK(IInternetSecurityManager_QueryInterface(sm, &IID_IInternetSecurityManagerEx, (void **)&smx) == S_OK && smx != NULL);
    DWORD outf = 0xdead;
    CHECK(IInternetSecurityManagerEx_ProcessUrlActionEx(smx, L"https://example.com/", URLACTION_SCRIPT_RUN, (BYTE *)&pol, sizeof pol, NULL, 0, 0, 0, &outf) == S_OK && outf == 0);
    IInternetSecurityManagerEx_Release(smx);
    IInternetSecurityManager_Release(sm);
}

static void test_internet_session(void)
{
    IInternetSession *sess = (IInternetSession *)1;
    CHECK(CoInternetGetSession(0, NULL, 0) == E_INVALIDARG);
    CHECK(CoInternetGetSession(1, &sess, 0) == E_INVALIDARG && sess == NULL);
    CHECK(CoInternetGetSession(0, &sess, 1) == E_INVALIDARG && sess == NULL);
    CHECK(CoInternetGetSession(0, &sess, 0) == S_OK && sess != NULL);

    /* Register/Unregister namespace & mime filter using a valid COM pointer (the session itself) */
    CHECK(IInternetSession_RegisterNameSpace(sess, NULL, &IID_IUnknown, L"custom", 0, NULL, 0) == E_INVALIDARG);
    CHECK(IInternetSession_RegisterNameSpace(sess, (IClassFactory *)sess, &IID_IUnknown, L"custom", 0, NULL, 0) == S_OK);
    CHECK(IInternetSession_UnregisterNameSpace(sess, (IClassFactory *)sess, L"CUSTOM") == S_OK);
    CHECK(IInternetSession_RegisterMimeFilter(sess, (IClassFactory *)sess, &IID_IUnknown, L"text/x-test") == S_OK);
    CHECK(IInternetSession_UnregisterMimeFilter(sess, (IClassFactory *)sess, L"TEXT/X-TEST") == S_OK);

    IInternetProtocol *prot = (IInternetProtocol *)1;
    CHECK(IInternetSession_CreateBinding(sess, NULL, L"unknown://x", NULL, NULL, &prot, 0) == INET_E_UNKNOWN_PROTOCOL && prot == NULL);
    IInternetSession_Release(sess);
}

int main(void)
{
    test_args();
    test_signatures();
    test_scan_limit();
    test_end_of_buffer();
    test_proposals();
    test_urls();
    test_security_manager();
    test_internet_session();
    if (!fails) printf("URLMON OK\n");
    return fails;
}
