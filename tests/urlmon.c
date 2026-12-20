/* urlmon (src/urlmon.cpp): FindMimeFromData, the MIME sniffer (topic 231: it was missing). Every known
 * signature, proposals (unknown, known, ambiguous), URL extensions from the registry, the 256-byte scan
 * limit, data that ends exactly at a page that cannot be read, and the argument failures. */
#define COBJMACROS
#include <initguid.h>
#include <stdio.h>
#include <string.h>
#include <winsock2.h>
#include <windows.h>
#include <shlwapi.h>
#include <urlmon.h>
#undef SetPort
HRESULT WINAPI BindAsyncMoniker(IMoniker *pmk, DWORD grfOpt, IBindStatusCallback *pbsc, REFIID iidResult, LPVOID *ppvResult);

#ifndef FMFD_RESPECTTEXTPLAIN
#define FMFD_RESPECTTEXTPLAIN 0x10
#endif
#ifndef FMFD_RETURNUPDATEDIMGMIMES
#define FMFD_RETURNUPDATEDIMGMIMES 0x20
#endif

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

/* the sniffed type of (data, size) with an optional URL, proposal and flags; "" on failure, hr in *phr.
 * Win11 26100 (sweep22 commit 723fd3570, sweep105 D1 case 0) faults on read-only pBuffer when size > 0;
 * mime_raw passes data directly (for PAGE_READWRITE guard-page tests), mime copies const literals. */
static const WCHAR *mime_raw(const WCHAR *url, void *data, DWORD size, const WCHAR *proposed, DWORD flags, HRESULT *phr)
{
    static WCHAR last[128];
    WCHAR *out = (WCHAR *)0xdeadbeef;
    HRESULT hr = FindMimeFromData(NULL, url, data, size, proposed, flags, &out, 0);
    if (phr) *phr = hr;
    last[0] = 0;
    if (SUCCEEDED(hr)) {
        if (out && out != (WCHAR *)0xdeadbeef) { lstrcpynW(last, out, 128); CoTaskMemFree(out); }
        else wcscpy(last, L"<bad out>");
    } else if (url && !data && !proposed ? out != (WCHAR *)0xdeadbeef : out != NULL)
        /* Windows leaves *out alone when only the URL's extension was looked up (Wine misc.c, mime_tests) */
        wcscpy(last, L"<out not cleared>");
    return last;
}
static const WCHAR *mime(const WCHAR *url, const void *data, DWORD size, const WCHAR *proposed, DWORD flags, HRESULT *phr)
{
    BYTE wbuf[1024];
    void *p = (void *)data;
    if (data && size > 0 && size <= sizeof wbuf) {
        memcpy(wbuf, data, size);
        p = wbuf;
    }
    return mime_raw(url, p, size, proposed, flags, phr);
}
#define SNIFF(data, size) mime(NULL, data, size, NULL, 0, NULL)
#define SNIFF_RAW(data, size) mime_raw(NULL, data, size, NULL, 0, NULL)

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
    char pdf1[] = "%PDF-1.4", pdf2[] = "%PDF-";
    out = NULL;
    CHECK(FindMimeFromData(NULL, NULL, pdf1, 8, NULL, 0x80000000, &out, 0xffffffff) == S_OK && out && !wcscmp(out, L"application/pdf"));
    CoTaskMemFree(out);
    /* the bind context is not used */
    out = NULL;
    CHECK(FindMimeFromData((LPBC)0x1234, NULL, pdf2, 5, NULL, 0, &out, 0) == S_OK && out && !wcscmp(out, L"application/pdf"));
    CoTaskMemFree(out);
}

static void test_signatures(void)
{
    static const struct { const char *data; DWORD size; const WCHAR *mime; } t[] = {
        { "GIF87a....", 10, L"image/gif" }, { "GIF89a", 6, L"image/gif" },
        { "\xFF\xD8\xFF\xE0", 4, L"image/pjpeg" },
        { "\x89PNG\r\n\x1A\n\0\0", 10, L"image/x-png" },
        { "II\x2A\0xxxx", 8, L"image/tiff" }, { "MM\0\x2Axxxx", 8, L"image/tiff" },
        { "BM\x36\0\0\0\0\0\0\0\x36\0\0\0", 14, L"image/bmp" },   /* 14 bytes: 13 are not enough (Wine misc.c data32) */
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
        { "<a href=\"x\">", 12, L"text/html" }, { "<a hrefx", 8, L"text/plain" }, { "<html", 5, L"text/plain" },   /* a tag ending at the very end is not seen (Wine misc.c data87) */
        { "<preview>", 9, L"text/plain" },   /* "<pre" must end there */
        { "<?xml version=\"1.0\"?><r/>", 25, L"text/xml" },
        { "Hello, world!\r\n\tTabbed\f", 23, L"text/plain" },
        { "text\0with a NUL", 15, L"application/octet-stream" }, { "\x01\x02\x03", 3, L"application/octet-stream" },
        { "x", 1, L"text/plain" }, { "\0", 1, L"text/plain" },   /* the last byte is not checked (Wine misc.c data56) */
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
        { "<html", 5, L"text/plain" }, { "<?xm", 4, L"text/plain" }, { "\xFF\xD8", 2, L"text/plain" },
        { "{\\rt", 4, L"text/plain" }, { "GIF89a", 6, L"image/gif" }, { "\x89PNG\r\n\x1A", 7, L"text/plain" },   /* last byte unchecked, high bytes are text (Wine misc.c data6, data56) */
    };
    for (unsigned i = 0; i < sizeof t / sizeof *t; i++) {
        memcpy(end - t[i].size, t[i].data, t[i].size);
        const WCHAR *got = SNIFF_RAW(end - t[i].size, t[i].size);
        if (wcscmp(got, t[i].mime)) { printf("FAIL end of buffer %u: %ls (expected %ls)\n", i, got, t[i].mime); fails++; }
    }
    /* a whole page of text: only 256 bytes are scanned, the last ones at the page end are never touched */
    memset(mem, 'z', si.dwPageSize);
    CHECK(!wcscmp(SNIFF_RAW(mem, si.dwPageSize), L"text/plain"));
    CHECK(!wcscmp(SNIFF_RAW(end - 300, 300), L"text/plain"));
    CHECK(!wcscmp(SNIFF_RAW(end - 1, 1), L"text/plain"));
    /* the maximum size with a short readable region would be a caller bug; DWORD max with a 256-byte scan reads 256 bytes */
    CHECK(!wcscmp(SNIFF_RAW(end - 256, 0xffffffff), L"text/plain"));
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
    pol = 0xdeadbeef;
    CHECK(IInternetSecurityManager_ProcessUrlAction(sm, L"https://example.com/", URLACTION_SCRIPT_RUN, (BYTE *)&pol, 2, NULL, 0, 0, 0) == S_OK && pol == 0xdeadbeef);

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
    CHECK(IInternetSession_CreateBinding(sess, NULL, L"unknown://x", NULL, NULL, &prot, 0) == S_OK && prot != NULL);
    if (prot) {
        CHECK(IInternetProtocol_Start(prot, L"unknown://x", (IInternetProtocolSink *)sess, (IInternetBindInfo *)sess, 0, 0) == MK_E_SYNTAX);
        IInternetProtocol_Release(prot);
    }
    IInternetSession_Release(sess);
}

static void check_bstr_val(const WCHAR *label, HRESULT hr, BSTR b, const WCHAR *expected)
{
    if (hr != S_OK || !b || wcscmp(b, expected) != 0) {
        printf("FAIL %ls: hr=%08lx got=%ls expected=%ls\n", label, (unsigned long)hr, b ? b : L"<null>", expected);
        fails++;
    }
    if (b) SysFreeString(b);
}
#define check_bstr(label, call, b, expected) do { HRESULT _hr = (call); check_bstr_val((label), _hr, (b), (expected)); } while (0)

static void check_bstr_absent_val(const WCHAR *label, HRESULT hr, BSTR b)
{
    if (hr != S_FALSE || !b || b[0] != 0) {
        printf("FAIL %ls (absent): hr=%08lx got=%ls\n", label, (unsigned long)hr, b ? b : L"<null>");
        fails++;
    }
    if (b) SysFreeString(b);
}
#define check_bstr_absent(label, call, b) do { HRESULT _hr = (call); check_bstr_absent_val((label), _hr, (b)); } while (0)

static void test_uri_and_builder(void)
{
    IUri *uri = (IUri *)1;
    CHECK(CreateUri(L"https://example.com/", 0, 0, NULL) == E_INVALIDARG);
    CHECK(CreateUri(NULL, 0, 0, &uri) == E_INVALIDARG && uri == NULL);
    CHECK(CreateUri(L"https://example.com/", 0, 1, &uri) == E_INVALIDARG && uri == NULL);
    /* Mutually exclusive flags */
    CHECK(CreateUri(L"https://example.com/", Uri_CREATE_CANONICALIZE | Uri_CREATE_NO_CANONICALIZE, 0, &uri) == E_INVALIDARG);
    /* Relative URI rejected without Uri_CREATE_ALLOW_RELATIVE */
    CHECK(CreateUri(L"dir/page.html", 0, 0, &uri) == E_INVALIDARG && uri == NULL);
    /* Relative URI allowed with flag */
    CHECK(CreateUri(L"dir/page.html?x=1#top", Uri_CREATE_ALLOW_RELATIVE, 0, &uri) == S_OK && uri != NULL);
    if (uri) {
        BOOL has = FALSE;
        CHECK(IUri_HasProperty(uri, Uri_PROPERTY_ABSOLUTE_URI, &has) == S_OK && has);
        BSTR b = NULL;
        check_bstr(L"rel.abs", IUri_GetAbsoluteUri(uri, &b), b, L"dir/page.html?x=1#top");
        b = NULL; check_bstr(L"rel.path", IUri_GetPath(uri, &b), b, L"dir/page.html");
        b = NULL; check_bstr(L"rel.query", IUri_GetQuery(uri, &b), b, L"?x=1");
        b = NULL; check_bstr(L"rel.frag", IUri_GetFragment(uri, &b), b, L"#top");
        b = NULL; check_bstr(L"rel.ext", IUri_GetExtension(uri, &b), b, L".html");
        IUri_Release(uri);
    }

    /* Full RFC 3986 URI with userinfo, port, dot segments, query, fragment */
    CHECK(CreateUri(L"HTTP://Alice:Secret@Sub.Example.COM:8080/a/b/../c/./doc.tar.gz?k=1&v=2#sec1",
                    Uri_CREATE_CANONICALIZE, 0, &uri) == S_OK && uri != NULL);
    if (uri) {
        BSTR b = NULL;
        DWORD dw = 0, len = 0, props = 0;
        BOOL has = FALSE;
        check_bstr(L"full.scheme", IUri_GetSchemeName(uri, &b), b, L"http");
        b = NULL; check_bstr(L"full.user", IUri_GetUserName(uri, &b), b, L"Alice");
        b = NULL; check_bstr(L"full.pass", IUri_GetPassword(uri, &b), b, L"Secret");
        b = NULL; check_bstr(L"full.userinfo", IUri_GetUserInfo(uri, &b), b, L"Alice:Secret");
        b = NULL; check_bstr(L"full.host", IUri_GetHost(uri, &b), b, L"sub.example.com");
        b = NULL; check_bstr(L"full.domain", IUri_GetDomain(uri, &b), b, L"example.com");
        b = NULL; check_bstr(L"full.auth", IUri_GetAuthority(uri, &b), b, L"Alice:Secret@sub.example.com:8080");
        b = NULL; check_bstr(L"full.path", IUri_GetPath(uri, &b), b, L"/a/c/doc.tar.gz");
        b = NULL; check_bstr(L"full.ext", IUri_GetExtension(uri, &b), b, L".gz");
        b = NULL; check_bstr(L"full.query", IUri_GetQuery(uri, &b), b, L"?k=1&v=2");
        b = NULL; check_bstr(L"full.pq", IUri_GetPathAndQuery(uri, &b), b, L"/a/c/doc.tar.gz?k=1&v=2");
        b = NULL; check_bstr(L"full.frag", IUri_GetFragment(uri, &b), b, L"#sec1");
        b = NULL; check_bstr(L"full.abs", IUri_GetAbsoluteUri(uri, &b), b,
                             L"http://Alice:Secret@sub.example.com:8080/a/c/doc.tar.gz?k=1&v=2#sec1");
        /* Display URI omits password and honors Uri_DISPLAY_NO_FRAGMENT */
        b = NULL; check_bstr(L"full.disp", IUri_GetDisplayUri(uri, &b), b,
                             L"http://sub.example.com:8080/a/c/doc.tar.gz?k=1&v=2#sec1");
        b = NULL; check_bstr(L"full.disp_nofrag", IUri_GetPropertyBSTR(uri, Uri_PROPERTY_DISPLAY_URI, &b, Uri_DISPLAY_NO_FRAGMENT), b,
                             L"http://sub.example.com:8080/a/c/doc.tar.gz?k=1&v=2");
        CHECK(IUri_GetPropertyLength(uri, Uri_PROPERTY_HOST, &len, 0) == S_OK && len == 15);
        CHECK(IUri_GetHostType(uri, &dw) == S_OK && dw == Uri_HOST_DNS);
        CHECK(IUri_GetPort(uri, &dw) == S_OK && dw == 8080);
        CHECK(IUri_GetScheme(uri, &dw) == S_OK && dw == URL_SCHEME_HTTP);
        CHECK(IUri_GetZone(uri, &dw) == E_NOTIMPL && dw == URLZONE_INVALID);
        CHECK(IUri_GetProperties(uri, &props) == S_OK && (props & Uri_HAS_HOST) && (props & Uri_HAS_PORT) && (props & Uri_HAS_FRAGMENT));
        CHECK(IUri_HasProperty(uri, Uri_PROPERTY_DOMAIN, &has) == S_OK && has);
        /* Wrong property type rejected */
        CHECK(IUri_GetPropertyBSTR(uri, Uri_PROPERTY_PORT, &b, 0) == E_INVALIDARG);
        CHECK(IUri_GetPropertyDWORD(uri, Uri_PROPERTY_HOST, &dw, 0) == E_INVALIDARG);

        /* IsEqual against canonical equivalent & different URI */
        IUri *same = NULL, *diff = NULL;
        CHECK(CreateUri(L"http://Alice:Secret@sub.example.com:8080/a/c/doc.tar.gz?k=1&v=2#sec1", 0, 0, &same) == S_OK);
        CHECK(CreateUri(L"http://other.example.com/", 0, 0, &diff) == S_OK);
        BOOL eq = FALSE;
        CHECK(IUri_IsEqual(uri, same, &eq) == S_OK && eq == TRUE);
        CHECK(IUri_IsEqual(uri, diff, &eq) == S_OK && eq == FALSE);
        CHECK(IUri_IsEqual(uri, NULL, &eq) == S_OK && eq == FALSE);
        IUri_Release(same);
        IUri_Release(diff);
        IUri_Release(uri);
    }

    /* IPv4, IPv6, file://, DOS path, about:blank */
    CHECK(CreateUri(L"http://192.168.1.5:80/test", 0, 0, &uri) == S_OK && uri != NULL);
    if (uri) {
        DWORD dw = 0; BSTR b = NULL;
        CHECK(IUri_GetHostType(uri, &dw) == S_OK && dw == Uri_HOST_IPV4);
        CHECK(IUri_GetPort(uri, &dw) == S_OK && dw == 80);
        check_bstr(L"ipv4.auth", IUri_GetAuthority(uri, &b), b, L"192.168.1.5");
        b = NULL; check_bstr_absent(L"ipv4.domain", IUri_GetDomain(uri, &b), b);
        IUri_Release(uri);
    }
    CHECK(CreateUri(L"https://[2001:DB8::1]:8443/api", 0, 0, &uri) == S_OK && uri != NULL);
    if (uri) {
        DWORD dw = 0; BSTR b = NULL;
        CHECK(IUri_GetHostType(uri, &dw) == S_OK && dw == Uri_HOST_IPV6);
        CHECK(IUri_GetPort(uri, &dw) == S_OK && dw == 8443);
        CHECK(IUri_GetScheme(uri, &dw) == S_OK && dw == URL_SCHEME_HTTPS);
        check_bstr(L"ipv6.host", IUri_GetHost(uri, &b), b, L"2001:db8::1");
        b = NULL; check_bstr(L"ipv6.auth", IUri_GetAuthority(uri, &b), b, L"[2001:db8::1]:8443");
        IUri_Release(uri);
    }
    CHECK(CreateUri(L"C:\\Users\\test\\doc.pdf", Uri_CREATE_ALLOW_IMPLICIT_FILE_SCHEME | Uri_CREATE_FILE_USE_DOS_PATH, 0, &uri) == S_OK && uri != NULL);
    if (uri) {
        DWORD dw = 0; BSTR b = NULL;
        CHECK(IUri_GetScheme(uri, &dw) == S_OK && dw == URL_SCHEME_FILE);
        CHECK(IUri_GetZone(uri, &dw) == E_NOTIMPL && dw == URLZONE_INVALID);
        check_bstr(L"dos.path", IUri_GetPath(uri, &b), b, L"C:\\Users\\test\\doc.pdf");
        b = NULL; check_bstr(L"dos.ext", IUri_GetExtension(uri, &b), b, L".pdf");
        b = NULL; check_bstr(L"dos.abs", IUri_GetAbsoluteUri(uri, &b), b, L"file://C:\\Users\\test\\doc.pdf");
        IUri_Release(uri);
    }

    /* CreateUriWithFragment & CreateUriFromMultiByteString */
    CHECK(CreateUriWithFragment(L"https://example.com/p", L"frag1", 0, 0, &uri) == S_OK && uri != NULL);
    if (uri) {
        BSTR b = NULL;
        check_bstr(L"withfrag", IUri_GetFragment(uri, &b), b, L"#frag1");
        IUri_Release(uri);
    }
    CHECK(CreateUriWithFragment(L"https://example.com/p#old", L"new", 0, 0, &uri) == E_INVALIDARG);
    CHECK(CreateUriWithFragment(L"https://example.com/p", L"frag", Uri_CREATE_NOFRAG, 0, &uri) == S_OK && uri != NULL);
    if (uri) { IUri_Release(uri); uri = NULL; }

    CHECK(CreateUriFromMultiByteString("https://example.com/mb?a=1", 0, CP_UTF8, 0, 0, &uri) == S_OK && uri != NULL);
    if (uri) {
        BSTR b = NULL;
        check_bstr(L"mb.abs", IUri_GetAbsoluteUri(uri, &b), b, L"https://example.com/mb?a=1");
        IUri_Release(uri);
    }

    /* IUriBuilder */
    IUri *base = NULL, *built = NULL;
    IUriBuilder *ub = NULL;
    CHECK(CreateUri(L"http://example.com:8080/old?a=1#oldf", 0, 0, &base) == S_OK);
    CHECK(CreateIUriBuilder(base, 0, 0, &ub) == S_OK && ub != NULL);
    if (ub) {
        BOOL mod = TRUE, has_port = FALSE;
        DWORD port = 0, cch = 0;
        LPCWSTR ptr = NULL;
        CHECK(IUriBuilder_HasBeenModified(ub, &mod) == S_OK && !mod);
        CHECK(IUriBuilder_GetPort(ub, &has_port, &port) == S_OK && has_port && port == 8080);
        CHECK(IUriBuilder_GetHost(ub, &cch, &ptr) == S_OK && cch == 11 && !wcscmp(ptr, L"example.com"));
        CHECK(IUriBuilder_SetPort(ub, TRUE, 70000) == S_OK);
        CHECK(IUriBuilder_SetSchemeName(ub, L"https") == S_OK);
        CHECK(IUriBuilder_SetHost(ub, L"api.example.org") == S_OK);
        CHECK(IUriBuilder_SetPort(ub, TRUE, 9443) == S_OK);
        CHECK(IUriBuilder_SetPath(ub, L"/v2/items") == S_OK);
        CHECK(IUriBuilder_SetQuery(ub, L"limit=10") == S_OK);
        CHECK(IUriBuilder_SetFragment(ub, L"end") == S_OK);
        CHECK(IUriBuilder_HasBeenModified(ub, &mod) == S_OK && mod);
        CHECK(IUriBuilder_CreateUriSimple(ub, 0, 0, &built) == S_OK && built != NULL);
        if (built) {
            BSTR b = NULL;
            check_bstr(L"builder.abs", IUri_GetAbsoluteUri(built, &b), b, L"https://api.example.org:9443/v2/items?limit=10#end");
            IUri_Release(built);
        }
        CHECK(IUriBuilder_RemoveProperties(ub, Uri_HAS_QUERY | Uri_HAS_FRAGMENT | Uri_HAS_PORT) == S_OK);
        cch = 99; ptr = (LPCWSTR)1;
        CHECK(IUriBuilder_GetQuery(ub, &cch, &ptr) == S_FALSE && cch == 0 && ptr == NULL);
        CHECK(IUriBuilder_CreateUri(ub, Uri_CREATE_CANONICALIZE, 0, 0, &built) == S_OK && built != NULL);
        if (built) {
            BSTR b = NULL;
            check_bstr(L"builder.removed", IUri_GetAbsoluteUri(built, &b), b, L"https://api.example.org/v2/items");
            IUri_Release(built);
        }
        IUriBuilder_Release(ub);
    }
    IUri_Release(base);

    /* RFC 3986 empty segments & Uri_CREATE_NO_CANONICALIZE default-port regression */
    CHECK(CreateUri(L"http://example.com/a//b", Uri_CREATE_CANONICALIZE, 0, &uri) == S_OK && uri != NULL);
    if (uri) { BSTR b = NULL; check_bstr(L"emptyseg1", IUri_GetPath(uri, &b), b, L"/a//b"); IUri_Release(uri); }
    CHECK(CreateUri(L"http://example.com/a/b//../c", Uri_CREATE_CANONICALIZE, 0, &uri) == S_OK && uri != NULL);
    if (uri) { BSTR b = NULL; check_bstr(L"emptyseg2", IUri_GetPath(uri, &b), b, L"/a/b/c"); IUri_Release(uri); }
    CHECK(CreateUri(L"http://example.com/foo", Uri_CREATE_NO_CANONICALIZE, 0, &uri) == S_OK && uri != NULL);
    if (uri) { BSTR b = NULL; check_bstr(L"nocanon.abs", IUri_GetAbsoluteUri(uri, &b), b, L"http://example.com/foo"); IUri_Release(uri); }
}

/* Minimal IBindStatusCallback for testing Register/Revoke + file:// BindToStorage */
typedef struct {
    const IBindStatusCallbackVtbl *lpVtbl;
    LONG refs;
    int started, progress, data_avail, stopped;
    DWORD last_size;
} TestBSC;
static HRESULT WINAPI tbsc_qi(IBindStatusCallback *u, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IBindStatusCallback)) {
        *o = u; u->lpVtbl->AddRef(u); return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI tbsc_addref(IBindStatusCallback *u) { return (ULONG)InterlockedIncrement(&((TestBSC *)u)->refs); }
static ULONG WINAPI tbsc_release(IBindStatusCallback *u) { return (ULONG)InterlockedDecrement(&((TestBSC *)u)->refs); }
static HRESULT WINAPI tbsc_start(IBindStatusCallback *u, DWORD r, IBinding *pib) { (void)r; (void)pib; ((TestBSC *)u)->started++; return S_OK; }
static HRESULT WINAPI tbsc_prio(IBindStatusCallback *u, LONG *p) { (void)u; if (p) *p = 0; return S_OK; }
static HRESULT WINAPI tbsc_low(IBindStatusCallback *u, DWORD r) { (void)u; (void)r; return S_OK; }
static HRESULT WINAPI tbsc_prog(IBindStatusCallback *u, ULONG p, ULONG m, ULONG sc, LPCWSTR t) { (void)p; (void)m; (void)sc; (void)t; ((TestBSC *)u)->progress++; return S_OK; }
static HRESULT WINAPI tbsc_stop(IBindStatusCallback *u, HRESULT hr, LPCWSTR e) { (void)hr; (void)e; ((TestBSC *)u)->stopped++; return S_OK; }
static HRESULT WINAPI tbsc_gbi(IBindStatusCallback *u, DWORD *f, BINDINFO *bi) { (void)u; (void)f; (void)bi; return S_OK; }
static HRESULT WINAPI tbsc_data(IBindStatusCallback *u, DWORD f, DWORD sz, FORMATETC *fe, STGMEDIUM *sm)
{
    (void)f; (void)fe; (void)sm;
    ((TestBSC *)u)->data_avail++;
    ((TestBSC *)u)->last_size = sz;
    return S_OK;
}
static HRESULT WINAPI tbsc_obj(IBindStatusCallback *u, REFIID r, IUnknown *p) { (void)u; (void)r; (void)p; return S_OK; }
static const IBindStatusCallbackVtbl test_bsc_vtbl = {
    tbsc_qi, tbsc_addref, tbsc_release, tbsc_start, tbsc_prio, tbsc_low, tbsc_prog, tbsc_stop, tbsc_gbi, tbsc_data, tbsc_obj
};

static void test_monikers_and_async_bind(void)
{
    /* IsValidURL */
    CHECK(IsValidURL(NULL, NULL, 0) == E_INVALIDARG);
    CHECK(IsValidURL(NULL, L"https://example.com/", 1) == E_INVALIDARG);
    CHECK(IsValidURL(NULL, L"https://example.com/a", 0) == S_OK);
    CHECK(IsValidURL(NULL, L"file:///C:/test.txt", 0) == S_OK);
    CHECK(IsValidURL(NULL, L"not-a-valid-url", 0) == S_FALSE);
    CHECK(IsValidURL(NULL, L"", 0) == S_FALSE);

    /* CreateURLMoniker / CreateURLMonikerEx / CreateURLMonikerEx2 / IsAsyncMoniker */
    IMoniker *base_mk = NULL, *rel_mk = NULL, *u2_mk = NULL;
    CHECK(CreateURLMoniker(NULL, L"https://example.com/dir/index.html", &base_mk) == S_OK && base_mk != NULL);
    CHECK(IsAsyncMoniker(NULL) == E_INVALIDARG);
    CHECK(IsAsyncMoniker(base_mk) == S_OK);

    IMoniker *file_mk = NULL;
    CHECK(CreateFileMoniker(L"C:\\test.txt", &file_mk) == S_OK && file_mk != NULL);
    if (file_mk) {
        CHECK(IsAsyncMoniker(file_mk) == S_FALSE);
        IMoniker_Release(file_mk);
    }

    DWORD mksys = 0;
    CLSID clsid = { 0 };
    CHECK(IMoniker_IsSystemMoniker(base_mk, &mksys) == S_OK && mksys == MKSYS_URLMONIKER);
    CHECK(IMoniker_GetClassID(base_mk, &clsid) == S_OK && IsEqualCLSID(&clsid, &CLSID_StdURLMoniker));

    CHECK(CreateURLMonikerEx(base_mk, L"../other/page.html?x=1", &rel_mk, URL_MK_UNIFORM) == S_OK && rel_mk != NULL);
    LPOLESTR disp = NULL;
    CHECK(IMoniker_GetDisplayName(rel_mk, NULL, NULL, &disp) == S_OK && disp && !wcscmp(disp, L"https://example.com/other/page.html?x=1"));
    CoTaskMemFree(disp);

    IUri *uri = NULL;
    CHECK(CreateUri(L"../other/page.html?x=1", Uri_CREATE_ALLOW_RELATIVE, 0, &uri) == S_OK);
    CHECK(CreateURLMonikerEx2(base_mk, uri, &u2_mk, URL_MK_UNIFORM) == S_OK && u2_mk != NULL);
    CHECK(IMoniker_IsEqual(rel_mk, u2_mk) == S_OK);
    CHECK(IMoniker_IsEqual(rel_mk, base_mk) == S_FALSE);
    IUri_Release(uri);

    /* Save / Load persistence round-trip */
    IStream *pstm = NULL;
    CHECK(CreateStreamOnHGlobal(NULL, TRUE, &pstm) == S_OK && pstm != NULL);
    if (pstm) {
        CHECK(IMoniker_Save(rel_mk, pstm, TRUE) == S_OK);
        LARGE_INTEGER zero = { { 0 } };
        IStream_Seek(pstm, zero, STREAM_SEEK_SET, NULL);
        IMoniker *loaded = NULL;
        CHECK(CoCreateInstance(&CLSID_StdURLMoniker, NULL, CLSCTX_INPROC_SERVER, &IID_IMoniker, (void **)&loaded) == S_OK && loaded != NULL);
        if (loaded) {
            CHECK(IMoniker_Load(loaded, pstm) == S_OK);
            CHECK(IMoniker_IsEqual(loaded, rel_mk) == S_OK);
            IMoniker_Release(loaded);
        }
        IStream_Release(pstm);
    }

    /* MkParseDisplayNameEx */
    IBindCtx *bc = NULL;
    TestBSC bsc1 = { &test_bsc_vtbl, 1, 0, 0, 0, 0, 0 };
    TestBSC bsc2 = { &test_bsc_vtbl, 1, 0, 0, 0, 0, 0 };
    CHECK(CreateAsyncBindCtx(0, (IBindStatusCallback *)&bsc1, NULL, &bc) == S_OK && bc != NULL && bsc1.refs == 2);
    IMoniker *parsed = NULL;
    ULONG eaten = 0;
    CHECK(MkParseDisplayNameEx(bc, L"https://example.com/parsed", &eaten, &parsed) == S_OK && parsed != NULL && eaten == 26);
    if (parsed) {
        LPOLESTR pdisp = NULL;
        CHECK(IMoniker_GetDisplayName(parsed, bc, NULL, &pdisp) == S_OK && pdisp && !wcscmp(pdisp, L"https://example.com/parsed"));
        CoTaskMemFree(pdisp);
        IMoniker_Release(parsed);
    }

    /* RegisterBindStatusCallback / RevokeBindStatusCallback */
    IBindStatusCallback *prev = NULL;
    CHECK(RegisterBindStatusCallback(bc, (IBindStatusCallback *)&bsc2, &prev, 0) == S_OK && prev == (IBindStatusCallback *)&bsc1);
    if (prev) IBindStatusCallback_Release(prev);
    CHECK(RevokeBindStatusCallback(bc, (IBindStatusCallback *)&bsc1) == E_FAIL);
    CHECK(RevokeBindStatusCallback(bc, (IBindStatusCallback *)&bsc2) == S_OK && bsc2.refs == 1);
    CHECK(RevokeBindStatusCallback(bc, (IBindStatusCallback *)&bsc2) == S_OK); /* Windows returns S_OK when no BSC holder is registered (Wine urlmon/tests/url.c:2765) */
    IBindCtx_Release(bc);
    CHECK(bsc1.refs == 1);

    /* BindAsyncMoniker + file:// BindToStorage with IBindStatusCallback notifications */
    WCHAR tmp_dir[MAX_PATH], tmp_file[MAX_PATH], file_url[MAX_PATH + 16];
    if (GetTempPathW(MAX_PATH, tmp_dir) && GetTempFileNameW(tmp_dir, L"umt", 0, tmp_file)) {
        HANDLE hf = CreateFileW(tmp_file, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) {
            DWORD wr = 0;
            WriteFile(hf, "URLMON-STREAM-DATA", 18, &wr, NULL);
            CloseHandle(hf);
        }
        IMoniker *furl_mk = NULL;
        CHECK(CreateURLMonikerEx(NULL, tmp_file, &furl_mk, URL_MK_UNIFORM) == S_OK && furl_mk != NULL);
        if (furl_mk) {
            IStream *stm = NULL;
            bsc1.started = bsc1.progress = bsc1.data_avail = bsc1.stopped = 0;
            CHECK(BindAsyncMoniker(furl_mk, 0, (IBindStatusCallback *)&bsc1, &IID_IStream, (void **)&stm) == S_OK && stm != NULL);
            if (stm) {
                char buf[32] = { 0 };
                ULONG rd = 0;
                CHECK(IStream_Read(stm, buf, sizeof buf, &rd) == S_OK && rd == 18 && !memcmp(buf, "URLMON-STREAM-DATA", 18));
                CHECK(bsc1.started == 1 && bsc1.data_avail == 1 && bsc1.stopped == 1 && bsc1.last_size == 18);
                IStream_Release(stm);
            }
            IMoniker_Release(furl_mk);
        }
        (void)file_url;
        DeleteFileW(tmp_file);
    }

    IMoniker_Release(u2_mk);
    IMoniker_Release(rel_mk);
    IMoniker_Release(base_mk);
}

static void test_format_enum_and_bindinfo(void)
{
    IEnumFORMATETC *ef = NULL, *ef_clone = NULL;
    CHECK(CreateFormatEnumerator(0, NULL, &ef) == E_INVALIDARG);

    DVTARGETDEVICE td = { sizeof(DVTARGETDEVICE), 0, 0, 0, 0, { 0 } };
    FORMATETC fmts[3] = {
        { CF_TEXT, NULL, DVASPECT_CONTENT, -1, TYMED_HGLOBAL },
        { CF_UNICODETEXT, &td, DVASPECT_CONTENT, -1, TYMED_HGLOBAL },
        { CF_HDROP, NULL, DVASPECT_CONTENT, -1, TYMED_ISTREAM },
    };
    CHECK(CreateFormatEnumerator(3, fmts, &ef) == S_OK && ef != NULL);
    if (ef) {
        FORMATETC out[2] = { { 0 }, { 0 } };
        ULONG got = 0;
        CHECK(IEnumFORMATETC_Next(ef, 2, out, &got) == S_OK && got == 2);
        CHECK(out[0].cfFormat == CF_TEXT && out[0].ptd == NULL);
        CHECK(out[1].cfFormat == CF_UNICODETEXT && out[1].ptd == &td && out[1].ptd->tdSize == sizeof(DVTARGETDEVICE));

        CHECK(IEnumFORMATETC_Clone(ef, &ef_clone) == S_OK && ef_clone != NULL);
        CHECK(IEnumFORMATETC_Next(ef_clone, 2, out, &got) == S_FALSE && got == 1 && out[0].cfFormat == CF_HDROP);
        CHECK(IEnumFORMATETC_Reset(ef_clone) == S_OK);
        CHECK(IEnumFORMATETC_Skip(ef_clone, 2) == S_OK);
        CHECK(IEnumFORMATETC_Skip(ef_clone, 5) == S_FALSE);
        IEnumFORMATETC_Release(ef_clone);

        IBindCtx *bc = NULL;
        CHECK(CreateAsyncBindCtxEx(NULL, 0, NULL, ef, &bc, 0) == S_OK && bc != NULL);
        CHECK(RevokeFormatEnumerator(bc, ef) == S_OK);
        CHECK(RevokeFormatEnumerator(bc, ef) == E_FAIL);
        CHECK(RegisterFormatEnumerator(bc, ef, 0) == S_OK);
        CHECK(RevokeFormatEnumerator(bc, ef) == S_OK);
        IBindCtx_Release(bc);
        IEnumFORMATETC_Release(ef);
    }

    /* CopyStgMedium: HGLOBAL, FILE, ISTREAM, invalid tymed */
    STGMEDIUM src = { 0 }, dst = { 0 };
    CHECK(CopyStgMedium(NULL, &dst) == E_POINTER);
    src.tymed = 999;
    CHECK(CopyStgMedium(&src, &dst) == DV_E_TYMED);

    HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, 16);
    CHECK(hg != NULL);
    if (hg) {
        char *p = (char *)GlobalLock(hg);
        strcpy(p, "HelloStg");
        GlobalUnlock(hg);
        src.tymed = TYMED_HGLOBAL;
        src.hGlobal = hg;
        src.pUnkForRelease = NULL;
        CHECK(CopyStgMedium(&src, &dst) == S_OK && dst.tymed == TYMED_HGLOBAL && dst.hGlobal != NULL && dst.hGlobal != hg);
        char *dp = (char *)GlobalLock(dst.hGlobal);
        CHECK(dp && !strcmp(dp, "HelloStg"));
        dp[0] = 'X';
        GlobalUnlock(dst.hGlobal);
        char *sp = (char *)GlobalLock(hg);
        CHECK(sp && sp[0] == 'H');
        GlobalUnlock(hg);
        ReleaseStgMedium(&dst);
    }

    /* CopyStgMedium with pUnkForRelease (shares handle, AddRefs pUnkForRelease only) */
    IStream *rel_stm = NULL;
    CHECK(CreateStreamOnHGlobal(NULL, TRUE, &rel_stm) == S_OK && rel_stm != NULL);
    if (rel_stm) {
        STGMEDIUM s2 = { 0 }, d2 = { 0 };
        s2.tymed = TYMED_HGLOBAL;
        s2.hGlobal = hg;
        s2.pUnkForRelease = (IUnknown *)rel_stm;
        CHECK(CopyStgMedium(&s2, &d2) == S_OK && d2.hGlobal == hg && d2.pUnkForRelease == (IUnknown *)rel_stm);
        ReleaseStgMedium(&d2);
        CHECK(IStream_Release(rel_stm) == 0);
    }

    /* CopyBindInfo + ReleaseBindInfo */
    BINDINFO bi_src, bi_dst, bi_bad;
    memset(&bi_src, 0, sizeof bi_src);
    memset(&bi_dst, 0, sizeof bi_dst);
    memset(&bi_bad, 0, sizeof bi_bad);
    bi_bad.cbSize = 0;   /* a source cbSize of 1 is accepted on Windows (Wine misc.c test_CopyBindInfo) */
    bi_dst.cbSize = sizeof bi_dst;
    CHECK(CopyBindInfo(&bi_bad, &bi_dst) == E_INVALIDARG);
    bi_src.cbSize = sizeof bi_src;
    bi_src.szExtraInfo = (LPWSTR)L"extra=1";
    bi_src.szCustomVerb = (LPWSTR)L"PATCH";
    bi_src.dwBindVerb = BINDVERB_CUSTOM;
    bi_src.stgmedData.tymed = TYMED_HGLOBAL;
    bi_src.stgmedData.hGlobal = hg;
    CHECK(CopyBindInfo(&bi_src, &bi_dst) == S_OK);
    CHECK(bi_dst.cbSize == sizeof bi_dst);
    CHECK(bi_dst.dwBindVerb == BINDVERB_CUSTOM);
    CHECK(bi_dst.szExtraInfo && bi_dst.szExtraInfo != bi_src.szExtraInfo && !wcscmp(bi_dst.szExtraInfo, L"extra=1"));
    CHECK(bi_dst.szCustomVerb && bi_dst.szCustomVerb != bi_src.szCustomVerb && !wcscmp(bi_dst.szCustomVerb, L"PATCH"));
    CHECK(bi_dst.stgmedData.tymed == TYMED_HGLOBAL && bi_dst.stgmedData.hGlobal != NULL && bi_dst.stgmedData.hGlobal != hg);
    ReleaseBindInfo(&bi_dst);
    CHECK(bi_dst.cbSize == sizeof bi_dst && bi_dst.szExtraInfo == NULL && bi_dst.szCustomVerb == NULL && bi_dst.stgmedData.tymed == TYMED_NULL);
    /* Self-aliasing CopyBindInfo(&bi_self, &bi_self) */
    BINDINFO bi_self;
    memset(&bi_self, 0, sizeof bi_self);
    bi_self.cbSize = sizeof bi_self;
    bi_self.szExtraInfo = (LPWSTR)L"self=1";
    CHECK(CopyBindInfo(&bi_self, &bi_self) == S_OK && bi_self.szExtraInfo && !wcscmp(bi_self.szExtraInfo, L"self=1"));
    ReleaseBindInfo(&bi_self);
    GlobalFree(hg);
}

static void test_cointernet_url_zone_features(void)
{
    /* CoInternetParseUrl & CoInternetParseIUri */
    WCHAR buf[256];
    DWORD len = 0;
    CHECK(CoInternetParseUrl(L"https://www.example.com:8443/dir/page.html?q=1#top", PARSE_SCHEMA, 0, buf, 256, &len, 0) == S_OK && !wcscmp(buf, L"https") && len == 5);
    CHECK(CoInternetParseUrl(L"https://www.example.com:8443/dir/page.html?q=1#top", PARSE_DOMAIN, 0, buf, 256, &len, 0) == S_OK && !wcscmp(buf, L"www.example.com"));
    CHECK(CoInternetParseUrl(L"https://www.example.com:8443/dir/page.html?q=1#top", PARSE_ROOTDOCUMENT, 0, buf, 256, &len, 0) == S_OK && !wcscmp(buf, L"https://www.example.com"));
    CHECK(CoInternetParseUrl(L"http://[::1]:8080/v6?a=b", PARSE_ROOTDOCUMENT, 0, buf, 256, &len, 0) == S_OK && !wcscmp(buf, L"http://[::1]"));
    CHECK(CoInternetParseUrl(L"ftp://user:pw@ftp.host.net:2121/dir/file.bin", PARSE_ROOTDOCUMENT, 0, buf, 256, &len, 0) == S_OK && !wcscmp(buf, L"ftp://ftp.host.net"));
    CHECK(CoInternetParseUrl(L"https://www.example.com:8443/dir/page.html?q=1#top", PARSE_DOCUMENT, 0, buf, 256, &len, 0) == E_FAIL);
    CHECK(CoInternetParseUrl(L"https://www.example.com:8443/dir/page.html?q=1#top", PARSE_ANCHOR, 0, buf, 256, &len, 0) == E_FAIL);
    CHECK(CoInternetParseUrl(L"https://www.example.com:8443/dir/page.html?q=1#top", PARSE_SECURITY_DOMAIN, 0, buf, 256, &len, 0) == S_OK && !wcscmp(buf, L"https://www.example.com"));
    CHECK(CoInternetParseUrl(L"file:///C:/dir/a%20b.txt", PARSE_PATH_FROM_URL, 0, buf, 256, &len, 0) == S_OK && !wcscmp(buf, L"C:\\dir\\a b.txt"));
    CHECK(CoInternetParseUrl(L"C:\\dir\\file.txt", PARSE_URL_FROM_PATH, 0, buf, 256, &len, 0) == S_OK && !wcscmp(buf, L"file:///C:/dir/file.txt"));
    /* Buffer too small returns E_POINTER and required size including NUL */
    len = 0;
    CHECK(CoInternetParseUrl(L"https://example.com/", PARSE_SCHEMA, 0, buf, 3, &len, 0) == E_POINTER && len == 6);

    /* CoInternetCombineUrl / CombineUrlEx / CombineIUri */
    CHECK(CoInternetCombineUrl(L"https://example.com/a/b/c.html", L"../d/e.html?x=1", 0, buf, 256, &len, 0) == S_OK &&
          !wcscmp(buf, L"https://example.com/a/d/e.html?x=1"));
    CHECK(CoInternetCombineUrl(L"https://example.com/a/b", L"/root.txt", 0, buf, 256, &len, 0) == S_OK &&
          !wcscmp(buf, L"https://example.com/root.txt"));
    CHECK(CoInternetCombineUrl(L"https://example.com/a/b", L"//cdn.example.net/img.png", 0, buf, 256, &len, 0) == S_OK &&
          !wcscmp(buf, L"https://cdn.example.net/img.png"));
    CHECK(CoInternetCombineUrl(L"https://example.com/a/b", L"http://other.org/", 0, buf, 256, &len, 0) == S_OK &&
          !wcscmp(buf, L"http://other.org/"));
    CHECK(CoInternetCombineUrl(L"https://example.com/a/", L"hello%20world.txt", URL_UNESCAPE, buf, 256, &len, 0) == S_OK &&
          !wcscmp(buf, L"https://example.com/a/hello world.txt"));

    IUri *ubase = NULL, *urel = NULL, *ucomb = NULL;
    CHECK(CreateUri(L"https://example.com/dir/page.html", 0, 0, &ubase) == S_OK);
    CHECK(CreateUri(L"sub/item.json", Uri_CREATE_ALLOW_RELATIVE, 0, &urel) == S_OK);
    CHECK(CoInternetCombineIUri(ubase, urel, 0, &ucomb, 0) == S_OK && ucomb != NULL);
    if (ucomb) {
        BSTR b = NULL;
        check_bstr(L"combIUri", IUri_GetAbsoluteUri(ucomb, &b), b, L"https://example.com/dir/sub/item.json");
        IUri_Release(ucomb);
    }
    IUri_Release(urel);
    IUri_Release(ubase);

    /* CoInternetCompareUrl (Win11 26100: direct string compare, case-sensitive for dwFlags=0) */
    CHECK(CoInternetCompareUrl(L"http://example.com/b", L"http://example.com/b", 0) == S_OK);
    CHECK(CoInternetCompareUrl(L"http://example.com/a", L"http://EXAMPLE.COM/a", 0) == S_FALSE);
    CHECK(CoInternetCompareUrl(L"https://example.com/a", L"https://example.com/b", 0) == S_FALSE);

    /* CoInternetQueryInfo */
    DWORD qv = 99, qcb = 0;
    CHECK(CoInternetQueryInfo(L"https://example.com/", QUERY_IS_SECURE, 0, &qv, sizeof qv, &qcb, 0) == S_OK && qv == 1 && qcb == 4);
    CHECK(CoInternetQueryInfo(L"http://example.com/", QUERY_IS_SECURE, 0, &qv, sizeof qv, &qcb, 0) == S_OK && qv == 0);
    CHECK(CoInternetQueryInfo(L"https://example.com/", QUERY_USES_NETWORK, 0, &qv, sizeof qv, &qcb, 0) == S_OK && qv == 1);
    CHECK(CoInternetQueryInfo(L"file:///C:/a.txt", QUERY_USES_NETWORK, 0, &qv, sizeof qv, &qcb, 0) == S_OK && qv == 0);
    CHECK(CoInternetQueryInfo(L"https://example.com/", 999, 0, &qv, sizeof qv, &qcb, 0) == INET_E_QUERYOPTION_UNKNOWN);

    /* CoInternetGetSecurityUrl / GetSecurityUrlEx & CompareSecurityIds */
    LPWSTR securl = NULL;
    CHECK(CoInternetGetSecurityUrl(L"https://user:pass@example.com/p#frag", &securl, PSU_DEFAULT, 0) == S_OK && securl &&
          !wcscmp(securl, L"https:example.com"));
    CoTaskMemFree(securl);
    CHECK(CoInternetGetSecurityUrl(L"https://example.com/", &securl, 99, 0) == E_INVALIDARG);

    IInternetSecurityManager *sm = NULL;
    CHECK(CoInternetCreateSecurityManager(NULL, &sm, 0) == S_OK);
    BYTE sid1[64], sid2[64], sid3[64];
    DWORD l1 = sizeof sid1, l2 = sizeof sid2, l3 = sizeof sid3;
    CHECK(IInternetSecurityManager_GetSecurityId(sm, L"https://Example.COM/a", sid1, &l1, 0) == S_OK);
    CHECK(IInternetSecurityManager_GetSecurityId(sm, L"https://example.com/b", sid2, &l2, 0) == S_OK);
    CHECK(IInternetSecurityManager_GetSecurityId(sm, L"http://example.com/a", sid3, &l3, 0) == S_OK);
    CHECK(CompareSecurityIds(sid1, l1, sid2, l2, 0) == S_OK);
    CHECK(CompareSecurityIds(sid1, l1, sid3, l3, 0) == S_FALSE);
    CHECK(CompareSecurityIds(NULL, 0, sid1, l1, 0) == E_INVALIDARG);

    /* CoInternetCreateZoneManager */
    IInternetZoneManager *zm = NULL;
    CHECK(CoInternetCreateZoneManager(NULL, NULL, 0) == E_INVALIDARG);
    CHECK(CoInternetCreateZoneManager(NULL, &zm, 0) == S_OK && zm != NULL);
    if (zm) {
        ZONEATTRIBUTES za;
        memset(&za, 0, sizeof za);
        za.cbSize = sizeof za;
        CHECK(IInternetZoneManager_GetZoneAttributes(zm, URLZONE_INTERNET, &za) == S_OK && !wcscmp(za.szDisplayName, L"Internet"));
        DWORD zenum = 0, zcnt = 0, zid = 99;
        CHECK(IInternetZoneManager_CreateZoneEnumerator(zm, &zenum, &zcnt, 0) == S_OK && zcnt == 5);
        CHECK(IInternetZoneManager_GetZoneAt(zm, zenum, 3, &zid) == S_OK && zid == URLZONE_INTERNET);
        CHECK(IInternetZoneManager_GetZoneAt(zm, zenum, 99, &zid) == E_INVALIDARG);
        CHECK(IInternetZoneManager_DestroyZoneEnumerator(zm, zenum) == S_OK);
        CHECK(IInternetZoneManager_DestroyZoneEnumerator(zm, zenum) == E_INVALIDARG);

        DWORD pol = URLPOLICY_QUERY;
        CHECK(IInternetZoneManager_SetZoneActionPolicy(zm, URLZONE_INTERNET, URLACTION_SCRIPT_RUN, (BYTE *)&pol, sizeof pol, URLZONEREG_DEFAULT) == S_OK);
        DWORD got_pol = 99;
        CHECK(IInternetZoneManager_GetZoneActionPolicy(zm, URLZONE_INTERNET, URLACTION_SCRIPT_RUN, (BYTE *)&got_pol, sizeof got_pol, URLZONEREG_DEFAULT) == S_OK && got_pol == URLPOLICY_QUERY);

        BYTE custom_in[4] = { 1, 2, 3, 4 }, *custom_out = NULL;
        DWORD custom_cb = 0;
        CHECK(IInternetZoneManager_SetZoneCustomPolicy(zm, URLZONE_TRUSTED, &IID_IUnknown, custom_in, 4, URLZONEREG_DEFAULT) == S_OK);
        CHECK(IInternetZoneManager_GetZoneCustomPolicy(zm, URLZONE_TRUSTED, &IID_IUnknown, &custom_out, &custom_cb, URLZONEREG_DEFAULT) == S_OK &&
              custom_cb == 4 && custom_out && !memcmp(custom_out, custom_in, 4));
        CoTaskMemFree(custom_out);

        IInternetZoneManagerEx2 *zm2 = NULL;
        CHECK(IInternetZoneManager_QueryInterface(zm, &IID_IInternetZoneManagerEx2, (void **)&zm2) == S_OK && zm2 != NULL);
        if (zm2) {
            DWORD st = 99; BOOL pe = TRUE;
            CHECK(IInternetZoneManagerEx2_GetZoneSecurityState(zm2, URLZONE_INTERNET, TRUE, &st, &pe) == S_OK && st == 0 && !pe);
            CHECK(IInternetZoneManagerEx2_FixUnsecureSettings(zm2) == S_OK);
            IInternetZoneManagerEx2_Release(zm2);
        }
        IInternetZoneManager_Release(zm);
    }

    /* Feature Control APIs */
    CHECK(CoInternetIsFeatureEnabled(FEATURE_ENTRY_COUNT, GET_FEATURE_FROM_PROCESS) == E_FAIL);
    CHECK(CoInternetSetFeatureEnabled(FEATURE_ENTRY_COUNT, SET_FEATURE_ON_PROCESS, TRUE) == E_FAIL);
    CHECK(CoInternetIsFeatureEnabled(FEATURE_DISABLE_NAVIGATION_SOUNDS, GET_FEATURE_FROM_PROCESS) == S_FALSE);
    CHECK(CoInternetSetFeatureEnabled(FEATURE_DISABLE_NAVIGATION_SOUNDS, SET_FEATURE_ON_PROCESS, TRUE) == S_OK);
    CHECK(CoInternetIsFeatureEnabled(FEATURE_DISABLE_NAVIGATION_SOUNDS, GET_FEATURE_FROM_PROCESS) == S_OK);
    /* Thread override beats process setting */
    CHECK(CoInternetSetFeatureEnabled(FEATURE_DISABLE_NAVIGATION_SOUNDS, SET_FEATURE_ON_THREAD, FALSE) == S_OK);
    CHECK(CoInternetIsFeatureEnabled(FEATURE_DISABLE_NAVIGATION_SOUNDS, GET_FEATURE_FROM_THREAD) == S_FALSE);
    CHECK(CoInternetIsFeatureEnabled(FEATURE_DISABLE_NAVIGATION_SOUNDS, GET_FEATURE_FROM_PROCESS) == S_OK);
    /* Zone elevation */
    CHECK(CoInternetSetFeatureEnabled(FEATURE_ZONE_ELEVATION, SET_FEATURE_ON_PROCESS, FALSE) == S_OK);
    CHECK(CoInternetIsFeatureZoneElevationEnabled(L"https://example.com/", L"file:///C:/a.htm", sm, GET_FEATURE_FROM_PROCESS) == S_FALSE);
    CHECK(CoInternetSetFeatureEnabled(FEATURE_ZONE_ELEVATION, SET_FEATURE_ON_PROCESS, TRUE) == S_OK);
    CHECK(CoInternetIsFeatureZoneElevationEnabled(L"https://example.com/", L"file:///C:/a.htm", sm, GET_FEATURE_FROM_PROCESS) == S_OK);
    CHECK(CoInternetIsFeatureZoneElevationEnabled(L"file:///C:/a.htm", L"https://example.com/", sm, GET_FEATURE_FROM_PROCESS) == S_FALSE);
    IInternetSecurityManager_Release(sm);
}

static void test_misc_urlmon(void)
{
    /* ObtainUserAgentString + UrlMkGetSessionOption / UrlMkSetSessionOption */
    char ua[256] = { 0 };
    DWORD sz = 4;
    CHECK(ObtainUserAgentString(0, ua, &sz) == E_OUTOFMEMORY && sz > 10);
    sz = sizeof ua;
    CHECK(ObtainUserAgentString(0, ua, &sz) == S_OK && strstr(ua, "Mozilla") != NULL && sz == strlen(ua) + 1);
    /* the version picks the string: IE7-compatible by default, IE11's "like Gecko" from 11 (Wine misc.c test_user_agent) */
    CHECK(strstr(ua, "MSIE 7.0") && strstr(ua, "Trident/7.0"));
    sz = sizeof ua;
    CHECK(ObtainUserAgentString(11, ua, &sz) == S_OK && strstr(ua, "like Gecko") && !strstr(ua, "MSIE"));
    sz = sizeof ua;
    CHECK(ObtainUserAgentString(9, ua, &sz) == S_OK && !strncmp(ua, "Mozilla/5.0 (compatible; MSIE 9.0;", 34));
    /* CoInternetQueryInfo with a buffer too small for its DWORD: E_FAIL */
    {
        DWORD qv = 0, cb = 0;
        CHECK(CoInternetQueryInfo(L"http://www.example.com/", QUERY_USES_NETWORK, 0, &qv, 3, &cb, 0) == E_FAIL);
        CHECK(CoInternetQueryInfo(L"http://www.example.com/", QUERY_USES_NETWORK, 0, &qv, sizeof qv, &cb, 0) == S_OK && cb == sizeof qv);
    }

    const char *custom_ua = "TitaniaTestAgent/1.0";
    CHECK(UrlMkSetSessionOption(URLMON_OPTION_USERAGENT, (void *)custom_ua, (DWORD)strlen(custom_ua), 0) == S_OK);
    sz = sizeof ua;
    CHECK(ObtainUserAgentString(0, ua, &sz) == S_OK && !strcmp(ua, custom_ua));
    DWORD out_len = 0;
    memset(ua, 0, sizeof ua);
    /* E_OUTOFMEMORY even when the agent fits and is copied (Wine misc.c test_user_agent) */
    CHECK(UrlMkGetSessionOption(URLMON_OPTION_USERAGENT, ua, sizeof ua, &out_len, 0) == E_OUTOFMEMORY && !strcmp(ua, custom_ua));
    CHECK(UrlMkSetSessionOption(URLMON_OPTION_USERAGENT_REFRESH, NULL, 0, 0) == S_OK);
    sz = sizeof ua;
    CHECK(ObtainUserAgentString(0, ua, &sz) == S_OK && strstr(ua, "Mozilla") != NULL);

    /* RegisterMediaTypes */
    LPCSTR types[2] = { "text/html", "application/json" };
    CLIPFORMAT cfs[2] = { 0, 0 };
    CHECK(RegisterMediaTypes(2, types, cfs) == S_OK && cfs[0] != 0 && cfs[1] != 0 && cfs[0] != cfs[1]);

    /* GetClassFileOrMime */
    CLSID clsid = { 0 };
    CHECK(GetClassFileOrMime(NULL, NULL, NULL, 0, NULL, 0, &clsid) == E_INVALIDARG);
    HKEY k = NULL;
    if (!RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\Classes\\MIME\\Database\\Content Type\\application/x-tt-clsid-test",
                         0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL)) {
        const WCHAR *guid_s = L"{79EAC9E0-BAF9-11CE-8C82-00AA004BA90B}";
        RegSetValueExW(k, L"CLSID", 0, REG_SZ, (const BYTE *)guid_s, (DWORD)((wcslen(guid_s) + 1) * sizeof(WCHAR)));
        RegCloseKey(k);
        CHECK(GetClassFileOrMime(NULL, NULL, NULL, 0, L"application/x-tt-clsid-test", 0, &clsid) == S_OK &&
              IsEqualCLSID(&clsid, &CLSID_StdURLMoniker));
        RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\Classes\\MIME\\Database\\Content Type\\application/x-tt-clsid-test");
    }

    /* CoGetClassObjectFromURL */
    IClassFactory *cf = NULL;
    CHECK(CoGetClassObjectFromURL(&CLSID_StdURLMoniker, NULL, 0, 0, NULL, NULL, CLSCTX_INPROC_SERVER, NULL, &IID_IClassFactory, (void **)&cf) == S_OK && cf != NULL);
    if (cf) IClassFactory_Release(cf);

    /* Misc exports */
    CHECK(IsLoggingEnabledA("https://example.com") == FALSE);
    CHECK(IsLoggingEnabledW(L"https://example.com") == FALSE);
    CHECK(AsyncInstallDistributionUnit(L"test", NULL, NULL, 0, 0, NULL, NULL, NULL, 0) == E_NOTIMPL);
    SOFTDISTINFO sdi;
    memset(&sdi, 0, sizeof sdi);
    CHECK(GetSoftwareUpdateInfo(L"test", &sdi) == E_INVALIDARG);
    sdi.cbSize = sizeof sdi;
    CHECK(GetSoftwareUpdateInfo(L"test", &sdi) == S_FALSE);
    CHECK(HlinkNavigateString(NULL, NULL) == E_INVALIDARG);
    CHECK(HlinkGoBack(NULL) == E_INVALIDARG);
    CHECK(HlinkGoForward(NULL) == E_INVALIDARG);

    HMODULE hUm = GetModuleHandleW(L"urlmon.dll");
    CHECK(hUm != NULL);
    if (hUm) {
        typedef HRESULT (WINAPI *extract_fn)(void *, const char *);
        typedef BOOL (WINAPI *secband_fn)(DWORD);
        extract_fn pExtract = (extract_fn)GetProcAddress(hUm, "Extract");
        secband_fn pSecband = (secband_fn)GetProcAddress(hUm, "ShouldShowIntranetWarningSecband");
        CHECK(pExtract != NULL && pExtract(NULL, NULL) == E_INVALIDARG);
        CHECK(pSecband != NULL && pSecband(0) == FALSE);
    }
}

typedef struct {
    const IBindStatusCallbackVtbl *lpVtbl;
    LONG refs;
    int stopped;
    HRESULT stop_hr;
    int data_avail;
} AbortBSC;
static HRESULT WINAPI absc_qi(IBindStatusCallback *u, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IBindStatusCallback)) {
        *o = u; u->lpVtbl->AddRef(u); return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI absc_addref(IBindStatusCallback *u) { return (ULONG)InterlockedIncrement(&((AbortBSC *)u)->refs); }
static ULONG WINAPI absc_release(IBindStatusCallback *u) { return (ULONG)InterlockedDecrement(&((AbortBSC *)u)->refs); }
static HRESULT WINAPI absc_start(IBindStatusCallback *u, DWORD r, IBinding *pib)
{
    (void)u; (void)r;
    if (pib) IBinding_Abort(pib);
    return S_OK;
}
static HRESULT WINAPI absc_prio(IBindStatusCallback *u, LONG *p) { (void)u; if (p) *p = 0; return S_OK; }
static HRESULT WINAPI absc_low(IBindStatusCallback *u, DWORD r) { (void)u; (void)r; return S_OK; }
static HRESULT WINAPI absc_prog(IBindStatusCallback *u, ULONG p, ULONG m, ULONG sc, LPCWSTR t) { (void)u; (void)p; (void)m; (void)sc; (void)t; return S_OK; }
static HRESULT WINAPI absc_stop(IBindStatusCallback *u, HRESULT hr, LPCWSTR e)
{
    (void)e;
    ((AbortBSC *)u)->stopped++;
    ((AbortBSC *)u)->stop_hr = hr;
    return S_OK;
}
static HRESULT WINAPI absc_gbi(IBindStatusCallback *u, DWORD *f, BINDINFO *bi) { (void)u; (void)f; (void)bi; return S_OK; }
static HRESULT WINAPI absc_data(IBindStatusCallback *u, DWORD f, DWORD sz, FORMATETC *fe, STGMEDIUM *sm)
{
    (void)f; (void)sz; (void)fe; (void)sm;
    ((AbortBSC *)u)->data_avail++;
    return S_OK;
}
static HRESULT WINAPI absc_obj(IBindStatusCallback *u, REFIID r, IUnknown *p) { (void)u; (void)r; (void)p; return S_OK; }
static const IBindStatusCallbackVtbl abort_bsc_vtbl = {
    absc_qi, absc_addref, absc_release, absc_start, absc_prio, absc_low, absc_prog, absc_stop, absc_gbi, absc_data, absc_obj
};

static DWORD WINAPI enum_stress_worker(void *arg)
{
    IEnumString *en = (IEnumString *)arg;
    for (int i = 0; i < 64; i++) {
        LPOLESTR s = NULL;
        ULONG got = 0;
        HRESULT hr = IEnumString_Next(en, 1, &s, &got);
        if (hr == S_OK && got == 1 && s) CoTaskMemFree(s);
        if ((i & 3) == 0) IEnumString_Reset(en);
        if ((i & 7) == 0) IEnumString_Skip(en, 1);
        if ((i & 15) == 0) {
            IEnumString *cl = NULL;
            if (IEnumString_Clone(en, &cl) == S_OK && cl) IEnumString_Release(cl);
        }
    }
    return 0;
}

static void test_review_regressions(void)
{
    /* H1: GetClassFileOrMime & RegisterMediaTypes reject unreadable guest string pointers without faulting */
    CLSID clsid = { 0 };
    CHECK(GetClassFileOrMime(NULL, (LPCWSTR)(ULONG_PTR)0x1234, NULL, 0, NULL, 0, &clsid) == E_INVALIDARG);
    CHECK(GetClassFileOrMime(NULL, NULL, NULL, 0, (LPCWSTR)(ULONG_PTR)0x1234, 0, &clsid) == E_INVALIDARG);
    LPCSTR bad_types[1] = { (LPCSTR)(ULONG_PTR)0x1234 };
    CLIPFORMAT bad_cfs[1] = { 0 };
    CHECK(RegisterMediaTypes(1, bad_types, bad_cfs) == E_POINTER);

    /* M1 & L5: file://localhost/C:/..., file://C:\..., and Uri_CREATE_FILE_USE_DOS_PATH across all 4 sibling sites */
    WCHAR buf[256];
    DWORD len = 0;
    CHECK(CoInternetParseUrl(L"file://localhost/C:/dir/file.txt", PARSE_PATH_FROM_URL, 0, buf, 256, &len, 0) == S_OK &&
          !wcscmp(buf, L"C:\\dir\\file.txt"));

    IUri *uri = NULL, *sec = NULL, *rebuilt = NULL;
    CHECK(CreateUri(L"file://C:\\dir\\file.txt", 0, 0, &uri) == S_OK && uri != NULL);
    if (uri) {
        DWORD dw = 99; BOOL has_host = TRUE; BSTR b = NULL;
        CHECK(IUri_GetScheme(uri, &dw) == S_OK && dw == URL_SCHEME_FILE);
        CHECK(IUri_GetZone(uri, &dw) == E_NOTIMPL && dw == URLZONE_INVALID);
        CHECK(IUri_HasProperty(uri, Uri_PROPERTY_HOST, &has_host) == S_OK && !has_host);
        check_bstr(L"file2slash.abs", IUri_GetAbsoluteUri(uri, &b), b, L"file:///C:/dir/file.txt");
        IUri_Release(uri);
    }

    CHECK(CreateUri(L"\\\\srv\\share\\a.txt", Uri_CREATE_ALLOW_IMPLICIT_FILE_SCHEME | Uri_CREATE_FILE_USE_DOS_PATH, 0, &uri) == S_OK && uri != NULL);
    if (uri) {
        CHECK(CoInternetParseIUri(uri, PARSE_PATH_FROM_URL, 0, buf, 256, &len, 0) == S_OK &&
              !wcscmp(buf, L"\\\\srv\\share\\a.txt"));
        CHECK(CoInternetGetSecurityUrlEx(uri, &sec, PSU_DEFAULT, 0) == S_OK && sec != NULL);
        if (sec) {
            BSTR b = NULL;
            check_bstr(L"unc.securl", IUri_GetAbsoluteUri(sec, &b), b, L"file://srv/share/a.txt");
            IUri_Release(sec);
        }
        IUriBuilder *ub = NULL;
        CHECK(CreateIUriBuilder(uri, 0, 0, &ub) == S_OK && ub != NULL);
        if (ub) {
            CHECK(IUriBuilder_CreateUri(ub, Uri_CREATE_CANONICALIZE, 0, 0, &rebuilt) == S_OK && rebuilt != NULL);
            if (rebuilt) {
                BSTR b = NULL;
                check_bstr(L"unc.builder", IUri_GetAbsoluteUri(rebuilt, &b), b, L"file://srv/share/a.txt");
                IUri_Release(rebuilt);
            }
            IUriBuilder_Release(ub);
        }
        IUri_Release(uri);
    }

    CHECK(CreateUri(L"C:\\dir\\a.txt", Uri_CREATE_ALLOW_IMPLICIT_FILE_SCHEME | Uri_CREATE_FILE_USE_DOS_PATH, 0, &uri) == S_OK && uri != NULL);
    if (uri) {
        CHECK(CoInternetGetSecurityUrlEx(uri, &sec, PSU_DEFAULT, 0) == S_OK && sec != NULL);
        if (sec) {
            BSTR b = NULL; DWORD z = 99;
            check_bstr(L"dos.securl", IUri_GetAbsoluteUri(sec, &b), b, L"file:///C:/dir/a.txt");
            CHECK(IUri_GetZone(sec, &z) == E_NOTIMPL && z == URLZONE_INVALID);
            IUri_Release(sec);
        }
        IUri_Release(uri);
    }

    /* M2: StringEnum concurrent thread-safety */
    IInternetSecurityManager *sm = NULL;
    CHECK(CoInternetCreateSecurityManager(NULL, &sm, 0) == S_OK && sm != NULL);
    if (sm) {
        CHECK(IInternetSecurityManager_SetZoneMapping(sm, URLZONE_TRUSTED, L"https://*.scheme.test", SZM_CREATE) == S_OK);
        CHECK(IInternetSecurityManager_SetZoneMapping(sm, URLZONE_TRUSTED, L"*.apex.test", SZM_CREATE) == S_OK);

        /* M4: scheme-prefixed wildcards + apex match */
        DWORD z = 99;
        CHECK(IInternetSecurityManager_MapUrlToZone(sm, L"https://sub.scheme.test/a", &z, 0) == S_OK && z == URLZONE_TRUSTED);
        CHECK(IInternetSecurityManager_MapUrlToZone(sm, L"https://scheme.test/a", &z, 0) == S_OK && z == URLZONE_TRUSTED);
        CHECK(IInternetSecurityManager_MapUrlToZone(sm, L"http://sub.scheme.test/a", &z, 0) == S_OK && z == URLZONE_INTERNET);
        CHECK(IInternetSecurityManager_MapUrlToZone(sm, L"https://sub.apex.test/x", &z, 0) == S_OK && z == URLZONE_TRUSTED);
        CHECK(IInternetSecurityManager_MapUrlToZone(sm, L"https://apex.test/x", &z, 0) == S_OK && z == URLZONE_TRUSTED);

        IEnumString *en = NULL;
        CHECK(IInternetSecurityManager_GetZoneMappings(sm, URLZONE_TRUSTED, &en, 0) == S_OK && en != NULL);
        if (en) {
            HANDLE th[2];
            th[0] = CreateThread(NULL, 0, enum_stress_worker, en, 0, NULL);
            th[1] = CreateThread(NULL, 0, enum_stress_worker, en, 0, NULL);
            CHECK(th[0] != NULL && th[1] != NULL);
            if (th[0] && th[1]) WaitForMultipleObjects(2, th, TRUE, 10000);
            if (th[0]) CloseHandle(th[0]);
            if (th[1]) CloseHandle(th[1]);
            IEnumString_Release(en);
        }

        /* L7: GET_FEATURE_FROM_PROCESS ignores per-thread zone override */
        CHECK(CoInternetSetFeatureEnabled(FEATURE_MIME_SNIFFING, SET_FEATURE_ON_PROCESS, TRUE) == S_OK);
        CHECK(CoInternetSetFeatureEnabled(FEATURE_MIME_SNIFFING, SET_FEATURE_ON_THREAD_INTERNET, FALSE) == S_OK);
        CHECK(CoInternetIsFeatureEnabledForUrl(FEATURE_MIME_SNIFFING, GET_FEATURE_FROM_THREAD, L"https://example.com/", sm) == S_FALSE);
        CHECK(CoInternetIsFeatureEnabledForUrl(FEATURE_MIME_SNIFFING, GET_FEATURE_FROM_PROCESS, L"https://example.com/", sm) == S_OK);

        IInternetSecurityManager_Release(sm);
    }

    /* M3: UrlMonikerUriContainer reflects updated URI after IPersistStream::Load */
    IMoniker *mk1 = NULL, *mk2 = NULL;
    CHECK(CreateURLMoniker(NULL, L"https://before.example.com/1", &mk1) == S_OK && mk1 != NULL);
    CHECK(CreateURLMoniker(NULL, L"https://after.example.com/2", &mk2) == S_OK && mk2 != NULL);
    if (mk1 && mk2) {
        IUriContainer *uc = NULL;
        CHECK(IMoniker_QueryInterface(mk1, &IID_IUriContainer, (void **)&uc) == S_OK && uc != NULL);
        if (uc) {
            IStream *stm = NULL;
            CHECK(CreateStreamOnHGlobal(NULL, TRUE, &stm) == S_OK && stm != NULL);
            if (stm) {
                CHECK(IMoniker_Save(mk2, stm, TRUE) == S_OK);
                LARGE_INTEGER zero = { { 0 } };
                IStream_Seek(stm, zero, STREAM_SEEK_SET, NULL);
                CHECK(IMoniker_Load(mk1, stm) == S_OK);
                IUri *live_uri = NULL;
                CHECK(IUriContainer_GetIUri(uc, &live_uri) == S_OK && live_uri != NULL);
                if (live_uri) {
                    BSTR b = NULL;
                    check_bstr(L"uc.postload", IUri_GetAbsoluteUri(live_uri, &b), b, L"https://after.example.com/2");
                    IUri_Release(live_uri);
                }
                IStream_Release(stm);
            }
            IUriContainer_Release(uc);
        }
    }
    if (mk1) IMoniker_Release(mk1);
    if (mk2) IMoniker_Release(mk2);

    /* L1: BindToStorage honors IBinding::Abort() during OnStartBinding */
    WCHAR tmp_dir[MAX_PATH], tmp_file[MAX_PATH];
    if (GetTempPathW(MAX_PATH, tmp_dir) && GetTempFileNameW(tmp_dir, L"uma", 0, tmp_file)) {
        HANDLE hf = CreateFileW(tmp_file, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) { DWORD wr = 0; WriteFile(hf, "ABORT", 5, &wr, NULL); CloseHandle(hf); }
        IMoniker *fmk = NULL;
        if (CreateURLMonikerEx(NULL, tmp_file, &fmk, URL_MK_UNIFORM) == S_OK && fmk) {
            AbortBSC absc = { &abort_bsc_vtbl, 1, 0, S_OK, 0 };
            IStream *stm = (IStream *)1;
            CHECK(BindAsyncMoniker(fmk, 0, (IBindStatusCallback *)&absc, &IID_IStream, (void **)&stm) == E_ABORT && stm == NULL);
            CHECK(absc.stopped == 1 && absc.stop_hr == E_ABORT && absc.data_avail == 0);
            IMoniker_Release(fmk);
        }
        DeleteFileW(tmp_file);
    }
}

typedef HRESULT (WINAPI *pfn_GetIUriPriv)(IUri *, void **);
typedef HRESULT (WINAPI *pfn_URLOpenBlockingStreamA)(IUnknown *, LPCSTR, IStream **, DWORD, IBindStatusCallback *);
typedef HRESULT (WINAPI *pfn_URLOpenBlockingStreamW)(IUnknown *, LPCWSTR, IStream **, DWORD, IBindStatusCallback *);
typedef HRESULT (WINAPI *pfn_URLOpenStreamA)(IUnknown *, LPCSTR, DWORD, IBindStatusCallback *);
typedef HRESULT (WINAPI *pfn_URLOpenStreamW)(IUnknown *, LPCWSTR, DWORD, IBindStatusCallback *);
typedef HRESULT (WINAPI *pfn_URLOpenPullStreamW)(IUnknown *, LPCWSTR, DWORD, IBindStatusCallback *);
typedef HRESULT (WINAPI *pfn_URLDownloadToFileA)(IUnknown *, LPCSTR, LPCSTR, DWORD, IBindStatusCallback *);
typedef HRESULT (WINAPI *pfn_URLDownloadToFileW)(IUnknown *, LPCWSTR, LPCWSTR, DWORD, IBindStatusCallback *);
typedef HRESULT (WINAPI *pfn_URLDownloadToCacheFileA)(IUnknown *, LPCSTR, LPSTR, DWORD, DWORD, IBindStatusCallback *);
typedef HRESULT (WINAPI *pfn_URLDownloadToCacheFileW)(IUnknown *, LPCWSTR, LPWSTR, DWORD, DWORD, IBindStatusCallback *);
typedef BOOL    (WINAPI *pfn_IsLoggingEnabledA)(LPCSTR);
typedef BOOL    (WINAPI *pfn_IsLoggingEnabledW)(LPCWSTR);
typedef BOOL    (WINAPI *pfn_ShouldShowIntranetWarningSecband)(DWORD);

typedef struct {
    const IBindStatusCallbackVtbl *lpVtbl;
    LONG ref;
    int started;
    int stopped;
    int got_data;
    DWORD data_bytes;
} RecBSC;

static HRESULT WINAPI rec_qi(IBindStatusCallback *This, REFIID riid, void **ppv)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IBindStatusCallback)) {
        *ppv = This;
        InterlockedIncrement(&((RecBSC *)This)->ref);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI rec_addref(IBindStatusCallback *This) { return (ULONG)InterlockedIncrement(&((RecBSC *)This)->ref); }
static ULONG WINAPI rec_rel(IBindStatusCallback *This) { return (ULONG)InterlockedDecrement(&((RecBSC *)This)->ref); }
static HRESULT WINAPI rec_start(IBindStatusCallback *This, DWORD r, IBinding *b) { (void)r; (void)b; ((RecBSC *)This)->started++; return S_OK; }
static HRESULT WINAPI rec_prio(IBindStatusCallback *This, LONG *p) { (void)This; if (p) *p = 0; return S_OK; }
static HRESULT WINAPI rec_low(IBindStatusCallback *This, DWORD r) { (void)This; (void)r; return S_OK; }
static HRESULT WINAPI rec_prog(IBindStatusCallback *This, ULONG a, ULONG b, ULONG c, LPCWSTR d) { (void)This; (void)a; (void)b; (void)c; (void)d; return S_OK; }
static HRESULT WINAPI rec_stop(IBindStatusCallback *This, HRESULT hr, LPCWSTR err) { (void)hr; (void)err; ((RecBSC *)This)->stopped++; return S_OK; }
static HRESULT WINAPI rec_gbi(IBindStatusCallback *This, DWORD *f, BINDINFO *bi) { (void)This; if (f) *f = 0; (void)bi; return S_OK; }
static HRESULT WINAPI rec_data(IBindStatusCallback *This, DWORD f, DWORD sz, FORMATETC *fe, STGMEDIUM *stg)
{
    (void)f; (void)fe; (void)stg;
    RecBSC *r = (RecBSC *)This;
    r->got_data++;
    r->data_bytes = sz;
    return S_OK;
}
static HRESULT WINAPI rec_obj(IBindStatusCallback *This, REFIID riid, IUnknown *u) { (void)This; (void)riid; (void)u; return S_OK; }

static const IBindStatusCallbackVtbl rec_bsc_vtbl = {
    rec_qi, rec_addref, rec_rel, rec_start, rec_prio, rec_low, rec_prog, rec_stop, rec_gbi, rec_data, rec_obj
};

static void test_downloads_streams_and_stubs(void)
{
    HMODULE hUm = GetModuleHandleA("urlmon.dll");
    if (!hUm) hUm = LoadLibraryA("urlmon.dll");
    CHECK(hUm != NULL);
    if (!hUm) return;

    pfn_GetIUriPriv pGetIUriPriv = (pfn_GetIUriPriv)GetProcAddress(hUm, "GetIUriPriv");
    pfn_URLOpenBlockingStreamA pOpenBlkA = (pfn_URLOpenBlockingStreamA)GetProcAddress(hUm, "URLOpenBlockingStreamA");
    pfn_URLOpenBlockingStreamW pOpenBlkW = (pfn_URLOpenBlockingStreamW)GetProcAddress(hUm, "URLOpenBlockingStreamW");
    pfn_URLOpenStreamA pOpenStmA = (pfn_URLOpenStreamA)GetProcAddress(hUm, "URLOpenStreamA");
    pfn_URLOpenStreamW pOpenStmW = (pfn_URLOpenStreamW)GetProcAddress(hUm, "URLOpenStreamW");
    pfn_URLOpenPullStreamW pOpenPullW = (pfn_URLOpenPullStreamW)GetProcAddress(hUm, "URLOpenPullStreamW");
    pfn_URLDownloadToFileA pDlFileA = (pfn_URLDownloadToFileA)GetProcAddress(hUm, "URLDownloadToFileA");
    pfn_URLDownloadToFileW pDlFileW = (pfn_URLDownloadToFileW)GetProcAddress(hUm, "URLDownloadToFileW");
    pfn_URLDownloadToCacheFileA pDlCacheA = (pfn_URLDownloadToCacheFileA)GetProcAddress(hUm, "URLDownloadToCacheFileA");
    pfn_URLDownloadToCacheFileW pDlCacheW = (pfn_URLDownloadToCacheFileW)GetProcAddress(hUm, "URLDownloadToCacheFileW");
    pfn_IsLoggingEnabledA pLogA = (pfn_IsLoggingEnabledA)GetProcAddress(hUm, "IsLoggingEnabledA");
    pfn_IsLoggingEnabledW pLogW = (pfn_IsLoggingEnabledW)GetProcAddress(hUm, "IsLoggingEnabledW");
    pfn_ShouldShowIntranetWarningSecband pSecband = (pfn_ShouldShowIntranetWarningSecband)GetProcAddress(hUm, "ShouldShowIntranetWarningSecband");

    CHECK(pGetIUriPriv && pOpenBlkA && pOpenBlkW && pOpenStmA && pOpenStmW && pOpenPullW);
    CHECK(pDlFileA && pDlFileW && pDlCacheA && pDlCacheW && pLogA && pLogW && pSecband);
    if (!pGetIUriPriv || !pOpenBlkW || !pDlFileW || !pDlCacheW) return;

    /* GetIUriPriv */
    void *priv = (void *)0xdeadbeef;
    CHECK(pGetIUriPriv(NULL, &priv) == E_INVALIDARG && priv == NULL);
    CHECK(pGetIUriPriv(NULL, NULL) == E_POINTER);
    IUri *uri = NULL;
    CHECK(CreateUri(L"https://example.org/test?x=1", Uri_CREATE_CANONICALIZE, 0, &uri) == S_OK && uri != NULL);
    if (uri) {
        priv = NULL;
        CHECK(pGetIUriPriv(uri, &priv) == S_OK && priv != NULL);
        if (priv) {
            IUri *as_uri = (IUri *)priv;
            BSTR host = NULL;
            CHECK(IUri_GetHost(as_uri, &host) == S_OK && host && wcscmp(host, L"example.org") == 0);
            if (host) SysFreeString(host);
            IUnknown_Release((IUnknown *)priv);
        }
        IUri_Release(uri);
    }

    /* Create a temp source file and test file:// downloads + streams */
    WCHAR tmp_dir[MAX_PATH], src_w[MAX_PATH], dst_w[MAX_PATH], cache_w[MAX_PATH];
    char src_a[MAX_PATH], dst_a[MAX_PATH], cache_a[MAX_PATH];
    const char payload[] = "Hello urlmon Topic 436!";
    DWORD plen = (DWORD)strlen(payload);
    if (GetTempPathW(MAX_PATH, tmp_dir) && GetTempFileNameW(tmp_dir, L"um4", 0, src_w)) {
        HANDLE hf = CreateFileW(src_w, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) { DWORD wr = 0; WriteFile(hf, payload, plen, &wr, NULL); CloseHandle(hf); }

        WideCharToMultiByte(CP_ACP, 0, src_w, -1, src_a, MAX_PATH, NULL, NULL);

        /* URLOpenBlockingStreamW & A */
        IStream *stm = NULL;
        CHECK(pOpenBlkW(NULL, NULL, &stm, 0, NULL) == E_INVALIDARG);
        CHECK(pOpenBlkW(NULL, src_w, NULL, 0, NULL) == E_INVALIDARG);
        CHECK(pOpenBlkW(NULL, src_w, &stm, 0, NULL) == S_OK && stm != NULL);
        if (stm) {
            char buf[64] = {0};
            ULONG rd = 0;
            CHECK(IStream_Read(stm, buf, sizeof(buf) - 1, &rd) == S_OK && rd == plen && strcmp(buf, payload) == 0);
            IStream_Release(stm);
        }
        stm = NULL;
        CHECK(pOpenBlkA(NULL, src_a, &stm, 0, NULL) == S_OK && stm != NULL);
        if (stm) {
            char buf[64] = {0};
            ULONG rd = 0;
            CHECK(IStream_Read(stm, buf, sizeof(buf) - 1, &rd) == S_OK && rd == plen && strcmp(buf, payload) == 0);
            IStream_Release(stm);
        }

        /* URLOpenStreamW / A / URLOpenPullStreamW */
        RecBSC cb1 = { &rec_bsc_vtbl, 1, 0, 0, 0, 0 };
        CHECK(pOpenStmW(NULL, NULL, 0, NULL) == E_INVALIDARG);
        CHECK(pOpenStmW(NULL, src_w, 0, (IBindStatusCallback *)&cb1) == S_OK);
        CHECK(cb1.started == 1 && cb1.stopped == 1 && cb1.got_data == 1 && cb1.data_bytes == plen);

        RecBSC cb2 = { &rec_bsc_vtbl, 1, 0, 0, 0, 0 };
        CHECK(pOpenStmA(NULL, src_a, 0, (IBindStatusCallback *)&cb2) == S_OK);
        CHECK(cb2.got_data == 1 && cb2.data_bytes == plen);

        RecBSC cb3 = { &rec_bsc_vtbl, 1, 0, 0, 0, 0 };
        CHECK(pOpenPullW(NULL, src_w, 0, (IBindStatusCallback *)&cb3) == S_OK);
        CHECK(cb3.got_data == 1 && cb3.data_bytes == plen);

        /* URLDownloadToFileW & A */
        lstrcpyW(dst_w, src_w);
        lstrcatW(dst_w, L".dlw");
        CHECK(pDlFileW(NULL, NULL, dst_w, 0, NULL) == E_INVALIDARG);
        CHECK(pDlFileW(NULL, src_w, dst_w, 0, NULL) == S_OK);
        hf = CreateFileW(dst_w, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hf != INVALID_HANDLE_VALUE);
        if (hf != INVALID_HANDLE_VALUE) {
            char buf[64] = {0}; DWORD rd = 0;
            CHECK(ReadFile(hf, buf, sizeof(buf) - 1, &rd, NULL) && rd == plen && strcmp(buf, payload) == 0);
            CloseHandle(hf);
        }
        DeleteFileW(dst_w);

        lstrcpyA(dst_a, src_a);
        lstrcatA(dst_a, ".dla");
        CHECK(pDlFileA(NULL, src_a, dst_a, 0, NULL) == S_OK);
        DeleteFileA(dst_a);

        /* URLDownloadToCacheFileW & A */
        memset(cache_w, 0, sizeof(cache_w));
        CHECK(pDlCacheW(NULL, NULL, cache_w, MAX_PATH, 0, NULL) == E_INVALIDARG);
        CHECK(pDlCacheW(NULL, src_w, cache_w, 0, 0, NULL) == E_INVALIDARG);
        CHECK(pDlCacheW(NULL, src_w, cache_w, MAX_PATH, 0, NULL) == S_OK && cache_w[0] != 0);
        if (cache_w[0]) DeleteFileW(cache_w);

        memset(cache_a, 0, sizeof(cache_a));
        CHECK(pDlCacheA(NULL, src_a, cache_a, MAX_PATH, 0, NULL) == S_OK && cache_a[0] != 0);
        if (cache_a[0]) DeleteFileA(cache_a);

        DeleteFileW(src_w);
    }

    /* Registry-backed IsLoggingEnabledA/W and ShouldShowIntranetWarningSecband */
    CHECK(pLogW(NULL) == FALSE && pLogW(L"") == FALSE);
    CHECK(pLogA(NULL) == FALSE && pLogA("") == FALSE);
    HKEY hk = NULL;
    if (RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings",
                        0, NULL, 0, KEY_SET_VALUE, NULL, &hk, NULL) == ERROR_SUCCESS) {
        DWORD one = 1, zero = 0;
        RegSetValueExW(hk, L"UrlLogging", 0, REG_DWORD, (const BYTE *)&one, sizeof(one));
        CHECK(pLogW(L"https://example.com") == TRUE);
        CHECK(pLogA("https://example.com") == TRUE);
        RegSetValueExW(hk, L"UrlLogging", 0, REG_DWORD, (const BYTE *)&zero, sizeof(zero));
        CHECK(pLogW(L"https://example.com") == FALSE);
        CHECK(pLogA("https://example.com") == FALSE);
        RegDeleteValueW(hk, L"UrlLogging");
        RegCloseKey(hk);
    }
    if (RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\Microsoft\\Internet Explorer\\Main",
                        0, NULL, 0, KEY_SET_VALUE, NULL, &hk, NULL) == ERROR_SUCCESS) {
        DWORD one = 1, zero = 0;
        RegSetValueExW(hk, L"WarnOnIntranet", 0, REG_DWORD, (const BYTE *)&one, sizeof(one));
        CHECK(pSecband(0) == TRUE);
        RegSetValueExW(hk, L"WarnOnIntranet", 0, REG_DWORD, (const BYTE *)&zero, sizeof(zero));
        CHECK(pSecband(0) == FALSE);
        RegDeleteValueW(hk, L"WarnOnIntranet");
        RegCloseKey(hk);
    }
}

/* ------------------------------------------------------------------ audit 12: downloads over 64 MiB */

/* bodies past 64 MiB were silently cut off and the bind still returned S_OK; a loopback HTTP server
 * streams BIG_SIZE pattern bytes to each of two connections */
#define BIG_SIZE (68u << 20)
static SOCKET big_srv = INVALID_SOCKET;
static BYTE big_byte(unsigned x) { return (BYTE)(x ^ (x >> 9) ^ (x >> 17)); }
static DWORD WINAPI big_http_thread(void *arg)
{
    static char buf[65536];
    for (int conn = 0; conn < 2; conn++) {
        SOCKET c = accept(big_srv, NULL, NULL);
        if (c == INVALID_SOCKET) return 1;
        char req[4096]; int got = 0;
        while (got < (int)sizeof req - 1) {
            int n = recv(c, req + got, (int)sizeof req - 1 - got, 0);
            if (n <= 0) break;
            got += n; req[got] = 0;
            if (strstr(req, "\r\n\r\n")) break;
        }
        int hl = sprintf(buf, "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: %u\r\nConnection: close\r\n\r\n", BIG_SIZE);
        send(c, buf, hl, 0);
        for (unsigned off = 0; off < BIG_SIZE; ) {
            unsigned n = BIG_SIZE - off < sizeof buf ? BIG_SIZE - off : (unsigned)sizeof buf;
            for (unsigned i = 0; i < n; i++) buf[i] = (char)big_byte(off + i);
            int sent = send(c, buf, (int)n, 0);
            if (sent <= 0) break;
            off += (unsigned)sent;
        }
        shutdown(c, SD_SEND);
        closesocket(c);
    }
    (void)arg;
    return 0;
}
static int count_spill_files(void)   /* the temp files a large download spills to */
{
    WCHAR pat[MAX_PATH]; WIN32_FIND_DATAW fd; int n = 0;
    GetTempPathW(MAX_PATH, pat); lstrcatW(pat, L"url*.tmp");
    HANDLE f = FindFirstFileW(pat, &fd);
    if (f == INVALID_HANDLE_VALUE) return 0;
    do n++; while (FindNextFileW(f, &fd));
    FindClose(f);
    return n;
}
/* reads s to its end, checks the pattern; the byte count */
static unsigned read_big(IStream *s, HANDLE f)
{
    static BYTE buf[65536];
    unsigned total = 0, bad = 0;
    for (;;) {
        ULONG rd = 0; DWORD frd = 0;
        if (s) { if (FAILED(IStream_Read(s, buf, sizeof buf, &rd))) break; }
        else { if (!ReadFile(f, buf, sizeof buf, &frd, NULL)) break; rd = frd; }
        if (!rd) break;
        for (ULONG i = 0; i < rd; i++) if (buf[i] != big_byte(total + i)) bad++;
        total += rd;
    }
    return bad ? 0 : total;
}
static void test_large_download(void)
{
    WSADATA wsa;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wsa) == 0);
    big_srv = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in a = { 0 }; int alen = sizeof a;
    a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(big_srv != INVALID_SOCKET && !bind(big_srv, (struct sockaddr *)&a, sizeof a) && !listen(big_srv, 4) &&
          !getsockname(big_srv, (struct sockaddr *)&a, &alen));
    HANDLE th = CreateThread(NULL, 0, big_http_thread, NULL, 0, NULL);
    CHECK(th != NULL);
    WCHAR url[64], dst[MAX_PATH];
    swprintf(url, 64, L"http://127.0.0.1:%u/big.bin", (unsigned)ntohs(a.sin_port));
    GetTempPathW(MAX_PATH, dst); lstrcatW(dst, L"urlmon_big.bin");
    int spills = count_spill_files();
    DWORD t0 = GetTickCount();
    /* URLDownloadToFileW: the whole body, byte for byte */
    CHECK(URLDownloadToFileW(NULL, url, dst, 0, NULL) == S_OK);
    HANDLE f = CreateFileW(dst, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(f != INVALID_HANDLE_VALUE);
    if (f != INVALID_HANDLE_VALUE) { CHECK(GetFileSize(f, NULL) == BIG_SIZE && read_big(NULL, f) == BIG_SIZE); CloseHandle(f); }
    DeleteFileW(dst);
    CHECK(count_spill_files() == spills);   /* the spill file went with the stream */
    /* URLOpenBlockingStreamW hands out the spilled stream itself; releasing it deletes the file */
    IStream *s = NULL;
    CHECK(URLOpenBlockingStreamW(NULL, url, &s, 0, NULL) == S_OK && s);
    if (s) {
        STATSTG st = { 0 };
        CHECK(SUCCEEDED(IStream_Stat(s, &st, STATFLAG_NONAME)) && st.cbSize.QuadPart == BIG_SIZE);
        CHECK(read_big(s, NULL) == BIG_SIZE);
        IStream_Release(s);
    }
    CHECK(count_spill_files() == spills);
    printf("urlmon: two %u MiB loopback downloads in %lu ms\n", BIG_SIZE >> 20, (unsigned long)(GetTickCount() - t0));
    CHECK(WaitForSingleObject(th, 10000) == WAIT_OBJECT_0);
    CloseHandle(th);
    closesocket(big_srv);
    WSACleanup();
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    test_args();
    test_signatures();
    test_scan_limit();
    test_end_of_buffer();
    test_proposals();
    test_urls();
    test_security_manager();
    test_internet_session();
    test_uri_and_builder();
    test_monikers_and_async_bind();
    test_format_enum_and_bindinfo();
    test_cointernet_url_zone_features();
    test_misc_urlmon();
    test_review_regressions();
    test_downloads_streams_and_stubs();
    test_large_download();
    CoUninitialize();
    if (!fails) printf("URLMON OK\n");
    return fails;
}
