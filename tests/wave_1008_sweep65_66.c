/* Wave 1008: Win11 26100 parity for Sweep Packs 65 and 66 (tools/win_probe/sweep6{5,6}_oracle.c):
 *   kernel32 (VerSetConditionMask bit 63, ReplaceFileW sharing, CreateThreadpool(reserved) raising),
 *   CAPI SIMPLEBLOB without an exchange key, the GIT keeping the object (not the IID), the FTM's
 *   cross-process unmarshal class, NTLM (short token buffer, server SIZES, stage-1 server attributes),
 *   WinINet URL create/canonicalize/crack, WinHTTP header blanks and receive-before-send,
 *   xmllite writer check order and reader error positions, MSXML names, DWM attribute validation,
 *   uxtheme system sizes and Win11's default system colours.
 */
#define COBJMACROS
#define SECURITY_WIN32
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <ole2.h>
#include <objidl.h>
#include <wininet.h>
#include <wincrypt.h>
#include <security.h>
#include <xmllite.h>
#include <msxml2.h>
#include <shlwapi.h>
#include <uxtheme.h>
#include <dwmapi.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, GetLastError()); \
        g_fail++; \
    } \
} while (0)

/* ------------------------------------------------------------------ kernel32 */

static jmp_buf g_jmp;
static volatile LONG g_in_probe;
static volatile DWORD g_code;
static LONG CALLBACK raise_veh(EXCEPTION_POINTERS *ep)
{
    if (!g_in_probe) return EXCEPTION_CONTINUE_SEARCH;
    g_in_probe = 0;
    g_code = ep->ExceptionRecord->ExceptionCode;
    longjmp(g_jmp, 1);
}

static void test_kernel32(void)
{
    /* every mask VerSetConditionMask changes carries bit 63; an empty request leaves it alone */
    CHECK(VerSetConditionMask(0, VER_MAJORVERSION, VER_EQUAL) == (1ull << 63 | (ULONGLONG)VER_EQUAL << 3), "VerSetConditionMask major");
    CHECK(VerSetConditionMask(0, VER_MINORVERSION | VER_MAJORVERSION, VER_EQUAL) == 0x8000000000000009ull, "VerSetConditionMask minor|major");
    CHECK(VerSetConditionMask(5, 0, VER_EQUAL) == 5 && VerSetConditionMask(5, VER_MAJORVERSION, 0) == 5, "VerSetConditionMask no-op");

    /* CreateThreadpool(reserved): TpAllocPool raises STATUS_INVALID_PARAMETER */
    PVOID veh = AddVectoredExceptionHandler(1, raise_veh);
    g_code = 0;
    if (setjmp(g_jmp) == 0) {
        g_in_probe = 1;
        PTP_POOL p = CreateThreadpool((PVOID)(uintptr_t)1u);
        g_in_probe = 0;
        if (p) CloseThreadpool(p);
    }
    RemoveVectoredExceptionHandler(veh);
    CHECK(g_code == 0xC000000Du, "CreateThreadpool(reserved) code=0x%lx", (unsigned long)g_code);
    PTP_POOL ok = CreateThreadpool(NULL);
    CHECK(ok != NULL, "CreateThreadpool(NULL)");
    if (ok) CloseThreadpool(ok);

    /* ReplaceFileW holds both files: the replacement exclusively */
    WCHAR dir[MAX_PATH], a[MAX_PATH], b[MAX_PATH];
    GetTempPathW(MAX_PATH, dir);
    swprintf(a, MAX_PATH, L"%lsw1008_%lu_a.txt", dir, GetCurrentProcessId());
    swprintf(b, MAX_PATH, L"%lsw1008_%lu_b.txt", dir, GetCurrentProcessId());
    HANDLE h = CreateFileW(a, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    DWORD wr = 0;
    if (h != INVALID_HANDLE_VALUE) { WriteFile(h, "old", 3, &wr, NULL); CloseHandle(h); }
    h = CreateFileW(b, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    if (h != INVALID_HANDLE_VALUE) { WriteFile(h, "newer", 5, &wr, NULL); CloseHandle(h); }

    SetLastError(0);
    CHECK(!ReplaceFileW(a, a, NULL, 0, NULL, NULL) && GetLastError() == ERROR_SHARING_VIOLATION, "ReplaceFileW same file");
    h = CreateFileW(b, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "open replacement");
    SetLastError(0);
    CHECK(!ReplaceFileW(a, b, NULL, 0, NULL, NULL) && GetLastError() == ERROR_SHARING_VIOLATION, "ReplaceFileW open replacement");
    if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
    CHECK(GetFileAttributesW(b) != INVALID_FILE_ATTRIBUTES, "replacement kept after the failure");
    CHECK(ReplaceFileW(a, b, NULL, 0, NULL, NULL), "ReplaceFileW");
    WIN32_FILE_ATTRIBUTE_DATA fa;
    CHECK(GetFileAttributesExW(a, GetFileExInfoStandard, &fa) && fa.nFileSizeLow == 5, "replaced content");
    CHECK(GetFileAttributesW(b) == INVALID_FILE_ATTRIBUTES, "replacement moved");
    DeleteFileW(a);
    DeleteFileW(b);
}

/* ------------------------------------------------------------------ CAPI */

static void test_capi(void)
{
    HCRYPTPROV prov = 0;
    HCRYPTKEY key = 0;
    CHECK(CryptAcquireContextW(&prov, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT), "acquire");
    if (!prov) return;
    CHECK(CryptGenKey(prov, CALG_RC4, CRYPT_EXPORTABLE, &key), "RC4 key");
    if (key) {
        DWORD len = 0;
        SetLastError(0);
        CHECK(!CryptExportKey(key, 0, SIMPLEBLOB, 0, NULL, &len) && GetLastError() == (DWORD)NTE_NO_KEY, "SIMPLEBLOB without exchange key");
        CryptDestroyKey(key);
    }
    CryptReleaseContext(prov, 0);
}

/* ------------------------------------------------------------------ COM */

typedef struct { IUnknown iface; LONG ref; } plain_obj;
static HRESULT WINAPI po_qi(IUnknown *u, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown)) { *out = u; IUnknown_AddRef(u); return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI po_addref(IUnknown *u) { return InterlockedIncrement(&((plain_obj *)u)->ref); }
static ULONG WINAPI po_release(IUnknown *u) { return InterlockedDecrement(&((plain_obj *)u)->ref); }
static IUnknownVtbl po_vtbl = { po_qi, po_addref, po_release };

static void test_com(void)
{
    /* the GIT keeps the object: registering under an IID it lacks succeeds, asking for that IID fails */
    plain_obj obj = { { &po_vtbl }, 1 };
    IGlobalInterfaceTable *git = NULL;
    CHECK(CoCreateInstance(&CLSID_StdGlobalInterfaceTable, NULL, CLSCTX_INPROC_SERVER, &IID_IGlobalInterfaceTable, (void **)&git) == S_OK && git, "GIT");
    if (git) {
        DWORD cookie = 0;
        HRESULT hr = IGlobalInterfaceTable_RegisterInterfaceInGlobal(git, &obj.iface, &IID_IDispatch, &cookie);
        CHECK(hr == S_OK && cookie, "GIT register unsupported IID hr=0x%lx", (unsigned long)hr);
        if (hr == S_OK) {
            void *p = (void *)1;
            hr = IGlobalInterfaceTable_GetInterfaceFromGlobal(git, cookie, &IID_IDispatch, &p);
            CHECK(hr == E_NOINTERFACE && !p, "GIT get unsupported IID hr=0x%lx", (unsigned long)hr);
            p = NULL;
            hr = IGlobalInterfaceTable_GetInterfaceFromGlobal(git, cookie, &IID_IUnknown, &p);
            CHECK(hr == S_OK && p, "GIT get IUnknown hr=0x%lx", (unsigned long)hr);
            if (p) IUnknown_Release((IUnknown *)p);
            CHECK(IGlobalInterfaceTable_RevokeInterfaceFromGlobal(git, cookie) == S_OK, "GIT revoke");
        }
        IGlobalInterfaceTable_Release(git);
    }

    /* FTM: in-process the free-threaded class, other processes {00000359-...} */
    IUnknown *ftm = NULL;
    CHECK(CoCreateFreeThreadedMarshaler(NULL, &ftm) == S_OK && ftm, "FTM");
    if (ftm) {
        IMarshal *m = NULL;
        CHECK(IUnknown_QueryInterface(ftm, &IID_IMarshal, (void **)&m) == S_OK && m, "FTM IMarshal");
        if (m) {
            static const GUID inproc = { 0x0000033A, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
            static const GUID local = { 0x00000359, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
            CLSID c;
            CHECK(IMarshal_GetUnmarshalClass(m, &IID_IUnknown, ftm, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL, &c) == S_OK &&
                  IsEqualGUID(&c, &inproc), "FTM INPROC class");
            CHECK(IMarshal_GetUnmarshalClass(m, &IID_IUnknown, ftm, MSHCTX_LOCAL, NULL, MSHLFLAGS_NORMAL, &c) == S_OK &&
                  IsEqualGUID(&c, &local), "FTM LOCAL class %08lx", c.Data1);
            IMarshal_Release(m);
        }
        IUnknown_Release(ftm);
    }
}

/* ------------------------------------------------------------------ NTLM */

static void test_ntlm(void)
{
    CredHandle cc, sc;
    CtxtHandle cx, sx;
    TimeStamp ts;
    ULONG attr = 0;
    CHECK(AcquireCredentialsHandleW(NULL, L"NTLM", SECPKG_CRED_OUTBOUND, NULL, NULL, NULL, NULL, &cc, &ts) == SEC_E_OK, "NTLM out cred");
    CHECK(AcquireCredentialsHandleW(NULL, L"NTLM", SECPKG_CRED_INBOUND, NULL, NULL, NULL, NULL, &sc, &ts) == SEC_E_OK, "NTLM in cred");

    /* a token buffer of any size short of the NEGOTIATE: SEC_E_BUFFER_TOO_SMALL */
    BYTE small[4];
    SecBuffer sb = { sizeof small, SECBUFFER_TOKEN, small };
    SecBufferDesc sd = { SECBUFFER_VERSION, 1, &sb };
    const ULONG isc_req = ISC_REQ_REPLAY_DETECT | ISC_REQ_SEQUENCE_DETECT | ISC_REQ_CONFIDENTIALITY | ISC_REQ_CONNECTION | ISC_REQ_INTEGRITY;
    SECURITY_STATUS st = InitializeSecurityContextW(&cc, NULL, (SEC_WCHAR *)L"sw65", isc_req, 0, SECURITY_NATIVE_DREP,
                                                    NULL, 0, &cx, &sd, &attr, &ts);
    CHECK(st == SEC_E_BUFFER_TOO_SMALL, "ISC 4-byte token st=0x%lx", (unsigned long)st);
    if (st == SEC_E_OK || st == SEC_I_CONTINUE_NEEDED) DeleteSecurityContext(&cx);

    /* the client asks for nothing (no SIGN/SEAL in the NEGOTIATE): the CHALLENGE reports what the server asked for */
    static BYTE t1[2888], t2[2888], t3[2888];
    SecBuffer b1 = { sizeof t1, SECBUFFER_TOKEN, t1 }, b2 = { sizeof t2, SECBUFFER_TOKEN, t2 }, b3 = { sizeof t3, SECBUFFER_TOKEN, t3 };
    SecBufferDesc d1 = { SECBUFFER_VERSION, 1, &b1 }, d2 = { SECBUFFER_VERSION, 1, &b2 }, d3 = { SECBUFFER_VERSION, 1, &b3 };
    const ULONG asc_req = ASC_REQ_REPLAY_DETECT | ASC_REQ_SEQUENCE_DETECT | ASC_REQ_CONFIDENTIALITY | ASC_REQ_CONNECTION | ASC_REQ_INTEGRITY;
    st = InitializeSecurityContextW(&cc, NULL, (SEC_WCHAR *)L"sw65", 0, 0, SECURITY_NATIVE_DREP, NULL, 0, &cx, &d1, &attr, &ts);
    CHECK(st == SEC_I_CONTINUE_NEEDED, "ISC1 st=0x%lx", (unsigned long)st);
    st = AcceptSecurityContext(&sc, NULL, &d1, asc_req, SECURITY_NATIVE_DREP, &sx, &d2, &attr, &ts);
    CHECK(st == SEC_I_CONTINUE_NEEDED && attr == 0x2081C, "ASC1 st=0x%lx attr=0x%lx", (unsigned long)st, (unsigned long)attr);
    if (st == SEC_I_CONTINUE_NEEDED) {
        st = InitializeSecurityContextW(&cc, &cx, (SEC_WCHAR *)L"sw65", 0, 0, SECURITY_NATIVE_DREP, &d2, 0, &cx, &d3, &attr, &ts);
        CHECK(st == SEC_E_OK, "ISC2 st=0x%lx", (unsigned long)st);
        st = AcceptSecurityContext(&sc, &sx, &d3, asc_req, SECURITY_NATIVE_DREP, &sx, NULL, &attr, &ts);
        CHECK(st == SEC_E_OK, "ASC2 st=0x%lx", (unsigned long)st);
        SecPkgContext_Sizes z = { 0 };
        CHECK(QueryContextAttributesW(&sx, SECPKG_ATTR_SIZES, &z) == SEC_E_OK && z.cbMaxToken == 2888 && z.cbMaxSignature == 16 &&
              z.cbBlockSize == 0 /* no SEAL (this line on Win11 26100) */ && z.cbSecurityTrailer == 16, "server SIZES blk=%lu", z.cbBlockSize);
        memset(&z, 0, sizeof z);
        CHECK(QueryContextAttributesW(&cx, SECPKG_ATTR_SIZES, &z) == SEC_E_OK && z.cbBlockSize == 0, "client SIZES blk=%lu", z.cbBlockSize);
        DeleteSecurityContext(&sx);
    }
    DeleteSecurityContext(&cx);
    FreeCredentialsHandle(&cc);
    FreeCredentialsHandle(&sc);
}

/* ------------------------------------------------------------------ WinINet / WinHTTP */

/* winhttp.h and wininet.h cannot both be included: the few WinHTTP pieces used here */
WINBASEAPI HINTERNET WINAPI WinHttpOpen(LPCWSTR, DWORD, LPCWSTR, LPCWSTR, DWORD);
WINBASEAPI HINTERNET WINAPI WinHttpConnect(HINTERNET, LPCWSTR, WORD, DWORD);
WINBASEAPI HINTERNET WINAPI WinHttpOpenRequest(HINTERNET, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR *, DWORD);
WINBASEAPI BOOL WINAPI WinHttpReceiveResponse(HINTERNET, LPVOID);
WINBASEAPI BOOL WINAPI WinHttpAddRequestHeaders(HINTERNET, LPCWSTR, DWORD, DWORD);
WINBASEAPI BOOL WINAPI WinHttpQueryHeaders(HINTERNET, DWORD, LPCWSTR, LPVOID, LPDWORD, LPDWORD);
WINBASEAPI BOOL WINAPI WinHttpCloseHandle(HINTERNET);
#define WINHTTP_ACCESS_TYPE_NO_PROXY_        1
#define ERROR_WINHTTP_INCORRECT_HANDLE_STATE_ 12019
#define WINHTTP_ADDREQ_FLAG_ADD_             0x20000000u
#define WINHTTP_QUERY_CUSTOM_                65535u
#define WINHTTP_QUERY_FLAG_REQUEST_HEADERS_  0x80000000u

static void create_url(const WCHAR *sch, INTERNET_SCHEME ns, const WCHAR *host, WORD port, const WCHAR *user, const WCHAR *path,
                       const WCHAR *extra, DWORD flags, const WCHAR *want)
{
    URL_COMPONENTSW uc;
    memset(&uc, 0, sizeof uc);
    uc.dwStructSize = sizeof uc;
    uc.lpszScheme = (WCHAR *)sch; uc.nScheme = ns;
    uc.lpszHostName = (WCHAR *)host; uc.nPort = port;
    uc.lpszUserName = (WCHAR *)user;
    uc.lpszUrlPath = (WCHAR *)path; uc.lpszExtraInfo = (WCHAR *)extra;
    WCHAR out[256];
    DWORD len = 0;
    SetLastError(0);
    CHECK(!InternetCreateUrlW(&uc, flags, NULL, &len) && GetLastError() == ERROR_INSUFFICIENT_BUFFER &&
          len == (wcslen(want) + 1) * sizeof(WCHAR), "InternetCreateUrlW size %lu for %ls", len, want);
    len = 256;
    CHECK(InternetCreateUrlW(&uc, flags, out, &len) && !wcscmp(out, want) && len == wcslen(want), "InternetCreateUrlW %ls", out);
}

static void canon(const WCHAR *in, DWORD flags, const WCHAR *want)
{
    WCHAR out[256];
    DWORD len = 256;
    CHECK(InternetCanonicalizeUrlW(in, out, &len, flags) && !wcscmp(out, want) && len == wcslen(want),
          "InternetCanonicalizeUrlW(%ls, 0x%lx) = %ls", in, flags, out);
}

static void test_inet(void)
{
    /* port 0 is printed (only the scheme's default is left out); ICU_ESCAPE escapes path and extra info */
    create_url(L"ftp", INTERNET_SCHEME_FTP, L"a b.test", 0, NULL, L"/x/y", L"?a=1", 0, L"ftp://a b.test:0/x/y?a=1");
    create_url(L"ftp", INTERNET_SCHEME_FTP, L"host.example", 80, NULL, L"/sp ace", L"?a=1", ICU_ESCAPE, L"ftp://host.example:80/sp%20ace?a=1");
    create_url(L"https", INTERNET_SCHEME_HTTPS, L"host.example", 0, L"u", L"rel", L"#f", ICU_ESCAPE, L"https://u@host.example:0/rel%23f");
    create_url(L"http", INTERNET_SCHEME_HTTP, L"host.example", 80, NULL, L"/x", NULL, 0, L"http://host.example/x");

    canon(L"HTTP://HOST.TEST:80/", ICU_ENCODE_SPACES_ONLY, L"http://host.test/");
    canon(L"file://C:\\dir\\f.txt", 0, L"file://C:\\dir\\f.txt");
    canon(L"http://host.test/\x00fc", ICU_ENCODE_PERCENT, L"http://host.test/%FC");
    canon(L"http://host.test/caf%C3%A9", ICU_DECODE, L"http://host.test/caf%C3%A9");   /* decoded bytes are not refolded */
    canon(L"http://host.test/a/./b/../c d?e f#g h", ICU_ENCODE_SPACES_ONLY, L"http://host.test/a/c%20d?e%20f#g%20h");

    /* ICU_DECODE fails a short buffer like ICU_ESCAPE does: scheme and port are filled in */
    WCHAR sch[32], host[64], user[32], pw[32], path[128], extra[64];
    URL_COMPONENTSW uc;
    memset(&uc, 0, sizeof uc);
    uc.dwStructSize = sizeof uc;
    uc.lpszScheme = sch; uc.dwSchemeLength = 32;
    uc.lpszHostName = host; uc.dwHostNameLength = 4;
    uc.lpszUserName = user; uc.dwUserNameLength = 32;
    uc.lpszPassword = pw; uc.dwPasswordLength = 32;
    uc.lpszUrlPath = path; uc.dwUrlPathLength = 128;
    uc.lpszExtraInfo = extra; uc.dwExtraInfoLength = 64;
    SetLastError(0);
    CHECK(!InternetCrackUrlW(L"http://user:pw@host.example:8080/path/to/file.html?q=1&r=2#frag", 0, ICU_DECODE, &uc) &&
          GetLastError() == ERROR_INSUFFICIENT_BUFFER && uc.nScheme == INTERNET_SCHEME_HTTP && uc.nPort == 8080,
          "InternetCrackUrlW(ICU_DECODE) short host: scheme %d port %u", (int)uc.nScheme, uc.nPort);

    HINTERNET s = WinHttpOpen(L"w1008", WINHTTP_ACCESS_TYPE_NO_PROXY_, NULL, NULL, 0);
    HINTERNET c = s ? WinHttpConnect(s, L"localhost", 80, 0) : NULL;
    HINTERNET r = c ? WinHttpOpenRequest(c, L"GET", L"/", NULL, NULL, NULL, 0) : NULL;
    CHECK(r != NULL, "WinHTTP request");
    if (r) {
        SetLastError(0);
        CHECK(!WinHttpReceiveResponse(r, NULL) && GetLastError() == ERROR_WINHTTP_INCORRECT_HANDLE_STATE_, "ReceiveResponse before send");
        /* WinHTTP trims trailing blanks on QueryHeaders while keeping them on the wire (Win11 26100, wave_1008:305) */
        CHECK(WinHttpAddRequestHeaders(r, L"X-Sw:  v1 \r\n", (DWORD)-1, WINHTTP_ADDREQ_FLAG_ADD_), "add header");
        WCHAR v[64];
        DWORD vl = sizeof v;
        CHECK(WinHttpQueryHeaders(r, WINHTTP_QUERY_CUSTOM_ | WINHTTP_QUERY_FLAG_REQUEST_HEADERS_, L"X-Sw", v, &vl, NULL) &&
              !wcscmp(v, L"v1"), "X-Sw value '%ls'", v);
    }
    if (r) WinHttpCloseHandle(r);
    if (c) WinHttpCloseHandle(c);
    if (s) WinHttpCloseHandle(s);
}

/* ------------------------------------------------------------------ XML */

/* libxmllite.a does not carry the IIDs */
static const GUID iid_xml_reader = { 0x7279fc81, 0x709d, 0x4095, { 0xb6, 0x3d, 0x69, 0xfe, 0x4b, 0x0d, 0x90, 0x30 } };
static const GUID iid_xml_writer = { 0x7279fc88, 0x709d, 0x4095, { 0xb6, 0x3d, 0x69, 0xfe, 0x4b, 0x0d, 0x90, 0x30 } };

#define WC_E_QUOTE_            ((HRESULT)0xC00CEE24)
#define WC_E_XMLCHARACTER_     ((HRESULT)0xC00CEE2B)
#define WC_E_NAMECHARACTER_    ((HRESULT)0xC00CEE2C)
#define WC_E_ROOTELEMENT_      ((HRESULT)0xC00CEE3A)
#define NC_E_UNDECLAREDPREFIX_ ((HRESULT)0xC00CEE65)

static void reader_error(const char *xml, HRESULT want, UINT line, UINT pos)
{
    IXmlReader *r = NULL;
    IStream *s = SHCreateMemStream((const BYTE *)xml, (UINT)strlen(xml));
    CHECK(CreateXmlReader(&iid_xml_reader, (void **)&r, NULL) == S_OK && r && s, "reader");
    if (r && s) {
        XmlNodeType t;
        HRESULT hr = IXmlReader_SetInput(r, (IUnknown *)s);
        while (hr == S_OK) hr = IXmlReader_Read(r, &t);
        UINT ln = 0, lp = 0;
        IXmlReader_GetLineNumber(r, &ln);
        IXmlReader_GetLinePosition(r, &lp);
        CHECK(hr == want && ln == line && lp == pos, "reader '%s': hr=0x%lx at %u:%u", xml, (unsigned long)hr, ln, lp);
    }
    if (r) IXmlReader_Release(r);
    if (s) IStream_Release(s);
}

static void test_xmllite(void)
{
    IXmlWriter *w = NULL;
    IStream *out = SHCreateMemStream(NULL, 0);
    CHECK(CreateXmlWriter(&iid_xml_writer, (void **)&w, NULL) == S_OK && w && out, "writer");
    if (w && out && IXmlWriter_SetOutput(w, (IUnknown *)out) == S_OK) {
        /* argument, name and character checks come before the writer's state checks, and do not stick */
        CHECK(IXmlWriter_WriteEndElement(w) == E_INVALIDARG, "WriteEndElement with no element");
        CHECK(IXmlWriter_WriteFullEndElement(w) == E_INVALIDARG, "WriteFullEndElement with no element");
        CHECK(IXmlWriter_WriteAttributeString(w, NULL, L"1bad", NULL, L"1") == WC_E_NAMECHARACTER_, "attribute name outside an element");
        CHECK(IXmlWriter_WriteCharEntity(w, 0xFFFF) == WC_E_XMLCHARACTER_, "char entity U+FFFF");
        CHECK(IXmlWriter_WriteStartElement(w, NULL, L"bad name", NULL) == WC_E_NAMECHARACTER_, "element name");
        CHECK(IXmlWriter_WriteStartElement(w, NULL, L"root", NULL) == S_OK, "root after the failures");
        CHECK(IXmlWriter_WriteAttributeString(w, NULL, L"id", NULL, L"1") == S_OK, "attribute");
        CHECK(IXmlWriter_WriteCharEntity(w, L'A') == S_OK, "char entity");
        CHECK(IXmlWriter_WriteEndElement(w) == S_OK, "end root");
        CHECK(IXmlWriter_WriteEndDocument(w) == S_OK && IXmlWriter_Flush(w) == S_OK, "end document");
    }
    if (w) IXmlWriter_Release(w);
    if (out) IStream_Release(out);

    /* a failed Read reports the position where the scanner stopped */
    reader_error("", WC_E_ROOTELEMENT_, 1, 1);
    reader_error("<a x=1/>", WC_E_QUOTE_, 1, 6);
    reader_error("<p:a/>", NC_E_UNDECLAREDPREFIX_, 1, 7);
}

static void test_msxml(void)
{
    static const GUID clsid_dom60 = { 0x88d96a05, 0xf192, 0x11d4, { 0xa6, 0x5f, 0x00, 0x40, 0x96, 0x32, 0x51, 0xe5 } };
    static const GUID iid_dom = { 0x2933bf81, 0x7b36, 0x11d2, { 0xb2, 0x0e, 0x00, 0xc0, 0x4f, 0x98, 0x3e, 0x60 } };
    IXMLDOMDocument *d = NULL;
    CHECK(CoCreateInstance(&clsid_dom60, NULL, CLSCTX_INPROC_SERVER, &iid_dom, (void **)&d) == S_OK && d, "DOMDocument60");
    if (!d) return;
    IXMLDOMElement *e = (IXMLDOMElement *)1;
    CHECK(IXMLDOMDocument_createElement(d, NULL, NULL) == E_INVALIDARG, "createElement(NULL, NULL)");
    BSTR bad = SysAllocString(L"1bad"), good = SysAllocString(L"item"), an_bad = SysAllocString(L"1x"), an = SysAllocString(L"id");
    CHECK(IXMLDOMDocument_createElement(d, bad, &e) == E_FAIL && e == NULL, "createElement(1bad)");
    e = NULL;
    CHECK(IXMLDOMDocument_createElement(d, good, &e) == S_OK && e, "createElement(item)");
    if (e) {
        VARIANT v;
        VariantInit(&v);
        V_VT(&v) = VT_BSTR;
        V_BSTR(&v) = SysAllocString(L"x");
        CHECK(IXMLDOMElement_setAttribute(e, an_bad, v) == E_FAIL, "setAttribute(1x)");
        CHECK(IXMLDOMElement_setAttribute(e, an, v) == S_OK, "setAttribute(id)");
        VariantClear(&v);
        IXMLDOMElement_Release(e);
    }
    SysFreeString(bad); SysFreeString(good); SysFreeString(an_bad); SysFreeString(an);
    IXMLDOMDocument_Release(d);
}

/* ------------------------------------------------------------------ uxtheme / DWM / system colours */

static void test_ux_dwm(void)
{
    /* Win11's default accent #0078D4; colour 25 is unused */
    CHECK(GetSysColor(COLOR_HIGHLIGHT) == 0x00D47800 && GetSysColor(COLOR_MENUHILIGHT) == 0x00D47800, "accent colours");
    CHECK(GetSysColor(25) == 0, "colour 25");
    CHECK(GetThemeSysColor(NULL, COLOR_HIGHLIGHT) == 0x00D47800, "GetThemeSysColor(NULL, HIGHLIGHT)");

    CHECK(GetThemeSysSize(NULL, SM_CXSIZE) == 22 && GetThemeSysSize(NULL, SM_CYSIZE) == 22, "caption button size");
    HWND hw = CreateWindowExW(0, L"STATIC", L"w1008", WS_OVERLAPPEDWINDOW, 0, 0, 100, 80, NULL, NULL, NULL, NULL);
    CHECK(hw != NULL, "window");
    HTHEME th = OpenThemeData(hw, L"BUTTON");
    CHECK(th != NULL, "OpenThemeData(BUTTON)");
    if (th) {
        SetLastError(0);
        CHECK(GetThemeSysSize(th, SM_CXSCREEN) == 0 && GetLastError() == (DWORD)E_INVALIDARG, "GetThemeSysSize(theme, SM_CXSCREEN)");
        CHECK(GetThemeSysSize(th, SM_CXVSCROLL) > 0, "GetThemeSysSize(theme, SM_CXVSCROLL)");
        CloseThemeData(th);
    }

    DWORD v = 1;
    CHECK(DwmSetWindowAttribute(hw, 24, &v, 4) == E_INVALIDARG && DwmSetWindowAttribute(hw, 26, &v, 4) == E_INVALIDARG, "attrs 21-32");
    CHECK(DwmSetWindowAttribute(NULL, 31, &v, 4) == E_INVALIDARG, "attr before window");
    v = 0xFFFFFFFEu;
    CHECK(DwmSetWindowAttribute(hw, DWMWA_FLIP3D_POLICY, &v, 4) == E_INVALIDARG, "FLIP3D_POLICY out of range");
    v = 0x00FF8000u;
    CHECK(DwmSetWindowAttribute(hw, 33 /* DWMWA_WINDOW_CORNER_PREFERENCE */, &v, 4) == E_INVALIDARG, "corner preference out of range");
    v = 2;
    CHECK(DwmSetWindowAttribute(hw, 33, &v, 4) == S_OK && DwmSetWindowAttribute(hw, DWMWA_FLIP3D_POLICY, &v, 4) == S_OK, "in range");
    CHECK(DwmSetWindowAttribute(hw, DWMWA_DISALLOW_PEEK, &v, 4) == S_OK, "BOOL attr takes any value");
    CHECK(DwmSetWindowAttribute((HWND)(ULONG_PTR)0xDEAD0, 20, &v, 4) == E_HANDLE, "bad window");
    if (hw) DestroyWindow(hw);
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    test_kernel32();
    test_capi();
    test_com();
    test_ntlm();
    test_inet();
    test_xmllite();
    test_msxml();
    test_ux_dwm();
    CoUninitialize();
    if (g_fail) { printf("WAVE_1008 FAILED (%d)\n", g_fail); return 1; }
    printf("WAVE_1008 OK\n");
    return 0;
}
