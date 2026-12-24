/* The system's objects as a script uses them: by name, through IDispatch, the way VBScript calls. One group per run:
 * xml, http, stream, fw, shell, ie (rows LOGIC-2, LOGIC-3, S-F, CLR-45); folders (DUP-6, DUP-19); const (CONST-45, CONST-46);
 * script: the same objects from a small VBScript run by cscript. Files only below a directory in %LOCALAPPDATA%, network only 127.0.0.1. */
#define COBJMACROS
#define _WIN32_WINNT 0x0A00
#include <winsock2.h>
#include <windows.h>
#include <initguid.h>
#include <ole2.h>
#include <dispex.h>
#include <shlobj.h>
#include <shellapi.h>
#include <knownfolders.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)
static void hr_is(int line, const char *what, HRESULT hr, HRESULT want)
{
    if (hr != want) { printf("FAIL line %d: %s = %08lx, want %08lx\n", line, what, (unsigned long)hr, (unsigned long)want); fails++; }
}
#define HR(e, want) hr_is(__LINE__, #e, (e), (want))

/* ---- values ---- */
#define NA(name) VARIANT name; VariantInit(&name)
static VARIANT vs(const WCHAR *s) { VARIANT v; VariantInit(&v); V_VT(&v) = VT_BSTR; V_BSTR(&v) = SysAllocString(s); return v; }
static VARIANT vi(LONG i) { VARIANT v; VariantInit(&v); V_VT(&v) = VT_I4; V_I4(&v) = i; return v; }
static VARIANT vb(BOOL b) { VARIANT v; VariantInit(&v); V_VT(&v) = VT_BOOL; V_BOOL(&v) = b ? VARIANT_TRUE : VARIANT_FALSE; return v; }
static VARIANT vmissing(void) { VARIANT v; VariantInit(&v); V_VT(&v) = VT_ERROR; V_ERROR(&v) = DISP_E_PARAMNOTFOUND; return v; }

/* name -> number -> call, as a script does; the arguments are freed */
static DISPID id_of(IDispatch *d, const WCHAR *name)
{
    DISPID id = -999; LPOLESTR n = (LPOLESTR)name;
    HRESULT hr = d ? IDispatch_GetIDsOfNames(d, &IID_NULL, &n, 1, LOCALE_USER_DEFAULT, &id) : E_POINTER;
    if (hr != S_OK) { printf("FAIL: the name '%ls' is unknown (%08lx)\n", name, (unsigned long)hr); fails++; return -999; }
    return id;
}
static HRESULT inv(IDispatch *d, const WCHAR *name, WORD flags, VARIANT *res, EXCEPINFO *ei, int n, VARIANT *a)
{
    VARIANT rev[8]; DISPID put = DISPID_PROPERTYPUT; UINT bad = 0;
    DISPID id = id_of(d, name);
    HRESULT hr = DISP_E_UNKNOWNNAME;
    if (res) VariantInit(res);
    for (int i = 0; i < n; i++) rev[i] = a[n - 1 - i];
    DISPPARAMS dp = { rev, NULL, (UINT)n, 0 };
    if (flags & (DISPATCH_PROPERTYPUT | DISPATCH_PROPERTYPUTREF)) { dp.rgdispidNamedArgs = &put; dp.cNamedArgs = 1; }
    if (id != -999) hr = IDispatch_Invoke(d, id, &IID_NULL, LOCALE_USER_DEFAULT, flags, &dp, res, ei, &bad);
    for (int i = 0; i < n; i++) VariantClear(&a[i]);
    return hr;
}
#define ARGS(...) (int)(sizeof((VARIANT[]){ __VA_ARGS__ }) / sizeof(VARIANT)), (VARIANT[]){ __VA_ARGS__ }
#define CALL(d, name, res, ...) inv(d, name, DISPATCH_METHOD | DISPATCH_PROPERTYGET, res, NULL, ARGS(__VA_ARGS__))
#define CALL0(d, name, res) inv(d, name, DISPATCH_METHOD | DISPATCH_PROPERTYGET, res, NULL, 0, NULL)
#define PUT(d, name, v) inv(d, name, DISPATCH_PROPERTYPUT, NULL, NULL, 1, (VARIANT[]){ v })

static IDispatch *obj(const WCHAR *progid)
{
    CLSID c; IDispatch *d = NULL;
    HRESULT hr = CLSIDFromProgID(progid, &c);
    if (hr == S_OK) hr = CoCreateInstance(&c, NULL, CLSCTX_INPROC_SERVER | CLSCTX_LOCAL_SERVER, &IID_IDispatch, (void **)&d);
    if (hr != S_OK || !d) { printf("FAIL: CreateObject(%ls) = %08lx\n", progid, (unsigned long)hr); fails++; return NULL; }
    return d;
}
static IDispatch *disp_at(int line, HRESULT hr, VARIANT *v)
{
    if (hr == S_OK && V_VT(v) == VT_DISPATCH && V_DISPATCH(v)) return V_DISPATCH(v);
    printf("FAIL line %d: no object: %08lx, type %d\n", line, (unsigned long)hr, V_VT(v)); fails++;
    return NULL;
}
#define DISP(hr, v) disp_at(__LINE__, hr, &(v))
static void str_at(int line, HRESULT hr, VARIANT *v, const WCHAR *want)
{
    if (hr != S_OK || V_VT(v) != VT_BSTR || !V_BSTR(v) || wcscmp(V_BSTR(v), want)) {
        printf("FAIL line %d: %08lx, type %d '%ls', want '%ls'\n", line, (unsigned long)hr, V_VT(v),
               V_VT(v) == VT_BSTR && V_BSTR(v) ? V_BSTR(v) : L"", want);
        fails++;
    }
    VariantClear(v);
}
#define STR(call, v, want) str_at(__LINE__, call, &(v), want)
static void int_at(int line, HRESULT hr, VARIANT *v, LONG want)
{
    NA(l);
    if (hr != S_OK || VariantChangeType(&l, v, 0, VT_I4) != S_OK || V_I4(&l) != want) {
        printf("FAIL line %d: %08lx, type %d, value %ld, want %ld\n", line, (unsigned long)hr, V_VT(v), V_I4(&l), want); fails++;
    }
    VariantClear(v);
}
#define INT(call, v, want) int_at(__LINE__, call, &(v), want)
#define FREE(d) do { if (d) IDispatch_Release(d); } while (0)

/* ---- files, only below dir ---- */
static WCHAR dir[MAX_PATH];
static const WCHAR *in_dir(const WCHAR *name)
{
    static WCHAR b[4][MAX_PATH]; static int k;
    WCHAR *p = b[k++ & 3];
    swprintf(p, MAX_PATH, L"%ls\\%ls", dir, name);
    return p;
}
static void write_file(const WCHAR *p, const char *text)
{
    DWORD n; HANDLE h = CreateFileW(p, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE);
    WriteFile(h, text, (DWORD)strlen(text), &n, NULL);
    CloseHandle(h);
}
static BOOL there(const WCHAR *p) { return GetFileAttributesW(p) != INVALID_FILE_ATTRIBUTES; }
static BOOL comes(const WCHAR *p)   /* a program that was started writes it */
{
    for (int i = 0; i < 150 && !there(p); i++) Sleep(20);
    return there(p);
}
static void make_dir(const WCHAR *group)
{
    WCHAR base[MAX_PATH];
    CHECK(GetEnvironmentVariableW(L"LOCALAPPDATA", base, MAX_PATH) != 0);
    swprintf(dir, MAX_PATH, L"%ls\\so1440_%ls", base, group);
    CreateDirectoryW(base, NULL);
    CreateDirectoryW(dir, NULL);
    CHECK(there(dir));
}

/* ---- MSXML ---- */
static void test_xml(void)
{
    NA(v); NA(w);
    IDispatch *d = obj(L"Msxml2.DOMDocument.6.0"), *root = NULL, *n, *list;
    if (!d) return;
    DISPID a, b, x = 0;
    LPOLESTR bad = (LPOLESTR)L"noSuchThing";
    a = id_of(d, L"documentElement"); b = id_of(d, L"DOCUMENTELEMENT");
    CHECK(a == b && a > 0);
    HR(IDispatch_GetIDsOfNames(d, &IID_NULL, &bad, 1, 0, &x), DISP_E_UNKNOWNNAME);
    CHECK(x == DISPID_UNKNOWN);
    HR(PUT(d, L"async", vb(FALSE)), S_OK);
    INT(CALL0(d, L"async", &v), v, 0);
    INT(CALL(d, L"loadXML", &v, vs(L"<a k='1'><c>one</c><c>two</c></a>")), v, -1);
    root = DISP(CALL0(d, L"documentElement", &v), v);
    if (!root) return;
    STR(CALL0(root, L"nodeName", &w), w, L"a");
    STR(CALL(root, L"getAttribute", &w, vs(L"k")), w, L"1");
    HR(CALL(root, L"setAttribute", NULL, vs(L"k"), vi(7)), S_OK);
    STR(CALL(root, L"GetAttribute", &w, vs(L"k")), w, L"7");
    if ((n = DISP(CALL(root, L"selectSingleNode", &w, vs(L"c[2]")), w))) {
        STR(CALL0(n, L"text", &w), w, L"two");
        HR(PUT(n, L"text", vs(L"three")), S_OK);
        STR(CALL0(n, L"text", &w), w, L"three");
        IDispatch_Release(n);
    }
    if ((list = DISP(CALL0(root, L"childNodes", &w), w))) {
        INT(CALL0(list, L"length", &w), w, 2);
        VARIANT zero = vi(0);
        DISPPARAMS dp = { &zero, NULL, 1, 0 }, none = { 0 };
        VariantInit(&w);   /* the default member: list(0) */
        HR(IDispatch_Invoke(list, DISPID_VALUE, &IID_NULL, 0, DISPATCH_METHOD | DISPATCH_PROPERTYGET, &dp, &w, NULL, NULL), S_OK);
        if ((n = DISP(S_OK, w))) { STR(CALL0(n, L"text", &w), w, L"one"); IDispatch_Release(n); }
        IDispatchEx *ex = NULL;   /* VBScript calls through IDispatchEx; the result may be the argument's own variable */
        HR(IDispatch_QueryInterface(list, &IID_IDispatchEx, (void **)&ex), S_OK);
        if (ex) {
            VARIANT same = vi(1);
            DISPPARAMS sp = { &same, NULL, 1, 0 };
            HR(IDispatchEx_Invoke(ex, DISPID_VALUE, &IID_NULL, 0, DISPATCH_METHOD | DISPATCH_PROPERTYGET, &sp, &same, NULL, NULL), S_OK);
            if ((n = DISP(S_OK, same))) { STR(CALL0(n, L"text", &w), w, L"three"); IDispatch_Release(n); }
            IDispatchEx_Release(ex);
        }
        VariantInit(&w);   /* For Each */
        HR(IDispatch_Invoke(list, DISPID_NEWENUM, &IID_NULL, 0, DISPATCH_METHOD | DISPATCH_PROPERTYGET, &none, &w, NULL, NULL), S_OK);
        IEnumVARIANT *en = NULL;
        if ((V_VT(&w) == VT_UNKNOWN || V_VT(&w) == VT_DISPATCH) && V_UNKNOWN(&w)) IUnknown_QueryInterface(V_UNKNOWN(&w), &IID_IEnumVARIANT, (void **)&en);
        CHECK(en != NULL);
        if (en) {
            VARIANT e; int k = 0; ULONG got;
            VariantInit(&e);
            while (IEnumVARIANT_Next(en, 1, &e, &got) == S_OK && k < 9) { CHECK(V_VT(&e) == VT_DISPATCH); VariantClear(&e); k++; }
            CHECK(k == 2);
            IEnumVARIANT_Release(en);
        }
        VariantClear(&w);
        IDispatch_Release(list);
    }
    INT(CALL(d, L"loadXML", &v, vs(L"<a><b></a>")), v, 0);
    if ((n = DISP(CALL0(d, L"parseError", &w), w))) {
        HR(CALL0(n, L"errorCode", &w), S_OK);
        CHECK(V_VT(&w) == VT_I4 && V_I4(&w) != 0);
        IDispatch_Release(n);
    }
    HR(CALL(d, L"loadXML", &v), DISP_E_BADPARAMCOUNT);
    HR(CALL(d, L"loadXML", &v, vs(L"<a/>"), vi(1), vi(2)), DISP_E_BADPARAMCOUNT);
    IDispatch_Release(root);
    IDispatch_Release(d);
}

/* ---- XMLHTTP; a server that is a proxy too and asks for a login ---- */
static SOCKET lsn;
static char seen[3][2048];
static volatile LONG asked;
static DWORD WINAPI server(void *arg)   /* one answer for each connection */
{
    for (;;) {
        char req[2048]; int n = 0, k;
        SOCKET s = accept(lsn, NULL, NULL);
        if (s == INVALID_SOCKET) return 0;
        while (n < (int)sizeof req - 1 && (k = recv(s, req + n, (int)sizeof req - 1 - n, 0)) > 0) { req[n += k] = 0; if (strstr(req, "\r\n\r\n")) break; }
        if (n > 0) {
            LONG i = InterlockedIncrement(&asked) - 1;
            if (i < 3) strcpy(seen[i], req);
            const char *r = !strncmp(req, "GET http://", 11) && !strstr(req, "roxy-Authorization:")
                ? "HTTP/1.1 407 Login\r\nProxy-Authenticate: Basic realm=\"r\"\r\nConnection: close\r\nContent-Length: 2\r\n\r\nno"
                : "HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\nX-One: 1\r\nConnection: close\r\nContent-Length: 9\r\n\r\n<a>in</a>";
            send(s, r, (int)strlen(r), 0);
        }
        shutdown(s, SD_SEND);
        closesocket(s);
    }
}
static void test_http(void)
{
    WSADATA wd; struct sockaddr_in a = { .sin_family = AF_INET }; int al = sizeof a;
    WCHAR url[64]; NA(v);
    CHECK(WSAStartup(0x202, &wd) == 0);
    lsn = socket(AF_INET, SOCK_STREAM, 0);
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(bind(lsn, (struct sockaddr *)&a, sizeof a) == 0 && listen(lsn, 5) == 0 && getsockname(lsn, (struct sockaddr *)&a, &al) == 0);
    HANDLE t = CreateThread(NULL, 0, server, NULL, 0, NULL);

    IDispatch *h = obj(L"MSXML2.XMLHTTP"), *doc;
    swprintf(url, 64, L"http://127.0.0.1:%u/x", ntohs(a.sin_port));
    if (h) {
        INT(CALL0(h, L"readyState", &v), v, 0);
        HR(CALL(h, L"open", NULL, vs(L"GET"), vs(url), vb(FALSE)), S_OK);
        HR(CALL(h, L"setRequestHeader", NULL, vs(L"X-Mine"), vs(L"yes")), S_OK);
        HR(CALL0(h, L"send", NULL), S_OK);   /* the body is optional */
        INT(CALL0(h, L"status", &v), v, 200);
        STR(CALL0(h, L"responseText", &v), v, L"<a>in</a>");
        STR(CALL(h, L"getResponseHeader", &v, vs(L"X-One")), v, L"1");
        if ((doc = DISP(CALL0(h, L"responseXML", &v), v))) {
            STR(CALL0(doc, L"text", &v), v, L"in");
            IDispatch_Release(doc);
        }
        CHECK(strstr(seen[0], "X-Mine: yes") != NULL);
        IDispatch_Release(h);
    }
    asked = 0;
    memset(seen, 0, sizeof seen);
    if ((h = obj(L"MSXML2.ServerXMLHTTP.6.0"))) {
        swprintf(url, 64, L"127.0.0.1:%u", ntohs(a.sin_port));
        HR(CALL(h, L"open", NULL, vs(L"GET"), vs(L"http://so1440.invalid/x"), vb(FALSE)), S_OK);
        HR(CALL(h, L"setProxy", NULL, vi(2), vs(url)), S_OK);
        HR(CALL(h, L"setProxyCredentials", NULL, vs(L"me"), vs(L"pw")), S_OK);
        HR(CALL0(h, L"send", NULL), S_OK);
        INT(CALL0(h, L"status", &v), v, 200);
        CHECK(asked == 2 && !strstr(seen[0], "uthorization") && strstr(seen[1], "Proxy-Authorization: Basic bWU6cHc="));   /* me:pw, only after the 407 */
        IDispatch_Release(h);
    }
    closesocket(lsn);
    WaitForSingleObject(t, 2000);
    CloseHandle(t);
}

/* ---- ADODB.Stream ---- */
static void test_stream(void)
{
    NA(v); EXCEPINFO ei = { 0 };
    IDispatch *s = obj(L"ADODB.Stream");
    if (!s) return;
    HR(PUT(s, L"Type", vi(2)), S_OK);
    HR(PUT(s, L"charset", vs(L"utf-8")), S_OK);
    HR(CALL0(s, L"Open", NULL), S_OK);
    HR(CALL(s, L"WriteText", NULL, vs(L"h\u00e9llo")), S_OK);
    HR(CALL(s, L"SaveToFile", NULL, vs(in_dir(L"s.txt")), vi(2)), S_OK);
    HR(PUT(s, L"Position", vi(0)), S_OK);
    HR(CALL0(s, L"ReadText", &v), S_OK);
    CHECK(V_VT(&v) == VT_BSTR && V_BSTR(&v) && wcsstr(V_BSTR(&v), L"h\u00e9llo"));
    VariantClear(&v);
    INT(CALL0(s, L"EOS", &v), v, -1);
    /* an error of the object: DISP_E_EXCEPTION and its number */
    HR(inv(s, L"LoadFromFile", DISPATCH_METHOD, NULL, &ei, ARGS(vs(in_dir(L"none.txt")))), DISP_E_EXCEPTION);
    CHECK(FAILED(ei.scode) || ei.wCode);
    SysFreeString(ei.bstrDescription); SysFreeString(ei.bstrSource); SysFreeString(ei.bstrHelpFile);
    HR(CALL0(s, L"Close", NULL), S_OK);
    INT(CALL0(s, L"State", &v), v, 0);
    IDispatch_Release(s);
}

/* ---- the firewall policy: read, an allow rule; no block rules (docs/UNSUPPORTED.md) ---- */
static void test_fw(void)
{
    NA(v);
    IDispatch *p = obj(L"HNetCfg.FwPolicy2"), *rules, *r;
    if (!p) return;
    HR(CALL0(p, L"CurrentProfileTypes", &v), S_OK);
    CHECK(V_VT(&v) == VT_I4);
    HR(CALL(p, L"FirewallEnabled", &v, vi(2)), S_OK);   /* a property with an argument */
    CHECK(V_VT(&v) == VT_BOOL);
    if ((rules = DISP(CALL0(p, L"Rules", &v), v))) {
        HR(CALL0(rules, L"count", &v), S_OK);
        const LONG before = V_I4(&v);
        CHECK(V_VT(&v) == VT_I4);
        if ((r = obj(L"HNetCfg.FWRule"))) {
            HR(PUT(r, L"Name", vs(L"so1440")), S_OK);
            VARIANT o; VariantInit(&o); V_VT(&o) = VT_DISPATCH; V_DISPATCH(&o) = r;
            HR(CALL(rules, L"Add", NULL, o), S_OK);   /* released there */
            INT(CALL0(rules, L"Count", &v), v, before + 1);
            if ((r = DISP(CALL(rules, L"Item", &v, vs(L"so1440")), v))) { STR(CALL0(r, L"Name", &v), v, L"so1440"); IDispatch_Release(r); }
            HR(CALL(rules, L"Remove", NULL, vs(L"so1440")), S_OK);
            INT(CALL0(rules, L"Count", &v), v, before);
        }
        if ((r = obj(L"HNetCfg.FWRule"))) {   /* a block rule stays refused and is not in the list */
            EXCEPINFO ei = { 0 };
            HR(PUT(r, L"Name", vs(L"so1440 block")), S_OK);
            HR(PUT(r, L"Action", vi(0)), S_OK);
            VARIANT o; VariantInit(&o); V_VT(&o) = VT_DISPATCH; V_DISPATCH(&o) = r;
            HR(inv(rules, L"Add", DISPATCH_METHOD, NULL, &ei, ARGS(o)), DISP_E_EXCEPTION);
            HR(ei.scode, HRESULT_FROM_WIN32(ERROR_NOT_SUPPORTED));
            INT(CALL0(rules, L"Count", &v), v, before);
        }
        IDispatch_Release(rules);
    }
    EXCEPINFO ei = { 0 };
    HR(inv(p, L"BlockAllInboundTraffic", DISPATCH_PROPERTYPUT, NULL, &ei, ARGS(vi(2), vb(TRUE))), DISP_E_EXCEPTION);
    HR(ei.scode, HRESULT_FROM_WIN32(ERROR_NOT_SUPPORTED));
    IDispatch_Release(p);
}

/* ---- Shell.Application ---- */
static IDispatch *item_of(IDispatch *sh, const WCHAR *name)
{
    NA(v); IDispatch *f = DISP(CALL(sh, L"NameSpace", &v, vs(dir)), v), *it = NULL;
    if (f) { it = DISP(CALL(f, L"ParseName", &v, vs(name)), v); IDispatch_Release(f); }
    return it;
}
static LONGLONG in_bin(void)
{
    SHQUERYRBINFO q = { sizeof q };
    HR(SHQueryRecycleBinW(NULL, &q), S_OK);
    return q.i64NumItems;
}
static void run_made(void (*start)(IDispatch *, const WCHAR *), IDispatch *sh, const WCHAR *cmd, const WCHAR *mark)
{
    char text[64];
    sprintf(text, "@echo x>\"%%~dp0%ls\"\r\n", mark);
    DeleteFileW(in_dir(mark));
    write_file(in_dir(cmd), text);
    start(sh, cmd);
    if (!comes(in_dir(mark))) { printf("FAIL: %ls did not run\n", cmd); fails++; }
}
static void by_open(IDispatch *sh, const WCHAR *cmd) { HR(CALL(sh, L"Open", NULL, vs(in_dir(cmd))), S_OK); }
static void by_verb(IDispatch *sh, const WCHAR *cmd)
{
    IDispatch *it = item_of(sh, cmd);
    if (it) { HR(CALL(it, L"InvokeVerb", NULL, vs(L"open")), S_OK); IDispatch_Release(it); }
}
static void by_default_verb(IDispatch *sh, const WCHAR *cmd)
{
    IDispatch *it = item_of(sh, cmd);
    if (it) { HR(CALL0(it, L"InvokeVerb", NULL), S_OK); IDispatch_Release(it); }
}
static void by_runas(IDispatch *sh, const WCHAR *cmd)
{
    IDispatch *it = item_of(sh, cmd);
    if (it) { HR(CALL(it, L"InvokeVerbEx", NULL, vs(L"runas")), S_OK); IDispatch_Release(it); }
}
static void test_shell(void)
{
    NA(v); EXCEPINFO ei = { 0 };
    IDispatch *sh = obj(L"Shell.Application"), *it, *l, *vb_, *d;
    if (!sh) return;
    run_made(by_open, sh, L"open.cmd", L"open.txt");
    run_made(by_verb, sh, L"verb.cmd", L"verb.txt");
    run_made(by_default_verb, sh, L"def.cmd", L"def.txt");
    run_made(by_runas, sh, L"runas.cmd", L"runas.txt");
    HR(inv(sh, L"Open", DISPATCH_METHOD, NULL, &ei, ARGS(vs(in_dir(L"none.exe")))), DISP_E_EXCEPTION);
    SysFreeString(ei.bstrDescription); SysFreeString(ei.bstrSource); SysFreeString(ei.bstrHelpFile);

    /* a shortcut: made by a script, changed, saved, read again */
    write_file(in_dir(L"l.lnk"), "");
    DeleteFileW(in_dir(L"l.lnk"));
    IShellLinkW *sl = NULL; IPersistFile *pf = NULL;
    HR(CoCreateInstance(&CLSID_ShellLink, NULL, CLSCTX_INPROC_SERVER, &IID_IShellLinkW, (void **)&sl), S_OK);
    HR(IShellLinkW_SetPath(sl, in_dir(L"open.cmd")), S_OK);
    HR(IShellLinkW_QueryInterface(sl, &IID_IPersistFile, (void **)&pf), S_OK);
    HR(IPersistFile_Save(pf, in_dir(L"l.lnk"), TRUE), S_OK);
    IPersistFile_Release(pf); IShellLinkW_Release(sl);
    for (int copy = 0; copy < 2; copy++) {
        const WCHAR *file = copy ? L"copy.lnk" : L"l.lnk", *args = copy ? L"-two" : L"-one";
        if ((it = item_of(sh, L"l.lnk"))) {
            if ((l = DISP(CALL0(it, L"GetLink", &v), v))) {
                HR(PUT(l, L"Arguments", vs(args)), S_OK);
                if (copy) HR(CALL(l, L"Save", NULL, vs(in_dir(file))), S_OK);
                else HR(CALL0(l, L"Save", NULL), S_OK);
                IDispatch_Release(l);
            }
            IDispatch_Release(it);
        }
        if (there(in_dir(file)) && (it = item_of(sh, file))) {
            if ((l = DISP(CALL0(it, L"GetLink", &v), v))) {
                STR(CALL0(l, L"Arguments", &v), v, args);
                STR(CALL0(l, L"Path", &v), v, in_dir(L"open.cmd"));
                IDispatch_Release(l);
            }
            IDispatch_Release(it);
        } else CHECK(!"the shortcut was saved");
    }

    /* delete: into the recycle bin, by name of the verb and by its menu entry */
    const LONGLONG bin = in_bin();
    write_file(in_dir(L"del1.txt"), "1");
    write_file(in_dir(L"del2.txt"), "2");
    if ((it = item_of(sh, L"del1.txt"))) {
        HR(CALL(it, L"InvokeVerb", NULL, vs(L"delete")), S_OK);
        IDispatch_Release(it);
    }
    CHECK(!there(in_dir(L"del1.txt")) && there(in_dir(L"del2.txt")));
    if ((it = item_of(sh, L"del2.txt"))) {
        if ((d = DISP(CALL0(it, L"Verbs", &v), v))) {
            BOOL done = FALSE;
            HR(CALL0(d, L"Count", &v), S_OK);
            for (LONG i = 0, n = V_I4(&v); i < n && !done; i++)
                if ((vb_ = DISP(CALL(d, L"Item", &v, vi(i)), v))) {
                    HR(CALL0(vb_, L"Name", &v), S_OK);
                    if (V_VT(&v) == VT_BSTR && V_BSTR(&v) && !wcscmp(V_BSTR(&v), L"&Delete")) { HR(CALL0(vb_, L"DoIt", NULL), S_OK); done = TRUE; }
                    VariantClear(&v);
                    IDispatch_Release(vb_);
                }
            CHECK(done);
            IDispatch_Release(d);
        }
        IDispatch_Release(it);
    }
    CHECK(!there(in_dir(L"del2.txt")));
    CHECK(in_bin() == bin + 2);
    IDispatch_Release(sh);
}

/* ---- the web browser ---- */
static void test_ie(void)
{
    NA(v);
    IDispatch *b = obj(L"Shell.Explorer.2");
    if (!b) return;
    CHECK(id_of(b, L"Navigate2") == 500 && id_of(b, L"navigate") == 104 && id_of(b, L"HWND") == -515 && id_of(b, L"ReadyState") == -525);
    STR(CALL0(b, L"Name", &v), v, L"Microsoft Web Browser Control");
    HR(PUT(b, L"Silent", vb(TRUE)), S_OK);
    INT(CALL0(b, L"Silent", &v), v, -1);
    HR(PUT(b, L"StatusText", vs(L"st")), S_OK);
    STR(CALL0(b, L"StatusText", &v), v, L"st");
    HR(CALL(b, L"PutProperty", NULL, vs(L"p"), vs(L"five")), S_OK);
    STR(CALL(b, L"GetProperty", &v, vs(L"p")), v, L"five");
    HR(CALL(b, L"Navigate", NULL, vs(L"about:blank"), vmissing(), vmissing()), S_OK);   /* optional arguments left out both ways */
    IDispatch_Release(b);
}

/* ---- known folders ---- */
static const WCHAR usf[] = L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\User Shell Folders";
static const WCHAR sf[] = L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Shell Folders";
static const WCHAR downloads[] = L"{374DE290-123F-4565-9164-39C4925E467B}";
static BOOL reg_is(const WCHAR *key, const WCHAR *name, const WCHAR *want)
{
    WCHAR b[MAX_PATH] = L""; DWORD n = sizeof b;
    return !RegGetValueW(HKEY_CURRENT_USER, key, name, RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ, NULL, b, &n) && !_wcsicmp(b, want);
}
static BOOL known_is(REFKNOWNFOLDERID id, const WCHAR *want)
{
    WCHAR *p = NULL;
    BOOL ok = SHGetKnownFolderPath(id, KF_FLAG_DONT_VERIFY, NULL, &p) == S_OK && p && !_wcsicmp(p, want);
    if (!ok) printf("  known folder is '%ls', want '%ls'\n", p ? p : L"", want);
    CoTaskMemFree(p);
    return ok;
}
static void text_at(int line, const WCHAR *name, const char *want)   /* the file below dir is there with this text */
{
    char b[64] = ""; DWORD n = 0; HANDLE h = CreateFileW(in_dir(name), GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE || !ReadFile(h, b, sizeof b - 1, &n, NULL) || strcmp(b, want)) {
        printf("FAIL line %d: '%ls' has '%s', want '%s'\n", line, name, b, want); fails++;
    }
    if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
}
#define TEXT_IS(name, want) text_at(__LINE__, name, want)
/* Pictures is in p\Pics, with a folder of the same name in it */
static HRESULT move_pics(IKnownFolderManager *m, const WCHAR *target)
{
    WCHAR to[MAX_PATH];   /* in_dir uses its buffers again */
    wcscpy(to, target);
    CreateDirectoryW(in_dir(L"p"), NULL); CreateDirectoryW(in_dir(L"p\\Pics"), NULL); CreateDirectoryW(in_dir(L"p\\Pics\\Pics"), NULL);
    write_file(in_dir(L"p\\Pics\\top.txt"), "top");
    write_file(in_dir(L"p\\Pics\\top.txt:note"), "stream");
    write_file(in_dir(L"p\\Pics\\Pics\\only.txt"), "only");
    HR(SHSetFolderPathW(CSIDL_MYPICTURES, NULL, 0, in_dir(L"p\\Pics")), S_OK);
    return IKnownFolderManager_Redirect(m, &FOLDERID_Pictures, NULL, KF_REDIRECT_COPY_CONTENTS | KF_REDIRECT_DEL_SOURCE_CONTENTS, to, 0, NULL, NULL);
}
#define STAYS(to) do { HR(move_pics(m, to), E_FAIL); TEXT_IS(L"p\\Pics\\top.txt", "top"); TEXT_IS(L"p\\Pics\\Pics\\only.txt", "only"); \
                       CHECK(known_is(&FOLDERID_Pictures, in_dir(L"p\\Pics"))); } while (0)
static void redirect_loses_nothing(IKnownFolderManager *m)
{
    WCHAR cwd[MAX_PATH];
    STAYS(in_dir(L"p"));                    /* the parent */
    CreateDirectoryW(in_dir(L"full"), NULL); CreateDirectoryW(in_dir(L"full\\Pics"), NULL);
    write_file(in_dir(L"full\\Pics\\only.txt"), "another");
    STAYS(in_dir(L"full"));                 /* a file of the same name */
    TEXT_IS(L"full\\Pics\\only.txt", "another");
    CHECK(!there(in_dir(L"full\\top.txt")));

    /* a variable in the target: the files land where the folder is afterwards; a relative path: nowhere */
    GetCurrentDirectoryW(MAX_PATH, cwd);
    CHECK(SetCurrentDirectoryW(dir));
    STAYS(L"rel\\pics");
    STAYS(L"%SO1440_NONE%\\pics");
    CreateDirectoryW(in_dir(L"var"), NULL); CreateDirectoryW(in_dir(L"var\\Pics"), NULL);
    write_file(in_dir(L"var\\Pics\\other.txt"), "other");
    SetEnvironmentVariableW(L"SO1440_DIR", dir);
    HR(move_pics(m, L"%SO1440_DIR%\\var"), S_OK);
    CHECK(known_is(&FOLDERID_Pictures, in_dir(L"var")) && !there(in_dir(L"%SO1440_DIR%")));
    TEXT_IS(L"var\\top.txt", "top"); TEXT_IS(L"var\\Pics\\only.txt", "only"); TEXT_IS(L"var\\Pics\\other.txt", "other");
    /* the originals stay, whole, until the deletion comes back (row KF-DEL) */
    TEXT_IS(L"p\\Pics\\top.txt", "top"); TEXT_IS(L"p\\Pics\\top.txt:note", "stream"); TEXT_IS(L"p\\Pics\\Pics\\only.txt", "only");
    CHECK(SetCurrentDirectoryW(cwd));

    /* 260 or more characters: a folder that the program registered itself goes there, a Windows one does not */
    static const KNOWNFOLDERID own = { 0x1440f001, 0x1440, 0x4a4a, { 0x90, 0x01, 1, 2, 3, 4, 5, 6 } };
    KNOWNFOLDER_DEFINITION def = { .category = KF_CATEGORY_PERUSER, .pszName = (LPWSTR)L"so1440", .fidParent = FOLDERID_LocalAppData, .pszRelativePath = (LPWSTR)L"so1440_own" };
    WCHAR part[101], lng[MAX_PATH + 400], file[MAX_PATH + 400];
    wmemset(part, L'l', 100); part[100] = 0;
    swprintf(lng, MAX_PATH + 400, L"%ls\\%ls\\%ls\\%ls", dir, part, part, part);
    HR(IKnownFolderManager_Redirect(m, &FOLDERID_Pictures, NULL, 0, lng, 0, NULL, NULL), HRESULT_FROM_WIN32(ERROR_FILENAME_EXCED_RANGE));
    HR(IKnownFolderManager_RegisterFolder(m, &own, &def), S_OK);
    HR(SHSetKnownFolderPath(&own, 0, NULL, in_dir(L"p\\Pics\\Pics")), S_OK);
    HR(IKnownFolderManager_Redirect(m, &own, NULL, KF_REDIRECT_COPY_CONTENTS, lng, 0, NULL, NULL), S_OK);
    CHECK(known_is(&own, lng));
    swprintf(file, MAX_PATH + 400, L"\\\\?\\%ls\\only.txt", lng);
    CHECK(there(file));
    HR(IKnownFolderManager_UnregisterFolder(m, &own), S_OK);

    STAYS(in_dir(L"p\\Pics\\Pics"));        /* a folder in it, one that is not there yet */
    STAYS(in_dir(L"p\\Pics\\new\\deep"));
    CHECK(!there(in_dir(L"p\\Pics\\new")));
    CHECK(CreateSymbolicLinkW(in_dir(L"up"), in_dir(L"p"), SYMBOLIC_LINK_FLAG_DIRECTORY));
    CHECK(CreateSymbolicLinkW(in_dir(L"in"), in_dir(L"p\\Pics"), SYMBOLIC_LINK_FLAG_DIRECTORY));
    STAYS(in_dir(L"up"));                   /* the same through links */
    STAYS(in_dir(L"in"));
    STAYS(in_dir(L"in\\new"));
}
static void test_folders(void)
{
    WCHAR b[MAX_PATH], c[MAX_PATH], old[MAX_PATH], pics[MAX_PATH], prof[MAX_PATH];
    char ansi[MAX_PATH];
    static const struct { REFKNOWNFOLDERID id; int csidl; } two[] = { { &FOLDERID_NetHood, CSIDL_NETHOOD }, { &FOLDERID_PrintHood, CSIDL_PRINTHOOD } };
    for (int i = 0; i < 2; i++) {
        HR(SHGetFolderPathW(NULL, two[i].csidl, NULL, SHGFP_TYPE_CURRENT, b), S_OK);
        CHECK(known_is(two[i].id, b));
    }
    CHECK(GetEnvironmentVariableW(L"USERPROFILE", prof, MAX_PATH) != 0);
    CreateDirectoryW(in_dir(L"music"), NULL); CreateDirectoryW(in_dir(L"dl"), NULL); CreateDirectoryW(in_dir(L"oldpics"), NULL);

    HR(SHSetFolderPathW(CSIDL_MYMUSIC, NULL, 0, in_dir(L"music")), S_OK);
    HR(SHGetFolderPathW(NULL, CSIDL_MYMUSIC, NULL, SHGFP_TYPE_CURRENT, b), S_OK);
    CHECK(!_wcsicmp(b, in_dir(L"music")) && known_is(&FOLDERID_Music, in_dir(L"music")));
    CHECK(reg_is(usf, L"My Music", in_dir(L"music")) && reg_is(sf, L"My Music", in_dir(L"music")));
    WideCharToMultiByte(CP_ACP, 0, in_dir(L"dl"), -1, ansi, MAX_PATH, NULL, NULL);
    HR(SHSetFolderPathA(CSIDL_MYVIDEO, NULL, 0, ansi), S_OK);
    CHECK(known_is(&FOLDERID_Videos, in_dir(L"dl")));
    HR(SHSetKnownFolderPath(&FOLDERID_Downloads, 0, NULL, in_dir(L"dl")), S_OK);
    CHECK(known_is(&FOLDERID_Downloads, in_dir(L"dl")) && reg_is(usf, downloads, in_dir(L"dl")));

    /* these stay */
    CHECK(FAILED(SHSetFolderPathW(CSIDL_WINDOWS, NULL, 0, dir)) && FAILED(SHSetFolderPathW(CSIDL_SYSTEM, NULL, 0, dir)));
    CHECK(FAILED(SHSetKnownFolderPath(&FOLDERID_Windows, 0, NULL, dir)) && FAILED(SHSetKnownFolderPath(&FOLDERID_ProgramFiles, 0, NULL, dir)));
    CHECK(FAILED(SHSetFolderPathW(CSIDL_MYMUSIC, NULL, 0, L"")));
    CHECK(known_is(&FOLDERID_Music, in_dir(L"music")));

    /* Redirect, with the files */
    IKnownFolderManager *m = NULL;
    HR(CoCreateInstance(&CLSID_KnownFolderManager, NULL, CLSCTX_INPROC_SERVER, &IID_IKnownFolderManager, (void **)&m), S_OK);
    HR(SHGetFolderPathW(NULL, CSIDL_MYPICTURES, NULL, SHGFP_TYPE_CURRENT, pics), S_OK);
    HR(SHSetFolderPathW(CSIDL_MYPICTURES, NULL, 0, in_dir(L"oldpics")), S_OK);
    write_file(in_dir(L"oldpics\\p.txt"), "picture");
    if (m) {
        wcscpy(old, in_dir(L"oldpics"));
        HR(IKnownFolderManager_Redirect(m, &FOLDERID_Pictures, NULL, KF_REDIRECT_COPY_CONTENTS | KF_REDIRECT_DEL_SOURCE_CONTENTS, in_dir(L"newpics"), 0, NULL, NULL), S_OK);
        CHECK(known_is(&FOLDERID_Pictures, in_dir(L"newpics")));
        TEXT_IS(L"newpics\\p.txt", "picture"); TEXT_IS(L"oldpics\\p.txt", "picture");   /* the original stays: row KF-DEL */
        CHECK(FAILED(IKnownFolderManager_Redirect(m, &FOLDERID_Windows, NULL, 0, dir, 0, NULL, NULL)));
        redirect_loses_nothing(m);
        IKnownFolderManager_Release(m);
    }
    /* back, as a setup program writes them */
    HR(SHSetFolderPathW(CSIDL_MYPICTURES, NULL, 0, pics), S_OK);
    HR(SHSetFolderPathW(CSIDL_MYMUSIC, NULL, 0, L"%USERPROFILE%\\Music"), S_OK);
    HR(SHSetFolderPathW(CSIDL_MYVIDEO, NULL, 0, L"%USERPROFILE%\\Videos"), S_OK);
    HR(SHSetKnownFolderPath(&FOLDERID_Downloads, 0, NULL, L"%USERPROFILE%\\Downloads"), S_OK);
    swprintf(c, MAX_PATH, L"%ls\\Music", prof);
    CHECK(known_is(&FOLDERID_Music, c) && reg_is(sf, L"My Music", c));
}

/* ---- two constants another program sees ---- */
#define FN(p, slot, ret, ...) ((ret (WINAPI *)(__VA_ARGS__))(*(void ***)(p))[slot])
DEFINE_GUID(CLSID_Engine, 0x1440e001, 0x1440, 0x4a4a, 0x90, 0x01, 1, 2, 3, 4, 5, 6);
DEFINE_GUID(CLSID_SpVoice_, 0x96749377, 0x3391, 0x11D2, 0x9E, 0xE3, 0x00, 0xC0, 0x4F, 0x79, 0x73, 0x96);
DEFINE_GUID(IID_ISpVoice_, 0x6C44DF74, 0x72B9, 0x4992, 0xA1, 0xEC, 0xEF, 0x99, 0x6E, 0x04, 0x22, 0xD4);
DEFINE_GUID(CLSID_SpObjectToken_, 0xEF411752, 0x3736, 0x4CB4, 0x9C, 0x8C, 0x8E, 0xF4, 0xCC, 0xB5, 0x8E, 0xFE);
DEFINE_GUID(IID_ISpObjectToken_, 0x14056589, 0xE16C, 0x11D2, 0xBB, 0x90, 0x00, 0xC0, 0x4F, 0x8E, 0xE6, 0xC0);
DEFINE_GUID(CLSID_SpStream_, 0x715D9C59, 0x4442, 0x11D2, 0x96, 0x05, 0x00, 0xC0, 0x4F, 0x8E, 0xE6, 0x28);
DEFINE_GUID(FMT_Wave, 0xC31ADBAE, 0x527F, 0x4FF5, 0xA2, 0x30, 0xF6, 0x2B, 0xB6, 0x1F, 0xF7, 0x0C);
DEFINE_GUID(IID_ISpStream_, 0x12E3CCA9, 0x7518, 0x44C5, 0xA5, 0xE7, 0xBA, 0x5A, 0x79, 0xCB, 0x92, 0x9E);
DEFINE_GUID(CLSID_DataConvert, 0xc8b522d1, 0x5cf3, 0x11ce, 0xad, 0xe5, 0x00, 0xaa, 0x00, 0x44, 0x77, 0x3d);
DEFINE_GUID(IID_IDataConvert_, 0x0c733a8d, 0x2a1c, 0x11ce, 0xad, 0xe5, 0x00, 0xaa, 0x00, 0x44, 0x77, 0x3d);

static HANDLE speaking, spoken;
static volatile LONG actions;
DEFINE_GUID(IID_ISpTTSEngine_, 0xA74D7C8E, 0x4CC5, 0x4F2F, 0xA6, 0xEB, 0x80, 0x4D, 0xEE, 0x18, 0x50, 0x0E);
static HRESULT WINAPI e_qi(void *This, REFIID iid, void **out)
{
    *out = NULL;
    if (!IsEqualGUID(iid, &IID_IUnknown) && !IsEqualGUID(iid, &IID_ISpTTSEngine_)) return E_NOINTERFACE;
    *out = This; return S_OK;
}
static ULONG WINAPI e_ref(void *This) { return 2; }
static HRESULT WINAPI e_speak(void *This, DWORD flags, REFGUID fmt, const WAVEFORMATEX *wfx, const void *frags, void *site)
{
    SetEvent(speaking);
    for (int i = 0; i < 100; i++) {   /* until the program purges its speech: SPVES_ABORT 1, SPVES_SKIP 2 */
        actions = (LONG)(FN(site, 5, DWORD, void *)(site) & 3);
        if (actions) break;
        Sleep(20);
    }
    SetEvent(spoken);
    return S_OK;
}
static HRESULT WINAPI e_format(void *This, const GUID *tf, const WAVEFORMATEX *tw, GUID *of, WAVEFORMATEX **ow) { *ow = NULL; return E_NOTIMPL; }
static void *engine_vt[] = { e_qi, e_ref, e_ref, e_speak, e_format };
static struct { void *vt; } engine = { engine_vt };
static HRESULT WINAPI f_qi(void *This, REFIID iid, void **out)
{
    *out = NULL;
    if (!IsEqualGUID(iid, &IID_IUnknown) && !IsEqualGUID(iid, &IID_IClassFactory)) return E_NOINTERFACE;
    *out = This; return S_OK;
}
static HRESULT WINAPI f_create(void *This, IUnknown *outer, REFIID iid, void **out) { *out = &engine; return S_OK; }
static HRESULT WINAPI f_lock(void *This, BOOL l) { return S_OK; }
static void *factory_vt[] = { f_qi, e_ref, e_ref, f_create, f_lock };
static struct { void *vt; } factory = { factory_vt };

static void test_const(void)
{
    void *dc = NULL, *voice = NULL, *tok = NULL, *mem = NULL; DWORD reg = 0; IStream *bytes = NULL;
    const WAVEFORMATEX wfx = { WAVE_FORMAT_PCM, 1, 22050, 44100, 2, 16, 0 };
    HR(CoCreateInstance(&CLSID_DataConvert, NULL, CLSCTX_INPROC_SERVER, &IID_IDataConvert_, &dc), S_OK);
    if (dc) {   /* DBDATACONVERT_LENGTHFROMNTS (2): the length is that of the string, not the one given; SETDATABEHAVIOR (1) is not that */
        typedef HRESULT (WINAPI *conv_fn)(void *, WORD, WORD, SIZE_T, SIZE_T *, void *, void *, SIZE_T, DWORD, DWORD *, BYTE, BYTE, DWORD);
        conv_fn conv = (conv_fn)(*(void ***)dc)[3];
        SIZE_T n = 0; DWORD st = 9; char out[16]; WCHAR wout[16]; char src[] = "abc\0de"; WCHAR wsrc[] = L"abc\0de";
        HR(conv(dc, 129, 129, 6, &n, src, out, sizeof out, 0, &st, 0, 0, 2), S_OK);
        CHECK(n == 3 && !strcmp(out, "abc"));
        HR(conv(dc, 129, 129, 6, &n, src, out, sizeof out, 0, &st, 0, 0, 1), S_OK);
        CHECK(n == 6);
        HR(conv(dc, 130, 130, (SIZE_T)-3, &n, wsrc, wout, sizeof wout, 0, &st, 0, 0, 2), S_OK);
        CHECK(n == 6 && !wcscmp(wout, L"abc"));
        IUnknown_Release((IUnknown *)dc);
    }
    speaking = CreateEventW(NULL, TRUE, FALSE, NULL); spoken = CreateEventW(NULL, TRUE, FALSE, NULL);
    HR(CoRegisterClassObject(&CLSID_Engine, (IUnknown *)&factory, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &reg), S_OK);
    HR(CoCreateInstance(&CLSID_SpObjectToken_, NULL, CLSCTX_INPROC_SERVER, &IID_ISpObjectToken_, &tok), S_OK);
    HR(CoCreateInstance(&CLSID_SpVoice_, NULL, CLSCTX_INPROC_SERVER, &IID_ISpVoice_, &voice), S_OK);
    HR(CoCreateInstance(&CLSID_SpStream_, NULL, CLSCTX_INPROC_SERVER, &IID_ISpStream_, &mem), S_OK);
    HR(CreateStreamOnHGlobal(NULL, TRUE, &bytes), S_OK);
    if (mem) HR(FN(mem, 15, HRESULT, void *, IStream *, const GUID *, const WAVEFORMATEX *)(mem, bytes, &FMT_Wave, &wfx), S_OK);
    if (tok && voice && mem) {
        HR(FN(tok, 15, HRESULT, void *, const WCHAR *, const WCHAR *, BOOL)(tok, NULL, L"HKEY_CURRENT_USER\\Software\\so1440\\Voice", TRUE), S_OK);
        HR(FN(tok, 5, HRESULT, void *, const WCHAR *, const WCHAR *)(tok, L"CLSID", L"{1440E001-1440-4A4A-9001-010203040506}"), S_OK);
        HR(FN(voice, 13, HRESULT, void *, void *, BOOL)(voice, mem, TRUE), S_OK);
        HR(FN(voice, 18, HRESULT, void *, void *)(voice, tok), S_OK);
        HR(FN(voice, 20, HRESULT, void *, const WCHAR *, DWORD, ULONG *)(voice, L"text", 1 | 16 /* ASYNC, NOT_XML */, NULL), S_OK);
        CHECK(WaitForSingleObject(speaking, 2000) == WAIT_OBJECT_0);
        FN(voice, 20, HRESULT, void *, const WCHAR *, DWORD, ULONG *)(voice, NULL, 1 | 2 /* PURGEBEFORESPEAK */, NULL);
        CHECK(WaitForSingleObject(spoken, 2500) == WAIT_OBJECT_0);
        if (actions != 1) { printf("FAIL: GetActions says %ld, want 1 (SPVES_ABORT)\n", actions); fails++; }
    }
    if (voice) IUnknown_Release((IUnknown *)voice);
    if (mem) IUnknown_Release((IUnknown *)mem);
    if (tok) IUnknown_Release((IUnknown *)tok);
    if (bytes) IStream_Release(bytes);
    CoRevokeClassObject(reg);
    RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\so1440");
}

/* ---- a script ---- */
static void test_script(void)
{
    static const char text[] =
        "Dim ok : ok = 0\r\n"
        "Sub Want(n, got, exp)\r\n"
        "  If got = exp Then\r\n    ok = ok + 1\r\n  Else\r\n    WScript.Echo n & \": got \" & got & \", want \" & exp\r\n  End If\r\n"
        "End Sub\r\n"
        "Set d = CreateObject(\"Msxml2.DOMDocument.6.0\")\r\n"
        "d.async = False\r\n"
        "Want \"load\", d.loadXML(\"<a k='1'><c>one</c><c>two</c></a>\"), True\r\n"
        "s = \"\"\r\n"
        "For Each n In d.documentElement.childNodes\r\n  s = s & n.text & \" \"\r\nNext\r\n"
        "Want \"each\", s, \"one two \"\r\n"
        "Want \"item\", d.documentElement.childNodes(1).text, \"two\"\r\n"
        "Set h = CreateObject(\"MSXML2.XMLHTTP\")\r\n"
        "Want \"http\", h.readyState, 0\r\n"
        "Set t = CreateObject(\"ADODB.Stream\")\r\n"
        "t.Type = 2 : t.Charset = \"utf-8\" : t.Open\r\n"
        "t.WriteText \"hello\"\r\n"
        "Want \"stream\", t.Size > 0, True\r\n"
        "Set f = CreateObject(\"HNetCfg.FwPolicy2\")\r\n"
        "Want \"rules\", f.Rules.Count >= 0, True\r\n"
        "Set w = CreateObject(\"Shell.Application\")\r\n"
        "Set i = w.NameSpace(WScript.Arguments.Item(0)).ParseName(\"gone.txt\")\r\n"
        "Want \"name\", i.Path, WScript.Arguments.Item(0) & \"\\gone.txt\"\r\n"
        "i.InvokeVerb \"delete\"\r\n"
        "Set b = CreateObject(\"Shell.Explorer.2\")\r\n"
        "b.Silent = True\r\n"
        "Want \"browser\", b.Silent, True\r\n"
        "WScript.Quit 40 + ok\r\n";
    WCHAR cmd[1024]; STARTUPINFOW si = { sizeof si }; PROCESS_INFORMATION pi; DWORD rc = 0;
    write_file(in_dir(L"t.vbs"), text);
    write_file(in_dir(L"gone.txt"), "x");
    swprintf(cmd, 1024, L"cscript.exe //nologo \"%ls\" \"%ls\"", in_dir(L"t.vbs"), dir);
    CHECK(CreateProcessW(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi));
    CHECK(WaitForSingleObject(pi.hProcess, 4000) == WAIT_OBJECT_0);
    GetExitCodeProcess(pi.hProcess, &rc);
    if (rc != 48) { printf("FAIL: the script ends with %lu, want 48\n", rc); fails++; }
    CHECK(!there(in_dir(L"gone.txt")));
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
}

int main(int argc, char **argv)
{
    static const struct { const char *name; void (*fn)(void); DWORD co; } t[] = {
        { "xml", test_xml, 2 }, { "http", test_http, 2 }, { "stream", test_stream, 2 }, { "fw", test_fw, 2 }, { "shell", test_shell, 2 },
        { "ie", test_ie, 2 }, { "folders", test_folders, 2 }, { "const", test_const, 0 }, { "script", test_script, 2 } };
    if (argc != 2) return 2;
    setvbuf(stdout, NULL, _IONBF, 0);
    for (size_t i = 0; i < sizeof t / sizeof *t; i++) {
        if (strcmp(argv[1], t[i].name)) continue;
        WCHAR g[16];
        swprintf(g, 16, L"%hs", argv[1]);
        make_dir(g);
        HR(CoInitializeEx(NULL, t[i].co), S_OK);
        t[i].fn();
        CoUninitialize();
        if (!fails) printf("SCRIPT OBJECTS %s OK\n", argv[1]);
        return fails != 0;
    }
    return 2;
}
