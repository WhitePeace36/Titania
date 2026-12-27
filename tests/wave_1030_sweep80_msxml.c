/* Wave 1030: Windows 11 26100 parity for Sweep Pack 80 (tools/win_probe/sweep80_oracle.c) and the MSXML
 * detached-child use-after-free (Deep Audit #34). Every expectation is a live Win11 26100 observation (x64 and
 * x86) or the model that reproduces all rows of its sweep domain:
 *   - cert_name: key identifier properties keep one ordered property list per key id; DELETE_FLAG removes the
 *     whole id (ERROR_FILE_NOT_FOUND when missing); a NULL value deletes one property and creates the id;
 *     SET_NEW on an existing property is CRYPT_E_EXISTS; property id 0 corrupts the id (CRYPT_E_FILE_ERROR);
 *     Get of a missing id is ERROR_FILE_NOT_FOUND, of a missing property CRYPT_E_NOT_FOUND. CertStrToNameW of
 *     NULL encodes the empty name; an unterminated quote is reported at the quote. CertNameToStrW leaves out an
 *     attribute key that does not fit and reports a truncated DER as CRYPT_E_ASN1_EOD.
 *   - sh_assoc: PathUnquoteSpacesW returns whether it removed quotes; PathParseIconLocationW reads the index
 *     like StrToInt (", 42" is 0); PathMatchSpecExW with unknown flags is S_FALSE; IQueryAssociations::Init("")
 *     fails and keeps the earlier association; AssocCreate accepts IID_IQueryAssociations as the class; the
 *     object has no "EXT File" name (ERROR_NOT_FOUND); a registered type without Content Type is
 *     ERROR_FILE_NOT_FOUND.
 *   - winmm_aux: MMSYSERR_ERROR text; MCI texts use two spaces between sentences; an unknown MCI error is
 *     FALSE with an empty buffer.
 *   - ole_rot: CoGetMarshalSizeMax in-process is 216 for every flag; CreateFileMoniker folds "dir\..\";
 *     CreateGenericComposite(file, absolute file) is MK_E_SYNTAX; releasing marshal data of a disconnected
 *     object succeeds.
 *   - k32_nls2: LCMapStringEx kana/width mappings accept an unknown locale name.
 *   - MSXML: nodes a script still holds survive put_text/put_value/setAttribute/removeAttribute of a parent.
 * Regressions: Enum of all properties hands property 2 over as a real CRYPT_KEY_PROV_INFO; AssocCreateForClasses
 * returns an Init'ed object (GetString must not fault); setAttribute/put_value of a DTD ID move nodeFromID.
 */
#define COBJMACROS
#include <windows.h>
#include <initguid.h>
#include <objbase.h>
#include <wincrypt.h>
#include <shlwapi.h>
#include <shellapi.h>
#include <mmsystem.h>
#include <msxml6.h>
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

/* ------------------------------------------------------------------ cert_name */
static int g_enum_calls, g_enum_props, g_enum_kpi;
static BOOL WINAPI kid_cb(const CRYPT_HASH_BLOB *kid, DWORD flags, void *res, void *arg, DWORD n, DWORD *ids, void **data, DWORD *lens)
{
    (void)kid; (void)flags; (void)res; (void)arg;
    g_enum_calls++;
    g_enum_props += (int)n;
    for (DWORD i = 0; i < n; i++) {
        if (ids[i] != CERT_KEY_PROV_INFO_PROP_ID) continue;
        /* the stored form converted, its pointers valid (not the flat blob) */
        const CRYPT_KEY_PROV_INFO *k = (const CRYPT_KEY_PROV_INFO *)data[i];
        if (k && lens[i] >= sizeof *k && k->pwszContainerName && !wcscmp(k->pwszContainerName, L"C1030") &&
            k->pwszProvName && !wcscmp(k->pwszProvName, L"P1030") && k->dwKeySpec == AT_KEYEXCHANGE)
            g_enum_kpi++;
    }
    return TRUE;
}

static void test_keyid(void)
{
    BYTE id[20];
    for (int i = 0; i < 20; i++) id[i] = (BYTE)(0xA0 + i * 7);
    CRYPT_HASH_BLOB kb = { sizeof id, id };
    CRYPT_DATA_BLOB v1 = { 3, (BYTE *)"abc" }, v2 = { 2, (BYTE *)"xy" };
    BYTE out[64];
    DWORD cb;
    CryptSetKeyIdentifierProperty(&kb, 0, CRYPT_KEYID_DELETE_FLAG, NULL, NULL, NULL);

    SetLastError(0);
    CHECK(!CryptSetKeyIdentifierProperty(&kb, 0, CRYPT_KEYID_DELETE_FLAG, NULL, NULL, NULL) &&
          GetLastError() == ERROR_FILE_NOT_FOUND, "delete of a missing id");
    cb = sizeof out;
    CHECK(!CryptGetKeyIdentifierProperty(&kb, CERT_FRIENDLY_NAME_PROP_ID, 0, NULL, NULL, out, &cb) &&
          GetLastError() == ERROR_FILE_NOT_FOUND && cb == 0, "get of a missing id: cb=%lu", cb);
    SetLastError(0);
    CHECK(!CryptEnumKeyIdentifierProperties(&kb, 0, 0, NULL, NULL, NULL, kid_cb) && GetLastError() == ERROR_FILE_NOT_FOUND,
          "enum of a missing id");

    /* a NULL value deletes one property and creates the id */
    CHECK(CryptSetKeyIdentifierProperty(&kb, 0x8001, 0, NULL, NULL, NULL), "NULL value");
    g_enum_calls = g_enum_props = 0;
    CHECK(CryptEnumKeyIdentifierProperties(&kb, 0, 0, NULL, NULL, NULL, kid_cb) && g_enum_calls == 1 && g_enum_props == 0,
          "empty id enumerates: %d/%d", g_enum_calls, g_enum_props);
    cb = sizeof out;
    CHECK(!CryptGetKeyIdentifierProperty(&kb, 0x8001, 0, NULL, NULL, out, &cb) && GetLastError() == (DWORD)CRYPT_E_NOT_FOUND,
          "missing property");

    CHECK(CryptSetKeyIdentifierProperty(&kb, 0x8001, 0, NULL, NULL, &v1), "set");
    CHECK(CryptSetKeyIdentifierProperty(&kb, 0x8002, 0, NULL, NULL, &v2), "set second");
    SetLastError(0);
    CHECK(!CryptSetKeyIdentifierProperty(&kb, 0x8001, CRYPT_KEYID_SET_NEW_FLAG, NULL, NULL, &v2) &&
          GetLastError() == (DWORD)CRYPT_E_EXISTS, "SET_NEW on an existing property");
    cb = 1;
    CHECK(!CryptGetKeyIdentifierProperty(&kb, 0x8001, 0, NULL, NULL, out, &cb) && GetLastError() == ERROR_MORE_DATA && cb == 3,
          "short buffer: cb=%lu", cb);
    cb = sizeof out;
    CHECK(CryptGetKeyIdentifierProperty(&kb, 0x8001, 0, NULL, NULL, out, &cb) && cb == 3 && !memcmp(out, "abc", 3), "get");
    g_enum_calls = g_enum_props = 0;
    CHECK(CryptEnumKeyIdentifierProperties(&kb, 0, 0, NULL, NULL, NULL, kid_cb) && g_enum_calls == 1 && g_enum_props == 2,
          "enum all properties: %d/%d", g_enum_calls, g_enum_props);
    g_enum_calls = g_enum_props = 0;
    CHECK(CryptEnumKeyIdentifierProperties(&kb, 0x8002, 0, NULL, NULL, NULL, kid_cb) && g_enum_calls == 1 && g_enum_props == 1,
          "enum one property: %d/%d", g_enum_calls, g_enum_props);
    CRYPT_KEY_PROV_INFO kpi = { (LPWSTR)L"C1030", (LPWSTR)L"P1030", PROV_RSA_FULL, 0, 0, NULL, AT_KEYEXCHANGE };
    CHECK(CryptSetKeyIdentifierProperty(&kb, CERT_KEY_PROV_INFO_PROP_ID, 0, NULL, NULL, &kpi), "set KEY_PROV_INFO");
    g_enum_calls = g_enum_props = g_enum_kpi = 0;
    CHECK(CryptEnumKeyIdentifierProperties(&kb, 0, 0, NULL, NULL, NULL, kid_cb) && g_enum_calls == 1 && g_enum_props == 3 &&
          g_enum_kpi == 1, "enum all: KEY_PROV_INFO as a struct: %d/%d/%d", g_enum_calls, g_enum_props, g_enum_kpi);

    /* property id 0 corrupts the id: later sets fail, DELETE_FLAG still removes it */
    CHECK(CryptSetKeyIdentifierProperty(&kb, 0, 0, NULL, NULL, &v1), "property 0");
    SetLastError(0);
    CHECK(!CryptSetKeyIdentifierProperty(&kb, 0x8001, 0, NULL, NULL, &v2) && GetLastError() == (DWORD)CRYPT_E_FILE_ERROR,
          "set on a corrupt id");
    CHECK(CryptSetKeyIdentifierProperty(&kb, 0x8001, CRYPT_KEYID_DELETE_FLAG, NULL, NULL, NULL), "delete the id");
    cb = sizeof out;
    CHECK(!CryptGetKeyIdentifierProperty(&kb, 0x8002, 0, NULL, NULL, out, &cb) && GetLastError() == ERROR_FILE_NOT_FOUND,
          "deleted id is gone");
}

static void test_cert_names(void)
{
    const DWORD enc = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING;
    BYTE der[512];
    DWORD cb = sizeof der;
    WCHAR out[64];
    const WCHAR *err = NULL;

    SetLastError(0xdead);
    CHECK(CertStrToNameW(enc, NULL, CERT_X500_NAME_STR, NULL, der, &cb, NULL) && cb == 2 && der[0] == 0x30 && der[1] == 0,
          "NULL string encodes the empty name: cb=%lu", cb);
    const WCHAR *bad = L"CN=\"unterminated";
    cb = sizeof der;
    CHECK(!CertStrToNameW(enc, bad, CERT_X500_NAME_STR, NULL, der, &cb, &err) &&
          GetLastError() == (DWORD)CRYPT_E_INVALID_X500_STRING && err == bad + 3, "error at the quote: %d", err ? (int)(err - bad) : -1);

    static const struct { const WCHAR *in, *want; } trunc[] = {
        { L"CN=\"Quoted, Name\", OU=Unit", L"=\"Quo" },
        { L"E=probe@example.com, CN=Mail", L"=prob" },
    };
    for (int i = 0; i < 2; i++) {
        cb = sizeof der;
        CHECK(CertStrToNameW(enc, trunc[i].in, CERT_X500_NAME_STR, NULL, der, &cb, NULL), "encode %d", i);
        CERT_NAME_BLOB nb = { cb, der };
        DWORD n = CertNameToStrW(enc, &nb, CERT_OID_NAME_STR, out, 6);
        CHECK(n == 6 && !wcscmp(out, trunc[i].want), "OID key left out when it does not fit: %lu '%ls'", n, out);
    }
    CERT_NAME_BLOB tr = { 3, (BYTE *)"\x30\x05\x31" };
    SetLastError(0);
    CHECK(CertNameToStrW(enc, &tr, CERT_X500_NAME_STR, out, 64) == 1 && !out[0] && GetLastError() == (DWORD)CRYPT_E_ASN1_EOD,
          "truncated DER");
}

/* ------------------------------------------------------------------ sh_assoc */
static void test_shell_paths(void)
{
    HMODULE sh = GetModuleHandleA("shlwapi.dll");
    BOOL (WINAPI *unq)(WCHAR *) = (BOOL (WINAPI *)(WCHAR *))(void *)GetProcAddress(sh, "PathUnquoteSpacesW");
    HRESULT (WINAPI *mex)(const WCHAR *, const WCHAR *, DWORD) =
        (HRESULT (WINAPI *)(const WCHAR *, const WCHAR *, DWORD))(void *)GetProcAddress(sh, "PathMatchSpecExW");
    WCHAR b[64];
    if (!unq || !mex) { CHECK(0, "shlwapi exports"); return; }
    wcscpy(b, L"\"C:\\q d\\x.exe\"");
    CHECK(unq(b) == TRUE && !wcscmp(b, L"C:\\q d\\x.exe"), "unquoted");
    wcscpy(b, L"");
    CHECK(unq(b) == FALSE, "empty");
    wcscpy(b, L"a\"b c");
    CHECK(unq(b) == FALSE && !wcscmp(b, L"a\"b c"), "not quoted");
    wcscpy(b, L"x.dll, 42 ");
    CHECK(PathParseIconLocationW(b) == 0 && !wcscmp(b, L"x.dll"), "blank before the index: '%ls'", b);
    wcscpy(b, L"shell32.dll,-12");
    CHECK(PathParseIconLocationW(b) == -12 && !wcscmp(b, L"shell32.dll"), "negative index");
    CHECK(mex(L".hidden", L"", 0x80) == S_FALSE, "unknown flag");
    CHECK(mex(L".hidden", L"", 0) == S_FALSE, "empty spec");
}

static const GUID iid_qa = { 0xc46ca590, 0x3c3f, 0x11d2, { 0xbe, 0xe6, 0x00, 0x00, 0xf8, 0x05, 0xca, 0x57 } };
static void test_assoc(void)
{
    IQueryAssociations *q = NULL;
    WCHAR out[MAX_PATH];
    DWORD cch;
    CHECK(AssocCreate(iid_qa, &iid_qa, (void **)&q) == S_OK && q, "IID as the class");
    if (!q) return;
    CHECK(q->lpVtbl->Init(q, 0, L"", NULL, NULL) == E_INVALIDARG, "Init(\"\")");
    CHECK(q->lpVtbl->Init(q, 0, L".txt", NULL, NULL) == S_OK, "Init(.txt)");
    CHECK(q->lpVtbl->Init(q, 0, L"", NULL, NULL) == E_INVALIDARG, "Init(\"\") again");
    cch = MAX_PATH;
    CHECK(q->lpVtbl->GetString(q, 0, ASSOCSTR_CONTENTTYPE, NULL, out, &cch) == S_OK && !wcscmp(out, L"text/plain"),
          "a failed Init keeps .txt");
    CHECK(q->lpVtbl->Init(q, 0, L"txtfile", NULL, NULL) == S_OK, "Init(txtfile)");
    cch = MAX_PATH;
    CHECK(q->lpVtbl->GetString(q, 0, ASSOCSTR_CONTENTTYPE, NULL, out, &cch) == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND),
          "registered type without Content Type");
    CHECK(q->lpVtbl->Init(q, 0, L".nonexistent-tt1030", NULL, NULL) == S_OK, "Init(unknown)");
    cch = MAX_PATH;
    CHECK(q->lpVtbl->GetString(q, 0, ASSOCSTR_FRIENDLYDOCNAME, NULL, out, &cch) == HRESULT_FROM_WIN32(ERROR_NOT_FOUND),
          "no EXT File name on the object");
    cch = MAX_PATH;
    CHECK(AssocQueryStringW(0, ASSOCSTR_FRIENDLYDOCNAME, L".nonexistent-tt1030", NULL, out, &cch) == S_OK &&
          !wcscmp(out, L"NONEXISTENT-TT1030 File"), "AssocQueryString keeps the EXT File name");
    q->lpVtbl->Release(q);

    /* AssocCreateForClasses hands out an object set up from the class: GetString answers (bug: it faulted) */
    HKEY txt = NULL;
    CHECK(RegOpenKeyExW(HKEY_CLASSES_ROOT, L".txt", 0, KEY_READ, &txt) == ERROR_SUCCESS, "HKCR\\.txt");
    ASSOCIATIONELEMENT el = { ASSOCCLASS_SHELL_KEY, txt, NULL };
    q = NULL;
    CHECK(AssocCreateForClasses(&el, 1, &iid_qa, (void **)&q) == S_OK && q, "AssocCreateForClasses");
    if (q) {
        cch = MAX_PATH;
        CHECK(q->lpVtbl->GetString(q, 0, ASSOCSTR_CONTENTTYPE, NULL, out, &cch) == S_OK && !wcscmp(out, L"text/plain"),
              "AssocCreateForClasses: content type '%ls'", out);
        q->lpVtbl->Release(q);
    }
    if (txt) RegCloseKey(txt);
}

/* ------------------------------------------------------------------ winmm_aux */
static void test_winmm_text(void)
{
    WCHAR b[256];
    CHECK(waveOutGetErrorTextW(MMSYSERR_ERROR, b, 256) == MMSYSERR_NOERROR && !wcscmp(b, L"Undefined external error."),
          "MMSYSERR_ERROR: '%ls'", b);
    CHECK(mciGetErrorStringW(MCIERR_INVALID_DEVICE_ID, b, 256) &&
          !wcscmp(b, L"Invalid MCI device ID.  Use the ID returned when opening the MCI device."), "two spaces: '%ls'", b);
    b[0] = L'x';
    CHECK(!mciGetErrorStringW(0x7FFF, b, 256) && !b[0], "unknown MCI error");
}

/* ------------------------------------------------------------------ ole_rot */
static LONG g_refs = 1;
static HRESULT WINAPI o_qi(IUnknown *u, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown)) { *out = u; InterlockedIncrement(&g_refs); return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI o_addref(IUnknown *u) { (void)u; return (ULONG)InterlockedIncrement(&g_refs); }
static ULONG WINAPI o_release(IUnknown *u) { (void)u; return (ULONG)InterlockedDecrement(&g_refs); }
static IUnknownVtbl o_vtbl = { o_qi, o_addref, o_release };
static IUnknown g_obj = { &o_vtbl };

static void test_ole(void)
{
    for (DWORD f = 0; f < 3; f++) {
        ULONG sz = 0;
        CHECK(CoGetMarshalSizeMax(&sz, &IID_IUnknown, &g_obj, MSHCTX_INPROC, NULL, f) == S_OK && sz == 216, "sizemax f%lu: %lu", f, sz);
    }
    CHECK(g_refs == 1, "sizemax keeps no reference: %ld", g_refs);

    IStream *st = NULL;
    void *got = (void *)1;
    LARGE_INTEGER z = { { 0, 0 } };
    CHECK(CreateStreamOnHGlobal(NULL, TRUE, &st) == S_OK && st, "stream");
    if (st) {
        CHECK(CoMarshalInterface(st, &IID_IUnknown, &g_obj, MSHCTX_INPROC, NULL, MSHLFLAGS_TABLESTRONG) == S_OK, "marshal");
        CHECK(CoDisconnectObject(&g_obj, 0) == S_OK && g_refs == 1, "disconnect: %ld", g_refs);
        IStream_Seek(st, z, STREAM_SEEK_SET, NULL);
        CHECK(CoUnmarshalInterface(st, &IID_IUnknown, &got) == CO_E_OBJNOTCONNECTED && !got, "unmarshal after disconnect");
        IStream_Seek(st, z, STREAM_SEEK_SET, NULL);
        CHECK(CoReleaseMarshalData(st) == S_OK && g_refs == 1, "release after disconnect");
        IStream_Release(st);
    }

    IBindCtx *bc = NULL;
    IMoniker *m = NULL, *a = NULL, *b = NULL, *c = (IMoniker *)1;
    LPOLESTR dn = NULL;
    CHECK(CreateBindCtx(0, &bc) == S_OK, "bind ctx");
    CHECK(CreateFileMoniker(L"C:\\sw80\\..\\sw80\\probe.txt", &m) == S_OK && m, "file moniker");
    if (m && bc) {
        CHECK(IMoniker_GetDisplayName(m, bc, NULL, &dn) == S_OK && dn && !wcscmp(dn, L"C:\\sw80\\probe.txt"), "folded: '%ls'",
              dn ? dn : L"-");
        CoTaskMemFree(dn);
    }
    if (m) IMoniker_Release(m);
    CreateFileMoniker(L"C:\\a\\b.txt", &a);
    CreateFileMoniker(L"C:\\c.txt", &b);
    CHECK(a && b && CreateGenericComposite(a, b, &c) == MK_E_SYNTAX && !c, "file + absolute file");
    if (a) IMoniker_Release(a);
    if (b) IMoniker_Release(b);
    if (bc) IBindCtx_Release(bc);
}

/* ------------------------------------------------------------------ k32_nls2 */
static void test_lcmap(void)
{
    WCHAR out[16];
    CHECK(LCMapStringEx(L"xx-INVALID", LCMAP_HIRAGANA, L"\x30AB\x30BF\x30AB\x30CA", -1, out, 16, NULL, NULL, 0) == 5 &&
          !wcscmp(out, L"\x304B\x305F\x304B\x306A"), "hiragana with an unknown locale");
    CHECK(LCMapStringEx(L"xx-INVALID", LCMAP_HALFWIDTH, L"\x30AB\x30BF\x30AB\x30CA", -1, out, 16, NULL, NULL, 0) == 5 &&
          !wcscmp(out, L"\xFF76\xFF80\xFF76\xFF85"), "half width with an unknown locale");
    SetLastError(0);
    CHECK(!LCMapStringEx(L"xx-INVALID", LCMAP_UPPERCASE, L"abc", -1, out, 16, NULL, NULL, 0) &&
          GetLastError() == ERROR_INVALID_PARAMETER, "case mapping still needs a locale");
}

/* ------------------------------------------------------------------ MSXML detached children */
static BSTR text_of(IXMLDOMNode *n)
{
    BSTR s = NULL;
    return n && IXMLDOMNode_get_text(n, &s) == S_OK ? s : NULL;
}

static void test_msxml_uaf(void)
{
    IXMLDOMDocument2 *d = NULL;
    VARIANT_BOOL ok = VARIANT_FALSE;
    if (CoCreateInstance(&CLSID_DOMDocument60, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLDOMDocument2, (void **)&d) != S_OK || !d) {
        CHECK(0, "DOMDocument60");
        return;
    }
    BSTR xml = SysAllocString(L"<r x='v'><a>1</a><a>2</a></r>");
    CHECK(IXMLDOMDocument2_loadXML(d, xml, &ok) == S_OK && ok == VARIANT_TRUE, "loadXML");
    SysFreeString(xml);
    IXMLDOMElement *root = NULL;
    IXMLDOMDocument2_get_documentElement(d, &root);
    if (!root) { CHECK(0, "root"); IXMLDOMDocument2_Release(d); return; }

    /* selectNodes + text = "": the held items stay usable */
    IXMLDOMNodeList *nl = NULL;
    IXMLDOMNode *a0 = NULL, *a1 = NULL;
    BSTR q = SysAllocString(L"//a");
    CHECK(IXMLDOMDocument2_selectNodes(d, q, &nl) == S_OK && nl, "selectNodes");
    SysFreeString(q);
    if (nl) {
        IXMLDOMNodeList_get_item(nl, 0, &a0);
        IXMLDOMNodeList_get_item(nl, 1, &a1);
    }
    BSTR empty = SysAllocString(L"");
    CHECK(IXMLDOMElement_put_text(root, empty) == S_OK, "put_text");
    SysFreeString(empty);
    BSTR s = text_of(a0);
    CHECK(s && !wcscmp(s, L"1"), "detached item 0: '%ls'", s ? s : L"-");
    SysFreeString(s);
    IXMLDOMNode *par = (IXMLDOMNode *)1;
    CHECK(a1 && IXMLDOMNode_get_parentNode(a1, &par) == S_FALSE && !par, "detached item 1 has no parent");
    if (a0) IXMLDOMNode_Release(a0);
    if (a1) IXMLDOMNode_Release(a1);
    if (nl) IXMLDOMNodeList_Release(nl);

    /* attr.firstChild + attr.value / setAttribute / removeAttribute */
    BSTR xn = SysAllocString(L"x");
    IXMLDOMAttribute *at = NULL;
    IXMLDOMNode *t = NULL;
    CHECK(IXMLDOMElement_getAttributeNode(root, xn, &at) == S_OK && at, "attribute");
    if (at) IXMLDOMAttribute_get_firstChild(at, &t);
    VARIANT v;
    V_VT(&v) = VT_BSTR;
    V_BSTR(&v) = SysAllocString(L"new");
    CHECK(at && IXMLDOMAttribute_put_value(at, v) == S_OK, "put_value");
    s = text_of(t);
    CHECK(t && s && !wcscmp(s, L"v"), "old attribute text: '%ls'", s ? s : L"-");
    SysFreeString(s);
    if (t) IXMLDOMNode_Release(t);
    t = NULL;
    if (at) IXMLDOMAttribute_get_firstChild(at, &t);
    VariantClear(&v);
    V_VT(&v) = VT_BSTR;
    V_BSTR(&v) = SysAllocString(L"w");
    CHECK(IXMLDOMElement_setAttribute(root, xn, v) == S_OK, "setAttribute overwrite");
    VariantClear(&v);
    s = text_of(t);
    CHECK(t && s && !wcscmp(s, L"new"), "text replaced by setAttribute: '%ls'", s ? s : L"-");
    SysFreeString(s);
    if (t) IXMLDOMNode_Release(t);
    t = NULL;
    if (at) IXMLDOMAttribute_get_firstChild(at, &t);
    CHECK(IXMLDOMElement_removeAttribute(root, xn) == S_OK, "removeAttribute");
    s = text_of(t);
    CHECK(t && s && !wcscmp(s, L"w"), "text of a removed attribute: '%ls'", s ? s : L"-");
    SysFreeString(s);
    if (t) IXMLDOMNode_Release(t);
    if (at) IXMLDOMAttribute_Release(at);
    SysFreeString(xn);
    IXMLDOMElement_Release(root);
    IXMLDOMDocument2_Release(d);
}

/* a DTD ID follows setAttribute (plain and prefixed) and put_value (bug: nodeFromID kept the old value) */
static int found_id(IXMLDOMDocument2 *d, const WCHAR *id)
{
    IXMLDOMNode *n = NULL;
    BSTR b = SysAllocString(id);
    IXMLDOMDocument2_nodeFromID(d, b, &n);
    SysFreeString(b);
    if (n) IXMLDOMNode_Release(n);
    return n != NULL;
}
static void set_attr(IXMLDOMElement *e, const WCHAR *name, const WCHAR *val)
{
    BSTR n = SysAllocString(name);
    VARIANT v;
    V_VT(&v) = VT_BSTR;
    V_BSTR(&v) = SysAllocString(val);
    CHECK(IXMLDOMElement_setAttribute(e, n, v) == S_OK, "setAttribute %ls", name);
    VariantClear(&v);
    SysFreeString(n);
}
static void test_msxml_id(void)
{
    IXMLDOMDocument2 *d = NULL;
    VARIANT_BOOL ok = VARIANT_FALSE;
    if (CoCreateInstance(&CLSID_DOMDocument60, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLDOMDocument2, (void **)&d) != S_OK || !d) {
        CHECK(0, "DOMDocument60");
        return;
    }
    BSTR pn = SysAllocString(L"ProhibitDTD");
    VARIANT f;
    V_VT(&f) = VT_BOOL;
    V_BOOL(&f) = VARIANT_FALSE;
    CHECK(IXMLDOMDocument2_setProperty(d, pn, f) == S_OK, "ProhibitDTD off");
    SysFreeString(pn);
    BSTR xml = SysAllocString(L"<!DOCTYPE r [<!ELEMENT r EMPTY><!ATTLIST r xmlns:p CDATA #IMPLIED id ID #IMPLIED p:id ID #IMPLIED>]>"
                              L"<r xmlns:p='urn:p' id='a' p:id='c'/>");
    CHECK(IXMLDOMDocument2_loadXML(d, xml, &ok) == S_OK && ok == VARIANT_TRUE, "loadXML with a DTD");
    SysFreeString(xml);
    IXMLDOMElement *r = NULL;
    IXMLDOMDocument2_get_documentElement(d, &r);
    if (!r) { CHECK(0, "root"); IXMLDOMDocument2_Release(d); return; }
    CHECK(found_id(d, L"a") && found_id(d, L"c"), "IDs from the parse");
    set_attr(r, L"id", L"b");
    CHECK(found_id(d, L"b") && !found_id(d, L"a"), "plain setAttribute moves the ID");
    set_attr(r, L"p:id", L"d");
    CHECK(found_id(d, L"d") && !found_id(d, L"c"), "prefixed setAttribute moves the ID");
    BSTR idn = SysAllocString(L"id");
    IXMLDOMAttribute *at = NULL;
    CHECK(IXMLDOMElement_getAttributeNode(r, idn, &at) == S_OK && at, "id attribute");
    SysFreeString(idn);
    if (at) {
        VARIANT v;
        V_VT(&v) = VT_BSTR;
        V_BSTR(&v) = SysAllocString(L"e");
        CHECK(IXMLDOMAttribute_put_value(at, v) == S_OK, "put_value");
        VariantClear(&v);
        CHECK(found_id(d, L"e") && !found_id(d, L"b"), "put_value moves the ID");
        IXMLDOMAttribute_Release(at);
    }
    IXMLDOMElement_Release(r);
    IXMLDOMDocument2_Release(d);
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    test_keyid();
    test_cert_names();
    test_shell_paths();
    test_assoc();
    test_winmm_text();
    test_ole();
    test_lcmap();
    test_msxml_uaf();
    test_msxml_id();
    CoUninitialize();
    if (g_fail) { printf("WAVE_1030 FAILED (%d)\n", g_fail); return 1; }
    printf("WAVE_1030 OK\n");
    return 0;
}
