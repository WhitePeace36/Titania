/* Wave 1111: live Windows 11 26100 sweep89 oracle (rpc_ndr, com_stg, xml_ms, sec_auth).
 *   - rpcrt4: "@ncalrpc:" is RPC_S_INVALID_STRING_UUID; Compose without an out pointer is RPC_S_OK before the parts
 *     are checked; RpcBindingCopy(NULL) is RPC_S_INVALID_ARG; ncacn_http is a valid protseq, ncadg_ip_udp is
 *     RPC_S_INVALID_RPC_PROTSEQ; NULL to RpcNetworkIsProtseqValidW/UuidToStringW/RpcBindingFromStringBindingW faults;
 *     I_RpcMapWin32Status keeps an NTSTATUS error.
 *   - advapi32: SetEntriesInAclW checks the access mode before the trustee name; a string SID may carry more than
 *     15 subauthorities; SDDL "O:"/"G:" without a SID is ERROR_NONE_MAPPED.
 *   - ole32 storage: a read-only root on lock bytes; create without STGM_CREATE on lock bytes; STATFLAG_NOOPEN is
 *     an invalid Stat flag; DestroyElement/CreateStream name checks before the access check; MoveElementTo looks up
 *     the source before the reverted destination; property sets: PROPID 0 / "" cannot be read, PID_CODEPAGE after
 *     a new property, WritePropertyNames skips the dictionary, a deleted set is reverted, a non-simple set drops
 *     uncommitted changes on Release.
 *   - msxml3: createNode of a prefixed element without a namespace and a PI with an invalid target fail (E_FAIL).
 *   - xmllite reader: no position at EOF, ELEMENTMATCH at the end tag's name, DTD prohibited at "DOCTYPE",
 *     internal general entities expand; writer: argument errors before the writer's state, mixed content keeps
 *     Indent from adding line breaks.
 */
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <propidl.h>
#include <rpc.h>
#include <aclapi.h>
#include <sddl.h>
#include <shlwapi.h>
#include <xmllite.h>
#include <msxml2.h>
#include <setjmp.h>
#include <stdio.h>
#include <string.h>

static int g_fail;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); g_fail++; } } while (0)

static jmp_buf g_jmp;
static volatile LONG g_catch;
static volatile DWORD g_code;
static LONG CALLBACK veh(PEXCEPTION_POINTERS ep)
{
    if (!g_catch) return EXCEPTION_CONTINUE_SEARCH;
    g_catch = 0;
    g_code = ep->ExceptionRecord->ExceptionCode;
    longjmp(g_jmp, 1);
}
#define EXPECT_AV(call) do { \
    g_code = 0; \
    if (!setjmp(g_jmp)) { g_catch = 1; (void)(call); g_catch = 0; } \
    CHECK(g_code == EXCEPTION_ACCESS_VIOLATION); \
} while (0)

static const GUID clsid_dom30 = { 0xf5078f32, 0xc551, 0x11d3, { 0x89, 0xb9, 0x00, 0x00, 0xf8, 0x1f, 0xe2, 0x21 } };
static const GUID iid_dom = { 0x2933bf81, 0x7b36, 0x11d2, { 0xb2, 0x0e, 0x00, 0xc0, 0x4f, 0x98, 0x3e, 0x60 } };
static const GUID iid_xml_reader = { 0x7279fc81, 0x709d, 0x4095, { 0xb6, 0x3d, 0x69, 0xfe, 0x4b, 0x0d, 0x90, 0x30 } };
static const GUID iid_xml_writer = { 0x7279fc88, 0x709d, 0x4095, { 0xb6, 0x3d, 0x69, 0xfe, 0x4b, 0x0d, 0x90, 0x30 } };
static const GUID iid_pss = { 0x0000013a, 0, 0, { 0xc0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const GUID fmt_a = { 0x5a1b0001, 0x89, 0x89, { 1, 2, 3, 4, 5, 6, 7, 8 } };
static const GUID fmt_b = { 0x5a1b0002, 0x89, 0x89, { 1, 2, 3, 4, 5, 6, 7, 8 } };
static const GUID fmt_c = { 0x5a1b0003, 0x89, 0x89, { 1, 2, 3, 4, 5, 6, 7, 8 } };
#define RW_EX (STGM_READWRITE | STGM_SHARE_EXCLUSIVE)
#define WC_E_NAMECHARACTER_ ((HRESULT)0xC00CEE2C)
#define WC_E_PI_ ((HRESULT)0xC00CEE4A)
#define WR_E_NONWHITESPACE_ ((HRESULT)0xC00CEF01)
#define WR_E_INVALIDACTION_ ((HRESULT)0xC00CEF0B)

/* ------------------------------------------------------------ rpcrt4 */
static void test_rpc(void)
{
    RPC_WSTR obj = NULL, ps = NULL, addr = NULL, ep = NULL, opt = NULL, sb = NULL;
    CHECK(RpcStringBindingParseW((RPC_WSTR)L"@ncalrpc:", &obj, &ps, &addr, &ep, &opt) == RPC_S_INVALID_STRING_UUID);
    CHECK(RpcStringBindingParseW((RPC_WSTR)L"ncalrpc:", &obj, &ps, &addr, &ep, &opt) == RPC_S_OK);
    RpcStringFreeW(&obj); RpcStringFreeW(&ps); RpcStringFreeW(&addr); RpcStringFreeW(&ep); RpcStringFreeW(&opt);

    CHECK(RpcStringBindingComposeW((RPC_WSTR)L"not-a-uuid", (RPC_WSTR)L"ncalrpc", NULL, NULL, NULL, NULL) == RPC_S_OK);
    CHECK(RpcStringBindingComposeW((RPC_WSTR)L"not-a-uuid", (RPC_WSTR)L"ncalrpc", NULL, NULL, NULL, &sb) == RPC_S_INVALID_STRING_UUID);
    CHECK(RpcStringBindingComposeA((RPC_CSTR)"not-a-uuid", (RPC_CSTR)"ncalrpc", NULL, NULL, NULL, NULL) == RPC_S_INVALID_STRING_UUID);   /* Windows 11, wave_1111:75 */

    RPC_BINDING_HANDLE h = (RPC_BINDING_HANDLE)(ULONG_PTR)0xdead;
    CHECK(RpcBindingCopy(NULL, &h) == RPC_S_INVALID_ARG);

    CHECK(RpcNetworkIsProtseqValidW((RPC_WSTR)L"ncacn_http") == RPC_S_OK);
    CHECK(RpcNetworkIsProtseqValidW((RPC_WSTR)L"ncalrpc") == RPC_S_OK);
    CHECK(RpcNetworkIsProtseqValidW((RPC_WSTR)L"ncadg_ip_udp") == RPC_S_INVALID_RPC_PROTSEQ);
    CHECK(RpcNetworkIsProtseqValidW((RPC_WSTR)L"bogus") == RPC_S_INVALID_RPC_PROTSEQ);
    CHECK(RpcNetworkIsProtseqValidW((RPC_WSTR)L"") == RPC_S_INVALID_RPC_PROTSEQ);
    CHECK(RpcNetworkIsProtseqValidA((RPC_CSTR)"ncacn_http") == RPC_S_OK);
    CHECK(RpcNetworkIsProtseqValidA((RPC_CSTR)"ncadg_ip_udp") == RPC_S_INVALID_RPC_PROTSEQ);

    RPC_WSTR s = NULL;
    EXPECT_AV(UuidToStringW(NULL, &s));
    EXPECT_AV(RpcBindingFromStringBindingW(NULL, &h));
    EXPECT_AV(RpcNetworkIsProtseqValidW(NULL));

    typedef LONG (WINAPI *map_t)(LONG);
    map_t map = (map_t)(void *)GetProcAddress(GetModuleHandleA("rpcrt4.dll"), "I_RpcMapWin32Status");
    CHECK(map != NULL);
    if (map) {
        CHECK((DWORD)map((LONG)0xFFFFFFFF) == 0xFFFFFFFFu);
        CHECK((DWORD)map((LONG)0xC0000005) == 0xC0000005u);
        CHECK(map(1) == 1);
    }
}

/* ------------------------------------------------------------ advapi32 */
static void test_sec(void)
{
    EXPLICIT_ACCESS_W ea[2];
    PACL out = NULL;
    memset(ea, 0, sizeof ea);
    BuildExplicitAccessWithNameW(&ea[0], (WCHAR *)L"Everyone", 0x1F01FF, (ACCESS_MODE)9, NO_INHERITANCE);
    BuildExplicitAccessWithNameW(&ea[1], (WCHAR *)L"NoSuchAccountSw89", GENERIC_READ, GRANT_ACCESS, NO_INHERITANCE);
    CHECK(SetEntriesInAclW(2, ea, NULL, &out) == ERROR_INVALID_PARAMETER && !out);
    ea[0].grfAccessMode = GRANT_ACCESS;
    CHECK(SetEntriesInAclW(2, ea, NULL, &out) == ERROR_NONE_MAPPED && !out);
    CHECK(SetEntriesInAclW(1, ea, NULL, &out) == ERROR_SUCCESS && out);
    if (out) LocalFree(out);

    PSID sid = NULL;
    LPWSTR str = NULL;
    CHECK(ConvertStringSidToSidW(L"S-1-5-21-1-2-3-4-5-6-7-8-9-10-11-12-13-14-15", &sid) && sid);
    if (sid) {
        CHECK(!IsValidSid(sid) && GetLengthSid(sid) == 8 + 4 * 16);
        SetLastError(0);
        CHECK(!ConvertSidToStringSidW(sid, &str) && GetLastError() == ERROR_INVALID_SID);
        LocalFree(sid);
    }

    PSECURITY_DESCRIPTOR sd = NULL;
    ULONG len = 0;
    SetLastError(0);
    CHECK(!ConvertStringSecurityDescriptorToSecurityDescriptorW(L"O:", SDDL_REVISION_1, &sd, &len) && GetLastError() == ERROR_NONE_MAPPED);
    SetLastError(0);
    CHECK(!ConvertStringSecurityDescriptorToSecurityDescriptorW(L"G:", SDDL_REVISION_1, &sd, &len) && GetLastError() == ERROR_NONE_MAPPED);
    CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorW(L"O:WD", SDDL_REVISION_1, &sd, &len) && sd);
    if (sd) LocalFree(sd);
}

/* ------------------------------------------------------------ ole32 structured storage */
static void test_storage(void)
{
    ILockBytes *lb = NULL;
    IStorage *stg = NULL, *sub = NULL;
    IStream *stm = NULL;
    STATSTG st;
    CHECK(CreateILockBytesOnHGlobal(NULL, TRUE, &lb) == S_OK);
    if (!lb) return;
    /* empty lock bytes still need STGM_CREATE */
    CHECK(StgCreateDocfileOnILockBytes(lb, RW_EX, 0, &stg) == STG_E_FILEALREADYEXISTS && !stg);
    /* a read-only root: it exists, but nothing can be written or committed */
    CHECK(StgCreateDocfileOnILockBytes(lb, STGM_CREATE | STGM_READ | STGM_SHARE_EXCLUSIVE, 0, &stg) == S_OK);
    if (stg) {
        CHECK(IStorage_Commit(stg, 0) == STG_E_ACCESSDENIED);
        CHECK(IStorage_CreateStream(stg, L"", RW_EX, 0, 0, &stm) == STG_E_ACCESSDENIED);
        CHECK(IStorage_DestroyElement(stg, L"a!b") == STG_E_INVALIDNAME);
        CHECK(IStorage_Stat(stg, &st, STATFLAG_NOOPEN) == STG_E_INVALIDFLAG);
        IStorage_Release(stg);
        stg = NULL;
    }
    CHECK(StgCreateDocfileOnILockBytes(lb, STGM_CREATE | RW_EX, 0, &stg) == S_OK);
    ILockBytes_Release(lb);
    if (!stg) return;
    CHECK(IStorage_CreateStream(stg, L"", RW_EX, 0, 0, &stm) == S_OK && stm);   /* Windows 11, wave_1111:161 */
    if (stm) { IStream_Release(stm); stm = NULL; }
    CHECK(IStorage_CreateStream(stg, L"data", RW_EX, 0, 0, &stm) == S_OK);
    if (stm) {
        CHECK(IStream_Stat(stm, &st, STATFLAG_NOOPEN) == STG_E_INVALIDFLAG);
        CHECK(IStream_Stat(stm, &st, STATFLAG_NONAME) == S_OK);
        IStream_Release(stm);
    }
    /* the source is looked up before the destination's state */
    CHECK(IStorage_CreateStorage(stg, L"sub", RW_EX, 0, 0, &sub) == S_OK);
    if (sub) {
        CHECK(IStorage_DestroyElement(stg, L"sub") == S_OK);
        CHECK(IStorage_MoveElementTo(stg, L"nosuch", sub, L"x", STGMOVE_MOVE) == STG_E_FILENOTFOUND);
        CHECK(IStorage_MoveElementTo(stg, L"data", sub, L"x", STGMOVE_COPY) == STG_E_REVERTED);
        IStorage_Release(sub);
    }

    IPropertySetStorage *pss = NULL;
    IPropertyStorage *ps = NULL;
    CHECK(IStorage_QueryInterface(stg, &iid_pss, (void **)&pss) == S_OK);
    if (!pss) { IStorage_Release(stg); return; }
    CHECK(IPropertySetStorage_Create(pss, &fmt_a, NULL, PROPSETFLAG_DEFAULT, STGM_CREATE | RW_EX, &ps) == S_OK);
    if (ps) {
        PROPSPEC spec[2];
        PROPVARIANT pv[2];
        PROPID ids[2] = { PID_DICTIONARY, 3 };
        LPOLESTR names[2] = { (LPOLESTR)L"dict", (LPOLESTR)L"three" };
        memset(pv, 0, sizeof pv);
        spec[0].ulKind = PRSPEC_PROPID; spec[0].propid = PID_DICTIONARY;
        CHECK(IPropertyStorage_ReadMultiple(ps, 1, spec, pv) == STG_E_INVALIDPARAMETER);
        spec[0].ulKind = PRSPEC_LPWSTR; spec[0].lpwstr = (LPOLESTR)L"";
        CHECK(IPropertyStorage_ReadMultiple(ps, 1, spec, pv) == STG_E_INVALIDPARAMETER);
        /* a code page after a new property of the same call */
        spec[0].ulKind = PRSPEC_LPWSTR; spec[0].lpwstr = (LPOLESTR)L"name";
        spec[1].ulKind = PRSPEC_PROPID; spec[1].propid = PID_CODEPAGE;
        pv[0].vt = VT_I4; pv[0].lVal = 7;
        pv[1].vt = VT_I2; pv[1].iVal = 1200;
        CHECK(IPropertyStorage_WriteMultiple(ps, 2, spec, pv, 2) == STG_E_INVALIDPARAMETER);
        CHECK(IPropertyStorage_WritePropertyNames(ps, 2, ids, names) == S_OK);
        LPOLESTR got[1] = { NULL };
        CHECK(IPropertyStorage_ReadPropertyNames(ps, 1, &ids[1], got) == S_OK && got[0] && !wcscmp(got[0], L"three"));
        CoTaskMemFree(got[0]);
        /* deleting the open set reverts it */
        CHECK(IPropertySetStorage_Delete(pss, &fmt_a) == S_OK);
        spec[0].ulKind = PRSPEC_PROPID; spec[0].propid = 2;
        CHECK(IPropertyStorage_ReadMultiple(ps, 1, spec, pv) == STG_E_REVERTED);
        CHECK(IPropertyStorage_WriteMultiple(ps, 1, spec, pv, 2) == STG_E_REVERTED);
        CHECK(IPropertyStorage_Commit(ps, 0) == STG_E_REVERTED);
        STATPROPSETSTG pst;
        CHECK(IPropertyStorage_Stat(ps, &pst) == STG_E_REVERTED);
        IPropertyStorage_Release(ps);
        ps = NULL;
    }
    /* a non-simple set keeps only what was committed */
    CHECK(IPropertySetStorage_Create(pss, &fmt_b, NULL, PROPSETFLAG_NONSIMPLE, STGM_CREATE | RW_EX, &ps) == S_OK);
    if (ps) {
        PROPSPEC spec = { PRSPEC_PROPID, { 2 } };
        PROPVARIANT pv;
        memset(&pv, 0, sizeof pv);
        pv.vt = VT_I4; pv.lVal = 1;
        CHECK(IPropertyStorage_WriteMultiple(ps, 1, &spec, &pv, 2) == S_OK);
        CHECK(IPropertyStorage_Commit(ps, STGC_DEFAULT) == S_OK);
        pv.lVal = 42;
        CHECK(IPropertyStorage_WriteMultiple(ps, 1, &spec, &pv, 2) == S_OK);
        IPropertyStorage_Release(ps);
        ps = NULL;
        CHECK(IPropertySetStorage_Open(pss, &fmt_b, STGM_READ | STGM_SHARE_EXCLUSIVE, &ps) == S_OK);
        if (ps) {
            memset(&pv, 0, sizeof pv);
            CHECK(IPropertyStorage_ReadMultiple(ps, 1, &spec, &pv) == S_OK && pv.vt == VT_I4 && pv.lVal == 1);
            IPropertyStorage_Release(ps);
            ps = NULL;
        }
    }
    /* ... while a simple set still saves on Release */
    CHECK(IPropertySetStorage_Create(pss, &fmt_c, NULL, PROPSETFLAG_DEFAULT, STGM_CREATE | RW_EX, &ps) == S_OK);
    if (ps) {
        PROPSPEC spec = { PRSPEC_PROPID, { 2 } };
        PROPVARIANT pv;
        memset(&pv, 0, sizeof pv);
        pv.vt = VT_I4; pv.lVal = 42;
        CHECK(IPropertyStorage_WriteMultiple(ps, 1, &spec, &pv, 2) == S_OK);
        IPropertyStorage_Release(ps);
        ps = NULL;
        CHECK(IPropertySetStorage_Open(pss, &fmt_c, STGM_READ | STGM_SHARE_EXCLUSIVE, &ps) == S_OK);
        if (ps) {
            memset(&pv, 0, sizeof pv);
            CHECK(IPropertyStorage_ReadMultiple(ps, 1, &spec, &pv) == S_OK && pv.vt == VT_I4 && pv.lVal == 42);
            IPropertyStorage_Release(ps);
        }
    }
    IPropertySetStorage_Release(pss);
    IStorage_Release(stg);
}

/* ------------------------------------------------------------ msxml3 */
static void test_msxml(void)
{
    IXMLDOMDocument *doc = NULL;
    CHECK(CoCreateInstance(&clsid_dom30, NULL, CLSCTX_INPROC_SERVER, &iid_dom, (void **)&doc) == S_OK);
    if (!doc) return;
    IXMLDOMNode *node = (IXMLDOMNode *)(ULONG_PTR)0xdeadbeef;
    VARIANT ty;
    VariantInit(&ty);
    V_VT(&ty) = VT_I4;
    V_I4(&ty) = NODE_ELEMENT;
    BSTR qn = SysAllocString(L"n:q"), ns = SysAllocString(L""), urn = SysAllocString(L"urn:x");
    CHECK(IXMLDOMDocument_createNode(doc, ty, qn, NULL, &node) == E_FAIL && node == (IXMLDOMNode *)(ULONG_PTR)0xdeadbeef);
    CHECK(IXMLDOMDocument_createNode(doc, ty, qn, ns, &node) == E_FAIL);
    node = NULL;
    CHECK(IXMLDOMDocument_createNode(doc, ty, qn, urn, &node) == S_OK && node);
    if (node) IXMLDOMNode_Release(node);

    IXMLDOMProcessingInstruction *pi = NULL;
    BSTR bad = SysAllocString(L"bad name"), good = SysAllocString(L"pi"), data = SysAllocString(L"d");
    CHECK(IXMLDOMDocument_createProcessingInstruction(doc, bad, data, &pi) == E_FAIL && !pi);
    CHECK(IXMLDOMDocument_createProcessingInstruction(doc, good, data, &pi) == S_OK && pi);
    if (pi) IXMLDOMProcessingInstruction_Release(pi);
    SysFreeString(qn); SysFreeString(ns); SysFreeString(urn);
    SysFreeString(bad); SysFreeString(good); SysFreeString(data);
    IXMLDOMDocument_Release(doc);
}

/* ------------------------------------------------------------ xmllite reader */
static IXmlReader *reader_on(const char *xml, int dtd_parse)
{
    IXmlReader *r = NULL;
    IStream *s = SHCreateMemStream((const BYTE *)xml, (UINT)strlen(xml));
    if (!s || CreateXmlReader(&iid_xml_reader, (void **)&r, NULL) != S_OK || !r) {
        if (s) IStream_Release(s);
        return NULL;
    }
    if (dtd_parse) IXmlReader_SetProperty(r, XmlReaderProperty_DtdProcessing, DtdProcessing_Parse);
    IXmlReader_SetInput(r, (IUnknown *)s);
    IStream_Release(s);
    return r;
}

static void test_reader(void)
{
    XmlNodeType nt;
    UINT line = 99, pos = 99;
    IXmlReader *r = reader_on("<a>t</a>", 0);
    CHECK(r != NULL);
    if (r) {
        HRESULT hr;
        while ((hr = IXmlReader_Read(r, &nt)) == S_OK) {}
        CHECK(hr == S_FALSE);
        CHECK(IXmlReader_GetLineNumber(r, &line) == S_OK && line == 0);
        CHECK(IXmlReader_GetLinePosition(r, &pos) == S_OK && pos == 0);
        IXmlReader_Release(r);
    }
    r = reader_on("<a><b></a>", 0);
    if (r) {
        HRESULT hr;
        while ((hr = IXmlReader_Read(r, &nt)) == S_OK) {}
        CHECK(FAILED(hr));
        IXmlReader_GetLineNumber(r, &line);
        IXmlReader_GetLinePosition(r, &pos);
        CHECK(line == 1 && pos == 9);
        IXmlReader_Release(r);
    }
    r = reader_on("<!DOCTYPE a><a/>", 0);
    if (r) {
        CHECK(FAILED(IXmlReader_Read(r, &nt)));
        IXmlReader_GetLineNumber(r, &line);
        IXmlReader_GetLinePosition(r, &pos);
        CHECK(line == 1 && pos == 3);
        IXmlReader_Release(r);
    }
    r = reader_on("<!DOCTYPE a [<!ENTITY e \"val\">]><a>&e;</a>", 1);
    if (r) {
        const WCHAR *v = NULL;
        CHECK(IXmlReader_Read(r, &nt) == S_OK && nt == XmlNodeType_DocumentType);
        CHECK(IXmlReader_Read(r, &nt) == S_OK && nt == XmlNodeType_Element);
        CHECK(IXmlReader_Read(r, &nt) == S_OK && nt == XmlNodeType_Text);
        CHECK(IXmlReader_GetValue(r, &v, NULL) == S_OK && v && !wcscmp(v, L"val"));
        CHECK(IXmlReader_Read(r, &nt) == S_OK && nt == XmlNodeType_EndElement);
        IXmlReader_Release(r);
    }
    r = reader_on("<a>&e;</a>", 1);
    if (r) {
        CHECK(IXmlReader_Read(r, &nt) == S_OK && nt == XmlNodeType_Element);
        CHECK(FAILED(IXmlReader_Read(r, &nt)));
        IXmlReader_Release(r);
    }
}

/* ------------------------------------------------------------ xmllite writer */
static IXmlWriter *writer_on(IStream **out)
{
    IXmlWriter *w = NULL;
    *out = NULL;
    if (CreateStreamOnHGlobal(NULL, TRUE, out) != S_OK) return NULL;
    if (CreateXmlWriter(&iid_xml_writer, (void **)&w, NULL) != S_OK || !w) { IStream_Release(*out); *out = NULL; return NULL; }
    IXmlWriter_SetProperty(w, XmlWriterProperty_ByteOrderMark, FALSE);
    IXmlWriter_SetProperty(w, XmlWriterProperty_OmitXmlDeclaration, TRUE);
    IXmlWriter_SetOutput(w, (IUnknown *)*out);
    return w;
}

static void test_writer(void)
{
    IStream *s;
    IXmlWriter *w = writer_on(&s);
    CHECK(w != NULL);
    if (!w) return;
    /* a closed document: argument errors still come first */
    CHECK(IXmlWriter_WriteStartElement(w, NULL, L"a", NULL) == S_OK);
    CHECK(IXmlWriter_WriteEndDocument(w) == S_OK);
    CHECK(IXmlWriter_WriteName(w, L"bad name") == WC_E_NAMECHARACTER_);
    CHECK(IXmlWriter_WriteWhitespace(w, L" x ") == WR_E_NONWHITESPACE_);
    CHECK(IXmlWriter_WriteStartDocument(w, (XmlStandalone)3) == E_INVALIDARG);
    CHECK(IXmlWriter_WriteProcessingInstruction(w, L"XmL", L"d") == WC_E_PI_);
    CHECK(IXmlWriter_WriteName(w, L"ok") == WR_E_INVALIDACTION_);
    CHECK(IXmlWriter_WriteWhitespace(w, L" ") == WR_E_INVALIDACTION_);
    CHECK(IXmlWriter_WriteStartDocument(w, XmlStandalone_Omit) == WR_E_INVALIDACTION_);
    CHECK(IXmlWriter_WriteProcessingInstruction(w, L"pi", L"d") == WR_E_INVALIDACTION_);
    IXmlWriter_Release(w);
    IStream_Release(s);

    /* mixed content: Indent adds no line breaks once text is written */
    w = writer_on(&s);
    if (!w) return;
    IXmlWriter_SetProperty(w, XmlWriterProperty_Indent, TRUE);
    CHECK(IXmlWriter_WriteStartElement(w, NULL, L"a", NULL) == S_OK);
    CHECK(IXmlWriter_WriteString(w, L"t") == S_OK);
    CHECK(IXmlWriter_WriteStartElement(w, NULL, L"b", NULL) == S_OK);
    CHECK(IXmlWriter_WriteStartElement(w, NULL, L"c", NULL) == S_OK);
    CHECK(IXmlWriter_WriteEndDocument(w) == S_OK);
    CHECK(IXmlWriter_Flush(w) == S_OK);
    HGLOBAL hg = NULL;
    STATSTG st;
    if (GetHGlobalFromStream(s, &hg) == S_OK && IStream_Stat(s, &st, STATFLAG_NONAME) == S_OK) {
        char buf[128] = { 0 };
        const char *p = (const char *)GlobalLock(hg);
        size_t n = (size_t)st.cbSize.QuadPart < sizeof buf - 1 ? (size_t)st.cbSize.QuadPart : sizeof buf - 1;
        if (p) { memcpy(buf, p, n); GlobalUnlock(hg); }
        CHECK(strstr(buf, "<a>t<b><c />") != NULL && !strchr(buf, '\n'));
        if (!strstr(buf, "<a>t<b><c />")) printf("  writer output: %s\n", buf);
    } else CHECK(0);
    IXmlWriter_Release(w);
    IStream_Release(s);
}

int main(void)
{
    AddVectoredExceptionHandler(1, veh);
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    test_rpc();
    test_sec();
    test_storage();
    test_msxml();
    test_reader();
    test_writer();
    CoUninitialize();
    if (g_fail) { printf("WAVE_1111 FAILED (%d)\n", g_fail); return 1; }
    printf("WAVE_1111 OK\n");
    return 0;
}
